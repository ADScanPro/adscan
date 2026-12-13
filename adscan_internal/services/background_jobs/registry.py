"""Durable, thread-safe registry for background jobs.

Durability model mirrors ``environment_change_ledger``: a JSON file under the
workspace directory is (re)written after every state change, so job metadata
survives session death. ``finalize()`` force-resolves any still-running job to
``stopped`` — the session-died guarantee.

The registry holds two layers:
  * JSON-safe metadata (``BackgroundJob`` records) — persisted.
  * Live runtime handles (thread + stop machinery) — in memory only, keyed by
    job id, never serialized.

Idempotency is by ``(kind, scope)``: while a job with that pair is running,
``find_active`` returns it, so a second launch is a no-op.
"""
from __future__ import annotations

import os
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Literal, Optional, Protocol, runtime_checkable

from adscan_core import telemetry
from adscan_core.pal import process as pal_process
from adscan_internal.workspaces.io import read_json_file, write_json_file
from adscan_core.rich_output import print_exception

_JOBS_FILENAME = "background_jobs.json"
_SCHEMA_VERSION = "1.0"

JobState = Literal["pending", "running", "yielded", "done", "failed", "stopped", "handed_over"]
#: Every state a job record can hold, in lifecycle order. The SSOT a view or a
#: contract test reads; ``JobState`` above is its type-level mirror.
JOB_STATES: tuple[str, ...] = (
    "pending",
    "running",
    "yielded",
    "done",
    "failed",
    "stopped",
    "handed_over",
)
#: A job that is alive but has handed a shared resource back to the scan flow
#: (a background crack giving the one cracking device to a crack the scan is
#: waiting on). Non-terminal: the job resumes on its own once the flow is done.
YIELDED_STATE = "yielded"
_TERMINAL_STATES: frozenset[str] = frozenset({"done", "failed", "stopped"})
#: A job the scan HANDED OVER at its end to a process that continues it after
#: the engine exits (``adscan_core.scan_continuation``; password recovery after
#: the scan). Parked, neither live nor ended: it is not active in this session
#: (the scan end does not wait for it, a launch does not see it as running),
#: ``finalize`` does not stamp it stopped, and a later session's ghost
#: reconciliation does not touch it. Only :meth:`resume_handed_over` (the
#: continuation picking it up) or a terminal mark moves it on.
HANDED_OVER_STATE = "handed_over"
_PARKED_STATES: frozenset[str] = frozenset({HANDED_OVER_STATE})
#: States that are neither live in this process nor to be force-ended.
_NOT_LIVE_STATES: frozenset[str] = _TERMINAL_STATES | _PARKED_STATES
#: Bound on the per-job state history, so a job that yields many times cannot
#: grow its record without limit. The newest transitions are the ones kept.
_MAX_TRANSITIONS = 64

#: Operator-facing reason stamped on a job reconciled at load because the
#: session that created it died before it finished (SIGKILL, OOM, the memory
#: sentinel's exit 3, a container kill, a power loss — none run ``finalize``).
STALE_OWNER_REASON = "the session ended before it finished"

def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@runtime_checkable
class JobRuntime(Protocol):
    """A live background worker the registry can control + inspect."""

    def stop(self) -> None: ...
    def snapshot(self) -> dict[str, Any]: ...
    def is_alive(self) -> bool: ...


@dataclass
class BackgroundJob:
    """JSON-safe metadata for one background job."""

    id: str
    kind: str
    scope: str
    state: JobState
    started_at: Optional[str]
    finished_at: Optional[str]
    result_summary: dict[str, Any] = field(default_factory=dict)
    #: Every state change, oldest first, as ``{"state": ..., "at": <UTC ISO>}``.
    #: What a view reads to say when a job paused and when it resumed. Absent
    #: (empty) on a record written before the field existed.
    transitions: list[dict[str, Any]] = field(default_factory=list)
    #: Identity of the process that created the job
    #: (:func:`pal.process.current_process_owner`), so a later session can tell
    #: a still-running job from a ghost left by a session that died without
    #: finalizing. Empty on a record written before the field existed.
    owner: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[str, str]:
        return (self.kind, self.scope)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "scope": self.scope,
            "state": self.state,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "result_summary": dict(self.result_summary),
            "transitions": [dict(t) for t in self.transitions],
            "owner": dict(self.owner),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BackgroundJob":
        return cls(
            id=str(data.get("id") or ""),
            kind=str(data.get("kind") or ""),
            scope=str(data.get("scope") or ""),
            state=str(data.get("state") or "pending"),  # type: ignore[arg-type]
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            result_summary=dict(data.get("result_summary") or {}),
            transitions=[
                dict(t) for t in (data.get("transitions") or []) if isinstance(t, dict)
            ],
            owner=dict(data.get("owner") or {}),
        )


class BackgroundJobRegistry:
    """Thread-safe registry of background jobs with durable JSON persistence."""

    def __init__(self, workspace_dir: str) -> None:
        self._path = os.path.join(workspace_dir, _JOBS_FILENAME)
        self._lock = threading.RLock()
        self._runtimes: dict[str, JobRuntime] = {}
        self._notifications: list[Any] = []
        # Optional dependency-inverted hook fired (best-effort, off-lock) right
        # after a notification is enqueued, so the foreground REPL can surface a
        # result LIVE while the operator is parked at the idle prompt instead of
        # waiting for the next command's pre-prompt drain. The registry never
        # imports the REPL / prompt_toolkit — the shell injects the hook.
        self._notification_hook: Optional[Callable[[], None]] = None
        #: (kind, scope) pairs whose running record this session found stale at
        #: load and reconciled to ``stopped``. The launch seam pops a key to say
        #: once, per start, that an earlier job did not finish.
        self._reconciled_keys: set[tuple[str, str]] = set()
        self._state: dict[str, Any] = self._load()
        self._reconcile_ghost_jobs()

    # ── persistence ─────────────────────────────────────────────────────────

    def _load(self) -> dict[str, Any]:
        try:
            if os.path.exists(self._path):
                raw = read_json_file(self._path)
                if isinstance(raw, dict) and isinstance(raw.get("jobs"), list):
                    return {"schema": _SCHEMA_VERSION, "jobs": list(raw["jobs"])}
        except Exception as exc:  # noqa: BLE001 — a corrupt file must not break load
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        return {"schema": _SCHEMA_VERSION, "jobs": []}

    def _reconcile_ghost_jobs(self) -> None:
        """Mark every non-terminal record whose owner is gone as ``stopped``.

        Runs ONCE, right after load, in a process that owns no jobs yet — so any
        non-terminal record is from an earlier registry instance. ``finalize``
        stamps running jobs ``stopped`` on exit, but a SIGKILL, an OOM kill, the
        memory sentinel's exit 3, a container kill or a power loss skip it and
        leave the record wedged in ``running``. Without this, the next session
        (and ``adscan ci`` resuming a stopped scan in the same workspace) sees
        the ghost through ``find_active`` and suppresses the launch silently —
        no prompt, no job, no message, for poisoning and every other kind.

        A record owned by a still-live OTHER process is kept active, so two
        sessions on one workspace never double-launch. A record with no owner
        (written before the field existed) cannot be verified and is treated as
        a ghost: leaving it is exactly the silent suppression this prevents.
        A terminal record is never touched.
        """
        changed = False
        try:
            with self._lock:
                for rec in self._records():
                    if str(rec.get("state")) in _NOT_LIVE_STATES:
                        continue
                    owner = rec.get("owner")
                    if isinstance(owner, dict) and owner and pal_process.owner_process_is_alive(owner):
                        continue
                    rec["state"] = "stopped"
                    summary = rec.get("result_summary")
                    if not isinstance(summary, dict):
                        summary = {}
                    summary["stopped_reason"] = STALE_OWNER_REASON
                    rec["result_summary"] = summary
                    _append_transition(rec, "stopped")
                    if not rec.get("finished_at"):
                        rec["finished_at"] = _utc_now_iso()
                    kind = str(rec.get("kind") or "")
                    scope = str(rec.get("scope") or "")
                    if kind:
                        self._reconciled_keys.add((kind, scope))
                    changed = True
                if changed:
                    self.flush()
        except Exception as exc:  # noqa: BLE001 — reconciliation must not break load
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    def take_reconciled_notice(self, kind: str, scope: str) -> bool:
        """Whether a job of ``(kind, scope)`` was reconciled stale this session.

        Returns ``True`` at most once per key: the launch seam calls it to say,
        on the next launch, that an earlier job did not finish before starting a
        new one. Popped so the notice is shown only once.
        """
        with self._lock:
            key = (str(kind), str(scope))
            if key in self._reconciled_keys:
                self._reconciled_keys.discard(key)
                return True
            return False

    def flush(self) -> None:
        with self._lock:
            try:
                write_json_file(self._path, dict(self._state))
            except Exception as exc:  # noqa: BLE001 — persistence is best-effort
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

    # ── job records ─────────────────────────────────────────────────────────

    def _records(self) -> list[dict[str, Any]]:
        return self._state.setdefault("jobs", [])

    def _find_record(self, job_id: str) -> Optional[dict[str, Any]]:
        for rec in self._records():
            if rec.get("id") == job_id:
                return rec
        return None

    def create(self, *, kind: str, scope: str) -> BackgroundJob:
        """Create a running job, or return the existing active one (idempotent)."""
        with self._lock:
            existing = self.find_active(kind, scope)
            if existing is not None:
                return existing
            job = BackgroundJob(
                id=str(uuid.uuid4()),
                kind=str(kind),
                scope=str(scope),
                state="running",
                started_at=_utc_now_iso(),
                finished_at=None,
                result_summary={},
                owner=pal_process.current_process_owner(),
            )
            job.transitions = [{"state": "running", "at": job.started_at}]
            self._records().append(job.to_dict())
            self.flush()
            return job

    def has_active_jobs(self) -> bool:
        """Whether any job of any kind is still running."""
        with self._lock:
            return any(str(rec.get("state")) not in _NOT_LIVE_STATES for rec in self._records())

    def find_active(self, kind: str, scope: str) -> Optional[BackgroundJob]:
        with self._lock:
            for rec in self._records():
                if (
                    rec.get("kind") == kind
                    and rec.get("scope") == scope
                    and str(rec.get("state")) not in _NOT_LIVE_STATES
                ):
                    return BackgroundJob.from_dict(rec)
            return None

    def mark(
        self,
        job_id: str,
        *,
        state: JobState,
        result_summary: Optional[dict[str, Any]] = None,
    ) -> None:
        """Move a job to ``state``, recording the transition.

        A terminal record never moves back to a live state: a worker thread that
        reports progress a moment after an operator stop or a session finalize
        stamped it (the stop join is bounded) would otherwise flip a finished
        job back to ``running``, and ``find_active`` would then treat that ghost
        as active. The late live report is dropped; a terminal report still
        lands, so a job's own final result is never lost.
        """
        with self._lock:
            rec = self._find_record(job_id)
            if rec is None:
                return
            previous = str(rec.get("state") or "")
            if previous in _TERMINAL_STATES and state not in _TERMINAL_STATES:
                return
            if previous in _PARKED_STATES:
                # A late report from the session that handed the job over (the
                # stopping crack's own terminal emit can land after the park)
                # must not unpark or end it; only resume_handed_over does that.
                return
            rec["state"] = state
            if result_summary is not None:
                rec["result_summary"] = dict(result_summary)
            if state != previous:
                _append_transition(rec, state)
            if state in _TERMINAL_STATES and not rec.get("finished_at"):
                rec["finished_at"] = _utc_now_iso()
            self.flush()

    def is_terminal(self, job_id: str) -> bool:
        """Whether the job's record is in a terminal state (unknown ids are not)."""
        with self._lock:
            rec = self._find_record(job_id)
            return rec is not None and str(rec.get("state")) in _TERMINAL_STATES

    def list_jobs(self) -> list[BackgroundJob]:
        with self._lock:
            return [BackgroundJob.from_dict(rec) for rec in self._records()]

    def active(self) -> list[BackgroundJob]:
        with self._lock:
            return [
                BackgroundJob.from_dict(rec)
                for rec in self._records()
                if str(rec.get("state")) not in _NOT_LIVE_STATES
            ]

    # ── hand-over to a continuation after the scan ─────────────────────────

    def hand_over(self, job_id: str, *, handover: dict[str, Any]) -> bool:
        """Park a job for a continuation that resumes it after this process exits.

        Called at scan end, AFTER the job's runtime was stopped and its partial
        result applied (so the scan's report says what it tested). The record
        moves to :data:`HANDED_OVER_STATE` whatever state the stop left it in
        (a stop usually ends a crack ``stopped`` or ``done`` with ``incomplete``
        candidates), and keeps ``handover``: what the continuation needs to
        resume it. Returns whether a record was parked.
        """
        with self._lock:
            rec = self._find_record(job_id)
            if rec is None:
                return False
            rec["state"] = HANDED_OVER_STATE
            rec["handover"] = dict(handover)
            rec["finished_at"] = None
            _append_transition(rec, HANDED_OVER_STATE)
            self._runtimes.pop(job_id, None)
            self.flush()
            return True

    def handed_over(self, *, kind: Optional[str] = None) -> list[dict[str, Any]]:
        """Every parked record (a copy), optionally of one job kind."""
        with self._lock:
            return [
                dict(rec)
                for rec in self._records()
                if str(rec.get("state")) in _PARKED_STATES
                and (kind is None or rec.get("kind") == kind)
            ]

    def resume_handed_over(
        self, job_id: str, *, state: JobState, note: Optional[dict[str, Any]] = None
    ) -> bool:
        """Unpark a handed-over record: the continuation took it (``running``)
        or settled it (a terminal state; ``note`` records how, e.g. the job that
        continues it). Returns whether it moved.
        """
        with self._lock:
            rec = self._find_record(job_id)
            if rec is None or str(rec.get("state")) not in _PARKED_STATES:
                return False
            if note:
                handover = dict(rec.get("handover") or {})
                handover.update(dict(note))
                rec["handover"] = handover
            rec["state"] = state
            rec["owner"] = pal_process.current_process_owner()
            _append_transition(rec, state)
            if state in _TERMINAL_STATES and not rec.get("finished_at"):
                rec["finished_at"] = _utc_now_iso()
            self.flush()
            return True

    # ── live runtimes ───────────────────────────────────────────────────────

    def attach_runtime(self, job_id: str, runtime: JobRuntime) -> None:
        with self._lock:
            self._runtimes[job_id] = runtime

    def get_runtime(self, job_id: str) -> Optional[JobRuntime]:
        with self._lock:
            return self._runtimes.get(job_id)

    def stop(self, job_id: str) -> None:
        """Stop a running job via its runtime, then mark it stopped."""
        runtime = self.get_runtime(job_id)
        if runtime is not None:
            try:
                summary = runtime.snapshot()
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                summary = None
            try:
                runtime.stop()
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
            # A finite job usually reports its own final result while the stop
            # joins it (a crack ladder emits what it tried and that it was cut
            # short). That record is the truthful one; overwriting it with the
            # pre-stop snapshot would erase what the job had already tried.
            if self.is_terminal(job_id):
                return
            self.mark(job_id, state="stopped", result_summary=summary)
        else:
            self.mark(job_id, state="stopped")

    # ── deferred notifications ──────────────────────────────────────────────

    def set_notification_hook(self, hook: Optional[Callable[[], None]]) -> None:
        """Inject (or clear) the post-enqueue notification hook.

        Dependency-inverted: the shell passes a callable that wakes the idle
        prompt. The registry calls it (best-effort, never under the lock) after
        each ``enqueue_notification`` so a completed job can surface live. Never
        imports the REPL / prompt_toolkit itself.
        """
        with self._lock:
            self._notification_hook = hook

    def enqueue_notification(self, result: Any) -> None:
        with self._lock:
            self._notifications.append(result)
            hook = self._notification_hook
        # Fire OUTSIDE the lock: the hook may schedule work on another thread's
        # event loop and must not block (or re-enter) the registry lock. Fully
        # best-effort — a hook failure never affects the enqueue.
        if hook is not None:
            try:
                hook()
            except Exception as exc:  # noqa: BLE001 — the wake hook must never break enqueue
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

    def drain_notifications(
        self, select: Optional[Callable[[Any], bool]] = None
    ) -> list[Any]:
        """Pop the queued results, oldest first.

        ``select`` (optional) keeps a result queued when it returns ``False``:
        the result stays on the bus, in its arrival order, for a later drain
        (the scan holds results until a domain's attack-path discovery is over).
        A ``select`` that raises reads as "drain it", so nothing is held by a
        fault.
        """
        with self._lock:
            if select is None:
                drained = list(self._notifications)
                self._notifications.clear()
                return drained
            drained = []
            kept = []
            for result in self._notifications:
                try:
                    take = bool(select(result))
                except Exception:  # noqa: BLE001 - a faulty selector never holds a result
                    take = True
                (drained if take else kept).append(result)
            self._notifications[:] = kept
            return drained

    # ── session-death guarantee ─────────────────────────────────────────────

    def finalize(self) -> None:
        """Force every still-running job to ``stopped`` and flush.

        Called on graceful OR abrupt exit so the persisted state never shows a
        job wedged in ``running`` after the process is gone.

        The blocking ``runtime.stop()`` join runs OUTSIDE the lock (mirroring
        :meth:`stop`). Holding the lock across the join would deadlock a
        consumer thread that is mid-capture waiting on the same lock, and would
        let that consumer's in-flight ``mark(state="running")`` land AFTER
        finalize — flipping the job back to ``running`` and leaving a ghost
        record that the ``find_active`` guard would then treat as active,
        suppressing a future launch. Stopping the runtime first (the join
        completes → the consumer has terminated, so no late ``mark`` can fire)
        and stamping ``stopped`` only afterwards closes that window.
        """
        # Phase 1 — under the lock, snapshot the non-terminal jobs + runtimes.
        with self._lock:
            pending = [
                (str(rec.get("id")), self._runtimes.get(str(rec.get("id"))))
                for rec in self._records()
                if str(rec.get("state")) not in _NOT_LIVE_STATES
            ]
        if not pending:
            return
        # Phase 2 — stop each runtime OUTSIDE the lock (the join can block).
        summaries: dict[str, dict[str, Any]] = {}
        for job_id, runtime in pending:
            if runtime is None:
                continue
            try:
                runtime.stop()
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
            try:
                summaries[job_id] = dict(runtime.snapshot())
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        # Phase 3 — re-acquire and stamp ``stopped``; the consumers have now
        # terminated, so no late mark can flip these back to ``running``.
        with self._lock:
            for job_id, _runtime in pending:
                rec = self._find_record(job_id)
                if rec is None:
                    continue
                # The job reached its own terminal state while it was being
                # stopped (a crack ladder reports what it tried and that the
                # stop cut it short): keep that record, which is the truthful
                # one, instead of overwriting it with the live snapshot.
                if str(rec.get("state")) in _TERMINAL_STATES:
                    continue
                if job_id in summaries:
                    rec["result_summary"] = summaries[job_id]
                rec["state"] = "stopped"
                _append_transition(rec, "stopped")
                if not rec.get("finished_at"):
                    rec["finished_at"] = _utc_now_iso()
            self.flush()


def _append_transition(rec: dict[str, Any], state: str) -> None:
    """Append one ``{"state", "at"}`` entry to a record's bounded history."""
    history = rec.get("transitions")
    if not isinstance(history, list):
        history = []
    history.append({"state": str(state), "at": _utc_now_iso()})
    rec["transitions"] = history[-_MAX_TRANSITIONS:]


def get_or_create_registry(shell: Any) -> BackgroundJobRegistry:
    """Return the shell's registry, creating + attaching it on first use.

    Keyed off ``shell.current_workspace_dir`` (falls back to cwd). The registry
    is stored on ``shell._background_jobs`` so all callers in a session share it.
    """
    existing = getattr(shell, "_background_jobs", None)
    if isinstance(existing, BackgroundJobRegistry):
        return existing
    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    registry = BackgroundJobRegistry(str(workspace_dir))
    try:
        shell._background_jobs = registry  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return registry
