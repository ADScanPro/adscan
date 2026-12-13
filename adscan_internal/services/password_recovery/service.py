"""The password recovery service: one long-lived process per machine (spec sections 5.1, 5.4, 6, 7).

``adscan recover --serve`` runs this loop. It owns the cracking device for long
work: it reads every workspace's job store, picks the next pass by the order of
spec 5.4, runs it for one quantum through the same crack code a scan uses
(``recover._batches`` / ``_batch_file`` and the one launch seam
``enqueue_cracking_job``), and stops it at the quantum's end so the next pick
can be another workspace. hashcat resumes the pass from the ledger at the next
quantum, so a quantum only bounds fairness, never what is tried.

Results reach the workspace through the one write-back path: the cracking job
writes each recovery to the outbox before the bus, and a quantum that holds the
workspace's engagement history (a NON-BLOCKING claim, spec 6) drains them
through the shell's drain, which applies them with ``apply_crack_outcome`` and
settles the jobs. A quantum that cannot take it (a scan of the workspace runs)
settles only the job files from the bus results (store progress, no lock
needed) and leaves the recoveries in the outbox, which that scan's drain or a
later quantum applies.

Restart safety (7.1): nothing lives only in memory. At start every job left
``running`` or ``paused`` returns to ``queued``; its batch file keeps its name,
so the pot beside it gives back at the next run whatever a dead process had
found but not yet written to the outbox. Stop (7.2): ``control.json`` is read
every poll, the crack is stopped gracefully and the jobs end ``stopped``.
Failure (7.3): a cracker error is retried once at the next quantum, the second
ends the job ``stopped`` with ``cracker_error`` (``results._settle_job``); a
workspace that cannot be opened is skipped and named in its ``service.json``.

The machine lock (``~/.adscan/state/password-recovery.lock``) holds a pid and no
client data; a second service exits, and ``adscan recover -w`` refuses while it
is held. The service never prints at prompts and installs no SIGINT handler: a
SIGTERM (systemd, the compose supervisor) sets the stop event.
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from adscan_core import password_recovery_store as prs
from adscan_core import telemetry
from adscan_core.engagement_history_lock import (
    HOLDER_PASSWORD_RECOVERY,
    EngagementHistoryBusy,
    claim_engagement_history,
    engagement_history_holder,
)
from adscan_core.rich_output import print_error, print_exception, print_info, print_info_debug
from adscan_internal.services.password_recovery import recover as runner
from adscan_internal.services.password_recovery.routing import OWNER_ENV

#: One pass quantum (spec 5.4): the bound on how long one batch holds the device.
QUANTUM_SECONDS = 600
#: How long the service sleeps when no job is runnable.
IDLE_SECONDS = 30
#: How long a stopped crack may take to flush its pot and end.
STOP_GRACE_SECONDS = 120
#: Fairness window: service time older than this no longer counts.
FAIRNESS_WINDOW_SECONDS = 3600
POLL_SECONDS = 3.0
#: A workspace that could not be opened (no sealing ring) is tried again after this.
SKIP_RETRY_SECONDS = 900
LOCK_FILENAME = "password-recovery.lock"
SERVICE_FILENAME = "service.json"
SERVICE_SCHEMA = "adscan.password_recovery_service/1"

_TIER0 = frozenset({"tier0_direct", "tier0_escalation_capable"})
_CRACKING_KIND = "cracking"
#: Cheapest pass first within a workspace (spec 5.4 step 4). A static order by
#: hash cost: NT is one MD4, AS-REP and Kerberoast RC4 one RC4-HMAC per
#: candidate, the AES etypes thousands of PBKDF2 rounds. The calibration's
#: measured rate would refine this; the order is the same on every device.
_MODE_COST: dict[str, int] = {"1000": 0, "18200": 1, "13100": 1, "19600": 3, "19700": 3, "32100": 3, "32200": 3}
_UNKNOWN_MODE_COST = 2

ShellFactory = Callable[[Path], Any]
Enqueue = Callable[..., Optional[str]]


# ── machine lock ─────────────────────────────────────────────────────────────


def machine_lock_path() -> Path:
    from adscan_core.paths import get_state_dir  # noqa: PLC0415

    return Path(get_state_dir()) / LOCK_FILENAME


def acquire_machine_lock(path: Optional[Path] = None) -> Any:
    """Take the machine lock without waiting. Returns the handle, or ``None`` when held."""
    from adscan_core.pal.filelock import acquire_file_lock  # noqa: PLC0415

    target = Path(path) if path else machine_lock_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    handle = acquire_file_lock(str(target), blocking=False)
    if handle is None:
        return None
    try:
        with open(f"{target}.pid", "w", encoding="utf-8") as pid_file:
            pid_file.write(f"{os.getpid()}\n")
    except OSError:
        pass
    return handle


def release_machine_lock(handle: Any) -> None:
    from adscan_core.pal.filelock import release_file_lock  # noqa: PLC0415

    if handle is not None:
        release_file_lock(handle)


def machine_lock_held(path: Optional[Path] = None) -> bool:
    """Whether a service holds the machine lock (probes without keeping it)."""
    target = Path(path) if path else machine_lock_path()
    if not target.exists():
        return False
    handle = acquire_machine_lock(target)
    if handle is None:
        return True
    release_machine_lock(handle)
    return False


# ── what to run ─────────────────────────────────────────────────────────────


@dataclass
class Candidate:
    """One batch the service could run next, with what orders it."""

    root: Path
    batch: Any
    scan_running: bool
    tier0: bool

    @property
    def workspace(self) -> str:
        return self.root.name

    @property
    def keys(self) -> list[str]:
        return [str(job["key"]) for job in self.batch.jobs]


def workspace_roots(workspaces_dir: str | os.PathLike[str]) -> list[Path]:
    """Logical workspaces that have a job store (an execution ``.run_*`` never does)."""
    base = Path(workspaces_dir)
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return []
    return [
        entry
        for entry in entries
        if entry.is_dir() and not entry.name.startswith(".") and (entry / prs.STORE_DIRNAME / "jobs").is_dir()
    ]


def reset_interrupted(store: prs.RecoveryStore) -> int:
    """Jobs a dead process left ``running`` or ``paused`` go back to ``queued`` (7.1)."""
    count = 0
    for job in store.open_jobs():
        if job.get("state") in (prs.STATE_RUNNING, prs.STATE_PAUSED):
            store.update_job(job["key"], state=prs.STATE_QUEUED)
            count += 1
    return count


def _settle_requested_stops(store: prs.RecoveryStore, jobs: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    runnable = []
    for job in jobs:
        if store.stop_requested(job["key"]):
            store.update_job(job["key"], state=prs.STATE_STOPPED, stop_reason="stopped_by_person")
            continue
        runnable.append(dict(job))
    return runnable


def scan_running(root: Path) -> bool:
    """Whether another run holds the workspace's engagement history (a scan of it runs)."""
    try:
        holder = engagement_history_holder(root)
    except OSError:
        return False
    if holder is None:
        return False
    return str(holder.get("holder") or "") != HOLDER_PASSWORD_RECOVERY


def candidates(roots: Iterable[Path]) -> list[Candidate]:
    """Every runnable batch across the workspaces. A person's stop is settled here."""
    out: list[Candidate] = []
    for root in roots:
        try:
            store = prs.RecoveryStore(root)
            jobs = _settle_requested_stops(store, store.open_jobs())
            if not jobs:
                continue
            busy = scan_running(root)
            for batch in runner._batches(jobs, ""):  # pylint: disable=protected-access
                tier0 = any(str(j.get("privilege_tier") or "") in _TIER0 for j in batch.jobs)
                out.append(Candidate(root=root, batch=batch, scan_running=busy, tier0=tier0))
        except Exception as exc:  # noqa: BLE001 - one unreadable store never stops the others
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return out


def choose(cands: Iterable[Candidate], service_time: Mapping[str, float]) -> Optional[Candidate]:
    """The next batch, by the order of spec 5.4 (a fresh decision every quantum)."""

    def order(c: Candidate) -> tuple:
        return (
            0 if c.scan_running else 1,
            0 if c.tier0 else 1,
            float(service_time.get(c.workspace, 0.0)),
            _MODE_COST.get(str(c.batch.mode), _UNKNOWN_MODE_COST),
            c.workspace,
            str(c.batch.domain),
            str(c.batch.mode),
        )

    ranked = sorted(cands, key=order)
    return ranked[0] if ranked else None


@dataclass
class ServiceClock:
    """Service time per workspace over the fairness window (monotonic)."""

    window: float = FAIRNESS_WINDOW_SECONDS
    clock: Callable[[], float] = time.monotonic
    _spans: dict[str, deque] = field(default_factory=lambda: defaultdict(deque))

    def add(self, workspace: str, seconds: float) -> None:
        self._spans[workspace].append((self.clock(), max(0.0, float(seconds))))

    def recent(self) -> dict[str, float]:
        horizon = self.clock() - self.window
        totals: dict[str, float] = {}
        for workspace, spans in self._spans.items():
            while spans and spans[0][0] < horizon:
                spans.popleft()
            totals[workspace] = sum(seconds for _at, seconds in spans)
        return totals


# ── per-workspace status (no secret; names nothing outside its workspace) ──────


def _service_file(root: Path) -> Path:
    return root / prs.STORE_DIRNAME / SERVICE_FILENAME


def _read_service_status(root: Path) -> dict[str, Any]:
    try:
        with open(_service_file(root), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_service_status(root: Path, **fields: Any) -> None:
    status = _read_service_status(root)
    status.update(fields)
    status["schema"] = SERVICE_SCHEMA
    status["updated_at"] = prs._now()  # pylint: disable=protected-access
    path = _service_file(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(status, handle, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


# ── one quantum ─────────────────────────────────────────────────────────────


@dataclass
class QuantumOutcome:
    """What one quantum did."""

    elapsed: float = 0.0
    launched: bool = False
    applied: bool = False
    stopped_by_person: bool = False
    skipped_reason: str = ""


def _try_claim(root: Path) -> Any:
    try:
        return claim_engagement_history(root, holder=HOLDER_PASSWORD_RECOVERY, wait_seconds=0)
    except EngagementHistoryBusy:
        return None


def _registry(shell: Any) -> Any:
    from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
        get_or_create_registry,
    )

    return get_or_create_registry(shell)


def _settle_without_applying(shell: Any, registry: Any, job_id: str) -> None:
    """Settle the job files from this crack's bus results; leave the recoveries in the outbox."""
    from adscan_internal.services.password_recovery.results import (  # noqa: PLC0415
        settle_store_from_results,
    )

    taken = registry.drain_notifications(
        select=lambda r: getattr(r, "kind", "") == _CRACKING_KIND and str(getattr(r, "job_id", "")) == job_id
    )
    settle_store_from_results(shell, taken)


def run_quantum(
    candidate: Candidate,
    *,
    make_shell: ShellFactory,
    enqueue: Optional[Enqueue] = None,
    quantum_seconds: float = QUANTUM_SECONDS,
    stop_event: Optional[threading.Event] = None,
    poll_seconds: float = POLL_SECONDS,
    stop_grace_seconds: float = STOP_GRACE_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> QuantumOutcome:
    """Run one batch for at most one quantum. Never raises."""
    from adscan_internal.services.password_recovery import migration  # noqa: PLC0415

    stop_event = stop_event or threading.Event()
    outcome = QuantumOutcome()
    root = candidate.root
    store = prs.RecoveryStore(root)
    started = clock()
    claim = _try_claim(root)
    try:
        try:
            shell = make_shell(root)
        except Exception as exc:  # noqa: BLE001 - a workspace that cannot be opened is skipped, not cracked
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            outcome.skipped_reason = "workspace_unavailable"
            _write_service_status(root, skipped_reason=outcome.skipped_reason)
            return outcome
        if claim is not None:
            migration.migrate_continuations(shell)
        jobs = [store.read_job(k) for k in candidate.keys]
        jobs = [j for j in jobs if j and j.get("state") in prs.OPEN_STATES and not store.stop_requested(j["key"])]
        if not jobs:
            return outcome
        batch = runner._Batch(  # pylint: disable=protected-access
            candidate.batch.domain, candidate.batch.mode, candidate.batch.capture_origin, candidate.batch.effort, jobs
        )
        keys = [j["key"] for j in jobs]
        runner._adopt_subscriber(shell, jobs)  # pylint: disable=protected-access
        hash_file = runner._batch_file(store, batch)  # pylint: disable=protected-access
        launch = enqueue or runner._default_enqueue()  # pylint: disable=protected-access
        job_id = launch(
            shell,
            domain=batch.domain,
            user=str(jobs[0].get("account") or ""),
            mode=batch.mode,
            hash_file=hash_file,
            effort=batch.effort or None,
            capture_origin=batch.capture_origin or None,
        )
        if not job_id:
            return outcome
        outcome.launched = True
        for key in keys:
            store.update_job(key, state=prs.STATE_RUNNING, last_started_at=prs._now())  # pylint: disable=protected-access
        registry = _registry(shell)
        while not registry.is_terminal(job_id):
            if clock() - started >= quantum_seconds or stop_event.is_set():
                break
            if any(store.stop_requested(k) for k in keys):
                outcome.stopped_by_person = True
                break
            if claim is not None:
                runner._drain(shell)  # pylint: disable=protected-access
            stop_event.wait(poll_seconds)
        if not registry.is_terminal(job_id):
            registry.stop(job_id)
            deadline = clock() + stop_grace_seconds
            while not registry.is_terminal(job_id) and clock() < deadline:
                stop_event.wait(min(poll_seconds, 1.0))
        if claim is not None:
            runner._drain(shell)  # pylint: disable=protected-access
            outcome.applied = True
        else:
            _settle_without_applying(shell, registry, job_id)
        for key in keys:
            job = store.read_job(key) or {}
            if job.get("state") != prs.STATE_RUNNING:
                continue
            if store.stop_requested(key):
                store.update_job(key, state=prs.STATE_STOPPED, stop_reason="stopped_by_person")
            else:
                # Cut by the quantum or the service's stop: the next quantum resumes it.
                store.update_job(key, state=prs.STATE_QUEUED, last_cut_short_at=prs._now())  # pylint: disable=protected-access
        status: dict[str, Any] = {
            "skipped_reason": "",
            "last_quantum_at": prs._now(),  # pylint: disable=protected-access
            "pending_apply": not outcome.applied,
            # The report's recovery boundary is written only by the history's
            # holder; without it the idle loop writes it later (apply_pending).
            "coverage_stale": not outcome.applied,
        }
        if outcome.applied:
            _declare_coverage(shell)
            # Read by the platform to re-ingest and issue the next report version.
            status["applied_seq"] = int(_read_service_status(root).get("applied_seq") or 0) + 1
        _write_service_status(root, **status)
        return outcome
    except Exception as exc:  # noqa: BLE001 - the jobs stay in the store for the next quantum
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return outcome
    finally:
        if claim is not None:
            claim.release()
        outcome.elapsed = max(0.0, clock() - started)


def _declare_coverage(shell: Any) -> None:
    """Write the report's password recovery boundary from the store (the history is held)."""
    from adscan_internal.services.password_recovery.coverage import (  # noqa: PLC0415
        declare_store_coverage,
    )

    declare_store_coverage(shell)


def apply_pending(root: Path, make_shell: ShellFactory) -> bool:
    """Apply a workspace's outbox when nothing is left to crack but results wait (spec 5.5)."""
    claim = _try_claim(root)
    if claim is None:
        return False
    try:
        shell = make_shell(root)
        runner._drain(shell)  # pylint: disable=protected-access
        _declare_coverage(shell)
        _write_service_status(
            root,
            pending_apply=False,
            coverage_stale=False,
            applied_seq=int(_read_service_status(root).get("applied_seq") or 0) + 1,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False
    finally:
        claim.release()


def migrate_workspaces(workspaces_dir: str | os.PathLike[str], make_shell: ShellFactory) -> list[str]:
    """Move every workspace's open password-recovery continuation into its store (spec 10).

    Run at start: a workspace scanned before the service has no job store yet,
    so the scheduler would never see it. A workspace whose history another run
    holds is left for the next start or for its first quantum. Returns the
    names migrated.
    """
    from adscan_internal.services.password_recovery import migration  # noqa: PLC0415

    done: list[str] = []
    try:
        entries = sorted(Path(workspaces_dir).iterdir())
    except OSError:
        return done
    for root in entries:
        if not root.is_dir() or root.name.startswith(".") or not migration.has_open_continuation(root):
            continue
        claim = _try_claim(root)
        if claim is None:
            continue
        try:
            if migration.migrate_continuations(make_shell(root)):
                done.append(root.name)
        except Exception as exc:  # noqa: BLE001 - left for the next start
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        finally:
            claim.release()
    return done


def _awaiting_apply(roots: Iterable[Path]) -> list[Path]:
    """Workspaces whose outbox, or whose report boundary, waits for the history.

    Only those a quantum marked ``pending_apply`` (or that never had a
    quantum): an entry that fails to apply is retried by the next quantum, not
    by every idle tick. A quantum that settled jobs without the history also
    marks ``coverage_stale``: the report's recovery boundary is written once the
    history is free, even when nothing was recovered.
    """
    out = []
    for root in roots:
        status = _read_service_status(root)
        if not bool(status.get("pending_apply", True)):
            continue
        waiting = any(prs.RecoveryStore(root).iter_results()) or bool(status.get("coverage_stale"))
        if waiting and not scan_running(root):
            out.append(root)
    return out


# ── the loop ────────────────────────────────────────────────────────────────


def _install_sigterm(stop_event: threading.Event) -> None:
    if threading.current_thread() is not threading.main_thread():
        return
    try:
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    except (ValueError, OSError):
        pass


def serve(
    *,
    workspaces_dir: str | os.PathLike[str],
    make_shell: ShellFactory,
    enqueue: Optional[Enqueue] = None,
    calibrate: Optional[Callable[[threading.Event], None]] = None,
    quantum_seconds: float = QUANTUM_SECONDS,
    idle_seconds: float = IDLE_SECONDS,
    stop_event: Optional[threading.Event] = None,
    max_quanta: Optional[int] = None,
    lock_path: Optional[Path] = None,
) -> int:
    """Run the service until stopped. Returns 0, or 2 when another service holds the machine."""
    # This process IS the executor: its enqueue must launch cracks, not record jobs.
    os.environ.pop(OWNER_ENV, None)
    stop_event = stop_event or threading.Event()
    lock = acquire_machine_lock(lock_path)
    if lock is None:
        print_error("Another password recovery service already runs on this machine.")
        return 2
    _install_sigterm(stop_event)
    try:
        migrated = migrate_workspaces(workspaces_dir, make_shell)
        if migrated:
            print_info_debug(f"password-recovery-service: {len(migrated)} workspace(s) migrated")
        for root in workspace_roots(workspaces_dir):
            moved = reset_interrupted(prs.RecoveryStore(root))
            _write_service_status(root, skipped_reason="")
            if moved:
                print_info_debug(f"password-recovery-service: {moved} interrupted job(s) re-queued")
        print_info("The password recovery service is running.")
        fairness = ServiceClock()
        skipped_until: dict[str, float] = {}
        quanta = 0
        while not stop_event.is_set():
            now = time.monotonic()
            roots = [r for r in workspace_roots(workspaces_dir) if skipped_until.get(r.name, 0.0) <= now]
            pick = choose(candidates(roots), fairness.recent())
            if pick is None:
                for root in _awaiting_apply(roots):
                    apply_pending(root, make_shell)
                if calibrate is not None:
                    calibrate(stop_event)
                stop_event.wait(idle_seconds)
                if max_quanta is not None and quanta >= max_quanta:
                    break
                continue
            result = run_quantum(
                pick, make_shell=make_shell, enqueue=enqueue, quantum_seconds=quantum_seconds, stop_event=stop_event
            )
            fairness.add(pick.workspace, result.elapsed)
            if result.skipped_reason:
                # Named in its service.json; tried again after the retry delay.
                skipped_until[pick.workspace] = time.monotonic() + SKIP_RETRY_SECONDS
            quanta += 1
            if max_quanta is not None and quanta >= max_quanta:
                break
        return 0
    finally:
        release_machine_lock(lock)


__all__ = [
    "Candidate",
    "IDLE_SECONDS",
    "QUANTUM_SECONDS",
    "QuantumOutcome",
    "ServiceClock",
    "acquire_machine_lock",
    "apply_pending",
    "candidates",
    "choose",
    "machine_lock_held",
    "machine_lock_path",
    "migrate_workspaces",
    "release_machine_lock",
    "reset_interrupted",
    "run_quantum",
    "scan_running",
    "serve",
    "workspace_roots",
]
