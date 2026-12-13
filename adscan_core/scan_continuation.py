"""Work that continues after a scan ends: the shared contract, keyed by kind.

A scan the platform runs can leave work that is worth finishing after the
engine process exits. The first kind is password recovery: the cracks still
running when the policy's ``background_crack_wait`` runs out are handed to the
platform worker, which keeps cracking on its own hardware and issues a new
report version when it ends (spec 2026-11-20 section 10). Further kinds plug
into the same mechanism (the Group Policy background verification is the next
one): the engine HANDS OVER at scan end, the worker OWNS the continuation on
its own queue, the platform shows its state and notifies, and the worker's boot
recovery finishes or reverts what a restart interrupted.

This module is the contract every party reads, so they cannot disagree:

* the kind registry (:data:`CONTINUATION_KINDS`): the engine verb that runs a
  kind, what a restart does with it, whether it owns directory changes, whether
  its end issues a new report version, and which notification kinds it produces;
* the state vocabulary a continuation moves through;
* the hand-over manifest the engine writes into the workspace
  (:data:`CONTINUATION_MANIFEST`) and the worker reads after promotion;
* the owner declaration (:data:`CONTINUATION_OWNER_ENV`): only a run whose
  invocation declares a platform owner may hand work over, because a plain
  ``adscan ci`` has nobody to give it to.

Stdlib only: the engine, the Celery worker and the web backend all import it.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Iterable, Mapping

#: The environment variable a platform worker sets in a scan's engine
#: invocation to say it will own continuations after ``adscan ci`` exits. The
#: launcher forwards every ``ADSCAN_*`` variable, so no launcher change is needed.
CONTINUATION_OWNER_ENV = "ADSCAN_SCAN_CONTINUATION_OWNER"
CONTINUATION_OWNER_PLATFORM = "platform"

#: The manifest the engine writes into the workspace at hand-over. It travels
#: with the execution workspace's promotion into the logical one, like every
#: other scan file, so the worker reads it from the logical workspace.
CONTINUATION_MANIFEST = "scan_continuations.json"
MANIFEST_SCHEMA_VERSION = "1.0"

# ── States ───────────────────────────────────────────────────────────────────
#: Written by the engine: handed over, nobody has picked it up yet.
STATE_HANDED_OVER = "handed_over"
#: Worker: waiting on the continuation queue (another continuation is running).
STATE_QUEUED = "queued"
STATE_RUNNING = "running"
#: Running, but its work is paused while another assessment uses a shared
#: resource (password recovery: the cracking device).
STATE_PAUSED_FOR_SCAN = "paused_for_scan"
#: Ended on its own: every unit of work done.
STATE_FINISHED = "finished"
#: Ended before its work was done: an operator stop, a same-workspace launch,
#: a restart for a kind that does not resume, an engine error, or a run that
#: ended on its own with work left untried. What it reached is recorded, and
#: WHY it ended is the record's ``end_reason`` (never inferred from the state:
#: "stopped" alone would attribute a gap to an operator who did not act).
STATE_STOPPED = "stopped"

CONTINUATION_STATES: tuple[str, ...] = (
    STATE_HANDED_OVER,
    STATE_QUEUED,
    STATE_RUNNING,
    STATE_PAUSED_FOR_SCAN,
    STATE_FINISHED,
    STATE_STOPPED,
)
TERMINAL_STATES: frozenset[str] = frozenset({STATE_FINISHED, STATE_STOPPED})
#: Not yet ended: what the platform shows as "still running" and what the boot
#: recovery and a same-workspace launch must deal with.
OPEN_STATES: frozenset[str] = frozenset(
    {STATE_HANDED_OVER, STATE_QUEUED, STATE_RUNNING, STATE_PAUSED_FOR_SCAN}
)

# ── End reasons (why a STOPPED continuation ended) ─────────────────────────
#: A person stopped it from the console (or the platform's stop request).
END_REASON_OPERATOR_STOP = "operator_stop"
#: A new assessment of the same workspace started and replaced it.
END_REASON_SAME_WORKSPACE_LAUNCH = "same_workspace_launch"
#: The engine failed, or never started.
END_REASON_ENGINE_ERROR = "engine_error"
#: Recorded by the ENGINE: nobody stopped it, but it ended with work left
#: untried (password recovery: a tier the cracker could not run, a hash list no
#: longer in the workspace). A declared coverage gap, never an operator stop.
END_REASON_ENDED_EARLY = "ended_early"
#: Recorded by the ENGINE when the password recovery service took the work
#: over (spec 2026-12-09 section 10): the accounts continue there, as jobs of
#: the workspace's recovery store. Not a stop and not a gap.
END_REASON_CONTINUED_BY_SERVICE = "continued_by_service"

END_REASONS: frozenset[str] = frozenset(
    {
        END_REASON_OPERATOR_STOP,
        END_REASON_SAME_WORKSPACE_LAUNCH,
        END_REASON_ENGINE_ERROR,
        END_REASON_ENDED_EARLY,
        END_REASON_CONTINUED_BY_SERVICE,
    }
)

# ── Boot recovery policies ───────────────────────────────────────────────────
#: Re-queue it: the work is resumable (password recovery: the jobs stay handed
#: over and the next run continues from the next tier).
BOOT_RESUME = "resume"
#: Finish what can be confirmed, otherwise revert the directory changes the
#: continuation owns (its write-ahead ledger entries), then end it. For a kind
#: that leaves something planted in the client's directory while it waits.
BOOT_FINISH_OR_REVERT = "finish_or_revert"
BOOT_POLICIES: frozenset[str] = frozenset({BOOT_RESUME, BOOT_FINISH_OR_REVERT})


@dataclass(frozen=True)
class ContinuationKind:
    """One kind of post-scan continuation.

    Attributes:
        kind: The token stored on every record (``password_recovery``).
        label: Client-facing name ("Password recovery").
        engine_verb: The ``adscan execute`` verb the worker runs for it.
        boot_policy: What the worker's boot recovery does with an open
            continuation of this kind (:data:`BOOT_POLICIES`).
        owns_environment_changes: Whether it holds directory changes it must
            revert (write-ahead ledger entries in the workspace). A kind that
            does may never be dropped silently: a stop or a restart reverts.
        issues_report_version: Whether its end produces a new deliverable
            version when the original scan produced a report.
        notification_kinds: ``{"started"|"finished"|"stopped": kind}`` the
            platform's notification catalogue produces for it.
        unit: The plural noun its progress counts ("accounts").
        paused_phrase: How a pause reads after "paused " ("while another
            assessment cracks passwords").
        ended_early_phrase: How an end with work left untried reads after the
            label ("ended before every wordlist tier ran").
    """

    kind: str
    label: str
    engine_verb: str
    boot_policy: str
    owns_environment_changes: bool
    issues_report_version: bool
    notification_kinds: Mapping[str, str] = field(default_factory=dict)
    unit: str = "items"
    paused_phrase: str = "while another assessment runs"
    ended_early_phrase: str = "ended before all its work was done"


PASSWORD_RECOVERY = "password_recovery"

CONTINUATION_KINDS: dict[str, ContinuationKind] = {
    PASSWORD_RECOVERY: ContinuationKind(
        kind=PASSWORD_RECOVERY,
        label="Password recovery",
        engine_verb="recover_passwords",
        boot_policy=BOOT_RESUME,
        owns_environment_changes=False,
        issues_report_version=True,
        notification_kinds={
            "started": "password_recovery.started",
            "finished": "password_recovery.finished",
            "stopped": "password_recovery.stopped",
        },
        unit="accounts",
        paused_phrase="while another assessment cracks passwords",
        ended_early_phrase="ended before every wordlist tier ran",
    ),
}


def end_phrase(kind: str, state: str, end_reason: Any = None) -> str:
    """How a terminal continuation's end reads after its label. The ONE wording.

    The CLI line, the console's status line, the notification title and the
    report note all read it, so a continuation that ended on its own with work
    left is never worded as a stop, and an operator stop never as a failure.
    ``""`` for an open state.
    """
    spec = continuation_kind(kind)
    reason = str(end_reason or "")
    if state == STATE_FINISHED:
        return "finished"
    if state != STATE_STOPPED:
        return ""
    if reason == END_REASON_ENDED_EARLY:
        return spec.ended_early_phrase if spec else "ended before all its work was done"
    if reason == END_REASON_ENGINE_ERROR:
        return "ended with an error"
    if reason == END_REASON_CONTINUED_BY_SERVICE:
        return "continues in the password recovery service"
    if reason == END_REASON_SAME_WORKSPACE_LAUNCH:
        return "stopped when a new assessment of this workspace started"
    return "stopped"


def stop_request_key(continuation_id: str) -> str:
    """The Redis key a stop request for one continuation is written under.

    Shared by the console (which sets it) and the worker (which reads it, asks
    the engine to stop through the workspace's control file, and clears it).
    """
    return f"adscan:continuation:{canonical_continuation_id(continuation_id)}:stop"


def yield_request_key(continuation_id: str) -> str:
    """The Redis key a kit's "yield the workspace" request is written under.

    Set by the worker when a report a person asked for finds this continuation
    holding the workspace (spec 2026-12-09 section 16: kits are never queued
    behind password recovery). Unlike a stop, a yield ends nothing: the engine
    stops its cracks, leaves the hand-over parked and the "continues" coverage
    in place, and the worker queues the continuation again after the kit.
    """
    return f"adscan:continuation:{canonical_continuation_id(continuation_id)}:yield"


#: The file the worker writes into the workspace so the engine tells a yield
#: from a stop (the control file carries only "stop the current step").
YIELD_MARKER_PREFIX = ".continuation_yield_"


def yield_marker_path(workspace_dir: str | os.PathLike[str], continuation_id: str) -> str:
    return os.path.join(
        os.fspath(workspace_dir), YIELD_MARKER_PREFIX + canonical_continuation_id(continuation_id)
    )


def request_yield(workspace_dir: str | os.PathLike[str], continuation_id: str) -> bool:
    """Write the yield marker for one continuation. Never raises."""
    try:
        path = yield_marker_path(workspace_dir, continuation_id)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(_utc_now_iso())
        return True
    except OSError:
        return False


def yield_requested(workspace_dir: str | os.PathLike[str], continuation_id: str) -> bool:
    """Whether the worker asked this continuation to yield the workspace."""
    return os.path.exists(yield_marker_path(workspace_dir, continuation_id))


def clear_yield(workspace_dir: str | os.PathLike[str], continuation_id: str) -> None:
    """Remove the yield marker. Never raises."""
    try:
        os.unlink(yield_marker_path(workspace_dir, continuation_id))
    except OSError:
        pass


def canonical_continuation_id(continuation_id: Any) -> str:
    """One spelling of a continuation id, whoever holds it.

    The console holds the row's ``uuid.UUID`` (``str()`` gives the hyphenated
    form) while the worker's task argument and the manifest carry the 32-hex
    form. Keyed on either spelling, a stop the console wrote under one was
    never read under the other, so "Stop password recovery" was lost
    (2026-12-01). Every key derived from an id goes through this. A value that
    is not a UUID is returned stripped, unchanged.
    """
    text = str(continuation_id or "").strip()
    try:
        return uuid.UUID(text).hex
    except (ValueError, AttributeError, TypeError):
        return text


def continuation_kind(kind: str) -> ContinuationKind | None:
    """The registered kind for ``kind`` (``None`` for an unknown token)."""
    return CONTINUATION_KINDS.get(str(kind or "").strip().lower())


def owner_declared(environ: Mapping[str, str] | None = None) -> bool:
    """Whether this engine run declares a platform owner for continuations."""
    env = os.environ if environ is None else environ
    return str(env.get(CONTINUATION_OWNER_ENV) or "").strip().lower() == CONTINUATION_OWNER_PLATFORM


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def new_continuation_id() -> str:
    return uuid.uuid4().hex


# ── The hand-over manifest ───────────────────────────────────────────────────
def manifest_path(workspace_dir: str | os.PathLike[str]) -> str:
    return os.path.join(os.fspath(workspace_dir), CONTINUATION_MANIFEST)


def read_manifest(workspace_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """The manifest, or an empty one. Never raises on a missing or corrupt file."""
    path = manifest_path(workspace_dir)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {"schema_version": MANIFEST_SCHEMA_VERSION, "continuations": []}
    if not isinstance(data, dict) or not isinstance(data.get("continuations"), list):
        return {"schema_version": MANIFEST_SCHEMA_VERSION, "continuations": []}
    data["continuations"] = [c for c in data["continuations"] if isinstance(c, dict)]
    return data


def _write_manifest(workspace_dir: str | os.PathLike[str], data: Mapping[str, Any]) -> None:
    path = manifest_path(workspace_dir)
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".scan_continuations.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(data), handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def record_handover(
    workspace_dir: str | os.PathLike[str],
    *,
    kind: str,
    job_ids: Iterable[str],
    summary: Mapping[str, Any] | None = None,
    ledger_entry_ids: Iterable[str] = (),
    detail: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one handed-over continuation to the manifest and return it.

    ``job_ids`` are the background-job records it continues; ``ledger_entry_ids``
    the write-ahead change-ledger entries it owns (a kind with
    ``owns_environment_changes``; empty for password recovery). Raises
    ``ValueError`` for an unregistered kind.
    """
    spec = continuation_kind(kind)
    if spec is None:
        raise ValueError(f"unknown continuation kind {kind!r}")
    entry = {
        "id": new_continuation_id(),
        "kind": spec.kind,
        "state": STATE_HANDED_OVER,
        "handed_over_at": _utc_now_iso(),
        "job_ids": [str(j) for j in job_ids if str(j)],
        "ledger_entry_ids": [str(e) for e in ledger_entry_ids if str(e)],
        "summary": dict(summary or {}),
        "detail": dict(detail or {}),
    }
    data = read_manifest(workspace_dir)
    data["schema_version"] = MANIFEST_SCHEMA_VERSION
    data["continuations"].append(entry)
    _write_manifest(workspace_dir, data)
    return entry


def open_continuations(
    workspace_dir: str | os.PathLike[str], *, kind: str | None = None
) -> list[dict[str, Any]]:
    """The manifest entries that have not ended (optionally of one kind)."""
    return [
        entry
        for entry in read_manifest(workspace_dir)["continuations"]
        if str(entry.get("state")) in OPEN_STATES
        and (kind is None or str(entry.get("kind")) == kind)
    ]


def update_continuation(
    workspace_dir: str | os.PathLike[str],
    continuation_id: str,
    *,
    state: str | None = None,
    summary: Mapping[str, Any] | None = None,
    end_reason: str | None = None,
) -> dict[str, Any] | None:
    """Move one manifest entry to ``state`` and/or merge ``summary`` into it.

    ``end_reason`` (:data:`END_REASONS`) records why a terminal entry ended.
    A terminal entry never moves back to an open state. Returns the updated
    entry, or ``None`` when no entry has that id.
    """
    if state is not None and state not in CONTINUATION_STATES:
        raise ValueError(f"unknown continuation state {state!r}")
    if end_reason is not None and end_reason not in END_REASONS:
        raise ValueError(f"unknown continuation end reason {end_reason!r}")
    data = read_manifest(workspace_dir)
    for entry in data["continuations"]:
        if str(entry.get("id")) != str(continuation_id):
            continue
        current = str(entry.get("state") or "")
        if state is not None and not (current in TERMINAL_STATES and state not in TERMINAL_STATES):
            if state != current:
                entry["state"] = state
                entry[f"{state}_at"] = _utc_now_iso()
        if end_reason is not None:
            entry["end_reason"] = end_reason
        if summary:
            merged = dict(entry.get("summary") or {})
            merged.update(dict(summary))
            entry["summary"] = merged
        _write_manifest(workspace_dir, data)
        return entry
    return None


__all__ = (
    "BOOT_FINISH_OR_REVERT",
    "END_REASONS",
    "END_REASON_ENDED_EARLY",
    "END_REASON_CONTINUED_BY_SERVICE",
    "END_REASON_ENGINE_ERROR",
    "END_REASON_OPERATOR_STOP",
    "END_REASON_SAME_WORKSPACE_LAUNCH",
    "end_phrase",
    "BOOT_POLICIES",
    "BOOT_RESUME",
    "CONTINUATION_KINDS",
    "CONTINUATION_MANIFEST",
    "CONTINUATION_OWNER_ENV",
    "CONTINUATION_OWNER_PLATFORM",
    "CONTINUATION_STATES",
    "ContinuationKind",
    "MANIFEST_SCHEMA_VERSION",
    "OPEN_STATES",
    "PASSWORD_RECOVERY",
    "STATE_FINISHED",
    "STATE_HANDED_OVER",
    "STATE_PAUSED_FOR_SCAN",
    "STATE_QUEUED",
    "STATE_RUNNING",
    "STATE_STOPPED",
    "TERMINAL_STATES",
    "continuation_kind",
    "manifest_path",
    "new_continuation_id",
    "open_continuations",
    "owner_declared",
    "read_manifest",
    "record_handover",
    "stop_request_key",
    "canonical_continuation_id",
    "YIELD_MARKER_PREFIX",
    "clear_yield",
    "request_yield",
    "update_continuation",
    "yield_marker_path",
    "yield_request_key",
    "yield_requested",
)
