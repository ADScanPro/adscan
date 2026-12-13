"""What happens to a finished run's execution workspace, decided once.

A platform scan runs in a hidden ``.run_<logical>_<scanid>`` directory beside
its logical workspace. At the end the worker COPIES it into the logical
workspace and then removes it (``adscan_runner.workspace.discard_execution_workspace``).
Every copy left behind is a second full set of the engagement: its logs, the
change ledger, and any certificate with its private key.

Until 15.0.2 the removal ran only when the run had been promoted, so every other
terminal path kept its copy forever: a run the licence refused, one that failed,
one stopped or cancelled whose partial promote the downgrade guard skipped, one
whose worker was killed, and one whose scan row was deleted afterwards. Measured
on a development appliance on 2026-11-18: 23 of them, 143 MB.

The rule, for every path:

* **Promoted** (the logical workspace holds this run's results, or the scan
  completed, which always promotes): removed. Nothing reads it any more.
* **Not promoted, but resumable**: kept for :data:`RESUMABLE_RUN_RETENTION_DAYS`
  after the run ended, then removed. A resume never reads this directory (it
  seeds a NEW run from the logical workspace), so what the copy serves is the
  stopped scan's own view while it is the only place that run's partial results
  exist. The window bounds that, so a stopped scan nobody resumes does not keep
  a copy of the engagement indefinitely; the scan stays resumable afterwards.
* **Anything else** (failed, refused, cancelled without a checkpoint, already
  resumed, or no scan record at all): removed. It will never be read again.
* **Ended by the platform because its process was lost** (a killed worker, a
  restart; the run directory carries ``PROCESS_LOST_MARKER``): kept for the
  same window, then removed. The run never reached its own end, so nothing
  promoted it and this directory is the only record of what it did on disk.
* **A scan still pending, running or shutting down**: never touched.

Removal itself is still gated on no run using the directory
(:func:`adscan_core.execution_workspace.execution_workspace_is_quiescent`) by
every caller except the worker that just ran the engine, which knows it exited.
A caller with the platform's record passes the scan-liveness verdict
(:func:`adscan_core.scan_liveness.run_process_ended`), never the files' times.

Stdlib only: the worker, the backend and their tests share it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

#: Statuses from which a scan can be resumed (mirrored by the backend's
#: ``resume_state_parser``, which delegates here).
RESUMABLE_FROM_STATUSES = frozenset({"cancelled", "stopped", "failed"})

#: Statuses of a scan whose engine may still be alive. Mirrors the backend's
#: ``ACTIVE_SCAN_STATUSES``; a run of such a scan is never removed.
ACTIVE_SCAN_STATUS_VALUES = frozenset({"pending", "running", "stopping", "cancelling"})

#: How long an un-promoted, resumable run's directory is kept after the run ended.
RESUMABLE_RUN_RETENTION_DAYS = 14

KEEP = "keep"
REMOVE = "remove"

#: Reasons, as recorded in the audit log and the worker log.
REASON_SCAN_ACTIVE = "scan_active"
REASON_PROMOTED = "promoted"
REASON_RESUMABLE = "resumable"
REASON_RESUME_WINDOW_PASSED = "resume_window_passed"
REASON_NEVER_READ_AGAIN = "never_read_again"
REASON_NO_SCAN_RECORD = "no_scan_record"
REASON_PROCESS_LOST = "process_lost"
REASON_PROCESS_LOST_WINDOW_PASSED = "process_lost_window_passed"


def scan_is_resumable(status: Any, resume_state: Optional[Mapping[str, Any]]) -> bool:
    """Whether a scan in ``status`` with ``resume_state`` may be resumed.

    Terminal and interrupted (``cancelled`` / ``stopped`` / ``failed``) AND a
    checkpoint that marks it resumable. The single predicate the resume
    endpoint and the run-directory rule share.
    """
    if not isinstance(resume_state, Mapping) or not resume_state.get("resumable"):
        return False
    value = str(getattr(status, "value", status) or "").strip().lower()
    return value in RESUMABLE_FROM_STATUSES


@dataclass(frozen=True)
class RunDisposition:
    """The decision for one execution workspace, and why."""

    action: str
    reason: str

    @property
    def remove(self) -> bool:
        return self.action == REMOVE


def _as_aware(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is None:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def decide_run_disposition(
    *,
    scan_exists: bool,
    status: Any = None,
    resume_state: Optional[Mapping[str, Any]] = None,
    promoted: bool = False,
    resumed_later: bool = False,
    process_lost: bool = False,
    ended_at: Optional[datetime] = None,
    now: Optional[datetime] = None,
    retention_days: int = RESUMABLE_RUN_RETENTION_DAYS,
) -> RunDisposition:
    """Decide whether one execution workspace is kept or removed.

    Args:
        scan_exists: Whether the platform still has a record of the scan.
        status: The scan's status (enum or string).
        resume_state: The scan's parsed resume checkpoint.
        promoted: Whether this run's results reached the logical workspace.
        resumed_later: Whether a later scan already resumed this one, which
            spends the reason to keep the directory.
        process_lost: Whether the platform ended the scan because its process
            was lost; the directory is then kept for the window as evidence.
        ended_at: When the run ended (the scan's completion time). Unknown
            means the window cannot be measured, so the run is kept.
        now: The current time (injected by tests).
        retention_days: The resume window.
    """
    if not scan_exists:
        return RunDisposition(REMOVE, REASON_NO_SCAN_RECORD)
    value = str(getattr(status, "value", status) or "").strip().lower()
    if value in ACTIVE_SCAN_STATUS_VALUES or not value:
        return RunDisposition(KEEP, REASON_SCAN_ACTIVE)
    if promoted or value == "completed":
        return RunDisposition(REMOVE, REASON_PROMOTED)
    if scan_is_resumable(value, resume_state) and not resumed_later:
        ended = _as_aware(ended_at)
        current = _as_aware(now) or datetime.now(timezone.utc)
        if ended is None or current - ended < timedelta(days=retention_days):
            return RunDisposition(KEEP, REASON_RESUMABLE)
        return RunDisposition(REMOVE, REASON_RESUME_WINDOW_PASSED)
    if process_lost:
        ended = _as_aware(ended_at)
        current = _as_aware(now) or datetime.now(timezone.utc)
        if ended is None or current - ended < timedelta(days=retention_days):
            return RunDisposition(KEEP, REASON_PROCESS_LOST)
        return RunDisposition(REMOVE, REASON_PROCESS_LOST_WINDOW_PASSED)
    return RunDisposition(REMOVE, REASON_NEVER_READ_AGAIN)


__all__ = [
    "ACTIVE_SCAN_STATUS_VALUES",
    "KEEP",
    "REASON_NEVER_READ_AGAIN",
    "REASON_NO_SCAN_RECORD",
    "REASON_PROCESS_LOST",
    "REASON_PROCESS_LOST_WINDOW_PASSED",
    "REASON_PROMOTED",
    "REASON_RESUMABLE",
    "REASON_RESUME_WINDOW_PASSED",
    "REASON_SCAN_ACTIVE",
    "REMOVE",
    "RESUMABLE_FROM_STATUSES",
    "RESUMABLE_RUN_RETENTION_DAYS",
    "RunDisposition",
    "decide_run_disposition",
    "scan_is_resumable",
]
