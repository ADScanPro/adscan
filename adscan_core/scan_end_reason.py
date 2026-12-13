"""Why a terminal scan ended: the tokens stored in ``scans.end_reason``.

Shared by the worker (which decides the cause at its terminal write) and the
web backend (which words notifications from it), so neither re-derives the
cause from the prose in ``scans.error_message``. Stdlib only.
"""

from __future__ import annotations

from typing import Optional

__all__ = [
    "END_REASONS",
    "ENGINE_ERROR",
    "EXTERNAL_SIGNAL",
    "LAUNCH_REFUSED",
    "MEMORY_CEILING",
    "OPERATOR_CANCEL",
    "OPERATOR_FINISH",
    "OPERATOR_STOP",
    "PLATFORM_RESTART",
    "WORKER_LOST",
    "failed_end_reason",
    "interrupted_end_reason",
    "validate_end_reason",
]

#: An operator pressed Stop.
OPERATOR_STOP = "operator_stop"
#: An operator pressed Cancel (or cancelled a scan that had not started).
OPERATOR_CANCEL = "operator_cancel"
#: An operator pressed "Finish now": the scan COMPLETED early, the phases left
#: were not run, and the report was delivered with what was found. Stored with
#: status ``completed`` (no new status), so the platform can say who finished it.
OPERATOR_FINISH = "operator_finish"
#: An administrator restarted the platform, which stops running scans.
PLATFORM_RESTART = "platform_restart"
#: The engine's memory sentinel stopped the run (marker or stop record found).
MEMORY_CEILING = "memory_ceiling"
#: The engine ended on a signal nobody on the platform sent.
EXTERNAL_SIGNAL = "external_signal"
#: The worker running the scan disappeared (liveness orphan, reaper).
WORKER_LOST = "worker_lost"
#: The engine exited with an error.
ENGINE_ERROR = "engine_error"
#: The platform refused to launch it before anything reached the domain (a
#: stored credential it could not open, a launch check that failed).
LAUNCH_REFUSED = "launch_refused"

END_REASONS: frozenset[str] = frozenset(
    {
        OPERATOR_STOP,
        OPERATOR_CANCEL,
        OPERATOR_FINISH,
        PLATFORM_RESTART,
        MEMORY_CEILING,
        EXTERNAL_SIGNAL,
        WORKER_LOST,
        ENGINE_ERROR,
        LAUNCH_REFUSED,
    }
)


def validate_end_reason(value: Optional[str]) -> Optional[str]:
    """Return ``value`` when it is a known token (or None); refuse anything else."""
    if value is None:
        return None
    if value not in END_REASONS:
        raise ValueError(f"unknown scan end reason: {value!r}")
    return value


def interrupted_end_reason(
    *,
    terminal_status: str,
    externally_interrupted: bool,
    platform_restart: bool,
) -> str:
    """The cause of a run that was interrupted (status ``stopped`` or ``cancelled``)."""
    if externally_interrupted:
        return EXTERNAL_SIGNAL
    if terminal_status == "cancelled":
        return OPERATOR_CANCEL
    if platform_restart:
        return PLATFORM_RESTART
    return OPERATOR_STOP


def failed_end_reason(*, memory_stopped: bool) -> str:
    """The cause of a run that did not complete and was not interrupted."""
    return MEMORY_CEILING if memory_stopped else ENGINE_ERROR
