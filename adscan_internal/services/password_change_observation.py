"""Observe a password change through ``pwdLastSet``, without signing in.

Some steps plant a change that resets an account's password LATER, when an event
outside ADscan happens (a staged logon script runs at the victim's next logon).
Confirming it by signing in with the new password until it works is wrong twice
over: every attempt before the reset is a real failed sign-in on a real account
(it counts toward lockout, fine-grained password policies included), and the
lockout guard never re-sends a secret the domain already rejected, so after the
first early attempt every later one is withheld and the reset is never seen.

The directory already says when a password changed: ``pwdLastSet``. This module
is the wait built on it:

1. the caller records the account's ``pwdLastSet`` right before planting the change;
2. :func:`watch_for_password_change` re-reads it at a gentle interval. It sends
   no sign-in, so it costs no failed logon and depends on no lockout threshold;
3. once the value is later than the recorded one, the caller signs in ONCE with
   the new password through the normal guarded path. That one sign-in is the
   proof; a refusal means something else changed the password.

Both values are the domain controller's own clock, so the comparison never
depends on the scanning host's clock (which ADscan may step mid-scan).

The watch function takes its reader and its sleep as callables and has no
sign-in in reach by construction (locked by a structural test).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

#: Seconds between 1601-01-01 and 1970-01-01 (FILETIME epoch to Unix epoch).
_FILETIME_EPOCH_OFFSET_SECONDS = 11_644_473_600

WATCH_CHANGED = "changed"
WATCH_NOT_OBSERVED = "not_observed"
WATCH_STOPPED = "stopped"
WATCH_UNREADABLE = "unreadable"

#: Consecutive failed reads after which the wait is declared unreadable.
MAX_CONSECUTIVE_READ_FAILURES = 3


@dataclass(frozen=True)
class PwdLastSetReading:
    """One read of an account's ``pwdLastSet``.

    ``ok`` is False when the directory could not be read or returned no value;
    ``raw`` is the value as the directory returned it.
    """

    ok: bool
    raw: str = ""
    error: str = ""

    @property
    def moment(self) -> float | None:
        """The value as Unix seconds in the domain controller's clock, if parseable."""
        return parse_pwd_last_set(self.raw) if self.ok else None


def parse_pwd_last_set(raw: object) -> float | None:
    """Parse ``pwdLastSet`` (a FILETIME integer or a rendered date) to Unix seconds.

    ``0`` (password must change at next logon) parses to a moment before any
    real change, so it never reads as "changed after" a real baseline.
    """
    text = str(raw or "").strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        value = int(text)
        if value <= 0:
            return float(-_FILETIME_EPOCH_OFFSET_SECONDS)
        return value / 10_000_000 - _FILETIME_EPOCH_OFFSET_SECONDS
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def password_changed_since(
    baseline: PwdLastSetReading, current: PwdLastSetReading
) -> bool:
    """Whether ``current`` shows a password change later than ``baseline``.

    Both readings must be usable. When both parse, the change must be LATER
    (an administrator setting "must change at next logon" moves the value back,
    which is not the reset the caller is waiting for). When either does not
    parse, a different raw value is taken as the change.
    """
    if not baseline.ok or not current.ok:
        return False
    before, after = baseline.moment, current.moment
    if before is not None and after is not None:
        return after > before
    return current.raw.strip() != baseline.raw.strip()


@dataclass(frozen=True)
class WatchOutcome:
    """How one watch window ended."""

    status: str
    reads: int = 0
    read_failures: int = 0
    last_error: str = ""
    reading: PwdLastSetReading | None = None


def watch_for_password_change(
    *,
    read: Callable[[], PwdLastSetReading],
    baseline: PwdLastSetReading,
    budget_seconds: float,
    interval_seconds: float,
    sleep: Callable[[float], bool],
    monotonic: Callable[[], float] = time.monotonic,
) -> WatchOutcome:
    """Re-read ``pwdLastSet`` until it is later than ``baseline`` or the window ends.

    ``read`` performs one read-only directory lookup. ``sleep`` waits and
    returns False when the operator stopped the wait. No sign-in is sent here:
    the only traffic is the reader's.

    Returns :data:`WATCH_CHANGED` with the reading that showed the change,
    :data:`WATCH_NOT_OBSERVED` when the window elapsed, :data:`WATCH_STOPPED`
    when the operator stopped it, or :data:`WATCH_UNREADABLE` after
    :data:`MAX_CONSECUTIVE_READ_FAILURES` failed reads in a row.
    """
    deadline = monotonic() + max(0.0, float(budget_seconds))
    interval = max(1.0, float(interval_seconds))
    reads = 0
    failures = 0
    consecutive_failures = 0
    last_error = ""
    while True:
        reads += 1
        try:
            reading = read()
        except Exception as exc:  # noqa: BLE001 - a failed read is counted, never fatal
            reading = PwdLastSetReading(ok=False, error=str(exc))
        if reading.ok:
            consecutive_failures = 0
            if password_changed_since(baseline, reading):
                return WatchOutcome(WATCH_CHANGED, reads, failures, last_error, reading)
        else:
            failures += 1
            consecutive_failures += 1
            last_error = reading.error or last_error
            if consecutive_failures >= MAX_CONSECUTIVE_READ_FAILURES:
                return WatchOutcome(WATCH_UNREADABLE, reads, failures, last_error)
        remaining = deadline - monotonic()
        if remaining <= 0:
            return WatchOutcome(WATCH_NOT_OBSERVED, reads, failures, last_error)
        if not sleep(min(interval, max(1.0, remaining))):
            return WatchOutcome(WATCH_STOPPED, reads, failures, last_error)


__all__ = [
    "MAX_CONSECUTIVE_READ_FAILURES",
    "PwdLastSetReading",
    "WATCH_CHANGED",
    "WATCH_NOT_OBSERVED",
    "WATCH_STOPPED",
    "WATCH_UNREADABLE",
    "WatchOutcome",
    "parse_pwd_last_set",
    "password_changed_since",
    "watch_for_password_change",
]
