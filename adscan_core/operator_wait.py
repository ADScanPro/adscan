"""How long the engine sat waiting for a person: the operator-wait clock.

A scan that asks an operator (an attack step to approve, a route to choose, a
local prompt in ``adscan start``) is held while the question is open. That
wait is the operator's time, not the time ADscan needed, so a figure that
measures ADscan's speed (time to domain compromise) subtracts it.

Two seams feed this clock, and nothing else should:

* :func:`adscan_core.output._state.centralized_prompt_active`, which every
  local prompt helper enters (Rich and Questionary);
* the relay of :mod:`adscan_internal.interactive_requests`, which holds the
  engine while a question waits on the platform.

Intervals nest (a relayed question asked from inside a prompt helper counts
once): only the outermost open/close pair records time. Durations are
``time.monotonic()``, so a host clock step for the domain controller never
corrupts them. The record is process-wide and thread-safe; prompts are
serialised, so two waits never overlap in practice.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

__all__ = [
    "operator_waiting",
    "operator_wait_seconds",
    "reset_operator_waits",
]

#: Bound on the remembered intervals. A scan asks tens of questions; the cap
#: only stops an unbounded REPL session from growing the list forever.
_MAX_INTERVALS = 10_000

_LOCK = threading.Lock()
_DEPTH = 0
_OPEN_SINCE: float | None = None
_INTERVALS: list[tuple[float, float]] = []


@contextmanager
def operator_waiting() -> Iterator[None]:
    """Record the enclosed block as time spent waiting for an operator."""
    global _DEPTH, _OPEN_SINCE  # noqa: PLW0603
    with _LOCK:
        _DEPTH += 1
        if _DEPTH == 1:
            _OPEN_SINCE = time.monotonic()
    try:
        yield
    finally:
        with _LOCK:
            _DEPTH = max(0, _DEPTH - 1)
            if _DEPTH == 0 and _OPEN_SINCE is not None:
                _INTERVALS.append((_OPEN_SINCE, time.monotonic()))
                if len(_INTERVALS) > _MAX_INTERVALS:
                    del _INTERVALS[: len(_INTERVALS) - _MAX_INTERVALS]
                _OPEN_SINCE = None


def operator_wait_seconds(since: float, until: float | None = None) -> float:
    """Seconds spent waiting for an operator between two monotonic instants.

    Counts the overlap of every recorded wait with ``[since, until]``,
    including a wait still open (up to ``until``). ``until`` defaults to now.
    """
    end = time.monotonic() if until is None else float(until)
    start = float(since)
    if end <= start:
        return 0.0
    with _LOCK:
        intervals = list(_INTERVALS)
        if _OPEN_SINCE is not None:
            intervals.append((_OPEN_SINCE, end))
    total = 0.0
    for opened, closed in intervals:
        overlap = min(closed, end) - max(opened, start)
        if overlap > 0:
            total += overlap
    return total


def reset_operator_waits() -> None:
    """Forget every recorded wait (tests)."""
    global _DEPTH, _OPEN_SINCE  # noqa: PLW0603
    with _LOCK:
        _DEPTH = 0
        _OPEN_SINCE = None
        _INTERVALS.clear()
