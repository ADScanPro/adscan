"""SSOT for serializing concurrent hashcat process launches.

hashcat enforces a single-instance lock keyed on the binary path: a second
hashcat process aborts with ``Already an instance '<path>' running on pid N``.
Two ADscan surfaces can race for it — a REAL crack (the interactive
``cli/cracking`` path or the background ``cracking-job``) and the best-effort
measurements that plan the crack: the benchmark warm-up's ``hashcat -b`` and
the achieved-rate probe's short real attack. A real crack must NEVER fail or be
starved by a disposable measurement.

One slot serializes every hashcat launch so two can never overlap:

* A real crack acquires it BLOCKING via :func:`hashcat_slot` (``block=True``),
  so it always eventually runs and never collides.
* A measurement acquires it NON-BLOCKING via ``hashcat_slot(block=False)`` and
  SKIPS its run when the slot is held, yielding the hardware to the crack.

**Two real cracks are NOT equal, and the asymmetry is declared HERE.** The
"crack beats measurement" rule above was the whole design, and it left the case
that actually stalls a scan: TWO real cracks wanting the one GPU. They are not
interchangeable, because only one of them has anything waiting on it:

* :attr:`CrackPriority.SCAN_FLOW` — the SYNCHRONOUS scan is blocked on it (the
  offline password-recovery step, an interactive or ``adscan ci`` crack). Its
  wait is the client's scan clock, and the scan writes nothing while it waits.
* :attr:`CrackPriority.BACKGROUND` — an OPPORTUNISTIC crack off the scan flow
  (the capture job's harvest). By construction nothing waits on it: it exists
  precisely so a long crack does not hold the scan up.

So a scan-flow crack takes the device ahead of a background one, and a
background crack YIELDS: it does not start a pass while a scan-flow crack is
waiting (:func:`wait_for_scan_flow_clear`) and it stops the pass it is already
running (:func:`should_yield_to_scan_flow`). Both halves read ONE signal,
:func:`scan_flow_crack_pending`, which is published exactly like the demand flag
below and is therefore visible across processes too.

**Why the flow goes first is a measurement, not an argument about invariants.**
On the appliance, scan ``95702b5b`` on 2026-11-19 (UTC): at 18:40:54 the
background capture job started a NetNTLMv2 pass over the 94,003,577-entry corpus
with best64 on 3 of 4 vCPU; at 18:40:57 the scan reached its step after DCSync
and stopped writing; at 19:44:13 that pass ended ``exit_code=1`` after 3798.4 s
having recovered NOTHING, and in the same second the scan's own crack took the
slot and recovered 8 of 25 NT hashes from the replication. About **63 minutes**
of main-flow retention, spent on the pass that returned nothing, ahead of the
pass that finished at once. The lower-value work blocked the higher-value work,
and the higher-value work was also the fast one. (A second capture crack started
11 s later and cost nothing, because the flow was past its crack step by then,
so the retention repeats only when the flow needs the device again.)

It also violated the background-job invariant (a long crack must never block the
scan flow) through the back door of a shared lock, which the subsystem's own
"never print into the flow" rule does not cover.

A background crack that yields is a pass CUT SHORT, never a pass that found
nothing: it reports :data:`DEVICE_YIELDED` so its tier is retried rather than
credited, and a scan-flow crack the bounded wait could not serve reports
:data:`DEVICE_UNAVAILABLE` so the step declares a coverage gap instead of
hanging. Priority never weakens the two guarantees above it: a measurement
still cannot take the device from EITHER kind of real crack, and
:func:`real_crack_pending` is true for both, so the benchmark still yields to a
background crack.

**The slot spans PROCESSES, not just threads.** One machine has one GPU, and
this one routinely runs several ADscan sessions at once, so an in-process mutex
is not the boundary that matters. Measured on 2026-10-09: two achieved-rate
probes of mode 5600 taken while several sessions were active disagreed by 99%
(168 against 336 MH/s), and the effort estimate for that mode landed 43% off
its real time. The same two probes on a quiet GPU agree to within 7.4%. The
probe was sound; it took a slot that was free in ITS process, measured a GPU
somebody else was using, and reported the result as measured. So the slot is
two layers: a process-wide re-entrant mutex, plus an advisory file lock under
the ADscan home that every ADscan process on the box sees (``~/.adscan`` is
bind-mounted into the container at ``/opt/adscan``, so the host launcher and the
containerized runtime share one lock file).

The consequence is the point of the design, not a side effect: a probe loses
the slot MORE often now, skips, and the effort estimate falls back to the
provisional calibration and SAYS it is provisional. Fewer measurements, none of
them taken under contention and quoted as though they were clean.

**Stale holders need no cleanup.** The file lock is advisory and lives on the
open file DESCRIPTION, so the kernel drops it when the holder exits for any
reason, ``SIGKILL`` included. A killed crack therefore frees the GPU for the
next run with nothing to reap, which a lockfile holding a PID could not do.

**Degrade, never fail.** Where no advisory lock can be taken at all (no
platform support, a read-only filesystem, a constrained deploy) the slot falls
back to the in-process mutex alone. Cracking must not become unavailable
because a lock file could not be created.

**Priority signalling (the anti-starvation half).** A plain "skip if held"
non-blocking acquire is NOT enough: ``threading.RLock`` is not fair, so a
benchmark that releases the slot between modes and immediately re-acquires
``block=False`` in a tight loop can keep WINNING the lock against a real crack
that is already blocked in ``block=True`` acquire — starving it across a whole
multi-mode ``hashcat -b`` sweep (minutes). To break that, every ``block=True``
caller (a real crack) registers its DEMAND for the slot for the entire duration
it waits for AND holds it. The benchmark checks :func:`real_crack_pending`
between modes and PAUSES its sweep the moment a real crack wants the hardware —
so the crack gets the GPU within one in-flight ``hashcat -b`` mode, not after
the full sweep. The warm-up resumes (from its persisted partial progress) on a
later scan once no real crack is pending. The real crack is always the priority;
the measurement is best-effort. Demand is published across processes too, as a
SHARED lock a real crack holds on a second file: a measurement in one session
then yields to a crack in another before launching anything. Windows byte-range
locks have no shared mode, so there demand stays in-process and a measurement
discovers the contention one step later, when the exclusive slot refuses it.

The in-process mutex is module-level and re-entrant, so nested wrapping on the
same thread never deadlocks; the file lock is taken only at the outermost
nesting level, because an advisory lock is not re-entrant across two
descriptors on the same file.
"""

from __future__ import annotations

import enum
import os
import secrets
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Optional


class CrackPriority(enum.Enum):
    """Which of the two real-crack classes a ``block=True`` caller belongs to.

    The asymmetry between them is the module docstring's; a caller only names
    which one it is. ``SCAN_FLOW`` is the DEFAULT on purpose: a new real-crack
    caller that does not think about priority is almost always in the flow, and
    ``BACKGROUND`` carries an obligation (poll
    :func:`should_yield_to_scan_flow` and give the device back) that has to be
    opted into deliberately rather than inherited by accident.
    """

    #: The synchronous scan is blocked on this crack. Takes the device first.
    SCAN_FLOW = "scan_flow"
    #: An opportunistic crack off the scan flow. Yields the device to SCAN_FLOW.
    BACKGROUND = "background"


#: A background pass gave the device back to a waiting scan-flow crack. The
#: pass was CUT SHORT: its candidate set was not walked, so it must be retried
#: or declared, never credited as "tested, nothing found".
DEVICE_YIELDED = "device_yielded"

#: A crack's bounded wait for the slot expired with another crack still holding
#: it, so nothing was launched. For a scan-flow step this is the honest
#: alternative to hanging: the step declares a coverage gap.
DEVICE_UNAVAILABLE = "device_unavailable"

# Re-entrant so a single thread that nests two hashcat launches (e.g. a crack
# run followed by its ``--show`` read) never deadlocks against itself. Across
# threads it behaves as a normal mutex.
_HASHCAT_SLOT = threading.RLock()

# Nesting depth of the slot on the CURRENT thread. The cross-process file lock
# is acquired only when this goes 0 -> 1, because an advisory lock taken on a
# second descriptor of the same file conflicts with the one this thread already
# holds; the re-entrant mutex above is what makes nesting safe.
_NESTING = threading.local()

# Count of threads currently WAITING FOR or HOLDING the slot as a real crack
# (a ``block=True`` caller). Guarded by its own lightweight lock so it can be
# read (``real_crack_pending``) without touching the slot mutex itself. The
# convention is fixed (see module docstring): ``block=True`` == a real crack
# whose priority must never be starved; ``block=False`` == a best-effort
# measurement. Inferring crack-demand from ``block`` is safe in the only
# direction that matters — an unexpected ``block=True`` caller merely makes the
# best-effort measurement yield MORE, never a crack yield to the measurement.
_DEMAND_LOCK = threading.Lock()

#: File name of the exclusive slot, inside the ADscan lock directory.
_SLOT_LOCK_NAME = "hashcat-gpu.lock"
#: File name of the shared demand flag EVERY real crack publishes. Separate from
#: the slot because demand is published while a crack is still WAITING for the
#: slot it cannot hold yet. Read by the best-effort measurements.
_DEMAND_LOCK_NAME = "hashcat-gpu-demand.lock"
#: File name of the shared flag only a :attr:`CrackPriority.SCAN_FLOW` crack
#: publishes. A second file rather than a second meaning on the first one: a
#: measurement must yield to EITHER kind of real crack, while a background
#: crack must yield to the scan flow alone, and one flag cannot say both.
_SCAN_FLOW_LOCK_NAME = "hashcat-gpu-scanflow.lock"

# Count of threads currently WAITING FOR or HOLDING the slot as a real crack,
# per demand flag: every real crack counts against ``_DEMAND_LOCK_NAME``, and a
# scan-flow crack additionally against ``_SCAN_FLOW_LOCK_NAME``. Guarded by
# ``_DEMAND_LOCK``.
_demand_counts: dict[str, int] = {_DEMAND_LOCK_NAME: 0, _SCAN_FLOW_LOCK_NAME: 0}

# The cross-process flags, each held SHARED while its count is above zero.
_demand_handles: dict[str, object] = {}

#: Bound on publishing a shared flag, which only ever contends with the
#: momentary exclusive read in ``_foreign_flag_held``.
_DEMAND_PUBLISH_TIMEOUT = 2.0

#: How often a background crack waiting for the scan flow to clear re-reads the
#: signal. The in-process half is a guarded counter read and the cross-process
#: half opens and locks a small file, so this is a between-units-of-work poll,
#: never a hot loop.
_YIELD_POLL_INTERVAL_SECONDS = 1.0


def _lock_path(name: str) -> Optional[Path]:
    """Resolve a lock-file path under the cracking-device lock directory, or ``None``.

    Routed through the paths SSOT (:func:`adscan_core.paths.get_gpu_locks_dir`),
    which lands in the ADscan STATE directory: the one directory bind-mounted
    into every scan container and shared with the host, so two scans in two
    containers take the same slot. ``None`` when the location cannot be
    resolved at all, which the caller degrades on.
    """
    try:
        from adscan_core.paths import get_gpu_locks_dir  # noqa: PLC0415

        return get_gpu_locks_dir() / name
    except Exception:  # noqa: BLE001 -- an unresolvable home degrades to in-process
        return None


def _acquire_slot_file_lock(
    *, blocking: bool, timeout: Optional[float]
) -> "tuple[object | None, bool]":
    """Take the cross-process slot lock.

    Returns ``(handle, contended)``. ``handle`` is ``None`` when no lock is
    held, and ``contended`` distinguishes the two reasons for that: ``True``
    means another process holds the slot (the caller must not launch hashcat),
    ``False`` means there was no lock to take in the first place (no platform
    support, no writable lock directory) and the caller proceeds on the
    in-process mutex alone. Getting that distinction wrong in the second
    direction would make an unwritable lock file disable cracking outright,
    which is why the PAL raises on an unusable file instead of reporting a
    holder that does not exist.
    """
    from adscan_core.pal.filelock import (  # noqa: PLC0415
        acquire_file_lock,
        file_lock_supported,
    )

    if not file_lock_supported():
        return None, False
    path = _lock_path(_SLOT_LOCK_NAME)
    if path is None:
        return None, False
    try:
        handle = acquire_file_lock(path, blocking=blocking, timeout=timeout)
    except Exception:  # noqa: BLE001 -- no usable lock file; degrade in-process
        return None, False
    return (handle, False) if handle is not None else (None, True)


def _release_slot_file_lock(handle: object | None) -> None:
    if handle is None:
        return
    try:
        from adscan_core.pal.filelock import release_file_lock  # noqa: PLC0415

        release_file_lock(handle)  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001 -- best effort; the fd closes regardless
        pass


def _publish_flag_locked(name: str) -> None:
    """Take the shared cross-process flag ``name``. Caller holds ``_DEMAND_LOCK``."""
    if _demand_handles.get(name) is not None:
        return
    try:
        from adscan_core.pal.filelock import (  # noqa: PLC0415
            acquire_file_lock,
            shared_file_lock_supported,
        )

        if not shared_file_lock_supported():
            return
        path = _lock_path(name)
        if path is None:
            return
        # Bounded blocking rather than a bare attempt: ``_foreign_flag_held``
        # takes this same file exclusively for an instant to read it, and a
        # crack that lost its demand flag to that instant would be invisible to
        # every other session for the whole of its run.
        handle = acquire_file_lock(
            path, shared=True, blocking=True, timeout=_DEMAND_PUBLISH_TIMEOUT
        )
    except Exception:  # noqa: BLE001 -- demand degrades to the in-process count
        handle = None
    if handle is not None:
        _demand_handles[name] = handle


def _withdraw_flag_locked(name: str) -> None:
    """Drop the shared flag ``name``. Caller holds ``_DEMAND_LOCK``."""
    handle = _demand_handles.pop(name, None)
    _release_slot_file_lock(handle)


def _enter_demand(*flags: str) -> None:
    """Register this thread's demand against each flag, publishing as needed."""
    with _DEMAND_LOCK:
        for name in flags:
            _demand_counts[name] = _demand_counts.get(name, 0) + 1
            if _demand_counts[name] == 1:
                _publish_flag_locked(name)


def _exit_demand(*flags: str) -> None:
    """Withdraw this thread's demand against each flag, unpublishing at zero."""
    with _DEMAND_LOCK:
        for name in flags:
            remaining = _demand_counts.get(name, 0) - 1
            _demand_counts[name] = max(remaining, 0)
            if _demand_counts[name] == 0:
                _withdraw_flag_locked(name)


def _demand_flags(priority: "CrackPriority") -> tuple[str, ...]:
    """The flags a ``block=True`` caller of ``priority`` publishes while it waits.

    Every real crack publishes the generic flag, so a measurement yields to
    both classes. A scan-flow crack publishes the scan-flow flag as well, which
    is the only one a background crack yields to.
    """
    if priority is CrackPriority.BACKGROUND:
        return (_DEMAND_LOCK_NAME,)
    return (_DEMAND_LOCK_NAME, _SCAN_FLOW_LOCK_NAME)


def _foreign_flag_held(name: str) -> bool:
    """Whether a crack in ANOTHER process holds the shared flag ``name``.

    Read by taking the flag EXCLUSIVELY, non-blocking: refused means somebody
    holds it shared, which is exactly the signal. ``False`` wherever the shared
    mode is unavailable (Windows) or nothing can be locked, so this never
    invents contention it cannot see.
    """
    try:
        from adscan_core.pal.filelock import (  # noqa: PLC0415
            acquire_file_lock,
            release_file_lock,
            shared_file_lock_supported,
        )

        if not shared_file_lock_supported():
            return False
        path = _lock_path(name)
        if path is None or not path.exists():
            return False
        handle = acquire_file_lock(path)
    except Exception:  # noqa: BLE001 -- unreadable means "no demand seen"
        return False
    if handle is None:
        return True
    release_file_lock(handle)
    return False


def _flag_pending(name: str) -> bool:
    """Whether this process or any other has demand registered against ``name``."""
    with _DEMAND_LOCK:
        if _demand_counts.get(name, 0) > 0:
            return True
    return _foreign_flag_held(name)


def shared_demand_supported() -> bool:
    """Whether real-crack demand is observable ACROSS processes on this platform.

    ``True`` where a shared advisory lock exists (POSIX). ``False`` on Windows,
    whose byte-range locks are exclusive only: demand stays in-process there and
    a measurement discovers a sibling session's crack one step later, when the
    exclusive slot refuses it. Exposed so a caller can say which of the two it
    is looking at rather than read a ``False`` as "nobody is cracking".
    """
    try:
        from adscan_core.pal.filelock import (  # noqa: PLC0415
            shared_file_lock_supported,
        )

        return shared_file_lock_supported()
    except Exception:  # noqa: BLE001 -- unresolvable means not observable
        return False


def real_crack_pending() -> bool:
    """True while any real crack is waiting for or holding the hashcat slot.

    Covers this process (a lock-guarded counter) and, where
    :func:`shared_demand_supported`, every other ADscan process on the box (the
    shared demand flag), because the GPU is one machine-wide resource. The
    best-effort benchmark warm-up polls this between modes and pauses its
    ``hashcat -b`` sweep the moment it is ``True``, so a real crack is never
    starved behind a multi-mode benchmark. The in-process half is a guarded
    counter read; the cross-process half opens and locks a small file, so this
    belongs between units of work (where its callers use it) rather than inside
    a hot loop.

    True for BOTH :class:`CrackPriority` classes, deliberately: a measurement
    yields to an opportunistic background crack exactly as it yields to a
    scan-flow one. Only a background CRACK distinguishes the two, through
    :func:`scan_flow_crack_pending`.
    """
    return _flag_pending(_DEMAND_LOCK_NAME)


def scan_flow_crack_pending() -> bool:
    """True while a :attr:`CrackPriority.SCAN_FLOW` crack wants the hashcat slot.

    The signal a background crack yields to: the synchronous scan is blocked on
    that crack, so the device goes to it first. Covers this process and, where
    :func:`shared_demand_supported`, every other ADscan process on the box.

    Same cost profile as :func:`real_crack_pending` (a guarded counter read plus
    one small file lock), so it is polled between units of work, never inside a
    hot loop.
    """
    return _flag_pending(_SCAN_FLOW_LOCK_NAME)


def should_yield_to_scan_flow(priority: "CrackPriority") -> bool:
    """Whether a crack of ``priority`` must give the device back right now.

    True only for :attr:`CrackPriority.BACKGROUND` while a scan-flow crack is
    pending. A scan-flow crack never yields (nothing outranks it) and a
    measurement never reaches here (it takes the slot non-blocking and skips).

    A background crack composes this into the predicate that stops its running
    pass, so the pass ends GRACEFULLY: the cracker flushes what it recovered
    before it exits, and the pass is reported as :data:`DEVICE_YIELDED` rather
    than as a pass that found nothing.
    """
    return priority is CrackPriority.BACKGROUND and scan_flow_crack_pending()


def wait_for_scan_flow_clear(
    priority: "CrackPriority",
    *,
    timeout: Optional[float] = None,
    abort_check: Optional[Callable[[], bool]] = None,
) -> bool:
    """Hold a background crack back while a scan-flow crack wants the device.

    The other half of the yield: stopping the pass in flight is useless if the
    next pass immediately takes the slot back. The in-process mutex is not fair,
    so a background crack that re-acquires in a tight loop can keep winning it
    against a scan-flow crack already blocked in acquire. This is where it
    waits instead, before it asks for the slot at all.

    Args:
        priority: The caller's class. A :attr:`CrackPriority.SCAN_FLOW` caller
            returns immediately: it is the thing others wait for.
        timeout: Bound on the wait in seconds. ``None`` waits as long as the
            scan flow needs, which is correct for a job with nothing waiting on
            it, and the caller's ``abort_check`` is what ends it early.
        abort_check: Polled while waiting; ``True`` ends the wait at once (the
            job was stopped, the session is going away).

    Returns:
        ``True`` when the caller may go on to ask for the slot, ``False`` when
        ``abort_check`` ended the wait (the caller should not launch).
    """
    if priority is not CrackPriority.BACKGROUND:
        return True

    def _aborted() -> bool:
        if abort_check is None:
            return False
        try:
            return bool(abort_check())
        except Exception:  # noqa: BLE001 -- a broken predicate never aborts a wait
            return False

    deadline = None if timeout is None else time.monotonic() + float(timeout)
    while scan_flow_crack_pending():
        if _aborted():
            return False
        if deadline is not None and time.monotonic() >= deadline:
            break
        time.sleep(_YIELD_POLL_INTERVAL_SECONDS)
    return not _aborted()


def _enter_nesting() -> bool:
    """Increment this thread's slot depth; True when it is the outermost entry."""
    depth = getattr(_NESTING, "depth", 0)
    _NESTING.depth = depth + 1
    return depth == 0


def _exit_nesting() -> None:
    _NESTING.depth = max(0, getattr(_NESTING, "depth", 1) - 1)


@contextmanager
def hashcat_slot(
    *,
    block: bool = True,
    timeout: Optional[float] = None,
    priority: "CrackPriority" = CrackPriority.SCAN_FLOW,
) -> Iterator[bool]:
    """Serialize a hashcat process launch against every other ADscan launch.

    Serialization spans processes as well as threads (see the module docstring),
    so a measurement in one session yields to a crack in another instead of
    measuring a GPU somebody else is using.

    Args:
        block: When ``True`` (real cracks) the caller waits for the slot and is
            guaranteed to run without colliding; it also registers slot DEMAND
            for the whole wait+hold so best-effort measurements yield to it
            (see :func:`real_crack_pending`). When ``False`` (the benchmark
            warm-up, the achieved-rate probe) the call returns immediately with
            ``False`` if the slot is held, so the caller can SKIP and yield the
            hardware to the crack that holds it.
        timeout: Optional bounded wait (seconds) when ``block`` is ``True``.
            ``None`` waits indefinitely. A SCAN-FLOW caller should always pass
            a bound: the scan writes nothing while it waits, so an unbounded
            wait behind another crack is the 38-minute stall the module
            docstring records. Ignored when ``block`` is ``False``.
        priority: Which real-crack class this caller is (see
            :class:`CrackPriority`); ignored when ``block`` is ``False``.
            A :attr:`CrackPriority.BACKGROUND` caller publishes only the generic
            demand flag, so it does not hold the scan flow off, and it is
            expected to have passed :func:`wait_for_scan_flow_clear` first and
            to poll :func:`should_yield_to_scan_flow` while it runs.

    Yields:
        ``True`` when the slot was acquired (the caller may launch hashcat),
        ``False`` when it was not (another crack holds it — do not launch, and
        report :data:`DEVICE_UNAVAILABLE`).
    """
    if block:
        # Register real-crack demand for the ENTIRE wait+hold window so a
        # measurement yields even while this crack is still blocked on acquire,
        # and so a background crack sees a scan-flow crack that is still only
        # waiting (which is the whole point of the priority).
        flags = _demand_flags(priority)
        _enter_demand(*flags)
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        try:
            mutex_held = _HASHCAT_SLOT.acquire(
                blocking=True, timeout=-1 if timeout is None else timeout
            )
            outermost = False
            file_handle = None
            acquired = mutex_held
            try:
                if mutex_held:
                    outermost = _enter_nesting()
                    if outermost:
                        remaining = (
                            None
                            if deadline is None
                            else max(0.0, deadline - time.monotonic())
                        )
                        file_handle, contended = _acquire_slot_file_lock(
                            blocking=True, timeout=remaining
                        )
                        if file_handle is None and contended:
                            # Another process holds the GPU and the bounded wait
                            # expired. Report the slot as unavailable rather
                            # than launching a hashcat that would abort on its
                            # own single-instance lock.
                            acquired = False
                yield acquired
            finally:
                _release_slot_file_lock(file_handle)
                # Pairs with EVERY _enter_nesting, not only the outermost one:
                # a nested entry that incremented the depth and never gave it
                # back would leave the thread permanently "nested", and from
                # then on no entry on it would ever take the cross-process lock.
                if mutex_held:
                    _exit_nesting()
                    _HASHCAT_SLOT.release()
        finally:
            _exit_demand(*flags)
    else:
        mutex_held = _HASHCAT_SLOT.acquire(blocking=False)
        outermost = False
        file_handle = None
        acquired = mutex_held
        try:
            if mutex_held:
                outermost = _enter_nesting()
                if outermost:
                    file_handle, contended = _acquire_slot_file_lock(
                        blocking=False, timeout=None
                    )
                    if file_handle is None and contended:
                        acquired = False
            yield acquired
        finally:
            _release_slot_file_lock(file_handle)
            if mutex_held:
                _exit_nesting()
                _HASHCAT_SLOT.release()


def unique_crack_session_name(prefix: str = "adscan") -> str:
    """Return a per-run cracking session name unique across processes and runs.

    hashcat and John both enforce a single-instance lock keyed on the session
    NAME (hashcat's default is ``hashcat``; John's is ``john``). A second run
    that reuses the default name while an instance is still alive — or a run
    whose predecessor was killed and left a stale lock/restore file behind —
    aborts with ``Already an instance '<...>' running on pid N`` and exit code
    255. Handing every ADscan crack its own session name makes that collision
    impossible: a leftover lock is keyed on the OLD name, and no two ADscan
    runs (concurrent or sequential) ever share one.

    The name combines the current PID with a short random suffix, so it is
    distinct even for two crackers launched within the same process image and
    stays valid as a filesystem session-file component on both Linux and
    Windows.

    Args:
        prefix: Leading token for the session name (defaults to ``adscan``).

    Returns:
        A session name of the form ``<prefix>-<pid>-<hex>``.
    """
    return f"{prefix}-{os.getpid()}-{secrets.token_hex(4)}"


__all__ = [
    "DEVICE_UNAVAILABLE",
    "DEVICE_YIELDED",
    "CrackPriority",
    "hashcat_slot",
    "real_crack_pending",
    "scan_flow_crack_pending",
    "shared_demand_supported",
    "should_yield_to_scan_flow",
    "unique_crack_session_name",
    "wait_for_scan_flow_clear",
]
