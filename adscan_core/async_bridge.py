"""The single bridge from synchronous ADscan code to async code.

Every place in ``adscan_internal``, ``adscan_core``, ``adscan_launcher`` and
``adscan.py`` that needs a fresh event loop opens it HERE. Calling
``asyncio.run``, ``asyncio.new_event_loop`` or ``loop.run_until_complete``
anywhere else fails ``tests/unit/core/test_single_async_bridge.py`` unless the
site is listed in its ``ALLOWED`` map with a reason (an object or thread that
owns a private loop for its whole lifetime).

Why one bridge: each call opens a NEW loop, so an asyncio primitive or an async
object (connection, client, session) built on one call and reused on a later
call fails with ``... is bound to a different event loop``. Best-effort callers
swallow that error, so the work is skipped silently. Every function here routes
the error through :func:`report_cross_loop_error` (telemetry signal
``asyncio_cross_loop_escape`` plus the debug-log traceback) and re-raises it
unchanged, so the class is visible wherever it happens. Keeping such an object
past its call is caught statically by
``tests/unit/core/test_no_cross_loop_async_object_cache.py``.

Which function to use:

* :func:`run_async_sync` - the default. Runs on a new loop; when the caller is
  already inside a running loop it runs the awaitable on a one-shot worker
  thread instead of raising.
* :func:`run_on_new_loop` - ``asyncio.run`` with a BOUNDED teardown (raises
  ``RuntimeError`` when called from a running loop). For sites whose contract is
  to refuse a running loop. Leftover tasks are cancelled exactly as
  ``asyncio.run`` does, but a task that does not settle within
  :data:`LEFTOVER_TASK_GRACE_SECONDS` is abandoned and reported instead of
  holding the process forever (see :func:`run_on_new_loop`).
* :func:`cancel_and_settle` - the async half of the same rule, for a caller
  tearing down its own task (a coercion, a listener, a relay).
* :func:`run_on_bare_loop` - ``new_event_loop`` + ``run_until_complete`` +
  ``close`` on the calling thread, WITHOUT ``asyncio.run``'s teardown
  (cancelling leftover tasks, draining the default executor). For legacy sites
  whose timing depended on that.
* :func:`run_in_worker_thread` - :func:`run_on_bare_loop` on a fresh worker
  thread, always (even with no running loop in the caller).
* :func:`run_sync_off_loop` - a SYNC callable that drives its own private loop.
* :func:`drive_private_loop` - the ONLY way an object that owns a private loop
  for its lifetime (``ADscanLDAPConnection``) runs one awaitable on it. Same
  rule as :func:`run_async_sync`: from a thread that already runs a loop, the
  private loop is driven on a one-shot worker thread instead of raising
  ``Cannot run the event loop while another loop is running``.

This module is stdlib-only at import time so every layer can use it.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import inspect
import threading
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")

CROSS_LOOP_SIGNAL = "asyncio_cross_loop_escape"
_CROSS_LOOP_MARKERS = (
    "is bound to a different event loop",
    "attached to a different loop",
    "belongs to a different loop",
)


def _loop_is_running() -> bool:
    """Whether the calling thread is inside a running event loop.

    The ``RuntimeError`` from ``get_running_loop`` is consumed HERE, and the
    work runs after the ``except`` block has closed. Running it inside the
    ``except`` made every exception the awaited code raised carry ``During
    handling of the above exception ... RuntimeError: no running event loop``
    in its traceback: a false lead in every debug log.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def is_cross_loop_error(exc: BaseException | None) -> bool:
    """Whether ``exc`` (or its cause/context chain) is an asyncio cross-loop error."""
    seen = 0
    while exc is not None and seen < 4:
        if isinstance(exc, RuntimeError) and any(m in str(exc) for m in _CROSS_LOOP_MARKERS):
            return True
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return False


def report_cross_loop_error(exc: BaseException, where: str) -> None:
    """Make an asyncio primitive or object that escaped its loop visible.

    Best-effort, never raises. Telemetry gets a greppable signal
    (``asyncio_cross_loop_escape``) and the traceback goes to the debug log and
    the sanitized recording.
    """
    try:
        from adscan_core import telemetry
        from adscan_core.rich_output import print_exception

        props = {"signal": CROSS_LOOP_SIGNAL, "where": where}
        telemetry.capture_exception(exc, props)  # type: ignore[arg-type]
        telemetry.capture("asyncio_cross_loop_escape", props)
        print_exception(exception=exc)  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001 - the detector must never mask the original error
        pass


def _report_if_cross_loop(exc: BaseException, where: str) -> None:
    if is_cross_loop_error(exc):
        report_cross_loop_error(exc, where)


#: How long the teardown of a loop waits for its leftover tasks to settle after
#: they are cancelled. A well-behaved task settles in milliseconds; this bounds
#: the one that cannot (an RPC awaiting a reply that will never come, a vendor
#: close path that swallows the cancellation).
LEFTOVER_TASK_GRACE_SECONDS = 10.0

#: How often a task that has not settled yet is cancelled again. A coroutine
#: that swallowed one cancellation (a bare ``except:`` in a close path) usually
#: honours the next one, so the request is re-delivered rather than sent once.
_RECANCEL_INTERVAL_SECONDS = 0.25

#: Same bound ``asyncio.run`` gives the default executor at teardown (3.12).
_EXECUTOR_JOIN_TIMEOUT_SECONDS = 300.0

#: Greppable telemetry signal for a task the teardown had to abandon.
ABANDONED_TASK_SIGNAL = "asyncio_task_abandoned_at_teardown"


def _task_label(task: asyncio.Future) -> str:
    try:
        coro = task.get_coro()  # type: ignore[attr-defined]
        name = getattr(coro, "__qualname__", None) or type(coro).__name__
        return f"{task.get_name()}:{name}"  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - a label must never raise
        return repr(task)


def _report_abandoned_tasks(tasks: list[asyncio.Future], where: str, grace: float) -> None:
    """Say which tasks were left behind (debug log + telemetry). Never raises."""
    labels = sorted(_task_label(task) for task in tasks)
    try:
        from adscan_core import telemetry
        from adscan_core.rich_output import print_info_debug

        print_info_debug(
            f"async-teardown {len(tasks)} task(s) did not settle within {grace:.0f}s "
            f"of cancellation; abandoning them so the step can end ({where}): "
            + ", ".join(labels)
        )
        telemetry.capture(
            "asyncio_task_abandoned_at_teardown",
            {"signal": ABANDONED_TASK_SIGNAL, "where": where, "count": len(tasks), "tasks": labels[:10]},
        )
    except Exception:  # noqa: BLE001 - reporting must never mask the teardown
        pass


async def _settle_cancelled(tasks: list[asyncio.Future], grace: float) -> list[asyncio.Future]:
    """Cancel ``tasks`` and wait at most ``grace`` for them; return the ones still pending.

    The cancellation is re-delivered every :data:`_RECANCEL_INTERVAL_SECONDS` to a
    task that has not settled, because a coroutine that swallowed the first one
    (a bare ``except:`` around an await in a close path) keeps running and would
    otherwise never see another. ``asyncio.wait`` is used, never ``await`` or
    ``wait_for`` on the task itself, so a task that ignores every cancellation
    cannot extend the bound.
    """
    pending = {task for task in tasks if not task.done()}
    deadline = time.monotonic() + max(0.0, grace)
    while pending:
        for task in pending:
            task.cancel()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        _done, pending = await asyncio.wait(
            pending, timeout=min(_RECANCEL_INTERVAL_SECONDS, remaining)
        )
    return [task for task in pending if not task.done()]


async def cancel_and_settle(
    task: asyncio.Future | None,
    *,
    grace: float,
    label: str,
) -> bool:
    """Cancel ``task`` and wait at most ``grace`` seconds for it to settle.

    Returns True when it settled (finished, failed or cancelled), False when it
    is abandoned. Never raises for the task's own outcome: its exception is
    retrieved (so asyncio does not warn "never retrieved") and logged at debug.
    An abandoned task is cancelled again by the loop's teardown in
    :func:`run_on_new_loop`, which is bounded too, so it cannot hold the process.

    Use it wherever a teardown cancels a task it started (a coercion, a relay,
    a listener server): a bare ``task.cancel(); await task`` hangs forever on a
    task that swallows the cancellation, and a bare ``task.cancel()`` with no
    wait leaves the task for the loop teardown to wait on.
    """
    if task is None:
        return True
    still_pending = await _settle_cancelled([task], grace)
    if still_pending:
        _report_abandoned_tasks(still_pending, label, grace)
        return False
    if not task.cancelled():
        exc = task.exception()
        if exc is not None:
            try:
                from adscan_core.rich_output import print_info_debug

                print_info_debug(
                    f"async-teardown {label} ended with {type(exc).__name__}: {exc}"
                )
            except Exception:  # noqa: BLE001
                pass
    return True


def _reap_leftover_tasks(loop: asyncio.AbstractEventLoop, grace: float) -> None:
    """``asyncio.run``'s ``_cancel_all_tasks``, bounded by ``grace``.

    Cancels every task still pending on ``loop``, waits at most ``grace`` for
    them, reports what they raised through the loop's exception handler (as
    asyncio does) and abandons, with a report, any task that did not settle.
    The loop can then close: an abandoned task is never resumed again.
    """
    to_cancel = [task for task in asyncio.all_tasks(loop) if not task.done()]
    if not to_cancel:
        return
    abandoned = loop.run_until_complete(_settle_cancelled(to_cancel, grace))
    for task in to_cancel:
        if task in abandoned or task.cancelled():
            continue
        if task.exception() is not None:
            loop.call_exception_handler(
                {
                    "message": "unhandled exception during asyncio.run() shutdown",
                    "exception": task.exception(),
                    "task": task,
                }
            )
    if abandoned:
        for task in abandoned:
            # asyncio logs "Task was destroyed but it is pending!" when the
            # closed loop's task is collected; this teardown already reported it.
            try:
                task._log_destroy_pending = False  # type: ignore[attr-defined]  # pylint: disable=protected-access
            except Exception:  # noqa: BLE001
                pass
        _report_abandoned_tasks(abandoned, "run_on_new_loop", grace)


def run_on_new_loop(awaitable: Awaitable[T]) -> T:
    """``asyncio.run(awaitable)`` with a bounded teardown and the cross-loop detector.

    Same contract as ``asyncio.run``: refuses a running loop (``RuntimeError``),
    requires a coroutine (``ValueError``), runs it on a fresh loop installed as
    the thread's current loop, then cancels the tasks left on the loop, shuts
    down async generators and the default executor, and closes the loop. Any
    exception from the awaited code is re-raised unchanged.

    The one difference: ``asyncio.run`` waits for the leftover tasks with no
    bound, so ONE task that does not honour its cancellation (an RPC awaiting a
    reply that never comes, a vendor close path that swallows the
    ``CancelledError``) held an unattended ``adscan ci`` for 21 minutes after an
    ESC8 relay (15.1.0 release gate). Here a leftover task gets
    :data:`LEFTOVER_TASK_GRACE_SECONDS` to settle, the cancellation is
    re-delivered meanwhile, and a task that still has not settled is abandoned
    and reported (``asyncio_task_abandoned_at_teardown``) so the call returns.
    """
    if _loop_is_running():
        _close_if_unstarted(awaitable)
        raise RuntimeError("asyncio.run() cannot be called from a running event loop")
    if not inspect.iscoroutine(awaitable):
        raise ValueError(f"a coroutine was expected, got {awaitable!r}")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        task = loop.create_task(awaitable)
        try:
            return loop.run_until_complete(task)
        except Exception as exc:
            _report_if_cross_loop(exc, "run_on_new_loop")
            raise
    finally:
        try:
            _reap_leftover_tasks(loop, LEFTOVER_TASK_GRACE_SECONDS)
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(
                loop.shutdown_default_executor(_EXECUTOR_JOIN_TIMEOUT_SECONDS)
            )
        finally:
            asyncio.set_event_loop(None)
            loop.close()


def run_async_sync(awaitable: Awaitable[T], *, timeout: float | None = None) -> T:
    """Run an awaitable from sync code, even if the caller already owns a loop.

    Every call runs on a NEW event loop (``asyncio.run`` semantics). From inside
    a running loop the awaitable runs on a one-shot worker thread and the caller
    blocks until it finishes; ``timeout`` bounds only that wait (as
    ``Future.result(timeout)`` does, the worker thread still runs to the end).
    A cross-loop error raised by the awaited code is reported once and
    re-raised unchanged.
    """
    if not _loop_is_running():
        return run_on_new_loop(awaitable)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(
            contextvars.copy_context().run, run_on_new_loop, awaitable
        ).result(timeout=timeout)


def run_on_bare_loop(awaitable: Awaitable[T], *, set_as_current: bool = False) -> T:
    """``new_event_loop`` + ``run_until_complete`` + ``close`` on this thread.

    Unlike ``asyncio.run`` it does not cancel leftover tasks, shut down async
    generators or wait for the default executor at exit; sites that were
    written against that cheaper teardown keep their timing. Raises
    ``RuntimeError`` when the calling thread already runs a loop.

    ``set_as_current`` also installs the loop as the thread's current loop for
    the duration of the call (what legacy worker-thread sites did).
    """
    loop = asyncio.new_event_loop()
    if set_as_current:
        asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(awaitable)
    except Exception as exc:
        _report_if_cross_loop(exc, "run_on_bare_loop")
        raise
    finally:
        if set_as_current:
            asyncio.set_event_loop(None)
        loop.close()


def run_in_worker_thread(awaitable: Awaitable[T]) -> T:
    """Run ``awaitable`` on a fresh loop in a fresh worker thread, always.

    For synchronous orchestrators that must never share a thread with any loop
    (the collector phases). The caller blocks until the work finishes;
    exceptions propagate unchanged.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(
            contextvars.copy_context().run,
            run_on_bare_loop,
            awaitable,
            set_as_current=True,
        ).result()


class WorkerAbandoned(RuntimeError):
    """The scan was aborted and the worker thread did not finish in time.

    Raised by :func:`run_in_worker_thread_abortable` once the work ignored both
    the grace period and a cancellation (its event loop was blocked). The
    thread is a daemon and is left behind; the caller unwinds the abort.
    """


#: How often the waiting thread re-checks the abort predicate.
_ABORTABLE_POLL_SECS = 0.25


def run_in_worker_thread_abortable(
    awaitable: Awaitable[T],
    *,
    abort_requested: Callable[[], bool],
    grace: float,
    abandon_after: float,
) -> T:
    """:func:`run_in_worker_thread`, with a way out once the scan is aborted.

    Until ``abort_requested()`` returns True this is exactly
    :func:`run_in_worker_thread`: a fresh loop on a fresh thread, installed as
    that thread's current loop, the caller blocked until it returns, exceptions
    propagated unchanged. Once an abort is seen, the work gets ``grace`` seconds
    to return on its own (it is expected to honour the abort itself); then its
    top task is cancelled from this thread (``call_soon_threadsafe``); if it has
    still not returned ``abandon_after`` seconds later, :class:`WorkerAbandoned`
    is raised and the daemon thread is left behind. A ``BaseException`` raised
    into the waiting thread (a shutdown) cancels the work, waits at most
    ``grace`` for it, and propagates.

    Why: ``run_in_worker_thread`` waits in an executor exit with no bound, so a
    worker whose loop was blocked made "Stop the scan" unable to leave.
    """
    done = threading.Event()
    holder: dict[str, object] = {}

    async def _tracked() -> T:
        holder["loop"] = asyncio.get_running_loop()
        holder["task"] = asyncio.current_task()
        return await awaitable  # type: ignore[misc]

    def _thread() -> None:
        try:
            holder["result"] = run_on_bare_loop(_tracked(), set_as_current=True)
        except BaseException as exc:  # noqa: BLE001 - handed to the waiting thread
            holder["error"] = exc
        finally:
            done.set()

    def _cancel_work() -> bool:
        """Ask the work's loop to cancel its top task. False until it has one."""
        loop = holder.get("loop")
        task = holder.get("task")
        if loop is None or task is None:
            return False
        try:
            loop.call_soon_threadsafe(task.cancel)  # type: ignore[attr-defined]
        except RuntimeError:
            pass  # the loop already closed: the work is finishing
        return True

    worker = threading.Thread(
        target=contextvars.copy_context().run,
        args=(_thread,),
        name="adscan-async-worker",
        daemon=True,
    )
    worker.start()
    abort_seen_at: float | None = None
    cancel_sent_at: float | None = None
    try:
        while not done.wait(_ABORTABLE_POLL_SECS):
            if abort_seen_at is None:
                if not abort_requested():
                    continue
                abort_seen_at = time.monotonic()
            now = time.monotonic()
            if cancel_sent_at is None:
                if now - abort_seen_at >= grace and _cancel_work():
                    cancel_sent_at = now
            elif now - cancel_sent_at >= abandon_after:
                raise WorkerAbandoned(
                    "worker thread did not stop after the scan was aborted "
                    f"({grace:.0f}s grace, then {abandon_after:.0f}s after cancel)"
                )
    except WorkerAbandoned:
        raise
    except BaseException:
        _cancel_work()
        done.wait(max(0.0, grace))
        raise
    if "error" in holder:
        raise holder["error"]  # type: ignore[misc]
    return holder["result"]  # type: ignore[return-value]


def run_sync_off_loop(fn: Callable[..., T], *args: object, **kwargs: object) -> T:
    """Run a SYNC callable that internally drives its own event loop.

    Some synchronous helpers (e.g. ``ADscanLDAPConnection``) create a private
    event loop with ``asyncio.new_event_loop()`` + ``run_until_complete()``.
    ``asyncio`` forbids driving a loop while another loop is already running in
    the same thread, so calling such helpers from inside an active event loop
    raises ``RuntimeError: Cannot run the event loop while another loop is
    running``.

    This helper offloads the *entire* synchronous callable to a single worker
    thread that has no running loop of its own. When the caller does NOT
    already own a running loop, the callable is invoked directly with no thread
    offload: behaviour is identical to calling ``fn`` itself.

    Concurrency note: ``max_workers=1`` and the blocking ``.result()`` keep the
    offload strictly sequential, one operation at a time. Process-global state
    (e.g. the gssapi/KRB5CCNAME default credential cache binding) is set inside
    the offloaded callable and must not be shared across concurrent operations.
    """
    if not _loop_is_running():
        return fn(*args, **kwargs)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(contextvars.copy_context().run, lambda: fn(*args, **kwargs)).result()


def _close_if_unstarted(awaitable: object) -> None:
    """Close a coroutine that was never started, so it cannot warn "never awaited".

    A loop that refuses to run (closed, or a running loop on the thread) raises
    before it wraps the coroutine in a task; the coroutine object is then
    garbage-collected un-awaited and Python prints a ``RuntimeWarning``.
    """
    if inspect.iscoroutine(awaitable) and inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
        try:
            awaitable.close()
        except Exception:  # noqa: BLE001 - closing an unstarted coroutine cannot fail usefully
            pass


def drive_private_loop(loop: asyncio.AbstractEventLoop, awaitable: Awaitable[T]) -> T:
    """Run ``awaitable`` to completion on ``loop``, a loop its caller owns.

    For an object that keeps ONE private loop for its whole lifetime (every
    async object it builds is bound to that loop) and is driven from
    synchronous code. ``loop`` must not be running.

    When the calling thread has no running loop, ``loop.run_until_complete``
    runs right here: identical to calling it directly. When it does (sync code
    reached from inside a coroutine, or from a signal handler that interrupted
    one), asyncio refuses to drive a second loop on the same thread, so the
    private loop is driven on a one-shot worker thread and the caller blocks
    until it finishes. A loop is bound to a thread only while it runs, so the
    objects built on it keep working.

    The awaitable is always either awaited or closed: a coroutine the loop
    never started is closed, so no "coroutine was never awaited" warning is
    left behind. Exceptions propagate unchanged; a cross-loop error is reported
    first, as everywhere in the bridge.
    """

    def _drive() -> T:
        try:
            return loop.run_until_complete(awaitable)
        except Exception as exc:
            _report_if_cross_loop(exc, "drive_private_loop")
            raise

    try:
        if not _loop_is_running():
            return _drive()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="adscan-private-loop") as pool:
            return pool.submit(contextvars.copy_context().run, _drive).result()
    except BaseException:
        _close_if_unstarted(awaitable)
        raise


__all__ = [
    "ABANDONED_TASK_SIGNAL",
    "CROSS_LOOP_SIGNAL",
    "LEFTOVER_TASK_GRACE_SECONDS",
    "cancel_and_settle",
    "drive_private_loop",
    "is_cross_loop_error",
    "report_cross_loop_error",
    "run_async_sync",
    "WorkerAbandoned",
    "run_in_worker_thread",
    "run_in_worker_thread_abortable",
    "run_on_bare_loop",
    "run_on_new_loop",
    "run_sync_off_loop",
]
