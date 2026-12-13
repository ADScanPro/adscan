"""Run a share read in a worker thread while its per-file work runs on the calling thread.

A share read drives aiosmb on an event loop. Some per-file work must run on the
thread that called the read (the foreground): the heavy artifact review processes
each archive through the same handlers the copy-first path uses, and those print,
may prompt, and apply what they find (store a credential, start a follow-up).
Running them on the reader's thread would print over the live output and prompt
from a thread prompt_toolkit does not own.

:class:`ForegroundPump` inverts the usual shape: ``run(fn)`` starts ``fn`` (the
read) in a worker thread and the calling thread serves the calls the read hands
it (``submit``) one at a time, until the read ends. A call submitted from the
calling thread itself, or while no pump is running, runs inline. Calls left
queued when the read ends are cancelled, never run late.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import queue
import threading
from typing import Any, Callable, TypeVar

T = TypeVar("T")

#: How often the calling thread looks again while it waits (seconds).
_POLL_S = 0.25


class ForegroundPump:
    """Serve calls on the calling thread while a share read runs in a worker thread."""

    def __init__(self) -> None:
        self._queue: queue.Queue = queue.Queue()
        self._owner: int | None = None
        self._active = False
        self._lock = threading.Lock()
        self.calls_served = 0

    @property
    def active(self) -> bool:
        """Whether a read is running and the calling thread is serving calls."""
        return self._active

    def run(self, fn: Callable[[], T]) -> T:
        """Run ``fn`` in a worker thread and serve submitted calls here until it returns.

        Exceptions from ``fn`` are re-raised here, unchanged.
        """
        outcome: dict[str, Any] = {}
        finished = threading.Event()

        def _target() -> None:
            try:
                outcome["value"] = fn()
            except BaseException as exc:  # noqa: BLE001 -- re-raised on the calling thread
                outcome["error"] = exc
            finally:
                finished.set()
                self._queue.put(None)

        with self._lock:
            self._owner = threading.get_ident()
            self._active = True
        worker = threading.Thread(
            target=contextvars.copy_context().run,
            args=(_target,),
            name="adscan-share-read",
            daemon=True,
        )
        worker.start()
        try:
            while not finished.is_set() or not self._queue.empty():
                try:
                    item = self._queue.get(timeout=_POLL_S)
                except queue.Empty:
                    continue
                if item is not None:
                    self._serve(*item)
        finally:
            with self._lock:
                self._active = False
            self._cancel_pending()
        worker.join()
        if "error" in outcome:
            raise outcome["error"]
        return outcome["value"]

    def submit(self, fn: Callable[[], T]) -> "concurrent.futures.Future[T]":
        """Hand ``fn`` to the calling thread; its result (or exception) arrives in the future."""
        future: concurrent.futures.Future = concurrent.futures.Future()
        with self._lock:
            queued = self._active and threading.get_ident() != self._owner
            if queued:
                self._queue.put((future, fn))
        if not queued:
            self._serve(future, fn)
        return future

    def _serve(self, future: concurrent.futures.Future, fn: Callable[[], Any]) -> None:
        if not future.set_running_or_notify_cancel():
            return
        self.calls_served += 1
        try:
            future.set_result(fn())
        except Exception as exc:  # noqa: BLE001 -- handed to whoever waits on the future
            future.set_exception(exc)
        except BaseException as exc:
            # An abort (or an interrupt) is the calling thread's to handle: the
            # waiter learns of it, and it keeps propagating here.
            future.set_exception(exc)
            raise

    def _cancel_pending(self) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                return
            if item is not None:
                item[0].cancel()


__all__ = ["ForegroundPump"]
