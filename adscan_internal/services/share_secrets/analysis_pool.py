"""Analyse share files on several CPU cores: a bounded pool of engine worker processes.

The per-line work of the engine runs in Python (line splitting, label and value
extraction, the judge's features) and holds the GIL, so threads do not run two
analyses at once; only the native selector releases it. Worker PROCESSES do: each
builds the same analyzer once (``seam._analyzer``: compiled rules, selector, judge)
and analyses the files it is handed, returning the ``AnalysisReport`` of each. The
result of a file is the result the in-process analysis gives, because it is the
same code on the same bytes.

Bounds and lifetime:

* ``workers`` processes at most (``ADSCAN_SHARE_REVIEW_ANALYSIS_WORKERS``; default
  ``min(4, cpus - 1)``; ``1`` turns the pool off);
* the caller starts the pool once a phase proves long enough to need it, and the
  pool reports ready only after every worker finished building its analyzer, so a
  review never waits for the warm-up: the caller analyses in process until
  :attr:`ready` (``ShareStreamReview``);
* every in-flight file holds its bytes in the parent (the caller's memory gate)
  and one copy in a worker, so the caller halves its memory budget when it uses
  the pool, and the cap stays global;
* ``spawn`` context, the precedent of the attack-path DFS pool: no fork of a
  process holding loops, sockets and locks; ``adscan.py`` calls
  ``multiprocessing.freeze_support()`` for the PRO binary;
* :meth:`close` cancels what is queued and stops the workers (a stop, the end of
  a phase); a broken pool is closed and reported, and the caller falls back to the
  in-process analysis, so a pool failure never loses a file.
"""

from __future__ import annotations

import concurrent.futures
import os
import threading
from typing import Any

from adscan_internal.services.share_secrets.analyzer import AnalysisReport

ENV_WORKERS = "ADSCAN_SHARE_REVIEW_ANALYSIS_WORKERS"
#: Upper bound of the default: each worker holds its own analyzer (rules, judge).
DEFAULT_MAX_WORKERS = 4

_WORKER_KEY: tuple[str | None, bool, bool] | None = None


def resolve_workers() -> int:
    """Worker processes for one review: the env override, else ``min(4, cpus - 1)``."""
    raw = os.environ.get(ENV_WORKERS, "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            pass
    cpus = os.cpu_count() or 1
    return max(1, min(DEFAULT_MAX_WORKERS, cpus - 1))


def _worker_init(rules_profile: str | None, doc: bool, include_custom_rules: bool) -> None:
    """Build the worker's analyzer once (the expensive part: rules and judge)."""
    global _WORKER_KEY  # noqa: PLW0603 - one analyzer key per worker process
    from adscan_internal.services.share_secrets.seam import _analyzer, _profile  # noqa: PLC0415

    _WORKER_KEY = (rules_profile, doc, include_custom_rules)
    _analyzer(_profile(rules_profile, doc), doc, include_custom_rules)


def _worker_ready() -> bool:
    return _WORKER_KEY is not None


def _worker_analyse(data: bytes, path: str, relative: str) -> AnalysisReport:
    from adscan_internal.services.share_secrets.seam import engine_file_bytes_report  # noqa: PLC0415

    assert _WORKER_KEY is not None
    rules_profile, doc, include_custom_rules = _WORKER_KEY
    return engine_file_bytes_report(
        data, path, relative, rules_profile=rules_profile, doc=doc, include_custom_rules=include_custom_rules
    )


class AnalysisPool:
    """``workers`` engine processes for one review phase (see the module docstring)."""

    def __init__(self, *, workers: int, rules_profile: str | None, doc: bool, include_custom_rules: bool) -> None:
        self.workers = max(1, int(workers))
        self._initargs = (rules_profile, doc, include_custom_rules)
        self._executor: concurrent.futures.ProcessPoolExecutor | None = None
        self._warmup: list[concurrent.futures.Future] = []
        self._lock = threading.Lock()
        self.broken = False
        self.error: str = ""

    def start(self) -> None:
        """Start the workers (idempotent); each builds its analyzer in the background."""
        import multiprocessing  # noqa: PLC0415

        failure: BaseException | None = None
        with self._lock:
            if self._executor is not None or self.broken:
                return
            try:
                self._executor = concurrent.futures.ProcessPoolExecutor(
                    max_workers=self.workers,
                    mp_context=multiprocessing.get_context("spawn"),
                    initializer=_worker_init,
                    initargs=self._initargs,
                )
                # One probe per worker: the pool is ready once every probe answered.
                self._warmup = [self._executor.submit(_worker_ready) for _ in range(self.workers)]
            except Exception as exc:  # noqa: BLE001 - a pool that cannot start leaves the in-process path
                failure = exc
        if failure is not None:
            self._mark_broken(failure)

    @property
    def ready(self) -> bool:
        """Every worker has built its analyzer (``False`` while warming up or when broken)."""
        if self.broken or self._executor is None or not self._warmup:
            return False
        if not all(f.done() for f in self._warmup):
            return False
        try:
            return all(f.result() for f in self._warmup)
        except Exception as exc:  # noqa: BLE001 - a worker that failed to start breaks the pool
            self._mark_broken(exc)
            return False

    def submit(self, data: bytes, path: str, relative: str) -> concurrent.futures.Future:
        """Queue one file; the future gives its ``AnalysisReport``."""
        assert self._executor is not None
        return self._executor.submit(_worker_analyse, data, path, relative)

    def _mark_broken(self, exc: BaseException) -> None:
        self.broken = True
        self.error = f"{type(exc).__name__}: {exc}"
        self.close()

    def note_failure(self, exc: BaseException) -> None:
        """A task failed (a worker died, a pickling error): stop using the pool."""
        self._mark_broken(exc)

    def close(self) -> None:
        """Cancel what is queued and stop the workers (idempotent).

        Does not wait for the workers to exit: a worker still importing the engine
        would hold the end of the phase for seconds. Every result the caller needs
        has been awaited already; the workers exit on their own.
        """
        with self._lock:
            executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)


def pool_failure_debug(pool: Any) -> None:
    """One debug line when the pool broke and the review went on in process."""
    if getattr(pool, "broken", False):
        from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

        print_info_debug(f"share review analysis pool unavailable, analysing in process: {pool.error}")


__all__ = ("AnalysisPool", "ENV_WORKERS", "resolve_workers")
