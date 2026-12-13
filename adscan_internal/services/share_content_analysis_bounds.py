"""The analysis of files copied from network shares, kept within memory.

The share review has two halves. The first lists the shares and copies the
candidate files (:mod:`share_mapping_bounds`, stage ``share_mapping``). The
second analyses what was copied: the credential scan of every text and document
file, and the parsing of archives, memory dumps and other artifacts. That second
half grows with the client's files (their number and their size), so it runs as
its own memory-bounded stage, ``share_content_analysis``, counted in files.

How a stop works. Code deep in the analysis (the credential scan between two
batches of files, the artifact loop between two files) asks
:func:`analysis_should_stop`. Once memory crossed the stage line the answer stays
``True`` for the rest of the stage: no further file is opened, what was already
found is kept and reported as usual, and the files left unread are counted.
When the phase returns, :func:`run_share_content_analysis_bounded` stops the
stage at its boundary, which declares the gap through the one resource-coverage
SSOT (how many files were analysed of how many) and marks the share review
phase incomplete, so ``adscan ci`` exits 3 exactly as for a memory stop of the
listing.

Outside the stage (a REPL helper, a test, another stage such as the review of a
database server) the questions are cheap no-ops, or defer to the enclosing
stage's own boundary.
"""

from __future__ import annotations

import weakref
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from adscan_core import telemetry
from adscan_core.memory_guard import (
    OUTCOME_STOPPED,
    check_enclosing_stage,
    current_guard,
    memory_bounded,
)
from adscan_core.reporting.resource_coverage import (
    STAGE_SHARE_CONTENT_ANALYSIS,
    stopped_in_run,
)
from adscan_core.rich_output import print_exception

#: What the stage and the coverage statement count.
SHARE_CONTENT_ANALYSIS_UNIT = "files"

#: The operator sentence the phase mark carries.
_STOP_DETAIL = (
    "The analysis of files copied from network shares stopped within the "
    "available memory."
)


@dataclass
class _Tracker:
    """Files one stage run was asked to analyse, and the ones it left unread."""

    seen: set[str] = field(default_factory=set)
    skipped: set[str] = field(default_factory=set)
    stop_requested: bool = False

    @property
    def total(self) -> int:
        return len(self.seen)

    @property
    def done(self) -> int:
        return len(self.seen - self.skipped)


#: One tracker per running stage, keyed on the stage's guard (dropped with it).
_TRACKERS: "weakref.WeakKeyDictionary[Any, _Tracker]" = weakref.WeakKeyDictionary()


def _own_tracker() -> _Tracker | None:
    guard = current_guard()
    if guard is None or getattr(guard, "stage", "") != STAGE_SHARE_CONTENT_ANALYSIS:
        return None
    return _TRACKERS.get(guard)


def _keys(paths: Iterable[Any]) -> list[str]:
    return [str(path) for path in paths if str(path or "").strip()]


def register_analysis_files(paths: Iterable[Any]) -> None:
    """Count files the analysis has in front of it. A no-op outside the stage."""
    tracker = _own_tracker()
    if tracker is not None:
        tracker.seen.update(_keys(paths))


def mark_analysis_skipped(paths: Iterable[Any]) -> None:
    """Record files left unread because the stage stopped. A no-op outside it."""
    tracker = _own_tracker()
    if tracker is not None:
        keys = _keys(paths)
        tracker.seen.update(keys)
        tracker.skipped.update(keys)


def analysis_should_stop() -> bool:
    """Whether the analysis must open no further file.

    Inside the share content analysis stage: ``True`` once memory crossed the
    stage line, and from then on until the stage ends (a stop is never undone
    by memory coming back down once the work in flight was released).

    Inside another memory-bounded stage, that stage's own boundary decides: its
    line crossed raises its stop (:func:`check_enclosing_stage`). Outside any
    stage: always ``False``.

    Call it from the thread that runs the stage, between units of work.
    """
    guard = current_guard()
    if guard is None:
        return False
    if getattr(guard, "stage", "") != STAGE_SHARE_CONTENT_ANALYSIS:
        check_enclosing_stage()
        return False
    tracker = _TRACKERS.get(guard)
    if tracker is None:
        return False
    if tracker.stop_requested:
        return True
    if guard.over_line():
        tracker.stop_requested = True
    return tracker.stop_requested


def _stopped_earlier_this_run(shell: Any, domain: str) -> bool:
    """Whether this stage already stopped for ``domain`` in the current run."""
    try:
        from adscan_internal.services.graph_availability import (  # noqa: PLC0415
            current_run_token,
            persisted_resource_coverage,
        )
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            RESOURCE_COVERAGE_KEY,
        )

        run = current_run_token(shell)
        domains_data = getattr(shell, "domains_data", None)
        entry = domains_data.get(domain) if isinstance(domains_data, dict) else None
        session = entry.get(RESOURCE_COVERAGE_KEY) if isinstance(entry, dict) else None
        return stopped_in_run(session, STAGE_SHARE_CONTENT_ANALYSIS, run) or stopped_in_run(
            persisted_resource_coverage(shell, domain), STAGE_SHARE_CONTENT_ANALYSIS, run
        )
    except Exception as exc:  # noqa: BLE001 - the question never breaks a review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return True


def run_share_content_analysis_bounded(
    shell: Any,
    domain: str,
    body: Callable[[], Any],
) -> Any:
    """Run one share-analysis phase as the ``share_content_analysis`` stage.

    ``body`` runs the phase and returns its result. When the stage is already
    running (a phase that calls another entry point of the review), ``body``
    runs inside it unchanged.

    Returns:
        The phase result. A dict result of a phase the stage stopped carries
        ``memory_stopped: True``.
    """
    guard = current_guard()
    if guard is not None and getattr(guard, "stage", "") == STAGE_SHARE_CONTENT_ANALYSIS:
        return body()

    from adscan_internal.services.graph_availability import stamp_this_run  # noqa: PLC0415
    from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
        clear_stage_coverage,
        phase_for_stage,
        record_stage_coverage,
        stage_stop_recorder,
    )

    phase_id = phase_for_stage(STAGE_SHARE_CONTENT_ANALYSIS)
    mark_stop = (
        stage_stop_recorder(shell, domain, phase_id=phase_id, detail=_STOP_DETAIL)
        if shell is not None and phase_id
        else None
    )

    def _record(block: dict[str, Any]) -> None:
        stamped = stamp_this_run(shell, block) if shell is not None else block
        if mark_stop is not None:
            mark_stop(stamped)
        elif shell is not None:
            record_stage_coverage(shell, domain, stamped)

    held: dict[str, Any] = {}

    def _body(stage: Any) -> None:
        tracker = _Tracker()
        _TRACKERS[stage.guard] = tracker
        held["result"] = body()
        if tracker.stop_requested:
            stage.total = tracker.total
            stage.progress(tracker.done)
            stage.guard.stop_now()

    with memory_bounded(
        STAGE_SHARE_CONTENT_ANALYSIS,
        unit=SHARE_CONTENT_ANALYSIS_UNIT,
        record=_record,
    ) as stage:
        _body(stage)
    result = held.get("result")
    stopped = stage.outcome == OUTCOME_STOPPED
    if stopped:
        if isinstance(result, dict):
            result = {**result, "memory_stopped": True}
        return result
    # A phase that completed clears an EARLIER run's stop, never one another
    # phase of this run left (that gap still stands).
    if shell is not None and not _stopped_earlier_this_run(shell, domain):
        clear_stage_coverage(shell, domain, STAGE_SHARE_CONTENT_ANALYSIS)
    return result


__all__ = (
    "SHARE_CONTENT_ANALYSIS_UNIT",
    "analysis_should_stop",
    "mark_analysis_skipped",
    "register_analysis_files",
    "run_share_content_analysis_bounded",
)
