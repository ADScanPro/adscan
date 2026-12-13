"""Whether the exposure figures of a report rest on an incomplete assessment.

When an operator ends a scan early ("Finish now") or skips a phase, the engine
stamps the exposure score of each domain as partial (``exposure_score["partial"]``
with its sentence, see ``technical_report._stamp_phase_gaps``) and lists the core
phases that did not complete (``exposure_kpis["incomplete_core_phases"]``). A
figure that rests on such an assessment is never presented as a complete one, and
it is not comparable with the score of a complete scan.

This is the ONE reader both report tiers (the free LITE report and the PRO
Security Assessment Report) call, so they show the same state and the same
sentence. The web console derives the same state in
``adscan_web/backend/app/services/exposure_kpis_view.py::scope_partial`` from the
same stamps; this module is import-safe for that backend (stdlib and
``adscan_core`` only) should it want to share the reader.

The sentence is stored in English by the scan and is rendered in the active report
language through :func:`adscan_core.reporting.i18n.stored.localized_stored_text`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from adscan_core.reporting.compromise_verdict import (
    INCOMPLETE_CORE_PHASES_KEY,
    VERDICT_ASSESSMENT_INCOMPLETE,
    CompromiseVerdict,
)
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.reporting.phase_section_coverage import SECTION_EXPOSURE_SCORE, section_gap


@dataclass(frozen=True)
class ExposurePartial:
    """The partial state of a report's exposure figures."""

    partial: bool = False
    statements: tuple[str, ...] = ()

    @property
    def statement(self) -> str:
        """The sentences joined for display, empty when the figures are complete."""
        return " ".join(self.statements)


def _entry_sentence(entry: Mapping[str, Any], score: Any) -> str:
    stored = str(score.get("partial_statement") or "").strip() if isinstance(score, Mapping) else ""

    def _rebuild() -> str:
        gap = section_gap(entry, SECTION_EXPOSURE_SCORE)
        if gap is not None:
            return str(gap.get("statement") or "")
        return CompromiseVerdict(kind=VERDICT_ASSESSMENT_INCOMPLETE).sentence()

    if not stored:
        return _rebuild().strip()
    return localized_stored_text(stored, _rebuild)


def exposure_partial_state(entries: Iterable[Any] | None) -> ExposurePartial:
    """Read the partial stamp of every domain entry of a scope.

    Args:
        entries: ``technical_report.json`` domain entries (or report domain
            dicts carrying ``exposure_score`` and ``exposure_kpis``).

    Returns:
        ``ExposurePartial(partial=True, statements=...)`` when any domain is
        stamped partial, with the engine's sentences de-duplicated and rendered in
        the active report language; a domain stamped partial without a sentence of
        its own is worded by the verdict's incomplete-assessment sentence, so the
        mark never stands without its reason. Otherwise an empty (complete) state.
    """
    statements: list[str] = []
    partial = False
    for entry in entries or ():
        if not isinstance(entry, Mapping):
            continue
        score = entry.get("exposure_score")
        kpis = entry.get("exposure_kpis")
        stamped_score = isinstance(score, Mapping) and bool(score.get("partial"))
        stamped_kpis = isinstance(kpis, Mapping) and bool(kpis.get(INCOMPLETE_CORE_PHASES_KEY))
        if not (stamped_score or stamped_kpis):
            continue
        partial = True
        sentence = _entry_sentence(entry, score if stamped_score else None)
        if sentence and sentence not in statements:
            statements.append(sentence)
    return ExposurePartial(partial=partial, statements=tuple(statements))


__all__ = ["ExposurePartial", "exposure_partial_state"]
