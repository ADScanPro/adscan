"""The executive progress report: one document model, worded once.

The board-ready progress PDF (Enterprise, on demand and attached to the periodic
digest) is rendered from the dictionary :func:`build_progress_report` returns.
Every figure in it is read from a :class:`~adscan_core.reporting.assessment_progress.PeriodSummary`
(``summarize_period``), the same derivation the assessment summary, the
regression alert and the digest read, so the PDF cannot disagree with them. This
module only chooses the period, picks the figures and words them. The renderer
(``adscan_internal.pro.reporting.progress_report_render``) only lays them out.

Pure by contract: stdlib plus sibling ``adscan_core`` modules, no clock (the
caller passes ``now``/``generated_at``), so the web backend builds the model in
the appliance, where ``adscan_internal`` is absent, and hands it to the engine
to render.

Copy rules (client-facing, English): no probability, no CVSS (ADscan's own
severity is the rating), no em dash, the status vocabulary of the shared core,
and a route that was not re-checked is named as such, never as closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Optional, Sequence

from adscan_core.reporting.control_evidence_state import (
    COUNTS_NOTE,
    NOT_A_CERTIFICATION_CLAUSE,
    RELATED_MEASURES_LABEL,
    evidence_state_labels,
)
from adscan_core.reporting.i18n import (
    _,
    format_int,
    format_percent,
    gettext,
    gettext_noop,
    join_sentences,
    pgettext,
    pgettext_noop,
    tr,
    trn,
)
from adscan_core.reporting.i18n.formatting import colon, join_items
from adscan_core.reporting.i18n.languages import LANGUAGES
from adscan_core.reporting.i18n.runtime import active_report_language
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.reporting.assessment_progress import (
    Assessment,
    build_measure_history,
    verification_method_label,
    ComplianceReading,
    HeadlineFigures,
    ItemRef,
    KindActivity,
    PeriodSummary,
    REACH_EXIT_FULL_COMPROMISE,
    REACH_LADDER,
    StartHereAction,
    TrendPoint,
    evidence_label,
    previous_period_window,
    EXPOSURE_SERIES_BAND_NOTE,
    grades_moved_by_method_note,
    grading_method_break_note,
    re_expressed_note,
    password_recovery_period_view,
)

__all__ = [
    "PRESETS",
    "PROGRESS_REPORT_KIND",
    "PROGRESS_REPORT_SCHEMA_VERSION",
    "ReportPeriod",
    "build_progress_report",
    "measure_history_view",
    "password_recovery_lines",
    "resolve_report_period",
]

#: Version of the document model. The renderer refuses a model it does not know.
PROGRESS_REPORT_SCHEMA_VERSION = 1
PROGRESS_REPORT_KIND = "executive_progress"

#: Period presets a client can pick. ``custom`` takes an explicit range.
PRESETS = ("last_month", "last_quarter", "since_onboarding", "custom")

#: Risks listed on the summary page, from the "Start here" ranking.
_TOP_RISKS = 3
#: Routes listed per list before the rest are counted.
_LIST_LIMIT = 6

#: The month abbreviations the short dates of this dense document use. Marked
#: with a context, because a language abbreviates a month differently from the
#: way it writes it out ("may" against "mayo"), and the registry carries only
#: the written-out names.
_MONTHS = (
    pgettext_noop("month abbreviation", "Jan"),
    pgettext_noop("month abbreviation", "Feb"),
    pgettext_noop("month abbreviation", "Mar"),
    pgettext_noop("month abbreviation", "Apr"),
    pgettext_noop("month abbreviation", "May"),
    pgettext_noop("month abbreviation", "Jun"),
    pgettext_noop("month abbreviation", "Jul"),
    pgettext_noop("month abbreviation", "Aug"),
    pgettext_noop("month abbreviation", "Sep"),
    pgettext_noop("month abbreviation", "Oct"),
    pgettext_noop("month abbreviation", "Nov"),
    pgettext_noop("month abbreviation", "Dec"),
)
_SEVERITIES = ("critical", "high", "medium", "low", "info")

_NOT_RECHECKED_NOTE = gettext_noop(
    "These routes keep their last known status. The checks that observe them did "
    "not run in the last assessment, so ADscan does not report them as closed."
)
_REGRESSION_NOTE = gettext_noop(
    "A regression is a route to Tier 0 executed end to end that the previous "
    "assessment did not have, or tried without getting through. A route that was "
    "only mapped never counts as one."
)
_METHOD_NOTE = gettext_noop(
    "Every figure comes from the assessments ADscan ran in this period. An item "
    "counts as closed only when an assessment observed it closed. Items your team "
    "accepted or dismissed are counted apart, and an item the last assessment could "
    "not re-check keeps its last known status. Severity is ADscan's own rating, "
    "derived from what each route reaches in this directory. The share of ordinary "
    "accounts counts the non-administrative (Tier 2) accounts that hold a route to "
    "full domain compromise, so a lower share is better. An account counts as "
    "validated only when ADscan executed its route end to end."
)


# ── Period ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ReportPeriod:
    """The ``[start, end)`` window a report covers, and how it reads."""

    start: datetime
    end: datetime
    preset: str
    label: str


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _month_abbreviation(month: int) -> str:
    return pgettext("month abbreviation", _MONTHS[month - 1])


def _day(value: Optional[datetime]) -> str:
    """``3 Nov 2026``. Empty for ``None``."""
    if value is None:
        return ""
    value = _utc(value)
    return tr(
        "{day} {month} {year}",
        day=value.day,
        month=_month_abbreviation(value.month),
        year=value.year,
    )


def _short_day(value: datetime) -> str:
    value = _utc(value)
    return tr("{day} {month}", day=value.day, month=_month_abbreviation(value.month))


def _inclusive_end(end: datetime) -> datetime:
    """The last day a ``[start, end)`` window covers, for display."""
    end = _utc(end)
    if (end.hour, end.minute, end.second, end.microsecond) == (0, 0, 0, 0):
        return end - timedelta(days=1)
    return end


def _range_label(start: datetime, end: datetime) -> str:
    return tr("{start} to {end}", start=_day(start), end=_day(_inclusive_end(end)))


def _period_phrase(period: ReportPeriod) -> str:
    """The period inside a sentence: ``in October 2026``, ``since onboarding on 10 Sep 2026``."""
    if period.preset == "since_onboarding":
        return tr("since onboarding on {date}", date=_day(period.start))
    if period.preset in ("last_month", "last_quarter"):
        return tr("in {period}", period=period.label)
    return tr(
        "between {start} and {end}",
        start=_day(period.start),
        end=_day(_inclusive_end(period.end)),
    )


def resolve_report_period(
    preset: str,
    *,
    now: datetime,
    onboarded_at: Optional[datetime] = None,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> ReportPeriod:
    """Return the window for a preset (or an explicit range for ``custom``).

    Args:
        preset: One of :data:`PRESETS`.
        now: Reference instant (the caller's clock).
        onboarded_at: The workspace's first assessment, for ``since_onboarding``.
            Without one the window starts at ``now`` minus a year, which still
            holds every assessment a new workspace can have.
        start / end: The explicit range for ``custom`` (``end`` exclusive).

    Raises:
        ValueError: for an unknown preset, or a ``custom`` range that is missing
            or not ordered.
    """
    token = str(preset or "").strip().lower()
    now = _utc(now)
    if token == "last_month":
        s, e = previous_period_window("monthly", now)
        # The written-out month is the registry's own, so a language that
        # lower-cases its months (Spanish does) gets its own form.
        month = LANGUAGES[active_report_language()].dates.month_names[s.month - 1]
        return ReportPeriod(s, e, token, tr("{month} {year}", month=month, year=s.year))
    if token == "last_quarter":
        s, e = previous_period_window("quarterly", now)
        quarter = (s.month - 1) // 3 + 1
        return ReportPeriod(s, e, token, tr("Q{quarter} {year}", quarter=quarter, year=s.year))
    if token == "since_onboarding":
        s = _utc(onboarded_at) if onboarded_at is not None else now - timedelta(days=365)
        e = now if now > s else s + timedelta(seconds=1)
        return ReportPeriod(s, e, token, tr("Since onboarding, {range}", range=_range_label(s, e)))
    if token == "custom":
        if start is None or end is None:
            raise ValueError("A custom period needs a start and an end")
        s, e = _utc(start), _utc(end)
        if e <= s:
            raise ValueError("The period end must be after its start")
        return ReportPeriod(s, e, token, _range_label(s, e))
    raise ValueError(f"Unknown period preset {preset!r}")


# ── Wording helpers ─────────────────────────────────────────────────────────


#: What a figure reads when the assessment recorded none. A figure, never a
#: zero: a zero is a measurement and this is the absence of one.
_NOT_RECORDED = gettext_noop("Not recorded")


def _days(count: int) -> str:
    return trn("{n} day", "{n} days", count, n=format_int(count))


def _closures(count: int) -> str:
    return trn(
        "{n} verified closure", "{n} verified closures", count, n=format_int(count)
    )


def _routes(count: int) -> str:
    return trn("{n} route", "{n} routes", count, n=format_int(count))


def _findings(count: int) -> str:
    return trn("{n} finding", "{n} findings", count, n=format_int(count))


def _num(value: Optional[int]) -> str:
    return gettext(_NOT_RECORDED) if value is None else format_int(value)


def _pct(value: Optional[float]) -> str:
    return gettext(_NOT_RECORDED) if value is None else format_percent(value, 0)


def _change(start: Optional[float], end: Optional[float], *, points: bool = False) -> dict[str, Any]:
    """Describe a lower-is-better change: its text and its tone.

    ``points`` says the magnitude is a number of score points rather than a
    count of items, so the unit agrees with it in the languages that inflect it.
    """
    if start is None or end is None:
        return {"display": "", "tone": "neutral"}
    diff = end - start
    if abs(diff) < 0.5:
        return {"display": gettext("No change"), "tone": "neutral"}
    magnitude = round(abs(diff))
    amount = (
        trn("{n} point", "{n} points", magnitude, n=format_int(magnitude))
        if points
        else format_int(magnitude)
    )
    if diff < 0:
        return {"display": tr("Down {amount}", amount=amount), "tone": "good"}
    return {"display": tr("Up {amount}", amount=amount), "tone": "bad"}


def _figure_rows(
    start: Optional[HeadlineFigures], end: Optional[HeadlineFigures]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, label in (
        ("routes_to_full_compromise", _("Routes to full domain compromise")),
        ("routes_executed_end_to_end", _("Of those, executed end to end")),
        ("tier0_foothold_routes", _("Routes onto a Tier 0 asset, control not yet proven")),
    ):
        a = start.get(name) if start is not None else None
        b = end.get(name) if end is not None else None
        rows.append(
            {"key": name, "label": label, "start": _num(a), "end": _num(b), **_change(a, b)}
        )
    a_with = start.ordinary_accounts_with_path if start is not None else None
    b_with = end.ordinary_accounts_with_path if end is not None else None

    def _accounts(f: Optional[HeadlineFigures]) -> str:
        if f is None or f.ordinary_accounts_with_path is None:
            return gettext(_NOT_RECORDED)
        if f.ordinary_accounts_total:
            return tr(
                "{part} of {total}",
                part=format_int(f.ordinary_accounts_with_path),
                total=format_int(f.ordinary_accounts_total),
            )
        return format_int(f.ordinary_accounts_with_path)

    rows.append(
        {
            "key": "ordinary_accounts_with_path",
            "label": _("Ordinary accounts with a path to full domain compromise"),
            "start": _accounts(start),
            "end": _accounts(end),
            **_change(a_with, b_with),
        }
    )
    # The proof half of the headline account pair, in the same unit. An
    # assessment stamped before the count existed reads "Not recorded" and no
    # change is drawn against it.
    a_val = start.validated_accounts if start is not None else None
    b_val = end.validated_accounts if end is not None else None
    if a_val is None and b_val is None:
        return rows
    rows.append(
        {
            "key": "validated_accounts",
            "label": _("Of those, validated end to end"),
            "start": _num(a_val),
            "end": _num(b_val),
            **_change(a_val, b_val),
        }
    )
    return rows


def _figures_dict(figures: Optional[HeadlineFigures]) -> dict[str, Optional[int]]:
    names = (
        "routes_to_full_compromise",
        "routes_executed_end_to_end",
        "tier0_foothold_routes",
        "ordinary_accounts_with_path",
        "ordinary_accounts_total",
        "validated_accounts",
    )
    return {n: (figures.get(n) if figures is not None else None) for n in names}


def _severity_counts(refs: Iterable[ItemRef]) -> dict[str, int]:
    counts = {s: 0 for s in _SEVERITIES}
    for ref in refs:
        token = str(ref.severity or "").lower()
        if token in counts:
            counts[token] += 1
    return {k: v for k, v in counts.items() if v}


def _lifecycle(activity: KindActivity) -> dict[str, Any]:
    return {
        "found": len(activity.found),
        "closed_verified": len(activity.closed_verified),
        "closed_by_decision": len(activity.closed_by_decision),
        "not_reevaluated": len(activity.not_reevaluated),
        "open_at_end": activity.open_at_end,
        "found_by_severity": _severity_counts(activity.found),
        "closed_by_severity": _severity_counts(activity.closed_verified),
        # The shared sentence the platform prints too (assessment_progress).
        "re_expressed_note": re_expressed_note(len(activity.re_expressed)),
    }


def _grade_notes(summary: Any) -> list[str]:
    """What the period's grades rest on, in the shared wording the platform prints.

    The today's-grade note when an assessment of the period had no stored band
    (its findings are drawn at today's grade), the series break when an
    assessment of the period is the first a new grading method graded, and how
    many grades moved because of it, counted from the bands each assessment
    stored (fourth review, item 4). Empty when none applies.
    """
    steps = tuple(getattr(summary, "steps", ()) or ())
    notes: list[str] = []
    if any(not step.bands_recorded for step in steps):
        notes.append(gettext(EXPOSURE_SERIES_BAND_NOTE))
    for step in steps:
        if step.grading_method_changed:
            version = step.grading_version or ""
            notes.append(grading_method_break_note(version))
            moved = grades_moved_by_method_note(len(step.grades_moved_by_method), version)
            if moved:
                notes.append(moved)
    return [note for note in notes if note]


def _route_entry(ref: ItemRef) -> dict[str, Any]:
    return {
        "title": ref.title,
        "domain": ref.domain,
        "evidence": evidence_label(ref.execution_status),
        "validated": ref.validated,
    }


def _limited(refs: Sequence[ItemRef]) -> tuple[list[dict[str, Any]], int]:
    shown = [_route_entry(r) for r in refs[:_LIST_LIMIT]]
    return shown, max(0, len(refs) - _LIST_LIMIT)


def _trend_series(points: Sequence[TrendPoint], value_of) -> list[dict[str, Any]]:
    """Points on a fixed 0 to 100 axis: both series are percentages."""
    series: list[dict[str, Any]] = []
    for point in points:
        value = value_of(point)
        series.append(
            {
                "label": _short_day(point.completed_at),
                "date": _day(point.completed_at),
                "value": value,
                "display": gettext(_NOT_RECORDED) if value is None else format_percent(value, 0),
                "ratio": 0.0 if value is None else max(0.0, min(1.0, float(value) / 100.0)),
                "recorded": value is not None,
            }
        )
    return series


def _first_last(series: Sequence[dict[str, Any]]) -> tuple[Optional[float], Optional[float]]:
    recorded = [p["value"] for p in series if p["recorded"]]
    if not recorded:
        return None, None
    return recorded[0], recorded[-1]


def _exposure_trend(summary: PeriodSummary) -> dict[str, Any]:
    """The share of ordinary accounts with a path, assessment by assessment.

    The headline the platform's Overview and its exposure trend lead with (the
    account pair), so this document and the platform plot the same figure. It
    replaced the route-union AD Exposure Score, whose proven half read 100% as
    soon as one route ran.
    """
    series = _trend_series(
        summary.trend,
        lambda p: p.figures.ordinary_accounts_pct if p.figures is not None else None,
    )
    first, last = _first_last(series)
    if first is None:
        line = gettext(
            "No assessment in this period recorded the ordinary accounts with a path "
            "to full domain compromise."
        )
    elif len([p for p in series if p["recorded"]]) == 1:
        line = tr(
            "{share} of ordinary accounts had a path to full domain compromise.",
            share=_pct(last),
        )
    else:
        line = tr(
            "The share of ordinary accounts with a path to full domain compromise went "
            "from {start} to {end}. Lower is better.",
            start=_pct(first),
            end=_pct(last),
        )
    return {"points": series, "available": first is not None, "line": line, **_change(first, last, points=True)}


def _count_series(points: Sequence[TrendPoint], value_of) -> list[dict[str, Any]]:
    """Points on a count axis scaled to the largest recorded count (no percentage)."""
    values = [value_of(point) for point in points]
    peak = max([v for v in values if v is not None] or [0])
    series: list[dict[str, Any]] = []
    for point, value in zip(points, values):
        series.append(
            {
                "label": _short_day(point.completed_at),
                "date": _day(point.completed_at),
                "value": value,
                "display": gettext(_NOT_RECORDED) if value is None else format_int(value),
                "ratio": 0.0 if value is None or peak <= 0 else max(0.0, min(1.0, value / peak)),
                "recorded": value is not None,
            }
        )
    return series


def _compliance_trend(summary: PeriodSummary) -> list[dict[str, Any]]:
    """One series per framework the latest assessment stamped (the ones selected).

    The series is the number of measures with open findings, assessment by
    assessment: lower is better, and a measure that moves to no findings after
    a re-test is the evidence of closure an auditor reads. No score and no
    percentage (decision of 2026-11-29).
    """
    end = summary.end
    if end is None:
        return []
    out: list[dict[str, Any]] = []
    for reading in end.compliance:

        def _value(point: TrendPoint, key: str = reading.key) -> Optional[int]:
            match = next((c for c in point.compliance if c.key == key), None)
            if match is None or match.related_measures <= 0:
                return None
            return int(match.open_findings)

        series = _count_series(summary.trend, _value)
        first, last = _first_last(series)
        out.append(
            {
                "key": reading.key,
                "label": reading.label,
                "points": series,
                "line": _compliance_line(reading),
                **_change(first, last),
            }
        )
    return out


#: History by measure (closure evidence). Fixed texts drafted by the external
#: writer (adscan-draft run ``2026-12-01-adscan-private-tool-alcance-cierre-integridad-*``).
HISTORY_LEAD = gettext_noop(
    "Each row is a framework measure, and each column an assessment. A drop to zero on a repeat "
    "assessment is evidence that findings were closed and verified. Each closure shows the date "
    "and method. These figures count open findings. They never show a degree of compliance."
)
HISTORY_CLOSED = gettext_noop("Findings closed and verified on {date} by {method}.")
HISTORY_NOT_ASSESSED = gettext_noop(
    "Cells marked as not assessed indicate that the assessment did not evaluate the measure. "
    "These cells are not counted as zero."
)
HISTORY_DOMAIN_NOTE = gettext_noop(
    "The counts in this history belong to domain {domain}, the domain the compliance view follows."
)
#: Columns (assessments) and rows (measures) the PDF prints per framework.
_HISTORY_COLUMNS = 6
_HISTORY_ROWS = 15


def measure_history_view(assessments: Sequence[Assessment]) -> dict[str, Any]:
    """The history by measure in the report's language (PDF and web console alike).

    One section per framework: the last assessments as columns, each measure
    that had open findings as a row, the cell the count (or "not assessed"), and
    the closure sentence with its date and method. Counts only.
    """
    from adscan_core.reporting.control_evidence_state import (  # noqa: PLC0415
        EVIDENCE_NOT_ASSESSED,
        evidence_state_label,
    )

    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    frameworks = build_measure_history(ordered)
    not_assessed = evidence_state_label(EVIDENCE_NOT_ASSESSED)
    sections: list[dict[str, Any]] = []
    for fw in frameworks:
        scan_ids = [p.scan_id for p in fw.measures[0].points] if fw.measures else []
        shown = scan_ids[-_HISTORY_COLUMNS:]
        columns = []
        for scan_id in shown:
            point = next(p for p in fw.measures[0].points if p.scan_id == scan_id)
            columns.append(
                {
                    "scan_id": scan_id,
                    "label": _short_day(point.completed_at),
                    "date": _day(point.completed_at),
                    "method": verification_method_label(point.method),
                }
            )
        rows = []
        for measure in fw.measures[:_HISTORY_ROWS]:
            by_scan = {p.scan_id: p for p in measure.points}
            cells = []
            for scan_id in shown:
                point = by_scan.get(scan_id)
                value = point.open_findings if point is not None else None
                cells.append(
                    {
                        "value": value,
                        "assessed": value is not None,
                        "display": not_assessed if value is None else format_int(value),
                    }
                )
            rows.append(
                {
                    "key": measure.key,
                    "citation": measure.citation,
                    "name": measure.name,
                    "cells": cells,
                    "latest_open": measure.latest_open,
                    "closed": measure.closed_at is not None,
                    "closed_at": measure.closed_at.isoformat() if measure.closed_at else None,
                    "closed_method": measure.closed_method,
                    "closed_line": (
                        tr(
                            HISTORY_CLOSED,
                            date=_day(measure.closed_at),
                            method=verification_method_label(measure.closed_method),
                        )
                        if measure.closed_at is not None
                        else ""
                    ),
                }
            )
        sections.append(
            {
                "key": fw.key,
                "label": fw.label,
                "columns": columns,
                "rows": rows,
                "more": max(0, len(fw.measures) - _HISTORY_ROWS),
            }
        )
    latest = ordered[-1] if ordered else None
    domain = latest.compliance_domain if latest is not None else ""
    return {
        "present": bool(sections),
        "lead": gettext(HISTORY_LEAD),
        "not_assessed_note": gettext(HISTORY_NOT_ASSESSED),
        "domain_note": tr(HISTORY_DOMAIN_NOTE, domain=domain) if domain else "",
        "frameworks": sections,
    }


def _period_assessments(summary: PeriodSummary) -> list[Assessment]:
    """The assessments the period's trend reads: the starting point, then the period."""
    out: list[Assessment] = []
    seen: set[str] = set()
    for assessment in ([summary.baseline] if summary.baseline is not None else []) + list(
        summary.assessments_in_period
    ):
        if assessment.scan_id not in seen:
            seen.add(assessment.scan_id)
            out.append(assessment)
    return out


def _scope_view(summary: PeriodSummary) -> dict[str, Any]:
    """The scope block of the period's last assessment (assessment_scope_block SSOT)."""
    from adscan_core.reporting.assessment_scope_block import assessment_scope_view  # noqa: PLC0415

    end = summary.end
    if end is None or not end.scope:
        return {"present": False}
    return assessment_scope_view(
        end.scope,
        frameworks=[
            {"key": c.key, "label": c.label, "evidence_counts": c.evidence_counts()}
            for c in end.compliance
        ],
    )


def _compliance_line(reading: ComplianceReading) -> str:
    """The counts by evidence state of the latest assessment, as labelled pairs."""
    counts = reading.evidence_counts()
    mark = colon()
    parts = [f"{gettext(RELATED_MEASURES_LABEL)}{mark}{format_int(counts['related_measures'])}"]
    parts += [
        f"{label}{mark}{format_int(counts[state])}"
        for state, label in evidence_state_labels().items()
    ]
    return join_items(parts)


def _higher_is_better(start: Optional[float], end: Optional[float]) -> dict[str, Any]:
    change = _change(start, end, points=True)
    tone = {"good": "bad", "bad": "good"}.get(change["tone"], change["tone"])
    return {"display": change["display"], "tone": tone}


def _top_risks(end: Optional[Assessment]) -> list[dict[str, Any]]:
    """The ranked risks of the latest assessment, as that assessment worded them.

    Each label and line was authored by the assessment that recorded it, which
    stores no language (spec D6), so they are handed to the stored-text SSOT:
    a sentence the message tables know comes back in the report's language, and
    anything else is kept as recorded and counted as a translation gap rather
    than re-worded by a document that did not derive it.
    """
    if end is None:
        return []
    actions: Sequence[StartHereAction] = end.start_here_actions or (
        (end.start_here,) if end.start_here is not None else ()
    )
    return [
        {
            "rank": i + 1,
            "label": localized_stored_text(a.label),
            "line": localized_stored_text(a.line),
            "proven": bool(a.proven),
        }
        for i, a in enumerate(actions[:_TOP_RISKS])
    ]


def _mttr(summary: PeriodSummary) -> dict[str, Any]:
    routes = summary.activity.routes
    findings = summary.activity.findings
    r_days = routes.mean_days_to_remediate
    f_days = findings.mean_days_to_remediate
    parts: list[str] = []
    if f_days is not None:
        parts.append(
            tr(
                "Findings {days} ({closures}).",
                days=_days(round(f_days)),
                closures=_closures(len(findings.remediation_days)),
            )
        )
    if r_days is not None:
        parts.append(
            tr(
                "Routes to Tier 0 {days} ({closures}).",
                days=_days(round(r_days)),
                closures=_closures(len(routes.remediation_days)),
            )
        )
    if parts:
        line = tr(
            "Mean time to remediate, from detection to the assessment that verified the fix. "
            "{measurements} Accepted and dismissed items are not counted.",
            measurements=join_sentences(parts),
        )
    else:
        line = gettext(
            "No fix was verified by an assessment in this period, so there is no "
            "remediation time to report."
        )
    return {
        "findings_days": round(f_days) if f_days is not None else None,
        "routes_days": round(r_days) if r_days is not None else None,
        "findings_closures": len(findings.remediation_days),
        "routes_closures": len(routes.remediation_days),
        "line": line,
    }


def password_recovery_lines(view: Optional[dict[str, Any]]) -> list[str]:
    """The sentences under the weak-password table, worded once.

    ``view`` is :func:`~adscan_core.reporting.assessment_progress.password_recovery_period_view`.
    The PDF prints them and the History page serves them verbatim, so the two
    cannot word the same figures differently.
    """
    if not view:
        return []
    lines: list[str] = []
    changed = int(view.get("remediated") or 0)
    if changed:
        lines.append(
            trn(
                "{n} weak password was changed during this period.",
                "{n} weak passwords were changed during this period.",
                changed,
                n=format_int(changed),
            )
        )
        for row in view.get("remediation_by_tier") or ():
            count = int(row.get("remediated") or 0)
            mean = row.get("mean_days")
            undated = int(row.get("undated") or 0)
            dated = int(row.get("dated") or 0) if row.get("dated") is not None else count - undated
            tier = row.get("label") or ""
            if mean is not None and dated:
                # The average states the count it covers: the dated changes only.
                lines.append(
                    trn(
                        "{tier}, {n} password with both dates known took {days} from recovery to change.",
                        "{tier}, {n} passwords with both dates known took {days} on average from recovery to change.",
                        dated,
                        tier=tier,
                        n=format_int(dated),
                        days=_days(round(mean)),
                    )
                )
                if undated:
                    lines.append(
                        trn(
                            "{tier}, {n} more password was changed with no date to measure and is excluded from the average.",
                            "{tier}, {n} more passwords were changed with no date to measure and are excluded from the average.",
                            undated,
                            tier=tier,
                            n=format_int(undated),
                        )
                    )
            else:
                lines.append(
                    trn(
                        "{tier}, {n} password changed with no date to measure.",
                        "{tier}, {n} passwords changed with no date to measure.",
                        count,
                        tier=tier,
                        n=format_int(count),
                    )
                )
    else:
        lines.append(gettext("No weak passwords were changed during this period."))
    end = view.get("end") or {}
    counts = end.get("counts") or {}
    pending = int(counts.get("recovery_pending") or 0)
    if pending:
        lines.append(
            trn("{n} account changed a recovered password, and its new password is still being tested, so it is not yet counted as changed or weak.", "{n} accounts changed a recovered password, and their new passwords are still being tested, so they are not yet counted as changed or weak.", pending, n=format_int(pending))
        )
    not_rechecked = int(counts.get("not_rechecked") or 0)
    if not_rechecked:
        lines.append(
            trn(
                "{n} weak password could not be re-checked in the last assessment, so it is not counted as changed.",
                "{n} weak passwords could not be re-checked in the last assessment, so they are not counted as changed.",
                not_rechecked,
                n=format_int(not_rechecked),
            )
        )
    return lines


#: The rows of the weak-password table: (state key in the reading view, label).
_PASSWORD_RECOVERY_ROWS: tuple[tuple[str, str], ...] = (
    ("still_weak", gettext_noop("Still weak in this assessment")),
    ("new", gettext_noop("Recovered in this assessment")),
    ("reused_still_weak", gettext_noop("Recovered earlier and still unchanged")),
    ("remediated", gettext_noop("Changed since ADscan recovered them")),
    ("recovery_pending", gettext_noop("Changed, new password still being tested")),
    ("not_rechecked", gettext_noop("Not re-checked in this assessment")),
)


def _reading_value(reading: Optional[dict[str, Any]], key: str) -> Optional[int]:
    if not reading:
        return None
    if key == "still_weak":
        return int(reading.get("still_weak") or 0)
    return int((reading.get("counts") or {}).get(key) or 0)


def _password_recovery(summary: PeriodSummary) -> dict[str, Any]:
    """Weak passwords at the start and end of the period, and the ones changed.

    ``present`` is False when no assessment of the period recorded the figures.
    A column whose assessment recorded nothing reads "Not recorded", never 0.
    """
    view = password_recovery_period_view(summary.password_recovery)
    if view is None:
        return {"present": False}
    not_recorded = gettext("Not recorded")
    start, end = view.get("start"), view.get("end")

    def _cell(reading: Optional[dict[str, Any]], key: str) -> str:
        value = _reading_value(reading, key)
        return not_recorded if value is None else format_int(value)

    return {
        "present": True,
        "start_assessment": (
            _day(summary.baseline.completed_at) if summary.baseline is not None else ""
        ),
        "end_assessment": _day(summary.end.completed_at) if summary.end is not None else "",
        "rows": [
            {"key": key, "label": gettext(label), "start": _cell(start, key), "end": _cell(end, key)}
            for key, label in _PASSWORD_RECOVERY_ROWS
        ],
        "remediated": int(view.get("remediated") or 0),
        "lines": password_recovery_lines(view),
    }


#: Accounts named in the regressions block before "and N more".
_REACH_ACCOUNT_LIMIT = 8


def _reach(
    summary: PeriodSummary, reach_label: Optional[Callable[[str], str]]
) -> dict[str, Any]:
    """Accounts per Compromise Reach class at the start and end of the period.

    Read from the per-scan figures the scans stamped (``build_reach_series``)
    and the account transitions between the period's first and last
    assessments. ``present`` is False when no assessment of the period
    recorded reach, or when the caller passed no label owner.
    """
    series = [p for p in summary.reach_series if p.by_class is not None]
    if reach_label is None or not series:
        return {"present": False}
    start, end = series[0], series[-1]
    rows = [
        {
            "class": cls,
            "label": reach_label(cls),
            "start": int(start.by_class.get(cls) or 0),
            "end": int(end.by_class.get(cls) or 0),
        }
        for cls in REACH_LADDER
    ]
    lines: list[str] = []
    moves = summary.overall.reach if summary.overall is not None else None
    if moves is not None:
        lines.append(
            tr(
                "Compared with the first assessment of the period, accounts that reach "
                "less: {lowered}; that reach more: {raised}; seen for the first time: {entered}.",
                lowered=format_int(len(moves.lowered)),
                raised=format_int(len(moves.raised)),
                entered=format_int(len(moves.entered)),
            )
        )
        if moves.not_observed:
            lines.append(
                trn(
                    "{n} account the earlier assessment placed on a route was not observed "
                    "in the last one, so it is not counted as fixed.",
                    "{n} accounts the earlier assessment placed on a route were not observed "
                    "in the last one, so they are not counted as fixed.",
                    moves.not_observed,
                    n=format_int(moves.not_observed),
                )
            )
    for exit_figure in summary.reach_exit:
        if exit_figure.mean_days is None:
            continue
        days = _days(round(exit_figure.mean_days))
        count = exit_figure.exited
        if exit_figure.scope == REACH_EXIT_FULL_COMPROMISE:
            lines.append(
                trn(
                    "Accounts took {days} on average to stop reaching full domain "
                    "compromise ({n} account).",
                    "Accounts took {days} on average to stop reaching full domain "
                    "compromise ({n} accounts).",
                    count,
                    days=days,
                    n=format_int(count),
                )
            )
        else:
            lines.append(
                trn(
                    "Accounts took {days} on average to stop reaching Tier 0 ({n} account).",
                    "Accounts took {days} on average to stop reaching Tier 0 ({n} accounts).",
                    count,
                    days=days,
                    n=format_int(count),
                )
            )
    return {
        "present": True,
        "start_assessment": _day(start.completed_at),
        "end_assessment": _day(end.completed_at),
        "rows": rows,
        "lines": lines,
    }


def _verdict(summary: PeriodSummary, period: ReportPeriod) -> dict[str, str]:
    start = summary.baseline.figures if summary.baseline is not None else None
    end = summary.end.figures if summary.end is not None else None
    a = start.routes_to_full_compromise if start is not None else None
    b = end.routes_to_full_compromise if end is not None else None
    routes = summary.activity.routes
    regressions = len(summary.regressions.new_validated_routes) + len(
        summary.regressions.newly_succeeding_routes
    )
    if a is not None and b is not None and a != b:
        headline = tr(
            "Routes to full domain compromise went from {start} to {end} {period}.",
            start=format_int(a),
            end=format_int(b),
            period=_period_phrase(period),
        )
    elif b is not None:
        headline = tr(
            "Routes to full domain compromise held at {count} {period}.",
            count=format_int(b),
            period=_period_phrase(period),
        )
    else:
        headline = tr(
            "Progress on Active Directory exposure {period}.", period=_period_phrase(period)
        )
    sub: list[str] = []
    if routes.closed_verified:
        sub.append(
            trn(
                "{n} route to Tier 0 closed and verified by an assessment.",
                "{n} routes to Tier 0 closed and verified by an assessment.",
                len(routes.closed_verified),
                n=format_int(len(routes.closed_verified)),
            )
        )
    if regressions:
        sub.append(
            trn(
                "{n} new route to Tier 0 executed end to end, reported as a regression.",
                "{n} new routes to Tier 0 executed end to end, reported as regressions.",
                regressions,
                n=format_int(regressions),
            )
        )
    if routes.not_reevaluated:
        sub.append(
            trn(
                "{n} route not re-checked in the last assessment, kept open.",
                "{n} routes not re-checked in the last assessment, kept open.",
                len(routes.not_reevaluated),
                n=format_int(len(routes.not_reevaluated)),
            )
        )
    tone = "bad" if regressions else ("good" if routes.closed_verified else "neutral")
    return {"headline": headline, "sub": join_sentences(sub), "tone": tone}


def _coverage(summary: PeriodSummary) -> dict[str, Any]:
    count = len(summary.assessments_in_period)
    days = summary.days_since_last_verification
    sentences: list[str] = []
    if count:
        sentences.append(
            trn(
                "{n} assessment completed in this period.",
                "{n} assessments completed in this period.",
                count,
                n=format_int(count),
            )
        )
    else:
        sentences.append(gettext("No assessment completed in this period."))
    if summary.last_verified_at is not None:
        sentences.append(
            tr(
                "The most recent verification was on {date}, {days} before the end of the period.",
                date=_day(summary.last_verified_at),
                days=_days(days or 0),
            )
        )
    else:
        sentences.append(gettext("This workspace has not been assessed yet."))
    if summary.next_scheduled_at is not None:
        sentences.append(
            tr(
                "The next scheduled assessment is on {date}.",
                date=_day(summary.next_scheduled_at),
            )
        )
    line = join_sentences(sentences)
    return {
        "assessments_in_period": count,
        "last_verified": _day(summary.last_verified_at),
        "days_since_last_verification": days,
        "next_scheduled": _day(summary.next_scheduled_at),
        "line": line,
    }


def _since_onboarding(cumulative: Optional[PeriodSummary]) -> Optional[dict[str, Any]]:
    if cumulative is None or not cumulative.has_assessment:
        return None
    routes = len(cumulative.activity.routes.closed_verified)
    findings = len(cumulative.activity.findings.closed_verified)
    since = _day(cumulative.assessments_in_period[0].completed_at)
    # ``closed_findings``, not ``findings``: a placeholder name travels verbatim
    # into every translation, and the product vocabulary reserves the bare word
    # for the finding itself (glossary_es).
    line = tr(
        "Since onboarding on {date}, {routes} to Tier 0 and {closed_findings} closed and "
        "verified by an assessment.",
        date=since,
        routes=_routes(routes),
        closed_findings=_findings(findings),
    )
    return {
        "since": since,
        "routes_closed_verified": routes,
        "findings_closed_verified": findings,
        "assessments": len(cumulative.assessments_in_period),
        "line": line,
    }


# ── Public API ──────────────────────────────────────────────────────────────


def build_progress_report(
    summary: PeriodSummary,
    *,
    since_onboarding: Optional[PeriodSummary],
    workspace_name: str,
    period: ReportPeriod,
    generated_at: datetime,
    client_name: Optional[str] = None,
    reach_label: Optional[Callable[[str], str]] = None,
) -> dict[str, Any]:
    """Return the JSON-safe document model of the executive progress report.

    Args:
        summary: ``summarize_period`` over ``period``.
        since_onboarding: ``summarize_period`` from the first assessment to the
            end of ``period``, for the cumulative line (``None`` to omit it).
        workspace_name: The workspace (shown when there is no client name).
        period: The resolved window.
        generated_at: When the report is generated (the caller's clock).
        client_name: Optional client display name for the masthead.
        reach_label: The Compromise Reach label owner (class -> short client
            label, ``compromise_class.compromise_reach_label_short``). Without
            it the account-reach block is omitted.

    A period with no assessment carries the coverage line and nothing else, so
    an older scan's numbers can never read as the period's state.
    """
    base: dict[str, Any] = {
        "schema_version": PROGRESS_REPORT_SCHEMA_VERSION,
        "kind": PROGRESS_REPORT_KIND,
        "title": gettext("Executive Progress Report"),
        "workspace": workspace_name,
        "client_name": client_name or "",
        "subject": client_name or workspace_name,
        "generated_at": _utc(generated_at).isoformat(),
        "generated": _day(generated_at),
        "period": {
            "start": period.start.isoformat(),
            "end": period.end.isoformat(),
            "preset": period.preset,
            "label": period.label,
            "range": _range_label(period.start, period.end),
        },
        "has_assessment": summary.has_assessment,
        "coverage": _coverage(summary),
        "method_note": gettext(_METHOD_NOTE),
    }
    if not summary.has_assessment:
        return {
            **base,
            "verdict": {
                "headline": tr(
                    "No assessment completed {period}.", period=_period_phrase(period)
                ),
                "sub": gettext(
                    "This report states only when the environment was last verified. "
                    "Figures from an earlier assessment are not presented as this period's state."
                ),
                "tone": "neutral",
            },
            "routes_to_tier0": None,
            "lifecycle": None,
            "regressions": None,
            "reach": {"present": False},
            "password_recovery": {"present": False},
            "not_rechecked": None,
            "mttr": None,
            "exposure_trend": None,
            "compliance": [],
            "compliance_note": gettext(COUNTS_NOTE),
            "compliance_clause": gettext(NOT_A_CERTIFICATION_CLAUSE),
            "measure_history": {"present": False},
            "scope": {"present": False},
            "top_risks": None,
            "since_onboarding": None,
        }

    start_figures = summary.baseline.figures if summary.baseline is not None else None
    end_figures = summary.end.figures if summary.end is not None else None
    regressions = summary.regressions
    regression_refs = (*regressions.new_validated_routes, *regressions.newly_succeeding_routes)
    regression_items, regression_more = _limited(regression_refs)
    stale_items, stale_more = _limited(summary.activity.routes.not_reevaluated)
    start_label = (
        _day(summary.baseline.completed_at) if summary.baseline is not None else ""
    )
    return {
        **base,
        "verdict": _verdict(summary, period),
        "routes_to_tier0": {
            "start_assessment": start_label,
            "end_assessment": _day(summary.end.completed_at) if summary.end else "",
            "start": _figures_dict(start_figures),
            "end": _figures_dict(end_figures),
            "rows": _figure_rows(start_figures, end_figures),
            "baseline_note": (
                ""
                if summary.baseline is not None and not summary.baseline_in_period
                else gettext("The first assessment in this period is the starting point.")
            ),
        },
        "lifecycle": {
            "routes": _lifecycle(summary.activity.routes),
            "findings": {
                **_lifecycle(summary.activity.findings),
                "grade_notes": _grade_notes(summary),
            },
        },
        "regressions": {
            "count": len(regression_refs)
            + (len(regressions.reach_raised) if reach_label is not None else 0),
            "routes": regression_items,
            "more": regression_more,
            "domains_newly_compromised": list(regressions.domains_newly_compromised),
            "note": gettext(_REGRESSION_NOTE),
            # Accounts whose reach rose to full domain compromise or Tier 0
            # control (the alert's reach regression), shown with their class.
            "accounts": [
                {"label": change.label, "reach": reach_label(change.current_class)}
                for change in regressions.reach_raised[:_REACH_ACCOUNT_LIMIT]
            ]
            if reach_label is not None
            else [],
            "accounts_more": max(0, len(regressions.reach_raised) - _REACH_ACCOUNT_LIMIT)
            if reach_label is not None
            else 0,
        },
        "not_rechecked": {
            "count": len(summary.activity.routes.not_reevaluated),
            "routes": stale_items,
            "more": stale_more,
            "note": gettext(_NOT_RECHECKED_NOTE),
        },
        "mttr": _mttr(summary),
        "reach": _reach(summary, reach_label),
        "password_recovery": _password_recovery(summary),
        "exposure_trend": _exposure_trend(summary),
        "compliance": _compliance_trend(summary),
        # Beside the per-framework counts: they are not a degree of compliance,
        # and the fixed clause (control_evidence_state SSOT).
        "compliance_note": gettext(COUNTS_NOTE),
        "compliance_clause": gettext(NOT_A_CERTIFICATION_CLAUSE),
        # Open findings per measure across the period's assessments, with the
        # date and method of each verified closure (assessment_progress SSOT).
        "measure_history": measure_history_view(_period_assessments(summary)),
        # The fixed scope block of the period's last assessment.
        "scope": _scope_view(summary),
        "top_risks": _top_risks(summary.end),
        "since_onboarding": _since_onboarding(since_onboarding),
    }
