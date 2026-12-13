"""Operator-stop coverage: the client-facing statement for a stopped step, derived once.

The scan control plane (:mod:`adscan_core.scan_control`) lets the operator stop
a long step and keep what it found, skip the rest of a phase, or stop the whole
assessment. Under the Exposure-Validation doctrine every such stop is a **data
gap**, in the family of ``unsupported`` and the bounded-computation gaps: the
deliverable states what was stopped, how far it got and what that leaves
unexamined, and a stopped step never reads as a step that ran and found nothing.

This module is the SSOT for both halves, mirroring
:mod:`adscan_core.reporting.host_enrichment_coverage`:

* :func:`build_operator_stop_entry` turns one stop into the entry persisted by
  :func:`adscan_core.reporting.technical_report.record_operator_stop` under
  ``domains[<domain>]["operator_stop_coverage"]``; and
* :func:`operator_stop_coverage_view` / :func:`merge_operator_stop_coverage`
  turn the persisted blocks into the render-ready shape the PDF report, the LITE
  report and the web platform all read, so the three surfaces cannot word the
  same gap differently.

Pure logic: no IO, no console, no network.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.formatting import format_int
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import active_report_language, gettext, gettext_noop, tr, trn

#: Per-domain key the block lives under in ``technical_report.json``.
OPERATOR_STOP_COVERAGE_KEY = "operator_stop_coverage"

ACTION_SKIP_STEP = "skip_step"
ACTION_SKIP_PHASE = "skip_phase"
ACTION_ABORT_SCAN = "abort_scan"
#: The operator finished the scan early ("Finish now"): the phases left were not
#: run, the report was written with what was found.
ACTION_FINISH_SCAN = "finish_scan"
_ACTIONS = (ACTION_SKIP_STEP, ACTION_SKIP_PHASE, ACTION_ABORT_SCAN, ACTION_FINISH_SCAN)

#: Cap on persisted entries per domain (a scan with dozens of stops is noise).
MAX_ENTRIES_PER_DOMAIN = 25


#: Leading words that are proper nouns and keep their capital mid-sentence.
_PROPER_LEADING_WORDS = frozenset({"Kerberos", "Windows", "Active", "Microsoft", "NTLM"})

#: The count units the scan control plane's long steps declare, marked so the
#: progress clause reads in the report language (an unknown unit stays as given
#: and a non-English render records the gap).
_KNOWN_UNITS: tuple[str, ...] = (
    gettext_noop("hosts"),
    gettext_noop("shares"),
    gettext_noop("candidate usernames"),
    gettext_noop("host checks"),
    gettext_noop("connections"),
    gettext_noop("candidate routes"),
    gettext_noop("users"),
    gettext_noop("spray rounds"),
    gettext_noop("routes"),
    gettext_noop("objects"),
    gettext_noop("logins"),
    gettext_noop("items"),
    gettext_noop("files"),
    gettext_noop("edges"),
    gettext_noop("database servers"),
    gettext_noop("candidates"),
    gettext_noop("attempts"),
    gettext_noop("accounts"),
    gettext_noop("minutes"),
    gettext_noop("steps"),
    gettext_noop("actions"),
    gettext_noop("builds"),
    gettext_noop("cracking passes"),
    gettext_noop("hash groups"),
    gettext_noop("MB"),
    gettext_noop("documents"),
)

#: The labels of the long steps the scan control plane declares, and the titles
#: of the scan phases, marked so a stop reads in the report language. The scan
#: stores them in English; :func:`operator_stop_statement` looks each one up.
#: ``tests/unit/i18n/test_scan_step_labels_translated.py`` collects every label,
#: unit and phase title the engine declares and fails when one is missing here.
_STEP_LABELS: tuple[str, ...] = (
    gettext_noop("Audit wordlist download"),
    gettext_noop("Cracking protected documents"),
    gettext_noop("Credential cracking"),
    gettext_noop("DC candidate discovery"),
    gettext_noop("DPAPI bulk dump"),
    gettext_noop("Generating the remediation plan"),
    gettext_noop("Important port scan"),
    gettext_noop("LSA bulk dump"),
    gettext_noop("LSASS bulk dump"),
    gettext_noop("Local admin reuse check"),
    gettext_noop("Local credential reuse check"),
    gettext_noop("Measuring remediation impact"),
    gettext_noop("Owned account privilege check"),
    gettext_noop("Password recovery"),
    gettext_noop("Password recovery after the assessment"),
    gettext_noop("Preparing the remediation choices"),
    gettext_noop("SAM bulk dump"),
    gettext_noop("Simulating the selected remediation"),
    gettext_noop("Waiting for a user to browse a baited folder"),
    gettext_noop("Waiting for background password cracks"),
    gettext_noop("Waiting for the domain controller to finish starting"),
    gettext_noop("Waiting for the target user to log on"),
    gettext_noop("Waiting for Group Policy to apply on the target"),
    gettext_noop("Validating attack routes"),
    gettext_noop("Validating remaining routes"),
    gettext_noop("Attack route"),
)
_PHASE_TITLES: tuple[str, ...] = (
    gettext_noop("Exposure Validation"),
    gettext_noop("CVE Verification"),
    gettext_noop("Network Preflight"),
    gettext_noop("Unauthenticated Attack Surface"),
)

#: The label of one route inside a route offer (``route_execution_control``):
#: "<offer label>, route 7 of 23".
_ROUTE_OF_OFFER = re.compile(r"^(?P<label>.+), route (?P<done>\d+) of (?P<total>\d+)$")


def _step_label(label: str) -> str:
    """A stored step label in the report language (the per-route form is rebuilt)."""
    match = _ROUTE_OF_OFFER.match(label)
    if match:
        return tr(
            "{label}, route {done} of {total}",
            label=gettext(match.group("label")),
            done=format_int(int(match.group("done"))),
            total=format_int(int(match.group("total"))),
        )
    return gettext(label)


def _the(label: str) -> str:
    """``"Password spraying"`` -> ``"the password spraying"``; acronyms kept."""
    text = _step_label(str(label or "").strip()) if str(label or "").strip() else ""
    if not text:
        return gettext("the step")
    first = text.split(" ", 1)[0]
    if not (first in _PROPER_LEADING_WORDS or first.isupper() or not first[:1].isupper()):
        text = f"{text[0].lower()}{text[1:]}"
    return tr("the {label}", label=text)


def _sentence(text: str) -> str:
    text = text.strip()
    return text[:1].upper() + text[1:] if text else text


def _unit(unit: str) -> str:
    return gettext(unit) if unit else ""


def _progress_clause(examined: int | None, total: int | None, unit: str) -> str:
    """``" after 3 of 10 hosts"`` (leading space), or ``""`` with no progress."""
    if examined is None or total is None or total <= 0:
        return ""
    if unit:
        clause = tr(
            "after {examined} of {total} {unit}",
            examined=format_int(examined),
            total=format_int(total),
            unit=_unit(unit),
        )
    else:
        clause = tr("after {examined} of {total}", examined=format_int(examined), total=format_int(total))
    return f" {clause}"


def _remaining_clause(examined: int | None, total: int | None, unit: str) -> str:
    if examined is None or total is None or total <= 0:
        return ""
    remaining = max(0, total - examined)
    if remaining <= 0:
        return ""
    if unit:
        sentence = trn(
            "The remaining {n} {unit} was not examined.",
            "The remaining {n} {unit} were not examined.",
            remaining,
            n=format_int(remaining),
            unit=_unit(unit),
        )
    else:
        sentence = trn(
            "The remaining {n} was not examined.",
            "The remaining {n} were not examined.",
            remaining,
            n=format_int(remaining),
        )
    return f" {sentence}"


#: ``source`` of a stop the engagement scope asked for: the directory showed
#: the account the scan signs in with to be one the client excluded. Nobody
#: pressed anything, so it is never worded as the operator's decision.
SOURCE_ENGAGEMENT_SCOPE = "engagement_scope"


def operator_stop_statement(
    *,
    action: str,
    label: str = "",
    phase_title: str = "",
    examined: int | None = None,
    total: int | None = None,
    unit: str = "",
    source: str = "",
    not_started: bool = False,
    requested_by: str = "",
) -> str:
    """Return the client-facing sentence for one stop, in the report language.

    States what was stopped, how far it got and what was left unexamined. Never
    gives an internal reason, never names a tool, and never lets the stopped
    work read as complete. The step label, phase title and unit are the scan
    control plane's English; each reads translated when a table carries it.
    """
    progress = _progress_clause(examined, total, unit)
    remaining = _remaining_clause(examined, total, unit)
    step = _the(label) if label else ""
    phase = tr("the {title} phase", title=gettext(phase_title)) if phase_title else gettext("the current phase")
    if action == ACTION_SKIP_STEP:
        subject = step or gettext("a step")
        return _sentence(
            tr(
                "{subject} was stopped by the operator{progress}. Results found up to "
                "that point are included in this report.",
                subject=subject,
                progress=progress,
            )
            + remaining
        )
    if action == ACTION_SKIP_PHASE:
        same = bool(label) and str(label).strip().lower() == str(phase_title).strip().lower()
        if same:
            during = progress
        elif step:
            during = " " + tr("during {step}", step=step) + progress
        else:
            during = ""
        return _sentence(
            tr(
                "{phase} was cut short by the operator{during}. Results found up to "
                "that point are included in this report; the rest of the phase was "
                "not run.",
                phase=phase,
                during=during,
            )
        )
    if action == ACTION_FINISH_SCAN:
        who = str(requested_by or "").strip()
        if who and not_started:
            return _sentence(
                tr(
                    "{phase} was not run because {who} finished the assessment early.",
                    phase=phase,
                    who=who,
                )
            )
        if who:
            return _sentence(
                tr(
                    "the assessment was finished early by {who} during {phase}. Results "
                    "found up to that point are included in this report; the phases that "
                    "would have run afterwards were not run.",
                    who=who,
                    phase=phase,
                )
            )
        if not_started:
            return _sentence(
                tr(
                    "{phase} was not run because the operator finished the assessment early.",
                    phase=phase,
                )
            )
        return _sentence(
            tr(
                "the operator finished the assessment early during {phase}. Results "
                "found up to that point are included in this report; the phases that "
                "would have run afterwards were not run.",
                phase=phase,
            )
        )
    where = tr("during {step}", step=step) + progress if step else tr("during {step}", step=phase)
    if source == SOURCE_ENGAGEMENT_SCOPE:
        return _sentence(
            tr(
                "the assessment stopped {where}: the directory showed that the account "
                "it signs in with is excluded from the engagement scope. Results found "
                "up to that point are included in this report; the checks that would "
                "have run afterwards were not run.",
                where=where,
            )
        )
    return _sentence(
        tr(
            "the assessment was stopped by the operator {where}. Results found up to "
            "that point are included in this report; the checks that would have run "
            "afterwards were not run.",
            where=where,
        )
    )


def build_operator_stop_entry(
    *,
    action: str,
    step_id: str = "",
    label: str = "",
    phase_id: str = "",
    phase_title: str = "",
    examined: int | None = None,
    total: int | None = None,
    unit: str = "",
    source: str = "",
    not_started: bool = False,
    requested_by: str = "",
) -> dict[str, Any]:
    """Build one persisted entry (always carries ``statement``).

    ``not_started`` is written only for a ``finish_scan`` entry; ``requested_by``
    for it always and for any other action when known (additive keys).
    """
    clean_action = action if action in _ACTIONS else ACTION_ABORT_SCAN
    examined_value = None if examined is None else max(0, int(examined))
    total_value = None if total is None else max(examined_value or 0, int(total))
    entry: dict[str, Any] = {
        "action": clean_action,
        "step_id": str(step_id or ""),
        "label": str(label or ""),
        "phase_id": str(phase_id or ""),
        "phase_title": str(phase_title or ""),
        "examined": examined_value,
        "total": total_value,
        "unit": str(unit or ""),
        "source": str(source or ""),
        "statement": operator_stop_statement(
            action=clean_action,
            label=label,
            phase_title=phase_title,
            examined=examined_value,
            total=total_value,
            unit=unit,
            source=str(source or ""),
            not_started=bool(not_started),
            requested_by=str(requested_by or ""),
        ),
    }
    if clean_action == ACTION_FINISH_SCAN:
        entry["not_started"] = bool(not_started)
        entry["requested_by"] = str(requested_by or "")
    elif str(requested_by or "").strip():
        # Additive: who asked for a skip, so the platform can say who cut a phase short.
        entry["requested_by"] = str(requested_by).strip()
    return entry


def finish_scan_summary(blocks: Iterable[Any]) -> dict[str, Any] | None:
    """Who finished the scan early and how many phases did not run, or ``None``.

    ``blocks`` are the per-domain ``operator_stop_coverage`` blocks. The ONE
    reading the platform's worker (to land the scan completed, not failed) and
    the web ("Finished early by <user>: N phases not run") share.
    """
    found = False
    requested_by = ""
    phases: list[str] = []
    for block in blocks or ():
        if not isinstance(block, Mapping):
            continue
        for stop in block.get("stops") or ():
            if not isinstance(stop, Mapping) or stop.get("action") != ACTION_FINISH_SCAN:
                continue
            found = True
            requested_by = requested_by or str(stop.get("requested_by") or "")
            if stop.get("not_started"):
                title = str(stop.get("phase_title") or stop.get("phase_id") or "").strip()
                if title and title not in phases:
                    phases.append(title)
    if not found:
        return None
    return {"requested_by": requested_by, "phases_not_run": phases}


def append_operator_stop(block: Any, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``block`` with ``entry`` appended (same step and action: replaced)."""
    stops: list[dict[str, Any]] = []
    if isinstance(block, Mapping):
        stops = [dict(s) for s in block.get("stops") or [] if isinstance(s, Mapping)]
    key = (entry.get("action"), entry.get("step_id"), entry.get("phase_id"))
    stops = [s for s in stops if (s.get("action"), s.get("step_id"), s.get("phase_id")) != key]
    stops.append(dict(entry))
    return {"stops": stops[-MAX_ENTRIES_PER_DOMAIN:]}


#: Heading of the block when every stop was asked for by an operator.
OPERATOR_STOP_HEADING = gettext_noop("Stopped by the operator")
#: Heading when at least one stop was not an operator's: the engagement scope
#: ended the run. Nobody chose it, so the block must not say an operator did.
STOPPED_EARLY_HEADING = gettext_noop("Stopped before the end")
#: The words every operator-stop sentence carries and no other stop does. The
#: web mirrors this marker to pick the heading from the live sentences.
OPERATOR_STOP_MARKER = "by the operator"


def operator_stop_heading(stops: Iterable[Any]) -> str:
    """The heading the stop block is drawn under, on every surface."""
    for stop in stops or ():
        if isinstance(stop, Mapping) and str(stop.get("source") or "") == SOURCE_ENGAGEMENT_SCOPE:
            return gettext(STOPPED_EARLY_HEADING)
    return gettext(OPERATOR_STOP_HEADING)


def operator_stop_coverage_view(block: Any) -> dict[str, Any]:
    """Render-ready view of one persisted block.

    Returns ``has_gap``, ``heading``, ``statements`` (client sentences, in
    order) and ``stops`` (the machine entries). An absent or unreadable block
    yields ``has_gap=False``: a scan nobody stopped renders exactly as before.
    """
    stops: list[dict[str, Any]] = []
    if isinstance(block, Mapping):
        for raw in block.get("stops") or []:
            if isinstance(raw, Mapping) and str(raw.get("statement") or "").strip():
                stops.append(dict(raw))
    statements = []
    translated = active_report_language() != SOURCE_LANGUAGE
    for stop in stops:
        statement = str(stop.get("statement") or "").strip()
        if translated:
            statement = _statement_in_report_language(stop) or statement
        if statement and statement not in statements:
            statements.append(statement)
    return {
        "has_gap": bool(statements),
        "heading": operator_stop_heading(stops),
        "statements": statements,
        "stops": stops,
    }


def _statement_in_report_language(stop: Mapping[str, Any]) -> str:
    """Re-word a recorded stop from its recorded fields (the recorded sentence is English)."""
    action = str(stop.get("action") or "")
    if action not in _ACTIONS:
        return ""

    def _count(key: str) -> int | None:
        value = stop.get(key)
        try:
            return None if value is None else max(0, int(value))
        except (TypeError, ValueError):
            return None

    return operator_stop_statement(
        action=action,
        label=str(stop.get("label") or ""),
        phase_title=str(stop.get("phase_title") or ""),
        examined=_count("examined"),
        total=_count("total"),
        unit=str(stop.get("unit") or ""),
        source=str(stop.get("source") or ""),
        not_started=bool(stop.get("not_started")),
        requested_by=str(stop.get("requested_by") or ""),
    )


def _with_section_gaps(view: dict[str, Any], entries: Iterable[Any]) -> dict[str, Any]:
    """Add what each stop left unassessed, section by section, after the stops.

    The stop sentences say what the operator stopped; these say which parts of
    the report rest on it (``phase_section_coverage``), so a section the stop
    kept from running never reads as a clean result. Attack-path mapping is
    stated by the attack-path coverage block instead, so it reads once.
    """
    from adscan_core.reporting.phase_section_coverage import (  # noqa: PLC0415
        SECTION_ATTACK_PATHS,
        section_statements,
    )

    extra = section_statements(entries, exclude=(SECTION_ATTACK_PATHS,))
    if not extra:
        return view
    statements = list(view.get("statements") or [])
    for line in extra:
        if line not in statements:
            statements.append(line)
    return {**view, "has_gap": True, "statements": statements, "section_statements": extra}


def operator_stop_coverage_view_for_entry(entry: Any) -> dict[str, Any]:
    """One domain's view: its recorded stops, then the sections they left unassessed."""
    block = entry.get(OPERATOR_STOP_COVERAGE_KEY) if isinstance(entry, Mapping) else None
    return _with_section_gaps(operator_stop_coverage_view(block), [entry])


def merge_operator_stop_coverage(domain_entries: Iterable[Any]) -> dict[str, Any]:
    """Merge every domain's block into one view (statements de-duplicated)."""
    entries = [entry for entry in domain_entries or [] if isinstance(entry, Mapping)]
    merged: list[dict[str, Any]] = []
    for entry in entries:
        view = operator_stop_coverage_view(entry.get(OPERATOR_STOP_COVERAGE_KEY))
        merged.extend(view["stops"])
    return _with_section_gaps(operator_stop_coverage_view({"stops": merged}), entries)


__all__ = [
    "OPERATOR_STOP_HEADING",
    "OPERATOR_STOP_MARKER",
    "STOPPED_EARLY_HEADING",
    "operator_stop_heading",
    "ACTION_ABORT_SCAN",
    "ACTION_FINISH_SCAN",
    "finish_scan_summary",
    "ACTION_SKIP_PHASE",
    "ACTION_SKIP_STEP",
    "OPERATOR_STOP_COVERAGE_KEY",
    "append_operator_stop",
    "build_operator_stop_entry",
    "merge_operator_stop_coverage",
    "operator_stop_coverage_view_for_entry",
    "operator_stop_coverage_view",
    "operator_stop_statement",
    "SOURCE_ENGAGEMENT_SCOPE",
]
