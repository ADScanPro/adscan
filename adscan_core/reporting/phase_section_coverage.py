"""Which report sections a phase that did not run, or was cut short, leaves unassessed.

A "Skip phase" or a "Finish now" (``adscan_core.scan_control``) ends a phase
early or keeps it from running at all. The stop itself is declared
(``operator_stop_coverage``), but every section of the report and of the web
platform that RESTS on that phase would still read as a clean result: an attack
path section with no routes reads "no path found", a spraying section with no
weak password reads "no weak password", a domain nobody tried to compromise
reads "the domain held". Under the Exposure-Validation doctrine (CLAUDE.md §
"A stop is a declared gap, never a complete-looking result") each of those is a
data gap, and this module is the one place that says which.

* :data:`SECTION_PHASES` maps each client-facing section to the scan phases its
  result depends on. It is the single map: a new section declares its phases
  here, and ``tests/unit/services/test_phase_section_coverage.py`` fails when a
  section names an unknown phase or an assessed phase feeds no section.
* :func:`section_coverage` reads one ``technical_report.json`` domain entry (its
  ``assessment.incomplete_phases`` written by ``scan_progress.mark_phase_incomplete``
  and its ``operator_stop_coverage``) and returns, per section the operator's
  stop touched, whether it was ``not_assessed`` or ``partly_assessed``, and the
  sentence that says so.
* :func:`verdict_missing_phases` is what the compromise verdict needs: the core
  phases that did not complete, so a domain the scan stopped short of never
  reads "held".

Only gaps an OPERATOR caused are worded here (a Skip phase, a Finish now): a
phase cut short by a lost domain controller is already declared by its own
record and ends the run as incomplete without a report.

Pure logic, stdlib and the i18n runtime only: the engine, both report tiers and
the web backend import it.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n import format_list, gettext, gettext_noop, tr

#: Reason-token prefix ``scan_control_bridge`` writes for an operator stop.
OPERATOR_STOP_REASON_PREFIX = "operator_stop"

STATE_NOT_ASSESSED = "not_assessed"
STATE_PARTLY_ASSESSED = "partly_assessed"

SECTION_ATTACK_PATHS = "attack_paths"
SECTION_ROUTE_VALIDATION = "route_validation"
SECTION_DOMAIN_INTELLIGENCE = "domain_intelligence"
SECTION_PASSWORD_HYGIENE = "password_hygiene"
SECTION_PASSWORD_SPRAYING = "password_spraying"
SECTION_SHARE_EXPOSURE = "share_exposure"
SECTION_UNAUTHENTICATED_SURFACE = "unauthenticated_surface"
SECTION_CVE_VERIFICATION = "cve_verification"
SECTION_COMPLIANCE = "compliance"
SECTION_EXPOSURE_SCORE = "exposure_score"

#: Section -> the scan phases (``scan_phases.SCAN_PHASES`` ids) its result rests
#: on. Order is the order the sections are stated in.
SECTION_PHASES: dict[str, tuple[str, ...]] = {
    SECTION_ATTACK_PATHS: ("domain_collection", "attack_paths_discovery"),
    SECTION_ROUTE_VALIDATION: ("attack_paths_discovery", "post_compromise_validation"),
    SECTION_DOMAIN_INTELLIGENCE: ("domain_collection", "domain_analysis"),
    SECTION_PASSWORD_HYGIENE: ("domain_collection", "quick_credential_wins"),
    SECTION_PASSWORD_SPRAYING: ("password_spraying",),
    SECTION_SHARE_EXPOSURE: ("share_credential_hunt",),
    SECTION_UNAUTHENTICATED_SURFACE: ("unauthenticated_attack_surface",),
    SECTION_CVE_VERIFICATION: ("audit_extras",),
    SECTION_COMPLIANCE: (
        "domain_collection",
        "domain_analysis",
        "quick_credential_wins",
        "password_spraying",
        "share_credential_hunt",
        "unauthenticated_attack_surface",
        "audit_extras",
    ),
    SECTION_EXPOSURE_SCORE: ("domain_collection", "attack_paths_discovery"),
}

#: The phases the "did the domain hold" verdict rests on.
VERDICT_PHASES: tuple[str, ...] = ("domain_collection", "attack_paths_discovery")

#: Client-facing section names (English source, translated at render).
_SECTION_LABELS: dict[str, str] = {
    SECTION_ATTACK_PATHS: gettext_noop("Attack path mapping"),
    SECTION_ROUTE_VALIDATION: gettext_noop("Attack path validation"),
    SECTION_DOMAIN_INTELLIGENCE: gettext_noop("Domain intelligence"),
    SECTION_PASSWORD_HYGIENE: gettext_noop("Password hygiene"),
    SECTION_PASSWORD_SPRAYING: gettext_noop("Password spraying"),
    SECTION_SHARE_EXPOSURE: gettext_noop("The review of file shares"),
    SECTION_UNAUTHENTICATED_SURFACE: gettext_noop("The unauthenticated attack surface review"),
    SECTION_CVE_VERIFICATION: gettext_noop("CVE verification"),
    SECTION_COMPLIANCE: gettext_noop("Compliance mapping"),
    SECTION_EXPOSURE_SCORE: gettext_noop("The exposure score"),
}


def section_label(section: str) -> str:
    """The section's client-facing name, in the report language."""
    label = _SECTION_LABELS.get(str(section or ""))
    return gettext(label) if label else str(section or "")


def _operator_rows(entry: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """``{phase_id: row}`` for the phases an operator stop left incomplete."""
    assessment = entry.get("assessment")
    rows = assessment.get("incomplete_phases") if isinstance(assessment, Mapping) else None
    found: dict[str, dict[str, Any]] = {}
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, Mapping) or not row.get("phase_id"):
            continue
        reasons = [str(r) for r in row.get("reasons") or ()]
        if any(r.split(":", 1)[0] == OPERATOR_STOP_REASON_PREFIX for r in reasons):
            found[str(row["phase_id"])] = dict(row)
    return found


def _finish_facts(entry: Mapping[str, Any]) -> tuple[set[str], str, bool]:
    """The phases a "Finish now" kept from starting, who finished, and whether one did."""
    block = entry.get("operator_stop_coverage")
    stops = block.get("stops") if isinstance(block, Mapping) else None
    not_started: set[str] = set()
    who = ""
    finished = False
    for stop in stops if isinstance(stops, list) else ():
        if not isinstance(stop, Mapping) or stop.get("action") != "finish_scan":
            continue
        finished = True
        who = who or str(stop.get("requested_by") or "").strip()
        if stop.get("not_started") and stop.get("phase_id"):
            not_started.add(str(stop["phase_id"]))
    return not_started, who, finished


def _titles(rows: Iterable[Mapping[str, Any]]) -> str:
    names = [gettext(str(r.get("title") or r.get("phase_id") or "")) for r in rows]
    return format_list([n for n in names if n])


def _statement(
    section: str,
    *,
    state: str,
    cut: list[dict[str, Any]],
    not_run: list[dict[str, Any]],
    finished: bool,
    who: str,
) -> str:
    """Up to four short sentences: the section's state, what stopped, who did it."""
    label = section_label(section)
    parts = [
        tr("{section} was not assessed in this assessment.", section=label)
        if state == STATE_NOT_ASSESSED
        else tr("{section} was only partly assessed.", section=label)
    ]
    if cut:
        parts.append(tr("{phases} stopped before finishing.", phases=_titles(cut)))
    if not_run:
        parts.append(tr("{phases} did not run.", phases=_titles(not_run)))
    if finished and who:
        parts.append(tr("{who} finished the assessment early.", who=who))
    elif finished:
        parts.append(gettext("The operator finished the assessment early."))
    else:
        parts.append(gettext("The operator cut it short."))
    return " ".join(parts)


def section_coverage(entry: Any) -> list[dict[str, Any]]:
    """The sections of one domain an operator stop left unassessed, in order.

    Each item: ``section``, ``label``, ``state`` (``not_assessed`` when none of
    its phases ran, ``partly_assessed`` otherwise), ``phases`` (ids that did not
    complete) and ``statement``. Empty when no operator stop touched a phase.
    """
    if not isinstance(entry, Mapping):
        return []
    rows = _operator_rows(entry)
    if not rows:
        return []
    not_started, who, finished = _finish_facts(entry)
    items: list[dict[str, Any]] = []
    for section, phases in SECTION_PHASES.items():
        hit = [rows[p] for p in phases if p in rows]
        if not hit:
            continue
        ran_any = any(p not in rows or p not in not_started for p in phases)
        state = STATE_PARTLY_ASSESSED if ran_any else STATE_NOT_ASSESSED
        cut = [r for r in hit if str(r["phase_id"]) not in not_started]
        never = [r for r in hit if str(r["phase_id"]) in not_started]
        items.append(
            {
                "section": section,
                "label": section_label(section),
                "state": state,
                "phases": [str(r["phase_id"]) for r in hit],
                "statement": _statement(
                    section,
                    state=state,
                    cut=cut,
                    not_run=never,
                    finished=finished,
                    who=who,
                ),
            }
        )
    return items


def section_gap(entry: Any, section: str) -> dict[str, Any] | None:
    """The gap of one section in one domain entry, ``None`` when it was assessed."""
    for item in section_coverage(entry):
        if item["section"] == section:
            return item
    return None


def section_statements(entries: Iterable[Any], *, exclude: Iterable[str] = ()) -> list[str]:
    """Every section gap sentence over several domain entries, de-duplicated."""
    skip = set(exclude)
    statements: list[str] = []
    for entry in entries or ():
        for item in section_coverage(entry):
            if item["section"] in skip:
                continue
            if item["statement"] not in statements:
                statements.append(item["statement"])
    return statements


def verdict_missing_phases(entry: Any) -> tuple[str, ...]:
    """Titles of the core phases (:data:`VERDICT_PHASES`) the domain did not complete.

    Any incomplete phase counts here, whoever caused it: the verdict cannot say
    the domain held when the collection or the route discovery did not finish.
    """
    if not isinstance(entry, Mapping):
        return ()
    assessment = entry.get("assessment")
    rows = assessment.get("incomplete_phases") if isinstance(assessment, Mapping) else None
    titles: list[str] = []
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, Mapping) and str(row.get("phase_id") or "") in VERDICT_PHASES:
            title = str(row.get("title") or row.get("phase_id"))
            if title not in titles:
                titles.append(title)
    return tuple(titles)


__all__ = [
    "SECTION_ATTACK_PATHS",
    "SECTION_COMPLIANCE",
    "SECTION_EXPOSURE_SCORE",
    "SECTION_PHASES",
    "STATE_NOT_ASSESSED",
    "STATE_PARTLY_ASSESSED",
    "VERDICT_PHASES",
    "section_coverage",
    "section_gap",
    "section_label",
    "section_statements",
    "verdict_missing_phases",
]
