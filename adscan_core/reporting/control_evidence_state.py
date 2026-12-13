"""Evidence state per framework control, and the counts per framework (SSOT).

Decided 2026-11-29 (backlog item
``2026-11-29-informe-como-evidencia-ante-el-auditor-quitar-el-porcentaje``,
research ``adscan-obsidian/Research/evidencia-auditor-adscan-2026-11-29.md``
section 9): no framework works with a compliance percentage. The ENS opinion
has three values, DORA is decided by the competent authority and ISO/IEC 27001
by the certification auditor. A figure such as "40% conformant" reads as a
compliance grade, and "Conformant" / "Non-conformant" read as the auditor's
opinion. So the product never prints a single compliance or conformity figure
per framework, and each control carries an EVIDENCE state instead:

* ``open_findings``: the AD checks related to the control found something that
  is still open;
* ``no_findings``: the AD checks related to the control came back without a
  finding (never "conformant": the substance of most controls is not visible
  from Active Directory);
* ``client_evidence``: what decides the control is evidence only the client
  holds (organisational measures, a declared compensatory measure);
* ``not_assessed``: nothing in this assessment bears on the control.

The engine keeps its internal conformity keys (``non_conformant``,
``conformant`` ...) as identifiers; they never reach a reader. Every surface
(the Security Assessment Report, the AD Control Coverage Report, the progress
report, the web console, the exports) maps them through :func:`evidence_state`
and counts them through :func:`framework_evidence_counts`, so no surface
derives a state or a count of its own.

The summary per framework is a set of COUNTS, never a ratio: the measures
related to the AD checks, how many carry open findings, how many came back
without findings, how many need client evidence and how many were not
assessed. Counts are per framework and never added up across frameworks.

:func:`forbidden_compliance_language` is the guard every render is checked
against (tests under ``tests/unit/core/test_no_framework_compliance_score.py``).

Standard library plus the report i18n runtime only, so the web backend imports
it as it imports ``kit_facts``.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

EVIDENCE_OPEN_FINDINGS = "open_findings"
EVIDENCE_NO_FINDINGS = "no_findings"
EVIDENCE_CLIENT_EVIDENCE = "client_evidence"
EVIDENCE_NOT_ASSESSED = "not_assessed"

#: Display order: what needs action first, what was not looked at last.
EVIDENCE_STATES: tuple[str, ...] = (
    EVIDENCE_OPEN_FINDINGS,
    EVIDENCE_CLIENT_EVIDENCE,
    EVIDENCE_NO_FINDINGS,
    EVIDENCE_NOT_ASSESSED,
)

#: The engine's internal conformity key -> the evidence state a reader sees.
#: A partially conformant control still carries an open finding, so it reads
#: with open findings. A not-applicable control (the client's declaration) and
#: an unknown key read not assessed: never a pass, never a gap.
ENGINE_STATUS_TO_EVIDENCE: dict[str, str] = {
    "non_conformant": EVIDENCE_OPEN_FINDINGS,
    "partially_conformant": EVIDENCE_OPEN_FINDINGS,
    "conformant": EVIDENCE_NO_FINDINGS,
    "pending_client_evidence": EVIDENCE_CLIENT_EVIDENCE,
    "compensatory_measure": EVIDENCE_CLIENT_EVIDENCE,
    "not_applicable": EVIDENCE_NOT_ASSESSED,
    "not_assessed": EVIDENCE_NOT_ASSESSED,
}

#: The client label of each evidence state (vocabulary of research section 9).
EVIDENCE_STATE_LABELS: dict[str, str] = {
    EVIDENCE_OPEN_FINDINGS: gettext_noop("With open findings"),
    EVIDENCE_NO_FINDINGS: gettext_noop("No findings in the AD checks"),
    EVIDENCE_CLIENT_EVIDENCE: gettext_noop("Client evidence required"),
    EVIDENCE_NOT_ASSESSED: gettext_noop("Not assessed"),
}

#: The label of the total a framework's counts are stated against.
RELATED_MEASURES_LABEL = gettext_noop("Measures related to the AD checks")

#: The fixed clause printed beside every view of frameworks. Drafted by the
#: external writer (``adscan-draft``), judged, and pasted verbatim; never edit
#: it by hand (run ``2026-12-01-adscan-private-tool-evidencia-por-control-*``).
NOT_A_CERTIFICATION_CLAUSE = gettext_noop(
    "ADscan maps Active Directory checks to framework measures. This is technical "
    "evidence. It is not a certification. It is not a compliance opinion. It is "
    "not a threat-led penetration test (TLPT). The conformity opinion is issued by "
    "the auditor or the competent authority."
)

#: The note beside the per-framework counts (same provenance as the clause).
#: Rewritten by the agent on 2026-12-03 (judge finding A9): the last sentence
#: said that what AD cannot show reads "client evidence required", while the
#: engine marks it "not assessed". Provisional, queued for ``adscan-draft``.
COUNTS_NOTE = gettext_noop(
    "These counts state what the checks covered and what they found. They are not a "
    "degree of compliance and are never added across frameworks. A measure not reached "
    "by any check in this assessment reads \"Not assessed\". \"Client evidence required\" "
    "marks a measure where only your own records can settle what ADscan found."
)

#: The lead of the Security Assessment Report's single "Frameworks" page.
FRAMEWORKS_PAGE_LEAD = gettext_noop(
    "Each finding in this report lists the framework measures it is direct evidence "
    "for. The evidence index by control is in the AD Control Coverage Report. It "
    "lists each control's evidence state and the checks behind it. Those entries "
    "include the check date and result, even when no findings appeared."
)

#: The web console's pointer to the deliverable that carries the index.
CONSOLE_COVERAGE_POINTER = gettext_noop(
    "Download the AD Control Coverage Report from the Scans page. It provides the "
    "Active Directory evidence by control for the auditor."
)


def evidence_state(conformity_status: object) -> str:
    """Return the evidence state of an engine conformity status.

    An unknown status is never read as a verdict: it is ``not_assessed``.
    """
    key = str(conformity_status or "").strip().lower()
    return ENGINE_STATUS_TO_EVIDENCE.get(key, EVIDENCE_NOT_ASSESSED)


def evidence_state_label(state_or_status: object) -> str:
    """Return the client label of an evidence state (or of an engine status)."""
    key = str(state_or_status or "").strip().lower()
    if key not in EVIDENCE_STATE_LABELS:
        key = evidence_state(key)
    return gettext(EVIDENCE_STATE_LABELS[key])


def evidence_state_labels() -> dict[str, str]:
    """Every evidence state's label, in the active report language and display order."""
    return {state: gettext(EVIDENCE_STATE_LABELS[state]) for state in EVIDENCE_STATES}


def framework_evidence_counts(
    requirements: Iterable[Mapping[str, Any]], framework: str = ""
) -> dict[str, int]:
    """Count one framework's controls by evidence state.

    Args:
        requirements: The framework's requirement rows, each carrying the
            engine's ``conformity_status``.
        framework: The framework key. For a framework with a transcribed
            universe (``framework_universe``) the counts also carry
            ``universe_total`` and ``universe_not_assessed``: the universe
            members no check reaches count as not assessed (judge A10).

    Returns:
        ``related_measures`` (every control listed for the framework) plus one
        count per evidence state. The state counts always add up to
        ``related_measures``. No ratio is computed, on purpose.
    """
    counts = {state: 0 for state in EVIDENCE_STATES}
    total = 0
    states: dict[str, str] = {}
    for req in requirements:
        if not isinstance(req, Mapping):
            continue
        total += 1
        state = evidence_state(req.get("conformity_status"))
        counts[state] += 1
        rid = str(req.get("id") or "").strip()
        if rid:
            states[rid] = state
    out: dict[str, int] = {"related_measures": total, **counts}
    if framework:
        from adscan_core.reporting.framework_universe import universe_counts  # noqa: PLC0415

        out.update(universe_counts(framework, states))
    return out


#: The universe counts a framework with a transcribed universe adds (A10).
UNIVERSE_COUNT_KEYS = ("universe_total", "universe_not_assessed")


def evidence_counts_from_scorecard(scorecard: Mapping[str, Any] | None) -> dict[str, int]:
    """The evidence counts of a scorecard the engine stamped.

    Reads the stamped ``evidence_counts`` block when present; for a scorecard
    persisted before it existed, derives the same counts from the engine's
    per-status totals, so an older workspace reads the same way.
    """
    if not isinstance(scorecard, Mapping):
        return {"related_measures": 0, **{state: 0 for state in EVIDENCE_STATES}}
    stamped = scorecard.get("evidence_counts")
    if isinstance(stamped, Mapping):
        out = {
            "related_measures": _as_int(stamped.get("related_measures")),
            **{state: _as_int(stamped.get(state)) for state in EVIDENCE_STATES},
        }
        for key in UNIVERSE_COUNT_KEYS:
            if key in stamped:
                out[key] = _as_int(stamped.get(key))
        return out
    counts = {state: 0 for state in EVIDENCE_STATES}
    for status, state in ENGINE_STATUS_TO_EVIDENCE.items():
        counts[state] += _as_int(scorecard.get(status))
    total = _as_int(scorecard.get("total_scoped")) or sum(counts.values())
    return {"related_measures": total, **counts}


def _as_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def evidence_overview_fields(counts: Mapping[str, Any]) -> dict[str, Any]:
    """The at-a-glance summary a framework's control register opens with.

    Projects :func:`framework_evidence_counts` / :func:`evidence_counts_from_scorecard`
    output into the stacked-bar segments over the measures related to the AD
    checks, and the "not tested" pair over the framework's WHOLE transcribed
    universe when it has one (``framework_universe.universe_counts``), so a full
    bar over three measures never reads as full coverage (DESIGN.md 9.4). A
    framework with no transcribed universe falls back to its related measures as
    the total and its not-assessed state as the not-tested count (``total_scoped``).
    No state or count is derived here; this module is the SSOT.
    """
    related = _as_int(counts.get("related_measures"))
    segments = [
        {"state": state, "count": _as_int(counts.get(state))}
        for state in EVIDENCE_STATES
        if _as_int(counts.get(state)) > 0
    ]
    has_universe = "universe_total" in counts
    if has_universe:
        not_tested = _as_int(counts.get("universe_not_assessed"))
        not_tested_total = _as_int(counts.get("universe_total"))
    else:
        not_tested = _as_int(counts.get(EVIDENCE_NOT_ASSESSED))
        not_tested_total = related
    return {
        "bar_segments": segments,
        "related_measures": related,
        "not_tested_n": not_tested,
        "not_tested_total": not_tested_total,
        "has_universe": has_universe,
    }


# ── Guard: what no render may say about a framework ─────────────────────────
def _framework_alternation() -> str:
    """The frameworks' keys and short names, from the registry SSOT, as a regex."""
    from adscan_core.compliance_frameworks import COMPLIANCE_FRAMEWORKS

    names: set[str] = set()
    for framework in COMPLIANCE_FRAMEWORKS:
        for name in (framework.key, framework.short_name):
            name = str(name or "").strip()
            if name:
                names.add(re.escape(name).replace(r"\ ", r"\s*").replace("_", r"[_\s]?"))
    # Spellings the registry does not carry but a sentence does.
    names.update((r"ISO/IEC\s*27001", r"NIS\s*2"))
    return "|".join(sorted(names, key=len, reverse=True))


_FRAMEWORKS = _framework_alternation()

#: Words that read as a compliance or certification verdict. Matched whole-word
#: and case-insensitively, English and Spanish. "non-conformant" and
#: "nonconformant" are covered by "conformant". Spanish only as phrases:
#: "conforme a" (according to), "se cumple" and "certificado" (an AD CS
#: certificate) are ordinary Spanish in this product. The demo leak check
#: (``scripts/demo_live/leak_check.py``) mirrors this list; keep both in step.
_FORBIDDEN_WORDS: tuple[str, ...] = (
    r"compliant",
    r"non[- ]?compliant",
    r"conformant",
    r"audit[- ]ready",
    r"audited (?:compliance )?(?:report|deliverable)s?",
    r"certifies",
    r"certified",
    r"major non[- ]?conformit(?:y|ies)",
    r"no conformidad(?:es)? mayor(?:es)?",
    r"listo para (?:la )?auditor[ií]a",
    # Assurance-engagement vocabulary (judge 2026-12-03, A4): "attestation" and
    # "positive assurance" are the words of an auditor's opinion. Phrases only:
    # "carries no assurance" is the protective negation, the cleanup flow's
    # ``attested_by_operator`` and ``kind: "attest"`` are identifiers, and
    # "garantías de vinculación de identidad" (AD CS) is technical Spanish.
    r"attestations?",
    r"attests? to",
    r"positive[- ]assurance",
    r"(?:is|are) (?:only )?assurance",
    r"assurance (?:that )?you can (?:cite|rely on)",
    r"assurance\s*(?:&middot;|·)",
    r"atestaci[oó]n(?:es)?",
    r"atestig\w*",
    r"garant[ií]as? positivas?",
    r"garant[ií]a que puede",
    r"(?:es|son|aportan?) garant[ií]as?",
    r"garant[ií]a\s*(?:&middot;|·)",
    # A control "credited" or "se da por cumplido" (A1), a duty "se cumple en la
    # práctica" (A2): a verdict the evidence does not give. "se cumplen en la
    # práctica" (plural, a description of what DORA 9.2 measures) is left alone.
    r"(?:control|measure|requirement)s? (?:is|are) credited",
    r"held in practice",
    r"se dan? por cumplid[oa]s?",
    r"se cumple en la pr[aá]ctica",
    # A finding called a compliance gap, or the roadmap promising to close an
    # audit (A5).
    r"compliance[- ]gaps?",
    r"open audit (?:items?|findings?)",
    r"audit[- ]remediation register",
    r"closes? (?:these|those|the|your) gaps",
    r"brechas? de cumplimiento",
    r"cierran? (?:estas|esas|las|sus) brechas",
    r"hallazgos? de auditor[ií]a",
    # Kept last: the demo leak-check mirror compares every entry but this one.
    rf"cumple con (?:{_FRAMEWORKS})",
)
_FORBIDDEN_RE = re.compile(
    r"(?<![\w-])(?:" + "|".join(_FORBIDDEN_WORDS) + r")(?![\w-])",
    re.IGNORECASE,
)
#: A percentage next to a framework or the word compliance / conformity.
_FRAMEWORK_PERCENT_RE = re.compile(
    rf"(?:\d{{1,3}}\s?%\s*(?:of\s+|de\s+(?:la\s+|el\s+)?)?"
    rf"(?:{_FRAMEWORKS}|compliance|cumplimiento|conform\w*))"
    rf"|(?:(?:{_FRAMEWORKS}|compliance|cumplimiento|conformance|conformidad)\s*"
    rf"(?:score|puntuaci[oó]n)?\s*[:=]?\s*\d{{1,3}}\s?%)",
    re.IGNORECASE,
)


#: Traditional Chinese verdict wording. CJK has no word boundaries, so these
#: are matched as plain substrings, each narrow enough to leave the legitimate
#: uses alone: 符合性意見 (the conformity opinion the auditor issues), 已驗證無異常
#: (verified clear), 符合原則 in a runbook about a password policy.
_NOT_REQUIRED = r"(?<!要求)(?<!需要)(?<!必須)"
_ZH_FORBIDDEN_RE = re.compile(
    "|".join(
        (
            # A framework stated as complied with, either order: 符合 DORA, DORA 合規.
            # 遵循 DORA 第 N 條 (following an article) is a citation, not a verdict.
            rf"(?:符合|合規於|合乎)\s*(?:{_FRAMEWORKS})(?:\s*(?:要求|規定|標準))?",
            rf"遵循\s*(?:{_FRAMEWORKS})(?!\s*第)",
            rf"(?:{_FRAMEWORKS})\s*(?:合規(?!性)|已合規|合格)",
            r"完全符合",
            r"符合(?:相關)?法規(?:要求)?",
            # Verified / passed / achieved compliance, a rate or percentage.
            r"已(?:驗證|確認|通過)?合規(?!性)",
            r"合規性(?:已)?達成",
            r"合規(?:率|分數|程度為|評分)",
            r"(?:符合|合規達成)率",
            r"\d{1,3}\s?[%％]\s*(?:的)?(?:合規|符合)",
            r"合規證明",
            # Certification claims. 驗證 alone also means authentication
            # (通過驗證 = "authenticates"), so only the certification forms.
            # Not when it is a requirement someone else states ("clients
            # increasingly require obtaining ISO 27001 certification").
            rf"{_NOT_REQUIRED}(?:通過|取得|獲得)\s*(?:{_FRAMEWORKS})\s*(?:驗證|認證|證書)",
            rf"{_NOT_REQUIRED}(?:通過|取得|獲得).{{0,12}}?(?:驗證|認證)(?:稽核|證書)",
            r"驗證合格",
            # 經驗證 / 經認證 alone is everywhere ("authenticated", "verified
            # closure"), so only third-party or pass/conformity forms.
            r"經第三方(?:驗證|認證)|經(?:驗證|認證)(?:合格|通過|符合)",
            # Passed the audit; audit-ready.
            # Not the negation ("環境未通過稽核" = environments fail audits).
            r"(?<!未)(?<!沒有)(?<!無法)(?<!不會)通過稽核|稽核(?:通過|合格)",
            r"稽核就緒",
            r"可(?:直接)?供稽核(?:使用|提交)",
            r"可提交稽核|(?:做好|具備)稽核準備",
            r"已準備好(?:接受)?稽核",
            # Non-conformities: major ones, or a claim that there are none.
            r"(?:重大|嚴重|主要)不符合(?:事項)?",
            r"(?:無|未(?:發現|識別出))(?:重大|輕微)?不符合事項",
            # Assurance and attestation (A4), credited controls and duties held
            # in practice (A1, A2), compliance gaps and open audit items (A5).
            # 證明 alone is ordinary ("proof"), so only the attestation forms.
            r"(?:正面|可供引用的|稱得上)保證",
            r"本報告證明|可供證明|無可證明",
            r"認可該控制措施|才會獲得認可|才予以認定",
            r"實務上已落實",
            r"合規缺口",
            r"未結的稽核項目|稽核修補登記表",
        )
    )
)

#: A label that says fixing a finding CLOSES a framework measure (judge N1,
#: 2026-12-03): the Playbook printed "Closes ISO 27001:2022 A.8.5" on every
#: finding while its own measures page says the auditor decides. Caught as the
#: label alone (a message that is just the word) and as the label in front of a
#: framework; "closes the session" and "cierra la sesión" stay ordinary prose.
_CLOSES_LABEL_WORDS = ("closes", "cierra", "cierran", "關閉的控制措施")
_CLOSES_LABEL_RE = re.compile(
    rf"(?<![\w-])(?:closes|cierran?)\s*:?\s+(?:{_FRAMEWORKS})(?![\w-])|關閉的控制措施",
    re.IGNORECASE,
)

_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][\w.]*\}|%\([A-Za-z_]\w*\)[sd]")


def forbidden_compliance_language(text: str) -> list[str]:
    """Return every forbidden word or framework percentage found in ``text``.

    English, Spanish and Traditional Chinese.

    Message placeholders (``{conformant}``, ``%(n)s``) are identifiers, not
    words a reader sees, so they are ignored.
    """
    if not text:
        return []
    text = _PLACEHOLDER_RE.sub(" ", text)
    hits = [m.group(0) for m in _FORBIDDEN_RE.finditer(text)]
    hits += [m.group(0) for m in _FRAMEWORK_PERCENT_RE.finditer(text)]
    hits += [m.group(0) for m in _ZH_FORBIDDEN_RE.finditer(text)]
    hits += [m.group(0) for m in _CLOSES_LABEL_RE.finditer(text)]
    if text.strip().rstrip(":：").strip().lower() in _CLOSES_LABEL_WORDS and not hits:
        hits.append(text.strip())
    return hits


__all__ = [
    "COUNTS_NOTE",
    "CONSOLE_COVERAGE_POINTER",
    "ENGINE_STATUS_TO_EVIDENCE",
    "EVIDENCE_CLIENT_EVIDENCE",
    "EVIDENCE_NOT_ASSESSED",
    "EVIDENCE_NO_FINDINGS",
    "EVIDENCE_OPEN_FINDINGS",
    "EVIDENCE_STATES",
    "EVIDENCE_STATE_LABELS",
    "FRAMEWORKS_PAGE_LEAD",
    "NOT_A_CERTIFICATION_CLAUSE",
    "RELATED_MEASURES_LABEL",
    "UNIVERSE_COUNT_KEYS",
    "evidence_counts_from_scorecard",
    "evidence_overview_fields",
    "evidence_state",
    "evidence_state_label",
    "evidence_state_labels",
    "forbidden_compliance_language",
    "framework_evidence_counts",
]
