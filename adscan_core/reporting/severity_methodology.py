"""The published method behind every severity this report prints.

Why this exists
---------------
A regulated buyer cannot be asked to take a severity on trust. What DORA, NIS2
and the ENS actually require is that findings be classified and prioritised by a
documented method applied consistently; none of them names the instrument. So
the deliverable carries its own grading model AND the inputs that produce it,
which is the OWASP Testing Guide shape: qualitative bands in the body, an
appendix stating how each band was reached.

Authored here, once, as data. The premium report renders it; the free report can
adopt the same block without a second copy, and a test can assert the annex is
present without parsing a PDF. Keeping the prose at the boundary of authorship
is the same rule the catalog prose follows.

Nothing in this module reads the engine at runtime, apart from one count: how
many catalogued finding types carry a CVSS Base vector, read from the catalog
so the annex cannot state a stale figure. It DESCRIBES
``adscan_internal.services.severity`` (the attack-step grade) and
``adscan_core.cvss`` (the finding grade), and the contract test beside it fails
if either model grows or loses an input this annex does not mention.
"""

from __future__ import annotations

from collections.abc import Sequence

from adscan_core.reporting.i18n.formatting import format_decimal, format_list, format_percent
from adscan_core.reporting.i18n.runtime import (
    gettext,
    gettext_noop,
    pgettext,
    pgettext_noop,
    tr,
)
from adscan_core.reporting.i18n.formatting import join_sentences

#: The lowest band as the published table names it (``severity_bands``); the
#: other band names are the shared severity labels (context ``severity``).
_INFO_BAND_LABEL = pgettext_noop("severity", "Info")

#: The inputs to the attack-step grade, in the order the engine consumes them.
#: Mirrors ``adscan_internal.services.severity.EdgeSeverityInput``.
ATTACK_STEP_INPUTS: tuple[tuple[str, str], ...] = (
    (
        gettext_noop("Source privilege"),
        gettext_noop("What the account taking the step already holds in the directory."),
    ),
    (
        gettext_noop("Target privilege"),
        gettext_noop("What the object on the receiving end of the step holds."),
    ),
    (
        gettext_noop("Kind of step"),
        gettext_noop(
            "What the step does to that object: takes control of it, authenticates "
            "into it, inherits it through a group, or crosses a trust."
        ),
    ),
    (
        gettext_noop("Target tier, graded"),
        gettext_noop(
            "A domain controller or the domain object itself outranks a certificate "
            "authority or a mail server, even though all of them sit inside the "
            "Tier 0 boundary."
        ),
    ),
    (
        gettext_noop("Proven reach with no credentials"),
        gettext_noop(
            "Whether the step was proven from an unauthenticated position, and "
            "whether the proven chain forward from it arrives inside Tier 0. An "
            "attacker who needs no account at all is the worst case, so this is "
            "read from what the assessment executed rather than from what the "
            "configuration permits."
        ),
    ),
    (
        gettext_noop("Password recovered"),
        gettext_noop(
            "For a step that roasts an account, whether that account's own ticket "
            "was cracked. A recovered password ranks the step ahead of one whose "
            "password was not recovered."
        ),
    ),
)

#: The consequence of those inputs that explains most of what a reader sees on
#: a route, stated so a surprising order can be checked rather than queried.
#: The route order grades no finding (second auditor review B2): the band rules
#: are the attack-step model's, set out in the instance block.
ATTACK_STEP_RULES: tuple[str, ...] = (
    gettext_noop(
        "A step between two accounts that already control the domain ranks last. "
        "It describes how Active Directory is built rather than a weakness anyone "
        "introduced, and it is never a finding."
    ),
)

#: The inputs to the per-finding grade. Mirrors ``adscan_core.cvss.models`` and
#: the elevation conditions in ``adscan_core.cvss.contextual_rules``.
FINDING_INPUTS: tuple[tuple[str, str], ...] = (
    (
        gettext_noop("Category"),
        gettext_noop(
            "Whether the finding is a working exploit, a primitive that enables an "
            "attack chain, or a control that is absent. The three are graded on "
            "different ceilings."
        ),
    ),
    (
        gettext_noop("Baseline grade"),
        gettext_noop(
            "What the technique is worth in any directory, before this one is "
            "looked at. It is the same figure in every report, so a raised grade can "
            "be traced to what raised it. ADscan authors it from the technique's "
            "reach in a directory, and it is not read from any CVSS vector. Where a "
            "finding happens to have both, the two often disagree, which is part of "
            "why this report rates on one of them only."
        ),
    ),
    (
        gettext_noop("What this assessment observed"),
        gettext_noop(
            "Whether a Tier 0 account or a domain controller is in scope of the "
            "finding, whether the technique was carried through to a result, "
            "whether that result was reached on the Tier 0 account itself, and "
            "whether another finding of this assessment depends on it. "
            "The grade this produces is the one every count in the report is "
            "grouped by, so the figure you are asked to plan from is the figure the "
            "report totals."
        ),
    ),
)

#: The invariants of the per-finding overlay, so a reader can predict it.
#: How a finding built from attack steps is graded (per-instance model,
#: ``adscan_core.severity_model``, spec 2026-12-07). The rules are the model's
#: own band-rule sentences (``severity_model.words.RULE_WORDS``).
INSTANCE_HEADING = gettext_noop("How a finding built from attack steps is graded")
INSTANCE_LEAD = gettext_noop(
    "Each place the step occurs in this directory is graded on its own, and the finding "
    "takes the grade of the worst one. The same inputs always produce the same grade."
)
#: How the model's grade and the per-finding rule combine (second review B1).
INSTANCE_COMPOSITION = gettext_noop(
    "A finding the model grades takes the model's band, and prints the ADscan vector of its "
    "worst place, which recomputes to that band. A place the model does not grade (the account "
    "taking the step already holds Tier 0, the step crosses no tier and exposes no password, or "
    "the source is not an account) adds nothing to the grade. A finding the model does not grade "
    "at all keeps the finding's own rule, set out under the next heading."
)
#: The one exception to "the vector recomputes to the band shown" (auditor review
#: 3, N2): a finding that rests on an inference is held at the grade its evidence
#: supports. Worded with the findings it covers, read from the SSOT.
INSTANCE_PENDING_CAP = gettext_noop(
    "One exception: a finding that rests on an inference only you can settle ({titles}) is "
    "held at High while your confirmation is pending, and the report states the grade it takes "
    "once confirmed. Its vector recomputes to that confirmed grade, not to the High shown."
)
INSTANCE_INPUTS: tuple[tuple[str, str], ...] = (
    (
        gettext_noop("Tier jump"),
        gettext_noop(
            "The tier of the account taking the step and the tier it reaches. Tier 0 control "
            "weighs most, then an escalation-capable Tier 0 object, then Tier 1, then the "
            "password of an account in the same tier."
        ),
    ),
    (
        gettext_noop("Access"),
        gettext_noop(
            "For a step that opens a host, how much it grants there. Full administration "
            "weighs most, then database administration, which runs commands as the SQL "
            "service account, then a remote session, then a database session."
        ),
    ),
    (
        gettext_noop("Who can use it"),
        gettext_noop(
            "The share of the domain's enabled accounts outside Tier 0 that can take the "
            "step: the accounts that hold the right, directly or through nested group "
            "membership, or, for an attack the protocol itself allows, such as "
            "Kerberoasting, every account the protocol lets make the request. The routes "
            "that pass through the step do not widen it. A step that needs no credential "
            "at all ranks above every account."
        ),
    ),
    (
        gettext_noop("Evidence"),
        gettext_noop(
            "Whether the step was executed, attempted without success or not executed. An "
            "executed step counts in full whatever the technique. A step that was not "
            "executed is discounted by how reliable the technique is, slightly for a "
            "direct right and more for one that depends on recovering a password."
        ),
    ),
)
INSTANCE_VECTOR_NOTE = gettext_noop(
    "Each of these findings prints its ADscan vector, a short code that names the inputs of "
    "its worst instance, so the grade can be recomputed with the tables below."
)
INSTANCE_FORMULA: tuple[str, ...] = (
    gettext_noop(
        "Score: 100 times the tier-jump weight, times the access weight, times the reach "
        "weight, times the likelihood. The score is kept to one decimal, rounding a half up, "
        "and every later step uses that rounded score."
    ),
    gettext_noop(
        "Likelihood: 1 for a step executed in this assessment, and for a password that was "
        "recovered or a credential that was confirmed to work. Otherwise 0.60 plus 0.40 times "
        "the technique's exploitability, from the technique table, after the account "
        "adjustments. After those adjustments the exploitability is never below {floor} and "
        "never above {ceiling}."
    ),
    gettext_noop(
        "Band: inside Tier 0 the band rules below fix the band, and the rounded score is placed "
        "inside it as its lower bound, plus its width times the share of the way the score has "
        "gone from 55 to 100, counted between 0 and 1. The one Tier 0 rule that fixes no band is "
        "the generated-password rule: there the band is the one the score falls in. Outside Tier "
        "0 the band is the one the score falls in, kept inside that band."
    ),
    gettext_noop(
        "Information read without a credential crosses no tier and is graded only once it was "
        "observed: its score is 100 times the weight of what it discloses, from the disclosure "
        "table, and the band is the one the score falls in, never above Medium. The same cap "
        "holds for every finding of the class, whichever rule stamps it."
    ),
)
#: The per-technique table's columns (second review B2: the exploitability of
#: every graded technique is published).
INSTANCE_TABLE_TITLES: dict[str, str] = {
    "jump": gettext_noop("Tier jump weights"),
    "control": gettext_noop("Access weights"),
    "reach": gettext_noop("Who can use it: brackets and weights"),
    "account": gettext_noop("Account adjustments to the exploitability"),
    "technique": gettext_noop("Techniques: type, access and exploitability"),
    "disclosure": gettext_noop("Information read without a credential: what it discloses"),
}

FINDING_RULES: tuple[str, ...] = (
    gettext_noop(
        "The observation can only raise a grade, never lower one. Where the two "
        "differ, the card carries the catalog baseline band beside the grade the finding "
        "is rated and counted at. A finding graded by the per-instance model shows its "
        "band alone, with no baseline and no score beside it."
    ),
    gettext_noop(
        "An absent control is capped at High even on a Tier 0 account, because the "
        "finding records a control nobody turned on rather than an exploited one."
    ),
    gettext_noop(
        "A primitive reaches Critical only once the chain it enables was confirmed "
        "to have somewhere to go."
    ),
    gettext_noop(
        "A roasting or poisoning finding is graded account by account by the "
        "attack-step model, on each account's own tier and on whether its own "
        "password was recovered. The finding takes its worst account, so "
        "recovering an ordinary account's password never changes the grade of an "
        "uncracked Tier 0 account."
    ),
    gettext_noop(
        "AS-REP roasting scores above Kerberoasting for the same account, because "
        "it needs no credential at all, only an account name."
    ),
)

#: Why no CVSS column appears, stated plainly so its absence cannot read as
#: something withheld. Figures are the catalog's own; see
#: ``adscan_core.cvss.vector_score`` for the arithmetic and
#: ``adscan_core.cvss.disclosure`` for the opt-in.
NO_CVSS_COLUMN_HEADING = gettext_noop("Why no CVSS column appears")

#: One verified sentence per framework a report can map, keyed by the canonical
#: framework key. Only the frameworks the report actually maps are cited, so a
#: client under ISO 27001 and PCI DSS never reads a European regime that does
#: not apply to them. PCI DSS is absent on purpose: it is the one framework that
#: does mandate a CVSS, so it gets its own sentence in the builder below.
_NO_CVSS_FRAMEWORK_SENTENCES: dict[str, str] = {
    "dora": (
        gettext_noop(
            "DORA (Reg. (EU) 2022/2554, Art. 24(5)) and its ICT risk-management "
            "technical standard (Reg. (EU) 2024/1774, Art. 10(2)(f)) require "
            "findings to be prioritised and classified by criticality and name no "
            "instrument for it."
        )
    ),
    "nis2": (
        gettext_noop(
            "NIS2 (Dir. (EU) 2022/2555) is qualitative throughout, as is the "
            "implementing regulation that details its risk-management measures for "
            "the entity types that regulation covers (Reg. (EU) 2024/2690)."
        )
    ),
    "ens": (
        gettext_noop(
            "The ENS (RD 311/2022) and the Instrucci\u00f3n T\u00e9cnica de "
            "Seguridad de Auditor\u00eda that governs its audits (BOE-A-2018-4573) "
            "name no scoring instrument either."
        )
    ),
    "iso27001": (
        gettext_noop(
            "ISO/IEC 27001:2022 (Annex A, control 8.8) asks the organisation to "
            "evaluate its exposure to technical vulnerabilities and act on it, and "
            "prescribes no scoring method."
        )
    ),
    "cis": (
        gettext_noop(
            "The CIS benchmark is a configuration baseline rather than a "
            "vulnerability rating scheme, so it does not call for CVSS either."
        )
    ),
}

_NO_CVSS_PCI_SCOPE = (
    gettext_noop(
        "scopes it to external scanning by an approved vendor and routes internal "
        "assessment to the entity's own risk ranking"
    )
)

#: Display order of the cited frameworks (regulations first, baselines last).
_NO_CVSS_CITE_ORDER: tuple[str, ...] = ("dora", "nis2", "ens", "iso27001", "cis")


def _no_cvss_regime_paragraph(
    frameworks: Sequence[str] | None, *, no_framework_applies: bool = False
) -> str:
    """Build the "does anyone require CVSS" paragraph for the mapped frameworks.

    Args:
        frameworks: Canonical framework keys the report maps. ``None`` or empty
            means none were selected, and no regime is cited.
        no_framework_applies: The assessor decided no compliance framework
            applies to the organisation, so the absence is worded as that
            decision rather than as "nothing was selected".

    Returns:
        One paragraph that names only the selected frameworks.
    """
    selected = {str(f).strip().lower() for f in (frameworks or []) if str(f).strip()}
    cited = [k for k in _NO_CVSS_CITE_ORDER if k in selected]
    pci = "pci_dss" in selected
    if not cited and not pci:
        if no_framework_applies:
            return gettext(
                "No compliance framework was selected for this engagement, by "
                "the assessor's decision, so this report cites no regime. Severity "
                "here is reported on the model above, which does not depend on "
                "any framework."
            )
        return gettext(
            "No compliance framework was selected for this report, so it cites "
            "no regime. Severity here is reported on the model above, which "
            "does not depend on any framework."
        )
    parts: list[str] = []
    if cited:
        if pci:
            parts.append(
                gettext(
                    "Of the frameworks mapped in this report, none except PCI DSS "
                    "asks for one, on the text of the instruments themselves."
                )
            )
        elif len(cited) == 1:
            parts.append(
                gettext(
                    "The framework mapped in this report does not ask for one, on "
                    "the text of the instrument itself."
                )
            )
        else:
            parts.append(
                gettext(
                    "None of the frameworks mapped in this report asks for one, on "
                    "the text of the instruments themselves."
                )
            )
        parts.extend(gettext(_NO_CVSS_FRAMEWORK_SENTENCES[k]) for k in cited)
        if len(cited) > 1:
            parts.append(gettext("The scale is left to the assessor in each case."))
    if pci:
        scope = gettext(_NO_CVSS_PCI_SCOPE)
        if cited:
            parts.append(tr("The one standard here that does mandate a CVSS, PCI DSS, {limit}.", limit=scope))
        else:
            parts.append(
                tr(
                    "PCI DSS, the framework mapped in this report, does mandate a "
                    "CVSS, but it {limit}, which is the basis this "
                    "report grades on.",
                    limit=scope,
                )
            )
    return join_sentences(parts)


def no_cvss_column_body(
    frameworks: Sequence[str] | None = None, *, no_framework_applies: bool = False
) -> list[str]:
    """Return the "why no CVSS column" paragraphs for the mapped frameworks.

    Args:
        frameworks: Canonical framework keys the report maps.
        no_framework_applies: The assessor decided no framework applies.

    Returns:
        The paragraphs in order, with the regime paragraph tailored.
    """
    first, _regimes, _coverage, cve = NO_CVSS_COLUMN_BODY
    regimes = _no_cvss_regime_paragraph(
        frameworks, no_framework_applies=no_framework_applies
    )
    # The coverage paragraph is worded at call time, so it reads in the report
    # language (the tuple's copy was worded at import).
    return [gettext(first), regimes, _vector_coverage_paragraph(), gettext(cve)]


def published_vector_coverage() -> tuple[int, int]:
    """Return ``(finding types with a CVSS Base vector, finding types catalogued)``.

    Counted from the catalog rather than typed: the annex used to state "17 of
    the 93" as literal prose, and it was still saying so after the catalog had
    grown to 94 finding types with 18 vectors, in a paragraph whose whole point
    is that a figure a reader cannot reproduce is the one an auditor queries.
    Both numbers come from the same LITE-safe sources the severity engine reads.
    """
    from adscan_core.cvss import compute_base_cvss_result  # noqa: PLC0415
    from adscan_core.reporting.vuln_catalog_meta import (  # noqa: PLC0415
        VULN_CATALOG_META,
    )

    with_vector = sum(
        1 for key in VULN_CATALOG_META if compute_base_cvss_result(key).vector
    )
    return with_vector, len(VULN_CATALOG_META)


def _vector_coverage_paragraph() -> str:
    with_vector, total = published_vector_coverage()
    blank = total - with_vector
    return tr(
        "{with_vector} of the {total} finding types ADscan catalogues map to a "
        "published Base vector. Printing a CVSS column would therefore fill "
        "{with_vector} rows and leave {blank} blank, so every finding here is "
        "graded by the model set out above, with its bands and its inputs "
        "published. Where a finding does map to a vector, ADscan holds both the "
        "vector and the score it computes, and prints them when an engagement is "
        "contractually scoped to CVSS.",
        with_vector=with_vector,
        total=total,
        blank=blank,
    )


NO_CVSS_COLUMN_BODY: tuple[str, ...] = (
    gettext_noop(
        "A CVSS Base score means something because the reader can recompute it from "
        "the vector behind it. Most Active Directory exposures have no published "
        "vector: a certificate template the whole domain can enrol from, a password "
        "attribute any account can read, a control nobody turned on. A decimal "
        "printed without its vector cannot be verified by the reader, and an "
        "unverifiable figure is the one an auditor queries."
    ),
    _no_cvss_regime_paragraph(("dora", "nis2", "ens", "pci_dss")),
    _vector_coverage_paragraph(),
    gettext_noop(
        "A named CVE is the exception, because its score is somebody else's work "
        "and can be checked at the source. Where a finding concerns one, the "
        "report names the CVE so the official NVD score can be looked up against "
        "it."
    ),
)


def _band_row(label: str, span: str) -> dict[str, str]:
    """One published band, its name and score range in the report language."""
    low, sep, high = span.partition(" to ")
    try:
        if sep:
            shown = tr("{low} to {high}", low=format_decimal(float(low)), high=format_decimal(float(high)))
        else:
            shown = format_decimal(float(span))
    except ValueError:
        shown = span
    return {"label": pgettext("severity", label), "range": shown}


#: Band rules in the order a reader checks them (all of ``RULE_WORDS``).
_RULE_ORDER: tuple[str, ...] = (
    "direct_tier0_direct",
    "direct_tier0_escalation",
    "probabilistic_tier0",
    "probabilistic_tier0_managed",
    "timeroast_random_password",
    "access_tier0_direct",
    "access_tier0_direct_low",
    "access_tier0_escalation",
    "tier1_broad_reach_floor",
    "outside_tier0",
    "outside_tier0_reach_limit",
    "disclosure",
)

#: The worked examples: golden cases a reader recomputes from the tables alone.
_WORKED_EXAMPLES: tuple[str, ...] = ("G34", "G3", "G16", "G37")


def _instance_rules() -> tuple[str, ...]:
    """Every band rule of the per-instance model, in the model's own wording."""
    from adscan_core.severity_model.words import RULE_WORDS  # noqa: PLC0415

    return tuple(RULE_WORDS[key] for key in _RULE_ORDER)


def _weight(value: float) -> str:
    return format_decimal(value, 2)


def _instance_tables() -> list[dict[str, object]]:
    """The published tables, rendered from ``tables_payload`` (never retyped)."""
    from adscan_core.severity_model import tables as T  # noqa: PLC0415
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415
    from adscan_core.severity_model.words import (  # noqa: PLC0415
        ACCOUNT_WORDS,
        CLASS_WORDS,
        CONTROL_WORDS,
        JUMP_WORDS,
        REACH_WORDS,
    )

    token = gettext("Vector code")
    weight = gettext("Weight")
    jump_rows = [
        [gettext(JUMP_WORDS[j]), j.value, _weight(w)] for j, w in T.JUMP_WEIGHT.items()
    ]
    # A disclosure crosses no tier: its weight is what it discloses.
    jump_rows.append(
        [
            gettext(JUMP_WORDS[T.Jump.DISCLOSURE]),
            T.Jump.DISCLOSURE.value,
            gettext("The disclosure table's weight"),
        ]
    )
    control_rows = [
        [
            gettext(CONTROL_WORDS[c])
            if CONTROL_WORDS[c]
            else gettext("Not an access step"),
            c.value,
            _weight(w),
        ]
        for c, w in T.CONTROL_WEIGHT.items()
    ]
    shares = {
        T.Reach.ALL: tr(
            "{share} or more, or a group that holds every account",
            share=format_percent(100 * T.REACH_SHARE_ALL),
        ),
        T.Reach.MOST: tr(
            "{share} or more", share=format_percent(100 * T.REACH_SHARE_MOST)
        ),
        T.Reach.LARGE: tr(
            "{share} or more", share=format_percent(100 * T.REACH_SHARE_LARGE)
        ),
        T.Reach.DEPARTMENT: tr(
            "{share} or more", share=format_percent(100 * T.REACH_SHARE_DEPARTMENT)
        ),
        T.Reach.FEW: gettext("Two accounts or more, below the previous line"),
        T.Reach.ONE: gettext("Exactly one account"),
        T.Reach.NONE: gettext("No enabled account outside Tier 0"),
        T.Reach.UNAUTH: gettext("No credential needed"),
    }
    reach_rows = [
        [gettext(REACH_WORDS[r]), r.value, shares[r], _weight(T.REACH_WEIGHT[r])]
        for r in reversed(T.REACH_ORDER)
    ]
    account_rows = [
        [
            gettext(ACCOUNT_WORDS["verified"])
            + " / "
            + gettext("found and not yet confirmed"),
            "v",
            tr(
                "Exploitability set to {x}; a confirmed credential counts as executed",
                x=_weight(T.FOUND_CREDENTIAL_UNVERIFIED_X),
            ),
        ],
        [
            gettext(ACCOUNT_WORDS["managed_password"]),
            "m",
            tr("Exploitability set to {x}", x=_weight(T.MANAGED_PASSWORD_X)),
        ],
        [
            gettext(ACCOUNT_WORDS["aes_only"]),
            "a",
            tr("Exploitability times {f}", f=_weight(T.AES_ONLY_FACTOR)),
        ],
        [
            gettext(ACCOUNT_WORDS["old_password"]),
            "o",
            tr("Exploitability times {f}", f=_weight(T.OLD_PASSWORD_FACTOR)),
        ],
        [
            gettext(ACCOUNT_WORDS["wordlist_failed"]),
            "w",
            tr(
                "Exploitability times {f}, for an attempted crack only",
                f=_weight(T.WORDLIST_FAILED_FACTOR),
            ),
        ],
        [gettext(ACCOUNT_WORDS["cracked"]), "c", gettext("Counts as executed")],
    ]
    technique_rows = []
    for key in sorted(TECHNIQUE_PROFILE):
        row = TECHNIQUE_PROFILE[key]
        # Only the techniques a finding of this report can be graded through: a
        # step nothing emits, a CVE or coercion, or a step with no finding key is
        # not listed (pentester review 3, NP3).
        if not row.get("model_graded", True) or not row.get("grades_finding"):
            continue
        cls = T.TechniqueClass(str(row["class"]))
        technique_rows.append(
            [
                str(row.get("label") or key),
                key,
                gettext(CLASS_WORDS[cls]),
                str(row["control"]),
                _weight(float(row["x"])),
            ]  # type: ignore[arg-type]
        )
    disclosure_rows = [
        [label, key, _weight(impact)]
        for key, (impact, label, _vuln_key) in sorted(T.DISCLOSURE_TECHNIQUES.items())
    ]
    return [
        {
            "title": gettext(INSTANCE_TABLE_TITLES["jump"]),
            "columns": [gettext("Tier jump"), token, weight],
            "rows": jump_rows,
        },
        {
            "title": gettext(INSTANCE_TABLE_TITLES["control"]),
            "columns": [gettext("Access"), token, weight],
            "rows": control_rows,
        },
        {
            "title": gettext(INSTANCE_TABLE_TITLES["reach"]),
            "columns": [
                gettext("Who can use it"),
                token,
                gettext("Share of the enabled accounts outside Tier 0"),
                weight,
            ],
            "rows": reach_rows,
        },
        {
            "title": gettext(INSTANCE_TABLE_TITLES["account"]),
            "columns": [gettext("Account fact"), gettext("Flag"), gettext("Effect")],
            "rows": account_rows,
        },
        {
            "title": gettext(INSTANCE_TABLE_TITLES["technique"]),
            "columns": [
                gettext("Technique"),
                token,
                gettext("Type"),
                gettext("Access"),
                gettext("Exploitability"),
            ],
            "rows": technique_rows,
        },
        {
            "title": gettext(INSTANCE_TABLE_TITLES["disclosure"]),
            "columns": [gettext("What is read"), token, weight],
            "rows": disclosure_rows,
        },
    ]


def _formula_lines() -> list[str]:
    """The formula sentences, with the exploitability bounds read from the tables."""
    from adscan_core.severity_model.tables import X_CEILING, X_FLOOR  # noqa: PLC0415

    first, likelihood, *rest = INSTANCE_FORMULA
    return [
        gettext(first),
        tr(likelihood, floor=_weight(X_FLOOR), ceiling=_weight(X_CEILING)),
        *(gettext(line) for line in rest),
    ]


def _pending_cap_sentence() -> str:
    """The confirmation-pending cap, naming the model-graded findings it covers."""
    from adscan_core.reporting.finding_confidence import (  # noqa: PLC0415
        model_graded_pending_keys,
    )
    from adscan_core.reporting.vuln_catalog_meta import vuln_title  # noqa: PLC0415

    titles = [vuln_title(key) or key for key in model_graded_pending_keys()]
    if not titles:
        return ""
    return tr(INSTANCE_PENDING_CAP, titles=format_list(titles))


def _finding_rule_sentence() -> str:
    """Which techniques the model leaves to their finding's own rule."""
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415
    from adscan_core.severity_model.tables import finding_rule_techniques  # noqa: PLC0415

    labels = [
        str(TECHNIQUE_PROFILE[key].get("label") or key)
        for key in finding_rule_techniques()
    ]
    return join_sentences(
        [
            tr(
                "A CVE or a coercion that the scanner observes on a host is not graded by this "
                "model, because no account in the directory exercises it: its finding follows its "
                "own rule, which reads whether a relay target exists and whether the step was "
                "executed. These are: {techniques}.",
                techniques=", ".join(labels),
            ),
            gettext(
                "A guest or anonymous session is not graded as a step: what it disclosed is "
                "graded, from the disclosure table. A step that grades no finding of this "
                "report is not listed in the technique table."
            ),
        ]
    )


def _worked_examples() -> list[dict[str, object]]:
    """Golden cases with every number of their arithmetic, in the report language."""
    from adscan_core.severity_model.explain import explain  # noqa: PLC0415
    from adscan_core.severity_model.golden import GOLDEN_CASES  # noqa: PLC0415
    from adscan_core.severity_model.tables import (
        LIKELIHOOD_BASE,
        LIKELIHOOD_SPAN,
        PLACEMENT_OFFSET,
    )  # noqa: PLC0415
    from adscan_core.severity_model.words import RULE_WORDS  # noqa: PLC0415

    by_case = {case.case: case for case in GOLDEN_CASES}
    out: list[dict[str, object]] = []
    for case_id in _WORKED_EXAMPLES:
        case = by_case.get(case_id)
        if case is None:
            continue
        ex = explain(case.vector)
        lines: list[str] = []
        if ex.proven:
            lines.append(
                gettext(
                    "Likelihood: 1, the step was executed or the password recovered."
                )
            )
        else:
            if ex.exploitability != ex.exploitability_table:
                lines.append(
                    tr(
                        "Exploitability: {table} in the technique table, {x} after the account adjustments.",
                        table=_weight(ex.exploitability_table),
                        x=_weight(ex.exploitability),
                    )
                )
            lines.append(
                tr(
                    "Likelihood: {base} + {span} × {x} = {l}.",
                    base=_weight(LIKELIHOOD_BASE),
                    span=_weight(LIKELIHOOD_SPAN),
                    x=_weight(ex.exploitability),
                    l=format_decimal(ex.likelihood, 3),
                )
            )
        lines.append(
            tr(
                "Score: 100 × {j} × {c} × {r} × {l} = {raw}, kept to one decimal as {rounded}.",
                j=_weight(ex.jump_weight),
                c=_weight(ex.control_weight),
                r=_weight(ex.reach_weight),
                l=format_decimal(ex.likelihood, 3),
                raw=format_decimal(ex.raw_exact, 2),
                rounded=format_decimal(ex.raw),
            )
        )
        lines.append(gettext(RULE_WORDS[ex.rule]))
        band = pgettext("severity", ex.band.value.capitalize())
        if ex.placed:
            lines.append(
                tr(
                    "Placed in the band: {low} + {width} × ({raw} - {offset}) ÷ 45, counted between 0 and 1, = {score}. Grade: {band}.",
                    low=format_decimal(ex.band_low),
                    width=format_decimal(ex.band_high - ex.band_low),
                    raw=format_decimal(ex.raw),
                    offset=format_decimal(100 * PLACEMENT_OFFSET),
                    score=format_decimal(ex.score),
                    band=band,
                )
            )
        else:
            lines.append(
                tr(
                    "The score falls in the {band} band ({range}). Grade: {band}, {score}.",
                    band=band,
                    range=_band_range(ex.band),
                    score=format_decimal(ex.score),
                )
            )
        # The vector is the whole statement of the case; the golden label is
        # developer text and is not printed.
        out.append({"vector": case.vector, "lines": lines})
    return out


def _band_range(band: object) -> str:
    """The published range of one band (the ``bands`` table), in the report language."""
    from adscan_core.severity_model.tables import Band  # noqa: PLC0415

    order = (Band.CRITICAL, Band.HIGH, Band.MEDIUM, Band.LOW, Band.INFO)
    rows = _band_spans()
    return rows[order.index(band)]["range"]  # type: ignore[arg-type]


def _placement_bounds() -> str:
    """The bounds a score is placed or kept between, per band (``BAND_SPANS``)."""
    from adscan_core.severity_model.tables import BAND_SPANS, Band  # noqa: PLC0415

    parts = [
        tr(
            "{band} {low} to {high}",
            band=pgettext("severity", band.value.capitalize()),
            low=format_decimal(BAND_SPANS[band][0]),
            high=format_decimal(BAND_SPANS[band][1]),
        )
        for band in (Band.CRITICAL, Band.HIGH, Band.MEDIUM, Band.LOW)
    ]
    return tr(
        "The bounds a score is placed between, or kept between, in each band: {bounds}.",
        bounds=", ".join(parts),
    )


def _band_spans() -> list[dict[str, str]]:
    """The bands on the model's 0 to 100 scale, from ``BAND_SPANS``."""
    from adscan_core.severity_model.tables import BAND_SPANS, Band  # noqa: PLC0415

    rows: list[dict[str, str]] = []
    upper = 100.0
    for band in (Band.CRITICAL, Band.HIGH, Band.MEDIUM, Band.LOW):
        low = BAND_SPANS[band][0]
        rows.append(
            {
                "label": pgettext("severity", band.value.capitalize()),
                "range": tr(
                    "{low} to {high}",
                    low=format_decimal(low),
                    high=format_decimal(upper),
                ),
            }
        )
        upper = round(low - 0.1, 1)
    rows.append(
        {
            "label": pgettext("severity", "Info"),
            "range": tr(
                "{low} to {high}", low=format_decimal(0.0), high=format_decimal(upper)
            ),
        }
    )
    return rows


def severity_methodology_view(
    frameworks: Sequence[str] | None = None,
    *,
    no_framework_applies: bool = False,
    method_changed: int = 0,
) -> dict[str, object]:
    """Return the annex as the render context both tiers consume.

    Args:
        frameworks: Canonical keys of the frameworks the report maps. Only
            these are cited as regimes; ``None`` cites none.
        no_framework_applies: The assessor decided no compliance framework
            applies to the organisation (worded as that decision).
        method_changed: How many findings of this report show a different band
            from an earlier report because the grading method changed
            (``adscan_severity.method_changed_findings``). The method-change
            notice is printed only when it is above zero.

    Returns:
        A mapping with the two graded models and the CVSS note, ready to loop
        over in a template. No engine state is read, so it is safe to call from
        a dependency-light surface.
    """
    from adscan_core.severity_model.tables import MODEL_VERSION, VECTOR_PREFIX  # noqa: PLC0415

    return {
        "bands": {
            "heading": gettext("The bands a grade falls in"),
            "lead": gettext(
                "Every grade is computed on a scale of 0 to 100 and reported as one of these "
                "bands. The report prints the band; the scores each band covers are listed so a "
                "recomputed score can be placed."
            ),
            "rows": _band_spans(),
        },
        "attack_step": {
            "heading": gettext("How the steps of an attack path are ordered"),
            "lead": gettext(
                "Inside an attack path the steps are ordered by the inputs below, and the "
                "same inputs always produce the same rating. This order ranks the steps of a "
                "route; it grades no finding. A finding built from attack steps is graded by "
                "the model under the next heading."
            ),
            "inputs": [
                {"name": gettext(name), "body": gettext(body)} for name, body in ATTACK_STEP_INPUTS
            ],
            "rules": [gettext(rule) for rule in ATTACK_STEP_RULES],
        },
        "instance": {
            "heading": gettext(INSTANCE_HEADING),
            "lead": join_sentences(
                [gettext(INSTANCE_LEAD), gettext(INSTANCE_VECTOR_NOTE)]
            ),
            "composition": join_sentences(
                [gettext(INSTANCE_COMPOSITION), _pending_cap_sentence()]
            ),
            "inputs": [
                {"name": gettext(name), "body": gettext(body)}
                for name, body in INSTANCE_INPUTS
            ],
            "formula": [*_formula_lines(), _placement_bounds()],
            "rules": [gettext(rule) for rule in _instance_rules()],
            "not_graded": _finding_rule_sentence(),
            "tables": _instance_tables(),
            "examples_heading": gettext(
                "Worked examples, recomputed from the tables above"
            ),
            "examples": _worked_examples(),
            "version": tr(
                "Model {version}, vector prefix {prefix}.",
                version=MODEL_VERSION,
                prefix=VECTOR_PREFIX,
            ),
        },
        "finding": {
            "heading": gettext("How a finding is graded"),
            "lead": gettext(
                "A finding the attack-step model does not grade (a configuration, a CVE or a "
                "coercion the scanner observes) is graded on three inputs. Two are the same in "
                "every assessment, and the third is what this directory supplies."
            ),
            "inputs": [{"name": gettext(name), "body": gettext(body)} for name, body in FINDING_INPUTS],
            "rules": [gettext(rule) for rule in FINDING_RULES],
        },
        "no_cvss": {
            "heading": gettext(NO_CVSS_COLUMN_HEADING),
            "body": no_cvss_column_body(
                frameworks, no_framework_applies=no_framework_applies
            ),
        },
        "compliance": {
            "heading": gettext("How the findings under a framework are sorted"),
            "body": gettext(
                "Each control lists the open findings mapped to it, at any band. For triage, "
                "ADscan sorts them into two groups, the same in every framework. The first holds "
                "the Critical and High findings and the second the Medium and Low ones, and an "
                "Informational finding is recorded as an observation. This is a triage of the "
                "evidence, not an opinion on conformity, which belongs to your auditor and their "
                "own scheme. A finding awaiting your confirmation is recorded as evidence "
                "requested."
            ),
        },
        "weights_note": {
            "heading": gettext("What the weights do, and what the rules do"),
            "body": gettext(
                "Inside Tier 0 the band rules fix the band, and the weights only order the "
                "findings inside it. Outside Tier 0 the band is the one the score falls in, so "
                "there the weights decide it, and how many accounts can use the step lowers it by "
                "one band at most. Each weight is a calibration choice, not a probability; the "
                "worked examples show the arithmetic."
            ),
        },
        "method_change": None
        if method_changed <= 0
        else {
            "heading": gettext("Why some grades moved since your last report"),
            "body": tr(
                "Earlier reports graded a finding built from attack steps with a rule per "
                "finding. This report grades it with the ADscan attack-step model {version}, "
                "described above. A finding may show a different band from an earlier report "
                "because the method changed, not because your directory did. Each such finding "
                "prints the ADscan vector of its worst place; the sections above set out when "
                "the band shown differs from what that vector computes, for a finding held at "
                "the grade its evidence supports or graded by its own rule.",
                version=MODEL_VERSION,
            ),
        },
    }


__all__ = [
    "ATTACK_STEP_INPUTS",
    "ATTACK_STEP_RULES",
    "FINDING_INPUTS",
    "FINDING_RULES",
    "NO_CVSS_COLUMN_BODY",
    "published_vector_coverage",
    "NO_CVSS_COLUMN_HEADING",
    "no_cvss_column_body",
    "severity_methodology_view",
]
