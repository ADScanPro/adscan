"""Client labels for the attack-step catalog's enum fields, declared once.

The attack-step catalog (``adscan_internal.services.attack_step_catalog``)
types each step with enums: how it is executed (``support_kind``), what its
terminal step does (``compromise_semantics``), how hard the fix is
(``remediation_complexity``), its family (``category``), and a per-run
``status``. Those values are engine vocabulary. The report translated
``compromise_semantics`` through a map in ``attack_step_support_registry``,
while the Enterprise web printed the raw value ("Impact:
direct_target_compromise", "Execution: supported") or kept its own
TypeScript copy of a map that had already drifted (it lacked the
credential-recovery class the report names).

This module is that map, for every one of those fields, and both the report
(through ``attack_step_support_registry``, which re-exports it) and the web
backend (which stamps a ``*_label`` beside each raw value it serves) read it.
Standard library only, so the appliance backend imports it without the engine.

:func:`label_for` never returns a raw token: a value the map does not know yet
(a new enum member shipped before its label) is title-cased from its words,
so the worst case is an unpolished label, never ``snake_case`` in front of a
client.

The maps keep their English (the web reads them as they are); each label is
marked with ``gettext_noop`` / ``pgettext_noop`` and translated when a label
function is called, so a report rendered inside ``report_language_scope``
reads it in its language. A word with several Spanish forms (``Low`` as an
effort, a complexity or a severity) carries a context.
"""

from __future__ import annotations

from typing import Mapping

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, pgettext, pgettext_noop
from adscan_core.reporting.step_evidence import (
    EVIDENCE_LABELS,
    FAILED_STATUSES,
    PROVEN_STATUSES,
    evidence_label,
    step_evidence,
)

#: Translation contexts of the maps whose words agree in gender with a noun
#: the label leaves implicit ("esfuerzo" is masculine, "complejidad" feminine).
#: The markers below spell them as literals, because the message extractor
#: reads literals only.
EFFORT_CONTEXT = "effort"
COMPLEXITY_CONTEXT = "complexity"

#: What the step's terminal action gives the attacker.
COMPROMISE_SEMANTICS_LABELS: dict[str, str] = {
    "direct_target_compromise": gettext_noop("Direct Compromise"),
    "indirect_target_compromise": gettext_noop("Indirect Compromise"),
    "access_capability_only": gettext_noop("Privileged Access"),
    "context_only": gettext_noop("Contextual"),
    # Terminal step recovers secrets (e.g. DCSync) rather than taking over a
    # single target object; "Other" read as a missing classification.
    "credential_access_only": gettext_noop("Credential Recovery"),
    "other": gettext_noop("Other"),
}

#: How much work the attacker needs once the step is reachable.
COMPROMISE_EFFORT_LABELS: dict[str, str] = {
    "none": pgettext_noop("effort", "None"),
    "immediate": pgettext_noop("effort", "Immediate"),
    "low": pgettext_noop("effort", "Low"),
    "medium": pgettext_noop("effort", "Medium"),
    "high": pgettext_noop("effort", "High"),
    "other": pgettext_noop("effort", "Other"),
}

#: How ADscan treats the step during an assessment, in the client's terms.
#: Never a statement that ADscan "cannot" do something: an unsupported step is
#: still a finding read out of the directory, and that is what the client is told.
EXECUTION_SUPPORT_LABELS: dict[str, str] = {
    "supported": gettext_noop("Validated by execution"),
    "unsupported": gettext_noop("Read from the directory configuration"),
    "policy_blocked": gettext_noop("Withheld for safety"),
    "context": gettext_noop("Context step"),
}

#: The effort a fix takes, as the remediation tables print it.
REMEDIATION_COMPLEXITY_LABELS: dict[str, str] = {
    "low": pgettext_noop("complexity", "Low"),
    "medium": pgettext_noop("complexity", "Medium"),
    "high": pgettext_noop("complexity", "High"),
    "very_high": pgettext_noop("complexity", "Very high"),
}

#: The step's family.
CATEGORY_LABELS: dict[str, str] = {
    "adcs": gettext_noop("Certificate Services (AD CS)"),
    "acl_ace": gettext_noop("Directory permissions"),
    "credential_access": gettext_noop("Credential access"),
    "privilege": gettext_noop("Privileged group"),
    "lateral_movement": gettext_noop("Lateral movement"),
    "entry_vector": gettext_noop("Initial access"),
    "cve": gettext_noop("Known vulnerability"),
    "kerberos": gettext_noop("Kerberos"),
    "delegation": gettext_noop("Kerberos delegation"),
    "context": gettext_noop("Context"),
    "coercion": gettext_noop("Authentication coercion"),
    "ntlm_relay": gettext_noop("NTLM relay"),
    "ntlm": gettext_noop("NTLM"),
    "trust": gettext_noop("Domain trust"),
    "execution": gettext_noop("Code execution"),
    "collection": gettext_noop("Collection"),
}

#: One step's state in this assessment, derived from the step evidence SSOT
#: (``adscan_core.reporting.step_evidence``): every proven token reads
#: "Proven", every failed token "Failed" (a bare ``blocked`` included: ADscan
#: never attributes a non-execution to a control), every mapped-and-not-run
#: token "Pending confirmation". Kept as a map for the readers that list it.
STEP_STATUS_LABELS: dict[str, str] = {
    token: EVIDENCE_LABELS[step_evidence(token)]
    for token in (
        *sorted(PROVEN_STATUSES),
        *sorted(FAILED_STATUSES),
        "blocked",
        "theoretical",
        "discovered",
        "partial",
        "closed_by_configuration",
        "not_vulnerable",
        "structural",
        "unsupported",
        "unavailable",
        "not_assessed",
    )
}


def label_for(labels: Mapping[str, str], value: object, *, context: str | None = None) -> str:
    """The client label for ``value`` in ``labels``, never a raw token.

    Args:
        labels: One of the maps above.
        value: The raw enum value (any type; empty yields ``""``).
        context: The translation context the map's labels were marked with
            (:data:`EFFORT_CONTEXT`, :data:`COMPLEXITY_CONTEXT`), ``None`` for
            the others.

    Returns:
        The mapped label in the active report language; for an unknown value,
        its words title-cased (``"new_kind"`` -> ``"New kind"``), which a
        non-English render records as a translation gap; ``""`` for an empty
        value.
    """
    key = str(value or "").strip()
    if not key:
        return ""
    mapped = labels.get(key.lower())
    if mapped is None:
        words = key.replace("_", " ").replace("-", " ").split()
        mapped = " ".join(words).capitalize() if words else ""
        if not mapped:
            return ""
    return pgettext(context, mapped) if context else gettext(mapped)


def compromise_semantics_label(value: object) -> str:
    return label_for(COMPROMISE_SEMANTICS_LABELS, value)


def compromise_effort_label(value: object) -> str:
    return label_for(COMPROMISE_EFFORT_LABELS, value, context=EFFORT_CONTEXT)


def execution_support_label(value: object) -> str:
    return label_for(EXECUTION_SUPPORT_LABELS, value)


def remediation_complexity_label(value: object) -> str:
    return label_for(REMEDIATION_COMPLEXITY_LABELS, value, context=COMPLEXITY_CONTEXT)


def category_label(value: object) -> str:
    return label_for(CATEGORY_LABELS, value)


def step_status_label(value: object, details: object = None) -> str:
    """The client label of one step's status, from the step evidence SSOT.

    ``details`` decides a bare ``blocked`` (failed) from a safety abstention.
    An empty value yields ``""``; an unknown token reads "Pending confirmation".
    """
    if not str(value or "").strip():
        return ""
    return evidence_label(step_evidence(value, details))


__all__ = [
    "CATEGORY_LABELS",
    "COMPLEXITY_CONTEXT",
    "EFFORT_CONTEXT",
    "COMPROMISE_EFFORT_LABELS",
    "COMPROMISE_SEMANTICS_LABELS",
    "EXECUTION_SUPPORT_LABELS",
    "REMEDIATION_COMPLEXITY_LABELS",
    "STEP_STATUS_LABELS",
    "category_label",
    "compromise_effort_label",
    "compromise_semantics_label",
    "execution_support_label",
    "label_for",
    "remediation_complexity_label",
    "step_status_label",
]
