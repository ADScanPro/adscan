"""What an attack step's status PROVES, declared once for every client surface.

An attack step (an attack-graph edge, a route step) carries an engine status
from one of three vocabularies (step, path display, ``PathState``). Every
surface a client reads (the PRO report, the free report, the writeup, the web
CTEM, the severity grade and the compliance hold) has to answer the same
question about it: is this step proven, pending confirmation, or failed? Each
surface used to answer it with its own local token set, and the sets disagreed:
one forgot ``domain_compromised`` (an executed full compromise read as
theoretical), another ``succeeded``, another ``post_ex_failed`` (a failed
post-exploitation step read as mapped), and an executed AD CS step read as
"pending confirmation" because the collection-time marker was checked before
the execution (fixed for one path in ``finding_confidence``).

This module is the one answer. Three evidence classes carry the founder's rule
(2026-12-09):

* :attr:`StepEvidence.PROVEN`: the step ran and landed (``success``,
  ``succeeded``, ``exploited``, ``domain_compromised``, ``cracked``). Always
  proven, whatever marker collection left on it.
* :attr:`StepEvidence.PENDING`: the step was mapped from the directory and NOT
  executed (``theoretical``, ``discovered``, an unset or unknown status).
  Never proven, never failed. Why it did not run travels separately
  (``route_execution_gap``'s not-executed reasons).
* :attr:`StepEvidence.FAILED`: the step ran and did not complete (``attempted``,
  ``failed``, ``error``, ``post_ex_failed``, and a bare ``blocked`` with no
  safety marker). It ALWAYS carries a cause, from the shared resolver
  (:func:`adscan_core.reporting.execution_failure_explanations.resolve_step_failure_reason`),
  which falls back to the explicit ``cause_not_recorded`` and is never empty.

The other outcomes keep their own meanings and are never folded into the three
above (CLAUDE.md, Exposure Validation): ``partial`` (a validated segment),
``blocked`` WITH the safety marker (withheld for safety), ``closed_by_configuration``
and ``not_vulnerable`` (observed hardening), ``unsupported`` / ``unavailable``
(our coverage gap), ``structural`` (a relationship with nothing to execute).

Stdlib plus the i18n runtime, so the engine, both report tiers, the web
backend and the Celery worker all import it.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from typing import Any, Final

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

#: Marker the destructive-action classifier stamps on a step ADscan refused for
#: safety (``details.blocked_kind``). Same value as
#: ``execution_status.DANGEROUS_DESTRUCTIVE_MARKER``.
_SAFETY_MARKER: Final[str] = "dangerous_destructive"

#: ``details.credential_basis`` value a reuse step carries: its credential is a
#: password an EARLIER assessment recovered, verified unchanged this assessment
#: instead of re-cracked (spec 2026-12-09 section 5.3 rule 1). The step is
#: PROVEN, but its statement says so instead of the generic "ADscan ran this
#: step" line. The display dates travel on the same ``details``: ``recovered_on``
#: (when the earlier assessment recovered it) and, when the password epoch is a
#: ``pwdLastSet`` date, ``password_set_on``; ``hash_match`` is set when the
#: recovered plaintext also matched a replicated NT hash offline.
EARLIER_RECOVERY_BASIS: Final[str] = "earlier_recovery"

#: The reuse statement, with the password-set date (``pwdLastSet`` epoch basis).
_REUSE_WITH_SET_DATE: Final[str] = gettext_noop(
    "Password recovered on {recovered_on} in an earlier assessment, unchanged "
    "since (password last set {password_set_on}), verified by sign-in in this "
    "assessment."
)
#: The reuse statement when the epoch is a key version, so no set date is known.
_REUSE_NO_SET_DATE: Final[str] = gettext_noop(
    "Password recovered on {recovered_on} in an earlier assessment, the key "
    "version unchanged since, verified by sign-in in this assessment."
)
#: Appended when the recovered plaintext also matched a replicated NT hash.
_REUSE_HASH_MATCH: Final[str] = gettext_noop(
    "The recovered password matches the replicated hash."
)


class StepEvidence(str, Enum):
    """What a step's status proves. A ``str`` enum, so it serialises as its value."""

    PROVEN = "proven"
    PENDING = "pending_confirmation"
    FAILED = "failed"
    PARTIAL = "partial"
    SAFETY_WITHHELD = "safety_withheld"
    CLOSED_BY_CONFIGURATION = "closed_by_configuration"
    NOT_VULNERABLE = "not_vulnerable"
    NOT_ASSESSED = "not_assessed"
    STRUCTURAL = "structural"


#: Every status token, across the three vocabularies, that proves the step ran
#: and landed. The one proven set: a renderer never declares its own.
PROVEN_STATUSES: Final[frozenset[str]] = frozenset(
    {"success", "succeeded", "exploited", "domain_compromised", "cracked"}
)

#: Status tokens of a step that ran and did not complete. A bare ``blocked``
#: belongs here too, but only when it carries no safety marker, so it is decided
#: by :func:`step_evidence`, never by membership in this set.
FAILED_STATUSES: Final[frozenset[str]] = frozenset(
    {"attempted", "failed", "error", "post_ex_failed"}
)

#: Tokens that mean the step was mapped and not executed. Any token not known to
#: this module reads the same way: an unknown status is never read upward.
PENDING_STATUSES: Final[frozenset[str]] = frozenset(
    {"", "theoretical", "discovered", "pending", "validated", "policy_blocked"}
)

_OTHER_STATUSES: Final[Mapping[str, StepEvidence]] = {
    "partial": StepEvidence.PARTIAL,
    "closed_by_configuration": StepEvidence.CLOSED_BY_CONFIGURATION,
    "not_vulnerable": StepEvidence.NOT_VULNERABLE,
    "unsupported": StepEvidence.NOT_ASSESSED,
    "unavailable": StepEvidence.NOT_ASSESSED,
    "not_assessed": StepEvidence.NOT_ASSESSED,
    "structural": StepEvidence.STRUCTURAL,
    "safety_blocked": StepEvidence.SAFETY_WITHHELD,
}

#: The client label of each evidence class, read by every surface that labels
#: ONE step. English source; translated through the report language.
EVIDENCE_LABELS: Final[Mapping[StepEvidence, str]] = {
    StepEvidence.PROVEN: gettext_noop("Proven"),
    StepEvidence.PENDING: gettext_noop("Pending confirmation"),
    StepEvidence.FAILED: gettext_noop("Failed"),
    StepEvidence.PARTIAL: gettext_noop("Partially validated"),
    StepEvidence.SAFETY_WITHHELD: gettext_noop("Not executed for safety"),
    StepEvidence.CLOSED_BY_CONFIGURATION: gettext_noop("Closed by configuration"),
    StepEvidence.NOT_VULNERABLE: gettext_noop("Not vulnerable"),
    StepEvidence.NOT_ASSESSED: gettext_noop("Not assessed"),
    StepEvidence.STRUCTURAL: gettext_noop("Structural"),
}

#: One sentence per evidence class, saying what the label means for the step.
#: A failed step's sentence is its cause, from the reason resolver.
EVIDENCE_STATEMENTS: Final[Mapping[StepEvidence, str]] = {
    StepEvidence.PROVEN: gettext_noop(
        "ADscan ran this step in this environment and it succeeded."
    ),
    StepEvidence.PENDING: gettext_noop(
        "Mapped from the directory configuration and not executed in this assessment."
    ),
    StepEvidence.FAILED: gettext_noop("ADscan ran this step and it did not complete."),
    StepEvidence.PARTIAL: gettext_noop(
        "Part of this step was validated by execution; it did not complete end to end."
    ),
    StepEvidence.SAFETY_WITHHELD: gettext_noop(
        "This step is real and exploitable. ADscan chose not to execute it to avoid "
        "disrupting production systems."
    ),
    StepEvidence.CLOSED_BY_CONFIGURATION: gettext_noop(
        "Hardening ADscan observed in this environment closes this avenue."
    ),
    StepEvidence.NOT_VULNERABLE: gettext_noop(
        "ADscan checked this avenue and the target is not vulnerable."
    ),
    StepEvidence.NOT_ASSESSED: gettext_noop(
        "ADscan had no way to assess this avenue in this run."
    ),
    StepEvidence.STRUCTURAL: gettext_noop(
        "An Active Directory relationship that holds by configuration. There is "
        "nothing to execute."
    ),
}


def _is_earlier_recovery(details: Any) -> bool:
    """Whether ``details`` marks the step's credential as an earlier-scan reuse."""
    if not isinstance(details, Mapping):
        return False
    return str(details.get("credential_basis") or "").strip().lower() == EARLIER_RECOVERY_BASIS


def reuse_evidence_statement(details: Mapping[str, Any]) -> str:
    """The PROVEN statement of an earlier-recovery reuse step, translated.

    Reads the display dates from ``details`` (``recovered_on`` and, for a
    ``pwdLastSet`` epoch, ``password_set_on``); a key-version epoch has no set
    date and uses the shorter wording. ``hash_match`` appends the NT-match
    clause. The caller only reaches this for a step whose ``credential_basis``
    is :data:`EARLIER_RECOVERY_BASIS`.
    """
    recovered_on = str(details.get("recovered_on") or "").strip()
    password_set_on = str(details.get("password_set_on") or "").strip()
    if password_set_on:
        statement = gettext(_REUSE_WITH_SET_DATE).format(
            recovered_on=recovered_on, password_set_on=password_set_on
        )
    else:
        statement = gettext(_REUSE_NO_SET_DATE).format(recovered_on=recovered_on)
    if details.get("hash_match"):
        statement = f"{statement} {gettext(_REUSE_HASH_MATCH)}"
    return statement


def _token(raw: Any) -> str:
    return str(raw or "").strip().lower()


def _has_safety_marker(details: Any) -> bool:
    if not isinstance(details, Mapping):
        return False
    return _token(details.get("blocked_kind")) == _SAFETY_MARKER


def is_proven_status(status: Any) -> bool:
    """Whether ``status`` (any vocabulary, any casing) proves the step landed."""
    return _token(status) in PROVEN_STATUSES


def step_evidence(status: Any, details: Any = None) -> StepEvidence:
    """Return what one step's status proves.

    Args:
        status: The step's or edge's engine status, any vocabulary, any casing.
        details: The step ``details`` / edge ``notes``. Read only for the safety
            marker that turns a ``blocked`` into a safety abstention.

    Returns:
        The evidence class. An unknown token is :attr:`StepEvidence.PENDING`.
    """
    token = _token(status)
    if token in PROVEN_STATUSES:
        return StepEvidence.PROVEN
    if token in FAILED_STATUSES:
        return StepEvidence.FAILED
    if token == "blocked":
        return StepEvidence.SAFETY_WITHHELD if _has_safety_marker(details) else StepEvidence.FAILED
    return _OTHER_STATUSES.get(token, StepEvidence.PENDING)


def is_failed_step(status: Any, details: Any = None) -> bool:
    """Whether the step ran and did not complete (it then needs a cause)."""
    return step_evidence(status, details) is StepEvidence.FAILED


def is_pending_step(status: Any, details: Any = None) -> bool:
    """Whether the step was mapped and not executed."""
    return step_evidence(status, details) is StepEvidence.PENDING


def evidence_label(evidence: Any) -> str:
    """The client label of an evidence class (or of a raw status), translated."""
    key = evidence if isinstance(evidence, StepEvidence) else step_evidence(evidence)
    return gettext(EVIDENCE_LABELS[key])


def step_evidence_view(
    status: Any,
    details: Any = None,
    *,
    relation: str = "",
) -> dict[str, Any]:
    """The render-ready view of one step, the shape every surface reads.

    Keys: ``evidence`` (the class value), ``label``, ``statement`` and
    ``reason`` (the reason view of a failed step, ``None`` otherwise). A failed
    step's statement IS its cause, so no failed step reaches a client without
    one.
    """
    evidence = step_evidence(status, details)
    reason = None
    statement = gettext(EVIDENCE_STATEMENTS[evidence])
    if evidence is StepEvidence.PROVEN and _is_earlier_recovery(details):
        statement = reuse_evidence_statement(details)
    if evidence is StepEvidence.FAILED:
        from adscan_core.reporting.execution_failure_explanations import (  # noqa: PLC0415
            step_status_reason_view,
        )

        reason = step_status_reason_view(status, details, relation=relation)
        if reason and reason.get("client_note"):
            statement = str(reason["client_note"])
    return {
        "evidence": evidence.value,
        "label": gettext(EVIDENCE_LABELS[evidence]),
        "statement": statement,
        "reason": reason,
    }


__all__ = [
    "EARLIER_RECOVERY_BASIS",
    "EVIDENCE_LABELS",
    "EVIDENCE_STATEMENTS",
    "FAILED_STATUSES",
    "PENDING_STATUSES",
    "PROVEN_STATUSES",
    "StepEvidence",
    "evidence_label",
    "is_failed_step",
    "is_pending_step",
    "is_proven_status",
    "reuse_evidence_statement",
    "step_evidence",
    "step_evidence_view",
]
