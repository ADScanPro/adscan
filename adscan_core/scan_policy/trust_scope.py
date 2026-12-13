"""What a scan policy does with trusted domains when the request names none.

ONE derivation, consumed by the engine and the web:

* the engine's trust-scope ladder (``adscan_internal/cli/domains.py``,
  ``resolve_trust_scope_decision`` and ``default_scope_for_selection``) asks it
  whether the policy settles the question on its own and which newly reachable
  domains it selects or preselects;
* the web backend stamps :func:`trust_scope_view` on every policy resolution
  (``scan_policy_materialize.policy_resolution_payload``), so Create New Scan
  words "As the policy decides" from the same answer instead of a TypeScript
  copy of this rule.

The answer depends on two things, never on one:

* the policy's ``scope_expansion`` setting (``automatic`` follows newly
  reachable trusted domains, ``ask`` keeps them out unless somebody adds them);
* whether anybody is asked. An unattended run answers the trust question from
  the policy and asks nobody (``execution.suppress_remote_decision``); an
  attended one asks the operator, with every newly reachable domain preselected
  under ``automatic`` and none under ``ask``. An unanswered question keeps the
  origin domain only.

The caller supplies ``unattended``: the engine from the run's execution
decision, the web from the policy's attack-step mode (a platform scan is an
unattended entry, so the mode is the decision).

An explicit choice in the request (``trust_enumeration.policy``, the
``ADSCAN_TRUST_SCOPE`` override) always wins over all of this and is resolved
by its caller first.

Stdlib only; never imports ``adscan_internal``.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core.scan_policy.settings import SCOPE_EXPANSION_AUTOMATIC

#: The policy collects every newly reachable trusted domain without asking.
OUTCOME_FOLLOW_ALL = "follow_all"
#: The policy keeps the origin domain only and asks nobody.
OUTCOME_ORIGIN_ONLY = "origin_only"
#: The operator is asked during the scan, nothing preselected.
OUTCOME_ASK = "ask"
#: The operator is asked during the scan, every newly reachable domain preselected.
OUTCOME_ASK_ALL_PRESELECTED = "ask_all_preselected"

OUTCOMES: tuple[str, ...] = (
    OUTCOME_FOLLOW_ALL,
    OUTCOME_ORIGIN_ONLY,
    OUTCOME_ASK,
    OUTCOME_ASK_ALL_PRESELECTED,
)

#: Outcomes the policy settles without asking anybody.
_SETTLED_BY_POLICY = frozenset({OUTCOME_FOLLOW_ALL, OUTCOME_ORIGIN_ONLY})
#: Outcomes that select (or preselect) every newly reachable domain.
_SELECTS_NEW_DOMAINS = frozenset({OUTCOME_FOLLOW_ALL, OUTCOME_ASK_ALL_PRESELECTED})

# Client-facing wording, once. The inherit option reads "As the policy decides"
# on EVERY outcome (Decision 3, 2026-11-27): the label never carries the resolved
# value, so the inherit row never reads as a duplicate of the explicit
# same-value option. The per-outcome detail lives in ``help``, not the label.
_INHERIT_LABEL = "As the policy decides"
_LABELS: Mapping[str, str] = {
    OUTCOME_FOLLOW_ALL: _INHERIT_LABEL,
    OUTCOME_ORIGIN_ONLY: _INHERIT_LABEL,
    OUTCOME_ASK: _INHERIT_LABEL,
    OUTCOME_ASK_ALL_PRESELECTED: _INHERIT_LABEL,
}
_HELP: Mapping[str, str] = {
    OUTCOME_FOLLOW_ALL: (
        "The policy collects every trusted domain the scan can reach, without asking."
    ),
    OUTCOME_ORIGIN_ONLY: (
        "Attack steps run unattended under this policy, so nobody is asked. Trust "
        "relationships are mapped and only the origin domain is collected."
    ),
    OUTCOME_ASK: (
        "ADscan asks during the scan which newly reachable trusted domains to collect. "
        "Unanswered, it stays on the origin domain."
    ),
    OUTCOME_ASK_ALL_PRESELECTED: (
        "ADscan asks during the scan, with every newly reachable trusted domain "
        "preselected. Unanswered, it stays on the origin domain."
    ),
}
# The scope "Validate connection" follows while untouched (the doctor's trust
# scopes: ``origin_only``, ``all``, ``selected``, ``interactive``).
_VALIDATION_SCOPE: Mapping[str, str] = {
    OUTCOME_FOLLOW_ALL: "all",
    OUTCOME_ORIGIN_ONLY: "origin_only",
    OUTCOME_ASK: "interactive",
    OUTCOME_ASK_ALL_PRESELECTED: "interactive",
}


def policy_trust_outcome(scope_expansion: Any, *, unattended: bool) -> str:
    """The outcome for a ``scope_expansion`` value and whether anybody is asked.

    Any value other than ``automatic`` (``ask``, missing, unknown) reads as the
    cautious ``ask``: a trusted domain stays out unless somebody adds it.
    """
    automatic = str(scope_expansion or "").strip().lower() == SCOPE_EXPANSION_AUTOMATIC
    if unattended:
        return OUTCOME_FOLLOW_ALL if automatic else OUTCOME_ORIGIN_ONLY
    return OUTCOME_ASK_ALL_PRESELECTED if automatic else OUTCOME_ASK


def outcome_settled_by_policy(outcome: str) -> bool:
    """True when the policy answers the trust question and nobody is asked."""
    return outcome in _SETTLED_BY_POLICY


def outcome_selects_new_domains(outcome: str) -> bool:
    """True when every newly reachable domain is selected (or preselected)."""
    return outcome in _SELECTS_NEW_DOMAINS


def trust_scope_view(outcome: str) -> dict[str, str]:
    """The block a surface renders: the outcome, its label, its help line and
    the validation scope it implies."""
    key = outcome if outcome in _LABELS else OUTCOME_ASK
    return {
        "outcome": key,
        "label": _LABELS[key],
        "help": _HELP[key],
        "validation_scope": _VALIDATION_SCOPE[key],
    }


__all__ = (
    "OUTCOMES",
    "OUTCOME_ASK",
    "OUTCOME_ASK_ALL_PRESELECTED",
    "OUTCOME_FOLLOW_ALL",
    "OUTCOME_ORIGIN_ONLY",
    "outcome_selects_new_domains",
    "outcome_settled_by_policy",
    "policy_trust_outcome",
    "trust_scope_view",
)
