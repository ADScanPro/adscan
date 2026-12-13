"""Which factor combinations the product can actually emit for a technique.

The enumerated fact space contains combinations the engine never produces: DCSync
onto Tier 1, an unauthenticated source on a step that needs a credential, account
flags on a step with no account, contradictory flags. Grading them inflates the
band distribution and would let the public calculator answer a question that
cannot arise (pentester review item 13, 2026-12-07).

This module is the single predicate the space enumerator, the audit tool and the
calculator export consult. It is pure and reads only ``catalog_profile`` and the
tables.
"""

from __future__ import annotations

from adscan_core.severity_model.facts import InstanceFacts
from adscan_core.severity_model.tables import (
    CREDENTIAL_EXPOSURE_TECHNIQUES,
    DISCLOSURE_TECHNIQUES,
    FOUND_CREDENTIAL_TECHNIQUES,
    NON_MANAGED_CREDENTIAL_TECHNIQUES,
    WORDLIST_TECHNIQUES,
    Evidence,
    Jump,
    Reach,
    normalize_technique,
)

#: Jumps a domain/replication technique can make: into Tier 0 direct only.
_DOMAIN_ONLY_JUMPS: frozenset[Jump] = frozenset({Jump.T2_T0D, Jump.T1_T0D})


def _profile(technique: str) -> dict[str, object]:
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415

    return TECHNIQUE_PROFILE.get(normalize_technique(technique), {})


def takes_account_facts(technique: str) -> bool:
    """Whether the technique grades an account (so account flags are meaningful)."""
    key = normalize_technique(technique)
    return key in CREDENTIAL_EXPOSURE_TECHNIQUES or key in FOUND_CREDENTIAL_TECHNIQUES


def account_flag_applicable(technique: str, flag: str) -> bool:
    """Whether one account flag can be set for this technique."""
    key = normalize_technique(technique)
    if not takes_account_facts(technique):
        return False
    if flag == "managed_password":
        # A reduction to the NT hash, a pre-2000 default, a read credential: the
        # account is never a managed/generated one (review item 8).
        return key not in NON_MANAGED_CREDENTIAL_TECHNIQUES and key not in FOUND_CREDENTIAL_TECHNIQUES
    if flag == "wordlist_failed":
        # Only where a wordlist attempt adjusts the grade; elsewhere the flag
        # would be printed and change nothing (auditor review 2, nits).
        return key in WORDLIST_TECHNIQUES
    if flag in {"cracked", "aes_only", "old_password"}:
        return key not in FOUND_CREDENTIAL_TECHNIQUES
    if flag == "verified":
        return key in FOUND_CREDENTIAL_TECHNIQUES
    return True


def is_applicable(facts: InstanceFacts) -> bool:
    """Whether the product can emit this exact combination of facts.

    Invalid combinations are never graded by the engine (it only grades real
    edges), are hidden from the public calculator, and are listed apart in the
    audit as "not emitted by the product".
    """
    key = facts.technique_key
    if key in DISCLOSURE_TECHNIQUES or facts.jump is Jump.DISCLOSURE:
        # An unauthenticated read: anyone on the network, no account, no tier
        # jump, and observed (a disclosure is only graded once it happened).
        # Any other combination is not something the product observes.
        return (
            key in DISCLOSURE_TECHNIQUES
            and facts.jump is Jump.DISCLOSURE
            and facts.reach is Reach.UNAUTH
            and facts.evidence is Evidence.PROVEN
            and facts.account is None
        )
    profile = _profile(key)

    if not profile.get("model_graded", True):
        # A CVE or coercion the scanner observes: graded by the finding's rule.
        return False

    if profile.get("domain_only") and facts.jump not in _DOMAIN_ONLY_JUMPS:
        return False

    if facts.reach is Reach.UNAUTH and not profile.get("no_credential"):
        return False

    account = facts.account
    if account is None:
        return True
    if not takes_account_facts(key):
        return False
    # A set flag must be meaningful for the technique.
    for flag in ("cracked", "aes_only", "old_password", "wordlist_failed", "managed_password", "verified"):
        if getattr(account, flag) and not account_flag_applicable(key, flag):
            return False
    # Contradictions.
    if account.cracked and account.wordlist_failed:
        return False
    if account.cracked and account.managed_password:
        return False
    if (account.cracked or account.verified) and facts.evidence is not Evidence.PROVEN:
        # A recovered or confirmed credential IS the proof: the evidence token
        # agrees with the account flags (auditor review 2, S4).
        return False
    return True
