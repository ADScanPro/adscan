"""How a roasting finding and a roasting attack step are graded (SSOT).

Founder decision, 2026-11-17, for Kerberoasting and AS-REP roasting, extended on
2026-11-20 to broadcast name-resolution poisoning (one captured NetNTLM response
per account, cracked or not):

* each roastable account is graded by ITS OWN privilege tier and ITS OWN crack
  evidence. A Tier 0 account (direct or escalation-capable) is High while its
  password is not recovered and Critical once it is; any other account is
  Medium, and High once cracked;
* a finding takes the highest grade over the accounts it lists, so a cracked
  standard account never turns an uncracked Domain Admin Critical;
* AS-REP roasting scores strictly above Kerberoasting in every cell, inside the
  same band, because it needs no credential at all (only an account name);
* an attack step that roasts one account carries that account's grade, so the
  step badge and the finding never disagree.

This module is the single table both the finding overlay
(``adscan_core.cvss.contextual_rules`` builds the two families' rules from
:data:`ROASTING_ACCOUNT_SCORES`) and the attack-step grade
(``adscan_internal.services.severity.compute_edge_severity`` through
:func:`roasting_step_band`) read. It is stdlib-only, so the web backend reads
the same table through ``adscan_core``.

Per-account evidence comes from the finding's structured affected assets
(``details["_affected_assets_struct"]``): every roastable account carries its
stamped ``tier`` and a ``crack_status`` derived from its own attack-graph edge.
A finding written before that evidence existed carries only the finding-wide
``exploitation_confirmed`` flag; it is read as legacy (see
:func:`roasting_account_evidence`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from adscan_core.cvss.severity_mapper import score_to_severity
from adscan_core.reporting.affected_assets_contract import AFFECTED_ASSETS_STRUCT_KEY
from adscan_core.reporting.privilege_tier_labels import token_is_tier0

#: Finding keys graded per roastable account. ``timeroast`` is deliberately
#: absent: its finding only lists machine accounts whose password WAS recovered,
#: so it is a recovered result by construction and keeps its own grading.
PER_ACCOUNT_CRACK_GRADED_FINDING_KEYS: frozenset[str] = frozenset(
    {"kerberoast", "asreproast", "llmnr_nbtns_poisoning"}
)

#: Attack-graph relation (lower-cased, no spaces) to the finding key it grades as.
ROASTING_RELATION_TO_FINDING_KEY: dict[str, str] = {
    "kerberoasting": "kerberoast",
    "asreproasting": "asreproast",
    "poisoncapturentlmv2crack": "llmnr_nbtns_poisoning",
}

#: The per-account crack status a roastable account carries when its own
#: ticket was cracked (``affected_assets_struct.CRACK_STATUS_CRACKED``).
CRACK_STATUS_CRACKED = "cracked"

#: Attack-graph step statuses that prove the ticket was cracked. Mirrors
#: ``affected_assets_struct._CRACKED_STEP_STATUSES``, which derives the
#: per-account crack status from the same edge status.
CRACKED_STEP_STATUSES: frozenset[str] = frozenset({"success", "succeeded"})

#: ADscan severity score per ``(tier0, cracked)`` cell. Bands: Tier 0 uncracked
#: High, Tier 0 cracked Critical, any other account Medium then High. AS-REP is
#: strictly above Kerberoasting in every cell (no credential needed). The
#: Kerberoasting ``(False, False)`` cell equals the catalog baseline, so an
#: uncracked standard account is reported at the baseline.
ROASTING_ACCOUNT_SCORES: dict[str, dict[tuple[bool, bool], float]] = {
    "kerberoast": {
        (False, False): 4.0,
        (False, True): 8.0,
        (True, False): 7.5,
        (True, True): 9.3,
    },
    "asreproast": {
        (False, False): 5.0,
        (False, True): 8.8,
        (True, False): 8.2,
        (True, True): 9.6,
    },
    # Broadcast name-resolution poisoning (founder decision, 2026-11-20): graded
    # per CAPTURED account on the same bands. A captured standard account is
    # Medium and High once its password is recovered; a captured Tier 0 account
    # is High until its password is recovered and Critical once it is. Like
    # AS-REP it needs no credential, but it needs a position on the victim's
    # segment and a host that broadcasts a lookup, so it sits between the two.
    "llmnr_nbtns_poisoning": {
        (False, False): 4.5,
        (False, True): 8.4,
        (True, False): 7.8,
        (True, True): 9.4,
    },
}


def grades_per_account(finding_key: Any) -> bool:
    """Whether a finding key is graded per roastable account."""
    return str(finding_key or "").strip() in PER_ACCOUNT_CRACK_GRADED_FINDING_KEYS


def roasting_account_score(finding_key: str, *, tier0: bool, cracked: bool) -> float:
    """The ADscan severity score of one roastable account.

    Raises:
        KeyError: ``finding_key`` is not graded per account.
    """
    return ROASTING_ACCOUNT_SCORES[finding_key][(bool(tier0), bool(cracked))]


def roasting_account_band(finding_key: str, *, tier0: bool, cracked: bool) -> str:
    """The severity band of one roastable account (``critical``/``high``/``medium``)."""
    return score_to_severity(roasting_account_score(finding_key, tier0=tier0, cracked=cracked))


def roasting_finding_key_for_relation(relation: Any) -> str | None:
    """The roasting finding key a graph relation grades as, or ``None``."""
    token = str(relation or "").strip().lower().replace(" ", "").replace("_", "")
    return ROASTING_RELATION_TO_FINDING_KEY.get(token)


def step_status_is_cracked(status: Any) -> bool:
    """Whether a roasting step's status proves its ticket was cracked."""
    return str(status or "").strip().lower() in CRACKED_STEP_STATUSES


def roasting_step_band(relation: Any, *, target_tier0: bool, cracked: bool) -> str | None:
    """The band of one roasting attack step, or ``None`` for any other relation.

    A roasting step roasts exactly one account, so it carries that account's
    grade: the same cell the finding reads for the same account.
    """
    finding_key = roasting_finding_key_for_relation(relation)
    if finding_key is None:
        return None
    return roasting_account_band(finding_key, tier0=target_tier0, cracked=cracked)


@dataclass(frozen=True)
class RoastingAccountEvidence:
    """What a roasting finding's own accounts say, account by account.

    Attributes:
        accounts: How many roastable accounts carry per-account evidence.
        tier0_present: At least one listed account is Tier 0.
        any_cracked: At least one listed account's own ticket was cracked.
        tier0_cracked: At least one Tier 0 account's own ticket was cracked.
    """

    accounts: int
    tier0_present: bool
    any_cracked: bool
    tier0_cracked: bool


def roasting_account_evidence(details: Any) -> RoastingAccountEvidence | None:
    """Read the per-account evidence of a roasting finding, or ``None``.

    The evidence is the structured affected-asset list: each roastable account
    (a ``user`` or ``computer`` entity) carries its stamped ``tier`` and its own
    ``crack_status``. An account counts only when it carries a ``crack_status``,
    which is how a roastable account differs from the group that may request
    the ticket (``Authenticated Users``), listed in the same list.

    Returns ``None`` when no account carries a crack status: a finding written
    before per-account evidence existed. The caller then reads it as LEGACY,
    where the finding-wide ``exploitation_confirmed`` flag cannot say WHICH
    account was cracked, so it never makes a Tier 0 account count as cracked
    (a legacy file reads High at most for its Tier 0 accounts, never Critical:
    overstating is the dangerous direction).
    """
    if not isinstance(details, Mapping):
        return None
    entities = details.get(AFFECTED_ASSETS_STRUCT_KEY)
    if not isinstance(entities, list):
        return None
    accounts = 0
    tier0_present = False
    any_cracked = False
    tier0_cracked = False
    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        if "crack_status" not in entity or entity.get("crack_status") in (None, ""):
            continue
        accounts += 1
        tier0 = token_is_tier0(entity.get("tier"))
        cracked = str(entity.get("crack_status") or "").strip().lower() == CRACK_STATUS_CRACKED
        tier0_present = tier0_present or tier0
        any_cracked = any_cracked or cracked
        tier0_cracked = tier0_cracked or (tier0 and cracked)
    if accounts == 0:
        return None
    return RoastingAccountEvidence(
        accounts=accounts,
        tier0_present=tier0_present,
        any_cracked=any_cracked,
        tier0_cracked=tier0_cracked,
    )


__all__ = [
    "CRACKED_STEP_STATUSES",
    "CRACK_STATUS_CRACKED",
    "PER_ACCOUNT_CRACK_GRADED_FINDING_KEYS",
    "ROASTING_ACCOUNT_SCORES",
    "ROASTING_RELATION_TO_FINDING_KEY",
    "RoastingAccountEvidence",
    "grades_per_account",
    "roasting_account_band",
    "roasting_account_evidence",
    "roasting_account_score",
    "roasting_finding_key_for_relation",
    "roasting_step_band",
    "step_status_is_cracked",
]
