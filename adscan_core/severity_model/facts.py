"""The facts one instance is graded from, and the pure helpers that derive them.

An *instance* is one graph edge, or one account of a per-account finding
(roasting, poisoning). The engine resolves its facts from the SSOTs (stamped
privilege tier, account population, membership, share readers, step status)
in ``adscan_internal.services.instance_severity_facts``; the audit tool and the
public calculator build them from a vector or a questionnaire. Everything here
is pure and stdlib only.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES
from dataclasses import dataclass
from typing import Any

from adscan_core.severity_model.tables import (
    CREDENTIAL_EXPOSURE_TECHNIQUES,
    REACH_SHARE_ALL,
    REACH_SHARE_DEPARTMENT,
    REACH_SHARE_LARGE,
    REACH_SHARE_MOST,
    Control,
    Evidence,
    Jump,
    Reach,
    TechniqueClass,
    normalize_technique,
)


@dataclass(frozen=True)
class AccountFacts:
    """Facts about the account whose credential a step exposes.

    Attributes:
        cracked: The password was recovered (roasting success).
        aes_only: The account only accepts AES Kerberos keys (RC4 disabled).
        old_password: The password was last set a year or more ago.
        wordlist_failed: The hash was obtained and the assessment's wordlist did
            not crack it.
        managed_password: A generated password (gMSA, machine account).
        verified: A found credential that authenticated.
    """

    cracked: bool = False
    aes_only: bool = False
    old_password: bool = False
    wordlist_failed: bool = False
    managed_password: bool = False
    verified: bool = False


@dataclass(frozen=True)
class InstanceFacts:
    """Everything the model needs to grade one instance."""

    technique: str
    jump: Jump
    reach: Reach
    evidence: Evidence
    account: AccountFacts | None = None

    @property
    def technique_key(self) -> str:
        """The canonical technique key."""
        return normalize_technique(self.technique)


@dataclass(frozen=True)
class TechniqueFacts:
    """The catalog facts of one technique (``catalog_profile``)."""

    key: str
    technique_class: TechniqueClass
    control: Control
    exploitability: float
    vuln_key: str
    label: str
    known: bool
    #: False for a technique whose finding is graded by its own rule (a CVE or
    #: coercion the scanner observes on a host).
    model_graded: bool = True


def technique_facts(technique: Any) -> TechniqueFacts:
    """Read one technique's class, control, exploitability and label.

    An unknown technique is a DIRECT step with no control strength and the
    neutral exploitability, flagged ``known=False`` so the audit lists it.
    """
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415
    from adscan_core.severity_model.tables import (  # noqa: PLC0415
        DEFAULT_EXPLOITABILITY,
        DISCLOSURE_TECHNIQUES,
    )

    key = normalize_technique(technique)
    disclosure = DISCLOSURE_TECHNIQUES.get(key)
    if disclosure is not None:
        # An unauthenticated read needs nothing: exploitability 1.0.
        return TechniqueFacts(
            key=key,
            technique_class=TechniqueClass.DISCLOSURE,
            control=Control.NA,
            exploitability=1.0,
            vuln_key=disclosure[2],
            label=disclosure[1],
            known=True,
        )
    row = TECHNIQUE_PROFILE.get(key)
    if row is None:
        return TechniqueFacts(
            key=key,
            technique_class=TechniqueClass.DIRECT,
            control=Control.NA,
            exploitability=DEFAULT_EXPLOITABILITY,
            vuln_key="",
            label=key,
            known=False,
        )
    return TechniqueFacts(
        key=key,
        technique_class=TechniqueClass(str(row["class"])),
        control=Control(str(row["control"])),
        exploitability=float(row["x"]),  # type: ignore[arg-type]
        vuln_key=str(row.get("vuln_key") or ""),
        label=str(row.get("label") or key),
        known=True,
        model_graded=bool(row.get("model_graded", True)),
    )


#: Privilege tier tokens (``compromise_class.PrivilegeTier`` values).
TIER0_DIRECT = "tier0_direct"
TIER0_ESCALATION = "tier0_escalation_capable"
TIER1 = "tier1"
TIER2 = "tier2"

_TIER_RANK = {TIER2: 0, TIER1: 1, TIER0_ESCALATION: 2, TIER0_DIRECT: 3}


def normalize_tier(value: Any) -> str:
    """A privilege tier token; anything unknown or empty reads as Tier 2.

    Same convention as ``compromise_class.tier_crossing``: a broad population
    with no stamp counts as outside Tier 0.
    """
    token = str(getattr(value, "value", value) or "").strip().lower()
    return token if token in _TIER_RANK else TIER2


def jump_for(source_tier: Any, target_tier: Any, technique: Any) -> Jump:
    """The tier jump of a step from its endpoints' stamped tiers.

    A source inside Tier 0 never makes a finding (Tier 0 over Tier 0, the
    escalation-capable to direct case included). A same-tier step is a finding
    only for a technique that exposes a credential (``LATERAL``).
    """
    source = normalize_tier(source_tier)
    target = normalize_tier(target_tier)
    if source in (TIER0_DIRECT, TIER0_ESCALATION):
        return Jump.NONE
    upward = _TIER_RANK[target] > _TIER_RANK[source]
    if target == TIER0_DIRECT:
        return Jump.T2_T0D if source == TIER2 else Jump.T1_T0D
    if target == TIER0_ESCALATION:
        return Jump.T2_T0E if source == TIER2 else Jump.T1_T0E
    if upward:
        return Jump.T2_T1
    if target == source and normalize_technique(technique) in CREDENTIAL_EXPOSURE_TECHNIQUES:
        return Jump.LATERAL
    return Jump.NONE


def reach_for(
    *,
    reachers: int,
    population: int,
    symbolic_broad: bool = False,
    unauthenticated: bool = False,
) -> Reach:
    """The reach bracket of a step (spec section 3.2).

    Args:
        reachers: Enabled non-Tier-0 accounts of the population that can
            exercise the step.
        population: Size of that population.
        symbolic_broad: The source is a symbolic population (Domain Users,
            Authenticated Users, Everyone).
        unauthenticated: The source is the synthetic Unauthenticated principal.
    """
    if unauthenticated:
        return Reach.UNAUTH
    if symbolic_broad:
        return Reach.ALL
    n = max(0, int(reachers))
    total = max(0, int(population))
    if n == 0:
        return Reach.NONE
    share = n / total if total else 1.0
    if share >= REACH_SHARE_ALL:
        return Reach.ALL
    if share >= REACH_SHARE_MOST:
        return Reach.MOST
    if share >= REACH_SHARE_LARGE:
        return Reach.LARGE
    if n == 1:
        return Reach.ONE
    if share >= REACH_SHARE_DEPARTMENT:
        return Reach.DEPARTMENT
    return Reach.FEW


#: Step statuses (every vocabulary in use) that prove the step landed.
_PROVEN_STATUSES = PROVEN_STATUSES
#: Statuses of a step that was tried and did not land.
_ATTEMPTED_STATUSES = FAILED_STATUSES


def evidence_for_status(status: Any) -> Evidence:
    """Map a step status to evidence (spec section 3.3).

    ``partial`` is a ROUTE status, never a step's; a step left unrun by policy,
    operator or safety reads ``THEORETICAL`` (its reason travels separately).
    """
    token = str(status or "").strip().lower()
    if token in _PROVEN_STATUSES:
        return Evidence.PROVEN
    if token in _ATTEMPTED_STATUSES:
        return Evidence.ATTEMPTED
    return Evidence.THEORETICAL
