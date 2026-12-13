"""Route weight for the remediation plan's order, from the SAME factors (spec section 7).

``weight = reach(starting accounts) × Π_step likelihood(step) × jump(terminal)``.
One implementation of reach and likelihood, shared with the per-instance grade,
so the plan's order and the findings' grades never weigh evidence differently.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from adscan_core.severity_model.facts import AccountFacts, InstanceFacts, reach_for, technique_facts
from adscan_core.severity_model.instance import adjusted_exploitability, is_proven
from adscan_core.severity_model.tables import (
    JUMP_WEIGHT,
    LIKELIHOOD_BASE,
    LIKELIHOOD_SPAN,
    REACH_WEIGHT,
    Evidence,
    Jump,
)


@dataclass(frozen=True)
class RouteStep:
    """One step of a route, as the plan sees it."""

    technique: str
    evidence: Evidence
    account: AccountFacts | None = None


def step_likelihood(step: RouteStep) -> float:
    """The likelihood factor of one step (1.0 when it landed)."""
    facts = InstanceFacts(
        technique=step.technique,
        jump=Jump.T2_T0D,
        reach=reach_for(reachers=1, population=1),
        evidence=step.evidence,
        account=step.account,
    )
    if is_proven(facts):
        return 1.0
    x = adjusted_exploitability(technique_facts(step.technique), facts)
    return LIKELIHOOD_BASE + LIKELIHOOD_SPAN * x


def route_weight(
    *,
    starting_accounts: int,
    population: int,
    steps: Iterable[RouteStep],
    terminal_jump: Jump = Jump.T2_T0D,
    symbolic_broad: bool = False,
    unauthenticated: bool = False,
) -> float:
    """Expected weight of one open route (0 when it carries no step)."""
    product = 1.0
    seen = False
    for step in steps:
        seen = True
        product *= step_likelihood(step)
    if not seen:
        return 0.0
    reach = reach_for(
        reachers=starting_accounts,
        population=population,
        symbolic_broad=symbolic_broad,
        unauthenticated=unauthenticated,
    )
    return REACH_WEIGHT[reach] * product * JUMP_WEIGHT.get(terminal_jump, 0.0)
