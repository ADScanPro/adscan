"""The active "what if" simulation: the injected graph and snapshot a compute reads.

Design: ``docs/superpowers/specs/2026-11-28-remediation-planning-by-graph-cut-design.md``
§ 4.1 (L0 oracle) and § 5. When the remediation planner
(:mod:`adscan_internal.pro.services.remediation_plan`) evaluates one candidate fix it
builds the attack graph AND the membership snapshot AS IF the client's directory
already had the change (the suppression seam), then runs the UNMODIFIED canonical
listing over them. The listing's two load seams
(``attack_graph_service.load_attack_graph`` and ``_load_membership_snapshot``)
consult this module FIRST: inside a simulation they return the injected graph and
snapshot for the simulated domain instead of reading the workspace files, and the
compute's caches and coverage writes are skipped so a projection never touches the
real workspace (§ 5.3).

This module is the ONE place both sides meet, so neither imports the other:
``attack_graph_service`` (a very large module) consults it, and
``remediation_plan`` sets it. Stdlib only, no engine imports.

A simulation is never active during a normal scan or report, so every read here
short-circuits on ``None`` and the real path is byte-identical.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Iterator


@dataclass(frozen=True)
class SimulationContext:
    """The injected inputs of ONE "what if" evaluation, for one domain.

    Attributes:
        domain: The domain whose graph and snapshot are simulated. The loaders
            match case-insensitively; a request for any other domain reads the
            real workspace (a multi-domain merge keeps the other domains real,
            which is correct: a fix in one domain does not change another).
        graph: The simulated attack graph (``build_graph`` output), the exact
            shape ``load_attack_graph`` returns.
        snapshot: The simulated membership snapshot, the shape
            ``_load_membership_snapshot`` returns, or ``None`` when the domain
            has none.
        plan_digest: The suppression plan's digest, so a cache key or a log can
            tell two simulations apart.
    """

    domain: str
    graph: dict[str, Any]
    snapshot: dict[str, Any] | None
    plan_digest: str


_ACTIVE: ContextVar[SimulationContext | None] = ContextVar(
    "adscan_remediation_simulation", default=None
)


@contextmanager
def activate_simulation(context: SimulationContext) -> Iterator[SimulationContext]:
    """Make ``context`` the active simulation inside the block.

    The compute's graph/snapshot loaders return the injected values for the
    simulated domain, and its caches and coverage writes are skipped, for the
    length of the block only. Nested activation is supported (a simulation that
    computes a sub-listing); the inner context wins and the outer is restored.
    """
    token = _ACTIVE.set(context)
    try:
        yield context
    finally:
        _ACTIVE.reset(token)


def active_simulation() -> SimulationContext | None:
    """The simulation active in this context, or ``None`` outside one.

    Hot-path callers (the compute cache gate) read this once and branch on
    ``is None``, so the real path pays one identity check and nothing else.
    """
    return _ACTIVE.get()


def _domain_matches(requested: str, simulated: str) -> bool:
    return str(requested or "").strip().casefold() == str(simulated or "").strip().casefold()


def simulation_graph_for(domain: str) -> dict[str, Any] | None:
    """The injected graph for ``domain`` when a simulation of it is active, else ``None``."""
    active = _ACTIVE.get()
    if active is None or not _domain_matches(domain, active.domain):
        return None
    return active.graph


#: Sentinel distinguishing "the simulation injects ``None`` for this domain" from
#: "no simulation is active" (so a ``None`` snapshot is honoured, not treated as a
#: miss that falls through to the workspace file).
_NO_SIMULATED_SNAPSHOT = object()


def simulation_snapshot_for(domain: str) -> Any:
    """The injected snapshot for ``domain``, ``None`` when the sim has none, or the
    sentinel :data:`_NO_SIMULATED_SNAPSHOT` when no simulation of ``domain`` is active."""
    active = _ACTIVE.get()
    if active is None or not _domain_matches(domain, active.domain):
        return _NO_SIMULATED_SNAPSHOT
    return active.snapshot


__all__ = (
    "SimulationContext",
    "activate_simulation",
    "active_simulation",
    "simulation_graph_for",
    "simulation_snapshot_for",
)
