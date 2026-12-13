"""Derive ``GPOImmediateTask`` edges: what a writable GPO yields where it applies.

A principal who can write a Group Policy object can plant an Immediate Scheduled
Task that runs as SYSTEM on every computer the policy applies to, so a writable
GPO is one hop from local-admin / SYSTEM on each of those computers. The built
graph already carries the GPO's links (``GPLink`` edges, non-traversable context
data) and every computer's distinguished name; this pass turns that into one
``GPO -> GPOImmediateTask -> Computer`` edge per reached MEMBER computer
(:mod:`adscan_internal.services.gpo_reach_model` resolves enforced links and
block inheritance): access, the AdminTo lane, DumpLSA next
(``post_exploitation.access_followups``).

A writable DOMAIN CONTROLLER is different. It has no local account database, so
the administrator the task creates is a DOMAIN account in the domain's
``BUILTIN\\Administrators`` (resolved by SID ``S-1-5-32-544``, never by name).
The step is a compromise of that group, so the edge targets the group, one edge
per GPO and domain, and the domain controllers it runs on travel in the notes
(``target_host`` / ``target_hosts``), the way an AD CS step keeps its template
and CA. No LSA read on a domain controller is drawn or executed.

Only a GPO that still carries an inbound control edge in the built graph gets
reach edges: the Tier-0-source gate (``attack_graph_service._edge_has_tier0_source``)
already dropped control edges from direct-compromise Tier-0 writers at emission,
so a GPO only such principals can write has no surviving inbound control edge and
can never sit on a route from a lower tier. Gating on the graph is therefore
lossless.

Reads the in-memory graph only (nodes + edges), never a store scan, so it adds
no full-fact pass to the build.
"""

from __future__ import annotations

from typing import Any

from adscan_core.memory_guard import check_enclosing_stage
from adscan_core.reporting.gpo_reach_presentation import (
    GPO_REACH_NOTE_KEY,
    GPO_REACH_SUMMARY_KEY,
    gpo_reach_view,
)
from adscan_internal.services import attack_graph_service
from adscan_internal.services.builtin_principal_identity import (
    find_builtin_administrators_node_id,
)
from adscan_internal.services.graph_build.passes._common import host_identity_notes
from adscan_internal.services.post_exploitation.access_followups import (
    ARRIVAL_CLASS_NOTE_KEY,
    ARRIVAL_COMPROMISE,
    arrival_class_for_target,
)
from adscan_internal.services.gpo_reach_model import (
    GPO_BLOCK_INHERITANCE,
    GPO_LINK_ENFORCED,
    GpoLink,
    computers_reached_by_gpo,
)

#: The control relations whose inbound edge marks a GPO as a route start (the
#: writable-GPO abuse set; lower-cased, matched on the built graph).
_GPO_CONTROL_RELATIONS: frozenset[str] = frozenset(
    {"genericall", "genericwrite", "writedacl", "writeowner", "owns"}
)
#: Graph node kind -> SOM kind for the per-computer DN resolution.
_SOM_KIND_BY_NODE_KIND: dict[str, str] = {
    "domain": "domain",
    "ou": "ou",
    "container": "container",
    "site": "site",
}

REACH_RELATION = "GPOImmediateTask"
#: Where the GPO node records its full reach (the blast radius) without edges.
REACH_SUMMARY_KEY = GPO_REACH_SUMMARY_KEY
#: Reach to one of these tiers is worth an edge on its own (it IS value), even
#: with no onward step. Read from the stamped privilege_tier.
_VALUE_TIERS: frozenset[str] = frozenset(
    {"tier0_direct", "tier0_escalation_capable", "tier1"}
)
#: Stamped-tier strings that make a reached computer Tier 0 (direct or escalation).
_TIER0_TIERS: frozenset[str] = frozenset({"tier0_direct", "tier0_escalation_capable"})
#: Why a GPO carries a reach-derived tier (recorded in privilege_tier_basis).
_GPO_REACH_TIER_BASIS = "gpo_reach_effect"


def _gpo_effect_tier(tiers_reached: set[str]) -> str | None:
    """Tier a GPO by the computers it APPLIES TO (effect), or None to leave it.

    A writable GPO is one technique (an Immediate Scheduled Task that runs as
    SYSTEM) from local-admin on every computer it reaches, so its own power is
    the highest tier among those computers:

    * reaches at least one Tier-0 computer (a DC, by the stamped tier, never by
      name) -> ``tier0_escalation_capable`` (one technique from the domain, the
      same class as Account Operators / DnsAdmins);
    * else reaches a Tier-1 computer -> ``tier1``;
    * else Tier-2 only -> None (leave the container's Tier-2 stamp untouched).

    This is what lets the two-phase engine stop phase 1 at a DC-reaching GPO and
    append only the shortest closure, instead of expanding every computer.
    """
    if _effect_tiering_disabled():
        # Measurement variant B (GPO always Tier 2): leave the container stamp.
        return None
    if tiers_reached & _TIER0_TIERS:
        return "tier0_escalation_capable"
    if "tier1" in tiers_reached:
        return "tier1"
    return None


def _effect_tiering_disabled() -> bool:
    """Whether to SKIP tiering a GPO by effect (a measurement variant, default off).

    Default (unset / ``0``): tier a GPO by the computers it applies to (the
    shipping behaviour). ``1`` leaves every GPO at the container Tier-2 stamp, so
    a before/after measurement can isolate what the by-effect tiering costs the
    graph. Read per build so a measurement run can flip it without a reimport.
    """
    import os  # noqa: PLC0415

    return os.environ.get("ADSCAN_GPO_REACH_NO_EFFECT_TIER", "0").strip() in {
        "1",
        "true",
        "yes",
    }


def _gated_emission_enabled() -> bool:
    """Whether the GPO-only emission gate is on (a measurement variant, default off).

    Default (unset / ``0``): emit to every reached computer and rely on the
    generic generation-time collapse to fold the fan-out for display. ``1``:
    emit only to Tier 0/1 or actionable computers. Read per build so a
    measurement run can flip it without a reimport.
    """
    import os  # noqa: PLC0415

    return os.environ.get("ADSCAN_GPO_REACH_GATED_EMISSION", "0").strip() in {
        "1",
        "true",
        "yes",
    }


def _actionable_relation(relation: str) -> bool:
    """Whether an outbound edge relation is an onward attack step (not structural)."""
    from adscan_internal.services.attack_graph_core import (  # noqa: PLC0415
        _CONTEXT_RELATIONS_LOWER,
        _STRUCTURAL_RELATIONS_LOWER,
    )

    rel = str(relation or "").strip().lower()
    if not rel or rel == "gpoimmediatetask":
        return False
    return rel not in _STRUCTURAL_RELATIONS_LOWER and rel not in _CONTEXT_RELATIONS_LOWER


def _computers_with_outbound_actionable_edge(edges: list[dict[str, Any]]) -> set[str]:
    """Node ids that are the source of at least one onward actionable edge.

    A computer the GPO reaches is worth an edge when it can continue a route.
    A DumpLSA self-loop is minted at DFS time (not a persisted edge) and loops
    on the node, so a computer whose only onward step would be that self-loop
    has no persisted outbound actionable edge and is a dead end.
    """
    sources: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        if from_id and from_id != to_id and _actionable_relation(edge.get("relation")):
            sources.add(from_id)
    return sources


def _computer_tier(node: dict[str, Any] | None) -> str:
    """The stamped privilege tier of a computer node, lower-cased (or "")."""
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_stamped_privilege_tier,
    )

    tier = node_stamped_privilege_tier(node)
    return tier.value if tier is not None else ""


class _ReachSummary:
    """The blast radius of one GPO, kept as counts, never as edges."""

    def __init__(self) -> None:
        self.total = 0
        self.by_tier: dict[str, int] = {}
        self.by_som: dict[str, int] = {}

    def record(self, tier: str, som_dn: str) -> None:
        self.total += 1
        key = tier or "untiered"
        self.by_tier[key] = self.by_tier.get(key, 0) + 1
        self.by_som[som_dn] = self.by_som.get(som_dn, 0) + 1

    def as_dict(self, *, emitted: int) -> dict[str, Any]:
        return {
            "total_computers_reached": self.total,
            "edges_emitted": emitted,
            "by_tier": dict(sorted(self.by_tier.items())),
            "by_linked_som": dict(sorted(self.by_som.items())),
        }


#: Domain controllers named on one GPO -> Administrators edge (the rest are counted).
_MAX_TARGET_HOSTS_IN_NOTES = 50
#: Principals named as able to write the GPO on a reach edge.
_MAX_GPO_WRITERS_IN_NOTES = 20


def _node_domain(node: dict[str, Any] | None) -> str:
    props = (node or {}).get("properties") if isinstance(node, dict) else None
    return str((props or {}).get("domain") or "").strip().upper()


def _node_dn(node: dict[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return str(props.get("distinguishedname") or props.get("distinguished_name") or "")


def derive_gpo_reach_edges(graph: dict[str, Any]) -> int:
    """Emit ``GPOImmediateTask`` edges from each writable GPO to the computers it reaches."""
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, dict) or not isinstance(edges, list):
        return 0
    gpo_ids = {
        nid
        for nid, node in nodes.items()
        if isinstance(node, dict) and str(node.get("kind")) == "GPO"
    }
    if not gpo_ids:
        return 0

    # GPOs that still carry an inbound control edge (direct-Tier-0 writers were
    # dropped at emission), and the GPLink links each GPO carries.
    with_control: set[str] = set()
    writers_by_gpo: dict[str, set[str]] = {}
    links_by_gpo: dict[str, list[GpoLink]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip().lower()
        to_id = str(edge.get("to") or "")
        from_id = str(edge.get("from") or "")
        if relation in _GPO_CONTROL_RELATIONS and to_id in gpo_ids:
            with_control.add(to_id)
            writer = nodes.get(from_id)
            writers_by_gpo.setdefault(to_id, set()).add(
                str((writer or {}).get("label") or from_id)
                if isinstance(writer, dict)
                else from_id
            )
            continue
        if relation != "gplink" or from_id not in gpo_ids:
            continue
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        if notes.get("link_disabled"):
            continue
        som_node = nodes.get(to_id)
        if not isinstance(som_node, dict):
            continue
        som_kind = _SOM_KIND_BY_NODE_KIND.get(str(som_node.get("kind") or "").lower(), "")
        som_dn = _node_dn(som_node)
        if not som_kind or (som_kind != "site" and not som_dn):
            continue
        enforced = bool(int(notes.get("link_options") or 0) & GPO_LINK_ENFORCED)
        links_by_gpo.setdefault(from_id, []).append(
            GpoLink(som_dn=som_dn, som_kind=som_kind, enforced=enforced)
        )

    computers: list[tuple[str, str]] = []
    block_inheritance_by_dn: dict[str, bool | None] = {}
    domain_root_dn = ""
    for nid, node in nodes.items():
        if not isinstance(node, dict):
            continue
        kind = str(node.get("kind") or "")
        dn = _node_dn(node)
        if kind == "Computer" and dn:
            computers.append((dn, str(nid)))
        elif kind in {"OU", "Container", "Domain"} and dn:
            if kind == "Domain":
                domain_root_dn = dn
            props = node.get("properties") or {}
            gpoptions = props.get("gpoptions")
            if gpoptions is not None:
                block_inheritance_by_dn[dn.casefold()] = bool(
                    int(gpoptions) & GPO_BLOCK_INHERITANCE
                )
    if not computers:
        return 0

    # By DEFAULT the pass emits a GPOImmediateTask edge to EVERY reached computer:
    # a domain-root GPO a delegated group can write really does reach every
    # computer, and the generic generation-time interchangeable-pivot collapse
    # (attack_graph_core.build_expansion_view) already folds the resulting
    # fan-out for display without losing a route, which the GPO-only emission
    # gate below cannot (it drops dead-end routes in non-domain scopes). The
    # gate is kept behind a measurement switch so the two can be compared.
    #
    # The GATED variant (ADSCAN_GPO_REACH_GATED_EMISSION=1) emits only to a
    # computer worth routing through: one worth reaching on its own (Tier 0 /
    # Tier 1), or one that carries an onward actionable step. Its purpose is to
    # measure the edge-count / size / RSS it saves against the generic collapse,
    # never to ship as the default.
    gated_emission = _gated_emission_enabled()
    actionable_sources = (
        _computers_with_outbound_actionable_edge(edges) if gated_emission else set()
    )

    index = attack_graph_service.EdgeUpsertIndex()
    created = 0
    for gpo_id in sorted(gpo_ids):
        check_enclosing_stage()
        if gpo_id not in with_control:
            continue
        links = links_by_gpo.get(gpo_id)
        if not links:
            continue
        reaches = computers_reached_by_gpo(
            links=links,
            computers=computers,
            block_inheritance_by_dn=block_inheritance_by_dn,
            domain_root_dn=domain_root_dn,
        )
        summary = _ReachSummary()
        tiers_reached: set[str] = set()
        to_emit = []
        for reach in reaches:
            comp = nodes.get(reach.computer_node_id)
            tier = _computer_tier(comp)
            if tier:
                tiers_reached.add(tier)
            summary.record(tier, reach.som_dn)
            if gated_emission:
                worth_on_its_own = tier in _VALUE_TIERS
                if not (
                    worth_on_its_own or reach.computer_node_id in actionable_sources
                ):
                    continue  # dead-end Tier-2: mapped in the summary, no edge
            to_emit.append(reach)
        emitted_here = len(to_emit)
        summary_dict = summary.as_dict(emitted=emitted_here)
        # The GPO's FULL reach, as the language-neutral counts view, carried on
        # every reach edge it emits (the summary is final once the counting loop
        # above is done). An access edge has no knowledge block to hang prose
        # on, so every surface that names the step renders the sentence from
        # this view at read time; a route through one computer then never reads
        # as the GPO reaching one computer. Counts only, never a computer list.
        gpo_node = nodes.get(gpo_id)
        common_notes: dict[str, Any] = {
            "synthesized_from": "gpo_applies_to",
            "gpo_label": str((gpo_node or {}).get("label") or gpo_id),
            "gpo_dn": _node_dn(gpo_node) if isinstance(gpo_node, dict) else "",
            "gpo_writers": sorted(writers_by_gpo.get(gpo_id, ()))[
                :_MAX_GPO_WRITERS_IN_NOTES
            ],
            GPO_REACH_NOTE_KEY: gpo_reach_view(summary_dict),
        }
        # Writable domain controllers, grouped by the domain whose
        # BUILTIN\Administrators the created account lands in.
        dc_reaches: dict[str, list[Any]] = {}
        for reach in to_emit:
            comp = nodes.get(reach.computer_node_id)
            if arrival_class_for_target(comp) == ARRIVAL_COMPROMISE:
                admins_id = find_builtin_administrators_node_id(
                    nodes, domain=_node_domain(comp)
                )
                if admins_id:
                    dc_reaches.setdefault(admins_id, []).append(reach)
                    continue
            attack_graph_service.upsert_edge(
                graph,
                index=index,
                from_id=gpo_id,
                to_id=reach.computer_node_id,
                relation=REACH_RELATION,
                edge_type="derived_gpo_reach",
                status="discovered",
                notes={
                    **common_notes,
                    **host_identity_notes(comp, reach.computer_node_id),
                    "som_dn": reach.som_dn,
                    "enforced": reach.enforced,
                    "inheritance_confirmed": reach.inheritance_confirmed,
                    ARRIVAL_CLASS_NOTE_KEY: arrival_class_for_target(comp),
                },
                log_creation=False,
            )
            created += 1
        for admins_id in sorted(dc_reaches):
            ordered = sorted(
                dc_reaches[admins_id],
                key=lambda r: str((nodes.get(r.computer_node_id) or {}).get("label") or ""),
            )
            hosts = [
                {
                    **host_identity_notes(
                        nodes.get(r.computer_node_id), r.computer_node_id
                    ),
                    "som_dn": r.som_dn,
                    "enforced": r.enforced,
                    "inheritance_confirmed": r.inheritance_confirmed,
                }
                for r in ordered
            ]
            first = ordered[0]
            attack_graph_service.upsert_edge(
                graph,
                index=index,
                from_id=gpo_id,
                to_id=admins_id,
                relation=REACH_RELATION,
                edge_type="derived_gpo_reach",
                status="discovered",
                notes={
                    **common_notes,
                    **hosts[0],
                    "target_hosts": hosts[:_MAX_TARGET_HOSTS_IN_NOTES],
                    "target_host_count": len(hosts),
                    "target_is_domain_controller": True,
                    "som_dn": first.som_dn,
                    "enforced": first.enforced,
                    "inheritance_confirmed": first.inheritance_confirmed,
                    ARRIVAL_CLASS_NOTE_KEY: ARRIVAL_COMPROMISE,
                },
                log_creation=False,
            )
            created += 1
        if isinstance(gpo_node, dict):
            props = gpo_node.setdefault("properties", {})
            if isinstance(props, dict):
                props[REACH_SUMMARY_KEY] = summary_dict
                # Tier the GPO by EFFECT (the computers it applies to), so the
                # two-phase engine stops phase 1 at a DC-reaching GPO. Only the
                # reach-derived rule promotes a GPO; the container guard still
                # keeps OUs/containers and name-based promotion at Tier 2.
                effect_tier = _gpo_effect_tier(tiers_reached)
                if effect_tier is not None:
                    props["privilege_tier"] = effect_tier
                    props["privilege_tier_basis"] = _GPO_REACH_TIER_BASIS
    return created
