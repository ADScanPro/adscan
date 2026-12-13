"""The passes that run AFTER the runtime overlay, and the graph's root stamps.

These depend on edge statuses or on the whole edge set, so they run once the
overlay is applied, in the build and again whenever the runtime facade patches
the live graph (``api.run_post_overlay_passes``). They are what
``attack_graph_service.save_attack_graph`` ran on every write in 14.0.x, plus the
privilege-tier backfill ``attack_graph_core.load_attack_graph`` ran on every
read, called through their single implementations:

1. the engine follow-up edges (``attack_graph_core.materialize_engine_followup_edges``);
2. the foreign-DC role markers from the recorded DC inventory
   (``attack_graph_core.enrich_foreign_dc_nodes_from_inventory``), then the
   membership-aware privilege-tier stamp of any node that lacks one
   (synthetic, foreign-endpoint and overlay nodes; collected nodes are stamped
   when they are built), then the tier finalisation
   (``tier_finalization.finalize_privilege_tiers``: the admin-grant floor over
   the final edge set and the client's tier overrides), then Tier 0 by delegation for a group whose members
   are all Tier 0 (``compromise_class.stamp_tier0_by_delegation``);
3. one execution status for the two sources of an AS-REP roasting step
   (``graph_build.passes.roasting.sync_asrep_source_twins``), then edge
   classification (``attack_graph_service.classify_graph_edges``);
4. the Tier-0-source prune;
5. the AD CS display contract (``attack_graph_findings.stamp_adcs_edge_display_contract``);
6. no technique text on an edge (``attack_graph.json`` format 2: it is rendered
   when read, by ``edge_knowledge``);
7. stable edge order ``(from, relation, to)`` and node-id order;
8. each object's Compromise Reach (``object_reach.stamp_object_reach``), the
   root ``object_reach`` block, over the final edges and tiers.

Every step is idempotent, so running them twice equals running them once.
Secret redaction is not a step: the store never holds a secret (the write seam
redacts before a record exists), so the graph built from it holds none either.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_core.tier_override import EMPTY_TIER_OVERRIDES, TierOverrideSet
from adscan_internal.services import attack_graph_core, attack_graph_service
from adscan_internal.services.tier_finalization import finalize_privilege_tiers


def _sort_key(edge: Any) -> tuple[str, str, str]:
    if not isinstance(edge, dict):
        return ("", "", "")
    return (str(edge.get("from", "")), str(edge.get("relation", "")), str(edge.get("to", "")))


def run_post_overlay(
    graph: dict[str, Any],
    *,
    domains_data: Mapping[str, Mapping[str, Any]],
    tier_overrides: TierOverrideSet = EMPTY_TIER_OVERRIDES,
    domain: str = "",
) -> dict[str, int]:
    """Run the post-overlay passes on ``graph`` in place; returns per-step counts.

    ``domains_data`` is every domain's recorded facts (the build context's
    ``domains_data_for_passes()``), not this domain's entry alone: the AD CS
    display contract reads the trusts recorded on both ends of an edge.
    ``tier_overrides`` is the client's tier corrections (the build context's
    ``tier_overrides``), applied by the tier-finalisation step.
    """
    from adscan_internal.services.attack_graph_findings import (  # noqa: PLC0415
        stamp_adcs_edge_display_contract,
    )

    counts: dict[str, int] = {}
    # Stable order first: the follow-up derivation picks a step's parent by edge
    # order, so a live graph (ops appended to a sorted graph) and a rebuilt one
    # must present the same order to it.
    sort_edges(graph)
    added, removed = attack_graph_core.materialize_engine_followup_edges(graph)
    counts["engine_followups_added"] = added
    counts["engine_followups_removed"] = removed
    # The foreign-DC role marker (and the trusted domain's Domain node) from the
    # recorded DC inventory of every domain: part of the build, so the export is
    # a function of the store and the context alone. Before the tier stamp, as
    # the store-less read path orders it.
    counts["foreign_dcs_marked"] = int(
        bool(attack_graph_core.enrich_foreign_dc_nodes_from_inventory(graph, domains_data))
    )
    attack_graph_core._backfill_privilege_tier(graph)  # noqa: SLF001
    # The tier-finalisation step: the admin-grant floor over the FINAL edge set
    # (a grant derived after collection floors too) and the client's tier
    # overrides, before anything below reads a tier.
    counts.update(finalize_privilege_tiers(graph, tier_overrides, domain=domain).counts())
    # A group whose transitive members are all Tier 0 is Tier 0 by delegation:
    # graded before classification, the prune and the finding gate read tiers.
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        stamp_tier0_by_delegation,
    )

    counts["tier0_by_delegation"] = stamp_tier0_by_delegation(graph)
    # What a delegation or a GPO immediate task yields depends on its target
    # (access on a member computer, compromise on a writable domain controller
    # or a group): stamped once, on every such edge, runtime edges included.
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        stamp_arrival_classes,
    )

    counts["arrival_classes_stamped"] = stamp_arrival_classes(graph)
    # A step the domain's topology makes impossible stays closed over an attempt
    # an earlier run recorded on it; a success recorded on it wins instead.
    counts["topology_closes_settled"] = settle_topology_closed_edges(graph)
    # One AS-REP roasting step is drawn from two sources (the no-credential
    # entry and Authenticated Users) and has one outcome, whichever source the
    # execution was recorded on.
    from adscan_internal.services.graph_build.passes.roasting import (  # noqa: PLC0415
        sync_asrep_source_twins,
    )

    counts["asrep_source_twins_synced"] = sync_asrep_source_twins(graph)
    counts["classified"] = attack_graph_service.classify_graph_edges(graph)
    counts["tier0_source_pruned"] = attack_graph_service._prune_tier0_source_attack_edges(  # noqa: SLF001
        graph
    )
    attack_graph_service._flush_tier0_source_attack_edge_skip_summary(graph)  # noqa: SLF001
    counts["adcs_display_stamped"] = stamp_adcs_edge_display_contract(
        graph, {str(name): dict(entry) for name, entry in (domains_data or {}).items()}
    )
    counts["knowledge_dropped"] = attack_graph_core.drop_format1_edge_knowledge(graph)
    sort_edges(graph)
    sort_nodes(graph)
    # Last: each object's Compromise Reach over the final edge set and the final
    # tiers (``object_reach``: one deriver, recomputed on every build).
    from adscan_internal.services.object_reach import stamp_object_reach  # noqa: PLC0415

    counts["object_reach"] = stamp_object_reach(graph)
    return counts


#: Edge statuses that record a real, successful execution. A topology close
#: never overrides one: if the step ran, the topology reading was wrong.
_EXECUTED_EDGE_STATUSES = frozenset({"success", "succeeded", "exploited", "domain_compromised"})

#: Note keys a topology close writes on an edge (removed when the step ran).
_TOPOLOGY_CLOSE_NOTE_KEYS = (
    "close_reason_code",
    "blocked_reason",
    "client_safe_reason",
    "relay_endpoint_hosts",
)


def settle_topology_closed_edges(graph: dict[str, Any]) -> int:
    """Give every topology-closed step its final status after the overlay.

    A derivation pass marks a step ``closed_by_configuration`` with a topology
    reason (``relay_status_constants.TOPOLOGY_CLOSE_REASON_CODES``), decided from
    the directory on every build. The overlay then replays what earlier runs
    recorded, and its rank rule lets an ``attempted`` outrank the close. That
    attempt could only fail in this topology, so the close is restored and the
    recorded status is kept in ``status_before_topology_close``. A successful
    execution is the opposite case: the step ran, so it keeps its status and
    loses the close notes. Returns how many edges changed.
    """
    from adscan_internal.services.relay_status_constants import (  # noqa: PLC0415
        CLOSE_REASON_CODE_KEY,
        CONFIGURATION_CLOSE_STATUS,
        TOPOLOGY_CLOSE_REASON_CODES,
    )

    changed = 0
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        notes = edge.get("notes")
        if not isinstance(notes, dict):
            continue
        if str(notes.get(CLOSE_REASON_CODE_KEY) or "") not in TOPOLOGY_CLOSE_REASON_CODES:
            continue
        status = str(edge.get("status") or "").strip().lower()
        if status == CONFIGURATION_CLOSE_STATUS:
            continue
        if status in _EXECUTED_EDGE_STATUSES:
            for key in _TOPOLOGY_CLOSE_NOTE_KEYS:
                notes.pop(key, None)
            changed += 1
            continue
        if status not in {"", "discovered", "theoretical"}:
            notes["status_before_topology_close"] = status
        edge["status"] = CONFIGURATION_CLOSE_STATUS
        changed += 1
    return changed


def sort_nodes(graph: dict[str, Any]) -> None:
    """Node map in node-id order: the order the exported file holds (its keys
    are sorted), so the in-memory graph and a reload of the export present the
    same order to the path engine, whose representative choice among equal
    routes follows node order."""
    nodes = graph.get("nodes")
    if isinstance(nodes, dict):
        graph["nodes"] = dict(sorted(nodes.items()))


def sort_edges(graph: dict[str, Any]) -> None:
    """Stable ``(from, relation, to)`` edge order (ties keep their order)."""
    edges = graph.get("edges")
    if isinstance(edges, list):
        graph["edges"] = sorted(edges, key=_sort_key)


def stamp_graph_coordinates(
    graph: dict[str, Any], *, domain: str, domain_data: Mapping[str, Any] | None
) -> None:
    """Stamp the graph-level coordinates a command is filled with.

    ``dc_ip`` (``resolve_dc_ip``), ``netbios``, ``dc_fqdn`` (``resolve_dc_fqdn``),
    the account the scan authenticated as, and the certificate authority's name
    and host. None of them is a secret. The same values and rules as
    ``save_attack_graph``'s stamp; best-effort, a missing value leaves the field
    unset and the renderers degrade to a fill-in token.
    """
    entry = domain_data if isinstance(domain_data, Mapping) else None
    if not entry:
        return
    try:
        from adscan_internal.models.domain import (  # noqa: PLC0415
            resolve_dc_fqdn,
            resolve_dc_ip,
        )

        entry_dict = dict(entry)
        resolved_dc_ip = resolve_dc_ip(entry_dict)
        if resolved_dc_ip:
            graph["dc_ip"] = resolved_dc_ip
        netbios = str(entry_dict.get("netbios") or "").strip()
        if netbios:
            graph["netbios"] = netbios
        dc_fqdn = resolve_dc_fqdn(entry_dict, target_domain=domain)
        if dc_fqdn:
            graph["dc_fqdn"] = dc_fqdn
        scan_principal = str(entry_dict.get("username") or "").strip()
        if scan_principal:
            graph["scan_principal"] = scan_principal
        ca_name = str(entry_dict.get("ca") or "").strip()
        ca_host = str(entry_dict.get("adcs_fqdn") or entry_dict.get("adcs") or "").strip()
        if ca_name and isinstance(entry_dict.get("ca"), str):
            graph["ca_name"] = ca_name
        if ca_host and "." in ca_host:
            graph["ca_host"] = ca_host.lower()
    except Exception:  # noqa: BLE001 - never break the build over an enrichment
        return


__all__ = (
    "run_post_overlay",
    "sort_edges",
    "sort_nodes",
    "stamp_graph_coordinates",
)
