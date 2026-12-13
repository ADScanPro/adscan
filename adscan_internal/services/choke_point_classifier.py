"""The choke-point facts an attack-graph edge carries in its notes.

ONE definition, owned by ``compromise_class`` and shared with the remediation
plan. A step crosses into Tier 0 when its source is outside Tier 0 and its
target inside (stamped ``privilege_tier``, never the raw ``isTierZero`` flag)
and it is not a loop on one object (:func:`compromise_class.is_tier0_boundary_step`).

* Inside a route, the choke point is the route's FIRST such step, whatever its
  relation (:func:`compromise_class.route_tier0_entry_index`). Every route
  surface asks that, reading ``enters_tier0`` off the route's steps.
* For a step on its own (an edge of the graph, a share row), it must also
  confer control over the target (:func:`compromise_class.is_tier0_entry_step`):
  ``is_choke_point``.

This module only STAMPS those facts on the edge notes and words them for the
operator (how direct, a sentence). It decides nothing of its own: no group
list, no raw flag, no severity, no blast radius. The stamp is applied by
:func:`restamp_choke_point_notes` at the edge-classification seam
(``attack_graph_service.classify_graph_edges``, which every build and every
runtime write passes after the tier stamps are final) and on the store-less
read of an older ``attack_graph.json``. Locked by
``tests/unit/services/test_choke_point_single_definition.py``.
"""

from __future__ import annotations

from typing import Any, Iterable

from adscan_core.reporting.principal_display import format_graph_node_label
from adscan_core.reporting.route_choke_point import route_choke_point_index
from adscan_internal.services.attack_relation_labels import format_relation_label
from adscan_internal.services.compromise_class import (
    PrivilegeTier,
    is_tier0_boundary_step,
    is_tier0_entry_step,
    node_stamped_privilege_tier,
)


#: Note keys an older build wrote with the verdict and nothing reads any more.
#: ``severity`` contradicted the official edge severity (it graded from
#: directness and blast radius, almost always ``medium``); ``blast_radius`` was
#: always 1 (no producer gave it a real input); the control levels came from the
#: raw ``isTierZero`` flag; ``title`` and ``affected_user_samples`` fed the
#: retired identity choke-point snapshot. Stripped from every edge on every
#: stamp, so an old workspace stops carrying them.
RETIRED_CHOKE_POINT_NOTE_KEYS: frozenset[str] = frozenset(
    {
        "severity",
        "blast_radius",
        "title",
        "from_control_level",
        "to_control_level",
        "affected_user_samples",
    }
)

#: The keys this module writes: present only on a step that crosses into Tier 0
#: (``is_choke_point`` only when it also confers control), stripped from any
#: other edge so a stale verdict never outlives the rule (edge notes merge).
#: The retired keys are included. The keys an older record shared with other
#: producers (``source_label`` / ``target_label`` / ``source_kind`` /
#: ``target_kind`` / ``affected_principal_count``) are neither written nor
#: stripped: collectors write them too.
CHOKE_POINT_VERDICT_NOTE_KEYS: frozenset[str] = frozenset(
    {
        "enters_tier0",
        "is_choke_point",
        "choke_point_type",
        "choke_point_directness",
        "choke_point_reason",
    }
    | RETIRED_CHOKE_POINT_NOTE_KEYS
)

#: Stripped from a step that crosses into Tier 0 before its record is merged:
#: the retired keys, and ``is_choke_point`` (re-added only when it confers control).
_STALE_ON_A_CROSSING: frozenset[str] = RETIRED_CHOKE_POINT_NOTE_KEYS | {"is_choke_point"}

#: How a choke point's transition is named in the CLI's aggregation. Display
#: grouping only; it decides nothing.
_TRANSITION_TYPE_BY_RELATION: dict[str, str] = {
    "memberof": "membership_assignment",
    "adminto": "execution_access",
    "genericall": "object_control",
    "genericwrite": "object_control",
    "writedacl": "object_control",
    "writeowner": "object_control",
    "addmember": "group_membership_control",
    "forcechangepassword": "credential_control",
}


def _node_kind(node: dict[str, Any]) -> str:
    kind = node.get("kind") or node.get("labels") or node.get("type")
    if isinstance(kind, list) and kind:
        return str(kind[0])
    return str(kind or "")


def _node_display_label(
    node: dict[str, Any], raw_label: str, *, kind: str, graph_domain: str
) -> str:
    """Client display form of one graph node, through the node-label SSOT.

    The sentence this module stores reaches the operator verbatim (the CLI path
    detail), so labels are worded once here from the humanized name and never
    from the collector's shouting ``NAME@REALM`` label.
    """
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    samaccountname = str(node.get("samaccountname") or props.get("samaccountname") or "")
    return format_graph_node_label(
        raw_label, graph_domain, kind=kind, samaccountname=samaccountname
    )


def _nodes_map(graph: dict[str, Any]) -> dict[str, Any]:
    nodes = graph.get("nodes")
    return nodes if isinstance(nodes, dict) else {}


def classify_attack_graph_edge_choke_point(
    graph: dict[str, Any],
    *,
    from_id: str,
    relation: str,
    to_id: str,
) -> dict[str, Any] | None:
    """The choke-point notes for one edge, or ``None`` when it does not cross into Tier 0.

    ``enters_tier0`` is :func:`compromise_class.is_tier0_boundary_step` (what a
    route's choke point is chosen from); ``is_choke_point`` is present, ``True``,
    only when the step is one on its own too
    (:func:`compromise_class.is_tier0_entry_step`). ``choke_point_directness``
    is the target's stamped tier: ``direct`` for ``tier0_direct``, ``indirect``
    for ``tier0_escalation_capable``.
    """
    nodes_map = _nodes_map(graph)
    from_node = nodes_map.get(from_id)
    to_node = nodes_map.get(to_id)
    if not isinstance(from_node, dict) or not isinstance(to_node, dict):
        return None
    if not is_tier0_boundary_step(from_node, to_node, relation):
        return None

    relation_key = str(relation or "").strip().lower()
    directness = (
        "direct"
        if node_stamped_privilege_tier(to_node) is PrivilegeTier.TIER0_DIRECT
        else "indirect"
    )
    graph_domain = str(graph.get("domain") or "").strip()
    source_display = _node_display_label(
        from_node,
        str(from_node.get("label") or from_id),
        kind=_node_kind(from_node).strip().lower() or "unknown",
        graph_domain=graph_domain,
    )
    target_display = _node_display_label(
        to_node,
        str(to_node.get("label") or to_id),
        kind=_node_kind(to_node).strip().lower() or "unknown",
        graph_domain=graph_domain,
    )
    record: dict[str, Any] = {"enters_tier0": True}
    if is_tier0_entry_step(from_node, to_node, relation):
        record["is_choke_point"] = True
    record.update(
        {
            "choke_point_type": _TRANSITION_TYPE_BY_RELATION.get(
                relation_key, "attack_step_transition"
            ),
            "choke_point_directness": directness,
            "choke_point_reason": (
                f"{source_display} enters Tier 0 at {target_display} "
                f"via {format_relation_label(relation_key)}"
            ),
        }
    )
    return record


def restamp_choke_point_notes(
    graph: dict[str, Any], *, edges: Iterable[Any] | None = None
) -> int:
    """Re-derive every edge's choke-point notes from the one definition.

    A step that crosses into Tier 0 gets the record merged into its notes (and
    loses a stale ``is_choke_point`` when it no longer confers control); any
    other edge loses the verdict keys; every edge loses the retired keys. Runs
    after the tier stamps (the verdict reads them), so it is applied at the
    classification seam, never at the moment one edge is written.

    Args:
        graph: The attack graph, changed in place.
        edges: Limit the pass to these edges (the runtime facade re-classifies
            only what it touched); each verdict depends on the edge and the node
            map only, so a subset pass equals the full one on it.

    Returns:
        How many edges changed.
    """
    if edges is None:
        edges = graph.get("edges")
        if not isinstance(edges, list):
            return 0
    changed = 0
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        notes = edge.get("notes")
        notes = notes if isinstance(notes, dict) else {}
        record = classify_attack_graph_edge_choke_point(
            graph,
            from_id=str(edge.get("from") or ""),
            relation=str(edge.get("relation") or ""),
            to_id=str(edge.get("to") or ""),
        )
        stale = _STALE_ON_A_CROSSING if record else CHOKE_POINT_VERDICT_NOTE_KEYS
        if record is None and stale.isdisjoint(notes):
            # The common case on a large graph: nothing to write, no copy made.
            continue
        updated = {key: value for key, value in notes.items() if key not in stale}
        if record:
            updated.update(record)
        if updated != notes:
            if updated:
                edge["notes"] = updated
            else:
                edge.pop("notes", None)
            changed += 1
    return changed


__all__ = (
    "CHOKE_POINT_VERDICT_NOTE_KEYS",
    "RETIRED_CHOKE_POINT_NOTE_KEYS",
    "classify_attack_graph_edge_choke_point",
    "restamp_choke_point_notes",
    "route_choke_point_index",
)
