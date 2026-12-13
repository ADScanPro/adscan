"""Deleted directory objects are never live attack targets.

A scan that reaches Domain Admin refreshes its collection with that account and
reads ``CN=Deleted Objects``: every deleted account comes back stamped
``tombstoned`` (``adscan_core.directory_object_state``), with its security
descriptor intact, so the ACL parser yields the same ``GenericAll`` /
``AllExtendedRights`` / ``WriteAccountRestrictions`` edges it would over a live
account. Left as they are, those edges are offered as executable steps against
an object the live directory does not hold (the write fails ``noSuchObject``),
counted as findings, and closed as "fixed" by the next scan that cannot read the
Recycle Bin (gate finding R54: 42 such steps, all onto computer accounts an
earlier run had created and deleted).

The rule, applied once to the finished graph so every edge is judged the same
way whichever pass wrote it (a base ACL edge, a derived edge, a 14.0.x graph
imported verbatim):

* An edge whose **target** is a deleted object is a step only as a **restore
  route**: its source can restore the object (it holds Reanimate-Tombstones on
  the domain head, or a right that includes it, through its own SID or a group
  it belongs to) and the edge itself is a write over the object (only a write
  over ``isDeleted`` and the object's name brings it back). Kept edges carry
  ``notes.restore_required``; every other edge onto a deleted object leaves the
  graph.
* An edge whose **source** is a deleted object (a right it would hold again once
  restored) is kept only when that object is itself the target of a kept restore
  route; otherwise nobody can bring the principal back, so the edge reaches
  nothing.

The deleted NODES stay: they are the inventory's deleted-account census, and
the restore route's target.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from adscan_core.directory_object_state import is_tombstoned

#: The relation the ACL parser writes for the Reanimate-Tombstones extended
#: right on the domain head (``adscan_core.ad_public_guids``).
REANIMATE_TOMBSTONES_RELATION = "ReanimateTombstones"

#: Rights on the domain head that let a principal restore deleted objects.
#: ``GenericAll`` and ``AllExtendedRights`` grant every control-access right,
#: Reanimate-Tombstones included.
REANIMATE_RIGHT_RELATIONS: frozenset[str] = frozenset(
    {REANIMATE_TOMBSTONES_RELATION, "GenericAll", "AllExtendedRights"}
)

#: Rights over a deleted object that let their holder write it back into the
#: live tree (``isDeleted`` and the distinguished name), directly or by first
#: granting themselves that write. A right that does not (an extended right, a
#: property-set write such as account restrictions) reaches nothing on a
#: deleted object: it is not a restore route.
RESTORE_WRITE_RELATIONS: frozenset[str] = frozenset(
    {"GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "Owns"}
)

#: Note keys a kept edge carries.
NOTE_RESTORE_REQUIRED = "restore_required"
NOTE_DELETED_ENDPOINT = "deleted_endpoint"

#: Well-known SIDs every authenticated principal's token carries.
_IMPLICIT_TOKEN_SIDS: frozenset[str] = frozenset({"S-1-1-0", "S-1-5-11"})


_SID_TAIL = re.compile(r"S-1-\d+(?:-\d+)+$", re.IGNORECASE)


def _sid(value: Any) -> str:
    """The SID an identifier ends with, upper case (the collector may prefix the domain)."""
    match = _SID_TAIL.search(str(value or "").strip())
    return match.group(0).upper() if match else ""


def _node_sid(node: Any) -> str:
    if not isinstance(node, Mapping):
        return ""
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return _sid(node.get("objectId") or props.get("objectid"))


def _reanimate_holder_sids(
    graph_edges: list[Any],
    nodes: Mapping[str, Any],
    domain_node_ids: set[str],
    raw_edges: Any,
) -> set[str]:
    """SIDs holding a right to restore deleted objects on this domain's head.

    Read from the collected facts (``raw_edges``: the build's store view or a
    collection's list), which keep the evidence-only right and the rights a
    later pass collapses, and from the graph's own edges onto the domain (a
    14.0.x graph imported verbatim has no collected facts).
    """
    domain_sids = {_node_sid(nodes.get(nid)) for nid in domain_node_ids} - {""}
    holders: set[str] = set()
    if raw_edges is not None and domain_sids:
        from adscan_internal.services.graph_build.edge_view import edges_of  # noqa: PLC0415

        for edge in edges_of(raw_edges, REANIMATE_RIGHT_RELATIONS):
            if str(getattr(edge, "relation", "") or "") not in REANIMATE_RIGHT_RELATIONS:
                continue
            if _sid(getattr(edge, "target_object_id", "")) not in domain_sids:
                continue
            source = _sid(getattr(edge, "source_object_id", ""))
            if source:
                holders.add(source)
    for edge in graph_edges:
        if not isinstance(edge, dict) or str(edge.get("to") or "") not in domain_node_ids:
            continue
        if str(edge.get("relation") or "") not in REANIMATE_RIGHT_RELATIONS:
            continue
        sid = _node_sid(nodes.get(str(edge.get("from") or "")))
        if sid:
            holders.add(sid)
    return holders


def _group_parents(graph_edges: list[Any]) -> dict[str, set[str]]:
    parents: dict[str, set[str]] = defaultdict(set)
    for edge in graph_edges:
        if not isinstance(edge, dict) or str(edge.get("relation") or "") != "MemberOf":
            continue
        src = str(edge.get("from") or "")
        dst = str(edge.get("to") or "")
        if src and dst:
            parents[src].add(dst)
    return parents


def _token_sids(
    node_id: str, nodes: Mapping[str, Any], parents: Mapping[str, set[str]]
) -> set[str]:
    """The SIDs of a principal's token: itself, its groups (transitively), the implicit ones."""
    token = set(_IMPLICIT_TOKEN_SIDS)
    seen: set[str] = set()
    stack = [node_id]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        sid = _node_sid(nodes.get(current))
        if sid:
            token.add(sid)
        stack.extend(parents.get(current, ()))
    return token


def graph_holds_deleted_objects(graph: Mapping[str, Any]) -> bool:
    """Whether any node of ``graph`` is a deleted object (one cheap scan)."""
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict):
        return False
    return any(isinstance(node, dict) and is_tombstoned(node) for node in nodes.values())


def retire_deleted_object_edges(graph: dict[str, Any], *, raw_edges: Any = None) -> int:
    """Remove the edges a deleted object makes unreachable; stamp the restore routes.

    Args:
        graph: The graph being built (changed in place).
        raw_edges: The collected relationships (an ``EdgeView`` in a build, the
            ``CollectionResult.edges`` list otherwise), read for the rights on
            the domain head. ``None`` reads the graph only.

    Returns:
        How many edges were removed or stamped.
    """
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, dict) or not isinstance(edges, list):
        return 0
    deleted_ids = {nid for nid, node in nodes.items() if isinstance(node, dict) and is_tombstoned(node)}
    if not deleted_ids:
        return 0
    incident = [
        edge
        for edge in edges
        if isinstance(edge, dict)
        and (str(edge.get("to") or "") in deleted_ids or str(edge.get("from") or "") in deleted_ids)
    ]
    if not incident:
        return 0

    domain_node_ids = {
        nid
        for nid, node in nodes.items()
        if isinstance(node, dict) and str(node.get("kind") or "") == "Domain"
    }
    holders = _reanimate_holder_sids(edges, nodes, domain_node_ids, raw_edges)
    parents = _group_parents(edges) if holders else {}
    can_restore: dict[str, bool] = {}

    def _source_can_restore(node_id: str) -> bool:
        if node_id not in can_restore:
            can_restore[node_id] = bool(holders) and bool(
                _token_sids(node_id, nodes, parents) & holders
            )
        return can_restore[node_id]

    kept: list[dict[str, Any]] = []
    restorable: set[str] = set()
    for edge in incident:
        source = str(edge.get("from") or "")
        target = str(edge.get("to") or "")
        if target not in deleted_ids or source in deleted_ids:
            continue
        if str(edge.get("relation") or "") in RESTORE_WRITE_RELATIONS and _source_can_restore(source):
            kept.append(edge)
            restorable.add(target)
            _stamp(edge, "target")
    for edge in incident:
        source = str(edge.get("from") or "")
        target = str(edge.get("to") or "")
        if source in deleted_ids and target not in deleted_ids and source in restorable:
            kept.append(edge)
            _stamp(edge, "source")

    kept_ids = {id(edge) for edge in kept}
    drop_ids = {id(edge) for edge in incident} - kept_ids
    if drop_ids:
        graph["edges"] = [edge for edge in edges if id(edge) not in drop_ids]
    return len(drop_ids) + len(kept)


def _stamp(edge: dict[str, Any], endpoint: str) -> None:
    # Replaced, never changed in place: notes may be shared between edges
    # (``adscan_core.graph_compact.SharedNotes``).
    notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else {}
    edge["notes"] = {**notes, NOTE_RESTORE_REQUIRED: True, NOTE_DELETED_ENDPOINT: endpoint}


__all__ = (
    "NOTE_DELETED_ENDPOINT",
    "NOTE_RESTORE_REQUIRED",
    "REANIMATE_RIGHT_RELATIONS",
    "REANIMATE_TOMBSTONES_RELATION",
    "RESTORE_WRITE_RELATIONS",
    "graph_holds_deleted_objects",
    "retire_deleted_object_edges",
)
