"""Per-object Compromise Reach: what each object of the graph can compromise.

Layer 1 of the attack-path engine v2 (spec
``docs/superpowers/specs/2026-12-08-attack-path-engine-reach-compose-store-design.md``
section 2). ONE deriver, run inside the graph build (the last post-overlay step,
``graph_build.passes.post_overlay.run_post_overlay``), stamps the root block
``object_reach`` of the graph:

* per object, the classes of the ``compromise_class`` ladder it can reach
  (``COMPROMISE_REACH_ORDER``) with the minimal number of steps to each, and
  its best class;
* the structural epoch it was derived on (``attack_paths_epoch_fingerprint``'s
  graph half, ``attack_graph_service._graph_structural_hash``), so a reader of a
  live graph whose topology or stamped tiers moved since recomputes instead of
  trusting it (the jon.snow case: an ``AdminTo`` collected after the domain fell
  gives the account reach on the next read).

What "reach" means: reachability over the graph, through the SAME expansion
view and frontier the route search walks (``attack_graph_core.build_expansion_view``
/ ``iter_view_frontier``) with an empty prefix. It has no simple-path constraint
and no prefix state, so it never undercounts what the search can list and may
count an object the search cannot list a route for: that difference is the
completeness gap the KPIs declare (``reach_completeness``), never hidden. It is
NOT a validated figure: whether a route was executed is read from the listed
routes, never from here (Exposure Validation doctrine).

Stepping stone (``compromise_enabler``): a technique onto an object that itself
reaches a Tier 0 class, so the class never labels an object whose control leads
nowhere. An object that reaches Tier 0 carries its Tier 0 class as its best one.

Distance: structural relations (``MemberOf``, ``Contains``, ...) and engine
follow-ups (the self-loop steps ADscan adds after an access) cost nothing, as in
the route search's depth budget; every other step costs one.

Memory: the derivation asks the enclosing memory stage (``check_enclosing_stage``)
per object and per block of queue pops. The build and the export both run it inside
their stage, so at the ceiling it stops there: the block is only ever assigned after
a complete derivation (``stamp_object_reach``), so a stop leaves the earlier block,
whose epoch no longer matches, and every reader recomputes rather than trusting it.

Simulation: under a remediation simulation (``activate_simulation`` /
``activate_edge_suppressions``) the stamped block of the real graph is never
used; :func:`object_reach_for_graph` derives on the graph it is given. The
simulated build stamps its own block from its own (suppressed) edges.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

from adscan_core.memory_guard import check_enclosing_stage
from adscan_internal.services.compromise_class import COMPROMISE_REACH_ORDER

#: Root key of the block in the graph and in ``attack_graph.json``.
OBJECT_REACH_KEY = "object_reach"
#: Version of the block's own layout (the file's version is the output contract's).
OBJECT_REACH_BLOCK_VERSION = 1

#: Ladder classes, best first: the values of ``compromise_class.COMPROMISE_REACH_ORDER``.
REACH_CLASSES: tuple[str, ...] = tuple(cls.value for cls in COMPROMISE_REACH_ORDER)
#: The class an object reaching nothing on the ladder carries ("Standard reach").
REACH_NONE = "none"
#: Classes that reach Tier 0 in any form (the "route to Tier 0" figures).
TIER0_REACH_CLASSES: frozenset[str] = frozenset(
    {"domain_breaker", "tier0_control", "tier0_foothold", "privileged_escalator"}
)

#: The stepping-stone class: a technique onto an object that leads on to Tier 0.
ENABLER_CLASS = "compromise_enabler"

_INF = 1 << 30


def _structural_relations() -> frozenset[str]:
    from adscan_internal.services import attack_graph_core  # noqa: PLC0415

    return attack_graph_core._STRUCTURAL_RELATIONS_LOWER  # noqa: SLF001


def _edge_weight(edge: Mapping[str, Any], from_id: str, to_id: str, structural: frozenset[str]) -> int:
    """0 for a structural relation or an engine follow-up, 1 otherwise."""
    from adscan_internal.services import attack_graph_core  # noqa: PLC0415

    relation = str(edge.get("relation") or "").strip().lower()
    if relation in structural:
        return 0
    notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else None
    if attack_graph_core.step_is_engine_followup(from_id, to_id, notes):
        return 0
    return 1


def rank_of(reach_class: str | None) -> int:
    """Ladder position of a class (0 best); ``len(REACH_CLASSES)`` for none."""
    try:
        return REACH_CLASSES.index(str(reach_class or ""))
    except ValueError:
        return len(REACH_CLASSES)


def best_class(classes: Iterable[str]) -> str:
    """The best class of ``classes`` on the ladder, or ``none``."""
    ranked = sorted((c for c in classes if c in REACH_CLASSES), key=rank_of)
    return ranked[0] if ranked else REACH_NONE


def _working_copy(graph: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of ``graph`` the view builder may annotate without touching ``graph``.

    The preparation the route search does before its view only ever (a) appends
    synthetic edges to the list, (b) adds entry nodes to the node map, and (c)
    stamps the arrival class on a target-dependent edge by REPLACING that edge's
    ``notes`` mapping (``stamp_arrival_classes``: the mapping itself is never
    edited, notes objects are shared). So the list and the node map are copied,
    and only the edges that stamp can write to are copied one level. Copying
    every edge and its notes held a second copy of the whole edge set
    (measured 76 MB on 200,000 edges) for a write that touches a few of them.
    ``tests/unit/services/test_object_reach.py`` locks that the graph read is
    never changed.
    """
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        ARRIVAL_CLASS_RELATIONS,
    )

    working = dict(graph)
    nodes = graph.get("nodes")
    working["nodes"] = dict(nodes) if isinstance(nodes, dict) else {}
    source = graph.get("edges") if isinstance(graph.get("edges"), list) else ()
    copied: list[Any] = []
    for edge in source:
        if isinstance(edge, dict) and str(edge.get("relation") or "").strip().lower() in ARRIVAL_CLASS_RELATIONS:
            edge = dict(edge)
        copied.append(edge)
    working["edges"] = copied
    return working


def derive_object_reach(graph: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return ``{node_id: {"class": best, "distance": {class: steps}}}``.

    Pure over ``graph`` (which it never mutates). Only objects that reach at
    least one class are listed; an absent object reaches nothing ("none"). The
    synthetic no-credential entry node the route search adds is a real start of
    routes, so it is listed like any object.
    """
    from adscan_internal.services import attack_graph_core  # noqa: PLC0415
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        derive_compromise_class_from_path,
    )

    working = _working_copy(graph)
    nodes_map: dict[str, Any] = working["nodes"]
    edges: list[dict[str, Any]] = working["edges"]
    if not nodes_map:
        return {}
    # The same working-graph preparation the route search does before it builds
    # its view: the no-credential entry node and its edges are part of reach.
    attack_graph_core._prepend_unauthenticated_entry_nodes(working)  # noqa: SLF001
    view = attack_graph_core.build_expansion_view(
        working,
        nodes_map=nodes_map,
        edges=edges,
        track_degrees=False,
        gentime_collapse_on=False,
    )
    structural = _structural_relations()

    # Reverse adjacency with weights, and the class each frontier edge ends a
    # route of (its own class when it is the route's last real edge).
    reverse: dict[str, list[tuple[str, int]]] = {}
    seeds: dict[str, dict[str, int]] = {cls: {} for cls in REACH_CLASSES}
    enabler_edges: dict[tuple[str, str], int] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        source = str(node_id)
        check_enclosing_stage()
        for edge in attack_graph_core.iter_view_frontier(view, source, []):
            if not isinstance(edge, dict):
                continue
            target = str(edge.get("to") or "").strip()
            if not target or target == source:
                continue
            weight = _edge_weight(edge, source, target, structural)
            reverse.setdefault(target, []).append((source, weight))
            target_node = nodes_map.get(target)
            cls = derive_compromise_class_from_path(
                [edge], target_node if isinstance(target_node, Mapping) else None
            ).value
            if cls == ENABLER_CLASS:
                key = (source, target)
                enabler_edges[key] = min(weight, enabler_edges.get(key, _INF))
            elif cls in seeds and cls != "domain_breaker":
                current = seeds[cls].get(source, _INF)
                if weight < current:
                    seeds[cls][source] = weight

    # Full domain compromise: every route that ends at a domain object (the
    # Tier 0 frontier closures of the search land there through the same
    # adjacency). Measured equal to the listing's domain-compromise accounts.
    for node_id, node in nodes_map.items():
        if isinstance(node, dict) and attack_graph_core._node_is_domain(node):  # noqa: SLF001
            seeds["domain_breaker"][str(node_id)] = 0

    distances: dict[str, dict[str, int]] = {}
    for cls in REACH_CLASSES:
        if cls == ENABLER_CLASS:
            continue
        dist = _reverse_zero_one_bfs(reverse, seeds[cls])
        for node_id, steps in dist.items():
            distances.setdefault(node_id, {})[cls] = steps
    # A stepping stone is one toward Tier 0: an enabler technique counts only on
    # an object that itself reaches a Tier 0 class, so the class never labels an
    # object whose control leads nowhere.
    toward_tier0 = {
        node_id for node_id, per_class in distances.items() if TIER0_REACH_CLASSES.intersection(per_class)
    }
    enabler_seeds = {
        source: weight
        for (source, target), weight in enabler_edges.items()
        if target in toward_tier0
    }
    for node_id, steps in _reverse_zero_one_bfs(reverse, enabler_seeds).items():
        distances.setdefault(node_id, {})[ENABLER_CLASS] = steps

    out: dict[str, dict[str, Any]] = {}
    for node_id in sorted(distances):
        node = nodes_map.get(node_id)
        # The domain object is the terminal itself, not an object that reaches it.
        if not isinstance(node, dict) or attack_graph_core._node_is_domain(node):  # noqa: SLF001
            continue
        per_class = {cls: distances[node_id][cls] for cls in REACH_CLASSES if cls in distances[node_id]}
        out[node_id] = {"class": best_class(per_class), "distance": per_class}
    return out


def _reverse_zero_one_bfs(
    reverse: Mapping[str, list[tuple[str, int]]], seeds: Mapping[str, int]
) -> dict[str, int]:
    dist: dict[str, int] = dict(seeds)
    queue: deque[str] = deque(sorted(seeds, key=lambda n: seeds[n]))
    pops = 0
    while queue:
        pops += 1
        if not pops & 0x3FFF:
            check_enclosing_stage()
        current = queue.popleft()
        base = dist[current]
        for predecessor, weight in reverse.get(current, ()):
            candidate = base + weight
            if candidate < dist.get(predecessor, _INF):
                dist[predecessor] = candidate
                if weight == 0:
                    queue.appendleft(predecessor)
                else:
                    queue.append(predecessor)
    return dist


def _graph_epoch(graph: Mapping[str, Any]) -> str:
    """The structural epoch of ``graph`` (the route cache's graph half)."""
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        _graph_structural_hash,
    )

    return _graph_structural_hash(dict(graph))


def build_object_reach_block(graph: Mapping[str, Any]) -> dict[str, Any]:
    """The ``object_reach`` root block for ``graph``."""
    objects = derive_object_reach(graph)
    summary = {cls: 0 for cls in REACH_CLASSES}
    for entry in objects.values():
        for cls in entry["distance"]:
            summary[cls] += 1
    return {
        "version": OBJECT_REACH_BLOCK_VERSION,
        "epoch": _graph_epoch(graph),
        "classes": list(REACH_CLASSES),
        "summary": summary,
        "objects": objects,
    }


def stamp_object_reach(graph: dict[str, Any]) -> int:
    """Derive and stamp the block on ``graph``; returns how many objects reach a class.

    Best-effort: a failure removes the block (a reader then derives, never
    trusts a stale one) and never breaks the build.
    """
    try:
        block = build_object_reach_block(graph)
    except Exception as exc:  # noqa: BLE001 - reach never breaks the build
        _report(exc)
        graph.pop(OBJECT_REACH_KEY, None)
        return 0
    graph[OBJECT_REACH_KEY] = block
    return len(block["objects"])


def _simulating() -> bool:
    try:
        from adscan_core.graph_suppression import active_edge_suppressions  # noqa: PLC0415
        from adscan_internal.services.remediation_simulation_context import (  # noqa: PLC0415
            active_simulation,
        )
    except Exception:  # noqa: BLE001 - no simulation seam means no simulation
        return False
    return active_simulation() is not None or active_edge_suppressions() is not None


def object_reach_for_graph(graph: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """The per-object reach of ``graph``: the ONE reader.

    Returns the stamped block's objects only when no simulation is active and
    the block was derived on this graph's current structural epoch; otherwise
    derives on ``graph`` (and, outside a simulation, stamps the fresh block back
    so the next reader and the export get it). Never raises; an empty map when
    the graph is unusable.
    """
    if not isinstance(graph, Mapping):
        return {}
    try:
        simulating = _simulating()
        block = graph.get(OBJECT_REACH_KEY)
        if (
            not simulating
            and isinstance(block, Mapping)
            and isinstance(block.get("objects"), Mapping)
            and block.get("epoch") == _graph_epoch(graph)
        ):
            return dict(block["objects"])
        if simulating or not isinstance(graph, dict):
            return derive_object_reach(graph)
        stamp_object_reach(graph)
        fresh = graph.get(OBJECT_REACH_KEY)
        return dict(fresh["objects"]) if isinstance(fresh, Mapping) else {}
    except Exception as exc:  # noqa: BLE001 - a reader never breaks its caller
        _report(exc)
        return {}


def ensure_object_reach_current(graph: dict[str, Any]) -> None:
    """Re-stamp the block when it is missing or stale (the export calls this)."""
    if _simulating():
        return
    object_reach_for_graph(graph)


def reach_of(objects: Mapping[str, Any], node_id: str) -> dict[str, Any]:
    """``{"class", "distance"}`` of one object (``none`` when it reaches nothing)."""
    entry = objects.get(str(node_id)) if isinstance(objects, Mapping) else None
    if isinstance(entry, Mapping):
        distance = entry.get("distance") if isinstance(entry.get("distance"), Mapping) else {}
        return {"class": str(entry.get("class") or best_class(distance)), "distance": dict(distance)}
    return {"class": REACH_NONE, "distance": {}}


def object_reach_by_sid(graph: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The reach of every SID-bearing object, keyed by upper-case SID.

    For the inventory export, whose records are keyed by SID.
    """
    objects = object_reach_for_graph(graph)
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    out: dict[str, dict[str, Any]] = {}
    for node_id, node in nodes.items():
        if not isinstance(node, Mapping):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        sid = str(node.get("objectId") or props.get("objectid") or "").strip().upper()
        if sid and sid not in out:
            out[sid] = reach_of(objects, str(node_id))
    return out


def account_reach_index(graph: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Each user account's reach and stamped tier, keyed by its population name.

    The key is the case-folded, realm-stripped account name the account
    population and the exposure KPIs key on (``sAMAccountName`` when the node
    carries it, else its label). Value: ``{"tier": <stamped fine tier or None>,
    "best": <class or None>, "classes": (class, ...), "starts_routes": bool}``
    with the classes in ladder order. ``starts_routes`` is the domain-scope
    start rule (``attack_graph_core.node_starts_domain_scope_route``: a
    person-set password, not Tier 0); only those accounts enter an account
    figure, while the class itself is kept for every account. Every user node
    is listed, the ones that reach nothing with no class, so a caller can tell
    "reaches nothing" from "not in the graph".
    """
    from adscan_internal.services.attack_graph_core import (  # noqa: PLC0415
        node_starts_domain_scope_route,
    )
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_stamped_privilege_tier,
    )

    objects = object_reach_for_graph(graph)
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    out: dict[str, dict[str, Any]] = {}
    for node_id, node in nodes.items():
        if not isinstance(node, Mapping) or str(node.get("kind") or "").strip().lower() != "user":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        name = str(props.get("samaccountname") or node.get("label") or "").strip().lower()
        if "@" in name:
            name = name.split("@", 1)[0] or name
        if not name or name in out:
            continue
        tier = node_stamped_privilege_tier(node)
        tier_value = tier.value if tier is not None else None
        if tier_value is None and (node.get("isTierZero") or props.get("isTierZero")):
            # A graph built before the tier stamp (14.0.x file): the legacy flag is
            # the only Tier 0 signal it carries, read only when no stamp exists.
            tier_value = "tier0_direct"
        distance = reach_of(objects, str(node_id))["distance"]
        out[name] = {
            "tier": tier_value,
            "best": best_class(distance),
            "classes": tuple(cls for cls in REACH_CLASSES if cls in distance),
            # The legacy-flag Tier 0 above counts too: an unstamped 14.0.x graph
            # carries no stamp for the start rule to read.
            "starts_routes": node_starts_domain_scope_route(dict(node))
            and not str(tier_value or "").startswith("tier0"),
        }
    return out


def _report(exc: BaseException) -> None:
    try:
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    except Exception:  # noqa: BLE001
        pass


__all__ = (
    "OBJECT_REACH_KEY",
    "account_reach_index",
    "REACH_CLASSES",
    "REACH_NONE",
    "TIER0_REACH_CLASSES",
    "best_class",
    "build_object_reach_block",
    "derive_object_reach",
    "ensure_object_reach_current",
    "object_reach_by_sid",
    "object_reach_for_graph",
    "rank_of",
    "reach_of",
    "stamp_object_reach",
)
