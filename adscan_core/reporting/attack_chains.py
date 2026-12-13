"""Group the canonical attack-route listing into CHAINS for the routes section.

A long assessment proves dozens of routes, and most of them share a way in: the
same roastable service account, the same host reached by the same relation, the
same AD CS template. Listing each route on its own sheet buries that: the reader
cannot see that twelve routes are one weakness. So the routes section opens with
CHAINS (DESIGN.md Section 9.2), and this is the ONE derivation that forms them,
shared by the report and the web CTEM exactly as :mod:`execution_status` is.

A chain is the set of routes that share the SAME FIRST NON-CONTEXT STEP:

* if that step's target is a host, the chain is keyed by ``relation on <host>``
  (every route that starts by reaching DC01 via ``AdminTo`` is one chain);
* otherwise the chain is keyed by that step's technique (every route that starts
  with Kerberoasting is one chain).

Context relations (``MemberOf``, ``Contains``) are graph glue, never a step a
client acts on, so they are skipped when finding the first step. A route with no
non-context step cannot anchor a chain and is returned separately.

Each chain carries a status split from :func:`execution_status`: how many of its
routes ADscan walked end to end, how many it proved in part, and how many it only
mapped. The split is the chain's HEADLINE; the per-step result and the did-not-run
reasons live in the route-by-step matrix the caller renders. This derivation makes
NO route-cut claim (it never says "fixing this closes N routes"): that belongs
only to a generated remediation plan.

This module stays dependency-light (stdlib + :mod:`execution_status`) and RAW: it
never humanizes a label. Each chain exposes the raw technique key, relation and
host label, and the caller (the report template, the web) humanizes them through
the one label SSOT every other surface uses. So the engine and the web form the
same chains from the same records and cannot drift.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Optional

from adscan_core.reporting.execution_status import (
    WEB_PARTIAL,
    WEB_PROVEN_PATH_STATUSES,
    engine_path_execution_status,
)

#: Relations that are graph glue, never a step a client acts on. Mirrors
#: ``engagement_scope._STRUCTURAL_RELATIONS`` (its SSOT); passed as a parameter,
#: the same shape ``engagement_scope`` itself exposes, so a caller with a wider
#: set can override it in one place rather than forking this module.
_CONTEXT_RELATIONS: Final[frozenset[str]] = frozenset({"memberof", "contains"})

#: A chain whose first non-context step lands on a host.
CHAIN_KIND_HOST: Final[str] = "host"
#: A chain whose first non-context step is a technique.
CHAIN_KIND_TECHNIQUE: Final[str] = "technique"

#: Target kind (``details.target_kind``) that makes a step a "relation on host".
_HOST_TARGET_KIND: Final[str] = "computer"


def _token(raw: Any) -> str:
    return str(raw or "").strip().lower()


def _details(step: Any) -> Mapping[str, Any]:
    if isinstance(step, Mapping) and isinstance(step.get("details"), Mapping):
        return step["details"]
    return {}


def _step_relation(step: Mapping[str, Any]) -> str:
    """The edge relation of one step (``action``/``relation``), lower-cased."""
    return _token(step.get("action") or step.get("relation"))


def _step_relation_raw(step: Mapping[str, Any]) -> str:
    return str(step.get("action") or step.get("relation") or "").strip()


def _step_technique_raw(step: Mapping[str, Any]) -> str:
    return str(
        step.get("technique_key") or step.get("action") or step.get("relation") or ""
    ).strip()


@dataclass(frozen=True)
class AttackChain:
    """One chain: a set of routes sharing their first non-context step.

    Attributes:
        key: Stable grouping key (lower-cased), unique per chain within a
            grouping. Prefixed ``host:`` or ``technique:``.
        kind: :data:`CHAIN_KIND_HOST` or :data:`CHAIN_KIND_TECHNIQUE`.
        signature_technique: Raw technique key the caller humanizes (empty for a
            host chain).
        signature_relation: Raw relation the caller humanizes (empty for a
            technique chain).
        signature_host: Raw host label the caller humanizes (empty for a
            technique chain).
        members: The route records of this chain, in input order. Excluded from
            equality so the dataclass stays hashable on its scalar fields.
        end_to_end: Routes ADscan walked end to end.
        in_part: Routes proved in part.
        mapped: Routes only mapped (not proven end to end or in part).
    """

    key: str
    kind: str
    signature_technique: str
    signature_relation: str
    signature_host: str
    members: tuple[Mapping[str, Any], ...] = field(compare=False)
    end_to_end: int = 0
    in_part: int = 0
    mapped: int = 0

    @property
    def size(self) -> int:
        """Number of routes in the chain."""
        return len(self.members)

    @property
    def status_counts(self) -> dict[str, int]:
        """The headline status split as a mapping."""
        return {
            "end_to_end": self.end_to_end,
            "in_part": self.in_part,
            "mapped": self.mapped,
        }


@dataclass(frozen=True)
class ChainGrouping:
    """The result of grouping a route listing into chains.

    Attributes:
        chains: Chains ordered end-to-end first (see :func:`group_routes_into_chains`).
        unclassified: Routes with no non-context step, so no chain. Kept in input
            order; excluded from equality to keep the dataclass hashable.
    """

    chains: tuple[AttackChain, ...]
    unclassified: tuple[Mapping[str, Any], ...] = field(compare=False)


def _route_bucket(route: Mapping[str, Any]) -> str:
    """Which headline bucket a route falls in: end_to_end / in_part / mapped."""
    token = engine_path_execution_status(route)
    if token in WEB_PROVEN_PATH_STATUSES:
        return "end_to_end"
    if token == WEB_PARTIAL:
        return "in_part"
    return "mapped"


def _first_meaningful_step(
    route: Mapping[str, Any], context: frozenset[str]
) -> Optional[tuple[int, Mapping[str, Any], str]]:
    """Return ``(index, step, relation)`` of the first non-context step, or None."""
    steps = route.get("steps")
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)):
        return None
    for index, step in enumerate(steps):
        if not isinstance(step, Mapping):
            continue
        relation = _step_relation(step)
        if not relation or relation in context:
            continue
        return index, step, relation
    return None


def _host_label(route: Mapping[str, Any], step_index: int) -> str:
    """Raw label of the host the step at ``step_index`` acts on.

    The step at index *i* goes ``nodes[i] -> nodes[i + 1]``, so the target is
    ``nodes[i + 1]``; falls back to the route's ``target`` end.
    """
    nodes = route.get("nodes")
    if isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)):
        if 0 <= step_index + 1 < len(nodes):
            node = nodes[step_index + 1]
            if node:
                return str(node).strip()
    return str(route.get("target") or "").strip()


def _chain_signature(
    route: Mapping[str, Any], step_index: int, step: Mapping[str, Any], relation: str
) -> tuple[str, str, str, str, str]:
    """Return ``(key, kind, technique, relation_raw, host_raw)`` for one route.

    A step whose target is a host keys a ``relation on <host>`` chain; any other
    first step keys a technique chain.
    """
    target_kind = _token(_details(step).get("target_kind"))
    if target_kind == _HOST_TARGET_KIND:
        host_raw = _host_label(route, step_index)
        relation_raw = _step_relation_raw(step)
        key = f"{CHAIN_KIND_HOST}:{relation}:{host_raw.lower()}"
        return key, CHAIN_KIND_HOST, "", relation_raw, host_raw
    technique_raw = _step_technique_raw(step)
    key = f"{CHAIN_KIND_TECHNIQUE}:{technique_raw.lower()}"
    return key, CHAIN_KIND_TECHNIQUE, technique_raw, "", ""


def _order_key(chain: AttackChain) -> tuple[int, int, int, int, str]:
    """Sort key: chains with an end-to-end route first, then by weight, then key."""
    return (
        0 if chain.end_to_end > 0 else 1,
        -chain.end_to_end,
        -chain.in_part,
        -chain.size,
        chain.key,
    )


def group_routes_into_chains(
    routes: Sequence[Mapping[str, Any]],
    *,
    context_relations: frozenset[str] = _CONTEXT_RELATIONS,
) -> ChainGrouping:
    """Group a canonical route listing into chains.

    Args:
        routes: The canonical route records, in listing order. Each is a mapping
            with ``steps`` (each step carries ``action``/``relation``, optional
            ``technique_key`` and ``details.target_kind``), ``nodes``, and the
            engine's ``status``/``path_state`` that :func:`execution_status` reads.
        context_relations: Lower-cased relations that are graph glue and never
            anchor a chain. Defaults to :data:`_CONTEXT_RELATIONS`.

    Returns:
        A :class:`ChainGrouping`. Chains are ordered end-to-end first (then by
        proven weight, size and key, deterministically); each chain's members
        keep the input order. Routes with no non-context step are returned in
        ``unclassified``, never silently dropped.
    """
    context = frozenset(_token(relation) for relation in context_relations)

    order: list[str] = []
    by_key: dict[str, dict[str, Any]] = {}
    unclassified: list[Mapping[str, Any]] = []

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        meaningful = _first_meaningful_step(route, context)
        if meaningful is None:
            unclassified.append(route)
            continue
        index, step, relation = meaningful
        key, kind, technique, relation_raw, host_raw = _chain_signature(
            route, index, step, relation
        )
        bucket = _route_bucket(route)
        entry = by_key.get(key)
        if entry is None:
            order.append(key)
            entry = by_key[key] = {
                "kind": kind,
                "technique": technique,
                "relation": relation_raw,
                "host": host_raw,
                "members": [],
                "end_to_end": 0,
                "in_part": 0,
                "mapped": 0,
            }
        entry["members"].append(route)
        entry[bucket] += 1

    chains = [
        AttackChain(
            key=key,
            kind=by_key[key]["kind"],
            signature_technique=by_key[key]["technique"],
            signature_relation=by_key[key]["relation"],
            signature_host=by_key[key]["host"],
            members=tuple(by_key[key]["members"]),
            end_to_end=by_key[key]["end_to_end"],
            in_part=by_key[key]["in_part"],
            mapped=by_key[key]["mapped"],
        )
        for key in order
    ]
    chains.sort(key=_order_key)
    return ChainGrouping(chains=tuple(chains), unclassified=tuple(unclassified))


__all__ = [
    "CHAIN_KIND_HOST",
    "CHAIN_KIND_TECHNIQUE",
    "AttackChain",
    "ChainGrouping",
    "group_routes_into_chains",
]
