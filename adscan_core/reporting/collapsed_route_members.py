"""Who stands behind a collapsed attack path: the shared member model and its sentence.

Several collapse rules fold near-identical routes into ONE reported attack path:
the sibling-pivot fold (``attack_paths_core.collapse_sibling_pivot_paths``), the
equivalent-fix fold (``attack_graph_core.collapse_equivalent_authenticated_routes``)
and any later re-fold of an already folded route. Every one of them stamps the
SAME block on the surviving record, built here, and every client surface (the PRO
Security Assessment Report, the LITE report, the web CTEM) renders it through
:func:`route_members_sentence`. So the three surfaces cannot word a fold
differently, and a fold can never read as "walked end to end" for a member that
was not.

The block (``record["route_members"]``)::

    {
      "total": 2,                      # distinct pivot principals, exact
      "kind": "user",                  # user | computer | group | mixed | ""
      "relation": "PoisonCaptureNtlmv2Crack",   # the step that reaches the pivot
      "probabilistic": True,           # that step depends on recovering a secret
      "representative": "<label>",     # the member the reported route is drawn with
      "privilege_group": "<label>",    # the group holding the right used next, when shared
      "counts": {"walked", "partial", "attempted", "theoretical",
                 "recovered", "not_recovered", "not_tried"},
      "members": [ {label, samaccountname, kind, route_status, pivot_status,
                    tier0, representative, group_context}, ... ]   # bounded sample
    }

Rules the model keeps:

* A member is the REAL pivot principal (an account or a computer). A group a route
  passes through is context (``group_context``), never a member. A nested
  membership run (``user -> MemberOf A -> MemberOf B -> right``) is reduced to the
  group that holds the right used by the next step (:func:`privilege_chain`). That
  reduction reads the membership edges the route itself carries, so it needs no
  name heuristic and no second membership walk.
* Each member keeps its own outcome: the route status (walked end to end, partly
  proven, attempted, not run) and, for the step that reaches it, whether it ran
  and succeeded. For a probabilistic step (a password to recover) that is the
  difference between "password recovered" and "captured, not recovered".
* The sample is bounded (:data:`ROUTE_MEMBERS_SAMPLE_MAX`, proven first, Tier 0
  first); the counts are exact. Nothing unbounded is ever stored on a record.

Standard library plus the shared i18n runtime and display humanizer, so the web
backend imports it without the engine.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES
from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES, is_proven_status

from adscan_core.reporting.i18n.formatting import format_list, join_sentences
from adscan_core.reporting.i18n.runtime import gettext, tr, trn

__all__ = (
    "MEMBER_PATHS_FIELD",
    "MEMBER_PATHS_MAX",
    "ROUTE_MEMBERS_FIELD",
    "ROUTE_MEMBERS_SAMPLE_MAX",
    "CollapsedRouteAlternatives",
    "CollapsedRouteMember",
    "collapsed_route_alternatives",
    "stash_member_paths",
    "NodeKind",
    "MEMBER_PASSWORD_HELD",
    "build_route_members",
    "collapsed_route_summary",
    "privilege_chain",
    "route_member_display",
    "route_member_outcome",
    "route_members_view",
    "route_members_sentence",
    "route_members_total",
    "mark_held_route_members",
)

#: The record key every collapse rule stamps the block under.
ROUTE_MEMBERS_FIELD = "route_members"

#: Set on a member whose password the assessment holds although the step that
#: reaches it in this route did not recover it (read from the recovered set by
#: :func:`mark_held_route_members`). The step's own status is never changed.
MEMBER_PASSWORD_HELD = "password_held"
#: Member flag: the member's route reads walked end to end, but a step after
#: the pivot was proven on ANOTHER route and not run again on this one (the
#: already-proven skip, ``route_step_actor.ROUTE_PROVEN_ELSEWHERE_KEY``). The
#: route keeps its status; the sentence says the route was not walked here
#: with that account, so the card agrees with the step's own "proven on
#: another route" line (gate 15.1.0).
MEMBER_REUSED_PROOF = "reused_proof"

#: The count of such members, beside ``not_recovered`` / ``not_tried``.
_HELD_COUNT_KEY = "held_elsewhere"

#: How many members a block carries by name. The counts stay exact beyond it.
ROUTE_MEMBERS_SAMPLE_MAX = 8

#: How many names one sentence lists before it says "and N more".
_INLINE_NAMES_MAX = 5

_MEMBER_OF = "memberof"

#: Route statuses that mean the route was walked end to end (mirrors the engine's
#: ``_FULLY_EXECUTED_PATH_STATUSES``; ``partial`` is deliberately NOT here).
_WALKED_STATUSES = FULLY_EXECUTED_PATH_STATUSES
_ATTEMPTED_STATUSES = FAILED_STATUSES | {"blocked"}

_SUCCEEDED_STEP_STATUSES = PROVEN_STATUSES
_ATTEMPTED_STEP_STATUSES = FAILED_STATUSES | {"partial"}

_ROUTE_RANK = {"walked": 0, "partial": 1, "attempted": 2, "theoretical": 3}
_PIVOT_RANK = {"succeeded": 0, "attempted": 1, "not_run": 2}

_COUNT_KEYS = (
    "walked",
    "partial",
    "attempted",
    "theoretical",
    "recovered",
    "not_recovered",
    "not_tried",
)


# --------------------------------------------------------------------------- #
# Chain reduction                                                              #
# --------------------------------------------------------------------------- #


def privilege_chain(
    nodes: Sequence[Any], relations: Sequence[Any]
) -> tuple[tuple[str, ...], tuple[str, ...], list[int]]:
    """Reduce every run of consecutive ``MemberOf`` hops to its last group.

    ``eddard -> MemberOf Domain Admins -> MemberOf Administrators -> DCSync`` and
    ``robb -> MemberOf Administrators -> DCSync`` use the same right, held by
    ``Administrators``: the intermediate group is how eddard got there, not a
    different route. After the reduction the two chains differ only in the
    account, which is what lets a fold compare them.

    Returns ``(nodes, relations, index_map)`` where ``index_map[i]`` is the index
    in the ORIGINAL ``nodes`` of reduced node ``i``. A malformed chain (relations
    not one shorter than nodes) is returned unchanged with an identity map.
    """
    node_list = [str(n) for n in nodes]
    rel_list = [str(r) for r in relations]
    if len(rel_list) != len(node_list) - 1 or not node_list:
        return tuple(node_list), tuple(rel_list), list(range(len(node_list)))
    out_nodes = [node_list[0]]
    out_rels: list[str] = []
    index_map = [0]
    i = 0
    while i < len(rel_list):
        rel = rel_list[i]
        if rel.lower() == _MEMBER_OF:
            j = i
            while j + 1 < len(rel_list) and rel_list[j + 1].lower() == _MEMBER_OF:
                j += 1
            out_rels.append(rel)
            out_nodes.append(node_list[j + 1])
            index_map.append(j + 1)
            i = j + 1
            continue
        out_rels.append(rel)
        out_nodes.append(node_list[i + 1])
        index_map.append(i + 1)
        i += 1
    return tuple(out_nodes), tuple(out_rels), index_map


# --------------------------------------------------------------------------- #
# Member derivation                                                            #
# --------------------------------------------------------------------------- #


def _route_bucket(status: Any) -> str:
    token = str(status or "").strip().lower()
    if token in _WALKED_STATUSES:
        return "walked"
    if token == "partial":
        return "partial"
    if token in _ATTEMPTED_STATUSES:
        return "attempted"
    return "theoretical"


def _pivot_bucket(status: Any) -> str:
    token = str(status or "").strip().lower()
    if token in _SUCCEEDED_STEP_STATUSES:
        return "succeeded"
    if token in _ATTEMPTED_STEP_STATUSES:
        return "attempted"
    return "not_run"


def _steps(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    raw = record.get("steps")
    if not isinstance(raw, list):
        return []
    return [s if isinstance(s, Mapping) else {} for s in raw]


def _details(step: Mapping[str, Any]) -> Mapping[str, Any]:
    details = step.get("details")
    return details if isinstance(details, Mapping) else {}


def _normalize_kind(raw: Any) -> str:
    token = str(raw or "").strip().lower()
    if token in {"user", "computer", "group"}:
        return token
    return ""


#: Object classes a member can be: the account or computer a route pivots through.
_MEMBER_KINDS = frozenset({"user", "computer"})


def _node_kind(steps: Sequence[Mapping[str, Any]], idx: int) -> str:
    """The stamped object class of node ``idx`` of a route, ``""`` when not stamped."""
    raw = ""
    if 0 <= idx - 1 < len(steps):
        raw = str(_details(steps[idx - 1]).get("target_kind") or "")
    if not raw and 0 <= idx < len(steps):
        raw = str(_details(steps[idx]).get("source_kind") or "")
    return raw.strip().lower()


NodeKind = Callable[[str], str]


def _candidates(record: Mapping[str, Any], node_kind: NodeKind | None = None) -> list[tuple[int, str]]:
    """``(original index, label)`` of every interior account or computer.

    A node reached by a ``MemberOf`` edge is a group by definition of the edge,
    and a node the directory stamps as a group, a domain or any other object
    class is context too: only an account or a computer (or a node whose class
    was not stamped) can be a member.
    """
    nodes = record.get("nodes")
    relations = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(relations, list):
        return []
    labels = [str(n) for n in nodes]
    rels = [str(r) for r in relations]
    if len(rels) != len(labels) - 1:
        return []
    steps = _steps(record)
    out: list[tuple[int, str]] = []
    for idx in range(1, len(labels) - 1):
        if rels[idx - 1].lower() == _MEMBER_OF:
            continue
        kind = _node_kind(steps, idx) or _resolved_kind(node_kind, labels[idx])
        if kind and kind not in _MEMBER_KINDS:
            continue
        out.append((idx, labels[idx]))
    return out


def _resolved_kind(node_kind: NodeKind | None, label: str) -> str:
    """The object class the directory gives ``label``, through the caller's resolver."""
    if node_kind is None:
        return ""
    try:
        return str(node_kind(label) or "").strip().lower()
    except Exception:  # noqa: BLE001 - an unresolved class is simply unknown
        return ""


def _group_context(record: Mapping[str, Any]) -> list[str]:
    nodes = record.get("nodes")
    relations = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(relations, list):
        return []
    labels = [str(n) for n in nodes]
    rels = [str(r) for r in relations]
    groups: list[str] = []
    for idx in range(1, min(len(labels), len(rels) + 1)):
        if rels[idx - 1].lower() == _MEMBER_OF and labels[idx] not in groups:
            groups.append(labels[idx])
    return groups


def _privilege_group_after(record: Mapping[str, Any], pivot_index: int) -> str:
    """The group holding the right the step after ``pivot_index`` uses, if any."""
    nodes = record.get("nodes")
    relations = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(relations, list):
        return ""
    rels = [str(r) for r in relations]
    j = pivot_index
    last_group = ""
    while j < len(rels) and rels[j].lower() == _MEMBER_OF:
        j += 1
        last_group = str(nodes[j])
    return last_group


def _later_steps_proven_elsewhere(record: Mapping[str, Any], pivot_index: int) -> bool:
    """Whether a step after the pivot is one this route reused from another route.

    Read through the per-route actor SSOT: a record whose steps still carry the
    per-route map is stamped on a copy first, so the answer is the same before
    and after the display record is decorated.
    """
    from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
        ROUTE_ACTORS_KEY,
        ROUTE_PROVEN_ELSEWHERE_KEY,
        stamp_route_step_actors,
    )

    steps = record.get("steps")
    if not isinstance(steps, list):
        return False
    probe: dict[str, Any] = dict(record)
    if any(
        isinstance(step, Mapping)
        and isinstance(step.get("details"), Mapping)
        and ROUTE_ACTORS_KEY in step["details"]
        for step in steps
    ):
        stamp_route_step_actors(probe)
    for step in (probe.get("steps") or [])[max(0, pivot_index):]:
        details = step.get("details") if isinstance(step, Mapping) else None
        if isinstance(details, Mapping) and ROUTE_PROVEN_ELSEWHERE_KEY in details:
            return True
    return False


def _member_from_record(
    record: Mapping[str, Any],
    pivot_index: int,
    *,
    is_probabilistic: Callable[[str], bool],
    node_kind: NodeKind | None = None,
) -> dict[str, Any]:
    nodes = [str(n) for n in (record.get("nodes") or [])]
    rels = [str(r) for r in (record.get("relations") or [])]
    steps = _steps(record)
    label = nodes[pivot_index]
    into = steps[pivot_index - 1] if 0 <= pivot_index - 1 < len(steps) else {}
    out_of = steps[pivot_index] if 0 <= pivot_index < len(steps) else {}
    into_details = _details(into)
    out_details = _details(out_of)
    kind = (
        _normalize_kind(into_details.get("target_kind"))
        or _normalize_kind(out_details.get("source_kind"))
        or _normalize_kind(_resolved_kind(node_kind, label))
    )
    sam = str(
        into_details.get("target_samaccountname")
        or out_details.get("source_samaccountname")
        or ""
    ).strip()
    tier = str(
        into_details.get("target_privilege_tier") or out_details.get("source_privilege_tier") or ""
    ).strip().lower()
    relation = rels[pivot_index - 1] if 0 <= pivot_index - 1 < len(rels) else ""
    return {
        "label": label,
        "samaccountname": sam,
        "kind": kind,
        "relation": relation,
        "probabilistic": bool(relation) and bool(is_probabilistic(relation)),
        "route_status": _route_bucket(record.get("status")),
        "pivot_status": _pivot_bucket(into.get("status")),
        MEMBER_REUSED_PROOF: _route_bucket(record.get("status")) == "walked"
        and _later_steps_proven_elsewhere(record, pivot_index),
        "tier0": tier.startswith("tier0"),
        "group_context": _group_context(record),
        "privilege_group": _privilege_group_after(record, pivot_index),
    }


def _member_rank(member: Mapping[str, Any]) -> tuple[int, int, int, str]:
    return (
        _ROUTE_RANK.get(str(member.get("route_status")), 9),
        _PIVOT_RANK.get(str(member.get("pivot_status")), 9),
        0 if member.get("tier0") else 1,
        str(member.get("label") or ""),
    )


def _count_member(counts: dict[str, int], member: Mapping[str, Any]) -> None:
    route = str(member.get("route_status") or "theoretical")
    if route in counts:
        counts[route] += 1
    pivot = str(member.get("pivot_status") or "not_run")
    if is_proven_status(pivot):
        counts["recovered"] += 1
    elif pivot == "attempted":
        counts["not_recovered"] += 1
    else:
        counts["not_tried"] += 1


def _prior_block(record: Mapping[str, Any]) -> Mapping[str, Any] | None:
    block = record.get(ROUTE_MEMBERS_FIELD)
    if not isinstance(block, Mapping):
        return None
    if route_members_total(record) < 2:
        return None
    return block


def route_members_total(record: Mapping[str, Any]) -> int:
    """The exact member count of a record's block (0 when it carries none)."""
    block = record.get(ROUTE_MEMBERS_FIELD) if isinstance(record, Mapping) else None
    if not isinstance(block, Mapping):
        return 0
    try:
        return max(0, int(block.get("total") or 0))
    except (TypeError, ValueError):
        return 0


def build_route_members(
    records: Iterable[Mapping[str, Any]],
    *,
    representative: Mapping[str, Any],
    is_probabilistic: Callable[[str], bool] | None = None,
    node_kind: NodeKind | None = None,
    sample_max: int = ROUTE_MEMBERS_SAMPLE_MAX,
) -> dict[str, Any] | None:
    """Build the member block for the routes one fold merges.

    Args:
        records: Every route the fold merges, the representative included. A
            route that already carries a block (an earlier fold) contributes its
            members and its exact counts.
        representative: The route the reported attack path is drawn with.
        is_probabilistic: Whether a relation depends on recovering a secret
            (the step catalog's ``is_probabilistic_step``; injected so this module
            stays importable without the engine).
        node_kind: The directory object class of a node label (the engine passes
            one built from the graph). A route's steps carry the class only once
            decorated, so without it a group reached by a control edge could not
            be told from an account.
        sample_max: How many members to keep by name.

    Returns:
        The block, or ``None`` when fewer than two distinct pivot principals stand
        behind the fold (routes that differ only in group membership: the groups
        are context, so there is no member list to state).
    """
    predicate = is_probabilistic or (lambda _relation: False)
    all_records = [r for r in records if isinstance(r, Mapping)]
    if not all_records:
        return None

    # Records carrying their own block contribute it whole; the rest are single
    # routes whose pivot is found by comparison with the other single routes.
    # The pivot is the node that differs between the routes: compared across every
    # route, a prior fold's representative chain included.
    single = [r for r in all_records if _prior_block(r) is None]
    candidate_sets = [_candidates(r, node_kind) for r in single]
    common: set[str] | None = None
    for record in all_records:
        labels = {label for _idx, label in _candidates(record, node_kind)}
        common = labels if common is None else common & labels
    common = common if common is not None and len(all_records) > 1 else set()

    known: dict[str, dict[str, Any]] = {}
    overflow_total = 0
    overflow_counts = dict.fromkeys(_COUNT_KEYS, 0)

    def _keep(member: dict[str, Any]) -> None:
        label = str(member.get("label") or "")
        if not label:
            return
        prior = known.get(label)
        if prior is None or _member_rank(member) < _member_rank(prior):
            known[label] = member

    for record, cands in zip(single, candidate_sets):
        varying = [(idx, label) for idx, label in cands if label not in common]
        if not varying:
            continue
        _keep(
            _member_from_record(
                record, varying[0][0], is_probabilistic=predicate, node_kind=node_kind
            )
        )

    for record in all_records:
        block = _prior_block(record)
        if block is None:
            continue
        members = [
            dict(m)
            for m in (block.get("members") or [])
            if isinstance(m, Mapping)
            and (not str(m.get("kind") or "") or str(m.get("kind")) in _MEMBER_KINDS)
        ]
        sampled_counts = dict.fromkeys(_COUNT_KEYS, 0)
        for member in members:
            _count_member(sampled_counts, member)
            _keep(member)
        block_counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
        overflow_total += max(0, route_members_total(record) - len(members))
        for key in _COUNT_KEYS:
            try:
                declared = int(block_counts.get(key) or 0)
            except (TypeError, ValueError):
                declared = 0
            overflow_counts[key] += max(0, declared - sampled_counts[key])

    total = len(known) + overflow_total
    if total < 2:
        return None

    rep_label = ""
    rep_block = _prior_block(representative)
    if rep_block is not None:
        rep_label = str(rep_block.get("representative") or "")
    else:
        for idx, label in _candidates(representative, node_kind):
            if label in known and label not in common:
                rep_label = label
                break

    counts = dict(overflow_counts)
    for member in known.values():
        _count_member(counts, member)

    # The representative leads and always survives the cap (the route is drawn
    # with it); the rest follow proven first, Tier 0 first.
    ordered = sorted(
        known.values(), key=lambda m: (0 if m["label"] == rep_label else 1, _member_rank(m))
    )
    sample = ordered[: max(1, sample_max)]
    for member in sample:
        member["representative"] = member["label"] == rep_label

    kinds = {str(m.get("kind") or "") for m in known.values()} - {""}
    kind = next(iter(kinds)) if len(kinds) == 1 else ("mixed" if kinds else "")
    relations = {str(m.get("relation") or "") for m in known.values()} - {""}
    relation = next(iter(relations)) if len(relations) == 1 else ""
    groups = {str(m.get("privilege_group") or "") for m in known.values()}
    privilege_group = next(iter(groups)) if len(groups) == 1 else ""
    probabilistic = bool(known) and all(bool(m.get("probabilistic")) for m in known.values())

    return {
        "total": total,
        "kind": kind,
        "relation": relation,
        "probabilistic": probabilistic,
        "representative": rep_label,
        "privilege_group": privilege_group,
        "counts": counts,
        "members": sample,
    }


# --------------------------------------------------------------------------- #
# The members' own routes: what a planner needs to cut a collapsed row         #
# --------------------------------------------------------------------------- #

#: The ``meta`` key every fold stashes its members' own routes under.
MEMBER_PATHS_FIELD = "member_paths"

#: How many members' routes a row keeps. Beyond it the row is declared
#: incomplete (:attr:`CollapsedRouteAlternatives.complete`), never smaller.
MEMBER_PATHS_MAX = 16

#: The keys of a route kept for one member: enough to name its steps and cut them.
_MEMBER_PATH_KEYS = ("nodes", "relations", "steps", "source", "target", "length", "status")


@dataclass(frozen=True)
class CollapsedRouteMember:
    """One interchangeable member of a collapsed row, with its own route when kept."""

    label: str
    path: Mapping[str, Any] | None = None

    @property
    def steps(self) -> list[Mapping[str, Any]]:
        raw = self.path.get("steps") if isinstance(self.path, Mapping) else None
        return [s for s in raw if isinstance(s, Mapping)] if isinstance(raw, list) else []


@dataclass(frozen=True)
class CollapsedRouteAlternatives:
    """Who stands behind one listed row, whichever fold made it.

    ``members`` are the interchangeable routes the row stands for (the
    representative's own route among them), ``total`` how many there are, and
    ``complete`` whether every one of them carries its route, which is what a
    reader needs before it may say that cutting the members closes the row.
    """

    members: tuple[CollapsedRouteMember, ...]
    total: int

    @property
    def complete(self) -> bool:
        return self.total <= len(self.with_paths()) and self.total >= 1

    def with_paths(self) -> tuple[CollapsedRouteMember, ...]:
        return tuple(m for m in self.members if m.steps)


def _member_path_shape(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: copy.deepcopy(record[key]) for key in _MEMBER_PATH_KEYS if key in record}


def _record_member_paths(record: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The member routes a row already carries, from any fold that made it."""
    out: dict[str, Mapping[str, Any]] = {}
    meta = record.get("meta") if isinstance(record.get("meta"), Mapping) else {}
    for key in (MEMBER_PATHS_FIELD, "via_account_paths"):
        shapes = meta.get(key)
        if isinstance(shapes, Mapping):
            for label, shape in shapes.items():
                if isinstance(shape, Mapping):
                    out.setdefault(str(label), shape)
    return out


def stash_member_paths(
    rep: dict[str, Any],
    members: Sequence[Mapping[str, Any]],
    *,
    node_kind: NodeKind | None = None,
    limit: int = MEMBER_PATHS_MAX,
) -> None:
    """Keep, on a folded row, each member's own route keyed by the member.

    Called by every fold that merges interchangeable routes (through
    ``stamp_collapsed_route_fields``), so :func:`collapsed_route_alternatives`
    reads one shape whatever fold made the row. A member is the account or
    computer the routes differ in (the same comparison :func:`build_route_members`
    makes); a route already folded contributes the member routes it carries.
    Bounded: a row standing for more members than ``limit`` keeps ``limit`` and
    is then read as incomplete. Proven routes are kept first.
    """
    records = [r for r in members if isinstance(r, Mapping)]
    if len(records) < 2:
        return
    shapes: dict[str, Mapping[str, Any]] = {}
    single = [r for r in records if not _record_member_paths(r)]
    common: set[str] | None = None
    for record in records:
        labels = {label for _idx, label in _candidates(record, node_kind)}
        common = labels if common is None else common & labels
    common = common or set()
    ranked = sorted(single, key=lambda r: _ROUTE_RANK.get(_route_bucket(r.get("status")), 9))
    for record in ranked:
        varying = [label for _idx, label in _candidates(record, node_kind) if label not in common]
        label = varying[0] if varying else "|".join(str(n) for n in (record.get("nodes") or []))
        if label and label not in shapes:
            shapes[label] = _member_path_shape(record)
    for record in records:
        for label, shape in _record_member_paths(record).items():
            shapes.setdefault(label, shape)
    if not shapes:
        return
    meta = dict(rep.get("meta")) if isinstance(rep.get("meta"), Mapping) else {}
    meta[MEMBER_PATHS_FIELD] = dict(list(shapes.items())[: max(1, limit)])
    rep["meta"] = meta


def collapsed_route_alternatives(record: Mapping[str, Any]) -> CollapsedRouteAlternatives | None:
    """The interchangeable members of a listed row, whatever fold made it (SSOT).

    Reads every field a fold leaves: the member routes (``meta.member_paths``,
    the sibling fold's ``meta.via_account_paths``), the member model
    (``route_members``), the sibling fold's ``via_accounts`` /
    ``via_accounts_count`` and the origin fold's ``origin_alternatives``. ``None``
    for a row that stands for one route.
    """
    if not isinstance(record, Mapping):
        return None
    paths = _record_member_paths(record)
    labels: list[str] = list(paths)

    def _add(label: Any) -> None:
        text = str(label or "")
        if text and text not in labels:
            labels.append(text)

    totals = [len(paths)]
    block = record.get(ROUTE_MEMBERS_FIELD)
    if isinstance(block, Mapping):
        for member in block.get("members") or ():
            if isinstance(member, Mapping):
                _add(member.get("label"))
        totals.append(route_members_total(record))
    for label in record.get("via_accounts") or ():
        _add(label)
    try:
        totals.append(int(record.get("via_accounts_count") or 0))
    except (TypeError, ValueError):
        pass
    origins = record.get("origin_alternatives")
    if isinstance(origins, list) and len(origins) > 1:
        for origin in origins:
            if not isinstance(origin, Mapping):
                continue
            label = str(origin.get("origin_node") or origin.get("source") or "")
            _add(label)
            if label and label not in paths and origin.get("steps"):
                paths[label] = origin
        try:
            totals.append(int(record.get("origin_route_count") or 0))
        except (TypeError, ValueError):
            pass
    total = max([len(labels), *totals])
    if total < 2:
        return None
    members = tuple(CollapsedRouteMember(label=label, path=paths.get(label)) for label in labels)
    return CollapsedRouteAlternatives(members=members, total=total)


# --------------------------------------------------------------------------- #
# Client sentence                                                              #
# --------------------------------------------------------------------------- #


def route_member_display(member: Mapping[str, Any], report_domain: str = "") -> str:
    """A member's client display name, through the shared principal humanizer."""
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        format_graph_node_label,
    )

    label = str(member.get("label") or "")
    kind = str(member.get("kind") or "")
    try:
        text = format_graph_node_label(
            label,
            report_domain or None,
            kind=kind.capitalize() if kind else "",
            samaccountname=str(member.get("samaccountname") or ""),
        )
    except Exception:  # noqa: BLE001 - a label never breaks a sentence
        text = ""
    return text or label


def _names(members: Sequence[Mapping[str, Any]], count: int, report_domain: str) -> str:
    """Up to :data:`_INLINE_NAMES_MAX` names, then "and N more" for the rest of ``count``."""
    shown = [route_member_display(m, report_domain) for m in members[:_INLINE_NAMES_MAX]]
    shown = [s for s in shown if s]
    extra = max(0, count - len(shown))
    if not shown:
        return tr("{n} more", n=extra) if extra else ""
    if extra:
        return tr("{names} and {n} more", names=", ".join(shown), n=extra)
    return format_list(shown)


def _members_where(block: Mapping[str, Any], **wanted: str) -> list[Mapping[str, Any]]:
    members = [m for m in (block.get("members") or []) if isinstance(m, Mapping)]
    return [m for m in members if all(str(m.get(k)) == v for k, v in wanted.items())]


def _int(block: Mapping[str, Any], key: str) -> int:
    counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
    try:
        return max(0, int(counts.get(key) or 0))
    except (TypeError, ValueError):
        return 0


def _probabilistic_sentence(block: Mapping[str, Any], total: int, report_domain: str) -> list[str]:
    parts = [
        trn(
            "{n} account can open this route once its password is recovered.",
            "{n} accounts can open this route once their password is recovered.",
            total,
        )
    ]
    recovered = _members_where(block, pivot_status="succeeded")
    walked = [m for m in recovered if m.get("route_status") == "walked"]
    not_walked = [m for m in recovered if m.get("route_status") != "walked"]
    walked_count = min(_int(block, "walked"), _int(block, "recovered")) or len(walked)
    reused = [m for m in walked if m.get(MEMBER_REUSED_PROOF)]
    walked_here = [m for m in walked if not m.get(MEMBER_REUSED_PROOF)]
    walked_here_count = max(0, walked_count - len(reused))
    if walked_here and walked_here_count:
        parts.append(
            trn(
                "ADscan recovered the password of {names} and walked the route end to end with it.",
                "ADscan recovered the passwords of {names} and walked the route end to end with them.",
                walked_here_count,
                names=_names(walked_here, walked_here_count, report_domain),
            )
        )
    if reused:
        parts.append(
            trn(
                "ADscan recovered the password of {names}. The later steps of this route were "
                "proven on another route and not run again here.",
                "ADscan recovered the passwords of {names}. The later steps of this route were "
                "proven on another route and not run again here.",
                len(reused),
                names=_names(reused, len(reused), report_domain),
            )
        )
    other_recovered = max(0, _int(block, "recovered") - walked_count)
    if other_recovered:
        parts.append(
            trn(
                "ADscan recovered the password of {names}, but did not walk the rest of the route with it.",
                "ADscan recovered the passwords of {names}, but did not walk the rest of the route with them.",
                other_recovered,
                names=_names(not_walked, other_recovered, report_domain),
            )
        )
    held = _int(block, _HELD_COUNT_KEY)
    if held:
        parts.append(
            trn(
                "This route's step did not recover the password of {names} in this run, but ADscan "
                "recovered it another way.",
                "This route's step did not recover the passwords of {names} in this run, but ADscan "
                "recovered them another way.",
                held,
                names=_names(
                    [m for m in _members_not_succeeded(block) if m.get(MEMBER_PASSWORD_HELD)],
                    held,
                    report_domain,
                ),
            )
        )
    failed = _int(block, "not_recovered")
    if failed:
        parts.append(
            trn(
                "The password of {names} was not recovered.",
                "The passwords of {names} were not recovered.",
                failed,
                names=_names(
                    [
                        m
                        for m in _members_where(block, pivot_status="attempted")
                        if not m.get(MEMBER_PASSWORD_HELD)
                    ],
                    failed,
                    report_domain,
                ),
            )
        )
    untried = _int(block, "not_tried")
    if untried:
        parts.append(
            trn(
                "Recovery was not attempted for {names}.",
                "Recovery was not attempted for {names}.",
                untried,
                names=_names(
                    [
                        m
                        for m in _members_where(block, pivot_status="not_run")
                        if not m.get(MEMBER_PASSWORD_HELD)
                    ],
                    untried,
                    report_domain,
                ),
            )
        )
    return parts


def _members_not_succeeded(block: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    members = [m for m in (block.get("members") or []) if isinstance(m, Mapping)]
    # ``pivot_status`` is the bucket ``_pivot_bucket`` built from the proven set,
    # so the shared predicate answers "did the pivot succeed".
    return [m for m in members if not is_proven_status(m.get("pivot_status"))]


def _held_key(value: Any) -> str:
    """An account name as the recovered set keys it: case-folded, realm dropped."""
    text = str(value or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.casefold()


def mark_held_route_members(records: Iterable[Any], held_accounts: Iterable[str]) -> int:
    """Mark, in place, the members whose password the assessment holds another way.

    ``held_accounts`` is the ONE recovered set (the persisted credential-testing
    block, :func:`adscan_core.reporting.credential_testing.recovered_accounts`).
    Only a probabilistic fold is touched, and only a sampled member whose step in
    this route did not recover the password: it gets
    :data:`MEMBER_PASSWORD_HELD` and moves from ``not_recovered`` / ``not_tried``
    to ``held_elsewhere``, so the sentence says what the step proved and that the
    password is held, never "not recovered". The step status is left as it is.
    Idempotent. Returns how many members were marked.
    """
    held = {_held_key(a) for a in held_accounts or ()} - {""}
    if not held:
        return 0
    marked = 0
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        block = record.get(ROUTE_MEMBERS_FIELD)
        if not isinstance(block, dict) or not block.get("probabilistic"):
            continue
        counts = block.get("counts")
        if not isinstance(counts, dict):
            continue
        for member in block.get("members") or ():
            if not isinstance(member, dict) or member.get(MEMBER_PASSWORD_HELD):
                continue
            pivot = str(member.get("pivot_status") or "not_run")
            if is_proven_status(pivot):
                continue
            key = _held_key(member.get("samaccountname") or member.get("label"))
            if key not in held:
                continue
            source = "not_recovered" if pivot == "attempted" else "not_tried"
            try:
                counts[source] = max(0, int(counts.get(source) or 0) - 1)
                counts[_HELD_COUNT_KEY] = int(counts.get(_HELD_COUNT_KEY) or 0) + 1
            except (TypeError, ValueError):
                continue
            member[MEMBER_PASSWORD_HELD] = True
            marked += 1
    return marked


def _lead_any_of(kind: str, total: int) -> str:
    if kind == "computer":
        return trn(
            "This route opens through any of {n} computer",
            "This route opens through any of {n} computers",
            total,
        )
    if kind == "group":
        return trn(
            "This route opens through any of {n} group",
            "This route opens through any of {n} groups",
            total,
        )
    return trn(
        "This route opens through any of {n} account",
        "This route opens through any of {n} accounts",
        total,
    )


def _deterministic_sentence(
    record: Mapping[str, Any], block: Mapping[str, Any], total: int, report_domain: str
) -> list[str]:
    kind = str(block.get("kind") or "")
    members = [m for m in (block.get("members") or []) if isinstance(m, Mapping)]
    walked_total = _int(block, "walked")
    lead = _lead_any_of(kind, total)
    if not walked_total:
        status = str(record.get("status") or "").strip().lower()
        if status == "partial":
            from adscan_core.reporting.route_execution_gap import (  # noqa: PLC0415
                partial_route_sentence,
            )

            proof = partial_route_sentence(record)
        else:
            proof = gettext("ADscan did not walk it end to end.")
        return [tr("{lead}: {names}.", lead=lead, names=_names(members, total, report_domain)), proof]

    walked = [m for m in members if m.get("route_status") == "walked"]
    reused = [m for m in walked if m.get(MEMBER_REUSED_PROOF)]
    walked_here = [m for m in walked if not m.get(MEMBER_REUSED_PROOF)]
    walked_here_total = max(0, walked_total - len(reused))
    parts = []
    if walked_here and walked_here_total:
        parts.append(
            trn(
                "{lead}; ADscan walked it end to end through {names}.",
                "{lead}; ADscan walked it end to end through {names}.",
                walked_here_total,
                lead=lead,
                names=_names(walked_here, walked_here_total, report_domain),
            )
        )
    if reused:
        lead_sentence = (
            tr("{lead}: {names}.", lead=lead, names=_names(members, total, report_domain))
            if not parts
            else ""
        )
        parts.extend(
            p
            for p in (
                lead_sentence,
                trn(
                    "Through {names}, the later steps of this route were proven on another "
                    "route and not run again here.",
                    "Through {names}, the later steps of this route were proven on another "
                    "route and not run again here.",
                    len(reused),
                    names=_names(reused, len(reused), report_domain),
                ),
            )
            if p
        )
    others = [m for m in members if m.get("route_status") != "walked"]
    others_total = max(0, total - walked_total)
    if others_total:
        parts.append(
            trn(
                "The route was not walked end to end through {names}, which opens it the same way.",
                "The route was not walked end to end through {names}, which open it the same way.",
                others_total,
                names=_names(others, others_total, report_domain),
            )
        )
    return parts


def route_members_sentence(record: Mapping[str, Any], *, report_domain: str = "") -> str:
    """The client sentence for a collapsed route's members, or ``""``.

    One sentence family for every surface: the PRO report, the LITE report and
    the web CTEM call this with the served record. It never states more routes
    walked end to end than the members whose own route was walked, never lists
    the representative among "the others", and never lists a group as a member.
    """
    if not isinstance(record, Mapping):
        return ""
    block = record.get(ROUTE_MEMBERS_FIELD)
    total = route_members_total(record)
    if not isinstance(block, Mapping) or total < 2:
        return ""
    kind = str(block.get("kind") or "")
    if block.get("probabilistic") and kind in {"user", "computer", "mixed", ""}:
        parts = _probabilistic_sentence(block, total, report_domain)
    else:
        parts = _deterministic_sentence(record, block, total, report_domain)
    group = str(block.get("privilege_group") or "")
    if group and kind != "group":
        from adscan_core.reporting.principal_display import (  # noqa: PLC0415
            format_graph_node_label,
        )

        group_name = format_graph_node_label(group, report_domain or None, kind="Group") or group
        parts.append(
            trn(
                "It holds the right through membership of {group}, directly or through a nested group.",
                "They hold the right through membership of {group}, directly or through a nested group.",
                total,
                group=group_name,
            )
        )
    return join_sentences(p for p in parts if p)


def collapsed_route_summary(record: Mapping[str, Any], *, report_domain: str = "") -> str:
    """The one sentence every surface prints under a collapsed attack path, or ``""``.

    When the fold merged routes through DIFFERENT accounts or computers it is the
    member sentence (:func:`route_members_sentence`). Otherwise the fold merged
    framings of ONE chain (the same accounts reaching the same right through
    different group memberships): the sentence states how many candidate routes
    consolidated into this attack path and whether ADscan walked THAT path end to
    end, from the finding's own status. One chain proven once is never "executed
    N", and the groups are context, so they are not listed.
    """
    if not isinstance(record, Mapping):
        return ""
    members_sentence = route_members_sentence(record, report_domain=report_domain)
    if members_sentence:
        return members_sentence
    try:
        equivalent = int(record.get("equivalent_route_count") or 1)
    except (TypeError, ValueError):
        equivalent = 1
    if equivalent <= 1:
        return ""
    status = str(record.get("status") or "").strip().lower()
    if status in _WALKED_STATUSES:
        proof = gettext("ADscan executed it end to end to full domain compromise.")
    elif status == "partial":
        from adscan_core.reporting.route_execution_gap import (  # noqa: PLC0415
            partial_route_sentence,
        )

        proof = partial_route_sentence(record)
    else:
        proof = gettext("ADscan did not execute it end to end.")
    return trn(
        "ADscan consolidated {n} equivalent candidate route into this one attack path; {proof}",
        "ADscan consolidated {n} equivalent candidate routes into this one attack path; {proof}",
        equivalent,
        proof=proof,
    )


def route_member_outcome(member: Mapping[str, Any], *, probabilistic: bool = False) -> str:
    """The short client label of one member's outcome (a chip beside its name)."""
    route = str(member.get("route_status") or "")
    pivot = str(member.get("pivot_status") or "")
    if route == "walked" and member.get(MEMBER_REUSED_PROOF):
        return gettext("later steps proven on another route")
    if route == "walked":
        return gettext("walked end to end")
    if probabilistic:
        if is_proven_status(pivot):
            return gettext("password recovered, route not walked end to end")
        if member.get(MEMBER_PASSWORD_HELD):
            return gettext("password recovered another way, not by this step")
        if pivot == "attempted":
            return gettext("password not recovered")
        return gettext("recovery not attempted")
    if route == "partial":
        return gettext("partly proven")
    if route == "attempted":
        return gettext("attempted, not completed")
    return gettext("not walked end to end")


def route_members_view(record: Mapping[str, Any], *, report_domain: str = "") -> dict[str, Any] | None:
    """The member block as a surface renders it: each member with its name and outcome.

    ``None`` when the record carries no member fold. Adds ``display`` (the
    humanized name) and ``outcome`` (the chip label) to every sampled member and
    ``more`` (members beyond the sample), so the web never re-derives either.
    """
    if not isinstance(record, Mapping) or route_members_total(record) < 2:
        return None
    block = record.get(ROUTE_MEMBERS_FIELD)
    if not isinstance(block, Mapping):
        return None
    probabilistic = bool(block.get("probabilistic"))
    members: list[dict[str, Any]] = []
    for member in block.get("members") or []:
        if not isinstance(member, Mapping):
            continue
        entry = dict(member)
        entry["display"] = route_member_display(member, report_domain)
        entry["outcome"] = route_member_outcome(member, probabilistic=probabilistic)
        members.append(entry)
    view = dict(block)
    view["members"] = members
    view["more"] = max(0, route_members_total(record) - len(members))
    return view
