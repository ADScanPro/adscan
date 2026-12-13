"""Resolve the severity-model facts of attack-graph edges (spec 2026-12-07, section 4).

The ONE place that reads the engine's SSOTs to build
:class:`adscan_core.severity_model.InstanceFacts` for a graph edge:

* tier jump from the stamped privilege tier through ``compromise_class.tier_crossing``
  (the same reading the finding gate and the choke points use), Tier 0 direct vs
  escalation-capable from ``node_stamped_privilege_tier``;
* reach from the account population SSOT (``graph_queries.inventories``) and the
  SID membership closure (``share_effective_readers.SidMembership``, nested groups
  and the primary group included): the accounts that can exercise the step
  DIRECTLY, i.e. the holders of the right, or the symbolic population when the
  right is held by one (Authenticated Users, Domain Users). Never the accounts
  that start some route passing through the edge: no finding is raised because
  of where it leads; the route is reported on its own (founder rule,
  2026-12-09). The canonical domain listing (``attack_paths_snapshot.json``) is
  read only to count the routes an edge STARTS, which the card shows beside the
  grade;
* evidence from the step status, account facts from the target account node.

The result is a list of vectors stamped on the finding (``details`` key
:data:`SEVERITY_INSTANCES_DETAIL_KEY`); ``technical_report.stamp_adscan_severity``
grades them with the pure model, so every surface reads one grade.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from adscan_core.reporting.unauthenticated_entry import (
    UNAUTHENTICATED_ENTRY_KIND,
    is_unauthenticated_entry_label,
)
from adscan_core.severity_model import (
    AccountFacts,
    InstanceFacts,
    Jump,
    evidence_for_status,
    jump_for,
    reach_for,
)
from adscan_core.severity_model.finding import SEVERITY_INSTANCES_DETAIL_KEY  # noqa: F401 - re-exported
from adscan_core.severity_model.tables import (
    CREDENTIAL_EXPOSURE_TECHNIQUES,
    FOUND_CREDENTIAL_TECHNIQUES,
    NON_MANAGED_CREDENTIAL_TECHNIQUES,
    OLD_PASSWORD_DAYS,
    WORDLIST_TECHNIQUES,
    Evidence,
    normalize_technique,
)
from adscan_core.severity_model.vector import encode
from adscan_internal.services.share_effective_readers import is_symbolic_population


#: Per-finding cap on stamped instances (memory is bounded by the edges the
#: finding already lists; this only bounds the persisted record). The worst
#: instances are kept and the overflow is counted.
MAX_STAMPED_INSTANCES = 2000

#: How many reacher names a stamped instance carries for the card (review item 4).
_REACH_SAMPLE = 8

_FILETIME_EPOCH_DIFF = 11644473600
_AES_BITS = 0x18
_RC4_BIT = 0x04


def _norm_sid(value: Any) -> str:
    return str(value or "").strip().upper()


def _node_sid(node_id: str, node: Mapping[str, Any] | None) -> str:
    if isinstance(node, Mapping):
        sid = node.get("objectId") or (node.get("properties") or {}).get("objectid")
        if sid:
            return _norm_sid(sid)
    tail = node_id.split(":", 1)[1] if node_id.lower().startswith("name:") else node_id
    return _norm_sid(tail) if _norm_sid(tail).startswith("S-1-") else ""


def _tier_token(node: Mapping[str, Any] | None, tier_number: int | None) -> str:
    """The model's tier token for one endpoint (Tier 0 split by directness)."""
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        PrivilegeTier,
        node_stamped_privilege_tier,
    )

    if tier_number == 0:
        stamped = node_stamped_privilege_tier(node)
        if stamped is PrivilegeTier.TIER0_ESCALATION_CAPABLE:
            return "tier0_escalation_capable"
        return "tier0_direct"
    if tier_number == 1:
        return "tier1"
    return "tier2"


def _filetime_to_datetime(value: Any) -> datetime | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    seconds = number / 10_000_000 - _FILETIME_EPOCH_DIFF
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _parse_iso(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@dataclass
class SeverityContext:
    """Per-domain lookups built once for every edge of a sync pass."""

    nodes_map: Mapping[str, Any]
    population: frozenset[str]
    membership: Any
    #: ``(from label, relation, to label)`` -> number of domain-listing routes
    #: whose FIRST step is this edge (review item B5).
    route_first_steps: dict[tuple[str, str, str], int] = field(default_factory=dict)
    #: Upper-cased start label -> number of domain-listing routes that START at
    #: that account (display only: the routes an exposed account starts).
    route_starts: dict[str, int] = field(default_factory=dict)
    #: SID -> display label, for the reacher sample (review item B4).
    sid_labels: Mapping[str, str] = field(default_factory=dict)

    def label_for_sid(self, sid: str) -> str:
        return self.sid_labels.get(sid, sid)

    def reachers_of(self, source_id: str) -> frozenset[str] | None:
        """Population SIDs that hold the right through the source (``None`` = unknown)."""
        node = self.nodes_map.get(source_id)
        sid = _node_sid(source_id, node if isinstance(node, Mapping) else None)
        if not sid:
            return None
        leaves = self.membership.leaves(sid)
        if leaves is None:
            return None
        return frozenset(s for s in leaves if s in self.population)


def _route_first_steps(
    snapshot_paths: Iterable[Mapping[str, Any]],
) -> dict[tuple[str, str, str], int]:
    """``(from, relation, to)`` -> how many domain routes START with that edge.

    Display only (review item B5, and the pentester's condition for grading a
    roast by the account's assigned tier): the card states the routes an edge
    starts beside its grade. It never feeds the reach, which is the holders of
    the right alone.
    """
    first_steps: dict[tuple[str, str, str], int] = {}
    for path in snapshot_paths:
        nodes = path.get("nodes")
        relations = path.get("relations")
        if not isinstance(nodes, list) or not isinstance(relations, list) or len(nodes) < 2:
            continue
        if not relations:
            continue
        key = (str(nodes[0]).strip().upper(), normalize_technique(relations[0]), str(nodes[1]).strip().upper())
        first_steps[key] = first_steps.get(key, 0) + 1
    return first_steps


def _route_starts(snapshot_paths: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Start label -> how many domain routes start at that account (display only).

    The card of a step that exposes an account's credential (a roast) states the
    routes that account starts, so a Low roast of an account that opens a route
    is never triaged away (fourth review, item 10). It never feeds the grade.
    """
    starts: dict[str, int] = {}
    for path in snapshot_paths:
        nodes = path.get("nodes")
        if not isinstance(nodes, list) or len(nodes) < 2:
            continue
        label = str(nodes[0]).strip().upper()
        if label:
            starts[label] = starts.get(label, 0) + 1
    return starts


def load_route_snapshot(workspace_dir: str | None, domain: str) -> list[Mapping[str, Any]]:
    """The canonical domain listing's routes (``attack_paths_snapshot.json``), or ``[]``."""
    if not workspace_dir:
        return []
    path = os.path.join(workspace_dir, "domains", domain, "attack_paths_snapshot.json")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    paths = data.get("paths") if isinstance(data, dict) else None
    return [p for p in paths or [] if isinstance(p, Mapping)]


def build_severity_context(
    graph: Mapping[str, Any],
    domain: str,
    *,
    route_paths: Iterable[Mapping[str, Any]] = (),
) -> SeverityContext:
    """Population, membership and route reach for one domain's graph."""
    from adscan_internal.services.compromise_class import node_is_tier0_by_stamped_label  # noqa: PLC0415
    from adscan_internal.services.graph_queries.inventories import get_account_population_nodes  # noqa: PLC0415
    from adscan_internal.services.share_effective_readers import SidMembership  # noqa: PLC0415

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    population = frozenset(
        sid
        for node in get_account_population_nodes(dict(graph), domain)
        if not node_is_tier0_by_stamped_label(node)
        and (sid := _node_sid(str(node.get("id") or ""), node))
    )
    membership = SidMembership(nodes_map, edges)
    route_paths = list(route_paths)
    first_steps = _route_first_steps(route_paths)
    sid_labels: dict[str, str] = {}
    for node_id, node in nodes_map.items():
        if isinstance(node, Mapping):
            sid = _node_sid(str(node_id), node)
            if sid and sid in population:
                sid_labels[sid] = str(node.get("label") or node_id)
    return SeverityContext(
        nodes_map=nodes_map,
        population=population,
        membership=membership,
        route_first_steps=first_steps,
        route_starts=_route_starts(route_paths),
        sid_labels=sid_labels,
    )


def _account_facts(technique: str, target: Mapping[str, Any] | None, edge: Mapping[str, Any]) -> AccountFacts | None:
    """Facts of the account a credential-exposing step exposes (spec section 3.3)."""
    if technique not in CREDENTIAL_EXPOSURE_TECHNIQUES or not isinstance(target, Mapping):
        return None
    from adscan_internal.services.graph_queries.inventories import is_managed_service_account  # noqa: PLC0415

    props = target.get("properties") if isinstance(target.get("properties"), Mapping) else {}
    evidence = evidence_for_status(edge.get("status"))
    enc = props.get("msds-supportedencryptiontypes", props.get("supportedencryptiontypes"))
    try:
        enc_value = int(enc) if enc not in (None, "") else None
    except (TypeError, ValueError):
        enc_value = None
    proven = evidence is Evidence.PROVEN
    key = normalize_technique(technique)

    # A credential FOUND in a share / description / GPP is read, not cracked: no
    # crack / wordlist / managed facts apply, only whether it authenticated
    # (review item 8, 2026-12-07).
    if key in FOUND_CREDENTIAL_TECHNIQUES:
        return AccountFacts(verified=proven)

    aes_only = bool(enc_value is not None and enc_value & _AES_BITS and not enc_value & _RC4_BIT)
    reference = _parse_iso(edge.get("last_seen")) or datetime.now(timezone.utc)
    pwd_set = _filetime_to_datetime(props.get("pwdlastset"))
    old_password = bool(pwd_set and (reference - pwd_set).days >= OLD_PASSWORD_DAYS)
    kind = str(target.get("kind") or "").strip().lower()
    # A reduction to the NT hash, a pre-2000 default, a timeroast of a machine
    # account: NOT a managed/generated password that resists cracking — the
    # managed flag must not deflate them (review item 8).
    managed = (
        key not in NON_MANAGED_CREDENTIAL_TECHNIQUES
        and (kind == "computer" or bool(is_managed_service_account(props)))
    )
    return AccountFacts(
        cracked=proven,
        aes_only=aes_only,
        old_password=old_password,
        wordlist_failed=evidence is Evidence.ATTEMPTED and key in WORDLIST_TECHNIQUES,
        managed_password=managed,
        verified=False,
    )


_PRINCIPAL_KINDS = frozenset({"user", "group", "computer", UNAUTHENTICATED_ENTRY_KIND.lower()})


def _is_principal_source(source_id: str, source: Mapping[str, Any] | None) -> bool:
    """Whether an edge's source is a principal that can exercise a step."""
    if _node_sid(source_id, source):
        return True
    if source is None:
        return False
    kind = source.get("kind") or source.get("type") or ""
    kinds = [str(k).lower() for k in kind] if isinstance(kind, (list, tuple)) else [str(kind).lower()]
    return bool(set(kinds) & _PRINCIPAL_KINDS) or is_unauthenticated_entry_label(source.get("label"))


_HELD_WITHOUT_CREDENTIAL = "unauthenticated"
_HELD_BY_EVERY_ACCOUNT = "every_account"

#: Techniques whose right every account holds by protocol (never an ACE), keyed
#: by the canonical technique key: who can exercise the step regardless of the
#: principal the graph happens to draw it from.
_PROTOCOL_RIGHT_HOLDERS: dict[str, str] = {
    "kerberoasting": _HELD_BY_EVERY_ACCOUNT,
    "asreproasting": _HELD_WITHOUT_CREDENTIAL,
    "timeroasting": _HELD_WITHOUT_CREDENTIAL,
}


@dataclass
class ReachDetail:
    """How many of the population can exercise the step, and a sample of who.

    ``reachers`` and ``population`` are counts over the enabled non-Tier-0
    account population (the KPI population); ``sample`` is up to a few reacher
    labels for the card, ``overflow`` the rest (review item 4). ``unauthenticated``
    reads as "anyone with network access, no account needed".
    """

    reachers: int
    population: int
    sample: tuple[str, ...]
    overflow: int
    unauthenticated: bool
    symbolic: bool


def facts_for_edge(ctx: SeverityContext, edge: Mapping[str, Any]) -> InstanceFacts | None:
    """The facts of one edge, or ``None`` when it is not a finding (no upward jump)."""
    result = _facts_and_reach(ctx, edge)
    return result[0] if result else None


def _facts_and_reach(
    ctx: SeverityContext, edge: Mapping[str, Any]
) -> tuple[InstanceFacts, ReachDetail] | None:
    from adscan_internal.services.compromise_class import tier_crossing  # noqa: PLC0415

    relation = str(edge.get("relation") or "")
    technique = normalize_technique(relation)
    source_id = str(edge.get("from") or "")
    target_id = str(edge.get("to") or "")
    source = ctx.nodes_map.get(source_id)
    target = ctx.nodes_map.get(target_id)
    source = source if isinstance(source, Mapping) else None
    target = target if isinstance(target, Mapping) else None
    if not _is_principal_source(source_id, source):
        # A host-property observation the scanner recorded as an edge from
        # itself (``Ntlmv1Enabled`` from ``ADscan``): no principal holds it, so
        # it is a configuration finding graded by its own rules, not a step.
        return None
    crossing = tier_crossing(source, target, relation)
    jump = jump_for(
        _tier_token(source, crossing.source_tier),
        _tier_token(target, crossing.target_tier),
        technique,
    )
    if jump is Jump.NONE:
        return None

    notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else {}
    unauthenticated = bool(
        (source and str(source.get("kind") or "") == UNAUTHENTICATED_ENTRY_KIND)
        or (source and is_unauthenticated_entry_label(source.get("label")))
        or notes.get("unauthenticated_reachable")
    )
    source_sid = _node_sid(source_id, source)
    symbolic = bool(source_sid and is_symbolic_population(source_sid))
    # The holders of the right, through the membership closure. A route that
    # passes through the edge never widens it: the step is graded for who can
    # take it directly, the route for where it leads (founder rule, 2026-12-09).
    reachers = set(ctx.reachers_of(source_id) or ())
    # A roast's right is a property of the protocol, not an ACE: every
    # authenticated account can request a service ticket, and an AS-REP or a
    # timeroast needs no credential at all. Whichever principal the graph drew
    # the edge from, the reach is that population (fourth review, F6).
    protocol_holders = _PROTOCOL_RIGHT_HOLDERS.get(technique)
    if protocol_holders == _HELD_WITHOUT_CREDENTIAL:
        unauthenticated = True
    elif protocol_holders == _HELD_BY_EVERY_ACCOUNT:
        symbolic = True
        reachers = set(ctx.population)
    reach = reach_for(
        reachers=len(reachers),
        population=len(ctx.population),
        symbolic_broad=symbolic,
        unauthenticated=unauthenticated,
    )
    facts = InstanceFacts(
        technique=technique,
        jump=jump,
        reach=reach,
        evidence=evidence_for_status(edge.get("status")),
        account=_account_facts(technique, target, edge),
    )
    sample_sids = sorted(reachers)[:_REACH_SAMPLE]
    detail = ReachDetail(
        reachers=len(reachers),
        population=len(ctx.population),
        sample=tuple(ctx.label_for_sid(sid) for sid in sample_sids),
        overflow=max(0, len(reachers) - len(sample_sids)),
        unauthenticated=unauthenticated,
        symbolic=symbolic,
    )
    return facts, detail


def severity_instances_for_edges(ctx: SeverityContext, edges: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One row per gradable edge, worst first.

    Each row carries the vector and endpoints, the reach numbers (``reach_n`` of
    ``reach_population``, or ``unauthenticated``) with a sample of who can use it
    (``reachers``), ``routes_to_domain``: how many domain-listing routes have
    this edge as their first step (review items 4 and 5), and
    ``account_routes``: for a step that exposes a credential, how many routes
    the exposed account starts (fourth review, item 10).
    """
    from adscan_core.severity_model import InstanceGrade, grade_instance  # noqa: PLC0415

    rows: list[tuple[tuple[int, int, float, float], dict[str, Any]]] = []
    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        result = _facts_and_reach(ctx, edge)
        if result is None:
            continue
        facts, detail = result
        grade = grade_instance(facts)
        if not isinstance(grade, InstanceGrade):
            continue
        source = ctx.nodes_map.get(str(edge.get("from") or "")) or {}
        target = ctx.nodes_map.get(str(edge.get("to") or "")) or {}
        key = (
            str(source.get("label") or "").strip().upper(),
            normalize_technique(edge.get("relation")),
            str(target.get("label") or "").strip().upper(),
        )
        row: dict[str, Any] = {
            "vector": encode(facts),
            "from": str(source.get("label") or edge.get("from") or ""),
            "to": str(target.get("label") or edge.get("to") or ""),
            "relation": str(edge.get("relation") or ""),
            "reach_n": detail.reachers,
            "reach_population": detail.population,
            "reachers": list(detail.sample),
            "reachers_overflow": detail.overflow,
            "unauthenticated": detail.unauthenticated,
            "symbolic": detail.symbolic,
            "routes_to_domain": ctx.route_first_steps.get(key, 0),
            # The routes the exposed account starts, for a step that exposes a
            # credential (display only, item 10).
            "account_routes": ctx.route_starts.get(key[2], 0)
            if facts.technique_key in CREDENTIAL_EXPOSURE_TECHNIQUES
            else 0,
        }
        rows.append((grade.order_key, row))
    rows.sort(key=lambda r: (r[0], r[1]["vector"]), reverse=True)
    seen: set[tuple[str, str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for _, row in rows:
        identity = (row["vector"], row["from"], row["to"], row["relation"])
        if identity in seen:
            continue
        seen.add(identity)
        out.append(row)
    return out[:MAX_STAMPED_INSTANCES]
