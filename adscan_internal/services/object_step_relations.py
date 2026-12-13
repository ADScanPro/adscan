"""Object → steps: every attack-graph edge grouped the way an operator reads it.

For one directory object (a user, group or computer), this is the single source
of truth for the three groups a relationship view shows, and an edge belongs to
exactly ONE of them:

* ``inbound`` — other principals with power OVER this object (who can take it
  over, who can act on it), including what reaches them through group
  membership;
* ``outbound`` — other objects this object has power over, including what it
  holds through the groups it belongs to (marked ``via_group``);
* ``in_place`` — edges whose source and target are this object: the steps that
  RAISE control on the object itself (a session's credentials read, a service
  login escalated to SYSTEM). An in-place edge matches both directions by
  construction, so it is listed only here, never duplicated into inbound or
  outbound.

The grouping rules (the category of each edge, direct vs via-group, the stage an
in-place step moves the object through) live here once, dependency-light, so the
CLI/report and the web CTEM consume the SAME derivation and cannot drift
(CLAUDE.md § "Object ↔ finding ↔ route relations — one matcher, never a second").
The web service is a thin caller: it loads the edges, the route counts and the
membership closure from its store and hands them here as plain values.

Two SSOTs are reused and never re-implemented:

* the edge CATEGORY comes from :func:`edge_kind.classify_edge_kind` (injected so
  this module stays swappable, defaulting to the real classifier);
* the in-place STAGE transition comes from the object-state-track vocabulary
  (:mod:`adscan_core.reporting.object_state_track`): the stage a step leaves the
  object in, read through the catalog-backed ``resulting_state`` provider. When
  no provider is installed (the appliance backend bundles no attack-step
  catalog), an in-place control/credential step degrades to the honest generic
  transition ``access -> compromised`` using the SAME stage labels, never an
  invented one.

Dependency-light: stdlib, :mod:`adscan_internal.services.edge_kind`, and
:mod:`adscan_core.reporting.object_state_track`. Listed in
``adscan_web/backend/appliance-backend-modules.manifest``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from adscan_core.attack_graph_edge_identity import SHARE_ACCESS_RELATION_KEYS
from adscan_core.reporting.object_state_track import (
    EXECUTED_STEP_STATUSES,
    HELD_STAGE,
    StepStateResolver,
    is_held_stage,
    stage_of_state,
    stage_words,
    step_semantics,
)
from adscan_internal.services.edge_kind import (
    EdgeKind,
    classify_edge_kind,
    control_strength_rank,
    edge_control_strength,
)

# ── Categories: what an edge DOES to the object it reaches ───────────────────
# Derived from the EdgeKind SSOT, not a parallel vocabulary. Ordered so the
# most consequential group renders first.
CATEGORY_COMPROMISE = "compromise"
CATEGORY_ACCESS = "access"
CATEGORY_POST_COMPROMISE = "post_compromise"
CATEGORY_MEMBERSHIP = "membership"
CATEGORY_TRUST = "trust"
CATEGORY_OTHER = "other"

#: Render order for the category groups within a direction.
CATEGORY_ORDER: tuple[str, ...] = (
    CATEGORY_COMPROMISE,
    CATEGORY_ACCESS,
    CATEGORY_POST_COMPROMISE,
    CATEGORY_MEMBERSHIP,
    CATEGORY_TRUST,
    CATEGORY_OTHER,
)

#: Client-facing heading per category (passes the writing gate; no tool names).
CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_COMPROMISE: "Takes control",
    CATEGORY_ACCESS: "Gains access",
    CATEGORY_POST_COMPROMISE: "Reads secrets after a foothold",
    CATEGORY_MEMBERSHIP: "Group membership",
    CATEGORY_TRUST: "Trust and structure",
    CATEGORY_OTHER: "Other relationships",
}

_KIND_TO_CATEGORY: dict[EdgeKind, str] = {
    EdgeKind.CONTROL: CATEGORY_COMPROMISE,
    EdgeKind.ESCALATION: CATEGORY_COMPROMISE,
    EdgeKind.AUTH: CATEGORY_ACCESS,
    EdgeKind.DERIVED: CATEGORY_POST_COMPROMISE,
    EdgeKind.MEMBERSHIP: CATEGORY_MEMBERSHIP,
    EdgeKind.TRUST: CATEGORY_TRUST,
    EdgeKind.UNKNOWN: CATEGORY_OTHER,
}

# ── Provenance: how the object comes to hold an outbound edge ────────────────
PROVENANCE_DIRECT = "direct"
PROVENANCE_VIA_GROUP = "via_group"


def edge_category(
    relation: str, *, kind_resolver: Callable[[str], EdgeKind] = classify_edge_kind
) -> str:
    """The relationship category of one edge ``relation`` (from the EdgeKind SSOT).

    The SMB share-access family (ReadShare / WriteShare / FullControlShare) is
    classified ``CONTROL`` by the EdgeKind SSOT because downstream techniques
    consume the capability, but it is a capability over a share RESOURCE, not
    control of the object: it reads as "Gains access", never "Takes control".
    The override is display-only and leaves the EdgeKind SSOT (severity,
    ordering) untouched.
    """
    if str(relation or "").strip().lower() in SHARE_ACCESS_RELATION_KEYS:
        return CATEGORY_ACCESS
    kind = kind_resolver(relation)
    return _KIND_TO_CATEGORY.get(kind, CATEGORY_OTHER)


@dataclass(frozen=True)
class GroupNode:
    """A group the focus object belongs to (for outbound via-group attribution).

    ``member_count`` and ``well_known`` describe the group so a renderer states
    the reach without auto-expanding a broad well-known population.
    """

    node_id: str
    label: str
    member_count: int | None = None
    well_known: bool = False


@dataclass(frozen=True)
class EdgeInput:
    """One attack-graph edge, as the caller read it from its store.

    ``source_node`` / ``target_node`` are the graph node-id strings the edge was
    stored under; the focus object and the group nodes are matched to them by
    exact node id (the graph's own join key), never by display name.
    ``*_member_count`` / ``*_well_known`` describe a group counterpart so an
    inbound group row states its reach without expanding it inline.
    """

    source_node: str
    target_node: str
    relation: str
    status: str = ""
    finding_id: str | None = None
    finding_key: str | None = None
    route_count: int = 0
    source_label: str = ""
    target_label: str = ""
    source_kind: str | None = None
    target_kind: str | None = None
    source_tier: str | None = None
    target_tier: str | None = None
    source_member_count: int | None = None
    target_member_count: int | None = None
    source_well_known: bool = False
    target_well_known: bool = False


@dataclass(frozen=True)
class RelationshipRow:
    """One inbound or outbound relationship between the object and a counterpart."""

    counterpart_node_id: str
    counterpart_label: str
    counterpart_kind: str | None
    counterpart_tier: str | None
    relation: str
    category: str
    provenance: str
    status: str
    finding_id: str | None
    finding_key: str | None
    route_count: int
    #: When the counterpart is a group, its member count and whether it is a
    #: broad well-known population (never expanded inline).
    counterpart_member_count: int | None = None
    counterpart_well_known: bool = False
    #: For a via-group outbound row, the group that confers the edge.
    via_group_node_id: str | None = None
    via_group_label: str | None = None
    #: Control strength rank for an access edge (higher = stronger host exec),
    #: used only to sort the access category; 0 for non-access edges.
    _strength_rank: int = 0
    #: How many identical stored edges (e.g. the same right granted on several
    #: shares of one host) this single row stands for.
    instance_count: int = 1


@dataclass(frozen=True)
class InPlaceRow:
    """One step that raises control ON the object itself (source == target).

    ``from_stage`` / ``to_stage`` are object-state-track stage keys; the labels
    and captions come from that SSOT verbatim. ``from_label`` is the prerequisite
    the reader must already hold, so the step reads "once you hold <from> on this
    object, this takes it to <to>", never "this is how it is compromised".
    """

    relation: str
    status: str
    finding_id: str | None
    finding_key: str | None
    route_count: int
    from_stage: str
    from_label: str
    from_caption: str
    to_stage: str
    to_label: str
    to_caption: str
    #: True when the stage mapping fell back to the generic access -> control
    #: transition because no attack-step-catalog provider was installed.
    stage_inferred: bool = False


@dataclass(frozen=True)
class CategoryGroup:
    """One category of rows within a direction, with its count."""

    category: str
    label: str
    count: int
    rows: tuple[RelationshipRow, ...]


@dataclass(frozen=True)
class DirectionGroups:
    """The category groups of one direction (inbound or outbound) plus a total."""

    total: int
    categories: tuple[CategoryGroup, ...]


@dataclass(frozen=True)
class ObjectRelationships:
    """The full three-group relationship view of one object."""

    inbound: DirectionGroups
    outbound: DirectionGroups
    in_place: tuple[InPlaceRow, ...]
    in_place_count: int


def _status_rank(status: str) -> int:
    """Higher = the status that should represent a merged row (proved beats tried)."""
    normalized = str(status or "").strip().lower()
    if normalized in EXECUTED_STEP_STATUSES:
        return 3
    if normalized in {"attempted", "failed", "error", "partial"}:
        return 2
    if normalized in {"blocked", "closed_by_configuration"}:
        return 1
    return 0


def _row_key(row: RelationshipRow) -> tuple[str, str, str, str]:
    """Stable identity of a relationship: who, what, how it is held."""
    return (
        row.counterpart_node_id,
        row.relation.strip().lower(),
        row.provenance,
        row.via_group_node_id or "",
    )


def _dedupe_rows(rows: Sequence[RelationshipRow]) -> list[RelationshipRow]:
    """Collapse stored duplicates of one relationship into a single row.

    The same (counterpart, relation, provenance, via-group) can be stored more
    than once (one edge per share, a re-ingested edge). The merged row keeps the
    strongest status, the widest route count and the first linked finding, and
    records how many stored edges it stands for.
    """
    merged: dict[tuple[str, str, str, str], RelationshipRow] = {}
    for row in rows:
        key = _row_key(row)
        current = merged.get(key)
        if current is None:
            merged[key] = row
            continue
        best = (
            row if _status_rank(row.status) > _status_rank(current.status) else current
        )
        merged[key] = replace(
            best,
            route_count=max(current.route_count, row.route_count),
            finding_id=current.finding_id or row.finding_id,
            finding_key=current.finding_key or row.finding_key,
            instance_count=current.instance_count + row.instance_count,
        )
    return list(merged.values())


def _group_by_category(rows: Sequence[RelationshipRow]) -> DirectionGroups:
    rows = _dedupe_rows(rows)
    buckets: dict[str, list[RelationshipRow]] = {}
    for row in rows:
        buckets.setdefault(row.category, []).append(row)
    categories: list[CategoryGroup] = []
    for category in CATEGORY_ORDER:
        bucket = buckets.get(category)
        if not bucket:
            continue
        # Access edges first by control strength (AdminTo before SQLAccess),
        # then every row deterministically by counterpart then relation.
        ordered = sorted(
            bucket,
            key=lambda r: (
                -r._strength_rank,
                r.counterpart_label.lower(),
                r.relation.lower(),
            ),
        )
        categories.append(
            CategoryGroup(
                category=category,
                label=CATEGORY_LABELS.get(category, category),
                count=len(ordered),
                rows=tuple(ordered),
            )
        )
    total = sum(group.count for group in categories)
    return DirectionGroups(total=total, categories=tuple(categories))


#: The stage a reader must already hold for an in-place step that reaches each
#: stage. The held stage's prerequisite is the generic ``access`` ("once you hold
#: access on this object, this takes control"), not a SQL-lane stage; the SQL
#: lane (``sql_access -> os_execution -> compromised``) only appears when the
#: catalog gives those intermediate stages per step.
_PREREQUISITE_STAGE: dict[str, str] = {
    HELD_STAGE: "access",
    "os_execution": "sql_access",
    "sql_access": "access",
    "access": "access",
}


def _prerequisite_stage(to_stage: str) -> str:
    """The stage a reader must already hold for an in-place step to reach ``to_stage``."""
    return _PREREQUISITE_STAGE.get(to_stage, "access")


def _in_place_stages(
    relation: str,
    *,
    kind: EdgeKind,
    state_resolver: StepStateResolver | None,
) -> tuple[str, str, bool]:
    """``(from_stage, to_stage, inferred)`` for an in-place edge.

    Uses the catalog-backed resulting-state provider when available; otherwise
    falls back to the generic ``access -> compromised`` transition for a control,
    escalation or post-compromise step (``inferred=True``).
    """
    semantics = step_semantics(relation, state_resolver)
    to_stage = stage_of_state(semantics.resulting_state) if semantics else None
    if to_stage is not None:
        return _prerequisite_stage(to_stage), to_stage, False
    if kind in (EdgeKind.CONTROL, EdgeKind.ESCALATION, EdgeKind.DERIVED):
        return "access", HELD_STAGE, True
    # An in-place edge of another kind (rare) stays on the access stage.
    return "access", "access", True


def build_object_relationships(
    *,
    focus_node_id: str,
    edges: Sequence[EdgeInput],
    closure_groups: Sequence[GroupNode] = (),
    kind_resolver: Callable[[str], EdgeKind] = classify_edge_kind,
    state_resolver: StepStateResolver | None = None,
) -> ObjectRelationships:
    """Group every edge of ``focus_node_id`` into inbound / outbound / in_place.

    ``edges`` is the union the caller gathered: every edge whose source or target
    is ``focus_node_id``, plus every edge whose source is one of
    ``closure_groups`` (candidate outbound-via-group). Each edge lands in exactly
    one group:

    * source and target both the focus → ``in_place`` (a stage transition);
    * target the focus → ``inbound`` (another principal's power over the object);
    * source the focus → ``outbound`` (the object's power, provenance ``direct``);
    * source a closure group (and neither endpoint the focus) → ``outbound``
      with provenance ``via_group``, deduplicated against an identical direct
      outbound edge.
    """
    group_by_node: dict[str, GroupNode] = {g.node_id: g for g in closure_groups}

    in_place: list[InPlaceRow] = []
    inbound: list[RelationshipRow] = []
    outbound: list[RelationshipRow] = []
    # (relation, target) of direct outbound edges, so a via-group duplicate is
    # dropped rather than listed twice.
    direct_outbound_keys: set[tuple[str, str]] = set()

    for edge in edges:
        is_source = edge.source_node == focus_node_id
        is_target = edge.target_node == focus_node_id
        kind = kind_resolver(edge.relation)
        category = edge_category(edge.relation, kind_resolver=kind_resolver)

        if is_source and is_target:
            from_stage, to_stage, inferred = _in_place_stages(
                edge.relation, kind=kind, state_resolver=state_resolver
            )
            from_words = stage_words(from_stage)
            to_words = stage_words(to_stage)
            in_place.append(
                InPlaceRow(
                    relation=edge.relation,
                    status=edge.status,
                    finding_id=edge.finding_id,
                    finding_key=edge.finding_key,
                    route_count=edge.route_count,
                    from_stage=from_stage,
                    from_label=from_words.label,
                    from_caption=from_words.caption,
                    to_stage=to_stage,
                    to_label=to_words.label,
                    to_caption=to_words.caption,
                    stage_inferred=inferred,
                )
            )
            continue

        strength = (
            control_strength_rank(edge_control_strength(edge.relation))
            if kind is EdgeKind.AUTH
            else 0
        )

        if is_target:
            inbound.append(
                RelationshipRow(
                    counterpart_node_id=edge.source_node,
                    counterpart_label=edge.source_label or edge.source_node,
                    counterpart_kind=edge.source_kind,
                    counterpart_tier=edge.source_tier,
                    relation=edge.relation,
                    category=category,
                    provenance=PROVENANCE_DIRECT,
                    status=edge.status,
                    finding_id=edge.finding_id,
                    finding_key=edge.finding_key,
                    route_count=edge.route_count,
                    counterpart_member_count=edge.source_member_count,
                    counterpart_well_known=edge.source_well_known,
                    _strength_rank=strength,
                )
            )
            continue

        if is_source:
            direct_outbound_keys.add((edge.relation, edge.target_node))
            outbound.append(
                RelationshipRow(
                    counterpart_node_id=edge.target_node,
                    counterpart_label=edge.target_label or edge.target_node,
                    counterpart_kind=edge.target_kind,
                    counterpart_tier=edge.target_tier,
                    relation=edge.relation,
                    category=category,
                    provenance=PROVENANCE_DIRECT,
                    status=edge.status,
                    finding_id=edge.finding_id,
                    finding_key=edge.finding_key,
                    route_count=edge.route_count,
                    counterpart_member_count=edge.target_member_count,
                    counterpart_well_known=edge.target_well_known,
                    _strength_rank=strength,
                )
            )
            continue

        # Neither endpoint is the focus: a candidate via-group outbound edge
        # (source is a group the focus belongs to).
        group = group_by_node.get(edge.source_node)
        if group is None:
            continue
        outbound.append(
            RelationshipRow(
                counterpart_node_id=edge.target_node,
                counterpart_label=edge.target_label or edge.target_node,
                counterpart_kind=edge.target_kind,
                counterpart_tier=edge.target_tier,
                relation=edge.relation,
                category=category,
                provenance=PROVENANCE_VIA_GROUP,
                status=edge.status,
                finding_id=edge.finding_id,
                finding_key=edge.finding_key,
                route_count=edge.route_count,
                counterpart_member_count=edge.target_member_count,
                counterpart_well_known=edge.target_well_known,
                via_group_node_id=group.node_id,
                via_group_label=group.label,
                _strength_rank=strength,
            )
        )

    # Drop a via-group outbound row duplicated by a direct outbound edge of the
    # same (relation, target): the object already holds it directly.
    deduped_outbound = [
        row
        for row in outbound
        if not (
            row.provenance == PROVENANCE_VIA_GROUP
            and (row.relation, row.counterpart_node_id) in direct_outbound_keys
        )
    ]

    unique_in_place: dict[str, InPlaceRow] = {}
    for step in in_place:
        key = step.relation.strip().lower()
        current = unique_in_place.get(key)
        if current is None or _status_rank(step.status) > _status_rank(current.status):
            unique_in_place[key] = (
                replace(step, route_count=max(step.route_count, current.route_count))
                if current
                else step
            )
        else:
            unique_in_place[key] = replace(
                current, route_count=max(step.route_count, current.route_count)
            )
    in_place = list(unique_in_place.values())

    return ObjectRelationships(
        inbound=_group_by_category(inbound),
        outbound=_group_by_category(deduped_outbound),
        in_place=tuple(in_place),
        in_place_count=len(in_place),
    )


__all__ = [
    "CATEGORY_ACCESS",
    "CATEGORY_COMPROMISE",
    "CATEGORY_LABELS",
    "CATEGORY_MEMBERSHIP",
    "CATEGORY_ORDER",
    "CATEGORY_OTHER",
    "CATEGORY_POST_COMPROMISE",
    "CATEGORY_TRUST",
    "CategoryGroup",
    "DirectionGroups",
    "EdgeInput",
    "GroupNode",
    "InPlaceRow",
    "ObjectRelationships",
    "PROVENANCE_DIRECT",
    "PROVENANCE_VIA_GROUP",
    "RelationshipRow",
    "build_object_relationships",
    "edge_category",
    "is_held_stage",
]
