"""The one tier-finalisation step of the attack graph (post-overlay).

Two things must hold for every principal's Privilege Tier, whatever the order
in which the build produced the graph's edges:

1. **Tier by administrative control, order-independent** (spec
   ``2026-12-08-tier-policy-and-privilege-concentration-ssot`` section 4). A
   principal that administers a host BY GRANT (``AdminTo`` / ``SQLAdmin``,
   ``compromise_class.relation_is_admin_grant``) inherits the host's tier: a
   Tier 1 server makes it Tier 1, a domain controller Tier 0 direct, a CA Tier 0
   escalation-capable. A group holding the grant confers it on itself and its
   members only when it is ROLE-sized (``privilege_population_model.group_scope``,
   by size, never by name); a POPULATION-sized group (Domain Users, or a group
   larger than a role could be) confers nothing and the grant stays a finding.
   Likewise a population nested into a Tier 0 group does not make its members
   Tier 0 (the nesting is the finding). Done here, over the FINAL graph, because
   an admin grant the build derives later (``SQLAdmin``, a runtime edge) must
   count exactly like one the collector saw.

   An ``AdminTo`` onto a WRITABLE domain controller is not a grant: a DC has no
   local account database, so its local Administrators IS the domain's
   BUILTIN\\Administrators and the collector's SAMR read of it is that
   membership, graded by the ``MemberOf`` edge. A grant onto a Tier 0 host that
   is not a writable DC (a CA server, an RODC and its delegated administrator)
   makes the holder "Tier 0 by control": counted in the Tier 0 inventory with
   the host named, never a standalone finding (founder decision 2026-12-09).

   A GROUP is graded by its own transitive membership too (the stamp sites read
   only its identity): a custom group nested in Administrators is Tier 0 direct,
   as every user in it already is.

2. **A client's tier override is honoured** (spec
   ``2026-12-08-client-tier-override-end-to-end``). The overrides come from
   ``<workspace>/tier_overrides.json`` (``adscan_core.tier_override``), are
   judged by the SAME guard the web enforces (deterministic Tier 0 locked,
   broad identities refused) against the ENGINE verdict, and win over it.

Re-gradable and idempotent, because it runs on every build AND every time the
runtime facade re-runs the post-overlay passes on the live graph:

* an applied override keeps the engine verdict in ``privilege_tier_override``
  (``engine_tier`` / ``engine_basis``) and every run starts by restoring it, so
  an override removed from the file goes away on the next build;
* a floor this step raised keeps the tier it raised from in
  ``tier_admin_floor.base_tier`` (and ``via``: the grant, the host and its tier,
  the group); a population demotion keeps its base in
  ``tier_population_demotion``; every run restores both first, so a grant or a
  nesting that left the graph stops counting.

Runs right after the membership-aware backfill and BEFORE Tier 0 by delegation,
classification, the Tier-0-source prune and the finding gate, which all read
the tiers it finalises.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from adscan_core.tier_override import (
    CLIENT_OVERRIDE_BASIS,
    EMPTY_TIER_OVERRIDES,
    OVERRIDE_PROPERTY,
    TierGroupFloor,
    TierMember,
    TierOverrideRecord,
    TierOverrideSet,
    TierSubject,
    engine_verdict,
    evaluate_change,
    is_broad_identity,
    normalize_tier,
    tier_rank,
)

#: Node property: the tier this step's admin-grant floor raised the node FROM.
ADMIN_FLOOR_PROPERTY = "tier_admin_floor"

#: Node property: a user's tier before a population nesting stopped conferring Tier 0.
POPULATION_DEMOTION_PROPERTY = "tier_population_demotion"

#: Node property on a group that holds an admin grant: ROLE or POPULATION, and why.
PRIVILEGE_SCOPE_PROPERTY = "privilege_scope"

#: Node property on a population-sized group nested into a Tier 0 group.
POPULATION_NESTING_PROPERTY = "tier0_population_nesting"

#: Graph root key: what the override pass did, for the report and the web.
TIER_OVERRIDES_GRAPH_KEY = "tier_overrides"

_OBJECT_TYPE_BY_KIND = {"user": "user", "computer": "computer", "group": "group"}


@dataclass
class TierFinalizationReport:
    """What one run changed (counts) and the per-override outcome."""

    floored: int = 0
    demoted: int = 0
    population_admin_groups: list[dict[str, Any]] = field(default_factory=list)
    population_nestings: list[dict[str, Any]] = field(default_factory=list)
    applied: list[dict[str, Any]] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    unmatched: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            "tier_admin_floored": self.floored,
            "tier_population_demoted": self.demoted,
            "tier_overrides_applied": len(self.applied),
            "tier_overrides_refused": len(self.refused),
        }


def _props(node: dict[str, Any]) -> dict[str, Any]:
    props = node.get("properties")
    if not isinstance(props, dict):
        props = {}
        node["properties"] = props
    return props


def _kind(node: Mapping[str, Any]) -> str:
    return str(node.get("kind") or "").strip().lower()


def _restore_engine_verdicts(nodes: Mapping[str, Any]) -> None:
    """Undo what an earlier run of this step wrote, so every run starts clean."""
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        props = node.get("properties")
        if not isinstance(props, dict):
            continue
        applied = props.pop(OVERRIDE_PROPERTY, None)
        if isinstance(applied, Mapping):
            _write_tier(props, applied.get("engine_tier"), applied.get("engine_basis"))
        floor = props.pop(ADMIN_FLOOR_PROPERTY, None)
        if isinstance(floor, Mapping):
            _write_tier(props, floor.get("base_tier"), floor.get("base_basis"))
        demotion = props.pop(POPULATION_DEMOTION_PROPERTY, None)
        if isinstance(demotion, Mapping):
            _write_tier(props, demotion.get("base_tier"), demotion.get("base_basis"))
        props.pop(PRIVILEGE_SCOPE_PROPERTY, None)
        props.pop(POPULATION_NESTING_PROPERTY, None)


def _write_tier(props: dict[str, Any], tier: Any, basis: Any) -> None:
    if tier:
        props["privilege_tier"] = str(tier)
    else:
        props.pop("privilege_tier", None)
    if basis:
        props["privilege_tier_basis"] = str(basis)
    else:
        props.pop("privilege_tier_basis", None)


def _node_identity(node: Mapping[str, Any]) -> tuple[str, str, list[str]]:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    sid = str(
        node.get("objectId") or node.get("object_id") or props.get("objectid") or props.get("sid") or ""
    ).strip()
    label = str(node.get("label") or "")
    domain = str(props.get("domain") or (label.rsplit("@", 1)[1] if "@" in label else "")).strip().lower()
    names = [
        str(value)
        for value in (
            props.get("samaccountname"),
            props.get("name"),
            props.get("dnshostname"),
            label,
            node.get("name"),
        )
        if value
    ]
    return sid, domain, names


def _apply_overrides(
    index: "_GraphIndex",
    overrides: TierOverrideSet,
    report: TierFinalizationReport,
    *,
    kinds: frozenset[str],
    seen: set[int],
) -> None:
    """Apply the overrides whose object is of ``kinds`` through the shared guard.

    Groups go first, parents before children, so a group's tier (the client's
    included) is the floor of everything nested in it when that is evaluated.
    A group override propagates: raising it raises its nested members to at least
    that tier; lowering it lowers only the members whose tier came from it.
    """
    nodes = index.nodes
    matched: list[tuple[str, dict[str, Any], TierOverrideRecord]] = []
    for node_id, node in nodes.items():
        if not isinstance(node, dict):
            continue
        object_type = _OBJECT_TYPE_BY_KIND.get(_kind(node))
        if object_type is None or object_type not in kinds:
            continue
        sid, domain, names = _node_identity(node)
        record = overrides.lookup(object_type=object_type, sid=sid, domain=domain, names=names)
        if record is None:
            continue
        seen.add(id(record))
        matched.append((node_id, node, record))
    order = {"group": 0, "computer": 1, "user": 2}
    matched.sort(key=lambda item: (order.get(_kind(item[1]), 3), len(index.ancestors(item[0]))))
    for node_id, node, record in matched:
        props = _props(node)
        engine_tier, engine_basis = engine_verdict(node)
        subject = _subject_for(index, node_id, node, engine_tier, engine_basis)
        decision = evaluate_change(subject, record.tier)
        entry = _outcome_entry(record, node, engine_tier, engine_basis)
        if not decision.allowed:
            entry["refused_reason"] = decision.reason_code
            report.refused.append(entry)
            continue
        if decision.warnings:
            entry["warnings"] = [warning.code for warning in decision.warnings]
        if decision.effect is not None:
            entry["effect"] = {
                "raised": decision.effect.raised,
                "lowered": decision.effect.lowered,
                "kept": decision.effect.kept,
            }
        report.applied.append(entry)
        props[OVERRIDE_PROPERTY] = _provenance(record, engine_tier, engine_basis)
        if record.tier != engine_tier:
            props["privilege_tier"] = record.tier
        props["privilege_tier_basis"] = CLIENT_OVERRIDE_BASIS
        if _kind(node) == "group":
            _propagate_group_override(index, node_id, node, record)


def _subject_for(
    index: "_GraphIndex", node_id: str, node: Mapping[str, Any], engine_tier: Any, engine_basis: Any
) -> TierSubject:
    """The guard's view of a graph node: verdict, built-in role, group floor, members."""
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        target_is_domain_controller,
    )

    sid, _domain, names = _node_identity(node)
    kind = _kind(node)
    members: tuple[TierMember, ...] = ()
    if kind == "group":
        label = _label(node)
        members = tuple(
            TierMember(
                name=_label(nodes_member),
                tier=normalize_tier(_props(nodes_member).get("privilege_tier")),
                floor_without_group=_floor_without_group(nodes_member, label),
                is_account=_kind(nodes_member) in {"user", "computer"},
            )
            for nodes_member in (
                index.nodes.get(member_id) for member_id in sorted(index.descendants(node_id))
            )
            if isinstance(nodes_member, dict)
        )
    return TierSubject(
        object_type=_OBJECT_TYPE_BY_KIND.get(kind, kind),
        name=names[0] if names else _label(node),
        engine_tier=engine_tier,
        engine_basis=engine_basis,
        sid=sid,
        domain_controller=kind == "computer" and target_is_domain_controller(node),
        group_floor=_group_floor(index, node_id),
        members=members,
        broad_identity=_symbolic_broad(node),
    )


def _group_floor(index: "_GraphIndex", node_id: str) -> TierGroupFloor | None:
    """The highest tier ``node_id`` holds through a group (nested), with that group.

    A population nested into a Tier 0 group confers nothing (section 4.4), so those
    nesting edges are not followed.
    """
    best: tuple[int, int, str, str] | None = None
    direct = index.parents.get(node_id, set())
    for group_id in index.ancestors(node_id, skip_edges=index.population_nesting_edges):
        group = index.nodes.get(group_id)
        if not isinstance(group, Mapping):
            continue
        props = group.get("properties") if isinstance(group.get("properties"), Mapping) else {}
        tier = normalize_tier((props or {}).get("privilege_tier"))
        rank = tier_rank(tier)
        if rank == 0 or tier is None:
            continue
        key = (rank, 1 if group_id in direct else 0, _group_display(group), tier)
        if best is None or key[:2] > best[:2]:
            best = key
    if best is None:
        return None
    return TierGroupFloor(group_name=best[2], tier=best[3])


def _group_display(group: Mapping[str, Any]) -> str:
    """The group's client-prose name (the principal-display SSOT, never the raw label)."""
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        humanize_principal_for_prose,
    )

    props = group.get("properties") if isinstance(group.get("properties"), Mapping) else {}
    return humanize_principal_for_prose(
        label=_label(group),
        samaccountname=str((props or {}).get("samaccountname") or ""),
        kind="group",
        report_domain=str((props or {}).get("domain") or ""),
    )


def _floor_without_group(node: dict[str, Any], group_label: str) -> str | None:
    """A member's tier without what ``group_label`` conferred (``None`` = Tier 2).

    The admin-grant floor records where each raise came from; a member with no such
    record holds its tier by itself (membership, role or attributes), so it keeps it.
    """
    props = _props(node)
    current = normalize_tier(props.get("privilege_tier"))
    if isinstance(props.get(OVERRIDE_PROPERTY), Mapping):
        return current
    floor = props.get(ADMIN_FLOOR_PROPERTY)
    if not isinstance(floor, Mapping):
        return current
    best = normalize_tier(floor.get("base_tier"))
    for via in floor.get("via") or ():
        if not isinstance(via, Mapping) or str(via.get("group") or "") == group_label:
            continue
        tier = normalize_tier(via.get("host_tier"))
        if tier_rank(tier) > tier_rank(best):
            best = tier
    return best


def _propagate_group_override(
    index: "_GraphIndex", group_id: str, group: dict[str, Any], record: TierOverrideRecord
) -> None:
    """Carry a group's client tier to its nested members (raise to it, or drop what it gave)."""
    label = _label(group)
    for member_id in sorted(index.descendants(group_id)):
        member = index.nodes.get(member_id)
        if not isinstance(member, dict) or _kind(member) not in {"user", "computer", "group"}:
            continue
        props = _props(member)
        if isinstance(props.get(OVERRIDE_PROPERTY), Mapping) and not props[OVERRIDE_PROPERTY].get("via_group"):
            continue  # an object the client re-tiered itself keeps its own override
        current = normalize_tier(props.get("privilege_tier"))
        target = normalize_tier(record.tier)
        if tier_rank(current) < tier_rank(target):
            new = target
        else:
            new = _floor_without_group(member, label)
            if tier_rank(new) < tier_rank(target):
                new = target
            if tier_rank(new) >= tier_rank(current):
                continue
        engine_tier, engine_basis = engine_verdict(member)
        provenance = _provenance(record, engine_tier, engine_basis)
        provenance["via_group"] = label
        props[OVERRIDE_PROPERTY] = provenance
        _write_tier(props, new, CLIENT_OVERRIDE_BASIS)


def _provenance(record: TierOverrideRecord, engine_tier: Any, engine_basis: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "tier": record.tier,
        "engine_tier": engine_tier or "",
        "engine_basis": engine_basis or "",
    }
    for key in ("set_by", "set_at", "reason"):
        value = getattr(record, key)
        if value:
            out[key] = value
    return out


def _outcome_entry(
    record: TierOverrideRecord, node: Mapping[str, Any] | None, engine_tier: Any, engine_basis: Any
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "object_type": record.object_type,
        "domain": record.domain,
        "name": record.name,
        "tier": record.tier,
        "engine_tier": engine_tier or "",
        "engine_basis": engine_basis or "",
    }
    if node is not None:
        label = str(node.get("label") or "")
        if label:
            entry["label"] = label
    for key in ("object_sid", "set_by", "set_at", "reason"):
        value = getattr(record, key)
        if value:
            entry[key] = value
    return entry


class _GraphIndex:
    """MemberOf, admin-grant and population indices over the final graph (one build per run)."""

    def __init__(self, graph: Mapping[str, Any], domain: str) -> None:
        from adscan_internal.services.compromise_class import (  # noqa: PLC0415
            relation_is_admin_grant,
        )
        from adscan_internal.services.graph_queries.inventories import (  # noqa: PLC0415
            get_account_population_nodes,
        )

        nodes = graph.get("nodes")
        edges = graph.get("edges")
        self.nodes: dict[str, Any] = nodes if isinstance(nodes, dict) else {}
        self.parents: dict[str, set[str]] = {}
        self.children: dict[str, set[str]] = {}
        self.admin_targets: dict[str, set[str]] = {}
        for edge in edges if isinstance(edges, list) else ():
            if not isinstance(edge, dict):
                continue
            src = str(edge.get("from") or "").strip()
            dst = str(edge.get("to") or "").strip()
            if not src or not dst or src == dst:
                continue
            relation = str(edge.get("relation") or "").strip()
            if relation == "MemberOf":
                self.parents.setdefault(src, set()).add(dst)
                self.children.setdefault(dst, set()).add(src)
            elif relation_is_admin_grant(relation):
                if relation == "AdminTo" and _is_writable_dc(self.nodes.get(dst)):
                    # A writable DC has no local account database: its local
                    # Administrators group IS the domain's BUILTIN\Administrators,
                    # so the collector's AdminTo onto a DC is that membership read
                    # over SAMR. The MemberOf edge already grades it (Tier 0 direct,
                    # by membership); counting it again as an admin grant would
                    # record a member of Administrators as "Tier 0 by control".
                    continue
                self.admin_targets.setdefault(src, set()).add(dst)
        population_objects = {
            id(node) for node in get_account_population_nodes(dict(graph), domain) if isinstance(node, dict)
        }
        self.population_ids = {
            node_id for node_id, node in self.nodes.items() if id(node) in population_objects
        }
        #: ``(member group, Tier 0 group)`` edges of a population nested into Tier 0:
        #: they confer no tier (section 4.4). Filled by ``_demote_population_nesting``.
        self.population_nesting_edges: frozenset[tuple[str, str]] = frozenset()

    def descendants(self, group_id: str, *, skip_edges: frozenset[tuple[str, str]] = frozenset()) -> set[str]:
        seen: set[str] = set()
        stack = [group_id]
        while stack:
            current = stack.pop()
            for child in self.children.get(current, ()):
                if child in seen or (child, current) in skip_edges:
                    continue
                seen.add(child)
                stack.append(child)
        return seen

    def ancestors(self, node_id: str, *, skip_edges: frozenset[tuple[str, str]] = frozenset()) -> set[str]:
        seen: set[str] = set()
        stack = [node_id]
        while stack:
            current = stack.pop()
            for parent in self.parents.get(current, ()):
                if parent in seen or (current, parent) in skip_edges:
                    continue
                seen.add(parent)
                stack.append(parent)
        return seen

    def population_members(self, group_id: str) -> set[str]:
        return {node_id for node_id in self.descendants(group_id) if node_id in self.population_ids}


def _is_writable_dc(node: Any) -> bool:
    """Whether ``node`` is a writable domain controller (never an RODC).

    An RODC keeps a delegated local administrator (its ``managedBy``) outside
    BUILTIN\\Administrators, so an admin grant onto an RODC stays a grant.
    """
    if not isinstance(node, Mapping) or _kind(node) != "computer":
        return False
    from adscan_internal.services.computer_node_role import (  # noqa: PLC0415
        classify_computer_node_role,
    )

    return classify_computer_node_role(dict(node)) == "writable_dc"


def _label(node: Mapping[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return str(node.get("label") or (props or {}).get("name") or "")


def _symbolic_broad(node: Mapping[str, Any]) -> bool:
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        _graph_node_is_broad_logon_source,
    )

    sid, _domain, names = _node_identity(node)
    return _graph_node_is_broad_logon_source(node) or is_broad_identity(sid, names[0] if names else None)


def _tier_class(tier: Any) -> str:
    return "tier1" if str(getattr(tier, "value", tier)) == "tier1" else "tier0"


def _raise_node(node: dict[str, Any], tier: Any, basis: str, via: dict[str, Any]) -> bool:
    """Raise ``node`` to ``tier`` (never lower), recording what it was raised from and why."""
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_stamped_privilege_tier,
    )

    props = _props(node)
    if isinstance(props.get(OVERRIDE_PROPERTY), Mapping):
        return False  # the client's tier wins over every inference
    current = node_stamped_privilege_tier(node)
    if current is not None and tier.rank <= current.rank:
        floor = props.get(ADMIN_FLOOR_PROPERTY)
        if tier.rank == current.rank and not isinstance(floor, dict) and props.get("privilege_tier_basis") == basis:
            # The stamp site already raised it on this same basis (the collector's
            # admin floor): record what confers it, unchanged, so the basis can name
            # the host. Restoring this floor writes back the same tier and basis.
            floor = {"base_tier": current.value, "base_basis": basis, "via": []}
            props[ADMIN_FLOOR_PROPERTY] = floor
        if isinstance(floor, dict) and tier.rank == current.rank:
            floor.setdefault("via", []).append(via)
        return False
    floor = props.get(ADMIN_FLOOR_PROPERTY)
    if not isinstance(floor, dict):
        floor = {
            "base_tier": current.value if current is not None else "",
            "base_basis": props.get("privilege_tier_basis") or "",
            "via": [],
        }
        props[ADMIN_FLOOR_PROPERTY] = floor
    floor["via"] = [entry for entry in floor.get("via", []) if isinstance(entry, dict)] + [via]
    props["privilege_tier"] = tier.value
    props["privilege_tier_basis"] = basis
    return True


def _demote_population_nesting(index: _GraphIndex, report: TierFinalizationReport) -> None:
    """A population nested into a Tier 0 group does not make its members Tier 0.

    Spec section 4.4 (founder decision 2026-12-08): Domain Users, or any group
    sized as a population by ``privilege_population_model.group_scope``, nested in
    a Tier 0 group (Account / Server / Print / Backup Operators, DnsAdmins, and the
    direct Tier 0 groups alike) is a finding naming the nesting, not a silent
    promotion of every member. A member keeps Tier 0 only through a path that does
    not cross such a nesting.
    """
    from adscan_core.reporting.privilege_population_model import group_scope  # noqa: PLC0415
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        _node_group_tokens_for_kind,
        node_stamped_privilege_tier,
        privilege_tier_for_node,
        privilege_tier_for_principal,
    )

    nodes = index.nodes
    population = len(index.population_ids)
    nesting_edges: set[tuple[str, str]] = set()
    for tier0_group_id, members in index.children.items():
        tier0_group = nodes.get(tier0_group_id)
        if not isinstance(tier0_group, dict) or _kind(tier0_group) != "group":
            continue
        if not privilege_tier_for_node(tier0_group, is_tier0_asset=False).is_tier0:
            continue
        for member_id in members:
            member = nodes.get(member_id)
            if not isinstance(member, dict) or _kind(member) != "group":
                continue
            scope = group_scope(
                len(index.population_members(member_id)),
                "tier0",
                population,
                symbolic_broad=_symbolic_broad(member),
            )
            if scope.role:
                continue
            nesting_edges.add((member_id, tier0_group_id))
            marker = _props(member).setdefault(POPULATION_NESTING_PROPERTY, {**scope.as_dict(), "into": []})
            marker["into"].append(_label(tier0_group))
            report.population_nestings.append(
                {"group": _label(member), "into": _label(tier0_group), **scope.as_dict()}
            )
    if not nesting_edges:
        return
    skip = frozenset(nesting_edges)
    index.population_nesting_edges = skip
    for node_id, node in nodes.items():
        if not isinstance(node, dict) or _kind(node) != "user":
            continue
        current = node_stamped_privilege_tier(node)
        if current is None or not current.is_tier0:
            continue
        sid, _domain, _names = _node_identity(node)
        full = index.ancestors(node_id)
        reduced = index.ancestors(node_id, skip_edges=skip)
        if full == reduced:
            continue

        def _tokens(group_ids: set[str]) -> list[str]:
            tokens: list[str] = []
            for group_id in group_ids:
                group = nodes.get(group_id)
                if isinstance(group, Mapping):
                    tokens.extend(_node_group_tokens_for_kind(group))
            return tokens

        if privilege_tier_for_principal(_tokens(full), sid=sid or None) != current:
            continue  # Tier 0 from something other than membership: keep it
        demoted = privilege_tier_for_principal(_tokens(reduced), sid=sid or None)
        if demoted.rank >= current.rank:
            continue
        props = _props(node)
        props[POPULATION_DEMOTION_PROPERTY] = {
            "base_tier": current.value,
            "base_basis": props.get("privilege_tier_basis") or "",
        }
        props["privilege_tier"] = demoted.value
        props.pop("privilege_tier_basis", None)
        report.demoted += 1


def _grade_groups_by_membership(index: _GraphIndex, report: TierFinalizationReport) -> None:
    """A group nested in a Tier 0 group is Tier 0 itself, by membership.

    The stamp sites grade a GROUP on its own identity only (its SID, its RID, its
    name), so a custom group that is a member of BUILTIN\\Administrators (or of
    Domain Admins, Backup Operators...) kept Tier 2 while every user in it was
    Tier 0. Its members hold the right THROUGH it, so it is graded by the same
    transitive closure as a user (``privilege_tier_for_principal``), across every
    nesting except a population nested into Tier 0 (section 4.4: that nesting is
    the finding, it confers nothing). Basis ``tier0_group``: a membership, never
    a control.
    """
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        TierBasis,
        _node_group_tokens_for_kind,
        privilege_tier_for_principal,
    )

    nodes = index.nodes
    skip = index.population_nesting_edges
    for group_id, group in nodes.items():
        if not isinstance(group, dict) or _kind(group) != "group":
            continue
        ancestors = index.ancestors(group_id, skip_edges=skip)
        if not ancestors:
            continue
        tokens: list[str] = []
        for parent_id in ancestors:
            parent = nodes.get(parent_id)
            if isinstance(parent, Mapping):
                tokens.extend(_node_group_tokens_for_kind(parent))
        tier = privilege_tier_for_principal(tokens)
        if not tier.is_tier0:
            continue
        via_groups = sorted(
            _label(nodes[parent_id])
            for parent_id in ancestors
            if isinstance(nodes.get(parent_id), Mapping) and privilege_tier_for_principal(
                _node_group_tokens_for_kind(nodes[parent_id])
            ).is_tier0
        )
        via = {"relation": "member_of", "groups": via_groups, "host_tier": tier.value}
        if _raise_node(group, tier, TierBasis.TIER0_GROUP.value, via):
            report.floored += 1


def _floor_groups_by_admin_grants(index: _GraphIndex, report: TierFinalizationReport) -> None:
    """A ROLE-sized group that administers a host confers the host's tier on itself and its members.

    A POPULATION-sized one (symbolic broad identity, or larger than the role cap of
    ``privilege_population_model``) confers nothing: its members keep their own tier
    and the grant stays an escalation finding graded by how many accounts hold it.
    """
    from adscan_core.reporting.privilege_population_model import group_scope  # noqa: PLC0415
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        TierBasis,
        node_stamped_privilege_tier,
    )

    nodes = index.nodes
    population = len(index.population_ids)
    for group_id, targets in index.admin_targets.items():
        group = nodes.get(group_id)
        if not isinstance(group, dict) or _kind(group) != "group":
            continue
        best = None
        best_host = None
        for target_id in targets:
            target = nodes.get(target_id)
            if not isinstance(target, dict) or _kind(target) != "computer":
                continue
            tier = node_stamped_privilege_tier(target)
            if tier is not None and (best is None or tier.rank > best.rank):
                best, best_host = tier, target
        if best is None or best_host is None or best.value == "tier2":
            continue
        members = index.population_members(group_id)
        scope = group_scope(
            len(members), _tier_class(best), population, symbolic_broad=_symbolic_broad(group)
        )
        _props(group)[PRIVILEGE_SCOPE_PROPERTY] = {
            **scope.as_dict(),
            "conferred_tier": best.value,
            "host": _label(best_host),
        }
        if not scope.role:
            report.population_admin_groups.append(
                {"group": _label(group), "host": _label(best_host), "host_tier": best.value, **scope.as_dict()}
            )
            continue
        via = {"relation": "admin_grant", "host": _label(best_host), "host_tier": best.value}
        if _raise_node(group, best, TierBasis.ADMIN_GRANT.value, via):
            report.floored += 1
        group_via = {**via, "group": _label(group)}
        for member_id in index.descendants(group_id):
            member = nodes.get(member_id)
            if not isinstance(member, dict) or _kind(member) not in {"user", "group"}:
                continue
            if _raise_node(member, best, TierBasis.ADMIN_GRANT_GROUP.value, group_via):
                report.floored += 1


def _floor_by_admin_grants(index: _GraphIndex, report: TierFinalizationReport) -> None:
    """Floor each user by the tier of the hosts it administers by grant, over the final graph."""
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        TierBasis,
        node_stamped_privilege_tier,
    )

    nodes = index.nodes
    for src, targets in index.admin_targets.items():
        node = nodes.get(src)
        if not isinstance(node, dict) or _kind(node) != "user":
            continue
        for target_id in targets:
            target = nodes.get(target_id)
            if not isinstance(target, dict) or _kind(target) != "computer":
                continue
            tier = node_stamped_privilege_tier(target)
            if tier is None or tier.value == "tier2":
                continue
            relations = "admin_grant"
            via = {"relation": relations, "host": _label(target), "host_tier": tier.value}
            if _raise_node(node, tier, TierBasis.ADMIN_GRANT.value, via):
                report.floored += 1


def subject_for_node(graph: dict[str, Any], node_id: str, *, domain: str = "") -> TierSubject | None:
    """The shared guard's view of one node of a FINALISED graph (for the ``tier`` command).

    Reads the stamps as the last build left them (the client's overrides
    included, the engine verdict behind them), and the population nestings that
    build recorded, so a command answers exactly what the next build will decide.
    """
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict) or not isinstance(nodes.get(node_id), dict):
        return None
    index = _GraphIndex(graph, str(domain or graph.get("domain") or "").strip().lower())
    labels = {_label(node): nid for nid, node in nodes.items() if isinstance(node, dict)}
    edges: set[tuple[str, str]] = set()
    for nid, node in nodes.items():
        marker = _props(node).get(POPULATION_NESTING_PROPERTY) if isinstance(node, dict) else None
        if not isinstance(marker, Mapping):
            continue
        for into in marker.get("into") or ():
            target = labels.get(str(into))
            if target:
                edges.add((nid, target))
    index.population_nesting_edges = frozenset(edges)
    node = nodes[node_id]
    engine_tier, engine_basis = engine_verdict(node)
    return _subject_for(index, node_id, node, engine_tier, engine_basis)


def finalize_privilege_tiers(
    graph: dict[str, Any],
    overrides: TierOverrideSet = EMPTY_TIER_OVERRIDES,
    *,
    domain: str = "",
) -> TierFinalizationReport:
    """Finalise every node's Privilege Tier, in place (module docstring).

    Order: restore the engine verdicts of a previous run; apply the client's
    COMPUTER overrides (a host's tier feeds its administrators' floor); floor
    users by the hosts they administer by grant; apply USER and GROUP overrides
    (the client's tier wins over the floor). The outcome of every override is
    stamped on the graph root under :data:`TIER_OVERRIDES_GRAPH_KEY`
    (``applied`` / ``refused`` / ``unmatched``), or removed when there is none.
    The file holds the overrides of every domain of the workspace: one of
    another domain is "unmatched" only in its own domain's graph.
    """
    report = TierFinalizationReport()
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict):
        return report
    _restore_engine_verdicts(nodes)
    seen: set[int] = set()
    own_domain = str(domain or graph.get("domain") or "").strip().lower()
    index = _GraphIndex(graph, own_domain)
    if overrides:
        _apply_overrides(index, overrides, report, kinds=frozenset({"computer"}), seen=seen)
    _demote_population_nesting(index, report)
    _grade_groups_by_membership(index, report)
    _floor_groups_by_admin_grants(index, report)
    _floor_by_admin_grants(index, report)
    if overrides:
        _apply_overrides(index, overrides, report, kinds=frozenset({"user", "group"}), seen=seen)
        for record in overrides.records:
            if id(record) in seen:
                continue
            if own_domain and record.domain and record.domain != own_domain:
                continue
            report.unmatched.append(_outcome_entry(record, None, None, None))
    if overrides:
        graph[TIER_OVERRIDES_GRAPH_KEY] = {
            "applied": report.applied,
            "refused": report.refused,
            "unmatched": report.unmatched,
        }
    else:
        graph.pop(TIER_OVERRIDES_GRAPH_KEY, None)
    return report


__all__ = (
    "ADMIN_FLOOR_PROPERTY",
    "TIER_OVERRIDES_GRAPH_KEY",
    "TierFinalizationReport",
    "finalize_privilege_tiers",
    "subject_for_node",
)
