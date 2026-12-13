"""Remote and admin access Group Policy grants on member computers (one pass).

A GPO can make a domain principal a member of a member computer's local
Administrators, Remote Desktop Users, Remote Management Users or Distributed COM
Users group (Restricted Groups, or Group Policy Preferences), which any domain
user can read from SYSVOL. That is ``AdminTo`` / ``CanRDP`` / ``CanPSRemote`` /
``ExecuteDCOM`` on every computer the GPO applies to, which in a large estate is
thousands of computers per grant. This pass represents it without one edge per
computer (design: ``docs/superpowers/specs/2026-12-09-gpo-granted-local-access.md``):

* Which GPOs apply to a computer, in which order: ``gpo_reach_model.gpo_application_order``
  (links, enforcement, block inheritance) plus security filtering
  (``gpo_security_filter_verdict``, the Apply Group Policy right on the GPO).
* Which principals the applied GPOs make members of each local group:
  ``gpo_local_groups.resolve_group_grants``.
* Whether the session is allowed: the computer's effective sign-in right
  (``gpo_logon_rights``, Remote Desktop for ``CanRDP``, network logon for the
  others), with the member-server defaults.
* Representation: computers that resolve identically (same OU, same filtering
  verdicts) form one scope. Each grant draws a concrete edge to every computer
  of the scope from which a route can continue (a higher tier than the
  principal, a privileged session on it, an onward step from it), and ONE edge
  to a ``ComputerScope`` node "Computers under <OU> (N)" that stands for the
  rest, with their count. The scope node has no outbound edge, so a route ends
  there; same-tier breadth is an inventory figure, not a route per computer.
* A host whose own local groups the host collector read (``collector_method="samr"``)
  is decided by that read: no GPO-derived edge for that host and relation.
* A grant whose applicability rests on something not evaluated (a WMI filter,
  item-level targeting, security filtering or a policy file not read, an
  inheritance setting not collected) carries ``confirmation_pending`` and the
  reason, so the finding it feeds reads as a lead, never as proven.

Domain controllers are out of scope: Restricted Groups on a domain controller
rewrite the domain's own Builtin groups, which the directory read reflects, and
their logon right is ``builtin_remote_access``'s.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from adscan_internal.services.graph_queries.filters import is_active
from adscan_internal.services.gpo_local_groups import (
    FILE_ABSENT,
    FILE_READ,
    FILE_UNREAD,
    LOCAL_GROUP_RELATIONS,
    PENDING_SECURITY_FILTER,
    PENDING_WMI_FILTER,
    REMOTE_DESKTOP_USERS_SID,
    GpoGroupInputs,
    GroupGrant,
    groups_touched,
    preference_items_from_bodies,
    resolve_group_grants,
)
from adscan_internal.services.gpo_logon_rights import (
    ACCESS_ALLOWED,
    ACCESS_DENIED,
    GpoMeta,
    GpoTemplateView,
    logon_verdict,
    resolve_logon_right,
)
from adscan_internal.services.gpo_reach_model import (
    gpo_application_order,
    gpo_security_filter_is_default,
    gpo_security_filter_verdict,
)
from adscan_internal.services.graph_build.passes.gpo_graph_view import (
    GpoGraphView,
    domain_root_dn,
    edge_notes,
    node_dn,
    node_sid,
)

#: Notes ``source`` of every edge this pass writes.
GPO_LOCAL_ACCESS_SOURCE = "derived_gpo_local_access"
#: Notes ``collector_method`` of those edges.
GPO_METHOD = "gpo"
#: Node kind of a set of computers a grant reaches and no route continues from.
COMPUTER_SCOPE_KIND = "ComputerScope"
#: Notes key: why a grant is a lead.
GPO_GRANT_PENDING_NOTE = "gpo_grant_pending"
CONFIRMATION_PENDING_NOTE = "confirmation_pending"
PENDING_BLOCK_INHERITANCE = "block_inheritance_not_collected"
PENDING_SITE_LINK = "site_link_not_placed"
PENDING_LOGON_RIGHT = "logon_right_not_settled"

#: The relations this pass writes.
GPO_LOCAL_ACCESS_RELATIONS: tuple[str, ...] = tuple(sorted(set(LOCAL_GROUP_RELATIONS.values())))

#: Sign-in rights each relation needs, and their member-server defaults
#: ("Allow log on through Remote Desktop Services": Administrators and Remote
#: Desktop Users; "Access this computer from the network": Everyone,
#: Administrators, Users, Backup Operators).
_RDP_RIGHT = ("seremoteinteractivelogonright", "sedenyremoteinteractivelogonright")
_NETWORK_RIGHT = ("senetworklogonright", "sedenynetworklogonright")
_MEMBER_RDP_DEFAULT = ("S-1-5-32-544", "S-1-5-32-555")
_MEMBER_NETWORK_DEFAULT = ("S-1-1-0", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-32-551")

#: Hosts named on a scope edge, as a sample (the count is exact).
_SAMPLE_HOSTS = 10
#: Membership closure walk cap (a directory cycle never loops).
_CLOSURE_CAP = 10_000

_DN_SPLIT = re.compile(r"(?<!\\),")


def _parent_dn(dn: str) -> str:
    parts = _DN_SPLIT.split(dn, maxsplit=1)
    return parts[1].strip() if len(parts) == 2 else ""


def _ou_display(ou_dn: str) -> str:
    """``OU=Servers,OU=Site,DC=corp,DC=example`` as ``corp.example/Site/Servers``."""
    parts = [p.strip() for p in _DN_SPLIT.split(ou_dn) if p.strip()]
    names = [p.split("=", 1)[1] for p in parts if "=" in p and not p.upper().startswith("DC=")]
    domain = ".".join(p.split("=", 1)[1] for p in parts if p.upper().startswith("DC="))
    return "/".join([domain, *reversed(names)]) if domain else "/".join(reversed(names))


def _is_domain_controller(node: Mapping[str, Any]) -> bool:
    from adscan_internal.services.computer_node_role import (  # noqa: PLC0415
        classify_computer_node_role,
    )

    return classify_computer_node_role(dict(node)) in ("writable_dc", "rodc")


def _tier(node: Any) -> int | None:
    from adscan_internal.services.compromise_class import node_tier_number  # noqa: PLC0415

    return node_tier_number(node)


@dataclass
class _Scope:
    ou_dn: str
    filtered_by: tuple[str, ...]  # GPO labels whose filtering split this scope
    hosts: list[str]


def gpo_template_bodies_from_store(store: Any) -> dict[str, Mapping[str, Any]] | None:
    """The stored per-GPO security template bodies, by policy GUID, or ``None``."""
    from adscan_internal.services.graph_build.ingest import (  # noqa: PLC0415
        DATUM_GPO_SECURITY_TEMPLATES,
    )

    bodies: dict[str, Mapping[str, Any]] = {}
    for datum in store.iter_data(DATUM_GPO_SECURITY_TEMPLATES):
        if isinstance(datum.body, Mapping):
            bodies[str(datum.key).strip("{}").upper()] = datum.body
    return bodies or None


def _group_inputs(gpo_id: str, label: str, body: Mapping[str, Any] | None, *, wmi: bool) -> GpoGroupInputs:
    pending = PENDING_WMI_FILTER if wmi else ""
    if body is None:
        return GpoGroupInputs(
            gpo_id=gpo_id, label=label, template_state=FILE_UNREAD,
            preferences_state=FILE_UNREAD, pending_reason=pending,
        )
    template_state = str(body.get("state") or FILE_UNREAD)
    membership = body.get("group_membership")
    if template_state == FILE_READ and not isinstance(membership, Mapping):
        # Collected before Restricted Groups were parsed: not known.
        template_state = FILE_UNREAD
    membership = membership if isinstance(membership, Mapping) else {}
    members = membership.get("members") if isinstance(membership.get("members"), Mapping) else {}
    memberof = membership.get("memberof") if isinstance(membership.get("memberof"), Mapping) else {}
    prefs_state = str(body.get("preferences_state") or "") or FILE_UNREAD
    return GpoGroupInputs(
        gpo_id=gpo_id,
        label=label,
        template_state=template_state if template_state in (FILE_READ, FILE_ABSENT) else FILE_UNREAD,
        restricted_members={str(k): tuple(str(v) for v in vals or ()) for k, vals in members.items()},
        restricted_memberof={str(k): tuple(str(v) for v in vals or ()) for k, vals in memberof.items()},
        preferences_state=prefs_state if prefs_state in (FILE_READ, FILE_ABSENT) else FILE_UNREAD,
        preference_items=preference_items_from_bodies(body.get("local_group_preferences") or ()),
        pending_reason=pending,
    )


class _Resolver:
    """Resolutions per scope, cached; everything read once from the graph."""

    def __init__(self, graph: dict[str, Any], bodies: Mapping[str, Mapping[str, Any]]) -> None:
        self.view = GpoGraphView(graph)
        self.nodes = self.view.nodes
        self.inputs: dict[str, GpoGroupInputs] = {}
        self.meta: dict[str, GpoMeta] = {}
        self.templates: dict[str, GpoTemplateView] = {}
        for gpo_id, info in self.view.gpos.items():
            if info.computer_settings_disabled:
                continue
            body = bodies.get(info.guid) if info.guid else None
            self.inputs[gpo_id] = _group_inputs(gpo_id, info.label, body, wmi=info.wmi_filtered)
            self.meta[gpo_id] = GpoMeta(
                label=info.label, computer_settings_disabled=False, wmi_filtered=info.wmi_filtered
            )
            if body is not None:
                rights = body.get("privilege_rights")
                self.templates[gpo_id] = GpoTemplateView(
                    state=str(body.get("state") or ""),
                    rights={
                        str(k).casefold(): tuple(str(v) for v in (vals or ()))
                        for k, vals in (rights.items() if isinstance(rights, Mapping) else ())
                    },
                )
        # A GPO matters here when it names a local group, or when it could and
        # was not read.
        self.relevant = {
            gpo_id
            for gpo_id, gi in self.inputs.items()
            if groups_touched(gi)
            or gi.template_state == FILE_UNREAD
            or gi.preferences_state == FILE_UNREAD
        }
        self.touching = {gpo_id for gpo_id, gi in self.inputs.items() if groups_touched(gi)}
        self.member_of: dict[str, set[str]] = {}
        for edge in graph.get("edges") or []:
            if isinstance(edge, dict) and str(edge.get("relation") or "") == "MemberOf":
                self.member_of.setdefault(str(edge.get("from") or ""), set()).add(str(edge.get("to") or ""))
        self._order_cache: dict[tuple[str, bool], Any] = {}
        self._grant_cache: dict[tuple[str, tuple[Any, ...]], dict[str, list[GroupGrant]]] = {}
        self._right_cache: dict[tuple[str, str], tuple[Any, Any]] = {}
        self._closure_cache: dict[str, set[str]] = {}

    # -- membership ------------------------------------------------------- #

    def closure_sids(self, node_id: str) -> set[str]:
        cached = self._closure_cache.get(node_id)
        if cached is not None:
            return cached
        seen: set[str] = set()
        stack = [node_id]
        sids: set[str] = set()
        while stack and len(seen) < _CLOSURE_CAP:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            sid = node_sid(self.nodes.get(current))
            if sid:
                sids.add(sid)
            stack.extend(self.member_of.get(current, ()))
        self._closure_cache[node_id] = sids
        return sids

    def computer_token(self, node_id: str) -> set[str]:
        token = set(self.closure_sids(node_id))
        sid = node_sid(self.nodes.get(node_id))
        if sid.count("-") >= 7:
            # Domain Computers is the primary group, never a MemberOf edge.
            token.add(sid.rsplit("-", 1)[0] + "-515")
        return token

    # -- ordering --------------------------------------------------------- #

    def order(self, ou_dn: str, unknown_blocks: bool) -> Any:
        key = (ou_dn.casefold(), unknown_blocks)
        cached = self._order_cache.get(key)
        if cached is None:
            blocks = {dn: (unknown_blocks if state is None else state) for dn, state in self.view.block_by_dn.items()}
            cached = gpo_application_order(
                object_dn=f"CN=scope,{ou_dn}",
                links_by_gpo={g: links for g, links in self.view.links_by_gpo.items() if g in self.relevant},
                block_inheritance_by_dn=blocks,
                domain_root_dn=domain_root_dn(ou_dn),
            )
            self._order_cache[key] = cached
        return cached

    def has_unknown_block(self, ou_dn: str) -> bool:
        ou_cf = ou_dn.casefold()
        return any(
            state is None and (ou_cf == dn or ou_cf.endswith("," + dn))
            for dn, state in self.view.block_by_dn.items()
        )

    def filter_signature(self, ou_dn: str, computer_id: str) -> tuple[tuple[str, bool | None], ...]:
        """Verdicts of the non-default security filters among this OU's relevant GPOs."""
        applied = {a.gpo_id for a in self.order(ou_dn, False).ordered}
        sig: list[tuple[str, bool | None]] = []
        token: set[str] | None = None
        for gpo_id in sorted(applied):
            info = self.view.gpos.get(gpo_id)
            if info is None or gpo_security_filter_is_default(info.apply_allow, info.apply_deny):
                continue
            if token is None:
                token = self.computer_token(computer_id)
            sig.append((gpo_id, gpo_security_filter_verdict(allow=info.apply_allow, deny=info.apply_deny, token_sids=token)))
        return tuple(sig)

    def grants(self, ou_dn: str, signature: tuple[tuple[str, bool | None], ...]) -> dict[str, list[GroupGrant]]:
        cache_key = (ou_dn.casefold(), signature)
        cached = self._grant_cache.get(cache_key)
        if cached is not None:
            return cached
        verdicts = dict(signature)
        extremes = (False, True) if self.has_unknown_block(ou_dn) else (False,)
        per_extreme: list[dict[str, dict[str, GroupGrant]]] = []
        site_pending = False
        for extreme in extremes:
            order = self.order(ou_dn, extreme)
            if any(a.gpo_id in self.touching for a in order.site_links):
                site_pending = True
            ordered: list[GpoGroupInputs] = []
            for applied in order.ordered:
                gi = self.inputs.get(applied.gpo_id)
                if gi is None:
                    continue
                verdict = verdicts.get(applied.gpo_id, True)
                if verdict is False:
                    continue
                if verdict is None and not gi.pending_reason:
                    gi = replace(gi, pending_reason=PENDING_SECURITY_FILTER)
                ordered.append(gi)
            per_extreme.append(
                {
                    group_sid: {g.principal: g for g in resolve_group_grants(group_sid, ordered)}
                    for group_sid in LOCAL_GROUP_RELATIONS
                }
            )
        merged: dict[str, list[GroupGrant]] = {}
        for group_sid in LOCAL_GROUP_RELATIONS:
            principals = set().union(*(e[group_sid].keys() for e in per_extreme))
            out: list[GroupGrant] = []
            for principal in sorted(principals):
                present = [e[group_sid][principal] for e in per_extreme if principal in e[group_sid]]
                base = present[0]
                pending = base.pending_reason
                if len(present) < len(per_extreme):
                    pending = pending or PENDING_BLOCK_INHERITANCE
                if site_pending:
                    pending = pending or PENDING_SITE_LINK
                out.append(GroupGrant(principal=principal, gpos=base.gpos, pending_reason=pending))
            if out:
                merged[group_sid] = out
        self._grant_cache[cache_key] = merged
        return merged

    # -- sign-in rights --------------------------------------------------- #

    def rights(self, ou_dn: str, relation: str) -> tuple[Any, Any]:
        rdp = relation == "CanRDP"
        key = (ou_dn.casefold(), "rdp" if rdp else "net")
        cached = self._right_cache.get(key)
        if cached is None:
            allow_right, deny_right = _RDP_RIGHT if rdp else _NETWORK_RIGHT
            common = {
                "object_dn": f"CN=scope,{ou_dn}",
                "links_by_gpo": self.view.links_by_gpo,
                "block_inheritance_by_dn": self.view.block_by_dn,
                "domain_root_dn": domain_root_dn(ou_dn),
                "templates": self.templates,
                "meta": self.meta,
            }
            cached = (
                resolve_logon_right(
                    right=allow_right,
                    default_entries=_MEMBER_RDP_DEFAULT if rdp else _MEMBER_NETWORK_DEFAULT,
                    **common,
                ),
                resolve_logon_right(right=deny_right, default_entries=(), **common),
            )
            self._right_cache[key] = cached
        return cached


def derive_gpo_local_access_edges(
    graph: dict[str, Any], *, gpo_templates: Mapping[str, Mapping[str, Any]] | None
) -> int:
    """Draw the local access Group Policy grants on member computers.

    Args:
        graph: The graph being built (nodes and the edges written so far).
        gpo_templates: The stored per-GPO template bodies by policy GUID
            (:func:`gpo_template_bodies_from_store`); ``None`` when SYSVOL was
            not read, which draws nothing.

    Returns:
        How many edges were added (concrete and scope edges).
    """
    if not gpo_templates:
        return 0
    resolver = _Resolver(graph, gpo_templates)
    if not resolver.touching:
        return 0
    nodes = resolver.nodes
    edges = graph.get("edges") or []

    from adscan_internal.services.graph_build.passes.gpo_reach import (  # noqa: PLC0415
        _computers_with_outbound_actionable_edge,
    )

    onward = _computers_with_outbound_actionable_edge(list(edges))
    sessions: set[str] = set()
    samr_read: dict[str, set[str]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "")
        if relation == "HasSession":
            tier = _tier(nodes.get(str(edge.get("to") or "")))
            if tier is not None and tier <= 1:
                sessions.add(str(edge.get("from") or ""))
        elif relation in GPO_LOCAL_ACCESS_RELATIONS and str(edge_notes(edge).get("collector_method") or "").lower() == "samr":
            samr_read.setdefault(relation, set()).add(str(edge.get("to") or ""))

    # Member computers grouped by their container and filtering verdicts.
    scopes: dict[tuple[str, tuple[Any, ...]], _Scope] = {}
    for node_id, node in sorted(nodes.items(), key=lambda item: str(item[0])):
        if not isinstance(node, dict) or str(node.get("kind") or "") != "Computer":
            continue
        # Live and enabled: a deleted computer keeps its userAccountControl and
        # receives no Group Policy.
        if not is_active(node) or _is_domain_controller(node):
            continue
        dn = node_dn(node)
        ou_dn = _parent_dn(dn) if dn else ""
        if not ou_dn:
            continue
        signature = resolver.filter_signature(ou_dn, str(node_id))
        key = (ou_dn.casefold(), signature)
        scope = scopes.get(key)
        if scope is None:
            filtered = tuple(
                resolver.view.gpos[g].label for g, verdict in signature if verdict is True
            )
            scope = scopes[key] = _Scope(ou_dn=ou_dn, filtered_by=filtered, hosts=[])
        scope.hosts.append(str(node_id))

    from adscan_internal.services import attack_graph_service  # noqa: PLC0415

    index = attack_graph_service.EdgeUpsertIndex()
    added = 0
    for (ou_cf, signature), scope in scopes.items():
        del ou_cf
        grants = resolver.grants(scope.ou_dn, signature)
        if not grants:
            continue
        for group_sid, group_grants in grants.items():
            relation = LOCAL_GROUP_RELATIONS[group_sid]
            right_allow, right_deny = resolver.rights(scope.ou_dn, relation)
            for grant in group_grants:
                principal_id = _principal_node_id(resolver, grant.principal)
                if principal_id is None:
                    continue
                principal_node = nodes.get(principal_id)
                principal_tier = _tier(principal_node)
                if principal_tier == 0:
                    continue  # Tier 0 already controls every computer
                token = resolver.closure_sids(principal_id) | {group_sid}
                verdict = logon_verdict(
                    allow=right_allow, deny=right_deny, token_sids=token,
                    resolve_name=resolver.view.resolve_name,
                )
                if verdict.access == ACCESS_DENIED:
                    continue
                pending = grant.pending_reason
                if verdict.access != ACCESS_ALLOWED:
                    pending = pending or PENDING_LOGON_RIGHT
                hosts = [h for h in scope.hosts if h not in samr_read.get(relation, ())]
                if not hosts:
                    continue
                notes = _grant_notes(resolver, grant, group_sid, pending)
                folded: list[str] = []
                for host in hosts:
                    host_tier = _tier(nodes.get(host))
                    rises = (
                        host_tier is not None
                        and host_tier < (principal_tier if principal_tier is not None else 2)
                    )
                    if rises or host in onward or host in sessions:
                        added += _upsert(attack_graph_service, graph, index, principal_id, host, relation, notes)
                    else:
                        folded.append(host)
                if folded:
                    scope_id = _scope_node(graph, scope, signature)
                    scope_notes = {
                        **notes,
                        "scope_node": True,
                        "folded_hosts": len(folded),
                        "scope_total_hosts": len(scope.hosts),
                        "scope_where": _ou_display(scope.ou_dn),
                        "sample_hosts": [
                            str((nodes.get(h) or {}).get("label") or h) for h in folded[:_SAMPLE_HOSTS]
                        ],
                    }
                    added += _upsert(attack_graph_service, graph, index, principal_id, scope_id, relation, scope_notes)
    return added


def _principal_node_id(resolver: _Resolver, principal: str) -> str | None:
    sid = principal if principal.startswith("S-1-") else (resolver.view.resolve_name(principal) or "")
    if not sid or sid.startswith("S-1-5-32-"):
        return None  # a local or built-in alias of the host itself
    node_id = resolver.view.ids_by_sid.get(sid)
    if node_id is None:
        return None
    if str((resolver.nodes.get(node_id) or {}).get("kind") or "") not in {"User", "Group", "Computer"}:
        return None
    return node_id


def _grant_notes(resolver: _Resolver, grant: GroupGrant, group_sid: str, pending: str) -> dict[str, Any]:
    notes: dict[str, Any] = {
        "collector_method": GPO_METHOD,
        "source": GPO_LOCAL_ACCESS_SOURCE,
        "local_group_sid": group_sid,
        "gpo_ids": list(grant.gpos),
        "gpo_labels": [resolver.view.gpos[g].label for g in grant.gpos if g in resolver.view.gpos],
    }
    if pending:
        notes[CONFIRMATION_PENDING_NOTE] = True
        notes[GPO_GRANT_PENDING_NOTE] = pending
    return notes


def _scope_node(graph: dict[str, Any], scope: _Scope, signature: tuple[Any, ...]) -> str:
    digest = hashlib.sha1(  # noqa: S324 - an identifier, not a secret
        (scope.ou_dn.casefold() + "|" + repr(signature)).encode("utf-8")
    ).hexdigest()[:16]
    node_id = f"gposcope:{digest}"
    nodes = graph.setdefault("nodes", {})
    if node_id in nodes:
        return node_id
    from adscan_internal.services.compromise_class import node_tier_number  # noqa: PLC0415

    by_tier: dict[str, int] = {}
    for host in scope.hosts:
        tier = node_tier_number(nodes.get(host))
        key = f"tier{tier}" if tier is not None else "untiered"
        by_tier[key] = by_tier.get(key, 0) + 1
    where = _ou_display(scope.ou_dn)
    label = f"Computers under {where} ({len(scope.hosts)})"
    if scope.filtered_by:
        label = f"Computers under {where} that {', '.join(scope.filtered_by)} applies to ({len(scope.hosts)})"
    domain = domain_root_dn(scope.ou_dn)
    nodes[node_id] = {
        "id": node_id,
        "kind": COMPUTER_SCOPE_KIND,
        "label": label,
        "objectId": None,
        "highvalue": False,
        "isTierZero": False,
        "is_high_value": False,
        "system_tags": [],
        "properties": {
            "name": label,
            "domain": ".".join(p.split("=", 1)[1] for p in domain.split(",") if "=" in p).upper(),
            "scope_container_dn": scope.ou_dn,
            "scope_host_count": len(scope.hosts),
            "scope_hosts_by_tier": dict(sorted(by_tier.items())),
            "scope_filtered_by": list(scope.filtered_by),
        },
    }
    return node_id


def _upsert(service: Any, graph: dict[str, Any], index: Any, from_id: str, to_id: str, relation: str, notes: dict[str, Any]) -> int:
    before = len(graph.get("edges") or [])
    service.upsert_edge(
        graph,
        index=index,
        from_id=from_id,
        to_id=to_id,
        relation=relation,
        edge_type="native_derived",
        status="discovered",
        notes=dict(notes),
        log_creation=False,
    )
    return 1 if len(graph.get("edges") or []) > before else 0


__all__ = [
    "COMPUTER_SCOPE_KIND",
    "GPO_GRANT_PENDING_NOTE",
    "GPO_LOCAL_ACCESS_RELATIONS",
    "GPO_LOCAL_ACCESS_SOURCE",
    "GPO_METHOD",
    "REMOTE_DESKTOP_USERS_SID",
    "derive_gpo_local_access_edges",
    "gpo_template_bodies_from_store",
]
