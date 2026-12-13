"""Remote access granted by the domain's CN=Builtin remote-access groups.

What the domain's ``CN=Builtin`` groups are
-------------------------------------------
The groups in a domain's ``CN=Builtin`` container (scope "Builtin Local") are
the local groups of that domain's DOMAIN CONTROLLERS. A domain controller has
no Security Accounts Manager of its own: its local groups are these directory
objects. A member server or a workstation keeps its OWN local groups in its own
SAM; joining it to the domain nests only Domain Admins into its local
Administrators and Domain Users into its local Users. So membership in the
domain's ``BUILTIN\\Remote Management Users`` grants nothing on a member host,
and the host collector's own SAMR read (``method="samr"``) is the only source of
a member host's local remote-access groups.

Microsoft documents both halves: "the default groups in the Builtin container
have a group scope of Builtin Local", and its examples state that a member of a
Builtin group acts "for all domain controllers in the domain"
(learn.microsoft.com, "Active Directory security groups"); and PowerShell
remoting needs an account "that's a member of the Administrators or Remote
Management Users group on the remote computer" (``about_Remote_Requirements``).

The rule
--------
* ``Remote Management Users`` (``S-1-5-32-580``) with at least one member:
  one ``Group -CanPSRemote-> DC`` edge per domain controller of the group's own
  domain, writable and read-only alike (an RODC holds the same replicated
  ``CN=Builtin``). A route ``user -MemberOf-> Remote Management Users
  -CanPSRemote-> DC`` is a Tier 0 foothold.
* ``Remote Desktop Users`` (``S-1-5-32-555``) with at least one member: one
  ``Group -CanRDP-> DC`` edge per domain controller whose EFFECTIVE "Allow log
  on through Remote Desktop Services" right (``SeRemoteInteractiveLogonRight``)
  holds the group (or Everyone / Authenticated Users) and whose "Deny log on
  through Remote Desktop Services" does not. Membership alone does not open
  Remote Desktop: on a domain controller the right defaults to Administrators
  only ("Domain Controller Effective Default Settings: Administrators",
  Microsoft, "Allow log on through Remote Desktop Services"). The right is read
  from the SYSVOL security templates (GptTmpl.inf) of the GPOs that apply to
  the controller, by GPO precedence (:mod:`adscan_internal.services.gpo_logon_rights`).
* The same right decides every ``CanRDP`` edge the host collector read onto a
  domain controller (``collector_method="samr"``): a membership of that
  controller's Remote Desktop Users that the right does not let sign in is no
  session, and the edge is removed (the membership stays in the graph).
* When the right cannot be settled (the templates were not read, a template
  could not be read, a WMI filter or a site link that ADscan does not evaluate
  decides it), no ``Remote Desktop Users`` edge is drawn (the default denies),
  and a SAMR-read edge is kept and marked ``confirmation_pending`` with the
  reason (``logon_right_reason``), so it is a lead, never a proven session; the
  finding it feeds is held at pending evidence when every instance is such a
  lead. A later collection that reads the right settles it. Not evaluated, and stated in the basis: GPO security
  filtering and the controller's local security policy.
* A controller whose own local groups the host collector already read (a
  ``CanPSRemote`` edge with ``collector_method="samr"`` lands on it) gets no
  inferred edge: that read is per-host truth and already names every member.

Edges carry ``collector_method="group_inferred"`` and the basis in their notes,
so a reader can tell them from a SAMR-read edge.

Older workspaces (before 15.1.1) carry a synthetic ``Collectable Computers``
scope node and the ``Builtin group -> scope`` edges the collector used to
write; this pass removes them from the build, so a store collected by an older
version builds the same graph a fresh collection would.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_internal.services.attack_graph_core import (
    is_legacy_collectable_computers_scope_node,
)
from adscan_internal.services.builtin_principal_identity import (
    BUILTIN_REMOTE_DESKTOP_USERS_SID,
    BUILTIN_REMOTE_MANAGEMENT_USERS_SID,
    normalize_sid,
)
from adscan_core.reporting.logon_right_note import (
    LOGON_RIGHT_GPO_NOTE,
    LOGON_RIGHT_NOTE,
    LOGON_RIGHT_REASON_NOTE,
)
from adscan_internal.services.gpo_logon_rights import (
    ACCESS_ALLOWED,
    ACCESS_DENIED,
    DC_DEFAULT_REMOTE_INTERACTIVE,
    DENY_REMOTE_INTERACTIVE_LOGON_RIGHT,
    REMOTE_INTERACTIVE_LOGON_RIGHT,
    GpoMeta,
    GpoTemplateView,
    LogonVerdict,
    logon_verdict,
    resolve_logon_right,
)
from adscan_internal.services.gpo_reach_model import GpoLink
from adscan_internal.services.graph_build.passes.gpo_graph_view import GpoGraphView

#: The relations this pass writes.
BUILTIN_REMOTE_ACCESS_RELATIONS: tuple[str, ...] = ("CanPSRemote", "CanRDP")

#: The notes ``source`` every edge of this pass carries.
BUILTIN_REMOTE_ACCESS_SOURCE = "derived_builtin_remote_access"

#: The notes ``collector_method`` (kept from the collector-time inference, so
#: every reader that tells inferred from SAMR-read edges keeps working).
GROUP_INFERRED_METHOD = "group_inferred"

#: Notes a CanRDP edge onto a domain controller carries about the logon right.
CONFIRMATION_PENDING_NOTE = "confirmation_pending"

_BASIS_TEXT = (
    "Member of the domain's BUILTIN\\Remote Management Users group, which is the "
    "local group of every domain controller of the domain and is allowed to "
    "connect over Windows Remote Management by default"
)
_RDP_BASIS_TEXT = (
    "Member of the domain's BUILTIN\\Remote Desktop Users group, which is the "
    "local group of every domain controller of the domain, and the controller's "
    "effective 'Allow log on through Remote Desktop Services' right, read from "
    "the GPOs that apply to it, holds that group. GPO security filtering and "
    "the controller's local security policy are not evaluated"
)

_REMOTE_DESKTOP = "CanRDP"
_REMOTE_MANAGEMENT = "CanPSRemote"


def _node_properties(node: Any) -> Mapping[str, Any]:
    props = node.get("properties") if isinstance(node, dict) else None
    return props if isinstance(props, Mapping) else {}


def _node_sid(node: Any) -> str:
    props = _node_properties(node)
    for value in (
        node.get("objectId") if isinstance(node, dict) else None,
        node.get("objectid") if isinstance(node, dict) else None,
        props.get("objectid"),
        props.get("objectsid"),
    ):
        if isinstance(value, str) and value.strip():
            return normalize_sid(value)
    return ""


def _node_dn(node: Any) -> str:
    props = _node_properties(node)
    return str(props.get("distinguishedname") or props.get("distinguished_name") or "")


def _is_directory_builtin_group(node: Any) -> bool:
    """A ``CN=Builtin`` directory object (a host-local alias carries no DN)."""
    return ",CN=BUILTIN," in _node_dn(node).upper()


def _retire_legacy_scope_nodes(graph: dict[str, Any]) -> int:
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, dict):
        return 0
    scope_ids = {
        str(node_id)
        for node_id, node in nodes.items()
        if is_legacy_collectable_computers_scope_node(node)
    }
    if not scope_ids:
        return 0
    removed = 0
    if isinstance(edges, list):
        kept = [
            edge
            for edge in edges
            if not (
                isinstance(edge, dict)
                and (
                    str(edge.get("to") or "") in scope_ids
                    or str(edge.get("from") or "") in scope_ids
                )
            )
        ]
        removed = len(edges) - len(kept)
        if removed:
            graph["edges"] = kept
    for node_id in scope_ids:
        nodes.pop(node_id, None)
    return removed + len(scope_ids)


def _edge_notes(edge: Mapping[str, Any]) -> Mapping[str, Any]:
    notes = edge.get("notes")
    return notes if isinstance(notes, Mapping) else {}


def _is_samr_edge(edge: Mapping[str, Any]) -> bool:
    return str(_edge_notes(edge).get("collector_method") or "").lower() == "samr"


def _domain_root_dn(dn: str) -> str:
    parts = [part.strip() for part in dn.split(",") if part.strip()]
    tail = [part for part in parts if part.upper().startswith("DC=")]
    return ",".join(tail)


class _LogonRightContext:
    """The GPO data of the built graph, read once, and the per-DC resolutions."""

    def __init__(
        self,
        graph: dict[str, Any],
        templates_by_guid: Mapping[str, GpoTemplateView] | None,
    ) -> None:
        view = GpoGraphView(graph)
        self._view = view
        self._nodes = view.nodes
        self.meta: dict[str, GpoMeta] = {
            gpo_id: GpoMeta(
                label=info.label,
                computer_settings_disabled=info.computer_settings_disabled,
                wmi_filtered=info.wmi_filtered,
            )
            for gpo_id, info in view.gpos.items()
        }
        self.templates: dict[str, GpoTemplateView] | None
        if templates_by_guid is None:
            self.templates = None
        else:
            self.templates = {
                gpo_id: templates_by_guid[info.guid]
                for gpo_id, info in view.gpos.items()
                if info.guid and info.guid in templates_by_guid
            }
        self.links_by_gpo: dict[str, list[GpoLink]] = view.links_by_gpo
        self.block_by_dn: dict[str, bool | None] = view.block_by_dn
        self._cache: dict[str, tuple[Any, Any]] = {}

    def resolve_name(self, name: str) -> str | None:
        """A name the template wrote instead of a SID, to its SID, or ``None``."""
        return self._view.resolve_name(name)

    def rights_for(self, dc_id: str) -> tuple[Any, Any]:
        """``(allow, deny)`` resolutions of the Remote Desktop right on one DC."""
        cached = self._cache.get(dc_id)
        if cached is not None:
            return cached
        dn = _node_dn(self._nodes.get(dc_id))
        common = {
            "object_dn": dn,
            "links_by_gpo": self.links_by_gpo,
            "block_inheritance_by_dn": self.block_by_dn,
            "domain_root_dn": _domain_root_dn(dn),
            "templates": self.templates,
            "meta": self.meta,
        }
        allow = resolve_logon_right(
            right=REMOTE_INTERACTIVE_LOGON_RIGHT,
            default_entries=DC_DEFAULT_REMOTE_INTERACTIVE,
            **common,
        )
        deny = resolve_logon_right(
            right=DENY_REMOTE_INTERACTIVE_LOGON_RIGHT, default_entries=(), **common
        )
        result = (allow, deny)
        self._cache[dc_id] = result
        return result

    def verdict(self, dc_id: str, token_sids: set[str]) -> LogonVerdict:
        if not _node_dn(self._nodes.get(dc_id)):
            return LogonVerdict(access="unknown", reason="controller_dn_not_collected")
        allow, deny = self.rights_for(dc_id)
        return logon_verdict(
            allow=allow, deny=deny, token_sids=token_sids, resolve_name=self.resolve_name
        )


def _rdp_notes(verdict: LogonVerdict) -> dict[str, Any]:
    if verdict.access == ACCESS_ALLOWED:
        notes: dict[str, Any] = {LOGON_RIGHT_NOTE: "allowed"}
        if verdict.deciding_gpo:
            notes[LOGON_RIGHT_GPO_NOTE] = verdict.deciding_gpo
        return notes
    return {
        LOGON_RIGHT_NOTE: "unknown",
        LOGON_RIGHT_REASON_NOTE: verdict.reason or "not_read",
        CONFIRMATION_PENDING_NOTE: True,
        **({LOGON_RIGHT_GPO_NOTE: verdict.deciding_gpo} if verdict.deciding_gpo else {}),
    }


def _group_closure_sids(
    nodes: Mapping[str, Any], member_of: Mapping[str, set[str]], principal_id: str
) -> set[str]:
    """SIDs of ``principal_id`` and every group it reaches over ``MemberOf``."""
    seen: set[str] = set()
    stack = [principal_id]
    sids: set[str] = set()
    while stack and len(seen) < 10_000:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        sid = _node_sid(nodes.get(current))
        if sid:
            sids.add(sid)
        stack.extend(member_of.get(current, ()))
    return sids


def _settle_samr_remote_desktop_edges(
    graph: dict[str, Any], context: _LogonRightContext
) -> int:
    """Apply the Remote Desktop right to every SAMR-read ``CanRDP`` onto a DC."""
    from adscan_internal.services.computer_node_role import (  # noqa: PLC0415
        classify_computer_node_role,
    )

    nodes = graph.get("nodes") or {}
    edges = graph.get("edges") or []
    member_of: dict[str, set[str]] = {}
    for edge in edges:
        if isinstance(edge, dict) and str(edge.get("relation") or "") == "MemberOf":
            member_of.setdefault(str(edge.get("from") or ""), set()).add(
                str(edge.get("to") or "")
            )
    dc_cache: dict[str, bool] = {}

    def _is_dc(node_id: str) -> bool:
        if node_id not in dc_cache:
            node = nodes.get(node_id)
            try:
                dc_cache[node_id] = (
                    isinstance(node, dict)
                    and str(node.get("kind") or "") == "Computer"
                    and classify_computer_node_role(node) in {"writable_dc", "rodc"}
                )
            except Exception:  # noqa: BLE001 — a malformed node is simply not a DC
                dc_cache[node_id] = False
        return dc_cache[node_id]

    changed = 0
    kept: list[Any] = []
    for edge in edges:
        if (
            not isinstance(edge, dict)
            or str(edge.get("relation") or "") != _REMOTE_DESKTOP
            or not _is_samr_edge(edge)
            or not _is_dc(str(edge.get("to") or ""))
        ):
            kept.append(edge)
            continue
        source_id = str(edge.get("from") or "")
        # The host collector drew this edge because the source is in the
        # controller's Remote Desktop Users: that group is in its token.
        token = _group_closure_sids(nodes, member_of, source_id) | {
            BUILTIN_REMOTE_DESKTOP_USERS_SID
        }
        verdict = context.verdict(str(edge.get("to") or ""), token)
        if verdict.access == ACCESS_DENIED:
            changed += 1
            continue
        notes = dict(_edge_notes(edge))
        notes.update(_rdp_notes(verdict))
        if notes != dict(_edge_notes(edge)):
            edge["notes"] = notes
            changed += 1
        kept.append(edge)
    if len(kept) != len(edges):
        graph["edges"] = kept
    return changed


def derive_builtin_remote_access_edges(
    graph: dict[str, Any],
    *,
    gpo_templates: Mapping[str, GpoTemplateView] | None = None,
) -> int:
    """Apply the rule of this module to ``graph`` in place.

    Args:
        graph: The graph being built.
        gpo_templates: The collected GPO security templates by policy GUID
            (upper, no braces), or ``None`` when the collection read none.

    Returns:
        How many edges and nodes were added, changed or removed.
    """
    changed = _retire_legacy_scope_nodes(graph)
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, dict) or not isinstance(edges, list):
        return changed

    context = _LogonRightContext(graph, gpo_templates)
    changed += _settle_samr_remote_desktop_edges(graph, context)
    edges = graph.get("edges") or []

    wanted = {
        BUILTIN_REMOTE_MANAGEMENT_USERS_SID: _REMOTE_MANAGEMENT,
        BUILTIN_REMOTE_DESKTOP_USERS_SID: _REMOTE_DESKTOP,
    }
    groups = [
        (str(node_id), wanted[_node_sid(node)])
        for node_id, node in sorted(nodes.items(), key=lambda item: str(item[0]))
        if isinstance(node, dict)
        and str(node.get("kind") or "") == "Group"
        and _node_sid(node) in wanted
        and _is_directory_builtin_group(node)
    ]
    if not groups:
        return changed

    group_ids = {group_id for group_id, _ in groups}
    with_members: set[str] = set()
    samr_read_hosts: dict[str, set[str]] = {_REMOTE_MANAGEMENT: set(), _REMOTE_DESKTOP: set()}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "")
        target = str(edge.get("to") or "")
        if relation == "MemberOf" and target in group_ids:
            with_members.add(target)
        elif relation in samr_read_hosts and _is_samr_edge(edge):
            samr_read_hosts[relation].add(target)

    # Deferred: ``attack_graph_service`` imports the core that imports the
    # privileged-group module, and the passes load lazily for the same reason.
    from adscan_internal.services import attack_graph_service  # noqa: PLC0415
    from adscan_internal.services.privileged_group_escalation import (  # noqa: PLC0415
        domain_controller_node_ids_for_domain,
        resolve_escalation_domain_node_id,
    )

    index = attack_graph_service.EdgeUpsertIndex()
    for group_id, relation in groups:
        if group_id not in with_members:
            continue
        group_node = nodes[group_id]
        domain_node_id = resolve_escalation_domain_node_id(graph, group_node)
        if not domain_node_id:
            continue
        for dc_id in domain_controller_node_ids_for_domain(graph, domain_node_id):
            if dc_id in samr_read_hosts[relation]:
                continue
            notes: dict[str, Any] = {
                "collector_method": GROUP_INFERRED_METHOD,
                "source": BUILTIN_REMOTE_ACCESS_SOURCE,
                "target_selector": "domain_controllers",
            }
            if relation == _REMOTE_DESKTOP:
                # Drawn only on a right that was READ and holds the group: the
                # documented default on a domain controller is Administrators
                # only, so an unread right is no ground for a new edge.
                verdict = context.verdict(dc_id, {BUILTIN_REMOTE_DESKTOP_USERS_SID})
                if verdict.access != ACCESS_ALLOWED:
                    continue
                notes.update(_rdp_notes(verdict))
                notes["basis"] = _RDP_BASIS_TEXT
            else:
                notes["basis"] = _BASIS_TEXT
            before = len(graph.get("edges") or [])
            attack_graph_service.upsert_edge(
                graph,
                index=index,
                from_id=group_id,
                to_id=dc_id,
                relation=relation,
                edge_type="native_derived",
                status="discovered",
                notes=notes,
                log_creation=False,
            )
            if len(graph.get("edges") or []) > before:
                changed += 1
    return changed


def gpo_templates_from_store(store: Any) -> dict[str, GpoTemplateView] | None:
    """The GPO security templates the collection stored, or ``None`` if none."""
    from adscan_internal.services.graph_build.ingest import (  # noqa: PLC0415
        DATUM_GPO_SECURITY_TEMPLATES,
    )

    templates: dict[str, GpoTemplateView] = {}
    for datum in store.iter_data(DATUM_GPO_SECURITY_TEMPLATES):
        body = datum.body if isinstance(datum.body, Mapping) else {}
        rights_raw = body.get("privilege_rights")
        rights = {
            str(key).casefold(): tuple(str(v) for v in (values or ()))
            for key, values in (rights_raw.items() if isinstance(rights_raw, Mapping) else ())
        }
        templates[str(datum.key).strip("{}").upper()] = GpoTemplateView(
            state=str(body.get("state") or ""), rights=rights
        )
    return templates or None


__all__ = (
    "BUILTIN_REMOTE_ACCESS_RELATIONS",
    "BUILTIN_REMOTE_ACCESS_SOURCE",
    "CONFIRMATION_PENDING_NOTE",
    "GROUP_INFERRED_METHOD",
    "LOGON_RIGHT_NOTE",
    "LOGON_RIGHT_REASON_NOTE",
    "derive_builtin_remote_access_edges",
    "gpo_templates_from_store",
    "is_legacy_collectable_computers_scope_node",
)
