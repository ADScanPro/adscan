"""The Group Policy data of a built graph, read once (shared by the GPO passes).

GPO nodes (display name, policy GUID, flags, WMI filter, security filtering),
their enabled ``GPLink`` edges as :class:`~adscan_internal.services.gpo_reach_model.GpoLink`
(with the stored link position), the block-inheritance state of each OU and of
the domain, and a name index for principals a policy file names instead of a
SID. One reader for the DC logon-right settlement (``builtin_remote_access``)
and the GPO-granted local access pass (``gpo_local_access``), so the two never
read the same policy data two ways.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from adscan_internal.services.builtin_principal_identity import normalize_sid
from adscan_internal.services.gpo_reach_model import (
    GPO_BLOCK_INHERITANCE,
    GPO_LINK_ENFORCED,
    GpoLink,
)

#: ``gPCOptions``/``flags`` bit: the GPO's computer settings are disabled.
GPO_FLAG_COMPUTER_SETTINGS_DISABLED = 0x2


def node_properties(node: Any) -> Mapping[str, Any]:
    """A graph node's ``properties`` mapping (empty when absent)."""
    props = node.get("properties") if isinstance(node, dict) else None
    return props if isinstance(props, Mapping) else {}


def node_sid(node: Any) -> str:
    """A graph node's SID, normalized (``""`` when it carries none)."""
    props = node_properties(node)
    for value in (
        node.get("objectId") if isinstance(node, dict) else None,
        node.get("objectid") if isinstance(node, dict) else None,
        props.get("objectid"),
        props.get("objectsid"),
    ):
        if isinstance(value, str) and value.strip():
            return normalize_sid(value)
    return ""


def node_dn(node: Any) -> str:
    """A graph node's distinguished name (``""`` when it carries none)."""
    props = node_properties(node)
    return str(props.get("distinguishedname") or props.get("distinguished_name") or "")


def domain_root_dn(dn: str) -> str:
    """The ``DC=...`` tail of a distinguished name."""
    parts = [part.strip() for part in dn.split(",") if part.strip()]
    return ",".join(part for part in parts if part.upper().startswith("DC="))


def edge_notes(edge: Mapping[str, Any]) -> Mapping[str, Any]:
    """An edge's ``notes`` mapping (empty when absent)."""
    notes = edge.get("notes")
    return notes if isinstance(notes, Mapping) else {}


@dataclass(frozen=True)
class GpoInfo:
    """What a GPO node says about how and to whom it applies."""

    label: str
    guid: str
    computer_settings_disabled: bool
    wmi_filtered: bool
    #: Security filtering: SIDs granted / denied Apply Group Policy, ``None``
    #: when the GPO's security descriptor was not read.
    apply_allow: tuple[str, ...] | None
    apply_deny: tuple[str, ...]


class GpoGraphView:
    """The GPO data of one built graph."""

    def __init__(self, graph: Mapping[str, Any]) -> None:
        nodes = graph.get("nodes") or {}
        edges = graph.get("edges") or []
        self.nodes: Mapping[str, Any] = nodes if isinstance(nodes, Mapping) else {}
        self.gpos: dict[str, GpoInfo] = {}
        for node_id, node in self.nodes.items():
            if not isinstance(node, dict) or str(node.get("kind") or "") != "GPO":
                continue
            props = node_properties(node)
            flags = props.get("gpo_flags")
            try:
                disabled = bool(int(flags) & GPO_FLAG_COMPUTER_SETTINGS_DISABLED) if flags is not None else False
            except (TypeError, ValueError):
                disabled = False
            allow = props.get("gpo_apply_allow")
            deny = props.get("gpo_apply_deny")
            self.gpos[str(node_id)] = GpoInfo(
                label=str(props.get("displayname") or node.get("label") or node_id),
                guid=str(props.get("gpo_guid") or "").strip("{}").upper(),
                computer_settings_disabled=disabled,
                wmi_filtered=bool(props.get("gpo_wmi_filter")),
                apply_allow=tuple(str(s).upper() for s in allow) if isinstance(allow, (list, tuple)) else None,
                apply_deny=tuple(str(s).upper() for s in deny) if isinstance(deny, (list, tuple)) else (),
            )
        self.links_by_gpo: dict[str, list[GpoLink]] = {}
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            if str(edge.get("relation") or "").strip().lower() != "gplink":
                continue
            notes = edge_notes(edge)
            if notes.get("link_disabled"):
                continue
            som = self.nodes.get(str(edge.get("to") or ""))
            if not isinstance(som, dict):
                continue
            som_kind = {"domain": "domain", "ou": "ou", "container": "container", "site": "site"}.get(
                str(som.get("kind") or "").lower(), ""
            )
            som_dn = node_dn(som)
            if not som_kind or (som_kind != "site" and not som_dn):
                continue
            try:
                options = int(notes.get("link_options") or 0)
            except (TypeError, ValueError):
                options = 0
            position = notes.get("link_position")
            self.links_by_gpo.setdefault(str(edge.get("from") or ""), []).append(
                GpoLink(
                    som_dn=som_dn,
                    som_kind=som_kind,
                    enforced=bool(options & GPO_LINK_ENFORCED),
                    link_position=int(position) if isinstance(position, int) else None,
                )
            )
        self.block_by_dn: dict[str, bool | None] = {}
        for node in self.nodes.values():
            if not isinstance(node, dict) or str(node.get("kind") or "") not in {"OU", "Domain"}:
                continue
            dn = node_dn(node)
            if not dn:
                continue
            gpoptions = node_properties(node).get("gpoptions")
            try:
                self.block_by_dn[dn.casefold()] = (
                    bool(int(gpoptions) & GPO_BLOCK_INHERITANCE) if gpoptions is not None else None
                )
            except (TypeError, ValueError):
                self.block_by_dn[dn.casefold()] = None
        self.ids_by_sid: dict[str, str] = {}
        self._names: dict[str, set[str]] = {}
        for node_id, node in self.nodes.items():
            if not isinstance(node, dict):
                continue
            sid = node_sid(node)
            if not sid:
                continue
            self.ids_by_sid.setdefault(sid, str(node_id))
            props = node_properties(node)
            for raw in (
                props.get("samaccountname"),
                str(node.get("label") or "").split("@", 1)[0],
                str(props.get("name") or "").split("@", 1)[0],
            ):
                key = str(raw or "").strip().upper()
                if key:
                    self._names.setdefault(key, set()).add(sid)

    def resolve_name(self, name: str) -> str | None:
        """A name a policy file wrote instead of a SID, to its SID, or ``None``."""
        key = str(name or "").strip().upper()
        if "\\" in key:
            key = key.rsplit("\\", 1)[1]
        sids = self._names.get(key) or set()
        return next(iter(sids)) if len(sids) == 1 else None


__all__ = [
    "GPO_FLAG_COMPUTER_SETTINGS_DISABLED",
    "GpoGraphView",
    "GpoInfo",
    "domain_root_dn",
    "edge_notes",
    "node_dn",
    "node_properties",
    "node_sid",
]
