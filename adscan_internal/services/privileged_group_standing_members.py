"""Standing members of the groups Microsoft says must stay empty.

Spec ``2026-12-08-tier-policy-and-privilege-concentration-ssot`` section 7. Schema
Admins and Enterprise Admins are used only during forest operations; Account,
Server, Print and Backup Operators and DnsAdmins are legacy delegation groups
whose members can take over a domain controller with one known technique. Any
standing member is a finding, with no count threshold.

Two members are OBSERVATIONS, not findings (founder decision 2026-12-08): the
built-in Administrator (RID 500) in Schema Admins and Enterprise Admins of the
forest root (Microsoft's own default), and the account the client designated to
undo ADscan's changes, in Enterprise Admins (the revert-rights registry can need
it there for a forest-wide revert).

A population-sized group nested into one of them (Domain Users, or any group the
privileged-population model sizes as a population) is reported here too, with
its size: the tier-finalisation step deliberately does not make its members
Tier 0, so this finding is where that nesting is stated.

Identification is by SID or RID, never by a localized display name. DnsAdmins has
no fixed RID (it is created when the DNS role is installed and its RID varies);
its sAMAccountName, which Windows never localizes, identifies it.

Pure: reads a graph dict, writes nothing.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from adscan_core.reporting.privilege_population_model import group_scope

#: Group key -> (well-known BUILTIN SID, or domain RID, or sAMAccountName).
_BUILTIN_SIDS: dict[str, str] = {
    "account_operators": "S-1-5-32-548",
    "server_operators": "S-1-5-32-549",
    "print_operators": "S-1-5-32-550",
    "backup_operators": "S-1-5-32-551",
}
_DOMAIN_RIDS: dict[str, int] = {"schema_admins": 518, "enterprise_admins": 519}
_FOREST_OPERATION_GROUPS = frozenset(_DOMAIN_RIDS)
_DNSADMINS_SAM = "dnsadmins"

#: Observation reasons (a member that does not make the finding fire).
OBSERVATION_BUILTIN_ADMINISTRATOR = "builtin_administrator"
OBSERVATION_CLEANUP_ACCOUNT = "cleanup_account"


@dataclass
class StandingGroup:
    """One must-be-empty group and what sits in it."""

    group_key: str
    label: str
    sid: str
    members: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "group_key": self.group_key,
            "group": self.label,
            "group_sid": self.sid,
            "members": self.members,
            "observations": self.observations,
        }


def _props(node: Mapping[str, Any]) -> Mapping[str, Any]:
    props = node.get("properties")
    return props if isinstance(props, Mapping) else {}


def _sid(node: Mapping[str, Any]) -> str:
    return str(_props(node).get("objectid") or node.get("objectId") or "").strip().upper()


def _kind(node: Mapping[str, Any]) -> str:
    return str(node.get("kind") or "").strip().lower()


def _label(node: Mapping[str, Any]) -> str:
    return str(node.get("label") or _props(node).get("name") or "")


def _domain_sid(sid: str) -> str:
    return sid.rsplit("-", 1)[0] if sid.startswith("S-1-5-21-") else ""


def _rid(sid: str) -> int | None:
    try:
        return int(sid.rsplit("-", 1)[1])
    except (IndexError, ValueError):
        return None


def classify_must_be_empty_group(node: Mapping[str, Any]) -> str | None:
    """Return the group key when ``node`` is a group that must stay empty, else ``None``."""
    if _kind(node) != "group":
        return None
    sid = _sid(node)
    for key, builtin in _BUILTIN_SIDS.items():
        if sid == builtin or sid.endswith("-" + builtin):
            return key
    if sid.startswith("S-1-5-21-"):
        rid = _rid(sid)
        for key, wanted in _DOMAIN_RIDS.items():
            if rid == wanted:
                return key
    sam = str(_props(node).get("samaccountname") or "").strip().casefold()
    if sam == _DNSADMINS_SAM:
        return "dns_admins"
    return None


def _bare_name(node: Mapping[str, Any]) -> str:
    sam = str(_props(node).get("samaccountname") or "").strip()
    if not sam:
        sam = _label(node).split("@", 1)[0]
    return sam.casefold()


def standing_members(
    graph: Mapping[str, Any],
    *,
    population_ids: Iterable[str] = (),
    cleanup_names: Iterable[str] = (),
) -> list[StandingGroup]:
    """Every must-be-empty group of the graph with its direct members and observations.

    Args:
        graph: The attack graph (``nodes`` keyed by id, ``edges`` with MemberOf).
        population_ids: Node ids of the account population (sizes a nested group).
        cleanup_names: Case-folded names of the configured cleanup accounts.

    Returns:
        One :class:`StandingGroup` per must-be-empty group that has at least one
        member or observation, ordered by group label.
    """
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, Mapping) or not isinstance(edges, list):
        return []
    population = {str(i) for i in population_ids}
    cleanup = {str(n).casefold() for n in cleanup_names if str(n).strip()}
    children: dict[str, set[str]] = {}
    for edge in edges:
        if isinstance(edge, Mapping) and str(edge.get("relation") or "") == "MemberOf":
            src, dst = str(edge.get("from") or ""), str(edge.get("to") or "")
            if src and dst and src != dst:
                children.setdefault(dst, set()).add(src)

    def _population_members(group_id: str) -> int:
        seen: set[str] = set()
        stack = [group_id]
        while stack:
            for child in children.get(stack.pop(), ()):
                if child not in seen:
                    seen.add(child)
                    stack.append(child)
        return len(seen & population)

    results: list[StandingGroup] = []
    for group_id, group in nodes.items():
        if not isinstance(group, Mapping):
            continue
        key = classify_must_be_empty_group(group)
        if key is None:
            continue
        entry = StandingGroup(key, _label(group), _sid(group))
        group_domain_sid = _domain_sid(entry.sid)
        for member_id in sorted(children.get(str(group_id), ())):
            member = nodes.get(member_id)
            if not isinstance(member, Mapping):
                continue
            member_sid = _sid(member)
            record: dict[str, Any] = {"member": _label(member), "kind": _kind(member) or "unknown"}
            if member_sid:
                record["sid"] = member_sid
            if key in _FOREST_OPERATION_GROUPS:
                if _rid(member_sid) == 500 and _domain_sid(member_sid) == group_domain_sid:
                    entry.observations.append({**record, "reason": OBSERVATION_BUILTIN_ADMINISTRATOR})
                    continue
                if key == "enterprise_admins" and _bare_name(member) in cleanup:
                    entry.observations.append({**record, "reason": OBSERVATION_CLEANUP_ACCOUNT})
                    continue
            if record["kind"] == "group":
                size = _population_members(member_id)
                scope = group_scope(size, "tier0", len(population), symbolic_broad=_is_broad(member))
                record["population_members"] = size
                record["population"] = not scope.role
            entry.members.append(record)
        if entry.members or entry.observations:
            results.append(entry)
    return sorted(results, key=lambda g: g.label.casefold())


def _is_broad(node: Mapping[str, Any]) -> bool:
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        _graph_node_is_broad_logon_source,
    )

    return _graph_node_is_broad_logon_source(node)


def has_finding(groups: Iterable[StandingGroup]) -> bool:
    """Whether any group carries a member that is not an observation."""
    return any(group.members for group in groups)


__all__ = (
    "OBSERVATION_BUILTIN_ADMINISTRATOR",
    "OBSERVATION_CLEANUP_ACCOUNT",
    "StandingGroup",
    "classify_must_be_empty_group",
    "has_finding",
    "standing_members",
)
