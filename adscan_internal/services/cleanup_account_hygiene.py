"""Facts about the client's cleanup account, read from directory data.

The pre-scan reversal checklist warns (never blocks) when the cleanup account is
configured more broadly, or more exposed, than reverting ADscan's changes needs
(``reversal_capability.cleanup_account_hygiene_lines``, worded once for the CLI,
the web and the report). This module collects the facts that warning reads, for
one account in its home domain:

* the built-in Administrator: RID 500 of its objectSid;
* its Tier 0 groups: DIRECT ``MemberOf`` edges of its node whose target the
  stamped privilege tier grades Tier 0 (``node_is_tier0_by_stamped_label``);
* a service principal name, pre-authentication not required, a password that
  never expires: the account's own flags as the collector read them.

Never from the account's name. No graph or no node reads as unknown, and an
unknown fact produces no warning.
"""

from __future__ import annotations

from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

__all__ = ["cleanup_account_hygiene_facts"]


def _bare(name: str) -> str:
    text = str(name or "").strip()
    if "\\" in text:
        text = text.split("\\", 1)[1]
    return text.split("@", 1)[0].strip()


def _sid_of(node: dict[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return str(node.get("objectId") or props.get("objectid") or "").strip().upper()


def _label(node: dict[str, Any]) -> str:
    """The group's name as the directory holds it, in prose form.

    Never translated: a localized directory's ``Admins. del dominio`` stays
    that, only de-shouted (the principal humanization SSOT).
    """
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        humanize_principal_for_prose,
    )

    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    text = str(node.get("label") or node.get("name") or "").strip()
    try:
        return humanize_principal_for_prose(
            label=text, samaccountname=str(props.get("samaccountname") or ""), kind="Group"
        ) or text.split("@", 1)[0]
    except Exception:  # noqa: BLE001 - the raw name is still the directory's name
        return text.split("@", 1)[0]


#: Well-known RID / SID of the group behind each administrative revert role.
_ROLE_GROUP_KEYS: tuple[tuple[str, str], ...] = (
    ("domain_admins", "-512"),
    ("enterprise_admins", "-519"),
    ("administrators", "S-1-5-32-544"),
)


def _role_group_names(nodes: dict[str, Any]) -> dict[str, str]:
    """``{role: directory name}`` of the groups that grant the revert roles.

    Matched by well-known SID (RID -512 / -519, ``S-1-5-32-544``), so a
    localized directory gives its own names. A group the graph does not hold is
    absent, and the wording falls back to the canonical English name.
    """
    found: dict[str, str] = {}
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        sid = _sid_of(node)
        if not sid:
            continue
        for role, key in _ROLE_GROUP_KEYS:
            if role in found:
                continue
            if (key.startswith("S-1-") and sid == key) or (
                not key.startswith("S-1-") and sid.startswith("S-1-5-21-") and sid.endswith(key)
            ):
                name = _label(node)
                if name:
                    found[role] = name
    return found


def cleanup_account_hygiene_facts(shell: Any, *, principal: str, domain: str) -> dict[str, Any]:
    """The hygiene facts of ``principal`` in ``domain``; ``{"known": False}`` when unread.

    Never raises.
    """
    if not principal or not domain:
        return {"known": False}
    try:
        from adscan_internal.services.compromise_class import (  # noqa: PLC0415
            node_is_tier0_by_stamped_label,
        )
        from adscan_internal.services.credentials.privilege_role import (  # noqa: PLC0415
            _safe_find_user_node,
            _safe_load_attack_graph,
        )

        graph = _safe_load_attack_graph(shell, domain)
        node = _safe_find_user_node(shell, domain=domain, username=_bare(principal))
        if not isinstance(graph, dict) or not isinstance(node, dict):
            return {"known": False}
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
        sid = _sid_of(node)
        node_ids = {key for key, value in nodes.items() if value is node}
        if sid:
            node_ids.add(f"name:{sid}")
        by_sid = {_sid_of(v): v for v in nodes.values() if isinstance(v, dict) and _sid_of(v)}
        groups: list[dict[str, str]] = []
        seen: set[str] = set()
        for edge in graph.get("edges") or ():
            if not isinstance(edge, dict) or str(edge.get("relation") or "") != "MemberOf":
                continue
            source = str(edge.get("from") or edge.get("source") or "")
            if source not in node_ids:
                continue
            target_id = str(edge.get("to") or edge.get("target") or "")
            target = nodes.get(target_id)
            if not isinstance(target, dict) and target_id.upper().startswith("NAME:S-1-"):
                target = by_sid.get(target_id.split(":", 1)[1].upper())
            if not isinstance(target, dict) or not node_is_tier0_by_stamped_label(target):
                continue
            key = _sid_of(target) or target_id
            if key in seen:
                continue
            seen.add(key)
            groups.append({"label": _label(target), "sid": _sid_of(target)})
        spns = props.get("serviceprincipalnames")
        return {
            "known": True,
            "builtin_administrator": sid.rsplit("-", 1)[-1] == "500" if sid.startswith("S-1-5-21-") else False,
            "tier0_groups": sorted(groups, key=lambda g: g["label"].casefold()),
            "has_spn": bool(props.get("hasspn")) or bool(spns),
            "preauth_disabled": bool(props.get("dontreqpreauth")),
            "password_never_expires": bool(props.get("pwdneverexpires")),
            "role_group_names": _role_group_names(nodes),
        }
    except Exception as exc:  # noqa: BLE001 - a warning never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {"known": False}
