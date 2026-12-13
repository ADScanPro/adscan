"""The scan account's directory memberships, resolved for the report headline.

The headline route (``adscan_core.reporting.scan_account_route``) is a route of
the canonical listing that the scan account can walk because it belongs to the
route's starting principal. This module answers "which groups does the scan
account belong to, and through which direct group" from the membership SSOT,
once per domain, and never with an expansion of its own:

* the prepared membership snapshot (``membership_snapshot.load_membership_snapshot``),
  which already merges the implicit primary group and the logon identities
  (Authenticated Users, Everyone);
* the transitive closure from ``group_member_index._expand_group_ancestors``,
  the helper every membership reader uses.

A membership ADscan itself created during the run (an AddMember step, an ESC13
group authorisation) is a runtime ``MemberOf`` overlay edge, exported into
``memberships.json`` with a non-collector ``edge_type``. Those are excluded:
"the account is a member of X" must describe the client's directory, or a route
the account only reached by ADscan's own change would headline as if the client
had granted it (the circular-route class fixed for credential provenance).

LITE-safe (no ``pro`` import): the PRO report stamps it today, and the LITE
report or the web worker can call the same function.
"""

from __future__ import annotations

import os
from typing import Any

from adscan_core import telemetry
from adscan_core.reporting.scan_account_route import (
    canonical_principal_label,
    scan_account_membership_block,
)
from adscan_core.rich_output import mark_sensitive, print_exception, print_info_debug

__all__ = [
    "resolve_scan_account_memberships",
    "runtime_membership_groups_for",
]

#: ``edge_type`` prefix of a membership the collector read from the directory.
#: Any other type in the export is a runtime edge ADscan recorded itself.
_COLLECTED_EDGE_TYPE_PREFIX = "native_"


def _is_collected_membership_edge(edge: Any) -> bool:
    if not isinstance(edge, dict):
        return False
    notes = edge.get("notes")
    if isinstance(notes, dict) and "runtime_membership" in notes:
        return False
    return str(edge.get("edge_type") or "").startswith(_COLLECTED_EDGE_TYPE_PREFIX)


def runtime_membership_groups_for(path: str, domain: str, account_label: str) -> set[str]:
    """Groups ``account_label`` belongs to only through a runtime membership.

    Streams the membership export twice (edges, then the few nodes those edges
    name), so neither the raw nodes nor the raw edges are held: memory does not
    grow with the directory. Returns canonical group labels.
    """
    from adscan_core.graph_compact import iter_graph_file  # noqa: PLC0415
    from adscan_internal.services.membership_snapshot_shape import (  # noqa: PLC0415
        _canonical_principal_label_for_membership,
    )

    runtime_edges: list[tuple[str, str]] = []
    for event, _key, value in iter_graph_file(path):
        if event != "edge" or not isinstance(value, dict):
            continue
        if str(value.get("relation") or "") != "MemberOf":
            continue
        if _is_collected_membership_edge(value):
            continue
        runtime_edges.append((str(value.get("from") or ""), str(value.get("to") or "")))
    if not runtime_edges:
        return set()

    wanted = {node_id for edge in runtime_edges for node_id in edge if node_id}
    labels: dict[str, str] = {}
    for event, key, value in iter_graph_file(path):
        if event != "node" or str(key) not in wanted or not isinstance(value, dict):
            continue
        labels[str(key)] = canonical_principal_label(
            _canonical_principal_label_for_membership(value), domain
        )
    return {
        labels.get(to_id, "")
        for from_id, to_id in runtime_edges
        if labels.get(from_id) == account_label and labels.get(to_id)
    }


def resolve_scan_account_memberships(
    workspace_dir: str, domain: str, account: str
) -> dict[str, Any] | None:
    """The scan account's collected memberships as a headline membership block.

    Args:
        workspace_dir: Workspace root.
        domain: The domain whose membership export is read.
        account: The scan account (sAMAccountName or ``NAME@REALM``).

    Returns:
        :func:`~adscan_core.reporting.scan_account_route.scan_account_membership_block`
        (``{"account", "domain", "groups": {group: via}}``), or ``None`` when no
        account or no membership export is available. Best-effort: never raises.
    """
    if not str(account or "").strip() or not str(domain or "").strip():
        return None
    try:
        from adscan_internal.services.group_member_index import (  # noqa: PLC0415
            _expand_group_ancestors,
        )
        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
            load_membership_snapshot,
            membership_snapshot_path,
        )
        from adscan_internal.services.report_attack_paths import _ReportShell  # noqa: PLC0415

        shell = _ReportShell(str(workspace_dir))
        path = membership_snapshot_path(shell, domain)
        if not os.path.exists(path):
            return None
        snapshot = load_membership_snapshot(shell, domain)
        if not isinstance(snapshot, dict):
            return None
        account_label = canonical_principal_label(account, domain)
        direct: list[str] = []
        for key in ("user_to_groups", "computer_to_groups"):
            mapping = snapshot.get(key)
            if isinstance(mapping, dict) and account_label in mapping:
                direct = [str(g) for g in (mapping.get(account_label) or []) if g]
                break
        runtime_only = runtime_membership_groups_for(path, domain, account_label)
        parents = snapshot.get("group_to_parents")
        parents = parents if isinstance(parents, dict) else {}
        cache: dict[str, set[str]] = {}
        groups: dict[str, str] = {}
        direct_labels = [
            label
            for label in (canonical_principal_label(g, domain) for g in direct)
            if label and label not in runtime_only
        ]
        for label in direct_labels:
            groups[label] = ""
        for label in sorted(direct_labels):
            for ancestor in sorted(_expand_group_ancestors(domain, label, parents, cache)):
                groups.setdefault(ancestor, label)
        if runtime_only:
            print_info_debug(
                "[report] headline route ignores runtime memberships of "
                f"{mark_sensitive(account_label, 'user')}: {len(runtime_only)}"
            )
        return scan_account_membership_block(account=account_label, domain=domain, groups=groups)
    except Exception as exc:  # noqa: BLE001 - the headline is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
