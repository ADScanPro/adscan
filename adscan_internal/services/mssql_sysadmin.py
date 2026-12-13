"""SSOT: which principals are MSSQL sysadmin, read from the attack graph.

A principal is an MSSQL sysadmin when it is the source of a ``SQLAdmin`` edge in
the domain graph (the MSSQL collector derives those from effective sysadmin /
``CONTROL SERVER``), directly or through a group it belongs to. The graph is the
one place this is recorded; group membership is resolved recursively from the
per-domain membership snapshot (the shared membership SSOT), never re-walked from
scratch.

The post-compromise MSSQL re-collection uses this to pick a connecting identity
we already own that is a SQL sysadmin, instead of a domain administrator — a
domain admin is NOT a SQL sysadmin by default (since SQL Server 2008) and would
read only the narrow roster its own login can see.
"""

from __future__ import annotations

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

_SQLADMIN_RELATION = "SQLAdmin"


def _canonical(domain: str, value: str) -> str:
    """Canonicalize a principal label into the membership-snapshot's key space."""
    from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
        _canonical_membership_label,
    )

    return _canonical_membership_label(domain, value)


def mssql_sysadmin_source_labels(shell: object, domain: str) -> set[str]:
    """Canonical labels of every principal that is the source of a ``SQLAdmin``
    edge in the domain graph (users AND groups). Empty on any read problem."""
    from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415

    labels: set[str] = set()
    try:
        graph = load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
        for edge in graph.get("edges") or ():
            if not isinstance(edge, dict) or edge.get("relation") != _SQLADMIN_RELATION:
                continue
            source = nodes.get(edge.get("from")) if isinstance(nodes, dict) else None
            if not isinstance(source, dict):
                continue
            label = str(source.get("label") or source.get("name") or "").strip()
            canonical = _canonical(domain, label)
            if canonical:
                labels.add(canonical)
    except Exception as exc:  # noqa: BLE001 — a read problem must not break the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return labels


def _group_closure(shell: object, domain: str, principal: str) -> set[str]:
    """The canonical groups a principal belongs to, direct and transitive.

    Reuses the per-domain membership snapshot (``user_to_groups`` /
    ``computer_to_groups`` / ``group_to_parents``) — the shared membership SSOT —
    and expands parents breadth-first. No new MemberOf walk.
    """
    from adscan_internal.services.membership_snapshot import load_membership_snapshot  # noqa: PLC0415

    canonical = _canonical(domain, principal)
    if not canonical:
        return set()
    try:
        snapshot = load_membership_snapshot(shell, domain) or {}
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return set()
    user_to_groups = snapshot.get("user_to_groups") if isinstance(snapshot.get("user_to_groups"), dict) else {}
    computer_to_groups = (
        snapshot.get("computer_to_groups") if isinstance(snapshot.get("computer_to_groups"), dict) else {}
    )
    parents_map = snapshot.get("group_to_parents") if isinstance(snapshot.get("group_to_parents"), dict) else {}

    direct = user_to_groups.get(canonical) or computer_to_groups.get(canonical) or []
    if not isinstance(direct, list):
        return set()

    closure: set[str] = set()
    pending = [g for g in direct if g]
    while pending:
        group = _canonical(domain, str(pending.pop()))
        if not group or group in closure:
            continue
        closure.add(group)
        parents = parents_map.get(group) or []
        if isinstance(parents, list):
            pending.extend(str(p) for p in parents if p)
    return closure


def is_principal_mssql_sysadmin(shell: object, domain: str, principal: str) -> bool:
    """True when ``principal`` is an MSSQL sysadmin: itself a ``SQLAdmin`` source,
    or a (transitive) member of a group that is one."""
    sources = mssql_sysadmin_source_labels(shell, domain)
    if not sources:
        return False
    if _canonical(domain, principal) in sources:
        return True
    return bool(_group_closure(shell, domain, principal) & sources)


def select_owned_mssql_sysadmin(
    shell: object,
    domain: str,
    *,
    exclude: "tuple[str, ...] | frozenset[str]" = (),
) -> tuple[str, str] | None:
    """A credential we already hold whose principal is an MSSQL sysadmin.

    Iterates the owned principals of ``domain`` (the ``credentials`` and
    ``kerberos_tickets`` stores), skipping reserved cleanup accounts and any
    ``exclude``d login, and returns the first ``(username, secret)`` whose
    principal is a SQL sysadmin (direct or via a group). ``None`` when none is
    held. The secret is resolved through the credential-store SSOT.
    """
    from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
        get_stored_domain_credential_for_user,
    )
    from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
        is_reserved_cleanup_principal,
    )

    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    domain_data = domains_data.get(domain)
    if not isinstance(domain_data, dict):
        return None

    excluded = {_canonical(domain, str(name)) for name in exclude}
    sources = mssql_sysadmin_source_labels(shell, domain)
    if not sources:
        return None

    candidates: list[str] = []
    seen: set[str] = set()
    for store_key in ("credentials", "kerberos_tickets"):
        store = domain_data.get(store_key)
        if not isinstance(store, dict):
            continue
        for username in store:
            canonical = _canonical(domain, str(username))
            if not canonical or canonical in seen:
                continue
            seen.add(canonical)
            candidates.append(str(username))

    for username in candidates:
        canonical = _canonical(domain, username)
        if canonical in excluded:
            continue
        try:
            if is_reserved_cleanup_principal(shell, domain, username):
                continue
        except Exception as exc:  # noqa: BLE001 — a reserved-check problem is not fatal
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        is_sysadmin = canonical in sources or bool(_group_closure(shell, domain, username) & sources)
        if not is_sysadmin:
            continue
        secret = get_stored_domain_credential_for_user(domains_data, domain=domain, username=username)
        if secret:
            return username, secret
    return None


def select_target_mssql_sysadmin(
    shell: object,
    domain: str,
    *,
    exclude: "tuple[str, ...] | frozenset[str]" = (),
) -> str | None:
    """An enabled user account to replicate so the assessment holds a SQL sysadmin.

    Used by the targeted-DCSync replication plan to NAME one MSSQL sysadmin to
    replicate (a Domain Admin is not a SQL sysadmin by default). Prefers an
    enabled USER account that is a sysadmin (itself a ``SQLAdmin`` source or a
    member of a group that is one), skipping the reserved cleanup account and any
    ``exclude``d login. Returns its ``sAMAccountName`` (lower-cased), or ``None``
    when the domain has no MSSQL sysadmin sources or none is a replicable user.

    Graded from directory data (the graph + the membership snapshot), never from
    the name. ``None`` on any read problem.
    """
    from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415
    from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
        is_reserved_cleanup_principal,
    )

    sources = mssql_sysadmin_source_labels(shell, domain)
    if not sources:
        return None
    excluded = {_canonical(domain, str(name)) for name in exclude}
    try:
        graph = load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    except Exception as exc:  # noqa: BLE001 — a read problem must not break the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if not isinstance(nodes, dict):
        return None

    # A stable scan over enabled user nodes: a direct SQLAdmin source wins, else a
    # (transitive) member of a SQLAdmin group. Deterministic by the node label.
    candidates: list[tuple[str, str]] = []
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        if str(node.get("kind") or node.get("type") or "").strip().lower() != "user":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        if props.get("enabled") is not True:
            continue
        sam = str(props.get("samaccountname") or "").strip()
        label = str(node.get("label") or node.get("name") or "").strip()
        principal = sam or label
        if not principal:
            continue
        canonical = _canonical(domain, label or principal)
        if not canonical or canonical in excluded:
            continue
        candidates.append((label or principal, sam or principal))
    candidates.sort(key=lambda item: item[0].lower())

    for label, sam in candidates:
        try:
            if is_reserved_cleanup_principal(shell, domain, label):
                continue
        except Exception as exc:  # noqa: BLE001 — a reserved-check problem is not fatal
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        canonical = _canonical(domain, label)
        if canonical in sources or bool(_group_closure(shell, domain, label) & sources):
            return sam.lower()
    return None


__all__ = (
    "is_principal_mssql_sysadmin",
    "mssql_sysadmin_source_labels",
    "select_owned_mssql_sysadmin",
    "select_target_mssql_sysadmin",
)
