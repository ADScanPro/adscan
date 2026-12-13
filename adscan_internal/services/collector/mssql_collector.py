"""Native MSSQL authorization collector for ADscan.

The SQL-server equivalent of the read-only ACE collection the LDAP/SMB collector
already performs. It materializes the **authorization facts** of every reachable
MSSQL instance into the attack graph as effective ``SQLAccess`` / ``SQLAdmin``
edges between AD principal/group nodes and the instance host node, with the raw
``sys.server_principals`` / ``sys.server_role_members`` / ``sys.server_permissions``
rows stored as edge ``evidence``.

Scope (v1, see ``docs/superpowers/specs/2026-06-16-mssql-collector-design.md`` §6):

  * Instance discovery — ``MSSQLSvc/*`` SPNs from the LDAP graph ∩ ``mssql/ips.txt``
    from the port scan.
  * Authorization enumeration — connect via the existing native TDS path
    (``ImpacketMSSQLBackend``), enumerate logins / role memberships / explicit
    server permissions, compute **effective** sysadmin / ``CONTROL SERVER`` via the
    fixed-role hierarchy, degrade gracefully by the connecting login's privilege.
  * SID correlation — hex SID → ``S-1-5-…`` → match the graph node by ``objectId``.
    A **group** login attaches the edge to the GROUP node, so the existing
    ``MemberOf`` edges deliver the blast radius for free.
  * Store commit — each enumerated instance is one ``mssql`` unit of the domain's
    graph store (its principals, permissions, linked servers and the host it
    resolved to). The build derives the effective ``SQLAccess`` (CONNECT) /
    ``SQLAdmin`` (effective sysadmin / CONTROL SERVER) and the linked-server
    edges from it (``graph_build/passes/mssql.py``); this module writes no edge.

The **escalation actions** (xp_cmdshell, EXECUTE AS, CLR → SYSTEM) are NOT here —
they stay lazy in the ``ask_for_user_privs`` followup (out of scope, §9). This
module is the single source of truth for "enumerate MSSQL authorization as
credential X"; the followup delegates discovery here (§6.3).

AD constraints (skill ``adscan-ad-constraints``):
  * Native TDS via the existing posture-aware backend — Kerberos SPN promoted to
    FQDN, Kerberos→NTLM infra fallback, ccache login. No new TDS client.
  * FQDN (never IP) for the Kerberos SPN, resolved from the workspace inventory.
  * Enterprise scale (§10) — scoped to discovered instances (few), bounded by an
    ``asyncio.Semaphore``, per-instance connect timeout, reachability pre-filter on
    the caller's side. OPSEC: one login per instance = a couple of 4624/4625.
"""

from __future__ import annotations

import asyncio
import binascii
import dataclasses
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from adscan_core import telemetry
from adscan_core.scan_pacing import active_pacing, component_pacing
from adscan_core.scan_pacing.pacing_consumers import consumer as _pacing_consumer
from adscan_core.scan_pacing.pacing_runtime import Outcome, active_runtime
from adscan_core.rich_output import print_info, print_info_debug, print_info_verbose
from adscan_internal.rich_output import mark_sensitive
from adscan_core.rich_output import print_exception


# ---------------------------------------------------------------------------
# Tuning (scan-pacing SSOT ``collector.mssql``; grounded in AD-constraints §10)
# ---------------------------------------------------------------------------

DEFAULT_MSSQL_PORT = 1433
_MSSQL_PACING = _pacing_consumer("collector.mssql")
# Default-level values, kept as names; the live values resolve through the pacing.
_DEFAULT_PER_INSTANCE_TIMEOUT = _MSSQL_PACING.param("per_instance_timeout_s").default  # 30 s
# Per-instance WALL budget for the whole enumeration (auth sweep + linked-server
# discovery + best-effort enrichment probes), enforced by the outer
# ``asyncio.wait_for``. This is a HUNG-INSTANCE safety net, NOT a per-query budget
# the normal path should race against — so it is deliberately GENEROUS and
# DECOUPLED from the per-query socket timeout. An instance runs a bounded but
# growing number of queries (≈5 core + 2 per linked server), and each pays the
# real round-trip latency; over a slow VPN (adscan-ad-constraints §7bis, RTT
# 300-400ms, multi-round-trip TDS auth) a legitimate enumeration with several
# linked servers can take tens of seconds. Sizing the wall budget to the per-query
# timeout (the old ``+15`` = 45s) made the normal path RACE its own safety net:
# once each query got slow (e.g. Kerberos retried per-query on an SPN-less
# instance) the total blew the budget, timed out the WHOLE instance and discarded
# every already-enumerated edge — a best-effort probe silently killing the core
# output. A generous wall budget + fast queries means a working instance never
# trips it; only a genuinely hung instance is killed (each query already bounded
# by the per-query socket timeout).
_DEFAULT_INSTANCE_WALL_BUDGET = _MSSQL_PACING.param("instance_wall_budget_s").default  # 120 s
_DEFAULT_CONCURRENCY = _MSSQL_PACING.param("concurrency").default  # 8: gentle login fan-out for EDR

# Fixed server role whose membership (direct OR transitive) is sysadmin-equivalent.
_SYSADMIN_ROLE = "sysadmin"
# Explicit server permission that confers sysadmin-equivalent control.
_CONTROL_SERVER_PERMISSION = "control server"
# Fixed server role whose membership (direct OR transitive) confers ADMINISTER
# BULK OPERATIONS-equivalent capability (OPENROWSET(BULK ...) arbitrary-file-read).
_BULK_ADMIN_ROLE = "bulkadmin"
# Explicit server permission that confers OPENROWSET(BULK ...) capability.
_BULK_OPERATIONS_PERMISSION = "administer bulk operations"
# Vulnerability finding key for a NON-sysadmin principal holding ADMINISTER BULK
# OPERATIONS (arbitrary file read via OPENROWSET(BULK ...) as the SQL service
# account). Declared in the vuln catalog (PRO ``VULN_CATALOG`` + LITE meta slice)
# and mapped by every compliance framework. Suppressed for sysadmin, where the
# capability is inherent to the role.
_BULK_OPS_OVERPRIVILEGE_FINDING_KEY = "mssql_bulk_operations_overprivilege"

# SQL principal ``type`` codes that correspond to an AD principal we can correlate
# back to a graph node by SID. S=SQL login (local, no AD SID), R=server role.
_AD_BACKED_PRINCIPAL_TYPES = frozenset({"U", "G"})  # Windows user / Windows group
_GROUP_PRINCIPAL_TYPES = frozenset({"G"})


def _pacing() -> Any:
    """The MSSQL collector's resolved pacing parameters."""
    return component_pacing(active_pacing(), "collector.mssql")


# ---------------------------------------------------------------------------
# Config & result models
# ---------------------------------------------------------------------------


@dataclass
class MSSQLCollectorConfig:
    """Credentials + tuning for the MSSQL authorization collection phase."""

    domain: str
    username: str
    secret: str  # password, 32-hex NT hash, or a ``.ccache`` path
    use_kerberos: bool = False
    kdc_host: str | None = None  # DC/KDC IP for impacket's self-minted AS/TGS
    # Password / NT hash for the same principal, used only as a posture-aware
    # NTLM fallback when ``secret`` is a ``.ccache`` and the instance has no
    # ``MSSQLSvc`` SPN (Kerberos → ``KDC_ERR_S_PRINCIPAL_UNKNOWN``). Resolved by
    # the caller via the SSOT ``resolve_mssql_ntlm_fallback_secret`` and made
    # sticky on the backend so every collector query carries it. ``None`` when
    # no NTLM fallback should be attempted (non-ccache secret, NTLM known-
    # blocked by posture, or no NTLM-usable secret available).
    ntlm_fallback_secret: str | None = None
    port: int = DEFAULT_MSSQL_PORT
    per_instance_timeout: int = field(
        default_factory=lambda: _pacing()["per_instance_timeout_s"]
    )
    # Whole-instance enumeration ceiling (hung-instance safety net) — decoupled
    # from and much larger than the per-query socket timeout above. See
    # ``_DEFAULT_INSTANCE_WALL_BUDGET``.
    instance_wall_budget: int = field(
        default_factory=lambda: _pacing()["instance_wall_budget_s"]
    )
    concurrency: int = field(default_factory=lambda: _pacing()["concurrency"])
    # Decides whether a linked server's far side may be probed from this
    # collection (``engagement_scope.linked_server_target_verdict`` bound to the
    # shell, with the collecting domain's inventory resolving a bare name or
    # IP). ``None``: no engagement context, probe.
    link_gate: Callable[[Any], Any] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class MSSQLInstance:
    """One discovered MSSQL instance worth probing."""

    host: str  # IP (reachable, from mssql/ips.txt)
    fqdn: str | None = None  # FQDN for the Kerberos SPN (MSSQLSvc/<fqdn>:<port>)
    spn: str | None = None  # the MSSQLSvc SPN that surfaced it (if any)


@dataclass
class MSSQLPrincipalFact:
    """One server principal resolved against the AD graph."""

    principal_id: int
    name: str
    type_code: str  # S/U/G/R/C/K/E/X
    type_desc: str
    is_disabled: bool
    sid: str | None  # normalized S-1-5-… (None for SQL logins / roles)
    is_group: bool
    effective_sysadmin: bool
    # Effective ADMINISTER BULK OPERATIONS capability (sysadmin, bulkadmin role
    # membership, or an explicit grant) — feeds the OPENROWSET(BULK ...)
    # arbitrary-file-read attack step, chained off SQLAccess/SQLAdmin.
    effective_bulk_admin: bool = False
    # Graph node (objectId) the SID correlated to, when an AD-backed login matched.
    matched_object_id: str | None = None
    matched_label: str | None = None
    # How this principal was resolved. ``None`` for a row read directly from
    # ``sys.server_principals``; ``"low_privilege_suser_name"`` for a role member
    # the connecting login could not see in the catalog and that was resolved via
    # ``SUSER_NAME`` / ``SUSER_SID`` (so the graph pass sets user-vs-group from the
    # SID-matched node rather than from an MSSQL type we could not read).
    resolution: str | None = None
    # Whether this principal can reach OS command execution on the instance
    # (``xp_cmdshell``): the three-state verdict of
    # ``adscan_core.reporting.mssql_rce_reach``, with the OS identity lane it
    # yields and the facts it was computed from (each observed true / false, or
    # ``None`` when not visible to the collector). Empty on a unit collected
    # before this verdict existed; the engine then reads ``SQLAdmin`` as the
    # structural sysadmin lane and ``SQLAccess`` as unknown.
    xp_cmdshell_reach: str = ""
    xp_cmdshell_reach_reason: str = ""
    xp_cmdshell_os_identity: str = ""
    xp_cmdshell_os_account: str = ""
    xp_cmdshell_enabled: bool | None = None
    xp_cmdshell_facts: dict[str, Any] | None = None


@dataclass
class MSSQLInstanceAuthorization:
    """Enumeration outcome for one instance under one credential."""

    instance: MSSQLInstance
    connected: bool
    connecting_login: str = ""
    connecting_is_sysadmin: bool = False
    view_any_definition: bool = False  # full cross-principal visibility achieved
    principals: list[MSSQLPrincipalFact] = field(default_factory=list)
    role_members: list[dict[str, Any]] = field(default_factory=list)
    permissions: list[dict[str, Any]] = field(default_factory=list)
    # Linked servers discovered on this instance (READ-ONLY). Each carries its
    # remote ``data_source`` host + the local↔remote login mappings, from which
    # the collector emits theoretical ``MssqlLinkedServerLateral`` edges.
    linked_servers: list[Any] = field(default_factory=list)
    error: str | None = None
    #: ``(stage, reason)`` for each query on a connected instance that never ran
    #: (``collection_integrity.cut_off_read_reason``: a lost connection or an
    #: unrecovered Kerberos clock skew). A refusal is not listed: it is the
    #: login's visibility, which the roster already degrades to.
    query_failures: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class MSSQLCollectionSummary:
    """Aggregate outcome of one collection run for telemetry / wiring."""

    instances_discovered: int = 0
    instances_connected: int = 0
    sqlaccess_edges: int = 0
    sqladmin_edges: int = 0
    linked_server_edges: int = 0
    negative_facts: int = 0
    errors: int = 0
    #: Queries that never ran on a connected instance (see
    #: ``MSSQLInstanceAuthorization.query_failures``); counted in ``errors`` too.
    incomplete_reads: int = 0


# ---------------------------------------------------------------------------
# SID conversion (hex SID → S-1-5-… ) — pure logic, L1-tested
# ---------------------------------------------------------------------------


def hex_sid_to_string(hex_sid: str) -> str | None:
    """Convert a ``CONVERT(VARCHAR(85), sid, 1)`` hex SID to canonical form.

    Mirrors MSSQLHound's ``convertHexSIDToString`` (and the PowerShell
    ``ConvertTo-SecurityIdentifier`` behaviour): parse the binary SID structure
    (revision, sub-authority count, 6-byte big-endian identifier authority,
    then N little-endian 32-bit sub-authorities) into ``S-<rev>-<auth>-<sub…>``.

    Args:
        hex_sid: A ``0x…`` hex string (impacket may also return raw ``bytes`` —
            the caller normalizes those to hex first).

    Returns:
        The canonical ``S-1-5-21-…`` string, or ``None`` when the value is empty,
        not a valid SID, or a SQL-login placeholder (``0x01`` / ``0x``).
    """
    cleaned = str(hex_sid or "").strip()
    if not cleaned or cleaned.lower() in {"0x", "0x01"}:
        return None
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return None
    try:
        raw = binascii.unhexlify(cleaned)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8:
        return None
    revision = raw[0]
    if revision != 1:
        return None
    sub_auth_count = raw[1]
    expected_len = 8 + sub_auth_count * 4
    if len(raw) < expected_len:
        return None
    authority = int.from_bytes(raw[2:8], byteorder="big")
    parts = [f"S-{revision}-{authority}"]
    for i in range(sub_auth_count):
        offset = 8 + i * 4
        sub = struct.unpack("<I", raw[offset : offset + 4])[0]
        parts.append(str(sub))
    return "-".join(parts)


def _coerce_sid_value(value: Any) -> str | None:
    """Normalize an impacket TDS ``sid`` cell (hex str OR raw bytes) to a SID."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        # impacket returns ``varbinary`` sids as raw bytes on some drivers.
        return hex_sid_to_string("0x" + bytes(value).hex())
    return hex_sid_to_string(str(value))


def _truthy(value: Any) -> bool:
    """Coerce a TDS scalar (int/str/bool) to bool — None/0/'0' → False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "t"}
    return bool(value)


def _to_int(value: Any) -> int | None:
    """Best-effort int coercion of a TDS scalar; ``None`` on failure."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None
    return None


# ---------------------------------------------------------------------------
# Effective-sysadmin derivation — pure logic, L1-tested
# ---------------------------------------------------------------------------


def _compute_effective_ids_for_roles_and_permission(
    principals: Iterable[dict[str, Any]],
    role_members: Iterable[dict[str, Any]],
    permissions: Iterable[dict[str, Any]],
    *,
    target_role_names: frozenset[str],
    target_permission_name: str,
) -> set[int]:
    """Return principal_ids that reach ANY of ``target_role_names`` (transitively
    through nested role membership) OR hold an explicit GRANT of
    ``target_permission_name``.

    Shared walk behind :func:`compute_effective_sysadmin_ids` (target role
    ``sysadmin`` + permission ``CONTROL SERVER``) and
    :func:`compute_effective_bulk_admin_ids` (target roles ``sysadmin`` +
    ``bulkadmin`` + permission ``ADMINISTER BULK OPERATIONS``) — both derive
    from the SAME already-collected catalog rowsets
    (``sys.server_principals`` / ``sys.server_role_members`` /
    ``sys.server_permissions``), so a new privilege-equivalence check is a new
    (role-set, permission) pair over this one walk, never a new round trip.
    """
    # principal_id → name, and the target roles' principal_id(s).
    name_by_id: dict[int, str] = {}
    role_principal_ids: set[int] = set()
    target_role_ids: set[int] = set()
    for row in principals:
        pid = _to_int(row.get("principal_id"))
        if pid is None:
            continue
        name = str(row.get("name") or "").strip()
        name_by_id[pid] = name
        type_code = str(row.get("type") or "").strip().upper()
        if type_code == "R":
            role_principal_ids.add(pid)
            if name.lower() in target_role_names:
                target_role_ids.add(pid)

    # Build member → {role_id} adjacency from the role-members rowset. Use the
    # role NAME as a fallback when the target role id was not in the principal
    # roster (a low-priv login may not see the role principal row itself).
    member_to_roles: dict[int, set[int]] = {}
    for row in role_members:
        member_id = _to_int(row.get("member_principal_id"))
        role_id = _to_int(row.get("role_principal_id"))
        if member_id is None or role_id is None:
            continue
        member_to_roles.setdefault(member_id, set()).add(role_id)
        role_name = str(row.get("role_name") or "").strip().lower()
        if role_name in target_role_names:
            target_role_ids.add(role_id)

    effective: set[int] = set()

    # Transitive closure: a principal that is (transitively) a member of any
    # target role id is effective. Roles can nest (a custom role can be a
    # member of sysadmin), so walk the membership graph.
    def _reaches_target(start: int) -> bool:
        stack = [start]
        seen: set[int] = set()
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            roles = member_to_roles.get(current, set())
            if roles & target_role_ids:
                return True
            # Follow nested role memberships only (members that are roles).
            for role_id in roles:
                if role_id in role_principal_ids and role_id not in seen:
                    stack.append(role_id)
        return False

    for pid in name_by_id:
        if _reaches_target(pid):
            effective.add(pid)

    # Explicit permission grant is equivalent to the role membership above. An
    # empty permission name asks for role membership alone.
    permission_name_lower = target_permission_name.strip().lower()
    if not permission_name_lower:
        return effective
    for row in permissions:
        perm = str(row.get("permission_name") or "").strip().lower()
        state = str(row.get("state_desc") or "").strip().upper()
        if perm != permission_name_lower:
            continue
        if state in {"GRANT", "GRANT_WITH_GRANT_OPTION"}:
            grantee = _to_int(row.get("grantee_principal_id"))
            if grantee is not None:
                effective.add(grantee)

    return effective


def compute_effective_sysadmin_ids(
    principals: Iterable[dict[str, Any]],
    role_members: Iterable[dict[str, Any]],
    permissions: Iterable[dict[str, Any]],
) -> set[int]:
    """Return the set of principal_ids that are EFFECTIVE sysadmin.

    A principal is effective sysadmin when it is a member of the ``sysadmin``
    fixed server role — directly or transitively through nested role membership
    — OR holds an explicit ``CONTROL SERVER`` GRANT. DENY of ``CONTROL SERVER``
    does not strip role-derived sysadmin (SQL Server evaluates the fixed role
    first), so we only treat GRANT/GRANT_WITH_GRANT_OPTION as conferring it.

    Pure function over the three catalog rowsets so it is unit-testable without a
    live instance. Mirrors MSSQLHound's ``createFixedRoleEdges`` + CONTROL SERVER
    handling.
    """
    return _compute_effective_ids_for_roles_and_permission(
        principals,
        role_members,
        permissions,
        target_role_names=frozenset({_SYSADMIN_ROLE}),
        target_permission_name=_CONTROL_SERVER_PERMISSION,
    )


def compute_effective_bulk_admin_ids(
    principals: Iterable[dict[str, Any]],
    role_members: Iterable[dict[str, Any]],
    permissions: Iterable[dict[str, Any]],
) -> set[int]:
    """Return the set of principal_ids EFFECTIVELY capable of ``ADMINISTER BULK
    OPERATIONS`` — i.e. able to read arbitrary files the SQL service account can
    reach via ``OPENROWSET(BULK ... , SINGLE_BLOB)``.

    A principal has this capability when it is EFFECTIVE sysadmin (sysadmin
    bypasses every permission check, so it trivially has this too), a
    (transitive) member of the fixed ``bulkadmin`` server role, or holds an
    explicit ``ADMINISTER BULK OPERATIONS`` GRANT. Unlike sysadmin, this
    capability is reachable WITHOUT sysadmin — a plain ``bulkadmin`` member or
    an explicitly-granted login is exactly the ``SQLAccess`` (below-sysadmin)
    case this feeds.

    Mirrors :func:`compute_effective_sysadmin_ids` — same walk, over the SAME
    already-collected rowsets, parametrized by a different (role-set,
    permission) pair. No new round trip.
    """
    return _compute_effective_ids_for_roles_and_permission(
        principals,
        role_members,
        permissions,
        target_role_names=frozenset({_SYSADMIN_ROLE, _BULK_ADMIN_ROLE}),
        target_permission_name=_BULK_OPERATIONS_PERMISSION,
    )


# ---------------------------------------------------------------------------
# xp_cmdshell reachability — pure logic, L1-tested
# ---------------------------------------------------------------------------

_SERVERADMIN_ROLE = "serveradmin"
_ALTER_SETTINGS_PERMISSION = "alter settings"
_MASTER_DB_OWNER_ROLE = "db_owner"
_MASTER_GUEST_USER = "guest"
_MASTER_PUBLIC_ROLE_ID = 0


def _login_short_name(name: str) -> str:
    """``DOMAIN\\user`` and ``user`` compare equal (the connecting login is typed
    without its domain)."""
    text = str(name or "").strip().lower()
    return text.rsplit("\\", 1)[-1]


def _master_execute_verdicts(master: Mapping[str, Any]) -> Callable[[str | None], bool]:
    """A function ``sid -> has EXECUTE on master.sys.xp_cmdshell``.

    Built from the three ``master`` rowsets read as a sysadmin (complete). A login
    maps to its ``master`` user by SID, or to ``guest`` when it has none (guest
    cannot be disabled in ``master``); every user is also in ``public``. A DENY on
    any principal of that set wins; ``db_owner`` membership confers EXECUTE
    implicitly (fixed-role rights have no ``sys.database_permissions`` row);
    otherwise any GRANT confers it.
    """
    by_sid: dict[str, int] = {}
    role_ids: set[int] = set()
    guest_id: int | None = None
    db_owner_id: int | None = None
    for row in master.get("principals") or ():
        pid = _to_int(row.get("principal_id"))
        if pid is None:
            continue
        name = str(row.get("name") or "").strip().lower()
        type_code = str(row.get("type") or "").strip().upper()
        if type_code == "R":
            role_ids.add(pid)
            if name == _MASTER_DB_OWNER_ROLE:
                db_owner_id = pid
        if name == _MASTER_GUEST_USER:
            guest_id = pid
        sid = _coerce_sid_value(row.get("sid"))
        if sid and type_code != "R":
            by_sid.setdefault(sid.upper(), pid)
    member_to_roles: dict[int, set[int]] = {}
    for row in master.get("role_members") or ():
        member = _to_int(row.get("member_principal_id"))
        role = _to_int(row.get("role_principal_id"))
        if member is not None and role is not None:
            member_to_roles.setdefault(member, set()).add(role)
    granted: set[int] = set()
    denied: set[int] = set()
    for row in master.get("execute") or ():
        grantee = _to_int(row.get("grantee_principal_id"))
        if grantee is None:
            continue
        state = str(row.get("state_desc") or "").strip().upper()
        if state == "DENY":
            denied.add(grantee)
        elif state in {"GRANT", "GRANT_WITH_GRANT_OPTION"}:
            granted.add(grantee)

    def _closure(start: int) -> set[int]:
        seen: set[int] = set()
        stack = [start]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(member_to_roles.get(current, ()))
        return seen

    def verdict(sid: str | None) -> bool:
        user = by_sid.get(str(sid or "").upper()) if sid else None
        if user is None:
            user = guest_id
        principals = {_MASTER_PUBLIC_ROLE_ID}
        if user is not None:
            principals |= _closure(user)
        if principals & denied:
            return False
        if db_owner_id is not None and db_owner_id in principals:
            return True
        return bool(principals & granted)

    return verdict


def compute_xp_cmdshell_reach(
    *,
    principals: Iterable[MSSQLPrincipalFact],
    raw_principals: Iterable[dict[str, Any]],
    role_members: Iterable[dict[str, Any]],
    permissions: Iterable[dict[str, Any]],
    connecting_login: str,
    connecting_is_sysadmin: bool,
    run_value: int | None,
    proxy_configured: bool | None,
    proxy_identity: str,
    self_execute: bool | None,
    self_alter_settings: bool | None,
    master: Mapping[str, Any] | None,
) -> dict[int, Any]:
    """The xp_cmdshell verdict of every principal fact, keyed by principal id.

    * A ``sysadmin`` ROLE member reaches it through the SQL Server service account
      (the role bypasses every permission check: structural).
    * Every other caller runs it through ``##xp_cmdshell_proxy_account##``, an
      explicit ``CONTROL SERVER`` holder included: SQL Server decides the proxy by
      role membership, not by permission. ``CONTROL SERVER`` implies EXECUTE and
      ``ALTER SETTINGS``, so for it only the proxy decides.
    * Anyone else is classified by
      :func:`adscan_core.reporting.mssql_rce_reach.classify_non_sysadmin` from what
      was visible: their ``master`` grants (read only as a sysadmin), the server
      roster (``ALTER SETTINGS`` via ``serveradmin`` or a grant; complete only as a
      sysadmin) or, for the connecting login itself, ``fn_my_permissions``.

    Pure over the collected rowsets; a fact that could not be read is ``None`` and
    leaves the verdict unknown, never reachable and never unreachable.
    """
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        OS_IDENTITY_PROXY,
        OS_IDENTITY_SERVICE_ACCOUNT,
        REACHABLE,
        REASON_SYSADMIN,
        MssqlRceReach,
        classify_non_sysadmin,
    )

    raw_principals = list(raw_principals)
    role_members = list(role_members)
    permissions = list(permissions)
    role_sysadmin_ids = _compute_effective_ids_for_roles_and_permission(
        raw_principals,
        role_members,
        permissions,
        target_role_names=frozenset({_SYSADMIN_ROLE}),
        target_permission_name="",
    )
    control_server_grant_ids = {
        grantee
        for row in permissions
        if str(row.get("permission_name") or "").strip().lower() == _CONTROL_SERVER_PERMISSION
        and str(row.get("state_desc") or "").strip().upper() in {"GRANT", "GRANT_WITH_GRANT_OPTION"}
        and (grantee := _to_int(row.get("grantee_principal_id"))) is not None
    }
    alter_settings_ids = _compute_effective_ids_for_roles_and_permission(
        raw_principals,
        role_members,
        permissions,
        target_role_names=frozenset({_SYSADMIN_ROLE, _SERVERADMIN_ROLE}),
        target_permission_name=_ALTER_SETTINGS_PERMISSION,
    )
    enabled = None if run_value is None else run_value == 1
    master_execute = _master_execute_verdicts(master) if master is not None else None
    connector = _login_short_name(connecting_login)

    verdicts: dict[int, Any] = {}
    for fact in principals:
        control_server_only = (
            fact.principal_id in control_server_grant_ids
            and fact.principal_id not in role_sysadmin_ids
        )
        is_connector = bool(connector) and _login_short_name(fact.name) == connector
        if fact.effective_sysadmin and not control_server_only:
            verdicts[fact.principal_id] = MssqlRceReach(
                REACHABLE,
                REASON_SYSADMIN,
                OS_IDENTITY_SERVICE_ACCOUNT,
                "",
                enabled,
                {"sysadmin_role": True, "enabled": enabled},
            )
            continue
        if control_server_only:
            execute: bool | None = True
            can_enable: bool | None = True
        else:
            if master_execute is not None:
                execute = master_execute(fact.sid)
            elif is_connector:
                execute = self_execute
            else:
                execute = None
            if connecting_is_sysadmin:
                can_enable = fact.principal_id in alter_settings_ids
            elif is_connector:
                can_enable = self_alter_settings
            else:
                can_enable = None
        state, reason = classify_non_sysadmin(
            execute_granted=execute,
            proxy_configured=proxy_configured,
            enabled=enabled,
            can_enable=can_enable,
        )
        verdicts[fact.principal_id] = MssqlRceReach(
            state,
            reason,
            OS_IDENTITY_PROXY if state == REACHABLE else "",
            proxy_identity if state == REACHABLE else "",
            enabled,
            {
                "sysadmin_role": False,
                "control_server": control_server_only,
                "execute": execute,
                "alter_settings": can_enable,
                "enabled": enabled,
                "proxy": proxy_configured,
            },
        )
    return verdicts


def _stamp_xp_cmdshell_reach(
    out: "MSSQLInstanceAuthorization",
    run_query: Callable[[str], Any],
    queries: Any,
    raw_principals: list[dict[str, Any]],
) -> None:
    """Read the xp_cmdshell facts (SELECT only) and stamp each principal's verdict.

    Best-effort: a probe that fails leaves its facts ``None`` (the verdict reads
    unknown for whoever depended on it), never aborts the instance. Nothing here
    enables the option, configures a proxy or runs a command.
    """
    run_value: int | None = None
    proxy_configured: bool | None = None
    proxy_identity = ""
    instance_result = run_query(queries.XP_CMDSHELL_INSTANCE_PROBE)
    if getattr(instance_result, "success", False) and instance_result.rows:
        row = instance_result.rows[0]
        run_value = _to_int(row.get("xp_cmdshell_run_value"))
        if out.connecting_is_sysadmin or _truthy(row.get("alter_any_credential")):
            proxy_configured = (_to_int(row.get("proxy_credentials")) or 0) > 0
            proxy_identity = str(row.get("proxy_identity") or "").strip()

    self_execute: bool | None = None
    self_alter_settings: bool | None = None
    self_result = run_query(queries.XP_CMDSHELL_SELF_PROBE)
    if getattr(self_result, "success", False) and self_result.rows:
        row = self_result.rows[0]
        self_execute = (_to_int(row.get("self_execute")) or 0) > 0
        self_alter_settings = (_to_int(row.get("self_alter_settings")) or 0) > 0

    master: dict[str, Any] | None = None
    if out.connecting_is_sysadmin:
        rowsets: dict[str, list[dict[str, Any]]] = {}
        for key, query in (
            ("principals", queries.XP_CMDSHELL_MASTER_PRINCIPALS),
            ("role_members", queries.XP_CMDSHELL_MASTER_ROLE_MEMBERS),
            ("execute", queries.XP_CMDSHELL_MASTER_EXECUTE),
        ):
            result = run_query(query)
            if not getattr(result, "success", False):
                rowsets = {}
                break
            rowsets[key] = list(result.rows or [])
        if rowsets:
            master = rowsets

    verdicts = compute_xp_cmdshell_reach(
        principals=out.principals,
        raw_principals=raw_principals,
        role_members=out.role_members,
        permissions=out.permissions,
        connecting_login=out.connecting_login,
        connecting_is_sysadmin=out.connecting_is_sysadmin,
        run_value=run_value,
        proxy_configured=proxy_configured,
        proxy_identity=proxy_identity,
        self_execute=self_execute,
        self_alter_settings=self_alter_settings,
        master=master,
    )
    for fact in out.principals:
        reach = verdicts.get(fact.principal_id)
        if reach is None:
            continue
        fact.xp_cmdshell_reach = reach.state
        fact.xp_cmdshell_reach_reason = reach.reason
        fact.xp_cmdshell_os_identity = reach.os_identity
        fact.xp_cmdshell_os_account = reach.os_account
        fact.xp_cmdshell_enabled = reach.enabled
        fact.xp_cmdshell_facts = dict(reach.facts or {})


# ---------------------------------------------------------------------------
# SPN parsing — pure logic, L1-tested
# ---------------------------------------------------------------------------


def parse_mssql_spn_host(spn: str) -> str | None:
    """Extract the host (FQDN/short) from an ``MSSQLSvc/<host>[:<port|instance>]`` SPN.

    Returns the lower-cased host portion, or ``None`` when ``spn`` is not an
    MSSQLSvc SPN. The ``:port`` / ``:instance`` suffix is stripped. SQL named
    instances use ``MSSQLSvc/host:INSTANCE``; default instances use a port.
    """
    text = str(spn or "").strip()
    if not text:
        return None
    head, sep, rest = text.partition("/")
    if not sep or head.strip().lower() != "mssqlsvc":
        return None
    host = rest.strip()
    if ":" in host:
        host = host.split(":", 1)[0]
    host = host.strip().rstrip(".")
    return host.lower() or None


# ---------------------------------------------------------------------------
# Instance discovery — union of SYN-scan (mssql/ips.txt), SPN (graph MSSQLSvc/*)
# and pivot-reachable hosts, via the service-target-resolution SSOT
# ---------------------------------------------------------------------------


def _spn_hosts_from_graph(graph: dict[str, Any]) -> dict[str, str]:
    """Return ``{spn_host_fqdn: spn}`` for every ``MSSQLSvc/*`` SPN in the graph."""
    out: dict[str, str] = {}
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        spns = props.get("serviceprincipalnames") or props.get("serviceprincipalname")
        if isinstance(spns, str):
            spns = [spns]
        if not isinstance(spns, list):
            continue
        for spn in spns:
            host = parse_mssql_spn_host(str(spn))
            if host:
                out.setdefault(host, str(spn).strip())
    return out


def _spn_hosts_from_store(shell: object, domain: str) -> dict[str, str]:
    """``{spn_host_fqdn: spn}`` from the domain's collected objects (the graph store).

    The directory stages are in the store by the time MSSQL collection runs; a
    domain without a store yields no SPN-seeded target (the SYN and pivot
    sources still apply). Best-effort.
    """
    try:
        from adscan_internal.services.graph_runtime import graph_store_for  # noqa: PLC0415

        store = graph_store_for(shell, domain, create=False)
        if store is None:
            return {}
        nodes = {
            record.object_id: {"properties": dict(record.properties or {})}
            for record in store.iter_objects(kinds=("Computer", "User"))
        }
        return _spn_hosts_from_graph({"nodes": nodes})
    except Exception as exc:  # noqa: BLE001 — SPN enrichment is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _instances_owned_by_domain(
    shell: object, domain: str, instances: list[MSSQLInstance]
) -> list[MSSQLInstance]:
    """Keep the instances whose host ``domain`` owns (engagement-scope SSOT).

    An ``MSSQLSvc`` SPN on one of this domain's accounts can name a host of
    another domain. That host is collected with its own domain, and only when
    that domain is in scope; this collection never connects to it.
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        collection_host_verdict,
        note_collection_host_skipped,
        prepare_scope_targets,
    )

    # The verdict only reads what the session was told: one batch lookup of the
    # instance hosts first (a no-op when the scope has no address rule).
    prepare_scope_targets(shell, [i.fqdn or i.host for i in instances], domain=domain)
    kept: list[MSSQLInstance] = []
    for instance in instances:
        verdict = collection_host_verdict(
            shell, host=instance.fqdn or instance.host, collecting_domain=domain
        )
        if verdict.allowed:
            kept.append(instance)
            continue
        note_collection_host_skipped(shell, verdict, what="MSSQL authorization collection")
    return kept


def discover_mssql_instances(
    shell: object,
    domain: str,
    *,
    graph: dict[str, Any] | None = None,
) -> list[MSSQLInstance]:
    """Discover MSSQL instances by UNIONING three evidence sources (SSOT).

    Delegates target resolution to
    :func:`service_target_resolution.resolve_service_targets`, which unions:

      * **syn** — the SYN-scan-reachable IPs in ``mssql/ips.txt``.
      * **spn** — graph ``MSSQLSvc/*`` SPN hosts, resolved to an IP via the
        workspace inventory. This is what fixes the pivot / filtered-port gap:
        a host we KNOW runs MSSQL (from its SPN) becomes a connect target even
        when the direct SYN scan never saw port 1433 open.
      * **pivot** — hosts a pivot confirmed reachable on 1433.

    Each target carries an FQDN promoted to a fully-qualified name, so a hardened
    (AES-only / NTLM-disabled) instance still gets a correct ``MSSQLSvc/<fqdn>``
    Kerberos SPN. A per-instance TDS connect is attempted for every target; the
    existing per-instance Kerberos→NTLM fallback + bounded wall budget make a
    dead SPN-seeded host fail cleanly, so the union never introduces a new
    failure mode — only recovers a service the ``ips.txt``-only gate would have
    silently skipped.
    """
    domain_clean = str(domain or "").strip()
    if not domain_clean:
        return []

    if graph is None:
        spn_by_host = _spn_hosts_from_store(shell, domain_clean)
    else:
        spn_by_host = _spn_hosts_from_graph(graph)

    from adscan_internal.services.service_target_resolution import (
        resolve_service_targets,
    )

    resolution = resolve_service_targets(
        shell, domain_clean, service="mssql", spn_hosts=spn_by_host
    )
    instances = [
        MSSQLInstance(host=target.host, fqdn=target.fqdn, spn=target.spn)
        for target in resolution.targets
    ]
    instances = _instances_owned_by_domain(shell, domain_clean, instances)

    if not instances:
        print_info_debug(
            "[mssql-collector] no MSSQL targets (syn/spn/pivot) for "
            f"{mark_sensitive(domain_clean, 'domain')}; skipping authorization collection"
        )
        return instances

    # Promote the "SYN scan saw nothing but SPNs/pivot know a host runs MSSQL"
    # case from DEBUG to a visible advisory — this is exactly the pivot /
    # filtered-port scenario the union recovers, and the operator should see it.
    spn_only = resolution.spn_only_hosts
    if spn_only:
        seeded = ", ".join(
            mark_sensitive(t.fqdn or t.host, "hostname") for t in spn_only
        )
        print_info(
            f"MSSQL: {len(spn_only)} instance(s) seeded from SPN/pivot evidence "
            f"(not seen by the direct port scan): {seeded}. "
            "Attempting anyway (reachable over a pivot or a non-standard port)."
        )

    print_info_debug(
        "[mssql-collector] discovered "
        f"{len(instances)} MSSQL instance(s) for "
        f"{mark_sensitive(domain_clean, 'domain')} "
        f"(syn={resolution.syn_count} spn={resolution.spn_count} "
        f"pivot={resolution.pivot_count} spn_hosts={len(spn_by_host)})"
    )
    return instances


# ---------------------------------------------------------------------------
# Authorization enumeration — one instance, one credential
# ---------------------------------------------------------------------------


def _enumerate_one_instance(
    instance: MSSQLInstance,
    config: MSSQLCollectorConfig,
) -> MSSQLInstanceAuthorization:
    """Connect to one instance and enumerate authorization (blocking TDS).

    Degrades by the connecting login's privilege: a low-priv (CONNECT-only) login
    sees only its own row in ``sys.server_principals`` (and confirms its own
    sysadmin via ``IS_SRVROLEMEMBER``); a ``VIEW ANY DEFINITION`` / sysadmin login
    sees the full cross-principal roster. Never raises — every failure maps onto
    the result's ``error`` so the bounded gather cannot break.
    """
    from adscan_internal.integrations.mssql import queries
    from adscan_internal.integrations.mssql.native_backend import ImpacketMSSQLBackend

    out = MSSQLInstanceAuthorization(instance=instance, connected=False)
    try:
        # Reachable-IP split already resolved upstream: ``instance.host`` is the
        # reachable IP (from mssql/ips.txt via the service-target-resolution SSOT,
        # see the MSSQLInstance.host field) and ``instance.fqdn`` is the Kerberos
        # SPN — no per-site resolve_connect_and_spn needed here.
        backend = ImpacketMSSQLBackend(
            host=instance.host,
            port=config.port,
            kerberos_target_hostname=instance.fqdn,
            domain=config.domain,
            kdc_host=config.kdc_host,
            ntlm_fallback_secret=config.ntlm_fallback_secret,
        )

        from adscan_internal.services.collector.collection_integrity import (  # noqa: PLC0415
            cut_off_read_reason,
        )

        query_stages = {
            queries.COLLECT_SERVER_PRINCIPALS: "mssql.server_principals",
            queries.COLLECT_SERVER_ROLE_MEMBERS: "mssql.server_role_members",
            queries.COLLECT_SERVER_PERMISSIONS: "mssql.server_permissions",
            queries.XP_CMDSHELL_INSTANCE_PROBE: "mssql.xp_cmdshell_instance",
            queries.XP_CMDSHELL_SELF_PROBE: "mssql.xp_cmdshell_self",
            queries.XP_CMDSHELL_MASTER_PRINCIPALS: "mssql.xp_cmdshell_master",
            queries.XP_CMDSHELL_MASTER_ROLE_MEMBERS: "mssql.xp_cmdshell_master",
            queries.XP_CMDSHELL_MASTER_EXECUTE: "mssql.xp_cmdshell_master",
        }

        def _run(query: str):
            result = backend.execute_query(
                domain=config.domain,
                username=config.username,
                secret=config.secret,
                query=query,
                timeout=config.per_instance_timeout,
                use_kerberos=config.use_kerberos,
                allow_ntlm_fallback=True,
            )
            # Once connected, a query that never ran is recorded rather than
            # read as an empty answer (the login gate itself maps onto ``error``).
            if out.connected and not getattr(result, "success", False):
                reason = cut_off_read_reason(getattr(result, "error_message", "") or "")
                if reason:
                    entry = (query_stages.get(query, "mssql.linked_servers"), reason)
                    if entry not in out.query_failures:
                        out.query_failures.append(entry)
            return result

        # Login + own-sysadmin probe (also our connectivity gate).
        sysadmin_result = _run(queries.IS_SYSADMIN)
        if not sysadmin_result.success:
            out.error = (sysadmin_result.error_message or "MSSQL login failed")[:500]
            return out
        out.connected = True
        out.connecting_login = str(config.username or "").strip()
        out.connecting_is_sysadmin = bool(sysadmin_result.rows) and _truthy(
            sysadmin_result.rows[0].get("is_sysadmin")
        )

        # Full server-scope authorization roster. With insufficient visibility
        # these return only the connecting principal's own rows (or none) — that
        # is the graceful-degradation path, NOT an error.
        principals_result = _run(queries.COLLECT_SERVER_PRINCIPALS)
        role_members_result = _run(queries.COLLECT_SERVER_ROLE_MEMBERS)
        permissions_result = _run(queries.COLLECT_SERVER_PERMISSIONS)

        raw_principals = list(principals_result.rows or [])
        out.role_members = list(role_members_result.rows or [])
        out.permissions = list(permissions_result.rows or [])

        # VIEW ANY DEFINITION (or higher) is implied when we can see more than
        # just our own principal — i.e. AD-backed logins beyond the connector.
        ad_backed = [
            row
            for row in raw_principals
            if str(row.get("type") or "").strip().upper() in _AD_BACKED_PRINCIPAL_TYPES
        ]
        out.view_any_definition = len(ad_backed) > 1 or out.connecting_is_sysadmin

        effective_ids = compute_effective_sysadmin_ids(
            raw_principals, out.role_members, out.permissions
        )
        bulk_admin_effective_ids = compute_effective_bulk_admin_ids(
            raw_principals, out.role_members, out.permissions
        )

        for row in raw_principals:
            pid = _to_int(row.get("principal_id"))
            if pid is None:
                continue
            type_code = str(row.get("type") or "").strip().upper()
            sid = _coerce_sid_value(row.get("sid"))
            out.principals.append(
                MSSQLPrincipalFact(
                    principal_id=pid,
                    name=str(row.get("name") or "").strip(),
                    type_code=type_code,
                    type_desc=str(row.get("type_desc") or "").strip(),
                    is_disabled=_truthy(row.get("is_disabled")),
                    sid=sid,
                    is_group=type_code in _GROUP_PRINCIPAL_TYPES,
                    effective_sysadmin=pid in effective_ids,
                    effective_bulk_admin=pid in bulk_admin_effective_ids,
                )
            )

        # Role members the connecting login cannot see in sys.server_principals.
        # A low-priv (CONNECT-only) login reads only its own principal row, so
        # sys.server_role_members returns member ids with no matching visible row.
        # Those members never become a principal fact above, so an AD-backed login
        # that really is a member of the fixed sysadmin role gets no SQLAdmin edge.
        # Resolve each missing id read-only via SUSER_NAME / SUSER_SID and append a
        # fact carrying the AD SID; the graph pass correlates it to its node.
        visible_ids = {_to_int(row.get("principal_id")) for row in raw_principals}
        visible_ids.discard(None)
        hidden_ids = sorted(
            {
                mid
                for row in out.role_members
                if (mid := _to_int(row.get("member_principal_id"))) is not None
                and mid not in visible_ids
            }
        )
        if hidden_ids:
            resolved = _run(queries.resolve_hidden_role_members(hidden_ids))
            for row in resolved.rows or []:
                pid = _to_int(row.get("principal_id"))
                if pid is None or pid in visible_ids:
                    continue
                sid = _coerce_sid_value(row.get("sid"))
                if not sid:
                    # A SQL login or a local account has no AD SID, so it can
                    # correlate to no AD node and would yield no edge: skip it
                    # rather than record a principal that leads nowhere.
                    continue
                out.principals.append(
                    MSSQLPrincipalFact(
                        principal_id=pid,
                        name=str(row.get("name") or "").strip(),
                        # The connecting login cannot read this principal's catalog
                        # row, so its MSSQL type is unknown. It is AD-backed (it has
                        # an AD SID); "U" keeps it inside the AD-backed set the edge
                        # derivation requires, and the graph pass sets the real
                        # user-vs-group from the SID-matched node.
                        type_code="U",
                        type_desc="",
                        is_disabled=False,
                        sid=sid,
                        is_group=False,
                        effective_sysadmin=(pid in effective_ids) or _truthy(row.get("is_sysadmin")),
                        effective_bulk_admin=pid in bulk_admin_effective_ids,
                        resolution="low_privilege_suser_name",
                    )
                )
                visible_ids.add(pid)

        # Linked-server discovery (READ-ONLY). Both queries are SELECT / EXEC
        # sp_help* — they enumerate configured linked servers + their login
        # mappings; they NEVER enable xp_cmdshell or configure anything. Degrades
        # gracefully: a non-sysadmin login may see an empty login map.
        out.linked_servers = _collect_linked_servers(_run, queries, link_gate=config.link_gate)
        # Whether each principal can reach OS command execution (xp_cmdshell):
        # SELECT-only facts, run last so its ``USE master`` cannot affect the
        # server-scope reads above.
        _stamp_xp_cmdshell_reach(out, _run, queries, raw_principals)
        return out
    except Exception as exc:  # noqa: BLE001 — enumeration must never raise
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.error = f"{type(exc).__name__}: {exc}"
        return out


def _announce_unprobed_links(shell: object, domain: str, results: list[Any]) -> None:
    """One operator line per linked host the collection did not probe."""
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        linked_server_target_verdict,
        note_collection_host_skipped,
    )

    for result in results:
        for linked in getattr(result, "linked_servers", None) or ():
            if not getattr(linked, "remote_probe_skip_reason", ""):
                continue
            verdict = linked_server_target_verdict(
                shell, data_source=linked.data_source, collecting_domain=domain
            )
            if verdict.allowed:
                continue
            if not verdict.host:
                verdict = dataclasses.replace(verdict, host=str(linked.name or ""))
            note_collection_host_skipped(
                shell, verdict, what=f"Queries through linked server {linked.name}"
            )


def _collect_linked_servers(
    run_query: Any, queries: Any, *, link_gate: Callable[[Any], Any] | None = None
) -> list[Any]:
    """Run the READ-ONLY linked-server queries and return merged ``LinkedServer``s.

    ``run_query`` is the per-instance ``_run`` closure (already bound to the
    sticky-fallback backend). Both queries are ``SELECT`` / ``EXEC sp_help*`` —
    no enable/escalation. Never raises; a query failure yields no linked servers.

    Listing the links is a local read, like reading a trust. Probing a link's
    FAR side (sysadmin, xp_cmdshell state, bulk operations) runs on the linked
    host, so it happens only when ``link_gate`` allows that host: its domain
    must be in the engagement scope, whichever domain owns it (a linked server
    is reachable only through this instance, so no other collection probes it).
    A link it refuses stays mapped with the reason and unknown remote facts.
    """
    from adscan_internal.integrations.mssql import parsers
    from adscan_internal.integrations.mssql.helpers import is_self_linked_server

    try:
        detail_result = run_query(queries.LINKED_SERVERS_DETAIL)
        if not getattr(detail_result, "success", False):
            return []
        servers = parsers.parse_linked_servers_detail(list(detail_result.rows or []))
        if not servers:
            return []
        # Drop the loopback self-referential linked server (name == @@SERVERNAME)
        # so the inventory never emits a useless <host> -> <host> self-loop edge.
        # Uses the same producer-side SSOT predicate as the native backend.
        self_server_name = ""
        name_result = run_query(queries.SERVER_NAME)
        if getattr(name_result, "success", False) and getattr(name_result, "rows", None):
            self_server_name = str(name_result.rows[0].get("server_name") or "").strip()
        if self_server_name:
            servers = [
                ls for ls in servers if not is_self_linked_server(self_server_name, ls)
            ]
        if not servers:
            return []
        login_result = run_query(queries.LINKED_SERVERS_LOGIN_MAP)
        login_map = {}
        if getattr(login_result, "success", False):
            login_map = parsers.parse_linked_server_login_map(
                list(login_result.rows or [])
            )
        merged = parsers.merge_linked_servers_with_login_map(servers, login_map)
        return [_probe_linked_server_if_allowed(run_query, queries, ls, link_gate) for ls in merged]
    except Exception as exc:  # noqa: BLE001 — linked-server discovery is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _probe_linked_server_if_allowed(
    run_query: Any, queries: Any, linked_server: Any, link_gate: Callable[[Any], Any] | None
) -> Any:
    """Probe a link's far side only when the collection may contact its host."""
    import dataclasses  # noqa: PLC0415

    if link_gate is not None:
        verdict = link_gate(linked_server)
        if verdict is not None and not getattr(verdict, "allowed", True):
            print_info_debug(
                "[mssql-collector] linked server far side not probed: "
                f"link={mark_sensitive(linked_server.name, 'hostname')} "
                f"reason={verdict.reason}"
            )
            return dataclasses.replace(linked_server, remote_probe_skip_reason=verdict.reason)
    return _probe_linked_server_remote_sysadmin(run_query, queries, linked_server)


def _probe_linked_server_remote_sysadmin(run_query: Any, queries: Any, linked_server: Any) -> Any:
    """Set ``remote_is_sysadmin`` (and, when sysadmin, ``xp_cmdshell_enabled``) on a
    linked server via READ-ONLY remote probes.

    Runs ``IS_SRVROLEMEMBER('sysadmin')`` on the REMOTE instance through the link
    (under its login mapping) — the exact signal that decides whether xp_cmdshell
    RCE is reachable across the link. When that resolves True, ALSO reads the
    remote ``xp_cmdshell`` run-state (a pure ``sys.configurations`` read) so the
    overlay knows whether the switch is already flipped. Read-only throughout: no
    state change, no xp_cmdshell enable. Best-effort — any failure leaves the
    corresponding field ``None`` (unknown, no claim). Prefers RPC-Out
    (``EXEC ... AT``); falls back to Data-Access (``OPENQUERY``); skips entirely
    when neither transport is enabled.
    """
    import dataclasses  # noqa: PLC0415

    via_rpc = bool(getattr(linked_server, "is_rpc_out_enabled", False))
    if not via_rpc and not getattr(linked_server, "is_data_access_enabled", False):
        return linked_server  # no outbound transport → cannot probe
    try:
        probe = queries.linked_server_sysadmin_probe(linked_server.name, via_rpc=via_rpc)
        result = run_query(probe)
        if not getattr(result, "success", False):
            return linked_server
        from adscan_internal.integrations.mssql import parsers  # noqa: PLC0415

        remote_sysadmin = parsers.parse_linked_server_sysadmin_probe(list(result.rows or []))
        probed = linked_server
        if remote_sysadmin is not None:
            probed = dataclasses.replace(linked_server, remote_is_sysadmin=remote_sysadmin)
            # Only bother reading the remote xp_cmdshell run-state when the mapped
            # login is sysadmin there — otherwise the switch is irrelevant (no
            # rights to flip it) and probing wastes a round-trip.
            if remote_sysadmin is True:
                probed = _probe_linked_server_xp_cmdshell_state(
                    run_query, queries, probed, via_rpc=via_rpc
                )
        # ADMINISTER BULK OPERATIONS is ORTHOGONAL to sysadmin — a bulkadmin-role
        # member or an explicitly-granted login can OPENROWSET(BULK ...) WITHOUT
        # ever being sysadmin, unlike xp_cmdshell (sysadmin-only). So this probe
        # always runs (when an outbound transport exists), regardless of the
        # remote-sysadmin outcome above.
        probed = _probe_linked_server_bulk_admin_state(
            run_query, queries, probed, via_rpc=via_rpc
        )
        return probed
    except Exception as exc:  # noqa: BLE001 — probe is best-effort, never blocks discovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return linked_server


def _probe_linked_server_xp_cmdshell_state(
    run_query: Any, queries: Any, linked_server: Any, *, via_rpc: bool
) -> Any:
    """Set ``xp_cmdshell_enabled`` on a linked server via a READ-ONLY remote probe.

    Reads the remote instance's ``xp_cmdshell`` ``run_value`` from
    ``sys.configurations`` through the link (a pure ``SELECT``; NO ``sp_configure``
    / ``RECONFIGURE`` / enable). Best-effort — any failure (or an unresolved
    rowset) leaves ``xp_cmdshell_enabled=None`` (unknown), never blocks discovery.
    """
    import dataclasses  # noqa: PLC0415

    try:
        probe = queries.xp_cmdshell_state_at_link(linked_server.name, via_rpc=via_rpc)
        result = run_query(probe)
        if not getattr(result, "success", False):
            return linked_server
        from adscan_internal.integrations.mssql import parsers  # noqa: PLC0415

        enabled = parsers.parse_xp_cmdshell_state(list(result.rows or []))
        if enabled is None:
            return linked_server
        return dataclasses.replace(linked_server, xp_cmdshell_enabled=enabled)
    except Exception as exc:  # noqa: BLE001 — state probe is best-effort, never blocks discovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return linked_server


def _probe_linked_server_bulk_admin_state(
    run_query: Any, queries: Any, linked_server: Any, *, via_rpc: bool
) -> Any:
    """Set ``remote_bulk_admin`` on a linked server via a READ-ONLY remote probe.

    Reads whether the mapped remote login holds ADMINISTER BULK OPERATIONS
    (directly, via ``bulkadmin``, or via sysadmin) on the REMOTE instance
    through the link — the per-edge signal the ``MssqlOpenRowsetBulkRead``
    overlay reads to decide whether the OPENROWSET(BULK ...) arbitrary-file-read
    step is reachable across the link. Pure read (``IS_SRVROLEMEMBER`` /
    ``fn_my_permissions``), no state change. Best-effort — any failure leaves
    ``remote_bulk_admin`` ``None`` (unknown, no claim).
    """
    import dataclasses  # noqa: PLC0415

    try:
        probe = queries.linked_server_bulk_admin_probe(linked_server.name, via_rpc=via_rpc)
        result = run_query(probe)
        if not getattr(result, "success", False):
            return linked_server
        from adscan_internal.integrations.mssql import parsers  # noqa: PLC0415

        bulk_admin = parsers.parse_linked_server_bulk_admin_probe(list(result.rows or []))
        if bulk_admin is None:
            return linked_server
        return dataclasses.replace(linked_server, remote_bulk_admin=bulk_admin)
    except Exception as exc:  # noqa: BLE001 — probe is best-effort, never blocks discovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return linked_server


async def _enumerate_instances(
    instances: list[MSSQLInstance],
    config: MSSQLCollectorConfig,
) -> list[MSSQLInstanceAuthorization]:
    """Enumerate every instance concurrently under a bounded semaphore."""
    if not instances:
        return []
    worker_count = max(1, min(config.concurrency, len(instances)))
    runtime = active_runtime()
    semaphore = runtime.semaphore(worker_count)

    async def _bounded(instance: MSSQLInstance) -> MSSQLInstanceAuthorization:
        async with semaphore:
            if not await runtime.before_op(instance.host):
                skipped = MSSQLInstanceAuthorization(instance=instance, connected=False)
                skipped.error = "paused_by_safeguard"
                return skipped
            try:
                # Generous WALL budget (hung-instance safety net), never smaller
                # than a single query + margin. NOT the per-query timeout — the
                # normal multi-query enumeration must not race its own safety net.
                wall_budget = max(
                    config.instance_wall_budget, config.per_instance_timeout + 15
                )
                return await asyncio.wait_for(
                    asyncio.to_thread(_enumerate_one_instance, instance, config),
                    timeout=wall_budget,
                )
            except (asyncio.TimeoutError, TimeoutError):
                runtime.record(instance.host, Outcome.TIMEOUT)
                result = MSSQLInstanceAuthorization(instance=instance, connected=False)
                result.error = "timeout"
                return result

    return list(await asyncio.gather(*(_bounded(i) for i in instances)))


# ---------------------------------------------------------------------------
# SID → AD-node correlation + effective edge upsert
# ---------------------------------------------------------------------------


def _resolve_instance_host_node(
    shell: object,
    domain: str,
    instance: MSSQLInstance,
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve an instance to its graph Computer node + canonical FQDN.

    Reuses the shared NetExec target resolver (hostname-first, DNS-reverse
    fallback) so the edge attaches to the same Computer node the rest of the
    graph uses — never invents an IP-based node.
    """
    try:
        from adscan_internal.services.attack_graph_service import (
            _resolve_netexec_target_computer_node,
        )

        service = None
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
        if not service or not hasattr(service, "get_computer_node_by_name"):
            return None, None
        return _resolve_netexec_target_computer_node(
            shell,
            service=service,
            domain=domain,
            target_ip=instance.host,
            target_hostname=instance.fqdn,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None, None


def _principal_evidence(fact: MSSQLPrincipalFact) -> dict[str, Any]:
    """Compact, sanitisation-friendly evidence dict for one principal fact."""
    return {
        "sql_login": fact.name,
        "type": fact.type_code,
        "type_desc": fact.type_desc,
        "is_disabled": fact.is_disabled,
        "sid": fact.sid,
        "is_group": fact.is_group,
        "effective_sysadmin": fact.effective_sysadmin,
        "effective_bulk_admin": fact.effective_bulk_admin,
        "resolution": fact.resolution,
    }


# ---------------------------------------------------------------------------
# Linked-server lateral edges — theoretical MssqlLinkedServerLateral (READ-ONLY)
# ---------------------------------------------------------------------------


def _normalize_linked_data_source(data_source: str) -> str | None:
    """Normalize a linked-server ``data_source`` to a bare host FQDN/short name.

    SQL Server ``data_source`` values can carry a provider prefix and a named
    instance / port (``tcp:DC02.darkzero.ext,1433``, ``DC02\\SQLEXPRESS``).
    Strip those so the value keys the graph host node. Returns ``None`` when the
    value is empty. IPs are preserved as-is (never invented into an FQDN).
    """
    host = str(data_source or "").strip()
    if not host:
        return None
    # Strip a leading network-library prefix (tcp:, np:, lpc:, ...).
    if ":" in host and not host.count(":") > 1:  # keep IPv6 literals intact
        prefix, _, rest = host.partition(":")
        if prefix.isalpha() and rest:
            host = rest
    # Named instance (HOST\\INSTANCE) and port (HOST,1433) suffixes.
    host = host.split("\\", 1)[0]
    host = host.split(",", 1)[0]
    return host.strip().rstrip(".").lower() or None


def _linked_server_edge_notes(
    authorization: MSSQLInstanceAuthorization,
    source_fqdn: str,
    linked_server: Any,
) -> dict[str, Any]:
    """Build the theoretical linked-server edge notes (metadata + login mapping)."""
    mappings = [
        {
            "local_login": mapping.local_login,
            "remote_login": mapping.remote_login,
            "self_mapping": mapping.is_self_mapping,
        }
        for mapping in getattr(linked_server, "login_mappings", ())
    ]
    # Execution-context annotation: the remote login the source instance uses on
    # the linked server (often higher-privileged). First non-self mapping wins,
    # else any mapping's remote login.
    remote_login = ""
    for mapping in getattr(linked_server, "login_mappings", ()):
        if not mapping.is_self_mapping and mapping.remote_login:
            remote_login = mapping.remote_login
            break
    if not remote_login:
        for mapping in getattr(linked_server, "login_mappings", ()):
            if mapping.remote_login:
                remote_login = mapping.remote_login
                break
    return {
        "source": "mssql_collector",
        "theoretical": True,
        "source_ip": authorization.instance.host,
        "source_fqdn": source_fqdn,
        "connecting_login": authorization.connecting_login,
        "linked_server": linked_server.name,
        "product": linked_server.product,
        "provider": linked_server.provider,
        "data_source": linked_server.data_source,
        "rpc_out_enabled": linked_server.is_rpc_out_enabled,
        "data_access_enabled": linked_server.is_data_access_enabled,
        "remote_login": remote_login,
        # Whether the mapped remote login is sysadmin on the linked instance — the
        # per-edge signal the XpCmdshell overlay reads to decide if RCE is
        # reachable across the link. Omitted when the read-only probe could not
        # resolve (None), so downstream treats absence as "unknown, no RCE claim".
        **(
            {"remote_is_sysadmin": bool(linked_server.remote_is_sysadmin)}
            if getattr(linked_server, "remote_is_sysadmin", None) is not None
            else {}
        ),
        # Whether xp_cmdshell is ALREADY enabled on the linked instance — a
        # read-only observation the XpCmdshell overlay reads to tell "RCE ready
        # now" from "would need to flip the switch". Omitted when the read-only
        # state probe could not resolve (None), so downstream treats absence as
        # "unknown".
        **(
            {"xp_cmdshell_enabled": bool(linked_server.xp_cmdshell_enabled)}
            if getattr(linked_server, "xp_cmdshell_enabled", None) is not None
            else {}
        ),
        # Whether the mapped remote login holds ADMINISTER BULK OPERATIONS on the
        # linked instance — the per-edge signal the MssqlOpenRowsetBulkRead
        # overlay reads to decide if the OPENROWSET(BULK ...) arbitrary-file-read
        # step is reachable across the link. Omitted when the read-only probe
        # could not resolve (None), so downstream treats absence as "unknown, no
        # capability claim". Orthogonal to ``remote_is_sysadmin`` — a bulkadmin
        # or explicitly-granted login can have this even when NOT sysadmin.
        **(
            {"remote_bulk_admin": bool(linked_server.remote_bulk_admin)}
            if getattr(linked_server, "remote_bulk_admin", None) is not None
            else {}
        ),
        "login_mappings": mappings,
        # The far side was not probed from this collection (outside the
        # engagement scope, or no determinable domain): its remote facts are
        # unknown, never negative.
        **(
            {"remote_probe_not_checked": linked_server.remote_probe_skip_reason}
            if getattr(linked_server, "remote_probe_skip_reason", "")
            else {}
        ),
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def _record_bulk_operations_overprivilege_finding(
    shell: object,
    domain: str,
    results: list[MSSQLInstanceAuthorization],
) -> None:
    """Record the non-sysadmin ADMINISTER BULK OPERATIONS over-privilege finding.

    A principal that is NOT SQL Server sysadmin but holds ADMINISTER BULK
    OPERATIONS (via the ``bulkadmin`` fixed server role or an explicit grant) can
    read arbitrary files off the SQL host as the service account through
    ``OPENROWSET(BULK ...)`` — an over-privilege / data-exposure weakness. This is
    a VULNERABILITY finding, not a traversable attack step (a file read, not host
    takeover). For a **sysadmin** the capability is inherent to the role (sysadmin
    bypasses every permission check), so it is deliberately SUPPRESSED there
    (signal, not noise) — the sysadmin privilege itself is surfaced as the SQLAdmin
    edge. Only principals correlated to a graph node (an edge was upserted) are
    reported, so the finding names a real asset. Best-effort: never breaks
    collection.
    """
    affected: list[dict[str, Any]] = []
    for result in results:
        if not getattr(result, "connected", False):
            continue
        _host_node, fqdn = _resolve_instance_host_node(shell, domain, result.instance)
        instance_label = fqdn or result.instance.host
        for fact in result.principals:
            if not (fact.effective_bulk_admin and not fact.effective_sysadmin):
                continue
            if not fact.matched_label:
                continue
            affected.append(
                {
                    "principal": fact.matched_label,
                    "instance": instance_label,
                    "via_group": fact.is_group,
                }
            )
    if not affected:
        return
    try:
        from adscan_core.reporting.technical_report import record_technical_finding

        record_technical_finding(
            shell,
            domain,
            key=_BULK_OPS_OVERPRIVILEGE_FINDING_KEY,
            status="confirmed",
            details={"count": len(affected), "principals": affected},
        )
    except Exception as exc:  # noqa: BLE001 — reporting must never break collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[mssql-collector] bulk-ops over-privilege finding record failed: "
            f"{exc}"
        )


def _xp_cmdshell_reach_of(fact: MSSQLPrincipalFact) -> Any:
    """The fact's xp_cmdshell verdict; for a unit collected before it existed,
    the same reading the engine gives that unstamped arrival edge."""
    from adscan_core.reporting.mssql_rce_reach import (  # noqa: PLC0415
        MssqlRceReach,
        reach_for_arrival,
    )

    if fact.xp_cmdshell_reach:
        return MssqlRceReach(
            fact.xp_cmdshell_reach,
            fact.xp_cmdshell_reach_reason,
            fact.xp_cmdshell_os_identity,
            fact.xp_cmdshell_os_account,
            fact.xp_cmdshell_enabled,
            fact.xp_cmdshell_facts,
        )
    return reach_for_arrival("SQLAdmin" if fact.effective_sysadmin else "SQLAccess", {})


def _record_xp_cmdshell_reach_evidence(shell: object, domain: str) -> None:
    """Stamp the SQL Server OS-command coverage gap and record its positive control.

    Read from the MSSQL stage's STORED units, not from this pass's results: the
    store keeps the richest view per instance, so a later, narrower pass never
    degrades the verdicts, and the post-compromise collection as a held sysadmin
    (which can read every account's grants) resolves the earlier unknowns. Only
    the accounts that get an edge count (an AD-backed login that can connect and
    correlates to a directory object), the same population the graph draws.

    * the ``unknown`` accounts become the declared gap
      (``adscan_core.reporting.mssql_rce_coverage``), never a route;
    * the accounts OBSERVED unable to reach it make the positive control
      ``mssql_os_command_execution_restricted``.

    Best-effort: never breaks collection.
    """
    try:
        from adscan_core.reporting.mssql_rce_coverage import (  # noqa: PLC0415
            MssqlRceArrival,
            build_mssql_rce_coverage,
        )
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            record_mssql_rce_coverage,
        )
        from adscan_internal.services.collector.store_writer import (  # noqa: PLC0415
            store_writer_for_shell,
        )
        from adscan_internal.services.graph_build.passes import mssql as mssql_pass  # noqa: PLC0415
        from adscan_internal.services.positive_control_evidence import (  # noqa: PLC0415
            emit_mssql_os_command_control,
        )

        writer = store_writer_for_shell(shell, domain)
        arrivals: list[Any] = []
        for datum in writer.store.iter_data(mssql_pass.DATUM_MSSQL_AUTHORIZATION):
            body = datum.body or {}
            authorization = mssql_pass.authorization_from_body(body)
            host = str(body.get("fqdn") or authorization.instance.fqdn or authorization.instance.host or "")
            for fact in mssql_pass.connectable_ad_principals(authorization):
                record = writer.store.get_object(fact.sid)
                if record is None:
                    continue
                arrivals.append(
                    MssqlRceArrival(
                        host=host,
                        principal=str(record.name or fact.name or ""),
                        reach=_xp_cmdshell_reach_of(fact),
                    )
                )
        record_mssql_rce_coverage(shell, domain, coverage=build_mssql_rce_coverage(arrivals))
        emit_mssql_os_command_control(shell, domain, arrivals)
    except Exception as exc:  # noqa: BLE001 — reporting must never break collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[mssql-collector] xp_cmdshell reach evidence failed: {exc}")


def _authorization_richness(authorization: Any) -> tuple[int, int]:
    """A per-instance "how complete is this view" key for keep-richest.

    Keyed on CATALOG VISIBILITY, not on counts: full cross-principal visibility
    first, then a connecting sysadmin. A login with narrower visibility sees a
    STRICT subset of what a fuller one saw, so comparing visibility is what
    distinguishes "this login could not see everything" from "the estate changed".
    Two passes at the SAME visibility are NOT ordered, so the fresher one replaces
    the stored unit — a genuine revocation or grant by an equally-privileged login
    is reflected, while a later narrower pass (e.g. a domain admin that is not a
    SQL sysadmin) can never drop edges a fuller earlier pass proved.
    """
    return (
        1 if authorization.view_any_definition else 0,
        1 if authorization.connecting_is_sysadmin else 0,
    )


def _stored_unit_richness(writer: Any, unit: str) -> tuple[int, int] | None:
    """Richness of the instance's already-stored unit, or ``None`` if none exists."""
    from adscan_internal.services.graph_build.passes import mssql as mssql_pass  # noqa: PLC0415

    try:
        for datum in writer.store.iter_data(mssql_pass.DATUM_MSSQL_AUTHORIZATION):
            if str(datum.key) == unit:
                return _authorization_richness(mssql_pass.authorization_from_body(datum.body or {}))
    except Exception as exc:  # noqa: BLE001 — a read problem must not block the commit
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return None


def _commit_instance_units(
    shell: object,
    domain: str,
    results: list[MSSQLInstanceAuthorization],
    summary: MSSQLCollectionSummary,
) -> int:
    """Commit every connected instance as one ``mssql`` unit; end the stage.

    The unit holds one datum (``passes.mssql.DATUM_MSSQL_AUTHORIZATION``): the
    instance's principals, permissions and linked servers, and the Computer
    node it resolved to (resolved HERE, with the shell's resolver, because the
    build has none). Principals that would get an edge are correlated to the
    store's objects by SID so the bulk-operations finding and the summary
    counts name real principals. A throttled export follows the stage.
    Returns how many units were committed; a store problem is logged and the
    MSSQL stage is recorded ``failed``.
    """
    from adscan_core.graph_store.records import STAGE_MSSQL  # noqa: PLC0415
    from adscan_internal.services.collector.store_writer import (  # noqa: PLC0415
        UnitSource,
        store_writer_for_shell,
    )
    from adscan_internal.services.graph_build.passes import mssql as mssql_pass  # noqa: PLC0415
    from adscan_internal.services.graph_runtime import export_graph_if_due  # noqa: PLC0415
    from adscan_core.graph_store import DatumRecord  # noqa: PLC0415

    committed = 0
    writer = None
    try:
        writer = store_writer_for_shell(shell, domain)
        writer.store.begin_stage(STAGE_MSSQL)
        for result in results:
            if not result.connected:
                continue
            summary.instances_connected += 1
            host_node, fqdn = _resolve_instance_host_node(shell, domain, result.instance)
            if not isinstance(host_node, dict) or not fqdn:
                print_info_verbose(
                    "[mssql-collector] no graph Computer node for instance "
                    f"{mark_sensitive(result.instance.host, 'ip')}; its edges are not derived"
                )
                summary.negative_facts += 1
                continue
            unit = mssql_pass.instance_unit(result.instance)
            # Keep the richest view per instance: a later collection by a login
            # with narrower catalog visibility must not replace a fuller earlier
            # one. A domain admin is NOT a SQL sysadmin by default (since SQL
            # Server 2008), so a post-compromise re-collection can see LESS than
            # the first pass; replacing with force would drop real edges. Compare
            # against any already-stored unit and skip when ours is poorer.
            new_richness = _authorization_richness(result)
            stored_richness = _stored_unit_richness(writer, unit)
            if stored_richness is not None and stored_richness > new_richness:
                print_info_debug(
                    f"[mssql-collector] {mark_sensitive(unit, 'hostname')}: keeping the "
                    f"richer stored view (stored {stored_richness} > this login {new_richness})"
                )
                continue
            access = admin = 0
            for fact in mssql_pass.connectable_ad_principals(result):
                record = writer.store.get_object(fact.sid)
                if record is None:
                    continue
                fact.matched_object_id = fact.sid
                fact.matched_label = str(record.name or "")
                if fact.effective_sysadmin:
                    admin += 1
                else:
                    access += 1
            linked = sum(
                1
                for ls in result.linked_servers or ()
                if _normalize_linked_data_source(getattr(ls, "data_source", ""))
            )
            summary.sqlaccess_edges += access
            summary.sqladmin_edges += admin
            summary.linked_server_edges += linked
            if not (access or admin or linked):
                summary.negative_facts += 1
            body = mssql_pass.authorization_body(
                result, host_record=mssql_pass.host_record_for(host_node, fqdn), fqdn=fqdn
            )
            writer.commit_unit(
                STAGE_MSSQL,
                unit,
                UnitSource(data=[DatumRecord(kind=mssql_pass.DATUM_MSSQL_AUTHORIZATION, key=unit, body=body)]),
                force=True,
            )
            committed += 1
        writer.store.end_stage(STAGE_MSSQL, "complete")
    except Exception as exc:  # noqa: BLE001 — collection must never raise upward
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        if writer is not None:
            writer._end_quietly(STAGE_MSSQL, "failed", reason="store_error", detail=type(exc).__name__)  # noqa: SLF001
        return committed
    except BaseException:
        if writer is not None:
            writer._end_quietly(STAGE_MSSQL, "stopped", reason="abort_scan")  # noqa: SLF001
        raise
    # Throttled: the file is made current by the next export (a reader that
    # opens it calls ``ensure_export_fresh``; the session end exports).
    export_graph_if_due(shell, domain)
    return committed


async def collect_mssql_authorization(
    shell: object,
    domain: str,
    config: MSSQLCollectorConfig,
    *,
    instances: Optional[list[MSSQLInstance]] = None,
) -> MSSQLCollectionSummary:
    """Collect MSSQL authorization for one credential and materialize edges.

    Single source of truth for "enumerate MSSQL authorization as credential X".
    Discovers instances (when not supplied), enumerates each concurrently at the
    depth the connecting login's privilege allows, correlates SQL principals to
    AD graph nodes by SID, and upserts effective ``SQLAccess`` / ``SQLAdmin``
    edges (with raw evidence) into ``attack_graph.json``.

    Args:
        shell: Shell exposing ``current_workspace_dir`` / ``domains_dir`` and
            ``_get_graph_service`` for node resolution + graph persistence.
        domain: Target domain whose graph is enriched.
        config: Credentials + tuning for the TDS connections.
        instances: Pre-discovered instances; ``None`` triggers discovery.

    Returns:
        An :class:`MSSQLCollectionSummary` for telemetry / wiring. Never raises.
    """
    summary = MSSQLCollectionSummary()
    domain_clean = str(domain or "").strip()
    if not domain_clean:
        return summary

    from adscan_internal.services.collector.collection_integrity import (  # noqa: PLC0415
        REASON_CLOCK_SKEW,
        begin_mssql_collection_attempt,
        cut_off_read_reason,
        declare_mssql_collection_integrity,
    )
    from adscan_internal.services.collector.models import (  # noqa: PLC0415
        CollectionStageFailure,
    )

    # This pass is judged on its own reads.
    begin_mssql_collection_attempt(shell, domain_clean)
    try:
        if instances is None:
            instances = discover_mssql_instances(shell, domain_clean)
        summary.instances_discovered = len(instances)
        if not instances:
            return summary

        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            collecting_domain_context,
            linked_server_target_verdict,
        )

        if config.link_gate is None:

            def _link_gate(linked_server: Any) -> Any:
                return linked_server_target_verdict(
                    shell,
                    data_source=getattr(linked_server, "data_source", ""),
                    collecting_domain=domain_clean,
                )

            config = dataclasses.replace(config, link_gate=_link_gate)
        with collecting_domain_context(domain_clean):
            results = await _enumerate_instances(instances, config)
        _announce_unprobed_links(shell, domain_clean, results)

        # Each instance is one ``mssql`` store unit holding what it said and
        # the host it resolved to; the graph build derives the SQLAccess /
        # SQLAdmin / MssqlLinkedServerLateral edges from it
        # (``graph_build/passes/mssql.py``). Nothing here writes the graph.
        cut_off: list[Any] = []
        units = _commit_instance_units(shell, domain_clean, results, summary)
        for result in results:
            if result.error:
                summary.errors += 1
                if (
                    not result.connected
                    and cut_off_read_reason(result.error) == REASON_CLOCK_SKEW
                ):
                    # The login itself was refused for clock skew the recovery
                    # layer could not correct: the instance was never read. A
                    # host that does not answer stays a reachability gap.
                    cut_off.append(CollectionStageFailure("mssql.login", REASON_CLOCK_SKEW))
            for stage, reason in getattr(result, "query_failures", None) or ():
                summary.errors += 1
                summary.incomplete_reads += 1
                cut_off.append(CollectionStageFailure(stage, reason))
        del units
        # Surface the non-sysadmin ADMINISTER BULK OPERATIONS over-privilege as a
        # VULNERABILITY finding (arbitrary file read via OPENROWSET(BULK ...)) — no
        # longer modelled as a MssqlOpenRowsetBulkRead attack edge. Reads the
        # per-principal facts populated by the upsert above (matched_label set).
        _record_bulk_operations_overprivilege_finding(shell, domain_clean, results)
        # Which accounts can reach OS command execution: the unknown ones are a
        # declared gap, the ones observed unable make a positive control. Read
        # from the stored units this commit just updated (richest per instance).
        _record_xp_cmdshell_reach_evidence(shell, domain_clean)
        if cut_off:
            declare_mssql_collection_integrity(shell, domain_clean, cut_off)
    except Exception as exc:  # noqa: BLE001 — collection must never raise upward
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[mssql-collector] collection failed (non-fatal): {exc}")

    print_info_verbose(
        "[mssql-collector] authorization collection complete for "
        f"{mark_sensitive(domain_clean, 'domain')}: "
        f"instances={summary.instances_discovered} "
        f"connected={summary.instances_connected} "
        f"SQLAccess={summary.sqlaccess_edges} SQLAdmin={summary.sqladmin_edges} "
        f"LinkedServer={summary.linked_server_edges} "
        f"errors={summary.errors} incomplete_reads={summary.incomplete_reads}"
    )
    return summary


def collect_mssql_authorization_sync(
    shell: object,
    domain: str,
    config: MSSQLCollectorConfig,
    *,
    instances: Optional[list[MSSQLInstance]] = None,
) -> MSSQLCollectionSummary:
    """Synchronous wrapper around :func:`collect_mssql_authorization`.

    Uses the shared async bridge so it can be called from the synchronous
    ``run_enumeration`` step and the privileges followup. Never raises.
    """
    try:
        from adscan_internal.services.async_bridge import run_async_sync

        return run_async_sync(
            collect_mssql_authorization(shell, domain, config, instances=instances)
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[mssql-collector] sync collection failed (non-fatal): {exc}")
        return MSSQLCollectionSummary()


__all__ = [
    "DEFAULT_MSSQL_PORT",
    "MSSQLCollectorConfig",
    "MSSQLInstance",
    "MSSQLPrincipalFact",
    "MSSQLInstanceAuthorization",
    "MSSQLCollectionSummary",
    "hex_sid_to_string",
    "compute_effective_sysadmin_ids",
    "compute_effective_bulk_admin_ids",
    "parse_mssql_spn_host",
    "discover_mssql_instances",
    "collect_mssql_authorization",
    "collect_mssql_authorization_sync",
]
