"""Built-in AD principals by identity (SID / RID), never by English name: the SSOT.

A built-in group's NAME is set when the domain is created, in the language of
the first domain controller's install. On a domain created in Traditional
Chinese, Spanish, German or French, "Domain Admins" (RID 512), "Domain Users"
(RID 513), "Administrators" (``S-1-5-32-544``) and the containers that hold them
carry localized names. Two failure modes follow from deciding by the English
name, and both are silent:

* a DECISION that compares a label against ``"domain admins"`` is simply false
  on a localized domain (a Tier-0 group reads as ordinary, a broad source reads
  as a named group and an actionable step is blocked);
* a COMMAND that names ``"Domain Admins"`` targets a group that does not exist,
  so the add fails and, worse, the ROLLBACK of an add fails and leaves the
  client with a change ADscan cannot undo.

This module answers both from the directory:

* identity predicates (:func:`sid_has_domain_rid`, :func:`is_all_principals_sid`,
  :func:`is_broad_domain_sid`, :func:`label_sid`) decide by SID / RID;
* :func:`resolve_domain_group` / :func:`resolve_builtin_alias` return the
  group's SID and the name the DIRECTORY uses for it (read from the collected
  membership snapshot), so a command names the localized group and an LDAP
  operation can address it by SID, which needs no name at all.

The English names below are the LAST-RESORT fallback for a command when the
directory could not be read (a workspace without a snapshot). The caller is told
which it got (``name_source``) and a rollback that only has the default
discloses that in its manual instructions instead of failing silently.

Display is unaffected: a group is still SHOWN in the directory's own language
(CLAUDE.md § "AD object names render in the ENVIRONMENT'S ORIGINAL LANGUAGE").

Dependency-light at import time (``__future__`` + ``typing`` + ``dataclasses``);
every engine lookup is a lazy import inside the function that needs it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping

# --- Domain-relative RIDs (S-1-5-21-<domain>-<RID>) -----------------------------
DOMAIN_ADMINS_RID = 512
DOMAIN_USERS_RID = 513
DOMAIN_GUESTS_RID = 514
DOMAIN_COMPUTERS_RID = 515
DOMAIN_CONTROLLERS_RID = 516
CERT_PUBLISHERS_RID = 517
SCHEMA_ADMINS_RID = 518
ENTERPRISE_ADMINS_RID = 519
GROUP_POLICY_CREATOR_OWNERS_RID = 520
READ_ONLY_DOMAIN_CONTROLLERS_RID = 521
PROTECTED_USERS_RID = 525
KEY_ADMINS_RID = 526
ENTERPRISE_KEY_ADMINS_RID = 527
ALLOWED_RODC_PASSWORD_REPLICATION_GROUP_RID = 571
DENIED_RODC_PASSWORD_REPLICATION_GROUP_RID = 572

# --- BUILTIN aliases (fixed SIDs, the same in every domain) ---------------------
BUILTIN_ADMINISTRATORS_SID = "S-1-5-32-544"
BUILTIN_USERS_SID = "S-1-5-32-545"
BUILTIN_GUESTS_SID = "S-1-5-32-546"
BUILTIN_ACCOUNT_OPERATORS_SID = "S-1-5-32-548"
BUILTIN_SERVER_OPERATORS_SID = "S-1-5-32-549"
BUILTIN_PRINT_OPERATORS_SID = "S-1-5-32-550"
BUILTIN_BACKUP_OPERATORS_SID = "S-1-5-32-551"
BUILTIN_REMOTE_DESKTOP_USERS_SID = "S-1-5-32-555"
BUILTIN_REMOTE_MANAGEMENT_USERS_SID = "S-1-5-32-580"

# --- Well-known identities (not directory groups; fixed SIDs) -------------------
EVERYONE_SID = "S-1-1-0"
ANONYMOUS_LOGON_SID = "S-1-5-7"
AUTHENTICATED_USERS_SID = "S-1-5-11"

#: Identities every authenticated principal belongs to, with no enumerable
#: member list: any owned principal acts as one of them.
ALL_PRINCIPALS_SIDS: frozenset[str] = frozenset(
    {EVERYONE_SID, AUTHENTICATED_USERS_SID, BUILTIN_USERS_SID}
)

#: Domain-relative groups every principal of a type belongs to (implicit
#: primary group). They DO carry a member list; see :func:`is_broad_domain_sid`.
BROAD_DOMAIN_RIDS: frozenset[int] = frozenset({DOMAIN_USERS_RID, DOMAIN_COMPUTERS_RID})

#: English default names, used ONLY as the last-resort command name when the
#: directory's own name could not be read. Never compared against for a decision.
ENGLISH_DEFAULT_GROUP_NAMES: Mapping[int, str] = {
    DOMAIN_ADMINS_RID: "Domain Admins",
    DOMAIN_USERS_RID: "Domain Users",
    DOMAIN_GUESTS_RID: "Domain Guests",
    DOMAIN_COMPUTERS_RID: "Domain Computers",
    DOMAIN_CONTROLLERS_RID: "Domain Controllers",
    CERT_PUBLISHERS_RID: "Cert Publishers",
    SCHEMA_ADMINS_RID: "Schema Admins",
    ENTERPRISE_ADMINS_RID: "Enterprise Admins",
    GROUP_POLICY_CREATOR_OWNERS_RID: "Group Policy Creator Owners",
    READ_ONLY_DOMAIN_CONTROLLERS_RID: "Read-only Domain Controllers",
    PROTECTED_USERS_RID: "Protected Users",
    KEY_ADMINS_RID: "Key Admins",
    ENTERPRISE_KEY_ADMINS_RID: "Enterprise Key Admins",
    ALLOWED_RODC_PASSWORD_REPLICATION_GROUP_RID: "Allowed RODC Password Replication Group",
    DENIED_RODC_PASSWORD_REPLICATION_GROUP_RID: "Denied RODC Password Replication Group",
}

#: English default names of the BUILTIN aliases (same last-resort contract).
ENGLISH_DEFAULT_ALIAS_NAMES: Mapping[str, str] = {
    BUILTIN_ADMINISTRATORS_SID: "Administrators",
    BUILTIN_USERS_SID: "Users",
    BUILTIN_GUESTS_SID: "Guests",
    BUILTIN_ACCOUNT_OPERATORS_SID: "Account Operators",
    BUILTIN_SERVER_OPERATORS_SID: "Server Operators",
    BUILTIN_PRINT_OPERATORS_SID: "Print Operators",
    BUILTIN_BACKUP_OPERATORS_SID: "Backup Operators",
    BUILTIN_REMOTE_DESKTOP_USERS_SID: "Remote Desktop Users",
    BUILTIN_REMOTE_MANAGEMENT_USERS_SID: "Remote Management Users",
}

#: ``wellKnownObjects`` GUID of the default computers container (MS-ADTS 6.1.1.4).
COMPUTERS_CONTAINER_WKGUID = "AA312825768811D1ADED00C04FD8D5CD"
#: ``wellKnownObjects`` GUID of the default users container.
USERS_CONTAINER_WKGUID = "A9D1CA15768811D1ADED00C04FD8D5CD"

NameSource = Literal["directory", "default"]


# ------------------------------------------------------------------------------
# Pure SID predicates
# ------------------------------------------------------------------------------
def normalize_sid(value: Any) -> str:
    """Return the ``S-1-...`` SID inside ``value`` (upper-cased), or ``""``.

    Tolerates the ``DOMAIN.TLD-S-1-5-32-544`` prefixed form some graph shapes
    carry and the ``name:S-1-...`` membership-snapshot key form.
    """
    raw = str(value or "").strip().upper()
    idx = raw.find("S-1-")
    if idx == -1:
        return ""
    sid = raw[idx:].strip().strip("',\"")
    return sid if sid.startswith("S-1-") else ""


def sid_rid(value: Any) -> int | None:
    """Return the trailing RID of a SID, or ``None``."""
    sid = normalize_sid(value)
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[-1])
    except ValueError:
        return None


def sid_has_domain_rid(value: Any, rid: int) -> bool:
    """Return True when ``value`` is a domain SID (``S-1-5-21-...``) ending in ``rid``."""
    sid = normalize_sid(value)
    return sid.startswith("S-1-5-21-") and sid_rid(sid) == int(rid)


def sid_is(value: Any, well_known_sid: str) -> bool:
    """Return True when ``value`` carries exactly ``well_known_sid``."""
    sid = normalize_sid(value)
    return bool(sid) and sid == str(well_known_sid or "").strip().upper()


def is_all_principals_sid(value: Any) -> bool:
    """Everyone / Authenticated Users / BUILTIN Users, by SID."""
    return normalize_sid(value) in ALL_PRINCIPALS_SIDS


def is_broad_domain_sid(value: Any) -> bool:
    """An all-principals identity, or Domain Users / Domain Computers, by SID."""
    if is_all_principals_sid(value):
        return True
    return any(sid_has_domain_rid(value, rid) for rid in BROAD_DOMAIN_RIDS)


def is_whole_account_population_sid(value: Any) -> bool:
    """Everyone / Authenticated Users / BUILTIN Users / Domain Users, by SID.

    Every account of the domain belongs to each of these (Domain Users as the
    implicit primary group), so the accounts they stand for are the domain's
    whole account population, never whichever members a collector happened to
    record. Domain Computers is not here: it holds computers, not accounts.
    """
    return is_all_principals_sid(value) or sid_has_domain_rid(value, DOMAIN_USERS_RID)


def node_sid(node: Any) -> str:
    """Return a graph/snapshot node's SID from any of the shapes it is carried in."""
    if not isinstance(node, Mapping):
        return ""
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    for value in (
        node.get("objectId"),
        node.get("objectid"),
        node.get("object_id"),
        props.get("objectid"),
        props.get("objectId"),
        props.get("objectsid"),
    ):
        sid = normalize_sid(value)
        if sid:
            return sid
    return ""


def sid_to_ldap_filter_value(sid: str) -> str:
    """Encode a SID string as the escaped binary form an ``objectSid`` filter needs.

    The binary form is the one every directory accepts (AD and Samba); the
    string form is an AD convenience a Samba DC does not honour. Returns ``""``
    when ``sid`` does not parse.
    """
    parts = normalize_sid(sid).split("-")
    if len(parts) < 3 or parts[0] != "S":
        return ""
    try:
        revision = int(parts[1])
        authority = int(parts[2])
        subauths = [int(part) for part in parts[3:]]
    except ValueError:
        return ""
    if not 0 <= len(subauths) <= 15:
        return ""
    raw = bytes([revision, len(subauths)]) + authority.to_bytes(6, byteorder="big")
    for subauth in subauths:
        raw += subauth.to_bytes(4, byteorder="little")
    return "".join(f"\\{byte:02x}" for byte in raw)


def parse_well_known_object_dn(values: Any, wkguid: str) -> str:
    """Return the DN a domain head's ``wellKnownObjects`` maps ``wkguid`` to, or ``""``.

    Each value is DN-with-binary: ``B:32:<GUID hex>:<DN>``. The container a
    domain uses by default (``redircmp`` / ``redirusr`` included) is the one
    this attribute names, whatever the container is called in the domain's
    language.
    """
    wanted = str(wkguid or "").strip().upper()
    if isinstance(values, (str, bytes)):
        values = [values]
    for raw in values or ():
        text = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else str(raw or "")
        parts = text.split(":", 3)
        if len(parts) == 4 and parts[0].upper() == "B" and parts[2].strip().upper() == wanted:
            dn = parts[3].strip()
            if dn:
                return dn
    return ""


# ------------------------------------------------------------------------------
# Directory-backed resolution
# ------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class BuiltinGroupIdentity:
    """A built-in group as the directory knows it.

    Attributes:
        sid: The group's SID, ``""`` when the domain SID is unknown.
        name: The directory's sAMAccountName when ``name_source == "directory"``,
            otherwise the English default (last resort).
        name_source: ``"directory"`` or ``"default"``.
        rid: The domain-relative RID, or ``None`` for a BUILTIN alias.
    """

    sid: str
    name: str
    name_source: NameSource
    rid: int | None = None

    @property
    def name_resolved(self) -> bool:
        """Return True when the name was read from the directory."""
        return self.name_source == "directory"

    @property
    def directory_identity(self) -> str:
        """The identity an LDAP operation should use: the SID, else the name."""
        return self.sid or self.name

    @property
    def manual_identity(self) -> str:
        """The ``-Identity`` an operator's manual command should use.

        The directory name when it was read (readable and exact); the SID when
        only the default name is known (always correct); the default name only
        when neither is known.
        """
        if self.name_resolved:
            return self.name
        return self.sid or self.name


def _load_snapshot(shell: Any, domain: str) -> Mapping[str, Any] | None:
    try:
        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
            load_membership_snapshot,
        )

        snapshot = load_membership_snapshot(shell, domain)
    except Exception:  # noqa: BLE001 - a missing snapshot is an honest "unknown"
        return None
    return snapshot if isinstance(snapshot, Mapping) else None


def _snapshot_nodes(snapshot: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    if not snapshot:
        return []
    nodes = snapshot.get("nodes")
    if isinstance(nodes, Mapping):
        return [node for node in nodes.values() if isinstance(node, Mapping)]
    if isinstance(nodes, list):
        return [node for node in nodes if isinstance(node, Mapping)]
    return []


def _node_account_name(node: Mapping[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    sam = str(props.get("samaccountname") or node.get("samaccountname") or "").strip()
    if sam:
        return sam
    label = str(node.get("label") or node.get("name") or props.get("name") or "").strip()
    return label.split("@", 1)[0].strip()


def _node_domain(node: Mapping[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    value = str(props.get("domain") or node.get("domain") or "").strip()
    if not value:
        label = str(node.get("label") or node.get("name") or "")
        if "@" in label:
            value = label.rsplit("@", 1)[1]
    return value.strip().lower()


def _domain_sid_from_snapshot_nodes(snapshot: Mapping[str, Any] | None, domain: str) -> str:
    """Derive the domain SID from any domain-relative node the snapshot holds for it."""
    domain_key = str(domain or "").strip().lower()
    for node in _snapshot_nodes(snapshot):
        sid = node_sid(node)
        if not sid.startswith("S-1-5-21-") or sid.count("-") < 7:
            continue
        if domain_key and _node_domain(node) != domain_key:
            continue
        return sid.rsplit("-", 1)[0]
    return ""


def resolve_domain_sid(shell: Any, domain: str, *, allow_network: bool = False) -> str:
    """Return the domain SID, or ``""``.

    Offline sources first: the recorded ``domains_data`` value, the membership
    snapshot's ``domain_sid``, then any domain-relative node it holds. With
    ``allow_network`` (a rollback, where knowing the SID decides whether the
    undo can address the group without a name) the membership resolution ladder
    may also read it from the directory.
    """
    entry = (getattr(shell, "domains_data", None) or {}).get(domain)
    if isinstance(entry, Mapping):
        recorded = normalize_sid(entry.get("domain_sid"))
        if recorded:
            return recorded
    snapshot = _load_snapshot(shell, domain)
    if snapshot:
        recorded = normalize_sid(snapshot.get("domain_sid")) or _domain_sid_from_snapshot_nodes(
            snapshot, domain
        )
        if recorded:
            return recorded
    if not allow_network:
        return ""
    try:
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            resolve_domain_sid as _graph_resolve_domain_sid,
        )

        return normalize_sid(_graph_resolve_domain_sid(shell, domain))
    except Exception:  # noqa: BLE001 - unresolvable is an honest answer
        return ""


def _name_for_sid(
    snapshot: Mapping[str, Any] | None, target_sid: str, *, domain: str = ""
) -> str:
    """Directory name of the snapshot node carrying ``target_sid``, or ``""``."""
    if not target_sid:
        return ""
    domain_key = str(domain or "").strip().lower()
    fallback = ""
    for node in _snapshot_nodes(snapshot):
        if node_sid(node) != target_sid:
            continue
        name = _node_account_name(node)
        if not name:
            continue
        # A BUILTIN alias SID is the same in every domain; prefer the node the
        # snapshot recorded for THIS domain when several are present.
        if not domain_key or _node_domain(node) in {"", domain_key}:
            return name
        fallback = fallback or name
    return fallback


def _name_for_domain_rid(snapshot: Mapping[str, Any] | None, domain: str, rid: int) -> tuple[str, str]:
    """Find ``(sid, name)`` of a domain-RID group when the domain SID is unknown."""
    domain_key = str(domain or "").strip().lower()
    for node in _snapshot_nodes(snapshot):
        sid = node_sid(node)
        if not sid_has_domain_rid(sid, rid):
            continue
        if domain_key and _node_domain(node) not in {"", domain_key}:
            continue
        name = _node_account_name(node)
        if name:
            return sid, name
    return "", ""


def resolve_domain_group(
    shell: Any,
    domain: str,
    rid: int,
    *,
    domain_sid: str | None = None,
    allow_network: bool = False,
) -> BuiltinGroupIdentity:
    """Resolve a domain-relative built-in group (Domain Admins = 512, ...) by RID.

    Reads the directory's own name for ``<domain SID>-<rid>`` from the collected
    membership snapshot (the native collector stores each group's
    ``sAMAccountName``), then from the legacy graph lookup. Falls back to the
    English default name, marked ``name_source="default"``, only when the
    directory could not be read. Never raises.

    ``domain_sid``: pass it when the caller already resolved it (an empty string
    means "already tried, unknown"), so the resolution ladder is not repeated.
    ``allow_network``: let the domain SID come from a directory read when no
    offline source has it (a rollback); off by default so a naming lookup never
    opens a connection.
    """
    rid = int(rid)
    default_name = ENGLISH_DEFAULT_GROUP_NAMES.get(rid, "")
    try:
        snapshot = _load_snapshot(shell, domain)
        if domain_sid is None:
            domain_sid = resolve_domain_sid(shell, domain, allow_network=allow_network)
        domain_sid = normalize_sid(domain_sid)
        sid = f"{domain_sid}-{rid}" if domain_sid else ""
        name = _name_for_sid(snapshot, sid, domain=domain) if sid else ""
        if not name:
            found_sid, found_name = _name_for_domain_rid(snapshot, domain, rid)
            if found_name:
                sid = sid or found_sid
                name = found_name
        if not name and allow_network:
            try:
                from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                    resolve_group_name_by_rid,
                )

                name = str(resolve_group_name_by_rid(shell, domain, rid) or "").strip()
            except Exception:  # noqa: BLE001 - best effort, default below
                name = ""
        if name:
            return BuiltinGroupIdentity(sid=sid, name=name, name_source="directory", rid=rid)
        return BuiltinGroupIdentity(sid=sid, name=default_name, name_source="default", rid=rid)
    except Exception:  # noqa: BLE001 - never raise from an identity lookup
        return BuiltinGroupIdentity(sid="", name=default_name, name_source="default", rid=rid)


def resolve_builtin_alias(shell: Any, domain: str, alias_sid: str) -> BuiltinGroupIdentity:
    """Resolve a BUILTIN alias (``S-1-5-32-544`` ...) to the name THIS domain uses."""
    sid = normalize_sid(alias_sid)
    default_name = ENGLISH_DEFAULT_ALIAS_NAMES.get(sid, "")
    try:
        name = _name_for_sid(_load_snapshot(shell, domain), sid, domain=domain)
    except Exception:  # noqa: BLE001 - never raise from an identity lookup
        name = ""
    if name:
        return BuiltinGroupIdentity(sid=sid, name=name, name_source="directory")
    return BuiltinGroupIdentity(sid=sid, name=default_name, name_source="default")


def domain_admins_group(
    shell: Any, domain: str, *, allow_network: bool = False
) -> BuiltinGroupIdentity:
    """Convenience: :func:`resolve_domain_group` for Domain Admins (RID 512)."""
    return resolve_domain_group(
        shell, domain, DOMAIN_ADMINS_RID, allow_network=allow_network
    )


def label_sid(shell: Any, domain: str, label: str | None) -> str:
    """Return the SID the membership snapshot records for a node label, or ``""``.

    Lets a label-only caller decide by identity: a localized ``Domain Users``
    label resolves to ``...-513`` here, whatever it is called.
    """
    raw = str(label or "").strip()
    if not raw:
        return ""
    direct = normalize_sid(raw.split("@", 1)[0])
    if direct:
        return direct
    snapshot = _load_snapshot(shell, domain) if domain else None
    if not snapshot:
        return ""
    wanted = raw.upper() if "@" in raw else f"{raw}@{str(domain or '').strip()}".upper()
    label_to_sid = snapshot.get("label_to_sid")
    if isinstance(label_to_sid, Mapping):
        direct_hit = normalize_sid(label_to_sid.get(wanted))
        if direct_hit:
            return direct_hit
        for key, value in label_to_sid.items():
            if str(key or "").strip().upper() == wanted:
                return normalize_sid(value)
    for node in _snapshot_nodes(snapshot):
        node_label = str(node.get("label") or node.get("name") or "").strip().upper()
        if node_label == wanted:
            return node_sid(node)
    return ""


def group_sids_for_names(shell: Any, domain: str, names: list[str] | tuple[str, ...]) -> list[str]:
    """Map directory group names to their SIDs through the snapshot (unknown names dropped)."""
    out: list[str] = []
    for name in names or ():
        sid = label_sid(shell, domain, str(name or "").split("@", 1)[0].strip())
        if sid and sid not in out:
            out.append(sid)
    return out


def find_builtin_administrators_node_id(nodes: Mapping[str, Any], *, domain: str = "") -> str:
    """Node id of the domain's ``BUILTIN\\Administrators``, resolved by SID.

    Reads the graph ``nodes`` map only (pure, stdlib-only): a ``Group`` node whose
    ``objectId`` is, or ends in, the fixed :data:`BUILTIN_ADMINISTRATORS_SID`. That
    alias SID is not domain-unique, so with several candidates the one whose
    ``properties.domain`` matches ``domain`` wins; a single candidate is taken as
    is. "" when the graph carries none.

    The SSOT for BOTH the graph-build GPO-reach pass
    (``graph_build.passes.gpo_reach``) and the attack-path display engine
    (``attack_graph_core``). It lives here, next to the SID it keys on, precisely
    so the display engine's live path compute can resolve it WITHOUT importing the
    heavy ``gpo_reach`` module, which transitively pulls the full engine/native
    stack and is therefore absent from the web backend deployment.
    """
    wanted = str(domain or "").strip().upper()
    candidates: list[tuple[str, str]] = []
    for nid, node in nodes.items():
        if not isinstance(node, dict) or str(node.get("kind") or "") != "Group":
            continue
        object_id = str(node.get("objectId") or node.get("objectid") or "").upper()
        if object_id == BUILTIN_ADMINISTRATORS_SID or object_id.endswith(
            "-" + BUILTIN_ADMINISTRATORS_SID
        ):
            props = node.get("properties") if isinstance(node.get("properties"), dict) else None
            node_domain = str((props or {}).get("domain") or "").strip().upper()
            candidates.append((str(nid), node_domain))
    if not candidates:
        return ""
    if wanted:
        for nid, dom in sorted(candidates):
            if dom == wanted:
                return nid
    if len(candidates) == 1:
        return candidates[0][0]
    return ""


__all__ = [
    "ALLOWED_RODC_PASSWORD_REPLICATION_GROUP_RID",
    "ALL_PRINCIPALS_SIDS",
    "ANONYMOUS_LOGON_SID",
    "AUTHENTICATED_USERS_SID",
    "BROAD_DOMAIN_RIDS",
    "BUILTIN_ACCOUNT_OPERATORS_SID",
    "BUILTIN_ADMINISTRATORS_SID",
    "BUILTIN_BACKUP_OPERATORS_SID",
    "BUILTIN_GUESTS_SID",
    "BUILTIN_PRINT_OPERATORS_SID",
    "BUILTIN_REMOTE_DESKTOP_USERS_SID",
    "BUILTIN_REMOTE_MANAGEMENT_USERS_SID",
    "BUILTIN_SERVER_OPERATORS_SID",
    "BUILTIN_USERS_SID",
    "BuiltinGroupIdentity",
    "COMPUTERS_CONTAINER_WKGUID",
    "DOMAIN_ADMINS_RID",
    "DOMAIN_COMPUTERS_RID",
    "DOMAIN_CONTROLLERS_RID",
    "DOMAIN_USERS_RID",
    "ENGLISH_DEFAULT_ALIAS_NAMES",
    "ENGLISH_DEFAULT_GROUP_NAMES",
    "ENTERPRISE_ADMINS_RID",
    "EVERYONE_SID",
    "PROTECTED_USERS_RID",
    "SCHEMA_ADMINS_RID",
    "USERS_CONTAINER_WKGUID",
    "domain_admins_group",
    "find_builtin_administrators_node_id",
    "group_sids_for_names",
    "is_all_principals_sid",
    "is_broad_domain_sid",
    "label_sid",
    "node_sid",
    "normalize_sid",
    "parse_well_known_object_dn",
    "resolve_builtin_alias",
    "resolve_domain_group",
    "resolve_domain_sid",
    "sid_has_domain_rid",
    "sid_is",
    "sid_rid",
    "sid_to_ldap_filter_value",
]
