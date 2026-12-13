"""Single-pass LDAP collector that replaces native_collector and bloodhound_badldap_collector_service."""

from __future__ import annotations

import dataclasses
import re
import time
import uuid
from typing import Any, Optional, TYPE_CHECKING

from adscan_internal import telemetry
from adscan_internal.rich_output import (
    mark_sensitive,
    print_info_debug,
    print_warning,
    print_warning_debug,
)
from adscan_internal.services.collector.acl_parser import (
    ACLParser,
    collector_node_is_domain_controller,
)
from adscan_internal.services.collector.collection_integrity import (
    REASON_ABORTED,
    REASON_NO_OBJECTS,
    REASON_TRANSPORT_LOST,
    note_stage_exception,
)
from adscan_internal.services.collector.models import (
    COLLECTION_SCOPE_DOMAIN_COMPROMISE,
    CollectionResult,
    CollectorEdge,
    CollectorNode,
    DomainPolicy,
    PasswordSettingsObject,
)
from adscan_internal.services.collector.ldap_credentials import LDAPCredentials

if TYPE_CHECKING:
    from adscan_internal.services.domain_posture import DomainPosture
    from adscan_internal.services.posture_sink import PostureSink
from adscan_internal.services.collector.ldap_scope import LDAPCollectionScope
from adscan_internal.services.collector.well_known_sids import well_known_fsp_member_sid
from adscan_internal.services.ldap_transport_service import (
    ADscanLDAPConfig,
    ADscanLDAPConnection,
    SD_FLAGS_DACL_CONTROL,
)
from adscan_internal.services.privileged_group_classifier import (
    is_tier_zero_group_sid,
    is_tier_zero_user_sid,
)
from adscan_core.reporting.password_policy_display import AD_NEVER_EXPIRES_FILETIME
from adscan_core.reporting.well_known_principals import GROUP_MEMBERS_READ_PROPERTY
from adscan_core.rich_output import print_exception

_RODC_GROUP_IDS = {516, 521}

_UAC_DISABLED = 0x00000002
_UAC_DONT_REQ_PREAUTH = 0x00400000
_UAC_TRUSTED_FOR_DELEGATION = 0x00080000
_UAC_TRUSTED_TO_AUTH = 0x01000000  # TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION (Protocol Transition)
_UAC_PWD_NEVER_EXPIRES = 0x00010000
_UAC_PWD_NOT_REQ = 0x00000020

# ---------------------------------------------------------------------------
# msDS-ReplAttributeMetaData parsing
# ---------------------------------------------------------------------------

# Password-policy-relevant attributes on the domain root object (DDP).
_DDP_PWD_ATTRS: frozenset[str] = frozenset({
    "minPwdLength", "maxPwdAge", "minPwdAge",
    "pwdProperties", "pwdHistoryLength",
    "lockoutThreshold", "lockoutDuration", "lockoutObservationWindow",
})

# Password-policy-relevant attributes on PSO objects (different LDAP names).
_PSO_PWD_ATTRS: frozenset[str] = frozenset({
    "msDS-MinimumPasswordLength", "msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
    "msDS-PasswordHistoryLength", "msDS-PasswordComplexityEnabled",
    "msDS-LockoutThreshold", "msDS-LockoutDuration", "msDS-LockoutObservationWindow",
})

_REPL_ATTR_NAME_RE = re.compile(r"<pszAttributeName>(.+?)</pszAttributeName>")
_REPL_TIME_RE = re.compile(r"<ftimeLastOriginatingChange>(.+?)</ftimeLastOriginatingChange>")
_REPL_VER_RE = re.compile(r"<dwVersion>(\d+)</dwVersion>")


#: Directory entries processed between two memory checks of the collection
#: stage (the check itself is rate-limited by the guard).
_MEMORY_CHECK_EVERY = 1024


def _parse_repl_attr_metadata(
    blobs: list[Any],
    target_attrs: frozenset[str],
) -> tuple[tuple[str, str, int], ...]:
    """Extract per-attribute change metadata from msDS-ReplAttributeMetaData blobs.

    Each blob is one XML fragment describing one AD attribute. We filter to
    ``target_attrs`` and return a tuple of ``(attr_name, iso_timestamp, version)``
    sorted newest-first. ``version == 1`` means set at provisioning and never
    explicitly modified.
    """
    result: list[tuple[str, str, int]] = []
    for blob in blobs:
        text = blob if isinstance(blob, str) else (
            blob.decode("utf-8", errors="replace") if isinstance(blob, bytes) else str(blob)
        )
        name_m = _REPL_ATTR_NAME_RE.search(text)
        if not name_m:
            continue
        name = name_m.group(1).strip()
        if name not in target_attrs:
            continue
        time_m = _REPL_TIME_RE.search(text)
        if not time_m:
            continue
        ts = time_m.group(1).strip()
        ver_m = _REPL_VER_RE.search(text)
        ver = int(ver_m.group(1)) if ver_m else 1
        result.append((name, ts, ver))
    result.sort(key=lambda x: x[1], reverse=True)
    return tuple(result)


_COLLECT_ATTRS = [
    "objectSid",
    "objectGUID",
    "distinguishedName",
    "objectClass",
    "sAMAccountName",
    "sAMAccountType",
    "name",
    "dNSHostName",
    "userAccountControl",
    "primaryGroupID",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-GroupMSAMembership",
    "sIDHistory",
    "adminCount",
    "ms-Mcs-AdmPwdExpirationTime",
    "lastLogon",
    "lastLogonTimestamp",
    "pwdLastSet",
    # The key version: increments only when the account's keys (its password)
    # change, so it is the primary signal of the credential testing ledger's
    # password epoch (adscan_core.credential_ledger). A constructed attribute;
    # a directory that does not return it leaves pwdLastSet as the fallback.
    "msDS-KeyVersionNumber",
    "whenCreated",
    "nTSecurityDescriptor",
    # Credential field enumeration (replaces nxc -M user-desc/get-unixUserPassword/get-userPassword/get-info-users)
    "description",
    "unixUserPassword",
    "userPassword",
    "info",
    # Host fingerprint & attack surface enrichment
    "operatingSystem",
    "operatingSystemVersion",
    "msDS-SupportedEncryptionTypes",
    "msDS-KeyCredentialLink",
    # Effective fine-grained password policy applied to the principal — used
    # by services/password_policy_compliance.py to resolve which policy
    # governs each user without re-querying LDAP. Constructed attribute,
    # only returned when the bind has read permission.
    "msDS-ResultantPSO",
    # A Group Policy object's ``name`` is its ``{GUID}`` CN; ``displayName`` is
    # the name a sysadmin gave it and recognises in GPMC, so it is the label.
    "displayName",
    # Block-inheritance on an OU / the domain (bit 0 of gPOptions, MS-GPOL
    # 2.2.4): read so the GPO reach derivation (GPOImmediateTask) can decide whether
    # a GPO linked above a container still applies below it. An object that does
    # not return it leaves the reach inheritance_confirmed=False (never assumed
    # inherited). Additive node property; inventory ``properties`` are opaque.
    "gPOptions",
    # A Group Policy object's ``flags`` (bit 1: its computer settings are
    # disabled, so its security template applies to no computer) and its WMI
    # filter link ``gPCWQLFilter`` (a filter ADscan does not evaluate, so a
    # setting from a filtered GPO is never asserted). Read by the logon-right
    # resolution (gpo_logon_rights). Other classes do not return them.
    "flags",
    "gPCWQLFilter",
    # What a user's own record says about where they work and which language
    # they use: read by the environment language profile (which languages the
    # password candidates cover) and, for the site attributes, by the
    # context-aware candidate engine (spec 2026-11-18 §11). Same query, no
    # extra round-trip; an attribute the schema lacks (msExchUserCulture
    # without Exchange) is simply absent from the reply. Telephone numbers and
    # the mail address are read only to derive a country and a mail domain;
    # neither is kept.
    "givenName",
    "sn",
    "c",
    "co",
    "countryCode",
    "l",
    "st",
    "streetAddress",
    "physicalDeliveryOfficeName",
    "postalCode",
    "department",
    "title",
    "company",
    "preferredLanguage",
    "msExchUserCulture",
    "telephoneNumber",
    "mobile",
    "mail",
]

#: User attributes stamped on the inventory record as read, keyed by the
#: lower-case property name (since inventory 1.3).
_USER_CONTEXT_ATTRS: tuple[tuple[str, str], ...] = (
    ("displayName", "displayname"),
    ("givenName", "givenname"),
    ("sn", "sn"),
    ("c", "country"),
    ("co", "co"),
    ("countryCode", "countrycode"),
    ("l", "l"),
    ("st", "st"),
    ("streetAddress", "streetaddress"),
    ("physicalDeliveryOfficeName", "physicaldeliveryofficename"),
    ("postalCode", "postalcode"),
    ("department", "department"),
    ("title", "title"),
    ("company", "company"),
    ("preferredLanguage", "preferredlanguage"),
    ("msExchUserCulture", "msexchuserculture"),
)


def _user_context_properties(attrs: dict[str, list[Any]]) -> dict[str, Any]:
    """The site, organisation and language attributes of a user, plus two derived ones.

    ``phone_country`` is the ISO country the calling code of the user's
    ``telephoneNumber`` or ``mobile`` names, and ``mail_domain`` the domain of
    their ``mail``; the number and the address themselves are not kept.
    """
    from adscan_core.directory_locale.territories import territory_for_phone  # noqa: PLC0415

    props: dict[str, Any] = {}
    for attribute, key in _USER_CONTEXT_ATTRS:
        value = _first_str(attrs, attribute)
        if attribute == "countryCode":
            number = _int_attr(attrs, attribute)
            if number:
                props[key] = number
            continue
        _set_if_nonempty(props, key, value.strip() if value else "")
    for attribute in ("telephoneNumber", "mobile"):
        try:
            found = territory_for_phone(_first_str(attrs, attribute))
        except Exception:  # noqa: BLE001 - a malformed snapshot never breaks collection
            found = None
        if found is not None:
            props["phone_country"] = found.code
            break
    mail = _first_str(attrs, "mail")
    if mail and "@" in mail:
        domain = mail.rsplit("@", 1)[1].strip().lower().rstrip(".")
        _set_if_nonempty(props, "mail_domain", domain)
    return props


_GPO_LINK_RE = re.compile(r"\[LDAP://[^,]*CN=\{([A-Fa-f0-9\-]+)\}", re.IGNORECASE)
#: One gPLink entry with its options: ``[LDAP://cn={GUID},cn=policies,...;N]``.
#: Bit 1 of N is "link disabled" (MS-GPOL 2.2.2), bit 2 is "enforced".
_GPO_LINK_ENTRY_RE = re.compile(
    r"\[LDAP://[^,\]]*CN=\{([A-Fa-f0-9\-]+)\}[^;\]]*(?:;(\d+))?\]", re.IGNORECASE
)
_GPO_LINK_DISABLED = 0x1


def gpo_link_entries(gp_link: str) -> list[tuple[str, int]]:
    """``(policy GUID upper, options)`` for every entry of a gPLink value."""
    entries: list[tuple[str, int]] = []
    for guid, options in _GPO_LINK_ENTRY_RE.findall(str(gp_link or "")):
        try:
            value = int(options) if options else 0
        except ValueError:
            value = 0
        entries.append((guid.upper(), value))
    return entries


# ---------------------------------------------------------------------------
# Public helpers (exported for tests)
# ---------------------------------------------------------------------------


def _uac_enabled(uac: int | None) -> bool | None:
    """Return True if account is enabled, None if uac is None."""
    if uac is None:
        return None
    return not bool(uac & _UAC_DISABLED)


def _has_spn(spns: list[str]) -> bool:
    return bool(spns)


def _uac_dontreqpreauth(uac: int) -> bool:
    return bool(uac & _UAC_DONT_REQ_PREAUTH)


def _is_rodc_by_primary_group(pgid: int | None) -> bool:
    return pgid in _RODC_GROUP_IDS


def _account_name(username: str | None) -> str | None:
    if username is None:
        return None
    value = str(username).strip()
    if "\\" in value:
        return value.split("\\", 1)[1]
    if "@" in value:
        return value.split("@", 1)[0]
    return value


# ---------------------------------------------------------------------------
# Legacy kwargs → LDAPCredentials translation
# ---------------------------------------------------------------------------


def _legacy_kwargs_to_credentials(
    *,
    domain: str,
    dc_address: str,
    username: str | None,
    password: str | None,
    use_kerberos: bool,
    use_ldaps: bool,
    kerberos_target_hostname: str | None,
    auth_domain: str | None,
    auth_kdc: str | None,
    aes_key: str | None,
    ccache_path: str | None,
    posture_sink: Optional["PostureSink"] = None,
    posture_snapshot: Optional["DomainPosture"] = None,
) -> "LDAPCredentials":
    """Translate the legacy flat kwargs into the canonical ``LDAPCredentials``.

    Used to keep existing callers (orchestrator, tests, integrations) working
    while the rest of the codebase migrates to the factory API.
    """
    user = (username or "").strip()
    if use_kerberos:
        if ccache_path:
            return LDAPCredentials.for_kerberos_ccache(
                domain=domain,
                dc_ip=dc_address,
                username=user,
                ccache_path=ccache_path,
                kdc=auth_kdc,
                auth_domain=auth_domain,
                use_ldaps=use_ldaps,
                kerberos_target_hostname=kerberos_target_hostname,
                posture_sink=posture_sink,
                posture_snapshot=posture_snapshot,
            )
        if aes_key:
            return LDAPCredentials.for_kerberos_aes(
                domain=domain,
                dc_ip=dc_address,
                username=user,
                aes_key=aes_key,
                kdc=auth_kdc,
                auth_domain=auth_domain,
                use_ldaps=use_ldaps,
                kerberos_target_hostname=kerberos_target_hostname,
                posture_sink=posture_sink,
                posture_snapshot=posture_snapshot,
            )
        return LDAPCredentials.for_kerberos_password(
            domain=domain,
            dc_ip=dc_address,
            username=user,
            password=password or "",
            kdc=auth_kdc,
            auth_domain=auth_domain,
            use_ldaps=use_ldaps,
            kerberos_target_hostname=kerberos_target_hostname,
            posture_sink=posture_sink,
            posture_snapshot=posture_snapshot,
        )
    if not user and not password:
        return LDAPCredentials.anonymous(
            domain=domain,
            dc_ip=dc_address,
            use_ldaps=use_ldaps,
            kerberos_target_hostname=kerberos_target_hostname,
            posture_sink=posture_sink,
            posture_snapshot=posture_snapshot,
        )
    return LDAPCredentials.for_password(
        domain=domain,
        dc_ip=dc_address,
        username=user,
        password=password or "",
        use_ldaps=use_ldaps,
        auth_domain=auth_domain,
        auth_kdc=auth_kdc,
        kerberos_target_hostname=kerberos_target_hostname,
        posture_sink=posture_sink,
        posture_snapshot=posture_snapshot,
    )


def _replace_dataclass(obj: Any, **changes: Any) -> Any:
    """Thin wrapper around ``dataclasses.replace`` for non-frozen configs."""
    import dataclasses as _dc

    return _dc.replace(obj, **changes)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


#: Attributes of the domain root the password / account policy is decoded from.
DOMAIN_POLICY_ATTRIBUTES: tuple[str, ...] = (
    "minPwdLength",
    "lockoutThreshold",
    "lockoutObservationWindow",
    "maxPwdAge",
    "pwdHistoryLength",
    "pwdProperties",
    "ms-DS-MachineAccountQuota",
    # Per-attribute replication metadata: the exact timestamp each
    # password-policy attribute was last modified (more precise than
    # whenChanged, which moves with any change to the domain object).
    "msDS-ReplAttributeMetaData",
)


def domain_policy_from_attrs(attrs: dict[str, list[Any]]) -> DomainPolicy:
    """Decode the domain root's policy attributes into a :class:`DomainPolicy`.

    The single decoder for the scan's collector and the recheck ``observe`` read
    (``services/recheck/observers.py``), so the two can never grade the same
    domain root differently.
    """
    repl_blobs = _values(attrs, "msDS-ReplAttributeMetaData")
    pwd_attrs = _parse_repl_attr_metadata(repl_blobs, _DDP_PWD_ATTRS)
    # Decode the ``pwdProperties`` bitmask: bit 0 (DOMAIN_PASSWORD_COMPLEX
    # = 0x1) controls whether the Default Domain Password Policy enforces
    # complexity ("must meet complexity requirements"). When the attribute
    # is unreadable / absent we record ``None`` so downstream consumers
    # can distinguish "not collected" from "explicitly disabled".
    pwd_props_raw = _int_attr(attrs, "pwdProperties")
    if pwd_props_raw is None:
        complexity_enabled: bool | None = None
        # ``pwdProperties`` unreadable — cannot prove reversible encryption
        # either way. ``None`` keeps "not collected" distinct from "disabled".
        reversible_encryption_enabled: bool | None = None
    else:
        complexity_enabled = bool(pwd_props_raw & 0x1)
        # Bit 0x10 = DOMAIN_PASSWORD_STORE_CLEARTEXT: the Default Domain
        # Password Policy stores passwords with reversible encryption
        # (recoverable to cleartext). CIS Microsoft Windows Server
        # Benchmark 1.1.7 requires this Disabled.
        reversible_encryption_enabled = bool(pwd_props_raw & 0x10)
    return DomainPolicy(
        min_pwd_length=_int_attr(attrs, "minPwdLength"),
        lockout_threshold=_int_attr(attrs, "lockoutThreshold"),
        lockout_window_minutes=_100ns_to_minutes(
            _int_attr(attrs, "lockoutObservationWindow")
        ),
        max_pwd_age_days=_100ns_to_days(_int_attr(attrs, "maxPwdAge")),
        pwd_history_length=_int_attr(attrs, "pwdHistoryLength"),
        machine_account_quota=_int_attr(attrs, "ms-DS-MachineAccountQuota"),
        complexity_enabled=complexity_enabled,
        reversible_encryption_enabled=reversible_encryption_enabled,
        pwd_attrs_when_changed=pwd_attrs,
        pwd_policy_last_changed=pwd_attrs[0][1] if pwd_attrs else None,
    )


#: Attributes a roasting-exposure read needs (Kerberoasting and AS-REP roasting).
ROASTING_ATTRIBUTES: tuple[str, ...] = (
    "sAMAccountName",
    "objectSid",
    "objectClass",
    "distinguishedName",
    "servicePrincipalName",
    "userAccountControl",
)


def roasting_exposure_from_attrs(attrs: dict[str, list[Any]]) -> dict[str, Any]:
    """Whether one account is exposed to Kerberoasting / AS-REP roasting.

    Same signals as the collector (``hasspn``, ``dontreqpreauth``, enabled) and
    the same predicates as every roastable listing
    (``adscan_core.kerberos_roasting``), so a recheck read and the scan agree.
    Returns ``sid`` (upper-case, ``""`` when absent), ``enabled`` (``None`` when
    ``userAccountControl`` is unreadable), ``kerberoastable`` and
    ``asrep_roastable``; a disabled account is exposed to neither.
    """
    from adscan_core.kerberos_roasting import (  # noqa: PLC0415
        AccountSignals,
        is_asrep_roastable,
        is_kerberoastable,
    )

    raw_sid = _first(attrs, "objectSid")
    sid = _decode_sid(raw_sid).upper() if raw_sid else ""
    uac = _int_attr(attrs, "userAccountControl")
    enabled = _uac_enabled(uac)
    signals = AccountSignals(
        object_classes=tuple(str(v) for v in _values(attrs, "objectClass")),
        distinguished_name=_first_str(attrs, "distinguishedName"),
    )
    active = enabled is True
    return {
        "sid": sid,
        "samaccountname": _first_str(attrs, "sAMAccountName"),
        "enabled": enabled,
        "kerberoastable": active
        and is_kerberoastable(signals, has_spn=_has_spn(_str_values(attrs, "servicePrincipalName"))),
        "asrep_roastable": active
        and is_asrep_roastable(signals, preauth_required=not _uac_dontreqpreauth(uac or 0)),
    }


#: What a per-account read of the password epoch needs from the directory.
PASSWORD_EPOCH_ATTRIBUTES: tuple[str, ...] = (
    "objectSid",
    "sAMAccountName",
    "userAccountControl",
    "msDS-KeyVersionNumber",
    "pwdLastSet",
)


def password_epoch_from_attrs(attrs: dict[str, list[Any]]) -> dict[str, Any]:
    """One account's password epoch, read the way the collection stamps it.

    Same attributes and the same reader (``credential_ledger.password_epoch``)
    as the User nodes of a scan, so a re-read and the scan agree on whether the
    password changed. Returns ``sid`` (upper-case, ``""`` when absent),
    ``samaccountname``, ``enabled`` (``None`` when ``userAccountControl`` is
    unreadable) and ``epoch`` (a ``PasswordEpoch``; unknown when neither the key
    version nor the password date was returned).
    """
    from adscan_core.credential_ledger import password_epoch  # noqa: PLC0415

    raw_sid = _first(attrs, "objectSid")
    kvno = _int_attr(attrs, "msDS-KeyVersionNumber")
    return {
        "sid": _decode_sid(raw_sid).upper() if raw_sid else "",
        "samaccountname": _first_str(attrs, "sAMAccountName"),
        "enabled": _uac_enabled(_int_attr(attrs, "userAccountControl")),
        "epoch": password_epoch(
            {
                "kvno": kvno if kvno is not None and kvno >= 0 else None,
                "pwdlastset": _int_attr(attrs, "pwdLastSet"),
            }
        ),
    }


def ldap_entry_attributes(entry: Any) -> dict[str, list[Any]]:
    """Public name of the collector's entry decoder (raw binary SID kept)."""
    return _attrs(entry)


def decode_object_sid(raw: Any) -> str:
    """Public name of the collector's ``objectSid`` decoder (``""`` when unreadable)."""
    return _decode_sid(raw) if raw else ""


def raw_attribute_bytes(entry: Any, attr: str) -> bytes | None:
    """Public name of the collector's raw (binary) attribute reader."""
    return _raw_bytes(entry, attr)


def parse_gmsa_membership_sd(sd_bytes: bytes, *, target_object_id: str) -> list[CollectorEdge]:
    """Public name of the collector's ``msDS-GroupMSAMembership`` parser (ReadGMSAPassword)."""
    return _parse_gmsa_membership_sd(sd_bytes, target_object_id=target_object_id)


def _attrs(entry: Any) -> dict[str, list[Any]]:
    raw = getattr(entry, "entry_raw_attributes", {}) or {}
    decoded = getattr(entry, "entry_attributes_as_dict", {}) or {}
    keys = set(raw) | set(decoded)
    result: dict[str, list[Any]] = {}
    _binary_keys = {"objectsid", "objectguid", "ntsecuritydescriptor", "sidhistory"}
    for key in keys:
        key_text = str(key)
        if key_text.casefold() in _binary_keys:
            values = raw.get(key)
        else:
            values = decoded.get(key)
        if values is None:
            values = raw.get(key, [])
        if not isinstance(values, (list, tuple, set)):
            values = [values]
        result[key_text] = [v for v in values if v is not None]
    return result


def _values(attrs: dict[str, list[Any]], name: str) -> list[Any]:
    for key, values in attrs.items():
        if key.casefold() == name.casefold():
            return [v for v in values if v is not None]
    return []


def _first(attrs: dict[str, list[Any]], name: str) -> Any:
    vals = _values(attrs, name)
    return vals[0] if vals else None


def _first_str(attrs: dict[str, list[Any]], name: str) -> str:
    val = _first(attrs, name)
    return str(val).strip() if val is not None else ""


def _100ns_to_days(raw: int | None) -> int | None:
    """Convert an AD duration attribute (100-ns intervals) to whole days.

    Mirrors ``password_policy_compliance.ad_duration_to_days`` but keeps the
    local "``0`` floors to ``None``" semantics the offline DomainPolicy / PSO
    models depend on (the canonical converter maps a sub-unit duration to
    ``None`` as well). TODO: unify once the collector models tolerate ``None``
    for zero-duration fields without changing audit output.

    The int64 minimum is what ``net accounts /maxpwage:unlimited`` writes for
    "passwords never expire". Converted arithmetically it becomes 10,675,199
    days — a figure no administrator set and no reader can act on — so it is
    recorded exactly like an absent value, giving every consumer one
    representation of never-expires.
    """
    if not raw:
        return None
    if raw <= AD_NEVER_EXPIRES_FILETIME + 1:
        return None
    return abs(raw) // (10_000_000 * 86_400)


def _100ns_to_minutes(raw: int | None) -> int | None:
    """Convert an AD duration attribute (100-ns intervals) to whole minutes."""
    if not raw:
        return None
    if raw <= AD_NEVER_EXPIRES_FILETIME + 1:
        return None
    return abs(raw) // (10_000_000 * 60)


def _int_attr(attrs: dict[str, list[Any]], name: str) -> int | None:
    val = _first(attrs, name)
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _decode_sid(raw: Any) -> str:
    """Decode a raw SID bytes or string into S-... format."""
    if isinstance(raw, bytes):
        try:
            from winacl.dtyp.sid import SID

            return str(SID.from_bytes(raw))
        except Exception:
            return raw.hex()
    return str(raw).strip() if raw else ""


def _decode_guid(raw: Any) -> str:
    if isinstance(raw, bytes):
        try:
            return str(uuid.UUID(bytes_le=raw))
        except (TypeError, ValueError):
            return raw.hex()
    return str(raw).strip() if raw else ""


def _raw_bytes(entry: Any, attr: str) -> bytes | None:
    raw = getattr(entry, "entry_raw_attributes", {}) or {}
    for key, values in raw.items():
        if str(key).casefold() == attr.casefold():
            return values[0] if values else None
    return None


def _parse_allowed_to_act_sd(
    sd_bytes: bytes,
    *,
    target_object_id: str,
) -> list[CollectorEdge]:
    """Parse RBCD ``msDS-AllowedToAct...`` SD bytes into ``AllowedToAct`` edges."""
    return _parse_trustee_sd_edges(
        sd_bytes,
        target_object_id=target_object_id,
        relation="AllowedToAct",
        method="msDS-AllowedToActOnBehalfOfOtherIdentity",
        notes={"delegation_type": "resource_based_constrained"},
    )


def _parse_gmsa_membership_sd(
    sd_bytes: bytes,
    *,
    target_object_id: str,
) -> list[CollectorEdge]:
    """Parse gMSA ``msDS-GroupMSAMembership`` SD bytes into read edges."""
    return _parse_trustee_sd_edges(
        sd_bytes,
        target_object_id=target_object_id,
        relation="ReadGMSAPassword",
        method="msDS-GroupMSAMembership",
        notes={"credential_type": "gmsa"},
    )


def _parse_trustee_sd_edges(
    sd_bytes: bytes,
    *,
    target_object_id: str,
    relation: str,
    method: str,
    notes: dict[str, Any],
) -> list[CollectorEdge]:
    """Parse an SD whose DACL trustees grant a relation to the target object."""
    if not sd_bytes or not target_object_id:
        return []
    try:
        from winacl.dtyp.security_descriptor import SECURITY_DESCRIPTOR  # type: ignore
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(f"[ldap-collector] winacl unavailable for {method}: {exc}")
        return []

    try:
        sd = SECURITY_DESCRIPTOR.from_bytes(sd_bytes)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[ldap-collector] Failed to parse {method} SD: {exc}")
        return []
    return _trustee_edges_from_descriptor(
        sd,
        target_object_id=target_object_id,
        relation=relation,
        method=method,
        notes=notes,
    )


def _allowed_to_act_edges_from_descriptor(
    sd: Any,
    *,
    target_object_id: str,
) -> list[CollectorEdge]:
    """Build ``AllowedToAct`` edges from a parsed RBCD security descriptor."""
    return _trustee_edges_from_descriptor(
        sd,
        target_object_id=target_object_id,
        relation="AllowedToAct",
        method="msDS-AllowedToActOnBehalfOfOtherIdentity",
        notes={"delegation_type": "resource_based_constrained"},
    )


def _trustee_edges_from_descriptor(
    sd: Any,
    *,
    target_object_id: str,
    relation: str,
    method: str,
    notes: dict[str, Any],
) -> list[CollectorEdge]:
    """Build collector edges from trustees in a parsed security descriptor."""
    dacl = getattr(sd, "Dacl", None)
    if not dacl:
        return []

    edges: list[CollectorEdge] = []
    seen: set[tuple[str, str]] = set()
    for ace in getattr(dacl, "aces", []) or []:
        trustee = _ace_trustee_sid(ace)
        if not trustee or trustee == target_object_id:
            continue
        key = (trustee, target_object_id)
        if key in seen:
            continue
        seen.add(key)
        edges.append(
            CollectorEdge(
                source_object_id=trustee,
                target_object_id=target_object_id,
                relation=relation,
                source="ldap",
                method=method,
                notes=notes,
            )
        )
    return edges


def _ace_trustee_sid(ace: Any) -> str:
    """Extract an ACE trustee SID from winacl ACE variants."""
    for attr_path in (
        ("Sid",),
        ("sid",),
        ("Ace", "Sid"),
        ("Ace", "sid"),
        ("ace", "Sid"),
        ("ace", "sid"),
    ):
        current = ace
        for attr in attr_path:
            current = getattr(current, attr, None)
            if current is None:
                break
        if current is not None:
            value = str(current).strip().upper()
            if value:
                return value
    return ""


def _is_tier_zero_group_sid(
    sid: str,
    *,
    name: str | None = None,
    distinguished_name: str | None = None,
) -> bool:
    return is_tier_zero_group_sid(
        sid,
        name=name,
        distinguished_name=distinguished_name,
    )


def _is_tier_zero_user_sid(sid: str) -> bool:
    return is_tier_zero_user_sid(sid)


def _str_values(attrs: dict[str, list[Any]], name: str) -> list[str]:
    return [str(v).strip() for v in _values(attrs, name) if str(v).strip()]


def _parse_enc_types(
    attrs: dict[str, list[Any]],
) -> tuple[int | None, bool | None]:
    """Parse msDS-SupportedEncryptionTypes into (enc_types, rc4_only).

    rc4_only is True when AES bits (0x38 = AES128|AES256|AES256-SK) are absent
    AND enc_types is explicitly non-zero. enc_types==0 means 'use OS default'
    which varies by forest functional level — treated as unknown (None).
    Returns (None, None) when the attribute is absent.
    """
    enc_types = _int_attr(attrs, "msDS-SupportedEncryptionTypes")
    if enc_types is None or enc_types == 0:
        return enc_types, None  # absent or default — cannot determine RC4-only
    rc4_only = (enc_types & 0x38) == 0  # no AES bits set
    return enc_types, rc4_only


def _set_if_nonempty(d: dict[str, Any], key: str, value: str) -> None:
    if value:
        d[key] = value


def _is_gmsa_account(attrs: dict[str, list[Any]], classes: set[str]) -> bool:
    """Return True when an LDAP entry is a group managed service account."""
    if "msds-groupmanagedserviceaccount" in classes:
        return True
    return bool(_values(attrs, "msDS-GroupMSAMembership"))


def _account_common_properties(
    attrs: dict[str, list[Any]],
    *,
    include_user_flags: bool,
    uac: int | None,
) -> dict[str, Any]:
    """Build shared User/gMSA account properties without changing node kind."""
    spns = _str_values(attrs, "servicePrincipalName")
    pwdlastset = _int_attr(attrs, "pwdLastSet")
    enc_types, rc4_only = _parse_enc_types(attrs)
    shadow_cred_keys = [
        k for k in _str_values(attrs, "msDS-KeyCredentialLink") if k.strip()
    ]
    props: dict[str, Any] = {
        "serviceprincipalnames": spns,
        "hasspn": _has_spn(spns),
        "pwdlastset": pwdlastset,
        "whencreated": _first_str(attrs, "whenCreated") or None,
        "allowedtodelegate": _str_values(attrs, "msDS-AllowedToDelegateTo"),
    }
    if include_user_flags:
        props.update(
            {
                "admincount": bool(_int_attr(attrs, "adminCount")),
                "pwdneverexpires": bool(uac and (uac & _UAC_PWD_NEVER_EXPIRES)),
                "passwordnotreqd": bool(uac and (uac & _UAC_PWD_NOT_REQ)),
                "dontreqpreauth": _uac_dontreqpreauth(uac or 0),
                "hasunconstrainedauth": bool(
                    uac and (uac & _UAC_TRUSTED_FOR_DELEGATION)
                ),
                "hastrustedtoauth": bool(
                    uac and (uac & _UAC_TRUSTED_TO_AUTH)
                ),
                "lastlogon": _int_attr(attrs, "lastLogonTimestamp")
                or _int_attr(attrs, "lastLogon"),
                "haslaps": _first(attrs, "ms-Mcs-AdmPwdExpirationTime") is not None,
            }
        )
        resultant_pso = _first_str(attrs, "msDS-ResultantPSO")
        if resultant_pso:
            props["resultantpso"] = resultant_pso
    kvno = _int_attr(attrs, "msDS-KeyVersionNumber")
    if kvno is not None and kvno >= 0:
        props["kvno"] = kvno
    if enc_types is not None:
        props["enc_types"] = enc_types
    if rc4_only:
        props["rc4_only"] = True
    if shadow_cred_keys:
        props["shadow_cred_count"] = len(shadow_cred_keys)
    _set_if_nonempty(props, "description", _first_str(attrs, "description"))
    return props


# ---------------------------------------------------------------------------
# Entry → CollectorNode
# ---------------------------------------------------------------------------


_GPO_GUID_RE = re.compile(r"^\{?([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}?$")
#: Hex digits of the policy GUID a GPO label shows after its display name.
_GPO_SHORT_GUID_LEN = 8


def _gpo_policy_guid(cn: str) -> str:
    """The policy GUID of a GPO (its ``{GUID}`` CN, upper case, no braces), or ``""``.

    This is the GUID GPMC shows as "Unique ID", the SYSVOL folder name and what
    ``Get-GPO -Guid`` takes; it is not the object's ``objectGUID``.
    """
    match = _GPO_GUID_RE.match(str(cn or "").strip())
    return match.group(1).upper() if match else ""


def _gpo_label(display_name: str, policy_guid: str, *, full: bool = False) -> str:
    """``<display name> (<first 8 of the policy GUID>)``, or ``""`` without a display name.

    A display name is not unique, so the label always carries part of the GUID;
    :func:`_disambiguate_gpo_labels` widens it to the full GUID when two GPOs of a
    domain would still share one label. The display name keeps the case the
    directory stores (a GPO is named by a person, never shouted).
    """
    name = str(display_name or "").strip()
    if not name:
        return ""
    if not policy_guid:
        return name
    suffix = policy_guid if full else policy_guid[:_GPO_SHORT_GUID_LEN]
    return f"{name} ({suffix})"


def _disambiguate_gpo_labels(result: CollectionResult) -> None:
    """Give the full policy GUID to GPOs of one domain that would share a label.

    The attack graph resolves a node by its label, so two GPOs named alike with
    the same GUID prefix must not collide.
    """
    by_label: dict[str, list[CollectorNode]] = {}
    for node in result.nodes.values():
        if node.kind == "GPO" and node.properties.get("displayname"):
            by_label.setdefault(node.name.casefold(), []).append(node)
    for nodes in by_label.values():
        if len(nodes) < 2:
            continue
        for node in nodes:
            full = _gpo_label(
                str(node.properties.get("displayname") or ""),
                str(node.properties.get("gpo_guid") or ""),
                full=True,
            )
            result.nodes[node.object_id.upper()] = dataclasses.replace(node, name=full)


def _entry_to_node(entry: Any, domain: str) -> CollectorNode | None:
    attrs = _attrs(entry)
    classes = {str(v).lower() for v in _values(attrs, "objectClass")}

    raw_sid = _first(attrs, "objectSid")
    sid = _decode_sid(raw_sid).upper() if raw_sid else ""

    raw_guid = _first(attrs, "objectGUID")
    guid = _decode_guid(raw_guid).upper() if raw_guid else ""

    dn = _first_str(attrs, "distinguishedName")
    sam = _first_str(attrs, "sAMAccountName")
    raw_name = _first_str(attrs, "name") or sam or dn
    uac = _int_attr(attrs, "userAccountControl")
    primary_group_id = _int_attr(attrs, "primaryGroupID")
    enabled = _uac_enabled(uac)

    if _is_gmsa_account(attrs, classes):
        if not sid:
            return None
        name = f"{(sam or raw_name).upper()}@{domain.upper()}"
        props = _account_common_properties(attrs, include_user_flags=True, uac=uac)
        props.update(
            {
                "account_type": "gmsa",
                "is_gmsa": True,
                "is_smb_host": False,
                "primarygroupid": primary_group_id,
            }
        )
        return CollectorNode(
            object_id=sid,
            kind="User",
            name=name,
            domain=domain,
            samaccountname=sam,
            distinguished_name=dn,
            enabled=enabled,
            highvalue=_is_tier_zero_user_sid(sid),
            properties=props,
        )

    if "computer" in classes:
        dns_name = _first_str(attrs, "dNSHostName")
        short = sam.rstrip("$") if sam else raw_name
        name = (dns_name or f"{short}.{domain}").upper()
        spns = _str_values(attrs, "servicePrincipalName")
        pwdlastset = _int_attr(attrs, "pwdLastSet")
        enc_types, rc4_only = _parse_enc_types(attrs)
        shadow_cred_keys = [
            k for k in _str_values(attrs, "msDS-KeyCredentialLink") if k.strip()
        ]
        shadow_cred_count = len(shadow_cred_keys)
        enc_props: dict[str, Any] = {}
        _set_if_nonempty(enc_props, "os", _first_str(attrs, "operatingSystem"))
        _set_if_nonempty(
            enc_props, "os_version", _first_str(attrs, "operatingSystemVersion")
        )
        if enc_types is not None:
            enc_props["enc_types"] = enc_types
        if rc4_only:
            enc_props["rc4_only"] = True
        if shadow_cred_count > 0:
            enc_props["shadow_cred_count"] = shadow_cred_count
        cred_props: dict[str, Any] = {}
        _set_if_nonempty(cred_props, "description", _first_str(attrs, "description"))
        return CollectorNode(
            object_id=sid,
            kind="Computer",
            name=name,
            domain=domain,
            samaccountname=sam,
            distinguished_name=dn,
            enabled=enabled,
            highvalue=_is_rodc_by_primary_group(primary_group_id),
            properties={
                "dnshostname": dns_name or None,
                "primarygroupid": primary_group_id,
                "serviceprincipalnames": spns,
                "allowedtodelegate": _str_values(attrs, "msDS-AllowedToDelegateTo"),
                "hasspn": _has_spn(spns),
                "pwdlastset": pwdlastset,
                # lastLogonTimestamp is the RELIABLE staleness/activity signal for
                # a computer — independent of password rotation. pwdLastSet is NOT
                # a valid staleness proxy: legacy / pre-Win2000-compat / manual-
                # password machines (the Timeroast targets) keep an old pwdLastSet
                # while still actively logging on, so they would false-positive.
                # The User builder already maps this; the Computer builder omitted
                # it (computers came back 0/86 → stale-computer detection blind).
                "lastlogon": _int_attr(attrs, "lastLogonTimestamp")
                or _int_attr(attrs, "lastLogon"),
                "whencreated": _first_str(attrs, "whenCreated") or None,
                "unconstraineddelegation": bool(
                    uac and (uac & _UAC_TRUSTED_FOR_DELEGATION)
                ),
                "hastrustedtoauth": bool(
                    uac and (uac & _UAC_TRUSTED_TO_AUTH)
                ),
                **cred_props,
                **enc_props,
            },
        )

    if "group" in classes:
        name = f"{raw_name.upper()}@{domain.upper()}"
        cred_props = {}
        _set_if_nonempty(cred_props, "description", _first_str(attrs, "description"))
        return CollectorNode(
            object_id=sid,
            kind="Group",
            name=name,
            domain=domain,
            samaccountname=sam,
            distinguished_name=dn,
            highvalue=_is_tier_zero_group_sid(
                sid,
                name=raw_name,
                distinguished_name=dn,
            ),
            properties={
                **cred_props,
            },
        )

    if "user" in classes or "person" in classes:
        if not sid:
            return None
        name = f"{(sam or raw_name).upper()}@{domain.upper()}"
        props = _account_common_properties(attrs, include_user_flags=True, uac=uac)
        props["primarygroupid"] = primary_group_id
        _set_if_nonempty(
            props, "unix_user_password", _first_str(attrs, "unixUserPassword")
        )
        _set_if_nonempty(props, "user_password", _first_str(attrs, "userPassword"))
        _set_if_nonempty(props, "info_field", _first_str(attrs, "info"))
        props.update(_user_context_properties(attrs))
        return CollectorNode(
            object_id=sid,
            kind="User",
            name=name,
            domain=domain,
            samaccountname=sam,
            distinguished_name=dn,
            enabled=enabled,
            highvalue=_is_tier_zero_user_sid(sid),
            properties=props,
        )

    if "grouppolicycontainer" in classes:
        policy_guid = _gpo_policy_guid(raw_name)
        display_name = _first_str(attrs, "displayName")
        gpo_props: dict[str, Any] = {}
        _set_if_nonempty(gpo_props, "gpo_guid", policy_guid)
        _set_if_nonempty(gpo_props, "displayname", display_name)
        gpo_flags = _int_attr(attrs, "flags")
        if gpo_flags is not None:
            gpo_props["gpo_flags"] = gpo_flags
        if _first_str(attrs, "gPCWQLFilter"):
            gpo_props["gpo_wmi_filter"] = True
        return CollectorNode(
            object_id=guid,
            kind="GPO",
            name=_gpo_label(display_name, policy_guid) or raw_name.upper(),
            domain=domain,
            distinguished_name=dn,
            properties=gpo_props,
        )

    if "organizationalunit" in classes:
        ou_props: dict[str, Any] = {}
        _set_gpoptions(ou_props, attrs)
        return CollectorNode(
            object_id=guid,
            kind="OU",
            name=raw_name.upper(),
            domain=domain,
            distinguished_name=dn,
            properties=ou_props,
        )

    if "container" in classes and guid:
        cont_props: dict[str, Any] = {}
        _set_gpoptions(cont_props, attrs)
        return CollectorNode(
            object_id=guid,
            kind="Container",
            name=raw_name.upper(),
            domain=domain,
            distinguished_name=dn,
            properties=cont_props,
        )

    return None


def _gpo_link_notes(options: int, position: int | None = None) -> dict[str, Any]:
    notes: dict[str, Any] = {"link_options": int(options)}
    if position is not None:
        # The entry's place in the SOM's gPLink value: MS-GPOL 2.2.2 makes it
        # the link order, which decides which of two GPOs linked to the same
        # container wins a setting (gpo_reach_model.gpo_application_order).
        notes["link_position"] = int(position)
    if int(options) & _GPO_LINK_DISABLED:
        notes["link_disabled"] = True
    return notes


#: Bit 0 of ``gPOptions`` (MS-GPOL 2.2.4): block policy inheritance at this SOM.
_GPO_BLOCK_INHERITANCE = 0x1


def _set_gpoptions(props: dict[str, Any], attrs: Any) -> None:
    """Store a container's ``gPOptions`` integer on its node properties, if present.

    The reach derivation reads ``gpoptions`` to decide block inheritance; an
    absent value stays absent (never assumed to be 0), so an uncollected SOM
    leaves the reach ``inheritance_confirmed=False`` rather than "inherits".
    """
    value = _int_attr(attrs, "gPOptions")
    if value is not None:
        props["gpoptions"] = value


def _domain_node_properties(sid: str, attrs: Any) -> dict[str, Any]:
    props: dict[str, Any] = {"domainsid": sid}
    _set_gpoptions(props, attrs)
    return props


def gpo_policy_guid_to_node_id(result: CollectionResult) -> dict[str, str]:
    """Map each GPO's policy GUID (upper, no braces) to its collected node id.

    A ``GPLink`` edge names its GPO by the policy GUID it reads from ``gPLink``
    (the ``{GUID}`` CN, the SYSVOL folder name), and ``stamp_gpo_effect`` and
    ``inventory/gpo_links.json`` keep that key. A GPO node is keyed by its
    ``objectGUID``, which differs. This is the ONE translation between the two:
    the graph build indexes each policy GUID as an alias of its GPO node with
    it, so a GPLink edge resolves to its GPO instead of dropping as an
    unresolved source.
    """
    index: dict[str, str] = {}
    for node in result.nodes.values():
        if str(node.kind) != "GPO":
            continue
        policy_guid = str(node.properties.get("gpo_guid") or "").strip("{}").upper()
        if policy_guid:
            index[policy_guid] = str(node.object_id).upper()
    return index


#: Where a GPO node records whether it applies to anyone (``applies``) and the
#: link counts behind the verdict. Read by the attack-path skip rule: control
#: over a GPO that applies to nobody is no attack step, it is a latent finding.
GPO_EFFECT_KEY = "gpo_effect"


def stamp_gpo_effect(result: CollectionResult, *, links_complete: bool) -> int:
    """Decide, per GPO, whether editing it would affect any object. Pure.

    A GPO applies when it has an ENABLED link to the domain, to a site, or to an
    OU whose subtree holds at least one user or computer. Anything the
    collection cannot place counts as applying: an unknown link target, a
    domain whose users and computers were not read, a site read that did not
    complete (``links_complete=False``), or no link read at all. Only a GPO
    observed to apply to nobody is stamped ``applies: False``. Returns the
    number of GPOs stamped that way.
    """
    gpos = [n for n in result.nodes.values() if str(n.kind) == "GPO"]
    if not gpos:
        return 0
    links = [e for e in result.edges if e.relation == "GPLink"]
    principal_dns = [
        str(n.distinguished_name or "").casefold()
        for n in result.nodes.values()
        if str(n.kind) in {"User", "Computer"} and n.distinguished_name
    ]
    decidable = bool(links_complete and links and principal_dns)

    def _link_applies(edge: CollectorEdge) -> bool:
        target_id = str(edge.target_object_id or "").upper()
        if (edge.notes or {}).get("som_kind") == "site":
            return True
        if target_id.startswith("S-1-5-21-"):
            return True  # the domain itself
        target = result.nodes.get(target_id)
        if target is None or str(target.kind) not in {"OU", "Container"}:
            return True
        suffix = "," + str(target.distinguished_name or "").casefold()
        if suffix == ",":
            return True
        return any(dn.endswith(suffix) for dn in principal_dns)

    by_policy: dict[str, list[CollectorEdge]] = {}
    for edge in links:
        by_policy.setdefault(str(edge.source_object_id or "").upper(), []).append(edge)
    latent = 0
    for gpo in gpos:
        policy = str(gpo.properties.get("gpo_guid") or "").strip("{}").upper()
        gpo_links = by_policy.get(policy, [])
        enabled = [e for e in gpo_links if not (e.notes or {}).get("link_disabled")]
        effective = [e for e in enabled if _link_applies(e)]
        applies = bool(effective) or not decidable
        gpo.properties[GPO_EFFECT_KEY] = {
            "links": len(gpo_links),
            "enabled_links": len(enabled),
            "effective_links": len(effective),
            "applies": applies,
        }
        if not applies:
            latent += 1
    return latent


def _deleted_entry_to_node(entry: Any, domain: str) -> CollectorNode | None:
    """Build a User node for a tombstoned (deleted) account.

    The object's SID is preserved across deletion (AD Recycle Bin), so this node
    keys on the SAME object_id it will have once restored — its ACL edges (parsed
    from the tombstone's nTSecurityDescriptor) therefore land on the right
    principal. The node carries ``tombstoned``/``deleted_dn``/``restore_dn`` so the
    execution layer reanimates it before running the technique the right allows.
    """
    attrs = _attrs(entry)
    raw_sid = _first(attrs, "objectSid")
    sid = _decode_sid(raw_sid).upper() if raw_sid else ""
    if not sid:
        return None

    deleted_dn = _first_str(attrs, "distinguishedName")
    sam = _first_str(attrs, "sAMAccountName")
    last_known_rdn = _first_str(attrs, "msDS-LastKnownRDN")
    last_known_parent = _first_str(attrs, "lastKnownParent")
    uac = _int_attr(attrs, "userAccountControl")
    display = sam or last_known_rdn or "DELETED"
    name = f"{display.upper()}@{domain.upper()}"
    restore_dn = (
        f"CN={last_known_rdn},{last_known_parent}"
        if last_known_rdn and last_known_parent
        else ""
    )

    props = _account_common_properties(attrs, include_user_flags=True, uac=uac)
    props["primarygroupid"] = _int_attr(attrs, "primaryGroupID")
    props["tombstoned"] = True
    props["deleted_dn"] = deleted_dn
    if restore_dn:
        props["restore_dn"] = restore_dn
    if last_known_rdn:
        props["last_known_rdn"] = last_known_rdn

    return CollectorNode(
        object_id=sid,
        kind="User",
        name=name,
        domain=domain,
        samaccountname=sam,
        distinguished_name=deleted_dn,
        enabled=_uac_enabled(uac),
        highvalue=_is_tier_zero_user_sid(sid),
        properties=props,
    )


# ---------------------------------------------------------------------------
# Collector class
# ---------------------------------------------------------------------------


class ADscanLDAPCollector:
    """Single-pass LDAP collector for BloodHound-style graph data.

    The collector is the single source of truth for **all** LDAP enumeration
    in ADscan — both authenticated and anonymous. Pass:

    * ``credentials=LDAPCredentials.for_password(...)`` (or any other factory)
      and ``scope=LDAPCollectionScope.full_authenticated()`` for the canonical
      authenticated path, or
    * ``credentials=LDAPCredentials.anonymous(...)`` and
      ``scope=LDAPCollectionScope.narrow_unauth()`` for the unauthenticated
      sweep used by ``unauth_enrichment_service``.

    Every collection phase has its own try/except → telemetry → debug log
    skip-on-fail behaviour, so a denied ACL read or a missing ADCS
    configuration never aborts the whole sweep.

    The legacy 11-kwarg signature (``domain=``, ``dc_address=``, ``username=``,
    …) is preserved for backward compatibility and translates internally to
    the new ``credentials`` + ``scope`` shape.
    """

    def __init__(self) -> None:
        # Set per-call so phase helpers can consult scope without changing
        # their signatures. None outside an active collect() call.
        self._active_scope: LDAPCollectionScope | None = None
        # Diagnostic breadcrumb: which sub-collection is in flight (sizes/counts
        # only). Set per-phase in the connection-scoped block; None when idle.
        self._active_phase: str | None = None
        # The pentest shell, when the caller (the CLI/web scan orchestrator)
        # supplies one. Threaded into ADCS collection so the reachable-IP SSOT
        # can recover a CA host's IP from the workspace inventory when the DC's
        # DNS cannot resolve its FQDN. None (lab scripts / tests) leaves ADCS
        # collection targeting the FQDN — byte-for-byte the pre-fix behaviour.
        self._shell: Any = None
        # Set per-call: hand CAs whose registry probe found no CA-host
        # administrator back on the result instead of recording them, so the
        # collection orchestrator can re-run them once roles resolve.
        self._defer_ca_registry_rerun = False

    def collect(
        self,
        *,
        # New canonical signature -------------------------------------------
        credentials: LDAPCredentials | None = None,
        scope: LDAPCollectionScope | None = None,
        # Legacy kwargs (deprecated — kept for backward compatibility) -----
        domain: str | None = None,
        dc_address: str | None = None,
        username: str | None = None,
        password: str | None = None,
        use_kerberos: bool | None = None,
        use_ldaps: bool = True,
        kerberos_target_hostname: str | None = None,
        auth_domain: str | None = None,
        auth_kdc: str | None = None,
        aes_key: str | None = None,
        ccache_path: str | None = None,
        collection_scope: str = COLLECTION_SCOPE_DOMAIN_COMPROMISE,
        posture_sink: Optional["PostureSink"] = None,
        posture_snapshot: Optional["DomainPosture"] = None,
        shell: Any = None,
        defer_ca_registry_rerun: bool = False,
    ) -> CollectionResult:
        """Collect all AD objects for the domain and return a CollectionResult.

        Either provide ``credentials`` (preferred) or the legacy kwargs.
        ``scope`` defaults to :meth:`LDAPCollectionScope.full_authenticated`
        when omitted — every phase enabled, no caps.

        ``shell`` (the CLI/web scan orchestrator's pentest shell, optional)
        enables the ADCS CA-host reachable-IP recovery: when the DC's DNS cannot
        resolve a member CA's FQDN, the reachable-IP SSOT recovers its IP from
        the workspace inventory. None (lab scripts / tests) is unchanged.

        ``defer_ca_registry_rerun`` (the collection orchestrator) returns the AD
        CS CAs whose registry probe found no CA-host administrator on
        ``CollectionResult.adcs_registry_pending`` instead of recording them as
        not assessed; the caller MUST then finish them
        (``adcs.ca_registry_rerun.rerun_pending_ca_registry_probes``).
        """
        if credentials is None:
            # Legacy path — translate the flat kwargs into a credentials
            # object via the appropriate factory. ``use_kerberos`` is the
            # discriminator: True → kerberos_*, False → password / hash.
            if not domain or not dc_address:
                raise ValueError(
                    "ADscanLDAPCollector.collect: pass either ``credentials`` "
                    "or both ``domain`` and ``dc_address``."
                )
            credentials = _legacy_kwargs_to_credentials(
                domain=domain,
                dc_address=dc_address,
                username=username,
                password=password,
                use_kerberos=bool(use_kerberos),
                use_ldaps=use_ldaps,
                kerberos_target_hostname=kerberos_target_hostname,
                auth_domain=auth_domain,
                auth_kdc=auth_kdc,
                aes_key=aes_key,
                ccache_path=ccache_path,
                posture_sink=posture_sink,
                posture_snapshot=posture_snapshot,
            )
        elif posture_sink is not None and credentials.posture_sink is None:
            # Caller passed both ``credentials`` AND ``posture_sink``: respect
            # the explicit sink by rebuilding the credentials with it. The
            # frozen dataclass forces this dance, but it stays cheap.
            import dataclasses as _dc

            credentials = _dc.replace(credentials, posture_sink=posture_sink)
        if posture_snapshot is not None and credentials.posture_snapshot is None:
            # Same dance for ``posture_snapshot``: honour the caller-provided
            # snapshot when ``credentials`` did not carry one.
            import dataclasses as _dc

            credentials = _dc.replace(credentials, posture_snapshot=posture_snapshot)
        if scope is None:
            scope = LDAPCollectionScope.full_authenticated()

        # Stash the shell for the duration of this call so the ADCS phase can
        # reach the reachable-IP SSOT without widening every phase signature.
        self._shell = shell
        self._defer_ca_registry_rerun = bool(defer_ca_registry_rerun)
        try:
            return self._collect_with(
                credentials=credentials,
                scope=scope,
                collection_scope_label=collection_scope,
            )
        finally:
            self._shell = None
            self._defer_ca_registry_rerun = False

    def _collect_with(
        self,
        *,
        credentials: LDAPCredentials,
        scope: LDAPCollectionScope,
        collection_scope_label: str,
    ) -> CollectionResult:
        """Internal core — runs the seven phases gated by ``scope``."""
        config = credentials.to_transport_config(paged_size=scope.paged_size)
        # Normalise username (DOMAIN\user → user, user@dom → user) the same
        # way the legacy path did.
        if config.username:
            config = _replace_dataclass(config, username=_account_name(config.username))

        result = CollectionResult(
            domain=credentials.domain, collection_scope=collection_scope_label
        )
        print_info_debug(
            "[ldap-collector] starting "
            f"domain={mark_sensitive(credentials.domain, 'domain')} "
            f"dc={mark_sensitive(credentials.dc_ip, 'hostname')} "
            f"anon={credentials.is_anonymous} "
            f"acls={scope.acls} memberships={scope.group_memberships}"
        )
        self._active_scope = scope
        # Diagnostic breadcrumb (bracket-free). Records which sub-collection is
        # in flight so any 'Connection closed!' caught below (or in a per-phase
        # handler) can report the exact phase that died over the sealed channel.
        self._active_phase = None
        sealing_mechanism: object | None = None
        try:
            with ADscanLDAPConnection(config) as conn:
                acl_parser = ACLParser(domain=credentials.domain, connection=conn)
                if scope.domain_node:
                    self._active_phase = "domain_node"
                    self._collect_domain_node(conn, config, result, acl_parser)
                if scope.domain_policy:
                    self._active_phase = "domain_policy"
                    self._collect_domain_policy(conn, config, result)
                    self._collect_psos(conn, config, result)
                if scope.collects_objects:
                    self._active_phase = "objects_acls"
                    self._collect_objects(conn, config, result, acl_parser)
                    # Tombstoned (AD Recycle Bin) accounts: a deleted object with a
                    # writable ACE is a restore→foothold path neither this collector
                    # (it filters live objects) nor BloodHound surfaces. Reuses the
                    # SAME ACL parsing so a writable tombstone yields its real
                    # GenericWrite/GenericAll edge, with the node flagged tombstoned —
                    # the execution layer then restores it first (mirrors enable-first).
                    if scope.acls:
                        self._active_phase = "deleted_objects_acls"
                        self._collect_deleted_objects(conn, config, result, acl_parser)
                if scope.group_memberships:
                    self._active_phase = "group_memberships"
                    self._collect_group_memberships(conn, config, result)
                if scope.gpo_links:
                    self._active_phase = "gpo_links"
                    self._collect_gpo_links(conn, config, result)
                if scope.trusts:
                    self._active_phase = "trusts"
                    self._collect_trusts(conn, config, result)
                if scope.adcs:
                    self._active_phase = "adcs"
                    _adcs_t = time.monotonic()
                    self._collect_adcs(conn, credentials.domain, acl_parser, result)
                    result.adcs_elapsed = time.monotonic() - _adcs_t
                # Adopt the ACL enumeration census BEFORE the parser goes out of
                # scope. One parser instance served every phase above, so these
                # counters are the whole run's "how many security descriptors
                # did we actually read" denominator, which is what lets the
                # delegated-rights positive control be an observation with a
                # count rather than an absence of findings.
                result.security_descriptors_parsed = (
                    acl_parser.security_descriptors_parsed
                )
                result.access_control_entries_examined = (
                    acl_parser.access_control_entries_examined
                )
                result.security_descriptors_without_dacl = (
                    acl_parser.security_descriptors_without_dacl
                )
                # Capture which confidentiality mechanism sealed the channel
                # BEFORE __exit__ resets it to None. Consumed by the operator
                # cleartext advisory (C.b) below.
                sealing_mechanism = conn.mechanism
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            from adscan_internal.services.auth_error_classification import (
                is_transport_loss_error,
                is_unreachable_foreign_realm_error,
            )

            # The connection-scoped block aborted: the stage in flight and every
            # stage after it never ran. Never a complete collection.
            result.record_stage_failure(
                self._active_phase or "connect",
                REASON_TRANSPORT_LOST if is_transport_loss_error(exc) else REASON_ABORTED,
                type(exc).__name__,
            )

            # A foreign/trust realm we cannot authenticate to (cross-forest
            # AES-only KDC, no shared trust key) is not a collector bug — it is
            # an out-of-reach domain. Surface ONE clean operator line (the
            # transport already collapsed the raw asn1/Kerberos traceback into a
            # typed ForeignRealmUnreachableError); everything else stays a debug
            # log so a default run is not noisy.
            if is_unreachable_foreign_realm_error(exc):
                print_warning(
                    "Skipped "
                    f"{mark_sensitive(credentials.domain, 'domain')}: not reachable "
                    "with the current credential (cross-realm Kerberos auth "
                    "unavailable)."
                )
            else:
                # Diagnostic (bracket-free). When the whole connection-scoped
                # block aborts, report which phase was in flight and the sealing
                # mechanism so a 'Connection closed!' here is attributable to the
                # sealed ACL/security-descriptor read rather than something else.
                print_info_debug(
                    "ldap-collector-seal: connection-scoped collection aborted "
                    f"phase={self._active_phase} "
                    f"sealing_mechanism={sealing_mechanism} "
                    f"nodes_so_far={len(result.nodes)} "
                    f"edges_so_far={len(result.edges)} "
                    f"error_type={type(exc).__name__}"
                )
                print_warning_debug(f"[ldap-collector] collection failed: {exc}")
        finally:
            self._active_scope = None
            self._active_phase = None
        # An authenticated object pass that returned no user at all was cut
        # short: every readable domain holds at least its built-in accounts.
        if (
            scope.users
            and not credentials.is_anonymous
            and not result.stage_failures
            and not any(node.kind == "User" for node in result.nodes.values())
        ):
            result.record_stage_failure("objects_acls", REASON_NO_OBJECTS)
        self._maybe_advise_cleartext(credentials, config, sealing_mechanism)
        print_info_debug(
            "[ldap-collector] done "
            f"domain={mark_sensitive(credentials.domain, 'domain')} "
            f"nodes={len(result.nodes)} edges={len(result.edges)}"
        )
        return result

    @staticmethod
    def _maybe_advise_cleartext(
        credentials: LDAPCredentials,
        config: ADscanLDAPConfig,
        mechanism: object | None,
    ) -> None:
        """Surface the operator cleartext advisory for an authenticated enum read.

        Operator-only (C.b): when an AUTHENTICATED directory enumeration actually
        proceeded over a CLEARTEXT channel, the operator should know their traffic
        travelled in the clear and how to unblock a confidential channel. This is
        situational CLI output and NEVER records a technical finding.

        Gated so it never spams or fires on benign cases:

          * Only when the channel ended up CLEARTEXT.
          * Never for anonymous binds — cleartext is the expected, benign outcome
            there (anonymous rootDSE / unauth sweeps), not an operator concern.
          * Never for failure-eliciting probe contexts (``disable_self_heal``),
            which intentionally accept cleartext.
          * At most once per ``(domain, "ldap_enumeration")`` per run.
        """
        try:
            from adscan_internal.services.ldap_transport_service import (
                ConfidentialityMechanism,
            )

            if mechanism is not ConfidentialityMechanism.CLEARTEXT:
                return
            if credentials.is_anonymous:
                return
            if getattr(config, "disable_self_heal", False):
                return

            from adscan_internal.cli.ldap_confidentiality_advisory import (
                render_cleartext_ldap_advisory,
                should_advise_cleartext_once,
            )

            domain = credentials.domain or ""
            if not should_advise_cleartext_once(domain, "ldap_enumeration"):
                return
            render_cleartext_ldap_advisory(
                dc_ip=credentials.dc_ip,
                mechanism=mechanism,
                reason="LDAP enumeration / graph collection",
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"[ldap-collector] cleartext advisory skipped: {exc}")

    def _collect_domain_node(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
        acl_parser: ACLParser,
    ) -> None:
        scope = self._active_scope
        want_acls = bool(scope and scope.acls)
        attributes = ["objectSid", "distinguishedName", "name", "gPOptions"]
        if want_acls:
            attributes.append("nTSecurityDescriptor")
        try:
            conn.search(
                search_base=config.domain_dn,
                search_filter="(objectClass=domainDNS)",
                attributes=attributes,
                search_scope="BASE",
                controls=SD_FLAGS_DACL_CONTROL if want_acls else None,
            )
            entries = list(conn.entries)
            if not entries:
                return
            attrs = _attrs(entries[0])
            raw_sid = _first(attrs, "objectSid")
            sid = _decode_sid(raw_sid).upper() if raw_sid else config.domain.upper()
            node = CollectorNode(
                object_id=sid,
                kind="Domain",
                name=config.domain.upper(),
                domain=config.domain,
                distinguished_name=_first_str(attrs, "distinguishedName"),
                highvalue=True,
                properties=_domain_node_properties(sid, attrs),
            )
            result.add_node(node)

            # Parse the Domain object DACL so the kill chain can terminate at
            # the Domain (DCSync via GetChanges/GetChangesAll, WriteDACL,
            # GenericAll, etc.). Without these edges every attack path stops
            # at a Tier-0 group instead of at domain compromise.
            if not want_acls:
                return
            sd_bytes = _raw_bytes(entries[0], "nTSecurityDescriptor")
            if not sd_bytes:
                print_warning_debug(
                    "[ldap-collector] domain node DACL not returned (insufficient rights or empty SD)"
                )
                return
            acl_edges = acl_parser.parse_sd(sd_bytes, node.object_id, node.kind)
            for edge in acl_edges:
                result.add_edge(edge)
            print_info_debug(
                f"[ldap-collector] domain node DACL parsed: {len(acl_edges)} edge(s) to Domain"
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "domain_node", exc)
            print_warning_debug(f"[ldap-collector] _collect_domain_node failed: {exc}")

    def _collect_domain_policy(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
    ) -> None:
        """Fetch domain password and account policy from the domain root object."""
        try:
            conn.search(
                search_base=config.domain_dn,
                search_filter="(objectClass=domainDNS)",
                attributes=list(DOMAIN_POLICY_ATTRIBUTES),
                search_scope="BASE",
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "domain_policy", exc)
            print_warning_debug(
                f"[ldap-collector] _collect_domain_policy failed: {exc}"
            )
            return

        entries = list(conn.entries)
        if not entries:
            return

        result.domain_policy = domain_policy_from_attrs(_attrs(entries[0]))

    def _collect_psos(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
    ) -> None:
        """Fetch fine-grained password policies (PSOs) from the Password Settings Container.

        PSOs override the Default Domain Password Policy for the principals
        listed in ``msDS-PSOAppliesTo``. They live under
        ``CN=Password Settings Container,CN=System,<domain_nc>`` — that
        container may be empty (no PSOs configured) or unreadable from a
        non-privileged bind. Both cases are non-fatal: we leave
        ``result.psos`` empty.
        """
        pso_container = f"CN=Password Settings Container,CN=System,{config.domain_dn}"
        try:
            conn.search(
                search_base=pso_container,
                search_filter="(objectClass=msDS-PasswordSettings)",
                attributes=[
                    "name",
                    "distinguishedName",
                    "msDS-PasswordSettingsPrecedence",
                    "msDS-MinimumPasswordLength",
                    "msDS-MaximumPasswordAge",
                    "msDS-MinimumPasswordAge",
                    "msDS-LockoutThreshold",
                    "msDS-LockoutObservationWindow",
                    "msDS-LockoutDuration",
                    "msDS-PasswordHistoryLength",
                    "msDS-PasswordComplexityEnabled",
                    "msDS-PasswordReversibleEncryptionEnabled",
                    "msDS-PSOAppliesTo",
                    "msDS-ReplAttributeMetaData",
                ],
                search_scope="SUBTREE",
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "psos", exc)
            print_warning_debug(f"[ldap-collector] _collect_psos failed: {exc}")
            return

        entries = list(conn.entries)
        if not entries:
            return

        def _bool_attr(attrs: dict, name: str) -> bool | None:
            val = _first(attrs, name)
            if val is None:
                return None
            if isinstance(val, bool):
                return val
            sval = str(val).strip().upper()
            if sval in {"TRUE", "1"}:
                return True
            if sval in {"FALSE", "0"}:
                return False
            return None

        for entry in entries:
            attrs = _attrs(entry)
            dn = _first_str(attrs, "distinguishedName")
            if not dn:
                continue
            applies_to = tuple(
                str(v).strip()
                for v in _values(attrs, "msDS-PSOAppliesTo")
                if str(v).strip()
            )
            pso_pwd_attrs = _parse_repl_attr_metadata(
                _values(attrs, "msDS-ReplAttributeMetaData"), _PSO_PWD_ATTRS
            )
            pso = PasswordSettingsObject(
                name=_first_str(attrs, "name"),
                distinguished_name=dn,
                precedence=_int_attr(attrs, "msDS-PasswordSettingsPrecedence"),
                min_pwd_length=_int_attr(attrs, "msDS-MinimumPasswordLength"),
                max_pwd_age_days=_100ns_to_days(
                    _int_attr(attrs, "msDS-MaximumPasswordAge")
                ),
                min_pwd_age_days=_100ns_to_days(
                    _int_attr(attrs, "msDS-MinimumPasswordAge")
                ),
                lockout_threshold=_int_attr(attrs, "msDS-LockoutThreshold"),
                lockout_observation_window_minutes=_100ns_to_minutes(
                    _int_attr(attrs, "msDS-LockoutObservationWindow")
                ),
                lockout_duration_minutes=_100ns_to_minutes(
                    _int_attr(attrs, "msDS-LockoutDuration")
                ),
                pwd_history_length=_int_attr(attrs, "msDS-PasswordHistoryLength"),
                complexity_enabled=_bool_attr(attrs, "msDS-PasswordComplexityEnabled"),
                reversible_encryption_enabled=_bool_attr(
                    attrs, "msDS-PasswordReversibleEncryptionEnabled"
                ),
                applies_to=applies_to,
                pwd_attrs_when_changed=pso_pwd_attrs,
                pwd_policy_last_changed=pso_pwd_attrs[0][1] if pso_pwd_attrs else None,
            )
            result.psos.append(pso)

    @staticmethod
    def _domain_sid_prefix(result: CollectionResult) -> str | None:
        """Return the domain SID string (e.g. ``S-1-5-21-X-Y-Z``) from the collected Domain node."""
        for node in result.nodes.values():
            if node.kind == "Domain":
                return node.object_id.upper()
        return None

    @staticmethod
    def _sid_in_domain(sid: str, domain_sid_prefix: str | None) -> bool:
        """Return True if *sid* belongs to the current domain.

        A SID belongs to the domain when it starts with the domain SID followed
        by ``-`` (i.e., it is a sub-RID of the domain SID).  Well-known built-in
        SIDs (S-1-5-32-* etc.) are considered local and therefore also in-domain
        so that they are not mis-classified as foreign principals.
        """
        if not domain_sid_prefix:
            return True  # cannot determine — assume local
        sid_upper = sid.upper()
        # Exact match (e.g. domain SID itself used as trustee — unusual but safe)
        if sid_upper == domain_sid_prefix:
            return True
        # Normal sub-RID: domain SID is a proper prefix followed by '-'
        if sid_upper.startswith(domain_sid_prefix + "-"):
            return True
        # Well-known non-domain SIDs (e.g. S-1-1-0, S-1-5-11, S-1-5-32-*)
        # that are not sub-RIDs of any domain are treated as local/built-in.
        return False

    def _collect_objects(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
        acl_parser: ACLParser,
    ) -> None:
        scope = self._active_scope or LDAPCollectionScope.full_authenticated()
        # Skip the SD_FLAGS control entirely when ACL parsing is disabled —
        # this also avoids hitting hardened DCs with a control they would
        # reject from anonymous binds.
        ldap_filter = scope.object_class_filter()
        if not ldap_filter:
            return
        # Diagnostic (bracket-free marker; sizes/counts/mechanism only). This is
        # the paged search that reads nTSecurityDescriptor (ACL) blobs when
        # scope.acls is True — the large-binary read most likely to be cut by a
        # SASL sign/seal channel close. Logs which sub-collection is in flight,
        # the page size, whether the SD_FLAGS (ACL) control is attached, and the
        # confidentiality mechanism that sealed the channel.
        print_info_debug(
            "ldap-collector-seal: starting paged objects search "
            f"phase={self._active_phase} sub=objects acls={scope.acls} "
            f"paged_size={config.paged_size} "
            f"attrs={len(_COLLECT_ATTRS)} "
            f"sd_flags_control={bool(scope.acls)} "
            f"sealing_mechanism={getattr(conn, 'mechanism', None)}"
        )
        try:
            conn.search(
                search_base=config.domain_dn,
                search_filter=ldap_filter,
                attributes=_COLLECT_ATTRS,
                search_scope="SUBTREE",
                controls=SD_FLAGS_DACL_CONTROL if scope.acls else None,
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            # Diagnostic (bracket-free). When this fires with a 'Connection
            # closed!' exc on a sealed channel, cross-reference the badldap
            # 'ldap-conn-closed:' debug line (recv_buffer_pending / mid_response)
            # to tell a mid-response cut (large sealed nTSecurityDescriptor read)
            # apart from a clean post-message close. objects_received is how many
            # entries were already collected before the close.
            print_info_debug(
                "ldap-collector-seal: paged objects search ended with error "
                f"phase={self._active_phase} acls={scope.acls} "
                f"sealing_mechanism={getattr(conn, 'mechanism', None)} "
                f"objects_received={len(conn.entries)} "
                f"error_type={type(exc).__name__}"
            )
            note_stage_exception(result, "objects_acls", exc)
            print_warning_debug(
                f"[ldap-collector] _collect_objects search failed: {exc}"
            )
            return

        domain_sid_prefix = self._domain_sid_prefix(result)
        per_kind_caps: dict[str, int | None] = {
            "User": scope.max_users,
            "Group": scope.max_groups,
            "Computer": scope.max_computers,
        }
        per_kind_seen: dict[str, int] = {"User": 0, "Group": 0, "Computer": 0}

        # The collection stage's memory guard: the ACL edges parsed here grow
        # with the directory, so the boundary thread checks it as it goes.
        from adscan_core.memory_guard import current_guard  # noqa: PLC0415

        guard = current_guard()
        for index, entry in enumerate(conn.entries):
            if (
                guard is not None
                and index
                and index % _MEMORY_CHECK_EVERY == 0
                and guard.over_line()
            ):
                guard.stop_now()
            try:
                node = _entry_to_node(entry, config.domain)
                if node:
                    cap = per_kind_caps.get(node.kind)
                    if cap is not None:
                        if per_kind_seen[node.kind] >= cap:
                            continue
                        per_kind_seen[node.kind] += 1
                    result.add_node(node)

                    # Parse ACL — skipped entirely when scope.acls is False so
                    # anonymous binds don't pay the cost of trying to parse
                    # absent / denied nTSecurityDescriptor reads.
                    sd_bytes = (
                        _raw_bytes(entry, "nTSecurityDescriptor")
                        if scope.acls
                        else None
                    )
                    if sd_bytes:
                        acl_edges = acl_parser.parse_sd(
                            sd_bytes,
                            node.object_id,
                            node.kind,
                            target_is_domain_controller=collector_node_is_domain_controller(
                                node.kind, node.properties
                            ),
                        )
                        if str(node.kind) == "GPO":
                            # Security filtering: who the GPO applies to (a fact
                            # the GPO-granted local access pass reads).
                            trustees = acl_parser.apply_group_policy_trustees(sd_bytes)
                            if trustees is not None:
                                node.properties["gpo_apply_allow"] = trustees["allow"]
                                node.properties["gpo_apply_deny"] = trustees["deny"]
                        for edge in acl_edges:
                            result.add_edge(edge)
                            # Register ACE trustees from foreign domains as FSP placeholders.
                            trustee_sid = edge.source_object_id.upper()
                            if not self._sid_in_domain(trustee_sid, domain_sid_prefix):
                                # Derive the foreign domain from the SID if we can; fall
                                # back to a generic sentinel so the orchestrator still
                                # creates a placeholder node.
                                result.add_fsp_placeholder(trustee_sid, "unknown")

                    # AllowedToDelegate edges
                    attrs = _attrs(entry)
                    for delegate_target in _str_values(
                        attrs, "msDS-AllowedToDelegateTo"
                    ):
                        result.add_edge(
                            CollectorEdge(
                                source_object_id=node.object_id,
                                target_object_id=delegate_target,
                                relation="AllowedToDelegate",
                                source="ldap",
                                method="msDS-AllowedToDelegateTo",
                            )
                        )

                    rbcd_sd_bytes = _raw_bytes(
                        entry, "msDS-AllowedToActOnBehalfOfOtherIdentity"
                    )
                    if rbcd_sd_bytes and node.kind == "Computer":
                        for edge in _parse_allowed_to_act_sd(
                            rbcd_sd_bytes,
                            target_object_id=node.object_id,
                        ):
                            result.add_edge(edge)
                            trustee_sid = edge.source_object_id.upper()
                            if not self._sid_in_domain(trustee_sid, domain_sid_prefix):
                                result.add_fsp_placeholder(trustee_sid, "unknown")

                    gmsa_membership_sd_bytes = _raw_bytes(
                        entry, "msDS-GroupMSAMembership"
                    )
                    if gmsa_membership_sd_bytes:
                        for edge in _parse_gmsa_membership_sd(
                            gmsa_membership_sd_bytes,
                            target_object_id=node.object_id,
                        ):
                            result.add_edge(edge)
                            trustee_sid = edge.source_object_id.upper()
                            if not self._sid_in_domain(trustee_sid, domain_sid_prefix):
                                result.add_fsp_placeholder(trustee_sid, "unknown")

                    # HasSIDHistory edges
                    for raw_sid in _values(attrs, "sIDHistory"):
                        hist_sid = _decode_sid(raw_sid).upper()
                        if hist_sid:
                            result.add_edge(
                                CollectorEdge(
                                    source_object_id=node.object_id,
                                    target_object_id=hist_sid,
                                    relation="HasSIDHistory",
                                    source="ldap",
                                    method="sIDHistory",
                                )
                            )
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(f"[ldap-collector] entry processing failed: {exc}")
        _disambiguate_gpo_labels(result)

    def _collect_deleted_objects(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
        acl_parser: ACLParser,
    ) -> None:
        """Enumerate tombstoned accounts in CN=Deleted Objects (AD Recycle Bin).

        Searches with the Show Deleted Objects control so the DC returns deleted
        objects (a normal search never does), reusing the SAME ACL parsing as live
        objects: a writable ACE over a tombstone yields its real GenericWrite/
        GenericAll edge, with the target node flagged ``tombstoned`` so execution
        reanimates it first. Best-effort: never aborts the sweep.
        """
        from adscan_internal.services.ldap_transport_service import (
            build_show_deleted_controls,
        )

        try:
            conn.search(
                search_base=f"CN=Deleted Objects,{config.domain_dn}",
                search_filter="(&(isDeleted=TRUE)(objectClass=user))",
                attributes=[*_COLLECT_ATTRS, "msDS-LastKnownRDN", "lastKnownParent"],
                search_scope="SUBTREE",
                controls=build_show_deleted_controls(with_sd_flags=True),
            )
        except Exception as exc:  # noqa: BLE001 - never abort the sweep
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "deleted_objects_acls", exc)
            print_warning_debug(
                f"[ldap-collector] _collect_deleted_objects search failed: {exc}"
            )
            return

        domain_sid_prefix = self._domain_sid_prefix(result)
        for entry in conn.entries:
            try:
                node = _deleted_entry_to_node(entry, config.domain)
                if not node:
                    continue
                result.add_node(node)
                sd_bytes = _raw_bytes(entry, "nTSecurityDescriptor")
                if not sd_bytes:
                    continue
                for edge in acl_parser.parse_sd(
                    sd_bytes,
                    node.object_id,
                    node.kind,
                    target_is_domain_controller=collector_node_is_domain_controller(
                        node.kind, node.properties
                    ),
                ):
                    result.add_edge(edge)
                    trustee_sid = edge.source_object_id.upper()
                    if not self._sid_in_domain(trustee_sid, domain_sid_prefix):
                        result.add_fsp_placeholder(trustee_sid, "unknown")
            except Exception as exc:  # noqa: BLE001 - one bad tombstone is non-fatal
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(
                    f"[ldap-collector] deleted-entry processing failed: {exc}"
                )

    def _collect_group_memberships(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
    ) -> None:
        try:
            conn.search(
                search_base=config.domain_dn,
                search_filter="(objectClass=group)",
                attributes=["objectSid", "distinguishedName", "member"],
                search_scope="SUBTREE",
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "group_memberships", exc)
            print_warning_debug(
                f"[ldap-collector] _collect_group_memberships search failed: {exc}"
            )
            return

        dn_to_id: dict[str, str] = {
            node.distinguished_name.upper(): object_id
            for object_id, node in result.nodes.items()
            if node.distinguished_name
        }

        for entry in conn.entries:
            try:
                attrs = _attrs(entry)
                raw_sid = _first(attrs, "objectSid")
                group_sid = _decode_sid(raw_sid).upper() if raw_sid else ""
                if not group_sid:
                    continue
                for member_dn in _str_values(attrs, "member"):
                    member_sid = dn_to_id.get(member_dn.upper())
                    method = "group.member"
                    if not member_sid:
                        # A well-known identity the group holds (BUILTIN\\Users
                        # holds Authenticated Users and Interactive) is a foreign
                        # security principal named by SID in the DN.
                        member_sid = well_known_fsp_member_sid(member_dn)
                        method = "group.member.fsp"
                    if not member_sid:
                        continue
                    result.add_edge(
                        CollectorEdge(
                            source_object_id=member_sid,
                            target_object_id=group_sid,
                            relation="MemberOf",
                            source="ldap",
                            method=method,
                        )
                    )
                # The group's real members were read: a reader decides its
                # membership from these edges, never from a Windows default.
                group_node = result.nodes.get(group_sid)
                if group_node is not None:
                    group_node.properties[GROUP_MEMBERS_READ_PROPERTY] = True
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(
                    f"[ldap-collector] group membership entry failed: {exc}"
                )

    def _collect_gpo_links(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
    ) -> None:
        try:
            conn.search(
                search_base=config.domain_dn,
                search_filter="(|(objectClass=organizationalUnit)(objectClass=domainDNS))",
                attributes=["objectGUID", "objectSid", "distinguishedName", "gPLink"],
                search_scope="SUBTREE",
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "gpo_links", exc)
            print_warning_debug(
                f"[ldap-collector] _collect_gpo_links search failed: {exc}"
            )
            return

        for entry in conn.entries:
            try:
                attrs = _attrs(entry)
                gp_link = _first_str(attrs, "gPLink")
                if not gp_link:
                    continue

                raw_guid = _first(attrs, "objectGUID")
                raw_sid = _first(attrs, "objectSid")
                container_id = (
                    _decode_sid(raw_sid).upper()
                    if raw_sid
                    else (_decode_guid(raw_guid).upper() if raw_guid else "")
                )
                if not container_id:
                    continue

                for position, (gpo_node_id, options) in enumerate(
                    gpo_link_entries(gp_link)
                ):
                    result.add_edge(
                        CollectorEdge(
                            source_object_id=gpo_node_id,
                            target_object_id=container_id,
                            relation="GPLink",
                            source="ldap",
                            method="gPLink",
                            notes=_gpo_link_notes(options, position),
                        )
                    )
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(f"[ldap-collector] gpo link entry failed: {exc}")

        # Site links live in the Configuration partition. Without them a GPO
        # linked only to a site would read as applying to nobody, so the GPO
        # effect is decided only when this read completed.
        sites_read = self._collect_site_gpo_links(conn, result)
        stamp_gpo_effect(result, links_complete=sites_read)

    def _collect_site_gpo_links(
        self, conn: ADscanLDAPConnection, result: CollectionResult
    ) -> bool:
        """Record the GPO links of every AD site; True only when the read completed."""
        config_dn = str(getattr(conn, "config_dn", "") or "")
        if not config_dn:
            return False
        try:
            conn.search(
                search_base=f"CN=Sites,{config_dn}",
                search_filter="(objectClass=site)",
                attributes=["objectGUID", "distinguishedName", "gPLink"],
                search_scope="LEVEL",
            )
            entries = list(conn.entries)
        except Exception as exc:  # noqa: BLE001 - an unread site leaves the effect undecided
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"[ldap-collector] site gPLink read failed: {exc}")
            return False
        for entry in entries:
            attrs = _attrs(entry)
            gp_link = _first_str(attrs, "gPLink")
            raw_guid = _first(attrs, "objectGUID")
            if not gp_link or not raw_guid:
                continue
            site_id = _decode_guid(raw_guid).upper()
            for position, (gpo_node_id, options) in enumerate(
                gpo_link_entries(gp_link)
            ):
                notes = _gpo_link_notes(options, position)
                notes["som_kind"] = "site"
                result.add_edge(
                    CollectorEdge(
                        source_object_id=gpo_node_id,
                        target_object_id=site_id,
                        relation="GPLink",
                        source="ldap",
                        method="gPLink",
                        notes=notes,
                    )
                )
        return True

    def _collect_trusts(
        self,
        conn: ADscanLDAPConnection,
        config: ADscanLDAPConfig,
        result: CollectionResult,
    ) -> None:
        from adscan_internal.services.enumeration.trust_query import (
            cross_org_tgt_delegation_enabled,
            evaluate_trust_posture,
            query_trusted_domains,
        )

        try:
            # The query swallows its own search failure (returns []), so the
            # cut-off is reported through on_error: [] must not read as "none".
            entries = query_trusted_domains(
                conn,
                config.domain_dn,
                on_error=lambda err: note_stage_exception(result, "trusts", err),
            )
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "trusts", exc)
            print_warning_debug(f"[ldap-collector] _collect_trusts query failed: {exc}")
            return

        domain_sid = ""
        for node in result.nodes.values():
            if node.kind == "Domain" and node.domain.lower() == config.domain.lower():
                domain_sid = node.object_id
                break

        for entry in entries:
            try:
                # Judge the ALREADY-decoded trustAttributes for report findings
                # (TGT delegation enabled / SID filtering not enforced). Done
                # over every decoded trust regardless of direction — a weakness
                # on an inbound trust is still a weakness — and independent of
                # the edge-emission direction filter below.
                result.trust_posture_findings.extend(evaluate_trust_posture(entry))

                if entry.direction not in ("Outbound", "Bidirectional"):
                    continue
                result.add_edge(
                    CollectorEdge(
                        source_object_id=domain_sid or config.domain.upper(),
                        target_object_id=entry.partner.upper(),
                        relation="TrustedBy",
                        source="ldap",
                        method="trustedDomain",
                        notes={
                            "trustDirection": entry.direction,
                            # The raw integers alongside the labels: the web
                            # ingestion used to int() the label field, fail, and
                            # fall back to a direction the directory never
                            # reported. The artifact now carries both forms so
                            # no consumer has to guess which it is holding.
                            "trustDirectionRaw": entry.direction_raw,
                            "trustType": entry.trust_type,
                            "trustTypeRaw": entry.trust_type_raw,
                            "trustAttributes": entry.trust_attributes,
                            "attributeFlags": list(entry.attribute_flags),
                            # Explicit boolean so downstream consumers (attack-graph
                            # coupling, report) never re-decode the bitmask.
                            "crossOrgTgtDelegation": cross_org_tgt_delegation_enabled(
                                entry.trust_attributes
                            ),
                            "partnerSid": entry.sid,
                        },
                    )
                )
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(f"[ldap-collector] trust entry failed: {exc}")

    def _collect_adcs(
        self,
        conn: ADscanLDAPConnection,
        domain: str,
        acl_parser: ACLParser,
        result: CollectionResult,
    ) -> None:
        """Run native ADCS collection and merge into ``result``.

        ADCS may be absent (lab without certificate services) or the caller
        may lack read on the configuration container. Any failure here must
        not break the broader LDAP collection.
        """
        try:
            from adscan_internal.services.collector.adcs_collector import (
                ADCSCollector,
            )

            from adscan_internal.services.adcs.ca_host_access import (
                build_ca_host_smb_config_builder,
                collected_directory_roles,
            )

            # CA-host registry reads (ESC6 / ESC11 / Certighost / ESC12) need a
            # PROVEN CA-host administrator. The attack graph that normally
            # proves it does not exist yet, so the membership this pass already
            # read (objects + group memberships run before ADCS) is the
            # evidence: a scan that starts as Domain Admin qualifies here. A CA
            # still without an administrator is deferred to the orchestrator
            # when it asked for it (``defer_ca_registry_rerun``).
            conn_config = getattr(conn, "config", None)
            conn_dc_ip = getattr(conn_config, "dc_ip", None)
            directory_roles = collected_directory_roles(
                self._shell, domain=domain, result=result
            )
            # ESC10's input: the domain controllers' certificate binding
            # setting, through the same memoized SSOT read the ESC9 / ESC14
            # confirmations use. The bind's own credential reads it; without a
            # session shell there is nothing to read with and ESC10 is
            # declared not assessed by the collector.
            dc_binding_probe = None
            if self._shell is not None:
                from adscan_internal.services.adcs.scbe_observation import (
                    build_dc_binding_probe,
                )

                dc_binding_probe = build_dc_binding_probe(
                    self._shell,
                    credential=conn_config,
                    dc_ip=str(conn_dc_ip) if conn_dc_ip else None,
                    auth_domain=getattr(conn_config, "auth_domain", None) or domain,
                    auth_kdc=getattr(conn_config, "auth_kdc", None),
                )
            adcs_result = ADCSCollector(
                connection=conn,
                domain=domain,
                acl_parser=acl_parser,
                smb_config_builder=build_ca_host_smb_config_builder(
                    self._shell,
                    domain=domain,
                    dc_ip=str(conn_dc_ip) if conn_dc_ip else None,
                    directory_roles=directory_roles,
                ),
                dc_binding_probe=dc_binding_probe,
                shell=self._shell,
                directory_roles=directory_roles,
                defer_unresolved_registry=self._defer_ca_registry_rerun,
            ).collect()
            for node in adcs_result.nodes.values():
                result.add_node(node)
            for edge in adcs_result.edges:
                result.add_edge(edge)
            result.adcs_registry_pending.extend(adcs_result.adcs_registry_pending)
            # A certificate-services search cut off mid-read is a gap in THIS
            # collection, not an absence of AD CS: carry it up.
            for failure in adcs_result.stage_failures:
                stage = failure.stage if failure.stage.startswith("adcs") else f"adcs.{failure.stage}"
                result.record_stage_failure(stage, failure.reason, failure.detail)
        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            note_stage_exception(result, "adcs", exc)
            print_info_debug(f"[ldap-collector] ADCS collection skipped: {exc}")
