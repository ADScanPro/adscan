"""Read-only checks of whether a pending change is still in place ("Check again").

A change an interrupted run left may have been removed since by someone else:
the client's team ran the command ADscan gave them, or reverted it their own
way. The operator asks ADscan to look. This module READS the directory (or the
SQL Server) and never writes: the object is either still there (``present``),
gone (``absent``, then settled by the caller as "removed outside ADscan,
verified"), or could not be read (``unknown``, which keeps the change pending:
nothing is ever closed without a read).

Every read authenticates through the existing transports and the shared revert
precedence (cleanup account, privileged account the workspace holds, the
account that made the change), so the account-lockout guard and the posture
system apply. A principal that already failed a revert of the change is not
used again.

The kinds covered are :data:`adscan_core.reporting.interrupted_changes.CHECKABLE_KINDS`
(equality tested). A kind outside it has no observer and can only be attested by
the operator, which is reported as not verified.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

__all__ = [
    "ABSENT",
    "OBSERVERS",
    "PRESENT",
    "UNKNOWN",
    "entry_is_checkable",
    "observe_still_present",
]

PRESENT = "present"
ABSENT = "absent"
UNKNOWN = "unknown"

Reader = Callable[[Any, dict[str, Any]], "tuple[Optional[bool], dict[str, Any]]"]


def _detail(entry: dict[str, Any]) -> dict[str, Any]:
    detail = entry.get("detail")
    return detail if isinstance(detail, dict) else {}


# ── LDAP readers: (conn, entry) -> (still present?, learned) ──────────────────


def _read_user_exists(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    """A domain account the assessment created: does it still exist?"""
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        _domain_dn,
        _escape_filter_value,
    )

    detail = _detail(entry)
    if str(detail.get("scope") or "domain").lower() != "domain":
        # A local account on a member server is not in the directory.
        return None, {}
    sam = str(detail.get("username") or "").strip()
    base = _domain_dn(conn)
    if not sam or not base:
        return None, {}
    conn.search(
        search_base=base,
        search_filter=f"(&(objectCategory=person)(sAMAccountName={_escape_filter_value(sam)}))",
        attributes=["distinguishedName"],
    )
    return bool(list(getattr(conn, "entries", []) or [])), {}


def _serial_int(value: Any) -> Optional[int]:
    text = str(value or "").strip().replace(":", "").replace(" ", "")
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _revoked_serials(blob: bytes) -> Optional[set[int]]:
    from asn1crypto import crl as asn1_crl  # noqa: PLC0415

    try:
        parsed = asn1_crl.CertificateList.load(bytes(blob))
        revoked = parsed["tbs_cert_list"]["revoked_certificates"]
        return {int(item["user_certificate"].native) for item in (revoked or [])}
    except Exception as exc:  # noqa: BLE001 - an unparsable CRL is "not read"
        print_info_debug(f"pending-check: CRL could not be parsed: {type(exc).__name__}")
        return None


def _read_certificate_not_revoked(
    conn: Any, entry: dict[str, Any]
) -> tuple[Optional[bool], dict[str, Any]]:
    """A certificate the assessment had issued: is its serial still NOT revoked?

    Reads the CA's published CRL (base and delta) from its CRL distribution
    point object in the Configuration partition, which any authenticated
    account can read: no CA rights are needed. The serial in the CRL means the
    certificate was revoked (absent). A CRL that was read and does not list it
    means still valid (present); note that a revocation made after the CA last
    published its CRL is not visible until the next publication, which errs on
    the side of keeping the change pending.
    """
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        _escape_filter_value,
    )

    detail = _detail(entry)
    serial = _serial_int(detail.get("serial"))
    ca_name = str(detail.get("ca_name") or "").strip()
    config_dn = str(getattr(conn, "config_dn", "") or "")
    if serial is None or not ca_name or not config_dn:
        return None, {}
    conn.search(
        search_base=f"CN=CDP,CN=Public Key Services,CN=Services,{config_dn}",
        search_filter=(
            f"(&(objectClass=cRLDistributionPoint)(cn={_escape_filter_value(ca_name)}*))"
        ),
        attributes=["certificateRevocationList", "deltaRevocationList"],
        search_scope="SUBTREE",
    )
    read_any = False
    for found in list(getattr(conn, "entries", []) or []):
        raw = getattr(found, "entry_raw_attributes", {}) or {}
        for attr in ("certificateRevocationList", "deltaRevocationList"):
            for blob in raw.get(attr) or []:
                if not blob:
                    continue
                serials = _revoked_serials(blob)
                if serials is None:
                    continue
                read_any = True
                if serial in serials:
                    return False, {}
    return (True, {}) if read_any else (None, {})


def _ldap_readers() -> dict[str, Reader]:
    from adscan_internal.services.interrupted_change_recovery import (  # noqa: PLC0415
        INTENT_READERS,
    )

    readers = {k: v for k, v in INTENT_READERS.items() if k != "password_changed"}
    readers["user_created"] = _read_user_exists
    readers["issued_certificate"] = _read_certificate_not_revoked
    return readers


# ── SQL Server reader ─────────────────────────────────────────────────────────


def _observe_xp_cmdshell(shell: Any, entry: dict[str, Any]) -> Optional[bool]:
    """Is the ``xp_cmdshell`` ADscan enabled still on? Reads ``sys.configurations``."""
    from adscan_internal.cli.mssql import ImpacketMSSQLBackend, XpCmdshellStatus  # noqa: PLC0415
    from adscan_internal.integrations.mssql import parsers as mssql_parsers  # noqa: PLC0415
    from adscan_internal.integrations.mssql import queries as mssql_queries  # noqa: PLC0415
    from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_connect_and_spn,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        revert_candidates,
        tried_principals,
    )

    detail = _detail(entry)
    linked = str(detail.get("linked_server") or "").strip() or None
    host = str(detail.get("host") or entry.get("target") or "").strip()
    domain = str(entry.get("domain") or detail.get("executor_domain") or "").strip()
    if not host:
        return None
    kdc_host = resolve_dc_ip((getattr(shell, "domains_data", None) or {}).get(domain) or {})
    connect_host, spn_host = resolve_connect_and_spn(
        shell, host=host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
    )
    backend = ImpacketMSSQLBackend(
        host=connect_host, domain=domain, kerberos_target_hostname=spn_host, kdc_host=kdc_host
    )
    for candidate in revert_candidates(
        shell,
        domain=domain,
        purpose="mssql_xp_cmdshell_enabled",
        creator_username=str(detail.get("executor_username") or ""),
        creator_domain=str(detail.get("executor_domain") or domain),
        exclude=tried_principals(entry),
    ):
        creds = {"domain": candidate.domain, "username": candidate.username, "secret": candidate.secret}
        try:
            if linked:
                probe = backend.execute_query(
                    query=mssql_queries.xp_cmdshell_state_at_link(linked, via_rpc=True),
                    timeout=30,
                    **creds,
                )
                if not bool(getattr(probe, "success", False)):
                    continue
                state = mssql_parsers.parse_xp_cmdshell_state(list(probe.rows or []))
                if state is None:
                    continue
                return bool(state)
            status, _ = backend._read_xp_cmdshell_state(timeout=30, **creds)  # noqa: SLF001
        except Exception as exc:  # noqa: BLE001 - try the next account
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            continue
        if status == XpCmdshellStatus.ENABLED:
            return True
        if status == XpCmdshellStatus.DISABLED:
            return False
    return None


#: Kind -> how its presence is read. LDAP kinds share the observe loop of the
#: write-ahead readers; the SQL Server kind has its own transport.
OBSERVERS: dict[str, str] = {
    **{kind: "ldap" for kind in (
        "dacl_ace_added",
        "owner_changed",
        "spn_added",
        "group_membership_added",
        "group_membership_changed",
        "shadow_credentials_added",
        "rbcd_delegation_added",
        "machine_account_created",
        "computer_account_created",
        "account_enabled",
        "object_restored",
        "user_created",
        "issued_certificate",
    )},
    "mssql_xp_cmdshell_enabled": "mssql",
}


def entry_is_checkable(entry: dict[str, Any]) -> bool:
    """Whether THIS change's presence can be read (kind and recorded detail)."""
    kind = str(entry.get("kind") or "")
    if kind not in OBSERVERS:
        return False
    detail = _detail(entry)
    if kind == "user_created":
        return str(detail.get("scope") or "domain").lower() == "domain"
    if kind == "issued_certificate":
        return bool(detail.get("serial") and detail.get("ca_name"))
    if kind == "mssql_xp_cmdshell_enabled":
        return bool(detail.get("host") or entry.get("target"))
    return True


def _change_in_scope(shell: Any, entry: dict[str, Any]) -> bool:
    """Whether the domain the change acts against is in the engagement scope.

    The change passed the scope seam when it was made, but the scope can have
    narrowed since: a read is never sent to a domain the scope now keeps out.
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        domain_in_engagement_scope,
    )

    detail = _detail(entry)
    domain = str(detail.get("target_domain") or entry.get("domain") or "").strip()
    return bool(domain) and domain_in_engagement_scope(shell, domain)


def observe_still_present(shell: Any, entry: dict[str, Any]) -> str:
    """``present``, ``absent`` or ``unknown`` for one pending change. Never raises."""
    if not entry_is_checkable(entry):
        return UNKNOWN
    kind = str(entry.get("kind") or "")
    if not _change_in_scope(shell, entry):
        return UNKNOWN
    try:
        if OBSERVERS[kind] == "mssql":
            found = _observe_xp_cmdshell(shell, entry)
            return UNKNOWN if found is None else (PRESENT if found else ABSENT)
        from adscan_internal.services.interrupted_change_recovery import (  # noqa: PLC0415
            OUTCOME_APPLIED,
            OUTCOME_NOT_APPLIED,
            observe_intent,
        )

        outcome, _learned = observe_intent(shell, entry, reader=_ldap_readers()[kind])
        if outcome == OUTCOME_APPLIED:
            return PRESENT
        if outcome == OUTCOME_NOT_APPLIED:
            return ABSENT
    except Exception as exc:  # noqa: BLE001 - an unreadable change stays pending
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return UNKNOWN
