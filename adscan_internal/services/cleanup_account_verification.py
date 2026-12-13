"""Check the client's cleanup account works, once, before a revert needs it.

The cleanup account (``cleanup_credential_store``) is used only to undo
ADscan's changes. Until this module existed nothing signed in as it before a
revert did, so a wrong password, an expired or must-change password, a disabled,
locked or missing account was discovered only when a revert failed mid-scan and
the change went to manual cleanup. The capability probes did not catch it either:
they read the account's group SIDs with the SCAN's credential, by design.

The check, per supplied account and per run:

1. **Existence and state, with the scan's credential.** An LDAP read of the
   account's object (``userAccountControl``, ``pwdLastSet`` and the constructed
   ``msDS-User-Account-Control-Computed``). No sign-in as the cleanup account,
   so nothing reaches its failed sign-in count. A missing, disabled, locked,
   password-expired or must-change account is answered here, without a sign-in.
2. **One sign-in as the account**, only when the read did not already answer:
   the normal native Kerberos verification
   (``CredentialService._verify_via_kerberos``, NTLM only when the KDC gives no
   verdict). It goes through the account-lockout guard at the transport seam,
   which reads the account's live ``badPwdCount`` headroom first and applies the
   scan policy's margin; a sign-in the guard withholds is "not checked", never
   "wrong password". The ticket it returns is discarded, never stored.

The verdict is memoized per credential for the process (a new secret is a new
credential, checked afresh), so the sign-in is never retried. A conclusive
failure marks the account unusable in the store: the run continues exactly as if
no cleanup account had been supplied, the policy defaults that depend on it are
recomputed, and every surface says why (``adscan_core.reporting.cleanup_account_check``
words it; the record is persisted under ``domains_data[<domain>]`` and in the
capability block). An inconclusive outcome (no domain controller answered, the
guard withheld the sign-in) keeps the account available.

This is validating the account for its own purpose. It never makes the account
an assessment credential: no ticket, secret or verdict reaches a resolver.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from adscan_core import telemetry
from adscan_core.reporting.cleanup_account_check import (
    CLEANUP_ACCOUNT_CHECK_KEY,
    REASON_CLOCK_SKEW,
    REASON_LOCKOUT_GUARD,
    REASON_UNCLASSIFIED,
    STATUS_ACCOUNT_DISABLED,
    STATUS_ACCOUNT_LOCKED,
    STATUS_ACCOUNT_RESTRICTION,
    STATUS_DC_UNREACHABLE,
    STATUS_INVALID_SECRET,
    STATUS_NOT_CHECKED,
    STATUS_PASSWORD_EXPIRED,
    STATUS_PASSWORD_MUST_CHANGE,
    STATUS_USER_NOT_FOUND,
    STATUS_VERIFIED,
    UNUSABLE_STATUSES,
    build_cleanup_account_check,
    cleanup_account_check_view,
)
from adscan_core.rich_output import (
    mark_sensitive,
    print_exception,
    print_info,
    print_info_debug,
    print_success,
    print_warning,
)
from adscan_internal.services import cleanup_credential_store as _store

__all__ = [
    "AccountState",
    "account_check_records",
    "apply_recorded_verdicts",
    "recorded_check_records",
    "classify_account_state",
    "classify_sign_in",
    "verify_cleanup_accounts",
]

#: Shell attribute: this process's verdicts, keyed by credential fingerprint.
_MEMO_ATTR = "_cleanup_account_checks"

#: ``userAccountControl`` / ``msDS-User-Account-Control-Computed`` bits.
_UF_ACCOUNTDISABLE = 0x0002
_UF_LOCKOUT = 0x0010
_UF_PASSWORD_EXPIRED = 0x800000

_STATE_ATTRIBUTES = ["sAMAccountName", "userAccountControl", "pwdLastSet"]
_COMPUTED_ATTRIBUTE = "msDS-User-Account-Control-Computed"


class AccountState:
    """What the directory read with the scan's credential established.

    ``read`` is False when the read could not be performed; then nothing below
    it is known. ``found`` is meaningful only when ``read`` is True.
    """

    def __init__(
        self,
        *,
        read: bool,
        found: bool = False,
        domain: str = "",
        uac: Optional[int] = None,
        computed: Optional[int] = None,
        must_change: Optional[bool] = None,
    ) -> None:
        self.read = read
        self.found = found
        self.domain = domain
        self.uac = uac
        self.computed = computed
        self.must_change = must_change


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _norm(value: Any) -> str:
    return str(value or "").strip().rstrip(".").lower()


def _bare_name(principal: str) -> str:
    name = str(principal or "").strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip()


def _fingerprint(cred: Any, home: str) -> str:
    digest = hashlib.sha256(str(getattr(cred, "secret", "") or "").encode("utf-8")).hexdigest()
    return "|".join(
        (
            str(getattr(cred, "source", "") or ""),
            _bare_name(getattr(cred, "username", "")).casefold(),
            _norm(home),
            digest,
        )
    )


def _memo(shell: Any) -> dict[str, dict[str, Any]]:
    memo = getattr(shell, _MEMO_ATTR, None)
    if not isinstance(memo, dict):
        memo = {}
        try:
            setattr(shell, _MEMO_ATTR, memo)
        except Exception:  # noqa: BLE001 - a read-only shell keeps a local memo
            pass
    return memo


def account_check_records(shell: Any) -> list[dict[str, Any]]:
    """This run's check records (never a secret), for the capability block and the report."""
    memo = getattr(shell, _MEMO_ATTR, None)
    if not isinstance(memo, dict):
        return []
    return [dict(record) for record in memo.values() if isinstance(record, dict)]


def recorded_check_records(shell: Any) -> list[dict[str, Any]]:
    """This run's records, else the ones an earlier process persisted in ``domains_data``."""
    records = account_check_records(shell)
    if records:
        return records
    out: list[dict[str, Any]] = []
    domains_data = getattr(shell, "domains_data", None)
    if isinstance(domains_data, dict):
        for entry in domains_data.values():
            record = entry.get(CLEANUP_ACCOUNT_CHECK_KEY) if isinstance(entry, dict) else None
            if isinstance(record, dict) and record.get("status"):
                out.append(dict(record))
    return out


def apply_recorded_verdicts(shell: Any) -> list[dict[str, Any]]:
    """For a later process that renders (the report): honour the run's verdict, never sign in.

    An account the scan found unusable is marked unusable here too, by name and
    domain, so rendering neither signs in as it again nor probes a CA with it.
    Returns the records used. Never raises.
    """
    records = recorded_check_records(shell)
    try:
        for record in records:
            if record.get("status") not in UNUSABLE_STATUSES:
                continue
            cred = _store.get_for_verification(domain=str(record.get("domain") or ""))
            if cred is not None and _bare_name(cred.username).casefold() == str(
                record.get("principal") or ""
            ).casefold():
                _store.mark_unusable(cred)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return records


_STALE_DROPPED_ATTR = "_cleanup_account_check_stale_dropped"


def _drop_stale_records(shell: Any) -> None:
    """Once per process: forget a persisted verdict whose account is no longer supplied.

    A record an earlier scan persisted describes THAT scan's account. When the
    account was removed or renamed since, the record would make the next report
    state a problem with an account nobody supplies any more. Runs before this
    process checks anything, so nothing is marked unusable yet.
    """
    if getattr(shell, _STALE_DROPPED_ATTR, False):
        return
    try:
        setattr(shell, _STALE_DROPPED_ATTR, True)
    except Exception:  # noqa: BLE001
        pass
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return
    for key, entry in domains_data.items():
        if not isinstance(entry, dict) or CLEANUP_ACCOUNT_CHECK_KEY not in entry:
            continue
        record = entry.get(CLEANUP_ACCOUNT_CHECK_KEY)
        cred = _store.get_for_verification(domain=str(key))
        principal = str(record.get("principal") or "") if isinstance(record, dict) else ""
        if cred is None or _bare_name(cred.username).casefold() != principal.casefold():
            entry.pop(CLEANUP_ACCOUNT_CHECK_KEY, None)


def _domain_entry(shell: Any, domain: str) -> Optional[dict[str, Any]]:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    for key, value in domains_data.items():
        if _norm(key) == _norm(domain) and isinstance(value, dict):
            return value
    return None


def _domain_key(shell: Any, domain: str) -> Optional[str]:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    for key in domains_data:
        if _norm(key) == _norm(domain):
            return str(key)
    return None


def _scan_reader(
    shell: Any, domain: str, auth_username: Optional[str], auth_password: Optional[str]
) -> Optional[tuple[str, str]]:
    """The scan credential that reads ``domain``, or ``None`` (the check then waits)."""
    if auth_username and auth_password:
        return auth_username, auth_password
    entry = _domain_entry(shell, domain)
    if entry is None:
        return None
    from adscan_core.domain_auth_state import is_authenticated_state  # noqa: PLC0415
    from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
        resolve_principal_secret_pair,
    )

    if not is_authenticated_state(entry.get("auth")):
        return None
    username, secret = resolve_principal_secret_pair(
        getattr(shell, "domains_data", {}), domain=_domain_key(shell, domain) or domain
    )
    if not username or not secret:
        return None
    return username, secret


def _first_int(values: Any) -> Optional[int]:
    for value in values or ():
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            continue
    return None


def _attr(entry: dict[str, list[str]], name: str) -> list[str]:
    for key, values in entry.items():
        if str(key).casefold() == name.casefold():
            return list(values or ())
    return []


def _pwd_last_set_is_zero(values: list[str]) -> Optional[bool]:
    """``pwdLastSet`` = 0 means "must change at next logon" (raw integer or epoch date)."""
    if not values:
        return None
    text = str(values[0]).strip()
    if text in ("0", ""):
        return True
    if text.startswith("1601-01-01"):
        return True
    return False


def _read_account_state(
    shell: Any, principal: str, domain: str, reader: tuple[str, str]
) -> AccountState:
    """Look the account up in ``domain`` with the scan's credential. Never raises."""
    from adscan_internal.services.ldap_query_service import (  # noqa: PLC0415
        query_shell_ldap_entries,
    )
    from adscan_internal.services.native_group_membership import (  # noqa: PLC0415
        escape_ldap_filter_value,
    )

    key = _domain_key(shell, domain) or domain
    try:
        entries = query_shell_ldap_entries(
            shell,
            domain=key,
            ldap_filter=f"(sAMAccountName={escape_ldap_filter_value(principal)})",
            attributes=list(_STATE_ATTRIBUTES),
            auth_username=reader[0],
            auth_password=reader[1],
            operation_name="Cleanup account lookup",
        )
    except Exception as exc:  # noqa: BLE001 - an unread state falls to the sign-in
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        entries = None
    if entries is None:
        return AccountState(read=False, domain=domain)
    if not entries:
        return AccountState(read=True, found=False, domain=domain)
    entry = entries[0]
    dn = next(iter(_attr(entry, "distinguishedName")), "")
    computed: Optional[int] = None
    if dn:
        try:
            computed_entries = query_shell_ldap_entries(
                shell,
                domain=key,
                ldap_filter="(objectClass=*)",
                attributes=[_COMPUTED_ATTRIBUTE],
                auth_username=reader[0],
                auth_password=reader[1],
                operation_name="Cleanup account state",
                search_base=dn,
                search_scope="BASE",
            )
        except Exception as exc:  # noqa: BLE001 - the lock and expiry bits stay unknown
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            computed_entries = None
        if computed_entries:
            computed = _first_int(_attr(computed_entries[0], _COMPUTED_ATTRIBUTE))
    return AccountState(
        read=True,
        found=True,
        domain=domain,
        uac=_first_int(_attr(entry, "userAccountControl")),
        computed=computed,
        must_change=_pwd_last_set_is_zero(_attr(entry, "pwdLastSet")),
    )


def classify_account_state(state: AccountState) -> Optional[str]:
    """The verdict the directory read alone gives, or ``None`` (a sign-in is needed).

    Only states the directory reports with certainty: an absent object, the
    disabled bit, the computed lockout and password-expired bits, and a zero
    ``pwdLastSet``.
    """
    if not state.read:
        return None
    if not state.found:
        return STATUS_USER_NOT_FOUND
    if state.uac is not None and state.uac & _UF_ACCOUNTDISABLE:
        return STATUS_ACCOUNT_DISABLED
    if state.computed is not None and state.computed & _UF_LOCKOUT:
        return STATUS_ACCOUNT_LOCKED
    if state.must_change:
        return STATUS_PASSWORD_MUST_CHANGE
    if state.computed is not None and state.computed & _UF_PASSWORD_EXPIRED:
        return STATUS_PASSWORD_EXPIRED
    return None


def classify_sign_in(result: Any, state: Optional[AccountState] = None) -> tuple[str, str]:
    """``(status, reason)`` for one ``CredentialVerificationResult``.

    Uses the directory read to sharpen what Kerberos alone cannot tell apart:
    ``KDC_ERR_KEY_EXPIRED`` is both "expired" and "must change", and
    ``KDC_ERR_CLIENT_REVOKED`` also covers an expired account or a sign-in
    restriction when the read showed the account neither disabled nor locked.
    """
    from adscan_internal.services.credential_service import CredentialStatus  # noqa: PLC0415

    if getattr(result, "skipped_for_lockout", False):
        return STATUS_NOT_CHECKED, REASON_LOCKOUT_GUARD
    status = getattr(result, "status", None)
    definitive = bool(getattr(result, "verdict_is_definitive", False))
    known_clean = bool(
        state is not None
        and state.read
        and state.found
        and state.uac is not None
        and not state.uac & _UF_ACCOUNTDISABLE
        and state.computed is not None
        and not state.computed & _UF_LOCKOUT
    )
    if status == CredentialStatus.VALID:
        return STATUS_VERIFIED, ""
    if status == CredentialStatus.USER_NOT_FOUND:
        return STATUS_USER_NOT_FOUND, ""
    if status == CredentialStatus.INVALID:
        return (STATUS_INVALID_SECRET, "") if definitive else (STATUS_NOT_CHECKED, REASON_UNCLASSIFIED)
    if status == CredentialStatus.PASSWORD_EXPIRED:
        return STATUS_PASSWORD_EXPIRED, ""
    if status == CredentialStatus.PASSWORD_MUST_CHANGE:
        if state is not None and state.read and state.found and state.must_change is False:
            return STATUS_PASSWORD_EXPIRED, ""
        return STATUS_PASSWORD_MUST_CHANGE, ""
    if status in (CredentialStatus.ACCOUNT_DISABLED, CredentialStatus.ACCOUNT_LOCKED):
        if known_clean:
            return STATUS_ACCOUNT_RESTRICTION, ""
        return (
            (STATUS_ACCOUNT_DISABLED, "")
            if status == CredentialStatus.ACCOUNT_DISABLED
            else (STATUS_ACCOUNT_LOCKED, "")
        )
    if status == CredentialStatus.ACCOUNT_RESTRICTION:
        return STATUS_ACCOUNT_RESTRICTION, ""
    if status == CredentialStatus.TIMEOUT:
        return STATUS_DC_UNREACHABLE, ""
    message = str(getattr(result, "error_message", "") or "").lower()
    if "clock skew" in message:
        return STATUS_NOT_CHECKED, REASON_CLOCK_SKEW
    if "kdc unreachable" in message or "kdc address not set" in message:
        return STATUS_DC_UNREACHABLE, ""
    return STATUS_NOT_CHECKED, REASON_UNCLASSIFIED


def _looks_like_nt_hash(secret: str) -> bool:
    text = str(secret or "").strip()
    if ":" in text and len(text) == 65:
        text = text.split(":", 1)[1]
    return len(text) == 32 and all(c in "0123456789abcdefABCDEF" for c in text)


def _sign_in_once(shell: Any, cred: Any, home: str) -> Any:
    """ONE sign-in as the cleanup account through the guarded Kerberos verification."""
    from adscan_core.async_bridge import run_async_sync  # noqa: PLC0415
    from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415
    from adscan_internal.services.credential_service import CredentialService  # noqa: PLC0415
    from adscan_internal.services.domain_posture import get_posture  # noqa: PLC0415

    entry = _domain_entry(shell, home) or {}
    kdc_ip = resolve_dc_ip(entry) or ""
    if kdc_ip:
        try:
            from adscan_internal.services.dc_time import (  # noqa: PLC0415
                ensure_clock_synced_for_target,
            )

            run_async_sync(ensure_clock_synced_for_target(home, kdc_ip))
        except Exception as exc:  # noqa: BLE001 - best-effort; skew is reported if it bites
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    try:
        posture = get_posture(getattr(shell, "domains_data", {}), domain=_domain_key(shell, home) or home)
    except Exception:  # noqa: BLE001 - no snapshot prunes nothing
        posture = None
    secret = str(getattr(cred, "secret", "") or "")
    result = CredentialService()._verify_via_kerberos_sync(  # pylint: disable=protected-access
        domain=home,
        kdc_ip=kdc_ip,
        username=_bare_name(getattr(cred, "username", "")),
        credential=secret,
        credential_type="hash" if _looks_like_nt_hash(secret) else "password",
        posture_snapshot=posture,
    )
    # The ticket proves the account works and nothing more: it is never stored,
    # so the cleanup account can never become an assessment credential.
    try:
        result.raw_output = None
    except Exception:  # noqa: BLE001
        pass
    return result


def _candidate_homes(shell: Any, cred: Any, domains: Iterable[str]) -> list[str]:
    stated = _norm(getattr(cred, "domain", ""))
    if stated and stated != _store.ANY_DOMAIN:
        return [stated]
    return [_norm(d) for d in domains if _norm(d)]


def _announce(record: dict[str, Any]) -> None:
    view = cleanup_account_check_view(
        {
            **record,
            "principal": mark_sensitive(record.get("principal", ""), "user"),
            "domain": mark_sensitive(record.get("domain", ""), "domain"),
        }
    )
    if not view.get("present"):
        return
    if record["status"] == STATUS_VERIFIED:
        print_success(view["line"])
    elif record["status"] in UNUSABLE_STATUSES:
        print_warning(view["line"])
    else:
        print_info(view["line"])


def _persist(shell: Any, record: dict[str, Any]) -> None:
    entry = _domain_entry(shell, record.get("domain", ""))
    if entry is not None:
        entry[CLEANUP_ACCOUNT_CHECK_KEY] = dict(record)


def _check_one(
    shell: Any,
    cred: Any,
    homes: list[str],
    *,
    auth_username: Optional[str],
    auth_password: Optional[str],
) -> Optional[dict[str, Any]]:
    """Check one credential. ``None`` when no scan credential can read it yet."""
    principal = _bare_name(getattr(cred, "username", ""))
    readable = [
        (home, reader)
        for home in homes
        for reader in [_scan_reader(shell, home, auth_username, auth_password)]
        if reader is not None
    ]
    if not readable:
        print_info_debug(
            "cleanup-account-check deferred: no verified scan credential yet for "
            f"{mark_sensitive(','.join(homes), 'domain')}"
        )
        return None
    state: Optional[AccountState] = None
    all_read_absent = True
    for home, reader in readable:
        candidate = _read_account_state(shell, principal, home, reader)
        if candidate.read and candidate.found:
            state = candidate
            all_read_absent = False
            break
        if not candidate.read:
            all_read_absent = False
    home = state.domain if state is not None else readable[0][0]
    if state is None and all_read_absent and len(readable) == len(homes):
        status, reason, signed_in = STATUS_USER_NOT_FOUND, "", False
    else:
        pre = classify_account_state(state) if state is not None else None
        if pre is not None:
            status, reason, signed_in = pre, "", False
        else:
            result = _sign_in_once(shell, cred, home)
            status, reason = classify_sign_in(result, state)
            signed_in = not getattr(result, "skipped_for_lockout", False)
    print_info_debug(
        f"cleanup-account-check principal={mark_sensitive(principal, 'user')} "
        f"domain={mark_sensitive(home, 'domain')} status={status} reason={reason or '-'} "
        f"directory_read={'yes' if state is not None else 'no'} signed_in={signed_in}"
    )
    return build_cleanup_account_check(
        status=status,
        principal=principal,
        domain=home,
        checked_at=_now_iso(),
        reason=reason,
        signed_in=signed_in,
    )


def verify_cleanup_accounts(
    shell: Any,
    *,
    domains: Optional[Iterable[str]] = None,
    auth_username: Optional[str] = None,
    auth_password: Optional[str] = None,
    announce: bool = True,
) -> list[dict[str, Any]]:
    """Check every supplied cleanup account that serves ``domains``, once per credential.

    Args:
        shell: The session shell.
        domains: The run's in-scope domains (default: the engagement scope's,
            else the session domain).
        auth_username / auth_password: The scan credential, for a caller that
            holds it without having stored it in ``domains_data`` (the doctor).
        announce: Print the operator line for a new verdict.

    Returns:
        This run's records (all of them, including earlier ones). Never raises.
    """
    try:
        if domains is None:
            from adscan_internal.services.cleanup_capability import (  # noqa: PLC0415
                in_scope_domains,
            )

            domains = in_scope_domains(shell) or [getattr(shell, "domain", "") or ""]
        domain_list = [d for d in (_norm(x) for x in domains) if d]
        _drop_stale_records(shell)
        memo = _memo(shell)
        changed = False
        seen: set[str] = set()
        for domain in domain_list:
            cred = _store.get_for_verification(domain=domain)
            if cred is None:
                continue
            homes = _candidate_homes(shell, cred, domain_list) or [domain]
            fingerprint = _fingerprint(cred, ",".join(homes))
            if fingerprint in seen or fingerprint in memo:
                continue
            seen.add(fingerprint)
            record = _check_one(
                shell, cred, homes, auth_username=auth_username, auth_password=auth_password
            )
            if record is None:
                continue
            memo[fingerprint] = record
            _persist(shell, record)
            if announce:
                _announce(record)
            if record["status"] in UNUSABLE_STATUSES:
                _store.mark_unusable(cred)
                changed = True
        if changed:
            from adscan_internal.services.revert_permission import (  # noqa: PLC0415
                refresh_policy_revert_permission,
            )

            refresh_policy_revert_permission(shell)
    except Exception as exc:  # noqa: BLE001 - a check never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return account_check_records(shell)
