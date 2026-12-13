"""Settle write-ahead intents by READING the client's directory. No auto-revert.

A run that is killed (SIGKILL, power cut, the memory sentinel's exit) never
reaches its exit cleanup. Its records stay on disk: changes it confirmed, and,
since write-ahead (``services/write_intent``), changes it was IN THE MIDDLE OF
making, recorded as ``write_state="intent"``. An intent has to be settled by
READING the directory before anything is said about it: the write landed
(confirmed), it did not (the record is dropped: ADscan changed nothing), or the
read was impossible (manual, reason ``write_outcome_unknown``).

Founder decision 2026-11-25 (feedback-never-auto-revert-leftover-changes):
ADscan NEVER reverts a change an interrupted run left in the environment on its
own. This module only SETTLES intents by reading; it does not revert:

* the end-of-run pass calls :func:`resolve_open_intents` with ``own_only=True``
  to settle THIS run's own unproven writes (reading changes nothing);
* the operator reviews and reverts LEFTOVER (inherited) changes deliberately
  through ``services/interrupted_change_review`` (the ``revert_interrupted``
  verb and the platform's pending-changes page), which probes the target
  domain's DC for reachability first and uses these same readers.

The ledger keeps DETECTING leftover changes unchanged; nothing here reverts at
worker boot, at CLI session start, or at the next scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

__all__ = [
    "INTENT_READERS",
    "NOT_REVERTIBLE_KINDS",
    "OUTCOME_APPLIED",
    "OUTCOME_NOT_APPLIED",
    "OUTCOME_UNKNOWN",
    "RecoveryResult",
    "observe_intent",
    "resolve_open_intents",
    "settle_one_intent",
]

OUTCOME_APPLIED = "applied"
OUTCOME_NOT_APPLIED = "not_applied"
OUTCOME_UNKNOWN = "unknown"

#: Kinds with nothing to revert once applied: the change is disclosed manual.
NOT_REVERTIBLE_KINDS = frozenset({"password_changed", "object_restored"})

Reader = Callable[[Any, dict[str, Any]], "tuple[Optional[bool], dict[str, Any]]"]


@dataclass
class RecoveryResult:
    """What the session-start recovery found and did."""

    inherited: int = 0
    applied: int = 0
    not_applied: int = 0
    unknown: int = 0
    reverted: int = 0
    kinds: dict[str, int] = field(default_factory=dict)


# ── Directory readers: (conn, entry) -> (landed?, learned detail) ─────────────


def _detail(entry: dict[str, Any]) -> dict[str, Any]:
    detail = entry.get("detail")
    return detail if isinstance(detail, dict) else {}


def _read_dacl(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    from collections import Counter  # noqa: PLC0415

    from adscan_internal.services import dacl_ace_identity as _ident  # noqa: PLC0415
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        _read_attr_values,
        resolve_object_dn,
    )
    from adscan_internal.services.ldap_transport_service import (  # noqa: PLC0415
        SD_FLAGS_DACL_CONTROL,
    )
    from winacl.dtyp.security_descriptor import SECURITY_DESCRIPTOR  # noqa: PLC0415

    detail = _detail(entry)
    added = _ident.identities_from_records(detail.get("added_aces"))
    if not added:
        return None, {}
    dn = str(detail.get("target_dn") or "") or resolve_object_dn(
        conn, str(detail.get("target_object") or entry.get("target") or "")
    )
    if not dn:
        return None, {}
    raw = _read_attr_values(conn, dn, "nTSecurityDescriptor", controls=SD_FLAGS_DACL_CONTROL)
    if not raw or not isinstance(raw[0], bytes):
        return None, {}
    sd = SECURITY_DESCRIPTOR.from_bytes(raw[0])
    current = Counter(
        _ident.explicit_trustee_aces(list(sd.Dacl.aces) if sd.Dacl else [], added[0].trustee_sid)
    )
    before = Counter(_ident.identities_from_records(detail.get("pre_trustee_aces")))
    landed = all(current[ident] > before[ident] for ident in set(added))
    return landed, {}


def _read_owner(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        _read_attr_values,
        resolve_object_dn,
    )
    from adscan_internal.services.ldap_transport_service import (  # noqa: PLC0415
        SD_FLAGS_OWNER_CONTROL,
    )
    from winacl.dtyp.security_descriptor import SECURITY_DESCRIPTOR  # noqa: PLC0415

    detail = _detail(entry)
    new_owner = str(detail.get("new_owner_sid") or "").upper()
    original = str(detail.get("original_owner_sid") or "").upper()
    dn = str(detail.get("target_dn") or "") or resolve_object_dn(conn, str(entry.get("target") or ""))
    if not dn or not new_owner:
        return None, {}
    raw = _read_attr_values(conn, dn, "nTSecurityDescriptor", controls=SD_FLAGS_OWNER_CONTROL)
    if not raw or not isinstance(raw[0], bytes):
        return None, {}
    owner = str(SECURITY_DESCRIPTOR.from_bytes(raw[0]).Owner or "").upper()
    if owner == new_owner:
        return True, {}
    if original and owner == original:
        return False, {}
    return None, {}


def _values(conn: Any, dn: str, attribute: str) -> list[str]:
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        read_attribute_strings,
    )

    return [v.lower() for v in read_attribute_strings(conn, dn, attribute)]


def _dn_of(conn: Any, identity: str, *, group: bool = False) -> str:
    from adscan_internal.services.cleanup_verification import resolve_object_dn  # noqa: PLC0415

    return str(resolve_object_dn(conn, identity, group=group) or "")


def _read_spn(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    detail = _detail(entry)
    spn = str(detail.get("spn") or "").lower()
    dn = _dn_of(conn, str(detail.get("target_user") or entry.get("target") or ""))
    if not spn or not dn:
        return None, {}
    return spn in _values(conn, dn, "servicePrincipalName"), {}


def _read_membership(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    detail = _detail(entry)
    group_dn = str(detail.get("group_dn") or "") or _dn_of(
        conn, str(detail.get("target_group") or detail.get("group") or ""), group=True
    )
    member_dn = str(detail.get("member_dn") or "") or _dn_of(
        conn, str(detail.get("added_user") or detail.get("username") or "")
    )
    if not group_dn or not member_dn:
        return None, {}
    return member_dn.lower() in _values(conn, group_dn, "member"), {}


def _read_key_credential(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    detail = _detail(entry)
    value = str(detail.get("added_key_credential_value") or "").lower()
    dn = str(detail.get("target_dn") or "") or _dn_of(
        conn, str(detail.get("target_user") or entry.get("target") or "")
    )
    if not value or not dn:
        return None, {}
    return any(value in v for v in _values(conn, dn, "msDS-KeyCredentialLink")), {}


def _read_rbcd(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    from adscan_internal.services.cleanup_verification import verify_rbcd_removed  # noqa: PLC0415

    detail = _detail(entry)
    dn = str(detail.get("target_dn") or "")
    actor = str(detail.get("actor_sid") or "")
    if not dn or not actor:
        return None, {}
    # verify_rbcd_removed is fail-closed (an error reads as "still there"), so a
    # True is a definite absence; a False is confirmed by a second, direct read.
    if verify_rbcd_removed(conn, target_dn=dn, delegate_sid=actor):
        return False, {}
    return (True, {}) if _values(conn, dn, "distinguishedName") else (None, {})


def _read_machine_account(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        _domain_dn,
        _escape_filter_value,
    )

    detail = _detail(entry)
    sam = str(detail.get("sam") or entry.get("target") or "").strip()
    base = _domain_dn(conn)
    if not sam or not base:
        return None, {}
    conn.search(
        search_base=base,
        search_filter=f"(&(objectClass=computer)(sAMAccountName={_escape_filter_value(sam)}))",
        attributes=["distinguishedName"],
    )
    entries = list(getattr(conn, "entries", []) or [])
    if not entries:
        return False, {}
    dn = str(getattr(entries[0], "entry_dn", "") or "")
    return True, ({"dn": dn} if dn else {})


def _read_account_enabled(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    detail = _detail(entry)
    prior = detail.get("prior_uac")
    dn = _dn_of(conn, str(detail.get("target_object") or entry.get("target") or ""))
    values = _values(conn, dn, "userAccountControl") if dn else []
    if not values or not isinstance(prior, int) or not prior & 0x2:
        return None, {}
    return not int(values[0]) & 0x2, {}


def _read_object_restored(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    restored_dn = str(_detail(entry).get("restored_dn") or "")
    if not restored_dn:
        return None, {}
    return bool(_values(conn, restored_dn, "distinguishedName")), {}


def _read_password_changed(conn: Any, entry: dict[str, Any]) -> tuple[Optional[bool], dict[str, Any]]:
    from datetime import UTC, datetime  # noqa: PLC0415

    detail = _detail(entry)
    dn = _dn_of(conn, str(detail.get("target_user") or entry.get("target") or ""))
    values = _values(conn, dn, "pwdLastSet") if dn else []
    registered = str(entry.get("registered_at") or "")
    if not values or not registered:
        return None, {}
    try:
        filetime = int(values[0])
        changed_at = datetime(1601, 1, 1, tzinfo=UTC).timestamp() + filetime / 10_000_000
        started = datetime.fromisoformat(registered).timestamp()
    except (ValueError, OverflowError):
        return None, {}
    return changed_at >= started, {}


#: How each write-ahead kind is read back. A kind missing here cannot be settled
#: from the directory and stays manual with ``write_outcome_unknown``.
INTENT_READERS: dict[str, Reader] = {
    "dacl_ace_added": _read_dacl,
    "owner_changed": _read_owner,
    "spn_added": _read_spn,
    "group_membership_added": _read_membership,
    "group_membership_changed": _read_membership,
    "shadow_credentials_added": _read_key_credential,
    "rbcd_delegation_added": _read_rbcd,
    "machine_account_created": _read_machine_account,
    "computer_account_created": _read_machine_account,
    "account_enabled": _read_account_enabled,
    "object_restored": _read_object_restored,
    "password_changed": _read_password_changed,
}


def observe_intent(
    shell: Any, entry: dict[str, Any], *, reader: Optional[Reader] = None
) -> tuple[str, dict[str, Any]]:
    """Read the directory to tell whether a change is there. Never raises.

    With no ``reader`` the kind's :data:`INTENT_READERS` entry is used (did an
    intent's write land?). The pending-change check passes its own reader (is a
    confirmed change still in place?): same accounts, same loop. Tries the
    accounts of the shared revert precedence in order until one can read; any
    failure to read is ``unknown``, never "not applied".
    """
    reader = reader or INTENT_READERS.get(str(entry.get("kind") or ""))
    if reader is None:
        return OUTCOME_UNKNOWN, {}
    try:
        from adscan_internal.services.acl_change_cleanup_service import (  # noqa: PLC0415
            _build_verification_conn,
            _resolve_pdc,
            revert_credentials_for_action,
        )

        detail = _detail(entry)
        domain = str(detail.get("executor_auth_domain") or entry.get("domain") or "")
        target_domain = str(detail.get("target_domain") or entry.get("domain") or domain)
        action = {
            "kind": entry.get("kind"),
            "exec_username": detail.get("exec_username") or detail.get("executor_username"),
        }
        pdc_host = _resolve_pdc(shell, target_domain)
        for credential in revert_credentials_for_action(
            shell, action=action, domain=domain, target_domain=target_domain
        ):
            conn, reason = _build_verification_conn(
                shell, credential=credential, domain=domain,
                target_domain=target_domain, pdc_host=pdc_host,
            )
            if conn is None:
                print_info_debug(f"interrupted-change read skipped: {reason}")
                continue
            try:
                with conn as live:
                    landed, learned = reader(live, entry)
            except Exception as exc:  # noqa: BLE001 - try the next account
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                continue
            if landed is True:
                return OUTCOME_APPLIED, learned
            if landed is False:
                return OUTCOME_NOT_APPLIED, learned
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return OUTCOME_UNKNOWN, {}


def _is_intent(entry: dict[str, Any]) -> bool:
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        WRITE_STATE_INTENT,
        WRITE_STATE_KEY,
    )

    return entry.get(WRITE_STATE_KEY) == WRITE_STATE_INTENT


def _settle_not_revertible(ledger: Any, entry: dict[str, Any]) -> None:
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415

    kind = str(entry.get("kind") or "")
    reason = (
        _tax.MANUAL_REASON_ORIGINAL_SECRET_UNKNOWN
        if kind == _tax.KIND_PASSWORD_CHANGED
        else _tax.MANUAL_REASON_NOT_ATTEMPTED
    )
    ledger.mark_manual_required(
        str(entry.get("change_id") or ""),
        reason=reason,
        remediation_command=_tax.remediation_for_entry(entry),
        remediation_object_dn=str(_detail(entry).get("restored_dn") or entry.get("target") or ""),
    )


def resolve_open_intents(
    shell: Any,
    ledger: Any,
    *,
    observe: Optional[Callable[[Any, dict[str, Any]], tuple[str, dict[str, Any]]]] = None,
    inherited_only: bool = False,
    own_only: bool = False,
    result: Optional[RecoveryResult] = None,
) -> RecoveryResult:
    """Settle open write-ahead intents by reading the directory. Never reverts.

    ``inherited_only`` takes only intents an earlier session left (the operator
    review); ``own_only`` takes only this run's own intents whose write was
    never proven (the end-of-run pass, which must never touch leftover changes).
    Reading the directory changes nothing. Never raises.
    """
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        change_is_inherited,
    )

    result = result or RecoveryResult()
    observe = observe or observe_intent
    for entry in list(ledger.get_changes()):
        if not _is_intent(entry):
            continue
        inherited = change_is_inherited(entry)
        if (inherited_only and not inherited) or (own_only and inherited):
            continue
        settle_one_intent(shell, ledger, entry, observe=observe, result=result)
    return result


def settle_one_intent(
    shell: Any,
    ledger: Any,
    entry: dict[str, Any],
    *,
    observe: Optional[Callable[[Any, dict[str, Any]], tuple[str, dict[str, Any]]]] = None,
    result: Optional[RecoveryResult] = None,
) -> RecoveryResult:
    """Settle ONE write-ahead intent by reading the directory. Never raises.

    The caller is responsible for deciding the record should be read now (e.g.
    the operator review reads only entries whose target domain's DC answered a
    reachability probe). A record already settled ``manual_required`` is left as
    is.
    """
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415

    result = result or RecoveryResult()
    observe = observe or observe_intent
    if str(entry.get("revert_status") or "") == _tax.STATUS_MANUAL_REQUIRED:
        return result
    change_id = str(entry.get("change_id") or "")
    try:
        outcome, learned = observe(shell, entry)
        if outcome == OUTCOME_NOT_APPLIED:
            ledger.discard_change(change_id)
            result.not_applied += 1
            return result
        if outcome == OUTCOME_APPLIED:
            ledger.confirm_write(change_id, detail=learned)
            result.applied += 1
            refreshed = ledger.get_change(change_id) or entry
            if str(refreshed.get("kind") or "") in NOT_REVERTIBLE_KINDS:
                _settle_not_revertible(ledger, refreshed)
            return result
        result.unknown += 1
        ledger.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_WRITE_OUTCOME_UNKNOWN,
            remediation_command=_tax.remediation_for_entry(entry),
            remediation_object_dn=str(
                _detail(entry).get("target_dn") or entry.get("target") or ""
            ),
            error=(
                "The session ended while this change was being made, and the directory "
                "could not be read to tell whether it was applied."
            ),
        )
    except Exception as exc:  # noqa: BLE001 - one record never blocks the rest
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return result
