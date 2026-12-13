"""Whether the client's cleanup account works, checked once before it is needed: ONE derivation.

The cleanup account (``cleanup_credential_store``) is the account a client hands
ADscan only to undo its own changes. A wrong password, an expired password, a
disabled, locked or missing account used to surface only when a revert failed
mid-scan, and the change then went to manual cleanup. The engine now checks the
account up front (``adscan_internal.services.cleanup_account_verification``):

1. it looks the account up with the SCAN's credential (an LDAP read, no sign-in
   as the cleanup account, so nothing touches its failed sign-in count). A
   missing, disabled, locked or expired account is answered here, with no
   sign-in at all;
2. otherwise it signs in as the account ONCE, through the normal Kerberos
   transport and the account-lockout guard (live headroom first, the scan
   policy's margin), and classifies the domain controller's answer.

This module is the ONE place the verdict is named and worded, for the operator
line at scan start, the doctor row the web form shows, the capability checklist
and the report. No renderer words a verdict itself.

Each message says what happened and what to do. The operator is the client's own
administrator, so the distinct answers Active Directory already gives (wrong
password, expired, must change, disabled, locked, restricted) are named
precisely rather than collapsed into "user or password incorrect".

Two kinds of outcome, never confused:

* **conclusive** (:data:`UNUSABLE_STATUSES`): the directory or the domain
  controller said the account cannot sign in. The account is unavailable for the
  rest of the run, which then runs as if no cleanup account had been supplied.
* **inconclusive** (:data:`INCONCLUSIVE_STATUSES`): ADscan could not tell (no
  domain controller answered, the lockout guard withheld the sign-in, an answer
  it does not recognise). The account was NOT proven wrong and stays available;
  a timeout is never reported as a wrong password.

Stdlib only, dependency-light: the web backend imports it directly.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.runtime import tr
from adscan_core.reporting.i18n.formatting import join_sentences

#: ``domains_data[<domain>]`` key, and the capability block key, of the record(s).
CLEANUP_ACCOUNT_CHECK_KEY = "cleanup_account_check"
#: Version of the persisted record shape (display only).
RECORD_VERSION = 1

STATUS_VERIFIED = "verified"
STATUS_USER_NOT_FOUND = "user_not_found"
STATUS_INVALID_SECRET = "invalid_secret"
STATUS_PASSWORD_EXPIRED = "password_expired"
STATUS_PASSWORD_MUST_CHANGE = "password_must_change"
STATUS_ACCOUNT_DISABLED = "account_disabled"
STATUS_ACCOUNT_LOCKED = "account_locked"
STATUS_ACCOUNT_RESTRICTION = "account_restriction"
STATUS_DC_UNREACHABLE = "dc_unreachable"
STATUS_NOT_CHECKED = "not_checked"

#: Why a ``not_checked`` verdict was not reached.
REASON_LOCKOUT_GUARD = "lockout_guard"
REASON_CLOCK_SKEW = "clock_skew"
REASON_UNCLASSIFIED = "unclassified"

#: The account cannot sign in: unavailable for the rest of the run.
UNUSABLE_STATUSES = frozenset(
    {
        STATUS_USER_NOT_FOUND,
        STATUS_INVALID_SECRET,
        STATUS_PASSWORD_EXPIRED,
        STATUS_PASSWORD_MUST_CHANGE,
        STATUS_ACCOUNT_DISABLED,
        STATUS_ACCOUNT_LOCKED,
        STATUS_ACCOUNT_RESTRICTION,
    }
)
#: ADscan could not tell: the account was not proven wrong and stays available.
INCONCLUSIVE_STATUSES = frozenset({STATUS_DC_UNREACHABLE, STATUS_NOT_CHECKED})
ALL_STATUSES = UNUSABLE_STATUSES | INCONCLUSIVE_STATUSES | {STATUS_VERIFIED}

TONE_GOOD = "good"
TONE_ERROR = "error"
TONE_CHECK = "check"


def build_cleanup_account_check(
    *,
    status: str,
    principal: str,
    domain: str,
    checked_at: str,
    reason: str = "",
    signed_in: bool = False,
) -> dict[str, Any]:
    """The persisted, JSON-safe record of one check. Never carries a secret.

    Args:
        status: One of :data:`ALL_STATUSES` (anything else is ``not_checked``).
        principal: The cleanup account's name as supplied.
        domain: The domain it was checked in.
        checked_at: ISO-8601 UTC time of the check (display only).
        reason: For ``not_checked``, one of the ``REASON_*`` values.
        signed_in: Whether the check sent a sign-in as the account (``False``
            when the directory read alone answered).
    """
    status = str(status or "")
    if status not in ALL_STATUSES:
        status = STATUS_NOT_CHECKED
        reason = reason or REASON_UNCLASSIFIED
    return {
        "version": RECORD_VERSION,
        "status": status,
        "principal": str(principal or ""),
        "domain": str(domain or "").strip().lower(),
        "checked_at": str(checked_at or ""),
        "reason": str(reason or "") if status == STATUS_NOT_CHECKED else "",
        "signed_in": bool(signed_in),
        "usable": status not in UNUSABLE_STATUSES,
        "conclusive": status not in INCONCLUSIVE_STATUSES,
    }


def _headline(status: str, reason: str, account: str, domain: str) -> str:
    if status == STATUS_VERIFIED:
        return tr("The cleanup account {account} signed in successfully.", account=account)
    if status == STATUS_USER_NOT_FOUND:
        return tr("The cleanup account {account} does not exist in {domain}.", account=account, domain=domain)
    if status == STATUS_INVALID_SECRET:
        return tr(
            "The domain controller rejected the password or NT hash entered for the cleanup account {account}.",
            account=account,
        )
    if status == STATUS_PASSWORD_EXPIRED:
        return tr("The password of the cleanup account {account} has expired.", account=account)
    if status == STATUS_PASSWORD_MUST_CHANGE:
        return tr(
            "The cleanup account {account} must change its password before it can sign in.", account=account
        )
    if status == STATUS_ACCOUNT_DISABLED:
        return tr("The cleanup account {account} is disabled in Active Directory.", account=account)
    if status == STATUS_ACCOUNT_LOCKED:
        return tr("The cleanup account {account} is locked out.", account=account)
    if status == STATUS_ACCOUNT_RESTRICTION:
        return tr(
            "The domain controller refused the cleanup account {account} because of an account restriction "
            "(allowed sign-in hours, allowed computers or an account expiry date).",
            account=account,
        )
    if status == STATUS_DC_UNREACHABLE:
        return tr(
            "ADscan could not reach a domain controller of {domain} to check the cleanup account {account}, "
            "so the account was not proven wrong.",
            account=account,
            domain=domain,
        )
    if reason == REASON_LOCKOUT_GUARD:
        return tr(
            "ADscan did not test the cleanup account {account}, because one more failed sign-in could lock it out.",
            account=account,
        )
    if reason == REASON_CLOCK_SKEW:
        return tr(
            "ADscan could not check the cleanup account {account}, because this machine's clock differs too much "
            "from the domain controller's, so the account was not proven wrong.",
            account=account,
        )
    return tr(
        "ADscan could not determine whether the cleanup account {account} works, so it was not proven wrong.",
        account=account,
    )


def _action(status: str, reason: str) -> str:
    if status == STATUS_VERIFIED:
        return tr("ADscan uses it only to undo its own changes.")
    if status == STATUS_USER_NOT_FOUND:
        return tr("Check the account name and the domain it belongs to, then enter it again.")
    if status == STATUS_INVALID_SECRET:
        return tr("Enter the account's current password or NT hash again. ADscan sent it once and does not retry.")
    if status == STATUS_PASSWORD_EXPIRED:
        return tr("Reset its password in Active Directory, then enter the new one.")
    if status == STATUS_PASSWORD_MUST_CHANGE:
        return tr(
            "Set a new password for it, or clear \"User must change password at next logon\", then enter that "
            "password."
        )
    if status == STATUS_ACCOUNT_DISABLED:
        return tr("Enable the account in Active Directory, or provide another one.")
    if status == STATUS_ACCOUNT_LOCKED:
        return tr("Clear the lockout in Active Directory, or wait for it to end, then check it again.")
    if status == STATUS_ACCOUNT_RESTRICTION:
        return tr("Lift the restriction for this account, or provide another one.")
    if status == STATUS_DC_UNREACHABLE:
        return tr(
            "ADscan keeps it for this scan. Check the network path to the domain controller, then check it again."
        )
    if reason == REASON_LOCKOUT_GUARD:
        return tr("ADscan keeps it for this scan. Check the account's failed sign-in count, then check it again.")
    if reason == REASON_CLOCK_SKEW:
        return tr("ADscan keeps it for this scan. Synchronise this machine's clock, then check it again.")
    return tr("ADscan keeps it for this scan.")


def cleanup_account_check_view(record: Any) -> dict[str, Any]:
    """The render shape every surface reads, or an empty view for no record.

    Keys: ``present``, ``status``, ``principal``, ``domain``, ``usable``,
    ``conclusive``, ``tone`` (``good`` / ``error`` / ``check``), ``headline``
    (what happened), ``action`` (what to do), ``consequence`` (what the run does
    without the account; empty unless unusable) and ``line`` (the three joined,
    for a one-line surface).
    """
    if not isinstance(record, Mapping) or not record.get("status"):
        return {"present": False}
    status = str(record.get("status") or "")
    if status not in ALL_STATUSES:
        status = STATUS_NOT_CHECKED
    reason = str(record.get("reason") or "")
    principal = str(record.get("principal") or "")
    domain = str(record.get("domain") or "")
    usable = status not in UNUSABLE_STATUSES
    conclusive = status not in INCONCLUSIVE_STATUSES
    headline = _headline(status, reason, principal, domain)
    action = _action(status, reason)
    consequence = (
        ""
        if usable
        else tr("This scan runs as if no cleanup account had been supplied, and it does not try the account again.")
    )
    tone = TONE_GOOD if status == STATUS_VERIFIED else (TONE_ERROR if not usable else TONE_CHECK)
    return {
        "present": True,
        "status": status,
        "principal": principal,
        "domain": domain,
        "usable": usable,
        "conclusive": conclusive,
        "tone": tone,
        "headline": headline,
        "action": action,
        "consequence": consequence,
        "line": join_sentences(part for part in (headline, action, consequence) if part),
    }


def cleanup_account_check_views(records: Iterable[Any]) -> list[dict[str, Any]]:
    """One view per record, in the order given, dropping empty ones."""
    out = []
    for record in records or ():
        view = cleanup_account_check_view(record)
        if view.get("present"):
            out.append(view)
    return out


def any_unusable(records: Iterable[Any]) -> bool:
    """Whether a supplied account was found unusable (a conclusive failure)."""
    return any(not view["usable"] for view in cleanup_account_check_views(records))
