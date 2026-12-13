"""Was a failed attack step refused because of the CREDENTIAL it ran with?

A route proves itself with its own material, so a step first runs as the route's
own actor. When that attempt fails, the executor may run the step ONCE more with
material another route produced (the foreign reserve), but only when a different
identity could change the outcome: the failure was about the credential (the
sign-in was refused, the account is disabled or locked, the ticket was rejected or
has expired, NTLM is refused for that principal). A failure on the TARGET or the
technique side (the operation was denied, the object does not exist, the service
is unavailable, a policy, scope or safety refusal) would fail the same way as any
identity, so it is never retried.

This module answers that one question and owns no classifier of its own. It reads:

* the sign-in ledger every transport already feeds
  (``adscan_core.auth_attempt_guard``: the domain rejected this exact secret, or
  reported the account unusable);
* the per-host logon-denial record (``credential_store_service.is_logon_denied``);
* the failure text the branch reported, through the existing classifiers
  (``auth_error_classification.is_credential_rejection_error`` and the verdict
  tables of ``adscan_core.auth_outcome``).
"""

from __future__ import annotations

from typing import Any

from adscan_core import auth_attempt_guard, telemetry
from adscan_core.auth_outcome import (
    AuthOutcome,
    classify_kerberos_as,
    classify_ldap_bind,
    classify_ntlm_status,
)
from adscan_core.rich_output import print_exception

__all__ = ["credential_side_failure", "reserve_attempt_refusal"]

#: Kerberos answers about the ticket or the client's credential itself. A different
#: identity presents a different ticket, so these are worth one retry. Clock skew, an
#: encryption type, a realm or a KDC policy is about the exchange, not the identity.
_TICKET_SIDE_KERBEROS_ERRORS: tuple[str, ...] = (
    "KRB_AP_ERR_TKT_EXPIRED",
    "KRB_AP_ERR_MODIFIED",
    "KDC_ERR_PREAUTH_FAILED",
    "KDC_ERR_CLIENT_REVOKED",
    "KDC_ERR_KEY_EXPIRED",
    "KDC_ERR_C_PRINCIPAL_UNKNOWN",
)

#: NTSTATUS answers that refuse THIS principal's sign-in without judging its secret
#: (the verdict table files them under method or configuration): NTLM refused for
#: the account or by policy, and a logon right the account does not hold on the host.
_PRINCIPAL_SIDE_NTSTATUS: tuple[str, ...] = (
    "STATUS_NTLM_BLOCKED",
    "STATUS_ACCOUNT_RESTRICTION",
    "STATUS_LOGON_TYPE_NOT_GRANTED",
    "STATUS_INVALID_LOGON_HOURS",
    "STATUS_INVALID_WORKSTATION",
)


def _realm(domain: str, host: str | None, islocal: str) -> str:
    if str(islocal or "").strip().lower() == "true" and str(host or "").strip():
        return auth_attempt_guard.local_realm(str(host))
    return str(domain or "")


def _from_failure_text(reason: str) -> str | None:
    """What the reported failure says about the credential, or ``None``."""
    text = str(reason or "").strip()
    if not text:
        return None
    from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
        is_credential_rejection_error,
        is_scope_egress_refusal,
    )

    if is_scope_egress_refusal(text):
        return None
    upper = text.upper()
    for name in _TICKET_SIDE_KERBEROS_ERRORS:
        if name in upper:
            verdict = classify_kerberos_as(name)
            if verdict.outcome is not AuthOutcome.UNKNOWN:
                return verdict.reason or name
    ntlm = classify_ntlm_status(text)
    if ntlm.outcome in (AuthOutcome.WRONG_SECRET, AuthOutcome.ACCOUNT_STATE):
        return ntlm.reason
    if ntlm.outcome is AuthOutcome.METHOD_OR_CONFIG and any(
        name in upper for name in _PRINCIPAL_SIDE_NTSTATUS
    ):
        return ntlm.reason
    ldap = classify_ldap_bind(text)
    if ldap.outcome in (AuthOutcome.WRONG_SECRET, AuthOutcome.ACCOUNT_STATE):
        return ldap.reason
    if is_credential_rejection_error(text):
        return "the sign-in was refused"
    return None


def credential_side_failure(
    shell: Any,
    *,
    domain: str,
    username: str,
    secret: str | None,
    host: str | None = None,
    islocal: str = "false",
    reason: str | None = None,
) -> str | None:
    """Why the failed step's CREDENTIAL was refused, or ``None``.

    ``None`` means nothing says the credential was the problem: the step failed on
    the target or the technique side (or for an unknown cause), and running it as
    another identity is not justified. A returned string is the cause in the
    domain's own words ("pre-authentication failed", "logon failure", "disabled or
    locked out", "ticket expired"), for the operator and the step's notes.

    Args:
        shell: The session shell (``domains_data`` holds the logon-denial record).
        domain: The domain the step ran in.
        username: The principal the failed attempt ran as.
        secret: The password, hash or ccache path it used.
        host: The host the step authenticated to, when it has one.
        islocal: ``"true"`` when the principal is local to ``host``.
        reason: The failure text the branch reported, when it has one.
    """
    principal = str(username or "").strip()
    if not principal:
        return None
    try:
        realm = _realm(domain, host, islocal)
        unusable = auth_attempt_guard.unusable_reason(realm, principal)
        if unusable:
            return unusable
        rejected = auth_attempt_guard.secret_rejection(realm, principal, secret)
        if rejected is not None:
            return rejected or "the sign-in was refused"
        if host:
            from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
                is_logon_denied,
            )

            domains_data = getattr(shell, "domains_data", None)
            if isinstance(domains_data, dict) and is_logon_denied(
                domains_data, domain, principal=principal, host=str(host)
            ):
                return "logon type not granted"
        return _from_failure_text(str(reason or ""))
    except Exception as exc:  # noqa: BLE001 - an unreadable cause is "not the credential"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def reserve_attempt_refusal(
    *, domain: str, username: str, secret: str | None, host: str | None, islocal: str
) -> str | None:
    """Why the sign-in guard refuses a retry as ``username``, or ``None`` to go ahead.

    The retry is one more sign-in as a different principal, so it passes the same
    lockout guard as any other (a ticket carries no password and is not a counted
    sign-in). A refusal means the retry is not sent.
    """
    value = str(secret or "")
    if not value or value.lower().endswith(".ccache"):
        return None
    try:
        auth_attempt_guard.check_attempt(_realm(domain, host, islocal), username, value)
    except auth_attempt_guard.AuthAttemptRefused as refusal:
        return str(refusal) or "the sign-in guard refused the attempt"
    return None
