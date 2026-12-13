"""Plain-language explanations for why an attack-path step did not complete.

The single source of truth that turns a protocol error (a Kerberos error name, an
LDAP result code, an NTSTATUS, a certificate-authority disposition) or an ADscan
readiness reason into two layers an operator and a client can both read:

* a high-level ``headline`` ("The domain controller did not accept certificate
  sign-in"), the ``detail`` that explains what that means, and a ``next_step``;
* the technical ``code`` it was derived from (``KDC_ERR_PADATA_TYPE_NOSUPP``).

The CLI renders it and embeds the same view in the execution event, so the web
shows the identical words. Every entry also names the coarse
:class:`~adscan_core.reporting.attack_step_reason_codes.ReasonCode` category it
belongs to, so the report and the web keep one vocabulary for the cause.

Rules every entry follows (Exposure-Validation doctrine and client-safe prose):

* It states what the environment answered, never that a security product
  stopped the step. A closed connection is "the remote host closed the
  connection", not "the EDR blocked it".
* No offensive-tool names, no em dashes. English only.
* An unknown error yields ``None`` from :func:`explain_failure`; callers fall
  back to the reason-code note and never invent a cause.

Pure data and string matching. No IO. Safe to import from ``adscan_core``, the
LITE runtime, the PRO renderer and the web backend.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from adscan_core.reporting.attack_step_reason_codes import (
    ReasonCode,
    normalize_reason_code,
    reason_code_client_note,
)
from adscan_core.reporting.i18n.runtime import gettext, gettext_noop
from adscan_core.reporting.step_outcome_note import step_outcome_note
from adscan_core.reporting.step_evidence import FAILED_STATUSES, is_failed_step
from adscan_core.reporting.i18n.formatting import join_sentences


@dataclass(frozen=True)
class FailureExplanation:
    """Two-layer explanation of a step that did not complete."""

    #: Canonical technical code shown in the technical layer.
    code: str
    #: Coarse cause category (a :class:`ReasonCode` value).
    reason_code: str
    #: One plain sentence: what happened, in the environment's terms.
    headline: str
    #: What it means for this step.
    detail: str
    #: What the operator can do next.
    next_step: str

    def to_view(self) -> dict[str, str]:
        """Return the render-ready dict carried in execution events."""
        return {
            "code": self.code,
            "reason_code": self.reason_code,
            "headline": self.headline,
            "detail": self.detail,
            "next_step": self.next_step,
        }


@dataclass(frozen=True)
class _Entry:
    code: str
    aliases: tuple[str, ...]
    reason_code: ReasonCode
    headline: str
    detail: str
    next_step: str


#: The readiness token for a delegation the KDC refused because it is
#: Kerberos-only (no protocol transition). Derived by
#: :func:`delegation_failure_code`, never from an error text.
KERBEROS_ONLY_DELEGATION = "kerberos_only_delegation"

#: SQL Server's own error text for a refused login, matched in a failure and
#: never shown (the entry's headline is what a client reads).
_MSSQL_LOGIN_FAILED_TEXT = "login failed for user"

_AUTH = ReasonCode.AUTH_FAILED
_UNREACHABLE = ReasonCode.TARGET_UNREACHABLE
_REJECTED = ReasonCode.REJECTED
_NOT_AUTOMATED = ReasonCode.NOT_AUTOMATED
_PRECONDITION = ReasonCode.PRECONDITION_MISSING
_NO_CALLBACK = ReasonCode.COERCION_NO_CALLBACK
_LISTENER = ReasonCode.LISTENER_UNAVAILABLE
_DUMP = ReasonCode.DUMP_FAILED
_CRED_NOT_RECOVERED = ReasonCode.CREDENTIAL_NOT_RECOVERED

#: The error texts and tokens each entry also matches (case-insensitive),
#: keyed by the entry's code. Matched in a failure, never shown to a client.
_ALIASES: dict[str, tuple[str, ...]] = {
    'KDC_ERR_PADATA_TYPE_NOSUPP': (
        "PADATA_TYPE_NOSUPP",
    ),
    'KDC_ERR_CLIENT_NOT_TRUSTED': (
        "CLIENT_NOT_TRUSTED",
    ),
    'KDC_ERR_INCONSISTENT_KEY_PURPOSE': (
        "INCONSISTENT_KEY_PURPOSE",
        "KDC_ERR_CERTIFICATE_MISMATCH",
    ),
    'KDC_ERR_PREAUTH_FAILED': (
        "PREAUTH_FAILED",
    ),
    'KDC_ERR_CLIENT_REVOKED': (
        "CLIENT_REVOKED",
    ),
    'KDC_ERR_KEY_EXPIRED': (
        "KEY_EXPIRED",
    ),
    'KDC_ERR_C_PRINCIPAL_UNKNOWN': (
        "C_PRINCIPAL_UNKNOWN",
    ),
    'KDC_ERR_S_PRINCIPAL_UNKNOWN': (
        "S_PRINCIPAL_UNKNOWN",
    ),
    'KDC_ERR_ETYPE_NOSUPP': (
        "ETYPE_NOSUPP",
        "ETYPE_NOTSUPP",
    ),
    'kerberos_only_delegation': (),
    'KDC_ERR_BADOPTION': (
        "ERR_BADOPTION",
    ),
    'KDC_ERR_POLICY': (
        "ERR_POLICY",
    ),
    'KDC_ERR_WRONG_REALM': (
        "ERR_WRONG_REALM",
    ),
    'KRB_AP_ERR_SKEW': (
        "AP_ERR_SKEW",
        "CLOCK SKEW TOO GREAT",
    ),
    'KRB_AP_ERR_MODIFIED': (
        "AP_ERR_MODIFIED",
    ),
    'KRB_AP_ERR_TKT_EXPIRED': (
        "TKT_EXPIRED",
    ),
    'CERTSRV_E_TEMPLATE_DENIED': (
        "TEMPLATE_DENIED",
        # The HRESULT and text the CA returns with its disposition.
        "0x80094012",
        "DO NOT ALLOW THE CURRENT USER TO ENROLL",
    ),
    'CERTSRV_E_UNSUPPORTED_CERT_TYPE': (
        "UNSUPPORTED_CERT_TYPE",
        # The CA's own disposition text and HRESULT, as the native enrollment
        # returns them ("Denied by Policy Module 0x80094800, The request was for
        # a certificate template that is not supported by the Active Directory
        # Certificate Services policy").
        "0x80094800",
        "NOT SUPPORTED BY THE ACTIVE DIRECTORY CERTIFICATE SERVICES POLICY",
    ),
    'CR_DISP_UNDER_SUBMISSION': (
        "UNDER_SUBMISSION",
        "REQUEST IS PENDING",
        "TAKEN UNDER SUBMISSION",
        "PENDING MANAGER APPROVAL",
    ),
    'CR_DISP_DENIED': (
        "DISP_DENIED",
        "REQUEST WAS DENIED",
        # The CA's bare disposition text, when its policy module refuses a
        # request and returns no HRESULT detail. The entries above this one
        # match first, so a disposition that also names its HRESULT (a template
        # the CA does not publish) keeps its more specific explanation.
        "DENIED BY POLICY MODULE",
    ),
    'insufficientAccessRights': (
        "INSUFFICIENT_ACCESS_RIGHTS",
        "INSUFFICIENTACCESSRIGHTS",
        "ERROR_DS_INSUFF_ACCESS_RIGHTS",
    ),
    'strongerAuthRequired': (
        "STRONGERAUTHREQUIRED",
        "STRONG_AUTH_REQUIRED",
    ),
    'constraintViolation': (
        "CONSTRAINTVIOLATION",
        "CONSTRAINT_VIOLATION",
    ),
    'unwillingToPerform': (
        "UNWILLINGTOPERFORM",
        "UNWILLING_TO_PERFORM",
    ),
    'noSuchObject': (
        "NOSUCHOBJECT",
        "NO_SUCH_OBJECT",
    ),
    'invalidCredentials': (
        "INVALIDCREDENTIALS",
        "SEC_E_LOGON_DENIED",
        # A certificate presented over TLS (SASL EXTERNAL) that the domain
        # controller did not map to an account: the certificate is the
        # credential it refused.
        "AUTHMETHODNOTSUPPORTED",
        "AUTH_METHOD_NOT_SUPPORTED",
    ),
    'STATUS_ACCOUNT_LOCKED_OUT': (
        "0XC0000234",
        "LOCKED_OUT",
    ),
    'STATUS_ACCOUNT_DISABLED': (
        "0XC0000072",
    ),
    'STATUS_PASSWORD_EXPIRED': (
        "0XC0000071",
    ),
    'STATUS_ACCOUNT_RESTRICTION': (
        "0XC000006E",
    ),
    'STATUS_NTLM_BLOCKED': (
        "0XC0000418",
    ),
    'STATUS_LOGON_FAILURE': (
        "0XC000006D",
        "LOGON_FAILURE",
    ),
    'STATUS_ACCESS_DENIED': (
        "0XC0000022",
        "ACCESS_DENIED",
        "ACCESS IS DENIED",
        # The same answer from a remote procedure call (RPC fault 0x5).
        "RPC_S_ACCESS_DENIED",
        "STAGING_ACL_DENIED",
        "NETLOGON_WRITE_DENIED_MXAC",
    ),
    'STATUS_BAD_NETWORK_NAME': (
        "0XC00000CC",
        "BAD_NETWORK_NAME",
    ),
    'STATUS_PIPE_NOT_AVAILABLE': (
        "0XC00000AC",
        "PIPE_NOT_AVAILABLE",
    ),
    'STATUS_PIPE_BROKEN': (
        "0XC000014B",
        "PIPE_BROKEN",
        "CONNECTION RESET BY PEER",
    ),
    'CONNECTION_REFUSED': (
        "CONNECTIONREFUSED",
        "CONNECTION REFUSED",
        "ECONNREFUSED",
    ),
    'TIMEOUT': (
        "TIMED OUT",
        "TIMEDOUT",
        "TIMEOUTERROR",
        "STATUS_IO_TIMEOUT",
    ),
    'NETWORK_UNREACHABLE': (
        "NETWORK IS UNREACHABLE",
        "NO ROUTE TO HOST",
        "HOST IS UNREACHABLE",
        "NOT REACHABLE FROM THE CURRENT VANTAGE",
    ),
    'source_principal_not_controlled': (),
    'no_usable_execution_context': (
        "missing stored credential",
        "missing execution user context",
        "no stored domain credential",
        "missing credential",
        "missing_execution_credential",
        "missing_execution_password",
        "from_label_missing_stored_credential",
        "context_username_missing_credential",
        "no_stored_credentials_available",
        "no_authenticated_credential",
        "no usable execution credential",
        "no owned SPN-bearing trustee member",
    ),
    'no_session_for_required_privilege': (
        "no session or credential provides the required privilege",
    ),
    'scoped_ticket_only': (
        "only a scoped service ticket is available",
    ),
    'proven_access_holder_unresolved': (
        "the account holding the proven access could not be resolved",
        "session user is not resolvable",
    ),
    'missing_target_host': (
        "missing pdc ip",
        "missing adcs/ca info",
        "missing pdc info",
        "missing pdc/ca info",
        "missing_pdc",
        "missing source host details",
        "missing from/to details",
        "missing_from_to_details",
        "target_missing",
        "target_not_resolvable_host",
        "host_unresolved",
        "is not a resolvable host",
        "host is not resolvable",
        "host not resolvable",
        "could not resolve victim host",
    ),
    'no_eligible_target': (
        "no impersonation target selected",
        "missing_target_user",
        "missing_target_principal",
        "missing_target_selector",
        "invalid_target_user",
        "invalid_target_principal",
        "no privileged user found that can be delegated",
    ),
    'not_implemented': (
        "not implemented yet",
    ),
    'relay_listener_unavailable': (
        "relay listener port",
        "listener_unavailable",
    ),
    'no_authentication_captured': (
        "no authentication captured",
        "did not reach the listener",
        "coercion_no_callback",
    ),
    'host_offline': (
        "filtered_port",
    ),
    'service_down': (
        "closed_port",
    ),
    'no_privilege': (),
    'xp_cmdshell_not_enabled': (),
    'xp_cmdshell_enable_failed': (),
    'xp_cmdshell_not_usable': (),
    'mssql_linked_server_not_executable': (),
    'auth_failed': (
        "mssql_login_failed",
        _MSSQL_LOGIN_FAILED_TEXT,
    ),
    'drsuapi_dynamic_rpc_unreachable': (
        "DRSUAPI_DYNAMIC_PORTS_UNREACHABLE",
        "49152-65535",
    ),
    'dump_failed': (
        "HIVE_DUMP_FAILED",
    ),
    'no_machine_hash': (
        "NO_MACHINE_ACCOUNT_HASH",
    ),
    'credential_not_recovered': (
        "no credential recovered",
    ),
}

# Ordered: the first entry whose code or alias appears in the text wins, so the
# more specific codes come first (a PKINIT error before a generic logon failure).
_ENTRIES: tuple[_Entry, ...] = (
    # ── Kerberos: certificate sign-in (PKINIT) ──────────────────────────────
    _Entry(
        "KDC_ERR_PADATA_TYPE_NOSUPP",
        _ALIASES['KDC_ERR_PADATA_TYPE_NOSUPP'],
        _AUTH,
        gettext_noop("The domain controller did not accept certificate sign-in."),
        gettext_noop(
            "The certificate was obtained, but the domain controller does not offer "
            "Kerberos certificate authentication (PKINIT). This usually means the "
            "domain controller holds no certificate valid for Kerberos authentication."
        ),
        gettext_noop(
            "Authenticate with the certificate over LDAPS instead, or retry once the "
            "domain controllers hold a Kerberos Authentication certificate."
        ),
    ),
    _Entry(
        "KDC_ERR_CLIENT_NOT_TRUSTED",
        _ALIASES['KDC_ERR_CLIENT_NOT_TRUSTED'],
        _AUTH,
        gettext_noop("The domain controller did not trust the certificate."),
        gettext_noop(
            "The domain controller rejected the certificate chain. Typical causes are "
            "an issuing authority that is not in the enterprise NTAuth store, or a "
            "clock difference with the domain controller at sign-in time."
        ),
        gettext_noop(
            "Confirm the issuing CA is trusted for authentication and that the host "
            "clock matches the domain controller, then retry the step."
        ),
    ),
    _Entry(
        "KDC_ERR_INCONSISTENT_KEY_PURPOSE",
        _ALIASES['KDC_ERR_INCONSISTENT_KEY_PURPOSE'],
        _AUTH,
        gettext_noop("The certificate is not valid for signing in."),
        gettext_noop(
            "The domain controller read the certificate but its usage does not allow "
            "client authentication, or it does not map to the requested account."
        ),
        gettext_noop(
            "Request the certificate from a template whose usage allows client "
            "authentication, or authenticate it over LDAPS."
        ),
    ),
    # ── Kerberos: account and key ───────────────────────────────────────────
    _Entry(
        "KDC_ERR_PREAUTH_FAILED",
        _ALIASES['KDC_ERR_PREAUTH_FAILED'],
        _AUTH,
        gettext_noop("The domain controller rejected the credential."),
        gettext_noop("The password or key used for this account is not the current one."),
        gettext_noop("Refresh the stored credential for this account and retry the step."),
    ),
    _Entry(
        "KDC_ERR_CLIENT_REVOKED",
        _ALIASES['KDC_ERR_CLIENT_REVOKED'],
        _AUTH,
        gettext_noop("The account cannot sign in right now."),
        gettext_noop(
            "The domain controller reports the account as disabled, locked out or "
            "expired."
        ),
        gettext_noop(
            "Check the account state in the directory; use another controlled "
            "account for this step."
        ),
    ),
    _Entry(
        "KDC_ERR_KEY_EXPIRED",
        _ALIASES['KDC_ERR_KEY_EXPIRED'],
        _AUTH,
        gettext_noop("The account password has expired."),
        gettext_noop(
            "The domain controller requires a password change before this account can "
            "sign in."
        ),
        gettext_noop(
            "Use another controlled account, or record the expired password as a "
            "finding and continue with the next path."
        ),
    ),
    _Entry(
        "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        _ALIASES['KDC_ERR_C_PRINCIPAL_UNKNOWN'],
        _AUTH,
        gettext_noop("The domain controller does not know this account."),
        gettext_noop(
            "The account name used for sign-in does not exist in the domain that was "
            "asked, often because the account lives in another domain."
        ),
        gettext_noop("Confirm which domain owns the account and retry against that domain."),
    ),
    _Entry(
        "KDC_ERR_S_PRINCIPAL_UNKNOWN",
        _ALIASES['KDC_ERR_S_PRINCIPAL_UNKNOWN'],
        _REJECTED,
        gettext_noop("The domain controller does not know the requested service."),
        gettext_noop(
            "No account in the directory carries the service name that was requested, "
            "so no ticket can be issued for it."
        ),
        gettext_noop(
            "Check the service name and the target host name; retry with the host's "
            "fully qualified name."
        ),
    ),
    _Entry(
        "KDC_ERR_ETYPE_NOSUPP",
        _ALIASES['KDC_ERR_ETYPE_NOSUPP'],
        _AUTH,
        gettext_noop("The domain controller refused the requested encryption type."),
        gettext_noop(
            "The account or the domain only allows encryption types that the request "
            "did not offer."
        ),
        gettext_noop(
            "Retry the step; ADscan adapts to the domain's encryption policy once it "
            "has observed it."
        ),
    ),
    # Before the generic refusal: the same KDC_ERR_BADOPTION, explained by the
    # delegation's own configuration (``delegation_failure_code``).
    _Entry(
        KERBEROS_ONLY_DELEGATION,
        _ALIASES[KERBEROS_ONLY_DELEGATION],
        _REJECTED,
        gettext_noop(
            "The domain controller refused the delegation because it is set to Kerberos only."
        ),
        gettext_noop(
            "The account's delegation has no protocol transition, so a ticket it obtains for a "
            "user who never signed in to it cannot be forwarded to the target service. The "
            "delegation can still be abused through further techniques that the scan does not "
            "carry out on its own, so this is not a mitigating configuration."
        ),
        gettext_noop("Validate the step by hand with its manual command."),
    ),
    _Entry(
        "KDC_ERR_BADOPTION",
        _ALIASES['KDC_ERR_BADOPTION'],
        _REJECTED,
        gettext_noop("The domain controller refused the delegation request."),
        gettext_noop(
            "The account is not allowed to obtain a ticket on behalf of the requested "
            "user, or that user is marked as sensitive and cannot be delegated."
        ),
        gettext_noop(
            "Pick a target user that can be delegated, or record the protected "
            "account as a mitigating configuration."
        ),
    ),
    _Entry(
        "KDC_ERR_POLICY",
        _ALIASES['KDC_ERR_POLICY'],
        _REJECTED,
        gettext_noop("The domain controller refused the request by policy."),
        gettext_noop(
            "A logon restriction applies to this account, for example membership in "
            "a protected group or a workstation restriction."
        ),
        gettext_noop(
            "Check the account's logon restrictions and use another controlled "
            "account for this step."
        ),
    ),
    _Entry(
        "KDC_ERR_WRONG_REALM",
        _ALIASES['KDC_ERR_WRONG_REALM'],
        _AUTH,
        gettext_noop("The request reached a domain controller of another domain."),
        gettext_noop(
            "The account or service belongs to a different Kerberos domain than the "
            "domain controller that answered."
        ),
        gettext_noop("Retry against a domain controller of the account's own domain."),
    ),
    _Entry(
        "KRB_AP_ERR_SKEW",
        _ALIASES['KRB_AP_ERR_SKEW'],
        _AUTH,
        gettext_noop("The host clock is too far from the domain controller."),
        gettext_noop(
            "Kerberos accepts at most five minutes of difference between the two "
            "clocks."
        ),
        gettext_noop("Synchronize the host clock with the domain controller and retry."),
    ),
    _Entry(
        "KRB_AP_ERR_MODIFIED",
        _ALIASES['KRB_AP_ERR_MODIFIED'],
        _AUTH,
        gettext_noop("The target service could not read the ticket."),
        gettext_noop(
            "The ticket was issued for a service name that maps to a different key "
            "than the one the target host uses."
        ),
        gettext_noop("Retry using the target host's fully qualified name."),
    ),
    _Entry(
        "KRB_AP_ERR_TKT_EXPIRED",
        _ALIASES['KRB_AP_ERR_TKT_EXPIRED'],
        _AUTH,
        gettext_noop("The Kerberos ticket expired during the step."),
        gettext_noop(
            "The ticket used by the step reached its end of life before the target "
            "accepted it."
        ),
        gettext_noop("Retry the step; a fresh ticket is requested automatically."),
    ),
    # ── Certificate authority ───────────────────────────────────────────────
    _Entry(
        "CERTSRV_E_TEMPLATE_DENIED",
        _ALIASES['CERTSRV_E_TEMPLATE_DENIED'],
        _REJECTED,
        gettext_noop("The certificate authority denied enrollment on this template."),
        gettext_noop(
            "The account does not hold enrollment rights on the template at this "
            "certificate authority."
        ),
        gettext_noop(
            "Confirm which principal holds enrollment rights and run the step as that "
            "principal."
        ),
    ),
    _Entry(
        "CERTSRV_E_UNSUPPORTED_CERT_TYPE",
        _ALIASES['CERTSRV_E_UNSUPPORTED_CERT_TYPE'],
        _REJECTED,
        gettext_noop("The certificate authority does not issue this template."),
        gettext_noop(
            "The template exists in the directory but is not published on the "
            "certificate authority that received the request."
        ),
        gettext_noop("Retry against a certificate authority that publishes the template."),
    ),
    _Entry(
        "CR_DISP_UNDER_SUBMISSION",
        _ALIASES['CR_DISP_UNDER_SUBMISSION'],
        _REJECTED,
        gettext_noop("The certificate request is waiting for approval."),
        gettext_noop(
            "The template requires a certificate manager to approve each request, so "
            "no certificate was issued during the step."
        ),
        gettext_noop(
            "Record the approval requirement as a mitigating configuration; the step "
            "cannot complete unattended."
        ),
    ),
    _Entry(
        "CR_DISP_DENIED",
        _ALIASES['CR_DISP_DENIED'],
        _REJECTED,
        gettext_noop("The certificate authority denied the request."),
        gettext_noop(
            "The certificate authority evaluated the request and refused to issue a "
            "certificate."
        ),
        gettext_noop(
            "Review the request details in the technical log and the template's "
            "issuance requirements."
        ),
    ),
    # ── LDAP ────────────────────────────────────────────────────────────────
    _Entry(
        "insufficientAccessRights",
        _ALIASES['insufficientAccessRights'],
        _REJECTED,
        gettext_noop("The directory refused the change for this account."),
        gettext_noop(
            "The account used for the step does not hold the right on the target "
            "object that the change requires."
        ),
        gettext_noop(
            "Confirm the right is held by the account that ran the step, or run it as "
            "the principal that holds it."
        ),
    ),
    _Entry(
        "strongerAuthRequired",
        _ALIASES['strongerAuthRequired'],
        _REJECTED,
        gettext_noop("The directory requires a signed or encrypted connection."),
        gettext_noop(
            "The domain controller enforces LDAP signing or channel binding and "
            "refused an unsigned request."
        ),
        gettext_noop(
            "Retry the step; ADscan switches to a signed connection once it has "
            "observed the requirement."
        ),
    ),
    _Entry(
        "constraintViolation",
        _ALIASES['constraintViolation'],
        _REJECTED,
        gettext_noop("The directory rejected the value that was written."),
        gettext_noop(
            "The change broke a constraint on the attribute, such as a password "
            "policy or a single-value rule."
        ),
        gettext_noop(
            "Review the attempted value in the technical log; retry with a value the "
            "policy accepts."
        ),
    ),
    _Entry(
        "unwillingToPerform",
        _ALIASES['unwillingToPerform'],
        _REJECTED,
        gettext_noop("The directory declined the operation."),
        gettext_noop(
            "The domain controller refused to perform this change on the object, for "
            "example on a protected or system-owned object."
        ),
        gettext_noop("Review the target object; the step may not apply to it."),
    ),
    _Entry(
        "noSuchObject",
        _ALIASES['noSuchObject'],
        _REJECTED,
        gettext_noop("The target object was not found in the directory."),
        gettext_noop(
            "The object the step acts on no longer exists or lives under another "
            "distinguished name."
        ),
        gettext_noop("Refresh the directory data and retry the path."),
    ),
    _Entry(
        "invalidCredentials",
        _ALIASES['invalidCredentials'],
        _AUTH,
        gettext_noop("The directory rejected the credential."),
        gettext_noop(
            "The domain controller did not accept the credential presented for this "
            "account."
        ),
        gettext_noop("Refresh the stored credential for this account and retry the step."),
    ),
    # ── SMB / NTSTATUS ──────────────────────────────────────────────────────
    _Entry(
        "STATUS_ACCOUNT_LOCKED_OUT",
        _ALIASES['STATUS_ACCOUNT_LOCKED_OUT'],
        _AUTH,
        gettext_noop("The account is locked out."),
        gettext_noop("The host refused sign-in because the account is locked."),
        gettext_noop("Wait for the lockout window to expire or use another controlled account."),
    ),
    _Entry(
        "STATUS_ACCOUNT_DISABLED",
        _ALIASES['STATUS_ACCOUNT_DISABLED'],
        _AUTH,
        gettext_noop("The account is disabled."),
        gettext_noop(
            "The host refused sign-in because the account is disabled in the "
            "directory."
        ),
        gettext_noop("Use another controlled account for this step."),
    ),
    _Entry(
        "STATUS_PASSWORD_EXPIRED",
        _ALIASES['STATUS_PASSWORD_EXPIRED'],
        _AUTH,
        gettext_noop("The account password has expired."),
        gettext_noop("The host refused sign-in until the password is changed."),
        gettext_noop("Use another controlled account for this step."),
    ),
    _Entry(
        "STATUS_ACCOUNT_RESTRICTION",
        _ALIASES['STATUS_ACCOUNT_RESTRICTION'],
        _AUTH,
        gettext_noop("A sign-in restriction applies to this account."),
        gettext_noop(
            "The account is not allowed to sign in this way, for example because of "
            "a blank password rule or a logon-hours restriction."
        ),
        gettext_noop("Use another controlled account for this step."),
    ),
    _Entry(
        "STATUS_NTLM_BLOCKED",
        _ALIASES['STATUS_NTLM_BLOCKED'],
        _AUTH,
        gettext_noop("The host does not accept NTLM sign-in."),
        gettext_noop("The target only allows Kerberos for this kind of sign-in."),
        gettext_noop("Retry the step; ADscan uses Kerberos once it has observed the policy."),
    ),
    _Entry(
        "STATUS_LOGON_FAILURE",
        _ALIASES['STATUS_LOGON_FAILURE'],
        _AUTH,
        gettext_noop("The host rejected the credential."),
        gettext_noop("The target did not accept the credential presented for this account."),
        gettext_noop("Refresh the stored credential for this account and retry the step."),
    ),
    _Entry(
        "STATUS_ACCESS_DENIED",
        _ALIASES['STATUS_ACCESS_DENIED'],
        _REJECTED,
        gettext_noop("The host denied access for this account."),
        gettext_noop(
            "The account signed in but does not hold the right the step needs on the "
            "target, such as local administrator rights."
        ),
        gettext_noop(
            "Confirm the account's rights on the target, or run the step as an "
            "account that holds them."
        ),
    ),
    _Entry(
        "STATUS_BAD_NETWORK_NAME",
        _ALIASES['STATUS_BAD_NETWORK_NAME'],
        _REJECTED,
        gettext_noop("The requested share does not exist on the host."),
        gettext_noop("The step needs a share or service that the target does not expose."),
        gettext_noop("Confirm the target host is the right one for this step."),
    ),
    _Entry(
        "STATUS_PIPE_NOT_AVAILABLE",
        _ALIASES['STATUS_PIPE_NOT_AVAILABLE'],
        _REJECTED,
        gettext_noop("A remote management service on the host did not answer."),
        gettext_noop(
            "The step reads the target through a remote management service, such as "
            "Remote Registry, that is stopped or does not start for this account."
        ),
        gettext_noop(
            "Confirm the service is running on the target, or run the step as an "
            "account that is allowed to start it."
        ),
    ),
    _Entry(
        "STATUS_PIPE_BROKEN",
        _ALIASES['STATUS_PIPE_BROKEN'],
        _REJECTED,
        gettext_noop("The remote host closed the connection during the operation."),
        gettext_noop(
            "The target ended the session before the step completed. The cause is not "
            "visible from the network."
        ),
        gettext_noop("Retry the step; if it repeats, check the target host's state and logs."),
    ),
    # ── Reachability ────────────────────────────────────────────────────────
    # Directory replication (DCSync) runs over TCP dynamic RPC only (MS-DRSR);
    # named pipes do not carry it. When those ports are filtered the step is a
    # network / vantage gap, never a rejection by the environment. Placed before
    # the generic reachability entries so the dynamic-range cause wins.
    _Entry(
        "drsuapi_dynamic_rpc_unreachable",
        _ALIASES['drsuapi_dynamic_rpc_unreachable'],
        _UNREACHABLE,
        gettext_noop(
            "Directory replication could not be reached from this vantage point."
        ),
        gettext_noop(
            "Directory replication runs over dynamic RPC ports 49152-65535, and "
            "those ports did not answer from the scanning host to the domain "
            "controller. The replication rights read from the directory still "
            "stand; only the attempt was impossible from here."
        ),
        gettext_noop(
            "Confirm that TCP ports 49152-65535 reach the domain controller from "
            "this vantage point, then retry the step. On restricted networks only "
            "well-known ports may be routed."
        ),
    ),
    _Entry(
        "CONNECTION_REFUSED",
        _ALIASES['CONNECTION_REFUSED'],
        _UNREACHABLE,
        gettext_noop("The target refused the connection."),
        gettext_noop(
            "Nothing was listening on the port the step needs, or the connection was "
            "refused before any sign-in."
        ),
        gettext_noop(
            "Check the service is running on the target and reachable from this "
            "vantage point."
        ),
    ),
    _Entry(
        "TIMEOUT",
        _ALIASES['TIMEOUT'],
        _UNREACHABLE,
        gettext_noop("The target did not answer in time."),
        gettext_noop(
            "The step waited for the target and received no answer within its time "
            "budget."
        ),
        gettext_noop("Check reachability from this vantage point and retry the step."),
    ),
    _Entry(
        "NETWORK_UNREACHABLE",
        _ALIASES['NETWORK_UNREACHABLE'],
        _UNREACHABLE,
        gettext_noop("The target is not reachable from this vantage point."),
        gettext_noop("There is no network route from the scanning host to the target."),
        gettext_noop(
            "Run the step from a vantage point with a route to the target, or through "
            "a pivot."
        ),
    ),
    # ── ADscan readiness reasons (exact tokens) ─────────────────────────────
    _Entry(
        "source_principal_not_controlled",
        _ALIASES['source_principal_not_controlled'],
        _AUTH,
        gettext_noop("The step starts from an account that is not controlled yet."),
        gettext_noop(
            "The preceding step that grants control of this account has not "
            "succeeded, so ADscan did not run this one as another principal."
        ),
        gettext_noop("Complete the preceding step first, then retry the path."),
    ),
    _Entry(
        "no_usable_execution_context",
        _ALIASES['no_usable_execution_context'],
        _AUTH,
        gettext_noop("No stored credential can run this step."),
        gettext_noop("ADscan holds no credential for the account this step must run as."),
        gettext_noop("Obtain a credential for one of the affected accounts, then retry."),
    ),
    _Entry(
        "no_session_for_required_privilege",
        _ALIASES['no_session_for_required_privilege'],
        _AUTH,
        gettext_noop("No proven session on the host gives this step the privilege it needs."),
        gettext_noop(
            "This step runs inside a session that a preceding access step proves on "
            "the host, and no such session or stored credential was available."
        ),
        gettext_noop("Complete the access step that grants it on this host, then retry the path."),
    ),
    _Entry(
        "scoped_ticket_only",
        _ALIASES['scoped_ticket_only'],
        _AUTH,
        gettext_noop("The only credential held for this host opens a different service."),
        gettext_noop(
            "A ticket valid for a single service on this host was available, and "
            "this step needs another service on it."
        ),
        gettext_noop(
            "Obtain a credential valid for the service this step uses, then retry "
            "the path."
        ),
    ),
    _Entry(
        "proven_access_holder_unresolved",
        _ALIASES['proven_access_holder_unresolved'],
        _AUTH,
        gettext_noop("The account holding the proven access could not be identified."),
        gettext_noop(
            "A preceding step proved this access on the host, but ADscan could not "
            "tell which account holds it, so it did not run the step as a different "
            "account."
        ),
        gettext_noop(
            "Check the access step's source principal in the attack graph, then retry "
            "the path."
        ),
    ),
    _Entry(
        "missing_target_host",
        _ALIASES['missing_target_host'],
        _UNREACHABLE,
        gettext_noop("The step's target could not be resolved."),
        gettext_noop(
            "The data needed to address the target of this step was not collected in "
            "this scan."
        ),
        gettext_noop("Re-run collection for this domain, then retry the path."),
    ),
    _Entry(
        "no_eligible_target",
        _ALIASES['no_eligible_target'],
        _PRECONDITION,
        gettext_noop("No account this step could act on was available."),
        gettext_noop(
            "The step needs a target account that meets its conditions, and none was "
            "found or selected in this run."
        ),
        gettext_noop(
            "Review which accounts qualify as the target of this step, then retry "
            "the path."
        ),
    ),
    _Entry(
        "not_implemented",
        _ALIASES['not_implemented'],
        _NOT_AUTOMATED,
        gettext_noop("This step is not automated and was not run."),
        gettext_noop(
            "The technique is mapped for this route, and the scan does not carry it "
            "out on its own."
        ),
        gettext_noop("Validate the step by hand with its manual command."),
    ),
    # ── Relay / capture listener on the scanning host ───────────────────────
    # Before the coercion entry: when our own listener never opened, nothing
    # was coerced, so "the target never authenticated back" would be false.
    _Entry(
        "relay_listener_unavailable",
        _ALIASES['relay_listener_unavailable'],
        _LISTENER,
        gettext_noop("The scanning host could not open the listener this step needs."),
        gettext_noop(
            "The local port was already in use on the scanning host or could not be "
            "opened there, so the step stopped before the target was asked to "
            "authenticate. This is a limit of the assessment host, not a finding "
            "about the environment."
        ),
        gettext_noop("Free the port on the scanning host, then retry the step."),
    ),
    # ── Coercion ────────────────────────────────────────────────────────────
    _Entry(
        "no_authentication_captured",
        _ALIASES['no_authentication_captured'],
        _NO_CALLBACK,
        gettext_noop("The target never authenticated back after the coercion request."),
        gettext_noop(
            "The request was sent, and no sign-in from the target reached the "
            "scanning host during the step."
        ),
        gettext_noop("Check that the target can reach the scanning host, then retry the step."),
    ),
    # ── Step access verification (structured verifier tokens) ───────────────
    # The attack-step verifier stamps one of these on ``fail_reason``. They come
    # last so a protocol code carried alongside (a logon failure, an access
    # denial) explains the step more precisely when present.
    _Entry(
        "host_offline",
        _ALIASES['host_offline'],
        _UNREACHABLE,
        gettext_noop("The target host did not answer on the port the step needs."),
        gettext_noop(
            "The host was offline, or the port was filtered between the scanning "
            "host and the target."
        ),
        gettext_noop(
            "Check that the host is up and reachable from this vantage point, then "
            "retry the step."
        ),
    ),
    _Entry(
        "service_down",
        _ALIASES['service_down'],
        _UNREACHABLE,
        gettext_noop("The service the step needs is not running on the host."),
        gettext_noop("The host answered, and the port for this service was closed."),
        gettext_noop("Confirm the service is enabled on the target, then retry the step."),
    ),
    _Entry(
        "no_privilege",
        _ALIASES['no_privilege'],
        _REJECTED,
        gettext_noop("The account signed in and lacks the access the step needs."),
        gettext_noop(
            "The host accepted the credential and then refused the operation for "
            "this account."
        ),
        gettext_noop(
            "Confirm the account's rights on the target, or run the step as an "
            "account that holds them."
        ),
    ),
    # ── SQL Server command execution (exact tokens of the XpCmdshell step) ──
    _Entry(
        "xp_cmdshell_not_enabled",
        _ALIASES['xp_cmdshell_not_enabled'],
        _REJECTED,
        gettext_noop("The SQL login is not allowed to turn on xp_cmdshell."),
        gettext_noop(
            "xp_cmdshell is off on this SQL Server instance, and the login the step ran "
            "as may not change the server configuration, so no command was run and "
            "nothing was changed."
        ),
        gettext_noop(
            "Check which server roles the login holds on the instance; turning on "
            "xp_cmdshell needs sysadmin or serveradmin."
        ),
    ),
    _Entry(
        "xp_cmdshell_enable_failed",
        _ALIASES['xp_cmdshell_enable_failed'],
        _REJECTED,
        gettext_noop("xp_cmdshell could not be turned on through the linked server."),
        gettext_noop(
            "The linked server did not accept the configuration change. Either the link "
            "does not allow remote procedure calls, or the login it maps to may not "
            "change the remote server's configuration."
        ),
        gettext_noop(
            "Check the link's RPC OUT setting and the server roles of the remote login "
            "it maps to."
        ),
    ),
    _Entry(
        "xp_cmdshell_not_usable",
        _ALIASES['xp_cmdshell_not_usable'],
        _REJECTED,
        gettext_noop("xp_cmdshell is on, and this SQL login may not run commands with it."),
        gettext_noop(
            "The login is not a sysadmin and the instance has no proxy account that "
            "lets it use xp_cmdshell. The setting was put back as it was."
        ),
        gettext_noop(
            "Check the login's EXECUTE permission on xp_cmdshell and the instance's "
            "proxy account."
        ),
    ),
    _Entry(
        "mssql_linked_server_not_executable",
        _ALIASES['mssql_linked_server_not_executable'],
        _PRECONDITION,
        gettext_noop("Commands cannot be executed through this linked server."),
        gettext_noop(
            "The link this route crosses does not allow remote procedure calls (RPC OUT "
            "is off), or the route crosses a chain of links, so nothing was sent."
        ),
        gettext_noop(
            "Record the link's RPC OUT setting as a mitigating configuration for this route."
        ),
    ),
    _Entry(
        "auth_failed",
        _ALIASES['auth_failed'],
        _AUTH,
        gettext_noop("The host did not accept the credential for this account."),
        gettext_noop("The sign-in was refused, so the step could not act on the target."),
        gettext_noop("Refresh the stored credential for this account and retry the step."),
    ),
    # ── Credential dump / recovery outcomes (exact tokens) ──────────────────
    _Entry(
        "dump_failed",
        _ALIASES['dump_failed'],
        _DUMP,
        gettext_noop("The credential dump did not complete on the host."),
        gettext_noop(
            "The read of the host's credential stores did not finish, so no "
            "secrets were recovered."
        ),
        gettext_noop("Confirm the account's rights on the host, then retry the step."),
    ),
    _Entry(
        "no_machine_hash",
        _ALIASES['no_machine_hash'],
        _CRED_NOT_RECOVERED,
        gettext_noop(
            "The dump ran, and the account this step needed was not among the "
            "recovered secrets."
        ),
        gettext_noop(
            "Credentials were read from the host, and the machine account this "
            "path escalates through was not present among them."
        ),
        gettext_noop("Review which account the step must recover, then retry the path."),
    ),
    _Entry(
        "credential_not_recovered",
        _ALIASES['credential_not_recovered'],
        _CRED_NOT_RECOVERED,
        gettext_noop("The step ran and recovered no usable credential."),
        gettext_noop(
            "The technique completed and produced no credential this path can "
            "continue with."
        ),
        gettext_noop("Confirm the target account and its state, then retry the step."),
    ),
)

_MATCHERS: tuple[tuple[_Entry, re.Pattern[str]], ...] = tuple(
    (
        entry,
        re.compile(
            "|".join(
                rf"(?<![A-Z0-9_]){re.escape(token.upper())}(?![A-Z0-9_])"
                for token in (entry.code, *entry.aliases)
            )
        ),
    )
    for entry in _ENTRIES
)

_BY_CODE: dict[str, _Entry] = {entry.code.lower(): entry for entry in _ENTRIES}

#: Every canonical code this module explains (for contract tests and docs).
KNOWN_FAILURE_CODES: frozenset[str] = frozenset(entry.code for entry in _ENTRIES)


def _to_explanation(entry: _Entry) -> FailureExplanation:
    return FailureExplanation(
        code=entry.code,
        reason_code=entry.reason_code.value,
        headline=gettext(entry.headline),
        detail=gettext(entry.detail),
        next_step=gettext(entry.next_step),
    )


def _iter_texts(values: Iterable[Any]) -> Iterable[str]:
    for value in values:
        if value is None:
            continue
        if isinstance(value, BaseException):
            seen: set[int] = set()
            current: BaseException | None = value
            while current is not None and id(current) not in seen:
                seen.add(id(current))
                yield f"{type(current).__name__}: {current}"
                current = current.__cause__ or current.__context__
            continue
        if isinstance(value, dict):
            yield from _iter_texts(value.values())
            continue
        if isinstance(value, (list, tuple, set)):
            yield from _iter_texts(value)
            continue
        text = str(value).strip()
        if text:
            yield text


def explain_failure(*sources: Any) -> FailureExplanation | None:
    """Return the explanation for the first known error found in ``sources``.

    Accepts any mix of strings, exceptions (their cause chain is walked), dicts
    (values are scanned, e.g. an edge's ``notes``) and lists. Returns ``None``
    when nothing recognisable is present, so the caller can fall back to a
    reason-code note instead of guessing.
    """

    texts = [text.upper() for text in _iter_texts(sources)]
    if not texts:
        return None
    for text in texts:
        exact = _BY_CODE.get(text.strip().lower())
        if exact is not None:
            return _to_explanation(exact)
    blob = "\n".join(texts)
    for entry, pattern in _MATCHERS:
        if pattern.search(blob):
            return _to_explanation(entry)
    return None


def delegation_failure_code(*sources: Any, protocol_transition: bool | None) -> str:
    """Return the canonical failure code of a delegation (S4U) step, or ``""``.

    The one place a delegation failure is turned into the code its step
    records, for every delegation executor (constrained, RBCD, any S4U2Self /
    S4U2Proxy caller). ``KDC_ERR_BADOPTION`` on a delegation the directory
    records WITHOUT protocol transition (``protocol_transition is False``)
    becomes :data:`KERBEROS_ONLY_DELEGATION`: the KDC refuses to forward a
    ticket the account obtained for a user who never signed in to it, which is
    what Kerberos-only delegation means, not a protected user. An unknown flag
    (``None``) never earns that claim. Any other recognised error keeps its own
    code; nothing recognised yields ``""`` so the caller records no guess.
    """

    explanation = explain_failure(*sources)
    if explanation is None:
        return ""
    if explanation.code == "KDC_ERR_BADOPTION" and protocol_transition is False:
        return KERBEROS_ONLY_DELEGATION
    return explanation.code


def explain_by_code(code: Any) -> FailureExplanation | None:
    """Return the explanation for a canonical code, or ``None`` when unknown."""

    entry = _BY_CODE.get(str(code or "").strip().lower())
    return _to_explanation(entry) if entry is not None else None


def failure_view(*sources: Any, reason_code: Any = None) -> dict[str, str]:
    """Return the render-ready failure view, never raising.

    Resolution order: a recognised protocol / readiness code in ``sources``;
    else the client note of ``reason_code``; else an empty view (``headline``
    empty), which renderers treat as "no recorded cause".
    """

    explanation = explain_failure(*sources)
    if explanation is not None:
        return explanation.to_view()
    token = normalize_reason_code(reason_code)
    note = reason_code_client_note(token)
    if note:
        return {
            "code": "",
            "reason_code": token,
            "headline": note,
            "detail": "",
            "next_step": "",
        }
    return {"code": "", "reason_code": "", "headline": "", "detail": "", "next_step": ""}


# ── Attempted steps: one reason for every one, and a measurable unknown ─────

#: Step statuses that mean "the step was run and did not complete". The display
#: layer folds all of them into ``attempted``. Two are deliberately absent:
#: ``partial`` (a partially validated step proved something) and ``aborted``
#: (abandoned after an earlier step failed, so this step itself never ran).
#: The step-status tokens of a run-and-did-not-complete step: the failed set of
#: the step evidence SSOT (``post_ex_failed`` included). A bare ``blocked`` with
#: no safety marker is failed too; that is decided with the notes by
#: :func:`is_attempted_step_status`.
ATTEMPTED_STEP_STATUSES: frozenset[str] = FAILED_STATUSES

#: Note keys where an attack-step branch records why it stopped. The resolver
#: reads only these, never the whole notes dict: an edge also carries titles,
#: choke-point prose and collector notes, and a protocol token appearing in one
#: of those is not the cause of this step.
FAILURE_NOTE_KEYS: tuple[str, ...] = (
    "error",
    "error_code",
    "failure",
    "failure_reason",
    "fail_reason",
    "verify_detail",
    "ptc_error",
    "reason",
    "message",
    "detail",
    "exception",
)

_ROASTING_RELATIONS = frozenset({"kerberoasting", "asreproasting", "timeroasting"})


def is_attempted_step_status(status: Any, notes: Any = None) -> bool:
    """Return whether the step ran and did not complete (step evidence ``failed``).

    ``notes`` decides a bare ``blocked``: failed without the safety marker, a
    safety abstention with it.
    """

    return is_failed_step(status, notes)


@dataclass(frozen=True)
class StepFailureReason:
    """Why one attempted step did not complete, as every surface states it."""

    #: The cause category (a :class:`ReasonCode` value). Never empty.
    reason_code: str
    #: The client sentence. Never empty.
    client_note: str
    #: The technical code it was derived from ("" when none).
    code: str
    #: False when no category explains the step (``cause_not_recorded``).
    mapped: bool
    #: Sanitized shape of the raw cause, for measurement. "" when mapped.
    cause_signature: str = ""

    def view(self) -> dict[str, Any]:
        """The client view, the same shape as ``reason_code_view``."""

        return {
            "has_reason": True,
            "reason_code": self.reason_code,
            "client_note": self.client_note,
        }


def _failure_texts(notes: Any) -> list[Any]:
    if not isinstance(notes, dict):
        return []
    return [notes.get(key) for key in FAILURE_NOTE_KEYS if notes.get(key) not in (None, "", [], {})]


def _explanation_note(explanation: FailureExplanation) -> str:
    return join_sentences((explanation.headline, explanation.detail)).strip()


def _structural_reason(relation: str, notes: dict[str, Any]) -> str:
    """A cause the notes prove by their shape rather than by an error text."""

    rel = str(relation or "").strip().lower()
    if rel in _ROASTING_RELATIONS:
        attempts = notes.get("attempts")
        if isinstance(attempts, list) and any(
            isinstance(attempt, dict) and str(attempt.get("wordlist") or "").strip()
            for attempt in attempts
        ):
            # A crack attempt is only recorded once the hash is in hand.
            return ReasonCode.CRACK_FAILED.value
    if notes.get("ptc_success") is False:
        # Pass-the-Certificate only runs on an issued certificate.
        return ReasonCode.CERT_ISSUED_NOT_AUTHED.value
    return ""


def _unexplained_note(notes: dict[str, Any]) -> str:
    """The client sentence of an attempted step no category explains.

    An executor that wrote a client-facing outcome sentence for the step
    (``step_outcome_note``, e.g. "The command run through the session did not
    run as <user>") has stated what happened, so that sentence is the reason.
    Printing the neutral "recorded no cause" note beside it would contradict
    it. Otherwise the neutral ``cause_not_recorded`` note.
    """

    return step_outcome_note(notes) or reason_code_client_note(
        ReasonCode.CAUSE_NOT_RECORDED.value
    )


def resolve_step_failure_reason(
    status: Any,
    notes: Any = None,
    *,
    relation: str = "",
    sources: Iterable[Any] = (),
    known_identifiers: Iterable[Any] = (),
) -> StepFailureReason | None:
    """Return why an attempted step did not complete, or ``None`` if it was not attempted.

    The one resolver the run recorder, the reports and the web edge detail call,
    so an attempted step carries a reason category wherever a client meets it.
    Resolution order:

    1. a valid ``reason_code`` a branch stamped on the notes;
    2. a recognised protocol code or readiness token in the failure note keys
       (or in ``sources``, e.g. the reasons a run observed);
    3. a cause the notes prove by their shape (a crack attempt on a roasted
       hash, a failed Pass-the-Certificate);
    4. otherwise ``cause_not_recorded``, with the sanitized raw cause in
       ``cause_signature`` so the unexplained causes can be counted and mapped.

    ``known_identifiers`` are the step's own names (source, target, actor,
    host); they are masked out of ``cause_signature``.
    """

    if not is_attempted_step_status(status, notes):
        return None
    notes = notes if isinstance(notes, dict) else {}
    explicit = normalize_reason_code(notes.get("reason_code"))
    sources = list(sources or ())
    texts = [*_failure_texts(notes), *sources]
    unknown = ReasonCode.CAUSE_NOT_RECORDED.value
    if explicit and explicit != unknown:
        return StepFailureReason(
            reason_code=explicit,
            client_note=reason_code_client_note(explicit),
            code="",
            mapped=True,
        )
    if explicit == unknown and not sources:
        # The latest attempt recorded a cause nothing explains. Notes merge
        # across attempts, so an older attempt's cause may still sit on the
        # edge; the stamp is what says it no longer applies.
        return StepFailureReason(
            reason_code=unknown,
            client_note=_unexplained_note(notes),
            code="",
            mapped=False,
            cause_signature=failure_cause_signature(*texts, known_identifiers=known_identifiers),
        )
    explanation = explain_failure(*texts)
    if explanation is not None:
        return StepFailureReason(
            reason_code=explanation.reason_code,
            client_note=_explanation_note(explanation),
            code=explanation.code,
            mapped=True,
        )
    structural = _structural_reason(relation, notes)
    if structural:
        return StepFailureReason(
            reason_code=structural,
            client_note=reason_code_client_note(structural),
            code="",
            mapped=True,
        )
    return StepFailureReason(
        reason_code=unknown,
        client_note=_unexplained_note(notes),
        code="",
        mapped=False,
        cause_signature=failure_cause_signature(*texts, known_identifiers=known_identifiers),
    )


def step_status_reason_view(
    status: Any,
    notes: Any = None,
    *,
    relation: str = "",
) -> dict[str, Any] | None:
    """The client view of an attempted step's reason; ``None`` when not attempted.

    What the PDF report, the free report, the writeup and the web CTEM edge
    detail render. An attempted step always gets a view (``has_reason`` True).
    """

    reason = resolve_step_failure_reason(status, notes, relation=relation)
    return reason.view() if reason is not None else None


def stamp_failure_reason_code(
    status: Any,
    notes: dict[str, Any] | None,
    *,
    relation: str = "",
) -> dict[str, Any] | None:
    """Return ``notes`` with this attempt's reason code stamped, for persistence.

    Edge notes merge across attempts, so the stamp records what THIS write
    says. A mapped cause is written. ``cause_not_recorded`` is written only
    when this write carries a cause of its own that nothing explains, so a
    stale cause from an earlier attempt stops applying. A write that carries
    no cause at all (a status-only update) leaves the edge's code alone.
    Returns the input unchanged when there is nothing to stamp.
    """

    if not is_attempted_step_status(status, notes):
        return notes
    current = notes if isinstance(notes, dict) else {}
    if normalize_reason_code(current.get("reason_code")):
        return notes
    reason = resolve_step_failure_reason(status, current, relation=relation)
    if reason is None:
        return notes
    if not reason.mapped and not _failure_texts(current):
        return notes
    return {**current, "reason_code": reason.reason_code}


# ── Sanitized cause signature (measurement only) ─────────────────────────────

_SIGNATURE_MAX = 200
_QUOTED_RE = re.compile(r"""(['"`])(?:(?!\1).){1,200}\1""")
_SID_RE = re.compile(r"\bS-1-[0-9-]{3,}\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_IPV6_RE = re.compile(r"\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b", re.IGNORECASE)
_UPN_RE = re.compile(r"[^\s@<>()\[\]{},;]+@[^\s@<>()\[\]{},;]+")
_DOWNLEVEL_RE = re.compile(r"\b[\w.-]+\\{1,2}[\w.$-]+")
_PATH_RE = re.compile(r"(?<![\w.])(?:[A-Za-z]:\\|\\\\|/)[^\s,;)]*")
_DOTTED_RE = re.compile(r"\b[\w-]+(?:\.[\w-]+)+\b")
_LONG_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-f]{12,}\b", re.IGNORECASE)
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def _mask_blob(match: re.Match[str]) -> str:
    token = match.group(0)
    # A protocol token or an exception name (letters and underscores only) is
    # what classifies a failure; keep it. Mixed letters and digits, or base64
    # padding, is key or ticket material.
    has_digit = any(ch.isdigit() for ch in token)
    has_alpha = any(ch.isalpha() for ch in token)
    if (has_digit and has_alpha) or any(ch in "+/=" for ch in token):
        return "<blob>"
    return token
_NUMBER_RE = re.compile(r"(?<![0-9A-Za-z_])\d{4,}(?![0-9A-Za-z_])")
_KEYVALUE_RE = re.compile(
    r"\b(password|passwd|pwd|secret|hash|nthash|key|token|ticket|ccache)\s*[=:]\s*\S+",
    re.IGNORECASE,
)


def _drop_marked_spans(text: str) -> str:
    from adscan_core.sensitive import (  # noqa: PLC0415 - keep the module import-light
        SENSITIVE_MARKERS,
        strip_sensitive_markers,
    )

    for start, end in SENSITIVE_MARKERS.values():
        text = re.sub(re.escape(start) + ".*?" + re.escape(end), "<value>", text, flags=re.DOTALL)
    return strip_sensitive_markers(text)


def failure_cause_signature(*sources: Any, known_identifiers: Iterable[Any] = ()) -> str:
    """Return a sanitized, aggregatable shape of a raw failure cause.

    Built for counting unexplained causes in the run record and in telemetry,
    so it keeps what classifies a failure (exception names, protocol tokens,
    the sentence a branch wrote) and removes what identifies a client or a
    secret: values the code marked sensitive, quoted values, SIDs, IP
    addresses, principals, paths, host and domain names, long hex and base64
    runs, ``password=``-style pairs, long numbers, and the step's own names
    passed in ``known_identifiers``. Never raises; ``"no_cause_recorded"``
    when there is no text at all.
    """

    try:
        texts = list(_iter_texts(sources))
        if not texts:
            return "no_cause_recorded"
        text = " | ".join(texts)
        text = _drop_marked_spans(text)
        from adscan_core.native_secret_scrub import (  # noqa: PLC0415
            scrub_native_secrets,
        )

        text = scrub_native_secrets(text)
        for identifier in sorted(
            {str(value).strip() for value in known_identifiers if str(value or "").strip()},
            key=len,
            reverse=True,
        ):
            for variant in {identifier, identifier.split("@", 1)[0]}:
                if len(variant) >= 3:
                    text = re.sub(
                        rf"(?<![\w]){re.escape(variant)}(?![\w])",
                        "<name>",
                        text,
                        flags=re.IGNORECASE,
                    )
        text = _KEYVALUE_RE.sub(r"\1=<value>", text)
        text = _QUOTED_RE.sub("<value>", text)
        text = _SID_RE.sub("<sid>", text)
        text = _UPN_RE.sub("<principal>", text)
        text = _DOWNLEVEL_RE.sub("<principal>", text)
        text = _IPV4_RE.sub("<ip>", text)
        text = _IPV6_RE.sub("<ip>", text)
        text = _PATH_RE.sub("<path>", text)
        text = _LONG_HEX_RE.sub("<hex>", text)
        text = _DOTTED_RE.sub("<host>", text)
        text = _BLOB_RE.sub(_mask_blob, text)
        text = _NUMBER_RE.sub("<n>", text)
        text = re.sub(r"\s+", " ", text).strip()
        if len(text) > _SIGNATURE_MAX:
            text = text[: _SIGNATURE_MAX - 3].rstrip() + "..."
        return text or "no_cause_recorded"
    except Exception:  # noqa: BLE001 - measurement never breaks a run
        return "signature_unavailable"


__all__ = [
    "ATTEMPTED_STEP_STATUSES",
    "FAILURE_NOTE_KEYS",
    "FailureExplanation",
    "KNOWN_FAILURE_CODES",
    "StepFailureReason",
    "explain_by_code",
    "explain_failure",
    "failure_cause_signature",
    "failure_view",
    "is_attempted_step_status",
    "resolve_step_failure_reason",
    "stamp_failure_reason_code",
    "step_status_reason_view",
]
