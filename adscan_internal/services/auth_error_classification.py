"""Authentication error classifiers scoped by backend/library.

The Kerberos-first policy allows NTLM fallback only when Kerberos failed for
infrastructure reasons.  Those reasons surface differently depending on the
backend: skelsec-native transports bubble up kerbad/asyauth text, pypsrp uses
pyspnego/GSSAPI wording, and Impacket TDS raises Impacket Kerberos/socket
errors.  Keep those catalogues separate so one backend's broad marker does not
silently change another backend's retry behaviour.

One outcome sits above every catalogue: a contact the engagement-scope egress
guard stopped (:func:`is_scope_egress_refusal`). The target was never contacted,
so it is "not checked: excluded from the engagement scope", never a closed port,
an offline host, a credential rejection or a reason to retry another way. Every
classifier here answers ``False`` for it.
"""

from __future__ import annotations

import re
from typing import Any


NATIVE_KERBEROS_INFRA_ERROR_MARKERS: tuple[str, ...] = (
    # kerbad/minikerberos KerberosError names.
    "ERROR NAME: KDC_ERR_S_PRINCIPAL_UNKNOWN",
    "ERROR NAME: KDC_ERR_C_PRINCIPAL_UNKNOWN",
    "ERROR NAME: KDC_ERR_SVC_UNAVAILABLE",
    "ERROR NAME: KRB_AP_ERR_IAKERB_KDC_NOT_FOUND",
    "ERROR NAME: KRB_AP_ERR_IAKERB_KDC_NO_RESPONSE",
    "KDC_ERR_S_PRINCIPAL_UNKNOWN",
    "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    "KDC_ERR_SVC_UNAVAILABLE",
    "KRB_AP_ERR_IAKERB_KDC_NOT_FOUND",
    "KRB_AP_ERR_IAKERB_KDC_NO_RESPONSE",
    # Microsoft/MIT detail text commonly attached to those Kerberos errors.
    "SERVER NOT FOUND IN KERBEROS DATABASE",
    "CLIENT NOT FOUND IN KERBEROS DATABASE",
    "KDC IS UNAVAILABLE",
    "THE IAKERB PROXY COULD NOT FIND A KDC",
    "THE KDC DID NOT RESPOND TO THE IAKERB PROXY",
    # asysocks / asyncio network wrappers around KDC reachability failures.
    "CONNECTION REFUSED",
    "CONNECTIONREFUSED",
    "TIMED OUT",
    "TIMEDOUT",
    "NETWORK IS UNREACHABLE",
    # Client-side Kerberos AP-exchange processing failures on the mutual-auth
    # leg: the server returned a KRB-ERROR rejecting our AP-REQ, or kerbad could
    # not parse the AP-REP the server sent (e.g. a GSSAPI/SPNEGO wrapping kerbad
    # does not yet handle — observed on Windows 11 / Server 2025 where
    # impacket/nxc parse it fine). These are Kerberos-leg failures, not a
    # credential rejection: when NTLM is available it is the correct fallback
    # (validated on RealCorp 2026-06-17). Specific enough not to match a
    # genuine connection error.
    "ASN1_STRUCTS.AP_REP",
    "ASN1_STRUCTS.AP_REQ",
    "PARSING KERBAD.PROTOCOL.ASN1_STRUCTS",
    "KRB-ERROR ERROR-CODE",
    "REJECTED THE KERBEROS AP-REQ",
    # AP-exchange leg: the server returned a GSSAPI-wrapped KRB-ERROR rejecting
    # our AP-REQ. badauth now decodes the real Kerberos error-code instead of
    # blindly parsing it as an AP-REP (which destroyed the code) — and prefixes
    # the kerbad KerberosError with this extra_msg. The decoded code itself
    # (KRB_AP_ERR_MODIFIED / KDC_ERR_ETYPE_NOTSUPP / KRB_AP_ERR_SKEW) is NOT a
    # generic infra marker — those have dedicated recovery (SPN-candidate retry,
    # ETYPE-INFO2 probe, clock-resync). Only the AP-exchange *rejection envelope*
    # is marked infra: it is a Kerberos-leg failure, not a credential rejection,
    # so NTLM fallback is the correct last-resort recovery when NTLM is available.
    "AP EXCHANGE REJECTED BY SERVER",
)


BADLDAP_KERBEROS_INFRA_ERROR_MARKERS = NATIVE_KERBEROS_INFRA_ERROR_MARKERS
AIOSMB_KERBEROS_INFRA_ERROR_MARKERS = NATIVE_KERBEROS_INFRA_ERROR_MARKERS
AARDWOLF_KERBEROS_INFRA_ERROR_MARKERS = NATIVE_KERBEROS_INFRA_ERROR_MARKERS


PYPSRP_KERBEROS_INFRA_ERROR_MARKERS: tuple[str, ...] = (
    # pypsrp -> pyspnego -> GSSAPI/MIT Kerberos wording.
    "SERVER NOT FOUND IN KERBEROS DATABASE",
    "CLIENT NOT FOUND IN KERBEROS DATABASE",
    "NOT FOUND IN KERBEROS DATABASE",
    "CANNOT FIND KDC",
    "CAN'T FIND KDC",
    "CANNOT CONTACT ANY KDC",
    "NO KDC AVAILABLE",
    "UNABLE TO REACH ANY KDC",
    "CANNOT RESOLVE NETWORK ADDRESS FOR KDC",
    "KDC IS UNAVAILABLE",
    "KDC_UNREACH",
    # pyspnego/GSSAPI could not find a usable local credential to mint a TGT
    # (no krb5.conf/KDC resolution in the container). This is an infrastructure
    # failure, not a credential rejection — route it to the NTLM fallback.
    "MATCHING CREDENTIAL NOT FOUND",
    # Network wrappers below pyspnego.
    "CONNECTION REFUSED",
    "CONNECTIONREFUSED",
    "TIMED OUT",
    "TIMEDOUT",
    "NETWORK IS UNREACHABLE",
)


IMPACKET_TDS_KERBEROS_INFRA_ERROR_MARKERS: tuple[str, ...] = (
    # impacket.krb5 KerberosError names and detail strings.
    "KDC_ERR_S_PRINCIPAL_UNKNOWN",
    "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    "KDC_ERR_SVC_UNAVAILABLE",
    "SERVER NOT FOUND IN KERBEROS DATABASE",
    "CLIENT NOT FOUND IN KERBEROS DATABASE",
    "KDC IS UNAVAILABLE",
    # impacket.krb5.kerberosv5.sendReceive socket wrapper.
    "CONNECTION ERROR (",
    "CONNECTION REFUSED",
    "CONNECTIONREFUSED",
    "TIMED OUT",
    "TIMEDOUT",
    "NETWORK IS UNREACHABLE",
)


def exception_chain_text(exc_or_msg: Any) -> str:
    """Return string text for an exception plus its explicit cause/context chain."""
    if not isinstance(exc_or_msg, BaseException):
        return str(exc_or_msg or "")

    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc_or_msg
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        parts.append(str(current))
        current = current.__cause__ or current.__context__
    return " | ".join(part for part in parts if part)


#: The NT statuses a rejected sign-in most often carries, named for the operator.
_AUTH_REJECTION_STATUS_NAMES: dict[str, str] = {
    "0xc000006a": "STATUS_WRONG_PASSWORD",
    "0xc000006d": "STATUS_LOGON_FAILURE",
    "0xc0000022": "STATUS_ACCESS_DENIED",
    "0xc000015b": "STATUS_LOGON_TYPE_NOT_GRANTED",
    "0xc0000133": "STATUS_TIME_DIFFERENCE_AT_DC",
}

#: Kerberos AP errors that are a clock or lifetime problem, not a verdict on the
#: ticket itself: a retry after a clock sync can succeed with the same ticket.
_AP_CLOCK_ERROR_MARKERS: tuple[str, ...] = (
    "krb_ap_err_skew",
    "krb_ap_err_tkt_nyv",
    "krb_ap_err_tkt_expired",
    "0xc0000133",
)


def describe_auth_rejection(exc_or_msg: Any) -> str:
    """Name the Kerberos error and the NT status a refused sign-in returned.

    E.g. ``"KRB_ERR_GENERIC, NT status 0xC000006A (STATUS_WRONG_PASSWORD)"``.
    Reads the whole cause chain. Protocol error names and status codes only,
    never a credential; ``"the sign-in was refused"`` when neither is present.
    """
    blob = exception_chain_text(exc_or_msg)
    parts: list[str] = []
    name = re.search(r"Error Name:\s*([A-Z0-9_]+)", blob)
    if name:
        parts.append(name.group(1))
    else:
        bare = re.search(r"\b(KRB_AP_ERR_[A-Z0-9_]+|STATUS_[A-Z0-9_]+|SEC_E_[A-Z0-9_]+)\b", blob)
        if bare:
            parts.append(bare.group(1))
    status = re.search(r"NTStatus:\s*(0x[0-9A-Fa-f]{8})", blob) or re.search(
        r"\b(0x[Cc]0[0-9A-Fa-f]{6})\b", blob
    )
    if status:
        code = "0x" + status.group(1)[2:].upper()
        known = _AUTH_REJECTION_STATUS_NAMES.get(code.lower())
        parts.append(f"NT status {code} ({known})" if known else f"NT status {code}")
    return ", ".join(parts) or "the sign-in was refused"


def is_service_ticket_rejection(exc_or_msg: Any) -> bool:
    """Whether a service REFUSED the Kerberos ticket it was presented.

    True when the AP exchange itself was rejected (the service answered the
    AP-REQ with a Kerberos error) for a reason that belongs to the ticket: it is
    encrypted for another account, was altered, or names another service. A
    clock or lifetime error is excluded (the same ticket can work after a clock
    sync), and so is a logon-type denial, which is a verdict on the principal
    and has its own handling (``status_is_logon_type_denied``).
    """
    blob = exception_chain_text(exc_or_msg).lower()
    if not ("ap exchange rejected" in blob or "krb_ap_err_" in blob):
        return False
    if any(marker in blob for marker in _AP_CLOCK_ERROR_MARKERS):
        return False
    return not any(
        marker in blob for marker in ("logon_type_not_granted", "0xc000015b")
    )


#: How a target the egress guard refused is reported: it was not checked. Never
#: "closed", "offline" or "no access", which are facts about a contacted host.
SCOPE_EGRESS_REFUSAL_STATUS = "excluded"
SCOPE_EGRESS_REFUSAL_LABEL = "not checked: excluded from the engagement scope"


def is_scope_egress_refusal(exc_or_msg: Any) -> bool:
    """Return True when the engagement-scope egress guard stopped the contact.

    Typed first (``AssetScopeEgressRefused`` anywhere in the cause, context or
    exception-group chain), then the guard's message marker, which survives a
    library re-raising the error as text and asyncio merging several per-address
    errors into one ``OSError``. Check it BEFORE any other classifier: the
    outcome is :data:`SCOPE_EGRESS_REFUSAL_LABEL`, and nothing is retried.
    """
    from adscan_core.net_egress_guard import is_egress_refusal  # noqa: PLC0415

    return is_egress_refusal(exc_or_msg)


def _matches_any_marker(exc_or_msg: Any, markers: tuple[str, ...]) -> bool:
    if is_scope_egress_refusal(exc_or_msg):
        # Not a transport failure, an infrastructure error or a credential
        # rejection: no catalogue applies, so no fallback or retry is triggered.
        return False
    text_upper = exception_chain_text(exc_or_msg).upper()
    return any(marker in text_upper for marker in markers)


#: Markers of a KDC reply that could not be read as a Kerberos message. The
#: first two are the vendored Kerberos client's own wording
#: (``KerberosReplyMalformedError``); the last is the raw decoder message, kept
#: so a reply that fails to decode on any other path is still named.
MALFORMED_KDC_REPLY_MARKERS: tuple[str, ...] = (
    "TRUNCATED KDC REPLY",
    "MALFORMED OR TRUNCATED KDC REPLY",
    "INSUFFICIENT DATA -",
)

#: Operator wording for that condition, one sentence, shared by every surface.
MALFORMED_KDC_REPLY_SUMMARY = (
    "The domain controller's Kerberos reply arrived malformed or truncated, so "
    "it could not be read. This is a transport or protocol fault, not a verdict "
    "on the credential and not a rejection by the service."
)


def is_malformed_kdc_reply(exc_or_msg: Any) -> bool:
    """Return True when a Kerberos reply could not be decoded or was cut short.

    Typed first (``KerberosReplyMalformedError`` anywhere in the chain), then
    the message markers, which survive a library re-raising the error as text.
    It is never a credential rejection and never retried silently: the caller
    reports it as what it is.
    """
    if is_scope_egress_refusal(exc_or_msg):
        return False
    if isinstance(exc_or_msg, BaseException):
        seen: set[int] = set()
        current: BaseException | None = exc_or_msg
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            if type(current).__name__ == "KerberosReplyMalformedError":
                return True
            current = current.__cause__ or current.__context__
    text_upper = exception_chain_text(exc_or_msg).upper()
    return any(marker in text_upper for marker in MALFORMED_KDC_REPLY_MARKERS)


def is_native_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for kerbad/asyauth-native Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, NATIVE_KERBEROS_INFRA_ERROR_MARKERS)


def is_aiosmb_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for aiosmb Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, AIOSMB_KERBEROS_INFRA_ERROR_MARKERS)


def is_badldap_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for badldap Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, BADLDAP_KERBEROS_INFRA_ERROR_MARKERS)


def is_aardwolf_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for aardwolf/RDP Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, AARDWOLF_KERBEROS_INFRA_ERROR_MARKERS)


def is_pypsrp_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for pypsrp/pyspnego Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, PYPSRP_KERBEROS_INFRA_ERROR_MARKERS)


def is_impacket_tds_kerberos_infra_error(exc_or_msg: Any) -> bool:
    """Return True for Impacket TDS Kerberos infrastructure failures."""
    return _matches_any_marker(exc_or_msg, IMPACKET_TDS_KERBEROS_INFRA_ERROR_MARKERS)


# ---------------------------------------------------------------------------
# Impacket TDS transport / socket failures — the TCP connection never completed
# (host offline, filtered, or the connect landed on an unreachable multi-homed
# NIC). These are NOT credential rejections and must be reported as a transport
# failure (host offline), never as an authentication failure.
# ---------------------------------------------------------------------------
IMPACKET_TDS_TRANSPORT_ERROR_MARKERS: tuple[str, ...] = (
    # Impacket's ``tds.MSSQL`` leaves ``self.socket`` as the int ``0`` when the
    # TCP connect never completed; a later ``self.socket.sendall(...)`` then
    # raises this AttributeError. It is a socket-state artifact of a failed
    # connect, not a login rejection.
    "'INT' OBJECT HAS NO ATTRIBUTE 'SENDALL'",
    "HAS NO ATTRIBUTE 'SENDALL'",
    "HAS NO ATTRIBUTE 'RECV'",
    "HAS NO ATTRIBUTE 'SEND'",
    # Raw socket / OS connect failures.
    "CONNECTION REFUSED",
    "CONNECTIONREFUSED",
    "CONNECTION RESET",
    "CONNECTION ABORTED",
    "BROKEN PIPE",
    "NOT CONNECTED",
    "TIMED OUT",
    "TIMEDOUT",
    "NO ROUTE TO HOST",
    "NETWORK IS UNREACHABLE",
    "HOST IS UNREACHABLE",
    "CONNECTION ERROR (",
    "[ERRNO ",
)


def is_impacket_tds_transport_error(exc_or_msg: Any) -> bool:
    """Return True for an Impacket TDS transport/socket failure (not auth).

    Distinguishes a failed TCP connect (host offline / filtered / an unreachable
    multi-homed NIC) from a credential rejection so the attack-path verifier can
    report ``host_offline`` instead of mislabeling connectivity as
    ``auth_failed``.
    """
    return _matches_any_marker(exc_or_msg, IMPACKET_TDS_TRANSPORT_ERROR_MARKERS)


# ---------------------------------------------------------------------------
# Transport loss — the connection to the server dropped or never completed,
# whatever the protocol (LDAP over badldap, SMB over aiosmb, raw sockets). A
# stage that hits one of these did not read its part of the directory: it was
# cut off, which is neither "nothing there" nor "access denied".
# ---------------------------------------------------------------------------
TRANSPORT_LOSS_ERROR_MARKERS: tuple[str, ...] = (
    # badldap (vendor/badldap/badldap/connection.py): the reader task saw the
    # socket close, then every later operation on the connection refuses.
    "CONNECTION CLOSED!",
    "CONNECTION NOT RUNNING",
    # Raw socket / OS failures, as str(OSError) renders them.
    "CONNECTION RESET",
    "CONNECTION ABORTED",
    "CONNECTION REFUSED",
    "CONNECT CALL FAILED",
    "BROKEN PIPE",
    "NO ROUTE TO HOST",
    "HOST IS UNREACHABLE",
    "NETWORK IS UNREACHABLE",
    "TIMED OUT",
)


def is_transport_loss_error(exc_or_msg: Any) -> bool:
    """Return True when the failure is a lost or failed connection, not a refusal.

    Typed first (``ConnectionError``, ``TimeoutError`` and an ``OSError`` whose
    errno is a network one, anywhere in the cause chain), then the marker
    catalogue, which covers libraries that raise a bare ``Exception`` with a
    message (badldap's ``Connection closed!``). A local file error
    (``FileNotFoundError``, ``PermissionError``) is not a transport loss.
    """
    import asyncio  # noqa: PLC0415 - keep the module import-light
    import errno  # noqa: PLC0415

    if is_scope_egress_refusal(exc_or_msg):
        return False
    network_errnos = {
        getattr(errno, name)
        for name in (
            "ECONNRESET",
            "ECONNREFUSED",
            "ECONNABORTED",
            "EHOSTUNREACH",
            "EHOSTDOWN",
            "ENETUNREACH",
            "ENETDOWN",
            "ENETRESET",
            "ETIMEDOUT",
            "EPIPE",
            "ENOTCONN",
        )
        if hasattr(errno, name)
    }
    current: Any = exc_or_msg
    seen: set[int] = set()
    while isinstance(current, BaseException) and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (ConnectionError, TimeoutError, asyncio.TimeoutError)):
            return True
        if isinstance(current, OSError) and getattr(current, "errno", None) in network_errnos:
            return True
        current = current.__cause__ or current.__context__
    return _matches_any_marker(exc_or_msg, TRANSPORT_LOSS_ERROR_MARKERS)


# ---------------------------------------------------------------------------
# Kerberos soft errors — KDC reachable but cannot authenticate this principal
# for account-level reasons. Kerberos cannot proceed, but NTLM with the same
# credential might still work, so these trigger the same NTLM fallback path
# as infrastructure errors.
# ---------------------------------------------------------------------------

# kerbad KerberosError.__str__ format (vendor/kerbad/kerbad/protocol/errors.py):
#   '%s Error Name: %s Detail: "%s" ' % (extra_msg, errorcode.name, errormsg)
# Example: ' Error Name: KDC_ERR_KEY_EXPIRED Detail: "Password has expired..."'
# The error name is the KerberosErrorCode enum member name (all caps, underscores).
# The detail is the KerberosErrorMessage value string.
KERBEROS_SOFT_ERROR_MARKERS: tuple[str, ...] = (
    # KDC_ERR_KEY_EXPIRED (0x17) — password expired, must change before logon.
    # kerbad error name: "KDC_ERR_KEY_EXPIRED"
    # kerbad detail:     "Password has expired—change password to reset"
    # NTLM still works with the expired credential for SAMR SamrChangePasswordUser.
    "ERROR NAME: KDC_ERR_KEY_EXPIRED",
    "KDC_ERR_KEY_EXPIRED",
    "PASSWORD HAS EXPIRED",
    # KRB_AP_ERR_TKT_EXPIRED (0x1f) — service ticket / TGT in ccache has expired.
    # kerbad error name: "KRB_AP_ERR_TKT_EXPIRED"
    # kerbad detail:     "The ticket has expired"
    # Both NTLM fallback and TGT renewal should be tried when this fires.
    "ERROR NAME: KRB_AP_ERR_TKT_EXPIRED",
    "KRB_AP_ERR_TKT_EXPIRED",
    "THE TICKET HAS EXPIRED",
    # KDC_ERR_CLIENT_REVOKED (0x12) — account disabled/locked.
    # kerbad error name: "KDC_ERR_CLIENT_REVOKED"
    # kerbad detail:     "Client's credentials have been revoked"
    "ERROR NAME: KDC_ERR_CLIENT_REVOKED",
    "KDC_ERR_CLIENT_REVOKED",
    "CREDENTIALS HAVE BEEN REVOKED",
)


def is_kerberos_soft_error(exc_or_msg: Any) -> bool:
    """Return True for account-level Kerberos failures where NTLM fallback is warranted.

    These are NOT infrastructure failures — the KDC responded and rejected the
    request for account reasons (expired password, revoked account). NTLM may
    still succeed where Kerberos cannot, e.g. SamrChangePasswordUser accepts
    NTLM with an expired credential to allow the password change.
    """
    return _matches_any_marker(exc_or_msg, KERBEROS_SOFT_ERROR_MARKERS)


# ---------------------------------------------------------------------------
# Unreachable foreign / trust realm — a partner domain whose KDC the current
# credential cannot authenticate against (cross-forest AES-only KDC, no shared
# trust key, foreign realm we have no usable secret for). The AS-REQ comes back
# with KDC_ERR_ETYPE_NOTSUPP / KDC_ERR_PREAUTH_FAILED, OR kerbad returns a
# ``None`` TGT which downstream asn1crypto tries to ``load(None)`` —
# ``TypeError: encoded_data must be a byte string, not NoneType``. Both are ONE
# root cause: we simply cannot reach that realm with this credential. There is
# no recovery (re-mint, clock-resync and the ETYPE-INFO2 probe all assume we own
# a secret valid in that realm), so the correct end state is a single clean
# "realm not reachable" line, NOT a raw asn1 TypeError or a 160-line
# KerberosError traceback. Both the trust enumerator and the attack-path LDAP
# bind classify with this helper so the user-facing message stays consistent.
# ---------------------------------------------------------------------------
UNREACHABLE_FOREIGN_REALM_ERROR_MARKERS: tuple[str, ...] = (
    # kerbad returned a None ticket → asn1crypto load(None) (asn1crypto/core.py).
    "ENCODED_DATA MUST BE A BYTE STRING, NOT NONETYPE",
    "MUST BE A BYTE STRING, NOT NONETYPE",
    # AES-only / RC4-blocked KDC the credential's etypes do not satisfy. NOT a
    # generic infra marker (KDC_ERR_ETYPE_NOTSUPP owns the ETYPE-INFO2 probe
    # recovery for the LOCAL realm); here it specifically means a FOREIGN realm
    # we cannot satisfy, so the caller gates this only on the cross-realm path.
    "KDC_ERR_ETYPE_NOTSUPP",
    "KDC HAS NO SUPPORT FOR ENCRYPTION TYPE",
    # Foreign-realm preauth we cannot satisfy (no shared trust key / wrong creds
    # for that realm). Matched by the KDC's own error name only: the vendored
    # Kerberos client used to prefix EVERY error of a pre-authenticated AS-REQ
    # with "Preauth failed!", a KDC that was merely starting included.
    "KDC_ERR_PREAUTH_FAILED",
)


def is_unreachable_foreign_realm_error(exc_or_msg: Any) -> bool:
    """Return True when a foreign/trust realm cannot be authenticated to.

    Covers the two ways one root cause (a ``None`` Kerberos ticket from a
    foreign-realm AS-REQ the credential cannot satisfy) surfaces: the
    ``encoded_data must be a byte string, not NoneType`` asn1 ``TypeError`` and
    the ``KDC_ERR_ETYPE_NOTSUPP`` / preauth-failed ``KerberosError``. Used by the
    trust enumerator and the attack-path LDAP bind to render ONE clean
    "realm not reachable" line instead of a raw traceback. There is no recovery
    for this case — the realm is genuinely out of reach with this credential.
    """
    return _matches_any_marker(exc_or_msg, UNREACHABLE_FOREIGN_REALM_ERROR_MARKERS)


# ---------------------------------------------------------------------------
# Credential rejection — the DC POSITIVELY refused the supplied secret/principal.
# This is a USER problem (a wrong password or NT hash, an unknown/disabled/locked
# account), NOT an ADscan fault, so it must render as ONE clean, actionable line
# and NEVER as a multi-frame Rich traceback. It is the local-realm counterpart of
# ``is_unreachable_foreign_realm_error`` (which owns the CROSS-realm case): the KDC
# named the reason and the reason is "this credential does not work here".
#
# The distinction that draws the expected-vs-unexpected boundary: only errors where
# the server DEFINITIVELY named a credential/account cause belong here. A generic
# transport/network failure, an unclassifiable KDC refusal, or any real ADscan bug
# is deliberately NOT matched, so it keeps the full-traceback debugging path.
# ---------------------------------------------------------------------------
CREDENTIAL_REJECTION_ERROR_MARKERS: tuple[str, ...] = (
    # kerbad KerberosError names — the KDC verified and refused the credential.
    # KDC_ERR_PREAUTH_FAILED (0x18) — wrong password / NT hash / AES key.
    "ERROR NAME: KDC_ERR_PREAUTH_FAILED",
    "KDC_ERR_PREAUTH_FAILED",
    "PRE-AUTHENTICATION INFORMATION WAS INVALID",
    # KDC_ERR_C_PRINCIPAL_UNKNOWN — the client principal does not exist.
    "ERROR NAME: KDC_ERR_C_PRINCIPAL_UNKNOWN",
    "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    "CLIENT NOT FOUND IN KERBEROS DATABASE",
    # KDC_ERR_CLIENT_REVOKED (0x12) — account disabled or locked out.
    "ERROR NAME: KDC_ERR_CLIENT_REVOKED",
    "KDC_ERR_CLIENT_REVOKED",
    "CREDENTIALS HAVE BEEN REVOKED",
    # KDC_ERR_KEY_EXPIRED (0x17) — password expired, must change before logon.
    "ERROR NAME: KDC_ERR_KEY_EXPIRED",
    "KDC_ERR_KEY_EXPIRED",
    "PASSWORD HAS EXPIRED",
    # NTLM/SPNEGO wording for the same "the secret is wrong" verdict, in case a
    # credential rejection surfaces on the NTLM leg instead of Kerberos.
    "SEC_E_LOGON_DENIED",
    "STATUS_LOGON_FAILURE",
    "INVALIDCREDENTIALS",
)


# ---------------------------------------------------------------------------
# Certificate-binding refusal (PKINIT) — the KDC refused a certificate-auth
# request because the certificate does not satisfy strong certificate binding
# (KB5014754): a certificate with no SID security extension mapped implicitly by
# UPN, or a weak explicit ``altSecurityIdentities`` mapping under Full SCBE. This
# is the ESC9 mitigation working, not an ADscan fault — the honest outcome is a
# hardened positive control, never a compromise claim and never a crash.
#
# Code 66 is KDC_ERR_CERTIFICATE_MISMATCH in RFC 4120 7.5.9 ("reserved for
# PKINIT") and RFC 4556; KRB_AP_ERR_USER_TO_USER_REQUIRED is 69. The vendored
# kerbad table used to decode 66 as the user-to-user error (it followed a
# Microsoft table), and now follows the RFC (locked by
# tests/unit/vendor/test_kerbad_error_codes_rfc4120.py), so a refusal names
# KDC_ERR_CERTIFICATE_MISMATCH and matches the name markers in any context. The
# user-to-user wording below stays recognised in a PKINIT flow
# (``pkinit_context=True``) for an error text produced by an older build or
# another tool that still carries the old name.
# ---------------------------------------------------------------------------

#: Kerberos error-code 66 — ``KDC_ERR_CERTIFICATE_MISMATCH`` in PKINIT (RFC 4556).
KDC_ERR_CERTIFICATE_MISMATCH_CODE = 66

#: Unambiguous certificate-mismatch wording. These arise ONLY from a PKINIT
#: certificate-binding refusal (e.g. a path that surfaces the RFC-4556 name, or
#: certipy's "Object SID mismatch" phrasing), so they match regardless of
#: context.
CERTIFICATE_BINDING_REFUSAL_NAME_MARKERS: tuple[str, ...] = (
    "KDC_ERR_CERTIFICATE_MISMATCH",
    "CERTIFICATE MISMATCH",
    "OBJECT SID MISMATCH",
)

#: kerbad's RFC-4120 MIS-DECODE of code 66. It is a certificate-binding refusal
#: ONLY when the caller is in a PKINIT/cert-auth flow; a genuine U2U path must
#: still read as U2U, so this bridge is gated on ``pkinit_context``.
CERTIFICATE_BINDING_REFUSAL_PKINIT_MARKERS: tuple[str, ...] = (
    "KRB_AP_ERR_USER_TO_USER_REQUIRED",
    "USER-TO-USER AUTHORIZATION IS REQUIRED",
)


def _kerberos_error_code(exc_or_msg: Any) -> int | None:
    """Return the numeric Kerberos error-code from an exception chain, if present.

    Walks ``__cause__`` / ``__context__`` looking for a kerbad-style
    ``KerberosError`` carrying an ``errorcode`` (an enum member exposing
    ``.value``, or a bare int). Returns the first code found, else ``None``.
    Duck-typed so this classifier never imports kerbad.
    """
    if not isinstance(exc_or_msg, BaseException):
        return None
    seen: set[int] = set()
    current: BaseException | None = exc_or_msg
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        code = getattr(current, "errorcode", None)
        if code is not None:
            value = getattr(code, "value", code)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
        current = current.__cause__ or current.__context__
    return None


def is_certificate_binding_refusal(
    exc_or_msg: Any, *, pkinit_context: bool = False
) -> bool:
    """Return True when the KDC refused a PKINIT request for certificate binding.

    The domain controller enforces strong certificate binding (KB5014754) and
    rejected the certificate: no SID security extension + an implicit UPN mapping,
    or a weak explicit ``altSecurityIdentities`` mapping under Full SCBE. This is
    the certificate-mapping equivalent of ``is_credential_rejection_error`` — a
    DEFINITIVE server verdict, not an ADscan bug, so a caller renders it as a
    hardened positive control rather than a traceback.

    Resolution of the RFC-4120/RFC-4556 code-66 collision (see module comment):

    * Unambiguous certificate-mismatch wording
      (``CERTIFICATE_BINDING_REFUSAL_NAME_MARKERS``) matches in any context.
    * When ``pkinit_context`` is True (the caller is in a cert-auth flow), the
      numeric code ``66`` AND kerbad's mis-decoded U2U wording
      (``CERTIFICATE_BINDING_REFUSAL_PKINIT_MARKERS``) both count — because in a
      PKINIT flow code 66 is ``KDC_ERR_CERTIFICATE_MISMATCH``, never U2U.
    * With ``pkinit_context=False`` (the default) a genuine RFC-4120
      ``KRB_AP_ERR_USER_TO_USER_REQUIRED`` is NOT matched, so a real U2U path
      keeps its correct meaning.
    """
    if _matches_any_marker(exc_or_msg, CERTIFICATE_BINDING_REFUSAL_NAME_MARKERS):
        return True
    if not pkinit_context:
        return False
    if _kerberos_error_code(exc_or_msg) == KDC_ERR_CERTIFICATE_MISMATCH_CODE:
        return True
    return _matches_any_marker(exc_or_msg, CERTIFICATE_BINDING_REFUSAL_PKINIT_MARKERS)


def is_credential_rejection_error(exc_or_msg: Any) -> bool:
    """Return True for a Kerberos/NTLM error SHAPED like a credential rejection.

    A wrong-password/NT-hash preauth failure, an unknown client principal, or a
    disabled/locked/expired account. These are NOT ADscan faults, so a caller must
    not present a multi-frame Rich traceback for them.

    IMPORTANT — this is a SHAPE classifier, not a final verdict. A
    credential-rejection-shaped Kerberos error does NOT prove the credential is
    bad: a machine account whose AES preauth cannot be derived from an NT hash, or
    a non-default machine-account salt, fails the Kerberos leg with
    ``KDC_ERR_PREAUTH_FAILED`` while NTLM accepts the SAME (valid) credential.
    Only the layer that has tried EVERY auth method (Kerberos AND NTLM) may render
    a "credential rejected" verdict. An early pre-mint seam with an NTLM fallback
    downstream (``kerberos_transport.get_tgt``) must therefore defer — keep the
    traceback as evidence and stay DEBUG-only, never alarm the operator here.

    Deliberately conservative: it matches ONLY errors where the server named a
    credential/account cause. A generic transport failure or an unclassifiable
    refusal is NOT matched, so a genuine ADscan bug keeps the full-traceback path.

    A Kerberos error code in the chain decides on its own
    (:data:`CREDENTIAL_REJECTION_KERBEROS_CODES`): the KDC named its answer, and
    any other code (a service that is not available yet, a clock skew, an
    encryption type) is not about the credential, whatever words surround it.
    """
    if is_scope_egress_refusal(exc_or_msg):
        return False
    code = _kerberos_error_code(exc_or_msg)
    if code is not None:
        return code in CREDENTIAL_REJECTION_KERBEROS_CODES
    return _matches_any_marker(exc_or_msg, CREDENTIAL_REJECTION_ERROR_MARKERS)


#: The Kerberos error codes that answer for the credential itself (RFC 4120
#: 7.5.9): the secret is wrong, the account does not exist, is disabled or
#: locked, or its password has expired. Every other code is the KDC declining to
#: judge it.
CREDENTIAL_REJECTION_KERBEROS_CODES: dict[int, str] = {
    6: "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    18: "KDC_ERR_CLIENT_REVOKED",
    23: "KDC_ERR_KEY_EXPIRED",
    24: "KDC_ERR_PREAUTH_FAILED",
}


def _chain_text_with_bind_diagnostics(exc: BaseException) -> str:
    """The chain's text plus each LDAP bind's raw ``diagnosticMessage``.

    badldap's formatted message drops the ``data`` sub-status a domain
    controller puts in the diagnostic, and that sub-status is what tells a wrong
    secret (``data 52e``) from a bind refused for another reason.
    """
    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        parts.append(str(current))
        raw = getattr(current, "diagnostic_message", None)
        if isinstance(raw, (bytes, bytearray)):
            parts.append(bytes(raw).decode("utf-8", errors="ignore"))
        elif raw:
            parts.append(str(raw))
        current = current.__cause__ or current.__context__
    return " ".join(part for part in parts if part)


def definitive_credential_rejection(exc_or_msg: Any) -> str | None:
    """What the domain controller said about the credential, when it said so.

    The VERDICT counterpart of the shape classifier
    :func:`is_credential_rejection_error`: a Kerberos credential code
    (:data:`CREDENTIAL_REJECTION_KERBEROS_CODES`), or an LDAP bind whose
    diagnostic carries a credential sub-status, read through the same classifier
    the sign-in lockout guard uses (``adscan_core.auth_outcome.classify_ldap_bind``:
    ``data 52e`` wrong secret, ``533``/``775``/``701``/``532``/``773`` the
    account's state). Returns the Kerberos code name or the bind's reason, or
    ``None``. A bare ``invalidCredentials`` / ``SEC_E_LOGON_DENIED`` is not a
    verdict: a domain controller answers it too while it is starting, or when
    NTLM is disabled by policy.
    """
    if not isinstance(exc_or_msg, BaseException) or is_scope_egress_refusal(exc_or_msg):
        return None
    code = _kerberos_error_code(exc_or_msg)
    if code is not None:
        return CREDENTIAL_REJECTION_KERBEROS_CODES.get(code)
    return ldap_bind_credential_rejection(exc_or_msg)


def ldap_bind_credential_verdict(exc: BaseException) -> Any:
    """The lockout guard's verdict on a failed LDAP bind, from its own diagnostic.

    Reads only the bind (``adscan_core.auth_outcome.classify_ldap_bind`` over
    the chain text plus each bind's raw ``diagnosticMessage``), so a Kerberos
    error that preceded an NTLM fallback in the same chain never decides it.
    Returns an ``AuthVerdict``; ``UNKNOWN`` for a bare ``invalidCredentials`` /
    ``SEC_E_LOGON_DENIED`` (a starting domain controller answers that too, and so
    does one with NTLM disabled by policy).
    """
    from adscan_core.auth_outcome import AuthOutcome, AuthVerdict, classify_ldap_bind  # noqa: PLC0415

    if not isinstance(exc, BaseException) or is_scope_egress_refusal(exc):
        return AuthVerdict(AuthOutcome.UNKNOWN)
    return classify_ldap_bind(_chain_text_with_bind_diagnostics(exc))


def ldap_bind_credential_rejection(exc: Any) -> str | None:
    """The reason when a failed LDAP bind's diagnostic names the credential or account.

    ``data 52e`` (wrong secret) or an account-state sub-status; ``None`` otherwise.
    """
    from adscan_core.auth_outcome import AuthOutcome  # noqa: PLC0415

    verdict = ldap_bind_credential_verdict(exc)
    if verdict.outcome in (AuthOutcome.WRONG_SECRET, AuthOutcome.ACCOUNT_STATE):
        return verdict.reason or "the credential was refused"
    return None


#: Kerberos error-code 29 (RFC 4120 7.5.9): the KDC answered but its service is
#: not available, which a domain controller reports while it is still starting
#: or after it resumed in a bad state.
KDC_ERR_SVC_UNAVAILABLE_CODE = 29

KDC_SERVICE_UNAVAILABLE_MARKERS: tuple[str, ...] = (
    "KDC_ERR_SVC_UNAVAILABLE",
    "A SERVICE IS NOT AVAILABLE",
)


def is_kdc_service_unavailable(exc_or_msg: Any) -> bool:
    """True when the domain controller's Kerberos service said it is not available.

    Neither a verdict on the credential nor a clock problem: the KDC did not
    judge the request at all. Matched by the numeric code anywhere in the
    exception chain, or by the error name in its text.
    """
    if _kerberos_error_code(exc_or_msg) == KDC_ERR_SVC_UNAVAILABLE_CODE:
        return True
    return _matches_any_marker(exc_or_msg, KDC_SERVICE_UNAVAILABLE_MARKERS)
