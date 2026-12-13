"""Credential service for credential-related operations.

This module provides services for credential verification, roasting attacks
(Kerberoast, ASREPRoast), and password spraying.
"""

from typing import Callable, Dict, List, Optional, Any
from dataclasses import dataclass
from enum import Enum
import subprocess
import os
import logging
import re
import shlex

from adscan_internal import telemetry
from adscan_core.rich_output import print_info_debug
from adscan_internal.command_runner import CommandSpec, default_runner
from adscan_internal.services.base_service import BaseService
from adscan_internal.core import CredentialFoundEvent
from adscan_internal.execution_outcomes import output_has_timeout_marker
from adscan_internal.integrations.impacket.parsers import (
    extract_kerberoast_candidate_users,
    parse_kerberoast_output,
)
from adscan_internal.subprocess_env import (
    command_string_needs_clean_env,
    get_clean_env_for_compilation,
)
from adscan_core.rich_output import print_exception


logger = logging.getLogger(__name__)

_NETEXEC_NEGATIVE_AUTH_LINE_RE = re.compile(
    r"\[-\]\s+(?P<principal>[^\s]+(?:\\|/)[^:\s]+):",
    re.IGNORECASE,
)

CommandExecutor = Callable[[str, int], subprocess.CompletedProcess[str] | None]


def _default_executor(command: str, timeout: int) -> subprocess.CompletedProcess[str]:
    """Execute a shell command using the shared command runner.

    Args:
        command: Command string to execute.
        timeout: Timeout in seconds.

    Returns:
        subprocess.CompletedProcess instance.
    """
    use_clean_env = command_string_needs_clean_env(command)
    cmd_env = get_clean_env_for_compilation() if use_clean_env else None
    return default_runner.run(
        CommandSpec(
            command=command,
            timeout=timeout,
            shell=True,
            capture_output=True,
            text=True,
            check=False,
            env=cmd_env,
        )
    )


def _ensure_completed_process(
    result: subprocess.CompletedProcess[str] | None, *, operation: str
) -> subprocess.CompletedProcess[str]:
    """Return a completed process or raise a descriptive error.

    Some command runners may return ``None`` when execution fails before a
    process result is available (for example, pre-execution errors in wrappers).
    Service methods expect a process-like object and should fail with a clear
    domain-specific message rather than ``AttributeError`` on ``stdout``.
    """
    if not isinstance(result, subprocess.CompletedProcess):
        raise RuntimeError(f"{operation} command returned no process result.")
    return result


async def _diagnose_kdc_unreachable(*, kdc_ip: str, original_error: str) -> str:
    """Translate a Kerberos transport failure into an actionable diagnosis.

    Runs a 2-second native TCP probe to ``kdc_ip:88`` and maps the three
    probe outcomes to operator-facing language. Replaces the historic
    NetExec LDAP fallback, which gave a different protocol's answer when
    Kerberos was actually unreachable — a silent inconsistency this
    message removes. Never raises.
    """
    from adscan_internal.services.network_probe_service import tcp_probe

    if not kdc_ip:
        return f"Kerberos transport error (KDC address not set): {original_error}"

    probe = await tcp_probe(kdc_ip, 88, timeout=2.0)
    if probe.status == "filtered":
        return (
            f"Kerberos KDC unreachable: TCP/88 on {kdc_ip} is filtered "
            "(no response). Verify network access from this host before "
            "retrying — credentials cannot be validated without KDC access."
        )
    if probe.status == "closed":
        return (
            f"Kerberos KDC unreachable: TCP/88 on {kdc_ip} actively refused "
            "the connection. The KDC service may be stopped on the DC."
        )
    return f"Kerberos transport error (TCP/88 reachable on {kdc_ip}): {original_error}"


#: Wordings that positively identify a rejected secret when the KDC failure
#: carries no error code. Deliberately narrow — a bare "password" also appears
#: in "password expired" / "password must be changed", which are account states,
#: not wrong secrets.
_WRONG_SECRET_MARKERS: tuple[str, ...] = (
    "preauth",
    "pre-authentication",
    "pre authentication",
    "bad cred",
    "wrong password",
    "invalid password",
    "incorrect password",
)


def _mentions_wrong_secret(exc: BaseException) -> bool:
    """Return whether a codeless auth failure names the secret as the problem."""
    text = " ".join(f"{type(c).__name__}: {c}".lower() for c in _walk_exc_chain(exc))
    return any(marker in text for marker in _WRONG_SECRET_MARKERS)


def _kerberos_error_code_name(exc: BaseException) -> str:
    """Return the KDC error-code name carried anywhere in the exception chain.

    kerbad attaches ``errorcode`` to its ``KerberosError``; ADscan's transport
    wraps that in a domain exception, so the code is one or two ``__cause__``
    links down. Returns ``""`` when the failure carries no KDC code at all —
    which is itself the important signal: without a code the KDC never told us
    anything classifiable about the credential.
    """
    for candidate in _walk_exc_chain(exc):
        code = getattr(candidate, "errorcode", None)
        if code is not None:
            return str(getattr(code, "name", code))
    return ""


def _log_kerberos_auth_diagnostic(
    *,
    domain: str,
    username: str,
    requested_etypes: Any,
    exc: BaseException,
    code_name: str,
) -> None:
    """Record why a Kerberos authentication failed, before it becomes a status.

    A bare "Incorrect credentials" line is undiagnosable from a session
    recording: it hides whether the KDC rejected the secret, refused the
    encryption type, or was answering a request built with a stale clock. The
    KDC error-code name, the etypes we asked for and the realm skew currently
    applied are not secrets. Best-effort; never raises. Bracket-free marker —
    Rich silently drops a ``[bracketed]`` prefix.
    """
    try:
        from adscan_internal.rich_output import mark_sensitive  # noqa: PLC0415
        from adscan_internal.services._kerberos_recovery import (  # noqa: PLC0415
            get_realm_skew,
        )

        skew = get_realm_skew(domain)
        print_info_debug(
            "kdc-auth-failure: user=%s domain=%s error_code=%s requested_etypes=%s "
            "realm_skew=%s exc=%s: %s"
            % (
                mark_sensitive(username or "", "user"),
                mark_sensitive(domain or "", "domain"),
                code_name or "none",
                requested_etypes if requested_etypes else "default",
                f"{skew.total_seconds():+.0f}s" if skew is not None else "none",
                type(exc).__name__,
                mark_sensitive(str(exc), "detail"),
            )
        )
    except Exception:  # noqa: BLE001
        pass


def _walk_exc_chain(exc: BaseException, *, max_depth: int = 10) -> list[BaseException]:
    """Return the exception and its ``__cause__`` / ``__context__`` chain.

    Bounded to ``max_depth`` to guard against cyclic chains. Used to classify a
    bind failure (definitive credential rejection vs transport/policy) across
    the whole nested chain badldap/aiosmb may raise.
    """
    seen: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and len(seen) < max_depth:
        if current in seen:
            break
        seen.append(current)
        current = current.__cause__ or current.__context__
    return seen


class CredentialStatus(str, Enum):
    """Status of credential verification."""

    VALID = "valid"
    INVALID = "invalid"
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_DISABLED = "account_disabled"
    PASSWORD_EXPIRED = "password_expired"
    PASSWORD_MUST_CHANGE = "password_must_change"
    USER_NOT_FOUND = "user_not_found"
    ACCOUNT_RESTRICTION = "account_restriction"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass
class CredentialVerificationResult:
    """Result of credential verification.

    Attributes:
        status: Verification status
        username: Username tested
        domain: Domain tested against
        credential_type: Type of credential (password or hash)
        error_message: Error message if verification failed
        is_admin: Whether account has admin privileges (if detected)
        raw_output: Raw tool output when available (not serialized for security)
        protocol_used: Which transport actually produced the verdict
            ("kerberos", "ntlm-ldap", "ntlm-smb"). Lets the caller render an
            accurate Protocol label instead of a hardcoded one.
        verdict_is_definitive: Whether the server gave a POSITIVE, classified
            answer about this credential — a Kerberos ``KDC_ERR_PREAUTH_FAILED``
            /``KDC_ERR_C_PRINCIPAL_UNKNOWN``, an NTLM ``STATUS_LOGON_FAILURE`` /
            ``invalidCredentials``, or an explicit account-state code. It is
            ``False`` for anything ADscan merely failed to complete. Only a
            definitive verdict may drive a destructive decision such as deleting
            the stored credential: "we could not tell why the KDC refused" is
            NOT "the secret is wrong", and conflating the two has already
            deleted freshly-minted, perfectly valid credentials.
    """

    status: CredentialStatus
    username: str
    domain: str
    credential_type: str = "password"
    error_message: Optional[str] = None
    is_admin: bool = False
    protocol_used: str = "kerberos"
    verdict_is_definitive: bool = False
    # True when the account-lockout guard withheld the sign-in: the credential was
    # never judged (not invalid, not an error), so nothing may be recorded against
    # it and no other protocol is tried.
    skipped_for_lockout: bool = False
    # Raw command output is kept for in-process consumers (e.g. CLI) but is
    # intentionally excluded from serialized representations to avoid leaking
    # potentially sensitive information.
    raw_output: Optional[str] = None

    def is_valid(self) -> bool:
        """Check if credentials are valid."""
        return self.status == CredentialStatus.VALID

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "status": self.status.value,
            "username": self.username,
            "domain": self.domain,
            "credential_type": self.credential_type,
            "error_message": self.error_message,
            "is_admin": self.is_admin,
        }


@dataclass
class RoastingResult:
    """Result of a roasting attack (Kerberoast/ASREPRoast).

    Attributes:
        attack_type: Type of attack (kerberoast or asreproast)
        domain: Target domain
        hashes_found: Number of hashes extracted
        roastable_users: List of roastable usernames
        output_file: Path to output file with hashes
        success: Whether attack succeeded
        error_message: Error message if attack failed
    """

    attack_type: str  # "kerberoast" or "asreproast"
    domain: str
    hashes_found: int = 0
    roastable_users: List[str] = None
    output_file: Optional[str] = None
    success: bool = False
    error_message: Optional[str] = None

    def __post_init__(self):
        """Initialize roastable_users if None."""
        if self.roastable_users is None:
            self.roastable_users = []

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "attack_type": self.attack_type,
            "domain": self.domain,
            "hashes_found": self.hashes_found,
            "roastable_users": self.roastable_users,
            "output_file": self.output_file,
            "success": self.success,
            "error_message": self.error_message,
        }


@dataclass
class PasswordChangeResult:
    """Result of a NetExec password-change operation."""

    success: bool
    username: str
    domain: str
    error_message: Optional[str] = None
    raw_output: Optional[str] = None


_NTLM_FALLBACK_LABELS = {
    "ntlm-ldap": "NTLM over LDAP",
    "ntlm-smb": "NTLM over SMB",
}


def ntlm_fallback_success_line(result: Any) -> Optional[str]:
    """Return the operator line for a credential an NTLM fallback VALIDATED.

    Only a VALID verdict from an NTLM fallback (the KDC being unreachable) earns
    the line. A refusal, a lockout or an error returns ``None``: the caller's own
    failure line is then the single honest outcome.
    """
    if getattr(result, "status", None) is not CredentialStatus.VALID:
        return None
    label = _NTLM_FALLBACK_LABELS.get(getattr(result, "protocol_used", None))
    if label is None:
        return None
    return (
        "Kerberos KDC was unreachable; credential validated via "
        f"[bold]{label}[/bold] (no TGT minted)."
    )


def _lockout_skip_result(
    exc: BaseException,
    *,
    username: str,
    domain: str,
    credential_type: str,
    protocol_used: str = "kerberos",
) -> "Optional[CredentialVerificationResult]":
    """A skipped (not failed) result when the lockout guard refused, else ``None``."""
    from adscan_core.auth_attempt_guard import refusal_in_chain  # noqa: PLC0415

    refusal = refusal_in_chain(exc)
    if refusal is None:
        return None
    return CredentialVerificationResult(
        status=CredentialStatus.ERROR,
        username=username,
        domain=domain,
        credential_type=credential_type,
        error_message=str(refusal),
        protocol_used=protocol_used,
        verdict_is_definitive=False,
        skipped_for_lockout=True,
    )


#: How long a verification waits for a domain controller whose Kerberos service
#: answered that it is not available yet (``KDC_ERR_SVC_UNAVAILABLE``: it is still
#: starting), and how often it asks again. Each retry is an AS-REQ the KDC does
#: not judge, so it costs the account nothing.
KDC_NOT_READY_WAIT_SECONDS = 180.0
KDC_NOT_READY_POLL_SECONDS = 15.0
#: After a wait ran to its maximum for a realm, later verifications in the same
#: session do not wait again for this long; they report the state at once.
KDC_NOT_READY_REWAIT_AFTER_SECONDS = 600.0
_KDC_WAIT_GAVE_UP: dict[str, float] = {}

DC_NOT_READY_MESSAGE = (
    "Could not verify the credential: the domain controller is not ready yet. Its "
    "Kerberos service answered that it is not available (KDC_ERR_SVC_UNAVAILABLE), "
    "which a domain controller does for a few minutes after it starts, and a "
    "refusal it gives meanwhile is not a verdict on the password. The credential "
    "was not judged and is kept. Run the scan again once the domain controller "
    "has finished starting; if this persists, check that the Kerberos Key "
    "Distribution Center service is running on it."
)


def _dc_not_ready_result(
    *, username: str, domain: str, credential_type: str, protocol_used: str = "kerberos"
) -> "CredentialVerificationResult":
    """The no-verdict result for a domain controller that said it is not ready."""
    return CredentialVerificationResult(
        status=CredentialStatus.ERROR,
        username=username,
        domain=domain,
        credential_type=credential_type,
        error_message=DC_NOT_READY_MESSAGE,
        protocol_used=protocol_used,
        verdict_is_definitive=False,
    )


def _dc_reported_not_ready(exc: BaseException, domain: str) -> bool:
    """Whether the domain controller, not the network, said it cannot judge yet.

    The KDC's own ``KDC_ERR_SVC_UNAVAILABLE`` in the chain, or the same answer
    recorded for the realm a moment ago by any transport (the lockout guard's
    rule 10).
    """
    from adscan_core import auth_attempt_guard  # noqa: PLC0415
    from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
        is_kdc_service_unavailable,
    )

    try:
        if is_kdc_service_unavailable(exc):
            return True
        return auth_attempt_guard.realm_service_not_ready(domain)
    except Exception:  # noqa: BLE001
        return False


async def _get_tgt_waiting_for_kdc(cfg: Any, *, domain: str) -> bytes:
    """Request a TGT; when the KDC says it is not ready yet, wait for it, bounded.

    Any answer other than ``KDC_ERR_SVC_UNAVAILABLE`` (a TGT, a credential
    verdict, a clock or etype error) is returned or raised exactly as
    ``get_tgt`` gives it, so the caller's classification is unchanged. When the
    KDC still is not ready at the maximum (or the operator skips the wait), the
    last ``KDC_ERR_SVC_UNAVAILABLE`` is raised and the caller reports that the
    domain controller is not ready, never a verdict on the credential.
    """
    import time  # noqa: PLC0415

    from adscan_internal.services import kerberos_transport as kt  # noqa: PLC0415
    from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
        is_kdc_service_unavailable,
    )

    try:
        return await kt.get_tgt(cfg)
    except kt.KerberosTransportError as first_exc:
        if not is_kdc_service_unavailable(first_exc):
            raise
        realm_key = str(domain or "").strip().lower()
        gave_up_at = _KDC_WAIT_GAVE_UP.get(realm_key)
        if (
            gave_up_at is not None
            and time.monotonic() - gave_up_at < KDC_NOT_READY_REWAIT_AFTER_SECONDS
        ):
            raise
        last_exc: BaseException = first_exc

    from adscan_core.scan_control.visible_wait import visible_wait  # noqa: PLC0415

    with visible_wait(
        f"Waiting for the domain controller of {domain} to finish starting: its "
        "Kerberos service answered that it is not available yet, so the credential "
        "cannot be checked.",
        cap_seconds=KDC_NOT_READY_WAIT_SECONDS,
        step_id="dc_not_ready_wait",
        label="Waiting for the domain controller to finish starting",
        domain=domain,
        record_gap=False,
    ) as wait:
        while wait.remaining() > 0:
            if not await wait.asleep(KDC_NOT_READY_POLL_SECONDS):
                break
            try:
                ccache = await kt.get_tgt(cfg)
            except kt.KerberosTransportError as exc:
                if not is_kdc_service_unavailable(exc):
                    wait.observed("The domain controller answered")
                    raise
                last_exc = exc
                continue
            except BaseException:
                wait.observed("The domain controller answered")
                raise
            wait.observed("The domain controller is ready")
            _KDC_WAIT_GAVE_UP.pop(realm_key, None)
            return ccache
        else:
            wait.gave_up("The domain controller is still not ready.")
    _KDC_WAIT_GAVE_UP[realm_key] = time.monotonic()
    raise last_exc


class CredentialService(BaseService):
    """Service for credential operations.

    This service encapsulates credential-related operations including:
    - Credential verification against domain controllers
    - Kerberoast attacks
    - ASREPRoast attacks
    - Password spraying
    """

    # ------------------------------------------------------------------ #
    # Native Kerberos verification                                         #
    # ------------------------------------------------------------------ #

    async def _verify_via_kerberos(
        self,
        *,
        domain: str,
        kdc_ip: str,
        username: str,
        credential: str,
        credential_type: str,
        posture_snapshot: Any = None,
    ) -> "CredentialVerificationResult":
        """Verify a domain credential by requesting a Kerberos TGT via kerbad.

        Returns a :class:`CredentialVerificationResult` in the same shape as
        the netexec path so the caller can use either without changes.

        Side-effect: on success the ccache bytes are attached to the result via
        ``result.raw_output`` field (bytes, not str) so the caller can persist
        the ticket immediately without an extra round-trip.

        No-verdict recovery: when the KDC is unreachable (port 88 filtered /
        transport error) Kerberos reaches NO verdict at all. In that case ONLY —
        never when Kerberos returned a definitive auth answer — and only for an
        NTLM-native secret (password / NT hash), we attempt ONE NTLM bind
        (LDAP/389 first, SMB/445 backstop) to validate the credential without
        the KDC. This is the recovery the historic, deleted NetExec fallback
        botched: that fallback fired on EVERY failure and second-guessed real
        Kerberos verdicts. This one fires only on the no-verdict case. See
        :meth:`_verify_via_ntlm`.

        ``posture_snapshot`` (a ``DomainPosture``) gates the NTLM fallback: it
        is skipped when ``NTLM_AUTHENTICATION`` is known-DISABLED, and threaded
        into the transport configs for auth-plan pruning.
        """
        from adscan_internal.services.kerberos_transport import (
            KerberosAttemptRefused,
            KerberosAuthError,
            KerberosClockSkewError,
            KerberosConfig,
            KerberosEtypeError,
            KerberosPrincipalError,
            KerberosTransportError,
            get_tgt,
        )

        nt_hash = credential if credential_type == "hash" else None
        password = credential if credential_type == "password" else None

        cfg = KerberosConfig(
            domain=domain,
            kdc_ip=kdc_ip,
            username=username,
            password=password,
            nt_hash=nt_hash,
        )

        def _ok(ccache: bytes) -> "CredentialVerificationResult":
            r = CredentialVerificationResult(
                status=CredentialStatus.VALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                verdict_is_definitive=True,
            )
            # Attach ccache bytes so the caller can persist the ticket without
            # an extra AS-REQ.  raw_output normally holds str but bytes here is
            # intentional and documented — callers check isinstance before use.
            r.raw_output = ccache  # type: ignore[assignment]
            return r

        def _fail(
            status: CredentialStatus, msg: str, *, definitive: bool = False
        ) -> "CredentialVerificationResult":
            return CredentialVerificationResult(
                status=status,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=msg,
                verdict_is_definitive=definitive,
            )

        def _skipped(exc: BaseException) -> "CredentialVerificationResult":
            """The lockout guard withheld the sign-in: skipped, not failed."""
            return CredentialVerificationResult(
                status=CredentialStatus.ERROR,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=str(exc),
                verdict_is_definitive=False,
                skipped_for_lockout=True,
            )

        async def _classify_auth_error(
            exc: BaseException, *, requested_etypes: Any, context: str = ""
        ) -> "CredentialVerificationResult":
            """Map a Kerberos auth rejection to a status, never guessing.

            Only a KDC error code ADscan recognises produces a definitive
            verdict. A rejection with no classifiable code is reported as
            ``ERROR`` — "the KDC refused and did not say why" is not evidence
            that the secret is wrong, and reporting it as INVALID is what let a
            freshly-minted, valid credential be auto-deleted.
            """
            code_name = _kerberos_error_code_name(exc)
            _log_kerberos_auth_diagnostic(
                domain=domain,
                username=username,
                requested_etypes=requested_etypes,
                exc=exc,
                code_name=code_name,
            )
            suffix = f" ({context})" if context else ""
            if code_name == "KDC_ERR_KEY_EXPIRED":
                return _fail(
                    CredentialStatus.PASSWORD_MUST_CHANGE,
                    "Password must be changed before logon",
                    definitive=True,
                )
            if code_name == "KDC_ERR_CLIENT_REVOKED":
                # Distinguish locked vs disabled via LDAP userAccountControl.
                uac_status = await self._ldap_get_account_status(
                    domain=domain,
                    kdc_ip=kdc_ip,
                    username=username,
                    password=password,
                    nt_hash=nt_hash,
                )
                return _fail(
                    uac_status,
                    uac_status.value.replace("_", " ").capitalize(),
                    definitive=True,
                )
            if code_name == "KDC_ERR_PREAUTH_FAILED":
                # MACHINE-ACCOUNT carve-out (lockout-safe by design).
                #
                # A machine account (sAMAccountName ends in "$") that NTLM
                # ACCEPTS can still fail AES pre-auth with KDC_ERR_PREAUTH_FAILED
                # on an AES-only KDC whose salt was NOT advertised via
                # ETYPE-INFO2 (the best-effort probe fell back to None), because
                # the AES key was then derived with the wrong salt. The vendor
                # fix (_default_aes_salt) corrects the DEFAULT machine salt; this
                # is the belt-and-suspenders confirmation for the residual case
                # (non-default salt the probe missed, or any other AES-key
                # derivation edge): before declaring the credential INVALID,
                # confirm it over a salt-independent path — RC4 Kerberos (derives
                # from the NT hash, no salt) then an NTLM bind (which is what
                # proved the credential valid in the first place).
                #
                # This chaining is SAFE ONLY for machine accounts: a computer
                # account has NO lockout policy (badPwdCount never locks a
                # computer account — MS by design), so extra auth attempts
                # cannot lock it out. For a USER account each extra attempt is
                # +1 badPwdCount and risks a real lockout, so a user's
                # PREAUTH_FAILED stays INVALID-definitive with NO extra attempt.
                # That asymmetry is the whole point of this branch.
                is_machine_account = username.endswith("$")
                # Bracket-free markers only — a "[..]" token is parsed as Rich
                # markup (CLAUDE.md § Square brackets), so render the etype list
                # as a comma-joined string, never its list repr.
                etypes_str = (
                    ",".join(str(e) for e in requested_etypes)
                    if isinstance(requested_etypes, (list, tuple))
                    else str(requested_etypes)
                )
                print_info_debug(
                    "machine-account-preauth-diag "
                    f"machine_account={is_machine_account} "
                    f"requested_etypes={etypes_str} "
                    f"context={context or 'default'} code=KDC_ERR_PREAUTH_FAILED"
                )
                if not is_machine_account:
                    return _fail(
                        CredentialStatus.INVALID,
                        f"Invalid credentials — the KDC rejected the secret{suffix}",
                        definitive=True,
                    )
                # (i) RC4 Kerberos — salt-independent (NT-hash-derived key). Only
                # meaningful when the credential is NTLM-native (password / NT
                # hash) and the KDC still offers RC4; on an AES-only KDC this
                # raises KDC_ERR_ETYPE_NOTSUPP and we fall through to NTLM.
                if credential_type in ("password", "hash"):
                    try:
                        from dataclasses import replace as _dc_replace

                        rc4_cfg = _dc_replace(cfg, etypes=[23])
                        rc4_ccache = await get_tgt(rc4_cfg)
                        print_info_debug(
                            "machine-account-preauth-diag rc4_kerberos=confirmed"
                        )
                        return _ok(rc4_ccache)
                    except Exception as rc4_exc:  # noqa: BLE001
                        # Expected on an AES-only KDC (ETYPE_NOTSUPP) or a truly
                        # bad secret; never fatal — fall through to the NTLM
                        # confirmation, which is the load-bearing check.
                        print_info_debug(
                            "machine-account-preauth-diag "
                            f"rc4_kerberos=unavailable ({type(rc4_exc).__name__})"
                        )
                # (ii) NTLM bind (LDAP/389 then SMB/445). This is what a caller
                # observed accepting the credential; a success here proves the
                # secret is correct and the AES failure was a salt/derivation
                # artifact, not a wrong secret.
                ntlm_result = await self._verify_via_ntlm(
                    domain=domain,
                    target_ip=kdc_ip,
                    username=username,
                    credential=credential,
                    credential_type=credential_type,
                    posture_snapshot=posture_snapshot,
                )
                if ntlm_result is not None and ntlm_result.is_valid():
                    print_info_debug(
                        "machine-account-preauth-diag "
                        f"ntlm=confirmed protocol={ntlm_result.protocol_used}"
                    )
                    return ntlm_result
                # No salt-independent path confirmed it — the KDC-named rejection
                # stands. Definitive INVALID, exactly as for a user account.
                print_info_debug(
                    "machine-account-preauth-diag confirmation=none verdict=INVALID"
                )
                return _fail(
                    CredentialStatus.INVALID,
                    f"Invalid credentials — the KDC rejected the secret{suffix}",
                    definitive=True,
                )
            if not code_name and _mentions_wrong_secret(exc):
                # kerbad raised something the transport classified as an auth
                # failure from its wording alone. Report it as invalid so the
                # operator gets the right message, but NOT as definitive: a
                # wording match is not the KDC naming the reason, so it must not
                # authorise deleting the stored credential.
                return _fail(
                    CredentialStatus.INVALID,
                    f"Invalid credentials — pre-authentication failed{suffix}",
                )
            # Nothing classifiable: keep the credential and say what we do and
            # do not know. The message reaches the operator verbatim.
            reason = code_name or "no KDC error code"
            return _fail(
                CredentialStatus.ERROR,
                (
                    "Kerberos authentication was refused but the credential was "
                    f"NOT proven invalid ({reason}{suffix}). The credential is "
                    "kept; re-run verification once the cause is resolved."
                ),
            )

        async def _recover_without_kerberos_verdict(
            exc: BaseException,
        ) -> "CredentialVerificationResult":
            """Kerberos reached no verdict: one NTLM bind, read for what it can prove.

            When the domain controller itself said it is not ready
            (``KDC_ERR_SVC_UNAVAILABLE``, now or a moment ago for this realm),
            an NTLM acceptance still proves the credential, but an NTLM refusal
            does not: a starting domain controller refuses sign-ins it never
            checked. The result is then "could not verify", never INVALID.
            """
            dc_not_ready = _dc_reported_not_ready(exc, domain)
            ntlm_result = await self._verify_via_ntlm(
                domain=domain,
                target_ip=kdc_ip,
                username=username,
                credential=credential,
                credential_type=credential_type,
                posture_snapshot=posture_snapshot,
                dc_not_ready=dc_not_ready,
            )
            if ntlm_result is not None:
                return ntlm_result
            if dc_not_ready:
                return _dc_not_ready_result(
                    username=username, domain=domain, credential_type=credential_type
                )
            # NTLM was disabled, not applicable, or also unreachable. Keep the
            # precise KDC diagnosis ("filtered" vs "closed" vs reachable-but-
            # failing) — it is the correct verdict when no transport could
            # validate the credential.
            diagnosis = await _diagnose_kdc_unreachable(
                kdc_ip=kdc_ip, original_error=str(exc)
            )
            return _fail(CredentialStatus.ERROR, diagnosis)

        try:
            ccache = await _get_tgt_waiting_for_kdc(cfg, domain=domain)
            return _ok(ccache)

        except KerberosAttemptRefused as exc:
            # Never sent: no verdict, and no NTLM fallback (the guard would refuse
            # that sign-in too, and the credential was not judged).
            return _skipped(exc)

        except KerberosEtypeError:
            # RC4 rejected (AES-only KDC) — retry with AES etypes only.
            from dataclasses import replace as _dc_replace
            cfg_aes = _dc_replace(cfg, etypes=[18, 17])
            try:
                ccache = await _get_tgt_waiting_for_kdc(cfg_aes, domain=domain)
                return _ok(ccache)
            except KerberosAttemptRefused as exc:
                return _skipped(exc)
            except KerberosAuthError as exc:
                return await _classify_auth_error(
                    exc, requested_etypes=[18, 17], context="AES-only KDC"
                )
            except KerberosPrincipalError:
                return _fail(
                    CredentialStatus.USER_NOT_FOUND, "User not found", definitive=True
                )
            except KerberosTransportError as exc:
                # No-verdict transport failure on the AES retry — same recovery
                # as the outer branch: try NTLM (LDAP then SMB) before giving up.
                return await _recover_without_kerberos_verdict(exc)

        except KerberosPrincipalError:
            # The KDC positively reported the principal does not exist.
            return _fail(
                CredentialStatus.USER_NOT_FOUND, "User not found", definitive=True
            )

        except KerberosAuthError as exc:
            # Sub-states come from the kerbad error code:
            # KDC_ERR_CLIENT_REVOKED (0x12=18) covers locked + disabled accounts,
            # disambiguated with a quick LDAP read of userAccountControl;
            # KDC_ERR_KEY_EXPIRED (0x17=23) = password must change;
            # KDC_ERR_PREAUTH_FAILED (0x18=24) = the secret really is wrong.
            # Anything else stays ERROR — see _classify_auth_error.
            return await _classify_auth_error(exc, requested_etypes=cfg.etypes)

        except KerberosClockSkewError as exc:
            # Clock skew is a transport problem, not a credential problem.
            # Signal ERROR so the caller can fall back to netexec (which has its
            # own clock-sync logic) or prompt for manual sync.
            _log_kerberos_auth_diagnostic(
                domain=domain,
                username=username,
                requested_etypes=cfg.etypes,
                exc=exc,
                code_name=_kerberos_error_code_name(exc) or "KRB_AP_ERR_SKEW",
            )
            return _fail(
                CredentialStatus.ERROR,
                "Clock skew too large — sync clocks and retry. The credential was "
                "NOT proven invalid and is kept.",
            )

        except KerberosTransportError as exc:
            # Port 88 unreachable, DNS failure, etc. This is the NO-VERDICT
            # case: Kerberos never reached the credential check, so trying NTLM
            # here does NOT second-guess a real Kerberos answer (unlike the
            # deleted NetExec fallback, which fired on every failure). When the
            # secret is NTLM-native and a non-Kerberos auth port is reachable,
            # one NTLM bind validates it without the KDC.
            return await _recover_without_kerberos_verdict(exc)

        except Exception as exc:  # noqa: BLE001
            skipped = _lockout_skip_result(
                exc,
                username=username,
                domain=domain,
                credential_type=credential_type,
            )
            if skipped is not None:
                return skipped
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return _fail(CredentialStatus.ERROR, str(exc))

    async def _verify_via_ntlm(
        self,
        *,
        domain: str,
        target_ip: str,
        username: str,
        credential: str,
        credential_type: str,
        posture_snapshot: Any = None,
        dc_not_ready: bool = False,
    ) -> "Optional[CredentialVerificationResult]":
        """Validate an NTLM-native credential via a single NTLM bind.

        Recovery path for the KDC-unreachable / no-verdict case: tries LDAP/389
        NTLM first (cheapest, most permissive), then SMB/445 as a backstop. A
        successful bind on either → :class:`CredentialStatus.VALID`. An NTLM
        transport that is itself definitive about the credential (the bind
        completed and the server rejected the password) → ``INVALID``; that is
        a real NTLM verdict and is trusted (it is no longer the no-verdict
        case). When NTLM cannot be used at all, returns ``None`` so the caller
        keeps the precise KDC diagnosis:

        - the secret is not NTLM-native (a ccache / AES key / SPN-only artifact);
        - ``NTLM_AUTHENTICATION`` posture is known-DISABLED;
        - both NTLM transports were also unreachable (no port answered).

        Never raises — any unexpected error is captured and returns ``None``.

        Args:
            domain: Target domain the credential belongs to.
            target_ip: DC / host to bind against (LDAP 389, SMB 445).
            username: sAMAccountName to authenticate as.
            credential: The secret (password or NT hash).
            credential_type: ``"password"`` or ``"hash"``.
            posture_snapshot: ``DomainPosture`` for the target domain; gates
                NTLM and is threaded into the transport configs for pruning.

        Returns:
            A VALID/INVALID result when NTLM produced a verdict; ``None`` when
            NTLM could not be attempted or was also unreachable.
        """
        # NTLM bind only accepts a password or an NT hash — never a ccache, an
        # AES key, or any capability-bearing artifact. AES-only credentials are
        # not NTLM-native (NTLM derives from the NT hash, not the AES key).
        if credential_type not in ("password", "hash"):
            return None

        # Posture gate: do not spend an NTLM bind when the DC is known to reject
        # NTLM. A known-DISABLED verdict is the only reason to skip — UNKNOWN /
        # ENABLED both allow the attempt (observe, do not infer).
        if self._ntlm_known_disabled(posture_snapshot):
            print_info_debug(
                "[verify] NTLM fallback skipped: NTLM_AUTHENTICATION is "
                "known-disabled for this domain."
            )
            return None

        nt_hash = credential if credential_type == "hash" else None
        password = credential if credential_type == "password" else None

        ldap_result = await self._verify_via_ntlm_ldap(
            domain=domain,
            target_ip=target_ip,
            username=username,
            password=password,
            nt_hash=nt_hash,
            credential_type=credential_type,
            posture_snapshot=posture_snapshot,
            dc_not_ready=dc_not_ready,
        )
        if ldap_result is not None:
            return self._unless_dc_not_ready(ldap_result, dc_not_ready=dc_not_ready)

        smb_result = await self._verify_via_ntlm_smb(
            domain=domain,
            target_ip=target_ip,
            username=username,
            password=password,
            nt_hash=nt_hash,
            credential_type=credential_type,
            posture_snapshot=posture_snapshot,
        )
        if smb_result is None:
            return None
        return self._unless_dc_not_ready(smb_result, dc_not_ready=dc_not_ready)

    @staticmethod
    def _unless_dc_not_ready(
        result: "CredentialVerificationResult", *, dc_not_ready: bool
    ) -> "CredentialVerificationResult":
        """A refusal from a domain controller that said it is not ready is no verdict.

        An acceptance still proves the credential and a lockout-guard skip stays a
        skip; any other outcome becomes "could not verify: the domain controller
        is not ready", whatever the bind answered.
        """
        if not dc_not_ready or result.is_valid() or result.skipped_for_lockout:
            return result
        print_info_debug(
            f"[verify] NTLM {result.protocol_used} refusal "
            f"({result.status.value}) disregarded: the domain controller reported "
            "that it is not ready."
        )
        return _dc_not_ready_result(
            username=result.username,
            domain=result.domain,
            credential_type=result.credential_type,
            protocol_used=result.protocol_used or "kerberos",
        )

    @staticmethod
    def _ntlm_known_disabled(posture_snapshot: Any) -> bool:
        """Return True only when NTLM_AUTHENTICATION is recorded DISABLED HIGH.

        Observe-don't-infer: an UNKNOWN / LOW-confidence record never blocks the
        attempt. Never raises.
        """
        if posture_snapshot is None:
            return False
        try:
            from adscan_internal.services.domain_posture import (
                ConstraintCategory,
                SignalConfidence,
                TriState,
            )

            state = posture_snapshot.get(ConstraintCategory.NTLM_AUTHENTICATION)
            return bool(
                state
                and state.state is TriState.DISABLED
                and state.confidence is SignalConfidence.HIGH
            )
        except Exception:  # noqa: BLE001
            return False

    async def _verify_via_ntlm_ldap(
        self,
        *,
        domain: str,
        target_ip: str,
        username: str,
        password: Optional[str],
        nt_hash: Optional[str],
        credential_type: str,
        posture_snapshot: Any = None,
        dc_not_ready: bool = False,
    ) -> "Optional[CredentialVerificationResult]":
        """Attempt one NTLM LDAP bind. See :meth:`_verify_via_ntlm` for contract.

        A refusal is a verdict only when the bind's own diagnostic names the
        credential or the account (``data 52e``, ``775``...); a bare
        ``invalidCredentials`` / ``SEC_E_LOGON_DENIED`` is not, and the SMB
        backstop decides. When the domain controller said it is not ready, a
        refusal of any shape ends the fallback with no verdict (the SMB backstop
        would only send the secret once more to the same starting controller).
        """
        from adscan_internal.services import ldap_transport_service as _ldap_mod

        try:
            # ADscanLDAPConfig has no dedicated nt_hash field: an NT hash placed
            # in ``password`` is auto-routed to the ``ntlm-nt`` (pass-the-hash)
            # auth kind by ``_is_nt_hash`` inside the transport.
            cfg = _ldap_mod.ADscanLDAPConfig(
                domain=domain,
                dc_ip=target_ip,
                use_ldaps=True,  # fallback downgrades to LDAP/389 automatically
                use_kerberos=False,
                username=username,
                password=(nt_hash or password or ""),
                posture_snapshot=posture_snapshot,
            )
            result = await _ldap_mod.async_connect_with_ldap_fallback(
                cfg, bind_only=True
            )
            client = result.client
            try:
                if client is not None:
                    await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
            print_info_debug(
                "[verify] credential validated via NTLM LDAP bind "
                "(Kerberos KDC was unreachable)."
            )
            return CredentialVerificationResult(
                status=CredentialStatus.VALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=(
                    "Validated via NTLM (LDAP); Kerberos KDC unreachable, no TGT minted."
                ),
                protocol_used="ntlm-ldap",
                verdict_is_definitive=True,
            )
        except Exception as exc:  # noqa: BLE001
            skipped = _lockout_skip_result(
                exc,
                username=username,
                domain=domain,
                credential_type=credential_type,
                protocol_used="ntlm-ldap",
            )
            if skipped is not None:
                return skipped
            # Transport failure (LDAP also unreachable) → no verdict here; let
            # the SMB backstop try. A definitive bind rejection → NTLM verdict.
            if _ldap_mod.is_ldaps_transport_failure(exc):
                print_info_debug(
                    f"[verify] NTLM LDAP bind unreachable: {type(exc).__name__}; "
                    "trying SMB backstop."
                )
                return None
            if dc_not_ready and self._is_ntlm_bind_refusal_shape(exc):
                return _dc_not_ready_result(
                    username=username,
                    domain=domain,
                    credential_type=credential_type,
                    protocol_used="ntlm-ldap",
                )
            if self._is_ntlm_bind_rejection(exc):
                status, message = self._ntlm_bind_rejection_status(exc)
                print_info_debug(
                    "[verify] NTLM LDAP bind rejected the credential with a "
                    f"credential sub-status: definitive {status.value} verdict."
                )
                return CredentialVerificationResult(
                    status=status,
                    username=username,
                    domain=domain,
                    credential_type=credential_type,
                    error_message=message,
                    protocol_used="ntlm-ldap",
                    verdict_is_definitive=True,
                )
            if self._is_ntlm_bind_refusal_shape(exc):
                # A bare refusal without the sub-status that names the
                # credential: NTLM disabled by policy and a starting domain
                # controller answer exactly this. Not a verdict; SMB decides.
                print_info_debug(
                    "[verify] NTLM LDAP bind refused without a credential "
                    "sub-status; not a verdict, trying SMB backstop."
                )
                return None
            # Anything we cannot classify (e.g. strongerAuthRequired / channel
            # binding) is not a credential verdict — fall through to SMB.
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[verify] NTLM LDAP bind inconclusive: {type(exc).__name__}: {exc}; "
                "trying SMB backstop."
            )
            return None

    async def _verify_via_ntlm_smb(
        self,
        *,
        domain: str,
        target_ip: str,
        username: str,
        password: Optional[str],
        nt_hash: Optional[str],
        credential_type: str,
        posture_snapshot: Any = None,
    ) -> "Optional[CredentialVerificationResult]":
        """Attempt one NTLM SMB bind (445). See :meth:`_verify_via_ntlm`."""
        try:
            from adscan_internal.services.smb_transport import (
                SMBAuthError,
                SMBConfig,
                smb_machine_for,
            )

            cfg = SMBConfig(
                target_ip=target_ip,
                domain=domain,
                auth_domain=domain,
                username=username,
                password=password,
                nt_hash=nt_hash,
                use_kerberos=False,
                posture_snapshot=posture_snapshot,
            )
            async with smb_machine_for(cfg):
                # Connecting + logging in is the verification; reaching here means
                # the server accepted the credential.
                pass
            print_info_debug(
                "[verify] credential validated via NTLM SMB bind "
                "(Kerberos KDC was unreachable)."
            )
            return CredentialVerificationResult(
                status=CredentialStatus.VALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=(
                    "Validated via NTLM (SMB); Kerberos KDC unreachable, no TGT minted."
                ),
                protocol_used="ntlm-smb",
                verdict_is_definitive=True,
            )
        except SMBAuthError as exc:
            skipped = _lockout_skip_result(
                exc,
                username=username,
                domain=domain,
                credential_type=credential_type,
                protocol_used="ntlm-smb",
            )
            if skipped is not None:
                return skipped
            # SMBAuthError is deliberately BROAD at the transport layer (it also
            # covers Kerberos/ticket/AP-exchange failures so the SMB fallback
            # chain can react). Only a status code that names the credential is
            # a verdict about the credential; everything else is inconclusive
            # and must not be reported as INVALID.
            classified = self._classify_smb_auth_failure(exc)
            if classified is None:
                print_info_debug(
                    "[verify] NTLM SMB bind failed without a credential-specific "
                    f"status ({type(exc).__name__}) — inconclusive, not INVALID."
                )
                return None
            status, message = classified
            print_info_debug(
                f"[verify] NTLM SMB bind returned a definitive verdict: {status.value}."
            )
            return CredentialVerificationResult(
                status=status,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=f"{message} (validated via NTLM/SMB)",
                protocol_used="ntlm-smb",
                verdict_is_definitive=True,
            )
        except Exception as exc:  # noqa: BLE001
            skipped = _lockout_skip_result(
                exc,
                username=username,
                domain=domain,
                credential_type=credential_type,
                protocol_used="ntlm-smb",
            )
            if skipped is not None:
                return skipped
            # SMB also unreachable / inconclusive → no verdict; the caller keeps
            # the precise KDC-filtered diagnosis.
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[verify] NTLM SMB bind unreachable/inconclusive: "
                f"{type(exc).__name__}: {exc}."
            )
            return None

    @staticmethod
    def _classify_smb_auth_failure(
        exc: BaseException,
    ) -> "Optional[tuple[CredentialStatus, str]]":
        """Return the account verdict an SMB auth failure positively proves.

        ``SMBAuthError`` is raised for a wide family of failures (bad password,
        but also Kerberos ticket / AP-exchange / generic "authentication"
        problems) because the SMB fallback chain needs to catch all of them.
        Only an NT status code that names the credential or the account state is
        a verdict about the credential — ``None`` means the attempt tells us
        nothing about the secret, so the caller must not call it INVALID.
        """
        text = " ".join(
            f"{type(c).__name__}: {c}".lower() for c in _walk_exc_chain(exc)
        )
        if "status_account_locked_out" in text:
            return CredentialStatus.ACCOUNT_LOCKED, "Account locked out"
        if "status_account_disabled" in text:
            return CredentialStatus.ACCOUNT_DISABLED, "Account disabled"
        if "status_password_must_change" in text:
            return (
                CredentialStatus.PASSWORD_MUST_CHANGE,
                "Password must be changed before logon",
            )
        if "status_password_expired" in text:
            return CredentialStatus.PASSWORD_EXPIRED, "Password expired"
        if "status_account_restriction" in text:
            return CredentialStatus.ACCOUNT_RESTRICTION, "Account restricted"
        if (
            "status_logon_failure" in text
            or "status_wrong_password" in text
            or "sec_e_logon_denied" in text
            or "invalidcredentials" in text
        ):
            return CredentialStatus.INVALID, "Invalid credentials"
        return None

    @staticmethod
    def _is_ntlm_bind_refusal_shape(exc: BaseException) -> bool:
        """Whether an LDAP exception is SHAPED like a credential refusal.

        ``invalidCredentials`` / ``SEC_E_LOGON_DENIED``, excluding the signing
        and channel-binding policy answers (``strongerAuthRequired`` /
        ``SEC_E_BAD_BINDINGS``), which mean the transport could not carry the
        bind. A shape, not a verdict: see :meth:`_is_ntlm_bind_rejection`.
        """
        text = " ".join(
            f"{type(c).__name__}: {c}".lower()
            for c in _walk_exc_chain(exc)
        )
        if "strongerauthrequired" in text or "sec_e_bad_bindings" in text:
            return False
        return "invalidcredentials" in text or "sec_e_logon_denied" in text

    @staticmethod
    def _is_ntlm_bind_rejection(exc: BaseException) -> bool:
        """Whether the DC's bind diagnostic names the credential or the account.

        The verdict is the lockout guard's classifier over the bind's raw
        diagnostic (``ldap_bind_credential_rejection``): ``data 52e`` is a wrong
        secret, ``533``/``775``/``701``/``532``/``773`` the account's state. A
        bare ``invalidCredentials`` / ``SEC_E_LOGON_DENIED`` is not a verdict.
        """
        from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
            ldap_bind_credential_rejection,
        )

        if not CredentialService._is_ntlm_bind_refusal_shape(exc):
            return False
        return ldap_bind_credential_rejection(exc) is not None

    @staticmethod
    def _ntlm_bind_rejection_status(
        exc: BaseException,
    ) -> "tuple[CredentialStatus, str]":
        """The status a credential-naming bind refusal proves, with its message."""
        from adscan_core.auth_outcome import AuthOutcome  # noqa: PLC0415
        from adscan_internal.services.auth_error_classification import (  # noqa: PLC0415
            ldap_bind_credential_verdict,
        )

        verdict = ldap_bind_credential_verdict(exc)
        if verdict.outcome is AuthOutcome.ACCOUNT_STATE:
            reason = verdict.reason or ""
            if "locked" in reason:
                return CredentialStatus.ACCOUNT_LOCKED, "Account locked out"
            if "disabled" in reason:
                return CredentialStatus.ACCOUNT_DISABLED, "Account disabled"
            if "change its password" in reason:
                return (
                    CredentialStatus.PASSWORD_MUST_CHANGE,
                    "Password must be changed before logon",
                )
            if "expired" in reason:
                return CredentialStatus.ACCOUNT_RESTRICTION, "Account expired"
        return (
            CredentialStatus.INVALID,
            "Invalid credentials (validated via NTLM/LDAP)",
        )

    async def _ldap_get_account_status(
        self,
        *,
        domain: str,
        kdc_ip: str,
        username: str,
        password: Optional[str],
        nt_hash: Optional[str],
    ) -> "CredentialStatus":
        """Return ACCOUNT_LOCKED or ACCOUNT_DISABLED by reading userAccountControl via LDAP.

        Uses an anonymous LDAP bind (no credentials needed for this attribute in
        most AD configs) to avoid triggering another bad-password count.
        Falls back to ACCOUNT_LOCKED when the attribute is unreadable.

        This runs INSIDE the already-running event loop of the Kerberos
        verification chain (``_verify_via_kerberos`` under ``asyncio.run``), so
        it MUST use the async LDAP entry point directly. The sync
        ``ADscanLDAPConnection`` opens its own ``asyncio.new_event_loop()`` +
        ``run_until_complete`` in ``__enter__``, which raises ``RuntimeError:
        this event loop is already running`` before the search ever runs — the
        old code then swallowed it and fell through to the ACCOUNT_LOCKED safe
        default, mislabelling EVERY revoked account (locked OR disabled) as
        locked.
        """
        from adscan_internal.services.ldap_transport_service import (
            ADscanLDAPConfig,
            async_connect_with_ldap_fallback,
        )

        try:
            cfg = ADscanLDAPConfig(
                domain=domain,
                dc_ip=kdc_ip,
                use_ldaps=True,
                use_kerberos=False,
                username="",
                password="",
            )
            result = await async_connect_with_ldap_fallback(cfg)
            conn = result.client
            try:
                # Derive the domain naming context from the bound client's
                # rootDSE, falling back to the domain name split into DCs.
                server_info = getattr(conn, "_serverinfo", None) or {}
                domain_nc = server_info.get("defaultNamingContext") or ",".join(
                    f"DC={part}" for part in domain.split(".") if part
                )
                async for entry, err in conn.pagedsearch(
                    query=f"(sAMAccountName={username})",
                    attributes=["userAccountControl"],
                    tree=domain_nc,
                ):
                    if err is not None:
                        continue
                    attrs = dict(entry.get("attributes", {}) or {})
                    uac_raw = None
                    for attr_name, attr_value in attrs.items():
                        if str(attr_name).lower() == "useraccountcontrol":
                            uac_raw = attr_value
                            break
                    if isinstance(uac_raw, (list, tuple)):
                        uac_raw = uac_raw[0] if uac_raw else None
                    if uac_raw is None:
                        continue
                    uac = int(uac_raw)
                    # Bit 4 (0x10) = LOCKOUT, bit 1 (0x2) = ACCOUNTDISABLE
                    if uac & 0x10:
                        return CredentialStatus.ACCOUNT_LOCKED
                    if uac & 0x2:
                        return CredentialStatus.ACCOUNT_DISABLED
            finally:
                try:
                    if conn is not None and hasattr(conn, "disconnect"):
                        await conn.disconnect()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            # Reading UAC is best-effort — the account IS revoked either way; we
            # only lose the locked-vs-disabled distinction. Log the traceback so
            # a future failure here is debuggable (swallow-needs-print_exception).
            print_exception(exception=e)
        return CredentialStatus.ACCOUNT_LOCKED  # safe default

    def _verify_via_kerberos_sync(
        self,
        *,
        domain: str,
        kdc_ip: str,
        username: str,
        credential: str,
        credential_type: str,
        posture_snapshot: Any = None,
    ) -> "CredentialVerificationResult":
        """Sync wrapper for :meth:`_verify_via_kerberos`.

        Detects whether an event loop is already running (lab runner, test
        harness) and dispatches to a worker thread to avoid nested-loop errors.

        ``posture_snapshot`` is forwarded to gate the KDC-unreachable NTLM
        fallback (skipped when NTLM is known-disabled).
        """
        from adscan_core.async_bridge import run_async_sync  # noqa: PLC0415

        return run_async_sync(
            self._verify_via_kerberos(
                domain=domain,
                kdc_ip=kdc_ip,
                username=username,
                credential=credential,
                credential_type=credential_type,
                posture_snapshot=posture_snapshot,
            )
        )


    def _parse_password_change_output(
        self,
        *,
        output: str,
        username: str,
        domain: str,
    ) -> PasswordChangeResult:
        """Parse NetExec ``change-password`` output."""
        if "Successfully changed password for" in output:
            return PasswordChangeResult(
                success=True,
                username=username,
                domain=domain,
            )

        if "STATUS_PASSWORD_MUST_CHANGE" in output:
            return PasswordChangeResult(
                success=False,
                username=username,
                domain=domain,
                error_message=(
                    "Current password is correct but must be changed before logon"
                ),
            )

        if "STATUS_LOGON_FAILURE" in output or "KDC_ERR_PREAUTH_FAILED" in output:
            return PasswordChangeResult(
                success=False,
                username=username,
                domain=domain,
                error_message="Current password was rejected during password change",
            )

        return PasswordChangeResult(
            success=False,
            username=username,
            domain=domain,
            error_message="Unknown password change result",
        )

    def change_password_with_samr(
        self,
        *,
        domain: str,
        username: str,
        old_password: str,
        new_password: str,
        pdc_host: str,
        pdc_ip: Optional[str] = None,
        timeout: int = 60,
    ) -> "PasswordChangeResult":
        """Change the user's own expired password via SAMR SamrChangePasswordUser.

        This is the native path for STATUS_PASSWORD_MUST_CHANGE: the user
        authenticates with their old (expired) password and sets a new one via
        ``hSamrUnicodeChangePasswordUser2`` (MS-SAMR), which takes old+new with
        NO prior authenticated bind.

        SAMR is the ONLY viable mechanism here: a ``MUST_CHANGE`` account cannot
        perform an authenticated LDAP bind, so no LDAP ``unicodePwd`` rung is
        possible (an earlier docstring claimed an LDAPS fallback that the code
        never implemented — there is none, by protocol). SAMR over RPC is itself
        confidential (PKT_PRIVACY). Two transports are attempted: authenticated
        ncacn_np, then ncacn_ip_tcp anonymous on a must-change rejection.
        """
        from adscan_core.async_bridge import run_async_sync  # noqa: PLC0415
        from adscan_internal.services.smb_transport import SMBConfig
        from adscan_internal.services.exploitation._samr_backend import (
            samr_change_password,
        )

        connect_ip = pdc_ip or pdc_host
        sam_user = username.split("@")[0] if "@" in username else username

        # Authenticated ncacn_np session built from the operator's old (expired)
        # password. The shared SAMR backend owns the two-stage transport:
        # ncacn_np auth first, ncacn_ip_tcp anonymous on a must-change rejection
        # (which bypasses RestrictNullSessAccess on hardened DCs).
        auth_config = SMBConfig(
            target_ip=connect_ip,
            target_hostname=connect_ip,
            domain=domain,
            username=username,
            password=old_password,
            auth_domain=domain,
            use_kerberos=False,
            kdc_ip=connect_ip,
            timeout=timeout,
        )

        async def _do_samr_unicode_change() -> bool:
            return await samr_change_password(
                auth_config=auth_config,
                connect_ip=connect_ip,
                sam_user=sam_user,
                old_password=old_password,
                new_password=new_password,
            )

        try:
            # One attempt only. The old ``except RuntimeError`` fallback re-ran
            # the whole password change on a thread whenever the change itself
            # raised a RuntimeError, not just when a loop was already running.
            ok = run_async_sync(_do_samr_unicode_change(), timeout=timeout)
        except Exception as exc:
            from adscan_core import telemetry
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return PasswordChangeResult(
                success=False,
                username=username,
                domain=domain,
                error_message=f"SAMR change_user_password exception: {exc}",
            )

        return PasswordChangeResult(success=ok, username=username, domain=domain)

    def kerberoast(
        self,
        domain: str,
        username: str,
        password: str,
        getuserspns_path: str,
        auth_string: str,
        output_file: str,
        *,
        executor: CommandExecutor | None = None,
        scan_id: Optional[str] = None,
        timeout: int = 300,
    ) -> RoastingResult:
        """Perform Kerberoast attack.

        Args:
            domain: Target domain
            username: Authentication username
            password: Authentication password
            getuserspns_path: Path to GetUserSPNs.py (Impacket)
            auth_string: Pre-built auth string for Impacket
            output_file: Path to output file for hashes
            scan_id: Optional scan ID
            timeout: Command timeout in seconds

        Returns:
            RoastingResult with attack results
        """
        self._emit_progress(
            scan_id=scan_id,
            phase="kerberoast",
            progress=0.0,
            message=f"Starting Kerberoast attack on {domain}",
        )

        self.logger.info(f"Executing Kerberoast attack on domain: {domain}")

        # Build command
        command = (
            f"{shlex.quote(getuserspns_path)} -request {auth_string} "
            f"-target-domain {shlex.quote(domain)} -outputfile {shlex.quote(output_file)}"
        )

        self._emit_progress(
            scan_id=scan_id,
            phase="kerberoast",
            progress=0.3,
            message="Executing Kerberoast command",
        )

        try:
            exec_fn = executor or _default_executor
            result = _ensure_completed_process(
                exec_fn(command, timeout),
                operation="Kerberoast",
            )

            self._emit_progress(
                scan_id=scan_id,
                phase="kerberoast",
                progress=0.7,
                message="Parsing Kerberoast results",
            )

            # Parse roastable users from stdout
            roastable_users = (
                extract_kerberoast_candidate_users(result.stdout or "")
                if result.stdout
                else []
            )

            # Count hashes in output file
            hashes_found = 0
            if os.path.exists(output_file):
                with open(output_file, "r", encoding="utf-8", errors="ignore") as f:
                    hashes_found = len(parse_kerberoast_output(f.read()))

            self._emit_progress(
                scan_id=scan_id,
                phase="kerberoast",
                progress=1.0,
                message=f"Kerberoast completed: {hashes_found} hash(es) found",
            )

            # Emit events for discovered credentials
            for user in roastable_users[:hashes_found]:
                self._emit_event(
                    CredentialFoundEvent(
                        scan_id=scan_id,
                        credential_type="kerberos_hash",
                        username=user,
                        domain=domain,
                        source="kerberoast",
                        is_admin=False,
                    )
                )

            self.logger.info(
                f"Kerberoast completed for {domain}: {hashes_found} hash(es), "
                f"{len(roastable_users)} roastable user(s)"
            )

            return RoastingResult(
                attack_type="kerberoast",
                domain=domain,
                hashes_found=hashes_found,
                roastable_users=roastable_users,
                output_file=output_file,
                success=True,
            )

        except subprocess.TimeoutExpired:
            self.logger.error(f"Kerberoast timed out for domain {domain}")
            self._emit_progress(
                scan_id=scan_id,
                phase="kerberoast",
                progress=1.0,
                message="Kerberoast timed out",
            )
            return RoastingResult(
                attack_type="kerberoast",
                domain=domain,
                success=False,
                error_message="Kerberoast timed out",
            )

        except Exception as e:
            self.logger.exception(f"Error during Kerberoast: {e}")
            self._emit_progress(
                scan_id=scan_id,
                phase="kerberoast",
                progress=1.0,
                message="Kerberoast failed",
            )
            return RoastingResult(
                attack_type="kerberoast",
                domain=domain,
                success=False,
                error_message=str(e),
            )

    def _is_ntlm_hash(self, credential: str) -> bool:
        """Check if credential is an NTLM hash.

        Args:
            credential: Credential to check

        Returns:
            True if NTLM hash, False otherwise
        """
        return len(credential) == 32 and all(
            c in "0123456789abcdef" for c in credential.lower()
        )

    def _parse_verification_output(
        self,
        output: str,
        username: str,
        domain: str,
        credential_type: str,
    ) -> CredentialVerificationResult:
        """Parse NetExec verification output.

        Args:
            output: Command output
            username: Username tested
            domain: Domain tested
            credential_type: Type of credential

        Returns:
            CredentialVerificationResult
        """
        # Check for various status codes
        if output_has_timeout_marker(output):
            return CredentialVerificationResult(
                status=CredentialStatus.TIMEOUT,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message=(
                    "NetExec command timed out. Verify VPN/network connectivity and retry."
                ),
            )

        if "STATUS_LOGON_FAILURE" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.INVALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Incorrect credentials",
                verdict_is_definitive=True,
            )

        if "STATUS_ACCOUNT_LOCKED_OUT" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.ACCOUNT_LOCKED,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Account locked out",
            )

        if "STATUS_ACCOUNT_DISABLED" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.ACCOUNT_DISABLED,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Account disabled",
            )

        if "STATUS_ACCOUNT_RESTRICTION" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.ACCOUNT_RESTRICTION,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Account restricted",
            )

        if "STATUS_PASSWORD_EXPIRED" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.PASSWORD_EXPIRED,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Password expired",
            )

        if "KDC_ERR_KEY_EXPIRED" in output or "STATUS_PASSWORD_MUST_CHANGE" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.PASSWORD_MUST_CHANGE,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Password must be changed before logon",
            )

        if "KDC_ERR_C_PRINCIPAL_UNKNOWN" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.USER_NOT_FOUND,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="User not found",
                verdict_is_definitive=True,
            )

        if "KDC_ERR_PREAUTH_FAILED" in output:
            return CredentialVerificationResult(
                status=CredentialStatus.INVALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Pre-authentication failed",
                verdict_is_definitive=True,
            )

        if self._contains_negative_auth_result(output, username, domain):
            # A bare ``[-] domain\user:secret`` line with no status code. It is
            # NetExec saying "auth failed", not the DC naming the reason, so the
            # verdict is reported but deliberately left non-definitive: it must
            # not authorise deleting the stored credential.
            return CredentialVerificationResult(
                status=CredentialStatus.INVALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                error_message="Incorrect credentials",
            )

        # Check for success
        if "[+]" in output:
            is_admin = "(Pwn3d!)" in output
            return CredentialVerificationResult(
                status=CredentialStatus.VALID,
                username=username,
                domain=domain,
                credential_type=credential_type,
                is_admin=is_admin,
            )

        # Unknown status
        return CredentialVerificationResult(
            status=CredentialStatus.ERROR,
            username=username,
            domain=domain,
            credential_type=credential_type,
            error_message="Unknown verification result",
        )

    @staticmethod
    def _contains_negative_auth_result(output: str, username: str, domain: str) -> bool:
        """Return True when NetExec emitted a generic failed-auth line.

        NetExec often returns ``0`` even when LDAP/SMB auth fails, and for some
        protocols it emits only a generic ``[-] domain\\user:secret`` line
        without a more specific status code such as ``STATUS_LOGON_FAILURE``.
        Treat those lines as invalid credentials when they match the tested
        principal so the CLI does not downgrade them to an opaque error.
        """

        expected_principals = {
            f"{domain}\\{username}".lower(),
            f"{domain}/{username}".lower(),
            username.lower(),
        }
        for match in _NETEXEC_NEGATIVE_AUTH_LINE_RE.finditer(output):
            if match.group("principal").lower() in expected_principals:
                return True
        return False

    def execute_password_spraying(
        self,
        command: str,
        domain: str,
        *,
        executor: CommandExecutor | None = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute password spraying command and parse results.

        Args:
            command: Full kerbrute command string to execute.
            domain: Target domain name.
            executor: Optional command executor. When not provided, uses default
                subprocess executor. The CLI layer should inject its own executor
                that routes through shell.run_command to ensure clean_env handling.
            scan_id: Optional scan ID for progress tracking.

        Returns:
            Dictionary with:
            - success: bool - Whether command executed successfully
            - found_credentials: bool - Whether any valid credentials were found
            - credentials: List[Dict[str, str]] - List of found credentials
                (each with 'username' and 'password')
            - returncode: int - Command return code
            - stdout: str - Command stdout (stripped of ANSI codes)
            - stderr: str - Command stderr (stripped of ANSI codes)
        """
        from adscan_internal.text_utils import strip_ansi_codes

        self._emit_progress(
            scan_id=scan_id,
            phase="password_spraying",
            progress=0.0,
            message=f"Executing password spraying on {domain}",
        )

        executor_func = executor or _default_executor
        credentials_found = []

        try:
            self.logger.info(
                f"Executing password spraying command on {domain}",
                extra={"command": command, "domain": domain},
            )

            self._emit_progress(
                scan_id=scan_id,
                phase="password_spraying",
                progress=0.5,
                message="Running kerbrute command...",
            )

            # Execute command (no timeout for spraying - can take a long time)
            completed = executor_func(command, timeout=None)

            self._emit_progress(
                scan_id=scan_id,
                phase="password_spraying",
                progress=0.8,
                message="Parsing results...",
            )

            # Process output
            raw_output = completed.stdout or ""
            raw_stderr = completed.stderr or ""
            output = strip_ansi_codes(raw_output)
            stderr_output = strip_ansi_codes(raw_stderr)
            output_lines = output.splitlines() if output else []

            # Parse valid logins from output
            for line in output_lines:
                line_stripped = line.strip()
                if not line_stripped:
                    continue

                if "VALID LOGIN" in line_stripped:
                    try:
                        creds = line_stripped.split("VALID LOGIN:")[1].strip()
                        user_domain, password = creds.split(":")
                        username = user_domain.split("@")[0]
                        credentials_found.append(
                            {"username": username, "password": password}
                        )
                        self.logger.info(
                            f"Found valid credentials: {username}@{domain}",
                            extra={"username": username, "domain": domain},
                        )
                    except Exception:
                        self.logger.warning(
                            f"Failed to parse credentials from line: {line_stripped}",
                            exc_info=True,
                        )

            self._emit_progress(
                scan_id=scan_id,
                phase="password_spraying",
                progress=1.0,
                message="Password spraying completed",
            )

            return {
                "success": completed.returncode == 0,
                "found_credentials": len(credentials_found) > 0,
                "credentials": credentials_found,
                "returncode": completed.returncode,
                "stdout": output,
                "stderr": stderr_output,
            }

        except subprocess.TimeoutExpired:
            self.logger.error(
                f"Password spraying command timed out for {domain}",
                extra={"command": command, "domain": domain},
            )
            self._emit_progress(
                scan_id=scan_id,
                phase="password_spraying",
                progress=1.0,
                message="Password spraying timed out",
            )
            return {
                "success": False,
                "found_credentials": False,
                "credentials": [],
                "returncode": -1,
                "stdout": "",
                "stderr": "Command timed out",
            }

        except Exception as e:
            telemetry.capture_exception(e)
            print_exception(exception=e)
            self.logger.exception(
                f"Error executing password spraying command for {domain}",
                extra={"command": command, "domain": domain},
                exc_info=True,
            )
            self._emit_progress(
                scan_id=scan_id,
                phase="password_spraying",
                progress=1.0,
                message="Password spraying failed with error",
            )
            return {
                "success": False,
                "found_credentials": False,
                "credentials": [],
                "returncode": -1,
                "stdout": "",
                "stderr": str(e),
            }
