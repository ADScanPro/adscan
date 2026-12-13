"""A minted service ticket is proof only after the target host accepted it.

Every step that mints a service ticket on someone's behalf (constrained
delegation with or without protocol transition, RBCD / AllowedToAct, a relay
ending in RBCD, SPN-jacking) persists it through ONE seam,
``credential_store_service.persist_service_ticket``. That seam calls
:func:`present_ticket_to_host` here before it stores anything: the ticket is
presented to the host it is meant to open, in one SMB session setup, and the
host's answer decides what happens next.

* ``accepted``: the host read the ticket and opened a session. Stored.
* ``logon_denied``: the host read the ticket and refused that PRINCIPAL a
  network logon. The ticket is sound; the retry loop picks another principal.
* ``rejected``: the host answered the AP exchange with a Kerberos error that
  belongs to the ticket (it was issued for another account's key, e.g. the
  requested SPN is registered elsewhere). The ticket opens nothing: it is NOT
  stored, and the step that minted it fails with the status the host returned.
* ``inconclusive``: no answer about the ticket (the port is closed, the name
  did not resolve, a clock error). Stored: an absence is never a verdict.
* ``not_presented``: there was nothing to present (no readable ticket).

A new ticket-minting step inherits this by persisting through the seam; it does
not, and must not, probe on its own. Locked by
``tests/unit/services/test_service_ticket_class_guards.py``.

The network call is one function, :func:`_present_over_smb`, so the unit suite
replaces exactly that (``tests/hermetic.py``) and everything above it runs for
real.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from adscan_core.async_bridge import run_async_sync
from adscan_internal.rich_output import mark_sensitive, print_info_debug
from adscan_internal.services.auth_error_classification import (
    describe_auth_rejection,
    exception_chain_text,
    is_service_ticket_rejection,
)

VERDICT_ACCEPTED = "accepted"
VERDICT_LOGON_DENIED = "logon_denied"
VERDICT_REJECTED = "rejected"
VERDICT_INCONCLUSIVE = "inconclusive"
VERDICT_NOT_PRESENTED = "not_presented"

#: Seconds the one session setup may take. A slow link gets a real answer; a
#: host that does not answer is ``inconclusive``, never a verdict on the ticket.
_PRESENTATION_TIMEOUT = 12


@dataclass(frozen=True)
class TicketAcceptance:
    """What the target host answered when a minted ticket was presented to it."""

    verdict: str
    status: str = ""
    target_host: str = ""
    principal: str = ""

    @property
    def accepted(self) -> bool:
        return self.verdict == VERDICT_ACCEPTED

    @property
    def rejected(self) -> bool:
        return self.verdict == VERDICT_REJECTED

    @property
    def logon_denied(self) -> bool:
        return self.verdict == VERDICT_LOGON_DENIED

    @property
    def presented(self) -> bool:
        """Whether the host gave any answer about the ticket or its principal."""
        return self.verdict in {VERDICT_ACCEPTED, VERDICT_REJECTED, VERDICT_LOGON_DENIED}

    @property
    def detail(self) -> str:
        """The Kerberos error and NT status of a rejection ("" otherwise)."""
        return describe_auth_rejection(self.status) if self.rejected else ""

    def rejection_sentence(self) -> str:
        """One operator line for a rejected ticket: who, where, and the host's status."""
        host = self.target_host or "The target host"
        who = f" minted for {self.principal}" if self.principal else ""
        return (
            f"{host} did not accept the service ticket{who} ({self.detail}): the "
            "ticket was not issued for that host's own account"
        )


#: Last answer per ccache path (overwritten on every presentation: a path is
#: reused across runs) and per (ticket, host, principal) for a family that shares one
#: encrypted ticket under several service names. Plain values, no loop state.
_BY_PATH: dict[str, TicketAcceptance] = {}
_BY_TICKET: dict[tuple[str, str, str], TicketAcceptance] = {}


def reset_acceptance_memo() -> None:
    """Forget every recorded answer (tests, and a new engagement in one process)."""
    _BY_PATH.clear()
    _BY_TICKET.clear()


def recorded_acceptance(ccache_path: str | None) -> TicketAcceptance | None:
    """The host's answer for the ticket at ``ccache_path``, when one was recorded."""
    return _BY_PATH.get(str(ccache_path or "").strip())


def classify_presentation(ok: bool, status: str | None) -> str:
    """Map the session setup's outcome to a verdict (pure)."""
    if ok:
        return VERDICT_ACCEPTED
    from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
        status_is_logon_type_denied,
    )

    text = str(status or "")
    if status_is_logon_type_denied(text):
        return VERDICT_LOGON_DENIED
    if is_service_ticket_rejection(text):
        return VERDICT_REJECTED
    return VERDICT_INCONCLUSIVE


def _ticket_fingerprint(ccache_path: str) -> str:
    """Digest of the service ticket's ENCRYPTED part ("" when unreadable).

    A mint family rewrites one ticket's service name per service; the encrypted
    part is the same bytes, so the host's answer is the same and one
    presentation covers the family.
    """
    try:
        from kerbad.common.ccache import CCACHE  # noqa: PLC0415
        from kerbad.protocol.asn1_structs import Ticket  # noqa: PLC0415

        ccache = CCACHE.from_file(ccache_path)
        for cred in ccache.credentials:
            if "krbtgt" in cred.server.to_string(separator="/").lower():
                continue
            cipher = Ticket.load(cred.ticket.to_asn1()).native["enc-part"]["cipher"]
            return hashlib.sha256(cipher).hexdigest()
    except Exception:  # noqa: BLE001 - no fingerprint only costs one extra presentation
        return ""
    return ""


def _host_key(host: str) -> str:
    return str(host or "").strip().rstrip(".").casefold()


def _short(host: str) -> str:
    return _host_key(host).split(".", 1)[0].rstrip("$")


def _connect_address(
    domains_data: Mapping[str, Any], domain: str, target_host: str
) -> str:
    """Where to open the session: an address of THAT host, never a neighbour.

    A ticket presented to another machine is rejected for the right reason and
    the wrong conclusion, so the address comes only from sources that name this
    host: the domain's recorded controller when the names match, else the host
    name itself, which the transport resolves (trying every address it gets). A
    name that does not resolve is "no answer": the ticket is stored unproven,
    never refused. The layered host resolver is not used here on purpose: it
    reports an unresolved host to the operator, and this seam must stay silent.
    """
    domain_data = domains_data.get(domain) if isinstance(domains_data, Mapping) else None
    if isinstance(domain_data, Mapping):
        recorded_names = {
            _short(str(domain_data.get(key) or ""))
            for key in ("pdc_hostname", "pdc_fqdn", "dc_fqdn", "pdc_hostname_fqdn")
        }
        recorded_names.discard("")
        if _short(target_host) in recorded_names:
            try:
                from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

                address = resolve_dc_ip(domain_data)
                if address:
                    return str(address)
            except Exception:  # noqa: BLE001 - fall through to the next source
                pass
    return target_host


def _host_in_engagement_scope(shell: Any, host: str, domain: str, address: str) -> bool:
    """Ask the scope SSOT before the one connection this seam opens.

    The minting step already passed the step seam; this is the same question for
    the host the ticket is presented to, so a caller reaching here another way
    still cannot contact a host the engagement left out. Fails open only when
    the scope cannot be asked at all (no session): then nothing was recorded.
    """
    if shell is None:
        return True
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            require_host_in_scope,
        )

        return bool(
            require_host_in_scope(
                shell,
                host=host,
                connect_address=address or None,
                surface="service_ticket_acceptance",
                what="Service ticket check",
                domain=domain,
            )
        )
    except Exception:  # noqa: BLE001 - an unreadable scope is not a refusal
        return True


def _kdc_address(domains_data: Mapping[str, Any], domain: str) -> str:
    try:
        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

        domain_data = domains_data.get(domain) if isinstance(domains_data, Mapping) else None
        return str(resolve_dc_ip(domain_data or {}) or "")
    except Exception:  # noqa: BLE001
        return ""


def _present_over_smb(
    *,
    domain: str,
    connect_address: str,
    target_fqdn: str,
    kdc_ip: str,
    ccache_path: str,
    principal: str,
) -> tuple[bool, str | None]:
    """One SMB session setup with the ticket. Returns ``(ok, status_text)``.

    ``principal`` is the account the ticket was minted FOR. A delegation ccache
    also carries the delegator's TGT; with no principal named, the Kerberos
    client treats it as a generic credential and mints a fresh ticket from that
    TGT, so the minted ticket would never reach the host. Naming the principal
    makes the client present the scoped ticket as it is.
    """
    from adscan_internal.services.smb_transport import (  # noqa: PLC0415
        SMBConfig,
        smb_machine_for,
    )

    async def _run() -> tuple[bool, str | None]:
        config = SMBConfig(
            target_ip=connect_address,
            target_hostname=target_fqdn or None,
            domain=domain,
            username=principal or None,
            kdc_ip=kdc_ip or connect_address,
            ccache_path=ccache_path,
            use_kerberos=True,
            timeout=_PRESENTATION_TIMEOUT,
        )
        try:
            async with smb_machine_for(config):
                return True, None
        except Exception as exc:  # noqa: BLE001 - every failure is an answer or its absence
            # The whole cause chain: the transport wraps the Kerberos error the
            # host returned, and the verdict is read from its name and status.
            return False, exception_chain_text(exc)

    try:
        return run_async_sync(_run())
    except Exception as exc:  # noqa: BLE001
        return False, exception_chain_text(exc)


def present_ticket_to_host(
    domains_data: Mapping[str, Any],
    *,
    domain: str,
    target_host: str,
    ccache_path: str,
    shell: Any = None,
    connect_address: str | None = None,
    kdc_ip: str | None = None,
) -> TicketAcceptance:
    """Present the ticket at ``ccache_path`` to ``target_host`` and record the answer.

    Never raises. The same encrypted ticket is presented to one host once: the
    rest of its family (other service names over the same ticket) reads the
    recorded answer.
    """
    from adscan_internal.services.kerberos_ccache_inspector import (  # noqa: PLC0415
        scoped_ticket_client_name,
    )

    path = str(ccache_path or "").strip()
    host = str(target_host or "").strip()
    principal = scoped_ticket_client_name(path) if path else None
    if not path or not host or not principal:
        acceptance = TicketAcceptance(VERDICT_NOT_PRESENTED, target_host=host)
        if path:
            _BY_PATH[path] = acceptance
        return acceptance

    fingerprint = _ticket_fingerprint(path)
    memo_key = (fingerprint, _host_key(host), principal.casefold())
    if fingerprint and memo_key in _BY_TICKET:
        acceptance = _BY_TICKET[memo_key]
        _BY_PATH[path] = acceptance
        return acceptance

    try:
        from adscan_internal.services._kerberos_spn import (  # noqa: PLC0415
            normalize_kerberos_target_hostname,
        )

        fqdn = normalize_kerberos_target_hostname(host, domain) or host
        address = connect_address or _connect_address(domains_data, domain, fqdn)
        if not _host_in_engagement_scope(shell, host, domain, address):
            # Outside the engagement scope nothing is contacted, this seam
            # included. The ticket stays unproven (the step that minted it
            # already passed, or was refused by, the step seam).
            acceptance = TicketAcceptance(
                VERDICT_NOT_PRESENTED, target_host=host, principal=principal
            )
            _BY_PATH[path] = acceptance
            return acceptance
        ok, status = _present_over_smb(
            domain=domain,
            connect_address=address,
            target_fqdn=fqdn,
            kdc_ip=kdc_ip or _kdc_address(domains_data, domain),
            ccache_path=path,
            principal=principal,
        )
    except Exception as exc:  # noqa: BLE001 - never a verdict on the ticket
        ok, status = False, exception_chain_text(exc)

    acceptance = TicketAcceptance(
        classify_presentation(ok, status),
        status=str(status or ""),
        target_host=host,
        principal=principal,
    )
    _BY_PATH[path] = acceptance
    if fingerprint and acceptance.presented:
        _BY_TICKET[memo_key] = acceptance
    print_info_debug(
        "[ticket-acceptance] "
        f"host={mark_sensitive(host, 'hostname')} as={mark_sensitive(principal, 'user')} "
        f"verdict={acceptance.verdict}"
        + (f" detail={acceptance.detail}" if acceptance.rejected else "")
    )
    return acceptance


__all__ = [
    "TicketAcceptance",
    "VERDICT_ACCEPTED",
    "VERDICT_INCONCLUSIVE",
    "VERDICT_LOGON_DENIED",
    "VERDICT_NOT_PRESENTED",
    "VERDICT_REJECTED",
    "classify_presentation",
    "present_ticket_to_host",
    "recorded_acceptance",
    "reset_acceptance_memo",
]
