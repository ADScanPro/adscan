"""Rollback context manager and ledger helpers for ESC exploitation."""
from __future__ import annotations

from adscan_internal.services.ledger_guard import active_ledger, ledger_or_warn

import asyncio
from contextlib import asynccontextmanager
from typing import Any, Callable, Optional

from adscan_internal import telemetry
from adscan_internal.rich_output import print_error
from adscan_internal.services import cleanup_taxonomy as _tax
from adscan_internal.services.environment_change_ledger import (
    CHANGE_CLASS_OPERATOR_CONFIRMED,
)
from adscan_core.rich_output import print_exception


class RollbackQueue:
    """Ordered queue of rollback callables — executes in reverse (LIFO)."""

    def __init__(self) -> None:
        self._fns: list[Callable] = []

    def add(self, fn: Callable) -> None:
        self._fns.append(fn)

    async def run_all(self) -> list[str]:
        errors: list[str] = []
        for fn in reversed(self._fns):
            try:
                result = fn()
                if asyncio.iscoroutine(result):
                    await result
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                errors.append(str(exc))
        return errors


@asynccontextmanager
async def esc_rollback_scope():
    """Async context manager: runs registered rollbacks in LIFO order on exception."""
    rb = RollbackQueue()
    try:
        yield rb
    except Exception:
        errors = await rb.run_all()
        if errors:
            print_error(f"Rollback errors: {'; '.join(errors)}")
        raise


def register_ldap_change(
    shell: Any,
    *,
    kind: str,
    domain: str,
    target: str,
    detail: dict[str, Any],
    method: str,
) -> Optional[str]:
    """Register a destructive change to the environment ledger. Returns change_id."""
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    try:
        return ledger.register_change(
            kind=kind, domain=domain, target=target, detail=detail, method=method
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def discard_ldap_change(shell: Any, change_id: Optional[str]) -> None:
    """Drop a write-ahead-registered change whose APPLY write failed atomically.

    The ESC steps register a change BEFORE writing it (write-ahead, so a crash
    mid-write is covered by the ledger's session-died guarantee). When the write
    that would APPLY the change then fails atomically — an LDAP ``modify`` the
    directory refused, e.g. ``noSuchObject`` because the target had been deleted
    by an earlier run — the registered record describes a change that never
    happened. Leaving it lets the rollback try to revert it, which also fails,
    and the entry settles ``manual_required`` with a phantom cleanup instruction
    telling the client to remove something that was never written (gate finding
    R54). Discarding it (``EnvironmentChangeLedger.discard_change``) removes the
    record entirely: no cleanup item, no summary row.

    Use it ONLY on an atomic apply failure the write proved left the object
    untouched; a change that WAS applied and could not be undone stays
    ``manual_required``. Never raises. Callers also suppress the change's queued
    revert so the rollback does not re-register a manual item for it.
    """
    if not change_id:
        return
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return
    try:
        ledger.discard_change(change_id)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def format_certificate_not_after(cert: Any) -> Optional[str]:
    """Format an X.509 certificate's expiry the way every ADCS surface shows it.

    One formatting decision for the operator panel, the ledger record and the
    client's revocation instructions, so the same certificate never shows two
    different expiry strings.

    Args:
        cert: A ``cryptography`` X.509 certificate object.

    Returns:
        ``"YYYY-MM-DD HH:MM UTC"``, or ``None`` when the value is unreadable.
    """
    try:
        return cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:  # noqa: BLE001 — presentation must never break issuance
        return None


def register_issued_certificate(
    shell: Any,
    *,
    domain: str,
    technique: str,
    principal: Optional[str] = None,
    serial: Optional[str] = None,
    request_id: Optional[int | str] = None,
    template: Optional[str] = None,
    ca_name: Optional[str] = None,
    ca_host: Optional[str] = None,
    not_after: Optional[str] = None,
    pfx_path: Optional[str] = None,
) -> Optional[str]:
    """Disclose a certificate the CA issued during the scan as a MANUAL cleanup item.

    Every certificate ADscan obtains from a live CA — through enrollment or
    through a relayed authentication — is a durable credential that outlives the
    engagement: it sits in the CA database and authenticates its subject until it
    expires or is revoked. Revoking it needs certificate-manager rights on the CA,
    which the ASSESSMENT account does not hold; the client's cleanup account (or a
    privileged credential the run verified) may, and under a policy that accepts
    no manual cleanup the certificate was only requested once that right was
    established on this CA (``adcs.reversal_capability``). The record is still
    written straight to the ``manual_required`` terminal state (``not_attempted``)
    as the floor: the disclosure is complete on disk the moment the certificate
    exists, so a scan killed before it can revoke still leaves the client a full,
    actionable record, and the revocation pass
    (``certificate_revocation.revoke_ledger_certificate``) settles it as reverted
    only after re-reading the CA database.

    This is the single registration point for issued certificates. Native
    enrollment converges here through ``cert_request``; the relay ESCs converge
    here through ``esc_relay``.

    Args:
        shell: The session shell carrying ``environment_change_ledger``.
        domain: Domain the certificate was issued in.
        technique: Attack technique that produced it (e.g. ``"ADCSESC8 — ADCS
            Web Enrollment relay"``), recorded as the ledger ``method``.
        principal: Account the certificate authenticates as.
        serial: Hex serial number recorded by the CA.
        request_id: Request ID assigned by the CA.
        template: Certificate template used.
        ca_name: CA common name.
        ca_host: Host running the CA.
        not_after: Expiry, formatted for a human reader.
        pfx_path: Where the assessment stored the key material.

    Returns:
        The ledger ``change_id``, or ``None`` when no ledger is available.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    subject = principal or "an unnamed principal"
    serial_display = serial or "unknown serial"
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_ISSUED_CERTIFICATE,
            domain=domain,
            target=f"Certificate for {subject}, serial {serial_display}",
            detail={
                "principal": principal,
                "serial": serial,
                "request_id": request_id,
                "template": template,
                "ca_name": ca_name,
                "ca_host": ca_host,
                "not_after": not_after,
                "pfx_path": pfx_path,
            },
            method=technique,
            change_class=CHANGE_CLASS_OPERATOR_CONFIRMED,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None

    try:
        remediation_command = _tax.issued_certificate_remediation(
            serial=serial,
            request_id=request_id,
            ca_name=ca_name,
            ca_host=ca_host,
            template=template,
            principal=principal,
            not_after=not_after,
        )
        object_label = _issued_certificate_object_label(
            ca_name=ca_name, ca_host=ca_host, request_id=request_id
        )
        # The same floor either way (a complete manual record on disk). What
        # differs is what the operator and the event stream are told: a
        # certificate the final pass will revoke is pending reversal, and it is
        # called manual only if that revocation does not happen.
        reverter = _scheduled_certificate_reverter(
            shell, domain=domain, serial=serial, ca_name=ca_name, ca_host=ca_host
        )
        # No account the run holds can revoke it yet, but the end-of-run pass
        # still tries with whatever the run holds by then (a privileged
        # credential recovered later), so it is scheduled with its account left
        # unrecorded. It is announced as manual only if that attempt does not
        # happen (``settle_scheduled_reverts``).
        scheduled = bool(reverter) or _certificate_revocation_will_be_attempted(
            shell, domain=domain, serial=serial, ca_name=ca_name, ca_host=ca_host
        )
        if scheduled:
            ledger.mark_revert_scheduled(
                change_id,
                remediation_command=remediation_command,
                remediation_object_dn=object_label,
                reverted_by=reverter,
            )
        else:
            ledger.mark_manual_required(
                change_id,
                reason=_tax.MANUAL_REASON_NOT_ATTEMPTED,
                remediation_command=remediation_command,
                remediation_object_dn=object_label,
            )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return change_id


def _issued_certificate_entry(*, domain: str, serial, ca_name, ca_host) -> dict[str, Any]:
    """The ledger shape the end-of-run pass judges an issued certificate by."""
    return {
        "kind": _tax.KIND_ISSUED_CERTIFICATE,
        "domain": domain,
        "revert_status": _tax.STATUS_MANUAL_REQUIRED,
        "manual_reason": _tax.MANUAL_REASON_NOT_ATTEMPTED,
        "detail": {"serial": serial, "ca_name": ca_name, "ca_host": ca_host},
    }


def _certificate_revocation_will_be_attempted(
    shell: Any,
    *,
    domain: str,
    serial: Optional[str],
    ca_name: Optional[str],
    ca_host: Optional[str],
) -> bool:
    """Whether the end-of-run pass will try to revoke this certificate at all."""
    from adscan_internal.services.final_revert_pass import (  # noqa: PLC0415
        revert_will_be_attempted,
    )

    return revert_will_be_attempted(
        shell,
        _issued_certificate_entry(
            domain=domain, serial=serial, ca_name=ca_name, ca_host=ca_host
        ),
    )


def issued_certificate_cleanup_line(shell: Any, change_id: Optional[str]) -> str:
    """What happens to an issued certificate, read from its ledger record.

    The operator line an issuance panel prints. It states what the ledger
    recorded at registration (the same decision the end-of-run pass applies),
    never a fixed "manual": a revocation scheduled for the end of the run says
    so, and only a certificate nothing in this run will try to revoke reads as a
    manual step for the client.
    """
    from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
        REVERT_SCHEDULED_BY_KEY,
        is_revert_scheduled,
        scheduled_reverter_words,
    )

    ledger = active_ledger(shell)
    entry = None
    if change_id and ledger is not None:
        getter = getattr(ledger, "get_change", None)
        entry = getter(change_id) if callable(getter) else None
    if not isinstance(entry, dict):
        return "Not recorded as an environment change; revoke it on the CA by hand"
    if is_revert_scheduled(entry):
        who = scheduled_reverter_words(entry.get(REVERT_SCHEDULED_BY_KEY))
        return (
            f"Recorded as an environment change: revoked at the end of the run by {who}, "
            "or left to the client as a manual step if no account can revoke it then"
        )
    return "Recorded as an environment change: revocation is a manual step for the client"


def _scheduled_certificate_reverter(
    shell: Any,
    *,
    domain: str,
    serial: Optional[str],
    ca_name: Optional[str],
    ca_host: Optional[str],
) -> str:
    """Who the final pass will revoke this certificate as (``""``: nobody will)."""
    from adscan_internal.services.final_revert_pass import scheduled_reverter  # noqa: PLC0415

    return scheduled_reverter(
        shell,
        _issued_certificate_entry(
            domain=domain, serial=serial, ca_name=ca_name, ca_host=ca_host
        ),
    )


def _issued_certificate_object_label(
    *,
    ca_name: Optional[str],
    ca_host: Optional[str],
    request_id: Optional[int | str],
) -> str:
    """Build the object label an administrator uses to find the CA record."""
    parts: list[str] = []
    if ca_name and ca_host:
        parts.append(f"CA {ca_name} on {ca_host}")
    elif ca_name:
        parts.append(f"CA {ca_name}")
    elif ca_host:
        parts.append(f"CA on {ca_host}")
    if request_id is not None:
        parts.append(f"Request ID {request_id}")
    return " · ".join(parts)


def plan_relay_dns_record(
    shell: Any,
    *,
    domain: str,
    technique: str,
    fqdn: str,
    exec_username: str,
    exec_password: str,
    zone: Optional[str] = None,
) -> Any:
    """Write-ahead record of the ADIDNS A record a relay alias is about to create.

    The Kerberos ESC8 relay writes a short-lived ADIDNS A record (the DNS-prefix
    alias the coerced DC resolves to the scanner). It goes through the shared
    write-ahead protocol (``services/write_intent``): the record is persisted
    BEFORE the write, so a session killed between the write and the RAII
    teardown still leaves a record carrying the removal command stamped here,
    and the next session resolves it. The caller confirms it with
    ``applied()`` once the record exists (``not_applied()`` when the directory
    refused it), and :func:`settle_relay_dns_record` settles it from the
    teardown's confirming re-read.

    Returns the :class:`~adscan_internal.services.write_intent.WriteIntent`.
    Raises ``WriteIntentNotPersisted`` when the record cannot be made durable:
    the write must not run then.
    """
    from adscan_internal.services.write_intent import WriteIntent  # noqa: PLC0415

    record_zone = zone or domain
    intent = WriteIntent(
        shell,
        kind=_tax.KIND_DNS_RECORD_ADDED,
        domain=domain,
        target_domain=domain,
        target=f"ADIDNS A record {fqdn}",
        exec_username=exec_username,
        exec_password=exec_password,
        method=technique,
        # The RAII scope removes the record itself; nothing to queue for exit.
        queue_cleanup=False,
    )
    intent.plan(fqdn=fqdn, zone=record_zone)
    ledger = active_ledger(shell)
    if ledger is not None and intent.change_id:
        try:
            ledger.set_revert_metadata(
                intent.change_id,
                remediation_command=_tax.dns_record_added_remediation(
                    fqdn=fqdn, zone=record_zone
                ),
                remediation_object_dn=fqdn,
            )
        except Exception as exc:  # noqa: BLE001 - the record exists; metadata is best effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return intent


def settle_relay_dns_record(
    shell: Any,
    change_id: Optional[str],
    *,
    deleted: bool,
    fqdn: str,
    node_dn: str = "",
    reverter: str = "",
) -> None:
    """Settle the relay DNS-record ledger entry from the teardown's outcome.

    Called from the ADIDNS RAII scope's ``on_revert`` with ``deleted`` True only
    when the directory accepted the delete AND the scope's re-read found the
    dnsNode gone (``adidns.adidns_a_record_scope``). So a confirmed delete
    settles ``reverted_confirmed`` with the dnsNode-absence re-read as its
    verification; an unconfirmed one leaves the record for the cleanup report
    naming the exact record to remove by hand. Never raises.

    The record is created and removed inside the ADIDNS RAII scope as the
    credential that wrote it, so there is no revert-credential precedence to
    run; the settlement is confirmed by the scope's own re-read and recorded
    here (allow-listed in ``test_revert_settlement_seams`` for that reason).
    """
    if not change_id:
        return
    ledger = active_ledger(shell)
    if ledger is None:
        return
    try:
        if deleted:
            ledger.mark_reverted_confirmed(
                change_id,
                verification_method="adidns_dnsnode_absence_reread",
                min_credential_principal=reverter or None,
            )
        else:
            ledger.mark_manual_required(
                change_id,
                reason=_tax.MANUAL_REASON_REVERT_FAILED,
                remediation_command=_tax.dns_record_added_remediation(fqdn=fqdn),
                remediation_object_dn=node_dn or fqdn,
            )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def register_ca_private_key_exfiltrated(
    shell: Any,
    *,
    domain: str,
    technique: str,
    ca_subject: Optional[str] = None,
    ca_name: Optional[str] = None,
    ca_host: Optional[str] = None,
    is_root_ca: bool = False,
    key_size_bits: Optional[int] = None,
    pfx_path: Optional[str] = None,
) -> Optional[str]:
    """Disclose that the CA's private key was copied off the CA host (AD CS ESC5).

    A CA signing key outside the client's control is a permanent compromise of
    the whole PKI: it forges certificates for any identity with no CA-database
    record. There is no per-object revert — only CA key rotation removes the
    exposure — so, like an issued certificate, this is written straight to the
    ``manual_required`` terminal state, complete on disk the moment the key is
    exfiltrated.

    Args:
        shell: Session shell carrying ``environment_change_ledger``.
        domain: Domain hosting the CA.
        technique: Attack technique (ledger ``method``).
        ca_subject: Subject DN of the recovered CA certificate.
        ca_name: CA common name.
        ca_host: Host the key was copied from.
        is_root_ca: Whether the CA is self-signed (a root).
        key_size_bits: RSA key size of the recovered key.
        pfx_path: Where the assessment stored the recovered key material.

    Returns:
        The ledger ``change_id``, or ``None`` when no ledger is available.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    identity = ca_subject or ca_name or (f"the CA on {ca_host}" if ca_host else "the CA")
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_CA_PRIVATE_KEY_EXFILTRATED,
            domain=domain,
            target=f"CA private key of {identity} copied off {ca_host or 'the CA host'}",
            detail={
                "ca_subject": ca_subject,
                "ca_name": ca_name,
                "ca_host": ca_host,
                "is_root_ca": is_root_ca,
                "key_size_bits": key_size_bits,
                "pfx_path": pfx_path,
            },
            method=technique,
            change_class=CHANGE_CLASS_OPERATOR_CONFIRMED,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    try:
        ledger.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_NOT_ATTEMPTED,
            remediation_command=_tax.ca_private_key_remediation(
                ca_subject=ca_subject, ca_name=ca_name, ca_host=ca_host
            ),
            remediation_object_dn=identity,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return change_id


def register_forged_certificate(
    shell: Any,
    *,
    domain: str,
    technique: str,
    principal: Optional[str] = None,
    target_sid: Optional[str] = None,
    serial: Optional[str] = None,
    not_after: Optional[str] = None,
    ca_name: Optional[str] = None,
    ca_host: Optional[str] = None,
    subject: Optional[str] = None,
    pfx_path: Optional[str] = None,
) -> Optional[str]:
    """Disclose a certificate forged offline with the stolen CA key (AD CS ESC5).

    Distinct from ``register_issued_certificate``: a forged certificate carries
    NO request id, is ABSENT from the CA database, and the normal revocation
    procedure cannot reach it. Only retiring the signing CA key invalidates it,
    so the record is always ``manual_required`` and says so plainly.

    Args:
        shell: Session shell carrying ``environment_change_ledger``.
        domain: Domain the forged certificate authenticates into.
        technique: Attack technique (ledger ``method``).
        principal: Account (UPN/subject) the certificate impersonates.
        target_sid: SID embedded for strong certificate mapping.
        serial: Assessment-chosen serial number.
        not_after: Expiry, formatted for a human reader.
        ca_name: CA whose key signed the forgery.
        ca_host: Host the signing CA runs on.
        subject: Subject DN of the forged certificate.
        pfx_path: Where the assessment stored the forged key material.

    Returns:
        The ledger ``change_id``, or ``None`` when no ledger is available.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    subject_display = principal or subject or "an unnamed principal"
    serial_display = serial or "unknown serial"
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_FORGED_CERTIFICATE,
            domain=domain,
            target=f"Forged certificate for {subject_display}, serial {serial_display}",
            detail={
                "principal": principal,
                "subject": subject,
                "target_sid": target_sid,
                "serial": serial,
                "not_after": not_after,
                "ca_name": ca_name,
                "ca_host": ca_host,
                "pfx_path": pfx_path,
                "in_ca_database": False,
                "request_id": None,
            },
            method=technique,
            change_class=CHANGE_CLASS_OPERATOR_CONFIRMED,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    object_dn = (
        f"CA {ca_name}, no request id (certificate absent from the CA database)"
        if ca_name
        else "No request id (certificate absent from the CA database)"
    )
    try:
        ledger.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_NOT_ATTEMPTED,
            remediation_command=_tax.forged_certificate_remediation(
                principal=principal or subject,
                serial=serial,
                not_after=not_after,
            ),
            remediation_object_dn=object_dn,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return change_id


def register_ca_backup_service(
    shell: Any,
    *,
    domain: str,
    technique: str,
    service_name: str,
    ca_host: Optional[str] = None,
) -> Optional[str]:
    """Write-ahead disclosure of the transient CA-backup service.

    Registered BEFORE the service is created, so a session killed mid-creation
    still leaves a record (``finalize()`` then force-transitions it to
    ``manual_required(session_died)`` carrying the concrete remediation stamped
    here). The record stays ``pending`` until :func:`resolve_ca_backup_service`
    marks it reverted (verified delete) or manual_required (survived).

    Returns:
        The ledger ``change_id``, or ``None`` when no ledger is available.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_CA_BACKUP_SERVICE,
            domain=domain,
            target=f"Temporary service {service_name} on {ca_host or 'the CA host'}",
            detail={"service_name": service_name, "ca_host": ca_host},
            method=technique,
            change_class=CHANGE_CLASS_OPERATOR_CONFIRMED,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    try:
        ledger.set_revert_metadata(
            change_id,
            remediation_command=_tax.ca_backup_service_remediation(
                service_name=service_name, ca_host=ca_host
            ),
            remediation_object_dn=f"Service {service_name} on {ca_host or 'the CA host'}",
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return change_id


def register_ca_backup_temp_pfx(
    shell: Any,
    *,
    domain: str,
    technique: str,
    unc_path: str,
    ca_host: Optional[str] = None,
) -> Optional[str]:
    """Write-ahead disclosure of the temporary CA key file on the CA host.

    Same lifecycle as the transient service: the temp PFX holds the CA private
    key under a fixed, publicly-known password, so a survived file is a CA-key
    exposure. Registered before the backup runs; resolved by
    :func:`resolve_ca_backup_temp_pfx`.

    Returns:
        The ledger ``change_id``, or ``None`` when no ledger is available.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None:
        return None
    try:
        change_id = ledger.register_change(
            kind=_tax.KIND_CA_BACKUP_TEMP_PFX,
            domain=domain,
            target=f"Temporary CA key file {unc_path}",
            detail={
                "unc_path": unc_path,
                "ca_host": ca_host,
                "known_password": True,
            },
            method=technique,
            change_class=CHANGE_CLASS_OPERATOR_CONFIRMED,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    try:
        ledger.set_revert_metadata(
            change_id,
            remediation_command=_tax.ca_backup_temp_pfx_remediation(unc_path=unc_path),
            remediation_object_dn=unc_path,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return change_id


def discard_ca_backup_record(shell: Any, change_id: Optional[str]) -> None:
    """Discard a write-ahead CA-backup record whose change never happened.

    The service was never created, or the temporary key file was never observed
    and a re-read confirmed nothing is there: the record describes a change that
    did not occur, so it leaves the cleanup report instead of reading as a revert.
    """
    ledger = ledger_or_warn(shell)
    if ledger is None or not change_id:
        return
    try:
        ledger.discard_change(change_id)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _revert_ca_backup_artifact(
    shell: Any,
    change_id: Optional[str],
    *,
    domain: str,
    purpose: str,
    revert_and_confirm: Callable[[Any], tuple[bool, Optional[str]]],
    extra_before_creator: Any,
    verification_method: str,
    manual_instructions: str,
    object_dn: str,
    description: str,
) -> bool:
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        run_revert_with_precedence,
    )

    result = run_revert_with_precedence(
        shell,
        ledger=ledger_or_warn(shell) if change_id else None,
        change_id=change_id,
        domain=domain,
        purpose=purpose,
        revert_and_confirm=revert_and_confirm,
        verification_method=verification_method,
        manual_instructions=manual_instructions,
        object_dn=object_dn,
        extra_before_creator=extra_before_creator,
        description=description,
    )
    return result.confirmed


def revert_ca_backup_service(
    shell: Any,
    change_id: Optional[str],
    *,
    domain: str,
    service_name: str,
    revert_and_confirm: Callable[[Any], tuple[bool, Optional[str]]],
    extra_before_creator: Any = (),
    ca_host: Optional[str] = None,
) -> bool:
    """Remove the transient CA-backup service through the shared revert precedence.

    A service is genuinely reversible, so the record is marked reverted only when
    ``revert_and_confirm(candidate)`` removed it as that candidate AND a fresh open
    of the service returned not-found, never on "we called delete and swallowed the
    exception". The client cleanup account, a verified privileged credential, then
    the account that made the backup (``extra_before_creator``); each attempt is
    recorded, and when none confirms the record is ``manual_required`` naming the
    exact service and the client's command. Synchronous: call through
    ``asyncio.to_thread``.
    """
    return _revert_ca_backup_artifact(
        shell,
        change_id,
        domain=domain,
        purpose=_tax.KIND_CA_BACKUP_SERVICE,
        revert_and_confirm=revert_and_confirm,
        extra_before_creator=extra_before_creator,
        verification_method="ca_backup_service_reopen_absent",
        manual_instructions=_tax.ca_backup_service_remediation(
            service_name=service_name, ca_host=ca_host
        ),
        object_dn=f"Service {service_name} on {ca_host or 'the CA host'}",
        description="CA backup service removal",
    )


def revert_ca_backup_temp_pfx(
    shell: Any,
    change_id: Optional[str],
    *,
    domain: str,
    unc_path: str,
    revert_and_confirm: Callable[[Any], tuple[bool, Optional[str]]],
    extra_before_creator: Any = (),
) -> bool:
    """Remove the temporary CA key file through the shared revert precedence.

    Same lifecycle as :func:`revert_ca_backup_service`: reverted only when the
    candidate's removal is followed by a re-read that finds the file (and its
    working directory) absent, otherwise ``manual_required``. Never assume a CA
    key file is gone. Synchronous: call through ``asyncio.to_thread``.
    """
    return _revert_ca_backup_artifact(
        shell,
        change_id,
        domain=domain,
        purpose=_tax.KIND_CA_BACKUP_TEMP_PFX,
        revert_and_confirm=revert_and_confirm,
        extra_before_creator=extra_before_creator,
        verification_method="ca_backup_temp_pfx_absence_reread",
        manual_instructions=_tax.ca_backup_temp_pfx_remediation(unc_path=unc_path),
        object_dn=unc_path,
        description="CA key file removal",
    )


def target_ticket_candidates(config: Any, elevated_ccache: Optional[str]) -> list:
    """The compromised target's PKINIT ccache as a revert candidate, when held."""
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        ROLE_TARGET_TICKET,
        RevertCandidate,
    )

    if not elevated_ccache:
        return []
    return [
        RevertCandidate(
            role=ROLE_TARGET_TICKET,
            username=str(getattr(config, "target_account", "") or ""),
            domain=config.domain,
            secret=str(elevated_ccache),
            kind=KIND_CCACHE,
        )
    ]


def esc_revert_with_precedence(
    config: Any,
    *,
    change_id: Optional[str],
    purpose: str,
    revert_and_confirm: Callable[[Any], tuple[bool, Optional[str]]],
    verification_method: str,
    manual_instructions: str,
    object_dn: str,
    description: str,
    elevated_ccache: Optional[str] = None,
    supported_kinds: Optional[Any] = None,
) -> bool:
    """Undo one change an ESC step made, through the shared revert precedence.

    Any transport: ``revert_and_confirm(candidate)`` does the undo as the
    candidate and re-reads the object (see
    :func:`revert_credentials.run_revert_with_precedence`). The client cleanup
    account, then a verified privileged credential, then the compromised
    target's ticket when held, then the account that made the change; each
    attempt is recorded and only a confirming re-read reaches
    ``reverted_confirmed``. Synchronous: call through ``asyncio.to_thread``.
    """
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        run_revert_with_precedence,
    )

    result = run_revert_with_precedence(
        config.shell,
        ledger=ledger_or_warn(config.shell) if change_id else None,
        change_id=change_id,
        domain=config.domain,
        purpose=purpose,
        revert_and_confirm=revert_and_confirm,
        verification_method=verification_method,
        manual_instructions=manual_instructions,
        object_dn=object_dn,
        creator_username=str(config.username or ""),
        creator_secret=str(config.effective_secret or ""),
        creator_domain=config.auth_domain or config.domain,
        extra_before_creator=target_ticket_candidates(config, elevated_ccache),
        supported_kinds=supported_kinds,
        description=description,
    )
    return result.confirmed


def esc_revert_ldap_change(
    config: Any,
    *,
    change_id: Optional[str],
    purpose: str,
    revert: Callable[[Any], bool],
    verify: Callable[[Any], bool],
    verification_method: str,
    manual_instructions: str,
    object_dn: str,
    description: str,
    connect: Callable[[Any], Any],
    elevated_ccache: Optional[str] = None,
) -> bool:
    """:func:`esc_revert_with_precedence` over LDAP (``connect`` opens a config).

    ``revert(conn)`` and ``verify(conn)`` run on one connection bound as the
    candidate. Callers pass ``connect`` from their own module so their LDAP
    transport stays patchable.
    """

    def _revert_and_confirm(candidate: Any) -> tuple[bool, Optional[str]]:
        ldap_cfg = candidate.ldap_config(
            dc_ip=config.dc_ip, dc_fqdn=getattr(config, "dc_fqdn", None) or None
        )
        with connect(ldap_cfg) as conn:
            if not revert(conn):
                return False, "the directory refused the change"
            if not verify(conn):
                return False, "the re-read still shows the change"
        return True, None

    return esc_revert_with_precedence(
        config,
        change_id=change_id,
        purpose=purpose,
        revert_and_confirm=_revert_and_confirm,
        verification_method=verification_method,
        manual_instructions=manual_instructions,
        object_dn=object_dn,
        description=description,
        elevated_ccache=elevated_ccache,
    )
