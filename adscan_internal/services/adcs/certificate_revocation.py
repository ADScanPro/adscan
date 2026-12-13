"""Revoke the certificates the assessment obtained, when a credential can.

Every certificate a live CA issued during the assessment is disclosed at issue
time as ``manual_required`` with the native revocation procedure
(``esc_cleanup.register_issued_certificate``). That disclosure stays the floor.
On top of it, founder decision 2026-11-05: when the run holds a credential with
certificate-manager rights on the CA (the client cleanup account, or a verified
privileged account), ADscan revokes the certificate itself through the CA
administration interface (MS-CSRA ``ICertAdminD::RevokeCertificate``, native
aiosmb DCOM, Kerberos-capable) and CONFIRMS it by re-reading the CA database
(``IsValidCertificate``).

What the report states, honestly: the CA has recorded the revocation, and
relying parties stop accepting the certificate once the CA publishes its next
certificate revocation list. A domain controller that cached the previous list
keeps accepting it until then; the client can publish immediately with
``certutil -CRL``.

The certificate's own enrollee is never tried: enrolling does not grant
certificate-manager rights.
"""

from __future__ import annotations

from typing import Any, Optional

from adscan_core.rich_output import mark_sensitive, print_info, print_success

__all__ = [
    "VERIFY_CERTIFICATE_REVOKED",
    "certificate_authority_domain",
    "revoked_certificate_note",
    "revoke_ledger_certificate",
    "smb_config_for_candidate",
]

#: Ledger ``verification_method`` for a revocation confirmed by re-reading the CA.
VERIFY_CERTIFICATE_REVOKED = "ca_database_reread_revoked"

#: CRL reason: key compromise (the private key was generated outside the
#: client's control, which is the accurate reason).
_REASON_KEY_COMPROMISE = 1


def revoked_certificate_note(*, ca_config: str) -> str:
    """What the client reads under a certificate ADscan revoked itself."""
    return (
        "Revoked on the certification authority during the assessment, reason key "
        "compromise. Relying parties stop accepting the certificate once the CA "
        "publishes its next certificate revocation list. To publish one now, run this "
        "command on the CA.\n"
        f'  certutil -config "{ca_config}" -CRL'
    )


def certificate_authority_domain(shell: Any, entry: dict[str, Any]) -> str:
    """The domain that owns the CA of a certificate entry (``ca_connection.ca_change_domain``)."""
    from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
        ca_change_domain,
    )

    return ca_change_domain(shell, entry)


def smb_config_for_candidate(candidate: Any, **kwargs: Any) -> Any:
    """Kept name; the CA-admin connection SSOT is ``ca_connection``."""
    from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
        smb_config_for_candidate as _for_candidate,
    )

    return _for_candidate(candidate, **kwargs)


def _revoke_once(smb_config: Any, *, ca_name: str, serial: str) -> tuple[bool, str]:
    from adscan_internal.services.async_bridge import run_async_sync  # noqa: PLC0415

    async def _run() -> tuple[bool, str]:
        from adscan_internal.services.smb_transport import (  # noqa: PLC0415
            smb_machine_with_fallback,
        )

        async with smb_machine_with_fallback(smb_config) as machine:
            code, err = await machine.revoke_cert_dcom(ca_name, serial, _REASON_KEY_COMPROMISE)
            if err is not None:
                return False, str(err)
            if code:
                return False, f"CA returned {code} (revocation not confirmed by re-read)"
            return True, ""

    return run_async_sync(_run())


def revoke_ledger_certificate(
    shell: Any, *, ledger: Any, entry: dict[str, Any], exclude: tuple[str, ...] = ()
) -> bool:
    """Revoke one ledger ``issued_certificate`` as an account its CA establishes.

    Through ``ca_connection.run_ca_revert`` with the registry token
    ``revoke_certificate``: candidates from the domain that owns the CA host,
    then from the domain whose run issued the certificate, each used only when
    the CA itself establishes the right for it, over a two-realm connection.
    When none is established nothing is attempted and the entry stays
    ``manual_required`` with ``missing_credential`` naming the CA and the
    permission.

    Returns True when the CA database shows the certificate revoked. Any other
    outcome leaves the native procedure, which is exactly what the client still
    has to do.
    """
    from adscan_core.scan_policy.model import REVERT_RIGHT_REVOKE_CERTIFICATE  # noqa: PLC0415
    from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
        ca_change_domain,
        run_ca_revert,
    )

    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    serial = str((detail or {}).get("serial") or "").strip()
    ca_name = str((detail or {}).get("ca_name") or "").strip()
    domain = str(entry.get("domain") or "")
    domain_data = (getattr(shell, "domains_data", {}) or {}).get(domain) or {}
    ca_host = str((detail or {}).get("ca_host") or "").strip() or str(
        domain_data.get("pdc") or ""
    )
    change_id = str(entry.get("change_id") or "") or None
    if not (serial and ca_name and ca_host and change_id):
        return False
    ca_config = f"{ca_host}\\{ca_name}"
    print_info(
        f"Revoking certificate serial {mark_sensitive(serial, 'text')} on "
        f"{mark_sensitive(ca_name, 'hostname')}…"
    )

    def _revoke(candidate: Any, smb_config: Any) -> tuple[bool, Optional[str]]:
        if smb_config is None:
            return False, "credential kind not usable against the CA"
        ok, error = _revoke_once(smb_config, ca_name=ca_name, serial=serial)
        if not ok:
            return False, error or "revocation failed"
        if ledger is not None:
            ledger.set_revert_metadata(
                change_id, remediation_command=revoked_certificate_note(ca_config=ca_config)
            )
        return True, None

    result = run_ca_revert(
        shell,
        ledger=ledger,
        change_id=change_id,
        token=REVERT_RIGHT_REVOKE_CERTIFICATE,
        ca_name=ca_name,
        ca_host=ca_host,
        origin_domain=domain,
        ca_domain=ca_change_domain(shell, entry),
        purpose="issued_certificate",
        revert_and_confirm=_revoke,
        verification_method=VERIFY_CERTIFICATE_REVOKED,
        remediation_command=str(entry.get("remediation_command") or ""),
        remediation_object_dn=str(entry.get("remediation_object_dn") or ""),
        exclude=exclude,
        description="Certificate revocation",
    )
    if result.confirmed:
        print_success(
            f"Certificate serial {mark_sensitive(serial, 'text')} revoked on the CA; it "
            "stops being accepted once the CA publishes its next revocation list."
        )
    return result.confirmed
