"""Every CA-administration connection, and who may make one, in one place.

A CA-administration call (MS-CSRA over native aiosmb DCOM: revoke a
certificate, read or write the CA's security, approve a pending request, read
the account's roles) signs in to the CA host. Two facts decide it, and both
used to be re-derived per caller, wrongly:

* **Two realms.** The account's own domain mints its TGT at that domain's KDC;
  the domain that OWNS the CA host issues the service ticket after the
  cross-realm referral (``ca_host_access.ca_host_smb_realms``, applied by
  ``ca_admin._build_ca_smb_config``). One realm for both made the account's KDC
  hand back the referral TGT as the CA host's ticket, which the CA host refused
  (``KRB_ERR_GENERIC`` / ``0xC000006A``, release gate 15.1.0).
* **The CA's own answer.** A revert on a CA uses only an account the CA itself
  establishes to hold the registry token of that change
  (``revert_right_probes.ca_probe``: ``revoke_certificate`` to revoke,
  ``manage_ca`` to edit its security). Nobody established means nothing is
  attempted and the change reads ``missing_credential`` with the CA and the
  permission named (``reversal_capability.ca_right_ask``, the checklist's
  wording).

New CA-administration code builds its connection with :func:`ca_admin_smb_config`
(or :func:`smb_config_for_candidate`) and undoes a change with
:func:`run_ca_revert`. Locked by ``tests/unit/services/adcs/test_ca_connection_ssot.py``.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Iterator, Optional

from adscan_core import telemetry
from adscan_core.rich_output import mark_sensitive, print_exception, print_info, print_info_debug

__all__ = [
    "ca_admin_smb_config",
    "ca_change_domain",
    "ca_host_domain",
    "ca_host_realm",
    "ca_revert_candidates",
    "ca_right_verdicts",
    "kdc_of",
    "no_ca_right_holder_line",
    "run_ca_revert",
    "smb_config_for_candidate",
]


def kdc_of(domains_data: Any, domain: str) -> Optional[str]:
    """The recorded KDC of ``domain`` (``resolve_dc_ip``), or None."""
    from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

    wanted = str(domain or "").strip().lower()
    if not wanted or not isinstance(domains_data, dict):
        return None
    for name, data in domains_data.items():
        if isinstance(name, str) and name.strip().lower() == wanted and isinstance(data, dict):
            return resolve_dc_ip(data) or None
    return None


def ca_host_domain(shell: Any, ca_host: str, *, origin_domain: str) -> str:
    """The domain that owns ``ca_host`` (engagement-scope SSOT). Never raises.

    ``host_owner_domain``: the longest known DNS suffix of the host, the same
    answer the issuance gate and the collector use. Falls back to
    ``origin_domain`` (the domain whose run or step reached the CA).
    """
    origin = str(origin_domain or "").strip()
    host = str(ca_host or "").strip()
    if shell is None or not host:
        return origin
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            host_owner_domain,
        )

        return host_owner_domain(shell, host, collecting_domain=origin) or origin
    except Exception as exc:  # noqa: BLE001 - an unknown owner keeps the origin
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return origin


def ca_host_realm(shell: Any, ca_host: str, *, origin_domain: str) -> tuple[str, Optional[str]]:
    """``(domain, kdc)`` of the realm that owns ``ca_host``: what issues its ticket."""
    domain = ca_host_domain(shell, ca_host, origin_domain=origin_domain)
    return domain, kdc_of(getattr(shell, "domains_data", {}) or {}, domain)


def ca_change_domain(shell: Any, entry: dict[str, Any]) -> str:
    """The domain that owns the CA a ledger entry acts on (its revert signs in there).

    A child-domain run that used the forest root's CA records the child as the
    entry's domain while the CA host belongs to the root. A recorded
    ``target_domain`` wins; otherwise the CA host's owner, else the entry's domain.
    """
    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    recorded = str((detail or {}).get("target_domain") or "").strip()
    if recorded:
        return recorded
    return ca_host_domain(
        shell,
        str((detail or {}).get("ca_host") or ""),
        origin_domain=str(entry.get("domain") or ""),
    )


def ca_admin_smb_config(
    *,
    domains_data: Any,
    ca_host: str,
    ca_domain: str,
    credential_domain: str,
    username: str,
    password: Optional[str] = None,
    nt_hash: Optional[str] = None,
    aes_key: Optional[str] = None,
    ccache_path: Optional[str] = None,
    auth_kdc: Optional[str] = None,
    posture: Any = None,
) -> Any:
    """An ``SMBConfig`` that signs in to the CA host with both realms.

    ``credential_domain`` mints the TGT at ``auth_kdc`` (default: that domain's
    recorded KDC, else the CA domain's); ``ca_domain`` issues the CA host's
    service ticket at its own recorded KDC. A credential with no domain is taken
    to be of the CA's domain.
    """
    from adscan_internal.services.adcs.ca_admin import _build_ca_smb_config  # noqa: PLC0415

    ca_domain = str(ca_domain or "").strip()
    # A cleanup account saved for any domain reaches here with the domain it was
    # asked for (``revert_credentials._cleanup_candidate``), never the store's
    # wildcard; an empty domain is the CA's own.
    credential = str(credential_domain or "").strip() or ca_domain
    host_kdc = kdc_of(domains_data, ca_domain)
    return _build_ca_smb_config(
        ca_host=ca_host,
        domain=credential,
        username=username,
        password=password,
        nt_hash=nt_hash,
        aes_key=aes_key,
        ccache_path=ccache_path,
        dc_ip=auth_kdc or kdc_of(domains_data, credential) or host_kdc,
        posture_snapshot=posture,
        host_domain=ca_domain or credential,
        host_kdc=host_kdc,
    )


def smb_config_for_candidate(
    candidate: Any,
    *,
    ca_host: str,
    ca_domain: str,
    domains_data: Any,
    posture: Any = None,
) -> Any:
    """:func:`ca_admin_smb_config` signing in as a revert ``candidate``."""
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_AES128,
        KIND_AES256,
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
    )

    kind = candidate.kind
    return ca_admin_smb_config(
        domains_data=domains_data,
        ca_host=ca_host,
        ca_domain=ca_domain,
        credential_domain=str(candidate.domain or ""),
        username=candidate.username,
        password=candidate.secret if kind == KIND_PASSWORD else None,
        nt_hash=candidate.secret if kind == KIND_NT_HASH else None,
        aes_key=candidate.secret if kind in (KIND_AES128, KIND_AES256) else None,
        ccache_path=candidate.secret if kind == KIND_CCACHE else None,
        posture=posture,
    )


def ca_revert_candidates(
    shell: Any,
    *,
    ca_domain: str,
    origin_domain: str = "",
    purpose: str = "issued_certificate",
    exclude: Any = (),
    extra: Iterable[Any] = (),
) -> list[Any]:
    """The accounts that may hold a right on a CA, before the CA is asked.

    The revert precedence (``revert_candidates``) of the domain that owns the CA
    host, then of the domain whose run made the change when it differs (a
    child-domain account may hold a role on the root's CA), then ``extra``
    (step-specific material, the account that made the change). Each account
    once per domain. Holding the right is decided only by
    :func:`ca_right_verdicts`; a candidate here is never tried on its own.
    """
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        revert_candidates,
    )

    ordered: list[Any] = []
    seen: set[tuple[str, str]] = set()
    excluded = {
        str(p or "").strip().lower().split("@", 1)[0].split("\\")[-1] for p in exclude or ()
    }

    def _add(candidate: Any) -> None:
        if candidate is None or not getattr(candidate, "usable", True):
            return
        name = str(candidate.username or "").strip().lower()
        key = (name, str(candidate.domain or "").strip().lower())
        if key in seen or name in excluded:
            return
        seen.add(key)
        ordered.append(candidate)

    domains = [d for d in (str(ca_domain or "").strip(), str(origin_domain or "").strip()) if d]
    for domain in dict.fromkeys(d.lower() for d in domains):
        for candidate in revert_candidates(shell, domain=domain, purpose=purpose, exclude=exclude):
            _add(candidate)
    for candidate in extra:
        _add(candidate)
    return ordered


def ca_right_verdicts(
    shell: Any,
    *,
    token: str,
    ca_domain: str,
    ca_name: str,
    ca_host: str,
    candidates: Iterable[Any],
) -> Iterator[tuple[Any, Any]]:
    """Yield ``(candidate, verdict)`` for ``token`` on THIS CA, in order.

    The registry probe for the token (``revert_right_probes.ca_probe``), asked
    of the CA as the account. Lazy, so a caller that stops at the first
    established account signs in as no other. Memoized per CA and account.
    """
    from adscan_core.scan_policy.revert_rights import SCOPE_CA, ca_key  # noqa: PLC0415
    from adscan_internal.services.revert_right_probes import (  # noqa: PLC0415
        ProbeAccount,
        ProbeTarget,
        probe_revert_right,
    )

    target = ProbeTarget(
        SCOPE_CA, ca_key(ca_host, ca_name), ca_domain, ca_name=ca_name, ca_host=ca_host
    )
    for candidate in candidates:
        verdict = probe_revert_right(
            shell, token, target, ProbeAccount(candidate.username, candidate.domain, candidate)
        )
        yield candidate, verdict


def no_ca_right_holder_line(*, token: str, ca_name: str) -> str:
    """The recorded reason when the CA established no account for ``token``."""
    from adscan_core.reporting.reversal_capability import ca_right_ask  # noqa: PLC0415

    ask = ca_right_ask(ca_name, [token])
    line = f"ADscan did not try: {ca_name} confirmed none of the accounts ADscan holds for it."
    return f"{line} {ask}" if ask else line


def run_ca_revert(
    shell: Any,
    *,
    ledger: Any,
    change_id: Optional[str],
    token: str,
    ca_name: str,
    ca_host: str,
    origin_domain: str,
    purpose: str,
    revert_and_confirm: Callable[[Any, Any], tuple[bool, Optional[str]]],
    verification_method: str,
    remediation_command: str,
    remediation_object_dn: str,
    extra_candidates: Iterable[Any] = (),
    exclude: Any = (),
    description: str = "Revert",
    ca_domain: str = "",
) -> Any:
    """Undo one change on a CA as an account the CA establishes. Never raises.

    Settles through THE shared seam (``revert_credentials.run_revert_with_precedence``,
    which records every attempt and confirms only on a re-read), with:

    * the candidates of :func:`ca_revert_candidates` (the CA domain's precedence,
      then the issuing run's, then ``extra_candidates``);
    * ``admit`` = :func:`ca_right_verdicts` for ``token``: an account the CA does
      not establish is never signed in as. Nobody admitted means nothing is
      attempted and the entry is ``manual_required`` / ``missing_credential``
      naming the CA and the permission (:func:`no_ca_right_holder_line`);
    * ``revert_and_confirm(candidate, smb_config)`` run over the two-realm
      connection (:func:`smb_config_for_candidate`); it returns ``(True, None)``
      only when its re-read shows the change gone.

    Undoing ADscan's own change is never refused by the engagement scope: a CA
    whose domain the scope keeps out (it may have narrowed after the change) is
    still contacted, only to undo it. That revert is announced, noted on the
    change (``engagement_scope.note_revert_outside_scope``) and runs inside the
    narrow ``reverting_own_change`` allowance for the CA host and the CA
    domain's controllers, still as an account the CA establishes.

    Returns a ``revert_credentials.RevertCascadeResult`` (``confirmed`` False and
    no attempts when nothing was admitted).
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        note_revert_outside_scope,
        own_change_revert_targets,
        revert_outside_scope,
        reverting_own_change,
    )

    ca_domain = str(ca_domain or "").strip() or ca_host_domain(
        shell, ca_host, origin_domain=origin_domain
    )
    if not revert_outside_scope(shell, ca_domain, ca_host):
        return _run_ca_revert_in_reach(
            shell,
            ledger=ledger,
            change_id=change_id,
            token=token,
            ca_name=ca_name,
            ca_host=ca_host,
            ca_domain=ca_domain,
            origin_domain=origin_domain,
            purpose=purpose,
            revert_and_confirm=revert_and_confirm,
            verification_method=verification_method,
            remediation_command=remediation_command,
            remediation_object_dn=remediation_object_dn,
            extra_candidates=extra_candidates,
            exclude=exclude,
            description=description,
        )
    note_revert_outside_scope(
        shell, ledger=ledger, change_id=change_id, domain=ca_domain, what=ca_name or ca_host
    )
    with reverting_own_change(ca_host, *own_change_revert_targets(shell, ca_domain)):
        return _run_ca_revert_in_reach(
            shell,
            ledger=ledger,
            change_id=change_id,
            token=token,
            ca_name=ca_name,
            ca_host=ca_host,
            ca_domain=ca_domain,
            origin_domain=origin_domain,
            purpose=purpose,
            revert_and_confirm=revert_and_confirm,
            verification_method=verification_method,
            remediation_command=remediation_command,
            remediation_object_dn=remediation_object_dn,
            extra_candidates=extra_candidates,
            exclude=exclude,
            description=description,
        )


def _run_ca_revert_in_reach(
    shell: Any,
    *,
    ledger: Any,
    change_id: Optional[str],
    token: str,
    ca_name: str,
    ca_host: str,
    ca_domain: str,
    origin_domain: str,
    purpose: str,
    revert_and_confirm: Callable[[Any, Any], tuple[bool, Optional[str]]],
    verification_method: str,
    remediation_command: str,
    remediation_object_dn: str,
    extra_candidates: Iterable[Any],
    exclude: Any,
    description: str,
) -> Any:
    """The body of :func:`run_ca_revert`, once the CA may be contacted."""
    from adscan_internal.services.domain_posture import get_posture  # noqa: PLC0415
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        run_revert_with_precedence,
    )

    domains_data = getattr(shell, "domains_data", {}) or {}
    try:
        posture = get_posture(domains_data, domain=ca_domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        posture = None

    candidates = ca_revert_candidates(
        shell,
        ca_domain=ca_domain,
        origin_domain=origin_domain,
        purpose=purpose,
        exclude=exclude,
        extra=extra_candidates,
    )
    verdicts = dict(
        (id(candidate), verdict)
        for candidate, verdict in ca_right_verdicts(
            shell,
            token=token,
            ca_domain=ca_domain,
            ca_name=ca_name,
            ca_host=ca_host,
            candidates=candidates,
        )
    )

    def _admit(candidate: Any) -> bool:
        verdict = verdicts.get(id(candidate))
        if verdict is None:
            return False
        print_info_debug(
            f"CA revert right token={token} ca={mark_sensitive(ca_name, 'hostname')} "
            f"principal={mark_sensitive(candidate.username, 'user')} "
            f"domain={mark_sensitive(str(candidate.domain or ''), 'domain')} "
            f"role={candidate.role} state={verdict.state} reason={verdict.reason}"
        )
        return bool(verdict.permitted)

    def _revert(candidate: Any) -> tuple[bool, Optional[str]]:
        smb_config = smb_config_for_candidate(
            candidate, ca_host=ca_host, ca_domain=ca_domain, domains_data=domains_data, posture=posture
        )
        return revert_and_confirm(candidate, smb_config)

    missing_line = no_ca_right_holder_line(token=token, ca_name=ca_name)
    result = run_revert_with_precedence(
        shell,
        ledger=ledger,
        change_id=change_id,
        domain=ca_domain,
        purpose=purpose,
        revert_and_confirm=_revert,
        verification_method=verification_method,
        manual_instructions=remediation_command,
        object_dn=remediation_object_dn,
        description=description,
        candidates=candidates,
        admit=_admit,
        none_admitted_error=missing_line,
    )
    if not result.confirmed and not result.attempted and result.last_error == missing_line:
        print_info(mark_sensitive(missing_line, "detail"))
    return result
