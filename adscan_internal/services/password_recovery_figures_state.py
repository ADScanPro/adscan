"""Stamp the password recovery figures of each domain (spec 2026-12-09 section 8.7).

Gathers the inputs of :func:`adscan_core.reporting.password_recovery_figures.build_password_recovery_figures`
from the engine state and persists the block through the one writer
(:func:`adscan_core.reporting.technical_report.record_password_recovery`):

* the credential ledger (which password epoch of each account was recovered,
  when, how, and in which scan);
* the epoch the directory reports for each account now (``account_epochs``);
* the client account population (``credential_testing_state.client_account_population``);
* the stamped privilege tiers (``high_value.classify_users_privilege_tier``);
* this scan's held classification (``credential_testing_state.held_credential_map``);
* the open recovery jobs of the workspace's job store.

Called at the scan's finalization seam (``rematerialize_attack_path_snapshots_at_scan_end``)
and after the drain applied recovered passwords (``password_recovery.results.after_results_applied``),
so a later recovery by the service re-stamps the block and the next ingestion
shows the settled figure. A domain the ledger holds nothing for is not stamped
(its figures are not recorded, never zero). Best-effort: never raises.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug


def _open_job_accounts(shell: Any, domain: str, epochs: dict[str, Any]) -> set[str]:
    """Account keys with an OPEN recovery job at the epoch the directory reports now."""
    from adscan_core import credential_ledger as cl  # noqa: PLC0415
    from adscan_core import password_recovery_store as prs  # noqa: PLC0415
    from adscan_internal.services.password_recovery.routing import store_for  # noqa: PLC0415

    store = store_for(shell)
    if store is None:
        return set()
    wanted = cl.domain_key(domain)
    out: set[str] = set()
    for job in store.iter_jobs():
        if job.get("state") not in prs.OPEN_STATES or cl.domain_key(job.get("domain")) != wanted:
            continue
        key = cl.account_key(job.get("account"))
        current = epochs.get(key)
        if key and current is not None and cl.same_password(
            cl.PasswordEpoch.from_dict(job.get("epoch")), current
        ):
            out.add(key)
    return out


def _tiers(shell: Any, domain: str, accounts: Iterable[str]) -> dict[str, str]:
    names = [a for a in accounts if a]
    if not names:
        return {}
    from adscan_core import credential_ledger as cl  # noqa: PLC0415
    from adscan_internal.services.high_value import classify_users_privilege_tier  # noqa: PLC0415

    out: dict[str, str] = {}
    for username, flags in (classify_users_privilege_tier(shell, domain=domain, usernames=names) or {}).items():
        tier = str(getattr(flags, "tier", "") or "")
        if tier:
            out[cl.account_key(username)] = tier
    return out


def build_password_recovery_figures_for_domain(shell: Any, domain: str) -> Optional[dict[str, Any]]:
    """The domain's block from the engine state, or ``None`` when the ledger holds nothing for it."""
    from adscan_core.reporting.held_credentials import WEAK_METHODS  # noqa: PLC0415
    from adscan_core.reporting.password_recovery_figures import (  # noqa: PLC0415
        build_password_recovery_figures,
    )
    from adscan_core import credential_ledger as cl  # noqa: PLC0415
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        account_epochs,
        open_ledger,
        scan_id,
    )
    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
        client_account_population,
        held_credential_map,
    )

    with open_ledger(shell, write=False) as ledger:
        if ledger is None:
            return None
        accounts = [(key, entry) for key, entry in ledger.accounts(domain)]
    if not accounts:
        return None
    recovered_accounts = [
        str(entry.get("account") or key)
        for key, entry in accounts
        if any(isinstance(r, dict) and isinstance(r.get("recovered"), dict) for r in entry.get("epochs") or ())
    ]
    epochs = account_epochs(shell, domain)
    held = held_credential_map(shell, domain)
    held_weak = {
        cl.account_key(name): (entry or {}).get("method") in WEAK_METHODS for name, entry in held.items()
    }
    return build_password_recovery_figures(
        accounts,
        epochs,
        scan=scan_id(shell),
        tiers=_tiers(shell, domain, recovered_accounts),
        pending_accounts=_open_job_accounts(shell, domain, epochs),
        population=client_account_population(shell, domain),
        held_weak=held_weak,
    )


def stamp_password_recovery_figures(shell: Any, domains: Optional[Iterable[str]] = None) -> int:
    """Stamp the block of each domain (every domain the shell knows when ``domains`` is None).

    Returns how many domains were stamped. Never raises.
    """
    try:
        names = list(domains) if domains is not None else list((getattr(shell, "domains_data", None) or {}).keys())
    except Exception:  # noqa: BLE001 - an unreadable shell stamps nothing
        return 0
    stamped = 0
    for domain in names:
        if not domain:
            continue
        try:
            block = build_password_recovery_figures_for_domain(shell, str(domain))
            if block is None:
                continue
            from adscan_core.reporting.technical_report import record_password_recovery  # noqa: PLC0415

            record_password_recovery(shell, str(domain), block=block)
            stamped += 1
        except Exception as exc:  # noqa: BLE001 - one domain never stops the others
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    print_info_debug(f"password-recovery figures stamped for {stamped} domain(s)")
    return stamped


__all__ = (
    "build_password_recovery_figures_for_domain",
    "stamp_password_recovery_figures",
)
