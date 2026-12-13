"""ADscan's own accounts: never a finding about the client's directory.

The scan runs as an account the operator supplied (``adscan ci auth``), the
cleanup step runs as a second one, and the assessment can create accounts of
its own (a computer account for delegation, a test user). They sit in the
directory the report describes, so an account-hygiene sweep reads them like any
other account: the Chinese deliverable listed ``adscan`` and
``svc_adscan_cleanup`` among the "password never expires" accounts, a claim
about the CLIENT's hygiene made on the accounts the CLIENT handed over for the
assessment.

One definition, used by every account-hygiene producer (the audit findings, the
password-policy and stale-account segmentation), so a new hygiene finding that
reads accounts inherits it and no finding carries its own exclusion:

* the scan's starting credential (origin ``authenticated_scan``) and any
  credential of an account ADscan provisioned (``adscan_provisioned``);
* the accounts the session's change ledger records ADscan created.

The cleanup account the client supplied is NOT here (founder decision,
2026-11-24): it is the client's own account, created and managed by the client,
so its hygiene is evaluated like any other account's (a roastable SPN, no
pre-authentication, a password that never expires are findings). ADscan only
refuses to ACT as it (``reserved_principals``), and warns before the scan when
it is configured more broadly than reverting needs.

A credential the operator typed by hand (``user_provided``) is NOT here: it may
be a real client account, and its hygiene is the client's.

Pure reads, never raises: an unreadable source contributes nothing, so the
sweep keeps its rows rather than dropping them on an error.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, TypeVar

from adscan_core.credential_origins import (
    ORIGIN_ADSCAN_PROVISIONED,
    normalize_account_name,
)

__all__ = [
    "SCAN_OWN_ORIGINS",
    "is_scan_own_account",
    "scan_own_account_names",
    "without_scan_own_accounts",
]

T = TypeVar("T")

#: Provenance origins of a credential that belongs to the assessment itself.
SCAN_OWN_ORIGINS: frozenset[str] = frozenset({"authenticated_scan", ORIGIN_ADSCAN_PROVISIONED})


def _origin_accounts(shell: Any, domain: str) -> set[str]:
    try:
        domain_data = (getattr(shell, "domains_data", None) or {}).get(domain)
        meta_map = domain_data.get("credentials_meta") if isinstance(domain_data, dict) else None
        if not isinstance(meta_map, dict):
            return set()
        return {
            normalize_account_name(account)
            for account, meta in meta_map.items()
            if isinstance(meta, dict) and str(meta.get("credential_origin") or "").strip().lower() in SCAN_OWN_ORIGINS
        }
    except Exception:  # noqa: BLE001 - pure read
        return set()


def _created_accounts(shell: Any, domain: str) -> set[str]:
    try:
        from adscan_internal.services.session_compromise_state_service import (  # noqa: PLC0415
            adscan_created_accounts_for_shell,
        )

        created = adscan_created_accounts_for_shell(shell)
        return {normalize_account_name(a) for a in (*(created.get(str(domain).strip().lower()) or ()), *(created.get("") or ()))}
    except Exception:  # noqa: BLE001 - pure read
        return set()


def scan_own_account_names(shell: Any, domain: str) -> frozenset[str]:
    """Lower-cased bare names of the accounts that belong to the assessment in ``domain``."""
    names = _origin_accounts(shell, domain) | _created_accounts(shell, domain)
    return frozenset(name for name in names if name)


def is_scan_own_account(shell: Any, domain: str, account: Any) -> bool:
    """Whether ``account`` (any form: ``user``, ``user@realm``, ``DOM\\user``) is one of ADscan's own."""
    name = normalize_account_name(account)
    return bool(name) and name in scan_own_account_names(shell, domain)


def without_scan_own_accounts(
    shell: Any,
    domain: str,
    items: Iterable[T],
    *,
    name_of: Callable[[T], Any] = lambda item: item,  # type: ignore[assignment,return-value]
) -> list[T]:
    """``items`` minus the ones naming an account of the assessment itself, order kept."""
    own = scan_own_account_names(shell, domain)
    if not own:
        return list(items)
    return [item for item in items if normalize_account_name(name_of(item)) not in own]
