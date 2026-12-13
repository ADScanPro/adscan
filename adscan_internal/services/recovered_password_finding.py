"""The recovered-passwords finding, derived from ONE set of recovered accounts.

The finding (``recovered_account_passwords``) used to be a snapshot taken when
the collection ran: it intersected the credential store AT THAT MOMENT with the
enabled population. A crack that finished later, or a password found in a
description and proven by a sign-in later, never reached it, while the Password
Hygiene Report and the credential-testing table were folded forward. One scan's
documents then disagreed on how many passwords were recovered (9, 10 and 11 of
21 in the same kit) and on which accounts.

The set is now one derivation, used at the collection AND at every point the
recovery picture changes (``credential_testing_state.record_credential_testing_for_domain``):

* every account whose plaintext the credential store holds from a client-side
  recovery (``credential_origins.is_client_recovered_credential``), including a
  password found in the environment and proven by a sign-in;
* every account the credential-testing derivation reads as recovered (offline,
  spray, earlier scan, found in the environment), so an account whose stored
  value a directory replication later superseded with a hash is not dropped.

Names and origin slugs only; never a password.
"""

from __future__ import annotations

import json
import os
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: The finding key (``collector.audit_analyzer.RECOVERED_PASSWORD_FINDING_KEY``).
RECOVERED_PASSWORD_FINDING_KEY = "recovered_account_passwords"


def client_recovered_accounts_from_store(shell: Any, domain: str) -> tuple[set[str], dict[str, str]]:
    """``(accounts, {account: environment origin})`` the credential store proves recovered.

    A recovered PLAINTEXT only: a stored NT hash is not a recovered password and a
    ccache path is a ticket. The password the scan started with, a hand-entered
    one and the password of an account ADscan created were never recovered. A
    password FOUND in the environment and proven by a sign-in counts even when
    the store has since been given the account's NT hash.
    """
    from adscan_core.credential_origins import (  # noqa: PLC0415
        environment_found_origin,
        is_cleanup_reserved_credential,
        is_client_recovered_credential,
    )
    from adscan_internal.services.credential_routing import looks_like_ntlm_hash  # noqa: PLC0415
    from adscan_internal.services.session_compromise_state_service import (  # noqa: PLC0415
        adscan_created_accounts_for_shell,
    )

    domain_data = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    credentials = domain_data.get("credentials")
    if not isinstance(credentials, dict) or not credentials:
        return set(), {}
    created_accounts = adscan_created_accounts_for_shell(shell)
    meta_map = domain_data.get("credentials_meta")
    meta_map = meta_map if isinstance(meta_map, dict) else {}
    recovered: set[str] = set()
    found_in_environment: dict[str, str] = {}
    for username, secret in credentials.items():
        value = str(secret or "").strip()
        user_meta = meta_map.get(username)
        found_origin = environment_found_origin(user_meta)
        if not value or (looks_like_ntlm_hash(value) and not found_origin):
            continue
        origin = user_meta.get("credential_origin") if isinstance(user_meta, dict) else None
        if not is_client_recovered_credential(
            domain=domain,
            account=str(username or ""),
            origin=origin,
            created=created_accounts,
            reserved_for_cleanup=is_cleanup_reserved_credential(user_meta),
        ):
            continue
        if not looks_like_ntlm_hash(value) and (value.endswith(".ccache") or "/" in value or "\\" in value):
            continue
        name = str(username or "").strip()
        if name:
            recovered.add(name)
            if found_origin:
                found_in_environment[name] = found_origin
    return recovered, found_in_environment


def _recovered_account_row(name: str, is_admin_like: bool, found_in_environment: Mapping[str, str]) -> dict[str, Any]:
    """One account of the finding; an environment-found account says so."""
    row: dict[str, Any] = {"samaccountname": name, "is_admin_like": is_admin_like}
    origin = found_in_environment.get(name)
    if origin:
        row["found_in_environment"] = True
        row["found_in_environment_origin"] = origin
    return row


def recovered_password_finding_details(
    shell: Any,
    domain: str,
    *,
    enabled_usernames: Iterable[str],
    admin_like_usernames: Iterable[str],
    extra_recovered: Iterable[str] = (),
) -> dict[str, Any] | None:
    """The finding's details over the ONE recovered set, or ``None`` when nothing to report.

    Args:
        enabled_usernames: The enabled user population (the ratio's denominator).
        admin_like_usernames: Those the password-compliance snapshot flags administrative.
        extra_recovered: Accounts the credential-testing derivation reads as
            recovered (``credential_testing.recovered_accounts``), unioned with
            the credential store's.
    """
    from adscan_internal.services.collector.audit_analyzer import (  # noqa: PLC0415
        build_recovered_password_summary,
    )

    enabled = {str(n).strip() for n in enabled_usernames if str(n or "").strip()}
    if not enabled:
        # No enabled population read: no denominator the client could verify.
        return None
    recovered, found_in_environment = client_recovered_accounts_from_store(shell, domain)
    store_folded = {name.casefold() for name in recovered}
    for name in extra_recovered or ():
        text = str(name or "").strip()
        if text and text.casefold() not in store_folded:
            recovered.add(text)
            store_folded.add(text.casefold())
    if not recovered:
        return None
    # The summary folds names to lower case; keep the directory's spelling.
    spelling = {name.casefold(): name for name in (*enabled, *recovered)}
    summary = build_recovered_password_summary(
        enabled_usernames=enabled,
        admin_like_usernames=admin_like_usernames,
        recovered_usernames=recovered,
    )
    if not summary.should_report:
        return None
    env_by_folded = {name.casefold(): origin for name, origin in found_in_environment.items()}
    env_named = {spelling.get(k, k): v for k, v in env_by_folded.items()}

    def _name(folded: str) -> str:
        return spelling.get(folded, folded)

    admin = [_name(n) for n in summary.admin_like_recovered_usernames]
    enabled_hits = [_name(n) for n in summary.enabled_recovered_usernames]
    return {
        "enabled_recovered": summary.enabled_recovered,
        "enabled_total": summary.enabled_total,
        "enabled_pct": summary.enabled_pct,
        # Drives the contextual elevation to critical.
        "admin_like_recovered": summary.admin_like_recovered,
        "recovered_total": summary.recovered_total,
        # The recovered accounts outside the enabled population, named so the
        # finding states which population it counts beside the hygiene report.
        "not_enabled_recovered": [_name(n) for n in summary.not_enabled_recovered_usernames],
        # Administrative accounts first: they are the ones that make this an incident.
        "accounts": [_recovered_account_row(name, True, env_named) for name in admin]
        + [_recovered_account_row(name, False, env_named) for name in enabled_hits if name not in set(admin)],
        "username": admin[0] if admin else enabled_hits[0],
    }


def _enabled_population(workspace: str, domain: str) -> tuple[list[str], list[str]]:
    """``(enabled, admin_like)`` from the persisted password-compliance snapshot."""
    path = os.path.join(workspace, "domains", domain, "inventory", "password_compliance.json")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return [], []
    enabled: list[str] = []
    admin_like: list[str] = []
    for entry in data.get("entries") or () if isinstance(data, Mapping) else ():
        if not isinstance(entry, Mapping) or not entry.get("enabled", True):
            continue
        name = str(entry.get("samaccountname") or "").strip()
        if not name:
            continue
        enabled.append(name)
        if entry.get("is_admin_like"):
            admin_like.append(name)
    return enabled, admin_like


def refresh_recovered_password_finding(shell: Any, domain: str, recovered_accounts: Iterable[str]) -> bool:
    """Re-derive the finding when the recovery picture changed after the collection.

    Only refreshes a finding the collection already recorded or a domain whose
    enabled population is on record, so a domain the collection never read gets
    no invented denominator. Best-effort: never raises.
    """
    try:
        workspace = str(getattr(shell, "current_workspace_dir", "") or "")
        if not workspace or not domain:
            return False
        enabled, admin_like = _enabled_population(workspace, domain)
        details = recovered_password_finding_details(
            shell,
            domain,
            enabled_usernames=enabled,
            admin_like_usernames=admin_like,
            extra_recovered=recovered_accounts,
        )
        if details is None:
            return False
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            read_technical_finding_details,
            record_technical_finding,
        )

        previous = read_technical_finding_details(shell, domain, RECOVERED_PASSWORD_FINDING_KEY)
        if previous and all(previous.get(k) == v for k, v in details.items()):
            return False
        record_technical_finding(shell, domain, key=RECOVERED_PASSWORD_FINDING_KEY, details=details)
        print_info_debug(
            f"recovered-passwords: refreshed for {domain} "
            f"({details['enabled_recovered']} of {details['enabled_total']} enabled accounts)"
        )
        return True
    except Exception as exc:  # noqa: BLE001 - a refresh never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = [
    "RECOVERED_PASSWORD_FINDING_KEY",
    "client_recovered_accounts_from_store",
    "recovered_password_finding_details",
    "refresh_recovered_password_finding",
]
