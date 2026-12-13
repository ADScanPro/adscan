"""The enabled-account population a scan stamps, and how every surface reads it.

"How many accounts does this domain have" has one answer in ADscan: the
enabled-account population (live, enabled, not an inter-domain trust account,
not a managed service account), resolved by the engine's
``account_population.resolve_account_population`` from the predicate
``graph_queries.inventories.is_account_population_member``. The exposure KPIs,
the hygiene audit, the password compliance snapshot and the recovered-password
ratio all count it.

The scan stamps that count per domain into ``scan_summary.json`` under
``account_population`` (scan_summary 1.1), so a surface that runs without a
report step still reads the scan's own figure instead of counting a list
again. Before this the Enterprise platform printed the line count of
``enabled_users.txt``, the user INVENTORY, which keeps managed service accounts
on purpose, and read 10 beside the report's 9.

A workspace written before the stamp existed has no figure: the reader returns
nothing for it and the surface falls back to its inventory count, labelled as
such (:func:`resolve_domain_account_count`). It never guesses.

Stdlib only: the web backend imports this module.
"""

from __future__ import annotations

from typing import Any, Literal, Mapping, Optional

from adscan_core.reporting.time_to_compromise import load_scan_summary

__all__ = [
    "ACCOUNT_POPULATION_KEY",
    "AccountCountBasis",
    "account_population_entry",
    "read_stamped_account_population",
    "resolve_domain_account_count",
    "stamped_account_population",
]

#: Key under ``scan_summary.json`` holding ``{domain: {"accounts": int, ...}}``.
ACCOUNT_POPULATION_KEY = "account_population"

#: ``scan`` when the figure is the population the scan stamped, ``inventory``
#: when the workspace predates the stamp and the count is the inventory list.
AccountCountBasis = Literal["scan", "inventory"]


def _domain_key(domain: Any) -> str:
    return str(domain or "").strip().rstrip(".").lower()


def account_population_entry(*, accounts: int, managed_service_accounts: int) -> dict[str, int]:
    """One domain's stamped entry, the shape ``scan_summary.v1.json`` declares."""
    return {
        "accounts": max(0, int(accounts)),
        "managed_service_accounts_excluded": max(0, int(managed_service_accounts)),
    }


def stamped_account_population(summary: Optional[Mapping[str, Any]]) -> dict[str, int]:
    """``{domain (lower-cased): accounts}`` from a loaded ``scan_summary.json``.

    Pure. A record with no stamp, or a malformed entry, yields no figure for
    that domain, never a zero.
    """
    if not isinstance(summary, Mapping):
        return {}
    block = summary.get(ACCOUNT_POPULATION_KEY)
    if not isinstance(block, Mapping):
        return {}
    out: dict[str, int] = {}
    for domain, entry in block.items():
        if not isinstance(entry, Mapping):
            continue
        accounts = entry.get("accounts")
        if isinstance(accounts, bool) or not isinstance(accounts, int) or accounts < 0:
            continue
        key = _domain_key(domain)
        if key:
            out[key] = accounts
    return out


def read_stamped_account_population(workspace_dir: Any) -> dict[str, int]:
    """Read the stamped population from ``<workspace_dir>/scan_summary.json``."""
    return stamped_account_population(load_scan_summary(workspace_dir))


def resolve_domain_account_count(
    stamped: Mapping[str, int],
    domain: Any,
    inventory_count: int,
) -> tuple[int, AccountCountBasis]:
    """The account figure a surface shows for one domain, and where it came from.

    The scan's stamp when it carries the domain, otherwise the inventory count
    the caller already holds, marked ``inventory`` so the surface can say so.
    """
    stamped_value = stamped.get(_domain_key(domain))
    if stamped_value is not None:
        return int(stamped_value), "scan"
    return max(0, int(inventory_count or 0)), "inventory"
