"""Count what the Kaonashi tier did: whether it ran, and how many passwords it recovered.

The crack ladder runs the Kaonashi14M delta as its own tier after the audit base
(``cracking_wordlist_policy.KAONASHI_TIER_NAME``). The founder wants to know, after
real audits, whether that list earns its place, so every crack lane reports here
what it saw and the numbers are written to the domain's ``cracking_coverage``
block (``corpus_tiers``) through the one coverage writer:

* ``ran``: the tier executed (a tier that ran and found nothing is a fact the
  report may state; one that never ran is not);
* ``recovered``: how many accounts it recovered FIRST (a later pass never counts
  an account an earlier one already credited).

Counts only: no account, no password. The per-account credit lives in
``domains_data`` (workspace state) so a repeated drain or a second crack never
counts an account twice, the same discipline as the context attribution.

Best-effort: attribution never fails a crack.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: Where the credited accounts are kept, inside ``domains_data[domain]``.
DOMAINS_DATA_KEY = "kaonashi_crack_credit"


def record_kaonashi_tier_attribution(
    shell: Any,
    domain: str,
    *,
    tier_by_account: Mapping[str, str] | None = None,
    ran_tiers: Iterable[str] = (),
) -> dict[str, Any]:
    """Credit Kaonashi-tier recoveries and record whether the tier ran.

    Args:
        shell: The session shell (``domains_data``).
        domain: The domain the hashes belong to.
        tier_by_account: ``{account: tier name or method label}`` for every
            account the crack recovered.
        ran_tiers: The tier names or method labels of every stage that ran.

    Returns:
        ``{"ran": bool, "recovered": n}`` after this call (``{}`` when the tier
        neither ran nor recovered anything, in which case nothing is written).
    """
    if not domain:
        return {}
    try:
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            is_kaonashi_tier,
        )

        ran = any(is_kaonashi_tier(label) for label in (ran_tiers or ()))
        domain_data = (getattr(shell, "domains_data", None) or {}).setdefault(domain, {})
        credited: dict[str, bool] = dict(domain_data.get(DOMAINS_DATA_KEY) or {})
        added = 0
        for account, tier in (tier_by_account or {}).items():
            key = str(account or "").strip().lower()
            if not key or key in credited or not is_kaonashi_tier(tier):
                continue
            credited[key] = True
            added += 1
        if not ran and not added:
            return {}
        domain_data[DOMAINS_DATA_KEY] = credited
        result = {"ran": True, "recovered": len(credited)}
        print_info_debug(
            f"kaonashi-tier: domain={domain} ran={ran} "
            f"credited_now={added} recovered_total={len(credited)}"
        )
        from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
            record_cracking_coverage_for_domain,
        )

        record_cracking_coverage_for_domain(shell, domain, corpus_tiers={"kaonashi": result})
        return result
    except Exception as exc:  # noqa: BLE001 - attribution never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


__all__ = ["DOMAINS_DATA_KEY", "record_kaonashi_tier_attribution"]
