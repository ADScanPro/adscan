"""Privilege SPRAWL: how many accounts already ARE Tier 0, and whether that leads.

One derivation for the report, the LITE report and the web CTEM (the web used to
carry an arithmetic mirror; it now calls this). The band comes from the
privileged-population model (``privilege_population_model``, spec
``2026-12-08-tier-policy-and-privilege-concentration-ssot``). Dependency-light.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from adscan_core.reporting.privilege_population_model import concentration
from adscan_core.reporting.privilege_tier_labels import tier1_remainder_sentence

#: The concentration bands at which privilege sprawl outranks path exposure as the
#: headline. The band comes from the one privileged-population model
#: (``adscan_core.reporting.privilege_population_model``, spec
#: ``2026-12-08-tier-policy-and-privilege-concentration-ssot``): where Tier 0 is
#: high or critical for the domain's size, "does the tier separation hold" has
#: stopped being a meaningful question, so the sprawl figure leads.
_SPRAWL_LEADS_BANDS: frozenset[str] = frozenset({"high", "critical"})


def derive_tier0_population_stat(
    *,
    tier0: int,
    domain_user_count: int,
    tier0_direct: int | None = None,
    tier1: int | None = None,
    tier1_accounts: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Derive the Tier 0 PRIVILEGE SPRAWL figure — how many accounts already ARE Tier 0.

    The companion to :func:`derive_ordinary_breaker_stat`, and the reason that
    function is honest. The two answer different questions and a domain needs
    both:

    * Sprawl (here): *do you have tiering at all?* How many accounts hold the
      control plane by membership, needing no attack path because they are
      already the destination.
    * Path exposure (there): *does your tiering hold?* How many ordinary
      accounts reach the control plane through a route ADscan found.

    **Why they cannot be one number.** Excluding the already-privileged accounts
    from the path metric is only defensible while their count is reported
    beside it — otherwise the exclusion does not clean the figure, it hides the
    population. A domain of a hundred where forty are Domain Admins might show
    little path exposure and still be catastrophically compromised: forty people
    do not need a route to the destination when they are the destination. And in
    a directory where every account sits in a Tier-0 escalation group — Account
    Operators is the real-world case, a legacy group Microsoft documents as one
    that should stay empty and almost nobody empties — the path metric has no
    denominator at all and would otherwise print "0 of 0" against the most
    severe finding available.

    A single blended figure was considered and rejected: (already privileged +
    reached by a path) over the population is one number and is honest about
    magnitude, but it makes a directory whose fix is one certificate template
    read identically to one whose fix is an eighteen-month identity-governance
    programme. The two carry different remediation owners and different time
    horizons, so collapsing them yields a figure a CISO cannot assign to
    anybody.

    **Precedence.** ``leads`` is the rule: when sprawl is pathological it is the
    headline and path exposure is the indented second line, because asking
    whether a separation holds is moot where there is no separation. It is
    pathological when the privileged-population model grades the Tier 0 count
    high or critical for the domain's size (:data:`_SPRAWL_LEADS_BANDS`), or
    unconditionally when the ordinary population is empty (there is nothing left
    for the path metric to measure).

    **One trigger, two headlines — and deliberately not two thresholds.** Forty
    Domain Admins and forty Print Operators are both bad and not identically
    bad: the first forty already hold domain control, the second forty are one
    known technique away (Print Operators can load a driver on a domain
    controller, which is SYSTEM). ADscan's prioritisation rule is that
    directness, not tier, drives weight — so the two get DIFFERENT wording, via
    ``dominant_kind``. They do not get different precedence thresholds, because
    precedence answers one narrow question: is the path-exposure figure still
    meaningful? It is moot for the same reason in both cases. Every one of those
    accounts is already inside the containment boundary, so measuring whether
    they can *reach* it measures nothing — a Print Operator does not need the
    route ADscan enumerates, it has a shorter one the graph never draws.

    Args:
        tier0: Enabled accounts that ARE Tier 0, by group membership.
        domain_user_count: The enabled user population.
        tier0_direct: How many of ``tier0`` hold Tier 0 DIRECTLY (Domain Admins,
            Enterprise Admins, BUILTIN\\Administrators, RID 500). The remainder
            are escalation-capable (Account/Print/Server/Backup Operators,
            DnsAdmins, …). ``None`` leaves the split unknown and the wording
            falls back to the neutral form.
        tier1: Enabled accounts graded Tier 1 (server or application
            administration) by the stamped tier SSOT. They are administrative,
            so they are not part of the ORDINARY population either: "ordinary"
            is the Tier 2 population everywhere in the product (the exposure
            KPI's ``tier2_exposure`` counts the same people). ``None`` keeps
            the older two-way split, for an artifact without the Tier 1 count.
        tier1_accounts: The Tier 1 accounts by name, so ``tier1_sentence``
            names who the remainder is
            (``privilege_tier_labels.tier1_remainder_sentence``).

    Returns:
        A flat dict every surface renders directly: ``tier0_count``,
        ``tier0_direct`` / ``tier0_escalation_capable``, ``tier1_count``,
        ``dominant_kind``, ``ordinary_count`` (the Tier 2 population that can
        be exposed), ``pct``, ``leads``, ``degenerate`` (no ordinary population
        at all) and ``available``.
    """
    count = max(0, int(tier0))
    total = max(0, int(domain_user_count))
    direct = min(count, max(0, int(tier0_direct))) if tier0_direct is not None else None
    escalation = (count - direct) if direct is not None else None
    tier1_count = (
        min(max(0, total - count), max(0, int(tier1))) if tier1 is not None else 0
    )
    ordinary = max(0, total - count - tier1_count)
    _tier1_names = sorted(
        {str(n).strip().lower() for n in (tier1_accounts or ()) if str(n or "").strip()}
    )
    pct = round(count / total * 100.0, 1) if total > 0 else 0.0
    degenerate = total > 0 and ordinary == 0
    verdict = concentration(count, "tier0", total, ordinary=ordinary if total > 0 else None)
    leads = bool(
        total > 0 and count > 0 and (degenerate or verdict.band in _SPRAWL_LEADS_BANDS)
    )
    if direct is None:
        dominant = "unknown"
    elif direct >= (escalation or 0):
        dominant = "direct"
    else:
        dominant = "escalation_capable"
    return {
        "tier0_count": count,
        "tier0_direct": direct,
        "tier0_escalation_capable": escalation,
        "tier1_count": tier1_count,
        "tier1_accounts": _tier1_names,
        "tier1_sentence": tier1_remainder_sentence(tier1_count, _tier1_names),
        "dominant_kind": dominant,
        "ordinary_count": ordinary,
        "domain_user_count": total,
        "pct": pct,
        "leads": leads,
        "degenerate": degenerate,
        "available": total > 0 and count > 0,
        "concentration": verdict.as_dict(),
    }


__all__ = ("derive_tier0_population_stat",)
