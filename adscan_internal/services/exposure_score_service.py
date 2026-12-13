"""AD Exposure Score — the single, defensible headline metric.

Computes a 0–100% **AD Exposure Score** quantifying how exposed an Active
Directory is to **full domain compromise (Tier 0 / Domain Admin) starting from
a low-privilege foothold**, plus a **Proven Exposure** sub-number (the "we
actually demonstrated it" figure) and a per-compromise-class breakdown for
explainability.

This is the *single source of truth* (spec
``docs/specs/exposure-score-spec.md``): the CLI report, the
``technical_report.json`` export, and (later) ``adscan_web`` all consume
:func:`compute_exposure_score` — the logic is NEVER re-implemented downstream.

It is a **scoring/aggregation layer over already-computed data** — it does NOT
recompute attack paths. The caller passes the attack-path summaries already
produced by
``attack_graph_service.get_attack_path_summaries(scope=…, target="highvalue",
target_mode="tier0")``; this module only weights and aggregates them.

Model (v2) — union of per-path (evidence × exploitability):

    w(p)              = proof_base(status) × exploitability(p)
    exploitability(p) = Π_step  P(a capable attacker executes that step)
                      = Π_step  effort_to_rate(compromise_effort(relation))
    exposure          = 1 - Π_p (1 - w(p))     over all included S→Tier-0 paths

Two orthogonal axes, never collapsed into one flat per-status weight:

* ``proof_base(status)`` — how much WE demonstrated (the evidence axis).
  ``success`` / ``exploited`` / ``domain_compromised`` OVERRIDE to 1.0 (proof
  beats the technique prior — a cracked Kerberoast is 100%, not 30%).
  ``attempted`` is a NEGATIVE observation (below the theoretical prior — we tried
  and it did not land). ``blocked`` gated on the ``dangerous_destructive`` marker
  shares the theoretical base: a safety abstention is a CONFIRMED-precondition
  avenue we withheld (e.g. Zerologon whose all-zero bypass we PROVED over the
  wire, stopping before the destructive reset), NOT "unknown".
* ``exploitability(p)`` — how executable the TECHNIQUE(s) are for a real
  attacker, as the PER-STEP PRODUCT over the path's relations. A 1-hop Kerberoast
  (crack required) is harder than a 3-hop GenericAll chain (deterministic) — hop
  COUNT is not difficulty. The product naturally encodes length (more hops →
  lower weight, each weighted by its real difficulty), which REPLACES the old
  crude ``ease_weight(hops)``. It sources ``compromise_effort`` already authored
  per technique in ``attack_step_catalog`` (the SSOT), so it never drifts.

Properties (acceptance criteria, see spec §5):

* ``0%`` iff there is no supported path (proven or theoretical) from the
  low-priv start set to any Tier-0 target (empty product → ``1 - 1 = 0``).
* A single PROVEN path → ``w = 1`` → ``100%`` (honest AEV: demonstrated).
* Theoretical-only paths saturate below 100%; multiplicity adds but saturates.
* ``Proven Exposure ≤ Total Exposure`` always; theoretical is never counted as
  proven.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from adscan_core.reporting.compromise_verdict import (
    OPERATOR_AWAITING_WAIT_KEY,
    OPERATOR_DECISION_ROUTES_KEY,
    OUTSIDE_SCOPE_DOMAINS_KEY,
    OUTSIDE_SCOPE_OBJECTS_KEY,
    OUTSIDE_SCOPE_UNCONFIRMED_KEY,
    ROUTE_CAUSES_KEY,
    operator_awaiting_wait_seconds,
    operator_decision_route_counts,
    outside_scope_domains_of,
    outside_scope_objects_of,
    unconfirmed_scope_objects_of,
    unproven_route_causes,
)
from adscan_core.severity_model.exploitability import (
    EFFORT_TO_EXPLOITABILITY as _EFFORT_TO_EXPLOITABILITY,
    RELATION_EXPLOITABILITY as _RELATION_EXPLOITABILITY,
)
from adscan_core.reporting.engagement_scope import (
    BEYOND_SCOPE_KPI_KEY,
    aggregate_beyond_scope_reach,
)
from adscan_core.reporting.unauthenticated_reach import (
    REACHED_VIA_NULL_SESSION,
    is_unauthenticated_entry_label,
    reached_via_from_entry_label,
)
from adscan_internal.services.attack_step_support_registry import (
    classify_relation_support,
)
from adscan_internal.services.client_exposure_figures import (  # noqa: F401 - re-exported SSOT names
    _COMPROMISE_CLASS_TO_REPORT_TIER,
    _OUTCOME_CLASS_TO_REPORT_TIER,
    aggregate_blast_radius,
    aggregate_tier0_population,
    count_report_tiers,
    derive_posture_path_inputs,
    report_tier_for_class,
    report_tier_for_record,
)
from adscan_internal.services.compromise_class import (
    is_proven_unauthenticated_domain_breaker,
)
from adscan_internal.services.destructive_action_policy import (
    path_is_safety_abstention,
)
from adscan_internal.services.path_state import (
    _PROVEN_STATUSES,
    NO_EXPOSURE_STATUSES,
    PathState,
    carries_client_exposure,
)

# --------------------------------------------------------------------------- #
# Tunables — the weights/shape are the only thing to tune; the union form and
# the acceptance properties above must NOT change.
# --------------------------------------------------------------------------- #

#: EVIDENCE axis — ``proof_base(status)``: how much WE demonstrated, INDEPENDENT
#: of how hard the technique is (that is the exploitability axis below). The final
#: per-path weight is ``proof_base × exploitability`` (except proven statuses,
#: which override to 1.0). ``None`` => exclude the path entirely. Covers BOTH the
#: edge-status vocabulary (theoretical/attempted/success/blocked/…) and the
#: executed PathState vocabulary (domain_compromised/foothold_obtained/…).
_PROOF_WEIGHT: dict[str, float | None] = {
    # Proven domain compromise — we demonstrably reached the Tier-0 target. This
    # OVERRIDES exploitability to 1.0 (proof beats the technique prior: a cracked
    # Kerberoast is 100%, not 30%).
    "success": 1.0,
    "exploited": 1.0,
    "domain_compromised": 1.0,
    # Partially validated — a chain with a DEMONSTRATED (success) segment that did
    # not execute end-to-end. Above theoretical (a segment is validated, not merely
    # theorized). Deliberately NOT in ``_PROVEN_STATUSES`` — not a full compromise,
    # so it never inflates the strict Proven-Exposure headline.
    "partial": 0.9,
    # Executed and on the way — reality demonstrated but not full domain yet.
    "foothold_obtained": 0.85,
    "post_ex_in_progress": 0.85,
    # Supported but never executed — LDAP-derived theoretical path. The technique
    # prior (exploitability) IS our estimate here; this base only discounts for
    # "not demonstrated".
    "theoretical": 0.8,
    "discovered": 0.8,
    # ``blocked`` = an avenue ADscan chose NOT to run — NOT "tried and failed".
    # It carries NO negative signal, so it is theoretical-tier (a supported,
    # un-executed avenue), NOT attempted-tier. The safety-abstention destructive
    # case (``dangerous_destructive`` marker) is elevated ABOVE theoretical in
    # ``_proof_base`` — for those (e.g. Zerologon) we CONFIRMED the exploit over
    # the wire and withheld only the detonation.
    "blocked": 0.8,
    # Attempted but did NOT land (tried against the real DC, no compromise). A
    # NEGATIVE observation — below the theoretical prior, because a confirmed
    # non-result is weaker exposure than an untried structural edge. Still nonzero:
    # an attacker with more resources (bigger wordlist / GPU / time) might succeed.
    "attempted": 0.4,
    "failed": 0.4,
    "error": 0.4,
    "post_ex_failed": 0.4,
    # No client exposure at all → excluded from the score entirely:
    # ``closed_by_configuration`` (an avenue the environment's own configuration
    # closed, observed with certainty — a POSITIVE fact) and ``unsupported`` /
    # ``unavailable`` (an ADscan data gap, no reachable surface). Unpacked from
    # the shared vocabulary so the exposure score and the remediation rankings
    # exclude exactly the same paths — one definition, not two tables.
    **{status: None for status in NO_EXPOSURE_STATUSES},
}

#: Evidence base for a safety-abstention destructive avenue (``blocked`` +
#: ``dangerous_destructive``). ABOVE ``theoretical`` (0.8) because for these
#: (Zerologon/NoPac/PrintNightmare, FCP-on-computer) the precondition is
#: CONFIRMED — e.g. Zerologon's all-zero bypass succeeded over the wire and we
#: withheld only the destructive reset — which is stronger evidence than an
#: LDAP-derived theoretical edge. Below a full proven compromise (kept out of
#: ``_PROVEN_STATUSES``: we did not complete the destructive action).
_CONFIRMED_DESTRUCTIVE_BASE: float = 0.9

# The exploitability tables moved to the dependency-light SSOT shared with the
# per-instance severity model; imported under their historical private names so
# every reference below is unchanged (import at the top of this module).


# ``_PROVEN_STATUSES`` (statuses that count as PROVEN domain compromise for the
# Proven Exposure number) is now owned by the lean leaf ``path_state`` and
# imported at the top of this module — so it is re-exported here unchanged for
# full backward compat (every ``exposure_score_service._PROVEN_STATUSES``
# reference, including the documented SSOT name, keeps working). Do NOT
# re-declare the value here; the import above IS the re-export.

#: Compromise classes that constitute reaching domain compromise (Tier-0). A
#: path whose terminal is one of these counts toward exposure; enabler/pivot
#: terminals do not (they are not domain compromise on their own).
_TIER0_COMPROMISE_CLASSES: frozenset[str] = frozenset(
    {"domain_breaker", "tier0_control", "tier0_foothold"}
)

# The report-tier split (``report_tier_for_class`` / ``report_tier_for_record``
# / ``count_report_tiers``) and the posture-score path inputs
# (``derive_posture_path_inputs``) live in the dependency-light shared module
# ``client_exposure_figures`` so the web CTEM backend can call the SAME functions
# the PRO and LITE reports call (it cannot import this module's closure). They
# are re-exported from the import at the top of this module, so every existing
# ``exposure_score_service.<name>`` reference keeps working unchanged.


def _coerce_tier_breakdown(
    breakdown: Mapping[str, Any] | None,
) -> tuple[int, int, int] | None:
    """Return ``(tier0, tier1, tier2)`` from a stamped breakdown, or ``None``.

    ``None`` when the block is absent or malformed, which the caller treats as
    "no Tier split available" rather than as three zeros — a zeroed split reads
    as "nobody is privileged", which is a claim, not a missing value.
    """
    if not isinstance(breakdown, Mapping):
        return None
    values: list[int] = []
    for bucket in ("tier0", "tier1", "tier2"):
        try:
            values.append(max(0, int(breakdown.get(bucket, 0) or 0)))
        except (TypeError, ValueError):
            return None
    return values[0], values[1], values[2]


@dataclass(frozen=True)
class DomainUserReach:
    """How much of the domain's user population a compromise class reaches.

    The blast-radius figure in human terms. "25 of 31 paths" is an inventory
    count; "10 of 10 domain users hold a path to full domain compromise" is the
    same evidence in the unit a CISO budgets in, and it is the sentence the
    paid report leads with.

    Attributes:
        affected: Distinct domain users holding at least one path of the
            requested class.
        total: The domain's enabled user population (the denominator).
        all_users: Every enabled account in the population is affected — a
            measured fact about the resolved set, not an assumption drawn from
            the scope being a broad group.
        available: There was a KPI block to read. ``False`` means the artifact
            predates the KPI engine and the caller should say nothing at all
            rather than render a zero it cannot stand behind.
        ordinary_affected: The subset of :attr:`affected` that is NOT already
            Tier 0. This is the finding. A Tier 0 account "reaching" full domain
            compromise is the directory's own hierarchy restated — the built-in
            Administrator can take over the domain because it IS the domain —
            so counting it inflates the headline toward 100% by construction
            and costs the figure its credibility when it genuinely is high.
        ordinary_total: The enabled NON-Tier-0 population, the denominator that
            pairs with :attr:`ordinary_affected`. Numerator and denominator are
            drawn from the same population, so 100% means every ordinary
            account and the metric has no hidden ceiling.
        tier0_affected: The already-privileged accounts among :attr:`affected`,
            kept as context rather than dropped: a reader is owed the whole
            number as well as the part of it that is a finding.
        ordinary_available: The Tier split reconciled with :attr:`affected`, so
            the ordinary figures can be stood behind. ``False`` means fall back
            to the plain reach framing rather than print a split that does not
            add up.
    """

    affected: int = 0
    total: int = 0
    all_users: bool = False
    available: bool = False
    ordinary_affected: int = 0
    ordinary_total: int = 0
    tier0_affected: int = 0
    ordinary_available: bool = False
    #: Ordinary accounts among :attr:`ordinary_affected` whose route ADscan
    #: executed end to end (never a route proven only in part). ``None`` when
    #: it cannot be stated, for example on a scan that predates the count.
    ordinary_validated: int | None = None

    @property
    def pct(self) -> float:
        """Share of the domain population, saturating at 100."""
        if self.total > 0:
            return min(100.0, round(self.affected / self.total * 100.0, 1))
        return 100.0 if self.all_users else 0.0

    @property
    def ordinary_pct(self) -> float:
        """Share of the NON-Tier-0 population, saturating at 100."""
        if self.ordinary_total > 0:
            return min(
                100.0, round(self.ordinary_affected / self.ordinary_total * 100.0, 1)
            )
        return 0.0

    @property
    def is_every_account(self) -> bool:
        """True when every account in the domain is affected."""
        return bool(self.all_users or (self.total > 0 and self.affected >= self.total))


def derive_domain_user_reach(
    domains: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    compromise_classes: Sequence[str] = ("domain_breaker",),
) -> DomainUserReach:
    """Return the user-population reach of ``compromise_classes`` across domains.

    Reads the engine-stamped ``exposure_kpis`` ``user_axis`` block VERBATIM —
    the single source of truth written by :func:`compute_exposure_kpis`. Never
    recomputed from paths here: a second derivation is how the free and paid
    tiers end up quoting different numbers off one scan.

    Per-domain the requested classes are unioned (capped at that domain's own
    population), then summed across domains, which is sound because the counts
    are domain-disjoint. The engine already resolved whether the affected set
    covers the whole population, so no saturation happens here — re-applying it
    would restore the over-claim the engine derivation exists to prevent.

    The Tier-0-excluded figures ride along (``ordinary_*``), derived through the
    shared :func:`~adscan_internal.services.compromise_class.derive_ordinary_breaker_stat`
    so the free report, the paid report and the platform answer "how many of
    your people are exposed" with one number.

    Args:
        domains: Either the ``technical_report["domains"]`` mapping or an
            iterable of per-domain dicts, each optionally carrying an
            ``exposure_kpis`` block.
        compromise_classes: Which classes to union. Defaults to the headline
            one, ``domain_breaker`` (full domain compromise).

    Returns:
        A :class:`DomainUserReach`. ``available`` is False when no domain
        carried a KPI block.
    """
    entries = list(domains.values()) if isinstance(domains, Mapping) else list(domains)

    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        derive_ordinary_breaker_stat,
    )

    affected = 0
    total = 0
    any_all_users = False
    available = False
    ordinary_affected = 0
    ordinary_total = 0
    tier0_affected = 0
    ordinary_available = False
    ordinary_validated: int | None = 0

    from adscan_internal.services.client_exposure_figures import (  # noqa: PLC0415
        domain_validated_accounts,
    )

    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        kpis = entry.get("exposure_kpis")
        if not isinstance(kpis, Mapping):
            continue
        available = True
        domain_users = max(0, int(kpis.get("domain_user_count", 0) or 0))
        total += domain_users
        user_axis = kpis.get("user_axis")
        if not isinstance(user_axis, Mapping):
            continue
        domain_affected = 0
        domain_all_users = False
        domain_breakdown: Mapping[str, Any] | None = None
        for class_name in compromise_classes:
            bucket = user_axis.get(class_name)
            if not isinstance(bucket, Mapping):
                continue
            any_bucket = bucket.get("any")
            if not isinstance(any_bucket, Mapping):
                continue
            class_count = max(0, int(any_bucket.get("count", 0) or 0))
            if class_count >= domain_affected:
                domain_affected = class_count
                candidate = any_bucket.get("tier_breakdown")
                domain_breakdown = candidate if isinstance(candidate, Mapping) else None
            domain_all_users = domain_all_users or bool(any_bucket.get("all_users"))
        # k-independent fallback: under the control-mega-hub SAMPLED coverage the
        # user_axis collapses to 0 (materialization is capped) even on a
        # compromised domain, so the "X of N users" figure would read 0. The
        # engine-stamped ``tier2_exposure`` ratio is a reverse-reachability set
        # cardinality that survives the fallback, and it is ALREADY the ordinary
        # (enabled, non-Tier-0, real-user) split — so when user_axis produced
        # nothing, use it directly for this domain and skip the tier_breakdown
        # reconciliation (there is no per-status breakdown to reconcile). Healthy
        # domains never enter this branch (user_axis > 0), so they are unchanged.
        if domain_affected == 0:
            tier2 = kpis.get("tier2_exposure")
            if isinstance(tier2, Mapping):
                t2_with = max(0, int(tier2.get("with_path", 0) or 0))
                t2_total = max(0, int(tier2.get("total", 0) or 0))
                if t2_with > 0 and t2_total > 0:
                    affected += t2_with
                    ordinary_affected += t2_with
                    ordinary_total += t2_total
                    ordinary_available = True
                    # Sampled fallback: no per-account route set to count from.
                    ordinary_validated = None
                    continue

        affected += domain_affected
        any_all_users = any_all_users or domain_all_users

        # The Tier split may only be shown when it reconciles with the count it
        # splits — the same gate the paid report and the platform apply, so all
        # three fall back together rather than one of them printing a breakdown
        # that does not add up.
        tiers = _coerce_tier_breakdown(domain_breakdown)
        if tiers is None or sum(tiers) != domain_affected or domain_affected <= 0:
            continue
        # This DomainUserReach.ordinary_total IS the denominator the LITE report's
        # headline renders ("N of M ordinary accounts", build_verdict_reach /
        # build_exposure_figure read ``reach.ordinary_total``). It MUST therefore
        # exclude the FULL Tier-0-by-membership POPULATION — not merely the Tier-0
        # accounts that happen to hold an outbound path — exactly as the PRO PDF
        # (html_pdf_generator ``_agg_blast_radius``) and the web KPI
        # (exposure_kpis_view) do, or the free and paid tiers quote different
        # denominators off one scan (the 1142-vs-1141 concordance bug). Read the
        # engine-stamped ``population_tier_breakdown.tier0`` and pass it as
        # ``population_tier0`` so a Tier-0 SINK (e.g. the RID-500 Administrator,
        # present in the population but absent from the affected set) is dropped
        # from the ordinary denominator. ``derive_ordinary_breaker_stat`` floors
        # it at ``max(affected_tier0, population_tier0)``, so a smaller/absent
        # population figure never regresses the previous behaviour.
        _ptb = kpis.get("population_tier_breakdown")
        population_tier0 = (
            max(0, int(_ptb.get("tier0", 0) or 0))
            if isinstance(_ptb, Mapping)
            else None
        )
        # Tier 1 is administrative too: "ordinary" is the Tier 2 population,
        # the one ``tier2_exposure`` and the remediation reach count.
        population_tier1 = (
            max(0, int(_ptb.get("tier1", 0) or 0))
            if isinstance(_ptb, Mapping)
            else None
        )
        stat = derive_ordinary_breaker_stat(
            tier0=tiers[0],
            tier1=tiers[1],
            tier2=tiers[2],
            domain_user_count=domain_users,
            population_tier0=population_tier0,
            population_tier1=population_tier1,
        )
        ordinary_affected += int(stat["ordinary_with_breaker"])
        ordinary_total += int(stat["ordinary_total"])
        if ordinary_validated is not None and int(stat["ordinary_with_breaker"]) > 0:
            domain_validated = domain_validated_accounts(kpis, tuple(compromise_classes))
            ordinary_validated = (
                None
                if domain_validated is None
                else ordinary_validated
                + min(domain_validated, int(stat["ordinary_with_breaker"]))
            )
        tier0_affected += int(stat["tier0_with_breaker"])
        ordinary_available = True

    return DomainUserReach(
        affected=affected,
        total=total,
        all_users=any_all_users,
        available=available,
        ordinary_affected=ordinary_affected,
        ordinary_total=ordinary_total,
        tier0_affected=tier0_affected,
        ordinary_available=ordinary_available and ordinary_total > 0,
        ordinary_validated=ordinary_validated if ordinary_available else None,
    )


# ``aggregate_tier0_population`` moved to ``client_exposure_figures`` (re-exported
# from the import at the top of this module) so the web CTEM computes the SAME
# privilege-sprawl figure through the SAME function.


# --------------------------------------------------------------------------- #
# Exposure KPIs - path-axis + user-axis (blast-radius) aggregation
# --------------------------------------------------------------------------- #

#: Compromise classes the KPI engine tracks, in the canonical report order. Any
#: path whose class is outside this set contributes to NO axis (it is neither a
#: tracked terminal nor an enabler tier here).
_KPI_COMPROMISE_CLASSES: tuple[str, ...] = (
    "domain_breaker",
    "tier0_control",
    "tier0_foothold",
    "privileged_escalator",
    "compromise_enabler",
)

#: ``exposure_kpis`` keys stating where the per-class account figures come from.
#: ``object_reach``: each account's Compromise Reach over the graph (layer 1,
#: ``services/object_reach``) united with the accounts the listed routes name.
#: Absent on a block computed from the listed routes alone (older scans).
REACH_BASIS_KEY = "account_reach_basis"
REACH_BASIS_OBJECT_REACH = "object_reach"
#: Classes whose account figure layer 1 extends (the Tier 0 classes). A stepping
#: stone keeps the accounts its listed routes name.
_LAYER1_ACCOUNT_CLASSES: frozenset[str] = frozenset(
    {"domain_breaker", "tier0_control", "tier0_foothold", "privileged_escalator"}
)
#: Per class: the accounts layer 1 counts that no listed route shows (the
#: completeness gap a surface declares), capped list plus exact count.
REACH_COMPLETENESS_KEY = "reach_completeness"
#: Per reach class, the accounts of the route-start population (person-set
#: password, not Tier 0) whose BEST reach is that class, plus ``none`` for the
#: rest of that population: the per-scan figure the history reads
#: (``assessment_progress.build_reach_series``). Every account counted once.
REACH_BY_CLASS_KEY = "reach_by_class"
_REACH_LADDER: tuple[str, ...] = (
    "domain_breaker",
    "tier0_control",
    "tier0_foothold",
    "privileged_escalator",
    "compromise_enabler",
)

#: ``affected_users_source`` markers that mean the user set is a BROAD-GROUP
#: all-users expansion (Domain Users / Authenticated Users / Everyone -> every
#: domain user), as emitted by ``_classify_broad_group_scope`` /
#: ``fallback_domain_users_source`` in ``attack_graph_service``. When any
#: contributing path carries one of these, the (class, status) user count is the
#: WHOLE domain (``all_users=True``, ``pct_of_domain`` saturates at 100).
_BROAD_GROUP_USER_SOURCES: frozenset[str] = frozenset(
    {"enabled_users", "users", "snapshot"}
)

#: Cap on the per-class ``affected_accounts`` drill-down list serialized into
#: ``technical_report.json``. The aggregate ``count`` is always exact; the
#: explicit account list is bounded so a 100k-user domain does not bloat the
#: artifact. When the deduped set exceeds this, the list is truncated (sorted,
#: stable prefix) and ``affected_accounts_truncated`` is set so consumers know
#: to fall back to ``count`` for the full magnitude.
_MAX_AFFECTED_ACCOUNTS: int = 500

#: The fine Privilege-Tier values the per-account drill-down map may carry — the
#: engine SSOT ``PrivilegeTier`` ``.value`` strings (the two Tier-0 sub-tiers
#: kept distinct so the badge can render directness). Any other value is dropped
#: defensively; an account absent from the map falls back to Tier 2 (no badge),
#: which is the artifact's Tier-2 convention.
_AFFECTED_FINE_TIER_VALUES: frozenset[str] = frozenset(
    {"tier0_direct", "tier0_escalation_capable", "tier1", "tier2"}
)

#: Fold of a FINE Privilege-Tier value onto its coarse blast-radius bucket.
#: Mirrors ``attack_graph_service._coarse_tier_bucket``, which produced both the
#: map and the breakdown in the first place, so a breakdown re-derived here from
#: a filtered map is the one the producer would have written.
_COARSE_TIER_BUCKET: dict[str, str] = {
    "tier0_direct": "tier0",
    "tier0_escalation_capable": "tier0",
    "tier1": "tier1",
    "tier2": "tier2",
}


def _serialize_affected_accounts(users: set[str]) -> tuple[list[str], bool]:
    """Return ``(sorted_capped_account_list, truncated)`` for the drill-down.

    The set holds normalized (realm-stripped, lower-cased) sAMAccountNames — the
    stable identifier the web resolves to a ``/assets`` user. Sorted for a
    deterministic artifact; capped at :data:`_MAX_AFFECTED_ACCOUNTS`.
    """
    ordered = sorted(users)
    if len(ordered) > _MAX_AFFECTED_ACCOUNTS:
        return ordered[:_MAX_AFFECTED_ACCOUNTS], True
    return ordered, False


def _serialize_affected_accounts_detail(
    accounts: list[str],
    tier_map: Mapping[str, str],
) -> list[dict[str, str]]:
    """Pair each (already sorted + capped) account with its fine Privilege Tier.

    ``accounts`` is the output of :func:`_serialize_affected_accounts` (sorted,
    deduped, capped), so the detail list aligns 1:1 with ``affected_accounts``
    and inherits the same cap. The tier comes verbatim from ``tier_map`` (the
    engine SSOT classification that produced ``tier_breakdown``); an account the
    map does not cover defaults to ``"tier2"`` (the no-badge Standard convention),
    so the per-account tiers always fold back onto ``tier_breakdown``.
    """
    return [
        {"sam": account, "tier": tier_map.get(account, "tier2")} for account in accounts
    ]


def _coarse_breakdown_for_population(
    population_tier_breakdown: Mapping[str, Any] | None,
    accounts: set[str],
    tier_map: Mapping[str, str],
) -> dict[str, int]:
    """Return a coarse ``{tier0,tier1,tier2}`` split reconciled to ``accounts``.

    Used ONLY for the maximum-exposure saturation of a proven no-credential
    domain breaker, whose affected set IS the whole enabled population. The split
    MUST sum to ``len(accounts)`` or the PRO blast-radius gate (sum == count)
    suppresses it. Prefers the authoritative population tier breakdown (the
    denominator's own split) when it reconciles; otherwise derives the split from
    the per-account fine-tier map (defaulting an ungraded account to ``tier2``),
    which reconciles to ``len(accounts)`` by construction.
    """
    target = len(accounts)
    if isinstance(population_tier_breakdown, Mapping):
        coarse = {
            "tier0": max(0, int(population_tier_breakdown.get("tier0", 0) or 0)),
            "tier1": max(0, int(population_tier_breakdown.get("tier1", 0) or 0)),
            "tier2": max(0, int(population_tier_breakdown.get("tier2", 0) or 0)),
        }
        if coarse["tier0"] + coarse["tier1"] + coarse["tier2"] == target:
            return coarse
    derived = {"tier0": 0, "tier1": 0, "tier2": 0}
    for account in accounts:
        derived[_COARSE_TIER_BUCKET.get(tier_map.get(account, "tier2"), "tier2")] += 1
    return derived


#: Canonical reconciliation of any sidecar ``path_state`` value (which may use
#: the legacy ``execution_failed`` token) onto the canonical :class:`PathState`
#: vocabulary used as KPI status keys.
_SIDECAR_STATE_TO_PATH_STATE: dict[str, str] = {
    "execution_failed": PathState.POST_EX_FAILED.value,
}


def _normalize_user(value: Any) -> str:
    """Return a case-folded, realm-stripped user key for cross-path dedupe.

    A principal can appear on two contributing paths as both its UPN
    (``jorah.mormont@essos.local``) and its sAMAccountName
    (``jorah.mormont``). Without canonicalisation those two spellings are
    distinct set members and the SAME user is counted twice, inflating the
    user-axis numerator (observed on Essos-Demo: 6 distinct humans reported as
    10). Strip the ``@realm`` suffix so both spellings collapse to one key.
    Empty / non-string values yield ``""`` (skipped by the caller).
    """
    if not isinstance(value, str):
        return ""
    key = value.strip().lower()
    if "@" in key:
        # UPN form ``user@realm`` -> ``user``. A leading-``@`` oddity (no local
        # part) keeps the original so we never produce an empty key from junk.
        local = key.split("@", 1)[0]
        if local:
            key = local
    return key


def _record_affected_users(
    record: Mapping[str, Any],
    excluded: frozenset[str] = frozenset(),
) -> tuple[set[str], bool, dict[str, int], dict[str, str]]:
    """Return ``(normalized_user_set, is_broad, tier_breakdown, tier_map)``.

    Reads ``meta.affected_users`` (the resolved per-path principal set, already
    broad-group-expanded by ``attack_graph_service``).

    For the synthetic ``Unauthenticated`` entry the affected set is the enabled
    Tier-2 USER principals actually on the proven no-credential path (stamped by
    ``attack_paths_core.apply_affected_user_metadata``) — NOT a numeric ceiling.
    The maximum-exposure ceiling stays on ``meta.affected_principal_count`` for
    attack-path severity / containment; it is deliberately NOT fed into the
    ordinary-account population numerator, which would otherwise read an
    impossible "largest-group + 1 of <domain user count>".

    The broad-group "all enabled domain users" decision flows from the EXPLICIT
    boolean ``meta.affected_users_all_enabled`` the materializer stamps from the
    ``is_broad_group_scope`` it already computed (the robust contract). The
    legacy ``affected_users_source`` string allowlist is consulted only as a
    backward-compatible fallback for artifacts written before the boolean
    existed — it had drifted out of sync with the resolver's real source tokens
    (``group_resolver`` / ``snapshot_group_members`` / ``principal``), which is
    exactly the undercount this fix removes.

    ``tier_breakdown`` is the per-record ``meta.affected_users_tier_breakdown``
    (``{"tier0": n, "tier1": n, "tier2": n}``) when present, else ``{}``.

    ``tier_map`` is the per-account fine Privilege-Tier map
    (``meta.affected_users_tier_map``: normalised sAMAccountName -> fine tier
    value ``"tier0_direct"`` / ``"tier0_escalation_capable"`` / ``"tier1"`` /
    ``"tier2"``) when present, else ``{}``. Keys are re-normalised through
    :func:`_normalize_user` so they match the ``affected_accounts`` set exactly.

    ``excluded`` names accounts outside the measured population (machine-managed
    service accounts — see ``services/account_population``). They are dropped
    from all three outputs together, so the numerator is drawn from the same
    population as the denominator. When the drop touches an account the record
    graded, the Tier breakdown is re-derived from the surviving map rather than
    decremented, which keeps it exactly reconciled with the count it splits.
    """
    meta = record.get("meta")
    if not isinstance(meta, Mapping):
        return set(), False, {}, {}
    users = {
        norm
        for raw in (meta.get("affected_users") or [])
        if (norm := _normalize_user(raw))
    }
    all_enabled_flag = meta.get("affected_users_all_enabled")
    if isinstance(all_enabled_flag, bool):
        is_broad = all_enabled_flag
    else:
        # Legacy artifact (no explicit boolean): fall back to the source string.
        source = str(meta.get("affected_users_source") or "").strip().lower()
        is_broad = source in _BROAD_GROUP_USER_SOURCES
    raw_breakdown = meta.get("affected_users_tier_breakdown")
    breakdown: dict[str, int] = {}
    if isinstance(raw_breakdown, Mapping):
        for bucket in ("tier0", "tier1", "tier2"):
            value = raw_breakdown.get(bucket)
            if isinstance(value, int) and value >= 0:
                breakdown[bucket] = value
    raw_tier_map = meta.get("affected_users_tier_map")
    tier_map: dict[str, str] = {}
    if isinstance(raw_tier_map, Mapping):
        for raw_user, raw_tier in raw_tier_map.items():
            norm = _normalize_user(raw_user)
            tier = str(raw_tier or "").strip().lower()
            if norm and tier in _AFFECTED_FINE_TIER_VALUES:
                tier_map[norm] = tier
    if excluded:
        users -= excluded
        dropped_graded = excluded & set(tier_map)
        if dropped_graded:
            for key in dropped_graded:
                tier_map.pop(key, None)
            breakdown = {"tier0": 0, "tier1": 0, "tier2": 0}
            for tier in tier_map.values():
                breakdown[_COARSE_TIER_BUCKET.get(tier, "tier2")] += 1
    return users, is_broad, breakdown, tier_map


def _reconcile_status(record: Mapping[str, Any], has_execution: bool) -> str:
    """Return the single canonical status for a path.

    PathState from a post-exploitation execution wins over the display
    ``status`` whenever a real execution row exists for the path; otherwise the
    LDAP-derived display ``status`` stands. Sidecar ``execution_failed`` is
    folded onto the canonical ``post_ex_failed`` token.
    """
    if has_execution:
        state = str(record.get("path_state") or "").strip().lower()
        state = _SIDECAR_STATE_TO_PATH_STATE.get(state, state)
        if state:
            return state
    return str(record.get("status") or "theoretical").strip().lower()


#: Key the engine stamps inside a ``path_axis[<class>]`` bucket holding the
#: routes ADscan CONFIRMED and deliberately did not execute (a hard-refused
#: destructive technique). It is a SUBSET of the bucket's ``blocked`` status
#: count, because a ``blocked`` route with no safety marker is reported as
#: ``attempted`` and is not restraint. Stamped as its own key, not inferred from
#: the status token, so the headline figure selects exactly the routes the
#: report's "Not Executed for Safety" section details.
PATH_AXIS_SAFETY_WITHHELD_KEY = "safety_withheld"

#: Keys the engine stamps inside a ``path_axis[<class>]`` bucket that are NOT
#: per-status counts. ``total`` is the class inventory; ``exposure_total`` is the
#: subset that still describes OPEN exposure; ``safety_withheld`` is the
#: deliberate-abstention subset. Anything iterating a bucket as a status map must
#: skip all three. Mirrored by the web view
#: (``exposure_kpis_view._PATH_AXIS_NON_STATUS_KEYS``).
PATH_AXIS_NON_STATUS_KEYS: frozenset[str] = frozenset(
    {"total", "exposure_total", PATH_AXIS_SAFETY_WITHHELD_KEY}
)


@dataclass(frozen=True)
class OpenExposureSplit:
    """One ``path_axis`` class bucket, split the way a client reads it.

    Three buckets that always sum to :attr:`total` — the SAME figure every
    client-facing "N routes to full domain compromise" headline prints:

    * :attr:`proven` — walked end-to-end against the live environment.
    * :attr:`partial` — a segment executed successfully, not run end-to-end.
      Its own bucket precisely because folding it into either neighbour lies:
      calling it proven overclaims, calling it configuration analysis erases
      the steps ADscan actually executed.
    * :attr:`unproven` — everything else that still carries exposure
      (theoretical, attempted, withheld for safety).

    Avenues the client's own configuration closes, and avenues ADscan had no
    surface to assess, are excluded — they are not routes into the domain.
    """

    proven: int
    partial: int
    unproven: int

    @property
    def total(self) -> int:
        """Open-exposure paths in the class (``proven + partial + unproven``)."""
        return self.proven + self.partial + self.unproven


def open_exposure_total(bucket: Mapping[str, Any] | None) -> int:
    """Return a ``path_axis`` class bucket's OPEN-exposure path count.

    Reads ``exposure_total`` (the subset describing exposure the client still
    carries), falling back to ``total`` for an artifact produced before the
    engine stamped it, so an older workspace still renders a figure.
    """
    if not isinstance(bucket, Mapping):
        return 0
    key = "exposure_total" if "exposure_total" in bucket else "total"
    try:
        return int(bucket.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0


def split_open_exposure(bucket: Mapping[str, Any] | None) -> OpenExposureSplit:
    """Split one ``path_axis`` class bucket into the client-facing three.

    The ONE rule for reading a compromise class as "validated / partially
    validated / identified by configuration". Every surface that prints that
    split calls this, so the hero band, the executive narrative and the section
    counts cannot answer the same question three different ways.

    ``unproven`` absorbs the remainder against :func:`open_exposure_total`, so
    the three buckets are guaranteed to reconcile to the headline figure even
    for an artifact whose status tokens this build does not recognise.
    """
    if not isinstance(bucket, Mapping):
        return OpenExposureSplit(0, 0, 0)
    proven = 0
    partial = 0
    for token, count in bucket.items():
        if token in PATH_AXIS_NON_STATUS_KEYS:
            continue
        if not carries_client_exposure(token):
            continue
        try:
            value = int(count or 0)
        except (TypeError, ValueError):
            continue
        if token in _PROVEN_STATUSES:
            proven += value
        elif token == "partial":
            partial += value
    unproven = max(0, open_exposure_total(bucket) - proven - partial)
    return OpenExposureSplit(proven=proven, partial=partial, unproven=unproven)


def safety_withheld_total(bucket: Mapping[str, Any] | None) -> int:
    """Return the routes in a bucket ADscan confirmed and deliberately withheld.

    Reads the engine-stamped :data:`PATH_AXIS_SAFETY_WITHHELD_KEY` only; it
    recomputes nothing and never infers restraint from a status token. An
    artifact produced before the engine stamped the key yields ``0``, which is
    the honest reading: that run recorded no abstention we can attribute, so the
    document states two buckets rather than claiming a third it cannot evidence.

    The figure is a SUBSET of :attr:`OpenExposureSplit.unproven`: a withheld
    route still carries open exposure (the avenue is open; only the detonation
    was declined), so it is inside the headline total and is carved OUT of the
    configuration-analysis count by the caller, never added on top of it.
    """
    if not isinstance(bucket, Mapping):
        return 0
    try:
        return max(0, int(bucket.get(PATH_AXIS_SAFETY_WITHHELD_KEY, 0) or 0))
    except (TypeError, ValueError):
        return 0


#: ``exposure_kpis`` key: ``{compromise_class: count}`` of the ordinary (Tier 2)
#: accounts holding a route of that class that ADscan executed end to end. Today
#: only ``domain_breaker`` is stamped. Absent on a scan that predates it or when
#: the count cannot be stated.
VALIDATED_ACCOUNTS_KEY = "validated_accounts"


def _validated_domain_breaker_accounts(
    records: Sequence[Mapping[str, Any]],
    *,
    excluded_users: Sequence[str] | None,
    saturated: bool,
    user_axis: Mapping[str, Any],
) -> int | None:
    """Ordinary accounts with a validated route to full domain compromise, or ``None``.

    ``saturated`` is the proven no-credential domain breaker, which owns every
    account: every ordinary account holding the route then holds a validated
    one, so the count is the class's own Tier 2 figure.
    """
    any_bucket = (user_axis.get("domain_breaker") or {}).get("any") or {}
    breakdown = any_bucket.get("tier_breakdown") if isinstance(any_bucket, Mapping) else None
    tier2_with_path = (
        max(0, int(breakdown.get("tier2", 0) or 0)) if isinstance(breakdown, Mapping) else None
    )
    if saturated:
        return tier2_with_path
    from adscan_core.reporting.user_exposure_ranking import (  # noqa: PLC0415
        count_validated_accounts,
    )

    return count_validated_accounts(
        records,
        compromise_classes=("domain_breaker",),
        excluded_users=excluded_users,
    )


def _policy_annotated_unproven(
    records: Sequence[Mapping[str, Any]], excluded_relations: Any
) -> list[Mapping[str, Any]]:
    """The domain-breaker records, copies annotated with the policy exclusions.

    Display metadata only, on deep copies, so the KPI inputs are never touched.
    Without ``excluded_relations`` the records are returned as they are.
    """
    selected = [
        r
        for r in records
        if isinstance(r, Mapping)
        and str(r.get("compromise_class") or "").strip().lower() == "domain_breaker"
    ]
    if not excluded_relations:
        return selected
    import copy  # noqa: PLC0415

    from adscan_core.scan_policy.annotate import annotate_policy_exclusions  # noqa: PLC0415

    copies = [copy.deepcopy(dict(r)) for r in selected]
    try:
        annotate_policy_exclusions(copies, excluded_relations)
    except Exception:  # noqa: BLE001 - display metadata never breaks the KPI block
        return selected
    return copies


def _excluded_relations_for(domain_data: Mapping[str, Any]) -> Any:
    """The policy's excluded relations from the domain's stamped coverage block."""
    try:
        from adscan_core.scan_policy.annotate import excluded_relations_from_block  # noqa: PLC0415

        return excluded_relations_from_block(domain_data.get("scan_policy_coverage")) or None
    except Exception:  # noqa: BLE001 - optional input to a best-effort stamp
        return None


def compute_exposure_kpis(
    summaries: Sequence[Mapping[str, Any]],
    *,
    domain_user_count: int | None,
    executions: Sequence[Mapping[str, Any]] | None = None,
    computed_at: str | None = None,
    domain_users: Sequence[str] | None = None,
    excluded_users: Sequence[str] | None = None,
    population_tier_breakdown: Mapping[str, Any] | None = None,
    reachability: Mapping[str, int] | None = None,
    tier2_exposure: Mapping[str, Any] | None = None,
    coverage_mode: str | None = None,
    excluded_relations: Any = None,
    object_reach_accounts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute the exposure KPI block (path-axis + user-axis blast radius).

    Single source of truth feeding BOTH the PDF report and (phase 3) the web
    dashboard. It is a pure aggregation over already-computed attack-path
    summaries - it never recomputes paths. The user-axis is the blast-radius
    spine: per ``(compromise_class, status)`` it reports how many DISTINCT
    domain users can reach that terminal, deduped across every contributing
    path (a user reachable by two paths counts once).

    Args:
        summaries: Attack-path summary records (as produced by
            ``get_attack_path_summaries``), each carrying ``compromise_class``,
            ``status``, ``length`` and ``meta.affected_users[]`` /
            ``meta.affected_users_source``.
        domain_user_count: Total enabled domain users (for ``pct_of_domain``).
            ``None`` or ``<=0`` disables the percentage (reported as ``0.0``).
        executions: Optional raw path-execution sidecar rows. When supplied, a
            path's reconciled status is its executed :class:`PathState` (via the
            canonical :func:`enrich_paths_with_executions` merge) instead of the
            display ``status``.
        computed_at: Provenance timestamp (ISO-8601). Pure / deterministic - the
            caller passes it; this function NEVER calls ``datetime.now``.
        domain_users: The enabled domain user population itself, when the caller
            has it. Supplying the names as well as the count lets the block name
            the accounts that hold NO path — which on a small domain is the fact
            that proves the metric measures something, because a figure that
            could only ever read "all of them" tells a reader nothing. Optional:
            omitting it changes no count, it only leaves the exception unnamed.
        excluded_users: Accounts the caller removed from the measured population
            — machine-managed service accounts, whose credential is a
            KDC-rotated random value and so is not reachable by anything this
            metric measures (SSOT: ``services/account_population``). They are
            dropped from every affected set here as well, so numerator and
            denominator describe the same population, and the names are stamped
            so the document can say why the denominator reads as it does.
            ``domain_user_count`` is expected to be net of them already.
        population_tier_breakdown: ``{"tier0", "tier0_direct", "tier1",
            "tier2"}`` for the POPULATION (not the affected set) — how many
            accounts already hold each tier by membership. Stamped verbatim and
            consumed by the privilege-sprawl figure, which is what makes
            excluding the already-privileged accounts from the path figure
            defensible rather than a way of hiding them.
        reachability: Optional reachable-terminal summary (from
            ``summarize_reachable_terminals``). When supplied, stamped verbatim
            as the ``"reachability"`` key; ``None`` leaves the key absent.
            Additive — never affects ``path_axis`` / ``user_axis``.
        excluded_relations: The scan policy's excluded relations (the coverage
            block through ``annotate.excluded_relations_from_block``). Used only
            to note, on copies of the unproven routes, the excluded steps the
            run never reached, so the per-route cause split
            (``ROUTE_CAUSES_KEY``) names a policy exclusion where one stopped a
            route. ``None`` reads the engine's own step notes alone.
        object_reach_accounts: Each account's Compromise Reach from the graph
            (``object_reach.account_reach_index``: normalised name ->
            ``{"tier", "classes"}``). When supplied with the population, the
            ``any`` bucket of every class counts the population accounts that
            can reach that class over the graph (layer 1), united with the
            accounts the listed routes name, so the figure never reads lower
            than the routes and never depends on how far the route search went.
            The accounts layer 1 counts that no listed route shows are stamped in
            ``reach_completeness`` (the completeness gap). The per-status buckets
            and the validated count stay route-derived (Exposure Validation).

    Returns:
        The ``exposure_kpis`` dict persisted verbatim under
        ``domains[<domain>]["exposure_kpis"]`` (schema_version 1).
    """
    user_total = (
        int(domain_user_count)
        if isinstance(domain_user_count, int) and domain_user_count > 0
        else 0
    )
    excluded: frozenset[str] = frozenset(
        norm for raw in (excluded_users or ()) if (norm := _normalize_user(raw))
    )
    population: set[str] = {
        norm for raw in (domain_users or ()) if (norm := _normalize_user(raw))
    } - excluded

    # Reconcile a single status per path. When executions are supplied, fold the
    # executed PathState in via the canonical SSOT merge so the status reflects
    # reality (foothold_obtained / domain_compromised / post_ex_failed) rather
    # than the LDAP-derived display status.
    records: list[Mapping[str, Any]] = [r for r in summaries if isinstance(r, Mapping)]
    has_exec_by_index: list[bool] = [False] * len(records)
    if executions:
        try:
            from adscan_internal.services.post_exploitation.path_promotion import (  # noqa: PLC0415
                enrich_paths_with_executions,
            )

            merged = enrich_paths_with_executions(
                [dict(r) for r in records], list(executions)
            )
            # `enrich_paths_with_executions` sets the "executions" key ONLY when a
            # real run touched the path; that is our "has_execution" signal.
            records = merged
            has_exec_by_index = [bool(r.get("executions")) for r in merged]
        except Exception:  # noqa: BLE001 - pure aggregator never breaks the report
            records = [r for r in summaries if isinstance(r, Mapping)]
            has_exec_by_index = [False] * len(records)

    # path_axis[class][status] = count ; path_axis[class]["total"] = all in class ;
    # path_axis[class]["exposure_total"] = the subset that describes OPEN
    # exposure (`carries_client_exposure`). Both are kept because they answer
    # different questions: `total` is the inventory (and keeps the positive
    # `closed_by_configuration` bucket visible), `exposure_total` is the only
    # one a client-facing "you have N routes to domain compromise" may use.
    path_axis: dict[str, dict[str, int]] = {cls: {} for cls in _KPI_COMPROMISE_CLASSES}
    # user_axis accumulators: per (class, status) -> (user_set, all_users_flag);
    # per class -> (any_user_set, any_all_users_flag, distinct_path_count).
    per_status_users: dict[str, dict[str, set[str]]] = {
        cls: {} for cls in _KPI_COMPROMISE_CLASSES
    }
    per_status_all_users: dict[str, dict[str, bool]] = {
        cls: {} for cls in _KPI_COMPROMISE_CLASSES
    }
    any_users: dict[str, set[str]] = {cls: set() for cls in _KPI_COMPROMISE_CLASSES}
    any_all_users: dict[str, bool] = {cls: False for cls in _KPI_COMPROMISE_CLASSES}
    distinct_paths: dict[str, int] = {cls: 0 for cls in _KPI_COMPROMISE_CLASSES}
    # Per-class Tier 0/1/2 breakdown of the blast radius (max over contributing
    # paths per bucket — a broad-group path classifies the same population, so a
    # union by max is the deduplicated count, not a sum across paths).
    any_tier_breakdown: dict[str, dict[str, int]] = {
        cls: {"tier0": 0, "tier1": 0, "tier2": 0} for cls in _KPI_COMPROMISE_CLASSES
    }
    # Per-class per-account fine Privilege-Tier map (normalised sAMAccountName ->
    # fine tier value). Unioned across the paths contributing to a class; every
    # broad-group path over the same population classifies it identically, so a
    # plain merge is the deduplicated map (no double counting). Drives the
    # per-row TierBadge in the blast-radius drill-down.
    any_tier_map: dict[str, dict[str, str]] = {
        cls: {} for cls in _KPI_COMPROMISE_CLASSES
    }
    # Domain-level proven-no-credential signal (the zero-cred headline lead the
    # report/web consume). Set when any record is a proven ``domain_breaker`` path
    # whose source is the synthetic Unauthenticated entry node — i.e. a full
    # domain compromise that starts with no credential at all.
    unauth_domain_breaker_present = False
    unauth_domain_breaker_reached_via = REACHED_VIA_NULL_SESSION
    # Every record with its RECONCILED status, so the validated-account count
    # below reads the same proof the path axis counts.
    reconciled_records: list[Mapping[str, Any]] = []

    for index, record in enumerate(records):
        cls = str(record.get("compromise_class") or "").strip().lower()
        if cls not in path_axis:
            continue
        status = _reconcile_status(record, has_exec_by_index[index])
        reconciled_records.append({**record, "status": status})

        record_nodes = record.get("nodes")
        source_label = (
            str(record_nodes[0] or "").strip()
            if isinstance(record_nodes, list) and record_nodes
            else ""
        )
        if is_proven_unauthenticated_domain_breaker(
            compromise_class=cls,
            status=status,
            is_unauthenticated_entry=is_unauthenticated_entry_label(source_label),
        ):
            unauth_domain_breaker_present = True
            unauth_domain_breaker_reached_via = reached_via_from_entry_label(
                source_label
            )

        path_axis[cls][status] = path_axis[cls].get(status, 0) + 1
        path_axis[cls]["total"] = path_axis[cls].get("total", 0) + 1
        # Stamped whenever the class has a route, 0 included: a reader falls back
        # to ``total`` only for an artifact that predates the key, so a class
        # whose routes carry no exposure must say 0, never its inventory.
        path_axis[cls].setdefault("exposure_total", 0)
        if carries_client_exposure(status):
            path_axis[cls]["exposure_total"] = (
                path_axis[cls].get("exposure_total", 0) + 1
            )
        # Routes ADscan confirmed and deliberately did NOT execute. Counted from
        # the SAME predicate the report's display bucket uses
        # (``destructive_action_policy.path_is_safety_abstention``), so the
        # client-facing "confirmed and deliberately not executed" figure and the
        # section that details those routes can never select different routes.
        # Deliberate restraint is the one fact in this split a competitor cannot
        # produce, so it is never folded into the configuration-analysis count.
        if status == "blocked" and path_is_safety_abstention(record):
            path_axis[cls][PATH_AXIS_SAFETY_WITHHELD_KEY] = (
                path_axis[cls].get(PATH_AXIS_SAFETY_WITHHELD_KEY, 0) + 1
            )
        distinct_paths[cls] += 1

        users, is_broad, breakdown, tier_map = _record_affected_users(record, excluded)
        per_status_users[cls].setdefault(status, set()).update(users)
        per_status_all_users[cls][status] = (
            per_status_all_users[cls].get(status, False) or is_broad
        )
        any_users[cls].update(users)
        any_all_users[cls] = any_all_users[cls] or is_broad
        for bucket in ("tier0", "tier1", "tier2"):
            any_tier_breakdown[cls][bucket] = max(
                any_tier_breakdown[cls][bucket], breakdown.get(bucket, 0)
            )
        any_tier_map[cls].update(tier_map)

    def _resolve_population(users: set[str], broad_scope: bool) -> tuple[int, bool]:
        """Return ``(affected_count, covers_whole_domain)`` for one bucket.

        ``broad_scope`` records that a contributing path started at a broad
        group (Domain Users / Authenticated Users / Everyone). It does NOT say
        the affected population is every enabled account, and treating the two
        as the same thing is what put "10 of 10 domain users · every domain user
        is in scope" on page 2 of a run whose own enumerated list held nine: a
        broad group is not the enabled-user population, because an account whose
        primary group sits elsewhere — a group managed service account, a trust
        account — is enabled and is not a member.

        So the enumerated set wins whenever there is one, and ``all_users`` is
        then a measured fact (the set covers the population) rather than an
        assumption. Saturation survives only for the case it was written for: a
        broad-group path whose membership could not be resolved at all, where
        the alternative is printing 0 for a population known to be domain-wide.

        The ordinary-account numerator is ALWAYS a count of named principals —
        never a maximum-exposure ceiling. The synthetic Unauthenticated entry
        carries its ceiling on ``meta.affected_principal_count`` for attack-path
        severity / containment only; its KPI contribution is the enabled Tier-2
        users actually on the path, exactly like any other record.
        """
        resolved = len(users)
        if resolved:
            return resolved, user_total > 0 and resolved >= user_total
        if broad_scope and user_total > 0:
            return user_total, True
        return 0, False

    def _pct(count: int) -> float:
        if user_total <= 0:
            return 0.0
        return min(100.0, round(count / user_total * 100.0, 1))

    # A PROVEN no-credential DOMAIN BREAKER has the broadest exposure there is:
    # it needs no account, and owning the domain owns every account. So that
    # class's blast radius is the WHOLE measured population — saturate its ``any``
    # bucket to the population the denominator itself enumerates, which makes the
    # numerator the real enabled count, IMPOSSIBLE to exceed the denominator, and
    # reconciled with its Tier split. Gated tightly so every other class / domain
    # is byte-identical. Needs the enumerated population (and its count) to state
    # "N of N".
    saturate_classes: set[str] = set()
    if unauth_domain_breaker_present and population and user_total > 0:
        saturate_classes.add("domain_breaker")

    reach_by_account: dict[str, Mapping[str, Any]] | None = None
    if isinstance(object_reach_accounts, Mapping):
        reach_by_account = {}
        for raw, entry in object_reach_accounts.items():
            norm = _normalize_user(raw)
            if norm and norm not in excluded and isinstance(entry, Mapping):
                reach_by_account[norm] = entry
    reach_completeness: dict[str, dict[str, Any]] = {}

    user_axis: dict[str, dict[str, Any]] = {}
    for cls in _KPI_COMPROMISE_CLASSES:
        per_status: dict[str, Any] = {}
        for status, users in per_status_users[cls].items():
            status_count, status_all = _resolve_population(
                users,
                per_status_all_users[cls].get(status, False),
            )
            per_status[status] = {
                "count": status_count,
                "all_users": status_all,
            }
        any_count, any_covers_domain = _resolve_population(
            any_users[cls], any_all_users[cls]
        )
        any_accounts_set = any_users[cls]
        any_breakdown = dict(any_tier_breakdown[cls])
        any_account_tier_map: Mapping[str, str] = any_tier_map[cls]
        if reach_by_account is not None and population:
            # Layer 1: the accounts that can reach this class over the graph,
            # united with the accounts the listed routes name.
            # An account counts in the class that is its BEST reach (a route to
            # the domain is not also counted as a foothold); a stepping stone has
            # no account figure of its own beyond the listed routes.
            # Only the accounts that may START a domain-scope route count (the
            # start rule: a person-set password, not Tier 0). A Tier 0 account
            # already holds the domain; its reach stays stamped on the object.
            reach_set = (
                {
                    user
                    for user in population
                    if (reach_by_account.get(user) or {}).get("best") == cls
                    and (reach_by_account.get(user) or {}).get("starts_routes")
                }
                if cls in _LAYER1_ACCOUNT_CLASSES
                else set()
            )
            listed_set = set(any_users[cls]) & population
            reach_completeness[cls] = {
                "reach_without_listed_route": sorted(reach_set - listed_set)[
                    :_MAX_AFFECTED_ACCOUNTS
                ],
                "reach_without_listed_route_count": len(reach_set - listed_set),
                # A listed account the graph says cannot reach this class at all
                # (zero when layer 1 and the search agree, which they must).
                "listed_without_reach_count": sum(
                    1
                    for user in listed_set
                    if cls not in (reach_by_account.get(user) or {}).get("classes", ())
                ),
            }
            any_accounts_set = reach_set | listed_set
            any_count = len(any_accounts_set)
            any_covers_domain = user_total > 0 and any_count >= user_total
            merged_tiers: dict[str, str] = dict(any_tier_map[cls])
            for user in any_accounts_set:
                stamped = (reach_by_account.get(user) or {}).get("tier")
                if isinstance(stamped, str) and stamped:
                    merged_tiers[user] = stamped
            any_account_tier_map = merged_tiers
            any_breakdown = {"tier0": 0, "tier1": 0, "tier2": 0}
            for user in any_accounts_set:
                any_breakdown[
                    _COARSE_TIER_BUCKET.get(merged_tiers.get(user, "tier2"), "tier2")
                ] += 1
        if cls in saturate_classes:
            # Maximum-exposure saturation: the affected set IS the full population.
            any_accounts_set = set(population)
            any_count = len(any_accounts_set)
            any_covers_domain = True
            any_account_tier_map = {
                user: any_tier_map[cls].get(user, "tier2") for user in any_accounts_set
            }
            any_breakdown = _coarse_breakdown_for_population(
                population_tier_breakdown, any_accounts_set, any_account_tier_map
            )
        accounts, accounts_truncated = _serialize_affected_accounts(any_accounts_set)
        unaffected, unaffected_truncated = _serialize_affected_accounts(
            population - any_accounts_set
        )
        per_status["any"] = {
            "count": any_count,
            "all_users": any_covers_domain,
            "pct_of_domain": _pct(any_count),
            # Drill-down foundation (web /assets resolution + PDF appendix). The
            # explicit list of affected accounts (deduped sAMAccountNames) and a
            # Tier 0/1/2 breakdown of who can reach this terminal. The breakdown
            # buckets sum to the FULL blast radius (Tier-0 members INCLUDED — they
            # take over because they are admins; lower-tier members via the path),
            # which is the product delta the deliverable headlines.
            "affected_accounts": accounts,
            "affected_accounts_truncated": accounts_truncated,
            "tier_breakdown": any_breakdown,
            # Per-account fine Privilege Tier (additive; backward-compatible with
            # the string ``affected_accounts`` above). Aligned 1:1 with that list
            # (same sort + cap) so each drill-down row can carry its own tier
            # badge. The fine tiers fold back onto ``tier_breakdown`` exactly.
            "affected_accounts_detail": _serialize_affected_accounts_detail(
                accounts, any_account_tier_map
            ),
            # The complement: enabled accounts that hold NO path of this class.
            # Named because a negative fact stated well is a positive result —
            # the same reasoning as reporting an avenue the client's own
            # configuration closed. It is also what demonstrates the figure can
            # read something other than "everyone", which is the objection a
            # blast-radius percentage has to survive. Empty when the caller did
            # not supply the population.
            "unaffected_accounts": unaffected,
            "unaffected_accounts_truncated": unaffected_truncated,
        }
        per_status["distinct_paths"] = distinct_paths[cls]
        user_axis[cls] = per_status

    block: dict[str, Any] = {
        "schema_version": 1,
        "computed_at": computed_at or "",
        "domain_user_count": user_total,
        "path_axis": path_axis,
        "user_axis": user_axis,
    }
    if reach_by_account is not None and population:
        # Where the account figures come from, and the completeness gap: the
        # accounts the graph says can reach a class that no listed route shows.
        block[REACH_BASIS_KEY] = REACH_BASIS_OBJECT_REACH
        block[REACH_COMPLETENESS_KEY] = reach_completeness
        # Over the route-start population only (the accounts a route may start
        # from); Tier 0 and managed accounts are not "accounts that can reach".
        by_class = {cls: 0 for cls in _REACH_LADDER}
        unreached = 0
        for user in population:
            entry = reach_by_account.get(user) or {}
            if not entry.get("starts_routes"):
                continue
            best = entry.get("best")
            if best in by_class:
                by_class[best] += 1
            else:
                unreached += 1
        block[REACH_BY_CLASS_KEY] = {**by_class, "none": unreached}
    # The proof half of the headline account pair: ordinary (Tier 2) accounts
    # whose route to full domain compromise ADscan executed end to end. Counted
    # by the per-account exposure SSOT (``user_exposure_ranking``: the same
    # domain-level Tier 2 population, the same notion of proof, never a route
    # proven only in part). Absent when it cannot be stated, so a reader states
    # no proof count rather than a guessed one.
    validated_accounts = _validated_domain_breaker_accounts(
        reconciled_records,
        excluded_users=excluded_users,
        saturated="domain_breaker" in saturate_classes,
        user_axis=user_axis,
    )
    if validated_accounts is not None:
        block[VALIDATED_ACCOUNTS_KEY] = {"domain_breaker": validated_accounts}
    # Distinct closed-by-config AVENUES — the cross-tier HEADLINE unit for
    # "attack surface reduced / hardening observed". ``path_axis[…][
    # "closed_by_configuration"]`` counts closed-by-config PATHS, and several
    # path variants can traverse ONE avenue, so the PDF report and the web CTEM
    # both lead with THIS avenue count (via the shared
    # ``count_distinct_hardening_avenues`` SSOT) rather than the path count — so a
    # client reading the free report, the paid report and the platform never sees
    # one appear to have found MORE hardening. Additive: it does NOT change
    # ``path_axis`` (still the path count, used elsewhere). Stamped from the same
    # records the axes are built from, so it needs no separate recompute.
    from adscan_internal.services.attack_path_counts import (  # noqa: PLC0415
        count_distinct_hardening_avenues,
    )

    block["hardening_avenue_count"] = count_distinct_hardening_avenues(records)
    # Routes to full domain compromise an operator decision kept from running:
    # declined (with who and when on the steps), or a relayed decision nobody
    # answered. Read from the engine's own step notes, so the count holds before
    # any report annotation runs. The domain verdict
    # (``adscan_core.reporting.compromise_verdict``) states them by reason; a
    # policy exclusion and a map-only run are read from the policy block instead.
    decided = operator_decision_route_counts(records)
    if decided:
        block[OPERATOR_DECISION_ROUTES_KEY] = decided
    # Every unproven route to full domain compromise under the cause it carries
    # itself (a step that did not complete, a safeguard, the policy, an operator
    # decision, the scope). Always stamped, so the verdict never words a route
    # walked in part by the run-wide policy figure.
    block[ROUTE_CAUSES_KEY] = unproven_route_causes(
        _policy_annotated_unproven(reconciled_records, excluded_relations)
    )
    # How long the approval requests behind those routes waited, so the verdict
    # says "no answer came within N minutes" rather than "no operator was
    # present" when an operator was connected and answered other decisions.
    awaiting_wait = operator_awaiting_wait_seconds(records)
    if awaiting_wait:
        block[OPERATOR_AWAITING_WAIT_KEY] = awaiting_wait
    # The out-of-scope domains those routes pass through, so the verdict names
    # them (the fourth reason, ``adscan_core.reporting.engagement_scope``).
    crossed_domains = outside_scope_domains_of(records)
    if crossed_domains:
        block[OUTSIDE_SCOPE_DOMAINS_KEY] = crossed_domains
    # The hosts and accounts the ASSET scope excluded on those routes: the
    # verdict names the object, never the client's own domain.
    crossed_objects = outside_scope_objects_of(records)
    if crossed_objects:
        block[OUTSIDE_SCOPE_OBJECTS_KEY] = crossed_objects
    # The objects on those routes the engine could not confirm as within the
    # scope: stated apart from the client's exclusions.
    unconfirmed_objects = unconfirmed_scope_objects_of(records)
    if unconfirmed_objects:
        block[OUTSIDE_SCOPE_UNCONFIRMED_KEY] = unconfirmed_objects
    # Reach beyond the scope: the continuations the domain listing split off its
    # routes at the scope boundary. Stated in its own block, never counted in
    # this domain's figures or denominators above.
    beyond_scope = aggregate_beyond_scope_reach(records)
    if beyond_scope:
        block[BEYOND_SCOPE_KPI_KEY] = beyond_scope
    if unauth_domain_breaker_present:
        # The zero-credential headline lead: a PROVEN full-domain-compromise path
        # that begins at the synthetic Unauthenticated entry (no credential at
        # all). Stamped for the report/web to LEAD with; this engine only records
        # the fact and the bind mechanism (null / guest).
        block["unauthenticated_domain_breaker"] = {
            "present": True,
            "reached_via": unauth_domain_breaker_reached_via,
        }
    if excluded:
        # Why the denominator reads as it does. A reader who counts the accounts
        # in the appendix and lands one short is owed the reason, and the reason
        # is a positive one: this account's password is machine-managed, so it is
        # not exposed by anything this figure measures.
        block["excluded_service_accounts"] = sorted(excluded)
    if isinstance(population_tier_breakdown, Mapping):
        block["population_tier_breakdown"] = {
            bucket: max(0, int(population_tier_breakdown.get(bucket, 0) or 0))
            for bucket in ("tier0", "tier0_direct", "tier1", "tier2")
        }
        tier1_accounts = population_tier_breakdown.get("tier1_accounts")
        if isinstance(tier1_accounts, (list, tuple)):
            block["population_tier_breakdown"]["tier1_accounts"] = sorted(
                {str(name).strip().lower() for name in tier1_accounts if str(name or "").strip()}
            )
    if reachability is not None:
        block["reachability"] = dict(reachability)
    if tier2_exposure is not None:
        block["tier2_exposure"] = dict(tier2_exposure)
    # Stamp the ACTUAL materialization-coverage signal (the memory-gate
    # sampled/bounded truth), when the caller resolved it. This is the ONLY honest
    # source for "were routes truncated": a COMPLETED DFS that returned 0 paths is
    # the true answer, NOT a truncation, so ``client_path_totals_from_kpis`` must
    # read this stamped value and never infer "sampled" from "0 paths but non-zero
    # reachability" (that heuristic mislabelled a completed-0 run as sampled and
    # then reported the reachability flood as the headline). Absent/"complete"
    # means a complete run; only "sampled"/"bounded" flips the effective figures to
    # reachability. CLAUDE.md § "a bounded computation is a data gap — declare it".
    _mode = str(coverage_mode or "").strip().lower()
    if _mode:
        block["coverage_mode"] = _mode
    # TWO Tier-2 numbers coexist in this block ON PURPOSE — they measure different
    # populations, and a consumer must NEVER cross them for a denominator:
    #   * ``population_tier_breakdown.tier2`` — the graded ACCOUNT population
    #     (``resolve_population_tier_breakdown`` over ``AccountPopulation``). Its
    #     buckets sum to ``domain_user_count``, so it is the ONLY correct source
    #     for the ordinary-account denominator (``domain_user_count -
    #     population_tier_breakdown.tier0`` = enabled non-Tier-0 accounts). This is
    #     what ``derive_domain_user_reach`` / ``derive_ordinary_breaker_stat`` and
    #     the PRO/web KPI use.
    #   * ``tier2_exposure.total`` — the count of standard-user NODES in the ATTACK
    #     GRAPH (``tier2_exposure_ratio`` → ``_node_is_standard_user``: enabled,
    #     non-Tier-0-by-stamped-label, non-synthetic ``User`` nodes). It is a
    #     k-independent reverse-reachability ratio (``with_path / total``) and is
    #     the "share of standard users that can reach Tier 0" headline; it is NOT
    #     the account population and legitimately differs (a graph may hold User
    #     nodes absent from the enabled-account set, and its Tier-0 exclusion is the
    #     stamped-label mechanism, not the group grader). Consume it ONLY as its own
    #     ratio (numerator AND denominator both from ``tier2_exposure``), NEVER as
    #     the ordinary-account denominator. ``derive_domain_user_reach`` uses it only
    #     in the SAMPLED-collapse fallback, where its own ratio is the honest signal.
    # Likewise the THREE Tier-0 numbers are distinct and each has one role:
    # ``population_tier_breakdown.tier0`` (population membership → ordinary
    # denominator exclusion), ``population_tier_breakdown.tier0_direct`` (the
    # direct-vs-escalation split → the sprawl figure), and the AFFECTED-set
    # ``user_axis.*.any.tier_breakdown.tier0`` (Tier-0 accounts that HOLD a path →
    # the affected-count reconciliation only).
    return block


def stamp_exposure_kpis_for_domain(
    shell: Any,
    domain: str,
    *,
    summaries: Sequence[Mapping[str, Any]],
    domain_data: dict[str, Any],
    domain_user_count: int | None = None,
    domain_users: Sequence[str] | None = None,
    computed_at: str | None = None,
    reachability: Mapping[str, int] | None = None,
    no_cache: bool = False,
) -> None:
    """Compute + persist the exposure-KPI block for one domain (tier-shared, LITE-safe).

    This is the ONE tier-shared, LITE-safe stamp seam for ``exposure_kpis``. The
    scan's own finalization seam
    (``scan_headline_blocks.stamp_headline_blocks_for_domain``, called from
    ``attack_path_execution.rematerialize_attack_path_snapshot``, so every
    completed ``adscan ci`` / ``adscan start`` carries the block whether or not a
    report is rendered), the PRO report service
    (``report_service.ensure_report_attack_paths``) and the LITE report flow
    (``lite_html_report._stamp_exposure_kpis``) all call it, so the
    block — the ``path_axis`` + ``user_axis`` blast radius that feeds the headline
    exposure figure (``derive_domain_user_reach``) — is computed identically in
    both tiers. It depends only on modules under ``services``/``adscan_core`` —
    never ``adscan_internal.pro`` — so it is reachable from the stripped LITE
    build. It mirrors the choke-point stamp seam
    (``chokepoint_cardinality.stamp_chokepoint_cardinality_for_domain``): the
    exposure_kpis block used to be stamped ONLY in the PRO attack-path seam, so a
    LITE build (``pro/`` stripped) never persisted it and the community report's
    headline figure rendered empty.

    The population denominator, the executed-path sidecar, and the reachable
    value-terminal summary are all resolved from the workspace here (via
    ``shell.current_workspace_dir``), so both callers get identical behavior
    without duplicating the resolution. The block is ALWAYS produced (even for an
    empty path set — ``compute_exposure_kpis`` returns a present ``path_axis`` /
    ``user_axis`` for empty input), so a consumer degrades to an available /
    empty figure rather than a silently absent key.

    Idempotency: if ``domain_data`` already carries a valid ``exposure_kpis``
    block (schema_version + a ``path_axis``) — e.g. a PRO run stamped it and the
    LITE flow reads the same ``technical_report.json`` — the block is left
    untouched and nothing is recomputed/overwritten.

    ``no_cache=True`` BYPASSES that idempotency guard and always recomputes +
    overwrites the block. This is the re-stamp half of the ``--no-cache`` hard
    reset: the guard keys only on "a valid block exists", so it cannot tell a
    block stamped THIS run (safe to reuse) from a STALE block loaded from a prior
    run's ``technical_report.json`` (must be refreshed). After an attack-path
    ENGINE fix the same graph yields a different exposure, but the stale stamp
    (persisted, possibly an older schema with ``coverage_mode=None``) survived
    the guard and the panel/report kept rendering the pre-fix figure. A caller
    that has just (re)computed the authoritative paths — the LITE render flow,
    or any forced-fresh report generation — passes ``no_cache=True`` so the KPI
    block is re-derived from those fresh paths and the persisted block is
    overwritten (``record_exposure_kpis`` writes it verbatim).

    Best-effort by design: a failure must NEVER break report generation, so the
    whole body is guarded and the block is simply absent on failure. Persists to
    ``domains[<domain>]["exposure_kpis"]`` (both the in-memory ``domain_data`` and
    the technical-report file).

    Args:
        shell: A shell namespace carrying ``current_workspace_dir`` (the same
            shape ``record_exposure_kpis`` is called with).
        domain: The domain the block belongs to.
        summaries: Attack-path summary records (as produced by
            ``get_attack_path_summaries`` / ``compute_report_attack_paths``).
        domain_data: The in-memory report entry to stamp the block onto.
        domain_user_count: The enabled-account denominator. When ``None``, it is
            resolved from the workspace via the account-population SSOT.
        domain_users: The enabled account names. When ``None``, resolved from the
            workspace alongside the count.
        computed_at: Provenance timestamp (ISO-8601), passed through verbatim.
        reachability: Optional pre-computed reachable-terminal summary (from
            ``summarize_reachable_terminals``). When supplied it is used as-is —
            the PRO seam already computes it for the choke-point wiring, so it
            passes it here to avoid a second graph reload. When ``None`` the
            reachable-terminal summary is computed over the base graph.
    """
    # The domain's graph is not available this run (its build or its directory
    # read stopped at the memory ceiling): there is no listing to derive a KPI
    # from, and the block an empty listing produces reads as "no user exposed".
    # No block is stamped and any earlier one is removed; attack-path discovery
    # carries the not-evaluated declaration instead. One check for every caller
    # (scan end, PRO report, LITE report).
    try:
        from adscan_internal.services.graph_availability import (  # noqa: PLC0415
            clear_route_derived_figures,
            domain_graph_unavailable_stage,
        )

        if domain_graph_unavailable_stage(shell, domain):
            domain_data.pop("exposure_kpis", None)
            clear_route_derived_figures(shell, domain)
            return
    except Exception as exc:  # noqa: BLE001 - the check never breaks the stamp
        from adscan_core import telemetry as _telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception as _print_exception  # noqa: PLC0415

        _telemetry.capture_exception(exc)
        _print_exception(exception=exc)

    # Idempotency guard: a valid block means a prior seam (PRO or an earlier LITE
    # pass) already stamped it. Do not recompute/overwrite — UNLESS no_cache asks
    # for a hard refresh (a stale cross-run block the guard cannot distinguish
    # from a fresh one; see the no_cache note in the docstring).
    if not no_cache:
        existing = domain_data.get("exposure_kpis")
        if (
            isinstance(existing, dict)
            and existing.get("schema_version")
            and isinstance(existing.get("path_axis"), dict)
        ):
            return

    try:
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - never let an import break the report
        telemetry = None  # type: ignore[assignment]
        print_exception = None  # type: ignore[assignment]

    try:
        from types import SimpleNamespace  # noqa: PLC0415

        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            record_exposure_kpis,
        )
        from adscan_internal.services.account_population import (  # noqa: PLC0415
            resolve_account_population,
            resolve_population_tier_breakdown,
        )
        from adscan_internal.services.post_exploitation.path_promotion import (  # noqa: PLC0415
            load_executions,
        )

        workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
        _kpi_shell = SimpleNamespace(
            current_workspace_dir=workspace_dir,
            domains_dir="domains",
        )
        records = [r for r in summaries if isinstance(r, Mapping)]

        # Denominator = the ENABLED USER population minus machine-managed accounts
        # (SSOT: services/account_population). Resolved from the workspace unless
        # the caller supplied it explicitly.
        _population = resolve_account_population(_kpi_shell, domain)
        if domain_user_count is not None:
            _user_count = int(domain_user_count)
        elif _population.available:
            _user_count = _population.total
        else:
            from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                get_domain_users_for_domain,
            )

            _domain_users = get_domain_users_for_domain(_kpi_shell, domain)
            _user_count = len(_domain_users) if _domain_users else 0

        _domain_users_names = (
            list(domain_users)
            if domain_users is not None
            else (_population.sorted_accounts() or None)
        )
        _executions = load_executions(_kpi_shell, domain)

        # Reachable EXPOSURE numbers (k-independent set cardinalities of distinct
        # reachable terminals) over the BASE attack graph. When the caller already
        # computed it (the PRO seam does, for the choke-point wiring), reuse it to
        # avoid a second graph reload. Otherwise compute it here. Best-effort: a
        # failure must never break the block, so it is guarded and leaves
        # reachability=None (the reachable_* fields then default to 0).
        _reachability = dict(reachability) if reachability is not None else None
        # Hoisted so the k-independent Tier-2 exposure ratio can reuse the graph
        # loaded for reachability instead of reloading it.
        _graph: dict[str, Any] | None = None
        if _reachability is None:
            try:
                from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                    load_attack_graph,
                )
                from adscan_internal.services.attack_reachability import (  # noqa: PLC0415
                    reachability_summary_for_workspace,
                )

                # Load the base graph once so the Tier-2 exposure block below can
                # reuse it, then summarize reachability through the SSOT helper
                # (the SAME one the telemetry counts fallback uses, so the
                # reachable_* numbers are identical on both paths).
                _graph = load_attack_graph(_kpi_shell, domain)
                _reachability = reachability_summary_for_workspace(
                    workspace_dir, domain, graph=_graph
                )
            except Exception as _reach_exc:  # noqa: BLE001
                if print_exception is not None:
                    print_exception(exception=_reach_exc)
                _reachability = None

        # Standard-user -> Tier-0 reachability ratio (k-independent: a
        # reverse-reachability set cardinality over the base graph). It is the
        # client exposure headline and survives the control-mega-hub sampled
        # fallback that collapses the materialized user_axis to 0. Best-effort:
        # a failure leaves the block absent (consumers degrade to user_axis).
        _tier2_exposure = None
        try:
            from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                _resolve_tier2_exposure_for_graph,
                load_attack_graph,
            )

            _tier2_graph = _graph
            if not isinstance(_tier2_graph, dict):
                _tier2_graph = load_attack_graph(_kpi_shell, domain)
            _ratio = _resolve_tier2_exposure_for_graph(_tier2_graph)
            if _ratio is not None and _ratio.available:
                _tier2_exposure = _ratio.as_dict()
        except Exception as _tier2_exc:  # noqa: BLE001
            if print_exception is not None:
                print_exception(exception=_tier2_exc)
            _tier2_exposure = None

        # Resolve the ACTUAL materialization-coverage signal from the already-
        # stamped memory-gate block (sampled/bounded), NOT from a count heuristic.
        # Only a genuinely sampled/bounded run flips the effective figures to
        # reachability; a completed DFS (even one that returned 0 paths) stays
        # "complete" and reports k. Best-effort: any failure leaves it unstamped
        # (the consumer then defaults to "complete").
        _coverage_mode = "complete"
        try:
            from adscan_core.reporting.technical_report import (  # noqa: PLC0415
                read_attack_path_coverage,
            )
            from adscan_internal.services.chokepoint_cardinality import (  # noqa: PLC0415
                resolve_choke_bounded,
            )

            _engine_marker_bounded = (
                str(getattr(shell, "_attack_path_engine_used", "") or "").strip().lower()
                == "fallback"
            )
            # Read the coverage declaration of the computation that produced THESE
            # paths, not the one the in-memory report entry happened to carry. The
            # entry was loaded before the compute ran, so its block describes the
            # PREVIOUS run — which is how a workspace that sampled once kept
            # rendering as sampled for every later, completed render.
            _coverage_entry: dict[str, Any] = domain_data
            _persisted_coverage = read_attack_path_coverage(_kpi_shell, domain)
            if _persisted_coverage is not None:
                _coverage_entry = {"attack_path_coverage": _persisted_coverage}
            if resolve_choke_bounded(
                _coverage_entry, engine_marker_bounded=_engine_marker_bounded
            ):
                _coverage_mode = "sampled"
        except Exception as _cov_exc:  # noqa: BLE001 - coverage read is best-effort
            if print_exception is not None:
                print_exception(exception=_cov_exc)

        # Each account's Compromise Reach over the graph (layer 1): the account
        # figures of every class read it. Best-effort: without it the figures
        # come from the listed routes alone, as before.
        _reach_accounts = None
        try:
            from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                load_attack_graph as _load_graph_for_reach,
            )
            from adscan_internal.services.object_reach import (  # noqa: PLC0415
                account_reach_index,
            )

            _reach_graph = _graph if isinstance(_graph, dict) else _load_graph_for_reach(_kpi_shell, domain)
            if isinstance(_reach_graph, dict) and _reach_graph.get("nodes"):
                _reach_accounts = account_reach_index(_reach_graph)
        except Exception as _reach_idx_exc:  # noqa: BLE001
            if print_exception is not None:
                print_exception(exception=_reach_idx_exc)
            _reach_accounts = None

        _kpis = compute_exposure_kpis(
            records,
            domain_user_count=_user_count,
            domain_users=_domain_users_names,
            excluded_users=_population.sorted_excluded() or None,
            population_tier_breakdown=resolve_population_tier_breakdown(
                _kpi_shell, domain, _population
            ),
            executions=_executions or None,
            computed_at=computed_at or None,
            reachability=_reachability,
            tier2_exposure=_tier2_exposure,
            coverage_mode=_coverage_mode,
            excluded_relations=_excluded_relations_for(domain_data),
            object_reach_accounts=_reach_accounts,
        )
        domain_data["exposure_kpis"] = _kpis
        record_exposure_kpis(
            SimpleNamespace(current_workspace_dir=workspace_dir),
            domain,
            kpis=_kpis,
        )
    except Exception as exc:  # noqa: BLE001 - persistence is best-effort, never fatal
        if telemetry is not None:
            telemetry.capture_exception(exc)
        if print_exception is not None:
            print_exception(exception=exc)


#: How many top contributing paths to surface for explainability.
_TOP_CONTRIBUTORS: int = 8


# --------------------------------------------------------------------------- #
# Output model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ExposureContributor:
    """One attack path contributing to the exposure score (explainability)."""

    start: str
    target: str
    proof_state: str
    hops: int
    primary_vector: str
    weight: float


@dataclass(frozen=True)
class ExposureScore:
    """The AD Exposure Score and its honest breakdown.

    ``overall_pct`` is the headline; ``proven_pct`` is the AEV "demonstrated"
    figure (always ``<= overall_pct``). ``by_class`` explains which compromise
    classes drive the number; ``top_contributors`` lists the heaviest paths;
    ``explanation`` is an auditor-grade one-paragraph "why this number".
    """

    overall_pct: float
    proven_pct: float
    by_class: dict[str, float]
    reachable_tier0: int
    total_tier0: int | None
    top_contributors: list[ExposureContributor] = field(default_factory=list)
    explanation: str = ""
    scope: str = "domain"
    computed_at: str = ""
    scan_id: str | None = None
    workspace: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe representation for ``technical_report.json`` / the API."""
        return {
            "overall_pct": round(self.overall_pct, 1),
            "proven_pct": round(self.proven_pct, 1),
            "by_class": {k: round(v, 1) for k, v in self.by_class.items()},
            "reachable_tier0": self.reachable_tier0,
            "total_tier0": self.total_tier0,
            "top_contributors": [
                {
                    "start": c.start,
                    "target": c.target,
                    "proof_state": c.proof_state,
                    "hops": c.hops,
                    "primary_vector": c.primary_vector,
                    "weight": round(c.weight, 3),
                }
                for c in self.top_contributors
            ],
            "explanation": self.explanation,
            "scope": self.scope,
            "computed_at": self.computed_at,
            "scan_id": self.scan_id,
            "workspace": self.workspace,
        }


# --------------------------------------------------------------------------- #
# Scoring primitives
# --------------------------------------------------------------------------- #


def _proof_base(status: str, record: Mapping[str, Any]) -> float | None:
    """Return the EVIDENCE-axis base for a path, or ``None`` to exclude it.

    Handles the ``blocked`` marker gate: a ``blocked`` path carrying the
    ``dangerous_destructive`` marker is a safety abstention over a
    CONFIRMED-precondition avenue (e.g. Zerologon whose over-the-wire bypass we
    PROVED, stopping before the destructive reset), so it scores ABOVE a purely
    LDAP-derived theoretical path (:data:`_CONFIRMED_DESTRUCTIVE_BASE`). A bare
    ``blocked`` (no marker) is an un-executed but supported avenue — no negative
    signal — so it is theoretical-tier, NOT attempted-tier. Every other status
    maps straight through ``_PROOF_WEIGHT`` (unknown → theoretical base, since it
    IS a supported Tier-0 path).
    """
    key = (status or "").strip().lower()
    if key == "blocked":
        marker = str(record.get("blocked_kind") or "").strip().lower()
        if marker == "dangerous_destructive":
            return _CONFIRMED_DESTRUCTIVE_BASE
        return _PROOF_WEIGHT["blocked"]
    if key in _PROOF_WEIGHT:
        return _PROOF_WEIGHT[key]
    return _PROOF_WEIGHT["theoretical"]


def _path_exploitability(record: Mapping[str, Any]) -> float:
    """Return P(a capable attacker executes this path) as the per-step product.

    Reads each of the path's ``relations``, looks up the technique's
    ``compromise_effort`` (``attack_step_catalog`` SSOT via
    ``classify_relation_support``), maps it to a rate, and MULTIPLIES across the
    actionable steps. ``context`` steps (MemberOf/Contains/GpLink — structural,
    no attacker action) are skipped. The product encodes length: more hops →
    lower weight, each weighted by its real difficulty (replaces ``ease_weight``).
    An all-context / relation-less path is deterministic (1.0).
    """
    relations = record.get("relations")
    if not isinstance(relations, list) or not relations:
        return 1.0
    product = 1.0
    saw_actionable = False
    for rel in relations:
        raw = str(rel or "")
        support = classify_relation_support(raw)
        if support.kind == "context":
            continue  # structural (MemberOf/Contains/GpLink) — no attacker action
        saw_actionable = True
        key = raw.strip().lower()
        rate = _RELATION_EXPLOITABILITY.get(key)
        if rate is None:
            # Fallback: the catalog compromise_effort mapping (coarser).
            effort = (support.compromise_effort or "other").strip().lower()
            rate = _EFFORT_TO_EXPLOITABILITY.get(
                effort, _EFFORT_TO_EXPLOITABILITY["other"]
            )
        product *= rate
    return product if saw_actionable else 1.0


def _is_proven_status(status: str) -> bool:
    """Return whether a status demonstrably reached the Tier-0 target.

    Cross-checks the canonical :class:`PathState` so the proven set stays in
    lock-step with the engine's own ``is_proven`` notion for the reached states.
    """
    value = (status or "").strip().lower()
    if value in _PROVEN_STATUSES:
        return True
    try:
        return PathState(value) is PathState.DOMAIN_COMPROMISED
    except ValueError:
        return False


def _record_hops(record: Mapping[str, Any]) -> int:
    """Return the executable hop count of a path record (>=1)."""
    raw = record.get("length")
    if isinstance(raw, int):
        return max(1, raw)
    if isinstance(raw, str) and raw.strip().isdigit():
        return max(1, int(raw.strip()))
    relations = record.get("relations")
    if isinstance(relations, list) and relations:
        return max(1, len(relations))
    return 1


def _is_tier0_target(record: Mapping[str, Any]) -> bool:
    """Return whether a path's terminal IS domain compromise (Tier-0).

    Strict by design: the canonical ``compromise_class`` is the authority
    (always stamped by ``apply_path_based_classification``). Only
    ``domain_breaker``, ``tier0_control`` and ``tier0_foothold`` count here: a
    path terminating at a ``privileged_escalator`` / ``compromise_enabler`` group
    (GPCO, Cert Publishers, DnsAdmins, …) is NOT domain compromise on its own
    and must NOT inflate the headline, even though such a group is Tier-0 in
    BloodHound. (Using the looser ``is_tier_zero`` flag here would wrongly pull
    enabler paths into the score — observed on Essos with JORAH.MORMONT.)

    Falls back to ``outcome_class`` only when ``compromise_class`` is absent
    (legacy records pre-dating the stamping).
    """
    cls = str(record.get("compromise_class") or "").strip().lower()
    if cls:
        return cls in _TIER0_COMPROMISE_CLASSES
    return str(record.get("outcome_class") or "").strip().lower() in {
        "direct_compromise",
        "tier0_foothold",
    }


def _primary_vector(record: Mapping[str, Any]) -> str:
    """Best-effort human label for the path's defining technique."""
    relations = record.get("relations")
    if isinstance(relations, list):
        # Last non-membership relation is the one that actually grants Tier-0.
        for rel in reversed(relations):
            r = str(rel or "").strip()
            if r and r.lower() not in {"memberof", "member of"}:
                return r
    return str(record.get("target_terminal_class") or "unknown")


def _union(weights: Sequence[float]) -> float:
    """Saturating union: ``1 - Π (1 - w)``. Empty → 0.0."""
    product = 1.0
    for w in weights:
        product *= 1.0 - max(0.0, min(1.0, w))
    return 1.0 - product


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def compute_exposure_score(
    summaries: Sequence[Mapping[str, Any]],
    *,
    scope: str = "domain",
    total_tier0: int | None = None,
    scan_id: str | None = None,
    workspace: str | None = None,
    computed_at: str | None = None,
) -> ExposureScore:
    """Compute the :class:`ExposureScore` from attack-path summaries.

    Args:
        summaries: Attack-path summary records from
            ``get_attack_path_summaries(...)`` (already computed — NOT
            recomputed here). Each is a mapping with at least ``status``,
            ``length``, ``compromise_class``/``outcome_class``, ``source``,
            ``target``, ``relations``.
        scope: The start-set scope these summaries were computed for
            (``"domain"`` for the low-priv headline, ``"owned"`` for the
            post-foothold view). Recorded on the result for context.
        total_tier0: Total number of Tier-0 targets in the domain (for the
            ``reachable / total`` display stat). ``None`` if not supplied.
        scan_id, workspace, computed_at: provenance metadata. ``computed_at``
            defaults to ``utcnow`` ISO-8601 when not given.

    Returns:
        A fully-populated, JSON-serialisable :class:`ExposureScore`.
    """
    stamp = computed_at or datetime.now(timezone.utc).isoformat()

    # Weight every included Tier-0 path. Each entry: (weight, is_proven, record).
    weighted: list[tuple[float, bool, Mapping[str, Any]]] = []
    for rec in summaries:
        if not isinstance(rec, Mapping):
            continue
        if not _is_tier0_target(rec):
            continue
        status = str(rec.get("status") or "theoretical").strip().lower()
        base = _proof_base(status, rec)
        if base is None:  # unsupported / unavailable / closed_by_configuration
            continue
        proven = _is_proven_status(status)
        # Proven paths override to their base (1.0): demonstrated compromise beats
        # the technique prior. Everything else = evidence × per-step exploitability.
        w = base if proven else base * _path_exploitability(rec)
        if w <= 0.0:
            continue
        weighted.append((w, proven, rec))

    overall = _union([w for w, _, _ in weighted]) * 100.0
    proven = _union([w for w, is_p, _ in weighted if is_p]) * 100.0

    # Per-compromise-class breakdown (union restricted to each class).
    by_class: dict[str, float] = {}
    for cls in _KPI_COMPROMISE_CLASSES:
        cls_weights = [
            w
            for w, _, rec in weighted
            if str(rec.get("compromise_class") or "").strip().lower() == cls
        ]
        by_class[cls] = _union(cls_weights) * 100.0

    reachable_targets = {
        str(rec.get("target") or "").strip().upper()
        for _, _, rec in weighted
        if str(rec.get("target") or "").strip()
    }
    reachable_tier0 = len(reachable_targets)

    top = sorted(weighted, key=lambda t: t[0], reverse=True)[:_TOP_CONTRIBUTORS]
    top_contributors = [
        ExposureContributor(
            start=str(rec.get("source") or ""),
            target=str(rec.get("target") or ""),
            proof_state=str(rec.get("status") or "theoretical"),
            hops=_record_hops(rec),
            primary_vector=_primary_vector(rec),
            weight=w,
        )
        for w, _, rec in top
    ]

    explanation = _build_explanation(
        overall=overall,
        proven=proven,
        reachable_tier0=reachable_tier0,
        total_tier0=total_tier0,
        path_count=len(weighted),
        proven_count=sum(1 for _, is_p, _ in weighted if is_p),
        scope=scope,
    )

    return ExposureScore(
        overall_pct=overall,
        proven_pct=proven,
        by_class=by_class,
        reachable_tier0=reachable_tier0,
        total_tier0=total_tier0,
        top_contributors=top_contributors,
        explanation=explanation,
        scope=scope,
        computed_at=stamp,
        scan_id=scan_id,
        workspace=workspace,
    )


def _build_explanation(
    *,
    overall: float,
    proven: float,
    reachable_tier0: int,
    total_tier0: int | None,
    path_count: int,
    proven_count: int,
    scope: str,
) -> str:
    """Return an auditor-grade one-paragraph 'why this number'."""
    if path_count == 0:
        return (
            "Exposure 0%: no supported attack path (proven or theoretical) from "
            "a low-privilege foothold to any Tier-0 / Domain Admin target was "
            "found in this scan."
        )
    start_label = (
        "an already-compromised principal"
        if scope == "owned"
        else "a low-privilege user"
    )
    tier0_label = (
        f"{reachable_tier0} of {total_tier0} Tier-0 targets"
        if total_tier0
        else f"{reachable_tier0} Tier-0 target(s)"
    )
    proven_clause = (
        f"{proven_count} of these were demonstrably executed end-to-end "
        f"(Proven Exposure {proven:.0f}%)."
        if proven_count
        else "none of these have been executed yet (Proven Exposure 0%); the "
        "figure reflects theoretical, LDAP-derived paths."
    )
    return (
        f"Exposure {overall:.0f}%: {path_count} supported attack path(s) reach "
        f"{tier0_label} from {start_label}. Paths weigh more the more we proved "
        f"them and the more executable their techniques are (a deterministic "
        f"one-hop control edge outweighs a multi-step or crack-dependent chain); "
        f"the score saturates as paths multiply. {proven_clause} "
        "0% is reached only when every such path is remediated."
    )


__all__ = [
    "DomainUserReach",
    "ExposureScore",
    "ExposureContributor",
    "compute_exposure_score",
    "compute_exposure_kpis",
    "stamp_exposure_kpis_for_domain",
    "derive_domain_user_reach",
]
