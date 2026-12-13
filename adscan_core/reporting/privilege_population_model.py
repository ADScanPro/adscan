"""How many privileged accounts is plausible for a domain of N accounts: the one SSOT.

Spec ``docs/superpowers/specs/2026-12-08-tier-policy-and-privilege-concentration-ssot.md``
(approved 2026-12-08). Every privileged-count or privileged-share threshold in the
engine, the report and the web reads this module; a structural guard
(``tests/unit/core/test_privilege_thresholds_go_through_the_model.py``) fails on a
second one.

Three questions, one model:

* **Concentration.** Is ``count`` accounts at a tier class plausible for a population
  of ``N``? :func:`concentration` grades it in five bands by the ratio of the count to
  the expected count, so the verdict has no cliff and needs no size buckets.
* **Role or population.** Is a group that holds an administrative right a ROLE (its
  members take the tier) or a POPULATION (members keep their own tier and the right is
  an exposure)? :func:`group_scope` decides by SIZE against the same expected count,
  never by name.
* **Concentrated access.** Is an access to Tier 0 held by more accounts than a role
  could explain? :func:`access_is_concentrated`.

The expected count grows SUBLINEARLY with N: Tier 0 is a handful of accounts in any
domain and grows by the logarithm of its size; Tier 1 is server administration, which
grows with the estate, by its square root. Small domains get a floor, so arithmetic on
a ten-account lab never reads as sprawl; large domains are judged in absolute terms,
so 400 Domain Admins in 20,000 accounts (2%) is still critical. A share guard covers a
large domain where a percentage is the clearer signal. The methodology annex prints
:func:`methodology_rows`, so the client can recompute every verdict.

Dependency-light (stdlib only): the web backend imports it.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

#: Bumped when a constant below changes; stamped next to every verdict.
MODEL_VERSION = "1.0"

TierClass = Literal["tier0_direct", "tier0", "tier1"]
Band = Literal["none", "low", "medium", "high", "critical"]

TIER_CLASSES: tuple[TierClass, ...] = ("tier0_direct", "tier0", "tier1")

#: Floor of the expected count per tier class (accounts), whatever N.
EXPECTED_FLOOR: dict[str, float] = {"tier0_direct": 3.0, "tier0": 4.0, "tier1": 5.0}
#: expected(tier0_direct) = max(3, 1 + 1.5 * log10 N)
TIER0_DIRECT_LOG_SLOPE = 1.5
#: expected(tier0) = max(4, 1 + 2.0 * log10 N), direct and escalation-capable together.
TIER0_LOG_SLOPE = 2.0
#: expected(tier1) = max(5, 2 + 0.5 * sqrt N)
TIER1_BASE = 2.0
TIER1_SQRT_SLOPE = 0.5

#: Upper edge of each band, as count / expected. Above the last edge: critical.
BAND_EDGES: tuple[tuple[float, Band], ...] = (
    (1.0, "none"),
    (2.0, "low"),
    (4.0, "medium"),
    (8.0, "high"),
)
BAND_ORDER: tuple[Band, ...] = ("none", "low", "medium", "high", "critical")

#: The share guard applies only from this population up, and only above the expected count.
SHARE_GUARD_MIN_POPULATION = 100
SHARE_GUARD_HIGH = 0.25
SHARE_GUARD_CRITICAL = 0.50

#: A group larger than ROLE_FACTOR times the expected count is a population.
ROLE_FACTOR = 2.0
#: A group covering at least this share of the domain (and at least MAJORITY_MIN_MEMBERS) is a population.
MAJORITY_SHARE = 0.50
MAJORITY_MIN_MEMBERS = 3

#: Concentration finding severity per band (``None``: no finding).
_BAND_SEVERITY: dict[str, str | None] = {
    "none": None,
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def _log10(population: int) -> float:
    return math.log10(max(1, int(population)))


def expected_privileged(tier_class: TierClass, population: int) -> float:
    """Return the plausible number of accounts at ``tier_class`` for ``population`` accounts."""
    if tier_class == "tier0_direct":
        value = 1.0 + TIER0_DIRECT_LOG_SLOPE * _log10(population)
    elif tier_class == "tier0":
        value = 1.0 + TIER0_LOG_SLOPE * _log10(population)
    elif tier_class == "tier1":
        value = TIER1_BASE + TIER1_SQRT_SLOPE * math.sqrt(max(0, int(population)))
    else:  # pragma: no cover - a typo is a programming error
        raise ValueError(f"unknown tier class: {tier_class!r}")
    return max(EXPECTED_FLOOR[tier_class], value)


def _band_for_ratio(ratio: float) -> Band:
    for edge, name in BAND_EDGES:
        if ratio <= edge:
            return name
    return "critical"


def _max_band(a: Band, b: Band) -> Band:
    return a if BAND_ORDER.index(a) >= BAND_ORDER.index(b) else b


@dataclass(frozen=True)
class ConcentrationVerdict:
    """One concentration verdict, with every input so the client can recompute it."""

    tier_class: str
    count: int
    population: int
    expected: float
    ratio: float
    share: float
    band: Band
    degenerate: bool = False
    share_guard: bool = False
    model_version: str = MODEL_VERSION

    @property
    def severity(self) -> str | None:
        """Finding severity for the band (``None`` when there is no finding)."""
        return band_severity(self.band)

    @property
    def is_finding(self) -> bool:
        return self.band != "none"

    def as_dict(self) -> dict[str, object]:
        return {
            "tier_class": self.tier_class,
            "count": self.count,
            "population": self.population,
            "expected": round(self.expected, 2),
            "ratio": round(self.ratio, 2),
            "share": round(self.share, 4),
            "band": self.band,
            "severity": self.severity,
            "degenerate": self.degenerate,
            "share_guard": self.share_guard,
            "model_version": self.model_version,
        }


def band_severity(band: str) -> str | None:
    """Return the finding severity of a band (``None``: no finding)."""
    return _BAND_SEVERITY.get(str(band or "none"), None)


def concentration(
    count: int,
    tier_class: TierClass,
    population: int,
    *,
    ordinary: int | None = None,
) -> ConcentrationVerdict:
    """Grade ``count`` accounts at ``tier_class`` in a domain of ``population`` accounts.

    ``ordinary`` is the number of accounts outside Tier 0 and Tier 1, when known; zero
    ordinary accounts with privileged ones present is the degenerate case (nothing left
    to compare against), graded critical.
    """
    count = max(0, int(count))
    population = max(0, int(population))
    expected = expected_privileged(tier_class, population)
    if count == 0 or population == 0:
        return ConcentrationVerdict(tier_class, count, population, expected, 0.0, 0.0, "none")
    ratio = count / expected
    share = count / population
    band = _band_for_ratio(ratio)
    share_guard = False
    if population >= SHARE_GUARD_MIN_POPULATION and count > expected:
        if share >= SHARE_GUARD_CRITICAL:
            guarded: Band = "critical"
        elif share >= SHARE_GUARD_HIGH:
            guarded = "high"
        else:
            guarded = "none"
        if BAND_ORDER.index(guarded) > BAND_ORDER.index(band):
            band, share_guard = guarded, True
    degenerate = ordinary is not None and int(ordinary) <= 0
    if degenerate:
        band = _max_band(band, "critical")
    return ConcentrationVerdict(
        tier_class, count, population, expected, ratio, share, band, degenerate, share_guard
    )


def role_cap(conferred: TierClass, population: int) -> float:
    """Largest group that still reads as a ROLE for the conferred tier."""
    base: TierClass = "tier1" if conferred == "tier1" else "tier0"
    return ROLE_FACTOR * expected_privileged(base, population)


@dataclass(frozen=True)
class GroupScope:
    """Whether a group holding a right is a ROLE or a POPULATION, and why."""

    role: bool
    reason: Literal["role", "symbolic_broad", "above_role_cap", "majority"]
    members: int
    population: int
    cap: float

    @property
    def population_sized(self) -> bool:
        return not self.role

    def as_dict(self) -> dict[str, object]:
        return {
            "scope": "role" if self.role else "population",
            "reason": self.reason,
            "members": self.members,
            "population": self.population,
            "role_cap": round(self.cap, 2),
            "model_version": MODEL_VERSION,
        }


def group_scope(
    member_count: int,
    conferred: TierClass,
    population: int,
    *,
    symbolic_broad: bool = False,
) -> GroupScope:
    """Decide ROLE vs POPULATION for a group conferring ``conferred`` (by size, never by name).

    ``symbolic_broad`` is the caller's verdict that the group is a well-known broad
    identity whose real membership cannot be enumerated (Domain Users, Authenticated
    Users, Everyone, Domain Computers): always a population.
    """
    members = max(0, int(member_count))
    population = max(0, int(population))
    cap = role_cap(conferred, population)
    if symbolic_broad:
        return GroupScope(False, "symbolic_broad", members, population, cap)
    if members > cap:
        return GroupScope(False, "above_role_cap", members, population, cap)
    if population and members >= MAJORITY_MIN_MEMBERS and members / population >= MAJORITY_SHARE:
        return GroupScope(False, "majority", members, population, cap)
    return GroupScope(True, "role", members, population, cap)


def access_is_concentrated(holders: int, population: int) -> bool:
    """Whether more accounts hold an access to Tier 0 than a role could explain."""
    return not group_scope(holders, "tier0", population).role


def methodology_rows(
    populations: tuple[int, ...] = (10, 100, 1_000, 10_000, 50_000),
) -> list[dict[str, object]]:
    """The table the methodology annex prints: expected counts, role caps, band edges."""
    rows: list[dict[str, object]] = []
    for population in populations:
        expected_t0 = expected_privileged("tier0", population)
        rows.append(
            {
                "population": population,
                "expected_tier0_direct": round(expected_privileged("tier0_direct", population), 1),
                "expected_tier0": round(expected_t0, 1),
                "expected_tier1": round(expected_privileged("tier1", population), 1),
                "role_cap_tier0": round(role_cap("tier0", population)),
                "role_cap_tier1": round(role_cap("tier1", population)),
                "tier0_band_edges": [round(expected_t0 * edge) for edge, _ in BAND_EDGES],
            }
        )
    return rows


__all__ = (
    "BAND_EDGES",
    "BAND_ORDER",
    "MODEL_VERSION",
    "SHARE_GUARD_MIN_POPULATION",
    "TIER_CLASSES",
    "ConcentrationVerdict",
    "GroupScope",
    "access_is_concentrated",
    "band_severity",
    "concentration",
    "expected_privileged",
    "group_scope",
    "methodology_rows",
    "role_cap",
)
