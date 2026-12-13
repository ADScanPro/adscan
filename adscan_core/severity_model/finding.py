"""A finding's grade from its instances: the worst one, the reason and the distribution."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from adscan_core.severity_model.instance import InstanceGrade, NotAFinding
from adscan_core.severity_model.tables import BAND_ORDER, MODEL_VERSION, Band

#: Finding ``details`` key carrying one entry per graded instance:
#: ``{"vector", "from", "to", "relation"}``, written by the engine
#: (``instance_severity_facts``) and graded at the stamp seam.
SEVERITY_INSTANCES_DETAIL_KEY = "severity_instances"


@dataclass(frozen=True)
class FindingGrade:
    """The grade of a step-finding over all of its instances."""

    worst: InstanceGrade
    distribution: dict[str, int]
    instance_count: int
    not_a_finding: int = 0
    model_version: str = MODEL_VERSION
    instances: tuple[InstanceGrade, ...] = field(default_factory=tuple)

    @property
    def band(self) -> Band:
        """The finding's band (its worst instance's)."""
        return self.worst.band

    @property
    def score(self) -> float:
        """The finding's internal 0-100 score (its worst instance's)."""
        return self.worst.score

    def stamp(self) -> dict[str, object]:
        """The fields a finding record carries (spec section 6)."""
        worst = self.worst
        return {
            "adscan_severity": worst.band.value,
            "adscan_severity_score": int(round(worst.score)),
            "adscan_severity_model": self.model_version,
            "adscan_severity_vector": worst.vector,
            "adscan_severity_reason": {
                "rule": worst.rule,
                "technique": worst.technique.key,
                "jump": worst.facts.jump.value,
                "control": worst.technique.control.value,
                "reach": worst.facts.reach.value,
                "evidence": worst.facts.evidence.value,
            },
            "adscan_severity_distribution": dict(self.distribution),
        }


def grade_finding(grades: Iterable[InstanceGrade | NotAFinding]) -> FindingGrade | None:
    """Take the worst instance, count every instance by band.

    Returns ``None`` when no instance is a finding (every one was same-tier or
    from Tier 0): the caller keeps the finding's existing rating.
    """
    graded: list[InstanceGrade] = []
    skipped = 0
    for grade in grades:
        if isinstance(grade, InstanceGrade):
            graded.append(grade)
        else:
            skipped += 1
    if not graded:
        return None
    ordered = tuple(sorted(graded, key=lambda g: (g.order_key, g.vector), reverse=True))
    distribution = {band.value: 0 for band in reversed(BAND_ORDER)}
    for grade in graded:
        distribution[grade.band.value] += 1
    return FindingGrade(
        worst=ordered[0],
        distribution={k: v for k, v in distribution.items() if v},
        instance_count=len(graded),
        not_a_finding=skipped,
        instances=ordered,
    )
