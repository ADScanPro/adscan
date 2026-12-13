"""Every number behind one grade, so the annex can show the arithmetic.

The severity annex prints worked examples a third party recomputes by hand from
the published tables alone (second auditor review B2). This module returns the
intermediate values of :func:`grade_instance` for one vector, reading the same
tables, so the printed arithmetic and the grade cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass

from adscan_core.severity_model.instance import (
    PLACED_RULES,
    InstanceGrade,
    adjusted_exploitability,
    grade_instance,
    is_proven,
)
from adscan_core.severity_model.tables import (
    BAND_SPANS,
    CONTROL_WEIGHT,
    DISCLOSURE_TECHNIQUES,
    JUMP_WEIGHT,
    REACH_WEIGHT,
    Band,
    Jump,
)
from adscan_core.severity_model.vector import decode


@dataclass(frozen=True)
class GradeExplanation:
    """The factors, the raw value and how the band and score were reached."""

    vector: str
    technique_label: str
    jump_weight: float
    control_weight: float
    reach_weight: float
    exploitability_table: float
    exploitability: float
    proven: bool
    likelihood: float
    #: ``100 × jump × access × reach × likelihood`` before rounding.
    raw_exact: float
    raw: float
    rule: str
    band: Band
    score: float
    #: True when a band rule fixed the band and the score was placed inside it;
    #: False when the band is the one the raw value falls in.
    placed: bool
    band_low: float
    band_high: float
    #: True for an unauthenticated disclosure: ``jump_weight`` then holds the
    #: disclosure's own impact weight (there is no tier jump).
    disclosure: bool = False


def explain(vector: str) -> GradeExplanation:
    """Explain the grade of one vector (it must be a graded instance)."""
    facts = decode(vector)
    grade = grade_instance(facts)
    if not isinstance(grade, InstanceGrade):
        raise ValueError(f"{vector!r} is not graded by the model")
    technique = grade.technique
    low, high = BAND_SPANS[grade.band]
    disclosure = facts.jump is Jump.DISCLOSURE
    impact = DISCLOSURE_TECHNIQUES[technique.key][0] if disclosure else JUMP_WEIGHT[facts.jump]
    return GradeExplanation(
        vector=grade.vector,
        technique_label=technique.label,
        jump_weight=impact,
        control_weight=CONTROL_WEIGHT[technique.control],
        reach_weight=REACH_WEIGHT[facts.reach],
        exploitability_table=technique.exploitability,
        exploitability=adjusted_exploitability(technique, facts),
        proven=is_proven(facts),
        likelihood=grade.likelihood,
        raw_exact=round(
            100.0
            * impact
            * CONTROL_WEIGHT[technique.control]
            * REACH_WEIGHT[facts.reach]
            * grade.likelihood,
            4,
        ),
        raw=grade.raw,
        rule=grade.rule,
        band=grade.band,
        score=grade.score,
        placed=grade.rule in PLACED_RULES,
        band_low=low,
        band_high=high,
        disclosure=disclosure,
    )
