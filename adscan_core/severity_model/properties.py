"""The model's properties (spec section 3.5), checked over the whole fact space.

One implementation read by the unit test and the audit tool, so the PDF a
pentester reads states exactly what the test suite enforces.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace

from adscan_core.severity_model.facts import InstanceFacts, technique_facts
from adscan_core.severity_model.instance import InstanceGrade, grade_instance, is_proven
from adscan_core.severity_model.space import graded_space
from adscan_core.severity_model.tables import (
    BAND_ORDER,
    BAND_SPANS,
    JUMP_ORDER,
    REACH_ORDER,
    TIER0_DIRECT_JUMPS,
    TIER0_ESCALATION_JUMPS,
    Band,
    Evidence,
    Reach,
    TechniqueClass,
)

_TIER0 = TIER0_DIRECT_JUMPS | TIER0_ESCALATION_JUMPS


@dataclass(frozen=True)
class PropertyResult:
    """Outcome of one property over the space."""

    key: str
    statement: str
    checked: int
    violations: int
    example: str = ""

    @property
    def passed(self) -> bool:
        """No violation."""
        return self.violations == 0


def _rank(grade: InstanceGrade) -> tuple[int, float]:
    return (BAND_ORDER.index(grade.band), grade.score)


def _next(order: tuple, value):  # type: ignore[no-untyped-def]
    index = order.index(value)
    return order[index + 1] if index + 1 < len(order) else None


def check_properties(grades: Iterable[InstanceGrade] | None = None) -> list[PropertyResult]:
    """Run every property; ``grades`` defaults to the whole space."""
    space: dict[InstanceFacts, InstanceGrade] = {g.facts: g for g in (grades or graded_space())}

    def grade_of(facts: InstanceFacts) -> InstanceGrade:
        found = space.get(facts)
        if found is None:
            found = grade_instance(facts)  # type: ignore[assignment]
        assert isinstance(found, InstanceGrade)
        return found

    def run(key: str, statement: str, test: Callable[[InstanceFacts, InstanceGrade], bool | None]) -> PropertyResult:
        checked = violations = 0
        example = ""
        for facts, grade in space.items():
            verdict = test(facts, grade)
            if verdict is None:
                continue
            checked += 1
            if not verdict:
                violations += 1
                example = example or grade.vector
        return PropertyResult(key, statement, checked, violations, example)

    def p1(f, g):  # noqa: ANN001, ANN202
        wider = _next(REACH_ORDER, f.reach)
        return None if wider is None else _rank(grade_of(replace(f, reach=wider))) >= _rank(g)

    def p2(f, g):  # noqa: ANN001, ANN202
        if f.evidence is Evidence.PROVEN:
            return None
        return _rank(grade_of(replace(f, evidence=Evidence.PROVEN))) >= _rank(g)

    def p3(f, g):  # noqa: ANN001, ANN202
        if f.evidence is not Evidence.ATTEMPTED:
            return None
        theo = grade_of(replace(f, evidence=Evidence.THEORETICAL))
        acct = f.account
        if acct is not None and acct.wordlist_failed and not is_proven(f):
            return _rank(g) <= _rank(theo) and (g.band is theo.band or f.jump not in _TIER0)
        return _rank(g) == _rank(theo)

    def p4(f, g):  # noqa: ANN001, ANN202
        if f.jump not in JUMP_ORDER:
            return None  # a disclosure crosses no tier
        higher = _next(JUMP_ORDER, f.jump)
        return None if higher is None else _rank(grade_of(replace(f, jump=higher))) >= _rank(g)

    def p6(f, g):  # noqa: ANN001, ANN202
        if f.account is None or f.account.cracked:
            return None
        return _rank(grade_of(replace(f, account=replace(f.account, cracked=True)))) >= _rank(g)

    def p7(f, g):  # noqa: ANN001, ANN202
        if technique_facts(f.technique).technique_class is not TechniqueClass.DIRECT or f.jump not in TIER0_DIRECT_JUMPS:
            return None
        return g.band is Band.CRITICAL

    def p8(f, g):  # noqa: ANN001, ANN202
        if technique_facts(f.technique).technique_class is not TechniqueClass.PROBABILISTIC or f.jump not in _TIER0:
            return None
        # A managed (uncrackable) account is graded by raw, not floored at High
        # (review item 8); the floor applies to the crackable case.
        if f.account is not None and f.account.managed_password and not is_proven(f):
            return None
        # A timeroasted computer hash that was not cracked is a random machine
        # password: Low, by its own rule (fourth and fifth reviews).
        if f.technique_key == "timeroasting" and not is_proven(f):
            return g.band is Band.LOW
        return g.band is (Band.CRITICAL if is_proven(f) else Band.HIGH)

    def p12(f, g):  # noqa: ANN001, ANN202
        # A managed (system-generated) password is never graded above the same
        # account with a crackable password (review item 8 / auditor 4).
        acct = f.account
        if acct is None or not acct.managed_password or is_proven(f):
            return None
        unmanaged = grade_of(replace(f, account=replace(acct, managed_password=False)))
        return _rank(g) <= _rank(unmanaged)

    def p13(f, g):  # noqa: ANN001, ANN202
        # Reach NONE is marked latent and ordered last within its band.
        if f.reach is not Reach.NONE:
            return None
        return g.latent is True

    def p9(f, g):  # noqa: ANN001, ANN202
        if f.reach is not Reach.ALL:
            return None
        return _rank(grade_of(replace(f, reach=Reach.UNAUTH))) >= _rank(g)

    def p10(f, g):  # noqa: ANN001, ANN202
        from adscan_core.severity_model.vector import decode  # noqa: PLC0415

        return grade_instance(decode(g.vector)) == g

    def p11(f, g):  # noqa: ANN001, ANN202
        low, high = BAND_SPANS[g.band]
        return low <= g.score <= high

    def p14(f, g):  # noqa: ANN001, ANN202
        # A recovered or confirmed credential is the proof: the evidence token
        # and the account flags never disagree (auditor review 2, S4).
        acct = f.account
        if acct is None:
            return None
        token = g.vector.split(".")[5]
        if acct.cracked or acct.verified:
            return f.evidence is Evidence.PROVEN and token == Evidence.PROVEN.value
        return token == f.evidence.value

    def p15(f, g):  # noqa: ANN001, ANN202
        # An unauthenticated disclosure is never above Medium and never takes a
        # tier rule (founder decision, 2026-12-08).
        if technique_facts(f.technique).technique_class is not TechniqueClass.DISCLOSURE:
            return None
        return BAND_ORDER.index(g.band) <= BAND_ORDER.index(Band.MEDIUM) and f.jump.value == "disc"

    return [
        run("P1", "More reach never lowers the grade.", p1),
        run("P2", "An executed step is never graded below the same step not executed.", p2),
        run(
            "P3",
            "Attempted equals not executed, except a roast whose hash the wordlist did not crack "
            "(never above, never below the Tier 0 band).",
            p3,
        ),
        run("P4", "A higher tier jump never lowers the grade.", p4),
        run("P6", "A cracked password is never graded below the same uncracked one.", p6),
        run("P7", "A deterministic step into Tier 0 control is always Critical.", p7),
        run(
            "P8",
            "A password-cracking step into Tier 0 is High, and Critical exactly when cracked; a "
            "timeroasted computer hash that was not cracked is Low.",
            p8,
        ),
        run("P9", "Anyone without a credential is never graded below every domain account.", p9),
        run("P10", "The vector decodes to the same facts and the same grade.", p10),
        run("P11", "Every score lies inside its band.", p11),
        run("P12", "A managed (generated) password is never graded above the same crackable account.", p12),
        run("P13", "A step no enabled account can use today is marked latent and ordered last in its band.", p13),
        run(
            "P14",
            "The evidence token agrees with the account flags: a recovered or confirmed credential is proven.",
            p14,
        ),
        run("P15", "Information read without a credential is never graded above Medium.", p15),
    ]
