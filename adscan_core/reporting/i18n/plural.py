"""CLDR plural rules, evaluated from their published text.

A language declares its plural rules exactly as CLDR publishes them
(``"one": "i = 1 and v = 0"``), so adding a language with more categories
(Polish ``few``/``many``, Arabic ``zero``/``two``) is data, never code.

Reports count whole things (routes, accounts, hosts), so the operands are those
of a non-negative integer: ``n = i`` and the fraction operands ``v w f t c e``
are all zero. The grammar is CLDR's (``and`` binds tighter than ``or``;
``=``/``!=`` against a list of values and ``a..b`` ranges; ``%`` modulus on an
operand). Sample annotations (``@integer …``) are ignored.

Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: CLDR category order. ``other`` is always present and always last.
CLDR_CATEGORIES: tuple[str, ...] = ("zero", "one", "two", "few", "many", "other")

_OPERANDS = frozenset("niwvftce")
_RELATION_RE = re.compile(r"^\s*(?P<operand>[a-z])\s*(?:%\s*(?P<mod>\d+))?\s*(?P<op>!=|=)\s*(?P<values>[\d.,\s]+?)\s*$")


@dataclass(frozen=True)
class _Relation:
    operand: str
    modulus: int | None
    negated: bool
    ranges: tuple[tuple[int, int], ...]

    def holds(self, n: int) -> bool:
        value = n if self.operand in ("n", "i") else 0
        if self.modulus is not None:
            value %= self.modulus
        inside = any(low <= value <= high for low, high in self.ranges)
        return not inside if self.negated else inside


def _parse_ranges(text: str) -> tuple[tuple[int, int], ...]:
    ranges: list[tuple[int, int]] = []
    for item in text.split(","):
        item = item.strip()
        if ".." in item:
            low, _, high = item.partition("..")
            if not (low.strip().isdigit() and high.strip().isdigit()):
                raise ValueError(f"bad range {item!r}")
            ranges.append((int(low), int(high)))
        elif item.isdigit():
            ranges.append((int(item), int(item)))
        else:
            raise ValueError(f"bad value {item!r}")
    return tuple(ranges)


def compile_rule(rule: str) -> tuple[tuple[_Relation, ...], ...]:
    """Parse one CLDR condition into OR-of-AND relations.

    Raises:
        ValueError: The text is not a CLDR integer plural condition.
    """
    condition = rule.split("@", 1)[0].strip()
    if not condition:
        raise ValueError("empty plural rule")
    alternatives: list[tuple[_Relation, ...]] = []
    for alternative in re.split(r"\bor\b", condition):
        relations: list[_Relation] = []
        for part in re.split(r"\band\b", alternative):
            match = _RELATION_RE.match(part)
            if not match or match.group("operand") not in _OPERANDS:
                raise ValueError(f"not a CLDR plural relation: {part.strip()!r} in {rule!r}")
            relations.append(
                _Relation(
                    operand=match.group("operand"),
                    modulus=int(match.group("mod")) if match.group("mod") else None,
                    negated=match.group("op") == "!=",
                    ranges=_parse_ranges(match.group("values")),
                )
            )
        alternatives.append(tuple(relations))
    return tuple(alternatives)


def rule_matches(compiled: tuple[tuple[_Relation, ...], ...], n: int) -> bool:
    """Whether a non-negative integer satisfies a compiled condition."""
    return any(all(relation.holds(n) for relation in alternative) for alternative in compiled)
