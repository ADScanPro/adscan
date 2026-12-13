"""Enumerate the model's whole fact space (audit tool, property tests, site parity).

The space is finite, so every property is checked exhaustively and the public
calculator's port is proven equal over every vector, not a sample.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from itertools import product

from adscan_core.severity_model.applicability import is_applicable, takes_account_facts
from adscan_core.severity_model.facts import AccountFacts, InstanceFacts
from adscan_core.severity_model.instance import InstanceGrade, grade_instance
from adscan_core.severity_model.tables import (
    CREDENTIAL_EXPOSURE_TECHNIQUES,
    DISCLOSURE_TECHNIQUES,
    JUMP_ORDER,
    REACH_ORDER,
    Evidence,
    Jump,
)

_ACCOUNT_FIELDS = ("cracked", "aes_only", "old_password", "wordlist_failed", "managed_password", "verified")


def techniques() -> list[str]:
    """Every technique the profile knows, plus the disclosures, sorted."""
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415

    return sorted(set(TECHNIQUE_PROFILE) | set(DISCLOSURE_TECHNIQUES))


def account_variants(technique: str, *, full: bool = True) -> list[AccountFacts | None]:
    """``None`` plus, for an account-graded technique, every account-fact combination."""
    if not takes_account_facts(technique):
        return [None]
    if not full:
        return [None, AccountFacts(cracked=True), AccountFacts(wordlist_failed=True)]
    # The all-false combination grades and encodes exactly like ``None``.
    return [None] + [
        AccountFacts(**dict(zip(_ACCOUNT_FIELDS, bits, strict=True)))
        for bits in product((False, True), repeat=len(_ACCOUNT_FIELDS))
        if any(bits)
    ]


def _all_combinations(*, full_accounts: bool) -> Iterator[InstanceFacts]:
    for technique in techniques():
        if technique in DISCLOSURE_TECHNIQUES:
            jumps = [Jump.DISCLOSURE]
        else:
            jumps = [j for j in JUMP_ORDER if j is not Jump.LATERAL or technique in CREDENTIAL_EXPOSURE_TECHNIQUES]
        for jump, reach, evidence in product(jumps, REACH_ORDER, tuple(Evidence)):
            for account in account_variants(technique, full=full_accounts):
                yield InstanceFacts(technique=technique, jump=jump, reach=reach, evidence=evidence, account=account)


def iter_space(*, full_accounts: bool = True, applicable_only: bool = True) -> Iterator[InstanceFacts]:
    """Every combination the product can emit (invalid ones excluded by default).

    ``applicable_only=False`` yields the whole cartesian space, including the
    combinations the engine never produces (``is_applicable`` is False) — the
    audit tool uses it to list them apart.
    """
    for facts in _all_combinations(full_accounts=full_accounts):
        if applicable_only and not is_applicable(facts):
            continue
        yield facts


def iter_inapplicable(*, full_accounts: bool = True) -> Iterator[InstanceFacts]:
    """The combinations the product never emits (review item 10)."""
    for facts in _all_combinations(full_accounts=full_accounts):
        if not is_applicable(facts):
            yield facts


def graded_space(*, full_accounts: bool = True, applicable_only: bool = True) -> list[InstanceGrade]:
    """Grades of the emittable space (every member is a finding: no ``NONE`` jump)."""
    out: list[InstanceGrade] = []
    for facts in iter_space(full_accounts=full_accounts, applicable_only=applicable_only):
        grade = grade_instance(facts)
        assert isinstance(grade, InstanceGrade)
        out.append(grade)
    return out


def parity_digest(*, full_accounts: bool = True) -> str:
    """sha256 over ``vector=band:score`` of the emittable space (site parity)."""
    lines = sorted(f"{g.vector}={g.band.value}:{g.score:.1f}" for g in graded_space(full_accounts=full_accounts))
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
