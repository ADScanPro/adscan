"""Year tokens in a password: the single detector for the whole tree.

This is the SSOT for finding, replacing and dating year tokens. It used to live
in ``adscan_internal.services.password_year_variant_service``; that module is now
a thin wrapper that re-exports these symbols and keeps its shell/graph helpers.
There must be exactly one year detector (guard:
``tests/unit/core/test_password_year_detector_single_ssot.py``).

Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Literal

PasswordYearTokenKind = Literal["four_digit", "two_digit"]

#: A clear four-digit year: 1990-1999 or 2000-2039, not run into other digits.
FOUR_DIGIT_YEAR_RE = re.compile(r"(?<!\d)(20[0-3]\d|19[9]\d)(?!\d)")
#: A standalone two-digit year (20-39), only read when no full year is present.
TWO_DIGIT_YEAR_RE = re.compile(r"(?<!\d)([2-3]\d)(?!\d)")


@dataclass(frozen=True)
class PasswordYearCandidate:
    """One unambiguous year-like token found in a password."""

    token: str
    year: int
    kind: PasswordYearTokenKind


def extract_password_years(password: str) -> list[int]:
    """Extract distinct plausible four-digit years from a password, in order."""
    seen: set[int] = set()
    years: list[int] = []
    for match in FOUR_DIGIT_YEAR_RE.finditer(str(password or "")):
        year = int(match.group(1))
        if year not in seen:
            years.append(year)
            seen.add(year)
    return years


def extract_password_year_candidates(password: str) -> list[PasswordYearCandidate]:
    """Extract plausible year tokens from a password.

    Four-digit years are high-confidence and take priority. Two-digit years are
    only considered when no full year is present and the token is a standalone
    digit run such as ``25`` in ``Password25@``.
    """
    value = str(password or "")
    four_digit_candidates: list[PasswordYearCandidate] = []
    seen_four_digit_years: set[int] = set()
    for match in FOUR_DIGIT_YEAR_RE.finditer(value):
        token = match.group(1)
        year = int(token)
        if year in seen_four_digit_years:
            continue
        four_digit_candidates.append(PasswordYearCandidate(token=token, year=year, kind="four_digit"))
        seen_four_digit_years.add(year)
    if four_digit_candidates:
        return four_digit_candidates

    two_digit_candidates: list[PasswordYearCandidate] = []
    seen_two_digit_years: set[int] = set()
    for match in TWO_DIGIT_YEAR_RE.finditer(value):
        token = match.group(1)
        year = 2000 + int(token)
        if year in seen_two_digit_years:
            continue
        two_digit_candidates.append(PasswordYearCandidate(token=token, year=year, kind="two_digit"))
        seen_two_digit_years.add(year)
    return two_digit_candidates


def replace_password_year(password: str, old_year: int, new_year: int) -> str:
    """Replace one unambiguous four-digit year token in ``password``."""
    pattern = re.compile(rf"(?<!\d){re.escape(str(old_year))}(?!\d)")
    return pattern.sub(str(new_year), password, count=1)


def replace_password_year_candidate(password: str, candidate: PasswordYearCandidate, new_year: int) -> str:
    """Replace one year candidate while preserving its original token width."""
    replacement = str(new_year)[-2:] if candidate.kind == "two_digit" else str(new_year)
    pattern = re.compile(rf"(?<!\d){re.escape(candidate.token)}(?!\d)")
    return pattern.sub(replacement, password, count=1)


def epoch_seconds_to_year(value: object) -> int | None:
    """Convert BloodHound epoch-second ``pwdlastset`` values to a UTC year."""
    try:
        epoch_seconds = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if epoch_seconds <= 0:
        return None
    try:
        return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).year
    except (OSError, OverflowError, ValueError):
        return None


def epoch_seconds_to_year_month(value: object) -> tuple[int, int] | None:
    """Convert a ``pwdlastset`` epoch-second value to a UTC ``(year, month)``."""
    try:
        epoch_seconds = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if epoch_seconds <= 0:
        return None
    try:
        moment = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None
    return moment.year, moment.month


__all__ = [
    "FOUR_DIGIT_YEAR_RE",
    "TWO_DIGIT_YEAR_RE",
    "PasswordYearCandidate",
    "PasswordYearTokenKind",
    "epoch_seconds_to_year",
    "epoch_seconds_to_year_month",
    "extract_password_year_candidates",
    "extract_password_years",
    "replace_password_year",
    "replace_password_year_candidate",
]
