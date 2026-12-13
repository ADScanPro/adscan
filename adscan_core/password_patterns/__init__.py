"""Password-shape analyzer: split a password into typed pieces, a template and a
verdict, and fill a template for another account.

The single detector of a password's shape, shared by the spraying engine, the
cracking tiers, the report and the web backend. Stdlib only: it reads the locale
packs (``adscan_core.password_locales``) and the directory-locale registry, and
imports nothing from ``adscan_internal``.

The ``analyze`` / ``instantiate`` entry points and the year SSOT
(``adscan_core.password_patterns.years``) are re-exported here. The "random vs
human" verdict is behind a pluggable detector (``set_randomness_detector``).
"""

from __future__ import annotations

from adscan_core.password_patterns.analyzer import analyze
from adscan_core.password_patterns.calendar_index import CalendarMatch, match_calendar_word
from adscan_core.password_patterns.instantiate import instantiate
from adscan_core.password_patterns.keyboard_walk import is_keyboard_walk
from adscan_core.password_patterns.model import (
    AccountContext,
    PREDICTABLE_VERDICTS,
    PasswordAnalysis,
    PasswordContext,
    PasswordTemplate,
    Piece,
    PieceKind,
    SPRAYABLE_VERDICTS,
    TemplateSlot,
    Verdict,
)
from adscan_core.password_patterns.randomness import (
    BigramRandomnessDetector,
    RandomnessDetector,
    RandomnessResult,
    get_randomness_detector,
    set_randomness_detector,
)
from adscan_core.password_patterns.years import (
    PasswordYearCandidate,
    epoch_seconds_to_year,
    epoch_seconds_to_year_month,
    extract_password_year_candidates,
    extract_password_years,
    replace_password_year,
    replace_password_year_candidate,
)

__all__ = [
    "AccountContext",
    "BigramRandomnessDetector",
    "CalendarMatch",
    "PREDICTABLE_VERDICTS",
    "PasswordAnalysis",
    "PasswordContext",
    "PasswordTemplate",
    "PasswordYearCandidate",
    "Piece",
    "PieceKind",
    "RandomnessDetector",
    "RandomnessResult",
    "SPRAYABLE_VERDICTS",
    "TemplateSlot",
    "Verdict",
    "analyze",
    "epoch_seconds_to_year",
    "epoch_seconds_to_year_month",
    "extract_password_year_candidates",
    "extract_password_years",
    "get_randomness_detector",
    "instantiate",
    "is_keyboard_walk",
    "match_calendar_word",
    "replace_password_year",
    "replace_password_year_candidate",
    "set_randomness_detector",
]
