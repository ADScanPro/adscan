"""Reverse index of month and season words, read from the locale packs.

The analyzer needs the inverse of ``calendar_words.month_words`` /
``season_words``: given a run of letters from a password (``Verano``, ``Maerz``),
which month or season, in which language. The words come only from the packs
(``adscan_core.password_locales``); this module keeps no list of its own. English
is always indexed (the base pack every estate gets).

Stdlib only.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from adscan_core.password_locales.calendar_words import ascii_fold
from adscan_core.password_patterns.model import PieceKind


@dataclass(frozen=True)
class CalendarMatch:
    """A month or season word recognised in a password."""

    kind: PieceKind  # MONTH or SEASON
    value: int  # month 1..12, or season index 0..3
    language: str  # pack code


_LOCK = threading.Lock()
_cache: tuple[int, dict[str, CalendarMatch]] | None = None


def _fold_key(word: str) -> str:
    """Lower-case, accent-free lookup key for a calendar spelling, or ``""``."""
    folded = ascii_fold(word)
    base = (folded or word).strip().lower()
    return base if base.isalpha() else ""


def _build_index() -> dict[str, CalendarMatch]:
    """Fold-key -> match over every registered pack plus English, English last.

    A spelling shared by two languages keeps the FIRST pack that declared it
    (registry order), so a recognised language is stable. English is indexed
    last so a localised month never loses to the English spelling.
    """
    from adscan_core.directory_locale.registry import directory_locales  # noqa: PLC0415
    from adscan_core.password_locales import base_pack  # noqa: PLC0415

    index: dict[str, CalendarMatch] = {}
    registered = [locale.password_pack for locale in directory_locales() if locale.password_pack is not None]
    packs = [*registered, base_pack()]
    for pack in packs:
        for month_index, spellings in enumerate(pack.months, start=1):
            for spelling in spellings:
                key = _fold_key(spelling)
                if key and len(key) >= 3 and key not in index:
                    index[key] = CalendarMatch(PieceKind.MONTH, month_index, pack.code)
        for season_index, spellings in enumerate(pack.seasons):
            for spelling in spellings:
                key = _fold_key(spelling)
                if key and len(key) >= 3 and key not in index:
                    index[key] = CalendarMatch(PieceKind.SEASON, season_index, pack.code)
    return index


def _index() -> dict[str, CalendarMatch]:
    """The reverse index, cached per directory-locale registry generation."""
    global _cache
    from adscan_core.directory_locale.registry import registry_generation  # noqa: PLC0415

    generation = registry_generation()
    cached = _cache
    if cached is not None and cached[0] == generation:
        return cached[1]
    with _LOCK:
        cached = _cache
        if cached is None or cached[0] != generation:
            cached = (generation, _build_index())
            _cache = cached
        return cached[1]


def match_calendar_word(token: str) -> CalendarMatch | None:
    """The month or season a run of letters names, over every language, or ``None``."""
    key = _fold_key(token)
    if not key or len(key) < 3:
        return None
    return _index().get(key)


__all__ = ["CalendarMatch", "match_calendar_word"]
