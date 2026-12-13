"""Pure month/season + year password candidate generator for spraying.

No I/O, no network. Callable in L1 unit tests with any month/year. The output
is deterministic and lockout-aware by construction: the caller decides how many
candidates per user to spray (the spraying flow keeps its one-combo-per-user
safety boundary), and this module only produces the ordered candidate strings.

Why month/season patterns matter: forced-rotation policies push users toward
predictable "current period + year" passwords (``March2026!``, ``Spring2026``,
``Verano2026``, ``Herbst2026``).

The words come from the password packs, never from a table here: English is the
base pack, every other language is the pack its directory locale references
(``adscan_core.password_locales``), and which languages to use is decided by the
environment language profile. A language whose pack names no months (Taiwan
writes months as numbers) contributes nothing, so the account falls back to the
next language. Seasons depend on the hemisphere (``Otono`` for a March change in
Buenos Aires) and are left out entirely for a country that does not name them
(the tropics).
"""

from __future__ import annotations

from dataclasses import dataclass

from adscan_core.password_locales import pack_for_language
from adscan_core.password_locales.calendar_words import NORTH, month_words, season_words

# Trailing symbols appended to satisfy complexity policies, in priority order.
_SUFFIX_SYMBOLS: tuple[str, ...] = ("!", "@", "#")


@dataclass(frozen=True, slots=True)
class MonthSeasonCandidate:
    """One generated month/season + year password candidate.

    Attributes:
        password: The candidate string (e.g. ``March2026!``, ``Verano2026``).
        rule: Stable identifier for the transformation (e.g.
            ``month_en``, ``season_es_sym_!``). Used in manifests/telemetry;
            never shown to the operator.
        language: The profile language code of the base word (``en``, ``es``).
        kind: ``"month"`` or ``"season"``.
        priority: Stable rank (lower = tried first).
    """

    password: str
    rule: str
    language: str
    kind: str
    priority: int


def season_names_for_month(
    month: int, *, language: str, hemisphere: str = NORTH
) -> tuple[str, ...]:
    """Return the season word(s) for a month in the requested language.

    Args:
        month: Calendar month, 1..12.
        language: A profile language code (``en``, ``es``, ``de``...).
        hemisphere: ``N`` or ``S`` (the seasons shift six months south).

    Returns:
        The season words, most common first; empty when the month is out of
        range or the language names no seasons.
    """
    return season_words(pack_for_language(language), month, hemisphere)


def month_name(month: int, *, language: str) -> str:
    """Return the most common written form of ``month`` in ``language``, or ``""``."""
    words = month_words(pack_for_language(language), month)
    return words[0] if words else ""


def languages_with_calendar_words(languages: tuple[str, ...]) -> tuple[str, ...]:
    """The languages of ``languages`` whose pack names months or seasons, in order."""
    out: list[str] = []
    for code in languages:
        pack = pack_for_language(code)
        if pack is not None and (pack.months or pack.seasons) and code not in out:
            out.append(code)
    return tuple(out)


def generate_month_season_variations(
    *,
    month: int,
    year: int,
    languages: tuple[str, ...] = ("en",),
    include_symbols: bool = True,
    kinds: tuple[str, ...] = ("month", "season"),
    hemisphere: str = NORTH,
    uses_seasons: bool = True,
) -> list[MonthSeasonCandidate]:
    """Return deduplicated month/season + year candidates in stable order.

    The ordering front-loads the highest-hit-rate forms: the plain
    ``Word+Year`` token, then the complexity-satisfying ``Word+Year+symbol``
    forms, then the lowercase base-word variant. Languages are emitted in the
    order given; month before season. The same inputs always produce the same
    ordered list.

    Args:
        month: Calendar month, 1..12. Out-of-range months yield ``[]``.
        year: Four-digit year to append.
        languages: Profile language codes, in order (the profile's order; the
            default is English alone: a language is never assumed).
        include_symbols: When ``True`` also emit the ``!``/``@``/``#`` suffixed
            forms.
        kinds: Which candidate kinds to emit, in order: any of ``"month"`` and
            ``"season"``. Restricting to a single kind is how the spray coverage
            layer generates the ``month_year`` and ``season_year`` passes
            separately from ONE generator.
        hemisphere: The account's hemisphere, ``N`` or ``S``.
        uses_seasons: ``False`` for a country that does not name the four
            seasons: no season candidate is emitted.

    Returns:
        Deduplicated list of :class:`MonthSeasonCandidate` in stable order.
    """
    try:
        month_value = int(month)
    except (TypeError, ValueError):
        return []
    if not 1 <= month_value <= 12:
        return []
    want_month = "month" in kinds
    want_season = "season" in kinds and uses_seasons

    year_token = str(int(year))
    seen: set[str] = set()
    out: list[MonthSeasonCandidate] = []

    def _add(word: str, rule: str, language: str, kind: str) -> None:
        if not word:
            return
        password = f"{word}{year_token}"
        if password not in seen:
            seen.add(password)
            out.append(
                MonthSeasonCandidate(
                    password=password,
                    rule=rule,
                    language=language,
                    kind=kind,
                    priority=len(out),
                )
            )
        if include_symbols:
            for sym in _SUFFIX_SYMBOLS:
                sym_pw = f"{word}{year_token}{sym}"
                if sym_pw not in seen:
                    seen.add(sym_pw)
                    out.append(
                        MonthSeasonCandidate(
                            password=sym_pw,
                            rule=f"{rule}_sym_{sym}",
                            language=language,
                            kind=kind,
                            priority=len(out),
                        )
                    )

    def _emit(words: tuple[str, ...], kind: str, language: str) -> None:
        for index, word in enumerate(words):
            rule = f"{kind}_{language}" if index == 0 else f"{kind}_{language}_v{index}"
            _add(word, rule, language, kind)
            if word.lower() != word:
                _add(word.lower(), f"{rule}_lower", language, kind)

    codes = tuple(
        dict.fromkeys(str(code or "").strip().lower() for code in languages if code)
    )
    if want_month:
        for language in codes:
            _emit(
                month_words(pack_for_language(language), month_value), "month", language
            )
    if want_season:
        for language in codes:
            _emit(
                season_words(pack_for_language(language), month_value, hemisphere),
                "season",
                language,
            )
    return out


def month_season_passwords(
    *,
    month: int,
    year: int,
    languages: tuple[str, ...] = ("en",),
    include_symbols: bool = True,
    kinds: tuple[str, ...] = ("month", "season"),
    hemisphere: str = NORTH,
    uses_seasons: bool = True,
) -> list[str]:
    """Return just the candidate strings, in stable order (convenience wrapper)."""
    return [
        candidate.password
        for candidate in generate_month_season_variations(
            month=month,
            year=year,
            languages=languages,
            include_symbols=include_symbols,
            kinds=kinds,
            hemisphere=hemisphere,
            uses_seasons=uses_seasons,
        )
    ]
