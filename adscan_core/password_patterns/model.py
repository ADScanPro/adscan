"""Typed shape of a password: pieces, template and verdict. Data only.

A password is split into typed PIECES (a year, a month or season word in any
registered language, the organisation word, a part of the account name, a
keyboard walk, digits, a trailing symbol, leftover literal text). From the
pieces come a TEMPLATE (``Welcome{year}!``, ``{season}{year}``) that keeps every
fixed part verbatim and parametrises the calendar slots, and a VERDICT about how
the password was chosen.

Stdlib only. No behaviour lives here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class PieceKind(str, Enum):
    """What one span of a password is."""

    YEAR = "year"
    MONTH = "month"
    SEASON = "season"
    ORG = "org"
    ACCOUNT_NAME = "account_name"
    KEYBOARD_WALK = "keyboard_walk"
    DIGITS = "digits"
    SYMBOL = "symbol"
    SCRIPT_WORD = "script_word"  # a non-Latin-script run (CJK/Cyrillic): a human word
    LITERAL = "literal"  # Latin letters not otherwise classified


class Verdict(str, Enum):
    """How a password was chosen, decided from its pieces.

    * ``PATTERN`` — a template: a word (month, season, organisation, name or any
      word-like run) plus a year and/or a trailing symbol. Predictable.
    * ``WORD_WITH_ADORNMENTS`` — a recognised or word-like base with only digit
      or symbol adornments, no year template.
    * ``RANDOM`` — no known piece covers it, mixed character classes, long, and
      the randomness detector is confident.
    * ``DOUBTFUL`` — could be random, not confidently. Sprayed only as a
      low-priority possible template; cracked like any other.
    * ``HEX`` — pure hexadecimal or a UUID. Its own category.
    * ``UNKNOWN`` — too little signal to decide.
    """

    PATTERN = "pattern"
    WORD_WITH_ADORNMENTS = "word_with_adornments"
    RANDOM = "random"
    DOUBTFUL = "doubtful"
    HEX = "hex"
    UNKNOWN = "unknown"


# Verdicts whose password may be sprayed (as a template). RANDOM/HEX never are.
SPRAYABLE_VERDICTS: frozenset[Verdict] = frozenset(
    {Verdict.PATTERN, Verdict.WORD_WITH_ADORNMENTS, Verdict.DOUBTFUL}
)
# Verdicts the report calls out as a predictable pattern (client finding).
PREDICTABLE_VERDICTS: frozenset[Verdict] = frozenset({Verdict.PATTERN})


@dataclass(frozen=True)
class Piece:
    """One typed span of a password.

    Attributes:
        kind: What the span is.
        text: The exact substring.
        start: Start index into the password.
        end: End index (exclusive).
        value: Year value (``YEAR``), month 1..12 (``MONTH``) or season index
            0..3 (``SEASON``); ``None`` otherwise.
        language: Pack code of the word (``en``, ``es``, ``zh-tw``), for a
            month, season or keyboard piece.
        two_digit: ``True`` for a two-digit year token.
        matched: The context or source word a non-calendar piece matched
            (``ORG``/``ACCOUNT_NAME``/``KEYBOARD_WALK``), for debugging.
    """

    kind: PieceKind
    text: str
    start: int
    end: int
    value: int | None = None
    language: str = ""
    two_digit: bool = False
    matched: str = ""


@dataclass(frozen=True)
class TemplateSlot:
    """A calendar slot in a template, filled per account by ``instantiate``.

    Attributes:
        kind: ``YEAR``, ``MONTH`` or ``SEASON``.
        two_digit: ``True`` when a ``YEAR`` slot was two digits wide.
        case_style: ``lower`` / ``upper`` / ``title`` / ``other`` — how the
            recovered word was cased, so the instantiated word matches.
        language: The pack code of the recovered word (fallback when the account
            has no language of its own).
    """

    kind: PieceKind
    two_digit: bool = False
    case_style: str = "title"
    language: str = ""


@dataclass(frozen=True)
class PasswordTemplate:
    """A password with its fixed parts verbatim and its calendar slots parametrised.

    ``segments`` is an ordered mix of ``str`` (a verbatim fixed part) and
    :class:`TemplateSlot`. It holds client secret material (the fixed parts are
    the recovered password minus its calendar tokens), so it is transient like a
    password: never logged, never in telemetry, never in the report.
    """

    segments: tuple[object, ...] = ()

    @property
    def has_calendar_slot(self) -> bool:
        """``True`` when a ``MONTH`` or ``SEASON`` slot can be filled per account."""
        return any(
            isinstance(seg, TemplateSlot) and seg.kind in (PieceKind.MONTH, PieceKind.SEASON)
            for seg in self.segments
        )

    @property
    def has_year_slot(self) -> bool:
        """``True`` when a ``YEAR`` slot can be rolled to an account's year."""
        return any(isinstance(seg, TemplateSlot) and seg.kind == PieceKind.YEAR for seg in self.segments)

    def render_canonical(self) -> str:
        """Debug-only string form (``Welcome{year}!``, ``{season}{year}``). Not client text."""
        out: list[str] = []
        for seg in self.segments:
            if isinstance(seg, TemplateSlot):
                token = "year2" if seg.kind == PieceKind.YEAR and seg.two_digit else seg.kind.value
                out.append("{" + token + "}")
            else:
                out.append(str(seg))
        return "".join(out)


@dataclass(frozen=True)
class PasswordContext:
    """The estate facts the analyzer uses to recognise a password's pieces.

    Attributes:
        org_words: Organisation / site words (lower case, accent-free).
        account_name_parts: Parts of the owning account's name (lower case).
        languages: Pack codes to try for calendar words, in order (English is
            always included by the analyzer).
        hemisphere: ``N`` or ``S`` (unused by ``analyze``; carried for symmetry).
        uses_seasons: Whether the estate names seasons.
    """

    org_words: tuple[str, ...] = ()
    account_name_parts: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    hemisphere: str = "N"
    uses_seasons: bool = True


@dataclass(frozen=True)
class AccountContext:
    """One account's date and locale, used to instantiate a template for it.

    Built by the caller from the inventory record (``pwdLastSet`` year/month,
    the account's language, its country's hemisphere and whether it names
    seasons). Kept in ``adscan_core`` so the engine, report and web backend share
    one shape.
    """

    pwdlastset_year: int | None = None
    pwdlastset_month: int | None = None
    language: str = ""
    hemisphere: str = "N"
    uses_seasons: bool = True


@dataclass(frozen=True)
class PasswordAnalysis:
    """The result of :func:`analyze`.

    Attributes:
        pieces: The typed spans, left to right.
        template: The template (fixed parts + calendar slots).
        verdict: How the password was chosen.
        randomness_confidence: ``high``/``medium``/``low`` when the verdict came
            from the randomness detector, else ``""``.
    """

    pieces: tuple[Piece, ...] = ()
    template: PasswordTemplate = field(default_factory=PasswordTemplate)
    verdict: Verdict = Verdict.UNKNOWN
    randomness_confidence: str = ""


__all__ = [
    "AccountContext",
    "PREDICTABLE_VERDICTS",
    "PasswordAnalysis",
    "PasswordContext",
    "PasswordTemplate",
    "Piece",
    "PieceKind",
    "SPRAYABLE_VERDICTS",
    "TemplateSlot",
    "Verdict",
]
