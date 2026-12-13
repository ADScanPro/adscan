"""Split a password into typed pieces, build its template, decide its verdict.

The one entry point is :func:`analyze`. Deterministic, stdlib only. The words it
recognises (months, seasons, keyboard phrases) come only from the locale packs;
the organisation and account words come from the :class:`PasswordContext` it is
given. A password's plaintext is used here and never stored by this module.
"""

from __future__ import annotations

import unicodedata

from adscan_core.password_locales.calendar_words import ascii_fold
from adscan_core.password_patterns.calendar_index import match_calendar_word
from adscan_core.password_patterns.keyboard_walk import is_keyboard_walk
from adscan_core.password_patterns.model import (
    PasswordAnalysis,
    PasswordContext,
    PasswordTemplate,
    Piece,
    PieceKind,
    TemplateSlot,
    Verdict,
)
from adscan_core.password_patterns.randomness import get_randomness_detector
from adscan_core.password_patterns.years import FOUR_DIGIT_YEAR_RE

_RECOGNISED_WORD_KINDS = frozenset(
    {
        PieceKind.MONTH,
        PieceKind.SEASON,
        PieceKind.ORG,
        PieceKind.ACCOUNT_NAME,
        PieceKind.KEYBOARD_WALK,
        PieceKind.SCRIPT_WORD,
    }
)

# A LITERAL run this many letters long, that the randomness detector did NOT call
# random/doubtful, reads as a word base (``Changeme1``, ``Password1``,
# ``Welcome01``, ``Qwerty123``) even though no dictionary matched it — so it is a
# word with adornments, not UNKNOWN. A shorter run (``abc``, ``ab12cd``) carries
# too little signal and stays UNKNOWN.
WORDLIKE_LITERAL_MIN_LENGTH = 4


def _has_wordlike_literal_base(pieces: list[Piece]) -> bool:
    """A LITERAL run long enough to read as a word (reached only after the
    randomness detector has already cleared the password as not random)."""
    for piece in pieces:
        if piece.kind == PieceKind.LITERAL:
            letters = sum(1 for ch in piece.text if ch.isalpha())
            if letters >= WORDLIKE_LITERAL_MIN_LENGTH:
                return True
    return False


def _case_style(text: str) -> str:
    """How ``text`` is cased: ``lower`` / ``upper`` / ``title`` / ``other``."""
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return "other"
    if text == text.lower():
        return "lower"
    if len(letters) > 1 and text == text.upper():
        return "upper"
    if text[:1].isupper() and text[1:] == text[1:].lower():
        return "title"
    return "other"


def _runs(password: str) -> list[tuple[str, str]]:
    """Maximal single-class runs: ``(class, text)`` with class in
    ``latin`` / ``digit`` / ``symbol`` / ``script``."""

    def _class(ch: str) -> str:
        if ch.isdigit():
            return "digit"
        if ch.isalpha():
            if ch.isascii():
                return "latin"
            try:
                # An accented Latin letter (ü, ñ, é) stays part of its word; a
                # CJK / Cyrillic letter is a script run.
                return "latin" if unicodedata.name(ch).startswith("LATIN") else "script"
            except ValueError:
                return "script"
        return "symbol"

    out: list[tuple[str, str]] = []
    for ch in password:
        cls = _class(ch)
        if out and out[-1][0] == cls:
            out[-1] = (cls, out[-1][1] + ch)
        else:
            out.append((cls, ch))
    return out


def _match_context_word(run: str, context: PasswordContext) -> tuple[PieceKind, str] | None:
    """Recognise an organisation or account-name word inside a Latin run."""
    key = (ascii_fold(run) or run).lower()
    if not key:
        return None
    for word in context.account_name_parts:
        token = str(word or "").lower()
        if token and len(token) >= 3 and (token == key or token in key):
            return PieceKind.ACCOUNT_NAME, token
    for word in context.org_words:
        token = str(word or "").lower()
        if token and len(token) >= 3 and (token == key or token in key):
            return PieceKind.ORG, token
    return None


def _classify_runs(password: str, context: PasswordContext) -> list[Piece]:
    has_four_digit_year = bool(FOUR_DIGIT_YEAR_RE.search(password))
    pieces: list[Piece] = []
    index = 0
    runs = _runs(password)
    for position, (cls, text) in enumerate(runs):
        start = index
        end = index + len(text)
        index = end
        if cls == "digit":
            if FOUR_DIGIT_YEAR_RE.fullmatch(text):
                pieces.append(Piece(PieceKind.YEAR, text, start, end, value=int(text)))
            elif (
                len(text) == 2
                and 20 <= int(text) <= 39
                and not has_four_digit_year
                and position == len(runs) - 1
            ):
                pieces.append(Piece(PieceKind.YEAR, text, start, end, value=2000 + int(text), two_digit=True))
            else:
                pieces.append(Piece(PieceKind.DIGITS, text, start, end))
        elif cls == "symbol":
            pieces.append(Piece(PieceKind.SYMBOL, text, start, end))
        elif cls == "script":
            pieces.append(Piece(PieceKind.SCRIPT_WORD, text, start, end))
        else:  # latin
            calendar = match_calendar_word(text)
            if calendar is not None:
                pieces.append(
                    Piece(calendar.kind, text, start, end, value=calendar.value, language=calendar.language)
                )
                continue
            context_match = _match_context_word(text, context)
            if context_match is not None:
                kind, matched = context_match
                pieces.append(Piece(kind, text, start, end, matched=matched))
                continue
            pieces.append(Piece(PieceKind.LITERAL, text, start, end))
    return pieces


def _build_template(pieces: list[Piece]) -> PasswordTemplate:
    segments: list[object] = []

    def _add_literal(text: str) -> None:
        if segments and isinstance(segments[-1], str):
            segments[-1] = segments[-1] + text
        else:
            segments.append(text)

    for piece in pieces:
        if piece.kind == PieceKind.YEAR:
            segments.append(TemplateSlot(PieceKind.YEAR, two_digit=piece.two_digit))
        elif piece.kind in (PieceKind.MONTH, PieceKind.SEASON):
            segments.append(
                TemplateSlot(piece.kind, case_style=_case_style(piece.text), language=piece.language)
            )
        else:
            _add_literal(piece.text)
    return PasswordTemplate(segments=tuple(segments))


def _decide_verdict(
    password: str, pieces: list[Piece]
) -> tuple[Verdict, str]:
    if is_keyboard_walk(password):
        return Verdict.WORD_WITH_ADORNMENTS, ""
    kinds = {piece.kind for piece in pieces}
    has_year = PieceKind.YEAR in kinds
    has_calendar = bool(kinds & {PieceKind.MONTH, PieceKind.SEASON})
    recognised = bool(kinds & _RECOGNISED_WORD_KINDS)
    residual = tuple(piece.text for piece in pieces if piece.kind == PieceKind.LITERAL)

    result = get_randomness_detector().classify(password, residual)
    if result.verdict == Verdict.HEX:
        return Verdict.HEX, result.confidence
    if has_calendar:
        return Verdict.PATTERN, ""
    if has_year:
        if result.verdict == Verdict.RANDOM:
            return Verdict.RANDOM, result.confidence
        if result.verdict == Verdict.DOUBTFUL:
            return Verdict.DOUBTFUL, result.confidence
        return Verdict.PATTERN, ""
    if result.verdict == Verdict.RANDOM:
        return Verdict.RANDOM, result.confidence
    if result.verdict == Verdict.DOUBTFUL:
        return Verdict.DOUBTFUL, result.confidence
    if recognised or _has_wordlike_literal_base(pieces):
        return Verdict.WORD_WITH_ADORNMENTS, ""
    return Verdict.UNKNOWN, ""


def analyze(password: str, context: PasswordContext | None = None) -> PasswordAnalysis:
    """Split ``password`` into typed pieces, with a template and a verdict.

    Args:
        password: The plaintext. Used only to compute the analysis; never stored.
        context: Estate words (organisation, account name) and languages the
            analyzer may recognise. ``None`` is an empty context.

    Returns:
        A :class:`PasswordAnalysis`. An empty password is ``UNKNOWN`` with no
        pieces.
    """
    text = str(password or "")
    ctx = context or PasswordContext()
    if not text:
        return PasswordAnalysis()

    if is_keyboard_walk(text):
        piece = Piece(PieceKind.KEYBOARD_WALK, text, 0, len(text), matched=text.lower())
        return PasswordAnalysis(
            pieces=(piece,),
            template=PasswordTemplate(segments=(text,)),
            verdict=Verdict.WORD_WITH_ADORNMENTS,
        )

    pieces = _classify_runs(text, ctx)
    template = _build_template(pieces)
    verdict, confidence = _decide_verdict(text, pieces)
    return PasswordAnalysis(
        pieces=tuple(pieces),
        template=template,
        verdict=verdict,
        randomness_confidence=confidence,
    )


__all__ = ["analyze"]
