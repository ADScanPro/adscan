"""The SHAPE class of an analysed password: a closed, secret-free vocabulary.

:func:`analyze` returns the typed pieces of a password, its template (whose
fixed parts are the secret itself) and a verdict. Some readers need less than
that: an aggregate of how recovered passwords were built ("a word plus a
year", "a season plus a year") that carries no fragment of any password. This
module is the ONE mapping from an analysis to that aggregate token.

The token is decided from the piece KINDS only, never from their text, so two
passwords that share no character share a shape, and the token cannot be
reversed into anything a candidate list could use. It is what the credential
recovery telemetry counts (``adscan_core.credential_recovery_telemetry``) and is
safe for any surface that must describe passwords without holding one.

Stdlib only.
"""

from __future__ import annotations

from adscan_core.password_patterns.model import PasswordAnalysis, PieceKind, Verdict

SHAPE_ACCOUNT_NAME = "account_name"
SHAPE_ACCOUNT_NAME_YEAR = "account_name_year"
SHAPE_ORG = "org"
SHAPE_ORG_YEAR = "org_year"
SHAPE_SEASON = "season"
SHAPE_SEASON_YEAR = "season_year"
SHAPE_MONTH = "month"
SHAPE_MONTH_YEAR = "month_year"
SHAPE_KEYBOARD_WALK = "keyboard_walk"
SHAPE_WORD_YEAR = "word_year"
SHAPE_WORD_DIGITS = "word_digits"
SHAPE_WORD = "word"
SHAPE_DIGITS = "digits"
#: Random or hexadecimal: no human template to describe.
SHAPE_UNSTRUCTURED = "unstructured"
SHAPE_OTHER = "other"

#: Every shape token, in a stable order (most specific human template first).
SHAPE_CLASSES: tuple[str, ...] = (
    SHAPE_ACCOUNT_NAME_YEAR,
    SHAPE_ACCOUNT_NAME,
    SHAPE_ORG_YEAR,
    SHAPE_ORG,
    SHAPE_SEASON_YEAR,
    SHAPE_SEASON,
    SHAPE_MONTH_YEAR,
    SHAPE_MONTH,
    SHAPE_KEYBOARD_WALK,
    SHAPE_WORD_YEAR,
    SHAPE_WORD_DIGITS,
    SHAPE_WORD,
    SHAPE_DIGITS,
    SHAPE_UNSTRUCTURED,
    SHAPE_OTHER,
)

#: The anchor piece kinds, in precedence order, with their (no year, year) tokens.
_ANCHORS: tuple[tuple[PieceKind, str, str], ...] = (
    (PieceKind.ACCOUNT_NAME, SHAPE_ACCOUNT_NAME, SHAPE_ACCOUNT_NAME_YEAR),
    (PieceKind.ORG, SHAPE_ORG, SHAPE_ORG_YEAR),
    (PieceKind.SEASON, SHAPE_SEASON, SHAPE_SEASON_YEAR),
    (PieceKind.MONTH, SHAPE_MONTH, SHAPE_MONTH_YEAR),
)


def shape_class(analysis: PasswordAnalysis | None) -> str:
    """The shape token of one analysed password (always one of :data:`SHAPE_CLASSES`).

    The most telling anchor decides: the account's own name, then the
    organisation, then a season, then a month, each with ``_year`` when a year
    piece is present; then a keyboard walk; then a plain word with a year, with
    digits, or alone; then digits only. A random or hexadecimal verdict has no
    template and reads ``unstructured``.
    """
    if analysis is None:
        return SHAPE_OTHER
    if analysis.verdict in (Verdict.RANDOM, Verdict.HEX):
        return SHAPE_UNSTRUCTURED
    kinds = {piece.kind for piece in analysis.pieces}
    if not kinds:
        return SHAPE_OTHER
    has_year = PieceKind.YEAR in kinds
    for kind, plain, with_year in _ANCHORS:
        if kind in kinds:
            return with_year if has_year else plain
    if PieceKind.KEYBOARD_WALK in kinds:
        return SHAPE_KEYBOARD_WALK
    if kinds & {PieceKind.LITERAL, PieceKind.SCRIPT_WORD}:
        if has_year:
            return SHAPE_WORD_YEAR
        if PieceKind.DIGITS in kinds:
            return SHAPE_WORD_DIGITS
        return SHAPE_WORD
    if kinds <= {PieceKind.DIGITS, PieceKind.YEAR, PieceKind.SYMBOL}:
        return SHAPE_DIGITS
    return SHAPE_OTHER


__all__ = ["SHAPE_CLASSES", "shape_class"]
