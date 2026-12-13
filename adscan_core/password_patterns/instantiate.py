"""Fill a template's calendar slots for one account.

``instantiate(template, account)`` rolls a recovered password's year to the
account's ``pwdLastSet`` year and its month/season to that account's language and
hemisphere, keeping every fixed part verbatim. This mirrors the month/season
spray plan, so the two agree. A template with no calendar slot renders to its
fixed text (the recovered password verbatim), which is how a "default password"
is reused. Stdlib only.
"""

from __future__ import annotations

from adscan_core.password_locales import base_pack, pack_for_language
from adscan_core.password_locales.calendar_words import NORTH, SOUTH, month_words, season_words
from adscan_core.password_patterns.model import AccountContext, PasswordTemplate, PieceKind, TemplateSlot


def _apply_case(word: str, case_style: str) -> str:
    if case_style == "lower":
        return word.lower()
    if case_style == "upper":
        return word.upper()
    if case_style == "title":
        return word[:1].upper() + word[1:].lower()
    return word


def _pack_for(account_language: str, slot_language: str):
    for code in (account_language, slot_language):
        if code:
            pack = pack_for_language(code)
            if pack is not None:
                return pack
    return base_pack()


def _fill_slot(slot: TemplateSlot, account: AccountContext) -> str | None:
    if slot.kind == PieceKind.YEAR:
        year = account.pwdlastset_year
        if year is None:
            return None
        return str(int(year))[-2:] if slot.two_digit else str(int(year))
    if slot.kind in (PieceKind.MONTH, PieceKind.SEASON):
        month = account.pwdlastset_month
        if month is None:
            return None
        pack = _pack_for(account.language, slot.language)
        if slot.kind == PieceKind.MONTH:
            words = month_words(pack, month) or month_words(base_pack(), month)
        else:
            if not account.uses_seasons:
                return None
            hemisphere = SOUTH if str(account.hemisphere or NORTH).upper() == SOUTH else NORTH
            words = season_words(pack, month, hemisphere) or season_words(base_pack(), month, hemisphere)
        if not words:
            return None
        return _apply_case(words[0], slot.case_style)
    return None


def instantiate(template: PasswordTemplate, account: AccountContext) -> str:
    """Render ``template`` for ``account``, or ``""`` when a slot cannot be filled."""
    out: list[str] = []
    for segment in template.segments:
        if isinstance(segment, TemplateSlot):
            filled = _fill_slot(segment, account)
            if filled is None:
                return ""
            out.append(filled)
        else:
            out.append(str(segment))
    return "".join(out)


__all__ = ["instantiate"]
