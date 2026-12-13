"""Month and season words as a password writes them, read from the packs.

The month/season spray (``March2026``, ``Verano2026``) and the targeted crack
list take their words from here, never from a table of their own: the words are
pack data (``LocalePack.months`` / ``LocalePack.seasons``), and English is the
base pack every estate gets (``data/en.py``).

Two facts the data cannot hold on its own:

* **Accent-free forms.** Many people type ``Otono`` for ``Otoño`` or ``Marz``
  for ``März`` (a password policy, a keyboard layout, a legacy system that
  refused the character). :func:`ascii_fold` derives that form when a pack
  does not list it.
* **Hemisphere.** Meteorological seasons (December to February is winter in
  the north) are shifted by six months south of the equator: a password changed
  in March in Buenos Aires says ``Otono``, not ``Primavera``.

Stdlib only.
"""

from __future__ import annotations

import unicodedata
from typing import Iterable

from adscan_core.password_locales.model import LocalePack

NORTH = "N"
SOUTH = "S"

#: Season index (0 winter, 1 spring, 2 summer, 3 autumn) per month, northern
#: hemisphere, meteorological seasons.
_NORTHERN_SEASON_BY_MONTH = {
    12: 0,
    1: 0,
    2: 0,
    3: 1,
    4: 1,
    5: 1,
    6: 2,
    7: 2,
    8: 2,
    9: 3,
    10: 3,
    11: 3,
}

#: Letters NFKD does not decompose into an ASCII base letter.
_FOLD_SPECIAL = {
    "ß": "ss",
    "ø": "o",
    "Ø": "O",
    "æ": "ae",
    "Æ": "Ae",
    "œ": "oe",
    "Œ": "Oe",
    "ł": "l",
    "Ł": "L",
    "đ": "d",
    "Đ": "D",
}


def ascii_fold(word: str) -> str:
    """``word`` without accents (``Otoño`` -> ``Otono``, ``Février`` -> ``Fevrier``).

    Returns ``""`` when the word is not written in a Latin script, so a pack
    in another script never yields a mangled form.
    """
    text = "".join(_FOLD_SPECIAL.get(char, char) for char in str(word or ""))
    decomposed = unicodedata.normalize("NFKD", text)
    folded = "".join(char for char in decomposed if not unicodedata.combining(char))
    return folded if folded.isascii() else ""


def _with_folds(spellings: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for word in spellings:
        if word and word not in out:
            out.append(word)
    for word in list(out):
        folded = ascii_fold(word)
        if folded and folded not in out:
            out.append(folded)
    return tuple(out)


def season_index(month: int, hemisphere: str = NORTH) -> int | None:
    """The season (0 winter, 1 spring, 2 summer, 3 autumn) ``month`` falls in."""
    try:
        value = int(month)
    except (TypeError, ValueError):
        return None
    index = _NORTHERN_SEASON_BY_MONTH.get(value)
    if index is None:
        return None
    if str(hemisphere or NORTH).upper() == SOUTH:
        index = (index + 2) % 4
    return index


def month_words(pack: LocalePack | None, month: int) -> tuple[str, ...]:
    """How ``pack``'s language writes ``month`` in a password, most common first."""
    if pack is None or not pack.months:
        return ()
    try:
        value = int(month)
    except (TypeError, ValueError):
        return ()
    if not 1 <= value <= 12:
        return ()
    return _with_folds(pack.months[value - 1])


def season_words(
    pack: LocalePack | None, month: int, hemisphere: str = NORTH
) -> tuple[str, ...]:
    """How ``pack``'s language writes the season ``month`` falls in, most common first."""
    if pack is None or not pack.seasons:
        return ()
    index = season_index(month, hemisphere)
    if index is None:
        return ()
    return _with_folds(pack.seasons[index])


def calendar_seed_words(pack: LocalePack) -> tuple[str, ...]:
    """Every month and season word of ``pack``, lower case and accent-free, for rule mangling."""
    out: list[str] = []
    for entry in (*pack.months, *pack.seasons):
        for word in _with_folds(entry):
            token = ascii_fold(word).lower()
            if token and token.isalnum() and token not in out:
                out.append(token)
    return tuple(out)


__all__ = [
    "NORTH",
    "SOUTH",
    "ascii_fold",
    "calendar_seed_words",
    "month_words",
    "season_index",
    "season_words",
]
