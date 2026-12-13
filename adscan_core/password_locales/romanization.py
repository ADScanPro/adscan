"""Romanize a personal name into the spellings a username would use.

Generic over :class:`~adscan_core.password_locales.model.NameRomanization`.
Two segmentations cover the scripts that matter for usernames:

* ``characters``: a name of 2 to 4 characters, not space-separated, each
  character a syllable with a reading in the pack's tables (Chinese; Japanese
  kanji and Korean hanja could reuse it). The pack names the syllable
  converters to try, most common first.
* ``words``: space-separated words transliterated letter by letter through
  the pack's ``letter_table`` (Cyrillic and other alphabets).

A name with a character the tables do not cover yields no romanization at all,
rather than a guess. The converters below are a library the packs refer to by
name; the Chinese ones are the three romanizations Taiwan uses: Wade-Giles as
passports print it (no apostrophes or umlauts), Hanyu Pinyin with ``ü``
written ``yu`` after ``l`` and ``n``, and Tongyong Pinyin. Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from adscan_core.password_locales.model import LocalePack, NameRomanization

# ---------------------------------------------------------------------------
# Syllable converters (Hanyu Pinyin in, toneless, ``v`` for ``ü``)
# ---------------------------------------------------------------------------

_INITIALS: tuple[str, ...] = (
    "zh", "ch", "sh",
    "b", "p", "m", "f", "d", "t", "n", "l", "g", "k", "h",
    "j", "q", "x", "r", "z", "c", "s", "y", "w",
)


def _split_syllable(syllable: str) -> tuple[str, str]:
    for initial in _INITIALS:
        if syllable.startswith(initial) and len(syllable) > len(initial):
            return initial, syllable[len(initial):]
    return "", syllable


_WG_INITIALS: Mapping[str, str] = {
    "b": "p", "d": "t", "g": "k", "zh": "ch", "z": "ts", "c": "ts",
    "j": "ch", "q": "ch", "x": "hs", "r": "j",
}

_WG_WHOLE: Mapping[str, str] = {
    "zhi": "chih", "chi": "chih", "shi": "shih", "ri": "jih",
    "zi": "tzu", "ci": "tzu", "si": "szu",
    "er": "erh", "e": "o", "you": "yu", "yan": "yen", "ye": "yeh",
    "yong": "yung", "yue": "yueh",
}


def to_wade_giles(syllable: str) -> str:
    """Wade-Giles as Taiwanese passports print it (``xiao`` -> ``hsiao``)."""
    pinyin = str(syllable or "").lower()
    if pinyin in _WG_WHOLE:
        return _WG_WHOLE[pinyin]
    initial, final = _split_syllable(pinyin)
    if final.endswith("ong"):
        final = final[:-3] + "ung"
    elif final == "ian":
        final = "ien"
    elif final == "ie":
        final = "ieh"
    elif final in {"ue", "ve"}:
        final = "ueh"
    elif final == "uo" and initial not in {"g", "k", "h", "sh"}:
        final = "o"
    elif final == "e" and initial in {"g", "k", "h"}:
        final = "o"
    elif final == "ui" and initial in {"g", "k"}:
        final = "uei"
    final = final.replace("v", "u")
    return _WG_INITIALS.get(initial, initial) + final


_TY_WHOLE: Mapping[str, str] = {
    "zhi": "jhih", "chi": "chih", "shi": "shih", "ri": "rih",
    "zi": "zih", "ci": "cih", "si": "sih",
    "wen": "wun", "feng": "fong", "weng": "wong",
}

_TY_INITIALS: Mapping[str, str] = {"zh": "jh", "q": "c", "x": "s"}


def to_tongyong(syllable: str) -> str:
    """Tongyong Pinyin (``xu`` -> ``syu``, ``zhang`` -> ``jhang``)."""
    pinyin = str(syllable or "").lower()
    if pinyin in _TY_WHOLE:
        return _TY_WHOLE[pinyin]
    initial, final = _split_syllable(pinyin)
    if initial in {"j", "q", "x"} and final.startswith("u"):
        final = "y" + final  # ju -> jyu, xuan -> syuan, qun -> cyun
    elif initial in {"j", "q", "x"} and final == "iong":
        final = "yong"
    elif final.startswith("v"):
        final = "yu" + final[1:]  # lv -> lyu, nve -> nyue
    elif final == "iu":
        final = "iou"
    elif final == "ui":
        final = "uei"
    return _TY_INITIALS.get(initial, initial) + final


def to_hanyu(syllable: str) -> str:
    """Hanyu Pinyin as Taiwan writes it on passports (``lv`` -> ``lyu``)."""
    pinyin = str(syllable or "").lower()
    initial, final = _split_syllable(pinyin)
    if final.startswith("v"):
        final = "yu" + final[1:]
    return initial + final


def _identity(syllable: str) -> str:
    return str(syllable or "").lower()


#: Converters a pack may name in ``NameRomanization.systems``.
SYLLABLE_CONVERTERS: Mapping[str, Callable[[str], str]] = {
    "wade_giles": to_wade_giles,
    "hanyu": to_hanyu,
    "tongyong": to_tongyong,
    "identity": _identity,
}


@dataclass(frozen=True)
class RomanizedName:
    """One romanization of a personal name.

    Attributes:
        surname: The surname, lowercase, compound surnames joined.
        given: The given-name syllables (``characters``) or words (``words``).
        system: The converter that produced it, or ``"passport"``.
        locale: The pack code.
    """

    surname: str
    given: tuple[str, ...]
    system: str
    locale: str = ""

    @property
    def given_joined(self) -> str:
        return "".join(self.given)

    @property
    def given_initials(self) -> str:
        return "".join(part[:1] for part in self.given)


def _known_run(value: str, known: Mapping[str, object], also: Iterable[str]) -> str:
    """The first contiguous run of characters the tables know."""
    extra = set("".join(also))
    run: list[str] = []
    for char in value:
        if char in known or char in extra:
            run.append(char)
        elif run:
            break
    return "".join(run)


def _romanize_characters(rom: NameRomanization, value: str, locale: str) -> tuple[RomanizedName, ...]:
    known = {**rom.surname_readings, **rom.given_readings}
    name = _known_run(value, known, rom.compound_surnames)
    if len(name) < 2 or len(name) > 4:
        return ()
    if rom.name_order == "surname_first":
        if name[:2] in rom.compound_surnames and len(name) >= 3:
            surname_syllables = tuple(rom.compound_surnames[name[:2]])
            surname_key, given_chars = name[:2], name[2:]
        else:
            reading = rom.surname_readings.get(name[0])
            if reading is None:
                return ()
            surname_syllables, surname_key, given_chars = (reading,), name[0], name[1:]
    else:
        reading = rom.surname_readings.get(name[-1])
        if reading is None:
            return ()
        surname_syllables, surname_key, given_chars = (reading,), name[-1], name[:-1]
    if not 1 <= len(given_chars) <= 2:
        return ()
    given_syllables: list[str] = []
    for char in given_chars:
        reading = rom.given_readings.get(char)
        if reading is None:
            return ()
        given_syllables.append(reading)

    out: list[RomanizedName] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()

    def _add(surname: str, given: tuple[str, ...], system: str) -> None:
        key = (surname, given)
        if surname and given and key not in seen:
            seen.add(key)
            out.append(RomanizedName(surname=surname, given=given, system=system, locale=locale))

    first_system = ""
    for system in rom.systems:
        convert = SYLLABLE_CONVERTERS.get(system)
        if convert is None:
            continue
        first_system = first_system or system
        _add(
            "".join(convert(s) for s in surname_syllables),
            tuple(convert(s) for s in given_syllables),
            system,
        )
    primary = SYLLABLE_CONVERTERS.get(first_system, _identity)
    for spelling in rom.surname_extra_spellings.get(surname_key, ()):
        _add(spelling, tuple(primary(s) for s in given_syllables), "passport")
    return tuple(out)


def _romanize_words(rom: NameRomanization, value: str, locale: str) -> tuple[RomanizedName, ...]:
    words: list[str] = []
    for word in str(value or "").split():
        letters: list[str] = []
        for char in word.lower():
            mapped = rom.letter_table.get(char)
            if mapped is None:
                return ()
            letters.append(mapped)
        if letters:
            words.append("".join(letters))
    if len(words) < 2:
        return ()
    if rom.name_order == "surname_first":
        surname, given = words[0], tuple(words[1:])
    else:
        surname, given = words[-1], tuple(words[:-1])
    return (RomanizedName(surname=surname, given=given, system="letter_table", locale=locale),)


def romanize_name(rom: NameRomanization, value: object, *, locale: str = "") -> tuple[RomanizedName, ...]:
    """Every distinct romanization of ``value`` under one pack's rules."""
    text = str(value or "")
    if rom.segmentation == "characters":
        return _romanize_characters(rom, text, locale)
    if rom.segmentation == "words":
        return _romanize_words(rom, text, locale)
    return ()


def romanize_with_packs(value: object, packs: Iterable[LocalePack]) -> tuple[RomanizedName, ...]:
    """The romanizations of the first pack whose script the name is written in."""
    for pack in packs:
        if pack.romanization is None:
            continue
        names = romanize_name(pack.romanization, value, locale=pack.code)
        if names:
            return names
    return ()


def romanize_name_pair(first: object, last: object, packs: Iterable[LocalePack]) -> tuple[RomanizedName, ...]:
    """Romanize a (given name, surname) pair, joined in the pack's own order."""
    first_text, last_text = str(first or "").strip(), str(last or "").strip()
    for pack in packs:
        rom = pack.romanization
        if rom is None:
            continue
        joiner = "" if rom.segmentation == "characters" else " "
        if rom.name_order == "surname_first":
            value = f"{last_text}{joiner}{first_text}"
        else:
            value = f"{first_text}{joiner}{last_text}"
        names = romanize_name(rom, value, locale=pack.code)
        if names:
            return names
    return ()


__all__ = [
    "SYLLABLE_CONVERTERS",
    "RomanizedName",
    "romanize_name",
    "romanize_name_pair",
    "romanize_with_packs",
    "to_hanyu",
    "to_tongyong",
    "to_wade_giles",
]
