"""Writing systems the registered directory locales are written in.

Ranges are written as ASCII regex escapes so this module (and every detector)
stays readable on any terminal; the characters themselves live only in the
locale data. Sources: the Unicode Character Database block allocations
(https://www.unicode.org/charts/), and Python's ``re`` documentation for what
``\\w`` matches (alphanumeric characters per ``str.isalnum``, which excludes the
combining vowel signs of Devanagari and the harakat of Arabic).
"""

from __future__ import annotations

from adscan_core.directory_locale.model import Script

#: Latin letters are word characters for ``\\w`` already; no ranges needed.
LATIN = Script(name="Latin", letter_ranges=())

#: CJK Unified Ideographs, Extension A and the compatibility block. Chinese,
#: Japanese and Korean all write in Han, so it is ``shared``: it identifies
#: Chinese (which writes in Han alone) but not Japanese or Korean, each of which
#: must show its own non-shared script (Kana, Hangul) before Han-only text is
#: attributed to it.
HAN = Script(
    name="Han",
    letter_ranges=(r"\u3400-\u4DBF", r"\u4E00-\u9FFF", r"\uF900-\uFAFF"),
    glues_to_latin=True,
    shared=True,
)

#: Hiragana, Katakana (with the prolonged sound mark) and half-width Katakana,
#: which legacy Shift-JIS documents still carry.
KANA = Script(
    name="Kana",
    letter_ranges=(r"\u3040-\u30FF", r"\uFF66-\uFF9F"),
    glues_to_latin=True,
)

#: Hangul syllables, Jamo and compatibility Jamo. Korean separates words with
#: spaces but attaches its particles (``비밀번호는``), so a label joins on the right
#: and a value stops at the first Hangul letter (``P@ss1입니다``).
HANGUL = Script(
    name="Hangul",
    letter_ranges=(r"\uAC00-\uD7A3", r"\u1100-\u11FF", r"\u3130-\u318F"),
    glues_to_latin=True,
)

#: Cyrillic and Cyrillic Supplement.
CYRILLIC = Script(name="Cyrillic", letter_ranges=(r"\u0400-\u052F",))

#: Arabic letters, with their combining marks (harakat, which ``\\w`` does not
#: count) and the bidirectional controls right-to-left text carries around a
#: left-to-right password: LRM, RLM, ALM, the embeddings/overrides and the
#: isolates. They are invisible and never part of a secret typed on a keyboard.
ARABIC = Script(
    name="Arabic",
    letter_ranges=(r"\u0620-\u064A", r"\u066E-\u06D3", r"\u06D5", r"\u06FA-\u06FC"),
    mark_ranges=(r"\u0610-\u061A", r"\u064B-\u065F", r"\u0670", r"\u06D6-\u06ED"),
    ignorable_ranges=(r"\u200E", r"\u200F", r"\u061C", r"\u202A-\u202E", r"\u2066-\u2069"),
)

#: Devanagari letters. Its vowel signs and virama are combining marks that
#: ``\\w`` does not count, so without them a boundary would fire inside
#: ``पासवर्ड`` (between ``र`` and the virama).
DEVANAGARI = Script(
    name="Devanagari",
    letter_ranges=(r"\u0904-\u0939", r"\u093D", r"\u0950", r"\u0958-\u0961", r"\u0971-\u097F"),
    mark_ranges=(r"\u0900-\u0903", r"\u093A-\u093C", r"\u093E-\u094F", r"\u0951-\u0957", r"\u0962-\u0963"),
)

#: Greek and Coptic plus Greek Extended (polytonic forms). Greek is a cased
#: script written with spaces; upper case drops the accents, which the Greek
#: locale covers with unaccented label variants.
GREEK = Script(name="Greek", letter_ranges=(r"\u0386", r"\u0388-\u03FF", r"\u1F00-\u1FFF"))

#: Hebrew letters (with the Yiddish ligatures), its points and cantillation
#: marks, and the bidirectional controls right-to-left text carries around a
#: left-to-right password, exactly as for Arabic. The maqaf and sof pasuq are
#: punctuation, not marks.
HEBREW = Script(
    name="Hebrew",
    letter_ranges=(r"\u05D0-\u05EA", r"\u05EF-\u05F2"),
    mark_ranges=(r"\u0591-\u05BD", r"\u05BF", r"\u05C1-\u05C2", r"\u05C4-\u05C5", r"\u05C7"),
    ignorable_ranges=(r"\u200E", r"\u200F", r"\u202A-\u202E", r"\u2066-\u2069"),
)

#: Thai consonants, vowels, digits and signs. Thai writes no space between
#: words, so it glues to Latin like Han: a label needs no word boundary and a
#: value stops at the first Thai letter. Its above and below vowels and tone
#: marks are combining marks ``\\w`` does not count.
THAI = Script(
    name="Thai",
    letter_ranges=(r"\u0E01-\u0E30", r"\u0E32-\u0E33", r"\u0E3F-\u0E46", r"\u0E4F-\u0E5B"),
    mark_ranges=(r"\u0E31", r"\u0E34-\u0E3A", r"\u0E47-\u0E4E"),
    glues_to_latin=True,
)

__all__ = ["ARABIC", "CYRILLIC", "DEVANAGARI", "GREEK", "HAN", "HANGUL", "HEBREW", "KANA", "LATIN", "THAI"]
