"""Hindi. Data only.

Labels: पासवर्ड (Wiktionary 'password'); उपयोगकर्ता नाम, "user name", from
उपयोगकर्ता (Wiktionary, "user"). Devanagari has no legacy Windows code page in
use, so a Hindi file is UTF-8 or UTF-16 and no fallback is tried. Its vowel signs
and virama are combining marks, which the Devanagari script declares so a word
boundary never fires inside a word.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import DirectoryLocale, account, password
from adscan_core.directory_locale.scripts import DEVANAGARI

LOCALE = DirectoryLocale(
    code="hi",
    english_name="Hindi",
    scripts=(DEVANAGARI,),
    labels=(
        password("पासवर्ड"),
        account("उपयोगकर्ता नाम"),
    ),
    # Danda and double danda end a sentence.
    value_delimiters="।॥",
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        "Wiktionary, 'उपयोगकर्ता': "
        "https://en.wiktionary.org/wiki/%E0%A4%89%E0%A4%AA%E0%A4%AF%E0%A5%8B%E0%A4%97%E0%A4%95%E0%A4%B0%E0%A5%8D%E0%A4%A4%E0%A4%BE",
    ),
)
