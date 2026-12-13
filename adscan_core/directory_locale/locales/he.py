"""Hebrew. Data only.

Labels: סיסמה (Wiktionary 'password'; Microsoft's Hebrew Windows help writes it
so, with the definite הסיסמה, the construct סיסמת and the plural סיסמאות, and
once in the common spelling סיסמא); שם משתמש (Wiktionary 'username'). Hebrew
attaches the article and its prepositions and conjunctions to the next word
(הסיסמה, והסיסמה, בסיסמה), so every label joins on the left. היא ("it is",
feminine like סיסמה) links a label to its value in a sentence, as in
Wiktionary's own example for the word.

Hebrew is written right to left and a Latin password inside it is wrapped in
invisible bidirectional marks; the script declares them so every detector
strips them before matching. CP1255 is Windows' Hebrew code page; ISO-8859-8
comes from Unix tools (visual order there is rare in files and not handled).
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import HEBREW

LOCALE = DirectoryLocale(
    code="he",
    english_name="Hebrew",
    scripts=(HEBREW,),
    labels=(
        password("סיסמאות", joins_left=True),
        password("סיסמה", joins_left=True),
        password("סיסמא", joins_left=True),
        password("סיסמת", joins_left=True),
        account("שם משתמש", joins_left=True),
    ),
    concepts=(
        concept("secret_key", "מפתח", sources=(_sources.WIKTIONARY_KEY,)),
        concept("access_code", "קוד גישה", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("credentials", "אישורים", "פרטי כניסה", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "ביטוי סיסמה", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("pin", "מספר זיהוי אישי", "קוד pin", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp1255", "iso8859_8"),
    spaced_connectors=("היא",),
    # Maqaf and sof pasuq.
    value_delimiters="־׃",
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        "Wiktionary, 'סיסמה' (example: סיסמה היא ...): "
        "https://en.wiktionary.org/wiki/%D7%A1%D7%99%D7%A1%D7%9E%D7%94",
        "Microsoft Support (he-IL), change or reset your Windows password, checked 2026-12-10: "
        "https://support.microsoft.com/he-il/windows/8271d17c-9f9e-443f-835a-8318c8f68b9c",
        "Bidirectional controls: Unicode Standard Annex #9, https://www.unicode.org/reports/tr9/",
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
