"""Polish. Data only.

Labels: hasło (Wiktionary 'password'), with and without the ł, in the
nominative and genitive; nazwa użytkownika (Wiktionary 'username'). CP1250 is
Windows' Central European code page.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    LanguageEvidence,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import LATIN
from adscan_core.password_locales.data.pl import PACK

LOCALE = DirectoryLocale(
    code="pl",
    english_name="Polish",
    scripts=(LATIN,),
    labels=(
        password("hasło"),
        password("haslo"),
        password("hasła"),
        password("hasla"),
        account("nazwa użytkownika"),
    ),
    concepts=(
        # Microsoft terminology uses the password word itself here.
        concept("passphrase", "hasło", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("secret_key", "klucz", sources=(_sources.WIKTIONARY_KEY,)),
        concept(
            "access_code", "kod dostępu", sources=(_sources.WIKTIONARY_ACCESS_CODE,)
        ),
        concept(
            "credentials",
            "poświadczenia",
            "poświadczenie",
            "informacje logowania",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
        concept(
            "pin",
            "kod pin",
            "numer pin",
            "osobisty numer identyfikacyjny",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
    ),
    legacy_encodings=("cp1250",),
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "dla",
            "oraz",
            "uzytkownik",
            "uzytkownicy",
            "grupa",
            "grupy",
            "dzial",
            "sprzedaz",
            "ksiegowosc",
            "kadry",
            "zarzad",
            "biuro",
            "magazyn",
            "kierownik",
            "dyrektor",
            "praktykant",
            "wylaczone",
            "drukarka",
            "bezpieczenstwo",
            "usluga",
            "pracownik",
            "pracownicy",
            "finanse",
            "haslo",
        ),
        given_names=(
            "piotr",
            "krzysztof",
            "andrzej",
            "tomasz",
            "pawel",
            "michal",
            "marcin",
            "grzegorz",
            "jakub",
            "lukasz",
            "anna",
            "katarzyna",
            "malgorzata",
            "agnieszka",
            "barbara",
            "ewa",
            "joanna",
            "magdalena",
            "zofia",
        ),
        surnames=(
            "nowak",
            "kowalski",
            "wisniewski",
            "wojcik",
            "kowalczyk",
            "kaminski",
            "lewandowski",
            "zielinski",
            "szymanski",
            "wozniak",
            "dabrowski",
            "kozlowski",
            "jankowski",
            "mazur",
            "kwiatkowski",
            "krawczyk",
            "piotrowski",
            "grabowski",
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
