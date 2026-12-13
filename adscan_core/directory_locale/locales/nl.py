"""Dutch. Data only.

Labels: wachtwoord (Wiktionary 'password') and its plural, joining on the left
for compounds (standaardwachtwoord); gebruikersnaam (Wiktionary 'username').
The content scanner has no Dutch rule, so the share pre-pass rewrites them.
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
from adscan_core.password_locales.data.nl import PACK

LOCALE = DirectoryLocale(
    code="nl",
    english_name="Dutch",
    scripts=(LATIN,),
    labels=(
        password("wachtwoord", joins_left=True),
        password("wachtwoorden", joins_left=True),
        account("gebruikersnaam"),
    ),
    concepts=(
        concept("secret_key", "sleutel", sources=(_sources.WIKTIONARY_KEY,)),
        concept(
            "credentials",
            "inloggegevens",
            "aanmeldgegevens",
            sources=(_sources.WIKTIONARY_USERNAME_CREDENTIALS,),
        ),
        concept("access_code", "toegangscode", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "wachtwoordzin", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("pin", "pincode", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp1252",),
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "het",
            "een",
            "van",
            "voor",
            "met",
            "gebruiker",
            "gebruikers",
            "groep",
            "groepen",
            "afdeling",
            "verkoop",
            "inkoop",
            "boekhouding",
            "personeelszaken",
            "beheer",
            "directie",
            "kantoor",
            "magazijn",
            "stagiair",
            "uitgeschakeld",
            "beveiliging",
            "medewerker",
            "medewerkers",
            "financien",
            "wachtwoord",
        ),
        given_names=(
            "jan",
            "pieter",
            "kees",
            "johan",
            "henk",
            "gerrit",
            "willem",
            "dirk",
            "joost",
            "bram",
            "daan",
            "sander",
            "anke",
            "ingrid",
            "marieke",
            "annemarie",
            "femke",
            "sanne",
            "lotte",
        ),
        surnames=(
            "jansen",
            "janssen",
            "visser",
            "smit",
            "meijer",
            "bakker",
            "mulder",
            "bos",
            "vos",
            "peters",
            "hendriks",
            "dekker",
            "dijkstra",
            "vermeulen",
            "kok",
            "jacobs",
            "devries",
            "vandijk",
            "vandenberg",
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
