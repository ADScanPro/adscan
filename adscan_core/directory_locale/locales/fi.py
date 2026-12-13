"""Finnish. Data only.

Labels: salasana (Wiktionary 'password') in the nominative, genitive and plural,
joining on the left for compounds (oletussalasana); käyttäjätunnus and
käyttäjänimi (Wiktionary 'username'). No right join: salasanakäytäntö
("password policy") is not a label.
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
from adscan_core.password_locales.data.fi import PACK

LOCALE = DirectoryLocale(
    code="fi",
    english_name="Finnish",
    scripts=(LATIN,),
    labels=(
        password("salasana", joins_left=True),
        password("salasanan", joins_left=True),
        password("salasanat", joins_left=True),
        account("käyttäjätunnus"),
        account("käyttäjänimi"),
    ),
    concepts=(
        concept("pin", "pin-koodi", "tunnusluku", sources=(_sources.WIKTIONARY_PIN,)),
        concept(
            "secret_key",
            "avain",
            "salakirjoitusavain",
            sources=(_sources.WIKTIONARY_KEY,),
        ),
        concept(
            "access_code", "pääsykoodi", sources=(_sources.WIKTIONARY_ACCESS_CODE,)
        ),
        concept(
            "credentials",
            "kirjautumistiedot",
            "tunnistetiedot",
            "valtuustiedot",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
        concept("passphrase", "tunnuslause", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp1252",),
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "ja",
            "kayttaja",
            "kayttajat",
            "tili",
            "tilit",
            "ryhma",
            "ryhmat",
            "osasto",
            "myynti",
            "talous",
            "kirjanpito",
            "henkilosto",
            "hallinto",
            "johto",
            "toimisto",
            "varasto",
            "paallikko",
            "harjoittelija",
            "poistettu",
            "tulostin",
            "tietoturva",
            "palvelu",
            "tyontekija",
            "salasana",
        ),
        given_names=(
            "juha",
            "timo",
            "matti",
            "kari",
            "mikko",
            "jari",
            "antti",
            "jukka",
            "pekka",
            "heikki",
            "tuula",
            "ritva",
            "anne",
            "paivi",
            "leena",
            "pirjo",
            "sari",
            "tiina",
            "minna",
        ),
        surnames=(
            "korhonen",
            "virtanen",
            "makinen",
            "nieminen",
            "makela",
            "hamalainen",
            "laine",
            "heikkinen",
            "koskinen",
            "jarvinen",
            "lehtonen",
            "lehtinen",
            "saarinen",
            "salminen",
            "heinonen",
            "niemi",
            "heikkila",
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
