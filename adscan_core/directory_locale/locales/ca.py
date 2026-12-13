"""Catalan. Data only.

Labels: contrasenya (Wiktionary 'password') and its plural; nom d'usuari
(Wiktionary 'username'). "Clau d'accés" introduces a credential in a note, so it
is a narrative keyword, but never a label on its own (clau is "key").
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import DirectoryLocale, LanguageEvidence, account, concept, password
from adscan_core.directory_locale.scripts import LATIN
from adscan_core.password_locales.data.ca import PACK

LOCALE = DirectoryLocale(
    code="ca",
    english_name="Catalan",
    scripts=(LATIN,),
    labels=(
        password("contrasenya"),
        password("contrasenyes"),
        account("nom d'usuari"),
    ),
    concepts=(
        # Microsoft terminology uses the password word itself here.
        concept("access_code", "contrasenya", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "contrasenya", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("pin", "codi pin", "número d'identificació personal", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept(
            "credentials",
            "credencials",
            "informació d'inici de sessió",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
        concept("secret_key", "clau secreta", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp1252",),
    scanner_rule="CA Contrasenya Inline",
    narrative_keywords=("clau d'accés", "clau d’accés", "clau d'acces", "clau d’acces"),
    change_verbs=("canviada", "canviat", "nova", "nou"),
    filename_patterns=(r"(?i)contrasen[yñ]a",),
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "dels",
            "els",
            "amb",
            "usuari",
            "usuaris",
            "grup",
            "grups",
            "equip",
            "humans",
            "vendes",
            "comptabilitat",
            "finances",
            "sistemes",
            "administracio",
            "direccio",
            "gerent",
            "tecnic",
            "departament",
            "magatzem",
            "qualitat",
            "produccio",
            "manteniment",
            "becari",
            "desactivat",
            "impressora",
            "seguretat",
            "servei",
            "serveis",
            "contrasenya",
        ),
        given_names=(
            "jordi",
            "josep",
            "joan",
            "pere",
            "marc",
            "oriol",
            "pau",
            "xavier",
            "montserrat",
            "nuria",
            "merce",
            "mireia",
            "laia",
            "queralt",
        ),
        surnames=(
            "puig",
            "ferrer",
            "pujol",
            "vila",
            "soler",
            "roca",
            "serra",
            "font",
            "prat",
            "sala",
            "casals",
            "bosch",
            "riera",
            "mas",
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.SCANNER_RULES,
        _sources.PRODUCTION_DETECTOR,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
