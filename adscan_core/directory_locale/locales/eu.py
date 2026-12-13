"""Basque. Data only.

Label: pasahitza (Wiktionary 'password'), with its plural.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import DirectoryLocale, LanguageEvidence, account, concept, password
from adscan_core.directory_locale.scripts import LATIN
from adscan_core.password_locales.data.eu import PACK

LOCALE = DirectoryLocale(
    code="eu",
    english_name="Basque",
    scripts=(LATIN,),
    labels=(
        password("pasahitza"),
        password("pasahitzak"),
        # Microsoft terminology "user name"; Basque adds case suffixes (erabiltzaile-izena).
        account("erabiltzaile-izen", joins_right=True),
    ),
    legacy_encodings=("cp1252",),
    scanner_rule="EUS Pasahitza Inline",
    filename_patterns=(r"(?i)pasahitz",),
    filename_pack="eus_password",
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "eta",
            "kontua",
            "kontuak",
            "erabiltzailea",
            "erabiltzaileak",
            "taldea",
            "taldeak",
            "saila",
            "salmentak",
            "kontabilitatea",
            "finantzak",
            "administrazioa",
            "zuzendaritza",
            "bulegoa",
            "biltegia",
            "arduraduna",
            "teknikaria",
            "zerbitzua",
            "zerbitzuak",
            "segurtasuna",
            "langilea",
            "langileak",
            "inprimagailua",
            "desgaitua",
            "pasahitza",
        ),
        given_names=(
            "aitor",
            "inaki",
            "unai",
            "jon",
            "ander",
            "gorka",
            "iker",
            "koldo",
            "mikel",
            "itziar",
            "amaia",
            "ainhoa",
            "nerea",
            "leire",
            "maite",
            "edurne",
            "garazi",
        ),
        surnames=(
            "etxeberria",
            "goikoetxea",
            "agirre",
            "arrieta",
            "zabala",
            "urrutia",
            "aranburu",
            "iturbe",
            "elorza",
            "larranaga",
            "otxoa",
            "gorostiza",
            "mendizabal",
            "olabarria",
        ),
    ),
    concepts=(
        concept("access_code", "sartzeko kode", sources=(_sources.MICROSOFT_TERMINOLOGY,), joins_right=True),
        concept(
            "credentials",
            "kredentzialak",
            "saioa hasteko informazio",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
            joins_right=True,
        ),
        concept("passphrase", "pasa-esaldi", sources=(_sources.MICROSOFT_TERMINOLOGY,), joins_right=True),
        concept(
            "pin",
            "pin kode",
            "identifikazio-zenbaki pertsonal",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
            joins_right=True,
        ),
        concept("secret_key", "gako sekretu", sources=(_sources.MICROSOFT_TERMINOLOGY,), joins_right=True),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.SCANNER_RULES,
        _sources.PRODUCTION_DETECTOR,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
