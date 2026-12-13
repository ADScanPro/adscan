"""Swedish. Data only.

Labels: lösenord (Wiktionary 'password'), with and without the diaeresis and in
the definite form, joining on the left for compounds (engångslösenord);
användarnamn (Wiktionary 'username').
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    LanguageEvidence,
    account,
    password,
)
from adscan_core.directory_locale.scripts import LATIN
from adscan_core.password_locales.data.sv import PACK

LOCALE = DirectoryLocale(
    code="sv",
    english_name="Swedish",
    scripts=(LATIN,),
    labels=(
        password("lösenord", joins_left=True),
        password("losenord", joins_left=True),
        password("lösenordet", joins_left=True),
        account("användarnamn"),
    ),
    legacy_encodings=("cp1252",),
    password_pack=PACK,
    evidence=LanguageEvidence(
        function_words=(
            "och",
            "anvandare",
            "grupp",
            "avdelning",
            "forsaljning",
            "ekonomi",
            "inkop",
            "ledning",
            "kontor",
            "skrivare",
            "sakerhet",
            "tjanst",
            "medarbetare",
            "anstallda",
            "inaktiverad",
            "losenord",
        ),
        given_names=(
            "lars",
            "anders",
            "mikael",
            "johan",
            "erik",
            "per",
            "karl",
            "nils",
            "olof",
            "gustav",
            "anna",
            "eva",
            "maria",
            "karin",
            "sara",
            "kristina",
            "lena",
            "emma",
            "ingrid",
        ),
        surnames=(
            "andersson",
            "johansson",
            "karlsson",
            "nilsson",
            "eriksson",
            "larsson",
            "olsson",
            "persson",
            "svensson",
            "gustafsson",
            "pettersson",
            "jonsson",
            "jansson",
            "hansson",
            "lindberg",
            "lindstrom",
            "lindqvist",
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
    ),
)
