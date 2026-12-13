"""Russian. Data only.

Labels: пароль (Wiktionary 'password') in the singular and plural case forms
of its masculine soft-stem declension (пароля, паролем, пароли...), so a
detector needs no stemming; имя пользователя and логин (Wiktionary
'username'), учётная запись ("account", written with or without the ё).

CP1251 is Windows' Cyrillic code page; KOI8-R comes from Unix tools.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import DirectoryLocale, account, password
from adscan_core.directory_locale.scripts import CYRILLIC

LOCALE = DirectoryLocale(
    code="ru",
    english_name="Russian",
    scripts=(CYRILLIC,),
    labels=(
        password("пароль"),
        password("пароля"),
        password("паролю"),
        password("паролем"),
        password("пароле"),
        password("пароли"),
        password("паролей"),
        password("паролям"),
        password("паролями"),
        password("паролях"),
        account("имя пользователя"),
        account("логин"),
        account("учётная запись"),
        account("учетная запись"),
    ),
    legacy_encodings=("cp1251", "koi8_r"),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        "Declension of пароль: Wiktionary, https://en.wiktionary.org/wiki/%D0%BF%D0%B0%D1%80%D0%BE%D0%BB%D1%8C",
        _sources.PYTHON_CODECS,
    ),
)
