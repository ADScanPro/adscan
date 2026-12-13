"""Directory locales: the language and script of a client's estate, as data.

The report language (``adscan_core.reporting.i18n``) says what language ADscan
WRITES in. A directory locale says what language the client's estate is
written in: the words its administrators use for a password and an account,
the code pages their files are saved in, the punctuation their input method
types, and the locale's password and naming habits. One module per locale under
``locales/``; :mod:`~adscan_core.directory_locale.registry` lists them, and is
the only place a locale is registered.

Consumers:

* the credential detectors (LDAP descriptions, share content, table headers,
  file names, narrative notes) read :func:`vocabulary` and never hold a word of
  another language themselves;
* the password pack registry (``adscan_core.password_locales``) finds each
  locale's pack through ``DirectoryLocale.password_pack``.

Built-in principals are not described here: their names are read from the
directory itself and decided by SID (``services/builtin_principal_identity.py``),
so no localized-name table is needed.

Stdlib only.
"""

from __future__ import annotations

from adscan_core.directory_locale.model import (
    ACCOUNT,
    PASSWORD,
    ConceptVocabulary,
    CredentialLabel,
    DirectoryLocale,
    LabelKind,
    LanguageEvidence,
    Script,
    account,
    password,
)
from adscan_core.directory_locale.registry import (
    LOCALE_MODULES,
    directory_locales,
    get_directory_locale,
    registry_generation,
    temporary_directory_locales,
)
from adscan_core.directory_locale.vocabulary import Vocabulary, vocabulary

__all__ = [
    "ACCOUNT",
    "LOCALE_MODULES",
    "PASSWORD",
    "ConceptVocabulary",
    "CredentialLabel",
    "DirectoryLocale",
    "LabelKind",
    "LanguageEvidence",
    "Script",
    "Vocabulary",
    "account",
    "directory_locales",
    "get_directory_locale",
    "password",
    "registry_generation",
    "temporary_directory_locales",
    "vocabulary",
]
