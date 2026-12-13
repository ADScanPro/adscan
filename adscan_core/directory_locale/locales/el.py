"""Greek. Data only.

Labels: κωδικός πρόσβασης (Wiktionary 'password'; Microsoft's Greek Windows
help writes it in the accusative κωδικό πρόσβασης, the genitive κωδικού
πρόσβασης and the plural κωδικούς πρόσβασης), the noun κωδικός on its own
(Wiktionary: "access code, password") in the case forms of its declension,
and συνθηματικό (Wiktionary 'password'); όνομα χρήστη and χρηστώνυμο
(Wiktionary 'username').

Greek drops the accents when a word is written in capitals (ΚΩΔΙΚΟΣ ΠΡΟΣΒΑΣΗΣ),
so each label also appears unaccented; matching is case-insensitive and
Python's re folds the final sigma. A bare κωδικός also means a code in general
(a customer code): it is a label only when a separator follows it directly, and
the value is judged after selection like any other.

είναι ("is") links a label to its value in a sentence. CP1253 is Windows' Greek
code page; ISO-8859-7 comes from Unix tools.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import GREEK

_PASSWORD_FORMS = (
    "κωδικός πρόσβασης",
    "κωδικού πρόσβασης",
    "κωδικό πρόσβασης",
    "κωδικοί πρόσβασης",
    "κωδικών πρόσβασης",
    "κωδικούς πρόσβασης",
    "κωδικός",
    "κωδικού",
    "κωδικό",
    "κωδικοί",
    "κωδικών",
    "κωδικούς",
    "συνθηματικό",
)
_ACCOUNT_FORMS = ("όνομα χρήστη", "χρηστώνυμο")

_ACCENTS = str.maketrans("άέήίόύώϊϋΐΰ", "αεηιουωιυιυ")


def _with_unaccented(forms: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(word for form in forms for word in (form, form.translate(_ACCENTS))))


LOCALE = DirectoryLocale(
    code="el",
    english_name="Greek",
    scripts=(GREEK,),
    labels=(
        *(password(form) for form in _with_unaccented(_PASSWORD_FORMS)),
        *(account(form) for form in _with_unaccented(_ACCOUNT_FORMS)),
    ),
    concepts=(
        concept(
            "passphrase",
            "φράση πρόσβασης",
            "φραση προσβασης",
            sources=(_sources.WIKTIONARY_PASSPHRASE,),
        ),
        concept("secret_key", "κλειδί", "κλειδι", sources=(_sources.WIKTIONARY_KEY,)),
        # The same words as the password labels: Greek says "access code" for a password.
        concept(
            "access_code",
            "κωδικός πρόσβασης",
            "κωδικος προσβασης",
            sources=(_sources.WIKTIONARY_ACCESS_CODE,),
        ),
        concept(
            "credentials",
            "διαπιστευτήρια",
            "διαπιστευτηρια",
            "πληροφορίες εισόδου",
            "πληροφοριες εισοδου",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
        concept(
            "pin",
            "κωδικός pin",
            "κωδικος pin",
            "προσωπικός αναγνωριστικός αριθμός",
            "προσωπικος αναγνωριστικος αριθμος",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
    ),
    legacy_encodings=("cp1253", "iso8859_7"),
    spaced_connectors=("είναι", "ειναι"),
    # Greek question mark and ano teleia (the raised semicolon).
    value_delimiters=";·",
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        "Wiktionary, 'κωδικός' (noun: access code, password; declension el-nM-ος-οι-1): "
        "https://en.wiktionary.org/wiki/%CE%BA%CF%89%CE%B4%CE%B9%CE%BA%CF%8C%CF%82",
        "Microsoft Support (el-GR), change or reset your Windows password, checked 2026-12-10: "
        "https://support.microsoft.com/el-gr/windows/8271d17c-9f9e-443f-835a-8318c8f68b9c",
        "Wiktionary, 'είναι' (3rd person of είμαι, 'is'; example το όνομά μου είναι): "
        "https://en.wiktionary.org/wiki/%CE%B5%CE%AF%CE%BD%CE%B1%CE%B9",
        "Accents are dropped in all-caps Greek: Wikipedia, 'Greek diacritics': "
        "https://en.wikipedia.org/wiki/Greek_diacritics",
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
