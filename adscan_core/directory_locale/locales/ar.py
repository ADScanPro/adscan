"""Arabic. Data only.

Labels: كلمة مرور and كلمة سر (Wiktionary 'password'), in the indefinite and the
definite (كلمة المرور, كلمة السر) form a label usually takes; اسم مستخدم
(Wiktionary 'username') likewise. Arabic attaches its conjunctions and
prepositions to the next word (وكلمة المرور, "and the password"), so the labels
join on the left. هي ("it is") links a label to its value in a sentence.

Arabic is written right to left and a Latin password inside it is wrapped in
invisible bidirectional marks; the script declares them so every detector
strips them before matching. CP1256 is Windows' Arabic code page; ISO-8859-6
comes from Unix tools.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import ARABIC

LOCALE = DirectoryLocale(
    code="ar",
    english_name="Arabic",
    scripts=(ARABIC,),
    labels=(
        password("كلمة المرور", joins_left=True),
        password("كلمة مرور", joins_left=True),
        password("كلمة السر", joins_left=True),
        password("كلمة سر", joins_left=True),
        account("اسم المستخدم", joins_left=True),
        account("اسم مستخدم", joins_left=True),
    ),
    concepts=(
        concept("pin", "رقم التعريف الشخصي", sources=(_sources.WIKTIONARY_PIN,)),
        concept("access_code", "رمز الوصول", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept(
            "credentials",
            "بيانات اعتماد",
            "بيانات الاعتماد",
            "معلومات تسجيل الدخول",
            sources=(_sources.MICROSOFT_TERMINOLOGY,),
        ),
        concept("passphrase", "عبارة المرور", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("secret_key", "مفتاح سري", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp1256", "iso8859_6"),
    spaced_connectors=("هي",),
    # Arabic comma, semicolon and question mark.
    value_delimiters="،؛؟",
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        "Bidirectional controls: Unicode Standard Annex #9, https://www.unicode.org/reports/tr9/",
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
