"""Thai. Data only.

Labels: รหัสผ่าน (Wiktionary 'password'; Microsoft's Thai Windows help writes it
so throughout); ชื่อผู้ใช้ (Wiktionary 'username'). The shorter รหัส means any
code and is not a label.

Thai writes no space between words, so the Thai script glues to Latin text: a
label needs no word boundary and a value stops at its first Thai letter
(รหัสผ่านคือP@ss1ครับ yields P@ss1). คือ ("is") joins a label to its value
without a space and is read as an assignment only when ASCII follows. CP874 is
Windows' Thai code page; TIS-620 is the national standard it extends.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _sources
from adscan_core.directory_locale.model import DirectoryLocale, account, concept, password
from adscan_core.directory_locale.scripts import THAI

LOCALE = DirectoryLocale(
    code="th",
    english_name="Thai",
    scripts=(THAI,),
    labels=(
        password("รหัสผ่าน"),
        account("ชื่อผู้ใช้"),
    ),
    concepts=(
        concept("access_code", "รหัสการเข้าถึง", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("credentials", "ข้อมูลการลงชื่อเข้าใช้", "ข้อมูลรับรอง", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "วลีรหัสผ่าน", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("pin", "รหัส pin", "หมายเลขรหัสประจำตัว", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("secret_key", "คีย์ลับ", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp874", "tis_620"),
    glued_connectors=("คือ",),
    # Paiyannoi (abbreviation) and the angkhan marks end a phrase.
    value_delimiters="ฯ๚๛",
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        "Microsoft Support (th-TH), change or reset your Windows password, checked 2026-12-10: "
        "https://support.microsoft.com/th-th/windows/8271d17c-9f9e-443f-835a-8318c8f68b9c",
        "Wiktionary, 'คือ' (Thai verb: to be): https://en.wiktionary.org/wiki/%E0%B8%84%E0%B8%B7%E0%B8%AD",
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
