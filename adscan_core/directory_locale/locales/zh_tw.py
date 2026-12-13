"""Traditional Chinese (Taiwan, Hong Kong). Data only.

Labels: 密碼 and 口令 (Wiktionary), 使用者名稱 and 用戶名 (Wiktionary
'username'); the rest are the account and credential-pair forms a zh-TW
administrator writes (帳號, 帳密 "account + password"), as shipped with the
first Chinese detector. Deliberately absent: 金鑰 / 密鑰 ("key"), because zh-TW
Windows names the Key Distribution Center 金鑰發佈中心.

CP950 is Windows' Traditional Chinese code page (Big5 with Microsoft's
extensions); a file saved by a zh-TW Windows tool in the "ANSI" encoding is
CP950.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _east_asian, _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import HAN
from adscan_core.password_locales.data.zh_tw import PACK

LOCALE = DirectoryLocale(
    code="zh-TW",
    english_name="Traditional Chinese",
    scripts=(HAN,),
    labels=(
        password("密碼"),
        password("口令"),
        password("通行碼"),
        password("帳密"),
        account("使用者名稱"),
        account("使用者帳號"),
        account("使用者帳戶"),
        account("用戶名稱"),
        account("用戶名"),
        account("帳號"),
        account("賬號"),
        account("帳戶"),
        account("賬戶"),
    ),
    concepts=(
        concept("pin", "個人識別碼", "pin碼", sources=(_sources.WIKTIONARY_PIN,)),
        concept("secret_key", "密鑰", "金鑰", sources=(_sources.WIKTIONARY_KEY,)),
        concept("access_code", "存取碼", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("credentials", "登入資訊", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "複雜密碼", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp950",),
    colon_marks=_east_asian.COLON_MARKS,
    equals_marks=_east_asian.EQUALS_MARKS,
    # "Is": 預設密碼為P@ssw0rd. Read as an assignment only when ASCII follows.
    glued_connectors=("為", "是"),
    value_delimiters=_east_asian.VALUE_DELIMITERS,
    opening_delimiters=_east_asian.OPENING_DELIMITERS,
    punctuation_ranges=_east_asian.PUNCTUATION_RANGES,
    change_verbs=("變更", "更改", "修改", "重設", "重置"),
    password_pack=PACK,
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        _sources.PRODUCTION_DETECTOR,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
