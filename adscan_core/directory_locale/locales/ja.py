"""Japanese. Data only.

Labels: パスワード (Wiktionary 'password'), written half-width (ﾊﾟｽﾜｰﾄﾞ) in
legacy Shift-JIS documents; ユーザー名 and 利用者名 (Wiktionary 'username') with
the common long-vowel-less spelling ユーザ名 and the ID and account forms.
Compounds such as 初期パスワード ("initial password") contain the label.
Deliberately absent: 合言葉 (a spoken watchword, not a login secret).

CP932 is Windows' Japanese code page, a superset of Shift-JIS; EUC-JP comes from
Unix tools, ISO-2022-JP from mail (detected by its escape sequence).
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _east_asian, _sources
from adscan_core.directory_locale.model import DirectoryLocale, account, password
from adscan_core.directory_locale.scripts import HAN, KANA

LOCALE = DirectoryLocale(
    code="ja",
    english_name="Japanese",
    scripts=(KANA, HAN),
    labels=(
        password("パスワード"),
        password("ﾊﾟｽﾜｰﾄﾞ"),
        account("ユーザー名"),
        account("ユーザ名"),
        account("利用者名"),
        account("ユーザーid"),
        account("ユーザid"),
        account("ログインid"),
        account("アカウント名"),
    ),
    legacy_encodings=("cp932", "euc_jp", "iso2022_jp"),
    colon_marks=_east_asian.COLON_MARKS,
    equals_marks=_east_asian.EQUALS_MARKS,
    # The topic particle: パスワードはP@ss1.
    glued_connectors=("は",),
    value_delimiters=_east_asian.VALUE_DELIMITERS + "・",
    opening_delimiters=_east_asian.OPENING_DELIMITERS,
    punctuation_ranges=_east_asian.PUNCTUATION_RANGES,
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        "Half-width forms: Unicode Halfwidth and Fullwidth Forms block, "
        "https://www.unicode.org/charts/PDF/UFF00.pdf",
    ),
)
