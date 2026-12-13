"""Korean. Data only.

Labels: 비밀번호, 패스워드 and the colloquial 비번 (Wiktionary 'password');
사용자명 and 사용자 이름 (Wiktionary 'username'); 아이디 ("ID", Wiktionary 아이디),
which is how a Korean note names the account (아이디: admin / 비밀번호: ...).
Deliberately absent: 암호, which also means cipher (암호화 is "encryption"), so
it would read "암호화: AES256" as a leaked secret.

Korean attaches its topic particle to the label (비밀번호는 P@ss1); it is read as
an assignment only when ASCII follows. CP949 is Windows' Korean code page, a
superset of EUC-KR.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _east_asian, _sources
from adscan_core.directory_locale.model import (
    DirectoryLocale,
    account,
    concept,
    password,
)
from adscan_core.directory_locale.scripts import HANGUL

LOCALE = DirectoryLocale(
    code="ko",
    english_name="Korean",
    scripts=(HANGUL,),
    labels=(
        password("비밀번호"),
        password("패스워드"),
        password("비번"),
        account("아이디"),
        account("사용자명"),
        account("사용자 이름"),
    ),
    concepts=(
        concept("pin", "개인식별번호", "pin 번호", sources=(_sources.WIKTIONARY_PIN,)),
        concept("access_code", "액세스 코드", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("credentials", "자격 증명", "로그인 정보", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("secret_key", "비밀 키", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("cp949", "euc_kr"),
    colon_marks=_east_asian.COLON_MARKS,
    equals_marks=_east_asian.EQUALS_MARKS,
    glued_connectors=("는", "은"),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        "Wiktionary, '아이디': https://en.wiktionary.org/wiki/%EC%95%84%EC%9D%B4%EB%94%94",
        _sources.PYTHON_CODECS,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
