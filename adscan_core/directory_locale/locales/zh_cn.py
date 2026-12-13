"""Simplified Chinese (mainland China, Singapore). Data only.

The Simplified forms of the zh-TW vocabulary: 密码, 口令, 通行码, 账密 for the
password, 用户名 / 用户名称 / 账号 / 账户 for the account. 密钥 ("key") is
deliberately absent, as in every locale.

GB18030 is the mainland standard and a superset of GBK (Windows code page 936),
so one codec reads both.
"""

from __future__ import annotations

from adscan_core.directory_locale.locales import _east_asian, _sources
from adscan_core.directory_locale.model import DirectoryLocale, LanguageEvidence, account, concept, password
from adscan_core.directory_locale.scripts import HAN
from adscan_core.password_locales.data.zh_tw import (
    SIMPLIFIED_MARKERS,
    TRADITIONAL_MARKERS,
)
from adscan_core.password_locales.model import DetectionSignals

LOCALE = DirectoryLocale(
    code="zh-CN",
    english_name="Simplified Chinese",
    scripts=(HAN,),
    labels=(
        password("密码"),
        password("口令"),
        password("通行码"),
        password("账密"),
        account("用户名称"),
        account("用户名"),
        account("账号"),
        account("账户"),
    ),
    concepts=(
        concept("access_code", "访问代码", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("credentials", "凭据", "登录信息", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("passphrase", "通行短语", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("pin", "pin码", "pin 码", "个人标识号", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
        concept("secret_key", "密钥", sources=(_sources.MICROSOFT_TERMINOLOGY,)),
    ),
    legacy_encodings=("gb18030",),
    colon_marks=_east_asian.COLON_MARKS,
    equals_marks=_east_asian.EQUALS_MARKS,
    glued_connectors=("为", "是"),
    value_delimiters=_east_asian.VALUE_DELIMITERS,
    opening_delimiters=_east_asian.OPENING_DELIMITERS,
    punctuation_ranges=_east_asian.PUNCTUATION_RANGES,
    change_verbs=("变更", "更改", "修改", "重设", "重置"),
    # Simplified forms point here and Traditional forms point away (the same
    # index-aligned marker pairs the zh-TW pack declares); kana rules Japanese
    # text out. The environment language profile reads these.
    evidence=LanguageEvidence(
        detection=DetectionSignals(
            domain_suffixes=("cn",),
            script_markers=SIMPLIFIED_MARKERS,
            counter_markers=TRADITIONAL_MARKERS,
            counter_ranges=(("\u3040", "\u30ff"),),
            min_markers=3,
        ),
    ),
    sources=(
        _sources.WIKTIONARY_PASSWORD,
        _sources.WIKTIONARY_USERNAME,
        _sources.PYTHON_CODECS,
        _sources.PRODUCTION_DETECTOR,
        _sources.MICROSOFT_TERMINOLOGY,
    ),
)
