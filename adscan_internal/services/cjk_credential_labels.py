"""Chinese credential labels: the zh-TW / zh-CN view of the generic engine.

The Chinese support that shipped first now lives in two places that are not
specific to Chinese: the vocabulary in the directory-locale registry
(``adscan_core/directory_locale/locales/zh_tw.py`` and ``zh_cn.py``) and the
decoding, normalization and map-back in
:mod:`adscan_internal.services.credential_label_engine`. This module keeps the
names existing callers and tests use; every function is the engine's, so the
behaviour for Chinese is the engine's behaviour, and every other registered
language is handled by the same calls.

Deliberately absent from every list, in every locale: the words for *key*
(``金鑰``/``密鑰``/``密钥``). ``金鑰發佈中心`` is how zh-TW Windows names the
Key Distribution Center, so a key word would recreate the krbtgt false positive
the description detector was built to kill.

New code imports the engine, and the vocabulary through
``adscan_core.directory_locale.vocabulary()``, not this module.
"""

from __future__ import annotations

import re
import sys
import types
from typing import Tuple

from adscan_core.directory_locale import ACCOUNT, PASSWORD, get_directory_locale
from adscan_internal.services import credential_label_engine as _engine
from adscan_internal.services.credential_label_engine import (
    DecodedText,
    NormalizedFile,
    decode_text_bytes,
    normalized_scan_text,
    read_original_lines,
    remap_normalized_findings,
    split_credsweeper_lines,
    stream_normalize_file,
)

__all__ = [
    "CJK_ACCOUNT_LABELS",
    "CJK_PASSWORD_LABELS",
    "CJK_TEXT_ENCODINGS",
    "DecodedText",
    "NormalizedFile",
    "contains_cjk_ideograph",
    "decode_text_bytes",
    "normalize_cjk_credential_labels",
    "normalized_scan_text",
    "read_original_lines",
    "remap_normalized_findings",
    "split_credsweeper_lines",
    "stream_normalize_file",
    "trim_cjk_value_delimiters",
]

_CHINESE_LOCALES = ("zh-TW", "zh-CN")


def _chinese(kind: str) -> Tuple[str, ...]:
    words: dict[str, None] = {}
    for code in _CHINESE_LOCALES:
        locale = get_directory_locale(code)
        if locale is not None:
            words.update(dict.fromkeys(locale.labels_of(kind)))  # type: ignore[arg-type]
    return tuple(words)


def _chinese_encodings() -> Tuple[str, ...]:
    encodings: dict[str, None] = {}
    for code in _CHINESE_LOCALES:
        locale = get_directory_locale(code)
        if locale is not None:
            encodings.update(dict.fromkeys(locale.legacy_encodings))
    return tuple(encodings)


#: Words that name a password, Traditional and Simplified (registry data).
CJK_PASSWORD_LABELS: Tuple[str, ...] = _chinese(PASSWORD)
#: Words that name an account, Traditional and Simplified (registry data).
CJK_ACCOUNT_LABELS: Tuple[str, ...] = _chinese(ACCOUNT)
#: The legacy code pages a Chinese-language estate uses (CP950, GB18030).
CJK_TEXT_ENCODINGS: Tuple[str, ...] = _chinese_encodings()

#: CJK ideographs (Unified + Extension A + compatibility).
_CJK_IDEOGRAPH_RE = re.compile(r"[\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]")


def contains_cjk_ideograph(text: str) -> bool:
    """Return ``True`` when the text holds at least one CJK ideograph."""
    return bool(_CJK_IDEOGRAPH_RE.search(text or ""))


#: The engine's functions under their original Chinese-specific names.
normalize_cjk_credential_labels = _engine.normalize_credential_labels
trim_cjk_value_delimiters = _engine.trim_value_delimiters


class _ForwardTunables(types.ModuleType):
    """Forward the engine's streaming tunables, so setting one here sets it there.

    ``_CHUNK_BYTES``, ``_SAMPLE_BYTES`` and ``_CARRY_CHARS`` are read by the
    engine; a test that shrinks the chunk through this module must shrink the
    engine's.
    """

    _FORWARDED = frozenset({"_CHUNK_BYTES", "_SAMPLE_BYTES", "_CARRY_CHARS"})

    def __getattr__(self, name: str) -> object:
        if name in _ForwardTunables._FORWARDED:
            return getattr(_engine, name)
        raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")

    def __setattr__(self, name: str, value: object) -> None:
        if name in _ForwardTunables._FORWARDED:
            setattr(_engine, name, value)
            return
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _ForwardTunables
