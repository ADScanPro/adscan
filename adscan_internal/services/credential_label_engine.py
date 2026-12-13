"""Share text in any registered language: decoding, and the small value helpers.

The share secret engine reads every text file through :func:`decode_text_bytes`:
a file written by an administrator in the client's own language
(``密碼：Abc@1234``, ``パスワードはAbc@1234``, ``пароль: Abc@1234``) in the
encoding that estate really produces. Every word, script and code page comes
from the directory-locale registry (``adscan_core.directory_locale``); this
module holds none and never branches on a language.

**Decode** with the encoding the file really uses: UTF-8 (BOM or not), UTF-16
(BOM, or the NUL-byte pattern), a 7-bit stateful code page announced by its
escape sequence, then the registered legacy code pages, multi-byte first. Binary
content is never decoded. Which candidate is right is decided by whether its
decode contains a label of a language that uses that code page, because a strict
decode with the wrong legacy code page often succeeds and yields nonsense.

The label normalization that rewrote ``密碼`` to ``password`` for an
English-trained scanner served only CredSweeper, and lives with its parity oracle
(``tests/oracles/credsweeper/credential_label_normalization.py``): the engine's
rules carry every registered label themselves.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import List, Mapping, Optional, Sequence, Tuple

from adscan_core.directory_locale import registry_generation, vocabulary
from adscan_core.directory_locale.vocabulary import Vocabulary

__all__ = [
    "DecodedText",
    "decode_text_bytes",
    "split_numbered_lines",
    "trim_value_delimiters",
    "value_is_prose",
]


@dataclass(frozen=True)
class DecodedText:
    """Text decoded from bytes, with the encoding that produced it."""

    text: str
    encoding: str


# ---------------------------------------------------------------------------
# Compiled patterns (per registry generation)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Compiled:
    vocabulary: Vocabulary
    decode_candidates: Tuple[str, ...]
    selection: Mapping[str, Optional["re.Pattern[str]"]]


@lru_cache(maxsize=4)
def _compiled_for(generation: int) -> _Compiled:
    del generation  # the cache key; the vocabulary is read for the same generation
    vocab = vocabulary()
    selection = {
        encoding: vocab.selection_re(encoding)
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", *vocab.decode_encodings)
    }
    return _Compiled(vocabulary=vocab, decode_candidates=vocab.decode_encodings, selection=selection)


def _compiled() -> _Compiled:
    return _compiled_for(registry_generation())


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def value_is_prose(value: str) -> bool:
    """``True`` when a candidate value is native-script prose, not a secret."""
    return vocabulary().value_is_prose(value)


def trim_value_delimiters(value: str) -> str:
    """Cut a value at the first delimiter of the sentence around it.

    A rule reads a value up to the next ASCII delimiter, so in Chinese
    text ``password = Qz7!kLm2Rx9，請登入後變更`` yields the whole tail. The
    secret is the part before ``，``. Leading full-width quotes are dropped the
    same way (``「Qz7!kLm2Rx9」``). Returns the value unchanged when trimming
    would leave nothing.
    """
    return vocabulary().trim_value(value)


def split_numbered_lines(text: str) -> List[str]:
    """Split text into numbered lines: LF, CRLF and CR all end a line."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------

_UTF8_BOM = b"\xef\xbb\xbf"
_UTF16_LE_BOM = b"\xff\xfe"
_UTF16_BE_BOM = b"\xfe\xff"

#: Bytes sampled to detect UTF-16 without a BOM and binary content.
_SAMPLE_BYTES = 64 * 1024


def _utf16_from_nul_pattern(sample: bytes) -> Optional[str]:
    """Guess UTF-16 byte order from where the NUL bytes sit, or ``None``."""
    if len(sample) < 4:
        return None
    even = sample[0::2]
    odd = sample[1::2]
    even_nul = even.count(0) / max(1, len(even))
    odd_nul = odd.count(0) / max(1, len(odd))
    if odd_nul >= 0.3 and even_nul < 0.05:
        return "utf-16-le"
    if even_nul >= 0.3 and odd_nul < 0.05:
        return "utf-16-be"
    return None


def _candidate_encodings(sample: bytes, legacy: Sequence[str]) -> List[str]:
    """Return the encodings worth trying for content starting with ``sample``.

    Empty when the content is binary (NUL bytes that are not a UTF-16 pattern).
    """
    if sample.startswith(_UTF8_BOM):
        return ["utf-8-sig"]
    if sample.startswith(_UTF16_LE_BOM):
        return ["utf-16"]
    if sample.startswith(_UTF16_BE_BOM):
        return ["utf-16"]
    if b"\x00" in sample:
        utf16 = _utf16_from_nul_pattern(sample)
        return [utf16] if utf16 else []
    escaped = _compiled().vocabulary.escape_signature_encoding(sample)
    if escaped:
        return [escaped, "utf-8", *(enc for enc in legacy if enc != escaped)]
    return ["utf-8", *legacy]


def _has_non_ascii(data: bytes) -> bool:
    return not data.isascii()


def decode_text_bytes(data: bytes) -> Optional[DecodedText]:
    """Decode an in-memory payload with the encoding that yields labels.

    Strict decoding only. The first candidate whose decode contains a label of
    a language that uses that encoding wins; otherwise the first candidate that
    decodes at all. ``None`` for binary content or when nothing decodes.
    """
    if not data:
        return None
    compiled = _compiled()
    candidates = _candidate_encodings(data[:_SAMPLE_BYTES], compiled.decode_candidates)
    if not candidates:
        return None
    if candidates[0] == "utf-8" and not _has_non_ascii(data):
        return DecodedText(text=data.decode("ascii"), encoding="utf-8")
    first_decoded: Optional[DecodedText] = None
    last = len(candidates) - 1
    for index, encoding in enumerate(candidates):
        try:
            text = data.decode(encoding, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
        decoded = DecodedText(text=text.lstrip("\uFEFF"), encoding=encoding)
        utf8 = encoding in ("utf-8", "utf-8-sig")
        if first_decoded is None and (utf8 or index == last):
            # Nothing decoded before and nothing is tried after: this decode is
            # the answer whether it carries a label or not, so the label search
            # (the costly part: every registered label over the whole text) is
            # skipped. It still decides between candidates everywhere else.
            return decoded
        selection = compiled.selection.get(encoding)
        if selection is None and encoding not in compiled.selection:
            selection = compiled.vocabulary.selection_re(encoding)
        if selection is not None and selection.search(decoded.text):
            return decoded
        if first_decoded is None:
            first_decoded = decoded
        if utf8:
            # Valid UTF-8 with non-ASCII bytes is UTF-8; a legacy multi-byte
            # file is practically never valid UTF-8.
            break
    return first_decoded
