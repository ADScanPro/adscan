"""Decode hashcat ``$HEX[...]`` wordlist lines into the raw bytes John reads.

hashcat stores a candidate that is not plain text (non-ASCII, or containing a
character that would break a line) as ``$HEX[<hex of the bytes>]`` and decodes it
itself. John the Ripper has no such convention: it tries the line literally, so
every ``$HEX[...]`` candidate (the shipped audit base holds about 135,000 of them:
accented Latin, Cyrillic, CJK) is silently lost on the John fallback path used on
Windows. John reads raw UTF-8 for UTF-16 formats such as NT, so the fix is to hand
it the decoded bytes.

The decoded candidates are written to a small sidecar next to the wordlist by a
streamed, line-bounded pass (memory does not grow with the list), cached by the
wordlist's size and mtime so the scan runs once. The caller runs John a second time
over the sidecar; the main wordlist pass is left untouched.
"""

from __future__ import annotations

import binascii
import hashlib
import os
import re
import tempfile
from pathlib import Path
from typing import Callable

from adscan_core.pal.paths import scratch_dir

_PREFIX = b"$HEX["
_SUFFIX = b"]"


def decode_hex_candidate(line: bytes) -> bytes | None:
    """Return the bytes behind one ``$HEX[...]`` line, or ``None``.

    ``None`` means the line is not a well-formed hex candidate, or decodes to
    something a line-based wordlist cannot carry (empty, a newline, a carriage
    return or a NUL).
    """
    stripped = line.rstrip(b"\r\n")
    if not (stripped.startswith(_PREFIX) and stripped.endswith(_SUFFIX)):
        return None
    body = stripped[len(_PREFIX) : -len(_SUFFIX)]
    if not body or len(body) % 2:
        return None
    try:
        decoded = binascii.unhexlify(body)
    except (binascii.Error, ValueError):
        return None
    if not decoded or any(byte in decoded for byte in (b"\n", b"\r", b"\x00")):
        return None
    return decoded


def _cache_key(wordlist: Path) -> str:
    stat = wordlist.stat()
    digest = hashlib.sha1(
        f"{wordlist.resolve()}|{stat.st_size}|{stat.st_mtime_ns}".encode("utf-8", "replace"),
        usedforsecurity=False,
    ).hexdigest()[:12]
    return digest


def _candidate_dirs(wordlist: Path) -> list[Path]:
    return [wordlist.parent, scratch_dir()]


def _hex_candidate(line: bytes) -> bytes | None:
    if not line.startswith(_PREFIX):
        return None
    return decode_hex_candidate(line)


#: A UTF-8 lead byte of a 3- or 4-byte sequence (U+0800 and above: CJK, the euro
#: sign, emoji). hashcat 7.1.x drops most of these candidates in every mode that
#: converts UTF-8 to UTF-16 (``hashcat_wide_char``); John hashes them.
_WIDE_LEAD = re.compile(rb"[\xe0-\xf4]")


def _wide_candidate(line: bytes) -> bytes | None:
    decoded = _hex_candidate(line)
    if decoded is None:
        decoded = line.rstrip(b"\r\n") or None
    if decoded is None or not _WIDE_LEAD.search(decoded):
        return None
    try:
        decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded


def build_hex_sidecar(wordlist_path: str) -> str | None:
    """Return a file of decoded ``$HEX[...]`` candidates for ``wordlist_path``.

    Returns ``None`` when the wordlist has no decodable ``$HEX`` line (John can read
    it as it is), when it cannot be read, or when no directory is writable. Never
    raises. A previously built sidecar for the same size and mtime is reused, and a
    wordlist known to hold none leaves an empty marker so it is not rescanned.
    """
    return _build_sidecar(wordlist_path, "john-hex", _hex_candidate)


def build_wide_character_sidecar(wordlist_path: str) -> str | None:
    """Return a file of the candidates holding a 3- or 4-byte UTF-8 character.

    Raw UTF-8 lines and decoded ``$HEX[...]`` lines are both considered. Same
    caching, streaming and failure contract as :func:`build_hex_sidecar`.
    """
    return _build_sidecar(wordlist_path, "wide-char", _wide_candidate)


def _build_sidecar(
    wordlist_path: str, tag: str, pick: Callable[[bytes], bytes | None]
) -> str | None:
    try:
        source = Path(wordlist_path)
        key = _cache_key(source)
    except (OSError, ValueError):
        return None
    name = f"{source.name}.{tag}-{key}.txt"
    for directory in _candidate_dirs(source):
        target = directory / name
        try:
            if target.exists():
                return str(target) if target.stat().st_size > 0 else None
        except OSError:
            continue
    for directory in _candidate_dirs(source):
        target = directory / name
        tmp_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=f".{tag}-", suffix=".tmp")
            written = 0
            with os.fdopen(fd, "wb") as out, open(source, "rb") as handle:
                for line in handle:
                    decoded = pick(line)
                    if decoded is not None:
                        out.write(decoded + b"\n")
                        written += 1
            os.replace(tmp_path, target)
            return str(target) if written else None
        except OSError:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            continue
    return None
