"""Hashcat cracking service.

This module encapsulates small, reusable helpers for processing hashcat
output, so that the monolithic CLI in ``adscan.py`` does not need to
own all of the cracking logic directly.

The goal is to progressively migrate hash-cracking responsibilities into
service-layer components that can be tested in isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional
import logging
import re

from adscan_internal import telemetry
from adscan_internal.rich_output import print_error, print_exception
from adscan_internal.services.base_service import BaseService


logger = logging.getLogger(__name__)

#: hashcat writes a plaintext as ``$HEX[<hex of the bytes>]`` ("autohex") when
#: printing it raw would be ambiguous: it contains the ``:`` separator, ends in
#: whitespace, is not printable UTF-8 (a control character, or bytes in a legacy
#: code page), or is itself literally ``$HEX[...]``. Because that last case is
#: hexified too, every ``$HEX[...]`` hashcat prints is one it produced, so decoding
#: it never alters a real password. Measured on hashcat 7.1.2 and 8.0.0 (potfile
#: and ``--show --username --outfile-format 2`` alike; plain UTF-8 such as CJK,
#: Cyrillic or the euro sign is written as it is).
_HEX_PLAIN_RE = re.compile(r"^\$HEX\[([0-9a-fA-F]*)\]$")


def decode_hashcat_plain(plain: str) -> str:
    """Return the password behind one plaintext field of hashcat output.

    A ``$HEX[...]`` field is decoded to its UTF-8 text. One whose bytes are not
    valid UTF-8 (a legacy code page) has no faithful text form and is kept as
    hashcat wrote it, so it is never replaced by a different password.
    """
    match = _HEX_PLAIN_RE.match(plain or "")
    if not match or len(match.group(1)) % 2:
        return plain
    try:
        return bytes.fromhex(match.group(1)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return plain


def encode_hashcat_plain(secret: str) -> str:
    """Write ``secret`` the way hashcat would in a ``user:plain`` line.

    The inverse of :func:`decode_hashcat_plain`, for a password recovered by
    another engine and merged into hashcat-shaped output: a value hashcat would
    have hexified is written as ``$HEX[...]`` so the shared parser reads it back
    exactly.
    """
    text = str(secret or "")
    if (
        ":" in text
        or (text and text[-1].isspace())
        or _HEX_PLAIN_RE.match(text)
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)
    ):
        return "$HEX[" + text.encode("utf-8").hex() + "]"
    return text


def parse_hashcat_show_line(line: str) -> tuple[str, str] | None:
    """Split one ``user:plain`` line of hashcat output into the pair, decoded.

    The plaintext is the field after the first ``:`` (hashcat hexifies any
    password holding a ``:``); a line with further ``:`` fields keeps only the
    second, as before. ``None`` for a line with no separator or no user.
    """
    text = (line or "").strip()
    if ":" not in text:
        return None
    parts = text.split(":")
    username = parts[0]
    if not username:
        return None
    return username, decode_hashcat_plain(parts[1])


@dataclass
class HashcatCrackingResult:
    """Result of processing a hashcat cracked output file.

    Attributes:
        credentials: Mapping of username to cracked password.
        file_path: Path to the processed file.
    """

    credentials: Dict[str, str]
    file_path: str

    def has_credentials(self) -> bool:
        """Return True when at least one credential was recovered."""

        return bool(self.credentials)


class HashcatCrackingService(BaseService):
    """Service for post-processing hashcat cracking results.

    This service does **not** execute hashcat itself. Instead, it focuses on
    reading hashcat output files and extracting usable credentials in a
    structured way. Execution and orchestration remain the responsibility of
    the CLI layer for now.
    """

    def extract_creds_from_hash(
        self,
        file_path: str,
    ) -> Optional[HashcatCrackingResult]:
        """Extract credentials from a hashcat output file.

        The expected format is one credential per line using a ``:`` separator:

        - ``username:password``
        - ``username:password:extra:fields`` (only the first two fields matter)

        Empty lines and lines without a ``:`` separator are ignored. A password
        hashcat wrote as ``$HEX[...]`` is decoded (:func:`decode_hashcat_plain`).

        Args:
            file_path: Path to the file produced by hashcat (e.g. ``--show``
                output redirected to disk).

        Returns:
            HashcatCrackingResult with a mapping of ``username -> password``,
            or ``None`` if an unrecoverable error occurred while reading the
            file.
        """

        creds: Dict[str, str] = {}
        try:
            with open(file_path, "r", encoding="utf-8") as handle:
                for raw_line in handle:
                    pair = parse_hashcat_show_line(raw_line)
                    if pair is None:
                        continue
                    username, password = pair
                    creds[username] = password

            logger.debug(
                "Extracted %d credential(s) from hashcat file %s",
                len(creds),
                file_path,
            )
            return HashcatCrackingResult(credentials=creds, file_path=file_path)

        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_error("Error extracting credentials from the hashcat output file.")
            print_exception(show_locals=False, exception=exc)
            logger.exception(
                "Failed to extract credentials from hashcat output file: %s",
                file_path,
            )
            return None


__all__ = [
    "HashcatCrackingService",
    "HashcatCrackingResult",
    "decode_hashcat_plain",
    "encode_hashcat_plain",
    "parse_hashcat_show_line",
]


