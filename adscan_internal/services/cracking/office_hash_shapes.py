"""Office document hashes: which hashcat mode an ``office2john`` line needs, and its job line.

``office2john`` (John jumbo) reads an encrypted Office file and prints one line
per file. ADscan uses it ONLY to extract that hash; cracking goes through the
background cracking job like every other hash (hashcat on Linux, John as the
Windows CPU fallback), so the line has to become a hashcat ``-m`` mode and a
``label:token`` line both crackers load:

* ``$office$*2007*...``, ``$office$*2010*...``, ``$office$*2013*...``: the
  OOXML encryption of Office 2007, 2010 and 2013 or later, hashcat modes 9400,
  9500 and 9600, John format ``office``;
* ``$oldoffice$0*...`` / ``$oldoffice$1*...``: Office 97-2003 RC4 with MD5,
  hashcat 9700; ``$oldoffice$3*...`` / ``$oldoffice$4*...``: RC4 CryptoAPI with
  SHA-1, hashcat 9800; John format ``oldoffice`` for both.

``office2john`` prefixes the token with the file name and, for the legacy
formats, appends ``:::...`` fields. Every cracking line ADscan hands hashcat is
read with ``--username`` (``cli/cracking.py``), so the job line is exactly
``<label>:<token>``: the label is how the result maps back to the document, and
nothing follows the token. Pure functions, no I/O.
"""

from __future__ import annotations

import re

#: hashcat modes of the Office document families, newest first.
OFFICE_2007_MODE = "9400"
OFFICE_2010_MODE = "9500"
OFFICE_2013_MODE = "9600"
OLD_OFFICE_MD5_MODE = "9700"
OLD_OFFICE_SHA1_MODE = "9800"

OFFICE_DOCUMENT_MODES: frozenset[str] = frozenset(
    {
        OFFICE_2007_MODE,
        OFFICE_2010_MODE,
        OFFICE_2013_MODE,
        OLD_OFFICE_MD5_MODE,
        OLD_OFFICE_SHA1_MODE,
    }
)

_OFFICE_VERSION_MODES: dict[str, str] = {
    "2007": OFFICE_2007_MODE,
    "2010": OFFICE_2010_MODE,
    "2013": OFFICE_2013_MODE,
}
_OLD_OFFICE_TYPE_MODES: dict[str, str] = {
    "0": OLD_OFFICE_MD5_MODE,
    "1": OLD_OFFICE_MD5_MODE,
    "3": OLD_OFFICE_SHA1_MODE,
    "4": OLD_OFFICE_SHA1_MODE,
}

_TOKEN = re.compile(r"\$(?:old)?office\$[^:\s]+")


def office_hash_token(line: str) -> str | None:
    """The bare ``$office$`` / ``$oldoffice$`` token of an ``office2john`` line."""
    match = _TOKEN.search(str(line or ""))
    return match.group(0) if match else None


def office_hashcat_mode(token: str) -> str | None:
    """The hashcat ``-m`` mode a token needs, or ``None`` for a shape no mode loads."""
    text = str(token or "")
    if text.startswith("$office$*"):
        parts = text.split("*")
        return _OFFICE_VERSION_MODES.get(parts[1]) if len(parts) > 1 else None
    if text.startswith("$oldoffice$"):
        kind = text[len("$oldoffice$") :].split("*", 1)[0]
        return _OLD_OFFICE_TYPE_MODES.get(kind)
    return None


def office_job_line(label: str, line: str) -> tuple[str, str] | None:
    """``(mode, "<label>:<token>")`` for one ``office2john`` line, or ``None``."""
    token = office_hash_token(line)
    if not token:
        return None
    mode = office_hashcat_mode(token)
    if not mode:
        return None
    clean_label = str(label or "").replace(":", "_").strip()
    if not clean_label:
        return None
    return mode, f"{clean_label}:{token}"


__all__ = [
    "OFFICE_2007_MODE",
    "OFFICE_2010_MODE",
    "OFFICE_2013_MODE",
    "OFFICE_DOCUMENT_MODES",
    "OLD_OFFICE_MD5_MODE",
    "OLD_OFFICE_SHA1_MODE",
    "office_hash_token",
    "office_hashcat_mode",
    "office_job_line",
]
