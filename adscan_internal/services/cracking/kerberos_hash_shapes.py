"""The on-disk shapes of an AES AS-REP roast line, for each cracker.

An AS-REP encrypted with AES (etype 17/18) is cracked by hashcat 32100/32200
(``Kerberos 5, etype 17/18, AS-REP``), which reads::

    $krb5asrep$<etype>$<user>$<REALM>$<checksum: last 12 bytes>$<edata>

Until 15.0.1 the vendored formatter wrote every etype in the RC4 layout
(``$krb5asrep$<etype>$<user>@<REALM>:<first 16 bytes>$<rest>``), which no
hashcat mode loads for an AES AS-REP. The bytes are all there, only cut in the
wrong place, so a line captured then is rewritten here instead of being left
uncrackable in an older workspace.

John the Ripper's ``krb5asrep`` reads a third shape (the salt as one field, the
checksum last)::

    $krb5asrep$<etype>$<REALM><user>$<edata>$<checksum>

and keys a recovery by account only when the line carries a ``login:`` prefix.

String functions, plus :func:`recut_asrep_aes_hashfile`, which applies the re-cut
to a file in place for the paths that hand a stored file straight to a cracker.
"""

from __future__ import annotations

import os
import re

#: The AES etypes an AS-REP can carry.
AES_ETYPES: frozenset[str] = frozenset({"17", "18"})

#: The AS-REP AES modes ADscan routed to before 15.0.1, which are hashcat's
#: Kerberos PRE-AUTH modes and load no AS-REP line, mapped to the real ones. A
#: harvest record saved then still carries the old mode.
RETIRED_ASREP_AES_MODES: dict[str, str] = {"19800": "32100", "19900": "32200"}

#: The hashcat AS-REP AES modes.
ASREP_AES_MODES: frozenset[str] = frozenset(RETIRED_ASREP_AES_MODES.values())

#: The HMAC-SHA1-96 checksum length of the AES Kerberos enctypes, in hex.
_AES_CHECKSUM_HEX = 24

# The hashcat 32100/32200 shape.
_HASHCAT_AES_RE = re.compile(
    r"^\$krb5asrep\$(17|18)\$([^$:@]+)\$([^$:]+)\$([0-9a-fA-F]{24})\$([0-9a-fA-F]+)$"
)
# The pre-15.0.1 RC4-layout line for an AES etype.
_LEGACY_AES_RE = re.compile(
    r"^\$krb5asrep\$(17|18)\$([^$:@]+)@([^$:]+):([0-9a-fA-F]{32})\$([0-9a-fA-F]+)$"
)


def _split_login(line: str) -> tuple[str, str]:
    """Split an optional ``login:`` prefix off a roast line."""
    text = (line or "").strip()
    if text.startswith("$krb5"):
        return "", text
    head, sep, rest = text.partition(":")
    if sep and rest.startswith("$krb5"):
        return head.strip(), rest.strip()
    return "", text


def normalize_asrep_aes(raw_hash: str) -> str:
    """Return ``raw_hash`` in the hashcat 32100/32200 shape when it is an AES AS-REP.

    A pre-15.0.1 line is re-cut (the checksum is the last 12 bytes of the whole
    cipher); a line already in the hashcat shape, an RC4 line and any other hash
    are returned unchanged. An optional ``login:`` prefix is kept.
    """
    login, token = _split_login(raw_hash)
    match = _LEGACY_AES_RE.match(token)
    if match is None:
        return (raw_hash or "").strip()
    etype, user, realm, head, rest = match.groups()
    cipher = head + rest
    if len(cipher) <= _AES_CHECKSUM_HEX:
        return (raw_hash or "").strip()
    rebuilt = (
        f"$krb5asrep${etype}${user}${realm}$"
        f"{cipher[-_AES_CHECKSUM_HEX:]}${cipher[:-_AES_CHECKSUM_HEX]}"
    )
    return f"{login}:{rebuilt}" if login else rebuilt


def asrep_aes_principal(raw_hash: str) -> str | None:
    """Return ``user@REALM`` from an AES AS-REP line in either shape, else ``None``."""
    _login, token = _split_login(normalize_asrep_aes(raw_hash))
    match = _HASHCAT_AES_RE.match(token)
    if match is None:
        return None
    return f"{match.group(2)}@{match.group(3)}"


def asrep_aes_to_john(raw_hash: str) -> str | None:
    """Return the John ``krb5asrep`` input line for an AES AS-REP, else ``None``.

    The result is ``login:$krb5asrep$<etype>$<REALM><user>$<edata>$<checksum>``,
    keeping the line's own login or taking the account from the hash, so John's
    ``--show`` reports ``login:password``.
    """
    login, token = _split_login(normalize_asrep_aes(raw_hash))
    match = _HASHCAT_AES_RE.match(token)
    if match is None:
        return None
    etype, user, realm, checksum, edata = match.groups()
    native = f"$krb5asrep${etype}${realm}{user}${edata}${checksum}"
    return f"{login or user}:{native}"


def current_hashcat_mode(mode: str) -> str:
    """Return ``mode``, with a retired AS-REP AES mode replaced by its real one."""
    text = str(mode or "").strip()
    return RETIRED_ASREP_AES_MODES.get(text, text)


def recut_asrep_aes_hashfile(path: str) -> int:
    """Re-cut every pre-15.0.1 AES AS-REP line of ``path`` in place.

    Returns how many lines changed. A file that cannot be read or written is
    left as it is (0), so a caller never fails on it; the crack then reports the
    lines it could not load, as before.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return 0
    fixed = [normalize_asrep_aes(line) if line.strip() else line for line in lines]
    changed = sum(1 for old, new in zip(lines, fixed) if old.strip() != new.strip())
    if not changed:
        return 0
    tmp = f"{path}.recut"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write("".join(f"{line}\n" for line in fixed if line.strip()))
        os.replace(tmp, path)
    except OSError:
        return 0
    return changed


__all__ = [
    "AES_ETYPES",
    "ASREP_AES_MODES",
    "RETIRED_ASREP_AES_MODES",
    "asrep_aes_principal",
    "asrep_aes_to_john",
    "current_hashcat_mode",
    "normalize_asrep_aes",
    "recut_asrep_aes_hashfile",
]
