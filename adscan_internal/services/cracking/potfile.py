"""Where a cracker records the passwords it recovers: always beside the hash file.

hashcat and John keep every recovered ``hash:password`` pair in a pot file. Left
to their defaults, that file lives in the cracker's own profile directory: next
to ``hashcat.bin`` in the image (``/opt/adscan/tools/hashcat-<v>/hashcat.potfile``),
next to ``hashcat.exe`` in the Windows bundle, under ``~/.local/share/hashcat`` or
``~/.john`` on a host install. None of those is inside a workspace, so deleting
the workspace or removing its secrets never reached the cleartext passwords of
every engagement the machine had cracked.

So every invocation that can write or read a pot names one explicitly, derived
from the hash file it cracks. The hash files live in the workspace's cracking
directories, so the pot does too, and both the secret purge and the workspace
delete remove it (``**/*.potfile`` and ``**/*.pot`` are secret-class files).
Deriving it from the hash file also keeps a crack, its ``--show`` read and every
later tier over the same file on one pot, which is what lets a recovered hash be
skipped by the next tier and read back after a ``--runtime`` stop.

Locked by ``tests/unit/services/cracking/test_cracker_pot_inside_workspace.py``,
which fails on any hashcat or John invocation that names no pot.
"""

from __future__ import annotations

import os
from typing import Mapping

#: hashcat's pot inside a cracking directory.
HASHCAT_POTFILE_NAME = "hashcat.potfile"
#: John's pot inside a cracking directory.
JOHN_POT_NAME = "john.pot"
#: hashcat's debug output (``--debug-mode 4``) inside a cracking directory: for
#: every recovery, the list word, the rule and the recovered plaintext. It holds
#: cleartext passwords exactly like the pot, so it lives beside it and is a
#: secret-class file (``**/*.crackdebug`` in ``node_link.artifact_classes``):
#: the secret purge and the workspace delete remove it with the pot.
HASHCAT_DEBUG_NAME = "hashcat.crackdebug"


def _beside(hash_file: str, name: str) -> str:
    # Relative stays relative: the cracker resolves the pot against the same
    # working directory it resolves the hash file against.
    return os.path.join(os.path.dirname(str(hash_file)), name)


def hashcat_potfile_path(hash_file: str) -> str:
    """The pot hashcat writes and reads for ``hash_file`` (its own directory)."""
    return _beside(hash_file, HASHCAT_POTFILE_NAME)


def hashcat_potfile_args(hash_file: str) -> list[str]:
    """``--potfile-path`` for every hashcat crack and ``--show`` over ``hash_file``."""
    return ["--potfile-path", hashcat_potfile_path(hash_file)]


def hashcat_debug_path(hash_file: str) -> str:
    """The debug output hashcat appends to for ``hash_file`` (its own directory)."""
    return _beside(hash_file, HASHCAT_DEBUG_NAME)


def hashcat_debug_args(hash_file: str, rules_path: str | None) -> list[str]:
    """``--debug-mode 4 --debug-file`` for a rule-based crack over ``hash_file``.

    Empty without a rule file: hashcat refuses the flag then ("Use of
    --debug-mode requires -r/--rules-file"), and a ruleless pass tries the list
    words as written, so there is nothing to trace. Read back by
    ``cracking.word_sources`` to say which published list a password came from.
    """
    if not rules_path:
        return []
    return ["--debug-mode", "4", "--debug-file", hashcat_debug_path(hash_file)]


def john_pot_path(hash_file: str) -> str:
    """The pot John writes and reads for ``hash_file`` (its own directory)."""
    return _beside(hash_file, JOHN_POT_NAME)


# --------------------------------------------------------------------------- #
# What ONE pass recovered                                                      #
# --------------------------------------------------------------------------- #
#
# A ``--show`` read returns every hash of the file the pot knows, whoever put it
# there: an earlier tier, an earlier run on the same workspace, or the
# achieved-rate probe. Crediting that read to the pass that ran it is how eight
# passwords from a common list were reported as reuse. The pot is append-only
# (hashcat appends a line per recovery and never rewrites it), so the lines a
# pass appended are exactly what it recovered: record the pot's size before the
# pass, read what was appended after it.


def hashcat_pot_mark(hash_file: str) -> int:
    """The size of ``hash_file``'s pot now: the mark a pass records before it cracks."""
    try:
        return os.path.getsize(hashcat_potfile_path(hash_file))
    except OSError:
        return 0


def _hashes_by_account(hash_file: str) -> dict[str, set[str]]:
    """``{hash text (lower-case): {account (casefolded)}}`` of a ``--username`` file."""
    out: dict[str, set[str]] = {}
    try:
        with open(hash_file, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.rstrip("\r\n")
                account, sep, hash_text = line.partition(":")
                if not sep or not account.strip() or not hash_text.strip():
                    continue
                out.setdefault(hash_text.strip().lower(), set()).add(account.strip().casefold())
    except OSError:
        return {}
    return out


def accounts_potted_since(
    hash_file: str, mark: int, recovered: "Mapping[str, str] | None" = None
) -> frozenset[str] | None:
    """The accounts of ``hash_file`` whose hash the pot gained after ``mark``.

    Casefolded account names. A pot line is ``<hash>:<password>``; it is matched
    to the hash file by its hash, never by its password alone, so two accounts
    that share a password are told apart. A pot smaller than ``mark`` was
    replaced, so it is read whole (the conservative reading for a pot that lost
    entries is still "only what is in it now").

    For a mode whose hash hashcat rewrites when it stores it (a canonical prefix
    added, say), a line that matches no hash of the file is matched through
    ``recovered`` (the ``--show`` result): it ends in ``:<password>`` and names
    the account inside the hash, which every salted mode's hash does.

    ``None`` when there is nothing to tell apart: no pot (a ``--show`` that read
    a recovery read it from the pot, so this only happens when nothing was read)
    or a hash file without accounts. A caller then credits what it read as its
    own, which is all it can know.
    """
    by_hash = _hashes_by_account(hash_file)
    if not by_hash:
        return None
    pot = hashcat_potfile_path(hash_file)
    try:
        size = os.path.getsize(pot)
    except OSError:
        return None
    start = int(mark) if 0 <= int(mark) <= size else 0
    lengths = sorted({len(h) for h in by_hash}, reverse=True)
    found: set[str] = set()
    unmatched: list[str] = []
    try:
        with open(pot, "rb") as handle:
            handle.seek(start)
            for raw in handle:
                line = raw.decode("utf-8", "replace").rstrip("\r\n").lower()
                if not line:
                    continue
                for length in lengths:
                    if len(line) > length and line[length] == ":":
                        accounts = by_hash.get(line[:length])
                        if accounts:
                            found.update(accounts)
                            break
                else:
                    unmatched.append(line)
    except OSError:
        return None
    if unmatched and recovered:
        for account, secret in recovered.items():
            name = str(account or "").strip().casefold()
            plain = str(secret or "").lower()
            if not name or not plain or name in found:
                continue
            if any(line.endswith(":" + plain) and name in line[: -len(plain) - 1] for line in unmatched):
                found.add(name)
    return frozenset(found)


def split_by_pass(
    recovered: "dict[str, str]", found_here: "frozenset[str] | set[str] | None"
) -> "tuple[dict[str, str], dict[str, str]]":
    """``(found by this pass, read back from the pot)`` of a ``--show`` result.

    ``found_here`` ``None`` (nothing to tell apart) keeps everything as found.
    """
    if found_here is None:
        return dict(recovered), {}
    folded = {str(a).casefold() for a in found_here}
    mine = {u: s for u, s in recovered.items() if str(u).strip().casefold() in folded}
    carried = {u: s for u, s in recovered.items() if u not in mine}
    return mine, carried


__all__ = [
    "HASHCAT_DEBUG_NAME",
    "HASHCAT_POTFILE_NAME",
    "JOHN_POT_NAME",
    "accounts_potted_since",
    "hashcat_debug_args",
    "hashcat_debug_path",
    "hashcat_pot_mark",
    "hashcat_potfile_args",
    "hashcat_potfile_path",
    "john_pot_path",
    "split_by_pass",
]
