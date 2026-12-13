"""Mask the secret-bearing arguments of a command line before it is logged.

SSOT for the host launcher. A command line written to a log must never carry a
credential: the worker log of a client appliance and the outside-workspace log
both outlive the engagement. The appliance runner package is stdlib-only and may
not import ``adscan_core``, so ``appliance/runner/adscan_runner/invocation.py``
mirrors this module; ``tests/unit/test_secret_argv_masking.py`` locks the two
together on one corpus.

An option is a secret carrier when its NAME says so (``--password``, ``--hashes``,
``--aes-key``, ``--cleanup-password`` ...) or when it is one of the short secret
flags (``-p``, ``-cp``). Matching the name rather than a list means a future long
flag of that shape is covered without anyone remembering to add it; a new SHORT
secret flag is added to :data:`SHORT_SECRET_FLAGS`. ``--flag value``,
``--flag=value`` and ``-p=value`` are all handled.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Optional

MASK = "***"

_SECRET_FLAG_NAME_RE = re.compile(
    r"(?:pass(?:word|wd|phrase)?|secret|token|hash|aes-?key|api-?key|private-?key|credential)",
    re.IGNORECASE,
)
#: Short options whose value is a secret: the scan password and the cleanup
#: account's (``adscan_core.cleanup_account_cli.PASSWORD_FLAGS``).
SHORT_SECRET_FLAGS = frozenset({"-p", "-cp"})


def flag_carries_secret(flag: str) -> bool:
    """Return True when a command-line option name marks its value as a secret."""
    name = str(flag or "")
    if name in SHORT_SECRET_FLAGS:
        return True
    if not name.startswith("--"):
        return False
    return bool(_SECRET_FLAG_NAME_RE.search(name))


def split_inline_option(item: str) -> Optional[tuple[str, str]]:
    """``("--flag", "value")`` for ``--flag=value`` or ``-p=value``, else ``None``.

    argparse accepts both spellings, so every secret seam must read both.
    """
    text = str(item or "")
    if not text.startswith("-") or text.startswith("-=") or "=" not in text:
        return None
    flag, _, value = text.partition("=")
    return flag, value


def mask_argv(argv: Sequence[str]) -> list[str]:
    """Return a copy of ``argv`` with every secret option's value masked."""
    safe: list[str] = []
    mask_next = False
    for item in argv:
        item = str(item)
        if mask_next:
            safe.append(MASK)
            mask_next = False
            continue
        inline = split_inline_option(item)
        if inline is not None:
            flag, value = inline
            if value and flag_carries_secret(flag):
                safe.append(f"{flag}={MASK}")
                continue
        elif flag_carries_secret(item):
            safe.append(item)
            mask_next = True
            continue
        safe.append(item)
    return safe
