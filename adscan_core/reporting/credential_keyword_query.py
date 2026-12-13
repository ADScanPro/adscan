"""The keyword search a client runs to find credentials in directory attributes.

The remediation and verification commands of the directory-attribute credential
findings search ``description`` and ``info`` with a keyword alternation
(``'pass|pwd|secret'``). That English list cannot find a password written in the
directory's own language (``密碼：``, ``預設密碼為``, ``Kennwort``), so the check a
client is told to run, before and after the fix, would come back empty on exactly
the accounts the scan flagged.

This module extends every such alternation with the password words of the
directory locales the estate is written in, read from the ONE vocabulary the
description detector uses (:mod:`adscan_core.directory_locale`), so the client's
query and the detector cannot disagree about which words name a password. The
English words stay first and unchanged; without a locale the command is
byte-identical to the catalog.

Pure logic, stdlib plus the locale registry; safe for the LITE runtime, the PRO
renderer and the web backend.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from adscan_core.directory_locale.model import PASSWORD
from adscan_core.directory_locale.registry import get_directory_locale

#: A quoted PowerShell ``-match`` alternation that starts with the English
#: password keywords: ``'pass|pwd|secret'``, ``'pass|pwd|secret|cred'``.
_ENGLISH_ALTERNATION_RE = re.compile(r"'(pass\|pwd\|secret(?:\|[A-Za-z]+)*)'")

#: The verification-env key carrying the directory locales, comma separated.
DIRECTORY_LOCALES_ENV_KEY = "directory_locales"


def locale_password_keywords(locale_codes: Iterable[str]) -> tuple[str, ...]:
    """The password words of *locale_codes*, as .NET regex fragments.

    A space in a label stands for any run of whitespace (``mot de passe``). Each
    fragment is regex-escaped and safe inside a single-quoted PowerShell string.
    Unknown codes are ignored; order follows the codes, then the registry.
    """
    out: list[str] = []
    seen: set[str] = set()
    for code in locale_codes:
        locale = get_directory_locale(str(code or "").strip())
        if locale is None:
            continue
        for label in locale.labels:
            if label.kind != PASSWORD:
                continue
            fragment = r"\s+".join(re.escape(part) for part in label.text.split())
            fragment = fragment.replace("'", "''")
            if fragment and fragment.casefold() not in seen:
                seen.add(fragment.casefold())
                out.append(fragment)
    return tuple(out)


def extend_password_keyword_query(command: str, locale_codes: Iterable[str]) -> str:
    """Return *command* with every English keyword alternation extended.

    Args:
        command: A client command, possibly carrying ``'pass|pwd|secret'``.
        locale_codes: Directory-locale codes (``zh-tw``, ``de``).

    Returns:
        The command with the locales' password words appended to each
        alternation; unchanged when there is nothing to add.
    """
    if not isinstance(command, str) or "pass|pwd|secret" not in command:
        return command
    extra = locale_password_keywords(locale_codes)
    if not extra:
        return command

    def _extend(match: re.Match[str]) -> str:
        words = match.group(1).split("|")
        known = {w.casefold() for w in words}
        words.extend(word for word in extra if word.casefold() not in known)
        return "'" + "|".join(words) + "'"

    return _ENGLISH_ALTERNATION_RE.sub(_extend, command)


def locale_codes_from_env(env: object) -> tuple[str, ...]:
    """The directory-locale codes a verification env carries (may be empty)."""
    if not isinstance(env, dict):
        return ()
    raw = str(env.get(DIRECTORY_LOCALES_ENV_KEY) or "")
    return tuple(code.strip() for code in raw.split(",") if code.strip())


__all__ = [
    "DIRECTORY_LOCALES_ENV_KEY",
    "extend_password_keyword_query",
    "locale_codes_from_env",
    "locale_password_keywords",
]
