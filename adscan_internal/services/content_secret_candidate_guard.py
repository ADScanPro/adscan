"""Reject content-extracted tokens that must never become a spray candidate.

A secret pulled out of file content (a secret review rule, an AI-triage hit, a
local-language label pre-pass) is only sometimes a real password. A command
line like ``net use \\\\h\\s <pass> /user:north\\svc_bk`` makes an extractor
return ``/user:north\\svc_bk`` — a command SWITCH, not the password — and a zip
read as text returns ``PK\\x03\\x04...`` binary garbage. If such a token reaches
password spraying it is sent against real domain accounts: wasted attempts,
lockout risk, and a meaningless entry in the client report.

This module is the ONE place that decides whether a discovered-in-content token
is structurally a password at all. Every seam that promotes a content secret to
a spray/credential candidate consults :func:`looks_like_nonpassword_content_token`;
none re-implements the rule. The guard is CONSERVATIVE by design: it rejects only
tokens that cannot be a password (a command switch, a bare ``DOMAIN\\user``
principal, the ``*`` net-use prompt, binary/control bytes), never a plausible
password that merely looks unusual. A real password carrying a backslash keeps
its symbols (``P@ss\\w0rd!``) and is not mistaken for a principal.

A second predicate, :func:`names_an_account_not_a_password`, answers a narrower
question for the SPRAY seams only: is this value an account NAME? A table row
``account: svc_app password: <secret>`` must contribute its password, never the
account name, to the candidates sprayed against every domain account. It is not
applied to the report: a password that literally equals an account name is a
real finding, and trying an account's own name against that account is the
separate user-as-password check of the spray queue, which this does not touch.
"""

from __future__ import annotations

import re
from typing import Iterable

__all__ = ["looks_like_nonpassword_content_token", "names_an_account_not_a_password"]

#: A Windows command switch carrying a value: ``/user:...``, ``/persistent:no``.
#: ``option:value`` is never a password shape, whatever the value is.
_WINDOWS_SWITCH_WITH_VALUE = re.compile(r"^/[A-Za-z][A-Za-z0-9-]*:")

#: Bare command switches a credential extractor picks up off a command line.
_BARE_SWITCHES = frozenset(
    {
        "/user",
        "/savecred",
        "/delete",
        "/del",
        "/add",
        "/persistent",
        "/smartcard",
        "/home",
        "/y",
        "/yes",
        "/n",
        "/no",
        "-p",
        "-u",
        "-d",
        "--password",
        "--user",
        "--username",
        "--domain",
    }
)

#: A bare ``DOMAIN\\user`` principal: both sides are the account-name charset
#: (letters, digits, ``. _ $ -``) with exactly one backslash and no whitespace.
#: A real password carrying a backslash practically always also carries a symbol
#: outside this charset (``@ ! # ...``), so it does not match and is kept.
_PRINCIPAL = re.compile(r"^[A-Za-z0-9._$-]+\\[A-Za-z0-9._$-]+$")


def looks_like_nonpassword_content_token(value: str | None) -> bool:
    """Return ``True`` when a content-extracted token cannot be a password.

    Used at every content-secret -> spray/credential-candidate seam. ``True``
    means "do not spray this, do not store it as a credential": it is a command
    switch, a ``DOMAIN\\user`` principal, the ``*`` net-use prompt, or binary
    content misread as text. Empty input is not a password either.
    """
    raw = str(value or "").strip()
    if not raw:
        return True
    # Binary content read as text (a zip is ``PK\x03\x04...``). A NUL or any
    # other control byte never belongs to a typed password.
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return True
    if raw == "*":
        return True
    lowered = raw.lower()
    if lowered in _BARE_SWITCHES:
        return True
    if _WINDOWS_SWITCH_WITH_VALUE.match(raw):
        return True
    if _PRINCIPAL.match(raw):
        return True
    return False


def _account_forms(value: str) -> set[str]:
    """The casefolded forms of ``value`` an account name can take (``user@realm``)."""
    folded = value.casefold()
    forms = {folded}
    if "@" in folded:
        local = folded.split("@", 1)[0]
        if local:
            forms.add(local)
    return forms


def names_an_account_not_a_password(
    value: str | None,
    *,
    context_line: str | None = None,
    paired_username: str | None = None,
    known_accounts: Iterable[str] | None = None,
) -> bool:
    """Return ``True`` when a content value is an account name, not a password.

    Used at every content-secret -> SPRAY seam, after
    :func:`looks_like_nonpassword_content_token`. ``True`` means "do not spray
    this value as a password": it is

    * the username the same finding paired it with (``paired_username``);
    * the account its own line names (``account: <value> password: ...`` in any
      registered language, read through the principal-attribution SSOT); or
    * a sAMAccountName already known in the domain (``known_accounts``).

    A value that is also the password named on its own line is kept: a row that
    sets an account's password to its own name is a real exposure.
    """
    raw = str(value or "").strip()
    if not raw:
        return False
    forms = _account_forms(raw)
    paired = str(paired_username or "").strip()
    if paired and _account_forms(paired.split("\\")[-1]) & forms:
        return True
    if known_accounts:
        known = {str(name or "").strip().casefold() for name in known_accounts}
        if known & forms:
            return True
    context = str(context_line or "")
    if context and raw in context:
        from adscan_internal.services.secret_recovery_service import (  # noqa: PLC0415
            named_principals,
        )

        named = {name.casefold() for name in named_principals(context)}
        if named & forms and not _line_sets_password_to(context, raw):
            return True
    return False


def _line_sets_password_to(context: str, value: str) -> bool:
    """``True`` when the line's password label carries exactly ``value``."""
    from adscan_core.directory_locale.vocabulary import HSPACE_CLASS, vocabulary  # noqa: PLC0415

    vocab = vocabulary()
    labels = "|".join(part for part in (r"pass(?:word|wd)?|pwd", vocab.password_pattern) if part)
    pattern = re.compile(
        rf"(?:{labels})[{HSPACE_CLASS}]*[{vocab.assignment_mark_class}][{HSPACE_CLASS}]*"
        rf"[\"']?{re.escape(value)}(?![^\s\"',;])",
        re.IGNORECASE,
    )
    return bool(pattern.search(context))
