"""The one place that words a Windows account-creation command.

``net user <name> <password> /add`` stops and asks a question when the password
is longer than 14 characters ("The password entered is longer than 14
characters. Computers with Windows prior to Windows 2000 will not be able to
use this account. Do you want to continue this operation? (Y/N) [Y]:"). Run
where nobody can answer (a scheduled task, a Group Policy task, a SQL Server
command shell) the command never returns: the account is not created, the
process stays on the host waiting for a keystroke, and the step that planted it
waits for an account that will never appear.

Measured on 2026-11-27 on a Windows Server 2019 domain controller: the Group
Policy step's 20-character password left four ``net user`` processes waiting
and no account after twenty minutes; the same command with ``/y`` created the
account at once.

``/y`` answers the question in advance, so the command is the same for every
password length. Every account-creation command ADscan runs on a host is built
here; ``tests/unit/services/test_windows_account_commands.py`` fails on one
built anywhere else.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from adscan_core.generated_secrets import (
    register_generated_account,
    register_generated_secret,
)

#: Answers every confirmation ``net`` would ask (the long-password question).
_NO_PROMPT_SWITCH = "/y"


def net_user_add_command(
    username: str,
    password: str,
    *,
    quoted: bool = False,
    domain: bool = False,
) -> str:
    """Return the command that creates ``username`` and never waits for input.

    Args:
        username: Account name to create.
        password: Its password, any length.
        quoted: Wrap the name and the password in double quotes (for a command
            line whose values may hold spaces).
        domain: Add ``/domain`` so the account is created in the domain from a
            host that is not a domain controller.

    Returns:
        ``net user <name> <password> /add /y`` (plus ``/domain`` when asked).
    """
    name = str(username or "").strip()
    secret = str(password or "")
    if not name or not secret:
        raise ValueError("an account-creation command needs a name and a password")
    # Before the command text exists: the password is handed to the secret
    # masker and the name is remembered as an account ADscan creates, so no log
    # line that later quotes this command (a SQL statement, a task definition, a
    # debug preview) can carry the password in clear, and the owner-search flow
    # never treats the account as a mistyped client account.
    register_generated_secret(secret)
    register_generated_account(name)
    if quoted:
        name, secret = f'"{name}"', f'"{secret}"'
    command = f"net user {name} {secret} /add {_NO_PROMPT_SWITCH}"
    return f"{command} /domain" if domain else command


# ``net user <name> <password> /add`` wherever it is quoted (a SQL statement, a
# task command line): the name and the password, each bare or double-quoted.
_ACCOUNT_CREATION_RE = re.compile(
    r'(?i)(\bnet(?:1)?(?:\.exe)?\s+user\s+(?:"[^"\r\n]+"|[^\s"]+)\s+)'
    r'(?:"([^"\r\n]+)"|([^\s"\']+))'
    r"(?=\s+/add\b)"
)


def mark_account_command_secrets(text: str, mark: Callable[[str, str], str]) -> str:
    """Return ``text`` with the password of every account-creation command marked.

    A logger that prints a remote command or a SQL statement passes the text
    through here first, so the password is masked by its SHAPE in the command
    even when the value was never registered with the masker (a password typed
    by the operator, a command built by another tool). ``mark`` is
    ``mark_sensitive``; it is called as ``mark(password, "password")``.
    """
    if not text or "/add" not in text.lower():
        return text

    def _swap(match: re.Match[str]) -> str:
        quoted, bare = match.group(2), match.group(3)
        if quoted is not None:
            return f'{match.group(1)}"{mark(quoted, "password")}"'
        return f"{match.group(1)}{mark(bare, 'password')}"

    return _ACCOUNT_CREATION_RE.sub(_swap, text)


__all__ = ("mark_account_command_secrets", "net_user_add_command")
