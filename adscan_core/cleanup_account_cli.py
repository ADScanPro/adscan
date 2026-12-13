"""The client's cleanup account on the command line, shared by every entry that takes ``-u/-p``.

The cleanup account is the account a client hands over so ADscan can undo its
own directory changes; it is never used for the assessment. ``ci``, ``execute``
and ``doctor`` take the scan account as ``-u`` / ``-p``; they take the cleanup
account the same way, through the flags declared here once, so the three parsers
and the launcher help (``adscan_core.cli_passthrough_spec``) cannot drift.

The flags feed the same store as the ``ADSCAN_CLEANUP_*`` variables and the scan
configuration's ``cleanup_credential`` section
(``adscan_internal.services.cleanup_credential_loader``). Precedence: a flag,
then the environment, then the scan configuration.

The secret is handled like ``-p``: the launcher hands it to the engine as a file
(``adscan_core.secret_handoff``), every logged command line masks it
(``adscan_core.secret_argv``), and ``--cleanup-password -`` reads it from
standard input (a hidden prompt on a terminal) so it never sits on a command
line. ``--cleanup-username`` alone takes the secret from ``ADSCAN_CLEANUP_SECRET``.

Stdlib only: the host launcher and the engine both import it.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "USERNAME_FLAGS",
    "PASSWORD_FLAGS",
    "DOMAIN_FLAGS",
    "USERNAME_DEST",
    "PASSWORD_DEST",
    "DOMAIN_DEST",
    "FLAG_HELP",
    "CleanupAccountArguments",
    "add_cleanup_account_arguments",
]

#: Long form first, then the short one, mirroring ``--username, -u`` / ``--password, -p``.
USERNAME_FLAGS: tuple[str, ...] = ("--cleanup-username", "-cu")
PASSWORD_FLAGS: tuple[str, ...] = ("--cleanup-password", "-cp")
#: No short form: ``-d`` is ``--domain`` on ``execute``/``doctor`` and ``--debug`` on ``ci``.
DOMAIN_FLAGS: tuple[str, ...] = ("--cleanup-domain",)

USERNAME_DEST = "cleanup_username"
PASSWORD_DEST = "cleanup_password"
DOMAIN_DEST = "cleanup_domain"

#: One-line help per flag (client-facing: the launcher and the engine both print it).
FLAG_HELP: dict[str, str] = {
    USERNAME_DEST: (
        "Cleanup account: an account your client provided only to undo ADscan's own "
        "directory changes, never used for the assessment. Overrides "
        "ADSCAN_CLEANUP_USERNAME and the scan configuration."
    ),
    PASSWORD_DEST: (
        "Password or NT hash of the cleanup account. `-` asks for it without showing "
        "it (or reads one line of standard input), so it stays off the command line. "
        "Omitted: read from ADSCAN_CLEANUP_SECRET."
    ),
    DOMAIN_DEST: (
        "Domain the cleanup account belongs to. Omitted: the account is used for every "
        "domain of the run."
    ),
}


@dataclass(frozen=True)
class CleanupAccountArguments:
    """The cleanup account as typed on the command line (empty fields when absent).

    ``secret`` is excluded from ``repr`` so a logged config never prints it.
    """

    username: str = ""
    secret: str = field(default="", repr=False)
    domain: str = ""

    @property
    def given(self) -> bool:
        """Whether any cleanup flag was passed."""
        return bool(self.username or self.secret or self.domain)

    @classmethod
    def from_namespace(cls, ns: Any) -> "CleanupAccountArguments":
        """Read the three flags from a parsed namespace (missing attributes are absent)."""
        return cls(
            username=str(getattr(ns, USERNAME_DEST, None) or "").strip(),
            secret=str(getattr(ns, PASSWORD_DEST, None) or ""),
            domain=str(getattr(ns, DOMAIN_DEST, None) or "").strip(),
        )


def add_cleanup_account_arguments(parser: argparse.ArgumentParser) -> None:
    """Register ``--cleanup-username`` / ``--cleanup-password`` / ``--cleanup-domain``."""
    parser.add_argument(
        *USERNAME_FLAGS, dest=USERNAME_DEST, metavar="USER", default=None, help=FLAG_HELP[USERNAME_DEST]
    )
    parser.add_argument(
        *PASSWORD_FLAGS, dest=PASSWORD_DEST, metavar="SECRET", default=None, help=FLAG_HELP[PASSWORD_DEST]
    )
    parser.add_argument(
        *DOMAIN_FLAGS, dest=DOMAIN_DEST, metavar="DOMAIN", default=None, help=FLAG_HELP[DOMAIN_DEST]
    )
