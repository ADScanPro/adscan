"""``adscan wordlists``: see and prepare the audit cracking wordlist.

On the Windows executable the audit corpus (``combined_audit_base.txt``) is not
embedded: it is a separate, checksum-pinned download. This command lets the
operator prepare it BEFORE an engagement (for example on a connected machine
before going into an isolated network), or import a copy they carried in:

    adscan wordlists status
    adscan wordlists install
    adscan wordlists install --from <path-to-file>

``--from`` accepts the published ``.xz`` or the plain corpus and never needs the
network. On Linux the corpus is part of the runtime image, so the command only
reports and never downloads or imports.
"""

from __future__ import annotations

import argparse

from adscan_core.pal.platform import is_windows
from adscan_core.rich_output import print_info, print_success, print_warning
from adscan_internal.services import audit_wordlist_fetch, audit_wordlist_store
from adscan_internal.services.cracking_wordlist_policy import audit_base_is_available
from adscan_internal.services.wordlist_service import missing_optional_guidance


def _wordlists_dir() -> str:
    from adscan_core.pal.paths import wordlists_dir  # noqa: PLC0415

    return str(wordlists_dir())


def add_wordlists_subparser(subparsers) -> argparse.ArgumentParser:
    """Register ``adscan wordlists`` on the engine parser."""
    parser = subparsers.add_parser(
        "wordlists",
        help="Check or prepare the audit password-cracking wordlist.",
        description=(
            "Check or prepare the audit password-cracking wordlist. On Windows it "
            "is downloaded once and verified against its published checksum; use "
            "--from to import a copy on a machine without internet access."
        ),
    )
    actions = parser.add_subparsers(dest="wordlists_action", metavar="action")
    actions.add_parser("status", help="Show whether the audit wordlist is ready.")
    install = actions.add_parser(
        "install", help="Download (or import with --from) and verify the audit wordlist."
    )
    install.add_argument(
        "--from",
        dest="source",
        metavar="PATH",
        default=None,
        help="Import a copy you already have (the published .xz or the plain file). "
        "Works offline.",
    )
    return parser


def _status(folder: str) -> int:
    asset = audit_wordlist_store.current_asset()
    if not is_windows():
        if audit_base_is_available(folder):
            print_success(f"{asset.plain_name} is part of this runtime image.")
            return 0
        for line in missing_optional_guidance(asset.plain_name, wordlists_dir=folder):
            print_warning(line)
        return 1
    if audit_wordlist_store.marker_is_valid(folder):
        print_success(
            f"Audit wordlist ready and verified: {audit_wordlist_store.plain_path(folder)}"
        )
        return 0
    previous_tag = audit_wordlist_store.verified_under_another_pin(folder)
    if previous_tag is not None:
        print_info(
            f"The audit wordlist on this machine is from {previous_tag}. This version "
            f"of ADscan uses {asset.release_tag}, the list its Linux image ships. "
            "Run: adscan wordlists install to replace it."
        )
        return 1
    if audit_wordlist_store.has_candidate(folder):
        print_info(
            f"An audit wordlist file is in {folder} and will be verified the first "
            "time it is used. Run: adscan wordlists install to verify it now."
        )
        return 0
    if audit_base_is_available(folder):
        print_success("The audit wordlist ships inside this ADscan executable.")
        return 0
    for line in missing_optional_guidance(asset.plain_name, wordlists_dir=folder):
        print_warning(line)
    return 1


def handle_wordlists_command(args: argparse.Namespace) -> int:
    """Dispatch ``adscan wordlists``. Returns the process exit code."""
    folder = _wordlists_dir()
    action = getattr(args, "wordlists_action", None) or "status"
    if action == "status":
        return _status(folder)
    if not is_windows():
        asset = audit_wordlist_store.current_asset()
        print_info(
            f"On Linux {asset.plain_name} is part of the runtime image; "
            "nothing is downloaded or imported."
        )
        return _status(folder)
    ok = audit_wordlist_fetch.install_audit_wordlist(
        folder, source=getattr(args, "source", None)
    )
    return 0 if ok else 1


__all__ = ["add_wordlists_subparser", "handle_wordlists_command"]
