"""Tell the web console on this machine that a workspace was deleted elsewhere.

A PRO console runs on the consultant's own machine, beside the CLI, and both
work on the same workspaces root. Its database holds what it ingested from a
workspace: scans, findings, attack paths, credential metadata, deliverables.
Deleting a workspace has to leave nothing of that client on the machine
(CLAUDE.md, workspace rule), so a delete typed in the CLI must reach those rows
too. The CLI cannot open the console's database, and the console may be down
when the delete happens, so the CLI leaves a NOTICE and the console acts on it:
at its next start, and every few seconds while it runs
(``app.services.workspace_deletion_service.reconcile_cli_deletions``).

Where. The inbox is ``<workspaces root>/.console-deletions/``, the one directory
both sides see (the console's backend sees the workspaces root and nothing else
of the ADscan home). It is dot-prefixed, so no workspace listing shows it, and
it is not a ``.run_*`` name, so no execution-workspace logic touches it.

Who creates it. The console, at start (:func:`ensure_inbox`). Its presence is
how the CLI knows a console is installed: a machine without one never gets a
notice, so a CLI-only user is left with nothing at all.

What a notice carries. Never the workspace name: the name is usually the
client's, and a file naming it would be exactly the residue the delete exists to
remove. A notice is named and keyed by ``HMAC-SHA256(key, name)``, with a random
key the console wrote into the inbox. The console matches it by computing the
same value for each workspace it knows. Anyone who can read the key can test a
guessed name against a pending notice; nobody can read a name out of it. The
notice is removed as soon as the console has acted on it.

Stdlib only: imported by the engine (``delete_workspace_dir``) and by the web
backend, which ships ``adscan_core`` but never the engine.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

#: The inbox directory, directly under the workspaces root.
INBOX_DIRNAME = ".console-deletions"
#: The console's random HMAC key, inside the inbox.
KEY_FILENAME = "key"
#: Suffix of one notice file.
NOTICE_SUFFIX = ".deleted"
#: Schema tag written into every notice.
NOTICE_SCHEMA = "adscan.console_deletion_notice/1"

_KEY_BYTES = 32


def inbox_dir(workspaces_dir: str | os.PathLike[str]) -> Path:
    """The inbox under ``workspaces_dir``."""
    return Path(workspaces_dir) / INBOX_DIRNAME


def _read_key(workspaces_dir: str | os.PathLike[str]) -> bytes | None:
    try:
        raw = (inbox_dir(workspaces_dir) / KEY_FILENAME).read_text(encoding="ascii").strip()
        key = bytes.fromhex(raw)
    except (OSError, ValueError):
        return None
    return key if len(key) >= 16 else None


def console_is_installed(workspaces_dir: str | os.PathLike[str]) -> bool:
    """Whether a console announced itself on this workspaces root (inbox and key)."""
    return _read_key(workspaces_dir) is not None


def ensure_inbox(
    workspaces_dir: str | os.PathLike[str], *, owner: tuple[int, int] | None = None
) -> Path:
    """Create the inbox and its key if missing (console side). Idempotent.

    ``owner`` hands both to the user the engine runs as, when the caller runs as
    root: the CLI must be able to read the key and write notices. The key is
    created once and never rotated, so a notice written before a console restart
    still matches after it.
    """
    inbox = inbox_dir(workspaces_dir)
    inbox.mkdir(mode=0o700, exist_ok=True)
    key_path = inbox / KEY_FILENAME
    if _read_key(workspaces_dir) is None:
        tmp = inbox / f".{KEY_FILENAME}.{secrets.token_hex(4)}"
        tmp.write_text(secrets.token_hex(_KEY_BYTES) + "\n", encoding="ascii")
        os.chmod(tmp, 0o600)
        os.replace(tmp, key_path)
    if owner is not None:
        for path in (inbox, key_path):
            try:
                os.chown(path, owner[0], owner[1])
            except (OSError, AttributeError):
                pass
    return inbox


def workspace_reference(workspaces_dir: str | os.PathLike[str], workspace_name: str) -> str | None:
    """``HMAC-SHA256(key, name)`` in hex, or None when no console is installed."""
    key = _read_key(workspaces_dir)
    if key is None or not workspace_name:
        return None
    return hmac.new(key, workspace_name.encode("utf-8"), hashlib.sha256).hexdigest()


def record_workspace_deletion(
    workspaces_dir: str | os.PathLike[str], workspace_name: str
) -> Path | None:
    """Leave a notice that ``workspace_name`` was deleted (CLI side).

    Returns the notice, or None when no console is installed (nothing to tell)
    or it could not be written. Never raises: the delete itself already
    happened, and a console that missed the notice still lists the workspace,
    where it can be deleted.
    """
    reference = workspace_reference(workspaces_dir, workspace_name)
    if reference is None:
        return None
    inbox = inbox_dir(workspaces_dir)
    target = inbox / f"{reference}{NOTICE_SUFFIX}"
    tmp = inbox / f".{reference}.{secrets.token_hex(4)}.tmp"
    try:
        tmp.write_text(
            json.dumps({"schema": NOTICE_SCHEMA, "reference": reference}) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp, target)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return None
    return target


def pending_references(workspaces_dir: str | os.PathLike[str]) -> list[str]:
    """The references of every notice waiting for the console, sorted."""
    try:
        entries = list(inbox_dir(workspaces_dir).iterdir())
    except OSError:
        return []
    return sorted(
        entry.name[: -len(NOTICE_SUFFIX)]
        for entry in entries
        if entry.is_file() and entry.name.endswith(NOTICE_SUFFIX) and not entry.name.startswith(".")
    )


def acknowledge(workspaces_dir: str | os.PathLike[str], reference: str) -> None:
    """Remove the notice for ``reference`` once the console acted on it."""
    try:
        (inbox_dir(workspaces_dir) / f"{reference}{NOTICE_SUFFIX}").unlink(missing_ok=True)
    except OSError:
        pass


__all__ = [
    "INBOX_DIRNAME",
    "KEY_FILENAME",
    "NOTICE_SCHEMA",
    "NOTICE_SUFFIX",
    "acknowledge",
    "console_is_installed",
    "ensure_inbox",
    "inbox_dir",
    "pending_references",
    "record_workspace_deletion",
    "workspace_reference",
]
