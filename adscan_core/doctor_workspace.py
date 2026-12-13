"""The throwaway workspace of a connection check (``adscan doctor``), and its leftovers.

A connection check is not an assessment, so it must leave no workspace behind:
no directory a list would show, no database row, nothing of the client's
directory (domain SID, controller and CA names, the change ledger) on disk.

The engine still needs a workspace while the check runs (its session state,
posture probes and logs are workspace-scoped), so the check works in a HIDDEN
directory, ``.doctor-<hex>``, a sibling of the real workspaces. Every listing
(the engine's, the web platform's) skips dot-directories, the same namespace the
live-scan execution workspaces (``.run_*``) use. The check deletes it when it
ends, whatever the verdict.

Two kinds of leftover can still exist, and this module is the ONE place that
recognises them, for the engine and the web platform alike:

* ``.doctor-<hex>`` of a check that was killed before it could clean up
  (SIGKILL after a timeout, a crash, a power cut). Recognised by name, and
  removed only once it has been idle for :data:`STALE_AFTER_SECONDS`, far beyond
  the longest check, so a check running in parallel is never pulled from under.
* ``doctor-<6 hex>`` left by earlier versions, visible in every workspace list:
  the check deleted it and its own shutdown save wrote it back. Recognised by
  name AND by content (only the files such a check wrote, and no workspace
  type), so a workspace a person created with a similar name is never touched.

Pure stdlib so the engine, the worker and the web backend can all ask.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

#: Prefix of the hidden throwaway workspace a connection check works in.
DOCTOR_WORKSPACE_PREFIX = ".doctor-"

#: A connection check's hidden throwaway workspace.
_DOCTOR_WORKSPACE_RE = re.compile(r"^\.doctor-[0-9a-f]{6,32}$")

#: The visible throwaway name earlier versions used (``doctor-`` + 6 hex).
_LEGACY_DOCTOR_WORKSPACE_RE = re.compile(r"^doctor-[0-9a-f]{6}$")

#: Everything an earlier version's check could leave in its workspace: the
#: shutdown save (``variables.json``), the change ledger it flushed, and the
#: logs a failed check kept on purpose. Anything else means it is not one.
_LEGACY_LEFTOVER_ENTRIES = frozenset({"variables.json", "environment_changes.json", "logs"})

#: Idle time after which a hidden throwaway is a leftover. The longest web
#: check is about eight minutes (trust budget plus the operator-decision
#: window); a running check also keeps writing its debug log.
STALE_AFTER_SECONDS = 3600

#: Idle time for an earlier version's visible throwaway. Shorter, because it
#: shows in every workspace list until it goes, and still twice the longest
#: check, so one an older engine is still running is never taken.
LEGACY_STALE_AFTER_SECONDS = 900

#: Bound on the files inspected to date a throwaway (it holds a handful).
_MAX_ENTRIES_INSPECTED = 2000


def new_doctor_workspace_name() -> str:
    """A fresh hidden throwaway name for one connection check."""
    return f"{DOCTOR_WORKSPACE_PREFIX}{uuid.uuid4().hex[:12]}"


def is_doctor_workspace_name(name: Any) -> bool:
    """Whether ``name`` is a connection check's hidden throwaway workspace."""
    return bool(_DOCTOR_WORKSPACE_RE.match(str(name or "")))


def is_legacy_doctor_workspace_name(name: Any) -> bool:
    """Whether ``name`` has the shape of an earlier version's visible throwaway.

    The name alone does not make it a leftover (see :func:`is_legacy_doctor_leftover`).
    """
    return bool(_LEGACY_DOCTOR_WORKSPACE_RE.match(str(name or "")))


def _newest_mtime(root: Path) -> float | None:
    """Most recent modification time in the tree, or ``None`` if unreadable."""
    try:
        newest = root.stat().st_mtime
    except OSError:
        return None
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        for entry in (*dirnames, *filenames):
            seen += 1
            if seen > _MAX_ENTRIES_INSPECTED:
                return newest
            try:
                newest = max(newest, os.lstat(os.path.join(dirpath, entry)).st_mtime)
            except OSError:
                continue
    return newest


def _is_idle(root: Path, *, now: float, stale_after: float) -> bool:
    newest = _newest_mtime(root)
    return newest is not None and now - newest >= stale_after


def is_legacy_doctor_leftover(path: Any) -> bool:
    """Whether ``path`` is a leftover of an earlier version's connection check.

    Conservative on purpose: anything other than exactly what such a check
    wrote, or a ``variables.json`` that names a workspace type (every workspace
    a person creates has one) or cannot be read, is NOT a leftover.
    """
    root = Path(path)
    if not is_legacy_doctor_workspace_name(root.name):
        return False
    if root.is_symlink() or not root.is_dir():
        return False
    try:
        entries = {entry.name for entry in root.iterdir()}
    except OSError:
        return False
    if not entries or not entries <= _LEGACY_LEFTOVER_ENTRIES:
        return False
    logs = root / "logs"
    if "logs" in entries and (logs.is_symlink() or not logs.is_dir()):
        return False
    variables = root / "variables.json"
    if "variables.json" in entries:
        try:
            data = json.loads(variables.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(data, dict) or data.get("type"):
            return False
    return True


def find_doctor_leftovers(
    workspaces_dir: Any,
    *,
    now: float | None = None,
    stale_after: float = STALE_AFTER_SECONDS,
    legacy_stale_after: float = LEGACY_STALE_AFTER_SECONDS,
) -> list[str]:
    """Names under ``workspaces_dir`` that are connection-check leftovers.

    Each kind must be idle for its bound (``stale_after`` for the hidden
    throwaway, ``legacy_stale_after`` for an earlier version's visible one), so
    a check that is still running is never returned.
    Never raises: an unreadable directory returns what could be read.
    """
    base = Path(workspaces_dir)
    current = time.time() if now is None else now
    found: list[str] = []
    try:
        entries: Iterable[os.DirEntry[str]] = list(os.scandir(base))
    except OSError:
        return found
    for entry in entries:
        name = entry.name
        try:
            if entry.is_symlink() or not entry.is_dir():
                continue
        except OSError:
            continue
        root = base / name
        if is_doctor_workspace_name(name):
            if _is_idle(root, now=current, stale_after=stale_after):
                found.append(name)
        elif is_legacy_doctor_leftover(root):
            if _is_idle(root, now=current, stale_after=legacy_stale_after):
                found.append(name)
    return sorted(found)


__all__ = (
    "DOCTOR_WORKSPACE_PREFIX",
    "LEGACY_STALE_AFTER_SECONDS",
    "STALE_AFTER_SECONDS",
    "find_doctor_leftovers",
    "is_doctor_workspace_name",
    "is_legacy_doctor_leftover",
    "is_legacy_doctor_workspace_name",
    "new_doctor_workspace_name",
)
