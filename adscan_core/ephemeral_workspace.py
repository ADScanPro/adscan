"""The throwaway workspace of an ``execute --ephemeral`` run, and its leftovers.

``adscan execute <verb> --ephemeral`` (without ``--workspace``) needs a workspace
while it runs (session state, posture probes and logs are workspace-scoped) but
none of it belongs to anybody once it ends: the run deletes it. The Enterprise
platform runs one for every pass of the crack-time calibration
(``adscan execute benchmark --ephemeral -- calibrate``).

Until 15.0.0 that workspace was a VISIBLE ``exec-<YYYYMMDD-HHMM>`` directory, so
the platform listed it to the client among their workspaces while it ran, and a
pass killed before its cleanup (a worker restart) left it there for good.

Now the run works in a HIDDEN, DECLARED directory, ``.exec-<hex>``: every
listing (the engine's, the web platform's) skips dot-directories, the namespace
the live-scan execution workspaces (``.run_*``) and the connection check's
throwaway (``.doctor-*``, :mod:`adscan_core.doctor_workspace`) already use.
Inside it the run holds two files for its whole life:

* ``.ephemeral-owner.lock``, an advisory lock (:mod:`adscan_core.pal.filelock`)
  the owning process holds. The kernel releases it when that process exits for
  any reason, SIGKILL included, and the lock is visible across containers
  because the workspaces root is one bind-mounted filesystem. So "is the owner
  gone?" is answered by the kernel, not by a clock or a PID (a PID means
  nothing across the engine's per-run container namespaces).
* ``.ephemeral.json``, the declaration that this is a run's throwaway, written
  only AFTER the lock is held. A declared directory whose lock is free is
  therefore a leftover of a run that died, and can go at once.

A run that ends normally removes the declaration first and then releases the
lock (:func:`release_ephemeral_claim`), so a sweep running at the same moment
never takes a workspace its owner is still disposing of.

Recognition of leftovers, for the engine and the web platform alike, is this
module's job (:func:`find_ephemeral_leftovers`):

* a declared ``.exec-<hex>`` with a free owner lock: a killed run, removed now;
* a ``.exec-<hex>`` without a declaration (a failed run that kept only its
  ``logs/`` for the operator, or one that died between creating the directory
  and declaring it): removed after :data:`UNDECLARED_RETENTION_SECONDS` idle;
* a ``.exec-<hex>`` whose lock cannot be tested here (no lock support, or a lock
  file this process may not open): removed after :data:`STALE_AFTER_SECONDS` idle;
* the VISIBLE ``exec-<YYYYMMDD-HHMM>`` an earlier version's domainless
  ``--ephemeral`` run left (only when ``include_legacy``, i.e. on the platform,
  where nothing else creates such a directory). Never recognised by its name
  alone: it must hold only what such a run writes (no ``domains/``, no domain in
  its ``variables.json``, nothing outside a small allow-list) and be idle for
  :data:`LEGACY_STALE_AFTER_SECONDS`. A workspace a person created on the
  platform always has a ``domains/`` directory, and one with any assessment in
  it has a domain, so neither can match.

Stdlib only (plus the PAL file lock): the engine, the worker and the web
backend all import it.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from adscan_core.pal.filelock import (
    FileLockHandle,
    acquire_file_lock,
    file_lock_supported,
    release_file_lock,
)

#: Prefix of the hidden throwaway workspace an ``execute --ephemeral`` run uses.
EPHEMERAL_WORKSPACE_PREFIX = ".exec-"

#: The declaration file inside a run's throwaway workspace.
EPHEMERAL_MARKER_FILENAME = ".ephemeral.json"

#: The advisory lock the owning run holds for its whole life.
EPHEMERAL_OWNER_LOCK_FILENAME = ".ephemeral-owner.lock"

#: Value of ``schema`` in the declaration.
EPHEMERAL_MARKER_SCHEMA = "adscan.ephemeral_workspace/1"

_EPHEMERAL_WORKSPACE_RE = re.compile(r"^\.exec-[0-9a-f]{12,32}$")

#: The visible name an earlier version gave a domainless ``execute`` run.
_LEGACY_EPHEMERAL_WORKSPACE_RE = re.compile(r"^exec-\d{8}-\d{4}(?:-\d+)?$")

#: Everything an earlier version's domainless ``execute`` run could leave: the
#: shutdown save, the change ledger, the policy it installed, and its logs.
_LEGACY_LEFTOVER_ENTRIES = frozenset(
    {"variables.json", "environment_changes.json", "scan_policy.json", "logs"}
)

#: Idle time after which a ``.exec-`` throwaway whose owner cannot be tested is
#: a leftover. Far beyond the longest run the platform makes (a full
#: calibration, about half an hour).
STALE_AFTER_SECONDS = 6 * 3600

#: How long an undeclared ``.exec-`` directory (a failed run's kept ``logs/``)
#: stays for the operator to read before a sweep removes it.
UNDECLARED_RETENTION_SECONDS = 7 * 24 * 3600

#: Idle time for an earlier version's visible throwaway: twice a calibration
#: pass (15 minutes), so one an older engine is still running is never taken.
LEGACY_STALE_AFTER_SECONDS = 1800

_MAX_ENTRIES_INSPECTED = 2000


@dataclass
class EphemeralClaim:
    """A run's hold on its throwaway workspace."""

    name: str
    root: Path
    lock: Optional[FileLockHandle]


def new_ephemeral_workspace_name() -> str:
    """A fresh hidden throwaway name for one ``execute --ephemeral`` run."""
    return f"{EPHEMERAL_WORKSPACE_PREFIX}{uuid.uuid4().hex[:12]}"


def is_ephemeral_workspace_name(name: Any) -> bool:
    """Whether ``name`` is an ``execute --ephemeral`` run's hidden throwaway."""
    return bool(_EPHEMERAL_WORKSPACE_RE.match(str(name or "")))


def is_legacy_ephemeral_workspace_name(name: Any) -> bool:
    """Whether ``name`` has the shape an earlier version's domainless run used.

    The name alone does not make it a leftover (see
    :func:`is_legacy_ephemeral_leftover`).
    """
    return bool(_LEGACY_EPHEMERAL_WORKSPACE_RE.match(str(name or "")))


def claim_ephemeral_workspace(workspaces_dir: Any, *, command: str) -> EphemeralClaim:
    """Create, lock and declare a new hidden throwaway workspace.

    Order matters: the directory, then the owner lock, then the declaration, so
    a sweep never sees a declared directory whose owner is not holding it.

    Raises:
        OSError: The directory could not be created.
    """
    base = Path(workspaces_dir)
    base.mkdir(parents=True, exist_ok=True)
    while True:
        name = new_ephemeral_workspace_name()
        root = base / name
        try:
            root.mkdir()
            break
        except FileExistsError:
            continue
    lock: Optional[FileLockHandle] = None
    try:
        lock = acquire_file_lock(root / EPHEMERAL_OWNER_LOCK_FILENAME)
    except OSError:
        lock = None
    marker = {
        "schema": EPHEMERAL_MARKER_SCHEMA,
        "command": str(command or ""),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "owner_locked": lock is not None,
    }
    (root / EPHEMERAL_MARKER_FILENAME).write_text(json.dumps(marker), encoding="utf-8")
    return EphemeralClaim(name=name, root=root, lock=lock)


def release_ephemeral_claim(claim: Optional[EphemeralClaim]) -> None:
    """Withdraw the declaration, then release the owner lock. Never raises.

    Called before the run disposes of its workspace (an open lock file cannot
    be deleted on Windows). Withdrawing the declaration first means a sweep in
    another process cannot take the directory between the release and the
    disposal: undeclared, it falls under :data:`UNDECLARED_RETENTION_SECONDS`.
    """
    if claim is None:
        return
    try:
        (claim.root / EPHEMERAL_MARKER_FILENAME).unlink()
    except OSError:
        pass
    release_file_lock(claim.lock)
    claim.lock = None


def _newest_mtime(root: Path) -> float | None:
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


def _owner_lock_state(root: Path) -> str:
    """``"free"``, ``"held"`` or ``"unknown"`` for a declared throwaway's owner."""
    if not file_lock_supported():
        return "unknown"
    lock_path = root / EPHEMERAL_OWNER_LOCK_FILENAME
    if not lock_path.is_file() or lock_path.is_symlink():
        return "unknown"
    try:
        handle = acquire_file_lock(lock_path)
    except OSError:
        return "unknown"
    if handle is None:
        return "held"
    release_file_lock(handle)
    return "free"


def _is_declared(root: Path) -> bool:
    marker = root / EPHEMERAL_MARKER_FILENAME
    if marker.is_symlink() or not marker.is_file():
        return False
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("schema") == EPHEMERAL_MARKER_SCHEMA


def is_ephemeral_leftover(
    path: Any,
    *,
    now: float | None = None,
    stale_after: float = STALE_AFTER_SECONDS,
    undeclared_retention: float = UNDECLARED_RETENTION_SECONDS,
) -> bool:
    """Whether the hidden throwaway at ``path`` has no live owner and may go."""
    root = Path(path)
    if not is_ephemeral_workspace_name(root.name):
        return False
    if root.is_symlink() or not root.is_dir():
        return False
    current = time.time() if now is None else now
    if not _is_declared(root):
        return _is_idle(root, now=current, stale_after=undeclared_retention)
    state = _owner_lock_state(root)
    if state == "free":
        return True
    if state == "held":
        return False
    return _is_idle(root, now=current, stale_after=stale_after)


def is_legacy_ephemeral_workspace(path: Any) -> bool:
    """Whether ``path`` is what an earlier version's domainless ``--ephemeral`` left.

    Conservative on purpose: a ``domains`` entry, anything outside the
    allow-list, a domain named in ``variables.json``, or a file that cannot be
    read means it is NOT one. Idle time is not checked here (see
    :func:`find_ephemeral_leftovers`), so a list can hide one an older engine is
    still running.
    """
    root = Path(path)
    if not is_legacy_ephemeral_workspace_name(root.name):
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
    if "variables.json" in entries:
        try:
            data = json.loads((root / "variables.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        if data.get("domains") or data.get("domains_data") or data.get("domain"):
            return False
    return True


def find_ephemeral_leftovers(
    workspaces_dir: Any,
    *,
    include_legacy: bool = False,
    now: float | None = None,
    stale_after: float = STALE_AFTER_SECONDS,
    undeclared_retention: float = UNDECLARED_RETENTION_SECONDS,
    legacy_stale_after: float = LEGACY_STALE_AFTER_SECONDS,
) -> list[str]:
    """Names under ``workspaces_dir`` that are ``execute --ephemeral`` leftovers.

    ``include_legacy`` adds an earlier version's visible ``exec-<stamp>``
    throwaways; only the platform passes it, where nothing else creates one (on
    a pentester's machine a domainless ``execute`` without ``--ephemeral`` keeps
    that workspace on purpose). Never raises.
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
        try:
            if is_ephemeral_workspace_name(name):
                if is_ephemeral_leftover(
                    root,
                    now=current,
                    stale_after=stale_after,
                    undeclared_retention=undeclared_retention,
                ):
                    found.append(name)
            elif include_legacy and is_legacy_ephemeral_workspace(root):
                if _is_idle(root, now=current, stale_after=legacy_stale_after):
                    found.append(name)
        except OSError:
            continue
    return sorted(found)


__all__ = (
    "EPHEMERAL_MARKER_FILENAME",
    "EPHEMERAL_MARKER_SCHEMA",
    "EPHEMERAL_OWNER_LOCK_FILENAME",
    "EPHEMERAL_WORKSPACE_PREFIX",
    "LEGACY_STALE_AFTER_SECONDS",
    "STALE_AFTER_SECONDS",
    "UNDECLARED_RETENTION_SECONDS",
    "EphemeralClaim",
    "claim_ephemeral_workspace",
    "find_ephemeral_leftovers",
    "is_ephemeral_leftover",
    "is_ephemeral_workspace_name",
    "is_legacy_ephemeral_workspace",
    "is_legacy_ephemeral_workspace_name",
    "new_ephemeral_workspace_name",
    "release_ephemeral_claim",
)
