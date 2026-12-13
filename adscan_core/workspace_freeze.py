"""A frozen workspace: the artifacts of a recorded scan are read, never rewritten.

A recheck re-observes a finished scan. The scan's own artifacts (``variables.json``,
every ``attack_graph.json`` and its path cache, ``scan_policy.json``,
``technical_report.json``, ...) are the record of what that scan found, so a later
run must leave them byte-identical. What a recheck records goes to the engagement
ledger and to its own run folder, which this guard never covers.

The workspace loader and the engine carry many best-effort writers (migrations,
status refreshes, autosaves, cache invalidation). Rather than chasing each by
name, every persistence seam for a scan artifact asks :func:`write_blocked` and
declines while the workspace is frozen. A new writer of a scan artifact adds the
same one-line check; ``tests/unit/services/recheck/test_recheck_scan_artifacts_untouched.py``
hashes the whole workspace tree to catch one that does not.

A RETIRED workspace is the stronger case: a run deleted the workspace it
created for itself (``doctor``'s throwaway, ``ci``/``execute --ephemeral``), and
nothing of this process may write it back. The shutdown that follows the
deletion still autosaves and flushes the change ledger; without this guard those
writers recreated the directory (``doctor-<hex>`` with the session state and the
ledger, listed as a workspace on the platform). Every path under a retired root
is blocked, ``logs/`` included, because the directory is gone and must stay gone.

A frozen workspace can also be read ALONGSIDE WRITERS (:func:`freeze_workspace`
with ``alongside_writers=True``): the reader holds no exclusive workspace lock,
so another process (a password-recovery continuation, a report regeneration)
may be writing the same workspace while it reads. Such a reader must never take
over what the writer owns or assume the files hold still:
:func:`read_alongside_writers` is what the store (no immutable read) and the
sealed secret directories (never activated by the reader) ask. The launcher lets
such a command run without the workspace lock
(``adscan_core.cli_catalog.WORKSPACE_READER_COMMANDS``).

A set of FILES can also be frozen on their own (:func:`frozen_files`): the
deliverable kit freezes the assessment data its documents cite a digest of
(``adscan_core.reporting.kit_integrity``) while it renders, so every document
and ``kit-integrity.json`` cite the same bytes. The rest of the workspace stays
writable.

Pure stdlib so any layer can ask.
"""

from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

#: Top-level entries of a workspace that stay writable while it is frozen: the
#: engagement ledger, every run folder (the recheck's own evidence included) and
#: the logs, which are workspace-scoped by design.
WRITABLE_TOP_LEVEL = frozenset({"engagement", "runs", "logs"})

_lock = threading.Lock()
_frozen_roots: list[Path] = []
_alongside_roots: list[Path] = []
_retired_roots: list[Path] = []
#: Single files frozen on their own, with a hold count (nested holds stack).
_frozen_files: dict[Path, int] = {}


def _resolve(path: Any) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def freeze_workspace(root: Any, *, alongside_writers: bool = False) -> None:
    """Freeze ``root`` for the rest of the process.

    Args:
        root: The workspace directory.
        alongside_writers: This process reads ``root`` without the exclusive
            workspace lock, so another process may write it meanwhile (see the
            module docstring). Only a read-only command passes it.
    """
    resolved = _resolve(root)
    with _lock:
        if resolved not in _frozen_roots:
            _frozen_roots.append(resolved)
        if alongside_writers and resolved not in _alongside_roots:
            _alongside_roots.append(resolved)


def unfreeze_workspace(root: Any) -> None:
    resolved = _resolve(root)
    with _lock:
        if resolved in _frozen_roots:
            _frozen_roots.remove(resolved)
        if resolved in _alongside_roots:
            _alongside_roots.remove(resolved)


def read_alongside_writers(path: Any) -> bool:
    """True when ``path`` is, or is under, a workspace this process reads alongside writers.

    Such a process holds no exclusive workspace lock: what it reads may change
    under it, and what a writer owns (the store's writer side, the sealed
    secret directories) is not this process's to open. Cheap and never raises.
    """
    if not _alongside_roots:
        return False
    try:
        target = _resolve(path)
    except (TypeError, ValueError):
        return False
    with _lock:
        roots = list(_alongside_roots)
    return any(target == root or root in target.parents for root in roots)


def retire_workspace(root: Any) -> None:
    """Block every write under ``root`` for the rest of the process.

    Called once a run has deleted (or emptied) the workspace it created, so the
    shutdown writers that run afterwards cannot recreate it.
    """
    resolved = _resolve(root)
    with _lock:
        if resolved not in _retired_roots:
            _retired_roots.append(resolved)


def reinstate_workspace(root: Any) -> None:
    """Undo :func:`retire_workspace` (a workspace of that name is created again)."""
    resolved = _resolve(root)
    with _lock:
        if resolved in _retired_roots:
            _retired_roots.remove(resolved)


def workspace_retired(path: Any) -> bool:
    """True when ``path`` is, or is under, a workspace this process retired.

    Cheap and never raises: the common case (nothing retired) is one list check.
    """
    if not _retired_roots:
        return False
    try:
        target = _resolve(path)
    except (TypeError, ValueError):
        return False
    with _lock:
        roots = list(_retired_roots)
    for root in roots:
        if target == root or root in target.parents:
            return True
    return False


def freeze_files(paths: Any) -> None:
    """Freeze each file in ``paths`` until :func:`unfreeze_files` releases it."""
    resolved = [_resolve(p) for p in paths]
    with _lock:
        for path in resolved:
            _frozen_files[path] = _frozen_files.get(path, 0) + 1


def unfreeze_files(paths: Any) -> None:
    """Release one hold on each file in ``paths`` (see :func:`freeze_files`)."""
    resolved = [_resolve(p) for p in paths]
    with _lock:
        for path in resolved:
            count = _frozen_files.get(path, 0) - 1
            if count > 0:
                _frozen_files[path] = count
            else:
                _frozen_files.pop(path, None)


@contextmanager
def frozen_files(paths: Any) -> Iterator[None]:
    """Freeze the files in ``paths`` inside the block (process-wide, every thread)."""
    held = list(paths)
    freeze_files(held)
    try:
        yield
    finally:
        unfreeze_files(held)


@contextmanager
def frozen_workspace(root: Any, *, alongside_writers: bool = False) -> Iterator[None]:
    """Freeze ``root`` inside the block (tests, and any read-only entry point)."""
    freeze_workspace(root, alongside_writers=alongside_writers)
    try:
        yield
    finally:
        unfreeze_workspace(root)


def write_blocked(path: Any) -> bool:
    """True when ``path`` is a scan artifact of a frozen workspace, or a frozen file.

    Also true for every path under a retired workspace (see
    :func:`retire_workspace`). Cheap and never raises: the common case (nothing
    frozen or retired) is two list checks.
    """
    if workspace_retired(path):
        return True
    if not _frozen_roots and not _frozen_files:
        return False
    try:
        target = _resolve(path)
    except (TypeError, ValueError):
        return False
    if _frozen_files:
        with _lock:
            if target in _frozen_files:
                return True
    with _lock:
        roots = list(_frozen_roots)
    for root in roots:
        try:
            relative = target.relative_to(root)
        except ValueError:
            continue
        parts = relative.parts
        if parts and parts[0] in WRITABLE_TOP_LEVEL:
            return False
        return True
    return False


__all__ = (
    "WRITABLE_TOP_LEVEL",
    "freeze_files",
    "freeze_workspace",
    "frozen_files",
    "frozen_workspace",
    "read_alongside_writers",
    "reinstate_workspace",
    "retire_workspace",
    "unfreeze_files",
    "unfreeze_workspace",
    "workspace_retired",
    "write_blocked",
)
