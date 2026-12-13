"""The engine's one read and one write seam for a workspace document.

``variables.json`` (and the per-domain snapshot beside each domain) is written
through :func:`write_workspace_variables` and, by every engine reader that needs
a secret VALUE, read through :func:`read_workspace_variables`. On the Enterprise
appliance (:func:`adscan_core.workspace_sealing.sealing_required`) the written
file is sealed field by field (:mod:`adscan_core.workspace_sealing_document`)
and the read returns it opened, so the in-memory shapes never change. Anywhere
else both are exactly the plain JSON reader and writer they replace.

The same two functions are where the workspace's ticket and password-recovery
files meet the document (:mod:`adscan_core.workspace_runtime_files`): a read of
the root document puts those files in memory and translates the stored path of
any ticket file that was moved into a secret directory; a write stores workspace
paths (never a memory path) and then seals the files that changed.

Fail closed, both ways: a write that must seal and has no key raises
:class:`~adscan_core.workspace_sealing.SealingKeyUnavailable` before anything is
written; a read of a sealed file this process cannot open raises
:class:`~adscan_core.workspace_sealing.WorkspaceSealedError`, never an empty store.
"""

from __future__ import annotations

import os
import threading
from typing import Any, Optional

from adscan_core import workspace_runtime_files as runtime_files
from adscan_core import workspace_sealing as ws
from adscan_core.workspace_sealing_document import (
    is_sealed_document,
    open_variables,
    seal_variables,
)
from adscan_internal.workspaces.io import read_json_file, write_json_file

__all__ = ["read_workspace_variables", "write_workspace_variables", "workspace_fingerprint_key"]

_lock = threading.Lock()
#: Files this process read sealed: they stay sealed when this process writes them.
_sealed_paths: set[str] = set()


def _key(path: str) -> str:
    return os.path.abspath(path)


def workspace_fingerprint_key(workspace_dir: Optional[str]) -> Optional[bytes]:
    """The workspace HMAC key for the projection's fingerprints (created when absent)."""
    if not workspace_dir:
        return None
    try:
        from adscan_core.graph_secret_refs import ensure_fingerprint_key

        return ensure_fingerprint_key(workspace_dir)
    except ws.WorkspaceSealedError:
        raise
    except Exception:  # noqa: BLE001 - a projection without fingerprints is still value-free
        return None


def _must_seal(path: str) -> bool:
    if ws.sealing_required():
        return True
    if ws.active_keyring() is None:
        return False
    with _lock:
        return _key(path) in _sealed_paths


def _root_workspace_dir(path: str) -> Optional[str]:
    """The workspace a ROOT ``variables.json`` belongs to (``None`` for a domain snapshot)."""
    directory = os.path.dirname(_key(path))
    if os.path.basename(path) != "variables.json":
        return None
    if os.path.basename(os.path.dirname(directory)) == "domains":
        return None
    return directory


def _with_workspace_file_paths(document: dict[str, Any], workspace_dir: Optional[str]) -> dict[str, Any]:
    """The document as it is stored: moved ticket files by their new path, no memory path."""
    if not workspace_dir or not runtime_files.file_sealing_applies(workspace_dir):
        return document
    moved = runtime_files.activate(workspace_dir)
    return runtime_files.canonical_paths(
        runtime_files.apply_relocations(document, workspace_dir, moved), workspace_dir
    )


def write_workspace_variables(path: str, document: dict[str, Any], *, workspace_dir: Optional[str]) -> None:
    """Write a workspace document, sealed where this deployment requires it.

    Raises:
        SealingKeyUnavailable: sealing is required and this process holds no key.
    """
    document = _with_workspace_file_paths(document, workspace_dir)
    if not _must_seal(path):
        write_json_file(path, document)
    else:
        ring = ws.require_keyring()
        sealed = seal_variables(document, ring, fingerprint_key=workspace_fingerprint_key(workspace_dir))
        write_json_file(path, sealed)
        with _lock:
            _sealed_paths.add(_key(path))
    if workspace_dir and _root_workspace_dir(path) == _key(workspace_dir):
        # After the document: a moved file's sealed copy gives up its old name
        # only once the path that names the new one is on disk.
        runtime_files.reseal(workspace_dir, document_saved=True)


def _activate_for_read(path: str) -> tuple[Optional[str], dict[str, str]]:
    workspace_dir = _root_workspace_dir(path)
    if workspace_dir is None or ws.active_keyring() is None:
        return workspace_dir, {}
    if not runtime_files.file_sealing_applies(workspace_dir):
        return workspace_dir, {}
    try:
        return workspace_dir, runtime_files.activate(workspace_dir)
    except runtime_files.SealedFilesUnavailable as exc:
        raise ws.WorkspaceSealedError(str(exc), reason="no_memory") from exc


def read_workspace_variables(path: str) -> Optional[dict[str, Any]]:
    """Read a workspace document opened in memory (``None`` when the file is absent).

    Raises:
        WorkspaceSealedError: a sealed document this process cannot open.
    """
    if not os.path.exists(path):
        return None
    workspace_dir, moved = _activate_for_read(path)
    document = read_json_file(path)
    if is_sealed_document(document):
        with _lock:
            _sealed_paths.add(_key(path))
        document = open_variables(document)
    if workspace_dir:
        # Stored paths follow the files: a ticket moved into a secret directory,
        # and a path written by the execution workspace this one was promoted from.
        document = runtime_files.rebase_paths(
            runtime_files.apply_relocations(document, workspace_dir, moved), workspace_dir
        )
    return document
