"""Seal an existing workspace in place, or open it back (Enterprise workspace sealing).

The engine seals every store it WRITES on the appliance. A workspace written
before (an upgrade from a release without sealing) keeps clear-text stores until
each is rewritten, and some (the graph sidecar of a finished scan, the ledger of
a closed engagement) may never be. :func:`seal_workspace` seals them all at once;
the worker runs :func:`seal_all_workspaces` when it starts, before it takes a task.

Properties, each locked by ``tests/unit/core/test_workspace_sealing_migration.py``:

* **Idempotent.** An envelope is never re-sealed; a file with nothing clear left
  is not rewritten.
* **Interruptible.** Every new content is computed first, then each file is
  replaced atomically (temp file + ``os.replace``): a power cut leaves every file
  whole, old or new, and the next run finishes the job.
* **Reversible.** :func:`unseal_workspace` writes the clear stores back. It is
  the documented rollback before installing a platform release that cannot read
  sealed workspaces. It opens every value before it writes anything, so a wrong
  key changes nothing.

The stores are the phase-1 set of the design
(``docs/superpowers/specs/2026-11-23-enterprise-workspace-secret-sealing-design.md``
section 3.4), and the phase-2 files (section 4): every file of the workspace's
``kerberos`` and ``cracking`` directories and the ticket files earlier releases
wrote elsewhere become sealed copies under ``sealed/``
(:mod:`adscan_core.workspace_sealed_files`); the engine restores them into
memory when it opens the workspace. A link into a running engine's memory
directory is never followed. Stdlib only at import.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from adscan_core import credential_envelope as ce
from adscan_core import workspace_sealed_files as sf
from adscan_core import workspace_sealing as ws
from adscan_core.workspace_sealing_audit import clear_secret_count
from adscan_core.workspace_sealing_document import (
    is_sealed_document,
    open_variables,
    seal_variables,
)

__all__ = ["MigrationResult", "seal_all_workspaces", "seal_workspace", "unseal_workspace"]

_FINGERPRINT_KEY = ".graph_secret_fingerprint.key"
_LEDGER_KEY = "credential_ledger/ledger.key"
_KNOWN_PASSWORDS = "credential_ledger/known_passwords.json"
_HARVEST = "credential_harvest.json"
_SIDECAR_GLOB = "domains/*/attack_graph_secrets.json"
_VARIABLES = ("variables.json",)
_VARIABLES_GLOB = "domains/*/variables.json"


@dataclass
class MigrationResult:
    """What one workspace migration did (counts only, never a value)."""

    workspace: str
    files_sealed: int = 0
    files_opened: int = 0
    files_unchanged: int = 0
    files: list[str] = field(default_factory=list)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    tmp = path.with_name(f".{path.name}.sealing.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _json_bytes(doc: Any, original: bytes) -> bytes:
    text = original.decode("utf-8", "replace")
    indent = None
    for line in text.splitlines()[1:2]:
        stripped = len(line) - len(line.lstrip(" "))
        indent = stripped or None
    return json.dumps(doc, indent=indent if indent is not None else 2).encode("utf-8")


def _sidecar(doc: Any, mapper: Callable[[str, str], str]) -> Any:
    if not isinstance(doc, dict) or not isinstance(doc.get("secrets"), dict):
        return doc
    out = dict(doc)
    out["secrets"] = {
        fp: ({**rec, "value": mapper(rec["value"], ws.CTX_GRAPH_SECRET)} if isinstance(rec, dict) and isinstance(rec.get("value"), str) and rec["value"] else rec)
        for fp, rec in doc["secrets"].items()
    }
    return out


def _harvest(doc: Any, mapper: Callable[[str, str], str]) -> Any:
    if not isinstance(doc, dict) or not isinstance(doc.get("principals"), list):
        return doc
    out = dict(doc)
    out["principals"] = [
        ({**p, "secret": mapper(p["secret"], ws.CTX_HARVEST)} if isinstance(p, dict) and isinstance(p.get("secret"), str) and p["secret"] else p)
        for p in doc["principals"]
    ]
    return out


def _known(doc: Any, mapper: Callable[[str, str], str]) -> Any:
    if not isinstance(doc, dict) or not isinstance(doc.get("domains"), dict):
        return doc
    domains: dict[str, Any] = {}
    for dkey, accounts in doc["domains"].items():
        if not isinstance(accounts, dict):
            domains[dkey] = accounts
            continue
        domains[dkey] = {
            akey: [
                ({**i, "password": mapper(i["password"], ws.CTX_KNOWN_PASSWORD)} if isinstance(i, dict) and isinstance(i.get("password"), str) and i["password"] else i)
                for i in (entries or [])
            ]
            for akey, entries in accounts.items()
        }
    return {**doc, "domains": domains}


def _plan(root: Path, ring: ce.Keyring, *, sealing: bool) -> list[tuple[Path, bytes]]:
    """Every (file, new content) the migration would write; values all opened first."""

    def mapper(value: str, context: str) -> str:
        if sealing:
            return ws.seal_value(value, context, ring=ring)
        return ws.open_value(value, context, ring=ring)

    writes: list[tuple[Path, bytes]] = []
    fingerprint_key: Optional[bytes] = None

    for rel in (_FINGERPRINT_KEY, _LEDGER_KEY):
        path = root / rel
        if not path.is_file():
            continue
        raw = path.read_bytes()
        clear = ws.open_bytes(raw, ws.CTX_KEY, ring=ring)
        if rel == _FINGERPRINT_KEY:
            fingerprint_key = clear
        new = ws.seal_bytes(clear, ws.CTX_KEY, ring=ring) if sealing else clear
        if sealing and ce.is_envelope(raw.decode("ascii", "ignore").strip()):
            continue
        if new != raw:
            writes.append((path, new))

    json_stores: list[tuple[Path, Callable[[Any], Any]]] = []
    for path in [root / name for name in _VARIABLES] + sorted(root.glob(_VARIABLES_GLOB)):
        def variables_mapper(doc: Any) -> Any:
            if not isinstance(doc, dict):
                return doc
            opened = open_variables(doc, ring=ring) if is_sealed_document(doc) else doc
            if not sealing:
                return opened
            if is_sealed_document(doc) and clear_secret_count(doc) == 0:
                return doc
            return seal_variables(opened, ring, fingerprint_key=fingerprint_key)

        json_stores.append((path, variables_mapper))
    for path in sorted(root.glob(_SIDECAR_GLOB)):
        json_stores.append((path, lambda doc: _sidecar(doc, mapper)))
    json_stores.append((root / _HARVEST, lambda doc: _harvest(doc, mapper)))
    json_stores.append((root / _KNOWN_PASSWORDS, lambda doc: _known(doc, mapper)))

    for path, transform in json_stores:
        if not path.is_file():
            continue
        raw = path.read_bytes()
        try:
            doc = json.loads(raw)
        except ValueError:
            continue
        new_doc = transform(doc)
        if new_doc == doc:
            continue
        writes.append((path, _json_bytes(new_doc, raw)))
    return writes


def _remove_empty_dirs(root: Path) -> None:
    for relative in sf.secret_dirs(root):
        directory = root / relative
        if directory.is_symlink() or not directory.is_dir():
            continue
        for current, _dirnames, _filenames in os.walk(directory, topdown=False, followlinks=False):
            try:
                os.rmdir(current)
            except OSError:
                pass


def _seal_files(root: Path, ring: ce.Keyring) -> list[str]:
    """Seal each clear phase-2 file, then remove it. A rerun finishes an interrupted one."""
    sealed: list[str] = []
    for relative in sf.clear_secret_files(root):
        sf.seal_file(root / relative, root, relative, ring=ring)
        os.unlink(root / relative)
        sealed.append(f"{sf.SEALED_DIRNAME}/{relative}{sf.SEALED_SUFFIX}")
    _remove_empty_dirs(root)
    return sealed


def _unseal_files(root: Path, ring: ce.Keyring, relatives: list[str]) -> list[str]:
    """Write every sealed copy back in clear at its workspace path, then drop the copies."""
    opened: list[str] = []
    for relative in relatives:
        destination = root / relative
        for parent in reversed(destination.relative_to(root).parents):
            link = root / parent
            if link != root and link.is_symlink():
                os.unlink(link)  # a link into a memory directory: the clear file replaces it
        sf.open_sealed_file(root, relative, destination, ring=ring)
        os.unlink(sf.sealed_copy_path(root, relative))
        opened.append(relative)
    sealed_root = root / sf.SEALED_DIRNAME
    for current, _dirnames, _filenames in os.walk(sealed_root, topdown=False):
        try:
            os.rmdir(current)
        except OSError:
            pass
    return opened


def _apply(root: Path, ring: ce.Keyring, *, sealing: bool) -> MigrationResult:
    result = MigrationResult(workspace=root.name)
    writes = _plan(root, ring, sealing=sealing)
    sealed_files = [] if sealing else list(sf.iter_sealed_files(root))
    for relative in sealed_files:
        # Before anything is written: a key that cannot open a copy changes nothing.
        sf.verify_sealed_file(sf.sealed_copy_path(root, relative), relative, ring=ring)
    for path, data in writes:
        _atomic_write_bytes(path, data)
        result.files.append(path.relative_to(root).as_posix())
    if sealing:
        moved = _seal_files(root, ring)
        result.files.extend(moved)
        result.files_sealed = len(writes) + len(moved)
    else:
        opened = _unseal_files(root, ring, sealed_files)
        result.files.extend(opened)
        result.files_opened = len(writes) + len(opened)
    return result


def seal_workspace(root: str | os.PathLike[str], *, ring: Optional[ce.Keyring] = None) -> MigrationResult:
    """Seal every store and secret file of one workspace (logical or ``.run_*``)."""
    return _apply(Path(root), ring or ws.require_keyring(), sealing=True)


def unseal_workspace(root: str | os.PathLike[str], *, ring: Optional[ce.Keyring] = None) -> MigrationResult:
    """Write every store and secret file of one workspace back in clear (the rollback).

    Raises:
        WorkspaceSealedError: a value cannot be opened; nothing was written.
    """
    return _apply(Path(root), ring or ws.require_keyring(), sealing=False)


def seal_all_workspaces(
    workspaces_dir: str | os.PathLike[str],
    *,
    ring: Optional[ce.Keyring] = None,
    stop: Optional[Callable[[], bool]] = None,
) -> list[MigrationResult]:
    """Seal every workspace under ``workspaces_dir`` (a directory with a ``variables.json``).

    ``stop`` is asked before each workspace; when it answers True (a scan
    started, so its engine is writing a workspace) the walk ends there and the
    next run continues. A scan's own engine seals what it writes, so stopping
    early never leaves anything it writes in clear.
    """
    keyring = ring or ws.require_keyring()
    base = Path(workspaces_dir)
    results: list[MigrationResult] = []
    if not base.is_dir():
        return results
    for child in sorted(base.iterdir()):
        if stop is not None and stop():
            break
        if child.is_dir() and (child / "variables.json").is_file():
            results.append(seal_workspace(child, ring=keyring))
    return results
