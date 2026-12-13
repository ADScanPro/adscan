"""Ticket and password-recovery files in memory while a run uses them (sealing, phase 2).

On the Enterprise appliance a workspace's Kerberos ticket caches and
password-recovery working files (hash lists, the recovery tools' output and
result cache) never touch the workspace's disk in clear. This module is the one
place that arranges it, for every engine process:

* **Secret directories are links into memory.** ``kerberos`` and ``cracking``,
  at the workspace root and under every ``domains/<domain>/``
  (:func:`adscan_core.workspace_sealed_files.secret_dirs`), are symbolic links
  into a private 0700 directory on a memory-backed file system. Every writer,
  native library and external tool keeps using the path it always used, absolute
  or relative, and gets a real file; nothing in those directories can be written
  to the workspace's disk, by old code or new.
* **The workspace keeps a sealed copy** of each file
  (``<workspace>/sealed/<relative>.sealed``, :mod:`adscan_core.workspace_sealed_files`).
  :func:`activate` restores them into memory; :func:`reseal` (the workspace save
  seam, and :func:`release` when the process ends) seals what changed and drops
  the copy of what the run removed.
* **A ticket file written anywhere else** goes through :func:`ticket_file_path`
  (or :func:`secret_runtime_path`), which names its one place inside a secret
  directory. Files an earlier release left in clear are sealed and moved the
  same way at :func:`activate`, which returns the moves so the load seam can
  translate the paths the workspace document stores.
* **After use and after a crash.** :func:`release` removes the links and the
  memory directory. A process that died leaves a memory directory behind; the
  next engine start seals what it held that was newer than the sealed copy, then
  removes it (:func:`_sweep`).

Everywhere else (the CLI, PRO, Windows) every function here is a no-op that
returns the plain workspace path: no link, no ``sealed`` directory.

Fail closed: without the workspace key nothing is restored and nothing is
written in clear (:class:`~adscan_core.workspace_sealing.SealingKeyUnavailable`);
a sealed copy that cannot be opened, or that does not fit in the memory
directory, refuses the workspace
(:class:`~adscan_core.workspace_sealing.WorkspaceSealedError`); a memory
directory that is not private refuses it too (:class:`SealedFilesUnavailable`).

Stdlib only at import.
"""

from __future__ import annotations

import atexit
import hashlib
import os
import shutil
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional

from adscan_core import workspace_sealed_files as sf
from adscan_core import workspace_sealing as ws

__all__ = [
    "RUNTIME_CONTAINER_DIR",
    "RUNTIME_DIR_ENV",
    "SealedFilesUnavailable",
    "activate",
    "apply_relocations",
    "canonical_paths",
    "discard",
    "empty_secret_files",
    "ensure_secret_dirs",
    "file_sealing_applies",
    "is_active",
    "release",
    "rebase_paths",
    "release_all",
    "reseal",
    "secret_runtime_path",
    "domain_ticket_file_path",
    "ticket_dir_path",
    "temp_ticket_file",
    "ticket_file_path",
    "write_ticket_file",
]

#: A memory-backed directory handed to the engine for these files (the launcher
#: mounts one in the engine container). Without it: the hand-over's location
#: rule, ``$XDG_RUNTIME_DIR`` then ``/dev/shm``.
RUNTIME_DIR_ENV = "ADSCAN_WORKSPACE_RUNTIME_DIR"
#: Where the launcher mounts that directory in the engine container.
RUNTIME_CONTAINER_DIR = "/opt/adscan-io/ws-runtime"

_TOP_PREFIX = "adscan-wsfiles-"
_FILES = "files"
_HOLDERS = "holders"
_WORKSPACE_NOTE = "workspace"
#: Kept free in the memory directory after a restore, for the run's own writes.
_RESTORE_MARGIN_BYTES = 1024 * 1024


class SealedFilesUnavailable(RuntimeError):
    """No private memory-backed directory is available for the workspace's secret files."""


@dataclass
class _Runtime:
    root: Path
    key: str
    home: Path
    #: relative name -> (size, mtime_ns) of the memory file as last sealed or restored.
    signatures: dict[str, tuple[int, int]] = field(default_factory=dict)
    #: old relative name -> new one, for files moved into a secret directory.
    relocations: dict[str, str] = field(default_factory=dict)
    #: new relative name -> the old name its sealed copy still carries, until
    #: the workspace document that names the new path has been written.
    pending: dict[str, str] = field(default_factory=dict)
    #: The process that activated the workspace. A forked child inherits this
    #: state; it must never seal, unlink or remove on the parent's behalf.
    owner_pid: int = field(default_factory=os.getpid)

    @property
    def files(self) -> Path:
        return self.home / _FILES

    @property
    def holders(self) -> Path:
        return self.home / _HOLDERS


_LOCK = threading.RLock()
_ACTIVE: dict[str, _Runtime] = {}
_ATEXIT_REGISTERED = False


# --------------------------------------------------------------------------- #
# small OS seams (replaced in tests)                                           #
# --------------------------------------------------------------------------- #


def _process_is_alive(pid: int) -> bool:
    from adscan_core.pal.process import process_is_alive  # noqa: PLC0415

    return bool(process_is_alive(pid))


def _free_bytes(path: Path) -> int:
    stats = os.statvfs(path)
    return int(stats.f_bavail) * int(stats.f_frsize)


def _owned_private_dir(path: Path) -> bool:
    """Whether ``path`` is a real directory of this user that nobody else can enter."""
    try:
        info = path.lstat()
    except OSError:
        return False
    import stat as stat_module  # noqa: PLC0415

    if not stat_module.S_ISDIR(info.st_mode):
        return False
    getuid = getattr(os, "getuid", None)
    if getuid is not None and info.st_uid != getuid():
        return False
    return (info.st_mode & 0o077) == 0


def _base_dir() -> Path:
    handed = str(os.environ.get(RUNTIME_DIR_ENV) or "").strip()
    if handed:
        path = Path(handed)
        if path.is_dir() and os.access(path, os.W_OK | os.X_OK):
            return path
    candidates = [str(os.environ.get("XDG_RUNTIME_DIR") or ""), "/dev/shm"] if sys.platform.startswith("linux") else []
    for raw in candidates:
        if raw and Path(raw).is_dir() and os.access(raw, os.W_OK | os.X_OK):
            return Path(raw)
    raise SealedFilesUnavailable(
        "This appliance keeps Kerberos tickets and password-recovery files in memory while a run "
        "uses them, and no memory-backed directory is available to this engine. Nothing was written "
        "in clear text."
    )


def _top_dir() -> Path:
    getuid = getattr(os, "getuid", None)
    top = _base_dir() / f"{_TOP_PREFIX}{getuid() if getuid is not None else 'user'}"
    try:
        os.mkdir(top, 0o700)
    except FileExistsError:
        pass
    if not _owned_private_dir(top):
        raise SealedFilesUnavailable(
            "The memory directory for this workspace's Kerberos tickets and password-recovery files "
            "is not private to this engine, so it was not used. Nothing was written in clear text."
        )
    return top


def _workspace_key(root: Path) -> str:
    return hashlib.sha256(os.path.realpath(root).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _abs(path: str | os.PathLike[str]) -> Path:
    return Path(os.path.abspath(str(path)))


# --------------------------------------------------------------------------- #
# predicate                                                                    #
# --------------------------------------------------------------------------- #


def file_sealing_applies(workspace_dir: str | os.PathLike[str]) -> bool:
    """Whether this workspace's secret files are kept sealed by this process.

    Required on the appliance. Elsewhere only for a workspace that already
    carries sealed copies, when this process holds the key to open them.
    """
    if ws.sealing_required():
        return True
    if ws.active_keyring() is None:
        return False
    return (Path(workspace_dir) / sf.SEALED_DIRNAME).is_dir()


def is_active(workspace_dir: str | os.PathLike[str]) -> bool:
    """Whether this process holds ``workspace_dir``'s secret files in memory."""
    with _LOCK:
        return _workspace_key(_abs(workspace_dir)) in _ACTIVE


# --------------------------------------------------------------------------- #
# holders, links, teardown                                                     #
# --------------------------------------------------------------------------- #


def _live_holders(home: Path, *, ignore_own: bool) -> bool:
    try:
        names = os.listdir(home / _HOLDERS)
    except OSError:
        return False
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == os.getpid():
            if ignore_own:
                continue
            return True
        if _process_is_alive(pid):
            return True
    return False


def _hold(runtime: _Runtime) -> None:
    runtime.holders.mkdir(parents=True, exist_ok=True)
    (runtime.holders / str(os.getpid())).touch()


def _unhold(home: Path) -> None:
    try:
        os.unlink(home / _HOLDERS / str(os.getpid()))
    except OSError:
        pass


def _points_into(link: Path, directory: Path) -> bool:
    try:
        target = os.readlink(link)
    except OSError:
        return False
    return target == str(directory) or target.startswith(str(directory) + os.sep)


def _remove_links(root: Path, files: Path) -> None:
    """Remove the workspace's secret-directory links that point into ``files``."""
    for rel in sf.secret_dirs(root):
        link = root / rel
        if os.path.islink(link) and _points_into(link, files):
            try:
                os.unlink(link)
            except OSError:
                pass


def _iter_files(directory: Path) -> Iterator[tuple[str, Path]]:
    """``(relative name, path)`` of every regular file under ``directory``."""
    for current, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if not os.path.islink(os.path.join(current, name)))
        for name in sorted(filenames):
            full = Path(current) / name
            if full.is_symlink() or not full.is_file():
                continue
            yield os.path.relpath(full, directory).replace(os.sep, "/"), full


def _signature(path: Path) -> Optional[tuple[int, int]]:
    try:
        info = path.stat()
    except OSError:
        return None
    return (info.st_size, info.st_mtime_ns)


def _read_alongside_writers(root: Path) -> bool:
    """Whether this process reads the workspace without its lock, beside a possible writer.

    Such a reader never activates the secret directories: the writer's links
    point into the writer's own memory directory, and an activation here would
    re-point them, restore older copies over them, and remove the links when
    this process exits, under the writer still using them.
    """
    from adscan_core.workspace_freeze import read_alongside_writers  # noqa: PLC0415

    return read_alongside_writers(root)


def _frozen(root: Path) -> bool:
    """Whether the workspace is a recorded scan this process may read but not rewrite."""
    from adscan_core.workspace_freeze import write_blocked  # noqa: PLC0415

    return write_blocked(root / sf.SEALED_DIRNAME / "x")


def _is_scratch_name(name: str) -> bool:
    """A writer's own temporary file, replaced into place a moment later."""
    return name.startswith(".") and name.endswith(".tmp")


# --------------------------------------------------------------------------- #
# crash recovery                                                               #
# --------------------------------------------------------------------------- #


def _recover_and_remove(home: Path) -> None:
    """Seal what a dead process held that is newer than its sealed copy, then remove it."""
    files = home / _FILES
    try:
        root = Path((home / _WORKSPACE_NOTE).read_text("utf-8").strip())
    except OSError:
        root = None
    if root is not None and root.is_dir() and _workspace_key(root) == home.name:
        ring = ws.active_keyring()
        if ring is not None:
            for rel, path in _iter_files(files):
                if _is_scratch_name(path.name):
                    continue
                sealed = sf.sealed_copy_path(root, rel)
                try:
                    newer = (not sealed.is_file()) or path.stat().st_mtime_ns > sealed.stat().st_mtime_ns
                    if newer:
                        sf.seal_file(path, root, rel, ring=ring)
                except OSError:
                    continue
        _remove_links(root, files)
    shutil.rmtree(home, ignore_errors=True)


def _sweep(top: Path, *, keep: str) -> None:
    """Remove the memory directories of processes that are gone. Never raises."""
    try:
        entries = [entry for entry in top.iterdir() if entry.is_dir() and not entry.is_symlink()]
    except OSError:
        return
    for home in entries:
        if home.name == keep or home.name in _ACTIVE:
            continue
        if _live_holders(home, ignore_own=True):
            continue
        try:
            _recover_and_remove(home)
        except Exception:  # noqa: BLE001 - a sweep never stops an engine start
            shutil.rmtree(home, ignore_errors=True)


# --------------------------------------------------------------------------- #
# activation                                                                   #
# --------------------------------------------------------------------------- #


def _require_room(runtime: _Runtime, size: int, relative: str) -> None:
    if _free_bytes(runtime.home) < size + _RESTORE_MARGIN_BYTES:
        raise ws.WorkspaceSealedError(
            "This workspace's Kerberos tickets and password-recovery files do not fit in the memory "
            f"set aside for them on this appliance (while restoring {relative}). The sealed copies "
            "are untouched.",
            reason="no_space",
        )


def _seal_strays(runtime: _Runtime) -> None:
    """Seal ticket files an earlier release left in clear outside the secret directories."""
    if _frozen(runtime.root):
        return  # a recorded scan: they stay where they are and are used in place
    for rel in sf.stray_secret_files(runtime.root):
        path = runtime.root / rel
        sf.seal_file(path, runtime.root, rel)
        os.unlink(path)


def _restore(runtime: _Runtime) -> None:
    for rel in list(sf.iter_sealed_files(runtime.root)):
        target_rel = sf.relocated_relpath(rel)
        if target_rel != rel:
            runtime.relocations[rel] = target_rel
            runtime.pending[target_rel] = rel
        destination = runtime.files / target_rel
        if destination.is_file():
            # Left by a process that died (newer than the copy), or shared with a live one.
            continue
        info = sf.sealed_file_info(sf.sealed_copy_path(runtime.root, rel))
        _require_room(runtime, info.size, rel)
        sf.open_sealed_file(runtime.root, rel, destination)
        signature = _signature(destination)
        if signature is not None:
            runtime.signatures[target_rel] = signature


def _adopt_directory(runtime: _Runtime, relative: str) -> None:
    """Move a secret directory that exists in clear on disk into memory, sealing its files."""
    source = runtime.root / relative
    for current, dirnames, _filenames in os.walk(source, followlinks=False):
        for name in dirnames:
            sub = os.path.relpath(os.path.join(current, name), source)
            (runtime.files / relative / sub).mkdir(parents=True, exist_ok=True)
    for sub, path in _iter_files(source):
        rel = f"{relative}/{sub}"
        destination = runtime.files / rel
        if destination.is_file():
            continue
        sf.seal_file(path, runtime.root, rel)
        _require_room(runtime, path.stat().st_size, rel)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        os.chmod(destination, 0o600)
        signature = _signature(destination)
        if signature is not None:
            runtime.signatures[rel] = signature
    shutil.rmtree(source)


def _link(link: Path, target: Path) -> None:
    scratch = link.with_name(f".{link.name}.{os.getpid()}.link")
    try:
        os.unlink(scratch)
    except OSError:
        pass
    os.symlink(str(target), scratch)
    os.replace(scratch, link)


def _ensure_dirs(runtime: _Runtime) -> None:
    for rel in sf.secret_dirs(runtime.root):
        link = runtime.root / rel
        target = runtime.files / rel
        target.mkdir(parents=True, exist_ok=True)
        if os.path.islink(link):
            if os.readlink(link) != str(target):
                _link(link, target)
            continue
        if link.is_dir():
            if _frozen(runtime.root):
                continue  # a recorded scan: used in place, never rewritten
            _adopt_directory(runtime, rel)
        elif os.path.lexists(link):
            continue  # a plain file of that name: not ours to replace
        if link.parent.is_dir():
            _link(link, target)


def _register_atexit() -> None:
    global _ATEXIT_REGISTERED
    if not _ATEXIT_REGISTERED:
        atexit.register(release_all)
        _ATEXIT_REGISTERED = True


def activate(workspace_dir: str | os.PathLike[str]) -> dict[str, str]:
    """Put ``workspace_dir``'s secret files in memory for this process. Idempotent.

    Returns the ticket files that were moved into a secret directory, old
    relative name to new one, for the load seam to translate stored paths
    (:func:`apply_relocations`). Empty everywhere but the appliance.

    Raises:
        SealingKeyUnavailable: this process holds no workspace key.
        WorkspaceSealedError: a sealed copy cannot be opened or does not fit.
        SealedFilesUnavailable: no private memory-backed directory.
    """
    root = _abs(workspace_dir)
    if not root.is_dir() or not file_sealing_applies(root):
        return {}
    if _read_alongside_writers(root):
        # A read-only command run without the workspace lock: the secret
        # directories belong to whoever writes the workspace (see the helper).
        return {}
    ws.require_keyring()
    key = _workspace_key(root)
    with _LOCK:
        current = _ACTIVE.get(key)
        if current is not None:
            return dict(current.relocations)
        top = _top_dir()
        _sweep(top, keep=key)
        runtime = _Runtime(root=root, key=key, home=top / key)
        existed = runtime.home.is_dir()
        runtime.files.mkdir(parents=True, exist_ok=True)
        os.chmod(runtime.home, 0o700)
        (runtime.home / _WORKSPACE_NOTE).write_text(str(root), "utf-8")
        _hold(runtime)
        try:
            _seal_strays(runtime)
            _restore(runtime)
            _ensure_dirs(runtime)
        except BaseException:
            _unhold(runtime.home)
            if not existed and not _live_holders(runtime.home, ignore_own=True):
                _remove_links(root, runtime.files)
                shutil.rmtree(runtime.home, ignore_errors=True)
            raise
        _ACTIVE[key] = runtime
        _register_atexit()
        return dict(runtime.relocations)


def ensure_secret_dirs(workspace_dir: str | os.PathLike[str]) -> None:
    """Make every secret directory of an active workspace a link into memory.

    Called when a domain directory is created, and by every :func:`reseal`, so
    a directory a writer created in clear is moved into memory at the next save.
    """
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(_abs(workspace_dir)))
        if runtime is not None and runtime.root.is_dir():
            _ensure_dirs(runtime)


# --------------------------------------------------------------------------- #
# reseal, release                                                              #
# --------------------------------------------------------------------------- #


def _drop_sealed(root: Path, relative: str) -> None:
    path = sf.sealed_copy_path(root, relative)
    try:
        os.unlink(path)
    except OSError:
        return
    parent = path.parent
    stop = root / sf.SEALED_DIRNAME
    while parent != stop and parent != parent.parent:
        try:
            os.rmdir(parent)
        except OSError:
            break
        parent = parent.parent


def _reseal(runtime: _Runtime, *, document_saved: bool) -> int:
    if _frozen(runtime.root):
        # A recheck reads a recorded scan: what it writes while it runs (its own
        # sign-in's ticket) is used from memory and is not part of that record.
        return 0
    _ensure_dirs(runtime)
    sealed = 0
    seen: set[str] = set()
    for rel, path in _iter_files(runtime.files):
        if _is_scratch_name(path.name):
            continue
        seen.add(rel)
        signature = _signature(path)
        if signature is None:
            continue
        old = runtime.pending.get(rel)
        if old is not None and document_saved:
            # The document now names the new path: the copy takes the new name.
            try:
                sf.seal_file(path, runtime.root, rel)
            except OSError:
                continue
            _drop_sealed(runtime.root, old)
            del runtime.pending[rel]
            runtime.signatures[rel] = signature
            sealed += 1
            continue
        if runtime.signatures.get(rel) == signature:
            continue
        try:
            sf.seal_file(path, runtime.root, old or rel)
        except OSError:
            continue  # still being written: sealed by the next call
        runtime.signatures[rel] = signature
        sealed += 1
    for rel in [name for name in runtime.signatures if name not in seen]:
        _drop_sealed(runtime.root, runtime.pending.pop(rel, rel))
        del runtime.signatures[rel]
    return sealed


def reseal(workspace_dir: str | os.PathLike[str], *, document_saved: bool = False) -> int:
    """Seal every memory file that changed since it was last sealed; returns how many.

    ``document_saved`` is passed by the workspace save seam once the document
    naming a moved file's new path is on disk: only then does the sealed copy
    give up its old name, so a process that ends without saving loses nothing.

    Raises:
        SealingKeyUnavailable: this process no longer holds the workspace key.
    """
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(_abs(workspace_dir)))
        if runtime is None or not runtime.root.is_dir():
            return 0
        return _reseal(runtime, document_saved=document_saved)


def _teardown(runtime: _Runtime) -> None:
    _unhold(runtime.home)
    if _live_holders(runtime.home, ignore_own=True):
        return
    if runtime.root.is_dir():
        _remove_links(runtime.root, runtime.files)
    shutil.rmtree(runtime.home, ignore_errors=True)


def release(workspace_dir: str | os.PathLike[str]) -> None:
    """Seal what changed, then remove this workspace's links and memory files.

    When the final seal fails the memory files are left for the next engine
    start to recover, never removed unsealed.
    """
    with _LOCK:
        key = _workspace_key(_abs(workspace_dir))
        runtime = _ACTIVE.get(key)
        if runtime is None:
            return
        if runtime.root.is_dir():
            try:
                _reseal(runtime, document_saved=False)
            except Exception:  # noqa: BLE001 - keep the files for the next start's recovery
                _unhold(runtime.home)
                del _ACTIVE[key]
                return
        del _ACTIVE[key]
        _teardown(runtime)


def release_all() -> None:
    """:func:`release` every workspace this process holds (registered at exit)."""
    with _LOCK:
        for runtime in list(_ACTIVE.values()):
            if runtime.owner_pid == os.getpid():
                release(runtime.root)


def discard(workspace_dir: str | os.PathLike[str]) -> None:
    """Remove this workspace's memory files without sealing (the workspace is being deleted)."""
    with _LOCK:
        runtime = _ACTIVE.pop(_workspace_key(_abs(workspace_dir)), None)
        if runtime is not None:
            _teardown(runtime)


def _kept_across_scans(relative: str) -> bool:
    """Whether a secret file belongs to the workspace rather than to one scan.

    The password recovery vault (``recovery_vault``, a root secret directory)
    is kept across scans like its metadata store: a scan's clear never empties
    it. "Remove secrets" does (``adscan_core.workspace_secret_purge``).
    """
    return relative.split("/", 1)[0] in sf.ROOT_SECRET_DIR_NAMES


def empty_secret_files(workspace_dir: str | os.PathLike[str]) -> frozenset[str]:
    """Remove every ticket and password-recovery working file of the workspace, keeping its links.

    The workspace clear (``PentestShell.do_clear_all``) calls this before it
    deletes the scan snapshot: the memory files this process holds and their
    sealed copies go (except the password recovery vault, kept across scans), the secret-directory links stay pointing into memory, so
    the run that follows writes where it always does. Returns the top-level
    workspace entries the caller must leave in place (the links and the
    ``sealed`` directory); empty when sealing does not apply here, so the
    caller removes the secret directories as the plain directories they are.
    """
    root = _abs(workspace_dir)
    if not root.is_dir() or not file_sealing_applies(root) or _frozen(root):
        return frozenset()
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(root))
        if runtime is not None and runtime.owner_pid == os.getpid():
            for rel, path in list(_iter_files(runtime.files)):
                if _kept_across_scans(rel):
                    continue
                try:
                    os.unlink(path)
                except OSError:
                    pass
                runtime.signatures.pop(rel, None)
                runtime.pending.pop(rel, None)
            runtime.relocations.clear()
            _ensure_dirs(runtime)
        for relative in list(sf.iter_sealed_files(root)):
            if not _kept_across_scans(relative):
                _drop_sealed(root, relative)
    keep = {
        relative
        for relative in sf.secret_dirs(root)
        if "/" not in relative and os.path.islink(root / relative)
    }
    if (root / sf.SEALED_DIRNAME).is_dir():
        keep.add(sf.SEALED_DIRNAME)
    return frozenset(keep)


def forget_all_for_tests() -> None:
    """Drop this process's state without touching any file (a process that died)."""
    with _LOCK:
        _ACTIVE.clear()


# --------------------------------------------------------------------------- #
# the path SSOT                                                                #
# --------------------------------------------------------------------------- #


def secret_runtime_path(workspace_dir: str | os.PathLike[str], relative: str) -> str:
    """Where the workspace's secret file ``relative`` is written and read.

    Everywhere but the appliance: the plain ``<workspace>/<relative>``. On the
    appliance: a path inside a secret directory (``relative`` itself when it
    already is in one, otherwise its one place under ``kerberos/relocated``),
    which resolves to a memory file; its parent directory exists.
    """
    if not file_sealing_applies(workspace_dir):
        return os.path.join(str(workspace_dir), relative)
    root = _abs(workspace_dir)
    if _read_alongside_writers(root):
        raise SealedFilesUnavailable(
            "This run only reads the workspace, so it does not write Kerberos tickets or "
            "password-recovery files. Nothing was written in clear text."
        )
    activate(root)
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(root))
        if runtime is not None:
            _ensure_dirs(runtime)
    path = root / sf.relocated_relpath(relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def _find_workspace_root(path: Path) -> Optional[Path]:
    for parent in path.parents:
        if (parent / "variables.json").is_file() and parent.parent.name != sf.DOMAINS_DIRNAME:
            return parent
    return None


def _under(path: str, directory: str) -> Optional[str]:
    if path == directory:
        return ""
    prefix = directory.rstrip(os.sep) + os.sep
    return path[len(prefix):] if path.startswith(prefix) else None


def ticket_file_path(path: str | os.PathLike[str]) -> str:
    """Where a Kerberos ticket file that a writer would put at ``path`` must be written.

    The single call every ticket writer outside the secret directories makes.
    Unchanged everywhere but the appliance, for a path already inside a secret
    directory, and for a path outside any workspace (a temporary file the
    caller removes).
    """
    text = str(path)
    with _LOCK:
        active = list(_ACTIVE.values())
    if not active and not ws.sealing_required():
        return text
    absolute = os.path.abspath(text)
    for runtime in active:
        if _under(absolute, str(runtime.files)) is not None:
            return text
        for base in (str(runtime.root), os.path.realpath(runtime.root)):
            rel = _under(absolute, base)
            if rel:
                return secret_runtime_path(runtime.root, rel)
    if not ws.sealing_required():
        return text
    root = _find_workspace_root(Path(absolute))
    if root is None:
        return text
    rel = _under(absolute, str(root))
    return secret_runtime_path(root, rel) if rel else text


def ticket_dir_path(directory: str | os.PathLike[str]) -> str:
    """Where a writer that creates ticket files inside ``directory`` must create them.

    The directory form of :func:`ticket_file_path`, for a writer that names its
    files itself (a temporary-name call with ``dir=``). The directory exists
    when it was moved.
    """
    text = str(directory)
    probe = os.path.join(text, "ticket.ccache")
    moved = ticket_file_path(probe)
    return text if moved == probe else os.path.dirname(moved)


#: Where a domain's minted ticket files live, under the domain's ``kerberos``
#: secret directory (the layout ``kerberos_ticket_service`` and the ticket
#: enumerator already use).
DOMAIN_TICKETS_SUBDIR = ("kerberos", "tickets")


def _safe_ticket_file_name(name: str) -> str:
    text = str(name or "").strip().replace("/", "_").replace("\\", "_")
    if not text or text in {".", ".."}:
        raise ValueError("a ticket file needs a name")
    return text


def domain_ticket_file_path(
    workspace_dir: str | os.PathLike[str], domain: str, file_name: str
) -> str:
    """Where a ticket file minted for ``domain`` is written: its ``kerberos/tickets`` directory.

    The one place a writer that names its own ticket file (an S4U service
    ticket, a captured TGT) puts it. Never the workspace root: a file there is
    outside every secret directory, so on a CLI or PRO workspace it sits beside
    the reports, and only the relocation of :func:`ticket_file_path` keeps it
    off the appliance's disk. The parent directory exists on return.
    """
    domain_name = str(domain or "").strip()
    parts: list[str] = [str(workspace_dir)]
    if domain_name:
        parts += [sf.DOMAINS_DIRNAME, _safe_ticket_file_name(domain_name)]
    parts += [*DOMAIN_TICKETS_SUBDIR, _safe_ticket_file_name(file_name)]
    path = ticket_file_path(os.path.join(*parts))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    return path


def write_ticket_file(path: str | os.PathLike[str], data: bytes) -> str:
    """Write ticket bytes to ``path``, readable by this user only (0600), and return the path.

    A ticket cache is a credential. The file is created 0600 and an existing
    file is narrowed to 0600 before it is rewritten, so no other account on the
    host reads it whatever the umask. The mode is a no-op where the OS has no
    POSIX permissions.
    """
    target = str(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        _write_all(fd, data)
    finally:
        os.close(fd)
    return target


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(bytes(data))
    while view:
        written = os.write(fd, view)
        view = view[written:]


def temp_ticket_file(
    data: bytes,
    *,
    prefix: str,
    suffix: str = ".ccache",
    directory: str | os.PathLike[str] | None = None,
) -> str:
    """Write ticket bytes to a new uniquely named file (0600) and return its path.

    For a writer that needs a fresh name rather than a chosen one: a TGT handed
    to a library for one call, or a per-service ticket of a minted family. With
    ``directory`` the file is created where :func:`ticket_dir_path` says (in
    memory on the appliance); without it, in the system temporary directory,
    which the caller cleans up.
    """
    target_dir = ticket_dir_path(directory) if directory is not None else None
    if target_dir is not None:
        Path(target_dir).mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=target_dir)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        _write_all(fd, data)
    finally:
        os.close(fd)
    return path


def _map_strings(value: Any, mapper: Any) -> Any:
    """``value`` with ``mapper`` applied to every string; unchanged parts are returned as they are."""
    if isinstance(value, str):
        return mapper(value)
    if isinstance(value, dict):
        out: Optional[dict[Any, Any]] = None
        for key, item in value.items():
            mapped = _map_strings(item, mapper)
            if mapped is not item:
                if out is None:
                    out = dict(value)
                out[key] = mapped
        return value if out is None else out
    if isinstance(value, list):
        mapped_items = [_map_strings(item, mapper) for item in value]
        if all(mapped is item for mapped, item in zip(mapped_items, value)):
            return value
        return mapped_items
    return value


def canonical_paths(document: Any, workspace_dir: str | os.PathLike[str]) -> Any:
    """``document`` with every path into the memory directory written as its workspace path.

    A writer that resolved a link stores the memory path; that path means
    nothing to a later process or to a promoted workspace. Returns ``document``
    itself when this process holds no memory files for the workspace.
    """
    root = _abs(workspace_dir)
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(root))
    if runtime is None:
        return document
    prefixes = {str(runtime.files), os.path.realpath(runtime.files)}

    def mapper(text: str) -> str:
        for prefix in prefixes:
            rest = _under(text, prefix)
            if rest:
                return os.path.join(str(root), rest)
        return text

    return _map_strings(document, mapper)


def apply_relocations(
    document: Any, workspace_dir: str | os.PathLike[str], relocations: Mapping[str, str]
) -> Any:
    """``document`` with every stored path of a moved ticket file naming its new place.

    Exact matches only (the relative name, or the name under the workspace
    directory), so a file of the same name elsewhere is never touched.
    """
    if not relocations:
        return document
    root = _abs(workspace_dir)
    table: dict[str, str] = {}
    for old, new in relocations.items():
        target = str(root / new)
        native = old.replace("/", os.sep)
        table[old] = target
        table[native] = target
        table[os.path.join(str(root), native)] = target
        table[os.path.join(os.path.realpath(root), native)] = target
    return _map_strings(document, lambda text: table.get(text, text))


def rebase_paths(document: Any, workspace_dir: str | os.PathLike[str]) -> Any:
    """``document`` with a sibling workspace's path to one of OUR secret files made ours.

    A scan runs in an execution workspace and is then promoted (or seeded into
    the next run): the document still names the files under the directory that
    wrote them, which no longer exists. A stored path is rebased only when it
    points into a sibling of this workspace AND its remainder is the relative
    name of a file this workspace holds in memory, so nothing else is touched.
    """
    root = _abs(workspace_dir)
    with _LOCK:
        runtime = _ACTIVE.get(_workspace_key(root))
    if runtime is None:
        return document
    known = set(runtime.signatures) | set(runtime.pending)
    if not known:
        return document
    siblings = str(root.parent).rstrip(os.sep) + os.sep
    own = str(root) + os.sep

    def mapper(text: str) -> str:
        if not text.startswith(siblings) or text.startswith(own):
            return text
        _name, separator, rest = text[len(siblings):].partition(os.sep)
        relative = rest.replace(os.sep, "/")
        if separator and relative in known:
            return os.path.join(str(root), rest)
        return text

    return _map_strings(document, mapper)
