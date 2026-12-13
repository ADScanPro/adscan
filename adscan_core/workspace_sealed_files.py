"""Sealed opaque files of a workspace: the codec and the layout (sealing, phase 2).

Phase 1 of the workspace sealing design seals the VALUES inside the structured
stores. Some recovered material is not a value in a document but a file a
library or an external tool opens by path: a Kerberos ticket cache, a hash list
handed to a password-recovery tool, the tool's output and its result cache. On
the Enterprise appliance those files exist in clear only in a private
memory-backed directory while an engine process uses them
(:mod:`adscan_core.workspace_runtime_files`); what the workspace keeps on disk is
a sealed copy, ``<workspace>/sealed/<relative path>.sealed``.

This module is the part every process shares (engine, worker migration, secret
purge, the appliance claim check) and holds no process state:

* **The file codec.** One header line and one ``enc:v1:`` envelope
  (:mod:`adscan_core.credential_envelope`, the product's single envelope format)
  per piece of at most :data:`CHUNK_BYTES`. Each piece is authenticated together
  with the file's relative name, its position, the number of pieces and the file
  size, so a sealed copy that is modified, cut short, reordered or renamed is
  refused. Sealing and opening read and write one piece at a time: memory does
  not grow with the size of a hash list.
* **The layout.** Which directories of a workspace are secret directories
  (:func:`secret_dirs`, held in memory as a whole while a run uses them), where a
  ticket file written elsewhere belongs (:func:`relocated_relpath`), and where
  such files were written before this existed (:func:`stray_secret_files`).

Design: ``docs/superpowers/specs/2026-11-23-enterprise-workspace-secret-sealing-design.md``
section 4. Stdlib only at import; ``cryptography`` is loaded by the envelope codec.
"""

from __future__ import annotations

import base64
import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterator, Optional

from adscan_core import credential_envelope as ce
from adscan_core import workspace_sealing as ws

__all__ = [
    "CHUNK_BYTES",
    "CTX_FILE",
    "DOMAINS_DIRNAME",
    "RELOCATED_DIRNAME",
    "SEALED_DIRNAME",
    "SEALED_SUFFIX",
    "ROOT_SECRET_DIR_NAMES",
    "SECRET_DIR_NAMES",
    "SealedFileInfo",
    "clear_secret_files",
    "is_sealed_file",
    "iter_sealed_files",
    "normalize_relpath",
    "open_sealed_file",
    "piece_context",
    "read_sealed_file",
    "relocated_relpath",
    "seal_file",
    "sealed_copy_path",
    "sealed_file_info",
    "secret_dir_of",
    "secret_dirs",
    "stray_secret_files",
    "verify_sealed_file",
]

#: Envelope context family of a sealed opaque file (design section 3.3).
CTX_FILE = "ws-file"
#: Where a workspace keeps its sealed copies.
SEALED_DIRNAME = "sealed"
SEALED_SUFFIX = ".sealed"
#: Plain bytes per piece. One piece is what sealing and opening hold in memory.
CHUNK_BYTES = 256 * 1024
_HEADER_TAG = "adscan.sealed-file/1"

DOMAINS_DIRNAME = "domains"
#: Directory names that hold ticket caches and password-recovery working files,
#: at the workspace root and under every ``domains/<domain>/``. Everything in
#: them is sealed, whatever its name.
SECRET_DIR_NAMES: tuple[str, ...] = ("kerberos", "cracking")
#: Secret directories that exist only at the workspace root, never per domain.
#: ``recovery_vault`` holds the password recovery job store's hash lines and
#: unapplied recoveries (``adscan_core.password_recovery_store.VAULT_DIRNAME``).
ROOT_SECRET_DIR_NAMES: tuple[str, ...] = ("recovery_vault",)
#: Inside a ``kerberos`` secret directory: ticket files whose writer names a
#: path outside any secret directory.
RELOCATED_DIRNAME = "relocated"

#: A ticket cache or a recovery tool's result file, by name, wherever a writer
#: used to put one outside the secret directories.
_STRAY_PATTERNS: tuple[str, ...] = ("*.ccache", "*.kirbi", "hashcat.potfile", "john.pot", "hashcat.crackdebug")
#: Sub-directories (of the root and of each domain) that writers put ticket
#: files in, searched whole. Retrieved client files (``loot``) are never
#: searched: a client's own ``*.pot`` or ``*.ccache`` is evidence, not ours.
_STRAY_SUBTREES: tuple[str, ...] = ("adcs", "tickets")


@dataclass(frozen=True)
class SealedFileInfo:
    """The clear header of a sealed copy (no content)."""

    chunks: int
    size: int


def normalize_relpath(relative: str | os.PathLike[str]) -> str:
    """``relative`` as a POSIX path inside the workspace.

    Raises:
        ValueError: empty, absolute, or leaving the workspace.
    """
    text = str(relative or "").replace("\\", "/")
    path = PurePosixPath(text)
    parts = [part for part in path.parts if part not in ("", ".")]
    if not parts or path.is_absolute() or ".." in parts:
        raise ValueError(f"not a path inside the workspace: {relative!r}")
    return "/".join(parts)


def secret_dir_of(relative: str) -> Optional[str]:
    """The secret directory ``relative`` is INSIDE, or ``None``."""
    parts = normalize_relpath(relative).split("/")
    if parts[0] == SEALED_DIRNAME:
        return None
    if parts[0] in SECRET_DIR_NAMES + ROOT_SECRET_DIR_NAMES and len(parts) > 1:
        return parts[0]
    if parts[0] == DOMAINS_DIRNAME and len(parts) > 3 and parts[2] in SECRET_DIR_NAMES:
        return "/".join(parts[:3])
    return None


def relocated_relpath(relative: str) -> str:
    """Where a ticket file named ``relative`` lives: unchanged inside a secret directory.

    Outside one it gets a single place under the ``kerberos`` secret directory
    of its domain (or of the root), keeping the rest of its path so two writers
    never collide on a file name.
    """
    rel = normalize_relpath(relative)
    if secret_dir_of(rel) is not None:
        return rel
    parts = rel.split("/")
    if parts[0] == DOMAINS_DIRNAME and len(parts) > 2:
        return "/".join([*parts[:2], "kerberos", RELOCATED_DIRNAME, *parts[2:]])
    return "/".join(["kerberos", RELOCATED_DIRNAME, *parts])


def _domain_names(root: Path) -> list[str]:
    try:
        entries = sorted(os.scandir(root / DOMAINS_DIRNAME), key=lambda entry: entry.name)
    except OSError:
        return []
    return [entry.name for entry in entries if entry.is_dir(follow_symlinks=False)]


def secret_dirs(root: str | os.PathLike[str]) -> list[str]:
    """Every secret directory of a workspace (relative), whether it exists yet or not."""
    base = Path(root)
    out = list(SECRET_DIR_NAMES)
    for domain in _domain_names(base):
        out.extend(f"{DOMAINS_DIRNAME}/{domain}/{name}" for name in SECRET_DIR_NAMES)
    out.extend(ROOT_SECRET_DIR_NAMES)
    return out


def _is_stray_name(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), pattern) for pattern in _STRAY_PATTERNS)


def _files_directly_in(directory: Path) -> Iterator[str]:
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return
    for entry in entries:
        if entry.is_file(follow_symlinks=False) and _is_stray_name(entry.name):
            yield entry.name


def _files_under(directory: Path) -> Iterator[str]:
    for current, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames[:] = [name for name in dirnames if not os.path.islink(os.path.join(current, name))]
        for name in filenames:
            full = os.path.join(current, name)
            if _is_stray_name(name) and os.path.isfile(full) and not os.path.islink(full):
                yield os.path.relpath(full, directory).replace(os.sep, "/")


def stray_secret_files(root: str | os.PathLike[str]) -> list[str]:
    """Ticket and result files lying in clear OUTSIDE the secret directories.

    Bounded by construction: the workspace root, each domain directory, and the
    few sub-directories writers used (never the retrieved-file trees).
    """
    base = Path(root)
    found: list[str] = list(_files_directly_in(base))
    for subtree in _STRAY_SUBTREES:
        found.extend(f"{subtree}/{rel}" for rel in _files_under(base / subtree))
    for domain in _domain_names(base):
        prefix = f"{DOMAINS_DIRNAME}/{domain}"
        found.extend(f"{prefix}/{name}" for name in _files_directly_in(base / DOMAINS_DIRNAME / domain))
        for subtree in _STRAY_SUBTREES:
            found.extend(
                f"{prefix}/{subtree}/{rel}" for rel in _files_under(base / DOMAINS_DIRNAME / domain / subtree)
            )
    return sorted(found)


def clear_secret_files(root: str | os.PathLike[str]) -> list[str]:
    """Every ticket or password-recovery file lying in clear on the workspace's DISK.

    The files of the secret directories that are real directories (a link into
    an engine's memory is never followed) plus :func:`stray_secret_files`. What
    the migration seals, and what the appliance claim check counts.
    """
    base = Path(root)
    found: list[str] = []
    for relative in secret_dirs(base):
        directory = base / relative
        if directory.is_symlink() or not directory.is_dir():
            continue
        for current, dirnames, filenames in os.walk(directory, followlinks=False):
            dirnames[:] = [name for name in dirnames if not os.path.islink(os.path.join(current, name))]
            for name in filenames:
                full = Path(current) / name
                if full.is_file() and not full.is_symlink():
                    found.append(full.relative_to(base).as_posix())
    found.extend(stray_secret_files(base))
    return sorted(found)


def sealed_copy_path(root: str | os.PathLike[str], relative: str) -> Path:
    """The sealed copy of ``relative`` inside the workspace ``root``."""
    return Path(root) / SEALED_DIRNAME / (normalize_relpath(relative) + SEALED_SUFFIX)


def iter_sealed_files(root: str | os.PathLike[str]) -> Iterator[str]:
    """Relative name of every file the workspace keeps a sealed copy of."""
    base = Path(root) / SEALED_DIRNAME
    for current, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            if name.endswith(SEALED_SUFFIX) and not name.startswith("."):
                full = os.path.join(current, name)
                yield os.path.relpath(full, base).replace(os.sep, "/")[: -len(SEALED_SUFFIX)]


def piece_context(relative: str, index: int, chunks: int, size: int) -> str:
    """The envelope context one piece is authenticated under (name, position, count, size)."""
    return f"{CTX_FILE}|{relative}|{index}|{chunks}|{size}"


def _refuse(message: str, reason: str = "integrity") -> ws.WorkspaceSealedError:
    return ws.WorkspaceSealedError(message, reason=reason)


def _parse_header(line: str) -> SealedFileInfo:
    fields = line.strip().split(" ")
    if len(fields) != 3 or fields[0] != _HEADER_TAG:
        raise _refuse("A sealed workspace file has no valid header.")
    try:
        chunks, size = int(fields[1]), int(fields[2])
    except ValueError as exc:
        raise _refuse("A sealed workspace file has no valid header.") from exc
    expected = max(1, -(-size // CHUNK_BYTES))
    if chunks != expected or size < 0:
        raise _refuse("A sealed workspace file has an inconsistent header.")
    return SealedFileInfo(chunks=chunks, size=size)


def sealed_file_info(path: str | os.PathLike[str]) -> SealedFileInfo:
    """The header of a sealed copy.

    Raises:
        WorkspaceSealedError: not a sealed copy.
    """
    with open(path, "r", encoding="ascii", errors="replace") as handle:
        return _parse_header(handle.readline())


def is_sealed_file(path: str | os.PathLike[str]) -> bool:
    """Whether ``path`` is a sealed copy (by its header)."""
    try:
        sealed_file_info(path)
    except (OSError, ws.WorkspaceSealedError):
        return False
    return True


class _SourceChanged(Exception):
    """The file shrank while it was being read."""


def _seal_once(source: Path, target: Path, relative: str, keyring: ce.Keyring) -> None:
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        with open(source, "rb") as reader:
            size = os.fstat(reader.fileno()).st_size
            chunks = max(1, -(-size // CHUNK_BYTES))
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as writer:
                writer.write(f"{_HEADER_TAG} {chunks} {size}\n")
                remaining = size
                for index in range(chunks):
                    want = min(CHUNK_BYTES, remaining)
                    piece = reader.read(want) if want else b""
                    if len(piece) != want:
                        raise _SourceChanged()
                    remaining -= want
                    writer.write(
                        ce.seal(
                            base64.b64encode(piece).decode("ascii"),
                            keyring,
                            context=piece_context(relative, index, chunks, size),
                        )
                    )
                    writer.write("\n")
        os.replace(tmp, target)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def seal_file(
    source: str | os.PathLike[str],
    root: str | os.PathLike[str],
    relative: str,
    *,
    ring: Optional[ce.Keyring] = None,
) -> Path:
    """Write the sealed copy of ``source`` as the workspace's ``relative`` file.

    The copy replaces the previous one atomically. A file that is being
    appended to is sealed as it was when the read started.

    Raises:
        SealingKeyUnavailable: no ring was given and this process holds none.
        OSError: the source cannot be read (or kept shrinking while read).
    """
    rel = normalize_relpath(relative)
    keyring = ring or ws.require_keyring()
    target = sealed_copy_path(root, rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    for _attempt in range(2):
        try:
            _seal_once(Path(source), target, rel, keyring)
            return target
        except _SourceChanged:
            continue
    raise OSError(f"file changed while it was being sealed: {rel}")


def _open_pieces(path: Path, relative: str, keyring: Optional[ce.Keyring]) -> Iterator[bytes]:
    if keyring is None:
        raise _refuse(
            "This workspace's ticket and password-recovery files are encrypted, and this "
            "engine holds no key to open them.",
            "no_key",
        )
    with open(path, "r", encoding="ascii", errors="replace") as handle:
        info = _parse_header(handle.readline())
        total = 0
        for index in range(info.chunks):
            line = handle.readline().strip()
            if not line:
                raise _refuse("A sealed workspace file is cut short.")
            try:
                text = ce.open_envelope(
                    line, keyring, context=piece_context(relative, index, info.chunks, info.size)
                )
                piece = base64.b64decode(text.encode("ascii"), validate=True)
            except ce.EnvelopeKeyUnavailable as exc:
                raise _refuse(
                    "A sealed workspace file was encrypted with a key this appliance no longer "
                    "holds (rotated away, or the workspace comes from another appliance).",
                    "key_unavailable",
                ) from exc
            except (ce.EnvelopeInvalid, ValueError) as exc:
                raise _refuse("A sealed workspace file failed its integrity check.") from exc
            total += len(piece)
            yield piece
        if total != info.size or handle.readline().strip():
            raise _refuse("A sealed workspace file failed its integrity check.")


def verify_sealed_file(
    path: str | os.PathLike[str], relative: str, *, ring: Optional[ce.Keyring] = None
) -> SealedFileInfo:
    """Authenticate every piece of a sealed copy without keeping its content.

    Raises:
        WorkspaceSealedError: the copy cannot be opened under ``ring``.
    """
    rel = normalize_relpath(relative)
    for _piece in _open_pieces(Path(path), rel, ring or ws.active_keyring()):
        pass
    return sealed_file_info(path)


def read_sealed_file(
    root: str | os.PathLike[str],
    relative: str,
    *,
    ring: Optional[ce.Keyring] = None,
    max_bytes: int,
) -> Optional[bytes]:
    """The clear content of a sealed copy, in memory, or ``None`` when larger than ``max_bytes``.

    For a reader that must search the content (the secret purge). The size is
    read from the header first, so a large file is never opened.

    Raises:
        WorkspaceSealedError: the sealed copy cannot be opened.
    """
    rel = normalize_relpath(relative)
    path = sealed_copy_path(root, rel)
    if sealed_file_info(path).size > max_bytes:
        return None
    return b"".join(_open_pieces(path, rel, ring or ws.active_keyring()))


def open_sealed_file(
    root: str | os.PathLike[str],
    relative: str,
    destination: str | os.PathLike[str],
    *,
    ring: Optional[ce.Keyring] = None,
) -> None:
    """Write the clear content of the workspace's ``relative`` file to ``destination`` (0600).

    Nothing is left at ``destination`` when the copy cannot be opened.

    Raises:
        WorkspaceSealedError: the sealed copy cannot be opened.
        OSError: no sealed copy, or the destination cannot be written.
    """
    rel = normalize_relpath(relative)
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.opening")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as writer:
            for piece in _open_pieces(sealed_copy_path(root, rel), rel, ring or ws.active_keyring()):
                writer.write(piece)
        os.replace(tmp, dest)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
