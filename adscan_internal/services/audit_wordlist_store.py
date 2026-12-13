"""On-disk store of the audit cracking wordlist the Windows build fetches.

The Windows distribution does not embed ``combined_audit_base.txt``: it is
published once as its own ``.xz`` release asset whose digests are pinned in
:mod:`adscan_core.audit_wordlist_asset`. This module is the DISK half of that
contract and nothing else:

* it finds the corpus in the wordlists directory, plain or as an ``.xz``;
* it accepts a file only when it matches the pinned digests (the ``.xz`` digest
  AND the decompressed digest), decompresses an archive once, and records a
  verified marker so 972 MB are not hashed again on every run;
* anything that fails verification is deleted and never returned.

It never touches the network (that is
:mod:`adscan_internal.services.audit_wordlist_fetch`), never prints, and never
prompts, because the crack selector calls it and the selector can run on a
background job thread. Callers on the foreground thread render the outcome.

It does not decide WHEN the corpus is needed or on which platform: the selector
(:mod:`adscan_internal.services.cracking_wordlist_policy`) gates it to Windows,
where the corpus is a separate download. The Linux runtime image bakes the
corpus into a layer and never reaches this module.
"""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Optional

from adscan_core.audit_wordlist_asset import AUDIT_WORDLIST, AuditWordlistAsset

#: The corpus is verified and installed (``path`` is the plain file).
READY = "ready"
#: Nothing on disk to install from.
MISSING = "missing"
#: A corpus verified under an EARLIER pin (its marker is intact but names
#: another digest): a newer ADscan pins a newer list. It was removed quietly
#: and is treated exactly like MISSING, never as a failed integrity check.
OUTDATED = "outdated"
#: A file failed its integrity check. It was deleted (a file in the managed
#: directory) or left alone (an operator's source) and was NOT used.
REJECTED = "rejected"
#: The build does not pin the ``.xz`` digest yet, so no archive is accepted.
PENDING_DIGEST = "pending_digest"
#: Not enough free disk space for the decompressed corpus.
NO_SPACE = "no_space"
#: The source handed to an import does not exist or is not a file.
INVALID_SOURCE = "invalid_source"
#: An unexpected I/O error (``error`` carries it).
ERROR = "error"

_CHUNK = 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
#: Headroom on top of the decompressed size, so the install never leaves the
#: volume completely full.
_SPACE_MARGIN_BYTES = 64 * 1024 * 1024

ProgressCallback = Callable[[int, int], None]


@dataclass(frozen=True)
class StoreResult:
    """Outcome of a store operation, rendered by the foreground caller."""

    status: str
    path: Optional[str] = None
    detail: str = ""
    error: Optional[BaseException] = None

    @property
    def ready(self) -> bool:
        return self.status == READY


def current_asset() -> AuditWordlistAsset:
    """The pinned asset (module attribute, so tests can substitute a fake)."""
    return AUDIT_WORDLIST


def digest_is_pinned(value: str) -> bool:
    """Whether ``value`` is a real SHA-256 (not a ``__PENDING__`` placeholder)."""
    return bool(_HEX64.match(str(value or "").strip().lower()))


def plain_path(wordlists_dir: str, *, asset: Optional[AuditWordlistAsset] = None) -> Path:
    """Where the verified, decompressed corpus lives."""
    asset = asset or current_asset()
    return Path(wordlists_dir) / asset.plain_name


def marker_path(wordlists_dir: str, *, asset: Optional[AuditWordlistAsset] = None) -> Path:
    """The verified marker beside the corpus."""
    asset = asset or current_asset()
    return Path(wordlists_dir) / f".{asset.plain_name}.verified.json"


def archive_candidates(
    wordlists_dir: str, *, asset: Optional[AuditWordlistAsset] = None
) -> list[Path]:
    """The ``.xz`` names accepted in the wordlists directory, in order."""
    asset = asset or current_asset()
    base = Path(wordlists_dir)
    names = [asset.asset_name, asset.plain_name + ".xz"]
    seen: list[Path] = []
    for name in names:
        candidate = base / name
        if candidate not in seen:
            seen.append(candidate)
    return seen


def _stat_signature(path: Path) -> Optional[tuple[int, int]]:
    try:
        st = path.stat()
    except OSError:
        return None
    return int(st.st_size), int(st.st_mtime_ns)


def marker_is_valid(wordlists_dir: str, *, asset: Optional[AuditWordlistAsset] = None) -> bool:
    """Whether the plain corpus carries a marker that still matches it.

    The marker binds the pinned plain digest to the file's size and mtime, so a
    file replaced or edited after verification is verified again (and rejected
    when it no longer matches).
    """
    asset = asset or current_asset()
    plain = plain_path(wordlists_dir, asset=asset)
    signature = _stat_signature(plain)
    if signature is None:
        return False
    try:
        data = json.loads(marker_path(wordlists_dir, asset=asset).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (
        isinstance(data, dict)
        and data.get("plain_sha256") == asset.plain_sha256
        and data.get("size") == signature[0]
        and data.get("mtime_ns") == signature[1]
    )


def verified_under_another_pin(
    wordlists_dir: str, asset: Optional[AuditWordlistAsset] = None
) -> Optional[str]:
    """The release tag of an earlier pin the plain corpus was verified under.

    A marker that still matches the file (same size and mtime) but names a
    different plain digest means ADscan verified this file itself, against an
    older pin. That is an upgrade, not tampering. ``None`` for anything else
    (no marker, an edited file, the current pin), which takes the normal path.
    Read-only: it never removes anything.
    """
    asset = asset or current_asset()
    plain = plain_path(wordlists_dir, asset=asset)
    signature = _stat_signature(plain)
    if signature is None:
        return None
    try:
        data = json.loads(marker_path(wordlists_dir, asset=asset).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("size") != signature[0] or data.get("mtime_ns") != signature[1]:
        return None
    previous = data.get("plain_sha256")
    if not previous or previous == asset.plain_sha256:
        return None
    return str(data.get("release_tag") or "an earlier release")


def _write_marker(wordlists_dir: str, asset: AuditWordlistAsset) -> None:
    plain = plain_path(wordlists_dir, asset=asset)
    signature = _stat_signature(plain)
    if signature is None:
        return
    payload = {
        "plain_sha256": asset.plain_sha256,
        "size": signature[0],
        "mtime_ns": signature[1],
        "release_tag": asset.release_tag,
    }
    marker = marker_path(wordlists_dir, asset=asset)
    tmp = marker.with_name(marker.name + ".partial")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, marker)


def remove_quietly(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _sha256_of_file(path: Path, progress: Optional[ProgressCallback] = None) -> str:
    digest = hashlib.sha256()
    total = path.stat().st_size
    done = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            done += len(chunk)
            if progress is not None:
                progress(done, total)
    return digest.hexdigest()


def _discard_plain(wordlists_dir: str, asset: AuditWordlistAsset) -> None:
    remove_quietly(plain_path(wordlists_dir, asset=asset))
    remove_quietly(marker_path(wordlists_dir, asset=asset))


def verify_installed(
    wordlists_dir: str,
    *,
    asset: Optional[AuditWordlistAsset] = None,
    progress: Optional[ProgressCallback] = None,
) -> StoreResult:
    """Check the plain corpus in ``wordlists_dir``.

    A valid marker answers at once. A plain file without one is hashed ONCE:
    a match writes the marker, a mismatch deletes the file.
    """
    asset = asset or current_asset()
    plain = plain_path(wordlists_dir, asset=asset)
    if not plain.is_file():
        return StoreResult(MISSING)
    if marker_is_valid(wordlists_dir, asset=asset):
        return StoreResult(READY, path=str(plain))
    previous_tag = verified_under_another_pin(wordlists_dir, asset)
    if previous_tag is not None:
        _discard_plain(wordlists_dir, asset)
        return StoreResult(OUTDATED, detail=previous_tag)
    try:
        size = plain.stat().st_size
        if asset.plain_size and size != asset.plain_size:
            _discard_plain(wordlists_dir, asset)
            return StoreResult(
                REJECTED,
                detail=f"{asset.plain_name} has the wrong size ({size} bytes)",
            )
        if _sha256_of_file(plain, progress) != asset.plain_sha256:
            _discard_plain(wordlists_dir, asset)
            return StoreResult(
                REJECTED, detail=f"{asset.plain_name} does not match its published checksum"
            )
        _write_marker(wordlists_dir, asset)
    except OSError as exc:
        return StoreResult(ERROR, detail=str(exc), error=exc)
    return StoreResult(READY, path=str(plain))


def has_space_for(directory: Path, needed: int) -> bool:
    try:
        return shutil.disk_usage(directory).free >= needed + _SPACE_MARGIN_BYTES
    except OSError:
        return True  # cannot tell: let the write itself fail and report it


class _HashingReader:
    """A read-only stream that hashes every byte read through it."""

    def __init__(self, raw: BinaryIO, progress: Optional[ProgressCallback], total: int):
        self._raw = raw
        self.digest = hashlib.sha256()
        self.read_bytes = 0
        self._progress = progress
        self._total = total

    def read(self, size: int = -1) -> bytes:
        data = self._raw.read(size)
        if data:
            self.digest.update(data)
            self.read_bytes += len(data)
            if self._progress is not None:
                self._progress(self.read_bytes, self._total)
        return data

    def readable(self) -> bool:  # lzma.open checks this
        return True

    def drain(self) -> None:
        while self.read(_CHUNK):
            pass


class _TooLarge(Exception):
    pass


def _write_verified(
    *,
    dest_dir: Path,
    asset: AuditWordlistAsset,
    stream: Callable[[], BinaryIO],
    finish_source_check: Callable[[], Optional[str]],
) -> StoreResult:
    """Stream ``stream()`` into a partial file, verify, rename, write the marker.

    ``finish_source_check`` runs after the copy and returns a rejection reason
    for the SOURCE (the ``.xz`` digest), or ``None``.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    if asset.plain_size and not has_space_for(dest_dir, asset.plain_size):
        return StoreResult(
            NO_SPACE,
            detail=(
                f"not enough free disk space in {dest_dir} for the "
                f"{asset.plain_size // (1024 * 1024)} MB audit wordlist"
            ),
        )
    dest = dest_dir / asset.plain_name
    partial = dest_dir / (asset.plain_name + ".partial")
    plain_digest = hashlib.sha256()
    written = 0
    cap = asset.plain_size or None
    try:
        with stream() as src, open(partial, "wb") as out:
            while True:
                chunk = src.read(_CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if cap is not None and written > cap:
                    raise _TooLarge()
                plain_digest.update(chunk)
                out.write(chunk)
        source_problem = finish_source_check()
        if source_problem:
            remove_quietly(partial)
            return StoreResult(REJECTED, detail=source_problem)
        if (cap is not None and written != cap) or plain_digest.hexdigest() != asset.plain_sha256:
            remove_quietly(partial)
            return StoreResult(
                REJECTED,
                detail=f"the decompressed {asset.plain_name} does not match its published checksum",
            )
        os.replace(partial, dest)
        _write_marker(str(dest_dir), asset)
    except _TooLarge:
        remove_quietly(partial)
        return StoreResult(
            REJECTED,
            detail=f"the archive decompresses to more than the published {asset.plain_name} size",
        )
    except lzma.LZMAError as exc:
        remove_quietly(partial)
        return StoreResult(REJECTED, detail=f"the archive is not a valid .xz file ({exc})", error=exc)
    except OSError as exc:
        remove_quietly(partial)
        return StoreResult(ERROR, detail=str(exc), error=exc)
    return StoreResult(READY, path=str(dest))


def _install_xz(
    archive: Path,
    dest_dir: Path,
    asset: AuditWordlistAsset,
    progress: Optional[ProgressCallback],
) -> StoreResult:
    if not digest_is_pinned(asset.xz_sha256):
        return StoreResult(
            PENDING_DIGEST,
            detail="this build does not pin the audit wordlist archive checksum yet",
        )
    raw = open(archive, "rb")  # noqa: SIM115 - closed in finally
    try:
        total = archive.stat().st_size
        reader = _HashingReader(raw, progress, total)

        def _stream():
            return lzma.open(reader, "rb")  # type: ignore[arg-type]

        def _source_check() -> Optional[str]:
            reader.drain()
            if reader.digest.hexdigest() != asset.xz_sha256:
                return f"{archive.name} does not match its published checksum"
            if asset.xz_size and reader.read_bytes != asset.xz_size:
                return f"{archive.name} has the wrong size ({reader.read_bytes} bytes)"
            return None

        return _write_verified(
            dest_dir=dest_dir, asset=asset, stream=_stream, finish_source_check=_source_check
        )
    finally:
        raw.close()


def _install_plain(
    source: Path,
    dest_dir: Path,
    asset: AuditWordlistAsset,
    progress: Optional[ProgressCallback],
) -> StoreResult:
    total = source.stat().st_size

    def _stream():
        return _ClosingReader(open(source, "rb"), progress, total)  # noqa: SIM115

    return _write_verified(
        dest_dir=dest_dir, asset=asset, stream=_stream, finish_source_check=lambda: None
    )


class _ClosingReader(_HashingReader):
    """A hashing reader usable as a context manager that closes its file."""

    def __enter__(self) -> "_ClosingReader":
        return self

    def __exit__(self, *_exc) -> None:
        self._raw.close()


def _is_xz(path: Path) -> bool:
    if path.suffix.lower() == ".xz":
        return True
    try:
        with open(path, "rb") as fh:
            return fh.read(6) == b"\xfd7zXZ\x00"
    except OSError:
        return False


def install_from_file(
    source: str,
    wordlists_dir: str,
    *,
    asset: Optional[AuditWordlistAsset] = None,
    remove_source: bool = False,
    progress: Optional[ProgressCallback] = None,
) -> StoreResult:
    """Install the corpus from ``source`` (the published ``.xz`` or a plain copy).

    Works offline. Nothing is installed unless every pinned digest matches.
    ``remove_source`` deletes the source afterwards whatever the outcome (used
    for files in the managed directory: a downloaded or dropped archive); an
    operator's own file elsewhere is never touched.
    """
    asset = asset or current_asset()
    src = Path(source)
    if not src.is_file():
        return StoreResult(INVALID_SOURCE, detail=f"{source} is not a file")
    dest_dir = Path(wordlists_dir)
    try:
        if src.resolve() == plain_path(wordlists_dir, asset=asset).resolve():
            return verify_installed(wordlists_dir, asset=asset, progress=progress)
    except OSError:
        pass
    try:
        if _is_xz(src):
            result = _install_xz(src, dest_dir, asset, progress)
        else:
            result = _install_plain(src, dest_dir, asset, progress)
    except OSError as exc:
        result = StoreResult(ERROR, detail=str(exc), error=exc)
    if remove_source and result.status in (READY, REJECTED):
        remove_quietly(src)
    return result


def prepare_local(
    wordlists_dir: str,
    *,
    asset: Optional[AuditWordlistAsset] = None,
    progress: Optional[ProgressCallback] = None,
) -> StoreResult:
    """Resolve the corpus from what is already on disk, never the network.

    Order: the verified plain copy; a plain copy verified now; an ``.xz`` in the
    wordlists directory, verified and decompressed once. A REJECTED plain copy
    does not stop an archive beside it from being tried; the most specific
    failure is returned when nothing installs.
    """
    asset = asset or current_asset()
    installed = verify_installed(wordlists_dir, asset=asset, progress=progress)
    if installed.status in (READY, ERROR):
        return installed
    outcome = installed
    for archive in archive_candidates(wordlists_dir, asset=asset):
        if not archive.is_file():
            continue
        result = install_from_file(
            str(archive), wordlists_dir, asset=asset, remove_source=True, progress=progress
        )
        if result.status == READY:
            return result
        outcome = result
    return outcome


def has_candidate(wordlists_dir: str, *, asset: Optional[AuditWordlistAsset] = None) -> bool:
    """Whether a plain copy or an archive is on disk. Observational only."""
    asset = asset or current_asset()
    if plain_path(wordlists_dir, asset=asset).is_file():
        return True
    return any(path.is_file() for path in archive_candidates(wordlists_dir, asset=asset))


__all__ = [
    "ERROR",
    "INVALID_SOURCE",
    "MISSING",
    "NO_SPACE",
    "PENDING_DIGEST",
    "READY",
    "REJECTED",
    "StoreResult",
    "archive_candidates",
    "current_asset",
    "digest_is_pinned",
    "has_candidate",
    "has_space_for",
    "install_from_file",
    "OUTDATED",
    "marker_is_valid",
    "verified_under_another_pin",
    "marker_path",
    "plain_path",
    "prepare_local",
    "remove_quietly",
    "verify_installed",
]
