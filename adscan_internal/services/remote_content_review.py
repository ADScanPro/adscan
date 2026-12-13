"""Review files read over WinRM or MSSQL in memory and write to disk only evidence.

The share review reads each candidate file into memory, reviews it there and
writes it to the loot tree only when it is kept (``services/share_stream_review``).
The WinRM and MSSQL reviews used to download every candidate into the loot tree
and review the tree afterwards. This module gives them the same model, behind a
small reader interface each transport implements (:class:`RemoteFileReader`):

* ``read_bytes(remote_path, max_bytes)``: the whole file, in memory. WinRM reads
  it through the PSRP session, MSSQL through ``OPENROWSET(BULK ..., SINGLE_BLOB)``.
* ``read_range(remote_path, offset, length)``: one span of the file, for a
  transport that can seek (WinRM through a PowerShell ``FileStream``, MSSQL
  through ``SUBSTRING`` over the blob). An Office Open XML or OpenDocument file
  above the in-memory limit is then read in ranges (its text members only), the
  way the share review reads it.

The review itself is the share review's, unchanged (:class:`ShareStreamReview`):
the same engine, the same rule profile, the same decision of what is kept (a
finding, or a file a later disk pass of the phase reads). Its findings are the
phase's findings; the phase's disk passes then run on the loot tree, which holds
only the kept files.

Bounds, the same as the share review's:

* **Memory.** A file's bytes are claimed from the review's memory gate before it
  is read; the gate never grows with the host's files. A file above the review's
  in-memory limit is copied the classic way and reviewed from disk.
* **Disk.** Only a kept file, or a file copied the classic way, takes disk, and
  each claims its size from the phase's disk budget before it is written
  (:class:`~adscan_internal.services.share_content_retention.ShareContentBudget`).
  A file the budget leaves out is counted (``unread_budget``, or
  ``kept_not_written`` for a kept file whose findings are already recorded) and
  the phase declares the host read in part.
* **Stop.** The operator's stop is asked before every file; files not reached
  are counted (``stopped``).
"""

from __future__ import annotations

import os
import threading
import zipfile
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from adscan_internal.services.share_remote_file import (
    RemoteReadLimitReached,
    RemoteReadStopped,
    SeekableRemoteFile,
)


class RemoteFileReader(Protocol):
    """What a transport offers the in-memory review."""

    #: Whether :meth:`read_range` works on this transport.
    supports_ranges: bool

    def read_bytes(self, remote_path: str, *, max_bytes: int) -> bytes:
        """The whole file; raise :class:`RemoteFileTooLarge` past ``max_bytes``."""

    def read_range(self, remote_path: str, offset: int, length: int) -> bytes:
        """Up to ``length`` bytes at ``offset`` (fewer only at the end of the file)."""


class RemoteFileTooLarge(Exception):
    """The file is larger than the caller allowed in memory."""


#: ``copy_fetcher(remote_path, save_path) -> local path`` (the transport's download).
CopyFetcher = Callable[[str, str], str]


@dataclass
class RemoteReviewCounts:
    """What one phase's in-memory review read, kept and left out."""

    reviewed_in_memory: int = 0
    bytes_reviewed_in_memory: int = 0
    read_in_ranges: int = 0
    bytes_read_in_ranges: int = 0
    kept: int = 0
    copied_classic: int = 0
    unread_budget: int = 0
    kept_not_written: int = 0
    stopped: int = 0

    @property
    def budget_gaps(self) -> int:
        """Files the disk budget left out: a host read in part."""
        return self.unread_budget + self.kept_not_written


class RemoteContentReview:
    """One phase's in-memory review over one transport (see the module docstring)."""

    def __init__(
        self,
        *,
        review: Any,
        reader: RemoteFileReader,
        budget: Any,
        sizes: dict[str, int] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> None:
        self.review = review
        self.reader = reader
        self.budget = budget
        self._sizes = {str(path): int(size) for path, size in (sizes or {}).items() if size is not None}
        if should_stop is None:
            from adscan_internal.services.share_reader import default_stop  # noqa: PLC0415

            should_stop = default_stop
        self._should_stop = should_stop
        self.counts = RemoteReviewCounts()
        self._lock = threading.Lock()

    # -- one file

    def fetch(self, remote_path: str, save_path: str, copy_fetcher: CopyFetcher) -> str | None:
        """Review one remote file; its local path when it is on disk, ``None`` otherwise.

        Errors of the transport propagate, so the caller records the file as a
        failed fetch exactly as for a download.
        """
        from adscan_core.memory_guard import check_enclosing_stage  # noqa: PLC0415

        check_enclosing_stage()
        if self._should_stop():
            self._count("stopped")
            return None
        size = self._sizes.get(remote_path)
        relative = self._relative(save_path)
        if size is not None and self.reader.supports_ranges and self.review.remote(relative, size):
            outcome = self._review_in_ranges(remote_path, save_path, size)
            if outcome is not None:
                return save_path if outcome and self._copy_kept(remote_path, save_path, size, copy_fetcher) else None
        cap = int(self.review.stream_cap(relative, size))
        if size is not None and size > cap:
            return self._copy_classic(remote_path, save_path, size, copy_fetcher)
        reserve = size if size is not None else cap
        if not self.review.memory.acquire_blocking(reserve, should_stop=self._should_stop):
            self._count("stopped")
            return None
        try:
            try:
                data = self.reader.read_bytes(remote_path, max_bytes=cap)
            except RemoteFileTooLarge:
                return self._copy_classic(remote_path, save_path, size, copy_fetcher)
            with self._lock:
                self.counts.reviewed_in_memory += 1
                self.counts.bytes_reviewed_in_memory += len(data)
            if not self.review.review_bytes(save_path, data):
                return None
            return save_path if self._write_kept(save_path, data) else None
        finally:
            self.review.memory.release(reserve)

    def _review_in_ranges(self, remote_path: str, save_path: str, size: int) -> bool | None:
        """Review a document container read in ranges; ``None`` to read it another way."""
        remote = SeekableRemoteFile(
            size=size,
            fetch=lambda offset, length: self.reader.read_range(remote_path, offset, length),
            name=remote_path,
            should_stop=self._should_stop,
        )
        if not self.review.memory.acquire_blocking(remote.cache_bytes, should_stop=self._should_stop):
            return None
        try:
            keep = self.review.review_remote_blocking(save_path, remote)
        except (RemoteReadStopped, RemoteReadLimitReached):
            return None
        finally:
            self.review.memory.release(remote.cache_bytes)
            remote.close()
        if keep is not None:
            with self._lock:
                self.counts.read_in_ranges += 1
                self.counts.bytes_read_in_ranges += int(remote.stats.bytes_fetched)
        return keep

    # -- disk

    def _copy_kept(self, remote_path: str, save_path: str, size: int, copy_fetcher: CopyFetcher) -> bool:
        """Copy a kept file read in ranges: its findings are recorded, the copy is the evidence."""
        if not self._claim(size):
            self._count("kept_not_written")
            return False
        try:
            copy_fetcher(remote_path, save_path)
        finally:
            self._settle(size, save_path)
        self._count("kept")
        return True

    def _copy_classic(self, remote_path: str, save_path: str, size: int | None, copy_fetcher: CopyFetcher) -> str | None:
        """Copy a file the review reads from disk, within the disk budget."""
        claim = int(size or 0)
        if not self._claim(claim):
            self._count("unread_budget")
            return None
        try:
            local = copy_fetcher(remote_path, save_path)
        finally:
            self._settle(claim, save_path)
        self.review.note_copied(local)
        self._count("copied_classic")
        return local

    def _write_kept(self, save_path: str, data: bytes) -> bool:
        from adscan_internal.services.share_reader import _write_atomically  # noqa: PLC0415

        if not self._claim(len(data)):
            self._count("kept_not_written")
            return False
        error = _write_atomically(save_path, data)
        if self.budget is not None:
            self.budget.release(len(data), used=0 if error else len(data))
        if error:
            raise OSError(error)
        self._count("kept")
        return True

    def _claim(self, nbytes: int) -> bool:
        return self.budget is None or bool(self.budget.claim(nbytes))

    def _settle(self, claimed: int, path: str) -> None:
        if self.budget is None:
            return
        try:
            used = os.path.getsize(path)
        except OSError:
            used = 0
        self.budget.release(claimed, used=used)

    # -- a staged archive (WinRM batch)

    def review_archive_member(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo, save_path: str) -> str | None:
        """Review one member of a staged archive; its local path when it is on disk."""
        from adscan_core.memory_guard import check_enclosing_stage  # noqa: PLC0415

        check_enclosing_stage()
        if self._should_stop():
            self._count("stopped")
            return None
        size = int(info.file_size or 0)
        relative = self._relative(save_path)
        cap = int(self.review.stream_cap(relative, size))
        if size > cap:
            return self._extract_classic(archive, info, save_path, size)
        if not self.review.memory.acquire_blocking(size, should_stop=self._should_stop):
            self._count("stopped")
            return None
        try:
            data = archive.read(info)
            with self._lock:
                self.counts.reviewed_in_memory += 1
                self.counts.bytes_reviewed_in_memory += len(data)
            if not self.review.review_bytes(save_path, data):
                return None
            return save_path if self._write_kept(save_path, data) else None
        finally:
            self.review.memory.release(size)

    def _extract_classic(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo, save_path: str, size: int) -> str | None:
        import shutil  # noqa: PLC0415

        if not self._claim(size):
            self._count("unread_budget")
            return None
        try:
            os.makedirs(os.path.dirname(save_path) or ".", exist_ok=True)
            with archive.open(info) as source, open(save_path, "wb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
        finally:
            self._settle(size, save_path)
        self.review.note_copied(save_path)
        self._count("copied_classic")
        return save_path

    # -- helpers

    def _relative(self, save_path: str) -> str:
        return os.path.relpath(os.path.abspath(save_path), self.review.loot_dir).replace(os.sep, "/")

    def _count(self, name: str) -> None:
        with self._lock:
            setattr(self.counts, name, getattr(self.counts, name) + 1)

    def finish(self) -> Any:
        """Every finding of the phase (the classic copies are reviewed here)."""
        return self.review.finish()

    def close(self) -> None:
        self.review.close()


def build_remote_content_review(
    *,
    phase: str,
    loot_dir: str,
    reader: RemoteFileReader,
    entries: list[Any],
) -> RemoteContentReview | None:
    """The in-memory review of a WinRM or MSSQL credential phase, or ``None`` to copy first.

    ``None`` for a phase that is not a credential phase (the artifact phases read
    their files from disk) or when the operator asked to copy every file first.
    ``entries`` are the mapped files (``full_name``, ``length``).
    """
    from adscan_internal.services.share_content_retention import (  # noqa: PLC0415
        ShareContentBudget,
        resolve_download_budget_bytes,
    )
    from adscan_internal.services.share_stream_review import (  # noqa: PLC0415
        copy_first_requested,
        credential_phase_review,
    )
    from adscan_internal.services.smb_sensitive_file_policy import (  # noqa: PLC0415
        SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
        SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
    )

    if phase not in {SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS, SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS}:
        return None
    if copy_first_requested():
        return None
    # A listing that carries no size (``xp_dirtree``) records 0: such a file is
    # bounded by the in-memory limit instead, never claimed as empty.
    sizes = {
        str(getattr(entry, "full_name", "") or ""): int(getattr(entry, "length", 0) or 0)
        for entry in entries
        if getattr(entry, "full_name", None) and int(getattr(entry, "length", 0) or 0) > 0
    }
    return RemoteContentReview(
        # One file in flight per phase: the analysis runs in this process.
        review=credential_phase_review(phase, loot_dir, analysis_workers=1),
        reader=reader,
        budget=ShareContentBudget(resolve_download_budget_bytes(loot_dir)),
        sizes=sizes,
    )


__all__ = [
    "CopyFetcher",
    "RemoteContentReview",
    "RemoteFileReader",
    "RemoteFileTooLarge",
    "RemoteReviewCounts",
    "build_remote_content_review",
]
