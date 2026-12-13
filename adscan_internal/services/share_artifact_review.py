"""The heavy artifact phase reads ZIP archives in ranges instead of copying them.

The copy-first path copied every archive into the loot tree and then processed it
(``SpideringService.process_found_file``), so an archive was moved whole and held
on disk even when the members a review reads were a small part of it.

:class:`ShareArtifactRangedReview` is the ``ContentReview`` of that phase
(``services/share_reader``). An archive is opened as a seekable remote file on the
connection the reader leased for it (``share_remote_file.open_remote_file``: its
block cache claimed from :attr:`memory`, the reads paced and stoppable) and
handed to the thread that started the read (:class:`~adscan_internal.services.
share_foreground.ForegroundPump`), where the same processing as before reads its
central directory and the members it needs. The archive is then copied whole only
when its outcome is evidence or a file the operator opens
(:func:`~adscan_internal.services.share_content_retention.split_artifact_records`),
so the disk holds evidence only and the phase's disk budget still bounds it.

Every other artifact (a memory dump) is copied as before and processed after the
read; an archive the processing cannot read that way (``process`` returns
``None``, or the read passed its byte limit) is copied and processed the same way.
"""

from __future__ import annotations

import asyncio
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from adscan_internal.services.share_content_retention import split_artifact_records
from adscan_internal.services.share_foreground import ForegroundPump
from adscan_internal.services.share_remote_file import (
    REMOTE_BLOCK_SIZE,
    REMOTE_CACHE_BLOCKS,
)
from adscan_internal.services.share_stream_review import MemoryGate

#: Archives read in ranges by the heavy phase.
RANGED_ARCHIVE_SUFFIXES = (".zip",)
#: Remote archives open at once across the phase: each holds its block cache.
DEFAULT_OPEN_ARCHIVES = 8

#: What ``process`` returns when the phase's analysis stopped before this archive
#: (past the memory line): nothing read, nothing kept, declared by the caller.
NOT_ANALYSED = False

#: An archive at or below this size is copied whole and processed the classic way.
#: Ranged reads pay one round trip per block, so a small archive costs more over a
#: slow link read in ranges than copied in one stream (measured on the share
#: transport bench: 624 archives of about 14 KB took 99 s ranged against 57 s
#: copied at 20 ms of latency). Above it, the bytes not read are the saving.
DEFAULT_MIN_RANGED_BYTES = 8 * 1024 * 1024


@dataclass
class ArtifactRangedStats:
    """What the ranged archive review read and kept."""

    archives_read_in_ranges: int = 0
    archives_kept: int = 0
    archives_not_analysed: int = 0
    bytes_read_in_ranges: int = 0
    archive_bytes: int = 0
    paths: list[str] = field(default_factory=list)


class ShareArtifactRangedReview:
    """The ``ContentReview`` of the heavy artifact phase (see the module docstring).

    ``process(destination, remote)`` runs on the pump's thread and returns the
    archive's ``ArtifactProcessingRecord``, ``None`` (copy and process it the
    classic way) or :data:`NOT_ANALYSED`.
    """

    #: Nothing is reviewed whole in memory: archives are ranged, the rest copied.
    max_stream_bytes = 0

    def __init__(
        self,
        *,
        process: Callable[[str, Any], Any],
        pump: ForegroundPump,
        suffixes: tuple[str, ...] = RANGED_ARCHIVE_SUFFIXES,
        open_archives: int = DEFAULT_OPEN_ARCHIVES,
        keep_copies: bool = True,
        min_ranged_bytes: int = DEFAULT_MIN_RANGED_BYTES,
    ) -> None:
        self.pump = pump
        #: ``False`` when the retention policy keeps no copy: nothing is copied after.
        self.keep_copies = bool(keep_copies)
        #: Archives whose listed size is at or below this are copied, not ranged.
        self.min_ranged_bytes = max(0, int(min_ranged_bytes))
        self._process = process
        self._suffixes = tuple(suffix.casefold() for suffix in suffixes)
        self.memory = MemoryGate(
            max(1, int(open_archives)) * REMOTE_CACHE_BLOCKS * REMOTE_BLOCK_SIZE
        )
        self.records: list[Any] = []
        self.stats = ArtifactRangedStats()
        self._processed: set[str] = set()
        self._lock = threading.Lock()

    # -- ContentReview

    def stream(self, relpath: str, size: int | None) -> bool:
        del relpath, size
        return False

    def remote(self, relpath: str, size: int | None) -> bool:
        if not str(relpath or "").casefold().endswith(self._suffixes):
            return False
        if self.min_ranged_bytes and (
            size is None or int(size) <= self.min_ranged_bytes
        ):
            return False
        return True

    def note_copied(self, destination: str) -> None:
        del destination

    async def review(
        self, destination: str, data: bytes
    ) -> bool:  # pragma: no cover - never streamed
        del destination, data
        return True

    async def review_remote(self, destination: str, remote: Any) -> bool | None:
        """Process the archive on the pump's thread; whether it is copied whole after.

        Without a running pump (a caller that drives the read itself) it runs on a
        worker thread: never on the reader's loop, where its fetches would wait on
        themselves.
        """
        if not self.pump.active:
            return await asyncio.to_thread(self._process_one, destination, remote)
        future = self.pump.submit(lambda: self._process_one(destination, remote))
        try:
            return await asyncio.wrap_future(future)
        except asyncio.CancelledError:
            future.cancel()
            raise

    # -- on the pump's thread

    def _process_one(self, destination: str, remote: Any) -> bool | None:
        record = self._process(destination, remote)
        if record is None:
            return None
        fetched = int(getattr(getattr(remote, "stats", None), "bytes_fetched", 0) or 0)
        with self._lock:
            if record is NOT_ANALYSED:
                self.stats.archives_not_analysed += 1
                return False
            self.records.append(record)
            self._processed.add(os.path.abspath(destination))
            self.stats.archives_read_in_ranges += 1
            self.stats.bytes_read_in_ranges += fetched
            self.stats.archive_bytes += int(getattr(remote, "size", 0) or 0)
            evidence, review = split_artifact_records([record])
            keep = bool(evidence or review) and self.keep_copies
            if keep:
                self.stats.archives_kept += 1
        return keep

    # -- after the read

    def processed(self, path: str) -> bool:
        """Whether a file in the loot tree was already processed from its share."""
        return os.path.abspath(path) in self._processed


__all__ = [
    "ArtifactRangedStats",
    "DEFAULT_MIN_RANGED_BYTES",
    "DEFAULT_OPEN_ARCHIVES",
    "NOT_ANALYSED",
    "RANGED_ARCHIVE_SUFFIXES",
    "ShareArtifactRangedReview",
]
