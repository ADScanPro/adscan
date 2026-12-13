"""A remote share file as a seekable, read-only Python file object.

Parsers that seek (``zipfile`` reading an archive's central directory and then
only the members it chooses, the Office readers, ``dissect`` walking a VM disk)
need a file object. Handing them a local copy costs the whole file in transfer
and disk; handing them the file over SMB costs only the bytes they touch
(measured: 1.3 MB instead of 674 MB for 60 heavy ``.docx`` files, section 2.2 of
``docs/superpowers/specs/2026-12-10-share-transport-selector-measurements.md``).

:class:`SeekableRemoteFile` turns a ranged-read callable into that file object:

* **Bounded memory.** Reads go through a cache of aligned blocks (64 KiB, at
  most ``max_blocks``, least recently used first out). A read larger than half
  the cache is served without caching it, so a parser that asks for a large
  span never grows the cache past its bound. :attr:`cache_bytes` is what the
  object may hold; the opener claims it from the review's memory gate.
* **Few round trips.** Consecutive missing blocks are fetched in one call, and
  a sequential reader (a member being decompressed) gets a read-ahead window
  that doubles up to ``readahead_max_bytes``. A scattered reader (a sector
  table) pays one block per miss, never a whole window.
* **Bounded transfer.** ``max_fetch_bytes`` caps the bytes one file may move;
  past it :class:`RemoteReadLimitReached` is raised, and the caller declares the
  file read in part.
* **Stop.** ``should_stop`` is asked before every fetch; a stop raises
  :class:`RemoteReadStopped` and nothing more is sent.
* **Pace.** ``before_fetch(nbytes)`` is called before every fetch, for a
  transport that does not charge the share-read bandwidth itself.

Two openers, one per transport:

* :func:`open_remote_file` (async): over a connection the share reader already
  leased for this file (:class:`~adscan_internal.services.share_reader.HostConnections`),
  so the host keeps one connection per file in flight and never two operations
  at once on it. The reads go through :func:`~adscan_internal.services.share_reader.read_at`,
  which charges the ``smb.share_read`` bandwidth and applies the per-READ
  timeout. The parser must run on a worker thread (``asyncio.to_thread``): each
  fetch is scheduled on the reader's event loop and waited for.
* :meth:`SMBPersistentRangedReader.seekable_file
  <adscan_internal.services.smb_byte_reader_service.SMBPersistentRangedReader.seekable_file>`
  (sync): over the one connection that reader holds for one file, for callers
  outside a share review (the VM disk review).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import io
import threading
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable

#: Bytes of one cached block. The same alignment as the share reader's ranged reads.
REMOTE_BLOCK_SIZE = 64 * 1024
#: Blocks one remote file keeps cached: 4 MiB.
REMOTE_CACHE_BLOCKS = 64
#: Largest read-ahead window of a sequential reader (one multi-credit READ).
REMOTE_READAHEAD_MAX_BYTES = 1024 * 1024
#: Largest single fetch of a span served without caching.
_DIRECT_FETCH_BYTES = 1024 * 1024


class RemoteReadStopped(Exception):
    """The operator stopped the step while a remote file was being read."""


class RemoteReadLimitReached(Exception):
    """The file needed more bytes than its transfer cap allows."""


@dataclass
class RemoteReadStats:
    """What one remote file moved."""

    fetches: int = 0
    bytes_fetched: int = 0
    cache_hits: int = 0


class SeekableRemoteFile(io.RawIOBase):
    """A read-only, seekable file object over ``fetch(offset, length) -> bytes``.

    See the module docstring for the bounds. ``fetch`` returns up to ``length``
    bytes at ``offset`` (fewer only at the end of the file). Not thread-safe: one
    parser reads one file object.
    """

    def __init__(
        self,
        *,
        size: int,
        fetch: Callable[[int, int], bytes],
        name: str = "",
        block_size: int = REMOTE_BLOCK_SIZE,
        max_blocks: int = REMOTE_CACHE_BLOCKS,
        readahead_max_bytes: int = REMOTE_READAHEAD_MAX_BYTES,
        max_fetch_bytes: int | None = None,
        should_stop: Callable[[], bool] | None = None,
        before_fetch: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__()
        self.size = max(0, int(size))
        self.name = name
        self._fetch = fetch
        self._block = max(4096, int(block_size))
        self._max_blocks = max(2, int(max_blocks))
        self._readahead_max = max(1, min(int(readahead_max_bytes) // self._block, self._max_blocks // 2))
        self._max_fetch_bytes = max_fetch_bytes if max_fetch_bytes and max_fetch_bytes > 0 else None
        self._should_stop = should_stop
        self._before_fetch = before_fetch
        self._blocks: OrderedDict[int, bytes] = OrderedDict()
        self._pos = 0
        self._last_block = -2
        self._window = 1
        self.stats = RemoteReadStats()

    # -- the file object protocol

    @property
    def cache_bytes(self) -> int:
        """The most this object holds in memory (its block cache)."""
        return self._max_blocks * self._block

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            position = int(offset)
        elif whence == io.SEEK_CUR:
            position = self._pos + int(offset)
        elif whence == io.SEEK_END:
            position = self.size + int(offset)
        else:
            raise ValueError(f"invalid whence: {whence}")
        if position < 0:
            raise ValueError("negative seek position")
        self._pos = position
        return position

    def read(self, size: int | None = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        remaining = max(0, self.size - self._pos)
        want = remaining if size is None or size < 0 else min(int(size), remaining)
        if want <= 0:
            return b""
        data = self._read_span(self._pos, want)
        self._pos += len(data)
        return data

    def readall(self) -> bytes:
        return self.read(-1)

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        data = self.read(len(view))
        view[: len(data)] = data
        return len(data)

    def close(self) -> None:
        self._blocks.clear()
        super().close()

    # -- reads

    def _check_stop(self) -> None:
        if self._should_stop is not None and self._should_stop():
            raise RemoteReadStopped(self.name)

    def _raw_fetch(self, offset: int, length: int) -> bytes:
        self._check_stop()
        if self._max_fetch_bytes is not None and self.stats.bytes_fetched + length > self._max_fetch_bytes:
            raise RemoteReadLimitReached(self.name)
        if self._before_fetch is not None:
            self._before_fetch(length)
        data = self._fetch(offset, length)
        self.stats.fetches += 1
        self.stats.bytes_fetched += len(data)
        return data

    def _read_span(self, offset: int, length: int) -> bytes:
        end = offset + length
        first = offset // self._block
        last = (end - 1) // self._block
        if last - first + 1 > self._max_blocks // 2:
            return self._read_uncached(offset, end)
        parts: list[bytes] = []
        index = first
        while index <= last:
            block = self._blocks.get(index)
            if block is not None:
                self._blocks.move_to_end(index)
                self.stats.cache_hits += 1
            else:
                block = self._fill_from(index, last)
            start = index * self._block
            parts.append(block[max(0, offset - start) : max(0, end - start)])
            if len(block) < self._block:
                break
            index += 1
        self._last_block = last
        return b"".join(parts)

    def _fill_from(self, index: int, last_needed: int) -> bytes:
        """Fetch the missing run starting at ``index`` (plus read-ahead) and cache it."""
        sequential = index == self._last_block + 1
        self._window = min(self._window * 2, self._readahead_max) if sequential else 1
        count = max(last_needed - index + 1, self._window)
        count = min(count, self._readahead_max, self._max_blocks // 2)
        total_blocks = (self.size + self._block - 1) // self._block
        count = max(1, min(count, total_blocks - index))
        # Stop the run at the first block already cached.
        for step in range(1, count):
            if index + step in self._blocks:
                count = step
                break
        offset = index * self._block
        length = min(count * self._block, self.size - offset)
        data = self._raw_fetch(offset, length)
        for step in range(count):
            chunk = data[step * self._block : (step + 1) * self._block]
            if not chunk:
                break
            self._blocks[index + step] = chunk
            self._blocks.move_to_end(index + step)
        while len(self._blocks) > self._max_blocks:
            self._blocks.popitem(last=False)
        return data[: self._block]

    def _read_uncached(self, offset: int, end: int) -> bytes:
        """A span larger than half the cache: fetched in large calls, not cached."""
        parts: list[bytes] = []
        position = offset
        while position < end:
            want = min(_DIRECT_FETCH_BYTES, end - position)
            data = self._raw_fetch(position, want)
            if not data:
                break
            parts.append(data)
            position += len(data)
            if len(data) < want:
                break
        self._last_block = (max(position, offset + 1) - 1) // self._block
        return b"".join(parts)


def loop_fetcher(
    opened: Any,
    loop: asyncio.AbstractEventLoop,
    *,
    pacer: Any = None,
    timeout_s: float,
) -> Callable[[int, int], bytes]:
    """A sync ``fetch`` for a worker thread, served by ``read_at`` on ``loop``.

    Must be built on ``loop``'s own thread (it records that thread): a fetch
    called there would wait on itself, so it refuses instead.
    """
    from adscan_internal.services.share_reader import STREAM_BLOCK_SIZE, read_at  # noqa: PLC0415

    loop_thread = threading.get_ident()

    def _fetch(offset: int, length: int) -> bytes:
        if threading.get_ident() == loop_thread:
            raise RuntimeError("a remote file is read from a worker thread, never on its event loop")
        if loop.is_closed():
            raise RemoteReadStopped("the share read ended")
        future = asyncio.run_coroutine_threadsafe(
            read_at(
                opened,
                offset,
                length,
                pacer=pacer,
                timeout_s=timeout_s,
                request_size=STREAM_BLOCK_SIZE,
            ),
            loop,
        )
        # Each READ inside ``read_at`` is bounded by ``timeout_s``; the wait for the
        # whole call is bounded the same way, so a loop that dies never hangs us.
        reads = max(1, -(-max(0, int(length)) // STREAM_BLOCK_SIZE))
        try:
            return future.result(timeout=float(timeout_s) * (reads + 1))
        except concurrent.futures.TimeoutError:
            future.cancel()
            raise TimeoutError(f"remote read of {length} bytes at {offset} timed out") from None

    return _fetch


@asynccontextmanager
async def open_remote_file(
    trees: Any,
    host: str,
    share: str,
    relpath: str,
    *,
    pacer: Any = None,
    timeout_s: float,
    memory: Any = None,
    should_stop: Callable[[], bool] | None = None,
    max_fetch_bytes: int | None = None,
    max_blocks: int = REMOTE_CACHE_BLOCKS,
) -> AsyncIterator[SeekableRemoteFile | None]:
    """Open one share file as a :class:`SeekableRemoteFile` on a leased connection.

    The cache is claimed from ``memory`` (a :class:`~adscan_internal.services.
    share_stream_review.MemoryGate`) before the file is opened and released when
    the block ends. Yields ``None`` when the operator stopped the step while
    waiting for the memory. Open errors propagate (the caller classifies them).
    """
    from adscan_internal.services.share_reader import (  # noqa: PLC0415
        close_share_file,
        open_share_file,
    )

    cache_bytes = max(2, int(max_blocks)) * REMOTE_BLOCK_SIZE
    claimed = 0
    if memory is not None:
        if not await memory.acquire(cache_bytes, should_stop=should_stop):
            yield None
            return
        claimed = cache_bytes
    opened = None
    remote: SeekableRemoteFile | None = None
    try:
        opened = await open_share_file(trees, host, share, relpath, pacer=pacer, timeout_s=timeout_s)
        remote = SeekableRemoteFile(
            size=opened.size,
            fetch=loop_fetcher(opened, asyncio.get_running_loop(), pacer=pacer, timeout_s=timeout_s),
            name=relpath,
            max_blocks=max_blocks,
            max_fetch_bytes=max_fetch_bytes,
            should_stop=should_stop,
        )
        yield remote
    finally:
        if remote is not None:
            remote.close()
        await close_share_file(opened)
        if memory is not None and claimed:
            memory.release(claimed)


__all__ = [
    "REMOTE_BLOCK_SIZE",
    "REMOTE_CACHE_BLOCKS",
    "REMOTE_READAHEAD_MAX_BYTES",
    "RemoteReadLimitReached",
    "RemoteReadStats",
    "RemoteReadStopped",
    "SeekableRemoteFile",
    "loop_fetcher",
    "open_remote_file",
]
