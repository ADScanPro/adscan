"""One aiosmb share reader for every consumer of share content (SSOT).

Every place ADscan reads files from SMB shares (the share tree mapping, the
loot copy the credential and artifact reviews work on, the in-memory reads of
the AI review) goes through this module. It replaced the ``rclone`` child
process in 15.1.x: rclone signed in outside the lockout guard and the scope
seams, was the slowest transport in every measured cell with latency
(``docs/superpowers/specs/2026-12-10-share-transport-selector-measurements.md``)
and was one more embedded binary.

What it guarantees, and where each guarantee comes from:

* **Authentication** goes through ``smb_transport`` (``smb_machine_with_fallback``):
  posture-aware Kerberos/NTLM, the ccache SSOT, the clock seam and the lockout
  guard all apply. A sweep pre-mints ONE ticket (``resolve_sweep_credential``)
  before any host is contacted, so a bad secret reaches the wire once, never
  once per host; a failed pre-mint aborts the read.
* **Scope**: each host is asked about (``host_contact_gate``) right before it is
  connected to, through the shared fan-out pool's ``before_item``.
* **Stop**: hosts are fanned out by ``run_stoppable_fanout``; queued hosts are
  never contacted after a stop, in-flight hosts get the pool's grace, and every
  file loop asks ``scan_control().should_stop()`` between files.
* **Concurrency**: one connection per file in flight, never two operations at
  once on one ``SMBConnection`` (the aiosmb single-connection rule). The
  listing of a host runs on its own connection.
* **Memory**: listings stream entry by entry (``list_r``), files stream in
  64 KiB blocks, the work queue between the listing and the readers is bounded,
  and ranged reads cache a bounded number of blocks.
* **Disk**: a copy claims each file's size from the phase's
  ``ShareContentBudget`` before reading it; a file that does not fit is not
  read and its share is reported as cut by the budget (the equivalent of the
  old ``rclone --max-transfer --cutoff-mode cautious``).
* **Pace**: the ``smb.share_read`` pacing consumer bounds hosts read at once,
  files in flight per host, total bandwidth (one token bucket charged before
  each READ), file opens per second, the pause between two files on one host
  and the per-READ timeout.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
from contextlib import AsyncExitStack, aclosing
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable, Protocol, Sequence, runtime_checkable

from adscan_core.scan_control import scan_control

#: Bytes asked for in one SMB2 READ. Small enough that a pause or a stop lands
#: quickly and the bandwidth bucket is charged in fine steps; large enough that
#: a 20 ms link is not dominated by round trips for the file sizes reviewed.
BLOCK_SIZE = 64 * 1024

#: Block of a whole-file stream (``iter_file_blocks``). One READ of up to
#: 1 MiB is multi-credit and answered in one reply (``MaxReadSize`` is at least
#: 1 MiB on Windows; aiosmb caps it to the negotiated size), so a 25 MB file is
#: 25 round trips instead of 384. Only one block is held at a time.
STREAM_BLOCK_SIZE = 1024 * 1024

#: Depth bound of a recursive listing. rclone listed the whole tree with no
#: limit; 64 levels is deeper than any real share and only bounds a cycle.
LISTING_MAX_DEPTH = 64
#: Most directories one share listing reads at once (each on its own connection).
LISTING_WALKERS = 8
#: Files up to this size (the listing's size) are read in ONE round trip:
#: CREATE + READ + CLOSE compounded. 1 MiB keeps one READ within a single
#: reply on every server (``MaxReadSize`` is at least 1 MiB on Windows).
COMPOUND_READ_MAX = 1024 * 1024
#: FILE_ATTRIBUTE_DIRECTORY (MS-FSCC 2.6).
_FILE_ATTRIBUTE_DIRECTORY = 0x10

#: Pacing consumer that bounds every share read.
PACING_CONSUMER_ID = "smb.share_read"

_DEFAULT_HOSTS = 4
_DEFAULT_FILES_IN_FLIGHT = 16
_DEFAULT_READ_TIMEOUT_S = 60.0

# NTSTATUS names that mean "this principal may not read here", as opposed to a
# transport or server failure.
_ACCESS_DENIED_MARKERS = (
    "access_denied",
    "accessdenied",
    "0xc0000022",
    "bad_network_name",
    "0xc00000cc",
    "network_access_denied",
    "0xc00000ca",
    "sharing_violation",
    "0xc0000043",
)


# ---------------------------------------------------------------------------
# Pace
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SharePace:
    """How hard one share read may work the network (``smb.share_read``)."""

    hosts: int = _DEFAULT_HOSTS
    files_in_flight_per_host: int = _DEFAULT_FILES_IN_FLIGHT
    bandwidth_bytes_per_s: float | None = None
    opens_per_second: float | None = None
    pause_between_files_s: float = 0.0
    read_timeout_s: float = _DEFAULT_READ_TIMEOUT_S


def _positive_int(value: Any, fallback: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return fallback
    return parsed if parsed > 0 else fallback


def _positive_float(value: Any) -> float | None:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def resolve_share_pace() -> SharePace:
    """Read the active scan pacing for share reads.

    Never raises: a pacing registry that cannot be read leaves the component
    defaults, which are the ``normal`` level.
    """
    try:
        from adscan_core.scan_pacing import active_pacing, component_pacing  # noqa: PLC0415

        pacing = component_pacing(active_pacing(), PACING_CONSUMER_ID)
    except Exception:  # noqa: BLE001 -- pacing is advisory, defaults are safe
        return SharePace()
    bandwidth_mibps = _positive_float(pacing["bandwidth_mibps"])
    return SharePace(
        hosts=_positive_int(pacing["hosts"], _DEFAULT_HOSTS),
        files_in_flight_per_host=_positive_int(
            pacing["files_in_flight_per_host"], _DEFAULT_FILES_IN_FLIGHT
        ),
        bandwidth_bytes_per_s=(
            bandwidth_mibps * 1024 * 1024 if bandwidth_mibps is not None else None
        ),
        opens_per_second=_positive_float(pacing["opens_per_second"]),
        pause_between_files_s=max(0.0, float(pacing["pause_between_files_ms"] or 0)) / 1000.0,
        read_timeout_s=_positive_float(pacing["read_timeout_s"]) or _DEFAULT_READ_TIMEOUT_S,
    )


class TokenBucket:
    """A rate limit shared by every connection of one read, on any event loop.

    Thread-safe (a ``threading.Lock``, never an asyncio primitive: a read may run
    on a worker thread's loop and the bucket outlives none of them, but it must
    not bind to one). Time is ``time.monotonic``: ADscan steps the wall clock to
    the domain controller's mid-scan. The bucket holds at most one second of
    tokens, so a pause is never followed by an unpaced burst.
    """

    def __init__(self, rate_per_s: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        if rate_per_s <= 0:
            raise ValueError("a token bucket needs a positive rate")
        self.rate = float(rate_per_s)
        self.capacity = float(rate_per_s)
        self._tokens = self.capacity
        self._clock = clock
        self._updated = clock()
        self._lock = threading.Lock()

    def _reserve(self, amount: float) -> float:
        """Take ``amount`` tokens (possibly into debt); return the seconds to wait."""
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._updated)
            self._updated = now
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            self._tokens -= amount
            if self._tokens >= 0:
                return 0.0
            return -self._tokens / self.rate

    async def acquire(self, amount: float = 1.0) -> float:
        """Wait until ``amount`` tokens are available; returns the seconds waited."""
        wait = self._reserve(max(0.0, float(amount)))
        if wait > 0:
            await asyncio.sleep(wait)
        return wait

    def acquire_blocking(self, amount: float = 1.0) -> float:
        """The same as :meth:`acquire` for a caller on a plain thread (never a loop)."""
        wait = self._reserve(max(0.0, float(amount)))
        if wait > 0:
            time.sleep(wait)
        return wait


def _active_strain_runtime() -> Any:
    try:
        from adscan_core.scan_pacing.pacing_runtime import active_runtime  # noqa: PLC0415

        return active_runtime()
    except Exception:  # noqa: BLE001 -- no runtime: reads are paced by the pace alone
        return None


class ReadPacer:
    """The bandwidth and open-rate limits of one share read, shared by its hosts."""

    def __init__(self, pace: SharePace, *, strain: Any = None) -> None:
        self.pace = pace
        self._bandwidth = (
            TokenBucket(pace.bandwidth_bytes_per_s) if pace.bandwidth_bytes_per_s else None
        )
        self._opens = TokenBucket(pace.opens_per_second) if pace.opens_per_second else None
        # The scan's strain safeguard (``PacingRuntime``): slows down a host that
        # shows distress (timeouts, resets, "insufficient resources"), keeps it to
        # one operation at a time, and pauses one that stops answering.
        self.strain = strain if strain is not None else _active_strain_runtime()

    async def before_host_op(self, host: str) -> bool:
        """Wait as the strain safeguard asks before one operation on ``host``.

        False when the safeguard paused the host: nothing more is sent to it.
        """
        if self.strain is None:
            return True
        try:
            return bool(await self.strain.before_op(host))
        except Exception:  # noqa: BLE001 -- pacing never breaks a read
            return True

    def record(self, host: str, error: Any = None, latency_s: float | None = None) -> None:
        """Feed one operation's result (``None`` = it worked) to the safeguard."""
        if self.strain is None:
            return
        try:
            if error is None:
                from adscan_core.scan_pacing.pacing_runtime import Outcome  # noqa: PLC0415

                self.strain.record(host, Outcome.OK, latency_s)
            else:
                exc = error if isinstance(error, BaseException) else Exception(str(error))
                self.strain.record_exception(host, exc, latency_s)
        except Exception:  # noqa: BLE001
            return

    def host_limit(self, host: str, limit: int) -> int:
        """Operations ``host`` may take at once (1 while the safeguard sees it strained)."""
        if self.strain is None:
            return max(1, int(limit))
        try:
            return max(1, int(self.strain.per_host_limit(host, limit)))
        except Exception:  # noqa: BLE001
            return max(1, int(limit))

    async def before_open(self) -> None:
        """Charge one file open (CREATE, READ, CLOSE) against the open rate."""
        if self._opens is not None:
            await self._opens.acquire(1.0)

    async def before_read(self, nbytes: int) -> None:
        """Charge one READ of ``nbytes`` against the bandwidth, before it is sent."""
        if self._bandwidth is not None and nbytes > 0:
            await self._bandwidth.acquire(float(nbytes))

    def before_read_blocking(self, nbytes: int) -> None:
        """:meth:`before_read` for a reader that runs on a plain thread."""
        if self._bandwidth is not None and nbytes > 0:
            self._bandwidth.acquire_blocking(float(nbytes))

    async def between_files(self) -> None:
        """Pause between two files on the same host, when the pace asks for one."""
        if self.pace.pause_between_files_s > 0:
            await asyncio.sleep(self.pace.pause_between_files_s)


# ---------------------------------------------------------------------------
# Errors and listing entries
# ---------------------------------------------------------------------------


def error_is_access_denied(error: Any) -> bool:
    """Whether an aiosmb error means the principal may not read there."""
    text = f"{type(error).__name__} {error}".lower().replace(" ", "_")
    return any(marker in text for marker in _ACCESS_DENIED_MARKERS)


def describe_error(error: Any) -> str:
    """One short, secret-free description of an aiosmb error."""
    if error is None:
        return ""
    text = str(error).strip()
    name = type(error).__name__
    if not text:
        return name
    return f"{name}: {text[:200]}"


def _epoch(value: Any) -> int | None:
    if isinstance(value, datetime):
        try:
            return int(value.timestamp())
        except (OverflowError, OSError, ValueError):
            return None
    return None


@dataclass(frozen=True)
class ShareEntry:
    """One file of a share listing, relative to the share root (``/`` separated)."""

    relpath: str
    size: int
    ctime_epoch: int | None = None
    mtime_epoch: int | None = None
    atime_epoch: int | None = None


@dataclass(frozen=True)
class ShareListingError:
    """A part of a share the listing could not read (one directory or the root)."""

    relpath: str
    error: str
    access_denied: bool
    at_root: bool


def unc_path(host: str, share: str, relpath: str = "") -> str:
    """The UNC path of ``relpath`` (``/`` or ``\\`` separated) under a share."""
    base = f"\\\\{str(host).strip()}\\{str(share).strip().strip(chr(92) + '/')}"
    rel = str(relpath or "").replace("/", "\\").strip("\\")
    return f"{base}\\{rel}" if rel else base


async def _anext_within(iterator: Any, timeout: float) -> Any:
    """Next item of an async iterator, bounded by ``timeout`` seconds."""
    return await asyncio.wait_for(iterator.__anext__(), timeout=timeout)


def listing_walkers(pace: "SharePace | None") -> int:
    """How many directories one share's listing reads at once, each on its own connection.

    Never more than the pace lets one host read files at once, so a Fragile
    pace (one file per host) also lists one directory at a time.
    """
    files = int(getattr(pace, "files_in_flight_per_host", 1) or 1) if pace is not None else 1
    return max(1, min(LISTING_WALKERS, files))


async def iter_share_entries(
    source: Any,
    host: str,
    share: str,
    *,
    walkers: int = 1,
    max_depth: int = LISTING_MAX_DEPTH,
    exclude_dir: Callable[[str], bool] | None = None,
    step_timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
    pacer: "ReadPacer | None" = None,
    record_latency: bool = True,
) -> AsyncIterator[ShareEntry | ShareListingError]:
    """List every file of one share, one entry at a time.

    ``source`` is one aiosmb connection (one directory at a time, depth first)
    or a :class:`HostConnections` pool, which lists up to ``walkers``
    directories at once, each on its own leased connection: a directory costs
    several round trips, so over a slow link a serial walk is what makes a
    large share slow, never the bytes. Entries arrive in no fixed order.

    Nothing is held: each entry is yielded as aiosmb returns it. A directory the
    principal cannot read yields one :class:`ShareListingError` and the walk
    goes on with the rest of the tree. A root that cannot be opened yields one
    error with ``at_root`` and ends the walk. A listing step that does not
    answer within ``step_timeout_s`` ends the walk with an error, keeping what
    was listed.

    ``exclude_dir(relpath)`` prunes a directory before it is entered.

    ``record_latency=False`` reports each step's outcome to the strain
    safeguard without its round-trip time: a listing that runs beside a bulk
    copy to the same host measures the scan's own transfer queued on the link,
    not the server, and the latency-drift rule would slow a healthy host
    (measured: a 25 MB copy at 20 ms pushed listing round trips past the
    0.25 s drift margin and the walk was paced for 35 s). Overload, timeout and
    reset signals still count.
    """
    if isinstance(source, HostConnections):
        async for item in _walk_pool(
            source,
            host,
            share,
            walkers=max(1, int(walkers)),
            max_depth=max_depth,
            exclude_dir=exclude_dir,
            step_timeout_s=step_timeout_s,
            pacer=pacer,
            record_latency=record_latency,
        ):
            yield item
        return
    async for item in _walk_one_connection(
        source,
        host,
        share,
        max_depth=max_depth,
        exclude_dir=exclude_dir,
        step_timeout_s=step_timeout_s,
    ):
        yield item


async def _walk_one_connection(
    connection: Any,
    host: str,
    share: str,
    *,
    max_depth: int,
    exclude_dir: Callable[[str], bool] | None,
    step_timeout_s: float,
) -> AsyncIterator[ShareEntry | ShareListingError]:
    """Depth-first walk of one share on one connection (aiosmb ``list_r``)."""
    from aiosmb.commons.interfaces.directory import SMBDirectory  # noqa: PLC0415

    root = SMBDirectory.from_uncpath(unc_path(host, share))

    async def _filter(kind: str, obj: Any) -> bool:
        if kind != "dir" or exclude_dir is None:
            return True
        rel = str(getattr(obj, "fullpath", "") or "").replace("\\", "/").strip("/")
        return not exclude_dir(rel)

    listing = root.list_r(connection, depth=max(1, int(max_depth)), filter_cb=_filter)
    first = True
    try:
        while True:
            try:
                obj, otype, err = await _anext_within(listing, step_timeout_s)
            except StopAsyncIteration:
                return
            except asyncio.TimeoutError:
                yield ShareListingError(
                    relpath="",
                    error=f"listing step exceeded {step_timeout_s:.0f}s",
                    access_denied=False,
                    at_root=first,
                )
                return
            if err is not None:
                rel = str(getattr(obj, "fullpath", "") or "").replace("\\", "/").strip("/")
                yield ShareListingError(
                    relpath=rel,
                    error=describe_error(err),
                    access_denied=error_is_access_denied(err),
                    at_root=first and obj is None,
                )
                if first and obj is None:
                    return
                continue
            first = False
            if otype != "file":
                continue
            rel = str(getattr(obj, "fullpath", "") or "").replace("\\", "/").strip("/")
            if not rel:
                continue
            yield ShareEntry(
                relpath=rel,
                size=max(0, int(getattr(obj, "size", 0) or 0)),
                ctime_epoch=_epoch(getattr(obj, "creation_time", None)),
                mtime_epoch=_epoch(getattr(obj, "last_write_time", None)),
                atime_epoch=_epoch(getattr(obj, "last_access_time", None)),
            )
    finally:
        aclose = getattr(listing, "aclose", None)
        if aclose is not None:
            try:
                await aclose()
            except Exception:  # noqa: BLE001 -- closing a dead listing
                pass


def _entry_from(obj: Any, rel: str) -> ShareEntry:
    return ShareEntry(
        relpath=rel,
        size=max(0, int(getattr(obj, "size", 0) or 0)),
        ctime_epoch=_epoch(getattr(obj, "creation_time", None)),
        mtime_epoch=_epoch(getattr(obj, "last_write_time", None)),
        atime_epoch=_epoch(getattr(obj, "last_access_time", None)),
    )


async def _walk_pool(
    connections: "HostConnections",
    host: str,
    share: str,
    *,
    walkers: int,
    max_depth: int,
    exclude_dir: Callable[[str], bool] | None,
    step_timeout_s: float,
    pacer: "ReadPacer | None" = None,
    record_latency: bool = True,
) -> AsyncIterator[ShareEntry | ShareListingError]:
    """List one share reading up to ``walkers`` directories at once.

    Each walker leases its own connection and reads ONE directory at a time on
    it (one operation in flight per connection). Directories still to read are
    kept as paths, depth first, so what is held grows with the tree's width,
    never with its file count; entries leave through a bounded queue, so a slow
    consumer holds the walkers back instead of growing memory.
    """
    from aiosmb.commons.interfaces.directory import SMBDirectory  # noqa: PLC0415

    # Built inside the coroutine that uses them: none outlives this loop.
    pending: list[tuple[str, int]] = [("", 1)]
    state = {"active": 0, "done": False, "root_listed": False, "opened": 0}
    changed = asyncio.Condition()
    out: asyncio.Queue = asyncio.Queue(maxsize=256)
    finished = object()
    open_errors: list[BaseException] = []

    async def _list_directory(trees: Any, rel: str, depth: int) -> bool:
        """Read one directory; False when the whole walk must end."""
        directory = SMBDirectory.from_uncpath(unc_path(host, share, rel))
        try:
            directory.tree_id = await asyncio.wait_for(
                trees.tree_id(directory.get_share_path()), timeout=step_timeout_s
            )
        except asyncio.TimeoutError:
            await out.put(
                _error(rel, f"listing step timed out after {step_timeout_s:.0f}s")
            )
            return False
        except Exception as exc:  # noqa: BLE001 -- the share itself could not be opened
            await out.put(
                _error(rel, describe_error(exc), denied=error_is_access_denied(exc))
            )
            return bool(rel)
        compound = await _list_directory_compound(trees.connection, directory, rel, depth)
        if compound is not None:
            return compound
        listing = directory.list_gen(trees.connection)
        try:
            while True:
                try:
                    obj, otype, err = await _anext_within(listing, step_timeout_s)
                except StopAsyncIteration:
                    break
                except asyncio.TimeoutError:
                    await out.put(
                        _error(rel, f"listing step timed out after {step_timeout_s:.0f}s")
                    )
                    return False
                if err is not None:
                    await out.put(
                        _error(rel, describe_error(err), denied=error_is_access_denied(err))
                    )
                    return bool(rel)
                child = str(getattr(obj, "fullpath", "") or "").replace("\\", "/").strip("/")
                if not child:
                    continue
                if otype == "dir":
                    if depth >= max_depth or (exclude_dir is not None and exclude_dir(child)):
                        continue
                    async with changed:
                        pending.append((child, depth + 1))
                        changed.notify()
                elif otype == "file":
                    await out.put(_entry_from(obj, child))
        finally:
            aclose = getattr(listing, "aclose", None)
            if aclose is not None:
                try:
                    await aclose()
                except Exception:  # noqa: BLE001 -- closing a dead listing
                    pass
        return True

    #: The last error each directory step met, read by the safeguard after the step.
    step_errors: dict[str, str] = {}
    #: The server round trip of each directory step (compound listing only).
    step_latency: dict[str, float] = {}

    def _error(rel: str, message: str, *, denied: bool = False) -> ShareListingError:
        step_errors[rel] = message
        return ShareListingError(relpath=rel, error=message, access_denied=denied, at_root=not rel)

    async def _list_directory_compound(
        connection: Any, directory: Any, rel: str, depth: int
    ) -> bool | None:
        """One round trip for the whole directory; ``None`` to list it the classic way.

        aiosmb compounds CREATE + QUERY_DIRECTORY x2 + CLOSE. A directory that
        needs more than two reply buffers, or a connection that cannot compound
        (transport compression), falls back to the open / query / close walk.
        """
        list_compound = getattr(connection, "list_directory_compound", None)
        if list_compound is None:
            return None
        try:
            started = time.monotonic()
            infos, complete, err = await asyncio.wait_for(
                list_compound(directory.tree_id, directory.fullpath), timeout=step_timeout_s
            )
            # Only the round trip tells the safeguard about the server: the time
            # spent handing entries to a busy consumer is ours, never strain.
            step_latency[rel] = time.monotonic() - started
        except asyncio.TimeoutError:
            await out.put(_error(rel, f"listing step timed out after {step_timeout_s:.0f}s"))
            return False
        if err is not None:
            if isinstance(err, NotImplementedError):
                return None
            await out.put(_error(rel, describe_error(err), denied=error_is_access_denied(err)))
            # A subfolder the account cannot open is how the share is; the root ends the walk.
            return bool(rel)
        if not complete:
            return None
        subdirs: list[tuple[str, int]] = []
        for info in infos:
            name = str(getattr(info, "FileName", "") or "")
            if name in ("", ".", ".."):
                continue
            child = f"{rel}/{name}" if rel else name
            if int(getattr(info, "FileAttributes", 0) or 0) & _FILE_ATTRIBUTE_DIRECTORY:
                if depth >= max_depth or (exclude_dir is not None and exclude_dir(child)):
                    continue
                subdirs.append((child, depth + 1))
                continue
            await out.put(
                ShareEntry(
                    relpath=child,
                    size=max(0, int(getattr(info, "EndOfFile", 0) or 0)),
                    ctime_epoch=_epoch(getattr(info, "CreationTime", None)),
                    mtime_epoch=_epoch(getattr(info, "LastWriteTime", None)),
                    atime_epoch=_epoch(getattr(info, "LastAccessTime", None)),
                )
            )
        if subdirs:
            async with changed:
                pending.extend(subdirs)
                changed.notify_all()
        return True

    async def _walker() -> None:
        try:
            trees = await connections.acquire()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- reported once every walker gave up
            open_errors.append(exc)
            return
        state["opened"] += 1
        healthy = True
        try:
            while True:
                async with changed:
                    while not pending and state["active"] > 0 and not state["done"]:
                        await changed.wait()
                    if state["done"] or not pending:
                        state["done"] = True
                        changed.notify_all()
                        return
                    rel, depth = pending.pop()
                    state["active"] += 1
                try:
                    if pacer is not None and not await pacer.before_host_op(host):
                        await out.put(
                            _error(rel, "paused by the strain safeguard: the server stopped answering")
                        )
                        keep_going = False
                    else:
                        keep_going = await _list_directory(trees, rel, depth)
                        if pacer is not None:
                            latency = step_latency.pop(rel, None)
                            pacer.record(host, step_errors.pop(rel, None), latency if record_latency else None)
                finally:
                    async with changed:
                        state["active"] -= 1
                        changed.notify_all()
                if not keep_going:
                    # A step that never answered leaves this connection's state
                    # unknown, and a root that cannot be read ends the walk.
                    healthy = False
                    async with changed:
                        state["done"] = True
                        changed.notify_all()
                    return
        finally:
            if healthy:
                connections.release(trees)
            else:
                connections.discard(trees)

    async def _run() -> None:
        try:
            await asyncio.gather(*(_walker() for _ in range(walkers)))
        finally:
            await out.put(finished)

    runner = asyncio.ensure_future(_run())
    try:
        while True:
            item = await out.get()
            if item is finished:
                break
            yield item
            if isinstance(item, ShareListingError) and item.at_root:
                return
        if state["opened"] == 0 and open_errors:
            raise open_errors[0]
    finally:
        if not runner.done():
            runner.cancel()
            # Drain so a walker blocked on the bounded queue can see the cancel.
            while not out.empty():
                out.get_nowait()
            try:
                await runner
            except (asyncio.CancelledError, Exception):  # noqa: BLE001 -- teardown
                pass


# ---------------------------------------------------------------------------
# Reading one file
# ---------------------------------------------------------------------------


class ShareTreeCache:
    """Tree connects of one connection, one per share, reused by every file.

    ``SMBFile.open`` would otherwise send a TREE_CONNECT for every file.
    """

    def __init__(self, connection: Any) -> None:
        self.connection = connection
        self._trees: dict[str, int] = {}

    async def tree_id(self, share_path: str) -> int:
        key = share_path.lower()
        cached = self._trees.get(key)
        if cached is not None:
            return cached
        tree_entry, err = await self.connection.tree_connect(share_path)
        if err is not None:
            raise err
        self._trees[key] = tree_entry.tree_id
        return tree_entry.tree_id

    async def close(self) -> None:
        for tree_id in list(self._trees.values()):
            try:
                await self.connection.tree_disconnect(tree_id)
            except Exception:  # noqa: BLE001 -- best-effort teardown
                pass
        self._trees.clear()


@dataclass
class OpenShareFile:
    """A file open for reading on one connection."""

    handle: Any
    size: int


async def open_share_file(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    *,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
) -> OpenShareFile:
    """Open one share file for reading; raises the aiosmb error on failure."""
    from aiosmb.commons.interfaces.file import SMBFile  # noqa: PLC0415

    if pacer is not None:
        await pacer.before_open()
    handle = SMBFile.from_uncpath(unc_path(host, share, relpath))
    handle.tree_id = await asyncio.wait_for(trees.tree_id(handle.share_path), timeout=timeout_s)
    _ok, err = await asyncio.wait_for(handle.open(trees.connection, "r"), timeout=timeout_s)
    if err is not None:
        raise err
    return OpenShareFile(handle=handle, size=max(0, int(handle.size or 0)))


async def close_share_file(opened: OpenShareFile | None) -> None:
    """Close a file handle; never raises."""
    if opened is None:
        return
    try:
        await opened.handle.close()
    except Exception:  # noqa: BLE001 -- best-effort teardown
        pass


async def read_at(
    opened: OpenShareFile,
    offset: int,
    length: int,
    *,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
    request_size: int = BLOCK_SIZE,
) -> bytes:
    """Read up to ``length`` bytes at ``offset``, one bounded READ per ``request_size``."""
    request_size = max(BLOCK_SIZE, int(request_size))
    offset = max(0, int(offset))
    end = min(opened.size, offset + max(0, int(length)))
    if end <= offset:
        return b""
    chunks: list[bytes] = []
    await opened.handle.seek(offset)
    position = offset
    while position < end:
        want = min(request_size, end - position)
        if pacer is not None:
            await pacer.before_read(want)
        data, err = await asyncio.wait_for(opened.handle.read(want), timeout=timeout_s)
        if err is not None:
            raise err
        if not data:
            break
        chunks.append(data)
        position += len(data)
    return b"".join(chunks)


async def iter_file_blocks(
    opened: OpenShareFile,
    *,
    max_bytes: int | None = None,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
) -> AsyncIterator[bytes]:
    """Stream a file from its start in ``STREAM_BLOCK_SIZE`` blocks; never holds the file."""
    limit = opened.size if max_bytes is None else min(opened.size, max(0, int(max_bytes)))
    position = 0
    while position < limit:
        want = min(STREAM_BLOCK_SIZE, limit - position)
        if pacer is not None:
            await pacer.before_read(want)
        data, err = await asyncio.wait_for(opened.handle.read(want), timeout=timeout_s)
        if err is not None:
            raise err
        if not data:
            return
        position += len(data)
        yield data


# ---------------------------------------------------------------------------
# Copying one file into the loot tree
# ---------------------------------------------------------------------------


@dataclass
class FileCopyResult:
    """How one file copy ended."""

    status: str  # copied | skipped_size | budget | failed | stopped
    bytes_written: int = 0
    error: str = ""
    access_denied: bool = False


def safe_local_path(root: str, relpath: str) -> str | None:
    """Where ``relpath`` lands under ``root``; ``None`` when it would escape it."""
    parts = [part for part in str(relpath).replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    candidate = os.path.join(root, *parts)
    root_abs = os.path.abspath(root)
    if os.path.commonpath([root_abs, os.path.abspath(candidate)]) != root_abs:
        return None
    return candidate


async def _copy_small_file(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    destination: str,
    *,
    expected_size: int,
    budget: Any,
    max_size_bytes: int | None,
    pacer: ReadPacer | None,
    timeout_s: float,
) -> FileCopyResult | None:
    """Copy a small file in one round trip; ``None`` to copy it the classic way.

    The listing's size is claimed from the budget before anything is read, the
    file is read whole with CREATE + READ + CLOSE compounded, and the size the
    open reports is checked: a file that grew since it was listed is copied the
    classic way, so nothing is ever written truncated.
    """
    read_compound = getattr(trees.connection, "read_file_compound", None)
    if read_compound is None:
        return None
    if max_size_bytes is not None and max_size_bytes > 0 and expected_size > max_size_bytes:
        return FileCopyResult(status="skipped_size")
    claimed = 0
    if budget is not None:
        if not budget.claim(expected_size):
            return FileCopyResult(status="budget")
        claimed = expected_size
    written = 0
    try:
        if pacer is not None:
            await pacer.before_open()
            await pacer.before_read(max(1, expected_size))
        try:
            tree_id = await asyncio.wait_for(trees.tree_id(unc_path(host, share)), timeout=timeout_s)
            data, end_of_file, err = await asyncio.wait_for(
                read_compound(tree_id, str(relpath).replace("/", "\\"), max(1, expected_size)),
                timeout=timeout_s,
            )
        except asyncio.TimeoutError:
            return FileCopyResult(status="failed", error="read timed out")
        if err is not None:
            if isinstance(err, NotImplementedError):
                return None
            return FileCopyResult(
                status="failed", error=describe_error(err), access_denied=error_is_access_denied(err)
            )
        if end_of_file is None or end_of_file != len(data or b""):
            return None  # it changed since it was listed: the classic path reads it whole
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        temporary = f"{destination}.adscan-partial"
        try:
            with open(temporary, "wb") as handle:
                handle.write(data)
            os.replace(temporary, destination)
        except OSError as exc:
            if os.path.exists(temporary):
                try:
                    os.remove(temporary)
                except OSError:
                    pass
            return FileCopyResult(status="failed", error=f"local write failed: {exc.strerror or exc}")
        written = len(data)
        return FileCopyResult(status="copied", bytes_written=written)
    finally:
        if budget is not None and claimed:
            budget.release(claimed, used=written)


async def copy_share_file(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    destination_root: str,
    *,
    budget: Any = None,
    max_size_bytes: int | None = None,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
    should_stop: Callable[[], bool] | None = None,
    expected_size: int | None = None,
) -> FileCopyResult:
    """Copy one share file to ``destination_root/<relpath>``.

    With ``expected_size`` (the listing's size) a small file is read in one
    round trip (:func:`_copy_small_file`); the classic open / read / close is
    the path for a larger file, a size the listing did not give, or a file that
    changed since it was listed.

    The size is read from the open (CREATE reply), then: a file above
    ``max_size_bytes`` is not read; otherwise its size is claimed from
    ``budget`` (``claim``/``release``, ``ShareContentBudget``) and a file that
    does not fit is not read. The file is written to a temporary name and
    renamed on success, so an interrupted copy never leaves a truncated file
    the review would take for the whole file.
    """
    destination = safe_local_path(destination_root, relpath)
    if destination is None:
        return FileCopyResult(status="failed", error="unsafe relative path")
    if expected_size is not None and 0 <= expected_size <= COMPOUND_READ_MAX:
        fast = await _copy_small_file(
            trees, host, share, relpath, destination,
            expected_size=expected_size, budget=budget, max_size_bytes=max_size_bytes,
            pacer=pacer, timeout_s=timeout_s,
        )
        if fast is not None:
            return fast
    opened: OpenShareFile | None = None
    claimed = 0
    written = 0
    temporary = f"{destination}.adscan-partial"
    try:
        try:
            opened = await open_share_file(
                trees, host, share, relpath, pacer=pacer, timeout_s=timeout_s
            )
        except asyncio.TimeoutError:
            return FileCopyResult(status="failed", error="open timed out")
        except Exception as exc:  # noqa: BLE001 -- aiosmb error objects
            return FileCopyResult(
                status="failed",
                error=describe_error(exc),
                access_denied=error_is_access_denied(exc),
            )
        size = opened.size
        if max_size_bytes is not None and max_size_bytes > 0 and size > max_size_bytes:
            return FileCopyResult(status="skipped_size")
        if budget is not None:
            if not budget.claim(size):
                return FileCopyResult(status="budget")
            claimed = size
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        with open(temporary, "wb") as handle:
            async for block in iter_file_blocks(opened, pacer=pacer, timeout_s=timeout_s):
                handle.write(block)
                written += len(block)
                if should_stop is not None and should_stop():
                    raise _CopyStopped()
        os.replace(temporary, destination)
        return FileCopyResult(status="copied", bytes_written=written)
    except _CopyStopped:
        return FileCopyResult(status="stopped")
    except asyncio.TimeoutError:
        return FileCopyResult(status="failed", error="read timed out")
    except OSError as exc:
        return FileCopyResult(status="failed", error=f"local write failed: {exc.strerror or exc}")
    except Exception as exc:  # noqa: BLE001 -- aiosmb error objects
        return FileCopyResult(
            status="failed",
            error=describe_error(exc),
            access_denied=error_is_access_denied(exc),
        )
    finally:
        if os.path.exists(temporary):
            try:
                os.remove(temporary)
            except OSError:
                pass
        if budget is not None and claimed:
            committed = written if os.path.exists(destination) else 0
            budget.release(claimed, used=committed)
        await close_share_file(opened)


class _CopyStopped(Exception):
    """Internal: the operator stopped the step while a file was being copied."""


# ---------------------------------------------------------------------------
# Reviewing one file in memory, written to disk only when it holds evidence
# ---------------------------------------------------------------------------


@runtime_checkable
class ContentReview(Protocol):
    """What a share review that reads files in memory provides to the reader.

    ``stream(relpath, size)`` says whether a file is reviewed in memory (``size``
    is the listing's, ``None`` when unknown). ``max_stream_bytes`` is the largest
    file reviewed that way; a larger one is copied the classic way and named
    through ``note_copied``. ``memory`` bounds what the reviews hold at once
    (``acquire``/``release``). ``review(destination, data)`` analyses the bytes
    and returns whether the file is kept on disk at ``destination``.
    """

    max_stream_bytes: int
    memory: Any

    def stream(self, relpath: str, size: int | None) -> bool: ...

    async def review(self, destination: str, data: bytes) -> bool: ...

    def note_copied(self, destination: str) -> None: ...


def _write_atomically(destination: str, data: bytes) -> str:
    """Write ``data`` to ``destination`` through a temporary name; ``""`` or the error."""
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    temporary = f"{destination}.adscan-partial"
    try:
        with open(temporary, "wb") as handle:
            handle.write(data)
        os.replace(temporary, destination)
        return ""
    except OSError as exc:
        if os.path.exists(temporary):
            try:
                os.remove(temporary)
            except OSError:
                pass
        return f"local write failed: {exc.strerror or exc}"


async def _read_whole(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    *,
    expected_size: int | None,
    limit: int,
    pacer: ReadPacer | None,
    timeout_s: float,
    should_stop: Callable[[], bool] | None,
) -> tuple[bytes | None, FileCopyResult | None]:
    """The whole file, or ``(None, result)`` when it is not read here.

    ``(None, None)`` means the file is above ``limit`` or the small-file path
    cannot serve it: the caller copies it the classic way.
    """
    read_compound = getattr(trees.connection, "read_file_compound", None)
    if (
        read_compound is not None
        and expected_size is not None
        and 0 <= expected_size <= min(limit, COMPOUND_READ_MAX)
    ):
        if pacer is not None:
            await pacer.before_open()
            await pacer.before_read(max(1, expected_size))
        try:
            tree_id = await asyncio.wait_for(trees.tree_id(unc_path(host, share)), timeout=timeout_s)
            data, end_of_file, err = await asyncio.wait_for(
                read_compound(tree_id, str(relpath).replace("/", "\\"), max(1, expected_size)),
                timeout=timeout_s,
            )
        except asyncio.TimeoutError:
            return None, FileCopyResult(status="failed", error="read timed out")
        if err is None and end_of_file is not None and end_of_file == len(data or b""):
            return bytes(data or b""), None
        if err is not None and not isinstance(err, NotImplementedError):
            return None, FileCopyResult(
                status="failed", error=describe_error(err), access_denied=error_is_access_denied(err)
            )
        # Changed since it was listed, or no compound read: open it below.
    opened: OpenShareFile | None = None
    try:
        try:
            opened = await open_share_file(trees, host, share, relpath, pacer=pacer, timeout_s=timeout_s)
        except asyncio.TimeoutError:
            return None, FileCopyResult(status="failed", error="open timed out")
        except Exception as exc:  # noqa: BLE001 -- aiosmb error objects
            return None, FileCopyResult(
                status="failed", error=describe_error(exc), access_denied=error_is_access_denied(exc)
            )
        if opened.size > limit:
            return None, None
        buffer = bytearray()
        async for block in iter_file_blocks(opened, pacer=pacer, timeout_s=timeout_s):
            buffer.extend(block)
            if should_stop is not None and should_stop():
                return None, FileCopyResult(status="stopped")
        return bytes(buffer), None
    except asyncio.TimeoutError:
        return None, FileCopyResult(status="failed", error="read timed out")
    except Exception as exc:  # noqa: BLE001 -- aiosmb error objects
        return None, FileCopyResult(
            status="failed", error=describe_error(exc), access_denied=error_is_access_denied(exc)
        )
    finally:
        await close_share_file(opened)


async def review_share_file(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    destination_root: str,
    review: ContentReview,
    *,
    budget: Any = None,
    max_size_bytes: int | None = None,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
    should_stop: Callable[[], bool] | None = None,
    expected_size: int | None = None,
) -> FileCopyResult | None:
    """Read one file into memory, review it, and write it only when it is kept.

    Returns ``None`` when the file is copied the classic way instead (above the
    review's size, or a size the reader cannot bound in memory). The memory the
    file takes is claimed from ``review.memory`` before it is read; the disk it
    takes is claimed from ``budget`` only when the review keeps it. Statuses:
    ``reviewed`` (read, not kept), ``copied`` (kept), ``budget`` (kept but no
    disk left: the review still holds its findings), ``skipped_size``,
    ``failed``, ``stopped``.
    """
    destination = safe_local_path(destination_root, relpath)
    if destination is None:
        return FileCopyResult(status="failed", error="unsafe relative path")
    cap = _review_cap(review, relpath, expected_size)
    # A review that raises this file's cap above the phase's size cap (a large
    # document its decoders read from memory) sets the cap itself.
    raised = cap > max(0, int(review.max_stream_bytes)) and max_size_bytes is not None and cap > max_size_bytes
    phase_capped = max_size_bytes is not None and max_size_bytes > 0 and not raised
    if phase_capped:
        if expected_size is not None and expected_size > max_size_bytes:
            return FileCopyResult(status="skipped_size")
        cap = min(cap, max_size_bytes)
    if expected_size is not None and expected_size > cap:
        return None
    reserve = expected_size if expected_size is not None else cap
    if not await review.memory.acquire(reserve, should_stop=should_stop):
        return FileCopyResult(status="stopped")
    try:
        data, early = await _read_whole(
            trees, host, share, relpath,
            expected_size=expected_size, limit=cap, pacer=pacer,
            timeout_s=timeout_s, should_stop=should_stop,
        )
        if early is not None:
            return early
        if data is None:
            if phase_capped and cap == max_size_bytes:
                return FileCopyResult(status="skipped_size")
            return None
        keep = await review.review(destination, data)
        if not keep:
            return FileCopyResult(status="reviewed")
        if budget is not None and not budget.claim(len(data)):
            return FileCopyResult(status="budget")
        error = _write_atomically(destination, data)
        if budget is not None:
            budget.release(len(data), used=0 if error else len(data))
        if error:
            return FileCopyResult(status="failed", error=error)
        return FileCopyResult(status="copied", bytes_written=len(data))
    finally:
        review.memory.release(reserve)


#: ``review_remote_file`` status: the file turned out small, stream it as usual.
_STREAM_INSTEAD = "stream"


def _review_cap(review: Any, relpath: str, size: int | None) -> int:
    """The largest size the review reads this file whole in memory.

    A review may set it per file (``stream_cap``: a large document its decoders
    read from memory); otherwise it is ``max_stream_bytes``.
    """
    cap_for = getattr(review, "stream_cap", None)
    if cap_for is not None:
        return max(0, int(cap_for(relpath, size)))
    return max(0, int(review.max_stream_bytes))


def _review_reads_whole(review: Any, relpath: str, size: int | None) -> bool:
    """Whether the review raised this file's cap (``stream_cap``) and reads it whole at ``size``.

    Such a file is taken past the phase's size cap; any other file keeps it.
    """
    if review is None or size is None:
        return False
    cap = _review_cap(review, relpath, size)
    return cap > max(0, int(review.max_stream_bytes)) and int(size) <= cap and bool(review.stream(relpath, size))


def _reads_remotely(review: Any, relpath: str, size: int | None) -> bool:
    remote = getattr(review, "remote", None)
    return bool(remote is not None and remote(relpath, size))


async def review_remote_file(
    trees: ShareTreeCache,
    host: str,
    share: str,
    relpath: str,
    destination_root: str,
    review: Any,
    *,
    budget: Any = None,
    pacer: ReadPacer | None = None,
    timeout_s: float = _DEFAULT_READ_TIMEOUT_S,
    should_stop: Callable[[], bool] | None = None,
) -> FileCopyResult | None:
    """Review a document read in ranges, and copy it whole only when it is kept.

    The review reads what it needs through a seekable remote file on this
    connection (:func:`~adscan_internal.services.share_remote_file.open_remote_file`:
    its cache claimed from ``review.memory``, the reads paced and stoppable).
    A kept file is then copied (disk claimed from ``budget``). ``None``: the
    review could not read it that way and the caller copies it the classic way.
    Status ``stream``: the file is small enough to be streamed whole.
    """
    from adscan_internal.services.share_remote_file import (  # noqa: PLC0415
        RemoteReadLimitReached,
        RemoteReadStopped,
        open_remote_file,
    )

    destination = safe_local_path(destination_root, relpath)
    if destination is None:
        return FileCopyResult(status="failed", error="unsafe relative path")
    stop = should_stop or default_stop
    try:
        async with open_remote_file(
            trees, host, share, relpath,
            pacer=pacer, timeout_s=timeout_s, memory=review.memory, should_stop=stop,
        ) as remote:
            if remote is None:
                return FileCopyResult(status="stopped")
            if remote.size <= int(review.max_stream_bytes):
                return FileCopyResult(status=_STREAM_INSTEAD)
            if not _reads_remotely(review, relpath, remote.size):
                return None
            keep = await review.review_remote(destination, remote)
    except RemoteReadStopped:
        return FileCopyResult(status="stopped")
    except RemoteReadLimitReached:
        return None
    except Exception as exc:  # noqa: BLE001 -- classified like any read failure
        return FileCopyResult(
            status="failed", error=describe_error(exc), access_denied=error_is_access_denied(exc)
        )
    if keep is None:
        return None
    if not keep:
        return FileCopyResult(status="reviewed")
    return await copy_share_file(
        trees, host, share, relpath, destination_root,
        budget=budget, pacer=pacer, timeout_s=timeout_s, should_stop=should_stop,
    )


# ---------------------------------------------------------------------------
# Connections of one host
# ---------------------------------------------------------------------------


class HostConnections:
    """Up to N connections to one host, each leased to one file at a time.

    Connections are opened lazily through ``open_machine`` (the caller's
    ``smb_machine_with_fallback(config)``), so a host with three files never
    opens sixteen. The FIRST connection is opened alone and the others wait for
    it: a credential the host refuses is sent once, never once per connection
    (account lockout). When the first sign-in fails, every later lease fails
    with the same error without touching the wire. Every connection is closed
    when the host is done.
    """

    def __init__(self, open_machine: Callable[[], Any], *, limit: int) -> None:
        self._open_machine = open_machine
        self.limit = max(1, int(limit))
        self._stack = AsyncExitStack()
        self._idle: list[ShareTreeCache] = []
        self._opened = 0
        # A per-operation object built inside the coroutine that uses it (``async
        # with HostConnections(...)``): the event never outlives that loop.
        self._first: asyncio.Event = asyncio.Event()
        self._first_error: BaseException | None = None
        self.open_errors: list[BaseException] = []

    async def __aenter__(self) -> "HostConnections":
        await self._stack.__aenter__()
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        for trees in self._idle:
            await trees.close()
        self._idle.clear()
        await self._stack.__aexit__(*exc_info)

    async def _open(self) -> ShareTreeCache:
        self._opened += 1
        try:
            machine = await self._stack.enter_async_context(self._open_machine())
        except BaseException as exc:
            self._opened -= 1
            if not isinstance(exc, asyncio.CancelledError):
                self.open_errors.append(exc)
            raise
        return ShareTreeCache(machine.connection)

    async def acquire(self) -> ShareTreeCache:
        """Lease a connection; opens a new one while under the limit."""
        if self._idle:
            return self._idle.pop()
        if self._opened == 0 and not self._first.is_set():
            try:
                trees = await self._open()
            except BaseException as exc:
                if not isinstance(exc, asyncio.CancelledError):
                    self._first_error = exc
                self._first.set()
                raise
            self._first.set()
            return trees
        await self._first.wait()
        if self._first_error is not None:
            raise self._first_error
        if self._idle:
            return self._idle.pop()
        if self._opened >= self.limit:
            raise RuntimeError("connection limit reached")
        return await self._open()

    def release(self, trees: ShareTreeCache) -> None:
        """Return a healthy connection for the next file."""
        self._idle.append(trees)

    def discard(self, trees: ShareTreeCache) -> None:
        """Drop a connection that failed mid-operation (its slot stays used).

        The machine stays registered on the exit stack and is closed with the
        host; it is only never leased again.
        """
        del trees


# ---------------------------------------------------------------------------
# Copying the candidate files of one share
# ---------------------------------------------------------------------------


#: Files above the size cap one share names for its declaration; the rest are counted.
OVERSIZE_LISTED_MAX = 2000
#: The same bound for one whole read (every share of every host).
OVERSIZE_SUMMARY_MAX = 10000


@dataclass
class ShareCopyOutcome:
    """How the copy of one share ended."""

    host: str
    share: str
    status: str = "copied"  # copied | partial | failed | budget_reached | stopped
    files_copied: int = 0
    #: Read and reviewed in memory, not written (no evidence).
    files_reviewed: int = 0
    files_failed: int = 0
    files_skipped_size: int = 0
    files_unread_budget: int = 0
    #: Documents reviewed through ranged reads (the review's ``remote``).
    files_read_in_ranges: int = 0
    #: Files left unread above the size cap, named (host, share, remote path,
    #: size) up to :data:`OVERSIZE_LISTED_MAX`, so the phase declares each one.
    oversize_entries: list = field(default_factory=list)
    #: Files above the size cap past that bound: counted, not named.
    oversize_unnamed: int = 0
    bytes_written: int = 0
    listing_errors: int = 0
    listing_denied: int = 0
    root_error: str = ""
    access_denied: bool = False
    budget_reached: bool = False
    stopped: bool = False
    #: The strain safeguard paused the host: the rest of the share was not read.
    paused_by_safeguard: bool = False

    def note_oversize(self, relpath: str, size: int | None) -> None:
        """Count a file left unread above the size cap, and name it while within the bound."""
        self.files_skipped_size += 1
        if len(self.oversize_entries) < OVERSIZE_LISTED_MAX:
            self.oversize_entries.append(
                {"host": self.host, "share": self.share, "remote_path": relpath, "size": int(size or 0)}
            )
        else:
            self.oversize_unnamed += 1

    def finish(self) -> "ShareCopyOutcome":
        """Settle ``status`` from the counters.

        A directory the principal may not read is how a share is, not a failure
        of the copy: it does not make the share partial on its own.
        """
        self.budget_reached = self.files_unread_budget > 0
        incomplete = self.files_failed > 0 or self.listing_errors > 0 or self.paused_by_safeguard
        read = self.files_copied + self.files_reviewed
        if self.stopped:
            self.status = "partial" if read else "stopped"
        elif self.root_error and read == 0:
            self.status = "failed"
        elif self.budget_reached:
            self.status = "partial" if read else "budget_reached"
        elif incomplete:
            self.status = "partial" if read else "failed"
        else:
            self.status = "copied"
        return self


def default_stop() -> bool:
    """Whether the operator stopped the running step (or phase, or scan)."""
    try:
        return bool(scan_control().should_stop())
    except Exception:  # noqa: BLE001 -- the control plane is advisory here
        return False


async def copy_share_candidates(
    connections: HostConnections,
    host: str,
    share: str,
    destination_root: str,
    *,
    select: Callable[[ShareEntry], bool] | None = None,
    exact_paths: Sequence[str] | None = None,
    budget: Any = None,
    max_size_bytes: int | None = None,
    pacer: ReadPacer | None = None,
    pace: SharePace | None = None,
    exclude_dir: Callable[[str], bool] | None = None,
    should_stop: Callable[[], bool] = default_stop,
    review: ContentReview | None = None,
) -> ShareCopyOutcome:
    """Copy the selected files of one share, K files in flight on K connections.

    Two ways to say which files: ``select(entry)`` over a streaming listing of
    the whole share (the listing runs on its own connection), or
    ``exact_paths`` from an earlier mapping (no listing). The queue between the
    listing and the readers is bounded, so memory does not grow with the share.

    With ``review`` a file the review streams is read into memory and written
    only when the review keeps it (:func:`review_share_file`); the rest are
    copied and named to the review.
    """
    pace = pace or (pacer.pace if pacer is not None else SharePace())
    timeout_s = pace.read_timeout_s
    outcome = ShareCopyOutcome(host=host, share=share)
    workers = max(1, int(pace.files_in_flight_per_host))
    queue: asyncio.Queue = asyncio.Queue(maxsize=workers * 4)
    # Readers not yet finished (connecting counts): the listing stops feeding
    # the queue only when none is left to take what it queues.
    remaining_readers = [workers]
    producer_done = asyncio.Event()

    async def _worker(index: int) -> None:
        try:
            trees = await connections.acquire()
        except asyncio.CancelledError:
            remaining_readers[0] -= 1
            raise
        except Exception:  # noqa: BLE001 -- the error is kept on ``connections``
            remaining_readers[0] -= 1
            return
        healthy = True
        try:
            while True:
                if should_stop():
                    outcome.stopped = True
                    return
                if pacer is not None and index >= pacer.host_limit(host, workers):
                    # The safeguard keeps a strained host to fewer reads at once.
                    if producer_done.is_set() and queue.empty():
                        return
                    await asyncio.sleep(0.25)
                    continue
                try:
                    relpath, listed_size = await asyncio.wait_for(queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    if producer_done.is_set() and queue.empty():
                        return
                    continue
                if pacer is not None and not await pacer.before_host_op(host):
                    outcome.paused_by_safeguard = True
                    outcome.files_failed += 1
                    return
                result: FileCopyResult | None = None
                if review is not None and _reads_remotely(review, relpath, listed_size):
                    result = await review_remote_file(
                        trees,
                        host,
                        share,
                        relpath,
                        destination_root,
                        review,
                        budget=budget,
                        pacer=pacer,
                        timeout_s=timeout_s,
                        should_stop=should_stop,
                    )
                    if result is not None and result.status == _STREAM_INSTEAD:
                        result = None
                        listed_size = None
                    elif result is not None and result.status in {"copied", "reviewed"}:
                        outcome.files_read_in_ranges += 1
                if result is None and review is not None and review.stream(relpath, listed_size):
                    result = await review_share_file(
                        trees,
                        host,
                        share,
                        relpath,
                        destination_root,
                        review,
                        budget=budget,
                        max_size_bytes=max_size_bytes,
                        pacer=pacer,
                        timeout_s=timeout_s,
                        should_stop=should_stop,
                        expected_size=listed_size,
                    )
                if result is None:
                    result = await copy_share_file(
                        trees,
                        host,
                        share,
                        relpath,
                        destination_root,
                        budget=budget,
                        max_size_bytes=max_size_bytes,
                        pacer=pacer,
                        timeout_s=timeout_s,
                        should_stop=should_stop,
                        expected_size=listed_size,
                    )
                    if review is not None and result.status == "copied":
                        copied_to = safe_local_path(destination_root, relpath)
                        if copied_to is not None:
                            review.note_copied(copied_to)
                if pacer is not None and result.status != "stopped":
                    # A file's duration scales with its size, so only the outcome
                    # (not the latency) tells the safeguard about the host.
                    pacer.record(host, result.error if result.status == "failed" else None)
                if result.status == "copied":
                    outcome.files_copied += 1
                    outcome.bytes_written += result.bytes_written
                elif result.status == "reviewed":
                    outcome.files_reviewed += 1
                elif result.status == "skipped_size":
                    outcome.note_oversize(relpath, listed_size)
                elif result.status == "budget":
                    outcome.files_unread_budget += 1
                elif result.status == "stopped":
                    outcome.stopped = True
                    return
                else:
                    outcome.files_failed += 1
                    if result.access_denied:
                        outcome.access_denied = True
                    if "timed out" in result.error:
                        # A READ that never answered leaves the connection's
                        # message state unknown: it is not reused.
                        healthy = False
                        return
                if pacer is not None:
                    await pacer.between_files()
        finally:
            remaining_readers[0] -= 1
            if healthy:
                connections.release(trees)
            else:
                connections.discard(trees)

    async def _put(relpath: str, size: int | None = None) -> bool:
        """Queue one file; False when no reader is left to take it."""
        while True:
            if should_stop():
                outcome.stopped = True
                return False
            try:
                await asyncio.wait_for(queue.put((relpath, size)), timeout=0.5)
                return True
            except asyncio.TimeoutError:
                if remaining_readers[0] <= 0:
                    return False

    async def _produce() -> None:
        try:
            if exact_paths is not None:
                for relpath in exact_paths:
                    rel = str(relpath or "").replace("\\", "/").strip("/")
                    if rel and not await _put(rel):
                        return
                return
            listing = iter_share_entries(
                connections,
                host,
                share,
                walkers=listing_walkers(pace),
                exclude_dir=exclude_dir,
                step_timeout_s=timeout_s,
                pacer=pacer,
                # Beside the copy workers the round trips measure our own
                # transfer, not the server (see iter_share_entries).
                record_latency=False,
            )
            # Closed on every exit, so an early stop also stops the walkers.
            async with aclosing(listing):
                async for item in listing:
                    if should_stop():
                        outcome.stopped = True
                        return
                    if isinstance(item, ShareListingError):
                        if item.at_root:
                            outcome.root_error = item.error
                            outcome.access_denied = item.access_denied
                            return
                        if item.access_denied:
                            outcome.listing_denied += 1
                        else:
                            outcome.listing_errors += 1
                        continue
                    if select is not None and not select(item):
                        continue
                    if (
                        max_size_bytes is not None
                        and max_size_bytes > 0
                        and item.size > max_size_bytes
                        and not (
                            review is not None
                            and (
                                _reads_remotely(review, item.relpath, item.size)
                                or _review_reads_whole(review, item.relpath, item.size)
                            )
                        )
                    ):
                        outcome.note_oversize(item.relpath, item.size)
                        continue
                    if not await _put(item.relpath, item.size):
                        return
        finally:
            producer_done.set()

    reader_tasks = [asyncio.ensure_future(_worker(index)) for index in range(workers)]
    try:
        await _produce()
    except Exception as exc:  # noqa: BLE001 -- the listing connection could not open
        if not outcome.root_error:
            outcome.root_error = describe_error(exc)
            outcome.access_denied = error_is_access_denied(exc)
    finally:
        producer_done.set()
    results = await asyncio.gather(*reader_tasks, return_exceptions=True)
    for result in results:
        if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
            outcome.files_failed += 1
    # Files still queued were never read: no reader was left to take them.
    while not queue.empty():
        if queue.get_nowait() is not None:
            outcome.files_failed += 1
    if (
        outcome.files_copied + outcome.files_reviewed == 0
        and not outcome.root_error
        and connections.open_errors
    ):
        outcome.root_error = describe_error(connections.open_errors[-1])
        outcome.access_denied = error_is_access_denied(connections.open_errors[-1])
    return outcome.finish()


# ---------------------------------------------------------------------------
# Many hosts
# ---------------------------------------------------------------------------


@dataclass
class HostReadContext:
    """What a per-host worker gets: the host, its connections and the pace."""

    host: str
    connections: HostConnections
    pacer: ReadPacer
    pace: SharePace


@dataclass
class HostFanOutResult:
    """The per-host results of one share read, in input order."""

    hosts: list[str]
    results: list[Any] = field(default_factory=list)
    ran: list[bool] = field(default_factory=list)
    held: list[bool] = field(default_factory=list)
    stopped: bool = False

    def completed(self) -> list[tuple[str, Any]]:
        return [
            (host, result)
            for host, result, ran in zip(self.hosts, self.results, self.ran)
            if ran and result is not None
        ]

    def held_hosts(self) -> list[str]:
        return [host for host, held in zip(self.hosts, self.held) if held]

    def not_checked_hosts(self) -> list[str]:
        return [
            host
            for host, ran, held in zip(self.hosts, self.ran, self.held)
            if not ran and not held
        ]


#: Engagement-scope surface every share read is recorded under.
SHARE_SCOPE_SURFACE = "smb_share_hunt"


async def read_hosts(
    shell: Any,
    hosts: Iterable[str],
    worker: Callable[[HostReadContext], Awaitable[Any]],
    *,
    domain: str | None,
    what: str,
    open_machine_for: Callable[[str], Callable[[], Any]],
    pace: SharePace | None = None,
    pacer: ReadPacer | None = None,
    should_stop: Callable[[], bool] = default_stop,
    on_done: Callable[[int, int], None] | None = None,
) -> HostFanOutResult:
    """Run ``worker`` per host on the shared stoppable pool, held to the scope.

    The engagement scope is part of the fan-out, not of its callers: the batch
    is announced (``prepare_targets_for_scope``) and partitioned before the
    first sign-in, so a refused host is never contacted and comes back in
    ``held_hosts()``; each admitted host is then judged again right before its
    contact (``fanout_scope_gate``), because a sweep can outlive what the
    session knew at its start and the scope can be replaced while it runs.

    ``open_machine_for(host)`` returns a callable that opens one authenticated
    machine (``lambda: smb_machine_with_fallback(config)``); it is called once
    per connection the host's worker leases. Exceptions from one host never
    stop the others: they become that host's result.
    """
    from adscan_core.scan_control.fanout import run_stoppable_fanout  # noqa: PLC0415
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        partition_targets_in_scope,
    )
    from adscan_internal.services.engagement_scope_targets import (  # noqa: PLC0415
        fanout_scope_gate,
        prepare_targets_for_scope,
    )

    pace = pace or resolve_share_pace()
    pacer = pacer or ReadPacer(pace)
    listed = list(dict.fromkeys(str(host).strip() for host in hosts if str(host or "").strip()))
    scope_domain = str(domain or "").strip() or None
    prepare_targets_for_scope(shell, listed, domain=scope_domain)
    scope = partition_targets_in_scope(
        shell, listed, surface=SHARE_SCOPE_SURFACE, what=what, domain=scope_domain
    )
    host_list = list(scope.allowed)

    host_slots = pacer.strain.semaphore(max(1, int(pace.hosts))) if pacer.strain is not None else None

    async def _one(host: str) -> Any:
        if host_slots is not None:
            # The safeguard narrows how many hosts are read at once when many strain.
            async with host_slots:
                return await _one_host(host)
        return await _one_host(host)

    async def _one_host(host: str) -> Any:
        try:
            async with HostConnections(
                open_machine_for(host),
                limit=pace.files_in_flight_per_host + listing_walkers(pace),
            ) as connections:
                return await worker(
                    HostReadContext(host=host, connections=connections, pacer=pacer, pace=pace)
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- one host never stops the rest
            return exc

    outcome = await run_stoppable_fanout(
        host_list,
        _one,
        concurrency=max(1, int(pace.hosts)),
        should_stop=should_stop,
        on_done=on_done,
        # A long read: each chunk is prepared and each host judged again right
        # before its contact (the partition above is from the read's start).
        before_item=fanout_scope_gate(
            shell, host_list, surface=SHARE_SCOPE_SURFACE, domain=scope_domain
        ),
    )
    # Every listed host keeps its place; a host the partition refused is held,
    # never contacted, exactly like one the per-host gate kept out.
    per_host = {
        host: (result, ran, held)
        for host, result, ran, held in zip(host_list, outcome.results, outcome.ran, outcome.held)
    }
    rows = [per_host.get(host, (None, False, True)) for host in listed]
    return HostFanOutResult(
        hosts=listed,
        results=[row[0] for row in rows],
        ran=[row[1] for row in rows],
        held=[row[2] for row in rows],
        stopped=bool(getattr(outcome, "stopped", False)),
    )


def read_hosts_sync(
    shell: Any,
    hosts: Iterable[str],
    worker: Callable[[HostReadContext], Awaitable[Any]],
    *,
    domain: str,
    open_machine_for: Callable[[str], Callable[[], Any]],
    what: str,
    on_done: Callable[[int, int], None] | None = None,
) -> HostFanOutResult:
    """Sync entry point of :func:`read_hosts` (which holds every host to the scope).

    A host the scope keeps out is in ``held_hosts()`` and is never contacted.
    """
    from adscan_core.async_bridge import run_async_sync  # noqa: PLC0415

    return run_async_sync(
        read_hosts(
            shell,
            hosts,
            worker,
            domain=domain,
            what=what,
            open_machine_for=open_machine_for,
            on_done=on_done,
        )
    )


def copy_shares_sync(
    shell: Any,
    targets: Sequence[tuple[str, str, Sequence[str] | None]],
    *,
    domain: str,
    open_machine_for: Callable[[str], Callable[[], Any]],
    loot_dir: str,
    select: Callable[[ShareEntry], bool] | None = None,
    budget: Any = None,
    max_size_bytes: int | None = None,
    exclude_dir: Callable[[str], bool] | None = None,
    what: str = "SMB share download",
    on_share_done: Callable[[ShareCopyOutcome], None] | None = None,
    review: ContentReview | None = None,
) -> dict[str, Any]:
    """Copy the selected files of each ``(host, share, exact_paths)`` target.

    ``exact_paths=None`` lists the share and keeps what ``select`` accepts;
    a list copies exactly those paths (from an earlier mapping). Files land in
    ``loot_dir/<host>/<share>/<relpath>``, the layout every review reads.

    Returns the contract the share reviews consume: ``copied_targets``,
    ``partial_targets``, ``failed_targets``, ``stopped_targets``,
    ``outside_scope_targets``, ``reviewed_shares``, ``budget_cut_shares`` and
    ``size_cut_shares`` (lists of ``(host, share)``; the last names shares with
    a file left unread above ``max_size_bytes``), ``files_skipped_size``,
    ``disk_budget_bytes`` and ``success``.
    """
    by_host: dict[str, list[tuple[str, Sequence[str] | None]]] = {}
    for host, share, paths in targets:
        host_name = str(host or "").strip()
        share_name = str(share or "").strip()
        if host_name and share_name:
            by_host.setdefault(host_name, []).append((share_name, paths))

    async def _copy_host(ctx: HostReadContext) -> list[ShareCopyOutcome]:
        outcomes: list[ShareCopyOutcome] = []
        for share, paths in by_host.get(ctx.host, []):
            if paths is not None and not paths:
                outcomes.append(ShareCopyOutcome(host=ctx.host, share=share, status="skipped"))
                continue
            if default_stop():
                outcomes.append(
                    ShareCopyOutcome(host=ctx.host, share=share, status="stopped", stopped=True)
                )
                continue
            outcome = await copy_share_candidates(
                ctx.connections,
                ctx.host,
                share,
                os.path.join(loot_dir, ctx.host, share),
                select=select,
                exact_paths=list(paths) if paths is not None else None,
                budget=budget,
                max_size_bytes=max_size_bytes,
                pacer=ctx.pacer,
                pace=ctx.pace,
                exclude_dir=exclude_dir,
                review=review,
            )
            outcomes.append(outcome)
            if on_share_done is not None:
                try:
                    on_share_done(outcome)
                except Exception:  # noqa: BLE001 -- progress display only
                    pass
        return outcomes

    result = read_hosts_sync(
        shell,
        list(by_host),
        _copy_host,
        domain=domain,
        open_machine_for=open_machine_for,
        what=what,
    )
    summary: dict[str, Any] = {
        "copied_targets": 0,
        "partial_targets": 0,
        "failed_targets": 0,
        "stopped_targets": 0,
        "outside_scope_targets": 0,
        "reviewed_shares": [],
        "budget_cut_shares": [],
        "size_cut_shares": [],
        "files_skipped_size": 0,
        "oversize_entries": [],
        "oversize_unnamed": 0,
        "files_read_in_ranges": 0,
        "files_copied": 0,
        "files_reviewed_in_memory": 0,
        "bytes_written": 0,
        "host_errors": [],
        "disk_budget_bytes": getattr(budget, "total", None) if budget is not None else None,
    }
    for host, outcomes in result.completed():
        if isinstance(outcomes, BaseException):
            summary["failed_targets"] += len(by_host.get(host, []))
            summary["host_errors"].append((host, outcomes))
            continue
        for outcome in outcomes:
            pair = (outcome.host, outcome.share)
            summary["files_copied"] += outcome.files_copied
            summary["files_reviewed_in_memory"] += outcome.files_reviewed
            summary["bytes_written"] += outcome.bytes_written
            summary["files_skipped_size"] += outcome.files_skipped_size
            room = max(0, OVERSIZE_SUMMARY_MAX - len(summary["oversize_entries"]))
            summary["oversize_entries"].extend(outcome.oversize_entries[:room])
            summary["oversize_unnamed"] += outcome.oversize_unnamed + max(
                0, len(outcome.oversize_entries) - room
            )
            summary["files_read_in_ranges"] += outcome.files_read_in_ranges
            if outcome.status == "skipped":
                continue
            if outcome.status == "stopped":
                summary["stopped_targets"] += 1
                continue
            summary["reviewed_shares"].append(pair)
            if outcome.budget_reached:
                summary["budget_cut_shares"].append(pair)
            if outcome.files_skipped_size:
                summary["size_cut_shares"].append(pair)
            if outcome.status == "budget_reached":
                continue
            if outcome.status == "copied":
                summary["copied_targets"] += 1
            elif outcome.status == "partial":
                summary["partial_targets"] += 1
                summary["copied_targets"] += 1
            else:
                summary["failed_targets"] += 1
    for host in result.held_hosts():
        summary["outside_scope_targets"] += len(by_host.get(host, []))
    for host in result.not_checked_hosts():
        summary["stopped_targets"] += len(by_host.get(host, []))
    summary["success"] = summary["copied_targets"] > 0 or not by_host
    return summary


__all__ = [
    "BLOCK_SIZE",
    "FileCopyResult",
    "HostConnections",
    "HostFanOutResult",
    "HostReadContext",
    "LISTING_MAX_DEPTH",
    "OVERSIZE_LISTED_MAX",
    "OpenShareFile",
    "PACING_CONSUMER_ID",
    "ReadPacer",
    "ShareCopyOutcome",
    "ContentReview",
    "ShareEntry",
    "ShareListingError",
    "SharePace",
    "ShareTreeCache",
    "TokenBucket",
    "close_share_file",
    "copy_share_candidates",
    "copy_share_file",
    "copy_shares_sync",
    "default_stop",
    "describe_error",
    "error_is_access_denied",
    "iter_file_blocks",
    "iter_share_entries",
    "listing_walkers",
    "open_share_file",
    "read_at",
    "read_hosts",
    "read_hosts_sync",
    "resolve_share_pace",
    "review_remote_file",
    "review_share_file",
    "SHARE_SCOPE_SURFACE",
    "safe_local_path",
    "unc_path",
]
