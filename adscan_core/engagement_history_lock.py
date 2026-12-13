"""One writer of a workspace's engagement history at a time.

A workspace's history (``adscan_core.workspace_retention``: the engagement
ledger, the run folders, the scope record) has more than one writer:

* a scan (``adscan ci``) reconciles its run into the ledger at its end;
* a recheck (``adscan recheck``) applies its run to the ledger at its end;
* the platform runner starts each scan from a COPY of the logical workspace's
  ledger and, when the scan ends, puts the run's copy in place of the
  workspace's (``appliance/runner/adscan_runner/workspace.py``, promotion).

The third is why this lock exists. The ledger is an ordered fold of runs: each
run's decisions (new, still present, fixed, reopened) were reconciled against
the statuses the runs before it left. A recheck applied to the logical ledger
while a platform scan ran was therefore dropped at promotion (measured: the
workspace kept the scan before and the scan after, and lost the recheck between
them), and it cannot be merged back by run id: the scan's decisions were made
against statuses the recheck had since changed, so replaying both gives item
statuses no order of the two runs produces. The two runs have to happen one
after the other, so this lock puts them in an order.

The rule, for every writer of a workspace's history:

* hold :func:`claim_engagement_history` on the workspace for as long as the run
  can write it: the whole ``ci`` or ``recheck``, and for the platform, from the
  moment the run's copy is taken until the run has been promoted;
* a writer that finds it held refuses (``ci``, ``recheck``) or waits a bounded
  time and then refuses (the platform runner): it never proceeds without it.

The lock file lives in the workspace root (the engine in a container and the
runner on the host must see the same file) and is kept across scans like the
rest of the history: removing a held lock file would let a second writer lock a
new file beside it. Its content names the holder, for the refusal message only.

The runner imports the standard library only, so it mirrors this file name and
content format; ``tests/unit/appliance/test_engagement_history_single_writer.py``
locks the two together, and proves a claim by either one excludes the other.

A process may claim the same workspace again while it holds it (``ci`` driven
twice in one process); the claim is counted and released by its last holder.
On a platform that cannot lock files at all, the claim is granted unlocked:
the platform runner, the only writer that runs beside another, is Linux only.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from adscan_core.workspace_retention import ENGAGEMENT_HISTORY_LOCK_FILENAME

#: Who holds the claim, as the refusal message names it.
HOLDER_SCAN = "scan"
HOLDER_RECHECK = "re-check"
HOLDER_PLATFORM_SCAN = "platform scan"
HOLDER_PASSWORD_RECOVERY = "password recovery"

_registry_lock = threading.Lock()
_held: dict[str, "_Hold"] = {}


class EngagementHistoryBusy(RuntimeError):
    """Another run is writing this workspace's engagement history."""

    def __init__(self, workspace_dir: Path, holder: Optional[dict[str, Any]]) -> None:
        self.workspace_dir = workspace_dir
        self.holder = dict(holder or {})
        super().__init__(describe_holder(self.holder))


@dataclass
class _Hold:
    path: Path
    handle: Any  # FileLockHandle, or None when the platform cannot lock
    count: int = 1


@dataclass
class EngagementHistoryClaim:
    """A claim on one workspace's engagement history; release it once."""

    path: Path
    _released: bool = field(default=False, repr=False)

    def release(self) -> None:
        """Give the claim back (idempotent). The last holder unlocks the file."""
        if self._released:
            return
        self._released = True
        key = str(self.path)
        with _registry_lock:
            hold = _held.get(key)
            if hold is None:
                return
            hold.count -= 1
            if hold.count > 0:
                return
            del _held[key]
        _unlock(hold)

    def __enter__(self) -> "EngagementHistoryClaim":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.release()


def lock_path(workspace_dir: Any) -> Path:
    """``<workspace>/.engagement_history.lock``."""
    return Path(os.path.abspath(os.fspath(workspace_dir))) / ENGAGEMENT_HISTORY_LOCK_FILENAME


def describe_holder(holder: Optional[dict[str, Any]]) -> str:
    """One operator line naming the run that holds the history."""
    holder = holder or {}
    who = str(holder.get("holder") or "").strip()
    since = str(holder.get("since") or "").strip()
    started = f" (started {since})" if since else ""
    if who:
        return f"a {who} of this workspace is running{started}"
    return f"another run is writing this workspace's history{started}"


def _read_holder(path: Path) -> Optional[dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _locks_the_file_at(handle: Any, path: Path) -> bool:
    """Whether the locked handle is still the file at ``path`` (not a removed one)."""
    try:
        opened = os.fstat(handle.fd.fileno())
        current = os.stat(path)
    except OSError:
        return False
    return (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino)


def _write_holder(handle: Any, holder: str) -> None:
    record = {
        "holder": holder,
        # The host's wall clock, shown to the operator only.
        "since": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "pid": os.getpid(),
    }
    try:
        fd = handle.fd
        fd.seek(0)
        fd.truncate()
        fd.write(json.dumps(record, sort_keys=True) + "\n")
        fd.flush()
    except (OSError, ValueError):
        pass  # the lock is what matters; the record only names the holder


def _unlock(hold: _Hold) -> None:
    from adscan_core.pal.filelock import release_file_lock  # noqa: PLC0415

    if hold.handle is None:
        return
    try:
        hold.handle.fd.seek(0)
        hold.handle.fd.truncate()
        hold.handle.fd.flush()
    except (OSError, ValueError):
        pass
    release_file_lock(hold.handle)


def claim_engagement_history(
    workspace_dir: Any, *, holder: str, wait_seconds: float = 0.0
) -> EngagementHistoryClaim:
    """Claim the workspace's engagement history for this run.

    Args:
        workspace_dir: The workspace whose history the run writes.
        holder: Who is claiming (:data:`HOLDER_SCAN`, :data:`HOLDER_RECHECK`, ...),
            recorded so a refused writer can say who holds it.
        wait_seconds: How long to wait for a holder to finish; ``0`` refuses at once.

    Returns:
        The claim; release it when the run can no longer write the history.

    Raises:
        EngagementHistoryBusy: another process holds it for the whole wait.
        OSError: the lock file cannot be created (a read-only workspace).
    """
    from adscan_core.pal.filelock import (  # noqa: PLC0415
        acquire_file_lock,
        file_lock_supported,
        release_file_lock,
    )

    path = lock_path(workspace_dir)
    key = str(path)
    with _registry_lock:
        hold = _held.get(key)
        if hold is not None:
            hold.count += 1
            return EngagementHistoryClaim(path=path)
    if not file_lock_supported():
        with _registry_lock:
            _held[key] = _Hold(path=path, handle=None)
        return EngagementHistoryClaim(path=path)
    for _attempt in range(5):
        handle = acquire_file_lock(
            path, blocking=wait_seconds > 0, timeout=wait_seconds if wait_seconds > 0 else None
        )
        if handle is None:
            raise EngagementHistoryBusy(path.parent, _read_holder(path))
        if _locks_the_file_at(handle, path):
            break
        # The holder we waited for removed the file on release (the platform
        # removes a first scan's workspace that never received anything):
        # lock the file that is there now.
        release_file_lock(handle)
    else:
        raise EngagementHistoryBusy(path.parent, _read_holder(path))
    _write_holder(handle, holder)
    with _registry_lock:
        _held[key] = _Hold(path=path, handle=handle)
    return EngagementHistoryClaim(path=path)


def engagement_history_holder(workspace_dir: Any) -> Optional[dict[str, Any]]:
    """Who holds the workspace's history right now (``None``: nobody, or this process).

    Read-only: it tries the lock and gives it back at once. A holder that wrote
    no record is reported as ``{}`` (held, unnamed).
    """
    from adscan_core.pal.filelock import (  # noqa: PLC0415
        acquire_file_lock,
        file_lock_supported,
        release_file_lock,
    )

    path = lock_path(workspace_dir)
    with _registry_lock:
        if str(path) in _held:
            return None
    if not path.is_file() or not file_lock_supported():
        return None
    try:
        handle = acquire_file_lock(path)
    except OSError:
        return None
    if handle is not None:
        release_file_lock(handle)
        return None
    return _read_holder(path) or {}


__all__ = [
    "ENGAGEMENT_HISTORY_LOCK_FILENAME",
    "EngagementHistoryBusy",
    "EngagementHistoryClaim",
    "HOLDER_PASSWORD_RECOVERY",
    "HOLDER_PLATFORM_SCAN",
    "HOLDER_RECHECK",
    "HOLDER_SCAN",
    "claim_engagement_history",
    "describe_holder",
    "engagement_history_holder",
    "lock_path",
]
