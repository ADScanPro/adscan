"""Bring a run's still-in-place changes into its logical workspace's change ledger.

A platform scan writes its change ledger (``environment_changes.json``) into its
EXECUTION workspace (``.run_<logical>_<scanid>``). Promotion copies that ledger
into the LOGICAL workspace, and every reader of a workspace's leftover changes
reads the logical one: the operator's revert (the engine's ``revert_interrupted``
verb), the next run's change carry, the CLI launcher notice, and the platform's
re-ingest after a revert.

A run that ends WITHOUT promotion breaks that chain. The downgrade guard skips
the promote of a partial run over a complete snapshot, a failed or refused run is
never promoted, a promote can fail, and a worker can die before its scan ends.
Its ledger then lives only in the hidden ``.run_*`` directory, which is removed
later by the run-directory rule. Measured on the 15.1.0 release gate: a scan
killed while it held an enabled domain account it had created; the Pending
changes page listed the account (ingested live from the run), the operator's
"Revert all" ran on the logical ledger, found nothing, reported success, and the
re-ingest of the logical ledger deleted the platform row. The account stayed in
the directory and the page said every change was undone.

So every path that leaves a run unpromoted, and every path that removes a run
directory, folds the run's still-in-place changes into the logical ledger first
(:func:`fold_run_changes_into_logical`). The logical ledger is then the single
place a workspace's leftover changes live, whatever happened to the run.

THE MERGE RULE, AND WHY IT IS SAFE TO REPEAT
--------------------------------------------
Changes are matched by ``change_id``:

* a change only the run holds is added when it is still in place (a settled
  change stays with the scan that made it, exactly like the runner's carry);
* a change both hold takes the run's record only when the logical record is
  still in place and the run's is settled (the run undid what it carried);
* otherwise the logical record stays: it is the operator-facing one, and an
  operator revert or check writes there, never into a run directory.

So folding the same run twice changes nothing, and folding an old run never
turns a change the operator already reverted back into a pending one.

The logical ledger is written only while no session holds the workspace (its
session lock is taken for the write), atomically (written beside, renamed over).
The summary is reduced to ``total``: every reader recomputes the per-bucket
counts from the records (the engine on load, ``build_cleanup_report_from_dict``),
so a stale count is never left behind.

Stdlib only: the worker, the web backend and the run-directory removal share it.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)

#: Mirrors ``adscan_core.reporting.interrupted_changes.LEDGER_FILENAME`` and
#: ``SESSION_LOCK_NAME`` (locked by a test).
LEDGER_FILENAME = "environment_changes.json"
SESSION_LOCK_NAME = ".environment_changes.session.lock"

#: Statuses of a change that is no longer in the client's environment, or that
#: stays there on purpose: the ``reverted`` and ``kept`` buckets of the engine's
#: ``cleanup_taxonomy.cleanup_bucket``. Every other status (pending, mid-revert,
#: manual, a legacy failed) is a change still in place, and so is a write-ahead
#: intent whose outcome nobody read. Locked against the taxonomy by a test.
SETTLED_CHANGE_STATUSES = frozenset({"reverted_confirmed", "reverted", "kept"})

FOLD_NOTHING = "nothing"
FOLD_FOLDED = "folded"
FOLD_DEFERRED = "deferred"
FOLD_NO_LOGICAL = "no_logical_workspace"
FOLD_UNREADABLE = "unreadable"
FOLD_FAILED = "failed"


def change_still_in_place(entry: Any) -> bool:
    """Whether a ledger record describes a change still in the client's environment."""
    if not isinstance(entry, Mapping):
        return False
    if str(entry.get("write_state") or "").strip().lower() == "intent":
        return True
    status = str(entry.get("revert_status") or "").strip().lower()
    return status not in SETTLED_CHANGE_STATUSES


@dataclass(frozen=True)
class FoldResult:
    """What one fold did, for the caller's decision and its log line."""

    status: str
    #: Change ids the run held still in place.
    in_place: tuple[str, ...] = ()
    #: Change ids added to the logical ledger.
    added: tuple[str, ...] = ()
    #: Change ids whose logical record took the run's settled record.
    updated: tuple[str, ...] = ()
    detail: str = ""

    @property
    def secured(self) -> bool:
        """Whether every change the run held still in place is now in the logical ledger.

        ``False`` means the run directory is the only record of at least one
        change still in the client's environment, so it must not be removed.
        """
        if not self.in_place:
            return self.status != FOLD_UNREADABLE
        return self.status in (FOLD_FOLDED, FOLD_NOTHING)


@dataclass
class _Merge:
    ledger: dict[str, Any]
    added: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)


def _read_ledger(path: Path) -> tuple[Optional[dict[str, Any]], bool]:
    """``(ledger, file_exists)``; the ledger is ``None`` when absent or unreadable."""
    if not path.is_file():
        return None, False
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None, True
    return (data if isinstance(data, dict) else None), True


#: Mirrors ``environment_change_ledger.WITHDRAWN_CHANGE_IDS_KEY`` (locked by a test).
WITHDRAWN_KEY = "withdrawn_change_ids"


def _withdrawn_ids(ledger: Mapping[str, Any]) -> set[str]:
    return {str(c).strip() for c in (ledger.get(WITHDRAWN_KEY) or []) if str(c or "").strip()}


def _change_id(entry: Any) -> str:
    if not isinstance(entry, Mapping):
        return ""
    return str(entry.get("change_id") or "").strip()


def merge_change_ledgers(
    logical: Optional[Mapping[str, Any]], run: Mapping[str, Any]
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Merge a run's ledger into the logical one (see the module rule).

    Returns ``(merged ledger, added ids, updated ids)``; the merged ledger is a
    new dict and neither input is modified.
    """
    run_changes = [c for c in (run.get("changes") or []) if isinstance(c, Mapping)]
    run_withdrawn = _withdrawn_ids(run)
    if not isinstance(logical, Mapping):
        merged = {k: v for k, v in run.items() if k not in ("changes", "summary")}
        kept = [dict(c) for c in run_changes if _change_id(c) and change_still_in_place(c)]
        merged["changes"] = kept
        merged[WITHDRAWN_KEY] = sorted(run_withdrawn)
        merged["summary"] = {"total": len(kept)}
        return merged, [_change_id(c) for c in kept], []

    result = _Merge(ledger={k: v for k, v in logical.items() if k != "summary"})
    logical_withdrawn = _withdrawn_ids(logical)
    changes = [
        dict(c)
        for c in (logical.get("changes") or [])
        if isinstance(c, Mapping) and _change_id(c) not in run_withdrawn
    ]
    # A change the run withdrew (never applied) leaves the logical record too.
    result.updated.extend(
        _change_id(c)
        for c in (logical.get("changes") or [])
        if isinstance(c, Mapping) and _change_id(c) in run_withdrawn
    )
    if run_withdrawn - logical_withdrawn:
        result.ledger[WITHDRAWN_KEY] = sorted(logical_withdrawn | run_withdrawn)
    index = {_change_id(c): i for i, c in enumerate(changes) if _change_id(c)}
    for entry in run_changes:
        change_id = _change_id(entry)
        if not change_id:
            continue
        if change_id in logical_withdrawn:
            continue
        position = index.get(change_id)
        if position is None:
            if change_still_in_place(entry):
                index[change_id] = len(changes)
                changes.append(dict(entry))
                result.added.append(change_id)
            continue
        if change_still_in_place(changes[position]) and not change_still_in_place(entry):
            changes[position] = dict(entry)
            result.updated.append(change_id)
    result.ledger["changes"] = changes
    result.ledger["summary"] = {"total": len(changes)}
    return result.ledger, result.added, result.updated


def _write_atomically(path: Path, ledger: Mapping[str, Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".fold", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(ledger, handle, indent=4, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            with contextlib.suppress(OSError):
                os.chmod(tmp_name, path.stat().st_mode & 0o777)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def fold_run_changes_into_logical(logical_root: Path, run_root: Path) -> FoldResult:
    """Fold the run at ``run_root`` into the logical workspace at ``logical_root``. Never raises.

    Args:
        logical_root: The logical workspace directory.
        run_root: The run's execution workspace directory.

    Returns:
        The :class:`FoldResult`. ``deferred`` when a session holds the logical
        workspace (its own engine owns the ledger now; fold again later).
    """
    try:
        run_ledger, run_file = _read_ledger(Path(run_root) / LEDGER_FILENAME)
        if run_ledger is None:
            return FoldResult(FOLD_UNREADABLE if run_file else FOLD_NOTHING)
        in_place = tuple(
            _change_id(c)
            for c in (run_ledger.get("changes") or [])
            if _change_id(c) and change_still_in_place(c)
        )
        logical = Path(logical_root)
        if not logical.is_dir():
            return FoldResult(FOLD_NO_LOGICAL, in_place=in_place)
        from adscan_core.pal.filelock import acquire_file_lock, release_file_lock  # noqa: PLC0415

        try:
            lock = acquire_file_lock(logical / SESSION_LOCK_NAME)
        except OSError:
            lock = False  # no lock can be made here: carry on without one
        if lock is None:
            return FoldResult(FOLD_DEFERRED, in_place=in_place, detail="a session holds the workspace")
        try:
            ledger_path = logical / LEDGER_FILENAME
            current, current_file = _read_ledger(ledger_path)
            if current is None and current_file:
                return FoldResult(
                    FOLD_UNREADABLE, in_place=in_place, detail="the workspace's change ledger is unreadable"
                )
            merged, added, updated = merge_change_ledgers(current, run_ledger)
            withdrawn_grew = current is not None and _withdrawn_ids(merged) != _withdrawn_ids(current)
            if not added and not updated and not withdrawn_grew:
                return FoldResult(FOLD_NOTHING, in_place=in_place)
            _write_atomically(ledger_path, merged)
        finally:
            if lock:
                release_file_lock(lock)
        logger.info(
            "Change ledger of run %s folded into %s: added=%d updated=%d",
            Path(run_root).name, logical.name, len(added), len(updated),
        )
        return FoldResult(FOLD_FOLDED, in_place=in_place, added=tuple(added), updated=tuple(updated))
    except Exception as exc:  # noqa: BLE001 - a caller keeps the run directory instead
        logger.warning("Could not fold the change ledger of %s: %s", run_root, exc)
        return FoldResult(FOLD_FAILED, detail=str(exc))


def ledger_change_ids(workspace_root: Path) -> Optional[set[str]]:
    """Every change id the workspace's ledger records, or ``None`` when unreadable/absent."""
    ledger, _exists = _read_ledger(Path(workspace_root) / LEDGER_FILENAME)
    if ledger is None:
        return None
    return {_change_id(c) for c in (ledger.get("changes") or []) if _change_id(c)}


__all__ = [
    "FOLD_DEFERRED",
    "FOLD_FAILED",
    "FOLD_FOLDED",
    "FOLD_NOTHING",
    "FOLD_NO_LOGICAL",
    "FOLD_UNREADABLE",
    "FoldResult",
    "LEDGER_FILENAME",
    "SESSION_LOCK_NAME",
    "SETTLED_CHANGE_STATUSES",
    "change_still_in_place",
    "fold_run_changes_into_logical",
    "ledger_change_ids",
    "merge_change_ledgers",
]
