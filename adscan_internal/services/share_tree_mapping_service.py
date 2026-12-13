"""Share tree mapping on the aiosmb share reader.

Builds the per-host share metadata JSON files (``{host}.json``:
``{share: {relpath: {size, ctime_epoch, mtime_epoch, atime_epoch}}}``) that
``ShareMappingService.merge_spider_plus_run`` consumes. It replaced the
``rclone lsjson`` mapping (``RcloneShareMappingService``) with the same return
contract, so the merge, the coverage statements and the report are unchanged.

Memory: each share's listing streams one entry at a time into a
``ShareListingCollector`` that keeps only candidate files (or every name, for
the AI review, up to the run's ``ReviewNameBudget``), within a bound per share;
each host's result is written as soon as that host is done. The stage's memory
line is asked between shares and every ``MEMORY_CHECK_EVERY_ENTRIES`` entries.
"""

from __future__ import annotations

from contextlib import aclosing
from pathlib import Path
from typing import Any, Callable

from adscan_core.reporting.resource_coverage import (
    REASON_LISTING_INCOMPLETE,
    REASON_MEMORY,
)
from adscan_internal.services.base_service import BaseService
from adscan_internal.services.share_mapping_bounds import (
    MEMORY_CHECK_EVERY_ENTRIES,
    REASON_ACCESS_DENIED,
    ReviewNameBudget,
    ShareListingCollector,
)
from adscan_internal.services.share_reader import (
    ShareEntry,
    ShareListingError,
    default_stop,
    iter_share_entries,
    listing_walkers,
    read_hosts_sync,
)
from adscan_internal.workspaces import write_json_file


def format_size_human(num_bytes: int) -> str:
    """Byte count in the spider_plus-compatible human form (``"1.50 KB"``)."""
    value = float(max(0, int(num_bytes)))
    units = ["B", "KB", "MB", "GB", "TB"]
    unit_idx = 0
    while value >= 1024 and unit_idx < len(units) - 1:
        value /= 1024
        unit_idx += 1
    if unit_idx == 0:
        return f"{int(value)} B"
    return f"{value:.2f} {units[unit_idx]}"


def _epoch_text(value: int | None) -> str:
    return "" if value is None else str(int(value))


def _unique_targets(targets: list[tuple[str, str]]) -> list[tuple[str, str]]:
    unique: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for host, share in targets:
        host_name = str(host or "").strip()
        share_name = str(share or "").strip()
        if not host_name or not share_name:
            continue
        key = (host_name.lower(), share_name.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append((host_name, share_name))
    return unique


class ShareTreeMappingService(BaseService):
    """Generate spider_plus-compatible host JSON metadata with the share reader."""

    def generate_host_metadata_json(
        self,
        *,
        shell: Any,
        session: Any,
        run_output_dir: str,
        host_share_targets: list[tuple[str, str]],
        keep_all_file_names: bool = False,
        stage: Any = None,
        should_stop: Callable[[], bool] = default_stop,
    ) -> dict[str, Any]:
        """List every target share and write one JSON file per host.

        Args:
            shell: The running shell (scope gate, telemetry).
            session: The share read's ``ShareReadSession`` (identity, pre-minted
                ticket, per-host connection factory).
            run_output_dir: Folder for the per-host JSON files.
            host_share_targets: ``(host, share)`` pairs to list.
            keep_all_file_names: The AI review keeps every file name, not only
                candidate types, up to the run total; past it candidates are
                still kept and the share is a declared gap.
            stage: The enclosing memory-bounded stage, asked between shares and
                during long listings; past its line nothing more is listed and
                ``memory_stopped`` is set.

        Returns:
            Mapping summary with counters and ``share_outcomes``
            (``{host: {share: outcome}}``), the same contract the rclone mapping
            returned.
        """
        run_output_path = Path(run_output_dir).expanduser().resolve(strict=False)
        run_output_path.mkdir(parents=True, exist_ok=True)
        targets = _unique_targets(host_share_targets)
        summary: dict[str, Any] = {
            "run_output_dir": str(run_output_path),
            "host_json_files": 0,
            "mapped_shares": 0,
            "mapped_file_entries": 0,
            "partial_targets": 0,
            "capped_targets": 0,
            "failed_targets": 0,
            "outside_scope_targets": 0,
            "targets_total": len(targets),
            "shares_done": 0,
            "memory_stopped": False,
            "share_outcomes": {},
        }
        if getattr(session, "aborted", False):
            summary["failed_targets"] = len(targets)
            return summary
        shares_by_host: dict[str, list[str]] = {}
        for host, share in targets:
            shares_by_host.setdefault(host, []).append(share)
        name_budget = ReviewNameBudget() if keep_all_file_names else None

        def _memory_crossed() -> bool:
            return stage is not None and bool(stage.over_line())

        async def _map_host(ctx: Any) -> dict[str, Any]:
            host = ctx.host
            host_payload: dict[str, dict[str, dict[str, str]]] = {}
            host_result = {"failed": 0, "partial": 0, "capped": 0, "shares": 0, "outcomes": {}}
            try:
                # Sign in once (alone) before the listings lease more connections.
                ctx.connections.release(await ctx.connections.acquire())
            except Exception:  # noqa: BLE001 -- the host could not be signed in to
                host_result["failed"] = len(shares_by_host.get(host, []))
                return host_result
            try:
                for share in shares_by_host.get(host, []):
                    if should_stop() or summary["memory_stopped"]:
                        break
                    if _memory_crossed():
                        summary["memory_stopped"] = True
                        break
                    collector = ShareListingCollector(name_budget=name_budget)
                    root_error: ShareListingError | None = None
                    denied = 0
                    other_errors = 0
                    stream_stopped = False
                    listing = iter_share_entries(
                        ctx.connections,
                        host,
                        share,
                        walkers=listing_walkers(ctx.pace),
                        step_timeout_s=ctx.pace.read_timeout_s,
                    )
                    # Closed on every exit, so a break also stops the walkers.
                    async with aclosing(listing):
                        async for item in listing:
                            if isinstance(item, ShareListingError):
                                if item.at_root:
                                    root_error = item
                                    break
                                if item.access_denied:
                                    denied += 1
                                else:
                                    other_errors += 1
                                continue
                            self._admit(collector, item)
                            if (
                                collector.entries_listed
                                and collector.entries_listed % MEMORY_CHECK_EVERY_ENTRIES == 0
                                and _memory_crossed()
                            ):
                                stream_stopped = True
                                summary["memory_stopped"] = True
                                break
                    summary["shares_done"] += 1
                    host_result["shares"] += 1
                    if stage is not None:
                        stage.progress(summary["shares_done"])
                    if root_error is not None and collector.entries_listed == 0:
                        host_result["failed"] += 1
                        continue
                    interrupted: str | None = None
                    if stream_stopped:
                        interrupted = REASON_MEMORY
                    elif root_error is not None or other_errors:
                        interrupted = REASON_LISTING_INCOMPLETE
                        host_result["partial"] += 1
                    elif denied:
                        # Folders this account may not open: the same declared
                        # reason the rclone mapping gave for an access-denied exit.
                        interrupted = REASON_ACCESS_DENIED
                        host_result["partial"] += 1
                    host_result["outcomes"][share] = collector.outcome(
                        interrupted_reason=interrupted
                    )
                    if collector.capped:
                        host_result["capped"] += 1
                    if collector.files:
                        host_payload[share] = collector.files
                        summary["mapped_shares"] += 1
                        summary["mapped_file_entries"] += len(collector.files)
                    if stream_stopped:
                        break
            finally:
                if host_payload:
                    write_json_file(str(run_output_path / f"{host}.json"), host_payload)
                    summary["host_json_files"] += 1
            return host_result

        result = read_hosts_sync(
            shell,
            list(shares_by_host),
            _map_host,
            domain=getattr(session, "domain", ""),
            open_machine_for=session.open_machine_for,
            what="SMB share mapping",
        )
        share_outcomes: dict[str, dict[str, Any]] = {}
        for host, host_result in result.completed():
            if isinstance(host_result, BaseException):
                summary["failed_targets"] += len(shares_by_host.get(host, []))
                continue
            summary["failed_targets"] += int(host_result["failed"])
            summary["partial_targets"] += int(host_result["partial"])
            summary["capped_targets"] += int(host_result["capped"])
            if host_result["outcomes"]:
                share_outcomes[host] = host_result["outcomes"]
        for host in result.held_hosts():
            summary["outside_scope_targets"] += len(shares_by_host.get(host, []))
        summary["share_outcomes"] = share_outcomes
        return summary

    @staticmethod
    def _admit(collector: ShareListingCollector, entry: ShareEntry) -> None:
        """Offer one listed file to the collector; keep it when admitted."""
        if not collector.admit(entry.relpath):
            return
        collector.files[entry.relpath] = {
            "size": format_size_human(entry.size),
            "ctime_epoch": _epoch_text(entry.ctime_epoch),
            "mtime_epoch": _epoch_text(entry.mtime_epoch),
            "atime_epoch": _epoch_text(entry.atime_epoch),
        }


__all__ = [
    "REASON_ACCESS_DENIED",
    "ShareTreeMappingService",
    "format_size_human",
]
