"""Everything ONE platform scan left on disk, and its removal.

"Delete scan" in the Enterprise console used to delete the database row and
nothing else. What the scan had written stayed, unreachable from any screen:

* its live-console transcript, ``<workspace>/console/<scan id>.log``, which
  holds recovered credentials in cleartext by design;
* its event trace, ``<workspace>/console/<scan id>.events.log``;
* its execution workspace ``.run_<workspace>_<scanid>`` when the run left one,
  a full copy of the engagement;
* the files of its deliverable kits (the ZIP, the kit's own manifest, its
  staging folder), whose database rows the delete DID remove, so nothing could
  find them again;
* the reports rendered from it.

This module names those paths for one scan and removes them. It is the
filesystem half of a scan delete: the backend adds the database half, and the
order (files first, then the row) keeps a failed removal retryable.

What it deliberately does NOT remove, because it is not the scan's alone:
the workspace's current results (the logical workspace is the latest picture,
built across scans), its logs, and its engagement history (``engagement/`` and
``runs/``, the ordered record of what every run observed and changed, which a
single run cannot be cut out of). Deleting the workspace removes those.

Every path is checked to resolve inside the place it belongs (the logical
workspace, its ``deliverables/`` folder, the workspaces root) before anything is
removed, so a tampered database path can never reach another file.

Stdlib only.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Sequence

from adscan_core.execution_workspace import (
    FINISHED_RUN_QUIET_SECONDS,
    ExecutionWorkspace,
    declared_logical_workspace,
    execution_workspace_belongs_to,
    execution_workspace_is_quiescent,
    execution_workspace_name,
    is_execution_workspace_name,
    remove_execution_workspaces,
)
from adscan_core.scan_console_log import (
    InvalidScanId,
    InvalidWorkspaceName,
    legacy_console_dir,
    scan_console_files,
    validate_scan_id,
    CONSOLE_LOG_SUFFIX,
)

#: Mirrors ``adscan_internal/cli/deliver.py`` (``_KIT_ZIP_SUFFIX``,
#: ``_KIT_MANIFEST_SUFFIX``, ``_KIT_RUN_DIR_PREFIX``); drift-locked by a test.
DELIVERABLES_DIRNAME = "deliverables"
KIT_ZIP_SUFFIX = "-adscan-kit.zip"
KIT_MANIFEST_SUFFIX = "-manifest.json"
KIT_STAGING_DIRNAME = "staging"
KIT_RUN_DIR_PREFIX = "run-"
#: The pointer to the latest kit, rewritten by every deliver.
KIT_POINTER_FILENAME = "manifest.json"

def _resolved(path: Path) -> Optional[Path]:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _inside(path: Path, parent: Path) -> bool:
    resolved, base = _resolved(path), _resolved(parent)
    if resolved is None or base is None or resolved == base:
        return False
    return base in resolved.parents


@dataclass(frozen=True)
class KitDiskPaths:
    """The files and folders one deliverable kit occupies."""

    files: tuple[Path, ...] = ()
    directories: tuple[Path, ...] = ()


def kit_disk_paths(
    workspaces_root: str | Path,
    workspace: str,
    *,
    zip_path: Optional[str],
    listed_paths: Iterable[str] = (),
) -> KitDiskPaths:
    """Every path one kit occupies inside ``<workspace>/deliverables/``.

    The ZIP, the files its manifest lists, the kit's own ``<stamp>-manifest.json``
    and ``staging/run-<stamp>/`` (derived from the ZIP name, because the database
    row records neither), and the latest-kit pointer when it points at THIS kit.
    Anything outside the deliverables folder is ignored, whatever the row says.
    """
    deliverables = Path(workspaces_root) / workspace / DELIVERABLES_DIRNAME
    files: list[Path] = []
    directories: list[Path] = []

    def _add_file(candidate: Path) -> None:
        if _inside(candidate, deliverables) and candidate.is_file() and candidate not in files:
            files.append(candidate)

    zip_file = Path(zip_path) if zip_path else None
    if zip_file is not None:
        _add_file(zip_file)
        name = zip_file.name
        if name.endswith(KIT_ZIP_SUFFIX) and _inside(zip_file, deliverables):
            stamp = name[: -len(KIT_ZIP_SUFFIX)]
            if stamp:
                _add_file(deliverables / f"{stamp}{KIT_MANIFEST_SUFFIX}")
                staging = deliverables / KIT_STAGING_DIRNAME / f"{KIT_RUN_DIR_PREFIX}{stamp}"
                if _inside(staging, deliverables) and staging.is_dir():
                    directories.append(staging)
        pointer = deliverables / KIT_POINTER_FILENAME
        try:
            pointed = json.loads(pointer.read_text(encoding="utf-8")).get("zip")
        except (OSError, ValueError, AttributeError):
            pointed = None
        if pointed and _resolved(Path(str(pointed))) == _resolved(zip_file):
            _add_file(pointer)
    for raw in listed_paths:
        if raw:
            candidate = Path(str(raw))
            if not any(directory in candidate.parents for directory in directories):
                _add_file(candidate)
    return KitDiskPaths(files=tuple(files), directories=tuple(directories))


@dataclass
class ScanDiskFootprint:
    """What one scan left on disk."""

    workspaces_root: Path
    workspace: str
    transcripts: list[Path] = field(default_factory=list)
    execution_workspace: Optional[ExecutionWorkspace] = None
    kit_files: list[Path] = field(default_factory=list)
    kit_directories: list[Path] = field(default_factory=list)
    report_files: list[Path] = field(default_factory=list)

    def all_paths(self) -> list[Path]:
        paths = [*self.transcripts, *self.kit_files, *self.kit_directories, *self.report_files]
        if self.execution_workspace is not None:
            paths.append(self.execution_workspace.path)
        return paths

    def relpaths(self) -> list[str]:
        """Paths relative to the workspaces root, for a preview or the audit log."""
        shown: list[str] = []
        for path in self.all_paths():
            try:
                shown.append(path.relative_to(self.workspaces_root).as_posix())
            except ValueError:
                shown.append(path.name)
        return shown


def _scan_execution_workspace(
    root: Path, workspace: str, scan_id: str, recorded: Optional[str]
) -> Optional[ExecutionWorkspace]:
    names: list[str] = []
    recorded_name = str(recorded or "").strip()
    if recorded_name and is_execution_workspace_name(recorded_name):
        names.append(recorded_name)
    names.append(execution_workspace_name(workspace, scan_id))
    for name in dict.fromkeys(names):
        if not execution_workspace_belongs_to(name, workspace):
            declared = declared_logical_workspace(root / name)
            if declared != workspace:
                continue
        path = root / name
        if path.is_dir() and _inside(path, root):
            return ExecutionWorkspace(
                name=name, path=path, logical_workspace=workspace, declared=False
            )
    return None


@dataclass(frozen=True)
class KitRecord:
    """The paths a kit's database row records."""

    zip_path: Optional[str]
    listed_paths: Sequence[str] = ()


def scan_disk_footprint(
    workspaces_root: str | Path,
    workspace: str,
    scan_id: str,
    *,
    execution_workspace: Optional[str] = None,
    kits: Iterable[KitRecord] = (),
    report_paths: Iterable[str] = (),
) -> ScanDiskFootprint:
    """Name every path ``scan_id`` left on disk that exists right now.

    Args:
        workspaces_root: The workspaces directory.
        workspace: The scan's LOGICAL workspace.
        scan_id: The scan's id.
        execution_workspace: The run directory the scan record names. Used
            only when it is an execution workspace of THIS logical workspace,
            so a pre-``.run_*`` record that names the logical workspace itself
            can never select it.
        kits: The scan's deliverable kits.
        report_paths: The files of reports rendered from the scan.
    """
    root = Path(workspaces_root)
    footprint = ScanDiskFootprint(workspaces_root=root, workspace=workspace)
    try:
        safe_id = validate_scan_id(scan_id)
        candidates = list(scan_console_files(root, workspace, safe_id))
    except (InvalidScanId, InvalidWorkspaceName):
        return footprint
    candidates.append(legacy_console_dir(root) / f"{safe_id}{CONSOLE_LOG_SUFFIX}")
    footprint.transcripts = [path for path in candidates if path.is_file()]
    footprint.execution_workspace = _scan_execution_workspace(
        root, workspace, safe_id, execution_workspace
    )
    for kit in kits:
        paths = kit_disk_paths(root, workspace, zip_path=kit.zip_path, listed_paths=kit.listed_paths)
        footprint.kit_files.extend(p for p in paths.files if p not in footprint.kit_files)
        footprint.kit_directories.extend(
            d for d in paths.directories if d not in footprint.kit_directories
        )
    for raw in report_paths:
        if not raw:
            continue
        path = Path(str(raw))
        if _inside(path, root) and path.is_file() and path not in footprint.report_files:
            footprint.report_files.append(path)
    return footprint


def execution_workspace_in_use(
    footprint: ScanDiskFootprint,
    *,
    quiet_seconds: float = FINISHED_RUN_QUIET_SECONDS,
    run_ended: bool = False,
) -> bool:
    """Whether the scan's run directory is still in use.

    ``run_ended``: the scan-liveness SSOT says the run is over, process included
    (``adscan_core.scan_liveness.run_process_ended``), so the files' times are
    not read (a scan's clock step leaves them in the future).
    """
    entry = footprint.execution_workspace
    if entry is None:
        return False
    return not execution_workspace_is_quiescent(
        entry, quiet_seconds=quiet_seconds, run_ended=run_ended
    )


@dataclass(frozen=True)
class FootprintRemoval:
    """What a removal did."""

    removed: tuple[str, ...]
    left: tuple[str, ...]


def remove_scan_disk_footprint(
    footprint: ScanDiskFootprint,
    *,
    quiet_seconds: float = FINISHED_RUN_QUIET_SECONDS,
    run_ended: bool = False,
) -> FootprintRemoval:
    """Remove everything in ``footprint``; report what is gone and what stayed.

    Never raises. A path that could not be removed is listed in ``left`` so the
    caller can refuse to drop the database row and the delete stays retryable.
    """
    removed: list[str] = []
    left: list[str] = []
    root = footprint.workspaces_root

    def _shown(path: Path) -> str:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return path.name

    for path in [*footprint.transcripts, *footprint.kit_files, *footprint.report_files]:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        (left if path.exists() else removed).append(_shown(path))
    for directory in footprint.kit_directories:
        shutil.rmtree(directory, ignore_errors=True)
        (left if directory.exists() else removed).append(_shown(directory))
    entry = footprint.execution_workspace
    if entry is not None:
        removal = remove_execution_workspaces(
            [entry],
            quiet_seconds=quiet_seconds,
            ended=frozenset({entry.name}) if run_ended else frozenset(),
        )
        (removed if entry.name in removal.removed else left).append(entry.name)
    return FootprintRemoval(removed=tuple(removed), left=tuple(left))


__all__ = [
    "DELIVERABLES_DIRNAME",
    "FINISHED_RUN_QUIET_SECONDS",
    "FootprintRemoval",
    "KIT_MANIFEST_SUFFIX",
    "KIT_POINTER_FILENAME",
    "KIT_RUN_DIR_PREFIX",
    "KIT_STAGING_DIRNAME",
    "KIT_ZIP_SUFFIX",
    "KitDiskPaths",
    "KitRecord",
    "ScanDiskFootprint",
    "execution_workspace_in_use",
    "kit_disk_paths",
    "remove_scan_disk_footprint",
    "scan_disk_footprint",
]
