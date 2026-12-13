"""Workspace data loader for the ADscan TUI.

Read-only helpers that surface workspace metadata (name, recent scans,
posture score inputs) directly from disk so the TUI can render summaries
without depending on a live ``PentestShell`` instance.

This module is consumed by the workbench widgets — workspace tree, posture
badge, context panel — and by the ``--demo`` boot path. It does **not**
mutate any workspace state.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from adscan_core import telemetry
from adscan_core.paths import get_workspaces_dir
from adscan_core.posture_score import PostureScore
from adscan_core.reporting.workspace_posture import load_workspace_posture
from adscan_core.rich_output import print_exception


@dataclass(frozen=True)
class WorkspaceSummary:
    """Lightweight workspace summary for the TUI sidebar.

    Attributes:
        name: Workspace directory name (typically the domain).
        path: Absolute path to the workspace root.
        scans: Recent scan labels (most recent first, max 5).
        findings_count: Total findings recorded for the workspace.
        paths_to_da: Number of distinct paths to Domain Compromised.
        tier0_exposed: Tier-0 accounts compromised or trivially reachable.
    """

    name: str
    path: Path
    scans: tuple[str, ...] = ()
    findings_count: int = 0
    paths_to_da: int = 0
    tier0_exposed: int = 0
    posture: PostureScore | None = None


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------


def workspaces_root() -> Path:
    """Return the workspaces root directory (host or container aware)."""
    return get_workspaces_dir()


def list_workspaces(root: Path | None = None) -> list[WorkspaceSummary]:
    """Enumerate workspaces under ``root`` (defaults to ``workspaces_root()``).

    Hidden directories and non-directories are skipped. Each summary is built
    via :func:`load_workspace_summary` so a malformed workspace logs a debug
    message but never aborts the listing.
    """
    base = root or workspaces_root()
    if not base.exists():
        return []
    out: list[WorkspaceSummary] = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        out.append(load_workspace_summary(entry))
    return out


def load_workspace_summary(workspace_path: Path) -> WorkspaceSummary:
    """Load a single workspace summary from disk.

    The posture comes from the SAME derivation the reports use
    (:func:`adscan_core.reporting.workspace_posture.load_workspace_posture`).
    ``posture`` is ``None`` when the workspace holds no assessment yet, which
    the badge shows as not assessed; it is never scored as a clean 100/100.
    """
    assessed = load_workspace_posture(workspace_path)
    return WorkspaceSummary(
        name=workspace_path.name,
        path=workspace_path,
        scans=tuple(_scan_labels(workspace_path)[:5]),
        findings_count=assessed.findings_count if assessed else 0,
        paths_to_da=assessed.paths_to_da if assessed else 0,
        tier0_exposed=assessed.tier0_exposed if assessed else 0,
        posture=assessed.score if assessed else None,
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _scan_labels(workspace_path: Path) -> list[str]:
    """Return recent scan labels for the workspace, newest first."""
    candidates: list[tuple[float, str]] = []
    for pattern in ("technical_report*.json", "scan_*.json", "*_recap.json"):
        try:
            for f in workspace_path.glob(pattern):
                if f.is_file():
                    candidates.append((f.stat().st_mtime, f.stem))
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    candidates.sort(reverse=True)
    seen: set[str] = set()
    out: list[str] = []
    for _mtime, label in candidates:
        if label in seen:
            continue
        seen.add(label)
        out.append(label)
    return out
