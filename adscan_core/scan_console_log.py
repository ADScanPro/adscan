"""Where a platform scan's console files live, decided once.

The Live Console's content is the ENGINE's console transcript of the scan,
``<workspace>/logs/scans/<scan id>/adscan.log`` (and ``.verbose`` / ``.debug``,
plus the agent trace ``adscan.trace.log``), written by
:mod:`adscan_core.output._transcript`. Captured secrets are references in it
(``‹secret:<id>›``, :mod:`adscan_core.secret_references`), never values, so the
file, the replay and the download hold none in clear; a viewer with
``credentials.manage`` reveals them for their own view through the audited
read-out. While the scan runs the engine writes it in the EXECUTION workspace;
promotion copies ``logs/scans/`` into the LOGICAL workspace, where it
accumulates across scans (:mod:`adscan_core.workspace_retention`). The console
reads it through :mod:`adscan_core.scan_console_reader`.

Until the transcript existed, the worker wrote the engine's raw PTY output to
``<workspace>/console/<scan id>.log``, recovered credentials in cleartext
included. That file is no longer written; one left by an earlier version keeps
its old guarantees: it is inside the logical workspace, so deleting the
workspace removes it and "Remove secrets" empties it in place. Three rules that
still hold for everything under ``console/``:

1. It is keyed by SCAN id and lives in the LOGICAL workspace, never the
   execution ``.run_*`` one (see ``CLAUDE.md`` § "Logical workspace vs
   live-scan execution workspace").
2. ``console/`` is part of what the workspace accumulates ACROSS scans
   (:mod:`adscan_core.workspace_retention`).
3. It is SECRET-classed for egress (:mod:`adscan_core.node_link.artifact_classes`),
   the same reason ``logs/**`` is: nothing in it leaves the node.

The same holds for the worker's per-scan EVENT TRACE (``console/<scan id>.events.log``),
the diagnostic JSONL of every structured event the worker received and published
for that scan. It names the client's domains, accounts and findings, and its
``stderr_non_json`` lines are raw engine output. Until 15.0.2 it was written to
``~/.adscan/logs/web-events/<scan id>.log``, outside every workspace, so neither
a workspace delete, a scan delete nor "Remove secrets" reached it. It lives
beside the transcript now and inherits the same three guarantees.

Stdlib only, path derivation only: the worker writes through it, the web
backend reads through it, and the engine's purge and retention name it.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Iterator

#: The directory inside a logical workspace holding its scans' transcripts.
CONSOLE_DIRNAME = "console"
#: Suffix of one transcript file.
CONSOLE_LOG_SUFFIX = ".log"
#: Where transcripts were written before 15.0.1: a sibling of every workspace,
#: directly under the workspaces root, so neither the secret purge nor the
#: workspace delete reached it. Named here only so the migration can find and
#: empty it; nothing writes to it any more.
LEGACY_CONSOLE_DIRNAME = ".scan_console_logs"

#: Suffix of one scan's event trace, beside its transcript. It ends in
#: ``.log`` on purpose, so :func:`is_console_transcript` (and with it the secret
#: purge, which empties transcripts in place) covers it with no second rule.
EVENT_TRACE_SUFFIX = ".events.log"
#: Where the worker wrote event traces before 15.0.2: a directory of the ADscan
#: logs root, outside every workspace. Named only so the migration can find it.
LEGACY_EVENT_TRACE_DIRNAME = "web-events"

#: A scan id may only name a file when it is one path segment of safe
#: characters. Every real id is a UUID; this refuses anything that could climb
#: out of the workspace or collide with another artifact.
_SAFE_SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class InvalidScanId(ValueError):
    """The scan id cannot be used as a file name."""


class InvalidWorkspaceName(ValueError):
    """The workspace name cannot be used as a directory name."""


def validate_scan_id(scan_id: str) -> str:
    """Return ``scan_id`` as a safe single path segment.

    Raises:
        InvalidScanId: it is empty, too long, carries a path separator, or is a
            relative-path component.
    """
    text = str(scan_id or "").strip()
    if text in {".", ".."} or not _SAFE_SCAN_ID.match(text):
        raise InvalidScanId("a scan id must be a short alphanumeric path segment")
    return text


def console_log_relpath(scan_id: str) -> str:
    """Workspace-relative path of one scan's transcript (``console/<id>.log``)."""
    return f"{CONSOLE_DIRNAME}/{validate_scan_id(scan_id)}{CONSOLE_LOG_SUFFIX}"


def console_dir(workspaces_root: str | Path, workspace: str) -> Path:
    """The transcript directory of one logical workspace.

    A ``.run_<logical>_<scanid>`` execution name is REFUSED rather than mapped:
    that directory is discarded at the end of the run, so a transcript written
    into it would disappear the moment the scan finished, and mapping it back
    cannot be trusted either (the convention truncates a long logical name, so
    the mapping would name a directory no workspace owns and put the transcript
    outside every workspace again). Callers resolve the logical name from the
    scan's record, which is what the platform's rows are keyed on anyway.

    Raises:
        InvalidWorkspaceName: the name is empty, not a single path segment, or
            an execution workspace name.
    """
    from adscan_core.execution_workspace import is_execution_workspace_name

    name = str(workspace or "").strip()
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise InvalidWorkspaceName("a workspace name must be a single path segment")
    if is_execution_workspace_name(name):
        raise InvalidWorkspaceName(
            "a console transcript belongs to the logical workspace, not a run directory"
        )
    return Path(workspaces_root) / name / CONSOLE_DIRNAME


def console_log_path(workspaces_root: str | Path, workspace: str, scan_id: str) -> Path:
    """Absolute path of one scan's transcript inside its logical workspace.

    Args:
        workspaces_root: The workspaces directory (host view in the worker,
            container view in the web backend; both bind-mount the same tree).
        workspace: The LOGICAL workspace name, never a ``.run_*`` execution one.
        scan_id: The scan's id.
    """
    return console_dir(workspaces_root, workspace) / (
        validate_scan_id(scan_id) + CONSOLE_LOG_SUFFIX
    )


def event_trace_path(workspaces_root: str | Path, workspace: str, scan_id: str) -> Path:
    """Absolute path of one scan's event trace inside its logical workspace.

    Same rules as :func:`console_log_path`: the LOGICAL workspace, never a
    ``.run_*`` one, and a scan id that is one safe path segment.
    """
    return console_dir(workspaces_root, workspace) / (
        validate_scan_id(scan_id) + EVENT_TRACE_SUFFIX
    )


def scan_console_files(workspaces_root: str | Path, workspace: str, scan_id: str) -> tuple[Path, ...]:
    """Every file this module places in a workspace for ONE scan.

    The transcript and the event trace. A scan delete removes exactly these, so
    a new per-scan file added here is removed with its scan for free.
    """
    return (
        console_log_path(workspaces_root, workspace, scan_id),
        event_trace_path(workspaces_root, workspace, scan_id),
    )


def is_console_transcript(relpath: str) -> bool:
    """Whether a workspace-relative path is one of this workspace's transcripts."""
    text = str(relpath or "").replace("\\", "/")
    return text.startswith(f"{CONSOLE_DIRNAME}/") and text.endswith(CONSOLE_LOG_SUFFIX)


# ── the engine's console transcript (the console's content source) ──────────

#: The engine's log directory inside a workspace.
ENGINE_LOGS_DIRNAME = "logs"
#: Per-scan transcripts of platform scans: ``logs/scans/<scan id>/``.
ENGINE_SCANS_DIRNAME = "scans"
#: The three console transcript levels and their files. The SSOT for the names:
#: the engine writes them (``adscan_core.output._transcript``), the console reads them.
TRANSCRIPT_LEVEL_FILES: dict[str, str] = {
    "normal": "adscan.log",
    "verbose": "adscan.verbose.log",
    "debug": "adscan.debug.log",
}
DEFAULT_TRANSCRIPT_LEVEL = "normal"


#: The agent-facing trace beside the three human files: the same stream as the
#: debug transcript, plain text, every line prefixed with time and level.
TRACE_FILENAME = "adscan.trace.log"

#: Written into every directory the engine writes transcripts to. Its presence
#: says the transcript files beside it hold secret references, never a secret
#: in clear, so the secret purge keeps (and scrubs) them instead of emptying
#: them. Transcript files found in a directory without it predate the format and
#: the engine moves them to :data:`TRANSCRIPT_LEGACY_DIRNAME` before writing.
TRANSCRIPT_FORMAT_MARKER_FILENAME = ".transcript-format"
TRANSCRIPT_FORMAT_MARKER = "adscan.console_transcript/1 secrets-as-references\n"
TRANSCRIPT_LEGACY_DIRNAME = "legacy"


def is_transcript_file_name(name: str) -> bool:
    """Whether ``name`` is a referenced-format transcript file (or one of its rotations)."""
    for base in (*TRANSCRIPT_LEVEL_FILES.values(), TRACE_FILENAME):
        if name == base:
            return True
        if name.startswith(base + ".") and name[len(base) + 1 :].isdigit():
            return True
    return False


def holds_referenced_transcripts(directory: str | Path) -> bool:
    """Whether ``directory`` carries the referenced-format marker."""
    return (Path(directory) / TRANSCRIPT_FORMAT_MARKER_FILENAME).is_file()


class InvalidTranscriptLevel(ValueError):
    """The level is not one of :data:`TRANSCRIPT_LEVEL_FILES`."""


def engine_transcript_relpath(scan_id: str, level: str = DEFAULT_TRANSCRIPT_LEVEL) -> str:
    """Workspace-relative path of one scan's engine transcript at ``level``."""
    if level not in TRANSCRIPT_LEVEL_FILES:
        raise InvalidTranscriptLevel(f"unknown transcript level: {level!r}")
    return (
        f"{ENGINE_LOGS_DIRNAME}/{ENGINE_SCANS_DIRNAME}/{validate_scan_id(scan_id)}/"
        f"{TRANSCRIPT_LEVEL_FILES[level]}"
    )


def engine_transcript_candidates(
    workspaces_root: str | Path,
    logical_workspace: str,
    scan_id: str,
    level: str = DEFAULT_TRANSCRIPT_LEVEL,
) -> tuple[Path, Path]:
    """Where one scan's engine transcript is, in the order to look.

    While the scan runs, the engine writes into the EXECUTION workspace
    (``.run_<logical>_<scanid>``); promotion then copies the directory into the
    LOGICAL workspace, where it stays (``logs/scans/`` accumulates across scans)
    and the execution copy is discarded. The bytes are the same in both, so a
    reader that loses the execution copy mid-read continues at the same offset
    in the logical one.

    Returns:
        ``(execution_path, logical_path)``.

    Raises:
        InvalidWorkspaceName / InvalidScanId / InvalidTranscriptLevel.
    """
    from adscan_core.execution_workspace import execution_workspace_name

    logical_dir = console_dir(workspaces_root, logical_workspace).parent
    relpath = engine_transcript_relpath(scan_id, level)
    execution = Path(workspaces_root) / execution_workspace_name(logical_dir.name, scan_id)
    return execution / relpath, logical_dir / relpath


def scan_transcript_dir(workspaces_root: str | Path, logical_workspace: str, scan_id: str) -> Path:
    """The logical workspace's directory holding one scan's engine transcripts."""
    logical_dir = console_dir(workspaces_root, logical_workspace).parent
    return logical_dir / ENGINE_LOGS_DIRNAME / ENGINE_SCANS_DIRNAME / validate_scan_id(scan_id)


# ── the pre-15.0.1 location ──────────────────────────────────────────────────


def legacy_console_dir(workspaces_root: str | Path) -> Path:
    """The directory transcripts were written to before 15.0.1."""
    return Path(workspaces_root) / LEGACY_CONSOLE_DIRNAME


def iter_legacy_console_logs(workspaces_root: str | Path) -> Iterator[tuple[str, Path]]:
    """Yield ``(scan id, path)`` for every transcript left at the old location."""
    directory = legacy_console_dir(workspaces_root)
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.is_file() or entry.suffix != CONSOLE_LOG_SUFFIX:
            continue
        try:
            yield validate_scan_id(entry.stem), entry
        except InvalidScanId:
            # Not something this code ever wrote; the sweep removes it below.
            yield "", entry


def legacy_event_trace_dir(logs_root: str | Path) -> Path:
    """The directory event traces were written to before 15.0.2."""
    return Path(logs_root) / LEGACY_EVENT_TRACE_DIRNAME


def iter_legacy_event_traces(logs_root: str | Path) -> Iterator[tuple[str, Path]]:
    """Yield ``(scan id, path)`` for every event trace left at the old location."""
    directory = legacy_event_trace_dir(logs_root)
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.is_file():
            continue
        if entry.suffix != CONSOLE_LOG_SUFFIX:
            yield "", entry
            continue
        try:
            yield validate_scan_id(entry.stem), entry
        except InvalidScanId:
            yield "", entry


def drop_legacy_event_trace_dir(logs_root: str | Path) -> bool:
    """Remove the old event-trace directory outright. Best-effort.

    Same reasoning as :func:`drop_legacy_console_dir`: what the migration could
    not attribute to a workspace belongs to no engagement the platform still
    knows, and it names a client's domains and accounts.
    """
    directory = legacy_event_trace_dir(logs_root)
    if not directory.exists():
        return True
    shutil.rmtree(directory, ignore_errors=True)
    return not directory.exists()


def drop_legacy_console_dir(workspaces_root: str | Path) -> bool:
    """Remove the old transcript directory outright. Best-effort.

    Returns whether it is gone afterwards. Used by the migration once every
    transcript it could attribute has been moved into its workspace: what is
    left belongs to a scan the platform no longer has a record of, and an
    unattributable transcript of cleartext client secrets outside every
    workspace is exactly what must not stay on the machine.
    """
    directory = legacy_console_dir(workspaces_root)
    if not directory.exists():
        return True
    shutil.rmtree(directory, ignore_errors=True)
    return not directory.exists()


__all__ = [
    "CONSOLE_DIRNAME",
    "CONSOLE_LOG_SUFFIX",
    "DEFAULT_TRANSCRIPT_LEVEL",
    "ENGINE_LOGS_DIRNAME",
    "ENGINE_SCANS_DIRNAME",
    "InvalidTranscriptLevel",
    "TRACE_FILENAME",
    "TRANSCRIPT_FORMAT_MARKER",
    "TRANSCRIPT_FORMAT_MARKER_FILENAME",
    "TRANSCRIPT_LEGACY_DIRNAME",
    "TRANSCRIPT_LEVEL_FILES",
    "holds_referenced_transcripts",
    "is_transcript_file_name",
    "engine_transcript_candidates",
    "engine_transcript_relpath",
    "scan_transcript_dir",
    "EVENT_TRACE_SUFFIX",
    "LEGACY_CONSOLE_DIRNAME",
    "LEGACY_EVENT_TRACE_DIRNAME",
    "InvalidScanId",
    "InvalidWorkspaceName",
    "console_dir",
    "console_log_path",
    "console_log_relpath",
    "drop_legacy_console_dir",
    "drop_legacy_event_trace_dir",
    "event_trace_path",
    "is_console_transcript",
    "iter_legacy_console_logs",
    "iter_legacy_event_traces",
    "legacy_console_dir",
    "legacy_event_trace_dir",
    "scan_console_files",
    "validate_scan_id",
]
