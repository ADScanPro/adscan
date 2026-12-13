"""What the platform's Live Console reads, and how: the engine's transcript.

The console shows one scan's engine console transcript
(``logs/scans/<scan id>/adscan.log`` / ``.verbose`` / ``.debug``,
:mod:`adscan_core.output._transcript`), the one writer of what the operator's
terminal showed. Its secrets are references (``‹secret:<id>›``), so what the
console streams, replays and offers for download holds none in clear; a
permitted viewer reveals them through the audited path
(:func:`adscan_core.workspace_sealing_reveal.reveal_secret_references`).

While the scan runs the engine writes into the EXECUTION workspace; promotion
copies the directory into the LOGICAL workspace and the execution copy is then
discarded. :func:`current_transcript_path` answers "where is it now", and a
tailing reader keeps its byte offset across the switch (the bytes are the same).

What never reaches the engine (the launcher refusing a flag, an image that does
not start) is in the worker's event trace (``console/<scan id>.events.log``) as
``stderr_non_json`` lines; :func:`launcher_lines` returns them.

Stdlib only: the web backend imports it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from adscan_core.scan_console_log import (
    DEFAULT_TRANSCRIPT_LEVEL,
    TRANSCRIPT_LEVEL_FILES,
    console_log_path,
    engine_transcript_candidates,
    event_trace_path,
)

__all__ = [
    "LAUNCHER_STAGE",
    "TranscriptTail",
    "current_transcript_path",
    "has_legacy_console_capture",
    "launcher_lines",
    "normalize_level",
    "read_transcript",
]

#: The event-trace stage carrying a line the launcher or the engine wrote to
#: stderr outside the engine's console (written by the worker).
LAUNCHER_STAGE = "stderr_non_json"
_MAX_LAUNCHER_LINES = 500
_READ_CHUNK = 256 * 1024


def normalize_level(level: Optional[str]) -> str:
    """A transcript level the console accepts (unknown values read as the default)."""
    text = str(level or "").strip().lower()
    return text if text in TRANSCRIPT_LEVEL_FILES else DEFAULT_TRANSCRIPT_LEVEL


def current_transcript_path(
    workspaces_root: str | Path, logical_workspace: str, scan_id: str, level: str
) -> Optional[Path]:
    """The transcript file to read right now: the execution copy while it exists, else the logical one."""
    execution, logical = engine_transcript_candidates(
        workspaces_root, logical_workspace, scan_id, normalize_level(level)
    )
    if execution.is_file():
        return execution
    if logical.is_file():
        return logical
    return None


def read_transcript(
    workspaces_root: str | Path, logical_workspace: str, scan_id: str, level: str
) -> str:
    """The whole transcript of one scan at ``level`` (empty when there is none)."""
    path = current_transcript_path(workspaces_root, logical_workspace, scan_id, level)
    if path is None:
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


class TranscriptTail:
    """Read a growing transcript incrementally, across the execution→logical switch.

    ``read()`` returns the text appended since the previous call. The offset is
    kept when the file the scan writes moves from the execution workspace to the
    logical one (promotion copies the same bytes). A file shorter than the
    offset was rotated: reading restarts at its beginning.
    """

    def __init__(
        self, workspaces_root: str | Path, logical_workspace: str, scan_id: str, level: str
    ) -> None:
        self._root = workspaces_root
        self._workspace = logical_workspace
        self._scan_id = scan_id
        self._level = normalize_level(level)
        self.offset = 0

    def read(self) -> str:
        path = current_transcript_path(self._root, self._workspace, self._scan_id, self._level)
        if path is None:
            return ""
        try:
            size = path.stat().st_size
            if size < self.offset:
                self.offset = 0
            if size == self.offset:
                return ""
            with path.open("rb") as handle:
                handle.seek(self.offset)
                data = handle.read(_READ_CHUNK)
        except OSError:
            return ""
        # Never split a UTF-8 sequence: an incomplete tail waits for the next read.
        text, cut = _decode_complete(data)
        self.offset += cut
        return text


def _decode_complete(data: bytes) -> tuple[str, int]:
    """Decode the longest prefix of ``data`` that ends on a character boundary."""
    for cut in range(len(data), max(len(data) - 4, 0) - 1, -1):
        try:
            return data[:cut].decode("utf-8"), cut
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace"), len(data)


def launcher_lines(workspaces_root: str | Path, logical_workspace: str, scan_id: str) -> list[str]:
    """Lines written outside the engine's console (launcher, early failures), in order."""
    try:
        path = event_trace_path(workspaces_root, logical_workspace, scan_id)
        raw = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return []
    lines: list[str] = []
    for line in raw.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("stage") != LAUNCHER_STAGE:
            continue
        details = entry.get("details")
        text = details.get("line") if isinstance(details, dict) else None
        if isinstance(text, str) and text.strip():
            lines.append(text.rstrip())
            if len(lines) >= _MAX_LAUNCHER_LINES:
                break
    return lines


def has_legacy_console_capture(workspaces_root: str | Path, logical_workspace: str, scan_id: str) -> bool:
    """Whether the scan only has the raw terminal capture platform scans wrote before the transcript."""
    try:
        path = console_log_path(workspaces_root, logical_workspace, scan_id)
    except ValueError:
        return False
    return path.is_file() and path.stat().st_size > 0
