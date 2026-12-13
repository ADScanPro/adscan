"""The console transcript: what the terminal showed, written to the workspace logs.

``<workspace>/logs/`` holds three files that read like the operator's terminal,
ANSI colour included (``less -R`` or ``cat`` renders them as the screen did):

* ``adscan.log``: what a default run shows;
* ``adscan.verbose.log``: what the same run shows under ``--verbose``;
* ``adscan.debug.log``: what the same run shows under ``--debug``.

All three are written on every run, whatever flag the operator passed. The
terminal shows one level; the files always carry the three. A render belongs to
a SET of levels (its tiers): an ordinary ``print`` to all three, a
``print_info_verbose`` line to verbose and debug, a ``print_info_debug`` line to
debug only, and the generic "An error occurred" line that a default run shows in
place of the traceback to normal and verbose only.

Beside them, ``adscan.trace.log`` is the same stream for agents: every render
of every level, plain text, a wide fixed width with ASCII boxes, and each line
prefixed ``<UTC time> +<monotonic seconds>s <LEVEL> <SEVERITY>``, where LEVEL is
the lowest terminal level that shows the line (``NORMAL``, ``VERBOSE``,
``DEBUG``) and continuation lines of a block repeat the prefix with ``|``.
Rendered once per target from the same renderable: ANSI at the terminal's width
for the human files, plain and wide for the trace.

How a render reaches the transcript, one mechanism:

* every visible ``Console.print`` passes ``_TeeConsole.print``
  (:mod:`adscan_core.output._state`), which hands it here with the tiers of the
  render in progress (:func:`render_tiers`, default all three);
* a render the operator's level does not show is rendered here ONLY
  (:func:`shadow`, used by :func:`adscan_core.output._state.print_for_level`);
* ``logger.*`` records are rendered by a dedicated logging handler
  (``TranscriptLogHandler`` in :mod:`adscan_core.logging_config`) with tiers
  from the record level, exactly as the visible handler would show them; the
  visible handler's own render is :func:`suppressed` so nothing is written twice.

Where the files live is decided by :mod:`adscan_core.logging_config` (the same
place the log files go: the active workspace's ``logs/``, else the global log
of a maintenance command, else nowhere yet). What is rendered before that is
held in a bounded buffer and written when a directory appears.

A platform scan (``ADSCAN_SCAN_ID`` set) writes its three files under
``logs/scans/<scan id>/``, so a workspace keeps one transcript per scan; a CLI
run writes them in ``logs/`` itself.

Secrets: no transcript holds a captured password, hash, ticket or key in clear.
Every block passes the one masker (``telemetry.mask_secrets``) and each secret
it finds is written as a reference, ``‹secret:<id>›``
(:mod:`adscan_core.secret_references`), which a permitted operator can reveal
through the audited path while the workspace still stores the value. Users,
domains, hosts and IPs stay readable. The colour of the line is kept. Each
directory carries :data:`FORMAT_MARKER_FILENAME`, which tells the secret purge
these files hold no secret and are kept.
"""

from __future__ import annotations

import collections
import contextvars
import io
import os
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional

from rich.console import Console

from adscan_core import scan_console_log as _scl
from adscan_core.reporting import scan_origin as _scan_origin
from adscan_core.scan_console_log import TRANSCRIPT_LEVEL_FILES as _LEVEL_FILES

TIER_NORMAL = 0
TIER_VERBOSE = 1
TIER_DEBUG = 2

#: Written to the agent trace only (``adscan.trace.log``), never to a human file:
#: a record no terminal shows, such as the ``Exception rendered`` marker line.
TIER_TRACE = 3

ALL_TIERS: frozenset[int] = frozenset({TIER_NORMAL, TIER_VERBOSE, TIER_DEBUG})
TRACE_ONLY_TIERS: frozenset[int] = frozenset({TIER_TRACE})
#: Pseudo-tier: the render is kept out of the trace (added to a tier set).
TIER_NO_TRACE = -1
NO_TRACE_TIERS: frozenset[int] = frozenset({TIER_NO_TRACE})
#: Tiers that reach the trace: every level (it is the superset), plus trace-only.
_TRACE_TIERS: frozenset[int] = frozenset({TIER_NORMAL, TIER_VERBOSE, TIER_DEBUG, TIER_TRACE})
_HUMAN_TIERS: frozenset[int] = ALL_TIERS
VERBOSE_TIERS: frozenset[int] = frozenset({TIER_VERBOSE, TIER_DEBUG})
DEBUG_TIERS: frozenset[int] = frozenset({TIER_DEBUG})
#: What a default run shows instead of a debug-only render (the generic error line).
NON_DEBUG_TIERS: frozenset[int] = frozenset({TIER_NORMAL, TIER_VERBOSE})

#: File name per tier, from the SSOT the console reads too
#: (``adscan_core.scan_console_log.TRANSCRIPT_LEVEL_FILES``).
TRANSCRIPT_FILES: Dict[int, str] = {
    TIER_NORMAL: _LEVEL_FILES["normal"],
    TIER_VERBOSE: _LEVEL_FILES["verbose"],
    TIER_DEBUG: _LEVEL_FILES["debug"],
}
#: Size at which a file rotates (``.1`` .. ``.N``), and how many rotations are kept.
TRANSCRIPT_MAX_BYTES: Dict[int, int] = {
    TIER_NORMAL: 10 * 1024 * 1024,
    TIER_VERBOSE: 25 * 1024 * 1024,
    TIER_DEBUG: 50 * 1024 * 1024,
}
TRANSCRIPT_BACKUPS = 5

#: The agent trace: the debug transcript's stream, rendered for machines. Plain
#: text, a wide fixed width (no value cut at the terminal's width), ASCII boxes,
#: every line prefixed with the wall-clock time, the monotonic seconds since the
#: process started (ADscan steps the host clock to the DC, so wall time can
#: jump) and the level. Rotates at :data:`TRACE_MAX_BYTES`.
TRACE_FILENAME = _scl.TRACE_FILENAME
TRACE_WIDTH = 220
TRACE_MAX_BYTES = 50 * 1024 * 1024
_PROCESS_START_MONOTONIC = time.monotonic()

#: Blocks held before a log directory exists (the pre-workspace preamble).
_PRE_ROUTE_CAPACITY = 20000

#: Private keyword a deferred ``print`` carries so its replay keeps the tiers it
#: was printed with (background threads, the operator hold, a Live view).
TRANSCRIPT_STATE_KW = "_adscan_transcript_state"

_tiers_var: contextvars.ContextVar[Optional[frozenset]] = contextvars.ContextVar(
    "adscan_transcript_tiers", default=None
)
_suppressed_var: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "adscan_transcript_suppressed", default=False
)
_shadow_var: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "adscan_transcript_shadow", default=False
)

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


# ---------------------------------------------------------------------------
# Render context
# ---------------------------------------------------------------------------


@contextmanager
def render_tiers(tiers: frozenset) -> Iterator[None]:
    """Tag the renders of the block as belonging to ``tiers`` (visible ones too)."""
    token = _tiers_var.set(frozenset(tiers))
    try:
        yield
    finally:
        _tiers_var.reset(token)


@contextmanager
def shadow(tiers: frozenset) -> Iterator[None]:
    """Render the block into the transcript ONLY: not on screen, not in telemetry."""
    tiers_token = _tiers_var.set(frozenset(tiers))
    shadow_token = _shadow_var.set(True)
    try:
        yield
    finally:
        _shadow_var.reset(shadow_token)
        _tiers_var.reset(tiers_token)


@contextmanager
def suppressed() -> Iterator[None]:
    """The block's renders are already recorded by another path: do not record them."""
    token = _suppressed_var.set(True)
    try:
        yield
    finally:
        _suppressed_var.reset(token)


@contextmanager
def isolated_render() -> Iterator[None]:
    """Render the block as if no other render were in progress on this thread.

    For code that runs INSIDE a render it interrupted: a signal handler runs on
    the main thread at the next bytecode, with that thread's context variables
    and thread-local state, so its output would otherwise inherit a transcript
    shadow (debug file only, never the screen), a suppression, or the
    reentrancy guard of a capture in progress (recorded nowhere). Restored on
    exit, so the interrupted render resumes exactly where it was.
    """
    tiers_token = _tiers_var.set(None)
    suppressed_token = _suppressed_var.set(False)
    shadow_token = _shadow_var.set(False)
    was_capturing = getattr(_capturing, "active", False)
    _capturing.active = False
    try:
        yield
    finally:
        _capturing.active = was_capturing
        _shadow_var.reset(shadow_token)
        _suppressed_var.reset(suppressed_token)
        _tiers_var.reset(tiers_token)


def shadow_active() -> bool:
    """True inside :func:`shadow` (the render is for the transcript only)."""
    return _shadow_var.get()


def current_tiers() -> frozenset:
    """Tiers of the render in progress (all three unless a context says otherwise)."""
    return _tiers_var.get() or ALL_TIERS


def current_state() -> Optional[tuple[frozenset, bool]]:
    """The render state to carry with a deferred print, or None for the default."""
    tiers = _tiers_var.get()
    is_suppressed = _suppressed_var.get()
    if tiers is None and not is_suppressed:
        return None
    return (tiers or ALL_TIERS, is_suppressed)


@contextmanager
def applied_state(state: Optional[tuple[frozenset, bool]]) -> Iterator[None]:
    """Re-enter a state captured by :func:`current_state` (a deferred print's replay)."""
    if not state:
        yield
        return
    tiers, is_suppressed = state
    tiers_token = _tiers_var.set(frozenset(tiers))
    suppressed_token = _suppressed_var.set(bool(is_suppressed))
    try:
        yield
    finally:
        _suppressed_var.reset(suppressed_token)
        _tiers_var.reset(tiers_token)


# ---------------------------------------------------------------------------
# Rendering and masking
# ---------------------------------------------------------------------------

_render_lock = threading.RLock()
_render_console: Optional[Console] = None
_capturing = threading.local()


def render_console() -> Console:
    """The off-screen console every transcript block is rendered with.

    Always colour (truecolor), never a terminal of its own: it writes into a
    buffer that is read and cleared per block. Built here, not through the
    shared console, because it must never reach the screen or the telemetry.
    """
    global _render_console
    if _render_console is None:
        from adscan_core.theme import ADSCAN_THEME  # noqa: PLC0415

        _render_console = Console(
            file=io.StringIO(),
            force_terminal=True,
            force_interactive=False,
            force_jupyter=False,
            color_system="truecolor",
            theme=ADSCAN_THEME,
            legacy_windows=False,
            width=160,
            record=False,
            soft_wrap=False,
        )
    return _render_console


class _AsciiBuffer(io.StringIO):
    """A buffer Rich reads as an ASCII terminal: boxes are drawn with ASCII."""

    encoding = "ascii"


_trace_console_instance: Optional[Console] = None


def _trace_console() -> Console:
    global _trace_console_instance
    if _trace_console_instance is None:
        from adscan_core.theme import ADSCAN_THEME  # noqa: PLC0415

        _trace_console_instance = Console(
            file=_AsciiBuffer(),
            force_terminal=False,
            force_interactive=False,
            force_jupyter=False,
            color_system=None,
            no_color=True,
            theme=ADSCAN_THEME,
            legacy_windows=False,
            width=TRACE_WIDTH,
            record=False,
            soft_wrap=False,
        )
    return _trace_console_instance


def _render_trace(args: tuple[Any, ...], kwargs: Dict[str, Any]) -> str:
    """Render one ``print`` for the trace: plain, wide, ASCII boxes."""
    console = _trace_console()
    with _render_lock:
        buffer = _AsciiBuffer()
        console.file = buffer
        console.width = TRACE_WIDTH
        console.print(*args, **kwargs)
        return _ANSI_RE.sub("", buffer.getvalue())


def _render_ansi(args: tuple[Any, ...], kwargs: Dict[str, Any], width: Optional[int]) -> str:
    console = render_console()
    with _render_lock:
        buffer = io.StringIO()
        console.file = buffer
        if width and width > 0:
            console.width = int(width)
        console.print(*args, **kwargs)
        return buffer.getvalue()


# Placeholders a detected secret becomes while the block is masked: one
# supplementary private-use code point carrying the secret's index, then filler
# code points up to the secret's length (the masker needs length-preserving
# replacements). They are turned into ``‹secret:<id>›`` once the coloured lines
# are rebuilt. Rendered terminal output never contains these code points.
_PLACEHOLDER_BASE = 0xF0000
_PLACEHOLDER_MAX = 0xFFFFD
_FILLER = "\U00100000"
_PLACEHOLDER_RUN_RE = re.compile(
    "([\U000F0000-\U000FFFFD])((?:\U00100000|\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\))*)"
)
_ANSI_ONLY_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _is_placeholder_char(char: str) -> bool:
    return char == _FILLER or _PLACEHOLDER_BASE <= ord(char) <= _PLACEHOLDER_MAX


class _ReferencePolicy:
    """Replacement policy for one block: remember each secret, leave a placeholder."""

    def __init__(self) -> None:
        self.values: list[str] = []

    def _restore(self, text: str) -> str:
        out: list[str] = []
        for char in text:
            if char == _FILLER:
                continue
            code = ord(char)
            if _PLACEHOLDER_BASE <= code <= _PLACEHOLDER_MAX:
                index = code - _PLACEHOLDER_BASE
                out.append(self.values[index] if index < len(self.values) else "")
            else:
                out.append(char)
        return "".join(out)

    def __call__(self, value: str, _data_type: str) -> str:
        if value and all(_is_placeholder_char(c) for c in value):
            return value  # already a placeholder (a later detector saw it again)
        original = self._restore(value) if any(_is_placeholder_char(c) for c in value) else value
        index = len(self.values)
        if _PLACEHOLDER_BASE + index > _PLACEHOLDER_MAX:
            return _FILLER * len(value)
        self.values.append(original)
        return chr(_PLACEHOLDER_BASE + index) + _FILLER * (len(value) - 1)

    def to_references(self, text: str, key: Optional[bytes]) -> str:
        from adscan_core.secret_references import format_reference  # noqa: PLC0415

        def _swap(match: re.Match[str]) -> str:
            index = ord(match.group(1)) - _PLACEHOLDER_BASE
            value = self.values[index] if index < len(self.values) else ""
            escapes = "".join(_ANSI_ONLY_RE.findall(match.group(2)))
            return format_reference(key, value) + escapes

        text = _PLACEHOLDER_RUN_RE.sub(_swap, text)
        # Continuation fragments of a secret wrapped across lines carry only
        # fillers: the reference was written where the secret began.
        return text.replace(_FILLER, "")


def _mask_secrets(plain: str, policy: Optional[_ReferencePolicy] = None) -> str:
    from adscan_core.telemetry import mask_secrets  # noqa: PLC0415

    return mask_secrets(plain, replacement=policy)


def _realign(ansi_line: str, stripped_line: str, masked_line: str) -> str:
    """Apply the plain-text masking edits to a coloured line, keeping its escapes."""
    insert_before: Dict[int, str] = {}
    drop: set[int] = set()
    matcher = SequenceMatcher(None, stripped_line, masked_line, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if j2 > j1:
            insert_before[i1] = insert_before.get(i1, "") + masked_line[j1:j2]
        drop.update(range(i1, i2))
    out: list[str] = []
    index = 0
    position = 0
    for match in _ANSI_RE.finditer(ansi_line):
        for char in ansi_line[position : match.start()]:
            if index in insert_before:
                out.append(insert_before.pop(index))
            if index not in drop:
                out.append(char)
            index += 1
        out.append(match.group(0))
        position = match.end()
    for char in ansi_line[position:]:
        if index in insert_before:
            out.append(insert_before.pop(index))
        if index not in drop:
            out.append(char)
        index += 1
    for key in sorted(insert_before):
        out.append(insert_before[key])
    return "".join(out)


def mask_rendered(ansi: str, key: Optional[bytes] = None) -> str:
    """Replace secrets in a rendered ANSI block with references; remove the markers.

    The secret detectors (``telemetry.mask_secrets``, the one masker) run on the
    plain text, some of them over a whole table, and their edits are applied
    back onto the coloured lines, so a value split by colour codes is caught
    too. Each secret becomes ``‹secret:<id>›`` keyed by ``key``
    (:mod:`adscan_core.secret_references`); without a key it becomes the
    unresolvable ``‹secret›``. Fail-closed: if masking raises, the block is
    withheld rather than written in clear.
    """
    from adscan_core.sensitive import strip_sensitive_markers  # noqa: PLC0415

    # The masker drops trailing newlines; keep them aside so the block's line
    # structure (and the newline Rich ends every print with) survives.
    body = ansi.rstrip("\n")
    tail = ansi[len(body):]
    plain = _ANSI_RE.sub("", body)
    policy = _ReferencePolicy()
    try:
        masked = _mask_secrets(plain, policy) if plain.strip() else strip_sensitive_markers(plain)
    except Exception as exc:  # noqa: BLE001 — fail closed, never raw
        return f"<output withheld: secret masking unavailable ({type(exc).__name__})>\n"
    clean_ansi = strip_sensitive_markers(body)
    stripped = strip_sensitive_markers(plain)
    if masked == stripped:
        return clean_ansi + tail
    ansi_lines = clean_ansi.split("\n")
    stripped_lines = stripped.split("\n")
    masked_lines = masked.split("\n")
    if not (len(ansi_lines) == len(stripped_lines) == len(masked_lines)):
        # A detector changed the line structure: keep the masked text, lose colour.
        return policy.to_references(masked, key) + tail
    out = [
        line if before == after else _realign(line, before, after)
        for line, before, after in zip(ansi_lines, stripped_lines, masked_lines)
    ]
    return policy.to_references("\n".join(out), key) + tail


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

FORMAT_MARKER_FILENAME = _scl.TRANSCRIPT_FORMAT_MARKER_FILENAME
FORMAT_MARKER = _scl.TRANSCRIPT_FORMAT_MARKER
LEGACY_DIRNAME = _scl.TRANSCRIPT_LEGACY_DIRNAME
#: Per-scan transcripts of a platform scan: ``logs/scans/<scan id>/``.
SCANS_DIRNAME = _scl.ENGINE_SCANS_DIRNAME
# The ``ADSCAN_SCAN_ID`` name lives once, in adscan_core.reporting.scan_origin.
SCAN_ID_ENV = _scan_origin.SCAN_ID_ENV
is_transcript_file_name = _scl.is_transcript_file_name


def _claim_directory(directory: Path) -> None:
    """Make ``directory`` a referenced-format transcript directory.

    Any transcript file already there without the marker predates the format
    and may hold secrets in clear: it is moved to ``legacy/`` (which the secret
    purge keeps emptying) before the first write.
    """
    marker = directory / FORMAT_MARKER_FILENAME
    if marker.exists():
        return
    directory.mkdir(parents=True, exist_ok=True)
    try:
        entries = list(directory.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if entry.is_file() and is_transcript_file_name(entry.name):
            legacy = directory / LEGACY_DIRNAME
            legacy.mkdir(parents=True, exist_ok=True)
            try:
                entry.replace(legacy / entry.name)
            except OSError:
                try:
                    entry.unlink()
                except OSError:
                    pass
    marker.write_text(FORMAT_MARKER, encoding="utf-8")


class _RotatingTextFile:
    """An append-only text file rotated at a size bound (``name.1`` .. ``name.N``)."""

    def __init__(self, path: Path, max_bytes: int, backups: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.backups = backups
        self._handle: Optional[io.TextIOBase] = None

    def _open(self) -> io.TextIOBase:
        if self._handle is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = open(self.path, "a", encoding="utf-8", newline="")  # noqa: SIM115
        return self._handle

    def write(self, text: str) -> None:
        handle = self._open()
        handle.write(text)
        handle.flush()
        try:
            size = handle.tell()
        except (OSError, ValueError):
            return
        if size >= self.max_bytes:
            self._rotate()

    def _rotate(self) -> None:
        self.close()
        for index in range(self.backups - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{index}")
            if source.exists():
                source.replace(self.path.with_name(f"{self.path.name}.{index + 1}"))
        if self.path.exists():
            self.path.replace(self.path.with_name(f"{self.path.name}.1"))

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass


#: What the directory resolver returns: the log directory, and the workspace
#: root it belongs to (None for the global log of a maintenance command).
LogTarget = tuple[Path, Optional[Path]]


def transcript_directory(log_dir: Path, scan_id: Optional[str] = None) -> Path:
    """Where the transcript of a run goes inside ``log_dir``.

    ``logs/scans/<scan id>/`` for a platform scan (``ADSCAN_SCAN_ID`` set), so a
    workspace keeps one transcript per scan and the console can show any one of
    them; ``logs/`` itself for a CLI run.
    """
    raw = os.environ.get(SCAN_ID_ENV, "") if scan_id is None else scan_id
    raw = str(raw or "").strip()
    if not raw:
        return log_dir
    try:
        from adscan_core.scan_console_log import validate_scan_id  # noqa: PLC0415

        return log_dir / SCANS_DIRNAME / validate_scan_id(raw)
    except Exception:  # noqa: BLE001 — an unusable id keeps the CLI layout
        return log_dir


class _Block:
    """One render, as the human files and the trace receive it (both unmasked yet)."""

    __slots__ = ("tiers", "display", "ansi", "trace", "label", "wall", "mono", "continuation")

    def __init__(
        self,
        tiers: frozenset,
        ansi: Optional[str],
        trace: Optional[str],
        label: str,
        *,
        continuation: bool = False,
        display: Optional[frozenset] = None,
    ) -> None:
        self.tiers = frozenset(tiers)
        self.display = frozenset(display) if display else self.tiers
        self.ansi = ansi
        self.trace = trace
        self.label = label
        self.wall = datetime.now(timezone.utc)
        self.mono = time.monotonic() - _PROCESS_START_MONOTONIC
        self.continuation = continuation


def _display_level(tiers: frozenset) -> str:
    """The lowest terminal level that shows a render (a trace-only line reads DEBUG)."""
    if TIER_NORMAL in tiers:
        return "NORMAL"
    if TIER_VERBOSE in tiers:
        return "VERBOSE"
    return "DEBUG"


def _trace_lines(block: _Block, text: str, line_open: bool) -> str:
    """Prefix a masked trace block, every line of it.

    ``<iso> +<mono>s <LEVEL> <SEVERITY>  text`` on the first line and the same
    prefix with ``|`` on each continuation, so a filter on the level column
    (``grep -E '^\\S+ \\S+ NORMAL '``) never keeps half a panel.
    """
    if block.continuation and line_open:
        return text
    stamp = block.wall.strftime("%Y-%m-%dT%H:%M:%S.") + f"{block.wall.microsecond // 1000:03d}Z"
    base = f"{stamp} +{block.mono:.3f}s {_display_level(block.display):<7} {block.label:<7}"
    head = base + "   "
    cont = base + " | "
    ends_open = not text.endswith("\n")
    lines = [line.rstrip() for line in (text[:-1] if not ends_open else text).split("\n")]
    out = head + lines[0]
    for line in lines[1:]:
        out += "\n" + cont + line
    prefix = "\n" if line_open else ""
    return prefix + out + ("" if ends_open else "\n")


class _TranscriptSink:
    """The files of one transcript directory (three human files and the trace),
    plus the pre-directory buffer."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._target: Optional[LogTarget] = None
        self._dir: Optional[Path] = None
        self._key: Optional[bytes] = None
        self._files: Dict[Any, _RotatingTextFile] = {}
        # Unmasked blocks rendered before a directory exists: masked when
        # written, with the key of the workspace they land in. Memory only.
        self._pending: "collections.deque[_Block]" = collections.deque(
            maxlen=_PRE_ROUTE_CAPACITY
        )
        # Whether the last write of each file ended mid-line (a prompt waiting).
        self._open_line: Dict[Any, bool] = {}

    def _resolve(self) -> Optional[LogTarget]:
        resolver = _DIR_RESOLVER
        if resolver is None:
            return None
        try:
            return resolver()
        except Exception:  # noqa: BLE001
            return None

    def _switch(self, target: Optional[LogTarget]) -> None:
        if target == self._target:
            return
        self.close_files()
        self._target = target
        self._dir = None
        self._key = None
        if target is None:
            return
        log_dir, workspace_root = target
        directory = transcript_directory(Path(log_dir))
        try:
            _claim_directory(directory)
        except OSError:
            self._target = None
            return
        from adscan_core.secret_references import reference_key_for_workspace  # noqa: PLC0415

        self._key = reference_key_for_workspace(workspace_root)
        self._dir = directory

    def close_files(self) -> None:
        with self._lock:
            for handle in self._files.values():
                handle.close()
            self._files = {}

    def _file(self, which: Any) -> _RotatingTextFile:
        handle = self._files.get(which)
        if handle is None:
            assert self._dir is not None
            if which == "trace":
                handle = _RotatingTextFile(
                    self._dir / TRACE_FILENAME, TRACE_MAX_BYTES, TRANSCRIPT_BACKUPS
                )
            else:
                handle = _RotatingTextFile(
                    self._dir / TRANSCRIPT_FILES[which],
                    TRANSCRIPT_MAX_BYTES[which],
                    TRANSCRIPT_BACKUPS,
                )
            self._files[which] = handle
        return handle

    def _write_file(self, which: Any, text: str) -> None:
        try:
            self._file(which).write(text)
            self._open_line[which] = not text.endswith("\n")
        except Exception:  # noqa: BLE001 — a log file must never break the run
            pass

    def _write_now(self, block: _Block) -> None:
        human = sorted(block.tiers & _HUMAN_TIERS)
        if human and block.ansi:
            text = mask_rendered(block.ansi, self._key)
            for tier in human:
                self._write_file(tier, text)
        if block.tiers & _TRACE_TIERS and TIER_NO_TRACE not in block.tiers and block.trace is not None:
            masked = mask_rendered(block.trace, self._key)
            self._write_file(
                "trace", _trace_lines(block, masked, bool(self._open_line.get("trace")))
            )

    def _drain(self) -> None:
        if self._pending:
            pending = list(self._pending)
            self._pending.clear()
            for held in pending:
                self._write_now(held)

    def write(self, block: _Block) -> None:
        if not block.tiers or not (block.ansi or block.trace):
            return
        with self._lock:
            self._switch(self._resolve())
            if self._dir is None:
                self._pending.append(block)
                text = block.ansi or block.trace or ""
                for tier in block.tiers & _HUMAN_TIERS:
                    self._open_line[tier] = not text.endswith("\n")
                return
            self._drain()
            self._write_now(block)

    def line_open(self, which: Any) -> bool:
        with self._lock:
            return bool(self._open_line.get(which))

    def flush_pending(self) -> None:
        """Write what the buffer holds if a directory is now active."""
        with self._lock:
            self._switch(self._resolve())
            if self._dir is not None:
                self._drain()

    def discard_pending(self) -> None:
        with self._lock:
            self._pending.clear()


_SINK = _TranscriptSink()
_DIR_RESOLVER: Optional[Callable[[], Optional[LogTarget]]] = None


def set_directory_resolver(resolver: Optional[Callable[[], Optional[LogTarget]]]) -> None:
    """Install the function that says where the log files go right now.

    :mod:`adscan_core.logging_config` installs it: the transcript follows the
    log files (the workspace's ``logs/``, else the global log of a maintenance
    command, else the pre-directory buffer). It returns ``(log_dir,
    workspace_root)``; the workspace root keys the secret references.
    """
    global _DIR_RESOLVER
    _DIR_RESOLVER = resolver


def close_files() -> None:
    """Close the open transcript files (a workspace is being detached or removed)."""
    with _SINK._lock:
        _SINK.close_files()
        _SINK._target = None
        _SINK._dir = None


def flush_pending() -> None:
    """Write the buffered blocks once a log directory is active."""
    _SINK.flush_pending()


def discard_pending() -> None:
    """Drop what was rendered before any log directory existed."""
    _SINK.discard_pending()


# ---------------------------------------------------------------------------
# Capture entry points
# ---------------------------------------------------------------------------


def _reentrant() -> bool:
    return bool(getattr(_capturing, "active", False))


def _default_label(_tiers: frozenset) -> str:
    """Severity column of a console render: unknown (a logger record carries its own)."""
    return "-"


def capture_print(
    args: tuple[Any, ...],
    kwargs: Dict[str, Any],
    *,
    tiers: Optional[frozenset] = None,
    width: Optional[int] = None,
    label: Optional[str] = None,
    trace_text: Optional[str] = None,
    display_tiers: Optional[frozenset] = None,
) -> None:
    """Render one ``print`` call into the transcript and the trace. Never raises.

    ``trace_text`` replaces the trace rendering (a logger record writes its
    message as one plain line, not a padded log table); ``display_tiers`` is the
    level set the trace's level column reports when it differs from ``tiers``.

    Rendered once per target from the same renderable: ANSI at the terminal's
    width for the human files, plain and wide for the trace. ``tiers`` defaults
    to the render context (:func:`current_tiers`). A call made while the block
    is :func:`suppressed`, or a Live refresh tick (control codes only), records
    nothing.
    """
    if _suppressed_var.get() or _reentrant():
        return
    try:
        from rich.control import Control  # noqa: PLC0415

        if args and all(isinstance(arg, Control) for arg in args):
            return
    except Exception:  # noqa: BLE001
        pass
    _capturing.active = True
    try:
        block_tiers = frozenset(tiers or current_tiers())
        ansi = _render_ansi(args, kwargs, width) if block_tiers & _HUMAN_TIERS else None
        wants_trace = bool(block_tiers & _TRACE_TIERS) and TIER_NO_TRACE not in block_tiers
        trace = None
        if wants_trace:
            trace = trace_text if trace_text is not None else _render_trace(args, kwargs)
        if not ansi and not trace:
            return
        _SINK.write(
            _Block(
                block_tiers,
                ansi,
                trace,
                label or _default_label(block_tiers),
                display=display_tiers,
            )
        )
    except Exception:  # noqa: BLE001 — the transcript must never break the run
        pass
    finally:
        _capturing.active = False


def capture_text(
    text: str,
    *,
    tiers: Optional[frozenset] = None,
    label: Optional[str] = None,
    continuation: bool = False,
) -> None:
    """Record text that reached the terminal without a Rich ``print`` (already final)."""
    if not text or _suppressed_var.get() or _reentrant():
        return
    _capturing.active = True
    try:
        block_tiers = frozenset(tiers or current_tiers())
        _SINK.write(
            _Block(
                block_tiers,
                text,
                _ANSI_RE.sub("", text),
                label or _default_label(block_tiers),
                continuation=continuation,
            )
        )
    except Exception:  # noqa: BLE001
        pass
    finally:
        _capturing.active = False


def record_prompt_answer(question: str, answer: str, *, password: bool = False) -> None:
    """Record an interactive question and the answer the operator gave.

    A Rich prompt already printed its question (no newline) through the console,
    so only the answer the terminal echoed is appended. A Questionary prompt
    draws outside the console, so its final line (``? question answer``) is
    written whole. A password answer is never echoed by either.
    """
    shown = "" if password else str(answer or "")
    try:
        from rich.text import Text  # noqa: PLC0415

        if _SINK.line_open(TIER_DEBUG):
            capture_text(f"{shown}\n", tiers=ALL_TIERS, continuation=True)
            return
        line = Text.assemble(
            ("? ", "bold #1B97A1"),
            (str(question or "").strip(), "bold"),
            " ",
            (shown, "#1B97A1"),
        )
        capture_print((line,), {}, tiers=ALL_TIERS, label="PROMPT")
    except Exception:  # noqa: BLE001
        pass


__all__ = [
    "ALL_TIERS",
    "DEBUG_TIERS",
    "NON_DEBUG_TIERS",
    "TIER_DEBUG",
    "TIER_NORMAL",
    "NO_TRACE_TIERS",
    "TIER_NO_TRACE",
    "TIER_TRACE",
    "TRACE_FILENAME",
    "TRACE_ONLY_TIERS",
    "TIER_VERBOSE",
    "TRANSCRIPT_FILES",
    "TRANSCRIPT_STATE_KW",
    "VERBOSE_TIERS",
    "applied_state",
    "capture_print",
    "capture_text",
    "close_files",
    "current_state",
    "current_tiers",
    "discard_pending",
    "FORMAT_MARKER_FILENAME",
    "LEGACY_DIRNAME",
    "SCANS_DIRNAME",
    "flush_pending",
    "is_transcript_file_name",
    "mask_rendered",
    "transcript_directory",
    "record_prompt_answer",
    "render_console",
    "render_tiers",
    "set_directory_resolver",
    "shadow",
    "isolated_render",
    "shadow_active",
    "suppressed",
]
