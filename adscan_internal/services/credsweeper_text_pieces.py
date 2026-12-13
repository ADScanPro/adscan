"""Scan a large text file in bounded pieces, so memory does not follow its size.

CredSweeper reads a file whole: the bytes, the decoded text and the list of its
lines are held together, about three times the file size, and a worker keeps
them until its whole share of the files is done. A log file of one gigabyte on a
client's share needs more than three gigabytes of memory, so the content review
of shares ended the process on a real engagement. Skipping large files is not an
answer either: they are exactly where credentials get written.

A text file above :data:`PIECE_THRESHOLD_BYTES` is therefore fed to the scanner
as a sequence of piece files, each holding about :data:`PIECE_BYTES` of the
original's lines, written one batch at a time into a scratch directory and
removed once scanned. Memory per file is then bounded by the piece size, never by
the file size, and every line of the file is still scanned.

What a secret needs from its surroundings, and how a piece provides it:

* **Line-local rules** (almost all of them) see a line on its own. A piece cuts
  only between lines, so a line is never split by a piece boundary.
* **Multi-line rules** look up to ten lines around the matching line
  (``MultiPattern.MAX_SEARCH_MARGIN``), and a PEM key block is followed for up to
  two hundred lines after its ``-----BEGIN`` line (``PemKeyDetector``). Each piece
  carries :data:`CONTEXT_LINES_BEFORE` lines before the lines it OWNS and
  :data:`CONTEXT_LINES_AFTER` lines after them. A finding is kept only from the
  piece that owns its line, so a finding is reported once and a PEM block that
  starts near the end of a piece is still read to its end.
* **A line longer than** :data:`MAX_LINE_SEGMENT_CHARS` (a minified file, a
  dump with no line breaks) is cut into segments that overlap by
  :data:`SEGMENT_OVERLAP_CHARS`, longer than the scanner's own line window, so a
  value that straddles a cut is whole in one of the two segments. Every segment
  reports the original line number.

Line numbers follow the scanner's own rule (``\\r\\n``, ``\\r`` and ``\\n`` all end
a line), so a finding names the original file and the line a person opens. A
UTF-16 file is decoded as it is read and its pieces are written as UTF-8, so a
cut can never land between the two bytes of one character.

Pure stdlib, no I/O beyond the source file and the scratch directory; Linux and
Windows alike.
"""

from __future__ import annotations

import bisect
import codecs
import os
import re
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

#: Bytes of the original a piece owns (its context lines come on top).
PIECE_BYTES = 4 * 1024 * 1024

#: A text file larger than this is scanned in pieces; smaller files are read
#: whole, which is already bounded by this size.
PIECE_THRESHOLD_BYTES = PIECE_BYTES

#: Lines of context before the owned lines (multi-line rules look ten lines back).
CONTEXT_LINES_BEFORE = 16

#: Lines of context after the owned lines (a PEM block is followed 200 lines on).
CONTEXT_LINES_AFTER = 216

#: Ceiling on the characters a context region may hold, whatever its line count:
#: a PEM block is at most 32,000 characters and a multi-line pair sits on ten
#: lines, so more context than this adds memory and nothing the rules can use.
CONTEXT_MAX_CHARS = 256 * 1024

#: A line longer than this is cut into overlapping segments.
MAX_LINE_SEGMENT_CHARS = 1024 * 1024

#: Overlap between two segments of one long line. Longer than the scanner's line
#: window (8,000 characters), so a value cut by a segment boundary is whole in
#: one of the two segments.
SEGMENT_OVERLAP_CHARS = 32 * 1024

#: Bytes read from the source per call while splitting it.
READ_CHUNK_BYTES = 1024 * 1024

_EOL_BYTES = re.compile(rb"\r\n|\r|\n")
_EOL_TEXT = re.compile(r"\r\n|\r|\n")


@dataclass(frozen=True)
class TextPiece:
    """One piece file of a larger text file, and how to map it back.

    Attributes:
        path: The piece file on disk (same file name as the source, so rules and
            the scanner's model see the same extension).
        source_path: The original file.
        owned_first: First piece line (1-based) this piece owns.
        owned_last: Last piece line (1-based) this piece owns.
        line_runs: The original line of every piece line, as runs: each
            ``(first piece line, its original line)`` starts a run of
            consecutive original lines. A piece is one run unless it holds the
            segments of a long line, so this stays tiny whatever the file size.
        source_bytes: Bytes of the original this piece owns (approximate for a
            decoded UTF-16 source), for progress accounting.
        last_of_source: Whether this is the source file's final piece.
    """

    path: str
    source_path: str
    owned_first: int
    owned_last: int
    line_runs: tuple[tuple[int, int], ...]
    source_bytes: int
    last_of_source: bool

    def original_line(self, piece_line: int) -> int | None:
        """The original line of an OWNED piece line, or ``None`` for context."""
        line = int(piece_line)
        if not self.owned_first <= line <= self.owned_last or not self.line_runs:
            return None
        index = bisect.bisect_right([start for start, _ in self.line_runs], line) - 1
        start, origin = self.line_runs[max(index, 0)]
        return origin + (line - start)


def _line_runs(numbers: list[int]) -> tuple[tuple[int, int], ...]:
    """Compress the original line numbers of a piece's lines into runs."""
    runs: list[tuple[int, int]] = []
    previous: int | None = None
    for piece_line, number in enumerate(numbers, start=1):
        if previous is None or number != previous + 1:
            runs.append((piece_line, number))
        previous = number
    return tuple(runs)


def _utf16_codec(head: bytes) -> str | None:
    """The UTF-16 codec a file uses, by the scanner's own detection rule."""
    if head.startswith(b"\xff\xfe") or (len(head) > 1 and head[1] == 0):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff") or head.startswith(b"\x00"):
        return "utf-16-be"
    return None


def _iter_units(source_path: str) -> Iterator[tuple[int, bytes]]:
    """Yield ``(original line number, line bytes without its end)`` one at a time.

    A line longer than :data:`MAX_LINE_SEGMENT_CHARS` comes out as several
    overlapping segments under the same line number. Memory is one read chunk
    plus one segment, whatever the file holds.
    """
    with open(source_path, "rb") as handle:
        head = handle.read(4)
        handle.seek(0)
        codec = _utf16_codec(head)
        decoder = codecs.getincrementaldecoder(codec)(errors="replace") if codec else None
        eol = _EOL_TEXT if decoder else _EOL_BYTES
        empty: bytes | str = "" if decoder else b""
        carriage: bytes | str = "\r" if decoder else b"\r"

        def _encode(value: bytes | str) -> bytes:
            return value.encode("utf-8") if isinstance(value, str) else value

        line_no = 1
        acc: bytes | str = empty
        pending: bytes | str = empty
        first = True
        while True:
            raw = handle.read(READ_CHUNK_BYTES)
            eof = not raw
            if decoder is not None:
                chunk: bytes | str = decoder.decode(raw, final=eof)
                if first and isinstance(chunk, str) and chunk.startswith("﻿"):
                    chunk = chunk[1:]
            else:
                chunk = raw
            first = False
            data = pending + chunk
            pending = empty
            if not eof and data.endswith(carriage):
                # A lone ``\r`` at the end of a chunk may be the first half of
                # ``\r\n``: decide with the next chunk.
                pending, data = carriage, data[:-1]
            position = 0
            for match in eol.finditer(data):
                acc += data[position : match.start()]
                while len(acc) > MAX_LINE_SEGMENT_CHARS:
                    yield line_no, _encode(acc[:MAX_LINE_SEGMENT_CHARS])
                    acc = acc[MAX_LINE_SEGMENT_CHARS - SEGMENT_OVERLAP_CHARS :]
                yield line_no, _encode(acc)
                line_no += 1
                acc = empty
                position = match.end()
            acc += data[position:]
            while len(acc) > MAX_LINE_SEGMENT_CHARS:
                yield line_no, _encode(acc[:MAX_LINE_SEGMENT_CHARS])
                acc = acc[MAX_LINE_SEGMENT_CHARS - SEGMENT_OVERLAP_CHARS :]
            if eof:
                if acc:
                    yield line_no, _encode(acc)
                return


def _take_context(units: deque, *, lines: int) -> list[tuple[int, bytes]]:
    """The last ``lines`` units of ``units`` that fit in :data:`CONTEXT_MAX_CHARS`."""
    taken: list[tuple[int, bytes]] = []
    size = 0
    for unit in reversed(units):
        if len(taken) >= lines or size + len(unit[1]) > CONTEXT_MAX_CHARS:
            break
        taken.append(unit)
        size += len(unit[1])
    taken.reverse()
    return taken


def iter_text_pieces(
    source_path: str,
    scratch_dir: str | os.PathLike[str],
    *,
    piece_bytes: int | None = None,
    name_prefix: str = "",
) -> Iterator[TextPiece]:
    """Split ``source_path`` into piece files under ``scratch_dir``, one at a time.

    Each piece is written to disk when it is yielded; the caller scans it and
    removes it. Only the piece being built, its context and the next piece's
    first lines are held in memory.

    Args:
        source_path: The text file to split.
        scratch_dir: Where piece files are written (outside the scanned tree).
        piece_bytes: Bytes of the original each piece owns (default
            :data:`PIECE_BYTES`).
        name_prefix: Prefix of the per-piece folder name, so pieces of several
            files can share one scratch directory.

    Yields:
        One :class:`TextPiece` per piece, in file order.
    """
    budget = max(1, int(PIECE_BYTES if piece_bytes is None else piece_bytes))
    file_name = Path(source_path).name or "piece.txt"
    units = _iter_units(source_path)
    look_ahead: deque[tuple[int, bytes]] = deque()
    before: list[tuple[int, bytes]] = []
    exhausted = False
    index = 0

    def _pull() -> tuple[int, bytes] | None:
        nonlocal exhausted
        if look_ahead:
            return look_ahead.popleft()
        if exhausted:
            return None
        try:
            return next(units)
        except StopIteration:
            exhausted = True
            return None

    while True:
        owned: list[tuple[int, bytes]] = []
        owned_size = 0
        while owned_size < budget:
            unit = _pull()
            if unit is None:
                break
            owned.append(unit)
            owned_size += len(unit[1]) + 1
        if not owned:
            return
        after: list[tuple[int, bytes]] = []
        after_size = 0
        while len(after) < CONTEXT_LINES_AFTER and after_size < CONTEXT_MAX_CHARS:
            unit = _pull()
            if unit is None:
                break
            after.append(unit)
            after_size += len(unit[1])
        # The after-context is the next piece's first owned lines: read again.
        look_ahead.extendleft(reversed(after))
        last = not look_ahead and exhausted
        lines = before + owned + after
        runs = _line_runs([unit[0] for unit in lines])
        piece_dir = Path(scratch_dir) / f"{name_prefix}{index:06d}"
        piece_dir.mkdir(parents=True, exist_ok=True)
        piece_path = piece_dir / file_name
        with open(piece_path, "wb") as out:
            for _number, content in lines:
                out.write(content)
                out.write(b"\n")
        yield TextPiece(
            path=str(piece_path),
            source_path=str(source_path),
            owned_first=len(before) + 1,
            owned_last=len(before) + len(owned),
            line_runs=runs,
            source_bytes=owned_size,
            last_of_source=last,
        )
        before = _take_context(deque(owned), lines=CONTEXT_LINES_BEFORE)
        index += 1
        if last:
            return


Finding = tuple[str, "float | None", str, int, str]


def remap_piece_findings(
    findings: dict[str, list[Finding]],
    pieces: dict[str, TextPiece],
) -> dict[str, list[Finding]]:
    """Map findings on piece files back to the original file and line.

    A finding on a context line is dropped (the piece that owns that line reports
    it), so each finding appears once. Findings on other files pass unchanged.
    """
    if not pieces:
        return findings
    remapped: dict[str, list[Finding]] = {}
    for rule_name, entries in findings.items():
        kept: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()
        for value, ml_probability, context_line, line_num, file_path in entries:
            piece = pieces.get(str(file_path))
            if piece is None:
                kept.append((value, ml_probability, context_line, line_num, file_path))
                continue
            original = piece.original_line(int(line_num or 0))
            if original is None:
                continue
            key = (str(value), original, piece.source_path)
            if key in seen:
                # Two overlapping segments of one long line found the same value.
                continue
            seen.add(key)
            kept.append((value, ml_probability, context_line, original, piece.source_path))
        if kept:
            remapped[rule_name] = kept
    return remapped


#: Leading bytes of formats the scanner opens as a whole (archives, compressed
#: streams, PDF, OLE and OOXML documents), whatever the file's extension says.
_CONTAINER_MAGIC: tuple[bytes, ...] = (
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"%PDF",
    b"\xd0\xcf\x11\xe0",
    b"BZh",
    b"\xfd7zXZ",
    b"7z\xbc\xaf",
    b"Rar!",
    b"\x28\xb5\x2f\xfd",
)


def looks_like_container(path: str) -> bool:
    """Whether a file's first bytes name a format that is not line text."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(8)
    except OSError:
        return False
    return any(head.startswith(magic) for magic in _CONTAINER_MAGIC)


def should_scan_in_pieces(
    path: str,
    *,
    size_bytes: int,
    unsplittable: Callable[[str], bool],
) -> bool:
    """Whether a file is a text file large enough to be scanned in pieces.

    ``unsplittable`` names the formats that are not line text (documents and
    archives the scanner opens as a whole); those are never cut.
    """
    if int(size_bytes) <= PIECE_THRESHOLD_BYTES or unsplittable(path):
        return False
    return not looks_like_container(path)


__all__ = (
    "CONTEXT_LINES_AFTER",
    "CONTEXT_LINES_BEFORE",
    "CONTEXT_MAX_CHARS",
    "MAX_LINE_SEGMENT_CHARS",
    "PIECE_BYTES",
    "PIECE_THRESHOLD_BYTES",
    "SEGMENT_OVERLAP_CHARS",
    "TextPiece",
    "iter_text_pieces",
    "looks_like_container",
    "remap_piece_findings",
    "should_scan_in_pieces",
)
