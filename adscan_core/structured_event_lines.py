"""Keep the engine's structured event lines out of every human terminal surface.

The engine talks to the platform worker on two channels: its terminal (the
operator's screen: the scan's console transcript, the client's Live Console)
and a structured event channel (one JSON object per line: phases, progress,
operator questions, scan control state). Since the hypervisor appliance gate
the events travel on a file that nothing else writes (``ci_events._write_event``
is the one seam), but an older engine, a merged stream (``adscan doctor``) or a
future emitter that bypasses the seam could still put an event line on the
terminal, where the client read it as raw JSON. This module is the capture-side
guard: whatever writes or serves a terminal transcript passes its text through
it, and an event line never reaches a person. The question an event carries is
shown in its own prompt, never in the transcript.

What counts as an event line, decided once:

* a line that is a JSON object with a string ``type`` (ANSI and surrounding
  whitespace ignored): dropped whole;
* a line that carries ``EVENT_LINE_MARKER`` (how the engine's events begin:
  ``json.dumps`` default separators, ``type`` first) after other text: the text
  before the marker stays, the event part (or a torn fragment of one) goes.

Text is otherwise untouched, byte for byte, ANSI included.

Stdlib only: imported by the Celery worker (the transcript writer) and the web
backend (the transcript it serves). ``appliance/runner/adscan_runner/events.py``
carries the same marker (that package imports nothing from ``adscan_core``); a
contract test keeps the two equal.
"""

from __future__ import annotations

import json
import re

#: How an engine event line begins (``ci_events.emit_event``: ``type`` first).
EVENT_LINE_MARKER = '{"type": "'

_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

#: A partial line held back while it might still turn into an event line is
#: released as text past this size, so a terminal never stalls on it.
_MAX_PENDING_CHARS = 1 << 20


def is_event_line(line: str) -> bool:
    """True when ``line`` (one line, ANSI allowed) is a whole structured event."""
    candidate = _ANSI_ESCAPE_RE.sub("", line).strip()
    if not candidate.startswith("{") or not candidate.endswith("}"):
        return False
    try:
        parsed = json.loads(candidate)
    except ValueError:
        return False
    return isinstance(parsed, dict) and isinstance(parsed.get("type"), str)


def scrub_line(line: str) -> str:
    """One line (with its line ending, if any) with any event content removed."""
    body = line.rstrip("\r\n")
    ending = line[len(body):]
    if is_event_line(body):
        return ""
    index = body.find(EVENT_LINE_MARKER)
    if index < 0:
        return line
    kept = body[:index]
    if not _ANSI_ESCAPE_RE.sub("", kept).strip():
        return ""
    return kept + ending


class StructuredLineFilter:
    """Streaming version of :func:`scrub_line` for a chunked terminal stream.

    Chunks split lines anywhere. Text is passed on at once, except the part of
    the current line from its first ``{`` on, which is held until the line ends
    (it may be the start of an event). ``flush`` releases what is held at the
    end of the stream.
    """

    def __init__(self) -> None:
        self._pending = ""

    def feed(self, text: str) -> str:
        data = self._pending + text
        self._pending = ""
        out: list[str] = []
        while data:
            newline = data.find("\n")
            if newline < 0:
                brace = data.find("{")
                if brace < 0 or len(data) - brace > _MAX_PENDING_CHARS:
                    out.append(data)
                else:
                    out.append(data[:brace])
                    self._pending = data[brace:]
                break
            out.append(scrub_line(data[: newline + 1]))
            data = data[newline + 1 :]
        return "".join(out)

    def flush(self) -> str:
        pending, self._pending = self._pending, ""
        return scrub_line(pending) if pending else ""


def strip_event_lines(text: str) -> str:
    """A whole transcript with every event line removed (replay, download)."""
    line_filter = StructuredLineFilter()
    return line_filter.feed(text) + line_filter.flush()
