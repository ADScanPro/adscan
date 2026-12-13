"""Machine-readable record of the questions the CLI asks (opt-in, test tooling).

When ``ADSCAN_PROMPT_EVENTS`` is set, every interactive question appends one
JSON line to that file BEFORE it waits for input (``asked``) and one once it
resolves (``answered``), so a driver answers by a stable ``prompt_id`` instead
of recognising text on the screen. The scan control plane writes its own
lifecycle lines to the same file (``step_started`` when a long step whose
Ctrl+C menu is live begins, ``step_ended``, ``phase_entered``), so a driver
presses Ctrl+C only once the step it wants to stop is running.

Unset (every real run) means no file, no stack walk, no JSON: each seam asks
:func:`enabled`, one environment lookup.

Who writes here: the prompt seam only (``adscan_core/prompting.py``,
``adscan_core/output/_prompts.py``, the shell's prompt methods and the scan
control plane). A call site never writes an event; it names its question with
``prompt_events.ask_as("<id>", <prompt>)(...)``, which carries the id out of band
so no prompt callable, fake or alternative shell has to accept a new argument
(the helpers also take ``prompt_id=`` for code that owns both ends).
``tests/lab/interactive/prompt_census.py`` fails on a call site without an id.

The path. A RELATIVE value resolves under the ADscan home: ``~/.adscan`` on
the host, ``/opt/adscan`` in the container, ``%LOCALAPPDATA%\\ADscan`` on Windows
native. The launcher bind-mounts SOME directories of the home, not all of it, so
a driver that reads on the host what the engine writes in the container puts the
file under one of them: ``logs/`` (``RELATIVE_DIR``) is mounted at the same
relative place on both sides (``adscan_launcher/docker_runtime.py``, locked by
``tests/unit/launcher/test_env_forwarding_wildcard.py``). The launcher forwards
the variable verbatim (wildcard ``ADSCAN_*``). A relative path that escapes the
home is refused. An ABSOLUTE value is used as is, for an in-process engine
(unit tests, a driver on Windows native).

What is never written. A prompt that COLLECTS a secret (``secret=True``, a
password prompt, or a free-text question that names a password, hash, key or
token) records its kind and id only, never its text, default or answer. In any
other question, a value the engine marked as a password or a hash
(``mark_sensitive``) is replaced by ``‹secret›`` in the text, the choices and the
answer, so a captured secret shown in a question never reaches the file. A
yes/no or a menu that merely talks about credentials keeps its text.
"""

from __future__ import annotations

import contextvars
import functools
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ENV_VAR = "ADSCAN_PROMPT_EVENTS"
#: The home directory a driver puts the file under when the engine runs in the
#: container: the launcher mounts it at ``/opt/adscan/logs``.
RELATIVE_DIR = "logs/prompt-events"

HOW_KEYBOARD = "keyboard"
HOW_AUTO_DEFAULT = "auto_default"
HOW_TIMEOUT = "timeout"
HOW_REMOTE = "remote"
HOW_CANCELLED = "cancelled"
HOW_INTERRUPTED = "interrupted"
HOW_NO_TERMINAL = "no_terminal"
HOW_ERROR = "error"

#: Words that make a FREE-TEXT question secret whatever the caller said.
_SECRET_WORDS = re.compile(
    r"password|passphrase|\bhash\b|ntlm|secret|credential|token|api ?key|private key|pin\b",
    re.IGNORECASE,
)
#: Modules whose frames are prompt plumbing, skipped when naming the call site.
_PLUMBING_FRAGMENTS: tuple[str, ...] = (
    "adscan_core/prompt_events.py",
    "adscan_core/prompting.py",
    "adscan_core/output/_prompts.py",
    "adscan_core/rich_output.py",
    "/rich/",
    "/questionary/",
    "contextlib.py",
)

_current_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("adscan_prompt_id", default=None)
_open_event: contextvars.ContextVar[bool] = contextvars.ContextVar("adscan_prompt_open", default=False)

_lock = threading.Lock()
_seq = 0
_resolved: tuple[str | None, Path | None] | None = None


def reset_for_tests() -> None:
    """Forget the resolved path and the sequence counter."""
    global _seq, _resolved
    with _lock:
        _seq = 0
        _resolved = None


def events_path() -> Path | None:
    """The file events go to, or None when the channel is off or the path is refused."""
    global _resolved
    raw = os.environ.get(ENV_VAR, "").strip()
    cached = _resolved
    if cached is not None and cached[0] == raw:
        return cached[1]
    path: Path | None = None
    if raw:
        candidate = Path(raw).expanduser()
        if candidate.is_absolute():
            path = candidate
        else:
            try:
                from adscan_core.path_utils import get_adscan_home  # noqa: PLC0415

                home = Path(get_adscan_home()).resolve()
            except Exception:  # noqa: BLE001 - no home, no channel
                home = None
            if home is not None:
                resolved = (home / candidate).resolve()
                if resolved == home or home in resolved.parents:
                    path = resolved
    _resolved = (raw, path)
    return path


def enabled() -> bool:
    """Whether the channel is on. One environment lookup when it is off."""
    if not os.environ.get(ENV_VAR):
        return False
    return events_path() is not None


def current_prompt_id() -> str | None:
    """The id the enclosing call site gave its question, or None."""
    return _current_id.get()


@contextmanager
def prompt_scope(prompt_id: str | None) -> Iterator[None]:
    """Name the question asked inside the block. ``None`` keeps the enclosing id."""
    if not prompt_id:
        yield
        return
    token = _current_id.set(str(prompt_id))
    try:
        yield
    finally:
        _current_id.reset(token)


def ask_as(prompt_id: str, prompt: Callable[..., Any]) -> Callable[..., Any]:
    """``prompt`` with its question named ``prompt_id``.

    For a prompt callable a call site received (a ``selector`` / ``confirmer``
    parameter) whose signature it does not own: the id travels out of band, so
    the callable is called with exactly the arguments the site passes.
    """

    def _named(*args: Any, **kwargs: Any) -> Any:
        with prompt_scope(prompt_id):
            return prompt(*args, **kwargs)

    return _named


def names_prompt(prompt: Callable[..., Any]) -> Callable[..., Any]:
    """Give a prompt function a ``prompt_id=`` keyword without touching its body.

    For the prompt methods that delegate to the central helpers (the shell's
    ``_questionary_select`` and friends, ``confirm_directory_change``...): the
    keyword is taken off the call and becomes the scope the helper reads.
    """

    @functools.wraps(prompt)
    def _named(*args: Any, prompt_id: str | None = None, **kwargs: Any) -> Any:
        with prompt_scope(prompt_id):
            return prompt(*args, **kwargs)

    return _named


def _utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _write(record: dict[str, Any]) -> None:
    path = events_path()
    if path is None:
        return
    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _lock, open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
    except OSError:
        return


def _next_seq() -> int:
    global _seq
    with _lock:
        _seq += 1
        return _seq


def emit(event: str, **fields: Any) -> int | None:
    """Append one lifecycle line (``step_started``...). Returns its seq, None when off."""
    if not enabled():
        return None
    seq = _next_seq()
    _write({"event": event, "seq": seq, "monotonic": time.monotonic(), "utc": _utc(), **fields})
    return seq


#: What a marked password or hash becomes in the file.
REDACTED = "‹secret›"


def _redact_marked_secrets(raw: str) -> str:
    """Replace the spans ``mark_sensitive`` marked as a password or a hash, then drop
    every remaining marker (the visible value of a user, host or domain stays)."""
    try:
        from adscan_core.sensitive import SENSITIVE_MARKERS, strip_sensitive_markers  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - without the marker table nothing is marked
        return raw
    for category in ("password", "hash"):
        start, end = SENSITIVE_MARKERS.get(category, ("", ""))
        if start and end and start in raw:
            raw = re.sub(re.escape(start) + r".*?" + re.escape(end), REDACTED, raw, flags=re.DOTALL)
    return strip_sensitive_markers(raw)


def _safe_value(value: Any) -> Any:
    """An answer as written to the file: marked secrets redacted in strings and lists."""
    if isinstance(value, str):
        return _redact_marked_secrets(value)
    if isinstance(value, (list, tuple)):
        return [_safe_value(item) for item in value]
    return value


#: Rich console markup tags (``[bold]``, ``[/red]``, ``[link=...]``), the same shape Rich parses.
#: Stripped by pattern so this module needs no console package: it is importable in the worker.
_MARKUP_TAG = re.compile(r"(\\*)\[([a-z#/@][^\[]*?)\]")


def _strip_markup(raw: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        slashes = match.group(1)
        if len(slashes) % 2:  # an escaped bracket is literal text
            return slashes[: len(slashes) // 2] + "[" + match.group(2) + "]"
        return slashes[: len(slashes) // 2]

    return _MARKUP_TAG.sub(_sub, raw)


def _plain(text: Any) -> str:
    raw = _redact_marked_secrets(str(text if text is not None else ""))
    raw = _strip_markup(raw)
    return " ".join(raw.split())


def _call_site() -> str:
    """``file:line function`` of the first frame outside the prompt plumbing."""
    frame = sys._getframe(2)  # noqa: SLF001
    while frame is not None:
        filename = frame.f_code.co_filename.replace("\\", "/")
        if not any(fragment in filename for fragment in _PLUMBING_FRAGMENTS):
            for root in ("adscan_internal/", "adscan_core/", "adscan_launcher/", "tests/"):
                index = filename.find(root)
                if index >= 0:
                    filename = filename[index:]
                    break
            else:
                filename = os.path.basename(filename)
            return f"{filename}:{frame.f_lineno} {frame.f_code.co_name}"
        frame = frame.f_back
    return ""


def is_secret_question(question: Any, *, secret: bool = False, kind: str = "text") -> bool:
    """Whether a question COLLECTS a secret, so its text, default and answer stay out.

    Only a free-text question can: a yes/no or a menu answers with a choice, and a
    captured secret shown in one is redacted through its marker instead.
    """
    if secret:
        return True
    return kind == "text" and bool(_SECRET_WORDS.search(str(question or "")))


class PromptEvent:
    """The open question handed to the body of :func:`asking`."""

    def __init__(self, seq: int | None, prompt_id: str | None, secret: bool) -> None:
        self.seq = seq
        self.prompt_id = prompt_id
        self.secret = secret
        self.closed = seq is None

    def answer(self, value: Any, *, how: str) -> None:
        """Record the answer once; later calls are ignored."""
        if self.closed:
            return
        self.closed = True
        record: dict[str, Any] = {
            "event": "answered",
            "seq": self.seq,
            "prompt_id": self.prompt_id,
            "monotonic": time.monotonic(),
            "utc": _utc(),
            "how": how,
        }
        if not self.secret:
            record["answered"] = _safe_value(value)
        _write(record)


@contextmanager
def asking(
    *,
    kind: str,
    question: Any = "",
    choices: Sequence[Any] | None = None,
    default: Any = None,
    secret: bool = False,
    prompt_id: str | None = None,
) -> Iterator[PromptEvent]:
    """Record one question around the code that waits for its answer.

    Only the outermost question of a nest is recorded (``confirm_ask`` over the
    ``Confirm.ask`` wrapper, a select over its numeric fallback). The body calls
    :meth:`PromptEvent.answer`; leaving it without one records how it ended.
    """
    if not enabled() or _open_event.get():
        yield PromptEvent(None, prompt_id or current_prompt_id(), bool(secret))
        return
    resolved_id = prompt_id or current_prompt_id()
    is_secret = is_secret_question(question, secret=secret, kind=kind)
    seq = _next_seq()
    record: dict[str, Any] = {
        "event": "asked",
        "seq": seq,
        "prompt_id": resolved_id,
        "kind": kind,
        "monotonic": time.monotonic(),
        "utc": _utc(),
        "site": _call_site(),
    }
    if is_secret:
        record["secret"] = True
    else:
        record["question"] = _plain(question)
        if choices is not None:
            record["choices"] = [_plain(choice) for choice in choices]
        if default is not None:
            record["default"] = _safe_value(default)
    _write(record)
    event = PromptEvent(seq, resolved_id, is_secret)
    token = _open_event.set(True)
    try:
        yield event
    except KeyboardInterrupt:
        event.answer(None, how=HOW_INTERRUPTED)
        raise
    except (EOFError, OSError, ValueError, ImportError):
        event.answer(None, how=HOW_NO_TERMINAL)
        raise
    except BaseException:
        event.answer(None, how=HOW_ERROR)
        raise
    finally:
        _open_event.reset(token)
        if not event.closed:
            event.answer(None, how=HOW_CANCELLED)
