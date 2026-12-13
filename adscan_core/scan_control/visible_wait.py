"""A timed wait the operator can see: the SSOT for every long wait on an external event.

Some steps do no work of their own for minutes: they wait for something outside
ADscan to happen (a computer applying Group Policy, a background password crack
finishing, a user browsing a baited folder, a user logging on). Before this
module each one waited in silence, so the terminal looked hung. Every such wait
now goes through :func:`visible_wait`, which:

* states in one line what is awaited, the maximum wait and how to skip it
  (Ctrl+C on an interactive run, the platform's "Skip current step" control on a
  platform scan, a clean scan stop under plain ``adscan ci``);
* shows elapsed and remaining time while it runs, updating each second on a
  terminal (:class:`~adscan_core.tui.LiveSession`, an inline two-line block plus a summary
  callback), and one line per minute in a non-interactive run (never a flood);
* reports ``step.progress(done=<minutes>, total=<cap minutes>)`` so the
  platform's progress surface follows the wait too;
* states the outcome when it ends: observed after N, gave up at the cap, or
  stopped by the operator;
* stays stoppable exactly like any long step: it runs inside a
  ``scan_control`` long step (its own, or the caller's) and its sleep helpers
  return early as soon as a stop is asked.

Usage::

    from adscan_core.scan_control.visible_wait import visible_wait

    with visible_wait(
        "Waiting for winterfell to apply Group Policy (refresh forced).",
        cap_seconds=600,
        step_id="gpo_wait",
        label="Waiting for Group Policy to apply on the target",
    ) as wait:
        while not wait.should_stop() and wait.remaining() > 0:
            if check():
                wait.observed("winterfell applied the policy")
                break
            wait.sleep(20)

Durations are on ``time.monotonic`` (ADscan steps the host wall clock to the
domain controller mid-scan). The module stays import-light: Rich and the
LiveSession are imported inside the functions that render.
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Iterator, Sequence

from adscan_core.reporting import scan_origin as _scan_origin
from adscan_core.scan_control.controller import ScanControl, StepScope, scan_control

if TYPE_CHECKING:
    from rich.console import Console, RenderableType

#: Platform scans carry their scan id in this variable (the worker sets it); the
#: name lives once, in adscan_core.reporting.scan_origin.
_PLATFORM_SCAN_ENV = _scan_origin.SCAN_ID_ENV

#: Seconds per slice of the sleep helpers: how fast a stop is honoured.
_SLEEP_SLICE_SECONDS = 1.0

#: Remainder below which a sleep counts as done (float clocks never land exactly).
_SLEEP_EPSILON_SECONDS = 1e-3

#: How often a non-interactive run prints the "still waiting" line.
_INLINE_LINE_EVERY_SECONDS = 60.0

OUTCOME_OBSERVED = "observed"
OUTCOME_CAP = "cap"
OUTCOME_STOPPED = "stopped"
OUTCOME_ENDED = "ended"


def format_clock(seconds: float) -> str:
    """``m:ss`` (or ``h:mm:ss``) for a duration, never negative."""
    total = max(0, int(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


def format_cap(seconds: float) -> str:
    """Human maximum: ``10 min``, ``45 s``, ``1 min 30 s``."""
    total = max(0, int(round(seconds)))
    minutes, secs = divmod(total, 60)
    if minutes and secs:
        return f"{minutes} min {secs} s"
    if minutes:
        return f"{minutes} min"
    return f"{secs} s"


def skip_hint(control: ScanControl | None = None) -> str:
    """How the operator skips the wait in THIS run, in one short sentence."""
    ctl = control if control is not None else scan_control()
    try:
        interactive = ctl.interactive()
    except Exception:  # noqa: BLE001 - unknown reads as unattended
        interactive = False
    if interactive:
        return "Ctrl+C skips this step."
    if str(os.environ.get(_PLATFORM_SCAN_ENV, "") or "").strip():
        return "Skip current step in the platform skips it."
    return "Ctrl+C stops the scan cleanly."


@dataclass(frozen=True)
class WaitOutcome:
    """How a visible wait ended.

    Attributes:
        kind: ``observed``, ``cap`` (gave up at the maximum), ``stopped`` (an
            operator or platform stop) or ``ended`` (the caller ended it early
            without either).
        elapsed_seconds: Monotonic seconds the wait lasted.
        line: The outcome sentence shown to the operator.
    """

    kind: str
    elapsed_seconds: float
    line: str


class VisibleWait:
    """One running visible wait. Handed to the body of :func:`visible_wait`."""

    def __init__(
        self,
        *,
        step: StepScope,
        what: str,
        cap_seconds: float | None,
        hint: str,
        details: Sequence[str],
        clock: Callable[[], float],
        sleep_fn: Callable[[float], None],
        say: Callable[[str, str], None],
    ) -> None:
        self._step = step
        self._what = str(what or "").strip()
        self._cap = None if cap_seconds is None else max(1.0, float(cap_seconds))
        self._hint = hint
        self._details = [str(d) for d in details if str(d or "").strip()]
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._say = say
        self._start = clock()
        self._status = ""
        self._outcome: WaitOutcome | None = None
        self._last_progress_minute = -1
        self._last_inline_minute = 0
        self._live = False
        self._session: Any = None

    # ------------------------------------------------------------------ text
    @property
    def headline(self) -> str:
        """The one line that states what is awaited, the maximum and the skip."""
        parts = [self._what]
        if self._cap is not None:
            parts.append(f"Up to {format_cap(self._cap)}.")
        if self._hint:
            parts.append(self._hint)
        return " ".join(p for p in parts if p)

    @property
    def what(self) -> str:
        """The bare sentence naming what is awaited (no cap, no skip hint)."""
        return self._what

    @property
    def details(self) -> list[str]:
        """Supporting lines (the normal refresh window, what each check does)."""
        return list(self._details)

    def clock_line(self) -> str:
        """``Elapsed 2:40 of up to 10:00 (7:20 left)``, or ``Elapsed 2:40``."""
        elapsed = self.elapsed()
        if self._cap is None:
            return f"Elapsed {format_clock(elapsed)}"
        left = max(0.0, self._cap - elapsed)
        return (
            f"Elapsed {format_clock(min(elapsed, self._cap))} of up to "
            f"{format_clock(self._cap)} ({format_clock(left)} left)"
        )

    # ------------------------------------------------------------------ time
    @property
    def cap_seconds(self) -> float | None:
        """The maximum wait in seconds, ``None`` when it has none."""
        return self._cap

    def elapsed(self) -> float:
        """Monotonic seconds since the wait started."""
        return max(0.0, self._clock() - self._start)

    def remaining(self) -> float:
        """Seconds left before the cap (``inf`` without a cap)."""
        if self._cap is None:
            return float("inf")
        left = self._cap - self.elapsed()
        return left if left > _SLEEP_EPSILON_SECONDS else 0.0

    # ------------------------------------------------------------- control
    @property
    def step(self) -> StepScope:
        """The scan_control step the wait runs in."""
        return self._step

    def should_stop(self) -> bool:
        """The step's stop check (cheap; never raises)."""
        return self._step.should_stop()

    def set_status(self, text: str) -> None:
        """Replace the status line shown under the clock (and print it unattended)."""
        text = str(text or "").strip()
        if text == self._status:
            return
        self._status = text
        if text and not self._live:
            self._say("info", text)
        self._refresh()

    def tick(self) -> None:
        """Advance the visible state: progress per minute, the unattended minute line."""
        elapsed = self.elapsed()
        minute = int(elapsed // 60)
        if minute != self._last_progress_minute:
            self._last_progress_minute = minute
            total = None if self._cap is None else int(-(-self._cap // 60))
            with suppress(Exception):
                self._step.set_wait(
                    what=self._what, elapsed_seconds=elapsed, cap_seconds=self._cap
                )
            with suppress(Exception):
                self._step.progress(done=minute, total=total)
        if not self._live and self._outcome is None:
            line_minute = int(elapsed // _INLINE_LINE_EVERY_SECONDS)
            if line_minute > self._last_inline_minute and (
                self._cap is None or elapsed < self._cap
            ):
                self._last_inline_minute = line_minute
                self._say("info", f"Still waiting. {self.clock_line()}.")
        self._refresh()

    def sleep(self, seconds: float) -> bool:
        """Sleep up to ``seconds`` in short slices. Returns False when a stop came.

        Never sleeps past the cap. Ticks the visible state each slice.
        """
        end = self.elapsed() + max(0.0, float(seconds))
        if self._cap is not None:
            end = min(end, self._cap)
        while True:
            if self.should_stop():
                return False
            now = self.elapsed()
            if now >= end - _SLEEP_EPSILON_SECONDS:
                self.tick()
                return True
            self._sleep_fn(min(_SLEEP_SLICE_SECONDS, end - now))
            self.tick()

    async def asleep(self, seconds: float) -> bool:
        """Async twin of :meth:`sleep` for a wait that runs on an event loop."""
        import asyncio  # noqa: PLC0415

        end = self.elapsed() + max(0.0, float(seconds))
        if self._cap is not None:
            end = min(end, self._cap)
        while True:
            if self.should_stop():
                return False
            now = self.elapsed()
            if now >= end - _SLEEP_EPSILON_SECONDS:
                self.tick()
                return True
            await asyncio.sleep(min(_SLEEP_SLICE_SECONDS, end - now))
            self.tick()

    # ------------------------------------------------------------- outcome
    def observed(self, note: str = "Observed") -> WaitOutcome:
        """Record that the awaited event happened: ``<note> after 2:40.``"""
        return self._settle(OUTCOME_OBSERVED, f"{note.strip() or 'Observed'} after "
                            f"{format_clock(self.elapsed())}.")

    def gave_up(self, note: str = "") -> WaitOutcome:
        """Record that the wait reached its maximum without the event."""
        reached = self._cap if self._cap is not None else self.elapsed()
        line = f"Gave up after {format_clock(reached)}, the maximum wait."
        if note.strip():
            line = f"{line} {note.strip()}"
        return self._settle(OUTCOME_CAP, line)

    @property
    def outcome(self) -> WaitOutcome | None:
        """The recorded outcome, ``None`` while the wait runs."""
        return self._outcome

    def _settle(self, kind: str, line: str) -> WaitOutcome:
        if self._outcome is None:
            self._outcome = WaitOutcome(kind=kind, elapsed_seconds=self.elapsed(), line=line)
            self._refresh()
        return self._outcome

    def _finalise(self) -> WaitOutcome:
        """The outcome at exit: a stop wins, then the caller's mark, then the clock."""
        observed = self._outcome is not None and self._outcome.kind == OUTCOME_OBSERVED
        if self._step.stopped and not observed:
            self._outcome = WaitOutcome(
                kind=OUTCOME_STOPPED,
                elapsed_seconds=self.elapsed(),
                line=f"Stopped by the operator after {format_clock(self.elapsed())}.",
            )
        elif self._outcome is None:
            if self._cap is not None and self.remaining() <= 0:
                self.gave_up()
            else:
                self._settle(
                    OUTCOME_ENDED, f"Stopped waiting after {format_clock(self.elapsed())}."
                )
        return self._outcome or WaitOutcome(OUTCOME_ENDED, self.elapsed(), "")

    # ------------------------------------------------------------- render
    def _refresh(self) -> None:
        session = self._session
        if session is not None and self._live:
            with suppress(Exception):
                session.update(self.view())

    def view(self) -> "RenderableType":
        """The terminal view: two fixed lines recomputed at render time (the clock moves)."""
        return _WaitView(self)

    def final_lines(self) -> list[tuple[str, str]]:
        """``(level, text)`` lines left in the scrollback after the wait."""
        outcome = self._outcome
        level = "info"
        if outcome is not None:
            level = {
                OUTCOME_OBSERVED: "success",
                OUTCOME_CAP: "warning",
                OUTCOME_STOPPED: "warning",
            }.get(outcome.kind, "info")
        lines: list[tuple[str, str]] = []
        if self._live and self._status:
            # The headline and details were printed above the live block.
            lines.append(("info", self._status))
        if outcome is not None:
            lines.append((level, outcome.line))
        return lines


class _WaitView:
    """Two fixed lines that read the clock at render time, so Live ticks them.

    Line one: the progress bar and the clock (the clock alone without a cap).
    Line two: the status, or a blank placeholder, so the block's height never
    changes (an inline Live that grows leaks ghost frames into the scrollback).
    The headline and the details are printed once above the block, so they stay
    in the scrollback with the route's earlier steps.
    """

    def __init__(self, wait: VisibleWait) -> None:
        self._wait = wait

    def __rich_console__(self, console: "Console", options: Any):  # noqa: ANN204
        from rich.progress_bar import ProgressBar  # noqa: PLC0415
        from rich.table import Table  # noqa: PLC0415
        from rich.text import Text  # noqa: PLC0415

        wait = self._wait
        body = Table.grid(padding=(0, 2))
        body.add_column(no_wrap=True)
        body.add_column(no_wrap=True, overflow="ellipsis")
        cap = wait.cap_seconds
        clock = Text(wait.clock_line(), style="cyan", no_wrap=True, overflow="ellipsis")
        if cap is not None:
            bar = ProgressBar(total=cap, completed=min(wait.elapsed(), cap), width=32)
            body.add_row(bar, clock)
        else:
            body.add_row(Text("  "), clock)
        status = wait._status  # noqa: SLF001 - the view belongs to the wait
        body.add_row(Text(""), Text(status or " ", style="dim", no_wrap=True, overflow="ellipsis"))
        yield body


def _default_say(level: str, text: str) -> None:
    """Print one operator line through the shared helpers (TeeConsole, transcript)."""
    from rich.markup import escape  # noqa: PLC0415

    from adscan_core.rich_output import (  # noqa: PLC0415
        print_info,
        print_success,
        print_warning,
    )

    printer = {"success": print_success, "warning": print_warning}.get(level, print_info)
    printer(escape(text))


@contextmanager
def visible_wait(
    what: str,
    *,
    cap_seconds: float | None,
    step: StepScope | None = None,
    step_id: str = "",
    label: str = "",
    domain: str | None = None,
    record_gap: bool = True,
    details: Sequence[str] = (),
    control: ScanControl | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] | None = None,
    say: Callable[[str, str], None] | None = None,
) -> Iterator[VisibleWait]:
    """Run a timed wait the operator can see and stop.

    Args:
        what: One sentence: what is awaited and why ("Waiting for winterfell to
            apply Group Policy (refresh forced)."). The maximum and how to skip
            are appended.
        cap_seconds: The maximum wait, ``None`` for a wait without one (it then
            shows elapsed only).
        step: A long ``scan_control`` step the caller already opened. When
            ``None`` the wait opens its own long step from ``step_id``/``label``.
        step_id: Stable id of the step to open (required without ``step``).
        label: Client-safe label of the step to open (required without ``step``).
        domain: Domain the step works on (only when opening the step).
        record_gap: Forwarded to the step (only when opening it).
        details: Supporting lines shown under the clock (and once, unattended).
        control: The control plane (tests); defaults to the process one.
        clock: Monotonic clock (tests).
        sleep_fn: Blocking sleep for :meth:`VisibleWait.sleep`; ``None`` resolves
            ``time.sleep`` at each call.
        say: ``(level, text)`` line printer (tests); defaults to ``print_*``.

    Yields:
        The :class:`VisibleWait`. Its outcome is printed when the block ends.
    """
    ctl = control if control is not None else scan_control()
    if sleep_fn is None:

        def sleep_fn(seconds: float) -> None:
            time.sleep(seconds)

    printer = say if say is not None else _default_say
    if step is None:
        if not step_id or not label:
            raise ValueError("visible_wait needs step= or both step_id= and label=")
        total = None if cap_seconds is None else int(-(-max(1.0, float(cap_seconds)) // 60))
        with ctl.step(
            step_id,
            label=label,
            long=True,
            unit="minutes",
            total=total,
            domain=domain,
            record_gap=record_gap,
        ) as opened:
            with _run_wait(
                opened, what, cap_seconds, details, ctl, clock, sleep_fn, printer
            ) as wait:
                yield wait
        return
    if not step.long:
        raise ValueError("visible_wait needs a long step: a short one cannot be stopped")
    with _run_wait(step, what, cap_seconds, details, ctl, clock, sleep_fn, printer) as wait:
        yield wait


@contextmanager
def _run_wait(
    step: StepScope,
    what: str,
    cap_seconds: float | None,
    details: Sequence[str],
    control: ScanControl,
    clock: Callable[[], float],
    sleep_fn: Callable[[float], None],
    say: Callable[[str, str], None],
) -> Iterator[VisibleWait]:
    from rich.text import Text  # noqa: PLC0415

    from adscan_core.tui import LiveSession, LiveSessionConfig  # noqa: PLC0415

    wait = VisibleWait(
        step=step,
        what=what,
        cap_seconds=cap_seconds,
        hint=skip_hint(control) if step.long else "",
        details=details,
        clock=clock,
        sleep_fn=sleep_fn,
        say=say,
    )

    def _summary(_console: Any) -> None:
        for level, line in wait.final_lines():
            say(level, line)

    # The session starts on an empty frame: on a terminal it is replaced by the
    # live panel at once; unattended (``adscan ci``, the web worker, a pipe) the
    # LiveSession's inline fallback prints nothing for it, and the wait prints
    # its own lines instead (the headline, then one line a minute).
    # Inline, not alt-screen (CLAUDE.md "Stable line-count rule"): a wait is a
    # small status strip that must sit under the route's earlier steps, which the
    # operator keeps reading while it waits, and lines printed meanwhile (a
    # recovered password) must appear in place, not after the wait. The block is
    # two fixed lines from the first frame (``_WaitView``) and transient, so it is
    # replaced by the summary lines when the wait ends.
    session = LiveSession(
        Text(""),
        config=LiveSessionConfig(refresh_per_second=2, alt_screen=False, transient=True),
        summary=_summary,
    )
    body_failed = False
    try:
        with session:
            wait._session = session  # noqa: SLF001 - wiring the wait to its view
            wait._live = bool(session.is_live)  # noqa: SLF001
            # The headline and details go to the scrollback in both modes; on a
            # terminal the live block then ticks under them.
            say("info", wait.headline)
            for line in wait.details:
                say("info", line)
            if wait._live:  # noqa: SLF001
                session.update(wait.view(), refresh=True)
            wait.tick()
            try:
                yield wait
            except BaseException:
                body_failed = True
                raise
            finally:
                wait._finalise()  # noqa: SLF001
                wait._refresh()  # noqa: SLF001
    finally:
        wait._session = None  # noqa: SLF001
        with suppress(Exception):
            step.clear_wait()
        if body_failed:
            # The LiveSession runs its summary only on a clean exit; a wait cut
            # short by an exception still says how it ended.
            with suppress(Exception):
                _summary(None)


__all__ = [
    "OUTCOME_CAP",
    "OUTCOME_ENDED",
    "OUTCOME_OBSERVED",
    "OUTCOME_STOPPED",
    "VisibleWait",
    "WaitOutcome",
    "format_cap",
    "format_clock",
    "skip_hint",
    "visible_wait",
]
