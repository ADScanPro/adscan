"""The scan control plane: one process-wide controller every entry point shares.

A scan is a sequence of phases, each a sequence of steps. This module lets the
operator (Ctrl+C menu), ``adscan ci`` (SIGINT) and the web platform (a control
file in the execution workspace) change its course with ONE vocabulary
(:mod:`adscan_core.scan_control.vocabulary`):

* ``skip_step`` stops the current long step; it keeps what it found so far;
* ``skip_phase`` stops the current step and skips the rest of the phase;
* ``abort_scan`` stops the scan cleanly and returns to the prompt.

Scopes, outermost first: :meth:`ScanControl.command` (one REPL command, so a
Ctrl+C outside a scan still opens the menu), :meth:`ScanControl.scan` (one scan),
:meth:`ScanControl.enter_phase` (a boundary marker, the pipeline is sequential),
:meth:`ScanControl.step` / :meth:`ScanControl.run_step` (one step).

Rules that keep this safe (design: docs/superpowers/specs/
2026-11-12-scan-control-plane-design.md):

* **Only boundaries raise.** :meth:`StepScope.should_stop` is a cheap boolean an
  in-loop check reads; the loop breaks and returns its partial result. Step
  entry/exit, phase entry and :meth:`ScanControl.checkpoint` raise
  :class:`ScanAbortRequested` when an abort is pending.
* :class:`ScanAbortRequested` is a ``BaseException``: the pipeline's broad
  ``except Exception`` blocks cannot swallow it, and every ``finally`` (rollback,
  ledger, background-job finalize) still runs while it unwinds to the scan scope.
* Threading primitives only. Nothing here is bound to an event loop (CLAUDE.md
  "Nothing loop-bound outlives one event loop"); the controller is read from
  worker threads and from the SIGINT handler on the main thread.
* A stop is a declared coverage gap. The engine installs a recorder
  (:meth:`ScanControl.set_gap_recorder`) that persists every stop through the
  coverage SSOTs; this module never decides how a gap is worded in a report.
"""

from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from adscan_core import prompt_events as _prompt_events

from adscan_core.scan_control.vocabulary import (
    SOURCE_OPERATOR_MENU,
    SOURCE_PLATFORM,
    ControlAction,
    ControlRequest,
    consume_control_request,
)

#: Minimum seconds between two reads of the control file. The in-loop check is
#: called per unit of work (per share, per host), so the file is polled at most
#: once a second however tight the loop is.
CONTROL_FILE_POLL_INTERVAL = 1.0

#: Seconds between two reads of the control file by the unattended scan's
#: watcher thread. The in-loop checks only run where a loop asks, and a single
#: attack step (a certificate enrollment followed by the collection it
#: triggers) can run for more than a minute without asking: a "Finish now" sat
#: in the file for 65 s on 2026-11-30. The watcher reads it within this
#: interval wherever the scan is; it only registers and answers the request,
#: and the stop itself still lands at the next safe point.
CONTROL_FILE_WATCH_INTERVAL = 1.0

# ``scan_control`` request answers (``state="request"``). The first answer is
# ``accepted`` or ``not_applicable``; an accepted platform request always gets
# exactly one more, terminal answer, so the platform never waits on a request
# the engine has stopped tracking (2026-11-30: a Skip step whose route ended on
# its own two seconds later stayed "accepted" for the rest of the scan and kept
# both Skip buttons disabled).
REQUEST_ACCEPTED = "accepted"
REQUEST_NOT_APPLICABLE = "not_applicable"
#: Terminal: the request stopped what it named.
REQUEST_APPLIED = "applied"
#: Terminal: what it named ended on its own before the next safe point.
REQUEST_TARGET_FINISHED = "target_finished"
#: Terminal: the scan ended before the request could apply.
REQUEST_EXPIRED = "expired"
#: Terminal: a later request (a Skip phase, a Finish now, a Stop) took it over.
REQUEST_SUPERSEDED = "superseded"
TERMINAL_REQUEST_OUTCOMES = frozenset(
    {REQUEST_APPLIED, REQUEST_TARGET_FINISHED, REQUEST_EXPIRED, REQUEST_SUPERSEDED}
)

_ACTION_NOUNS = {
    ControlAction.SKIP_STEP: "Skip step",
    ControlAction.SKIP_PHASE: "Skip phase",
    ControlAction.ABORT_SCAN: "Stop",
    ControlAction.FINISH_SCAN: "Finish now",
}


class ScanAbortRequested(BaseException):
    """Raised at a scan boundary when the scan was asked to stop.

    A ``BaseException`` on purpose: the pipeline has many ``except Exception``
    blocks that log and continue, and none of them may swallow an abort. It is
    caught by :meth:`ScanControl.scan` (and by the scan entry points), never by
    step code.
    """

    def __init__(self, request: ControlRequest | None = None) -> None:
        super().__init__("scan stopped by the operator")
        self.request = request


@dataclass(frozen=True)
class OperatorStop:
    """One stop the gap recorder must persist.

    Attributes:
        action: ``skip_step``, ``skip_phase`` or ``abort_scan``.
        source: Where the request came from (see the vocabulary sources).
        domain: Domain the scan was working on, ``""`` when unknown.
        phase_id: Canonical ``scan_phases`` id of the phase, ``""`` when none.
        step_id: Stable id of the stopped step, ``""`` for a stop at a boundary.
        label: Client-safe display name of the step (English).
        examined: Units completed before the stop, ``None`` when not counted.
        total: Units the step had to do, ``None`` when unknown.
        unit: Plural noun for the units (``"shares"``, ``"hosts"``).
    """

    action: str
    source: str
    domain: str = ""
    phase_id: str = ""
    step_id: str = ""
    label: str = ""
    examined: int | None = None
    total: int | None = None
    unit: str = ""
    #: ``finish_scan`` only: the phase never started (it was skipped at its
    #: entry), as opposed to the phase the finish landed in.
    not_started: bool = False
    #: Who asked for the stop, when known (the console user of a platform
    #: request), ``""`` otherwise.
    requested_by: str = ""


#: Phases that still run after a ``finish_scan``: the closing of the scan
#: (reverts, settling the background work, the report). The engine installs the
#: SSOT (``scan_phases`` ``closing=True``) through :func:`set_closing_phases`;
#: this default only serves a controller used without the engine.
_DEFAULT_CLOSING_PHASES = frozenset({"report_generation", "ctem_reconciliation"})
_CLOSING_PHASES: frozenset[str] = _DEFAULT_CLOSING_PHASES


def set_closing_phases(phase_ids: Any) -> None:
    """Install the ids of the phases a ``finish_scan`` never skips."""
    global _CLOSING_PHASES
    _CLOSING_PHASES = frozenset(str(p) for p in (phase_ids or ()) if str(p or "").strip())


def is_closing_phase(phase_id: str) -> bool:
    """Whether ``phase_id`` still runs after the operator finished the scan."""
    return str(phase_id or "") in _CLOSING_PHASES


@dataclass
class StepScope:
    """One running step. Handed to the body of :meth:`ScanControl.step`.

    Attributes:
        step_id: Stable machine id (``share_credential_hunt``).
        label: Client-safe display name (``SMB share credential hunt``).
        long: Whether the body polls :meth:`should_stop` inside its loop. Only a
            long step is offered "stop this step": a step that never checks would
            make that offer a lie.
        unit: Plural noun for :meth:`progress` counts.
        phase_id: Phase the step runs in (``""`` outside a phase).
        domain: Domain the step works on (``""`` when unknown).
    """

    step_id: str
    label: str
    long: bool
    unit: str
    phase_id: str
    domain: str
    _control: "ScanControl" = field(repr=False)
    done: int | None = None
    total: int | None = None
    _stop_action: ControlAction | None = field(default=None, repr=False)
    _stop_source: str = field(default="", repr=False)
    _stop_requested_by: str = field(default="", repr=False)
    _stop_request: ControlRequest | None = field(default=None, repr=False)
    _stop_observed: bool = field(default=False, repr=False)
    record_gap: bool = True
    #: The visible wait running inside this step (``what``, ``cap_seconds``,
    #: ``elapsed_seconds``), ``None`` when none is. Rendered by the platform.
    wait: dict[str, Any] | None = field(default=None, repr=False)
    #: When this step last wrote a ``step_progress`` line (prompt event channel).
    _progress_event_at: float | None = field(default=None, repr=False)

    def should_stop(self) -> bool:
        """Cheap in-loop check: True when this step must stop launching new work.

        True for a ``skip_step`` aimed at this step, a ``skip_phase`` aimed at
        its phase, and an ``abort_scan``. Polls the control file at most once a
        second. Never raises: a loop breaks on True and returns what it has.
        """
        verdict = self._control._stop_verdict_for(self)
        if verdict is not None:
            action, request = verdict
            if not self._stop_observed:
                self._stop_observed = True
                self._stop_action = action
                self._stop_source = request.source
                self._stop_requested_by = request.requested_by
                self._stop_request = request
            return True
        return False

    def progress(self, done: int | None = None, total: int | None = None) -> None:
        """Record how far the step got, for the "N of M" gap statement."""
        if done is not None:
            self.done = max(0, int(done))
        if total is not None:
            self.total = max(0, int(total))
        self._control._emit_state()
        self._announce_progress()

    def _announce_progress(self) -> None:
        """One ``step_progress`` line a second at most, only when the channel is on."""
        if not _prompt_events.enabled():
            return
        now = time.monotonic()
        if self._progress_event_at is not None and now - self._progress_event_at < 1.0:
            return
        self._progress_event_at = now
        _prompt_events.emit(
            "step_progress", step_id=self.step_id, done=self.done, total=self.total, unit=self.unit
        )

    def set_wait(
        self, *, what: str, elapsed_seconds: float, cap_seconds: float | None = None
    ) -> None:
        """Publish the visible wait running in this step (headline and clock).

        ``what`` is the one-line operator-safe sentence naming what is awaited.
        The platform ticks the clock locally and re-anchors on each event.
        """
        wait: dict[str, Any] = {
            "what": str(what or "").strip(),
            "elapsed_seconds": round(max(0.0, float(elapsed_seconds)), 1),
        }
        if cap_seconds is not None:
            wait["cap_seconds"] = round(max(0.0, float(cap_seconds)), 1)
        self.wait = wait
        self._control._emit_state()

    def clear_wait(self) -> None:
        """The wait ended: stop publishing it."""
        if self.wait is None:
            return
        self.wait = None
        self._control._emit_state()

    @property
    def stopped(self) -> bool:
        """Whether the body observed a stop (its loop ended early)."""
        return self._stop_observed

    @property
    def stop_action(self) -> ControlAction | None:
        """The action that stopped the step, ``None`` when it ran to the end."""
        return self._stop_action if self._stop_observed else None

    @property
    def stop_source(self) -> str:
        """Where the stop came from, ``""`` when it ran to the end."""
        return self._stop_source if self._stop_observed else ""

    @property
    def stop_requested_by(self) -> str:
        """Who asked for the observed stop, ``""`` when unknown or none was observed."""
        return self._stop_requested_by if self._stop_observed else ""

    @property
    def stop_request(self) -> ControlRequest | None:
        """The request that stopped the step (who and when), ``None`` when it ran on."""
        return self._stop_request if self._stop_observed else None


class ScanControl:
    """The process-wide control plane. Use :func:`scan_control` to get it."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._scan_depth = 0
        #: Incremented on every OUTERMOST scan entry, so per-scan state kept
        #: outside the controller (keyed on it) is never carried into the next.
        self._scan_generation = 0
        # REPL command scope: every command the interactive shell runs opens
        # one, so a Ctrl+C outside a scan opens the operator menu ("Stop this
        # command and return to the prompt" / "Keep going") instead of
        # cancelling the command at an arbitrary bytecode.
        self._command_depth = 0
        self._command_label = ""
        self._command_generation = 0
        self._hard_cancel = False
        self._scan_kind = ""
        self._workspace_dir: str | None = None
        self._interactive: bool | None = None
        self._phase_id = ""
        self._domain = ""
        self._steps: list[StepScope] = []
        self._pending: ControlRequest | None = None
        self._abort: ControlRequest | None = None
        self._abort_recorded = False
        self._phase_skip = ""
        self._next_poll = 0.0
        self._gap_recorder: Callable[[OperatorStop], None] | None = None
        self._event_emitter: Callable[[dict[str, Any]], None] | None = None
        self._last_scan_aborted = False
        self._signal_count = 0
        #: Monotonic time of this scan's first SIGINT (``None`` before one).
        self._first_signal_at: float | None = None
        # (domain, phase_id) the operator cut short in this scan. Keyed by
        # domain too: the pipeline re-enters the same phase for every domain of
        # a multi-domain scan, and a stop in one is not a stop in the next.
        self._stopped_phases: set[tuple[str, str]] = set()
        # (domain, phase_id) whose skip_phase already has its own record, so the
        # phase-boundary fallback never writes a second one.
        self._phase_skip_recorded: set[tuple[str, str]] = set()
        # finish_scan: the request (who and when) once accepted, the phase it
        # landed in, and the phases skipped at their entry because of it.
        self._finish: ControlRequest | None = None
        self._finish_phase = ""
        self._finish_recorded = False
        self._phases_not_run: list[tuple[str, str]] = []
        self._last_scan_finished = False
        self._last_finish_request: ControlRequest | None = None
        # The platform request each accepted stop came from, keyed by request
        # id, with the words the answer names it by. Every entry leaves through
        # exactly one terminal answer (:meth:`_close_request`).
        self._open_requests: dict[str, tuple[ControlRequest, str]] = {}
        # Serialises reads of the control file between the scan thread and the
        # watcher, so one request is never consumed twice.
        self._poll_lock = threading.Lock()
        self._watch_stop: threading.Event | None = None
        self._watch_thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Wiring (installed once by the engine; tests use their own instance)
    # ------------------------------------------------------------------
    def set_gap_recorder(self, recorder: Callable[[OperatorStop], None] | None) -> None:
        """Install the callable that persists a stop as a coverage gap."""
        self._gap_recorder = recorder

    def set_event_emitter(
        self, emitter: Callable[[dict[str, Any]], None] | None
    ) -> None:
        """Install the callable that publishes the ``scan_control`` state event."""
        self._event_emitter = emitter

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    def active(self) -> bool:
        """Whether a command, scan or step scope is open (Ctrl+C belongs to us)."""
        with self._lock:
            return self._scan_depth > 0 or self._command_depth > 0 or bool(self._steps)

    def in_command(self) -> bool:
        """Whether a REPL command scope is open."""
        with self._lock:
            return self._command_depth > 0

    @property
    def command_label(self) -> str:
        """Display name of the running REPL command (``""`` outside one)."""
        return self._command_label

    @property
    def command_generation(self) -> int:
        """Counter bumped each time an outermost command scope opens or closes."""
        return self._command_generation

    def command_stop_pending(self) -> bool:
        """Whether the running command (outside a scan) was asked to stop."""
        with self._lock:
            return (
                self._command_depth > 0
                and self._scan_depth == 0
                and self._abort is not None
            )

    def request_hard_cancel(self, *, generation: int) -> bool:
        """Mark the command ``generation`` for an immediate stop.

        Used when a command the operator stopped has no cooperative checkpoint
        left to reach: the next SIGINT the main thread handles raises
        :class:`ScanAbortRequested` there. Refused when that command already
        ended (a stale watchdog) or a scan scope owns the stop.
        """
        with self._lock:
            if (
                self._command_depth == 0
                or self._scan_depth > 0
                or self._command_generation != generation
            ):
                return False
            self._hard_cancel = True
            return True

    def consume_hard_cancel(self) -> ControlRequest | None:
        """Return (and clear) a pending immediate command stop, if any."""
        with self._lock:
            if not self._hard_cancel:
                return None
            self._hard_cancel = False
            if self._command_depth == 0 or self._scan_depth > 0:
                return None
            return self._abort or ControlRequest(
                ControlAction.ABORT_SCAN, source=SOURCE_OPERATOR_MENU
            )

    def in_scan(self) -> bool:
        """Whether a scan scope is open."""
        with self._lock:
            return self._scan_depth > 0

    def scan_generation(self) -> int:
        """Identity of the current (or last) outermost scan: bumps on each entry."""
        with self._lock:
            return self._scan_generation

    def interactive(self) -> bool:
        """Whether the running scan has an operator at a terminal."""
        with self._lock:
            known = self._interactive
        if known is not None:
            return known
        try:
            from adscan_core.interaction import is_non_interactive  # noqa: PLC0415

            return not is_non_interactive()
        except Exception:  # noqa: BLE001 - unknown reads as unattended (safer)
            return False

    def open_steps(self) -> list[StepScope]:
        """The open steps, outermost first (a copy)."""
        with self._lock:
            return list(self._steps)

    def open_step(self, step_id: str) -> StepScope | None:
        """The innermost open step with ``step_id``, ``None`` when none is open.

        A step opened with that id and ``join_enclosing`` joins this one (see
        :meth:`step`).
        """
        with self._lock:
            return next(
                (s for s in reversed(self._steps) if s.step_id == str(step_id)), None
            )

    def current_step(self) -> StepScope | None:
        """The innermost running step, ``None`` between steps."""
        with self._lock:
            return self._steps[-1] if self._steps else None

    @property
    def phase_id(self) -> str:
        """Canonical id of the phase the scan is in (``""`` outside one)."""
        return self._phase_id

    @property
    def domain(self) -> str:
        """Domain the scan is working on (``""`` when unknown)."""
        return self._domain

    def abort_requested(self) -> bool:
        """Whether an ``abort_scan`` is pending."""
        return self._abort is not None

    def finish_requested(self) -> bool:
        """Whether the operator asked to finish the scan now (``finish_scan``)."""
        return self._finish is not None

    def finish_request(self) -> ControlRequest | None:
        """The accepted ``finish_scan`` request (who and when), ``None`` without one."""
        return self._finish

    @property
    def last_finish_request(self) -> ControlRequest | None:
        """The ``finish_scan`` request of the most recent scan (who and when), if any."""
        return self._last_finish_request

    @property
    def last_scan_finished(self) -> bool:
        """Whether the most recent scan scope ended on a ``finish_scan``."""
        return self._last_scan_finished

    def abort_request(self) -> ControlRequest | None:
        """The pending ``abort_scan`` request (who asked), ``None`` when none."""
        return self._abort

    def stop_pending(self) -> bool:
        """Whether any stop (step, phase or scan) is waiting to be honoured."""
        with self._lock:
            return self._abort is not None or self._pending is not None or bool(
                self._phase_skip
            )

    @property
    def scan_kind(self) -> str:
        """``kind`` of the OUTERMOST open scan scope (``""`` outside a scan)."""
        with self._lock:
            return self._scan_kind if self._scan_depth > 0 else ""

    @property
    def last_scan_aborted(self) -> bool:
        """Whether the most recent scan scope ended on an abort."""
        return self._last_scan_aborted

    def phase_was_stopped(self, phase_id: str, *, domain: str | None = None) -> bool:
        """Whether the operator cut ``phase_id`` short for ``domain`` in this scan.

        ``domain`` defaults to the domain the scan is working on. A phase cut
        short must not be checkpointed as complete (a resume offers it again)
        and is recorded as incomplete by the gap recorder.
        """
        key = (_domain_key(self._domain if domain is None else domain), str(phase_id))
        with self._lock:
            return key in self._stopped_phases or self.phase_skip_active(phase_id)

    def phase_skip_active(self, phase_id: str | None = None) -> bool:
        """Whether the rest of ``phase_id`` (default: the current phase) is skipped."""
        target = self._phase_id if phase_id is None else str(phase_id)
        return bool(self._phase_skip) and self._phase_skip == target

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------
    def request(self, request: ControlRequest) -> bool:
        """Register a request. Returns whether it was accepted.

        See :meth:`request_outcome`, which also says why a request was not
        applicable.
        """
        accepted, _reason = self.request_outcome(request)
        return accepted

    def request_outcome(self, request: ControlRequest) -> tuple[bool, str]:
        """Register a request. Returns ``(accepted, reason)``.

        ``continue`` is accepted and changes nothing. A ``skip_step`` with no
        long step running, or aimed at a step that already finished, is not
        applicable (stale). A ``skip_phase`` outside a phase, or aimed at a
        phase that already ended, is not applicable. An abort always wins and is
        never refused. ``reason`` is an operator-facing clause (English) saying
        why a refused request had nothing to act on, ``""`` when accepted.

        A request that replaces an earlier pending one (a Skip phase after a
        Skip step, a Finish now) closes the earlier one as ``superseded``.
        """
        accepted, reason, replaced = self._register(request)
        for old in replaced:
            self._close_request(
                old,
                REQUEST_SUPERSEDED,
                note=f"{_ACTION_NOUNS.get(request.action, request.action.value)} took it over",
            )
        return accepted, reason

    def _register(
        self, request: ControlRequest
    ) -> tuple[bool, str, list[ControlRequest]]:
        """The body of :meth:`request_outcome`, under the lock.

        Returns ``(accepted, reason, replaced)``: ``replaced`` lists the pending
        requests the new one took over (closed by the caller, outside the lock).
        """
        action = request.action
        if action == ControlAction.CONTINUE:
            return True, "", []
        with self._lock:
            if action == ControlAction.ABORT_SCAN:
                if self._abort is None:
                    self._abort = request
                return True, "", []
            step = self._steps[-1] if self._steps else None
            previous = self._pending
            replaced = (
                [previous]
                if previous is not None and previous.request_id != request.request_id
                else []
            )
            if action == ControlAction.FINISH_SCAN:
                if self._scan_depth == 0:
                    return False, "no scan is running", []
                if self._finish is not None:
                    return True, "", []
                self._finish = request
                self._finish_phase = self._phase_id
                phase = self._phase_id
                if phase and not is_closing_phase(phase):
                    # The phase in progress ends at its next safe point, like a
                    # Skip phase; every later non-closing phase is skipped at
                    # its entry (enter_phase).
                    self._phase_skip = phase
                    self._pending = ControlRequest(
                        action=ControlAction.SKIP_PHASE,
                        source=request.source,
                        target_step=step.step_id if step is not None else "",
                        target_phase=phase,
                        request_id=request.request_id,
                        created_at=request.created_at,
                        requested_by=request.requested_by,
                    )
                    return True, "", replaced
                return True, "", []
            if action == ControlAction.SKIP_STEP:
                if self._finish is not None:
                    return False, "the scan is already finishing", []
                if step is None or not step.long:
                    return False, "no step that can be stopped part-way is running", []
                if request.target_step and request.target_step != step.step_id:
                    return False, "the step it named has already finished", []
                if self._phase_skip and self._phase_skip == step.phase_id:
                    # The phase skip already stops this step; replacing it would
                    # let the steps after this one run.
                    return False, "the rest of this phase is already being skipped", []
                self._pending = ControlRequest(
                    action=action,
                    source=request.source,
                    target_step=step.step_id,
                    target_phase=step.phase_id,
                    request_id=request.request_id,
                    created_at=request.created_at,
                    requested_by=request.requested_by,
                )
                return True, "", replaced
            if action == ControlAction.SKIP_PHASE:
                phase = self._phase_id
                if self._finish is not None:
                    return False, "the scan is already finishing", []
                if not phase:
                    return False, "the scan is not inside a phase", []
                if request.target_phase and request.target_phase != phase:
                    return False, "the phase it named has already ended", []
                self._phase_skip = phase
                self._pending = ControlRequest(
                    action=action,
                    source=request.source,
                    target_step=step.step_id if step is not None else "",
                    target_phase=phase,
                    request_id=request.request_id,
                    created_at=request.created_at,
                    requested_by=request.requested_by,
                )
                return True, "", replaced
        return False, "the action is not a scan control action", []

    def poll(self, *, force: bool = False) -> None:
        """Read the platform control file (throttled to once a second).

        Called from the scan thread at every check and from the unattended
        scan's watcher thread (:meth:`_watch_control_file`); one lock keeps a
        request from being read twice. A non-forced poll that finds the other
        thread reading returns at once.
        """
        workspace_dir = self._workspace_dir
        if not workspace_dir:
            return
        if not self._poll_lock.acquire(blocking=force):
            return
        try:
            now = time.monotonic()
            if not force and now < self._next_poll:
                return
            self._next_poll = now + CONTROL_FILE_POLL_INTERVAL
            incoming = consume_control_request(workspace_dir)
            if incoming is None:
                return
            request = ControlRequest(
                action=incoming.action,
                source=incoming.source or SOURCE_PLATFORM,
                target_step=incoming.target_step,
                target_phase=incoming.target_phase,
                request_id=incoming.request_id,
                created_at=incoming.created_at,
                requested_by=incoming.requested_by,
            )
            # Held across registering and answering (an RLock, re-entered by the
            # calls inside): a step that closes on the scan thread meanwhile
            # gives its terminal answer AFTER this one, never before it.
            with self._lock:
                # What it would act on, read BEFORE registering it (a skip_phase
                # marks the phase skipped, which changes nothing about where the
                # scan is).
                position = self._request_position(incoming.action)
                step = self.current_step()
                tracked_id = (
                    incoming.request_id
                    if incoming.action in _ACTION_NOUNS and incoming.request_id
                    else ""
                )
                if tracked_id:
                    # Tracked BEFORE it is registered: the step it names may close
                    # on the scan thread right after, and that close must find it.
                    # Remembered as it acts (a Skip step that named no step acts on
                    # the one running), for its terminal answer.
                    tracked = ControlRequest(
                        action=request.action,
                        source=request.source,
                        target_step=(
                            step.step_id
                            if step is not None and request.action == ControlAction.SKIP_STEP
                            else request.target_step
                        ),
                        target_phase=request.target_phase or self._phase_id,
                        request_id=request.request_id,
                        created_at=request.created_at,
                        requested_by=request.requested_by,
                    )
                    self._open_requests[tracked_id] = (tracked, position)
                accepted, reason = self.request_outcome(request)
                if tracked_id and not accepted:
                    self._open_requests.pop(tracked_id, None)
                _debug(
                    f"scan-control: platform request {incoming.action.value} "
                    f"step={incoming.target_step or '-'} phase={incoming.target_phase or '-'} "
                    f"accepted={accepted}"
                )
                self._announce_request(
                    incoming,
                    accepted=accepted,
                    reason=reason,
                    position=position,
                    step_id=(
                        step.step_id
                        if accepted and step is not None and incoming.action == ControlAction.SKIP_STEP
                        else ""
                    ),
                )
        finally:
            self._poll_lock.release()

    def _watch_control_file(self, stop: threading.Event) -> None:
        """Read the control file every second while an unattended scan runs.

        Runs on a daemon thread started by :meth:`scan`. Never raises: a failed
        read is retried on the next tick, and the scan thread's own checks stay
        the second path.
        """
        while not stop.wait(CONTROL_FILE_WATCH_INTERVAL):
            try:
                self.poll()
            except Exception as exc:  # noqa: BLE001 - the watcher never breaks the scan
                _debug(f"scan-control: control file watch failed ({type(exc).__name__}: {exc})")

    def _start_watcher(self) -> None:
        stop = threading.Event()
        thread = threading.Thread(
            target=self._watch_control_file,
            args=(stop,),
            name="adscan-scan-control-watch",
            daemon=True,
        )
        self._watch_stop = stop
        self._watch_thread = thread
        thread.start()

    def _stop_watcher(self) -> None:
        stop, thread = self._watch_stop, self._watch_thread
        self._watch_stop = None
        self._watch_thread = None
        if stop is not None:
            stop.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=CONTROL_FILE_WATCH_INTERVAL * 3)

    def _request_position(self, action: ControlAction) -> str:
        """What a request would act on, in operator words ("" when nothing)."""
        if action == ControlAction.SKIP_STEP:
            step = self.current_step()
            return step.label if step is not None and step.long else ""
        if action == ControlAction.SKIP_PHASE:
            return _phase_title(self._phase_id) or self._phase_id
        if action == ControlAction.FINISH_SCAN:
            return "the phases left are not run; the report is written"
        return ""

    def _announce_request(
        self,
        request: ControlRequest,
        *,
        accepted: bool,
        reason: str,
        position: str,
        step_id: str = "",
    ) -> None:
        """Say what happened to a platform request: terminal line and event.

        Every request that reaches the engine leaves a line at the normal level
        and one ``scan_control`` event (``state="request"``), so a click is never
        lost in silence: accepted (it applies at the next safe point) or not
        applicable, with the reason.
        """
        action = request.action
        noun = _ACTION_NOUNS.get(action, action.value)
        if accepted:
            target = f" ({position})" if position else ""
            line = (
                f"{noun} requested from the platform{target}: it applies at the next "
                "safe point; what was found so far is kept."
            )
        else:
            line = f"{noun} requested from the platform: nothing to skip now, {reason}."
        _info(line)
        self._emit(
            {
                "state": "request",
                "request_id": request.request_id,
                "action": action.value,
                "outcome": REQUEST_ACCEPTED if accepted else REQUEST_NOT_APPLICABLE,
                "reason": reason or None,
                "target": position or None,
                "phase": self._phase_id or None,
                # Additive: the step a Skip step acts on, so the platform stops
                # waiting for it once that step is no longer the current one.
                "step": step_id or None,
                "message": line,
            }
        )

    def _close_request(
        self,
        request: ControlRequest | None,
        outcome: str,
        *,
        note: str = "",
        say: bool = False,
    ) -> None:
        """Give an accepted platform request its terminal answer, once.

        A no-op for a request the platform did not send (a menu choice, a
        SIGINT) or one already answered. ``note`` is the operator clause after
        the outcome; ``say`` also prints the line at the normal level (used when
        nothing else on the terminal says what became of the request).
        """
        if request is None or not request.request_id:
            return
        with self._lock:
            entry = self._open_requests.pop(request.request_id, None)
        if entry is None:
            return
        original, position = entry
        noun = _ACTION_NOUNS.get(original.action, original.action.value)
        target = f" ({position})" if position else ""
        line = f"{noun} requested from the platform{target}: {note}." if note else ""
        if say and line:
            _info(line)
        self._emit(
            {
                "state": "request",
                "request_id": original.request_id,
                "action": original.action.value,
                "outcome": outcome,
                "reason": None,
                "target": position or None,
                "phase": original.target_phase or self._phase_id or None,
                "step": original.target_step or None,
                "message": line or None,
            }
        )

    def _stop_verdict_for(
        self, step: StepScope
    ) -> tuple[ControlAction, ControlRequest] | None:
        self.poll()
        with self._lock:
            if self._abort is not None:
                return ControlAction.ABORT_SCAN, self._abort
            pending = self._pending
            if pending is None:
                return None
            if pending.action == ControlAction.SKIP_PHASE:
                if step.phase_id and step.phase_id == pending.target_phase:
                    return ControlAction.SKIP_PHASE, pending
                return None
            if pending.action == ControlAction.SKIP_STEP:
                if pending.target_step == step.step_id and step.long:
                    return ControlAction.SKIP_STEP, pending
            return None

    def should_stop(self) -> bool:
        """Module-level check for code that does not hold its step scope."""
        step = self.current_step()
        if step is None:
            self.poll()
            return self._abort is not None
        return step.should_stop()

    def checkpoint(self) -> None:
        """A safe point between units of work: raise when an abort is pending."""
        self.poll()
        if self._abort is not None:
            raise ScanAbortRequested(self._abort)

    # ------------------------------------------------------------------
    # Scopes
    # ------------------------------------------------------------------
    @contextlib.contextmanager
    def command(self, command_id: str, *, label: str = "") -> Iterator["ScanControl"]:
        """Open a REPL command scope (the interactive shell's dispatch opens one).

        Inside it a Ctrl+C opens the operator menu with "Stop this command and
        return to the prompt" (an ``abort_scan`` that unwinds at the next
        boundary as :class:`ScanAbortRequested`) and "Keep going", plus the
        step and phase choices when a scan or a long step runs inside the
        command. Nothing is swallowed: an abort propagates to the REPL, which
        reports the command as stopped. Nested commands share the outermost.
        """
        with self._lock:
            outermost = self._command_depth == 0
            self._command_depth += 1
            if outermost:
                self._command_label = str(label or command_id or "")
                self._command_generation += 1
                self._hard_cancel = False
                if self._scan_depth == 0 and not self._steps:
                    # A request left from an earlier command is not this one's.
                    self._reset_requests()
        try:
            yield self
        finally:
            with self._lock:
                self._command_depth = max(0, self._command_depth - 1)
                if outermost:
                    self._command_label = ""
                    self._command_generation += 1
                    self._hard_cancel = False
                    if self._scan_depth == 0 and not self._steps:
                        # Whatever the operator asked of this command is spent.
                        self._reset_requests()

    @contextlib.contextmanager
    def scan(
        self,
        *,
        kind: str,
        workspace_dir: str | None = None,
        interactive: bool | None = None,
        domain: str = "",
    ) -> Iterator["ScanControl"]:
        """Open a scan scope. Swallows :class:`ScanAbortRequested` at the end.

        Nested scans (``start_auth`` handing over to ``start_unauth``) share the
        outermost scope: only the outermost resets state and catches the abort.
        Read :attr:`last_scan_aborted` afterwards to finish the run honestly.
        """
        with self._lock:
            outermost = self._scan_depth == 0
            self._scan_depth += 1
            if outermost:
                self._scan_generation += 1
                self._reset_requests()
                self._scan_kind = str(kind or "")
                self._workspace_dir = str(workspace_dir) if workspace_dir else None
                self._interactive = interactive
                self._phase_id = ""
                self._domain = str(domain or "")
                self._last_scan_aborted = False
                self._next_poll = 0.0
                # A request left over from an earlier run in this workspace is
                # not this scan's: drop it before the first poll.
                if self._workspace_dir:
                    consume_control_request(self._workspace_dir)
        if outermost and self._workspace_dir and interactive is False:
            # Unattended (``adscan ci``, the platform): read the platform's
            # control file every second wherever the scan is, not only where a
            # loop asks (CONTROL_FILE_WATCH_INTERVAL).
            self._start_watcher()
        aborted = False
        try:
            yield self
        except ScanAbortRequested as exc:
            if not outermost:
                raise
            aborted = True
            self._record_scan_abort(exc.request)
        finally:
            if outermost:
                self._stop_watcher()
                # The last phase has no "next phase entry" to settle its skip.
                self._settle_phase_skip()
                self._record_finish()
                # A stop that landed where no boundary was left to raise it (the
                # end of the scan, a finalisation step) still stopped this run:
                # declare it like one that unwound, so the coverage names it.
                if not aborted and self._abort is not None:
                    self._record_scan_abort(self._abort)
                self._answer_open_requests_at_scan_end(
                    aborted=aborted or self._abort is not None
                )
            with self._lock:
                self._scan_depth = max(0, self._scan_depth - 1)
                if outermost:
                    if self._abort is not None:
                        aborted = True
                    self._last_scan_aborted = aborted
                    self._last_scan_finished = self._finish is not None and not aborted
                    self._last_finish_request = (
                        self._finish if self._last_scan_finished else None
                    )
                    self._reset_requests()
                    self._workspace_dir = None
                    self._interactive = None
                    self._phase_id = ""
                    self._steps.clear()
            if outermost:
                self._emit({"state": "idle"})

    def _answer_open_requests_at_scan_end(self, *, aborted: bool) -> None:
        """Give every platform request still open its terminal answer.

        The scan scope is closing: a request still waiting will never apply. A
        Skip phase was honoured by the phase it named ending (the boundary just
        recorded it); a Finish now landed; a Skip step whose step never
        reached a safe point expired; anything open under a Stop was taken over
        by it.
        """
        with self._lock:
            open_requests = [entry[0] for entry in self._open_requests.values()]
            finish = self._finish
        for request in open_requests:
            if aborted:
                self._close_request(request, REQUEST_SUPERSEDED, note="the scan was stopped")
            elif request.action == ControlAction.FINISH_SCAN or (
                finish is not None and request.request_id == finish.request_id
            ):
                self._close_request(
                    request,
                    REQUEST_APPLIED,
                    note="the phases left were not run; what was found is kept",
                )
            elif request.action == ControlAction.SKIP_PHASE:
                self._close_request(request, REQUEST_APPLIED, note="the rest of the phase was not run")
            else:
                self._close_request(
                    request,
                    REQUEST_EXPIRED,
                    note="the scan ended before the next safe point; nothing was stopped",
                    say=True,
                )

    def enter_phase(self, phase_id: str, *, domain: str | None = None) -> None:
        """Mark the start of a phase. Raises when an abort is pending.

        A pending ``skip_phase`` ends here: it named the phase in progress when
        it was requested, and a new phase entry (the next phase, or the same
        phase for the next domain of a multi-domain scan) is not that phase.
        """
        self.checkpoint()
        with self._lock:
            same_phase = self._phase_id == str(phase_id or "") and (
                domain is None or _domain_key(domain) == _domain_key(self._domain)
            )
        if same_phase and self._phase_id:
            # Announcing the phase the scan is already in (the chapter and the
            # structured phase event both enter it) changes nothing: a skip
            # requested in between must survive the second announcement.
            return
        self._settle_phase_skip()
        settled: ControlRequest | None = None
        with self._lock:
            ended_phase = self._phase_id
            self._phase_id = str(phase_id or "")
            if domain is not None:
                self._domain = str(domain or "")
            self._phase_skip = ""
            if (
                self._pending is not None
                and self._pending.action == ControlAction.SKIP_PHASE
            ):
                settled = self._pending
                self._pending = None
            finish = self._finish
            if finish is not None and self._phase_id and not is_closing_phase(self._phase_id):
                # The operator finished the scan: this phase does not run. Its
                # steps are skipped (``phase_skip_active``) and a long step that
                # opens anyway stops at once; the phase is declared not run.
                self._phase_skip = self._phase_id
                self._pending = ControlRequest(
                    action=ControlAction.SKIP_PHASE,
                    source=finish.source,
                    target_phase=self._phase_id,
                    request_id=finish.request_id,
                    created_at=finish.created_at,
                    requested_by=finish.requested_by,
                )
                key = (_domain_key(self._domain), self._phase_id)
                if key not in self._phases_not_run:
                    self._phases_not_run.append(key)
                # Never checkpointed complete, even before the record is written.
                self._stopped_phases.add(key)
            entered_phase, entered_domain = self._phase_id, self._domain
        if _prompt_events.enabled() and entered_phase:
            _prompt_events.emit("phase_entered", phase_id=entered_phase, domain=entered_domain)
        if settled is not None and not self._is_finish_request(settled):
            title = _phase_title(ended_phase) or ended_phase
            self._close_request(
                settled,
                REQUEST_APPLIED,
                note=f"the rest of {title or 'the phase'} was not run",
            )
        self._emit_state()

    @contextlib.contextmanager
    def step(
        self,
        step_id: str,
        *,
        label: str,
        long: bool = False,
        unit: str = "",
        total: int | None = None,
        domain: str | None = None,
        record_gap: bool = True,
        join_enclosing: bool = False,
    ) -> Iterator[StepScope]:
        """Run one step. Records its stop as a gap and honours an abort at exit.

        ``join_enclosing``: when a step with the SAME id is already open, the
        body gets that enclosing scope and nothing is finalised when the nested
        block exits. That is how a helper that opens its own step (one crack
        pass) runs stage after stage inside the operation that owns the step
        (the whole password recovery of a capture): a Skip step ends the
        operation, not only the stage in flight, it is answered once when the
        enclosing step closes, and the gap is recorded once. Opt-in, because a
        nested step that keeps its own counts (a nested route offer) must stay
        its own step. Without an open step of that id it opens one as usual.
        """
        self.checkpoint()
        enclosing = self.open_step(step_id) if join_enclosing else None
        if enclosing is not None:
            yield enclosing
            self.checkpoint()
            return
        with self._lock:
            scope = StepScope(
                step_id=str(step_id),
                label=str(label or step_id),
                long=bool(long),
                unit=str(unit or ""),
                phase_id=self._phase_id,
                domain=self._domain if domain is None else str(domain or ""),
                _control=self,
                total=None if total is None else max(0, int(total)),
                record_gap=bool(record_gap),
            )
            self._steps.append(scope)
        self._emit_state()
        if _prompt_events.enabled():
            # The driver's signal that Ctrl+C now opens the menu for THIS step.
            _prompt_events.emit(
                "step_started",
                step_id=scope.step_id,
                label=scope.label,
                long=scope.long,
                menu_armed=bool(scope.long and self.interactive()),
                phase_id=scope.phase_id,
                domain=scope.domain,
                unit=scope.unit,
                total=scope.total,
            )
        body_raised = True
        try:
            yield scope
            body_raised = False
        finally:
            spent: ControlRequest | None = None
            with self._lock:
                if scope in self._steps:
                    self._steps.remove(scope)
                if (
                    self._pending is not None
                    and self._pending.action == ControlAction.SKIP_STEP
                    and self._pending.target_step == scope.step_id
                ):
                    # Honoured (or the step ended first): either way it is spent.
                    spent = self._pending
                    self._pending = None
            if _prompt_events.enabled():
                _prompt_events.emit(
                    "step_ended",
                    step_id=scope.step_id,
                    stopped=bool(scope.stopped),
                    done=scope.done,
                    total=scope.total,
                )
            if scope.stopped and scope.record_gap:
                self._record_step_stop(scope)
            if spent is not None:
                self._answer_spent_step_request(spent, scope)
            with self._lock:
                # A step outside any scan (a REPL command) is its own outermost
                # scope: once it closes, nothing it was asked must outlive it.
                standalone_done = (
                    self._scan_depth == 0 and self._command_depth == 0 and not self._steps
                )
                pending_abort = self._abort
                if standalone_done:
                    self._reset_requests()
            self._emit_state()
        if not body_raised:
            if not standalone_done:
                self.checkpoint()
            elif pending_abort is not None:
                raise ScanAbortRequested(pending_abort)

    def _answer_spent_step_request(self, request: ControlRequest, scope: StepScope) -> None:
        """The terminal answer of a Skip step whose step has just closed."""
        if scope.stopped and scope.stop_action == ControlAction.SKIP_STEP:
            # The stop statement the gap recorder prints says what was kept.
            self._close_request(request, REQUEST_APPLIED, note="the step stopped and kept what it found")
        elif scope.stopped:
            self._close_request(
                request,
                REQUEST_SUPERSEDED,
                note="a broader stop ended the step first",
            )
        else:
            self._close_request(
                request,
                REQUEST_TARGET_FINISHED,
                note="it ended on its own before the next safe point; nothing was stopped",
                say=True,
            )

    def run_step(
        self,
        step_id: str,
        fn: Callable[[], Any],
        *,
        label: str,
        long: bool = False,
    ) -> bool:
        """Run ``fn`` as one step, or skip it when its phase is being skipped.

        Returns whether ``fn`` ran. Raises :class:`ScanAbortRequested` before or
        after it when an abort is pending.
        """
        self.checkpoint()
        if self.phase_skip_active():
            _debug(f"scan-control: step {step_id} skipped (phase {self._phase_id} skipped)")
            return False
        with self.step(step_id, label=label, long=long):
            fn()
        return True

    # ------------------------------------------------------------------
    # Menu support (rendering lives in interrupts.py)
    # ------------------------------------------------------------------
    def menu_choices(self) -> list[tuple[ControlAction, str]]:
        """The operator menu for the current position, in display order."""
        step = self.current_step()
        choices: list[tuple[ControlAction, str]] = []
        if step is not None and step.long and not step.stopped:
            choices.append((ControlAction.SKIP_STEP, "Stop this step and keep what it found"))
        if self._phase_id and self.in_scan() and not self.phase_skip_active():
            title = _phase_title(self._phase_id)
            suffix = f" ({title})" if title else ""
            choices.append(
                (ControlAction.SKIP_PHASE, f"Skip the rest of this phase{suffix}")
            )
        if self.in_scan() and self._finish is None:
            choices.append(
                (ControlAction.FINISH_SCAN, "Finish the scan now and write the report")
            )
        if self.in_scan():
            choices.append((ControlAction.ABORT_SCAN, "Stop the scan and return to the prompt"))
        else:
            choices.append(
                (ControlAction.ABORT_SCAN, "Stop this command and return to the prompt")
            )
        choices.append((ControlAction.CONTINUE, "Keep going"))
        return choices

    def position_line(self) -> str:
        """One line naming where the scan is, for the menu header."""
        step = self.current_step()
        parts: list[str] = []
        if step is not None:
            label = step.label
            if step.total and step.done is not None:
                unit = f" {step.unit}" if step.unit else ""
                label = f"{label} ({step.done} of {step.total}{unit})"
            parts.append(label)
        elif self._phase_id:
            parts.append(_phase_title(self._phase_id) or self._phase_id)
        elif self._command_label:
            parts.append(self._command_label)
        if self.stop_pending():
            parts.append("a stop is already pending")
        return " · ".join(parts)

    def note_signal(self) -> int:
        """Count one SIGINT seen in this scan and return the running count."""
        with self._lock:
            self._signal_count += 1
            return self._signal_count

    def note_first_signal(self, now: float) -> bool:
        """Record a SIGINT seen at monotonic ``now``; True when it is the scan's first.

        The SIGINT handler can run NESTED inside itself: CPython runs a Python
        signal handler at the next bytecode boundary of the main thread, and that
        includes the bytecode of a handler already running. One Ctrl+C reaching
        the engine twice (the TTY plus a signal-forwarding parent such as a
        onefile bootloader) therefore lands the second delivery INSIDE the first
        handler, before it has finished deciding. The time of the first signal is
        stored here, before anything else the handler does, so the nested one
        reads it and is absorbed instead of escalating to the immediate shutdown.
        Two calls interleaved inside this method can both return True; the clean
        stop they request is idempotent.
        """
        with self._lock:
            first = self._first_signal_at is None
            if first:
                self._first_signal_at = float(now)
            self._signal_count += 1
            return first

    def seconds_since_first_signal(self, now: float) -> float | None:
        """Seconds between the scan's first SIGINT and ``now`` (``None`` before one).

        Negative when ``now`` was read before a nested handler recorded the first
        signal: the caller treats that as "right behind it".
        """
        with self._lock:
            first = self._first_signal_at
        return None if first is None else float(now) - first

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _reset_requests(self) -> None:
        self._open_requests = {}
        self._pending = None
        self._abort = None
        self._finish = None
        self._finish_phase = ""
        self._finish_recorded = False
        self._phases_not_run = []
        self._abort_recorded = False
        self._phase_skip = ""
        self._signal_count = 0
        self._first_signal_at = None
        self._stopped_phases = set()
        self._phase_skip_recorded = set()

    def _is_finish_request(self, request: ControlRequest | None) -> bool:
        """Whether ``request`` is the phase skip a ``finish_scan`` stands behind."""
        finish = self._finish
        return bool(
            request is not None
            and finish is not None
            and request.request_id
            and request.request_id == finish.request_id
        )

    def _settle_phase_skip(self) -> None:
        """Record a requested ``skip_phase`` that no step recorded, once.

        A step records the skip only when it opened with ``record_gap=True``; an
        operation that declares its own early-stop gap (SMB host enrichment) opens
        with ``record_gap=False`` and so recorded nothing about the PHASE the
        operator cut short, nor did a skip that landed between steps. The phase
        boundary (the next ``enter_phase`` or the end of the scan) is the one place
        that sees every case, so the fallback lives here, mirroring how
        ``_record_scan_abort`` backs up an abort no step recorded.

        The entry names the phase only (no step, no counts): the operation's own
        gap keeps describing what it left unexamined, and this one says the
        operator cut the phase short. Keyed by (domain, phase) so a step that
        already recorded the skip is never doubled.
        """
        with self._lock:
            phase = self._phase_skip
            if not phase:
                return
            domain = self._domain
            key = (_domain_key(domain), phase)
            if key in self._phase_skip_recorded:
                return
            self._phase_skip_recorded.add(key)
            if key in self._phases_not_run:
                # Skipped at its entry by a finish: _record_finish states it.
                return
            pending_skip = (
                self._pending is not None
                and self._pending.action == ControlAction.SKIP_PHASE
            )
            source = self._pending.source if pending_skip else SOURCE_OPERATOR_MENU
            requested_by = self._pending.requested_by if pending_skip else ""
        self._record(
            OperatorStop(
                action=ControlAction.SKIP_PHASE.value,
                source=source,
                domain=domain,
                phase_id=phase,
                requested_by=requested_by,
            )
        )

    def _record_finish(self) -> None:
        """Declare a ``finish_scan`` once: where it landed and each phase not run."""
        with self._lock:
            finish = self._finish
            if finish is None or self._finish_recorded or self._abort is not None:
                return
            self._finish_recorded = True
            landed = self._finish_phase
            not_run = list(self._phases_not_run)
            domain = self._domain
        self._record(
            OperatorStop(
                action=ControlAction.FINISH_SCAN.value,
                source=finish.source,
                domain=domain,
                # A finish that landed in a closing phase cut nothing short there.
                phase_id="" if is_closing_phase(landed) else landed,
                requested_by=finish.requested_by,
            )
        )
        for phase_domain, phase_id in not_run:
            self._record(
                OperatorStop(
                    action=ControlAction.FINISH_SCAN.value,
                    source=finish.source,
                    domain=phase_domain or domain,
                    phase_id=phase_id,
                    not_started=True,
                    requested_by=finish.requested_by,
                )
            )

    def _record_step_stop(self, scope: StepScope) -> None:
        action = scope.stop_action
        if action is None:
            return
        if action == ControlAction.ABORT_SCAN:
            self._abort_recorded = True
        elif action == ControlAction.SKIP_PHASE and scope.phase_id:
            with self._lock:
                self._phase_skip_recorded.add((_domain_key(scope.domain), scope.phase_id))
        self._record(
            OperatorStop(
                action=action.value,
                source=scope.stop_source,
                domain=scope.domain,
                phase_id=scope.phase_id,
                step_id=scope.step_id,
                label=scope.label,
                examined=scope.done,
                total=scope.total,
                unit=scope.unit,
                requested_by=scope.stop_requested_by,
            )
        )

    def _record_scan_abort(self, request: ControlRequest | None) -> None:
        if self._abort_recorded:
            return
        self._abort_recorded = True
        self._record(
            OperatorStop(
                action=ControlAction.ABORT_SCAN.value,
                source=(request.source if request is not None else SOURCE_OPERATOR_MENU),
                domain=self._domain,
                phase_id=self._phase_id,
            )
        )

    def _record(self, stop: OperatorStop) -> None:
        if stop.phase_id:
            with self._lock:
                self._stopped_phases.add((_domain_key(stop.domain), stop.phase_id))
        recorder = self._gap_recorder
        if recorder is None:
            return
        try:
            recorder(stop)
        except Exception as exc:  # noqa: BLE001 - recording never breaks the scan
            _debug(f"scan-control: gap recorder failed ({type(exc).__name__}: {exc})")

    def state_document(self) -> dict[str, Any]:
        """The ``scan_control`` state the platform renders its controls from."""
        step = self.current_step()
        document: dict[str, Any] = {
            "state": "running" if self.active() else "idle",
            "phase": self._phase_id or None,
            "step": step.step_id if step is not None else None,
            "step_label": step.label if step is not None else None,
            "step_skippable": bool(step is not None and step.long and not step.stopped),
            "phase_skippable": bool(
                self._phase_id and self.in_scan() and not self.phase_skip_active()
            ),
            "stop_pending": self.stop_pending(),
            # Additive: "Finish now" is offered while a scan runs and no finish
            # is pending yet; ``finish_pending`` once one was accepted.
            "finishable": bool(self.in_scan() and self._finish is None),
            "finish_pending": self._finish is not None,
            "current": step.done if step is not None else None,
            "total": step.total if step is not None else None,
            "unit": (step.unit or None) if step is not None else None,
        }
        wait = step.wait if step is not None else None
        if wait:
            # Additive: only while a visible wait runs in the current step.
            document.update(wait)
        return document

    def _emit_state(self) -> None:
        self._emit(self.state_document())

    def _emit(self, fields: dict[str, Any]) -> None:
        emitter = self._event_emitter
        if emitter is None:
            return
        try:
            emitter(dict(fields))
        except Exception as exc:  # noqa: BLE001 - observability never breaks the scan
            _debug(f"scan-control: event emit failed ({type(exc).__name__}: {exc})")


def _domain_key(domain: str | None) -> str:
    return str(domain or "").strip().lower()


def _phase_title(phase_id: str) -> str:
    """Operator-facing title of a phase, via the injected resolver (best-effort)."""
    resolver = _PHASE_TITLE_RESOLVER
    if resolver is None or not phase_id:
        return ""
    try:
        return str(resolver(phase_id) or "")
    except Exception:  # noqa: BLE001 - a title is decoration, never a failure
        return ""


_PHASE_TITLE_RESOLVER: Callable[[str], str] | None = None


def set_phase_title_resolver(resolver: Callable[[str], str] | None) -> None:
    """Install the phase-id to title lookup (the engine owns the phase registry)."""
    global _PHASE_TITLE_RESOLVER
    _PHASE_TITLE_RESOLVER = resolver


def enter_announced_phase(phase_id: str, *, domain: str | None = None) -> None:
    """Make the phase the scan ANNOUNCES the phase the control plane is in.

    Called by the two seams that announce a phase (the structured ``phase``
    event, ``ci_events.emit_phase``, and the chapter, ``scan_phases.emit_chapter``),
    so "the web shows this phase" and "Skip phase acts on this phase" can never
    diverge: on 2026-11-30 the post-compromise route phase was announced to the
    web while the control plane still sat in CVE Verification. Lives here, not
    in the engine bridge, because ``scan_phases`` is bundled into the web
    backend, which carries ``adscan_core`` and no engine.

    Only inside a scan, and idempotent for the phase already entered. A pending
    stop raises :class:`ScanAbortRequested`, the boundary contract.
    """
    phase = str(phase_id or "").strip()
    if not phase:
        return
    control = scan_control()
    if not control.in_scan():
        return
    control.enter_phase(phase, domain=domain)


def _info(message: str) -> None:
    """One operator line at the normal level (best-effort)."""
    try:
        from adscan_core.rich_output import print_info  # noqa: PLC0415

        print_info(message)
    except Exception:  # noqa: BLE001
        pass


def _debug(message: str) -> None:
    try:
        from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

        print_info_debug(message)
    except Exception:  # noqa: BLE001
        pass


_CONTROL = ScanControl()


def scan_control() -> ScanControl:
    """Return the process-wide control plane."""
    return _CONTROL


__all__ = [
    "CONTROL_FILE_POLL_INTERVAL",
    "OperatorStop",
    "ScanAbortRequested",
    "ScanControl",
    "StepScope",
    "enter_announced_phase",
    "is_closing_phase",
    "scan_control",
    "set_closing_phases",
    "set_phase_title_resolver",
]
