"""Crack-time calibration as a background job.

Measuring the cracking hardware takes a few minutes of GPU or CPU time, so an
operator who asks for it from the REPL (``benchmark calibrate``) must never wait
on it, and the scan must never block on it. The run goes through the
background-job subsystem like every other off-flow work: registered with
``(kind, scope) = ("crack_calibration", "this-machine")`` (a second request
while one runs is a no-op), run on a daemon thread inside
``background_console_context`` (it never prints into the live flow), and its
result reaches the operator through the results bus at the next safe point.

The measurement itself is ``crack_time_calibration.run_crack_time_calibration``
(about half an hour: overhead plus a short real attack per mode, rule rung and
salt count). It waits for the shared hashcat slot before every sample, so a real
crack always goes first, and a stop ends it between two samples.

A stop costs nothing measured: the calibration is written after every mode and
each saved mode is in use from that moment, so leaving the REPL mid-measurement
keeps what it got to and ``benchmark calibrate --if-needed`` measures the rest.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import background_console_context, print_exception
from adscan_internal.services.background_jobs.registry import (
    BackgroundJobRegistry,
    get_or_create_registry,
)
from adscan_internal.services.background_jobs.results_bus import (
    JobResult,
    make_registry_result_sink,
)

JOB_KIND = "crack_calibration"
JOB_SCOPE = "this-machine"


class CrackCalibrationJobRuntime:
    """Daemon-thread runtime for one calibration (``JobRuntime`` protocol)."""

    def __init__(
        self,
        shell: Any,
        *,
        job_id: str,
        sink: Callable[[JobResult], None],
        if_needed: bool = False,
        calibrate: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.shell = shell
        self.job_id = job_id
        self.sink = sink
        self.if_needed = if_needed
        self._calibrate = calibrate
        self._stop = threading.Event()
        self._summary: dict[str, Any] = {"status": "running"}
        self._thread = threading.Thread(
            target=self._run, name="crack-calibration", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        with background_console_context("crack-calibration"):
            try:
                calibrate = self._calibrate
                if calibrate is None:
                    from adscan_internal.services.crack_time_calibration import (  # noqa: PLC0415
                        run_crack_time_calibration,
                    )

                    calibrate = run_crack_time_calibration
                outcome = calibrate(
                    self.shell, if_needed=self.if_needed, stop_check=self._stop.is_set
                )
                message = str(getattr(outcome, "message", "") or "Calibration finished.")
                failed = getattr(outcome, "estimate_set", None) is None and bool(
                    getattr(outcome, "ran", True)
                )
                self._summary = {"status": "failed" if failed else "done", "message": message}
            except Exception as exc:  # noqa: BLE001 -- a job failure never reaches the scan
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                message = "The crack-time measurement did not finish."
                self._summary = {"status": "failed", "message": message}
            if self._stop.is_set():
                return
            self.sink(
                JobResult(
                    job_id=self.job_id,
                    kind=JOB_KIND,
                    scope=JOB_SCOPE,
                    summary=message,
                    detail=dict(self._summary),
                    terminal=True,
                )
            )

    def stop(self) -> None:
        # Checked between two samples: the measurement ends there, keeping every
        # mode it finished (each one was saved as it was measured) and recording
        # nothing for the modes it did not reach.
        self._stop.set()

    def snapshot(self) -> dict[str, Any]:
        return dict(self._summary)

    def is_alive(self) -> bool:
        return self._thread.is_alive()


def launch_crack_calibration_job(
    shell: Any,
    *,
    if_needed: bool = False,
    registry: Optional[BackgroundJobRegistry] = None,
    calibrate: Optional[Callable[..., Any]] = None,
) -> tuple[str, bool]:
    """Start the calibration job, or return the one already running.

    Returns ``(job_id, started)``; ``started`` is ``False`` when a calibration
    was already running.
    """
    registry = registry or get_or_create_registry(shell)
    existing = registry.find_active(JOB_KIND, JOB_SCOPE)
    if existing is not None:
        return existing.id, False
    job = registry.create(kind=JOB_KIND, scope=JOB_SCOPE)
    runtime = CrackCalibrationJobRuntime(
        shell,
        job_id=job.id,
        sink=make_registry_result_sink(registry),
        if_needed=if_needed,
        calibrate=calibrate,
    )
    registry.attach_runtime(job.id, runtime)
    runtime.start()
    return job.id, True


__all__ = [
    "CrackCalibrationJobRuntime",
    "JOB_KIND",
    "JOB_SCOPE",
    "launch_crack_calibration_job",
]
