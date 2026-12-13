"""The host worker's queues and the process that consumes each one.

The platform's host worker (``appliance/celery``) runs as separate processes so
that work of one kind never waits behind another:

* the SCAN worker consumes Celery's default queue (:data:`SCAN_QUEUE`) at
  concurrency 1. It runs assessments, connection checks and everything that
  acts on the client's network, so one assessment at a time owns the clock
  step, the listeners and the network;
* the CONTINUATION worker consumes :data:`CONTINUATION_QUEUE`: password
  recovery that continues after an assessment and the crack-time measurement,
  which can each run for hours;
* the ANALYSIS worker consumes :data:`ANALYSIS_QUEUE`: on-demand work a person
  is waiting for that reads finished workspaces and never touches the client's
  network (the remediation plan and what-if, the executive progress report).
  Behind the scan queue a plan waited for the whole assessment in progress,
  which can last hours, while the page promised a minute or two.

A process tells which one it is through :data:`WORKER_ROLE_ENV`, set by the
launcher that starts it. The scan worker carries no role.

The launcher of an appliance (``/opt/adscan/bin/appliance-celery.sh``) is not
replaced by an appliance update, so an appliance updated from an image that
predates the analysis worker has no process consuming :data:`ANALYSIS_QUEUE`.
A task sent there would never run. The analysis worker therefore keeps
:data:`ANALYSIS_WORKER_HEARTBEAT_KEY` alive in Redis, and a sender asks
:func:`analysis_queue` which queue to use: the analysis queue while that key
is present, else the scan queue, where the work runs as it did before (after
the assessment in progress), and the sender can say so.

Pure stdlib: the web backend and the worker both import it.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Optional

#: Celery's default queue, consumed by the scan worker only.
SCAN_QUEUE = "celery"
#: Post-scan continuations and the crack-time measurement.
CONTINUATION_QUEUE = "scan_continuation"
#: On-demand offline analysis of a finished workspace.
ANALYSIS_QUEUE = "analysis"

#: The environment variable a launcher sets on a worker process that is not the scan worker.
WORKER_ROLE_ENV = "ADSCAN_WORKER_ROLE"
WORKER_ROLE_CONTINUATION = "continuation"
WORKER_ROLE_ANALYSIS = "analysis"
WORKER_ROLES: tuple[str, ...] = (WORKER_ROLE_CONTINUATION, WORKER_ROLE_ANALYSIS)

#: The queue each non-scan role consumes (the launchers pass it as ``--queues``).
QUEUE_OF_ROLE: dict[str, str] = {
    WORKER_ROLE_CONTINUATION: CONTINUATION_QUEUE,
    WORKER_ROLE_ANALYSIS: ANALYSIS_QUEUE,
}

#: Written by the analysis worker while it runs; its presence means a process
#: consumes :data:`ANALYSIS_QUEUE`. Not under the scan worker's heartbeat
#: prefix, so the platform never reads it as "the scan worker is up".
ANALYSIS_WORKER_HEARTBEAT_KEY = "adscan:worker:analysis:alive"
#: How long the key lives without a refresh, and how often it is refreshed.
ANALYSIS_WORKER_HEARTBEAT_TTL_SECONDS = 120
ANALYSIS_WORKER_HEARTBEAT_REFRESH_SECONDS = 30


def worker_role(environ: Optional[Mapping[str, str]] = None) -> str:
    """This process's role (``""`` for the scan worker)."""
    env = os.environ if environ is None else environ
    return str(env.get(WORKER_ROLE_ENV) or "").strip().lower()


def is_scan_worker(environ: Optional[Mapping[str, str]] = None) -> bool:
    """Whether this process is the scan worker (no role).

    The start-up duties that belong to one process per machine (the scan
    heartbeat and its watchdog, the engine reaper, the boot sealing and
    continuation resume, the automatic crack-time measurement) run only here.
    """
    return worker_role(environ) == ""


def analysis_queue(heartbeat_present: bool) -> str:
    """The queue to send analysis work to, given whether the analysis worker is alive."""
    return ANALYSIS_QUEUE if heartbeat_present else SCAN_QUEUE


__all__ = (
    "ANALYSIS_QUEUE",
    "ANALYSIS_WORKER_HEARTBEAT_KEY",
    "ANALYSIS_WORKER_HEARTBEAT_REFRESH_SECONDS",
    "ANALYSIS_WORKER_HEARTBEAT_TTL_SECONDS",
    "CONTINUATION_QUEUE",
    "QUEUE_OF_ROLE",
    "SCAN_QUEUE",
    "WORKER_ROLES",
    "WORKER_ROLE_ANALYSIS",
    "WORKER_ROLE_CONTINUATION",
    "WORKER_ROLE_ENV",
    "analysis_queue",
    "is_scan_worker",
    "worker_role",
)
