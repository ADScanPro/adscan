"""Whether a scan the database calls live still has a process behind it.

The platform's database is the one place every reader asks "is a scan
running?": the web, the update helper, the worker before staging an update,
and the appliance console before it sets the clock (``SCAN_ACTIVE_SQL``). That
is only true while the row's status is. A worker that dies (a crash, an import
error, a reboot) can no longer write the terminal status, so the row stays
``running`` or ``cancelling`` forever and blocks every one of those readers,
the console's clock included (laptop appliance gate, P3-D2).

This module decides, from evidence, whether a live row has a live process, so
the platform can move an orphan to a DECLARED terminal state and every reader
keeps reading the database. Stdlib only: the web backend (a container), the
host Celery worker and the tests all import it.

Evidence, all read from Redis:

* **The scan's lease**, written by the worker's ``run_scan`` as its first act
  and refreshed every :data:`LEASE_REFRESH_SECONDS` while it runs. Present and
  fresh means alive, whatever else is seen.
* **The scan's attempt marker**, claimed once by ``run_scan`` (``SET NX``)
  before it takes the lease. It says a lease-writing worker STARTED this task,
  so a missing lease afterwards means the process is gone, with or without a
  worker heartbeat. The same claim makes a launch at most once per task: a
  redelivered message (kombu restores a dead worker's reservation after its
  visibility timeout) finds the claim and does not run the scan again.
* **A worker heartbeat**, written by every worker that writes leases, with the
  ids of the tasks it holds (reserved or running). With no heartbeat the absence
  of a lease proves nothing for a task never claimed (no worker yet, or a worker
  too old to write one), so the verdict stays unknown.
* **The task's result-backend state.** ``SUCCESS`` / ``FAILURE`` / ``REVOKED``
  with the row still live means the task ended without writing the row (P3-D1:
  every database call raised). That is definitive.
* **Where the task's own message is in the broker**, matched on its ``id``
  header and never as a substring (a message a task sent carries the sender's id
  in ``root_id`` and ``parent_id``). In a queue list it waits its turn: alive.
  In kombu's ``unacked`` hash it was handed to a worker, and it is alive only
  when a live worker's heartbeat holds it: a worker killed mid-task leaves its
  reservations there until the visibility timeout (gate C1, 2026-11-18).

Broker key layout read from kombu 5.6.2 (``kombu/transport/redis.py``, the
version the worker pins): queue lists ``<queue>`` plus ``<queue>\x06\x16<pri>``
for priorities 3, 6 and 9, the reserved hash ``unacked`` whose values are
``json.dumps([payload, exchange, routing_key])`` keyed by delivery tag, and its
score index ``unacked_index`` (delivery time). No ``global_keyprefix`` is set.

Freshness never rests on the wall clock alone: ADscan steps the host clock to a
domain controller mid-scan and the operator can set it at the console, and
Redis' own TTL follows the wall clock. A lease carries the kernel boot id and a
``CLOCK_BOOTTIME`` reading, which no wall-clock step moves, so a reader on the
same kernel ages it on that clock. A non-definitive "not running" is confirmed
by a second observation at least :data:`ORPHAN_CONFIRM_SECONDS` later, measured
with ``time.monotonic()`` in the observing process.

Nothing here writes the database; the web backend applies the outcome.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from adscan_core.wall_clock import boot_id, elapsed_clock

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

#: Redis key of a scan's lease (one per scan, written by the worker).
SCAN_LEASE_KEY_PREFIX = "adscan:scan:lease:"
#: Redis key of a worker's heartbeat (one per worker process).
WORKER_HEARTBEAT_KEY_PREFIX = "adscan:worker:heartbeat:"
#: A lease or heartbeat not refreshed for this long is stale.
LEASE_TTL_SECONDS = 120
#: How often the holder refreshes its key.
LEASE_REFRESH_SECONDS = 30
#: A non-definitive "not running" must be seen again this long after the first
#: observation before the row is moved.
ORPHAN_CONFIRM_SECONDS = 90
#: How long a worker may go without a heartbeat before systemd kills and
#: restarts it (``adscan_core.systemd_watchdog``, armed by the worker itself).
#: The heartbeat runs on its own thread every LEASE_REFRESH_SECONDS, whatever
#: the scan does; only a call that holds the interpreter lock (a C parse of a
#: large artifact: seconds) or a stopped process can delay it. The platform
#: already treats a lease older than LEASE_TTL_SECONDS, confirmed
#: ORPHAN_CONFIRM_SECONDS later, as a process that is gone, so any pause a
#: healthy worker may take is well under 210 s. Five minutes (ten missed
#: refreshes) sits above that with a margin, and a hung worker still comes back
#: in minutes, not hours.
WORKER_WATCHDOG_SECONDS = 300
#: The Celery default queue and its Redis priority sub-queues (kombu's
#: ``priority_steps`` 0/3/6/9, separator ``\x06\x16``).
CELERY_QUEUE_KEYS = ("celery", "celery\x06\x163", "celery\x06\x166", "celery\x06\x169")
#: Messages a worker reserved but has not acknowledged (kombu Redis QoS), and
#: the sorted-set index kombu keeps beside it.
CELERY_UNACKED_KEY = "unacked"
CELERY_UNACKED_INDEX_KEY = "unacked_index"
#: The scan task's registered name (what the backend dispatches).
RUN_SCAN_TASK_NAME = "run_scan"
#: Redis key claimed once per scan by the run that launched it.
SCAN_ATTEMPT_KEY_PREFIX = "adscan:scan:attempt:"
#: How long the attempt claim is kept: longer than kombu's one-hour visibility
#: timeout by far, so a redelivery always finds it.
SCAN_ATTEMPT_TTL_SECONDS = 30 * 24 * 3600
#: A close the backend asked the host worker for (``request_close``).
SCAN_CLOSING_KEY_PREFIX = "adscan:scan:closing:"
SCAN_CLOSING_TTL_SECONDS = 24 * 3600
#: Outcomes of :func:`claim_scan_attempt`.
ATTEMPT_CLAIMED = "claimed"
ATTEMPT_REPEATED = "repeated"
ATTEMPT_UNKNOWN = "unknown"
#: Result-backend key of a task's state.
CELERY_TASK_META_PREFIX = "celery-task-meta-"
#: A queue longer than this is not read through; the answer is "unknown".
QUEUE_SCAN_LIMIT = 2000
#: The machine identity a lease records (systemd's, on the host).
MACHINE_ID_PATH = "/etc/machine-id"

#: Row statuses whose engine may be alive. Mirrors the backend's
#: ``ACTIVE_SCAN_STATUSES`` and ``SCAN_ACTIVE_SQL``.
IN_FLIGHT_STATUSES = ("pending", "running", "stopping", "cancelling")
SHUTTING_DOWN_STATUSES = ("stopping", "cancelling")
#: Result-backend states that mean the task is over.
TERMINAL_TASK_STATES = frozenset({"SUCCESS", "FAILURE", "REVOKED"})

ALIVE = "alive"
NOT_RUNNING = "not_running"
UNKNOWN = "unknown"
#: The row is already terminal: nothing to assess.
ENDED = "ended"


# --------------------------------------------------------------------------- #
# The decision
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class LivenessEvidence:
    """What was observed about one live row. ``None`` means "could not be read"."""

    status: str
    task_id: Optional[str]
    lease: Optional[bool]
    worker_heartbeat: Optional[bool]
    task_state: Optional[str]
    #: The task's own message waits in a queue list.
    queued: Optional[bool]
    #: The task's own message sits in kombu's ``unacked`` hash (handed to a worker).
    reserved: Optional[bool] = False
    #: A live worker's heartbeat lists the task as held; ``None`` when a live
    #: worker does not publish what it holds.
    held_by_live_worker: Optional[bool] = False
    #: This task's attempt claim exists: a lease-writing run started it.
    attempted: Optional[bool] = False
    #: The claim was taken in this boot of the host (``None``: cannot tell).
    #: A claim of an earlier boot cannot have an engine still running.
    attempt_this_boot: Optional[bool] = None


@dataclass(frozen=True)
class LivenessVerdict:
    """``state`` is ALIVE / NOT_RUNNING / UNKNOWN / ENDED.

    ``definitive`` is True only for a NOT_RUNNING that needs no second
    observation (the task's own state says it ended).
    """

    state: str
    reason: str
    definitive: bool = False


def assess_scan_liveness(evidence: LivenessEvidence) -> LivenessVerdict:
    """Decide whether a scan row has a live process behind it.

    Conservative by construction: ALIVE on any positive sign, UNKNOWN whenever
    the evidence that would prove the negative could not be read, and
    NOT_RUNNING only when it was read and every sign is absent.
    """
    status = str(evidence.status or "").strip().lower()
    if status not in IN_FLIGHT_STATUSES:
        return LivenessVerdict(ENDED, "terminal_status")
    if evidence.lease is True:
        return LivenessVerdict(ALIVE, "lease_held")
    if evidence.lease is None:
        return LivenessVerdict(UNKNOWN, "lease_unreadable")
    state = str(evidence.task_state or "").strip().upper()
    if evidence.task_id and state in TERMINAL_TASK_STATES:
        return LivenessVerdict(NOT_RUNNING, "task_ended", definitive=True)
    if evidence.task_id and evidence.attempted is True:
        # A lease-writing run started this task and holds no lease now: its
        # process is gone, whether or not any worker is up. A message of it
        # still in the broker cannot run it again (the attempt claim refuses a
        # second launch), so neither a queue entry nor a reservation keeps it.
        return LivenessVerdict(NOT_RUNNING, "process_gone")
    if status in SHUTTING_DOWN_STATUSES:
        # A queued task the operator stopped or cancelled is refused by the
        # worker's launch gate once its row is terminal, so a queue entry does
        # not keep a shutdown alive; only a lease does.
        if evidence.worker_heartbeat is True:
            return LivenessVerdict(NOT_RUNNING, "shutdown_unacknowledged")
        return LivenessVerdict(UNKNOWN, "worker_unseen")
    if not evidence.task_id:
        if status == "pending":
            # Not dispatched yet (scheduled, waiting): not ours to judge.
            return LivenessVerdict(UNKNOWN, "not_dispatched")
        if evidence.worker_heartbeat is True:
            return LivenessVerdict(NOT_RUNNING, "no_task")
        return LivenessVerdict(UNKNOWN, "worker_unseen")
    if evidence.queued is None or evidence.reserved is None:
        return LivenessVerdict(UNKNOWN, "broker_unreadable")
    if evidence.held_by_live_worker is True:
        return LivenessVerdict(ALIVE, "held_by_worker")
    if evidence.queued is True:
        return LivenessVerdict(ALIVE, "queued")
    if evidence.reserved is True and evidence.held_by_live_worker is None:
        # Handed to a worker, and a live worker does not say what it holds.
        return LivenessVerdict(UNKNOWN, "reservation_owner_unknown")
    if evidence.attempted is None:
        return LivenessVerdict(UNKNOWN, "attempt_unreadable")
    if evidence.worker_heartbeat is not True:
        return LivenessVerdict(UNKNOWN, "worker_unseen")
    if evidence.reserved is True:
        # Reserved by a worker that no longer exists (a live one would list it).
        return LivenessVerdict(NOT_RUNNING, "reservation_orphaned")
    return LivenessVerdict(NOT_RUNNING, "worker_not_running_it")


def engine_may_still_run(evidence: LivenessEvidence) -> bool:
    """Whether a scan the decision found not running may still have its engine running.

    The engine runs in its own container, which dockerd keeps alive when the
    worker process dies (gate C1, third candidate: an engine kept assessing for
    six minutes after its row ended). Only a run that claimed the scan can have
    launched one, and only in this boot of the host. When it may, only the host
    worker can stop it, so the platform leaves the row to the worker's engine
    reaper instead of ending it while the engine still acts on the network.
    """
    if evidence.attempted is not True:
        return False
    return evidence.attempt_this_boot is not False


def run_process_ended(status: Any, lease: Optional[bool]) -> bool:
    """Whether a scan's run is over, its process included: the run-directory rule.

    The worker writes the terminal status, then promotes the run directory,
    reads it for the reconciliation, removes it, and releases the scan's lease
    LAST. So only a terminal row whose lease was read and found absent says
    nobody will read or write that run directory again. An unreadable lease
    decides nothing. Callers that would otherwise read the directory's file
    times use this instead: a scan steps the machine's clock to a domain
    controller and leaves those times in the future (hypervisor gate, T4).
    """
    value = str(getattr(status, "value", status) or "").strip().lower()
    if not value or value in IN_FLIGHT_STATUSES:
        return False
    return lease is False


#: Who ends an orphaned row. The platform (the backend's reconciler, "Mark as
#: stopped") when no assessment engine can still be running; the host worker's
#: engine reaper when one may, because only the host can see and stop it.
CLOSE_BY_PLATFORM = "platform"
CLOSE_BY_HOST_WORKER = "host_worker"


def close_owner(evidence: LivenessEvidence) -> str:
    """Who may end this row: :data:`CLOSE_BY_HOST_WORKER` while an engine may run."""
    return CLOSE_BY_HOST_WORKER if engine_may_still_run(evidence) else CLOSE_BY_PLATFORM


#: A claim younger than this may belong to a run between its claim and its
#: lease (a few milliseconds in practice); the reaper leaves it to a later pass.
ATTEMPT_SETTLE_SECONDS = 30.0


def attempt_settled(client: Any, scan_id: str, *, boot: Optional[str] = None,
                    elapsed: Optional[float] = None) -> bool:
    """Whether the scan's attempt claim is old enough that a missing lease means a lost process.

    A claim of another boot, or one whose age cannot be read, counts as settled.
    """
    record = read_scan_attempt_record(client, scan_id)
    if not isinstance(record, dict):
        return True
    now_boot = boot if boot is not None else boot_id()
    if str(record.get("boot") or "") != now_boot:
        return True
    try:
        age = float(elapsed if elapsed is not None else elapsed_clock()) - float(record.get("elapsed"))
    except (TypeError, ValueError):
        return True
    return age >= ATTEMPT_SETTLE_SECONDS


class OrphanConfirmation:
    """Confirm a non-definitive NOT_RUNNING over two observations a grace apart.

    Per process and in memory, on ``time.monotonic()``: a restart starts the
    grace again, which only delays a correction, never makes a wrong one.
    """

    def __init__(
        self,
        confirm_seconds: float = ORPHAN_CONFIRM_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._confirm = float(confirm_seconds)
        self._clock = clock
        self._first: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def observe(self, scan_id: str, status: str, verdict: LivenessVerdict) -> bool:
        """Record one observation; True when the row may be moved now."""
        key = str(scan_id)
        with self._lock:
            if verdict.state != NOT_RUNNING:
                self._first.pop(key, None)
                return False
            if verdict.definitive:
                self._first.pop(key, None)
                return True
            now = self._clock()
            seen = self._first.get(key)
            if seen is None or seen[0] != status:
                self._first[key] = (status, now)
                return False
            return now - seen[1] >= self._confirm

    def forget_except(self, scan_ids: Iterable[str]) -> None:
        """Drop the memory of rows no longer live."""
        keep = {str(s) for s in scan_ids}
        with self._lock:
            for key in list(self._first):
                if key not in keep:
                    del self._first[key]


# --------------------------------------------------------------------------- #
# The outcome: a declared terminal state, never "completed"
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class OrphanOutcome:
    status: str
    message: str
    #: Why the row ended, a token of ``adscan_core.scan_end_reason``.
    end_reason: str = "worker_lost"


#: How the platform ended the assessment engine of a scan whose process was
#: lost (``appliance/celery/adscan_celery/engine_reaper.py``), in the order
#: tried: the scan's own stop request, ``docker stop`` (the engine's signal
#: handler, with time to undo its changes), then ``docker kill``.
ENDED_BY_NONE = "none"
ENDED_BY_CONTROL_REQUEST = "control_request"
ENDED_BY_DOCKER_STOP = "docker_stop"
ENDED_BY_DOCKER_KILL = "docker_kill"
ENDED_BY_VALUES = (
    ENDED_BY_NONE,
    ENDED_BY_CONTROL_REQUEST,
    ENDED_BY_DOCKER_STOP,
    ENDED_BY_DOCKER_KILL,
)

_CLEANUP_POINTER = "The cleanup checklist shows each change it made and whether it was undone."
#: How the platform ended an assessment engine, as a client reads it.
_ENGINE_HOW_STOPPED = {
    ENDED_BY_NONE: "Its assessment engine had already stopped.",
    ENDED_BY_CONTROL_REQUEST: "The platform asked its assessment engine to stop, and it stopped on its own.",
    ENDED_BY_DOCKER_STOP: (
        "Its assessment engine did not stop when asked, so the platform stopped it and gave "
        "it time to undo its changes."
    ),
    ENDED_BY_DOCKER_KILL: (
        "Its assessment engine had to be forced to stop, so changes it made may not have been undone."
    ),
}
_ENGINE_STOP_SENTENCES = {
    ENDED_BY_CONTROL_REQUEST: _ENGINE_HOW_STOPPED[ENDED_BY_CONTROL_REQUEST] + " " + _CLEANUP_POINTER,
    ENDED_BY_DOCKER_STOP: _ENGINE_HOW_STOPPED[ENDED_BY_DOCKER_STOP] + " " + _CLEANUP_POINTER,
    ENDED_BY_DOCKER_KILL: _ENGINE_HOW_STOPPED[ENDED_BY_DOCKER_KILL] + " Check the cleanup checklist.",
}

#: Whether the change ledger of a scan whose process was lost was read back
#: (the ``change_ledger`` value of the ``scan_engine_stopped`` audit row).
CHANGE_LEDGER_INGESTED = "ingested"
CHANGE_LEDGER_NOT_INGESTED = "not_ingested"
CHANGE_LEDGER_NO_RUN_DIRECTORY = "no_run_directory"
_CHANGE_LEDGER_SENTENCES = {
    CHANGE_LEDGER_INGESTED: "Its changes were read back: " + _CLEANUP_POINTER[0].lower() + _CLEANUP_POINTER[1:],
    CHANGE_LEDGER_NOT_INGESTED: (
        "Its changes could not be read back, so the cleanup checklist may not list every change it made."
    ),
    CHANGE_LEDGER_NO_RUN_DIRECTORY: "",
}


def engine_stop_sentence(ended_by: Optional[str], change_ledger: Optional[str] = None) -> str:
    """The sentences a client reads about how the engine was stopped ("" when nothing is known).

    With ``change_ledger`` (the engine reaper knows it) the sentence says how the
    engine ended, whether it had already stopped too, and whether the changes it
    made were read back into the cleanup checklist (gate R1a). Without it, the
    wording the platform's other stops use.
    """
    key = str(ended_by or "")
    if change_ledger is None:
        return _ENGINE_STOP_SENTENCES.get(key, "")
    return _join(_ENGINE_HOW_STOPPED.get(key, ""), _CHANGE_LEDGER_SENTENCES.get(str(change_ledger), ""))


def _join(*parts: str) -> str:
    return " ".join(part for part in parts if part)


# --------------------------------------------------------------------------- #
# A stop an administrator caused by restarting the platform
# --------------------------------------------------------------------------- #

#: Why the operator stop of a scan was requested, when it was not the scan's own
#: Stop button: an administrator restarting a part of the platform the scan needs
#: (the scan worker, the database, the message broker, or all of it). Written by
#: the engine stop the platform restart runs (``engine_reaper --stop``), read by
#: whoever lands the row (the worker, or the engine reaper after the restart).
SCAN_STOP_REASON_KEY_PREFIX = "adscan:scan:stopreason:"
SCAN_STOP_REASON_TTL_SECONDS = 24 * 3600
STOP_REASON_PLATFORM_RESTART = "platform_restart"
#: The restart targets that end a scan, as the scan's reason names them. Mirrors
#: the platform recovery helper's component labels (contract-tested).
RESTART_TARGET_LABELS = {
    "worker": "scan worker",
    "postgres": "database",
    "redis": "message broker",
    "platform": "platform services",
}


def stop_reason_key(scan_id: str) -> str:
    return f"{SCAN_STOP_REASON_KEY_PREFIX}{scan_id}"


def _clean_name(value: Any, limit: int = 64) -> str:
    return "".join(ch for ch in str(value or "") if ch.isprintable()).strip()[:limit]


def record_stop_reason(
    client: Any, scan_id: str, *, by: Optional[str], target: Optional[str], requested_at: str
) -> bool:
    """Record that an administrator's platform restart is what stops ``scan_id``."""
    record = {
        "scan_id": str(scan_id),
        "reason": STOP_REASON_PLATFORM_RESTART,
        "by": _clean_name(by),
        "target": str(target or "") if str(target or "") in RESTART_TARGET_LABELS else "",
        "requested_at": requested_at,
    }
    try:
        client.set(stop_reason_key(scan_id), json.dumps(record, sort_keys=True), ex=SCAN_STOP_REASON_TTL_SECONDS)
    except Exception:  # noqa: BLE001
        return False
    return True


def read_stop_reason(client: Any, scan_id: str) -> Optional[dict[str, Any]]:
    """The recorded reason a scan was stopped by a platform restart, or ``None``."""
    try:
        raw = client.get(stop_reason_key(scan_id))
    except Exception:  # noqa: BLE001
        return None
    record = _record(raw) if raw is not None else None
    if not record or record.get("reason") != STOP_REASON_PLATFORM_RESTART:
        return None
    return record


def clear_stop_reason(client: Any, scan_id: str) -> None:
    try:
        client.delete(stop_reason_key(scan_id))
    except Exception:  # noqa: BLE001
        pass


def operator_stop_message(record: Optional[dict[str, Any]]) -> str:
    """The reason a client reads for a scan stopped by an administrator's restart.

    Same family as "Marked as stopped by ...": who stopped it and why, never a
    collection failure (the domain controller did nothing wrong).
    """
    record = record or {}
    who = _clean_name(record.get("by")) or "an administrator"
    what = RESTART_TARGET_LABELS.get(str(record.get("target") or ""))
    restart = f"to restart the {what}" if what else "to restart the platform"
    return f"Stopped by {who} {restart}, so this assessment did not finish."


def orphan_outcome(
    status: str,
    *,
    marked_by: Optional[str] = None,
    ended_by: Optional[str] = None,
    stop_reason: Optional[dict[str, Any]] = None,
    change_ledger: Optional[str] = None,
) -> OrphanOutcome:
    """The terminal status and the reason shown for an orphaned row.

    ``marked_by`` names the person who cleared it by hand ("Mark as stopped");
    without it the platform found it on its own. ``ended_by`` says how the
    platform stopped an assessment engine that outlived the scan's process.
    ``stop_reason`` is the record of an administrator's platform restart that
    stopped it (:func:`record_stop_reason`): the row lands ``stopped`` with that
    reason, whatever status it had reached. ``change_ledger`` says whether the
    engine's changes were read back (:data:`CHANGE_LEDGER_INGESTED` and the rest).
    """
    current = str(status or "").strip().lower()
    if current == "cancelling":
        target = "cancelled"
    elif current == "stopping" or marked_by or stop_reason:
        target = "stopped"
    else:
        target = "failed"
    stop = engine_stop_sentence(ended_by, change_ledger)
    if marked_by:
        # A person cleared a row whose process was already gone: the cause is
        # still the lost worker, not an operator's stop.
        return OrphanOutcome(
            target,
            _join(
                f"Marked as stopped by {marked_by}: the scan process was no longer running, "
                "so this assessment did not finish.",
                stop,
            ),
        )
    if stop_reason and target == "stopped":
        return OrphanOutcome(
            target,
            _join(
                operator_stop_message(stop_reason),
                stop,
                "No checkpoint was saved, so this scan cannot be resumed.",
            ),
            "platform_restart",
        )
    if current in ("cancelling", "stopping"):
        action = "cancellation" if current == "cancelling" else "stop"
        return OrphanOutcome(
            target,
            _join(
                f"The scan process had already stopped, so the platform completed the {action}.",
                stop,
                "No checkpoint was saved, so this scan cannot be resumed.",
            ),
            "operator_cancel" if current == "cancelling" else "operator_stop",
        )
    return OrphanOutcome(
        target,
        _join(
            "The scan process stopped unexpectedly, so this assessment did not finish.",
            stop,
            "Start a new scan to assess the environment.",
        ),
    )


# --------------------------------------------------------------------------- #
# Lease and heartbeat records
# --------------------------------------------------------------------------- #


def lease_key(scan_id: str) -> str:
    return f"{SCAN_LEASE_KEY_PREFIX}{scan_id}"


def heartbeat_key(worker: str) -> str:
    return f"{WORKER_HEARTBEAT_KEY_PREFIX}{worker}"


def machine_id() -> str:
    """This machine's identity: systemd's machine id, else the host name."""
    try:
        with open(MACHINE_ID_PATH, encoding="ascii") as handle:
            value = handle.read().strip()
        if value:
            return value
    except OSError:
        pass
    return socket.gethostname()


def holder_record(
    *,
    scan_id: str = "",
    task_id: str = "",
    machine: Optional[str] = None,
    boot: Optional[str] = None,
    pid: Optional[int] = None,
    elapsed: Optional[float] = None,
) -> dict[str, Any]:
    """The JSON a lease or heartbeat carries."""
    return {
        "v": 1,
        "scan_id": scan_id,
        "task_id": task_id,
        "machine": machine if machine is not None else machine_id(),
        "boot": boot if boot is not None else boot_id(),
        "pid": int(pid if pid is not None else os.getpid()),
        "elapsed": float(elapsed if elapsed is not None else elapsed_clock()),
    }


def _decode(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw)


def _record(raw: Any) -> Optional[dict[str, Any]]:
    try:
        value = json.loads(_decode(raw))
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def parse_record(raw: Any) -> Optional[dict[str, Any]]:
    """A lease, heartbeat or claim record as a dict; ``None`` when it is not one."""
    return _record(raw)


def record_is_fresh(raw: Any, *, boot: str, elapsed: float) -> bool:
    """Whether a present key still stands for a live holder.

    On the same kernel the record is aged on ``CLOCK_BOOTTIME``, which no
    wall-clock step moves. Otherwise (another kernel, an unreadable record)
    only Redis' own TTL can say, and the key being there is the answer.
    """
    record = _record(raw)
    if record is None:
        return True
    recorded_boot = str(record.get("boot") or "")
    if not boot or not recorded_boot or recorded_boot != boot:
        return True
    try:
        age = float(elapsed) - float(record.get("elapsed"))
    except (TypeError, ValueError):
        return True
    return age < LEASE_TTL_SECONDS


# --------------------------------------------------------------------------- #
# Reading Redis (duck-typed clients; every read returns None when it fails)
# --------------------------------------------------------------------------- #


def read_lease(
    client: Any, scan_id: str, *, boot: Optional[str] = None, elapsed: Optional[float] = None
) -> Optional[bool]:
    """True when the scan's lease is held, False when absent or stale, None if unreadable."""
    try:
        raw = client.get(lease_key(scan_id))
    except Exception:  # noqa: BLE001 - unreadable is an answer of its own
        return None
    if raw is None:
        return False
    return record_is_fresh(
        raw,
        boot=boot if boot is not None else boot_id(),
        elapsed=elapsed if elapsed is not None else elapsed_clock(),
    )


@dataclass(frozen=True)
class LiveWorkers:
    """What the fresh worker heartbeats say.

    ``present``: at least one lease-writing worker is up (``None``: unreadable).
    ``held``: the task ids those workers hold, reserved or running.
    ``complete``: every live worker published what it holds; an older worker
    does not, and then a reservation missing from ``held`` cannot be called
    orphaned.
    """

    present: Optional[bool]
    held: frozenset = frozenset()
    complete: bool = True

    def holds(self, task_id: Optional[str]) -> Optional[bool]:
        if not task_id:
            return False
        if task_id in self.held:
            return True
        if self.present is None or not self.complete:
            return None
        return False


def read_live_workers(
    client: Any, *, boot: Optional[str] = None, elapsed: Optional[float] = None
) -> LiveWorkers:
    """Read every fresh worker heartbeat once."""
    now_boot = boot if boot is not None else boot_id()
    now_elapsed = elapsed if elapsed is not None else elapsed_clock()
    present = False
    complete = True
    held: set[str] = set()
    try:
        for key in client.scan_iter(match=f"{WORKER_HEARTBEAT_KEY_PREFIX}*", count=100):
            raw = client.get(key)
            if raw is None or not record_is_fresh(raw, boot=now_boot, elapsed=now_elapsed):
                continue
            present = True
            ids = (_record(raw) or {}).get("held")
            if isinstance(ids, list):
                held.update(str(item) for item in ids if item)
            else:
                complete = False  # a live worker that does not say what it holds
    except Exception:  # noqa: BLE001
        return LiveWorkers(present=None, complete=False)
    return LiveWorkers(present=present, held=frozenset(held), complete=complete)


def read_worker_heartbeat(
    client: Any, *, boot: Optional[str] = None, elapsed: Optional[float] = None
) -> Optional[bool]:
    """True when at least one lease-writing worker heartbeats."""
    return read_live_workers(client, boot=boot, elapsed=elapsed).present


@dataclass(frozen=True)
class WorkerHeartbeat:
    """One worker's heartbeat, as the platform status panel shows it.

    ``age_seconds`` is how long ago the worker last wrote it: on the boot clock
    when the reader shares the worker's kernel (no wall-clock step moves it),
    else from Redis' own TTL; ``None`` when neither can say.
    """

    worker: str
    age_seconds: Optional[float]
    fresh: bool
    held: tuple[str, ...] = ()


def read_worker_heartbeats(
    client: Any, *, boot: Optional[str] = None, elapsed: Optional[float] = None
) -> Optional[list[WorkerHeartbeat]]:
    """Every worker heartbeat still in Redis, with its age; ``None`` when unreadable.

    The same keys :func:`read_live_workers` judges, read for display: a key
    Redis has already expired (more than :data:`LEASE_TTL_SECONDS` old by the
    wall clock) is not listed at all.
    """
    now_boot = boot if boot is not None else boot_id()
    now_elapsed = elapsed if elapsed is not None else elapsed_clock()
    beats: list[WorkerHeartbeat] = []
    try:
        for key in client.scan_iter(match=f"{WORKER_HEARTBEAT_KEY_PREFIX}*", count=100):
            raw = client.get(key)
            if raw is None:
                continue
            record = _record(raw) or {}
            age: Optional[float] = None
            recorded_boot = str(record.get("boot") or "")
            if now_boot and recorded_boot == now_boot:
                try:
                    age = max(0.0, float(now_elapsed) - float(record.get("elapsed")))
                except (TypeError, ValueError):
                    age = None
            if age is None:
                try:
                    remaining = int(client.ttl(key))
                except Exception:  # noqa: BLE001 - the age stays unknown
                    remaining = -1
                if remaining > 0:
                    age = float(max(0, LEASE_TTL_SECONDS - remaining))
            held = record.get("held")
            beats.append(
                WorkerHeartbeat(
                    worker=_decode(key)[len(WORKER_HEARTBEAT_KEY_PREFIX):],
                    age_seconds=age,
                    fresh=record_is_fresh(raw, boot=now_boot, elapsed=now_elapsed),
                    held=tuple(str(item) for item in held if item) if isinstance(held, list) else (),
                )
            )
    except Exception:  # noqa: BLE001
        return None
    return sorted(beats, key=lambda beat: beat.worker)


def read_task_state(client: Any, task_id: str) -> Optional[str]:
    """The task's state in the Celery result backend; ``PENDING`` when it has none."""
    try:
        raw = client.get(f"{CELERY_TASK_META_PREFIX}{task_id}")
    except Exception:  # noqa: BLE001
        return None
    if raw is None:
        return "PENDING"
    record = _record(raw)
    if record is None:
        return None
    return str(record.get("status") or "PENDING").upper()


def _message_task_id(payload: Any) -> str:
    """The task id a Celery message (protocol 2) carries, never its parent's or root's."""
    if not isinstance(payload, dict):
        return ""
    headers = payload.get("headers")
    if isinstance(headers, dict) and headers.get("id"):
        return str(headers.get("id"))
    properties = payload.get("properties")
    if isinstance(properties, dict) and properties.get("correlation_id"):
        return str(properties.get("correlation_id"))
    return ""


def _message_task_name(payload: Any) -> str:
    headers = payload.get("headers") if isinstance(payload, dict) else None
    return str(headers.get("task") or "") if isinstance(headers, dict) else ""


def _queue_entry_payload(raw: Any) -> Any:
    try:
        return json.loads(_decode(raw))
    except (TypeError, ValueError):
        return None


def _unacked_entry_payload(raw: Any) -> Any:
    """kombu stores ``[payload, exchange, routing_key]`` per delivery tag."""
    entry = _queue_entry_payload(raw)
    if isinstance(entry, list) and entry:
        return entry[0]
    return None


@dataclass(frozen=True)
class BrokerPresence:
    """Where a task's own message is in the broker."""

    queued: bool
    reserved_tags: tuple

    @property
    def reserved(self) -> bool:
        return bool(self.reserved_tags)


def find_task_in_broker(client: Any, task_id: str) -> Optional[BrokerPresence]:
    """Find the task's own message in the queue lists and the reserved hash.

    Matched on the message's ``id`` header only. ``None`` when the broker could
    not be read, or holds more than :data:`QUEUE_SCAN_LIMIT` entries to read.
    """
    wanted = str(task_id or "")
    if not wanted:
        return BrokerPresence(queued=False, reserved_tags=())
    queued = False
    tags: list[str] = []
    try:
        for key in CELERY_QUEUE_KEYS:
            if int(client.llen(key) or 0) > QUEUE_SCAN_LIMIT:
                return None
            for raw in client.lrange(key, 0, -1):
                if _message_task_id(_queue_entry_payload(raw)) == wanted:
                    queued = True
        if int(client.hlen(CELERY_UNACKED_KEY) or 0) > QUEUE_SCAN_LIMIT:
            return None
        for tag, raw in (client.hgetall(CELERY_UNACKED_KEY) or {}).items():
            if _message_task_id(_unacked_entry_payload(raw)) == wanted:
                tags.append(_decode(tag))
    except Exception:  # noqa: BLE001
        return None
    return BrokerPresence(queued=queued, reserved_tags=tuple(sorted(tags)))


def discard_orphan_reservations(client: Any, task_id: str, workers: LiveWorkers) -> int:
    """Remove a dead worker's reservations of ``task_id`` so kombu never redelivers them.

    Only when no live worker holds the task (``workers.holds`` is ``False``),
    only the task's own ``run_scan`` message, and atomically per tag (the hash
    entry and its index, as kombu's own ack does). Returns how many went.
    """
    if workers.holds(task_id) is not False:
        return 0
    presence = find_task_in_broker(client, task_id)
    if presence is None or not presence.reserved:
        return 0
    removed = 0
    for tag in presence.reserved_tags:
        try:
            raw = client.hget(CELERY_UNACKED_KEY, tag)
            payload = _unacked_entry_payload(raw)
            if _message_task_id(payload) != task_id or _message_task_name(payload) != RUN_SCAN_TASK_NAME:
                continue
            pipe = client.pipeline()
            pipe.zrem(CELERY_UNACKED_INDEX_KEY, tag)
            pipe.hdel(CELERY_UNACKED_KEY, tag)
            pipe.execute()
            removed += 1
        except Exception:  # noqa: BLE001 - kombu restores it later; the claim refuses it
            continue
    return removed


# --------------------------------------------------------------------------- #
# The attempt claim (one launch per task)
# --------------------------------------------------------------------------- #


def attempt_key(scan_id: str) -> str:
    return f"{SCAN_ATTEMPT_KEY_PREFIX}{scan_id}"


def closing_key(scan_id: str) -> str:
    return f"{SCAN_CLOSING_KEY_PREFIX}{scan_id}"


def request_close(client: Any, scan_id: str, *, marked_by: Optional[str], requested_at: str) -> bool:
    """Ask the host worker to stop a scan's engine and end its row (the backend cannot).

    Kept for :data:`SCAN_CLOSING_TTL_SECONDS`; the worker deletes it once done.
    """
    record = {"scan_id": str(scan_id), "marked_by": marked_by or "", "requested_at": requested_at}
    try:
        client.set(closing_key(scan_id), json.dumps(record, sort_keys=True), ex=SCAN_CLOSING_TTL_SECONDS)
    except Exception:  # noqa: BLE001
        return False
    return True


def read_close_request(client: Any, scan_id: str) -> Optional[dict[str, Any]]:
    """The pending close request of a scan, or ``None``."""
    try:
        raw = client.get(closing_key(scan_id))
    except Exception:  # noqa: BLE001
        return None
    return _record(raw) if raw is not None else None


def claim_scan_attempt(client: Any, scan_id: str, task_id: str) -> str:
    """Claim the one launch of ``scan_id``; ``ATTEMPT_REPEATED`` when it was claimed before.

    ``ATTEMPT_UNKNOWN`` when Redis could not answer: the caller launches (the
    broker is Redis too, so nothing else works either) and says so in its log.
    """
    record = holder_record(scan_id=str(scan_id), task_id=str(task_id))
    try:
        claimed = client.set(
            attempt_key(scan_id),
            json.dumps(record, sort_keys=True),
            nx=True,
            ex=SCAN_ATTEMPT_TTL_SECONDS,
        )
    except Exception:  # noqa: BLE001
        return ATTEMPT_UNKNOWN
    return ATTEMPT_CLAIMED if claimed else ATTEMPT_REPEATED


def read_scan_attempt_record(client: Any, scan_id: str) -> Any:
    """The attempt claim's record; ``None`` when absent, ``False`` when unreadable."""
    try:
        raw = client.get(attempt_key(scan_id))
    except Exception:  # noqa: BLE001
        return False
    if raw is None:
        return None
    record = _record(raw)
    return record if record is not None else False


def read_scan_attempt(client: Any, scan_id: str, task_id: Optional[str]) -> Optional[bool]:
    """Whether a run claimed ``scan_id`` (for ``task_id`` when one is given)."""
    try:
        raw = client.get(attempt_key(scan_id))
    except Exception:  # noqa: BLE001
        return None
    if raw is None:
        return False
    record = _record(raw)
    if record is None:
        return None
    if task_id and str(record.get("task_id") or "") not in ("", str(task_id)):
        return False
    return True


def gather_evidence(
    broker: Any,
    results: Any,
    *,
    scan_id: str,
    status: str,
    task_id: Optional[str],
    queue: Any = None,
    boot: Optional[str] = None,
    elapsed: Optional[float] = None,
) -> LivenessEvidence:
    """Read every piece of evidence for one row.

    ``broker`` holds the leases, heartbeats and attempt claims, ``results`` the
    task states and ``queue`` (default ``broker``) the Celery queues; they may
    be one client.
    """
    now_boot = boot if boot is not None else boot_id()
    now_elapsed = elapsed if elapsed is not None else elapsed_clock()
    tid = str(task_id or "").strip() or None
    workers = read_live_workers(broker, boot=now_boot, elapsed=now_elapsed)
    presence = (
        find_task_in_broker(queue if queue is not None else broker, tid)
        if tid
        else BrokerPresence(queued=False, reserved_tags=())
    )
    return LivenessEvidence(
        status=status,
        task_id=tid,
        lease=read_lease(broker, scan_id, boot=now_boot, elapsed=now_elapsed),
        worker_heartbeat=workers.present,
        task_state=read_task_state(results, tid) if tid else None,
        queued=presence.queued if presence is not None else None,
        reserved=presence.reserved if presence is not None else None,
        held_by_live_worker=workers.holds(tid),
        attempted=read_scan_attempt(broker, scan_id, tid) if tid else False,
        attempt_this_boot=_attempt_this_boot(broker, scan_id, now_boot) if tid else None,
    )


def _attempt_this_boot(client: Any, scan_id: str, now_boot: str) -> Optional[bool]:
    record = read_scan_attempt_record(client, scan_id)
    if not isinstance(record, dict):
        return None
    recorded = str(record.get("boot") or "")
    if not recorded or not now_boot:
        return None
    return recorded == now_boot


# --------------------------------------------------------------------------- #
# Writing (worker side)
# --------------------------------------------------------------------------- #


#: How often the holder looks for a wall-clock step between refreshes.
STEP_CHECK_SECONDS = 1.0
#: A change of the wall clock against the boot clock larger than this is a step.
STEP_TOLERANCE_SECONDS = 5.0


class LivenessHolder:
    """Hold a lease or heartbeat key while a scan or worker runs.

    The key is written at :meth:`start`, refreshed from a daemon thread every
    ``refresh_seconds`` and deleted at :meth:`release`. Redis failures are
    swallowed: a missing lease only ever makes the platform wait or ask.

    Redis keeps a key's expiry on the wall clock. A scan steps the appliance's
    wall clock to the domain controller's time, and a forward step expires every
    lease and heartbeat at once, so until the next refresh the platform read the
    worker as silent (gate S5: "No heartbeat in the last two minutes" on a
    healthy worker running a scan). The holder therefore also rewrites its key
    within :data:`STEP_CHECK_SECONDS` of a wall-clock step.
    """

    def __init__(
        self,
        client: Any,
        key: str,
        *,
        scan_id: str = "",
        task_id: str = "",
        refresh_seconds: float = LEASE_REFRESH_SECONDS,
        ttl_seconds: int = LEASE_TTL_SECONDS,
        extra: Optional[Callable[[], dict[str, Any]]] = None,
        on_write: Optional[Callable[[], Any]] = None,
        wall: Callable[[], float] = time.time,
        elapsed: Callable[[], float] = elapsed_clock,
        step_check_seconds: float = STEP_CHECK_SECONDS,
    ) -> None:
        self._client = client
        self._wall = wall
        self._elapsed = elapsed
        self._step_check = float(step_check_seconds)
        self._offset = 0.0
        self._next_due = 0.0
        self._extra = extra
        #: Called after every write attempt, from the thread that wrote: the
        #: worker's heartbeat pings systemd's watchdog here, so the watchdog
        #: sees exactly what the platform sees (the heartbeat thread running).
        #: Called whether or not Redis took the write: Redis down is not a hung
        #: worker, and a restart would not bring Redis back.
        self._on_write = on_write
        self._key = key
        self._scan_id = scan_id
        self._task_id = task_id
        self._refresh = float(refresh_seconds)
        self._ttl = int(ttl_seconds)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _clock_offset(self) -> float:
        return float(self._wall()) - float(self._elapsed())

    def _write(self) -> None:
        self._offset = self._clock_offset()
        now = float(self._elapsed())
        self._next_due = now + self._refresh
        record = holder_record(scan_id=self._scan_id, task_id=self._task_id, elapsed=now)
        if self._extra is not None:
            try:
                record.update(self._extra() or {})
            except Exception:  # noqa: BLE001 - the record goes without the extra fields
                pass
        try:
            self._client.set(self._key, json.dumps(record, sort_keys=True), ex=self._ttl)
        except Exception:  # noqa: BLE001 - see the class docstring
            pass
        if self._on_write is not None:
            try:
                self._on_write()
            except Exception:  # noqa: BLE001 - a failing ping never stops the heartbeat
                pass

    def tick(self) -> bool:
        """Write when the refresh is due or the wall clock was stepped; True when written."""
        stepped = abs(self._clock_offset() - self._offset) > STEP_TOLERANCE_SECONDS
        if stepped or float(self._elapsed()) >= self._next_due:
            self._write()
            return True
        return False

    def _run(self) -> None:
        while not self._stop.wait(max(0.0, min(self._step_check, self._next_due - float(self._elapsed())))):
            self.tick()

    def start(self) -> "LivenessHolder":
        self._write()
        self._thread = threading.Thread(
            target=self._run, name=f"liveness:{self._key}", daemon=True
        )
        self._thread.start()
        return self

    def release(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        try:
            self._client.delete(self._key)
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "LivenessHolder":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.release()


def sweep_dead_holders(
    client: Any,
    *,
    machine: Optional[str] = None,
    boot: Optional[str] = None,
    pid_alive: Optional[Callable[[int], bool]] = None,
) -> int:
    """Delete leases and heartbeats this machine left behind. Returns how many.

    Run by a worker at start. A record of this machine from an earlier boot, or
    from this boot by a process that is gone, cannot stand for anything live;
    it would otherwise survive as long as its TTL, which a wall-clock step can
    stretch by hours. Records of other machines are never touched.
    """
    if pid_alive is None:
        from adscan_core.pal.process import process_is_alive

        pid_alive = process_is_alive
    here = machine if machine is not None else machine_id()
    now_boot = boot if boot is not None else boot_id()
    removed = 0
    try:
        keys = [
            *client.scan_iter(match=f"{SCAN_LEASE_KEY_PREFIX}*", count=100),
            *client.scan_iter(match=f"{WORKER_HEARTBEAT_KEY_PREFIX}*", count=100),
        ]
        for key in keys:
            record = _record(client.get(key))
            if record is None or str(record.get("machine") or "") != here:
                continue
            same_boot = bool(now_boot) and str(record.get("boot") or "") == now_boot
            try:
                pid = int(record.get("pid"))
            except (TypeError, ValueError):
                pid = 0
            if same_boot and (pid == os.getpid() or (pid > 1 and pid_alive(pid))):
                continue
            removed += int(client.delete(key) or 0)
    except Exception:  # noqa: BLE001
        return removed
    return removed
