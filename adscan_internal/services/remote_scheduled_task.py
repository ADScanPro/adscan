"""Short-lived scheduled tasks on a remote host: one definition, one lifecycle.

Several steps run one command on an assessed host by registering a scheduled
task through the native Task Scheduler interface, letting it run once and
removing it. This module is the ONLY place that

* writes the task definition (:func:`build_task_xml`, with the principal
  variants the callers need: the local SYSTEM account, or a named account);
* registers it (:func:`register_remote_task`), keeping the host's own reason when the
  registration is refused;
* waits for it and reads its result code (:func:`wait_for_task`);
* deletes it and confirms the deletion by reading the task list back
  (:func:`delete_task`, :func:`task_present`, :func:`delete_task_and_confirm`);
* sequences the whole thing with the environment-change ledger written BEFORE
  the task exists and its undo scheduled BEFORE the wait
  (:func:`run_short_lived_task`).

The definition is the shape the session step (``hassession_native``) has
registered reliably: a ``RegistrationTrigger`` with an ``EndBoundary`` (Task
Scheduler runs the task as soon as the registration returns, so no separate
run call is needed) and no ``DeleteExpiredTaskAfter`` (ADscan removes the task
itself). A second, hand-written copy of this document is how the Group Policy
refresh task came to be refused by Task Scheduler; a structural test
(``tests/unit/services/test_remote_task_definition_single_source.py``) fails
on task XML or a registration call anywhere else.

Two layers:

* functions that take an open Task Scheduler client (``rpc``), for a caller
  that already holds one connection and does other work on it between the
  registration and the removal;
* :class:`RemoteTaskClient` plus :func:`run_short_lived_task`, for a caller
  that wants the full write-ahead cleanup contract in one call.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import mark_sensitive, print_exception, print_info_debug

#: The local SYSTEM account.
SYSTEM_SID = "S-1-5-18"
#: Task Scheduler's "the task is currently running" last-result code.
TASK_STILL_RUNNING = 0x41301

#: Wait until the task has STARTED (a run time is recorded).
UNTIL_STARTED = "started"
#: Wait until the task has started AND its action has returned.
UNTIL_FINISHED = "finished"

#: How long the registration trigger stays valid. Only its presence matters:
#: the task runs once at registration and ADscan removes it right after. An
#: end boundary in the past, or none, can make Windows drop the trigger.
_TRIGGER_LIFETIME = timedelta(hours=24)
#: The default execution time limit of the reference definition.
DEFAULT_EXECUTION_TIME_LIMIT = "P3D"


# ---------------------------------------------------------------------------
# Definition
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TaskPrincipal:
    """The account a task runs as.

    ``user_id`` goes into the definition's ``UserId``: a SID, or an account
    name the host resolves itself when it parses the definition. No logon type
    is set, so the task uses the token the principal already has on the host.
    """

    user_id: str

    @classmethod
    def local_system(cls) -> TaskPrincipal:
        """The local SYSTEM account (machine-level work such as a policy refresh)."""
        return cls(SYSTEM_SID)

    @classmethod
    def account(cls, name: str) -> TaskPrincipal:
        """A named account that already has a logon session on the host."""
        return cls(str(name))


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def build_task_xml(
    *,
    principal: TaskPrincipal,
    command: str,
    arguments: str = "",
    execution_time_limit: str = DEFAULT_EXECUTION_TIME_LIMIT,
    now: datetime | None = None,
) -> str:
    """The task definition: run ``command`` once, as ``principal``, on registration.

    ``RegistrationTrigger`` fires the task the moment the registration
    completes, so no separate run call is made (running a task whose principal
    is another account needs SYSTEM-level privilege). The trigger carries an
    ``EndBoundary`` and the settings carry no ``DeleteExpiredTaskAfter``: Task
    Scheduler refuses a task that asks to be deleted after expiry when no
    trigger has an end boundary. No ``LogonType`` is set: asking for an
    interactive token needs a SYSTEM right and is refused for an ordinary
    local administrator.
    """
    end_boundary = ((now or datetime.now(UTC)) + _TRIGGER_LIFETIME).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )

    return f"""<?xml version=\"1.0\" encoding=\"UTF-16\"?>
<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">
<Triggers>
   <RegistrationTrigger>
   <EndBoundary>{end_boundary}</EndBoundary>
   </RegistrationTrigger>
</Triggers>
<Principals>
   <Principal id=\"LocalSystem\">
   <UserId>{_escape(principal.user_id)}</UserId>
   <RunLevel>HighestAvailable</RunLevel>
   </Principal>
</Principals>
<Settings>
   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
   <AllowHardTerminate>true</AllowHardTerminate>
   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
   <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
   <IdleSettings>
   <StopOnIdleEnd>true</StopOnIdleEnd>
   <RestartOnIdle>false</RestartOnIdle>
   </IdleSettings>
   <AllowStartOnDemand>true</AllowStartOnDemand>
   <Hidden>true</Hidden>
   <Enabled>true</Enabled>
   <RunOnlyIfIdle>false</RunOnlyIfIdle>
   <WakeToRun>false</WakeToRun>
   <Priority>7</Priority>
   <ExecutionTimeLimit>{_escape(execution_time_limit)}</ExecutionTimeLimit>
</Settings>
<Actions Context=\"LocalSystem\">
   <Exec>
   <Command>{_escape(command)}</Command>
   <Arguments>{_escape(arguments)}</Arguments>
   </Exec>
</Actions>
</Task>
"""


@dataclass(frozen=True, slots=True)
class TaskDefinition:
    """One short-lived task: its name, who it runs as and what it runs."""

    name: str
    principal: TaskPrincipal
    command: str
    arguments: str = ""
    execution_time_limit: str = DEFAULT_EXECUTION_TIME_LIMIT

    def xml(self, *, now: datetime | None = None) -> str:
        """The definition document Task Scheduler receives."""
        return build_task_xml(
            principal=self.principal,
            command=self.command,
            arguments=self.arguments,
            execution_time_limit=self.execution_time_limit,
            now=now,
        )


def bare_task_name(name: str) -> str:
    """A task name without the root-folder backslash."""
    return str(name or "").strip("\\")


def task_path(name: str) -> str:
    """A task name as a path in the root task folder."""
    return "\\" + bare_task_name(name)


# ---------------------------------------------------------------------------
# Reading a run
# ---------------------------------------------------------------------------


def task_run_started(info: object) -> bool:
    """Whether a task's last-run info records a run time (the task has started)."""
    return isinstance(info, dict) and bool(info.get("Year"))


def task_result_code(info: object) -> int | None:
    """The task's last result code, or ``None`` when the info carries none."""
    if not isinstance(info, dict):
        return None
    try:
        return int(info.get("LastReturnCode"))
    except (TypeError, ValueError):
        return None


def task_run_finished(info: object) -> bool:
    """Whether a task's last-run info says the run STARTED and FINISHED.

    The last result code stays :data:`TASK_STILL_RUNNING` until the action
    returns. With no readable result code the start time is the best evidence
    there is.
    """
    if not task_run_started(info):
        return False
    code = task_result_code(info)
    return code is None or code != TASK_STILL_RUNNING


# ---------------------------------------------------------------------------
# Operations on an open Task Scheduler client
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TaskRegistration:
    """Outcome of one registration. ``error`` is the host's own reason."""

    ok: bool
    task_path: str = ""
    error: str = ""


@dataclass(frozen=True, slots=True)
class TaskWait:
    """Outcome of one wait.

    ``reached`` says the awaited state (started or finished) was seen inside
    the wait; ``result_code`` is the last result code read, when one was.
    """

    reached: bool
    result_code: int | None = None


@asynccontextmanager
async def open_task_scheduler(machine: Any) -> AsyncIterator[Any]:
    """Open the Task Scheduler client over an authenticated SMB machine."""
    from aiosmb.dcerpc.v5.interfaces.tschmgr import tschrpc_from_smb  # noqa: PLC0415

    async with tschrpc_from_smb(machine.connection) as rpc:
        yield rpc


async def register_remote_task(
    rpc: Any, definition: TaskDefinition, *, now: datetime | None = None
) -> TaskRegistration:
    """Register ``definition``. A refusal carries the host's own reason."""
    registered, err = await rpc.register_task(
        definition.xml(now=now), task_name=definition.name
    )
    if err is not None:
        return TaskRegistration(ok=False, error=str(err))
    if not registered:
        return TaskRegistration(ok=False, error="the host returned no task")
    return TaskRegistration(ok=True, task_path=str(registered))


async def wait_for_task(
    rpc: Any,
    name: str,
    *,
    until: str = UNTIL_FINISHED,
    attempts: int,
    interval: float = 2.0,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> TaskWait:
    """Poll the task's last-run info until it has started or finished.

    A read that fails is treated as "not yet" and retried: the task may not
    have a run record on the first read. The wait is bounded by ``attempts``
    reads ``interval`` seconds apart; it never raises for a task that does not
    get there in time.
    """
    reached = task_run_started if until == UNTIL_STARTED else task_run_finished
    last_code: int | None = None
    for _ in range(max(0, int(attempts))):
        try:
            info, err = await rpc.get_task_last_run_info(name)
        except Exception as exc:  # noqa: BLE001 - a failed read is "not yet"
            info, err = None, exc
        if err is None:
            code = task_result_code(info)
            last_code = code if code is not None else last_code
            if reached(info):
                return TaskWait(reached=True, result_code=code)
        await sleep(interval)
    return TaskWait(reached=False, result_code=last_code)


async def delete_task(rpc: Any, name: str) -> str | None:
    """Ask the host to delete the task. Returns the host's refusal, if any.

    An exception raised by the client propagates: the caller decides whether a
    failed call is a failed removal (see :func:`delete_task_and_confirm`).
    """
    result = await rpc.delete_task(task_path(name))
    err = result[1] if isinstance(result, tuple) and len(result) > 1 else None
    return str(err) if err is not None else None


async def task_present(rpc: Any, name: str) -> tuple[bool | None, str | None]:
    """Whether the root task folder lists the task.

    ``(True | False, None)`` for a completed read; ``(None, reason)`` when the
    list could not be read, which is never a confirmed absence.
    """
    wanted = bare_task_name(name)
    names: list[str] = []
    async for listed, err in rpc.list_tasks("\\"):
        if err is not None:
            return None, str(err)
        if listed:
            names.append(bare_task_name(str(listed)))
    return wanted in names, None


async def delete_task_and_confirm(rpc: Any, name: str) -> tuple[bool, str | None]:
    """Delete the task and re-read the task list.

    ``(True, None)`` only when the re-read no longer lists the task (a task
    that was already absent also confirms); ``(False, reason)`` otherwise. The
    re-read decides, never the delete call's own answer.
    """
    delete_error: str | None = None
    try:
        delete_error = await delete_task(rpc, name)
    except Exception as exc:  # noqa: BLE001 - the re-read decides
        delete_error = str(exc)
    present, list_error = await task_present(rpc, name)
    if present is None:
        return False, f"the task list could not be re-read: {list_error}"
    if present:
        return False, delete_error or "the re-read still lists the task"
    return True, None


# ---------------------------------------------------------------------------
# The full lifecycle with the write-ahead cleanup contract
# ---------------------------------------------------------------------------


class RemoteTaskClient:
    """Task operations for a caller that opens one connection per operation.

    ``open_scheduler`` returns an async context manager yielding an open Task
    Scheduler client (for example
    ``lambda: scheduler_for_config(smb_config)``).
    """

    def __init__(
        self, open_scheduler: Callable[[], AbstractAsyncContextManager[Any]]
    ) -> None:
        self._open = open_scheduler

    async def register(self, definition: TaskDefinition) -> TaskRegistration:
        """Register the task on a fresh connection."""
        async with self._open() as rpc:
            return await register_remote_task(rpc, definition)

    async def wait(
        self,
        name: str,
        *,
        until: str = UNTIL_FINISHED,
        attempts: int,
        interval: float = 2.0,
    ) -> TaskWait:
        """Wait for the task on a fresh connection."""
        async with self._open() as rpc:
            return await wait_for_task(
                rpc, name, until=until, attempts=attempts, interval=interval
            )

    async def present(self, name: str) -> bool | None:
        """Whether the task is listed; ``None`` when that could not be read."""
        try:
            async with self._open() as rpc:
                present, _reason = await task_present(rpc, name)
                return present
        except Exception as exc:  # noqa: BLE001 - inconclusive, never an absence
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return None

    async def delete_and_confirm(self, name: str) -> tuple[bool, str | None]:
        """Delete the task and confirm it by re-reading the task list."""
        try:
            async with self._open() as rpc:
                return await delete_task_and_confirm(rpc, name)
        except Exception as exc:  # noqa: BLE001 - reported as an unconfirmed removal
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return False, str(exc)


@asynccontextmanager
async def scheduler_for_config(smb_config: Any) -> AsyncIterator[Any]:
    """Authenticate to the host in ``smb_config`` and open its Task Scheduler client."""
    from adscan_internal.services.smb_transport import (  # noqa: PLC0415
        smb_machine_with_fallback,
    )

    async with smb_machine_with_fallback(smb_config) as machine:
        async with open_task_scheduler(machine) as rpc:
            yield rpc


@dataclass(slots=True)
class TaskLedger:
    """The environment-change ledger operations of one task.

    * ``register`` writes the entry BEFORE the task is created and returns its
      id, so a crash between create and remove leaves an entry the session's
      final revert pass undoes;
    * ``schedule_undo`` records the removal as pending once the task exists,
      before the wait;
    * ``discard`` drops the entry when the registration was refused and the
      task is confirmed absent;
    * ``remove`` is the ONE removal: it deletes the task, confirms it and
      settles the entry (the live callers route it through the shared revert
      precedence), and returns whether the removal was confirmed.
    """

    register: Callable[[], str]
    schedule_undo: Callable[[str], None]
    discard: Callable[[str], None]
    remove: Callable[[str], Awaitable[bool]]


@dataclass(slots=True)
class RemoteTaskOutcome:
    """Outcome of one short-lived task."""

    #: The host accepted the registration (the task ran or is running).
    registered: bool
    task_name: str
    #: The task is confirmed gone.
    removed: bool
    #: The task may still be on the host and has to be removed by hand.
    manual_required: bool = False
    #: The host's own reason for a refused registration, or what went wrong.
    error: str = ""
    change_id: str = ""
    #: The task was seen to reach the awaited state before it was removed.
    completed: bool = False
    #: The task's last result code, when one was read.
    result_code: int | None = None


async def run_short_lived_task(
    client: RemoteTaskClient,
    definition: TaskDefinition,
    *,
    host: str,
    wait_attempts: int,
    wait_interval: float = 2.0,
    until: str = UNTIL_FINISHED,
    ledger: TaskLedger | None = None,
) -> RemoteTaskOutcome:
    """Register a task, wait for it and remove it, with the cleanup contract.

    The order is the contract: write the ledger entry, register the task,
    schedule its undo (so a crash before the removal is covered), wait for it,
    then remove it and confirm. A registration the host refuses returns
    ``registered=False`` with the host's own reason in ``error``; it is never
    silent. Without a ``ledger`` the helper deletes the task itself and
    confirms it by re-reading the task list.
    """
    name = definition.name

    async def _remove(change_id: str) -> bool:
        if ledger is not None:
            return bool(await ledger.remove(change_id))
        confirmed, _reason = await client.delete_and_confirm(name)
        return confirmed

    change_id = ledger.register() if ledger is not None else ""
    registration = await client.register(definition)
    if not registration.ok:
        reason = registration.error
        print_info_debug(
            "Remote task registration refused on "
            f"{mark_sensitive(host, 'hostname')}: "
            + reason[:300].replace("[", "(").replace("]", ")")
        )
        # A confirmed absence discards the write-ahead record; a task that is
        # (or may be) there is removed through the one removal.
        present = await client.present(name)
        if present is False:
            if ledger is not None:
                ledger.discard(change_id)
            return RemoteTaskOutcome(
                registered=False,
                task_name=name,
                removed=True,
                error=reason,
                change_id=change_id,
            )
        removed = await _remove(change_id)
        return RemoteTaskOutcome(
            registered=False,
            task_name=name,
            removed=removed,
            manual_required=not removed,
            error=reason,
            change_id=change_id,
        )

    # The task exists: record its undo BEFORE the wait, so a crash or stop
    # between here and the removal leaves the final revert pass able to act.
    if ledger is not None:
        ledger.schedule_undo(change_id)

    waited = await client.wait(
        registration.task_path or name,
        until=until,
        attempts=wait_attempts,
        interval=wait_interval,
    )

    removed = await _remove(change_id)
    if not removed:
        error = f"the scheduled task could not be removed from {host}"
    elif not waited.reached:
        error = "the task did not finish within the wait"
    else:
        error = ""
    return RemoteTaskOutcome(
        registered=True,
        task_name=name,
        removed=removed,
        manual_required=not removed,
        error=error,
        change_id=change_id,
        completed=waited.reached,
        result_code=waited.result_code,
    )


__all__ = (
    "DEFAULT_EXECUTION_TIME_LIMIT",
    "SYSTEM_SID",
    "TASK_STILL_RUNNING",
    "UNTIL_FINISHED",
    "UNTIL_STARTED",
    "RemoteTaskClient",
    "RemoteTaskOutcome",
    "TaskDefinition",
    "TaskLedger",
    "TaskPrincipal",
    "TaskRegistration",
    "TaskWait",
    "bare_task_name",
    "build_task_xml",
    "delete_task",
    "delete_task_and_confirm",
    "open_task_scheduler",
    "register_remote_task",
    "run_short_lived_task",
    "scheduler_for_config",
    "task_path",
    "task_present",
    "task_result_code",
    "task_run_finished",
    "task_run_started",
    "wait_for_task",
)
