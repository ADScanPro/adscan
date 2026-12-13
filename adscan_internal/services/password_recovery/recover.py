"""``adscan recover``: resume a workspace's open password recovery in the foreground.

Spec ``2026-12-09-password-recovery-service.md`` section 9. The work a session
left (the job store's open jobs) is grouped into one crack per (domain, hash
mode, capture origin, effort), handed to the ONE launch seam
(``cracking_enqueue.enqueue_cracking_job``) and waited for inside a scan-control
long step. Every result reaches the workspace through the drain
(``_drain_and_render_background_notifications``), which applies it through the
crack-outcome seam and settles the store; nothing here writes a result.

Runs as the scan that asked for the work (the jobs' subscriber) for the
credential-testing ledger, so the passes that scan finished are left out and
an interrupted pass resumes from its restore point.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from adscan_core import password_recovery_store as prs
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info
from adscan_internal.services.password_recovery.routing import store_for

_POLL_SECONDS = 3.0
_TIER0 = frozenset({"tier0_direct", "tier0_escalation_capable"})
_BATCHES_DIRNAME = "batches"
#: ``adscan recover`` exits 3 when it ends with jobs left, the incomplete-run code.
EXIT_INCOMPLETE = 3

WaitFn = Callable[[Any, set, list], bool]
FinishFn = Callable[[Any, bool], None]


@dataclass
class RecoverResult:
    """What one ``adscan recover`` run reached."""

    selected: int = 0
    recovered: int = 0
    left: int = 0
    stopped: bool = False

    @property
    def exit_code(self) -> int:
        return EXIT_INCOMPLETE if self.left else 0


@dataclass
class _Batch:
    domain: str
    mode: str
    capture_origin: str
    effort: str
    jobs: list[dict[str, Any]]


def _selected_jobs(
    store: prs.RecoveryStore, *, accounts: Iterable[str], resume: bool
) -> list[dict[str, Any]]:
    wanted = {str(a).strip().casefold() for a in accounts or () if str(a).strip()}
    jobs = store.open_jobs(include_stopped=resume)
    if wanted:
        jobs = [j for j in jobs if str(j.get("account") or "").casefold() in wanted]
    return jobs


def _batches(jobs: list[dict[str, Any]], effort_override: str) -> list[_Batch]:
    groups: dict[tuple[str, str, str, str], _Batch] = {}
    for job in jobs:
        effort = prs.higher_effort(job.get("effort"), effort_override) or str(job.get("effort") or "")
        key = (
            str(job.get("domain") or ""),
            str(job.get("mode") or ""),
            str(job.get("capture_origin") or ""),
            effort,
        )
        batch = groups.setdefault(key, _Batch(*key, jobs=[]))
        batch.jobs.append(job)
    return list(groups.values())


def _batch_file(store: prs.RecoveryStore, batch: _Batch) -> str:
    """Write the batch's hash lines into the sealed vault; return the path.

    The name is keyed on the batch's identity (domain, mode, origin, effort),
    not on its members, so the pot hashcat keeps beside it survives a job
    joining or settling: a run that died after a recovery reached the pot but
    before it reached the outbox gives it back at the next run's ``--show``.
    """
    lines: list[str] = []
    for job in batch.jobs:
        lines.extend(store.hash_lines(job["key"]))
    identity = (batch.domain.casefold(), batch.mode, batch.capture_origin, batch.effort)
    digest = hashlib.sha256("\x1f".join(identity).encode("utf-8")).hexdigest()[:16]
    directory = store.vault / _BATCHES_DIRNAME
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{digest}.txt"
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write("".join(f"{line}\n" for line in lines))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return str(path)


def _default_enqueue() -> Callable[..., Optional[str]]:
    from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
        enqueue_cracking_job,
    )

    return enqueue_cracking_job


def _adopt_subscriber(shell: Any, jobs: list[dict[str, Any]]) -> None:
    from adscan_internal.services import credential_ledger_state  # noqa: PLC0415

    for job in jobs:
        subscribers = [s for s in job.get("subscribers") or [] if s]
        if subscribers:
            credential_ledger_state.adopt_scan_id(shell, subscribers[-1])
            return


def _drain(shell: Any) -> None:
    drain = getattr(shell, "_drain_and_render_background_notifications", None)
    if callable(drain):
        drain()


def _wait_in_long_step(shell: Any, job_ids: set, keys: list) -> bool:
    """Drain until the cracks end or a stop is asked (Ctrl+C, ``--stop``). Returns stopped.

    A visible wait without a cap: the effort's wordlists and rules bound the
    run, not a clock. A job cut short stays resumable in the store and the
    credential testing record says the account was tested in part, so the step
    records no gap of its own.
    """
    from adscan_core.scan_control import scan_control  # noqa: PLC0415
    from adscan_core.scan_control.visible_wait import visible_wait  # noqa: PLC0415
    from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
        get_or_create_registry,
    )

    registry = get_or_create_registry(shell)
    store = store_for(shell)
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")

    def _running() -> list[Any]:
        return [job for job in registry.active() if job.id in job_ids]

    def _left() -> int:
        if store is None:
            return len(keys)
        open_keys = {j["key"] for j in store.open_jobs()}
        return sum(1 for k in keys if k in open_keys)

    stopped = False
    with scan_control().scan(kind="password_recovery", workspace_dir=workspace_dir, interactive=False):
        with visible_wait(
            "Recovering the passwords the earlier scan left, until every wordlist and rule of "
            "the effort has been tried.",
            cap_seconds=None,
            step_id="password_recovery",
            label="Password recovery",
            record_gap=False,
        ) as wait:
            while _running():
                if store is not None and any(store.stop_requested(k) for k in keys):
                    stopped = True
                    break
                _drain(shell)
                left = _left()
                wait.step.progress(done=len(keys) - left)
                wait.set_status(f"{left} account{'s' if left != 1 else ''} left to try.")
                if not wait.sleep(_POLL_SECONDS):
                    stopped = True
                    break
            if stopped:
                wait.gave_up("Stopped; what is left stays in the workspace for the next run.")
            else:
                wait.observed("Every crack ended")
    if stopped:
        for job in _running():
            registry.stop(job.id)
    _drain(shell)
    return stopped


def _default_finish(shell: Any, recovered_any: bool) -> None:
    from adscan_internal.services.background_jobs.password_recovery import (  # noqa: PLC0415
        _finish_session,
    )

    _finish_session(shell, recovered_any)


def run_store_recovery(
    shell: Any,
    *,
    accounts: Iterable[str] = (),
    effort: str = "",
    resume: bool = False,
    background: bool = False,
    enqueue: Optional[Callable[..., Optional[str]]] = None,
    wait: Optional[WaitFn] = None,
    finish: Optional[FinishFn] = None,
) -> RecoverResult:
    """Resume the workspace's open recovery jobs and wait for them. Never raises.

    ``accounts`` narrows the run to named accounts; ``effort`` raises a job's
    effort (never lowers it); ``resume`` includes jobs someone stopped.
    ``background`` (the REPL verb) launches the cracks and returns: the session
    drains their results at the prompt as for any background crack.
    """
    result = RecoverResult()
    store = store_for(shell)
    if store is None:
        return result
    try:
        jobs = _selected_jobs(store, accounts=accounts, resume=resume)
        result.selected = len(jobs)
        if not jobs:
            return result
        keys = [j["key"] for j in jobs]
        store.clear_stop()
        _adopt_subscriber(shell, jobs)
        launch = enqueue or _default_enqueue()
        job_ids: set = set()
        for batch in _batches(jobs, str(effort or "")):
            hash_file = _batch_file(store, batch)
            job_id = launch(
                shell,
                domain=batch.domain,
                user=str(batch.jobs[0].get("account") or ""),
                mode=batch.mode,
                hash_file=hash_file,
                effort=batch.effort or None,
                capture_origin=batch.capture_origin or None,
            )
            if job_id:
                job_ids.add(job_id)
                for job in batch.jobs:
                    store.update_job(job["key"], state=prs.STATE_RUNNING, last_started_at=prs._now())
        if background:
            result.left = len(keys)
            return result
        if job_ids:
            result.stopped = bool((wait or _wait_in_long_step)(shell, job_ids, keys))
        for key in keys:
            job = store.read_job(key) or {}
            if job.get("state") == prs.STATE_RUNNING:
                # A job whose crack ended without a settling result stays resumable.
                store.update_job(key, state=prs.STATE_QUEUED)
        states = {key: (store.read_job(key) or {}).get("state") for key in keys}
        result.recovered = sum(1 for s in states.values() if s == prs.STATE_RECOVERED)
        result.left = sum(1 for s in states.values() if s in prs.OPEN_STATES)
        if result.stopped:
            for key, state in states.items():
                if state in prs.OPEN_STATES:
                    store.update_job(key, state=prs.STATE_STOPPED, stop_reason="stopped_by_person")
        (finish or _default_finish)(shell, bool(result.recovered))
    except Exception as exc:  # noqa: BLE001 - jobs stay in the store for the next run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        result.left = result.left or result.selected
    return result


def session_notice(shell: Any) -> str:
    """The line an interactive session prints when the workspace has recovery left; ``""`` otherwise."""
    from adscan_internal.services.password_recovery.summary import pending_accounts  # noqa: PLC0415

    count, _tier0 = pending_accounts(shell)
    if not count:
        return ""
    noun = "account" if count == 1 else "accounts"
    return f"Password recovery left {count} {noun} untried in this workspace. Type `recover` to resume it."


def request_stop(shell: Any) -> None:
    """Ask a running ``adscan recover`` (or the service) to stop every job of the workspace."""
    store = store_for(shell)
    if store is not None:
        store.request_stop()


def status_rows(shell: Any) -> list[dict[str, Any]]:
    """One row per job of the workspace, for ``adscan recover --status``. No secret."""
    store = store_for(shell)
    if store is None:
        return []
    rows = []
    for job in store.iter_jobs():
        rows.append(
            {
                "domain": str(job.get("domain") or ""),
                "account": str(job.get("account") or ""),
                "kind": prs.hash_kind(job.get("mode")).split("-", 1)[0],
                "state": str(job.get("state") or ""),
                "effort": str(job.get("effort") or ""),
                "tier0": job.get("privilege_tier") in _TIER0,
                "stop_reason": str(job.get("stop_reason") or ""),
            }
        )
    return rows


def print_outcome(result: RecoverResult) -> None:
    """The operator's summary of a run."""
    if not result.selected:
        print_info("There is no password recovery left to run in this workspace.")
        return
    noun = "password" if result.recovered == 1 else "passwords"
    line = f"Password recovery {'stopped' if result.stopped else 'ended'}: {result.recovered} {noun} recovered"
    if result.left:
        line += f", {result.left} account{'s' if result.left != 1 else ''} left to try"
    print_info(line + ".")


__all__ = [
    "EXIT_INCOMPLETE",
    "RecoverResult",
    "print_outcome",
    "request_stop",
    "run_store_recovery",
    "session_notice",
    "status_rows",
]
