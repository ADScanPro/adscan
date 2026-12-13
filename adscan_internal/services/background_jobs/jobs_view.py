"""Pure view helpers for the ``jobs`` command + deferred notifications.

No I/O, no printing — returns Rich renderables / strings the caller prints on
the foreground thread. Keeps rendering L1-testable.
"""
from __future__ import annotations

from typing import Any, Iterable

from rich.markup import escape
from rich.table import Table

from adscan_internal.services.background_jobs.registry import (
    YIELDED_STATE,
    BackgroundJob,
)
from adscan_internal.services.background_jobs.results_bus import JobResult

_STATE_STYLE = {
    "running": "cyan",
    YIELDED_STATE: "blue",
    "done": "green",
    "failed": "red",
    "stopped": "yellow",
    "pending": "dim",
    "handed_over": "magenta",
}

#: Operator wording of a state whose token is not plain English. Every other
#: state reads as its token.
_STATE_LABEL = {
    YIELDED_STATE: "paused",
    # Handed to the platform at scan end; it continues after this run exits.
    "handed_over": "continues after the scan",
}

#: Statuses of a LIVE crack result (``JobResult.terminal`` False): the job gave
#: the cracking device to the scan flow, or took it back. They are progress
#: reports, rendered as one line each, never handed to the harvest review.
CRACK_PROGRESS_STATUSES: frozenset[str] = frozenset({"yielded", "resumed"})

_CRACK_KIND = "cracking"


def state_label(state: str) -> str:
    """The word the operator reads for a job state (``yielded`` reads ``paused``)."""
    token = str(state or "")
    return _STATE_LABEL.get(token, token)


def _clock(iso: Any) -> str:
    """``2026-11-20T16:40:55+00:00`` -> ``16:40 UTC`` (empty when unreadable)."""
    text = str(iso or "")
    if len(text) >= 16 and text[10] == "T":
        return f"{text[11:16]} UTC"
    return ""


def _yield_count(job: BackgroundJob) -> int:
    """How many times the job gave way to the scan flow, from its own history."""
    history = [t for t in job.transitions if isinstance(t, dict)]
    from_history = sum(1 for t in history if t.get("state") == YIELDED_STATE)
    try:
        from_summary = int(job.result_summary.get("yields") or 0)
    except (TypeError, ValueError):
        from_summary = 0
    return max(from_history, from_summary)


def _last_resumed_at(job: BackgroundJob) -> str:
    """When the job last took the device back after giving way ('' if never)."""
    history = [t for t in job.transitions if isinstance(t, dict)]
    resumed = ""
    for previous, current in zip(history, history[1:]):
        if previous.get("state") == YIELDED_STATE and current.get("state") == "running":
            resumed = str(current.get("at") or "")
    return resumed


def describe_job(job: BackgroundJob) -> str:
    """One short operator line on where a job stands, or ``""`` for no detail.

    For a password-recovery job it says whether it is paused for the scan,
    when it resumed, and how it ended: finished with or without a recovery,
    or stopped before trying every candidate. Plain text, no tool names.
    """
    if job.kind != _CRACK_KIND:
        return ""
    summary = job.result_summary if isinstance(job.result_summary, dict) else {}
    parts: list[str] = []
    yields = _yield_count(job)
    if job.state == YIELDED_STATE:
        parts.append("the scan is using the cracking device; resumes after it")
    elif job.state in {"running", "pending"}:
        if yields:
            resumed = _clock(_last_resumed_at(job))
            parts.append(f"resumed {resumed}" if resumed else "resumed")
    else:
        status = str(summary.get("status") or "")
        candidates = str(summary.get("candidates") or "")
        users = summary.get("users")
        if status == "cracked":
            count = len(users) if isinstance(users, list) and users else 1
            parts.append(f"recovered {count}")
            if candidates == "incomplete":
                parts.append("stopped before trying every candidate")
        elif summary.get("engine_failed") or job.state == "failed":
            parts.append("not tested: the recovery ended in an error")
        elif candidates == "incomplete" or (job.state == "stopped" and candidates != "complete"):
            parts.append("stopped before trying every candidate")
        elif status == "uncracked" or candidates == "complete":
            parts.append("finished, nothing recovered")
    if yields:
        times = "once" if yields == 1 else f"{yields} times"
        parts.append(f"gave way to the scan {times}")
    return " · ".join(parts)


def format_jobs_table(jobs: list[BackgroundJob]) -> Table:
    """Build a table of background jobs (id, kind, scope, state, captured, detail)."""
    table = Table(title="Background jobs", show_lines=False)
    table.add_column("ID", style="bold")
    table.add_column("Kind")
    table.add_column("Scope")
    table.add_column("State")
    table.add_column("Captured", justify="right")
    table.add_column("Detail")
    for job in jobs:
        style = _STATE_STYLE.get(job.state, "white")
        captured = str(int(job.result_summary.get("captured", 0) or 0))
        table.add_row(
            job.id[:8],
            job.kind,
            escape(job.scope),
            f"[{style}]{escape(state_label(job.state))}[/{style}]",
            captured,
            escape(describe_job(job)),
        )
    return table


def is_crack_progress_result(result: Any) -> bool:
    """Whether a drained result is a live crack progress report (paused/resumed)."""
    if getattr(result, "kind", "") != _CRACK_KIND or getattr(result, "terminal", False):
        return False
    detail = getattr(result, "detail", None)
    status = str(detail.get("status") or "") if isinstance(detail, dict) else ""
    return status in CRACK_PROGRESS_STATUSES


def background_result_due(shell: Any, result: Any) -> bool:
    """Whether a queued result may be drained and acted on now.

    The drain-side half of ``scan_progress.background_results_held`` (the one
    gate). A crack progress report is display only and always due. Any other
    result waits while its own domain, or the domain the scan is working on
    (the drain's renderers act in that domain's context), still has its
    attack-path discovery ahead in this scan. A result that waits stays on the
    bus in arrival order. Fail-open: an error reads as due.
    """
    try:
        if is_crack_progress_result(result):
            return True
        from adscan_internal.services.scan_progress import (  # noqa: PLC0415
            background_results_held,
        )

        detail = getattr(result, "detail", None)
        result_domain = str(detail.get("domain") or "") if isinstance(detail, dict) else ""
        current_domain = str(getattr(shell, "domain", "") or "")
        for domain in {d for d in (result_domain, current_domain) if d}:
            if background_results_held(shell, domain):
                return False
        return True
    except Exception:  # noqa: BLE001 - never hold a result by fault
        return True


def split_crack_progress_results(
    results: Iterable[Any],
) -> tuple[list[Any], list[Any]]:
    """Split drained results into (crack progress reports, everything else)."""
    progress: list[Any] = []
    rest: list[Any] = []
    for result in results or ():
        (progress if is_crack_progress_result(result) else rest).append(result)
    return progress, rest


def format_crack_progress_lines(results: Iterable[Any]) -> list[str]:
    """One line per job for its drained progress reports, newest state wins.

    A drain often carries a job's pause AND its resume (the flow's crack is
    quick), so they fold into one line rather than two. Names the account and
    the reason, never the cracking tool; the account is marked sensitive.
    """
    from adscan_internal.rich_output import mark_sensitive  # noqa: PLC0415

    latest: dict[str, Any] = {}
    paused_in_batch: dict[str, int] = {}
    for result in results or ():
        if not is_crack_progress_result(result):
            continue
        job_id = str(getattr(result, "job_id", "") or "")
        latest[job_id] = result
        if result.detail.get("status") == "yielded":
            paused_in_batch[job_id] = paused_in_batch.get(job_id, 0) + 1
    lines: list[str] = []
    for job_id, result in latest.items():
        detail = result.detail
        user = mark_sensitive(str(detail.get("user") or result.scope or ""), "user")
        if detail.get("status") == "yielded":
            lines.append(
                f"Background password recovery for {user} paused: the scan needs the "
                "cracking device. It resumes when the scan is done with it."
            )
        elif paused_in_batch.get(job_id):
            lines.append(
                f"Background password recovery for {user} paused while the scan used "
                "the cracking device, and has resumed."
            )
        else:
            lines.append(f"Background password recovery for {user} has resumed.")
    return lines


def format_cracking_summary(jobs: list[BackgroundJob]) -> str:
    """One line: 'Cracking: N cracked · M running' (or "" when nothing to report).

    A cracked job is recognized in either production shape its
    ``result_summary`` can carry: the crack-result sink persists the terminal
    ``{"status": "cracked", ...}`` detail and marks the job ``done`` (its LAST
    result is ``terminal``; see ``results_bus.make_registry_result_sink`` /
    ``CrackingJobRuntime._run_crack_tiers``); an explicit stop or session
    finalize overwrites it with ``CrackingJobRuntime.snapshot()`` ->
    ``{"cracked": 1, ...}``. Both are checked so the count is correct
    regardless of when this runs relative to the job's lifecycle.

    ``M running`` counts the jobs still alive (``running``, or ``yielded`` while
    the scan flow holds the cracking device, also named as paused) — a finished
    crack has transitioned to ``done``, so it is counted as cracked (or, if it
    exhausted its wordlists, drops out of both tallies) and never lingers in the
    running count.
    """
    cracking_jobs = [j for j in jobs if j.kind == "cracking"]
    cracked = sum(
        1
        for j in cracking_jobs
        if j.result_summary.get("status") == "cracked" or j.result_summary.get("cracked")
    )
    running = sum(1 for j in cracking_jobs if j.state in {"running", YIELDED_STATE})
    paused = sum(1 for j in cracking_jobs if j.state == YIELDED_STATE)
    if not cracked and not running:
        return ""
    line = f"Cracking: {cracked} cracked · {running} running"
    if paused:
        line += f" ({paused} paused for the scan)"
    return line


def format_notification_line(results: list[JobResult]) -> str:
    """Return a single compact line summarizing new job results (or "")."""
    if not results:
        return ""
    n = len(results)
    return (
        f"ℹ  {n} new background job result{'s' if n != 1 else ''} "
        "— type 'jobs' for details."
    )
