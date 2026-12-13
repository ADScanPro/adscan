"""What a scheduled run does without an operator, in plain words.

A scheduled run on the Enterprise platform runs unattended by default, whatever
its policy (founder decision 2026-11-23): it executes, on its own, exactly the
attack steps the policy allows. The schedule says so before it runs (the form
and the schedule page) and the run says so after (the report, the scan record),
and both sentences are worded HERE, once, so no surface words them differently.

The step SET is the policy's resolution (``ResolvedScanPolicy.effective_ids``);
this module only names it. Stdlib only: the engine, the renderers, the web
backend and the worker import it.

Design: docs/superpowers/specs/2026-11-23-scheduled-runs-unattended.md.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core.scan_policy.execution import (
    RUN_EXECUTION_ATTENDED,
    RUN_EXECUTION_REASON_SCHEDULED,
    RUN_EXECUTION_UNATTENDED,
    normalize_run_execution,
)

#: Default run-level mode of a NEW schedule.
DEFAULT_SCHEDULE_RUN_EXECUTION = RUN_EXECUTION_UNATTENDED

#: The two choices a schedule offers, labelled for a selector.
SCHEDULE_RUN_EXECUTION_LABELS: dict[str, str] = {
    RUN_EXECUTION_UNATTENDED: "Run on its own",
    RUN_EXECUTION_ATTENDED: "An analyst decides each step during the scan",
}
SCHEDULE_RUN_EXECUTION_DESCRIPTIONS: dict[str, str] = {
    RUN_EXECUTION_UNATTENDED: (
        "Each run executes the attack steps the policy allows, without waiting for "
        "anyone to approve them."
    ),
    # True against the engine: a relayed decision that times out is not run
    # (execution.silence_must_not_run), and with no console connected the run
    # maps the steps and executes none (execution.DECISION_MAP_ONLY).
    RUN_EXECUTION_ATTENDED: (
        "Someone has to be on the console at the scheduled time; steps without an "
        "answer are not run."
    ),
}

#: Who set the mode of a schedule the 23/11/2026 update migrated.
MIGRATION_SET_BY = "platform update"

#: The notice a migrated schedule shows until someone saves its mode.
MIGRATED_NOTICE = (
    "Since the platform update, this schedule runs unattended: each run executes "
    "the attack steps its policy allows without waiting for approval. Choose "
    "\"An analyst decides each step during the scan\" if someone will answer each step on the console."
)

#: How many step names a sentence lists before "and N more".
_MAX_NAMED_STEPS = 8


def attack_step_titles(resolved: Any, registry: Any) -> list[str]:
    """Titles of the attack steps the resolved policy allows, sorted, deduplicated."""
    titles: set[str] = set()
    for check_id in getattr(resolved, "effective_ids", ()) or ():
        check = registry.get(str(check_id)) if registry is not None else None
        if check is None or not check.is_attack_step:
            continue
        titles.add(str(check.title or check.check_id))
    return sorted(titles, key=str.lower)


def _named_list(titles: list[str]) -> str:
    shown = titles[:_MAX_NAMED_STEPS]
    rest = len(titles) - len(shown)
    if rest > 0:
        unit = "other" if rest == 1 else "others"
        return f"{', '.join(shown)} and {rest} {unit}"
    if len(shown) == 1:
        return shown[0]
    return f"{', '.join(shown[:-1])} and {shown[-1]}"


def schedule_execution_line(
    run_mode: str, *, policy_name: str, policy_mode: str, step_titles: list[str]
) -> str:
    """The sentence a schedule shows next to its policy, before any run."""
    unattended = run_mode == RUN_EXECUTION_UNATTENDED
    if not step_titles:
        return (
            f"{policy_name} allows no attack step, so each run maps the attack paths "
            "and executes none of their steps."
        )
    count = len(step_titles)
    noun = "attack step" if count == 1 else "attack steps"
    if unattended:
        return (
            f"This schedule runs these {count} {noun} of {policy_name} on its own, "
            f"without waiting for approval: {_named_list(step_titles)}."
        )
    return (
        f"Each of the {count} {noun} {policy_name} allows waits for an analyst to "
        "approve it on the console during the scan; steps without an answer are not run."
    )


def schedule_execution_view(
    run_mode: str,
    *,
    resolved: Any,
    registry: Any,
    policy_name: str,
    migrated: bool = False,
) -> dict[str, Any]:
    """The plain-words view of a schedule's execution, for the API and the form."""
    mode = run_mode if run_mode in SCHEDULE_RUN_EXECUTION_LABELS else DEFAULT_SCHEDULE_RUN_EXECUTION
    policy_mode = str(getattr(resolved, "execution_mode", "") or "")
    titles = attack_step_titles(resolved, registry)
    unattended = mode == RUN_EXECUTION_UNATTENDED
    return {
        "mode": mode,
        "label": SCHEDULE_RUN_EXECUTION_LABELS[mode],
        "description": SCHEDULE_RUN_EXECUTION_DESCRIPTIONS[mode],
        "policy_name": policy_name,
        "runs_unattended": unattended,
        "attack_steps": titles,
        "line": schedule_execution_line(
            mode, policy_name=policy_name, policy_mode=policy_mode, step_titles=titles
        ),
        "migrated_notice": MIGRATED_NOTICE if migrated else "",
    }


def run_execution_section(
    run_mode: str, *, schedule_name: str, set_by: str
) -> dict[str, str]:
    """The ``run_execution`` scan-config section a scheduled run carries."""
    mode = run_mode if run_mode in SCHEDULE_RUN_EXECUTION_LABELS else DEFAULT_SCHEDULE_RUN_EXECUTION
    return {
        "mode": mode,
        "reason": RUN_EXECUTION_REASON_SCHEDULED,
        "schedule": " ".join(str(schedule_name or "").split())[:255],
        "set_by": " ".join(str(set_by or "").split())[:255],
    }


def scheduled_execution_line(section: Any, *, decision: str = "") -> str:
    """The one disclosure line of a run that executed unattended because it was scheduled.

    Empty unless the section names a scheduled, unattended run (and, when the
    run's decision is known, the run really decided ``unattended``). Read by the
    coverage view (report, CTEM) and the scan record, so a client's auditor sees
    who approved the steps.
    """
    normalized = normalize_run_execution(section if isinstance(section, Mapping) else None)
    if not normalized or normalized["mode"] != RUN_EXECUTION_UNATTENDED:
        return ""
    # Only a run that really decided unattended says so: before the run reports
    # (or when its decision is unknown) there is nothing to state yet.
    if decision != "unattended":
        return ""
    # Provenance is stated as what the run's configuration RECORDS, never as a
    # fact the engine verified: a hand-written scan config can carry the same
    # section, and the engine cannot tell it from one the scheduler wrote.
    schedule = normalized["schedule"]
    who = normalized["set_by"]
    if who == MIGRATION_SET_BY:
        setter = "set to run unattended by a platform update"
    elif who:
        setter = f"set to run unattended by {who}"
    else:
        setter = "set to run unattended"
    named = f"'{schedule}', {setter}" if schedule else setter
    return (
        f"The run's configuration records it as a scheduled run ({named}), so ADscan "
        "executed the attack steps the policy allows without an operator approving each one."
    )


__all__ = (
    "DEFAULT_SCHEDULE_RUN_EXECUTION",
    "MIGRATED_NOTICE",
    "MIGRATION_SET_BY",
    "SCHEDULE_RUN_EXECUTION_DESCRIPTIONS",
    "SCHEDULE_RUN_EXECUTION_LABELS",
    "attack_step_titles",
    "run_execution_section",
    "schedule_execution_line",
    "schedule_execution_view",
    "scheduled_execution_line",
)
