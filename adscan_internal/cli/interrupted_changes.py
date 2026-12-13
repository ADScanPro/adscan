"""Operator surface for reviewing and reverting leftover (interrupted-run) changes.

The engine SSOT is ``services/interrupted_change_review`` (reachability-gated,
bounded, audited); the wording is ``adscan_core.reporting.interrupted_changes``,
the same the platform's per-workspace Pending changes section prints. This
module is only the CLI surface: the load-time notice with an interactive offer,
and the ``revert_interrupted`` verb's subcommands. It never reverts anything a
non-interactive session did not explicitly ask for.

Founder decision 2026-11-25 (feedback-never-auto-revert-leftover-changes): ADscan
never reverts leftover changes on its own. The operator decides, here or on the
platform, per workspace.

Subcommands of ``revert_interrupted``::

    (none)                       interactive review: list, then ask
    list                         each change: attempts, who ADscan would revert
                                 it as now (or what is missing), and the command
                                 that removes it by hand
    plan                         record who ADscan would revert each one as now
    check [--all | <id> ...]     read-only: is it still there? A change found gone
                                 closes as removed outside ADscan, verified
    attest <id> ...              "Mark as done" for a change with no read-only
                                 check: reported as confirmed by the operator,
                                 not verified
    revert [--all | <id> ...] [--allow-privileged]
                                 revert; a privileged account the workspace holds
                                 is used only with --allow-privileged
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import os
import shlex
from typing import Any, Optional

from adscan_core import telemetry
from adscan_core.rich_output import confirm_ask, print_exception, print_info, print_table

from adscan_internal.rich_output import mark_sensitive

__all__ = [
    "offer_review_at_load",
    "run_execute_verb",
    "show_pending",
]


def _pending(shell: Any) -> list[Any]:
    from adscan_internal.services.interrupted_change_review import (  # noqa: PLC0415
        list_pending_changes,
    )
    from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

    ledger = active_ledger(shell)
    if ledger is None:
        return []
    return list_pending_changes(ledger, shell=shell)


def _print_pending(changes: list[Any], *, details: bool = True) -> None:
    from rich.table import Table  # noqa: PLC0415

    table = Table(title="Pending changes in this workspace")
    table.add_column("#", justify="right")
    table.add_column("Change", style="cyan", no_wrap=False)
    table.add_column("Target")
    table.add_column("Recorded")
    table.add_column("Left by")
    table.add_column("How to undo it")
    for index, change in enumerate(changes, start=1):
        table.add_row(
            str(index),
            change.label,
            mark_sensitive(change.target, "text") if change.target else "-",
            (change.registered_at or "")[:10] or "-",
            "Interrupted run" if getattr(change, "from_interrupted_run", False) else "Ended run",
            change.revert_label,
        )
    print_table(table)
    if not details:
        return
    for index, change in enumerate(changes, start=1):
        print_info(f"#{index} {change.label} · id {change.change_id}")
        if change.attempt_line:
            print_info(f"    {change.attempt_line}")
        if change.plan_line:
            print_info(f"    {change.plan_line}")
        if change.remediation_command:
            print_info("    To remove it by hand:")
            for line in str(change.remediation_command).splitlines():
                print_info(f"      {mark_sensitive(line, 'text')}")


def show_pending(shell: Any, *, details: bool = True) -> int:
    """Print the workspace's leftover changes. Returns how many there are."""
    changes = _pending(shell)
    if not changes:
        print_info("No pending change: nothing an interrupted run left is still in place.")
        return 0
    _print_pending(changes, details=details)
    return len(changes)


def _ask_privileged(changes: list[Any]) -> bool:
    """Ask whether a privileged account the workspace holds may undo what others cannot.

    Founder decision 2026-11-25: a review never uses a privileged account (often a
    Domain Admin the assessment recovered) as a silent default; the operator
    chooses it. Before 15.1.0 the interactive review never asked, so a change
    only such an account could undo (an account ADscan created, its Domain
    Admins membership) was always left in place. Default No.
    """
    from adscan_core.reporting.interrupted_changes import (  # noqa: PLC0415
        privileged_alternatives,
    )

    accounts = privileged_alternatives(getattr(change, "plan", None) for change in changes)
    if not accounts:
        return False
    names = ", ".join(mark_sensitive(account, "user") for account in accounts)
    return bool(
        _prompt_events.ask_as("interrupted_changes.ask_privileged", confirm_ask)(
            "Some of these changes may need a privileged account this workspace holds "
            f"({names}) to be undone. Allow ADscan to use it for the changes the accounts "
            "above cannot undo?",
            default=False,
        )
    )


def _ids(rest: list[str]) -> Optional[list[str]]:
    """``None`` (all) for ``--all`` or no ids; else the named change ids."""
    named = [token for token in rest if not token.startswith("--")]
    if "--all" in rest or not named:
        return None
    return named


def offer_review_at_load(shell: Any) -> None:
    """At workspace load: show leftover changes and, if interactive, offer to revert.

    A non-interactive session (``ci``/``execute``) is only told they exist; it
    never reverts and never blocks on a prompt. Nothing is reverted automatically.
    """
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        changes = _pending(shell)
        if not changes:
            return
        from adscan_core.reporting.interrupted_changes import pending_notice  # noqa: PLC0415

        interrupted = sum(1 for c in changes if getattr(c, "from_interrupted_run", False))
        print_info(pending_notice(interrupted, len(changes) - interrupted))
        if is_non_interactive(shell):
            print_info(
                "Review them with `revert_interrupted list`, or in the workspace's "
                "Pending changes section on the platform."
            )
            return
        _print_pending(changes, details=False)
        if _prompt_events.ask_as("interrupted_changes.offer_review_at_load", confirm_ask)("Review and revert these leftover changes now?", default=False):
            run_execute_verb(shell, "")
        else:
            print_info("Left as they are. Run `revert_interrupted` any time to review them.")
    except Exception as exc:  # noqa: BLE001 - never break a workspace load
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def run_execute_verb(shell: Any, arg: Any) -> None:
    """The ``revert_interrupted`` verb (see the module docstring for subcommands)."""
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415
        from adscan_internal.services import interrupted_change_review as review  # noqa: PLC0415

        tokens = shlex.split(str(arg or ""))
        sub = tokens[0].lower() if tokens else ""
        rest = tokens[1:]

        if sub == "list":
            show_pending(shell)
            return
        if sub == "plan":
            count = review.refresh_revert_plans(shell)
            print_info(f"Recorded who ADscan would revert {count} pending change(s) as.")
            return
        if sub == "check":
            review.check_pending_changes(shell, change_ids=_ids(rest))
            return
        if sub == "attest":
            ids = [token for token in rest if not token.startswith("--")]
            if not ids:
                print_info("Name the change id(s) to mark as done: `revert_interrupted attest <id>`.")
                return
            review.attest_pending_changes(
                shell,
                change_ids=ids,
                operator=os.environ.get("ADSCAN_REVIEW_OPERATOR", "") or "operator",
            )
            return
        if sub == "revert":
            review.revert_pending_changes(
                shell,
                change_ids=_ids(rest),
                allow_privileged="--allow-privileged" in rest,
            )
            return
        # No/unknown subcommand: interactive reviews; non-interactive only lists.
        if is_non_interactive(shell):
            show_pending(shell)
            return
        changes = _pending(shell)
        if not changes:
            show_pending(shell)
            return
        _print_pending(changes)
        if not _prompt_events.ask_as("interrupted_changes.run_execute_verb", confirm_ask)(
            "Revert the changes ADscan can undo with the accounts shown?", default=False
        ):
            return
        review.revert_pending_changes(
            shell, change_ids=None, allow_privileged=_ask_privileged(changes)
        )
    except Exception as exc:  # noqa: BLE001 - the verb never crashes the session
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
