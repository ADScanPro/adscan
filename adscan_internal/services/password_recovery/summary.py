"""What password recovery a session leaves, said once (spec 2026-12-09, section 9).

A plain unattended run (``adscan ci`` with no platform owner) does not wait for
its cracks: what they leave untried stays in the workspace's job store, and
this line tells the operator how many accounts that is and how to resume.
"""

from __future__ import annotations

import os
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info
from adscan_internal.interaction import is_non_interactive
from adscan_internal.services.password_recovery.routing import logical_workspace_root, store_for

_TIER0 = frozenset({"tier0_direct", "tier0_escalation_capable"})


def pending_accounts(shell: Any) -> tuple[int, int]:
    """``(accounts, tier0_accounts)`` with open recovery jobs in the workspace."""
    store = store_for(shell)
    if store is None:
        return 0, 0
    accounts: dict[tuple[str, str], bool] = {}
    for job in store.open_jobs(include_stopped=False):
        key = (str(job.get("domain") or "").casefold(), str(job.get("account") or "").casefold())
        accounts[key] = accounts.get(key, False) or job.get("privilege_tier") in _TIER0
    return len(accounts), sum(1 for tier0 in accounts.values() if tier0)


def resume_line(shell: Any) -> str:
    """The one line naming what is left and the command that resumes it; ``""`` when nothing is."""
    count, tier0 = pending_accounts(shell)
    if not count:
        return ""
    workspace = os.path.basename(os.path.normpath(logical_workspace_root(shell) or ""))
    noun = "account" if count == 1 else "accounts"
    tier0_part = f" ({tier0} in Tier 0)" if tier0 else ""
    return (
        f"Password recovery left {count} {noun} untried{tier0_part}. Resume it with "
        f"`adscan recover -w {workspace}`; the report states it as tested in part."
    )


def announce_recovery_left(shell: Any) -> None:
    """Print :func:`resume_line` at the end of an unattended run. Never raises."""
    try:
        if not is_non_interactive(shell):
            return
        line = resume_line(shell)
        if line:
            print_info(line)
    except Exception as exc:  # noqa: BLE001 - a summary line never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = ["announce_recovery_left", "pending_accounts", "resume_line"]
