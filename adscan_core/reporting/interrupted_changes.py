"""Which workspaces hold changes an interrupted run left, and how each is undone.

ADscan never reverts a change an interrupted run left on its own (founder
decision 2026-11-25, feedback-never-auto-revert-leftover-changes). It records
each change before making it, so the leftovers are DETECTED and announced where
the operator will see them: one line from the launcher on its next run, the
workspace's Pending changes section on the platform, and the
``revert_interrupted`` verb in the CLI. The operator chooses what to revert.
Both the launcher and the platform worker read ``environment_changes.json``
through this module, which is stdlib only (the launcher runs on the host and
cannot import the engine).

A ledger counts while it holds a change still in place that an interrupted
session left: a record that was never settled (pending, mid-revert, or a
write-ahead intent whose outcome nobody read) in a ledger whose session is not
running, or a record a later session already stamped ``interrupted_run`` and
could not undo. "Not running" is decided by the session lock the live ledger
holds for the whole process (an advisory lock, released by the kernel when the
process dies, however it dies), so a scan in progress is never announced as
interrupted.

This module is also the single vocabulary for HOW a pending change is undone
(:func:`pending_change_revert_mode`): the CLI table and the platform section
print the same label, so a change ADscan cannot undo never reads as one that was
already removed.
"""

from __future__ import annotations
from adscan_core.reporting.i18n.formatting import join_clauses

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

__all__ = [
    "CHECKABLE_KINDS",
    "PLAN_MANUAL",
    "PLAN_MISSING",
    "PLAN_NEEDS_CHOICE",
    "PLAN_READY",
    "VERIFY_OBSERVED_ABSENT",
    "VERIFY_OPERATOR_ATTESTED",
    "attempt_summary",
    "last_check_line",
    "missing_account_line",
    "pending_change_can_check",
    "revert_plan_line",
    "REVERT_MODE_AUTOMATIC",
    "REVERT_MODE_LABELS",
    "REVERT_MODE_MANUAL",
    "SESSION_LOCK_NAME",
    "InterruptedWorkspace",
    "change_left_by_interrupted_run",
    "entry_outlived_ledger_finalize",
    "count_interrupted_changes",
    "pending_notice",
    "privileged_alternatives",
    "find_interrupted_workspaces",
    "hold_session_lock",
    "launcher_notice",
    "pending_change_revert_mode",
    "session_is_live",
]

#: The lock the live ledger holds for its whole process (inside the workspace,
#: so a workspace delete removes it).
SESSION_LOCK_NAME = ".environment_changes.session.lock"
LEDGER_FILENAME = "environment_changes.json"

_UNSETTLED = frozenset({"pending", "revert_in_progress", "revert_failed_retrying", "failed"})
_MANUAL = frozenset({"manual_required", "failed", "operator_required"})
_INTERRUPTED_REASONS = frozenset({"session_died", "write_outcome_unknown"})

#: How a pending change is undone. ``automatic``: ADscan has a reverter for the
#: kind and undoes it when the operator asks. ``manual``: no automatic undo exists
#: for the kind; the change is STILL IN PLACE and the operator removes it with the
#: command its record carries. Never "removed": a pending change is by definition
#: not removed yet.
REVERT_MODE_AUTOMATIC = "automatic"
REVERT_MODE_MANUAL = "manual"
REVERT_MODE_LABELS: dict[str, str] = {
    REVERT_MODE_AUTOMATIC: "ADscan can revert it",
    REVERT_MODE_MANUAL: "Needs manual removal",
}


def pending_change_revert_mode(kind: str) -> str:
    """``automatic`` when ADscan can undo a change of ``kind``, else ``manual``.

    Decided by the shared revert-dispatch SSOT (``RESUMABLE_REVERT_KINDS``, equal
    to the engine's dispatcher set, tested), imported lazily so the launcher's
    import of this module stays stdlib only.
    """
    from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
        RESUMABLE_REVERT_KINDS,
    )

    return REVERT_MODE_AUTOMATIC if str(kind or "") in RESUMABLE_REVERT_KINDS else REVERT_MODE_MANUAL


#: Kinds whose presence ADscan can READ back from the directory (or the SQL
#: Server) without changing anything: the "Check again" action. A kind outside
#: this set has no observer, so an operator who removed it by hand can only
#: attest it ("Mark as done"), which is reported as not verified. Equal to the
#: engine's observer registry (``services/pending_change_observers``, tested).
CHECKABLE_KINDS: frozenset[str] = frozenset(
    {
        "dacl_ace_added",
        "owner_changed",
        "spn_added",
        "group_membership_added",
        "group_membership_changed",
        "shadow_credentials_added",
        "rbcd_delegation_added",
        "machine_account_created",
        "computer_account_created",
        "account_enabled",
        "object_restored",
        "user_created",
        "issued_certificate",
        "mssql_xp_cmdshell_enabled",
    }
)

#: ``verification_method`` of a change someone removed OUTSIDE ADscan that a
#: read-only check then found gone. Verified, but not undone by ADscan.
VERIFY_OBSERVED_ABSENT = "observed_absent_outside_adscan"
#: ``verification_method`` of a change the operator attested by hand (no
#: observer exists for its kind). Never verified (``revert_credentials``).
VERIFY_OPERATOR_ATTESTED = "operator_attested"

#: The account ADscan would revert a change as NOW (``revert_plan.status``).
PLAN_READY = "ready"
#: Only a privileged account the workspace holds can do it: offered, never used
#: unless the operator chooses it.
PLAN_NEEDS_CHOICE = "needs_choice"
#: No account available can do it: the plan says exactly what to add.
PLAN_MISSING = "missing"
#: No automatic undo for the kind: the manual command is the way.
PLAN_MANUAL = "manual"


def pending_change_can_check(kind: str) -> bool:
    """Whether a read-only check can tell if a change of ``kind`` is still there."""
    return str(kind or "") in CHECKABLE_KINDS


def missing_account_line(domain: str, *, purged_on: str = "") -> str:
    """What to add when no account can undo a change in ``domain``.

    ``purged_on`` names the date the workspace's recovered credentials were
    removed by a purge, when that is why no privileged account is left.
    """
    where = f" of {domain}" if domain else ""
    line = f"Add a cleanup account, or a Domain Admin credential{where}, so ADscan can undo it."
    if purged_on:
        line += (
            f" The privileged credentials this workspace recovered were removed on {purged_on} "
            "by the recovered-secrets purge."
        )
    return line


def revert_plan_line(plan: Any) -> str:
    """One sentence saying who ADscan would revert a change as, from its plan."""
    if not isinstance(plan, Mapping):
        return ""
    status = str(plan.get("status") or "")
    if status == PLAN_READY:
        account = str(plan.get("account") or "")
        role = str(plan.get("role_label") or "")
        if not account:
            return ""
        line = f"ADscan would revert it as {account} ({role})."
        alt = plan.get("alternative") if isinstance(plan.get("alternative"), Mapping) else {}
        alt_account = str(alt.get("account") or "")
        if alt_account:
            line += (
                f" If that account cannot, a privileged account this workspace holds can "
                f"({alt_account}): ADscan uses it only if you choose it."
            )
        return line
    if status == PLAN_NEEDS_CHOICE:
        alt = plan.get("alternative") if isinstance(plan.get("alternative"), Mapping) else {}
        account = str(alt.get("account") or "")
        return (
            "Neither a cleanup account nor the account that made the change can undo it. "
            f"A privileged account this workspace holds can ({account}): ADscan uses it "
            "only if you choose it."
        )
    if status == PLAN_MISSING:
        return str(plan.get("missing") or missing_account_line(str(plan.get("domain") or "")))
    if status == PLAN_MANUAL:
        return "ADscan has no automatic undo for this change: run the command below to remove it."
    return ""


#: Manual reasons that mean nobody tried to undo the change yet (the run ended
#: first). Any other recorded reason, or a recorded revert error, means a revert
#: was tried, even when no account could be signed in as (no attempt rows).
_NEVER_TRIED_REASONS = frozenset({"", "not_attempted", "session_died", "write_outcome_unknown"})


def privileged_alternatives(plans: Iterable[Any]) -> list[str]:
    """The privileged accounts the plans offer as the operator's choice, each once.

    A plan offers one when no ordinary account can undo the change
    (``needs_choice``) or as the fallback of a ready plan whose account may not
    have the rights (``alternative``). The review asks before using any of them.
    """
    seen: dict[str, str] = {}
    for plan in plans:
        if not isinstance(plan, Mapping):
            continue
        alt = plan.get("alternative") if isinstance(plan.get("alternative"), Mapping) else {}
        account = str(alt.get("account") or "").strip()
        if account and str(plan.get("status") or "") in (PLAN_READY, PLAN_NEEDS_CHOICE):
            seen.setdefault(account.lower(), account)
    return list(seen.values())


def attempt_summary(attempts: Any, *, revert_error: str = "", manual_reason: str = "") -> str:
    """Whether a revert was tried and how it ended, in one sentence.

    Distinguishes "tried and failed (why)" from "never tried" (the scan ended,
    was interrupted or was cancelled before ADscan tried to undo it).
    ``attempts`` are the ledger's ``revert_credential_attempts`` rows. A revert
    that found no account to try leaves no rows but records its reason
    (``revert_error`` / ``manual_reason``): that is a revert tried, never
    "Never attempted".
    """
    rows = [a for a in (attempts or ()) if isinstance(a, Mapping)]
    if not rows:
        reason = str(manual_reason or "").strip()
        error = str(revert_error or "").strip()
        if reason not in _NEVER_TRIED_REASONS or (error and reason != "session_died"):
            sentence = "ADscan tried to undo it but had no account that could."
            if error:
                sentence += f" Recorded reason: {error}"
            return sentence
        return (
            "Never attempted: the scan ended, was interrupted or was cancelled before "
            "ADscan tried to undo it."
        )
    from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
        revert_attempt_rows,
    )

    parts = []
    for row in revert_attempt_rows(rows):
        who = row["account"] or "an account"
        parts.append(f"tried as {who} ({row['role_label']}): {row['outcome_label']}")
    sentence = join_clauses(parts)
    sentence = sentence[0].upper() + sentence[1:] + "."
    if revert_error:
        sentence += f" Recorded reason: {revert_error}"
    return sentence


#: Lock handles this process holds, one per workspace root.
_HELD: dict[str, Any] = {}


@dataclass(frozen=True)
class InterruptedWorkspace:
    """A workspace with changes an interrupted run left in place."""

    name: str
    count: int


def hold_session_lock(workspace_dir: "str | os.PathLike[str]") -> bool:
    """Hold the workspace's session lock until this process exits. Never raises.

    Called when the live ledger opens. True when this process holds it (also
    when it already did).
    """
    try:
        from adscan_core.pal.filelock import acquire_file_lock  # noqa: PLC0415

        key = os.path.realpath(str(workspace_dir))
        if key in _HELD:
            return True
        handle = acquire_file_lock(Path(key) / SESSION_LOCK_NAME)
        if handle is None:
            return False
        _HELD[key] = handle
        return True
    except OSError:
        return False


def session_is_live(workspace_dir: "str | os.PathLike[str]") -> Optional[bool]:
    """Whether a session holds the workspace now; ``None`` when that cannot be told."""
    try:
        from adscan_core.pal.filelock import (  # noqa: PLC0415
            acquire_file_lock,
            file_lock_supported,
            release_file_lock,
        )

        key = os.path.realpath(str(workspace_dir))
        if key in _HELD:
            return True
        if not file_lock_supported():
            return None
        lock_path = Path(key) / SESSION_LOCK_NAME
        if not lock_path.exists():
            return False
        handle = acquire_file_lock(lock_path)
        if handle is None:
            return True
        release_file_lock(handle)
        return False
    except OSError:
        return None


def _parse_stamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def entry_outlived_ledger_finalize(entry: Any, finalized_at: Any) -> bool:
    """Whether ``entry`` was recorded AFTER the ledger last finalized.

    A session that ends normally finalizes the ledger (stamps
    ``scan_completed_at``) after its last change. A record newer than that stamp
    was written by a session that never reached its end: it was killed or
    crashed, even when the record already reads ``manual_required`` because the
    run that wrote it could only ever leave it for the final pass. ``False``
    whenever either time is unknown.
    """
    if not isinstance(entry, Mapping):
        return False
    recorded = _parse_stamp(entry.get("registered_at"))
    finalized = _parse_stamp(finalized_at)
    return bool(recorded and finalized and recorded > finalized)


def change_left_by_interrupted_run(
    entry: Any, *, session_live: bool, finalized_at: Any = None
) -> bool:
    """Whether a ledger record is a change an INTERRUPTED session left in place.

    The one derivation behind every "from an interrupted run" count and label
    (the launcher notice, the ``start`` review, the worker): a record that was
    never settled (pending, mid-revert, or a write-ahead intent) when the
    session that wrote it is not running, or a record a later session already
    stamped ``interrupted_run`` (or settled with an interrupted-session reason)
    and could not undo. A change a run that ENDED left in place on purpose or
    could not undo (``manual_required`` with its reason, ``kept``) is still in
    place but was not left by an interrupted run.

    ``session_live``: whether the session that wrote the unsettled records may
    still be running. The engine reading records an earlier process wrote passes
    False for them (that process is gone).

    ``finalized_at``: the ledger's ``scan_completed_at``. A record newer than it
    was written by a session that never finalized, so it is interrupted whatever
    its status says.
    """
    if not isinstance(entry, Mapping):
        return False
    status = str(entry.get("revert_status") or "").strip().lower()
    if status in _MANUAL and (
        entry.get("interrupted_run") is True
        or str(entry.get("manual_reason") or "") in _INTERRUPTED_REASONS
    ):
        return True
    if session_live:
        return False
    if status in (_MANUAL | _UNSETTLED) and entry_outlived_ledger_finalize(entry, finalized_at):
        return True
    return status in _UNSETTLED or entry.get("write_state") == "intent"


def count_interrupted_changes(ledger: Mapping[str, Any], *, session_live: bool) -> int:
    """How many changes in ``ledger`` an interrupted session left in place."""
    return sum(
        1
        for entry in ledger.get("changes") or ()
        if change_left_by_interrupted_run(
            entry, session_live=session_live, finalized_at=ledger.get("scan_completed_at")
        )
    )


def pending_notice(interrupted: int, ended: int) -> str:
    """The one line that opens a workspace's pending-change review.

    ``interrupted`` changes an interrupted run left; ``ended`` changes still in
    place from runs that ended (ADscan could not undo them, or kept them).
    """
    parts: list[str] = []
    if interrupted:
        parts.append(f"{interrupted} change(s) from an interrupted run")
    if ended:
        parts.append(f"{ended} change(s) still in place from earlier runs that ended")
    if not parts:
        return ""
    return (
        f"{' and '.join(parts)} are pending in this workspace. "
        "ADscan does not revert them on its own."
    )


def _read(path: Path) -> Optional[Mapping[str, Any]]:
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, Mapping) else None


def find_interrupted_workspaces(workspaces_root: "str | os.PathLike[str]") -> list[InterruptedWorkspace]:
    """Every workspace under ``workspaces_root`` holding changes an interrupted run left.

    A platform execution workspace (``.run_*``) is left to the platform, which
    shows its own notice. Never raises.
    """
    root = Path(workspaces_root)
    out: list[InterruptedWorkspace] = []
    try:
        candidates = sorted(p for p in root.iterdir() if p.is_dir())
    except OSError:
        return out
    for workspace in candidates:
        if workspace.name.startswith("."):
            continue
        ledger = _read(workspace / LEDGER_FILENAME)
        if not ledger:
            continue
        live = session_is_live(workspace)
        count = count_interrupted_changes(ledger, session_live=live is not False)
        if count:
            out.append(InterruptedWorkspace(name=workspace.name, count=count))
    return out


def launcher_notice(found: Iterable[InterruptedWorkspace]) -> str:
    """The one line the launcher prints, or ``""`` when there is nothing to say."""
    items = list(found)
    if not items:
        return ""
    total = sum(item.count for item in items)
    if len(items) == 1:
        item = items[0]
        return (
            f"Workspace '{item.name}' has {item.count} change(s) in the environment that an "
            "interrupted run did not undo. ADscan does not revert them on its own: run "
            "'adscan start', open that workspace and review them with 'revert_interrupted', "
            "which reverts only the ones you choose."
        )
    names = ", ".join(f"'{item.name}' ({item.count})" for item in items)
    return (
        f"{total} change(s) in the environment were left by interrupted runs in {names}. "
        "ADscan does not revert them on its own: run 'adscan start', open each workspace "
        "and review them with 'revert_interrupted', which reverts only the ones you choose."
    )


def last_check_line(check: Any) -> str:
    """The last read-only check of a pending change, in one sentence (or ``""``)."""
    if not isinstance(check, Mapping):
        return ""
    when = str(check.get("at") or "")[:16].replace("T", " ")
    result = str(check.get("result") or "")
    prefix = f"Checked {when} UTC: " if when else "Last check: "
    if result == "present":
        return prefix + "still in place."
    if result == "absent":
        return prefix + "gone, removed outside ADscan."
    reason = str(check.get("reason") or "")
    return prefix + "could not be read" + (f" ({reason})" if reason else "") + ", so it stays pending."
