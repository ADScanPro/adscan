"""Centralized audit ledger for all environment changes made during a scan."""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Iterable

from adscan_internal import (
    print_info,
    print_info_debug,
    print_success,
    print_warning,
    telemetry,
)
from adscan_internal.cli.ci_events import emit_event
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services import cleanup_taxonomy as _tax
from adscan_internal.workspaces.io import read_json_file, write_json_file
from adscan_core.reporting.i18n import active_report_language
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.reporting.cleanup_commands import change_object_label
from adscan_core.reporting.cleanup_disclosures import still_in_place_count
from adscan_core.reporting.cleanup_remediation import (
    remediation_steps as _split_remediation_steps,
)
from adscan_core.rich_output import print_exception
from adscan_core.engagement.output_formats import (
    SCHEMA_VERSION_KEY,
    is_readable_marker,
    output_marker,
)

_LEDGER_FILENAME = "environment_changes.json"
# Schema 1.0 → 1.1 adds the verified-revert taxonomy fields (verified_at,
# verification_method, manual_reason, remediation_command, remediation_object_dn,
# revert_attempts, min_credential_principal) and the reverted_confirmed /
# manual_required terminal states. Old 1.0 workspaces are backfilled on _load.
# The value is owned by the output contract (adscan_core/engagement/
# output_formats.py, schema environment_changes.v1.json): bump it there.
_SCHEMA_VERSION = output_marker("environment_changes")

#: Ids of the changes this ledger WITHDREW (``discard_change``): registered
#: before the write and never applied. A reader that finds a record of one of
#: them (an earlier copy of the ledger, a platform row) drops it; a change merely
#: absent from this ledger is never treated as withdrawn.
WITHDRAWN_CHANGE_IDS_KEY = "withdrawn_change_ids"


# Re-exported taxonomy constants (the ledger module is the historical import
# point; cleanup_taxonomy is the SSOT). New code may import either.
STATUS_PENDING = _tax.STATUS_PENDING
STATUS_REVERT_IN_PROGRESS = _tax.STATUS_REVERT_IN_PROGRESS
STATUS_REVERT_FAILED_RETRYING = _tax.STATUS_REVERT_FAILED_RETRYING
STATUS_REVERTED_CONFIRMED = _tax.STATUS_REVERTED_CONFIRMED
STATUS_KEPT = _tax.STATUS_KEPT
STATUS_MANUAL_REQUIRED = _tax.STATUS_MANUAL_REQUIRED
CLEANUP_BUCKET_REVERTED = _tax.CLEANUP_BUCKET_REVERTED
CLEANUP_BUCKET_MANUAL = _tax.CLEANUP_BUCKET_MANUAL
CLEANUP_BUCKET_KEPT = _tax.CLEANUP_BUCKET_KEPT
CLEANUP_BUCKET_IN_PROGRESS = _tax.CLEANUP_BUCKET_IN_PROGRESS
cleanup_bucket = _tax.cleanup_bucket

#: Entry key: when a revert that has not run yet is scheduled (absent or null
#: when none is). Additive in ``environment_changes`` 1.2.
_REVERT_SCHEDULED_KEY = "revert_scheduled"
#: Entry key: who the scheduled revert runs as (a role token, never a name or a
#: secret). Written and removed with ``revert_scheduled``; additive in 1.6.
_REVERT_SCHEDULED_BY_KEY = "revert_scheduled_by"
#: The revert runs in the final pass of this run.
REVERT_SCHEDULED_END_OF_RUN = "end_of_run"

# Maximum bounded retries before a transient revert failure becomes manual.
MAX_REVERT_ATTEMPTS = 3

# Change lifecycle classes. They govern WHEN/WHETHER a reversible change is
# reverted at workspace exit:
#   * AUTO_REVERT        — transient artifacts (uploaded files, Ligolo agents, an
#                          enabled xp_cmdshell). Reverted automatically by the
#                          owning service at exit. This is the historical
#                          default, so every existing caller keeps its behavior
#                          unchanged.
#   * OPERATOR_CONFIRMED — durable AD objects/grants ADscan minted (machine
#                          accounts, RBCD delegation, KeyCredentialLink). NOT
#                          auto-reverted: a successful run keeps them so the
#                          operator retains the access and can reuse the asset;
#                          at exit the operator is prompted whether to revert.
CHANGE_CLASS_AUTO_REVERT = "auto_revert"
CHANGE_CLASS_OPERATOR_CONFIRMED = "operator_confirmed"
_VALID_CHANGE_CLASSES = (CHANGE_CLASS_AUTO_REVERT, CHANGE_CLASS_OPERATOR_CONFIRMED)


#: Write-ahead state of a record (``environment_changes`` 1.3, additive).
#: ``intent``: registered durably BEFORE the write, whose outcome is not known
#: yet (the write is running, or the session died during it). ``applied``: the
#: write happened. A record without the key predates write-ahead and is applied.
WRITE_STATE_KEY = "write_state"
WRITE_STATE_INTENT = "intent"
WRITE_STATE_APPLIED = "applied"
#: Entry key: True when the change was left by a session that ended before
#: undoing it, and a later session (or nobody yet) resolves it.
INTERRUPTED_RUN_KEY = "interrupted_run"


class LedgerNotDurable(RuntimeError):
    """A write-ahead intent could not be persisted: the write must not run."""


#: Change ids registered by THIS process. A record whose id is not here was
#: read from disk: it was made by an earlier session of the workspace. Kept at
#: module level because a ledger object is rebuilt each time its workspace is
#: activated, and a change of the running session must never read as inherited.
_REGISTERED_IN_PROCESS: set[str] = set()

#: Statuses of a record whose revert has not settled.
_NON_TERMINAL_STATUSES = frozenset(
    {
        STATUS_PENDING,
        STATUS_REVERT_IN_PROGRESS,
        STATUS_REVERT_FAILED_RETRYING,
    }
)


def change_is_inherited(entry: Any) -> bool:
    """Whether a ledger record was made by an EARLIER session of the workspace.

    A session that ends without its exit cleanup (killed, crashed) leaves its
    records on disk, and the next run of the workspace loads them. Those are
    still ADscan's changes, so that run retries their revert; what tells them
    apart from the running session's own records is that this process never
    registered them.
    """
    if not isinstance(entry, dict):
        return False
    change_id = str(entry.get("change_id") or "").strip()
    return bool(change_id) and change_id not in _REGISTERED_IN_PROCESS


def change_is_inherited_unsettled(entry: Any) -> bool:
    """An inherited record whose revert never settled (pending or mid-revert)."""
    if not change_is_inherited(entry):
        return False
    status = str(entry.get("revert_status") or "").strip().lower()
    return status in _NON_TERMINAL_STATUSES or status == _tax.STATUS_LEGACY_FAILED


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class EnvironmentChangeLedger:
    """Append-only audit ledger for environment changes during a scan.

    Persists every change to {workspace_dir}/environment_changes.json after
    each mutation. Emits structured events via ci_events for web UI consumption.
    Safe to instantiate even when the workspace directory does not exist yet:
    flush() creates it. The ledger is activated before the workspace's first
    save on a new workspace (a validation job's throwaway one, a first scan),
    and writing into the missing directory used to print a FileNotFoundError
    traceback and leave the empty ledger unwritten until a later change.
    """

    def __init__(self, workspace_dir: str) -> None:
        self._path = os.path.join(workspace_dir, _LEDGER_FILENAME)
        self._state: dict[str, Any] = self._load()
        # Changes announced and then withdrawn in THIS process because they were
        # never applied. Not persisted (the record is gone by design); kept so
        # the operator-facing run result can say what happened to a change it
        # saw announced.
        self._withdrawn: list[dict[str, str]] = []
        # Held for the whole process: tells the launcher and the platform this
        # workspace's session is live, so its unsettled records are not
        # announced as left by an interrupted run.
        try:
            from adscan_core.reporting.interrupted_changes import (  # noqa: PLC0415
                hold_session_lock,
            )

            if os.path.isdir(workspace_dir) and hold_session_lock(workspace_dir):
                self._stamp_records_of_unfinished_sessions()
        except Exception:  # noqa: BLE001 - the lock only refines a notice
            pass
        if not os.path.exists(self._path):
            # Materialize the empty ledger the moment the workspace is
            # activated, so an ABSENT file means "no ledger ever ran here" and
            # never "the scan wrote nothing". The client disclosure separates
            # those two states (see resolve_environment_changes) and a clean run
            # must be provable, not inferred from a missing file.
            self.flush()

    def finalized_at(self) -> str | None:
        """When the last session finalized this ledger (``None``: never)."""
        value = self._state.get("scan_completed_at")
        return str(value) if value else None

    def _stamp_records_of_unfinished_sessions(self) -> None:
        """Stamp the records a session that never finalized left behind.

        Called by the session that now owns the workspace (it holds the lock, so
        no other session is writing). A record newer than the last finalize was
        written by a session that was killed or crashed; the stamp is what the
        platform and the start review read to say "interrupted run" for it.
        """
        from adscan_core.reporting.interrupted_changes import (  # noqa: PLC0415
            entry_outlived_ledger_finalize,
        )

        finalized = self.finalized_at()
        stamped = False
        for entry in self._state.get("changes", []):
            if (
                isinstance(entry, dict)
                and change_is_inherited(entry)
                and entry.get(INTERRUPTED_RUN_KEY) is not True
                and entry_outlived_ledger_finalize(entry, finalized)
            ):
                entry[INTERRUPTED_RUN_KEY] = True
                stamped = True
        if stamped:
            self.flush()

    # ── Public API ────────────────────────────────────────────────────────────

    def register_change(
        self,
        *,
        kind: str,
        domain: str,
        target: str,
        detail: dict[str, Any],
        method: str,
        change_class: str = CHANGE_CLASS_AUTO_REVERT,
        write_intent: bool = False,
    ) -> str:
        """Register a new environment change. Returns change_id. Flushes to disk.

        ``write_intent=True`` registers the change BEFORE the write (write-ahead):
        the record is ``write_state="intent"`` and is persisted durably (file and
        directory fsync'd); if that cannot be done the record is dropped and
        :class:`LedgerNotDurable` is raised, so the caller does not write. The
        write's outcome then calls :meth:`confirm_write` or :meth:`discard_change`.

        Args:
            kind: Change category (e.g. "group_membership_added", "file_uploaded").
            domain: Domain where the change occurred (e.g. "corp.local").
            target: Human-readable description of the affected object.
            detail: Arbitrary key-value metadata for the change.
            method: Attack method or technique that caused the change.
            change_class: Lifecycle class governing exit cleanup. Defaults to
                ``CHANGE_CLASS_AUTO_REVERT`` (the historical behavior — every
                existing caller is unaffected). Durable AD objects/grants pass
                ``CHANGE_CLASS_OPERATOR_CONFIRMED`` so they are kept on success
                and only reverted on operator confirmation at exit.

        Returns:
            Unique change_id string (UUID4).
        """
        normalized_class = (
            change_class if change_class in _VALID_CHANGE_CLASSES else CHANGE_CLASS_AUTO_REVERT
        )
        change_id = str(uuid.uuid4())
        _REGISTERED_IN_PROCESS.add(change_id)
        entry: dict[str, Any] = {
            "change_id": change_id,
            "kind": str(kind),
            "change_class": normalized_class,
            "domain": str(domain),
            "target": str(target),
            "detail": dict(detail),
            "method": str(method),
            "registered_at": _utc_now_iso(),
            "revert_status": STATUS_PENDING,
            "reverted_at": None,
            "revert_error": None,
            "manual_cleanup_instructions": None,
            # Schema 1.1 verified-revert taxonomy fields.
            "verified_at": None,
            "verification_method": None,
            "manual_reason": None,
            "remediation_command": None,
            "remediation_object_dn": None,
            "revert_attempts": 0,
            "min_credential_principal": None,
            WRITE_STATE_KEY: WRITE_STATE_INTENT if write_intent else WRITE_STATE_APPLIED,
        }
        self._state["changes"].append(entry)
        self._recompute_summary()
        if write_intent:
            try:
                self.flush(durable=True)
            except Exception as exc:  # noqa: BLE001 - fail closed: no write without a record
                self._state["changes"] = [
                    c for c in self._state["changes"] if c.get("change_id") != change_id
                ]
                self._recompute_summary()
                _REGISTERED_IN_PROCESS.discard(change_id)
                raise LedgerNotDurable(str(exc)) from exc
            print_info_debug(
                f"Environment change intent recorded · {kind} · {mark_sensitive(target, 'text')}"
            )
            return change_id
        self.flush()
        self._announce_registered(entry)
        return change_id

    def _announce_registered(self, entry: dict[str, Any]) -> None:
        change_id = str(entry.get("change_id") or "")
        kind = str(entry.get("kind") or "")
        domain = str(entry.get("domain") or "")
        target = str(entry.get("target") or "")
        normalized_class = str(entry.get("change_class") or CHANGE_CLASS_AUTO_REVERT)
        emit_event(
            "environment_change_registered",
            change_id=change_id,
            kind=kind,
            domain=domain,
            target=target,
            revert_status="pending",
            change_class=normalized_class,
        )
        print_info(
            f"Environment change registered · {kind} · {mark_sensitive(target, 'text')}"
        )

    def confirm_write(self, change_id: str, *, detail: dict[str, Any] | None = None) -> None:
        """The write of an intent happened: mark it applied, merge ``detail``, flush.

        ``detail`` carries what the write itself learned (the exact entries it
        appended, the owner it replaced). A record that is already applied only
        gets the detail merged. Never raises.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        if detail:
            current = entry.get("detail")
            if not isinstance(current, dict):
                current = {}
                entry["detail"] = current
            current.update(detail)
        was_intent = entry.get(WRITE_STATE_KEY) == WRITE_STATE_INTENT
        entry[WRITE_STATE_KEY] = WRITE_STATE_APPLIED
        self.flush()
        if was_intent:
            self._announce_registered(entry)

    def set_change_class(self, change_id: str, change_class: str, *, method: str | None = None) -> None:
        """Set a record's lifecycle class (and method), learned after its write-ahead intent."""
        entry = self._find(change_id)
        if entry is None or change_class not in _VALID_CHANGE_CLASSES:
            return
        entry["change_class"] = change_class
        if method:
            entry["method"] = str(method)
        self.flush()

    def mark_interrupted_run(self, change_id: str) -> None:
        """Stamp a record as left by a session that ended before undoing it."""
        entry = self._find(change_id)
        if entry is None or entry.get(INTERRUPTED_RUN_KEY) is True:
            return
        entry[INTERRUPTED_RUN_KEY] = True
        self.flush()

    def mark_reverted(self, change_id: str, *, reverted_at: str | None = None) -> None:
        """DEPRECATED — prefer :meth:`mark_reverted_confirmed` after a verify re-read.

        Retained as a back-compat shim: a bare revert with no verification still
        reaches the good terminal state for callers that have not yet adopted the
        verify-the-undo flow. New code MUST call ``mark_reverted_confirmed`` only
        after the post-revert re-read confirms the change is gone.

        Args:
            change_id: ID returned by register_change.
            reverted_at: Optional ISO timestamp; defaults to now.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        entry["revert_status"] = STATUS_REVERTED_CONFIRMED
        entry["reverted_at"] = reverted_at or _utc_now_iso()
        self._recompute_summary()
        self.flush()
        emit_event(
            "environment_change_reverted",
            change_id=change_id,
            revert_status=STATUS_REVERTED_CONFIRMED,
        )
        print_success(
            f"Reverted · {entry['kind']} · {mark_sensitive(entry['target'], 'text')}"
        )

    def mark_revert_in_progress(self, change_id: str) -> None:
        """Transition ``pending``/``revert_failed_retrying`` → ``revert_in_progress``.

        Marks that a revert attempt is running NOW. If the session dies while a
        record is in this state, ``finalize()`` force-transitions it to
        ``manual_required(session_died)`` so a half-state is never reported as
        done. Emits a registered-style event for the live web view.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        if entry.get("revert_status") not in (
            STATUS_PENDING,
            STATUS_REVERT_FAILED_RETRYING,
        ):
            # Already terminal or already in progress — no-op.
            return
        entry["revert_status"] = STATUS_REVERT_IN_PROGRESS
        self._recompute_summary()
        self.flush()
        emit_event(
            "environment_change_reverting",
            change_id=change_id,
            revert_status=STATUS_REVERT_IN_PROGRESS,
        )

    def mark_reverted_confirmed(
        self,
        change_id: str,
        *,
        verification_method: str,
        verified_at: str | None = None,
        min_credential_principal: str | None = None,
    ) -> None:
        """The ONLY path to the good terminal state after a confirming re-read.

        Args:
            change_id: ID returned by register_change.
            verification_method: How the revert was confirmed (e.g.
                ``"group_membership_reread"``).
            verified_at: Optional ISO timestamp of the confirming re-read.
            min_credential_principal: Which principal performed the revert.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        now = _utc_now_iso()
        entry["revert_status"] = STATUS_REVERTED_CONFIRMED
        entry["reverted_at"] = entry.get("reverted_at") or now
        entry["verified_at"] = verified_at or now
        entry["verification_method"] = str(verification_method)
        if min_credential_principal:
            entry["min_credential_principal"] = str(min_credential_principal)
        # Clearing any prior failure context on a confirmed revert.
        entry["revert_error"] = None
        entry["manual_reason"] = None
        # The instructions written while the change was still in place ("ADscan
        # did not revoke it ...") are false from this moment: a reverted record
        # never keeps the way to remove it by hand. A note the revert itself
        # stamped afterwards (what a revoked certificate still needs) is a
        # different string and stays.
        stale = entry.get("manual_cleanup_instructions")
        if stale and entry.get("remediation_command") == stale:
            entry["remediation_command"] = None
        entry["manual_cleanup_instructions"] = None
        entry.pop(_REVERT_SCHEDULED_KEY, None)
        entry.pop(_REVERT_SCHEDULED_BY_KEY, None)
        self._recompute_summary()
        self.flush()
        emit_event(
            "environment_change_reverted",
            change_id=change_id,
            revert_status=STATUS_REVERTED_CONFIRMED,
        )
        print_success(
            f"Reverted (confirmed) · {entry['kind']} · "
            f"{mark_sensitive(entry['target'], 'text')}"
        )

    def mark_revert_retry(self, change_id: str, *, error: str) -> int:
        """Account one transient revert failure under the bounded-retry budget.

        Increments ``revert_attempts``. While attempts remain (< MAX_REVERT_ATTEMPTS)
        sets ``revert_failed_retrying`` and returns the attempts used so far. When
        the budget is exhausted, routes to ``mark_manual_required`` with
        ``manual_reason="revert_failed"`` and returns the attempts used.

        A ``TimeoutError`` / transient stall MUST pass through here, never become
        a terminal state on the first hit.

        Returns:
            The number of attempts used so far (1-based).
        """
        entry = self._find(change_id)
        if entry is None:
            return 0
        attempts = int(entry.get("revert_attempts") or 0) + 1
        entry["revert_attempts"] = attempts
        entry["revert_error"] = str(error)
        if attempts < MAX_REVERT_ATTEMPTS:
            entry["revert_status"] = STATUS_REVERT_FAILED_RETRYING
            self._recompute_summary()
            self.flush()
            emit_event(
                "environment_change_reverting",
                change_id=change_id,
                revert_status=STATUS_REVERT_FAILED_RETRYING,
                error=error,
            )
            return attempts
        # Budget exhausted — definitive manual.
        self.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_REVERT_FAILED,
            remediation_command=str(entry.get("remediation_command") or ""),
            remediation_object_dn=str(entry.get("remediation_object_dn") or ""),
            error=error,
        )
        return attempts

    def mark_manual_required(
        self,
        change_id: str,
        *,
        reason: str,
        remediation_command: str,
        remediation_object_dn: str,
        error: str | None = None,
        manual_cleanup_instructions: str | None = None,
    ) -> None:
        """The ONE legal-critical terminal state: client must clean up by hand.

        Supersedes :meth:`mark_failed` / :meth:`mark_operator_required` (both kept
        as thin shims). Records WHY (``manual_reason``), the client-safe native
        ``remediation_command``, and the exact ``remediation_object_dn`` the client
        acts on, so the report never shows a half-state.

        Args:
            change_id: ID returned by register_change.
            reason: A ``cleanup_taxonomy.MANUAL_REASON_*`` discriminator.
            remediation_command: Client-safe native command (native only).
            remediation_object_dn: The exact DN the client acts on.
            error: Optional underlying error string.
            manual_cleanup_instructions: Optional free-text fallback (kept for
                back-compat rendering).
        """
        entry = self._find(change_id)
        if entry is None:
            return
        reason = _rights_adjusted_reason(entry, str(reason))
        entry["revert_status"] = STATUS_MANUAL_REQUIRED
        entry["manual_reason"] = reason
        if remediation_command:
            entry["remediation_command"] = str(remediation_command)
        if remediation_object_dn:
            entry["remediation_object_dn"] = str(remediation_object_dn)
        if error is not None:
            entry["revert_error"] = str(error)
        instructions = manual_cleanup_instructions or remediation_command
        if instructions:
            entry["manual_cleanup_instructions"] = str(instructions)
        self._recompute_summary()
        self.flush()
        if entry.get(_REVERT_SCHEDULED_KEY):
            # Its revert is still scheduled: it is announced as manual by
            # ``settle_scheduled_reverts`` if that revert does not happen.
            return
        self._announce_manual(entry, error=error)

    def mark_revert_scheduled(
        self,
        change_id: str,
        *,
        remediation_command: str,
        remediation_object_dn: str,
        reverted_by: str,
        scheduled_for: str = REVERT_SCHEDULED_END_OF_RUN,
    ) -> None:
        """Record a change whose revert WILL be attempted later in this run.

        The record on disk is the same floor a manual change gets
        (``manual_required`` with the native instruction), so a session killed
        before the scheduled revert still leaves the client a complete,
        actionable entry. What differs is what is SAID: the change is announced
        as pending reversal, the ``environment_change_revert_scheduled`` event
        is emitted, and the entry carries ``revert_scheduled`` until it is
        settled. "Manual cleanup required" is announced only by
        :meth:`settle_scheduled_reverts`, for a scheduled revert that did not
        happen.

        Args:
            change_id: ID returned by register_change.
            remediation_command: Client-safe native command (the floor).
            remediation_object_dn: The exact object the client would act on.
            reverted_by: Who is expected to undo it: a role token
                (``cleanup_outcome.SCHEDULED_BY_*``) or its operator words (for
                example ``"the cleanup account"``). The role is stored as
                ``revert_scheduled_by`` so a later reader says who.
            scheduled_for: When (``REVERT_SCHEDULED_*``).
        """
        entry = self._find(change_id)
        if entry is None:
            return
        entry["revert_status"] = STATUS_MANUAL_REQUIRED
        entry["manual_reason"] = _tax.MANUAL_REASON_NOT_ATTEMPTED
        if remediation_command:
            entry["remediation_command"] = str(remediation_command)
            entry["manual_cleanup_instructions"] = str(remediation_command)
        if remediation_object_dn:
            entry["remediation_object_dn"] = str(remediation_object_dn)
        entry[_REVERT_SCHEDULED_KEY] = str(scheduled_for)
        from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
            scheduled_reverter_role,
        )

        role = scheduled_reverter_role(reverted_by)
        if role:
            entry[_REVERT_SCHEDULED_BY_KEY] = role
        else:
            entry.pop(_REVERT_SCHEDULED_BY_KEY, None)
        self._recompute_summary()
        self.flush()
        emit_event(
            "environment_change_revert_scheduled",
            change_id=change_id,
            kind=entry["kind"],
            scheduled_for=str(scheduled_for),
        )
        print_info(
            f"Pending reversal · {entry['kind']} · {mark_sensitive(entry['target'], 'text')} · "
            f"{_tax.scheduled_revert_label(entry['kind'], reverted_by)}"
        )

    def settle_scheduled_reverts(self) -> int:
        """Announce as manual every scheduled revert that did not happen.

        Called once the pass a revert was scheduled for has run (and again at
        finalize, where it finds nothing left). A record still carrying
        ``revert_scheduled`` and still in place was not reverted: only now is
        it announced as manual, with the event an integrator reads. Returns the
        number of records announced.
        """
        announced = 0
        for entry in self._state["changes"]:
            if not entry.get(_REVERT_SCHEDULED_KEY):
                continue
            entry.pop(_REVERT_SCHEDULED_KEY, None)
            entry.pop(_REVERT_SCHEDULED_BY_KEY, None)
            if _tax.cleanup_bucket(entry.get("revert_status")) != CLEANUP_BUCKET_MANUAL:
                continue
            announced += 1
            self._announce_manual(entry, error=entry.get("revert_error"))
        if announced:
            self.flush()
        return announced

    def _announce_manual(self, entry: dict[str, Any], *, error: Any = None) -> None:
        """The one place a change is announced as needing manual cleanup."""
        emit_event(
            "environment_change_failed",
            change_id=str(entry.get("change_id") or ""),
            revert_status=STATUS_MANUAL_REQUIRED,
            error=error or _tax.manual_reason_label(entry.get("manual_reason")),
        )
        print_warning(
            f"Manual cleanup required · {entry['kind']} · "
            f"{mark_sensitive(entry['target'], 'text')}"
        )

    def set_revert_metadata(
        self,
        change_id: str,
        *,
        remediation_command: str | None = None,
        remediation_object_dn: str | None = None,
        min_credential_principal: str | None = None,
    ) -> None:
        """Stamp remediation metadata on a record before/while reverting.

        Lets a cleanup service record the client-safe command + object DN up front
        so that a later ``mark_revert_retry`` exhaustion (which routes to
        ``mark_manual_required``) carries the right remediation even when the
        retry site has no metadata in scope.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        if remediation_command is not None:
            entry["remediation_command"] = str(remediation_command)
        if remediation_object_dn is not None:
            entry["remediation_object_dn"] = str(remediation_object_dn)
        if min_credential_principal is not None:
            entry["min_credential_principal"] = str(min_credential_principal)
        self.flush()

    def record_revert_rights(self, change_id: str, *, roles: Iterable[str]) -> None:
        """Record which accounts with the rights to undo a change were available.

        Called by every revert seam BEFORE it tries anything, with the roles of
        every candidate it had (before any transport filter): the client cleanup
        account and a verified privileged account are the two that carry the
        rights. Accumulates across passes, so a later pass that holds a domain
        administrator is recorded too. :meth:`mark_manual_required` reads it to
        tell "no account with the rights was available" apart from "the revert
        failed with the rights to do it", at the moment the revert gives up.

        Args:
            change_id: ID returned by register_change.
            roles: ``revert_credentials.ROLE_*`` values of the candidates.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        found = {str(r or "") for r in roles}
        previous = entry.get("revert_rights") if isinstance(entry.get("revert_rights"), dict) else {}
        entry["revert_rights"] = {
            "cleanup_account": bool(previous.get("cleanup_account"))
            or bool(found & {"cleanup", "cleanup_saved"}),
            "privileged_account": bool(previous.get("privileged_account"))
            or "privileged" in found,
        }
        self.flush()

    def record_revert_credential_attempt(
        self,
        change_id: str,
        *,
        principal: str,
        role: str,
        outcome: str,
        at: str | None = None,
    ) -> None:
        """Append one credential attempt of the revert cascade to the record.

        Every revert goes through ONE precedence (``revert_credentials``):
        the client cleanup account, then a verified privileged account, then
        the account that made the change. Each attempt is kept here, so the
        report can name which account undid the change, and the final retry
        pass can skip principals that already failed. No secret is recorded.

        Args:
            change_id: ID returned by register_change.
            principal: The account the attempt ran as.
            role: A ``revert_credentials.ROLE_*`` value.
            outcome: ``"reverted"``, ``"failed"``, or ``"unconfirmed"`` (the
                revert ran but no credential could re-read the object).
            at: ISO timestamp (UTC wall clock); defaults to now.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        attempts = entry.get("revert_credential_attempts")
        if not isinstance(attempts, list):
            attempts = []
            entry["revert_credential_attempts"] = attempts
        attempts.append(
            {
                "principal": str(principal or ""),
                "role": str(role or ""),
                "outcome": str(outcome or ""),
                "at": at or _utc_now_iso(),
            }
        )
        if outcome == "reverted":
            entry["revert_principal"] = str(principal or "")
            entry["revert_principal_role"] = str(role or "")
            entry["min_credential_principal"] = _tax.revert_performed_as(role, principal)
        self.flush()

    def set_revert_plan(self, change_id: str, plan: dict[str, Any] | None) -> None:
        """Stamp who ADscan would revert this change as NOW, or clear it.

        environment_changes 1.4 (additive). Written by the operator review
        (``interrupted_change_review.refresh_revert_plans``) so the CLI and the
        platform show the same account, or say exactly what is missing. Never
        holds a secret: account names and role labels only.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        if plan is None:
            entry.pop("revert_plan", None)
        else:
            entry["revert_plan"] = dict(plan)
        self.flush()

    def record_presence_check(self, change_id: str, *, result: str, reason: str = "") -> None:
        """Record the last read-only check of whether a change is still in place.

        environment_changes 1.4 (additive). ``result`` is ``present``, ``absent``
        or ``unknown``; an ``absent`` change is also settled through
        :meth:`mark_reverted_confirmed` by the caller.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        check: dict[str, Any] = {"at": _utc_now_iso(), "result": str(result)}
        if reason:
            check["reason"] = str(reason)
        entry["last_check"] = check
        self.flush()

    def update_detail(self, change_id: str, **values: Any) -> None:
        """Merge non-secret metadata into a record's ``detail`` and flush.

        ``None`` removes the key. Used for facts learned after registration (an
        object disabled rather than deleted, the identifiers a later revert needs).
        """
        entry = self._find(change_id)
        if entry is None:
            return
        detail = entry.get("detail")
        if not isinstance(detail, dict):
            detail = {}
            entry["detail"] = detail
        for key, value in values.items():
            if value is None:
                detail.pop(key, None)
            else:
                detail[key] = value
        self.flush()

    def get_change(self, change_id: str) -> dict[str, Any] | None:
        """Return one record (shallow copy, ``detail`` copied) or ``None``."""
        entry = self._find(change_id)
        if entry is None:
            return None
        copy = dict(entry)
        copy["detail"] = dict(entry.get("detail") or {})
        return copy

    def mark_kept(self, change_id: str, *, reason: str | None = None) -> bool:
        """Mark a change as left in place ON PURPOSE (nobody tried to undo it).

        "Kept" is a deliberate state, distinct from a failed revert: the operator
        chose it, automatic reversion was off for the run, or the account is kept
        by agreement. It is still a change the client has to remove or accept,
        so the record is stamped with the instruction that removes it (built
        from its own values by ``cleanup_taxonomy.remediation_for_entry``) and
        it counts among the changes left in place.

        A change the assessment ALREADY tried to undo can never become "kept":
        a revert that ran and could not be confirmed, or that failed, keeps its
        own state and reason, and a confirmed revert stays reverted. Rewriting
        either as "kept" would tell the client a change is in place on purpose
        when it was in fact removed, or hide that removing it failed.

        Args:
            change_id: ID returned by register_change.
            reason: Why it stays (``cleanup_disclosures.KEPT_REASON_*``).

        Returns:
            True when the record is now kept, False when it was left unchanged.
        """
        entry = self._find(change_id)
        if entry is None:
            return False
        status = str(entry.get("revert_status") or "").strip().lower()
        attempted = bool(entry.get("revert_credential_attempts")) or status in (
            STATUS_REVERTED_CONFIRMED,
            _tax.STATUS_LEGACY_REVERTED,
            STATUS_MANUAL_REQUIRED,
            _tax.STATUS_LEGACY_FAILED,
        )
        if attempted:
            print_info_debug(
                "ledger: not marking kept, a revert was already attempted · "
                f"{entry.get('kind')} · {mark_sensitive(str(entry.get('target') or ''), 'text')} "
                f"status={status}"
            )
            return False
        entry["revert_status"] = "kept"
        entry["reverted_at"] = None
        entry["revert_error"] = None
        if reason:
            entry["kept_reason"] = str(reason)
        if _instruction_missing_or_superseded(entry):
            entry["remediation_command"] = _tax.remediation_for_entry(entry)
        if not str(entry.get("remediation_object_dn") or "").strip():
            entry["remediation_object_dn"] = self._remediation_dn_for(entry)
        self._recompute_summary()
        self.flush()
        emit_event("environment_change_kept", change_id=change_id, revert_status="kept")
        from adscan_core.reporting.cleanup_disclosures import (  # noqa: PLC0415
            kept_reason_label,
        )

        print_info(
            f"{kept_reason_label(entry.get('kept_reason'), entry.get('method'))} · "
            f"{entry['kind']} · {mark_sensitive(entry['target'], 'text')}"
        )
        return True

    def discard_change(self, change_id: str) -> None:
        """Drop a change that was register-before-touch'd but NEVER actually applied.

        The ledger registers a change BEFORE mutating the environment (write-ahead,
        so a crash mid-mutation is covered by the ``finalize()`` session-died
        guarantee). When the mutation then fails ATOMICALLY with no partial change
        (e.g. a denied ``RECONFIGURE`` when enabling ``xp_cmdshell`` for a
        non-privileged SQL login — the batch aborts before touching config), the
        registered record describes a change that never happened. Resolving it as
        ``reverted_confirmed`` would inflate ``Total changes`` and render a
        "Reverted" row for a no-op in the client cleanup appendix — a factual
        inaccuracy the client sees in a paid deliverable.

        This removes the record entirely: it disappears from :meth:`get_changes`,
        the summary counts, and every cleanup-report surface (PDF appendix + web),
        and emits NO "Reverted" message. Use it ONLY when the environment was
        provably left untouched (the mutation batch failed atomically before any
        change). For a change that WAS applied and then undone, use
        :meth:`mark_reverted_confirmed`.

        Args:
            change_id: ID returned by :meth:`register_change`.
        """
        entry = self._find(change_id)
        if entry is None:
            return
        self._state["changes"] = [
            c for c in self._state["changes"] if c.get("change_id") != change_id
        ]
        # Persisted, so every reader (the platform's ingest, a later run, the
        # fold of an unpromoted run) can tell a change the engine withdrew
        # because it was never applied from one this ledger simply does not hold.
        withdrawn_ids = self._state.setdefault(WITHDRAWN_CHANGE_IDS_KEY, [])
        if str(change_id) not in withdrawn_ids:
            withdrawn_ids.append(str(change_id))
        self._withdrawn.append(
            {
                "change_id": str(change_id),
                "kind": str(entry.get("kind") or ""),
                "target": str(entry.get("target") or ""),
            }
        )
        self._recompute_summary()
        self.flush()
        emit_event(
            "environment_change_discarded",
            change_id=change_id,
            kind=str(entry.get("kind") or ""),
        )
        # Visible, like the registration it answers: the operator saw the change
        # announced and must not be left to assume it was made.
        print_info(
            f"Environment change not applied, nothing to undo · {entry.get('kind')} · "
            f"{mark_sensitive(str(entry.get('target') or ''), 'text')}"
        )

    def mark_failed(
        self,
        change_id: str,
        *,
        error: str,
        manual_cleanup_instructions: str | None = None,
    ) -> None:
        """DEPRECATED shim — delegates to :meth:`mark_manual_required`.

        Existing call sites keep compiling, but new code MUST call
        ``mark_manual_required`` directly (a structural test asserts no new call
        site uses this). Maps to ``manual_reason="revert_failed"``.

        Args:
            change_id: ID returned by register_change.
            error: Error message describing why the revert failed.
            manual_cleanup_instructions: Optional instructions for manual remediation.
        """
        self.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_REVERT_FAILED,
            remediation_command=manual_cleanup_instructions or "",
            remediation_object_dn="",
            error=error,
            manual_cleanup_instructions=manual_cleanup_instructions,
        )

    def mark_operator_required(
        self,
        change_id: str,
        *,
        manual_cleanup_instructions: str,
    ) -> None:
        """DEPRECATED shim — delegates to :meth:`mark_manual_required`.

        Existing call sites keep compiling, but new code MUST call
        ``mark_manual_required`` directly. Maps to ``manual_reason="not_attempted"``.

        Args:
            change_id: ID returned by register_change.
            manual_cleanup_instructions: Instructions the operator must follow to clean up.
        """
        self.mark_manual_required(
            change_id,
            reason=_tax.MANUAL_REASON_NOT_ATTEMPTED,
            remediation_command=str(manual_cleanup_instructions),
            remediation_object_dn="",
            manual_cleanup_instructions=str(manual_cleanup_instructions),
        )

    def find_and_reset_failed(self, kind: str, target: str) -> str | None:
        """Find the most recent failed entry matching kind+target and reset it to pending.

        Returns the change_id if found and reset, None if no matching failed entry exists.
        Idempotent: a second call for the same entry returns None (it is no longer failed).
        Used by retry-on-reentry: cleanup services call this before register_change so that
        failed entries are reused and updated rather than duplicated in the ledger.

        Args:
            kind: Change category to match (e.g. "file_uploaded").
            target: Target string to match exactly.

        Returns:
            The change_id string of the reset entry, or None if no failed match exists.
        """
        matched: dict[str, Any] | None = None
        for entry in self._state["changes"]:
            status = str(entry.get("revert_status") or "").strip().lower()
            # A retryable "failed" today is either the legacy ``failed`` status or
            # the collapsed ``manual_required(revert_failed)`` terminal state.
            is_retryable_fail = status == _tax.STATUS_LEGACY_FAILED or (
                status == STATUS_MANUAL_REQUIRED
                and str(entry.get("manual_reason") or "")
                in _tax.RETRYABLE_REVERT_REASONS
            )
            if (
                entry.get("kind") == kind
                and entry.get("target") == target
                and is_retryable_fail
            ):
                matched = entry  # keep iterating to get the last (most recent) match
        if matched is None:
            return None
        matched["revert_status"] = STATUS_PENDING
        matched["revert_error"] = None
        matched["manual_reason"] = None
        matched["revert_attempts"] = 0
        self._recompute_summary()
        self.flush()
        return str(matched["change_id"])

    def get_operator_confirmed_pending(self) -> list[dict[str, Any]]:
        """Return durable operator_confirmed changes still standing (deep copies).

        "Still standing" means the change has not been reverted, kept, or marked
        for manual action yet — i.e. ``revert_status`` is ``pending`` or
        ``failed``. These are the changes the exit hook offers to revert. Each
        entry is a shallow copy of the record with a deep-copied ``detail`` so
        callers can read the prior-state metadata needed to revert.

        Returns:
            List of operator_confirmed change entry dicts.
        """
        still_standing = {
            STATUS_PENDING,
            STATUS_REVERT_IN_PROGRESS,
            STATUS_REVERT_FAILED_RETRYING,
            _tax.STATUS_LEGACY_FAILED,
        }
        out: list[dict[str, Any]] = []
        for entry in self._state["changes"]:
            if entry.get("change_class") != CHANGE_CLASS_OPERATOR_CONFIRMED:
                continue
            status = str(entry.get("revert_status") or "").strip().lower()
            is_standing = status in still_standing or (
                status == STATUS_MANUAL_REQUIRED
                and str(entry.get("manual_reason") or "")
                in _tax.RETRYABLE_REVERT_REASONS
            )
            if not is_standing:
                continue
            copy = dict(entry)
            copy["detail"] = dict(entry.get("detail") or {})
            out.append(copy)
        return out

    def finalize(self) -> None:
        """Mark scan complete, force-transition non-terminal records, and flush.

        Legal-critical session-died guarantee: any record still left
        ``pending`` / ``revert_in_progress`` / ``revert_failed_retrying`` at
        finalize (e.g. the session died mid-revert via Ctrl+C/crash) is
        force-transitioned to ``manual_required(session_died)`` with a native
        remediation command + the object DN, so the report NEVER shows a
        half-state and the client always gets a complete manual checklist. A
        change ADscan could not PROVE it reverted is always reported as manual.
        """
        self.settle_scheduled_reverts()
        non_terminal = {
            STATUS_PENDING,
            STATUS_REVERT_IN_PROGRESS,
            STATUS_REVERT_FAILED_RETRYING,
        }
        for entry in self._state["changes"]:
            status = str(entry.get("revert_status") or "").strip().lower()
            if status not in non_terminal:
                continue
            command = self._remediation_command_for(entry)
            object_dn = self._remediation_dn_for(entry)
            self.mark_manual_required(
                str(entry.get("change_id") or ""),
                reason=_tax.MANUAL_REASON_SESSION_DIED,
                remediation_command=command,
                remediation_object_dn=object_dn,
                error="Session ended before rollback completed.",
            )
        # Every change still in place (kept or manual) carries the instruction
        # that removes it, whichever path settled it.
        for entry in self._state["changes"]:
            bucket = _tax.cleanup_bucket(entry.get("revert_status"))
            if bucket not in (CLEANUP_BUCKET_MANUAL, CLEANUP_BUCKET_KEPT):
                continue
            if not _instruction_missing_or_superseded(entry):
                continue
            entry["remediation_command"] = self._remediation_command_for(entry)
            if not str(entry.get("remediation_object_dn") or "").strip():
                entry["remediation_object_dn"] = self._remediation_dn_for(entry)
        self._state["scan_completed_at"] = _utc_now_iso()
        self.flush()

    def _remediation_command_for(self, entry: dict[str, Any]) -> str:
        """Resolve a client-safe native remediation command for a record."""
        return _tax.remediation_for_entry(entry)

    def _remediation_dn_for(self, entry: dict[str, Any]) -> str:
        """Resolve the best-known object DN for the client to act on."""
        existing = str(entry.get("remediation_object_dn") or "").strip()
        if existing:
            return existing
        detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
        detail = detail or {}
        for key in ("target_dn", "object_dn", "dn", "target_object"):
            value = str(detail.get(key) or "").strip()
            if value:
                return value
        return str(entry.get("target") or "").strip()

    def get_summary(self) -> dict[str, int]:
        """Return current summary counts (copy).

        Returns:
            Dictionary with keys: total, reverted, reverted_confirmed,
            manual_required, kept, pending, pending_manual, failed, in_progress.
            ``pending_manual`` is every change still in place for the client
            to remove or accept: ``manual_required`` plus ``kept``.
        """
        return dict(self._state["summary"])

    def get_cleanup_report(self) -> dict[str, Any]:
        """Return the normalized, render-ready cleanup report (the ONE shape).

        Both the PDF context builder and the web ingester consume this — neither
        re-derives buckets, labels, or remediation. See
        :func:`build_cleanup_report_from_dict` for the pure equivalent used by the
        report process (which does not hold a live ledger).

        Returns:
            ``{summary, reverted, manual, kept, in_progress}`` where each list
            item is a normalized change dict.
        """
        return _build_cleanup_report(
            self._state.get("changes") or [], self.get_summary()
        )

    def get_withdrawn_changes(self) -> list[dict[str, str]]:
        """Changes announced and then withdrawn in this process (never applied).

        Each is ``{"change_id", "kind", "target"}``. They are in no report and no
        count: the environment was left untouched. The run result reads them so
        "nothing was changed" is stated with what was announced, not instead of it.
        """
        return [dict(entry) for entry in self._withdrawn]

    def get_changes(self) -> list[dict[str, Any]]:
        """Return all change entries (shallow copy of the list, deep copy of each entry).

        Returns:
            List of change entry dicts.
        """
        return [dict(entry) for entry in self._state["changes"]]

    def flush(self, *, durable: bool = False) -> None:
        """Write current state to disk. Called automatically by mutating methods.

        ``durable=True`` (a write-ahead intent) also fsyncs the directory through
        the PAL, so the rename survives a power cut, and RAISES on failure
        instead of logging it: the caller must not touch the directory then.
        """
        from adscan_core.workspace_freeze import workspace_retired  # noqa: PLC0415

        if workspace_retired(self._path):
            # The run deleted its own workspace; the shutdown's finalize must
            # not write the directory back (adscan_core.workspace_freeze).
            if durable:
                raise LedgerNotDurable("the workspace was retired by this run")
            return
        try:
            self._state[SCHEMA_VERSION_KEY] = _SCHEMA_VERSION
            # The ledger can be the first file of a new workspace.
            directory = os.path.dirname(os.path.abspath(self._path))
            os.makedirs(directory, exist_ok=True)
            write_json_file(self._path, self._state)
            if durable:
                from adscan_core.pal import fs as _pal_fs  # noqa: PLC0415

                _pal_fs.fsync_directory(directory)
        except Exception as exc:  # pylint: disable=broad-except
            if durable:
                raise
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # ── Internal ──────────────────────────────────────────────────────────────

    def _load(self) -> dict[str, Any]:
        if os.path.exists(self._path):
            try:
                data = read_json_file(self._path)
                # Any minor of this major is read: rejecting one would replace
                # the session's record of what it changed with an empty ledger.
                if isinstance(data, dict) and is_readable_marker(
                    "environment_changes", data.get(SCHEMA_VERSION_KEY)
                ):
                    _backfill_schema_1_1(data)
                    if not isinstance(data.get(WITHDRAWN_CHANGE_IDS_KEY), list):
                        data[WITHDRAWN_CHANGE_IDS_KEY] = []
                    self._state = data
                    self._recompute_summary()
                    return data
            except Exception as exc:  # pylint: disable=broad-except
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        return {
            "schema_version": _SCHEMA_VERSION,
            "session_id": str(uuid.uuid4()),
            "scan_started_at": _utc_now_iso(),
            "scan_completed_at": None,
            "changes": [],
            WITHDRAWN_CHANGE_IDS_KEY: [],
            "summary": _empty_summary(),
        }

    def _find(self, change_id: str) -> dict[str, Any] | None:
        for entry in self._state["changes"]:
            if entry.get("change_id") == change_id:
                return entry
        return None

    def _recompute_summary(self) -> None:
        self._state["summary"] = _compute_summary(self._state.get("changes") or [])


# ── Module-level helpers (pure — shared by the live ledger + the report path) ──


def _empty_summary() -> dict[str, int]:
    return {
        "total": 0,
        "reverted": 0,
        "reverted_confirmed": 0,
        "manual_required": 0,
        "kept": 0,
        "pending": 0,
        "pending_manual": 0,
        "failed": 0,
        "in_progress": 0,
    }


def _compute_summary(changes: list[dict[str, Any]]) -> dict[str, int]:
    """Compute summary counts by surface bucket. Keeps legacy keys populated."""
    buckets = {
        _tax.CLEANUP_BUCKET_REVERTED: 0,
        _tax.CLEANUP_BUCKET_MANUAL: 0,
        _tax.CLEANUP_BUCKET_KEPT: 0,
        _tax.CLEANUP_BUCKET_IN_PROGRESS: 0,
    }
    for c in changes:
        buckets[_tax.cleanup_bucket(c.get("revert_status"))] += 1
    return {
        "total": len(changes),
        # Legacy keys (kept so nothing downstream breaks); equal to the bucket.
        "reverted": buckets[_tax.CLEANUP_BUCKET_REVERTED],
        "reverted_confirmed": buckets[_tax.CLEANUP_BUCKET_REVERTED],
        "manual_required": buckets[_tax.CLEANUP_BUCKET_MANUAL],
        "kept": buckets[_tax.CLEANUP_BUCKET_KEPT],
        "pending": buckets[_tax.CLEANUP_BUCKET_IN_PROGRESS],
        # Every change still in place that the client has to remove or accept:
        # the ones whose revert failed or could not be confirmed, the ones left
        # in place on purpose, and the ones whose revert has not settled. A kept
        # change is not a failure, but it is not done either, so it is never
        # left out of this figure (shared definition, cleanup_disclosures).
        "pending_manual": still_in_place_count(
            manual_required=buckets[_tax.CLEANUP_BUCKET_MANUAL],
            kept=buckets[_tax.CLEANUP_BUCKET_KEPT],
            in_progress=buckets[_tax.CLEANUP_BUCKET_IN_PROGRESS],
        ),
        "failed": buckets[_tax.CLEANUP_BUCKET_MANUAL],
        "in_progress": buckets[_tax.CLEANUP_BUCKET_IN_PROGRESS],
    }


def _backfill_schema_1_1(data: dict[str, Any]) -> None:
    """Backfill schema-1.1 fields onto any 1.0 record (in place).

    A missing change_class is the historical auto_revert. The schema-1.1 verified
    fields default to None/0. Legacy ``failed`` → manual_reason ``revert_failed``;
    legacy ``operator_required`` → ``not_attempted`` (statuses themselves are left
    as-is for back-compat reads — ``cleanup_bucket`` collapses them).
    """
    for entry in data.get("changes", []) or []:
        if not isinstance(entry, dict):
            continue
        if not entry.get("change_class"):
            entry["change_class"] = CHANGE_CLASS_AUTO_REVERT
        for field_name, default in (
            ("verified_at", None),
            ("verification_method", None),
            ("manual_reason", None),
            ("remediation_command", None),
            ("remediation_object_dn", None),
            ("revert_attempts", 0),
            ("min_credential_principal", None),
        ):
            entry.setdefault(field_name, default)
        status = str(entry.get("revert_status") or "").strip().lower()
        if not entry.get("manual_reason"):
            if status == _tax.STATUS_LEGACY_FAILED:
                entry["manual_reason"] = _tax.MANUAL_REASON_REVERT_FAILED
            elif status == _tax.STATUS_LEGACY_OPERATOR_REQUIRED:
                entry["manual_reason"] = _tax.MANUAL_REASON_NOT_ATTEMPTED
        # An instruction an earlier version stored that does not work is
        # rebuilt from the record, so the next flush hands every consumer (the
        # web reads the persisted value as-is) the corrected command.
        if _tax.stored_remediation_is_superseded(entry):
            entry["remediation_command"] = None
            entry["manual_cleanup_instructions"] = None
            entry["remediation_command"] = _tax.remediation_for_entry(entry)
    data["schema_version"] = _SCHEMA_VERSION


def _instruction_missing_or_superseded(entry: dict[str, Any]) -> bool:
    """Whether a record needs its cleanup instruction (re)built."""
    if not str(entry.get("remediation_command") or "").strip():
        return True
    return _tax.stored_remediation_is_superseded(entry)


def _rights_adjusted_reason(entry: dict[str, Any], reason: str) -> str:
    """The ``manual_reason`` a revert that gave up should carry, given its rights.

    Decided when the revert ends, from what the seam recorded
    (:meth:`EnvironmentChangeLedger.record_revert_rights`) and the attempts on
    the entry, never from error text. A revert that ran out of credentials or
    was refused, with no cleanup account and no verified privileged account
    among its candidates, is ``no_privileged_credential``: a missing input. With
    one of them available, it stays a failure ADscan owns. An entry whose seam
    recorded nothing keeps the reason it was given.
    """
    from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
        ELEVATED_REVERT_ROLES,
        RIGHTS_SENSITIVE_REASONS,
    )

    rights = entry.get("revert_rights")
    if not isinstance(rights, dict) or reason not in RIGHTS_SENSITIVE_REASONS:
        return reason
    attempts = entry.get("revert_credential_attempts")
    tried = {
        str(a.get("role") or "")
        for a in (attempts if isinstance(attempts, list) else [])
        if isinstance(a, dict)
    }
    elevated = (
        bool(rights.get("cleanup_account"))
        or bool(rights.get("privileged_account"))
        or bool(tried & ELEVATED_REVERT_ROLES)
    )
    if not elevated:
        return _tax.MANUAL_REASON_NO_PRIVILEGED_CREDENTIAL
    if reason == _tax.MANUAL_REASON_NO_PRIVILEGED_CREDENTIAL:
        return _tax.MANUAL_REASON_REVERT_FAILED
    return reason


def _remediation_lines(command: str) -> list[str]:
    """Split a remediation string into the lines a renderer should print.

    Blank lines are dropped so a document never prints an empty row, and
    indentation is preserved so a numbered procedure keeps its shape.

    Args:
        command: The remediation string, one line or a whole procedure.

    Returns:
        The non-empty lines, in order. Empty list when there is no command.
    """
    return [line for line in command.splitlines() if line.strip()]


def _remediation_steps(command: str) -> list[dict[str, Any]]:
    """Return ``command`` as ordered ``{"intro", "command"}`` steps (prose apart from commands)."""
    return _split_remediation_steps(command)


def _normalize_change(entry: dict[str, Any]) -> dict[str, Any]:
    """Project one ledger record into the normalized render-ready shape."""
    status = str(entry.get("revert_status") or _tax.STATUS_PENDING)
    # The status bucket, on purpose: a report is written with no engine running,
    # so a revert still marked as scheduled here was never run and the record
    # stays the complete manual entry it was stored as. The platform, which
    # knows whether the scan is running or can be resumed, shows that state as
    # pending (``adscan_core.reporting.cleanup_outcome.surface_bucket``).
    bucket = _tax.cleanup_bucket(status)
    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    detail = detail or {}
    object_dn = str(entry.get("remediation_object_dn") or "").strip()
    if not object_dn:
        for key in ("target_dn", "object_dn", "dn", "target_object"):
            candidate = str(detail.get(key) or "").strip()
            if candidate:
                object_dn = candidate
                break
    from adscan_core.reporting.cleanup_outcome import (  # noqa: PLC0415
        client_revert_error,
        cleanup_outcome,
        outcome_is_still_in_place,
        revert_attempt_rows,
    )

    outcome = cleanup_outcome(
        {
            "bucket": bucket,
            "manual_reason": entry.get("manual_reason"),
            # A change removed outside ADscan (verified) or attested by the
            # operator (not verified) reads differently from ADscan's own revert.
            "verification_method": entry.get("verification_method"),
        }
    )
    # A remediation is either a single command or a whole procedure, and the
    # two want different composition: a one-liner reads fine beside its object,
    # a procedure has to be printed at the document's full width or its long
    # tokens — a certificate serial, an ``-out`` field list — break mid-string
    # and the client cannot copy the command. Deciding which it is belongs
    # HERE, once, so every renderer (the paid report, the free report, the web)
    # agrees rather than re-detecting it from the string.
    remediation_command = str(
        entry.get("remediation_command")
        or entry.get("manual_cleanup_instructions")
        or ""
    )
    if outcome_is_still_in_place(outcome) and (
        not remediation_command.strip() or _tax.stored_remediation_is_superseded(entry)
    ):
        # A change still in place is never listed without the way to remove it,
        # and never with a stored form known not to work. Built here (not only
        # at write time) so an older workspace renders the working instruction.
        # "Still in place" is the same predicate that counts it in the figure,
        # so the count and the instruction can never answer differently.
        remediation_command = _tax.remediation_for_entry(entry)
    elif remediation_command.strip() and active_report_language() != SOURCE_LANGUAGE:
        # A stored instruction is in the language of the scan that wrote it, the
        # source language. Rebuilt from the record in the document's language
        # when the record's own values reproduce it exactly, and kept as stored
        # (declared as a translation gap) when they do not. An English render
        # never enters this branch, so it prints the stored text byte for byte.
        record = {
            key: value
            for key, value in dict(entry).items()
            if key not in ("remediation_command", "manual_cleanup_instructions")
        }
        remediation_command = localized_stored_text(
            remediation_command, lambda: _tax.remediation_for_entry(record)
        )
    remediation_lines = _remediation_lines(remediation_command)
    # The same instruction as prose-before-command steps. ``remediation_lines``
    # prints every line in one monospace box, so an older stored string that
    # carries an explanatory ``#`` line would put the comment in the command a
    # client copies. Renderers print ``remediation_steps`` instead; deriving it
    # here (not at write time) is what makes old workspaces render correctly.
    remediation_steps = _remediation_steps(remediation_command)
    return {
        "change_id": str(entry.get("change_id") or ""),
        "kind": str(entry.get("kind") or ""),
        "kind_display": _tax.kind_display(entry.get("kind")),
        "domain": str(entry.get("domain") or ""),
        "target": str(entry.get("target") or ""),
        "object_dn": object_dn,
        # What the client reads in the Object column, from the one shared
        # derivation the web uses too (a group membership names the member AND
        # the group, never one of them).
        "object_label": change_object_label(
            entry.get("kind"), target=entry.get("target"), object_dn=object_dn, detail=detail
        ),
        "method": str(entry.get("method") or ""),
        "registered_at": entry.get("registered_at"),
        "reverted_at": entry.get("reverted_at"),
        "verified_at": entry.get("verified_at"),
        "verification_method": entry.get("verification_method"),
        "bucket": bucket,
        "status": status,
        "status_label": _status_label_for(entry, status, bucket),
        "manual_reason": entry.get("manual_reason"),
        "manual_reason_label": _tax.manual_reason_label(entry.get("manual_reason"))
        if entry.get("manual_reason")
        else None,
        "remediation_command": remediation_command,
        "remediation_lines": remediation_lines,
        "remediation_steps": remediation_steps,
        "remediation_is_procedure": len(remediation_lines) > 1,
        "performed_as": _performed_as(entry),
        # Why a kept change stays: only the client-safe retained-account wording,
        # never the internal technique label the ledger ``method`` carries.
        "kept_reason": _kept_reason(entry),
        # Why it is still in place and whose action it needs (shared outcome SSOT,
        # adscan_core.reporting.cleanup_outcome): decided from the reason the
        # engine recorded when the revert gave up, never from error text.
        "outcome": outcome,
        "revert_error": client_revert_error(entry.get("revert_error"))
        if bucket == _tax.CLEANUP_BUCKET_MANUAL
        else "",
        "revert_attempts": revert_attempt_rows(entry.get("revert_credential_attempts")),
        # environment_changes 1.3: a session that ended left this change in
        # place (the report states that origin), and its write-ahead state.
        "interrupted_run": entry.get(INTERRUPTED_RUN_KEY) is True,
        "write_state": str(entry.get(WRITE_STATE_KEY) or "") or None,
    }


def _performed_as(entry: dict[str, Any]) -> str | None:
    """Who undid the change, in the report language.

    The ledger stores the sentence in English; it is rebuilt from the role and
    the account recorded beside it, and an older wording is kept as written.
    """
    stored = entry.get("min_credential_principal")
    if not stored:
        return stored
    role = entry.get("revert_principal_role")
    principal = entry.get("revert_principal")
    if role is None:
        # Recorded by a caller that named the account only: nothing to word.
        return stored
    return localized_stored_text(stored, lambda: _tax.revert_performed_as(role, principal))


def _kept_reason(entry: dict[str, Any]) -> str | None:
    """Why a kept change stays, in client-safe words (never the internal method)."""
    if _tax.cleanup_bucket(entry.get("revert_status")) != _tax.CLEANUP_BUCKET_KEPT:
        return None
    from adscan_core.reporting.cleanup_disclosures import (  # noqa: PLC0415
        kept_reason_label,
    )

    return kept_reason_label(entry.get("kept_reason"), entry.get("method"))


def _status_label_for(entry: dict[str, Any], status: str, bucket: str) -> str:
    """The row's status label; a kept change says WHY it is in place."""
    if bucket == _tax.CLEANUP_BUCKET_KEPT:
        return _kept_reason(entry) or _tax.status_label(status)
    return _tax.status_label(status)


def _build_cleanup_report(
    changes: list[dict[str, Any]], summary: dict[str, int]
) -> dict[str, Any]:
    """Build the normalized {summary, reverted, manual, kept, in_progress} shape."""
    out: dict[str, Any] = {
        "summary": dict(summary),
        _tax.CLEANUP_BUCKET_REVERTED: [],
        _tax.CLEANUP_BUCKET_MANUAL: [],
        _tax.CLEANUP_BUCKET_KEPT: [],
        _tax.CLEANUP_BUCKET_IN_PROGRESS: [],
    }
    normalized_all: list[dict[str, Any]] = []
    for entry in changes:
        if not isinstance(entry, dict):
            continue
        normalized = _normalize_change(entry)
        out[normalized["bucket"]].append(normalized)
        normalized_all.append(normalized)
    # Section-level sentences (cleanup account used, disabled-not-deleted
    # computer accounts, the account kept by agreement, revoked certificates):
    # the SAME copy module the web CTEM cleanup view calls.
    from adscan_core.reporting.cleanup_disclosures import (  # noqa: PLC0415
        cleanup_counters,
        cleanup_disclosures,
    )

    out["disclosures"] = cleanup_disclosures(normalized_all)
    # The headline figures and their split, worded by the same module the web
    # CTEM calls, so no surface shows "0 to clean up" while changes remain.
    # The rows go in too: the split names each outcome, so a change nobody
    # tried to revert is never worded as one whose revert was not confirmed.
    out["counters"] = cleanup_counters(out["summary"], normalized_all)
    from adscan_core.reporting.cleanup_outcome import group_by_outcome  # noqa: PLC0415

    # The same changes grouped by WHY they are where they are (kept by decision,
    # needs an account with the rights, revert failed, not confirmed, no
    # automatic undo, reverted), each group with its shared client copy.
    out["outcome_groups"] = group_by_outcome(normalized_all)
    return out


def build_cleanup_report_from_dict(env_changes: dict[str, Any] | None) -> dict[str, Any] | None:
    """Build the cleanup report from the persisted ``environment_changes`` dict.

    Same shape as :meth:`EnvironmentChangeLedger.get_cleanup_report`, built from
    the ``{summary, changes}`` dict attached to ``technical_report.json``. The
    report process does not hold a live ledger, so the PDF context builder and the
    web ingester call this pure function instead. Returns ``None`` when there are
    no changes (caller omits the whole section).

    Args:
        env_changes: The ``report_data["environment_changes"]`` dict, or None.

    Returns:
        The normalized report dict, or None when there is nothing to report.
    """
    if not isinstance(env_changes, dict):
        return None
    changes = env_changes.get("changes")
    if not isinstance(changes, list) or not changes:
        return None
    summary = env_changes.get("summary")
    if not isinstance(summary, dict):
        summary = _compute_summary(changes)
    else:
        # Ensure the bucket keys exist even on a persisted legacy summary.
        recomputed = _compute_summary(changes)
        merged = dict(recomputed)
        merged.update({k: v for k, v in summary.items() if isinstance(v, int)})
        # The derived figure follows the records, never a stale persisted value
        # (an older ledger counted it without the unsettled changes).
        merged["pending_manual"] = recomputed["pending_manual"]
        summary = merged
    return _build_cleanup_report(changes, summary)


# ── Disclosure resolution (what the client report is allowed to state) ────────
#
# A report renders BEFORE the session ends, so the ``environment_changes`` block
# that ``do_exit`` attaches to ``technical_report.json`` is not there yet on a
# workspace's first run. Reading that block alone therefore cannot tell "the
# scan wrote nothing" apart from "the record has not been written yet", and
# collapsing the two into the reassuring answer is how a report told a client
# nothing had been touched while the ledger held machine accounts and mutated
# templates. These three states keep them apart.

#: The ledger holds at least one change.
CHANGE_RECORD_RECORDED = "recorded"
#: A ledger was consulted and holds no changes — the scan provably wrote nothing.
CHANGE_RECORD_NONE = "none"
#: No ledger could be read. The report says so; it never claims a clean run.
CHANGE_RECORD_UNDETERMINED = "undetermined"

#: Key stamped on a resolved ``environment_changes`` block so a renderer that
#: only receives the block (the PRO context builder) can still tell an
#: undetermined record from an empty one. Absent on the legacy persisted block,
#: which is itself evidence a ledger was read, hence the ``True`` default in
#: :func:`environment_changes_determined`.
DETERMINED_KEY = "determined"


#: The live ledger of each ACTIVE workspace, keyed by its normalized root.
#:
#: A report renders DURING the run, and the ledger file is flushed on its own
#: schedule: on a first run the in-run render can land one second BEFORE
#: ``environment_changes.json`` exists, so sources 2 and 3 are both unreadable
#: and the resolver correctly answers UNDETERMINED while the live ledger that
#: holds the answer sits in the session. Threading that ledger down to every
#: render seam is not possible for all of them (the deliver helpers take a
#: workspace path and no shell), so the session publishes it here, at the ONE
#: place a ledger is created (``workspaces.session.activate_workspace``).
#:
#: Keyed BY WORKSPACE on purpose: a long-lived shell re-rendering workspace A
#: must never be handed workspace B's changes, which is what a single "active
#: ledger" global would allow. A lookup that does not match the workspace being
#: rendered returns nothing and the resolver falls through to the file.
_SESSION_LEDGERS: dict[str, Any] = {}


def _normalized_workspace_key(workspace_dir: Any) -> str:
    """Normalize a workspace path into the session-ledger registry key."""
    text = str(workspace_dir or "").strip()
    if not text:
        return ""
    try:
        return os.path.normcase(os.path.realpath(text))
    except Exception:  # noqa: BLE001 - a weird path is simply not registered
        return os.path.normcase(text)


def register_session_ledger(ledger: Any, *, workspace_dir: str) -> None:
    """Publish the live ledger of a workspace the session has just activated.

    One call site: ``workspaces.session.activate_workspace``. Passing ``None``
    unregisters, so a workspace whose ledger failed to initialize is never
    mistaken for one with an empty ledger.

    Args:
        ledger: The live :class:`EnvironmentChangeLedger`, or None.
        workspace_dir: Root of the workspace the ledger belongs to.
    """
    key = _normalized_workspace_key(workspace_dir)
    if not key:
        return
    if ledger is None:
        _SESSION_LEDGERS.pop(key, None)
        return
    _SESSION_LEDGERS[key] = ledger


def active_session_ledger(workspace_dir: Any) -> Any:
    """The live ledger for ``workspace_dir``, or None when the session has none.

    Args:
        workspace_dir: Root of the workspace being rendered.

    Returns:
        The live ledger registered for exactly that workspace, else None.
    """
    key = _normalized_workspace_key(workspace_dir)
    return _SESSION_LEDGERS.get(key) if key else None


@dataclass(frozen=True)
class EnvironmentChangeResolution:
    """What is known about this scan's writes to the directory.

    Attributes:
        state: One of :data:`CHANGE_RECORD_RECORDED`, :data:`CHANGE_RECORD_NONE`,
            :data:`CHANGE_RECORD_UNDETERMINED`.
        block: The ``{summary, changes, determined}`` block, or ``None`` when
            undetermined. Shaped exactly like the persisted block so every
            existing consumer (``build_cleanup_report_from_dict``, the web
            ingester) reads it unchanged.
        source: Where the answer came from — ``live_ledger``, ``workspace_file``,
            ``report_block`` or ``""`` when nothing could be read.
    """

    state: str
    block: dict[str, Any] | None = None
    source: str = ""

    @property
    def determined(self) -> bool:
        """True when a ledger was actually read, whatever it contained."""
        return self.state != CHANGE_RECORD_UNDETERMINED

    @property
    def recorded(self) -> bool:
        """True when the ledger holds at least one change."""
        return self.state == CHANGE_RECORD_RECORDED

    def cleanup_report(self) -> dict[str, Any] | None:
        """The normalized render shape, or ``None`` when there is nothing to show."""
        return build_cleanup_report_from_dict(self.block)


def _resolution_from_parts(
    summary: Any, changes: Any, *, source: str
) -> EnvironmentChangeResolution:
    """Build a resolution from a ledger's summary + change list."""
    entries = [entry for entry in changes if isinstance(entry, dict)] if isinstance(changes, list) else []
    block: dict[str, Any] = {
        "summary": dict(summary) if isinstance(summary, dict) else _compute_summary(entries),
        "changes": entries,
        DETERMINED_KEY: True,
    }
    state = CHANGE_RECORD_RECORDED if entries else CHANGE_RECORD_NONE
    return EnvironmentChangeResolution(state=state, block=block, source=source)


def resolve_environment_changes(
    *,
    ledger: Any = None,
    workspace_dir: str | None = None,
    report_block: Any = None,
) -> EnvironmentChangeResolution:
    """Resolve what this scan wrote to the directory, from the freshest source.

    Preference order, freshest first:

    1. the LIVE ledger held by the session — authoritative, and the only source
       that exists before anything has been flushed. Either passed in by a
       caller that holds it, or looked up for ``workspace_dir`` in the
       session registry (:func:`register_session_ledger`) for the render seams
       that only receive a workspace path;
    2. ``environment_changes.json`` in the workspace — written on every mutation
       and materialized empty at workspace activation, so its presence with an
       empty change list is itself proof of a clean run;
    3. the ``environment_changes`` block inside ``technical_report.json`` — only
       attached at session exit, so on a first run it is absent and on a later
       run it may describe the PREVIOUS session. Last resort.

    When none of the three can be read the result is
    :data:`CHANGE_RECORD_UNDETERMINED`, and the caller must say so rather than
    state a clean run.

    Args:
        ledger: The live :class:`EnvironmentChangeLedger`, when the caller has one.
        workspace_dir: Workspace root holding ``environment_changes.json``.
        report_block: The ``environment_changes`` block from ``technical_report.json``.

    Returns:
        The resolution. Never raises — an unreadable source falls through to the
        next one.
    """
    live = ledger
    live_source = "live_ledger"
    if live is None:
        # The render seam holds no ledger (report_service's config-driven path
        # before it was threaded, every deliver helper, any future seam that
        # takes a workspace path). The session published the live ledger for
        # THIS workspace, so source 1 is still available and the answer no
        # longer depends on whether the file happened to be flushed yet.
        live = active_session_ledger(workspace_dir)
        live_source = "session_ledger"
    if live is not None:
        try:
            return _resolution_from_parts(
                live.get_summary(), live.get_changes(), source=live_source
            )
        except Exception as exc:  # pylint: disable=broad-except
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    ledger_path = os.path.join(workspace_dir, _LEDGER_FILENAME) if workspace_dir else ""
    # An absent file is the ordinary "this workspace predates the ledger" case,
    # not an error — it simply falls through to the next source. Only a file
    # that exists and cannot be read is worth a traceback.
    if ledger_path and os.path.exists(ledger_path):
        try:
            data = read_json_file(ledger_path)
            if isinstance(data, dict) and isinstance(data.get("changes"), list):
                return _resolution_from_parts(
                    data.get("summary"), data.get("changes"), source="workspace_file"
                )
        except Exception as exc:  # pylint: disable=broad-except
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    if isinstance(report_block, dict) and isinstance(report_block.get("changes"), list):
        return _resolution_from_parts(
            report_block.get("summary"), report_block.get("changes"), source="report_block"
        )

    return EnvironmentChangeResolution(state=CHANGE_RECORD_UNDETERMINED)


def environment_changes_determined(env_changes: Any) -> bool:
    """Whether an ``environment_changes`` block came from a ledger that was read.

    A block carrying :data:`DETERMINED_KEY` says so explicitly. A legacy
    persisted block has no such key, but its existence means ``do_exit`` wrote it
    from a real ledger — so a plain dict counts as determined, and only a missing
    block (or one explicitly marked undetermined) does not.
    """
    if not isinstance(env_changes, dict):
        return False
    return bool(env_changes.get(DETERMINED_KEY, True))
