"""The final retry pass: one more attempt at every pending revert, at the end.

Founder decision 2026-11-05 ("Reversion de cambios en el directorio"), timing:

* a change needed only during one step is reverted right after that step (the
  step-scoped rollback, unchanged);
* a reusable object is reverted at the end of the run (the exit cleanup);
* then ONE final pass retries every revert still outstanding with the best
  credential available AT THAT MOMENT.

Why a pass at the end: the run's best credential usually arrives late. A
machine account created early by an ordinary account cannot be deleted by it;
by the end the run may hold a verified Domain Admin, or the client supplied a
cleanup account. Retrying then turns "manual_required" or "disabled, still
holding a quota slot" into a confirmed deletion without the client lifting a
finger.

Rules:
* Only entries whose revert can still succeed with a different credential are
  retried: ``manual_required`` for an access, credential or revert failure, and
  machine accounts that were only disabled. A change that is manual BY DESIGN
  (a reset password, a restored object) is never touched.
* Only credentials NOT already tried for that entry are used (the attempt log
  on the ledger), so the pass never repeats a failed logon.
* It honours the automatic-reversion switch: off means nothing is retried.
* One pass, best effort, never raises; runs before ``ledger.finalize()``.

Changes inherited from a session that ended are NEVER touched here
------------------------------------------------------------------
Founder decision 2026-11-25 (feedback-never-auto-revert-leftover-changes):
ADscan never reverts leftover (interrupted-run) changes on its own. A run that
is killed leaves its records on disk; the next run of the workspace loads them,
but this pass acts ONLY on the records THIS process registered. An inherited
record (``change_is_inherited``) is detected and reported, never reverted here,
at worker boot, at CLI session start, or by the next scan. The operator reviews
and reverts leftover changes deliberately through the ``revert_interrupted``
verb and the platform's pending-changes page
(``services/interrupted_change_review``), off the scan flow, with the target
domain's DC probed for reachability first. ``RESUMABLE_REVERT_KINDS``
(``adscan_core``) still names the kinds a dispatcher exists for, and is what the
platform reads to tell a client which leftover changes a review can undo.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Iterator, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info, print_info_debug

__all__ = [
    "run_final_revert_retry_pass",
    "revert_one_entry",
    "RETRYABLE_MANUAL_REASONS",
    "entry_is_retryable",
    "scheduled_reverter",
    "DISPATCHED_KINDS",
    "NOT_DISPATCHED_KINDS",
]

#: ``manual_required`` reasons a different credential can overturn.
RETRYABLE_MANUAL_REASONS: frozenset[str] = frozenset(
    {
        "access_denied",
        "missing_credential",
        "revert_failed",
        "revert_unconfirmed",
        "neutralized_not_deleted",
        # No account with the rights was available earlier; the final pass may
        # hold one now (a cleanup account or a domain administrator).
        "no_privileged_credential",
        # Settled by a session that ended before it could try the revert.
        "session_died",
    }
)

_RELAY_KINDS = frozenset(
    {
        "machine_account_created",
        "computer_account_created",
        "rbcd_delegation_added",
        "keycredentiallink_added",
    }
)
_ACL_KINDS = frozenset(
    {
        "shadow_credentials_added",
        "dacl_ace_added",
        "owner_changed",
        "spn_added",
        "group_membership_changed",
        "group_membership_added",
        "account_enabled",
    }
)
_CERTIFICATE_KINDS = frozenset({"issued_certificate"})
_MSSQL_XP_CMDSHELL_KINDS = frozenset({"mssql_xp_cmdshell_enabled"})
#: The Group Policy plant, the account its task creates and the forced-refresh
#: task, rebuilt from their records (``services/gpo_ledger_reverters``).
_GPO_KINDS = frozenset(
    {
        "gpo_sysvol_dir_created",
        "gpo_sysvol_file_created",
        "gpo_gpt_ini_modified",
        "gpo_ldap_attribute_modified",
        "user_created",
        "gpo_force_refresh_task",
    }
)

#: Every kind this pass can undo from the ledger record alone. Equal to
#: ``adscan_core.reporting.cleanup_outcome.RESUMABLE_REVERT_KINDS`` (tested).
DISPATCHED_KINDS: frozenset[str] = (
    _RELAY_KINDS | _ACL_KINDS | _CERTIFICATE_KINDS | _MSSQL_XP_CMDSHELL_KINDS | _GPO_KINDS
)


#: Its own exit cleanup rebuilds an unsettled record from the ledger, so a
#: record an ended session left is retried there, not by this pass.
NOT_DISPATCHED_OWN_EXIT_CLEANUP = "own_exit_cleanup"
#: Nothing can undo this kind from the ledger record alone: its revert runs
#: only inside the session that made the change (it needs state that session
#: held in memory), or no automatic undo exists for it. A record an ended
#: session left is settled as manual, with the instruction that removes it.
NOT_DISPATCHED_NO_LEDGER_REVERTER = "no_ledger_reverter"

#: Every other change kind of the taxonomy, with why this pass does not undo it
#: from the ledger record. A kind is here or in :data:`DISPATCHED_KINDS`, never
#: in neither (tested), so a new kind cannot ship without deciding what happens
#: to a change of that kind when the session that made it ends.
NOT_DISPATCHED_KINDS: dict[str, str] = {
    "password_changed": NOT_DISPATCHED_OWN_EXIT_CLEANUP,
    "mssql_admin_account_created": NOT_DISPATCHED_OWN_EXIT_CLEANUP,
    "dns_record_added": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "scheduled_task_created": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "logon_script_path_modified": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "rodc_prp_modified": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "object_restored": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "protected_group_residue": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "ca_officer_added": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "ca_private_key_exfiltrated": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "forged_certificate": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "ca_backup_service": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "ca_backup_temp_pfx": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "file_written": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "file_uploaded": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "template_modified": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "template_mutated": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "ca_template_enabled": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "acl_modified": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "spn_relocated": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "upn_changed": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "altsecurityidentities_written": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "victim_attribute_written": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "dacl_grant_dcsync": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "mssql_postex_account": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "mssql_clr_assembly_loaded": NOT_DISPATCHED_NO_LEDGER_REVERTER,
    "mssql_clr_config_changed": NOT_DISPATCHED_NO_LEDGER_REVERTER,
}


def _inherited_unsettled(entry: dict[str, Any]) -> bool:
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        change_is_inherited_unsettled,
    )

    return change_is_inherited_unsettled(entry)


def entry_is_retryable(entry: dict[str, Any]) -> bool:
    """Whether a ledger entry is worth one more attempt with a new credential."""
    if not isinstance(entry, dict):
        return False
    kind = str(entry.get("kind") or "")
    status = str(entry.get("revert_status") or "").strip().lower()
    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    if kind in ("machine_account_created", "computer_account_created") and bool(
        (detail or {}).get("neutralized_only")
    ):
        return True
    has_ca_identifiers = bool((detail or {}).get("serial") and (detail or {}).get("ca_name"))
    if status != "manual_required":
        # A record an ended session left unsettled: nothing in this run owns
        # it, so this pass is its one attempt.
        if kind not in DISPATCHED_KINDS or not _inherited_unsettled(entry):
            return False
        return has_ca_identifiers if kind in _CERTIFICATE_KINDS else True
    reason = str(entry.get("manual_reason") or "")
    if kind in _CERTIFICATE_KINDS:
        # Revocation is attempted only when the CA identifiers were recorded.
        return reason in RETRYABLE_MANUAL_REASONS | {"not_attempted"} and has_ca_identifiers
    if entry.get("revert_scheduled") and kind in DISPATCHED_KINDS and _inherited(entry):
        # A revert the run SCHEDULED (``mark_revert_scheduled``: the manual floor
        # on disk, the revert still owed) and never reached because the session
        # died, e.g. the GPOImmediateTask administrator kept until the route's end.
        # Nothing in this run owns it, so this pass is its one attempt. A record
        # this process scheduled stays with the service that scheduled it.
        return True
    return reason in RETRYABLE_MANUAL_REASONS


def _inherited(entry: dict[str, Any]) -> bool:
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        change_is_inherited,
    )

    return change_is_inherited(entry)


def _dispatcher_for(kind: str) -> Optional[Callable[..., bool]]:
    if kind in _RELAY_KINDS:
        from adscan_internal.cli.relay_rbcd import (  # noqa: PLC0415
            revert_ledger_entry_with_cascade,
        )

        return revert_ledger_entry_with_cascade
    if kind in _ACL_KINDS:
        from adscan_internal.services.acl_change_cleanup_service import (  # noqa: PLC0415
            retry_ledger_entry,
        )

        return retry_ledger_entry
    if kind in _CERTIFICATE_KINDS:
        from adscan_internal.services.adcs.certificate_revocation import (  # noqa: PLC0415
            revoke_ledger_certificate,
        )

        return revoke_ledger_certificate
    if kind in _MSSQL_XP_CMDSHELL_KINDS:
        from adscan_internal.cli.mssql import (  # noqa: PLC0415
            revert_ledger_xp_cmdshell_entry,
        )

        return revert_ledger_xp_cmdshell_entry
    if kind in _GPO_KINDS:
        from adscan_internal.services.gpo_ledger_reverters import (  # noqa: PLC0415
            revert_gpo_ledger_entry,
        )

        return revert_gpo_ledger_entry
    return None


def _revert_domain(shell: Any, entry: dict[str, Any]) -> str:
    """The domain a revert of ``entry`` authenticates in (a CA's, for a certificate)."""
    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    if str(entry.get("kind") or "") in _CERTIFICATE_KINDS:
        from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
            ca_change_domain,
        )

        return ca_change_domain(shell, entry)
    return str((detail or {}).get("target_domain") or entry.get("domain") or "")


def _has_untried_candidate(shell: Any, entry: dict[str, Any], tried: set[str]) -> bool:
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        revert_candidates,
    )

    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    domain = _revert_domain(shell, entry)
    candidates = revert_candidates(
        shell,
        domain=domain,
        purpose=str(entry.get("kind") or ""),
        creator_username=str(
            (detail or {}).get("executor_username") or (detail or {}).get("exec_username") or ""
        ),
        exclude=tried,
    )
    return bool(candidates)


def revert_will_be_attempted(shell: Any, entry: dict[str, Any]) -> bool:
    """Whether this pass will try to undo ``entry``, whoever it runs as.

    The pass's own gate (the automatic reversion switch, :func:`entry_is_retryable`
    and a dispatcher for the kind), without the credential question: a change
    made before the run holds an account with the right is still attempted if
    one is held by the end. :func:`scheduled_reverter` adds who. Never raises.
    """
    try:
        from adscan_internal.services.durable_change_policy import (  # noqa: PLC0415
            resolve_auto_revert,
        )

        if not resolve_auto_revert(shell).enabled or not entry_is_retryable(entry):
            return False
        return _dispatcher_for(str(entry.get("kind") or "")) is not None
    except Exception as exc:  # noqa: BLE001 - an unknown answer is "not attempted"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def scheduled_reverter(shell: Any, entry: dict[str, Any]) -> str:
    """Who this pass will try to undo ``entry`` as, in operator words (``""``: nobody).

    The question a change asks at the moment it is made: "will the final pass
    attempt my revert?". The answer uses the pass's own rules (the automatic
    reversion switch, :func:`entry_is_retryable`, a credential the revert
    precedence offers for this kind), so what is announced at registration and
    what the pass later does cannot disagree. Never raises.
    """
    try:
        from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
            ROLE_CLEANUP,
            ROLE_CLEANUP_SAVED,
            revert_candidates,
        )

        if not revert_will_be_attempted(shell, entry):
            return ""
        detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
        candidates = revert_candidates(
            shell,
            domain=_revert_domain(shell, entry),
            purpose=str(entry.get("kind") or ""),
            creator_username=str(
                (detail or {}).get("executor_username") or (detail or {}).get("exec_username") or ""
            ),
        )
        if not candidates:
            return ""
        if candidates[0].role in (ROLE_CLEANUP, ROLE_CLEANUP_SAVED):
            return "the cleanup account"
        return "a privileged account verified during the run"
    except Exception as exc:  # noqa: BLE001 - an unknown answer is "not scheduled"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""


def run_final_revert_retry_pass(shell: Any) -> int:
    """Retry every outstanding revert once with credentials not yet tried.

    Returns the number of entries confirmed reverted by this pass. Whatever
    the pass did, a revert that was scheduled for it and did not happen is
    announced as manual when it ends.
    """
    try:
        return _run_final_revert_retry_pass(shell)
    finally:
        _settle_scheduled(shell)


def _settle_scheduled(shell: Any) -> None:
    try:
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        settle = getattr(active_ledger(shell), "settle_scheduled_reverts", None)
        if callable(settle):
            settle()
    except Exception as exc:  # noqa: BLE001 - never block shutdown
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def revert_one_entry(
    shell: Any,
    *,
    ledger: Any,
    entry: dict[str, Any],
    settle_without_candidate: bool = True,
) -> bool:
    """Revert ONE ledger entry through its dispatcher, with an untried credential.

    Shared by the end-of-run pass (its own records) and the operator-initiated
    review of leftover changes (``services/interrupted_change_review``). Returns
    True only when the dispatcher CONFIRMED the revert. When no untried account
    can attempt it, the entry is settled ``manual_required`` with its real reason
    (``settle_without_candidate``) and False is returned. Never raises.
    """
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        tried_principals,
    )

    kind = str(entry.get("kind") or "")
    dispatch = _dispatcher_for(kind)
    if dispatch is None:
        return False
    try:
        tried = tried_principals(entry)
        if not _has_untried_candidate(shell, entry, tried):
            print_info_debug(f"revert skip kind={kind}: no untried credential")
            if settle_without_candidate:
                _settle_inherited_without_candidate(shell, ledger, entry, tried)
            return False
        with _own_change_reach(shell, ledger, entry):
            return bool(dispatch(shell, ledger=ledger, entry=entry, exclude=tuple(tried)))
    except Exception as exc:  # noqa: BLE001 - one entry never blocks the rest
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


#: Detail keys naming a member host a change was made on (a file, a local account).
_REVERT_HOST_DETAIL_KEYS: tuple[str, ...] = ("target_host", "host", "hostname", "computer")


@contextmanager
def _own_change_reach(shell: Any, ledger: Any, entry: dict[str, Any]) -> Iterator[None]:
    """Let the revert of ``entry`` reach its domain even when the scope keeps it out.

    Undoing ADscan's own change restores the client's state, so it is never
    refused by the engagement scope. When the change's domain (or its host) is
    outside the scope, the revert is announced and noted on the change, and the
    dispatch runs inside the narrow ``reverting_own_change`` allowance for that
    domain's controllers and the change's own host only. A certificate is the
    CA's revert seam's (``ca_connection.run_ca_revert``), which does the same
    for the CA host.
    """
    if str(entry.get("kind") or "") in _CERTIFICATE_KINDS:
        yield
        return
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        note_revert_outside_scope,
        own_change_revert_targets,
        revert_outside_scope,
        reverting_own_change,
    )

    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    domain = _revert_domain(shell, entry)
    hosts = [
        str((detail or {}).get(key) or "").strip()
        for key in _REVERT_HOST_DETAIL_KEYS
        if str((detail or {}).get(key) or "").strip()
    ]
    if not revert_outside_scope(shell, domain, *hosts):
        yield
        return
    note_revert_outside_scope(
        shell,
        ledger=ledger,
        change_id=str(entry.get("change_id") or ""),
        domain=domain,
        what=hosts[0] if hosts else "",
    )
    with reverting_own_change(*hosts, *own_change_revert_targets(shell, domain)):
        yield


def _settle_inherited_without_candidate(
    shell: Any, ledger: Any, entry: dict[str, Any], tried: set[str]
) -> None:
    """Give an inherited unsettled record its real reason when no account can try.

    Without this it would reach ``finalize()`` and read "session ended before
    rollback completed", which hides what is actually missing: an account.
    """
    if not _inherited_unsettled(entry):
        return
    mark = getattr(ledger, "mark_manual_required", None)
    change_id = str(entry.get("change_id") or "")
    if not callable(mark) or not change_id:
        return
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415

    if tried and _has_untried_candidate(shell, entry, set()):
        reason = _tax.MANUAL_REASON_REVERT_FAILED
        error = (
            "Every account available to the assessment had already tried this revert "
            "before the earlier session ended."
        )
    else:
        reason = _tax.MANUAL_REASON_NO_PRIVILEGED_CREDENTIAL
        error = (
            "The session that made this change ended before undoing it, and this run "
            "holds no account that can."
        )
    mark(
        change_id,
        reason=reason,
        remediation_command=_tax.remediation_for_entry(entry),
        remediation_object_dn=str(entry.get("remediation_object_dn") or ""),
        error=error,
    )


def ordered_for_revert(
    entries: list[dict[str, Any]], all_changes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """``entries`` newest first, by their position in the ledger (the ONE revert order).

    A change is undone before the ones it was built on: a membership before the
    account it names, a file before its directory, the plant's version before
    its files. The ledger is append-only in the order the changes were made, so
    "newest first" is that dependency order for every kind, with no per-kind
    rule. Every revert entry point (the end-of-run pass and the review of
    leftover changes, which the CLI and the platform both reach) uses this.
    """
    position = {str(c.get("change_id") or ""): i for i, c in enumerate(all_changes)}
    return sorted(
        entries,
        key=lambda e: position.get(str(e.get("change_id") or ""), -1),
        reverse=True,
    )


def _run_final_revert_retry_pass(shell: Any) -> int:
    try:
        from adscan_internal.services.durable_change_policy import (  # noqa: PLC0415
            resolve_auto_revert,
        )
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = active_ledger(shell)
        get_changes = getattr(ledger, "get_changes", None)
        if not callable(get_changes):
            return 0
        # A write of THIS run whose outcome was never proven: read the directory
        # before anything else, so a write that did land is reverted below and
        # one that did not is never reported. The read changes nothing, so it
        # runs even with automatic reversion off. An inherited (leftover) intent
        # is left untouched here: the operator settles it through the review.
        from adscan_internal.services.interrupted_change_recovery import (  # noqa: PLC0415
            resolve_open_intents,
        )

        resolve_open_intents(shell, ledger, own_only=True)
        if not resolve_auto_revert(shell).enabled:
            return 0
        # Newest first: a change is undone before the ones it was built on (the
        # plant's gpt.ini and version before its files, a file before its
        # directory, a membership before the grant that allowed it). Only THIS
        # run's own records: a change an interrupted run left is never reverted
        # automatically (founder decision; the operator reviews it deliberately).
        pending = ordered_for_revert(
            [e for e in get_changes() if entry_is_retryable(e) and not _inherited(e)],
            get_changes(),
        )
    except Exception as exc:  # noqa: BLE001 - never block shutdown
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0
    if not pending:
        return 0

    confirmed = 0
    announced = False
    for entry in pending:
        if _dispatcher_for(str(entry.get("kind") or "")) is None:
            continue
        if not announced:
            print_info(
                "Final cleanup pass: retrying outstanding reverts with the best "
                "credential available now."
            )
            announced = True
        if revert_one_entry(shell, ledger=ledger, entry=entry):
            confirmed += 1
    if announced:
        print_info(f"Final cleanup pass: {confirmed} change(s) reverted on retry.")
    return confirmed
