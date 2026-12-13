"""Operator-initiated review and revert of leftover (interrupted-run) changes.

Founder decision 2026-11-25 (feedback-never-auto-revert-leftover-changes):
ADscan NEVER reverts leftover environment changes on its own. It DETECTS them
(the write-ahead ledger is unchanged) and lets the operator review and revert
them deliberately:

* the CLI ``revert_interrupted`` verb lists them and, on confirmation, reverts a
  selection (``adscan execute revert_interrupted`` and the REPL command);
* the platform lists them across every workspace and reverts a selection on
  request, off the scan queue.

A revert here:
  1. groups the selected changes by the domain they act against;
  2. probes each domain's DC for reachability FIRST (``select_reachable_dc_ip``)
     and never contacts an unreachable one, so a dead environment never spins
     and never grows the ledger with failed attempts;
  3. for a reachable domain settles any write-ahead intent by reading, then
     reverts each selected change through its ledger dispatcher, bounded per
     entry, leaving ``manual_required`` with its instruction when nothing can
     undo it;
  4. is audited: an ``interrupted_change_review`` event records the counts.

The decisions are pure functions over injected callables (``reachable``,
``revert``, ``observe``) so they are tested without a DC, an engine or a
network; the CLI and the platform worker wire the real ones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import (
    print_exception,
    print_info,
    print_info_debug,
    print_warning,
)

__all__ = [
    "PendingChange",
    "attest_pending_changes",
    "check_pending_changes",
    "refresh_revert_plans",
    "revert_plan_for",
    "ReviewResult",
    "domain_is_reachable",
    "leftover_changes",
    "list_pending_changes",
    "revert_pending_changes",
]


@dataclass
class PendingChange:
    """One leftover change an interrupted run left, as the operator sees it."""

    change_id: str
    kind: str
    label: str
    domain: str
    target: str
    method: str
    registered_at: str
    revert_status: str
    revertible: bool
    revert_mode: str
    revert_label: str
    remediation_command: str
    #: "Tried as X (role): outcome" or "Never attempted: ..." (shared SSOT wording).
    attempt_line: str = ""
    #: Who ADscan would revert it as now, or what is missing (shared SSOT wording).
    plan_line: str = ""
    #: The plan itself (``revert_plan`` shape), for a surface that needs the parts.
    plan: dict = field(default_factory=dict)
    #: Whether a read-only "check again" exists for this change.
    checkable: bool = False
    #: Left by an INTERRUPTED run (the shared derivation
    #: ``change_left_by_interrupted_run``), as opposed to still in place from a
    #: run that ended (it could not undo it, or kept it).
    from_interrupted_run: bool = False


@dataclass
class ReviewResult:
    """What an operator-initiated revert found and did."""

    selected: int = 0
    reverted: int = 0
    manual_required: int = 0
    not_applied: int = 0
    skipped_unreachable: int = 0
    not_revertible: int = 0
    unreachable_domains: list[str] = field(default_factory=list)
    #: "Check again": still in place / removed outside ADscan / not readable.
    still_present: int = 0
    removed_outside: int = 0
    unreadable: int = 0
    #: "Mark as done": attested by the operator (not verified).
    attested: int = 0
    #: "Mark as done" refused because a read-only check exists for the change.
    attest_refused: int = 0
    #: "Check again" only: changes in a domain the engagement scope now keeps
    #: out, never contacted. A revert is not skipped for scope.
    skipped_out_of_scope: int = 0


def _detail(entry: dict[str, Any]) -> dict[str, Any]:
    detail = entry.get("detail")
    return detail if isinstance(detail, dict) else {}


def _canonical_domain(shell: Any, domain: str) -> str:
    """The workspace's own spelling of ``domain`` (a ledger can record the realm
    in upper case while ``domains_data`` keys it in lower case)."""
    domains_data = getattr(shell, "domains_data", None) or {}
    for key in domains_data:
        if str(key).casefold() == str(domain or "").casefold():
            return str(key)
    return str(domain or "").lower()


def _change_domain(entry: dict[str, Any], shell: Any = None) -> str:
    """The domain the change ACTS AGAINST (its revert authenticates there).

    A change on a CA (a certificate it issued, or an officer right) is undone on
    the CA, so its domain is the one that owns the CA host
    (``ca_connection.ca_change_domain``), which a child-domain run that used the
    root's CA does not record as its own.
    """
    detail = _detail(entry)
    kind = str(entry.get("kind") or "")
    if shell is not None and kind in ("issued_certificate", "ca_officer_added"):
        from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
            ca_change_domain,
        )

        return ca_change_domain(shell, entry).strip()
    return str(detail.get("target_domain") or entry.get("domain") or "").strip()


def leftover_changes(ledger: Any) -> list[dict[str, Any]]:
    """Every inherited change still in place (not reverted, not kept)."""
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        change_is_inherited,
    )

    out: list[dict[str, Any]] = []
    for entry in ledger.get_changes():
        if not change_is_inherited(entry):
            continue
        bucket = _tax.cleanup_bucket(entry.get("revert_status"))
        if bucket in (_tax.CLEANUP_BUCKET_REVERTED, _tax.CLEANUP_BUCKET_KEPT):
            continue
        out.append(entry)
    return out


def list_pending_changes(ledger: Any, *, shell: Any = None) -> list[PendingChange]:
    """The leftover changes of a workspace, shaped for the operator surfaces.

    With ``shell`` the revert plan is computed fresh (who ADscan would revert
    each change as now); without it the plan last stamped on the record is used.
    """
    from adscan_core.reporting.cleanup_outcome import client_revert_error  # noqa: PLC0415
    from adscan_core.reporting.interrupted_changes import (  # noqa: PLC0415
        REVERT_MODE_AUTOMATIC,
        REVERT_MODE_LABELS,
        attempt_summary,
        change_left_by_interrupted_run,
        pending_change_revert_mode,
        revert_plan_line,
    )
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.pending_change_observers import (  # noqa: PLC0415
        entry_is_checkable,
    )

    out: list[PendingChange] = []
    for entry in leftover_changes(ledger):
        kind = str(entry.get("kind") or "")
        mode = pending_change_revert_mode(kind)
        stamped = entry.get("revert_plan") if isinstance(entry.get("revert_plan"), dict) else {}
        plan = revert_plan_for(shell, entry) if shell is not None else dict(stamped)
        out.append(
            PendingChange(
                change_id=str(entry.get("change_id") or ""),
                kind=kind,
                label=str(_tax.KIND_DISPLAY.get(kind, kind)),
                domain=_change_domain(entry, shell),
                target=str(entry.get("target") or ""),
                method=str(entry.get("method") or ""),
                registered_at=str(entry.get("registered_at") or ""),
                revert_status=str(entry.get("revert_status") or ""),
                revertible=mode == REVERT_MODE_AUTOMATIC,
                revert_mode=mode,
                revert_label=REVERT_MODE_LABELS[mode],
                remediation_command=str(
                    entry.get("remediation_command")
                    or _tax.remediation_for_entry(entry)
                    or ""
                ),
                attempt_line=attempt_summary(
                    entry.get("revert_credential_attempts"),
                    revert_error=client_revert_error(entry.get("revert_error")),
                    manual_reason=str(entry.get("manual_reason") or ""),
                ),
                plan_line=revert_plan_line(plan),
                plan=plan,
                checkable=bool(entry_is_checkable(entry)),
                # Every leftover record was written by an earlier process (see
                # leftover_changes), so its session is not running.
                from_interrupted_run=change_left_by_interrupted_run(
                    entry,
                    session_live=False,
                    finalized_at=(
                        ledger.finalized_at() if hasattr(ledger, "finalized_at") else None
                    ),
                ),
            )
        )
    return out


def domain_is_reachable(shell: Any, domain: str) -> bool:
    """Whether the domain's DC answers a reachability probe right now.

    Uses the reachability SSOT ``select_reachable_dc_ip`` (route + TCP probe on
    the DC ports). An empty ``domain`` or a domain with no recorded controller
    is treated as NOT reachable, so a revert is never attempted blindly. Never
    raises.
    """
    if not domain:
        return False
    try:
        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415
        from adscan_internal.services.dns_discovery_service import (  # noqa: PLC0415
            select_reachable_dc_ip,
        )

        domains_data = getattr(shell, "domains_data", {}) or {}
        # The ledger can record a realm in upper case (DARKZERO.EXT) while the
        # workspace keys domains in lower case: match case-insensitively, or a
        # reachable controller would read as unreachable.
        domain_data = domains_data.get(domain) or next(
            (
                value
                for key, value in domains_data.items()
                if str(key).casefold() == str(domain).casefold()
            ),
            {},
        )
        recorded_ip = resolve_dc_ip(domain_data)
        provided = [recorded_ip] if recorded_ip else []
        if not provided:
            return False
        selection = select_reachable_dc_ip(
            reachability_host=shell,
            dns_candidates=[],
            provided_ips=provided,
            domain=domain,
        )
        return bool(selection.reachable_ips)
    except Exception as exc:  # noqa: BLE001 - a probe failure is "not reachable"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _domain_in_scope(shell: Any, domain: str) -> bool:
    """The engagement-scope SSOT for the domain a change acts against.

    A change passed the scope seam when it was made; the scope can have narrowed
    since. A read-only check is never sent to a domain it now keeps out; a revert
    still is, announced, because undoing ADscan's own change restores the
    client's state. An undeterminable domain is out of scope for any contact.
    """
    if not domain:
        return False
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            domain_in_engagement_scope,
        )

        return bool(domain_in_engagement_scope(shell, domain))
    except Exception as exc:  # noqa: BLE001 - an unknown verdict never contacts
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _is_intent(entry: dict[str, Any]) -> bool:
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        WRITE_STATE_INTENT,
        WRITE_STATE_KEY,
    )

    return entry.get(WRITE_STATE_KEY) == WRITE_STATE_INTENT


def revert_pending_changes(
    shell: Any,
    *,
    change_ids: Optional[list[str]] = None,
    reachable: Optional[Callable[[Any, str], bool]] = None,
    revert: Optional[Callable[..., bool]] = None,
    observe: Optional[Callable[[Any, dict[str, Any]], tuple[str, dict[str, Any]]]] = None,
    allow_privileged: bool = False,
) -> ReviewResult:
    """Revert the selected leftover changes, DC-reachability-gated and audited.

    ``change_ids`` selects which leftover changes to revert (``None`` = all of
    them). A privileged account the workspace holds (often a Domain Admin the
    assessment recovered) is used ONLY when ``allow_privileged`` is set: the
    operator chose it; it is never a silent default. A principal that already
    failed a revert of a change is never tried again for it.
    ``reachable``/``revert``/``observe`` are injectable for tests; the defaults
    probe the real DC and drive the real ledger dispatchers. Never raises: a
    failure is reported and the review continues with the rest.
    """
    result = ReviewResult()
    try:
        from adscan_internal.services.final_revert_pass import (  # noqa: PLC0415
            DISPATCHED_KINDS,
            ordered_for_revert,
            revert_one_entry,
        )
        from adscan_internal.services.interrupted_change_recovery import (  # noqa: PLC0415
            observe_intent,
            settle_one_intent,
        )
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = active_ledger(shell)
        if ledger is None:
            return result
        reachable = reachable or domain_is_reachable
        revert = revert or revert_one_entry
        observe = observe or observe_intent

        wanted = set(change_ids) if change_ids is not None else None
        selected = [
            e
            for e in leftover_changes(ledger)
            if wanted is None or str(e.get("change_id") or "") in wanted
        ]
        result.selected = len(selected)
        if not selected:
            _audit(shell, result)
            return result

        # Group by the domain each change acts against, and probe each domain's
        # DC exactly once. An unreachable domain's changes are never contacted.
        by_domain: dict[str, list[dict[str, Any]]] = {}
        for entry in selected:
            by_domain.setdefault(_canonical_domain(shell, _change_domain(entry, shell)), []).append(entry)

        # Undoing ADscan's own change is never refused by the engagement
        # scope: a domain the scope keeps out is still contacted, only to undo
        # what ADscan made there (each revert is announced and noted on its
        # change by the shared seam, ``final_revert_pass.revert_one_entry``).
        # The DC probe runs inside the same narrow allowance.
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            own_change_revert_targets,
            reverting_own_change,
        )

        reachability: dict[str, bool] = {}
        for domain in by_domain:
            if _domain_in_scope(shell, domain):
                reachability[domain] = reachable(shell, domain)
                continue
            with reverting_own_change(*own_change_revert_targets(shell, domain)):
                reachability[domain] = reachable(shell, domain)
        for domain, entries in by_domain.items():
            if not reachability.get(domain, False):
                result.skipped_unreachable += len(entries)
                if domain not in result.unreachable_domains:
                    result.unreachable_domains.append(domain or "(unknown domain)")
                print_warning(
                    f"Skipping {len(entries)} leftover change(s): the domain controller "
                    f"for '{domain or 'this domain'}' did not answer. Nothing was "
                    "contacted or changed; review again when it is reachable."
                )
                continue
            from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
                operator_review_privilege,
            )

            deleted_accounts: set[str] = set()
            with operator_review_privilege(allow_privileged):
                for entry in ordered_for_revert(entries, ledger.get_changes()):
                    _revert_one_reachable(
                        shell, ledger, entry, result,
                        dispatched_kinds=DISPATCHED_KINDS,
                        revert=revert, observe=observe, settle=settle_one_intent,
                        deleted_accounts=deleted_accounts,
                    )
        refresh_revert_plans(shell, ledger=ledger)
    except Exception as exc:  # noqa: BLE001 - never let a review crash the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    _audit(shell, result)
    return result


def _revert_one_reachable(
    shell: Any,
    ledger: Any,
    entry: dict[str, Any],
    result: ReviewResult,
    *,
    dispatched_kinds: Any,
    revert: Callable[..., bool],
    observe: Callable[[Any, dict[str, Any]], tuple[str, dict[str, Any]]],
    settle: Callable[..., Any],
    deleted_accounts: Optional[set[str]] = None,
) -> None:
    """Settle, then revert, ONE leftover change whose domain answered. Never raises.

    ``deleted_accounts`` collects the accounts this review deleted, so a
    membership of one of them that could not be removed afterwards settles as
    reverted (see :func:`_settle_membership_of_deleted_account`).
    """
    change_id = str(entry.get("change_id") or "")
    try:
        from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
            change_is_inherited_unsettled,
        )

        mark = getattr(ledger, "mark_interrupted_run", None)
        if callable(mark):
            mark(change_id)

        if _is_intent(entry):
            before = ledger.get_change(change_id)
            settle(shell, ledger, entry, observe=observe)
            refreshed = ledger.get_change(change_id)
            if refreshed is None:
                # The write never landed: the record was dropped, nothing to undo.
                result.not_applied += 1
                return
            entry = refreshed
            if before is not None and _is_intent(entry):
                # Still an unsettled intent (the read was impossible): it is now
                # manual_required with its instruction. Nothing to dispatch.
                result.manual_required += 1
                return

        kind = str(entry.get("kind") or "")
        if kind not in dispatched_kinds:
            # No ledger dispatcher: the change keeps its manual remediation
            # command for the operator to run by hand. Count it, do not touch it.
            result.not_revertible += 1
            return

        if revert(shell, ledger=ledger, entry=entry):
            result.reverted += 1
            if deleted_accounts is not None and kind in _ACCOUNT_KINDS:
                deleted_accounts.update(_account_keys(entry))
            return
        if deleted_accounts and _settle_membership_of_deleted_account(
            ledger, entry, deleted_accounts
        ):
            result.reverted += 1
            return
        # The dispatcher could not confirm; it has recorded the real reason.
        refreshed = ledger.get_change(change_id) or entry
        if change_is_inherited_unsettled(refreshed):
            print_info_debug(f"review: {kind} still unsettled after a reachable attempt")
        result.manual_required += 1
    except Exception as exc:  # noqa: BLE001 - one change never blocks the rest
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        result.manual_required += 1


_ACCOUNT_KINDS = frozenset({"user_created", "machine_account_created", "computer_account_created"})
_MEMBERSHIP_KINDS = frozenset({"group_membership_added", "group_membership_changed"})


def _account_keys(entry: dict[str, Any]) -> set[str]:
    """``domain|account`` keys (lower case) of the account a created-account change made."""
    detail = _detail(entry)
    name = str(detail.get("username") or detail.get("target_object") or entry.get("target") or "")
    return {_account_key(_change_domain(entry), name)} if name else set()


def _account_key(domain: str, name: str) -> str:
    bare = name.strip().replace("\\", "/").split("/")[-1].split("@")[0]
    return f"{str(domain or '').strip().lower()}|{bare.lower()}"


def _settle_membership_of_deleted_account(
    ledger: Any, entry: dict[str, Any], deleted_accounts: set[str]
) -> bool:
    """Settle a membership whose member this review deleted: it can no longer exist.

    Backstop for the revert order (members are undone before their account, so
    this should not arise): an object that was deleted holds no membership, so
    a failure to resolve it is a revert that is already true, never a manual
    step. Only when the member is an account deleted by this same review.
    """
    if str(entry.get("kind") or "") not in _MEMBERSHIP_KINDS:
        return False
    detail = _detail(entry)
    member = str(detail.get("added_user") or detail.get("username") or "")
    if not member or _account_key(_change_domain(entry), member) not in deleted_accounts:
        return False
    mark = getattr(ledger, "mark_reverted_confirmed", None)
    change_id = str(entry.get("change_id") or "")
    if not callable(mark) or not change_id:
        return False
    mark(change_id, verification_method="member_account_deleted")
    return True


def _audit(shell: Any, result: ReviewResult) -> None:
    """Record an audit event and a one-line operator summary. Never raises."""
    try:
        from adscan_internal.cli.ci_events import emit_event  # noqa: PLC0415

        emit_event(
            "interrupted_change_review",
            selected=result.selected,
            reverted=result.reverted,
            manual_required=result.manual_required,
            not_applied=result.not_applied,
            not_revertible=result.not_revertible,
            skipped_unreachable=result.skipped_unreachable,
            unreachable_domains=list(result.unreachable_domains),
        )
    except Exception as exc:  # noqa: BLE001 - the audit never blocks the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if result.selected == 0:
        print_info("No change left by an interrupted run is pending review.")
        return
    parts = [f"{result.reverted} reverted"]
    if result.not_applied:
        parts.append(f"{result.not_applied} had never been applied")
    if result.manual_required:
        parts.append(f"{result.manual_required} need a manual step")
    if result.not_revertible:
        parts.append(f"{result.not_revertible} need manual removal (no automatic undo)")
    if result.skipped_unreachable:
        parts.append(
            f"{result.skipped_unreachable} skipped (domain controller unreachable)"
        )
    print_info("Interrupted-change review: " + ", ".join(parts) + ".")


# ── Who ADscan would revert a change as, NOW ──────────────────────────────────


def _creator_of(entry: dict[str, Any]) -> tuple[str, str]:
    detail = _detail(entry)
    user = str(detail.get("executor_username") or detail.get("exec_username") or "").strip()
    domain = str(
        detail.get("executor_auth_domain") or detail.get("executor_domain") or ""
    ).strip()
    return user, domain


def _last_purge_date(shell: Any) -> str:
    """The date the workspace's recovered secrets were last purged, or ``""``."""
    try:
        from adscan_core.workspace_secret_purge import read_purge_records  # noqa: PLC0415

        root = str(getattr(shell, "current_workspace_dir", "") or "")
        records = read_purge_records(root) if root else []
    except Exception as exc:  # noqa: BLE001 - the note is optional
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""
    if not records:
        return ""
    return str(records[-1].get("at") or "")[:10]


def _manual_command_for(entry: dict[str, Any]) -> str:
    """The native command that removes ``entry`` by hand: the recorded one, else
    the one the cleanup taxonomy builds from the change itself (the same SSOT the
    scan's exit cleanup and the report use). Empty when neither can be built."""
    recorded = str(entry.get("remediation_command") or "").strip()
    if recorded:
        return recorded
    try:
        from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415

        return str(_tax.remediation_for_entry(entry) or "").strip()
    except Exception as exc:  # noqa: BLE001 - a missing command is shown as missing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""


def _ca_missing_line(entry: dict[str, Any], kind: str, purged_on: str) -> str:
    """The "missing" line for a CA-scoped change: name the CA console right.

    A certificate or an officer right is undone on the CA with a console
    permission, not with a Domain Admin credential. The wording is the
    checklist's own (``reversal_capability.ca_right_ask``), keyed off the change
    kind's revert-right token (``safeguard_profile.revert_right_for_kind``). An
    empty string falls back to the generic account line.
    """
    from adscan_core.reporting.reversal_capability import ca_right_ask  # noqa: PLC0415
    from adscan_internal.services.safeguard_profile import (  # noqa: PLC0415
        revert_right_for_kind,
    )

    mapping = revert_right_for_kind(kind)
    if mapping is None:
        return ""
    detail = _detail(entry)
    ca_name = str(detail.get("ca_name") or detail.get("ca") or "").strip()
    ask = ca_right_ask(ca_name, [mapping[0]])
    if not ask:
        return ""
    if purged_on:
        ask += (
            f" The privileged credentials this workspace recovered were removed on {purged_on} "
            "by the recovered-secrets purge."
        )
    return ask


def revert_plan_for(shell: Any, entry: dict[str, Any]) -> dict[str, Any]:
    """Who ADscan would revert ``entry`` as now, or exactly what is missing.

    The same precedence every revert uses (``revert_candidates``): the cleanup
    account, then the account that made the change. A principal that already
    failed a revert of this change is excluded (never retried, a step toward
    lockout). A privileged account the workspace holds is returned only as an
    ``alternative`` the operator may choose, never as the default. Offline: no
    network, no sign-in. Never raises.
    """
    from adscan_core.reporting.interrupted_changes import (  # noqa: PLC0415
        PLAN_MANUAL,
        PLAN_MISSING,
        PLAN_NEEDS_CHOICE,
        PLAN_READY,
        REVERT_MODE_MANUAL,
        missing_account_line,
        pending_change_revert_mode,
    )
    from adscan_internal.services.pending_change_observers import (  # noqa: PLC0415
        entry_is_checkable,
    )

    kind = str(entry.get("kind") or "")
    domain = _canonical_domain(shell, _change_domain(entry, shell))
    plan: dict[str, Any] = {
        "domain": domain,
        "checkable": bool(entry_is_checkable(entry)),
        "planned_at": _now_iso(),
    }
    manual_command = _manual_command_for(entry)
    if manual_command:
        plan["manual_command"] = manual_command
    if pending_change_revert_mode(kind) == REVERT_MODE_MANUAL:
        return {**plan, "status": PLAN_MANUAL}
    try:
        from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
            _privileged_candidate,
            revert_candidates,
            role_label,
            tried_principals,
        )

        tried = tried_principals(entry)
        creator, creator_domain = _creator_of(entry)
        ordinary = revert_candidates(
            shell,
            domain=domain,
            purpose=kind,
            creator_username=creator,
            creator_domain=creator_domain,
            include_privileged=False,
            exclude=tried,
        )
        privileged = _privileged_candidate(shell, domain)
        if privileged is not None and privileged.username.strip().lower() in tried:
            privileged = None
        alternative = (
            {
                "account": privileged.username,
                "role": privileged.role,
                "role_label": role_label(privileged.role),
            }
            if privileged is not None
            else None
        )
        if ordinary:
            first = ordinary[0]
            ready = {
                **plan,
                "status": PLAN_READY,
                "account": first.username,
                "role": first.role,
                "role_label": role_label(first.role),
            }
            if alternative and alternative["account"].lower() != first.username.lower():
                ready["alternative"] = alternative
            return ready
        if alternative:
            return {**plan, "status": PLAN_NEEDS_CHOICE, "alternative": alternative}
    except Exception as exc:  # noqa: BLE001 - an unknown plan says what is missing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    purged_on = _last_purge_date(shell)
    missing_line = _ca_missing_line(entry, kind, purged_on) or missing_account_line(
        domain, purged_on=purged_on
    )
    missing = {**plan, "status": PLAN_MISSING, "missing": missing_line}
    if purged_on:
        missing["purged_on"] = purged_on
    return missing


def refresh_revert_plans(shell: Any, *, ledger: Any = None) -> int:
    """Stamp the current revert plan on every leftover change. Returns how many."""
    try:
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = ledger if ledger is not None else active_ledger(shell)
        setter = getattr(ledger, "set_revert_plan", None)
        if ledger is None or not callable(setter):
            return 0
        count = 0
        for entry in leftover_changes(ledger):
            change_id = str(entry.get("change_id") or "")
            if change_id:
                setter(change_id, revert_plan_for(shell, entry))
                count += 1
        return count
    except Exception as exc:  # noqa: BLE001 - a plan is advisory
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def _now_iso() -> str:
    from datetime import datetime, timezone  # noqa: PLC0415

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ── "Check again": a read-only presence check ─────────────────────────────────


def check_pending_changes(
    shell: Any,
    *,
    change_ids: Optional[list[str]] = None,
    reachable: Optional[Callable[[Any, str], bool]] = None,
    observe: Optional[Callable[[Any, dict[str, Any]], str]] = None,
) -> ReviewResult:
    """Read whether the selected leftover changes are still in place. Changes nothing
    in the directory.

    A change found gone is settled as removed outside ADscan, verified
    (``VERIFY_OBSERVED_ABSENT``). A change found present, or one that could not
    be read, stays pending with its last check recorded: nothing is closed
    without a read. An unreachable domain controller is never contacted.
    """
    from adscan_internal.services.pending_change_observers import (  # noqa: PLC0415
        ABSENT,
        PRESENT,
        entry_is_checkable,
        observe_still_present,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        record_observed_absent,
    )

    result = ReviewResult()
    try:
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = active_ledger(shell)
        if ledger is None:
            return result
        reachable = reachable or domain_is_reachable
        observe = observe or observe_still_present
        wanted = set(change_ids) if change_ids is not None else None
        selected = [
            e
            for e in leftover_changes(ledger)
            if (wanted is None or str(e.get("change_id") or "") in wanted)
            and entry_is_checkable(e)
        ]
        result.selected = len(selected)
        by_domain: dict[str, list[dict[str, Any]]] = {}
        for entry in selected:
            by_domain.setdefault(_canonical_domain(shell, _change_domain(entry, shell)), []).append(entry)
        for domain, entries in by_domain.items():
            if not _domain_in_scope(shell, domain):
                result.skipped_out_of_scope += len(entries)
                for entry in entries:
                    ledger.record_presence_check(
                        str(entry.get("change_id") or ""),
                        result="unknown",
                        reason="the engagement scope keeps this domain out",
                    )
                continue
            if not reachable(shell, domain):
                result.skipped_unreachable += len(entries)
                result.unreachable_domains.append(domain or "(unknown domain)")
                for entry in entries:
                    ledger.record_presence_check(
                        str(entry.get("change_id") or ""),
                        result="unknown",
                        reason="the domain controller did not answer",
                    )
                continue
            for entry in entries:
                change_id = str(entry.get("change_id") or "")
                state = observe(shell, entry)
                ledger.record_presence_check(change_id, result=state)
                if state == ABSENT:
                    record_observed_absent(ledger, change_id)
                    result.removed_outside += 1
                elif state == PRESENT:
                    result.still_present += 1
                else:
                    result.unreadable += 1
        refresh_revert_plans(shell, ledger=ledger)
    except Exception as exc:  # noqa: BLE001 - never let a check crash the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    _audit_check(result)
    return result


def _audit_check(result: ReviewResult) -> None:
    try:
        from adscan_internal.cli.ci_events import emit_event  # noqa: PLC0415

        emit_event(
            "interrupted_change_check",
            selected=result.selected,
            still_present=result.still_present,
            removed_outside=result.removed_outside,
            unreadable=result.unreadable,
            skipped_unreachable=result.skipped_unreachable,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if result.selected == 0:
        print_info("No pending change here can be checked from the directory.")
        return
    parts = [f"{result.still_present} still in place", f"{result.removed_outside} removed outside ADscan (verified)"]
    if result.unreadable:
        parts.append(f"{result.unreadable} could not be read and stay pending")
    if result.skipped_unreachable:
        parts.append(f"{result.skipped_unreachable} not checked (domain controller unreachable)")
    print_info("Pending-change check: " + ", ".join(parts) + ".")


# ── "Mark as done": an operator attestation, never verified ───────────────────


def attest_pending_changes(
    shell: Any, *, change_ids: list[str], operator: str = ""
) -> ReviewResult:
    """Record that the operator removed these changes by hand. Not verified.

    Allowed ONLY for a change no read-only check exists for: when ADscan can
    read the object, the operator uses "Check again" instead, so a change that
    is still in place can never be closed by a statement. The record carries
    ``verification_method = operator_attested`` and every surface reports it as
    confirmed by the operator, not verified.
    """
    from adscan_internal.services.pending_change_observers import (  # noqa: PLC0415
        entry_is_checkable,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        record_operator_attested_revert,
    )

    result = ReviewResult()
    try:
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = active_ledger(shell)
        if ledger is None:
            return result
        wanted = {str(c) for c in change_ids or [] if str(c).strip()}
        for entry in leftover_changes(ledger):
            change_id = str(entry.get("change_id") or "")
            if change_id not in wanted:
                continue
            result.selected += 1
            if entry_is_checkable(entry):
                result.attest_refused += 1
                continue
            record_operator_attested_revert(ledger, change_id, operator=operator or "operator")
            result.attested += 1
        refresh_revert_plans(shell, ledger=ledger)
        from adscan_internal.cli.ci_events import emit_event  # noqa: PLC0415

        emit_event(
            "interrupted_change_attested",
            selected=result.selected,
            attested=result.attested,
            refused=result.attest_refused,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if result.attested:
        print_info(
            f"{result.attested} change(s) marked as removed by the operator. They are "
            "reported as confirmed by the operator, not verified."
        )
    if result.attest_refused:
        print_warning(
            f"{result.attest_refused} change(s) can be read back from the directory: use "
            "'check' instead, so they are closed only when the read shows them gone."
        )
    return result
