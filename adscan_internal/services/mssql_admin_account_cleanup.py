"""Deferred revert for MSSQL SYSTEM-escalation minted admin accounts.

Mirrors ``acl_change_cleanup_service.py``'s pattern for a resource whose
consumer lives ENTIRELY outside the function that creates it: a MSSQL
SeImpersonate/TokenTheft follow-up (``run_xpcmdshell_system_escalation_followup``
in ``cli/mssql.py``) mints an ephemeral privileged account to prove SYSTEM,
hands it to the standard credential pipeline (``add_credential``), and used to
revert it immediately afterward — inside the SAME function call. That races the
REAL consumer: attack-path materialization and privilege sweeps are a LATER,
SEPARATE scan phase that re-authenticates using whatever credential is
currently stored as the domain's active one in ``domains_data``, which is
exactly the account the inline revert just deleted (``KDC_ERR_C_
PRINCIPAL_UNKNOWN`` — the DarkZero cross-forest regression).

The fix: never revert inline. Register the pending revert (mirrors
``shell.acl_cleanup_actions`` + the ledger's ``pending`` record) and let
``do_exit`` drain it — by which point the credential has done everything it
was ever going to do this session, so deleting it can no longer race a live
consumer. The revert itself is a plain LDAP delete authenticated by the SAME
minted credential (once genuinely a Domain Admin — see the ``is_dc``
cross-forest fix in ``cli/mssql.py:_resolve_linked_escalation_target`` — any
Domain Admin can delete a domain user object over ordinary LDAP; no SYSTEM
channel is required, so this does not need to re-establish the ephemeral
MSSQL/CLR escalation session that produced the account).

**Scope (decided by the creator, carried here unchanged).** On a domain
controller the account is a DOMAIN account: it is deleted in the directory
(LDAP, then SAMR on the DC), re-read there, and the account itself is offered
as the last revert credential. On a member server it is a LOCAL account of that
host: it is deleted and re-read over SAMR on that host, with the cleanup account
or a verified privileged credential, and it is never offered as a domain
principal (the domain has no such account).

**When.** A domain controller's account is removed at the end of the run, for
the reason above. A member server's account that a route created is removed when
that route ends (:func:`owe_removal_at_route_end`, through the route registry):
only that route's next steps can sign in as a local account of one host. The
exit pass stays the safety net for both.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_internal.services.ledger_guard import active_ledger, ledger_or_warn

from typing import Any

from adscan_core.output import confirm_ask
from adscan_core.rich_output import (
    print_exception,
    print_info,
    print_info_debug,
    print_success,
    print_warning,
)
from adscan_internal import telemetry
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services import cleanup_taxonomy as _tax

_ACTION_KIND = "mssql_admin_account_created"


def register_deferred_admin_account_revert(
    shell: Any,
    *,
    change_id: str | None,
    domain: str,
    username: str,
    is_dc: bool = False,
    target_host: str | None = None,
    target_hostname: str | None = None,
    store_host: str | None = None,
) -> None:
    """Register a minted MSSQL-escalation account for revert AT SCAN EXIT.

    The exit pass is the safety net for every such account. A member server's
    account that a route created is ALSO owed at the end of that route
    (:func:`owe_removal_at_route_end`), which runs the same revert earlier and
    takes the entry out of this queue.

    Never reverts inline — see the module docstring for why. No-ops when
    ``shell`` has no ``mssql_cleanup_actions`` queue (a stale/legacy shell
    that predates ``activate_workspace``'s initialization of it) or when the
    account is anonymous (nothing to delete).

    Args:
        shell: The active PentestShell.
        change_id: The environment-change-ledger id registered by
            :meth:`MssqlSeImpersonateSession._finalize_with_admin_add`
            (``mssql_admin_account_created``). ``None`` is tolerated (best
            effort — the revert still runs, just without a ledger record to
            settle).
        domain: The domain the account was minted IN (the escalation
            TARGET's own domain — ``target_domain``, not the auth domain).
        username: The minted account's sAMAccountName.
        is_dc: Whether the escalation target is a Domain Controller — the
            minted account was added to the domain-wide Domain Admins group
            (``add_runtime_user_group_membership``) rather than a per-host
            local Administrators (``add_runtime_admin_to_edge``). Needed so
            the deferred revert removes the SAME runtime membership record
            it added, keeping the snapshot symmetric on undo.
        target_host: IP/hostname of the escalation target host — required to
            remove a per-host AdminTo edge when ``is_dc`` is False.
        target_hostname: Optional FQDN/NetBIOS hint for the target host,
            mirroring what was passed to ``add_runtime_admin_to_edge``.
    """
    username = str(username or "").strip()
    domain = str(domain or "").strip()
    if not username or not domain:
        return
    actions = getattr(shell, "mssql_cleanup_actions", None)
    if not isinstance(actions, list):
        # No queue on this shell — fall back to initializing one rather than
        # silently dropping the pending revert (legal-critical: the account
        # must not be left un-tracked on the client's directory).
        actions = []
        try:
            shell.mssql_cleanup_actions = actions
        except Exception:  # noqa: BLE001 — best-effort attribute set
            print_info_debug(
                "[mssql-cleanup] could not attach mssql_cleanup_actions to shell; "
                "deferred revert may be lost if the process exits abnormally."
            )
    actions.append(
        {
            "kind": _ACTION_KIND,
            "domain": domain,
            "username": username,
            "_ledger_change_id": str(change_id or ""),
            "is_dc": bool(is_dc),
            "target_host": str(target_host or ""),
            "target_hostname": str(target_hostname or ""),
            # The key a member's LOCAL account is stored under
            # (``local_credentials[<store_host>][smb]``).
            "store_host": str(store_host or target_hostname or target_host or ""),
        }
    )
    print_info_debug(
        f"[mssql-cleanup] removal registered for {_account_label(username, domain, is_dc, target_hostname or target_host)}"
        ": runs when the assessment ends at the latest."
    )


def _account_label(username: str, domain: str, is_dc: bool, host: str | None) -> str:
    """The account named in the scope it lives in (never a domain principal for a local one)."""
    marked_user = mark_sensitive(username, "user")
    if is_dc:
        return f"domain account {marked_user}@{mark_sensitive(domain, 'domain')}"
    return (
        f"local account {marked_user} on host "
        f"{mark_sensitive(str(host or 'unknown'), 'hostname')}"
    )


def pending_run_end_change_ids(shell: Any) -> set[str]:
    """Ledger ids of the created accounts still queued for removal at the end of the run."""
    actions = getattr(shell, "mssql_cleanup_actions", None)
    if not isinstance(actions, list):
        return set()
    return {
        str(action.get("_ledger_change_id") or "")
        for action in actions
        if isinstance(action, dict) and str(action.get("_ledger_change_id") or "")
    }


def owe_removal_at_route_end(
    shell: Any,
    *,
    domain: str,
    username: str,
    host: str,
    change_id: str | None,
) -> bool:
    """Owe a member server's created local administrator at the END OF THE ROUTE.

    A local account of one host has no consumer outside the route that created
    it: the route's next steps sign in to that host as it, and nothing else can.
    So it is removed when the route ends, through the route registry, and
    declared as the route's own created material. Returns ``False`` (nothing
    scheduled, the exit pass removes it) when no route is executing. Never raises.
    """
    try:
        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            get_active_execution_run,
        )

        run = get_active_execution_run(shell)
        if run is None:
            return False
        from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
            route_key_for_record,
        )
        from adscan_internal.services.route_artifact_registry import (  # noqa: PLC0415
            MATERIAL_LOCAL_CREDENTIAL,
            record_route_material,
            register_route_deferred_revert,
        )

        record_route_material(
            shell,
            kind=MATERIAL_LOCAL_CREDENTIAL,
            principal=username,
            host=host,
            scope="local",
            route_key=route_key_for_record(getattr(run, "summary", None) or {}),
            domain=domain,
            created=True,
        )
        register_route_deferred_revert(
            shell,
            key=f"mssql-escalation:{str(username).strip().lower()}@{str(host).strip().lower()}",
            description=(
                "MSSQL SYSTEM-escalation created local administrator "
                f"{str(username).strip()}"
            ),
            revert=lambda: execute_deferred_mssql_admin_account_reverts(
                shell, username=username, domain=domain
            ),
            change_ids=(change_id,) if change_id else (),
        )
        return True
    except Exception as exc:  # noqa: BLE001 - the exit pass still removes the account
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _resolve_pending_actions(shell: Any) -> list[dict[str, Any]]:
    """In-memory queue plus any ledger-persisted pending record not yet in it.

    Mirrors ``acl_change_cleanup_service._resolve_cleanup_actions`` — a
    session that died between ``register_deferred_admin_account_revert`` and
    ``do_exit`` (Ctrl+C, crash) still has the ledger record on disk. Only a
    record THIS process registered is rebuilt: an earlier run's leftover is
    reverted by the operator (``revert_interrupted``), never here.
    """
    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        change_is_inherited,
    )

    actions: list[dict[str, Any]] = []
    raw_actions = getattr(shell, "mssql_cleanup_actions", None)
    if isinstance(raw_actions, list):
        actions.extend(a for a in raw_actions if isinstance(a, dict))

    seen_ids = {
        str(a.get("_ledger_change_id") or "")
        for a in actions
        if str(a.get("_ledger_change_id") or "")
    }
    ledger = active_ledger(shell)
    get_changes = getattr(ledger, "get_changes", None)
    if not callable(get_changes):
        return actions
    try:
        changes = get_changes()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return actions
    if not isinstance(changes, list):
        return actions

    for entry in changes:
        if not isinstance(entry, dict) or entry.get("kind") != _ACTION_KIND:
            continue
        change_id = str(entry.get("change_id") or "").strip()
        if change_id and change_id in seen_ids:
            continue
        if change_is_inherited(entry):
            # An earlier run's leftover: only the operator reverts it.
            continue
        status = str(entry.get("revert_status") or "").strip().lower()
        retryable = status in {
            _tax.STATUS_PENDING,
            _tax.STATUS_REVERT_IN_PROGRESS,
            _tax.STATUS_REVERT_FAILED_RETRYING,
            _tax.STATUS_LEGACY_FAILED,
        } or (
            status == _tax.STATUS_MANUAL_REQUIRED
            and str(entry.get("manual_reason") or "")
            == _tax.MANUAL_REASON_REVERT_FAILED
        )
        if not retryable:
            continue
        detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
        username = str((detail or {}).get("account") or "").strip()
        if not username:
            continue
        actions.append(
            {
                "kind": _ACTION_KIND,
                "domain": str(entry.get("domain") or "").strip(),
                "username": username,
                "_ledger_change_id": change_id,
                # Ledger ``detail`` carries ``is_dc`` (set at register time by
                # ``_finalize_with_admin_add``) but not the target host — a
                # crash-recovered action can still remove the domain-wide
                # Domain Admins runtime membership; a per-host AdminTo edge
                # cannot be located without the host, so it is left as-is in
                # that rare fallback path (best-effort, not legal-critical —
                # the ACCOUNT DELETE itself, not the graph annotation, is the
                # governed cleanup obligation here).
                "is_dc": bool((detail or {}).get("is_dc")),
                # The host a LOCAL account lives on, recorded with the change:
                # without it a member's account could not be reached at all.
                "target_host": str((detail or {}).get("host") or ""),
                "target_hostname": str((detail or {}).get("host") or ""),
                "store_host": str((detail or {}).get("host") or ""),
            }
        )
        if change_id:
            seen_ids.add(change_id)
    return actions


def _resolve_minted_account_secret(
    shell: Any, *, domain: str, username: str
) -> str | None:  # domain scope only: a local account is never a domain creator
    """Return the minted account's OWN stored secret, not "whatever is currently
    active" for the domain — self-contained, so the deferred revert does not
    depend on ``domains_data[domain]``'s active-credential pointer still being
    this account by exit time (a later attack-path step may have switched it).

    Credential keys are stored lowercased (``credential_store_service.py``
    ``update_domain_credential`` normalizes on write) — match case-insensitively.
    """
    credentials = (getattr(shell, "domains_data", None) or {}).get(domain, {}).get(
        "credentials"
    ) or {}
    if not isinstance(credentials, dict):
        return None
    return credentials.get(username) or credentials.get(username.lower())


def _forget_action(shell: Any, action: dict[str, Any]) -> None:
    """Take a processed action out of the in-memory queue (its ledger entry is settled)."""
    queue = getattr(shell, "mssql_cleanup_actions", None)
    if isinstance(queue, list):
        queue[:] = [item for item in queue if item is not action]


def _retire_stored_credential(shell: Any, action: dict[str, Any], secret: str | None) -> None:
    """Drop the removed account's credential from the store its scope names. Never raises."""
    try:
        from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
            CredentialStoreService,
        )

        domains_data = getattr(shell, "domains_data", None) or {}
        store = CredentialStoreService()
        domain = str(action.get("domain") or "")
        username = str(action.get("username") or "")
        if action.get("is_dc"):
            removed = bool(secret) and store.retire_adscan_provisioned_credential(
                domains_data=domains_data, domain=domain, username=username, secret=secret
            )
        else:
            removed = store.remove_local_credential(
                domains_data=domains_data,
                domain=domain,
                host=str(action.get("store_host") or ""),
                service="smb",
                username=username,
            )
        if removed and getattr(shell, "current_workspace_dir", None) and hasattr(
            shell, "save_workspace_data"
        ):
            shell.save_workspace_data()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def execute_deferred_mssql_admin_account_reverts(
    shell: Any, *, username: str | None = None, domain: str | None = None
) -> None:
    """Revert pending MSSQL-escalation minted accounts.

    Called from ``do_exit`` for every one, and at the end of a route for the one
    account that route created (``username`` and ``domain`` name it).

    Safe to call when ``shell.mssql_cleanup_actions`` is missing or empty —
    returns immediately. Each revert is verified by re-reading the account's
    DN (gone == deleted); on failure or when the account/DN can no longer be
    resolved, the ledger record is routed to ``manual_required`` with a
    native ``net user <name> /delete`` remediation command so the client's
    cleanup report is never a silent half-state — mirrors
    ``MssqlSeImpersonateSession._route_revert_failure``.
    """
    actions = _resolve_pending_actions(shell)
    if username:
        wanted = (str(username).strip().lower(), str(domain or "").strip().lower())
        actions = [
            action
            for action in actions
            if str(action.get("username") or "").strip().lower() == wanted[0]
            and (not wanted[1] or str(action.get("domain") or "").strip().lower() == wanted[1])
        ]
    if not actions:
        return

    ledger = ledger_or_warn(shell)

    for action in actions:
        domain = str(action.get("domain") or "").strip()
        username = str(action.get("username") or "").strip()
        change_id = str(action.get("_ledger_change_id") or "").strip() or None
        marked_user = mark_sensitive(username, "user")
        marked_domain = mark_sensitive(domain, "domain")
        account_label = _account_label(
            username,
            domain,
            bool(action.get("is_dc")),
            str(action.get("target_hostname") or action.get("target_host") or ""),
        )
        # Processed once: whatever the outcome, the ledger entry carries it, so
        # a later pass (the exit pass after a route-end one) never repeats it.
        _forget_action(shell, action)

        if not domain or not username:
            continue

        remediation_command = f"net user {username} /delete"

        # Operator gate — every account reaching this point is a CREATE_NEW
        # account ADscan minted (a REUSE_EXISTING account never registers a
        # deferred revert in the first place; see
        # register_deferred_admin_account_revert's caller in cli/mssql.py).
        # Default is YES/delete (auto-resolves unattended in `adscan ci`); a
        # declined delete is never a silent orphan — it is settled to
        # manual_required with the native remediation command so the kept
        # account is a DISCLOSED artifact in the cleanup report.
        keep_account = not _prompt_events.ask_as("mssql_admin_account_cleanup.execute_deferred_mssql_admin_account_reverts", confirm_ask)(
            f"Delete the privileged account ADscan created ({account_label})?",
            default=True,
        )
        if keep_account:
            print_info(
                f"Keeping minted MSSQL-escalation account {marked_user}@{marked_domain} "
                "at the operator's request — routing it to manual cleanup so it stays "
                "a disclosed artifact rather than a silent orphan."
            )
            _settle_manual(
                ledger,
                change_id,
                remediation_command=remediation_command,
                remediation_object=username,
                error="operator chose to keep the account instead of deleting it",
                reason=_tax.MANUAL_REASON_OPERATOR_DECLINED,
            )
            continue

        is_dc_action = bool(action.get("is_dc"))
        # The account as its own revert credential ONLY where it is a domain
        # principal (a domain controller). A member's account is local to that
        # host: offered to the precedence as ``domain\\name`` it would be a
        # domain sign-in for an account the domain does not have.
        secret = (
            _resolve_minted_account_secret(shell, domain=domain, username=username)
            if is_dc_action
            else None
        )
        action_target_host = str(action.get("target_host") or "").strip()
        scope = "domain" if is_dc_action else "local"

        def _delete_and_confirm(
            candidate: Any,
            _domain: str = domain,
            _username: str = username,
            _scope: str = scope,
            _host: str = action_target_host or str(action.get("target_hostname") or ""),
        ) -> tuple[bool, str | None]:
            from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
                delete_minted_account_as,
            )

            if _scope != "domain" and not _host:
                return False, "the host the local account lives on is not known"
            return delete_minted_account_as(
                getattr(shell, "domains_data", None) or {},
                candidate,
                domain=_domain,
                host=_host,
                username=_username,
                scope=_scope,
            )

        from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
            VERIFY_ACCOUNT_DELETED,
        )
        from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
            KIND_CCACHE,
            KIND_NT_HASH,
            KIND_PASSWORD,
            run_revert_with_precedence,
        )

        # The shared revert precedence: the client cleanup account, a verified
        # privileged credential, then the minted account itself (its own stored
        # secret, never the domain's currently active credential). Every attempt
        # is recorded and only a re-read that no longer finds the account settles
        # ``reverted_confirmed``; otherwise the entry is ``manual_required``.
        result = run_revert_with_precedence(
            shell,
            ledger=ledger if change_id else None,
            change_id=change_id,
            domain=domain,
            purpose=_ACTION_KIND,
            revert_and_confirm=_delete_and_confirm,
            verification_method=VERIFY_ACCOUNT_DELETED,
            manual_instructions=remediation_command,
            object_dn=username,
            creator_username=username if is_dc_action else "",
            creator_secret=(secret or "") if is_dc_action else "",
            creator_domain=domain,
            supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
            description="Minted MSSQL-escalation account deletion",
        )
        ok = result.confirmed

        if ok:
            print_success(
                f"Reverted: minted MSSQL-escalation {account_label} deleted."
            )
            _retire_stored_credential(shell, action, secret)
            # Mirror the account deletion into the runtime membership
            # snapshot — the account no longer exists, so its effective
            # membership (recorded by the mssql.py follow-up when the group
            # add was verified) must be removed too, or a later attack-path
            # materialization pass still sees a Domain Admins / local-admin
            # principal that ADscan just deleted.
            #
            # DC target -> remove the domain-wide Domain Admins runtime
            # membership from memberships.json (the SSOT), mirroring
            # attack_path_cleanup_service.execute_cleanup_scope's
            # remove_runtime_user_group_membership call on a confirmed revert.
            # Member-server target -> the account's AdminTo edge lives in the
            # attack graph (add_runtime_admin_to_edge -> upsert_edge), not in
            # memberships.json; the graph model is status-transition, not
            # delete (same idiom as every other cleanup step in this
            # codebase), so annotate it as reverted rather than removing it.
            try:
                if is_dc_action:
                    from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
                        remove_runtime_user_group_membership,
                    )

                    from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
                        domain_admins_group,
                    )

                    remove_runtime_user_group_membership(
                        shell,
                        domain,
                        username=username,
                        group_name=domain_admins_group(shell, domain).name,
                        source="mssql_seimpersonate_escalation",
                        origin_relation="MssqlAdminGroupAdd",
                    )
                elif action_target_host:
                    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                        update_edge_status_by_labels,
                    )

                    update_edge_status_by_labels(
                        shell,
                        domain,
                        from_label=username,
                        relation="AdminTo",
                        to_label=action_target_host,
                        status="success",
                        notes={
                            "cleanup_pending": False,
                            "cleanup_status": "success",
                            "cleanup_kind": "mssql_admin_account_deleted",
                        },
                    )
            except Exception as membership_exc:  # noqa: BLE001
                telemetry.capture_exception(membership_exc)
                print_exception(exception=membership_exc)
                print_info_debug(
                    "[mssql-cleanup] account deleted, but ADscan could not update "
                    "the runtime membership/edge it had recorded."
                )
        else:
            print_warning(
                f"Removal of {account_label} was not confirmed. "
                "It is disclosed in the environment-change ledger for manual cleanup."
            )


def _settle_manual(
    ledger: Any,
    change_id: str | None,
    *,
    remediation_command: str,
    remediation_object: str,
    error: str,
    reason: str = _tax.MANUAL_REASON_REVERT_FAILED,
) -> None:
    if ledger is None or not change_id:
        return
    try:
        ledger.set_revert_metadata(
            change_id,
            remediation_command=remediation_command,
            remediation_object_dn=remediation_object,
        )
        if reason == _tax.MANUAL_REASON_REVERT_FAILED:
            # Only a genuine failed-revert attempt goes through the
            # bounded-retry accounting; an operator's up-front "keep it"
            # decision was never attempted, so it settles directly.
            ledger.mark_revert_retry(change_id, error=error)
        ledger.mark_manual_required(
            change_id,
            reason=reason,
            remediation_command=remediation_command,
            remediation_object_dn=remediation_object,
            error=error,
        )
    except Exception as exc:  # noqa: BLE001 — ledger bookkeeping is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = [
    "owe_removal_at_route_end",
    "pending_run_end_change_ids",
    "register_deferred_admin_account_revert",
    "execute_deferred_mssql_admin_account_reverts",
]
