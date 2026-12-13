"""Password recovery that continues after the scan (``adscan execute recover_passwords``).

The first kind of post-scan continuation (``adscan_core.scan_continuation``).
At the end of a platform-run scan whose policy continues password recovery,
the scan seam stops each crack still running, applies what it tested and parks
the job ``handed_over`` (``scan_seam.hand_over_running_cracks``). The platform
worker then runs this verb on the LOGICAL workspace, on its own queue:

1. it re-queues every handed-over crack through the ONE launch seam
   (``cracking_enqueue.enqueue_cracking_job``) at background priority, running
   as the original scan for the credential-testing ledger, so the tiers that
   scan finished are left out and the ladder continues from the next one;
2. it waits for them on the foreground thread, inside a scan-control long step
   (a platform stop request in the workspace's control file ends it), draining
   the results bus exactly as a scan does: every result goes through the
   crack-outcome seam, and nothing in this module writes a result itself;
3. it records how far recovery got through the ``resource_coverage`` SSOT,
   re-materializes the attack-path snapshot when a password was recovered, and
   writes the outcome to the continuation manifest, which the worker reads to
   update the platform, notify and issue the new report version.

It never activates a recovered credential and never contacts the client's
network: re-running the routes a recovery moved is offered to a person
(spec 2026-11-20 section 10.5, decision D6).
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from adscan_core import scan_continuation as sc
from adscan_core import telemetry
from adscan_core.rich_output import (
    mark_sensitive,
    print_exception,
    print_info,
    print_info_debug,
    print_warning,
)
from adscan_internal.services.background_jobs.registry import get_or_create_registry

_CRACKING_KIND = "cracking"
#: How often the wait loop drains and refreshes the manifest. A crack tier runs
#: for minutes to hours, so a few seconds of latency costs nothing.
_POLL_SECONDS = 3.0
_TIER0_VALUES = frozenset({"tier0_direct", "tier0_escalation_capable"})


@dataclass
class _Account:
    old_job_id: str
    new_job_id: Optional[str]
    user: str
    domain: str
    privilege_tier: Optional[str]
    settled_reason: str = ""
    #: The accounts of the job's hash file whose password the workspace did not
    #: already hold when the continuation began. A batch job carries many
    #: accounts; its ``user`` is a scope label, not an account.
    pending: tuple[str, ...] = ()


@dataclass
class RecoveryOutcome:
    """What one continuation run reached (written to the manifest summary)."""

    continuation_id: str
    state: str
    accounts: int = 0
    tier0_accounts: int = 0
    accounts_complete: int = 0
    recovered: list[dict[str, Any]] = field(default_factory=list)
    #: Why a STOPPED run ended, when the engine knows it
    #: (``scan_continuation.END_REASONS``). ``None`` for a finished run and for a
    #: stop someone asked for: the worker names who asked.
    end_reason: Optional[str] = None

    def summary(self) -> dict[str, Any]:
        return {
            "accounts": self.accounts,
            "tier0_accounts": self.tier0_accounts,
            "accounts_complete": self.accounts_complete,
            "recovered": len(self.recovered),
            "tier0_recovered": sum(
                1 for r in self.recovered if r.get("privilege_tier") in _TIER0_VALUES
            ),
            # Account names, domains and tiers only: never a password or a hash.
            "recovered_accounts": [dict(r) for r in self.recovered],
        }


def _resolve_hash_file(workspace_dir: str, hash_ref: str) -> str:
    if not hash_ref:
        return ""
    if os.path.isabs(hash_ref):
        return hash_ref
    return os.path.join(workspace_dir, hash_ref)


def _adopt_ledger_scan(shell: Any, handovers: list[dict[str, Any]]) -> None:
    """Run as the scan that handed the work over, for the credential-testing ledger."""
    from adscan_internal.services.credential_ledger_state import adopt_scan_id  # noqa: PLC0415

    for handover in handovers:
        value = str(handover.get("ledger_scan_id") or "")
        if value:
            adopt_scan_id(shell, value)
            return


def _drain(shell: Any) -> None:
    drain = getattr(shell, "_drain_and_render_background_notifications", None)
    if callable(drain):
        drain()


def _already_recovered(shell: Any, domain: str) -> set[str]:
    """The accounts of ``domain`` whose password the workspace already holds (casefolded).

    The held classification (``credential_testing_state.held_credential_map``,
    every method: a password found stored or set by the assessment needs no
    crack either), plus the credential store's plaintexts for the accounts
    outside the client population the classification does not cover (a
    disabled account's hash is still in the hash file). A scheduling decision,
    never a client figure. Best-effort: an unreadable source contributes nothing.
    """
    held: set[str] = set()
    if not domain:
        return held
    try:
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            held_credential_map,
        )
        from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
            client_recovered_accounts_from_store,
        )

        stored, _found = client_recovered_accounts_from_store(shell, domain)
        held.update(str(a).casefold() for a in stored)
        held.update(str(a).casefold() for a in held_credential_map(shell, domain))
    except Exception as exc:  # noqa: BLE001 - an unreadable source holds nothing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return held


def _client_accounts(shell: Any, domain: str) -> set[str] | None:
    """The client accounts a recovery statement may name, or ``None`` (unreadable)."""
    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
        client_account_population,
    )

    return client_account_population(shell, domain)


def _pending_accounts(shell: Any, domain: str, hash_file: str) -> tuple[str, ...]:
    """The client accounts of ``hash_file`` whose password is not already recovered."""
    if not hash_file or not os.path.exists(hash_file):
        return ()
    from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415
    from adscan_internal.cli.cracking import _extract_hash_users  # noqa: PLC0415

    held = _already_recovered(shell, domain)
    clients = _client_accounts(shell, domain)
    out: dict[str, str] = {}
    for user in _extract_hash_users(hash_file):
        name = str(user or "").strip()
        key = name.casefold()
        if not name or key in held or (clients is not None and pass_account_key(name) not in clients):
            continue
        out.setdefault(key, name)
    return tuple(out.values())


def _handover_pending(shell: Any, handover: dict[str, Any], workspace_dir: str) -> tuple[str, ...]:
    """The accounts one handed-over crack still has to recover. The ONE count.

    The client accounts of its hash file whose password is not held yet; when
    the list is gone, the job's own account unless its password is held. Read
    by the scan's hand-over (what the report says continues) and by the
    continuation (what it continues), so the two never count differently: a
    batch job holds many accounts, and counting jobs printed "2 accounts" in
    the report for a continuation of 6.
    """
    domain = str(handover.get("domain") or "")
    hash_file = _resolve_hash_file(workspace_dir, str(handover.get("hash_ref") or ""))
    if hash_file and os.path.exists(hash_file):
        return _pending_accounts(shell, domain, hash_file)
    user = str(handover.get("user") or "")
    if user and user.casefold() not in _already_recovered(shell, domain):
        return (user,)
    return ()


def handover_pending_accounts(
    shell: Any, handovers: list[dict[str, Any]], workspace_dir: str
) -> dict[str, tuple[str, ...]]:
    """``{domain: accounts still to recover}`` over a set of handed-over cracks.

    Deduplicated per domain (two jobs over the same account count it once).
    """
    out: dict[str, dict[str, str]] = {}
    for handover in handovers:
        domain = str(handover.get("domain") or "")
        names = out.setdefault(domain, {})
        for name in _handover_pending(shell, handover, workspace_dir):
            names.setdefault(name.casefold(), name)
    return {domain: tuple(names.values()) for domain, names in out.items()}


def _requeue(shell: Any, registry: Any, record: dict[str, Any], workspace_dir: str) -> _Account:
    """Re-launch one handed-over crack through the ONE enqueue seam."""
    from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
        enqueue_cracking_job,
    )

    handover = dict(record.get("handover") or {})
    old_id = str(record.get("id") or "")
    account = _Account(
        old_job_id=old_id,
        new_job_id=None,
        user=str(handover.get("user") or ""),
        domain=str(handover.get("domain") or ""),
        privilege_tier=handover.get("privilege_tier"),
    )
    hash_file = _resolve_hash_file(workspace_dir, str(handover.get("hash_ref") or ""))
    account.pending = _handover_pending(shell, handover, workspace_dir)
    if not hash_file or not os.path.exists(hash_file):
        # The list is gone, so its accounts cannot be read: the job's own
        # account stays to recover, unless its password is already held.
        account.settled_reason = "the hash list is no longer in the workspace"
        registry.resume_handed_over(old_id, state="stopped", note={"settled": account.settled_reason})
        return account
    new_id = enqueue_cracking_job(
        shell,
        domain=account.domain,
        user=account.user,
        hash_file=hash_file,
        mode=str(handover.get("mode") or "") or None,
        ntlm_version=str(handover.get("ntlm_version") or "") or None,
        effort=str(handover.get("effort") or "") or None,
        capture_origin=str(handover.get("capture_origin") or "") or None,
    )
    account.new_job_id = new_id
    if new_id is None:
        account.settled_reason = "nothing left to try"
        registry.resume_handed_over(old_id, state="done", note={"settled": account.settled_reason})
    # Otherwise the parked record stays handed_over until this run ends on its
    # own or is stopped by a person (_settle_parked): an engine stopped from
    # outside (a platform restart, the console stopping) leaves it parked, so
    # the worker's next start continues it, and the ledger skips what ran.
    return account


def _settle_parked(registry: Any, accounts: list[_Account], *, state: str) -> None:
    """Settle the parked records this run continued, once it ended for real."""
    for account in accounts:
        if account.new_job_id:
            registry.resume_handed_over(
                account.old_job_id,
                state=state,
                note={"continued_by": account.new_job_id, "settled": state},
            )


def _job_records(registry: Any, job_ids: set[str]) -> dict[str, Any]:
    return {job.id: job for job in registry.list_jobs() if job.id in job_ids}


def _running(registry: Any, job_ids: set[str]) -> list[Any]:
    return [job for job in registry.active() if job.id in job_ids]


def _manifest_state(registry: Any, job_ids: set[str]) -> str:
    running = _running(registry, job_ids)
    if running and all(getattr(j, "state", "") == "yielded" for j in running):
        return sc.STATE_PAUSED_FOR_SCAN
    return sc.STATE_RUNNING


def _pending_keys(accounts: list[_Account]) -> dict[tuple[str, str], str]:
    """``{(account, domain) casefolded: account}`` over every account still to recover."""
    out: dict[tuple[str, str], str] = {}
    for account in accounts:
        for name in account.pending:
            out.setdefault((name.casefold(), account.domain.casefold()), name)
    return out


def _settled_keys(registry: Any, accounts: list[_Account]) -> tuple[set[tuple[str, str]], list[tuple[str, str]]]:
    """``(settled, recovered)`` over the pending accounts, from the drained job records.

    An account is settled when its password was recovered by this run, or when
    its job tried every wordlist tier (or had nothing left to try). ``recovered``
    keeps the order the jobs reported, as ``(account, domain)`` display pairs.
    """
    pending = _pending_keys(accounts)
    records = _job_records(registry, {a.new_job_id for a in accounts if a.new_job_id})
    settled: set[tuple[str, str]] = set()
    recovered: list[tuple[str, str]] = []
    for account in accounts:
        job = records.get(account.new_job_id or "")
        detail = dict(getattr(job, "result_summary", {}) or {})
        domain = str(detail.get("domain") or account.domain)
        if (
            account.settled_reason == "nothing left to try"
            or str(detail.get("candidates") or "") == "complete"
        ):
            settled.update((n.casefold(), account.domain.casefold()) for n in account.pending)
        if str(detail.get("status") or "") != "cracked":
            continue
        for user in detail.get("users") or [detail.get("user")]:
            key = (str(user or "").casefold(), domain.casefold())
            # Only a password the workspace did not hold when this run began is
            # a recovery after the assessment; one read back from the potfile
            # for an account already recovered is not.
            if key not in pending or key in {(u.casefold(), d.casefold()) for u, d in recovered}:
                continue
            settled.add(key)
            recovered.append((pending[key], domain))
    return settled, recovered


def _collect_outcome(
    registry: Any, accounts: list[_Account], outcome: RecoveryOutcome
) -> None:
    """Fill the outcome from the job records the drain already settled.

    Counted in ACCOUNTS (the hash-file accounts still to recover when the run
    began), never in jobs: a batch job holds many accounts.
    """
    tiers = {
        (a.user.casefold(), a.domain.casefold()): a.privilege_tier for a in accounts
    }
    pending = _pending_keys(accounts)
    settled, recovered = _settled_keys(registry, accounts)
    outcome.accounts = len(pending)
    outcome.tier0_accounts = sum(1 for key in pending if tiers.get(key) in _TIER0_VALUES)
    outcome.accounts_complete = len(settled)
    outcome.recovered = [
        {
            "user": name,
            "domain": domain,
            "privilege_tier": tiers.get((name.casefold(), domain.casefold())),
        }
        for name, domain in recovered
    ]


def _declare_coverage(shell: Any, accounts: list[_Account], outcome: RecoveryOutcome, stopped: bool) -> None:
    """State, per domain, how far recovery got (``resource_coverage``). Never raises."""
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            REASON_CONTINUATION_ENDED_EARLY,
            REASON_CONTINUATION_STOPPED,
            STAGE_PASSWORD_RECOVERY,
            build_resource_coverage,
        )
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        settled, _recovered = _settled_keys(registry_for(shell), accounts)
        per_domain: dict[str, list[int]] = {}
        for account in accounts:
            per_domain.setdefault(account.domain, [0, 0])
        for (_name, domain_key), _display in _pending_keys(accounts).items():
            domain = next((a.domain for a in accounts if a.domain.casefold() == domain_key), domain_key)
            totals = per_domain.setdefault(domain, [0, 0])
            totals[1] += 1
            if (_name, domain_key) in settled:
                totals[0] += 1
        for domain, (done, total) in per_domain.items():
            if not domain:
                continue
            if done >= total:
                # Every tier ran for every account: the boundary the first report
                # declared no longer holds, so its entry is cleared.
                record_stage_coverage(shell, domain, {}, replace_stage=STAGE_PASSWORD_RECOVERY)
                continue
            record_stage_coverage(
                shell,
                domain,
                build_resource_coverage(
                    stage=STAGE_PASSWORD_RECOVERY,
                    unit="accounts",
                    examined=done,
                    total=total,
                    # A stop someone asked for, or an end on its own with tiers
                    # left: never worded as a stop nobody made.
                    reason=REASON_CONTINUATION_STOPPED if stopped else REASON_CONTINUATION_ENDED_EARLY,
                ),
                replace_stage=STAGE_PASSWORD_RECOVERY,
            )
        print_info_debug(
            f"password-recovery: coverage declared stopped={stopped} "
            f"complete={outcome.accounts_complete}/{outcome.accounts}"
        )
    except Exception as exc:  # noqa: BLE001 — declaring coverage never fails the run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def registry_for(shell: Any) -> Any:
    return get_or_create_registry(shell)


def _finish_session(shell: Any, recovered_any: bool) -> None:
    """Re-materialize the snapshot (offline) and save the workspace. Never raises."""
    if recovered_any:
        try:
            from adscan_internal.cli.attack_path_execution import (  # noqa: PLC0415
                rematerialize_attack_path_snapshots_at_scan_end,
            )
            from adscan_internal.services.scan_controls_disclosure import (  # noqa: PLC0415
                mark_post_scan_continuation,
            )

            # This process ran no attack phase and holds no cleanup account: the
            # scan's policy record is kept, never re-derived here.
            mark_post_scan_continuation(shell)
            rematerialize_attack_path_snapshots_at_scan_end(shell)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    save = getattr(shell, "save_workspace_data", None)
    if callable(save):
        try:
            save()
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)


def run_password_recovery(
    shell: Any, *, continuation_id: Optional[str] = None, poll_seconds: float = _POLL_SECONDS
) -> Optional[RecoveryOutcome]:
    """Continue the password recovery a scan handed over. Never raises.

    Returns the outcome, or ``None`` when the workspace holds nothing to continue.
    """
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace_dir:
        print_warning("Password recovery needs a workspace (-w).")
        return None
    entries = sc.open_continuations(workspace_dir, kind=sc.PASSWORD_RECOVERY)
    if continuation_id:
        entries = [e for e in entries if str(e.get("id")) == str(continuation_id)]
    if not entries:
        print_info("There is no password recovery to continue in this workspace.")
        return None
    entry = entries[0]
    cid = str(entry.get("id"))
    outcome = RecoveryOutcome(continuation_id=cid, state=sc.STATE_RUNNING)
    accounts: list[_Account] = []
    try:
        registry = get_or_create_registry(shell)
        wanted = {str(j) for j in entry.get("job_ids") or []}
        records = [r for r in registry.handed_over(kind=_CRACKING_KIND) if str(r.get("id")) in wanted]
        handovers = [dict(r.get("handover") or {}) for r in records]
        _adopt_ledger_scan(shell, handovers)
        sc.update_continuation(workspace_dir, cid, state=sc.STATE_RUNNING)
        accounts = [_requeue(shell, registry, record, workspace_dir) for record in records]
        _collect_outcome(registry, accounts, outcome)
        new_ids = {a.new_job_id for a in accounts if a.new_job_id}
        print_info(
            f"Continuing password recovery for {outcome.accounts} "
            f"account{'s' if outcome.accounts != 1 else ''} from the earlier assessment."
        )
        stopped = _wait(shell, registry, workspace_dir, cid, accounts, new_ids, outcome, poll_seconds)
        if stopped:
            for job in _running(registry, new_ids):
                registry.stop(job.id)
        _drain(shell)
        if stopped and sc.yield_requested(workspace_dir, cid):
            return _yield_workspace(shell, registry, workspace_dir, cid, accounts, outcome)
        _collect_outcome(registry, accounts, outcome)
        _declare_coverage(shell, accounts, outcome, stopped)
        _finish_session(shell, bool(outcome.recovered))
        outcome.state = (
            sc.STATE_STOPPED
            if stopped or outcome.accounts_complete < outcome.accounts
            else sc.STATE_FINISHED
        )
        # Nobody stopped it, yet tiers were left untried: a declared gap with its
        # own reason, never a stop the platform would attribute to an operator.
        outcome.end_reason = (
            sc.END_REASON_ENDED_EARLY
            if outcome.state == sc.STATE_STOPPED and not stopped
            else None
        )
        _settle_parked(registry, accounts, state="stopped" if stopped else "done")
        sc.update_continuation(
            workspace_dir,
            cid,
            state=outcome.state,
            summary=outcome.summary(),
            end_reason=outcome.end_reason,
        )
        for item in outcome.recovered:
            print_info(
                f"Password recovered after the assessment: "
                f"{mark_sensitive(item['user'], 'user')} in {mark_sensitive(item['domain'], 'domain')}."
            )
        print_info(
            f"Password recovery {sc.end_phrase(sc.PASSWORD_RECOVERY, outcome.state, outcome.end_reason)}: "
            f"{len(outcome.recovered)} password{'s' if len(outcome.recovered) != 1 else ''} recovered, "
            f"{outcome.accounts_complete} of {outcome.accounts} accounts tried with every wordlist tier."
        )
        return outcome
    except Exception as exc:  # noqa: BLE001 — a continuation failure ends it as stopped
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        outcome.state = sc.STATE_STOPPED
        outcome.end_reason = sc.END_REASON_ENGINE_ERROR
        if accounts:
            # The report must not keep saying recovery continues: state how far
            # it got. Without accounts the worker settles the entry instead.
            _declare_coverage(shell, accounts, outcome, False)
        try:
            sc.update_continuation(
                workspace_dir,
                cid,
                state=sc.STATE_STOPPED,
                summary=outcome.summary(),
                end_reason=outcome.end_reason,
            )
        except Exception as write_exc:  # noqa: BLE001
            telemetry.capture_exception(write_exc)
            print_exception(exception=write_exc)
        return outcome


def _yield_workspace(
    shell: Any,
    registry: Any,
    workspace_dir: str,
    cid: str,
    accounts: list[_Account],
    outcome: RecoveryOutcome,
) -> RecoveryOutcome:
    """Give the workspace to a report a person asked for; nothing ends.

    The parked hand-over stays parked (the next run re-queues it and the
    ledger skips the tiers that ran), the "continues after the assessment"
    coverage stays, and the manifest goes back to queued: the worker queues
    the continuation again once the report is out (spec 2026-12-09 section 16).
    """
    _collect_outcome(registry, accounts, outcome)
    _finish_session(shell, bool(outcome.recovered))
    outcome.state = sc.STATE_QUEUED
    sc.update_continuation(workspace_dir, cid, state=sc.STATE_QUEUED, summary=outcome.summary())
    print_info("Password recovery paused while a report is generated; it continues afterwards.")
    return outcome


def _wait(
    shell: Any,
    registry: Any,
    workspace_dir: str,
    cid: str,
    accounts: list[_Account],
    new_ids: set[str],
    outcome: RecoveryOutcome,
    poll_seconds: float,
) -> bool:
    """Drain until every re-queued crack ends or a stop is requested. Returns stopped."""
    if not new_ids:
        return False
    from adscan_core.scan_control import scan_control  # noqa: PLC0415

    last_state = sc.STATE_RUNNING
    stopped = False
    with scan_control().scan(kind="continuation", workspace_dir=workspace_dir, interactive=False):
        with scan_control().step(
            "password_recovery_continuation",
            label="Password recovery after the assessment",
            long=True,
            unit="accounts",
            total=len(accounts),
            # The continuation states its own gap through resource_coverage
            # (_declare_coverage); the bridge must not state it a second way.
            record_gap=False,
        ) as step:
            while _running(registry, new_ids):
                if step.should_stop():
                    stopped = True
                    break
                _drain(shell)
                _collect_outcome(registry, accounts, outcome)
                done = outcome.accounts_complete
                step.progress(done=len(new_ids) - len(_running(registry, new_ids)))
                state = _manifest_state(registry, new_ids)
                if state != last_state:
                    last_state = state
                sc.update_continuation(
                    workspace_dir,
                    cid,
                    state=state,
                    summary={**outcome.summary(), "accounts_done": done},
                )
                time.sleep(poll_seconds)
    return stopped


def rerun_recovered_routes(shell: Any, *, continuation_id: str) -> int:
    """Re-run the routes the passwords a continuation recovered moved. Returns accounts activated.

    Run only when a person asks (the console's "Re-run affected routes",
    decision D6), after the continuation ended. See
    :func:`_activate_recovered_accounts`. Never raises.
    """
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    entry = next(
        (
            e
            for e in sc.read_manifest(workspace_dir)["continuations"]
            if str(e.get("id")) == str(continuation_id)
        ),
        None,
    ) if workspace_dir else None
    if entry is None:
        print_info("There is no such password recovery in this workspace.")
        return 0
    recovered = [
        r for r in (entry.get("summary") or {}).get("recovered_accounts") or [] if isinstance(r, dict)
    ]
    return _activate_recovered_accounts(shell, recovered)


def rerun_recovered_job_routes(shell: Any, *, job_keys: list[str]) -> int:
    """Re-run the routes the passwords the recovery service recovered moved. Returns accounts activated.

    The service's counterpart of :func:`rerun_recovered_routes` (spec
    2026-12-09 section 8.4): the accounts are the named jobs of the
    workspace's job store that ended ``recovered``; any other job is ignored.
    Run only when a person asks on the Password recovery page. Never raises.
    """
    from adscan_core import password_recovery_store as prs  # noqa: PLC0415
    from adscan_internal.services.password_recovery import routing  # noqa: PLC0415

    store = routing.store_for(shell)
    if store is None:
        print_info("There is no such password recovery in this workspace.")
        return 0
    recovered = []
    for key in dict.fromkeys(str(k) for k in job_keys if k):
        job = store.read_job(key)
        if job is not None and job.get("state") == prs.STATE_RECOVERED:
            recovered.append({"user": job.get("account"), "domain": job.get("domain")})
    return _activate_recovered_accounts(shell, recovered)


def _activate_recovered_accounts(shell: Any, recovered: list[dict[str, Any]]) -> int:
    """Activate each recovered account through the scan end's own seam.

    ``credential_harvest_panel.activate_path_completing_harvest``: the
    credentials that are Tier 0 or complete a validated path are added and
    their routes run under the workspace's policy, through the
    engagement-scope gates and the lockout guard of any run. Never raises.
    """
    if not recovered:
        print_info("Password recovery recovered no password, so no route moved.")
        return 0
    try:
        from adscan_internal.cli.widgets.credential_harvest_panel import (  # noqa: PLC0415
            activate_path_completing_harvest,
        )
        from adscan_internal.services.credential_harvest_view import (  # noqa: PLC0415
            load_effective_harvest_records,
        )

        by_domain: dict[str, set[str]] = {}
        for item in recovered:
            by_domain.setdefault(str(item.get("domain") or ""), set()).add(
                str(item.get("user") or "").casefold()
            )
        activated = 0
        for domain, users in by_domain.items():
            if not domain:
                continue
            records = [
                r
                for r in load_effective_harvest_records(shell, domain)
                if str(getattr(r, "username", "")).casefold() in users and getattr(r, "secret", None)
            ]
            activated += len(records)
            activate_path_completing_harvest(shell, domain, records)
        _finish_session(shell, True)
        print_info(
            f"Re-ran the routes of {activated} recovered "
            f"account{'s' if activated != 1 else ''}."
        )
        return activated
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


__all__ = (
    "RecoveryOutcome",
    "handover_pending_accounts",
    "rerun_recovered_job_routes",
    "rerun_recovered_routes",
    "run_password_recovery",
)
