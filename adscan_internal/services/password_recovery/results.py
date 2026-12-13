"""Recoveries reach the workspace through the outbox and the one drain path.

Spec ``2026-12-09-password-recovery-service.md`` section 5.5 and the anti-goals
of section 1. Three parts, all best-effort (a failure here never stops a crack
or a drain):

* :func:`persist_recovery` writes a recovery to the job store's outbox the
  moment a crack finds it, from whichever executor found it (the in-session
  background job's worker thread, the service). It is then on disk, so a crash
  between the crack and the drain loses nothing.
* :func:`inject_pending_recoveries` hands every outbox entry the workspace has
  not applied yet to the session's results bus, so it is applied by the SAME
  drain every background crack takes (``_render_cracking_job_results``: harvest
  record, credential-testing record, ``apply_crack_outcome``, the activation
  that stores the credential through ``add_credential``). There is no second
  write-back path. The drain is run by the holder of the workspace (the scan,
  the ``adscan start`` session, ``adscan recover``).
* :func:`after_results_applied` runs after that drain: it settles the store's
  jobs from each terminal result and records each applied outbox entry in the
  credential ledger (which travels with the snapshot), then removes the entry
  when the ledger and the store are the same workspace. On a platform run the
  ledger is the run's, promoted later, so the entry stays until a later session
  sees it applied and prunes it.

Nothing in this module writes the credential store, the attack graph or the
ledger's credential records; locked by
``test_results_reach_the_store_only_through_the_outcome_seam.py``.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any, Iterable, Mapping

from adscan_core import password_recovery_store as prs
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.password_recovery.routing import store_for

_KIND = "cracking"
_TERMINAL_STATUSES = frozenset({"cracked", "uncracked", "failed"})
_INJECTED_ATTR = "_password_recovery_injected_ids"
#: A pass that failed twice in a row ends its job (spec 7.3).
_MAX_ENGINE_ERRORS = 2


def _result_id(job_id: str, detail: Mapping[str, Any]) -> str:
    users = sorted(str(u).casefold() for u in (detail.get("users") or [detail.get("user")]) if u)
    material = "\x1f".join(
        (str(job_id), str(detail.get("domain") or "").casefold(), str(detail.get("mode") or ""), *users)
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def persist_recovery(
    shell: Any, *, job_id: str, scope: str, summary: str, detail: Mapping[str, Any]
) -> str:
    """Write one recovery to the outbox. Returns its id (``""`` on failure).

    Safe on a worker thread: it never prints at normal level and never prompts.
    """
    try:
        store = store_for(shell)
        if store is None:
            return ""
        rid = _result_id(job_id, detail)
        store.write_result(
            {
                "kind": _KIND,
                "job_id": str(job_id),
                "scope": str(scope),
                "summary": str(summary),
                "detail": dict(detail),
            },
            result_id=rid,
        )
        return rid
    except Exception as exc:  # noqa: BLE001 - the bus still carries the result
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""


def _registry(shell: Any) -> Any:
    from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
        get_or_create_registry,
    )

    return get_or_create_registry(shell)


def _same_workspace(shell: Any, store: prs.RecoveryStore) -> bool:
    current = str(getattr(shell, "current_workspace_dir", "") or "")
    try:
        return bool(current) and os.path.samefile(current, store.root)
    except OSError:
        return False


def inject_pending_recoveries(shell: Any) -> int:
    """Hand the outbox entries this workspace has not applied to the drain. Returns the count.

    An entry whose job this session is still running is skipped: that job's own
    result reaches the drain. An entry the ledger already records as applied is
    pruned (when the ledger is this store's workspace) and never re-applied.
    """
    try:
        store = store_for(shell)
        if store is None:
            return 0
        entries = store.iter_results()
        if not entries:
            return 0
        from adscan_internal.services.background_jobs.results_bus import JobResult  # noqa: PLC0415
        from adscan_internal.services.credential_ledger_state import open_ledger  # noqa: PLC0415

        with open_ledger(shell, write=False) as ledger:
            applied = {e["result_id"] for e in entries if ledger is not None and ledger.recovery_applied(e["result_id"])}
        same = _same_workspace(shell, store)
        injected: set[str] = getattr(shell, _INJECTED_ATTR, None) or set()
        registry = _registry(shell)
        count = 0
        for entry in entries:
            rid = str(entry["result_id"])
            if rid in applied:
                if same:
                    store.remove_result(rid)
                continue
            if rid in injected or registry.get_runtime(str(entry.get("job_id") or "")) is not None:
                continue
            detail = dict(entry.get("detail") or {})
            detail["outbox_id"] = rid
            registry.enqueue_notification(
                JobResult(
                    job_id=str(entry.get("job_id") or ""),
                    kind=str(entry.get("kind") or _KIND),
                    scope=str(entry.get("scope") or ""),
                    summary=str(entry.get("summary") or ""),
                    detail=detail,
                    terminal=False,
                )
            )
            injected.add(rid)
            count += 1
        setattr(shell, _INJECTED_ATTR, injected)
        if count:
            print_info_debug(f"password-recovery: handed {count} stored recovery result(s) to the drain")
        return count
    except Exception as exc:  # noqa: BLE001 - entries stay for the next drain
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def _users(detail: Mapping[str, Any]) -> set[str]:
    return {str(u).casefold() for u in (detail.get("users") or [detail.get("user")]) if u}


def _hash_file_accounts(hash_file: str) -> set[str]:
    out: set[str] = set()
    try:
        with open(hash_file, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                account, sep, _rest = raw.strip().partition(":")
                if sep and account.strip():
                    out.add(account.strip().casefold())
    except OSError:
        pass
    return out


def _jobs_of_result(store: prs.RecoveryStore, detail: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The open store jobs a terminal result covers: same domain, mode, account."""
    keys = {str(k) for k in detail.get("store_keys") or []}
    domain = str(detail.get("domain") or "").casefold()
    mode = str(detail.get("mode") or "")
    accounts = _hash_file_accounts(str(detail.get("hash_file") or "")) | _users(detail)
    out = []
    for job in store.iter_jobs():
        if job.get("state") not in prs.OPEN_STATES:
            continue
        if keys and job["key"] in keys:
            out.append(job)
            continue
        if (
            str(job.get("domain") or "").casefold() == domain
            and str(job.get("mode") or "") == mode
            and str(job.get("account") or "").casefold() in accounts
        ):
            out.append(job)
    return out


def _settle_job(store: prs.RecoveryStore, job: Mapping[str, Any], detail: Mapping[str, Any]) -> None:
    key = job["key"]
    recovered = _users(detail) if detail.get("status") == "cracked" else set()
    if str(job.get("account") or "").casefold() in recovered:
        store.update_job(key, state=prs.STATE_RECOVERED, recovered_at=prs._now(), last_error="")
        return
    # A pass the cracker itself failed (the worker's failsafe result, or every
    # tier ended in an error). A pass the scan took the device from is not an
    # error: it reads ``stopped`` and stays resumable below.
    if detail.get("status") == "failed" or (detail.get("engine_failed") and not detail.get("stopped")):
        errors = int(job.get("errors") or 0) + 1
        if errors >= _MAX_ENGINE_ERRORS:
            store.update_job(key, state=prs.STATE_STOPPED, stop_reason="cracker_error", errors=errors,
                             last_error="the password-recovery run ended in an error twice")
        else:
            store.update_job(key, state=prs.STATE_QUEUED, errors=errors,
                             last_error="the password-recovery run ended in an error")
        return
    if str(detail.get("candidates") or "") == "complete":
        store.update_job(key, state=prs.STATE_EXHAUSTED, last_error="")
        return
    if store.stop_requested(key):
        store.update_job(key, state=prs.STATE_STOPPED, stop_reason="stopped_by_person")
        return
    # Cut short by the session's end, a time budget or the scan needing the
    # device: resumable from what the ledger recorded, never "exhausted".
    store.update_job(key, state=prs.STATE_QUEUED, last_cut_short_at=prs._now())


def settle_store_from_results(shell: Any, results: Iterable[Any]) -> None:
    """Settle the store's jobs from the drained terminal crack results. Never raises."""
    try:
        store = store_for(shell)
        if store is None:
            return
        for result in results or ():
            if getattr(result, "kind", "") != _KIND:
                continue
            detail = getattr(result, "detail", None) or {}
            if detail.get("status") not in _TERMINAL_STATUSES:
                continue
            for job in _jobs_of_result(store, detail):
                _settle_job(store, job, detail)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _mark_applied(shell: Any, results: Iterable[Any]) -> None:
    ids = [
        str((getattr(r, "detail", None) or {}).get("outbox_id") or "")
        for r in results or ()
        if getattr(r, "kind", "") == _KIND
    ]
    ids = [i for i in ids if i]
    if not ids:
        return
    from adscan_internal.services.credential_ledger_state import open_ledger  # noqa: PLC0415

    with open_ledger(shell, write=True) as ledger:
        if ledger is None:
            return
        for rid in ids:
            ledger.mark_recovery_applied(rid)
    store = store_for(shell)
    if store is not None and _same_workspace(shell, store):
        for rid in ids:
            store.remove_result(rid)


def after_results_applied(shell: Any, results: Iterable[Any]) -> None:
    """After the drain applied ``results``: settle the jobs, record the applied entries."""
    items = list(results or ())
    settle_store_from_results(shell, items)
    try:
        _mark_applied(shell, items)
    except Exception as exc:  # noqa: BLE001 - an unmarked entry is applied again, harmlessly
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    _restamp_figures(shell, items)


def _restamp_figures(shell: Any, items: list[Any]) -> None:
    """Re-stamp the password recovery figures of the domains these results touched.

    After the jobs settled, so an account whose recovery ended leaves the
    "recovery in progress" figure. The figures are derived and written by their
    own module (``password_recovery_figures_state``); nothing here writes them.
    """
    domains = sorted(
        {
            str((getattr(item, "detail", None) or {}).get("domain") or "")
            for item in items
            if str((getattr(item, "detail", None) or {}).get("domain") or "")
        }
    )
    if not domains:
        return
    from adscan_internal.services.password_recovery_figures_state import (  # noqa: PLC0415
        stamp_password_recovery_figures,
    )

    stamp_password_recovery_figures(shell, domains)


__all__ = [
    "after_results_applied",
    "inject_pending_recoveries",
    "persist_recovery",
    "settle_store_from_results",
]
