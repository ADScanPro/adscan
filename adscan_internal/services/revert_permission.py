"""Engine side of ``reverted_when_permitted``: verify the cleanup account, gate the write.

The decision table and every client-facing sentence live in
:mod:`adscan_core.scan_policy.revert_permission`; this module gathers the inputs
from the run and applies the answer:

* :func:`revert_permission_context` tells policy resolution whether a cleanup
  account is supplied at all (``resolve_policy(revert_permission=...)``).
* :func:`refresh_policy_revert_permission` re-resolves the active policy when
  the account changes during a session (loaded for the run, set or cleared by
  the operator), so the gates follow it.
* :func:`verify_cleanup_account` establishes, READ-ONLY, whether the account is
  an administrator of a given domain, from the collected membership snapshot
  (the membership SSOT). Nothing is written to test it.
* :func:`cleanup_write_permitted` / :func:`rights_permitted` answer a write
  seam from the RESOLVED policy, whose reversibility-dependent defaults were
  fixed before the attack phase (founder decision, 2026-11-23): nothing is
  re-verified at run time, and an explicit choice always wins.

Each verdict is persisted under ``domains_data[<domain>]["revert_permission"]``
so the report, which renders in a later process, states what the run
established.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.reporting.attack_path_execution_events import (
    NOT_EXECUTED_REVERT_NOT_PERMITTED,
)
from adscan_core.rich_output import print_exception, print_info, print_info_debug
from adscan_core.scan_policy.model import ENV_MANUAL_CLEANUP
from adscan_core.scan_policy.resolve import (
    RevertPermissionContext,
    re_resolve_with_revert_permission,
)
from adscan_core.scan_policy.revert_permission import (
    REASON_LACKS_RIGHT,
    REASON_NO_CLEANUP_ACCOUNT,
    STATE_NOT_PERMITTED,
    STATE_UNDETERMINABLE,
    RevertPermissionVerdict,
    decide_revert_permission,
    verdict_line,
)
from adscan_internal.rich_output import mark_sensitive

#: ``domains_data[<domain>]`` key holding the persisted verdict.
DOMAIN_VERDICT_KEY = "revert_permission"
#: Shell attribute: verdicts established this session, keyed by domain.
_SHELL_CACHE_ATTR = "_revert_permission_verdicts"
#: Shell attribute: declined writes, for the disclosure.
_SHELL_REFUSALS_ATTR = "_revert_permission_refusals"
#: Edge note written on a step declined for want of a verified cleanup account
#: (worded for the run view by ``attack_path_execution_events.DECLINED_REASONS``).
NOT_EXECUTED_REASON = NOT_EXECUTED_REVERT_NOT_PERMITTED


def revert_permission_context(shell: Any = None) -> RevertPermissionContext:
    """What the run knows before its attack phase about undoing changes.

    Whether a cleanup account is supplied and, with a ``shell`` whose
    cleanup-account checklist already ran (``cleanup_capability``, once the
    directory is collected), the directory revert rights it was verified to
    hold in every in-scope domain. Policy defaults are computed from this, once;
    no step re-verifies at run time.
    """
    try:
        from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
            cleanup_account_supplied,
        )

        supplied = bool(cleanup_account_supplied())
    except Exception as exc:  # noqa: BLE001 - an unreadable store is "no account"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return RevertPermissionContext(cleanup_account_supplied=False)
    verified: frozenset[str] = frozenset()
    checked = False
    unconfirmed: tuple[tuple[str, tuple[str, ...]], ...] = ()
    if supplied and shell is not None:
        try:
            from adscan_core.reporting.reversal_capability import (  # noqa: PLC0415
                directory_rights_checked,
                merge_reversal_capability,
                unconfirmed_directory_targets,
                verified_directory_rights,
            )

            block = merge_reversal_capability(getattr(shell, "domains_data", None))
            verified = verified_directory_rights(block)
            checked = directory_rights_checked(block)
            unconfirmed = tuple(unconfirmed_directory_targets(block).items())
        except Exception as exc:  # noqa: BLE001 - nothing verified is the safe answer
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            verified, checked, unconfirmed = frozenset(), False, ()
    return RevertPermissionContext(
        cleanup_account_supplied=supplied,
        verified_rights=verified,
        rights_checked=checked,
        unconfirmed_rights=unconfirmed,
    )


def refresh_policy_revert_permission(shell: Any) -> None:
    """Re-resolve the active policy against what is now known. Never raises.

    Called when the cleanup account changes (loaded for the run, set or cleared
    by the operator) and once its checklist has run after collection, BEFORE
    the attack phase: the reversibility-dependent defaults are recomputed there
    and nowhere else.
    """
    policy = getattr(shell, "scan_policy", None)
    try:
        from adscan_core.scan_policy.resolve import ResolvedScanPolicy  # noqa: PLC0415

        if not isinstance(policy, ResolvedScanPolicy):
            return
        context = revert_permission_context(shell)
        if policy.revert_permission == context:
            return
        shell.scan_policy = re_resolve_with_revert_permission(
            policy, context, getattr(shell, "scan_policy_registry", None)
        )
        # Verdicts were established for the previous account; drop them.
        setattr(shell, _SHELL_CACHE_ATTR, {})
        # The policy object was replaced: the engagement scope's cached verdicts
        # were computed under the previous one.
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            invalidate_scope_verdicts,
        )

        invalidate_scope_verdicts(shell)
    except Exception as exc:  # noqa: BLE001 - the previous resolution stays in force
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def directory_rights(rights: Iterable[str]) -> list[str]:
    """``rights`` narrowed to the DIRECTORY ones (domain / forest scope).

    A CA right (revoking a certificate) is answered by the CA itself at the
    issuance seam (``adcs.reversal_capability``), never by a directory group, so
    it never reaches the per-domain verdict.
    """
    from adscan_core.scan_policy.revert_rights import SCOPE_CA, revert_right  # noqa: PLC0415

    out = []
    for token in rights:
        right = revert_right(token)
        if right is not None and right.scope == SCOPE_CA:
            continue
        out.append(str(token))
    return sorted(set(out))


def verify_cleanup_account(
    shell: Any, *, domain: str, rights: Iterable[str]
) -> RevertPermissionVerdict:
    """Whether the cleanup account holds ``rights`` in ``domain``. Read-only, cached."""
    wanted = tuple(sorted({str(r) for r in rights}))
    key = (str(domain or "").strip().lower(), wanted)
    cache = getattr(shell, _SHELL_CACHE_ATTR, None)
    if not isinstance(cache, dict):
        cache = {}
        try:
            setattr(shell, _SHELL_CACHE_ATTR, cache)
        except Exception:  # noqa: BLE001 - a read-only shell just recomputes
            pass
    if key in cache:
        return cache[key]
    principal, home = "", ""
    available, found, roles = False, False, frozenset()
    shared: bool | None = None
    try:
        from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
            cleanup_account_identity,
        )
        from adscan_internal.services.revert_right_probes import (  # noqa: PLC0415
            ProbeAccount,
            directory_facts,
        )

        identity = cleanup_account_identity(domain)
        if identity is not None:
            principal, home = identity
            # Roles from the account's SIDs as its home domain's DC computes them
            # (or the collected snapshot), across domains of the forest: one
            # derivation with the pre-scan checklist.
            facts = directory_facts(shell, ProbeAccount(principal, home), domain)
            available, found, roles = facts.directory_data, facts.found, facts.roles
            shared = facts.same_forest
    except Exception as exc:  # noqa: BLE001 - an unreadable input counts as not undoable
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        available, found, roles = False, False, frozenset()
    verdict = decide_revert_permission(
        domain=domain,
        rights=wanted,
        principal=principal,
        principal_domain=home,
        membership_available=available,
        principal_found=found,
        roles=roles,
        same_forest=shared,
    )
    cache[key] = verdict
    _persist_verdict(shell, verdict)
    print_info_debug(
        "revert-permission "
        f"domain={mark_sensitive(domain, 'domain')} state={verdict.state} "
        f"reason={verdict.reason} roles={list(verdict.roles)}"
    )
    return verdict


def _persist_verdict(shell: Any, verdict: RevertPermissionVerdict) -> None:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict) or not verdict.domain:
        return
    for key, bucket in domains_data.items():
        if isinstance(key, str) and key.strip().lower() == verdict.domain and isinstance(bucket, dict):
            bucket[DOMAIN_VERDICT_KEY] = verdict.to_dict()
            return


def persisted_verdicts(domains_data: Any) -> list[RevertPermissionVerdict]:
    """The verdicts a run recorded, in domain order (the report reads these)."""
    out: list[RevertPermissionVerdict] = []
    if not isinstance(domains_data, dict):
        return out
    for domain in sorted(k for k in domains_data if isinstance(k, str)):
        bucket = domains_data.get(domain)
        raw = bucket.get(DOMAIN_VERDICT_KEY) if isinstance(bucket, dict) else None
        if isinstance(raw, dict):
            out.append(RevertPermissionVerdict.from_mapping(raw))
    return out


def _ledger_changes(shell: Any) -> list[dict[str, Any]]:
    """The change ledger's entries for this run, or ``[]`` when it cannot be read."""
    try:
        from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

        ledger = active_ledger(shell)
        changes = ledger.get_changes() if ledger is not None else []
        return [c for c in changes if isinstance(c, dict)]
    except Exception as exc:  # noqa: BLE001 - an unreadable ledger leaves the claim unmade
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _directory_revert_kinds() -> set[str]:
    """Change kinds only a cleanup account can undo that live in the directory.

    The ``CLEANUP_ACCOUNT_REVERT_RIGHTS`` kinds whose revert right is a directory
    write (so the cleanup account's directory role is what undoes them). A
    certificate revocation, for example, is a CA right, not a directory one, so
    it is excluded from this set.
    """
    from adscan_internal.services.safeguard_profile import (  # noqa: PLC0415
        CLEANUP_ACCOUNT_REVERT_RIGHTS,
    )

    return {
        kind
        for kind, token in CLEANUP_ACCOUNT_REVERT_RIGHTS.items()
        if directory_rights([token])
    }


def reconcile_verdict_counts(
    verdicts: Iterable[RevertPermissionVerdict],
    changes: Iterable[Mapping[str, Any]] | None,
) -> list[RevertPermissionVerdict]:
    """Recompute each verdict's change counts from a change-ledger snapshot.

    The SSOT for "how many changes of the kinds only a cleanup account can undo
    did the run make in this domain, and how many are reverted-and-confirmed".
    Both the scan-time disclosure (:func:`verdicts_for_report`) and the report
    renderer consume this so the client sentence ("they ran there and made N
    changes, of which M are confirmed reverted") always reads the FINAL ledger,
    never a counter captured before the route-end / run-end / final revert pass
    confirmed the reverts.

    ``changes`` is the FINAL change ledger (every entry carries ``kind``,
    ``domain`` and ``revert_status``). ``None`` leaves the counts untouched (the
    caller could not read a ledger), so a verdict keeps whatever it carried.
    """
    import dataclasses  # noqa: PLC0415

    if changes is None:
        return list(verdicts)

    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
        STATUS_REVERTED_CONFIRMED,
    )

    change_list = [c for c in changes if isinstance(c, Mapping)]
    directory_kinds = _directory_revert_kinds()
    out: list[RevertPermissionVerdict] = []
    for verdict in verdicts:
        target = str(verdict.domain or "").strip().lower()
        mine = [
            c
            for c in change_list
            if str(c.get("kind") or "") in directory_kinds
            and str(c.get("domain") or "").strip().lower() == target
        ]
        reverted = sum(
            1
            for c in mine
            if str(c.get("revert_status") or "") == STATUS_REVERTED_CONFIRMED
        )
        out.append(
            dataclasses.replace(
                verdict, changes_made=len(mine), changes_reverted=reverted
            )
        )
    return out


def verdicts_for_report(shell: Any) -> list[RevertPermissionVerdict]:
    """The verdicts a report may state: in-scope domains, with what actually ran.

    Two rules, both about not claiming what did not happen:

    * A domain outside the engagement scope is never presented as assessed, so
      its verdict is dropped (the scope SSOT decides, as for every attack step).
    * Whether the steps that need the cleanup account ran there comes from the
      change ledger (a step that writes registers a change before it returns),
      never from the permission alone. A permitted account whose steps were
      never reached reads as allowed, with no change made.

    Without a readable ledger the counts stay ``None`` and the sentence claims
    nothing beyond the permission.
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        domain_in_engagement_scope,
    )

    verdicts = [
        v
        for v in persisted_verdicts(getattr(shell, "domains_data", None))
        if domain_in_engagement_scope(shell, v.domain)
    ]
    from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

    ledger = active_ledger(shell)
    changes = _ledger_changes(shell) if ledger is not None else None
    return reconcile_verdict_counts(verdicts, changes)


def reconcile_report_coverage_verdicts(
    entries: Iterable[Any],
    changes: Iterable[Mapping[str, Any]] | None,
) -> None:
    """Re-derive each entry's persisted revert verdict counts from the FINAL ledger.

    The scan-time disclosure stamps ``scan_policy_coverage.revert_permission.
    verdicts`` with the change counts known WHEN it ran, which is during attack-
    path execution, before the route-end / run-end / final revert pass confirms
    the reverts. The persisted counter therefore undercounts reverts, and the
    report would otherwise print "made N changes, of which 0 are confirmed
    reverted" next to a section-14 ledger showing every change reverted.

    Both report tiers call this at render time over the report's domain entries,
    passing the FINAL change ledger (the same ``environment_changes`` block the
    section-14 cleanup record reads), so the cleanup sentence and the ledger
    agree. In place; best-effort (a malformed block is left untouched). A
    ``None`` ledger (unreadable) leaves the persisted counts as they are.
    """
    if changes is None:
        return
    from adscan_core.scan_policy.coverage import (  # noqa: PLC0415
        SCAN_POLICY_COVERAGE_KEY,
    )

    for entry in entries or ():
        if not isinstance(entry, Mapping):
            continue
        block = entry.get(SCAN_POLICY_COVERAGE_KEY)
        if not isinstance(block, dict):
            continue
        revert_permission = block.get("revert_permission")
        if not isinstance(revert_permission, dict):
            continue
        raw_verdicts = revert_permission.get("verdicts")
        if not isinstance(raw_verdicts, list):
            continue
        verdicts = [
            RevertPermissionVerdict.from_mapping(v)
            for v in raw_verdicts
            if isinstance(v, Mapping)
        ]
        revert_permission["verdicts"] = [
            v.to_dict() for v in reconcile_verdict_counts(verdicts, changes)
        ]


def restamp_persisted_revert_verdicts(shell: Any) -> None:
    """Re-derive the persisted revert verdict counts from the now-final ledger.

    The scan-policy disclosure is stamped during attack-path execution, before
    the route-end / run-end / final revert pass confirms the reverts, so the
    persisted ``scan_policy_coverage.revert_permission.verdicts`` undercount the
    reverts ("made N changes, of which 0 are confirmed reverted"). Call this at
    scan end, AFTER the final revert pass, so ``technical_report.json`` carries
    the true counts and every consumer that ingests it (the web platform's scan-
    policy block) reads the section-14 ledger truth. The report renderers also
    reconcile at render time, so an already-scanned workspace self-heals on a
    re-render; this closes the loop for the persisted artifact. Verdict counts
    only, so nothing else in the block can regress. Best-effort; never raises.
    """
    try:
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            _load_technical_report,
            _save_technical_report,
        )
        from adscan_core.scan_policy.coverage import (  # noqa: PLC0415
            SCAN_POLICY_COVERAGE_KEY,
        )
        from adscan_internal.services.ledger_guard import (  # noqa: PLC0415
            active_ledger,
        )

        if not getattr(shell, "current_workspace_dir", None):
            return
        ledger = active_ledger(shell)
        changes = _ledger_changes(shell) if ledger is not None else None
        if changes is None:
            return
        report = _load_technical_report(shell)
        domains = report.get("domains")
        if not isinstance(domains, dict):
            return
        dirty = False
        for entry in domains.values():
            if not isinstance(entry, dict):
                continue
            block = entry.get(SCAN_POLICY_COVERAGE_KEY)
            if not isinstance(block, dict):
                continue
            revert_permission = block.get("revert_permission")
            if not isinstance(revert_permission, dict):
                continue
            raw_verdicts = revert_permission.get("verdicts")
            if not isinstance(raw_verdicts, list) or not raw_verdicts:
                continue
            verdicts = [
                RevertPermissionVerdict.from_mapping(v)
                for v in raw_verdicts
                if isinstance(v, Mapping)
            ]
            reconciled = [
                v.to_dict() for v in reconcile_verdict_counts(verdicts, changes)
            ]
            if reconciled != raw_verdicts:
                revert_permission["verdicts"] = reconciled
                dirty = True
        if dirty:
            _save_technical_report(shell, report)
    except Exception as exc:  # noqa: BLE001 - a disclosure refresh never breaks the run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def in_scope_run_domains(shell: Any, domains: Iterable[str]) -> list[str]:
    """``domains`` narrowed to those inside the engagement scope."""
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        domain_in_engagement_scope,
    )

    return [d for d in domains if domain_in_engagement_scope(shell, d)]


def record_domain_verdicts(shell: Any, domains: Iterable[str]) -> None:
    """Record the cleanup-account verdict for every in-scope domain, read-only.

    The per-write gate only establishes a verdict when a gated write is reached,
    so a run that never reaches one could not state whether the account it was
    given may undo such a change. This asks the SAME question
    (:func:`verify_cleanup_account`, the same decision function) once per domain,
    for every right a cleanup account can hold, as soon as the membership snapshot
    exists. It runs only when a cleanup account is supplied, writes nothing to the
    directory, and keeps a verdict a later write already established. A verdict
    that could not be determined (no membership data yet) is retried on the next
    call and never cached, so a later gated write re-evaluates it. Never raises.
    """
    try:
        if not revert_permission_context(shell).cleanup_account_supplied:
            return
        from adscan_internal.services.safeguard_profile import (  # noqa: PLC0415
            CLEANUP_ACCOUNT_REVERT_RIGHTS,
        )

        rights = directory_rights(CLEANUP_ACCOUNT_REVERT_RIGHTS.values())
        existing = {v.domain: v for v in persisted_verdicts(getattr(shell, "domains_data", None))}
        for domain in domains:
            name = str(domain or "").strip().lower()
            if not name:
                continue
            prior = existing.get(name)
            if prior is not None and prior.state != STATE_UNDETERMINABLE:
                continue
            verdict = verify_cleanup_account(shell, domain=name, rights=rights)
            if verdict.state == STATE_UNDETERMINABLE:
                cache = getattr(shell, _SHELL_CACHE_ATTR, None)
                if isinstance(cache, dict):
                    cache.pop((name, tuple(rights)), None)
    except Exception as exc:  # noqa: BLE001 - a disclosure helper never breaks the run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def policy_accepts_manual_cleanup(shell: Any) -> bool | None:
    """True / False for an active policy, ``None`` when no policy is in force."""
    from adscan_core.scan_policy import gate  # noqa: PLC0415

    policy = gate.active_policy(shell)
    if policy is None:
        return None
    permits = getattr(policy, "permits_change_class", None)
    if not callable(permits):
        return False
    return bool(permits(ENV_MANUAL_CLEANUP))


def cleanup_write_permitted(
    shell: Any,
    *,
    domain: str,
    kinds: Iterable[str],
    surface: str,
    target: str = "",
    check_id: str = "",
) -> bool:
    """Whether a write whose undo needs an account the assessment may not hold proceeds.

    Keyed by change kinds (``safeguard_profile.CLEANUP_ACCOUNT_REVERT_RIGHTS``);
    the answer is :func:`rights_permitted`'s, a definition-time one. Never raises.
    """
    try:
        from adscan_internal.services.safeguard_profile import (  # noqa: PLC0415
            CLEANUP_ACCOUNT_REVERT_RIGHTS,
        )

        wanted = [CLEANUP_ACCOUNT_REVERT_RIGHTS[k] for k in kinds if k in CLEANUP_ACCOUNT_REVERT_RIGHTS]
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        wanted = ["undeterminable"]
    return rights_permitted(
        shell, domain=domain, rights=wanted, surface=surface, target=target, check_id=check_id
    )


def rights_permitted(
    shell: Any,
    *,
    domain: str,
    rights: Iterable[str],
    surface: str,
    target: str = "",
    check_id: str = "",
) -> bool:
    """Whether a write whose undo needs ``rights`` proceeds. Definition-time only.

    Founder decision (2026-11-23): reversibility decides DEFAULTS when the
    policy is resolved, never at run time. So this re-verifies nothing: it reads
    the resolved policy (:meth:`ResolvedScanPolicy.revert_permitted`), whose
    answer was fixed before the attack phase from the cleanup account's
    verified rights. It proceeds without a policy, under one that lists
    unrevertable changes for manual cleanup, when the user turned ``check_id``
    on themselves (the change is then listed for manual cleanup if nobody can
    undo it), or when every directory right was verified before the attack
    phase. A CA right is answered at the issuance seam, not here. A refusal is
    recorded for the disclosure. Never raises: an error declines.
    """
    try:
        rights = directory_rights(rights)
        if not rights:
            return True
        from adscan_core.scan_policy import gate  # noqa: PLC0415

        policy = gate.active_policy(shell)
        decide = getattr(policy, "revert_permitted", None)
        if policy is None or not callable(decide):
            return True
        if decide(rights, check_id=check_id):
            return True
        context = getattr(policy, "revert_permission", None)
        supplied = bool(getattr(context, "cleanup_account_supplied", False))
        verdict = RevertPermissionVerdict(
            domain=str(domain or "").lower(),
            state=STATE_NOT_PERMITTED,
            reason=REASON_LACKS_RIGHT if supplied else REASON_NO_CLEANUP_ACCOUNT,
            rights=tuple(rights),
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        verdict = RevertPermissionVerdict(
            domain=str(domain or "").lower(), state="undeterminable", reason="error"
        )
    _record_refusal(shell, verdict, surface=surface, target=target)
    return False


def _record_refusal(
    shell: Any, verdict: RevertPermissionVerdict, *, surface: str, target: str
) -> None:
    refusals = getattr(shell, _SHELL_REFUSALS_ATTR, None)
    if not isinstance(refusals, list):
        refusals = []
        try:
            setattr(shell, _SHELL_REFUSALS_ATTR, refusals)
        except Exception:  # noqa: BLE001
            pass
    first_for_domain = not any(r.get("domain") == verdict.domain for r in refusals)
    refusals.append({"domain": verdict.domain, "surface": surface, "target": target, "reason": verdict.reason})
    if first_for_domain or verdict.reason == REASON_NO_CLEANUP_ACCOUNT:
        print_info(mark_sensitive(verdict_line(verdict), "detail"))


def revert_permission_refusals(shell: Any) -> list[dict[str, Any]]:
    """Writes declined this session for want of a verified cleanup account."""
    refusals = getattr(shell, _SHELL_REFUSALS_ATTR, None)
    return list(refusals) if isinstance(refusals, list) else []


__all__ = [
    "DOMAIN_VERDICT_KEY",
    "NOT_EXECUTED_REASON",
    "cleanup_write_permitted",
    "directory_rights",
    "rights_permitted",
    "policy_accepts_manual_cleanup",
    "persisted_verdicts",
    "reconcile_report_coverage_verdicts",
    "reconcile_verdict_counts",
    "restamp_persisted_revert_verdicts",
    "record_domain_verdicts",
    "in_scope_run_domains",
    "refresh_policy_revert_permission",
    "revert_permission_context",
    "revert_permission_refusals",
    "verdicts_for_report",
    "verify_cleanup_account",
]
