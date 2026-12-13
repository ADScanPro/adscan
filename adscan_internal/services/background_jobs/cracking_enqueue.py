"""Policy-gated seam: enqueue a cracking job for a freshly-captured hash.

Called right after a poisoning capture is persisted, or from the audit crack
effort selector for a Kerberoast / AS-REP capture. Resolves the concrete hashcat
``mode`` (5500/5600 NetNTLM, 13100/18200 and their AES variants for roast). For
NetNTLM it classifies the captured principal (machine vs user) and the resulting
crack policy, then either launches a :class:`CrackingJobRuntime` (user hashes —
wordlist-crackable), surfaces a rainbow-pending notification (machine NTLMv1 —
needs an offline rainbow rig, no wordlist job), or does nothing (machine NTLMv2 —
not recoverable). Roast hashes are always user/service accounts, so they always
get a wordlist job. Idempotent by ``(kind="cracking", scope=<user>.m<mode>)`` and
best-effort: any failure is swallowed + telemetered, never raised.
"""
from __future__ import annotations

import os
import threading
from typing import Any, Optional

from adscan_core import telemetry
from adscan_core.paths import get_adscan_home
from adscan_internal.services.background_jobs.cracking_job import CrackingJobRuntime
from adscan_internal.services.cracking.kerberos_hash_shapes import (
    ASREP_AES_MODES,
    current_hashcat_mode,
    recut_asrep_aes_hashfile,
)
from adscan_internal.services.background_jobs.registry import get_or_create_registry
from adscan_internal.services.background_jobs.results_bus import (
    JobResult,
    make_registry_result_sink,
)
from adscan_internal.services.captured_credential_policy import (
    classify_principal,
    crack_policy,
)
from adscan_internal.services.cracking_benchmark import (
    get_or_run_benchmark,
    load_cached_achieved_rates,
    make_achieved_rate_provider,
)
from adscan_internal.services.cracking_wordlist_policy import (
    EFFORT_LEVELS,
    resolve_effort,
    wordlist_tiers_for_workspace,
)
from adscan_internal.services.audit_wordlist_fetch import (
    ensure_audit_wordlist_before_crack,
)
from adscan_internal.services.wordlist_service import (
    record_cracking_coverage_for_domain,
)
from adscan_core.rich_output import print_exception, print_warning

_KIND = "cracking"

#: Hash families whose "account" is a directory principal with a password epoch,
#: so an unchanged earlier-recovered password can be reused instead of re-cracked
#: (spec 5.3 rule 1). NetNTLM captures are modelled by the poisoning routes and
#: are out of this reuse path.
_REUSE_FAMILIES: frozenset[str] = frozenset({"kerberoast", "asreproast", "timeroast", "nt"})


def _count_hashes(hash_file: Optional[str]) -> Optional[int]:
    """Non-empty line count of ``hash_file``, or ``None`` when unreadable.

    ``None`` rather than ``1``: for a salted mode the count multiplies the
    keyspace, so guessing one would quietly promise a fifty-account roast in
    one account's time. ``None`` makes the estimate provisional instead.
    """
    if not hash_file:
        return None
    try:
        with open(hash_file, "r", encoding="utf-8", errors="ignore") as handle:
            count = sum(1 for line in handle if line.strip())
    except OSError:
        return None
    return count or None

# Fixed NetNTLM modes. Everything else ADscan cracks in the background is a roast
# hash (Kerberoast / AS-REP, RC4 + AES etypes) — always a user/service account,
# so the machine-vs-user crack policy does not apply to it.
_NETNTLM_MODES = {"5500", "5600"}


def _resolve_mode_and_version(
    mode: Optional[str], ntlm_version: Optional[str]
) -> "tuple[Optional[str], str]":
    """Resolve ``(hashcat_mode, ntlm_version)`` from either input.

    An explicit ``mode`` (any hashcat mode) wins; when only the legacy
    ``ntlm_version`` is given, the NetNTLM mode is derived from it so existing
    callers keep working. Returns ``(None, version)`` when neither yields a
    usable mode.
    """
    version = str(ntlm_version or "").strip().lower()
    if mode is not None and str(mode).strip():
        # A retired AS-REP AES mode (hashcat pre-auth) runs as the real one.
        mode_str = current_hashcat_mode(str(mode))
        if not version:
            if mode_str == "5500":
                version = "v1"
            elif mode_str == "5600":
                version = "v2"
        return mode_str, version
    if version in {"v1", "ntlmv1", "netntlmv1"}:
        return "5500", "v1"
    if version in {"v2", "ntlmv2", "netntlmv2"}:
        return "5600", "v2"
    return None, version


def enqueue_cracking_job(
    shell: Any, *, domain: str, user: str, hash_file: str,
    mode: Optional[str] = None, ntlm_version: Optional[str] = None,
    effort: Optional[str] = None, capture_origin: Optional[str] = None,
) -> Optional[str]:
    """Classify + (for crackable hashes) auto-crack in the background. Best-effort.

    ``mode`` is the concrete hashcat mode (5500/5600 NetNTLM, 13100/18200 and
    their AES variants for roast). ``ntlm_version`` is the legacy NetNTLM-only
    input, still accepted: when ``mode`` is omitted it is derived from the
    version, so existing NetNTLM callers work unchanged. At least one of the two
    must resolve to a mode.

    ``effort`` is an ADDITIVE opt-in: when given, the job walks the
    rule-aware EffortTier ladder from ``resolve_effort()`` (base wordlist x
    rules, benchmark-capped); when omitted (the default, and every existing
    caller before this change), the job walks the legacy per-workspace-type
    wordlist list — byte-for-byte unchanged.

    ``capture_origin`` names where the hash came from
    (``credential_harvest_record.CAPTURE_*``). A NetNTLM launcher always passes
    it (a poisoning capture, a share bait), because the mode cannot tell those
    apart and the job's result must reach the matching attack step. A roast or
    NT crack may omit it: the mode implies it.

    Returns:
        The active job id when a wordlist crack job is running (either just
        launched or already active for this scope); ``None`` for
        ``rainbow_only`` (a notification is enqueued instead) and
        ``no_crack``, and on any internal failure.
    """
    try:
        mode_str, version = _resolve_mode_and_version(mode, ntlm_version)
        if not mode_str:
            return None
        if mode_str in ASREP_AES_MODES:
            # The background job hands the file straight to the cracker, so an
            # AES AS-REP line saved before 15.0.1 is re-cut here first.
            recut_asrep_aes_hashfile(hash_file)

        scope = f"{user}.m{mode_str}"
        registry = get_or_create_registry(shell)
        existing = registry.find_active(_KIND, scope)
        if existing is not None:
            return existing.id

        # Rule 1 (spec 5.3): an unchanged password an earlier assessment
        # recovered is REUSED, not cracked again. Only on the foreground thread
        # (the reuse authenticates through add_credential) and only for a
        # directory-account hash family. A verified reuse marks the step and
        # ends here with no crack job; a rejected one invalidated the stale
        # password and falls through to cracking.
        from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
            crack_family,
        )

        if (
            threading.current_thread() is threading.main_thread()
            and crack_family(mode_str) in _REUSE_FAMILIES
        ):
            from adscan_internal.services.cracking import password_reuse as _reuse  # noqa: PLC0415

            reuse_outcome = _reuse.try_reuse(
                shell, domain=domain, user=user, mode=mode_str,
                capture_origin=str(capture_origin or ""),
            )
            if reuse_outcome.applies and reuse_outcome.verified:
                return None

        # The machine-vs-user crack policy applies ONLY to NetNTLM. Roast hashes
        # are always user/service accounts (a machine account is never
        # Kerberoastable / AS-REP-roastable), so they always get a wordlist job.
        if mode_str in _NETNTLM_MODES:
            account = classify_principal(user, getattr(shell, "domains_data", None), domain)
            policy = crack_policy(account, version)
            if policy == "no_crack":
                # A machine NTLMv2 is neither wordlist- nor rainbow-recoverable
                # (relay-only). Surface it so it still enters the scan-end
                # harvest review as "not crackable (machine)" — never a job.
                _mark_uncrackable_machine(
                    registry, domain, user, version, hash_file, capture_origin
                )
                return None
            if policy == "rainbow_only":
                _mark_rainbow_pending(
                    registry, domain, user, version, hash_file, capture_origin
                )
                return None

        # The machine-level password recovery service owns this workspace's
        # cracks: record the per-account jobs and start no thread here. The
        # service runs them and writes recoveries to the outbox the drain applies.
        from adscan_internal.services.password_recovery import routing as recovery_routing  # noqa: PLC0415

        if recovery_routing.service_owner_declared():
            keys = recovery_routing.record_jobs_for_hash_file(
                shell, domain=domain, hash_file=hash_file, mode=mode_str,
                effort=str(effort or ""), capture_origin=str(capture_origin or ""),
            )
            return f"{recovery_routing.SERVICE_JOB_PREFIX}{keys[0]}" if keys else None

        wordlists_dir = _wordlists_dir(shell)
        # A crack is about to run for this domain, so the deliverable must be
        # able to say how strong it was. Absent corpora are a data gap, and an
        # empty recovered-credentials section must never be read as proof that
        # every password held. On Windows the audit corpus is fetched once
        # first when this runs on the foreground thread (a job thread never
        # prints, prompts or downloads: the seam no-ops there).
        ensure_audit_wordlist_before_crack(shell, wordlists_dir)
        record_cracking_coverage_for_domain(shell, domain, wordlists_dir=wordlists_dir)
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            shell_wordlist_profile,
        )

        workspace_type = shell_wordlist_profile(shell)
        # The tiers run the domain's targeted list first when it exists; build
        # it (with the locale packs the domain calls for) when it is missing
        # or stale, so an unattended crack gets it too. No-op for the lab
        # wordlist profile.
        from adscan_internal.services.password_locale_selection import (  # noqa: PLC0415
            ensure_targeted_crack_wordlist,
        )

        ensure_targeted_crack_wordlist(shell, domain)
        runtime_kwargs: dict[str, Any] = {}
        max_effort = ""
        if effort:
            effort_tiers = _resolve_effort_tiers(
                shell, effort, workspace_type=workspace_type, domain=domain,
                wordlists_dir=wordlists_dir, mode=mode_str, hash_file=hash_file,
                credit_probe_recoveries=not _is_document_origin(capture_origin),
            )
            if effort_tiers:
                runtime_kwargs["effort_tiers"] = effort_tiers
                max_effort = _highest_effort_level(effort_tiers)
        if "effort_tiers" not in runtime_kwargs:
            runtime_kwargs["wordlist_tiers"] = wordlist_tiers_for_workspace(
                workspace_type, domain, wordlists_dir
            )
        if not max_effort and str(effort or "").strip().lower() in EFFORT_LEVELS:
            max_effort = str(effort).strip().lower()
        _declare_wide_candidates_untried(
            shell, domain=domain, mode=mode_str, wordlists_dir=wordlists_dir,
            runtime_kwargs=runtime_kwargs,
        )

        _drop_tiers_already_covered(
            shell, domain=domain, hash_file=hash_file, mode=mode_str,
            effort=max_effort, runtime_kwargs=runtime_kwargs,
        )
        _point_tiers_at_owing_accounts(
            shell, domain=domain, hash_file=hash_file, mode=mode_str,
            effort=max_effort, runtime_kwargs=runtime_kwargs,
        )
        _resume_cut_short_tiers(
            shell, domain=domain, hash_file=hash_file, mode=mode_str,
            effort=max_effort, runtime_kwargs=runtime_kwargs,
        )

        job = registry.create(kind=_KIND, scope=scope)
        sink = make_registry_result_sink(registry)
        runtime = CrackingJobRuntime(
            shell, domain=domain, user=user, mode=mode_str, ntlm_version=version,
            hash_file=hash_file, background=True, max_effort=max_effort,
            sink=sink, job_id=job.id, capture_origin=str(capture_origin or ""),
            **runtime_kwargs,
        )
        if not runtime.start():
            registry.mark(job.id, state="failed")
            return None
        registry.attach_runtime(job.id, runtime)
        # The same crack, recorded per account in the workspace's job store, so
        # what it leaves untried survives this session and can be resumed.
        recovery_routing.record_jobs_for_hash_file(
            shell, domain=domain, hash_file=hash_file, mode=mode_str,
            effort=max_effort, capture_origin=str(capture_origin or ""),
        )
        return job.id
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _drop_tiers_already_covered(
    shell: Any, *, domain: str, hash_file: str, mode: str, effort: str,
    runtime_kwargs: dict[str, Any],
) -> None:
    """Leave out the ladder tiers every account of the file already ran in full.

    Decided here, on the foreground thread, through the credential testing
    ledger (``credential_ledger_state.covered_tier_indexes``): a tier stays
    unless every account in the hash file has a completed run of that exact
    pass at its current password. The reuse pass and the per-account context
    pass are not ladder tiers and always run, so an unchanged password an
    earlier scan recovered is verified first. Best-effort: on any failure the
    ladder runs whole.
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            covered_tier_indexes,
        )

        if runtime_kwargs.get("effort_tiers"):
            tiers = list(runtime_kwargs["effort_tiers"])
            pairs = [(t.base_path, t.rule_path) for t in tiers]
            covered = covered_tier_indexes(
                shell, domain, hash_file=hash_file, mode=mode, tiers=pairs, effort=effort
            )
            if covered:
                runtime_kwargs["effort_tiers"] = [t for i, t in enumerate(tiers) if i not in covered]
        elif runtime_kwargs.get("wordlist_tiers"):
            tiers = list(runtime_kwargs["wordlist_tiers"])
            covered = covered_tier_indexes(
                shell, domain, hash_file=hash_file, mode=mode,
                tiers=[(w, None) for w in tiers], effort=effort,
            )
            if covered:
                runtime_kwargs["wordlist_tiers"] = [w for i, w in enumerate(tiers) if i not in covered]
    except Exception as exc:  # noqa: BLE001 - the ladder runs whole
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _tier_pairs(runtime_kwargs: dict[str, Any]) -> list[tuple[str, Optional[str]]]:
    """The ``(wordlist, rules)`` of each tier the job will walk, in order."""
    if runtime_kwargs.get("effort_tiers"):
        return [(t.base_path, t.rule_path) for t in runtime_kwargs["effort_tiers"]]
    return [(w, None) for w in runtime_kwargs.get("wordlist_tiers") or ()]


def _point_tiers_at_owing_accounts(
    shell: Any, *, domain: str, hash_file: str, mode: str, effort: str,
    runtime_kwargs: dict[str, Any],
) -> None:
    """Give each kept tier a file holding only the accounts that still owe it.

    :func:`_drop_tiers_already_covered` leaves a tier out only when EVERY account
    of the file finished it. A tier kept for some accounts would otherwise run
    against all of them and be recorded as this job's run for each, replacing
    the record of the scan that really finished it (its provenance in the
    report). ``runtime_kwargs["tier_hash_files"]`` is aligned with the tiers;
    ``None`` runs the job's file. A tier no account owes is dropped.
    Best-effort: on any failure every tier runs the job's file.
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            accounts_owing_each_pass,
        )
        from adscan_core import credential_ledger as cl  # noqa: PLC0415

        pairs = _tier_pairs(runtime_kwargs)
        if not pairs:
            return
        owing = accounts_owing_each_pass(
            shell, domain, hash_file=hash_file, mode=mode, tiers=pairs, effort=effort
        )
        if len(owing) != len(pairs):
            return
        with open(hash_file, "r", encoding="utf-8", errors="replace") as handle:
            lines = [line.rstrip("\n") for line in handle if line.strip()]
        line_accounts = [cl.account_key(line.split(":", 1)[0]) for line in lines]
        keep: list[int] = []
        files: list[Optional[str]] = []
        for index, owed in enumerate(owing):
            if owed is None:
                keep.append(index)
                files.append(None)
                continue
            subset = [line for line, akey in zip(lines, line_accounts) if akey in owed]
            if not subset:
                continue
            keep.append(index)
            if len(subset) == len(lines):
                files.append(None)
                continue
            files.append(_write_pass_hash_file(hash_file, index, subset))
        if len(keep) != len(pairs):
            if runtime_kwargs.get("effort_tiers"):
                tiers = list(runtime_kwargs["effort_tiers"])
                runtime_kwargs["effort_tiers"] = [tiers[i] for i in keep]
            else:
                tiers = list(runtime_kwargs.get("wordlist_tiers") or ())
                runtime_kwargs["wordlist_tiers"] = [tiers[i] for i in keep]
        if any(files):
            runtime_kwargs["tier_hash_files"] = files
    except Exception as exc:  # noqa: BLE001 - every tier runs the job's file
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        runtime_kwargs.pop("tier_hash_files", None)


def _write_pass_hash_file(hash_file: str, index: int, lines: list[str]) -> Optional[str]:
    """Write ``lines`` beside ``hash_file`` for one pass; ``None`` when it cannot."""
    import hashlib  # noqa: PLC0415

    digest = hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()[:12]
    root, ext = os.path.splitext(hash_file)
    path = f"{root}.pass{index}_{digest}{ext}"
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        return None
    return path


def _resume_cut_short_tiers(
    shell: Any, *, domain: str, hash_file: str, mode: str, effort: str,
    runtime_kwargs: dict[str, Any],
) -> None:
    """Start each tier where an earlier, cut-short run of the same pass stopped.

    The credential testing ledger keeps, per account, how far a pass that a
    time budget or a stop cut short had walked its wordlist. A tier resumes
    from the lowest position among the accounts of this file (and from the
    beginning when one of them has none), so nothing is skipped for any hash.
    Decided here, on the foreground thread. Only the rule-aware ladder carries
    a resume position; hashcat applies it (``--skip``), John starts over.
    Best-effort: on any failure every tier starts from its first word.
    """
    try:
        tiers = list(runtime_kwargs.get("effort_tiers") or [])
        if not tiers:
            return
        from dataclasses import replace  # noqa: PLC0415

        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            resume_points_for_hash_file,
        )

        # Each tier resumes from the lowest position among the accounts IT
        # runs against (its own file when it carries one).
        files = list(runtime_kwargs.get("tier_hash_files") or ())
        points: dict[int, int] = {}
        for index, tier in enumerate(tiers):
            own = (files[index] if index < len(files) else None) or hash_file
            reached = resume_points_for_hash_file(
                shell, domain, hash_file=own, mode=mode,
                tiers=[(tier.base_path, tier.rule_path)], effort=effort,
            ).get(0)
            if reached:
                points[index] = reached
        if not points:
            return
        runtime_kwargs["effort_tiers"] = [
            replace(tier, skip_words=points[index]) if points.get(index) else tier
            for index, tier in enumerate(tiers)
        ]
    except Exception as exc:  # noqa: BLE001 - every tier starts from its first word
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _declare_wide_candidates_untried(
    shell: Any, *, domain: str, mode: str, wordlists_dir: str,
    runtime_kwargs: dict[str, Any],
) -> None:
    """Declare up front the wide-character candidates this job cannot try.

    On a hashcat release that drops 3- and 4-byte UTF-8 candidates (7.1.x) the
    job covers them with John after each pass. Where John cannot (no format for
    the hash family, no CPU cracking, no binary) those candidates go untried, and
    the job, running on a worker thread, cannot record that itself. The answer is
    known before it starts, so it is recorded here, on the enqueueing thread.
    Best-effort: never raises.
    """
    try:
        from adscan_internal.services.cracking.hashcat_wide_char import (  # noqa: PLC0415
            wide_character_untried_cause,
            wide_untried_operator_line,
        )

        run_command = getattr(shell, "run_command", None)
        if run_command is None:
            return
        tiers = runtime_kwargs.get("effort_tiers")
        if tiers:
            wordlists = [getattr(t, "base_path", "") for t in tiers]
        else:
            wordlists = list(runtime_kwargs.get("wordlist_tiers") or [])
        cause = wide_character_untried_cause(mode, wordlists, run_command)
        if not cause:
            return
        record_cracking_coverage_for_domain(
            shell, domain, wordlists_dir=wordlists_dir, wide_character_untried=True
        )
        if threading.current_thread() is threading.main_thread():
            print_warning(wide_untried_operator_line(cause))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _is_document_origin(capture_origin: Optional[str]) -> bool:
    """Whether the hashes are protected documents rather than accounts."""
    from adscan_internal.services.credential_harvest_record import (  # noqa: PLC0415
        CAPTURE_SHARE_DOCUMENT,
    )

    return str(capture_origin or "").strip().lower() == CAPTURE_SHARE_DOCUMENT


def _resolve_effort_tiers(
    shell: Any, effort: str, *, workspace_type: str, domain: str,
    wordlists_dir: str, mode: Optional[str] = None,
    hash_file: Optional[str] = None, credit_probe_recoveries: bool = True,
) -> Optional[list]:
    """Resolve the effort ladder via the benchmark-aware SSOT. Best-effort —
    a benchmark/resolve failure returns None so the caller falls back to the
    legacy bare wordlist_tiers_for_workspace path, never breaking
    capture->crack.

    ``mode`` is the mode this job will crack, so the rung is planned against
    the rate that mode achieves. ``hash_file`` supplies the hash COUNT, which
    multiplies the keyspace for every salted mode this lane handles (NetNTLM
    and both roast families are all salted), so without it a job cracking
    fifty roasted accounts plans as though it were cracking one."""
    try:
        benchmark = get_or_run_benchmark(shell)
        return resolve_effort(
            effort, workspace_type=workspace_type, domain=domain,
            wordlists_dir=wordlists_dir, benchmark=benchmark,
            cap_reference_mode=mode, hash_count=_count_hashes(hash_file),
            achieved=load_cached_achieved_rates(),
            # A probe's recoveries are credited to the domain's accounts; a
            # document file holds no account, so its probe credits nothing.
            rate_provider=make_achieved_rate_provider(
                shell, hash_file=hash_file,
                domain=domain if credit_probe_recoveries else None, lane_mode=mode,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _highest_effort_level(effort_tiers: list) -> str:
    """Highest EFFORT_LEVEL name present in a resolved tier ladder.

    ``resolve_effort`` prepends a ``"custom"`` tier and climbs from the
    requested level up to ``"thorough"``, so the highest generic tier walked is
    what the harvest record stamps as ``max_effort`` (the escalation gate).
    Returns ``""`` when no tier carries a recognised effort-level name (e.g. a
    custom-only ladder), so the caller falls back to the requested effort.
    """
    levels = [
        str(getattr(t, "name", "") or "").strip().lower()
        for t in (effort_tiers or [])
    ]
    present = [lvl for lvl in levels if lvl in EFFORT_LEVELS]
    if not present:
        return ""
    return max(present, key=EFFORT_LEVELS.index)


def _mark_uncrackable_machine(
    registry, domain, user, ntlm_version, hash_file, capture_origin=None
) -> None:
    """A machine NTLMv2: no job (not recoverable) — surface it for the review."""
    try:
        registry.enqueue_notification(
            JobResult(
                job_id="", kind=_KIND, scope=f"{user}.m5600",
                summary=(
                    f"Machine NetNTLMv2 captured for {user} — not crackable "
                    "(machine account, relay-only)."
                ),
                detail={
                    "status": "uncrackable_machine", "user": user, "domain": domain,
                    "hash_file": hash_file, "version": ntlm_version,
                    "mode": "5600", "capture_origin": str(capture_origin or ""),
                },
            )
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _mark_rainbow_pending(
    registry, domain, user, ntlm_version, hash_file, capture_origin=None
) -> None:
    """A machine NTLMv1: no wordlist job — surface it for the operator's rainbow rig."""
    try:
        registry.enqueue_notification(
            JobResult(
                job_id="", kind=_KIND, scope=f"{user}.m5500",
                summary=(
                    f"Machine NetNTLMv1 captured for {user} — rainbow-table crack "
                    "needed (offline, your own rig); hash in the workspace."
                ),
                detail={
                    "status": "rainbow_pending", "user": user, "domain": domain,
                    "hash_file": hash_file, "version": ntlm_version,
                    "mode": "5500", "capture_origin": str(capture_origin or ""),
                },
            )
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _wordlists_dir(shell: Any) -> str:  # noqa: ARG001 — kept for parity with call-site shape
    """Resolve the bundled wordlists dir the same way ``cli/cracking.py`` does."""
    return str(get_adscan_home() / "wordlists")
