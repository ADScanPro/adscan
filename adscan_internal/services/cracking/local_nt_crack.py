"""Local wordlist attack on recovered NT hashes, dispatched at ONE seam.

An NT hash replicated out of the directory used to get exactly one treatment:
a lookup against a public breach-password corpus. That lookup answers "is this
exact password already public?", not "is this password weak?", and the operator
can decline it outright (a regulated engagement, an air-gapped appliance,
``ADSCAN_OFFLINE``). When they did, the hash was never attacked at all, even
though the audit corpus and both cracking backends were sitting on the host.

This module closes that: it hands the hashes a local wordlist attack, which is
the stronger method and the one the deliverable's methodology note advertises.

**Two lanes, one record.** The ladder is split by what fits the time the scan
can stand still:

* **The stages that fit run BLOCKING, in the scan flow.** Their result is in the
  caller's hands when the call returns, which is what lets a recovered password
  be chained into the next route and what the panel after a replication reports.
  The sibling method at this seam (the breach-corpus lookup) is synchronous for
  the same reason.
* **The stage that does not fit runs ONCE, in the background job.** It goes
  through the one launcher (``cracking_enqueue.enqueue_cracking_job``), the same
  lane Kerberoast and AS-REP use. An unattended scan waits for it at the end, up
  to the policy's ``background_crack_wait`` minutes, applies its result before
  the scan-end activation, the route re-materialization and the report
  (``scan_seam.settle_and_apply_background_cracks``), and under the ``continue``
  mode hands it to the platform, which issues a new report version. At the
  ``fast`` level nothing is handed over: that ladder is the cheap one and stays
  whole in the scan flow.

"Does not fit" is decided before the time is spent, in three steps, each a
backstop for the one before: the planner's own figure for the stage (benchmark
or probe rate against keyspace times rules) is compared with what is left of the
budget BEFORE the stage starts; a stage that starts anyway is stopped at its
first status tick when the cracker's own projection overruns the budget; and a
stage the cap still cuts is handed over from where it stopped.

This replaces a design in which the whole ladder blocked. That design was right
when it was written, because ``adscan ci`` had no drain between the end of the
scan and the report, so a background result could miss the render. It stopped
being right when the scan end learned to wait for the jobs and apply them, and
it had a cost that grew with the directory: the last stage never fitted its
budget, so it was cut at the cap, and it was started over from its first
candidate every time the same hash came back (a replication returns the hash in
a batch, and each certificate step that authenticates as the account returns it
again). Measured on 2026-11-30: three minutes per repeat, eight repeats in one
scan, every one of them over the same candidates.

Four rules keep that from coming back:

* **Coverage is read per HASH, never per set.** The credential testing ledger
  is keyed by account and password; this lane now asks it the same way
  (``credential_ledger_state.nt_pass_progress``), so what a batch tested counts
  when one of its hashes arrives alone, and the reverse.
* **A hash never spends the blocking budget twice in one scan.** A stage this
  scan already ran for a hash, cut short or not, is not started again for it.
  A hash that returns with nothing left to run costs no work and no seconds.
* **A batch is one job.** A cracker tests EVERY loaded hash in one pass over the
  keyspace, so the cost is keyspace x 1, not keyspace x hashes. A hash already
  inside a job never starts another; a hash that arrives later gets a job of its
  own for what it still lacks.
* **A cut stage resumes.** The ledger keeps, per hash, how far a cut-short pass
  had walked its wordlist (hashcat's own resume position, from its status
  stream). When there is new budget (a higher effort, the background job, the
  continuation on the platform, a later scan of the workspace) the pass goes on
  from there. John reports no position, so a stage it ran starts from the
  beginning: declared, not hidden.

**The figures are one derivation whichever lane produced them.** The record of
what each hash went through lives in :mod:`nt_recovery_lane`; the domain's
coverage block is recomputed from it after every blocking run AND after every
job result (:func:`record_local_nt_crack_outcome`), and the job's recoveries are
folded into the persisted password-hygiene block at that same seam. So "six of
eleven recovered, then one more by the long stage" and "seven of eleven
recovered in one go" leave the same block. While the job is running the class
is ``running``; a stage that never reached its end is ``truncated``. Neither is
ever reported as a completed test.

Three properties make it safe to call from the credential path:

* **It is time-bounded, and says so.** The scan-flow half has its own
  wall-clock budget (:data:`NT_BLOCKING_BUDGET_SECONDS`), which each cracker
  also receives as its own graceful stop. A stage that budget cuts is a bounded
  computation and is declared as one until the job that takes it over finishes.
* **It declares its own coverage class.** A local attack is recorded apart from
  the breach-lookup class in :mod:`adscan_core.reporting.cracking_coverage`, so
  the weaker method can never be reported as the stronger one, and an attack that
  stopped at its budget (or could not run at all) is declared as the boundary it
  is rather than rendering as full strength.
* **It is offline-safe.** Nothing here reaches the network. The corpus is
  whatever the runtime already carries: an absent one means the tier is skipped
  and the gap is declared, never downloaded.

The OS split is the PAL's (``cracking_gpu`` = hashcat, ``cracking_cpu`` = John),
and the mode/format pair comes from the neutral registry
(:class:`~adscan_internal.services.cracking.hash_kind.HashKind.NT`), so neither
the hashcat mode nor the John format is written down here. The crack itself goes
through the shared cracker-agnostic ladder walker
(:func:`~adscan_internal.services.cracking.engine_selection.run_effort_ladder`),
so this lane introduces no second way to invoke a cracker.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

from adscan_core import telemetry
from adscan_core.reporting.cracking_coverage import (
    LOCAL_ATTACK_COMPLETED,
    LOCAL_ATTACK_TRUNCATED,
    LOCAL_ATTACK_UNAVAILABLE,
)
from adscan_core.rich_output import (
    print_exception,
    print_info,
    print_info_debug,
    print_warning,
)
from adscan_internal.services.cracking.hash_kind import HashKind, hashcat_mode_for

#: Hard opt-out, mirroring ``ADSCAN_NO_POISONING``. The one knob an operator
#: actually needs: local cracking costs no packets and leaves no client-side
#: trace, but it does spend this host's CPU/GPU, which a shared or low-powered
#: assessing box may not have to spare.
OPT_OUT_ENV = "ADSCAN_NO_LOCAL_CRACKING"

#: The hashcat mode / John format for an NT hash both come from the neutral
#: registry, never a literal here, so a Windows CPU fallback can never be left
#: behind by a mode added on the hashcat side alone.
NT_HASHCAT_MODE = hashcat_mode_for(HashKind.NT)

#: Where the ``<username>:<hash>`` crack input is materialised inside the
#: workspace, so the operator can find and re-run it by hand.
_HASHFILE_SUBDIR = "cracking"

#: A 32-hex NT hash, the only thing this path accepts.
_NT_HASH_RE = re.compile(r"\A[0-9a-f]{32}\Z")

#: The NT hash of an empty password. Present on every account whose password is
#: blank and on many disabled ones; no wordlist contains the empty string, so
#: attacking it only burns keyspace. The blank-password condition is detected
#: and reported elsewhere, by its own check.
_EMPTY_PASSWORD_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

#: Session attribute carrying the operator's one-time answer for this session.
_CONSENT_ATTR = "_local_nt_crack_consent"

#: Hard wall-clock stop, per effort tier, for the BLOCKING NT lane. Enforced by
#: the ladder walker and handed to the cracker as its own graceful time limit.
#:
#: Far tighter than the background tier budgets (5 / 300 / 3600 s), and that gap
#: is the point. An hour is a defensible budget for a job nobody waits on; it is
#: not a budget for a scan that is standing still. The operator here is blocked
#: mid-run, immediately after replication, so the ceiling is how long a blocked
#: scan can keep reading as progressing, which with live progress and an ETA on
#: screen is minutes. The floor is set by the default tier: ``balanced`` is what a
#: non-interactive run resolves to with no prompt, so it has to fit inside what an
#: unattended run can absorb without looking wedged.
#:
#: MEASURED, not guessed, and the measurement is why these are a backstop rather
#: than a constraint that normally bites. On the calibration-class GPU the NT
#: kernel benchmarks at ~42,700 MH/s against ~567 MH/s for Kerberoast, the
#: slowest mode ADscan measures, a factor of ~75. Against the ~94M-entry audit
#: base the REAL cost of the whole rule ladder is therefore: bare wordlist under
#: a hundredth of a second, ``best64`` ~0.2 s, ``OneRule-10k`` ~22 s, and the
#: full ``OneRule`` top rung ~106 s. Every rung the ladder can select finishes
#: inside ``thorough``'s budget on that hardware, with room to spare.
#:
#: That gap used to be absorbed as pessimism, because the NT kernel was not
#: benchmarked and the planner fell back to the slowest mode's rate. It is now
#: measured (mode 1000 is in ``BENCHMARK_MODES``) and this lane is planned
#: against it (``cap_reference_mode``), so the rung and the estimate the operator
#: is shown are both computed at the speed the hardware actually runs.
#:
#: These budgets still deliberately do NOT cap the rule rung. Capping it against
#: them collapsed ``thorough`` onto ``balanced``'s rung, so the operator would
#: wait for a tier that bought nothing. Each tier keeps the rung the shared
#: planner resolves for it; the budget exists for the case the measurement is
#: beaten in the other direction (a far slower host, thermal throttling, a cache
#: whose NT pair was never measured and so falls back to the slow reference),
#: where the run stops and the boundary is DECLARED rather than reported as a
#: complete test. With a real NT rate in hand the budget is now the only brake,
#: which is why the menu keeps naming it.
NT_BLOCKING_BUDGET_SECONDS: dict[str, float] = {
    "fast": 60.0,
    "balanced": 180.0,
    "thorough": 600.0,
}

#: The largest TOTAL wall clock this lane will ever hold the scan for, including
#: an extension the operator asked for explicitly.
#:
#: Read :data:`NT_BLOCKING_BUDGET_SECONDS` first: the budgets above exist because
#: the operator is BLOCKED mid-scan, and the ceiling there is "how long a blocked
#: scan can keep reading as progressing", which with live progress and an ETA on
#: screen is minutes. An extension does not change that fact. What it changes is
#: who decided: the operator is looking at the cracker's own projection for the
#: stage and at what is left of the budget, so the consent is informed in a way
#: the default budget's cannot be, and a stage that needs three more minutes to
#: finish is worth those three minutes to most operators.
#:
#: So the ceiling is deliberately a MULTIPLE of the widest default and not an
#: open door: 15 minutes is 1.5x ``thorough``, which covers every stage the
#: planner can pick on measured hardware with room to spare, and is still inside
#: "minutes". Anything a stage needs BEYOND it is not a budget question, it is
#: the wrong lane: the background hand-off runs uncapped off the scan flow, which
#: is exactly what an hours-long stage wants. A projection over this ceiling
#: therefore does not get offered "let it finish" at all.
NT_BLOCKING_EXTENSION_CEILING_SECONDS: float = 900.0

#: Headroom added to a granted extension, so the stage is not stopped one tick
#: short of finishing by the very estimate used to size the grant. Sized from the
#: measured first-tick error of that estimate (+21% on the shortest stage
#: measured on 2026-10-09), rounded up: an extension that lands just under what
#: the stage needed would spend the operator's time and still truncate, which is
#: the one outcome this whole path exists to avoid.
_EXTENSION_MARGIN_FRACTION = 0.25

#: The tier a blocking run settles on when nothing else resolves one. Mirrors the
#: effort selector's own non-interactive answer, so the prompted and unprompted
#: paths cannot drift.
_DEFAULT_BLOCKING_EFFORT = "balanced"


@dataclass(frozen=True)
class LocalNtCrackDispatch:
    """What the local attack did with a batch of NT hashes.

    Attributes:
        attacked: How many distinct hashes were handed to the attack.
        unavailable: How many hashes could NOT be attacked because this host
            has no cracking engine. A declared data gap, never a verdict about
            the client's passwords.
        recovered: ``hash_lower -> plaintext`` for every password the attack
            resolved. Keyed by HASH, not by account, because the seam that calls
            this resolves hashes to plaintexts and has to merge these with the
            breach lookup's results under one key.
        recovered_accounts: The ``sAMAccountName`` of each resolved account, in
            dispatch order. Names only, never a secret.
        truncated: Whether the attack reached its time budget and stopped short
            of the candidate set. Part of the keyspace is then unproven, so the
            caller declares the boundary rather than reading an empty
            ``recovered`` as a verdict about the passwords.
        bounded_by: WHICH boundary stopped the attack short, from the
            ``crack_engine.BOUNDED_BY_*`` vocabulary, or ``""`` when nothing
            did. Only meaningful alongside ``truncated``, and it never softens
            it: an operator who was shown the live estimate and chose to
            accept a bounded run, to skip a stage, or to move the work to a
            background job still has a bounded result, and the deliverable
            still says so. The token is what lets a boundary the operator
            CHOSE be described as the choice it was rather than as a silent
            cut-off.
        declined_stage: The stage the operator chose not to run, when they
            declined one. Carried so a surface can name what was skipped
            instead of implying the stage that DID run was the whole plan.
        ran: Whether the attack actually executed. ``False`` covers the operator
            opt-out, a declined consent, an absent engine and a write failure:
            all of them mean nothing was tested, and none of them may be
            reported as a completed test.
        hash_file: The materialised crack input, for the operator.
        entries: The ``(username, hash)`` pairs actually dispatched.
    """

    attacked: int = 0
    unavailable: int = 0
    recovered: dict[str, str] = field(default_factory=dict)
    recovered_accounts: tuple[str, ...] = field(default=())
    truncated: bool = False
    bounded_by: str = ""
    declined_stage: str = ""
    ran: bool = False
    hash_file: str = ""
    entries: tuple[tuple[str, str], ...] = field(default=())

    @property
    def completed(self) -> bool:
        """Whether the attack ran to the END of its candidate set.

        The full-strength condition, and the only one that may be reported as a
        completed test of these passwords.
        """
        return self.ran and self.attacked > 0 and not self.truncated


def _env_flag_set(name: str) -> bool:
    """True when environment variable ``name`` is set to a truthy value."""
    return str(os.environ.get(name, "")).strip().lower() in {"1", "true", "yes"}


def local_cracking_available() -> bool:
    """Whether this host can run a local wordlist attack at all.

    The OS split is the PAL's, not this module's: hashcat (``cracking_gpu``) is
    the engine on Linux and the fast path on Windows; John (``cracking_cpu``) is
    the pure-CPU fallback a hardened Windows host degrades to, where hashcat has
    no compute runtime to bind. On Linux, John is deliberately NOT consulted:
    the ``no_device`` degrade there stays honest and hashcat-only, exactly as
    the interactive path does it.

    Best-effort: an unresolvable capability answers ``False``, so a probe
    failure degrades to an honest "could not attack locally" rather than
    launching a job with no engine behind it.
    """
    try:
        from adscan_core.pal import tools as pal_tools  # noqa: PLC0415
        from adscan_core.pal.platform import is_windows  # noqa: PLC0415

        if pal_tools.capability_available("cracking_gpu").available:
            return True
        if is_windows() and pal_tools.capability_available("cracking_cpu").available:
            return True
    except Exception as exc:  # noqa: BLE001 — capability probe is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return False


def _consent_for_session(shell: Any) -> bool:
    """Resolve the operator's answer for local cracking, ONCE per session.

    Mirrors the poisoning launch seam's shape (hard env opt-out, interactive
    consent, non-interactive auto-launch) with one deliberate difference: the
    answer is memoized on the session instead of being asked per batch. The
    poisoning consent fires once at a scan entry point; this seam is reached
    every time a batch of hashes is resolved, and a prompt there would
    interrupt the credential flow repeatedly to re-ask a question whose answer
    cannot change. Default is yes, because a local attack sends nothing to the
    client's network and leaves no trace on it; the cost is this host's own
    compute.
    """
    cached = getattr(shell, _CONSENT_ATTR, None)
    if isinstance(cached, bool):
        return cached

    consent = True
    try:
        from adscan_core.rich_output import confirm_ask, print_panel  # noqa: PLC0415
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if not is_non_interactive(shell):
            print_panel(
                "ADscan can attack the recovered NT hashes against its password "
                "corpus on THIS host, now, before the scan moves on.\n\n"
                "[dim]Nothing is sent to the target network and nothing is "
                "written to it: the attack is entirely local and offline. It "
                "runs under a time budget and reports its progress, so decline "
                "if this machine's GPU/CPU is needed for something else, or if "
                "you would rather the scan keep moving.[/dim]",
                title="Local password recovery",
            )
            consent = bool(
                _prompt_events.ask_as("local_nt_crack.consent_for_session", confirm_ask)(
                    "Attack the recovered hashes locally now?",
                    default=True,
                )
            )
    except Exception as exc:  # noqa: BLE001 — a consent failure must not block the flow
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        consent = True

    try:
        setattr(shell, _CONSENT_ATTR, consent)
    except Exception as exc:  # noqa: BLE001 — a read-only shell must not break the gate
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return consent


def normalize_nt_entries(
    hashes: Iterable[str],
    principals: Optional[Mapping[str, str]] = None,
) -> list[tuple[str, str]]:
    """Normalize raw hashes into de-duplicated ``(username, hash)`` pairs.

    Drops anything that is not a 32-hex NT hash, the empty-password hash, and
    machine accounts: a machine account's password is 120 random characters, so
    putting it in a wordlist attack burns keyspace on every tier for an outcome
    that cannot happen. At enterprise scale that is the difference between
    attacking the accounts that matter and attacking thousands that cannot
    break.

    Args:
        hashes: Candidate NT hashes, in any case, with duplicates allowed.
        principals: Optional ``hash_lower -> sAMAccountName`` attribution. A
            hash with no known principal still gets attacked; its username
            field falls back to the hash itself, which keeps the crack input
            parseable and the recovery traceable.

    Returns:
        ``[(username, hash_lower), ...]``, de-duplicated by hash, order stable.
    """
    by_hash: Mapping[str, str] = {
        str(key or "").strip().lower(): str(value or "").strip()
        for key, value in (principals or {}).items()
    }
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    for raw in hashes or ():
        candidate = str(raw or "").strip().lower()
        if not _NT_HASH_RE.match(candidate):
            continue
        if candidate == _EMPTY_PASSWORD_NT_HASH:
            continue
        if candidate in seen:
            continue
        username = by_hash.get(candidate, "")
        if username.endswith("$"):
            continue
        seen.add(candidate)
        entries.append((username or candidate, candidate))
    return entries


def _hash_file_path(shell: Any, domain: str, entries: Sequence[tuple[str, str]]) -> str:
    """Resolve where to materialise the crack input for this batch.

    Keyed by a digest of the hash set, so re-resolving the same batch reuses
    one file instead of littering the workspace, and the ``(kind, scope)``
    idempotency guard upstream sees a stable identity.
    """
    from adscan_core.pal.paths import scratch_dir  # noqa: PLC0415

    digest = hashlib.sha256(
        "\n".join(sorted(hash_value for _, hash_value in entries)).encode("utf-8")
    ).hexdigest()[:12]
    safe_domain = re.sub(r"[^A-Za-z0-9._-]", "_", str(domain or "domain")) or "domain"
    filename = f"nt_hashes_{safe_domain}_{digest}.txt"
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    base = (
        os.path.join(workspace_dir, _HASHFILE_SUBDIR)
        if workspace_dir
        else str(scratch_dir())
    )
    return os.path.join(base, filename)


def dispatch_local_nt_crack(
    shell: Any,
    *,
    domain: str,
    hashes: Iterable[str],
    principals: Optional[Mapping[str, str]] = None,
    effort: Optional[str] = None,
) -> LocalNtCrackDispatch:
    """Attack recovered NT hashes locally, NOW, before the caller moves on.

    The ONE dispatcher behind both NT-hash seams in
    :mod:`adscan_internal.cli.cracking`, so the single-hash and batch paths can
    never diverge on whether (or how) a local attack runs.

    The stages that fit the blocking budget run before this returns (see the
    module docstring), so what they recover is in the caller's hands at once.
    A stage that does not fit is handed to the background job, once, and its
    result reaches the same figures through
    :func:`record_local_nt_crack_outcome`. A hash that already went through
    this lane in the session costs nothing the second time.

    Args:
        shell: The active session.
        domain: Domain the hashes were replicated from, for attribution and for
            the coverage declaration.
        hashes: Candidate NT hashes the stronger method should attack, normally
            the ones a breach-corpus lookup did NOT resolve.
        principals: Optional ``hash_lower -> sAMAccountName`` attribution, so a
            recovery is credited to the real account in the harvest review and
            the deliverable rather than to an opaque hash.
        effort: Optional effort level (``fast``/``balanced``/``thorough``). When
            omitted the operator is asked, with real per-tier time estimates for
            this hardware; a non-interactive run resolves to ``balanced`` with no
            prompt.

    Returns:
        A :class:`LocalNtCrackDispatch` carrying what the attack recovered and
        whether it reached the end of its candidate set. Never raises: a failure
        degrades to "not attacked locally", which is then declared as a gap, and
        never breaks the credential path that called it.
    """
    try:
        entries = normalize_nt_entries(hashes, principals)
        if not entries:
            return LocalNtCrackDispatch()

        if _env_flag_set(OPT_OUT_ENV):
            print_info_debug(
                f"local-nt-crack: skipped by {OPT_OUT_ENV} "
                f"({len(entries)} hash(es) left untested)"
            )
            # An operator opt-out is not an ADscan capability gap, so it is NOT
            # declared as "no engine available" to the client. The hashes keep
            # whatever class the lookup gave them.
            return LocalNtCrackDispatch(entries=tuple(entries))

        if not local_cracking_available():
            print_info_debug(
                "local-nt-crack: no cracking engine available on this host "
                f"({len(entries)} hash(es) untested)"
            )
            _record_coverage(
                shell,
                domain=domain,
                attacked=len(entries),
                recovered=0,
                status=LOCAL_ATTACK_UNAVAILABLE,
            )
            return LocalNtCrackDispatch(
                unavailable=len(entries), entries=tuple(entries)
            )

        if not _consent_for_session(shell):
            print_info_debug(
                f"local-nt-crack: declined by the operator for this session "
                f"({len(entries)} hash(es) left untested)"
            )
            return LocalNtCrackDispatch(entries=tuple(entries))

        from adscan_internal.services.cracking import nt_recovery_lane as lane  # noqa: PLC0415

        state = lane.lane_state(shell, domain)
        # A hash this session already resolved is answered at once: it is not
        # attacked again, and the caller still gets its password.
        known = {
            hash_value: state.recovered[hash_value]
            for _account, hash_value in entries
            if state.recovered.get(hash_value)
        }
        pending = [(account, h) for account, h in entries if h not in known]
        if not pending:
            print_info_debug(
                f"local-nt-crack: {len(entries)} hash(es) already recovered in this "
                "session; answered without running anything"
            )
            return LocalNtCrackDispatch(
                attacked=len(entries),
                recovered=dict(known),
                recovered_accounts=tuple(a for a, h in entries if h in known),
                entries=tuple(entries),
            )

        hash_file = _hash_file_path(shell, domain, pending)
        written = _write_hash_file(hash_file, pending)
        if written <= 0:
            return LocalNtCrackDispatch(entries=tuple(entries))

        level = _resolve_blocking_effort(shell, effort, hash_count=written)
        outcome, already_tested = _run_blocking_ladder(
            shell,
            domain=domain,
            hash_file=hash_file,
            entries=pending,
            effort=level,
        )
        run = _take_ladder_run(shell)
        if already_tested:
            # Every pass these unchanged hashes have was already run to
            # completion (an earlier route or scan). This is NOT a coverage gap:
            # the hashes WERE tested, so no UNAVAILABLE/TRUNCATED status is
            # recorded and the existing coverage stands. Nothing more to attack.
            return LocalNtCrackDispatch(
                attacked=len(entries),
                recovered=dict(known),
                recovered_accounts=tuple(a for a, h in entries if h in known),
                ran=False,
                hash_file=hash_file,
                entries=tuple(entries),
            )
        # The accounts a stage actually ran against (a hash with nothing left
        # to run in the scan flow was not attacked again).
        ran_entries = list(run.active) if run is not None else list(pending)
        recovered_by_hash, recovered_accounts = _attribute_recoveries(
            outcome.recovered, pending
        )
        if outcome.recovered:
            from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
                record_context_crack_attribution,
            )

            # Credit what a context tier recovered to the class of context it
            # came from (counts only reach the report).
            record_context_crack_attribution(
                shell,
                domain,
                tier_by_account=getattr(outcome, "recovered_tiers", None) or {},
                secrets=outcome.recovered,
            )
        boundary = str(getattr(outcome, "bounded_by", "") or "")
        declined = str(getattr(outcome, "declined_stage", "") or "")
        nothing_ran = bool(run is not None and run.nothing_to_run)
        if not nothing_ran:
            from adscan_internal.services.corpus_tier_attribution import (  # noqa: PLC0415
                record_kaonashi_tier_attribution,
            )

            # The Kaonashi tier's own count: whether it ran and what it recovered.
            record_kaonashi_tier_attribution(
                shell,
                domain,
                tier_by_account=getattr(outcome, "recovered_tiers", None) or {},
                ran_tiers=getattr(outcome, "tiers_ran", ()) or (),
            )
            from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
                record_crack_passes,
            )

            # Which client pass recovered each account and which passes ran, for the
            # hygiene block's by-pass breakdown (names and pass tokens only).
            record_crack_passes(
                shell,
                domain,
                tier_by_account=getattr(outcome, "recovered_tiers", None) or {},
                ran_tiers=getattr(outcome, "tiers_ran", ()) or (),
                secrets=outcome.recovered,
                sources_by_account=getattr(outcome, "recovered_sources", None) or {},
            )
            # Every account a stage ran against, with the tiers that ran against
            # its hash and whether the time budget ended the last one, for the
            # per-account credential testing coverage: an account only in a
            # cut-short batch reads "tested in part", never "held".
            from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
                record_crack_ladder_attempts,
                record_credential_testing_for_domain,
            )

            ran_methods = [str(m) for m in (getattr(outcome, "tiers_ran", ()) or ()) if str(m or "")]
            groups = group_accounts_by_stages_run(
                ran_entries, ran_methods, getattr(run, "tier_hashes", None) or []
            )
            for methods, accounts in groups:
                record_crack_ladder_attempts(
                    shell,
                    domain,
                    accounts=accounts,
                    hash_type="nt",
                    ran_methods=methods,
                    recovered_method_by_account=getattr(outcome, "recovered_tiers", None) or {},
                    # Only the walk's LAST stage can have been cut short.
                    stopped=bool(outcome.truncated)
                    and bool(methods)
                    and bool(ran_methods)
                    and methods[-1] == ran_methods[-1],
                    recovered_accounts=list(getattr(outcome, "recovered", None) or {}),
                )
            record_credential_testing_for_domain(shell, domain)
        from adscan_internal.services.cracking.crack_engine import (  # noqa: PLC0415
            BOUNDED_BY_HANDED_OFF,
        )

        if (
            not outcome.tier_name
            and not recovered_by_hash
            and not nothing_ran
            and boundary != BOUNDED_BY_HANDED_OFF
        ):
            # No tier was runnable at all: no backend resolved, no tier ladder, or
            # every tier's corpus missing from this runtime. The hashes were never
            # tested, and the one thing that must not happen is reporting that as
            # a test which found nothing, so it is declared as the ADscan-side gap
            # it is rather than promoted to completed.
            print_info_debug(
                "local-nt-crack: no crack tier could run on this host "
                f"({written} hash(es) untested)"
            )
            _record_coverage(
                shell,
                domain=domain,
                attacked=written,
                recovered=0,
                status=LOCAL_ATTACK_UNAVAILABLE,
            )
            return LocalNtCrackDispatch(
                unavailable=written, hash_file=hash_file, entries=tuple(entries)
            )
        # Fold this run into the lane's record: what it recovered, and which
        # hashes still have a stage that was not walked to the end.
        open_after = (
            set(run.open_after)
            if run is not None
            else ({h for _a, h in pending} if outcome.truncated else set())
        )
        lane.note_blocking_run(
            state, entries=pending, recovered=recovered_by_hash, open_hashes=open_after
        )
        handed = _settle_background_stage(
            shell,
            state,
            domain=domain,
            pending=pending,
            effort=level,
            boundary=boundary,
            run=run,
        )
        status = state.status() or (
            LOCAL_ATTACK_TRUNCATED if outcome.truncated else LOCAL_ATTACK_COMPLETED
        )
        print_info_debug(
            f"local-nt-crack: finished mode={NT_HASHCAT_MODE} effort={level} "
            f"hashes={written} ran_for={len(ran_entries) if not nothing_ran else 0} "
            f"recovered={len(recovered_by_hash)} "
            f"status={status} bounded_by={boundary or 'none'} "
            f"declined_stage={declined or 'none'} handed_to_background={handed} "
            f"domain={domain}"
        )
        lane.debug_snapshot(state, domain)
        wide_cause = str(getattr(outcome, "wide_candidates_untried", "") or "")
        if wide_cause:
            from adscan_internal.services.cracking.hashcat_wide_char import (  # noqa: PLC0415
                wide_untried_operator_line,
            )

            print_warning(wide_untried_operator_line(wide_cause))
        _declare_lane_coverage(
            shell, domain, state, wide_character_untried=bool(wide_cause) or None
        )
        _record_device_busy_gap(
            shell,
            domain=domain,
            attacked=written,
            recovered=len(recovered_by_hash),
            bounded_by=boundary,
        )
        if handed and not (run is not None and run.prompt_job_id):
            # (When the operator moved the stage themselves they were told then.)
            _announce_background_stage(
                recovered=len(recovered_by_hash),
                attempted=0 if nothing_ran else len(ran_entries),
                handed=handed,
            )
        merged_recovered = {**known, **recovered_by_hash}
        return LocalNtCrackDispatch(
            attacked=len(entries),
            recovered=merged_recovered,
            recovered_accounts=tuple(
                [a for a, h in entries if h in known] + list(recovered_accounts)
            ),
            # Part of the keyspace is unproven for these hashes whenever one of
            # them still has a stage that was not walked to the end, whichever
            # lane owns that stage now.
            truncated=any(h in state.open_hashes for _a, h in pending),
            bounded_by=boundary,
            declined_stage=declined,
            ran=not nothing_ran,
            hash_file=hash_file,
            entries=tuple(entries),
        )
    except Exception as exc:  # noqa: BLE001 — dispatch is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return LocalNtCrackDispatch()


def _wordlists_dir() -> str:
    """Resolve the managed wordlists dir, the same way every crack caller does."""
    from adscan_core.paths import get_adscan_home  # noqa: PLC0415

    return str(get_adscan_home() / "wordlists")


def _resolve_blocking_effort(
    shell: Any, effort: Optional[str], *, hash_count: int
) -> str:
    """Resolve the effort tier this blocking run should walk.

    An explicit ``effort`` wins. Otherwise the operator is asked through the ONE
    effort selector, which is what routes this lane onto the same rule-aware,
    benchmark-capped ladder the audit crack path walks instead of the legacy flat
    wordlist list. The selector resolves to ``balanced`` with no prompt in a
    non-interactive run, which matters here because this seam is reached from
    inside the replication flow and from ``adscan ci``.

    The selector is told the lane's own budgets, so the per-tier estimates it
    shows are for the rungs this lane will actually run, and so every tier is
    presented as running NOW rather than as a background hand-off.

    Best-effort: an unusable selector falls back to the default tier rather than
    leaving the hashes untested.
    """
    explicit = str(effort or "").strip().lower()
    if explicit:
        return explicit
    try:
        from adscan_internal.cli.cracking import (  # noqa: PLC0415
            choose_cracking_effort,
        )

        selection = choose_cracking_effort(
            shell,
            # The hashes to test. Not "recovered": the selector prints this as
            # the subject of the test, and a count of recovered hashes reads as
            # a count of recovered passwords.
            hash_type=f"{hash_count:,} NT hash"
            + ("es" if hash_count != 1 else ""),
            mode=NT_HASHCAT_MODE,
            wordlists_dir=_wordlists_dir(),
            domain=str(getattr(shell, "domain", "") or ""),
            inline_budgets=NT_BLOCKING_BUDGET_SECONDS,
            cap_reference_mode=NT_HASHCAT_MODE,
            # NT is the one UNSALTED mode in the set, so the count does not
            # multiply the keyspace here. It is still passed, because the
            # estimate's honesty flag depends on knowing the count rather than
            # assuming one, and because this is the lane whose docstring claims
            # thousands of accounts cost very nearly what one costs: that claim
            # is true of NT precisely because it is unsalted, and the keyspace
            # math is now the thing that encodes it.
            hash_count=hash_count,
        )
        resolved = str(getattr(selection, "effort", "") or "").strip().lower()
        return resolved or _DEFAULT_BLOCKING_EFFORT
    except Exception as exc:  # noqa: BLE001 — a selector failure must not skip the attack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return _DEFAULT_BLOCKING_EFFORT


def _run_blocking_ladder(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    entries: Sequence[tuple[str, str]],
    effort: str,
) -> "tuple[Any, bool]":
    """Walk the effort ladder inline, under the lane's budget, with a live surface.

    Every piece of this is the shared machinery: the tier ladder comes from
    ``resolve_effort`` (capped against this lane's budgets so the rungs it picks
    fit), the backend from ``select_crack_engine`` (which is where the
    hashcat-on-Linux / John-on-Windows split lives), and the walk itself from
    ``run_effort_ladder`` (which owns the per-tier budget allocation and the
    truncation verdict). Nothing about invoking a cracker is written down here.

    Returns the walker's ``CrackResult`` and whether every ladder tier was
    already covered by the ledger (nothing ran). Never raises.
    """
    from adscan_internal.services.cracking.crack_engine import CrackResult  # noqa: PLC0415
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        run_effort_ladder,
        select_crack_engine,
    )

    empty = CrackResult(recovered={}, engine="", ruleset=None, tier_name="")
    run_command = getattr(shell, "run_command", None)
    if run_command is None:
        return empty, False
    engine = select_crack_engine(shell, run_command)
    if engine is None:
        # local_cracking_available() already cleared the PAL capability, so this
        # is the narrower "no device / no binary resolved" case. Honest no-op.
        print_info_debug("local-nt-crack: no cracking backend resolved on this host")
        return empty, False

    tiers = _resolve_blocking_tiers(
        shell,
        domain=domain,
        effort=effort,
        hash_count=len(entries),
        hash_file=hash_file,
    )
    if not tiers:
        print_info_debug(f"local-nt-crack: no crack tier resolved for effort={effort}")
        return empty, False

    # Cross-scan / cross-route de-duplication: skip the ladder tiers that already
    # ran to completion against every one of these exact, unchanged hashes. An
    # NT hash cracked once on one route (e.g. Administrator reached through nine
    # ADCS templates) must not be cracked again on the next, which is minutes of
    # wasted keyspace per repeat. The ledger decides by (domain, account,
    # password epoch), with a keyed hash fingerprint standing in for the epoch
    # when the directory carries none.
    pre_remaining, all_covered = _drop_ledger_covered_tiers(
        shell, domain=domain, entries=entries, effort=effort, tiers=tiers
    )
    if all_covered:
        return empty, True
    forced_rerun = len(pre_remaining) == len(tiers) and _batch_fully_covered(
        shell, domain=domain, entries=entries, effort=effort, tiers=tiers
    )

    from adscan_internal.services.cracking import nt_recovery_lane as lane  # noqa: PLC0415

    state = lane.lane_state(shell, domain)
    # The same question, asked per HASH. A tier runs here only for a hash that
    # has not finished it, has not already spent a blocking run on it in this
    # scan, and has no background job owning the rest of its ladder. So what a
    # batch tested counts when one of its hashes arrives alone, and a stage a
    # budget already cut is never started over.
    if forced_rerun:
        # The operator (or the policy) asked to re-test unchanged passwords.
        plan = lane.LadderPlan(
            tiers=list(pre_remaining),
            active=list(entries),
            needs=[{h for _a, h in entries} for _ in pre_remaining],
            full_tiers=list(pre_remaining),
            runs_for=[{h for _a, h in entries} for _ in pre_remaining],
        )
    else:
        plan = lane.plan_ladder(
            shell,
            state,
            domain=domain,
            entries=entries,
            tiers=pre_remaining,
            mode=NT_HASHCAT_MODE,
            effort=effort,
        )
    run = _LadderRun(active=list(plan.active), full_tiers=list(plan.full_tiers))
    _stash_ladder_run(shell, run)
    if not plan.tiers or not plan.active:
        run.nothing_to_run = True
        run.open_after = lane.open_hashes_after(
            shell,
            domain=domain,
            entries=entries,
            tiers=plan.full_tiers,
            mode=NT_HASHCAT_MODE,
            effort=effort,
        )
        owned = sum(1 for _a, h in entries if h in state.background)
        print_info_debug(
            f"local-nt-crack: nothing left to run in the scan flow for {len(entries)} "
            f"hash(es): {owned} already in a background job, the rest already spent "
            "their blocking run in this scan. No stage was started."
        )
        return empty, False
    tiers = plan.tiers
    run_file = hash_file
    if len(plan.active) != len(entries):
        # Only the hashes with something left to run are loaded. The cost of a
        # pass does not depend on how many, but its record does: a pass is
        # recorded for the hashes it was actually run against.
        run_file = _hash_file_path(shell, domain, plan.active)
        if _write_hash_file(run_file, plan.active) <= 0:
            run_file = hash_file
            run.active = list(entries)
    active_entries = list(run.active)
    tiers, tier_entries = _tiers_with_their_hashes(
        shell, domain=domain, tiers=tiers, runs_for=plan.runs_for, active_entries=active_entries
    )
    run.tier_hashes = [
        (str(getattr(tier, "name", "") or ""), {h for _a, h in owed})
        for tier, owed in zip(tiers, tier_entries)
        if _tier_wordlist_present(tier)
    ]

    budget = NT_BLOCKING_BUDGET_SECONDS.get(
        effort, NT_BLOCKING_BUDGET_SECONDS[_DEFAULT_BLOCKING_EFFORT]
    )
    from adscan_internal.services.cracking.hash_kind import HashKind  # noqa: PLC0415
    from adscan_internal.cli.widgets.local_crack_live import (  # noqa: PLC0415
        local_crack_progress,
    )

    from adscan_internal.services.cracking.recovered_tier import (  # noqa: PLC0415
        RecoveredPassResult,
        engine_round,
        merge_recovered_first,
        recovered_candidates,
        run_recovered_rounds,
    )

    # The passwords this engagement already holds run first, ahead of every
    # wordlist (the reuse pass); the ladder then takes the hashes left. With
    # the same pending hashes and the same candidates it can only give the same
    # answer, so it is not run again.
    reuse_token = ""
    try:
        reuse_token = lane.reuse_pass_fingerprint(
            (h for _a, h in active_entries),
            recovered_candidates(shell, domain, run_file),
        )
    except Exception as exc:  # noqa: BLE001 - an unreadable candidate set runs the pass
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if reuse_token and reuse_token in state.reuse_seen:
        print_info_debug(
            "local-nt-crack: the reuse pass already ran with these hashes and these "
            "candidates; not repeated"
        )
        recovered_first = RecoveredPassResult()
    else:
        recovered_first = run_recovered_rounds(
            shell,
            domain=domain,
            hash_file=run_file,
            effort=effort,
            crack_round=engine_round(
                engine, hash_file=run_file, hash_kind=HashKind.NT.value, effort=effort
            ),
        )
        if reuse_token and not recovered_first.recovered:
            # Only a run that changed nothing is safe to skip next time: a
            # recovery changes the candidate set, so its token would not match
            # again anyway.
            state.reuse_seen.add(reuse_token)
    background_open = _background_lane_open(shell, effort)
    restore = _RestorePointTap()
    prompt_handoff: dict[str, str] = {}
    with local_crack_progress(
        hash_count=len(active_entries), effort=effort, budget_seconds=budget
    ) as progress:

        def _on_tier_start(tier: Any, allotted: Optional[int]) -> None:
            restore.begin(tier)
            progress.on_tier_start(tier, allotted)

        def _on_status(status: dict) -> None:
            restore.on_status(status)
            progress.on_status(status)

        ladder = run_effort_ladder(
            engine,
            tiers,
            run_file,
            HashKind.NT.value,
            budget_seconds=budget,
            status_sink=_on_status,
            on_tier_start=_on_tier_start,
            # This lane turns "did a tier run" into a client-facing claim about
            # whether the passwords were tested, so an absent corpus has to read
            # as "never tested" and not as a clean negative.
            skip_absent_corpus=True,
            # A stage that will not finish in the time it has is not left to run
            # into the cap. With an operator at the terminal it is theirs to
            # decide about; unattended, it goes to the background job, which
            # runs it once, off the scan flow (never at the ``fast`` level,
            # whose ladder stays in the scan flow).
            on_budget_shortfall=(
                _make_shortfall_decider(
                    shell,
                    progress=progress,
                    domain=domain,
                    hash_file=run_file,
                    effort=effort,
                    hash_count=len(active_entries),
                    handoff_box=prompt_handoff,
                )
                or (_auto_hand_off_decider() if background_open else None)
            ),
            extend_ceiling_seconds=NT_BLOCKING_EXTENSION_CEILING_SECONDS,
            # Before a stage starts, unattended: one the planner already says
            # will not fit is not started here at all.
            **(
                {"stage_gate": _stage_gate(shell)}
                if background_open and _unattended(shell)
                else {}
            ),
        )
        merged = merge_recovered_first(recovered_first, ladder)
        try:
            progress.set_outcome(
                recovered=len(getattr(merged, "recovered", None) or {}),
                total=len(active_entries),
                continues_in_background=bool(
                    background_open
                    and getattr(ladder, "truncated", False)
                    and str(getattr(ladder, "bounded_by", "") or "") in _AUTO_HAND_OFF_BOUNDARIES
                ),
            )
        except Exception:  # noqa: BLE001 - a surface never breaks the attack
            pass
    _record_ledger_passes(
        shell,
        domain=domain,
        entries=active_entries,
        effort=effort,
        tiers=tiers,
        ladder=ladder,
        restore_point=restore.reached(),
        tier_entries=tier_entries,
    )
    run.prompt_job_id = str(prompt_handoff.get("job_id") or "")
    run.open_after = lane.open_hashes_after(
        shell,
        domain=domain,
        entries=entries,
        tiers=plan.full_tiers,
        mode=NT_HASHCAT_MODE,
        effort=effort,
    )
    return merged, False


#: Session attribute carrying what the last blocking walk did, from
#: :func:`_run_blocking_ladder` to its caller. A side channel on purpose: the
#: walk's return value stays the ``(result, already tested)`` pair it always was.
_LADDER_RUN_ATTR = "_local_nt_ladder_run"

#: The boundaries after which what is left of a ladder goes to the background
#: job without anyone being asked: the cap fired on its own, or the stage was
#: kept out of the scan flow because it would not fit. A boundary the operator
#: CHOSE (accepting a bounded run, declining a stage, stopping the step) is
#: theirs, and nothing is started behind their back.
_AUTO_HAND_OFF_BOUNDARIES: frozenset[str] = frozenset({"budget", "handed_to_background"})


@dataclass
class _LadderRun:
    """What one blocking walk did, beyond its ``CrackResult``.

    Attributes:
        active: The ``(account, hash)`` entries a stage actually ran against.
        full_tiers: The ladder the walk was planned from.
        open_after: The dispatched hashes that still have a stage not walked to
            the end, read back from the ledger after the walk was recorded.
        nothing_to_run: No stage was started (every hash already spent its
            blocking run, or a background job owns what is left).
        prompt_job_id: The background job the operator started from the
            shortfall question, when they did.
    """

    active: list = field(default_factory=list)
    full_tiers: list = field(default_factory=list)
    open_after: set = field(default_factory=set)
    nothing_to_run: bool = False
    prompt_job_id: str = ""
    #: ``(tier name, hashes it ran against)`` for each stage of the walk, in
    #: order. A stage runs only for the hashes that still owe it.
    tier_hashes: list = field(default_factory=list)


def _stash_ladder_run(shell: Any, run: "_LadderRun") -> None:
    try:
        setattr(shell, _LADDER_RUN_ATTR, run)
    except Exception:  # noqa: BLE001 - a read-only session carries nothing over
        pass


def _take_ladder_run(shell: Any) -> "Optional[_LadderRun]":
    """Read and clear the last walk's record (``None`` when the walk left none)."""
    run = getattr(shell, _LADDER_RUN_ATTR, None)
    if run is not None:
        try:
            setattr(shell, _LADDER_RUN_ATTR, None)
        except Exception:  # noqa: BLE001
            pass
    return run if isinstance(run, _LadderRun) else None


class _RestorePointTap:
    """Keeps the cracker's last reported resume position for the stage running now.

    hashcat reports, with each status tick, how many words of the base list it
    has finished with. When a stage is cut, that figure is where the next run of
    the same pass continues (``--skip``). John reports none, so a stage it ran
    resumes from the beginning. Only plain attributes: the ticks arrive on
    whichever thread drains the cracker's output.
    """

    def __init__(self) -> None:
        self._reached = 0

    def begin(self, tier: Any) -> None:
        """A new stage starts: it resumes from its own skip position, if it has one."""
        try:
            self._reached = int(getattr(tier, "skip_words", None) or 0)
        except (TypeError, ValueError):
            self._reached = 0

    def on_status(self, status: Any) -> None:
        if not isinstance(status, dict):
            return
        reached = status.get("restore_point")
        if isinstance(reached, int) and not isinstance(reached, bool) and reached > self._reached:
            self._reached = reached

    def reached(self) -> int:
        return int(self._reached or 0)


def _unattended(shell: Any) -> bool:
    """Whether nobody is at the terminal to be asked (unknown reads as attended)."""
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        return bool(is_non_interactive(shell))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _background_lane_open(shell: Any, effort: str) -> bool:
    """Whether a stage that does not fit may go to the background job.

    Never at the ``fast`` level: its ladder is the cheap one and stays in the
    scan flow, cut at the budget and declared, exactly as before. And only when
    the session can carry a job (a workspace to write the crack input into).
    """
    from adscan_internal.services.cracking.nt_recovery_lane import (  # noqa: PLC0415
        BLOCKING_ONLY_EFFORT,
    )

    if str(effort or "").strip().lower() == BLOCKING_ONLY_EFFORT:
        return False
    return bool(str(getattr(shell, "current_workspace_dir", "") or ""))


def _auto_hand_off_decider() -> Any:
    """The unattended answer to a stage that will not finish in time: move it.

    The ladder stops the stage at its first status tick when the cracker's own
    projection says it will overrun what is left of the budget. With nobody to
    ask, the stage is not left to run into the cap (which spent the whole budget
    to be cut, and did so again every time the hash came back): it is handed to
    the background job, which the caller starts once the walk is recorded.
    """
    from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
        ShortfallChoice,
        ShortfallDecision,
    )

    def _decide(_shortfall: Any) -> Any:
        return ShortfallDecision(choice=ShortfallChoice.HAND_OFF)

    return _decide


def _stage_gate(shell: Any) -> Any:  # noqa: ARG001 - kept for a per-session gate later
    """The pre-stage check: a stage planned not to fit is not started in the scan flow."""
    from adscan_internal.services.cracking.nt_recovery_lane import tier_fits  # noqa: PLC0415

    def _admit(tier: Any, remaining: Optional[int]) -> bool:
        fits = tier_fits(tier, remaining, mode=NT_HASHCAT_MODE)
        if not fits:
            from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
                stage_label_for_tier,
            )

            planned = (getattr(tier, "estimated_seconds_per_mode", None) or {}).get(NT_HASHCAT_MODE)
            print_info_debug(
                f"local-nt-crack: stage {stage_label_for_tier(tier)} is planned at "
                f"{int(planned or 0)}s and {int(remaining or 0)}s are left of the blocking "
                "budget; not started in the scan flow, handed to the background job"
            )
        return fits

    return _admit


def _batch_fully_covered(
    shell: Any,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    effort: str,
    tiers: Sequence[Any],
) -> bool:
    """Whether every tier is already finished for every hash (a re-test was asked for)."""
    try:
        from adscan_internal.services.cracking.nt_recovery_lane import (  # noqa: PLC0415
            open_hashes_after,
        )
        if not tiers:
            return False
        return not open_hashes_after(
            shell, domain=domain, entries=entries, tiers=tiers, mode=NT_HASHCAT_MODE, effort=effort
        ) and all(os.path.exists(str(getattr(t, "base_path", "") or "")) for t in tiers)
    except Exception as exc:  # noqa: BLE001 - unknown plans per hash (the safe side)
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _settle_background_stage(
    shell: Any,
    state: Any,
    *,
    domain: str,
    pending: Sequence[tuple[str, str]],
    effort: str,
    boundary: str,
    run: "Optional[_LadderRun]",
) -> int:
    """Hand what is left of these hashes' ladders to ONE background job.

    Reached after every blocking walk. A batch is one job: the cost of a pass is
    its keyspace, whatever the number of hashes. A hash already inside a job is
    left out (it never gets a second one), and so is one already recovered.
    The job is started through the one launcher, which leaves out the stages
    the ledger shows as finished for these hashes and resumes a cut one from
    where it stopped.

    Returns:
        How many hashes the job took on (``0`` when nothing was handed over).
    """
    from adscan_internal.services.cracking import nt_recovery_lane as lane  # noqa: PLC0415

    try:
        if run is None:
            return 0
        open_now = [
            (account, h)
            for account, h in pending
            if h in run.open_after and h not in state.recovered and h not in state.background
        ]
        if not open_now:
            return 0
        if run.prompt_job_id:
            # The operator moved the stage from the shortfall question; the job
            # is already running with these hashes.
            lane.note_handed_to_job(state, (h for _a, h in open_now), run.prompt_job_id)
            return len(open_now)
        if not _background_lane_open(shell, effort):
            return 0
        if run.nothing_to_run:
            # Nothing ran now: only an unattended scan moves what an earlier
            # run left unfinished. With an operator, an earlier boundary was
            # theirs to accept.
            if not _unattended(shell):
                return 0
        elif boundary not in _AUTO_HAND_OFF_BOUNDARIES:
            return 0
        job_file = _hash_file_path(shell, domain, open_now)
        if _write_hash_file(job_file, open_now) <= 0:
            return 0
        from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
            enqueue_cracking_job,
        )

        job_id = enqueue_cracking_job(
            shell,
            domain=domain,
            user=_background_scope(job_file),
            hash_file=job_file,
            mode=NT_HASHCAT_MODE,
            effort=effort,
        )
        if not job_id:
            print_info_debug(
                "local-nt-crack: the background job for the remaining stage could not "
                f"be started; {len(open_now)} hash(es) stay tested in part"
            )
            return 0
        lane.note_handed_to_job(state, (h for _a, h in open_now), str(job_id))
        print_info_debug(
            f"local-nt-crack: remaining stage(s) for {len(open_now)} hash(es) handed to "
            f"background job {job_id} (one job for the block)"
        )
        return len(open_now)
    except Exception as exc:  # noqa: BLE001 - a failed hand-over leaves an honest boundary
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def _background_scope(hash_file: str) -> str:
    """The job scope of one block of NT hashes: its crack input, named by its hash set."""
    return f"local-nt-{os.path.basename(hash_file) or 'batch'}"


def _announce_background_stage(*, recovered: int, attempted: int, handed: int) -> None:
    """Tell the operator what the scan-flow stages found and what continues.

    ``attempted`` is ``0`` when no stage ran in the scan flow for this arrival
    (the hashes had already spent their blocking run), so no figure is quoted
    for stages that did not run now.
    """
    tail = (
        f"The longest stage continues in a background job for {handed} hash"
        + ("es" if handed != 1 else "")
        + "; the scan carries on and the full result is reported at the end of the scan."
    )
    if attempted <= 0:
        print_info(f"Local password recovery: {tail}")
        return
    print_info(
        f"Local password recovery: the quick stages recovered {recovered} of "
        f"{attempted} password" + ("s" if attempted != 1 else "") + f". {tail}"
    )


def _declare_lane_coverage(
    shell: Any,
    domain: str,
    state: Any,
    *,
    wide_character_untried: bool | None = None,
) -> None:
    """Write the domain's local-attack coverage from the lane's record.

    The ONE derivation for both lanes: how many hashes the local attack took
    on, how many it resolved, and whether the test is finished, still running
    in a background job or cut short. It is recomputed from the whole record,
    so a later single-hash arrival never overwrites what a batch established,
    and a recovery the job makes is counted exactly as one a blocking stage
    made.
    """
    status = state.status()
    if not status:
        return
    _record_coverage(
        shell,
        domain=domain,
        attacked=len(state.attacked),
        recovered=state.recovered_count(),
        status=status,
        wide_character_untried=wide_character_untried,
    )


def _drop_ledger_covered_tiers(
    shell: Any,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    effort: str,
    tiers: Sequence[Any],
) -> "tuple[list[Any], bool]":
    """Drop the ladder tiers the credential testing ledger already covers.

    Returns the tiers still to run and whether EVERY tier was already covered
    (nothing to do). On an operator who asks to re-run anyway, or any failure,
    the whole ladder runs (the safe side). Best-effort.
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            nt_covered_tier_indexes,
        )

        pairs = [(str(a), str(h)) for a, h in entries]
        covered = nt_covered_tier_indexes(
            shell,
            domain,
            entries=pairs,
            mode=NT_HASHCAT_MODE,
            tiers=[(str(getattr(t, "base_path", "")), getattr(t, "rule_path", None)) for t in tiers],
            effort=effort,
        )
        if not covered:
            return list(tiers), False
        remaining = [t for i, t in enumerate(tiers) if i not in covered]
        if remaining:
            print_info_debug(
                f"local-nt-crack: {len(covered)} ladder tier(s) already tested these "
                f"unchanged hashes; running {len(remaining)} remaining."
            )
            return remaining, False
        # Everything these hashes have is already tested. When THIS scan did
        # it, nothing is asked and nothing runs: a scan never repeats its own
        # work on a hash, whatever the policy says about earlier scans.
        if _finished_in_this_scan(shell, domain=domain, entries=entries, effort=effort, tiers=tiers):
            print_info_debug(
                f"local-nt-crack: every stage already ran to the end for these {len(entries)} "
                "hash(es) in this scan; nothing run"
            )
            return [], True
        # Unattended skips; an interactive run asks once (default No).
        if _recrack_already_tested(shell, hash_count=len(entries)):
            return list(tiers), False
        return [], True
    except Exception as exc:  # noqa: BLE001 — the ladder runs whole on any failure
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return list(tiers), False


def _finished_in_this_scan(
    shell: Any,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    effort: str,
    tiers: Sequence[Any],
) -> bool:
    """Whether THIS scan ran every tier to the end for every one of these hashes."""
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            nt_pass_progress,
        )

        progress = nt_pass_progress(
            shell,
            domain,
            entries=[(str(a), str(h)) for a, h in entries],
            mode=NT_HASHCAT_MODE,
            tiers=[(str(getattr(t, "base_path", "")), getattr(t, "rule_path", None)) for t in tiers],
            effort=effort,
        )
        if not progress:
            return False
        for row in progress:
            for _account, hash_value in entries:
                seen = row.get(str(hash_value).strip().lower())
                if seen is None or not (seen.completed and seen.this_scan):
                    return False
        return True
    except Exception as exc:  # noqa: BLE001 - unknown asks, as before
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _recrack_already_tested(shell: Any, *, hash_count: int) -> bool:
    """Whether to re-run passes already completed against these unchanged hashes.

    Unattended runs follow the scan policy without a prompt (default: skip, so
    ``False``); a policy that re-tests unchanged passwords returns ``True``. An
    interactive run asks once through the central prompt helper (default No).
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            retest_unchanged_by_policy,
        )

        if retest_unchanged_by_policy(shell):
            return True
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if is_non_interactive(shell):
            print_info(
                f"Local password recovery: {hash_count} recovered hash(es) were already "
                "tested at full strength and have not changed; skipping the repeat."
            )
            return False
        from adscan_core.rich_output import confirm_ask  # noqa: PLC0415

        return bool(
            _prompt_events.ask_as("local_nt_crack.recrack_already_tested", confirm_ask)(
                f"These {hash_count} recovered hash(es) were already tested and have not "
                "changed. Re-run password recovery anyway?",
                default=False,
            )
        )
    except Exception as exc:  # noqa: BLE001 — no answer keeps the skip (safe side)
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _record_ledger_passes(
    shell: Any,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    effort: str,
    tiers: Sequence[Any],
    ladder: Any,
    restore_point: int = 0,
    tier_entries: Optional[Sequence[Sequence[tuple[str, str]]]] = None,
) -> None:
    """Record into the ledger the ladder tiers that ran against these hashes.

    Each tier is recorded for the hashes IT ran against (``tier_entries``,
    aligned with ``tiers``; ``entries`` when not given): a tier the plan kept
    off a hash, because an earlier scan already finished it there, is never
    written as this scan's run for that hash.

    A tier that ran to completion covers the hash; the tier a budget or a stop
    cut short does not, and carries how far it got (``restore_point``, the
    cracker's own resume position) so the next run of that pass continues from
    there instead of starting over.

    The tiers that ran are matched to the ladder BY POSITION: the walker runs
    the tiers whose wordlist is present, in order, and stops at the first one
    it does not finish, so the stages that ran are exactly the first ones of
    that list. Matching them by NAME was wrong: a ladder carries two tiers with
    the same name (the Kaonashi list runs once per effort level), so the pass
    that ran was recorded as the one that had not, which both re-ran a finished
    pass and credited a pass nobody ran. Best-effort.
    """
    try:
        ran = [str(n) for n in (getattr(ladder, "tiers_ran", ()) or ()) if str(n or "").strip()]
        if not ran:
            return
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            nt_record_crack_passes,
        )

        per_tier = list(tier_entries or ())
        paired = [
            (t, list(per_tier[i]) if i < len(per_tier) and per_tier[i] else list(entries))
            for i, t in enumerate(tiers)
        ]
        walked_pairs = [(t, e) for t, e in paired if _tier_wordlist_present(t)][: len(ran)]
        walked = [t for t, _e in walked_pairs]
        truncated = bool(getattr(ladder, "truncated", False))
        # A walk that ended because the NEXT stage was kept out of the scan
        # flow (handed over, or declined) cut none of the stages that ran.
        boundary = str(getattr(ladder, "bounded_by", "") or "")
        last_cut = truncated and boundary not in _BOUNDARIES_BEFORE_A_STAGE
        for index, (tier, ran_against) in enumerate(walked_pairs):
            base = str(getattr(tier, "base_path", "") or "")
            if not base:
                continue
            rule = getattr(tier, "rule_path", None)
            # Only the LAST tier that ran can have been cut short.
            completed = not (last_cut and index == len(walked) - 1)
            nt_record_crack_passes(
                shell,
                domain,
                entries=[(str(a), str(h)) for a, h in ran_against],
                mode=NT_HASHCAT_MODE,
                passes=[(base, rule, completed, None if completed else (int(restore_point) or None))],
                effort=effort,
            )
    except Exception as exc:  # noqa: BLE001 — recording never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def group_accounts_by_stages_run(
    entries: Sequence[tuple[str, str]],
    ran_methods: Sequence[str],
    tier_hashes: Sequence[tuple[str, set]],
) -> list[tuple[list[str], list[str]]]:
    """Group accounts by the stages that actually ran against their hash.

    ``ran_methods`` is what the walk ran, in order (the reuse pass included);
    ``tier_hashes`` the ladder stages with the hashes each one ran for. A stage
    the plan kept off a hash is not credited to that account, so the coverage
    never says this scan tested a password with a pass it did not run on it.
    A name with no stage entry (the reuse pass) ran against every hash. Returns
    ``[(methods, accounts)]``, at least one group when there is any account.
    """
    queue = list(tier_hashes or ())
    plan: list[tuple[str, Optional[set]]] = []
    for method in ran_methods:
        if queue and queue[0][0] == method:
            plan.append((method, set(queue.pop(0)[1])))
        else:
            plan.append((method, None))
    grouped: dict[tuple[str, ...], list[str]] = {}
    for account, hash_value in entries:
        methods = tuple(m for m, owed in plan if owed is None or hash_value in owed)
        grouped.setdefault(methods, []).append(str(account))
    if not grouped:
        return [(list(ran_methods), [])]
    return [(list(methods), accounts) for methods, accounts in grouped.items()]


def _tiers_with_their_hashes(
    shell: Any,
    *,
    domain: str,
    tiers: Sequence[Any],
    runs_for: Sequence[set[str]],
    active_entries: Sequence[tuple[str, str]],
) -> tuple[list[Any], list[list[tuple[str, str]]]]:
    """Point each tier at the hashes the plan runs it for.

    The walk loads one file for the dispatch (every hash with something left to
    run), but the plan decides per hash AND per tier: a hash a later tier still
    needs must not be run again through an earlier tier that an earlier scan
    already finished against it, or this scan records that tier as its own run
    and the report loses who really tested the password. A tier whose hashes
    are the whole dispatch keeps the walk's file. Returns the tiers (a tier that
    runs a subset carries its own ``hash_file``) and, aligned with them, the
    entries each one runs against. Best-effort: on any failure every tier runs
    the walk's file, which can only cost time.
    """
    whole = [(str(a), str(h)) for a, h in active_entries]
    out_tiers: list[Any] = list(tiers)
    out_entries: list[list[tuple[str, str]]] = [list(whole) for _ in out_tiers]
    try:
        from dataclasses import replace  # noqa: PLC0415

        for index, tier in enumerate(out_tiers):
            if index >= len(runs_for):
                break
            owed = runs_for[index]
            subset = [(a, h) for a, h in whole if h in owed]
            if not subset or len(subset) == len(whole):
                continue
            path = _hash_file_path(shell, domain, subset)
            if _write_hash_file(path, subset) <= 0:
                continue
            out_tiers[index] = replace(tier, hash_file=path)
            out_entries[index] = subset
    except Exception as exc:  # noqa: BLE001 - the tiers run the walk's file
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return list(tiers), [list(whole) for _ in tiers]
    return out_tiers, out_entries


#: Boundaries that end a walk BEFORE a stage starts, so no stage that ran was cut.
_BOUNDARIES_BEFORE_A_STAGE: frozenset[str] = frozenset(
    {"handed_to_background", "operator_declined_stage"}
)


def _tier_wordlist_present(tier: Any) -> bool:
    """Whether the walker ran this tier at all (it skips an absent wordlist)."""
    try:
        from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
            _tier_corpus_present,
        )

        return bool(_tier_corpus_present(tier))
    except Exception:  # noqa: BLE001 - unknown reads as present, like the walker
        return True


def _format_wait(seconds: float) -> str:
    """Render a wait the operator is being asked to accept, in their units.

    Seconds under a minute, whole minutes above it, hours and minutes above that.
    Rounded UP, because this number is the basis of a decision about how long to
    stand still: understating it by rounding down would make the choice look
    cheaper than it is.
    """
    total = max(0, int(seconds))
    if total < 60:
        return f"{total} seconds"
    minutes = (total + 59) // 60
    if minutes == 1:
        return "about a minute"
    if minutes < 60:
        return f"about {minutes} minutes"
    hours, mins = divmod(minutes, 60)
    hour_word = "hour" if hours == 1 else "hours"
    if not mins:
        return f"about {hours} {hour_word}"
    return f"about {hours} {hour_word} {mins} minutes"


def _shortfall_panel(shortfall: Any) -> str:
    """The body of the panel shown before the question. Every figure is measured.

    States what the cracker itself reports, what is left of the budget, and what
    happens if nothing is changed. It does NOT recommend an option: the right
    answer depends on how much of the operator's remaining engagement time this
    stage is worth, which only they know.
    """
    reached = (
        f"It has covered {shortfall.progress_pct:.1f}% of its candidate set so far.\n"
        if isinstance(shortfall.progress_pct, (int, float))
        else ""
    )
    return (
        f"The [bold]{shortfall.stage_label}[/bold] stage needs "
        f"{_format_wait(shortfall.projected_seconds)} to work through its "
        "candidate set, measured from the rate it is achieving right now on this "
        "hardware.\n"
        f"The time budget for this stage has "
        f"{_format_wait(max(0, shortfall.remaining_seconds - shortfall.elapsed_seconds))} left.\n"
        f"{reached}"
        "\n[dim]Left alone it stops when the budget runs out, and the report says "
        "the test stopped before working through the candidate set. That is "
        "honest, and it is also less than this host can do. Nothing below sends "
        "anything to the target network.[/dim]"
    )


#: The four outcomes, in the order they are offered. Order is a judgement: the
#: two that keep testing come first, the hand-off next, and the one that changes
#: nothing last, where it is also the default so an unattended run lands on
#: today's behaviour.
_EXTEND_LABEL = "Give this stage the time it needs and let it finish"
_DECLINE_LABEL = "Skip this stage and keep what the cheaper stages found"
_HAND_OFF_LABEL = "Hand it to a background job and carry on with the scan"
_ACCEPT_LABEL = "Leave it as it is and accept a result that stops early"


def _make_shortfall_decider(
    shell: Any,
    *,
    progress: Any,
    domain: str,
    hash_file: str,
    effort: str,
    hash_count: int,
    handoff_box: Optional[dict] = None,
) -> Optional[Any]:
    """Build the seam the ladder asks when a stage will not finish in time.

    Returns ``None`` in a non-interactive run: there is nobody to ask. What an
    unattended run does about a stage that will not fit is decided by the lane
    itself (:func:`_auto_hand_off_decider` and :func:`_stage_gate`): outside the
    ``fast`` level the stage goes to the background job instead of running into
    the cap. At ``fast``, and wherever a job cannot be started, no decider is
    installed at all, so the ladder watches nothing, hands the backend no
    early-stop predicate and walks exactly as it did before any of this existed.

    ``handoff_box``, when given, receives ``job_id`` if the operator moves the
    stage to a background job, so the lane can record which job owns the hashes.
    """
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if is_non_interactive(shell):
            return None
    except Exception as exc:  # noqa: BLE001 — unknown means do not interrupt
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None

    def _decide(shortfall: Any) -> Any:
        from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
            ShortfallChoice,
            ShortfallDecision,
        )

        accept = ShortfallDecision(choice=ShortfallChoice.ACCEPT_BOUNDED)
        try:
            from adscan_core.rich_output import (  # noqa: PLC0415
                print_panel,
                questionary_select_index,
            )

            choices: list[tuple[str, Any]] = []
            if shortfall.extendable:
                granted = _extension_seconds_for(shortfall)
                if granted > 0:
                    choices.append(
                        (
                            f"{_EXTEND_LABEL} ({_format_wait(granted)} more)",
                            ShortfallDecision(
                                choice=ShortfallChoice.EXTEND, extend_seconds=granted
                            ),
                        )
                    )
            if shortfall.cheaper_stage_ran:
                choices.append(
                    (
                        _DECLINE_LABEL,
                        ShortfallDecision(choice=ShortfallChoice.DECLINE_STAGE),
                    )
                )
            choices.append((_HAND_OFF_LABEL, ShortfallDecision(choice=ShortfallChoice.HAND_OFF)))
            choices.append((_ACCEPT_LABEL, accept))

            try:
                progress.pause()
            except Exception:  # noqa: BLE001 — a surface never blocks a question
                pass
            print_panel(_shortfall_panel(shortfall), title="Local password recovery")
            idx = _prompt_events.ask_as("local_nt_crack.make_shortfall_decider.decide", questionary_select_index)(
                title="This stage will not finish in the time it has. What now?",
                options=[label for label, _ in choices],
                default_idx=len(choices) - 1,
                shell=shell,
            )
            decision = choices[idx][1] if isinstance(idx, int) and 0 <= idx < len(choices) else accept
            if decision.choice is ShortfallChoice.HAND_OFF:
                decision = _hand_off_to_background(
                    shell,
                    domain=domain,
                    hash_file=hash_file,
                    effort=effort,
                    hash_count=hash_count,
                    fallback=accept,
                    handoff_box=handoff_box,
                )
            return decision
        except Exception as exc:  # noqa: BLE001 — a question never breaks the attack
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return accept
        finally:
            try:
                progress.resume()
            except Exception:  # noqa: BLE001
                pass

    return _decide


def _extension_seconds_for(shortfall: Any) -> int:
    """How much wall clock to add so this stage can finish, or ``0`` if it cannot.

    The grant is sized from the cracker's own projection plus the margin on
    :data:`_EXTENSION_MARGIN_FRACTION`, then clamped so the lane's TOTAL hold on
    the scan never passes :data:`NT_BLOCKING_EXTENSION_CEILING_SECONDS`. A stage
    whose projection does not fit under that ceiling returns ``0`` and is not
    offered this outcome at all, because granting it an extension that still ends
    in a truncation would spend the operator's time for nothing.
    """
    try:
        needed = float(shortfall.projected_seconds) * (1.0 + _EXTENSION_MARGIN_FRACTION)
        already = float(shortfall.remaining_seconds)
        if needed > NT_BLOCKING_EXTENSION_CEILING_SECONDS:
            return 0
        return max(0, int(needed - already))
    except (TypeError, ValueError):
        return 0


def _hand_off_to_background(
    shell: Any,
    *,
    domain: str,
    hash_file: str,
    effort: str,
    hash_count: int,
    fallback: Any,
    handoff_box: Optional[dict] = None,
) -> Any:
    """Move the remaining work to the background cracking job.

    The same hash file, the same effort level, the same shared ladder, run off
    the scan flow where it is uncapped. Its recoveries land through the
    late-arrival path (:func:`record_local_nt_crack_outcome`), which is what that
    function exists for.

    Returns the hand-off decision when a job is actually running, and
    ``fallback`` when one could not be started. Reporting a hand-off that did not
    happen would leave the hashes untested with nobody expecting a result.
    """
    try:
        from adscan_internal.services.background_jobs.cracking_enqueue import (  # noqa: PLC0415
            enqueue_cracking_job,
        )
        from adscan_internal.services.cracking.engine_selection import (  # noqa: PLC0415
            ShortfallChoice,
            ShortfallDecision,
        )

        scope = _background_scope(hash_file)
        job_id = enqueue_cracking_job(
            shell,
            domain=domain,
            user=scope,
            hash_file=hash_file,
            mode=NT_HASHCAT_MODE,
            effort=effort,
        )
        if job_id:
            if handoff_box is not None:
                # The lane's record needs to know which job owns these hashes.
                handoff_box["job_id"] = str(job_id)
            print_info(
                f"Password recovery for {hash_count:,} hash"
                + ("es" if hash_count != 1 else "")
                + " moved to a background job. The scan carries on, and anything "
                "it recovers reaches the report when it finishes."
            )
            return ShortfallDecision(choice=ShortfallChoice.HAND_OFF)
        print_warning(
            "A background job for this could not be started, so the stage keeps "
            "its current time budget and the result will say it stopped early."
        )
    except Exception as exc:  # noqa: BLE001 — a failed hand-off degrades honestly
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            "A background job for this could not be started, so the stage keeps "
            "its current time budget and the result will say it stopped early."
        )
    return fallback


def _resolve_blocking_tiers(
    shell: Any,
    *,
    domain: str,
    effort: str,
    hash_count: int | None = None,
    hash_file: str | None = None,
) -> list:
    """The effort-tier ladder for a blocking NT run, or ``[]`` when none resolves.

    The SAME shared ladder the background job walks, planned against the mode
    this lane actually cracks: ``cap_reference_mode`` is the NT mode, so the rung
    is capped against the measured NT rate rather than against the slowest mode
    ADscan benchmarks. On the calibration-class GPU that is the difference
    between planning at ~42,700 MH/s and at ~567 MH/s.

    The lane's budget stays a wall-clock backstop applied by the walker, not a
    planning input here, for the reason recorded on
    :data:`NT_BLOCKING_BUDGET_SECONDS`. Best-effort: any failure returns ``[]``
    and the caller degrades honestly.
    """
    try:
        from adscan_internal.services.cracking_benchmark import (  # noqa: PLC0415
            get_or_run_benchmark,
            load_cached_achieved_rates,
            make_achieved_rate_provider,
        )
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            resolve_effort,
            shell_wordlist_profile,
        )
        from adscan_internal.services.password_locale_selection import (  # noqa: PLC0415
            ensure_targeted_crack_wordlist,
        )

        # The ladder runs the domain's targeted list first when it exists.
        ensure_targeted_crack_wordlist(shell, domain)
        return list(
            resolve_effort(
                effort,
                workspace_type=shell_wordlist_profile(shell),
                domain=domain,
                wordlists_dir=_wordlists_dir(),
                benchmark=get_or_run_benchmark(shell),
                cap_reference_mode=NT_HASHCAT_MODE,
                hash_count=hash_count,
                achieved=load_cached_achieved_rates(),
                # The rung this lane runs is about to cost the operator real
                # wall clock, so it is worth a short real attack to plan it
                # against the rate the crack will actually achieve rather than
                # the benchmark's optimized-kernel number. One probe per pair,
                # cached from then on.
                rate_provider=make_achieved_rate_provider(
                    shell, hash_file=hash_file, domain=domain, lane_mode=NT_HASHCAT_MODE
                ),
            )
        )
    except Exception as exc:  # noqa: BLE001 — tier resolution is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _attribute_recoveries(
    recovered: Mapping[str, str], entries: Sequence[tuple[str, str]]
) -> "tuple[dict[str, str], list[str]]":
    """Re-key the ladder's ``{account: plaintext}`` onto ``{hash: plaintext}``.

    The cracker credits a recovery to the principal field of the crack input; the
    seam that called this merges results with the breach lookup's, which are
    keyed by HASH. So both keyings are produced here, once, from the dispatched
    entries: the hash-keyed map the caller merges, and the account names the
    hygiene backstop needs. An account the entries cannot place is skipped rather
    than guessed at, because attributing a recovered password to the wrong
    principal is worse than not reporting it.

    Matching is case-insensitive on the account name: a directory is
    case-insensitive and the cracker echoes back whatever case the input carried.
    """
    hash_by_account = {
        str(username or "").strip().lower(): hash_value
        for username, hash_value in entries
    }
    by_hash: dict[str, str] = {}
    accounts: list[str] = []
    display_by_account = {
        str(username or "").strip().lower(): str(username or "").strip()
        for username, _hash in entries
    }
    for account, plaintext in (recovered or {}).items():
        key = str(account or "").strip().lower()
        secret = str(plaintext or "")
        if not key or not secret:
            continue
        hash_value = hash_by_account.get(key)
        if not hash_value:
            continue
        by_hash[hash_value] = secret
        accounts.append(display_by_account.get(key, key))
    return by_hash, accounts


def _write_hash_file(path: str, entries: Sequence[tuple[str, str]]) -> int:
    """Materialise the crack input through the canonical hashfile writer.

    Routed through ``cracking.write_crack_hashfile`` so the ``--username``-safe
    shape is produced in exactly one place; both backends read the same
    ``<principal>:<hash>`` line, which is what lets a recovery be credited to
    the account that owns it.
    """
    try:
        from adscan_internal.cli.cracking import write_crack_hashfile  # noqa: PLC0415

        return write_crack_hashfile(
            path,
            [(username, hash_value) for username, hash_value in entries],
            mode=NT_HASHCAT_MODE,
        )
    except Exception as exc:  # noqa: BLE001 — a write failure degrades to no attack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def _record_coverage(
    shell: Any,
    *,
    domain: str,
    attacked: int,
    recovered: int,
    status: str,
    wide_character_untried: bool | None = None,
) -> None:
    """Persist the local-attack coverage class for ``domain``.

    Routed through the ONE merge-preserving coverage writer, so the
    breach-lookup class another seam recorded for this domain is carried
    through rather than overwritten.
    """
    if not domain:
        return
    try:
        from adscan_internal.services.wordlist_service import (  # noqa: PLC0415
            record_cracking_coverage_for_domain,
        )

        record_cracking_coverage_for_domain(
            shell,
            domain,
            local_attack_hashes=attacked,
            local_attack_recovered=recovered,
            local_attack_status=status,
            wide_character_untried=wide_character_untried,
        )
    except Exception as exc:  # noqa: BLE001 — a report is never failed over its own note
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _record_device_busy_gap(
    shell: Any,
    *,
    domain: str,
    attacked: int,
    recovered: int,
    bounded_by: str,
) -> None:
    """Declare the coverage gap of a recovery the cracking device was not free for.

    The host has ONE cracking device, and this lane is the SCAN FLOW: its wait
    for it is bounded, so the scan moves on rather than freezing. A step that
    does not run has to say so, and it says so through the resource-coverage
    SSOT, which is the one derivation the PDF report, the LITE report and the
    web platform all render. The client reads how far the recovery got and what
    that leaves unproven; the real cause (another crack held the device) is an
    operator diagnosis and stays on the terminal and in the debug log.

    No phase is marked incomplete: a declared gap of this kind keeps the run at
    exit 0, exactly like a routine file or disk cap, because the assessment
    itself is whole and only this step is short.

    Called on every finished run and a no-op unless the walk was actually
    bounded by the device. Never raises.
    """
    from adscan_internal.services.cracking.crack_engine import (  # noqa: PLC0415
        BOUNDED_BY_DEVICE_BUSY,
    )

    if not domain or str(bounded_by or "") != BOUNDED_BY_DEVICE_BUSY:
        return
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            REASON_DEVICE_BUSY,
            STAGE_PASSWORD_RECOVERY,
            build_resource_coverage,
        )
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        print_info_debug(
            "local-nt-crack: the cracking device was held by another attempt; "
            f"declared a coverage gap for {max(attacked - recovered, 0)} of "
            f"{attacked} account(s) in {domain}"
        )
        record_stage_coverage(
            shell,
            domain,
            build_resource_coverage(
                stage=STAGE_PASSWORD_RECOVERY,
                unit="accounts",
                examined=recovered,
                total=attacked,
                reason=REASON_DEVICE_BUSY,
            ),
        )
    except Exception as exc:  # noqa: BLE001 — declaring a gap never fails a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _existing_coverage(shell: Any, domain: str) -> dict[str, Any]:
    """Read the coverage block already recorded for ``domain`` (``{}`` if none)."""
    try:
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            read_cracking_coverage,
        )

        block = read_cracking_coverage(shell, domain)
        return dict(block) if isinstance(block, dict) else {}
    except Exception as exc:  # noqa: BLE001 — an unreadable block reads as absent
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


#: The background cracking-job statuses that mean the ladder reached its END.
#: ``failed`` is deliberately absent: a ladder that crashed did NOT finish, so
#: its declaration stays at ``running`` (a declared boundary) rather than being
#: promoted to the full-strength statement a completed attack earns.
_LADDER_TERMINAL_STATUSES: frozenset[str] = frozenset({"cracked", "uncracked"})


def record_local_nt_crack_outcome(
    shell: Any,
    *,
    domain: str,
    job_status: str,
    recovered: int,
    attacked: Optional[int] = None,
    recovered_accounts: Sequence[str] = (),
    secrets: Optional[Mapping[str, str]] = None,
    finished: bool = True,
    hash_file: str = "",
    job_id: str = "",
) -> None:
    """Apply a background NT job's terminal result: figures first, then coverage.

    This is the second half of the lane, not an afterthought. The stages that
    fit the blocking budget answer inside :func:`dispatch_local_nt_crack`; the
    stage that does not fit runs in the background job and its result arrives
    here, on the foreground drain, before the scan-end activation and the
    report. Both halves feed ONE record (:mod:`nt_recovery_lane`), and the
    domain's coverage is recomputed from it, so the figures cannot depend on
    which lane a recovery came through.

    It also folds the recovered accounts into the domain's persisted
    password-hygiene figures, and that co-location is deliberate. Those figures
    were derived when the hashes were extracted, before this result existed, so
    promoting the coverage class without folding them would publish two
    contradictory sentences about one event: a statement that the hashes were
    tested at full strength, beside a recovery rate measured before the test
    ran. Understating recovery is the direction that reads as "these passwords
    held", so the two are updated together or not at all.

    Args:
        shell: The active session.
        domain: The domain the attack was dispatched for.
        job_status: The drained result's status. Only a real ladder terminal
            (see :data:`_LADDER_TERMINAL_STATUSES`) is applied.
        recovered: How many principals the job resolved.
        attacked: How many hashes it attacked. ``None`` reads the count already
            recorded, so the drain does not have to carry it. Only used when
            this session holds no record for the domain (a continuation that
            runs in another process).
        recovered_accounts: The ``sAMAccountName`` of each resolved account, for
            the hygiene fold.
        secrets: ``{account: password}`` the drained result carried, handed to
            the fold for the predictable-pattern count (read in memory only).
        finished: Whether the ladder walked its whole candidate set. A ladder
            that ended its run but was stopped first (an operator or session
            stop, a tier it kept giving to the scan flow) still folds what it
            recovered, which is proof on its own, but never earns the
            full-strength ``completed`` statement.
        hash_file: The job's crack input, which says which hashes it speaks for.
        job_id: The job that reported.
    """
    if str(job_status or "").strip().lower() not in _LADDER_TERMINAL_STATUSES:
        return
    from adscan_internal.services.cracking import nt_recovery_lane as lane  # noqa: PLC0415

    state = lane.lane_state(shell, domain, create=False)
    job_entries: list[tuple[str, str]] = []
    if hash_file:
        try:
            from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
                nt_hash_file_entries,
            )

            job_entries = nt_hash_file_entries(hash_file)
        except Exception as exc:  # noqa: BLE001 - an unreadable input folds by name only
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    tracked = bool(
        state is not None and job_entries and any(h in state.attacked for _a, h in job_entries)
    )
    if tracked:
        lane.note_job_result(
            state,
            job_id=str(job_id or ""),
            entries=job_entries,
            accounts=recovered_accounts or (),
            secrets=secrets,
            finished=bool(finished),
        )
        lane.debug_snapshot(state, domain)
    lane_complete = bool(tracked and state.status() == LOCAL_ATTACK_COMPLETED)
    # The figures move FIRST and independently of the coverage bookkeeping
    # below: a recovered account is proof on its own, and must not be lost
    # because the attacked-count is unreadable.
    try:
        _settle_pending_hygiene(
            shell,
            domain,
            state if tracked else None,
            recovered_any=bool(recovered_accounts),
            lane_complete=lane_complete,
        )
        if recovered_accounts:
            from adscan_internal.services.password_hygiene_persistence import (  # noqa: PLC0415
                reconcile_password_hygiene_after_recovery,
            )

            reconcile_password_hygiene_after_recovery(
                shell,
                domain=domain,
                recovered_accounts=recovered_accounts,
                secrets=secrets,
            )
        # A pass the job ran and recovered nothing with still RAN: the stored
        # block's by-pass table says so, exactly as a blocking run's would.
        from adscan_internal.services.password_hygiene_persistence import (  # noqa: PLC0415
            refresh_hygiene_executed_passes,
        )

        refresh_hygiene_executed_passes(shell, domain)
    except Exception as exc:  # noqa: BLE001 — a drain is never failed over this
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if tracked:
        # The one derivation, from the whole record: finished, still running in
        # another job, or cut short.
        _declare_lane_coverage(shell, domain, state)
        return
    if not finished:
        return
    existing = _existing_coverage(shell, domain)
    if attacked is None:
        try:
            attacked = int(existing.get("local_attack_hashes") or 0)
        except (TypeError, ValueError):
            attacked = 0
    if not attacked or attacked <= 0:
        return
    # No record on this session (the result is applied by another process, a
    # continuation after the scan): what the blocking stages had recovered is
    # already in the block, and the job's recoveries are added to it, never
    # written over it.
    try:
        earlier = int(existing.get("local_attack_recovered") or 0)
    except (TypeError, ValueError):
        earlier = 0
    _record_coverage(
        shell,
        domain=domain,
        attacked=int(attacked),
        recovered=min(int(attacked), max(earlier, 0) + max(int(recovered or 0), 0)),
        status=LOCAL_ATTACK_COMPLETED,
    )


def _settle_pending_hygiene(
    shell: Any,
    domain: str,
    state: Any,
    *,
    recovered_any: bool,
    lane_complete: bool,
) -> None:
    """Bring into existence the hygiene block the blocking lane would have written.

    When the hashes were extracted the local attack was still running and
    nothing proved an attempt yet, so no block was written (an unfinished test
    must not assert a recovery rate). The derived block was kept in memory. Now
    that the job reported, the block exists under exactly the two conditions
    the extraction-time gate accepts: the local attack ran to COMPLETION, or a
    password was recovered (which is proof on its own; the fold that follows
    credits it and raises the attempt). Never from "nothing recovered, so
    assume we tried".
    """
    if state is None or not isinstance(getattr(state, "pending_hygiene", None), dict):
        return
    if not (lane_complete or recovered_any):
        return
    from adscan_core.reporting.technical_report import (  # noqa: PLC0415
        read_password_hygiene_details,
    )
    from adscan_internal.services.password_hygiene_persistence import (  # noqa: PLC0415
        persist_completed_attempt_hygiene,
    )

    pending, state.pending_hygiene = state.pending_hygiene, None
    stored = read_password_hygiene_details(shell, domain)
    if isinstance(stored, dict) and stored:
        return
    persist_completed_attempt_hygiene(
        shell, domain, pending, attempt_proven=bool(lane_complete)
    )


def render_recovery_summary_at_scan_end(shell: Any) -> None:
    """Say, once per domain, where local password recovery ended up.

    Called on the foreground thread at the end of a scan, after the background
    jobs were waited for and their results applied. Mid-scan the operator was
    told what the quick stages found and that the longest one continued; this
    is the whole picture: how many passwords were recovered in all, how many of
    them by the background stage, and whether every stage ran to the end. A
    domain where nothing was handed to a job prints nothing (its blocking run
    already said everything). Never raises.
    """
    try:
        from adscan_internal.services.cracking import nt_recovery_lane as lane  # noqa: PLC0415

        store = getattr(shell, lane._STATE_ATTR, None)  # noqa: SLF001 - same package
        if not isinstance(store, dict):
            return
        for domain, state in sorted(store.items()):
            line = lane.summary_line(state) if isinstance(state, lane.LaneState) else ""
            if line:
                from adscan_core.rich_output import mark_sensitive  # noqa: PLC0415

                print_info(f"{line} ({mark_sensitive(str(domain), 'domain')})")
    except Exception as exc:  # noqa: BLE001 - a summary never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def local_nt_crack_completed(shell: Any, domain: str) -> bool:
    """Whether a local NT attack has RUN TO COMPLETION for ``domain``.

    The third term of the password-recovery attempt question (see
    ``secretsdump._dcsync_cracking_attempted``). True only for the
    ``completed`` class, which deliberately excludes an attack that stopped at
    its time budget as well as one still in flight: "an attempt ran" is what
    gates a client-facing hygiene document into existence, and a document
    asserting a recovery rate off a test that never reached the end of its
    candidate set would understate exposure in exactly the direction that reads
    as "these passwords held". A truncated run that DID recover something still
    reaches that document, through the recovered-plaintext term, which is proof
    on its own.

    While the longest stage is still running in the background job the class
    is ``running``, so this answers False until that job has walked its whole
    candidate set; its result then brings the figures up to date at the seam
    that applies it.
    """
    try:
        block = _existing_coverage(shell, domain)
        return str(block.get("local_attack_status") or "") == LOCAL_ATTACK_COMPLETED
    except Exception as exc:  # noqa: BLE001 — unknown means do not claim an attempt
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = [
    "LocalNtCrackDispatch",
    "NT_BLOCKING_BUDGET_SECONDS",
    "NT_HASHCAT_MODE",
    "OPT_OUT_ENV",
    "dispatch_local_nt_crack",
    "local_cracking_available",
    "local_nt_crack_completed",
    "normalize_nt_entries",
    "record_local_nt_crack_outcome",
    "render_recovery_summary_at_scan_end",
]
