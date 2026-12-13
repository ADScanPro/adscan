"""What the NT recovery lane already did with each hash, for one session.

The local NT attack (:mod:`adscan_internal.services.cracking.local_nt_crack`) is
reached every time a step hands the session an NT hash, and the same hash comes
back many times: a directory replication returns it inside a batch, and every
certificate step that authenticates as that account returns it again, alone.
This module is the lane's memory of that, so three things hold:

* **A hash never spends the blocking budget twice in one scan.** Coverage is
  read per HASH from the credential testing ledger
  (``credential_ledger_state.nt_pass_progress``), never per set, so what a
  batch tested counts when one of its hashes arrives alone and the reverse.
* **The stage that does not fit the blocking budget runs once, off the scan
  flow.** It is handed to the existing background cracking job through the one
  launcher (``cracking_enqueue.enqueue_cracking_job``); a batch is one job, a
  hash already inside a job never starts another, and a hash that arrives
  later gets a job of its own for what it still lacks.
* **The figures are one derivation whichever lane produced them.** The
  domain's local-attack coverage (hashes attacked, recovered, and whether the
  test is finished, still running or cut short) is recomputed from this record
  after every blocking run AND after every background result, so a recovery
  that lands through the job is counted exactly as one the blocking stages
  made.

Everything here lives in memory on the session and is never written to the
workspace: the durable record is the credential testing ledger (what ran, how
far a cut-short pass got) and the coverage block. A recovered password is held
only so a hash that arrives again is answered at once instead of being attacked
again; the credential store is where it is kept.

Foreground thread only. The background job's thread never reaches this module:
its result is applied here by the foreground drain.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

from adscan_core import telemetry
from adscan_core.reporting.cracking_coverage import (
    LOCAL_ATTACK_COMPLETED,
    LOCAL_ATTACK_RUNNING,
    LOCAL_ATTACK_TRUNCATED,
)
from adscan_core.rich_output import print_exception, print_info_debug

#: Session attribute holding ``{domain key: LaneState}``.
_STATE_ATTR = "_local_nt_recovery_lane"

#: The effort level whose ladder stays entirely in the scan flow. Its stages are
#: the cheap ones by construction, so nothing is ever handed to a job there.
BLOCKING_ONLY_EFFORT = "fast"

#: How much a stage's planned time may exceed what is left of the blocking
#: budget before it is kept out of the scan flow. The plan is the benchmark's
#: (or a short real probe's) figure, which runs a fifth either way on a stage
#: that genuinely fits, so a stage is only moved when the overrun is material.
STAGE_FIT_MARGIN = 1.2


@dataclass
class LaneState:
    """The lane's record for one domain, for this session.

    Attributes:
        attacked: ``hash -> account`` for every hash the lane took on.
        recovered: ``hash -> password`` for every hash either lane resolved
            (``""`` when the recovery is known but its password is not held
            here).
        open_hashes: Hashes whose ladder is not walked to the end and that are
            not recovered. Empty means the local attack is complete.
        background: ``hash -> job id`` of the background job that owns what is
            left of that hash's ladder. A hash listed here is never attacked in
            the scan flow again, and never given a second job.
        active_jobs: The job ids still running.
        reuse_seen: Fingerprints of (hash set, candidate set) the reuse pass
            already ran, so it is not repeated when neither changed.
        handed_total: How many hashes were handed to a background job, for the
            end-of-scan summary.
        background_recovered: How many of the recoveries came from a job.
        pending_hygiene: The password-hygiene block derived while the attack
            was still running and nothing proved an attempt yet. Kept in memory
            (never persisted in that state) so a job that finishes the test can
            bring the block into existence with the figures the blocking lane
            would have written.
    """

    attacked: dict[str, str] = field(default_factory=dict)
    recovered: dict[str, str] = field(default_factory=dict)
    open_hashes: set[str] = field(default_factory=set)
    background: dict[str, str] = field(default_factory=dict)
    active_jobs: set[str] = field(default_factory=set)
    reuse_seen: set[str] = field(default_factory=set)
    handed_total: int = 0
    background_recovered: int = 0
    pending_hygiene: Optional[dict[str, Any]] = None

    def status(self) -> str:
        """The coverage class of the local attack as a whole, or ``""`` if none ran."""
        if not self.attacked:
            return ""
        still_open = self.open_hashes - set(self.recovered)
        if not still_open:
            return LOCAL_ATTACK_COMPLETED
        if any(self.background.get(h) in self.active_jobs for h in still_open):
            return LOCAL_ATTACK_RUNNING
        return LOCAL_ATTACK_TRUNCATED

    def recovered_count(self) -> int:
        """How many attacked hashes are recovered."""
        return sum(1 for h in self.attacked if h in self.recovered)


def _domain_key(domain: str) -> str:
    return str(domain or "").strip().lower()


def lane_state(shell: Any, domain: str, *, create: bool = True) -> Optional[LaneState]:
    """The lane's record for ``domain`` on this session.

    A session that cannot carry an attribute (a frozen test double) gets a
    fresh record every time, which degrades to the per-dispatch behaviour.
    """
    key = _domain_key(domain)
    store = getattr(shell, _STATE_ATTR, None)
    if not isinstance(store, dict):
        if not create:
            return None
        store = {}
        try:
            setattr(shell, _STATE_ATTR, store)
        except Exception:  # noqa: BLE001 - a read-only session keeps no memory
            return LaneState()
    state = store.get(key)
    if not isinstance(state, LaneState):
        if not create:
            return None
        state = store[key] = LaneState()
    return state


def recovery_in_flight(shell: Any, domain: str) -> bool:
    """Whether a background job still owes a result for this domain's NT hashes."""
    state = lane_state(shell, domain, create=False)
    return bool(state is not None and state.status() == LOCAL_ATTACK_RUNNING)


def stash_pending_hygiene(shell: Any, domain: str, details: Mapping[str, Any]) -> bool:
    """Keep a hygiene block derived while the local attack is still running.

    Only while a job is in flight for the domain. In memory: a block that does
    not yet carry an attempt is never written to the report.
    """
    state = lane_state(shell, domain, create=False)
    if state is None or state.status() != LOCAL_ATTACK_RUNNING or not details:
        return False
    state.pending_hygiene = dict(details)
    return True


def tier_fits(tier: Any, remaining_seconds: Optional[int], *, mode: str) -> bool:
    """Whether ``tier`` is planned to finish inside what is left of the budget.

    Uses the planner's own figure for the mode this lane cracks (the benchmark
    rate, or the short real probe's, against keyspace times rules). A stage
    with no figure is treated as fitting: nothing is moved on absent data, and
    the live projection of the stage itself is the second check.
    """
    if remaining_seconds is None:
        return True
    try:
        estimates = getattr(tier, "estimated_seconds_per_mode", None) or {}
        planned = estimates.get(str(mode))
        if planned is None:
            return True
        # A stage that resumes has less left than its plan says; how much less
        # is not known here, so the plan stands. It errs towards the job, which
        # resumes from the same position.
        return float(planned) <= float(remaining_seconds) * STAGE_FIT_MARGIN
    except (TypeError, ValueError):
        return True


@dataclass
class LadderPlan:
    """What one dispatch will run in the scan flow, decided per hash.

    Attributes:
        tiers: The ladder tiers at least one hash still needs AND may still
            spend blocking time on, in order, each carrying its resume position.
        active: The ``(account, hash)`` entries with something to run.
        needs: Per ladder tier (the full ladder), the hashes that tier has not
            finished against.
        full_tiers: The full ladder the plan was made from.
        runs_for: Per tier of ``tiers``, the hashes that tier runs against.
            A tier runs only for the hashes that owe it, never for a hash an
            earlier scan already finished it against because a later tier still
            needs that hash.
    """

    tiers: list[Any] = field(default_factory=list)
    active: list[tuple[str, str]] = field(default_factory=list)
    needs: list[set[str]] = field(default_factory=list)
    full_tiers: list[Any] = field(default_factory=list)
    runs_for: list[set[str]] = field(default_factory=list)


def plan_ladder(
    shell: Any,
    state: LaneState,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    tiers: Sequence[Any],
    mode: str,
    effort: str,
) -> LadderPlan:
    """Decide, per hash, which ladder tiers this dispatch runs in the scan flow.

    A tier runs for a hash only when that hash has not finished it, has not
    already spent a blocking run on it in this scan (a cut-short run counts),
    and has no background job owning the rest of its ladder. A tier that
    resumes an earlier scan's cut-short run starts from the lowest position
    among the hashes it runs for. Best-effort: on any failure every tier runs
    for every hash, which can only cost time.
    """
    full = list(tiers or ())
    try:
        from dataclasses import replace  # noqa: PLC0415

        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            announce_earlier_nt_skips,
            nt_pass_progress,
        )

        ledger_tiers = [(str(getattr(t, "base_path", "")), getattr(t, "rule_path", None)) for t in full]
        progress = nt_pass_progress(
            shell,
            domain,
            entries=[(str(a), str(h)) for a, h in entries],
            mode=mode,
            tiers=ledger_tiers,
            effort=effort,
        )
        announce_earlier_nt_skips(
            shell,
            domain,
            entries=[(str(a), str(h)) for a, h in entries],
            mode=mode,
            tiers=ledger_tiers,
            effort=effort,
        )
        owned = set(state.background)
        needs: list[set[str]] = []
        runnable: list[Any] = []
        active: set[str] = set()
        runs_for: list[set[str]] = []
        for tier, row in zip(full, progress):
            need: set[str] = set()
            fresh: set[str] = set()
            for _account, hash_value in entries:
                seen = row.get(hash_value)
                if seen is not None and seen.completed:
                    continue
                need.add(hash_value)
                if hash_value in owned:
                    continue
                if seen is not None and seen.this_scan:
                    continue
                fresh.add(hash_value)
            needs.append(need)
            if not fresh:
                continue
            resume = min(
                (int(row[h].restore_point) if row.get(h) is not None else 0) for h in fresh
            )
            runnable.append(replace(tier, skip_words=resume) if resume > 0 else tier)
            runs_for.append(fresh)
            active |= fresh
        return LadderPlan(
            tiers=runnable,
            active=[(a, h) for a, h in entries if h in active],
            needs=needs,
            full_tiers=full,
            runs_for=runs_for,
        )
    except Exception as exc:  # noqa: BLE001 - the ladder runs whole
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return LadderPlan(
            tiers=full,
            active=list(entries),
            needs=[{h for _a, h in entries} for _ in full],
            full_tiers=full,
            runs_for=[{h for _a, h in entries} for _ in full],
        )


def open_hashes_after(
    shell: Any,
    *,
    domain: str,
    entries: Sequence[tuple[str, str]],
    tiers: Sequence[Any],
    mode: str,
    effort: str,
) -> set[str]:
    """The hashes of ``entries`` with a ladder tier still not walked to the end.

    Read back from the ledger after a run was recorded, so it is the same
    reading the next dispatch will make. A tier whose wordlist is not on this
    runtime is left out: it can never run here, and its absence is declared by
    the corpus coverage, not by this lane.
    """
    try:
        from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
            nt_pass_progress,
        )

        present = [
            t for t in tiers or () if os.path.exists(str(getattr(t, "base_path", "") or ""))
        ]
        progress = nt_pass_progress(
            shell,
            domain,
            entries=[(str(a), str(h)) for a, h in entries],
            mode=mode,
            tiers=[(str(getattr(t, "base_path", "")), getattr(t, "rule_path", None)) for t in present],
            effort=effort,
        )
        still: set[str] = set()
        for row in progress:
            for _account, hash_value in entries:
                seen = row.get(hash_value)
                if seen is None or not seen.completed:
                    still.add(hash_value)
        return still
    except Exception as exc:  # noqa: BLE001 - unknown reads as not finished
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {h for _a, h in entries}


def note_blocking_run(
    state: LaneState,
    *,
    entries: Sequence[tuple[str, str]],
    recovered: Mapping[str, str],
    open_hashes: Iterable[str],
) -> None:
    """Fold one blocking run into the record.

    Args:
        entries: Every ``(account, hash)`` the dispatch was asked about.
        recovered: ``hash -> password`` the run resolved.
        open_hashes: The hashes of ``entries`` whose ladder is still not walked
            to the end after this run.
    """
    for account, hash_value in entries:
        state.attacked.setdefault(hash_value, account)
    for hash_value, secret in (recovered or {}).items():
        if secret:
            state.recovered[hash_value] = str(secret)
    asked = {h for _a, h in entries}
    still = set(open_hashes or ())
    # A hash this run finished is closed; one it left unfinished is open; a
    # hash this dispatch did not ask about keeps whatever it had.
    state.open_hashes = (state.open_hashes - asked) | (still - set(state.recovered))


def note_handed_to_job(state: LaneState, hashes: Iterable[str], job_id: str) -> None:
    """Record that ``job_id`` now owns what is left of these hashes' ladders."""
    count = 0
    for hash_value in hashes:
        if hash_value not in state.background:
            count += 1
        state.background[hash_value] = job_id
        if hash_value not in state.recovered:
            state.open_hashes.add(hash_value)
    state.active_jobs.add(job_id)
    state.handed_total += count


def note_job_result(
    state: LaneState,
    *,
    job_id: str,
    entries: Sequence[tuple[str, str]],
    accounts: Iterable[str],
    secrets: Optional[Mapping[str, str]] = None,
    finished: bool,
) -> list[str]:
    """Fold a background job's terminal result into the record.

    Args:
        job_id: The job that reported (``""`` when unknown: every job whose
            hashes are in ``entries`` is then treated as the reporter).
        entries: The ``(account, hash)`` pairs of the job's hash file.
        accounts: The accounts the job recovered.
        secrets: ``account -> password`` when the result carried them. An
            account recovered without one is still counted as recovered; its
            password is simply not held here (the credential store has it).
        finished: Whether the job walked every tier it had to the end.

    Returns:
        The accounts newly recovered by this result.
    """
    by_account = {str(a).strip().casefold(): h for a, h in entries}
    held = {str(k).strip().casefold(): str(v) for k, v in (secrets or {}).items() if v}
    newly: list[str] = []
    for account in accounts or ():
        folded = str(account).strip().casefold()
        hash_value = by_account.get(folded)
        if not hash_value:
            continue
        if hash_value not in state.recovered:
            newly.append(str(account))
            state.background_recovered += 1
        state.recovered[hash_value] = held.get(folded) or state.recovered.get(hash_value, "")
        state.attacked.setdefault(hash_value, str(account))
    reporters = {job_id} if job_id else {state.background.get(h) for _a, h in entries}
    state.active_jobs -= {j for j in reporters if j}
    for _account, hash_value in entries:
        if hash_value in state.recovered or finished:
            state.open_hashes.discard(hash_value)
    return newly


def reuse_pass_fingerprint(hashes: Iterable[str], candidates: Iterable[str]) -> str:
    """One token for (these hashes, these candidates), never kept beyond the session.

    The reuse pass tries the passwords the engagement already holds against the
    pending hashes; with the same hashes and the same candidates it can only
    give the same answer.
    """
    import hashlib  # noqa: PLC0415

    hasher = hashlib.sha256()
    for value in sorted({str(h) for h in hashes}):
        hasher.update(value.encode("utf-8", "surrogatepass"))
        hasher.update(b"\x00")
    hasher.update(b"\x01")
    for value in sorted({str(c) for c in candidates}):
        hasher.update(value.encode("utf-8", "surrogatepass"))
        hasher.update(b"\x00")
    return hasher.hexdigest()


def summary_line(state: LaneState) -> str:
    """One operator line for the lane as a whole (``""`` when nothing was handed over)."""
    if not state.attacked or not state.handed_total:
        return ""
    total = len(state.attacked)
    recovered = state.recovered_count()
    status = state.status()
    head = (
        f"Local password recovery: {recovered} of {total} password"
        f"{'s' if total != 1 else ''} recovered"
    )
    if state.background_recovered:
        head += f" ({state.background_recovered} by the background stage)"
    if status == LOCAL_ATTACK_COMPLETED:
        return head + ". Every stage ran to the end."
    if status == LOCAL_ATTACK_RUNNING:
        return head + " so far. The longest stage is still running in the background."
    return (
        head
        + ". The longest stage stopped before trying every candidate, and the report says so."
    )


def debug_snapshot(state: LaneState, domain: str) -> None:
    """One greppable line with the lane's counts (no hash, no password)."""
    print_info_debug(
        f"local-nt-crack: lane domain={domain} attacked={len(state.attacked)} "
        f"recovered={state.recovered_count()} open={len(state.open_hashes - set(state.recovered))} "
        f"in_background={len(state.background)} active_jobs={len(state.active_jobs)} "
        f"status={state.status() or 'none'}"
    )


__all__ = [
    "BLOCKING_ONLY_EFFORT",
    "LadderPlan",
    "LaneState",
    "STAGE_FIT_MARGIN",
    "debug_snapshot",
    "lane_state",
    "note_blocking_run",
    "note_handed_to_job",
    "note_job_result",
    "open_hashes_after",
    "plan_ladder",
    "recovery_in_flight",
    "reuse_pass_fingerprint",
    "stash_pending_hygiene",
    "summary_line",
    "tier_fits",
]
