"""The coverage-aware reconciliation rule (single source of truth).

Pure: no I/O, no clock, no imports beyond the stdlib and sibling modules, so the
CLI ledger and the web ingestion call the same function and cannot disagree.

Rule (spec section 5.2). An item *present* in the run is simply observed. An
item *absent* from the run is only fixed when every check that observes it ran
on the item's scope, from a vantage at least as strong as the one that last
observed it, in a run that completed. Anything else is ``NOT_REEVALUATED``:
unknown never closes anything.
"""

from __future__ import annotations

from typing import Callable, Optional, Sequence

from adscan_core.engagement import ALL_DOMAINS
from adscan_core.engagement.model import (
    ACTIVE_STATUSES,
    RUN_COMPLETE,
    REASON_SUCCEEDS_RETIRED,
    RUN_UNKNOWN,
    STATUS_OBJECT_REMOVED,
    STATUS_REMEDIATED,
    TERMINAL_STATUSES,
    CheckCoverage,
    OBJECT_DELETED,
    OBJECT_NOT_SEEN,
    CheckStatus,
    DirectoryPresence,
    ItemResult,
    Observed,
    PriorItem,
    RunCoverage,
    Transition,
)
from adscan_core.engagement.detectors import gap_basis_for_check
from adscan_core.engagement.specs import ObservationSpec, spec_for
from adscan_core.engagement.finding_succession import (
    is_retired_finding,
    predecessor_of,
    successors_of,
)


SpecLookup = Callable[[str, str], Optional[ObservationSpec]]

# Stable reason codes (also persisted and rendered by consumers).
REASON_RUN_INCOMPLETE = "run_incomplete"
#: No usable coverage record for this run (absent, unreadable, or not written by
#: the run that wrote the artifacts being reconciled).
REASON_COVERAGE_UNKNOWN = "coverage_unknown"
#: The artifact that would show the item as present could not be read, so its
#: absence from this run means nothing.
REASON_ARTIFACT_UNREADABLE = "artifact_unreadable"
#: The graph file on disk is not this run's: the build stopped and the previous
#: export was kept (``export_state.current`` false), so nothing absent from it
#: is evidence about this run.
REASON_GRAPH_NOT_CURRENT = "graph_not_current"
#: The platform stopped loading the run's graph at its memory ceiling: what was
#: not loaded is not evidence of absence.
REASON_INGESTION_INCOMPLETE = "ingestion_incomplete"
REASON_NO_SPEC = "no_spec"
REASON_NEVER_AUTO = "never_auto"
REASON_CHECK_SKIPPED = "check_skipped"
REASON_CHECK_PARTIAL = "check_partial"
REASON_CHECK_FAILED = "check_failed"
REASON_SCOPE_MISMATCH = "scope_mismatch"
REASON_VANTAGE = "vantage"
#: The object the item acts on was neither found live nor found deleted by the
#: run: gone, or hidden from the run's account by its permissions. The run
#: cannot tell which, so the item is left as it was.
REASON_OBJECT_NOT_SEEN = "object_not_seen"

#: Statuses of an item that is closed and absent: nothing to decide while it
#: stays absent, reopened when it comes back.
_CLOSED_STATUSES = frozenset({STATUS_REMEDIATED, STATUS_OBJECT_REMOVED})


def _coverage_for(
    coverage: RunCoverage, check_id: str, domain_id: str
) -> tuple[Optional[CheckCoverage], bool]:
    """Return the check's coverage for a domain and whether other domains have it."""
    exact = coverage.checks.get((check_id, domain_id))
    if exact is not None:
        return exact, False
    wildcard = coverage.checks.get((check_id, ALL_DOMAINS))
    if wildcard is not None:
        return wildcard, False
    elsewhere = any(cid == check_id for cid, _ in coverage.checks)
    return None, elsewhere


def _with_basis(reason: str, check_id: str) -> str:
    """Name the unread source when the failing check is a detector family's.

    Only for a check the run RECORDED as not complete: the basis states a read
    that was attempted and not obtained. A check with no record did not run.

    ``check_skipped:host_registry_not_read`` says which read was not obtained,
    in the same token a recheck verdict uses (``basis_not_read:<token>``); the
    copy for both lives in ``adscan_core.engagement.sources``.
    """
    basis = gap_basis_for_check(check_id)
    return f"{reason}:{basis}" if basis else reason


def _status_failure(item: PriorItem, spec: ObservationSpec, check: CheckCoverage) -> Optional[str]:
    """Why one recorded check cannot vouch for the item's absence, else None."""
    if check.status is CheckStatus.RAN:
        return None
    if check.status is CheckStatus.PARTIAL:
        covered = (
            spec.scope in {"object", "host"}
            and item.object_id is not None
            and check.examined_ids is not None
            and item.object_id in check.examined_ids
        )
        return None if covered else REASON_CHECK_PARTIAL
    if check.status is CheckStatus.FAILED:
        return REASON_CHECK_FAILED
    return REASON_CHECK_SKIPPED


def _check_failure(
    item: PriorItem, spec: ObservationSpec, coverage: RunCoverage
) -> Optional[str]:
    """Return a reason the item's absence cannot be trusted, else None.

    When more than one check blocks the closure, a reason that NAMES the unread
    source (the instrumented detector family's own gap, carrying a ``basis``)
    wins over a generic phase-check gap. Otherwise a host-read finding whose
    coarse ``domain_collection.hosts`` check went partial would report
    ``check_partial`` with no source, masking the specific ``host_registry_not_read``
    its registry family recorded (gate finding R53): the AD CS findings already
    name their read because no coarse host check precedes it in their spec, and
    this makes every family read the same way.
    """
    needed = max(spec.requires_vantage, item.last_vantage)
    if coverage.vantage < needed:
        return REASON_VANTAGE
    first_failure: Optional[str] = None
    basis_failure: Optional[str] = None

    def _consider(reason: Optional[str]) -> None:
        nonlocal first_failure, basis_failure
        if reason is None:
            return
        if first_failure is None:
            first_failure = reason
        if basis_failure is None and reason_basis(reason):
            basis_failure = reason

    for check_id in spec.observed_by:
        check, elsewhere = _coverage_for(coverage, check_id, item.domain_id)
        if check is None:
            # No record at all: the check did not run on this scope (a phase
            # left out, a CVE scope narrowed to the domain controllers). That
            # is not a read the run attempted and could not obtain, so it is
            # never qualified with the family's source basis, which would tell
            # the client "a host did not answer" about a host never probed.
            _consider(REASON_SCOPE_MISMATCH if elsewhere else REASON_CHECK_SKIPPED)
            continue
        failure = _status_failure(item, spec, check)
        if failure is not None:
            _consider(_with_basis(failure, check_id))
    # A family that recorded a gap on its own source in this run blocks the
    # closure too; one that recorded nothing is not required.
    for check_id in spec.recorded_gap_checks:
        check, _elsewhere = _coverage_for(coverage, check_id, item.domain_id)
        if check is None:
            continue
        failure = _status_failure(item, spec, check)
        if failure is not None:
            _consider(_with_basis(failure, check_id))
    return basis_failure or first_failure


def reason_code(reason: Optional[str]) -> str:
    """The base reason code of a (possibly basis-qualified) reason."""
    return str(reason or "").split(":", 1)[0]


def reason_basis(reason: Optional[str]) -> str:
    """The basis token of a ``<code>:<basis>`` reason; ``""`` when it has none."""
    _code, _sep, basis = str(reason or "").partition(":")
    return basis


def _absent(
    item: PriorItem,
    coverage: RunCoverage,
    spec_lookup: SpecLookup,
    presence: Optional[DirectoryPresence] = None,
) -> ItemResult:
    if coverage.run_status == RUN_UNKNOWN:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_COVERAGE_UNKNOWN)
    if coverage.run_status != RUN_COMPLETE:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_RUN_INCOMPLETE)
    spec = spec_lookup(item.kind, item.key)
    if spec is None:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_NO_SPEC)
    if spec.reeval == "never_auto":
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_NEVER_AUTO)
    if not spec.observed_by:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_NO_SPEC)
    failure = _check_failure(item, spec, coverage)
    if failure is not None:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, failure)
    # The checks ran. An item whose object the run did not find live vanished
    # with the object, which is not a fix of the item's condition (gate finding
    # R54). Only a deletion the run READ closes it; an object the run could not
    # see (gone, or hidden from its account) leaves it not re-checked.
    absence = presence.absence(item.object_id) if presence is not None else None
    if absence == OBJECT_DELETED:
        return ItemResult(item.item_id, Transition.OBJECT_REMOVED)
    if absence == OBJECT_NOT_SEEN:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_OBJECT_NOT_SEEN)
    return ItemResult(item.item_id, Transition.REMEDIATED)


def _absent_retired(
    item: PriorItem, coverage: RunCoverage, spec_lookup: SpecLookup
) -> ItemResult:
    """A retired key no run emits again: absent by construction.

    Its absence proves nothing on its own. It closes as remediated only when the
    checks that would have produced its successors ran and none of the successors
    covering its scope is present (the caller has established that); otherwise it
    is not re-checked (second auditor review, section 4: a scan without the host
    sweep must not close it).
    """
    if coverage.run_status == RUN_UNKNOWN:
        return ItemResult(
            item.item_id, Transition.NOT_REEVALUATED, REASON_COVERAGE_UNKNOWN
        )
    if coverage.run_status != RUN_COMPLETE:
        return ItemResult(
            item.item_id, Transition.NOT_REEVALUATED, REASON_RUN_INCOMPLETE
        )
    successors = successors_of(item.key)
    if not successors:
        return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_NO_SPEC)
    for successor in successors:
        spec = spec_lookup(item.kind, successor)
        if spec is None or not spec.observed_by:
            return ItemResult(item.item_id, Transition.NOT_REEVALUATED, REASON_NO_SPEC)
        if spec.reeval == "never_auto":
            return ItemResult(
                item.item_id, Transition.NOT_REEVALUATED, REASON_NEVER_AUTO
            )
        stand_in = PriorItem(
            item_id=item.item_id,
            kind=item.kind,
            key=successor,
            domain_id=item.domain_id,
            object_id=item.object_id,
            status=item.status,
            last_vantage=item.last_vantage,
        )
        failure = _check_failure(stand_in, spec, coverage)
        if failure is not None:
            return ItemResult(item.item_id, Transition.NOT_REEVALUATED, failure)
    return ItemResult(item.item_id, Transition.REMEDIATED)


def reconcile(
    prior: Sequence[PriorItem],
    observed: Sequence[Observed],
    coverage: RunCoverage,
    *,
    spec_lookup: SpecLookup = spec_for,
    terminal_ids: frozenset[str] = frozenset(),
    absence_reason: Optional[str] = None,
    presence: Optional[DirectoryPresence] = None,
) -> list[ItemResult]:
    """Decide the lifecycle transition of every item for one run.

    Args:
        prior: Items as known before this run.
        observed: Items this run observed to be present.
        coverage: What the run's checks did and from which vantage.
        spec_lookup: ``(kind, key) -> ObservationSpec | None``; injectable for tests.
        terminal_ids: Item ids carrying a client disposition (accepted / false
            positive): never changed automatically, in either direction.
        absence_reason: Set when this run's absence cannot be interpreted at all
            (the artifact listing what is present was unreadable): every absent
            active item is then ``NOT_REEVALUATED`` with this reason, whatever
            the coverage says.
        presence: What this run established about the domain's principals.
            An absent item (whose checks ran) is ``OBJECT_REMOVED`` when the
            run read its object deleted, and ``NOT_REEVALUATED``
            (``object_not_seen``) when the run did not find the object at all;
            never ``REMEDIATED`` in either case. ``None`` keeps the absence
            rule alone (a recheck, which reads no directory).

    Returns:
        One :class:`ItemResult` per item that needs a decision, ordered by
        ``item_id``. An absent item that was already remediated yields no result
        (nothing to decide). Deterministic: input order does not matter.
    """
    prior_by_id = {p.item_id: p for p in prior}
    seen_ids = {o.item_id for o in observed}
    results: dict[str, ItemResult] = {}
    active_prior_by_key = {
        p.key: p.item_id
        for p in sorted(prior, key=lambda p: p.item_id)
        if p.status in ACTIVE_STATUSES and p.item_id not in seen_ids
    }

    for obs in observed:
        before = prior_by_id.get(obs.item_id)
        if before is None:
            # The successor of a retired key the previous run held open is the
            # same weakness re-expressed, not a new one (finding_succession),
            # but only when it covers what the retired key covered: a successor
            # that reports only exposure the retired key never covered is new.
            predecessor = active_prior_by_key.get(predecessor_of(obs.key) or "")
            if predecessor and obs.continues_retired:
                results[obs.item_id] = ItemResult(
                    obs.item_id,
                    Transition.NEW,
                    REASON_SUCCEEDS_RETIRED,
                    predecessor_item_id=predecessor,
                )
            else:
                results[obs.item_id] = ItemResult(obs.item_id, Transition.NEW)
        elif obs.item_id in terminal_ids or before.status in TERMINAL_STATUSES:
            results[obs.item_id] = ItemResult(obs.item_id, Transition.TERMINAL_UNCHANGED)
        elif before.status in _CLOSED_STATUSES:
            results[obs.item_id] = ItemResult(obs.item_id, Transition.REOPENED)
        else:
            results[obs.item_id] = ItemResult(obs.item_id, Transition.STILL_PRESENT)

    continuing_keys = frozenset(o.key for o in observed if o.continues_retired)
    for item in prior:
        if item.item_id in seen_ids:
            continue
        if item.item_id in terminal_ids or item.status in TERMINAL_STATUSES:
            results[item.item_id] = ItemResult(
                item.item_id, Transition.TERMINAL_UNCHANGED
            )
        elif (
            item.status in ACTIVE_STATUSES
            and set(successors_of(item.key)) & continuing_keys
        ):
            # A retired key replaced by a successor this run produced that covers
            # what it covered: a supersession, never a remediation
            # (finding_succession SSOT).
            results[item.item_id] = ItemResult(
                item.item_id, Transition.SUPERSEDED, "superseded"
            )
        elif item.status in ACTIVE_STATUSES:
            if absence_reason:
                results[item.item_id] = ItemResult(
                    item.item_id, Transition.NOT_REEVALUATED, absence_reason
                )
            elif is_retired_finding(item.key):
                results[item.item_id] = _absent_retired(item, coverage, spec_lookup)
            else:
                results[item.item_id] = _absent(item, coverage, spec_lookup, presence)
        # Already closed (remediated, or its object removed) and still absent:
        # nothing to decide.

    return [results[k] for k in sorted(results)]


REASON_STEP_UNVERIFIED = "step_unverified"
REASON_NO_STEP_EVIDENCE = "no_step_evidence"


def reconcile_path(
    path_id: str,
    prior_status: Optional[str],
    *,
    present: bool,
    step_transitions: Sequence[Transition],
) -> Optional[ItemResult]:
    """Decide the lifecycle transition of a derived attack path.

    Paths are not a lifecycle unit of their own (spec 5.3): they are derived from
    steps. A path that is absent from the run is REMEDIATED only when at least one
    of its steps was itself REMEDIATED under coverage. A path that vanished
    because a step could not be re-checked (or whose steps cannot be tied to any
    recorded step) stays active and is reported as not re-evaluated.

    Args:
        path_id: Stable path identity.
        prior_status: Status before this run (``None`` when never seen).
        present: Whether the recomputed path set contains the path.
        step_transitions: This run's transitions of the path's steps.

    Returns:
        The decision, or ``None`` when there is nothing to decide (already
        remediated and still absent).
    """
    if present:
        if prior_status is None:
            return ItemResult(path_id, Transition.NEW)
        if prior_status in TERMINAL_STATUSES:
            return ItemResult(path_id, Transition.TERMINAL_UNCHANGED)
        if prior_status in _CLOSED_STATUSES:
            return ItemResult(path_id, Transition.REOPENED)
        return ItemResult(path_id, Transition.STILL_PRESENT)
    if prior_status in TERMINAL_STATUSES:
        return ItemResult(path_id, Transition.TERMINAL_UNCHANGED)
    if prior_status not in ACTIVE_STATUSES:
        return None
    if not step_transitions:
        return ItemResult(path_id, Transition.NOT_REEVALUATED, REASON_NO_STEP_EVIDENCE)
    if Transition.REMEDIATED in step_transitions:
        return ItemResult(path_id, Transition.REMEDIATED)
    if Transition.OBJECT_REMOVED in step_transitions:
        # The route vanished because an object one of its steps acts on left
        # the directory: not a fix, and nothing left to act on.
        return ItemResult(path_id, Transition.OBJECT_REMOVED)
    return ItemResult(path_id, Transition.NOT_REEVALUATED, REASON_STEP_UNVERIFIED)
