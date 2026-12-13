"""Mark attack-path steps a scan policy kept from running (display metadata only).

It also labels a step the engine did not run because it was not needed (its
result was already held, ``attack_path_execution_events.NOT_NEEDED_REASONS``):
that step carries its own chip and is never counted as a policy exclusion.

A route whose step the scan policy excluded is still real exposure: the path
exists, ADscan mapped it, and the client's authorization kept ADscan from
proving it. So the route keeps its own status (``theoretical``, ``partial``),
and each excluded step carries a note that says why it was not executed. It is
never rendered as clean, and never as ``blocked`` (that word belongs to the
safety policy and the target-viability checks).

:func:`annotate_policy_exclusions` is the ONE place that decision is made, for
the PDF report (``report_attack_paths.compute_report_attack_paths``), the LITE
report (which reads the same canonical listing) and the web CTEM
(``attack_paths_service``). It changes display metadata only: never the path
set, never a status, never the ordering (CLAUDE.md attack-path SSOT rule).

Two sources, in order:

1. The engine's own refusal note. When the executor refused an excluded step it
   wrote ``not_executed_reason = "excluded_by_scan_policy"`` (and the check id)
   onto the attack-graph edge, and edge notes travel into ``step["details"]``.
2. The persisted coverage block's ``excluded_relations``. A route the executor
   never reached (it was only listed) carries no engine note, but its step is
   just as excluded.

Only a step that did NOT run is marked. A step proven or attempted in an earlier
scan did run, so a policy that excludes it today does not make it "not
executed"; a stale engine note on such a step is removed so no surface prints
it.

Stdlib only, dependency-light: the web backend imports this module directly.

Design: docs/superpowers/specs/2026-11-04-scan-policy-checks-by-family-design.md § 8.3.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from adscan_core.reporting.scan_policy_copy import english as copy_english
from adscan_core.reporting.scan_policy_copy import policy_unlock_line as copy_policy_unlock_line
from adscan_core.reporting.scan_policy_copy import route_unlock_line as copy_route_unlock_line
from adscan_core.reporting.scan_policy_copy import step_chip, stored_route_unlock_line

from adscan_core.reporting.attack_path_execution_events import (
    DECLINED_REASONS,
    NOT_NEEDED_REASONS,
    declined_reason,
)
from adscan_core.reporting.engagement_scope import (
    DEPENDS_ON_OUTSIDE_SCOPE_STEP_LABEL,
    NOT_EXECUTED_DEPENDS_ON_OUTSIDE_SCOPE,
    NOT_EXECUTED_OUTSIDE_SCOPE,
    NOTE_SCOPE_DOMAIN_KEY,
    OUTSIDE_SCOPE_REASONS,
    continuation_sentence,
    crossing_sentence,
    outside_scope_step_label,
    split_route_at_scope,
    step_target_domain,
)
from adscan_core.scan_policy.cleanup_dependent import (
    is_cleanup_step_label,
    step_label_for as cleanup_step_label_for,
)
from adscan_core.scan_policy.execution import (
    AWAITING_APPROVAL_NOT_ASKED_LABEL,
    DEPENDS_ON_INCOMPLETE_STEP_LABEL,
    DEPENDS_ON_POLICY_EXCLUDED_LABEL,
    INHERITED_STEP_REASONS,
    MAP_ONLY_STEP_LABEL,
    NOT_RUN_IN_ASSESSMENT_LABEL,
    POST_COMPROMISE_DERIVED_REASONS,
    REASON_ASSESSMENT_START_CREDENTIAL,
    REASON_AWAITING_APPROVAL,
    REASON_NO_SOURCE_CREDENTIAL,
    REASON_NOT_AUTOMATED,
    REASON_OBJECTIVE_REACHED,
    REASON_POST_COMPROMISE_PHASE_OFF,
    REASON_POST_COMPROMISE_ROUTE_LIMIT,
    REASON_RESERVED_CLEANUP_ACCOUNT,
    REASON_DEPENDS_ON_INCOMPLETE_STEP,
    REASON_DEPENDS_ON_POLICY_EXCLUDED,
    REASON_NOT_RUN_IN_ASSESSMENT,
    REASON_OPERATOR_DECLINED,
    awaiting_approval_label,
    dependent_step_label,
    operator_declined_label,
)
from adscan_core.reporting.route_execution_gap import (
    POST_COMPROMISE_KEY,
    REASON_LABELS as _ROUTE_GAP_REASON_LABELS,
    STATE_OBJECTIVE_REACHED,
    STATE_PHASE_DISABLED,
    reason_label as _route_gap_reason_label,
    route_signature,
)

#: Step-note keys the engine writes at the operator decision seam
#: (``operator_decisions``): who declined, when, and how long a relayed
#: decision waited before it timed out.
NOTE_DECLINED_BY_KEY = "declined_by"
NOTE_DECLINED_AT_KEY = "declined_at"
NOTE_AWAITING_TIMEOUT_KEY = "awaiting_timeout_seconds"
#: Step note: the question was put while the operator was absent (an earlier
#: question went unanswered); ISO-8601 UTC of that earlier question.
NOTE_AWAITING_ABSENT_SINCE_KEY = "awaiting_operator_absent_since"
#: Step-note key the engine writes with the decision: ``True`` on a later step
#: of the route the decision stopped (it was never put to the operator itself),
#: ``False`` on the step the operator was asked about. A note without it (a
#: workspace written before it existed) is read from the route: a step whose
#: route already carries the same decision on an earlier step is a dependent.
NOTE_DECISION_DEPENDENT_KEY = "operator_decision_dependent"
#: Step note: which question went unanswered (:data:`QUESTION_STEP_APPROVAL`
#: for the approval of one step of a chosen route, :data:`QUESTION_ROUTE_CHOICE`
#: for the choice of which route to run). Written with an awaiting-approval
#: decision; absent on a workspace written before it existed.
NOTE_AWAITING_QUESTION_KEY = "awaiting_question"
QUESTION_STEP_APPROVAL = "step_approval"
QUESTION_ROUTE_CHOICE = "route_choice"
#: Step note: ``True`` when the decision was taken over several routes at once
#: (the answer to a route choice, "Don't run a route now", a stop that kept
#: the remaining routes from starting), not about this step itself. Such a
#: decision never replaces one the operator took about this very step: a
#: decline at 13:38 stays a decline at 13:38, and a step approval nobody
#: answered stays "awaiting approval", whatever the operator chose for every
#: route afterwards. Absent on a workspace written before it existed.
NOTE_DECISION_BULK_KEY = "operator_decision_bulk"
#: Step-note key the ANNOTATION writes on a step of an attended run that no
#: operator was asked about (reason 2 by the map-only rule). It keeps the
#: wording apart from a relayed request that got no answer, and marks the note
#: as one the annotation derives again on every pass.
NOTE_NOT_ASKED_KEY = "operator_not_asked"
#: ``meta`` key listing a route's steps left unexecuted by an operator decision
#: (declined, or awaiting an answer that never came). Read by the verdict.
META_OPERATOR_DECISION_KEY = "operator_decision_steps"
_OPERATOR_DECISION_REASONS = frozenset({REASON_OPERATOR_DECLINED, REASON_AWAITING_APPROVAL})
#: Every reason the ENGINE notes on the step itself when it keeps it from
#: running: the two operator decisions and the engagement scope (the fourth
#: not-executed reason, ``adscan_core.reporting.engagement_scope``). Each keeps
#: its own label; none is a policy exclusion.
_STEP_NOTED_REASONS = _OPERATOR_DECISION_REASONS | OUTSIDE_SCOPE_REASONS
#: Graph glue that never runs (membership expansion): it never says a route
#: stopped before the scope boundary.
_STRUCTURAL_RELATIONS = frozenset({"memberof", "contains", "trustedby"})

#: Value of ``details.not_executed_reason`` for a policy exclusion. The engine
#: writes the same value (``scan_policy_enforcement.NOT_EXECUTED_REASON``); a
#: unit test locks the two together.
NOT_EXECUTED_REASON = "excluded_by_scan_policy"
NOTE_REASON_KEY = "not_executed_reason"
NOTE_CHECK_KEY = "scan_policy_check_id"
#: Client-facing label every surface prints beside an excluded step.
NOTE_LABEL_KEY = "not_executed_label"
NOT_EXECUTED_BY_POLICY_LABEL = "Not executed: your scan policy excludes it."


#: On a held-back write's note: the relation of the LATER excluded step that
#: makes the change pointless. The note sits on an edge every route crossing it
#: shares, so it is this route's reason only when this route has that step after
#: it (:func:`held_back_applies_to_route`).
NOTE_HELD_BACK_BY_KEY = "scan_policy_held_back_by"
#: The title of that later excluded check, as the held-back label names it.
NOTE_HELD_BACK_TITLE_KEY = "scan_policy_held_back_title"
HELD_BACK_NOTE_KEYS: tuple[str, ...] = (NOTE_HELD_BACK_BY_KEY, NOTE_HELD_BACK_TITLE_KEY)


def held_back_applies_to_route(steps: Iterable[Any], position: int, held_back_by: str) -> bool:
    """True when a step after ``position`` (1-based) of ``steps`` has relation ``held_back_by``."""
    wanted = _compact(held_back_by)
    if not wanted:
        return False
    for index, step in enumerate(steps or (), start=1):
        if index <= position or not isinstance(step, dict):
            continue
        if _compact(_step_relation(step)) == wanted:
            return True
    return False


def step_excluded_by_policy(details: Any) -> bool:
    """Whether the scan policy itself excluded this step (the route's count).

    True for a step whose note says ``excluded_by_scan_policy`` and that is NOT
    a write held back because a later step is excluded: that write carries the
    same reason (its chip says why) but the policy did not exclude it, so it is
    never counted in "the scan policy excluded N steps of this route". The ONE
    predicate every surface counts with.
    """
    if not isinstance(details, Mapping):
        return False
    if details.get(NOTE_REASON_KEY) != NOT_EXECUTED_REASON:
        return False
    return not str(details.get(NOTE_HELD_BACK_BY_KEY) or "").strip()


def _drop_held_back_note(details: dict[str, Any]) -> None:
    """Remove a held-back note (and the policy note it wrote) from ``details``."""
    for key in HELD_BACK_NOTE_KEYS:
        details.pop(key, None)
    if details.get(NOTE_REASON_KEY) == NOT_EXECUTED_REASON and str(
        details.get(NOTE_LABEL_KEY) or ""
    ).startswith(_HELD_BACK_LABEL_PREFIX):
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_CHECK_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)


_HELD_BACK_LABEL_PREFIX = "Not executed, "


def held_back_write_label(excluded_check_title: str) -> str:
    """Label of a directory write held back because a LATER step is excluded.

    The write itself is allowed, but the route cannot reach its end under the
    policy, so making the change would alter the client's directory without
    proving anything. Every surface prints this sentence on that step. Stored in
    English (worded in :func:`adscan_core.reporting.scan_policy_copy.held_back_write_label`);
    a render reads it in its language from the title stored beside it
    (:data:`NOTE_HELD_BACK_TITLE_KEY`).
    """
    from adscan_core.reporting.scan_policy_copy import (  # noqa: PLC0415
        held_back_write_label as copy_held_back_write_label,
    )

    return copy_english(lambda: copy_held_back_write_label(excluded_check_title))

#: ``meta`` key carrying the sentence of a route's out-of-scope continuation
#: ("From here, <domain> is reachable. It was not tested because it is outside
#: the engagement scope."). The same sentence is appended to the route note
#: (:data:`META_UNLOCK_LINE_KEY`) every surface already prints beside a route.
META_SCOPE_CONTINUATION_KEY = "engagement_scope_continuation"
#: ``meta`` key listing the out-of-scope domains a route passes through. Read by
#: the verdict (``compromise_verdict.outside_scope_domains_of``) to name them.
META_SCOPE_OUT_DOMAINS_KEY = "engagement_scope_out_domains"
#: ``meta`` keys stamped on a route that carries at least one excluded step.
META_EXCLUDED_STEPS_KEY = "policy_excluded_steps"
META_NOT_EXECUTED_KEY = "scan_policy_not_executed"
#: The sentence every surface prints beside such a route: which checks, once
#: enabled, would let the route be proven (:func:`policy_unlock_line`).
META_UNLOCK_LINE_KEY = "scan_policy_unlock_line"
#: The check titles the unlock sentence names (``{"policy": [...], "cleanup": [...]}``),
#: so a render rebuilds the sentence in its own language (:func:`route_unlock_line`).
META_UNLOCK_TITLES_KEY = "scan_policy_unlock_titles"
#: ``meta.execution_support_status`` the engine's readiness overlay writes on a
#: path whose first pending step is excluded.
EXECUTION_SUPPORT_EXCLUDED = NOT_EXECUTED_REASON

#: Step statuses that mean the step did not run. Anything else (``success``,
#: ``attempted``, ``blocked``, ``closed_by_configuration``, ``structural``,
#: ``unsupported`` ...) is left alone: it either ran, or another doctrine owns
#: its label.
#: ``discovered`` is what the canonical listing carries for a mapped, never-run
#: step (measured on a real GOAD workspace), so it must be in this set.
_NOT_RUN_STATUSES = frozenset(
    {"", "discovered", "theoretical", "pending", "unknown", "not_executed"}
)

_PUNCT = re.compile(r"[^a-z0-9]")


def _norm(relation: Any) -> str:
    return str(relation or "").strip().lower()


def _compact(relation: Any) -> str:
    return _PUNCT.sub("", _norm(relation))


def excluded_relation_index(
    excluded_relations: Iterable[str] | Mapping[str, str] | None,
) -> dict[str, str]:
    """``{normalized relation: check_id}`` for both spellings of each relation.

    Accepts a plain list (check id unknown, stored as ``""``) or a mapping of
    relation to check id, which is the shape the coverage block persists.
    """
    return {key: value[0] for key, value in _relation_index(excluded_relations).items()}


def _relation_index(
    excluded_relations: Iterable[str] | Mapping[str, Any] | None,
) -> dict[str, tuple[str, str]]:
    """``{normalized relation: (check_id, label)}``; a value may be a check id
    string or a ``{"check_id", "label"}`` mapping (:func:`excluded_relations_from_block`)."""
    index: dict[str, tuple[str, str]] = {}
    if not excluded_relations:
        return index
    items: Iterable[tuple[Any, Any]]
    if isinstance(excluded_relations, Mapping):
        items = excluded_relations.items()
    else:
        items = ((rel, "") for rel in excluded_relations)
    for relation, value in items:
        if isinstance(value, Mapping):
            check_id = str(value.get("check_id") or "")
            label = str(value.get("label") or "")
        else:
            check_id, label = str(value or ""), ""
        for key in (_norm(relation), _compact(relation)):
            if key:
                index.setdefault(key, (check_id, label))
    return index


class ExcludedRelations(dict):
    """``{relation: {"check_id", "label"}}`` plus what the block says of the run.

    ``attended`` is True when the run's policy left each attack step to an
    operator, False when it ran unattended, ``None`` when the block does not
    say. The annotation reads it to word a step nobody was asked about. Kept on
    the mapping so the four seams that pass the block's relations through
    (engine disclosure, report, web listing, web snapshot) carry it for free.

    ``post_compromise`` is the domain's post-compromise record
    (``route_execution_gap.build_post_compromise_record``), ``None`` when the
    block carries none (an older run): it lets a not-run step say the policy
    stopped at compromise, the route limit left it out, or that it obtains the
    assessment's own starting account.
    """

    attended: bool | None = None
    post_compromise: Mapping[str, Any] | None = None


def excluded_relations_from_block(block: Any) -> dict[str, dict[str, str]]:
    """``{relation: {"check_id", "label"}}`` from a persisted coverage block.

    The label is the block's per-relation wording (a map-only run says the step
    was left to an operator); empty means the default policy-exclusion label.
    Every surface (the engine disclosure, the report seam, the web CTEM) reads
    the block through this, so they print the same words.
    """
    if not isinstance(block, Mapping):
        return {}
    out = ExcludedRelations()
    mode = str(block.get("execution_mode") or "").strip().lower()
    if mode:
        out.attended = mode == "attended"
    post = block.get(POST_COMPROMISE_KEY)
    if isinstance(post, Mapping):
        out.post_compromise = post
    labels = block.get("excluded_relation_labels")
    # The block lists a per-relation label only for a step a map-only run left
    # to an operator (``coverage.build_scan_policy_coverage``). The wording is
    # resolved NOW, from the current SSOT, rather than replayed from the file:
    # a workspace written before the wording changed would otherwise keep its
    # old label, and every comparison against ``MAP_ONLY_STEP_LABEL`` (the
    # unlock line among them) would stop recognising it.
    labels = (
        {rel: MAP_ONLY_STEP_LABEL for rel, text in labels.items() if str(text or "").strip()}
        if isinstance(labels, Mapping)
        else {}
    )
    # A relation off for want of a cleanup account carries its cause; its chip
    # is worded NOW from the cleanup SSOT (never "your scan policy excludes it",
    # whose fix, including it in the policy, does not run it).
    causes = block.get("excluded_relation_causes")
    if isinstance(causes, Mapping):
        for rel, cause in causes.items():
            if str(cause or "").strip() and rel not in labels:
                labels[rel] = cleanup_step_label_for(cause)
    mapping = block.get("excluded_relation_checks")
    if isinstance(mapping, Mapping) and mapping:
        for relation, check_id in mapping.items():
            out[str(relation)] = {
                "check_id": str(check_id or ""),
                "label": str(labels.get(relation) or ""),
            }
        return out
    relations = block.get("excluded_relations")
    if isinstance(relations, list):
        for relation in relations:
            if str(relation or "").strip():
                out[str(relation)] = {"check_id": "", "label": str(labels.get(relation) or "")}
    return out


def _step_relation(step: Mapping[str, Any]) -> str:
    return str(step.get("action") or step.get("relation") or "")


def _step_status(step: Mapping[str, Any]) -> str:
    return _norm(step.get("status"))


def status_is_not_run(status: Any) -> bool:
    """True for a step status that means the step did not run.

    The executor settles a step the policy kept from running (reached through
    another relation's branch) back to such a status, so this function and
    :func:`annotate_policy_exclusions` agree by construction.
    """
    return _norm(status) in _NOT_RUN_STATUSES


def is_policy_exclusion_note(notes: Any) -> bool:
    """True when step / edge notes carry the scan-policy "not executed" reason."""
    return isinstance(notes, Mapping) and notes.get(NOTE_REASON_KEY) == NOT_EXECUTED_REASON


#: The edge-note keys one operator decision writes (``operator_decisions``).
OPERATOR_DECISION_NOTE_KEYS: tuple[str, ...] = (
    NOTE_REASON_KEY,
    NOTE_DECISION_DEPENDENT_KEY,
    NOTE_DECLINED_BY_KEY,
    NOTE_DECLINED_AT_KEY,
    NOTE_AWAITING_TIMEOUT_KEY,
    NOTE_AWAITING_ABSENT_SINCE_KEY,
    NOTE_AWAITING_QUESTION_KEY,
    NOTE_DECISION_BULK_KEY,
)


def _is_direct_decision_note(notes: Any) -> bool:
    """An operator decision written on the step the operator was asked about."""
    return (
        isinstance(notes, Mapping)
        and str(notes.get(NOTE_REASON_KEY) or "").strip().lower() in _OPERATOR_DECISION_REASONS
        and notes.get(NOTE_DECISION_DEPENDENT_KEY) is not True
    )


def keeps_existing_operator_decision(existing: Any, incoming: Any) -> bool:
    """Whether an edge keeps the operator decision it carries over an incoming one.

    An edge note is shared by every route that crosses the edge, and the latest
    write used to win. So when the operator was asked about a step and did not
    answer, a later decision on ANOTHER route that merely waited on that edge
    (a dependent note) replaced the fact, and the step read "it was not put to
    an operator" although it was. The rules, on the edge-note merge seam:

    * a dependent note never replaces a direct one: the step WAS put to the
      operator, and that stays its reason;
    * an awaiting note recorded while the operator was already absent (a
      shortened re-ask) never replaces a direct awaiting note that recorded the
      full wait of the question itself.

    * a decision taken over several routes at once (:data:`NOTE_DECISION_BULK_KEY`:
      a route choice, "Don't run a route now", a stop before the routes left)
      never replaces a decision taken about this step itself: the earlier
      answer, or the approval nobody gave, is the more specific fact; and an
      approval nobody gave is never turned into a decline by such an answer,
      even when the question that lapsed was itself a route choice.

    A direct "no" about the step always applies (it is an answer), as does any
    note on an edge with no direct decision yet.
    """
    if not isinstance(incoming, Mapping) or not _is_direct_decision_note(existing):
        return False
    reason = str(incoming.get(NOTE_REASON_KEY) or "").strip().lower()
    if reason not in _OPERATOR_DECISION_REASONS:
        return False
    if incoming.get(NOTE_DECISION_DEPENDENT_KEY) is True:
        return True
    if incoming.get(NOTE_DECISION_BULK_KEY) is True:
        if existing.get(NOTE_DECISION_BULK_KEY) is not True:
            return True
        # An approval nobody gave stays awaiting: a later answer over several
        # routes is not an answer to the question that lapsed.
        if str(existing.get(NOTE_REASON_KEY) or "").strip().lower() == REASON_AWAITING_APPROVAL:
            return True
    return bool(
        reason == REASON_AWAITING_APPROVAL
        and str(existing.get(NOTE_REASON_KEY) or "").strip().lower() == REASON_AWAITING_APPROVAL
        and incoming.get(NOTE_AWAITING_ABSENT_SINCE_KEY)
        and not existing.get(NOTE_AWAITING_ABSENT_SINCE_KEY)
        and existing.get(NOTE_AWAITING_TIMEOUT_KEY)
    )


def _label_not_needed_step(step: dict[str, Any], details: dict[str, Any]) -> bool:
    """Label a step the engine did not run because its result was already held.

    Not a policy exclusion and never counted as one: the chip names the reason
    (``NOT_NEEDED_REASONS``), the step keeps its status. A stale note on a step
    that ran since is removed. Returns True when the step carried such a note.
    """
    reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
    entry = NOT_NEEDED_REASONS.get(reason)
    if entry is None:
        return False
    if _step_status(step) not in _NOT_RUN_STATUSES:
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)
        return True
    details[NOTE_LABEL_KEY] = str(entry.get("label") or "")
    step["details"] = details
    return True


_OPERATOR_NOTE_KEYS: tuple[str, ...] = (
    NOTE_REASON_KEY,
    NOTE_LABEL_KEY,
    NOTE_DECLINED_BY_KEY,
    NOTE_DECLINED_AT_KEY,
    NOTE_AWAITING_TIMEOUT_KEY,
    NOTE_AWAITING_ABSENT_SINCE_KEY,
    NOTE_AWAITING_QUESTION_KEY,
    NOTE_DECISION_DEPENDENT_KEY,
    NOTE_DECISION_BULK_KEY,
)


def _decision_identity(details: Mapping[str, Any]) -> tuple[str, str, str]:
    """What makes two operator-decision notes the SAME decision."""
    return (
        str(details.get(NOTE_REASON_KEY) or "").strip().lower(),
        str(details.get(NOTE_DECLINED_AT_KEY) or ""),
        str(details.get(NOTE_AWAITING_TIMEOUT_KEY) or ""),
    )


def _is_dependent_decision_note(
    details: Mapping[str, Any],
    gate: tuple[str, str, str] | None,
    earlier: frozenset[tuple[str, str, str]] | set[tuple[str, str, str]] = frozenset(),
) -> bool:
    """True when an operator-decision note marks a step that waited on another.

    The engine writes :data:`NOTE_DECISION_DEPENDENT_KEY`. A note without it is
    read from the route: it is a dependent when an earlier step of THIS route
    carries the same decision (``gate``, the nearest one, or any of ``earlier``).
    """
    marker = details.get(NOTE_DECISION_DEPENDENT_KEY)
    if isinstance(marker, bool):
        return marker
    identity = _decision_identity(details)
    return (gate is not None and identity == gate) or identity in earlier


def _label_operator_decision(
    step: dict[str, Any],
    details: dict[str, Any],
    gate: tuple[str, str, str] | None = None,
    earlier: frozenset[tuple[str, str, str]] | set[tuple[str, str, str]] = frozenset(),
) -> str:
    """Label a step the engine noted as not run; return its reason.

    Reason 3 (``operator_declined``) names who declined and when; reason 2
    (``operator_required``, written when a relayed decision got no answer) names
    the wait; reason 4 (``outside_engagement_scope``) says the step leaves the
    engagement scope. A later step of a route an operator decision stopped reads
    "depends on a step awaiting approval" (or declined): it was never put to the
    operator itself. ``gate`` is the NEAREST earlier decision of this route,
    the one such a step names; ``earlier`` holds every earlier decision of the
    route, so a note written before the dependent marker existed is still
    recognised. A step that ran since loses the note. ``""`` when the step
    carries none of them.
    """
    reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
    if reason not in _STEP_NOTED_REASONS:
        return ""
    if _step_status(step) not in _NOT_RUN_STATUSES:
        for key in (*_OPERATOR_NOTE_KEYS, NOTE_SCOPE_DOMAIN_KEY):
            details.pop(key, None)
        return ""
    if reason in _OPERATOR_DECISION_REASONS and _is_dependent_decision_note(details, gate, earlier):
        details[NOTE_LABEL_KEY] = dependent_step_label(gate[0] if gate else reason)
        details[NOTE_DECISION_DEPENDENT_KEY] = True
        if gate:
            details[NOTE_REASON_KEY] = gate[0]
        step["details"] = details
        return details[NOTE_REASON_KEY]
    if reason == NOT_EXECUTED_OUTSIDE_SCOPE:
        # Excluded by the client, or not confirmed as within the scope: the
        # same fourth reason, each worded for what happened (shared SSOT).
        label = outside_scope_step_label(details)
    elif reason == NOT_EXECUTED_DEPENDS_ON_OUTSIDE_SCOPE:
        label = DEPENDS_ON_OUTSIDE_SCOPE_STEP_LABEL
    elif reason == REASON_OPERATOR_DECLINED:
        label = operator_declined_label(
            str(details.get(NOTE_DECLINED_BY_KEY) or ""),
            str(details.get(NOTE_DECLINED_AT_KEY) or ""),
        )
    else:
        try:
            timeout = int(details.get(NOTE_AWAITING_TIMEOUT_KEY) or 0)
        except (TypeError, ValueError):
            timeout = 0
        label = awaiting_approval_label(
            timeout or None,
            absent_since=str(details.get(NOTE_AWAITING_ABSENT_SINCE_KEY) or ""),
        )
    details[NOTE_LABEL_KEY] = label
    step["details"] = details
    return reason


def _mark_scope_continuation(steps: list[Any]) -> str:
    """Label the steps past a route's engagement-scope boundary; return its note.

    Reads the shared route split (``engagement_scope.split_route_at_scope``),
    the same one the path status is derived from. Every not-run step after the
    boundary gets the fourth reason: "outside the engagement scope" when its
    target is in an out-of-scope domain, "depends on a step outside the
    engagement scope" when the step itself is back inside the scope. Display
    metadata only. Returns the route note ("From here, <domain> is reachable..."
    for a route that ends outside the scope, the crossing sentence for one that
    comes back), or ``""`` when the route never crosses the boundary.
    """
    split = split_route_at_scope(steps)
    if not split.crossed:
        return ""
    for index, step in enumerate(steps):
        if index <= int(split.boundary or 0) or not isinstance(step, dict):
            continue
        if _step_relation(step) in _STRUCTURAL_RELATIONS:
            continue
        if not status_is_not_run(step.get("status")):
            continue
        details = step.get("details")
        if not isinstance(details, dict):
            details = {}
        reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
        if reason in OUTSIDE_SCOPE_REASONS:
            continue
        domain = step_target_domain(step)
        if domain and domain in split.out_domains:
            details[NOTE_REASON_KEY] = NOT_EXECUTED_OUTSIDE_SCOPE
            details[NOTE_SCOPE_DOMAIN_KEY] = domain
        else:
            details[NOTE_REASON_KEY] = NOT_EXECUTED_DEPENDS_ON_OUTSIDE_SCOPE
        step["details"] = details
    if split.prefix_only:
        continuation = continuation_sentence(split.out_domains[0] if split.out_domains else "")
        if (split.out_objects or split.unconfirmed_objects or split.out_authorities) and (
            split.boundary != split.domain_boundary
        ):
            # An excluded or unconfirmed object, or a certification authority
            # outside the scope, stopped the route before it left the scope's
            # domains: both facts are stated, in that order.
            return (
                crossing_sentence(
                    (),
                    split.out_objects,
                    split.unconfirmed_objects,
                    authorities=split.out_authorities,
                )
                + " "
                + continuation
            )
        return continuation
    return crossing_sentence(
        split.out_domains,
        split.out_objects,
        split.unconfirmed_objects,
        authorities=split.out_authorities,
    )


def policy_unlock_line(check_titles: Iterable[str]) -> str:
    """"Enabling <checks> in the scan policy would let ADscan prove this route."

    The one sentence the PDF report, the LITE report and the web CTEM print
    beside a route the policy kept from being walked end to end. Empty when no
    title is given. A white-label deliverable substitutes the product name at
    its own render boundary.
    """
    return copy_english(lambda: copy_policy_unlock_line(check_titles))


def route_unlock_line(meta: Any) -> str:
    """A route's unlock sentence (``META_UNLOCK_LINE_KEY``) in the report language, or ``""``."""
    if not isinstance(meta, Mapping):
        return ""
    return stored_route_unlock_line(meta, META_UNLOCK_LINE_KEY, META_UNLOCK_TITLES_KEY)


def _check_titles(entries: Iterable[Mapping[str, Any]]) -> list[str]:
    """Client titles of the excluded steps' checks (the relation when unknown)."""
    try:
        from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415

        registry = load_registry()
    except Exception:  # noqa: BLE001 - fall back to the relation names
        registry = None
    titles: list[str] = []
    for entry in entries or ():
        check_id = str(entry.get("check_id") or "")
        check = registry.get(check_id) if registry is not None and check_id else None
        titles.append(str(getattr(check, "title", "") or entry.get("relation") or ""))
    return titles


#: Step statuses that mean the step ran to completion.
_COMPLETED_STATUSES = frozenset({"success", "succeeded", "exploited", "domain_compromised"})


def reason_draws_chip(reason: Any) -> bool:
    """Whether a step's not-executed reason is drawn as a chip beside its status.

    The ONE render decision, for both report tiers and the web. All three draw
    the chip from the label served on the step (``details.not_executed_label``),
    and the annotation writes that label only when this says so. A chip is
    drawn when it tells the reader something the status chip does not: excluded
    by the policy, declined, awaiting approval, timed out, outside the scope,
    not needed, and every "depends on" form. A step that was simply mapped and
    not run (``REASON_NOT_RUN_IN_ASSESSMENT``) keeps its reason in the data and
    draws nothing: its Theoretical chip already says it, and a second chip on
    every step of every route is noise in a paid report.
    """
    token = str(reason or "").strip().lower()
    return bool(token) and token != REASON_NOT_RUN_IN_ASSESSMENT


def step_reason_chip(details: Any) -> str:
    """The chip a renderer draws beside a not-run step, or ``""`` for none."""
    if not isinstance(details, Mapping):
        return ""
    reason = details.get(NOTE_REASON_KEY)
    if not reason_draws_chip(reason):
        return ""
    owned = _route_gap_reason_label(reason)
    if owned:
        # Worded and translated at render by its owner (a stored English label
        # would print English in a Spanish report).
        return owned
    # Every other chip carries its label stored in English on the step. Translate
    # it at render the same way the route-gap owner does: a label already in the
    # active language (re-derived this render) is kept, one stored in English is
    # looked up. A dynamic label with no table entry passes through unchanged.
    # Labels with a detail of their own (who declined and when, how long the
    # approval waited) are rebuilt from the fields stored beside them.
    return step_chip(details, str(details.get(NOTE_LABEL_KEY) or ""))


def _label_declined_step(step: dict[str, Any], details: dict[str, Any]) -> bool:
    """Label a step the engine declined because its change could not be shown undoable.

    The engine writes the reason on the edge (``reversal_not_proven`` for a
    certificate nobody was confirmed able to revoke, ``revert_not_permitted``
    for a directory change the cleanup account could not be confirmed to undo)
    and leaves the status as it was. Without a label the step reads as a bare
    Theoretical, with nothing saying it was withheld on purpose. The chip is the
    one worded in ``DECLINED_REASONS``. A stale note on a step that ran since
    is removed. Returns True when the step carried such a note.
    """
    reason = declined_reason(details)
    entry = DECLINED_REASONS.get(reason)
    if entry is None:
        return False
    if _step_status(step) not in _NOT_RUN_STATUSES:
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)
        return True
    # The reason the shared derivation settled on (an authority never contacted
    # outranks "no account could be confirmed to revoke"), so the route-gap
    # sentence and the chip read the same one.
    details[NOTE_REASON_KEY] = reason
    details[NOTE_LABEL_KEY] = str(entry.get("label") or "")
    step["details"] = details
    return True


#: Engine notes about the step's ACTOR: no credential for the account that takes
#: it, or that account is the cleanup account ADscan never acts as.
_ACTOR_GAP_REASONS: frozenset[str] = frozenset(
    {REASON_NO_SOURCE_CREDENTIAL, REASON_RESERVED_CLEANUP_ACCOUNT}
)


def _label_no_source_credential(step: dict[str, Any], details: dict[str, Any]) -> bool:
    """Label a step the engine could not start: no usable actor for its source.

    The reserved cleanup account (``reserved_cleanup_account``) is labelled the
    same way: a credential is held, and ADscan does not act as it.

    The executor notes it on the step's edge when it held no credential for the
    account that takes the step (``no_source_credential``). The note is a fact
    about that edge's source, so every route crossing the edge shares it. A
    stale note on a step that ran since is removed. Returns True when the step
    carried such a note.
    """
    reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
    if reason not in _ACTOR_GAP_REASONS:
        return False
    if _step_status(step) not in _NOT_RUN_STATUSES:
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)
        return True
    details[NOTE_LABEL_KEY] = _ROUTE_GAP_REASON_LABELS[reason]
    step["details"] = details
    return True


def _label_not_automated_step(step: dict[str, Any], details: dict[str, Any]) -> bool:
    """Label a step ADscan does not automate, and keep its reason.

    The executor stamps ``not_automated`` on the edge when the automated chain
    for this step's variant is not available, so nothing was sent to the domain
    controller (the decisive case: an ``AllowedToDelegate`` edge with no protocol
    transition, whose plain S4U chain cannot work and whose Kerberos-only variant
    is not automated yet). The step was mapped and not run; the chip is the shared
    route-gap label and the manual command validates it by hand. It is an engine
    note like ``no_source_credential``, not an annotation-derived reason, so it is
    preserved across passes and the steps after it wait on it. A stale note on a
    step that ran since is removed. Returns True when the step carried the note.
    """
    reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
    if reason != REASON_NOT_AUTOMATED:
        return False
    if _step_status(step) not in _NOT_RUN_STATUSES:
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)
        return True
    details[NOTE_LABEL_KEY] = _ROUTE_GAP_REASON_LABELS[REASON_NOT_AUTOMATED]
    step["details"] = details
    return True


def account_token(label: Any) -> str:
    """``ADSCAN@NORTH.EXAMPLE`` / ``NORTH\\adscan`` -> ``adscan``.

    The one normalization the start-credential reason compares accounts with:
    the annotation (labelling a step) and the executor (refusing one) both use
    it, so they can never disagree on which step obtains the starting account.
    """
    text = str(label or "").strip().lower()
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    return text.split("@", 1)[0]


_account_token = account_token


def _post_compromise_reason(
    step: Mapping[str, Any],
    details: Mapping[str, Any],
    post: Mapping[str, Any] | None,
    signature: str,
    behind: str,
) -> str:
    """The reason the post-compromise record gives an un-noted, not-run step, or ``""``."""
    if not isinstance(post, Mapping):
        return ""
    if not behind:
        principals = post.get("start_principals")
        if isinstance(principals, list) and principals:
            target = _account_token(details.get("to") or step.get("target"))
            if target and target in {str(p).strip().lower() for p in principals}:
                return REASON_ASSESSMENT_START_CREDENTIAL
    if behind and behind not in {
        REASON_OBJECTIVE_REACHED,
        REASON_POST_COMPROMISE_ROUTE_LIMIT,
        REASON_POST_COMPROMISE_PHASE_OFF,
    }:
        return ""
    if str(post.get("state") or "") == STATE_OBJECTIVE_REACHED:
        return REASON_OBJECTIVE_REACHED
    if str(post.get("state") or "") == STATE_PHASE_DISABLED:
        return REASON_POST_COMPROMISE_PHASE_OFF
    limited = post.get("routes_not_validated_by_limit")
    if signature and isinstance(limited, list) and signature in limited:
        return REASON_POST_COMPROMISE_ROUTE_LIMIT
    return ""


def _drop_derived_reason(details: dict[str, Any]) -> None:
    """Remove a reason an earlier annotation pass derived (never an engine note)."""
    reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
    if (
        reason in INHERITED_STEP_REASONS
        or reason in POST_COMPROMISE_DERIVED_REASONS
        or details.get(NOTE_NOT_ASKED_KEY) is True
    ):
        for key in (
            NOTE_REASON_KEY,
            NOTE_LABEL_KEY,
            NOTE_DECISION_DEPENDENT_KEY,
            NOTE_NOT_ASKED_KEY,
        ):
            details.pop(key, None)


def _stamp_inherited_reason(details: dict[str, Any], behind: str, attended: bool | None) -> str:
    """Give an un-noted, not-run step its one reason; return the token.

    ``behind`` is the reason of the nearest earlier step that did not run or
    did not complete. The step takes that reason's "depends on" form. With
    nothing before it, it was simply not run: awaiting approval when the run
    left each step to an operator, mapped and not executed otherwise.
    """
    if behind == NOT_EXECUTED_REASON or behind == REASON_DEPENDS_ON_POLICY_EXCLUDED:
        reason, label = REASON_DEPENDS_ON_POLICY_EXCLUDED, DEPENDS_ON_POLICY_EXCLUDED_LABEL
    elif behind == REASON_DEPENDS_ON_INCOMPLETE_STEP:
        reason, label = REASON_DEPENDS_ON_INCOMPLETE_STEP, DEPENDS_ON_INCOMPLETE_STEP_LABEL
    elif behind in _OPERATOR_DECISION_REASONS:
        reason, label = behind, dependent_step_label(behind)
        details[NOTE_DECISION_DEPENDENT_KEY] = True
        details[NOTE_NOT_ASKED_KEY] = True
    elif behind in OUTSIDE_SCOPE_REASONS:
        reason, label = NOT_EXECUTED_DEPENDS_ON_OUTSIDE_SCOPE, DEPENDS_ON_OUTSIDE_SCOPE_STEP_LABEL
    elif behind == REASON_NOT_RUN_IN_ASSESSMENT:
        reason, label = REASON_NOT_RUN_IN_ASSESSMENT, NOT_RUN_IN_ASSESSMENT_LABEL
    elif behind:
        # A not-needed step or any other noted stop: the step waits on it.
        reason, label = REASON_DEPENDS_ON_INCOMPLETE_STEP, DEPENDS_ON_INCOMPLETE_STEP_LABEL
    elif attended:
        reason, label = REASON_AWAITING_APPROVAL, AWAITING_APPROVAL_NOT_ASKED_LABEL
        details[NOTE_DECISION_DEPENDENT_KEY] = False
        details[NOTE_NOT_ASKED_KEY] = True
    else:
        reason, label = REASON_NOT_RUN_IN_ASSESSMENT, NOT_RUN_IN_ASSESSMENT_LABEL
    details[NOTE_REASON_KEY] = reason
    if reason_draws_chip(reason):
        details[NOTE_LABEL_KEY] = label
    else:
        # The reason stays in the data; no chip is served for it.
        details.pop(NOTE_LABEL_KEY, None)
    return reason


def _strip_note(details: dict[str, Any]) -> None:
    if details.get(NOTE_REASON_KEY) == NOT_EXECUTED_REASON:
        details.pop(NOTE_REASON_KEY, None)
        details.pop(NOTE_CHECK_KEY, None)
        details.pop(NOTE_LABEL_KEY, None)


def annotate_policy_exclusions(
    records: Iterable[Any],
    excluded_relations: Iterable[str] | Mapping[str, Any] | None = None,
) -> int:
    """Stamp the scan-policy note on every excluded, not-run step. In place.

    Args:
        records: Display records (attack-path summaries with ``steps``).
        excluded_relations: Relations the policy excluded, as a list or a
            ``{relation: check_id}`` mapping (the coverage block's
            ``excluded_relation_checks``).

    Returns:
        How many records carry at least one excluded step. Never raises on a
        malformed record; it is skipped.
    """
    index = _relation_index(excluded_relations)
    attended = getattr(excluded_relations, "attended", None)
    post_compromise = getattr(excluded_relations, "post_compromise", None)
    annotated = 0
    for record in records or ():
        if not isinstance(record, dict):
            continue
        steps = record.get("steps")
        if not isinstance(steps, list):
            continue
        signature = route_signature(record) if post_compromise else ""
        excluded_steps: list[dict[str, Any]] = []
        #: Excluded steps a policy change would unlock. A map-only stop (the
        #: policy left the step to an operator and none was present) is not one:
        #: enabling the check changes nothing there.
        unlockable: list[dict[str, Any]] = []
        cleanup_unlockable: list[dict[str, Any]] = []
        decided: list[dict[str, Any]] = []
        continuation = _mark_scope_continuation(steps)
        #: The NEAREST operator decision before the current step (the last step
        #: the operator was asked about): a later step that waited on a decision
        #: names this one. ``decisions`` keeps every decision of the route, to
        #: recognise a dependent note written before the marker existed.
        gate: tuple[str, str, str] | None = None
        gate_reason = ""
        decisions: set[tuple[str, str, str]] = set()
        #: What the nearest earlier step that did not run (or did not complete)
        #: was: the reason a later, un-noted step inherits in its "depends on"
        #: form. ``""`` while every earlier step ran.
        behind = ""
        for position, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                continue
            raw_details = step.get("details")
            # Copy before writing: an edge note is shared by every route that
            # crosses the edge, and what it means here depends on THIS route.
            details = dict(raw_details) if isinstance(raw_details, dict) else {}
            if isinstance(raw_details, dict):
                step["details"] = details
            # A reason this annotation derived on an earlier pass is derived
            # again from the route as it stands now, never replayed.
            _drop_derived_reason(details)
            held_back_by = str(details.get(NOTE_HELD_BACK_BY_KEY) or "")
            if held_back_by and (
                _step_status(step) not in _NOT_RUN_STATUSES
                or not held_back_applies_to_route(steps, position, held_back_by)
            ):
                # Another route held this shared edge's write back for a later
                # step THIS route does not have (or the step has run since):
                # that is not this route's reason.
                _drop_held_back_note(details)
            if _label_not_needed_step(step, details):
                behind = behind or REASON_DEPENDS_ON_INCOMPLETE_STEP
                continue
            relation = _step_relation(step)
            hit = index.get(_norm(relation)) if index else None
            if hit is None and index:
                hit = index.get(_compact(relation))
            if hit is None and index:
                # An ACL right is excluded on the kinds where every technique it
                # runs through is off (coverage.excluded_relation_checks).
                kind = _norm(details.get("target_kind"))
                if kind:
                    hit = index.get(f"{_norm(relation)}@{kind}") or index.get(
                        f"{_compact(relation)}@{kind}"
                    )
            if hit is None and _label_no_source_credential(step, details):
                # No credential for the account that takes this step: the steps
                # after it wait on it.
                if _step_status(step) in _NOT_RUN_STATUSES:
                    behind = behind or REASON_DEPENDS_ON_INCOMPLETE_STEP
                continue
            if hit is None and _label_not_automated_step(step, details):
                # ADscan does not automate this step's variant, so nothing ran:
                # it keeps its own reason and the steps after it wait on it. A
                # step the policy also excludes keeps the policy's label.
                if _step_status(step) in _NOT_RUN_STATUSES:
                    behind = behind or REASON_DEPENDS_ON_INCOMPLETE_STEP
                continue
            if hit is None and _label_declined_step(step, details):
                # Withheld before any change (reversal not proven): the chip
                # says why, and the steps after it wait on it. A step the
                # policy also excludes keeps the policy's label.
                if _step_status(step) in _NOT_RUN_STATUSES:
                    behind = behind or REASON_DEPENDS_ON_INCOMPLETE_STEP
                continue
            noted = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
            #: The nearest earlier stop is not an operator decision (a policy
            #: exclusion, the scope, a step that did not complete): a step that
            #: waits behind it names THAT stop, never a decision further up.
            nearer_stop = bool(behind) and behind not in _OPERATOR_DECISION_REASONS
            if (
                gate is not None
                and nearer_stop
                and hit is None
                and noted in _OPERATOR_DECISION_REASONS
                and status_is_not_run(step.get("status"))
                and _is_dependent_decision_note(details, gate, decisions)
            ):
                for key in _OPERATOR_NOTE_KEYS:
                    details.pop(key, None)
                noted = ""
            if (
                noted in _OPERATOR_DECISION_REASONS
                and status_is_not_run(step.get("status"))
                and details.get(NOTE_DECISION_DEPENDENT_KEY) is True
                and (gate is None or hit is not None)
            ):
                # A dependent note written on an edge this route shares with
                # another route: nothing on THIS route was put to the operator
                # (or the step is one the policy excludes anyway), so the note
                # is not this route's reason.
                for key in _OPERATOR_NOTE_KEYS:
                    details.pop(key, None)
                noted = ""
            elif (
                gate_reason
                and not nearer_stop
                and not noted
                and hit is None
                and status_is_not_run(step.get("status"))
                and relation.strip().lower() not in _STRUCTURAL_RELATIONS
            ):
                # A later step of a route the decision stopped, reached through
                # an edge the engine never noted (shared with an unasked route).
                details[NOTE_REASON_KEY] = gate_reason
                details[NOTE_DECISION_DEPENDENT_KEY] = True
            decision = _label_operator_decision(step, details, gate, decisions)
            if decision:
                behind = decision
                if (
                    decision in _OPERATOR_DECISION_REASONS
                    and details.get(NOTE_DECISION_DEPENDENT_KEY) is not True
                ):
                    # A decision about this step itself: the nearest one for
                    # every later step, until the next.
                    gate = _decision_identity(details)
                    gate_reason = gate[0]
                    decisions.add(gate)
                decided.append(
                    {
                        "step": int(step.get("step") or position),
                        "relation": relation,
                        "reason": decision,
                        **(
                            {"dependent": True}
                            if details.get(NOTE_DECISION_DEPENDENT_KEY) is True
                            else {}
                        ),
                    }
                )
                continue
            engine_noted = details.get(NOTE_REASON_KEY) == NOT_EXECUTED_REASON
            check_id = hit[0] if hit is not None else None
            label = (hit[1] if hit is not None else "") or NOT_EXECUTED_BY_POLICY_LABEL
            if _step_status(step) not in _NOT_RUN_STATUSES:
                # The step ran (or another doctrine owns its label): never
                # call it "not executed", and drop a stale engine note.
                if engine_noted:
                    _strip_note(details)
                if relation.strip().lower() not in _STRUCTURAL_RELATIONS and (
                    _step_status(step) != "structural"
                ):
                    # A step that completed opens the way; one that ran and did
                    # not complete (or was withheld) is what later steps wait on.
                    behind = (
                        ""
                        if _step_status(step) in _COMPLETED_STATUSES
                        else REASON_DEPENDS_ON_INCOMPLETE_STEP
                    )
                continue
            if not engine_noted and check_id is None:
                if (
                    relation.strip().lower() not in _STRUCTURAL_RELATIONS
                    and not str(details.get(NOTE_REASON_KEY) or "").strip()
                ):
                    # No reason of its own. The post-compromise record may give
                    # it one (it obtains the assessment's starting account, the
                    # policy stops at compromise, the route limit left it out);
                    # otherwise it inherits the earlier step's, or, when
                    # everything before it ran, says it was mapped and not run
                    # (awaiting approval where an operator decides).
                    derived = _post_compromise_reason(
                        step, details, post_compromise, signature, behind
                    )
                    if derived:
                        details[NOTE_REASON_KEY] = derived
                        details[NOTE_LABEL_KEY] = _ROUTE_GAP_REASON_LABELS[derived]
                        step["details"] = details
                        if derived != REASON_ASSESSMENT_START_CREDENTIAL:
                            # The account a start-credential step obtains is
                            # held, so it blocks nothing after it.
                            behind = derived
                        continue
                    stamped = _stamp_inherited_reason(details, behind, attended)
                    step["details"] = details
                    if stamped == REASON_AWAITING_APPROVAL and not behind:
                        decided.append(
                            {
                                "step": int(step.get("step") or position),
                                "relation": relation,
                                "reason": stamped,
                            }
                        )
                    behind = behind or stamped
                continue
            resolved_check = str(details.get(NOTE_CHECK_KEY) or check_id or "")
            details[NOTE_REASON_KEY] = NOT_EXECUTED_REASON
            if resolved_check:
                details[NOTE_CHECK_KEY] = resolved_check
            details[NOTE_LABEL_KEY] = (
                label if hit is not None else details.get(NOTE_LABEL_KEY) or label
            )
            step["details"] = details
            if details.get(NOTE_HELD_BACK_BY_KEY):
                # A write held back because a LATER step of this route is
                # excluded: the policy did not exclude it, so it is not counted
                # as an excluded step (the later step is, and it carries the
                # unlock). The steps after it still wait on it.
                behind = NOT_EXECUTED_REASON
                continue
            entry = {
                "step": int(step.get("step") or position),
                "relation": relation,
                "check_id": resolved_check,
            }
            excluded_steps.append(entry)
            if is_cleanup_step_label(details.get(NOTE_LABEL_KEY)):
                # Off for want of a cleanup account: the way to prove the route
                # is the account (or listing the change), never a policy include.
                cleanup_unlockable.append(entry)
                behind = NOT_EXECUTED_REASON
            elif details.get(NOTE_LABEL_KEY) != MAP_ONLY_STEP_LABEL:
                unlockable.append(entry)
                behind = NOT_EXECUTED_REASON
            else:
                # A map-only stop: the step waits for an operator.
                behind = REASON_AWAITING_APPROVAL
        meta = record.get("meta")
        if decided:
            if not isinstance(meta, dict):
                meta = {}
                record["meta"] = meta
            meta[META_OPERATOR_DECISION_KEY] = decided
        elif isinstance(meta, dict):
            meta.pop(META_OPERATOR_DECISION_KEY, None)
        if excluded_steps:
            if not isinstance(meta, dict):
                meta = {}
                record["meta"] = meta
            meta[META_EXCLUDED_STEPS_KEY] = excluded_steps
            meta[META_NOT_EXECUTED_KEY] = True
            policy_titles = _check_titles(unlockable)
            cleanup_titles = _check_titles(cleanup_unlockable)
            unlock = copy_english(lambda: copy_route_unlock_line(policy_titles, cleanup_titles))
            if unlock:
                meta[META_UNLOCK_LINE_KEY] = unlock
                meta[META_UNLOCK_TITLES_KEY] = {"policy": policy_titles, "cleanup": cleanup_titles}
            else:
                meta.pop(META_UNLOCK_LINE_KEY, None)
                meta.pop(META_UNLOCK_TITLES_KEY, None)
            annotated += 1
        elif isinstance(meta, dict):
            meta.pop(META_EXCLUDED_STEPS_KEY, None)
            meta.pop(META_NOT_EXECUTED_KEY, None)
            meta.pop(META_UNLOCK_LINE_KEY, None)
        # The out-of-scope continuation: shown beside the route as what lies past
        # the boundary, never as a reason the route itself did not run.
        if continuation:
            if not isinstance(meta, dict):
                meta = {}
                record["meta"] = meta
            meta[META_SCOPE_CONTINUATION_KEY] = continuation
            meta[META_SCOPE_OUT_DOMAINS_KEY] = list(split_route_at_scope(steps).out_domains)
            existing = str(meta.get(META_UNLOCK_LINE_KEY) or "").strip()
            if continuation not in existing:
                meta[META_UNLOCK_LINE_KEY] = " ".join(
                    part for part in (existing, continuation) if part
                )
        elif isinstance(meta, dict):
            meta.pop(META_SCOPE_CONTINUATION_KEY, None)
            meta.pop(META_SCOPE_OUT_DOMAINS_KEY, None)
    return annotated


def record_has_policy_exclusion(record: Any) -> bool:
    """True when a display record carries an excluded, not-run step."""
    if not isinstance(record, Mapping):
        return False
    meta = record.get("meta")
    if not isinstance(meta, Mapping):
        return False
    if meta.get(META_NOT_EXECUTED_KEY):
        return True
    return str(meta.get("execution_support_status") or "") == EXECUTION_SUPPORT_EXCLUDED


def route_not_executed_cause(record: Any) -> str:
    """Why an annotated route stopped short, from the first step that stopped it.

    Returns ``outside_engagement_scope`` (reason 4), ``operator_declined``
    (reason 3), ``operator_required`` (reason 2, which is also how a map-only run
    labels an enabled step), ``excluded_by_scan_policy`` (reason 1), or ``""``
    when no step carries any of them. Reads display metadata only, after :func:`annotate_policy_exclusions`.
    """
    if not isinstance(record, Mapping):
        return ""
    steps = record.get("steps")
    if not isinstance(steps, list):
        return ""
    unnoted_not_run = False
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        details = step.get("details")
        if not status_is_not_run(step.get("status")):
            continue
        structural = _step_relation(step) in _STRUCTURAL_RELATIONS
        if not isinstance(details, Mapping):
            unnoted_not_run = unnoted_not_run or not structural
            continue
        reason = str(details.get(NOTE_REASON_KEY) or "").strip().lower()
        if reason in INHERITED_STEP_REASONS:
            # Completed by the annotation, never a cause of its own: read as the
            # un-noted step it was.
            reason = ""
        if reason in OUTSIDE_SCOPE_REASONS:
            # The scope stopped the route only when everything before the
            # boundary ran; an earlier step that simply did not run in this
            # assessment is the honest cause.
            return "" if unnoted_not_run else NOT_EXECUTED_OUTSIDE_SCOPE
        if reason in _OPERATOR_DECISION_REASONS and details.get(NOTE_DECISION_DEPENDENT_KEY) is True:
            # A step that waited on another route's decision: never this
            # route's first cause (its own gate, when it has one, came earlier).
            if not structural:
                unnoted_not_run = True
            continue
        if reason in _STEP_NOTED_REASONS:
            return reason
        if not reason and not structural:
            unnoted_not_run = True
        if reason == NOT_EXECUTED_REASON:
            if details.get(NOTE_LABEL_KEY) == MAP_ONLY_STEP_LABEL:
                return REASON_AWAITING_APPROVAL
            return NOT_EXECUTED_REASON
    return ""


def route_awaiting_wait_seconds(record: Any) -> int:
    """How long the approval request that stopped this route waited (seconds).

    Read from the first not-run step carrying the "awaiting approval" note that
    was itself put to the operator (not a step that waited on it). 0 when the
    route did not stop on an unanswered request, or nobody was there to ask.
    """
    if not isinstance(record, Mapping) or route_not_executed_cause(record) != REASON_AWAITING_APPROVAL:
        return 0
    steps = record.get("steps")
    if not isinstance(steps, list):
        return 0
    for step in steps:
        if not isinstance(step, Mapping) or not status_is_not_run(step.get("status")):
            continue
        details = step.get("details")
        if not isinstance(details, Mapping):
            continue
        if str(details.get(NOTE_REASON_KEY) or "").strip().lower() != REASON_AWAITING_APPROVAL:
            continue
        if details.get(NOTE_DECISION_DEPENDENT_KEY) is True:
            continue
        try:
            return max(0, int(details.get(NOTE_AWAITING_TIMEOUT_KEY) or 0))
        except (TypeError, ValueError):
            return 0
    return 0


def route_awaiting_question(record: Any) -> str:
    """Which question the approval that stopped this route was (``QUESTION_*``).

    Read from the same step :func:`route_awaiting_wait_seconds` reads. ``""``
    when the route did not stop on an unanswered request, or the note predates
    the question kind.
    """
    if route_awaiting_wait_seconds(record) <= 0:
        return ""
    for step in record.get("steps") or ():
        if not isinstance(step, Mapping) or not status_is_not_run(step.get("status")):
            continue
        details = step.get("details")
        if not isinstance(details, Mapping):
            continue
        if str(details.get(NOTE_REASON_KEY) or "").strip().lower() != REASON_AWAITING_APPROVAL:
            continue
        if details.get(NOTE_DECISION_DEPENDENT_KEY) is True:
            continue
        question = str(details.get(NOTE_AWAITING_QUESTION_KEY) or "").strip().lower()
        return question if question in (QUESTION_STEP_APPROVAL, QUESTION_ROUTE_CHOICE) else ""
    return ""


def count_routes_not_executed(records: Iterable[Any]) -> int:
    """How many routes the scan policy kept from being walked end to end."""
    return sum(1 for record in records or () if record_has_policy_exclusion(record))


__all__ = (
    "META_SCOPE_CONTINUATION_KEY",
    "META_SCOPE_OUT_DOMAINS_KEY",
    "EXECUTION_SUPPORT_EXCLUDED",
    "META_EXCLUDED_STEPS_KEY",
    "META_NOT_EXECUTED_KEY",
    "META_OPERATOR_DECISION_KEY",
    "META_UNLOCK_LINE_KEY",
    "NOTE_AWAITING_ABSENT_SINCE_KEY",
    "NOTE_AWAITING_QUESTION_KEY",
    "NOTE_AWAITING_TIMEOUT_KEY",
    "NOTE_DECISION_BULK_KEY",
    "OPERATOR_DECISION_NOTE_KEYS",
    "QUESTION_ROUTE_CHOICE",
    "QUESTION_STEP_APPROVAL",
    "keeps_existing_operator_decision",
    "route_awaiting_question",
    "NOTE_CHECK_KEY",
    "NOTE_DECLINED_AT_KEY",
    "NOTE_DECLINED_BY_KEY",
    "NOTE_DECISION_DEPENDENT_KEY",
    "NOTE_LABEL_KEY",
    "NOTE_REASON_KEY",
    "route_awaiting_wait_seconds",
    "route_not_executed_cause",
    "NOT_EXECUTED_BY_POLICY_LABEL",
    "NOT_EXECUTED_REASON",
    "annotate_policy_exclusions",
    "count_routes_not_executed",
    "excluded_relation_index",
    "excluded_relations_from_block",
    "held_back_write_label",
    "held_back_applies_to_route",
    "HELD_BACK_NOTE_KEYS",
    "step_excluded_by_policy",
    "NOTE_HELD_BACK_BY_KEY",
    "NOTE_HELD_BACK_TITLE_KEY",
    "is_policy_exclusion_note",
    "policy_unlock_line",
    "route_unlock_line",
    "record_has_policy_exclusion",
    "status_is_not_run",
)
