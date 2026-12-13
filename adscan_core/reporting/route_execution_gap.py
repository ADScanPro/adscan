"""Why a route's step did not run, and what a partly validated route proved.

A full assessment validates in two phases. From the account supplied for the
assessment it executes routes to domain compromise under the scan policy; once
the domain falls it holds every account's credential, so it executes the routes
every other standard account has to the domain too (the post-compromise
phase). A step that did not run in either phase says why, and this module is
the ONE place three of those reasons and the route-level reading are worded:

* the post-compromise record (:func:`build_post_compromise_record`): whether the
  phase ran for a domain, and if not why (the policy stops at compromise, the
  domain was not compromised), and which routes the policy's route limit left
  out. The engine writes it into the domain's scan-policy coverage block, so
  the report and the web read the same fact;
* the not-executed reason labels this module owns (no credential for the
  source, the assessment's own starting account, the objective reached, the
  route limit), translated at render through :func:`reason_label`;
* :func:`route_execution_gap`: where a ``partial`` route's unexecuted steps sit
  (entry, middle, end) and why, so no surface says "the entry step was proven"
  of a route whose entry is exactly what did not run. The sentence names the
  reason with the step's own chip label, and, when steps AFTER the gap were
  proven, says they were proven with access obtained through another route: a
  route walk stops at a step that did not run, so a later proof came from
  another route (the same edge executed there, or a walk started past the gap
  with a credential obtained elsewhere). The one exception is a step that was
  not needed because its credential was already held: the walk continued.

A ``partial`` route is one of two things, told apart by its reason: a route
that stopped before its target (the gap above), or a route every step of which
ran but one of them with a credential obtained through ANOTHER route
(:data:`REASON_FOREIGN_MATERIAL`). The second is still a real route the client
must break; it is not counted as validated end to end because the proof of
that step is not the route's own.

A route's status is NEVER changed here: ``exploited`` means every step ran
(decision ``2026-11-17-a-route-s-status-is-never-promoted-by-inference``).

Stdlib only, dependency-light: the web backend imports it directly.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES
from typing import Any, Iterable, Mapping

from adscan_core.reporting.attack_step_reason_codes import ReasonCode as _ReasonCode
from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, is_translation, tr, trn
from adscan_core.scan_policy.execution import (
    REASON_ASSESSMENT_START_CREDENTIAL,
    REASON_AWAITING_APPROVAL,
    REASON_DEPENDS_ON_INCOMPLETE_STEP,
    REASON_DEPENDS_ON_POLICY_EXCLUDED,
    REASON_OPERATOR_DECLINED,
    REASON_GPO_BACKGROUND_REFRESH_DISABLED,
    REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT,
    REASON_GPO_TARGET_UNREACHABLE,
    REASON_ESC_ACTOR_IS_TARGET,
    REASON_NOT_RUN_IN_ASSESSMENT,
    REASON_NO_SOURCE_CREDENTIAL,
    REASON_NOT_AUTOMATED,
    REASON_OBJECTIVE_REACHED,
    REASON_POST_COMPROMISE_PHASE_OFF,
    REASON_POST_COMPROMISE_ROUTE_LIMIT,
    REASON_RESERVED_CLEANUP_ACCOUNT,
)
from adscan_core.reporting.i18n.formatting import join_sentences

# ── The post-compromise record ───────────────────────────────────────────────
#: Key of the record in ``domains_data[<domain>]`` and in the domain's
#: scan-policy coverage block of ``technical_report.json``.
POST_COMPROMISE_KEY = "post_compromise_validation"
#: The phase ran and offered every route of the canonical listing.
STATE_RAN = "ran"
#: The domain fell and the policy's objective is domain compromise: by design
#: the scan stopped there, so the routes of the other accounts were mapped only.
STATE_OBJECTIVE_REACHED = "objective_reached"
#: The domain was not compromised, so ADscan never held the other accounts'
#: credentials and the phase could not run.
STATE_NOT_COMPROMISED = "domain_not_compromised"
#: The domain fell under a full assessment and the phase did not run in this
#: run (stopped by the operator, or resumed past it). Declared, never blank.
STATE_NOT_RUN = "not_run"
#: The domain fell under a full assessment, but the scan policy turns the
#: post-compromise route phase off, so the other accounts' routes were mapped
#: and not executed by design (distinct from the operator stopping the run).
STATE_PHASE_DISABLED = "phase_disabled"
STATES: frozenset[str] = frozenset(
    {
        STATE_RAN,
        STATE_OBJECTIVE_REACHED,
        STATE_NOT_COMPROMISED,
        STATE_NOT_RUN,
        STATE_PHASE_DISABLED,
    }
)

_STATE_STATEMENTS: dict[str, str] = {
    STATE_RAN: gettext_noop(
        "After the domain was compromised, ADscan executed the routes the other "
        "accounts have to it, with the credentials it then held."
    ),
    STATE_OBJECTIVE_REACHED: gettext_noop(
        "The scan policy stops once the domain is compromised, so the routes the "
        "other accounts have to it were mapped and not executed."
    ),
    STATE_NOT_COMPROMISED: gettext_noop(
        "The domain was not compromised, so ADscan never held the other accounts' "
        "credentials and their routes were mapped and not executed."
    ),
    STATE_NOT_RUN: gettext_noop(
        "The domain was compromised, but this run stopped before it executed the "
        "routes the other accounts have to it."
    ),
    STATE_PHASE_DISABLED: gettext_noop(
        "The scan policy does not validate routes after the domain is compromised, "
        "so the routes the other accounts have to it were mapped and not executed."
    ),
}


def route_signature(record: Mapping[str, Any]) -> str:
    """A route's identity independent of the process that computed it.

    ``source|relation,relation,...|target``, lower-cased: the same on the scan's
    listing and on the report's recomputed one, with no domain needed.
    """
    if not isinstance(record, Mapping):
        return ""
    steps = record.get("steps")
    actions = (
        [str(s.get("action") or "").strip().lower() for s in steps if isinstance(s, Mapping)]
        if isinstance(steps, list)
        else []
    )
    return "|".join(
        (
            str(record.get("source") or "").strip().lower(),
            ",".join(actions),
            str(record.get("target") or "").strip().lower(),
        )
    )


def build_post_compromise_record(
    state: str,
    *,
    route_limit: int = 0,
    start_principals: Iterable[str] = (),
    limited_routes: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """The persisted record of one domain's post-compromise phase.

    Args:
        state: One of :data:`STATES`.
        route_limit: The scan policy's route limit in force (``0`` = none).
        start_principals: The accounts the assessment started with (a step that
            obtains one of them was never needed, so it reads
            :data:`REASON_ASSESSMENT_START_CREDENTIAL`).
        limited_routes: The routes the limit left out (display records).
    """
    token = state if state in STATES else STATE_NOT_RUN
    principals = sorted(
        {str(p).strip().lower() for p in start_principals or () if str(p or "").strip()}
    )
    limited = sorted({route_signature(r) for r in limited_routes or () if route_signature(r)})
    return {
        "state": token,
        "route_limit": max(0, int(route_limit or 0)),
        "start_principals": principals,
        "routes_not_validated_by_limit": limited,
    }


def post_compromise_statement(record: Any) -> str:
    """The one client sentence on the post-compromise phase, or ``""``."""
    if not isinstance(record, Mapping):
        return ""
    state = str(record.get("state") or "")
    text = _STATE_STATEMENTS.get(state)
    if not text:
        return ""
    sentence = gettext(text)
    limited = record.get("routes_not_validated_by_limit")
    if state == STATE_RAN and isinstance(limited, list) and limited:
        from adscan_core.reporting.i18n.runtime import trn  # noqa: PLC0415

        sentence += " " + trn(
            "The scan policy limits that to {limit} routes, so {n} more route was not "
            "validated.",
            "The scan policy limits that to {limit} routes, so {n} more routes were not "
            "validated.",
            len(limited),
            limit=int(record.get("route_limit") or 0),
        )
    return sentence


# ── The declared set of not-executed reasons ─────────────────────────────────
#: Every ``details.not_executed_reason`` a step that did not run may carry. The
#: status says what happened (not run); this says why, and every surface words
#: it from its owner. A step persisted as not run inside a route ADscan offered
#: or executed carries one of these (``attack_graph_service`` enforces it at the
#: edge-status seam), so a route never reaches a client with a blank reason.
DECLARED_NOT_EXECUTED_REASONS: frozenset[str] = frozenset(
    {
        "excluded_by_scan_policy",
        REASON_DEPENDS_ON_POLICY_EXCLUDED,
        REASON_DEPENDS_ON_INCOMPLETE_STEP,
        REASON_OPERATOR_DECLINED,
        REASON_AWAITING_APPROVAL,
        "outside_engagement_scope",
        "reversal_not_proven",
        "authority_not_contacted",
        "revert_not_permitted",
        "local_admin_creation_off",
        "tier0_account_creation_off",
        "tier0_group_grant_off",
        "computer_account_creation_off",
        REASON_ASSESSMENT_START_CREDENTIAL,
        REASON_OBJECTIVE_REACHED,
        REASON_POST_COMPROMISE_ROUTE_LIMIT,
        REASON_POST_COMPROMISE_PHASE_OFF,
        REASON_NO_SOURCE_CREDENTIAL,
        REASON_NOT_AUTOMATED,
        REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT,
        REASON_GPO_BACKGROUND_REFRESH_DISABLED,
        REASON_GPO_TARGET_UNREACHABLE,
        REASON_RESERVED_CLEANUP_ACCOUNT,
        REASON_ESC_ACTOR_IS_TARGET,
    }
)
#: The reason recorded when a not-run step reaches the seam with none: the
#: declared "mapped, not run" reason, which the coverage gate still flags, so a
#: missing reason is visible (never a blank, never read as explained).
FALLBACK_NOT_EXECUTED_REASON = REASON_NOT_RUN_IN_ASSESSMENT
_NOT_EXECUTED_REASON_KEY = "not_executed_reason"


def is_declared_not_executed_reason(reason: Any) -> bool:
    """True for a declared not-executed reason (a ``depends_on_*`` form included)."""
    token = str(reason or "").strip().lower()
    return token in DECLARED_NOT_EXECUTED_REASONS or (
        token.startswith("depends_on_") and len(token) > len("depends_on_")
    )


def is_not_run_status(status: Any) -> bool:
    """True when ``status`` records a step that did not run."""
    return str(status or "").strip().lower() in _NOT_RUN


def missing_not_executed_reason(status: Any, *notes: Mapping[str, Any] | None) -> bool:
    """True when a not-run ``status`` carries no declared reason in any of ``notes``.

    ``notes`` are read in order (the incoming write first, then what the edge
    already carries), so a write that only adds a key to a noted edge passes.
    """
    if not is_not_run_status(status):
        return False
    for item in notes:
        if isinstance(item, Mapping) and is_declared_not_executed_reason(
            item.get(_NOT_EXECUTED_REASON_KEY)
        ):
            return False
    return True


# ── Reason labels this module owns ───────────────────────────────────────────
REASON_LABELS: dict[str, str] = {
    REASON_NO_SOURCE_CREDENTIAL: gettext_noop(
        "Not executed: ADscan did not hold a credential for the account that takes this step."
    ),
    REASON_ASSESSMENT_START_CREDENTIAL: gettext_noop(
        "Not executed: the assessment started with this account, so how an attacker "
        "would obtain it was mapped, not performed."
    ),
    REASON_OBJECTIVE_REACHED: gettext_noop(
        "Not executed: the scan policy stops once the domain is compromised."
    ),
    REASON_POST_COMPROMISE_ROUTE_LIMIT: gettext_noop(
        "Not validated: the scan policy limits how many routes are validated after the "
        "domain is compromised."
    ),
    REASON_POST_COMPROMISE_PHASE_OFF: gettext_noop(
        "Not executed: the scan policy does not validate routes after the domain is "
        "compromised."
    ),
    REASON_NOT_AUTOMATED: gettext_noop(
        "Not executed: ADscan does not automate this step in this run; the manual "
        "command validates it by hand."
    ),
    REASON_RESERVED_CLEANUP_ACCOUNT: gettext_noop(
        "Not executed: this step would act as the cleanup account, which ADscan keeps "
        "to undo its own changes and never acts as."
    ),
    REASON_ESC_ACTOR_IS_TARGET: gettext_noop(
        "Not executed: the account selected to run this step is already the privileged "
        "account it would impersonate, so the escalation was mapped, not performed."
    ),
}


def reason_label(reason: Any) -> str:
    """The label of a reason this module owns, in the active report language."""
    text = REASON_LABELS.get(str(reason or "").strip().lower())
    return gettext(text) if text else ""


# ── The GPO refresh-window client sentence (one SSOT) ─────────────────────────
# The GPOImmediateTask step waits for a computer to apply a planted Group Policy
# change. Whether it is not executed (the window is longer than the wait, or
# background refresh is disabled, or the computer is unreachable) or attempted
# (the window fit but the change was not observed), the ONE sentence the client
# reads is built here from the window the executor stamped onto the step, so the
# report and the web CTEM word the same numbers the same way. Translated at
# render through ``gettext`` / ``trn``.


def _window_phrase(interval: int, high: int) -> str:
    """``"90 to 120 minutes"`` or, when the offset is 0, ``"5 minutes"``."""
    if high <= interval:
        return trn("{n} minute", "{n} minutes", interval, n=interval)
    return gettext("{low} to {high} minutes").format(low=interval, high=high)


def _source_phrase(source: str) -> str:
    if str(source) == "configured":
        return gettext("set by your domain policy")
    return gettext("the Windows default")


def gpo_refresh_window_sentence(
    detail: Any, *, reason: Any, computer_label: str = ""
) -> str:
    """The client sentence for a GPO refresh-window outcome, or ``""``.

    ``detail`` is the window block the executor stamped on the step (see
    :data:`adscan_internal.services.gpo_refresh_window.WINDOW_DETAIL_KEY`); it
    carries the interval, the maximum offset, the wait ``cap_minutes`` and the
    source. ``reason`` is the not-executed token or the attempted reason code.
    """
    token = str(reason or "").strip().lower()
    data = detail if isinstance(detail, Mapping) else {}
    interval = int(data.get("interval_minutes") or 0)
    offset = int(data.get("max_offset_minutes") or 0)
    high = interval + offset
    cap = int(data.get("cap_minutes") or 0)
    window = _window_phrase(interval, high)
    cap_phrase = trn("{n} minute", "{n} minutes", cap, n=cap)

    if token == REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT:
        return gettext(
            "This computer applies Group Policy every {window}; ADscan waits at most "
            "{cap} for a change it can verify, so the step was not executed."
        ).format(window=window, cap=cap_phrase)
    if token == REASON_GPO_BACKGROUND_REFRESH_DISABLED:
        return gettext(
            "This computer's domain policy disables background Group Policy refresh, "
            "so a change applies only at restart; ADscan does not wait for a restart, "
            "so the step was not executed."
        )
    if token == REASON_GPO_TARGET_UNREACHABLE:
        return gettext(
            "ADscan could not reach {computer} from this network position, so it could "
            "not verify a Group Policy change and the step was not executed."
        ).format(computer=computer_label or gettext("the target computer"))
    source = _source_phrase(str(data.get("source") or ""))
    if token == _ReasonCode.GPO_REFRESH_NOT_OBSERVED_IN_WINDOW.value:
        # What ADscan's checks actually covered; an older workspace carries only
        # the cap, which is then the best statement of the wait.
        checked = _checked_phrase(data, fallback=cap_phrase)
        if data.get("force_triggered") is True:
            return gettext(
                "ADscan forced a Group Policy refresh on this computer, checked it for "
                "{checked} and did not observe the change."
            ).format(checked=checked)
        return gettext(
            "Group Policy on this computer applies within {window} ({source}); ADscan "
            "checked it for {checked} and did not observe the change."
        ).format(window=window, source=source, checked=checked)
    if token == _ReasonCode.GPO_CHECKS_ENDED_BEFORE_REFRESH_WINDOW.value:
        return gettext(
            "Group Policy on this computer applies within {window} ({source}); ADscan's "
            "checks covered {checked} of that window, so whether the change applied was "
            "not observed."
        ).format(window=window, source=source, checked=_checked_phrase(data, fallback=cap_phrase))
    if token == _ReasonCode.GPO_ACCOUNT_FOUND_AT_CLEANUP.value:
        return gettext(
            "ADscan did not see the change apply during the wait, but when it undid "
            "the change it found and removed the account the policy had created, so "
            "the policy did apply."
        )
    return ""


def _checked_phrase(data: Mapping[str, Any], *, fallback: str) -> str:
    """How long ADscan's checks really covered, from the stamped window detail."""
    raw = data.get("checked_through_minutes")
    if raw is None:
        return fallback
    try:
        minutes = int(raw)
    except (TypeError, ValueError):
        return fallback
    if minutes < 1:
        return gettext("less than a minute")
    return trn("{n} minute", "{n} minutes", minutes, n=minutes)


def forced_refresh_note(detail: Any) -> str:
    """The honest note when ADscan TRIGGERED the target's Group Policy refresh.

    Reads the window detail the executor stamped (``strategy == "force"`` and
    ``forced_by_assessment_account``). The proof (the attacker-written policy
    executed) is unchanged; this states only that ADscan triggered the refresh
    rather than waiting, with which kind of account, and that an attacker would
    wait the window. Returns ``""`` when the refresh was not forced.
    """
    data = detail if isinstance(detail, Mapping) else {}
    if str(data.get("strategy") or "") != "force":
        return ""
    # A refresh ADscan tried to force and could not is not a triggered refresh.
    # (An older workspace has no ``force_triggered`` key and keeps its wording.)
    if data.get("force_triggered") is False:
        return ""
    interval = int(data.get("interval_minutes") or 0)
    offset = int(data.get("max_offset_minutes") or 0)
    window = _window_phrase(interval, interval + offset)
    if bool(data.get("forced_by_assessment_account")):
        who = gettext("an account the assessment already controlled")
    else:
        who = gettext("the cleanup account")
    return gettext(
        "ADscan triggered this computer's Group Policy refresh with {who} rather than "
        "waiting; an attacker would wait up to {window} for the next refresh. The change "
        "that applied is the same."
    ).format(who=who, window=window)


# ── Where a partly validated route's gap sits ────────────────────────────────
_STRUCTURAL_RELATIONS = frozenset({"memberof", "contains", "trustedby"})
_PROVEN = PROVEN_STATUSES
_ATTEMPTED = FAILED_STATUSES
_NOT_RUN = frozenset({"", "discovered", "theoretical", "pending", "unknown", "not_executed"})

POSITION_ENTRY = "entry"
POSITION_MIDDLE = "middle"
POSITION_END = "end"

_GAP_SENTENCES: dict[str, str] = {
    POSITION_ENTRY: gettext_noop(
        "ADscan proved this route from its second step to the end. The first step was "
        "not proven."
    ),
    # The step number and its reason follow (``_gap_detail``).
    POSITION_MIDDLE: gettext_noop(
        "ADscan proved part of this route, but did not walk it end to end."
    ),
    POSITION_END: gettext_noop(
        "ADscan proved the start of this route, but did not walk it to full domain "
        "compromise."
    ),
}
#: The end-position sentence for a route that does not end at the domain: it is
#: worded by the route's own class, never as a walk "to full domain compromise"
#: (a Tier 0 foothold route reaches a Tier 0 asset, control pending).
_END_SENTENCE_BY_CLASS: dict[str, str] = {
    "tier0_foothold": gettext_noop(
        "ADscan proved the start of this route, but did not walk it to the Tier 0 asset "
        "it reaches."
    ),
}
_END_SENTENCE_NOT_DOMAIN = gettext_noop(
    "ADscan proved the start of this route, but did not walk it to its end."
)
#: Classes whose routes end at the domain (or a Tier 0 principal one step from
#: it), where "full domain compromise" is the honest end.
_DOMAIN_END_CLASSES = frozenset({"", "domain_breaker", "tier0_control"})
_START_CREDENTIAL_SENTENCE = gettext_noop(
    "Proven from the account supplied for this assessment to the end of the route. The "
    "first step, how an attacker would obtain that account, was mapped and not performed."
)
_GENERIC_PARTIAL_SENTENCE = gettext_noop(
    "ADscan proved part of this route, but did not walk it end to end."
)
#: Not run because the credential it obtains was already held: the walk went on.
_NOT_NEEDED_REASON = "credential_already_held"
_CONTINUED_WITH_HELD_SENTENCE = gettext_noop(
    "ADscan continued the route from there with the credential it already held."
)
_PROVEN_ELSEWHERE_SENTENCE = gettext_noop(
    "The proven steps after it used access ADscan obtained through another route."
)
#: ``reason`` of a route every step of which ran, one of them with a credential
#: another route produced (``route_step_actor.ROUTE_FOREIGN_MATERIAL_KEY``).
REASON_FOREIGN_MATERIAL = "foreign_material"
_FOREIGN_MATERIAL_LAST_STEP_SENTENCE = gettext_noop(
    "Every step of this route ran, but its last step was confirmed with a credential "
    "ADscan obtained through another route, so the route is not counted as validated "
    "end to end."
)


def _foreign_material_step(real: list[tuple[int, Mapping[str, Any]]]) -> int:
    """The number of the first step that ran with another route's credential (0: none)."""
    for number, step in real:
        details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
        entry = details.get("acted_as")
        if isinstance(entry, Mapping) and entry.get("own_material") is False:
            return number
    return 0


def _as_sentence(text: str) -> str:
    """``text`` ending in sentence punctuation (a chip label may not)."""
    value = str(text or "").strip()
    if not value or value[-1] in ".!?。！？":
        return value
    return value + ("。" if any("\u4e00" <= ch <= "\u9fff" for ch in value) else ".")


def _gap_reason_label(reason: str, details: Mapping[str, Any]) -> str:
    """The chip label of the step a gap starts at, in the active report language.

    The same label the step's chip draws (``annotate.step_reason_chip``), so the
    sentence and the chip never word the reason differently. ``""`` when the step
    draws no chip (simply mapped, or attempted).
    """
    if not reason or reason in {"attempted", REASON_NOT_RUN_IN_ASSESSMENT}:
        return ""
    # Lazy: ``annotate`` imports this module at load time.
    from adscan_core.scan_policy.annotate import step_reason_chip  # noqa: PLC0415

    label = step_reason_chip(details)
    if not label:
        from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
            DECLINED_REASONS,
            NOT_NEEDED_REASONS,
            declined_reason,
        )

        entry = (
            NOT_NEEDED_REASONS.get(reason)
            or DECLINED_REASONS.get(declined_reason(details) or reason)
            or {}
        )
        label = str(entry.get("label") or "")
    if not label:
        return ""
    # A stored label is English; one a render re-derived is already translated.
    return label if is_translation(label) else gettext(label)


def _gap_detail(
    *,
    position: str,
    reason: str,
    step_number: int,
    details: Mapping[str, Any],
    proven_after_gap: bool,
) -> list[str]:
    """The sentences after the position sentence: why the step did not run, and
    where the later proven steps' access came from."""
    parts: list[str] = []
    if reason == "attempted":
        parts.append(tr("Step {n} ran and did not complete.", n=step_number))
    else:
        label = _gap_reason_label(reason, details)
        if position != POSITION_ENTRY:
            parts.append(tr("Step {n} did not run.", n=step_number))
        if label:
            parts.append(_as_sentence(label))
    if not proven_after_gap:
        return parts
    if reason == _NOT_NEEDED_REASON:
        parts.append(gettext(_CONTINUED_WITH_HELD_SENTENCE))
    elif reason != REASON_ASSESSMENT_START_CREDENTIAL:
        parts.append(gettext(_PROVEN_ELSEWHERE_SENTENCE))
    return parts


#: The chip ``annotate.step_reason_chip`` draws beside a step the scan policy
#: excluded (``annotate.NOT_EXECUTED_BY_POLICY_LABEL``), stored in English on the
#: step and translated on read. Declared here, in a module the extractor scans,
#: so its translation is registered (annotate is not in the i18n scope). A
#: parity test locks it equal to the annotate constant.
POLICY_EXCLUSION_CHIP = gettext_noop("Not executed: your scan policy excludes it.")


def route_execution_gap(record: Any) -> dict[str, Any]:
    """Where a route's unproven steps sit and why, from its (annotated) steps.

    Returns ``{"position", "reason", "reason_label", "proven_elsewhere",
    "first_unproven_step", "proven_steps", "steps", "sentence"}``; ``position``
    is ``""`` for a route every step of which ran, or none did. ``reason`` is the
    not-executed reason of the first step that did not run
    (``details.not_executed_reason``), or ``attempted`` when the first unproven
    step ran and did not complete; ``reason_label`` is that step's chip label.
    ``proven_elsewhere`` is True when steps after the gap were proven with
    access obtained through another route (see the module doc). Read after
    :func:`adscan_core.scan_policy.annotate.annotate_policy_exclusions` so the
    reason is there. Never raises.
    """
    empty = {
        "position": "",
        "reason": "",
        "reason_label": "",
        "proven_elsewhere": False,
        "first_unproven_step": 0,
        "proven_steps": 0,
        "steps": 0,
        "sentence": "",
    }
    if not isinstance(record, Mapping):
        return empty
    steps = record.get("steps")
    if not isinstance(steps, list):
        return empty
    real: list[tuple[int, Mapping[str, Any]]] = []
    for position, step in enumerate(steps, start=1):
        if not isinstance(step, Mapping):
            continue
        relation = str(step.get("action") or step.get("relation") or "").strip().lower()
        status = str(step.get("status") or "").strip().lower()
        if relation in _STRUCTURAL_RELATIONS or status == "structural":
            continue
        real.append((int(step.get("step") or position), step))
    if not real:
        return empty
    proven = [str(s.get("status") or "").strip().lower() in _PROVEN for _, s in real]
    out = dict(empty, steps=len(real), proven_steps=sum(proven))
    if all(proven):
        # Every step ran. The route is still partial when one of them was confirmed
        # with a credential another route produced: that is its reason.
        foreign_step = _foreign_material_step(real)
        if foreign_step:
            if foreign_step == real[-1][0]:
                sentence = gettext(_FOREIGN_MATERIAL_LAST_STEP_SENTENCE)
            else:
                sentence = tr(
                    "Every step of this route ran, but step {n} was confirmed with a "
                    "credential ADscan obtained through another route, so the route is "
                    "not counted as validated end to end.",
                    n=foreign_step,
                )
            out.update(
                reason=REASON_FOREIGN_MATERIAL,
                first_unproven_step=foreign_step,
                sentence=sentence,
            )
        return out
    if not any(proven):
        return out
    first_gap = proven.index(False)
    last_proven = max(i for i, ok in enumerate(proven) if ok)
    index, step = real[first_gap]
    status = str(step.get("status") or "").strip().lower()
    details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
    reason = (
        "attempted"
        if status in _ATTEMPTED
        else str(details.get("not_executed_reason") or "").strip().lower()
    )
    if first_gap == 0 and all(proven[1:]):
        position = POSITION_ENTRY
    elif first_gap > last_proven:
        position = POSITION_END
    else:
        # A gap with proven steps after it, or several gaps.
        position = POSITION_MIDDLE
    proven_after_gap = any(proven[first_gap + 1 :])
    proven_elsewhere = proven_after_gap and reason not in {
        _NOT_NEEDED_REASON,
        REASON_ASSESSMENT_START_CREDENTIAL,
    }
    if position == POSITION_ENTRY and reason == REASON_ASSESSMENT_START_CREDENTIAL:
        sentence = gettext(_START_CREDENTIAL_SENTENCE)
    else:
        lead = gettext(_GAP_SENTENCES[position])
        if position == POSITION_END:
            route_class = str(record.get("compromise_class") or "").strip().lower()
            if route_class not in _DOMAIN_END_CLASSES:
                lead = gettext(_END_SENTENCE_BY_CLASS.get(route_class, _END_SENTENCE_NOT_DOMAIN))
        sentence = join_sentences(
            [
                lead,
                *_gap_detail(
                    position=position,
                    reason=reason,
                    step_number=index,
                    details=details,
                    proven_after_gap=proven_after_gap,
                ),
            ]
        )
    out.update(
        position=position,
        reason=reason,
        reason_label=_gap_reason_label(reason, details),
        proven_elsewhere=proven_elsewhere,
        first_unproven_step=index,
        sentence=sentence,
    )
    return out


def partial_route_sentence(record: Any) -> str:
    """The one sentence a surface prints for a partly validated route."""
    gap = route_execution_gap(record)
    return gap["sentence"] or gettext(_GENERIC_PARTIAL_SENTENCE)


__all__ = (
    "POSITION_END",
    "POSITION_ENTRY",
    "POSITION_MIDDLE",
    "POLICY_EXCLUSION_CHIP",
    "POST_COMPROMISE_KEY",
    "REASON_FOREIGN_MATERIAL",
    "REASON_LABELS",
    "STATES",
    "STATE_NOT_COMPROMISED",
    "STATE_NOT_RUN",
    "STATE_OBJECTIVE_REACHED",
    "STATE_PHASE_DISABLED",
    "STATE_RAN",
    "build_post_compromise_record",
    "forced_refresh_note",
    "gpo_refresh_window_sentence",
    "partial_route_sentence",
    "post_compromise_statement",
    "reason_label",
    "route_execution_gap",
    "route_signature",
)
