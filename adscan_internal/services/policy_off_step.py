"""The interactive seam for a route step the scan policy keeps off.

The decision itself is :func:`adscan_core.scan_policy.live_enable.decide_policy_off_step`
(ask, stop or run, from the check's provenance). This module is the ONE place a
policy-off step can be switched on during a scan: it asks the operator of an
interactive ``adscan start``, persists the answer in the workspace policy the
way ``policy include`` / ``policy exclude`` save it, records who and when, and
re-resolves the policy for the rest of the run. Nothing else enables a check
live; a structural test keeps it so (``test_policy_off_step_single_seam.py``).

An unattended run (``adscan ci``, ``adscan execute``, the web worker) and an
interactive auto mode never reach a question: :func:`live_enable_interactive`
is False there and the policy stays a hard stop.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from datetime import datetime, timezone
from typing import Any, Mapping

from rich.markup import escape

from adscan_core import telemetry
from adscan_core.rich_output import (
    print_exception,
    print_info,
    print_info_debug,
    print_success,
    print_warning,
    questionary_select_index,
)
from adscan_core.scan_policy import gate
from adscan_core.scan_policy.live_enable import (
    ANSWER_CHANGE,
    ANSWER_KEEP_OFF,
    ANSWER_LABELS,
    ANSWER_NOT_NOW,
    ANSWER_TURN_ON,
    ANSWERS,
    DEFAULT_ANSWER,
    LIVE_ASK,
    LIVE_CHANGE_TURNED_ON,
    LIVE_RUN,
    LIVE_STOP,
    OFF_INHERITED,
    OFF_NONE,
    PolicyOffDecision,
    ask_note,
    ask_question,
    check_off_state,
    decide_policy_off_step,
    definition_with_switches,
    listing_stop_label,
    not_now_line,
    stop_line,
)
from adscan_core.scan_policy.registry import CheckRegistry, load_registry

#: This run's live policy answers, oldest first (the coverage block reads them).
ATTR_LIVE_CHANGES = "_scan_policy_live_changes"

#: Readiness meta stamped on a route whose first pending step is off by default
#: and can be turned on from the route list (interactive ``start`` only).
META_LIVE_ENABLE_KEY = "scan_policy_live_enable"
#: Readiness meta: the route-list label naming where the policy stops the route.
META_POLICY_STOP_LABEL_KEY = "scan_policy_stop_label"


def _registry(shell: Any) -> CheckRegistry:
    reg = getattr(shell, "scan_policy_registry", None)
    return reg if isinstance(reg, CheckRegistry) else load_registry()


def live_enable_interactive(shell: Any) -> bool:
    """True only in an interactive ``adscan start`` with a person at the terminal."""
    try:
        from adscan_core.scan_policy.execution import (  # noqa: PLC0415
            ENTRY_INTERACTIVE,
            run_entry,
        )
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        return run_entry(shell) == ENTRY_INTERACTIVE and not is_non_interactive(shell)
    except Exception as exc:  # noqa: BLE001 - unknown means unattended: never ask
        telemetry.capture_exception(exc)
        return False


def step_policy_off_decision(
    shell: Any, step: Mapping[str, Any], *, domain: str, in_scope: bool = True
) -> PolicyOffDecision:
    """The ask / stop / run decision for one route step (target kind aware)."""
    from adscan_internal.services import scan_policy_enforcement  # noqa: PLC0415

    policy = gate.active_policy(shell)
    if policy is None or not isinstance(step, Mapping):
        return PolicyOffDecision(LIVE_RUN, OFF_NONE)
    verdict = scan_policy_enforcement.step_verdict(shell, dict(step), domain=domain)
    if not verdict.excluded:
        return PolicyOffDecision(LIVE_RUN, OFF_NONE)
    check_ids = tuple(verdict.check_ids) or (
        scan_policy_enforcement.check_id_for(shell, relation=str(step.get("action") or "")),
    )
    if not hasattr(policy, "dependency_excluded"):
        # A fail-closed stand-in, not a policy anyone resolved: never asked.
        return PolicyOffDecision(LIVE_STOP, "locked", check_ids)
    return decide_policy_off_step(
        policy,
        check_ids,
        interactive=live_enable_interactive(shell),
        in_scope=in_scope,
        registry=_registry(shell),
    )


def route_stop_label(shell: Any, *, position: int, decision: PolicyOffDecision) -> str:
    """The route-list label for a route the policy stops at ``position``."""
    from adscan_internal.services import scan_policy_enforcement  # noqa: PLC0415

    ids = [decision.ask_check_id] if decision.ask_check_id else list(decision.check_ids)
    title = scan_policy_enforcement.titles_for(shell, ids)
    if ids and all(scan_policy_enforcement.cleanup_dependent_entry(shell, i) for i in ids):
        from adscan_core.scan_policy.cleanup_dependent import (  # noqa: PLC0415
            cleanup_stop_label,
        )

        return cleanup_stop_label(position, title)
    return listing_stop_label(position, title, decision.provenance)


def _selector_for(reg: CheckRegistry, check_id: str) -> str:
    check = reg.get(check_id)
    if check is None:
        return ""
    if check.selectable and not check.is_paired_detection:
        return check.check_id
    return f"family:{check.family}" if check.family else ""


def _apply_definition(shell: Any, definition: Any) -> Any:
    from adscan_internal.services.scan_controls import (  # noqa: PLC0415
        SOURCE_REPL,
        adopt_policy,
    )

    return adopt_policy(shell, definition, source=SOURCE_REPL)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _operator() -> str:
    try:
        from adscan_core.pal.process import current_user_name  # noqa: PLC0415

        return str(current_user_name() or "operator")
    except Exception:  # noqa: BLE001 - the record names the operator role then
        return "operator"


def _record(shell: Any, entry: dict[str, Any]) -> None:
    recorded = getattr(shell, ATTR_LIVE_CHANGES, None)
    if not isinstance(recorded, list):
        recorded = []
        try:
            setattr(shell, ATTR_LIVE_CHANGES, recorded)
        except Exception:  # noqa: BLE001 - the workspace file still records it
            pass
    recorded.append(entry)
    try:
        from adscan_internal.services.scan_controls import (  # noqa: PLC0415
            record_live_policy_change,
        )

        record_live_policy_change(getattr(shell, "current_workspace_dir", None), entry)
    except Exception as exc:  # noqa: BLE001 - the session list still has it
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def live_policy_changes(shell: Any) -> list[dict[str, Any]]:
    """This run's live policy answers, oldest first."""
    recorded = getattr(shell, ATTR_LIVE_CHANGES, None)
    return [dict(e) for e in recorded if isinstance(e, Mapping)] if isinstance(recorded, list) else []


def apply_policy_off_answer(
    shell: Any, decision: PolicyOffDecision, answer: str
) -> bool:
    """Persist one answer. Returns True when the step now runs.

    ``turn_on`` switches the checks of :attr:`PolicyOffDecision.enable_ids` on
    explicitly; ``keep_off`` switches every default-off check of the step off
    explicitly; ``not_now`` changes nothing and is asked again next time.
    """
    if answer not in (ANSWER_TURN_ON, ANSWER_KEEP_OFF):
        return False
    policy = gate.active_policy(shell)
    definition = getattr(policy, "definition", None)
    if definition is None:
        return False
    reg = _registry(shell)
    if answer == ANSWER_TURN_ON:
        ids = list(decision.enable_ids) or [decision.ask_check_id]
        selectors = [s for s in (_selector_for(reg, cid) for cid in ids) if s]
        new_definition = definition_with_switches(definition, include=selectors)
    else:
        ids = [
            cid
            for cid in decision.check_ids
            if check_off_state(policy, cid, reg).provenance == OFF_INHERITED
        ] or [decision.ask_check_id]
        selectors = [s for s in (_selector_for(reg, cid) for cid in ids) if s]
        new_definition = definition_with_switches(definition, exclude=selectors)
    if not selectors:
        return False
    resolved = _apply_definition(shell, new_definition)
    titles = [
        (reg.get(cid).title if reg.get(cid) is not None else cid) for cid in ids
    ]
    _record(
        shell,
        {
            "check_id": decision.ask_check_id or ids[0],
            "check_ids": ids,
            "titles": titles,
            "change": ANSWER_CHANGE[answer],
            "by": _operator(),
            "at": _now(),
        },
    )
    if answer == ANSWER_TURN_ON:
        _forget_skip_notice(shell, decision.check_ids)
        runs = resolved is not None and (decision.ask_check_id or ids[0]) in getattr(
            resolved, "effective_ids", frozenset()
        )
        print_info_debug(
            "scan-policy live enable: "
            f"checks={','.join(ids)} effective={runs}"
        )
        return bool(runs)
    return False


def _forget_skip_notice(shell: Any, check_ids: tuple[str, ...]) -> None:
    """A check the operator turned on is no longer recapped as skipped."""
    try:
        from adscan_internal.services.scan_policy_notice import (  # noqa: PLC0415
            forget_policy_skip,
        )

        forget_policy_skip(shell, check_ids)
    except Exception as exc:  # noqa: BLE001 - wording only
        telemetry.capture_exception(exc)


def _ask(shell: Any, *, card: dict[str, Any]) -> str:
    """Render the card and ask the three-way question. Never raises."""
    try:
        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            render_step_card,
        )

        render_step_card(card)
    except Exception as exc:  # noqa: BLE001 - the question still gets asked
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    options = [ANSWER_LABELS[a] for a in ANSWERS]
    idx = _prompt_events.ask_as("policy_off_step.ask", questionary_select_index)(
        title=ask_question(int(card.get("position") or 0), int(card.get("total") or 0)),
        options=options,
        default_idx=ANSWERS.index(DEFAULT_ANSWER),
        shell=shell,
    )
    if idx is None or not 0 <= idx < len(ANSWERS):
        return DEFAULT_ANSWER
    return ANSWERS[idx]


def _card(
    shell: Any,
    *,
    step: Mapping[str, Any],
    step_index: int,
    domain: str,
    note: str,
    position: int,
    total: int,
) -> dict[str, Any]:
    """The step card the operator approves, from the active run when there is one."""
    from adscan_core.reporting.attack_path_step_walk import build_step_card  # noqa: PLC0415
    from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
        get_active_execution_run,
    )

    run = get_active_execution_run(shell)
    if run is not None:
        card = run.step_card(step_index, note=note)
        if card:
            return card
    details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
    action = str(step.get("action") or "")
    try:
        from adscan_internal.services.attack_step_catalog import (  # noqa: PLC0415
            relation_dispatch_key,
        )

        relation_key = relation_dispatch_key(action)
    except Exception:  # noqa: BLE001
        relation_key = action.strip().lower()
    from_label = str((details or {}).get("from") or "")
    to_label = str((details or {}).get("to") or "")
    try:
        from adscan_core.path_offer import display_label  # noqa: PLC0415

        from_label = display_label(from_label, domain) or from_label
        to_label = display_label(to_label, domain) or to_label
    except Exception:  # noqa: BLE001 - display only
        pass
    return build_step_card(
        position=position or step_index,
        total=total,
        relation=action,
        relation_key=relation_key,
        technique=action,
        relation_label=action,
        from_display=from_label,
        to_display=to_label,
        note=note,
    )


def settle_policy_off_step(
    shell: Any,
    *,
    step: Mapping[str, Any],
    step_index: int,
    domain: str,
    in_scope: bool,
    position: int = 0,
    total: int = 0,
) -> bool:
    """THE seam the walk calls for a step the policy keeps off.

    Returns True when the step may now run (the operator turned it on, and the
    run counts that answer as the step's approval). False means the caller
    refuses the step as before: explicit and locked steps get one "Stopped"
    line in an interactive run; "Not now" and "Keep it off" stop the route too.
    Never raises.
    """
    try:
        decision = step_policy_off_decision(shell, step, domain=domain, in_scope=in_scope)
        if decision.action == LIVE_RUN:
            return True
        from adscan_internal.services import scan_policy_enforcement  # noqa: PLC0415

        title = scan_policy_enforcement.titles_for(
            shell, [decision.ask_check_id] if decision.ask_check_id else list(decision.check_ids)
        )
        if decision.action != LIVE_ASK:
            if live_enable_interactive(shell):
                print_info(escape(stop_line(title, decision.provenance)))
            return False
        reg = _registry(shell)
        enable_titles = [
            (reg.get(cid).title if reg.get(cid) is not None else cid)
            for cid in decision.enable_ids
        ]
        from adscan_core.scan_policy.policy import policy_display_name  # noqa: PLC0415

        policy = gate.active_policy(shell)
        note = ask_note(
            policy_display_name(policy.definition), decision.reasons, enable_titles
        )
        card = _card(
            shell,
            step=step,
            step_index=step_index,
            domain=domain,
            note=note,
            position=position,
            total=total,
        )
        answer = _ask(shell, card=card)
        if answer == ANSWER_NOT_NOW:
            print_info(escape(not_now_line(title)))
            return False
        enabled = apply_policy_off_answer(shell, decision, answer)
        if answer == ANSWER_KEEP_OFF:
            print_info(
                f"{escape(title)} stays off in this workspace's scan policy. ADscan will not "
                "ask about it again; turn it on with 'policy include' if you change your mind."
            )
            return False
        if not enabled:
            print_warning(
                f"{escape(title)} is still off after the change, so the route stops here. "
                "Run 'policy show' to see what keeps it off."
            )
            return False
        print_success(
            f"{escape(title)} is now on in this workspace's scan policy. The route continues."
        )
        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            get_active_execution_run,
        )

        run = get_active_execution_run(shell)
        if run is not None:
            run.preapprove_step(step_index, card)
        return True
    except Exception as exc:  # noqa: BLE001 - a broken question stops the route
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def turned_on_live(shell: Any) -> list[dict[str, Any]]:
    """This run's "turned on" answers (the coverage block states them)."""
    return [c for c in live_policy_changes(shell) if c.get("change") == LIVE_CHANGE_TURNED_ON]


__all__ = [
    "ATTR_LIVE_CHANGES",
    "META_LIVE_ENABLE_KEY",
    "META_POLICY_STOP_LABEL_KEY",
    "apply_policy_off_answer",
    "live_enable_interactive",
    "live_policy_changes",
    "route_stop_label",
    "settle_policy_off_step",
    "step_policy_off_decision",
    "turned_on_live",
]
