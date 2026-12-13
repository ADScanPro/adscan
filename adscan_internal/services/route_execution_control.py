"""Scan control for attack-route execution: the route phase and each route.

Executing attack routes is the longest part of a full assessment (the
post-compromise phase alone ran for more than half an hour on 2026-11-30), and
until this module it ran outside every long step of the scan control plane: the
web's "Skip current step" had no step to act on, "Skip phase" was aimed at the
phase before it, and the console's "current step" kept showing that earlier
phase. This module is the one place the route executor talks to the control
plane (``adscan_core.scan_control``, design
``docs/superpowers/specs/2026-11-12-scan-control-plane-design.md``):

* :func:`routes_step` opens ONE long step around an offer of routes (unit
  ``routes``), so the console shows "Validating remaining routes: 7 of 23
  routes" and a stop is checked between routes.
* :func:`route_step` opens one long step per executed route (unit ``steps``),
  nested in it, so "Skip current step" ends THIS route at the next boundary
  between its steps and the scan moves on to the next route.

What each action does while routes run (founder brief, 2026-11-30):

* ``skip_step``: the route in progress stops before its next step; the next
  route starts. Only that route's unrun steps are recorded as the operator's.
* ``skip_phase``: no further route starts, the route in progress stops before
  its next step, and the scan continues with the next phase (the report).
* ``abort_scan``: unchanged, the scan stops at the next boundary.

The route selector's own skip option in the post-compromise phase ("Run no more
routes", :func:`selector_skip_ends_route_validation`) is none of these: it is the
operator's answer to the offer, so the route loop ends, the routes left carry the
operator's reason, and the rest of the phase runs. It never cuts the phase.

A step that already changed the directory is never left half done: a stop is
only ever observed BETWEEN steps, and the route's own ``finally`` (the deferred
reverts drained by :func:`adscan_internal.cli.attack_path_execution.
execute_selected_attack_path`) runs on every way out, a stop included.

Every route and step a stop left unrun carries the operator's reason
(``operator_declined``, with who asked and when), written through the operator
decision SSOT (:mod:`adscan_internal.services.operator_decisions`), so the
report, the web and ``scripts/check_step_execution_coverage.py`` read the same
"Not executed: the operator chose not to run it."
"""

from __future__ import annotations

import contextlib
import itertools
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info, print_info_debug
from adscan_core.scan_control import ControlAction, ControlRequest, StepScope, scan_control

#: Step id of the long step around an offer of routes.
ROUTES_STEP_ID = "attack_route_validation"
#: Prefix of the per-route step ids (each route gets a unique id, so a stale
#: "skip this step" aimed at a finished route never lands on the next one).
ROUTE_STEP_PREFIX = "attack_route_"
#: The post-compromise phase (``scan_phases.post_compromise_validation``).
POST_COMPROMISE_PHASE_ID = "post_compromise_validation"

_ROUTE_COUNTER = itertools.count(1)


def routes_step_label(phase_id: str | None = None) -> str:
    """The client-safe label of the route-offer step for the phase in progress."""
    phase = scan_control().phase_id if phase_id is None else str(phase_id or "")
    if phase == POST_COMPROMISE_PHASE_ID:
        return "Validating remaining routes"
    return "Validating attack routes"


@contextlib.contextmanager
def routes_step(*, domain: str, total: int | None) -> Iterator[StepScope]:
    """Open the long step around one offer of routes (unit ``routes``).

    Records a stop as a coverage gap only for a ``skip_phase`` or an abort; a
    ``skip_step`` aimed at it ends the offer like a ``skip_phase`` would, and
    is recorded the same way (the operator ended the route validation).
    """
    with scan_control().step(
        ROUTES_STEP_ID,
        label=routes_step_label(),
        long=True,
        unit="routes",
        total=total,
        domain=domain,
    ) as scope:
        yield scope


def current_routes_step() -> StepScope | None:
    """The innermost open route-offer step, ``None`` outside an offer."""
    for scope in reversed(scan_control().open_steps()):
        if scope.step_id == ROUTES_STEP_ID:
            return scope
    return None


def _route_label() -> str:
    """``Validating remaining routes, route 7 of 23`` (console and report)."""
    outer = current_routes_step()
    if outer is None:
        return "Attack route"
    if outer.total and outer.done:
        return f"{outer.label}, route {outer.done} of {outer.total}"
    return outer.label


@contextlib.contextmanager
def route_step(*, domain: str, total_steps: int | None) -> Iterator[StepScope]:
    """Open the long step of one executed route (unit ``steps``).

    Only a ``skip_step`` aimed at THIS route is recorded by the route's own
    scope; a ``skip_phase`` or an abort is recorded once, by the enclosing
    route-offer step (with its "N of M routes"), or by the phase boundary.
    """
    step_id = f"{ROUTE_STEP_PREFIX}{next(_ROUTE_COUNTER)}"
    with scan_control().step(
        step_id,
        label=_route_label(),
        long=True,
        unit="steps",
        total=total_steps,
        domain=domain,
    ) as scope:
        try:
            yield scope
        finally:
            if scope.stopped and scope.stop_action != ControlAction.SKIP_STEP:
                scope.record_gap = False


def stop_requested_for_routes(scope: StepScope | None) -> bool:
    """Whether the route offer must start no further route (cheap; never raises)."""
    if scope is None:
        return False
    try:
        return scope.should_stop()
    except Exception as exc:  # noqa: BLE001 - a broken check never stops the scan
        telemetry.capture_exception(exc)
        return False


def current_stop_request() -> ControlRequest | None:
    """The request that stopped the innermost step, ``None`` when none did."""
    control = scan_control()
    step = control.current_step()
    if step is not None and step.stop_request is not None:
        return step.stop_request
    return control.abort_request()


def _iso(epoch: float | None) -> str:
    try:
        moment = datetime.fromtimestamp(float(epoch), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        moment = datetime.now(timezone.utc)
    return moment.replace(microsecond=0).isoformat()


def decision_for_stop(request: ControlRequest | None) -> Any:
    """The operator decision a control-plane stop stands for (who and when)."""
    from adscan_core.scan_policy.execution import REASON_OPERATOR_DECLINED  # noqa: PLC0415
    from adscan_internal.services.operator_decisions import OperatorDecision  # noqa: PLC0415

    return OperatorDecision(
        reason=REASON_OPERATOR_DECLINED,
        declined_by=str(getattr(request, "requested_by", "") or "").strip(),
        declined_at=_iso(getattr(request, "created_at", None)),
    )


def record_route_stopped(
    shell: Any, *, domain: str, summary: Mapping[str, Any], request: ControlRequest | None
) -> int:
    """Note the operator's reason on the not-yet-run steps of a stopped route.

    The first unrun step is the one the stop landed on; every later one waited
    on it ("depends on a step the operator chose not to run"). Never raises.
    """
    try:
        from adscan_internal.services.operator_decisions import (  # noqa: PLC0415
            record_operator_decision,
        )

        return record_operator_decision(
            shell, domain=domain, summary=summary, decision=decision_for_stop(request)
        )
    except Exception as exc:  # noqa: BLE001 - the record never breaks the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def record_routes_not_started(
    shell: Any,
    *,
    domain: str,
    routes: Iterable[Mapping[str, Any]],
    decision: Any,
) -> int:
    """Note the operator's reason on the routes a stop kept from starting.

    Each route's first unrun step is the decided one, every later step depends
    on it. An edge shared by several routes is written once, as decided when it
    is the first unrun step of any of them. Returns how many edges were written.
    Never raises.
    """
    try:
        from adscan_core.scan_policy.annotate import status_is_not_run  # noqa: PLC0415
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            update_edge_status_by_labels,
        )
        from adscan_internal.services.operator_decisions import (  # noqa: PLC0415
            route_step_edges,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0

    # One answer for every route left: it never replaces a decision the
    # operator took earlier about one of those steps (``annotate.NOTE_DECISION_BULK_KEY``).
    mark_bulk = getattr(decision, "over_several_routes", None)
    if callable(mark_bulk):
        decision = mark_bulk()
    edges: dict[tuple[str, str, str], tuple[str, bool]] = {}
    order: list[tuple[str, str, str]] = []
    for route in routes or ():
        if not isinstance(route, Mapping):
            continue
        first = True
        for _index, from_label, relation, to_label, status in route_step_edges(route):
            if not (from_label and relation and to_label) or not status_is_not_run(status):
                continue
            key = (from_label, relation, to_label)
            dependent = not first
            first = False
            if key in edges:
                prior_status, prior_dependent = edges[key]
                edges[key] = (prior_status, prior_dependent and dependent)
                continue
            edges[key] = (status, dependent)
            order.append(key)

    written = 0
    for key in order:
        status, dependent = edges[key]
        from_label, relation, to_label = key
        try:
            update_edge_status_by_labels(
                shell,
                domain,
                from_label=from_label,
                relation=relation,
                to_label=to_label,
                status=str(status or "theoretical").strip().lower() or "theoretical",
                notes=decision.notes(dependent=dependent),
            )
            written += 1
        except Exception as exc:  # noqa: BLE001 - one edge never breaks the record
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    print_info_debug(f"route control: operator stop recorded on {written} step(s)")
    return written


def announce_routes_not_started(
    count: int, *, phase_skipped: bool, operator_ended: bool = False
) -> None:
    """The operator line when a stop, or the operator's answer, kept routes from starting.

    ``operator_ended``: the operator answered the post-compromise route offer with
    "Run no more routes". That is a decision on the routes left, not a stop of the
    phase: the scan goes on with the rest of the phase and its report.
    """
    if operator_ended:
        if count <= 0:
            print_info("You chose to run no more routes. The scan continues with its report.")
            return
        noun = "route was" if count == 1 else "routes were"
        print_info(
            f"You chose to run no more routes: {count} more {noun} not validated, and the "
            "report lists each as not run by your decision. The scan continues with its report."
        )
        return
    if count <= 0:
        print_info("Route validation stopped by the operator.")
        return
    noun = "route was" if count == 1 else "routes were"
    tail = " The scan continues with the next phase." if phase_skipped else ""
    print_info(
        f"Route validation stopped by the operator: {count} more {noun} not validated "
        f"and the report states it.{tail}"
    )


SKIP_ENDS_ROUTES_LABEL = "Run no more routes"
SKIP_ENDS_ROUTES_HINT = (
    "Ends route validation and moves on to the report. "
    "The routes left are listed as not run by your decision."
)
SKIP_DECLINES_OFFER_LABEL = "Don't run a route now"
SKIP_DECLINES_OFFER_HINT = "The scan continues. You may be offered routes again later."


def selector_skip_ends_route_validation() -> bool:
    """True when the route selector's skip option ends the route validation.

    That is the route offer of the post-compromise phase (``scan_phases.
    post_compromise_validation``) inside a scan. Its "Run no more routes" is the
    operator's DECISION on the routes left, recorded on each of them through the
    operator-decision SSOT. It is deliberately NOT a control-plane stop: a
    ``skip_phase`` would also skip the work that follows the route loop in the
    same phase and declare the phase cut short (2026-12-03, a real appliance run
    lost the remediation inventory and read "Exposure Validation was cut short").
    The platform's own "Skip phase" keeps cutting the phase. Registers nothing.
    Never raises.
    """
    try:
        control = scan_control()
        return bool(control.in_scan() and control.phase_id == POST_COMPROMISE_PHASE_ID)
    except Exception:  # noqa: BLE001 - the answer must never break the offer
        return False


def selector_skip_wording(ends_route_validation: bool | None = None) -> tuple[str, str]:
    """(label, one-line hint) of the route selector's skip option, by what it does.

    Single source of the wording: the CLI prints it and the web console shows the
    same text from the relayed request.
    """
    if ends_route_validation is None:
        ends_route_validation = selector_skip_ends_route_validation()
    if ends_route_validation:
        return SKIP_ENDS_ROUTES_LABEL, SKIP_ENDS_ROUTES_HINT
    return SKIP_DECLINES_OFFER_LABEL, SKIP_DECLINES_OFFER_HINT


__all__ = [
    "POST_COMPROMISE_PHASE_ID",
    "ROUTES_STEP_ID",
    "ROUTE_STEP_PREFIX",
    "announce_routes_not_started",
    "current_routes_step",
    "current_stop_request",
    "decision_for_stop",
    "record_route_stopped",
    "record_routes_not_started",
    "route_step",
    "routes_step",
    "routes_step_label",
    "selector_skip_ends_route_validation",
    "selector_skip_wording",
    "SKIP_DECLINES_OFFER_HINT",
    "SKIP_DECLINES_OFFER_LABEL",
    "SKIP_ENDS_ROUTES_HINT",
    "SKIP_ENDS_ROUTES_LABEL",
    "stop_requested_for_routes",
]
