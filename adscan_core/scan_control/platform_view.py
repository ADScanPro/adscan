"""What the platform shows of a running scan's control plane, from its events.

The console page builds its "Current step" row and its Skip buttons from the
engine's ``scan_control`` events. It used to rebuild them only by replaying the
last 250 events of the scan, so during a long route phase (hundreds of attack
step, change and ingestion events, few control events) a reload or a socket
reconnect replayed a window without a single control event: the row and its
buttons disappeared while the engine was still running (2026-11-30, right after
a Skip phase click). The live snapshot now carries the control view, derived
here from the control events alone, so it never depends on that window.

Pure and dependency-free: the web backend calls it with plain dicts.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

#: How many recent request answers the view keeps (newest first).
MAX_REQUESTS = 5

#: ``state`` values of a ``scan_control`` event that are NOT a position report.
_NON_POSITION_STATES = frozenset({"stop_recorded", "request"})

#: Keys of a position report the page reads.
_POSITION_KEYS = (
    "state",
    "phase",
    "step",
    "step_label",
    "step_skippable",
    "phase_skippable",
    "stop_pending",
    "current",
    "total",
    "unit",
    "what",
    "elapsed_seconds",
    "cap_seconds",
)

#: Keys of a request answer the page reads.
_REQUEST_KEYS = ("request_id", "action", "outcome", "reason", "target", "phase", "step", "message")


def scan_control_view(events_newest_first: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The control view of a scan from its ``scan_control`` events.

    Args:
        events_newest_first: The scan's ``scan_control`` event payloads, newest
            first. Each is the event's details with ``phase`` merged in.

    Returns:
        ``{"position": <latest position report or None>, "stops": [statements,
        oldest first], "requests": [answers, newest first], "finish": <None, or
        {requested_by, phases_not_run: [phase ids]} once the operator finished
        the scan early>, "phase_skips": [{phase, requested_by}, oldest first,
        one per phase the operator cut short with Skip phase]}``. ``position`` is
        ``None`` once the engine reported ``idle`` (the scan scope closed).
    """
    position: dict[str, Any] | None = None
    position_seen = False
    finish: dict[str, Any] | None = None
    phase_skips: list[dict[str, str]] = []
    stops: list[str] = []
    requests: list[dict[str, Any]] = []
    for event in events_newest_first or ():
        if not isinstance(event, Mapping):
            continue
        state = str(event.get("state") or "")
        if state == "stop_recorded":
            statement = str(event.get("statement") or "").strip()
            if statement and statement not in stops:
                stops.append(statement)
            if event.get("action") == "skip_phase":
                skipped = str(event.get("phase") or "").strip()
                if skipped:
                    known = next((p for p in phase_skips if p["phase"] == skipped), None)
                    who = str(event.get("requested_by") or "")
                    if known is None:
                        phase_skips.append({"phase": skipped, "requested_by": who})
                    elif not known["requested_by"]:
                        known["requested_by"] = who
            if event.get("action") == "finish_scan":
                if finish is None:
                    finish = {"requested_by": "", "phases_not_run": []}
                finish["requested_by"] = finish["requested_by"] or str(
                    event.get("requested_by") or ""
                )
                phase = str(event.get("phase") or "").strip()
                if event.get("not_started") and phase and phase not in finish["phases_not_run"]:
                    finish["phases_not_run"].append(phase)
            continue
        if state == "request":
            if len(requests) < MAX_REQUESTS:
                requests.append({k: event.get(k) for k in _REQUEST_KEYS})
            continue
        if position_seen or state in _NON_POSITION_STATES:
            continue
        position_seen = True
        if state == "idle":
            position = None
            continue
        position = {k: event.get(k) for k in _POSITION_KEYS}
    stops.reverse()
    phase_skips.reverse()
    if finish is not None:
        finish["phases_not_run"].reverse()
    return {
        "position": position,
        "stops": stops,
        "requests": requests,
        "finish": finish,
        "phase_skips": phase_skips,
    }


def read_operator_finish(workspace_dir: Any) -> dict[str, Any] | None:
    """Whether the scan in ``workspace_dir`` was finished early by the operator.

    Reads the per-domain ``operator_stop_coverage`` blocks of the workspace's
    ``technical_report.json`` through the one derivation
    (``operator_stop_coverage.finish_scan_summary``). Returns ``{requested_by,
    phases_not_run}`` or ``None`` (no finish, or no readable report). The
    platform's worker reads it to land a "Finish now" run as completed rather
    than failed (its ``adscan ci`` exit status is the "incomplete" one).
    """
    import json  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    from adscan_core.reporting.operator_stop_coverage import (  # noqa: PLC0415
        OPERATOR_STOP_COVERAGE_KEY,
        finish_scan_summary,
    )

    if not workspace_dir:
        return None
    try:
        report = json.loads(
            (Path(workspace_dir) / "technical_report.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return None
    domains = report.get("domains") if isinstance(report, dict) else None
    if not isinstance(domains, dict):
        return None
    return finish_scan_summary(
        entry.get(OPERATOR_STOP_COVERAGE_KEY)
        for entry in domains.values()
        if isinstance(entry, dict)
    )


__all__ = ["MAX_REQUESTS", "read_operator_finish", "scan_control_view"]
