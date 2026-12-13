"""Where a scan ran, and whether a measured remediation plan exists for it.

Two facts the Security Assessment Report's remediation box reads, both decided
at scan time or on demand and read later by a renderer that runs in another
process (the deliverable kit, ``adscan deliver``, the platform's kit task), so
the renderer cannot look at its own environment to learn them:

* **The scan origin** — ``platform`` (the scan ran inside the ADscan platform,
  which has a Remediation page) or ``cli`` (a standalone CLI/PRO run). Decided
  once, at scan time, from the single environment signal the platform runner
  sets (:data:`SCAN_ID_ENV`), and stamped into ``scan_summary.json`` so a later
  renderer reads the stamp rather than guessing. :func:`resolve_scan_origin`
  decides it, :func:`stamp_scan_origin` writes it onto a summary, and
  :func:`read_scan_origin` reads it back (``unknown`` for a workspace scanned
  before the field existed).
* **A generated remediation plan for this scan** — the on-demand plan job writes
  a ``remediation_plan_result/1`` document into
  ``deliverables/remediation_plans/`` (:data:`PLAN_RESULTS_DIR`). The SAR box
  names it only when one exists AND its basis (or platform scan id) matches this
  scan; :func:`find_plan_for_scan` locates it and returns a :class:`PlanRef`.

The spec: ``docs/superpowers/specs/2026-11-28-remediation-plan-on-demand.md``
§ 5.1 (scan origin) and § 5.2 (the SAR box, which reads a :class:`PlanRef`).

Stdlib only: the engine, the renderer, the host worker and the web backend all
import it, so it must stay dependency-light (it carries the one ``ADSCAN_SCAN_ID``
environment-name constant, which ``adscan_core.output._transcript`` and
``adscan_core.scan_control.visible_wait`` import from here so the name lives once).
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from adscan_core.reporting.remediation_simulation import (
    RESULT_SCHEMA as _SIMULATION_RESULT_SCHEMA,  # noqa: F401  (documents the sibling it shares $defs with)
)
from adscan_core.reporting.remediation_simulation import (
    basis_fingerprint,
)

#: Platform scans carry their scan id in this variable; the platform runner sets
#: it per scan (``appliance/runner/adscan_runner/invocation.py``) and the engine
#: reads it. This is the one home of the name; ``_transcript`` and
#: ``visible_wait`` import it from here.
SCAN_ID_ENV = "ADSCAN_SCAN_ID"

#: The two origins a scan can have.
ORIGIN_PLATFORM = "platform"
ORIGIN_CLI = "cli"
#: What :func:`read_scan_origin` returns for a workspace scanned before the stamp
#: existed; the renderer then falls back to edition-only wording, never guessing.
ORIGIN_UNKNOWN = "unknown"

#: Root field the origin is stamped under in ``scan_summary.json``.
SCAN_ORIGIN_KEY = "scan_origin"

#: ``deliverables/remediation_plans/`` inside the LOGICAL workspace: kept by every
#: scan and every promotion (``adscan_core.workspace_retention``), removed with the
#: workspace. One generated ``remediation_plan_result/1`` document per digest.
PLAN_RESULTS_DIR = ("deliverables", "remediation_plans")

#: The schema tag a ``remediation_plan_result/1`` document carries. Distinct from
#: the simulation result (:data:`_SIMULATION_RESULT_SCHEMA`); the two share $defs.
PLAN_RESULT_SCHEMA = "adscan.remediation_plan_result/1"


def resolve_scan_origin(env: Mapping[str, str] | None = None) -> str:
    """Return :data:`ORIGIN_PLATFORM` iff ``ADSCAN_SCAN_ID`` is set and non-empty.

    Decided once, at scan time. A continuation/remediation run on the worker also
    sets the variable, so only the scan's end stamps the origin (§ 5.1); a plan
    job or ``deliver`` reads the stamp, it never re-derives the origin.
    """
    source = os.environ if env is None else env
    return ORIGIN_PLATFORM if str(source.get(SCAN_ID_ENV, "") or "").strip() else ORIGIN_CLI


def current_scan_id(env: Mapping[str, str] | None = None) -> str | None:
    """The platform scan id of this process, or ``None`` on the CLI."""
    source = os.environ if env is None else env
    raw = str(source.get(SCAN_ID_ENV, "") or "").strip()
    return raw or None


def stamp_scan_origin(summary: dict, env: Mapping[str, str] | None = None) -> dict:
    """Write ``scan_origin`` onto a ``scan_summary`` document and return it.

    ``{"origin": "platform"|"cli", "scan_id": <id>|null}``. Mutates and returns
    ``summary`` so a writer can stamp it inline.
    """
    summary[SCAN_ORIGIN_KEY] = {
        "origin": resolve_scan_origin(env),
        "scan_id": current_scan_id(env),
    }
    return summary


def read_scan_origin(workspace_dir: str | os.PathLike[str]) -> str:
    """Read the stamped origin from ``scan_summary.json``.

    Returns :data:`ORIGIN_UNKNOWN` when the workspace has no summary, no stamp
    (scanned before the field existed), or an unreadable one.
    """
    path = Path(workspace_dir) / "scan_summary.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ORIGIN_UNKNOWN
    block = doc.get(SCAN_ORIGIN_KEY) if isinstance(doc, Mapping) else None
    origin = block.get("origin") if isinstance(block, Mapping) else None
    return origin if origin in (ORIGIN_PLATFORM, ORIGIN_CLI) else ORIGIN_UNKNOWN


@dataclass(frozen=True)
class PlanRef:
    """What the SAR box needs to name a generated remediation plan (§ 5.2).

    Everything here is derived from the plan-result FILE; the human-facing
    version number ("plan v{n}") is a platform record (Postgres), supplied by
    the web layer, never read from the file.

    Attributes:
        relpath: Workspace-relative path of the result document.
        domain: The domain the plan was generated for.
        status: ``done`` or ``stopped``.
        complete: ``coverage.complete`` — ``False`` when the job was stopped, so
            the box names the plan WITH its gap, never as complete.
        stopped_reason: ``stop`` | ``memory`` | ``None``.
        computed_at: When the plan was generated (ISO-8601).
        basis: The scan basis fingerprint the plan was computed against.
        scan_id: The platform scan id, or ``None`` on the CLI.
        baseline_bar_routes: Routes to the bar's targets before any fix.
        remaining_bar_routes: Routes to the bar still open after the whole
            verified curve, or ``None`` when the curve has no verified end.
        baseline_exposure_routes: Of ``baseline_bar_routes``, the routes the
            report counts ("routes to domain compromise"), or ``None``. A
            client-facing figure reads this population, never the bar's, which
            also holds the routes ADscan mapped and did not run itself.
        remaining_exposure_routes: The same population after the whole verified
            curve, or ``None`` (no verified end, or a plan written before the
            engine stated it).
        exposure_routes_after_each_change: That population after each verified
            change, in curve order (empty when the plan does not state it).
    """

    relpath: str
    domain: str
    status: str
    complete: bool
    stopped_reason: str | None
    computed_at: str
    basis: str
    scan_id: str | None
    baseline_bar_routes: int | None
    remaining_bar_routes: int | None
    baseline_exposure_routes: int | None = None
    remaining_exposure_routes: int | None = None
    exposure_routes_after_each_change: tuple[int, ...] = ()


def _plan_ref_from_doc(relpath: str, doc: Mapping[str, object]) -> PlanRef | None:
    if doc.get("schema") != PLAN_RESULT_SCHEMA:
        return None
    coverage = doc.get("coverage") if isinstance(doc.get("coverage"), Mapping) else {}
    baseline = doc.get("baseline") if isinstance(doc.get("baseline"), Mapping) else {}
    remaining: int | None = None
    remaining_exposure: int | None = None
    exposure_curve: list[int] = []
    curve = doc.get("curve")
    if isinstance(curve, list):
        for step in curve:
            if isinstance(step, Mapping) and step.get("verified") is True:
                value = step.get("cumulative_routes_remaining")
                if isinstance(value, int):
                    remaining = value
                exposed = step.get("cumulative_exposure_bar_routes_remaining")
                remaining_exposure = exposed if isinstance(exposed, int) else None
                if isinstance(exposed, int):
                    exposure_curve.append(exposed)
    baseline_bar = baseline.get("bar_routes")
    baseline_exposure = baseline.get("exposure_bar_routes")
    scan_id = doc.get("scan_id")
    return PlanRef(
        relpath=relpath,
        domain=str(doc.get("domain") or ""),
        status=str(doc.get("status") or ""),
        complete=bool(coverage.get("complete")),
        stopped_reason=(str(coverage.get("stopped_reason")) if coverage.get("stopped_reason") else None),
        computed_at=str(doc.get("computed_at") or ""),
        basis=str(doc.get("basis") or ""),
        scan_id=str(scan_id) if scan_id else None,
        baseline_bar_routes=baseline_bar if isinstance(baseline_bar, int) else None,
        remaining_bar_routes=remaining,
        baseline_exposure_routes=baseline_exposure if isinstance(baseline_exposure, int) else None,
        remaining_exposure_routes=remaining_exposure,
        exposure_routes_after_each_change=tuple(exposure_curve),
    )


def find_plan_for_scan(
    workspace_dir: str | os.PathLike[str],
    *,
    domain: str | None = None,
    scan_id: str | None = None,
) -> PlanRef | None:
    """The newest generated plan that belongs to THIS scan, or ``None``.

    A plan belongs to this scan when, for a platform scan, its ``scan_id``
    matches the one given (the reliable key once a report is re-rendered), and
    otherwise when its ``basis`` matches the workspace's current
    ``basis_fingerprint`` (the CLI key). A plan for an older scan of the same
    workspace never matches, so the SAR box never names a stale plan as this
    scan's (§ 5.2, risk 3). When several plans match (different bars), the newest
    by ``computed_at`` wins. A malformed or foreign file is skipped.

    Args:
        workspace_dir: The LOGICAL workspace root.
        domain: When given, only a plan for this domain matches.
        scan_id: The platform scan id, when this scan ran on the platform.
    """
    directory = Path(workspace_dir, *PLAN_RESULTS_DIR)
    if not directory.is_dir():
        return None
    basis = basis_fingerprint(workspace_dir)
    best: PlanRef | None = None
    for path in sorted(directory.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping):
            continue
        ref = _plan_ref_from_doc(path.name, doc)
        if ref is None:
            continue
        if domain is not None and ref.domain.lower() != domain.lower():
            continue
        if scan_id:
            if ref.scan_id != scan_id:
                continue
        elif ref.basis != basis:
            continue
        if best is None or ref.computed_at > best.computed_at:
            best = ref
    return best


__all__ = (
    "ORIGIN_CLI",
    "ORIGIN_PLATFORM",
    "ORIGIN_UNKNOWN",
    "PLAN_RESULTS_DIR",
    "PLAN_RESULT_SCHEMA",
    "PlanRef",
    "SCAN_ID_ENV",
    "SCAN_ORIGIN_KEY",
    "current_scan_id",
    "find_plan_for_scan",
    "read_scan_origin",
    "resolve_scan_origin",
    "stamp_scan_origin",
)
