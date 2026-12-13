"""Canonical attack-path derivation for the client reports (SHARED, LITE-safe).

Both client reports — the PRO Client Deliverable Kit and the LITE exposure
report — must show the SAME attack-path picture, and it must be the picture of
what the environment EXPOSES, not whatever the operator last happened to query.

The trap this module closes: the on-disk interactive path snapshot is NOT a
canonical path set. It is a point-in-time projection persisted with whatever
``scope`` / ``target`` / ``target_mode`` the LAST query used — including an
interactive listing scoped to a single principal someone was investigating. A
report that reads the snapshot therefore renders whatever fragment that query
produced (e.g. two chains that both begin mid-way through the real path, with no
blast radius), which is not the exposure of the domain.

So the reports derive their attack paths ONCE, here, from the reconciled
on-disk attack graph via the same production engine the CLI uses, at the
canonical domain listing scope (``target="highvalue"``, ``target_mode="object"``,
``keep_longest=True``). This is the four-layer report doctrine (see
``CLAUDE.md`` § Dual-tier reporting): the derivation of report figures is a
SHARED layer, and it lives in ``adscan_internal/services/`` so LITE can reach it
(``pro/`` is stripped from the LITE image).

This module is the SSOT both ``pro/services/report_service.py`` and
``services/lite_html_report.py`` call. Neither reads the interactive snapshot.
"""

from __future__ import annotations

import os
from typing import Any

from adscan_core import telemetry
from adscan_core.reporting.i18n.runtime import trn
from adscan_core.engagement.identity import stamp_attack_path_ids
from adscan_core.reporting.attack_path_memory_gate import (
    _AttackPathMemoryBudgetExceeded,
)
from adscan_core.reporting.domain_scope import domain_collection_verdict
from adscan_core.rich_output import (
    mark_sensitive,
    print_exception,
    print_info_debug,
)

#: The canonical listing depth the CLI, the snapshot re-materializer, and the
#: PRO report all use, so every surface computes the same holistic projection.
REPORT_ATTACK_PATH_MAX_DEPTH = 10


class _ReportShell:
    """The minimal shell surface ``attack_graph_service`` needs to locate a graph.

    The compute path only reads ``current_workspace_dir`` / ``domains_dir`` and
    ``_get_workspace_cwd`` to resolve the on-disk ``attack_graph.json``; it never
    authenticates or mutates. A throwaway object keeps the report generators from
    having to own a full ``PentestShell``.

    ``domains_data`` is an empty dict, not absent: an annotate/decorate stage in
    ``compute_display_paths_for_domain`` (affected-user metadata, owned-user
    resolution) reads ``shell.domains_data`` and an unguarded reader raises
    ``AttributeError`` when the attribute is missing (observed on Ctrl+C report
    generation). An empty dict is the correct "no live credential state" for a
    report-only shell — every reader treats a missing-domain lookup as empty, so
    ``{}`` yields the same result while never raising.

    That dict is scratch space, not a build context: an engine helper may cache
    a value into it (the domain SID) mid-compute. The class therefore declares
    itself a reader without a context of its own
    (``graph_runtime.CONTEXT_FREE_READER_ATTR``), so it reads the live graph the
    session built and never rebuilds the graph from that scratch map.
    """

    #: ``graph_runtime.CONTEXT_FREE_READER_ATTR`` (a literal here: this module
    #: must stay importable without the graph runtime; a test locks the name).
    graph_reader_without_context = True

    def __init__(self, workspace_dir: str) -> None:
        self.current_workspace_dir = str(workspace_dir)
        self.domains_dir = "domains"
        self.domains_data: dict[str, Any] = {}

    def _get_workspace_cwd(self) -> str:
        return self.current_workspace_dir


def compute_report_attack_paths(
    workspace_dir: str,
    domain: str,
    *,
    max_depth: int = REPORT_ATTACK_PATH_MAX_DEPTH,
    no_cache: bool = False,
) -> list[dict[str, Any]]:
    """Return the canonical domain-scoped attack-path summaries for a report.

    A pure projection of the reconciled ``attack_graph.json`` at the canonical
    domain listing scope. Best-effort: returns ``[]`` (never raises) when the
    graph is missing or the compute fails, so a report renders with an empty
    attack-path section rather than crashing.

    Args:
        workspace_dir: Workspace root (container path). The graph is resolved
            under ``<workspace_dir>/domains/<domain>/attack_graph.json``.
        domain: The domain to compute paths for.
        max_depth: Traversal depth cap; the canonical listing default.
        no_cache: Force a read of the reconciled on-disk graph, bypassing any
            in-process attack-path cache. The reports leave this ``False`` — a
            warm cache from the scan is the same canonical projection — but a
            caller that must guarantee freshness (e.g. right after execution
            reconciliation) can set it.

    Returns:
        The engine's display-friendly path summaries (``source`` / ``target`` /
        ``status`` / ``compromise_class`` / ``nodes`` / ``relations`` / ``steps``
        / ``meta`` / ``path_state`` …), the same shape the CLI listing and the
        persisted snapshot carry. Never ``None``.
    """
    from adscan_internal.services import attack_graph_service

    shell = _ReportShell(workspace_dir)
    try:
        graph_path = attack_graph_service._graph_path(shell, domain)  # noqa: SLF001
        if not os.path.exists(graph_path):
            print_info_debug(
                "[report] attack graph missing for "
                f"{mark_sensitive(domain, 'domain')}: "
                f"{mark_sensitive(graph_path, 'path')}"
            )
            return []
    except Exception:  # noqa: BLE001 - a resolution error just means "no graph"
        pass

    try:
        paths = attack_graph_service.compute_display_paths_for_domain(
            shell,
            domain,
            max_depth=max_depth,
            target="highvalue",
            target_mode="object",
            display_friendly=True,
            # Holistic keep_longest domain listing — all distinct entry points,
            # broadest-reach + PROVEN paths preserved via the affected-widening
            # rule — identical to the CLI default and the snapshot
            # re-materializer, so every surface agrees.
            keep_longest=True,
            no_cache=no_cache,
        )
    except _AttackPathMemoryBudgetExceeded as exc:
        # A DELIBERATE, clean coverage-bounded stop — NOT an error. Discovery hit
        # the memory ceiling and stopped cleanly before it could be SIGKILLed. The
        # SERVICE-layer ``compute_display_paths_for_domain`` now recovers this at
        # the source, so this catch is a belt-and-suspenders backstop for a future
        # in which the service seam changes. Route it through the ONE shared
        # recovery helper (operator line + honest coverage declaration + bounded
        # per-terminal fallback), NEVER a hand-duplicated copy of that logic and
        # NEVER a traceback / "contact support" line, per CLAUDE.md § "A bounded
        # computation is a data gap — declare it, never a scary crash". The helper
        # is best-effort and never raises; its ``recompute_bounded`` re-runs the
        # domain compute with ``force_perterminal=True`` so the deliverable carries
        # the real per-terminal + floor route set instead of an empty one.
        def _recompute_bounded_report() -> list[dict[str, Any]]:
            return attack_graph_service.compute_display_paths_for_domain(
                shell,
                domain,
                max_depth=max_depth,
                target="highvalue",
                target_mode="object",
                display_friendly=True,
                keep_longest=True,
                no_cache=no_cache,
                force_perterminal=True,
            )

        paths = attack_graph_service._recover_from_memory_abort(  # noqa: SLF001
            shell,
            domain,
            exc,
            recompute_bounded=_recompute_bounded_report,
            # This IS the canonical domain listing, so its coverage declaration
            # owns the per-domain block the deliverable renders.
            scope="domain",
        )
        if not isinstance(paths, list):
            return []
        bounded = [path for path in paths if isinstance(path, dict)]
        annotate_report_policy_exclusions(workspace_dir, domain, bounded)
        annotate_report_held_passwords(workspace_dir, domain, bounded)
        stamp_attack_path_ids(bounded, domain)
        return bounded
    except Exception as exc:  # noqa: BLE001 - a report never crashes on paths
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[report] attack path computation failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )
        return []

    if not isinstance(paths, list):
        return []
    shaped = as_report_attack_paths(paths)
    annotate_report_policy_exclusions(workspace_dir, domain, shaped)
    annotate_report_held_passwords(workspace_dir, domain, shaped)
    # The public path id (the route fingerprint) every surface prints, keys on
    # and resolves: the report card, report_model.json, the web CTEM and
    # ``recheck --path``.
    stamp_attack_path_ids(shaped, domain)
    return shaped


def report_policy_excluded_relations(workspace_dir: str, domain: str) -> dict[str, Any]:
    """``{relation: {check_id, label}}`` the run's scan policy kept from running.

    Empty when the workspace carries no block (no policy, or an older run).
    Best-effort: a read failure means "nothing to annotate".
    """
    try:
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            _load_technical_report,
        )
        from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
            excluded_relations_from_block,
        )
        from adscan_core.scan_policy.coverage import (  # noqa: PLC0415
            SCAN_POLICY_COVERAGE_KEY,
        )

        report = _load_technical_report(_ReportShell(workspace_dir))
        entry = (report.get("domains") or {}).get(domain)
        block = entry.get(SCAN_POLICY_COVERAGE_KEY) if isinstance(entry, dict) else None
        return excluded_relations_from_block(block)
    except Exception as exc:  # noqa: BLE001 - annotation never breaks a report
        telemetry.capture_exception(exc)
        return {}


def annotate_report_held_passwords(workspace_dir: str, domain: str, paths: list[dict[str, Any]]) -> int:
    """Mark the collapsed-route members whose password the assessment holds another way.

    Display metadata only, at the shared report seam (the PRO report, the LITE
    report; the web CTEM calls ``mark_held_route_members`` with the same block):
    a member whose step in the route did not recover the password, but whose
    password is in the recovered set, is never worded "not recovered". The set is
    the persisted credential-testing block (``held_accounts_for_domain``). Never
    raises; returns how many members were marked.
    """
    try:
        from adscan_core.reporting.collapsed_route_members import (  # noqa: PLC0415
            mark_held_route_members,
        )
        from adscan_core.reporting.credential_testing import (  # noqa: PLC0415
            held_accounts_for_domain,
        )
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            _load_technical_report,
        )

        report = _load_technical_report(_ReportShell(workspace_dir))
        return mark_held_route_members(paths, held_accounts_for_domain(report, domain))
    except Exception as exc:  # noqa: BLE001 - annotation never breaks a report
        telemetry.capture_exception(exc)
        return 0


def annotate_report_policy_exclusions(
    workspace_dir: str, domain: str, paths: list[dict[str, Any]]
) -> int:
    """Mark the steps the scan policy kept from running (display metadata only).

    Runs at the shared report seam so the PRO report, the LITE report and the
    web CTEM (which calls ``annotate_policy_exclusions`` with the same block)
    show one "not executed, excluded by the scan policy" note. Never changes the
    path set, a status or the order. Returns how many routes were annotated.
    """
    try:
        from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
            annotate_policy_exclusions,
        )

        return annotate_policy_exclusions(
            paths, report_policy_excluded_relations(workspace_dir, domain)
        )
    except Exception as exc:  # noqa: BLE001 - annotation never breaks a report
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def as_report_attack_paths(paths: Any) -> list[dict[str, Any]]:
    """Shape a canonical domain listing exactly as the report pipelines take it.

    The canonical listing (``compute_display_paths_for_domain`` at the report
    scope) becomes report input by one step: the ADCS views every surface reads
    are stamped onto its steps. The scan's own finalization seam already holds
    that listing, so it calls this rather than recomputing it, and the report
    stamps it identically: a block derived at scan end and the same block
    derived at report time are fed the same paths. Idempotent; never raises.
    """
    if not isinstance(paths, list):
        return []
    clean = [path for path in paths if isinstance(path, dict)]
    for path in clean:
        stamp_adcs_finding_views(path)
        stamp_step_status_reasons(path)
    return clean


#: Key of the render-ready reason view on an attempted step's ``details``.
STEP_STATUS_REASON_VIEW_KEY = "status_reason_view"


def stamp_step_status_reasons(path: Any) -> None:
    """Stamp the reason view on every attempted step of a report path.

    Every attempted step gets one, from the shared resolver
    (:func:`adscan_core.reporting.execution_failure_explanations.step_status_reason_view`)
    that the web CTEM edge detail calls too, so no attempted step reaches a
    deliverable without a reason category and both surfaces word it the same.
    Mutates the step ``details`` in place; idempotent; never raises.
    """

    from adscan_core.reporting.execution_failure_explanations import (  # noqa: PLC0415
        step_status_reason_view,
    )

    if not isinstance(path, dict):
        return
    steps = path.get("steps")
    if not isinstance(steps, list):
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        details = step.get("details")
        view = step_status_reason_view(
            step.get("status"),
            details if isinstance(details, dict) else {},
            relation=str(step.get("action") or ""),
        )
        if view is None:
            if isinstance(details, dict):
                details.pop(STEP_STATUS_REASON_VIEW_KEY, None)
            continue
        if not isinstance(details, dict):
            details = {}
            step["details"] = details
        details[STEP_STATUS_REASON_VIEW_KEY] = view


def compute_report_attack_paths_display(
    workspace_dir: str,
    domain: str,
    *,
    max_depth: int = REPORT_ATTACK_PATH_MAX_DEPTH,
    no_cache: bool = False,
) -> list[dict[str, Any]]:
    """Return the FOLDED display projection of the canonical report attack paths.

    Axis-D story-level fold (COUNT != DISPLAY): the SAME canonical finding set
    :func:`compute_report_attack_paths` returns — which every COUNT / KPI / score
    reads and which stays byte-identical — is collapsed for RENDERING via
    :func:`attack_graph_core.fold_origin_stories`, so N routes that reach the same
    terminal by the same edge sequence from N different origin principals render as
    ONE row carrying the origins in ``origin_alternatives`` (+ ``origin_route_count``).

    This is the SHARED SSOT the LITE report, the PRO report and the web CTEM all
    consume for their RENDERED rows, so the three surfaces fold identically. It
    MUST NEVER feed a count: the canonical unfolded set (``compute_report_attack_paths``)
    is the authoritative count source (guardrail: exposure score / the Tier-2 →
    Tier-0 headline / ``path_axis`` all read the canonical set). Best-effort:
    returns ``[]`` on any failure, mirroring the canonical function.
    """
    from adscan_internal.services import attack_graph_core

    canonical = compute_report_attack_paths(
        workspace_dir, domain, max_depth=max_depth, no_cache=no_cache
    )
    if not canonical:
        return []
    try:
        return attack_graph_core.fold_origin_stories([dict(p) for p in canonical])
    except Exception as exc:  # noqa: BLE001 - a display fold never breaks the report
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return [dict(p) for p in canonical]


def build_origin_footholds_summary(
    record: dict[str, Any], *, report_domain: str, max_named: int = 6
) -> str | None:
    """Return the human "reachable from N footholds" line for an origin-folded row.

    ``None`` when the row is not an origin fold (``origin_route_count <= 1``), so a
    non-folded card renders nothing extra. When it is a fold, names each distinct
    origin principal through the humanization SSOT
    (:func:`~adscan_internal.services.well_known_principals.humanize_principal_for_prose`)
    so a client never sees a raw / shouting / ``@WELLKNOWN`` label — the SAME
    humanizer every other client-facing principal label uses. Long lists are
    truncated to ``max_named`` named principals plus an "and N more" tail so the
    card stays readable on a dense domain.
    """
    try:
        count = int(record.get("origin_route_count") or 1)
    except (TypeError, ValueError):
        count = 1
    origins = record.get("origin_alternatives")
    if count <= 1 or not isinstance(origins, list) or len(origins) <= 1:
        return None

    from adscan_internal.services.well_known_principals import (
        humanize_principal_for_prose,
    )

    names: list[str] = []
    seen: set[str] = set()
    for origin in origins:
        if not isinstance(origin, dict):
            continue
        raw = str(origin.get("source") or origin.get("origin_node") or "").strip()
        if not raw:
            continue
        try:
            # The directory's own name and object class, when the fold carried
            # them: without them a group (CastelblackAdmins) read as a user and
            # was lower-cased in the same card that names it properly elsewhere.
            display = humanize_principal_for_prose(
                label=raw,
                samaccountname=str(origin.get("source_samaccountname") or ""),
                kind=str(origin.get("source_kind") or ""),
                report_domain=str(report_domain or ""),
            )
        except Exception:  # noqa: BLE001 - a label never breaks the render
            display = raw
        key = display.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        names.append(display)

    distinct = len(names)
    if distinct <= 1:
        return None
    if distinct <= max_named:
        named = ", ".join(names)
        return trn(
            "Reachable from {n} foothold: {names}.",
            "Reachable from {n} footholds: {names}.",
            distinct,
            names=named,
        )
    shown = ", ".join(names[:max_named])
    remaining = distinct - max_named
    return trn(
        "Reachable from {n} foothold: {names}, and {remaining} more.",
        "Reachable from {n} footholds: {names}, and {remaining} more.",
        distinct,
        names=shown,
        remaining=remaining,
    )


def stamp_adcs_finding_views(path: Any) -> None:
    """Derive + stamp the ADCS three-state and ESC8-transport VIEWS onto a path.

    Mutates each ADCS step's ``details`` in place, adding the render-ready views
    both the PDF report and the paid web CTEM read from the SAME SSOT
    (:mod:`adscan_core.reporting.adcs_finding_state` /
    :mod:`adscan_core.reporting.adcs_esc8_transport`), so the two surfaces cannot
    word the same ADCS state or ESC8 remediation differently. Best-effort: never
    raises, so a report renders even if a step dict is malformed.

    * ``adcs_finding_state_view`` — the three honest states (validated / data gap /
      hygiene), from ``derive_adcs_edge_state_block``: the step status, the
      collector's ``is_orphaned_ca`` signal and the template's
      ``publishing_cas`` with their reach, all lifted to the edge's top-level
      notes by the AD CS derivation pass.
    * ``esc8_transport_view`` — the ESC8 observed transport + EPA-conditional
      remediation, present only when the ESC8 relay stamped ``esc8_transport``.
    """

    from adscan_core.reporting.adcs_esc8_transport import (
        ESC8_TRANSPORT_KEY,
        esc8_transport_view,
    )
    from adscan_core.reporting.adcs_finding_state import (
        ADCS_FINDING_STATE_KEY,
        adcs_finding_state_view,
        derive_adcs_edge_state_block,
        is_adcs_esc_relation,
    )

    if not isinstance(path, dict):
        return
    steps = path.get("steps")
    if not isinstance(steps, list):
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        details = step.get("details")
        if not isinstance(details, dict):
            continue
        if not is_adcs_esc_relation(step.get("action")):
            continue

        # ESC8 observed transport + EPA-conditional remediation.
        transport_block = details.get(ESC8_TRANSPORT_KEY)
        if isinstance(transport_block, dict):
            details["esc8_transport_view"] = esc8_transport_view(transport_block)

        # Three honest states, derived once for the report and the web
        # (``derive_adcs_edge_state_block``): the step status, the orphaned-CA
        # signal and the template's publishing authorities, all read from the
        # edge notes this step's details carry at the top level.
        state_block = derive_adcs_edge_state_block(
            relation=step.get("action"),
            status=step.get("status"),
            notes=details,
        )
        if isinstance(state_block, dict) and state_block.get("state"):
            details[ADCS_FINDING_STATE_KEY] = state_block
        if isinstance(state_block, dict) and state_block.get("state"):
            details["adcs_finding_state_view"] = adcs_finding_state_view(state_block)


def resolve_domain_assessment(
    workspace_dir: str,
    domain: str,
    report_entry: Any = None,
) -> tuple[bool, str]:
    """Return ``(enumerated, basis)`` for one domain in a workspace.

    Answers the question the report headline depends on: did this engagement
    actually enumerate the domain, or does the name only appear because a trust
    on another domain pointed at it? Both report pipelines call this so the two
    tiers cannot disagree about what "assessed" means.

    The decisive evidence is the collector's own output — a domain with an
    ``attack_graph.json`` under ``<workspace>/domains/<domain>/`` is a domain the
    collector enumerated. That fact holds even for a perfectly clean domain,
    which is why it is checked before the report evidence: inferring from "no
    findings" alone would report a clean assessed domain as untested.

    Args:
        workspace_dir: Workspace root (container path).
        domain: The domain to classify.
        report_entry: Optional per-domain block from ``technical_report.json`` /
            the renderer's ``report_data``, used as the secondary signal.

    Returns:
        ``(True, "attack_graph")`` when the collector produced a graph,
        ``(True, "report_evidence")`` when the report carries collected data for
        it, else ``(False, "no_collection_evidence")``.
    """
    from adscan_internal.services import attack_graph_service

    graph_present = False
    try:
        graph_path = attack_graph_service._graph_path(  # noqa: SLF001
            _ReportShell(workspace_dir), domain
        )
        graph_present = bool(graph_path and os.path.exists(graph_path))
    except Exception:  # noqa: BLE001 - a resolution error just means "no graph"
        graph_present = False

    # The ladder itself is shared with every reader of the workspace (the web
    # included), so the verdict recorded here is the verdict they compute.
    return domain_collection_verdict(
        graph_present=graph_present, report_entry=report_entry
    )


def stamp_domain_assessment(
    workspace_dir: str,
    domain: str,
    report_entry: Any = None,
) -> tuple[bool, str] | None:
    """Resolve and persist the assessed/discovered verdict for one domain.

    The one composition of :func:`resolve_domain_assessment` and the LITE-safe
    recorder, called by the scan's finalization seam AND by both report flows,
    so the verdict ``adscan_web`` ingests after a scan is the verdict any later
    report writes. Returns ``(enumerated, basis)`` (also when only the write
    failed, so a render still states the verdict it resolved), or ``None`` when
    it could not be resolved. Best-effort: never raises.
    """
    from types import SimpleNamespace

    from adscan_core.reporting.technical_report import record_domain_assessment

    try:
        enumerated, basis = resolve_domain_assessment(
            str(workspace_dir), domain, report_entry
        )
    except Exception as exc:  # noqa: BLE001 - a verdict never breaks its caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    try:
        record_domain_assessment(
            SimpleNamespace(current_workspace_dir=str(workspace_dir)),
            domain,
            enumerated=enumerated,
            basis=basis,
        )
    except Exception as exc:  # noqa: BLE001 - an unwritable workspace still renders
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return enumerated, basis
