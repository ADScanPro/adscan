"""One route, one diagram: what both report tiers call to draw an attack route.

The PRO deliverable and the LITE exposure report list the same routes. Each
route's diagram is a picture of the steps already listed beside it, so both
tiers resolve it through the functions here: which outcome the chain ends at
(:func:`route_terminus`), which status it is drawn under
(:func:`route_render_status`), and, for a caller that draws a short list of
routes, :func:`render_route_diagrams`.

The diagram is a static SVG laid out once by the shared Cytoscape engine in a
headless Chromium. When the engine cannot run (no Chromium on the host, a
render that fails), a route simply has no diagram and the report keeps its
step list; nothing here raises into a report render.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from adscan_core import telemetry
from adscan_core.reporting.i18n.runtime import gettext
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.destructive_action_policy import (
    path_is_safety_abstention,
)
from adscan_internal.services.exposure_score_service import report_tier_for_record
from adscan_internal.services.path_state import (
    SAFETY_WITHHELD_BUCKET,
    report_status_bucket,
)
from adscan_internal.services.relay_status_constants import (
    CONFIGURATION_CLOSE_STATUS,
)
from adscan_internal.services.report_diagrams.palette import (
    CONFIGURATION_CLOSE_TERMINUS,
    LegendEntry,
    resolve_document_node_kinds,
    terminus_style_for_compromise_class,
)

#: Report tier → canonical ``compromise_class`` string. Lets a legacy record
#: that only carried ``outcome_class`` still resolve its terminus.
COMPROMISE_CLASS_BY_TIER: dict[str | None, str] = {
    "T1": "domain_breaker",
    "T1C": "tier0_control",
    "T2": "tier0_foothold",
    "T3": "privileged_escalator",
    "T4": "compromise_enabler",
}

#: Wall-clock ceiling, in seconds, for drawing one document's route diagrams.
#: A route lays out in well under a second, so this only bites on a host whose
#: browser hangs; the routes past it keep their step list and nothing else.
ROUTE_DIAGRAM_BUDGET_S = 90.0


def resolve_route_compromise_class(path: Mapping[str, Any]) -> str:
    """Return the route's canonical ``compromise_class`` (empty when unknown).

    Prefers the engine-stamped class through the report-tier SSOT
    (``report_tier_for_record``) and falls back to the record's own
    ``compromise_class`` only for a legacy or synthetic record.
    """
    return COMPROMISE_CLASS_BY_TIER.get(
        report_tier_for_record(path),
        str(path.get("compromise_class") or ""),
    )


def route_render_status(path: Mapping[str, Any]) -> str:
    """Return the display status a route is drawn and badged under.

    The shared bucket (:func:`report_status_bucket`), with a route ADscan
    withheld for safety resolved from its steps' marker, never from the token:
    a bare ``blocked`` stays ``attempted``.
    """
    if path_is_safety_abstention(path):
        return SAFETY_WITHHELD_BUCKET
    return report_status_bucket(path.get("status"))


def route_terminus(
    path: Mapping[str, Any], *, compromise_class: str, status: str
) -> tuple[str, str]:
    """Return ``(label, style)`` of the outcome a route's diagram ends at.

    A route the client's own configuration closes ends at "Attack Surface
    Reduced", drawn in the positive style, never in the compromise red. Every
    other route ends at the terminus label of its class, and only a route walked
    end to end may end at a compromise: one that was not reaches the domain, it
    did not take it. Label and fill come from the same class, so the box cannot
    state one verdict and colour itself as another.
    """
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        compromise_terminus_label_for_key,
    )

    engine_status = str(path.get("status") or "").strip().lower()
    if engine_status == CONFIGURATION_CLOSE_STATUS:
        return gettext("Attack Surface Reduced"), CONFIGURATION_CLOSE_TERMINUS
    label = compromise_terminus_label_for_key(
        str(compromise_class or ""), walked_end_to_end=status == "exploited"
    )
    return label, terminus_style_for_compromise_class(compromise_class)


@dataclass(frozen=True)
class RouteDiagram:
    """One drawn route: the inline SVG and the key rows it needs."""

    svg: str
    legend: tuple[LegendEntry, ...] = ()


def merge_route_legends(diagrams: Sequence[RouteDiagram | None]) -> tuple[LegendEntry, ...]:
    """Return one key covering every row any drawn route needs, in first-seen order.

    A document prints the key once, under its first diagram, and every later
    route relies on it, so it has to decode what the LATER routes draw too.
    """
    seen: set[LegendEntry] = set()
    merged: list[LegendEntry] = []
    for diagram in diagrams:
        if diagram is None:
            continue
        for entry in diagram.legend:
            if entry not in seen:
                seen.add(entry)
                merged.append(entry)
    # Every diagram's rows are in reading order; the union keeps that order.
    from adscan_internal.services.report_diagrams.route_style import (  # noqa: PLC0415
        order_legend,
    )

    return tuple(order_legend(merged))


def _cytoscape_renderer() -> Any | None:
    """The shared Cytoscape engine, or ``None`` when it cannot run here."""
    try:
        # Importing the module registers the engine.
        from adscan_internal.services.report_diagrams import (  # noqa: PLC0415
            cytoscape_renderer as _cytoscape_renderer,  # noqa: F401
        )
        from adscan_internal.services.report_diagrams.base import (  # noqa: PLC0415
            get_renderer,
        )

        renderer = get_renderer("cytoscape")
        available, reason = renderer.is_available()
    except Exception as exc:  # noqa: BLE001 - a report never fails on a diagram
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if not available:
        print_info_debug(f"route diagrams skipped: {reason}")
        return None
    return renderer


def render_overview_diagram(block: Mapping[str, Any] | None) -> tuple[str | None, list[Any]]:
    """``(svg, legend)`` of an attack-path overview block; ``(None, [])`` if not drawn."""
    if not block:
        return None, []
    renderer = _cytoscape_renderer()
    if renderer is None or not hasattr(renderer, "render_overview"):
        return None, []
    try:
        return renderer.render_overview(dict(block))
    except Exception as exc:  # noqa: BLE001 - a report never fails on a diagram
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None, []
    finally:
        if hasattr(renderer, "close"):
            try:
                renderer.close()
            except Exception:  # noqa: BLE001 - best-effort browser teardown
                pass


def render_route_diagrams(
    paths: Sequence[Mapping[str, Any]],
    *,
    domain_of: Callable[[Mapping[str, Any]], str | None] | None = None,
    budget_s: float = ROUTE_DIAGRAM_BUDGET_S,
) -> list[RouteDiagram | None]:
    """Draw one diagram per route, in order; ``None`` where a route is not drawn.

    For a caller that draws a short, already capped list (the LITE report draws
    the routes it prints, never the whole listing). Every route is drawn by the
    same engine and palette the PRO deliverable uses, with the node classes
    resolved across the whole list so one object keeps one shape on every
    diagram of the document.

    Args:
        paths: The route records, in the order the document prints them.
        domain_of: The route's own domain, used to shorten same-domain labels.
            Defaults to the record's ``_domain`` key.
        budget_s: Wall-clock ceiling for the whole list; routes past it are
            not drawn.

    Returns:
        A list as long as ``paths``. An entry is ``None`` when the engine is
        unavailable, the route has nothing to draw, the render failed, or the
        budget ran out.
    """
    results: list[RouteDiagram | None] = [None] * len(paths)
    if not paths:
        return results
    renderer = _cytoscape_renderer()
    if renderer is None:
        return results

    def _domain(path: Mapping[str, Any]) -> str | None:
        if domain_of is not None:
            return domain_of(path)
        return str(path.get("_domain") or "") or None

    document_kinds = resolve_document_node_kinds([dict(p) for p in paths])
    started = time.monotonic()
    try:
        for index, path in enumerate(paths):
            if time.monotonic() - started > budget_s:
                print_info_debug(
                    f"route diagrams stopped after {index} of {len(paths)}: budget of {budget_s:.0f}s spent"
                )
                break
            try:
                compromise_class = resolve_route_compromise_class(path)
                status = route_render_status(path)
                terminus_label, terminus_kind = route_terminus(
                    path, compromise_class=compromise_class, status=status
                )
                svg = renderer.render_path(
                    dict(path),
                    path_index=index,
                    status=status,
                    domain=_domain(path),
                    terminus_label=terminus_label,
                    document_kinds=document_kinds,
                    terminus_kind=terminus_kind,
                )
            except Exception as exc:  # noqa: BLE001 - this route keeps its step list
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                continue
            if svg:
                results[index] = RouteDiagram(
                    svg=svg,
                    legend=tuple(getattr(renderer, "last_path_legend", None) or ()),
                )
    finally:
        if hasattr(renderer, "close"):
            try:
                renderer.close()
            except Exception:  # noqa: BLE001 - best-effort browser teardown
                pass
    return results
