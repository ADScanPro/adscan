"""The attack-path overview, read off the canonical route listing.

The derivation is ``adscan_core.reporting.attack_path_overview`` (pure). This
module turns the engine's own records into its inputs, through the SSOTs every
other surface uses: the humanized node label (``node_label_display``), the
"who can start it" wording (``plain_start_phrase`` with the broad built-in
identities of ``affected_asset_roles``) and the reach label of a route's class
(``compromise_class``). Diagnosis only: no fix column. LITE-safe.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from adscan_core.reporting.affected_asset_roles import (
    broad_identity_key,
    broad_scope_note,
)
from adscan_core.reporting.attack_path_overview import (
    DEFAULT_CAPS,
    OverviewRoute,
    build_attack_path_overview,
    plain_start_phrase,
)
from adscan_internal.services.node_label_display import format_graph_node_label


def _details(step: Any) -> Mapping[str, Any]:
    if isinstance(step, Mapping) and isinstance(step.get("details"), Mapping):
        return step["details"]
    return {}


def overview_route(path: Mapping[str, Any], *, domain: str) -> OverviewRoute | None:
    """One route of the listing, as the overview reads it (``None`` if unusable)."""
    nodes = [str(n) for n in (path.get("nodes") or []) if n]
    if len(nodes) < 2:
        # A record without its node list still names its two ends.
        nodes = [str(path.get(k) or "") for k in ("source", "target")]
        if not all(nodes):
            return None
    steps = [s for s in (path.get("steps") or []) if isinstance(s, Mapping)]
    first = _details(steps[0]) if steps else {}
    source = str(path.get("source") or nodes[0])
    route_domain = str(path.get("_domain") or domain or "")
    kind = str(first.get("source_kind") or "").strip().lower()
    sam = str(first.get("source_samaccountname") or "").strip()
    # The step details carry the collector's class and sAMAccountName for each
    # end (stamped by the report pipeline), so the label is cased from the node,
    # never guessed from the name's shape.
    display = format_graph_node_label(source, route_domain, kind=kind, samaccountname=sam)
    sid = str(first.get("source_sid") or "").strip()
    if kind == "group" and sam:
        display = sam
    broad = broad_scope_note(sid=sid, label=source)
    scan_principal = str(first.get("scan_principal") or "").strip().lower()
    is_scan = bool(scan_principal) and scan_principal in {sam.lower(), display.lower()}
    label = plain_start_phrase(
        display=display, kind=kind, is_scan_principal=is_scan, broad_note=broad
    )
    entry_key = broad_identity_key(sid=sid, label=source) or display.lower()

    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        CompromiseClass,
        compromise_reach_label_short,
    )

    cls_value = str(path.get("compromise_class") or "").strip().lower()
    cls = next((c for c in CompromiseClass if c.value == cls_value), None)
    target = nodes[-1]
    last = _details(steps[-1]) if steps else {}
    target_label = format_graph_node_label(
        target,
        route_domain,
        kind=str(last.get("target_kind") or "").strip().lower(),
        samaccountname=str(last.get("target_samaccountname") or "").strip(),
    )
    return OverviewRoute(
        entry_key=entry_key,
        entry_label=label,
        entry_kind=kind or "other",
        techniques=tuple(
            str(s.get("technique_key") or s.get("action") or "").strip().lower() for s in steps
        ),
        target_key=target.lower(),
        target_label=target_label,
        target_detail=compromise_reach_label_short(cls) if cls is not None else "",
        status=str(path.get("status") or ""),
        target_kind=_target_kind(steps, target=target, domain=route_domain),
    )


def _target_kind(steps: Sequence[Mapping[str, Any]], *, target: str, domain: str) -> str:
    """The palette class of the object the route ends at.

    The collector's declared class on the last step; without one, ``domain``
    only when the route ends at its own domain object, ``other`` otherwise
    (never a guessed class).
    """
    from adscan_internal.services.report_diagrams.palette import (  # noqa: PLC0415
        category_for_graph_kind,
    )

    declared = str(_details(steps[-1]).get("target_kind") or "") if steps else ""
    kind = category_for_graph_kind(declared)
    if kind:
        return kind
    return "domain" if domain and target.strip().lower() == domain.strip().lower() else "other"


def build_overview(
    paths: Sequence[Mapping[str, Any]],
    *,
    domain: str,
    caps: tuple[int, int] = DEFAULT_CAPS,
) -> dict[str, Any] | None:
    """The overview block for these routes, or ``None`` when there is none."""
    routes = [
        r for r in (overview_route(p, domain=domain) for p in paths or [] if isinstance(p, Mapping))
        if r is not None
    ]
    return build_attack_path_overview(routes, caps=caps)
