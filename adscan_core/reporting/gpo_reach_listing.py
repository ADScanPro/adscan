"""The computers each writable Group Policy object applies to, listed for the paid report.

The graph carries one ``GPOImmediateTask`` edge per computer a writable GPO applies
to, and the GPO node carries the counts (``gpo_reach_summary``). The route a
report draws goes through one of those computers; the paid report lists the
rest in an appendix, read here from the exported graph at render time. Nothing
is stored on the GPO but counts.

Bounded: one pass over the graph's edges, and at most ``cap`` names kept per
GPO. A GPO that reaches more states how many the cap left out, so a long list
never reads as complete when it is not (the resource-coverage rule).

Dependency-light (stdlib, the i18n helpers and the presentation SSOT), so the
LITE runtime, the PRO renderer and the web backend can all import it. The free
report does not call it: LITE prints the counts only.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core.reporting.gpo_reach_presentation import (
    GPO_REACH_RELATION,
    GPO_REACH_SUMMARY_KEY,
    gpo_reach_breadth_note,
    gpo_reach_view,
)
from adscan_core.reporting.i18n import format_int, trn
from adscan_core.reporting.principal_display import format_graph_node_label

#: Names listed per GPO before the rest are counted instead.
DEFAULT_CAP_PER_GPO = 200

#: Stamped tiers listed first (a domain controller before a workstation).
_TIER_ORDER = {
    "tier0_direct": 0,
    "tier0_escalation_capable": 0,
    "tier1": 1,
}


def _tier_rank(node: Mapping[str, Any] | None) -> int:
    props = node.get("properties") if isinstance(node, Mapping) else None
    tier = str((props or {}).get("privilege_tier") or "").strip().lower()
    return _TIER_ORDER.get(tier, 2)


def gpo_reach_listings(
    graph: Mapping[str, Any] | None,
    *,
    report_domain: str = "",
    cap: int = DEFAULT_CAP_PER_GPO,
) -> list[dict[str, Any]]:
    """One entry per writable GPO that applies to at least one computer.

    Each entry: ``gpo`` (display name), ``note`` (the reach sentence, in the
    report's language), ``computers`` (display names, domain controllers first,
    at most ``cap``), ``omitted`` (how many the cap left out) and
    ``omitted_line`` (the sentence that says so, ``""`` when none). Sorted by
    reach, widest first.
    """
    if not isinstance(graph, Mapping):
        return []
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    per_gpo: dict[str, list[tuple[int, str]]] = {}
    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        relation = str(edge.get("relation") or "").strip().lower()
        if relation != GPO_REACH_RELATION:
            continue
        gpo_id = str(edge.get("from") or "")
        comp_id = str(edge.get("to") or "")
        if not gpo_id or not comp_id:
            continue
        comp = nodes.get(comp_id)
        label = str(comp.get("label") if isinstance(comp, Mapping) else comp_id) or comp_id
        comp_kind = str(comp.get("kind") if isinstance(comp, Mapping) else "") or ""
        per_gpo.setdefault(gpo_id, []).append(
            (
                _tier_rank(comp),
                format_graph_node_label(label, report_domain or None, kind=comp_kind),
            )
        )
    out: list[dict[str, Any]] = []
    for gpo_id, entries in per_gpo.items():
        gpo_node = nodes.get(gpo_id)
        props = (
            gpo_node.get("properties")
            if isinstance(gpo_node, Mapping) and isinstance(gpo_node.get("properties"), Mapping)
            else {}
        )
        view = gpo_reach_view(props.get(GPO_REACH_SUMMARY_KEY))
        total = max(int(view["total_computers"]), len(entries))
        if total <= 0:
            continue
        entries.sort(key=lambda item: (item[0], item[1].lower()))
        names = [name for _rank, name in entries[: max(int(cap), 0)]]
        omitted = total - len(names)
        gpo_label = str(
            gpo_node.get("label") if isinstance(gpo_node, Mapping) else gpo_id
        ) or gpo_id
        gpo_kind = str(gpo_node.get("kind") if isinstance(gpo_node, Mapping) else "") or ""
        out.append(
            {
                "gpo": format_graph_node_label(gpo_label, report_domain or None, kind=gpo_kind),
                "total": total,
                "note": gpo_reach_breadth_note(view),
                "computers": names,
                "omitted": omitted,
                "omitted_line": (
                    trn(
                        "And %(n)s more computer, counted above and not listed.",
                        "And %(n)s more computers, counted above and not listed.",
                        omitted,
                    )
                    % {"n": format_int(omitted)}
                    if omitted > 0
                    else ""
                ),
            }
        )
    out.sort(key=lambda entry: (-int(entry["total"]), str(entry["gpo"]).lower()))
    return out


__all__ = ("DEFAULT_CAP_PER_GPO", "gpo_reach_listings")
