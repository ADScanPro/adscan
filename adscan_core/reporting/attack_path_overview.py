"""The attack-path overview: where routes start and what they reach.

One page that opens a domain's attack-path section in the LITE report, the PRO
deliverable and the platform. Two columns:

* **where routes start**: the "who can start it" populations the report
  already names (any account that can sign in, the unauthenticated network
  segment, a named group or account);
* **what they reach**: the Tier 0 object each route ends at.

Each edge says how many routes pass along it and how many of those ADscan
executed end to end. The page grows with the number of distinct starts and
targets, never with the route count, and a column longer than its cap is folded
into one "N more" box that keeps the count.

It is diagnosis only. It used to carry a middle column of ranked fixes and a
headline about how many routes they covered; no scan-time surface makes a
route-cut claim any more (founder decision
``backlog/decisions/2026-11-28-remediation-the-sar-diagnoses-the-client-s-plan-from-the.md``,
Addendum 2): that figure comes only from a generated remediation plan.

Pure and dependency-light: it computes nothing about attack paths. The caller
hands it one :class:`OverviewRoute` per route of the canonical listing (the same
listing every table counts) and it draws only the routes that carry open
exposure (``posture_inputs.carries_client_exposure``, the filter every KPI
applies), so its figures cannot disagree with the tables and cards beside it.
The routes it leaves out are counted by reason and named under its headline. The engine stamps the result per domain
(``chokepoint_cardinality.attack_path_overview``) and the platform serves that
block unchanged.
"""

from __future__ import annotations

from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from adscan_core.reporting.i18n.runtime import tr, trn
from adscan_core.reporting.posture_inputs import (
    NOT_VULNERABLE_STATUS,
    carries_client_exposure,
)

#: Version of the block's shape, for a reader that stores it. Version 1 carried
#: a column of ranked fixes; a reader shows only blocks of this version or later
#: (:func:`overview_for_display`), so a stamp from an older engine never presents
#: a fix column as a remediation claim.
OVERVIEW_VERSION = 2

#: Route statuses that mean "walked end to end" (the reports' proven bucket).
PROVEN_ROUTE_STATUSES: frozenset[str] = FULLY_EXECUTED_PATH_STATUSES

#: Why a route of the listing is not drawn: it carries no exposure the client
#: still has (``posture_inputs.carries_client_exposure``, the filter every KPI
#: applies). Keyed by the reason the subtitle names.
NOT_COUNTED_CLOSED = "closed_by_configuration"
NOT_COUNTED_NOT_VULNERABLE = "not_vulnerable"
NOT_COUNTED_NOT_EVALUABLE = "not_evaluable"


def _not_counted_reason(status: str) -> str:
    token = str(status or "").strip().lower()
    if token == "closed_by_configuration":
        return NOT_COUNTED_CLOSED
    if token == NOT_VULNERABLE_STATUS:
        return NOT_COUNTED_NOT_VULNERABLE
    # ``unsupported`` / ``unavailable`` / a coverage sample: ADscan had nothing
    # to walk, which says nothing about the client.
    return NOT_COUNTED_NOT_EVALUABLE


#: The column caps (starts, targets) the first attempt uses; the renderer lowers
#: them when the page would print under the legibility floor.
DEFAULT_CAPS: tuple[int, int] = (8, 6)


def plain_start_phrase(
    *,
    display: str,
    kind: str,
    member: str = "",
    is_scan_principal: bool = False,
    broad_note: str = "",
) -> str:
    """Who can start a route, in words a board member reads without a glossary.

    A broad built-in identity reads as the population it stands for ("Any
    account that can sign in to the domain"); the assessment's own account says
    so; a group names itself and one known member; a user or a computer is named
    as one. The single source: the attack-path board re-exports it.
    """
    name = str(display or "").strip()
    if broad_note:
        return broad_note
    if is_scan_principal:
        return tr("The account provisioned for this assessment ({name})", name=name)
    if kind == "group":
        if member:
            return tr("Members of {name}, such as {member}", name=name, member=member)
        return tr("Members of {name}", name=name)
    if kind == "computer":
        return tr("The computer {name}", name=name)
    if kind == "user":
        return tr("The account {name}", name=name)
    return name


@dataclass(frozen=True)
class OverviewRoute:
    """One route of the canonical listing, as the overview reads it."""

    entry_key: str
    entry_label: str
    entry_kind: str
    #: The ``technique`` keys of the route's steps (lower case).
    techniques: tuple[str, ...]
    target_key: str
    target_label: str
    target_detail: str
    status: str
    #: The class of the object the route ends at (``domain``, ``computer``...).
    target_kind: str = "domain"


def _bump(table: dict[str, dict[str, Any]], key: str, proven: bool, **fields: Any) -> None:
    entry = table.setdefault(key, {"id": key, "routes": 0, "proven": 0, **fields})
    entry["routes"] += 1
    entry["proven"] += 1 if proven else 0


def _more_label(column: str, n: int) -> str:
    if column == "entries":
        return trn("{n} more starting point", "{n} more starting points", n, n=n)
    return trn("{n} more target", "{n} more targets", n, n=n)


def _collapse(
    nodes: list[dict[str, Any]], cap: int, more_id: str, column: str
) -> tuple[list[dict[str, Any]], dict[str, str], int]:
    """Keep the first ``cap - 1`` nodes and fold the rest into one "more" box.

    Returns the nodes, ``folded id -> more id`` and how many boxes the "more"
    box now stands for (an earlier "more" box counts as the boxes it held).
    """
    if cap <= 0 or len(nodes) <= cap:
        return nodes, {}, 0
    kept, folded = nodes[: cap - 1], nodes[cap - 1 :]
    count = sum(int(n.get("more") or 1) for n in folded)
    more = {
        "id": more_id,
        "label": _more_label(column, count),
        "routes": sum(int(n["routes"]) for n in folded),
        "proven": sum(int(n["proven"]) for n in folded),
        "more": count,
    }
    return [*kept, more], {n["id"]: more_id for n in folded if n["id"] != more_id}, count


def build_attack_path_overview(
    routes: Iterable[OverviewRoute],
    *,
    caps: tuple[int, int] = DEFAULT_CAPS,
) -> dict[str, Any] | None:
    """The overview block, or ``None`` when there is no route.

    ``caps`` bounds the starts and targets shown; the tail of a longer column
    becomes one "N more" box carrying its routes. Every count is a count of
    open-exposure routes of ``routes``: each column sums to ``route_count``; the
    others are counted by reason in ``not_counted``. The headline is a
    pure function of the counts, rebuilt on read through
    :func:`localized_overview_headline`.
    """
    route_list: list[OverviewRoute] = []
    not_counted: dict[str, int] = {}
    for route in routes:
        if not isinstance(route, OverviewRoute):
            continue
        if carries_client_exposure(route.status):
            route_list.append(route)
        else:
            reason = _not_counted_reason(route.status)
            not_counted[reason] = not_counted.get(reason, 0) + 1
    if not route_list:
        return None
    entries: dict[str, dict[str, Any]] = {}
    targets: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    proven_total = 0
    if not caps:
        caps = (0, 0)
    for route in route_list:
        proven = str(route.status or "").strip().lower() in PROVEN_ROUTE_STATUSES
        proven_total += 1 if proven else 0
        entry_id = f"entry:{route.entry_key}"
        target_id = f"target:{route.target_key}"
        _bump(entries, entry_id, proven, label=route.entry_label, kind=route.entry_kind)
        _bump(
            targets, target_id, proven, label=route.target_label, detail=route.target_detail,
            kind=route.target_kind,
        )
        _bump(edges, f"{entry_id}>{target_id}", proven, source=entry_id, target=target_id)

    entry_list = sorted(entries.values(), key=lambda n: (-n["routes"], str(n["label"])))
    target_list = sorted(targets.values(), key=lambda n: (-n["routes"], str(n["label"])))
    total = len(route_list)
    not_counted = {k: not_counted[k] for k in _NOT_COUNTED_ORDER if not_counted.get(k)}
    title, subtitle = overview_title(total=total, proven=proven_total, not_counted=not_counted)
    full = {
        "version": OVERVIEW_VERSION,
        "route_count": total,
        "proven_count": proven_total,
        "not_counted": not_counted,
        "title": title,
        "subtitle": subtitle,
        "entries": entry_list,
        "targets": target_list,
        "edges": sorted(edges.values(), key=lambda e: (e["source"], e["target"])),
        "collapsed": {"entries": 0, "targets": 0},
    }
    return with_caps(full, caps)


def with_caps(block: Mapping[str, Any], caps: tuple[int, int]) -> dict[str, Any]:
    """The block with each column cut to its cap, the tail folded into "N more".

    Folding never drops a route: the "more" box carries the routes of the boxes
    it replaces and the edges are merged onto it. Applied to a block already
    folded it folds further (the renderer lowers the caps when a page would
    print too small).
    """
    out = dict(block)
    remap: dict[str, str] = {}
    collapsed = dict(block.get("collapsed") or {})
    for column, cap, more_id in (
        ("entries", caps[0], "entry:__more__"),
        ("targets", caps[1], "target:__more__"),
    ):
        nodes = [dict(n) for n in block.get(column) or []]
        # An existing "more" box stays last and is folded again with the rest.
        nodes.sort(key=lambda n: n.get("id") == more_id)
        kept, mapping, folded = _collapse(nodes, cap, more_id, column)
        if folded:
            collapsed[column] = folded
        out[column] = kept
        remap.update(mapping)
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for edge in block.get("edges") or []:
        source = remap.get(edge["source"], edge["source"])
        target = remap.get(edge["target"], edge["target"])
        slot = merged.setdefault(
            (source, target), {"source": source, "target": target, "routes": 0, "proven": 0}
        )
        slot["routes"] += int(edge["routes"])
        slot["proven"] += int(edge["proven"])
    out["edges"] = sorted(merged.values(), key=lambda e: (e["source"], e["target"]))
    out["collapsed"] = collapsed
    return out


_NOT_COUNTED_ORDER: tuple[str, ...] = (
    NOT_COUNTED_CLOSED,
    NOT_COUNTED_NOT_VULNERABLE,
    NOT_COUNTED_NOT_EVALUABLE,
)


def _not_counted_sentence(reason: str, n: int) -> str:
    if reason == NOT_COUNTED_CLOSED:
        return trn(
            "{n} attack path already closed by the existing configuration is not counted.",
            "{n} attack paths already closed by the existing configuration are not counted.",
            n,
            n=n,
        )
    if reason == NOT_COUNTED_NOT_VULNERABLE:
        return trn(
            "{n} attack path ADscan proved not vulnerable is not counted.",
            "{n} attack paths ADscan proved not vulnerable are not counted.",
            n,
            n=n,
        )
    return trn(
        "{n} attack path ADscan could not evaluate is not counted.",
        "{n} attack paths ADscan could not evaluate are not counted.",
        n,
        n=n,
    )


def not_counted_line(not_counted: Mapping[str, Any] | None) -> str:
    """The routes of the listing the overview does not draw, and why, or ``""``.

    The overview draws the routes that carry open exposure, the same set every
    KPI counts (``carries_client_exposure``); this names the rest, so the
    diagram and the figures beside it state one number and nothing is hidden.
    """
    if not isinstance(not_counted, Mapping):
        return ""
    parts = []
    for reason in _NOT_COUNTED_ORDER:
        n = _as_int(not_counted.get(reason))
        if n > 0:
            parts.append(_not_counted_sentence(reason, n))
    return " ".join(parts)


def overview_title(
    *, total: int, proven: int, not_counted: Mapping[str, Any] | None = None
) -> tuple[str, str]:
    """``(title, subtitle)``: what the routes are, from the stored counts.

    The ONE function that builds the headline. Every surface (PDF, LITE, web)
    rebuilds it through here on read, so a workspace stamped before a wording
    change never shows a retired sentence. It states where routes start and what
    they reach; it never states how many routes a fix would close. The routes
    the overview does not draw (no open exposure) are named after it.
    """
    if total <= 0:
        return "", ""
    title = trn(
        "Where the {n} attack path starts and what it reaches",
        "Where the {n} attack paths start and what they reach",
        total,
        n=total,
    )
    subtitle = trn(
        "{p} of {n} attack path was executed end to end during the assessment.",
        "{p} of {n} attack paths were executed end to end during the assessment.",
        total,
        p=proven,
        n=total,
    )
    rest = not_counted_line(not_counted)
    if rest:
        subtitle = f"{subtitle} {rest}"
    return title, subtitle


def localized_overview_headline(block: Mapping[str, Any]) -> tuple[str, str]:
    """``(title, subtitle)`` rebuilt from the stored numbers, never the stored string.

    The headline is ADscan's own and a pure function of ``route_count`` and
    ``proven_count``, so it is rebuilt (and translated into the active report
    language) on every read instead of trusting a sentence an older run stored.
    """
    return overview_title(
        total=_as_int(block.get("route_count")),
        proven=_as_int(block.get("proven_count")),
        not_counted=block.get("not_counted"),
    )


def overview_for_display(block: Any) -> dict[str, Any] | None:
    """The stored block a surface may show, or ``None``.

    A block from an engine before :data:`OVERVIEW_VERSION` carried a column of
    ranked fixes and a headline about how many routes they covered. Showing it
    would present a scan-time route-cut claim, so it is not shown; the next scan
    stamps the diagnosis-only block.
    """
    if not isinstance(block, Mapping):
        return None
    if _as_int(block.get("version")) < OVERVIEW_VERSION:
        return None
    if not block.get("entries"):
        return None
    return dict(block)


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def overview_counts_match(block: Mapping[str, Any]) -> bool:
    """Whether every column of a block sums to its route count (a self-check)."""
    total = int(block.get("route_count") or 0)
    return all(
        sum(int(n.get("routes") or 0) for n in block.get(column) or []) == total
        for column in ("entries", "targets")
    )
