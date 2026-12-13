"""Client-facing presentation of a writable GPO's reach, authored once as an SSOT.

A writable Group Policy object applies to many computers, but the two-phase
attack-path engine shows ONE closure through it (for example GPO -> a domain
controller -> directory replication). On its own that single route would let a
reader think the GPO reaches one computer, which understates the exposure. So
every surface that names the GPOImmediateTask step states the FULL reach from the
``gpo_reach_summary`` the graph stamps on the GPO node (no extra edges): the
total, the split by kind, where the GPO is linked, and that the route shown is
one of them.

The PDF report, the LITE report and the web platform all read these functions,
so they can never describe the same GPO differently. The LITE report prints
only the counts; the PRO report and the web list the reached computers on
demand from the inventory (the LITE/PRO rule).

Import-light (only ``__future__`` + typing + the i18n helpers), so it stays in
the shared ``adscan_core`` layer and never imports engine code.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from adscan_core.reporting.i18n import format_int, format_list, tr, trn

#: The key a ``GPOImmediateTask`` edge's notes (and so the step's ``details``)
#: carry the language-neutral reach view under (:func:`gpo_reach_view`). Also the
#: key a cross-tier rights finding's edge entry carries it under when the
#: controlled object is a GPO.
GPO_REACH_NOTE_KEY = "gpo_reach"
#: The property a GPO node carries its reach summary under (stamped by the
#: ``gpo_reach`` graph pass; counts by tier and by linked SOM, never edges).
GPO_REACH_SUMMARY_KEY = "gpo_reach_summary"
#: The relation (normalised) of the step whose text states the full reach.
GPO_REACH_RELATION = "gpoimmediatetask"

#: Stamped-tier strings that make a reached COMPUTER a domain controller.
_DC_TIERS: frozenset[str] = frozenset({"tier0_direct", "tier0_escalation_capable"})


@dataclass(frozen=True)
class GpoReachCounts:
    """The blast radius of one GPO, split by the kind of computer it reaches."""

    total: int
    domain_controllers: int
    servers: int
    workstations: int  # everything not a DC or a server (workstations + ungraded)
    linked_soms: tuple[str, ...]


def gpo_reach_counts(summary: Mapping[str, Any] | None) -> GpoReachCounts:
    """Resolve the reach summary stamped on a GPO node into client-facing counts.

    ``domain_controllers`` are the Tier-0 computers; ``servers`` the Tier-1;
    ``workstations`` is the remainder (Tier-2 plus any ungraded), so the three
    always sum to ``total`` and no computer is dropped from the picture.
    """
    if not isinstance(summary, Mapping):
        return GpoReachCounts(0, 0, 0, 0, ())
    by_tier = summary.get("by_tier") if isinstance(summary.get("by_tier"), Mapping) else {}
    total = int(summary.get("total_computers_reached") or 0)
    dcs = sum(int(by_tier.get(t) or 0) for t in _DC_TIERS)
    servers = int(by_tier.get("tier1") or 0)
    workstations = max(0, total - dcs - servers)
    by_som = (
        summary.get("by_linked_som")
        if isinstance(summary.get("by_linked_som"), Mapping)
        else {}
    )
    linked = tuple(str(k) for k in by_som if str(k).strip())
    return GpoReachCounts(total, dcs, servers, workstations, linked)


def gpo_reach_counts_from_view(view: Mapping[str, Any] | None) -> GpoReachCounts:
    """Resolve the structured view (stamped on a GPOImmediateTask edge) into counts.

    The view is language-neutral and is what an access edge carries in its notes
    (an access edge has no technique knowledge block to hang prose on), so the
    sentence is rendered at READ time in the report's language, never stored.
    """
    if not isinstance(view, Mapping):
        return GpoReachCounts(0, 0, 0, 0, ())
    return GpoReachCounts(
        total=int(view.get("total_computers") or 0),
        domain_controllers=int(view.get("domain_controllers") or 0),
        servers=int(view.get("servers") or 0),
        workstations=int(view.get("workstations") or 0),
        linked_soms=tuple(
            str(s) for s in (view.get("linked_soms") or ()) if str(s).strip()
        ),
    )


def _linked_at(counts: GpoReachCounts) -> str:
    """A client-safe 'linked at' clause naming the GPO's link location(s)."""
    soms = [s for s in counts.linked_soms if s]
    if not soms:
        return tr("an unknown location")
    if len(soms) == 1:
        return soms[0]
    return tr("%(first)s and %(n)s more") % {
        "first": soms[0],
        "n": format_int(len(soms) - 1),
    }


def gpo_reach_breakdown_clause(counts: GpoReachCounts) -> str:
    """The breakdown clause, e.g. "2 domain controllers, 11 servers and 29 workstations".

    Only the kinds the GPO actually reaches are named, each in its own plural,
    so a policy that reaches one workstation reads "1 workstation", never "0
    domain controllers, 0 servers, 1 workstations".
    """
    parts: list[str] = []
    if counts.domain_controllers:
        parts.append(
            trn(
                "%(n)s domain controller",
                "%(n)s domain controllers",
                counts.domain_controllers,
            )
            % {"n": format_int(counts.domain_controllers)}
        )
    if counts.servers:
        parts.append(
            trn("%(n)s server", "%(n)s servers", counts.servers)
            % {"n": format_int(counts.servers)}
        )
    if counts.workstations:
        parts.append(
            trn("%(n)s workstation", "%(n)s workstations", counts.workstations)
            % {"n": format_int(counts.workstations)}
        )
    return format_list(parts)


def gpo_reach_sentence_from_counts(
    counts: GpoReachCounts, *, gpo_label: str, target_label: str
) -> str:
    """The full reach sentence from resolved counts (the shared renderer)."""
    if counts.total == 1:
        return tr(
            "%(gpo)s applies to one computer, %(target)s, linked at %(som)s."
        ) % {"gpo": gpo_label, "target": target_label, "som": _linked_at(counts)}
    head = trn(
        "%(gpo)s applies to %(n)s computer",
        "%(gpo)s applies to %(n)s computers",
        counts.total,
    ) % {"gpo": gpo_label, "n": format_int(counts.total)}
    return tr(
        "%(head)s (%(breakdown)s), linked at %(som)s; this route shows one of "
        "them, %(target)s."
    ) % {
        "head": head,
        "breakdown": gpo_reach_breakdown_clause(counts),
        "som": _linked_at(counts),
        "target": target_label,
    }


def gpo_reach_sentence(
    summary: Mapping[str, Any] | None,
    *,
    gpo_label: str,
    target_label: str,
) -> str:
    """The full reach sentence for the GPOImmediateTask step, from the GPO summary.

    Example: "Finance Policy applies to 42 computers (2 domain controllers, 11
    servers, 29 workstations), linked at the domain root; this route shows one
    of them, DC01." The total is always stated even though the route shows one
    target, so the reader never infers the GPO reaches a single computer.
    """
    return gpo_reach_sentence_from_counts(
        gpo_reach_counts(summary), gpo_label=gpo_label, target_label=target_label
    )


def gpo_reach_sentence_from_view(
    view: Mapping[str, Any] | None, *, gpo_label: str, target_label: str
) -> str:
    """The reach sentence from the view an access edge carries in its notes."""
    return gpo_reach_sentence_from_counts(
        gpo_reach_counts_from_view(view), gpo_label=gpo_label, target_label=target_label
    )


def gpo_reach_view(summary: Mapping[str, Any] | None) -> dict[str, Any]:
    """The structured reach view the web platform renders (counts + link sites).

    The reached computers themselves are listed on demand from the inventory,
    never carried here as a list, so this stays O(1) whatever the GPO reaches.
    """
    counts = gpo_reach_counts(summary)
    return {
        "total_computers": counts.total,
        "domain_controllers": counts.domain_controllers,
        "servers": counts.servers,
        "workstations": counts.workstations,
        "linked_soms": list(counts.linked_soms),
    }


def reach_view_from_details(details: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The reach view a step's details (or an edge's notes) carry, or ``None``.

    ``None`` when absent or when it names no computer, so a caller never prints
    "applies to 0 computers".
    """
    if not isinstance(details, Mapping):
        return None
    view = details.get(GPO_REACH_NOTE_KEY)
    if not isinstance(view, Mapping):
        return None
    counts = gpo_reach_counts_from_view(view)
    if counts.total <= 0:
        return None
    return {
        "total_computers": counts.total,
        "domain_controllers": counts.domain_controllers,
        "servers": counts.servers,
        "workstations": counts.workstations,
        "linked_soms": list(counts.linked_soms),
    }


def gpo_reach_breadth_note(view: Mapping[str, Any] | None) -> str:
    """The breadth note of a controlled Group Policy object (asset rows, fix rows).

    Example: "The Group Policy object applies to 42 computers (2 domain
    controllers, 11 servers and 29 workstations), linked at DC=corp,DC=example."
    Empty when there is no reach. Counts and link sites only, never a list.
    """
    counts = gpo_reach_counts_from_view(view)
    if counts.total <= 0:
        return ""
    head = trn(
        "The Group Policy object applies to %(n)s computer",
        "The Group Policy object applies to %(n)s computers",
        counts.total,
    ) % {"n": format_int(counts.total)}
    return tr("%(head)s (%(breakdown)s), linked at %(som)s.") % {
        "head": head,
        "breakdown": gpo_reach_breakdown_clause(counts),
        "som": _linked_at(counts),
    }
