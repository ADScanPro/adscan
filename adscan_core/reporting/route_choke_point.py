"""Read a route's choke point off the verdict the engine stamped on its steps.

The rule lives in ``adscan_internal.services.compromise_class``
(``route_tier0_entry_index``: a route's choke point is its FIRST step that enters
Tier 0). The engine's classifier stamps each edge that enters Tier 0 with
``enters_tier0`` (``adscan_internal.services.choke_point_classifier``), and a
route record carries its edges' notes in each step's ``details``. So a surface
that only holds the record (the CLI's route list, which ``adscan_core`` renders
and which may not import ``adscan_internal``) finds the choke point here by
reading that stamp, never by grading a tier itself.

Pure logic: stdlib only.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def route_choke_point_index(steps: Sequence[Any] | None) -> int | None:
    """The position of a route record's choke point, or ``None``.

    The first step whose ``details`` say ``enters_tier0``. ``None`` when the
    route never crosses into Tier 0 (it starts inside, or ends outside).
    """
    for position, step in enumerate(steps or ()):
        if not isinstance(step, Mapping):
            continue
        details = step.get("details")
        if isinstance(details, Mapping) and details.get("enters_tier0"):
            return position
    return None


__all__ = ("route_choke_point_index",)
