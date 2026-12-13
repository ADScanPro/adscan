"""Deferred route-end reverts — re-export of the route-artifact registry SSOT.

The deferred-revert mechanism moved into :mod:`route_artifact_registry`, which is now
the single place that owns both the route-end reverts and the produced-material
lineage a later step of the route consumes. This module stays as the import surface
existing callers already use.
"""

from __future__ import annotations

from adscan_internal.services.route_artifact_registry import (
    DeferredRouteRevert,
    drain_route_deferred_reverts,
    pending_route_deferred_reverts,
    register_route_deferred_revert,
)

__all__ = [
    "DeferredRouteRevert",
    "drain_route_deferred_reverts",
    "pending_route_deferred_reverts",
    "register_route_deferred_revert",
]
