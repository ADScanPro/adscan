"""Attack-path diagrams, shared by the LITE exposure report and the PRO kit.

A diagram renderer carries no product knowledge: it draws the steps a report
already lists. So the renderer interface and its registry (``base``), the
palette and the key that decodes it (``palette``), the object state tracks
(``state_track``), the Cytoscape engine with its bundled scripts
(``cytoscape_renderer`` and ``vendor_js/``) and the per-route helper both tiers
call (``route_diagrams``) live here, beside the shared render engine
(``services/report_engines``) and design system (``services/report_design``).
The PRO deliverable keeps only its Graphviz fallback
(``pro/reporting/renderers/graphviz_renderer.py``).

Importing this package stays cheap: the engine module, which pulls in the step
catalog, is imported only by the callers that draw.
"""

from adscan_internal.services.report_diagrams.base import (
    AttackPathRenderer,
    RendererError,
    get_renderer,
    list_renderers,
    register_renderer,
)

__all__ = [
    "AttackPathRenderer",
    "RendererError",
    "get_renderer",
    "list_renderers",
    "register_renderer",
]
