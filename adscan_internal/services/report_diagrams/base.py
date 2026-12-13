"""Base interface and registry for attack-path renderers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class RendererError(RuntimeError):
    """Raised when an attack-path renderer fails."""


class AttackPathRenderer(ABC):
    """Abstract base class for attack-path diagram renderers.

    A renderer produces inline SVG (or embedded HTML) markup for two kinds
    of diagrams: the per-path step chain and the aggregated attack-surface map.
    Rendered markup is injected into the Jinja2 context via ``{{ ... | safe }}``.
    """

    name: str = "base"

    #: The key that decodes the LAST surface map this renderer produced —
    #: which shapes and which line styles it actually drew, and what each one
    #: means. A diagram a reader cannot decode is discounted, and the shipped
    #: sample drew three node shapes and four edge styles with no key anywhere.
    #: Populated by :meth:`render_surface`; empty until then, so a renderer that
    #: has drawn nothing offers no key rather than a misleading one.
    last_surface_legend: list[Any] = []

    #: The key that decodes the LAST route chain this renderer produced. A route
    #: diagram speaks the map's exact shape and line vocabulary but sits three
    #: to seventy pages from the only place that vocabulary was defined, and a
    #: technical reader starts at a route rather than at the map — so the shapes
    #: arrived undecoded for the readers most likely to check them. Populated by
    #: :meth:`render_path`; empty until then.
    last_path_legend: list[Any] = []

    @abstractmethod
    def render_path(
        self,
        path: dict[str, Any],
        *,
        path_index: int,
        status: str,
        domain: str | None = None,
        terminus_label: str | None = None,
        document_kinds: dict[str, str] | None = None,
        terminus_kind: str = "terminus",
        number_context_steps: bool = False,
    ) -> str | None:
        """Render a single attack path diagram.

        Args:
            path: Raw attack-path dict with ``nodes``, ``relations``, ``steps``.
            path_index: Unique index (for per-render namespacing, e.g. SVG ids).
            status: Normalised status (``exploited``, ``attempted``, ``theoretical``).
            domain: Current scoped domain. Same-domain user/computer labels may
                be compacted while cross-domain labels remain explicit.
            terminus_label: What the route ENDS AT, from the nomenclature SSOT
                (``compromise_terminus_label``). Appended as the chain's final
                node so the diagram closes on the same outcome the card header
                and the verdict banner state. A chain that instead stops on its
                last graph node ends on a GROUP ("Domain Admins") or a TECHNIQUE
                ("ESC13"), contradicting the verdict printed directly beneath
                it. ``None`` renders the raw chain unchanged.
            document_kinds: Every node's object class, resolved across the WHOLE
                document (``palette.resolve_document_node_kinds``). The declared
                class is sparse per route, so resolving it from one route's own
                steps gave the same object an observation on one page and a guess
                on the next — which is how one principal drew as three different
                shapes across three consecutive route pages. Pass the shared map
                and a class observed anywhere is honoured everywhere.
            terminus_kind: Which outcome style closes the chain. Resolved from
                the route's compromise class via
                ``palette.terminus_style_for_compromise_class`` — never chosen
                at the call site, which is how ``TIER 0 FOOTHOLD`` and ``TIER 0
                GROUP TAKEOVER`` came to print in the red reserved for full
                domain compromise while the status chip beside them rendered
                amber. Red for compromise, amber for Tier 0 reached with control
                unproven, slate for a route that advances without arriving, and
                green (``palette.CONFIGURATION_CLOSE_TERMINUS``) for an avenue
                the client's own configuration already closes.
            number_context_steps: Number the capsules as a step list that
                counts a group membership as a step (the PRO deliverable), rather
                than as one that leaves it out (the LITE report). An engine that
                draws no numbers ignores it.

        Returns:
            SVG/HTML markup string, or None if the path cannot be rendered.
        """

    @abstractmethod
    def render_surface(
        self,
        paths: list[dict[str, Any]],
        *,
        domain: str,
        max_nodes: int = 50,
    ) -> str | None:
        """Render the aggregated attack-surface map for a domain.

        Args:
            paths: All attack-path dicts for the domain.
            domain: Domain name (for namespacing / title).
            max_nodes: Cap above which the surface map is skipped.

        Returns:
            SVG/HTML markup string, or None if the map cannot be rendered
            (no paths, too many nodes, or runtime unavailable).
        """

    def is_available(self) -> tuple[bool, str]:
        """Return ``(available, reason)`` indicating if the renderer can run."""
        return True, ""


# ── Registry ──────────────────────────────────────────────────────────────

_REGISTRY: dict[str, type[AttackPathRenderer]] = {}


def register_renderer(renderer_cls: type[AttackPathRenderer]) -> type[AttackPathRenderer]:
    """Register an ``AttackPathRenderer`` subclass under its ``name``."""
    key = renderer_cls.name.lower()
    if not key or key == "base":
        raise ValueError(
            f"Renderer class {renderer_cls.__name__} must declare a non-empty, non-'base' name attribute."
        )
    _REGISTRY[key] = renderer_cls
    return renderer_cls


def get_renderer(name: str) -> AttackPathRenderer:
    """Instantiate a renderer by registered name."""
    key = (name or "").lower()
    if key not in _REGISTRY:
        available = ", ".join(sorted(_REGISTRY)) or "(none registered)"
        raise KeyError(f"Unknown attack-path renderer '{name}'. Available: {available}")
    return _REGISTRY[key]()


def list_renderers() -> list[str]:
    """Return sorted list of registered renderer names."""
    return sorted(_REGISTRY)
