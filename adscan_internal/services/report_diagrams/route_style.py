"""The route style: how an attack-route diagram LOOKS, decided once.

Both report tiers draw their routes through the shared Cytoscape engine
(``cytoscape_renderer``). That module owns the LAYOUT and the export; this one
owns every style decision the engine draws, as plain data the engine hands to
the page, so each decision is testable here without a browser:

* the ink of a route diagram (:func:`route_colors`), copied from the brand
  design system's graph tokens (``design-system/components/graph/tokens.json``,
  light theme) and neutralised under a white-label render;
* the object card: an icon well that says WHAT the object is (a user, a group,
  a computer...), the name, its detail lines, and a border that says what the
  route DID to it (:func:`object_card`);
* the Tier 0 target: the concentric target of the logo instead of an icon, a
  teal-tinted card with a ``Tier 0`` eyebrow, grouped in a tinted Tier 0 zone,
  and a line under it saying how many steps of the route it took to reach it
  (:func:`route_node_tiers`, :func:`reached_at_step`);
* the technique capsule on each move, numbered with the same number the step
  list beside the diagram gives that step (:func:`numbered_steps`);
* the title that states the route's conclusion (:func:`route_title`);
* the key's swatches, drawn with the same pieces the diagram draws
  (:func:`legend_swatch_svg`).

What a node or an edge MEANS is not decided here: the status of each hop, the
state tracks, the entry ring and the outcome a route ends at all come from
``palette`` and ``state_track``, unchanged. Red stays reserved for severity and
for what a route executed: a hop it walked, an object a walked hop reached, the
numbered capsule of an executed step and the "Reached in" line.

LITE-safe: standard library plus the shared report modules, nothing from
``adscan_internal.pro``.
"""

from __future__ import annotations

import base64
import html
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, tr, trn
from adscan_internal.services.attack_step_support_registry import (
    CONTEXT_ONLY_RELATIONS,
)
from adscan_internal.services.report_diagrams import palette

# ── Ink ──────────────────────────────────────────────────────────────────────
#
# The brand graph tokens (light theme). The diagram sits on the document's own
# paper in both report themes, so it uses the light set. Red, teal and the
# dark "inferred" teal are the palette constants the rest of the document
# already declares; the warm neutrals are the design system's.

_LIGHT: dict[str, str] = {
    "surface": "#FFFDF9",
    "ink": "#1C1815",
    "ink_muted": "#6B6258",
    "line": "#CFC8BE",
    "icon_well": "#F4EFE7",
    "teal": palette.TEAL,
    "inferred": palette.TEAL_DEEP,
    "teal_wash": "#EEF4F2",
    "teal_border": "#93BCC0",
    "red": palette.CRITICAL,
    "red_wash": "#FBEDEA",
    "on_red": "#FFFDF9",
    "amber": palette.AMBER,
    "green": palette.GREEN,
    "slate": palette.SLATE,
    "slate_light": palette.SLATE_LIGHT,
}

#: The brand-teal family remapped for a white-label render, which must not carry
#: ADscan's hue (``palette.neutral_palette``). Severity and the neutrals stay.
_NEUTRAL_OVERRIDES: dict[str, str] = {
    "teal": palette.SLATE,
    "inferred": "#334155",
    "teal_wash": "#F1F3F5",
    "teal_border": palette.SLATE_LIGHT,
}


def route_colors() -> dict[str, str]:
    """The ink of a route diagram, neutralised under a white-label render."""
    colors = dict(_LIGHT)
    if palette.neutral_palette_active():
        colors.update(_NEUTRAL_OVERRIDES)
    return colors


# ── Type ─────────────────────────────────────────────────────────────────────
#
# Sizes are graph units (1 unit prints at 0.75pt at the diagram's natural
# size, less once the column scales it down). The engine folds a route onto
# more rows until the SMALLEST of these prints at MIN_LABEL_PT or above, so
# every role here is at least that size.

#: The faces the layout page loads to MEASURE text. The document re-points the
#: sans at its own theme face and the mono at its own mono when it embeds the
#: SVG; the mono advance is identical across the shipped monos and the sans
#: are within a few percent, which the sizing slack below absorbs.
SANS_FAMILY = "Inter"
MONO_FAMILY = "JetBrains Mono"
SANS_STACK = "Inter, Archivo, 'Liberation Sans', system-ui, sans-serif"
MONO_STACK = "'JetBrains Mono', 'Spline Sans Mono', 'DejaVu Sans Mono', monospace"

#: The smallest size any diagram text is set at. The legibility floor is
#: checked against it.
SMALLEST_TEXT = 9.5


@dataclass(frozen=True)
class TextRole:
    """How one kind of line on the diagram is set."""

    family: str  # "sans" | "mono"
    weight: int
    size: float
    color_key: str
    upper: bool = False
    #: Widest the line may run before it wraps, in graph units.
    max_width: float = 150.0
    #: Widest a single name (no spaces: a domain, an account) may grow the
    #: card to stay on one line before it breaks at a dot. 0 = ``max_width``.
    grow_width: float = 0.0


TEXT_ROLES: dict[str, TextRole] = {
    "name": TextRole("sans", 600, 12.0, "ink", max_width=170.0, grow_width=250.0),
    "detail": TextRole("sans", 400, SMALLEST_TEXT, "ink_muted", max_width=150.0, grow_width=200.0),
    "eyebrow": TextRole("mono", 600, SMALLEST_TEXT, "teal", upper=True, max_width=150.0),
    "reached": TextRole("sans", 700, SMALLEST_TEXT, "red", max_width=150.0),
    "mapped": TextRole("sans", 600, SMALLEST_TEXT, "ink_muted", max_width=150.0),
    "outcome": TextRole("sans", 700, 11.0, "on_red", upper=True, max_width=120.0),
    "stage": TextRole("sans", 600, 10.5, "ink", max_width=104.0),
    "capsule": TextRole("mono", 600, SMALLEST_TEXT, "ink", max_width=150.0),
    "title": TextRole("sans", 700, 14.0, "ink", max_width=520.0),
    "subtitle": TextRole("sans", 400, 10.5, "ink_muted", max_width=520.0),
}


def text_roles_for_page() -> dict[str, dict[str, Any]]:
    """The text roles as the layout page reads them, with the ink resolved."""
    colors = route_colors()
    return {
        name: {
            "family": MONO_FAMILY if role.family == "mono" else SANS_FAMILY,
            "stack": MONO_STACK if role.family == "mono" else SANS_STACK,
            "mono": role.family == "mono",
            "weight": role.weight,
            "size": role.size,
            "fill": colors[role.color_key],
            "upper": role.upper,
            "maxW": role.max_width,
            "growW": role.grow_width or role.max_width,
        }
        for name, role in TEXT_ROLES.items()
    }


def narrowed_text_roles(roles: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """The page roles with the capsules and names set narrower.

    The last step before a route diagram would print under the legibility
    floor: the same words on more lines, so the gaps between cards shrink.
    """
    narrowed = {name: dict(role) for name, role in roles.items()}
    for name, width in (("capsule", 96.0), ("name", 120.0), ("detail", 120.0)):
        if name in narrowed:
            narrowed[name]["maxW"] = min(float(narrowed[name].get("maxW") or width), width)
    # A single name still grows its card to stay whole (a domain on one line),
    # up to the regular width it would wrap at.
    for name in ("name", "detail"):
        if name in roles and name in narrowed:
            narrowed[name]["growW"] = max(
                float(roles[name].get("growW") or 0), float(narrowed[name]["maxW"])
            )
    return narrowed


# ── Geometry ─────────────────────────────────────────────────────────────────

GEOMETRY: dict[str, float] = {
    "card_pad_x": 10.0,
    "card_pad_y": 9.0,
    "card_radius": 8.0,
    "card_stroke": 1.25,
    "card_stroke_hot": 2.25,
    "icon_box": 26.0,
    "icon_size": 15.0,
    "icon_gap": 9.0,
    "line_gap": 2.5,
    "target_ring": 10.0,
    "target_ring_stroke": 2.6,
    "target_core": 4.4,
    "capsule_pad_x": 8.0,
    "capsule_pad_y": 4.5,
    "capsule_stroke": 1.25,
    "step_radius": 7.5,
    "step_gap": 5.0,
    "zone_pad": 11.0,
    "zone_radius": 12.0,
    "title_gap": 14.0,
    "arrow_len": 9.0,
    "arrow_half": 4.6,
    "clearance": 18.0,
    "sizing_slack": 1.05,
}


#: The overview map's cards: every route in one frame, so a smaller icon well.
COMPACT_GEOMETRY: dict[str, float] = {
    "card_pad_x": 7.0,
    "card_pad_y": 6.0,
    "icon_box": 19.0,
    "icon_size": 12.0,
    "icon_gap": 6.0,
    "target_ring": 7.5,
    "target_ring_stroke": 2.2,
    "target_core": 3.3,
}


# ── Icons (Lucide 1.55, ISC licence; see vendor_js/THIRD_PARTY_LICENSES.txt) ──
#
# The inner markup of each 24x24 icon, drawn stroked. Not text: an icon is a
# drawing, so it never reaches the PDF's text layer or its font table.

ICONS: dict[str, str] = {
    "user-round": '<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>',
    "users-round": (
        '<path d="M18 21a8 8 0 0 0-16 0"/><circle cx="10" cy="8" r="5"/>'
        '<path d="M22 20c0-3.37-2-6.5-4-8a5 5 0 0 0-.45-8.3"/>'
    ),
    "server": (
        '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/>'
        '<rect width="20" height="8" x="2" y="14" rx="2" ry="2"/>'
        '<line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>'
    ),
    "network": (
        '<rect x="16" y="16" width="6" height="6" rx="1"/>'
        '<rect x="2" y="16" width="6" height="6" rx="1"/>'
        '<rect x="9" y="2" width="6" height="6" rx="1"/>'
        '<path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>'
    ),
    "file-badge": (
        '<path d="M13 22h5a2 2 0 0 0 2-2V8a2.4 2.4 0 0 0-.706-1.706l-3.588-3.588'
        'A2.4 2.4 0 0 0 14 2H6a2 2 0 0 0-2 2v3.3"/>'
        '<path d="M14 2v5a1 1 0 0 0 1 1h5"/>'
        '<path d="m7.69 16.479 1.29 4.88a.5.5 0 0 1-.698.591l-1.843-.849a1 1 0 0 0-.879.001'
        'l-1.846.85a.5.5 0 0 1-.692-.593l1.29-4.88"/><circle cx="6" cy="14" r="3"/>'
    ),
    "folder": (
        '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9'
        'A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>'
    ),
    "shield": (
        '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6'
        'a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5'
        'a1 1 0 0 1 1 1z"/>'
    ),
    "circle-dashed": (
        '<path d="M10.1 2.182a10 10 0 0 1 3.8 0"/><path d="M13.9 21.818a10 10 0 0 1-3.8 0"/>'
        '<path d="M17.609 3.721a10 10 0 0 1 2.69 2.7"/><path d="M2.182 13.9a10 10 0 0 1 0-3.8"/>'
        '<path d="M20.279 17.609a10 10 0 0 1-2.7 2.69"/><path d="M21.818 10.1a10 10 0 0 1 0 3.8"/>'
        '<path d="M3.721 6.391a10 10 0 0 1 2.7-2.69"/><path d="M6.391 20.279a10 10 0 0 1-2.69-2.7"/>'
    ),
}

#: Which icon says what each object class is. The class comes from the palette
#: (``classify_node_kind``), so the icon carries exactly the fact the shape used
#: to carry: what KIND of thing the object is, never where it sits on the route.
KIND_ICON: dict[str, str] = {
    "user": "user-round",
    "group": "users-round",
    "computer": "server",
    "domain": "network",
    "privileged": "shield",
    "certificate": "file-badge",
    "directory": "folder",
    "other": "circle-dashed",
}


def icon_for_kind(kind: str) -> str:
    """The icon an object of this class carries (the neutral one when unknown)."""
    return KIND_ICON.get(str(kind or "").strip().lower(), "circle-dashed")


# ── Tier 0 ───────────────────────────────────────────────────────────────────

#: The stamped privilege tiers that put an object in Tier 0
#: (``compromise_class.PrivilegeTier`` values).
TIER0_TIERS: frozenset[str] = frozenset({"tier0_direct", "tier0_escalation_capable"})

#: Route classes whose LAST object is a Tier 0 object by the class's own
#: definition (the nomenclature ladder): the domain itself, a direct Tier 0
#: principal, a Tier 0 asset reached by access, a Tier 0 escalation group.
_TIER0_TERMINAL_CLASSES: frozenset[str] = frozenset(
    {"domain_breaker", "tier0_control", "tier0_foothold", "privileged_escalator"}
)

#: The eyebrow over a Tier 0 card names the object's class, so the target mark
#: that replaces the icon does not hide what kind of object it is.
_TIER0_EYEBROWS: dict[str, str] = {
    "user": gettext_noop("Tier 0 · Account"),
    "privileged": gettext_noop("Tier 0 · Account"),
    "group": gettext_noop("Tier 0 · Group"),
    "computer": gettext_noop("Tier 0 · Computer"),
    "domain": gettext_noop("Tier 0 · Domain"),
    "certificate": gettext_noop("Tier 0 · Certificate services"),
    "directory": gettext_noop("Tier 0 · Directory object"),
}
_TIER0_EYEBROW_DEFAULT = gettext_noop("Tier 0")


def tier0_eyebrow(kind: str) -> str:
    """The eyebrow over a Tier 0 card, in the report language."""
    return gettext(_TIER0_EYEBROWS.get(str(kind or "").lower(), _TIER0_EYEBROW_DEFAULT))


def route_node_tiers(path: Mapping[str, Any], *, kinds: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return each node's privilege tier, from data the route already carries.

    The tier of every object a step LEAVES is stamped on that step
    (``details.source_privilege_tier``, written from the tier SSOT). The last
    object has no step leaving it, so it is Tier 0 when it is the domain object
    or when the route's own compromise class says its terminal is Tier 0.
    Nothing is guessed from a name: an object with no stamp is left out.
    """
    nodes = [str(n) for n in (path.get("nodes") or [])]
    steps = path.get("steps") or []
    tiers: dict[str, str] = {}
    for index, step in enumerate(steps):
        if index >= len(nodes) or not isinstance(step, Mapping):
            continue
        details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
        tier = str(details.get("source_privilege_tier") or "").strip().lower()
        if tier:
            tiers.setdefault(nodes[index], tier)
    if nodes:
        last = nodes[-1]
        kind = str((kinds or {}).get(last) or "").lower()
        compromise_class = str(path.get("compromise_class") or "").strip().lower()
        if last not in tiers and (kind == "domain" or compromise_class in _TIER0_TERMINAL_CLASSES):
            tiers[last] = "tier0_direct" if kind == "domain" else "tier0"
    return tiers


def is_tier0(tier: str | None) -> bool:
    """Whether a stamped tier (or the terminal ``tier0`` marker) is Tier 0."""
    value = str(tier or "").lower()
    return value in TIER0_TIERS or value == "tier0"


# ── Steps: numbering and how far each object is ──────────────────────────────

_CONTEXT_RELATIONS: frozenset[str] = frozenset(
    str(relation).strip().lower() for relation in CONTEXT_ONLY_RELATIONS
)

#: Edge statuses a hop draws as executed (``palette.EDGE_STYLES``: red, solid).
WALKED_EDGE_STATUSES: frozenset[str] = frozenset({"exploited", "partial"})


def numbered_steps(path: Mapping[str, Any], *, include_context: bool = False) -> dict[int, int]:
    """Return ``step index -> number``, numbered exactly as the step list is.

    The capsule on a move carries the same number as its line in the step list
    printed beside the diagram, and the two tiers number that list differently:
    the LITE report leaves out the context relations (a group membership is how
    the route continues, not a technique), while the PRO deliverable lists
    every step, a membership included (``include_context``).
    """
    numbers: dict[int, int] = {}
    order = 0
    for index, relation in enumerate(path.get("relations") or []):
        if not include_context and str(relation or "").strip().lower() in _CONTEXT_RELATIONS:
            continue
        order += 1
        numbers[index] = order
    return numbers


@dataclass(frozen=True)
class ReachedAt:
    """How far into the route an object was reached."""

    #: Steps of the route (as numbered in the list) taken to arrive.
    steps: int
    #: Every one of those steps was executed.
    walked: bool
    #: The step that arrived was executed (the route reached the object, even if
    #: an earlier step was not executed).
    arrived: bool = False


def reached_at_step(
    path: Mapping[str, Any], edge_statuses: Sequence[str], *, include_context: bool = False
) -> dict[str, ReachedAt]:
    """Return, for every object after the start, the step the route reached it at.

    ``edge_statuses`` is the drawn status of each relation, in route order (the
    same per-step status the engine draws the hop in). The count is the number of
    numbered steps up to and including the arrival, so it matches the capsule
    number on the arriving move; an arrival through a membership adds no step and
    keeps the status of the step before it.
    """
    nodes = [str(n) for n in (path.get("nodes") or [])]
    relations = list(path.get("relations") or [])
    numbers = numbered_steps(path, include_context=include_context)
    reached: dict[str, ReachedAt] = {}
    count = 0
    walked = True
    last_executed = False
    for index, _relation in enumerate(relations):
        if index + 1 >= len(nodes):
            break
        status = edge_statuses[index] if index < len(edge_statuses) else ""
        if index in numbers:
            count = numbers[index]
            last_executed = status in WALKED_EDGE_STATUSES
            walked = walked and last_executed
        target = nodes[index + 1]
        if target != nodes[0] and target not in reached and count > 0:
            reached[target] = ReachedAt(steps=count, walked=walked, arrived=last_executed)
    return reached


def step_targets_domain_controller(
    step: Mapping[str, Any] | None, *, target_kind: str, target_tier: str | None
) -> bool:
    """Whether a step lands on a domain controller, from the route's own data.

    A computer the tier SSOT stamped as direct Tier 0 is a domain controller, and
    so is the computer whose DNS name is the domain controller the step's own
    details record. Nothing is read from the name's shape.
    """
    if str(target_kind or "").lower() != "computer":
        return False
    if str(target_tier or "").lower() == "tier0_direct":
        return True
    details = (
        step.get("details")
        if isinstance(step, Mapping) and isinstance(step.get("details"), Mapping)
        else {}
    )
    host = str(details.get("target_dnshostname") or "").strip().rstrip(".").lower()
    dc = str(details.get("dc_fqdn") or "").strip().rstrip(".").lower()
    return bool(host) and host == dc


def reached_line(reached: ReachedAt) -> tuple[str, str]:
    """``(text, role)`` of the line under a Tier 0 object.

    Three honest readings: every step up to it was executed ("Reached in N
    steps"); the step that arrived was executed but an earlier one was not
    ("Reached at step N"); the arriving step was not executed ("Mapped at step
    N"). Only the first two are set in red.
    """
    if reached.walked:
        return trn("Reached in {n} step", "Reached in {n} steps", reached.steps, n=reached.steps), "reached"
    if reached.arrived:
        return tr("Reached at step {n}", n=reached.steps), "reached"
    return tr("Mapped at step {n}", n=reached.steps), "mapped"


def executed_step_count(
    path: Mapping[str, Any], edge_statuses: Sequence[str], *, include_context: bool = False
) -> tuple[int, int]:
    """``(executed, total)`` over the numbered steps of the route."""
    numbers = numbered_steps(path, include_context=include_context)
    executed = sum(
        1
        for index in numbers
        if index < len(edge_statuses) and edge_statuses[index] in WALKED_EDGE_STATUSES
    )
    return executed, len(numbers)


#: The display status a route is drawn under, mapped onto the route-evidence
#: vocabulary the reports and the platform already speak
#: (``assessment_progress.EVIDENCE_LABELS``, keyed by the web execution token).
_EVIDENCE_TOKEN_BY_STATUS: dict[str, str] = {
    "exploited": "success",
    "success": "success",
    "domain_compromised": "success",
    "partial": "partial",
    "safety_blocked": "blocked",
    "attempted": "attempted",
    "closed_by_configuration": "closed_by_configuration",
}


def route_evidence_sentence(route_status: str) -> str:
    """The route's evidence in the reports' own words, as a sentence.

    "Executed end to end", "Proven in part", "Not executed for safety",
    "Mapped, not executed"... read from the shared route-evidence SSOT, so the
    diagram never names a proof state differently from the page around it.
    """
    from adscan_core.reporting.assessment_progress import evidence_label  # noqa: PLC0415

    token = _EVIDENCE_TOKEN_BY_STATUS.get(str(route_status or "").strip().lower(), "")
    label = evidence_label(token).strip()
    if not label:
        return ""
    return f"{label[0].upper()}{label[1:]}."


def route_title(
    path: Mapping[str, Any],
    *,
    terminus_label: str,
    edge_statuses: Sequence[str],
    route_status: str = "",
    configuration_closed: bool = False,
    include_context: bool = False,
) -> tuple[str, str]:
    """``(title, subtitle)`` stating the route's conclusion.

    The title is the outcome the chain ends at (the same terminus label the
    outcome card prints) and how many steps it takes; the subtitle names the
    route's evidence in the reports' own words and, for a route proven only in
    part, how many of its steps ADscan executed. All from the route's own data.
    """
    executed, total = executed_step_count(path, edge_statuses, include_context=include_context)
    outcome = str(terminus_label or "").strip()
    if not outcome or total <= 0:
        return "", ""
    if configuration_closed:
        title = outcome
    else:
        title = trn("{outcome} in {n} step", "{outcome} in {n} steps", total, outcome=outcome, n=total)
    subtitle = route_evidence_sentence(route_status)
    if 0 < executed < total:
        count = trn(
            "{k} of {n} step executed by ADscan.",
            "{k} of {n} steps executed by ADscan.",
            total,
            k=executed,
            n=total,
        )
        subtitle = f"{subtitle} {count}".strip()
    return title, subtitle


# ── The object card ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CardLine:
    """One line of text inside a card, with the role that sets it."""

    text: str
    role: str


@dataclass(frozen=True)
class Card:
    """Everything the page needs to size and draw one node."""

    variant: str  # plain | hot | tier0 | outcome | stage
    fill: str
    stroke: str
    stroke_width: float
    dash: str = ""
    icon: str = ""
    icon_color: str = ""
    well_fill: str = ""
    target: bool = False
    lines: tuple[CardLine, ...] = field(default_factory=tuple)
    centered: bool = False

    def as_data(self) -> dict[str, Any]:
        """The card as the node's ``data.card`` payload."""
        return {
            "variant": self.variant,
            "fill": self.fill,
            "stroke": self.stroke,
            "strokeWidth": self.stroke_width,
            "dash": self.dash,
            "icon": self.icon,
            "iconColor": self.icon_color,
            "wellFill": self.well_fill,
            "target": self.target,
            "centered": self.centered,
            "lines": [{"text": line.text, "role": line.role} for line in self.lines],
        }


def object_card(
    *,
    name: str,
    details: Sequence[str],
    kind: str,
    tier0: bool,
    hot: bool,
    reached: ReachedAt | None = None,
) -> Card:
    """The card an object on a route draws as.

    ``hot`` means an executed step reached the object: its border and icon turn
    red, because a walked hop landed on it. A Tier 0 object carries the target
    mark and the Tier 0 eyebrow instead of its class icon, and the line saying
    how far into the route it was reached.
    """
    colors = route_colors()
    lines: list[CardLine] = []
    if tier0:
        lines.append(CardLine(tier0_eyebrow(kind), "eyebrow"))
    lines.append(CardLine(name, "name"))
    lines.extend(CardLine(text, "detail") for text in details if str(text).strip())
    if tier0 and reached is not None:
        text, role = reached_line(reached)
        lines.append(CardLine(text, role))
    stroke = colors["red"] if hot else (colors["teal_border"] if tier0 else colors["line"])
    width = GEOMETRY["card_stroke_hot"] if hot else GEOMETRY["card_stroke"]
    if tier0:
        return Card(
            variant="tier0",
            fill=colors["teal_wash"],
            stroke=colors["red"] if hot else colors["teal"],
            stroke_width=width,
            target=True,
            lines=tuple(lines),
        )
    return Card(
        variant="hot" if hot else "plain",
        fill=colors["surface"],
        stroke=stroke,
        stroke_width=width,
        icon=icon_for_kind(kind),
        icon_color=colors["red"] if hot else colors["ink_muted"],
        well_fill=colors["red_wash"] if hot else colors["icon_well"],
        lines=tuple(lines),
    )


def outcome_card(*, label: str, fill: str) -> Card:
    """The verdict a route closes on: a filled card in the outcome's own ink.

    ``fill`` is the palette's terminus style for the route's class, so the
    verdict keeps the colour it was derived to have.
    """
    ink = fill or route_colors()["red"]
    return Card(
        variant="outcome",
        fill=ink,
        stroke=ink,
        stroke_width=0.0,
        lines=(CardLine(label, "outcome"),),
        centered=True,
    )


def stage_card(*, lines: Sequence[str], held: bool, proven: bool) -> Card:
    """One stage of an object's state track.

    The state logic decides held versus access and proven versus mapped; this
    only gives each its look: a control stage an executed step reached is the
    red-tinted card (the route took the object over), an access stage is
    outlined in amber (the route stands on it without control), and either one
    no executed step reached is dashed.
    """
    colors = route_colors()
    text = [CardLine(str(line), "stage" if index == 0 else "detail") for index, line in enumerate(lines) if str(line)]
    if held:
        return Card(
            variant="stage",
            fill=colors["red_wash"] if proven else colors["surface"],
            stroke=colors["red"] if proven else colors["slate"],
            stroke_width=GEOMETRY["card_stroke_hot"] if proven else GEOMETRY["card_stroke"],
            dash="" if proven else "5 3",
            lines=tuple(text),
            centered=True,
        )
    return Card(
        variant="stage",
        fill=colors["surface"],
        stroke=colors["amber"],
        stroke_width=GEOMETRY["card_stroke_hot"] if proven else GEOMETRY["card_stroke"],
        dash="" if proven else "5 3",
        lines=tuple(text),
        centered=True,
    )


@dataclass(frozen=True)
class Capsule:
    """The technique of one move, sitting on its line."""

    text: str
    walked: bool
    number: int | None = None
    #: Ink of the move's own line, for a hop that is neither walked nor inferred.
    line_color: str = ""

    def as_data(self) -> dict[str, Any]:
        """The capsule as the edge's ``data.capsule`` payload."""
        colors = route_colors()
        if self.walked:
            # Executed: the line's own ink (red end to end, the gold of an
            # entry step proven on a route proven in part).
            solid = self.line_color or colors["red"]
            fill, stroke, ink = solid, solid, colors["on_red"]
            num_fill, num_ink = colors["on_red"], solid
        else:
            accent = self.line_color or colors["inferred"]
            fill, stroke, ink = colors["surface"], accent, accent
            num_fill, num_ink = accent, colors["on_red"]
        return {
            "text": self.text,
            "number": self.number,
            "fill": fill,
            "stroke": stroke,
            "ink": ink,
            "numFill": num_fill,
            "numInk": num_ink,
        }


# ── Fonts for the layout page ────────────────────────────────────────────────

_LAYOUT_FACES: tuple[tuple[str, str, int], ...] = (
    ("Inter", "Inter-400.woff2", 400),
    ("Inter", "Inter-600.woff2", 600),
    ("Inter", "Inter-700.woff2", 700),
    ("JetBrains Mono", "JetBrainsMono-600.woff2", 600),
)


@lru_cache(maxsize=1)
def layout_font_css() -> str:
    """``@font-face`` rules for the headless layout page, inlined as data URIs.

    The page measures every label to size its card, so it has to measure with
    the shipped faces rather than whatever the host has installed. Read from the
    report font kit; nothing is fetched. A face the kit lacks is skipped and the
    page measures with its fallback.
    """
    from adscan_internal.services.report_design.fonts import (  # noqa: PLC0415
        _read_font_file,
    )

    rules: list[str] = []
    for family, filename, weight in _LAYOUT_FACES:
        data = _read_font_file(filename)
        if not data:
            continue
        encoded = base64.b64encode(data).decode("ascii")
        rules.append(
            "@font-face{font-family:'%s';font-weight:%d;font-style:normal;"
            "src:url(data:font/woff2;base64,%s) format('woff2');}" % (family, weight, encoded)
        )
    return "\n".join(rules)


# ── The key's swatches ───────────────────────────────────────────────────────

#: Key rows this style adds to the palette's, each decoding a mark the route
#: style draws. Read when the key is built, so they follow the report language.
TIER0_TARGET_LEGEND = gettext_noop("Tier 0 object: the target mark, grouped in the Tier 0 area")
REACHED_LEGEND = gettext_noop("Red border: an executed step reached this object")
STEP_NUMBER_LEGEND = gettext_noop("Numbered capsule: the technique of that step in the list below")
ROUTE_COUNT_LEGEND = gettext_noop(
    "Number on a line: how many attack paths pass along it; the line is red when at least one of "
    "them was executed end to end"
)


def _swatch_svg(width: float, height: float, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:g}" height="{height:g}" '
        f'viewBox="0 0 {width:g} {height:g}" aria-hidden="true" focusable="false">{body}</svg>'
    )


def icon_markup(name: str, x: float, y: float, size: float, color: str, *, stroke: float = 2.0) -> str:
    """One icon at ``(x, y)`` (top-left), ``size`` units square."""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:g},{y:g}) scale({scale:.4f})" fill="none" stroke="{color}" '
        f'stroke-width="{stroke:g}" stroke-linecap="round" stroke-linejoin="round">'
        f"{ICONS.get(name, ICONS['circle-dashed'])}</g>"
    )


def target_markup(cx: float, cy: float, *, ring: float, core: float, stroke: float, color: str) -> str:
    """The concentric target of the logo: a ring and a filled core."""
    return (
        f'<circle cx="{cx:g}" cy="{cy:g}" r="{ring:g}" fill="none" stroke="{color}" stroke-width="{stroke:g}"/>'
        f'<circle cx="{cx:g}" cy="{cy:g}" r="{core:g}" fill="{color}"/>'
    )


def legend_swatch_svg(entry: Any) -> str:
    """The swatch for one key row, drawn with the piece the diagram draws.

    A kind row is a small card with that class's icon; an outcome row is the
    filled verdict card; an edge row is the line in its own ink and dash; the
    rows this style adds draw the target mark, the red border and the numbered
    capsule. Returns an empty string for a row it has no swatch for, and the
    template then keeps its own.
    """
    colors = route_colors()
    kind = getattr(entry, "kind", "")
    key = str(getattr(entry, "key", ""))
    if kind == "edge":
        style = palette.edge_style(key) if key in palette.EDGE_STYLES else None
        if style is None:
            color, width, dash = colors["slate"], 2.0, ""
            marker = getattr(entry, "marker", "")
            if key == palette.ROUTE_END_EDGE_CLASS:
                color = colors["slate_light"]
            body = f'<line x1="1" y1="5" x2="23" y2="5" stroke="{color}" stroke-width="{width:g}"/>'
            if marker == "tee":
                body += f'<line x1="23" y1="1" x2="23" y2="9" stroke="{color}" stroke-width="2"/>'
            return _swatch_svg(26, 10, body)
        dash = {"dashed": ' stroke-dasharray="5 3"', "dotted": ' stroke-dasharray="1.5 2"'}.get(style.line, "")
        return _swatch_svg(
            26,
            10,
            f'<line x1="1" y1="5" x2="20" y2="5" stroke="{style.color}" stroke-width="{min(style.width, 3):g}"{dash}/>'
            f'<polygon points="25,5 19,1.8 19,8.2" fill="{style.color}"/>',
        )
    if key == "tier0-target":
        return _swatch_svg(
            16,
            16,
            target_markup(8, 8, ring=6, core=2.6, stroke=1.8, color=colors["teal"]),
        )
    if key == "reached-hot":
        return _swatch_svg(
            22,
            14,
            f'<rect x="1" y="1" width="20" height="12" rx="3" fill="{colors["surface"]}" '
            f'stroke="{colors["red"]}" stroke-width="1.8"/>',
        )
    if key == "step-number":
        return _swatch_svg(
            30,
            14,
            f'<rect x="0.5" y="0.5" width="29" height="13" rx="6.5" fill="{colors["red"]}"/>'
            f'<circle cx="7" cy="7" r="4.6" fill="{colors["on_red"]}"/>'
            f'<rect x="14" y="5.6" width="11" height="2.8" rx="1.4" fill="{colors["on_red"]}"/>',
        )
    if key == "route-count":
        return _swatch_svg(
            24,
            14,
            f'<rect x="0.75" y="0.75" width="22.5" height="12.5" rx="6.25" fill="{colors["surface"]}" '
            f'stroke="{colors["inferred"]}" stroke-width="1.2"/>'
            f'<text x="12" y="10.2" text-anchor="middle" font-family="{MONO_STACK}" font-size="8" '
            f'font-weight="600" fill="{colors["inferred"]}">14</text>',
        )
    if key.startswith("terminus"):
        return _swatch_svg(
            22, 14, f'<rect x="1" y="1" width="20" height="12" rx="3" fill="{getattr(entry, "color", colors["red"])}"/>'
        )
    if key == palette.ENTRY_MARKER_CLASS:
        return _swatch_svg(
            24,
            16,
            f'<rect x="1.5" y="1.5" width="21" height="13" rx="5" fill="none" stroke="{palette.entry_ring_color()}" stroke-width="1.6"/>'
            f'<rect x="4.5" y="4.5" width="15" height="7" rx="2.5" fill="{colors["surface"]}" '
            f'stroke="{colors["line"]}" stroke-width="1"/>',
        )
    state = str(getattr(entry, "state", "") or "")
    if state:
        held = state.startswith("compromised")
        mapped = state.endswith("mapped")
        if state == "property":
            stroke, fill, dash = colors["line"], colors["surface"], ""
        elif held:
            stroke = colors["slate"] if mapped else colors["red"]
            fill = colors["surface"] if mapped else colors["red_wash"]
            dash = ' stroke-dasharray="3 2"' if mapped else ""
        else:
            stroke, fill = colors["amber"], colors["surface"]
            dash = ' stroke-dasharray="3 2"' if mapped else ""
        return _swatch_svg(
            22, 14, f'<rect x="1" y="1" width="20" height="12" rx="3" fill="{fill}" stroke="{stroke}" stroke-width="1.5"{dash}/>'
        )
    if getattr(entry, "in_place", False):
        return _swatch_svg(
            30,
            14,
            f'<rect x="0.75" y="0.75" width="28.5" height="12.5" rx="3" fill="{colors["surface"]}" stroke="{colors["line"]}" stroke-width="1"/>'
            f'<rect x="3" y="3.5" width="9" height="7" rx="2" fill="{colors["surface"]}" stroke="{colors["amber"]}" stroke-width="1.2"/>'
            f'<rect x="18" y="3.5" width="9" height="7" rx="2" fill="{colors["red_wash"]}" stroke="{colors["red"]}" stroke-width="1.2"/>',
        )
    if key in palette.NODE_STYLES:
        return _swatch_svg(
            16,
            16,
            f'<rect x="0.75" y="0.75" width="14.5" height="14.5" rx="3.5" fill="{colors["icon_well"]}" '
            f'stroke="{colors["line"]}" stroke-width="0.8"/>'
            + icon_markup(icon_for_kind(key), 2.5, 2.5, 11, colors["ink_muted"], stroke=2.2),
        )
    return ""


def escape(text: str) -> str:
    """Escape text for an SVG text node or attribute."""
    return html.escape(str(text), quote=True)


def route_legend_rows(elements: Sequence[Mapping[str, Any]]) -> list[Any]:
    """The key rows for the marks this style adds, read back off the elements.

    Like ``palette.legend_for_elements``: a mark the diagram draws is one more
    flag on an element, so the key cannot omit a mark that is on the page.
    """
    has_target = has_hot = has_number = has_count = False
    for element in elements or []:
        data = element.get("data") if isinstance(element.get("data"), Mapping) else {}
        card = data.get("card") if isinstance(data.get("card"), Mapping) else {}
        capsule = data.get("capsule") if isinstance(data.get("capsule"), Mapping) else {}
        has_target = has_target or bool(card.get("target"))
        has_hot = has_hot or card.get("variant") == "hot" or (
            card.get("variant") == "tier0" and card.get("stroke") == route_colors()["red"]
        )
        has_number = has_number or capsule.get("number") is not None
        has_count = has_count or data.get("routeCount") is not None
    colors = route_colors()
    rows: list[Any] = []
    if has_target:
        rows.append(palette.LegendEntry("node", "tier0-target", gettext(TIER0_TARGET_LEGEND), colors["teal"], "round-rectangle", 0.0))
    if has_hot:
        rows.append(palette.LegendEntry("node", "reached-hot", gettext(REACHED_LEGEND), colors["red"], "round-rectangle", 0.0))
    if has_number:
        rows.append(palette.LegendEntry("node", "step-number", gettext(STEP_NUMBER_LEGEND), colors["red"], "round-rectangle", 0.0))
    if has_count:
        rows.append(palette.LegendEntry("node", "route-count", gettext(ROUTE_COUNT_LEGEND), colors["inferred"], "round-rectangle", 0.0))
    return rows


_MARK_ROWS: tuple[str, ...] = ("route-start", "tier0-target", "reached-hot", "step-number", "route-count")


def _legend_rank(entry: Any) -> tuple[int, int]:
    key = str(getattr(entry, "key", ""))
    if getattr(entry, "kind", "") == "edge":
        order = list(palette.EDGE_STYLES)
        return (4, order.index(key) if key in order else len(order))
    kinds = [k for k in palette.NODE_STYLES if not k.startswith("terminus")]
    if key in kinds:
        return (0, kinds.index(key))
    if key in _MARK_ROWS:
        return (1, _MARK_ROWS.index(key))
    if key.startswith("terminus"):
        order = list(palette.NODE_STYLES)
        return (3, order.index(key) if key in order else 0)
    return (2, 0)


def order_legend(entries: Sequence[Any]) -> list[Any]:
    """The key in reading order: what each object is, the marks drawn on the
    cards, the states of a track, the outcomes, then the lines."""
    return sorted(entries, key=_legend_rank)


def with_swatches(entries: Sequence[Any]) -> list[Any]:
    """The key rows, in reading order, with the route style's swatch on each."""
    return [entry._replace(swatch=legend_swatch_svg(entry)) for entry in order_legend(entries)]
