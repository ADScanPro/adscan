"""One palette for every attack-path diagram, and the legend that decodes it.

A diagram that a reader cannot decode is discounted, and a diagram drawn in a
palette the surrounding document never uses reads as pasted in from somewhere
else. Both were true of the shipped sample: the overview map drew blue ellipses,
purple hexagons and red ellipses against four edge line styles, none of them
explained anywhere, in saturated web colours against a deep-teal editorial
report. So the colours and the legend are the SAME job — pick them once here,
and derive the legend from the same table rather than writing it out again.

Three rules the table holds to.

**Red is severity, and nothing else.** The report reserves ``#b91c1c`` for
severity and for the compromise outcome a route ends at. Spending it on "this
node is a group" leaves the reader no way to tell a classification from a
verdict, which is how a map ends up with eight red ellipses and no meaning.
Everything that is not an outcome is drawn in the document's own teal, navy and
slate.

**And an OUTCOME's fill is a pure function of WHICH outcome it is.** Red is the
only severity signal a skimming reader decodes without reading, so an outcome
box that is red when the route did not end in compromise spends the document's
loudest signal on a claim it does not make. That is what shipped: the fill was
chosen by the call site rather than derived, every site but one passed the red
style, and four distinct outcomes printed in two colours — a ``TIER 0 FOOTHOLD``
box drawn red an inch below the amber status chip naming it, on a report that
spends two pages defending exactly that distinction and prints the split in its
executive counts. The fill is now derived from the route's compromise class
(:func:`terminus_style_for_compromise_class`), from the same vocabulary the
chips and the reach legend already resolve from.

**A shape carries the kind of thing, and NOTHING else — never where the node
sits on a route.** A shape that also means "this is where the route starts"
cannot mean both, and the reader resolves the ambiguity wrongly: on the shipped
sample ``DOMAIN USERS`` drew as a hexagon on the map (a group, correct) and as
the entry-point rounded rectangle on its own routes, so a reader decoding the
second page against the key they learned on the first concluded that the
document's headline principal and ``DOMAIN ADMINS`` were two different kinds of
thing. They are both groups. Where a route STARTS is real and useful
information, so it survives — as a DECORATION on the class shape
(:data:`ENTRY_RING`), never as a shape of its own. A group that starts a route
reads as "a group, and this is where it begins".

Colour carries how far the object sits from the attacker; both shape and colour
are decoded in the legend, so neither has to be guessed.

**Nothing draws in a style the key attributes to something else.** A graph
carries twelve object classes and the key used to name four, so every unlisted
class fell through to the ``user`` default — which on the shipped sample gave the
``CN=Users`` container the entry-point style the key promised for something else
entirely. So the table covers every class the collector emits, grouped into
categories a reader can act on rather than an object-class taxonomy, and the one
genuine fallback (:data:`DEFAULT_NODE`) is a neutral style of its own that no
legend row claims.

**Edge appearance carries evidence, not severity.** A red line was executed
end to end, a solid gold line is the proven entry of a route proven in part, a
dashed amber line
was attempted, a dotted navy line was confirmed and deliberately not executed,
and a teal dashed line was mapped from configuration. The words are the four
proof states the route counts use. That is the ``Exposure Validation`` distinction the
report rests on, and it is the one thing a reader most needs decoded — the
sample drew all four and explained none.

Both renderers (Cytoscape and the Graphviz fallback) and the template legend
consume this module, so a colour cannot drift between the two engines or
between a diagram and the key beside it.
"""

from __future__ import annotations

import contextlib
import contextvars
from typing import Iterator, NamedTuple

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop
from adscan_core.reporting.route_overlay import (
    RouteOverlay,
    build_route_overlay,
    legend_text,
    overlay_route_from_record,
    route_end_note,
)


class NodeStyle(NamedTuple):
    """How one kind of graph object is drawn, and what the legend calls it."""

    #: Cytoscape shape keyword.
    shape: str
    #: Graphviz shape keyword for the fallback renderer.
    dot_shape: str
    #: Fill colour.
    fill: str
    #: Label colour drawn on that fill.
    ink: str
    #: What the legend calls it, in the client's vocabulary.
    legend: str


class EdgeStyle(NamedTuple):
    """How one evidence status is drawn, and what the legend calls it."""

    #: Stroke colour.
    color: str
    #: Relative stroke width, in graph units.
    width: float
    #: ``solid`` | ``dashed`` | ``dotted``.
    line: str
    #: What the legend calls it, in the client's vocabulary.
    legend: str


# ── Ink ──────────────────────────────────────────────────────────────────────
#
# Mirrors ``report_design/_css/tokens_corporate_light.css``. The diagram is
# generated in a headless page that carries no theme CSS, so the values cannot
# be read from a custom property at render time and are restated here. The
# contract test asserts they still match the token file.

#: Brand teal, in the three weights the token file declares.
TEAL = "#0e6e78"
TEAL_DEEP = "#0a545c"
TEAL_LIGHT = "#1aa0ae"

#: Navy / slate ink, for objects the attacker does not yet hold.
NAVY = "#0f172a"
SLATE = "#475569"
SLATE_LIGHT = "#94a3b8"
SLATE_PALE = "#cbd5e1"

#: Severity red. Reserved for the compromise OUTCOME and for a proven route —
#: never for classifying an object.
CRITICAL = "#b91c1c"

#: Paper, for label ink drawn on a dark fill.
PAPER = "#ffffff"

#: Amber, for a route that was attempted and did not complete.
AMBER = "#b45309"

#: Gold, for the entry step of a route proven in part ("Entry step proven").
#: The colour of the "Partially validated" chip the report prints beside such a
#: route (``components.css`` ``.chip.partial``, token ``--partial``): the key
#: then tells the two proof states apart by their ink, not only by their words,
#: and neither borrows the red reserved for a route executed end to end. Solid,
#: unlike the dashed amber of an attempt, because the step WAS executed.
PARTIAL = "#B8860B"

#: The verdict ink for a route that advances toward Tier 0 without reaching it.
#:
#: Named separately from :data:`SLATE` even though slate is where it started,
#: because the two answer different questions and only one of them can move. A
#: user ellipse drawn in slate says "an ordinary account", and it competes with
#: nothing; a stepping-stone outcome box says "this route did NOT reach Tier 0",
#: and it competes with the three other verdicts on the same axis. Sharing one
#: constant meant separating the verdict would have darkened every account on
#: every diagram to fix a problem accounts do not have.
#:
#: The value is :data:`NAVY`, the document's body ink — see the
#: ``terminus_stepping_stone`` style for the measurement that chose it.
STEPPING_STONE = NAVY

#: Green, for an avenue observed to be closed by configuration. Positive.
#:
#: Deep rather than mid: at ``#15803d`` it carried the SAME relative luminance
#: as :data:`AMBER` (0.1593 against 0.1591, a contrast ratio of 1.001), so the
#: two were one ink to any reader not seeing the hue — a page desaturated into a
#: board pack, or a reader with a red-green deficiency. Amber marks a live
#: foothold on a Tier 0 asset and green marks an avenue the client's own
#: configuration already closes, so the two collapsing inverts the order a
#: reader would remediate in. Deeper measures 1.81 against amber.
GREEN = "#14532d"


# ── Node styles ──────────────────────────────────────────────────────────────
#
# Ordered darkest-to-lightest by how far the object sits from the attacker's
# starting position, so the map reads as a gradient toward the outcome even
# before the legend is consulted.

NODE_STYLES: dict[str, NodeStyle] = {
    # An ordinary account passed through on the way.
    "user": NodeStyle(
        shape="ellipse", dot_shape="ellipse", fill=SLATE, ink=PAPER,
        legend=gettext_noop("User account"),
    ),
    # A group whose membership carries the privilege.
    "group": NodeStyle(
        shape="hexagon", dot_shape="hexagon", fill=TEAL_LIGHT, ink=NAVY,
        legend=gettext_noop("Group: privilege held by membership"),
    ),
    # A machine account or host. A cut-cornered box rather than the plain one:
    # the plain rounded rectangle belongs to the route's OUTCOME, which is a
    # verdict rather than an object, and a host is an object.
    "computer": NodeStyle(
        shape="cut-rectangle", dot_shape="box3d", fill=NAVY, ink=PAPER,
        legend=gettext_noop("Computer or machine account"),
    ),
    # The domain object itself. Drawn as an octagon rather than sharing the
    # group's hexagon: two categories separated only by fill are two categories
    # a reader has to compare colours to tell apart, and the map's whole promise
    # is that a shape is readable on its own.
    "domain": NodeStyle(
        shape="octagon", dot_shape="doubleoctagon", fill=TEAL_DEEP, ink=PAPER,
        legend=gettext_noop("Domain"),
    ),
    # A Tier 0 principal the route is heading for.
    "privileged": NodeStyle(
        shape="ellipse", dot_shape="ellipse", fill=NAVY, ink=PAPER,
        legend=gettext_noop("Privileged (Tier 0) principal"),
    ),
    # Certificate infrastructure — the certification authorities, the templates
    # they issue from, and the trust stores that make an issued certificate
    # count. One category, because to a reader deciding what to fix they are one
    # system: the objects a certificate-services abuse runs through.
    "certificate": NodeStyle(
        shape="diamond", dot_shape="diamond", fill=TEAL, ink=PAPER,
        legend=gettext_noop("Certificate services object"),
    ),
    # Directory structure — where objects live and what policy reaches them.
    # A container, an organisational unit and a group policy object are not the
    # same thing, but the reader's question about all three is the same one:
    # what does control here reach downwards?
    "directory": NodeStyle(
        shape="tag", dot_shape="folder", fill=SLATE_PALE, ink=NAVY,
        legend=gettext_noop("Directory container or policy object"),
    ),
    # What the route ends at when the route ends in COMPROMISE. The one place
    # red is spent, because this is the outcome, not a classification.
    #
    # Red is the ONLY severity signal a skimming reader decodes without reading,
    # so it is spent on the one outcome that earns it — see the terminus family
    # below, which is what stops the other three outcomes borrowing it.
    "terminus": NodeStyle(
        shape="round-rectangle", dot_shape="box", fill=CRITICAL, ink=PAPER,
        legend=gettext_noop("Outcome: full domain compromise"),
    ),
    # Tier 0 reached, control NOT proven: a foothold on a Tier 0 asset, or
    # takeover of a Tier 0 escalation group. Amber, which is what the status
    # chip beside the route title and the reach legend on the document's own
    # key already render these two in — the diagram simply stops contradicting
    # the chip an inch away from it.
    "terminus_reached": NodeStyle(
        shape="round-rectangle", dot_shape="box", fill=AMBER, ink=PAPER,
        legend=gettext_noop("Outcome: Tier 0 reached, control not proven"),
    ),
    # A validated route that advances toward Tier 0 without arriving at it. It
    # is a real finding and keeps a verdict box, but neither severity ink is
    # honest here: red would claim a compromise that did not happen and amber
    # would claim Tier 0 was reached. Drawn in the document's own darkest ink —
    # the deliberately unalarming register the reach legend gives this class.
    #
    # Deep rather than mid-slate, for the reason the green above is deep. At
    # ``#475569`` it sat 8.2 greyscale levels from severity red — the CLOSEST
    # pair in the whole verdict family, tighter even than the amber/red pair
    # that was left alone deliberately — so in a page desaturated into a board
    # pack, or to a reader not resolving the hue, a route that merely advances
    # toward Tier 0 read as a proven domain compromise. That is the inflating
    # direction, on the one document that sells by not overstating itself.
    # ``#0f172a`` is the theme's own body ink and sits 52.2 levels from red and
    # 37.1 from green, which moves this class from the worst-separated pair in
    # the family to a comfortably clear one.
    "terminus_stepping_stone": NodeStyle(
        shape="round-rectangle", dot_shape="box", fill=STEPPING_STONE, ink=PAPER,
        legend=gettext_noop("Outcome: advances toward Tier 0, does not reach it"),
    ),
    # The outcome of a route the client's own configuration ALREADY CLOSES. It
    # is the one node in the document that means good news, and it drew in the
    # identical red the compromise outcome wears — so the single figure that
    # says the client did something right was, at a glance, indistinguishable
    # from catastrophe, with only the green edge running into it and the words
    # inside it to tell them apart. Green is the ink this category already owns
    # on the edges (see ``closed_by_configuration``), so the terminus simply
    # joins its own line rather than borrowing severity's.
    "terminus_positive": NodeStyle(
        shape="round-rectangle", dot_shape="box", fill=GREEN, ink=PAPER,
        legend=gettext_noop("Outcome: closed by configuration already in place"),
    ),
    # Anything the collector labelled with a class this table does not name.
    # Deliberately its OWN style with its OWN row rather than an alias of an
    # existing one: an unrecognised object that borrows a named category's
    # appearance is worse than an unrecognised object that says so, because the
    # key then vouches for a classification nobody made. Kept last so the legend
    # reads it after the categories it is a fallback from.
    "other": NodeStyle(
        shape="barrel", dot_shape="cylinder", fill=SLATE_LIGHT, ink=NAVY,
        legend=gettext_noop("Other directory object"),
    ),
}

#: Where an unrecognised kind lands. It is the ``other`` style — a neutral
#: appearance no legend row attributes to a named category — never one of the
#: categories, so a shape can never claim a meaning the key gives to something
#: else.
DEFAULT_NODE = NODE_STYLES["other"]


# ── What the route ends at: a fill derived from the OUTCOME class ────────────
#
# The terminus is the one node in a chain diagram that states a VERDICT, and its
# fill is the only severity signal a skimming reader decodes without reading the
# words inside it. So the fill has to be a function of which verdict it is —
# and it was not: the renderers took a style NAME, and every call site but one
# passed the red compromise style, so four distinct outcomes printed in two
# colours.
#
# The document contradicted itself within an inch of white space as a result. A
# route classed ``tier0_foothold`` drew a red box under a status chip rendering
# ``TIER 0 FOOTHOLD`` in amber, with the running-text terminus eight lines below
# it in amber again; the reach legend on the document's own key page renders
# ``TIER 0 GROUP TAKEOVER`` amber and ``FULL DOMAIN COMPROMISE`` red. The report
# already knew the right colour in three places and drew the fourth wrong.
#
# The cost is not cosmetic. The report sells on the distinction between a proven
# domain compromise and access whose takeover is unproven — it spends two pages
# defending that distinction and prints the split in its executive counts — and
# a wall of identical red boxes collapses it, so the document reads as
# overstating itself against its own numbers. On a public sales sample that is
# worse than under-claiming.
#
# The fix is the same one that fixed SHAPE: derive it from a class, rather than
# letting a call site choose an appearance. This map is keyed on
# ``CompromiseClass`` VALUES (``services.compromise_class``) — the same vocabulary
# the status chips, the reach legend and ``compromise_terminus_label`` already
# resolve from, so there is no second taxonomy to keep in step. The palette does
# not IMPORT that module (it is consumed by the web mirror and must stay
# dependency-light); the contract test asserts the keys are exactly the enum's.

#: Which terminus style each compromise class ends at. Ordered as the reach
#: ladder is: compromise, then Tier 0 reached but not controlled, then the
#: waypoints that reach neither.
COMPROMISE_CLASS_TERMINUS: dict[str, str] = {
    # Control of a Tier 0 asset — the route ended in domain compromise.
    "domain_breaker": "terminus",
    # On a Tier 0 asset, control pending; and control of a Tier 0 escalation
    # group, one technique from the domain. Both are "Tier 0 reached, not
    # proven owned", which is exactly the distinction the amber chip draws, so
    # they share the amber terminus rather than splitting into two oranges a
    # reader would have to compare side by side to tell apart.
    "tier0_foothold": "terminus_reached",
    "privileged_escalator": "terminus_reached",
    # Control of a direct Tier 0 account whose onward step to the domain was
    # not found. Red is reserved for a route that reached the domain itself, so
    # this one takes the amber "Tier 0 reached, domain compromise not shown"
    # ink; the class is normally empty and its label carries the explanation.
    "tier0_control": "terminus_reached",
    # A validated route that advances toward Tier 0 without arriving. It is a
    # real finding and stays on the page, but drawing it in either severity ink
    # would tell the reader Tier 0 was reached when it was not.
    "compromise_enabler": "terminus_stepping_stone",
    "unauthenticated_principal": "terminus_stepping_stone",
    "none": "terminus_stepping_stone",
}

#: Terminus style for a route whose configuration ALREADY closes it. Selected by
#: the route's STATUS rather than its class — the class still records what the
#: route would have reached, and the terminus records what actually happens.
CONFIGURATION_CLOSE_TERMINUS = "terminus_positive"

#: Every outcome style, DERIVED from the table rather than listed again, so an
#: outcome added above cannot be left out of the key that has to decode it.
_TERMINUS_KINDS: frozenset[str] = frozenset(
    key for key in NODE_STYLES if key.startswith("terminus")
)


def terminus_style_for_compromise_class(compromise_class: str | None) -> str:
    """Return which outcome style a route of this class ends at.

    The single place the four outcomes are assigned their ink, so a diagram
    cannot draw a verdict in a colour the status chip beside it contradicts.
    An unrecognised class falls back to the compromise terminus, matching the
    report's own default for a path whose class did not resolve
    (``compromise_terminus_label_for_key``) — the conservative reading, since a
    route whose class is unknown must not be drawn as though Tier 0 was missed.
    """
    key = str(compromise_class or "").strip().lower()
    return COMPROMISE_CLASS_TERMINUS.get(key, "terminus")


# ── The class's ink, for every surface that is not a diagram ─────────────────
#
# The words a class is described in already come from ONE source
# (``compromise_class.reach_glossary`` and its label functions — the report
# template's own comments say "no reach wording lives in the template"). The
# COLOUR did not, and each surface picked its own: the key that teaches the
# colour code drew ``TIER 0 FOOTHOLD`` in ``#dc2626`` red while the routes it
# explains drew it amber, so a reader learned on page 7 that a foothold is as
# severe as a compromise and met the contradiction thirty pages later. At that
# point every colour in the document stops carrying information, which is worse
# than having drawn none: the key's whole job is to make the ink mean something.
#
# So the ink is derived here, from the SAME table the diagram's terminus fill
# comes from. A class has one colour, and a surface asks for it rather than
# declaring one. This is the exact treatment that fixed SHAPE (derive from the
# object's class) and the terminus FILL (derive from the route's class), applied
# to the surfaces those two fixes did not reach.


def ink_for_compromise_class(
    compromise_class: str | None,
    *,
    closed_by_configuration: bool = False,
) -> str:
    """Return the ONE colour a compromise class is drawn in, on any surface.

    The single source of truth behind the reach key's rail, the executive
    reach cards, a route's header chip and its spine rail — the surfaces that
    are not diagrams and therefore never went through
    :func:`terminus_style_for_compromise_class`. It resolves through that same
    map, so a class cannot be one colour in the key and another in the routes
    the key decodes.

    Args:
        compromise_class: The route's :class:`CompromiseClass` value. An
            unrecognised value resolves conservatively to the compromise ink,
            matching every other fallback in this module.
        closed_by_configuration: ``True`` when the client's own configuration
            already ends this route. The class still records what the route
            WOULD have reached, but what actually happens is that nothing does —
            so the route is drawn in the green this document gives the one
            category that means good news, exactly as its terminus and its edges
            already are. Without this, a route headed ``ATTACK SURFACE REDUCED``
            carried a red chip an inch from a green terminus, framing the four
            findings that credit the client's hardening in the same ink as
            nineteen live compromise routes.

    Returns:
        A hex colour from this module's ink, never raising.
    """
    if closed_by_configuration:
        return node_style(CONFIGURATION_CLOSE_TERMINUS).fill
    return node_style(terminus_style_for_compromise_class(compromise_class)).fill


def compromise_class_ink_map() -> dict[str, str]:
    """Return ``{compromise class value: hex ink}`` for every class.

    What a template is handed so its stylesheet can stop declaring a hue per
    class. Derived from :data:`COMPROMISE_CLASS_TERMINUS`, so a class added to
    the engine arrives with its colour already decided rather than falling
    through to whatever the last CSS rule happened to be.
    """
    return {key: ink_for_compromise_class(key) for key in COMPROMISE_CLASS_TERMINUS}


#: The ink a route whose configuration already closes it is drawn in, on the
#: non-diagram surfaces. Exposed by name because the template needs it as a
#: value, and because naming it here is what keeps the header chip, the spine
#: rail and the terminus box reading one answer.
CONFIGURATION_CLOSE_INK = NODE_STYLES[CONFIGURATION_CLOSE_TERMINUS].fill


# ── Where a route starts: a decoration, never a shape ────────────────────────
#
# "Where the route starts" is genuinely useful and stays on the page. What it
# may NOT do is take a shape, because a shape is spent on the object class and
# the key spends it once. So it draws as a ring around whatever shape the node
# already has, and gets a key row of its own that says so.
#
# This is what makes the two facts compose rather than compete: a group that
# starts a route is a hexagon WITH a ring — "a group, and this is where it
# begins" — instead of a rounded rectangle the reader has to reconcile against
# the hexagon the same principal wore on the previous page.

#: Stroke colour of the start-of-route ring: the document's brand teal.
#:
#: **It is drawn OUTSIDE the shape, held off it by :data:`ENTRY_RING_OFFSET`,
#: and that is what makes the colour choice sound.** A ring drawn ON the node's
#: border has to stay legible against whichever of the ten fills it surrounds,
#: and no single colour does: measured as WCAG contrast ratios, brand teal is
#: 1.00 against the certificate diamond (the identical colour — an invisible
#: ring), 1.19 against the green outcome and 1.27 against a user ellipse, where
#: a graphical mark needs 3:1 to be reliably perceivable. Every other candidate
#: fails somewhere too, because the table deliberately spans dark navy to pale
#: slate. Moved off the shape, the ring's background is the diagram card rather
#: than the fill — ONE known colour, against which brand teal measures 5.45:1 —
#: so its legibility stops depending on which shape it happens to decorate.
#: That independence is the whole point of making it a decoration.
ENTRY_RING = TEAL

#: Stroke width of the ring, in graph units, before the diagram's font scale.
ENTRY_RING_WIDTH = 2.5

#: Gap between the node's edge and the ring, in graph units. Load-bearing, not
#: cosmetic: it is what puts the card background behind the ring instead of the
#: node's fill (see :data:`ENTRY_RING`).
ENTRY_RING_OFFSET = 2.5

#: The class both engines tag a start-of-route node with, and the key row that
#: decodes it. It is NOT a member of :data:`NODE_STYLES`: everything in that
#: table answers "what kind of object is this", and this answers a different
#: question about a node that already has an answer to the first one.
ENTRY_MARKER_CLASS = "route-start"
ENTRY_MARKER_LEGEND = gettext_noop("Ringed: where the route starts")


# ── A step performed ON an object: stated inside it, never drawn as a loop ───
#
# Some steps do not MOVE. Reading credentials out of a machine's memory, and the
# other in-place credential techniques, start and finish on the same object —
# the route stands where it already is and comes away holding more. Drawn as a
# graph edge that is a loop leaving one node and re-entering it, which Cytoscape
# renders as a curved arc labelled along its own tangent: on the shipped sample
# that was the one step in the whole document running BACKWARDS against its row.
# So the step is stated on a second line INSIDE the node instead, where it needs
# no arrow at all (see the fold in ``build_path_elements``).
#
# That fold is right and stays. What was missing is that NOTHING SAID SO. The
# prose above a route promises seven steps and names all seven, the numbered
# breakdown lists all seven, and the diagram draws six arrows plus a node whose
# second line carries the seventh — so a reader who counts edges against the
# step list finds one short and concludes the figure is unreliable. On a report
# whose entire claim is that its findings are validated rather than estimated,
# a figure the reader stops trusting costs more than the arc ever did.
#
# The convention is therefore DECODED, exactly as the start-of-route ring is:
# one key row, derived from here, printed by whichever key sits beside a diagram
# that actually folded a step. It is not a member of :data:`NODE_STYLES` for the
# same reason the ring is not — every row in that table answers "what kind of
# object is this", and this answers what the extra line inside one MEANS.

#: The class both engines tag a node carrying a folded in-place step with.
IN_PLACE_MARKER_CLASS = "has-in-place"

# ── Object state tracks (``adscan_core.reporting.object_state_track``) ───────
# An object a route reaches by ACCESS and then takes over IN PLACE is drawn as
# ONE box holding its states left to right: an outlined stage for each state
# short of control (Access, SQL access, ...), a filled stage for control, and
# the in-place step between them as a labelled arrow carrying its own evidence
# status. An object reached only by access is drawn outlined on its own. The
# step is no longer folded into a second line of text; ``IN_PLACE_MARKER_CLASS``
# stays for the key row that decodes the convention.

#: The box (a compound element) that holds one object's state track.
STATE_TRACK_CLASS = "state-track"
#: A stage short of control: outlined, never filled.
ACCESS_STAGE_CLASS = "stage-access"
#: The control stage of a track: the object's own fill. Only when an EXECUTED
#: step reached it.
HELD_STAGE_CLASS = "stage-held"
#: A control stage no executed step reached: dashed and unfilled, labelled
#: "Compromised (mapped)". The configuration allows it; ADscan did not prove it.
HELD_MAPPED_STAGE_CLASS = "stage-held-mapped"
#: An access stage no executed step reached: a dashed amber outline.
ACCESS_MAPPED_STAGE_CLASS = "stage-access-mapped"
#: The in-place step drawn between two stages inside a box.
IN_PLACE_STEP_EDGE_CLASS = "in-place-step"
#: A box carrying a property mark (a self-loop that is not a step).
OBJECT_PROPERTY_CLASS = "has-property"

#: What the key calls that second line is ``legend_text("in_place")``, read
#: when the key is built (``build_legend``) so it follows the report language.
#: Phrased as the fact the reader needs — the step is IN the count, it simply
#: did not move — because the misreading this row exists to prevent is "the
#: diagram is missing a step", not "what is this line". The constant is the
#: English row (import time); the key itself never reads it.
IN_PLACE_MARKER_LEGEND = legend_text("in_place")

# ── Marks for a diagram that draws SEVERAL routes together ──────────────────
# The attack-surface map merges every route into one node per object, which
# loses where each route ends and whether an arrival is control of a host or a
# session on it. The facts come from ``adscan_core.reporting.route_overlay``
# (computed once, shared with the web graph); these are the classes the map
# engines tag them with and the legend reads back.

#: An edge every route using it arrives by as a session only: a stop bar
#: instead of an arrowhead, because nothing on the route continues from it.
PRESENCE_EDGE_CLASS = "presence-only"
#: An edge whose routes all end at a node other routes go on from: drawn faint,
#: so the route that does go on from that node is the one the eye follows.
ROUTE_END_EDGE_CLASS = "route-end"
#: A node where some drawn routes end and others pass through. It states how
#: many end there on a line of its own.
ROUTE_SPLIT_NODE_CLASS = "route-split"
#: Opacity of a route-end edge.
ROUTE_END_OPACITY = 0.35


def with_opacity(color: str, opacity: float) -> str:
    """``#rrggbb`` plus an alpha byte (DOT reads ``#rrggbbaa``); other colours
    pass through unchanged."""
    text = str(color or "")
    if len(text) == 7 and text.startswith("#"):
        alpha = max(0, min(255, round(float(opacity) * 255)))
        return f"{text}{alpha:02x}"
    return text


def surface_overlay(paths: list) -> RouteOverlay:
    """The route overlay of a merged map, keyed by node label like the map is.

    Built over the routes the map draws (dicts with at least two nodes), each
    indexed by its position in ``paths``, so every map engine reads the same
    facts for the same input.
    """
    routes = [
        overlay_route_from_record(path, index=index)
        for index, path in enumerate(paths or [])
        if isinstance(path, dict)
        and isinstance(path.get("nodes"), list)
        and len(path.get("nodes") or []) >= 2
    ]
    return build_route_overlay(routes)


def surface_edge_classes(overlay: RouteOverlay, source: str, target: str,
                         relation: str) -> list[str]:
    """The merged-map marks an edge carries (presence, route end), or none."""
    edge = overlay.edge(source, target, relation)
    if edge is None:
        return []
    classes: list[str] = []
    if edge.presence_only():
        classes.append(PRESENCE_EDGE_CLASS)
    if overlay.ends_where_others_go_on(edge):
        classes.append(ROUTE_END_EDGE_CLASS)
    return classes


def surface_node_notes(overlay: RouteOverlay, node: str,
                       in_place_phrases: list[str]) -> list[str]:
    """Lines a merged-map node states under its name.

    The in-place steps performed on it (one line, joined) and, when some drawn
    routes end at it while others pass through, how many end there.
    """
    notes: list[str] = []
    if in_place_phrases:
        notes.append(" · ".join(dict.fromkeys(in_place_phrases)))
    entry = overlay.node(node)
    if entry is not None and entry.is_split():
        notes.append(route_end_note(entry.end_count()))
    return notes


#: Object classes the attack-graph collector emits, mapped onto the categories
#: above. This is the table that makes the key true by construction: the
#: classifier resolves a node's DECLARED class through here, so adding a class
#: to the collector without adding it here is what the structural test fails on.
#:
#: Keys are lowercase because the declared class arrives lowercased (the graph
#: kind, normalised by ``choke_point_classifier``); both spellings are accepted
#: anyway since the raw graph writes ``Container``/``CertTemplate``.
GRAPH_KIND_CATEGORY: dict[str, str] = {
    "user": "user",
    "computer": "computer",
    "group": "group",
    "domain": "domain",
    # A principal from another forest, represented locally by a placeholder
    # object. It reaches privilege the way an account does and a reader treats
    # it as one, so it draws as an account rather than as directory furniture.
    "foreignsecurityprincipal": "user",
    # Certificate services — the authorities, the templates they issue from,
    # and the stores that make an issued certificate count.
    "certtemplate": "certificate",
    "enterpriseca": "certificate",
    "rootca": "certificate",
    "aiaca": "certificate",
    "ntauthstore": "certificate",
    "issuancepolicy": "certificate",
    # Directory structure and the policy attached to it.
    "container": "directory",
    "ou": "directory",
    "gpo": "directory",
    # A set of computers a Group Policy grant reaches and no route continues
    # from ("Computers under <OU> (N)"): drawn as computers.
    "computerscope": "computer",
}


# ── Edge styles ──────────────────────────────────────────────────────────────
#
# Keyed on the STATUS vocabulary the report already speaks (see the Exposure
# Validation doctrine), and worded with the four PROOF STATES the route counts
# use (``attack_path_counts.FullDomainCompromiseSplit``: executed end to end,
# entry step proven, confirmed and not executed, mapped from configuration), so
# the key beside a diagram names a route's evidence exactly as the figures above
# it do. ``partial`` draws solid (part of it WAS executed) in the gold of the
# "Partially validated" chip, so it is told apart from "executed end to end" by
# its ink and never folded into the dashed amber of an attempt.

EDGE_STYLES: dict[str, EdgeStyle] = {
    "exploited": EdgeStyle(
        color=CRITICAL, width=3.0, line="solid",
        legend=gettext_noop("Executed end to end"),
    ),
    "partial": EdgeStyle(
        color=PARTIAL, width=2.5, line="solid",
        legend=gettext_noop("Entry step proven"),
    ),
    # A step ADscan confirmed and deliberately did not run, because it would
    # disrupt production (the destructive-action classifier's marker, never a
    # bare ``blocked``). Its own row: folding it into "attempted" files ADscan's
    # restraint under a step that did not complete.
    "safety_blocked": EdgeStyle(
        color=NAVY, width=2.0, line="dotted",
        legend=gettext_noop("Confirmed and not executed"),
    ),
    "attempted": EdgeStyle(
        color=AMBER, width=2.0, line="dashed",
        legend=gettext_noop("Attempted: execution did not complete"),
    ),
    "blocked": EdgeStyle(
        color=AMBER, width=2.0, line="dashed",
        legend=gettext_noop("Attempted: execution did not complete"),
    ),
    "unsupported": EdgeStyle(
        color=SLATE_LIGHT, width=1.8, line="dashed",
        legend=gettext_noop("Not assessed"),
    ),
    # Inferred from the directory's configuration, not executed. The DARK teal
    # rather than a pale slate: a thin pale dotted line vanished on an office
    # printer, and the route style (``route_style``) reads an inferred hop as
    # the document's own teal against the red of an executed one.
    "theoretical": EdgeStyle(
        color=TEAL_DEEP, width=1.6, line="dashed",
        legend=gettext_noop("Mapped from configuration"),
    ),
    "closed_by_configuration": EdgeStyle(
        color=GREEN, width=1.8, line="solid",
        legend=gettext_noop("Closed by configuration already in place"),
    ),
}

#: Fallback for a status the table does not name.
DEFAULT_EDGE = EDGE_STYLES["theoretical"]


# ── White-label neutral palette ──────────────────────────────────────────────
# Under a white-label deliverable the diagram must not carry ADscan's brand teal.
# The SVG is generated headless (no CSS theme reaches it), so the fill is chosen
# here at generation time. Rather than thread a flag through every renderer call,
# a context variable the renderer enters for the duration of a render remaps the
# brand-teal family to a neutral slate-grey ramp. Severity (red/amber), the
# observed-good green, navy and slate are already brand-agnostic and stay — so the
# doctrine ("red is severity, and nothing else") and the per-kind SHAPE
# distinctions are preserved; only the teal brand hue is neutralised. This is
# generic (any consultancy's white-label), not EY-specific — no firm colour lives
# in the repo.
_NEUTRAL_PALETTE: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "adscan_neutral_palette", default=False
)

#: Brand-teal fills -> neutral slate-grey equivalents (distinct greys keep the
#: per-kind separation that the teal shades carried).
_TEAL_TO_NEUTRAL: dict[str, str] = {
    TEAL_LIGHT: SLATE_LIGHT,  # group
    TEAL: SLATE,              # certificate
    TEAL_DEEP: "#334155",     # domain (dark slate)
}


@contextlib.contextmanager
def neutral_palette(enabled: bool = True) -> Iterator[None]:
    """Within this block, node fills use the brand-neutral (de-teal) palette.

    Entered by the renderers around a white-label render. A no-op when
    ``enabled`` is False, so adscan/cobrand renders are byte-identical.
    """
    token = _NEUTRAL_PALETTE.set(bool(enabled))
    try:
        yield
    finally:
        _NEUTRAL_PALETTE.reset(token)


def _neutralise(style: NodeStyle) -> NodeStyle:
    """Remap a brand-teal fill to its neutral grey; everything else untouched."""
    neutral_fill = _TEAL_TO_NEUTRAL.get(style.fill)
    return style._replace(fill=neutral_fill) if neutral_fill else style


def node_style(kind: str) -> NodeStyle:
    """Return the drawing style for a node kind, never raising."""
    style = NODE_STYLES.get(str(kind or "").strip().lower(), DEFAULT_NODE)
    return _neutralise(style) if _NEUTRAL_PALETTE.get() else style


def iter_node_styles() -> Iterator[tuple[str, NodeStyle]]:
    """Yield ``(kind, style)`` for every node kind, honouring the neutral palette.

    The single accessor renderers must use instead of iterating ``NODE_STYLES``
    directly, so a white-label render de-teals the per-kind stylesheet too.
    """
    neutral = _NEUTRAL_PALETTE.get()
    for kind, style in NODE_STYLES.items():
        yield kind, (_neutralise(style) if neutral else style)


def neutral_palette_active() -> bool:
    """Whether a white-label (de-teal) render is in progress."""
    return bool(_NEUTRAL_PALETTE.get())


def entry_ring_color() -> str:
    """The entry-ring accent colour, neutralised under the white-label palette."""
    if _NEUTRAL_PALETTE.get():
        return _TEAL_TO_NEUTRAL.get(ENTRY_RING, ENTRY_RING)
    return ENTRY_RING


def enter_neutral_palette(enabled: bool = True) -> contextvars.Token:
    """Imperative form of :func:`neutral_palette` for a region that cannot be
    wrapped in a ``with`` block. Pass the token to :func:`exit_neutral_palette`."""
    return _NEUTRAL_PALETTE.set(bool(enabled))


def exit_neutral_palette(token: contextvars.Token) -> None:
    """Restore the palette after :func:`enter_neutral_palette`."""
    _NEUTRAL_PALETTE.reset(token)


def category_for_graph_kind(declared_kind: str | None) -> str | None:
    """Return the palette category for a collector-declared object class.

    ``None`` when the class is absent (the step carried no class) — which the
    caller must tell apart from a class it does not recognise: an unrecognised
    class is a real answer and lands on ``other``, while an ABSENT one has to
    fall through to the heuristics below.
    """
    key = str(declared_kind or "").strip().lower()
    if not key:
        return None
    return GRAPH_KIND_CATEGORY.get(key, "other")


def collect_declared_node_kinds(
    nodes: list, steps: list
) -> dict[str, str]:
    """Return each node's palette category, as the COLLECTOR declared it.

    The authoritative answer, and the reason the key can stop guessing. Every
    step the graph classified carries its endpoints' object classes in
    ``details.source_kind`` / ``details.target_kind`` (the graph node's own
    ``kind``, lowercased by ``choke_point_classifier``), so the class of a node
    on a route is a fact the payload already states — the renderers simply never
    read it, and inferred the class from the node's NAME and its POSITION
    instead.

    Both inferences are wrong in ways a reader catches. ``BUILTIN\\Users`` is a
    group, but it only ever STARTS a route, so the membership-hop heuristic
    never saw it and it drew as an entry point; ``Domain Admins`` is a group,
    but the name test claimed it for "privileged principal" first. The declared
    class settles both without a heuristic being involved.

    Args:
        nodes: The route's node identifiers, in order.
        steps: The route's step dicts, index-aligned with the hops between them.

    Returns:
        ``{node_id: category}`` for every node whose class the payload states.
        Nodes it says nothing about are absent, and fall through to the
        heuristics in :func:`classify_node_kind`.
    """
    resolved: dict[str, str] = {}
    node_list = [str(n) for n in (nodes or [])]
    for index, step in enumerate(steps or []):
        if not isinstance(step, dict):
            continue
        details = step.get("details")
        if not isinstance(details, dict):
            continue
        source = category_for_graph_kind(details.get("source_kind"))
        target = category_for_graph_kind(details.get("target_kind"))
        if source and index < len(node_list):
            resolved.setdefault(node_list[index], source)
        if target and index + 1 < len(node_list):
            resolved.setdefault(node_list[index + 1], target)
    return resolved


def resolve_document_node_kinds(paths: list) -> dict[str, str]:
    """Return every node's palette category, resolved across the WHOLE document.

    The declared class is SPARSE, and that sparseness is per-route: on the
    reference workspace ``DOMAIN ADMINS`` carries ``target_kind='group'`` on ten
    of the thirty routes and nothing at all on the other twenty, because only
    some step producers stamp their endpoints' classes. Resolving the class
    route-locally therefore gave the same object an observation on one page and
    a guess on the next — which is exactly how ``DOMAIN ADMINS`` printed as a
    group hexagon on page 13 and as a dark ellipse on page 12 of the same
    document, and how ``DOMAIN USERS`` printed as a hexagon on the map and as
    something else entirely on most of its own routes.

    An object's CLASS is a property of the object, not of the route it happens
    to be on. So it is resolved ONCE here, over every route the document draws,
    and the answer is handed to every diagram. A class observed anywhere is
    therefore known everywhere, and the number of routes that happen to declare
    it stops being able to change how it draws.

    Group membership is folded in the same way and for the same reason:
    ``collect_group_nodes`` can only see a group where some route steps ONTO it
    through a ``MemberOf`` hop, so a group that only ever STARTS routes is
    invisible to it route-locally.

    Args:
        paths: Every attack-path dict the document will draw, in any order.

    Returns:
        ``{node_id: category}`` for every node any route said something about.
        A node nothing declares is absent, and falls through to the name
        heuristics in :func:`classify_node_kind`.
    """
    resolved: dict[str, str] = {}
    group_ids: set[str] = set()
    for path in paths or []:
        if not isinstance(path, dict):
            continue
        nodes = path.get("nodes") or []
        if not isinstance(nodes, list):
            continue
        relations = path.get("relations") or []
        steps = path.get("steps") or []
        group_ids |= collect_group_nodes(nodes, relations)
        for node_id, category in collect_declared_node_kinds(nodes, steps).items():
            resolved.setdefault(node_id, category)
    # A membership hop is weaker evidence than a stamped class, so it only fills
    # gaps the declarations left — it never overrides an observation.
    for node_id in group_ids:
        resolved.setdefault(str(node_id), "group")
    return resolved


def document_folds_a_step(paths: list) -> bool:
    """Return whether ANY route in the document folds a step into a node.

    Resolved across every route, for the same reason
    :func:`resolve_document_node_kinds` is: the per-route key is printed ONCE,
    under the FIRST route diagram, and every route after it carries a pointer
    back to that one key. So a key built from only what the first route drew
    cannot decode a convention a LATER route uses — and on the reference
    workspace that is exactly what happened. The first route folded nothing, so
    no row was printed; seven later routes folded a step, and each pointed the
    reader back at a key that never mentioned the fold.

    This is the same exception the OUTCOME rows already are, arrived at from the
    other direction. An outcome row is kept because one colour carries no
    meaning without the alternatives it was chosen from; this row is kept
    because the key is shared by routes the key was not built from. Both are
    "list only what is drawn" losing to the fact that the reader and the key are
    on different pages.

    Args:
        paths: Every attack-path dict the document will draw, in any order.

    Returns:
        ``True`` when at least one route has a step whose source and target are
        the same object, which is what both engines fold onto the node.
    """
    for path in paths or []:
        if not isinstance(path, dict):
            continue
        nodes = path.get("nodes") or []
        relations = path.get("relations") or []
        if not isinstance(nodes, list) or not isinstance(relations, list):
            continue
        for index, relation in enumerate(relations):
            if index + 1 >= len(nodes):
                break
            if relation and str(nodes[index]) == str(nodes[index + 1]):
                return True
    return False


def classify_node_kind(
    identity: str,
    is_group: bool = False,
    declared: str | None = None,
) -> str:
    """Return the palette key for a node — from WHAT IT IS, and nothing else.

    Lives here rather than in either renderer because the kind is what the
    legend decodes: both engines and the key beside the diagram must read the
    same answer, or a shape means one thing on the page and another in its key.

    **The signature carries no position, deliberately.** It used to take
    ``is_entry`` / ``is_target``, and the shape a node drew therefore depended on
    where the route happened to put it — so one object took two shapes in one
    document (``DOMAIN USERS`` as a group hexagon on the map and as the
    entry-point rounded rectangle on its own routes) and a reader decoding the
    second against the key they learned on the first concluded the two were
    different kinds of thing. Where a route starts is still drawn, as the
    :data:`ENTRY_MARKER_CLASS` ring on top of whatever shape the node's class
    earned it, so the two facts compose instead of competing for one channel.

    ``declared`` is the category the COLLECTOR stated for this node (see
    :func:`resolve_document_node_kinds`) and outranks the heuristics below,
    because it is an observation where the rest of this function is inference.
    The heuristics remain for a node no route declared — a synthetic terminus,
    a route whose steps carry no classification — rather than being replaced.

    ``identity`` must be the node's RAW identifier, NOT the compacted display
    label. The domain test below tells ``ESSOS.LOCAL`` (a domain: dotted, no
    ``@``) from ``KHAL.DROGO@ESSOS.LOCAL`` (a user: dotted, but qualified), and
    ``format_node_label`` strips the qualifier off a same-domain principal — so
    classifying the DISPLAY label read every dotted username as the domain
    itself. That was undetectable while nothing decoded the shapes; the moment
    the map grew a key it printed two user accounts as "Domain".
    """
    # An observation beats every inference below it.
    if declared:
        if declared != "user":
            return declared
        return _refine_account(identity.lower())

    # What the object IS.
    sam_part = identity.split("@")[0] if "@" in identity else identity
    if is_group:
        return "group"
    if sam_part.rstrip().endswith("$"):
        return "computer"
    if "@" not in identity and "\\" not in identity and "." in identity:
        return "domain"
    return _refine_account(identity.lower())


def _refine_account(name_lower: str) -> str:
    """Return which of the two account categories a principal draws as.

    Both are ACCOUNTS — they share the ellipse and are told apart by fill, which
    is what a fill is for — so this decides privilege, not kind. It reads only
    the NAME, because a name is a property of the principal: the same account
    must draw the same way on the map and on every route it appears on.
    """
    if "admin" in name_lower or "da@" in name_lower:
        return "privileged"
    return "user"


def edge_style(status: str) -> EdgeStyle:
    """Return the drawing style for an evidence status, never raising.

    Honours the white-label palette: an edge drawn in the brand teal (the
    inferred hop) takes its neutral grey there.
    """
    style = EDGE_STYLES.get(str(status or "").strip().lower(), DEFAULT_EDGE)
    if _NEUTRAL_PALETTE.get():
        neutral = _TEAL_TO_NEUTRAL.get(style.color)
        if neutral:
            return style._replace(color=neutral)
    return style


def iter_edge_styles() -> Iterator[tuple[str, EdgeStyle]]:
    """Yield ``(status, style)`` for every edge status, honouring the neutral palette."""
    for status in EDGE_STYLES:
        yield status, edge_style(status)


#: The status tokens a path can arrive carrying, folded onto the keys
#: :data:`EDGE_STYLES` draws. The report speaks three status vocabularies (step,
#: path display, ``PathState``) and a diagram has to accept any of them.
_STATUS_ALIASES: dict[str, str] = {
    "success": "exploited",
    "succeeded": "exploited",
    "domain_compromised": "exploited",
    "failed": "attempted",
    "error": "attempted",
}


def normalize_edge_status(status: str | None) -> str:
    """Return the palette key a path's status draws under.

    Shared by both renderers, because each used to fold statuses its own way and
    both folds dropped meaning the palette had already made room for. The map's
    fold sent ``closed_by_configuration`` to the ``else`` branch, so the four
    routes that carry it — the only category in the document that says the
    client did something RIGHT, and the reason the section is titled hardening
    observed — drew as unexecuted grey; and it flattened ``partial`` into
    ``attempted``, printing a route with a proven segment in the amber the
    report reserves for one that did not complete.

    An unknown token draws as ``theoretical``: the most conservative reading, and
    the same fallback :func:`edge_style` applies.
    """
    key = str(status or "").strip().lower()
    key = _STATUS_ALIASES.get(key, key)
    return key if key in EDGE_STYLES else "theoretical"


#: How the map ranks two routes that share a hop: the strongest evidence wins,
#: so an edge on both a proven route and a theoretical one is drawn proven. A
#: configuration close ranks LAST — it is a positive fact about the client's own
#: hardening, and letting it outrank live evidence would paint a hop that some
#: other route walked as though it were closed.
_STATUS_STRENGTH: dict[str, int] = {
    "exploited": 0,
    "partial": 1,
    "safety_blocked": 2,
    "blocked": 3,
    "unsupported": 4,
    "attempted": 5,
    "theoretical": 6,
    "closed_by_configuration": 7,
}


def strongest_edge_status(first: str, second: str) -> str:
    """Return whichever of two statuses the shared hop should be drawn as."""
    a = normalize_edge_status(first)
    b = normalize_edge_status(second)
    fallback = _STATUS_STRENGTH["theoretical"]
    return a if _STATUS_STRENGTH.get(a, fallback) <= _STATUS_STRENGTH.get(b, fallback) else b


def edge_status_for_step(
    step: object, *, path_status: str, source_proven: bool = True
) -> str:
    """Return the palette status ONE hop of a route draws under, from its step.

    A per-route diagram must not paint an unwalked hop in the solid red the key
    reserves for a validated one: a theoretical suffix drawn like the proven
    entry is the flagship visual asserting an end-to-end validation the step
    badges printed directly beneath it deny. So each edge keys to the SAME
    ``step["status"]`` that drives its status badge — never to the single
    path-level verdict — and the drawing and the badge can no longer disagree
    about which hop was proven. Both renderers call this, so a hop cannot draw
    proven on one engine and theoretical on its fallback.

    Two hops inherit the route's own status rather than folding to a standalone
    key row, because for them the per-step verdict is not the honest signal:

    - A step carrying NO explicit status (the common graph-only / theoretical
      case, where the badge renders nothing) inherits ``path_status``, so a
      fully-theoretical route stays theoretical and a proven route whose
      status-less hops sit inside it stays proven — this preserves the
      pre-change behaviour for every route the engine did not stamp per step.
    - A ``structural`` hop (``MemberOf`` and the other ``context_only`` context
      pivots, baked to ``structural`` by ``derive_step_display_status``) is a
      directory FACT, not a theoretical mapping, so it inherits the route's
      confidence instead of dropping to the dotted grey that would contradict
      its "Structural" badge.

    Inside a ``partial`` route neither hop inherits the route's gold, which the
    key reads as "entry step proven": a ``structural`` hop out of a reached
    object draws like the proven segment (a directory fact on an object the
    route stood on), and a status-less step draws mapped (the route stopped,
    so it was not executed).

    A hop that inherits (no status, or ``structural``) is CAPPED by the stage it
    leaves (``source_proven``, from ``object_state_track.step_source_proven``):
    leaving an object no executed step reached, it draws mapped. A directory
    fact out of an unreached domain controller is not a validated hop, however
    proven the route's other segment is. A step with an outcome of its own
    keeps it.
    """
    raw = ""
    if isinstance(step, dict):
        raw = str(step.get("status") or "").strip().lower()
    if raw == "blocked":
        # A step ADscan withheld for safety carries the destructive-action
        # marker; only then is it "confirmed and not executed". A bare
        # ``blocked`` stays an attempt (the Exposure Validation doctrine).
        from adscan_core.reporting.execution_status import (  # noqa: PLC0415
            step_is_safety_abstention,
        )

        if step_is_safety_abstention(step):
            return "safety_blocked"
    if not raw or raw == "structural":
        if not source_proven:
            return "theoretical"
        route = normalize_edge_status(path_status)
        if route == "partial":
            # ``partial`` (gold) is the proven ENTRY of a route that did not
            # finish; no hop inherits it. A directory fact leaving an object the
            # route reached is drawn like the proven segment; a step with no
            # outcome inside a route that stopped was not executed: mapped.
            return "exploited" if raw == "structural" else "theoretical"
        return route
    return normalize_edge_status(raw)


def collect_group_nodes(nodes: list, relations: list) -> set[str]:
    """Return the nodes on one route that are GROUPS, from its relations.

    A group is the TARGET of a ``MemberOf`` hop — that is the only place a
    route states, in its own data, that the thing it just stepped onto is a
    group rather than an account. Nothing else in the path payload carries the
    object class.

    It lives here, next to the shape it decides, because both diagrams draw the
    same key. The per-route chain resolved groups this way while the overview
    map passed an empty set, so on the map every group fell through to
    "privileged principal" and drew as an ellipse — and once the map grew a
    key, that key promised a hexagon for "Group — privilege held by
    membership" that was nowhere on the page.
    """
    groups: set[str] = set()
    for index, relation in enumerate(relations or []):
        if str(relation).strip().lower() != "memberof":
            continue
        if index + 1 < len(nodes or []):
            groups.add(str(nodes[index + 1]))
    return groups


class LegendEntry(NamedTuple):
    """One row of the key printed beside a diagram."""

    #: ``node`` or ``edge`` — which half of the key it belongs to.
    kind: str
    #: The style key it decodes (``group``, ``theoretical``, …).
    key: str
    #: What the reader is told it means.
    label: str
    #: Swatch colour.
    color: str
    #: For a node, its shape; for an edge, its line style.
    form: str
    #: Stroke width, for an edge swatch. ``0`` for a node.
    width: float
    #: Ring colour, for the one node row that decodes a DECORATION rather than a
    #: shape. Empty on every other row. The swatch draws it as an outline around
    #: the shape, which is exactly what the diagram does.
    ring: str = ""
    #: ``True`` on the one node row that decodes a step NAMED INSIDE a box
    #: rather than a shape or a decoration. Its swatch draws a box with a second
    #: line in it, which is what the diagram does, so the row shows the reader
    #: the mark instead of describing it.
    in_place: bool = False
    #: For an edge row, the end marker its swatch draws (``tee`` = stop bar).
    marker: str = ""
    #: For a state-track row: ``access`` (outlined swatch), ``compromised``
    #: (filled) or ``property`` (a box with a mark). Empty on every other row.
    state: str = ""
    #: Inline SVG drawing the row with the piece the diagram draws (the route
    #: style, ``route_style.legend_swatch_svg``). Empty when the engine that
    #: drew the diagram supplies none, and the template draws its own swatch.
    swatch: str = ""


def build_legend(
    node_kinds: set[str] | None = None,
    edge_statuses: set[str] | None = None,
    *,
    has_route_start: bool = False,
    has_in_place: bool = False,
    has_presence: bool = False,
    has_route_end: bool = False,
    has_access_state: bool = False,
    has_compromised_state: bool = False,
    has_property: bool = False,
    has_access_mapped: bool = False,
    has_compromised_mapped: bool = False,
) -> list[LegendEntry]:
    """Return the key for a diagram, covering only what it actually draws.

    A key that lists every shape the renderer CAN draw asks the reader to
    discount six rows to find the two on the page in front of them, so the
    caller passes the kinds and statuses its diagram used and gets back exactly
    those. Passing nothing returns the full table, which is what a document-wide
    key wants.

    Entries that would say the same thing twice are collapsed (``attempted`` and
    a bare ``blocked`` share one line). ``exploited`` and ``partial`` keep two:
    both are red because both were proven, but "executed end to end" and "entry
    step proven" are different proof states and the route counts name them
    apart.

    ``has_route_start`` adds the row that decodes the start-of-route RING, and
    ``has_in_place`` the row that decodes a step NAMED INSIDE a box. Both are
    separate arguments rather than members of ``node_kinds`` because both are a
    different KIND of fact: every other node row says what shape to look for,
    and these say what to make of a mark drawn on top of, or inside, any of
    them. Without the first a diagram drew a ring its own key never mentioned;
    without the second it folded a step into a node and left the reader counting
    six arrows against a seven-step list. Same defect, one level up, twice.

    **The OUTCOME rows are the one exception to "list only what is drawn", and
    the exception is what makes the fill mean anything.** Every other row answers
    "what shape am I looking at", and one example on the page is enough to learn
    it. An outcome row answers "what does this box's COLOUR tell me", and a
    single row cannot: a reader shown one red box beside one line reading
    ``Outcome`` learns that the box is the outcome, and has no way to discover
    that a different colour there would have meant a different verdict — so the
    amber and green a route two pages later ends on arrive undecoded, or worse,
    read as decoration. A colour only carries meaning against the alternatives it
    was chosen from. So a diagram that draws ANY terminus gets the whole outcome
    family in its key, and the reader can see that this route ended in the worst
    of four rather than in the only one.
    """
    entries: list[LegendEntry] = []
    seen: set[str] = set()

    # Asking for one outcome asks for all of them — see the docstring.
    if node_kinds is not None and (node_kinds & _TERMINUS_KINDS):
        node_kinds = set(node_kinds) | _TERMINUS_KINDS

    for key, style in iter_node_styles():
        if node_kinds is not None and key not in node_kinds:
            continue
        if style.legend in seen:
            continue
        seen.add(style.legend)
        entries.append(
            LegendEntry("node", key, gettext(style.legend), style.fill, style.shape, 0.0)
        )

    # The ring, after the shapes it decorates: a reader learns what the shapes
    # are before being told what a mark on one of them adds.
    if has_route_start:
        entries.append(
            LegendEntry(
                "node",
                ENTRY_MARKER_CLASS,
                gettext(ENTRY_MARKER_LEGEND),
                # The swatch is drawn as a ringed shape with no fill of its own,
                # so the row shows the DECORATION rather than claiming a colour.
                "transparent",
                "round-rectangle",
                0.0,
                entry_ring_color(),
            )
        )

    # And the second line inside a box, last: it is the only row that decodes
    # something written IN a node rather than a property of the node itself, and
    # it is read after the reader knows what the boxes are.
    if has_in_place:
        entries.append(
            LegendEntry(
                "node",
                IN_PLACE_MARKER_CLASS,
                # Read at build time, so the row follows the report language.
                legend_text("in_place"),
                # Neutral ink: the mark is the second LINE, not a colour, and
                # spending a hue here would put a fifth meaning on the one
                # channel this document reserves for severity.
                SLATE_PALE,
                "round-rectangle",
                0.0,
                in_place=True,
            )
        )

    # The state-track rows: an object's states drawn inside its box. Access
    # before control, then the property mark, in the order a reader meets them
    # on a track read left to right.
    if has_access_state:
        entries.append(
            LegendEntry("node", ACCESS_STAGE_CLASS, legend_text("access_state"),
                        AMBER, "round-rectangle", 0.0, state="access")
        )
    if has_access_mapped:
        entries.append(
            LegendEntry("node", ACCESS_MAPPED_STAGE_CLASS, legend_text("access_mapped"),
                        AMBER, "round-rectangle", 0.0, state="access_mapped")
        )
    if has_compromised_state:
        entries.append(
            LegendEntry("node", HELD_STAGE_CLASS, legend_text("compromised_state"),
                        SLATE, "round-rectangle", 0.0, state="compromised")
        )
    if has_compromised_mapped:
        entries.append(
            LegendEntry("node", HELD_MAPPED_STAGE_CLASS, legend_text("compromised_mapped"),
                        SLATE, "round-rectangle", 0.0, state="compromised_mapped")
        )
    if has_property:
        entries.append(
            LegendEntry("node", OBJECT_PROPERTY_CLASS, legend_text("object_property"),
                        SLATE, "round-rectangle", 0.0, state="property")
        )

    seen.clear()
    for key, style in iter_edge_styles():
        if edge_statuses is not None and key not in edge_statuses:
            continue
        if style.legend in seen:
            continue
        seen.add(style.legend)
        entries.append(
            LegendEntry("edge", key, gettext(style.legend), style.color, style.line, style.width)
        )

    # The two marks a MERGED diagram adds on top of the evidence lines: an
    # arrival that is only a session (a stop bar, nothing continues from it),
    # and a route that ends where it lands (faint, so the route that goes on
    # from the same box is the one the eye follows). Last, because each
    # modifies a line the rows above already decoded.
    if has_presence:
        entries.append(
            LegendEntry("edge", PRESENCE_EDGE_CLASS, legend_text("presence"),
                        SLATE, "solid", 2.0, marker="tee")
        )
    if has_route_end:
        entries.append(
            LegendEntry("edge", ROUTE_END_EDGE_CLASS, legend_text("route_end"),
                        SLATE_PALE, "solid", 2.0)
        )

    return entries


def legend_for_elements(elements: list) -> list[LegendEntry]:
    """Return the key for a diagram, read back off the elements it will draw.

    Both engines already tag every node with its palette kind and every edge
    with its status, so what a diagram drew is recoverable from the elements
    themselves — a stronger guarantee than a caller remembering to accumulate
    two sets alongside the build, and what lets the per-route diagrams grow a
    key of their own without either builder changing shape.

    That guarantee is why the start-of-route RING and the folded IN-PLACE step
    are read back here too: each is one more class token on the node, so a
    diagram that draws either cannot produce a key that omits it. The in-place
    row especially — it is only wanted on the diagrams that actually folded a
    step, and reading it back off the elements is what makes "the key declares
    the convention whenever a step was folded" true by construction rather than
    by a caller remembering.
    """
    node_kinds: set[str] = set()
    edge_statuses: set[str] = set()
    has_route_start = False
    has_in_place = False
    has_presence = False
    has_route_end = False
    has_access_state = False
    has_compromised_state = False
    has_property = False
    has_access_mapped = False
    has_compromised_mapped = False
    for element in elements or []:
        if not isinstance(element, dict):
            continue
        data = element.get("data") if isinstance(element.get("data"), dict) else {}
        # A class string may carry modifiers (the folded in-place step, the
        # route-start ring); the palette key is whichever token the tables name.
        is_edge = bool(data.get("source"))
        for token in str(element.get("classes") or "").split():
            if is_edge and token in EDGE_STYLES:
                edge_statuses.add(token)
            elif is_edge and token == PRESENCE_EDGE_CLASS:
                has_presence = True
            elif is_edge and token == ROUTE_END_EDGE_CLASS:
                has_route_end = True
            elif not is_edge and token == ENTRY_MARKER_CLASS:
                has_route_start = True
            elif not is_edge and token == IN_PLACE_MARKER_CLASS:
                has_in_place = True
            elif is_edge and token == IN_PLACE_STEP_EDGE_CLASS:
                has_in_place = True
            elif not is_edge and token == ACCESS_STAGE_CLASS:
                has_access_state = True
            elif not is_edge and token == HELD_STAGE_CLASS:
                has_compromised_state = True
            elif not is_edge and token == ACCESS_MAPPED_STAGE_CLASS:
                has_access_mapped = True
            elif not is_edge and token == HELD_MAPPED_STAGE_CLASS:
                has_compromised_mapped = True
            elif not is_edge and token == OBJECT_PROPERTY_CLASS:
                has_property = True
            elif not is_edge and token in NODE_STYLES:
                node_kinds.add(token)
    return build_legend(
        node_kinds,
        edge_statuses,
        has_route_start=has_route_start,
        has_in_place=has_in_place,
        has_presence=has_presence,
        has_route_end=has_route_end,
        has_access_state=has_access_state,
        has_compromised_state=has_compromised_state,
        has_property=has_property,
        has_access_mapped=has_access_mapped,
        has_compromised_mapped=has_compromised_mapped,
    )
