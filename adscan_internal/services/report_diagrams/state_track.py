"""Object state tracks, as every report diagram engine draws them.

The shared derivation lives in ``adscan_core.reporting.object_state_track``
(per route) and ``adscan_core.reporting.route_overlay`` (merged across the routes
of a map); the web graph reads the same facts from the served overlay. This
module turns them into what a diagram needs: per object, the ordered stages to
draw, the in-place steps between them with their client phrase and evidence
status, the property marks, and, per move between objects, which stage it
leaves from and lands on. Every engine (Cytoscape, Graphviz, the legacy
fallback) consumes it, so no engine decides on its own which steps are stages.

Importing the catalog here installs it as the object-state provider, so a
diagram never renders without the catalog's ``resulting_state`` declarations.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import adscan_internal.services.attack_step_catalog  # noqa: F401  (installs the state provider)
from adscan_core.reporting.arrival_class import record_owned_arrivals
from adscan_core.reporting.object_state_track import (
    HELD_STAGE,
    STAGES,
    NodeOccurrence,
    is_held_stage,
    route_occurrences,
    stage_words,
    step_attachments,
    step_semantics,
    step_source_proven,
)
from adscan_core.reporting.i18n.runtime import tr
from adscan_core.reporting.route_overlay import RouteOverlay
from adscan_internal.services.report_diagrams.palette import (
    edge_status_for_step,
    normalize_edge_status,
    strongest_edge_status,
)
from adscan_internal.services.attack_relation_labels import business_relation_phrase

#: Separator between an object's id and a stage in a stage element's id.
STAGE_ID_SEPARATOR = "::stage::"


def stage_element_id(node_id: str, stage: str) -> str:
    """Id of the element drawing ``stage`` of ``node_id``'s track."""
    return f"{node_id}{STAGE_ID_SEPARATOR}{stage}"


def step_phrase(relation: str) -> str:
    """Client phrase of a step: the catalog's, else the shared business label."""
    semantics = step_semantics(relation)
    if semantics is not None and semantics.label:
        return semantics.label
    return business_relation_phrase(relation)


def stage_label(stage: str) -> str:
    """Client label of a stage (``Access``, ``Compromised``...)."""
    definition = STAGES.get(stage)
    return definition.label if definition else stage


def access_only_note(stage: str) -> str:
    """The line an object reached only by access carries under its name."""
    return tr("{stage}, control not proven", stage=stage_label(stage))


def stage_text(track: "DrawnTrack", stage: str) -> tuple[str, str]:
    """``(label, caption)`` a stage of ``track`` is drawn with (proof-aware)."""
    words = stage_words(
        stage,
        track.stage_states.get(stage, set()),
        proven=stage in track.proven_stages,
    )
    return words.label, words.caption


@dataclass
class DrawnTransition:
    """One in-place step between two stages, ready to draw."""

    from_stage: str
    to_stage: str
    relation: str
    label: str
    status: str
    #: The step this transition draws, on a single route (``None`` on a merged
    #: map, where one transition stands for several routes' steps). Carried so
    #: the route style can number it as the step list does.
    step_index: int | None = None


@dataclass
class DrawnProperty:
    """A property mark on an object (a self-loop that is not a step)."""

    relation: str
    label: str
    status: str


@dataclass
class DrawnTrack:
    """What a diagram draws for one object."""

    key: str
    stages: list[str] = field(default_factory=list)
    transitions: list[DrawnTransition] = field(default_factory=list)
    properties: list[DrawnProperty] = field(default_factory=list)
    #: Stages an EXECUTED step reached (filled / solid); the rest are mapped.
    proven_stages: set[str] = field(default_factory=set)
    #: ``stage -> arrival states`` the routes stand on it in (its words).
    stage_states: dict[str, set[str]] = field(default_factory=dict)

    def is_proven(self, stage: str) -> bool:
        """Whether an executed step reached ``stage``."""
        return stage in self.proven_stages

    @property
    def is_capsule(self) -> bool:
        """Two or more stages: one box holding the track."""
        return len(self.stages) > 1

    @property
    def access_only_stage(self) -> str | None:
        """The single stage when the object is only ever reached by access."""
        if len(self.stages) == 1 and not is_held_stage(self.stages[0]):
            return self.stages[0]
        return None

    def element_for(self, node_id: str, stage: str | None) -> str:
        """The element an edge attaches to for ``stage`` of this object."""
        if not self.is_capsule:
            return node_id
        if stage in self.stages:
            return stage_element_id(node_id, str(stage))
        held = HELD_STAGE if HELD_STAGE in self.stages else self.stages[-1]
        return stage_element_id(node_id, held)


def _order_stages(stages: Sequence[str]) -> list[str]:
    seen = list(dict.fromkeys(stages))
    return sorted(
        seen,
        key=lambda s: (STAGES[s].order if s in STAGES else 99, seen.index(s)),
    )


def _merge_transition(track: DrawnTrack, transition: DrawnTransition) -> None:
    for existing in track.transitions:
        if (
            existing.from_stage,
            existing.to_stage,
            existing.relation,
        ) == (transition.from_stage, transition.to_stage, transition.relation):
            existing.status = strongest_edge_status(existing.status, transition.status)
            return
    track.transitions.append(transition)


def _merge_property(track: DrawnTrack, prop: DrawnProperty) -> None:
    for existing in track.properties:
        if existing.relation == prop.relation:
            existing.status = strongest_edge_status(existing.status, prop.status)
            return
    track.properties.append(prop)


@dataclass
class PathTracks:
    """A single route's tracks, its move attachments and where it ends."""

    tracks: dict[str, DrawnTrack]
    attachments: dict[int, tuple[str, str]]
    final_stage: str
    occurrences: tuple[NodeOccurrence, ...]
    #: ``step_index -> whether the stage the step leaves is proven``.
    source_proven: dict[int, bool] = field(default_factory=dict)


def path_statuses(path: Mapping[str, Any]) -> list[str]:
    """Each step's raw execution status, parallel to the route's relations."""
    relations = path.get("relations") or []
    steps = path.get("steps") or []
    out: list[str] = []
    for i in range(len(relations)):
        step = steps[i] if i < len(steps) else None
        out.append(str(step.get("status") or "") if isinstance(step, Mapping) else "")
    return out


def path_step_source_proven(path: Mapping[str, Any]) -> dict[int, bool]:
    """``step_index -> whether the stage the step leaves is proven``, for one route."""
    nodes = [str(n) for n in (path.get("nodes") or [])]
    relations = [str(r or "") for r in (path.get("relations") or [])]
    return step_source_proven(
        route_occurrences(
            nodes,
            relations,
            statuses=path_statuses(path),
            owned_arrivals=record_owned_arrivals(path),
        )
    )


def tracks_for_path(path: Mapping[str, Any], *, status: str) -> PathTracks:
    """The state tracks of one route record (``nodes`` / ``relations`` / ``steps``)."""
    nodes = [str(n) for n in (path.get("nodes") or [])]
    relations = [str(r or "") for r in (path.get("relations") or [])]
    steps = path.get("steps") or []
    occurrences = route_occurrences(
        nodes,
        relations,
        statuses=path_statuses(path),
        owned_arrivals=record_owned_arrivals(path),
    )
    tracks: dict[str, DrawnTrack] = {}
    for occurrence in occurrences:
        track = tracks.setdefault(occurrence.key, DrawnTrack(key=occurrence.key))
        track.stages = _order_stages([*track.stages, *occurrence.stages])
        track.proven_stages |= set(occurrence.proven_stages)
        if occurrence.arrival_state is not None:
            track.stage_states.setdefault(occurrence.arrival_stage, set()).add(
                occurrence.arrival_state
            )
        for transition in occurrence.transitions:
            step = steps[transition.step_index] if transition.step_index < len(steps) else None
            _merge_transition(
                track,
                DrawnTransition(
                    from_stage=transition.from_stage,
                    to_stage=transition.to_stage,
                    relation=transition.relation,
                    label=step_phrase(transition.relation),
                    status=edge_status_for_step(
                        step, path_status=status, source_proven=transition.from_proven
                    ),
                    step_index=transition.step_index,
                ),
            )
        for mark in occurrence.properties:
            step = steps[mark.step_index] if mark.step_index < len(steps) else None
            _merge_property(
                track,
                DrawnProperty(
                    relation=mark.relation,
                    label=step_phrase(mark.relation),
                    status=edge_status_for_step(step, path_status=status),
                ),
            )
    final_stage = occurrences[-1].departure_stage if occurrences else HELD_STAGE
    return PathTracks(
        tracks=tracks,
        attachments=step_attachments(occurrences),
        final_stage=final_stage,
        occurrences=occurrences,
        source_proven=step_source_proven(occurrences),
    )


def tracks_for_surface(
    paths: Sequence[Any], overlay: RouteOverlay
) -> dict[str, DrawnTrack]:
    """The merged tracks of a map, from the shared overlay plus each step's status.

    ``paths`` are the same records the overlay was built from (indexed by
    position, as ``palette.surface_overlay`` indexes them).
    """
    statuses: dict[tuple[str, str], str] = {}
    for path in paths or []:
        if not isinstance(path, dict):
            continue
        path_status = normalize_edge_status(path.get("status"))
        nodes = [str(n) for n in (path.get("nodes") or [])]
        relations = [str(r or "") for r in (path.get("relations") or [])]
        steps = path.get("steps") or []
        source_proven = path_step_source_proven(path)
        for i, rel in enumerate(relations):
            if i + 1 >= len(nodes) or nodes[i] != nodes[i + 1]:
                continue
            step = steps[i] if i < len(steps) else None
            status = edge_status_for_step(
                step, path_status=path_status, source_proven=source_proven.get(i, True)
            )
            key = (nodes[i], rel)
            statuses[key] = (
                strongest_edge_status(statuses[key], status) if key in statuses else status
            )
    tracks: dict[str, DrawnTrack] = {}
    for key, node in overlay.nodes.items():
        if not node.has_track():
            continue
        track = DrawnTrack(
            key=key,
            stages=_order_stages(list(node.stages)),
            proven_stages={stage for stage, routes in node.proven_stages.items() if routes},
            stage_states={
                stage: {state for state, routes in states.items() if routes}
                for stage, states in node.stage_states.items()
            },
        )
        for (from_stage, to_stage, relation), _routes in sorted(node.transitions.items()):
            track.transitions.append(
                DrawnTransition(
                    from_stage=from_stage,
                    to_stage=to_stage,
                    relation=relation,
                    label=step_phrase(relation),
                    status=statuses.get((key, relation), "theoretical"),
                )
            )
        for relation in sorted(node.properties):
            track.properties.append(
                DrawnProperty(
                    relation=relation,
                    label=step_phrase(relation),
                    status=statuses.get((key, relation), "theoretical"),
                )
            )
        tracks[key] = track
    return tracks


def property_note(track: DrawnTrack | None) -> list[str]:
    """Lines a box states for the property marks it carries."""
    if track is None or not track.properties:
        return []
    return [tr("Property: {label}", label=p.label) for p in track.properties]


def track_legend_flags(tracks: Iterable[DrawnTrack]) -> dict[str, bool]:
    """The state-track key rows a set of drawn tracks needs (``build_legend`` kwargs)."""
    flags = {
        "has_access_state": False,
        "has_access_mapped": False,
        "has_compromised_state": False,
        "has_compromised_mapped": False,
        "has_property": False,
    }
    for track in tracks:
        flags["has_property"] |= bool(track.properties)
        drawn = track.stages if (track.is_capsule or track.access_only_stage) else []
        for stage in drawn:
            proven = track.is_proven(stage)
            if is_held_stage(stage):
                key = "has_compromised_state" if proven else "has_compromised_mapped"
            else:
                key = "has_access_state" if proven else "has_access_mapped"
            flags[key] = True
    return flags


def document_state_track_rows(paths: Sequence[Any]) -> dict[str, bool]:
    """Which state-track key rows ANY route of the document draws.

    The per-route key is printed once, under the first diagram, and every later
    route points back at it, so it has to decode a track a later route draws
    (the same reason as ``palette.document_folds_a_step``). Returned as the
    ``build_legend`` keyword arguments for those rows.
    """
    flags = track_legend_flags([])
    for path in paths or []:
        if not isinstance(path, dict):
            continue
        tracks = tracks_for_path(path, status=str(path.get("status") or "")).tracks
        for key, value in track_legend_flags(tracks.values()).items():
            flags[key] = flags[key] or value
    return flags


# ── Graphviz (DOT) drawing of a track ──────────────────────────────────────
# DOT has no compound node a layout keeps in one piece, but it has HTML-like
# labels with PORTS: one table is one node, so the object stays ONE box, each
# stage is a cell edges attach to by port, and the in-place steps sit in the
# cells between the stages, left to right, in their evidence colour.


def _dot_port(stage: str) -> str:
    return f"s_{stage}"


def dot_ref(tracks: Mapping[str, DrawnTrack], node_id: str, stage: str | None) -> str:
    """The DOT endpoint a move attaches to: ``node:port`` on a boxed track."""
    track = tracks.get(node_id)
    if track is None or not track.is_capsule or ":" in node_id:
        return node_id
    target = stage if stage in track.stages else (
        HELD_STAGE if HELD_STAGE in track.stages else track.stages[-1]
    )
    return f"{node_id}:{_dot_port(str(target))}"


def _esc(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def dot_track_attrs(
    display: str,
    track: DrawnTrack | None,
    *,
    fill: str,
    ink: str,
    status_color: Any,
    paper: str,
    frame: str,
    outline: str,
    notes: Sequence[str] = (),
    frame_dark: str = "#475569",
) -> dict[str, str] | None:
    """DOT attributes drawing a boxed track or an access-only object, else ``None``.

    ``None`` means the object is drawn the engine's usual way (a plain box).
    ``status_color(status)`` returns the evidence colour of a step.
    """
    if track is None:
        return None
    lines = [*notes, *property_note(track)]
    access_stage = track.access_only_stage
    if access_stage is not None:
        label, caption = stage_text(track, access_stage)
        return {
            "label": "\n".join(
                [display, f"{label}, {caption}" if caption else label, *lines]
            ),
            "fillcolor": paper,
            "fontcolor": "#0f172a",
            "color": outline,
            "penwidth": "2",
            "style": "filled" if track.is_proven(access_stage) else "filled,dashed",
        }
    if not track.is_capsule:
        return None
    cells: list[str] = []
    for index, stage in enumerate(track.stages):
        if index:
            steps = [t for t in track.transitions if t.to_stage == stage]
            rows: list[str] = []
            for pos, transition in enumerate(steps):
                if pos:
                    # Alternatives: "or" on its own line BETWEEN the two steps.
                    rows.append('<FONT COLOR="#64748b"><I>or</I></FONT>')
                color = status_color(transition.status)
                rows.append(
                    f'<FONT COLOR="{_esc(color)}">&#8594;</FONT> '
                    f'<FONT COLOR="#0f172a">{_esc(transition.label)}</FONT>'
                )
            cells.append(
                f'<TD BORDER="0">{"<BR/>".join(rows) or "&#160;"}</TD>'
            )
        text, caption = stage_text(track, stage)
        label = _esc(text) + (f'<BR/><FONT POINT-SIZE="8">{_esc(caption)}</FONT>' if caption else "")
        if is_held_stage(stage) and track.is_proven(stage):
            cells.append(
                f'<TD PORT="{_dot_port(stage)}" BGCOLOR="{_esc(fill)}" BORDER="0" '
                f'CELLPADDING="6"><FONT COLOR="{_esc(ink)}"><B>{label}</B></FONT></TD>'
            )
        else:
            # A stage short of control, or a held stage no executed step reached:
            # outlined, never filled; dashed when it is only mapped.
            border_color = outline if not is_held_stage(stage) else frame_dark
            style = "" if track.is_proven(stage) else ' STYLE="dashed"'
            cells.append(
                f'<TD PORT="{_dot_port(stage)}" BGCOLOR="{_esc(paper)}" BORDER="2"{style} '
                f'COLOR="{_esc(border_color)}" CELLPADDING="6"><FONT COLOR="#0f172a">'
                f"<B>{label}</B></FONT></TD>"
            )
    header = "<BR/>".join(_esc(x) for x in [display, *lines])
    html = (
        f'<<TABLE BORDER="1" COLOR="{_esc(frame)}" CELLBORDER="0" CELLSPACING="6" '
        f'BGCOLOR="{_esc(paper)}">'
        f'<TR><TD COLSPAN="{len(cells)}"><FONT COLOR="#0f172a"><B>{header}</B></FONT></TD></TR>'
        f"<TR>{''.join(cells)}</TR></TABLE>>"
    )
    return {"label": html, "shape": "plain", "style": "", "penwidth": "0"}


__all__ = [
    "STAGE_ID_SEPARATOR",
    "DrawnProperty",
    "DrawnTrack",
    "DrawnTransition",
    "PathTracks",
    "access_only_note",
    "document_state_track_rows",
    "dot_ref",
    "path_statuses",
    "path_step_source_proven",
    "stage_text",
    "track_legend_flags",
    "dot_track_attrs",
    "property_note",
    "stage_element_id",
    "stage_label",
    "step_phrase",
    "tracks_for_path",
    "tracks_for_surface",
]
