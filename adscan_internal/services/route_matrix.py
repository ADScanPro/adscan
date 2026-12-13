"""The route x step matrix: every canonical route laid out across fixed columns.

The Security Assessment Report's routes section (and the web CTEM) show two
views of the canonical route listing:

* the **chains** view, routes grouped by the technique they share
  (:func:`adscan_core.reporting.attack_chains.group_routes_into_chains`), and
* the **matrix** view, one row per route across a FIXED set of kill-chain
  columns, with a per-cell marker that says how far each step got.

This module is the single source of truth for the matrix. It is dependency-light
(it imports only the ``EdgeKind`` classifier, the per-step evidence SSOT, the
route execution-status SSOT and the chain grouping) so the report renderer AND
the web backend consume ONE derivation, the same way
:mod:`adscan_internal.services.object_step_relations` is shared (it is listed in
``adscan_web/backend/appliance-backend-modules.manifest`` and must never import
the native stack).

Design rules (founder review, 2026-12-13):

1. **No step is ever dropped.** Every meaningful step of a route maps to EXACTLY
   one column. An unknown or new relation falls into the EXPLICIT fallback
   column :data:`COLUMN_MOVES_ON`, never silently. :func:`build_route_matrix`
   places every step; :data:`RouteMatrixRow.cell_entries` keeps collisions
   (two steps in one column) as separate entries rather than overwriting. A
   structural test asserts the matrix shows every step of every route.
2. **Columns derive from the ``EdgeKind`` SSOT**, not a parallel string matcher:
   :func:`classify_edge_kind` is the coarse gate; the relation-level refinement
   sets below only PARTITION the kinds the mockup splits (``CONTROL`` holds
   credential-acquisition, takeover and replication alike). A relation that no
   set names degrades through the kind to the fallback.
3. **Markers come from the per-step evidence SSOT** (:func:`step_evidence`),
   which already respects safety: a ``blocked`` / safety-withheld /
   ``closed_by_configuration`` step is NEVER shown as "ran".
4. **The route result comes from the execution-status SSOT**
   (:func:`engine_path_execution_status`): end-to-end for a proven status,
   in-part for ``partial``, mapped otherwise.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final, Mapping, Optional, Sequence

from adscan_core.reporting.attack_chains import (
    AttackChain,
    ChainGrouping,
    group_routes_into_chains,
)
from adscan_core.reporting.execution_status import (
    WEB_PARTIAL,
    WEB_PROVEN_PATH_STATUSES,
    engine_path_execution_status,
)
from adscan_core.reporting.step_evidence import StepEvidence, step_evidence
from adscan_internal.services.edge_kind import EdgeKind, classify_edge_kind

# ── Columns ────────────────────────────────────────────────────────────────
# The seven fixed columns of the matrix (founder-prescribed layout). The first
# is the route's origin (not a step); the rest hold the route's steps.
COLUMN_STARTS_AT: Final[str] = "starts_at"
COLUMN_CREDENTIAL: Final[str] = "credential"
COLUMN_TAKEOVER: Final[str] = "takeover"
COLUMN_HOST: Final[str] = "host"
COLUMN_READS_CREDS: Final[str] = "reads_creds"
COLUMN_MOVES_ON: Final[str] = "moves_on"
COLUMN_ENDS: Final[str] = "ends"

#: The step columns, in reading order. ``starts_at`` is rendered from the row's
#: source, never from a step, so it is not here.
STEP_COLUMNS: Final[tuple[str, ...]] = (
    COLUMN_CREDENTIAL,
    COLUMN_TAKEOVER,
    COLUMN_HOST,
    COLUMN_READS_CREDS,
    COLUMN_MOVES_ON,
    COLUMN_ENDS,
)

#: Every column, including the origin, in reading order.
MATRIX_COLUMNS: Final[tuple[str, ...]] = (COLUMN_STARTS_AT, *STEP_COLUMNS)

# ── Markers ────────────────────────────────────────────────────────────────
MARKER_RAN: Final[str] = "ran"  # the step ran and landed (y)
MARKER_PARTIAL: Final[str] = "partial"  # the step ran and did not complete (h)
MARKER_MAPPED: Final[str] = "mapped"  # mapped, not run this way (o)

# ── Results ────────────────────────────────────────────────────────────────
RESULT_END_TO_END: Final[str] = "end_to_end"
RESULT_IN_PART: Final[str] = "in_part"
RESULT_MAPPED: Final[str] = "mapped"


def _token(value: Any) -> str:
    return str(value or "").strip().lower()


def _step_relation(step: Mapping[str, Any]) -> str:
    """The edge relation of one step (``action``/``relation``), lower-cased."""
    return _token(step.get("action") or step.get("relation"))


def _step_relation_raw(step: Mapping[str, Any]) -> str:
    """The relation of one step, cased as stored (for the caller to humanize)."""
    return str(step.get("action") or step.get("relation") or "").strip()


def _details(step: Mapping[str, Any]) -> Mapping[str, Any]:
    details = step.get("details")
    return details if isinstance(details, Mapping) else {}


# Relations whose semantics the mockup splits out of the coarse EdgeKind. Each
# set is lower-cased; membership is checked before the kind-level fallback. The
# founder adjusts the partition on review of the rendered section; the only hard
# invariant is that no step is dropped (see ``build_route_matrix``).

#: Directory replication / krbtgt reach — always the END of a route.
_REPLICATION: Final[frozenset[str]] = frozenset(
    {"dcsync", "getchanges", "getchangesall", "getchangesinfilteredset"}
)

#: Credential ACQUISITION before landing on a host: roasting, a secret found in
#: the directory or a share, a managed-password read, an unauthenticated foothold.
_CREDENTIAL: Final[frozenset[str]] = frozenset(
    {
        "kerberoasting",
        "asreproasting",
        "userdescription",
        "passwordindescription",
        "passwordinshare",
        "passwordinfile",
        "gpppassword",
        "readgmsapassword",
        "readgmsapasswordof",
        "readlapspassword",
        "ldapanonymousbind",
        "guestsession",
        "dumpedhashof",
        "forgedticketfor",
        "ntlmpoisoning",
        "poisoning",
        "responderpoisoning",
    }
)

#: On-host credential dumping, and the exec method that plants an admin to dump
#: with (scheduled task, GPO immediate task).
_READS_CREDS: Final[frozenset[str]] = frozenset(
    {
        "dumplsass",
        "dumplsa",
        "dumpsam",
        "dumpdpapi",
        "dpapi",
        "gpoimmediatetask",
        "scheduledtask",
        "synclapspassword",
    }
)

#: Delegation and database-link lateral movement to another principal or host.
_MOVES_ON: Final[frozenset[str]] = frozenset(
    {
        "allowedtodelegate",
        "allowedtoact",
        "unconstraineddelegation",
        "constraineddelegation",
        "rbcd",
        "mssqllinkedserverlateral",
        "s4u",
    }
)

#: Code execution / admin / a session on a host. ``SQLAccess`` is explicit here
#: (a database session without host code-execution still belongs to Host, never
#: dropped). EdgeKind AUTH covers the rest.
_HOST_EXEC: Final[frozenset[str]] = frozenset(
    {
        "adminto",
        "canrdp",
        "canpsremote",
        "executedcom",
        "hassession",
        "sqladmin",
        "sqlaccess",
    }
)

#: ADCS ESC relations share this prefix (``ADCSESC1`` … ``ADCSESC15``).
_ADCS_ESC_PREFIX: Final[str] = "adcsesc"


def step_matrix_column(relation: Optional[str], *, is_terminal: bool) -> str:
    """Return the matrix column for ONE step relation.

    Deterministic and total: every relation maps to exactly one of
    :data:`STEP_COLUMNS`. The coarse gate is :func:`classify_edge_kind`; the
    relation-level sets refine the kinds the layout splits. An unknown relation
    degrades to :data:`COLUMN_MOVES_ON` (the explicit fallback), never dropped.

    Args:
        relation: The step's edge relation / action.
        is_terminal: Whether this is the route's last meaningful step. A
            host-execution step that ENDS a route (e.g. ``CanRDP`` onto a DC) is
            the route's terminus, so it reads in ``Ends``; mid-route it reads in
            ``Host``.
    """
    rel = _token(relation)
    if not rel:
        return COLUMN_MOVES_ON
    if rel in _REPLICATION:
        return COLUMN_ENDS
    if rel in _CREDENTIAL:
        return COLUMN_CREDENTIAL
    if rel in _READS_CREDS:
        return COLUMN_READS_CREDS
    if rel in _MOVES_ON:
        return COLUMN_MOVES_ON
    if rel in _HOST_EXEC or classify_edge_kind(rel) is EdgeKind.AUTH:
        return COLUMN_ENDS if is_terminal else COLUMN_HOST
    if rel.startswith(_ADCS_ESC_PREFIX):
        return COLUMN_TAKEOVER
    kind = classify_edge_kind(rel)
    if kind in (EdgeKind.CONTROL, EdgeKind.ESCALATION, EdgeKind.DERIVED):
        return COLUMN_TAKEOVER
    # MEMBERSHIP / TRUST / UNKNOWN: graph glue or a relation we do not model.
    # The explicit fallback keeps the step visible (Exposure-Validation).
    return COLUMN_MOVES_ON


def step_marker(step: Mapping[str, Any]) -> str:
    """Return the cell marker for ONE step, from the per-step evidence SSOT.

    A safety-withheld / closed-by-configuration / not-assessed step is NEVER
    ``ran`` (it is :data:`MARKER_MAPPED`), so a route never reads as executed on
    the strength of a step the assessment deliberately did not run.
    """
    evidence = step_evidence(step.get("status"), _details(step))
    if evidence is StepEvidence.PROVEN:
        return MARKER_RAN
    if evidence in (StepEvidence.FAILED, StepEvidence.PARTIAL):
        return MARKER_PARTIAL
    return MARKER_MAPPED


def route_result(route: Mapping[str, Any]) -> str:
    """Return the route's headline result from the execution-status SSOT."""
    token = engine_path_execution_status(route)
    if token in WEB_PROVEN_PATH_STATUSES:
        return RESULT_END_TO_END
    if token == WEB_PARTIAL:
        return RESULT_IN_PART
    return RESULT_MAPPED


# ── Materialized view ──────────────────────────────────────────────────────
@dataclass(frozen=True)
class MatrixCell:
    """One step placed in the matrix.

    Attributes:
        column: The column key (one of :data:`STEP_COLUMNS`).
        relation: The step's raw relation/action; the caller humanizes it
            (``business_relation_phrase``) so this module stays dependency-light.
        marker: :data:`MARKER_RAN` / :data:`MARKER_PARTIAL` / :data:`MARKER_MAPPED`.
        step_index: Position of the step in the route, for stable ordering.
    """

    column: str
    relation: str
    marker: str
    step_index: int


@dataclass(frozen=True)
class MatrixRow:
    """One route as a matrix row.

    Attributes:
        route_index: 1-based position in the canonical listing (the row label).
        source_label: Raw label of the route's origin principal (``Starts at``);
            the caller humanizes it.
        chain_key: The chain this route belongs to (empty if unclassified).
        first_in_chain: True for the first row of each chain (the mockup renders
            a group separator there).
        result: :data:`RESULT_END_TO_END` / :data:`RESULT_IN_PART` /
            :data:`RESULT_MAPPED`.
        cells: Every step of the route, each tagged with its column. Kept as one
            tuple (not a column->cell map) so a column with two steps keeps both.
    """

    route_index: int
    source_label: str
    chain_key: str
    first_in_chain: bool
    result: str
    cells: tuple[MatrixCell, ...]

    def cell_entries(self, column: str) -> tuple[MatrixCell, ...]:
        """The cells (zero, one or several) in ``column``, in step order."""
        return tuple(cell for cell in self.cells if cell.column == column)

    @property
    def step_count(self) -> int:
        """How many steps this row carries (for the no-drop invariant)."""
        return len(self.cells)


@dataclass(frozen=True)
class RouteMatrixView:
    """The whole matrix plus the chain grouping that orders it.

    Attributes:
        columns: :data:`MATRIX_COLUMNS` (the origin column first).
        step_columns: :data:`STEP_COLUMNS`.
        rows: One :class:`MatrixRow` per route, in chain order (end-to-end
            chains first), then any unclassified routes.
        chains: The chain grouping, for the chains overview page.
    """

    columns: tuple[str, ...]
    step_columns: tuple[str, ...]
    rows: tuple[MatrixRow, ...] = field(compare=False)
    chains: tuple[AttackChain, ...] = field(compare=False)


def _meaningful_steps(route: Mapping[str, Any]) -> list[tuple[int, Mapping[str, Any]]]:
    """The route's steps as ``(index, step)``, skipping only non-mappings."""
    steps = route.get("steps")
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)):
        return []
    return [(i, s) for i, s in enumerate(steps) if isinstance(s, Mapping)]


def _source_label(route: Mapping[str, Any]) -> str:
    """Raw label of the route's origin principal, best effort.

    Reads the canonical ``source`` field (a string, or a mapping with ``label``/
    ``name``), falling back to the first node. Returns an empty string when the
    origin cannot be read; the caller renders it as "any account".
    """
    source = route.get("source")
    if isinstance(source, str):
        return source.strip()
    if isinstance(source, Mapping):
        for key in ("label", "name", "sam", "samaccountname"):
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    nodes = route.get("nodes")
    if isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)) and nodes:
        first = nodes[0]
        if isinstance(first, str):
            return first.strip()
        if isinstance(first, Mapping):
            for key in ("label", "name"):
                value = first.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return ""


def build_route_matrix(routes: Sequence[Mapping[str, Any]]) -> RouteMatrixView:
    """Build the matrix view from a canonical route listing.

    Rows follow the chain order (end-to-end chains first), then any route with
    no classifiable step. Every step of every route becomes one cell, so the
    rendered matrix shows the whole route; nothing is summarised away.
    """
    grouping: ChainGrouping = group_routes_into_chains(routes)

    # Chain key per route id(), so rows carry their chain and group boundary.
    chain_of: dict[int, str] = {}
    ordered: list[Mapping[str, Any]] = []
    seen_chain: set[str] = set()
    first_in_chain_ids: set[int] = set()
    for chain in grouping.chains:
        for member in chain.members:
            chain_of[id(member)] = chain.key
            ordered.append(member)
            if chain.key not in seen_chain:
                seen_chain.add(chain.key)
                first_in_chain_ids.add(id(member))
    for route in grouping.unclassified:
        ordered.append(route)

    rows: list[MatrixRow] = []
    for position, route in enumerate(ordered, start=1):
        steps = _meaningful_steps(route)
        last_index = steps[-1][0] if steps else -1
        cells: list[MatrixCell] = []
        for index, step in steps:
            column = step_matrix_column(
                _step_relation(step), is_terminal=(index == last_index)
            )
            cells.append(
                MatrixCell(
                    column=column,
                    relation=_step_relation_raw(step),
                    marker=step_marker(step),
                    step_index=index,
                )
            )
        rows.append(
            MatrixRow(
                route_index=position,
                source_label=_source_label(route),
                chain_key=chain_of.get(id(route), ""),
                first_in_chain=id(route) in first_in_chain_ids,
                result=route_result(route),
                cells=tuple(cells),
            )
        )

    return RouteMatrixView(
        columns=MATRIX_COLUMNS,
        step_columns=STEP_COLUMNS,
        rows=tuple(rows),
        chains=grouping.chains,
    )


__all__ = [
    "COLUMN_STARTS_AT",
    "COLUMN_CREDENTIAL",
    "COLUMN_TAKEOVER",
    "COLUMN_HOST",
    "COLUMN_READS_CREDS",
    "COLUMN_MOVES_ON",
    "COLUMN_ENDS",
    "STEP_COLUMNS",
    "MATRIX_COLUMNS",
    "MARKER_RAN",
    "MARKER_PARTIAL",
    "MARKER_MAPPED",
    "RESULT_END_TO_END",
    "RESULT_IN_PART",
    "RESULT_MAPPED",
    "MatrixCell",
    "MatrixRow",
    "RouteMatrixView",
    "step_matrix_column",
    "step_marker",
    "route_result",
    "build_route_matrix",
]
