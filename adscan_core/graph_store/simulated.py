"""A read-only store wrapper that applies a :class:`SuppressionPlan`'s FactOverrides.

Design: ``docs/superpowers/specs/2026-11-28-remediation-planning-by-graph-cut-design.md``
§ 5.2 item 1. :class:`SimulatedStore` wraps the real :class:`GraphStore` and is
passed to ``graph_build.api.build_graph`` in its place for a "what if" evaluation:
it applies the plan's :class:`~adscan_core.graph_suppression.FactOverride` entries
on EVERY read and REFUSES every write, so the build projects the graph as if the
client's directory already had those directory-level changes, and nothing is ever
written to the real store or workspace.

It covers the whole read surface the build uses: base edges
(``streamed_build_inputs`` reads facts through it), every pass that reads the
store directly, and the sidecar exports. It NEVER names SQLite — it only
delegates to the wrapped store's interface — so the store-behind-one-interface
guard stays green.

Stdlib only.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Iterator

from adscan_core.graph_store.interface import (
    GraphStore,
    GraphStoreFrozenError,
    UnitWriter,
)
from adscan_core.graph_store.records import (
    DatumRecord,
    ExportRecord,
    FactRecord,
    ObjectRecord,
    OverlayOp,
    StageRun,
    StageStatus,
    StoreGeneration,
    StoreStats,
)
from adscan_core.graph_suppression import SuppressionPlan

_FROZEN = "a simulated (read-only) store refuses every write"


class SimulatedStore:
    """A read-only view of ``base`` with a :class:`SuppressionPlan` applied on read.

    Implements the :class:`GraphStore` read API by delegating to the wrapped
    store and transforming the records a FactOverride changes:

    * ``iter_facts`` drops every fact a ``remove_fact`` override matches (the
      wrapped store's own filters are honoured first, then the overrides), so a
      base edge and every derivation that read that fact are gone.
    * ``get_object`` / ``iter_objects`` / ``find_objects`` apply the property
      overrides to each returned object's ``properties``.

    Every write method raises :class:`GraphStoreFrozenError`: a simulation never
    collects, never appends an overlay op, and never records an export. The
    EdgeSelectors of the same plan are honoured separately, at the edge-producing
    seams (``adscan_core.graph_suppression``).
    """

    def __init__(self, base: GraphStore, plan: SuppressionPlan) -> None:
        self._base = base
        self._plan = plan
        self._removals = plan.fact_removals()
        self._properties = plan.property_overrides()

    # ---- lifecycle -------------------------------------------------------- #

    @property
    def domain(self) -> str:
        return self._base.domain

    @property
    def read_only(self) -> bool:
        return True

    def close(self) -> None:
        # The simulation never owns the wrapped store's lifecycle; closing it
        # here would pull the store out from under the real session.
        return None

    # ---- collection: refused --------------------------------------------- #

    def begin_stage(self, stage: str, **_kwargs: object) -> StageRun:
        raise GraphStoreFrozenError(_FROZEN)

    def unit(self, stage: str, unit: str, **_kwargs: object) -> UnitWriter:
        raise GraphStoreFrozenError(_FROZEN)

    def end_stage(self, stage: str, status: StageStatus, **_kwargs: object) -> StageRun:
        raise GraphStoreFrozenError(_FROZEN)

    def stage_runs(self) -> list[StageRun]:
        return self._base.stage_runs()

    def done_units(self, stage: str) -> frozenset[str]:
        return self._base.done_units(stage)

    # ---- inventory reads (overrides applied) ----------------------------- #

    def _with_properties(self, record: ObjectRecord | None) -> ObjectRecord | None:
        if record is None or not self._properties:
            return record
        changed: dict[str, object] | None = None
        for override in self._properties:
            if not override.applies_to_object(record.object_id):
                continue
            if changed is None:
                changed = dict(record.properties)
            if override.kind == "clear_property":
                changed.pop(override.property_name, None)
            else:  # set_property
                changed[override.property_name] = override.property_value
        if changed is None:
            return record
        return dataclasses.replace(record, properties=changed)

    def iter_objects(self, *, kinds: Iterable[str] | None = None) -> Iterator[ObjectRecord]:
        for record in self._base.iter_objects(kinds=kinds):
            yield self._with_properties(record)  # type: ignore[misc]

    def get_object(self, object_id: str) -> ObjectRecord | None:
        return self._with_properties(self._base.get_object(object_id))

    def find_objects(
        self, *, name: str = "", distinguished_name: str = "", samaccountname: str = ""
    ) -> list[ObjectRecord]:
        records = self._base.find_objects(
            name=name, distinguished_name=distinguished_name, samaccountname=samaccountname
        )
        if not self._properties:
            return records
        return [self._with_properties(record) for record in records]  # type: ignore[misc]

    def iter_facts(
        self,
        *,
        stages: Iterable[str] | None = None,
        relations: Iterable[str] | None = None,
        subject_id: str = "",
        object_id: str = "",
    ) -> Iterator[FactRecord]:
        stream = self._base.iter_facts(
            stages=stages, relations=relations, subject_id=subject_id, object_id=object_id
        )
        if not self._removals:
            yield from stream
            return
        for fact in stream:
            if any(override.matches_fact(fact) for override in self._removals):
                continue
            yield fact

    def iter_data(self, kind: str) -> Iterator[DatumRecord]:
        return self._base.iter_data(kind)

    # ---- runtime overlay -------------------------------------------------- #

    def append_overlay(self, ops: Iterable[OverlayOp]) -> StoreGeneration:
        raise GraphStoreFrozenError(_FROZEN)

    def iter_overlay(self, *, after_seq: int = 0) -> Iterator[OverlayOp]:
        return self._base.iter_overlay(after_seq=after_seq)

    # ---- build state ------------------------------------------------------ #

    def generation(self) -> StoreGeneration:
        return self._base.generation()

    def last_export(self) -> ExportRecord | None:
        return self._base.last_export()

    def record_export(self, record: ExportRecord) -> None:
        raise GraphStoreFrozenError(_FROZEN)

    def stats(self) -> StoreStats:
        return self._base.stats()


__all__ = ("SimulatedStore",)
