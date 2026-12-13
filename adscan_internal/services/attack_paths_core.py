"""Attack path computation core (pure functions).

This module centralizes attack-path display logic so both CLI and web can
produce identical results using the same inputs (attack_graph + memberships).
It performs no I/O and does not depend on shell context.
"""

from __future__ import annotations

import copy
import time
import os
import logging
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator, Mapping

from adscan_core.reporting.attack_path_postprocess_bound import PostprocessMemoryBound
from adscan_core.reporting.attack_path_coverage import (
    AttackPathCoverage,
    REASON_DFS_ABORTED,
    REASON_PREDICTED_EXPLOSION,
)
from adscan_core.reporting.engagement_scope import (
    META_BEYOND_SCOPE_KEY,
    beyond_scope_continuation,
    merge_beyond_scope_entries,
    route_scope_cut,
    split_route_at_scope,
)
from adscan_core.reporting.attack_path_memory_gate import (
    _AttackPathMemoryBudgetExceeded,
)
from adscan_core.reporting.unauthenticated_reach import (
    UNAUTHENTICATED_ENTRY_AFFECTED_SOURCE,
    is_unauthenticated_entry_label,
    notes_are_unauthenticated_reachable,
    step_is_unauthenticated_reachable,
)
from adscan_core.reporting.well_known_principals import (
    is_structural_well_known_principal,
)
from adscan_core.directory_object_state import is_tombstoned
from adscan_core.rich_output import strip_sensitive_markers
from adscan_internal.rich_output import print_info_debug
from adscan_internal.services.group_member_index import (  # noqa: F401
    _GROUP_MEMBER_INDEX_CACHE,
    _canonical_membership_label,
    _expand_group_ancestors,
    _snapshot_memo_get,
    _snapshot_memo_set,
    build_group_member_index,
    principal_group_closure as principal_group_closure_from_snapshot,
)
from adscan_internal.services.builtin_principal_identity import (
    is_whole_account_population_sid,
)
from adscan_internal.services import attack_graph_core
from adscan_internal.services.attack_graph_core import stamp_collapsed_route_fields
from adscan_internal.services.graph_queries.inventories import is_account_population_member
from adscan_core.reporting.collapsed_route_members import privilege_chain
from adscan_internal.services import attack_path_progress
from adscan_internal.services.attack_path_explosion_predictor import (
    predicts_explosion_reachable,
)
from adscan_internal.services.attack_step_support_registry import (
    CONTEXT_ONLY_RELATIONS,
)
from adscan_internal.services.compromise_class import (
    apply_path_based_classification,
    is_proven_unauthenticated_domain_breaker,
    resolve_record_compromise_class,
)
from adscan_internal.services.tier_descent_prune import apply_tier_descent_prune
from adscan_internal.services.path_state import (
    _PROVEN_STATUSES,
    COVERAGE_SAMPLE_STATUS,
)
from adscan_internal.services.tier_lattice import (
    TargetTier,
    comparability_key,
    stamp_records_domain_compromise_tier,
    stamp_records_target_tier,
    target_tier_from_record,
    tier_dominates,
)

# ---------------------------------------------------------------------------
# Parallel principals infrastructure
#
# Activated by ADSCAN_ATTACK_PATH_WORKERS (same env var as attack_graph_core):
#   0   → sequential (default, safe)
#   -1  → auto (cpu_count workers)
#   N>0 → use N worker processes (capped at cpu_count and principal count)
#
# The graph + snapshot are sent to each worker once via the pool initializer;
# only the per-task username string is pickled per dispatch.
# ---------------------------------------------------------------------------


def _read_principal_workers() -> int:
    try:
        return int(os.getenv("ADSCAN_ATTACK_PATH_WORKERS", "0").strip())
    except (TypeError, ValueError):
        return 0


_PRINCIPAL_WORKERS: int = _read_principal_workers()


def _read_phase_profiling_enabled() -> bool:
    """Return whether per-phase attack-path profiling logs are enabled."""
    return str(os.getenv("ADSCAN_ATTACK_PATH_PROFILE_PHASES", "0")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


_ATTACK_PATH_PHASE_PROFILING_ENABLED = _read_phase_profiling_enabled()


def _read_debug_sample_limit() -> int:
    """Return the max number of per-path debug lines to emit per category."""
    raw = os.getenv("ADSCAN_ATTACK_PATH_DEBUG_SAMPLE_LIMIT", "5").strip()
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 5


@dataclass
class SampledDebugLogger:
    """Emit only a sample of repetitive debug lines and summarize the rest.

    This keeps attack-path telemetry bounded while preserving representative
    examples for troubleshooting. Aggregate summary lines should still be
    logged separately by callers.
    """

    prefix: str
    summary_label: str
    enabled: bool = True
    limit: int | None = None
    _emitted: int = 0
    _suppressed: int = 0

    def __post_init__(self) -> None:
        """Resolve the effective sample limit after dataclass initialization."""
        if self.limit is None:
            self.limit = _read_debug_sample_limit()

    def log(self, message: str) -> None:
        """Emit one debug line or account for it as suppressed."""
        if not self.enabled:
            return
        if self.limit is not None and self.limit > self._emitted:
            print_info_debug(message)
            self._emitted += 1
            return
        self._suppressed += 1

    def flush(self) -> None:
        """Emit a compact suppression summary when lines were skipped."""
        if not self.enabled or self._suppressed <= 0:
            return
        total = self._emitted + self._suppressed
        print_info_debug(
            f"{self.prefix} {self.summary_label}: "
            f"{total} total ({self._emitted} shown, {self._suppressed} suppressed)"
        )


@dataclass
class EnumerationTruncation:
    """Whether a computation's discovery stopped at its ``enumeration_cap``."""

    truncated: bool = False


#: The truncation record of the computation currently running, if a caller asked
#: to track it (:func:`track_enumeration_truncation`). A mutable holder so every
#: nested raw enumeration (each principal's start-node DFS) reports into the one
#: record the caller reads.
_ENUMERATION_TRUNCATION: ContextVar[EnumerationTruncation | None] = ContextVar(
    "adscan_attack_path_enumeration_truncation", default=None
)


@contextmanager
def track_enumeration_truncation() -> Iterator[EnumerationTruncation]:
    """Record whether discovery inside the block hit its ``enumeration_cap``.

    ``enumeration_cap`` is the resource bound on DISCOVERY (the raw candidate
    routes the DFS emits), distinct from a listing cap, which only the service
    layer applies to the final ordered listing. When it truncates, the listing
    built from the bounded candidate set is a sample and must be declared as one.
    """
    holder = EnumerationTruncation()
    token = _ENUMERATION_TRUNCATION.set(holder)
    try:
        yield holder
    finally:
        _ENUMERATION_TRUNCATION.reset(token)


def _note_raw_enumeration(raw_count: int, enumeration_cap: int | None) -> None:
    """Flag the tracked computation as truncated when discovery hit the cap."""
    holder = _ENUMERATION_TRUNCATION.get()
    if holder is None or enumeration_cap is None:
        return
    try:
        cap = int(enumeration_cap)
    except (TypeError, ValueError):
        return
    if cap > 0 and int(raw_count) >= cap:
        holder.truncated = True


# Per-worker state for principal parallelism.
_PW_GRAPH: dict[str, Any] = {}
_PW_DOMAIN: str = ""
_PW_SNAPSHOT: dict[str, Any] | None = None
_PW_MAX_DEPTH: int = 7
_PW_ENUMERATION_CAP: int | None = None
_PW_TARGET: str = "highvalue"
_PW_TARGET_MODE: str = "domain"
_PW_FILTER_SHORTEST: bool = True
# Derived membership indexes, memoized per membership snapshot.
#
# The key carries only the DOMAIN and the build parameters; WHICH snapshot the
# entry was built from is recorded in the value, and an entry is served only
# after ``cached_snapshot is snapshot``. Keying on ``id(snapshot)`` instead is
# unsound: the key outlives the dict it names, and CPython reuses a freed
# address, so the next snapshot can land on it and be handed the previous
# snapshot's index. That is reachable mid-scan — every runtime membership write
# (AddMember, RBCD, ESC13) invalidates the snapshot cache, the next read loads a
# fresh snapshot, and a pre-write index served for it makes the membership just
# obtained invisible to path search: lost coverage, the forbidden direction.
#
# Holding the snapshot in the value also BOUNDS these caches to one entry per
# (domain, parameters) rather than one per snapshot object ever seen: a new
# snapshot for the same domain overwrites its entry and releases the old one.
_GROUP_MEMBERSHIP_INDEX_CACHE: dict[
    tuple[str, int],
    tuple[dict[str, Any], tuple[dict[str, int], dict[str, list[str]]]],
] = {}

def _log_phase_timing(
    *,
    scope: str,
    phase: str,
    started_at: float,
    records: list[dict[str, Any]] | None = None,
) -> None:
    """Emit one debug timing line for a pipeline phase when profiling is enabled."""
    if not _ATTACK_PATH_PHASE_PROFILING_ENABLED:
        return
    suffix = ""
    if isinstance(records, list):
        suffix = f" records={len(records)}"
    print_info_debug(
        f"[attack-paths-profile] scope={scope} phase={phase} "
        f"elapsed={max(0.0, time.monotonic() - started_at):.6f}s{suffix}"
    )


def _debug_logging_enabled() -> bool:
    """Return whether attack-path debug logs are currently enabled."""
    return logging.getLogger("adscan").isEnabledFor(logging.DEBUG)


def _debug_paths_checkpoint(label: str, records: list[dict[str, Any]]) -> None:
    """Emit one compact debug line summarising a pipeline stage result.

    Shows total path count plus a sample of unique sources so the log stays
    readable even when hundreds of paths share the same starting node.
    """
    if not records:
        print_info_debug(f"[attack_paths_core] {label}: 0 paths")
        return
    sources = [str(r.get("source") or "") for r in records if r.get("source")]
    unique = sorted(set(sources))
    top = unique[:3]
    sample = ", ".join(repr(s) for s in top)
    extra = f" +{len(unique) - 3} more" if len(unique) > 3 else ""
    print_info_debug(
        f"[attack_paths_core] {label}: {len(records)} paths, "
        f"{len(unique)} unique source(s) [{sample}{extra}]"
    )


def _string_tuple(values: list[Any]) -> tuple[str, ...]:
    """Return a tuple of strings for a display-record sequence.

    Display records in this pipeline already carry strings, so converting via
    ``tuple(...)`` avoids per-element coercion overhead on very large path sets.
    """
    return tuple(values)


def _record_exact_signature(
    record: dict[str, Any],
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Return or build the exact path signature for one display record."""
    cached = record.get("_exact_signature")
    if (
        isinstance(cached, tuple)
        and len(cached) == 2
        and isinstance(cached[0], tuple)
        and isinstance(cached[1], tuple)
    ):
        return cached  # type: ignore[return-value]

    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list):
        return None
    signature = (_string_tuple(nodes), _string_tuple(rels))
    record["_exact_signature"] = signature
    return signature


def _principal_worker_init(
    graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    max_depth: int,
    enumeration_cap: int | None,
    target: str,
    target_mode: str,
    filter_shortest_paths: bool,
) -> None:
    """Populate per-worker globals. Called once per worker process by the pool initializer."""
    global _PW_GRAPH, _PW_DOMAIN, _PW_SNAPSHOT  # noqa: PLW0603
    global _PW_MAX_DEPTH, _PW_ENUMERATION_CAP, _PW_TARGET, _PW_TARGET_MODE, _PW_FILTER_SHORTEST  # noqa: PLW0603
    _PW_GRAPH = graph
    _PW_DOMAIN = domain
    _PW_SNAPSHOT = snapshot
    _PW_MAX_DEPTH = max_depth
    _PW_ENUMERATION_CAP = enumeration_cap
    _PW_TARGET = target
    _PW_TARGET_MODE = target_mode
    _PW_FILTER_SHORTEST = filter_shortest_paths


def _compute_paths_for_principal_worker(username: str) -> list[dict[str, Any]]:
    """Compute attack paths for one principal using per-worker state.

    Module-level so it is picklable for multiprocessing dispatch.
    """
    return compute_display_paths_for_user(
        _PW_GRAPH,
        domain=_PW_DOMAIN,
        snapshot=_PW_SNAPSHOT,
        username=username,
        max_depth=_PW_MAX_DEPTH,
        enumeration_cap=_PW_ENUMERATION_CAP,
        target=_PW_TARGET,
        target_mode=_PW_TARGET_MODE,
        filter_shortest_paths=_PW_FILTER_SHORTEST,
    )


def _effective_principal_workers(n_principals: int) -> int:
    """Return the effective worker count for *n_principals* principals.

    Returns 0 when parallelism is disabled or the principal count is too
    small to offset the process-spawn overhead (threshold: ≥ 3 principals).
    """
    if _PRINCIPAL_WORKERS == 0 or n_principals < 3:
        return 0
    cpu = os.cpu_count() or 1
    if _PRINCIPAL_WORKERS < 0:
        return min(cpu, n_principals)
    return min(_PRINCIPAL_WORKERS, cpu, n_principals)


def _run_parallel_principals(
    principals: list[str],
    graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    max_depth: int,
    enumeration_cap: int | None,
    target: str,
    target_mode: str,
    filter_shortest_paths: bool,
    n_workers: int,
) -> list[dict[str, Any]] | None:
    """Run per-principal DFS in parallel with spawn-context workers.

    The graph and snapshot are sent to each worker once via the pool
    initializer.  Each task only carries the principal username string.

    Returns the aggregated list of raw records on success, or None on any
    error (caller should fall back to sequential).
    """
    import concurrent.futures
    import multiprocessing

    ctx = multiprocessing.get_context("spawn")
    all_records: list[dict[str, Any]] = []

    try:
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=n_workers,
            mp_context=ctx,
            initializer=_principal_worker_init,
            initargs=(
                graph,
                domain,
                snapshot,
                max_depth,
                enumeration_cap,
                target,
                target_mode,
                filter_shortest_paths,
            ),
        ) as pool:
            futures = {
                pool.submit(_compute_paths_for_principal_worker, u): u
                for u in principals
            }
            for future in concurrent.futures.as_completed(futures):
                records = future.result()
                all_records.extend(records)
    except Exception:  # noqa: BLE001
        return None

    return all_records


_EMPTY_GROUP_WHITELIST = {
    item.strip().upper()
    for item in os.getenv(
        "ADSCAN_ATTACK_PATH_EMPTY_GROUP_WHITELIST", "S-1-5-7,S-1-5-32-546,S-1-5-32-514"
    ).split(",")
    if item.strip()
}


# The membership-snapshot shaping (prepare_membership_snapshot and the node
# helpers it reads) lives in the leaf module ``membership_snapshot_shape`` so the
# appliance web backend, which bundles no engine, runs the SAME function. Kept
# importable from here under their historical names.
from adscan_internal.services.membership_snapshot_shape import (  # noqa: E402,F401
    _SID_PATTERN,
    _build_group_label_by_sid,
    _build_label_to_name,
    _canonical_node_label,
    _canonical_principal_label_for_membership,
    _domain_sid_from_sid,
    _extract_node_sid,
    _extract_sid,
    _membership_label_to_name,
    _merge_primary_group_memberships_from_nodes,
    _node_kind,
    _node_primary_group_id,
    _primary_group_sid_for_node,
    membership_label_to_real_name,
    prepare_membership_snapshot,
)

_CONTEXT_RELATIONS_LOWER = {
    str(relation).strip().lower() for relation in CONTEXT_ONLY_RELATIONS.keys()
}

# Coverage-declaration marker predicates live at the lowest level
# (``attack_graph_core``, where the fallback floor stamps the marker) and are
# re-bound here (via the already-imported module) so every status-bucketing
# consumer reads the SAME definition — no drift on what "coverage declaration, not
# a real step" means.
COVERAGE_MARKER_NOTE = attack_graph_core.COVERAGE_MARKER_NOTE
is_coverage_marker_step = attack_graph_core.is_coverage_marker_step
is_coverage_marker_path = attack_graph_core.is_coverage_marker_path


def _empty_group_whitelist(domain: str) -> set[str]:
    normalized: set[str] = set()
    domain_value = str(domain or "").strip()
    for item in _EMPTY_GROUP_WHITELIST:
        if not item:
            continue
        expanded = item
        if "{domain}" in expanded.lower():
            expanded = expanded.replace("{domain}", domain_value).replace(
                "{DOMAIN}", domain_value
            )
        expanded = expanded.strip()
        normalized.add(expanded.upper())
        if not _extract_sid(expanded):
            normalized.add(_canonical_membership_label(domain, expanded))
    return normalized


def _is_empty_group_whitelisted(
    domain: str, source_label: str, source_sid: str | None
) -> bool:
    if not source_label and not source_sid:
        return False
    whitelist = _empty_group_whitelist(domain)
    normalized_raw = str(source_label or "").strip().upper()
    canonical = _canonical_membership_label(domain, source_label)
    if source_sid:
        normalized_sid = _extract_sid(source_sid)
        if normalized_sid and normalized_sid in whitelist:
            return True
    return normalized_raw in whitelist or canonical in whitelist


def _normalize_account(value: str) -> str:
    name = strip_sensitive_markers(str(value or "")).strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip().lower()


def _node_is_high_value(node: dict[str, Any]) -> bool:
    if bool(node.get("isTierZero")):
        return True
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if bool(props.get("isTierZero")):
        return True
    tags = node.get("system_tags") or props.get("system_tags") or []
    if isinstance(tags, str):
        tags = [tags]
    return any(str(tag).lower() == "admin_tier_0" for tag in tags)


def _graph_has_persisted_memberships(graph: dict[str, Any]) -> bool:
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return False
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != "MemberOf":
            continue
        edge_type = str(edge.get("edge_type") or edge.get("type") or "")
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        source = str(notes.get("source") or "")
        if edge_type == "membership" or source == "derived_membership":
            return True
    return False


def _graph_has_materialized_terminal_memberships(graph: dict[str, Any]) -> bool:
    """Return True when terminal runtime memberships were already materialized."""
    return bool(graph.get("_attack_paths_terminal_memberships_materialized"))


def _find_node_id_by_label(graph: dict[str, Any], label: str) -> str | None:
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return None
    normalized = _normalize_account(label)

    def _quality_score(node: dict[str, Any]) -> int:
        """Mirror of attack_graph_service._find_node_id_by_label scoring.

        Security principals (Group/User/Computer/Domain) outrank structural
        AD objects (OU/Container/CertTemplate) so an OU named "Domain
        Controllers" never wins over the Domain Controllers security group.
        """
        score = 0
        kind = _node_kind(node)
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )

        if kind in {"Group", "User", "Computer", "Domain"}:
            score += 100  # security principals always outrank structural objects
        elif kind != "Unknown":
            score += 50
        else:
            score -= 50

        if kind in {"User", "Computer"}:
            if str(props.get("samaccountname") or "").strip():
                score += 30
            if str(props.get("domain") or "").strip():
                score += 10
        if kind == "Group":
            if str(node.get("objectId") or props.get("objectid") or "").strip():
                score += 20

        if props:
            score += 10
        if str(node.get("objectId") or "").strip():
            score += 5
        return score

    matches: list[tuple[int, str]] = []
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        node_label = str(node.get("label") or "")
        if _normalize_account(node_label) != normalized:
            continue
        matches.append((_quality_score(node), str(node_id)))

    if not matches:
        return None

    matches.sort(key=lambda x: (-x[0], x[1]))
    return matches[0][1]


def _build_node_id_index_by_canonical_label(
    graph: dict[str, Any],
    *,
    domain: str,
) -> dict[str, str]:
    """Build one canonical label -> node_id index for exact label lookups.

    This is intentionally lighter than ``_find_node_id_by_label``: it preserves
    the first observed node id for one canonical label and is used only inside
    hot paths that repeatedly resolve or create group nodes during runtime
    membership expansion.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return {}

    result: dict[str, str] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        canonical_label = _canonical_membership_label(
            domain, _canonical_node_label(node)
        )
        if canonical_label and canonical_label not in result:
            result[canonical_label] = str(node_id)
    return result


def _ensure_group_node_id(
    graph: dict[str, Any],
    *,
    domain: str,
    label: str,
    node_id_by_label: dict[str, str] | None = None,
) -> str:
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict):
        return ""
    canonical = _canonical_membership_label(domain, label)
    existing = None
    if node_id_by_label is not None:
        existing = node_id_by_label.get(canonical)
    if not existing:
        existing = _find_node_id_by_label(graph, canonical)
    if existing:
        return existing
    node_id, node = synthetic_group_node(domain, canonical)
    nodes_map[node_id] = node
    if node_id_by_label is not None and canonical:
        node_id_by_label[canonical] = node_id
    return node_id


_SYNTHETIC_GROUP_NODE_PREFIX = "name:"


def synthetic_group_node(domain: str, canonical: str) -> tuple[str, dict[str, Any]]:
    """The group node the membership expansion mints for a group the graph lacks.

    One definition, so a node minted during one expansion and a node rebuilt
    from an injected edge's target id (:func:`restore_synthetic_group_nodes`)
    are the same dict.
    """
    node_id = f"{_SYNTHETIC_GROUP_NODE_PREFIX}{canonical}"
    return node_id, {
        "id": node_id,
        "label": canonical,
        "kind": "Group",
        "properties": {"name": canonical, "domain": str(domain or "").strip().upper()},
    }


def restore_synthetic_group_nodes(
    graph: dict[str, Any], domain: str, edges: Iterable[dict[str, Any]]
) -> None:
    """Mint the group node behind any injected edge whose target is missing.

    :func:`_ensure_group_node_id` records a minted group in the caller's label
    index, so a later expansion that reuses that index finds the id and mints
    nothing. A graph assembled fresh for that later expansion would then carry
    an edge to a node it does not hold. This restores exactly the node the first
    expansion minted, so the result does not depend on what ran before it.
    """
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict):
        return
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        to_id = str(edge.get("to") or "")
        if not to_id.startswith(_SYNTHETIC_GROUP_NODE_PREFIX) or to_id in nodes_map:
            continue
        node_id, node = synthetic_group_node(
            domain, to_id[len(_SYNTHETIC_GROUP_NODE_PREFIX) :]
        )
        nodes_map[node_id] = node


def build_group_membership_index(
    snapshot: dict[str, Any] | None,
    domain: str,
    *,
    principal_labels: Iterable[str] | None = None,
    sample_limit: int = 3,
) -> tuple[dict[str, int], dict[str, list[str]]]:
    if not snapshot:
        return {}, {}

    user_to_groups = snapshot.get("user_to_groups")
    computer_to_groups = snapshot.get("computer_to_groups")
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(user_to_groups, dict) and not isinstance(
        computer_to_groups, dict
    ):
        return {}, {}

    if principal_labels is None:
        cache_key = (str(domain or "").strip().upper(), int(sample_limit))
        cached = _snapshot_memo_get(_GROUP_MEMBERSHIP_INDEX_CACHE, cache_key, snapshot)
        if cached is not None:
            return cached

    principals: list[str] = []
    if principal_labels is None:
        if isinstance(user_to_groups, dict):
            principals.extend(user_to_groups.keys())
        if isinstance(computer_to_groups, dict):
            principals.extend(computer_to_groups.keys())
    else:
        for principal in principal_labels:
            canonical = _canonical_membership_label(domain, principal)
            if canonical:
                principals.append(canonical)

    counts: dict[str, int] = {}
    samples: dict[str, list[str]] = {}
    ancestor_cache: dict[str, set[str]] = {}
    parents_map = group_to_parents if isinstance(group_to_parents, dict) else {}

    for principal in principals:
        direct_groups: list[str] = []
        if isinstance(user_to_groups, dict):
            direct_groups = user_to_groups.get(principal, []) or []
        if not direct_groups and isinstance(computer_to_groups, dict):
            direct_groups = computer_to_groups.get(principal, []) or []

        if not isinstance(direct_groups, list):
            continue

        for group in direct_groups:
            group_label = _canonical_membership_label(domain, group)
            if not group_label:
                continue
            groups_to_count = {group_label}
            groups_to_count.update(
                _expand_group_ancestors(
                    domain, group_label, parents_map, ancestor_cache
                )
            )
            # Sorted: ``counts``/``samples`` key order is consumer-visible.
            for counted_group in sorted(groups_to_count):
                counts[counted_group] = counts.get(counted_group, 0) + 1
                if sample_limit <= 0:
                    continue
                sample = samples.setdefault(counted_group, [])
                if principal not in sample and len(sample) < sample_limit:
                    sample.append(principal)

    result = (counts, samples)
    if principal_labels is None:
        _snapshot_memo_set(_GROUP_MEMBERSHIP_INDEX_CACHE, cache_key, snapshot, result)
    return result


def _record_leading_step_is_unauthenticated(record: dict[str, Any]) -> bool:
    """Return True when a record's FIRST step is a proven no-credential entry.

    Evidence-preservation guard (mirrors the ``partial`` doctrine): the proven
    no-credential foothold — the synthetic ``Unauthenticated`` entry materialized
    as step 0 — is the headline of the path. The leading-``MemberOf`` /
    group-collapse minimizations MUST NOT strip or relabel it away. Reads the
    first step's ``details`` for the ``unauthenticated_reachable`` attribute the
    materialization stamps on the entry edge. Best-effort: a missing/odd-shaped
    record yields ``False`` (byte-identical to the un-guarded default).
    """
    steps = record.get("steps")
    if not isinstance(steps, list) or not steps:
        return False
    return step_is_unauthenticated_reachable(steps[0])


def _strip_leading_relations(
    record: dict[str, Any],
    *,
    relations_to_strip: set[str],
) -> tuple[dict[str, Any], int]:
    nodes = record.get("nodes")
    rels = record.get("relations")
    steps = record.get("steps")
    if (
        not isinstance(nodes, list)
        or not isinstance(rels, list)
        or not isinstance(steps, list)
    ):
        return record, 0

    strip_count = 0
    for rel in rels:
        if str(rel) in relations_to_strip:
            strip_count += 1
            continue
        break

    if strip_count <= 0:
        return record, 0

    new_nodes = [str(n) for n in nodes[strip_count:]]
    new_rels = [str(r) for r in rels[strip_count:]]
    kept_steps = [step for step in steps[strip_count:] if isinstance(step, dict)]
    for idx, step in enumerate(kept_steps, start=1):
        step["step"] = idx

    new_record: dict[str, Any] = dict(record)
    new_record["nodes"] = new_nodes
    new_record["relations"] = new_rels
    new_record["_exact_signature"] = (tuple(new_nodes), tuple(new_rels))
    new_record["length"] = sum(
        1
        for rel in new_rels
        if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
    )
    new_record["source"] = new_nodes[0] if new_nodes else ""
    new_record["target"] = new_nodes[-1] if new_nodes else ""
    new_record["steps"] = kept_steps
    new_record["status"] = _derive_display_status_from_steps(kept_steps)
    return new_record, strip_count


def in_scope_segment(steps: list[Any]) -> tuple[list[Any], bool]:
    """The steps a route is judged on, against the engagement scope.

    Returns ``(segment, prefix_only)``. A route that leaves the engagement scope
    and never comes back (its terminal is in the out-of-scope domain) is judged
    on its in-scope PREFIX: everything from the boundary on is a mapped
    continuation (``Not executed: outside the engagement scope``) that does not
    downgrade what the in-scope steps proved, so an unsupported or unrun
    cross-trust step cannot bury a proven child compromise.

    The canonical domain listing never shows such a route whole: it is split at
    the boundary (:func:`split_routes_at_engagement_scope`), the in-scope
    segment counting where it ends and the continuation reported as reach
    beyond the scope. A route that reaches a status derivation unsplit (a
    principal-scoped listing) is not UPGRADED by its prefix: its terminal is the
    out-of-scope domain and its last step never ran, so a fully proven prefix
    makes it ``partial``, never ``exploited`` (the caller,
    :func:`_derive_display_status_from_steps`, applies that cap). Release gate
    14.0.0: two routes into an out-of-scope forest root rendered "successfully
    exploited" and inflated the "validated end to end" headline.

    A route that leaves the scope and comes BACK (its terminal is an in-scope
    domain) is judged as a whole: its in-scope prefix may be proven, the rest
    could not run, so it reads ``partial`` (or ``theoretical``), never
    ``exploited``. The boundary reading is the shared SSOT
    ``engagement_scope.split_route_at_scope``, which the step labels use too.
    """
    split = split_route_at_scope(steps)
    if split.prefix_only:
        # Cut at the DOMAIN boundary: a step the asset scope kept from running
        # before it stays in the segment, which then reads partial at most.
        return list(steps[: split.domain_boundary]), True
    return list(steps or ()), False


#: Marker a rule leaves on a record whose TERMINAL it rewrote (a route cut short).
#: Every field the search stamped from the original terminal is stale until
#: :func:`restamp_rewritten_terminal` re-derives it from the new one.
TERMINAL_REWRITTEN_KEY = "_terminal_rewritten"


def mark_terminal_rewritten(record: dict[str, Any]) -> None:
    """Point a record cut short at its new terminal and flag it for re-stamping.

    ``terminal_target_label`` names the search's original terminal; classification
    and the tier stamps read it before ``target``, so a stale value makes the
    shortened route carry the class of the route it was cut from.
    """
    nodes = record.get("nodes")
    terminal = str(nodes[-1]) if isinstance(nodes, list) and nodes else str(record.get("target") or "")
    record["target"] = terminal
    if "terminal_target_label" in record:
        record["terminal_target_label"] = terminal
    record[TERMINAL_REWRITTEN_KEY] = True


def restamp_rewritten_terminal(
    record: dict[str, Any],
    label_to_node: Mapping[str, Mapping[str, Any]] | None,
) -> None:
    """Re-derive every terminal-dependent field of ``record`` from its own terminal.

    The same stamps the search applies when it emits a route
    (``attack_graph_core._build_light_display_records``: target priority, the
    path-based compromise class) and the tier stamps the listing reads, so a
    route a rule cut short is judged as what it now is. Best-effort: a failed
    stamp never loses the route.
    """
    record.pop(TERMINAL_REWRITTEN_KEY, None)
    terminal = str(record.get("terminal_target_label") or record.get("target") or "")
    node = (label_to_node or {}).get(terminal) if terminal else None
    target_node = dict(node) if isinstance(node, Mapping) else None
    try:
        attack_graph_core.stamp_record_target_priority(record, target_node)
        apply_path_based_classification(record, target_node or {})
        stamp_records_target_tier([record], label_to_node)
        stamp_records_domain_compromise_tier([record], label_to_node)
    except Exception:  # noqa: BLE001 - a stamp never loses the route
        pass


def restamp_rewritten_terminals(
    records: Iterable[dict[str, Any]],
    label_to_node: Mapping[str, Mapping[str, Any]] | None,
) -> None:
    """:func:`restamp_rewritten_terminal` for every record a rule flagged."""
    for record in records:
        if isinstance(record, dict) and record.get(TERMINAL_REWRITTEN_KEY):
            restamp_rewritten_terminal(record, label_to_node)


def _truncate_record_at(
    record: dict[str, Any],
    end: int,
    *,
    label_to_node: Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, Any] | None:
    """The record for the first ``end`` steps of ``record`` (its in-scope segment).

    Rebuilt the way the minimizers rebuild a record (nodes, relations, steps,
    signature, length, target, status), then re-classified for its own terminal.
    ``None`` when the record's arrays are not aligned, so the caller keeps the
    route unsplit rather than guessing.
    """
    nodes = record.get("nodes")
    rels = record.get("relations")
    steps = record.get("steps")
    if (
        not isinstance(nodes, list)
        or not isinstance(rels, list)
        or not isinstance(steps, list)
        or len(rels) != len(steps)
        or len(nodes) != len(rels) + 1
        or end <= 0
    ):
        return None
    new_record = copy.deepcopy(record)
    new_nodes = [str(n) for n in nodes[: end + 1]]
    new_rels = [str(r) for r in rels[:end]]
    kept_steps = [copy.deepcopy(s) for s in steps[:end] if isinstance(s, dict)]
    for idx, step in enumerate(kept_steps, start=1):
        step["step"] = idx
    new_record["nodes"] = new_nodes
    new_record["relations"] = new_rels
    new_record["_exact_signature"] = (tuple(new_nodes), tuple(new_rels))
    new_record["length"] = sum(
        1 for rel in new_rels if rel.strip().lower() not in _CONTEXT_RELATIONS_LOWER
    )
    new_record.pop("terminal_target_label", None)
    new_record["steps"] = kept_steps
    new_record["status"] = _derive_display_status_from_steps(kept_steps)
    mark_terminal_rewritten(new_record)
    restamp_rewritten_terminal(new_record, label_to_node)
    return new_record


def split_routes_at_engagement_scope(
    records: list[dict[str, Any]],
    *,
    label_to_node: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Split every route that leaves the engagement scope at the boundary.

    A route that compromises an in-scope domain and then continues into a domain
    outside the scope (``split_route_at_scope(...).prefix_only``) is two facts:

    * its IN-SCOPE SEGMENT is a route to the in-scope domain's compromise. It
      replaces the original route in the listing, so it counts where it ends,
      proven (``exploited``) when every step of it ran. When the listing already
      holds the identical route (the engine keeps the route that stops at the
      child: a trust-crossing super-path never dominates it), the segment merges
      into it and is never counted twice;
    * its CONTINUATION is reach beyond the scope. It never enters the in-scope
      domain's figures or denominators; it is stamped on the segment's ``meta``
      (``engagement_scope.META_BEYOND_SCOPE_KEY``) and aggregated into the "Reach
      beyond your scope" block (``aggregate_beyond_scope_reach``), mapped and
      never executed.

    A route that crosses the scope and comes back, or that leaves it at its very
    first step (no in-scope segment), is left as it is: the status derivation
    reads it whole. Founder decision 2026-11-10, release gate 14.0.0.
    Idempotent: a split listing carries no route that leaves the scope.
    """
    if not records:
        return records
    out: list[dict[str, Any]] = []
    index_by_signature: dict[tuple[tuple[str, ...], tuple[str, ...]], int] = {}
    pending: list[tuple[dict[str, Any], dict[str, Any]]] = []

    for record in records:
        if not isinstance(record, dict):
            continue
        steps = record.get("steps")
        # The shared decision (``engagement_scope.route_scope_cut``): split only a
        # route that leaves the scope's DOMAINS and never returns, at the step
        # where it leaves them, and only when its in-scope segment holds a real
        # step. An excluded host or account earlier on the route stays in the
        # in-scope segment as a step that was not executed. The platform's scan
        # comparison asks the same function.
        scope_cut = (
            route_scope_cut(steps, context_relations=_CONTEXT_RELATIONS_LOWER)
            if isinstance(steps, list)
            else None
        )
        if scope_cut is None:
            signature = _record_exact_signature(record)
            if signature is not None and signature not in index_by_signature:
                index_by_signature[signature] = len(out)
            out.append(record)
            continue
        segment = _truncate_record_at(record, scope_cut.cut, label_to_node=label_to_node)
        if segment is None:
            out.append(record)
            continue
        continuation = beyond_scope_continuation(
            from_domain=scope_cut.from_domain,
            to_domain=scope_cut.to_domain,
            technique=scope_cut.technique,
            from_compromised=str(segment.get("status") or "").strip().lower()
            in _PROVEN_STATUSES,
        )
        pending.append((segment, continuation))

    for segment, continuation in pending:
        signature = _record_exact_signature(segment)
        target_index = index_by_signature.get(signature) if signature is not None else None
        if target_index is None:
            meta = segment.get("meta") if isinstance(segment.get("meta"), dict) else {}
            meta = dict(meta)
            meta[META_BEYOND_SCOPE_KEY] = merge_beyond_scope_entries([continuation])
            segment["meta"] = meta
            if signature is not None:
                index_by_signature[signature] = len(out)
            out.append(segment)
            continue
        kept = out[target_index]
        meta = kept.get("meta") if isinstance(kept.get("meta"), dict) else {}
        meta = dict(meta)
        meta[META_BEYOND_SCOPE_KEY] = merge_beyond_scope_entries(
            meta.get(META_BEYOND_SCOPE_KEY) or (), [continuation]
        )
        kept = dict(kept)
        kept["meta"] = meta
        out[target_index] = kept
    return out


def _derive_display_status_from_steps(steps: list[dict[str, Any]]) -> str:
    # Engagement scope: a route is judged on its in-scope segment only. The
    # out-of-scope continuation is mapped and never downgrades what the in-scope
    # steps proved, but its last step never ran, so the route can at most be
    # ``partial`` (capped below). A route that leaves the scope at its very
    # first step proves nothing and stays mapped.
    steps, crossed_scope = in_scope_segment(steps)
    if crossed_scope and not any(
        isinstance(step, dict)
        and str(step.get("action") or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
        for step in steps
    ):
        return "theoretical"
    # A pure coverage-declaration marker (the fallback floor's synthetic
    # ``reached_not_materialized`` step) is NOT a real attack step — it declares a
    # reachable target whose route was not materialised in the sample. Branch on it
    # FIRST so it never counts as ``attempted`` (which would inflate the attempted
    # totals in the report / CTEM / KPIs); it rolls up into the sampled-coverage
    # block instead.
    if is_coverage_marker_path(steps):
        return COVERAGE_SAMPLE_STATUS
    statuses: list[str] = []
    # Collect the non-context actions in the SAME pass that reads the statuses so
    # each step's ``action`` is normalized once, not twice (this function is a
    # per-path hot spot at domain scale — ~30k calls on Forest/L15k domain/all).
    # The support-registry fallbacks below exist for a step that was NOT run (its
    # persisted status still carries the pre-flip default, e.g. CrackNTLMv1). A
    # step whose OWN status is ``success`` was executed and PROVEN, so its
    # relation's registry verdict must not speak for it: letting it do so made a
    # chain of proven evidence steps plus one theoretical tail render as
    # ``unsupported``, burying a validated finding (seen on Cicada, where the
    # proven ``PasswordInShare`` credential chain is registry-``unsupported``).
    # So the registry is consulted only over the UNPROVEN actions.
    unproven_actions: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        action = str(step.get("action") or "").strip().lower()
        if action in _CONTEXT_RELATIONS_LOWER:
            continue
        value = step.get("status")
        status_token = (
            value.strip().lower() if isinstance(value, str) and value else ""
        )
        if status_token:
            statuses.append(status_token)
        if status_token != "success":
            unproven_actions.append(action)

    if statuses and all(status == "success" for status in statuses):
        # A route cut at the engagement-scope boundary proved its in-scope
        # segment only; the step into the out-of-scope domain never ran, so it
        # was not walked end to end and never counts as fully executed.
        return "partial" if crossed_scope else "exploited"

    # Use support registry (not a hardcoded list) for policy-blocked relations.
    from adscan_internal.services.attack_step_support_registry import (
        classify_relation_support,
    )

    # Classify each DISTINCT unproven action's support kind exactly once. The
    # three fallback passes below each scan ``unproven_actions``; on a path with
    # repeated relations the naive form re-classified the same action up to three
    # times. ``classify_relation_support`` is a pure function of its string arg, so
    # sharing the per-action ``.kind`` is byte-identical and collapses the calls to
    # O(distinct actions).
    support_kind_by_action = {
        action: classify_relation_support(action).kind
        for action in set(unproven_actions)
    }

    # PARTIAL — a chain with >=1 VALIDATED (success) step that did NOT execute
    # end-to-end. The proven segment must never be flattened into
    # ``theoretical``/``attempted``: that hides ADscan's "validated, not
    # estimated" evidence, and in domain scope it is how a real, partially-proven
    # finding silently disappears (e.g. a theoretical entry prefix + a proven
    # AllowedToDelegate suffix). Guarded so a doctrine-critical status keeps
    # precedence and is NEVER masked — a safety abstention (``blocked``), an
    # observed-config close (``closed_by_configuration``), or an
    # availability/support verdict (``unavailable``/``unsupported``, literal OR
    # the support-registry fallback) all outrank the partial signal.
    _doctrine_critical = {
        "blocked",
        "unavailable",
        "unsupported",
        "closed_by_configuration",
        "not_vulnerable",
    }
    has_doctrine_status = any(s in _doctrine_critical for s in statuses) or any(
        support_kind_by_action[action] in {"policy_blocked", "unsupported"}
        for action in unproven_actions
    )
    if any(status == "success" for status in statuses) and not has_doctrine_status:
        return "partial"

    # BLOCKED outranks every other non-proven token, because it is the only one
    # that describes what ADSCAN DECIDED. ``exploited`` is what was achieved,
    # ``attempted`` what could not be completed, ``theoretical`` what was never
    # touched: all three describe the environment or our observation of it. A
    # blocked step is the chain's binding constraint, so a route carrying one is
    # only as walkable as that link, and labelling it ``attempted`` or
    # ``theoretical`` asserts "we did not test this" when ADscan tested up to the
    # wall and chose not to cross. This is the same precedence the ``partial``
    # guard above already applies (a safety abstention must never be masked),
    # extended over the remaining non-proven tokens for consistency. The TOKEN
    # does not encode WHERE in the chain the block sits; the client-facing prose
    # does, because a terminal block ("reached the door, declined the last act")
    # and a mid-chain block ("everything past it is unproven, we never got
    # there") are different stories and only one of them may claim the route was
    # walked to its end.
    if any(status == "blocked" for status in statuses):
        return "blocked"
    if any(
        support_kind_by_action[action] == "policy_blocked"
        for action in unproven_actions
    ):
        return "blocked"
    if any(status in {"attempted", "failed", "error"} for status in statuses):
        return "attempted"
    if any(status == "unavailable" for status in statuses):
        return "unavailable"
    if any(status == "unsupported" for status in statuses):
        return "unsupported"
    if any(
        # Live support classification is the single source of truth — surface an
        # ``unsupported`` relation even when the persisted step status still
        # carries the pre-flip default (see CrackNTLMv1).
        support_kind_by_action[action] == "unsupported"
        for action in unproven_actions
    ):
        return "unsupported"
    # An avenue ADscan observed to be CLOSED with certainty by the environment's
    # configuration/topology (LDAP signing+CBT, no ADCS, single-DC self-relay
    # reflection). A POSITIVE Exposure-Validation fact ("attack surface reduced"),
    # never a risk/held status — and critically NOT executable, so it must not
    # fall through to ``theoretical`` (which the offer/readiness gate treats as
    # runnable, mis-offering a closed self-relay as a "Ready" step). Placed last,
    # after the attempted/blocked/unsupported/policy checks, so a genuine
    # not-run/blocked/unsupported signal keeps precedence. Mirrors the sibling
    # rollup in ``attack_graph_core._path_from_steps``.
    if any(status == "closed_by_configuration" for status in statuses):
        return "closed_by_configuration"
    # A finding ADscan actively proved absent (ESC15 confirm-mode observed a
    # patched CA). The weakness does not exist, so the path is a DISMISSED
    # finding — excluded from exposure, and never a theoretical "pending
    # validation" edge. Placed last, after every not-run/blocked/config signal,
    # so a genuine attempted/blocked/unsupported status keeps precedence.
    if any(status == "not_vulnerable" for status in statuses):
        return "not_vulnerable"
    return "theoretical"


def _strip_leading_steps(
    record: dict[str, Any],
    *,
    count: int,
) -> dict[str, Any] | None:
    nodes = record.get("nodes")
    rels = record.get("relations")
    steps = record.get("steps")
    if (
        not isinstance(nodes, list)
        or not isinstance(rels, list)
        or not isinstance(steps, list)
    ):
        return None
    if count <= 0 or count > len(rels):
        return None

    new_nodes = [str(n) for n in nodes[count:]]
    new_rels = [str(r) for r in rels[count:]]
    kept_steps = [step for step in steps[count:] if isinstance(step, dict)]
    for idx, step in enumerate(kept_steps, start=1):
        step["step"] = idx

    new_record: dict[str, Any] = dict(record)
    new_record["nodes"] = new_nodes
    new_record["relations"] = new_rels
    new_record["_exact_signature"] = (tuple(new_nodes), tuple(new_rels))
    new_record["length"] = sum(
        1
        for rel in new_rels
        if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
    )
    new_record["source"] = new_nodes[0] if new_nodes else ""
    new_record["target"] = new_nodes[-1] if new_nodes else ""
    new_record["steps"] = kept_steps
    new_record["status"] = _derive_display_status_from_steps(kept_steps)
    if not new_rels or len(new_nodes) < 2:
        return None
    return new_record


def collapse_memberof_prefixes(
    records: list[dict[str, Any]],
    domain: str,
    snapshot: dict[str, Any] | None,
    *,
    principal_labels: Iterable[str] | None = None,
    sample_limit: int = 3,
) -> list[dict[str, Any]]:
    if not records:
        return []

    counts, samples = build_group_membership_index(
        snapshot, domain, principal_labels=principal_labels, sample_limit=sample_limit
    )
    grouped: dict[tuple[tuple[str, ...], tuple[str, ...]], dict[str, Any]] = {}
    group_label_cache: dict[str, str] = {}

    for record in records:
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list):
            continue
        collapse_leading_memberof = False
        sample_users: list[str] = []
        strip_count = 0
        # Evidence-preservation: never collapse away a proven no-credential entry
        # (the synthetic ``Unauthenticated`` step 0). Gated on the flag, so every
        # other record is byte-identical.
        if (
            rels
            and rels[0] == "MemberOf"
            and len(nodes) > 1
            and counts
            and not _record_leading_step_is_unauthenticated(record)
        ):
            raw_group_label = str(nodes[1])
            group_label = group_label_cache.get(raw_group_label)
            if group_label is None:
                group_label = _canonical_membership_label(domain, raw_group_label)
                group_label_cache[raw_group_label] = group_label
            if counts.get(group_label, 0) > 1:
                collapse_leading_memberof = True
                for relation in rels:
                    if relation == "MemberOf":
                        strip_count += 1
                        continue
                    break
                if sample_limit > 0:
                    sample_users = samples.get(group_label, [])

        if collapse_leading_memberof:
            key = (tuple(nodes[strip_count:]), tuple(rels[strip_count:]))
            existing = grouped.get(key)
            if existing and isinstance(existing, dict):
                if sample_users:
                    applies = existing.get("applies_to_users")
                    if isinstance(applies, list):
                        merged = list(dict.fromkeys(applies + sample_users))
                        existing["applies_to_users"] = merged[:sample_limit]
                    else:
                        existing["applies_to_users"] = sample_users[:sample_limit]
                continue

            collapsed_record, _ = _strip_leading_relations(
                record, relations_to_strip={"MemberOf"}
            )
            if sample_users:
                collapsed_record = dict(collapsed_record)
                collapsed_record["applies_to_users"] = sample_users[:sample_limit]
            grouped[key] = collapsed_record
            continue

        key = _record_exact_signature(record)
        if key is None:
            continue
        if key not in grouped:
            grouped[key] = record

    return list(grouped.values())


def suppress_wellknown_start_duplicates_of_unauthenticated_entry(
    records: list[dict[str, Any]],
    graph: dict[str, Any],
    *,
    ignore_trailing_context: bool = False,
) -> list[dict[str, Any]]:
    """Drop a record that duplicates a proven no-credential path under a
    well-known-group start.

    Invariant (see ``attack_graph_core.py`` start-node carve): a broad
    well-known group (Everyone / Users / Guests / Authenticated Users /
    Anonymous) is NEVER an attack-path START node. When a credential-less
    foothold is proven, the ONLY start for that chain is the synthetic
    ``Unauthenticated (...)`` entry record. The DFS start-selection enforces
    this correctly, but ``collapse_memberof_prefixes`` can manufacture a
    violation AFTER the DFS: an enabled principal that happens to be a member
    of a broad well-known group (e.g. a guest credential-less read stamps
    ``Everyone`` on the reader's token) collapses its
    ``<member> -MemberOf-> <group> -> ...`` prefix into a record rooted at the
    group itself — reproducing, under the well-known group's label, the exact
    downstream chain the synthetic entry record already proves.

    This pass removes that manufactured duplicate: a record is dropped ONLY
    when its downstream chain (every relation plus every node after the
    source) is an EXACT match of a synthetic-entry record's downstream chain
    AND its own source node is a structural well-known / built-in principal.
    That double condition guarantees the dropped record differs from the
    surviving synthetic path ONLY in its start node — a shorter well-known
    sub-path, or a well-known-rooted finding with no synthetic twin, is left
    untouched.

    Strictly gated to a no-op when ``records`` carries no synthetic entry
    record at all (the overwhelming majority of graphs, which never prove a
    credential-less foothold), so this pass never changes output there.

    Identification of "is this record the synthetic entry" is by the SOURCE
    NODE'S LABEL (:func:`is_unauthenticated_entry_label`), never by whether the
    leading step carries ``unauthenticated_reachable`` — that attribute lives
    on the underlying proven-read EDGE and is copied onto every record whose
    leading hop reuses that edge, including a well-known-group-rooted twin. A
    label-based check is required to tell the true synthetic entry apart from
    the duplicate this pass exists to remove.

    The pipelines apply it twice. Early, before minimisation, so a manufactured
    duplicate never takes part in a containment decision. And last, on the
    KEPT listing, with ``ignore_trailing_context=True``: minimisation and the
    trailing-membership trim rewrite records after the early pass, so a
    duplicate can only become identical to its synthetic twin later
    (``Authenticated Users -ASREPRoasting-> USER -MemberOf-> Everyone`` and
    ``Unauthenticated -ASREPRoasting-> USER -MemberOf-> Users`` both end as
    ``... -ASREPRoasting-> USER``). The last pass reads only records that are
    kept, so its twin is kept by construction; ignoring trailing context hops
    (``MemberOf`` and the other structural relations) compares the two by what
    they do, as the listing shows them.
    """
    if not records:
        return records

    def _is_synthetic_entry_record(record: dict[str, Any]) -> bool:
        nodes = record.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            return False
        return is_unauthenticated_entry_label(nodes[0])

    def _twin_key(
        rels: list[Any], nodes: list[Any]
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        rel_list = list(rels)
        node_list = list(nodes[1:])
        if ignore_trailing_context:
            while (
                rel_list
                and str(rel_list[-1] or "").strip().lower() in _CONTEXT_RELATIONS_LOWER
            ):
                rel_list.pop()
                node_list.pop()
        return _string_tuple(rel_list), _string_tuple(node_list)

    synthetic_twin_keys: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    for record in records:
        if not _is_synthetic_entry_record(record):
            continue
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list) or len(nodes) < 2:
            continue
        synthetic_twin_keys.add(_twin_key(rels, nodes))

    if not synthetic_twin_keys:
        # No proven credential-less foothold in this record set: strict no-op,
        # byte-identical to a run with this pass removed.
        return records

    wellknown_source_cache: dict[str, bool] = {}

    def _source_is_wellknown(label: str) -> bool:
        cached = wellknown_source_cache.get(label)
        if cached is not None:
            return cached
        result = False
        node_id = _find_node_id_by_label(graph, label)
        if node_id is not None:
            node = (graph.get("nodes") or {}).get(node_id)
            if isinstance(node, dict):
                sid = str(node.get("objectId") or "")
                name = str(node.get("label") or label)
                result = is_structural_well_known_principal(sid, name)
        wellknown_source_cache[label] = result
        return result

    filtered: list[dict[str, Any]] = []
    for record in records:
        if _is_synthetic_entry_record(record):
            # Never touch a synthetic-entry record: it is the surviving
            # representative of the chain, notes and all.
            filtered.append(record)
            continue
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list) or len(nodes) < 2:
            filtered.append(record)
            continue
        key = _twin_key(rels, nodes)
        if key[0] and key in synthetic_twin_keys and _source_is_wellknown(str(nodes[0])):
            continue
        filtered.append(record)

    return filtered


#: Bounded evidence sample of interchangeable pivot accounts shown on a collapsed
#: sibling-pivot row ("…and N more accounts"). The full count is always carried in
#: ``via_accounts_count`` so nothing is under-reported; only the *sample* is capped.
_SIBLING_PIVOT_SAMPLE_MAX: int = 6

#: Minimum sibling-set size to collapse. A floor of 2 collapses ANY set of paths
#: that differ only in the interchangeable pivot (the product intent: one finding
#: listing the accounts, never N rows for one decision). Env-overridable for the
#: rare engagement that wants a higher threshold.
_SIBLING_PIVOT_COLLAPSE_FLOOR: int = 2


def _read_sibling_pivot_collapse_floor() -> int:
    """Return the effective sibling-pivot collapse floor (env-overridable, >= 2)."""
    raw = str(os.getenv("ADSCAN_PIVOT_COLLAPSE_FLOOR", "")).strip()
    if raw:
        try:
            return max(2, int(raw))
        except (TypeError, ValueError):
            pass
    return max(2, _SIBLING_PIVOT_COLLAPSE_FLOOR)


def _sibling_pivot_status_strength(status: Any) -> int:
    """Rank a display status by evidentiary strength for sibling-pivot collapse.

    Strongest first so the collapsed row inherits the BEST sibling's status and
    steps — a cracked/exploited roast must NEVER be flattened into ``theoretical``
    just because its 49 siblings are theoretical (the 2026-07-22 rollup under-count
    bug family). ``_PROVEN_STATUSES`` is the SSOT for "proven"; ``partial`` (a
    chain with a validated segment) outranks ``attempted`` which outranks
    ``theoretical``. Doctrine-critical abstentions (``blocked`` safety,
    ``closed_by_configuration`` positive hardening, ``unavailable``/``unsupported``
    data-gap) rank at the floor: they must never be *promoted* over a real proven
    sibling, and a collapse never manufactures one.
    """
    token = str(status or "").strip().lower()
    if token in _PROVEN_STATUSES:
        return 4
    if token == "partial":
        return 3
    if token in {"attempted", "failed", "error"}:
        return 2
    if token == "theoretical":
        return 1
    return 0


#: The step-details / notes key the generation-time collapse stamps on the
#: representative pivot's incoming step (see attack_graph_core). Kept in sync
#: with ``attack_graph_core._GENTIME_COLLAPSE_MEMBERS_KEY``.
_GENTIME_COLLAPSE_MEMBERS_KEY = "gentime_collapsed_pivot_members"


def _strip_gentime_collapse_markers(record: dict[str, Any]) -> None:
    """Remove the private gen-time collapse marker from a record's steps (in place).

    The marker only existed to carry the suppressed sibling ids across the DFS →
    minimisation boundary; the FINAL records must be byte-identical to a run with
    the collapse OFF, so it is stripped once the re-expansion has consumed it.
    """
    steps = record.get("steps")
    if not isinstance(steps, list):
        return
    for step in steps:
        if not isinstance(step, dict):
            continue
        details = step.get("details")
        if isinstance(details, dict) and _GENTIME_COLLAPSE_MEMBERS_KEY in details:
            details.pop(_GENTIME_COLLAPSE_MEMBERS_KEY, None)


def _find_gentime_pivot_step(
    record: dict[str, Any],
) -> tuple[int, list[str]] | None:
    """Return ``(step_index, member_ids)`` for a gen-time-collapsed pivot, else None.

    The step that PRODUCED the representative pivot carries the suppressed
    siblings' node ids in ``details[_GENTIME_COLLAPSE_MEMBERS_KEY]``. The pivot
    NODE sits at ``step_index + 1`` in ``record['nodes']`` (steps are 0-based over
    the node sequence: step ``i`` goes node ``i`` -> node ``i+1``).
    """
    steps = record.get("steps")
    if not isinstance(steps, list):
        return None
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        details = step.get("details")
        if not isinstance(details, dict):
            continue
        members = details.get(_GENTIME_COLLAPSE_MEMBERS_KEY)
        if isinstance(members, list) and len(members) > 1:
            return i, [str(m) for m in members]
    return None


def reexpand_gentime_collapsed_pivots(
    records: list[dict[str, Any]],
    *,
    node_id_to_label: dict[str, str],
) -> list[dict[str, Any]]:
    """Rebuild the sibling rows a gen-time pivot suppression collapsed away.

    The generation-time collapse (attack_graph_core) walked ONLY the
    representative pivot of each interchangeable set, stamping the representative's
    incoming step with the suppressed sibling node ids. Here — AFTER the DFS and
    the O(N^2) minimisation have run on the small collapsed set — the sibling rows
    are reconstructed (shallow: one row per suppressed sibling per representative
    record) so the untouched, PROVEN :func:`collapse_sibling_pivot_paths`
    downstream produces the byte-identical ``via_accounts`` metadata it always
    has. The siblings are structurally interchangeable (same incoming relation,
    kind, and outgoing signature — enforced at suppression time), so a sibling row
    is the representative row with the pivot node label swapped in the ``nodes``
    sequence and the two adjacent steps' ``from``/``to`` endpoints.

    This is O(distinct-records x pivots), NOT O(pivots x subtree): the K x subtree
    blow-up the DFS avoided is never re-materialised — only the shallow per-record
    sibling set is, transiently, for the collapse to re-merge.

    A record with no gen-time marker passes through unchanged and in order.
    """
    if not records:
        return records
    result: list[dict[str, Any]] = []
    for record in records:
        found = _find_gentime_pivot_step(record)
        if found is None:
            result.append(record)
            continue
        step_index, member_ids = found
        nodes = record.get("nodes")
        if not isinstance(nodes, list) or step_index + 1 >= len(nodes):
            # Marker present but the shape is unexpected — keep the record as-is
            # (stripped) rather than dropping coverage.
            _strip_gentime_collapse_markers(record)
            result.append(record)
            continue
        pivot_node_index = step_index + 1
        rep_pivot_label = str(nodes[pivot_node_index])
        # Representative row first (matches the DFS emit order: representative id
        # sorts lowest, and ``collapse_sibling_pivot_paths`` orders by status then
        # record index — so the representative-first order is preserved).
        is_terminal_pivot = pivot_node_index == len(nodes) - 1
        # A self-loop step re-arrives at the pivot (``COMP -> DumpLSA -> COMP``),
        # so the pivot can span a run of adjacent indices: swap all of it.
        run_end = pivot_node_index
        while run_end + 1 < len(nodes) and str(nodes[run_end + 1]) == rep_pivot_label:
            run_end += 1
        for member_id in member_ids:
            member_label = node_id_to_label.get(member_id, member_id)
            sibling = copy.deepcopy(record)
            sib_nodes = list(sibling.get("nodes") or [])
            for position in range(pivot_node_index, run_end + 1):
                sib_nodes[position] = member_label
            sibling["nodes"] = sib_nodes
            # When the interchangeable pivot IS the terminal node, every label
            # that identifies the terminal must swap with it (a terminal dead-end
            # leaf: e.g. ``AO --GenericAll--> HealthMailbox`` where each leaf is
            # its own finding target). ``source`` never swaps — the pivot is never
            # node 0.
            if is_terminal_pivot:
                for term_key in ("target", "terminal_target_label"):
                    if str(sibling.get(term_key) or "") == rep_pivot_label:
                        sibling[term_key] = member_label
            # Swap the pivot label in the steps touching the pivot (the incoming
            # step, any self-loop steps of the run, and the outgoing step) so the
            # per-step details stay consistent with the swapped node sequence.
            sib_steps = sibling.get("steps")
            if isinstance(sib_steps, list):
                for si in range(step_index, run_end + 1):
                    if 0 <= si < len(sib_steps) and isinstance(sib_steps[si], dict):
                        details = sib_steps[si].get("details")
                        if isinstance(details, dict):
                            if str(details.get("from") or "") == rep_pivot_label:
                                details["from"] = member_label
                            if str(details.get("to") or "") == rep_pivot_label:
                                details["to"] = member_label
                        # Keep the private decorate ids consistent for the swapped
                        # endpoint so a later decorate re-walk resolves the sibling.
                        if si == step_index and "_decorate_to_id" in sib_steps[si]:
                            sib_steps[si]["_decorate_to_id"] = member_id
                        if si > step_index and "_decorate_from_id" in sib_steps[si]:
                            sib_steps[si]["_decorate_from_id"] = member_id
                        if (
                            step_index < si < run_end
                            and "_decorate_to_id" in sib_steps[si]
                        ):
                            sib_steps[si]["_decorate_to_id"] = member_id
            # Rebuild the exact signature from the SWAPPED nodes so containment /
            # dedup treat the sibling as its own path (the pivot node differs).
            # Set it explicitly (rather than popping to force a lazy rebuild) so a
            # downstream consumer that reads it — e.g. the sibling-path stash in
            # collapse_sibling_pivot_paths — sees the correct value, not None.
            sib_rels = sibling.get("relations")
            if isinstance(sib_nodes, list) and isinstance(sib_rels, list):
                sibling["_exact_signature"] = (
                    tuple(str(n) for n in sib_nodes),
                    tuple(str(r) for r in sib_rels),
                )
            else:
                sibling.pop("_exact_signature", None)
            _strip_gentime_collapse_markers(sibling)
            result.append(sibling)
    return result


def _gentime_collapse_enabled() -> bool:
    """Whether the generation-time interchangeable-pivot collapse is active."""
    return str(
        os.getenv("ADSCAN_ATTACK_PATH_GENTIME_COLLAPSE", "0")
    ).strip().lower() in {"1", "true", "yes", "on"}


def _build_node_id_to_label(graph: dict[str, Any] | None) -> dict[str, str]:
    """Return ``{node_id: label}`` for the re-expansion pivot label lookup."""
    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    if not isinstance(nodes, dict):
        return {}
    out: dict[str, str] = {}
    for nid, node in nodes.items():
        if isinstance(node, dict):
            out[str(nid)] = str(node.get("label") or nid)
    return out


def maybe_reexpand_gentime_collapsed_pivots(
    records: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Re-expand gen-time-collapsed pivots (no-op when the collapse is disabled).

    Called right before ``collapse_sibling_pivot_paths`` in every pipeline so the
    proven post-materialization merge produces byte-identical ``via_accounts``
    metadata regardless of whether the interchangeable-pivot collapse happened at
    generation time or not.
    """
    if not _gentime_collapse_enabled():
        return records
    node_id_to_label = _build_node_id_to_label(graph)
    return reexpand_gentime_collapsed_pivots(records, node_id_to_label=node_id_to_label)


def _interior_pivot_runs(node_str: list[str]) -> list[tuple[int, int]]:
    """``(start index, run length)`` of every interior pivot candidate of a path.

    A candidate is a maximal run of identical adjacent labels lying strictly
    between the source and the terminal: length 1 for an ordinary node, more
    when a self-loop step re-arrives at the same node. Only the run START is a
    candidate, so a self-loop pivot is wildcarded once, as a whole.
    """
    runs: list[tuple[int, int]] = []
    last = len(node_str) - 1
    idx = 1
    while idx < last:
        end = idx
        while end + 1 < last and node_str[end + 1] == node_str[idx]:
            end += 1
        runs.append((idx, end - idx + 1))
        idx = end + 1
    return runs


def collapse_sibling_pivot_paths(
    records: list[dict[str, Any]],
    *,
    sample_limit: int = _SIBLING_PIVOT_SAMPLE_MAX,
    floor: int | None = None,
    graph: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Collapse sibling paths that differ ONLY in one interchangeable pivot node.

    A **display-layer** view (mirrors :func:`collapse_memberof_prefixes`): it never
    deletes an edge from the graph, only merges near-identical rows so the report,
    CLI and web show one finding instead of a wall of N. The canonical case is a
    Kerberoast fan-out ``SRC → MemberOf → GROUP → Kerberoasting → {acct1..acctN} →
    … → DCSync → DOMAIN`` where the 50 rows differ only in which service account is
    roasted — one decision, one remediation ("rotate these N accounts").

    Collapse key (the five invariants that keep it correct):

    * **Full technique signature** — the entire ``relations`` tuple is in the key,
      so Kerberoast / ADCS ESC1 / shadow-creds paths (different techniques) never
      merge even when their endpoints match.
    * **Same source and same terminal** — ``nodes[0]`` and ``nodes[-1]`` are pinned
      in the key; two paths to different Tier-0 targets, or via different terminal
      relations, are distinct reach findings and stay separate.
    * **Exactly one interior pivot differs** — an INTERIOR pivot (never the source
      or terminal) is wildcarded; siblings are byte-identical everywhere else, so
      the two pivots are structurally interchangeable (same incoming and outgoing
      edge). The pivot is ONE node, or one CONTIGUOUS RUN of the same node: a
      local-admin arrival followed by its own self-loop (``AdminTo -> COMP ->
      DumpLSA -> COMP``) puts the pivot at two adjacent indices, and wildcarding
      that run as one pivot is what lets such a fan-out collapse. Sets differing
      at any other index are NOT collapsed.
    * **Status heterogeneity → surface the BEST** — the representative is the
      strongest-status sibling (:func:`_sibling_pivot_status_strength`, backed by
      the ``_PROVEN_STATUSES`` SSOT), so a proven roast is never flattened. A
      ``via_accounts_proven_count`` records how many pivots are proven.
    * **Never-drop / recoverable** — the collapsed row carries every pivot's count
      (``via_accounts_count``) plus a bounded sample (``via_accounts``); the
      underlying per-account records remain in the graph/materialized artifacts.

    Args:
        records: Display records (each with ``nodes``/``relations``/``steps``).
        sample_limit: Max pivot labels to list in ``via_accounts`` (proven first).
        floor: Minimum sibling-set size to collapse; ``None`` consults
            ``ADSCAN_PIVOT_COLLAPSE_FLOOR`` (default 2).
        graph: The runtime graph, so the member model reads each pivot's
            directory object class from its node (``None`` reads it from the
            routes' stamped step details only).

    Returns:
        A new list with each qualifying sibling set replaced by one collapsed
        representative; non-sibling records pass through unchanged and in order.
    """
    if len(records) <= 1:
        return records
    effective_floor = (
        _read_sibling_pivot_collapse_floor() if floor is None else max(2, int(floor))
    )
    # The label index is built on the first fold that needs it, never for a
    # listing with nothing to collapse.
    _label_index: dict[str, Any] = {}

    def node_kind(label: str) -> str:
        if not isinstance(graph, Mapping) or not isinstance(graph.get("nodes"), dict):
            return ""
        if not _label_index:
            for nid, n in graph["nodes"].items():
                if isinstance(n, dict):
                    _label_index.setdefault(str(n.get("label") or nid), n)
        resolver = attack_graph_core.node_kind_resolver(_label_index)
        return resolver(label) if resolver is not None else ""

    # (interior_index, run_length, relations, prefix, suffix) -> [record index].
    # Two records in the same bucket share source, terminal, technique signature
    # and every node outside the wildcarded pivot run — i.e. they differ ONLY at
    # that pivot. ``run_length`` is 1 for an ordinary pivot; it is >1 only when
    # the pivot node repeats at adjacent indices (a self-loop re-arrival), and it
    # is part of the key so a run never merges with a single-node pivot.
    #
    # The comparison runs on the PRIVILEGE CHAIN (``privilege_chain``): each run of
    # nested ``MemberOf`` hops is reduced to the group holding the right the next
    # step uses, so ``robb -> MemberOf Administrators -> DCSync`` and ``eddard ->
    # MemberOf Domain Admins -> MemberOf Administrators -> DCSync`` differ only in
    # the account and fold here, with every member kept. The reduction reads the
    # membership edges the route carries; the representative keeps its real chain.
    index_groups: dict[
        tuple[int, int, tuple[str, ...], tuple[str, ...], tuple[str, ...]], list[int]
    ] = {}
    node_seqs: list[list[str] | None] = []
    index_maps: list[list[int] | None] = []
    for i, record in enumerate(records):
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list) or len(nodes) < 3:
            node_seqs.append(None)
            index_maps.append(None)
            continue
        chain_nodes, chain_rels, chain_map = privilege_chain(nodes, rels)
        if len(chain_nodes) < 3:
            node_seqs.append(None)
            index_maps.append(None)
            continue
        node_str = list(chain_nodes)
        rel_sig = chain_rels
        node_seqs.append(node_str)
        index_maps.append(chain_map)
        for idx, run_length in _interior_pivot_runs(node_str):
            key = (
                idx,
                run_length,
                rel_sig,
                tuple(node_str[:idx]),
                tuple(node_str[idx + run_length :]),
            )
            index_groups.setdefault(key, []).append(i)

    qualifying = [
        (key, members)
        for key, members in index_groups.items()
        if len(members) >= effective_floor
    ]
    if not qualifying:
        return records
    # Deterministic, non-overlapping assignment: largest sets first, then by first
    # member. A record consumed by one collapse can never join another (a record
    # cannot be two pivots at once).
    qualifying.sort(key=lambda km: (-len(km[1]), km[1][0]))

    consumed: set[int] = set()
    collapsed_by_rep: dict[int, dict[str, Any]] = {}
    for (idx, run_length, _rel_sig, _prefix, _suffix), members in qualifying:
        live = [m for m in members if m not in consumed]
        if len(live) < effective_floor:
            continue

        # Distinct pivot labels with their status strength (proven pivots first).
        pivots: list[tuple[str, int, int]] = []
        seen_pivot: set[str] = set()
        for m in live:
            seq = node_seqs[m]
            if seq is None:
                continue
            pivot_label = seq[idx]
            if pivot_label in seen_pivot:
                continue
            seen_pivot.add(pivot_label)
            pivots.append(
                (
                    pivot_label,
                    _sibling_pivot_status_strength(records[m].get("status")),
                    m,
                )
            )
        if len(pivots) < 2:
            # All live members share the pivot label (exact duplicates handled
            # elsewhere) — nothing interchangeable to collapse.
            continue

        # Representative = strongest-status live sibling, then the shortest real
        # chain (a member reaching the right directly over one through a nested
        # group, the same tie-break the equivalent-fix fold applies), then the
        # earliest record. Siblings without a nested run all share one length,
        # so for them this is the historical (strength, earliest) choice.
        rep_idx = max(
            live,
            key=lambda m: (
                _sibling_pivot_status_strength(records[m].get("status")),
                -len(records[m].get("relations") or []),
                -m,
            ),
        )
        ordered = sorted(pivots, key=lambda p: (-p[1], p[2]))
        via_labels = [p[0] for p in ordered]
        proven_count = sum(1 for p in ordered if p[1] >= 4)

        rep = dict(records[rep_idx])
        sampled_labels = via_labels[:sample_limit] if sample_limit > 0 else []
        rep["via_accounts"] = list(sampled_labels)
        rep["via_accounts_count"] = len(via_labels)
        rep["via_accounts_proven_count"] = proven_count
        # The shared member model and route counts every collapse rule stamps, so
        # a later fold and every client surface read one shape.
        member_records = [records[m] for m in live]
        stamp_collapsed_route_fields(
            rep, member_records, representative=records[rep_idx], node_kind=node_kind
        )
        meta = rep.get("meta")
        if not isinstance(meta, dict):
            meta = {}
        else:
            meta = dict(meta)
        # The pivot index is stored in the REPRESENTATIVE's own chain, which the
        # execution re-target reads; the comparison ran on the reduced chain.
        rep_map = index_maps[rep_idx] or []
        orig_idx = rep_map[idx] if idx < len(rep_map) else idx
        orig_end = rep_map[idx + run_length - 1] if idx + run_length - 1 < len(rep_map) else orig_idx
        orig_run_length = max(1, orig_end - orig_idx + 1)
        meta["collapsed_sibling_pivots"] = True
        meta["collapsed_pivot_index"] = orig_idx
        if orig_run_length > 1:
            # Only written for a run, so a single-node collapse is unchanged.
            meta["collapsed_pivot_run_length"] = orig_run_length
        # Stash each sampled sibling's real path shape so a later re-target to a
        # non-representative pivot executes the ACTUAL sibling (not a label-swap
        # approximation). Bounded by ``sample_limit`` (proven pivots first).
        label_to_rec = {p[0]: p[2] for p in ordered}
        via_account_paths: dict[str, dict[str, Any]] = {}
        for pivot_label in sampled_labels:
            src_idx = label_to_rec.get(pivot_label)
            if src_idx is None:
                continue
            via_account_paths[pivot_label] = _extract_pivot_path_shape(records[src_idx])
        if via_account_paths:
            meta["via_account_paths"] = via_account_paths
        rep["meta"] = meta

        for m in live:
            consumed.add(m)
        collapsed_by_rep[rep_idx] = rep

    if not collapsed_by_rep:
        return records

    result: list[dict[str, Any]] = []
    for i, record in enumerate(records):
        if i in collapsed_by_rep:
            result.append(collapsed_by_rep[i])
        elif i in consumed:
            continue
        else:
            result.append(record)
    return result


#: Path-shape keys copied when re-targeting a collapsed row to a chosen pivot.
#: These fully describe one sibling's executable path; the summary's OTHER keys
#: (target metadata, compromise_class, …) are identical across siblings and kept.
_PIVOT_PATH_SHAPE_KEYS: tuple[str, ...] = (
    "nodes",
    "relations",
    "steps",
    "source",
    "target",
    "length",
    "status",
    "_exact_signature",
)


def _extract_pivot_path_shape(record: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of one sibling record's executable path shape."""
    shape: dict[str, Any] = {}
    for key in _PIVOT_PATH_SHAPE_KEYS:
        if key in record:
            shape[key] = copy.deepcopy(record[key])
    return shape


def collapsed_pivot_index(record: dict[str, Any]) -> int | None:
    """Return the interchangeable-pivot node index of a collapsed row, else None."""
    meta = record.get("meta")
    if not isinstance(meta, dict) or not meta.get("collapsed_sibling_pivots"):
        return None
    idx = meta.get("collapsed_pivot_index")
    return int(idx) if isinstance(idx, int) else None


def collapsed_pivot_run_length(record: dict[str, Any]) -> int:
    """How many adjacent node indices the collapsed pivot spans (1 unless a self-loop)."""
    meta = record.get("meta")
    if not isinstance(meta, dict):
        return 1
    value = meta.get("collapsed_pivot_run_length")
    return int(value) if isinstance(value, int) and value > 1 else 1


def collapsed_pivot_fanout_relation(record: dict[str, Any]) -> str | None:
    """Return the fan-out technique relation of a collapsed sibling-pivot row.

    The interchangeable pivot node sits at ``meta['collapsed_pivot_index']``; the
    edge that PRODUCES that pivot is ``relations[idx-1]`` — the technique whose
    determinism (crack/guess vs write) decides single- vs multi-select in the
    execution UX. Returns None for a non-collapsed record.
    """
    idx = collapsed_pivot_index(record)
    if idx is None:
        return None
    rels = record.get("relations")
    if not isinstance(rels, list):
        return None
    producing = idx - 1
    if 0 <= producing < len(rels):
        return str(rels[producing])
    return None


def retarget_collapsed_summary_to_pivot(
    summary: dict[str, Any], pivot_label: str
) -> dict[str, Any]:
    """Return a copy of a collapsed summary re-targeted to one chosen pivot.

    When the operator picks a specific interchangeable pivot to execute, swap in
    that pivot's REAL per-sibling path shape (stashed at collapse time in
    ``meta['via_account_paths']``) so execution runs the ACTUAL sibling, not a
    label-swap approximation. When the stash is unavailable the pivot label is
    substituted into the pivot node and the adjacent steps' ``from``/``to`` — sound
    because the collapse invariant guarantees the siblings are structurally
    interchangeable. The collapse markers are cleared so the result executes as an
    ordinary single path. A non-collapsed summary is returned unchanged.
    """
    idx = collapsed_pivot_index(summary)
    if idx is None:
        return summary

    new_summary: dict[str, Any] = dict(summary)
    meta_in = summary.get("meta") if isinstance(summary.get("meta"), dict) else {}
    via_paths = meta_in.get("via_account_paths")
    shape = (
        via_paths.get(pivot_label)
        if isinstance(via_paths, dict) and isinstance(via_paths.get(pivot_label), dict)
        else None
    )

    if shape is not None:
        for key in _PIVOT_PATH_SHAPE_KEYS:
            if key in shape:
                new_summary[key] = copy.deepcopy(shape[key])
    else:
        # Fallback: substitute the pivot label into the pivot node + adjacent steps.
        nodes = list(new_summary.get("nodes") or [])
        if 0 <= idx < len(nodes):
            old_pivot = str(nodes[idx])
            # A self-loop pivot spans a run of adjacent indices: replace all of it.
            run_end = min(len(nodes), idx + collapsed_pivot_run_length(summary))
            for position in range(idx, run_end):
                nodes[position] = pivot_label
            new_summary["nodes"] = [str(n) for n in nodes]
            steps = copy.deepcopy(new_summary.get("steps") or [])
            for step in steps:
                if not isinstance(step, dict):
                    continue
                details = step.get("details")
                if isinstance(details, dict):
                    for field in ("from", "to"):
                        if str(details.get(field) or "") == old_pivot:
                            details[field] = pivot_label
            new_summary["steps"] = steps

    # Clear the collapse markers so the retargeted path executes as a normal path.
    for key in ("via_accounts", "via_accounts_count", "via_accounts_proven_count"):
        new_summary.pop(key, None)
    new_meta = dict(meta_in)
    for key in (
        "collapsed_sibling_pivots",
        "collapsed_pivot_index",
        "collapsed_pivot_run_length",
        "via_account_paths",
    ):
        new_meta.pop(key, None)
    new_meta["selected_pivot_account"] = pivot_label
    new_summary["meta"] = new_meta
    return new_summary


def _record_is_proven_domain_breaker(record: Mapping[str, Any]) -> bool:
    """Return whether a record is a PROVEN full-domain-compromise path.

    The gate for widening a synthetic ``Unauthenticated`` entry's affected set to
    the ENTIRE enabled population: only a PROVEN domain breaker owns every account.
    Reads the engine-stamped ``compromise_class`` (already set by
    ``apply_path_based_classification`` during light-record materialization, before
    this stage runs) via the shared resolver, and the display ``status`` stamped
    at record-build time, tested against the proven-status SSOT. A theoretical or
    non-breaker path returns ``False`` and keeps the concrete on-path affected set.

    Only extracts this record's own signals; the actual three-part gate (proven
    status + domain breaker + unauthenticated entry) is the shared predicate
    :func:`compromise_class.is_proven_unauthenticated_domain_breaker`, which
    ``exposure_score_service``'s ``unauth_domain_breaker_present`` detection also
    delegates to — see that function's docstring.
    """
    status = str(record.get("status") or "").strip().lower()
    return is_proven_unauthenticated_domain_breaker(
        compromise_class=resolve_record_compromise_class(record),
        status=status,
        is_unauthenticated_entry=True,
    )


def account_population_labels(
    graph: dict[str, Any], domain: str
) -> tuple[list[str], frozenset[str]]:
    """Canonical membership labels of the accounts a route can affect.

    The domain's ONE account population
    (``graph_queries.inventories.get_account_population_nodes``), restricted to
    accounts whose enabled state the directory reported
    (``has_observed_enabled_state``): a node without one was recorded at run
    time (the account an elevation step creates), never read from the client's
    directory. The restriction lives HERE, not in the population predicate, so
    every other population figure (the licence count included) is unchanged.
    Keyed the way
    the membership snapshot keys its users (both the node label and
    ``sAMAccountName@DOMAIN``, so either form matches).

    Returns ``(accounts, match_keys)``: one label per account, sorted, and every
    key that identifies a population account. Both empty when the graph yields
    no population.
    """
    from adscan_internal.services.graph_queries.filters import (  # noqa: PLC0415
        has_observed_enabled_state,
    )
    from adscan_internal.services.graph_queries.inventories import (  # noqa: PLC0415
        get_account_population_nodes,
    )

    accounts: set[str] = set()
    keys: set[str] = set()
    try:
        nodes = get_account_population_nodes(graph, domain)
    except Exception:  # noqa: BLE001 - an unreadable graph keeps the raw membership
        return [], frozenset()
    for node in nodes:
        if not has_observed_enabled_state(node):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        label = _canonical_membership_label(domain, str(node.get("label") or ""))
        sam = str(props.get("samaccountname") or "").strip()
        sam_label = _canonical_membership_label(domain, sam) if sam else ""
        primary = label or sam_label
        if not primary:
            continue
        accounts.add(primary)
        keys.update(candidate for candidate in (label, sam_label) if candidate)
    return sorted(accounts, key=str.lower), frozenset(keys)


def affected_accounts_for_group(
    members: Iterable[str],
    *,
    group_sid: str,
    population_accounts: list[str],
    population_keys: frozenset[str],
) -> list[str]:
    """The accounts a route whose source is a group affects (the ONE rule).

    The group's members that belong to the account population; a group every
    account belongs to (``is_whole_account_population_sid``: Everyone,
    Authenticated Users, BUILTIN Users, Domain Users) stands for the whole
    population. With no population (a graph without enabled states) the raw
    membership is kept. Shared by the pre-collapse annotation and the service's
    broad-group enrichment, so both derive the same set.
    """
    if not population_keys:
        return sorted(members, key=str.lower)
    if is_whole_account_population_sid(group_sid):
        return list(population_accounts)
    return sorted((m for m in members if m in population_keys), key=str.lower)


def apply_affected_user_metadata(
    records: list[dict[str, Any]],
    *,
    graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    filter_empty: bool = True,
    drop_accountless_group_origins: bool = False,
) -> list[dict[str, Any]]:
    """Annotate each route with the accounts it affects; handle empty group origins.

    ``filter_empty`` handles a route whose origin is a group with no member: by
    default the leading step is stripped and the route re-rooted at the next node.

    ``drop_accountless_group_origins`` is the domain-scope rule (the callers that
    compute ``scope=domain``): there a route may only start from an account of the
    account population, so a group origin holding NO population account (empty, or
    only computers, managed service accounts or trust accounts) is not a route of
    this listing and is DROPPED, never re-rooted. "No population account" reads the
    same population as the affected set (``account_population_labels``); a graph
    that yields no population falls back to the raw membership. Whitelisted
    well-known groups (``ADSCAN_ATTACK_PATH_EMPTY_GROUP_WHITELIST``) are kept. The
    domain-scope DFS sources already start only from population accounts
    (``attack_graph_core.derive_domain_scope_source_ids``), so on a consistent
    graph this never fires; it is the backstop. Owned / user / principals scopes
    keep the default: an owned computer or gMSA legitimately starts routes there.
    """
    if not records:
        return []

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    label_kind_map: dict[str, str] = {}
    label_sid_map: dict[str, str] = {}
    # Canonical label -> full node dict, so the synthetic Unauthenticated entry can
    # resolve the enabled Tier-2 USER principals actually ON its proven path (for
    # the honest affected set). Kept alongside the kind/sid maps built here rather
    # than re-indexing the graph a second time.
    label_node_map: dict[str, dict[str, Any]] = {}
    if isinstance(nodes_map, dict):
        for node in nodes_map.values():
            if not isinstance(node, dict):
                continue
            label = str(node.get("label") or "")
            if not label:
                continue
            canonical_label = _canonical_membership_label(domain, label)
            label_kind_map[canonical_label] = _node_kind(node)
            label_node_map.setdefault(canonical_label, node)
            props = (
                node.get("properties")
                if isinstance(node.get("properties"), dict)
                else {}
            )
            object_id = str(node.get("objectId") or props.get("objectid") or "")
            sid = _extract_sid(object_id)
            if sid:
                label_sid_map[canonical_label] = sid

    user_group_members, computer_group_members, has_principals = (
        build_group_member_index(
            snapshot, domain, include_computers=True
        )
    )
    if not has_principals:
        return records

    # Sorting a group's member set is by far the hottest work in this stage:
    # thousands of records converge on the same broad groups (Domain Users,
    # Account Operators, nested Exchange clusters), so a naive per-record sort
    # re-sorts the SAME large set thousands of times (measured: ~87% of stage
    # time on L15k) and each record materialises its own copy of the resulting
    # list (the stage's RAM peak).  Sort each group ONCE and share the resulting
    # (read-only) list across every record whose source is that group — the
    # affected lists are never mutated in place downstream, only read or
    # wholesale-replaced.  This collapses O(records) sorts to O(distinct groups)
    # and O(records) list copies to O(distinct groups) shared references.
    group_affected_cache: dict[str, tuple[list[str], list[str]]] = {}

    # The accounts a group-sourced route affects are drawn from the domain's ONE
    # account population (``graph_queries.inventories``: live, enabled as the
    # directory reported it, no trust account, no managed service account), so
    # every group source is measured on the same scale and the containment
    # collapse compares like with like. A broad identity every account belongs to
    # (Everyone, Authenticated Users, BUILTIN Users, Domain Users) stands for the
    # whole population, whichever members the collector happened to record, so
    # Authenticated Users always contains Domain Users. A graph that yields no
    # population (an older artifact without enabled states) keeps the raw
    # membership, as before.
    population_accounts, population_keys = account_population_labels(graph, domain)

    def _affected_for_group(group_label: str) -> tuple[list[str], list[str]]:
        cached = group_affected_cache.get(group_label)
        if cached is not None:
            return cached
        sorted_users = affected_accounts_for_group(
            user_group_members.get(group_label, ()),
            group_sid=label_sid_map.get(group_label, ""),
            population_accounts=population_accounts,
            population_keys=population_keys,
        )
        sorted_computers = sorted(
            computer_group_members.get(group_label, ()), key=str.lower
        )
        result = (sorted_users, sorted_computers)
        group_affected_cache[group_label] = result
        return result

    def _group_has_members(group_label: str) -> bool:
        """Whether the directory records any member (the empty-group decision)."""
        return bool(user_group_members.get(group_label)) or bool(
            computer_group_members.get(group_label)
        )

    def _group_has_population_account(group_label: str) -> bool:
        """Whether an account of the account population can act as this group.

        The domain-scope empty-group decision. A group every account belongs to
        (Everyone, Authenticated Users, Domain Users...) always qualifies; any
        other group needs at least one member that is an account-population
        member (``graph_queries.inventories.is_account_population_member``, the
        same predicate the domain-scope DFS sources use), whatever its domain, so
        a group of trusted-domain users is not mistaken for an empty one. A member
        absent from the graph counts only when it is a known population key. With
        no population at all (a graph without enabled states) the raw membership
        decides, as the affected set does.
        """
        if not population_keys:
            return _group_has_members(group_label)
        if is_whole_account_population_sid(label_sid_map.get(group_label, "")):
            return True
        for member in user_group_members.get(group_label, ()):
            node = label_node_map.get(member)
            if node is None:
                if member in population_keys:
                    return True
                continue
            if is_account_population_member(node):
                return True
        return False

    def _affected_tier2_users_on_path(path_nodes: list[Any]) -> list[str]:
        """Enabled Tier-2 USER principals ON a synthetic Unauthenticated path.

        The HONEST affected set for a no-credential entry: the named enabled
        Tier-2 users the proven path actually traverses. It EXCLUDES the synthetic
        entry node itself and every structural well-known / built-in principal —
        the group waypoints (Authenticated Users, Domain Admins) and the reserved
        Tier-0 accounts (Administrator, krbtgt). This is a count of named
        principals, never the maximum-exposure ceiling (that stays on the count
        for attack-path severity). Per-node tier is read from the graph's own
        ``privilege_tier`` stamp — the membership-aware tier SSOT's output — so
        the affected set and its Tier breakdown never disagree.
        """
        seen: set[str] = set()
        result: list[str] = []
        for raw_label in path_nodes:
            label = str(raw_label or "").strip()
            if not label or is_unauthenticated_entry_label(label):
                continue
            canonical = _canonical_membership_label(domain, label)
            if label_kind_map.get(canonical) != "User":
                continue
            node = label_node_map.get(canonical)
            if not isinstance(node, dict):
                continue
            props = (
                node.get("properties")
                if isinstance(node.get("properties"), dict)
                else {}
            )
            enabled = props.get("enabled")
            if enabled is None:
                enabled = node.get("enabled")
            if enabled is False or is_tombstoned(node):
                continue
            fine_tier = (
                str(props.get("privilege_tier") or node.get("privilege_tier") or "")
                .strip()
                .lower()
            )
            if fine_tier != "tier2":
                continue
            sid = label_sid_map.get(canonical) or str(
                props.get("objectid") or node.get("objectId") or ""
            )
            if is_structural_well_known_principal(sid, label):
                continue
            name = _membership_label_to_name(label)
            key = name.strip().lower()
            if not name or key in seen:
                continue
            seen.add(key)
            result.append(name)
        return result

    _all_enabled_users_cache: list[tuple[list[str], dict[str, str], dict[str, int]]] = []

    def _all_enabled_domain_users() -> tuple[list[str], dict[str, str], dict[str, int]]:
        """Every enabled REAL domain USER account (the full no-credential blast radius).

        An unauthenticated attacker who reaches FULL domain compromise owns the
        ENTIRE user population: it is broader than Authenticated Users or Domain
        Users, because it needs no account at all. So the honest affected set for a
        PROVEN unauthenticated DOMAIN_BREAKER path is every enabled domain User
        node, ALL tiers (the Tier-0 Administrator included — a domain takeover owns
        it too).

        "Real domain account" means a node whose SID is a domain SID
        (``S-1-5-21-<dom>-<RID>``); this INCLUDES the built-in Administrator
        (RID 500) while excluding the well-known pseudo-users the graph also carries
        as ``kind == "User"`` (Anonymous Logon, System, Creator Owner, Local/Network
        Service …), whose SIDs are NOT domain SIDs. Disabled accounts (krbtgt,
        Guest) are excluded. This is exactly the enabled-account population the KPI
        denominator measures, so the numerator can never exceed it.

        Returns ``(names, fine_tier_map, coarse_breakdown)``. The per-account fine
        tier and its coarse fold come from the graph's own ``privilege_tier`` stamp
        (the membership-aware tier SSOT) so the set and its breakdown never
        disagree. Memoised — the population is domain-wide, identical for every
        record.
        """
        if _all_enabled_users_cache:
            return _all_enabled_users_cache[0]
        names: list[str] = []
        tier_map: dict[str, str] = {}
        breakdown = {"tier0": 0, "tier1": 0, "tier2": 0}
        seen: set[str] = set()
        for canonical, node in label_node_map.items():
            if label_kind_map.get(canonical) != "User":
                continue
            props = (
                node.get("properties")
                if isinstance(node.get("properties"), dict)
                else {}
            )
            enabled = props.get("enabled")
            if enabled is None:
                enabled = node.get("enabled")
            # EXPLICITLY enabled only — reject ``None`` as well as ``False``. The
            # well-known pseudo-users the graph carries as User nodes (Anonymous
            # Logon, System, IUSR, Creator Owner, Local/Network Service, Principal
            # Self, Default Account) all carry ``enabled=None``, so requiring a
            # definite ``True`` drops every one of them (a loose ``!= False`` walk
            # would count them and reintroduce the "10 of 2" over-count bug).
            if enabled is not True or is_tombstoned(node):
                # A deleted account reads as enabled and keeps its domain SID,
                # but it is not part of the population a takeover owns.
                continue
            sid = label_sid_map.get(canonical) or str(
                props.get("objectid") or node.get("objectId") or ""
            )
            # Real domain account only — a domain SID (S-1-5-21-…) with a RID. This
            # admits the built-in Administrator (RID 500, a real enabled account the
            # founder wants counted) and rejects every well-known pseudo-user whose
            # SID is NOT a domain SID. Note the Brief-A ``is_structural_well_known_
            # principal`` predicate is deliberately NOT used as the sole filter: it
            # treats every domain RID < 1000 as well-known, which would wrongly drop
            # the built-in Administrator the blast radius must include.
            if not sid.upper().startswith("S-1-5-21-"):
                continue
            if population_keys and canonical not in population_keys:
                # The account population (no trust account, no managed service
                # account): the same set every group-sourced route is drawn from.
                continue
            name = _membership_label_to_name(str(node.get("label") or canonical))
            key = name.strip().lower()
            if not name or key in seen:
                continue
            fine = (
                str(props.get("privilege_tier") or node.get("privilege_tier") or "")
                .strip()
                .lower()
            )
            if fine not in {
                "tier0_direct",
                "tier0_escalation_capable",
                "tier1",
                "tier2",
            }:
                fine = "tier2"
            coarse = (
                "tier0"
                if fine.startswith("tier0")
                else ("tier1" if fine == "tier1" else "tier2")
            )
            seen.add(key)
            names.append(name)
            tier_map[name] = fine
            breakdown[coarse] += 1
        result = (names, tier_map, breakdown)
        _all_enabled_users_cache.append(result)
        return result

    # MAXIMUM EXPOSURE ceiling for a synthetic ``Unauthenticated`` entry source.
    # A no-credential foothold is reachable by the broadest possible population —
    # ANYONE, authenticated or not — so its blast radius must DOMINATE any group in
    # the domain, never read as "affects 1". Computed ONCE as (largest domain group
    # population) + 1 so it strictly exceeds every real competitor (the containment
    # widening carveout rescues the longer path only on strict ``>``); a domain with
    # no groups still yields a floor of 1 so the value is never below a real count.
    _max_group_population = 0
    for _members in user_group_members.values():
        _max_group_population = max(_max_group_population, len(_members))
    for _members in computer_group_members.values():
        _max_group_population = max(_max_group_population, len(_members))
    _unauthenticated_exposure_ceiling = max(_max_group_population + 1, 1)

    annotated: list[dict[str, Any]] = []
    # Memory check per route (``attack_path_postprocess_bound``): a stop raises
    # the attack-path stage's own exception, which every caller's seam declares.
    memory_bound = PostprocessMemoryBound("annotating the affected users of each route")
    for record in records:
        memory_bound.tick()
        current = record
        while True:
            nodes = current.get("nodes")
            if not isinstance(nodes, list) or not nodes:
                annotated.append(current)
                break
            rels = current.get("relations")
            if not isinstance(rels, list):
                annotated.append(current)
                break
            source_label = str(nodes[0] or "").strip()
            canonical_source = _canonical_membership_label(domain, source_label)
            kind = label_kind_map.get(canonical_source, "")

            # Users and computers are tracked separately:
            #   affected_users     — for execution helpers that resolve credentials
            #   affected_computers — for display only (computer accounts have no stored creds)
            affected_users: list[str] = []
            affected_computers: list[str] = []
            # Fine per-account tier map + coarse breakdown for the synthetic entry.
            # For a proven no-credential DOMAIN BREAKER these describe the ENTIRE
            # enabled population (every tier); otherwise they stay the tier2-on-path
            # convention. Default to the tier2-on-path shape; overwritten below when
            # the path is a proven domain breaker.
            unauth_domain_wide = False
            unauth_tier_map: dict[str, str] = {}
            unauth_breakdown: dict[str, int] = {}
            is_unauthenticated_entry = (
                kind == attack_graph_core.UNAUTHENTICATED_ENTRY_KIND
            )
            if kind == "Group":
                affected_users, affected_computers = _affected_for_group(
                    canonical_source
                )
            elif is_unauthenticated_entry:
                # Synthetic Unauthenticated entry (proven no-credential foothold):
                # execution uses the null/guest bind, not a stored credential.
                #
                # A PROVEN full-domain-compromise path from here is the BROADEST
                # exposure possible: no account at all, and owning the domain owns
                # every account. Its affected set is therefore the ENTIRE enabled
                # domain-user population (all tiers, the Administrator included), not
                # just the named principals on the chain. A non-breaker foothold (or
                # an unproven path) keeps the honest concrete set — the enabled
                # Tier-2 users the proven path actually traverses. Either way the
                # maximum-exposure ceiling stays on the COUNT below for attack-path
                # severity / containment only.
                if _record_is_proven_domain_breaker(current):
                    affected_users, unauth_tier_map, unauth_breakdown = (
                        _all_enabled_domain_users()
                    )
                    unauth_domain_wide = True
                else:
                    affected_users = _affected_tier2_users_on_path(nodes)
            elif source_label:
                # Individual principal (User or Computer) — single affected entry.
                affected_users = [source_label]

            affected_user_count = len(affected_users)
            affected_computer_count = len(affected_computers)
            affected_principal_count = affected_user_count + affected_computer_count
            if is_unauthenticated_entry:
                # Factually the broadest vector (anyone, no credential): dominate
                # any group population so it wins the containment widening carveout
                # by merit and the report/CTEM/KPIs read the real exposure.
                affected_principal_count = _unauthenticated_exposure_ceiling

            if (
                drop_accountless_group_origins
                and kind == "Group"
                and not _group_has_population_account(canonical_source)
            ):
                source_sid = label_sid_map.get(canonical_source)
                if not _is_empty_group_whitelisted(domain, source_label, source_sid):
                    # Not a route of the domain listing: no account can start it.
                    break

            if (
                filter_empty
                and kind == "Group"
                and affected_principal_count == 0
                and not _group_has_members(canonical_source)
            ):
                source_sid = label_sid_map.get(canonical_source)
                if not _is_empty_group_whitelisted(domain, source_label, source_sid):
                    stripped = _strip_leading_steps(current, count=1)
                    if stripped is None:
                        break
                    current = stripped
                    continue

            # Only aggregate User/Computer → MemberOf → Group into the group
            # source when the source itself IS a group.  For User or Computer
            # sources the MemberOf represents the attacker's own membership
            # chain (e.g. ms01$ → MemberOf → GroupA → ...) which must be
            # preserved so that the selected principal is not stripped from the
            # display.
            if (
                kind == "Group"
                and rels
                and str(rels[0] or "").strip().lower() == "memberof"
                and len(nodes) > 1
            ):
                group_label = _canonical_membership_label(domain, str(nodes[1]))
                # Check combined user + computer count for the leading-MemberOf
                # collapse heuristic: collapse only when the next group has multiple
                # principals (avoid collapsing single-member groups).
                next_user_count = len(user_group_members.get(group_label, set()))
                next_computer_count = len(
                    computer_group_members.get(group_label, set())
                )
                if next_user_count + next_computer_count > 1:
                    stripped_record, stripped_count = _strip_leading_relations(
                        current, relations_to_strip={"MemberOf"}
                    )
                    if stripped_count > 0:
                        current = stripped_record
                        continue

            if "meta" in current and not isinstance(current.get("meta"), dict):
                current = dict(current)
                current["meta"] = {}
            elif "meta" not in current:
                current = dict(current)
                current["meta"] = {}
            meta = current["meta"]
            if isinstance(meta, dict):
                meta.setdefault("affected_users", affected_users)
                meta.setdefault("affected_user_count", affected_user_count)
                if affected_computers:
                    meta.setdefault("affected_computers", affected_computers)
                    meta.setdefault("affected_computer_count", affected_computer_count)
                # Combined count used by display layer (Affected column).
                meta.setdefault("affected_principal_count", affected_principal_count)
                if (
                    kind == "Group"
                    and population_keys
                    and is_whole_account_population_sid(
                        label_sid_map.get(canonical_source, "")
                    )
                ):
                    # The source stands for the whole account population: the
                    # domain-listing collapse compares such sources by accounts,
                    # as equals (``attack_graph_core.record_collapse_reach``).
                    meta.setdefault(attack_graph_core.WHOLE_POPULATION_META_KEY, True)
                if is_unauthenticated_entry:
                    # Stamp the scope SOURCE so the LIST-shaped client surfaces
                    # recognize the synthetic entry: the CLI "Affected Scope" line
                    # gates on this non-empty source, and the exposure-KPI
                    # aggregator reads it to mark the path non-broad. The later
                    # attack_graph_service enrichment's should_override guard
                    # short-circuits a record whose affected_principal_count is
                    # already positive, so the Tier breakdown below is stamped HERE
                    # (it would otherwise never be computed for a non-group source).
                    meta.setdefault(
                        "affected_users_source", UNAUTHENTICATED_ENTRY_AFFECTED_SOURCE
                    )
                    if unauth_domain_wide:
                        # Proven no-credential DOMAIN BREAKER: the affected set IS
                        # every enabled domain user (all tiers). The per-account map
                        # and coarse breakdown come straight from the graph's own
                        # ``privilege_tier`` stamp, so the count and its split always
                        # reconcile (Tier-0 Administrator included). ``all_enabled``
                        # tells the aggregator this path's scope is the whole
                        # measured population.
                        meta.setdefault(
                            "affected_users_tier_breakdown", dict(unauth_breakdown)
                        )
                        meta.setdefault(
                            "affected_users_tier_map", dict(unauth_tier_map)
                        )
                        meta.setdefault("affected_users_all_enabled", True)
                        meta.setdefault("affected_users_domain_wide", True)
                    else:
                        # Non-breaker foothold (or unproven path): the affected set
                        # is the enabled Tier-2 users the proven path traverses, so
                        # the Tier breakdown is tier2:N and the per-account map
                        # grades each as tier2 — read from the same
                        # ``privilege_tier`` stamp, so count and split reconcile.
                        meta.setdefault(
                            "affected_users_tier_breakdown",
                            {"tier0": 0, "tier1": 0, "tier2": affected_user_count},
                        )
                        meta.setdefault(
                            "affected_users_tier_map",
                            {name: "tier2" for name in affected_users},
                        )
            annotated.append(current)
            break

    return annotated


def dedupe_exact_display_paths(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if len(records) <= 1:
        return records

    seen: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    deduped: list[dict[str, Any]] = []
    for record in records:
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list):
            continue
        key = _record_exact_signature(record)
        if key is None:
            continue
        if key in seen:
            continue
        seen.add(key)
        deduped.append(record)

    return deduped


def minimize_display_paths(
    records: list[dict[str, Any]],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    scope: str | None = None,
    principal_count: int = 1,
) -> list[dict[str, Any]]:
    """Minimize confusing/redundant prefixes in display records.

    This is intentionally a *display-layer* transformation: it does not change
    the underlying graph or which maximal paths exist. It only rewrites how a
    path is shown to the user.

    Current minimizations:
    1) Redundant `MemberOf` pivots:
       If a path contains `... -> X -> MemberOf -> G -> ...` but some prior
       principal already belonged to `G`, the `X -> MemberOf -> G` portion is
       redundant and we strip the prefix so the path starts at `G`.
    2) Repeated nodes (by label):
       If the same node label appears multiple times in a record, we strip the
       prefix up to the *last* occurrence to avoid "loop-like" rendering.
    """
    if not records:
        return records

    def _recompute_status(record: dict[str, Any]) -> dict[str, Any]:
        steps = record.get("steps")
        if isinstance(steps, list):
            record = dict(record)
            record["status"] = _derive_display_status_from_steps(steps)
        return record

    user_to_groups = (
        snapshot.get("user_to_groups") if isinstance(snapshot, dict) else {}
    )
    computer_to_groups = (
        snapshot.get("computer_to_groups") if isinstance(snapshot, dict) else {}
    )
    group_to_parents = (
        snapshot.get("group_to_parents") if isinstance(snapshot, dict) else {}
    )

    snapshot_label_to_sid = (
        snapshot.get("label_to_sid") if isinstance(snapshot, dict) else None
    )
    if not isinstance(snapshot_label_to_sid, dict):
        snapshot_label_to_sid = {}
    snapshot_group_labels_raw = (
        snapshot.get("group_labels") if isinstance(snapshot, dict) else None
    )
    snapshot_group_labels = (
        {str(label) for label in snapshot_group_labels_raw}
        if isinstance(snapshot_group_labels_raw, (list, set, tuple))
        else set()
    )
    snapshot_members_read_raw = (
        snapshot.get("groups_members_read") if isinstance(snapshot, dict) else None
    )
    snapshot_members_read = (
        {str(label) for label in snapshot_members_read_raw}
        if isinstance(snapshot_members_read_raw, (list, set, tuple))
        else set()
    )
    principal_groups_cache: dict[str, set[str]] = {}
    ancestor_cache: dict[str, set[str]] = {}
    canonical_label_cache: dict[str, str] = {}
    principal_groups_by_label_cache: dict[str, set[str]] = {}
    user_principal_labels = (
        set(user_to_groups.keys()) if isinstance(user_to_groups, dict) else set()
    )
    computer_principal_labels = (
        set(computer_to_groups.keys())
        if isinstance(computer_to_groups, dict)
        else set()
    )

    def canonical_label(value: str) -> str:
        cached = canonical_label_cache.get(value)
        if cached is not None:
            return cached
        cached = _canonical_membership_label(domain, value)
        canonical_label_cache[value] = cached
        return cached

    def principal_group_closure(principal_label: str) -> set[str]:
        canonical_principal = canonical_label(principal_label)
        cached = principal_groups_cache.get(canonical_principal)
        if cached is not None:
            return cached

        direct: list[str] = []
        if isinstance(user_to_groups, dict) and canonical_principal in user_to_groups:
            direct = user_to_groups.get(canonical_principal, []) or []
        elif (
            isinstance(computer_to_groups, dict)
            and canonical_principal in computer_to_groups
        ):
            direct = computer_to_groups.get(canonical_principal, []) or []

        groups: set[str] = set()
        if isinstance(direct, list):
            for group in direct:
                group_label = _canonical_membership_label(domain, str(group))
                if not group_label:
                    continue
                groups.add(group_label)
                parents = _expand_group_ancestors(
                    domain, group_label, group_to_parents, ancestor_cache
                )
                groups.update(parents)

        principal_groups_cache[canonical_principal] = groups
        return groups

    def principal_group_closure_by_label(principal_label: str) -> set[str]:
        cached = principal_groups_by_label_cache.get(principal_label)
        if cached is not None:
            return cached
        cached = principal_group_closure(principal_label)
        principal_groups_by_label_cache[principal_label] = cached
        return cached

    def is_membership_principal(label: str) -> bool:
        canonical = canonical_label(label)
        return (
            canonical in user_principal_labels or canonical in computer_principal_labels
        )

    def snapshot_kind_and_sid(label: str) -> tuple[str, str]:
        """``("group" | "", SID | "")`` for a label, from the membership snapshot."""
        canonical = canonical_label(label)
        kind = "group" if canonical in snapshot_group_labels else ""
        sid = str(snapshot_label_to_sid.get(canonical) or "").strip().upper()
        return kind, sid if sid.startswith("S-1-") else ""

    def snapshot_members_were_read(label: str) -> bool:
        """Whether the collector read the real ``member`` attribute of this group."""
        return canonical_label(label) in snapshot_members_read

    def group_ancestors_by_label(group_label: str) -> set[str]:
        """The groups a GROUP belongs to, nested membership included."""
        canonical_group = canonical_label(group_label)
        if not canonical_group:
            return set()
        return set(
            _expand_group_ancestors(
                domain, canonical_group, group_to_parents, ancestor_cache
            )
        )

    # When scope is not explicitly supplied (legacy callers), default to an empty
    # string so that scope-gated minimizations (leading_memberof, domain-only) are
    # NOT applied.  Callers that want domain-scope behaviour must pass scope="domain".
    scope_norm = str(scope or "").strip().lower()
    # leading_memberof collapses USER → MemberOf → GROUP prefixes:
    #   - domain: always (all low-priv users as source → group view is the signal)
    #   - owned / principals: only when multiple users are in scope — with a single
    #     owned user the starting principal IS the point of interest, same as "user"
    #   - user: never (the specific user is the point of interest)
    _apply_leading_memberof = scope_norm == "domain" or (
        scope_norm in {"owned", "principals"} and principal_count > 1
    )
    _active_rules = ["redundant_memberof", "repeated_labels"]
    if _apply_leading_memberof:
        _active_rules.append("leading_memberof")
    print_info_debug(
        f"[bh-minimize] scope={scope_norm!r} principal_count={principal_count}"
        f" → active rules: {', '.join(_active_rules)} | {len(records)} path(s)"
    )
    debug_enabled = _debug_logging_enabled()
    eliminated_debug = SampledDebugLogger(
        prefix="[bh-minimize]",
        summary_label="eliminated (redundant_memberof)",
        enabled=debug_enabled,
    )
    minimized_debug = SampledDebugLogger(
        prefix="[bh-minimize]",
        summary_label="minimized path rewrites",
        enabled=debug_enabled,
    )
    minimized: list[dict[str, Any]] = []
    memory_bound = PostprocessMemoryBound("minimising redundant group memberships")
    for record in records:
        memory_bound.tick()
        orig_nodes = record.get("nodes") or []
        kept_prefixes: list[dict[str, Any]] = []
        updated = _minimize_display_record_by_redundant_memberof(
            record,
            principal_group_closure_by_label=principal_group_closure_by_label,
            is_membership_principal=is_membership_principal,
            canonical_label=canonical_label,
            group_ancestors_by_label=group_ancestors_by_label,
            snapshot_kind_and_sid=snapshot_kind_and_sid,
            snapshot_members_were_read=snapshot_members_were_read,
            # Same scope rule as leading-memberof: a single queried principal IS
            # the point of interest, so its prefix must never be stripped to a
            # group. (domain / multi-principal views keep the strip-to-group.)
            preserve_source=not _apply_leading_memberof,
            preserved_prefixes=kept_prefixes,
        )
        # A route re-rooted at a group keeps the part before it as its own row.
        for kept_prefix in kept_prefixes:
            kept_prefix = _minimize_display_record_by_repeated_labels(kept_prefix)
            if _apply_leading_memberof:
                kept_prefix = _minimize_display_record_by_leading_memberof(kept_prefix)
            minimized.append(_recompute_status(kept_prefix))
        if updated is None:
            if debug_enabled:
                orig_path = " → ".join(str(n) for n in orig_nodes)
                eliminated_debug.log(
                    f"[bh-minimize] eliminated (redundant_memberof): {orig_path!r}"
                )
            continue
        updated = _minimize_display_record_by_repeated_labels(updated)
        if _apply_leading_memberof:
            updated = _minimize_display_record_by_leading_memberof(updated)
        final = _recompute_status(updated)
        if debug_enabled and final.get("meta", {}).get("minimized"):
            orig_path = " → ".join(str(n) for n in orig_nodes)
            new_path = " → ".join(str(n) for n in (final.get("nodes") or []))
            reason = final.get("meta", {}).get("minimized_reason", "")
            minimized_debug.log(
                f"[bh-minimize] {orig_path!r} → {new_path!r} (reason={reason})"
            )
        minimized.append(final)
    eliminated_debug.flush()
    minimized_debug.flush()
    return minimized


def _strip_display_record_prefix(
    record: dict[str, Any],
    *,
    start_node_index: int,
    reason: str,
) -> dict[str, Any]:
    """Return a copy of `record` starting from `nodes[start_node_index]`."""
    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list):
        return record

    if start_node_index <= 0:
        return record
    if start_node_index >= len(nodes) - 1:
        # Would remove all executable steps; keep original.
        return record
    if start_node_index > len(rels):
        return record

    new_record: dict[str, Any] = dict(record)
    new_nodes = list(nodes[start_node_index:])
    new_rels = list(rels[start_node_index:])
    new_record["nodes"] = new_nodes
    new_record["relations"] = new_rels
    new_record["_exact_signature"] = (tuple(new_nodes), tuple(new_rels))

    if isinstance(new_record.get("source"), str):
        new_record["source"] = str(new_nodes[0])
    if isinstance(new_record.get("target"), str):
        new_record["target"] = str(new_nodes[-1])

    # Align `steps` with relations.
    steps = record.get("steps")
    if isinstance(steps, list):
        trimmed_steps = [s for s in steps[start_node_index:] if isinstance(s, dict)]
        for idx, step in enumerate(trimmed_steps, start=1):
            step["step"] = idx
        new_record["steps"] = trimmed_steps

    # Recompute display length to match what is shown.
    new_record["length"] = sum(
        1
        for rel in new_rels
        if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
    )
    new_record["status"] = _derive_display_status_from_steps(
        new_record.get("steps", [])
    )

    meta = new_record.get("meta")
    if meta is None:
        meta = {}
        new_record["meta"] = meta
    if isinstance(meta, dict):
        meta.setdefault("full_length", record.get("length"))
        meta["minimized"] = True
        meta["minimized_reason"] = reason
        meta["minimized_start_label"] = str(new_nodes[0])
    return new_record


# Access/session edges: the attacker gains EXECUTION on a host *as a specific
# principal*, so the accessing principal (the edge source) determines the
# privilege of that access. Re-arriving at a node via one of these from a
# DIFFERENT principal is a privilege change, not a redundant loop. Control/ACL
# edges (GenericAll, GenericWrite, …) are NOT here: re-controlling an
# already-controlled node is redundant regardless of who does it.
_ACCESS_CAPABILITY_RELATIONS: frozenset[str] = frozenset(
    {"canpsremote", "canrdp", "adminto", "sqladmin", "sqlaccess", "executedcom"}
)


def _excise_display_record_loop(
    record: dict[str, Any],
    *,
    first_index: int,
    last_index: int,
    reason: str,
) -> dict[str, Any]:
    """Excise the loop between the first and last occurrence of a repeated node.

    Keeps the ``origin → … → X`` prefix and the ``X → … → end`` suffix, dropping
    only the noisy middle ``X → … → X`` detour. Unlike
    :func:`_strip_display_record_prefix` (which re-roots at the last occurrence
    and loses the scoped origin), this preserves how the attacker reached ``X``
    from the requested principal.
    """
    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list):
        return record
    if not (0 <= first_index < last_index < len(nodes)):
        return record
    if last_index > len(rels):
        return record

    new_nodes = list(nodes[: first_index + 1]) + list(nodes[last_index + 1 :])
    new_rels = list(rels[:first_index]) + list(rels[last_index:])
    if len(new_nodes) < 2 or not new_rels:
        # Would collapse to a single node / no executable steps — keep original.
        return record

    new_record: dict[str, Any] = dict(record)
    new_record["nodes"] = new_nodes
    new_record["relations"] = new_rels
    new_record["_exact_signature"] = (tuple(new_nodes), tuple(new_rels))
    if isinstance(new_record.get("source"), str):
        new_record["source"] = str(new_nodes[0])
    if isinstance(new_record.get("target"), str):
        new_record["target"] = str(new_nodes[-1])

    steps = record.get("steps")
    if isinstance(steps, list):
        kept_steps = [
            s
            for s in (list(steps[:first_index]) + list(steps[last_index:]))
            if isinstance(s, dict)
        ]
        for idx, step in enumerate(kept_steps, start=1):
            step["step"] = idx
        new_record["steps"] = kept_steps

    new_record["length"] = sum(
        1
        for rel in new_rels
        if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
    )
    new_record["status"] = _derive_display_status_from_steps(
        new_record.get("steps", [])
    )

    meta = new_record.get("meta")
    if not isinstance(meta, dict):
        meta = {}
        new_record["meta"] = meta
    meta.setdefault("full_length", record.get("length"))
    meta["minimized"] = True
    meta["minimized_reason"] = reason
    meta["minimized_start_label"] = str(new_nodes[0])
    return new_record


#: Record ``meta`` key naming how a cut route was shown to already hold the group
#: its redundant ``MemberOf`` hop joined (``RedundantMemberOfHop.basis``).
REDUNDANT_MEMBEROF_BASIS_META_KEY = "redundant_memberof_basis"



def _record_node_kinds_and_sids(
    record: dict[str, Any], node_count: int
) -> tuple[list[str], list[str]]:
    """Each node's object kind (lower-case) and SID, from the record's step identity.

    ``step_identity`` stamps ``source_kind`` / ``source_sid`` and ``target_kind`` /
    ``target_sid`` on every step's ``details``. Step ``i`` leaves node ``i``, so
    node ``i`` reads step ``i``'s source and the last node reads the last step's
    target. A record whose steps do not line up with its nodes, or a node with no
    stamped identity, yields ``""`` (unknown, never a guess).
    """
    kinds = [""] * node_count
    sids = [""] * node_count
    steps = record.get("steps")
    if not isinstance(steps, list) or len(steps) != node_count - 1:
        return kinds, sids
    for index, step in enumerate(steps):
        details = step.get("details") if isinstance(step, dict) else None
        if not isinstance(details, dict):
            continue
        for node_index, prefix in ((index, "source"), (index + 1, "target")):
            kind = str(details.get(f"{prefix}_kind") or "").strip().lower()
            sid = str(details.get(f"{prefix}_sid") or "").strip().upper()
            if kind and not kinds[node_index]:
                kinds[node_index] = kind
            if sid.startswith("S-1-") and not sids[node_index]:
                sids[node_index] = sid
    return kinds, sids


def _minimize_display_record_by_redundant_memberof(
    record: dict[str, Any],
    *,
    principal_group_closure_by_label: Callable[[str], set[str]],
    is_membership_principal: Callable[[str], bool],
    canonical_label: Callable[[str], str],
    preserve_source: bool = False,
    preserved_prefixes: list[dict[str, Any]] | None = None,
    group_ancestors_by_label: Callable[[str], set[str]] | None = None,
    snapshot_kind_and_sid: Callable[[str], tuple[str, str]] | None = None,
    snapshot_members_were_read: Callable[[str], bool] | None = None,
) -> dict[str, Any] | None:
    """Eliminate display records that contain redundant MemberOf prefix pivots.

    A ``X → MemberOf → G`` edge is *redundant* when the route already holds G
    through ANOTHER principal it controls. For example, in
    ``USER1 → GenericAll → USER2 → MemberOf → GROUP1 → DCSync`` where USER1 is
    already a member of GROUP1, showing USER2's membership hop is redundant.

    Redundancy is decided by CONTROL. A principal's groups count as held only
    from the step at which the route controls that principal, never from the
    step at which the principal merely appears. The origin is controlled. A
    host reached through an access edge (AdminTo, CanRDP, CanPSRemote,
    ExecuteDCOM, the SQL sessions) or a user reached through ``HasSession`` is
    not, until the step that makes the route act as it (the host's DumpLSA, the
    session user's DumpLSASS / ScheduledTask). The decision is the engines' own
    (``attack_graph_core.route_acts_as_reached_principal``), so this rule and
    the path search cannot disagree. Two consequences:

    * ``user → AdminTo → HOST$ → DumpLSA → HOST$ → MemberOf → Domain Computers``
      is kept: the user is not in Domain Computers, and HOST$ is only held from
      the DumpLSA step, whose own membership hop is never redundant with itself.
    * ``user → AdminTo → HOST$ → DumpLSA → HOST$ → MemberOf → Authenticated
      Users`` is redundant: the origin already holds Authenticated Users.

    Critical ordering rule: the outgoing edge is checked BEFORE adding the
    current node's groups, and a group counts only when a DIFFERENT controlled
    principal holds it. A principal therefore never makes its own ``MemberOf``
    look redundant, on its first appearance or after an in-place step on it.

    A record with a redundant hop is cut there into its two parts, and both are
    kept: the PREFIX up to the principal before the hop, and the route REOPENED
    at the group. The reopened route is returned; the prefix is appended to
    ``preserved_prefixes`` (when a list is given) as a record of its own. Which
    of the two a listing shows is decided by the later stages (the target
    filter, containment, dedup), never here. When the hop is the record's first
    step there is no prefix, and when nothing follows the group only the prefix
    is returned.

    ``preserve_source``: when True (single-principal scopes — ``user`` and a
    single ``owned``/``principals`` query), the queried source principal is the
    point of interest, so the record must NEVER be re-rooted at a group: only
    the source-preserving prefix is returned. Re-rooting would emit an orphan
    ``GROUP → … → Domain`` path that does not start at the queried principal —
    nonsensical for a "what can <principal> do" query (e.g. a
    ``from khal.drogo`` query returning ``ADMINISTRATORS → DCSync → Domain``).
    """
    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list) or not nodes:
        return record

    # The route's relation chain as the engines' gates read it (a
    # target-dependent arrival on a member reads as the AdminTo lane). A record
    # whose steps do not line up with its relations falls back to the relations.
    gate_relations = attack_graph_core.display_record_gate_relations(record)
    if len(gate_relations) != len(rels):
        gate_relations = [str(rel or "").strip().lower() for rel in rels]

    # The rule itself is the engines' (``redundant_memberof_hops``), read here
    # over the record's labels and the membership snapshot.
    #
    # It ONLY applies when the source of the MemberOf is a membership principal
    # (User/Computer). Group→Group MemberOf chains (e.g.
    # ``DA → MemberOf → Administrators``) are pure nested membership topology
    # and are load-bearing in domain-mode kill chains — never flagged, or the
    # rule would delete paths routed deliberately by the
    # priority-membership-suppression filter.
    labels = [str(node or "").strip() for node in nodes]
    canonical_labels = [canonical_label(label) if label else "" for label in labels]
    # The object kind and SID of each node, read from the identity the record's
    # steps carry (``source_*`` of step i is node i, ``target_*`` of the last step
    # is the last node). A route whose ORIGIN is a group holds that group and the
    # broad populations it sits inside (``redundant_memberof_hops``).
    node_kinds, node_sids = _record_node_kinds_and_sids(record, len(nodes))
    if snapshot_kind_and_sid is not None:
        # The membership snapshot is the authority; the step identity fills what
        # it does not name.
        for node_index, label in enumerate(labels):
            if not label:
                continue
            kind, sid = snapshot_kind_and_sid(label)
            if kind:
                node_kinds[node_index] = kind
            if sid:
                node_sids[node_index] = sid
    steps_list = record.get("steps")
    entry_details = (
        steps_list[0].get("details")
        if isinstance(steps_list, list)
        and steps_list
        and isinstance(steps_list[0], dict)
        else None
    )

    def _groups_of(index: int) -> set[str]:
        label = labels[index]
        if index == 0 and not is_membership_principal(label):
            return group_ancestors_by_label(label) if group_ancestors_by_label else set()
        return principal_group_closure_by_label(label)

    redundant_hops = list(
        attack_graph_core.redundant_memberof_hops(
            rels,
            gate_relations,
            node_count=len(nodes),
            is_principal=lambda index: bool(labels[index])
            and is_membership_principal(labels[index]),
            principal_key=lambda index: canonical_labels[index],
            group_key=lambda index: canonical_labels[index],
            groups_of=_groups_of,
            is_group=lambda index: node_kinds[index] == "group",
            sid_of=lambda index: node_sids[index],
            entry_proven_credential_less=notes_are_unauthenticated_reachable(
                entry_details
            ),
            members_read=lambda index: bool(
                snapshot_members_were_read is not None
                and labels[index]
                and snapshot_members_were_read(labels[index])
            ),
        )
    )
    redundant_memberof_indices = [hop.index for hop in redundant_hops]

    if not redundant_memberof_indices:
        return record
    # How the route was shown to already hold the group (directory membership,
    # SID containment, or a built-in group's Windows default); every part of the
    # cut route records it.
    cut_basis = redundant_hops[0].basis

    # The path contains a redundant MemberOf hop. The route is cut there into
    # its two parts, and BOTH are kept:
    #
    #   ... → SRC →MemberOf(redundant)→ GROUP → <tail> → <terminal>
    #   \_______ prefix ______/          \________ reopened ________/
    #
    # * the PREFIX, up to the principal before the redundant hop (``USER1 →
    #   ForceChangePassword → USER2``): how the route reached that principal;
    # * the route REOPENED at the group (``GROUP → <tail> → <terminal>``): what
    #   holding the group gives, which the route already held before the hop.
    #
    # This rule does not decide which part matters more. The later stages are the
    # single source of that (the listing's target filter, containment, dedup and
    # the prefix / contextual-suffix filters): they drop a part another route
    # already shows or that does not end at the listing's target.
    first_redundant = redundant_memberof_indices[0]

    def _prefix_record(reason: str) -> dict[str, Any] | None:
        """The route up to the principal BEFORE the first redundant hop."""
        truncated_nodes = list(nodes)[: first_redundant + 1]
        truncated_rels = list(rels)[:first_redundant]

        if not truncated_rels:
            # Nothing actionable in the truncated path.
            return None

        truncated = dict(record)
        # The truncated record no longer ends at the Domain object its "also
        # reaches" note was computed for, so the note does not travel with it.
        truncated.pop(attack_graph_core.ALSO_REACHES_DOMAINS_KEY, None)
        truncated["nodes"] = truncated_nodes
        truncated["relations"] = truncated_rels
        truncated["_exact_signature"] = (
            _string_tuple([str(n) for n in truncated_nodes]),
            _string_tuple([str(r) for r in truncated_rels]),
        )
        # The prefix ends at the principal before the hop, not at the route's
        # terminal: nothing stamped from that terminal may travel with it.
        mark_terminal_rewritten(truncated)
        if "length" in truncated:
            truncated["length"] = sum(
                1
                for rel in truncated_rels
                if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
            )
        # Preserve source/target: source stays the same, target is now the node
        # just before the first redundant hop.
        if "target" in truncated and len(truncated_nodes) > 1:
            truncated["target"] = truncated_nodes[-1]
        # Slice steps to match the truncated relations so the execution router
        # has the correct step list.  If there are no original steps, build
        # minimal ones from nodes+relations so the router can proceed.
        orig_steps = record.get("steps")
        if isinstance(orig_steps, list) and orig_steps:
            truncated_steps = list(orig_steps)[:first_redundant]
            # Re-number steps sequentially after slicing.
            for i, s in enumerate(truncated_steps, start=1):
                if isinstance(s, dict):
                    s = dict(s)
                    s["step"] = i
                    truncated_steps[i - 1] = s
            truncated["steps"] = truncated_steps
        else:
            # Build minimal step dicts from the truncated nodes/relations.
            truncated["steps"] = [
                {
                    "step": i + 1,
                    "action": str(truncated_rels[i]),
                    "from": str(truncated_nodes[i]),
                    "to": str(truncated_nodes[i + 1]),
                    "status": record.get("status", "theoretical"),
                }
                for i in range(len(truncated_rels))
                if i + 1 < len(truncated_nodes)
            ]
        _meta = truncated.get("meta")
        if not isinstance(_meta, dict):
            _meta = {}
            truncated["meta"] = _meta
        _meta.setdefault("full_length", record.get("length"))
        _meta["minimized"] = True
        _meta["minimized_reason"] = reason
        _meta["minimized_start_label"] = str(truncated_nodes[0])
        _meta[REDUNDANT_MEMBEROF_BASIS_META_KEY] = cut_basis
        return truncated

    def _reopened_record() -> dict[str, Any] | None:
        """The route re-rooted at the group the redundant hop joins."""
        group_index = first_redundant + 1
        if group_index >= len(nodes) - 1 or group_index > len(rels):
            # No actionable tail beyond the group — nothing to preserve.
            return None
        stripped = dict(record)
        stripped_nodes = list(nodes)[group_index:]
        stripped_rels = list(rels)[group_index:]
        if len(stripped_nodes) < 2 or not stripped_rels:
            return None
        stripped["nodes"] = stripped_nodes
        stripped["relations"] = stripped_rels
        stripped["_exact_signature"] = (
            _string_tuple([str(n) for n in stripped_nodes]),
            _string_tuple([str(r) for r in stripped_rels]),
        )
        if "length" in stripped:
            stripped["length"] = sum(
                1
                for rel in stripped_rels
                if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
            )
        if "source" in stripped:
            stripped["source"] = str(stripped_nodes[0])
        if "target" in stripped:
            stripped["target"] = str(stripped_nodes[-1])
        orig_steps = record.get("steps")
        if isinstance(orig_steps, list) and orig_steps:
            stripped_steps = [
                dict(s) for s in orig_steps[group_index:] if isinstance(s, dict)
            ]
            for i, s in enumerate(stripped_steps, start=1):
                s["step"] = i
            stripped["steps"] = stripped_steps
        else:
            stripped["steps"] = [
                {
                    "step": i + 1,
                    "action": str(stripped_rels[i]),
                    "from": str(stripped_nodes[i]),
                    "to": str(stripped_nodes[i + 1]),
                    "status": record.get("status", "theoretical"),
                }
                for i in range(len(stripped_rels))
                if i + 1 < len(stripped_nodes)
            ]
        _meta = stripped.get("meta")
        if not isinstance(_meta, dict):
            _meta = {}
            stripped["meta"] = _meta
        _meta.setdefault("full_length", record.get("length"))
        _meta["minimized"] = True
        _meta["minimized_reason"] = "strip_to_group_redundant_memberof"
        _meta["minimized_start_label"] = str(stripped_nodes[0])
        _meta[REDUNDANT_MEMBEROF_BASIS_META_KEY] = cut_basis
        return stripped

    prefix = _prefix_record(
        "truncate_redundant_memberof"
        if preserve_source
        else "prefix_before_redundant_memberof"
    )
    # In single-principal scopes the queried source is fixed and must be kept:
    # never re-root at a group (which would orphan the source). Only the
    # source-preserving prefix remains — the tail is reachable in the holistic
    # domain-scope view, not in a "what can <this principal> do" query.
    if preserve_source:
        return prefix
    reopened = _reopened_record()
    if reopened is None:
        return prefix
    if prefix is not None and preserved_prefixes is not None:
        preserved_prefixes.append(prefix)
    return reopened


def _minimize_display_record_by_repeated_labels(
    record: dict[str, Any],
) -> dict[str, Any]:
    nodes = record.get("nodes")
    rels = record.get("relations")
    if not isinstance(nodes, list) or not isinstance(rels, list) or len(nodes) <= 1:
        return record

    lowered_nodes = [str(node or "").strip().lower() for node in nodes]
    if len(lowered_nodes) == len(set(lowered_nodes)):
        return record

    # Self-loop transparency: a self-loop step (from == to — the DumpLSA /
    # DumpLSASS / ScheduledTask / XpCmdshell in-place overlays; DumpDPAPI and
    # DumpSAM are NOT among them, they are lateral follow-ups emitting a
    # different principal per the access-followups SSOT) renders as two CONSECUTIVE
    # identical node labels (``X → DumpLSA → X``). The only way two adjacent
    # node labels are equal is a self-loop, and a self-loop is an in-place
    # context upgrade, NOT a loop back to an already-visited node. It must not
    # count as a repeat — otherwise a legitimate chain like
    #   adscan → … → ReadLAPSPassword → BRAAVOS$ → DumpLSA → BRAAVOS$ → ADCSESC7 → DA
    # is stripped to ``BRAAVOS$ → ADCSESC7 → DA`` and wrongly re-sourced at the
    # computer. Collapse consecutive-identical runs, detect genuine (non-adjacent)
    # repeats on that view, then map the strip point back to the original index.
    collapsed_to_original: list[int] = []
    for idx, label in enumerate(lowered_nodes):
        if collapsed_to_original and lowered_nodes[collapsed_to_original[-1]] == label:
            collapsed_to_original[-1] = (
                idx  # extend the self-loop run; keep its last index
            )
        else:
            collapsed_to_original.append(idx)
    collapsed_labels = [lowered_nodes[i] for i in collapsed_to_original]
    if len(collapsed_labels) == len(set(collapsed_labels)):
        # Every repetition was a self-loop run — no genuine loop to minimize.
        return record

    last_seen: dict[str, int] = {}
    for cpos, label in enumerate(collapsed_labels):
        if not label:
            continue
        last_seen[label] = cpos

    # Find the latest collapsed position that repeats some earlier label.
    start_cpos = 0
    for cpos, label in enumerate(collapsed_labels):
        if not label:
            continue
        last_cpos = last_seen.get(label, cpos)
        if last_cpos > cpos:
            start_cpos = max(start_cpos, last_cpos)

    if start_cpos <= 0:
        return record

    # The genuine repeat to collapse is the label at ``start_cpos``. Find its
    # first and last ORIGINAL occurrence.
    repeated_label = collapsed_labels[start_cpos]
    orig_positions = [i for i, lbl in enumerate(lowered_nodes) if lbl == repeated_label]
    first_index = orig_positions[0]
    last_index = orig_positions[-1]
    if first_index >= last_index:
        return record

    # Context-aware guard: a re-arrival at the repeated node via an ACCESS edge
    # (CanPSRemote / CanRDP / AdminTo / SQLAdmin …) from a DIFFERENT principal is
    # a privilege change (e.g. ``BRAAVOS$`` as the user vs. as a dumped admin),
    # NOT a redundant loop — keep the path whole. Control edges (GenericAll, …)
    # are always collapsible: re-controlling an already-controlled node is
    # redundant regardless of which principal does it.
    incoming_rel = (
        str(rels[last_index - 1] or "").strip().lower() if last_index >= 1 else ""
    )
    accessor_last = lowered_nodes[last_index - 1] if last_index >= 1 else ""
    accessor_first = lowered_nodes[first_index - 1] if first_index >= 1 else ""
    if (
        incoming_rel in _ACCESS_CAPABILITY_RELATIONS
        and accessor_last
        and accessor_last != accessor_first
    ):
        return record

    # Excise the middle loop, preserving the scoped origin → X prefix.
    return _excise_display_record_loop(
        record,
        first_index=first_index,
        last_index=last_index,
        reason="repeated_node_label",
    )


def _minimize_display_record_by_leading_memberof(
    record: dict[str, Any],
) -> dict[str, Any]:
    """Strip a leading ``X → MemberOf → GROUP`` prefix (domain scope only).

    When the very first relationship in a path is MemberOf, the path starts
    with a principal's own group membership pivot.  In domain-wide scope all
    members of that group share this path, so stripping the leading principal
    produces a cleaner group-level display::

        ADSCAN → MemberOf → DOMAIN USERS → ADCSESC3 → TARGET
        → DOMAIN USERS → ADCSESC3 → TARGET

    This is intentionally restricted to cases where ``rels[0] == "MemberOf"``
    so that mid-path pivots like ``ATTACKER → GenericAll → USER2 → MemberOf →
    GROUP → ATTACK`` (where GenericAll is rels[0]) are unaffected.
    """
    nodes = record.get("nodes")
    rels = record.get("relations")
    if (
        isinstance(nodes, list)
        and isinstance(rels, list)
        and rels
        and len(nodes) >= 3
        and str(rels[0] or "").strip().lower() == "memberof"
        # Evidence-preservation: never relabel away a proven no-credential entry
        # (the synthetic ``Unauthenticated`` step 0 is the path's headline). Gated
        # on the flag — byte-identical for every other record.
        and not _record_leading_step_is_unauthenticated(record)
    ):
        return _strip_display_record_prefix(
            record, start_node_index=1, reason="leading_memberof"
        )
    return record


def filter_shortest_paths_for_principals(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Keep one representative record per terminal triple PER COMPARABLE TIER LANE.

    Tier-aware de-dup (F3). The group key is the terminal triple
    ``(terminal_from, terminal_rel, terminal_to)`` combined with the tier lane
    (``comparability_key``). Records that are tier-INCOMPARABLE for the same
    terminal triple (different lanes — e.g. os/admin vs mssql) therefore land in
    SEPARATE groups and BOTH survive. WITHIN a group (same triple + same lane) the
    tier-DOMINANT record is kept (``tier_dominates``); ties (equal tier) break by
    min ``length`` — the original tier-blind behavior. A higher-tier record always
    wins over a shorter lower-tier one in the same lane, so a stronger standing on
    a terminal is never shadowed by a shorter weaker path to it.
    """
    if len(records) <= 1:
        return records

    # Per group: (best_length, best_idx, best_tier). best_tier is the tier of the
    # currently-kept record, used to decide tier dominance against challengers.
    best_by_key: dict[
        tuple[str, str, str, tuple[str, ...]], tuple[int, int, TargetTier]
    ] = {}
    for idx, record in enumerate(records):
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list) or not nodes:
            continue
        terminal_rel = ""
        terminal_idx = None
        for rel_idx in range(len(rels) - 1, -1, -1):
            if str(rels[rel_idx] or "").strip().lower() in _CONTEXT_RELATIONS_LOWER:
                continue
            terminal_rel = str(rels[rel_idx])
            terminal_idx = rel_idx
            break
        if terminal_idx is None:
            continue
        if terminal_idx + 1 >= len(nodes):
            continue
        terminal_from = str(nodes[terminal_idx]).lower()
        terminal_to = str(nodes[terminal_idx + 1]).lower()
        length = record.get("length")
        if not isinstance(length, int):
            length = sum(
                1
                for rel in rels
                if str(rel or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER
            )
        # Precondition: stamp_records_target_tier() must have been called on this
        # list (both compute_display_paths_for_* callers do, immediately before
        # this filter). The fallback in target_tier_from_record lacks
        # label_to_node and degrades domain-node classification to name-only
        # heuristics, which could mis-key a domain terminal into the wrong lane.
        tier = target_tier_from_record(record)
        key = (terminal_from, terminal_rel, terminal_to, comparability_key(tier))
        existing = best_by_key.get(key)
        if existing is None:
            best_by_key[key] = (length, idx, tier)
            continue
        existing_length, _existing_idx, existing_tier = existing
        # Same triple + same lane → comparable. Keep the strictly tier-dominant
        # record; on equal tier fall back to the original min-length tie-break.
        challenger_dominates = tier_dominates(tier, existing_tier)
        incumbent_dominates = tier_dominates(existing_tier, tier)
        if challenger_dominates and not incumbent_dominates:
            best_by_key[key] = (length, idx, tier)
        elif incumbent_dominates and not challenger_dominates:
            continue  # incumbent strictly stronger — keep it regardless of length
        elif length < existing_length:
            # Equal tier (mutual dominance) — original behavior: shortest wins.
            best_by_key[key] = (length, idx, tier)

    if not best_by_key:
        return records

    keep_indices = {idx for _, idx, _ in best_by_key.values()}
    return [record for idx, record in enumerate(records) if idx in keep_indices]


def apply_nondomain_display_listing_collapse(
    records: list[dict[str, Any]],
    *,
    graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    scope: str,
    target: str = "highvalue",
    target_mode: str = "object",
    owned_labels: frozenset[str] | None = None,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    principal_count: int = 1,
    affected_metadata_fn: Callable[
        [list[dict[str, Any]]], list[dict[str, Any]]
    ]
    | None = None,
    classify: bool = True,
    notify_stages: bool = False,
) -> list[dict[str, Any]]:
    """Collapse a non-domain (owned/user/principals) display-path listing — THE SSOT.

    This is the ONE shell-free skeleton of the non-domain path-SET collapse. It is
    the single authoritative implementation consumed by BOTH surfaces, so the two
    can never diverge:

    * the CLI service pipeline (``attack_graph_service._apply_local_postprocessing_pipeline``)
      DELEGATES its non-domain path-SET stages to this function — it no longer owns
      a second copy of the collapse — then layers only its shell-only metadata
      (annotation, decoration) on top;
    * the web CTEM (which calls the core compute directly, with no shell) routes
      every non-domain fallback result through it
      (``compute_display_paths_with_fallback._collapse_nondomain``).

    Before this SSOT, the web rendered these scopes UNCOLLAPSED (~15× the CLI count
    on a dense graph) because the service pipeline never ran on that surface.

    Stages (the service's shell-free, path-SET-affecting stages, in order):
    scope-filter → terminal-MemberOf trim (target all/lowpriv) → owned-terminal
    filter → minimize (scope/principal_count-aware leading-MemberOf) → exact-key
    dedup → affected-user metadata (filter_empty) → tier stamps → tier-descent prune
    → containment collapse (``filter_contained_paths_for_domain_listing``) →
    trailing-contextual dedup (6c) → prefix-dominated elimination (6b).

    Shell-only concerns stay with the CALLER and are INJECTED where they affect this
    skeleton's decisions, by dependency inversion (the module never imports
    ``attack_graph_service``):

    * ``affected_metadata_fn`` — the CLI passes its shell affected-user annotator
      (``_apply_affected_user_metadata``), so the containment filter sees the SAME
      affected counts the CLI always computed (byte-identical SET). The web leaves
      it ``None`` → the core :func:`apply_affected_user_metadata` is used. The two
      differ only in shell-side metadata enrichment, never in the row SET.
    * ``classify`` — when ``True`` (the web default) the path-based compromise class
      is stamped here. The CLI passes ``False`` because it runs the richer stage-7
      (``_annotate_record_target_priority`` THEN ``apply_path_based_classification``,
      in that order) itself AFTER this call — stamping here would be overwritten.
    * ``notify_stages`` — when ``True`` (the CLI) each stage boundary emits the
      ``[local-pipeline] stage <label>`` debug line + ``attack_path_progress``
      notification the CLI pipeline used to emit inline, so the attack-paths-debug
      per-stage counts keep working for non-domain scopes.

    The operation is IDEMPOTENT (running it again removes nothing). ``domain`` scope
    is NOT routed here — it has its own ``filter_domain_listing_paths`` skeleton
    (terminal + tier collapse key), applied once in the domain core and the service
    domain branch (the same shared function, so those two cannot diverge either).
    """
    if not records:
        return records

    # Normalize owned labels once here so every caller may pass RAW labels (the web
    # boundary needs no private normalizer import). Idempotent, so a caller that
    # already normalized (the CLI) is unaffected.
    if owned_labels:
        owned_labels = frozenset(_normalize_account(str(x)) for x in owned_labels)

    _stage_mark = [time.monotonic()]

    def _stage(label: str, current: list[dict[str, Any]]) -> None:
        if not notify_stages:
            return
        now = time.monotonic()
        print_info_debug(
            f"[local-pipeline] stage {label}: {now - _stage_mark[0]:.3f}s "
            f"(records={len(current)})"
        )
        _stage_mark[0] = now
        attack_path_progress.notify_stage(label, len(current))

    label_to_node = attack_graph_core.build_snapshot_label_to_node(
        snapshot, base_graph=graph
    )
    target_mode_norm = str(target_mode or "object").strip().lower()
    if display_friendly is None:
        display_friendly = target_mode_norm != "object"

    # Stage 1: the input. (No route ends on the legacy "Collectable Computers"
    # scope node: ``is_traversable_attack_edge`` never admits an edge into it.)
    _stage("input+scope-filter", records)

    # Stage 2: non-terminal MemberOf trim (mirrors BH CE; target all/lowpriv only).
    if target in {"all", "lowpriv"}:
        except_hv = target == "all"
        trimmed_kept: list[dict[str, Any]] = []
        for rec in records:
            rels = rec.get("relations") or rec.get("rels") or []
            if str(rels[-1] if rels else "").strip().lower() != "memberof":
                trimmed_kept.append(rec)
                continue
            if except_hv:
                tgt_node = label_to_node.get(str(rec.get("target") or "")) or {}
                if attack_graph_core._node_is_effectively_high_value(tgt_node):  # noqa: SLF001
                    trimmed_kept.append(rec)
                    continue
            trimmed = attack_graph_core.trim_trailing_memberof_edges(
                rec, label_to_node=label_to_node, except_hv=except_hv
            )
            if trimmed is not None:
                trimmed_kept.append(trimmed)
        records = trimmed_kept

    # Stage 2b: owned-terminal filter — drop paths ending at an owned principal.
    if owned_labels and scope != "domain" and not allow_owned_terminal_target:
        records = [
            rec
            for rec in records
            if _normalize_account(str(rec.get("target") or "")) not in owned_labels
        ]
    _stage("terminal-memberof", records)

    # Stage 3: minimize (scope/principal_count-aware — enables leading-MemberOf strip
    # for multi-principal listings, matching the service call exactly).
    records = minimize_display_paths(
        records,
        domain=domain,
        snapshot=snapshot,
        scope=scope,
        principal_count=principal_count,
    )
    _stage("minimize", records)

    # Stage 4: exact-key safety-net dedup.
    seen: set[Any] = set()
    deduped: list[dict[str, Any]] = []
    for rec in records:
        key = attack_graph_core.display_record_signature(rec)
        if key not in seen:
            seen.add(key)
            deduped.append(rec)
    records = deduped
    _stage("dedup", records)

    # Stage 5: affected-user metadata. The CLI injects its shell annotator
    # (``_apply_affected_user_metadata``) so the containment filter below sees the
    # SAME affected counts the CLI always computed (byte-identical SET); the web
    # leaves ``affected_metadata_fn`` None → the core annotator. Either way
    # ``filter_empty`` prunes the empty-affected rows minimize's source rewrite can
    # create; the shell fallbacks only enrich metadata, never change the SET.
    if affected_metadata_fn is not None:
        records = affected_metadata_fn(records)
    else:
        records = apply_affected_user_metadata(
            records, graph=graph, domain=domain, snapshot=snapshot, filter_empty=True
        )
    if not records:
        return records
    _stage("annotate-affected-users", records)

    # Stage 6: tier stamps + tier-descent noise prune, then the containment collapse.
    # A route a rule cut short is judged by its own terminal first.
    restamp_rewritten_terminals(records, label_to_node)
    stamp_records_target_tier(records, label_to_node=label_to_node)
    stamp_records_domain_compromise_tier(records, label_to_node=label_to_node)
    records = apply_tier_descent_prune(records, label_to_node)
    if not display_friendly:
        records, _ = attack_graph_core.filter_contained_paths_for_domain_listing(
            records, keep_shortest=True, preserve_prefix_paths=True
        )
    elif target_mode_norm in {"tier0", "impact"}:
        records, _ = attack_graph_core.filter_contained_paths_for_domain_listing(
            records,
            keep_shortest=True,
            is_hv_terminal=lambda rec: attack_graph_core.record_terminal_is_hv(
                rec, label_to_node
            ),
            preserve_prefix_paths=True,
        )
    else:
        records, _ = attack_graph_core.filter_contained_paths_for_domain_listing(
            records, keep_shortest=False
        )
    _stage("contained-filter", records)

    # Stage 6c/6b: trailing-contextual dedup then prefix-dominated elimination.
    records, _ = attack_graph_core.deduplicate_trailing_contextual_suffix_paths(records)
    _stage("contextual-dedup-6c", records)
    records, _ = attack_graph_core.filter_prefix_paths_dominated_by_super_path(records)
    _stage("prefix-dominated-6b", records)

    # The listing's target, applied again after every rule that rewrites a
    # route (a route cut at a redundant MemberOf leaves a prefix whose terminal
    # the search never judged).
    records = attack_graph_core.enforce_listing_target(
        records, target=target, target_mode=target_mode, label_to_node=label_to_node
    )

    # Path-based compromise-class stamp (display metadata). The web stamps it here
    # (``classify`` default True) so its CTEM reads the same class the CLI does; the
    # CLI passes ``classify=False`` and runs its own stage-7 (annotate THEN classify,
    # in that order) after this call, so stamping here would only be overwritten.
    if not classify:
        return records
    for rec in records:
        target_lookup_label = str(
            rec.get("terminal_target_label") or rec.get("target") or ""
        )
        tgt_node = label_to_node.get(target_lookup_label) or {}
        apply_path_based_classification(rec, tgt_node, target_mode=target_mode)

    return records


def _inject_memberof_edges_from_snapshot(
    runtime_graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    *,
    principal_node_ids: set[str],
    recursive: bool,
    node_id_by_label: dict[str, str] | None = None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None = None,
) -> int:
    if not snapshot:
        return 0

    nodes_map = runtime_graph.get("nodes")
    edges = runtime_graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return 0

    existing: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != "MemberOf":
            continue
        existing.add((str(edge.get("from") or ""), str(edge.get("to") or "")))

    user_to_groups = (
        snapshot.get("user_to_groups") if isinstance(snapshot, dict) else {}
    )
    computer_to_groups = (
        snapshot.get("computer_to_groups") if isinstance(snapshot, dict) else {}
    )
    group_to_parents = (
        snapshot.get("group_to_parents") if isinstance(snapshot, dict) else {}
    )
    ancestor_cache: dict[str, set[str]] = {}
    resolved_node_id_by_label = (
        node_id_by_label
        or _build_node_id_index_by_canonical_label(
            runtime_graph,
            domain=domain,
        )
    )

    injected = 0
    # Iterate in a TOTAL order (sorted ids, then sorted group labels below), never
    # in set order: this loop appends edges and may mint group nodes, and the
    # node/edge insertion order is the DFS source and adjacency order, so a
    # set-ordered walk made the computed paths a function of PYTHONHASHSEED.
    for node_id in sorted(principal_node_ids):
        node = nodes_map.get(node_id)
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer"}:
            continue
        label = _canonical_membership_label(domain, _canonical_node_label(node))
        if not label:
            continue

        direct_groups: list[str] = []
        if kind == "User" and isinstance(user_to_groups, dict):
            direct_groups = user_to_groups.get(label, []) or []
        elif kind == "Computer" and isinstance(computer_to_groups, dict):
            direct_groups = computer_to_groups.get(label, []) or []
        if not isinstance(direct_groups, list):
            continue

        group_labels: set[str] = set()
        cached_recursive_groups = (
            recursive_groups_by_principal.get(label, ())
            if recursive and recursive_groups_by_principal
            else ()
        )
        if cached_recursive_groups:
            group_labels.update(cached_recursive_groups)
        else:
            for group in direct_groups:
                group_label = _canonical_membership_label(domain, group)
                if not group_label:
                    continue
                group_labels.add(group_label)
                if recursive:
                    parents = _expand_group_ancestors(
                        domain, group_label, group_to_parents, ancestor_cache
                    )
                    group_labels.update(parents)

        for group_label in sorted(group_labels):
            gid = _ensure_group_node_id(
                runtime_graph,
                domain=domain,
                label=group_label,
                node_id_by_label=resolved_node_id_by_label,
            )
            if not gid:
                continue
            key = (node_id, gid)
            if key in existing:
                continue
            edges.append(
                {
                    "from": node_id,
                    "to": gid,
                    "relation": "MemberOf",
                    "edge_type": "runtime",
                    "status": "discovered",
                    "notes": {"edge": "runtime"},
                }
            )
            existing.add(key)
            injected += 1

    return injected


def _build_attack_potential_node_ids(
    graph: dict[str, Any],
    *,
    domain: str | None = None,
    snapshot: dict[str, Any] | None = None,
) -> set[str]:
    """Return the set of node_ids that have at least one non-context outgoing edge.

    Used to pre-filter principals before running the DFS: any principal whose
    node_id is NOT in this set can never produce an attack path, so the DFS
    call (and the entire post-processing pipeline) can be skipped entirely.

    When a membership snapshot is available, principals with direct snapshot
    group memberships are also considered attack-capable because the runtime
    pipeline may inject ``MemberOf`` edges for them before DFS execution.

    Cost: O(E) single pass over edges plus an optional O(V) snapshot-aware pass
    over graph nodes — computed once per principals batch.
    """
    result: set[str] = set()
    context_reverse: dict[str, set[str]] = {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip().lower()
        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        if relation in _CONTEXT_RELATIONS_LOWER:
            if from_id and to_id:
                context_reverse.setdefault(to_id, set()).add(from_id)
            continue
        if from_id:
            result.add(from_id)

    if result and context_reverse:
        stack = list(result)
        while stack:
            target_id = stack.pop()
            for source_id in context_reverse.get(target_id, ()):
                if source_id in result:
                    continue
                result.add(source_id)
                stack.append(source_id)

    if not snapshot or not domain:
        return result

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return result

    user_to_groups = snapshot.get("user_to_groups")
    computer_to_groups = snapshot.get("computer_to_groups")
    if not isinstance(user_to_groups, dict) and not isinstance(
        computer_to_groups, dict
    ):
        return result

    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer"}:
            continue
        canonical_label = _canonical_membership_label(
            domain,
            _canonical_node_label(node),
        )
        if not canonical_label:
            continue
        direct_groups: list[str] = []
        if kind == "User" and isinstance(user_to_groups, dict):
            direct_groups = user_to_groups.get(canonical_label, []) or []
        elif kind == "Computer" and isinstance(computer_to_groups, dict):
            direct_groups = computer_to_groups.get(canonical_label, []) or []
        if isinstance(direct_groups, list) and direct_groups:
            result.add(str(node_id))
    return result


def compute_display_paths_for_domain(
    graph: dict[str, Any],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    expand_terminal_memberships: bool = True,
    start_node_ids: set[str] | None = None,
    materialized_artifacts: dict[str, Any] | None = None,
    keep_longest: bool = True,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute the domain-scope display paths over ``graph``.

    ``enumeration_cap`` bounds DISCOVERY: the DFS stops after that many raw
    candidate routes, before any collapse or filter runs, so it is a resource
    bound and never a "top N" (post-processing routinely discards the capped
    candidates). It is reported through :func:`track_enumeration_truncation`.
    A cap on the listing a user sees is the service layer's ``max_paths``,
    applied to the final ordered listing.
    """
    pipeline_started_at = time.monotonic()
    runtime_graph: dict[str, Any] = dict(graph)
    runtime_graph["nodes"] = dict(
        graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    )
    runtime_graph["edges"] = list(
        graph.get("edges") if isinstance(graph.get("edges"), list) else []
    )

    if (
        expand_terminal_memberships
        and snapshot
        and not _graph_has_persisted_memberships(runtime_graph)
        and not _graph_has_materialized_terminal_memberships(runtime_graph)
    ):
        candidate_to_ids: set[str] = set()
        for edge in runtime_graph["edges"]:
            if not isinstance(edge, dict):
                continue
            if (
                str(edge.get("relation") or "") == "MemberOf"
                and str(edge.get("edge_type") or "") == "runtime"
            ):
                continue
            to_id = str(edge.get("to") or "")
            if to_id:
                candidate_to_ids.add(to_id)
        _inject_memberof_edges_from_snapshot(
            runtime_graph,
            domain,
            snapshot,
            principal_node_ids=candidate_to_ids,
            recursive=True,
            node_id_by_label=(
                materialized_artifacts.get("node_id_by_label")
                if isinstance(materialized_artifacts, dict)
                else None
            ),
            recursive_groups_by_principal=(
                materialized_artifacts.get("recursive_groups_by_principal")
                if isinstance(materialized_artifacts, dict)
                else None
            ),
        )

    mode = attack_graph_core.normalize_target_mode(target_mode)
    # Layer 3: node-ids of the collapse choke points (>1-member MemberOf target
    # groups) for the choke-point-rooted DFS.  Built from the SAME counts index
    # and SAME canonical label that ``collapse_memberof_prefixes`` uses below, so
    # the DFS suppresses exactly the leading-MemberOf prefixes the collapse would
    # strip — byte-identical output, the duplicates simply never generated.
    chokepoint_group_ids: set[str] | None = None
    _chokepoint_counts, _ = build_group_membership_index(
        snapshot, domain, principal_labels=None, sample_limit=0
    )
    if _chokepoint_counts:
        chokepoint_group_ids = set()
        for nid, node in (runtime_graph.get("nodes") or {}).items():
            if not isinstance(node, dict):
                continue
            clabel = _canonical_membership_label(domain, str(node.get("label") or nid))
            if clabel and _chokepoint_counts.get(clabel, 0) > 1:
                chokepoint_group_ids.add(str(nid))
    unfiltered_started_at = time.monotonic()
    unfiltered = attack_graph_core.compute_display_paths_for_domain_unfiltered(
        runtime_graph,
        max_depth=max_depth,
        max_paths=enumeration_cap,
        target=target,
        target_mode=mode,
        start_node_ids=start_node_ids,
        chokepoint_group_ids=chokepoint_group_ids,
        force_perterminal=force_perterminal,
    )
    _log_phase_timing(
        scope="domain",
        phase="compute_display_paths_for_domain_unfiltered",
        started_at=unfiltered_started_at,
        records=unfiltered,
    )
    _note_raw_enumeration(len(unfiltered), enumeration_cap)
    # Re-expand gen-time-collapsed pivots at the RAW record boundary — before any
    # collapse/minimise — so every downstream stage sees the identical full set it
    # would in an OFF run. The RAM/OOM win is the SMALLER list the DFS held (see
    # _build_interchangeable_pivot_suppression); byte-identity is preserved because
    # the collapsed set is re-expanded here, ahead of minimisation.
    unfiltered = maybe_reexpand_gentime_collapsed_pivots(
        unfiltered, graph=runtime_graph
    )
    collapsed_started_at = time.monotonic()
    collapsed = collapse_memberof_prefixes(
        unfiltered,
        domain,
        snapshot,
        principal_labels=None,
        sample_limit=0,
    )
    _log_phase_timing(
        scope="domain",
        phase="collapse_memberof_prefixes",
        started_at=collapsed_started_at,
        records=collapsed,
    )
    wellknown_dedup_started_at = time.monotonic()
    collapsed = suppress_wellknown_start_duplicates_of_unauthenticated_entry(
        collapsed, runtime_graph
    )
    _log_phase_timing(
        scope="domain",
        phase="suppress_wellknown_start_duplicates_of_unauthenticated_entry",
        started_at=wellknown_dedup_started_at,
        records=collapsed,
    )
    minimized_started_at = time.monotonic()
    minimized = minimize_display_paths(collapsed, domain=domain, snapshot=snapshot)
    _log_phase_timing(
        scope="domain",
        phase="minimize_display_paths",
        started_at=minimized_started_at,
        records=minimized,
    )
    pivot_collapsed_started_at = time.monotonic()
    minimized = collapse_sibling_pivot_paths(minimized, graph=runtime_graph)
    _log_phase_timing(
        scope="domain",
        phase="collapse_sibling_pivot_paths",
        started_at=pivot_collapsed_started_at,
        records=minimized,
    )
    annotated_started_at = time.monotonic()
    annotated = apply_affected_user_metadata(
        minimized,
        graph=runtime_graph,
        domain=domain,
        snapshot=snapshot,
        filter_empty=True,
        drop_accountless_group_origins=True,
    )
    _log_phase_timing(
        scope="domain",
        phase="apply_affected_user_metadata",
        started_at=annotated_started_at,
        records=annotated,
    )
    deduped_started_at = time.monotonic()
    deduped = dedupe_exact_display_paths(annotated)
    _log_phase_timing(
        scope="domain",
        phase="dedupe_exact_display_paths",
        started_at=deduped_started_at,
        records=deduped,
    )
    filtered_started_at = time.monotonic()
    # Domain scope returns the shortest HV-aware route to domain compromise by
    # default (most direct kill chain) via the shared single-source-of-truth helper;
    # keep_longest=True reverts to the legacy holistic longest view.
    # label_to_node keyed by label only — matches path_to_display_record's label()
    # and the principals pipeline's stamping (so tier classification is consistent).
    _l2n = {
        str(n.get("label") or nid): n
        for nid, n in (runtime_graph.get("nodes") or {}).items()
        if isinstance(n, dict)
    }
    # A route a rule cut short is judged by its own terminal, never by the one
    # the search stamped on the route it was cut from.
    restamp_rewritten_terminals(deduped, _l2n)
    filtered, _ = attack_graph_core.filter_domain_listing_paths(
        deduped,
        label_to_node=_l2n,
        keep_longest=keep_longest,
        # HV-scope filter: only a ``--target highvalue`` listing drops a non-HV dead-end
        # terminal (a ``--target all`` listing is meant to include non-HV terminals).
        restrict_to_hv_scope=(str(target) == "highvalue"),
    )
    _log_phase_timing(
        scope="domain",
        phase="filter_contained_paths_for_domain_listing",
        started_at=filtered_started_at,
        records=filtered,
    )
    # The well-known-group copy of an unauthenticated entry's route, judged on
    # the KEPT listing: minimisation can make a copy identical to its synthetic
    # twin only after the early pass ran.
    filtered = suppress_wellknown_start_duplicates_of_unauthenticated_entry(
        filtered, runtime_graph, ignore_trailing_context=True
    )
    # Engagement scope: a route that compromises an in-scope domain and then
    # leaves the scope is split at the boundary, so the in-scope segment counts
    # where it ends and the continuation is reported as reach beyond the scope.
    # Last, after every collapse, so no later rule re-derives the original route.
    filtered = split_routes_at_engagement_scope(filtered, label_to_node=_l2n)
    _log_phase_timing(
        scope="domain",
        phase="total_pipeline",
        started_at=pipeline_started_at,
        records=filtered,
    )
    return filtered


def compute_display_paths_for_start_node(
    graph: dict[str, Any],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    start_node_id: str,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    expand_start_memberships: bool = True,
    expand_terminal_memberships: bool = True,
    filter_shortest_paths: bool = True,
    materialized_artifacts: dict[str, Any] | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    pipeline_started_at = time.monotonic()
    runtime_graph: dict[str, Any] = dict(graph)
    runtime_graph["nodes"] = dict(
        graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    )
    runtime_graph["edges"] = list(
        graph.get("edges") if isinstance(graph.get("edges"), list) else []
    )

    has_persisted = _graph_has_persisted_memberships(runtime_graph)

    if expand_start_memberships and snapshot:
        if has_persisted:
            edges = runtime_graph["edges"]
            assert isinstance(edges, list)
            start_has_memberof = any(
                isinstance(edge, dict)
                and str(edge.get("from") or "") == start_node_id
                and str(edge.get("relation") or "") == "MemberOf"
                and (
                    str(edge.get("edge_type") or edge.get("type") or "") == "membership"
                    or (
                        isinstance(edge.get("notes"), dict)
                        and str(edge["notes"].get("source") or "")
                        == "derived_membership"
                    )
                )
                for edge in edges
            )
            if not start_has_memberof:
                _inject_memberof_edges_from_snapshot(
                    runtime_graph,
                    domain,
                    snapshot,
                    principal_node_ids={start_node_id},
                    recursive=False,
                    node_id_by_label=(
                        materialized_artifacts.get("node_id_by_label")
                        if isinstance(materialized_artifacts, dict)
                        else None
                    ),
                )
        else:
            _inject_memberof_edges_from_snapshot(
                runtime_graph,
                domain,
                snapshot,
                principal_node_ids={start_node_id},
                recursive=True,
                node_id_by_label=(
                    materialized_artifacts.get("node_id_by_label")
                    if isinstance(materialized_artifacts, dict)
                    else None
                ),
                recursive_groups_by_principal=(
                    materialized_artifacts.get("recursive_groups_by_principal")
                    if isinstance(materialized_artifacts, dict)
                    else None
                ),
            )

    if (
        expand_terminal_memberships
        and snapshot
        and not has_persisted
        and not _graph_has_materialized_terminal_memberships(runtime_graph)
    ):
        candidate_to_ids: set[str] = set()
        for edge in runtime_graph["edges"]:
            if not isinstance(edge, dict):
                continue
            if (
                str(edge.get("relation") or "") == "MemberOf"
                and str(edge.get("edge_type") or "") == "runtime"
            ):
                continue
            to_id = str(edge.get("to") or "")
            if to_id:
                candidate_to_ids.add(to_id)
        _inject_memberof_edges_from_snapshot(
            runtime_graph,
            domain,
            snapshot,
            principal_node_ids=candidate_to_ids,
            recursive=True,
            node_id_by_label=(
                materialized_artifacts.get("node_id_by_label")
                if isinstance(materialized_artifacts, dict)
                else None
            ),
            recursive_groups_by_principal=(
                materialized_artifacts.get("recursive_groups_by_principal")
                if isinstance(materialized_artifacts, dict)
                else None
            ),
        )

    mode = attack_graph_core.normalize_target_mode(target_mode)
    raw_started_at = time.monotonic()
    records = attack_graph_core.compute_display_paths_for_start_node(
        runtime_graph,
        start_node_id=start_node_id,
        max_depth=max_depth,
        max_paths=enumeration_cap,
        target=target,
        target_mode=mode,
        force_perterminal=force_perterminal,
    )
    _log_phase_timing(
        scope="start_node",
        phase="compute_display_paths_for_start_node",
        started_at=raw_started_at,
        records=records,
    )
    _note_raw_enumeration(len(records), enumeration_cap)

    # Raw checkpoint reflects the SMALLER DFS output (the OOM-relevant peak); the
    # re-expansion restores the full set immediately after, before minimisation,
    # so every downstream stage is byte-identical to an OFF run.
    _debug_paths_checkpoint(f"raw paths start_node_id={start_node_id}", records)
    records = maybe_reexpand_gentime_collapsed_pivots(records, graph=runtime_graph)
    minimized_started_at = time.monotonic()
    minimized_records = minimize_display_paths(
        records, domain=domain, snapshot=snapshot
    )
    _log_phase_timing(
        scope="start_node",
        phase="minimize_display_paths",
        started_at=minimized_started_at,
        records=minimized_records,
    )
    _debug_paths_checkpoint("after minimize_display_paths", minimized_records)
    pivot_collapsed_started_at = time.monotonic()
    minimized_records = collapse_sibling_pivot_paths(minimized_records, graph=runtime_graph)
    _log_phase_timing(
        scope="start_node",
        phase="collapse_sibling_pivot_paths",
        started_at=pivot_collapsed_started_at,
        records=minimized_records,
    )
    _debug_paths_checkpoint("after collapse_sibling_pivot_paths", minimized_records)
    annotated_started_at = time.monotonic()
    annotated = apply_affected_user_metadata(
        minimized_records,
        graph=runtime_graph,
        domain=domain,
        snapshot=snapshot,
        filter_empty=True,
    )
    _log_phase_timing(
        scope="start_node",
        phase="apply_affected_user_metadata",
        started_at=annotated_started_at,
        records=annotated,
    )
    _debug_paths_checkpoint("after apply_affected_user_metadata", annotated)
    if filter_shortest_paths:
        # Stamp per-record tier so the shortest-path filter is tier-aware.
        # Key by label only — must match path_to_display_record's label() and _build_snapshot_label_to_node.
        _l2n = {
            str(n.get("label") or nid): n
            for nid, n in (runtime_graph.get("nodes") or {}).items()
            if isinstance(n, dict)
        }
        restamp_rewritten_terminals(annotated, _l2n)
        stamp_records_target_tier(annotated, label_to_node=_l2n)
        filtered_started_at = time.monotonic()
        filtered = filter_shortest_paths_for_principals(annotated)
        _log_phase_timing(
            scope="start_node",
            phase="filter_shortest_paths_for_principals",
            started_at=filtered_started_at,
            records=filtered,
        )
        _log_phase_timing(
            scope="start_node",
            phase="total_pipeline",
            started_at=pipeline_started_at,
            records=filtered,
        )
        _debug_paths_checkpoint("after filter_shortest_paths_for_principals", filtered)
        return filtered
    _log_phase_timing(
        scope="start_node",
        phase="total_pipeline",
        started_at=pipeline_started_at,
        records=annotated,
    )
    return annotated


def compute_display_paths_for_user(
    graph: dict[str, Any],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    username: str,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    filter_shortest_paths: bool = True,
    materialized_artifacts: dict[str, Any] | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    start_node_id = _find_node_id_by_label(graph, username)
    if not start_node_id:
        return []
    return compute_display_paths_for_start_node(
        graph,
        domain=domain,
        snapshot=snapshot,
        start_node_id=start_node_id,
        max_depth=max_depth,
        enumeration_cap=enumeration_cap,
        target=target,
        target_mode=target_mode,
        filter_shortest_paths=filter_shortest_paths,
        materialized_artifacts=materialized_artifacts,
        force_perterminal=force_perterminal,
    )


def compute_display_paths_for_principals(
    graph: dict[str, Any],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    principals: list[str],
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    membership_sample_max: int = 3,
    target_mode: str = "object",
    filter_shortest_paths: bool = True,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    pipeline_started_at = time.monotonic()
    normalized_principals = [str(p or "").strip().lower() for p in principals]
    normalized_principals = [p for p in normalized_principals if p]
    if not normalized_principals:
        return []

    # --- Pre-filter: skip principals with no attack-relevant outgoing edges --
    # Build once O(E), then filter the principal list in O(P) before any DFS.
    attack_potential_ids = _build_attack_potential_node_ids(
        graph,
        domain=domain,
        snapshot=snapshot,
    )
    principals_with_potential = []
    for username in normalized_principals:
        node_id = _find_node_id_by_label(graph, username)
        if node_id and node_id in attack_potential_ids:
            principals_with_potential.append(username)
    skipped = len(normalized_principals) - len(principals_with_potential)
    if skipped:
        print_info_debug(
            f"[principals-dfs] pre-filter: skipped {skipped}/{len(normalized_principals)} "
            f"principals with no attack-relevant outgoing edges"
        )
    if not principals_with_potential:
        return []
    normalized_principals = principals_with_potential

    # --- Parallel principals DFS ---------------------------------------------
    # When ADSCAN_ATTACK_PATH_WORKERS != 0 and there are enough principals,
    # dispatch each principal's DFS to a separate worker process.  The graph
    # and snapshot are sent via the pool initializer (once per worker).
    # enumeration_cap budget is not enforced per-principal in parallel mode (the
    # global cap is approximate); the post-processing pipeline handles it.
    all_records: list[dict[str, Any]] = []
    n_workers = _effective_principal_workers(len(normalized_principals))
    # The hybrid-switch fallback route (``force_perterminal``) runs the bounded
    # per-terminal engine, which the parallel worker path does not receive (the
    # flag is not pickled into the pool). Force the sequential path so the flag is
    # always honored; the fallback is single-process bounded by design anyway.
    if force_perterminal:
        n_workers = 0
    if n_workers >= 2:
        print_info_debug(
            f"[principals-dfs] parallel: {n_workers} workers / {len(normalized_principals)} principals"
        )
        parallel_result = _run_parallel_principals(
            normalized_principals,
            graph,
            domain,
            snapshot,
            max_depth,
            enumeration_cap,
            target,
            target_mode,
            filter_shortest_paths,
            n_workers,
        )
        if parallel_result is not None:
            all_records = parallel_result
            _note_raw_enumeration(len(all_records), enumeration_cap)
        else:
            print_info_debug(
                "[principals-dfs] parallel failed, falling back to sequential"
            )
            n_workers = 0  # fall through to sequential

    if n_workers < 2:
        # --- Sequential DFS (default / fallback) ----------------------------
        # Per-principal progress for the live compute panel (no-op when no UI is
        # registered — the compute is byte-identical for web/report/debug). Each
        # principal's DFS is the ~seconds-per-principal cost the ETA extrapolates
        # from; the parallel branch above cannot report per-principal cheaply, so
        # progress falls back to stage-only there (the sequential path is default).
        _principals_total = len(normalized_principals)
        for _principals_done, username in enumerate(normalized_principals):
            attack_path_progress.notify_principal(_principals_done, _principals_total)
            remaining = None
            if isinstance(enumeration_cap, int) and enumeration_cap > 0:
                remaining = enumeration_cap - len(all_records)
                if remaining <= 0:
                    _note_raw_enumeration(len(all_records), enumeration_cap)
                    break
            records = compute_display_paths_for_user(
                graph,
                domain=domain,
                snapshot=snapshot,
                username=username,
                max_depth=max_depth,
                enumeration_cap=remaining,
                target=target,
                target_mode=target_mode,
                filter_shortest_paths=filter_shortest_paths,
                force_perterminal=force_perterminal,
            )
            all_records.extend(records)
        attack_path_progress.notify_principal(_principals_total, _principals_total)

    raw_started_at = pipeline_started_at
    _log_phase_timing(
        scope="principals",
        phase="compute_display_paths_for_principals_raw",
        started_at=raw_started_at,
        records=all_records,
    )
    collapsed_started_at = time.monotonic()
    collapsed_records = collapse_memberof_prefixes(
        all_records,
        domain,
        snapshot,
        principal_labels=normalized_principals,
        sample_limit=membership_sample_max,
    )
    _log_phase_timing(
        scope="principals",
        phase="collapse_memberof_prefixes",
        started_at=collapsed_started_at,
        records=collapsed_records,
    )
    minimized_started_at = time.monotonic()
    minimized = minimize_display_paths(
        collapsed_records, domain=domain, snapshot=snapshot
    )
    _log_phase_timing(
        scope="principals",
        phase="minimize_display_paths",
        started_at=minimized_started_at,
        records=minimized,
    )
    # NOTE: gen-time-collapse re-expansion already ran INSIDE each per-principal
    # compute_display_paths_for_user (the start_node pipeline) before this
    # aggregation, so records here carry no markers — the collapse below is a
    # plain no-op wrt gen-time collapse.
    pivot_collapsed_started_at = time.monotonic()
    minimized = collapse_sibling_pivot_paths(minimized, graph=graph)
    _log_phase_timing(
        scope="principals",
        phase="collapse_sibling_pivot_paths",
        started_at=pivot_collapsed_started_at,
        records=minimized,
    )
    annotated_started_at = time.monotonic()
    annotated = apply_affected_user_metadata(
        minimized,
        graph=graph,
        domain=domain,
        snapshot=snapshot,
        filter_empty=True,
    )
    _log_phase_timing(
        scope="principals",
        phase="apply_affected_user_metadata",
        started_at=annotated_started_at,
        records=annotated,
    )
    if filter_shortest_paths:
        # Stamp per-record tier so the shortest-path filter is tier-aware.
        # Key by label only — must match path_to_display_record's label() and _build_snapshot_label_to_node.
        _l2n = {
            str(n.get("label") or nid): n
            for nid, n in (graph.get("nodes") or {}).items()
            if isinstance(n, dict)
        }
        restamp_rewritten_terminals(annotated, _l2n)
        stamp_records_target_tier(annotated, label_to_node=_l2n)
        filtered_started_at = time.monotonic()
        filtered = filter_shortest_paths_for_principals(annotated)
        _log_phase_timing(
            scope="principals",
            phase="filter_shortest_paths_for_principals",
            started_at=filtered_started_at,
            records=filtered,
        )
        _log_phase_timing(
            scope="principals",
            phase="total_pipeline",
            started_at=pipeline_started_at,
            records=filtered,
        )
        return filtered
    _log_phase_timing(
        scope="principals",
        phase="total_pipeline",
        started_at=pipeline_started_at,
        records=annotated,
    )
    return annotated


# --------------------------------------------------------------------------- #
# The self-protecting compute primitive (the fallback-decision SSOT).
# --------------------------------------------------------------------------- #
#
# TWO things are shared here, and they are shared by DIFFERENT sets of callers.
# Keeping them apart is what makes the convergence safe:
#
#   * The DECISION + the COVERAGE value object — ``proactive_fallback_predicted``
#     and ``AttackPathCoverage`` — are shared by EVERY compute path: the REPL /
#     summaries entry point, the service ``compute_display_paths_for_*`` wrappers,
#     the deliver/report derivation, and the web CTEM. One predicate, one coverage
#     vocabulary, no per-seam re-derivation.
#   * The whole compute PIPELINE below (``compute_display_paths_with_fallback``) is
#     consumed by the WEB CTEM only. The service wrappers in
#     ``attack_graph_service`` run a longer pipeline around the same core computes
#     (materialized artifacts, the prepared runtime graph, proven-execution
#     reconciliation and ``_apply_local_postprocessing_pipeline``), so they
#     delegate the DECISION and build the SAME ``AttackPathCoverage``, but they do
#     NOT route through this primitive. That is deliberate: this primitive applies
#     ``_collapse_nondomain`` precisely because the web never runs the service
#     postprocessing, and sending the CLI through it would collapse owned / user /
#     principals listings TWICE and change the CLI finding set.
#
# ``compute_display_paths_with_fallback`` unifies the two ways attack-path
# discovery falls back from the complete DFS engine to the bounded per-terminal
# engine:
#
#   1. PROACTIVE — the reachability-aware explosion predicate
#      (``predicts_explosion_reachable``) routes a genuinely-exploding domain
#      straight to the bounded engine, skipping a DFS that would abort anyway.
#   2. REACTIVE — on the DFS branch the in-DFS ``DfsMemoryBudget`` (already inside
#      ``attack_graph_core``'s DFS entry points) raises
#      ``_AttackPathMemoryBudgetExceeded`` on a mid-recursion runaway; the primitive
#      catches it and re-runs the bounded engine ONCE. A nested abort (the bounded
#      engine itself hits the ceiling) degrades to an empty, coverage-bounded result
#      and NEVER recurses.
#
# It lives here — the pure, import-safe home of the ``compute_display_paths_for_*``
# functions the web imports directly — so the same self-protection reaches the web
# CTEM, which calls the core functions (not the ``attack_graph_service`` wrappers)
# and therefore had neither the proactive routing nor the reactive recovery. See
# ``docs/superpowers/specs/2026-09-23-attack-path-fallback-decision-ssot.md``.


def proactive_fallback_predicted(
    graph: dict[str, Any],
    *,
    scope: str,
    scope_kwargs: dict[str, Any] | None = None,
    start_node_ids: set[str] | None = None,
) -> bool:
    """Return the shared PROACTIVE verdict: should this scope skip the DFS?

    The fallback-decision SSOT every compute seam consumes — the web CTEM through
    :func:`compute_display_paths_with_fallback`, the service wrappers through
    ``attack_graph_service._service_scope_predicts_explosion``, and the REPL /
    summaries entry point through its own pre-DFS routing. Before this existed
    each seam called :func:`predicts_explosion_reachable` itself, so the "which
    engine" rule lived in three places and could drift.

    Args:
        graph: The attack graph the predicate walks.
        scope: ``"domain"`` / ``"user"`` / ``"principals"``.
        scope_kwargs: The scope's compute kwargs, used to resolve the start set
            when ``start_node_ids`` is not supplied.
        start_node_ids: The start set to reason from, when the caller already
            resolved it. Passed through VERBATIM — including ``None``, which the
            predicate reads as "no reachability basis" and answers from the raw
            structural mega-hub count. A caller that wants the derived
            domain-scope source set leaves this unset.

    Returns:
        ``True`` when the bounded per-terminal engine should run instead of the
        DFS. Best-effort: any failure answers ``False`` (run the DFS), so a
        routing miss can never break discovery.
    """
    try:
        if start_node_ids is None and scope_kwargs is not None:
            start_node_ids = _resolve_start_node_ids_for_scope(
                graph, scope, scope_kwargs
            )
        return bool(
            predicts_explosion_reachable(graph, start_node_ids=start_node_ids)
        )
    except Exception:  # noqa: BLE001 — a routing miss must never break discovery.
        return False


def _resolve_start_node_ids_for_scope(
    graph: dict[str, Any], scope: str, scope_kwargs: dict[str, Any]
) -> set[str] | None:
    """Return the start-node id set the reachable-explosion predicate walks from.

    The predicate only counts a control mega-hub that an owned/start principal can
    actually reach, so it needs the scope's start set:

    * ``user`` — the single principal named by ``username`` (empty set when the
      label resolves to no node, so nothing is reachable and the predicate never
      fires spuriously);
    * ``principals`` — every principal in the ``principals`` list that resolves to
      a node;
    * ``domain`` — the resolved low-priv start ids when the caller supplies them
      (``start_node_ids``), else the real domain-scope source set derived from the
      graph via the shared SSOT
      (``attack_graph_core.derive_domain_scope_source_ids_for_graph``), so the web
      (which drives this primitive) also stops routing a domain whose only
      mega-hub is unreachable (an orphan escalation group) to the bounded engine.
    """
    if scope == "user":
        username = scope_kwargs.get("username")
        node_id = _find_node_id_by_label(graph, str(username)) if username else None
        return {node_id} if node_id else set()
    if scope == "principals":
        ids: set[str] = set()
        for principal in scope_kwargs.get("principals") or []:
            node_id = _find_node_id_by_label(graph, str(principal))
            if node_id:
                ids.add(node_id)
        return ids
    start_node_ids = scope_kwargs.get("start_node_ids")
    if start_node_ids:
        return set(start_node_ids)
    # Domain scope with no explicit start set: derive the real domain-scope source
    # set from the graph rather than ``None`` (which would fall back to the raw
    # structural mega-hub count and over-fire on an orphan hub). An empty set means
    # no eligible start node, so the predicate never fires spuriously.
    return attack_graph_core.derive_domain_scope_source_ids_for_graph(graph)


def _run_scope_compute(
    graph: dict[str, Any],
    *,
    domain: str,
    snapshot: dict[str, Any] | None,
    scope: str,
    scope_kwargs: dict[str, Any],
    force_perterminal: bool,
) -> list[dict[str, Any]]:
    """Dispatch to the requested scope's core compute with the fallback flag set.

    ``scope_kwargs`` carries the per-scope kwargs the existing core function takes
    (``max_depth``/``target``/``target_mode``/``username``/``principals``/…). The
    functions are looked up as module globals at call time, so a test can
    monkeypatch ``attack_paths_core.compute_display_paths_for_<scope>``.
    """
    kwargs = dict(scope_kwargs or {})
    if scope == "domain":
        return compute_display_paths_for_domain(
            graph,
            domain=domain,
            snapshot=snapshot,
            force_perterminal=force_perterminal,
            **kwargs,
        )
    if scope == "user":
        return compute_display_paths_for_user(
            graph,
            domain=domain,
            snapshot=snapshot,
            force_perterminal=force_perterminal,
            **kwargs,
        )
    if scope == "principals":
        return compute_display_paths_for_principals(
            graph,
            domain=domain,
            snapshot=snapshot,
            force_perterminal=force_perterminal,
            **kwargs,
        )
    raise ValueError(f"unknown attack-path scope: {scope!r}")


def _detach_stopped_frames(exc: BaseException) -> None:
    """Clear the frames of ``exc``'s traceback (and its chain) and detach them.

    Its own locals are the only other references to those tracebacks, and they
    die with this call, so the frames are unreachable once it returns (see
    :func:`release_stopped_attempt`). Never raises.
    """
    import traceback  # noqa: PLC0415

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        tb = current.__traceback__
        current.__traceback__ = None
        if tb is not None:
            try:
                traceback.clear_frames(tb)
            except Exception:  # noqa: BLE001
                pass
        tb = None
        current = current.__cause__ or current.__context__


def release_stopped_attempt(exc: BaseException) -> None:
    """Free everything a stopped attempt built, before anything else allocates.

    The attempt ran in a function call (:func:`attempt_or_stop`) that has
    returned, so its locals survive only in the finished frames of the
    exception's traceback (and of any exception chained to it). Clear those
    frames, detach them from the exception, collect, and hand freed heap back
    to the system. Best-effort; never raises.

    The frames must be UNREACHABLE when the collection runs, not only cleared:
    a cleared frame still owns the function object it was running, so a frame
    of the recursive route search keeps the search's closure alive, and with it
    every route and signature the closure captured (the closure is a cycle, so
    only a collection frees it). The traceback walk therefore runs in its own
    call, :func:`_detach_stopped_frames`, which holds the last reference to the
    traceback and drops it on return, before :func:`gc.collect`. Measured on
    the dense ``tiny`` preset: while the walk's traceback was still held the
    collection freed nothing, and the bounded mode was refused on memory no
    live object used.
    """
    import gc  # noqa: PLC0415

    _detach_stopped_frames(exc)
    try:
        gc.collect()
    except Exception:  # noqa: BLE001
        pass
    try:
        from adscan_core.pal.process import release_free_heap  # noqa: PLC0415

        release_free_heap()
    except Exception:  # noqa: BLE001
        pass


def bounded_mode_may_start() -> bool:
    """Whether memory is back under the resume line after a released attempt.

    One reading from the product's memory guard (the cgroup limit in a
    container, never host RAM), judged by the gate's
    :func:`~adscan_core.reporting.attack_path_memory_gate.fallback_may_start`.
    A blind read lets the bounded mode start: it runs under its own guard.
    """
    try:
        from adscan_core.memory_guard import MemoryGuard  # noqa: PLC0415
        from adscan_core.reporting import attack_path_memory_gate as gate  # noqa: PLC0415

        reading = MemoryGuard("attack_paths", min_interval_s=0.0).sample()
        if not reading.usable:
            return True
        if reading.crossed:
            return False
        measured = (
            reading.measured_bytes
            if reading.measured_bytes is not None
            else reading.rss_bytes
        )
        return gate.fallback_may_start(measured, reading.ceiling_bytes)
    except Exception:  # noqa: BLE001 - a failed read must not cost the bounded routes
        return True


def attempt_or_stop(
    attempt: Callable[[], Any],
) -> "tuple[Any, _AttackPathMemoryBudgetExceeded | None]":
    """Run a full attack-path attempt; return ``(result, None)`` or ``(None, stop)``.

    The attempt is a CALL, so everything it builds lives in its own frame, which
    has returned by the time the caller decides what to do with a stop. The stop
    leaves the ``except`` here at once: the recovery runs outside it, after
    :func:`release_stopped_attempt` cleared the frames the exception holds.
    """
    try:
        return attempt(), None
    except _AttackPathMemoryBudgetExceeded as exc:
        return None, exc


def compute_display_paths_with_fallback(
    graph: dict[str, Any],
    domain: str,
    *,
    snapshot: dict[str, Any] | None,
    scope: str,
    scope_kwargs: dict[str, Any],
    exposure_source_count: int | None = None,
    owned_labels: frozenset[str] | None = None,
) -> tuple[list[dict[str, Any]], AttackPathCoverage]:
    """Compute display paths for a scope, self-protecting against explosion/OOM.

    The compute pipeline that unifies proactive explosion routing with reactive
    RAM-gate recovery, returning ``(paths, AttackPathCoverage)``. The WEB CTEM is
    its caller: it drives the core computes directly and otherwise runs no
    self-protection at all. The REPL, the service wrappers and deliver share the
    DECISION (:func:`proactive_fallback_predicted`) and the coverage vocabulary
    (:class:`~adscan_core.reporting.attack_path_coverage.AttackPathCoverage`) but
    keep their own surrounding pipeline, so they must NOT be routed through here:
    ``_collapse_nondomain`` below substitutes for the service postprocessing the
    web never runs, and applying it on top of that postprocessing would collapse a
    non-domain listing twice.

    Behaviour:

    1. **Proactive.** Resolve the scope's start set and run
       :func:`predicts_explosion_reachable`. If it fires, run the scope compute with
       the bounded per-terminal engine (``force_perterminal=True``) WITHOUT first
       attempting the DFS — a coverage-floored SAMPLED result
       (``reason=predicted_explosion``).
    2. **DFS.** Otherwise run the full DFS (``force_perterminal=False``). On success,
       a COMPLETE result.
    3. **Reactive recovery.** If the DFS raises ``_AttackPathMemoryBudgetExceeded``
       (the in-DFS runaway bound, or any memory-gate abort the core pipeline
       surfaces), re-run ONCE with the bounded engine — a SAMPLED result
       (``reason=dfs_aborted``). If that bounded re-run ITSELF raises, return
       ``([], coverage)`` with a hard-stop BOUNDED declaration and do NOT recurse.

    Args:
        graph: The attack graph dict (read for the start-set resolution).
        domain: The domain whose paths are computed.
        snapshot: The membership snapshot, or ``None``.
        scope: ``"domain"`` / ``"user"`` / ``"principals"``.
        scope_kwargs: The per-scope kwargs the core compute function takes.
        exposure_source_count: Optional stable exposure count for the SAMPLED
            declaration (how many principals reach a high-value target). Left
            ``None`` yields a valid declaration without the concrete number; a
            caller that can compute it (the service/web) supplies it.

    Returns:
        ``(paths, coverage)``. ``coverage.engine_used`` is ``"dfs"`` for a complete
        run or ``"fallback"`` for either bounded case; ``coverage.bounded`` is
        ``True`` for every fallback result.
    """
    start_node_ids = _resolve_start_node_ids_for_scope(graph, scope, scope_kwargs)

    def _collapse_nondomain(paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Collapse an owned/user/principals listing to the SAME finding set the CLI
        service pipeline produces.

        The CLI runs ``_apply_local_postprocessing_pipeline`` after its DFS; the web
        CTEM (the only caller of this fallback primitive) calls the core computes
        directly and never did, so it rendered owned/user/principals UNCOLLAPSED
        (~15× the CLI count). Routing every non-domain fallback result through the
        shared shell-free collapse SSOT closes that CLI↔web drift without moving the
        CLI (which does not use this primitive). ``domain`` scope has its own collapse
        inside ``compute_display_paths_for_domain`` and is passed through untouched.
        """
        if scope == "domain" or not paths:
            return paths
        principals = scope_kwargs.get("principals") if scope == "principals" else None
        principal_count = len(principals) if principals else 1
        # Owned-terminal drop parity with the CLI: a path ending at an already-owned
        # principal has zero exploitation value, so the CLI service pipeline drops it
        # for EVERY non-domain scope (it passes the workspace owned set). The web
        # caller supplies that set via ``owned_labels``; fall back to the per-scope
        # principals set (owned scope) so the collapse still drops owned terminals
        # when the caller did not pass one.
        effective_owned = owned_labels
        if effective_owned is None and principals:
            effective_owned = frozenset(
                _normalize_account(str(p)) for p in principals
            )
        try:
            return apply_nondomain_display_listing_collapse(
                paths,
                graph=graph,
                domain=domain,
                snapshot=snapshot,
                scope=scope,
                target=str(scope_kwargs.get("target") or "highvalue"),
                target_mode=str(scope_kwargs.get("target_mode") or "object"),
                owned_labels=effective_owned,
                principal_count=principal_count,
            )
        except _AttackPathMemoryBudgetExceeded:
            # A memory stop in the collapse's post-processing (annotation,
            # minimisation) is a stop, never a "collapse miss": returning the
            # uncollapsed routes here would serve an unannotated listing as if
            # complete. The caller's boundary declares it.
            raise
        except Exception as exc:  # noqa: BLE001 — a collapse miss must never break discovery.
            from adscan_core import telemetry  # noqa: PLC0415
            from adscan_core.rich_output import print_exception  # noqa: PLC0415

            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return paths

    # 1. Proactive — skip the DFS that would abort anyway. Routed through the
    #    shared decision so the web, the service wrappers and the REPL cannot
    #    answer "which engine" differently.
    if proactive_fallback_predicted(
        graph, scope=scope, scope_kwargs=scope_kwargs, start_node_ids=start_node_ids
    ):
        paths = _run_scope_compute(
            graph,
            domain=domain,
            snapshot=snapshot,
            scope=scope,
            scope_kwargs=scope_kwargs,
            force_perterminal=True,
        )
        return _collapse_nondomain(paths), AttackPathCoverage.fallback(
            reason=REASON_PREDICTED_EXPLOSION,
            exposure_source_count=exposure_source_count,
        )

    # 2. DFS, with 3. reactive recovery on a memory-gate abort.
    try:
        paths = _run_scope_compute(
            graph,
            domain=domain,
            snapshot=snapshot,
            scope=scope,
            scope_kwargs=scope_kwargs,
            force_perterminal=False,
        )
        return _collapse_nondomain(paths), AttackPathCoverage.complete()
    except _AttackPathMemoryBudgetExceeded as exc:
        stop = exc
    # 3. Outside the ``except``: release what the stopped attempt built, then
    #    start the bounded mode only if memory came back under the resume line.
    release_stopped_attempt(stop)
    if not bounded_mode_may_start():
        return [], AttackPathCoverage.fallback(
            reason=REASON_DFS_ABORTED,
            examined_routes=stop.examined_routes,
            hard_stop=True,
        )
    try:
        paths = _run_scope_compute(
            graph,
            domain=domain,
            snapshot=snapshot,
            scope=scope,
            scope_kwargs=scope_kwargs,
            force_perterminal=True,
        )
    except _AttackPathMemoryBudgetExceeded:
        # The bounded engine itself hit the ceiling — degrade to an empty,
        # coverage-bounded result. NEVER recurse (mirror
        # ``attack_graph_service._recover_from_memory_abort``).
        return [], AttackPathCoverage.fallback(
            reason=REASON_DFS_ABORTED,
            examined_routes=stop.examined_routes,
            hard_stop=True,
        )
    return _collapse_nondomain(paths), AttackPathCoverage.fallback(
        reason=REASON_DFS_ABORTED,
        examined_routes=stop.examined_routes,
        exposure_source_count=exposure_source_count,
    )


