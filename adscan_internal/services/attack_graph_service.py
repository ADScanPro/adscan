from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import copy
import hashlib
import json
import os
import re
import sys
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Iterable, Iterator, Mapping, cast

if TYPE_CHECKING:
    from adscan_core.reporting.attack_path_coverage import AttackPathCoverage
    from adscan_internal.services.chokepoint_cardinality import Tier2ExposureRatio

from adscan_internal import telemetry
from adscan_internal.rich_output import (
    mark_sensitive,
    markup_object_label,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_warning,
    print_warning_debug,
    print_error,
    print_exception,
    print_attack_paths_summary_debug,
)
from adscan_core.graph_compact import load_graph_file, make_edge
from adscan_core.graph_suppression import edge_is_suppressed
from adscan_internal.services.remediation_simulation_context import (
    active_simulation,
    simulation_graph_for,
)
from adscan_core.rich_output import strip_sensitive_markers
from adscan_core.engagement.output_formats import (
    marker_major,
    output_marker,
)
from adscan_core.reporting.attack_path_execution_events import (
    NOT_EXECUTED_REASON_KEY,
    not_needed_reason,
)
from adscan_core.scan_policy.annotate import (
    OPERATOR_DECISION_NOTE_KEYS,
    is_policy_exclusion_note,
    keeps_existing_operator_decision,
)
from adscan_core.scan_policy.execution import (
    REASON_ASSESSMENT_START_CREDENTIAL,
    REASON_AWAITING_APPROVAL,
    REASON_OPERATOR_DECLINED,
)
from adscan_core.attack_graph_edge_identity import (
    SHARE_ACCESS_RELATION_KEYS,
    share_access_name_from_notes,
)
from adscan_internal.workspaces import (
    domain_subpath,
    read_json_file,
    resolve_workspace_cwd,
    write_json_file,
)
from adscan_internal.workspaces.computers import load_enabled_computer_samaccounts

from adscan_internal.services import attack_graph_core, attack_paths_core
from adscan_internal.services import attack_path_progress
from adscan_internal.services.attack_path_explosion_predictor import (
    predicts_explosion,
)

# The budget-exceeded signal now lives in the pure-logic gate module so BOTH this
# service layer (which catches it) and ``attack_graph_core`` (the in-DFS bound,
# which imports from ``adscan_core`` but never from this module) raise the SAME
# class. Re-exported here under its original name so this module's existing callers
# (and any consumer catching it via this module) are unchanged.
from adscan_core.reporting.attack_path_memory_gate import (
    _AttackPathMemoryBudgetExceeded,
    _read_max_dfs_states,
)
from adscan_internal.services.attack_graph_findings import sync_attack_graph_findings
from adscan_internal.services.graph_secret_store import redact_graph_for_persist
from adscan_internal.services.graph_runtime import runtime_writer as _runtime_writer
from adscan_internal.services.privileged_group_classifier import (
    classify_privileged_membership,
    is_dependency_only_tier_zero_group,
    is_followup_terminal_group,
    is_future_followup_tier_zero_group,
    is_graph_extension_group,
    normalize_group_name,
    normalize_sid,
    sid_rid,
    privileged_followup_order_for_group_name,
    resolve_privileged_followup_decision,
)
from adscan_internal.services.attack_paths_materialized_cache import (
    MaterializedAttackPathArtifacts,
    PreparedRuntimeDelta,
    build_attack_path_artifact_fingerprint,
    invalidate_attack_path_artifacts,
    load_disk_cached_attack_path_results,
    load_materialized_attack_path_artifacts,
    persist_attack_path_results_to_disk,
    persist_materialized_attack_path_artifacts,
    remove_legacy_prepared_runtime_graph_files,
    unlink_attack_path_results_for_domain,
)
from adscan_internal.services.attack_step_support_registry import (
    CONTEXT_ONLY_RELATIONS,
    RelationSupport,
    classify_relation_support,
)
from adscan_internal.services.attack_step_catalog import (
    classify_edge_relation,
    derive_step_display_status,
    get_exploitation_relation_vuln_keys,
    normalize_execution_relation,
)
from adscan_internal.services.attack_graph_node_identity import (
    describe_resolution_failure as describe_node_resolution_failure,
    resolve_node_candidates as resolve_graph_node_candidates,
)
from adscan_internal.services.path_state import (
    _PROVEN_STATUSES as _PROVEN_EDGE_STATUSES,
)
from adscan_internal.services.domain_controller_classifier import node_is_rodc_computer
from adscan_internal.services.graph_queries.filters import is_tombstoned
from adscan_internal.services.edge_kind import classify_edge_kind
from adscan_internal.services.compromise_class import (
    PrivilegeTier,
    apply_path_based_classification,
    node_stamped_privilege_tier,
    privilege_tier_for_node,
    privilege_tier_for_principal,
)
from adscan_internal.services.tier_descent_prune import apply_tier_descent_prune
from adscan_internal.services.tier_lattice import (
    stamp_records_domain_compromise_tier,
    stamp_records_target_tier,
)
from adscan_internal.services.membership_snapshot import (
    load_membership_snapshot as _load_membership_snapshot_impl,
    membership_snapshot_path as _membership_snapshot_path,
    snapshot_has_sid_metadata as _snapshot_has_sid_metadata,
    _canonical_membership_label as _canonical_membership_label_full,
)
from adscan_internal.services.high_value import (
    classify_users_tier0_high_value,
    normalize_samaccountname,
)
from adscan_internal.services.identity_risk_service import (
    load_or_build_identity_risk_snapshot,
)
from adscan_internal.services.choke_point_classifier import (
    restamp_choke_point_notes,
)
from adscan_internal.services.cache_metrics import (
    copy_stats,
    increment_scoped_stats,
    reset_stats,
)
from adscan_internal.services.adcs_path_display import (
    format_adcs_templates_summary,
    resolve_adcs_display_target,
)
from adscan_internal.services.adcs_target_filter import (
    is_adcs_tier_zero_group,
    domain_has_adcs_for_attack_steps,
)
from adscan_internal.services.ldap_transport_service import (
    prepare_kerberos_ldap_environment,
    resolve_ldap_target_endpoints,
)


# Schema 1.2 (Phase 2 attack-graph refactor, 2026-05-02): every edge now
# carries a top-level "kind" field set from EdgeKind. Schema 1.1 graphs
# load transparently — load_attack_graph backfills kinds in memory and
# the next save_attack_graph rewrites the JSON at 1.2. The value is owned by
# the output contract (adscan_core/engagement/output_formats.py, schema
# attack_graph.v1.json): bump it there, never here.
ATTACK_GRAPH_SCHEMA_VERSION = output_marker("attack_graph")
_ATTACK_GRAPH_MAINTENANCE_VERSION = 2
_CONTEXT_RELATIONS_LOWER = {
    str(relation).strip().lower() for relation in CONTEXT_ONLY_RELATIONS.keys()
}
_NON_ACTIONABLE_SOURCE_FILTER_RELATIONS: frozenset[str] = frozenset(
    {
        "memberof",
        "contains",
        "gplink",
        "trustedby",
    }
)
# Relations that cross a domain/forest boundary at the EDGE level (not via a
# trust node): an MSSQL linked server lets a login on the source instance run
# T-SQL on a target instance that may live in a DIFFERENT forest. A Tier-0
# source reaching a DIFFERENT-domain target this way is a genuine cross-boundary
# compromise finding, NOT the "you already own this domain" noise that the
# Tier-0-source filter suppresses — so it is exempted when cross-domain (see
# _edge_has_tier0_source). These relations did not exist as graph edges before
# this exemption, so it changes no existing path counts.
_CROSS_FOREST_LATERAL_RELATIONS: frozenset[str] = frozenset(
    {
        "mssqllinkedserverlateral",
    }
)
_DUPLICATE_LABEL_DEBUG_SAMPLE_LIMIT = 5

# Edge classification for CTEM correlation (centralized in attack_step_catalog).
EXPLOITATION_EDGE_VULN_KEYS: dict[str, str] = get_exploitation_relation_vuln_keys()
#: Explicit override of terminal-membership expansion. ``None`` (the default)
#: means "read ``ADSCAN_ATTACK_PATH_EXPAND_TERMINAL_MEMBERSHIPS`` when asked", so
#: the answer follows the environment of the moment instead of whichever value
#: the process had when this module was first imported.
ATTACK_PATH_EXPAND_TERMINAL_MEMBERSHIPS: bool | None = None


def attack_path_expand_terminal_memberships() -> bool:
    """Whether terminal-membership expansion is on, read at call time.

    The override constant wins when set; otherwise the environment variable
    (default on) decides, exactly as the former import-time constant did.
    """
    if ATTACK_PATH_EXPAND_TERMINAL_MEMBERSHIPS is not None:
        return bool(ATTACK_PATH_EXPAND_TERMINAL_MEMBERSHIPS)
    return os.getenv(
        "ADSCAN_ATTACK_PATH_EXPAND_TERMINAL_MEMBERSHIPS", "1"
    ).strip().lower() in {"1", "true", "yes", "on"}


_ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED = True
_EVERYONE_SID = "S-1-1-0"
_AUTHENTICATED_USERS_SID = "S-1-5-11"
_BUILTIN_USERS_SID = "S-1-5-32-545"
_DOMAIN_USERS_RID = 513


@dataclass(frozen=True, slots=True)
class AttackPathSummaryFilters:
    """Optional filters applied to computed attack-path summary records.

    These are post-compute filters over the summary/output layer, intended for
    follow-up workflows that need to reuse the standard attack-path engine but
    narrow the result set to a specific target or terminal primitive.
    """

    target_labels: tuple[str, ...] = ()
    terminal_relations: tuple[str, ...] = ()


@contextmanager
def _attack_path_debug_summary_tables(enabled: bool):
    """Temporarily control debug attack-path summary table rendering."""
    global _ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED  # noqa: PLW0603
    previous = _ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED
    _ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED = bool(enabled)
    try:
        yield
    finally:
        _ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED = previous


# When set, ``_ask_or_get_attack_path_engine`` skips the DEV engine/parallelism
# questionary pickers and returns the production default (local DFS, sequential).
# The pickers are a dev-only benchmark affordance; some callers drive attack-path
# computation from an INCIDENTAL, non-interactive seam (the background-job drain /
# idle-prompt harvest review) where firing an engine picker every render is a
# UX defect, not a meaningful choice. Scope it with ``suppress_dev_engine_picker``
# rather than threading an ``engine_override`` through every nested call site.
_SUPPRESS_DEV_ENGINE_PICKER: ContextVar[bool] = ContextVar(
    "_suppress_dev_engine_picker", default=False
)


@contextmanager
def suppress_dev_engine_picker() -> Iterator[None]:
    """Force the production attack-path engine default within this scope.

    Inside the ``with`` block, ``_ask_or_get_attack_path_engine`` returns
    ``("local", 0)`` without prompting, even in dev mode — so any attack-path
    computation triggered from an incidental non-interactive seam (e.g. the
    background-job drain rendering a harvest review, which classifies compromise
    reach via ``get_attack_path_summaries``) never fires the dev engine /
    parallelism questionary pickers. The INTENDED interactive selectors of that
    flow (credential activation) are unaffected; only the dev-benchmark engine
    picker is silenced. Re-entrant and asyncio-safe (backed by a ``ContextVar``).
    """
    token = _SUPPRESS_DEV_ENGINE_PICKER.set(True)
    try:
        yield
    finally:
        _SUPPRESS_DEV_ENGINE_PICKER.reset(token)


# Carries the engine/parallelism selection resolved BEFORE the compute enters a
# LiveSession alt-screen. When set, ``_ask_or_get_attack_path_engine`` returns
# it without prompting, so the dev pickers never fire from inside the compute
# (where the alt-screen hides the prompt and hangs the run until Ctrl-C).
_PRESELECTED_DEV_ENGINE: ContextVar[tuple[str, int] | None] = ContextVar(
    "_preselected_dev_engine", default=None
)


@contextmanager
def preselect_dev_engine_for_display(shell: object) -> Iterator[None]:
    """Resolve the dev engine/parallelism selection ONCE, before a LiveSession.

    The attack-path compute runs inside a ``LiveSession`` alt-screen. In dev
    mode the engine/parallelism questionary pickers fire from deep inside the
    compute (``_ask_or_get_attack_path_engine`` at the DFS entry) — but the
    alt-screen hides the prompt, so the compute hangs waiting for input that
    never arrives (only Ctrl-C cancels it, then it falls back to defaults). This
    resolves the selection HERE, while the terminal is still normal (prompt
    visible + answerable), stashes it in a ContextVar, and the in-compute picker
    returns the stashed value without prompting again. In production (non-dev)
    this resolves ``("local", 0)`` without prompting, so it is a no-op there.
    Re-entrant / asyncio-safe (ContextVar-backed).
    """
    engine_workers = _ask_or_get_attack_path_engine(shell)
    token = _PRESELECTED_DEV_ENGINE.set(engine_workers)
    try:
        yield
    finally:
        _PRESELECTED_DEV_ENGINE.reset(token)


def _maybe_print_attack_paths_summary_debug(
    domain: str,
    paths: list[dict[str, Any]],
    *,
    stage_label: str,
    max_display: int = 30,
) -> None:
    """Render the debug attack-path table only when this computation allows it."""
    if not _ATTACK_PATH_DEBUG_SUMMARY_TABLES_ENABLED:
        return
    print_attack_paths_summary_debug(
        domain,
        paths,
        stage_label=stage_label,
        max_display=max_display,
    )


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    """Read an integer env var with fallback and floor."""
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, value)


def _env_float(
    name: str,
    default: float,
    *,
    minimum: float = 0.0,
    maximum: float = 1.0,
) -> float:
    """Read a float env var with fallback and clamped bounds."""
    raw = os.getenv(name, str(default)).strip()
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


# ---------------------------------------------------------------------------
# Attack path depth constants — shared by both BH CE and local DFS engines.
# These values ensure fair comparisons and prevent path explosion in wide scopes.
#
#   user / owned / principals  →  ATTACK_PATHS_MAX_DEPTH_USER   (7)
#   domain                     →  ATTACK_PATHS_MAX_DEPTH_DOMAIN  (6)
#   --all / --lowpriv target   →  additional -1 reduction (more terminal nodes)
#
# Effective depth matrix:
#   scope=user,      target=highvalue → 7
#   scope=user,      target=all       → 6
#   scope=domain,    target=highvalue → 6
#   scope=domain,    target=all       → 5
# ---------------------------------------------------------------------------
ATTACK_PATHS_MAX_DEPTH_USER: int = int(
    os.getenv("ADSCAN_ATTACK_PATHS_MAX_DEPTH_USER", "7")
)
ATTACK_PATHS_MAX_DEPTH_DOMAIN: int = int(
    os.getenv("ADSCAN_ATTACK_PATHS_MAX_DEPTH_DOMAIN", "6")
)
_ATTACK_PATHS_ALL_TARGET_DEPTH_REDUCTION: int = 1


def _effective_max_depth(requested: int, *, scope: str, target: str) -> int:
    """Compute the effective max path depth for a scope + target combination.

    Applies a scope-specific safety cap (domain < user) and an additional
    −1 reduction for non-highvalue targets (--all / --lowpriv), which produce
    many more terminal nodes and therefore much larger path sets.

    If the caller explicitly requests a depth below the cap, that is respected.
    If they request more, the cap is enforced for safety.

    Args:
        requested: Caller-supplied max_depth (from CLI --depth flag or default).
        scope: One of "user", "owned", "principals", "domain".
        target: One of "highvalue", "all", "lowpriv".

    Returns:
        Effective depth to use (always ≥ 1).
    """
    scope_cap = (
        ATTACK_PATHS_MAX_DEPTH_DOMAIN
        if str(scope or "").strip().lower() == "domain"
        else ATTACK_PATHS_MAX_DEPTH_USER
    )
    target_reduction = (
        _ATTACK_PATHS_ALL_TARGET_DEPTH_REDUCTION
        if str(target or "").strip().lower() in {"all", "lowpriv"}
        else 0
    )
    return max(1, min(requested, scope_cap - target_reduction))


_ATTACK_PATHS_CACHE_ENABLED = os.getenv(
    "ADSCAN_ATTACK_PATHS_CACHE_ENABLED", "1"
).strip().lower() in {"1", "true", "yes", "on"}
_ATTACK_PATHS_CACHE_MAX_ENTRIES = _env_int("ADSCAN_ATTACK_PATHS_CACHE_MAX_ENTRIES", 64)
# NOTE: kept defined for backward compatibility but NO LONGER used to gate the
# store. A path-COUNT cap bounds the wrong dimension: per-path RAM is not
# constant (~11KB + 20B*affected_width, a 30x span), so 2000 paths is ~20MB on a
# narrow domain but ~1GB on a wide corporate "Domain Users" domain. The store is
# now bounded by an ESTIMATED per-entry BYTE ceiling plus a "caching-is-a-win"
# gate (see ``_attack_paths_cache_put``).
_ATTACK_PATHS_CACHE_MAX_RECORDS = _env_int(
    "ADSCAN_ATTACK_PATHS_CACHE_MAX_RECORDS", 2000
)
# Per-entry byte-estimation proxy. Measured within +/-10% (over-estimates at the
# low end, which is the safe direction). Pure arithmetic on ``record["meta"]`` —
# no OS calls, so the admission decision is identical on Linux/macOS/Windows.
_CACHE_ENTRY_BASE_BYTES = _env_int("ADSCAN_ATTACK_PATHS_CACHE_ENTRY_BASE_BYTES", 11_000)
_CACHE_ENTRY_BYTES_PER_AFFECTED = _env_int(
    "ADSCAN_ATTACK_PATHS_CACHE_ENTRY_BYTES_PER_AFFECTED", 20
)
# Reject an entry whose estimated deep-copied size exceeds this ceiling (256 MB).
# Admits a 2000-path entry up to affected width ~6150 (the ordinary enterprise
# case); rejects the ~404 MB / width-10k monster that alone x64 LRU slots would
# OOM a small box.
_CACHE_ENTRY_MAX_BYTES = _env_int(
    "ADSCAN_ATTACK_PATHS_CACHE_ENTRY_MAX_BYTES", 256 * 1024 * 1024
)
# Estimated wall-clock cost of ``copy.deepcopy`` per byte (measured). Used only to
# compare against the real recompute time in the "caching-is-a-win" gate — pure
# arithmetic, no timing dependency at admission.
_CACHE_DEEPCOPY_SEC_PER_BYTE = _env_float(
    "ADSCAN_ATTACK_PATHS_CACHE_DEEPCOPY_SEC_PER_BYTE", 1.6e-8
)
_ATTACK_PATH_ENABLE_SYNTHETIC_PRINCIPAL_BATCH = os.getenv(
    "ADSCAN_ATTACK_PATH_ENABLE_SYNTHETIC_PRINCIPAL_BATCH", "0"
).strip().lower() in {"1", "true", "yes", "on"}
_ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX = _env_int(
    "ADSCAN_ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX",
    64,
)
_ATTACK_PATH_PRINCIPAL_SYNTHETIC_MIN_SNAPSHOT_COVERAGE = _env_float(
    "ADSCAN_ATTACK_PATH_PRINCIPAL_SYNTHETIC_MIN_SNAPSHOT_COVERAGE",
    0.85,
)
_ATTACK_PATHS_COMPUTE_CACHE: "OrderedDict[tuple[Any, ...], list[dict[str, Any]]]" = (
    OrderedDict()
)
#: In-memory entries whose records a resource STOP produced (the memory gate
#: stopped discovery and the bounded recovery answered), with the memory that
#: was available when it stopped (``None`` when unreadable). Such a result is the
#: answer for this graph state only under the conditions it stopped in: it is
#: never written to disk, so a later run recomputes, and an in-process repeat
#: recomputes once markedly more memory is available (:func:`_stopped_entry_is_stale`).
#: A result the predictor CHOSE (the sampled mode on a dense directory) is not a
#: stop: it is a function of the graph and is cached like a complete one.
_STOPPED_RESULT_HEADROOM: dict[tuple[Any, ...], int | None] = {}
#: How much more available memory than at the stop makes an in-process repeat
#: recompute instead of serving the stopped result.
_STOPPED_RESULT_RECOMPUTE_FACTOR = 1.25
_ATTACK_PATHS_CACHE_STATS: dict[str, int] = {
    "hits": 0,
    "misses": 0,
    "stores": 0,
    "skips": 0,
    "evictions": 0,
    "invalidations": 0,
}
_ATTACK_PATHS_CACHE_DOMAIN_STATS: dict[str, dict[str, int]] = {}
_ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED = os.getenv(
    "ADSCAN_ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED", "1"
).strip().lower() in {"1", "true", "yes", "on"}
_ATTACK_PATHS_MATERIALIZED_CACHE: OrderedDict[
    tuple[str, str], MaterializedAttackPathArtifacts
] = OrderedDict()
_ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE: OrderedDict[
    tuple[str, str], PreparedRuntimeDelta
] = OrderedDict()
_ATTACK_PATHS_MATERIALIZED_CACHE_MAX_ENTRIES = _env_int(
    "ADSCAN_ATTACK_PATHS_MATERIALIZED_CACHE_MAX_ENTRIES",
    16,
)

# Epoch-keyed in-process memo for the fully-prepared (parsed + schema-backfilled +
# enriched) attack graph returned by ``load_attack_graph``. The per-path readiness
# / offer-evaluation pass drives ``load_attack_graph`` thousands of times per run
# (~2.7x per path on Forest, 16,922 loads) through independent read-only lookup
# helpers, each of which otherwise re-reads and re-parses the whole
# ``attack_graph.json`` from disk. The graph is READ, not mutated, during that
# pass, so serving one already-prepared object per graph epoch collapses the
# dominant cost of the eval pass (the JSON re-parse + ``_enrich_foreign_dc_nodes``)
# to a single load per epoch.
#
# NEVER-STALE contract: the key is ``attack_paths_epoch_fingerprint`` —
# ``(graph_mtime, snapshot_mtime)`` — the SAME epoch the compute cache keys on.
# Any ``save_attack_graph`` bumps the graph file mtime, so the very next load
# computes a fresh epoch and the stale entry is never matched; every mutating
# writer in this module loads-mutates-then-saves, so a mid-pass step execution
# that writes the graph is picked up on its next load. ``_invalidate_attack_paths_cache``
# also clears this memo (belt-and-suspenders). Bounded tiny (the pass works one
# domain at a time); per-process, never persisted. Returns the shared object — the
# readiness-pass callers are read-only lookups (audited: ``get_node_by_label`` /
# ``resolve_source_node_kind`` / ``_resolve_step_execution_host`` /
# ``resolve_netexec_target_for_node_label``); the only in-place mutators are the
# writer functions, which each ``save_attack_graph`` (busting the memo) after the
# mutation in the same synchronous call. Locked by
# ``tests/unit/services/test_load_attack_graph_memo.py``.
_LOAD_ATTACK_GRAPH_MEMO_ENABLED = os.getenv(
    "ADSCAN_LOAD_ATTACK_GRAPH_MEMO_ENABLED", "1"
).strip().lower() in {"1", "true", "yes", "on"}
_LOAD_ATTACK_GRAPH_MEMO_MAX_ENTRIES = 2
_LOAD_ATTACK_GRAPH_MEMO: "OrderedDict[tuple[str, tuple[Any, ...]], dict[str, Any]]" = (
    OrderedDict()
)


def _cache_stats_inc(domain: str, key: str, by: int = 1) -> None:
    """Increment global + per-domain attack-path cache counters."""
    domain_key = str(domain or "").strip().lower()
    increment_scoped_stats(
        global_stats=_ATTACK_PATHS_CACHE_STATS,
        scoped_stats=_ATTACK_PATHS_CACHE_DOMAIN_STATS,
        scope_key=domain_key,
        key=key,
        by=by,
    )


def _get_attack_graph_maintenance_state(graph: dict[str, Any]) -> dict[str, Any]:
    """Return mutable maintenance-state metadata for an attack graph."""
    state = graph.get("maintenance")
    if not isinstance(state, dict):
        state = {}
        graph["maintenance"] = state
    return state


def _maintenance_key(version: int) -> str:
    """Return the maintenance marker key for the current code version."""
    return f"v{version}"


def _load_enabled_users(shell: object, domain: str) -> set[str] | None:
    """Load enabled users list for a domain if available."""
    # Synthetic placeholder pseudo-domains ("wellknown", where well-known SIDs
    # such as Authenticated Users / Everyone live) are graph-structural, not
    # collected domains: there is never a domains/<d>/enabled_users.txt for them.
    # Short-circuit before the file-stat + the noisy "enabled users file missing
    # for wellknown" debug line that otherwise fires on every per-domain
    # resolution inside a compute. Returns None, identical to the miss path.
    from adscan_internal.services.attack_step_domain_resolution import (
        is_placeholder_domain,
    )

    if is_placeholder_domain(domain):
        return None
    try:
        workspace_cwd = resolve_workspace_cwd(shell)
        domains_dir = getattr(shell, "domains_dir", "domains")
        enabled_path = domain_subpath(
            workspace_cwd, domains_dir, domain, "enabled_users.txt"
        )
        if not os.path.exists(enabled_path):
            marked_domain = mark_sensitive(domain, "domain")
            print_info_debug(
                f"[membership] enabled users file missing for {marked_domain}: {enabled_path}"
            )
            return None
        with open(enabled_path, encoding="utf-8") as handle:
            users = {
                str(line).strip().lower()
                for line in handle
                if isinstance(line, str) and str(line).strip()
            }
        if users:
            marked_domain = mark_sensitive(domain, "domain")
            print_info_debug(
                f"[membership] enabled users loaded for {marked_domain}: "
                f"count={len(users)} path={enabled_path}"
            )
            return users
        return None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] enabled users load failed for {marked_domain}: {exc}"
        )
        return None


def _load_domain_users(shell: object, domain: str) -> list[str] | None:
    """Load the persisted domain user list for a workspace domain."""
    try:
        workspace_cwd = resolve_workspace_cwd(shell)
        domains_dir = getattr(shell, "domains_dir", "domains")
        users_path = domain_subpath(workspace_cwd, domains_dir, domain, "users.txt")
        if not os.path.exists(users_path):
            return None
        with open(users_path, encoding="utf-8") as handle:
            users = [
                str(line).strip()
                for line in handle
                if isinstance(line, str) and str(line).strip()
            ]
        return users or None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] users list load failed for {marked_domain}: {exc}"
        )
        return None


def get_enabled_users_for_domain(
    shell: object,
    domain: str,
) -> set[str] | None:
    """Return enabled users for a domain using file-first + snapshot fallback."""
    enabled_users = _load_enabled_users(shell, domain)
    if enabled_users:
        return enabled_users

    snapshot = _load_membership_snapshot(shell, domain)
    if not isinstance(snapshot, dict):
        return None
    enabled_map = snapshot.get("user_enabled")
    if not isinstance(enabled_map, dict):
        return None

    users = {
        str(username).strip().lower()
        for username, is_enabled in enabled_map.items()
        if str(username).strip() and bool(is_enabled)
    }
    if users:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] enabled users loaded from snapshot for {marked_domain}: count={len(users)}"
        )
        return users
    return None


def get_domain_users_for_domain(
    shell: object,
    domain: str,
) -> set[str] | None:
    """Return domain users from membership data without applying enabled filtering."""
    snapshot = _load_membership_snapshot(shell, domain)
    if not isinstance(snapshot, dict):
        return None
    user_to_groups = snapshot.get("user_to_groups")
    if not isinstance(user_to_groups, dict):
        return None
    users = {
        normalized
        for label in user_to_groups.keys()
        if isinstance(label, str) and str(label).strip()
        if (normalized := normalize_samaccountname(_membership_label_to_name(label)))
    }
    return users or None


def get_enabled_computers_for_domain(
    shell: object,
    domain: str,
) -> set[str] | None:
    """Return enabled computer sAMAccountNames for a domain using workspace data."""
    try:
        workspace_cwd = resolve_workspace_cwd(shell)
        domains_dir = getattr(shell, "domains_dir", "domains")
        computers = load_enabled_computer_samaccounts(
            workspace_cwd, domains_dir, domain
        )
    except OSError:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] enabled computers file missing/unreadable for {marked_domain}"
        )
        return None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] enabled computers load failed for {marked_domain}: {exc}"
        )
        return None

    enabled_computers = {
        str(computer).strip().lower()
        for computer in computers
        if isinstance(computer, str) and str(computer).strip()
    }
    if enabled_computers:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[membership] enabled computers loaded for {marked_domain}: count={len(enabled_computers)}"
        )
        return enabled_computers
    return None


def infer_directory_object_enabled_state(
    shell: object,
    *,
    domain: str,
    principal_name: str,
    principal_kind: str,
    node: dict[str, Any] | None = None,
) -> tuple[bool | None, str]:
    """Infer whether a user or computer object is enabled.

    The resolution order is:
    1. BloodHound node ``properties.enabled`` when present.
    2. Workspace enabled-user/enabled-computer inventories.

    Args:
        shell: Active CLI shell/runtime object.
        domain: Domain owning the target object.
        principal_name: Target sAMAccountName or label.
        principal_kind: BloodHound object kind (User/Computer/...).
        node: Optional BloodHound node to inspect directly.

    Returns:
        Tuple ``(enabled_state, source)`` where ``enabled_state`` may be
        ``None`` when no reliable data is available.
    """
    domain = str(domain or "").strip().lower()
    props = node.get("properties") if isinstance(node, dict) else {}
    if isinstance(props, dict):
        direct_enabled = props.get("enabled")
        if isinstance(direct_enabled, bool):
            return direct_enabled, "node_properties.enabled"

        samaccountname = props.get("samaccountname")
        if isinstance(samaccountname, str) and samaccountname.strip():
            principal_name = samaccountname

    normalized_name = _normalize_account(str(principal_name or ""))
    if not normalized_name:
        return None, "unknown"

    kind = str(principal_kind or "").strip().lower()
    if kind == "user":
        enabled_principals = get_enabled_users_for_domain(shell, domain)
        source = "enabled_users"
    elif kind == "computer":
        enabled_principals = get_enabled_computers_for_domain(shell, domain)
        source = "enabled_computers"
    else:
        return None, "unknown"

    if not enabled_principals:
        return None, f"{source}_unavailable"
    return normalized_name in enabled_principals, source


def _enrich_node_enabled_metadata(
    shell: object | None,
    graph: dict[str, Any],
    node: dict[str, Any],
) -> dict[str, Any]:
    """Best-effort enrich BloodHound node metadata with persisted enabled state."""
    if shell is None or not isinstance(node, dict):
        return node

    kind = _node_kind(node)
    if kind not in {"User", "Computer"}:
        return node

    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if isinstance(props.get("enabled"), bool):
        return node

    domain = str(
        props.get("domain") or node.get("domain") or graph.get("domain") or ""
    ).strip()
    if not domain:
        return node

    principal_name = str(
        props.get("samaccountname")
        or props.get("name")
        or node.get("samaccountname")
        or node.get("name")
        or node.get("label")
        or ""
    ).strip()
    if not principal_name:
        return node

    enabled, source = infer_directory_object_enabled_state(
        shell,
        domain=domain,
        principal_name=principal_name,
        principal_kind=kind,
        node=node,
    )
    if not isinstance(enabled, bool):
        return node

    updated = dict(node)
    updated_props = dict(props)
    updated_props["enabled"] = enabled
    updated_props.setdefault("enabled_source", source)
    updated["properties"] = updated_props
    return updated


def filter_enabled_domain_users(
    shell: object,
    domain: str,
    usernames: Iterable[str],
) -> tuple[list[str], bool]:
    """Filter usernames using enabled-user data when available.

    Returns:
        Tuple ``(filtered_users, enabled_data_used)``.
    """
    normalized: list[str] = []
    seen: set[str] = set()
    for username in usernames:
        value = str(username or "").strip()
        if not value:
            continue
        key = _normalize_account(value)
        if not key or key in seen:
            continue
        seen.add(key)
        normalized.append(value)
    if not normalized:
        return [], False

    enabled_users = get_enabled_users_for_domain(shell, domain)
    if not enabled_users:
        return normalized, False

    filtered = [
        username
        for username in normalized
        if _normalize_account(username) in enabled_users
    ]
    return filtered, True


def resolve_group_members_by_rid(
    shell: object,
    domain: str,
    rid: int,
    *,
    enabled_only: bool = True,
) -> list[str] | None:
    """Resolve group members by RID using snapshot, BH, then fallback to caller."""
    marked_domain = mark_sensitive(domain, "domain")
    enabled_users = _load_enabled_users(shell, domain) if enabled_only else None
    if enabled_only and enabled_users is None:
        print_info_debug(
            f"[membership] enabled users list missing for {marked_domain}; "
            "falling back to snapshot/BloodHound enabled flags."
        )

    snapshot_members = get_users_in_group_rid_from_snapshot(shell, domain, rid)
    if snapshot_members is not None:
        members = snapshot_members
        if enabled_users is not None:
            members = [user for user in members if user in enabled_users]
        elif enabled_only:
            snapshot = _load_membership_snapshot(shell, domain)
            enabled_map = (
                snapshot.get("user_enabled") if isinstance(snapshot, dict) else None
            )
            if isinstance(enabled_map, dict):
                members = [user for user in members if enabled_map.get(user, True)]
                print_info_debug(
                    f"[membership] applied snapshot enabled filter for {marked_domain}: "
                    f"remaining={len(members)}"
                )
        print_info_debug(
            f"[membership] RID {rid} resolved from memberships.json for {marked_domain}: "
            f"{len(members)} member(s)."
        )
        return sorted(set(members), key=str.lower)

    print_info_debug(
        f"[membership] memberships.json unavailable for {marked_domain}; "
        "trying BloodHound."
    )

    service = getattr(shell, "_get_graph_service", None)
    if service:
        try:
            bh_service = service()
            client = getattr(bh_service, "client", None)
            if client and hasattr(client, "execute_query"):
                query = f"""
                MATCH (g:Group)
                WHERE toLower(coalesce(g.domain, "")) = toLower("{domain}")
                  AND (
                    coalesce(g.objectid, g.objectId, "") = coalesce(g.domainsid, g.domainSid, "") + "-{rid}"
                  )
                WITH g
                MATCH (m:User)-[:MemberOf*1..]->(g)
                RETURN DISTINCT m
                """
                print_info_debug(
                    f"[membership] BloodHound RID {rid} query for {marked_domain}: {query.strip()}"
                )
                rows = client.execute_query(query)
                members: list[str] = []
                if isinstance(rows, list):
                    print_info_debug(
                        f"[membership] BloodHound RID {rid} raw rows for {marked_domain}: "
                        f"{len(rows)}"
                    )
                    if rows:
                        print_info_debug(
                            f"[membership] BloodHound RID {rid} sample row for {marked_domain}: {rows[0]}"
                        )
                    for row in rows:
                        if not isinstance(row, dict):
                            continue
                        node = row.get("m")
                        if not isinstance(node, dict):
                            continue
                        props = node.get("properties")
                        if not isinstance(props, dict):
                            props = {}
                        enabled = node.get("enabled")
                        if enabled_only and enabled_users is None:
                            if enabled is False or props.get("enabled") is False:
                                continue
                        name = (
                            props.get("samaccountname")
                            or props.get("samAccountName")
                            or node.get("samaccountname")
                            or node.get("samAccountName")
                            or props.get("name")
                            or node.get("name")
                        )
                        if isinstance(name, str) and name.strip():
                            members.append(name.strip().lower())
                if enabled_users is not None:
                    members = [user for user in members if user in enabled_users]
                elif enabled_only:
                    print_info_debug(
                        f"[membership] BloodHound enabled filter used for {marked_domain}: "
                        f"remaining={len(members)}"
                    )
                print_info_debug(
                    f"[membership] RID {rid} resolved from BloodHound for {marked_domain}: "
                    f"{len(members)} member(s)."
                )
                return sorted(set(members), key=str.lower)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[membership] BloodHound RID {rid} query failed for {marked_domain}: {exc}"
            )

    print_info_debug(
        f"[membership] BloodHound unavailable for RID {rid} in {marked_domain}."
    )
    return None


ATTACK_GRAPH_PERSIST_MEMBERSHIPS = os.getenv(
    "ADSCAN_ATTACK_GRAPH_PERSIST_MEMBERSHIPS", "1"
).strip().lower() in {"1", "true", "yes", "on"}

_DOMAIN_SID_VALIDATION_CACHE: set[str] = set()


def _resolve_local_reuse_topology(total_hosts: int) -> str:
    """Return edge-topology mode for LocalAdminPassReuse materialization.

    Modes:
        - star: compressed bidirectional star (2 * (N-1) edges) [default]
        - mesh: full directed graph (N * (N-1) edges), debug/compat mode only
        - auto: legacy threshold behavior (mesh up to ADSCAN_LOCAL_REUSE_MESH_MAX_HOSTS)
    """
    mode = os.getenv("ADSCAN_LOCAL_REUSE_EDGE_TOPOLOGY", "star").strip().lower()
    if mode in {"mesh", "full", "clique"}:
        return "mesh"
    if mode == "star":
        return "star"
    if mode != "auto":
        return "star"

    threshold_raw = os.getenv("ADSCAN_LOCAL_REUSE_MESH_MAX_HOSTS", "8").strip()
    try:
        threshold = max(2, int(threshold_raw))
    except ValueError:
        threshold = 8
    return "mesh" if max(0, int(total_hosts)) <= threshold else "star"


def _augment_snapshot_with_attack_graph(
    shell: object, domain: str, snapshot: dict[str, Any]
) -> dict[str, Any]:
    try:
        graph_path = _graph_path(shell, domain)
        if not os.path.exists(graph_path):
            return snapshot
        graph = read_json_file(graph_path)
    except Exception:
        return snapshot
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return snapshot
    label_to_sid: dict[str, str] = dict(snapshot.get("label_to_sid") or {})
    sid_to_label: dict[str, str] = dict(snapshot.get("sid_to_label") or {})
    domain_sid = snapshot.get("domain_sid")

    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
            domain,
            attack_paths_core._canonical_node_label(node),  # noqa: SLF001
        )
        if not label:
            continue
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        object_id = str(
            node.get("objectId") or props.get("objectid") or props.get("objectId") or ""
        ).strip()
        sid = attack_paths_core._extract_sid(object_id)  # noqa: SLF001
        if not sid:
            continue
        label_to_sid[label] = sid
        sid_to_label.setdefault(sid, label)
        if not domain_sid and sid.startswith("S-1-5-21-"):
            domain_sid = attack_paths_core._domain_sid_from_sid(sid)  # noqa: SLF001

    snapshot["label_to_sid"] = label_to_sid
    snapshot["sid_to_label"] = sid_to_label
    if domain_sid:
        snapshot["domain_sid"] = domain_sid
    return snapshot


def _load_membership_snapshot(shell: object, domain: str) -> dict[str, Any] | None:
    """Load memberships.json with caching and augmentation."""
    # A "what if" simulation injects the snapshot it built from the simulated
    # store, so terminal/start membership expansion honours the fix (spec § 5.2
    # item 6). Honours an injected ``None`` (the simulated domain has no snapshot).
    active = active_simulation()
    if active is not None and str(active.domain or "").strip().casefold() == str(
        domain or ""
    ).strip().casefold():
        return active.snapshot
    return _load_membership_snapshot_impl(  # type: ignore[misc]
        shell,
        domain,
        augment_fn=lambda snap: _augment_snapshot_with_attack_graph(
            shell, domain, snap
        ),
    )


def _canonical_membership_label(domain: str, value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "@" in raw:
        left, _, right = raw.partition("@")
        if left and right:
            return f"{left.strip().upper()}@{right.strip().upper()}"
    return f"{raw.upper()}@{str(domain or '').strip().upper()}"


def _membership_label_to_name(label: str) -> str:
    raw = str(label or "").strip()
    if "@" in raw:
        return raw.split("@", 1)[0].strip()
    return raw


def _snapshot_get_direct_groups(
    shell: object, domain: str, principal: str
) -> list[str] | None:
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    canonical = _canonical_membership_label(domain, principal)
    user_groups = snapshot.get("user_to_groups")
    computer_groups = snapshot.get("computer_to_groups")
    groups: set[str] = set()
    if isinstance(user_groups, dict):
        groups.update(user_groups.get(canonical, []) or [])
    if isinstance(computer_groups, dict):
        groups.update(computer_groups.get(canonical, []) or [])
    if not groups:
        marked_principal = mark_sensitive(principal, "user")
        marked_domain = mark_sensitive(domain, "domain")
        user_count = len(user_groups) if isinstance(user_groups, dict) else 0
        computer_count = (
            len(computer_groups) if isinstance(computer_groups, dict) else 0
        )
        in_users = isinstance(user_groups, dict) and canonical in user_groups
        in_computers = (
            isinstance(computer_groups, dict) and canonical in computer_groups
        )
        print_info_debug(
            f"[membership] no groups for {marked_principal}@{marked_domain}: "
            f"canonical={canonical} user_keys={user_count} computer_keys={computer_count} "
            f"in_users={in_users} in_computers={in_computers}"
        )
    return [_membership_label_to_name(group) for group in sorted(groups, key=str.lower)]


def _snapshot_get_recursive_groups(
    shell: object, domain: str, principal: str
) -> list[str] | None:
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    direct = _snapshot_get_direct_groups(shell, domain, principal)
    if direct is None:
        return None
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(group_to_parents, dict):
        return direct

    seen: set[str] = set()
    queue: list[str] = [_canonical_membership_label(domain, group) for group in direct]
    results: set[str] = set(direct)

    while queue:
        group_label = queue.pop(0)
        if group_label in seen:
            continue
        seen.add(group_label)
        parents = group_to_parents.get(group_label, []) if group_to_parents else []
        if not parents:
            continue
        for parent in parents:
            parent_name = _membership_label_to_name(parent)
            if parent_name:
                results.add(parent_name)
            parent_label = _canonical_membership_label(domain, parent)
            if parent_label not in seen:
                queue.append(parent_label)

    return sorted(results, key=str.lower)


def _snapshot_get_recursive_group_labels(
    shell: object, domain: str, principal: str
) -> set[str] | None:
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    direct = _snapshot_get_direct_groups(shell, domain, principal)
    if direct is None:
        return None
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(group_to_parents, dict):
        return {_canonical_membership_label(domain, group) for group in direct if group}

    seen: set[str] = set()
    queue: list[str] = [
        _canonical_membership_label(domain, group) for group in direct if group
    ]
    results: set[str] = set(queue)

    while queue:
        group_label = queue.pop(0)
        if group_label in seen:
            continue
        seen.add(group_label)
        parents = group_to_parents.get(group_label, []) if group_to_parents else []
        if not parents:
            continue
        for parent in parents:
            parent_label = _canonical_membership_label(domain, parent)
            if not parent_label:
                continue
            if parent_label not in results:
                results.add(parent_label)
            if parent_label not in seen:
                queue.append(parent_label)

    return results


def _snapshot_get_recursive_group_sids(
    shell: object, domain: str, groups: list[str]
) -> list[str]:
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return []
    label_to_sid = snapshot.get("label_to_sid")
    if not isinstance(label_to_sid, dict):
        return []
    group_sids: list[str] = []
    for group in groups:
        label = _canonical_membership_label(domain, group)
        sid = label_to_sid.get(label)
        if isinstance(sid, str) and sid.strip():
            group_sids.append(sid.strip())
    return sorted(set(group_sids), key=str.upper)


def resolve_principal_groups(
    shell: object,
    domain: str,
    principal: str,
    *,
    include_sids: bool = True,
) -> dict[str, Any]:
    """Resolve recursive group memberships for a principal with fallbacks.

    Resolution order:
        1) memberships.json snapshot
        2) BloodHound
        3) LDAP

    Returns:
        Dict containing:
            groups: list[str]
            group_sids: list[str]
            source: str
    """
    sam_clean = (principal or "").strip()
    domain_clean = (domain or "").strip()
    if not sam_clean or not domain_clean:
        return {"groups": [], "group_sids": [], "source": "none"}

    marked_domain = mark_sensitive(domain_clean, "domain")
    marked_principal = mark_sensitive(sam_clean, "user")
    snapshot_groups = _snapshot_get_recursive_groups(shell, domain_clean, sam_clean)
    if snapshot_groups is not None:
        group_sids = (
            _snapshot_get_recursive_group_sids(shell, domain_clean, snapshot_groups)
            if include_sids
            else []
        )
        print_info_debug(
            "[membership] principal groups resolved from memberships.json for "
            f"{marked_principal}@{marked_domain}: groups={len(snapshot_groups)} "
            f"sids={len(group_sids)}"
        )
        return {
            "groups": sorted(set(snapshot_groups), key=str.lower),
            "group_sids": group_sids,
            "source": "memberships",
        }

    print_info_debug(
        f"[membership] memberships.json unavailable for {marked_principal}@{marked_domain}; "
        "trying BloodHound."
    )

    # BloodHound fallback
    try:
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
            getter = getattr(service, "get_user_groups", None)
            if callable(getter):
                groups = getter(domain_clean, sam_clean, True)
                if isinstance(groups, list):
                    resolved = [
                        _extract_group_name_from_bh(str(group))
                        for group in groups
                        if str(group).strip()
                    ]
                    group_sids: list[str] = []
                    if include_sids:
                        resolver = getattr(
                            service, "get_group_node_by_samaccountname", None
                        )
                        if callable(resolver):
                            for group in resolved:
                                node = resolver(domain_clean, group)
                                if isinstance(node, dict):
                                    sid = (
                                        node.get("objectid")
                                        or node.get("objectId")
                                        or (node.get("properties") or {}).get(
                                            "objectid"
                                        )
                                        or (node.get("properties") or {}).get(
                                            "objectId"
                                        )
                                    )
                                    if isinstance(sid, str) and sid.strip():
                                        group_sids.append(sid.strip())
                    print_info_debug(
                        "[membership] principal groups resolved from BloodHound for "
                        f"{marked_principal}@{marked_domain}: groups={len(resolved)} "
                        f"sids={len(group_sids)}"
                    )
                    return {
                        "groups": sorted(set(resolved), key=str.lower),
                        "group_sids": sorted(set(group_sids), key=str.upper),
                        "source": "bloodhound",
                    }
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    from adscan_core.offline_analysis import (  # noqa: PLC0415
        GAP_MEMBERSHIP,
        note_offline_gap,
        offline_analysis_active,
    )

    if offline_analysis_active(shell):
        # An offline analysis contacts no host: a membership the workspace does
        # not hold stays unknown (declared), never read from the directory.
        note_offline_gap(GAP_MEMBERSHIP)
        print_info_debug(
            f"[membership] no membership recorded for {marked_principal}@{marked_domain}; "
            "offline analysis, the directory is not queried."
        )
        return {"groups": [], "group_sids": [], "source": "none"}

    print_info_debug(
        f"[membership] BloodHound unavailable for {marked_principal}@{marked_domain}; "
        "trying LDAP."
    )

    # LDAP fallback
    try:
        from adscan_internal.cli.ldap import (
            get_recursive_principal_group_sids_in_chain,
            get_recursive_principal_groups_in_chain,
        )

        group_sids = get_recursive_principal_group_sids_in_chain(
            shell, domain=domain_clean, target_samaccountname=sam_clean
        )
        group_names = get_recursive_principal_groups_in_chain(
            shell, domain=domain_clean, target_samaccountname=sam_clean
        )
        print_info_debug(
            "[membership] principal groups resolved from LDAP for "
            f"{marked_principal}@{marked_domain}: groups="
            f"{len(group_names) if isinstance(group_names, list) else 0} "
            f"sids={len(group_sids) if isinstance(group_sids, list) else 0}"
        )
        return {
            "groups": sorted(set(group_names), key=str.lower)
            if isinstance(group_names, list)
            else [],
            "group_sids": sorted(set(group_sids), key=str.upper)
            if isinstance(group_sids, list)
            else [],
            "source": "ldap",
        }
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    return {"groups": [], "group_sids": [], "source": "none"}


def _normalize_machine_account(value: str) -> str:
    from adscan_internal.principal_utils import normalize_machine_account

    return normalize_machine_account(value)


def _derive_domain_sid(snapshot: dict[str, Any]) -> str | None:
    domain_sid = snapshot.get("domain_sid")
    if isinstance(domain_sid, str) and domain_sid:
        return domain_sid
    label_to_sid = snapshot.get("label_to_sid")
    if not isinstance(label_to_sid, dict):
        return None
    for sid in label_to_sid.values():
        if not isinstance(sid, str):
            continue
        domain_sid = attack_paths_core._domain_sid_from_sid(sid)  # noqa: SLF001
        if domain_sid:
            return domain_sid
    return None


def _load_domain_sid_from_domains_data(shell: object, domain: str) -> str | None:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    domain_entry = domains_data.get(domain)
    if not isinstance(domain_entry, dict):
        return None
    domain_sid = domain_entry.get("domain_sid")
    if isinstance(domain_sid, str) and domain_sid:
        return domain_sid
    return None


def _persist_domain_sid(shell: object, domain: str, domain_sid: str) -> None:
    if not isinstance(domain_sid, str) or not domain_sid:
        return
    if not hasattr(shell, "domains_data") or not isinstance(shell.domains_data, dict):
        return
    domain_entry = shell.domains_data.get(domain)
    if not isinstance(domain_entry, dict):
        return
    if domain_entry.get("domain_sid") == domain_sid:
        return
    domain_entry["domain_sid"] = domain_sid
    shell.domains_data[domain] = domain_entry
    marked_domain = mark_sensitive(domain, "domain")
    marked_sid = mark_sensitive(domain_sid, "user")
    print_info_debug(
        f"[membership] persisted domain SID for {marked_domain}: {marked_sid}"
    )
    if hasattr(shell, "save_workspace_data"):
        try:
            shell.save_workspace_data()  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(show_locals=False, exception=exc)


def _should_validate_domain_sid(
    *,
    domain_key: str,
    snapshot: dict[str, Any],
    domain_sid: str | None,
    persisted_sid: str | None,
) -> bool:
    if domain_key in _DOMAIN_SID_VALIDATION_CACHE:
        return False
    if not domain_sid:
        return True
    if not _snapshot_has_sid_metadata(snapshot):
        return True
    if persisted_sid and persisted_sid != domain_sid:
        return True
    return False


def _lookup_domain_sid_via_ldap(shell: object, domain: str) -> str | None:
    try:
        from adscan_internal.services.ldap_query_service import (
            query_shell_ldap_attribute_values,
        )
    except Exception:
        return None

    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    domain_entry = domains_data.get(domain)
    if not isinstance(domain_entry, dict):
        return None
    auth_username = domain_entry.get("username")
    auth_password = domain_entry.get("password")
    pdc = domain_entry.get("pdc")
    if not auth_username or not auth_password or not pdc:
        return None

    query = f"(&(objectClass=domain)(name={domain}))"
    sids = query_shell_ldap_attribute_values(
        shell,
        domain=domain,
        ldap_filter=query,
        attribute="objectSid",
        auth_username=str(auth_username),
        auth_password=str(auth_password),
        pdc=str(pdc),
        prefer_kerberos=True,
        allow_ntlm_fallback=True,
        operation_name="domain SID lookup",
    )
    if sids is None:
        return None
    sids = [sid.strip() for sid in sids if str(sid).strip()]
    if not sids:
        return None
    return sids[0]


def _lookup_user_sid_via_ldap(shell: object, domain: str, username: str) -> str | None:
    try:
        from adscan_internal.services.ldap_query_service import (
            query_shell_ldap_attribute_values,
        )
    except Exception:
        return None
    domain_entry = getattr(shell, "domains_data", {}).get(domain, {})

    auth_username = domain_entry.get("username")
    auth_password = domain_entry.get("password")
    pdc = domain_entry.get("pdc")
    if not auth_username or not auth_password or not pdc:
        return None

    query = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))"
    sids = query_shell_ldap_attribute_values(
        shell,
        domain=domain,
        ldap_filter=query,
        attribute="objectSid",
        auth_username=str(auth_username),
        auth_password=str(auth_password),
        pdc=str(pdc),
        prefer_kerberos=True,
        allow_ntlm_fallback=True,
        operation_name="user SID lookup",
    )
    if sids is None:
        return None
    sids = [sid.strip() for sid in sids if str(sid).strip()]
    if not sids:
        return None
    return sids[0]


def resolve_user_sid(shell: object, domain: str, username: str) -> str | None:
    """Resolve a user's objectSid via snapshot, BloodHound, then LDAP."""
    marked_domain = mark_sensitive(domain, "domain")
    marked_user = mark_sensitive(username, "user")
    snapshot = _load_membership_snapshot(shell, domain)
    if snapshot:
        label_to_sid = snapshot.get("label_to_sid")
        if isinstance(label_to_sid, dict):
            label = _canonical_membership_label(domain, username)
            sid = label_to_sid.get(label)
            if isinstance(sid, str) and sid.strip():
                print_info_debug(
                    f"[membership] user SID resolved from memberships.json for "
                    f"{marked_user}@{marked_domain}: {mark_sensitive(sid, 'user')}"
                )
                return sid.strip()

    try:
        node = _resolve_bloodhound_principal_node(
            shell,
            domain,
            _canonical_membership_label(domain, username),
            entry_kind="user",
            graph=None,
            lookup_name=username,
        )
        sid = _extract_node_object_id(node)
        if isinstance(sid, str) and sid.strip():
            print_info_debug(
                f"[membership] user SID resolved from BloodHound for "
                f"{marked_user}@{marked_domain}: {mark_sensitive(sid, 'user')}"
            )
            return sid.strip()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    sid = _lookup_user_sid_via_ldap(shell, domain, username)
    if sid:
        print_info_debug(
            f"[membership] user SID resolved via LDAP for "
            f"{marked_user}@{marked_domain}: {mark_sensitive(sid, 'user')}"
        )
        return sid

    print_info_debug(
        f"[membership] user SID unresolved for {marked_user}@{marked_domain}."
    )
    return None


def _resolve_domain_sid(
    shell: object, domain: str, snapshot: dict[str, Any]
) -> str | None:
    marked_domain = mark_sensitive(domain, "domain")
    domain_sid = _derive_domain_sid(snapshot)
    persisted_sid = _load_domain_sid_from_domains_data(shell, domain)
    domain_key = str(domain or "").strip().lower()
    if domain_sid:
        if _should_validate_domain_sid(
            domain_key=domain_key,
            snapshot=snapshot,
            domain_sid=domain_sid,
            persisted_sid=persisted_sid,
        ):
            ldap_sid = _lookup_domain_sid_via_ldap(shell, domain)
            _DOMAIN_SID_VALIDATION_CACHE.add(domain_key)
            if ldap_sid and ldap_sid != domain_sid:
                print_info_debug(
                    f"[membership] domain SID mismatch for {marked_domain}: "
                    f"snapshot={mark_sensitive(domain_sid, 'user')} "
                    f"ldap={mark_sensitive(ldap_sid, 'user')}"
                )
                domain_sid = ldap_sid
                snapshot["domain_sid"] = domain_sid
                _persist_domain_sid(shell, domain, domain_sid)
        print_info_debug(
            f"[membership] domain SID resolved from memberships.json for {marked_domain}: "
            f"{mark_sensitive(domain_sid, 'user')}"
        )
        return domain_sid

    domain_sid = persisted_sid
    if domain_sid:
        print_info_debug(
            f"[membership] domain SID loaded from domains_data for {marked_domain}: "
            f"{mark_sensitive(domain_sid, 'user')}"
        )
        snapshot["domain_sid"] = domain_sid
        return domain_sid

    domain_sid = _derive_domain_sid(
        _augment_snapshot_with_attack_graph(shell, domain, snapshot)
    )
    if domain_sid:
        print_info_debug(
            f"[membership] domain SID derived from BloodHound for {marked_domain}: "
            f"{mark_sensitive(domain_sid, 'user')}"
        )
        snapshot["domain_sid"] = domain_sid
        _persist_domain_sid(shell, domain, domain_sid)
        return domain_sid

    domain_sid = _lookup_domain_sid_via_ldap(shell, domain)
    if domain_sid:
        print_info_debug(
            f"[membership] domain SID resolved via LDAP for {marked_domain}: "
            f"{mark_sensitive(domain_sid, 'user')}"
        )
        snapshot["domain_sid"] = domain_sid
        _persist_domain_sid(shell, domain, domain_sid)
        return domain_sid

    try:
        label_to_sid = snapshot.get("label_to_sid")
        label_count = len(label_to_sid) if isinstance(label_to_sid, dict) else 0
        print_info_debug(
            f"[membership] domain SID unresolved for {marked_domain}; "
            f"label_to_sid_count={label_count} persisted_sid={'set' if persisted_sid else 'unset'}"
        )
    except Exception:
        pass
    print_info_debug(
        f"[membership] domain SID unresolved for {marked_domain}; "
        "RID-based membership lookups may be incomplete."
    )
    return None


def resolve_domain_sid(shell: object, domain: str) -> str | None:
    """Return the domain SID through the membership resolution ladder.

    Public entry to :func:`_resolve_domain_sid`: the membership snapshot, the
    recorded ``domains_data`` value, the attack graph, then a directory read.
    ``None`` when nothing could establish it.
    """
    snapshot = _load_membership_snapshot(shell, domain)
    return _resolve_domain_sid(
        shell, domain, snapshot if isinstance(snapshot, dict) else {}
    )


def _resolve_group_label_for_sid(
    snapshot: dict[str, Any],
    domain: str,
    target_sid: str,
) -> str | None:
    if not target_sid:
        return None
    target_sid = str(target_sid).upper()
    sid_to_label = snapshot.get("sid_to_label")
    if isinstance(sid_to_label, dict):
        label = sid_to_label.get(target_sid)
        if isinstance(label, str) and label:
            return _canonical_membership_label(domain, label)
    label_to_sid = snapshot.get("label_to_sid")
    if isinstance(label_to_sid, dict):
        for label, sid in label_to_sid.items():
            if isinstance(sid, str) and sid.upper() == target_sid:
                return _canonical_membership_label(domain, label)
    return None


def is_principal_member_of_rid_from_snapshot(
    shell: object,
    domain: str,
    principal: str,
    rid: int,
) -> bool | None:
    """Check recursive group membership by RID using memberships.json.

    Returns:
        True/False when memberships.json is available, or None when the snapshot
        is missing/unavailable or lacks SID metadata.
    """
    marked_domain = mark_sensitive(domain, "domain")
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        print_info_debug(
            f"[membership] snapshot unavailable for {marked_domain}; "
            "cannot resolve principal membership by RID."
        )
        return None
    label_to_sid = snapshot.get("label_to_sid")
    if not isinstance(label_to_sid, dict) or not label_to_sid:
        print_info_debug(
            f"[membership] snapshot missing SID metadata for {marked_domain}; "
            "cannot resolve principal membership by RID."
        )
        return None
    domain_sid = _resolve_domain_sid(shell, domain, snapshot)
    if not domain_sid:
        print_info_debug(
            f"[membership] domain SID unresolved for {marked_domain}; "
            "cannot resolve principal membership by RID."
        )
        return None
    target_sid = f"{domain_sid}-{rid}"
    print_info_debug(
        f"[membership] principal RID lookup for {marked_domain}: target_sid={mark_sensitive(target_sid, 'user')}"
    )
    groups = _snapshot_get_recursive_groups(shell, domain, principal)
    if groups is None:
        return None
    for group in groups:
        label = _canonical_membership_label(domain, group)
        sid = label_to_sid.get(label)
        if isinstance(sid, str) and sid.upper() == target_sid.upper():
            return True
    return False


def get_users_in_group_rid_from_snapshot(
    shell: object,
    domain: str,
    rid: int,
) -> list[str] | None:
    """Return usernames that belong to a group by RID using memberships.json."""
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    domain_sid = _resolve_domain_sid(shell, domain, snapshot)
    if not domain_sid:
        return None
    target_sid = f"{domain_sid}-{rid}"
    marked_domain = mark_sensitive(domain, "domain")
    print_info_debug(
        f"[membership] group RID lookup for {marked_domain}: "
        f"rid={rid} target_sid={mark_sensitive(target_sid, 'user')}"
    )
    group_label = _resolve_group_label_for_sid(snapshot, domain, target_sid)
    if not group_label:
        return []
    user_groups = snapshot.get("user_to_groups")
    if not isinstance(user_groups, dict):
        return []
    members: list[str] = []
    for user_label in user_groups:
        if not isinstance(user_label, str) or not user_label:
            continue
        recursive_labels = _snapshot_get_recursive_group_labels(
            shell, domain, user_label
        )
        if not recursive_labels:
            continue
        if group_label in recursive_labels:
            members.append(
                attack_paths_core.membership_label_to_real_name(snapshot, user_label)
            )
    return sorted(set(members), key=str.lower)


def _get_users_in_group_label_from_snapshot(
    shell: object,
    domain: str,
    group_label: str,
) -> list[str] | None:
    """Return usernames that recursively belong to one canonical group label."""
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    canonical_group = _canonical_membership_label(domain, group_label)
    if not canonical_group:
        return []
    user_groups = snapshot.get("user_to_groups")
    if not isinstance(user_groups, dict):
        return []
    members: list[str] = []
    for user_label in user_groups:
        if not isinstance(user_label, str) or not user_label:
            continue
        recursive_labels = _snapshot_get_recursive_group_labels(
            shell, domain, user_label
        )
        if not recursive_labels:
            continue
        if canonical_group in recursive_labels:
            members.append(
                attack_paths_core.membership_label_to_real_name(snapshot, user_label)
            )
    return sorted(set(members), key=str.lower)


def resolve_group_name_by_rid(
    shell: object,
    domain: str,
    rid: int,
) -> str | None:
    """Resolve a domain group name by RID using snapshot first, then BloodHound.

    Args:
        shell: Shell-like object with workspace and optional BloodHound access.
        domain: Target AD domain.
        rid: Relative identifier of the target group.

    Returns:
        Group name (without ``@DOMAIN`` suffix) when resolvable, otherwise ``None``.
    """
    marked_domain = mark_sensitive(domain, "domain")
    snapshot = _load_membership_snapshot(shell, domain)
    if snapshot:
        domain_sid = _resolve_domain_sid(shell, domain, snapshot)
        if domain_sid:
            target_sid = f"{domain_sid}-{rid}"
            group_label = _resolve_group_label_for_sid(snapshot, domain, target_sid)
            if group_label:
                group_name = _membership_label_to_name(group_label).strip()
                if group_name:
                    print_info_debug(
                        f"[membership] RID {rid} group resolved from snapshot for "
                        f"{marked_domain}: {mark_sensitive(group_name, 'group')}"
                    )
                    return group_name

    service = getattr(shell, "_get_graph_service", None)
    if service:
        try:
            bh_service = service()
            client = getattr(bh_service, "client", None)
            if client and hasattr(client, "execute_query"):
                escaped_domain = (
                    str(domain or "").replace("\\", "\\\\").replace('"', '\\"')
                )
                query = f"""
                MATCH (g:Group)
                WHERE toLower(coalesce(g.domain, "")) = toLower("{escaped_domain}")
                  AND (
                    coalesce(g.objectid, g.objectId, "") =
                    coalesce(g.domainsid, g.domainSid, "") + "-{rid}"
                  )
                RETURN g
                LIMIT 1
                """
                rows = client.execute_query(query)
                if isinstance(rows, list) and rows:
                    row = rows[0]
                    if isinstance(row, dict):
                        node = row.get("g")
                        if isinstance(node, dict):
                            props = (
                                node.get("properties")
                                if isinstance(node.get("properties"), dict)
                                else {}
                            )
                            raw_name = (
                                props.get("samaccountname")
                                or props.get("samAccountName")
                                or node.get("samaccountname")
                                or node.get("samAccountName")
                                or props.get("name")
                                or node.get("name")
                            )
                            if isinstance(raw_name, str) and raw_name.strip():
                                group_name = raw_name.strip()
                                if "@" in group_name:
                                    group_name = group_name.split("@", 1)[0].strip()
                                if group_name:
                                    print_info_debug(
                                        f"[membership] RID {rid} group resolved from BloodHound for "
                                        f"{marked_domain}: {mark_sensitive(group_name, 'group')}"
                                    )
                                    return group_name
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[membership] BloodHound group RID {rid} lookup failed for {marked_domain}: {exc}"
            )

    print_info_debug(f"[membership] RID {rid} group unresolved for {marked_domain}.")
    return None


def resolve_group_user_members(
    shell: object,
    domain: str,
    group_name: str,
    *,
    enabled_only: bool = True,
    max_results: int = 500,
) -> list[str] | None:
    """Resolve recursive user members of a group by name.

    Resolution order:
        1) memberships.json snapshot
        2) BloodHound recursive membership query

    Args:
        shell: Shell-like object with workspace and optional BloodHound access.
        domain: Target AD domain.
        group_name: Group samAccountName/label (with or without ``@DOMAIN``).
        enabled_only: When True, keep enabled users only.
        max_results: Hard cap to avoid huge result sets.

    Returns:
        Sorted usernames (lowercase), ``[]`` when resolvable but no members, or
        ``None`` when no resolver backend is available.
    """
    marked_domain = mark_sensitive(domain, "domain")
    canonical_group = _canonical_membership_label(domain, group_name)
    if not canonical_group:
        return []

    enabled_users = _load_enabled_users(shell, domain) if enabled_only else None
    if enabled_only and enabled_users is None:
        print_info_debug(
            f"[membership] enabled users list missing for {marked_domain}; "
            "falling back to snapshot/BloodHound enabled flags."
        )

    snapshot = _load_membership_snapshot(shell, domain)
    if isinstance(snapshot, dict):
        group_members, _computers, has_users = (
            attack_paths_core.build_group_member_index(
                snapshot,
                domain,
                include_computers=False,
            )
        )
        if has_users:
            members_labels = group_members.get(canonical_group, set()) or set()
            members = [
                name
                for label in members_labels
                if isinstance(label, str)
                and (
                    name := attack_paths_core.membership_label_to_real_name(
                        snapshot, label
                    )
                )
            ]
            if enabled_users is not None:
                members = [user for user in members if user in enabled_users]
            elif enabled_only:
                enabled_map = snapshot.get("user_enabled")
                if isinstance(enabled_map, dict):
                    members = [user for user in members if enabled_map.get(user, True)]
            unique_members = sorted(set(members), key=str.lower)[:max_results]
            marked_group = mark_sensitive(
                _membership_label_to_name(canonical_group), "group"
            )
            print_info_debug(
                f"[membership] group members resolved from memberships.json for "
                f"{marked_group}@{marked_domain}: {len(unique_members)} member(s)."
            )
            return unique_members

    service = getattr(shell, "_get_graph_service", None)
    if service:
        try:
            bh_service = service()
            client = getattr(bh_service, "client", None)
            if client and hasattr(client, "execute_query"):
                group_base = _membership_label_to_name(canonical_group)
                group_with_domain = canonical_group
                escaped_domain = (
                    str(domain or "").replace("\\", "\\\\").replace('"', '\\"')
                )
                escaped_group = (
                    str(group_base).replace("\\", "\\\\").replace('"', '\\"')
                )
                escaped_group_with_domain = (
                    str(group_with_domain).replace("\\", "\\\\").replace('"', '\\"')
                )
                query = f"""
                MATCH (g:Group)
                WHERE toLower(coalesce(g.domain, "")) = toLower("{escaped_domain}")
                  AND (
                    toLower(coalesce(g.samaccountname, g.samAccountName, "")) = toLower("{escaped_group}")
                    OR toLower(coalesce(g.name, "")) = toLower("{escaped_group_with_domain}")
                  )
                WITH g
                MATCH (m:User)-[:MemberOf*1..]->(g)
                RETURN DISTINCT m
                """
                rows = client.execute_query(query)
                members: list[str] = []
                if isinstance(rows, list):
                    for row in rows:
                        if not isinstance(row, dict):
                            continue
                        node = row.get("m")
                        if not isinstance(node, dict):
                            continue
                        props = (
                            node.get("properties")
                            if isinstance(node.get("properties"), dict)
                            else {}
                        )
                        enabled = node.get("enabled")
                        if enabled_only and enabled_users is None:
                            if enabled is False or props.get("enabled") is False:
                                continue
                        name = (
                            props.get("samaccountname")
                            or props.get("samAccountName")
                            or node.get("samaccountname")
                            or node.get("samAccountName")
                            or props.get("name")
                            or node.get("name")
                        )
                        if isinstance(name, str) and name.strip():
                            members.append(name.strip().lower())
                if enabled_users is not None:
                    members = [user for user in members if user in enabled_users]
                unique_members = sorted(set(members), key=str.lower)[:max_results]
                marked_group = mark_sensitive(group_base, "group")
                print_info_debug(
                    f"[membership] group members resolved from BloodHound for "
                    f"{marked_group}@{marked_domain}: {len(unique_members)} member(s)."
                )
                return unique_members
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            marked_group = mark_sensitive(
                _membership_label_to_name(canonical_group), "group"
            )
            print_info_debug(
                f"[membership] BloodHound group member lookup failed for "
                f"{marked_group}@{marked_domain}: {exc}"
            )

    print_info_debug(
        f"[membership] group member resolvers unavailable for {marked_domain}: "
        f"group={mark_sensitive(_membership_label_to_name(canonical_group), 'group')}"
    )
    return None


def get_recursive_principal_groups_from_snapshot(
    shell: object, domain: str, principal: str
) -> list[str] | None:
    """Return recursive group memberships for a principal using memberships.json.

    Args:
        shell: Shell instance (for workspace + domains dir resolution).
        domain: Target domain.
        principal: Principal label (samAccountName or label).

    Returns:
        List of group names when memberships.json is available, or None when the
        snapshot is missing/unavailable.
    """
    return _snapshot_get_recursive_groups(shell, domain, principal)


def _snapshot_get_direct_group_parents(
    shell: object, domain: str, group_label: str
) -> list[str] | None:
    snapshot = _load_membership_snapshot(shell, domain)
    if not snapshot:
        return None
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(group_to_parents, dict):
        return []
    canonical = _canonical_membership_label(domain, group_label)
    parents = group_to_parents.get(canonical, []) or []
    return [_membership_label_to_name(parent) for parent in parents]


def _expand_group_ancestors(
    domain: str,
    group_label: str,
    group_to_parents: dict[str, Any],
    cache: dict[str, set[str]],
) -> set[str]:
    """Return recursive ancestor groups for a canonical group label."""
    if group_label in cache:
        return cache[group_label]

    def _parent_labels(label: str) -> list[str]:
        parents = group_to_parents.get(label, []) if group_to_parents else []
        if not isinstance(parents, list):
            return []
        labels: list[str] = []
        for parent in parents:
            normalized = _canonical_membership_label(domain, parent)
            if normalized:
                labels.append(normalized)
        return labels

    stack: list[tuple[str, bool]] = [(group_label, False)]
    resolving: set[str] = set()

    while stack:
        current, expanded = stack.pop()
        if current in cache:
            continue

        if expanded:
            results: set[str] = set()
            for parent_label in _parent_labels(current):
                if parent_label == current:
                    continue
                results.add(parent_label)
                parent_cached = cache.get(parent_label)
                if parent_cached:
                    results.update(parent_cached)
            results.discard(current)
            cache[current] = results
            resolving.discard(current)
            continue

        if current in resolving:
            continue
        resolving.add(current)
        stack.append((current, True))

        for parent_label in _parent_labels(current):
            if (
                parent_label in cache
                or parent_label in resolving
                or parent_label == current
            ):
                continue
            stack.append((parent_label, False))

    return cache.get(group_label, set())


def _read_memory_ceiling() -> tuple[int | None, int | None]:
    """Return ``(limit_bytes, available_bytes)`` from the memory probe, best-effort.

    Reuses :func:`adscan_core.memory_probe.read_memory_situation` — the cgroup-aware
    reader (never ``/proc/meminfo`` host RAM when a container cap exists). Returns
    ``(None, None)`` on any failure so the gate proceeds rather than aborting blind.
    """
    try:
        from adscan_core import memory_probe

        situation = memory_probe.read_memory_situation()
        return situation.limit_bytes, situation.available_bytes
    except Exception:  # noqa: BLE001 — a memory read must never break discovery.
        return None, None


def _read_process_resident_bytes() -> int | None:
    """Return this process's resident memory for the gate's projection, best-effort.

    Both seams run with the graph already loaded, so the gate projects from this
    measured figure instead of modelling the floor and the graph's in-memory
    size. ``None`` (unreadable) falls back to the modelled projection.
    """
    try:
        from adscan_core import memory_probe

        return memory_probe.read_process_rss_bytes()
    except Exception:  # noqa: BLE001 — a memory read must never break discovery.
        return None


def _gate_attack_path_memory_pre_dfs(nodes: int, edges: int) -> None:
    """Stage A — project the graph-RESIDENT term only, before the DFS runs.

    DETERMINISTIC and NEAR-CERTAIN-ONLY (2026-09). Stage A projects ONLY the
    graph-resident term (nodes/edges — no path-combinatorics estimate) and, per
    :func:`evaluate_projection`, compares it against the STABLE absolute ceiling
    (``limit_bytes``), never the transient ``available_bytes``. So the verdict is
    reproducible — the SAME graph on the SAME host decides the SAME way regardless
    of what else is running — and it fires only when the graph is literally too big
    to hold, the one thing that is knowable before the DFS.

    Since 15.0.0 the projection only chooses the engine; it never decides
    coverage. It raises the declared abort (interactive or not) only in the
    ``over`` band, a projection at least ``FALLBACK_PROJECTION_RATIO`` times the
    guard's stop line, and the entry point then runs the bounded mode, which
    declares its coverage. Below that band the full compute runs and the live
    guard (``DfsMemoryBudget`` in the DFS, the post-processing bound after it) is
    the authority: a compute that does not fit is stopped there and recovered by
    the bounded mode once its memory is released (``_recover_from_memory_abort``).

    Best-effort: any failure other than the declared abort leaves the compute
    unchanged.
    """
    try:
        from adscan_core.reporting import attack_path_memory_gate as gate

        limit_bytes, available_bytes = _read_memory_ceiling()
        projection = gate.evaluate_projection(
            nodes=nodes,
            edges=edges,
            raw_paths=None,
            limit_bytes=limit_bytes,
            available_bytes=available_bytes,
            stage="pre_dfs",
            resident_bytes=_read_process_resident_bytes(),
        )
        if not projection.exceeds:
            return
        message = gate.operator_message(projection)
    except _AttackPathMemoryBudgetExceeded:
        raise
    except Exception:  # noqa: BLE001 — the pre-DFS gate must never break discovery.
        return

    # The ``over`` band (projected at least FALLBACK_PROJECTION_RATIO times the
    # stop line): the full compute cannot fit, so it goes straight to the bounded
    # mode. examined_routes=0: the DFS never ran. Anything below that band runs
    # the full compute under the live guard, which decides.
    raise _AttackPathMemoryBudgetExceeded(
        message,
        examined_routes=0,
        projected_peak_bytes=projection.projected_peak_bytes,
        before_discovery=True,
    )


def _estimate_affected_count_for_gate(
    shell: object,
    domain: str,
    *,
    scope: str = "domain",
    start_principal_count: int = 0,
) -> int:
    """Return a CONSERVATIVE upper bound on the per-path blast radius, best-effort.

    The memory gate's affected-aware path term needs ``affected_count`` — how many
    principals each surviving path stores in its ``meta.affected_users`` list — but
    that value is resolved only later, INSIDE the post-processing stage this gate
    protects (:func:`_apply_affected_user_metadata`), AFTER this seam fires. So the
    gate must estimate it, and the estimate must be conservative in the SAFE
    direction: OVER-estimate the blast radius, so the projection over-shoots and the
    gate errs toward a clean early stop, never toward letting the run reach the OOM.

    **The upper bound is SCOPE-DEPENDENT — the estimate must reflect the scope.**
    A path's ``affected_users`` list holds the START principals it advances, so its
    size can never exceed the number of principals the query STARTS from:

    - **``domain`` scope** — the query starts from every node, and broad-group
      (Domain Users) convergence genuinely makes each path's ``affected_users`` wide.
      The faithful upper bound is the domain's ENABLED-PRINCIPAL count (a large
      corporate directory has thousands, the true convergence blast radius the
      affected slope charges for). This is the calibrated behaviour (commit
      ``0a2a349ae``) and is preserved unchanged.
    - **``owned`` / ``user`` / ``principals`` scope** — the query starts from the
      owned / named / explicit principal set only, so a path can affect no more than
      that set. Using the domain-wide enabled count here OVER-projects by the ratio
      ``enabled_users / start_principals`` (measured 21–33x on Exchange-heavy
      directories, where the real per-path ``affected_users`` is ~1), which aborts a
      perfectly-sized owned run to zero routes — a silent false-negative. The
      faithful upper bound is the START-principal count.

    Returns ``0`` when no bound can be read — the projection then degrades to the
    base per-raw term, safe but no worse than the prior model.
    """
    scope_norm = str(scope or "").strip().lower()
    if scope_norm in {"owned", "user", "principals"}:
        # The blast radius is bounded by the number of START principals: a path
        # from a single owned principal advances at most that set, never the whole
        # directory. ``start_principal_count`` is the conservative upper bound for
        # these scopes; fall through to the domain-wide estimate only when it is
        # unknown (0), so a working projection never degrades to the base term
        # needlessly.
        if start_principal_count > 0:
            return start_principal_count
    try:
        enabled = get_enabled_users_for_domain(shell, domain)
        if enabled:
            return len(enabled)
        domain_users = get_domain_users_for_domain(shell, domain)
        if domain_users:
            return len(domain_users)
    except Exception:  # noqa: BLE001 — an estimate must never break discovery.
        return 0
    return 0


def _gate_attack_path_memory_post_dfs(
    *,
    shell: object,
    domain: str,
    nodes: int,
    edges: int,
    raw_paths: int,
    scope: str = "domain",
    start_principal_count: int = 0,
) -> None:
    """Stage B — project the full peak now that ``raw_paths`` is known.

    The DFS is done and its raw route count is the term that most often blows the
    budget. There is a large safety window here: the DFS finishes with RSS flat,
    then the decoration/ordering stages spike memory. So this is the moment to
    project the FULL peak and, if it crosses the threshold, ABORT before those
    stages run — saving both the wasted CPU and the fatal allocation. On a decision
    to abort this raises :class:`_AttackPathMemoryBudgetExceeded`; on any internal
    error it returns silently so the compute proceeds unchanged.

    The peak model is affected-aware (each surviving path stores its blast-radius
    list), but the true per-path blast radius is resolved only later, so this seam
    passes a CONSERVATIVE upper bound (:func:`_estimate_affected_count_for_gate`)
    that makes the projection over-shoot rather than miss. That bound is
    SCOPE-DEPENDENT: at ``owned``/``user``/``principals`` scope the blast radius is
    bounded by ``start_principal_count`` (a path from one owned principal cannot
    affect more than the start set); at ``domain`` scope it is the domain-wide
    enabled-principal count (broad-group convergence). The graph-density regime
    (keyed on ``nodes``/``edges``/``raw_paths``) is folded in by the gate itself.
    """
    try:
        from adscan_core.reporting import attack_path_memory_gate as gate

        limit_bytes, available_bytes = _read_memory_ceiling()
        affected_count = _estimate_affected_count_for_gate(
            shell,
            domain,
            scope=scope,
            start_principal_count=start_principal_count,
        )
        projection = gate.evaluate_projection(
            nodes=nodes,
            edges=edges,
            raw_paths=raw_paths,
            limit_bytes=limit_bytes,
            available_bytes=available_bytes,
            stage="post_dfs",
            affected_count=affected_count,
            resident_bytes=_read_process_resident_bytes(),
        )
        if not projection.exceeds:
            return
        message = gate.operator_message(projection)
    except _AttackPathMemoryBudgetExceeded:
        raise
    except Exception:  # noqa: BLE001 — a gate failure must never break discovery.
        return
    # Raise OUTSIDE the try so the abort signal is not swallowed by the broad
    # except above. The operator message reaches the terminal at the catch site.
    raise _AttackPathMemoryBudgetExceeded(
        message,
        examined_routes=raw_paths,
        projected_peak_bytes=projection.projected_peak_bytes,
    )


def _choose_attack_path_engine(graph: dict[str, Any]) -> str:
    """Return the attack-path engine to use for ``graph``: ``"dfs"`` or ``"fallback"``.

    Pure pre-DFS routing decision for the hybrid switch. Runs the cheap
    explosion predictor (one edge pass counting control mega-hubs) over a
    normalized ``{"nodes": <list>, "edges": <list>}`` view — the predictor
    expects ``nodes`` as a list, so a dict node-map is flattened to its values.
    Returns ``"fallback"`` when the graph carries the dense hub-mesh signature
    the all-simple-paths DFS explodes on, else ``"dfs"`` (the byte-identical
    default path). Never raises — an unreadable graph routes to the DFS.
    """
    try:
        nodes = graph.get("nodes") if isinstance(graph, dict) else None
        edges = graph.get("edges") if isinstance(graph, dict) else None
        normalized = {
            "nodes": list(nodes.values()) if isinstance(nodes, dict) else (nodes or []),
            "edges": edges or [],
        }
        return "fallback" if predicts_explosion(normalized) else "dfs"
    except Exception:  # noqa: BLE001 — a routing miss must never break discovery.
        return "dfs"


def _engine_label(force_perterminal: bool) -> str:
    """Return the HONEST engine label for a debug line — never a static string.

    Reflects the engine that ACTUALLY ran, so a bounded fallback can no longer be
    mis-read as a complete DFS:

    * ``"perterminal"`` — the bounded per-terminal engine ran, because it was
      forced for this run (``force_perterminal``, e.g. the memory-abort recovery or
      the reachable-explosion predictor) OR selected via the
      ``ADSCAN_ATTACK_PATH_ENGINE=perterminal`` env.
    * ``"local-dfs"`` — the complete all-simple-paths DFS ran (the default).

    This mirrors the ``engine_used`` marker recorded by
    :func:`_record_attack_path_engine_used` (``"fallback"`` ↔ ``perterminal``,
    ``"dfs"`` ↔ ``local-dfs``). Best-effort: an env read failure defaults to the
    ``force_perterminal`` signal and never breaks discovery.
    """
    perterminal = bool(force_perterminal)
    if not perterminal:
        try:
            perterminal = attack_graph_core._perterminal_engine_selected()
        except Exception:  # noqa: BLE001 — a debug label must never break discovery.
            perterminal = False
    return "perterminal" if perterminal else "local-dfs"


def _effective_engine_label(shell: object, force_perterminal: bool) -> str:
    """Return the REAL engine label, preferring the recorded engine marker.

    The local ``force_perterminal`` flag reflects only whether THIS call forced
    the bounded engine; a DEEPER memory-abort RECOVERY (inside a scope compute)
    switches to the bounded fallback and records it on
    ``shell._attack_path_engine_used`` ("fallback"/"dfs"), which the local flag
    never sees. So a fallback that happened via recovery would read ``local-dfs``
    at the orchestration summary if keyed only on the local flag. Prefer the
    authoritative recorded marker (``"fallback"`` ↔ ``perterminal``, ``"dfs"`` ↔
    ``local-dfs``); a forced-bounded run is always ``perterminal``; otherwise fall
    back to :func:`_engine_label`. Best-effort/debug-only: never raises.
    """
    recorded = None
    try:
        recorded = getattr(shell, "_attack_path_engine_used", None)
    except Exception:  # noqa: BLE001 — a debug label must never break discovery.
        recorded = None
    if force_perterminal or recorded == "fallback":
        return "perterminal"
    if recorded == "dfs":
        return "local-dfs"
    return _engine_label(force_perterminal)


def _resolve_scope_start_node_ids(
    shell: object,
    domain: str,
    *,
    scope_norm: str,
    username: str | None,
    principals: list[str] | None,
    graph: dict[str, Any],
) -> set[str] | None:
    """Resolve the start-node id set the reachable-explosion predicate walks from.

    The reachability-aware predictor (:func:`predicts_explosion_reachable`) counts
    a control mega-hub only when an owned/start principal can actually reach it, so
    it needs the scope's start set. This mirrors
    :func:`adscan_internal.services.attack_paths_core._resolve_start_node_ids_for_scope`
    for the service-layer scope vocabulary — which adds ``owned`` on top of
    ``user``/``principals``/``domain``:

    * ``user`` — the single principal named by ``username`` (empty set when the
      label resolves to no node, so the predicate never fires spuriously);
    * ``principals`` — every listed principal that resolves to a node;
    * ``owned`` — every owned principal (across trusted domains) that resolves to a
      node;
    * ``domain`` — the real domain-scope source set (enabled non-high-value users +
      the synthetic unauth entry) via
      :func:`adscan_internal.services.attack_graph_core.derive_domain_scope_source_ids_for_graph`,
      so :func:`predicts_explosion_reachable` only fires when an actual domain-scope
      start principal reaches a control mega-hub — an orphan hub (no members) no
      longer forces the bounded engine on a domain the DFS would complete.

    Never raises: an unexpected resolution failure returns ``None`` so the
    predicate falls back to the raw structural count (the conservative, pre-change
    behaviour) rather than silently skipping the routing.

    Args:
        shell: The shell holding ``domains_data`` (owned-principal resolution).
        domain: The domain whose paths are computed.
        scope_norm: The normalized scope (``domain``/``user``/``owned``/``principals``).
        username: The single principal for ``user`` scope.
        principals: The explicit principal list for ``principals`` scope.
        graph: The loaded attack graph (nodes as a dict) for label resolution.

    Returns:
        The resolved start-node id set (including the domain-scope source set), an
        empty set when a scoped compute resolves to no node, or ``None`` on a
        resolution failure (the predicate then falls back to the raw structural
        count — the conservative pre-change behaviour).
    """
    try:
        if scope_norm == "domain":
            # The real domain-scope start set (enabled non-high-value users + the
            # synthetic unauth entry) via the shared SSOT, so the reachability
            # basis matches the DFS sources. An orphan control mega-hub no enabled
            # user reaches (e.g. Account Operators with no members) is now
            # correctly seen as unreachable → the domain routes to the full DFS
            # instead of the bounded fallback. Empty set only for a graph with no
            # eligible start node (the predicate then never fires).
            return attack_graph_core.derive_domain_scope_source_ids_for_graph(graph)
        if scope_norm == "user":
            label = str(username or "").strip()
            node_id = _find_node_id_by_label(graph, label) if label else None
            return {node_id} if node_id else set()
        if scope_norm == "principals":
            labels = [
                str(principal or "").strip()
                for principal in (principals or [])
                if str(principal or "").strip()
            ]
        elif scope_norm == "owned":
            labels = get_attack_path_owned_principal_labels(
                shell, domain, include_trusted_domains=True
            )
        else:
            return None
        ids: set[str] = set()
        for label in labels:
            node_id = _find_node_id_by_label(graph, label)
            if node_id:
                ids.add(node_id)
        return ids
    except Exception:  # noqa: BLE001 — a routing miss must never break discovery.
        return None


def _service_scope_predicts_explosion(
    shell: object,
    base_graph: dict[str, Any],
    start_node_ids: set[str] | None,
    *,
    scope: str = "domain",
) -> bool:
    """Return True when the reachable-explosion predictor fires for a scope's start set.

    Thin delegation to the shared fallback DECISION
    (:func:`attack_paths_core.proactive_fallback_predicted`) so the service
    wrappers, the REPL summaries entry point and the web CTEM cannot answer
    "which traversal engine" three different ways. This function owns only the
    SERVICE-side side effect the decision does not carry: stamping the engine
    marker on the shell when the fallback is chosen.

    The PROACTIVE routing check the service-layer computes
    (:func:`compute_display_paths_for_domain` / ``_for_user`` / ``_for_principals``)
    run BEFORE the DFS. The deliverable / report path
    (:func:`adscan_internal.services.report_attack_paths.compute_report_attack_paths`)
    and the attack-path execution reconciler call those computes DIRECTLY — not
    through :func:`_compute_attack_path_summaries_inner` — so without this they got
    NO proactive routing and paid a full DFS abort before the reactive memory-gate
    recovery. It mirrors the inner beacon's decision exactly: a dense hub-mesh that
    an actual scope start principal can reach routes to the bounded per-terminal
    engine early. Best-effort: a routing miss returns ``False`` (run the DFS) and
    never breaks discovery. Records the engine marker when it fires.
    """
    fired = attack_paths_core.proactive_fallback_predicted(
        base_graph, scope=scope, start_node_ids=start_node_ids
    )
    if fired:
        _record_attack_path_engine_used(
            shell, engine="fallback", reason="predicted_explosion"
        )
    return bool(fired)


def _record_attack_path_engine_used(
    shell: object, *, engine: str, reason: str | None = None
) -> None:
    """Record which traversal engine produced the result (best-effort, non-JSON-safe).

    Stored on the shell as plain attributes (NOT ``domains_data`` — must never
    reach ``save_workspace_data`` as unexpected state) so downstream coverage /
    reporting can read which engine ran and why the fallback fired. Best-effort;
    never raises.
    """
    try:
        setattr(shell, "_attack_path_engine_used", str(engine))
        setattr(shell, "_attack_path_fallback_reason", reason)
    except Exception:  # noqa: BLE001 — the marker is best-effort telemetry.
        pass


def _reset_attack_path_coverage_status_line(shell: object) -> None:
    """Reset the once-per-compute guard for the coverage-status INFO line.

    Called at the top of every top-level attack-path compute entry so a bounded
    run in THIS compute surfaces its coverage line exactly once, regardless of how
    many internal recovery/emit points fire. Best-effort; never raises.
    """
    try:
        setattr(shell, "_attack_path_coverage_line_shown", False)
    except Exception:  # noqa: BLE001 — the guard is best-effort.
        pass


def _emit_attack_path_coverage_status_line(shell: object, coverage_view: Any) -> None:
    """Surface a BOUNDED/SAMPLED coverage boundary to the operator at INFO, once.

    When a compute actually ran bounded, the coverage boundary is a data-gap
    DISCLOSURE the operator must see at INFO by default (not only under
    ``--debug``): so it prints the SAME client-facing coverage sentence the
    deliverable carries (CLAUDE.md § "A bounded computation is a data gap") —
    NEVER the internal engine name and NEVER the memory reason (those stay
    ``--debug``). A COMPLETE run has no gap and prints nothing. Fires at most once
    per top-level compute via the guard reset by
    :func:`_reset_attack_path_coverage_status_line`, so the several internal
    emit points (proactive fallback, abort recovery, hard stop) collapse to one
    line. Best-effort; never raises.
    """
    try:
        if not isinstance(coverage_view, Mapping):
            return
        if not coverage_view.get("has_gap"):
            return
        statement = str(coverage_view.get("statement") or "").strip()
        if not statement:
            return
        if getattr(shell, "_attack_path_coverage_line_shown", False):
            return
        try:
            setattr(shell, "_attack_path_coverage_line_shown", True)
        except Exception:  # noqa: BLE001 — the guard is best-effort.
            pass
        print_info(statement)
    except Exception:  # noqa: BLE001 — the coverage line is best-effort.
        pass


#: Scopes whose computation must NOT write the per-domain persisted
#: ``attack_path_coverage`` block. The block is per-DOMAIN while computations are
#: per-SCOPE, so it describes exactly ONE thing: the canonical domain-listing
#: computation that produced the path set the deliverable renders. An interactive
#: ``owned`` / ``user`` / ``principals`` query is a different question over a
#: different start set, and letting one of those relabel the domain listing is how
#: a single historical fallback latched the whole report to "sampled" coverage.
#: A caller that declares no scope (the report / deliver derivation, the shared
#: recovery helper's default) IS the domain-listing path and does persist.
_COVERAGE_NON_OWNING_SCOPES = frozenset({"user", "principals", "owned"})

#: Mirror of ``attack_path_coverage.REASON_PREDICTED_EXPLOSION``, resolved at
#: import time so the proactive branch does not pay an import inside a hot path.
#: Falls back to the literal if the coverage module is unavailable (an appliance
#: slice), since the reason is operator/telemetry metadata and never client prose.
try:  # pragma: no cover - the import is available in every shipped runtime
    from adscan_core.reporting.attack_path_coverage import (
        REASON_PREDICTED_EXPLOSION as _REASON_PREDICTED_EXPLOSION,
    )
except Exception:  # noqa: BLE001
    _REASON_PREDICTED_EXPLOSION = "predicted_explosion"


def _scope_owns_domain_coverage(scope: Any) -> bool:
    """Return whether a computation of ``scope`` may write the domain coverage block."""
    normalized = str(scope or "").strip().lower()
    return normalized not in _COVERAGE_NON_OWNING_SCOPES


#: Set while a NON-canonical domain-scope computation runs. The per-domain
#: ``attack_path_coverage`` block describes ONE computation, the canonical domain
#: listing the deliverable and the web render; a capped (``max_paths``),
#: retargeted, shallower or filter-scoped domain computation answers a different
#: question, and letting it write was "last writer wins" on the block. Measured
#: case: the end-of-scan recap's headline lookup (``max_paths=1``) returned 0
#: routes and recorded "complete" over the domain block seconds after the
#: canonical listing had recorded 30. A ContextVar so every nested writer
#: (complete, sampled, memory-abort recovery) inherits the decision without
#: threading a flag through each one.
_DOMAIN_COVERAGE_WRITE_SUPPRESSED: ContextVar[bool] = ContextVar(
    "adscan_domain_coverage_write_suppressed", default=False
)


@contextmanager
def _suppress_domain_coverage_write(active: bool) -> Iterator[None]:
    """Suppress per-domain coverage writes for the duration, when ``active``.

    A no-op when ``active`` is false, so a canonical computation nested inside a
    non-canonical one never re-enables writes.
    """
    if not active:
        yield
        return
    token = _DOMAIN_COVERAGE_WRITE_SUPPRESSED.set(True)
    try:
        yield
    finally:
        _DOMAIN_COVERAGE_WRITE_SUPPRESSED.reset(token)


def _is_canonical_domain_listing(
    *,
    max_depth: int,
    max_paths: int | None,
    target: str,
    target_mode: str,
    keep_longest: bool,
    allow_owned_terminal_target: bool,
    summary_filters: "AttackPathSummaryFilters | None" = None,
    enumeration_cap: int | None = None,
) -> bool:
    """Return whether a domain-scope computation IS the canonical domain listing.

    The canonical listing is the one the report, the scan-end snapshot and the
    web all render (:func:`report_attack_paths.compute_report_attack_paths`):
    ``target="highvalue"``, ``target_mode="object"``, ``keep_longest=True``, no
    route cap, no owned-terminal widening, no post-compute filter, at the
    canonical effective depth or deeper. Only that computation may write the
    per-domain coverage block. Fails closed (``False``) on unreadable input, so
    an odd caller can never relabel the block.
    """
    try:
        from adscan_internal.services.report_attack_paths import (  # noqa: PLC0415
            REPORT_ATTACK_PATH_MAX_DEPTH,
        )

        # A listing cap returns only the top N of the canonical set, so its result
        # is not the set the block describes; an enumeration bound may have stopped
        # discovery early. Neither may write.
        if max_paths is not None or enumeration_cap is not None:
            return False
        if str(target or "").strip().lower() != "highvalue":
            return False
        if str(target_mode or "").strip().lower() != "object":
            return False
        if not keep_longest or allow_owned_terminal_target:
            return False
        if isinstance(summary_filters, AttackPathSummaryFilters) and (
            summary_filters.target_labels or summary_filters.terminal_relations
        ):
            return False
        canonical_depth = _effective_max_depth(
            REPORT_ATTACK_PATH_MAX_DEPTH, scope="domain", target="highvalue"
        )
        effective_depth = _effective_max_depth(
            int(max_depth), scope="domain", target="highvalue"
        )
        return effective_depth >= canonical_depth
    except Exception:  # noqa: BLE001 — fail closed: no ownership on doubt.
        return False


def _apply_listing_cap(
    records: list[dict[str, Any]], max_paths: int | None
) -> list[dict[str, Any]]:
    """Return the top ``max_paths`` routes of the FINAL, ordered listing.

    SSOT for what a ``max_paths`` cap means on every public attack-path entry
    point: the first N routes of the listing AFTER every post-processing rule
    (minimize, collapse, filters, the origin fold) has run, in the listing's own
    order. It is applied LAST and never reaches the DFS. Before this the value was
    forwarded into discovery as a raw-candidate bound, so the one capped candidate
    was routinely discarded by post-processing: the end-of-scan recap asked for
    ``max_paths=1`` and got 0 routes on a domain whose listing had 30.

    A resource bound on discovery is a different thing with its own parameter,
    ``enumeration_cap``, which is declared when it truncates
    (:func:`_note_enumeration_cap_reached`).
    """
    if max_paths is None or not isinstance(records, list):
        return records
    try:
        cap = int(max_paths)
    except (TypeError, ValueError):
        return records
    if cap <= 0:
        return records
    return records[:cap]


def _note_enumeration_cap_reached(
    truncated: bool, enumeration_cap: int | None, *, domain: str, scope: str
) -> None:
    """Declare on the terminal that discovery stopped at the enumeration bound.

    ``enumeration_cap`` (the operator's ``ADSCAN_ATTACK_PATHS_COMPUTE_MAX``
    memory workaround) stops the DFS after N raw candidate routes, so the listing
    built from them is a bounded sample, never the complete set. A bounded
    computation is a data gap: say so instead of letting the listing read as
    exhaustive. Best-effort; never raises.
    """
    try:
        if not truncated or enumeration_cap is None:
            return
        print_warning(
            f"Attack-path discovery for {mark_sensitive(domain, 'domain')} ({scope} scope) "
            f"stopped at the configured limit of {int(enumeration_cap)} candidate routes "
            "(ADSCAN_ATTACK_PATHS_COMPUTE_MAX). Routes beyond that limit were not "
            "evaluated, so this listing is incomplete."
        )
    except Exception:  # noqa: BLE001 - a declaration never breaks the compute
        return


def _carry_known_complete_route_counts(
    shell: object, domain: str, block: dict[str, Any]
) -> dict[str, Any]:
    """Keep the route counts of a COMPLETE record when a later seam has none.

    ``get_attack_path_summaries`` records COMPLETE again right after the domain
    compute it wraps has recorded COMPLETE with the real counts. The outer seam
    sees only the filtered, origin-folded listing, so it has no count of its own,
    and letting it overwrite would blank the counts the compute just measured:
    the exact "complete over zero examined routes" block this repairs. So a
    count-less COMPLETE record reuses the counts of a COMPLETE block already
    persisted. Only COMPLETE onto COMPLETE: over a sampled or bounded block the
    record still clears the latch and its counts stay unknown (``None``), never
    a figure borrowed from a different kind of run. Best-effort: any failure
    returns the block unchanged.
    """
    try:
        from adscan_core.reporting.attack_path_memory_gate import (
            COVERAGE_MODE_COMPLETE,
            build_attack_path_coverage,
        )
        from adscan_core.reporting.technical_report import read_attack_path_coverage

        if block.get("mode") != COVERAGE_MODE_COMPLETE:
            return block
        if block.get("reported_routes") is not None:
            return block
        prior = read_attack_path_coverage(shell, domain)
        if not isinstance(prior, dict) or prior.get("mode") != COVERAGE_MODE_COMPLETE:
            return block
        prior_reported = prior.get("reported_routes")
        if not isinstance(prior_reported, int):
            return block
        prior_examined = prior.get("examined_routes")
        return build_attack_path_coverage(
            examined_routes=(
                prior_examined if isinstance(prior_examined, int) else None
            ),
            reported_routes=prior_reported,
        )
    except Exception as exc:  # noqa: BLE001 — carrying counts is best-effort.
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return block


def _record_attack_path_coverage_for_compute(
    shell: object,
    domain: str,
    coverage: "AttackPathCoverage",
    *,
    scope: str | None = None,
    emit: bool = True,
) -> dict[str, Any] | None:
    """Persist the coverage of the computation that JUST ran, and disclose it.

    The ONE writer of the per-domain ``attack_path_coverage`` block, and the half
    of the fallback-decision SSOT that was missing: before this, the block was
    written ONLY when discovery fell back, never when it completed. Nothing
    cleared it, so the record was a one-way latch — a workspace that sampled once
    read as "sampled" on every later render, including renders whose computation
    completed. A bounded computation is a data gap that must be declared (CLAUDE.md
    § "A bounded computation is a data gap"); the same rule forbids declaring a
    bound that did not happen, so a COMPLETE computation records COMPLETE and
    overwrites the stale declaration.

    The coverage travels IN BAND with the path set it describes: callers build the
    :class:`~adscan_core.reporting.attack_path_coverage.AttackPathCoverage` for the
    outcome they actually observed (complete / predicted-explosion sample / abort
    recovery) and hand it here, instead of each seam re-deriving a block shape.

    Args:
        shell: The workspace-bearing shell (resolves ``technical_report.json``).
        domain: The domain whose block is written.
        coverage: The coverage of the computation that just produced the paths.
        scope: The computation's scope. A non-owning scope (see
            :data:`_COVERAGE_NON_OWNING_SCOPES`) skips the write entirely so it
            cannot relabel the canonical domain listing.
        emit: Whether to surface the client-facing coverage sentence to the
            operator now. The abort seam passes ``False`` because its hard-stop
            record is provisional: a successful bounded recompute overwrites it
            with the SAMPLED declaration, and the once-per-compute guard would
            otherwise let the provisional wording win the race.

    Returns:
        The persisted block, or ``None`` when the write was skipped or failed.
        Best-effort: never raises into the caller.
    """
    if not _scope_owns_domain_coverage(scope):
        return None
    if _DOMAIN_COVERAGE_WRITE_SUPPRESSED.get():
        print_info_debug(
            "[attack_paths] coverage write skipped: non-canonical domain "
            f"computation for {mark_sensitive(domain, 'domain')}"
        )
        return None
    try:
        from adscan_core.reporting.attack_path_memory_gate import (
            attack_path_coverage_view,
        )
        from adscan_core.reporting.technical_report import (
            record_attack_path_coverage,
        )

        block = _carry_known_complete_route_counts(shell, domain, coverage.to_block())
        record_attack_path_coverage(shell, domain, coverage=block)
        _sync_attack_path_resource_coverage(shell, domain, block)
        if emit:
            _emit_attack_path_coverage_status_line(
                shell, attack_path_coverage_view(block)
            )
        return block
    except Exception as record_exc:  # noqa: BLE001
        telemetry.capture_exception(record_exc)
        print_exception(exception=record_exc)
        return None


#: Machine token of an attack-path discovery stopped at the memory ceiling, in
#: the phase record (``scan_progress``) and ``coverage.json``.
_ATTACK_PATHS_MEMORY_TOKEN = "memory:attack_paths"


def _sync_attack_path_resource_coverage(
    shell: object, domain: str, block: dict[str, Any]
) -> None:
    """Mirror the canonical attack-path coverage into ``resource_coverage``.

    One gap, one sentence: when discovery STOPPED at the memory ceiling (the
    bounded mode, no recovered result) the ``attack_paths`` stage entry carries
    the ``attack_path_coverage`` statement verbatim, and the
    ``attack_paths_discovery`` phase is marked incomplete (``adscan ci`` exits
    3). Any later canonical computation (complete, or recovered into a sampled
    result) clears both, since the block describes the latest computation.
    Best-effort; never raises.
    """
    try:
        from adscan_core.reporting.attack_path_memory_gate import (  # noqa: PLC0415
            COVERAGE_MODE_BOUNDED,
        )
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            STAGE_ATTACK_PATHS,
            build_resource_coverage,
        )
        from adscan_internal.services import scan_progress  # noqa: PLC0415
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        phase_id = "attack_paths_discovery"
        if block.get("mode") == COVERAGE_MODE_BOUNDED:
            record_stage_coverage(
                shell,
                domain,
                build_resource_coverage(
                    stage=STAGE_ATTACK_PATHS,
                    unit="candidate routes",
                    examined=block.get("examined_routes"),
                    statement=block.get("statement"),
                ),
                replace_stage=STAGE_ATTACK_PATHS,
            )
            scan_progress.mark_phase_incomplete(
                shell,
                domain,
                phase_id,
                reasons=(_ATTACK_PATHS_MEMORY_TOKEN,),
                detail="Attack-path discovery stopped within the available memory.",
            )
            return
        # The session's record AND a stop an earlier process persisted only in
        # the technical report; the phase's own memory reason goes with it.
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            clear_stage_coverage,
        )

        clear_stage_coverage(shell, domain, STAGE_ATTACK_PATHS)
    except Exception as exc:  # noqa: BLE001 - a coverage mirror never breaks discovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _handle_attack_path_memory_abort(
    shell: object,
    domain: str,
    exc: "_AttackPathMemoryBudgetExceeded",
    *,
    scope: str | None = None,
) -> dict[str, Any] | None:
    """Handle a memory-gate abort: operator terminal line + client coverage record.

    Two audiences, two messages (CLAUDE.md § "A bounded computation is a data
    gap"): the OPERATOR gets the real cause and remedy on the terminal (projected
    memory, the ceiling, resize-or-free); the CLIENT deliverable gets only the
    coverage boundary — how many routes were examined and that the set is not
    exhaustive — never the internal reason and never a verdict about their
    directory. Returns the recorded BOUNDED coverage block (or ``None`` on
    failure) so the recovery seam can surface its client-facing coverage line at
    INFO iff the bounded recompute never overwrites it with a SAMPLED result.
    Best-effort; never raises.
    """
    _print_attack_path_memory_operator_notice(exc)
    try:
        from adscan_core.reporting.attack_path_coverage import (
            REASON_DFS_ABORTED,
            AttackPathCoverage,
        )

        return _record_attack_path_coverage_for_compute(
            shell,
            domain,
            AttackPathCoverage.fallback(
                reason=REASON_DFS_ABORTED,
                examined_routes=exc.examined_routes,
                hard_stop=True,
            ),
            scope=scope,
            # Provisional: a successful bounded recompute overwrites this with the
            # SAMPLED declaration, and the recovery seam emits whichever stands.
            emit=False,
        )
    except Exception as record_exc:  # noqa: BLE001
        telemetry.capture_exception(record_exc)
        print_exception(exception=record_exc)
        return None


def _print_attack_path_memory_operator_notice(
    exc: "_AttackPathMemoryBudgetExceeded",
) -> None:
    """The operator's copy of an attack-path memory stop, through the memory SSOT.

    Before any route was examined (the projection's ``over`` band) it is the
    pre-stage notice: with the memory available, ADscan examines a representative
    sample, and the full set needs about the projected figure. A stop during or
    after the search is the stop panel: what stopped, what was kept, the projected
    need when the gate measured one (none from the in-search bound, which only
    knows it crossed the line), the ways to give ADscan more memory that apply
    here, and "reopen this workspace and choose Resume". Falls back to the
    one-line message; never raises.
    """
    try:
        from adscan_core.memory_guard import (  # noqa: PLC0415
            MemoryCeilingReached,
            MemoryGuard,
            build_memory_prestage_notice,
            print_memory_stop_panel,
        )
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            STAGE_ATTACK_PATHS,
        )

        reading = MemoryGuard(STAGE_ATTACK_PATHS).sample()
        if exc.before_discovery:
            print_warning(
                build_memory_prestage_notice(
                    projected_peak_bytes=exc.projected_peak_bytes,
                    ceiling_bytes=reading.ceiling_bytes,
                    unit="routes",
                )
            )
            return
        print_memory_stop_panel(
            MemoryCeilingReached(
                stage=STAGE_ATTACK_PATHS,
                units_done=exc.examined_routes,
                reading=reading,
            ),
            unit="candidate routes",
            estimate_bytes=exc.projected_peak_bytes,
        )
    except Exception as notice_exc:  # noqa: BLE001 — the operator line is best-effort.
        telemetry.capture_exception(notice_exc)
        try:
            print_warning(exc.operator_message)
        except Exception:  # noqa: BLE001
            pass


def _operator_declines_sampled_routes(
    shell: object, exc: "_AttackPathMemoryBudgetExceeded"
) -> bool:
    """Whether the operator chose to stop instead of continuing with a sample.

    Asked only before discovery (the projection decided) and only in an
    interactive run, through the centralised prompt helper with the safe default
    (continue). An unattended run continues; the sampled coverage it records is
    the record. Never changes which routes are computed when it continues.
    """
    if not exc.before_discovery:
        return False
    try:
        from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415

        if is_non_interactive(shell):
            return False
        from adscan_core.rich_output import confirm_ask  # noqa: PLC0415

        return not _prompt_events.ask_as("attack_graph.operator_declines_sampled_routes", confirm_ask)(
            "Continue with a representative sample of routes?", default=True
        )
    except Exception as prompt_exc:  # noqa: BLE001 — never block discovery on a prompt
        telemetry.capture_exception(prompt_exc)
        return False


def _resolve_exposure_source_count(shell: object, domain: str) -> int | None:
    """Return how many enabled principals can reach a high-value target, or None.

    The STABLE exposure figure the sampled-coverage declaration anchors the
    re-scan narrative on: a set cardinality (``|Reach^-1(value-terminals) ∩
    enabled-principals|``), NOT a route count — it is stable across re-scans even
    when the specific routes shown are a capped sample. Computed from the persisted
    attack graph via the choke-point SSOT (``exposure_source_count``), reusing the
    engine's own value-terminal set builder so the count matches what the fallback
    materialised evidence toward.

    Best-effort: any failure (no graph, an unreadable one) returns ``None`` and the
    declaration still stands, just without the concrete number.
    """
    try:
        graph = load_attack_graph(shell, domain)
        if not isinstance(graph, dict):
            return None
        return _resolve_exposure_source_count_for_graph(graph)
    except Exception as exc:  # noqa: BLE001 — the count is best-effort.
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _resolve_exposure_source_count_for_graph(graph: dict[str, Any]) -> int | None:
    """Return the exposure source count for an ALREADY-loaded graph, or None.

    The graph-only core of :func:`_resolve_exposure_source_count`, split out so a
    caller that already holds the loaded graph (the pre-flight builder) can reuse
    the SAME value-terminal set — domain objects plus the tier-0 / promotable
    high-value candidates — without a second ``load_attack_graph``. Best-effort:
    returns ``None`` on any failure or when no value terminal exists.
    """
    try:
        if not isinstance(graph, dict):
            return None
        nodes = graph.get("nodes")
        nodes_map = (
            nodes
            if isinstance(nodes, dict)
            else {str(n.get("id")): n for n in (nodes or []) if isinstance(n, dict)}
        )
        edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
        # The value terminals the fallback floors coverage toward: the domain
        # objects plus the tier-0 / promotable high-value candidates — the same
        # set the per-terminal engine enumerates.
        terminals: set[str] = {
            str(node_id)
            for node_id, node in nodes_map.items()
            if isinstance(node, dict) and attack_graph_core._node_is_domain(node)  # noqa: SLF001
        }
        terminals |= attack_graph_core._build_high_value_terminal_candidate_ids(  # noqa: SLF001
            nodes_map, edges, mode="tier0"
        )
        if not terminals:
            return None
        from adscan_internal.services.chokepoint_cardinality import (
            exposure_source_count,
        )

        return int(exposure_source_count(graph, value_terminals=terminals))
    except Exception as exc:  # noqa: BLE001 — the count is best-effort.
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _resolve_tier2_exposure_for_graph(
    graph: dict[str, Any],
) -> "Tier2ExposureRatio | None":
    """Return the standard-user → Tier-0 reachability ratio, or ``None``.

    Mirrors :func:`_resolve_exposure_source_count_for_graph`: derives the SAME
    value-terminal set (domain objects plus the Tier-0 / promotable high-value
    candidates) and hands it to the k-independent
    :func:`chokepoint_cardinality.tier2_exposure_ratio`. This is the client
    exposure headline ("what share of my standard users can reach full domain
    compromise") and survives the mega-hub sampled fallback that collapses the
    materialized figures. Best-effort: ``None`` on any failure or no terminal.
    """
    try:
        if not isinstance(graph, dict):
            return None
        nodes = graph.get("nodes")
        nodes_map = (
            nodes
            if isinstance(nodes, dict)
            else {str(n.get("id")): n for n in (nodes or []) if isinstance(n, dict)}
        )
        edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
        terminals: set[str] = {
            str(node_id)
            for node_id, node in nodes_map.items()
            if isinstance(node, dict) and attack_graph_core._node_is_domain(node)  # noqa: SLF001
        }
        terminals |= attack_graph_core._build_high_value_terminal_candidate_ids(  # noqa: SLF001
            nodes_map, edges, mode="tier0"
        )
        if not terminals:
            return None
        from adscan_internal.services.chokepoint_cardinality import (
            tier2_exposure_ratio_from_reach,
        )
        from adscan_internal.services.object_reach import object_reach_for_graph

        # Read from each object's Compromise Reach (layer 1), the derivation the
        # account figures of the user axis read too.
        return tier2_exposure_ratio_from_reach(graph, object_reach_for_graph(graph))
    except Exception as exc:  # noqa: BLE001 — the ratio is best-effort.
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _handle_attack_path_sampled_coverage(
    shell: object,
    domain: str,
    *,
    scope: str | None = None,
    reason: str | None = None,
) -> None:
    """Record the SAMPLED coverage declaration after a fallback-engine run.

    When the run used the bounded fallback engine (predicted explosion OR the
    post-DFS abort backstop), the deliverable must state that routes were SAMPLED
    — every reachable high-value target is represented, but the per-target route
    count is capped — and anchor the re-scan narrative on the STABLE exposure
    count (CLAUDE.md § "A bounded computation is a data gap"). Never states the
    internal reason and never a verdict about the client's directory. Best-effort;
    never raises into the caller.
    """
    # A "what if" simulation's recompute never overwrites the real workspace's
    # attack-path coverage block (spec § 5.3); the planner declares its own stage.
    if active_simulation() is not None:
        return
    try:
        from adscan_core.reporting.attack_path_coverage import (
            REASON_DFS_ABORTED,
            AttackPathCoverage,
        )

        _record_attack_path_coverage_for_compute(
            shell,
            domain,
            AttackPathCoverage.fallback(
                reason=str(reason or REASON_DFS_ABORTED),
                exposure_source_count=_resolve_exposure_source_count(shell, domain),
            ),
            scope=scope,
        )
    except Exception as record_exc:  # noqa: BLE001
        telemetry.capture_exception(record_exc)
        print_exception(exception=record_exc)


def _handle_attack_path_complete_coverage(
    shell: object,
    domain: str,
    *,
    scope: str | None = None,
    examined_routes: int | None = None,
    reported_routes: int | None = None,
) -> None:
    """Record the COMPLETE coverage declaration after a full-DFS run.

    The missing half of the coverage record (CLAUDE.md § "A bounded computation is
    a data gap — declare it, never let a truncated result read as complete"): the
    same honesty rule forbids declaring a bound that DID NOT happen. Without this
    writer the persisted block was a one-way latch — set on the first fallback and
    never cleared — so every later render of that workspace inherited "sampled"
    coverage, including renders whose computation walked the whole graph. A
    completed computation now states so and overwrites the stale declaration.

    ``examined_routes`` / ``reported_routes`` are the size of the computation
    (candidate routes walked, routes produced). The domain compute passes both;
    a seam that does not know them passes nothing and the recorder keeps the
    counts the compute already recorded (see
    :func:`_carry_known_complete_route_counts`). Best-effort; never raises.
    """
    # A "what if" simulation's recompute never overwrites the real workspace's
    # attack-path coverage block (spec § 5.3); the planner declares its own stage.
    if active_simulation() is not None:
        return
    try:
        from adscan_core.reporting.attack_path_coverage import AttackPathCoverage

        _record_attack_path_coverage_for_compute(
            shell,
            domain,
            AttackPathCoverage.complete(
                examined_routes=examined_routes,
                reported_routes=reported_routes,
            ),
            scope=scope,
        )
    except Exception as record_exc:  # noqa: BLE001
        telemetry.capture_exception(record_exc)
        print_exception(exception=record_exc)


def _emit_attack_path_discovery_started(
    shell: object,
    domain: str,
    *,
    scope: str,
    target: str,
    target_mode: str,
) -> None:
    """Emit a pre-discovery telemetry beacon BEFORE the DFS allocates memory.

    Attack-path discovery can OOM-kill on a large domain, and an OOM is a
    ``SIGKILL`` — no ``atexit``/signal handler runs, so the session's telemetry
    is lost with the process and the crash cannot be sized from field data. This
    beacon fires at the top of :func:`_compute_attack_path_summaries_inner`,
    before any of the ``compute_display_paths_for_*`` DFS entry points run, so a
    run that dies DURING discovery still leaves a record of the graph it was
    about to walk and the memory situation at that moment.

    It carries the base graph size (``nodes``/``edges`` — the predictor a future
    memory gate needs), the query slice (``scope``/``target``/``target_mode``),
    and the memory situation (cgroup limit / RSS / available, source-tagged) from
    :mod:`adscan_core.memory_probe`. The event is FLUSHED synchronously
    (:func:`telemetry.drain_telemetry_dispatch`) so it survives a ``SIGKILL`` that
    lands during the subsequent allocation — the ``atexit`` disk-persist drain
    never runs under ``SIGKILL``, so buffering it would lose it exactly as today.

    Best-effort in every part: reading the graph, the memory figures, and the
    flush are each wrapped so a beacon can never crash or slow the discovery it
    is meant to instrument.

    Args:
        shell: The active shell (for the graph load + lab-event enrichment).
        domain: The domain whose graph is about to be walked.
        scope: The attack-path scope (``domain``/``owned``/``user``/``principals``).
        target: The target selector (``highvalue``/``all``/…).
        target_mode: The target mode (``object``/``domain``/``tier0``).
    """
    try:
        from adscan_core import telemetry
        from adscan_core import memory_probe

        nodes_count = 0
        edges_count = 0
        mega_hub_count = 0
        predicts_sampled = False
        try:
            base_graph = load_attack_graph(shell, domain)
            if isinstance(base_graph, dict):
                base_nodes = base_graph.get("nodes")
                base_edges = base_graph.get("edges")
                if isinstance(base_nodes, (list, dict)):
                    nodes_count = len(base_nodes)
                if isinstance(base_edges, (list, dict)):
                    edges_count = len(base_edges)
                # The same predictor the routing decision runs, off the graph we
                # already loaded — no second load. This carries the engine
                # decision (scale + sampled-mode verdict) into the CI capture and
                # the collapsed operator line below.
                try:
                    from adscan_internal.services.attack_path_explosion_predictor import (
                        count_control_mega_hubs,
                        predicts_explosion,
                    )

                    mega_hub_count = count_control_mega_hubs(base_graph)
                    predicts_sampled = predicts_explosion(base_graph)
                except Exception:  # noqa: BLE001 — predictor read is best-effort.
                    pass
        except Exception:  # noqa: BLE001 — a beacon must never block discovery.
            pass

        # Collapsed pre-flight for the non-interactive (`adscan ci`) run: one line,
        # not the full REPL panel — just the graph SCALE. It deliberately carries
        # NO routing verdict: the structural predictor here (mega-hub count) now
        # DIVERGES from the real reachability + Tier-0-aware routing decision, which
        # is only known AFTER routing, so a "sampled mode" verdict here would lie on
        # a run that actually completes the full discovery. The authoritative engine
        # / coverage status is reported post-run (see the coverage-status line the
        # fallback path emits and the recorded ``AttackPathCoverage``). Gated to
        # non-interactive so the interactive path shows only the rich panel.
        try:
            from adscan_internal.interaction import is_non_interactive

            if is_non_interactive(shell):
                marked = mark_sensitive(domain, "domain")
                print_info(
                    f"Attack graph {marked}: {nodes_count:,} nodes, "
                    f"{edges_count:,} edges."
                )
        except Exception:  # noqa: BLE001 — the one-liner is best-effort.
            pass

        properties: dict[str, Any] = {
            "domain": mark_sensitive(domain, "domain"),
            "scope": scope,
            "target": target,
            "target_mode": target_mode,
            "nodes": nodes_count,
            "edges": edges_count,
            "mega_hub_count": mega_hub_count,
            "predicts_sampled": predicts_sampled,
        }
        try:
            properties.update(memory_probe.memory_situation_fields())
        except Exception:  # noqa: BLE001 — memory read is best-effort.
            pass
        try:
            from adscan_internal.cli.common import build_lab_event_fields

            properties.update(build_lab_event_fields(shell=shell, include_slug=False))
        except Exception:  # noqa: BLE001 — lab fields are best-effort enrichment.
            pass

        telemetry.capture("attack_path_discovery_started", properties)
        # Force the beacon onto the wire NOW. capture() enqueues onto the
        # fire-and-forget dispatch daemon; a bounded drain blocks until that
        # daemon has POSTed the queued job (or the bound elapses), so the event
        # is sent before the DFS starts allocating and a SIGKILL during the walk
        # cannot lose it. The SIGKILL disk-persist drain never runs, so this
        # synchronous flush is the only thing that makes the beacon survive.
        try:
            telemetry.drain_telemetry_dispatch(total_timeout=2.5)
        except Exception:  # noqa: BLE001 — flush is best-effort.
            pass
    except Exception:  # noqa: BLE001 — the beacon must never break discovery.
        pass


def _log_attack_path_compute_timing(
    *,
    domain: str,
    scope: str,
    elapsed_seconds: float,
    path_count: int,
    max_depth: int,
    target: str,
    target_mode: str,
) -> None:
    """Emit centralized timing metrics for attack-path computations."""
    marked_domain = mark_sensitive(domain, "domain")
    print_info_verbose(
        f"[attack_paths] compute scope={scope} domain={marked_domain} "
        f"paths={path_count} max_depth={max_depth} "
        f"target={target!r} target_mode={target_mode} "
        f"elapsed={elapsed_seconds:.2f}s"
    )
    if elapsed_seconds >= 30.0:
        print_info(
            f"Attack-path computation ({scope}) for {marked_domain} "
            f"took {elapsed_seconds:.1f}s ({path_count} paths)."
        )


def _file_mtime_token(path: str) -> float | None:
    """Return file mtime token for cache invalidation."""
    try:
        if not path or not os.path.exists(path):
            return None
        return os.path.getmtime(path)
    except OSError:
        return None


def _attack_paths_cache_base_key(
    shell: object,
    domain: str,
    *,
    scope: str,
    params: tuple[Any, ...],
) -> tuple[Any, ...]:
    """Build cache key bound to the shared graph epoch plus query params.

    The epoch tokens come from :func:`attack_paths_epoch_fingerprint` (the ONE
    SSOT) so the compute cache inherits whichever invalidation semantics that
    function is in — legacy mtime (flag off) or structural (flag on). This is why
    a status-only write no longer colds the compute cache under the structural
    epoch, while a topology change still does.

    The key ALSO folds in the memory-gate BUDGET (the absolute DFS-state cap and
    the memory ceiling). When a run hits the gate, its recovered coverage-bounded
    result is cached under this key (see :func:`_recover_from_memory_abort`); the
    operator remedy is "raise the state limit or the analysis host's memory and
    re-run", so the budget MUST be part of the key — otherwise a raised-budget
    re-run would be served the stale bounded result instead of recomputing a
    fuller set. Both knobs are STABLE within a deployment (the state cap is an env
    value; ``limit_bytes`` is the cgroup/container cap or host total RAM, not the
    volatile ``available_bytes``), so folding them in does not cause spurious cache
    misses on the normal, non-aborting path.
    """
    graph_epoch, snapshot_epoch = attack_paths_epoch_fingerprint(shell, domain)
    limit_bytes, _available_bytes = _read_memory_ceiling()
    budget = (int(_read_max_dfs_states()), limit_bytes)
    return (
        str(domain or "").strip().lower(),
        str(scope or "").strip().lower(),
        graph_epoch,
        snapshot_epoch,
        budget,
        params,
    )


# Sentinel the structural hash returns when it cannot canonicalize a graph. It
# is intentionally NOT a stable value keyed on content: two malformed graphs
# must NOT collide into a warm cache hit, so it embeds a fresh token per call
# (forces a recompute rather than a blind serve).
_STRUCTURAL_HASH_ERROR_PREFIX = "structural-error:"


_U128 = (1 << 128) - 1


def _structural_token_digest(token: str) -> int:
    """One node or edge token of :func:`_graph_structural_hash`, as a 128-bit int."""
    return int.from_bytes(
        hashlib.blake2b(token.encode("utf-8"), digest_size=16).digest(), "big"
    )


def _stamped_tier_token(node: Mapping[str, Any]) -> str:
    """Return the node's stamped ``privilege_tier`` (lower-case), or ``""``.

    Same read order as ``compromise_class.node_stamped_privilege_tier``
    (``properties`` first, then top level), inlined so the per-node hash stays
    cheap and needs no enum parse.
    """
    props = node.get("properties")
    raw = props.get("privilege_tier") if isinstance(props, Mapping) else None
    if raw is None:
        raw = node.get("privilege_tier")
    return raw.strip().lower() if isinstance(raw, str) else ""


def _graph_structural_hash(graph: dict[str, Any]) -> str:
    """Return a stable structural fingerprint of an attack graph.

    Covers EXACTLY the fields route discovery reads to build DFS adjacency
    (cross-reference ``attack_graph_core.build_expansion_view`` /
    ``admit_frontier_edge`` / ``_is_nontraversable_attack_edge``):

    - the NODE set (id + ``kind`` — ``kind`` gates the ``WriteSPN`` → Computer
      non-traversable rule; it is a structural attribute, never a status field)
      plus each node's STAMPED ``privilege_tier``: the engine decides where a
      route stops and which targets count as Tier 0 from it, and a client tier
      correction (``tier_overrides``) changes only that stamp, so a correction
      must move the epoch. A node without a stamp hashes exactly as before;
    - the EDGE set as ``(from, relation, to)`` triples, endpoint-key-agnostic
      (``from``/``source`` and ``to``/``target``, mirroring every graph consumer
      so a freshly-inserted ``source``/``target``-keyed derived edge counts).

    It deliberately IGNORES ``status`` / ``notes`` / ``knowledge`` / timestamps
    (``last_seen`` / ``generated_at`` / ``discovered_at``) — none of them change
    which routes exist, so a status-only write leaves this hash unchanged (the
    whole point: caches stay warm across the post-ex status storm).

    Deterministic across runs and independent of node/edge order: each node and
    edge token is hashed on its own and the digests are summed modulo 2**128 (a
    multiset hash), so a duplicate still counts and no order leaks in. Memory is
    constant: the earlier form built and sorted one string per edge, a ~115 B
    per-edge transient (59 MB on a 515,746-edge directory) at the start of every
    compute.

    Best-effort: on a malformed graph it returns a per-call error sentinel that
    forces a recompute (never a blind stale serve) and never raises. The empty
    graph a build stopped at the memory ceiling hands out gets the same per-call
    sentinel: it is not the domain's graph, so nothing keyed on it may ever be
    served again, here or in a later session (its content hash would equal that
    of a genuinely empty domain).
    """
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            graph_unavailable_stage,
        )

        if graph_unavailable_stage(graph=graph):
            return f"{_STRUCTURAL_HASH_ERROR_PREFIX}unavailable:{uuid.uuid4().hex}"
        nodes = graph.get("nodes")
        node_iter: Iterable[Any]
        if isinstance(nodes, dict):
            node_iter = nodes.values()
        elif isinstance(nodes, list):
            node_iter = nodes
        else:
            node_iter = ()
        node_count, node_sum = 0, 0
        for node in node_iter:
            if not isinstance(node, dict):
                continue
            node_id = str(node.get("id") or "")
            if not node_id:
                continue
            kind = str(node.get("kind") or "").strip().lower()
            tier = _stamped_tier_token(node)
            token = f"{node_id}\x1f{kind}" if not tier else f"{node_id}\x1f{kind}\x1f{tier}"
            node_sum += _structural_token_digest(token)
            node_count += 1

        edges = graph.get("edges")
        edge_iter = edges if isinstance(edges, list) else ()
        edge_count, edge_sum = 0, 0
        for edge in edge_iter:
            if not isinstance(edge, dict):
                continue
            from_id = str(edge.get("from") or edge.get("source") or "")
            to_id = str(edge.get("to") or edge.get("target") or "")
            relation = str(edge.get("relation") or "")
            if not from_id or not to_id or not relation:
                continue
            edge_sum += _structural_token_digest(f"{from_id}\x1f{relation}\x1f{to_id}")
            edge_count += 1
        node_sum &= _U128
        edge_sum &= _U128

        hasher = hashlib.blake2b(digest_size=16)
        # Count-prefix each section so a node token can never be confused with
        # an edge token.
        hasher.update(f"N{node_count}\x1e{node_sum:032x}\x1e".encode("utf-8"))
        hasher.update(f"E{edge_count}\x1e{edge_sum:032x}\x1e".encode("utf-8"))
        return hasher.hexdigest()
    except Exception:  # noqa: BLE001 — best-effort; never raise, force recompute
        return f"{_STRUCTURAL_HASH_ERROR_PREFIX}{uuid.uuid4().hex}"


def _hash_membership_map(hasher: "hashlib._Hash", label: str, mapping: Any) -> None:
    """Fold a ``label -> [values]`` membership map into ``hasher``, order-stable."""
    if not isinstance(mapping, dict):
        return
    hasher.update(f"M{label}:{len(mapping)}\x1e".encode("utf-8"))
    for key in sorted(str(k) for k in mapping.keys()):
        values = mapping.get(key)
        if isinstance(values, (list, tuple, set)):
            joined = "\x1f".join(sorted(str(v) for v in values))
        else:
            joined = str(values)
        hasher.update(f"{key}\x1f{joined}\x1e".encode("utf-8"))


def _snapshot_structural_hash(shell: object, domain: str) -> str:
    """Return a stable structural fingerprint of the membership snapshot.

    Covers the reachability-relevant structure the group-expansion layer reads:
    the snapshot's node set + ``(from, relation, to)`` MemberOf triples (same
    shape as the attack graph, so it reuses :func:`_graph_structural_hash`) AND
    the built membership maps (``user_to_groups`` / ``computer_to_groups`` /
    ``group_to_parents``) when present — a runtime group add/remove mutates one
    of those, and it changes which routes exist, so it MUST move this hash.

    Ignores ``generated_at`` and any per-snapshot timestamp. Best-effort: returns
    a per-call error sentinel on failure (forces recompute) and never raises.
    """
    try:
        snapshot = _load_membership_snapshot(shell, domain)
        if not isinstance(snapshot, dict):
            # An absent snapshot is a STABLE structural state (no memberships),
            # distinct from a load error. Key it on a fixed token so two absent
            # loads agree (no spurious invalidation), unlike the error sentinel.
            return "structural-snapshot:absent"
        hasher = hashlib.blake2b(digest_size=16)
        # The snapshot's own node/edge graph (MemberOf topology).
        hasher.update(_graph_structural_hash(snapshot).encode("utf-8"))
        hasher.update(b"\x1e")
        _hash_membership_map(hasher, "u2g", snapshot.get("user_to_groups"))
        _hash_membership_map(hasher, "c2g", snapshot.get("computer_to_groups"))
        _hash_membership_map(hasher, "g2p", snapshot.get("group_to_parents"))
        return hasher.hexdigest()
    except Exception:  # noqa: BLE001 — best-effort; never raise, force recompute
        return f"{_STRUCTURAL_HASH_ERROR_PREFIX}{uuid.uuid4().hex}"


def _structural_epoch_enabled() -> bool:
    """Return True when the structural attack-path cache epoch is enabled.

    Read at call time (not module load) so a test / operator can toggle
    ``ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH`` without re-importing the module.
    Currently defaults ON for LAB VALIDATION: the structural epoch changes the
    never-stale cache contract, and it is turned on in-code so a real post-ex lab
    run (GOAD/Forest) can validate it without the operator setting the env var.
    This default is PROVISIONAL — pending the lab-validation handoff (does a real
    DCSync-inserted ``derived`` edge still surface its route; does the deliverable
    match a flag-OFF run). Revert to ``"0"`` if validation is not clean; set
    ``ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH=0`` to force the proven mtime path.

    What that lab run must show, on a store-backed workspace (GOAD, one row that
    executes a route end to end): (1) after a step succeeds, the next listing is a
    cache hit and shows the step ``success`` and the route ``partial`` or
    ``exploited``, the same statuses a ``--no-cache`` listing gives; (2) a
    follow-up that inserts an edge (DCSync's derived edge, a runtime AdminTo)
    recomputes and the new route is listed; (3) the PRO and LITE deliverables of
    that workspace are identical to a run with ``=0``. The unit-level contract is
    locked by ``tests/unit/services/test_attack_path_cache_contract_store.py``.
    """
    return os.getenv("ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH", "1").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _file_epoch_fingerprint(shell: object, domain: str) -> tuple[Any, ...]:
    """``(graph_mtime, snapshot_mtime)``: the epoch of the store-less read path.

    Cheap disk stats; keys the file-graph load memo (which must not key on the
    structural epoch: that one loads the graph through this very memo).
    """
    graph_path = _graph_path(shell, domain)
    snapshot_path = _membership_snapshot_path(shell, domain)
    return (_file_mtime_token(graph_path), _file_mtime_token(snapshot_path))


def _graph_epoch_token(shell: object, domain: str) -> Any:
    """What changes whenever ``domain``'s graph changes.

    With a store it is the store generation (a runtime write appends an op
    and never touches the file, so the file's mtime would not move); without
    one, the file's mtime.
    """
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    token = graph_runtime.store_generation_token(shell, domain)
    if token is not None:
        return token
    return _file_mtime_token(_graph_path(shell, domain))


def _mtime_epoch_fingerprint(shell: object, domain: str) -> tuple[Any, ...]:
    """Return the legacy ``(graph_epoch, snapshot_mtime)`` epoch.

    The ORIGINAL invalidation epoch: it changes on EVERY graph write
    (status-only writes included). It is the flag-OFF behaviour of
    :func:`attack_paths_epoch_fingerprint`. The graph half is the store
    generation when the domain has a store (:func:`_graph_epoch_token`).

    Returns:
        ``(graph_epoch_token, snapshot_mtime_token)``; best-effort, never raises.
    """
    snapshot_path = _membership_snapshot_path(shell, domain)
    return (_graph_epoch_token(shell, domain), _file_mtime_token(snapshot_path))


def attack_paths_epoch_fingerprint(shell: object, domain: str) -> tuple[Any, ...]:
    """Return the graph-epoch tokens the attack-path compute caches key on.

    Single source of truth for the invalidation epoch shared by the compute
    cache (:func:`_attack_paths_cache_base_key`) and the credential-harvest reach
    memo. Every consumer keys on THESE exact tokens (not a parallel epoch), so a
    change to what this returns propagates the invalidation semantics to all of
    them with no per-consumer change.

    Two modes, selected by ``ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH``:

    - **OFF** (``=0``) — the legacy ``(graph_epoch, snapshot_mtime)`` tuple, where
      the graph half is the store generation for a store-backed domain
      (:func:`_graph_epoch_token`; every runtime write appends an op and moves it)
      and the file mtime otherwise. A step-state (status) write changes the epoch
      and colds the caches. Provably never-stale, but re-runs the compute on every
      post-ex status write (the recompute storm).
    - **ON (structural, the default)** — ``(graph_structural_hash, snapshot_structural_hash)``
      computed from the already-warm loaded graph
      (:func:`_graph_structural_hash` / :func:`_snapshot_structural_hash`). A
      status/notes/timestamp-only write does NOT change the hash (caches stay warm,
      correctly); a topology change (new edge/node, runtime membership add) DOES
      (caches invalidate, correctly). This kills the recompute storm while
      remaining never-stale for the route SET. A warm serve additionally re-derives
      each record's display status from current step statuses (see
      :func:`_attack_paths_cache_get`), so a reused set is never status-stale.

    Best-effort: any structural-hash failure falls back to the mtime tuple — never
    raises, never a blind stale serve.

    Returns:
        A 2-tuple of epoch tokens (mtime floats OR structural hex hashes).
    """
    if not _structural_epoch_enabled():
        return _mtime_epoch_fingerprint(shell, domain)
    try:
        graph = load_attack_graph(shell, domain)
        graph_hash = _graph_structural_hash(graph)
        snapshot_hash = _snapshot_structural_hash(shell, domain)
        return (graph_hash, snapshot_hash)
    except Exception:  # noqa: BLE001 — never raise; fall back to the proven mtime epoch
        return _mtime_epoch_fingerprint(shell, domain)


#: The status of a step closed with certainty by the environment's topology or
#: configuration (``relay_status_constants.CONFIGURATION_CLOSE_STATUS``). Never
#: promoted by a proven twin of the same label-space hop.
_CLOSED_EDGE_STATUS = "closed_by_configuration"

# Fully-proven EDGE statuses (a real execution succeeded), ranked strongest-last.
# These are EDGE statuses only — "partial" is a PATH status a chain earns from a
# proven step and is never an edge status, so it is deliberately absent here.
_PROVEN_EXECUTION_EDGE_STATUS_RANK: dict[str, int] = {
    "success": 1,
    "exploited": 2,
    "domain_compromised": 3,
}


#: ``(from name, from realm, relation, to name, to realm)``: one logical hop.
HopKey = tuple[str, str, str, str, str]


def _hop_endpoint_key(label: str) -> tuple[str, str]:
    """``(name, realm)`` of one hop endpoint label, the realm kept.

    The name is :func:`_normalize_account` (realm stripped, lower-cased), so the
    twins of ONE principal (its SID-keyed node and an execution recorder's
    label-keyed entry node) still collapse. The realm is read from the label's
    own ``name@REALM`` / ``REALM\\name`` form and lower-cased, so the same names
    in two domains (``Domain Admins`` of a child and of its parent) never do. A
    label without a realm (a host FQDN, which is already unique) keeps ``""``.
    """
    raw = strip_sensitive_markers(str(label or "")).strip()
    realm = ""
    if "@" in raw:
        realm = raw.rsplit("@", 1)[1]
    elif "\\" in raw:
        realm = raw.split("\\", 1)[0]
    return _normalize_account(raw), realm.strip().rstrip(".").lower()


def hop_key(from_label: str, relation: str, to_label: str) -> HopKey | None:
    """The realm-aware identity of one hop: the ONE key for twin folds and status reads.

    Both :func:`reconcile_proven_execution_edge_status` and the warm-serve status
    index (:func:`_build_current_edge_status_index`, read by
    :func:`_rederive_cached_record_statuses`) key a hop here, so a proven
    execution is folded only onto a twin of the same domain and host, never onto
    the same relation between same-named objects of another domain.
    """
    rel = str(relation or "").strip().lower()
    if not rel or not str(from_label or "").strip() or not str(to_label or "").strip():
        return None
    from_name, from_realm = _hop_endpoint_key(from_label)
    to_name, to_realm = _hop_endpoint_key(to_label)
    return (from_name, from_realm, rel, to_name, to_realm)


def _edge_hop_label_key(edge: Mapping[str, Any], label_for: Callable[[str], str]) -> HopKey | None:
    """Return the label-space :func:`hop_key` for one edge (``None`` when malformed).

    LABEL-space (not node-id) so two edges that model the SAME logical hop through
    DIFFERENT node representations of one principal (e.g. the collector's
    SID-keyed ``Domain Users`` node and an execution recorder's label-keyed
    ``Domain Users`` entry node) collapse to the same key; the realm is kept, so
    the same names in another domain do not.
    """
    from_id = str(edge.get("from") or edge.get("source") or "")
    to_id = str(edge.get("to") or edge.get("target") or "")
    if not from_id or not to_id:
        return None
    return hop_key(label_for(from_id), str(edge.get("relation") or ""), label_for(to_id))


def reconcile_proven_execution_edge_status(graph: dict[str, Any]) -> int:
    """Fold a proven execution's status onto the traversable twin of the same hop.

    A single logical hop (``<principal> --relation--> <target>``) can be present
    in the graph as TWO edges: the collector's discovered/theoretical edge that
    the domain-listing DFS actually traverses (keyed on the principal's canonical
    SID node) and a separate execution-recorded edge carrying the PROVEN
    ``success`` (keyed on a label-only entry node the DFS never sources from).
    The recompute-from-graph path then loses the proof — the traversed edge is
    ``discovered`` — so a route whose root step ADscan genuinely executed renders
    ``theoretical`` instead of ``partial``. (Warm serves masked this because the
    status re-derivation matches by LABEL and could pick up the proven twin; a
    cold recompute cannot, which is why the same finding set rendered
    ``theoretical`` in one artifact and ``partial`` in another.)

    This makes the two agree at the graph level: every edge whose logical hop
    (LABEL-space ``from``/``relation``/``to``) also carries a fully-proven
    execution edge is upgraded to that proven status, so the DFS-traversed edge
    reflects the execution. Copy-on-write — an upgraded edge is REPLACED by a
    shallow copy so a shared/cached prepared-graph edge dict is never mutated;
    idempotent (re-running over an already-reconciled graph changes nothing).

    Exposure-Validation safe: a status is only PROPAGATED from a real proven
    execution edge that exists in the graph — never invented. A workspace with no
    successful execution has no proven edge, so nothing is upgraded and the routes
    stay ``theoretical``.

    Args:
        graph: A runtime graph ``{"nodes": {id: node}, "edges": [edge, ...]}``.
            Mutated in place (``graph["edges"]`` is rebound to the reconciled list).

    Returns:
        The number of edges upgraded.
    """
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not edges:
        return 0

    def _label_for(node_id: str) -> str:
        node = nodes.get(node_id) if isinstance(nodes, dict) else None
        if isinstance(node, dict):
            return str(node.get("label") or node.get("name") or node_id)
        return node_id

    # Strongest proven status observed per logical hop.
    proven_by_hop: dict[HopKey, str] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        rank = _PROVEN_EXECUTION_EDGE_STATUS_RANK.get(
            str(edge.get("status") or "").strip().lower()
        )
        if rank is None:
            continue
        key = _edge_hop_label_key(edge, _label_for)
        if key is None:
            continue
        current = proven_by_hop.get(key)
        if current is None or rank > _PROVEN_EXECUTION_EDGE_STATUS_RANK[current]:
            proven_by_hop[key] = str(edge.get("status") or "").strip().lower()
    if not proven_by_hop:
        return 0

    upgraded = 0
    new_edges: list[Any] = []
    for edge in edges:
        if not isinstance(edge, dict):
            new_edges.append(edge)
            continue
        status = str(edge.get("status") or "").strip().lower()
        if status in _PROVEN_EXECUTION_EDGE_STATUS_RANK or status == _CLOSED_EDGE_STATUS:
            # A step closed with certainty by its own topology or configuration
            # keeps that verdict over any twin.
            new_edges.append(edge)
            continue
        key = _edge_hop_label_key(edge, _label_for)
        proven_status = proven_by_hop.get(key) if key is not None else None
        if proven_status is None:
            new_edges.append(edge)
            continue
        promoted = dict(edge)
        promoted["status"] = proven_status
        new_edges.append(promoted)
        upgraded += 1
    if upgraded:
        graph["edges"] = new_edges
    return upgraded


def _build_current_edge_status_index(graph: dict[str, Any]) -> dict[HopKey, str]:
    """Index the warm graph's CURRENT edge statuses by :func:`hop_key`.

    Endpoints are resolved node-id -> label and keyed realm-aware, so they
    compare against a cached step's ``details.from``/``details.to`` labels and a
    step of one domain never reads another domain's same-named hop. When two
    edges share one label-space hop (an alias/entry-node twin of the same
    principal), the PROVEN status wins over a discovered/theoretical one — the
    same reconciliation :func:`reconcile_proven_execution_edge_status` applies to
    the DFS graph, so a warm-served status can never disagree with a cold
    recompute. Best-effort: a malformed graph yields an empty index (no
    re-derivation, cached serve).
    """
    index: dict[HopKey, str] = {}
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []

    def _label_for(node_id: str) -> str:
        node = nodes.get(node_id) if isinstance(nodes, dict) else None
        if isinstance(node, dict):
            return str(node.get("label") or node.get("name") or node_id)
        return node_id

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        status = str(edge.get("status") or "").strip().lower()
        key = _edge_hop_label_key(edge, _label_for)
        if key is None or not status:
            continue
        existing = index.get(key)
        if existing == _CLOSED_EDGE_STATUS:
            # A closed step keeps its verdict over any twin (see
            # ``reconcile_proven_execution_edge_status``).
            continue
        if status == _CLOSED_EDGE_STATUS:
            index[key] = status
            continue
        if existing is not None and _edge_status_rank(existing) >= _edge_status_rank(status):
            # Keep the stronger-proof status: a proven execution twin must not be
            # overwritten by a later discovered/theoretical edge of the same hop.
            continue
        index[key] = status
    return index


def _edge_status_rank(status: str) -> int:
    """Rank an edge status by proof strength (proven > attempted > discovered)."""
    normalized = str(status or "").strip().lower()
    proven = _PROVEN_EXECUTION_EDGE_STATUS_RANK.get(normalized)
    if proven is not None:
        return 10 + proven
    if normalized in {"attempted", "failed", "error"}:
        return 2
    return 1


def _rederive_cached_record_statuses(
    records: list[dict[str, Any]], *, shell: object, domain: str
) -> list[dict[str, Any]]:
    """Refresh a warm-served record set's step + display statuses from the graph.

    Under the structural epoch a status-only write is a cache HIT, so the cached
    records carry the step statuses that were current WHEN they were stored — now
    stale. This re-reads the CURRENT edge status for each step from the warm graph,
    passes it through the SAME per-step display transform the record builders use
    (:func:`derive_step_display_status` — a ``context_only`` hop such as MemberOf
    becomes ``structural``; a display verdict such as ``unsupported`` is preserved),
    and re-derives each record's display ``status`` via the SSOT
    (:func:`_derive_display_status_from_steps`). Routing the raw status through the
    display transform makes the warm-served status byte-identical to what a cold
    compute would bake, so a reused route set is never status-stale (a proven step
    is never shown as ``theoretical`` and vice versa) and a structural hop is never
    mislabeled ``theoretical``.

    Mutates ``records`` in place (they are already a deepcopy from the cache) and
    returns them. Best-effort: on any failure the records pass through unchanged
    (a slightly-stale status beats a broken serve, and the mtime-epoch default is
    unaffected since it never serves a status-changed set warm).
    """
    try:
        graph = load_attack_graph(shell, domain)
        status_index = _build_current_edge_status_index(graph)
        if not status_index:
            return records
        for record in records:
            if not isinstance(record, dict):
                continue
            steps = record.get("steps")
            if not isinstance(steps, list):
                continue
            changed = False
            for step in steps:
                if not isinstance(step, dict):
                    continue
                details = step.get("details") if isinstance(step.get("details"), dict) else {}
                key = hop_key(
                    str(details.get("from") or ""),
                    str(step.get("action") or ""),
                    str(details.get("to") or ""),
                )
                current = status_index.get(key) if key is not None else None
                if current is None:
                    continue
                # Route the RAW edge status through the SAME display transform the
                # record builders use, so the warm-served status is byte-identical
                # to what a cold compute would bake (a context_only relation like
                # MemberOf -> "structural", a display verdict like "unsupported"
                # preserved). Without this the re-derive would overwrite the baked
                # display status with the raw status and mislabel a structural hop
                # as "Theoretical" in the client report.
                current_display = str(
                    derive_step_display_status(step.get("action"), current) or ""
                ).strip().lower()
                if current_display and current_display != str(step.get("status") or "").strip().lower():
                    step["status"] = current_display
                    changed = True
            if changed:
                record["status"] = _derive_display_status_from_steps(steps)
        return records
    except Exception:  # noqa: BLE001 — best-effort; a cached serve is better than a crash
        return records


def _attack_paths_cache_get(
    key: tuple[Any, ...],
    *,
    domain: str,
    scope: str,
    no_cache: bool = False,
    shell: object | None = None,
) -> list[dict[str, Any]] | None:
    """Return cached attack-path records when available.

    Under the structural epoch (``ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH``) a
    status-only write is a HIT, so a warm serve re-derives each record's step +
    display status from the CURRENT graph via
    :func:`_rederive_cached_record_statuses` (needs ``shell``). Under the legacy
    mtime epoch a status write was a MISS anyway, so the re-derivation is skipped
    (byte-identical to before).
    """
    if no_cache or not _ATTACK_PATHS_CACHE_ENABLED:
        return None
    # A "what if" simulation never reads the real workspace's compute cache: its
    # graph differs from the stored one, and a hit would serve the real listing
    # for a simulated plan (spec § 5.3).
    if active_simulation() is not None:
        return None
    cached = _ATTACK_PATHS_COMPUTE_CACHE.get(key)
    if cached is not None and _stopped_entry_is_stale(key):
        # A stopped result, and markedly more memory is available now than when
        # discovery stopped: recompute rather than serve the bounded answer.
        _ATTACK_PATHS_COMPUTE_CACHE.pop(key, None)
        _STOPPED_RESULT_HEADROOM.pop(key, None)
        _cache_stats_inc(domain, "misses")
        print_info_debug(
            f"[attack_paths] stopped result not served: domain={mark_sensitive(domain, 'domain')} "
            f"scope={scope} reason=more_memory_available"
        )
        return None
    if cached is None:
        # L1 MISS -> try the L2 disk sidecar (cold-start reuse). A disk hit is
        # promoted into L1 through the existing put path so the byte-budget
        # ceiling / eviction still governs the in-memory copy (a monster disk hit
        # cannot blow the memory bound). ``shell`` is required to resolve the
        # workspace dir; a shell-less call (the unit put helper) skips disk.
        disk_records = _load_attack_paths_disk_cache(
            key, domain=domain, scope=scope, shell=shell
        )
        if disk_records is None:
            _cache_stats_inc(domain, "misses")
            return None
        _cache_stats_inc(domain, "disk_hits")
        # Promote into L1 (no compute time -> win-gate skipped, byte ceiling still
        # applies). ``shell=None`` here so the promote does NOT re-write the disk
        # sidecar we just read from.
        _attack_paths_cache_put(
            key, disk_records, domain=domain, scope=scope, compute_seconds=None
        )
        cached = disk_records
    else:
        _cache_stats_inc(domain, "hits")
        # LRU touch.
        _ATTACK_PATHS_COMPUTE_CACHE.move_to_end(key)
        print_info_debug(
            f"[attack_paths] cache hit: domain={mark_sensitive(domain, 'domain')} "
            f"scope={scope} records={len(cached)}"
        )
    served = copy.deepcopy(cached)
    if shell is not None and _structural_epoch_enabled():
        served = _rederive_cached_record_statuses(served, shell=shell, domain=domain)
    return served


def _stopped_entry_is_stale(key: tuple[Any, ...]) -> bool:
    """Whether a stopped in-memory result must be recomputed instead of served.

    True when the entry is a stopped one and the memory available now is
    unknown, or at least :data:`_STOPPED_RESULT_RECOMPUTE_FACTOR` times what was
    available when discovery stopped (or that was unknown). A repeat call in the
    same conditions (the report stamps at scan end) is served; one after the
    operator freed memory recomputes.
    """
    if key not in _STOPPED_RESULT_HEADROOM:
        return False
    at_stop = _STOPPED_RESULT_HEADROOM.get(key)
    _limit, available_now = _read_memory_ceiling()
    if available_now is None or at_stop is None:
        return True
    return available_now >= at_stop * _STOPPED_RESULT_RECOMPUTE_FACTOR


def _load_attack_paths_disk_cache(
    key: tuple[Any, ...],
    *,
    domain: str,
    scope: str,
    shell: object | None,
) -> list[dict[str, Any]] | None:
    """Return the disk L2 result set for a key, or None (best-effort)."""
    if shell is None:
        return None
    try:
        return load_disk_cached_attack_path_results(
            shell=shell, domain=domain, cache_key=key
        )
    except Exception:  # noqa: BLE001 — a disk error must fall back to compute, never raise
        return None


def _estimate_cache_entry_bytes(records: list[dict[str, Any]]) -> int:
    """Estimate the deep-copied RAM footprint of a cached entry.

    O(N), no recursion. Per-path RAM is a tight linear model
    ``base + per_affected * affected_width`` where the affected width is the
    blast-radius list ``apply_affected_user_metadata`` stores in ``meta``. Read
    ``meta`` defensively — a record may be missing ``meta`` or either count
    (``affected_computer_count`` is only written when there are affected
    computers), and any missing key contributes 0. Pure arithmetic, so the
    estimate is identical on Linux/macOS/Windows.
    """
    total = 0
    for record in records:
        meta = record.get("meta") if isinstance(record, dict) else None
        affected = 0
        if isinstance(meta, dict):
            for count_key in ("affected_user_count", "affected_computer_count"):
                value = meta.get(count_key, 0)
                if isinstance(value, int) and value > 0:
                    affected += value
        total += _CACHE_ENTRY_BASE_BYTES + _CACHE_ENTRY_BYTES_PER_AFFECTED * affected
    return total


def _attack_paths_cache_put(
    key: tuple[Any, ...],
    records: list[dict[str, Any]],
    *,
    domain: str,
    scope: str,
    compute_seconds: float | None = None,
    shell: object | None = None,
    no_cache: bool = False,
    stopped: bool = False,
) -> None:
    """Store attack-path records in a bounded LRU cache (+ optional disk L2).

    ``stopped`` marks records a resource stop produced (the memory gate stopped
    discovery and the bounded recovery answered): they stay in memory only,
    stamped with the memory available now, and are never written to disk (see
    :data:`_STOPPED_RESULT_HEADROOM`).

    The entry is bounded by an estimated per-entry BYTE ceiling and a
    "caching-is-a-win" gate, NOT by a path count (which bounds the wrong
    dimension — see ``_ATTACK_PATHS_CACHE_MAX_RECORDS``):

    1. Skip when the estimated deep-copied size exceeds ``_CACHE_ENTRY_MAX_BYTES``
       (``reason=entry_too_large``). A single wide entry can otherwise be
       hundreds of MB x up to 64 LRU slots -> OOM on a small box.
    2. Skip when caching would be a net loss — the estimated ``copy.deepcopy``
       time to serve a future hit is >= the ``compute_seconds`` it took to
       produce these records (``reason=deepcopy_exceeds_recompute``). The
       genuinely dangerous wide entries are exactly the ones this refuses, so
       refusing them costs nothing. When ``compute_seconds`` is None the caller
       did not measure the recompute time, so this gate is skipped (the byte
       ceiling still applies) — never guess a recompute time.

    Both gates are pure arithmetic on data already in ``record["meta"]`` plus the
    caller's measured elapsed time; there is no OS call, memory probe, or cgroup
    read, so admission is identical across platforms.

    When ``shell`` is provided (the real compute call sites) AND ``no_cache`` is
    False, the same admitted record set is ALSO written to the L2 disk sidecar so
    a cold-start process reuses it — governed by the SAME two gates (a monster
    entry the byte ceiling rejects, or a wide entry the win-gate rejects, is not
    worth persisting on disk either). The disk write NEVER re-triggers on the
    disk-hit promotion path (that call passes ``shell=None``), so a served disk
    hit is not re-written.
    """
    if no_cache or not _ATTACK_PATHS_CACHE_ENABLED:
        return
    # A "what if" simulation never writes its projected listing into the real
    # workspace's compute cache (spec § 5.3).
    if active_simulation() is not None:
        return
    estimated_entry_bytes = _estimate_cache_entry_bytes(records)
    if estimated_entry_bytes > _CACHE_ENTRY_MAX_BYTES:
        _cache_stats_inc(domain, "skips")
        print_info_debug(
            f"[attack_paths] cache skip: domain={mark_sensitive(domain, 'domain')} "
            f"scope={scope} records={len(records)} bytes={estimated_entry_bytes} "
            f"reason=entry_too_large"
        )
        return
    if compute_seconds is not None:
        estimated_deepcopy_seconds = estimated_entry_bytes * _CACHE_DEEPCOPY_SEC_PER_BYTE
        if estimated_deepcopy_seconds >= compute_seconds:
            _cache_stats_inc(domain, "skips")
            print_info_debug(
                f"[attack_paths] cache skip: domain={mark_sensitive(domain, 'domain')} "
                f"scope={scope} records={len(records)} "
                f"deepcopy={estimated_deepcopy_seconds:.3f}s recompute={compute_seconds:.3f}s "
                f"reason=deepcopy_exceeds_recompute"
            )
            return
    _ATTACK_PATHS_COMPUTE_CACHE[key] = copy.deepcopy(records)
    if stopped:
        _STOPPED_RESULT_HEADROOM[key] = _read_memory_ceiling()[1]
    else:
        _STOPPED_RESULT_HEADROOM.pop(key, None)
    _cache_stats_inc(domain, "stores")
    _ATTACK_PATHS_COMPUTE_CACHE.move_to_end(key)
    evicted = 0
    while len(_ATTACK_PATHS_COMPUTE_CACHE) > _ATTACK_PATHS_CACHE_MAX_ENTRIES:
        evicted_key, _records = _ATTACK_PATHS_COMPUTE_CACHE.popitem(last=False)
        _STOPPED_RESULT_HEADROOM.pop(evicted_key, None)
        evicted += 1
    if evicted:
        _cache_stats_inc(domain, "evictions", by=evicted)
    print_info_debug(
        f"[attack_paths] cache store: domain={mark_sensitive(domain, 'domain')} "
        f"scope={scope} records={len(records)} entries={len(_ATTACK_PATHS_COMPUTE_CACHE)}"
    )
    # L2 disk sidecar — only from real compute call sites (shell present), only
    # for an entry that passed BOTH gates above (composes with the byte-budget),
    # and never on the disk-hit promotion (shell=None) or no_cache path. Never a
    # stopped result: a later run must recompute it, not inherit the stop.
    if shell is not None and not stopped:
        _store_attack_paths_disk_cache(key, records, domain=domain, scope=scope, shell=shell)


def _store_attack_paths_disk_cache(
    key: tuple[Any, ...],
    records: list[dict[str, Any]],
    *,
    domain: str,
    scope: str,
    shell: object,
) -> None:
    """Persist an admitted record set to the disk L2 (best-effort)."""
    try:
        epoch = attack_paths_epoch_fingerprint(shell, domain)
    except Exception:  # noqa: BLE001 — no epoch stamp is fine; unlink falls back to wipe-all
        epoch = None
    try:
        wrote = persist_attack_path_results_to_disk(
            shell=shell, domain=domain, cache_key=key, records=records, epoch=epoch
        )
    except Exception:  # noqa: BLE001 — a disk write error must never break the in-memory serve
        return
    if wrote:
        _cache_stats_inc(domain, "disk_stores")


def _cache_routed_result_under_outer_key(
    cache_key: tuple[Any, ...],
    records: list[dict[str, Any]],
    *,
    domain: str,
    scope: str,
    started_at: float,
    shell: object,
    no_cache: bool,
) -> None:
    """Cache a result the proactive routing produced under the CALLER's key.

    On a directory dense enough that the predictor routes discovery to the
    bounded per-terminal engine, the bounded run caches its records under its
    own ``force_perterminal=True`` key. Without this, a repeat call for the same
    graph state missed its own key every time and paid, before reaching that
    entry, the graph load, the domain-scope start set and the predictor over
    the whole graph. The routing is a function of the graph (part of the key),
    so the result is the same for the same key: a sampled result is a legitimate
    result to reuse for the same graph state, exactly as the memory-abort
    recovery caches its bounded result under the caller's key. The coverage
    declaration was recorded by the computation itself, in this process.
    """
    _attack_paths_cache_put(
        cache_key,
        records,
        domain=domain,
        scope=scope,
        compute_seconds=max(0.0, time.monotonic() - started_at),
        shell=shell,
        no_cache=no_cache,
    )


def _invalidate_load_attack_graph_memo(domain: str) -> None:
    """Drop every epoch-keyed load-graph memo entry for a domain."""
    if not _LOAD_ATTACK_GRAPH_MEMO:
        return
    domain_key = str(domain or "").strip().lower()
    for key in [k for k in _LOAD_ATTACK_GRAPH_MEMO if k[0] == domain_key]:
        _LOAD_ATTACK_GRAPH_MEMO.pop(key, None)


def _invalidate_attack_paths_cache(
    domain: str, *, reason: str, shell: object | None = None
) -> None:
    """Invalidate in-memory attack-path cache entries for a domain.

    When ``shell`` is provided (the ``save_attack_graph`` seam), this ALSO
    actively unlinks the domain's L2 disk result sidecars (GUARD 1). The disk
    entry's epoch-bearing key already makes a stale file unreachable, but a graph
    change is the moment to reclaim the disk too, not leave it for the file-count
    LRU. Best-effort — never raises.

    Under the STRUCTURAL epoch (``ADSCAN_ATTACK_PATHS_STRUCTURAL_EPOCH``) the
    in-memory compute cache is NOT popped here: the compute-cache key embeds the
    structural graph hash, so a topology change already re-keys the entry to a
    natural MISS while a status-only write keeps the key for a warm HIT (served
    with a status re-derive). Popping the entry would DEFEAT that warm serve —
    the entire point of the epoch — so the epoch, not this imperative pop, is the
    sole arbiter of the compute cache. Under the legacy mtime epoch the pop stays
    (a status write was a miss there anyway; keeping it is byte-identical to the
    proven path).
    """
    # Belt-and-suspenders: drop the epoch-keyed load memo for this domain even
    # when the compute cache is disabled. The mtime epoch already ages the memo
    # out on the next load after a save, but actively clearing it here (on every
    # ``save_attack_graph``) guarantees a mutated graph is never served from the
    # memo — independent of the compute-cache toggle below.
    _invalidate_load_attack_graph_memo(domain)
    if shell is not None:
        _unlink_attack_paths_disk_cache(shell, domain, reason=reason)
    # Structural epoch: the compute-cache key IS the epoch, so a pop is redundant
    # (topology change -> re-key -> miss) AND harmful (status write -> same key ->
    # would cold the warm serve). Leave the entry; the epoch decides.
    if _structural_epoch_enabled():
        return
    if not _ATTACK_PATHS_CACHE_ENABLED:
        return
    domain_key = str(domain or "").strip().lower()
    removed = 0
    keys = list(_ATTACK_PATHS_COMPUTE_CACHE.keys())
    for key in keys:
        if not isinstance(key, tuple) or not key:
            continue
        if str(key[0] or "").strip().lower() != domain_key:
            continue
        _ATTACK_PATHS_COMPUTE_CACHE.pop(key, None)
        _STOPPED_RESULT_HEADROOM.pop(key, None)
        removed += 1
    if removed:
        _cache_stats_inc(domain, "invalidations", by=1)
        print_info_debug(
            f"[attack_paths] cache invalidated: domain={mark_sensitive(domain, 'domain')} "
            f"entries={removed} reason={reason}"
        )


def _unlink_attack_paths_disk_cache(shell: object, domain: str, *, reason: str) -> None:
    """Actively unlink the domain's STALE L2 disk result sidecars (GUARD 1).

    Passes the CURRENT graph epoch so a sidecar written under the same epoch (a
    status-only write under the structural epoch) is KEPT for the warm serve —
    only genuinely stale files (a moved epoch, i.e. a topology change) are deleted.
    On any epoch-resolution error the epoch is None and the unlink wipes ALL files
    (the safe direction). Best-effort — never raises.
    """
    try:
        current_epoch = attack_paths_epoch_fingerprint(shell, domain)
    except Exception:  # noqa: BLE001 — unknown epoch -> wipe-all (safe)
        current_epoch = None
    try:
        removed = unlink_attack_path_results_for_domain(
            shell, domain, current_epoch=current_epoch
        )
    except Exception:  # noqa: BLE001 — disk hygiene must never break the graph write
        return
    if removed:
        _cache_stats_inc(domain, "disk_invalidations", by=1)
        print_info_debug(
            f"[attack_paths] disk result cache unlinked: domain={mark_sensitive(domain, 'domain')} "
            f"files={removed} reason={reason}"
        )


def _materialized_cache_get(
    domain: str,
    *,
    fingerprint: str,
) -> MaterializedAttackPathArtifacts | None:
    """Return a matching in-memory materialized artifact bundle."""
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED:
        return None
    key = (str(domain or "").strip().lower(), fingerprint)
    cached = _ATTACK_PATHS_MATERIALIZED_CACHE.get(key)
    if cached is None:
        return None
    _ATTACK_PATHS_MATERIALIZED_CACHE.move_to_end(key)
    return cached


def _materialized_cache_put(
    domain: str,
    artifacts: MaterializedAttackPathArtifacts,
) -> None:
    """Store a materialized artifact bundle in the bounded in-memory cache."""
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED:
        return
    key = (str(domain or "").strip().lower(), artifacts.fingerprint)
    _ATTACK_PATHS_MATERIALIZED_CACHE[key] = artifacts
    _ATTACK_PATHS_MATERIALIZED_CACHE.move_to_end(key)
    while (
        len(_ATTACK_PATHS_MATERIALIZED_CACHE)
        > _ATTACK_PATHS_MATERIALIZED_CACHE_MAX_ENTRIES
    ):
        _ATTACK_PATHS_MATERIALIZED_CACHE.popitem(last=False)


def _invalidate_materialized_attack_path_cache(domain: str) -> None:
    """Invalidate in-memory + on-disk materialized artifacts for a domain."""
    domain_key = str(domain or "").strip().lower()
    keys = list(_ATTACK_PATHS_MATERIALIZED_CACHE.keys())
    for key in keys:
        if key and str(key[0] or "").strip().lower() == domain_key:
            _ATTACK_PATHS_MATERIALIZED_CACHE.pop(key, None)
    runtime_keys = list(_ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.keys())
    for key in runtime_keys:
        if key and str(key[0] or "").strip().lower() == domain_key:
            _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.pop(key, None)


def _purge_attack_path_caches_for_domain(shell: object, domain: str) -> None:
    """Epoch-UNCONDITIONAL hard-reset of every attack-path cache for a domain.

    This is the ``no_cache=True`` hard-reset, and it is deliberately STRONGER
    than :func:`_invalidate_attack_paths_cache` (the ``save_attack_graph`` seam,
    which is epoch-AWARE and keeps a same-epoch disk sidecar for the structural
    warm-serve). ``no_cache`` means "I do not trust the cache; recompute from the
    reconciled graph regardless of the epoch", so this wipes the caches EVEN WHEN
    the graph content (and therefore the epoch) is unchanged — the exact case the
    epoch cannot see: an ADscan ENGINE CODE change (e.g. a DFS edge-admission fix)
    that makes the SAME graph yield a different result. Without this, a re-run
    with ``--no-cache`` after an engine fix still served the pre-fix result from
    the L2 disk sidecar (its key embeds the unchanged graph epoch), so the
    "recompute" was silently a stale serve on the next non-``no_cache`` reader.

    Clears, all best-effort (never raises):
      - the in-memory L1 compute LRU entries for the domain (every param/scope);
      - the epoch-keyed load-attack-graph memo;
      - the in-memory + on-disk materialized/prepared-runtime graph artifacts
        (the graph cache the exposure score and choke-point wiring reload);
      - ALL on-disk L2 result sidecars for the domain (``current_epoch=None`` ->
        wipe-all), so a later ``no_cache=False`` reader (the report/KPI stamp
        seam) recomputes fresh instead of serving the poisoned sidecar.

    So a single ``no_cache`` compute does not merely SKIP the caches for its own
    read — it REMOVES the stale state for every downstream reader, which is what
    makes a ``--no-cache`` re-run after an engine fix actually fresh end to end.
    """
    # A "what if" simulation runs with ``no_cache=True`` to recompute fresh, but
    # it must NOT wipe the real workspace's caches: those hold the real listing a
    # later reader serves, and the simulation's graph is a projection (spec § 5.3).
    if active_simulation() is not None:
        return
    domain_key = str(domain or "").strip().lower()
    # L1 compute LRU — drop every entry for the domain (any scope/params).
    try:
        for key in list(_ATTACK_PATHS_COMPUTE_CACHE.keys()):
            if (
                isinstance(key, tuple)
                and key
                and str(key[0] or "").strip().lower() == domain_key
            ):
                _ATTACK_PATHS_COMPUTE_CACHE.pop(key, None)
                _STOPPED_RESULT_HEADROOM.pop(key, None)
    except Exception:  # noqa: BLE001 - cache hygiene must never break a compute
        pass
    # Epoch-keyed load memo + in-memory materialized/prepared caches.
    try:
        _invalidate_load_attack_graph_memo(domain)
    except Exception:  # noqa: BLE001
        pass
    try:
        _invalidate_materialized_attack_path_cache(domain)
    except Exception:  # noqa: BLE001
        pass
    # On-disk L2: wipe ALL result sidecars (current_epoch=None) + the materialized
    # graph artifacts, so no epoch-matched file survives the hard-reset.
    if shell is not None:
        try:
            removed = unlink_attack_path_results_for_domain(
                shell, domain, current_epoch=None
            )
            if removed:
                _cache_stats_inc(domain, "disk_invalidations", by=1)
        except Exception:  # noqa: BLE001 - disk hygiene must never break a compute
            pass
        try:
            invalidate_attack_path_artifacts(shell, domain)
        except Exception:  # noqa: BLE001
            pass
    print_info_debug(
        f"[attack_paths] no_cache hard-reset: purged all caches for "
        f"domain={mark_sensitive(domain, 'domain')}"
    )


# NOTE (2026-09-09, invalidation-SSOT unification): the imperative helper
# ``force_fresh_attack_paths_recompute`` was DELETED. Under the structural epoch
# the compute-cache key IS the epoch, so the post-execution refresh flows recompute
# via their own ``recompute_summaries`` callback and the epoch alone decides HIT
# (status-only write -> warm serve with re-derive) vs MISS (topology change -> fresh
# compute). A dedicated force-drop is redundant (topology change re-keys the entry)
# and harmful (a status write would cold the warm serve). The materialized/prepared
# caches stay a separate mtime-keyed subsystem (their fingerprint refuses a stale
# hit), so no imperative drop is needed for them either.
# See docs/superpowers/specs/2026-09-09-invalidation-ssot-unification-design.md.


def _build_recursive_membership_closure(
    domain: str,
    snapshot: dict[str, Any],
) -> dict[str, tuple[str, ...]]:
    """Build ``principal -> recursive groups`` from the membership snapshot."""
    user_to_groups = snapshot.get("user_to_groups")
    computer_to_groups = snapshot.get("computer_to_groups")
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(user_to_groups, dict) and not isinstance(
        computer_to_groups, dict
    ):
        return {}

    recursive_groups_by_principal: dict[str, tuple[str, ...]] = {}
    ancestor_cache: dict[str, set[str]] = {}
    direct_maps = []
    if isinstance(user_to_groups, dict):
        direct_maps.append(user_to_groups)
    if isinstance(computer_to_groups, dict):
        direct_maps.append(computer_to_groups)

    for direct_map in direct_maps:
        for principal_label, direct_groups in direct_map.items():
            if not isinstance(direct_groups, list):
                continue
            principal = attack_paths_core._canonical_membership_label(  # noqa: SLF001
                domain,
                principal_label,
            )
            if not principal:
                continue
            expanded: set[str] = set()
            for group_label in direct_groups:
                canonical_group = attack_paths_core._canonical_membership_label(  # noqa: SLF001
                    domain,
                    group_label,
                )
                if not canonical_group:
                    continue
                expanded.add(canonical_group)
                expanded.update(
                    attack_paths_core._expand_group_ancestors(  # noqa: SLF001
                        domain,
                        canonical_group,
                        group_to_parents if isinstance(group_to_parents, dict) else {},
                        ancestor_cache,
                    )
                )
            if expanded:
                recursive_groups_by_principal[principal] = tuple(sorted(expanded))
    return recursive_groups_by_principal


def _build_recursive_group_ancestor_closure(
    domain: str,
    snapshot: dict[str, Any],
) -> dict[str, tuple[str, ...]]:
    """Build ``group -> recursive parent groups`` from the membership snapshot."""
    group_to_parents = snapshot.get("group_to_parents")
    if not isinstance(group_to_parents, dict):
        return {}

    ancestor_cache: dict[str, set[str]] = {}
    recursive_parents_by_group: dict[str, tuple[str, ...]] = {}
    for group_label in group_to_parents:
        canonical_group = attack_paths_core._canonical_membership_label(  # noqa: SLF001
            domain,
            group_label,
        )
        if not canonical_group:
            continue
        expanded = attack_paths_core._expand_group_ancestors(  # noqa: SLF001
            domain,
            canonical_group,
            group_to_parents,
            ancestor_cache,
        )
        if expanded:
            recursive_parents_by_group[canonical_group] = tuple(sorted(expanded))
    return recursive_parents_by_group


def _apply_recursive_target_priority_overrides(
    graph: dict[str, Any],
    snapshot: dict[str, Any] | None,
    *,
    domain: str,
) -> bool:
    """No-op compatibility shim.

    BloodHound is the source of truth for target criticality (tier-zero/high-value).
    ADscan now layers follow-up/terminal semantics on top of that instead of
    mutating criticality recursively in the local graph.
    """
    _ = graph, snapshot, domain
    return False


def _artifact_schema_key(shell: object, domain: str, base: str) -> str:
    """The artifact fingerprints' schema key, carrying the store generation.

    ``build_attack_path_artifact_fingerprint`` keys on the graph FILE, which a
    runtime write to a store no longer touches; folding the generation in keeps
    the disk-materialized artifacts as fresh as the graph they derive from.
    """
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    token = graph_runtime.store_generation_token(shell, domain)
    if token is None:
        return base
    # ``store:<inventory>:<overlay>``, plus the per-session stop marker when the
    # build of this generation stopped (the artifacts of an empty graph must
    # never key like the full build of the same generation).
    return f"{base}:" + ":".join(str(part) for part in token)


def _load_or_build_materialized_attack_path_artifacts(
    shell: object,
    *,
    domain: str,
    base_graph: dict[str, Any],
    snapshot: dict[str, Any] | None,
) -> MaterializedAttackPathArtifacts | None:
    """Load or build reusable derived artifacts for attack-path runtime stitching."""
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED or not snapshot:
        return None

    # A MERGED multi-domain graph must NOT read/write the per-domain disk cache:
    # that cache fingerprints on the single-domain graph FILE, so caching merged
    # content under the primary domain's key would poison the single-domain path.
    # Build the artifacts fresh, in memory, from the merged graph instead.
    if bool(base_graph.get("_merged_domains")):
        return MaterializedAttackPathArtifacts(
            fingerprint="merged",
            node_id_by_label=attack_paths_core._build_node_id_index_by_canonical_label(  # noqa: SLF001
                base_graph,
                domain=domain,
            ),
            recursive_groups_by_principal=_build_recursive_membership_closure(
                domain, snapshot
            ),
            storage_format="memory",
        )

    graph_path = _graph_path(shell, domain)
    snapshot_path = _membership_snapshot_path(shell, domain)
    fingerprint = build_attack_path_artifact_fingerprint(
        graph_path=graph_path,
        snapshot_path=snapshot_path,
        schema_version=_artifact_schema_key(shell, domain, ATTACK_GRAPH_SCHEMA_VERSION),
    )

    cached = _materialized_cache_get(domain, fingerprint=fingerprint)
    if cached is not None:
        return cached

    loaded = load_materialized_attack_path_artifacts(
        shell=shell,
        domain=domain,
        fingerprint=fingerprint,
    )
    if loaded is not None:
        _materialized_cache_put(domain, loaded)
        print_info_debug(
            f"[attack_paths] materialized artifacts cache hit: "
            f"domain={mark_sensitive(domain, 'domain')} format={loaded.storage_format}"
        )
        return loaded

    node_id_by_label = attack_paths_core._build_node_id_index_by_canonical_label(  # noqa: SLF001
        base_graph,
        domain=domain,
    )
    recursive_groups_by_principal = _build_recursive_membership_closure(
        domain, snapshot
    )
    built = MaterializedAttackPathArtifacts(
        fingerprint=fingerprint,
        node_id_by_label=node_id_by_label,
        recursive_groups_by_principal=recursive_groups_by_principal,
        storage_format="memory",
    )
    persist_materialized_attack_path_artifacts(
        shell=shell,
        domain=domain,
        artifacts=built,
    )
    persisted = load_materialized_attack_path_artifacts(
        shell=shell,
        domain=domain,
        fingerprint=fingerprint,
    )
    final = persisted or built
    _materialized_cache_put(domain, final)
    return final


def _prepared_runtime_graph_cache_get(
    domain: str,
    *,
    fingerprint: str,
    base_token: tuple[int, int, int],
) -> PreparedRuntimeDelta | None:
    """Return the cached prepared-graph delta for this exact loaded graph."""
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED:
        return None
    key = (str(domain or "").strip().lower(), fingerprint)
    cached = _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.get(key)
    if cached is None or cached.base_token != base_token:
        return None
    _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.move_to_end(key)
    return cached


def _prepared_runtime_graph_cache_put(
    domain: str,
    delta: PreparedRuntimeDelta,
) -> None:
    """Store a prepared-graph delta in the bounded in-memory cache."""
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED:
        return
    key = (str(domain or "").strip().lower(), delta.fingerprint)
    _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE[key] = delta
    _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.move_to_end(key)
    while (
        len(_ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE)
        > _ATTACK_PATHS_MATERIALIZED_CACHE_MAX_ENTRIES
    ):
        _ATTACK_PATHS_PREPARED_RUNTIME_GRAPH_CACHE.popitem(last=False)


def _prepared_graph_base_token(base_graph: dict[str, Any]) -> tuple[int, int, int]:
    """Identify the loaded graph a prepared-graph delta was computed against."""
    nodes = base_graph.get("nodes")
    edges = base_graph.get("edges")
    return (
        id(base_graph),
        len(nodes) if isinstance(nodes, dict) else 0,
        len(edges) if isinstance(edges, list) else 0,
    )


def _assemble_prepared_runtime_graph(
    base_graph: dict[str, Any],
    *,
    injected_edges: Iterable[dict[str, Any]] = (),
    minted_nodes: Iterable[tuple[str, dict[str, Any]]] = (),
    nodes_by_id: bool,
) -> dict[str, Any]:
    """The prepared runtime graph over the loaded graph's OWN objects.

    The node and edge dicts are the loaded graph's, never copies: holding the
    prepared graph costs one node dict and one edge list, not a second graph.
    (Until 15.0.0 the prepared graph was persisted to disk and read back, a
    complete second copy of the graph resident for the whole compute: 483 MB of
    a 1.2 GB peak on a 275,714-edge directory.) The compute treats these
    objects as read-only; ``tests/unit/services/test_prepared_runtime_graph_shares_base.py``
    locks that a compute leaves the loaded graph unchanged.

    ``nodes_by_id`` orders the node map by node id. The DFS walks ``nodes`` in
    order to pick its roots, and the order decides which of several equivalent
    routes represents them, so each caller keeps the order its graph always had:
    a single-domain graph was computed on the persisted copy, written with
    sorted keys (``True``); a merged multi-domain graph, or any graph with the
    materialized cache disabled, was built in memory in the loaded graph's own
    order, minted groups last (``False``).
    """
    base_nodes = base_graph.get("nodes")
    base_edges = base_graph.get("edges")
    nodes: dict[str, Any] = dict(base_nodes) if isinstance(base_nodes, dict) else {}
    for node_id, node in minted_nodes:
        nodes.setdefault(node_id, node)
    edges: list[Any] = list(base_edges) if isinstance(base_edges, list) else []
    edges.extend(injected_edges)
    prepared: dict[str, Any] = dict(base_graph)
    prepared["nodes"] = dict(sorted(nodes.items())) if nodes_by_id else nodes
    prepared["edges"] = edges
    prepared["_attack_paths_terminal_memberships_materialized"] = True
    return prepared


def _compute_prepared_runtime_delta(
    *,
    base_graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    expand_terminal_memberships: bool,
    materialized_artifacts: MaterializedAttackPathArtifacts | None,
    fingerprint: str,
) -> PreparedRuntimeDelta:
    """Expand the terminal memberships and return only what they added."""
    base_nodes = base_graph.get("nodes")
    base_edges = base_graph.get("edges")
    working: dict[str, Any] = {
        **base_graph,
        "nodes": dict(base_nodes) if isinstance(base_nodes, dict) else {},
        "edges": list(base_edges) if isinstance(base_edges, list) else [],
    }
    base_edge_count = len(working["edges"])
    if (
        expand_terminal_memberships
        and snapshot
        and not attack_paths_core._graph_has_persisted_memberships(working)  # noqa: SLF001
    ):
        candidate_to_ids: set[str] = set()
        for edge in working["edges"]:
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
        attack_paths_core._inject_memberof_edges_from_snapshot(  # noqa: SLF001
            working,
            domain,
            snapshot,
            principal_node_ids=candidate_to_ids,
            recursive=True,
            node_id_by_label=(
                materialized_artifacts.node_id_by_label
                if materialized_artifacts is not None
                else None
            ),
            recursive_groups_by_principal=(
                materialized_artifacts.recursive_groups_by_principal
                if materialized_artifacts is not None
                else None
            ),
        )
    injected_edges = working["edges"][base_edge_count:]
    attack_paths_core.restore_synthetic_group_nodes(working, domain, injected_edges)
    base_node_ids = base_nodes if isinstance(base_nodes, dict) else {}
    return PreparedRuntimeDelta(
        fingerprint=fingerprint,
        base_token=_prepared_graph_base_token(base_graph),
        injected_edges=tuple(injected_edges),
        minted_nodes=tuple(
            (node_id, node)
            for node_id, node in working["nodes"].items()
            if node_id not in base_node_ids
        ),
    )


def _build_prepared_runtime_graph(
    *,
    base_graph: dict[str, Any],
    domain: str,
    snapshot: dict[str, Any] | None,
    expand_terminal_memberships: bool,
    materialized_artifacts: MaterializedAttackPathArtifacts | None,
) -> dict[str, Any]:
    """Build a runtime graph with terminal memberships already expanded."""
    delta = _compute_prepared_runtime_delta(
        base_graph=base_graph,
        domain=domain,
        snapshot=snapshot,
        expand_terminal_memberships=expand_terminal_memberships,
        materialized_artifacts=materialized_artifacts,
        fingerprint="",
    )
    return _assemble_prepared_runtime_graph(
        base_graph,
        injected_edges=delta.injected_edges,
        minted_nodes=delta.minted_nodes,
        nodes_by_id=False,
    )


def _load_or_build_prepared_runtime_graph(
    shell: object,
    *,
    domain: str,
    base_graph: dict[str, Any],
    snapshot: dict[str, Any] | None,
    expand_terminal_memberships: bool,
    materialized_artifacts: MaterializedAttackPathArtifacts | None,
) -> dict[str, Any]:
    """Load or build a reusable prepared runtime graph for local DFS scopes.

    The foreign-DC enrichment depends on live ``domains_data`` and never touches
    the graph file, so it is re-applied to whatever graph this returns (the
    graph the DFS actually consumes) on every call. Idempotent and a no-op when
    no foreign DC matches the inventory.
    """
    prepared = _load_or_build_prepared_runtime_graph_raw(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
        expand_terminal_memberships=expand_terminal_memberships,
        materialized_artifacts=materialized_artifacts,
    )
    _enrich_foreign_dc_nodes(shell, domain, prepared)
    return prepared


def _load_or_build_prepared_runtime_graph_raw(
    shell: object,
    *,
    domain: str,
    base_graph: dict[str, Any],
    snapshot: dict[str, Any] | None,
    expand_terminal_memberships: bool,
    materialized_artifacts: MaterializedAttackPathArtifacts | None,
) -> dict[str, Any]:
    """Assemble the prepared runtime graph, reusing a cached membership delta.

    Only the expanded terminal memberships are cached (in memory, keyed on the
    graph and snapshot fingerprint AND the loaded graph object), never the
    graph: the prepared graph is reassembled over the loaded graph's own
    objects on every call, which costs two containers. A whole-graph copy an
    earlier release left on disk is deleted the first time a domain is prepared.
    """
    # A MERGED multi-domain graph must build fresh in-memory and NEVER key a
    # per-domain cache (fingerprinted on the single-domain graph file), or it
    # would poison the single-domain prepared graph with cross-domain content.
    if not _ATTACK_PATHS_MATERIALIZED_CACHE_ENABLED or bool(
        base_graph.get("_merged_domains")
    ):
        return _build_prepared_runtime_graph(
            base_graph=base_graph,
            domain=domain,
            snapshot=snapshot,
            expand_terminal_memberships=expand_terminal_memberships,
            materialized_artifacts=materialized_artifacts,
        )

    graph_path = _graph_path(shell, domain)
    snapshot_path = _membership_snapshot_path(shell, domain)
    fingerprint = build_attack_path_artifact_fingerprint(
        graph_path=graph_path,
        snapshot_path=snapshot_path,
        schema_version=_artifact_schema_key(
            shell,
            domain,
            f"{ATTACK_GRAPH_SCHEMA_VERSION}:prepared:{int(expand_terminal_memberships)}",
        ),
    )
    base_token = _prepared_graph_base_token(base_graph)
    delta = _prepared_runtime_graph_cache_get(
        domain, fingerprint=fingerprint, base_token=base_token
    )
    if delta is None:
        if remove_legacy_prepared_runtime_graph_files(shell, domain):
            print_info_debug(
                "[attack_paths] removed the whole-graph prepared copy an earlier "
                f"release persisted: domain={mark_sensitive(domain, 'domain')}"
            )
        delta = _compute_prepared_runtime_delta(
            base_graph=base_graph,
            domain=domain,
            snapshot=snapshot,
            expand_terminal_memberships=expand_terminal_memberships,
            materialized_artifacts=materialized_artifacts,
            fingerprint=fingerprint,
        )
        _prepared_runtime_graph_cache_put(domain, delta)
    return _assemble_prepared_runtime_graph(
        base_graph,
        injected_edges=delta.injected_edges,
        minted_nodes=delta.minted_nodes,
        nodes_by_id=True,
    )


def get_attack_paths_cache_stats(
    *,
    domain: str | None = None,
    reset: bool = False,
) -> dict[str, int]:
    """Return attack-path cache counters (global or per-domain).

    Args:
        domain: Optional domain filter.
        reset: When True, reset returned counters to zero after reading.
    """
    if domain:
        domain_key = str(domain or "").strip().lower()
        stats = copy_stats(_ATTACK_PATHS_CACHE_DOMAIN_STATS.get(domain_key, {}))
        if reset:
            _ATTACK_PATHS_CACHE_DOMAIN_STATS[domain_key] = {}
        return stats

    stats = copy_stats(_ATTACK_PATHS_CACHE_STATS)
    if reset:
        reset_stats(_ATTACK_PATHS_CACHE_STATS)
        _ATTACK_PATHS_CACHE_DOMAIN_STATS.clear()
    return stats


__all__ = [
    "AttackPathSummaryFilters",
    "attack_paths_epoch_fingerprint",
    "get_attack_path_summaries",
    "get_graph_service_access_pairs",
    "get_owned_attack_path_summaries_to_target",
    "get_owned_domain_usernames_for_attack_paths",
    "get_rodc_prp_control_paths",
    "get_recursive_principal_groups_from_snapshot",
    "is_principal_member_of_rid_from_snapshot",
    "get_users_in_group_rid_from_snapshot",
    "resolve_domain_sid",
    "resolve_group_name_by_rid",
    "resolve_group_user_members",
    "resolve_group_members_by_rid",
    "resolve_principal_groups",
    "resolve_target_labels",
    "resolve_user_sid",
    "_normalize_machine_account",
]


def _build_group_membership_index(
    shell: object,
    domain: str,
    *,
    principal_labels: Iterable[str] | None = None,
    sample_limit: int = 3,
) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Build group membership counts (recursive) for principals in scope."""
    snapshot = _load_membership_snapshot(shell, domain)
    return attack_paths_core.build_group_membership_index(
        snapshot, domain, principal_labels=principal_labels, sample_limit=sample_limit
    )


def _build_group_member_index(
    shell: object,
    domain: str,
    *,
    include_computers: bool = True,
) -> tuple[dict[str, set[str]], dict[str, set[str]], bool]:
    """Build group -> members index (recursive) for users and optionally computers."""
    snapshot = _load_membership_snapshot(shell, domain)
    return attack_paths_core.build_group_member_index(
        snapshot,
        domain,
        include_computers=include_computers,
    )


def _collapse_memberof_prefixes(
    shell: object,
    domain: str,
    records: list[dict[str, Any]],
    *,
    principal_labels: Iterable[str] | None = None,
    sample_limit: int = 3,
) -> list[dict[str, Any]]:
    """Collapse leading MemberOf edges when a group has multiple principals."""
    snapshot = _load_membership_snapshot(shell, domain)
    return attack_paths_core.collapse_memberof_prefixes(
        records,
        domain,
        snapshot,
        principal_labels=principal_labels,
        sample_limit=sample_limit,
    )


#: Tier-breakdown bucket keys for the affected-account blast radius. The two
#: Tier-0 sub-tiers (direct vs escalation-capable) are collapsed into a single
#: ``tier0`` bucket — the blast-radius KPI distinguishes only the three coarse
#: ESAE tiers, while directness drives ordering/severity elsewhere.
_AFFECTED_TIER_BUCKETS: tuple[str, str, str] = ("tier0", "tier1", "tier2")


def _coarse_tier_bucket(tier: PrivilegeTier) -> str:
    """Fold a fine :class:`PrivilegeTier` onto its coarse blast-radius bucket.

    The drill-down breakdown distinguishes only ``tier0`` / ``tier1`` / ``tier2``:
    both Tier-0 sub-tiers (direct, escalation-capable) collapse into ``tier0``.
    The SINGLE place the fold is defined so the per-account classification and the
    aggregate breakdown can never disagree (the per-account fine tiers always sum
    back to the coarse breakdown).
    """
    if tier in (PrivilegeTier.TIER0_DIRECT, PrivilegeTier.TIER0_ESCALATION_CAPABLE):
        return "tier0"
    if tier is PrivilegeTier.TIER1:
        return "tier1"
    return "tier2"


def _affected_users_tier_classification(
    users: Iterable[str],
    tier_resolver: Callable[[str], PrivilegeTier],
) -> tuple[dict[str, int], dict[str, str]]:
    """Classify affected accounts into a coarse breakdown AND a per-account map.

    The drill-down for "accounts that can take over the domain" surfaces a
    Tier-2 standard user with a validated path to domain compromise (the headline
    delta) against the Tier-0 members that can take over because they ALREADY are
    admins. The aggregate breakdown drives the summary counts; the per-account
    map lets the report/web badge EACH row with its own Privilege Tier.

    Both outputs come from ONE pass over ONE classification of each account, so
    the per-account fine tiers always fold back onto the coarse breakdown — they
    can never disagree.

    Args:
        users: The affected sAMAccountNames (the FULL blast radius, including
            already-Tier-0 members — they are part of who can take over).
        tier_resolver: Maps one account to its :class:`PrivilegeTier` via the
            engine SSOT (``privilege_tier_for_principal``). Injected so the pure
            classification logic is unit-testable without a shell.

    Returns:
        ``(breakdown, tier_map)`` where ``breakdown`` is
        ``{"tier0": n0, "tier1": n1, "tier2": n2}`` (the two Tier-0 sub-tiers
        folded into ``tier0``; the three buckets sum to the deduplicated account
        count) and ``tier_map`` maps each ORIGINAL (un-normalised) account string
        to its FINE :class:`PrivilegeTier` ``.value`` (``"tier0_direct"`` /
        ``"tier0_escalation_capable"`` / ``"tier1"`` / ``"tier2"``). The fine
        values preserve the directness split the coarse bucket discards, so the
        badge SSOT can render "Tier 0: Domain Control" vs "Escalation-capable".
    """
    breakdown = {bucket: 0 for bucket in _AFFECTED_TIER_BUCKETS}
    tier_map: dict[str, str] = {}
    seen: set[str] = set()
    for raw in users:
        user = str(raw or "").strip()
        if not user:
            continue
        key = user.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            tier = tier_resolver(user)
        except Exception:  # noqa: BLE001 - a single bad lookup never breaks the report
            tier = PrivilegeTier.TIER2
        breakdown[_coarse_tier_bucket(tier)] += 1
        tier_map[user] = tier.value
    return breakdown, tier_map


def _affected_users_tier_breakdown(
    users: Iterable[str],
    tier_resolver: Callable[[str], PrivilegeTier],
) -> dict[str, int]:
    """Coarse Tier 0 / 1 / 2 breakdown of the affected accounts.

    Thin wrapper over :func:`_affected_users_tier_classification` that keeps only
    the aggregate buckets. Retained as the stable public helper for callers (and
    tests) that need the breakdown alone.
    """
    breakdown, _tier_map = _affected_users_tier_classification(users, tier_resolver)
    return breakdown


def _build_label_kind_and_sid_maps(
    domain: str,
    graph: dict[str, Any] | None,
    snapshot: dict[str, Any] | None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Index the graph (and snapshot) by canonical membership label.

    Returns ``(label -> node kind, label -> SID)``. The SID half is what lets a
    principal's Privilege Tier account for its own RID (500 Administrator, 502
    krbtgt) rather than only its group closure; the snapshot's ``label_to_sid``
    fills in any principal the graph did not carry an ``objectId`` for.
    """
    label_kind_map: dict[str, str] = {}
    label_sid_map: dict[str, str] = {}
    nodes_map = graph.get("nodes") if isinstance(graph, dict) else None
    if isinstance(nodes_map, dict):
        for node in nodes_map.values():
            if not isinstance(node, dict):
                continue
            canonical = _canonical_membership_label(domain, _canonical_node_label(node))
            if not canonical:
                continue
            label_kind_map[canonical] = _node_kind(node)
            props = (
                node.get("properties")
                if isinstance(node.get("properties"), dict)
                else {}
            )
            object_id = str(
                node.get("objectId")
                or props.get("objectid")
                or props.get("objectId")
                or ""
            ).strip()
            sid = attack_paths_core._extract_sid(object_id)  # noqa: SLF001
            if sid:
                label_sid_map[canonical] = sid
    if isinstance(snapshot, dict):
        snapshot_label_to_sid = snapshot.get("label_to_sid")
        if isinstance(snapshot_label_to_sid, dict):
            for label, sid in snapshot_label_to_sid.items():
                canonical = _canonical_membership_label(domain, str(label or ""))
                normalized_sid = normalize_sid(str(sid or ""))
                if canonical and normalized_sid:
                    label_sid_map.setdefault(canonical, normalized_sid)
    return label_kind_map, label_sid_map


#: Most privileged first, so two verdicts for one account resolve to the higher.
_TIER_SEVERITY_ORDER: tuple[PrivilegeTier, ...] = (
    PrivilegeTier.TIER0_DIRECT,
    PrivilegeTier.TIER0_ESCALATION_CAPABLE,
    PrivilegeTier.TIER1,
    PrivilegeTier.TIER2,
)


def _more_privileged_tier(first: PrivilegeTier, second: PrivilegeTier) -> PrivilegeTier:
    """Return whichever of two tiers grants more."""
    try:
        return min(first, second, key=_TIER_SEVERITY_ORDER.index)
    except ValueError:
        return first


def stamped_account_tiers(graph: Mapping[str, Any] | None) -> dict[str, PrivilegeTier]:
    """Return ``{samaccountname: stamped PrivilegeTier}`` for the graph's user nodes.

    The stamped tier (``node_stamped_privilege_tier``) is the membership- AND
    ACL-aware grade the graph carries: an account that is local administrator of
    a server is Tier 1 there even though no group makes it so. The account
    grader below reads it so an account's tier in a KPI, a finding and a graph
    badge is one value. Nodes without a stamp are left out (the grader then
    falls back to the membership resolver).
    """
    out: dict[str, PrivilegeTier] = {}
    if not isinstance(graph, Mapping):
        return out
    nodes = graph.get("nodes")
    if isinstance(nodes, Mapping):
        iterable = nodes.values()
    elif isinstance(nodes, list):
        iterable = nodes
    else:
        return out
    for node in iterable:
        if not isinstance(node, Mapping) or str(node.get("kind") or "") != "User":
            continue
        stamped = node_stamped_privilege_tier(node)
        if stamped is None:
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        raw_name = props.get("samaccountname") or node.get("label") or node.get("name")
        key = normalize_samaccountname(str(raw_name or ""))
        if key:
            out[key] = stamped
    return out


def _classify_accounts_by_privilege_tier(
    shell: object,
    domain: str,
    users: Iterable[str],
    *,
    label_sid_map: Mapping[str, str],
    membership_closure: Mapping[str, tuple[str, ...]],
    stamped_tiers: Mapping[str, PrivilegeTier] | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Grade a set of accounts by the Privilege Tier each one IS GRANTED.

    Returns ``(coarse {tier0,tier1,tier2} breakdown, account -> fine tier value)``.

    The one classification behind every account-tier figure ADscan reports: the
    Tier split of the accounts a path affects AND the Tier split of the account
    POPULATION the exposure KPIs measure against. They have to come from the same
    resolver, because the two are compared — an affected Tier-0 count larger than
    the population's would be arithmetic nobody could defend.

    Grading is the engine SSOT ``privilege_tier_for_principal`` over each
    account's TRANSITIVE group closure, with its own RID read from the SID, and
    the identity-risk Tier-0 flag as a floor for an account the snapshot did not
    cover. When the graph STAMPED a tier on the account (``stamped_tiers``), the
    more privileged of the stamp and the membership verdict wins: the stamp also
    sees the rights an account holds on hosts (local administrator makes it
    Tier 1), which a group closure cannot, and a finding badges the account with
    that stamp. Counting it as an ordinary account in a KPI while the finding
    beside it says Tier 1 is the disagreement this removes.
    """
    normalized_users = sorted(
        {
            normalize_samaccountname(str(user))
            for user in users
            if normalize_samaccountname(str(user))
        },
        key=str.lower,
    )
    if not normalized_users:
        return {bucket: 0 for bucket in _AFFECTED_TIER_BUCKETS}, {}
    risk_flags = classify_users_tier0_high_value(
        shell,
        domain=domain,
        usernames=normalized_users,
    )

    def _resolver(samaccountname: str) -> PrivilegeTier:
        canonical = _canonical_membership_label(domain, samaccountname)
        groups = membership_closure.get(canonical, ()) if canonical else ()
        sid = label_sid_map.get(canonical or "", "") if canonical else ""
        tier = privilege_tier_for_principal(list(groups), sid=sid or None)
        stamped = (stamped_tiers or {}).get(normalize_samaccountname(str(samaccountname)))
        if stamped is not None:
            tier = _more_privileged_tier(tier, stamped)
        if not tier.is_tier0:
            risk = risk_flags.get(normalize_samaccountname(str(samaccountname)))
            if bool(getattr(risk, "is_tier0", False)):
                return PrivilegeTier.TIER0_DIRECT
        return tier

    return _affected_users_tier_classification(normalized_users, _resolver)


def classify_accounts_by_privilege_tier(
    shell: object,
    domain: str,
    users: Iterable[str],
) -> tuple[dict[str, int], dict[str, str]]:
    """Public front door over :func:`_classify_accounts_by_privilege_tier`.

    Loads the attack graph and membership snapshot itself, for callers that hold
    only a shell and a domain (the account-population tier split behind the
    privilege-sprawl KPI). Callers already holding both should use the private
    form and pass their loaded copies rather than re-reading the workspace.
    """
    graph = load_attack_graph(shell, domain)
    snapshot = _load_membership_snapshot(shell, domain)
    _kinds, label_sid_map = _build_label_kind_and_sid_maps(domain, graph, snapshot)
    membership_closure = (
        _build_recursive_membership_closure(domain, snapshot)
        if isinstance(snapshot, dict)
        else {}
    )
    return _classify_accounts_by_privilege_tier(
        shell,
        domain,
        users,
        label_sid_map=label_sid_map,
        membership_closure=membership_closure,
        stamped_tiers=stamped_account_tiers(graph),
    )


def _affected_metadata_group_key(record: dict[str, Any]) -> tuple[str, str, str]:
    """Return the key that fully captures the per-path annotation inputs.

    ``_apply_affected_user_metadata``'s per-path body is a pure function of
    exactly these three things — the source principal (``nodes[0]``), the first
    relation (which drives ``_derive_execution_scope_metadata``), and the
    incoming affected-user meta signature. Two records with the same key produce
    an identical annotation delta, so the annotation can be computed once per key
    and broadcast, byte-identically, across the whole group.
    """
    nodes = record.get("nodes")
    source_label = (
        str(nodes[0] or "").strip() if isinstance(nodes, list) and nodes else ""
    )
    relations = record.get("relations")
    first_relation = (
        str(relations[0] or "").strip()
        if isinstance(relations, list) and relations
        else ""
    )
    relation_key = _normalize_relation_key(first_relation)
    meta = record.get("meta") if isinstance(record.get("meta"), dict) else {}
    affected_users = meta.get("affected_users") or []
    users_sig = "|".join(
        sorted(
            str(user).lower()
            for user in affected_users
            if isinstance(user, str) and str(user).strip()
        )
    )
    meta_sig = (
        f"{users_sig}"
        f"#uc={meta.get('affected_user_count')!r}"
        f"#pc={meta.get('affected_principal_count')!r}"
        f"#cc={meta.get('affected_computer_count')!r}"
        f"#src={meta.get('affected_users_source')!r}"
    )
    return (source_label, relation_key, meta_sig)


def _apply_affected_user_metadata(
    shell: object,
    domain: str,
    records: list[dict[str, Any]],
    *,
    filter_empty: bool = True,
    drop_accountless_group_origins: bool = False,
) -> list[dict[str, Any]]:
    """Annotate paths with affected-user metadata plus shell-aware fallbacks.

    ``drop_accountless_group_origins`` is passed by the domain-scope callers: see
    ``attack_paths_core.apply_affected_user_metadata``.
    """
    if not records:
        return []

    snapshot = _load_membership_snapshot(shell, domain)
    base_graph = _load_attack_graph_for_paths(shell, domain)
    annotated = attack_paths_core.apply_affected_user_metadata(
        records,
        graph=base_graph,
        domain=domain,
        snapshot=snapshot,
        filter_empty=filter_empty,
        drop_accountless_group_origins=drop_accountless_group_origins,
    )
    if not annotated:
        return []

    label_kind_map, label_sid_map = _build_label_kind_and_sid_maps(
        domain, base_graph, snapshot
    )

    group_members, _computer_group_members, has_users = (
        attack_paths_core.build_group_member_index(
            snapshot, domain, include_computers=False
        )
    )
    # The ONE affected-account rule the pre-collapse annotation also applies
    # (``attack_paths_core.affected_accounts_for_group``): a group's members within
    # the account population, the whole population for a broad identity. Empty
    # when the graph carries no population, which keeps the resolver below.
    population_accounts, population_keys = attack_paths_core.account_population_labels(
        base_graph, domain
    )
    broad_group_resolution_cache: dict[str, tuple[list[str], str]] = {}
    # Cache of the per-domain Tier 0/1/2 blast-radius classification, keyed by
    # scope label, so a broad-group path shared across many records classifies
    # once. Holds BOTH the coarse breakdown and the per-account fine-tier map.
    broad_group_tier_classification_cache: dict[
        str, tuple[dict[str, int], dict[str, str]]
    ] = {}

    # Recursive (transitive) group closure for principals, so a user's own
    # Privilege Tier is derived from EVERY group it belongs to, not just the
    # direct ones — the same transitive view the collector stamps onto
    # users.json. Built once per call and reused by the tier resolver below.
    _membership_closure: dict[str, tuple[str, ...]] = (
        _build_recursive_membership_closure(domain, snapshot)
        if isinstance(snapshot, dict)
        else {}
    )

    _stamped_tiers = stamped_account_tiers(base_graph)

    def _tier_classification_for_affected(
        users: list[str],
    ) -> tuple[dict[str, int], dict[str, str]]:
        """Tier 0/1/2 classification for a broad-group affected-account set.

        Delegates to the shared account grader
        (:func:`_classify_accounts_by_privilege_tier`) with the graph/snapshot
        indexes this call already built, so the affected set and the account
        POPULATION behind the sprawl KPI are graded by one resolver and their
        Tier-0 counts always reconcile.
        """
        return _classify_accounts_by_privilege_tier(
            shell,
            domain,
            users,
            label_sid_map=label_sid_map,
            membership_closure=_membership_closure,
            stamped_tiers=_stamped_tiers,
        )

    fallback_domain_users_source = ""
    enabled_users = get_enabled_users_for_domain(shell, domain)
    if enabled_users:
        fallback_domain_users = sorted(enabled_users)
        fallback_domain_users_source = "enabled_users"
    else:
        loaded_domain_users = _load_domain_users(shell, domain)
        if loaded_domain_users:
            fallback_domain_users = loaded_domain_users
            fallback_domain_users_source = "users"
        else:
            snapshot_domain_users = sorted(
                {
                    _membership_label_to_name(label)
                    for label in (
                        snapshot.get("user_to_groups", {}).keys()
                        if isinstance(snapshot, dict)
                        and isinstance(snapshot.get("user_to_groups"), dict)
                        else []
                    )
                    if isinstance(label, str) and str(label).strip()
                },
                key=str.lower,
            )
            fallback_domain_users = snapshot_domain_users or None
            if snapshot_domain_users:
                fallback_domain_users_source = "snapshot"

    def _population_affected_names(group_label: str) -> list[str]:
        labels = attack_paths_core.affected_accounts_for_group(
            group_members.get(group_label, ()),
            group_sid=label_sid_map.get(group_label, ""),
            population_accounts=population_accounts,
            population_keys=population_keys,
        )
        names: list[str] = []
        for label in labels:
            name = (
                attack_paths_core.membership_label_to_real_name(snapshot, label)
                if isinstance(snapshot, dict)
                else ""
            ) or _membership_label_to_name(label).lower()
            if name and name not in names:
                names.append(name)
        return sorted(names, key=str.lower)

    def _annotate_one(record: dict[str, Any]) -> dict[str, Any]:
        """Compute the enriched record for ONE path.

        This is the original per-path loop body, extracted verbatim so the
        group-by-scope broadcast below can run it on ONE representative per
        distinct scope key and reuse the result across every path that shares
        the key. The shared per-scope caches (``broad_group_resolution_cache``,
        ``broad_group_tier_classification_cache``) remain live across
        representatives, so cross-key work is still memoized once.
        """
        current = dict(record)
        meta = current.get("meta")
        if not isinstance(meta, dict):
            meta = {}
            current["meta"] = meta

        nodes = current.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            return current
        source_label = str(nodes[0] or "").strip()
        execution_scope = _derive_execution_scope_metadata(current, source_label)
        if execution_scope:
            meta.update(execution_scope)
        scope_label = _canonical_membership_label(domain, source_label)
        if not scope_label:
            return current

        scope_name = _membership_label_to_name(scope_label).upper()
        source_name = scope_name
        kind = label_kind_map.get(scope_label, "")
        broad_group_scope = _classify_broad_group_scope(
            domain,
            scope_label,
            label_sid_map=label_sid_map,
        )
        is_broad_group_scope = kind == "Group" and broad_group_scope is not None
        existing_users = [
            str(user).strip()
            for user in meta.get("affected_users", [])
            if isinstance(user, str) and str(user).strip()
        ]
        existing_users_normalized = sorted(
            {user.lower() for user in existing_users},
            key=str.lower,
        )
        existing_user_count = (
            int(meta.get("affected_user_count", 0))
            if isinstance(meta.get("affected_user_count"), int)
            else len(existing_users_normalized)
        )
        existing_computer_count = (
            int(meta.get("affected_computer_count", 0))
            if isinstance(meta.get("affected_computer_count"), int)
            else 0
        )

        should_override = (
            not isinstance(meta.get("affected_principal_count"), int)
            or int(meta.get("affected_principal_count", 0)) <= 0
        ) and (
            not isinstance(meta.get("affected_user_count"), int)
            or int(meta.get("affected_user_count", 0)) <= 0
        )
        if not should_override and not is_broad_group_scope:
            return current

        affected_users: list[str] = []
        affected_count = 0
        affected_source = ""
        if kind == "Group":
            if is_broad_group_scope and scope_label in broad_group_resolution_cache:
                affected_users, affected_source = broad_group_resolution_cache[
                    scope_label
                ]
                affected_count = len(affected_users)
            else:
                if population_keys:
                    affected_users = _population_affected_names(scope_label)
                    affected_count = len(affected_users)
                    affected_source = "account_population"
                elif (
                    resolved_members := resolve_group_user_members(
                        shell,
                        domain,
                        scope_label,
                        enabled_only=True,
                        max_results=100_000,
                    )
                ) is not None:
                    affected_users = list(resolved_members)
                    affected_count = len(affected_users)
                    affected_source = "group_resolver"
                elif is_broad_group_scope and fallback_domain_users:
                    affected_users = list(fallback_domain_users)
                    affected_count = len(affected_users)
                    affected_source = fallback_domain_users_source
                elif has_users:
                    affected_users = sorted(
                        group_members.get(scope_label, set()), key=str.lower
                    )
                    affected_count = len(affected_users)
                    if affected_count > 0:
                        affected_source = "snapshot_group_members"
                if is_broad_group_scope:
                    # Blast-radius fix: the affected set for "accounts that can
                    # take over the domain" is the FULL broad-group population —
                    # the already-Tier-0 members can take over because they ARE
                    # admins, the lower-tier members because they reach Tier 0
                    # via the path. We DO NOT strip the Tier-0 members here (the
                    # old behaviour undercounted by exactly that delta); instead
                    # we expose a Tier 0/1/2 breakdown of the full set so the
                    # report/web can surface the delta. Stored is the full set.
                    broad_group_resolution_cache[scope_label] = (
                        list(affected_users),
                        affected_source,
                    )
        elif scope_label:
            affected_users = [_membership_label_to_name(scope_label)]
            affected_count = 1
            affected_source = "principal"

        should_apply_resolution = should_override
        resolution_reason = "fill_missing_metadata"
        if is_broad_group_scope and affected_count > 0:
            resolved_users_normalized = sorted(
                {user.lower() for user in affected_users},
                key=str.lower,
            )
            should_apply_resolution = (
                resolved_users_normalized != existing_users_normalized
                or affected_count != existing_user_count
            )
            resolution_reason = "refresh_broad_group_metadata"
            print_info_debug(
                "[attack_paths] broad-group affected user evaluation: "
                f"domain={mark_sensitive(domain, 'domain')} "
                f"source={mark_sensitive(source_name or 'N/A', 'group')} "
                f"scope={mark_sensitive(scope_name, 'group')} "
                f"classification={broad_group_scope or 'N/A'} "
                f"existing_count={existing_user_count} "
                f"resolved_count={affected_count} "
                f"existing_source={meta.get('affected_users_source') or 'N/A'} "
                f"resolved_source={affected_source or 'N/A'} "
                f"replace={should_apply_resolution}"
            )

        if affected_count > 0 and should_apply_resolution:
            affected_principal_count = affected_count + max(0, existing_computer_count)
            meta["affected_user_count"] = affected_count
            meta["affected_users"] = affected_users
            meta["affected_principal_count"] = affected_principal_count
            if affected_source:
                meta["affected_users_source"] = affected_source
            print_info_debug(
                "[attack_paths] affected users metadata updated: "
                f"domain={mark_sensitive(domain, 'domain')} "
                f"source={mark_sensitive(source_name or 'N/A', 'group')} "
                f"scope={mark_sensitive(scope_name, 'group')} "
                f"classification={broad_group_scope or 'N/A'} "
                f"reason={resolution_reason} "
                f"count={affected_count} "
                f"principal_count={affected_principal_count} "
                f"resolver={affected_source or 'N/A'}"
            )
            if affected_source == "group_resolver":
                print_info_debug(
                    "[attack_paths] affected users resolved through centralized group membership resolver: "
                    f"domain={mark_sensitive(domain, 'domain')} "
                    f"source={source_name or 'N/A'} "
                    f"scope={scope_name} "
                    f"count={affected_count}"
                )
            elif is_broad_group_scope and fallback_domain_users_source:
                print_info_debug(
                    "[attack_paths] affected users derived from broad group scope: "
                    f"domain={mark_sensitive(domain, 'domain')} "
                    f"source={source_name or 'N/A'} "
                    f"scope={scope_name} "
                    f"count={affected_count} "
                    f"fallback={fallback_domain_users_source}"
                )
        elif is_broad_group_scope:
            print_info_debug(
                "[attack_paths] broad-group affected users metadata preserved: "
                f"domain={mark_sensitive(domain, 'domain')} "
                f"source={mark_sensitive(source_name or 'N/A', 'group')} "
                f"scope={mark_sensitive(scope_name, 'group')} "
                f"classification={broad_group_scope or 'N/A'} "
                f"existing_count={existing_user_count} "
                f"resolver={affected_source or 'N/A'}"
            )

        # Explicit broad-group BOOLEAN CONTRACT (Defect A fix). The downstream
        # exposure-KPI aggregator must NOT infer "all enabled domain users" from
        # the fragile ``affected_users_source`` string allowlist (which drifted
        # out of sync with the resolver's actual source tokens). It reads THIS
        # boolean, stamped directly from the ``is_broad_group_scope`` the
        # materializer already computed. Stamped for every broad-group path —
        # independent of whether the user list itself was refreshed this pass —
        # so idempotent re-runs and the metadata-preserved branch both carry it.
        if is_broad_group_scope:
            meta["affected_users_all_enabled"] = True
            # Tier 0/1/2 classification of the FULL blast radius (the drill-down
            # the report/web consume to surface the Tier-2 -> Tier-0 delta).
            # Computed once per scope label and reused across every path sharing
            # it. Stamps BOTH the coarse breakdown (summary counts) and the
            # per-account fine-tier map (so every drill-down row can be badged by
            # its own Privilege Tier). Both come from ONE classification pass, so
            # the per-account tiers always fold back onto the breakdown.
            breakdown_users = (
                meta.get("affected_users")
                if isinstance(meta.get("affected_users"), list)
                else affected_users
            )
            if scope_label in broad_group_tier_classification_cache:
                tier_breakdown, tier_map = broad_group_tier_classification_cache[
                    scope_label
                ]
            else:
                tier_breakdown, tier_map = _tier_classification_for_affected(
                    [str(u) for u in (breakdown_users or []) if isinstance(u, str)]
                )
                broad_group_tier_classification_cache[scope_label] = (
                    tier_breakdown,
                    tier_map,
                )
            meta["affected_users_tier_breakdown"] = dict(tier_breakdown)
            meta["affected_users_tier_map"] = dict(tier_map)

        return current

    # Group-by-scope + broadcast. The per-path body above is a PURE function of
    # (source_label, first-relation key, incoming-meta signature): every field
    # it reads comes from ``record["nodes"][0]``, ``record["relations"][0]`` (via
    # ``_derive_execution_scope_metadata``) and the incoming ``meta`` fields the
    # signature captures. On a domain-wide graph, all N paths typically share ONE
    # scope with ONE identical incoming-meta signature, so the original loop
    # recomputed the identical annotation N times. Instead we compute it ONCE per
    # distinct key on a representative record and broadcast the resulting meta
    # delta to every path in the group. This drops L15k domain/all from ~27s to
    # ~10s and roughly halves peak RSS, byte-identically.
    groups: dict[tuple[str, str, str], list[int]] = {}
    key_order: list[tuple[str, str, str]] = []
    for idx, record in enumerate(annotated):
        key = _affected_metadata_group_key(record)
        bucket = groups.get(key)
        if bucket is None:
            groups[key] = bucket = []
            key_order.append(key)
        bucket.append(idx)

    enriched: list[dict[str, Any]] = [None] * len(annotated)  # type: ignore[list-item]
    for key in key_order:
        indices = groups[key]
        rep_idx = indices[0]
        rep_record = annotated[rep_idx]
        # Snapshot the representative's INCOMING meta values BEFORE annotating.
        # ``_annotate_one`` mutates ``record["meta"]`` in place (it aliases the
        # shallow-copied ``current["meta"]``), so ``rep_record["meta"]`` is the
        # SAME dict as the output — a post-hoc comparison against it would miss
        # every overwritten key. This frozen copy is what the delta is measured
        # against.
        rep_meta_in = rep_record.get("meta")
        rep_meta_before = dict(rep_meta_in) if isinstance(rep_meta_in, dict) else {}
        rep_current = _annotate_one(rep_record)
        enriched[rep_idx] = rep_current
        if len(indices) == 1:
            continue
        rep_meta_out = rep_current.get("meta")
        if not isinstance(rep_meta_out, dict):
            # Defensive: nothing to broadcast — annotate each member directly.
            for member_idx in indices[1:]:
                enriched[member_idx] = _annotate_one(annotated[member_idx])
            continue
        # The delta is exactly the keys the representative's body added or
        # modified relative to its incoming meta. The signature guarantees each
        # member's incoming meta matches the representative on those fields, so
        # applying the same delta is byte-identical to running the body per
        # member. We SHARE the large ``affected_users``/``affected_computers``
        # list references (read-only / wholesale-replaced downstream — same
        # precedent as commit 0c7038e19), and re-copy the small tier dicts so no
        # two records alias one dict.
        _MISSING = object()
        delta_keys = [
            mk
            for mk in rep_meta_out
            if rep_meta_out[mk] is not rep_meta_before.get(mk, _MISSING)
        ]
        for member_idx in indices[1:]:
            member_record = annotated[member_idx]
            member_current = dict(member_record)
            member_meta_in = member_current.get("meta")
            member_meta = (
                dict(member_meta_in) if isinstance(member_meta_in, dict) else {}
            )
            for mk in delta_keys:
                mv = rep_meta_out[mk]
                if mk in ("affected_users_tier_breakdown", "affected_users_tier_map"):
                    member_meta[mk] = dict(mv) if isinstance(mv, dict) else mv
                else:
                    member_meta[mk] = mv
            member_current["meta"] = member_meta
            enriched[member_idx] = member_current

    return [record for record in enriched if record is not None]


def _classify_broad_group_scope(
    domain: str,
    scope_label: str,
    *,
    label_sid_map: dict[str, str],
) -> str | None:
    """Return the canonical broad-group classification for a scope label."""
    canonical_scope = _canonical_membership_label(domain, scope_label)
    if not canonical_scope:
        return None

    sid = normalize_sid(label_sid_map.get(canonical_scope, ""))
    rid = sid_rid(sid or "")
    if sid == _EVERYONE_SID:
        return "EVERYONE"
    if sid == _AUTHENTICATED_USERS_SID:
        return "AUTHENTICATED_USERS"
    if sid == _BUILTIN_USERS_SID:
        return "USERS"
    if rid == _DOMAIN_USERS_RID and sid and sid.startswith("S-1-5-21-"):
        return "DOMAIN_USERS"

    scope_name = _membership_label_to_name(canonical_scope).upper()
    if scope_name == "EVERYONE":
        return "EVERYONE"
    if scope_name == "AUTHENTICATED USERS":
        return "AUTHENTICATED_USERS"
    if scope_name == "USERS":
        return "USERS"
    if scope_name == "DOMAIN USERS":
        return "DOMAIN_USERS"
    return None


def _derive_execution_scope_metadata(
    record: dict[str, Any],
    source_label: str,
) -> dict[str, str]:
    """Return execution-scope metadata for synthetic entry principals."""
    normalized_source = _membership_label_to_name(source_label).strip().upper()
    if not normalized_source:
        return {}

    relations = record.get("relations")
    first_relation = (
        str(relations[0] or "").strip()
        if isinstance(relations, list) and relations
        else ""
    )
    relation_key = _normalize_relation_key(first_relation)

    if normalized_source == "ANONYMOUS LOGON":
        execution_scope = "Any unauthenticated internal client"
        if relation_key == "ldapanonymousbind":
            execution_scope = "Any unauthenticated internal client with LDAP access"
        elif relation_key == "nullsession":
            execution_scope = "Any unauthenticated SMB client"
        return {
            "execution_scope": execution_scope,
            "execution_scope_source": "anonymous_logon",
        }

    if normalized_source in {"NULL SESSION", "NULLSESSION"}:
        return {
            "execution_scope": "Any unauthenticated SMB client",
            "execution_scope_source": "null_session",
        }

    if normalized_source in {"GUEST SESSION", "GUEST"}:
        return {
            "execution_scope": "Any guest-authenticated client",
            "execution_scope_source": "guest_session",
        }

    return {}


def _filter_shortest_paths_for_principals(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Keep only the shortest path per (terminal from, relation, terminal to)."""
    return attack_paths_core.filter_shortest_paths_for_principals(records)


def _graph_has_persisted_memberships(graph: dict[str, Any]) -> bool:
    """Return True when the graph already contains persisted membership edges.

    We use this to decide whether runtime recursive membership injection is
    necessary for attack-path stitching.
    """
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


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_relation(value: str) -> str:
    return (value or "").strip()


def _normalize_relation_key(value: str) -> str:
    """Normalize relation names for classification (case-insensitive, punctuation-free)."""
    return re.sub(r"[^a-z0-9]+", "", (value or "").strip().lower())


def _classify_edge_relation(relation: str) -> tuple[str, str | None]:
    """Return (category, vuln_key) for a relation.

    Thin alias over the catalog SSOT :func:`classify_edge_relation`, kept because
    several call sites in this module already read this private name.
    """
    return classify_edge_relation(relation)


def _writable_attribute_report_path(
    domain_dir: str,
) -> str | None:
    """Return the canonical writable-attribute cache path for one domain."""
    if not domain_dir:
        return None
    acl_dir = os.path.join(domain_dir, "acl")
    if not os.path.isdir(acl_dir):
        try:
            os.makedirs(acl_dir, exist_ok=True)
        except OSError:
            return None
    return os.path.join(acl_dir, "writable_attributes_domain.json")


def _rodc_prp_report_path(
    domain_dir: str,
) -> str | None:
    """Return the canonical RODC PRP control cache path for one domain."""
    if not domain_dir:
        return None
    acl_dir = os.path.join(domain_dir, "acl")
    if not os.path.isdir(acl_dir):
        try:
            os.makedirs(acl_dir, exist_ok=True)
        except OSError:
            return None
    return os.path.join(acl_dir, "rodc_prp_writers_domain.json")


def _load_writable_attribute_report(
    domain_dir: str,
) -> dict[str, Any] | None:
    """Load cached writable-attribute findings when present."""
    report_path = _writable_attribute_report_path(domain_dir)
    if not report_path or not os.path.exists(report_path):
        return None
    try:
        report = read_json_file(report_path)
        return report if isinstance(report, dict) else None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _persist_writable_attribute_report(
    domain_dir: str,
    report: dict[str, Any],
) -> None:
    """Persist writable-attribute findings for one domain."""
    report_path = _writable_attribute_report_path(domain_dir)
    if not report_path:
        return
    try:
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        write_json_file(report_path, report)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _load_rodc_prp_report(
    domain_dir: str,
) -> dict[str, Any] | None:
    """Load cached RODC PRP findings when present."""
    report_path = _rodc_prp_report_path(domain_dir)
    if not report_path or not os.path.exists(report_path):
        return None
    try:
        report = read_json_file(report_path)
        return report if isinstance(report, dict) else None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _persist_rodc_prp_report(
    domain_dir: str,
    report: dict[str, Any],
) -> None:
    """Persist RODC PRP findings for one domain."""
    report_path = _rodc_prp_report_path(domain_dir)
    if not report_path:
        return
    try:
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        write_json_file(report_path, report)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _resolve_writable_attribute_report_from_graph(
    shell: object,
    domain: str,
) -> dict[str, Any]:
    """Read WriteLogonScript edges from the attack graph; no LDAP pass."""
    from datetime import datetime, timezone

    graph = load_attack_graph(shell, domain)
    nodes: dict[str, Any] = (
        graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    )
    edges: list[Any] = (
        graph.get("edges") if isinstance(graph.get("edges"), list) else []
    )
    findings: list[dict[str, Any]] = []
    for edge in edges:
        if str(edge.get("relation") or "") != "WriteLogonScript":
            continue
        from_id = edge.get("from")
        to_id = edge.get("to")
        from_node = nodes.get(from_id) if from_id else {}
        to_node = nodes.get(to_id) if to_id else {}
        from_props = (
            (from_node.get("properties") or {}) if isinstance(from_node, dict) else {}
        )
        to_props = (
            (to_node.get("properties") or {}) if isinstance(to_node, dict) else {}
        )
        findings.append(
            {
                "relation": "WriteLogonScript",
                "attribute": "scriptPath",
                "target_dn": to_props.get("distinguishedname", ""),
                "target_username": to_props.get("samaccountname", ""),
                "target_object_id": to_props.get("objectid", ""),
                "target_user_account_control": to_props.get("useraccountcontrol", 0),
                "principal_sid": from_props.get("objectid", ""),
                "ace_object_type": None,
                "applies_to_all_properties": False,
                "is_inherited": bool(edge.get("is_inherited", False)),
            }
        )
    return {
        "schema_version": "writable-attributes-domain-1.0",
        "detector": "native_graph_passthrough",
        "domain": domain,
        "attribute_guids": {},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
    }


def _resolve_writable_attribute_report(
    shell: object,
    domain: str,
) -> dict[str, Any] | None:
    """Load or build domain-scope writable-attribute findings for one domain."""
    from adscan_internal.services import CredentialStoreService
    from adscan_internal.services.domain_writable_attribute_detection_service import (
        DomainWritableAttributeDetectionService,
    )

    domain_key = str(domain or "").strip()
    if not domain_key:
        return None

    print_info_debug(
        "[writable-attrs] native graph mode — reading WriteLogonScript edges from attack_graph.json"
    )
    return _resolve_writable_attribute_report_from_graph(shell, domain_key)

    domain_data = getattr(shell, "domains_data", {}).get(domain_key, {})
    domain_dir = domain_data.get("dir") if isinstance(domain_data, dict) else None
    if not isinstance(domain_dir, str) or not domain_dir:
        return None

    creds = CredentialStoreService.resolve_auth_credentials(
        getattr(shell, "domains_data", {}),
        target_domain=domain_key,
        primary_domain=getattr(shell, "domain", None),
    )
    if not creds:
        print_info_debug(
            "[writable-attrs] No credentials available for writable-attribute discovery; skipping."
        )
        return None
    username, password, auth_domain = creds

    cached_report = _load_writable_attribute_report(domain_dir)
    if isinstance(cached_report, dict):
        return cached_report

    kerberos_ready = bool(
        getattr(shell, "domains_data", {}).get(domain_key, {}).get("kerberos_tickets")
    )
    if kerberos_ready:
        kerberos_ready = prepare_kerberos_ldap_environment(
            operation_name="Domain writable-attribute detection",
            target_domain=domain_key,
            workspace_dir=str(
                getattr(shell, "current_workspace_dir", "")
                or getattr(shell, "_get_workspace_cwd", lambda: "")()
                or ""
            ),
            username=str(username),
            user_domain=str(auth_domain or domain_key),
            credential=str(password),
            dc_ip=str(domain_data.get("pdc") or "")
            if isinstance(domain_data, dict)
            else None,
            domains_data=getattr(shell, "domains_data", {}),
            sync_clock=getattr(shell, "do_sync_clock_with_pdc", None),
        )
    ldap_targets = resolve_ldap_target_endpoints(
        target_domain=domain_key,
        domain_data=domain_data,
        kerberos_ready=kerberos_ready,
    )
    dc_target = ldap_targets.dc_address
    kerberos_target_hostname = ldap_targets.kerberos_target_hostname
    if not dc_target:
        print_info_debug(
            "[writable-attrs] Missing DC target for writable-attribute discovery; skipping."
        )
        return None

    print_info_debug(
        f"[writable-attrs] attempting domain-wide writable-attribute discovery for "
        f"{mark_sensitive(domain_key, 'domain')} via {mark_sensitive(str(dc_target), 'host')}"
    )
    report = (
        DomainWritableAttributeDetectionService().build_user_attribute_write_report(
            dc_address=str(dc_target),
            kerberos_target_hostname=kerberos_target_hostname,
            target_domain=domain_key,
            username=str(username),
            password=str(password),
            use_kerberos=kerberos_ready,
            use_ldaps=True,
        )
    )
    if not isinstance(report, dict):
        return None

    _persist_writable_attribute_report(domain_dir, report=report)
    return report


def _resolve_rodc_prp_report_from_graph(
    shell: object,
    domain: str,
) -> dict[str, Any]:
    """Read ManageRODCPrp edges from the attack graph; no LDAP pass."""
    from datetime import datetime, timezone

    graph = load_attack_graph(shell, domain)
    nodes: dict[str, Any] = (
        graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    )
    edges: list[Any] = (
        graph.get("edges") if isinstance(graph.get("edges"), list) else []
    )
    findings: list[dict[str, Any]] = []
    for edge in edges:
        if str(edge.get("relation") or "") != "ManageRODCPrp":
            continue
        from_id = edge.get("from")
        to_id = edge.get("to")
        from_node = nodes.get(from_id) if from_id else {}
        to_node = nodes.get(to_id) if to_id else {}
        from_props = (
            (from_node.get("properties") or {}) if isinstance(from_node, dict) else {}
        )
        to_props = (
            (to_node.get("properties") or {}) if isinstance(to_node, dict) else {}
        )
        findings.append(
            {
                "relation": "ManageRODCPrp",
                "target_dn": to_props.get("distinguishedname", ""),
                "target_machine": to_props.get("samaccountname", ""),
                "target_object_id": to_props.get("objectid", ""),
                "principal_sid": from_props.get("objectid", ""),
                "required_attributes": [
                    "msDS-RevealOnDemandGroup",
                    "msDS-NeverRevealGroup",
                ],
            }
        )
    return {
        "schema_version": "rodc-prp-writers-domain-1.0",
        "detector": "native_graph_passthrough",
        "domain": domain,
        "attribute_guids": {},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "used_ldaps": False,
    }


def _resolve_rodc_prp_report(
    shell: object,
    domain: str,
    *,
    force_refresh: bool = False,
) -> dict[str, Any] | None:
    """Load or build domain-scope delegated RODC PRP-write findings."""
    from adscan_internal.services import CredentialStoreService
    from adscan_internal.services.domain_rodc_prp_detection_service import (
        DomainRodcPrpDetectionService,
    )

    domain_key = str(domain or "").strip()
    if not domain_key:
        return None

    print_info_debug(
        "[rodc-prp] native graph mode — reading ManageRODCPrp edges from attack_graph.json"
    )
    return _resolve_rodc_prp_report_from_graph(shell, domain_key)

    domain_data = getattr(shell, "domains_data", {}).get(domain_key, {})
    domain_dir = domain_data.get("dir") if isinstance(domain_data, dict) else None
    if not isinstance(domain_dir, str) or not domain_dir:
        return None

    creds = CredentialStoreService.resolve_auth_credentials(
        getattr(shell, "domains_data", {}),
        target_domain=domain_key,
        primary_domain=getattr(shell, "domain", None),
    )
    if not creds:
        print_info_debug(
            "[rodc-prp] No credentials available for delegated RODC PRP discovery; skipping."
        )
        return None
    username, password, auth_domain = creds

    cached_report = None if force_refresh else _load_rodc_prp_report(domain_dir)
    if isinstance(cached_report, dict):
        return cached_report

    kerberos_ready = bool(
        getattr(shell, "domains_data", {}).get(domain_key, {}).get("kerberos_tickets")
    )
    if kerberos_ready:
        kerberos_ready = prepare_kerberos_ldap_environment(
            operation_name="RODC PRP detection",
            target_domain=domain_key,
            workspace_dir=str(
                getattr(shell, "current_workspace_dir", "")
                or getattr(shell, "_get_workspace_cwd", lambda: "")()
                or ""
            ),
            username=str(username),
            user_domain=str(auth_domain or domain_key),
            credential=str(password),
            dc_ip=str(domain_data.get("pdc") or "")
            if isinstance(domain_data, dict)
            else None,
            domains_data=getattr(shell, "domains_data", {}),
            sync_clock=getattr(shell, "do_sync_clock_with_pdc", None),
        )
    ldap_targets = resolve_ldap_target_endpoints(
        target_domain=domain_key,
        domain_data=domain_data,
        kerberos_ready=kerberos_ready,
    )
    dc_target = ldap_targets.dc_address
    kerberos_target_hostname = ldap_targets.kerberos_target_hostname
    if not dc_target:
        print_info_debug(
            "[rodc-prp] Missing DC target for delegated RODC PRP discovery; skipping."
        )
        return None

    print_info_debug(
        f"[rodc-prp] attempting delegated RODC PRP discovery for "
        f"{mark_sensitive(domain_key, 'domain')} via {mark_sensitive(str(dc_target), 'host')}"
    )
    password_fallback_secret = (
        "" if CredentialStoreService._looks_like_ntlm_hash(password) else str(password)
    )
    report = DomainRodcPrpDetectionService().build_rodc_prp_write_report(
        dc_address=str(dc_target),
        kerberos_target_hostname=kerberos_target_hostname,
        target_domain=domain_key,
        username=str(username),
        password=password_fallback_secret,
        use_kerberos=kerberos_ready,
        use_ldaps=True,
    )
    if not isinstance(report, dict):
        return None

    _persist_rodc_prp_report(domain_dir, report=report)
    return report


def _resolve_current_token_principal_labels(
    shell: object,
    *,
    domain: str,
    username: str,
) -> set[str]:
    """Resolve canonical labels represented by the current authenticated token."""
    domain_key = str(domain or "").strip()
    username_clean = normalize_samaccountname(username)
    if not domain_key or not username_clean:
        return set()
    labels = {
        _canonical_membership_label(domain_key, username_clean),
        _canonical_membership_label(domain_key, "Authenticated Users"),
        _canonical_membership_label(domain_key, "Everyone"),
    }
    try:
        recursive_groups = _attack_path_get_recursive_groups(
            shell,
            domain=domain_key,
            samaccountname=username_clean,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        recursive_groups = []
    for group_name in recursive_groups:
        label = _canonical_membership_label(domain_key, group_name)
        if label:
            labels.add(label)
    return {label for label in labels if label}


def get_netlogon_write_support_paths(
    shell: object,
    domain: str,
    *,
    graph: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Validate NETLOGON prerequisites for existing ``WriteLogonScript`` edges."""
    from adscan_internal.services import CredentialStoreService
    from adscan_internal.services.smb_path_access_service import SMBPathAccessService

    domain_key = str(domain or "").strip()
    if not domain_key:
        return []
    graph_data = (
        graph if isinstance(graph, dict) else load_attack_graph(shell, domain_key)
    )

    report = _resolve_writable_attribute_report(shell, domain_key)
    if not isinstance(report, dict):
        return []
    findings = report.get("findings")
    if not isinstance(findings, list) or not findings:
        return []

    creds = CredentialStoreService.resolve_auth_credentials(
        getattr(shell, "domains_data", {}),
        target_domain=domain_key,
        primary_domain=getattr(shell, "domain", None),
    )
    if not creds:
        print_info_debug(
            "[smb-path] No credentials available for NETLOGON write validation; skipping."
        )
        return []
    username, password, auth_domain = creds

    domain_data = getattr(shell, "domains_data", {}).get(domain_key, {})
    dc_fqdn = domain_data.get("pdc_hostname_fqdn") or domain_data.get("pdc_fqdn")
    if not dc_fqdn:
        pdc_hostname = str(domain_data.get("pdc_hostname") or "").strip()
        if pdc_hostname:
            dc_fqdn = (
                pdc_hostname if "." in pdc_hostname else f"{pdc_hostname}.{domain_key}"
            )
    dc_target = str(dc_fqdn or domain_data.get("pdc") or "").strip()
    if not dc_target:
        print_info_debug(
            "[smb-path] Missing DC target for NETLOGON write validation; skipping."
        )
        return []

    kerberos_ready = bool(
        getattr(shell, "domains_data", {}).get(domain_key, {}).get("kerberos_tickets")
    )
    if kerberos_ready:
        kerberos_ready = prepare_kerberos_ldap_environment(
            operation_name="NETLOGON write validation",
            target_domain=domain_key,
            workspace_dir=str(
                getattr(shell, "current_workspace_dir", "")
                or getattr(shell, "_get_workspace_cwd", lambda: "")()
                or ""
            ),
            username=str(username),
            user_domain=str(auth_domain or domain_key),
            credential=str(password),
            dc_ip=str(domain_data.get("pdc") or "")
            if isinstance(domain_data, dict)
            else None,
            domains_data=getattr(shell, "domains_data", {}),
            sync_clock=getattr(shell, "do_sync_clock_with_pdc", None),
        )

    probe_service = SMBPathAccessService()
    staging_candidates = _build_writelogonscript_staging_candidates(domain_key)
    candidate_snapshots: list[tuple[dict[str, str], Any]] = []
    for candidate in staging_candidates:
        security_snapshot = probe_service.collect_security_snapshot(
            target_host=dc_target,
            share_name=candidate["share"],
            directory_path=candidate["path"],
            username=str(username),
            password=str(password),
            auth_domain=str(auth_domain or domain_key),
            use_kerberos=kerberos_ready,
            kdc_host=dc_target if kerberos_ready else None,
        )
        candidate_snapshots.append((candidate, security_snapshot))
        if (
            not security_snapshot.share_descriptor_readable
            or not security_snapshot.path_descriptor_readable
        ):
            print_info_debug(
                f"[smb-path] {candidate['name']} ACL snapshot incomplete for "
                f"{mark_sensitive(domain_key, 'domain')}: "
                f"share_sd={security_snapshot.share_descriptor_readable} "
                f"path_sd={security_snapshot.path_descriptor_readable} "
                f"status={security_snapshot.status_code or '-'} "
                f"error={security_snapshot.error_message or '-'}"
            )

    seen_source_labels: set[str] = set()
    seen_source_ids: set[str] = set()
    principals_evaluated = 0
    validated_edges = 0
    unavailable_edges = 0
    unknown_edges = 0
    graph_changed = False
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        principal_sid = str(finding.get("principal_sid") or "").strip()
        if not principal_sid:
            continue
        should_skip, _, principal_node = _evaluate_lowpriv_source_principal(
            shell,
            domain=domain_key,
            object_id=principal_sid,
            preferred_kind="group",
            graph=graph,
            skip_on_unresolved=True,
        )
        if should_skip or not isinstance(principal_node, dict):
            continue
        source_label = str(principal_node.get("name") or "").strip()
        if not source_label:
            continue
        if source_label.upper() in seen_source_labels:
            continue
        source_object_id = normalize_sid(
            _extract_node_object_id(principal_node) or principal_sid
        )
        if not source_object_id:
            continue
        if source_object_id in seen_source_ids:
            continue
        seen_source_ids.add(source_object_id)
        principals_evaluated += 1
        candidate_notes: list[dict[str, Any]] = []
        selected_candidate: dict[str, Any] | None = None
        all_candidates_denied = True
        for candidate, security_snapshot in candidate_snapshots:
            base_notes = {
                "name": candidate["name"],
                "host": dc_target,
                "share": candidate["share"],
                "path": candidate["path"],
                "source": "smb_acl_snapshot",
                "detector": "impacket_smb_acl",
                "validated_via_username": str(username),
                "auth_mode": security_snapshot.auth_mode,
                "share_descriptor_readable": security_snapshot.share_descriptor_readable,
                "path_descriptor_readable": security_snapshot.path_descriptor_readable,
                "share_backing_path": security_snapshot.share_backing_path,
                # The "share" descriptor is the share root folder's NTFS DACL;
                # the share's own permissions were not read.
                "verification": security_snapshot.verification,
            }
            if (
                not security_snapshot.share_descriptor_readable
                or not security_snapshot.path_descriptor_readable
            ):
                candidate_notes.append(
                    {
                        **base_notes,
                        "validation": "unknown",
                        "reason": f"{candidate['name']} share/path security descriptor could not be fully read",
                    }
                )
                all_candidates_denied = False
                continue

            acl_result = probe_service.evaluate_snapshot_write_access(
                snapshot=security_snapshot,
                principal_sid=source_object_id,
            )
            effective_can_write = bool(
                acl_result.share_allows_write and acl_result.path_allows_write
            )
            candidate_result = {
                **base_notes,
                "validation": "validated" if effective_can_write else "denied",
                "share_allows_write": acl_result.share_allows_write,
                "path_allows_write": acl_result.path_allows_write,
                "matched_share_sids": list(acl_result.matched_share_sids),
                "matched_path_sids": list(acl_result.matched_path_sids),
            }
            candidate_notes.append(candidate_result)
            if effective_can_write and selected_candidate is None:
                selected_candidate = candidate_result
            if effective_can_write:
                all_candidates_denied = False
            elif candidate_result["validation"] != "denied":
                all_candidates_denied = False

        validation_state = "unknown"
        reason = "No staging share candidate could be validated."
        top_level_notes: dict[str, Any] = {
            "source": "smb_acl_snapshot",
            "detector": "impacket_smb_acl",
            "host": dc_target,
            "validated_via_username": str(username),
            "staging_candidates": candidate_notes,
        }
        primary_candidate = selected_candidate or (
            candidate_notes[0] if candidate_notes else None
        )
        if isinstance(primary_candidate, dict):
            top_level_notes.update(
                {
                    "share": primary_candidate.get("share"),
                    "path": primary_candidate.get("path"),
                    "auth_mode": primary_candidate.get("auth_mode"),
                    "share_descriptor_readable": primary_candidate.get(
                        "share_descriptor_readable"
                    ),
                    "path_descriptor_readable": primary_candidate.get(
                        "path_descriptor_readable"
                    ),
                    "share_backing_path": primary_candidate.get("share_backing_path"),
                    "verification": primary_candidate.get("verification"),
                    "share_allows_write": primary_candidate.get("share_allows_write"),
                    "path_allows_write": primary_candidate.get("path_allows_write"),
                    "matched_share_sids": primary_candidate.get(
                        "matched_share_sids", []
                    ),
                    "matched_path_sids": primary_candidate.get("matched_path_sids", []),
                }
            )
        if selected_candidate is not None:
            validation_state = "validated"
            reason = (
                f"{selected_candidate['name']} root folder and path NTFS permissions "
                "allow write for the source principal (share permissions not read)"
            )
            top_level_notes.update(
                {
                    "selected_staging_candidate": selected_candidate.get("name"),
                }
            )
            seen_source_labels.add(source_label.upper())
        elif all_candidates_denied and candidate_notes:
            validation_state = "denied"
            reason = "No supported staging share/path candidate provides write access for the source principal"
        else:
            validation_state = "unknown"
            reason = "Supported staging share/path candidates could not be fully validated for the source principal"

        updated = _annotate_writelogonscript_prerequisite_status(
            graph_data,
            source_object_id=source_object_id,
            validation_state=validation_state,
            notes={
                **top_level_notes,
                "reason": reason,
            },
        )
        if validation_state == "validated":
            validated_edges += updated
        elif validation_state == "denied":
            unavailable_edges += updated
        else:
            unknown_edges += updated
        graph_changed = graph_changed or bool(updated)

    print_info_debug(
        f"[attack_graph] NETLOGON prerequisite validation for {mark_sensitive(domain_key, 'domain')}: "
        f"principals_evaluated={principals_evaluated} "
        f"validated_edges={validated_edges} "
        f"unavailable_edges={unavailable_edges} "
        f"unknown_edges={unknown_edges}"
    )
    if graph_changed and graph is None:
        save_attack_graph(shell, domain_key, graph_data)
    return []


def _build_writelogonscript_staging_candidates(domain: str) -> list[dict[str, str]]:
    """Return supported SMB staging locations for logon-script abuse."""
    domain_key = str(domain or "").strip().strip("\\/")
    return [
        {"name": "NETLOGON", "share": "NETLOGON", "path": ""},
        {
            "name": "SYSVOL scripts",
            "share": "SYSVOL",
            "path": f"{domain_key}\\scripts" if domain_key else "scripts",
        },
    ]


def _annotate_writelogonscript_prerequisite_status(
    graph: dict[str, Any],
    *,
    source_object_id: str,
    validation_state: str,
    notes: dict[str, Any],
) -> int:
    """Update matching ``WriteLogonScript`` edges with NETLOGON prerequisite state."""
    source_key = normalize_sid(str(source_object_id or "").strip())
    state = str(validation_state or "").strip().lower()
    desired_status = {
        "validated": "discovered",
        "unknown": "discovered",
        "denied": "unavailable",
    }.get(state)
    if not source_key or not desired_status:
        return 0

    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not edges:
        return 0

    changed = 0
    now = _utc_now_iso()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "writelogonscript":
            continue
        if normalize_sid(str(edge.get("from") or "").strip()) != source_key:
            continue

        existing_notes = edge.get("notes")
        if not isinstance(existing_notes, dict):
            existing_notes = {}
        merged_notes = dict(existing_notes)
        merged_notes.update(notes)
        merged_notes["netlogon_validation"] = state
        merged_notes["netlogon_validation_checked_at"] = now
        edge["notes"] = merged_notes

        current_status = str(edge.get("status") or "discovered").strip().lower()
        if current_status not in {"success", "attempted", "failed", "error"}:
            edge["status"] = desired_status
        edge["last_seen"] = now
        changed += 1

    return changed


def _build_synthetic_principal_node_from_sid(
    *,
    domain: str,
    sid: str,
    label: str | None,
    kind: str | None = None,
) -> dict[str, Any]:
    """Build a synthetic principal node when BH-backed resolution is unavailable.

    The kind comes from evidence, never from the label's shape: ``kind`` when the
    caller holds it (it resolved a group by RID, or read an objectClass), else
    what the SID itself proves (well-known SIDs, fixed domain RIDs), else
    ``Unknown``. Guessing from the name wrote a group named without a space
    (``ServerAdmins``) into the graph as a User, and every resolver downstream
    trusts the graph node kind first.
    """
    from adscan_internal.services.principal_kind import (  # noqa: PLC0415
        graph_kind_label,
        principal_kind_from_sid,
    )

    resolved_label = str(label or sid or "").strip()
    kind = graph_kind_label(kind or principal_kind_from_sid(sid))
    return {
        "name": resolved_label,
        "kind": [kind],
        "objectId": sid,
        "properties": {
            "name": resolved_label,
            "domain": str(domain or "").strip().upper(),
            "objectid": sid,
        },
    }


def _resolve_principal_label_from_sid(
    shell: object,
    *,
    domain: str,
    sid: str,
    preferred_kind: str | None = None,
) -> str | None:
    """Resolve one SID to a canonical membership label when possible."""
    sid_clean = str(sid or "").strip()
    if not sid_clean:
        return None
    snapshot = _load_membership_snapshot(shell, domain)
    if isinstance(snapshot, dict):
        label = _resolve_group_label_for_sid(snapshot, domain, sid_clean)
        if label:
            return label
    node = _resolve_bloodhound_principal_node(
        shell,
        domain,
        sid_clean,
        object_id=sid_clean,
        entry_kind=(preferred_kind or "").strip().lower() or None,
        graph=None,
        lookup_name=sid_clean,
    )
    if not isinstance(node, dict):
        return None
    node_name = str(node.get("name") or "").strip()
    if not node_name:
        return None
    return _canonical_membership_label(domain, node_name)


def _resolve_principal_node_from_sid(
    shell: object,
    *,
    domain: str,
    sid: str,
    preferred_kind: str = "group",
) -> dict[str, Any] | None:
    """Resolve one principal node from a SID using BH-backed lookup helpers."""
    domain_key = str(domain or "").strip()
    sid_clean = str(sid or "").strip().upper()
    if not domain_key or not sid_clean:
        return None

    label = _resolve_principal_label_from_sid(
        shell,
        domain=domain_key,
        sid=sid_clean,
        preferred_kind=preferred_kind,
    )
    if not label:
        return None

    principal_name = _membership_label_to_name(label)
    return _resolve_bloodhound_principal_node(
        shell,
        domain_key,
        label,
        object_id=sid_clean,
        entry_kind=preferred_kind,
        graph=None,
        lookup_name=principal_name or sid_clean,
    )


def _looks_like_sid(value: str) -> bool:
    """Return whether one string looks like a SID value."""
    candidate = str(value or "").strip().upper()
    return bool(candidate) and candidate.startswith("S-1-")


def _is_non_emittable_builtin_sid(sid: str) -> bool:
    """Return whether one SID is a builtin/system principal we never emit."""
    sid_clean = str(sid or "").strip().upper()
    if not sid_clean:
        return False
    well_known = {
        "S-1-5-18",  # LOCAL SYSTEM
        "S-1-5-19",  # LOCAL SERVICE
        "S-1-5-20",  # NETWORK SERVICE
    }
    return sid_clean in well_known


def _is_population_wide_lowpriv_trustee_sid(
    shell: object, *, domain: str, sid: str
) -> bool:
    """Return whether one trustee SID intentionally expands to the enabled low-priv population."""
    sid_clean = str(sid or "").strip().upper()
    if not sid_clean:
        return False
    if sid_clean in {"S-1-5-11", "S-1-1-0"}:
        return True
    domain_sid = _load_domain_sid_from_domains_data(shell, domain)
    if not domain_sid:
        snapshot = _load_membership_snapshot(shell, domain)
        if isinstance(snapshot, dict):
            domain_sid = _resolve_domain_sid(shell, domain, snapshot)
    return bool(domain_sid) and sid_clean == f"{domain_sid.upper()}-513"


def _evaluate_lowpriv_source_principal(
    shell: object,
    *,
    domain: str,
    object_id: str | None = None,
    label: str | None = None,
    principal_name: str | None = None,
    preferred_kind: str = "group",
    graph: dict[str, Any] | None = None,
    skip_on_unresolved: bool = True,
) -> tuple[bool, str | None, dict[str, Any] | None]:
    """Evaluate whether one source principal should be skipped for low-priv pathing."""
    object_id_clean = str(object_id or "").strip().upper()
    if object_id_clean and _is_non_emittable_builtin_sid(object_id_clean):
        return True, "builtin_or_system_principal", None

    node: dict[str, Any] | None = None
    if object_id_clean:
        node = _resolve_principal_node_from_sid(
            shell,
            domain=domain,
            sid=object_id_clean,
            preferred_kind=preferred_kind,
        )
    else:
        label_clean = str(label or "").strip()
        if label_clean:
            node = _resolve_bloodhound_principal_node(
                shell,
                domain,
                label_clean,
                object_id=object_id_clean or None,
                entry_kind=preferred_kind,
                graph=graph,
                lookup_name=principal_name or label_clean,
            )

    if not isinstance(node, dict):
        if skip_on_unresolved:
            return True, "unresolved_principal", None
        return False, None, None

    if _node_is_effectively_high_value(node):
        return True, "privileged_principal", node

    return False, None, node


def _expand_low_priv_usernames_from_trustee_sid(
    shell: object,
    *,
    domain: str,
    principal_sid: str,
    candidate_users: set[str] | None,
) -> set[str]:
    """Expand one trustee SID into candidate user sources for Phase 2."""
    domain_key = str(domain or "").strip()
    if not domain_key:
        return set()

    sid_clean = str(principal_sid or "").strip().upper()
    if not sid_clean:
        return set()

    domain_sid = _load_domain_sid_from_domains_data(shell, domain_key)
    if not domain_sid:
        snapshot = _load_membership_snapshot(shell, domain_key)
        if isinstance(snapshot, dict):
            domain_sid = _resolve_domain_sid(shell, domain_key, snapshot)

    if sid_clean in {"S-1-5-11", "S-1-1-0"}:
        return set(candidate_users or set())
    if domain_sid and sid_clean == f"{domain_sid.upper()}-513":
        return set(resolve_group_members_by_rid(shell, domain_key, 513) or [])

    label = _resolve_principal_label_from_sid(
        shell,
        domain=domain_key,
        sid=sid_clean,
        preferred_kind="group",
    )
    if not label:
        return set()

    principal_name = _membership_label_to_name(label)
    if not principal_name:
        return set()

    direct_user_sid = resolve_user_sid(shell, domain_key, principal_name)
    if direct_user_sid and direct_user_sid.upper() == sid_clean:
        normalized = normalize_samaccountname(principal_name)
        if normalized and (candidate_users is None or normalized in candidate_users):
            return {normalized}
        return set()

    snapshot = _load_membership_snapshot(shell, domain_key)
    if not isinstance(snapshot, dict):
        return set()

    candidate_usernames = (
        candidate_users or get_domain_users_for_domain(shell, domain_key) or set()
    )
    expanded: set[str] = set()
    target_group_label = _canonical_membership_label(domain_key, label)
    for username in candidate_usernames:
        recursive_labels = _snapshot_get_recursive_group_labels(
            shell, domain_key, username
        )
        if recursive_labels and target_group_label in recursive_labels:
            normalized = normalize_samaccountname(username)
            if normalized:
                expanded.add(normalized)
    return expanded


def _index_existing_user_object_control_relations(
    graph: dict[str, Any] | None,
) -> set[tuple[str, str]]:
    """Return source/target pairs already covered by GenericAll/GenericWrite.

    The writable-attribute detector can discover ``scriptPath`` writes even when
    BloodHound already produced a broader object-control edge for the same
    source-target pair. In those cases the graph should prefer the canonical
    ACL relation and suppress the narrower ``WriteLogonScript`` attack step.
    """
    if not isinstance(graph, dict):
        return set()

    indexed_pairs: set[tuple[str, str]] = set()
    raw_edges = graph.get("edges")
    if not isinstance(raw_edges, list):
        return indexed_pairs

    raw_nodes = graph.get("nodes")
    node_index: dict[str, dict[str, Any]] = {}
    if isinstance(raw_nodes, list):
        for node in raw_nodes:
            if not isinstance(node, dict):
                continue
            object_id = str(node.get("objectId") or "").strip()
            if object_id:
                node_index[object_id] = node

    for edge in raw_edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip().lower()
        if relation not in {"genericall", "genericwrite"}:
            continue

        source_id = str(edge.get("from") or "").strip()
        target_id = str(edge.get("to") or "").strip()
        if not source_id or not target_id:
            continue

        target_node = node_index.get(target_id)
        target_kinds = (
            target_node.get("kind") if isinstance(target_node, dict) else None
        )
        if isinstance(target_kinds, list) and target_kinds:
            if not any(str(kind).strip().lower() == "user" for kind in target_kinds):
                continue

        indexed_pairs.add((source_id.upper(), target_id.upper()))

    return indexed_pairs


def _acl_object_control_coverage_path(shell: object, domain: str) -> str:
    """Return the compact ACL object-control coverage sidecar path."""
    workspace_cwd = resolve_workspace_cwd(shell)
    domains_dir = getattr(shell, "domains_dir", "domains")
    return domain_subpath(
        workspace_cwd,
        domains_dir,
        domain,
        "BH",
        "acl_object_control_coverage.json",
    )


def _load_acl_object_control_inventory_pairs(
    shell: object,
    domain: str,
) -> set[tuple[str, str]]:
    """Return source/target pairs covered by raw GenericAll/GenericWrite ACLs."""
    path = _acl_object_control_coverage_path(shell, domain)
    if not os.path.exists(path):
        return set()

    try:
        payload = read_json_file(path)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[attack_graph] failed to read ACL object-control coverage sidecar: {exc}"
        )
        return set()

    coverage = payload.get("coverage")
    if not isinstance(coverage, list):
        return set()

    def _record_identity_variants(
        record: dict[str, Any],
        *,
        prefix: str,
        default_label_field: str,
    ) -> set[str]:
        """Return comparable identity keys for one sidecar endpoint."""
        variants: set[str] = set()
        for field_name in (
            f"{prefix}_graph_id",
            f"{prefix}_id",
            f"{prefix}_object_id",
            default_label_field,
        ):
            value = str(record.get(field_name) or "").strip()
            if value:
                variants.add(value.upper())
        label_value = str(record.get(default_label_field) or "").strip()
        if label_value:
            canonical_label = _canonical_account_identifier(label_value)
            if canonical_label:
                variants.add(f"name:{canonical_label}".upper())
        return variants

    indexed_pairs: set[tuple[str, str]] = set()
    for record in coverage:
        if not isinstance(record, dict):
            continue
        relation = str(record.get("relation") or "").strip().lower()
        if relation not in {"genericall", "genericwrite"}:
            continue
        target_kind = str(record.get("target_kind") or "").strip().lower()
        if target_kind and target_kind != "user":
            continue
        source_variants = _record_identity_variants(
            record,
            prefix="source",
            default_label_field="source",
        )
        target_variants = _record_identity_variants(
            record,
            prefix="target",
            default_label_field="target",
        )
        if not source_variants or not target_variants:
            continue
        indexed_pairs.update(
            (source_variant, target_variant)
            for source_variant in source_variants
            for target_variant in target_variants
        )

    if indexed_pairs:
        print_info_debug(
            "[attack_graph] loaded ACL object-control coverage sidecar: "
            f"pairs={len(indexed_pairs)} "
            f"path={mark_sensitive(path, 'path')}"
        )
    return indexed_pairs


def get_writable_user_attribute_paths(
    shell: object,
    domain: str,
    *,
    graph: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build attack-step edges from domain-wide writable user attributes."""
    domain_key = str(domain or "").strip()
    if not domain_key:
        return []

    report = _resolve_writable_attribute_report(shell, domain_key)
    if not isinstance(report, dict):
        return []

    raw_findings = report.get("findings")
    if not isinstance(raw_findings, list):
        return []

    resolved_rows: list[dict[str, Any]] = []
    target_usernames: set[str] = set()
    discard_counters: dict[str, int] = {
        "findings_collected": len(raw_findings),
        "skipped_invalid_row": 0,
        "skipped_privileged_principal": 0,
        "skipped_builtin_or_system_principal": 0,
        "skipped_unresolved_principal": 0,
        "skipped_target_not_enabled": 0,
        "skipped_subsumed_by_acl_inventory": 0,
        "skipped_subsumed_by_graph_fallback": 0,
        "skipped_target_tier0": 0,
        "skipped_self_edge": 0,
        "edges_emitted": 0,
    }
    drop_samples: dict[str, int] = {}
    enabled_users = get_enabled_users_for_domain(shell, domain_key)
    inventory_acl_pairs = _load_acl_object_control_inventory_pairs(shell, domain_key)
    graph_fallback_acl_pairs = _index_existing_user_object_control_relations(graph)

    def _sample_drop(reason: str, message: str) -> None:
        count = drop_samples.get(reason, 0)
        if count < 3:
            print_info_debug(message)
        drop_samples[reason] = count + 1

    for finding in raw_findings:
        if not isinstance(finding, dict):
            discard_counters["skipped_invalid_row"] += 1
            continue
        relation = str(finding.get("relation") or "").strip()
        principal_sid = str(finding.get("principal_sid") or "").strip()
        target_username = str(finding.get("target_username") or "").strip()
        if not relation or not principal_sid or not target_username:
            discard_counters["skipped_invalid_row"] += 1
            continue

        should_skip, skip_reason, principal_node = _evaluate_lowpriv_source_principal(
            shell,
            domain=domain_key,
            object_id=principal_sid,
            preferred_kind="group",
            graph=graph,
            skip_on_unresolved=True,
        )
        if should_skip:
            if skip_reason == "privileged_principal":
                discard_counters["skipped_privileged_principal"] += 1
            elif skip_reason == "builtin_or_system_principal":
                discard_counters["skipped_builtin_or_system_principal"] += 1
            else:
                discard_counters["skipped_unresolved_principal"] += 1
            _sample_drop(
                skip_reason or "skipped_source",
                f"[attack_graph] writable-attrs drop: "
                f"reason={skip_reason or 'unknown'} "
                f"principal_sid={mark_sensitive(principal_sid, 'user')} "
                f"target={mark_sensitive(target_username, 'user')}",
            )
            continue

        target_norm = normalize_samaccountname(target_username)
        if not target_norm:
            discard_counters["skipped_invalid_row"] += 1
            continue
        if enabled_users is not None and target_norm not in enabled_users:
            discard_counters["skipped_target_not_enabled"] += 1
            _sample_drop(
                "target_not_enabled",
                "[attack_graph] writable-attrs drop: "
                "reason=target_not_enabled "
                f"target={mark_sensitive(target_username, 'user')}",
            )
            continue

        resolved_rows.append(
            {
                "finding": finding,
                "target_norm": target_norm,
                "source_node": principal_node,
            }
        )
        target_usernames.add(target_norm)

    if not resolved_rows:
        return []

    target_risk_flags = classify_users_tier0_high_value(
        shell,
        domain=domain_key,
        usernames=sorted(target_usernames),
    )

    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def _candidate_pair_variants(
        *,
        source_node: dict[str, Any],
        target_node: dict[str, Any],
        target_object_id: str,
    ) -> set[tuple[str, str]]:
        """Return comparable source/target identity variants for subsumption checks."""
        source_variants: set[str] = set()
        target_variants: set[str] = set()

        source_graph_id = str(_node_id(source_node) or "").strip()
        source_object_id = str(source_node.get("objectId") or "").strip()
        source_name = str(source_node.get("name") or "").strip()
        target_graph_id = str(_node_id(target_node) or "").strip()
        target_name = str(target_node.get("name") or "").strip()

        for value in (
            source_graph_id,
            source_object_id,
            source_name,
        ):
            value_clean = str(value or "").strip()
            if not value_clean:
                continue
            source_variants.add(value_clean.upper())
            canonical = _canonical_account_identifier(value_clean)
            if canonical:
                source_variants.add(f"name:{canonical}".upper())

        for value in (
            target_graph_id,
            target_object_id,
            target_name,
        ):
            value_clean = str(value or "").strip()
            if not value_clean:
                continue
            target_variants.add(value_clean.upper())
            canonical = _canonical_account_identifier(value_clean)
            if canonical:
                target_variants.add(f"name:{canonical}".upper())

        return {
            (source_variant, target_variant)
            for source_variant in source_variants
            for target_variant in target_variants
        }

    for row in resolved_rows:
        finding = row["finding"]
        relation = str(finding.get("relation") or "").strip()
        target_username = str(finding.get("target_username") or "").strip()
        target_norm = normalize_samaccountname(target_username)
        target_flags = target_risk_flags.get(target_norm)
        if target_flags and target_flags.is_tier0:
            discard_counters["skipped_target_tier0"] += 1
            continue

        target_label = f"{target_username.upper()}@{domain_key.upper()}"
        target_node: dict[str, Any] = {
            "name": target_label,
            "kind": ["User"],
            "objectId": str(finding.get("target_object_id") or "").strip() or None,
            "properties": {
                "name": target_label,
                "samaccountname": target_username,
                "domain": domain_key.upper(),
                "distinguishedname": finding.get("target_dn"),
                "highvalue": bool(target_flags.is_high_value)
                if target_flags
                else False,
                "isTierZero": bool(target_flags.is_tier0) if target_flags else False,
                "objectid": str(finding.get("target_object_id") or "").strip() or None,
            },
        }
        if target_node.get("objectId") in {"", None}:
            target_node.pop("objectId", None)
            target_node["properties"].pop("objectid", None)

        source_node = row.get("source_node")
        if not isinstance(source_node, dict):
            discard_counters["skipped_unresolved_principal"] += 1
            continue
        source_name = str(source_node.get("name") or "").strip()
        if source_name and source_name.upper() == target_label.upper():
            discard_counters["skipped_self_edge"] += 1
            continue
        source_object_id = str(source_node.get("objectId") or "").strip()
        target_object_id = str(finding.get("target_object_id") or "").strip()
        if relation.lower() == "writelogonscript":
            pair_variants = _candidate_pair_variants(
                source_node=source_node,
                target_node=target_node,
                target_object_id=target_object_id,
            )
            if pair_variants.intersection(inventory_acl_pairs):
                discard_counters["skipped_subsumed_by_acl_inventory"] += 1
                _sample_drop(
                    "subsumed_by_acl_inventory",
                    "[attack_graph] writable-attrs drop: "
                    "reason=subsumed_by_acl_inventory "
                    f"source={mark_sensitive(source_name or source_object_id, 'user')} "
                    f"target={mark_sensitive(target_label, 'user')}",
                )
                continue
            if pair_variants.intersection(graph_fallback_acl_pairs):
                discard_counters["skipped_subsumed_by_graph_fallback"] += 1
                _sample_drop(
                    "subsumed_by_graph_fallback",
                    "[attack_graph] writable-attrs drop: "
                    "reason=subsumed_by_graph_fallback "
                    f"source={mark_sensitive(source_name or source_object_id, 'user')} "
                    f"target={mark_sensitive(target_label, 'user')}",
                )
                continue

        notes = {
            "source": "ldap_attribute_acl",
            "detector": "ldap_acl",
            "attribute": str(finding.get("attribute") or "").strip() or "scriptPath",
            "target_dn": str(finding.get("target_dn") or "").strip(),
            "principal_sid": str(finding.get("principal_sid") or "").strip(),
            "applies_to_all_properties": bool(finding.get("applies_to_all_properties")),
            "is_inherited": bool(finding.get("is_inherited")),
        }
        sig = (
            source_name.upper(),
            relation.lower(),
            normalize_samaccountname(target_username),
        )
        if sig in seen:
            continue
        seen.add(sig)
        edges.append(
            {
                "nodes": [source_node, target_node],
                "rels": [relation],
                "notes_by_relation_index": {0: notes},
            }
        )
        discard_counters["edges_emitted"] += 1

    print_info_debug(
        f"[attack_graph] writable-attribute paths for {mark_sensitive(domain_key, 'domain')}: "
        f"count={len(edges)}"
    )
    print_info_debug(
        "[attack_graph] writable-attribute summary: "
        + " ".join(f"{key}={value}" for key, value in discard_counters.items())
    )
    return edges


def get_rodc_prp_control_paths(
    shell: object,
    domain: str,
    *,
    graph: dict[str, Any] | None = None,
    force_refresh: bool = False,
) -> list[dict[str, Any]]:
    """Build custom ``ManageRODCPrp`` edges from delegated RODC PRP write findings."""
    domain_key = str(domain or "").strip()
    if not domain_key:
        return []

    report = _resolve_rodc_prp_report(shell, domain_key, force_refresh=force_refresh)
    if not isinstance(report, dict):
        return []

    raw_findings = report.get("findings")
    if not isinstance(raw_findings, list):
        return []

    edges: list[dict[str, Any]] = []
    discard_counters: dict[str, int] = {
        "findings_collected": len(raw_findings),
        "skipped_invalid_row": 0,
        "skipped_privileged_principal": 0,
        "skipped_builtin_or_system_principal": 0,
        "skipped_unresolved_principal": 0,
        "skipped_self_edge": 0,
        "edges_emitted": 0,
    }
    drop_samples: dict[str, int] = {}

    def _sample_drop(reason: str, message: str) -> None:
        count = drop_samples.get(reason, 0)
        if count < 3:
            print_info_debug(message)
        drop_samples[reason] = count + 1

    for finding in raw_findings:
        if not isinstance(finding, dict):
            discard_counters["skipped_invalid_row"] += 1
            continue
        relation = str(finding.get("relation") or "").strip()
        principal_sid = str(finding.get("principal_sid") or "").strip()
        target_machine = str(finding.get("target_machine") or "").strip()
        target_object_id = str(finding.get("target_object_id") or "").strip()
        target_dn = str(finding.get("target_dn") or "").strip()
        if (
            not relation
            or not principal_sid
            or not target_machine
            or not target_object_id
        ):
            discard_counters["skipped_invalid_row"] += 1
            continue

        should_skip, skip_reason, principal_node = _evaluate_lowpriv_source_principal(
            shell,
            domain=domain_key,
            object_id=principal_sid,
            preferred_kind="group",
            graph=graph,
            skip_on_unresolved=True,
        )
        if should_skip:
            if skip_reason == "privileged_principal":
                discard_counters["skipped_privileged_principal"] += 1
            elif skip_reason == "builtin_or_system_principal":
                discard_counters["skipped_builtin_or_system_principal"] += 1
            else:
                discard_counters["skipped_unresolved_principal"] += 1
            _sample_drop(
                skip_reason or "skipped_source",
                f"[attack_graph] rodc-prp drop: "
                f"reason={skip_reason or 'unknown'} "
                f"principal_sid={mark_sensitive(principal_sid, 'user')} "
                f"target={mark_sensitive(target_machine, 'user')}",
            )
            continue

        target_machine_label = _canonical_membership_label(domain_key, target_machine)
        source_label = str(
            (principal_node or {}).get("name")
            or _resolve_principal_label_from_sid(
                shell,
                domain=domain_key,
                sid=principal_sid,
                preferred_kind="group",
            )
            or ""
        ).strip()
        if not source_label or not target_machine_label:
            discard_counters["skipped_invalid_row"] += 1
            continue
        if source_label.casefold() == target_machine_label.casefold():
            discard_counters["skipped_self_edge"] += 1
            continue

        target_node = {
            "name": target_machine_label,
            "kind": ["Computer"],
            "objectId": target_object_id,
            "properties": {
                "name": target_machine_label,
                "objectid": target_object_id,
                "distinguishedname": target_dn,
                "domain": domain_key.upper(),
                "samaccountname": target_machine,
                "msDS-isRODC": True,
            },
        }
        notes = {
            "source": "ldap_rodc_prp_acl",
            "detector": "ldap_rodc_prp_acl",
            "target_dn": target_dn,
            "required_attributes": list(finding.get("required_attributes") or []),
            "principal_sid": principal_sid,
        }
        edges.append(
            {
                "nodes": [principal_node, target_node],
                "rels": [relation],
                "notes_by_relation_index": {0: notes},
            }
        )
        discard_counters["edges_emitted"] += 1

    print_info_debug(
        f"[attack_graph] rodc-prp paths for {mark_sensitive(domain_key, 'domain')}: "
        + " ".join(f"{key}={value}" for key, value in discard_counters.items())
    )
    return edges


# ---------------------------------------------------------------------------
# Native-inventory ADCS helpers — read from collector JSON, no subprocess
# ---------------------------------------------------------------------------


def _inventory_adcs_path(domain_dir: str, filename: str) -> str:
    """Return path to a native-collector inventory file inside domain_dir."""
    from adscan_core.graph_file_reader import inventory_file_in_dir  # noqa: PLC0415

    return str(inventory_file_in_dir(domain_dir, filename))


def load_adcs_attack_step_records(domain_dir: str) -> "list | None":
    """Return the raw AD CS escalation rows of a domain, or ``None`` when absent.

    The rows are the unsuppressed per-(principal x object) view (the judged graph
    prunes Tier 0 sources and re-projects ESC4, so execution cannot read it).
    Source of truth is the run's observation record (``observations.json``, the
    ``adcs.escN`` families' ``instances``) whenever it still describes the
    inventory on disk, i.e. both carry the same run id; otherwise the inventory
    file itself (a later session re-collected, or no recorded run wrote it).
    ``None`` means "no inventory yet", never "no escalation".
    """
    steps_path = _inventory_adcs_path(domain_dir, "adcs_attack_steps.json")
    if not os.path.isfile(steps_path):
        return None
    try:
        data = read_json_file(steps_path)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if not isinstance(data, dict):
        return None
    observed = _adcs_rows_from_observation_record(domain_dir, data)
    if observed is not None:
        return observed
    records = data.get("records")
    return records if isinstance(records, list) else None


def _adcs_rows_from_observation_record(domain_dir: str, inventory: dict) -> "list | None":
    """The AD CS rows of the run that wrote ``inventory``, or ``None`` if unbound."""
    from adscan_core.engagement.coverage_io import ARTIFACT_RUN_ID_KEY
    from adscan_core.engagement.observations import load_observation_record

    stamped = str(inventory.get(ARTIFACT_RUN_ID_KEY) or "")
    if not stamped:
        return None
    workspace_dir = os.path.dirname(os.path.dirname(os.path.abspath(domain_dir)))
    record = load_observation_record(workspace_dir)
    if record.run_id != stamped:
        return None
    domain_id = os.path.basename(os.path.abspath(domain_dir)).strip().lower()
    rows: list = []
    families = 0
    for (check_id, obs_domain), obs in sorted(record.observations.items()):
        if obs_domain != domain_id or not check_id.startswith("adcs.esc"):
            continue
        families += 1
        rows.extend(dict(row) for row in obs.instances)
    return rows if families else None


def resolve_adcs_vulns_from_inventory(
    domain_dir: str,
    *,
    username: str,
    groups: list[str] | None = None,
) -> "list | None":
    """Return ADCSVulnerability list from native collector inventory, or None if unavailable.

    Reads ``adcs_attack_steps.json`` produced by the native ADCS collector in
    Phase 1.  Returns ``None`` (not an empty list) when the file does not exist
    so callers can distinguish "no inventory yet" from "no vulns found".

    Args:
        domain_dir: Domain workspace directory (e.g. ``/opt/adscan/workspaces/X/domains/d``).
        username: sAMAccountName of the executing principal.
        groups: Optional list of group sAMAccountNames the principal belongs to.

    Returns:
        List of ``ADCSVulnerability`` objects, or ``None`` when file is absent.
    """
    from adscan_internal.services.adcs.types import ADCSVulnerability

    records = load_adcs_attack_step_records(domain_dir)
    if records is None:
        return None

    sam_lower = str(username or "").strip().lower()
    groups_lower = {str(g).strip().lower() for g in (groups or []) if str(g).strip()}
    all_identities = {sam_lower} | groups_lower

    # CA-level ESC relations (no template involved)
    _CA_ESCS = {"ADCSESC6", "ADCSESC7", "ADCSESC8", "ADCSESC11"}

    seen: set[tuple[str, str | None]] = set()
    vulns: list[ADCSVulnerability] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        relation = str(rec.get("relation") or "").strip()
        if not relation.startswith("ADCSESC"):
            continue
        esc_num = relation.removeprefix("ADCSESC")

        source_name = str(rec.get("source_name") or "").strip().lower()
        if source_name not in all_identities:
            continue

        if relation in _CA_ESCS:
            key: tuple[str, str | None] = (esc_num, None)
            if key not in seen:
                seen.add(key)
                vulns.append(ADCSVulnerability(esc_number=esc_num, source="ca"))
        else:
            template_name = str(rec.get("target_name") or "").strip() or None
            key = (esc_num, (template_name or "").lower())
            if key not in seen:
                seen.add(key)
                vulns.append(
                    ADCSVulnerability(
                        esc_number=esc_num,
                        source="template",
                        template=template_name,
                    )
                )

    return vulns


def resolve_esc4_templates_from_inventory(
    domain_dir: str,
    *,
    username: str,
    groups: list[str] | None = None,
) -> list[str] | None:
    """Return ESC4-abusable template names from native inventory, or None if unavailable.

    Returns ``None`` when the inventory file does not exist so the caller can
    fall back to native inventory if available.
    """
    records = load_adcs_attack_step_records(domain_dir)
    if records is None:
        return None

    sam_lower = str(username or "").strip().lower()
    groups_lower = {str(g).strip().lower() for g in (groups or []) if str(g).strip()}
    all_identities = {sam_lower} | groups_lower

    matches: set[str] = set()
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if str(rec.get("relation") or "") != "ADCSESC4":
            continue
        source_name = str(rec.get("source_name") or "").strip().lower()
        if source_name not in all_identities:
            continue
        template_name = str(rec.get("target_name") or "").strip()
        if template_name:
            matches.add(template_name)

    return sorted(matches, key=str.lower)


def _canonical_account_identifier(value: str) -> str:
    """Normalize an AD principal identifier to a stable, domain-local form.

    Examples:
        - NORTH\\jon.snow -> jon.snow
        - JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL -> jon.snow
        - WINTERFELL.NORTH.SEVENKINGDOMS.LOCAL -> winterfell.north.sevenkingdoms.local
    """
    name = (value or "").strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip().lower()


def _canonical_node_label(node: dict[str, Any]) -> str:
    """Pick a stable display label for a node.

    For Users/Computers we prefer BloodHound's canonical `NAME@DOMAIN` when
    available. This avoids ambiguous cross-domain displays and prevents
    accidental duplication in attack paths (e.g. `svc-alfresco` vs
    `SVC-ALFRESCO@HTB.LOCAL`).

    For other objects, we fall back to `name` or existing labels.
    """
    kind = _node_kind(node)
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}

    def _pick(*values: object) -> str | None:
        for value in values:
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    if kind in {"User", "Computer"}:
        canonical = _pick(props.get("name"), node.get("name"))
        if canonical and "@" in canonical:
            return canonical

        sam = _pick(props.get("samaccountname"), node.get("samaccountname"))
        domain = _pick(props.get("domain"), node.get("domain"))
        if sam and domain:
            return f"{sam.upper()}@{domain.upper()}"
        if sam:
            return sam

    if kind == "Domain":
        canonical = _pick(
            props.get("name"),
            node.get("name"),
            node.get("label"),
            props.get("domain"),
            node.get("domain"),
        )
        if canonical:
            return canonical.upper()

    # Prefer canonical "name" for groups/GPOs/etc, then existing label.
    return (
        _pick(props.get("name"), node.get("name"), node.get("label"))
        or _pick(node.get("objectId"), node.get("objectid"))
        or "N/A"
    )


def _canonical_node_id_value(node: dict[str, Any]) -> str:
    """Compute the canonical *name* portion for our `name:<value>` node IDs.

    We intentionally avoid using objectId for Users/Computers because other
    parts of the tool (e.g. roasting discovery) may not have SIDs available.
    The canonical name is domain-local because graphs are persisted per domain.
    """
    kind = _node_kind(node)
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}

    def _pick(*values: object) -> str | None:
        for value in values:
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    # Users/Computers: prefer samAccountName, fall back to `name`/`label`.
    if kind in {"User", "Computer"}:
        raw = _pick(
            props.get("samaccountname"),
            node.get("samaccountname"),
            props.get("name"),
            node.get("name"),
            node.get("label"),
        )
        if raw:
            return _canonical_account_identifier(raw)

    # Other objects: use objectId when present (stable + unique), otherwise name/label.
    object_id = _pick(node.get("objectId"), node.get("objectid"), props.get("objectid"))
    if object_id:
        return object_id

    raw = _pick(props.get("name"), node.get("name"), node.get("label"))
    if raw:
        return _canonical_account_identifier(raw)

    return _canonical_account_identifier(_canonical_node_label(node))


def _node_display_name(node: dict[str, Any]) -> str:
    return _canonical_node_label(node)


def _node_id(node: dict[str, Any]) -> str:
    return f"name:{_canonical_node_id_value(node)}"


def _node_kind(node: dict[str, Any]) -> str:
    kind = node.get("kind") or node.get("labels") or node.get("type")
    if isinstance(kind, list) and kind:
        # BloodHound can return multiple labels where the "real" type is not
        # the first element (e.g., ["Base", "User"]). Prefer known primary types.
        preferred = {
            "User",
            "Computer",
            "Group",
            "Domain",
            "GPO",
            "OU",
            "Container",
            "CertTemplate",
            "EnterpriseCA",
            "AIACA",
            "RootCA",
            "NTAuthStore",
        }
        for entry in kind:
            if str(entry) in preferred:
                return str(entry)
        return str(kind[0])
    if isinstance(kind, str) and kind:
        return kind
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    fallback = props.get("type") or props.get("objecttype")
    if isinstance(fallback, str) and fallback:
        return fallback
    return "Unknown"


def _node_is_high_value(node: dict[str, Any]) -> bool:
    return _node_is_tier0(node)


def _node_is_tier0(node: dict[str, Any]) -> bool:
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if bool(node.get("isTierZero")):
        return True
    if bool(props.get("isTierZero")):
        return True
    if node_is_rodc_computer(node):
        return True
    tags = node.get("system_tags") or props.get("system_tags") or []
    if isinstance(tags, str):
        tags = [tag.strip() for tag in re.split(r"[, ]+", tags) if tag.strip()]
    return any(str(tag).lower() == "admin_tier_0" for tag in tags)


def _node_is_domain(node: dict[str, Any]) -> bool:
    """Return True when the node represents the Active Directory Domain object.

    The Domain node is the canonical kill-chain terminal: every actionable path
    that reaches Tier-0 ultimately materialises domain compromise on this node
    (DCSync, owner of Domain object, replication rights, etc.).
    """
    return str(node.get("kind") or "").strip().lower() == "domain"


def _relation_is_actionable_for_source_filter(relation: str) -> bool:
    """Return True when a relation represents an attack step, not graph context."""
    relation_key = str(relation or "").strip().lower()
    if not relation_key:
        return False
    if relation_key in _CONTEXT_RELATIONS_LOWER:
        return False
    return relation_key not in _NON_ACTIONABLE_SOURCE_FILTER_RELATIONS


def _edge_has_tier0_source(
    graph: dict[str, Any],
    *,
    from_id: str,
    relation: str,
    to_id: str | None = None,
    source_verdicts: dict[str, bool] | None = None,
) -> bool:
    """Return True when an actionable edge starts from a Tier-0 principal.

    ``source_verdicts`` memoises the per-source-node verdict
    (:func:`_node_is_direct_compromise_source`) across the calls of ONE pass
    over a graph: the verdict depends on the node alone, and a pass asks it
    once per edge (hundreds of thousands of times on a large directory).

    The filter narrowed to ``direct_compromise`` sources only — the canonical
    "domain-takeover sinks" (Domain Admins, Enterprise Admins, BUILTIN
    Administrators, Schema Admins, krbtgt, Domain Controllers). Once an
    attacker is at one of those, every additional outgoing edge is noise: the
    domain is already compromised, ``DA -AdminTo-> server01`` adds no chain.

    Other privileged Tier-0 groups that show up because of inheritance
    (``Account Operators``, ``Backup Operators``, ``DnsAdmins``, the Exchange
    groups, ``Key Admins``, etc.) are *stepping stones* — their outgoing
    actionable edges form real multi-hop paths to the Domain object via
    intermediate Tier-0 nodes. They must NOT be filtered.

    Two exemptions short-circuit the check before classification:

    1. Target is the Domain object — the kill-chain terminal step always
       survives so domain-mode pathfinding can complete.
    2. Source is not classified as ``direct_compromise`` — anything else
       (graph_extension / followup_terminal / future_followup) keeps its
       edges so chains can form.
    """
    relation_lc = str(relation or "").strip().lower()
    # A self-loop MSSQL SYSTEM-escalation proof step (MssqlSeImpersonateEscalation
    # / MssqlTokenTheftEscalation) recorded ON a Tier-0 DC is NOT "you already own
    # the domain" lateral noise: it is the coupled step that PROVES
    # ``NT AUTHORITY\SYSTEM`` (= the DC machine account) was reached, and it is
    # exactly what the direct-DCSync overlay (F6, attack_graph_core.
    # _build_implicit_dc_dcsync_overlay) couples onto to render the
    # domain-compromise terminal. Pruning it as a Tier-0 source edge would strip
    # the escalation step AND its DCSync follow-up, leaving the path dead at a
    # Tier-0 foothold with the KPI reading 0. Keep the self-loop proof step.
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        grants_host_system_session,
    )

    if (
        from_id
        and to_id
        and str(from_id).strip() == str(to_id).strip()
        and grants_host_system_session(relation_lc)
    ):
        return False
    # On a writable domain controller the same escalation is drawn onto the
    # domain's BUILTIN\Administrators (the account it creates is a domain
    # account placed there, a DC has no local accounts). It is still the step
    # that TAKES the domain controller, so it is kept for the same reason.
    if from_id and to_id and grants_host_system_session(relation_lc):
        target = (graph.get("nodes") or {}).get(str(to_id).strip())
        if isinstance(target, dict) and str(target.get("kind") or "") == "Group":
            object_id = str(target.get("objectId") or "").upper()
            if object_id == "S-1-5-32-544" or object_id.endswith("-S-1-5-32-544"):
                return False
    # The same holds for every engine-synthesized follow-up self-loop
    # (ScheduledTask / DumpLSASS on a HasSession user, DumpLSA on a host,
    # XpCmdshell on a SQL host). It is the step that TAKES control of a Tier-0
    # node, not an edge leaving one the path already controls, and it is written
    # only to record that step's outcome. Refusing it lost the outcome: a
    # ScheduledTask run as a Tier-0 session user read as never attempted.
    if attack_graph_core.is_implicit_followup_self_loop(
        str(from_id or ""), str(to_id or ""), relation_lc
    ):
        return False
    is_cross_forest_lateral = relation_lc in _CROSS_FOREST_LATERAL_RELATIONS
    # Cross-forest lateral relations (MssqlLinkedServerLateral) carry
    # support_kind=context so the DFS/execution loop treats them as a pass-through
    # pivot (the downstream step consumes the SQL session). That execution-level
    # classification must NOT exempt them from the Tier-0-source suppression: a
    # SAME-domain linked-server edge from a Tier-0 source is still "you already
    # own this domain" noise. Keep them in scope for this filter even though they
    # read as non-actionable for the DFS; the cross-domain carve-out below still
    # rescues the genuine cross-forest finding.
    if not is_cross_forest_lateral and not _relation_is_actionable_for_source_filter(
        relation
    ):
        return False
    nodes = graph.get("nodes")
    if not isinstance(nodes, dict):
        return False
    if to_id:
        target_node = nodes.get(str(to_id).strip())
        if isinstance(target_node, dict) and _node_is_domain(target_node):
            return False
    source_node = nodes.get(str(from_id or "").strip())
    if not isinstance(source_node, dict):
        return False
    # Cross-forest lateral exemption: an MSSQL linked-server edge FROM a Tier-0
    # source reaching a target in a DIFFERENT domain crosses the trust/forest
    # boundary — a real compromise finding, not "already own this domain" noise.
    # (DarkZero topology: SQL on the DC → linked server into a different forest.)
    if to_id and is_cross_forest_lateral:
        target_node = nodes.get(str(to_id).strip())
        if isinstance(target_node, dict):
            src_domain = _node_domain(source_node)
            tgt_domain = _node_domain(target_node)
            if src_domain and tgt_domain and src_domain != tgt_domain:
                return False
    if source_verdicts is None:
        return _node_is_direct_compromise_source(source_node)
    source_key = str(from_id or "").strip()
    verdict = source_verdicts.get(source_key)
    if verdict is None:
        verdict = _node_is_direct_compromise_source(source_node)
        source_verdicts[source_key] = verdict
    return verdict


def _node_domain(node: dict[str, Any]) -> str:
    """Normalized (upper-case) domain of a graph node.

    Reads the ``domain`` from the node's ``properties`` first, then the
    top-level field. Used to tell a cross-forest lateral (e.g. an MSSQL linked
    server into a different forest) apart from a same-domain one.
    """
    props = node.get("properties")
    raw = ""
    if isinstance(props, dict):
        raw = props.get("domain") or ""
    raw = raw or node.get("domain") or ""
    return str(raw).strip().upper()


def _node_is_direct_compromise_source(node: dict[str, Any]) -> bool:
    """True when the node is a domain-takeover sink (DA/EA/Admins/krbtgt/DC).

    Reuses the canonical ``target_terminal_class`` taxonomy so the
    classification stays in sync with path UX, choke-point analysis, and the
    rest of the priority pipeline. Falls back to a fresh computation when the
    field has not been persisted yet (graph upgrades, in-flight collection).

    Special case — Tier-0 computer accounts (Domain Controllers):
    DC$ nodes carry ``target_terminal_class="graph_extension"`` because the
    Domain Controllers *group* is a BFS stepping stone as a TARGET (you reach
    it to unlock further abuse vectors).  But as a SOURCE, controlling DC$
    machine credentials means you already own the domain (dcsync, DPAPI, etc.).
    Any Tier-0 Computer node must therefore be treated as direct_compromise for
    source-filter purposes regardless of its inherited terminal class.
    """
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}

    persisted = (
        str(
            node.get("target_terminal_class")
            or (props.get("target_terminal_class") if isinstance(props, dict) else "")
            or ""
        )
        .strip()
        .lower()
    )
    if persisted:
        return persisted == "direct_compromise"
    # Defensive fallback — recompute from the canonical helper.
    return (
        attack_graph_core._node_target_terminal_class(node)  # noqa: SLF001
        == "direct_compromise"
    )


def _prune_tier0_source_attack_edges(
    graph: dict[str, Any], *, only: Iterable[Any] | None = None
) -> int:
    """Remove persisted attack edges that originate from Tier-0 principals.

    ``only`` limits the check to those edge dicts (the runtime facade checks
    only the edges its pending writes touched; an edge's verdict depends on the
    edge and its endpoints alone).
    """
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return 0
    if only is not None:
        source_verdicts_only: dict[str, bool] = {}
        doomed = {
            id(edge)
            for edge in only
            if isinstance(edge, dict)
            and _edge_has_tier0_source(
                graph,
                from_id=str(edge.get("from") or "").strip(),
                relation=str(edge.get("relation") or "").strip(),
                to_id=str(edge.get("to") or "").strip(),
                source_verdicts=source_verdicts_only,
            )
        }
        if not doomed:
            return 0
        graph["edges"] = [edge for edge in edges if id(edge) not in doomed]
        maintenance = graph.setdefault("maintenance", {})
        if isinstance(maintenance, dict):
            maintenance["tier0_source_attack_edges_pruned"] = (
                int(maintenance.get("tier0_source_attack_edges_pruned") or 0) + len(doomed)
            )
        return len(doomed)

    kept: list[dict[str, Any]] = []
    removed = 0
    source_verdicts: dict[str, bool] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            kept.append(edge)
            continue
        from_id = str(edge.get("from") or "").strip()
        to_id = str(edge.get("to") or "").strip()
        relation = str(edge.get("relation") or "").strip()
        if _edge_has_tier0_source(
            graph,
            from_id=from_id,
            relation=relation,
            to_id=to_id,
            source_verdicts=source_verdicts,
        ):
            removed += 1
            continue
        kept.append(edge)

    if removed:
        graph["edges"] = kept
        maintenance = graph.setdefault("maintenance", {})
        if isinstance(maintenance, dict):
            maintenance["tier0_source_attack_edges_pruned"] = (
                int(maintenance.get("tier0_source_attack_edges_pruned") or 0) + removed
            )
        print_info_debug(
            f"[attack_graph] pruned {removed} attack edge(s) with Tier-0 source principal"
        )
    return removed


def _record_tier0_source_attack_edge_skip(
    graph: dict[str, Any],
    *,
    relation: str,
) -> None:
    """Accumulate Tier-0 source edge skips without logging every edge."""
    maintenance = graph.setdefault("maintenance", {})
    if not isinstance(maintenance, dict):
        graph["maintenance"] = {}
        maintenance = graph["maintenance"]

    summary = maintenance.setdefault("tier0_source_attack_edge_skips", {})
    if not isinstance(summary, dict):
        summary = {}
        maintenance["tier0_source_attack_edge_skips"] = summary

    relation_key = str(relation or "unknown").strip() or "unknown"
    by_relation = summary.setdefault("by_relation", {})
    if not isinstance(by_relation, dict):
        by_relation = {}
        summary["by_relation"] = by_relation
    by_relation[relation_key] = int(by_relation.get(relation_key) or 0) + 1
    summary["total"] = int(summary.get("total") or 0) + 1


def _flush_tier0_source_attack_edge_skip_summary(graph: dict[str, Any]) -> None:
    """Log one sampled summary for Tier-0 source edge skips."""
    maintenance = graph.get("maintenance")
    if not isinstance(maintenance, dict):
        return
    summary = maintenance.get("tier0_source_attack_edge_skips")
    if not isinstance(summary, dict):
        return
    total = int(summary.get("total") or 0)
    if total <= 0 or summary.get("logged"):
        return
    by_relation = summary.get("by_relation")
    if not isinstance(by_relation, dict):
        by_relation = {}
    top_relations = sorted(
        ((str(relation), int(count or 0)) for relation, count in by_relation.items()),
        key=lambda item: (-item[1], item[0].lower()),
    )[:8]
    relation_text = ", ".join(
        f"{relation}={count}" for relation, count in top_relations
    )
    if len(by_relation) > len(top_relations):
        relation_text += f", +{len(by_relation) - len(top_relations)} more"
    print_info_debug(
        "[attack_graph] skipped attack edges with Tier-0 source principals: "
        f"total={total}" + (f" ({relation_text})" if relation_text else "")
    )
    summary["logged"] = True


def _node_is_privileged_group(node: dict[str, Any]) -> bool:
    """Return True when node looks like a known privileged AD group.

    BloodHound does not always tag built-in groups as high-value. We treat a
    small set of well-known privileged groups as "effectively high value" so
    high-value filtering behaves as operators expect.

    Implementation detail:
        We intentionally avoid matching on group names because they can be
        localized. Instead, we match on well-known SIDs/RIDs when present.
    """
    if _node_kind(node) != "Group":
        return False
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}

    candidates = [
        props.get("objectid"),
        props.get("objectId"),
        node.get("objectid"),
        node.get("objectId"),
    ]
    sid: str | None = None
    for value in candidates:
        if isinstance(value, str) and value.strip():
            sid = value.strip()
            break

    if not sid:
        return False

    sid_upper = sid.strip().upper()
    # BloodHound CE sometimes prefixes the SID with the domain string, e.g.:
    #   HTB.LOCAL-S-1-5-32-548
    # Normalise it so we can reliably reason about SIDs/RIDs.
    sid_idx = sid_upper.find("S-1-")
    if sid_idx != -1:
        sid_upper = sid_upper[sid_idx:]

    rid: int | None = None
    try:
        rid = int(sid_upper.rsplit("-", 1)[-1])
    except Exception:
        rid = None

    # Built-in local groups (BUILTIN domain) have well-known RIDs.
    # These are language-agnostic and stable.
    builtin_privileged_rids = {544, 548, 549, 550, 551}
    if rid in builtin_privileged_rids and sid_upper.startswith("S-1-5-32-"):
        return True

    # Domain-specific privileged groups have stable RIDs appended to the domain SID.
    # Examples:
    # - Domain Admins:     ...-512
    # - Schema Admins:     ...-518
    # - Enterprise Admins: ...-519
    domain_privileged_rids = {512, 518, 519}
    if rid in domain_privileged_rids:
        return True

    # Best-effort: DnsAdmins is commonly created with RID 1101 when DNS is installed.
    # This is not as universally stable as built-in groups, but is still useful for
    # "effective high value" filtering in most environments.
    if rid == 1101:
        return True

    return False


def _node_is_effectively_high_value(node: dict[str, Any]) -> bool:
    # BloodHound is the source of truth for criticality.  ADscan adds
    # follow-up/terminal semantics on top, but does not mutate high-value state.
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if _node_is_tier0(node):
        return True
    return bool(node.get("highvalue")) or bool(props.get("highvalue"))


def _node_is_impact_high_value(node: dict[str, Any]) -> bool:
    """Return True for "high impact" (not necessarily domain-compromise) nodes."""
    return _node_is_effectively_high_value(node)


def _extract_group_name_from_bh(value: str) -> str:
    """Normalize BloodHound group strings like 'GROUP@DOMAIN' to 'GROUP'."""
    raw = (value or "").strip()
    if "@" in raw:
        raw = raw.split("@", 1)[0]
    return raw.strip()


def _attack_path_get_recursive_groups(
    shell: object,
    *,
    domain: str,
    samaccountname: str,
    force_source: str | None = None,  # noqa: ARG001 — kept for signature compatibility
) -> list[str]:
    """Resolve recursive group memberships for attack-path computations.

    Snapshot-first lookup; falls back to a recursive LDAP membership query
    when the snapshot is empty.

    Args:
        shell: Shell providing LDAP integrations.
        domain: Target domain.
        samaccountname: Principal sAMAccountName (user or computer).

    Returns:
        Deduplicated list of group identifiers (group names; may contain spaces).
    """
    sam_clean = (samaccountname or "").strip()
    domain_clean = (domain or "").strip()
    if not sam_clean or not domain_clean:
        return []

    snapshot_groups = _snapshot_get_recursive_groups(shell, domain_clean, sam_clean)
    snapshot_empty = snapshot_groups is not None and not snapshot_groups
    if snapshot_groups:
        return snapshot_groups

    from adscan_core.offline_analysis import (  # noqa: PLC0415
        GAP_MEMBERSHIP,
        note_offline_gap,
        offline_analysis_active,
    )

    if offline_analysis_active(shell):
        # An offline analysis contacts no host: what the workspace holds is the
        # answer, and a principal it does not cover is recorded as a gap.
        if snapshot_groups is None:
            note_offline_gap(GAP_MEMBERSHIP)
        return []

    if snapshot_empty:
        try:
            marked_domain = mark_sensitive(domain_clean, "domain")
            marked_sam = mark_sensitive(sam_clean, "user")
            print_info_debug(
                f"[attack_paths] Snapshot groups empty for {marked_sam}@{marked_domain}; "
                "trying LDAP lookup."
            )
        except Exception:
            pass

    try:
        from adscan_internal.cli.ldap import get_recursive_principal_groups_in_chain

        groups = get_recursive_principal_groups_in_chain(
            shell, domain=domain_clean, target_samaccountname=sam_clean
        )
        if not isinstance(groups, list):
            return []
        return sorted(set(groups))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def _attack_path_get_recursive_groups_for_group(
    shell: object,
    *,
    domain: str,
    group_name: str,
    force_source: str | None = None,  # noqa: ARG001 — kept for signature compatibility
) -> list[str]:
    """Resolve recursive parent groups for a Group (Group -> MemberOf* -> Group).

    Snapshot-first lookup. There is no native LDAP recursive group->group
    walker yet, so when the snapshot is empty we return an empty list rather
    than fabricating partial data.
    """
    group_clean = (group_name or "").strip()
    domain_clean = (domain or "").strip()
    if not group_clean or not domain_clean:
        return []

    snapshot_parents = _snapshot_get_direct_group_parents(
        shell, domain_clean, group_clean
    )
    if snapshot_parents is not None:
        return snapshot_parents

    return []


def _principal_samaccountname_for_group_lookup(node: dict[str, Any]) -> str:
    """Best-effort principal identifier for group membership resolution.

    For Users/Computers we prefer `properties.samaccountname` when present,
    otherwise we fall back to the node label and normalize it.
    """
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    candidate = (
        str(props.get("samaccountname") or "").strip()
        or str(node.get("label") or "").strip()
    )
    if not candidate:
        return ""
    # Keep trailing '$' for computer accounts if present.
    if "@" in candidate:
        candidate = candidate.split("@", 1)[0]
    if "\\" in candidate:
        candidate = candidate.split("\\", 1)[1]
    return candidate.strip()


def _principal_label_for_group_lookup(node: dict[str, Any]) -> str:
    label = str(node.get("label") or "").strip()
    return label


def _canonical_group_label(*, domain: str, group_name: str) -> str:
    """Return a canonical `GROUP@DOMAIN` label for a group name/label."""
    group_clean = str(group_name or "").strip()
    domain_clean = str(domain or "").strip()
    if not group_clean or not domain_clean:
        return group_clean or ""
    if "@" in group_clean:
        left, _, right = group_clean.partition("@")
        if left and right:
            return f"{left.strip().upper()}@{right.strip().upper()}"
    return f"{group_clean.strip().upper()}@{domain_clean.strip().upper()}"


def _resolve_attack_step_group_node(
    shell: object,
    *,
    domain: str,
    group_name: str,
    graph: dict[str, Any] | None = None,
    source: str,
) -> dict[str, Any]:
    """Resolve one group principal for attack-step creation into a canonical node.

    Prefer stable identifiers (well-known SID/RID or BloodHound-backed objectId)
    over plain labels so attack steps do not fork the same group into multiple
    node IDs.
    """
    domain_clean = str(domain or "").strip()
    domain_lookup = domain_clean.lower()
    group_clean = str(group_name or "").strip()
    canonical_label = _canonical_group_label(
        domain=domain_clean, group_name=group_clean
    )
    if not domain_lookup or not group_clean or not canonical_label:
        node_record = {
            "name": canonical_label or group_clean or "UNKNOWN",
            "kind": ["Group"],
            "properties": {
                "name": canonical_label or group_clean or "UNKNOWN",
                "domain": domain_clean.upper(),
            },
        }
        _mark_synthetic_node_record(
            node_record,
            domain=domain_clean,
            source=f"{source}_invalid_group_fallback",
        )
        return node_record

    marked_domain = mark_sensitive(domain_clean, "domain")
    marked_group = mark_sensitive(group_clean, "group")
    lowered = group_clean.casefold()
    well_known_sid = {
        "authenticated users": "S-1-5-11",
        "everyone": "S-1-1-0",
        "anonymous logon": "S-1-5-7",
        "guests": "S-1-5-32-546",
    }.get(lowered)
    domain_rid = {
        "domain admins": 512,
        "domain users": 513,
        "cert publishers": 517,
        "schema admins": 518,
        "enterprise admins": 519,
        "domain computers": 515,
    }.get(lowered)

    def _log_resolved(path: str, node: dict[str, Any]) -> None:
        object_id = _extract_node_object_id(node) or ""
        name = str(node.get("name") or canonical_label or group_clean).strip()
        print_info_debug(
            f"[attack_graph] {source} group resolved for {marked_domain}: "
            f"group={marked_group} path={path} "
            f"name={mark_sensitive(name, 'group')} "
            f"objectid={mark_sensitive(object_id, 'user')}"
        )

    def _finalize(node: dict[str, Any]) -> dict[str, Any]:
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        canonical_name = (
            str(
                node.get("name")
                or props.get("name")
                or node.get("label")
                or canonical_label
            ).strip()
            or canonical_label
        )
        object_id = (
            node.get("objectId")
            or node.get("objectid")
            or props.get("objectId")
            or props.get("objectid")
        )
        finalized = dict(node)
        finalized["name"] = canonical_name
        finalized["kind"] = ["Group"]
        if object_id:
            finalized["objectId"] = object_id
        finalized["properties"] = props or {
            "name": canonical_name,
            "domain": domain_clean.upper(),
        }
        return finalized

    if well_known_sid:
        node = _resolve_principal_node_from_sid(
            shell,
            domain=domain_lookup,
            sid=well_known_sid,
            preferred_kind="group",
        )
        if isinstance(node, dict):
            node = _finalize(node)
            _log_resolved("well_known_sid", node)
            return node
        label_from_sid = _resolve_principal_label_from_sid(
            shell,
            domain=domain_lookup,
            sid=well_known_sid,
            preferred_kind="group",
        )
        node = _build_synthetic_principal_node_from_sid(
            domain=domain_clean,
            sid=well_known_sid,
            label=label_from_sid or canonical_label,
            kind="group",  # this resolver looks up a GROUP by its well-known SID
        )
        _mark_synthetic_node_record(
            node, domain=domain_clean, source=f"{source}_well_known_sid_fallback"
        )
        node = _finalize(node)
        _log_resolved("well_known_sid_fallback", node)
        return node

    if domain_rid is not None:
        snapshot = _load_membership_snapshot(shell, domain_lookup)
        domain_sid = _load_domain_sid_from_domains_data(shell, domain_lookup)
        if not domain_sid and isinstance(snapshot, dict):
            domain_sid = _resolve_domain_sid(shell, domain_lookup, snapshot)
        if domain_sid:
            target_sid = f"{domain_sid.upper()}-{domain_rid}"
            node = _resolve_principal_node_from_sid(
                shell,
                domain=domain_lookup,
                sid=target_sid,
                preferred_kind="group",
            )
            if isinstance(node, dict):
                node = _finalize(node)
                _log_resolved(f"domain_rid:{domain_rid}", node)
                return node
            label_from_sid = _resolve_principal_label_from_sid(
                shell,
                domain=domain_lookup,
                sid=target_sid,
                preferred_kind="group",
            )
            node = _build_synthetic_principal_node_from_sid(
                domain=domain_clean,
                sid=target_sid,
                label=label_from_sid or canonical_label,
                kind="group",  # this resolver looks up a GROUP by its domain RID
            )
            _mark_synthetic_node_record(
                node, domain=domain_clean, source=f"{source}_domain_rid_fallback"
            )
            node = _finalize(node)
            _log_resolved(f"domain_rid_fallback:{domain_rid}", node)
            return node
        print_info_debug(
            f"[attack_graph] {source} group RID unresolved for {marked_domain}: "
            f"group={marked_group} rid={domain_rid}"
        )

    node = _resolve_bloodhound_principal_node(
        shell,
        domain_lookup,
        canonical_label,
        entry_kind="group",
        graph=graph,
        lookup_name=group_clean,
    )
    if isinstance(node, dict):
        node = _finalize(node)
        _log_resolved("bloodhound_lookup", node)
        return node

    node = {
        "name": canonical_label,
        "kind": ["Group"],
        "properties": {
            "name": canonical_label,
            "domain": domain_clean.upper(),
        },
    }
    _mark_synthetic_node_record(
        node, domain=domain_clean, source=f"{source}_synthetic_group_fallback"
    )
    node = _finalize(node)
    _log_resolved("synthetic_fallback", node)
    return node


def _ensure_group_node_for_domain(
    graph: dict[str, Any], *, domain: str, group_name: str
) -> str | None:
    """Ensure a group node exists, using a canonical GROUP@DOMAIN label."""
    label = _canonical_group_label(domain=domain, group_name=group_name)
    if not label:
        return None
    node_record = {
        "name": label,
        "kind": ["Group"],
        "properties": {"name": label, "domain": str(domain or "").strip().upper()},
    }
    _mark_synthetic_node_record(
        node_record, domain=domain, source="fallback_group_entry"
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def _attack_path_get_direct_groups(
    shell: object,
    *,
    domain: str,
    samaccountname: str,
    force_source: str | None = None,  # noqa: ARG001 — kept for signature compatibility
) -> list[str]:
    """Resolve *direct* group memberships for a principal (non-recursive).

    Used for persisted membership chains: we avoid writing the full transitive
    closure (principal -> all ancestor groups) because it creates synthetic
    "shortcut" edges that inflate the number of displayed paths. Returns the
    snapshot result when available, else an empty list (no native LDAP
    direct-membership walker is wired up yet).
    """
    sam_clean = (samaccountname or "").strip()
    domain_clean = (domain or "").strip()
    if not sam_clean or not domain_clean:
        return []

    snapshot_groups = _snapshot_get_direct_groups(shell, domain_clean, sam_clean)
    if snapshot_groups:
        return snapshot_groups
    return []


def _attack_path_get_direct_groups_for_group(
    shell: object,
    *,
    domain: str,
    group_name: str,
    force_source: str | None = None,  # noqa: ARG001 — kept for signature compatibility
) -> list[str]:
    """Resolve *direct* parent groups for a Group (Group -> MemberOf -> Group).

    Snapshot-first lookup; returns [] when the snapshot has no entry for the
    group (no native LDAP group->group walker is wired up yet).
    """
    group_clean = (group_name or "").strip()
    domain_clean = (domain or "").strip()
    if not group_clean or not domain_clean:
        return []

    snapshot_parents = _snapshot_get_direct_group_parents(
        shell, domain_clean, group_clean
    )
    if snapshot_parents is not None:
        return snapshot_parents
    return []


def persist_memberof_chain_edges(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    principal_node_ids: set[str],
    skip_tier0_principals: bool = True,
) -> int:
    """Persist *direct* `MemberOf` edges (principal->group, group->group) into the graph.

    We persist membership as an explicit chain rather than writing the full
    transitive closure (principal -> all ancestor groups). This avoids creating
    synthetic shortcut edges that inflate the number of displayed paths.
    """
    edge_index = EdgeUpsertIndex()
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return 0

    existing: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != "MemberOf":
            continue
        existing.add((str(edge.get("from") or ""), str(edge.get("to") or "")))

    created = 0

    cache_principal: dict[str, list[str]] = {}
    cache_group: dict[str, list[str]] = {}
    seen_groups: set[str] = set()
    pending_groups: list[str] = []

    for node_id in sorted(principal_node_ids):
        node = nodes_map.get(node_id)
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer"}:
            continue
        if skip_tier0_principals and _node_is_tier0(node):
            continue

        sam = _principal_samaccountname_for_group_lookup(node)
        if not sam:
            continue
        principal_domain = _extract_domain_from_node(node, fallback_domain=domain)

        cache_key = f"{kind}:{principal_domain}:{sam.lower()}"
        groups = cache_principal.get(cache_key)
        if groups is None:
            groups = _attack_path_get_direct_groups(
                shell, domain=principal_domain, samaccountname=sam
            )
            cache_principal[cache_key] = groups
        if not groups:
            continue

        for group in groups:
            gid = _ensure_group_node_for_domain(graph, domain=domain, group_name=group)
            if not gid:
                continue
            key = (node_id, gid)
            if key in existing:
                continue
            upsert_edge(
                graph,
                index=edge_index,
                from_id=node_id,
                to_id=gid,
                relation="MemberOf",
                edge_type="membership",
                status="discovered",
                notes={"source": "derived_membership"},
            )
            existing.add(key)
            created += 1
            group_label = _canonical_group_label(domain=domain, group_name=group)
            if group_label and group_label not in seen_groups:
                seen_groups.add(group_label)
                pending_groups.append(group_label)

    # Now expand group nesting as a chain: Group -> MemberOf -> ParentGroup (direct only).
    # This is best-effort (BloodHound CE query when available).
    while pending_groups:
        group_label = pending_groups.pop()
        cache_key = group_label.lower()
        parents = cache_group.get(cache_key)
        if parents is None:
            parents = _attack_path_get_direct_groups_for_group(
                shell, domain=domain, group_name=group_label
            )
            cache_group[cache_key] = parents
        if not parents:
            continue
        from_id = _ensure_group_node_for_domain(
            graph, domain=domain, group_name=group_label
        )
        if not from_id:
            continue
        for parent in parents:
            to_id = _ensure_group_node_for_domain(
                graph, domain=domain, group_name=parent
            )
            if not to_id:
                continue
            key = (from_id, to_id)
            if key in existing:
                continue
            upsert_edge(
                graph,
                index=edge_index,
                from_id=from_id,
                to_id=to_id,
                relation="MemberOf",
                edge_type="membership",
                status="discovered",
                notes={"source": "derived_membership"},
            )
            existing.add(key)
            created += 1
            parent_label = _canonical_group_label(domain=domain, group_name=parent)
            if parent_label and parent_label not in seen_groups:
                seen_groups.add(parent_label)
                pending_groups.append(parent_label)

    return created


def _persist_synthetic_followup_node(
    graph: dict[str, Any],
    *,
    name: str,
    kind: str,
    domain: str,
    source: str,
    properties: dict[str, Any] | None = None,
) -> str:
    """Persist one synthetic follow-up state node and return its node id."""
    node_record: dict[str, Any] = {
        "name": str(name),
        "kind": [str(kind)],
        "properties": {
            "name": str(name),
            "domain": str(domain or "").strip().upper(),
            **(properties or {}),
        },
    }
    _mark_synthetic_node_record(
        node_record,
        domain=domain,
        source=source,
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def rodc_followup_state_label(*, target_computer: str, stage: str) -> str:
    """Return the canonical synthetic node label for one RODC follow-up stage."""
    rodc_label = str(target_computer or "").strip()
    stage_key = str(stage or "").strip().lower()
    stage_titles = {
        "prepare_credential_caching": "RODC Credential Cache Ready",
        "extract_krbtgt": "RODC krbtgt Secret Ready",
        "forge_golden_ticket": "RODC Golden Ticket Ready",
    }
    title = stage_titles.get(stage_key, "RODC Follow-up State")
    return f"{title} ({rodc_label})"


def persist_rodc_followup_chain_edges(
    shell: object,
    domain: str,
    graph: dict[str, Any],
) -> int:
    """Persist the canonical multi-step RODC follow-up chain into the attack graph."""
    edge_index = EdgeUpsertIndex()
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return 0

    domain_node_id = ensure_domain_node_for_domain(shell, domain, graph)
    if not domain_node_id:
        return 0

    created = 0
    for node_id, node in list(nodes_map.items()):
        if not isinstance(node, dict) or not node_is_rodc_computer(node):
            continue

        rodc_label = str(node.get("label") or node.get("name") or node_id).strip()
        cache_ready_label = rodc_followup_state_label(
            target_computer=rodc_label,
            stage="prepare_credential_caching",
        )
        cache_ready_id = _persist_synthetic_followup_node(
            graph,
            name=cache_ready_label,
            kind="FollowupState",
            domain=domain,
            source="rodc_followup_chain",
            properties={
                "rodc_target": rodc_label,
                "stage": "prepare_credential_caching",
            },
        )
        krbtgt_ready_label = rodc_followup_state_label(
            target_computer=rodc_label,
            stage="extract_krbtgt",
        )
        krbtgt_ready_id = _persist_synthetic_followup_node(
            graph,
            name=krbtgt_ready_label,
            kind="FollowupState",
            domain=domain,
            source="rodc_followup_chain",
            properties={
                "rodc_target": rodc_label,
                "stage": "extract_krbtgt",
            },
        )
        golden_ticket_label = rodc_followup_state_label(
            target_computer=rodc_label,
            stage="forge_golden_ticket",
        )
        golden_ticket_id = _persist_synthetic_followup_node(
            graph,
            name=golden_ticket_label,
            kind="FollowupState",
            domain=domain,
            source="rodc_followup_chain",
            properties={
                "rodc_target": rodc_label,
                "stage": "forge_golden_ticket",
            },
        )

        chain = (
            (
                str(node_id),
                cache_ready_id,
                "PrepareRodcCredentialCaching",
                "Prepare RODC credential caching via password-replication-policy changes on the RODC object",
            ),
            (
                cache_ready_id,
                krbtgt_ready_id,
                "ExtractRodcKrbtgtSecret",
                "Extract per-RODC krbtgt material from the compromised RODC",
            ),
            (
                krbtgt_ready_id,
                golden_ticket_id,
                "ForgeRodcGoldenTicket",
                "Forge a reusable RODC golden ticket from recovered per-RODC krbtgt material",
            ),
            (
                golden_ticket_id,
                domain_node_id,
                "KerberosKeyList",
                "Use the forged RODC golden ticket to retrieve Key List data from a writable domain controller",
            ),
        )

        for from_id, to_id, relation, reason in chain:
            before_count = len(
                graph.get("edges") if isinstance(graph.get("edges"), list) else []
            )
            upsert_edge(
                graph,
                index=edge_index,
                from_id=from_id,
                to_id=to_id,
                relation=relation,
                edge_type="rodc_followup",
                status="theoretical",
                notes={
                    "source": "rodc_followup_chain",
                    "rodc_target": rodc_label,
                    "reason": reason,
                },
            )
            after_count = len(
                graph.get("edges") if isinstance(graph.get("edges"), list) else []
            )
            if after_count > before_count:
                created += 1
    return created


def _inject_runtime_recursive_memberof_edges(
    shell: object,
    *,
    domain: str,
    runtime_graph: dict[str, Any],
    principal_node_ids: set[str],
    skip_tier0_principals: bool = True,
) -> int:
    """Inject ephemeral `MemberOf` edges for principals into `runtime_graph`.

    This is used to "stitch" graph paths that transition from a User/Computer
    into a Group-originating path without persisting memberships into the
    attack graph on disk.
    """
    nodes_map = (
        runtime_graph.get("nodes")
        if isinstance(runtime_graph.get("nodes"), dict)
        else {}
    )
    edges = (
        runtime_graph.get("edges")
        if isinstance(runtime_graph.get("edges"), list)
        else []
    )
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return 0

    existing: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "") != "MemberOf":
            continue
        existing.add((str(edge.get("from") or ""), str(edge.get("to") or "")))

    injected = 0
    cache: dict[str, list[str]] = {}

    def _ensure_group_node_id(group: str) -> str | None:
        """Ensure a group node exists in the runtime graph and return its node id.

        This is best-effort and prefers:
        1) An existing node in the attack graph matching the group label.
        2) A BloodHound-backed group node (objectid present) when available.
        3) A synthetic `GROUP@DOMAIN` node as a last resort.
        """
        group_clean = str(group or "").strip()
        if not group_clean:
            return None

        existing_id = _find_node_id_by_label(runtime_graph, group_clean)
        if existing_id:
            return existing_id

        try:
            node_record = _resolve_bloodhound_principal_node(
                shell,
                domain,
                group_clean,
                entry_kind="group",
                graph=None,
                lookup_name=_extract_group_name_from_bh(group_clean),
            )
            if isinstance(node_record, dict):
                upsert_nodes(runtime_graph, [node_record])
                return _node_id(node_record)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

        # Last resort: create a synthetic group node so at least the stitching works.
        return _ensure_group_node_for_domain(
            runtime_graph, domain=domain, group_name=group_clean
        )

    for node_id in sorted(principal_node_ids):
        node = nodes_map.get(node_id)
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer", "Group"}:
            continue
        if skip_tier0_principals and _node_is_tier0(node):
            continue

        cache_key = ""
        groups: list[str] | None = None
        if kind in {"User", "Computer"}:
            sam = _principal_samaccountname_for_group_lookup(node)
            if not sam:
                continue
            principal_domain = _extract_domain_from_node(node, fallback_domain=domain)
            cache_key = f"{kind}:{principal_domain}:{sam.lower()}"
            groups = cache.get(cache_key)
            if groups is None:
                groups = _attack_path_get_recursive_groups(
                    shell, domain=principal_domain, samaccountname=sam
                )
                cache[cache_key] = groups
        else:
            group_label = _principal_label_for_group_lookup(node)
            if not group_label:
                continue
            group_domain = _extract_domain_from_node(node, fallback_domain=domain)
            cache_key = f"{kind}:{group_domain}:{group_label.lower()}"
            groups = cache.get(cache_key)
            if groups is None:
                groups = _attack_path_get_recursive_groups_for_group(
                    shell, domain=group_domain, group_name=group_label
                )
                cache[cache_key] = groups

        if not groups:
            continue

        for group in groups:
            gid = _ensure_group_node_id(group)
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
                    "first_seen": _utc_now_iso(),
                    "last_seen": _utc_now_iso(),
                }
            )
            existing.add(key)
            injected += 1

    return injected


def _status_rank(status: str) -> int:
    value = (status or "discovered").strip().lower()
    if value == "blocked":
        return 1
    if value == "unsupported":
        return 1
    if value == "unavailable":
        return 1
    if value in {"attempted", "failed", "error"}:
        return 2
    if value == "success":
        return 3
    return 0


def _graph_path(shell: object, domain: str) -> str:
    workspace_cwd = resolve_workspace_cwd(shell)
    domains_dir = getattr(shell, "domains_dir", "domains")
    return domain_subpath(workspace_cwd, domains_dir, domain, "attack_graph.json")


def load_merged_attack_graph(shell: object, domains: list[str]) -> dict[str, Any]:
    """Load and merge attack graphs for multiple domains into one unified graph.

    Nodes are already namespaced as NAME@DOMAIN so there are no key collisions.
    The merged graph is ephemeral (not persisted) and is used only for cross-domain
    path computation.

    Args:
        shell: Shell or workspace context used to resolve graph file paths.
        domains: Ordered list of domain names whose attack graphs will be merged.

    Returns:
        Unified attack graph dict with keys ``schema_version``, ``nodes``,
        ``edges``, and ``_merged_domains``. Edges are deduplicated by the SAME
        identity ``upsert_edge`` uses — ``(from, relation, to, share_identity)`` —
        so a cross-domain edge persisted in one domain and its foreign-endpoint
        twin in another collapse to one, without flattening distinct edges that
        merely share a ``kind``.
    """
    merged: dict[str, Any] = {
        "schema_version": ATTACK_GRAPH_SCHEMA_VERSION,
        "nodes": {},
        "edges": [],
        "_merged_domains": list(domains),
    }
    seen_edge_keys: set[tuple[str, str, str, str]] = set()

    # Re-key every node to a GLOBALLY-unique id (the canonical ``NAME@DOMAIN``
    # label; see ``_merged_node_global_id``). Two resolution maps are built so
    # edges remap correctly EVEN when a cross-domain edge in domain A references a
    # foreign node by an id/SID that only exists in domain B's file:
    #   * ``local_to_global[domain]`` — that domain's own ``local_id -> global_id``.
    #   * ``sid_to_global`` — a GLOBAL ``objectId/SID -> global_id`` index, so a
    #     foreign edge that references a node by its ``name:<SID>`` local id or a
    #     bare SID resolves to the foreign node's label-based global id even though
    #     the label-based re-key made the two ids differ.
    per_domain_local_to_global: dict[str, dict[str, str]] = {}
    sid_to_global: dict[str, str] = {}
    per_domain_graphs: dict[str, dict[str, Any]] = {}

    # Pass 1 — nodes.
    for domain in domains:
        graph = load_attack_graph(shell, domain)
        per_domain_graphs[domain] = graph
        raw_nodes = graph.get("nodes")
        raw_nodes = raw_nodes if isinstance(raw_nodes, dict) else {}
        local_to_global: dict[str, str] = {}
        per_domain_local_to_global[domain] = local_to_global
        for local_id, node_data in raw_nodes.items():
            global_id = _merged_node_global_id(
                node_data, domain=domain, local_id=local_id
            )
            local_to_global[local_id] = global_id
            object_id = _merged_node_object_id(node_data)
            if object_id and object_id not in sid_to_global:
                # First (primary-domain-first) real node keyed by this SID wins the
                # global index; a per-domain BUILTIN SID (label-keyed, distinct
                # global ids) never lands here because two ADMINISTRATORS@<dom>
                # share the SID — only the first is indexed, and edges referencing
                # that SID from ANOTHER domain resolve via the local map first (see
                # the remap order below), so BUILTIN edges never cross domains.
                sid_to_global[object_id] = global_id
            # Primary domain is ordered first, so its node wins on any real
            # (same-label) collision; a stand-in endpoint is overwritten by the
            # real foreign node it merges onto.
            merged["nodes"].setdefault(global_id, node_data)
            if not isinstance(merged["nodes"].get(global_id), dict) or bool(
                (merged["nodes"][global_id].get("properties") or {}).get(
                    "cross_domain_endpoint"
                )
            ):
                # A previously-inserted stand-in must yield to a real node.
                merged["nodes"][global_id] = node_data

    # Pass 2 — edges. Remap endpoints to the global ids and deduplicate by the
    # upsert identity so we neither drop a distinct edge nor duplicate a
    # cross-domain edge and its foreign twin. A reference is resolved LOCAL-first
    # (the edge's own domain), then via the global SID index (a cross-domain
    # reference to a foreign node whose id lives only in the other domain's file).
    for domain in domains:
        graph = per_domain_graphs[domain]
        local_to_global = per_domain_local_to_global[domain]
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            from_local = str(edge.get("from") or edge.get("source") or "")
            to_local = str(edge.get("to") or edge.get("target") or "")
            from_global = _resolve_merged_endpoint(
                from_local, local_to_global, sid_to_global
            )
            to_global = _resolve_merged_endpoint(
                to_local, local_to_global, sid_to_global
            )
            relation = _normalize_relation(str(edge.get("relation") or ""))
            key = (
                from_global,
                relation,
                to_global,
                _edge_share_identity(relation, edge.get("notes")),
            )
            if key in seen_edge_keys:
                continue
            seen_edge_keys.add(key)
            remapped = dict(edge)
            remapped["from"] = from_global
            remapped["to"] = to_global
            merged["edges"].append(remapped)

    return merged


def _merged_node_object_id(node: dict[str, Any]) -> str:
    """Return a node's objectId/SID (top-level or under ``properties``), upper-cased."""
    object_id = str(node.get("objectId") or node.get("objectid") or "").strip()
    if not object_id:
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        object_id = str(props.get("objectid") or "").strip()
    return object_id.upper()


def _resolve_merged_endpoint(
    reference: str,
    local_to_global: dict[str, str],
    sid_to_global: dict[str, str],
) -> str:
    """Resolve an edge endpoint reference to its merged-graph global id.

    LOCAL-first (the edge's own domain map — so a per-domain BUILTIN SID edge stays
    within its domain), then the global SID index (a cross-domain edge that
    references a foreign node by its ``name:<SID>`` local id or a bare SID, when
    that node's node-entry lives only in the other domain's file), then the raw
    reference unchanged.
    """
    if reference in local_to_global:
        return local_to_global[reference]
    ref_upper = reference.upper()
    # A ``name:<SID>`` local-id reference to a foreign node → index by the SID.
    sid = ref_upper[len("NAME:") :] if ref_upper.startswith("NAME:") else ref_upper
    if sid in sid_to_global:
        return sid_to_global[sid]
    return reference


def _merged_node_global_id(node: dict[str, Any], *, domain: str, local_id: str) -> str:
    """Return a globally-unique merged-graph node id.

    Identity is the canonical ``NAME@DOMAIN`` label, NOT the bare objectId/SID.
    This is decisive for two node classes the bare-SID key got wrong:

    * **Per-domain BUILTIN groups.** ``BUILTIN\\Administrators`` is
      ``S-1-5-32-544`` in EVERY domain; keying by that shared SID FUSED
      ``ADMINISTRATORS@ESSOS`` / ``@NORTH`` / ``@SEVENKINGDOMS`` into one node and
      hung all three domains' ``DCSync`` edges off it — inventing false
      cross-domain compromise paths (a DA of forest A "DCSyncing" forest B). The
      ``@DOMAIN`` suffix in the label keeps them SEPARATE.
    * **Foreign-endpoint stand-ins.** A collector stand-in and the real
      SID-keyed node for the same account carry the SAME ``NAME@DOMAIN`` label,
      so keying by label correctly MERGES them into one.

    Genuinely-global well-known principals (``Everyone@WELLKNOWN`` = ``S-1-1-0``,
    ``Authenticated Users@WELLKNOWN`` = ``S-1-5-11``) carry a domain-agnostic
    ``@WELLKNOWN`` label that is identical across domains, so keying by label
    correctly FUSES them into one shared node.

    Resolution order:
        1. A canonical ``NAME@DOMAIN`` / ``@WELLKNOWN`` label (has ``@``) — the
           domain-qualified label distinguishes per-domain objects and unifies
           genuinely-global and real/stand-in pairs.
        2. Otherwise the globally-unique objectId/SID — used for container-class
           objects (Container/GPO/OU/Domain) whose canonical label is a bare name
           or a GUID that repeats across domains (e.g. the Default Domain Policy
           GUID); their objectId is a domain-unique GUID/domain-SID, never a
           shared well-known SID (those always carry an ``@``-qualified label and
           take slot 1), so this never re-introduces the cross-domain fusion.
        3. Otherwise a non-``@`` label, domain-namespaced so an ambiguous shared
           label cannot fuse across domains.
        4. Otherwise the domain-prefixed local id.
    """
    label = _canonical_node_label(node)
    if label and label not in {"N/A", ""} and "@" in label:
        return f"label:{label.upper()}"
    object_id = _merged_node_object_id(node)
    if object_id:
        return f"name:{object_id}"
    if label and label not in {"N/A", ""}:
        return f"{str(domain or '').strip().upper()}::label:{label.upper()}"
    return f"{str(domain or '').strip().upper()}::{local_id}"


def list_domains_with_attack_graph(shell: object) -> list[str]:
    """List every workspace domain that has a graph (a store or an ``attack_graph.json``).

    Scans ``<workspace>/<domains_dir>/*/attack_graph.json`` so path computation
    can decide whether to merge (more than one domain graph) or run single-domain.

    Returns:
        Sorted domain names (directory names) that carry an attack graph.
    """
    workspace_cwd = resolve_workspace_cwd(shell)
    if not workspace_cwd:
        return []
    domains_dir = getattr(shell, "domains_dir", "domains")
    root = os.path.join(workspace_cwd, domains_dir)
    if not os.path.isdir(root):
        return []
    from adscan_core.graph_store import graph_store_exists  # noqa: PLC0415

    found: list[str] = []
    try:
        for entry in os.listdir(root):
            domain_dir = os.path.join(root, entry)
            graph_file = os.path.join(domain_dir, "attack_graph.json")
            # A domain whose graph lives in a store counts before its first export.
            if os.path.isfile(graph_file) or graph_store_exists(domain_dir):
                found.append(entry)
    except OSError:
        return []
    return sorted(found)


def _order_domains(domains: list[str], *, primary: str) -> list[str]:
    """Return ``domains`` with ``primary`` first, so the merged graph's primary
    domain wins on any node-label collision during the merge."""
    primary_norm = str(primary or "").strip().lower()
    ordered = [d for d in domains if str(d).strip().lower() == primary_norm]
    ordered += [d for d in domains if str(d).strip().lower() != primary_norm]
    return ordered


def _load_attack_graph_for_paths(shell: object, domain: str) -> dict[str, Any]:
    """Load the graph the DFS should run over for ``domain``.

    When the workspace has MORE THAN ONE domain graph, return the MERGED graph of
    all of them (primary ``domain`` first) so a persisted cross-domain edge lets
    the DFS cross the boundary — this is the single, always-on compute path (no
    caller-selected merge mode). When there is exactly one domain graph, return
    it unchanged, so single-domain runs stay byte-identical.
    """
    domains_with_graph = list_domains_with_attack_graph(shell)
    if len(domains_with_graph) > 1:
        return load_merged_attack_graph(
            shell, _order_domains(domains_with_graph, primary=domain)
        )
    return load_attack_graph(shell, domain)


def _enrich_foreign_dc_nodes(shell: object, domain: str, graph: dict[str, Any]) -> None:
    """Back-fill writable-DC markers on pivot-discovered DC nodes from inventory.

    Thin shell-aware wrapper over
    :func:`attack_graph_core.enrich_foreign_dc_nodes_from_inventory`: it reads the
    live ``shell.domains_data`` (which holds every trusted domain's DC inventory
    from trust enumeration) and enriches ``graph`` IN PLACE, in memory only. This
    is what lets the F6 direct-DCSync overlay couple a cross-forest compromised DC
    (e.g. ``dc02.darkzero.ext`` reached via an MSSQL linked-server pivot) to its
    own trusted domain node. Best-effort — never raises into the load path.
    """
    try:
        domains_data = getattr(shell, "domains_data", None)
        if not isinstance(domains_data, dict) or not domains_data:
            return
        changed = attack_graph_core.enrich_foreign_dc_nodes_from_inventory(
            graph, domains_data
        )
        if changed:
            print_info_debug(
                f"[attack_graph] back-filled foreign DC role markers in "
                f"{mark_sensitive(domain, 'domain')} attack graph (in-memory)."
            )
        # Couple the cross-forest TGT-delegation escalation AFTER DC enrichment so
        # any synthetic trusted-domain node it needs already exists. Adds a derived
        # escalation edge (compromised trusted domain -> trusting domain) only when
        # the trust actually carries CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION.
        coupled = attack_graph_core.couple_cross_org_tgt_delegation_edges(
            graph, domains_data
        )
        if coupled:
            print_info_debug(
                f"[attack_graph] coupled cross-forest TGT-delegation escalation edge "
                f"in {mark_sensitive(domain, 'domain')} attack graph (in-memory)."
            )
        # Same-forest child->parent RaiseChild escalation edge (intra-forest
        # analogue of the cross-org coupling); only when a WITHIN_FOREST trust to a
        # known parent exists and both domain nodes are present.
        coupled_rc = attack_graph_core.couple_raise_child_edges(graph, domains_data)
        if coupled_rc:
            print_info_debug(
                f"[attack_graph] coupled child->parent RaiseChild escalation edge "
                f"in {mark_sensitive(domain, 'domain')} attack graph (in-memory)."
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def load_attack_graph(shell: object, domain: str) -> dict[str, Any]:
    """The attack graph of ``domain`` for this session.

    With a store (``graph_runtime``): the graph built from it, memoised on
    ``(store.generation(), context.fingerprint())``; runtime writes patch it in
    place, so a load after a status change costs nothing. Without one (a
    14.0.x workspace, a frozen recheck, a domain not collected yet): the
    ``attack_graph.json`` file, format 1 or 2, read and prepared in memory and
    memoised on its mtime. The read path NEVER writes: no file, no store.
    """
    # A "what if" simulation (the remediation planner) injects the graph it built
    # under a suppression plan, so the canonical listing runs over the simulated
    # directory without touching the workspace files (spec § 5.2 item 6). Only for
    # the simulated domain; any other domain of a multi-domain merge reads real.
    simulated = simulation_graph_for(domain)
    if simulated is not None:
        return simulated

    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    try:
        # Inside a runtime writer (``graph_runtime.runtime_writer``) the graph
        # handed out is the recorded one: what the writer changes is an op.
        built = graph_runtime.scoped_graph(shell, domain)
        if built is None:
            built = graph_runtime.live_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001 - an unreadable store falls back to the file
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        built = None
    if built is not None:
        return built
    return _load_attack_graph_file_memoised(shell, domain)


def _load_attack_graph_file_memoised(shell: object, domain: str) -> dict[str, Any]:
    """The store-less read path, epoch-memoised on the file's mtime.

    During the per-path readiness pass this is called thousands of times for
    the same unchanged graph; the memo returns the already-parsed, already-
    enriched object for a ``(domain, path, mtime epoch)`` without touching
    disk.
    """
    if not _LOAD_ATTACK_GRAPH_MEMO_ENABLED:
        return _load_and_prepare_attack_graph(shell, domain)

    domain_key = str(domain or "").strip().lower()
    try:
        path = _graph_path(shell, domain)
        # Only memoize when the graph file EXISTS: the file-absent branch returns a
        # fresh empty dict, which a caller may mutate before its first write, so
        # caching it would leak that scaffold across unrelated domains/workspaces.
        if not os.path.exists(path):
            return _load_and_prepare_attack_graph(shell, domain)
        epoch = _file_epoch_fingerprint(shell, domain)
    except Exception:  # noqa: BLE001 — never fail a load over the memo key
        return _load_and_prepare_attack_graph(shell, domain)

    memo_key = (domain_key, path, epoch)
    cached = _LOAD_ATTACK_GRAPH_MEMO.get(memo_key)
    if cached is not None:
        _LOAD_ATTACK_GRAPH_MEMO.move_to_end(memo_key)
        return cached

    data = _load_and_prepare_attack_graph(shell, domain)
    _LOAD_ATTACK_GRAPH_MEMO[memo_key] = data
    _LOAD_ATTACK_GRAPH_MEMO.move_to_end(memo_key)
    while len(_LOAD_ATTACK_GRAPH_MEMO) > _LOAD_ATTACK_GRAPH_MEMO_MAX_ENTRIES:
        _LOAD_ATTACK_GRAPH_MEMO.popitem(last=False)
    return data


def _domain_data_for(shell: object, domain: str) -> dict[str, Any] | None:
    """Return ``domains_data[<domain>]`` for *shell*, or ``None``.

    Read-only accessor for load-time enrichments that want the domain's recorded
    facts (today: pinning a DC-targeted privileged-group escalation to the
    recorded primary controller). Never raises — a shell without domains_data is
    a legitimate caller and the enrichment degrades.
    """
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    entry = domains_data.get(domain)
    return entry if isinstance(entry, dict) else None


def _empty_attack_graph(domain: str) -> dict[str, Any]:
    return {
        "schema_version": ATTACK_GRAPH_SCHEMA_VERSION,
        "domain": domain,
        "generated_at": _utc_now_iso(),
        "maintenance": {
            "normalization": _maintenance_key(_ATTACK_GRAPH_MAINTENANCE_VERSION),
            "bh_ce_synced": True,  # New graphs sync edges in real-time; no migration needed.
        },
        "nodes": {},
        "edges": [],
    }


def _load_and_prepare_attack_graph(shell: object, domain: str) -> dict[str, Any]:
    """Read ``domain``'s ``attack_graph.json`` (no store), or an empty graph."""
    path = _graph_path(shell, domain)
    if os.path.exists(path):
        data = read_attack_graph_file(shell, domain, path)
        if data is not None:
            return data
    return _empty_attack_graph(domain)


def read_attack_graph_file(
    shell: object, domain: str, path: str, *, retain_secrets: bool = False
) -> dict[str, Any] | None:
    """Read and prepare an ``attack_graph.json`` in memory. Never writes it.

    Formats 1.0 (migrated), 1.1 to 1.x and 2.x. Recovered secrets an old file
    carries inline are replaced by references in memory and their values are
    kept in the workspace's secret sidecar (so a step can still resolve one);
    on a frozen workspace nothing is written and the references carry no
    fingerprint (``retain_secrets`` forces the retention: the store import). A format-1 edge's baked
    ``knowledge`` is dropped (readers render it from the catalog). The
    maintenance passes, the foreign-DC enrichment and the backfills run in
    memory on every read, as the build does for a store.

    Returns:
        The prepared graph, or ``None`` when the file is not a readable graph.
    """
    # A 14.0.x file is read whole (one C call the guard cannot interrupt), so
    # the read is refused up front when it does not fit; the boundary declares
    # it as a graph-build stop and the reader gets no graph.
    from adscan_internal.services.graph_runtime_memory import (  # noqa: PLC0415
        load_graph_file_bounded,
    )

    loaded, data = load_graph_file_bounded(shell, domain, path, loader=load_graph_file)
    if not loaded:
        return None
    if not isinstance(data, dict):
        return None
    from adscan_core.workspace_freeze import write_blocked  # noqa: PLC0415

    if retain_secrets or not write_blocked(path):
        # The values an old file carries inline are retained in the secret
        # sidecar (not in the graph): an attack step that reuses one resolves it
        # from there. The graph file itself is never rewritten here.
        redact_graph_for_persist(shell, domain, data)
    else:
        from adscan_core import graph_secret_refs as _refs  # noqa: PLC0415
        from adscan_internal.services.graph_secret_store import (  # noqa: PLC0415
            fingerprint_key_for,
        )

        try:
            key = fingerprint_key_for(shell, create=False)
        except Exception:  # noqa: BLE001 - no key: references carry no fingerprint
            key = None
        _refs.redact_graph_secrets(data, key=key, domain=domain)
    schema_version = str(data.get("schema_version") or "")
    if schema_version == "1.0":
        migrated = _migrate_attack_graph(data)
        if not migrated:
            return None
        data = migrated
        maintenance = _get_attack_graph_maintenance_state(data)
        maintenance["normalization"] = ""
        schema_version = ATTACK_GRAPH_SCHEMA_VERSION
    readable_major = marker_major("attack_graph", schema_version)
    if readable_major is None:
        return None
    # Formats 1.1 to 1.x and 2.x load as they are. Schema 1.1 predates the
    # top-level edge ``kind``: it is backfilled in memory.
    if readable_major == 1:
        attack_graph_core.drop_format1_edge_knowledge(data)
        edges_list = data.get("edges")
        if isinstance(edges_list, list):
            for _edge in edges_list:
                if isinstance(_edge, dict) and not _edge.get("kind"):
                    _edge["kind"] = classify_edge_kind(str(_edge.get("relation") or "")).value
    maintenance = _get_attack_graph_maintenance_state(data)
    maintenance_target = _maintenance_key(_ATTACK_GRAPH_MAINTENANCE_VERSION)
    maintenance_version = str(maintenance.get("normalization") or "").strip()
    snapshot = _load_membership_snapshot(shell, domain)
    if maintenance_version != maintenance_target:
        # Historical graphs may contain duplicate nodes (same label, different
        # IDs) and older label/kind conventions; normalised in memory (the read
        # path never rewrites the file).
        _repair_duplicate_nodes_by_label(data)
        _normalize_user_computer_labels(data)
        _normalize_domain_labels(data)
        _normalize_principal_kinds_from_snapshot(data, snapshot)
        _refresh_attack_graph_edge_metadata(data)
        _compact_local_reuse_edge_notes(data)
        maintenance["normalization"] = maintenance_target
    _apply_recursive_target_priority_overrides(data, snapshot, domain=domain)
    # Depends on live domains_data, so it cannot be a version-gated pass:
    # back-fill the writable-DC role marker on a foreign DC node and synthesize
    # the trusted domain's Domain node, then the privilege-tier stamp and the
    # privileged-group escalation edges (after the label normalisation, since
    # the escalation target is resolved from the domain NODE).
    _enrich_foreign_dc_nodes(shell, domain, data)
    attack_graph_core._backfill_privilege_tier(data)
    attack_graph_core._backfill_privileged_group_escalations(
        data, _domain_data_for(shell, domain)
    )
    # An older file carries the choke-point verdict of the build that wrote it;
    # re-derived in memory from the one definition, after the tier backfill.
    restamp_choke_point_notes(data)
    return data


def _migrate_attack_graph(graph: dict[str, Any]) -> dict[str, Any] | None:
    """Migrate older attack graph schema versions to the current version."""
    edge_index = EdgeUpsertIndex()
    nodes_map = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return None

    id_map: dict[str, str] = {}
    new_nodes: dict[str, Any] = {}

    for old_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        # Ensure the record contains expected keys for our canonicalisers.
        node_record: dict[str, Any] = dict(node)
        node_record.setdefault(
            "label", node.get("label") or node.get("name") or str(old_id)
        )
        node_record.setdefault(
            "kind", node.get("kind") or node.get("type") or "Unknown"
        )
        node_record.setdefault(
            "properties",
            node.get("properties") if isinstance(node.get("properties"), dict) else {},
        )

        new_id = _node_id(node_record)
        id_map[str(old_id)] = new_id

        existing = new_nodes.get(new_id)
        merged = existing if isinstance(existing, dict) else {}
        merged.update(node_record)
        merged["id"] = new_id
        merged["label"] = _canonical_node_label(node_record)
        merged["kind"] = _node_kind(node_record)
        merged["is_high_value"] = bool(
            merged.get("is_high_value")
        ) or _node_is_effectively_high_value(node_record)

        new_nodes[new_id] = merged

    new_edges: list[dict[str, Any]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        from_old = str(edge.get("from") or "")
        to_old = str(edge.get("to") or "")
        relation = str(edge.get("relation") or "")
        if not from_old or not to_old or not relation:
            continue
        from_new = id_map.get(from_old, from_old)
        to_new = id_map.get(to_old, to_old)
        edge_type = str(edge.get("edge_type") or "runtime")
        status = str(edge.get("status") or "discovered")
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}

        migrated_entry = upsert_edge(
            {"nodes": new_nodes, "edges": new_edges},
            index=edge_index,
            from_id=from_new,
            to_id=to_new,
            relation=relation,
            edge_type=edge_type,
            status=status,
            notes=notes,
        )
        if migrated_entry:
            # Preserve timestamps when present
            for key in ("first_seen", "last_seen"):
                if key in edge and key not in migrated_entry:
                    migrated_entry[key] = edge[key]

    migrated: dict[str, Any] = {
        "schema_version": ATTACK_GRAPH_SCHEMA_VERSION,
        "domain": graph.get("domain") or "",
        "generated_at": _utc_now_iso(),
        "nodes": new_nodes,
        "edges": new_edges,
    }
    return migrated


def _refresh_attack_graph_edge_metadata(graph: dict[str, Any]) -> int:
    """Ensure category/vuln_key metadata is present for every edge."""
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return 0
    changed = 0
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip()
        if not relation:
            continue
        category, vuln_key = _classify_edge_relation(relation)
        if "discovered_at" not in edge:
            first_seen = edge.get("first_seen")
            edge["discovered_at"] = first_seen or _utc_now_iso()
            changed += 1
        if edge.get("category") != category or edge.get("vuln_key") != vuln_key:
            edge["category"] = category
            edge["vuln_key"] = vuln_key
            changed += 1
    return changed


def _compact_local_reuse_edge_notes(graph: dict[str, Any]) -> int:
    """Drop bulky duplicated LocalAdminPassReuse note payloads.

    Legacy runs may store full host/node arrays in every edge note. This
    dramatically increases attack_graph.json size in large environments.
    """
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return 0
    changed = 0
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip().lower() != "localadminpassreuse":
            continue
        notes = edge.get("notes")
        if not isinstance(notes, dict):
            continue
        if any(key in notes for key in ("confirmed_hosts", "confirmed_node_ids")):
            # Replaced, never mutated: a notes object may be shared between edges.
            edge["notes"] = {
                key: value
                for key, value in notes.items()
                if key not in ("confirmed_hosts", "confirmed_node_ids")
            }
            changed += 1
    return changed


def _policy_blocked_edge_notes(
    graph: dict[str, Any],
    *,
    relation: str,
    to_id: str,
    support: "RelationSupport",
) -> dict[str, Any]:
    """Return the notes marker for a ``policy_blocked`` graph edge.

    EVERY hard-refused safety abstention — a destructive reset
    (ForceChangePassword against a computer/machine account) OR a disruptive
    technique (Zerologon, NoPac, PrintNightmare, DNSAdmins abuse) — is routed
    through the single :func:`classify_destructive` classifier and stamped
    ``blocked_kind="dangerous_destructive"`` plus a client-safe reason, so the
    client-facing render places all of them in the "Not executed for safety"
    bucket. Only a policy_blocked step that is NOT hard-blocked (e.g. the
    opt-in-only ForceChangePassword on a user) keeps ``blocked_kind="dangerous"``.
    Only the notes are enriched — the ``blocked`` status token is unaffected.
    """
    from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
        classify_destructive,
        safety_abstention_notes,
    )

    nodes = graph.get("nodes")
    target_node = (
        nodes.get(str(to_id or "").strip()) if isinstance(nodes, dict) else None
    )
    target_kind = (
        str(target_node.get("kind") or "").strip().lower()
        if isinstance(target_node, dict)
        else ""
    )
    node_for_policy = target_node if isinstance(target_node, dict) else None
    verdict = classify_destructive(relation, target_kind, target=node_for_policy)
    if verdict.hard_blocked:
        # Both keys carry the SAME authored, client-facing sentence — never
        # ``support.reason``, which is the catalog's engineering-register note
        # and must not reach a deliverable. ``safety_abstention_notes`` also
        # records the protected-account class of a refused password reset, so
        # the report describes the disruption to THAT account.
        notes = dict(
            safety_abstention_notes(relation, target_kind, target=node_for_policy)
            or {}
        )
        notes.setdefault("blocked_kind", "dangerous_destructive")
        notes.setdefault("reason", verdict.client_safe_reason)
        notes.setdefault("client_safe_reason", verdict.client_safe_reason)
        notes["exec_support"] = "policy_blocked"
        return notes
    # Opt-in-only (not hard-blocked). ``support.reason`` is the catalog's
    # engineering-register note, so the authored client-facing sentence from the
    # classifier is stamped alongside it — the deliverable renders
    # ``client_safe_reason`` and never the internal note.
    return {
        "blocked_kind": "dangerous",
        "reason": support.reason,
        "client_safe_reason": verdict.client_safe_reason,
        "exec_support": "policy_blocked",
    }


def _classify_edge_execution_support(
    graph: dict[str, Any],
    *,
    relation: str,
    to_id: str,
) -> RelationSupport:
    """Return support classification for one persisted graph edge.

    Most relations are classified purely by relation name. Some disruptive ACL
    actions need graph-aware target policy checks so that dangerous paths are
    blocked before execution.
    """
    base_support = classify_relation_support(relation)
    nodes = graph.get("nodes")
    target_node = (
        nodes.get(str(to_id or "").strip()) if isinstance(nodes, dict) else None
    )
    target_kind = (
        str(target_node.get("kind") or "").strip().lower()
        if isinstance(target_node, dict)
        else ""
    )
    if (
        normalize_execution_relation(relation) == "writeaccountrestrictions"
        and target_kind == "computer"
    ):
        return RelationSupport(
            kind="supported",
            reason="ACL/ACE abuse (WriteAccountRestrictions -> RBCD on computer)",
            compromise_semantics=base_support.compromise_semantics,
            compromise_effort=base_support.compromise_effort,
        )
    # Safety hard-block: a password reset (ForceChangePassword, or
    # AllExtendedRights on a user) against an account a running system depends
    # on: ANY computer account (not just Tier Zero DCs/RODCs), krbtgt and the
    # per-RODC krbtgt accounts, a managed service account, an Entra ID sync
    # account. Routed through the destructive-action SSOT with the target NODE,
    # so the classifier reads its SID / object class / account type, and the
    # graph classification, the display and the executor stay aligned.
    from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
        classify_destructive,
    )

    if normalize_execution_relation(relation) in {
        "forcechangepassword",
        "allextendedrights",
    }:
        destructive_verdict = classify_destructive(
            relation,
            target_kind,
            target=target_node if isinstance(target_node, dict) else None,
        )
        if destructive_verdict.hard_blocked:
            return RelationSupport(
                kind="policy_blocked",
                reason=destructive_verdict.client_safe_reason,
                compromise_semantics=base_support.compromise_semantics,
                compromise_effort=base_support.compromise_effort,
            )
    return base_support


def _desired_exec_support_state(
    graph: dict[str, Any],
    *,
    relation: str,
    to_id: str,
) -> tuple[str, dict[str, Any]]:
    """Return the ``(status, notes)`` the execution-support classifier wants.

    The one definition of "can ADscan run this relation, and if not, why" that
    the persistence seam and the version reconcile both apply, so a graph saved
    in the session that discovered an edge and the same graph reopened later
    cannot disagree about it.
    """
    support = _classify_edge_execution_support(graph, relation=relation, to_id=to_id)
    version = getattr(telemetry, "VERSION", "unknown")
    notes: dict[str, Any] = {
        "exec_support": support.kind,
        "exec_support_version": version,
    }
    if support.kind == "policy_blocked":
        notes.update(
            _policy_blocked_edge_notes(
                graph, relation=relation, to_id=to_id, support=support
            )
        )
        return "blocked", notes
    if support.kind == "unsupported":
        notes.update(
            {
                "blocked_kind": "unsupported",
                "reason": support.reason,
                "exec_support": "unsupported",
            }
        )
        return "unsupported", notes
    return "discovered", notes


#: Statuses that mean "nothing has been decided about this edge yet", so the
#: persistence seam may stamp the execution-support verdict over them.
#: ``theoretical`` is here because it is a PATH display token that raw builders
#: borrowed as an edge placeholder — the reconcile has always overwritten it, and
#: an edge left on it reads to the client as a live, runnable avenue.
#: Everything else — ``success`` / ``attempted`` / ``failed`` / ``error`` /
#: ``unavailable`` (execution outcomes), ``closed_by_configuration`` (the client's
#: own hardening) and a safety ``blocked`` — is a verdict the seam must never
#: touch.
_UNDECIDED_EDGE_STATUSES: frozenset[str] = frozenset({"", "discovered", "theoretical"})


def classify_graph_edges(graph: dict[str, Any], *, edges: Iterable[Any] | None = None) -> int:
    """Give every edge the classification the canonical writer would have given it.

    Classification is a property of *persisting* the document, not of whichever
    writer happened to build the edge. :func:`upsert_edge` classifies what it
    creates, but a writer that appends a dict to ``graph["edges"]`` directly does
    not — and two of them (the CVE scanner's derived-edge inserter and the NTLMv1
    relay builder) shipped noPac, PrintNightmare and the whole NTLMv1 family with
    no ``category`` and no execution-support verdict. The finding derivation
    filters on ``category == "exploitation"``, so it never saw them at all;
    ``CrackNTLMv1`` additionally sat on its builder's ``theoretical`` placeholder,
    which reads as a live avenue when the technique has no crack backend at all.
    Running both stamps here means no writer can persist a half-classified edge.

    Two stamps, with different rules:

    * ``category`` / ``vuln_key`` — a pure function of the relation, so it is
      re-derived for EVERY edge on every save and always agrees with the catalog.
      Cheap, and it also corrects a key a since-renamed catalog entry left stale.
    * execution support — applied ONLY to an **exploitation** edge that carries no
      ``exec_support`` note yet AND whose status is still undecided
      (:data:`_UNDECIDED_EDGE_STATUSES`). Exploitation is the exact set the
      finding derivation and the exposure gate read, and restricting the stamp to
      it keeps the seam from rewriting the notes of every ``MemberOf`` /
      ``GenericAll`` edge in a large directory. It is one-shot per edge and
      normally does nothing: an edge from ``upsert_edge`` already carries the
      note, and an execution outcome or a configuration close is never overwritten.

    The stamp is deliberately NOT the version reconcile
    (:func:`refresh_attack_graph_execution_support`), which re-evaluates edges
    that ALREADY carry a verdict so an upgraded ADscan can open a technique it
    now supports. That is a version concern and stays on the reopen path; this is
    a persistence concern and only ever fills a blank.

    O(E) over a dict this same call already sorts and serializes, so it costs
    nothing measurable next to the save it is part of — unlike the load-time
    backstop, which is gated precisely because it charges a read-only path for
    the same pass.

    Args:
        graph: The attack graph about to be written.

    Returns:
        How many edges were stamped.

    ``edges`` limits the pass to those edges (the runtime facade re-classifies
    only the edges its pending writes touched); each edge's stamp depends on the
    edge and the node map only, so a subset pass equals the full one on it.
    """
    if edges is None:
        edges = graph.get("edges")
        if not isinstance(edges, list):
            return 0
    edges = list(edges)
    # The one choke-point definition (``compromise_class.is_tier0_entry_step``),
    # re-derived on every edge this seam sees: the verdict reads the final tier
    # stamps, and a stale verdict (or a retired key) from an older build is
    # dropped here.
    changed = restamp_choke_point_notes(graph, edges=edges)
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip()
        if not relation:
            continue
        category, vuln_key = classify_edge_relation(relation)
        if edge.get("category") != category or edge.get("vuln_key") != vuln_key:
            edge["category"] = category
            edge["vuln_key"] = vuln_key
            changed += 1

        if category != "exploitation":
            continue
        notes = edge.get("notes")
        notes = notes if isinstance(notes, dict) else {}
        if notes.get("exec_support"):
            continue
        if (
            str(edge.get("status") or "").strip().lower()
            not in _UNDECIDED_EDGE_STATUSES
        ):
            continue
        desired_status, desired_notes = _desired_exec_support_state(
            graph, relation=relation, to_id=str(edge.get("to") or "")
        )
        edge["status"] = desired_status
        edge["notes"] = {**notes, **desired_notes}
        changed += 1
    return changed


def save_attack_graph(shell: object, domain: str, graph: dict[str, Any]) -> None:
    """Persist a caller-changed graph: the legacy save bridge.

    The graph lives in the domain's store (``graph_runtime``); the file is its
    export. A caller that still loads the graph, changes the dict and saves it
    gets the difference recorded as overlay ops (``origin="legacy_save_bridge"``)
    and the export rewritten: correct for any caller, at the cost of one build,
    which is why runtime writers record through ``graph_runtime`` instead. Only
    callers inside this module remain, their number locked so it can only
    shrink; the bridge leaves with the last of them. Everything a
    persisted graph must be true of (edge classification, the Tier-0-source
    prune, follow-ups, the AD CS display contract, stable ordering, secret
    redaction, the technique-knowledge root block) is done by the build and the
    write seam, never by the caller. A frozen workspace (a recheck) is never
    written. Locked by ``tests/unit/services/test_graph_runtime_is_the_only_writer.py``.
    """
    from adscan_core.workspace_freeze import write_blocked  # noqa: PLC0415
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    if write_blocked(_graph_path(shell, domain)):
        return
    if graph_runtime.active_recorder(graph) is not None:
        # The graph a runtime writer was handed: every change is already an op.
        return
    caller = ""
    try:
        import sys  # noqa: PLC0415

        frame = sys._getframe(1)  # noqa: SLF001
        caller = f"{frame.f_globals.get('__name__', '')}.{frame.f_code.co_name}"
    except Exception:  # noqa: BLE001 - diagnostics only
        caller = ""
    graph_runtime.record_saved_graph(shell, domain, graph, caller=caller)
    _unlink_attack_paths_disk_cache(shell, domain, reason="graph_saved")


def after_graph_export(
    shell: object, domain: str, path: str, graph: Mapping[str, Any]
) -> None:
    """What follows every export of ``domain``'s graph (``graph_runtime``).

    Records the file and the anonymous scale counters on the session's
    ``domains_data`` (telemetry reads them back without re-reading the file),
    drops the attack-path artifacts derived from the previous file, and
    materialises the graph's exploitation edges as technical findings, so
    ``technical_report.json`` always describes the exported graph. Best-effort:
    never raises into the export.
    """
    try:
        domains_data = getattr(shell, "domains_data", None)
        if isinstance(domains_data, dict):
            domains_data.setdefault(domain, {})["attack_graph_file"] = path
            stats = _compute_ad_scale_stats(dict(graph))
            if stats:
                domains_data[domain]["collection_stats"] = stats
    except Exception:  # noqa: BLE001
        pass
    try:
        # The result caches key on the store generation (or the graph's
        # structure), so nothing stale is reachable; only the artifacts derived
        # from the previous FILE are dropped here, cheaply.
        _invalidate_materialized_attack_path_cache(domain)
        invalidate_attack_path_artifacts(shell, domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    _sync_attack_graph_findings_best_effort(shell, domain, dict(graph))


def _compute_ad_scale_stats(graph: dict[str, Any]) -> dict[str, int]:
    """Count attack-graph nodes by kind + account state for telemetry.

    ANONYMOUS by construction — returns only integer counts, never labels/SIDs.

    ``users`` / ``computers`` count the LIVE directory population and
    ``enabled_users`` / ``enabled_computers`` the ACTIVE one (live AND enabled),
    so neither figure counts an object that was deleted into the Recycle Bin.
    The engagement that surfaced this had deleted accounts standing in a sixth
    of an "enabled users" figure the scan writeup renders verbatim. The deleted
    objects are not discarded: they get their own ``tombstoned_*`` counters, so
    the fact stays reportable instead of being folded into the live population.

    ``enabled`` is fail-open: a node with unknown (``None``) enabled state counts
    as enabled (mirrors ``is_collectable_computer_host``), so ``*_enabled`` is
    "live total minus the explicitly-disabled".

    ``domain_controllers`` counts the live Computer objects the DC-role SSOT
    (:func:`computer_node_role.classify_computer_node_role`) grades writable
    DC or RODC. ``certificate_authorities`` counts the enterprise CA objects
    (``EnterpriseCA`` nodes): they live in the forest's Configuration
    partition, so every domain of one forest reports the same figure.

    ``servers`` / ``workstations`` / ``os_unknown`` (and their ``enabled_``
    twins) split the live computers by ``operatingSystem`` through the tier
    stamp's own rule (:func:`compromise_class.computer_os_kind`); the three add
    up to ``computers``. ``enabled_computers_tier*`` count the enabled computers
    by the STAMPED ``privilege_tier`` (:func:`compromise_class.node_stamped_privilege_tier`,
    never the legacy ``isTierZero``) when membership, role or the computer's own
    attributes placed it there. A computer placed by a right
    (:data:`compromise_class.RIGHT_BASED_TIER_BASES`) counts only in
    ``enabled_computers_tier_by_right``, and one with no stamp only in
    ``enabled_computers_tier_unknown``; the six add up to ``enabled_computers``.
    """
    nodes = graph.get("nodes")
    if isinstance(nodes, dict):
        node_iter = nodes.values()
    elif isinstance(nodes, list):
        node_iter = nodes
    else:
        return {}
    counts: dict[str, int] = {
        "computers": 0,
        "enabled_computers": 0,
        "tombstoned_computers": 0,
        "users": 0,
        "enabled_users": 0,
        "tombstoned_users": 0,
        "groups": 0,
        "ous": 0,
        "gpos": 0,
        "domain_controllers": 0,
        "certificate_authorities": 0,
    }
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        computer_os_kind,
        node_stamped_privilege_tier,
        node_stamped_tier_basis,
        tier_basis_is_right_based,
    )
    from adscan_internal.services.computer_node_role import (  # noqa: PLC0415
        classify_computer_node_role,
    )

    os_keys = {"server": "servers", "workstation": "workstations", "unknown": "os_unknown"}
    for key in os_keys.values():
        counts[key] = 0
        counts[f"enabled_{key}"] = 0
    for key in ("tier0_direct", "tier0_escalation_capable", "tier1", "tier2", "tier_by_right", "tier_unknown"):
        counts[f"enabled_computers_{key}"] = 0

    for node in node_iter:
        if not isinstance(node, dict):
            continue
        kind = str(node.get("kind") or node.get("type") or "")
        enabled = node.get("enabled")
        if enabled is None and isinstance(node.get("properties"), dict):
            enabled = node["properties"].get("enabled")
        tombstoned = is_tombstoned(node)
        if kind == "Computer":
            if tombstoned:
                counts["tombstoned_computers"] += 1
            else:
                counts["computers"] += 1
                props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
                os_key = os_keys[
                    computer_os_kind(
                        props.get("os")
                        or props.get("operatingsystem")
                        or props.get("operatingSystem")
                        or node.get("operatingsystem")
                    )
                ]
                counts[os_key] += 1
                if enabled is not False:
                    counts["enabled_computers"] += 1
                    counts[f"enabled_{os_key}"] += 1
                    tier = node_stamped_privilege_tier(node)
                    if tier is None:
                        counts["enabled_computers_tier_unknown"] += 1
                    elif tier_basis_is_right_based(node_stamped_tier_basis(node)):
                        counts["enabled_computers_tier_by_right"] += 1
                    else:
                        counts[f"enabled_computers_{tier.value}"] += 1
                if classify_computer_node_role(node) is not None:
                    counts["domain_controllers"] += 1
        elif kind == "User":
            if tombstoned:
                counts["tombstoned_users"] += 1
            else:
                counts["users"] += 1
                if enabled is not False:
                    counts["enabled_users"] += 1
        elif kind == "Group":
            if not tombstoned:
                counts["groups"] += 1
        elif kind == "OU":
            counts["ous"] += 1
        elif kind == "GPO":
            counts["gpos"] += 1
        elif kind.lower() == "enterpriseca" and not tombstoned:
            counts["certificate_authorities"] += 1
    return counts


def _sync_attack_graph_findings_best_effort(
    shell: object, domain: str, graph: dict[str, Any]
) -> None:
    """Materialize this graph's exploitation edges as technical findings.

    The derivation lives in the LITE-safe
    :mod:`adscan_internal.services.attack_graph_findings`, so it ships in BOTH
    images and runs on every graph save regardless of tier. It used to be loaded
    through the optional PRO report-service seam, which meant a LITE runtime
    cached it as unavailable and recorded no graph-derived finding at all — do
    not reintroduce an optional-import gate here.

    Best-effort: a failure never breaks the graph save.
    """
    try:
        sync_attack_graph_findings(shell, domain, graph)
    except Exception as exc:  # pragma: no cover - best effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[attack_graph] Failed to sync technical findings: {type(exc).__name__}: {exc}"
        )


def _execution_support_drift(graph: dict[str, Any], *, keep_outcomes: bool) -> dict[str, int]:
    """How many edges a status reset would move, by destination status.

    ``keep_outcomes`` leaves execution outcomes, configuration closes and
    safety abstentions alone (the version reconcile), exactly as the overlay's
    ``reset_statuses`` op does. Read-only.
    """
    from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
        DANGEROUS_DESTRUCTIVE_MARKER,
    )

    counts = {"changed": 0, "to_blocked": 0, "to_unsupported": 0, "to_discovered": 0}
    for edge in graph.get("edges") or ():
        if not isinstance(edge, dict):
            continue
        relation = str(edge.get("relation") or "").strip()
        if not relation:
            continue
        current = str(edge.get("status") or "discovered").strip().lower()
        notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        if keep_outcomes:
            if current in {
                "success",
                "attempted",
                "failed",
                "error",
                "unavailable",
                # An environment/topology closure is decided by the environment,
                # not by the ADscan version: never re-opened by a version reconcile.
                "closed_by_configuration",
            }:
                continue
            # A safety abstention is never re-opened to "discovered".
            if (
                current == "blocked"
                and str(notes.get("blocked_kind") or "").strip() == DANGEROUS_DESTRUCTIVE_MARKER
            ):
                continue
        desired, _notes = _desired_exec_support_state(
            graph, relation=relation, to_id=str(edge.get("to") or "")
        )
        if desired != current or (not keep_outcomes and "attempts" in notes):
            counts["changed"] += 1
            key = f"to_{desired}" if f"to_{desired}" in counts else "to_discovered"
            if desired != current:
                counts[key] += 1
    return counts


def refresh_attack_graph_execution_support(
    shell: object, domain: str
) -> dict[str, int]:
    """Reconcile edge execution support with this ADscan version.

    Run when a workspace is loaded: an edge whose relation this version
    supports, blocks by policy or does not support is put back to the status
    that says so, while execution outcomes, configuration closes and safety
    abstentions are left alone. One ``reset_statuses`` overlay op (with
    ``keep_outcomes``), recorded only when something would move, so opening a
    workspace that is already current writes nothing (and a 14.0.x workspace
    gets no store just for being opened).

    Returns:
        Counts of the edges moved.
    """
    from adscan_internal.services import graph_runtime  # noqa: PLC0415
    from adscan_internal.services.graph_build.overlay import (  # noqa: PLC0415
        reset_statuses_selector,
    )

    graph = load_attack_graph(shell, domain)
    counts = _execution_support_drift(graph, keep_outcomes=True)
    counts["metadata_updated"] = 0
    if counts["changed"]:
        graph_runtime.reset_edge_statuses(
            shell,
            domain,
            selector=reset_statuses_selector(keep_outcomes=True),
            origin="refresh_attack_graph_execution_support",
        )
        # A bulk change: the file follows at once (a report or a reset tool
        # reads it next).
        graph_runtime.ensure_export_fresh(shell, domain)
    return counts


def reset_attack_graph_execution_statuses(shell: object, domain: str) -> dict[str, int]:
    """Reset every edge execution state to its support-derived default.

    For local testing workflows that clear all runtime execution outcomes and
    return the graph to the status baseline of a fresh enumeration: one
    ``reset_statuses`` overlay op. The earlier outcomes stay in the store's op
    log; the graph no longer shows them.

    Returns:
        Counts describing how many edges were updated.
    """
    from adscan_internal.services import graph_runtime  # noqa: PLC0415
    from adscan_internal.services.graph_build.overlay import (  # noqa: PLC0415
        reset_statuses_selector,
    )

    graph = load_attack_graph(shell, domain)
    counts = _execution_support_drift(graph, keep_outcomes=False)
    counts["attempts_cleared"] = sum(
        1
        for edge in graph.get("edges") or ()
        if isinstance(edge, dict)
        and isinstance(edge.get("notes"), dict)
        and "attempts" in edge["notes"]
    )
    counts["metadata_updated"] = 0
    if counts["changed"]:
        graph_runtime.reset_edge_statuses(
            shell,
            domain,
            selector=reset_statuses_selector(keep_outcomes=False),
            origin="reset_attack_graph_execution_statuses",
        )
        # A bulk change: the file follows at once (a report or a reset tool
        # reads it next).
        graph_runtime.ensure_export_fresh(shell, domain)
    return counts


def _graph_recorder(graph: Any) -> Any:
    """The ``graph_runtime`` recorder writing ``graph``, or ``None``.

    Nothing records until ``graph_runtime`` is imported (it opens the
    recorders), so a graph built in a test, the collector or a derivation pass
    is never intercepted.
    """
    runtime = sys.modules.get("adscan_internal.services.graph_runtime")
    if runtime is None:
        return None
    return runtime.active_recorder(graph)


def upsert_nodes(
    graph: dict[str, Any], nodes: Iterable[dict[str, Any]]
) -> dict[str, str]:
    """Upsert nodes and return a mapping of their computed ids.

    On a store-backed graph inside ``graph_runtime.mutate`` the upsert is
    recorded as overlay ops (and applied through this same function), so the
    change survives every rebuild.
    """
    recorder = _graph_recorder(graph)
    if recorder is not None:
        return recorder.upsert_nodes(nodes)
    node_map: dict[str, Any] = graph.setdefault("nodes", {})
    if not isinstance(node_map, dict):
        node_map = {}
        graph["nodes"] = node_map

    computed: dict[str, str] = {}
    graph_domain = str(graph.get("domain") or "").strip()
    domain_upper = graph_domain.upper() if graph_domain else ""
    # The duplicate-label probe below asks "which node already carries this
    # label?" once per upserted node. Answered by a linear walk over every node
    # that is O(N^2) per call (minutes on a 59k-node directory, on every
    # collector checkpoint), so it is answered from a label index kept in step
    # with the merges this loop makes.
    label_index = _NodeLabelIndex(node_map)
    for node in nodes:
        if not isinstance(node, dict):
            continue
        # Centralize principal normalization: when operating inside a domain-scoped
        # graph, ensure User/Computer nodes always carry `domain` and canonical
        # `NAME@DOMAIN` so the UI stays consistent and cross-module node creation
        # does not drift.
        kind = _node_kind(node)
        nid = _node_id(node)
        computed[_node_display_name(node)] = nid
        existing_best_id = label_index.best_id(graph, _node_display_name(node))
        if existing_best_id and existing_best_id != nid:
            maintenance = graph.setdefault("maintenance", {})
            if isinstance(maintenance, dict):
                duplicate_summary = maintenance.setdefault(
                    "duplicate_label_upserts", {}
                )
                if not isinstance(duplicate_summary, dict):
                    duplicate_summary = {}
                    maintenance["duplicate_label_upserts"] = duplicate_summary
                duplicate_summary["total"] = (
                    int(duplicate_summary.get("total") or 0) + 1
                )
                sample_count = int(duplicate_summary.get("sampled") or 0)
                if sample_count < _DUPLICATE_LABEL_DEBUG_SAMPLE_LIMIT:
                    existing_best = node_map.get(existing_best_id)
                    existing_object_id = _extract_node_object_id(existing_best) or ""
                    new_object_id = _extract_node_object_id(node) or ""
                    print_info_debug(
                        "[attack_graph] duplicate-label node upsert detected: "
                        f"label={mark_sensitive(_node_display_name(node), 'user')} "
                        f"existing_id={mark_sensitive(existing_best_id, 'user')} "
                        f"new_id={mark_sensitive(nid, 'user')} "
                        f"existing_objectid={mark_sensitive(existing_object_id, 'user')} "
                        f"new_objectid={mark_sensitive(new_object_id, 'user')}"
                    )
                    duplicate_summary["sampled"] = sample_count + 1
        existing = node_map.get(nid)
        merged = existing if isinstance(existing, dict) else {}
        existing_properties = (
            merged.get("properties")
            if isinstance(merged.get("properties"), dict)
            else {}
        )
        incoming_properties = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        node_properties = dict(existing_properties)
        node_properties.update(incoming_properties)
        if kind in {"User", "Computer"} and domain_upper:
            sam = str(
                node_properties.get("samaccountname")
                or node.get("samaccountname")
                or ""
            ).strip()
            if sam:
                node_properties.setdefault("domain", domain_upper)
                # Normalize name to NAME@DOMAIN for display.
                props_name = str(node_properties.get("name") or "").strip()
                if not props_name or "@" not in props_name:
                    node_properties["name"] = f"{sam.upper()}@{domain_upper}"
                # Keep top-level name aligned when present.
                node_name = str(node.get("name") or "").strip()
                if node_name and "@" not in node_name:
                    node["name"] = str(node_properties.get("name") or node_name)

        def _normalize_system_tags(value: object) -> list[str]:
            """Return normalized BloodHound system tags from one node field."""
            if isinstance(value, str):
                return [tag.strip() for tag in re.split(r"[, ]+", value) if tag.strip()]
            if isinstance(value, list):
                return [str(tag).strip() for tag in value if str(tag).strip()]
            return []

        system_tags = sorted(
            {
                *[
                    tag.lower()
                    for tag in _normalize_system_tags(merged.get("system_tags"))
                ],
                *[
                    tag.lower()
                    for tag in _normalize_system_tags(
                        existing_properties.get("system_tags")
                    )
                ],
                *[
                    tag.lower()
                    for tag in _normalize_system_tags(node.get("system_tags"))
                ],
                *[
                    tag.lower()
                    for tag in _normalize_system_tags(
                        node_properties.get("system_tags")
                    )
                ],
            }
        )
        is_tier_zero = bool(
            merged.get("isTierZero")
            or existing_properties.get("isTierZero")
            or node.get("isTierZero")
            or node_properties.get("isTierZero")
            or "admin_tier_0" in system_tags
        )
        is_high_value = bool(
            is_tier_zero
            or merged.get("highvalue")
            or existing_properties.get("highvalue")
            or node.get("highvalue")
            or node_properties.get("highvalue")
        )
        node_properties["isTierZero"] = is_tier_zero
        node_properties["highvalue"] = is_high_value
        if system_tags:
            node_properties["system_tags"] = ",".join(system_tags)
        tier0_inherited = bool(
            merged.get("tier0_inherited")
            or existing_properties.get("tier0_inherited")
            or node.get("tier0_inherited")
            or node_properties.get("tier0_inherited")
        )
        target_terminal_class = str(
            node_properties.get("target_terminal_class")
            or node.get("target_terminal_class")
            or merged.get("target_terminal_class")
            or ""
        ).strip()
        # A node's kind is directory evidence. An Unknown / Entry kind never
        # overwrites a principal kind, and a SYNTHETIC record (a fallback built
        # without a directory read) never overwrites the kind of a node that was
        # read from the directory: a synthetic "User" upsert for WINTERFELL$
        # turned a domain controller's Computer node into a User in a lab graph.
        incoming_kind = _node_kind(node)
        existing_kind = _node_kind(merged) if merged else "Unknown"
        if (
            existing_kind in {"User", "Group", "Computer", "Domain"}
            and incoming_kind != existing_kind
            and (
                incoming_kind in {"", "Unknown", "Entry"}
                or (
                    bool(incoming_properties.get("synthetic"))
                    and not bool(existing_properties.get("synthetic"))
                )
            )
        ):
            incoming_kind = existing_kind
        merged.update(
            {
                "id": nid,
                "label": _node_display_name(node),
                "kind": incoming_kind,
                "objectId": (
                    node.get("objectId")
                    or node.get("objectid")
                    or merged.get("objectId")
                    or merged.get("objectid")
                ),
                # Persist common BloodHound metadata at the top-level so
                # attack-path filtering and tests can rely on it without
                # requiring a full `properties` payload.
                "isTierZero": is_tier_zero,
                "highvalue": is_high_value,
                "system_tags": system_tags,
                "is_high_value": is_high_value,
                "tier0_inherited": tier0_inherited,
                "target_terminal_class": target_terminal_class or None,
                "properties": node_properties,
            }
        )
        # If we merged with an existing node, the best label/kind can depend on
        # the combined properties (e.g. one insert had `samaccountname`, another
        # had canonical `name@domain`). Recompute from merged state.
        merged["kind"] = _node_kind(merged)
        merged["label"] = _canonical_node_label(merged)
        node_map[nid] = merged
        label_index.refresh(nid, merged)

    return computed


class _NodeLabelIndex:
    """Label lookups over one node map, with ``_find_node_id_by_label`` semantics.

    Two buckets per node, the two passes of the linear lookup: the exact label
    (stripped, upper-cased) and the normalized account name. A query ranks the
    bucket's candidates with the same quality score and tie-break as the linear
    walk, against their CURRENT content, so the answer is identical. Built once
    per ``upsert_nodes`` call and refreshed per merged node; never cached across
    calls.
    """

    __slots__ = ("_nodes", "_exact", "_normalized", "_keys")

    def __init__(self, nodes_map: dict[str, Any]) -> None:
        self._nodes = nodes_map
        self._exact: dict[str, set[str]] = {}
        self._normalized: dict[str, set[str]] = {}
        self._keys: dict[str, tuple[str, str]] = {}
        for node_id, node in nodes_map.items():
            self.refresh(node_id, node)

    def refresh(self, node_id: Any, node: Any) -> None:
        """(Re)index ``node_id`` after it was inserted or merged."""
        nid = str(node_id)
        previous = self._keys.pop(nid, None)
        if previous is not None:
            self._exact.get(previous[0], set()).discard(nid)
            self._normalized.get(previous[1], set()).discard(nid)
        if not isinstance(node, dict):
            return
        raw_label = str(node.get("label") or "")
        exact_key = raw_label.strip().upper()
        normalized_key = _normalize_account(raw_label)
        self._keys[nid] = (exact_key, normalized_key)
        self._exact.setdefault(exact_key, set()).add(nid)
        self._normalized.setdefault(normalized_key, set()).add(nid)

    def best_id(self, graph: dict[str, Any], label: str) -> str | None:
        """Same answer as ``_find_node_id_by_label(graph, label)``."""
        del graph  # the index is bound to the node map it was built from
        exact = str(label or "").strip().upper()
        if exact:
            best = self._best_of(self._exact.get(exact))
            if best is not None:
                return best
        return self._best_of(self._normalized.get(_normalize_account(label)))

    def _best_of(self, node_ids: set[str] | None) -> str | None:
        if not node_ids:
            return None
        ranked: list[tuple[int, str]] = []
        for nid in node_ids:
            node = self._nodes.get(nid)
            if isinstance(node, dict):
                ranked.append((_node_label_quality_score(node), nid))
        if not ranked:
            return None
        ranked.sort(key=lambda x: (-x[0], x[1]))
        return ranked[0][1]


# Edge identity beyond (from, relation, to) is the shared SSOT the web
# persistence keys on too (``adscan_core.attack_graph_edge_identity``).
_SHARE_ACCESS_RELATION_KEYS = SHARE_ACCESS_RELATION_KEYS


def _share_access_identity_from_notes(notes: dict[str, Any] | None) -> str:
    """Return the canonical share identity for SMB share-access edges."""
    return share_access_name_from_notes(notes).casefold()


def _edge_share_identity(relation: str, notes: dict[str, Any] | None) -> str:
    relation_key = str(relation or "").strip().lower()
    if relation_key not in _SHARE_ACCESS_RELATION_KEYS:
        return ""
    return _share_access_identity_from_notes(notes)


def _edge_matches_upsert_identity(
    edge: dict[str, Any],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    incoming_notes: dict[str, Any] | None,
) -> bool:
    if (
        edge.get("from") != from_id
        or edge.get("to") != to_id
        or str(edge.get("relation") or "") != relation
    ):
        return False
    incoming_share = _edge_share_identity(relation, incoming_notes)
    existing_notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
    existing_share = _edge_share_identity(relation, existing_notes)
    if incoming_share or existing_share:
        return incoming_share == existing_share
    return True


def _incoming_edge_upsert_key(
    *,
    from_id: str,
    to_id: str,
    relation: str,
    incoming_notes: dict[str, Any] | None,
) -> tuple[Any, Any, str, str]:
    """Identity key of an edge about to be upserted.

    Equal keys are exactly the pairs ``_edge_matches_upsert_identity`` accepts:
    same ``from``, ``to`` and relation string, and the same share identity (empty
    for a relation outside the share-access family, or for a share edge naming
    no share).
    """
    return (from_id, to_id, relation, _edge_share_identity(relation, incoming_notes))


def _existing_edge_upsert_key(edge: dict[str, Any]) -> tuple[Any, Any, str, str]:
    """Identity key of an edge already in ``graph["edges"]`` (see above)."""
    relation = str(edge.get("relation") or "")
    notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
    return (edge.get("from"), edge.get("to"), relation, _edge_share_identity(relation, notes))


#: Lookups an :class:`EdgeUpsertIndex` answers with a plain scan before it
#: builds its map. Building costs about five scans (a key per edge against a
#: cheap early-exit compare), so a caller that upserts once or twice pays no
#: more than the scan it always paid, and a bulk caller pays at most a few
#: extra scans before every lookup turns O(1).
_EDGE_INDEX_LINEAR_LOOKUPS = 4


class EdgeUpsertIndex:
    """Edge identity -> edge, so a BULK ``upsert_edge`` is O(1) per edge.

    Without it ``upsert_edge`` scans ``graph["edges"]`` linearly, which is fine
    for a single runtime update and ruinous in a loop: the collector's persist
    upserts every collected edge, so one persist cost O(E^2) (about an hour on a
    717k-edge directory, repeated on every mid-sweep checkpoint).

    Semantics are the linear scan's, exactly: the key is the identity
    ``_edge_matches_upsert_identity`` compares, and a key maps to the FIRST edge
    in list order carrying it (a legacy graph can hold duplicates).

    Any loop that upserts may pass one: the first few lookups are plain scans
    (see ``_EDGE_INDEX_LINEAR_LOOKUPS``), after which the map is built. It
    follows the list it indexes: if ``graph["edges"]`` is replaced by another
    list or its length changed outside ``upsert_edge(index=...)`` (a prune), the
    next lookup rebuilds. The one mutation it cannot see is an in-place swap
    that keeps the length, so a caller only edits the edge list through
    ``upsert_edge`` while it holds one.
    """

    __slots__ = ("_edges", "_count", "_by_key", "_dirty", "_linear_left")

    def __init__(self) -> None:
        self._edges: list[Any] | None = None
        self._count = -1
        self._by_key: dict[tuple[Any, Any, str, str], dict[str, Any]] | None = None
        self._dirty = True
        self._linear_left = _EDGE_INDEX_LINEAR_LOOKUPS

    def _sync(self, edges: list[Any]) -> dict[tuple[Any, Any, str, str], dict[str, Any]]:
        if (
            self._by_key is not None
            and not self._dirty
            and edges is self._edges
            and len(edges) == self._count
        ):
            return self._by_key
        by_key: dict[tuple[Any, Any, str, str], dict[str, Any]] = {}
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            key = _existing_edge_upsert_key(edge)
            try:
                if key not in by_key:
                    by_key[key] = edge
            except TypeError:
                # An unhashable from/to never equals a string id: the linear
                # scan could not match it either.
                continue
        self._by_key = by_key
        self._edges = edges
        self._count = len(edges)
        self._dirty = False
        return by_key

    def prime(self, edges: list[Any]) -> "EdgeUpsertIndex":
        """Build the map now, skipping the plain-scan phase.

        For a graph that will take many single writes over its life (the
        runtime's live graph): every lookup is then O(1) from the first, and the
        one O(E) pass is paid where the graph was built, not by a write.
        """
        self._linear_left = 0
        self._sync(edges)
        return self

    def find(
        self,
        edges: list[Any],
        *,
        from_id: str,
        to_id: str,
        relation: str,
        incoming_notes: dict[str, Any] | None,
    ) -> tuple[dict[str, Any] | None, tuple[Any, Any, str, str]]:
        """Return ``(first matching edge or None, the incoming identity key)``."""
        key = _incoming_edge_upsert_key(
            from_id=from_id, to_id=to_id, relation=relation, incoming_notes=incoming_notes
        )
        if self._by_key is None and self._linear_left > 0:
            self._linear_left -= 1
            for edge in edges:
                if isinstance(edge, dict) and _edge_matches_upsert_identity(
                    edge,
                    from_id=from_id,
                    to_id=to_id,
                    relation=relation,
                    incoming_notes=incoming_notes,
                ):
                    return edge, key
            return None, key
        by_key = self._sync(edges)
        try:
            return by_key.get(key), key
        except TypeError:
            return None, key

    def appended(self, edges: list[Any], edge: dict[str, Any]) -> None:
        """Record that ``upsert_edge`` appended ``edge`` to ``edges``."""
        if self._by_key is None:
            return  # still in the plain-scan phase: nothing to keep in step
        if not self._dirty and edges is self._edges and len(edges) == self._count + 1:
            self._count += 1
            try:
                self._by_key.setdefault(_existing_edge_upsert_key(edge), edge)
            except TypeError:
                pass
            return
        self._dirty = True

    def invalidate(self) -> None:
        """Forget the map: the edge list changed in a way the index cannot see
        (an edge removed). The next lookup rebuilds it."""
        self._dirty = True

    def updated(self, edge: dict[str, Any], old_key: tuple[Any, Any, str, str]) -> None:
        """Record that a matched edge was updated in place (its notes merged).

        A merge that changed the edge's identity (in practice it never does: the
        incoming share name is the edge's own) invalidates the index rather than
        guessing which earlier edge now owns either key.
        """
        if self._by_key is not None and _existing_edge_upsert_key(edge) != old_key:
            self._dirty = True


#: Statuses a "not needed" write may put back to ``discovered``: the ones a
#: step start or a failed try leaves, never a proof or a safety block.
_NOT_NEEDED_RESETTABLE_STATUSES = frozenset({"attempted", "failed", "error"})


def upsert_edge(
    graph: dict[str, Any],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    edge_type: str,
    status: str = "discovered",
    notes: dict[str, Any] | None = None,
    log_creation: bool = True,
    index: EdgeUpsertIndex | None = None,
    tier0_source_checked: bool = False,
) -> dict[str, Any]:
    """Upsert an edge.

    Most relations are keyed by ``(from, relation, to)``. SMB share-access
    relations are additionally keyed by share name because the same principal
    can legitimately have different access to multiple shares on one host.

    ``index`` makes the identity lookup O(1). A caller that upserts in a loop
    (the collector persist, any derivation over the whole graph) MUST pass one
    :class:`EdgeUpsertIndex` for the whole loop; without it every call scans the
    edge list. The result is identical either way.

    ``tier0_source_checked`` says the caller already ran
    :func:`_edge_has_tier0_source` for this edge and it was not a Tier-0-source
    edge (and recorded the skip itself when it was), so the check is not
    repeated. Only a caller that applies that exact check may pass it.
    """
    recorder = _graph_recorder(graph)
    if recorder is not None:
        # A store-backed graph inside ``graph_runtime.mutate``: the write is an
        # overlay op, applied through this same function by the overlay.
        return recorder.upsert_edge(
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            edge_type=edge_type,
            status=status,
            notes=notes,
        )
    relation_norm = _normalize_relation(relation)
    if not from_id or not to_id or not relation_norm:
        return {}
    # Suppression seam (spec § 5.2 item 3): a simulated "what if" plan's
    # EdgeSelectors are honoured at the ONE edge-writing SSOT, so base edges,
    # every derivation pass, the overlay replay and the GPO prune all inherit it.
    # A refused edge returns no edge (like the Tier-0-source refusal below), and
    # the overlay maps that to ``REFUSED``. Matched by graph node id here (the
    # endpoints are ids at this seam); a selector naming an endpoint by LABEL is
    # honoured by the compute-time backstop in ``build_expansion_view``. The
    # write's ``notes`` let the set-level rules judge it (the hosts a capture
    # depends on, the certificate templates an AD CS edge rests on, by object id or
    # by the common name an executed step's record uses). No-op outside a
    # simulation (``edge_is_suppressed`` short-circuits on no active set).
    if edge_is_suppressed(from_id, to_id, relation_norm, notes=notes):
        return {}
    if not tier0_source_checked and _edge_has_tier0_source(
        graph, from_id=from_id, relation=relation_norm, to_id=to_id
    ):
        _record_tier0_source_attack_edge_skip(graph, relation=relation_norm)
        return {}

    # Classify execution support for this relation (version-sensitive).
    edge_category, edge_vuln_key = _classify_edge_relation(relation_norm)
    support = _classify_edge_execution_support(
        graph,
        relation=relation_norm,
        to_id=to_id,
    )
    desired_status = (status or "discovered").strip().lower()
    desired_notes: dict[str, Any] = {}
    # Avoid filesystem I/O during graph creation/migration: telemetry.VERSION is in-memory.
    version = getattr(telemetry, "VERSION", "unknown")
    if desired_status in {"", "discovered"}:
        if support.kind == "policy_blocked":
            desired_status = "blocked"
            desired_notes = {
                **_policy_blocked_edge_notes(
                    graph,
                    relation=relation_norm,
                    to_id=to_id,
                    support=support,
                ),
                "exec_support_version": version,
            }
        elif support.kind == "unsupported":
            desired_status = "unsupported"
            desired_notes = {
                "blocked_kind": "unsupported",
                "reason": support.reason,
                "exec_support": "unsupported",
                "exec_support_version": version,
            }
        else:
            desired_notes = {
                "exec_support": support.kind,
                "exec_support_version": version,
            }
    # The choke-point verdict is NOT stamped here: it reads the final tier
    # stamps, so it is applied at the classification seam
    # (``classify_graph_edges``), after every tier pass.

    edges: list[dict[str, Any]] = graph.setdefault("edges", [])
    if not isinstance(edges, list):
        edges = []
        graph["edges"] = edges

    now = _utc_now_iso()
    if index is not None:
        indexed_match, upsert_key = index.find(
            edges,
            from_id=from_id,
            to_id=to_id,
            relation=relation_norm,
            incoming_notes=notes,
        )
        candidates: Iterable[Any] = (indexed_match,) if indexed_match is not None else ()
    else:
        upsert_key = None
        candidates = edges
    for edge in candidates:
        if not isinstance(edge, dict):
            continue
        if index is not None or _edge_matches_upsert_identity(
            edge,
            from_id=from_id,
            to_id=to_id,
            relation=relation_norm,
            incoming_notes=notes,
        ):
            edge["last_seen"] = now
            edge.setdefault("discovered_at", edge.get("first_seen") or now)
            edge["category"] = edge_category
            edge["vuln_key"] = edge_vuln_key
            # Phase 2: keep canonical EdgeKind in sync with current catalog.
            edge["kind"] = classify_edge_kind(relation_norm).value
            current = str(edge.get("status") or "discovered")
            status_changed = _status_rank(desired_status) > _status_rank(current)
            if status_changed:
                edge["status"] = desired_status
            # A step deliberately not run is put back to ``discovered`` even
            # though the step start wrote ``attempted``: the rank rule would
            # otherwise keep it reading as a step that ran and failed. Two
            # reasons qualify: its result was already held (the "not needed"
            # vocabulary), or the scan policy excluded the technique its branch
            # would have performed (reached through another relation). Only the
            # attempted family is reset, never a proven or blocked status.
            incoming_not_needed = bool(not_needed_reason(notes))
            # The executor's refusal of a takeover of the account the assessment
            # runs as (``assessment_start_credential``) is a deliberate not-run too.
            incoming_start_account = (
                isinstance(notes, dict)
                and str(notes.get(NOT_EXECUTED_REASON_KEY) or "").strip().lower()
                == REASON_ASSESSMENT_START_CREDENTIAL
            )
            incoming_not_run = (
                incoming_not_needed
                or incoming_start_account
                or is_policy_exclusion_note(notes)
            )
            if (
                incoming_not_run
                and desired_status in {"", "discovered"}
                and current.strip().lower() in _NOT_NEEDED_RESETTABLE_STATUSES
            ):
                edge["status"] = "discovered"
            edge.setdefault("edge_type", edge_type)
            existing_notes = edge.get("notes")
            if not isinstance(existing_notes, dict):
                existing_notes = {}
            if not incoming_not_needed and desired_status not in {"", "discovered"}:
                # The step ran since: a "not needed" note from an earlier run
                # no longer describes it.
                if not_needed_reason(existing_notes):
                    existing_notes = dict(existing_notes)
                    existing_notes.pop(NOT_EXECUTED_REASON_KEY, None)
            merged_notes = _merge_attack_step_notes(
                existing=existing_notes,
                incoming=notes or {},
            )
            merged_notes = _merge_attack_step_notes(
                existing=merged_notes,
                incoming=desired_notes,
            )
            _drop_contradicted_unsupported_verdict(
                merged_notes, status=str(edge.get("status") or ""), incoming=notes
            )
            if merged_notes:
                edge["notes"] = merged_notes
            if index is not None and upsert_key is not None:
                index.updated(edge, upsert_key)
            return edge

    share_identity = _edge_share_identity(relation_norm, notes)
    edge_id_input = f"{from_id}|{relation_norm}|{to_id}|{edge_type}|{share_identity}"
    edge_id = hashlib.md5(edge_id_input.encode("utf-8")).hexdigest()
    # A key-sharing dict with interned vocabulary (``adscan_core.graph_compact``):
    # the same fields and key order as the literal it replaces. ``kind`` is the
    # canonical EdgeKind (``services/edge_kind.py``).
    entry: dict[str, Any] = make_edge(
        id=edge_id,
        from_=from_id,
        to=to_id,
        relation=relation_norm,
        kind=classify_edge_kind(relation_norm).value,
        edge_type=edge_type,
        category=edge_category,
        vuln_key=edge_vuln_key,
        status=desired_status,
        notes={**(notes or {}), **desired_notes},
        discovered_at=now,
        first_seen=now,
        last_seen=now,
    )
    edges.append(entry)
    if index is not None:
        index.appended(edges, entry)
    if log_creation:
        try:

            def _sanitize_value_for_log(value: Any) -> Any:
                """Return a display-safe value for attack-step debug logs."""
                if value is None or isinstance(value, (bool, int, float)):
                    return value
                if isinstance(value, str):
                    return mark_sensitive(value, "user")
                if isinstance(value, list):
                    return [_sanitize_value_for_log(item) for item in value]
                if isinstance(value, dict):
                    return {
                        str(key): _sanitize_value_for_log(val)
                        for key, val in value.items()
                    }
                return mark_sensitive(str(value), "user")

            nodes_map = graph.get("nodes")
            from_label = from_id
            to_label = to_id
            if isinstance(nodes_map, dict):
                from_node = nodes_map.get(from_id)
                to_node = nodes_map.get(to_id)
                if isinstance(from_node, dict):
                    from_label = str(
                        from_node.get("label")
                        or from_node.get("name")
                        or from_node.get("id")
                        or from_id
                    )
                if isinstance(to_node, dict):
                    to_label = str(
                        to_node.get("label")
                        or to_node.get("name")
                        or to_node.get("id")
                        or to_id
                    )
            marked_from = mark_sensitive(from_label, "user")
            marked_to = mark_sensitive(to_label, "user")
            print_info_debug(
                f"[attack_step] recorded: {marked_from} -> {relation_norm} -> {marked_to}"
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return entry


def _drop_contradicted_unsupported_verdict(
    merged_notes: dict[str, Any],
    *,
    status: str,
    incoming: dict[str, Any] | None,
) -> None:
    """Remove the "ADscan cannot run this" verdict from an edge that has an outcome.

    An edge first seen as ``discovered`` is stamped with the execution-support
    verdict; for a relation ADscan has no executor for, that is
    ``blocked_kind="unsupported"`` with the reason. Notes MERGE on a later
    write, so when the same edge then records an outcome (a credential the
    relation describes was verified, or the step was attempted), the verdict
    stayed next to a ``success`` status and the client read a proven step that
    was "not implemented". Any relation, any writer: every edge write passes
    here. A safety or policy block (another ``blocked_kind``) is never touched,
    and a ``reason`` the outcome itself supplied is kept.
    """
    if _status_rank(status) < _status_rank("attempted"):
        return
    if str(merged_notes.get("blocked_kind") or "").strip().lower() != "unsupported":
        return
    merged_notes.pop("blocked_kind", None)
    if not (isinstance(incoming, dict) and incoming.get("reason")):
        merged_notes.pop("reason", None)
    if str(merged_notes.get("exec_support") or "").strip().lower() == "unsupported":
        merged_notes.pop("exec_support", None)


#: The operator-decision reasons (declined, awaiting approval) an edge note can carry.
_OPERATOR_DECISION_REASON_TOKENS = frozenset({REASON_OPERATOR_DECLINED, REASON_AWAITING_APPROVAL})


def _merge_attack_step_notes(
    *,
    existing: dict[str, Any],
    incoming: dict[str, Any],
) -> dict[str, Any]:
    """Merge attack-step notes while preserving detector/source provenance."""
    merged: dict[str, Any] = dict(existing or {})
    if not incoming:
        return merged

    if keeps_existing_operator_decision(existing, incoming):
        # The step was put to the operator: a later decision of another route
        # that only waited on this edge never replaces that fact.
        incoming = {k: v for k, v in incoming.items() if k not in OPERATOR_DECISION_NOTE_KEYS}
    elif str(incoming.get(NOT_EXECUTED_REASON_KEY) or "").strip().lower() in _OPERATOR_DECISION_REASON_TOKENS:
        # A decision that applies replaces the previous one whole: a decline
        # written over an unanswered approval must not keep the wait, nor an
        # approval nobody answered keep the name of an earlier decliner.
        for key in OPERATOR_DECISION_NOTE_KEYS:
            merged.pop(key, None)
    merged.update(incoming)

    for key in (
        "templates",
        "template_dns",
        "agent_templates",
        "target_templates",
        "reasons",
        "enterprisecas",
        "enterpriseca_dns",
    ):
        merged_values = _merge_note_list_values(existing.get(key), incoming.get(key))
        if merged_values:
            merged[key] = merged_values

    if "template" not in merged:
        template_values = merged.get("templates")
        if isinstance(template_values, list) and len(template_values) == 1:
            single_template = template_values[0]
            if isinstance(single_template, dict):
                template_name = str(single_template.get("name") or "").strip()
                if template_name:
                    merged["template"] = template_name
            elif str(single_template).strip():
                merged["template"] = str(single_template).strip()

    source_values = _merge_note_scalar_provenance(
        existing=existing,
        incoming=incoming,
        field="source",
        list_field="sources",
    )
    detector_values = _merge_note_scalar_provenance(
        existing=existing,
        incoming=incoming,
        field="detector",
        list_field="detectors",
    )
    if source_values:
        merged["sources"] = source_values
        merged["source"] = source_values[0]
    if detector_values:
        merged["detectors"] = detector_values
        merged["detector"] = detector_values[0]

    return merged


def _merge_note_scalar_provenance(
    *,
    existing: dict[str, Any],
    incoming: dict[str, Any],
    field: str,
    list_field: str,
) -> list[str]:
    """Merge one provenance scalar plus its plural list form into one unique list."""
    values: list[str] = []
    for candidate in (
        existing.get(field),
        incoming.get(field),
    ):
        value = str(candidate or "").strip()
        if value and value not in values:
            values.append(value)
    for collection in (existing.get(list_field), incoming.get(list_field)):
        if not isinstance(collection, list):
            continue
        for item in collection:
            value = str(item or "").strip()
            if value and value not in values:
                values.append(value)
    return values


def _merge_note_list_values(
    existing: Any,
    incoming: Any,
) -> list[Any]:
    """Merge two note list values while preserving order and complex items."""
    merged: list[Any] = []
    seen_keys: set[str] = set()
    for collection in (existing, incoming):
        if not isinstance(collection, list):
            continue
        for item in collection:
            item_key = _note_list_item_key(item)
            if item_key in seen_keys:
                continue
            seen_keys.add(item_key)
            merged.append(item)
    return merged


def _note_list_item_key(value: Any) -> str:
    """Return a stable deduplication key for one note list item."""
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, default=str)
    if isinstance(value, list):
        return json.dumps(value, default=str)
    return str(value)


def add_bloodhound_path_edges(
    graph: dict[str, Any],
    *,
    nodes: list[dict[str, Any]],
    relations: list[str],
    status: str = "discovered",
    edge_type: str = "graph_collection",
    notes_by_relation_index: dict[int, dict[str, Any]] | None = None,
    log_creation: bool = True,
    shell: object | None = None,
) -> int:
    """Add edges for a BloodHound-derived path (nodes + relations).

    Args:
        graph: Domain attack graph dict.
        nodes: Ordered node dicts.
        relations: Ordered relationship names connecting consecutive nodes.
        status: Initial edge status.
        edge_type: Edge category stored in the graph (defaults to `graph_collection`).
            This is used for both provenance and UI rendering (e.g. `entry_vector`).
    """
    if not nodes or not relations:
        return 0
    enriched_nodes = [
        _enrich_node_enabled_metadata(shell, graph, node) for node in nodes
    ]
    upsert_nodes(graph, enriched_nodes)

    created = 0
    for idx, rel in enumerate(relations):
        if idx + 1 >= len(enriched_nodes):
            break
        from_id = _node_id(enriched_nodes[idx])
        to_id = _node_id(enriched_nodes[idx + 1])
        edge = upsert_edge(
            graph,
            from_id=from_id,
            to_id=to_id,
            relation=rel,
            edge_type=edge_type,
            status=status,
            notes=notes_by_relation_index.get(idx) if notes_by_relation_index else None,
            log_creation=log_creation,
        )
        if edge:
            created += 1
    return created


@dataclass(frozen=True)
class AttackPathStep:
    from_id: str
    relation: str
    to_id: str
    status: str
    notes: dict[str, Any]


@dataclass(frozen=True)
class AttackPath:
    steps: list[AttackPathStep]
    source_id: str
    target_id: str

    @property
    def length(self) -> int:
        return len(self.steps)


@dataclass(frozen=True)
class CredentialSourceStep:
    """Describe how a domain credential was obtained (provenance).

    This is used by credential verification flows to record a corresponding
    edge in `attack_graph.json` when a credential is confirmed as valid.
    """

    relation: str
    edge_type: str
    entry_label: str = "Domain Users"
    entry_kind: str = ""
    notes: dict[str, Any] = field(default_factory=dict)
    record_on_failure: bool = False


@_runtime_writer("record_credential_source_steps")
def record_credential_source_steps(
    shell: object,
    domain: str,
    *,
    username: str,
    steps: list[CredentialSourceStep],
    status: str,
) -> bool:
    """Record provenance edges for a verified credential.

    Args:
        shell: Shell instance providing workspace path context.
        domain: Domain name for the per-domain attack graph.
        username: Target username (credential owner).
        steps: Provenance descriptors to materialize as edges.
        status: Edge status to apply (e.g., success, attempted).

    Returns:
        True if at least one edge was recorded, False otherwise.
    """
    if not steps:
        return False

    graph = load_attack_graph(shell, domain)
    user_id = ensure_user_node_for_domain(shell, domain, graph, username=username)

    recorded = False
    for step in steps:
        if not isinstance(step, CredentialSourceStep):
            continue
        entry_label = str(step.entry_label or "").strip()
        notes = step.notes if isinstance(step.notes, dict) else {}
        entry_kind = (
            str(step.entry_kind or notes.get("entry_kind") or "").strip().lower()
        )

        use_computer_entry = entry_kind == "computer"
        if not entry_kind and entry_label:
            # No declared kind: a computer entry needs evidence that the label
            # IS a computer, from the principal-kind SSOT (the graph in hand, the
            # SID, the membership snapshot), never a trailing ``$`` on the name.
            # Anything else keeps the generic entry path, which resolves the
            # kind from directory evidence too.
            from adscan_internal.services.principal_kind import (  # noqa: PLC0415
                resolve_principal_kind,
            )

            use_computer_entry = (
                resolve_principal_kind(
                    shell,
                    domain,
                    entry_label,
                    get_node=lambda _s, _d, *, label, _g=graph: _graph_node_by_label(
                        _g, label
                    ),
                )
                == "computer"
            )

        if use_computer_entry:
            entry_id = ensure_computer_node_for_domain(
                shell, domain, graph, principal=entry_label
            )
        elif entry_kind == "user":
            entry_id = ensure_user_node_for_domain(
                shell, domain, graph, username=entry_label
            )
        elif entry_kind == "group":
            # A global well-known read-set SID (Everyone/Authenticated Users/Anonymous
            # Logon/Guests) must fuse onto the shared cross-domain name:<SID> node, even
            # when the DISPLAY label is localized and never matches the by-name map.
            # Prefer the measured source_sid; fall back to the English label.
            entry_id = _resolve_wellknown_source_entry(graph, entry_label, notes)
            if entry_id is None:
                entry_id = ensure_entry_node_for_domain(
                    shell, domain, graph, label=entry_label, entry_kind="group"
                )
        else:
            entry_id = _resolve_wellknown_source_entry(graph, entry_label, notes)
            if entry_id is None:
                entry_id = ensure_entry_node_for_domain(
                    shell, domain, graph, label=entry_label, entry_kind=entry_kind or None
                )
        edge = upsert_edge(
            graph,
            from_id=entry_id,
            to_id=user_id,
            relation=step.relation,
            edge_type=step.edge_type,
            status=status,
            notes=step.notes,
        )
        recorded = recorded or bool(edge)

    if recorded:
        save_attack_graph(shell, domain, graph)
    return recorded


def _normalize_account(value: str) -> str:
    name = strip_sensitive_markers(str(value or "")).strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip().lower()


def _normalize_attack_path_filter_label(value: str) -> str:
    """Return a comparable canonical label for summary target/source matching."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    return raw.upper()


def _summary_terminal_relation(record: dict[str, Any]) -> str:
    """Return the last executable relation key for one summary record."""
    steps = record.get("steps")
    if isinstance(steps, list):
        terminal_relation = ""
        for step in steps:
            if not isinstance(step, dict):
                continue
            relation = str(step.get("action") or "").strip()
            if not relation:
                continue
            if relation.strip().lower() in _CONTEXT_RELATIONS_LOWER:
                continue
            terminal_relation = relation
        if terminal_relation:
            return str(terminal_relation or "").strip().lower()
    relations = record.get("relations")
    if isinstance(relations, list):
        for relation in reversed(relations):
            relation_clean = str(relation or "").strip()
            if not relation_clean:
                continue
            if relation_clean.lower() in _CONTEXT_RELATIONS_LOWER:
                continue
            return relation_clean.lower()
    return ""


def _apply_attack_path_summary_filters(
    records: list[dict[str, Any]],
    *,
    filters: AttackPathSummaryFilters | None,
) -> list[dict[str, Any]]:
    """Apply optional reusable filters to attack-path summary records."""
    if not filters:
        return records

    target_labels = {
        _normalize_attack_path_filter_label(label)
        for label in filters.target_labels
        if _normalize_attack_path_filter_label(label)
    }
    terminal_relations = {
        str(relation or "").strip().lower()
        for relation in filters.terminal_relations
        if str(relation or "").strip()
    }
    if not target_labels and not terminal_relations:
        return records

    filtered: list[dict[str, Any]] = []
    for record in records:
        target_label = _normalize_attack_path_filter_label(
            str(record.get("target") or "")
        )
        if not target_label:
            nodes = record.get("nodes")
            if isinstance(nodes, list) and nodes:
                target_label = _normalize_attack_path_filter_label(str(nodes[-1] or ""))
        if target_labels and target_label not in target_labels:
            continue
        terminal_relation = _summary_terminal_relation(record)
        if terminal_relations and terminal_relation not in terminal_relations:
            continue
        filtered.append(record)
    return filtered


def paths_involving_user(
    graph: dict[str, Any],
    *,
    username: str,
    max_depth: int,
) -> list[dict[str, Any]]:
    """Return UI-ready maximal attack paths that involve a given user.

    The returned list contains dicts in the same shape used by the CLI tables,
    with an additional `role` field: source/target/intermediate.
    """
    normalized = _normalize_account(username)
    if not normalized:
        return []

    computed = attack_graph_core.compute_maximal_attack_paths(graph, max_depth=max_depth)
    results: list[dict[str, Any]] = []
    for path in computed:
        record = path_to_display_record(graph, path)
        nodes = record.get("nodes") if isinstance(record.get("nodes"), list) else []
        role: str | None = None
        if nodes:
            if _normalize_account(str(nodes[0])) == normalized:
                role = "source"
            elif _normalize_account(str(nodes[-1])) == normalized:
                role = "target"
            else:
                for node in nodes[1:-1]:
                    if _normalize_account(str(node)) == normalized:
                        role = "intermediate"
                        break
        if role:
            record["role"] = role
            results.append(record)
    return results


def compute_display_steps_for_domain(
    shell: object,
    domain: str,
    *,
    username: str | None = None,
) -> list[dict[str, Any]]:
    """Return UI-ready step dicts for all edges in the domain graph.

    This is primarily a diagnostic / transparency helper for the CLI. The
    returned items follow the same shape used by `print_attack_path_detail`:

    - step: 1-based index
    - action: relation name
    - status: edge status
    - details: contains from/to labels and a condensed notes string (when any)
    """
    graph = load_attack_graph(shell, domain)
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return []

    from_id: str | None = None
    if username:
        from_id = _find_node_id_by_label(graph, username)
        if not from_id:
            return []

    def label(node_id: str) -> str:
        node = nodes_map.get(node_id)
        if isinstance(node, dict):
            return str(node.get("label") or node_id)
        return node_id

    def summarize_notes(edge: dict[str, Any]) -> str:
        notes = edge.get("notes")
        if not isinstance(notes, dict) or not notes:
            return ""

        edge_type = str(edge.get("edge_type") or "")
        if edge_type == "entry_vector":
            attempts = notes.get("attempts")
            if isinstance(attempts, list) and attempts:
                last = attempts[-1] if isinstance(attempts[-1], dict) else {}
                wordlist = last.get("wordlist")
                status = last.get("status")
                parts: list[str] = []
                if isinstance(status, str) and status:
                    parts.append(f"last={status}")
                if isinstance(wordlist, str) and wordlist:
                    parts.append(f"wordlist={wordlist}")
                if len(attempts) > 1:
                    parts.append(f"attempts={len(attempts)}")
                return " ".join(parts)
            return ""

        # Generic notes: keep only primitive key/value pairs for compact display.
        parts: list[str] = []
        for key, value in notes.items():
            if value is None:
                continue
            if isinstance(value, (str, int, float, bool)) and str(value).strip():
                parts.append(f"{key}={value}")
        return " ".join(parts[:4])

    display: list[dict[str, Any]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if from_id and str(edge.get("from") or "") != from_id:
            continue

        from_node_id = str(edge.get("from") or "")
        to_node_id = str(edge.get("to") or "")
        relation = str(edge.get("relation") or "")
        if not from_node_id or not to_node_id or not relation:
            continue

        notes_summary = summarize_notes(edge)
        details: dict[str, Any] = {
            "from": label(from_node_id),
            "to": label(to_node_id),
        }
        edge_type = str(edge.get("edge_type") or "")
        if edge_type:
            details["edge_type"] = edge_type
        if notes_summary:
            details["notes"] = notes_summary

        display.append(
            {
                "step": len(display) + 1,
                "action": relation,
                "status": str(edge.get("status") or "discovered"),
                "details": details,
            }
        )

    return display


def _select_edge_endpoints(
    graph: dict[str, Any],
    *,
    relation: str,
    from_candidates: list[str],
    to_candidates: list[str],
) -> tuple[str, str]:
    """Pick the endpoint pair a status update should be written onto.

    A display label is not unique in an AD graph (an AD CS deployment renders
    its EnterpriseCA, AIACA and RootCA with the same ``<CA>@<REALM>`` label),
    so identity resolution alone can hand back several candidates. The edge
    being updated is the tie-breaker: prefer the ``(from, to)`` pair that
    already carries an edge with this relation, because that is the edge the
    attack path was built from. Falls back to the best identity candidate when
    no existing edge matches (a genuinely new runtime edge).

    Returns:
        ``(from_id, to_id)``; either may be ``""`` when nothing resolved.
    """
    best_from = from_candidates[0] if from_candidates else ""
    best_to = to_candidates[0] if to_candidates else ""
    if len(from_candidates) <= 1 and len(to_candidates) <= 1:
        return best_from, best_to

    edges = graph.get("edges")
    if not isinstance(edges, list):
        return best_from, best_to

    wanted_relation = _normalize_relation_key(relation)
    from_set = set(from_candidates)
    to_set = set(to_candidates)
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if _normalize_relation_key(edge.get("relation")) != wanted_relation:
            continue
        edge_from = str(edge.get("from") or "")
        edge_to = str(edge.get("to") or "")
        if edge_from in from_set and edge_to in to_set:
            return edge_from, edge_to
    return best_from, best_to


def _resolve_edge_endpoints_in_graph(
    graph: dict[str, Any],
    *,
    from_label: str,
    relation: str,
    to_label: str,
) -> tuple[str, str]:
    """Resolve ``(from_id, to_id)`` for an edge inside ONE graph (best-effort).

    Returns ``("", "")`` when either endpoint is unresolvable in this graph.
    Endpoint resolution is alias-aware and lives in one place
    (``attack_graph_node_identity``).  Three properties matter here:

    * Security principals (Group, User, Computer, Domain) win over structural
      AD objects (OU, Container, CertTemplate, EnterpriseCA) when several nodes
      share the same normalised display label.
    * A host-shaped endpoint may be named by IP, short name, FQDN or ``HOST$``
      while the node is labelled with one of the other three.
    * A display label is NOT unique, so when an endpoint is ambiguous prefer the
      candidate pair that ALREADY carries an edge with this relation.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict) or not nodes_map:
        return "", ""
    from_candidates = resolve_graph_node_candidates(nodes_map, from_label)
    to_candidates = resolve_graph_node_candidates(nodes_map, to_label)
    from_id, to_id = _select_edge_endpoints(
        graph,
        relation=relation,
        from_candidates=from_candidates,
        to_candidates=to_candidates,
    )
    return (from_id or ""), (to_id or "")


def edge_notes_by_labels(
    shell: object,
    domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
) -> dict[str, Any]:
    """The notes the live graph edge ``from -relation-> to`` carries (a copy, ``{}`` if none)."""
    graph = _graph_for_runtime_write(shell, domain)
    from_id, to_id = _resolve_edge_endpoints_in_graph(
        graph, from_label=from_label, relation=relation, to_label=to_label
    )
    if not from_id or not to_id:
        return {}
    for edge in graph.get("edges") or []:
        if (
            isinstance(edge, dict)
            and edge.get("from") == from_id
            and edge.get("to") == to_id
            and str(edge.get("relation") or "") == relation
        ):
            notes = edge.get("notes")
            return dict(notes) if isinstance(notes, dict) else {}
    return {}


def settle_edge_not_run_by_labels(
    shell: object,
    domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
    notes: dict[str, Any],
) -> bool:
    """Record that a step which was marked as starting ran nothing after all.

    A branch marks its step ``attempted`` when it starts; if it then stops
    before acting (the operator declined, the target is outside the engagement
    scope), the step must read as not run with that reason, never as attempted.
    The status write follows the no-downgrade rank, so the status is then set
    exactly back to ``theoretical`` on the same edge. A ``success`` is never
    lowered. Returns whether the note was recorded.
    """
    written = update_edge_status_by_labels(
        shell,
        domain,
        from_label=from_label,
        relation=relation,
        to_label=to_label,
        status="theoretical",
        notes=notes,
    )
    try:
        graph = _graph_for_runtime_write(shell, domain)
        from_id, to_id = _resolve_edge_endpoints_in_graph(
            graph, from_label=from_label, relation=relation, to_label=to_label
        )
        if not from_id or not to_id:
            return written
        current = ""
        for edge in graph.get("edges") or []:
            if (
                isinstance(edge, dict)
                and edge.get("from") == from_id
                and edge.get("to") == to_id
                and str(edge.get("relation") or "") == relation
            ):
                current = str(edge.get("status") or "").strip().lower()
                break
        if current in {"attempted", "failed", "error"}:
            from adscan_core.graph_store.records import EdgeRef  # noqa: PLC0415
            from adscan_internal.services import graph_runtime  # noqa: PLC0415

            graph_runtime.patch_runtime_edge(
                shell,
                domain,
                EdgeRef(from_id=from_id, to_id=to_id, relation=relation),
                status="theoretical",
                origin="settle_edge_not_run",
            )
    except Exception as exc:  # noqa: BLE001 - the note above already says why
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return written


def _write_edge_status_in_graph(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    status: str,
    from_label: str,
    to_label: str,
    notes: dict[str, Any] | None,
) -> bool:
    """Record the edge status in ``domain``'s graph through the runtime overlay.

    ``graph`` is the graph the endpoints were resolved in (the session's live
    graph of the domain). The write is one overlay op (``graph_runtime``): the
    file is not rewritten. On a frozen workspace the status is applied in
    memory only, as before.

    Returns False when the upsert refused the edge (a Tier-0-source edge the
    graph does not keep), so a caller never reports a status it did not record.
    """
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    with graph_runtime.mutate(shell, domain, origin="update_edge_status_by_labels") as live:
        written = upsert_edge(
            live if live is not None else graph,
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            edge_type="runtime",
            status=status,
            notes=notes,
        )
    if not written:
        print_info_debug(
            "attack-graph: Edge status update skipped: "
            f"domain={mark_sensitive(domain, 'domain')} relation={relation} status={status} "
            f"from={markup_object_label(from_label)} to={markup_object_label(to_label)} "
            "reason=upsert_refused_tier0_source"
        )
        return False
    print_info_debug(
        "[attack-graph] Edge status updated: "
        f"domain={mark_sensitive(domain, 'domain')} relation={relation} status={status} "
        f"from={markup_object_label(from_label)} to={markup_object_label(to_label)}"
    )
    return True


def _graph_for_runtime_write(shell: object, domain: str) -> dict[str, Any]:
    """The graph a runtime writer resolves endpoints in: the session's live
    graph of ``domain`` without the deferred post-overlay passes (a status
    write must not pay for them), or the file graph when there is no store."""
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    try:
        live = graph_runtime.live_graph(shell, domain, finalize=False)
    except Exception as exc:  # noqa: BLE001 - an unopenable store: the file graph
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        live = None
    # No store yet (a 14.0.x workspace, a fresh domain): resolve in the file
    # graph; the write itself creates the store and imports that graph, which
    # keeps every node id.
    return live if live is not None else load_attack_graph(shell, domain)


def _is_cross_domain_relation(relation: str) -> bool:
    """True when ``relation`` is a modeled cross-domain / cross-forest escalation.

    Reuses the SSOT set from ``attack_graph_core`` so a new cross-domain edge
    (RaiseChild, a future bidirectional inter-forest edge) inherits the
    owning-graph write-back routing with no per-technique change here.
    """
    return _normalize_relation_key(relation) in (
        attack_graph_core._CROSS_DOMAIN_ESCALATION_RELATIONS  # noqa: SLF001
    )


def _route_cross_domain_status_to_owning_graph(
    shell: object,
    path_domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
    status: str,
    notes: dict[str, Any] | None,
) -> bool:
    """Write a cross-domain edge's status into whichever domain graph OWNS it.

    A cross-domain edge (CrossOrgTgtDelegation, RaiseChild, …) spans two domains,
    so it is persisted in ONE of them (the trusting / child side), which is often
    NOT the path's own domain.  When the endpoints do not resolve in the
    path-domain graph, walk every OTHER persisted domain graph and write the
    status into the one whose graph resolves BOTH endpoints — "an edge whose
    endpoints span two domains gets its status written to whichever domain graph
    persists it".

    Returns True when it found the owning graph and wrote the status.
    """
    for other_domain in list_domains_with_attack_graph(shell):
        if str(other_domain).strip().lower() == str(path_domain).strip().lower():
            continue
        other_graph = load_attack_graph(shell, other_domain)
        from_id, to_id = _resolve_edge_endpoints_in_graph(
            other_graph, from_label=from_label, relation=relation, to_label=to_label
        )
        if not from_id or not to_id:
            continue
        if not _write_edge_status_in_graph(
            shell,
            other_domain,
            other_graph,
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            status=status,
            from_label=from_label,
            to_label=to_label,
            notes=notes,
        ):
            return False
        print_info_debug(
            "[attack-graph] Cross-domain edge status routed to owning graph: "
            f"path_domain={mark_sensitive(path_domain, 'domain')} "
            f"owning_domain={mark_sensitive(other_domain, 'domain')} "
            f"relation={relation} status={status}"
        )
        return True
    return False


def _trust_partner_domain_sid(
    shell: object, domain: str, partner_fqdn: str
) -> tuple[bool, str | None]:
    """Whether ``partner_fqdn`` is a domain the workspace knows, and its SID.

    Known means the path domain records a trust to it, or the workspace holds
    it as a domain. The SID (the trust's ``partner_sid``, else the domain's own
    ``domain_sid``) keys the node the way the collector would, so a later
    collection of that domain merges onto it instead of duplicating it.
    """
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return False, None
    wanted = partner_fqdn.strip().rstrip(".").lower()
    known = False
    sid: str | None = None
    origin = domains_data.get(domain)
    if isinstance(origin, dict):
        for trust in origin.get("trusts") or ():
            if not isinstance(trust, dict):
                continue
            if str(trust.get("target_domain") or "").strip().rstrip(".").lower() == wanted:
                known = True
                sid = str(trust.get("partner_sid") or "").strip() or None
                break
    for key, entry in domains_data.items():
        if str(key or "").strip().rstrip(".").lower() != wanted:
            continue
        known = True
        if sid is None and isinstance(entry, dict):
            sid = str(entry.get("domain_sid") or "").strip() or None
        break
    return known, sid


def _materialize_trust_partner_domain_endpoint(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    from_id: str,
    to_label: str,
) -> bool:
    """Add the trust partner's Domain node so a cross-domain step can be recorded.

    A cross-domain escalation (RaiseChild, CrossOrgTgtDelegation) whose target
    domain was never collected (it sits outside the engagement scope, say) has
    no Domain node in any persisted graph, so its outcome, a refusal included,
    had nothing to land on and every surface showed the route as unmapped. The
    node added here is the one :func:`attack_graph_core._ensure_trusted_domain_node`
    synthesizes for a trust partner in memory, with the same provenance
    (``synthesized_from = trusted_domain_inventory``). Only for a domain the
    workspace knows through a trust or as a domain, and only when the source
    endpoint already resolves. Returns True when it added the node.
    """
    partner = str(to_label or "").strip().rstrip(".")
    if not from_id or not partner or "." not in partner:
        return False
    if any(sep in partner for sep in ("@", "\\", "/")):
        return False
    known, sid = _trust_partner_domain_sid(shell, domain, partner)
    if not known:
        return False
    from adscan_internal.services import graph_runtime  # noqa: PLC0415

    with graph_runtime.mutate(shell, domain, origin="trust_partner_domain_node") as live:
        target = live if live is not None else graph
        nodes_map = target.get("nodes")
        if not isinstance(nodes_map, dict):
            return False
        before = set(nodes_map)
        added = attack_graph_core._ensure_trusted_domain_node(  # noqa: SLF001
            nodes_map, partner, sid
        )
        if added:
            graph_runtime.record_direct_writes(
                target, node_ids=[node_id for node_id in nodes_map if node_id not in before]
            )
        return added


class MissingNotExecutedReasonError(AssertionError):
    """A step of an offered or executed route was persisted as not run with no reason."""


def _strict_not_executed_reason() -> bool:
    """Raise on a missing reason under tests (or when asked); record a fallback otherwise."""
    return bool(
        os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("ADSCAN_STRICT_NOT_EXECUTED_REASON") == "1"
    )


def _ensure_not_executed_reason(
    shell: object,
    domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
    status: str,
    notes: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Guarantee a not-run step of a route under execution carries a declared reason.

    The status says what happened (not run); ``details.not_executed_reason``
    says why, from the declared set (``route_execution_gap``). Inside a route
    ADscan offered or is executing (an active execution run), a not-run write
    with no declared reason, neither in the write nor already on the edge, is a
    defect: under tests it raises, at runtime it records the declared fallback
    (which the coverage gate still flags) and reports it to telemetry. Never a
    silent blank. Outside a route (a collection write, a REPL command) nothing
    is required.
    """
    from adscan_core.reporting.route_execution_gap import (  # noqa: PLC0415
        FALLBACK_NOT_EXECUTED_REASON,
        is_not_run_status,
        missing_not_executed_reason,
    )
    from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
        get_active_execution_run,
    )

    if not is_not_run_status(status) or get_active_execution_run(shell) is None:
        return notes
    if not missing_not_executed_reason(status, notes):
        return notes
    try:
        existing = edge_notes_by_labels(
            shell, domain, from_label=from_label, relation=relation, to_label=to_label
        )
    except Exception:  # noqa: BLE001 - unreadable edge: judge the write alone
        existing = {}
    if not missing_not_executed_reason(status, notes, existing):
        return notes
    message = (
        "A step of a route under execution was persisted as not run with no "
        f"declared reason: relation={relation} status={status or 'none'}"
    )
    if _strict_not_executed_reason():
        raise MissingNotExecutedReasonError(message)
    telemetry.capture_exception(MissingNotExecutedReasonError(message))
    print_info_debug(f"attack-graph: {message}; recording {FALLBACK_NOT_EXECUTED_REASON}")
    return {**(notes or {}), "not_executed_reason": FALLBACK_NOT_EXECUTED_REASON}


def update_edge_status_by_labels(
    shell: object,
    domain: str,
    *,
    from_label: str,
    relation: str,
    to_label: str,
    status: str,
    notes: dict[str, Any] | None = None,
) -> bool:
    """Update an edge status by matching node labels (best-effort).

    This is used by interactive CLI flows where we only have display labels.
    Note: attack-path counts are derived from the curated client path set at scan
    completion (``services.attack_path_counts``) rather than tracked at runtime.

    Every step outcome of an attack-path run is persisted through here, so this
    is also where the active run (if any) observes it. The observation happens
    before node resolution, so a status the graph cannot place still reaches
    the operator's run view. An attempted status also gets its reason category
    stamped here (``stamp_failure_reason_code``).
    """
    from adscan_core.reporting.execution_failure_explanations import (  # noqa: PLC0415
        stamp_failure_reason_code,
    )
    from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
        notify_edge_status,
    )

    # An attempted step records the reason category of THIS attempt on the
    # edge, so the reports and the web CTEM state it without re-deriving it
    # from free text. One seam: every branch persists its outcome here.
    notes = stamp_failure_reason_code(status, notes, relation=relation)
    notes = _ensure_not_executed_reason(
        shell,
        domain,
        from_label=from_label,
        relation=relation,
        to_label=to_label,
        status=status,
        notes=notes,
    )
    notify_edge_status(
        shell,
        relation=relation,
        from_label=from_label,
        to_label=to_label,
        status=status,
        notes=notes,
    )
    graph = _graph_for_runtime_write(shell, domain)
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        print_info_debug(
            "[attack-graph] Edge status update skipped: "
            f"domain={mark_sensitive(domain, 'domain')} relation={relation} status={status} "
            "reason=missing_nodes_map"
        )
        return False

    from_norm = _normalize_account(from_label)
    to_norm = _normalize_account(to_label)
    if not from_norm or not to_norm:
        print_info_debug(
            "[attack-graph] Edge status update skipped: "
            f"domain={mark_sensitive(domain, 'domain')} relation={relation} status={status} "
            f"from={markup_object_label(from_label)} to={markup_object_label(to_label)} "
            "reason=invalid_endpoint_labels"
        )
        return False

    from_id, to_id = _resolve_edge_endpoints_in_graph(
        graph, from_label=from_label, relation=relation, to_label=to_label
    )
    if not from_id or not to_id:
        # A cross-domain edge (CrossOrgTgtDelegation, RaiseChild, future
        # bidirectional inter-forest edges) spans two domains, so it is persisted
        # in the OTHER domain's graph (the trusting / child side) — not the path's
        # own domain. When the terminal node is not in THIS graph but the relation
        # is cross-domain, route the write to the graph that actually holds the
        # edge, rather than dropping the status. Generalized via the SSOT relation
        # set — no per-technique special-casing.
        if _is_cross_domain_relation(relation):
            if _route_cross_domain_status_to_owning_graph(
                shell,
                domain,
                from_label=from_label,
                relation=relation,
                to_label=to_label,
                status=status,
                notes=notes,
            ):
                return True
            # No persisted graph holds the target domain (it was never
            # collected): materialize the trust partner's Domain node in the
            # path domain's graph so the outcome, a scope refusal included, is
            # recorded on an edge every surface reads.
            if _materialize_trust_partner_domain_endpoint(
                shell, domain, graph, from_id=from_id, to_label=to_label
            ):
                from_id, to_id = _resolve_edge_endpoints_in_graph(
                    graph, from_label=from_label, relation=relation, to_label=to_label
                )
                if from_id and to_id:
                    print_info_debug(
                        "[attack-graph] Trust partner Domain node materialized for a "
                        f"step outcome: domain={mark_sensitive(domain, 'domain')} "
                        f"relation={relation} to={markup_object_label(to_label)}"
                    )
                    return _write_edge_status_in_graph(
                        shell,
                        domain,
                        graph,
                        from_id=from_id,
                        to_id=to_id,
                        relation=relation,
                        status=status,
                        from_label=from_label,
                        to_label=to_label,
                        notes={
                            **(notes or {}),
                            "synthesized_from": "step_outcome",
                            attack_graph_core.ENGINE_FOLLOWUP_ORIGIN_KEY: (
                                attack_graph_core.ENGINE_FOLLOWUP_ORIGIN
                            ),
                            attack_graph_core.ENGINE_FOLLOWUP_PARENT_KEY: (
                                f"trust:{str(domain).strip().lower()}->"
                                f"{str(to_label).strip().rstrip('.').lower()}"
                            ),
                        },
                    )

        # Only the sampled node LABELS are marked: the counts and the kind
        # census carry no identity and must stay readable in a recording — they
        # are what tells "no node of this kind exists" apart from "it exists
        # under another label".
        diagnosis = describe_node_resolution_failure(
            nodes_map,
            from_label=from_label,
            to_label=to_label,
            from_id=from_id,
            to_id=to_id,
            mask_label=lambda value: markup_object_label(value),
        )
        print_info_debug(
            "attack-graph: Edge status update skipped: "
            f"domain={mark_sensitive(domain, 'domain')} relation={relation} status={status} "
            f"from={markup_object_label(from_label)} to={markup_object_label(to_label)} "
            f"reason=edge_nodes_not_found from_id={mark_sensitive(from_id or 'N/A', 'detail')} "
            f"to_id={mark_sensitive(to_id or 'N/A', 'detail')} "
            f"{diagnosis}"
        )
        if str(status or "").strip().lower() in _PROVEN_EDGE_STATUSES:
            # Losing a PROVEN step is the expensive failure: the compromise
            # happened but the graph — and therefore the report and the web
            # CTEM — never record it. Surface it above debug-only noise.
            print_warning_debug(
                "attack-graph: a PROVEN attack step could not be recorded: "
                f"relation={relation} status={status} "
                f"from={markup_object_label(from_label)} to={markup_object_label(to_label)} "
                f"{diagnosis}"
            )
        return False

    return _write_edge_status_in_graph(
        shell,
        domain,
        graph,
        from_id=from_id,
        to_id=to_id,
        relation=relation,
        status=status,
        from_label=from_label,
        to_label=to_label,
        notes=_notes_with_route_actor(
            shell,
            graph,
            from_id=from_id,
            to_id=to_id,
            relation=relation,
            notes=_notes_with_adcs_run_record(shell, relation, notes),
            from_label=from_label,
            to_label=to_label,
        ),
    )


def _notes_with_adcs_run_record(
    shell: object, relation: str, notes: dict[str, Any] | None
) -> dict[str, Any] | None:
    """``notes`` plus the authority an executed AD CS step went through.

    The ONE place the run record reaches an AD CS step's status write, whatever
    branch wrote it (``services.adcs.step_run_record``). Never raises.
    """
    try:
        from adscan_internal.services.adcs.step_run_record import (  # noqa: PLC0415
            with_execution_ca,
        )

        return with_execution_ca(shell, relation, notes)
    except Exception as exc:  # noqa: BLE001 - a record never loses a status
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return notes


def _notes_with_route_actor(
    shell: object,
    graph: dict[str, Any],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    notes: dict[str, Any] | None,
    from_label: str = "",
    to_label: str = "",
) -> dict[str, Any] | None:
    """``notes`` plus who acted on this step FOR THE ROUTE BEING EXECUTED.

    An edge is shared by every route that crosses it and its notes are
    last-writer-wins, so the acting account is also recorded per route
    (``adscan_core.reporting.route_step_actor``): the active run's route key
    maps to the actor this outcome names, merged into what the edge already
    holds for other routes. Outside an attack-path run, or when the outcome
    names no actor, the notes are returned unchanged. Never raises.

    This is also the ONE seam where the route's own verdict on the step is
    stamped (``route_artifact_registry.apply_route_step_actor_stamp``): whether
    it ran with the route's own material, read from the actor the resolver
    recorded for this step. Every branch's status write passes here, so no
    branch stamps it itself, and a value another route left on the shared edge
    is never inherited: the route's verdict does not depend on which write
    lands last.
    """
    try:
        from adscan_internal.services.route_artifact_registry import (  # noqa: PLC0415
            active_route_scope,
            apply_route_step_actor_stamp,
        )

        route_scope = active_route_scope(shell)
        if route_scope is not None:
            notes = apply_route_step_actor_stamp(
                shell,
                notes,
                relation=relation,
                from_label=from_label,
                to_label=to_label,
            )
    except Exception as exc:  # noqa: BLE001 - recording an actor never loses a status
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        route_scope = None
    try:
        from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
            ROUTE_ACTORS_KEY,
            actor_entry_from_notes,
            merge_route_actor,
            route_key_for_record,
            route_step_triples,
        )
        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            get_active_execution_run,
        )

        run = get_active_execution_run(shell)
        if run is None:
            return notes
        entry = actor_entry_from_notes(notes)
        # The route being executed: the innermost route scope (a route executed
        # from inside another one reports into the enclosing run but is its own
        # route), else the run's.
        summary = (
            route_scope.summary
            if route_scope is not None and route_scope.summary is not None
            else getattr(run, "summary", None)
        )
        key = route_key_for_record(summary)
        if not entry or not key:
            return notes
        existing: Any = None
        relation_key = str(relation or "").strip().lower()
        for edge in graph.get("edges") or ():
            if (
                isinstance(edge, dict)
                and str(edge.get("from") or "") == from_id
                and str(edge.get("to") or "") == to_id
                and str(edge.get("relation") or "").strip().lower() == relation_key
            ):
                edge_notes = edge.get("notes")
                if isinstance(edge_notes, dict):
                    existing = edge_notes.get(ROUTE_ACTORS_KEY)
                break
        return {
            **(notes or {}),
            ROUTE_ACTORS_KEY: merge_route_actor(
                existing, key, entry, route=route_step_triples(summary)
            ),
        }
    except Exception as exc:  # noqa: BLE001 - recording an actor never loses a status
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return notes


#: Note key recording the principal ADscan authenticated as when it performed a
#: replication. Distinguishes an edge proven by an observed execution from one
#: that merely describes who holds replication rights.
_DCSYNC_EXECUTED_AS_NOTE = "dcsync_executed_as"


def _dcsync_grant_exercised_by(
    graph: dict[str, Any],
    *,
    user: str,
) -> tuple[str, str] | None:
    """Return the ``(from_label, to_label)`` of the DCSync grant ``user`` used.

    A ``DCSync -> Domain`` edge answers one of two very different questions.
    Either ADscan authenticated as a principal covered by that grant and pulled
    the directory through it, or the directory simply grants some principal
    replication rights — canonically ``Domain Controllers``, which holds them
    because replicating is what the group is for. Only the first is evidence.

    Which grant authorised a replication is decided by the executing
    principal's Kerberos token: its own SID plus every group SID it transitively
    belongs to. An edge sourced from inside that token was exercised; anything
    else was not. Group expansion reuses the cycle-safe, depth-capped SID
    closure SSOT (:func:`build_sid_group_closure`) over the graph's own
    ``MemberOf`` edges, so the ids compare directly against an edge's ``from``.

    Only EXISTING ``DCSync -> Domain`` edges are considered, and exactly one is
    returned. Both matter: the caller feeds the labels to
    :func:`update_edge_status_by_labels`, which would otherwise CREATE an edge
    that the directory never granted; and when a token happens to cover two
    grants, one replication is evidence for one of them, so claiming both would
    reintroduce the inflation this resolution exists to remove. A grant on the
    principal's own account wins over a grant it inherits from a group, then
    node id, so the choice is stable across runs.

    Args:
        graph: The loaded attack graph.
        user: The principal ADscan authenticated as (sAMAccountName, UPN or
            ``DOMAIN\\user`` — resolved alias-aware).

    Returns:
        The endpoint labels of the exercised grant, or ``None`` when the
        principal does not resolve in this graph (a foreign principal reaching
        in over a trust) or holds no DCSync edge onto the domain.
    """
    from adscan_internal.services.collector.share_ntfs_verification import (
        build_sid_group_closure,
    )

    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not nodes or not edges:
        return None

    candidates = resolve_graph_node_candidates(nodes, user)
    if not candidates:
        return None
    # An AD graph legitimately renders several objects under one label (a
    # CertTemplate named after the account it was cloned for, say), and only an
    # account can carry a Kerberos token.
    seed = next(
        (
            node_id
            for node_id in candidates
            if str((nodes.get(node_id) or {}).get("kind") or "")
            in {"User", "Computer", "Group", "ManagedServiceAccount"}
        ),
        candidates[0],
    )
    seed_key = seed.upper()

    member_of = [
        (str(edge.get("from") or ""), str(edge.get("to") or ""))
        for edge in edges
        if isinstance(edge, dict)
        and _normalize_relation_key(edge.get("relation")) == "memberof"
    ]
    token_scope = {seed_key} | set(
        build_sid_group_closure(member_of).get(seed_key, frozenset())
    )

    domain_node_ids = {
        node_id
        for node_id, node in nodes.items()
        if isinstance(node, dict) and _node_is_domain(node)
    }
    if not domain_node_ids:
        return None

    matches: list[tuple[int, str, str, str]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if _normalize_relation_key(edge.get("relation")) != "dcsync":
            continue
        to_id = str(edge.get("to") or edge.get("to_id") or "")
        if to_id not in domain_node_ids:
            continue
        from_id = str(edge.get("from") or edge.get("from_id") or "")
        if from_id.upper() not in token_scope:
            continue
        from_label = str((nodes.get(from_id) or {}).get("label") or "").strip()
        to_label = str((nodes.get(to_id) or {}).get("label") or "").strip()
        if not from_label or not to_label:
            continue
        matches.append(
            (0 if from_id.upper() == seed_key else 1, from_id, from_label, to_label)
        )

    if not matches:
        return None
    matches.sort()
    _, _, best_from_label, best_to_label = matches[0]
    if len(matches) > 1:
        print_info_debug(
            "attack-graph: the replicating principal holds several DCSync grants; "
            "one replication proves one grant, so recording only "
            f"{markup_object_label(best_from_label)} "
            f"(candidates={len(matches)})."
        )
    return best_from_label, best_to_label


def principal_holds_dcsync_grant(shell: object, domain: str, user: str) -> bool:
    """True when ``user`` (via its group closure) is the source of a DCSync grant.

    Reads the domain's attack graph and checks whether ``user`` — or any group in
    its membership closure — is the ``from`` of a ``DCSync -> Domain`` edge
    collected from the directory's ACLs. This is the "explicit replication-rights
    holder" leg of the ``pwned`` verification (``REPLICATION_RIGHTS_VERIFIED``):
    a principal that can replicate the domain's credentials even though it is not
    a member of Domain Admins / Enterprise Admins / Administrators. Best-effort:
    any failure (graph unavailable) returns ``False`` — never a false positive.
    """
    if not user or not str(user).strip():
        return False
    try:
        graph = load_attack_graph(shell, domain)
        if not isinstance(graph, dict):
            return False
        return _dcsync_grant_exercised_by(graph, user=str(user).strip()) is not None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def record_executed_dcsync_edge(
    shell: object,
    domain: str,
    *,
    user: str | None = None,
) -> bool:
    """Mark the one ``DCSync -> Domain`` edge ADscan actually replicated through.

    Called when ADscan has replicated the domain's credential database from the
    Domain Controller (a full NTDS "all" walk — the authoritative
    ``dcsync_all_done`` signal). A DCSync driven by the attack-path executor
    marks its own edge like any other step; this exists for the replication that
    does NOT flow through that machinery — the post-compromise "all" dump from
    an already-Domain-Admin context. Without it that takeover leaves its
    terminal DCSync step at ``discovered`` and the client report contradicts its
    own "domain compromised" headline.

    DCSync is recorded exactly like every other attack step: one execution marks
    the one edge it executed, through the shared per-edge seam
    (:func:`update_edge_status_by_labels`, matching on
    ``(from_label, relation, to_label)``). It does NOT sweep the relation. A
    ``Domain Controllers -> DCSync -> <domain>`` edge stays as collected —
    replication rights that group holds by design, real exposure worth
    reporting, but not something ADscan demonstrated — and becomes ``success``
    only if a step is ever executed from there. Presenting it otherwise reuses
    one replication as several and attributes a step to a principal ADscan never
    authenticated as, which costs more than the missing status it was fixing:
    proof is the whole claim.

    Naming the edge is the only work this function adds over the seam. When a
    DCSync step is executing, its own context already names it. Otherwise the
    grant is resolved from the executing principal's token
    (:func:`_dcsync_grant_exercised_by`), because a standalone replication has
    no step context to name an edge with.

    Best-effort: never raises.

    Args:
        shell: The ADscan shell instance.
        domain: Domain whose directory was replicated.
        user: The principal ADscan authenticated as. Without it, and with no
            active DCSync step, nothing is recorded — a replication can only be
            evidence for the grant its executor actually held.

    Returns:
        ``True`` when an edge was recorded.
    """
    executing_user = str(user or "").strip()
    notes: dict[str, Any] = {
        # The synthetic DC-bridge models an unexecuted replication as
        # ``theoretical``; the one we just performed no longer is.
        "theoretical": False,
    }
    if executing_user:
        notes["user"] = executing_user
        notes[_DCSYNC_EXECUTED_AS_NOTE] = executing_user

    # A DCSync attack-path step names its own edge — the same context every
    # other step marks itself through, and more authoritative than any
    # after-the-fact attribution.
    try:
        from adscan_internal.services.attack_graph_runtime_service import (
            get_active_step,
            update_active_step_status,
        )

        active = get_active_step(shell)
        if (
            active is not None
            and active.domain == domain
            and _normalize_relation_key(active.relation) == "dcsync"
        ):
            return bool(
                update_active_step_status(
                    shell, domain=domain, status="success", notes=notes
                )
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    if not executing_user:
        print_info_debug(
            "attack-graph: DCSync replication recorded without an executing "
            f"principal for domain={mark_sensitive(domain, 'domain')} — no edge "
            "can be attributed, so none is marked."
        )
        return False

    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False
    if not isinstance(graph, dict):
        return False

    exercised = _dcsync_grant_exercised_by(graph, user=executing_user)
    if exercised is None:
        print_info_debug(
            "attack-graph: no DCSync grant in this domain's graph is covered by "
            f"the replicating principal: domain={mark_sensitive(domain, 'domain')} "
            f"user={mark_sensitive(executing_user, 'user')} — leaving every DCSync "
            "edge as collected rather than crediting a principal ADscan never "
            "authenticated as."
        )
        return False

    from_label, to_label = exercised
    return update_edge_status_by_labels(
        shell,
        domain,
        from_label=from_label,
        relation="DCSync",
        to_label=to_label,
        status="success",
        notes=notes,
    )


def get_node_by_label(
    shell: object, domain: str, *, label: str
) -> dict[str, Any] | None:
    """Return a persisted attack-graph node by display label.

    This is a convenience helper for runtime executors (attack path execution,
    privilege confirmation, etc.) that only have the UI label available.

    Args:
        shell: Shell instance used to load the attack graph.
        domain: Primary domain for which the graph is loaded. When the workspace
            holds more than one domain graph, the MERGED multi-domain graph is
            searched (primary ``domain`` first), so a node that lives in a trusted
            in-scope domain — the target/source of a cross-domain attack-path step
            — resolves here. In the single-domain case this is byte-identical to
            loading ``domain``'s own graph.
        label: UI label of the node (e.g. ``WINTERFELL$``).

    Returns:
        Node dict when found, otherwise None.
    """
    label_clean = str(label or "").strip()
    if not label_clean:
        return None
    graph = _load_attack_graph_for_paths(shell, domain)
    node_id = _find_node_id_by_label(graph, label_clean)
    if not node_id:
        return None
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    node = nodes_map.get(node_id) if isinstance(nodes_map, dict) else None
    return node if isinstance(node, dict) else None


def path_to_display_record(graph: dict[str, Any], path: AttackPath) -> dict[str, Any]:
    """Convert an AttackPath to the low-level display-record shape.

    Important:
        This helper intentionally performs only graph-local shaping. It does not
        apply shell-aware UX enrichment such as affected-user fallbacks. Use
        `get_attack_path_summaries()` for any user-facing CLI/web flow.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    context_relations = _CONTEXT_RELATIONS_LOWER

    # Environment coordinates for the per-step independent-verification commands
    # (the catalog renders {dc_ip}/{domain} into the copy-paste verify block).
    # Both are graph-level facts stamped by ``save_attack_graph`` — the domain
    # name always, and the DC/KDC IP resolved once there via the ``resolve_dc_ip``
    # SSOT. Stamping them into every step's ``details`` here means both the report
    # (which re-renders verify at PDF-build time) and the attack-path snapshot
    # (which bakes the ``knowledge`` block the web CTEM consumes) inherit real
    # values for free — no seam re-resolves them. Absent (an older graph written
    # before the stamp, or a domain with no resolvable DC) → left unset, and the
    # catalog degrades to the literal ``<dc_ip>``/``<domain>`` token.
    _graph_dc_ip = str(graph.get("dc_ip") or "").strip()
    _graph_domain = str(graph.get("domain") or "").strip()
    _graph_netbios = str(graph.get("netbios") or "").strip()
    _graph_dc_fqdn = str(graph.get("dc_fqdn") or "").strip()
    _graph_scan_principal = str(graph.get("scan_principal") or "").strip()

    def _stamp_env(details: dict[str, Any]) -> dict[str, Any]:
        """Attach the environment coordinates to a step's details when known."""
        if _graph_dc_ip:
            details.setdefault("dc_ip", _graph_dc_ip)
        if _graph_domain:
            details.setdefault("domain", _graph_domain)
        if _graph_netbios:
            details.setdefault("netbios_domain", _graph_netbios)
        if _graph_dc_fqdn:
            details.setdefault("dc_fqdn", _graph_dc_fqdn)
        if _graph_scan_principal:
            details.setdefault("scan_principal", _graph_scan_principal)
        return details

    def label(node_id: str) -> str:
        node = nodes_map.get(node_id)
        if isinstance(node, dict):
            return str(node.get("label") or node_id)
        return node_id

    def _node_identity(node_id: str) -> dict[str, str]:
        """Return this node's REAL, machine-resolvable identifiers.

        ``label()`` above returns the humanized, realm-qualified display name
        (e.g. ``"EXCHANGE WINDOWS PERMISSIONS@HTB.LOCAL"``) — good for prose,
        but not a value any AD tool actually resolves: it is neither a real
        ``sAMAccountName`` (case differs, and the ``@REALM`` suffix is not
        part of the attribute), a distinguished name, nor a DNS hostname. The
        per-step independent-verification commands need the OBJECT'S OWN
        identifiers, sourced from graph node ``properties`` (populated by the
        native collector), so a copy-pasted ``Get-ADObject``/``-ComputerName``
        command in the client report actually resolves the finding instead of
        silently matching nothing. Empty strings when a field is not carried
        on this node (e.g. a Domain object has no ``sAMAccountName``).
        Read through the shared step-identity SSOT, the same reader the report
        pipeline uses.
        """
        from adscan_internal.services.step_identity import (  # noqa: PLC0415
            node_identity_from_node,
        )

        return node_identity_from_node(nodes_map.get(node_id))

    nodes = [label(path.source_id)]
    relations: list[str] = []
    for step in path.steps:
        relations.append(step.relation)
        nodes.append(label(step.to_id))

    # A pure coverage-declaration marker (the fallback floor's synthetic
    # ``reached_not_materialized`` record) is NOT a real attack step. Branch on it
    # FIRST so it derives the dedicated ``coverage_sample`` status and never rolls
    # into ``attempted``. Mirrors the sibling in ``attack_graph_core``.
    _is_coverage_marker = attack_graph_core.is_coverage_marker_path(path.steps)

    derived_status = "theoretical"
    executable_steps = [
        s
        for s in path.steps
        if isinstance(getattr(s, "relation", None), str)
        and str(s.relation).strip().lower() not in context_relations
    ]
    statuses = [
        s.status.lower()
        for s in executable_steps
        if isinstance(s.status, str) and s.status
    ]
    if _is_coverage_marker:
        derived_status = attack_graph_core.COVERAGE_SAMPLE_STATUS
    elif statuses and all(s == "success" for s in statuses):
        derived_status = "exploited"
    elif any(s in {"attempted", "failed", "error"} for s in statuses):
        derived_status = "attempted"
    elif any(s == "unavailable" for s in statuses):
        derived_status = "unavailable"
    elif any(s == "blocked" for s in statuses) or any(
        classify_relation_support(str(s.relation or "").strip().lower()).kind
        == "policy_blocked"
        for s in executable_steps
    ):
        derived_status = "blocked"
    elif any(s == "closed_by_configuration" for s in statuses):
        # A relay avenue ADscan observed to be CLOSED with certainty by the
        # environment's configuration/topology (signing/CBT/no-ADCS/MAQ/single-DC
        # reflection). A POSITIVE exposure fact — never a risk/held status.
        derived_status = "closed_by_configuration"
    elif any(s == "unsupported" for s in statuses) or any(
        # Live support classification is the single source of truth: a relation
        # whose catalog ``support_kind`` is ``unsupported`` surfaces as such even
        # when the persisted edge status still carries the pre-flip default
        # (e.g. CrackNTLMv1 flipped supported→unsupported after the graph was
        # last enumerated). Mirrors the live ``policy_blocked`` check above.
        classify_relation_support(str(s.relation or "").strip().lower()).kind
        == "unsupported"
        for s in executable_steps
    ):
        derived_status = "unsupported"

    steps_for_ui: list[dict[str, Any]] = []
    for idx, step in enumerate(path.steps, start=1):
        # A non-executed ``context_only`` hop (MemberOf, credential-reuse pivot)
        # is a structural FACT — surface it as ``structural`` at the data SSOT so
        # every consumer (snapshot/PDF/web) agrees; proven / blocked / config-close
        # statuses are preserved unchanged (see ``derive_step_display_status``).
        step_status = derive_step_display_status(step.relation, step.status)
        relation_key = str(step.relation or "").strip().lower()
        _source_identity = _node_identity(step.from_id)
        _target_identity = _node_identity(step.to_id)
        step_details = {
            "from": label(step.from_id),
            "to": label(step.to_id),
            # The SOURCE's granted Privilege Tier (axis 1), resolved HERE
            # because this is where the graph nodes are in hand — a downstream
            # renderer only ever sees labels, and a label cannot tell you that
            # MEEREEN$ is a domain controller. Consumed by
            # ``attack_step_catalog.render_step_remediation`` to suppress
            # "remove it" advice on a step out of a Tier-0-direct principal
            # (built-in AD hierarchy, not a misconfiguration). Baked as DATA at
            # this SSOT, mirroring how ``derive_step_display_status`` bakes the
            # ``structural`` status, so the PDF and the web read one verdict
            # instead of each re-deriving it.
            "source_privilege_tier": privilege_tier_for_node(
                nodes_map.get(step.from_id)
            ).value,
            # REAL object identifiers (sAMAccountName / DN / dNSHostName) for
            # the independent-verification commands — see ``_node_identity``.
            # Stamped here (not derived downstream from the display label)
            # because this is the one place the graph node is in hand.
            "source_dn": _source_identity["dn"],
            "target_dn": _target_identity["dn"],
            "source_samaccountname": _source_identity["samaccountname"],
            "target_samaccountname": _target_identity["samaccountname"],
            "source_dnshostname": _source_identity["dnshostname"],
            "target_dnshostname": _target_identity["dnshostname"],
            **(step.notes or {}),
        }
        # ``from`` / ``to`` name the graph nodes whatever the notes carry: the
        # route id and the ledger step lookup read them as the endpoints.
        step_details["from"] = label(step.from_id)
        step_details["to"] = label(step.to_id)
        from adscan_internal.services.step_identity import (  # noqa: PLC0415
            stamp_gpo_guid,
        )

        stamp_gpo_guid(step_details, _source_identity, _target_identity)
        if relation_key.startswith("adcs") or relation_key in {
            "coerceandrelayntlmtoadcs",
        }:
            step_details.setdefault(
                "templates_summary",
                format_adcs_templates_summary(step_details),
            )
            display_to = resolve_adcs_display_target(
                step.relation,
                step_details,
                fallback_target=str(step_details.get("to") or ""),
            )
            if display_to and display_to != str(step_details.get("to") or ""):
                step_details.setdefault(
                    "impact_target", str(step_details.get("to") or "")
                )
                step_details["display_to"] = display_to
        from adscan_internal.services.destructive_action_policy import (  # noqa: PLC0415
            safety_abstention_notes,
        )

        _target_node_for_safety = nodes_map.get(step.to_id)
        safety_notes = safety_abstention_notes(
            relation_key,
            _target_identity.get("kind") or None,
            target=_target_node_for_safety
            if isinstance(_target_node_for_safety, dict)
            else None,
        )
        steps_for_ui.append(
            {
                "step": idx,
                "action": step.relation,
                "status": step_status,
                "details": _stamp_env(
                    {
                        **step_details,
                        # A hard-blocked safety abstention is stamped
                        # ``dangerous_destructive`` (routed via the single classifier)
                        # so it renders under "Not executed for safety"; never
                        # downgrade it to ``dangerous`` here.
                        **(
                            safety_notes
                            if safety_notes is not None
                            else (
                                {
                                    "blocked_kind": "dangerous",
                                    "reason": "High-risk / potentially disruptive (disabled by design)",
                                }
                                if classify_relation_support(relation_key).kind
                                == "policy_blocked"
                                and str(step_status or "").strip().lower() == "blocked"
                                else {}
                            )
                        ),
                    }
                ),
            }
        )

    return {
        "nodes": nodes,
        "relations": relations,
        # Some relations are context-only (e.g. runtime `MemberOf` expansion) and should
        # not affect the perceived "effort" or exploitation status of a path.
        "length": sum(
            1
            for rel in relations
            if str(rel or "").strip().lower() not in context_relations
        ),
        "source": nodes[0] if nodes else "",
        "target": nodes[-1] if nodes else "",
        # The terminal IS the path's own last node. A privileged-group
        # escalation now reaches the domain object through a REAL derived edge
        # (``privileged_group_escalation``), so the walked path already ends at
        # that domain node and no render-time rewrite is needed.
        "terminal_target_label": label(path.target_id),
        "status": derived_status,
        "steps": steps_for_ui,
    }


def ensure_entry_node(graph: dict[str, Any], *, label: str) -> str:
    """Ensure a synthetic non-principal entry node exists."""
    node = {
        "name": label,
        "kind": ["Entry"],
        "properties": {"name": label},
    }
    _mark_synthetic_node_record(node, domain="", source="fallback_entry")
    upsert_nodes(graph, [node])
    return _node_id(node)


def _mark_synthetic_node_record(
    node_record: dict[str, Any],
    *,
    domain: str,
    source: str,
) -> dict[str, Any]:
    """Attach synthetic metadata to a node record (in-place)."""
    props = node_record.get("properties")
    if not isinstance(props, dict):
        props = {}
        node_record["properties"] = props
    props.setdefault("synthetic", True)
    props.setdefault("synthetic_source", source)
    props.setdefault("synthetic_domain", str(domain or "").strip().upper())
    return node_record


def ensure_entry_node_for_domain(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    label: str,
    entry_kind: str | None = None,
) -> str:
    """Ensure an entry node exists, preferring BloodHound-backed nodes when possible.

    For some entry vectors (e.g. "Domain Users") we prefer persisting the real
    BloodHound node (RID 513) to avoid language-dependent naming. When the
    BloodHound service is unavailable or the lookup fails, we fall back to a
    synthetic node label.
    """
    label_clean = (label or "").strip()
    if label_clean.lower() == "domain users":
        # "Domain Users" is the callers' token for the RID-513 group, whose name
        # is localized on a domain created in another language: resolve it to
        # the directory's own name so the entry lands on the real node.
        from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
            DOMAIN_USERS_RID,
            resolve_domain_group,
        )

        domain_users = resolve_domain_group(shell, domain, DOMAIN_USERS_RID)
        if domain_users.name_resolved and domain_users.name.lower() != label_clean.lower():
            label_clean = domain_users.name
    special_entry = _resolve_special_principal_entry(shell, domain, graph, label_clean)
    if special_entry:
        return special_entry

    resolved_principal = _resolve_bloodhound_principal_entry(
        shell,
        domain,
        graph,
        label_clean,
        entry_kind=entry_kind,
    )
    if resolved_principal:
        return resolved_principal

    if label_clean.lower() == "domain users":
        scoped_label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
            domain, label_clean
        )
        node_record = {
            "name": scoped_label,
            "kind": ["Group"],
            "properties": {
                "name": scoped_label,
                "domain": str(domain or "").strip().upper(),
            },
        }
        _mark_synthetic_node_record(
            node_record, domain=domain, source="fallback_domain_users"
        )
        upsert_nodes(graph, [node_record])
        return _node_id(node_record)

    return ensure_entry_node(graph, label=label_clean)


def _resolve_bloodhound_principal_entry(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    label: str,
    *,
    entry_kind: str | None = None,
) -> str | None:
    """Best-effort resolve an arbitrary entry label to a real BH-backed principal node."""
    node_record = _resolve_bloodhound_principal_node(
        shell,
        domain,
        label,
        entry_kind=entry_kind,
        graph=graph,
    )
    if not isinstance(node_record, dict):
        return None
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def _extract_node_object_id(node: dict[str, Any] | None) -> str | None:
    """Return the objectId/objectid value from a node record or node props."""
    if not isinstance(node, dict):
        return None
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    for value in (
        node.get("objectId"),
        node.get("objectid"),
        props.get("objectId"),
        props.get("objectid"),
    ):
        cleaned = str(value or "").strip()
        if cleaned:
            return cleaned
    return None


def _resolve_bloodhound_principal_node(
    shell: object,
    domain: str,
    label: str,
    *,
    object_id: str | None = None,
    entry_kind: str | None = None,
    graph: dict[str, Any] | None = None,
    lookup_name: str | None = None,
) -> dict[str, Any] | None:
    """Best-effort resolve a principal to a BH-backed node record.

    Resolution order:
    1. Existing attack-graph node by label when ``graph`` is provided.
    2. Centralized BloodHound service lookup (objectid-first, then kind-aware).
    3. Legacy per-kind fallback when the service does not expose the unified resolver.
    """
    label_clean = str(label or "").strip()
    if not label_clean:
        return None

    if isinstance(graph, dict):
        node_id = _find_node_id_by_label(graph, label_clean)
        if node_id:
            nodes_map = (
                graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
            )
            node = nodes_map.get(node_id) if isinstance(nodes_map, dict) else None
            if isinstance(node, dict):
                return node

    if not hasattr(shell, "_get_graph_service"):
        return None

    try:
        service = shell._get_graph_service()  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if not service:
        return None

    normalized = _normalize_account(label_clean)
    lookup_name_clean = str(lookup_name or "").strip() or label_clean
    kind_hint = str(entry_kind or "").strip().lower()

    if hasattr(service, "get_principal_node"):
        try:
            matched_kind = ""
            if hasattr(service, "get_principal_node_with_kind"):
                matched = service.get_principal_node_with_kind(  # type: ignore[attr-defined]
                    domain,
                    label_clean,
                    principal_type=kind_hint or None,
                    object_id=object_id,
                    lookup_name=lookup_name_clean,
                )
                matched_kind, node_props = matched if matched else ("", None)
            else:
                node_props = service.get_principal_node(  # type: ignore[attr-defined]
                    domain,
                    label_clean,
                    principal_type=kind_hint or None,
                    object_id=object_id,
                    lookup_name=lookup_name_clean,
                )
            if isinstance(node_props, dict):
                from adscan_internal.services.principal_kind import (  # noqa: PLC0415
                    graph_kind_label,
                    principal_kind_from_properties,
                    principal_kind_from_sid,
                )

                # Evidence only, in order: the kind the caller asked for, the
                # collection the record was found in, the record's own
                # sAMAccountType / objectClass, its SID. Otherwise Unknown, never
                # a kind guessed from the label.
                node_kind = graph_kind_label(
                    (kind_hint if kind_hint in {"user", "group", "computer"} else "")
                    or str(matched_kind or "").lower()
                    or principal_kind_from_properties(node_props)
                    or principal_kind_from_sid(
                        str(
                            node_props.get("objectid")
                            or node_props.get("objectId")
                            or object_id
                            or ""
                        )
                    )
                )
                canonical_name = (
                    str(node_props.get("name") or label_clean).strip() or label_clean
                )
                return {
                    "name": canonical_name,
                    "kind": [node_kind],
                    "objectId": node_props.get("objectid")
                    or node_props.get("objectId")
                    or object_id
                    or None,
                    "properties": node_props,
                }
            if object_id and (
                _looks_like_sid(lookup_name_clean)
                or lookup_name_clean.upper() == str(object_id).strip().upper()
            ):
                return None
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    domain_upper = str(domain or "").strip().upper()
    candidates: list[tuple[int, dict[str, Any]]] = []

    def _append_candidate(kind: str, node_props: dict[str, Any] | None) -> None:
        if not isinstance(node_props, dict):
            return
        object_id = node_props.get("objectid") or node_props.get("objectId")
        name = str(node_props.get("name") or "").strip()
        if kind == "User":
            canonical_name = name or f"{normalized.upper()}@{domain_upper}"
            node_props.setdefault("name", canonical_name)
            node_props.setdefault("samaccountname", normalized)
        elif kind == "Computer":
            canonical_name = name or label_clean
            node_props.setdefault("name", canonical_name)
        else:
            canonical_name = name or label_clean
            node_props.setdefault("name", canonical_name)
        node_record = {
            "name": canonical_name,
            "kind": [kind],
            "objectId": object_id or None,
            "properties": node_props,
        }
        kind_priority = {"user": 0, "computer": 1, "group": 2}
        if kind_hint in kind_priority:
            score = 0 if kind.lower() == kind_hint else 10 + kind_priority[kind.lower()]
        else:
            score = kind_priority.get(kind.lower(), 20)
        if object_id:
            score -= 5
        candidates.append((score, node_record))

    if normalized and hasattr(service, "get_user_node_by_samaccountname"):
        try:
            _append_candidate(
                "User",
                service.get_user_node_by_samaccountname(  # type: ignore[attr-defined]
                    domain, normalize_samaccountname(lookup_name_clean) or normalized
                ),
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    if hasattr(service, "get_group_node_by_samaccountname"):
        try:
            _append_candidate(
                "Group",
                service.get_group_node_by_samaccountname(  # type: ignore[attr-defined]
                    domain, lookup_name_clean
                ),
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    if hasattr(service, "get_computer_node_by_name"):
        try:
            _append_candidate(
                "Computer",
                service.get_computer_node_by_name(domain, lookup_name_clean),  # type: ignore[attr-defined]
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def resolve_entry_label_for_auth(auth_username: str | None, *, perspective: str | None = None) -> str:
    """Resolve the entry label for a credential-provenance step.

    Domain Users is never a fallback. The ladder: an explicit authenticated
    username wins; an unauthenticated perspective (null/anonymous/guest)
    resolves to ANONYMOUS LOGON / GUESTS; otherwise the honest authenticated
    default is Authenticated Users (S-1-5-11) — the broadest scope that needs
    only an authenticated bind (and a truer reach answer than Domain Users,
    which under-states it to a single domain's users).
    """
    persp = str(perspective or "").strip().lower()
    normalized = str(auth_username or "").strip()
    lowered = normalized.lower()
    if lowered in {"null", "anonymous"} or persp in {"null", "anonymous"}:
        return "ANONYMOUS LOGON"
    if lowered == "guest" or persp == "guest":
        return "GUESTS"
    if normalized:
        return normalized
    return "Authenticated Users"


# Genuinely-global well-known principals carry a domain-AGNOSTIC @WELLKNOWN label
# (identical across domains) and a fixed SID, so they must resolve to ONE shared,
# cross-domain-traversable node — never a per-domain synthetic fork. Authenticated
# Users (S-1-5-11) is the actor scope for any attack that needs only an
# authenticated bind (Kerberoasting, AS-REP Roasting, UserDescription), which is
# cross-forest capable. This is the SAME node the collector injects via
# well_known_sids.inject_all_well_known_sid_nodes, so keying by its fixed SID
# merges the entry-node with the injected node.
_GLOBAL_WELL_KNOWN_ENTRY_SIDS: dict[str, tuple[str, str]] = {
    "authenticated users": ("S-1-5-11", "Authenticated Users"),
    "everyone": ("S-1-1-0", "Everyone"),
    # Anonymous Logon and Guests carry globally-fixed SIDs too, so a Spanish DC's
    # "Invitados" fuses with S-1-5-32-546. Keying them here (same as Everyone /
    # Authenticated Users) merges the entry node with the collector-injected
    # S-1-5-7 / S-1-5-32-546 node instead of forking per domain by localized name.
    "anonymous logon": ("S-1-5-7", "Anonymous Logon"),
    "guests": ("S-1-5-32-546", "Guests"),
}

# Reverse index SID -> by-name key, so a credential-source step expressed by its
# measured read-capable SID (notes["source_sid"]) can fuse onto the shared node even
# when the DISPLAY label is localized and never matches the by-name map above.
_GLOBAL_WELL_KNOWN_ENTRY_BY_SID: dict[str, str] = {
    sid: label_key for label_key, (sid, _name) in _GLOBAL_WELL_KNOWN_ENTRY_SIDS.items()
}


def _resolve_global_well_known_entry(
    graph: dict[str, Any],
    label_lower: str,
) -> str | None:
    """Resolve a genuinely-global well-known principal to its shared @WELLKNOWN node.

    Returns the graph node id (``name:<SID>``) or ``None`` when the label is not a
    globally-well-known principal. The node shape mirrors
    ``well_known_sids._make_well_known_node`` so it fuses with the collector-injected
    node and stays cross-domain traversable.
    """
    entry = _GLOBAL_WELL_KNOWN_ENTRY_SIDS.get(label_lower)
    if entry is None:
        return None
    sid, display_name = entry
    # Derive the node KIND from the collector's canonical SID→kind SSOT rather than
    # hardcoding "Group": most well-known SIDs are Groups, but some (e.g. Anonymous
    # Logon S-1-5-7) are typed "User". Node-id derivation keys User/Computer nodes by
    # NAME and all other kinds by objectId, so a hardcoded "Group" forks the entry
    # node (name:S-1-5-7) away from the collector-injected User node
    # (name:anonymous logon). Using the collector SSOT's kind makes the entry node
    # BYTE-IDENTICAL to well_known_sids._make_well_known_node, so the two fuse.
    from adscan_internal.services.collector.well_known_sids import _WELL_KNOWN

    kind = _WELL_KNOWN.get(sid, (display_name, "Group"))[1]
    node_record = {
        "name": f"{display_name}@WELLKNOWN",
        "kind": [kind],
        "objectId": sid,
        "properties": {
            "name": f"{display_name}@WELLKNOWN",
            "objectid": sid,
            "domain": "WELLKNOWN",
            "well_known_sid": True,
            "display_name": display_name,
        },
    }
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def _resolve_wellknown_source_entry(
    graph: dict[str, Any],
    entry_label: str,
    notes: dict[str, Any],
) -> str | None:
    """Resolve a credential-source entry to the fused well-known node when possible.

    A credential read-set is measured by SID, so prefer ``notes["source_sid"]`` when it
    names a global well-known principal (Everyone/Authenticated Users/Anonymous Logon/
    Guests) — this fuses onto the shared cross-domain ``name:<SID>`` node even when the
    DISPLAY label is localized and never matches the by-name map. Fall back to the
    label. Returns ``None`` for a non-well-known entry so the caller keeps today's
    per-domain ``ensure_entry_node_for_domain`` behaviour.
    """
    source_sid = str(notes.get("source_sid") or "").strip().upper()
    label_key = _GLOBAL_WELL_KNOWN_ENTRY_BY_SID.get(source_sid)
    if label_key is not None:
        resolved = _resolve_global_well_known_entry(graph, label_key)
        if resolved:
            return resolved
    return _resolve_global_well_known_entry(graph, str(entry_label or "").strip().lower())


def _resolve_special_principal_entry(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    label: str,
) -> str | None:
    """Resolve well-known principals (authenticated-users/everyone/anonymous/guest)."""
    label_lower = str(label or "").strip().lower()
    global_entry = _resolve_global_well_known_entry(graph, label_lower)
    if global_entry:
        return global_entry
    # Unreachable for anonymous logon / guests: both are in
    # _GLOBAL_WELL_KNOWN_ENTRY_SIDS, so _resolve_global_well_known_entry above
    # short-circuits and returns first. Dead but harmless Neo4j (legacy BloodHound)
    # fallback kept for any future non-global well-known added to this map.
    sid_suffix_map = {
        "anonymous logon": "S-1-5-7",
        "guests": "S-1-5-32-546",
    }
    sid_suffix = sid_suffix_map.get(label_lower)
    if not sid_suffix:
        return None
    try:
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
            if service and hasattr(service, "client"):
                domain_clean = str(domain or "").strip()
                query = f"""
                MATCH (g:Group)
                WHERE toLower(coalesce(g.objectid, g.objectId, "")) ENDS WITH toLower("{sid_suffix}")
                  AND (
                    toLower(coalesce(g.domain, "")) = toLower("{domain_clean}")
                    OR toLower(coalesce(g.name, "")) ENDS WITH toLower("@{domain_clean}")
                  )
                RETURN g
                LIMIT 1
                """
                rows = service.client.execute_query(query)
                marked_domain = mark_sensitive(domain, "domain")
                print_info_debug(
                    f"[{label_lower}] lookup completed for {marked_domain}: "
                    f"rows={len(rows) if isinstance(rows, list) else 'N/A'}"
                )
                if isinstance(rows, list) and rows:
                    node = rows[0]
                    if isinstance(node, dict):
                        name = str(node.get("name") or label)
                        object_id = str(
                            node.get("objectid") or node.get("objectId") or ""
                        )
                        node_record = {
                            "name": name,
                            "kind": ["Group"],
                            "objectId": object_id or None,
                            "properties": node,
                        }
                        upsert_nodes(graph, [node_record])
                        print_info_debug(
                            f"[{label_lower}] node found for {marked_domain}: "
                            f"name={mark_sensitive(name, 'user')}, "
                            f"objectid={mark_sensitive(object_id, 'user')}"
                        )
                        return _node_id(node_record)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(f"[{label_lower}] lookup failed for {marked_domain}: {exc}")

    # BloodHound is missing or returned nothing: fall back to a synthetic node
    # scoped to the current domain so attack-path logic still works.
    scoped_label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
        domain, label
    )
    object_id = f"{str(domain or '').strip().upper()}-{sid_suffix}"
    node_record = {
        "name": scoped_label,
        "kind": ["Group"],
        "objectId": object_id,
        "properties": {
            "name": scoped_label,
            "objectid": object_id,
            "domain": str(domain or "").strip().upper(),
        },
    }
    _mark_synthetic_node_record(
        node_record, domain=domain, source="fallback_special_principal"
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def ensure_domain_node_for_domain(
    shell: object,
    domain: str,
    graph: dict[str, Any],
) -> str:
    """Ensure a canonical Domain node exists for one domain."""
    node_record = resolve_domain_node_record_for_domain(shell, domain, graph=graph)
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def _normalize_domain_fqdn(value: str | None) -> str:
    """Return a stable uppercase FQDN representation for one domain-like value."""
    return str(value or "").strip().rstrip(".").upper()


def _canonicalize_domain_node_record(
    node_record: dict[str, Any],
    *,
    domain: str,
) -> dict[str, Any]:
    """Return a normalized Domain node record with canonical casing."""
    canonical_domain = _normalize_domain_fqdn(domain)
    record = copy.deepcopy(node_record) if isinstance(node_record, dict) else {}
    props = (
        record.get("properties") if isinstance(record.get("properties"), dict) else {}
    )
    props = dict(props)

    label = _canonical_node_label(
        {
            **record,
            "kind": ["Domain"],
            "properties": props,
        }
    )
    canonical_label = _normalize_domain_fqdn(label or canonical_domain)

    record["name"] = canonical_label
    record["kind"] = ["Domain"]
    record["isTierZero"] = True
    record["label"] = canonical_label
    props["name"] = canonical_label
    props["domain"] = canonical_domain or canonical_label
    record["properties"] = props
    return record


def _select_existing_domain_node_record(
    graph: dict[str, Any] | None,
    *,
    domain: str,
) -> dict[str, Any] | None:
    """Return the best matching persisted Domain node for one domain, if present."""
    if not isinstance(graph, dict):
        return None
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return None

    normalized_domain = str(domain or "").strip().rstrip(".").lower()
    if not normalized_domain:
        return None

    def _matches(node: dict[str, Any]) -> bool:
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        for raw in (
            node.get("label"),
            node.get("name"),
            props.get("name"),
            props.get("domain"),
        ):
            candidate = str(raw or "").strip().rstrip(".").lower()
            if candidate == normalized_domain:
                return True
        return False

    def _score(node: dict[str, Any]) -> tuple[int, int, int]:
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        return (
            1 if str(node.get("objectId") or node.get("objectid") or "").strip() else 0,
            1 if bool(props) else 0,
            1 if bool(node.get("isTierZero") or props.get("isTierZero")) else 0,
        )

    matches: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        if _node_kind(node) != "Domain":
            continue
        if not _matches(node):
            continue
        matches.append((_score(node), node))

    if not matches:
        return None

    matches.sort(key=lambda item: item[0], reverse=True)
    return _canonicalize_domain_node_record(matches[0][1], domain=domain)


def resolve_domain_node_record_for_domain(
    shell: object,
    domain: str,
    *,
    graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve the canonical Domain node record, preferring graph/BH over synthetic.

    Resolution order:
    1. Existing persisted Domain node in the provided graph.
    2. BloodHound domain-node resolver.
    3. Synthetic fallback.
    """
    domain_clean = (domain or "").strip()
    if not domain_clean:
        return {
            "name": "DOMAIN",
            "kind": ["Domain"],
            "label": "DOMAIN",
            "properties": {"name": "DOMAIN", "domain": "DOMAIN"},
            "isTierZero": True,
        }

    existing = _select_existing_domain_node_record(graph, domain=domain_clean)
    if existing:
        return existing

    marked_domain = mark_sensitive(domain_clean, "domain")
    try:
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
            if service and hasattr(service, "get_domain_node"):
                node_props = service.get_domain_node(domain_clean)  # type: ignore[attr-defined]
                if isinstance(node_props, dict) and (
                    node_props.get("name") or node_props.get("objectid")
                ):
                    node_record = _canonicalize_domain_node_record(
                        {
                            "name": str(node_props.get("name") or domain_clean),
                            "kind": ["Domain"],
                            "objectId": node_props.get("objectid")
                            or node_props.get("objectId"),
                            "properties": node_props,
                            "isTierZero": True,
                        },
                        domain=domain_clean,
                    )
                    marked_label = mark_sensitive(
                        str(node_record.get("label") or ""), "domain"
                    )
                    print_info_debug(
                        f"[domain_node] resolved from BloodHound for {marked_domain}: label={marked_label}"
                    )
                    return node_record
            print_info_debug(
                f"[domain_node] BloodHound service missing resolver for {marked_domain}; "
                "falling back to synthetic"
            )
        else:
            print_info_debug(
                f"[domain_node] shell has no BloodHound service accessor for {marked_domain}; "
                "falling back to synthetic"
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[domain_node] resolver failed for {marked_domain}; falling back to synthetic: {exc}"
        )

    node_record = _canonicalize_domain_node_record(
        {
            "name": domain_clean,
            "kind": ["Domain"],
            "properties": {"name": domain_clean, "domain": domain_clean},
            "isTierZero": True,
        },
        domain=domain_clean,
    )
    _mark_synthetic_node_record(
        node_record, domain=domain_clean, source="fallback_domain_node"
    )
    return node_record


def resolve_netexec_target_for_node_label(
    shell: object,
    domain: str,
    *,
    node_label: str,
) -> str | None:
    """Resolve an attack-graph node label into a NetExec target string.

    BloodHound computer nodes are often referenced by ``samAccountName`` (e.g.
    ``CASTELBLACK$``) in attack path relationships, but NetExec expects a host
    target such as an IP, hostname, or FQDN. Our attack graph stores the
    BloodHound node properties, so we can usually resolve a usable target via:

    - ``properties.name`` (BloodHound's canonical "name", usually FQDN)
    - fallback to ``properties.samaccountname`` without the trailing ``$`` and
      appending the current domain (best-effort).

    Args:
        shell: Shell instance used to load the attack graph.
        domain: Domain for which the graph is loaded.
        node_label: Label of the node to resolve (e.g. ``WINTERFELL$``).

    Returns:
        NetExec-compatible target string, or None if it can't be resolved.
    """
    label_clean = str(node_label or "").strip()
    if not label_clean:
        return None
    domain_clean = str(domain or "").strip().lower()

    # Search the MERGED multi-domain graph when the workspace holds more than one
    # domain, so a cross-domain attack-path step's TARGET host (living in a
    # trusted in-scope domain) resolves to its real properties.name/FQDN rather
    # than the best-effort samAccountName fallback. Single-domain: byte-identical.
    graph = _load_attack_graph_for_paths(shell, domain)
    node_id = _find_node_id_by_label(graph, label_clean)
    if not node_id:
        return _normalize_netexec_target_candidate(
            label_clean, fallback_domain=domain_clean
        )

    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    node = nodes_map.get(node_id) if isinstance(nodes_map, dict) else None
    if not isinstance(node, dict):
        return _normalize_netexec_target_candidate(
            label_clean, fallback_domain=domain_clean
        )

    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    for property_key in (
        "dNSHostName",
        "dnshostname",
        "dnsHostName",
        "hostname",
        "name",
        "samaccountname",
    ):
        value = props.get(property_key)
        if not isinstance(value, str):
            continue
        resolved = _normalize_netexec_target_candidate(
            value, fallback_domain=domain_clean
        )
        if resolved:
            return resolved

    for node_key in ("label", "name", "samaccountname"):
        value = node.get(node_key)
        if not isinstance(value, str):
            continue
        resolved = _normalize_netexec_target_candidate(
            value, fallback_domain=domain_clean
        )
        if resolved:
            return resolved

    host = _normalize_netexec_target_candidate(
        str(node.get("label") or label_clean).strip(),
        fallback_domain=domain_clean,
    )
    if not host:
        return None
    marked_node = mark_sensitive(label_clean, "hostname")
    marked_host = mark_sensitive(host, "hostname")
    print_info_verbose(
        f"Resolved target for {marked_node} using fallback (samAccountName -> FQDN): {marked_host}"
    )
    return host


def _normalize_netexec_target_candidate(
    candidate: str,
    *,
    fallback_domain: str,
) -> str | None:
    """Normalize node labels/properties into NetExec host targets.

    Handles common BloodHound representations such as:
    - ``CASTELBLACK$@NORTH.SEVENKINGDOMS.LOCAL``
    - ``NORTH\\CASTELBLACK$``
    - ``CASTELBLACK$``
    """
    raw = str(candidate or "").strip().strip(".")
    if not raw:
        return None

    if "\\" in raw:
        raw = raw.split("\\", 1)[1]

    lower = raw.lower()
    if "@" in lower:
        left, right = lower.split("@", 1)
        left = left.strip().rstrip("$")
        right = right.strip().strip(".")
        if left and right:
            return f"{left}.{right}"

    lower = lower.rstrip("$")
    if not lower:
        return None

    # Keep IPv4 targets as-is.
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", lower):
        return lower

    if "." in lower:
        return lower

    if fallback_domain:
        return f"{lower}.{fallback_domain}"
    return lower


def _resolve_netexec_target_fqdn(
    shell: object,
    *,
    domain: str,
    target_ip: str,
    target_hostname: str | None = None,
) -> str | None:
    """Resolve NetExec target IP/hostname into an FQDN suitable for BloodHound lookup."""
    from adscan_internal.models.domain import qualify_host_fqdn  # noqa: PLC0415

    domain_clean = str(domain or "").strip()
    ip_clean = str(target_ip or "").strip()
    if not domain_clean or not ip_clean:
        return None

    fqdn: str | None = None
    try:
        if hasattr(shell, "_get_dns_discovery_service"):
            dns_service = shell._get_dns_discovery_service()  # type: ignore[attr-defined]
            if dns_service and hasattr(dns_service, "reverse_resolve_fqdn_robust"):
                fqdn = dns_service.reverse_resolve_fqdn_robust(  # type: ignore[attr-defined]
                    ip_clean
                )
            elif dns_service and hasattr(dns_service, "reverse_resolve_fqdn"):
                fqdn = dns_service.reverse_resolve_fqdn(ip_clean)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        fqdn = None

    if not fqdn and target_hostname:
        # ``target_hostname`` may arrive as a short NetBIOS name (netexec parse)
        # or as an already-qualified FQDN (native aiosmb sweep). The centralised
        # qualifier appends the domain only to a short label and self-heals an
        # accidental ``host.domain.domain`` double suffix that otherwise misses
        # the BloodHound node lookup and silently drops the AdminTo edge.
        candidate = qualify_host_fqdn(target_hostname, domain_clean)
        fqdn = candidate
        marked_ip = mark_sensitive(ip_clean, "ip")
        marked_fqdn = mark_sensitive(candidate, "host")
        print_info_verbose(
            f"[netexec_edge] Using FQDN fallback from hostname for {marked_ip}: {marked_fqdn}"
        )

    if not fqdn:
        marked_ip = mark_sensitive(ip_clean, "ip")
        print_info_verbose(
            f"[netexec_edge] Could not resolve hostname for target {marked_ip}; skipping step creation."
        )
        return None

    return fqdn


def _resolve_netexec_target_computer_node(
    shell: object,
    *,
    service: object,
    domain: str,
    target_ip: str,
    target_hostname: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve a NetExec target into a BloodHound computer node and canonical FQDN.

    Resolution strategy:
    1. Prefer hostname from NetExec output (`target_hostname`) as ``hostname.domain``.
    2. If no node matches that candidate, fallback to DNS reverse resolution by IP.
    """
    from adscan_internal.models.domain import qualify_host_fqdn  # noqa: PLC0415

    domain_clean = str(domain or "").strip()
    ip_clean = str(target_ip or "").strip()
    if not domain_clean or not ip_clean:
        return None, None

    candidate_fqdn: str | None = None
    if target_hostname:
        # Centralised FQDN qualifier: appends the domain only to a short label,
        # leaves an already-qualified FQDN as-is, and self-heals a double suffix.
        candidate_fqdn = qualify_host_fqdn(target_hostname, domain_clean)
        node_props = service.get_computer_node_by_name(domain_clean, candidate_fqdn)  # type: ignore[attr-defined]
        if isinstance(node_props, dict):
            marked_ip = mark_sensitive(ip_clean, "ip")
            marked_fqdn = mark_sensitive(candidate_fqdn, "host")
            print_info_debug(
                f"[netexec_edge] Resolved node from hostname-first for {marked_ip}: {marked_fqdn}"
            )
            return node_props, candidate_fqdn

        marked_fqdn = mark_sensitive(candidate_fqdn, "host")
        print_info_verbose(
            f"[netexec_edge] Hostname-derived FQDN {marked_fqdn} not found in the attack graph; trying DNS reverse."
        )

    fqdn = _resolve_netexec_target_fqdn(
        shell,
        domain=domain_clean,
        target_ip=ip_clean,
        target_hostname=None,
    )
    if not fqdn:
        return None, None

    node_props = service.get_computer_node_by_name(domain_clean, fqdn)  # type: ignore[attr-defined]
    if not isinstance(node_props, dict):
        marked_fqdn = mark_sensitive(fqdn, "host")
        print_info_verbose(
            f"[netexec_edge] No Computer node in the attack graph for {marked_fqdn}; skipping step creation."
        )
        return None, None

    return node_props, fqdn


@_runtime_writer("upsert_netexec_privilege_edge")
def upsert_netexec_privilege_edge(
    shell: object,
    domain: str,
    *,
    username: str,
    relation: str,
    target_ip: str,
    target_hostname: str | None = None,
    notes_extra: dict[str, Any] | None = None,
) -> bool:
    """Upsert a privilege edge discovered via NetExec into the attack graph.

    This normalizes NetExec host identifiers (often IPs and NetBIOS hostnames)
    into BloodHound Computer nodes (e.g. ``CASTELBLACK$``) when possible.

    The edge is only recorded when we can resolve the IP to a hostname/FQDN and
    find the corresponding BloodHound Computer node. If resolution fails, we do
    not create an IP-based node to avoid contaminating the BloodHound-aligned
    graph.

    Args:
        shell: Shell instance used to access DNS and BloodHound services.
        domain: Target domain.
        username: Source user for the edge.
        relation: Relationship to upsert (e.g. ``AdminTo``).
        target_ip: IP address of the target host (from NetExec output).
        target_hostname: Optional hostname captured from NetExec output (often NetBIOS).
        notes_extra: Optional extra metadata merged into the edge ``notes`` dict
            (e.g. an impersonated principal or the technique used).

    Returns:
        True when the edge was recorded, False otherwise.
    """
    domain_clean = str(domain or "").strip()
    username_clean = str(username or "").strip()
    relation_clean = str(relation or "").strip()
    ip_clean = str(target_ip or "").strip()
    if not domain_clean or not username_clean or not relation_clean or not ip_clean:
        return False

    try:
        service = None
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
        if not service or not hasattr(service, "get_computer_node_by_name"):
            marked_domain = mark_sensitive(domain_clean, "domain")
            print_info_verbose(
                f"[netexec_edge] graph service unavailable for {marked_domain}; skipping step creation."
            )
            return False

        node_props, fqdn = _resolve_netexec_target_computer_node(
            shell,
            service=service,
            domain=domain_clean,
            target_ip=ip_clean,
            target_hostname=target_hostname,
        )
        if not isinstance(node_props, dict) or not fqdn:
            return False

        graph = load_attack_graph(shell, domain_clean)

        user_record = {
            "name": username_clean,
            "kind": ["User"],
            "properties": {
                "samaccountname": username_clean,
                "name": username_clean,
                "domain": domain_clean,
            },
        }
        comp_record = {
            "name": str(node_props.get("name") or fqdn),
            "kind": ["Computer"],
            "objectId": node_props.get("objectid") or node_props.get("objectId"),
            "properties": node_props,
        }
        upsert_nodes(graph, [user_record, comp_record])

        from_id = _node_id(user_record)
        to_id = _node_id(comp_record)
        notes: dict[str, Any] = {"source": "netexec", "ip": ip_clean}
        if fqdn:
            notes["fqdn"] = fqdn
        if target_hostname:
            notes["hostname"] = str(target_hostname).strip()
        if isinstance(notes_extra, dict):
            notes.update(notes_extra)

        upsert_edge(
            graph,
            from_id=from_id,
            to_id=to_id,
            relation=relation_clean,
            edge_type="netexec",
            status="success",
            notes=notes,
        )
        save_attack_graph(shell, domain_clean, graph)

        marked_user = mark_sensitive(username_clean, "user")
        marked_rel = mark_sensitive(relation_clean, "service")
        host_label = str(
            node_props.get("samaccountname") or node_props.get("name") or fqdn or ""
        )
        marked_host = mark_sensitive(host_label, "hostname")
        print_info_debug(
            f"[netexec_edge] Recorded {marked_rel} step for {marked_user} -> {marked_host}"
        )
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        print_info_verbose(
            f"[netexec_edge] Failed to record NetExec-discovered step for {marked_domain}."
        )
        return False


@_runtime_writer("upsert_local_admin_password_reuse_edges")
def upsert_local_admin_password_reuse_edges(
    shell: object,
    domain: str,
    *,
    local_admin_username: str,
    credential: str | None = None,
    targets: list[dict[str, str]],
    status: str = "discovered",
) -> int:
    """Upsert host-to-host reuse edges with topology compression for scale.

    For small host sets, ADscan keeps a full directed mesh. For larger sets it
    switches to a compressed bidirectional star topology to avoid edge
    explosion and attack-path combinatorial blow-ups.
    """
    edge_index = EdgeUpsertIndex()
    domain_clean = str(domain or "").strip()
    user_clean = str(local_admin_username or "").strip()
    credential_clean = str(credential or "").strip()
    if not domain_clean or not user_clean or not isinstance(targets, list):
        return 0

    try:
        service = None
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
        if not service or not hasattr(service, "get_computer_node_by_name"):
            marked_domain = mark_sensitive(domain_clean, "domain")
            print_info_verbose(
                f"[local_reuse] graph service unavailable for {marked_domain}; skipping attack-step creation."
            )
            return 0

        graph = load_attack_graph(shell, domain_clean)
        resolved: dict[str, dict[str, str]] = {}

        for target in targets:
            if not isinstance(target, dict):
                continue
            ip_clean = str(target.get("ip") or "").strip()
            host_hint = str(
                target.get("hostname") or target.get("target") or ""
            ).strip()
            node_props: dict[str, Any] | None = None
            fqdn: str | None = None

            if ip_clean:
                node_props, fqdn = _resolve_netexec_target_computer_node(
                    shell,
                    service=service,
                    domain=domain_clean,
                    target_ip=ip_clean,
                    target_hostname=host_hint or None,
                )

            if not node_props and host_hint:
                candidate_fqdn = (
                    host_hint.strip().rstrip(".").lower()
                    if "." in host_hint
                    else f"{host_hint.strip().rstrip('.')}.{domain_clean}".lower()
                )
                resolver = getattr(service, "get_computer_node_by_name", None)
                if callable(resolver):
                    resolved_fn = cast(Callable[[str, str], Any], resolver)
                    props = resolved_fn(  # pylint: disable=not-callable
                        domain_clean, candidate_fqdn
                    )
                    if isinstance(props, dict):
                        node_props = props
                        fqdn = candidate_fqdn

            if not isinstance(node_props, dict):
                continue

            comp_record = {
                "name": str(node_props.get("name") or fqdn or host_hint or ip_clean),
                "kind": ["Computer"],
                "objectId": node_props.get("objectid") or node_props.get("objectId"),
                "properties": node_props,
            }
            upsert_nodes(graph, [comp_record])
            node_id = _node_id(comp_record)
            if not node_id:
                continue
            resolved[node_id] = {
                "label": str(comp_record.get("name") or node_id),
                "ip": ip_clean,
                "hostname": host_hint,
            }

        if len(resolved) < 2:
            return 0

        node_ids = sorted(resolved.keys())
        total_hosts = len(node_ids)
        reuse_cluster_seed = f"{user_clean.lower()}|" + "|".join(
            sorted(node_ids, key=str.lower)
        )
        reuse_cluster_id = hashlib.md5(reuse_cluster_seed.encode("utf-8")).hexdigest()

        topology = _resolve_local_reuse_topology(total_hosts)
        anchor_id: str | None = None
        if topology == "star":
            anchor_id = min(
                node_ids,
                key=lambda node_id: (
                    str(resolved.get(node_id, {}).get("label") or "").lower(),
                    node_id,
                ),
            )

        edge_pairs: set[tuple[str, str]] = set()
        if topology == "star" and anchor_id:
            for node_id in node_ids:
                if node_id == anchor_id:
                    continue
                edge_pairs.add((anchor_id, node_id))
                edge_pairs.add((node_id, anchor_id))
        else:
            for src_id in node_ids:
                for dst_id in node_ids:
                    if src_id == dst_id:
                        continue
                    edge_pairs.add((src_id, dst_id))

        # Compact stale LocalAdminPassReuse edges for the same reuse cluster:
        # when topology choice changes (mesh -> star), prune obsolete edges.
        desired_pairs = set(edge_pairs)
        edges_list = graph.get("edges")
        if isinstance(edges_list, list):
            compacted_edges: list[dict[str, Any]] = []
            for edge in edges_list:
                if not isinstance(edge, dict):
                    compacted_edges.append(edge)
                    continue
                if (
                    str(edge.get("relation") or "").strip().lower()
                    != "localadminpassreuse"
                ):
                    compacted_edges.append(edge)
                    continue
                notes = edge.get("notes")
                if not isinstance(notes, dict):
                    compacted_edges.append(edge)
                    continue
                note_user = str(notes.get("local_admin_username") or "").strip()
                if note_user.lower() != user_clean.lower():
                    compacted_edges.append(edge)
                    continue
                note_cluster_id = str(notes.get("reuse_cluster_id") or "").strip()
                if note_cluster_id != reuse_cluster_id:
                    compacted_edges.append(edge)
                    continue
                from_key = str(edge.get("from") or "").strip()
                to_key = str(edge.get("to") or "").strip()
                if not from_key or not to_key:
                    compacted_edges.append(edge)
                    continue
                if (from_key, to_key) in desired_pairs:
                    compacted_edges.append(edge)
            kept = {id(edge) for edge in compacted_edges}
            removed = [
                edge for edge in edges_list if isinstance(edge, dict) and id(edge) not in kept
            ]
            graph["edges"] = compacted_edges
            if removed:
                from adscan_internal.services import graph_runtime  # noqa: PLC0415

                graph_runtime.record_direct_writes(graph, removed_edges=removed)

        # Count only newly-created edges (not updates) for UX summaries.
        existing_keys: set[tuple[str, str, str]] = set()
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            if str(edge.get("relation") or "").strip().lower() != "localadminpassreuse":
                continue
            from_key = str(edge.get("from") or "").strip()
            to_key = str(edge.get("to") or "").strip()
            if from_key and to_key:
                existing_keys.add((from_key, "localadminpassreuse", to_key))

        created = 0
        upserted = 0
        credential_type = (
            "hash"
            if credential_clean
            and bool(re.fullmatch(r"[0-9a-fA-F]{32}", credential_clean))
            else "password"
            if credential_clean
            else ""
        )
        for src_id, dst_id in sorted(edge_pairs):
            key = (src_id, "localadminpassreuse", dst_id)
            edge = upsert_edge(
                graph,
                index=edge_index,
                from_id=src_id,
                to_id=dst_id,
                relation="LocalAdminPassReuse",
                edge_type="local_cred_reuse",
                status=status,
                notes={
                    "source": "netexec_local_cred_reuse",
                    "local_admin_username": user_clean,
                    "reuse_cluster_id": reuse_cluster_id,
                    "reuse_group_size": total_hosts,
                    "bidirectional": True,
                    "topology": topology,
                    "anchor_host": resolved.get(anchor_id, {}).get("label")
                    if anchor_id
                    else None,
                    **(
                        {
                            "credential": credential_clean,
                            "credential_type": credential_type,
                        }
                        if credential_clean
                        else {}
                    ),
                },
            )
            if edge:
                upserted += 1
                if key not in existing_keys:
                    created += 1

        if upserted:
            save_attack_graph(shell, domain_clean, graph)
            marked_domain = mark_sensitive(domain_clean, "domain")
            marked_user = mark_sensitive(user_clean, "user")
            print_info_debug(
                f"[local_reuse] Upserted {upserted} LocalAdminPassReuse edge(s) "
                f"(new={created}, topology={topology}, hosts={total_hosts}) "
                f"for {marked_user} in {marked_domain}."
            )
        return created
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        print_info_verbose(
            f"[local_reuse] Failed to persist local admin reuse edges for {marked_domain}."
        )
        return 0


@_runtime_writer("upsert_local_cred_to_domain_reuse_edges")
def upsert_local_cred_to_domain_reuse_edges(
    shell: object,
    domain: str,
    *,
    source_hosts: list[str],
    domain_usernames: list[str],
    credential: str,
    status: str = "discovered",
) -> int:
    """Upsert compressed SAM local-credential -> domain-account reuse edges.

    The graph is materialized with one synthetic cluster node per credential
    variant fingerprint:

      Computer -> LocalCredReuseSource -> LocalCredCluster -> LocalCredToDomainReuse -> User

    This preserves path coverage while avoiding an O(N_hosts * M_users) mesh.
    """
    edge_index = EdgeUpsertIndex()
    domain_clean = str(domain or "").strip()
    credential_clean = str(credential or "").strip()
    if (
        not domain_clean
        or not credential_clean
        or not isinstance(source_hosts, list)
        or not isinstance(domain_usernames, list)
    ):
        return 0

    normalized_hosts = sorted(
        {
            str(host).strip()
            for host in source_hosts
            if isinstance(host, str) and str(host).strip()
        },
        key=str.lower,
    )
    normalized_users = sorted(
        {
            str(user).strip()
            for user in domain_usernames
            if isinstance(user, str) and str(user).strip()
        },
        key=str.lower,
    )
    if not normalized_hosts or not normalized_users:
        return 0

    try:
        graph = load_attack_graph(shell, domain_clean)
        source_node_ids: set[str] = set()
        for host in normalized_hosts:
            node_id = ensure_computer_node_for_domain(
                shell,
                domain_clean,
                graph,
                principal=host,
            )
            if node_id:
                source_node_ids.add(node_id)
        domain_user_ids: set[str] = set()
        for username in normalized_users:
            user_id = ensure_user_node_for_domain(
                shell,
                domain_clean,
                graph,
                username=username,
            )
            if user_id:
                domain_user_ids.add(user_id)

        if not source_node_ids or not domain_user_ids:
            return 0

        credential_type = (
            "hash"
            if bool(re.fullmatch(r"[0-9a-fA-F]{32}", credential_clean))
            else "password"
        )
        cluster_fingerprint = hashlib.sha256(
            f"{credential_type}:{credential_clean}".encode("utf-8")
        ).hexdigest()[:16]
        cluster_label = f"Local Credential Reuse [{cluster_fingerprint}]"
        cluster_node = {
            "name": cluster_label,
            "kind": ["Group"],
            "properties": {
                "name": cluster_label,
                "domain": domain_clean.upper(),
                "synthetic": True,
                "synthetic_source": "sam_domain_reuse",
                "cluster_type": "local_credential_reuse",
                "credential_fingerprint": cluster_fingerprint,
                "credential_type": credential_type,
            },
        }
        upsert_nodes(graph, [cluster_node])
        cluster_node_id = _node_id(cluster_node)
        if not cluster_node_id:
            return 0

        existing_keys: set[tuple[str, str, str]] = set()
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            relation_key = str(edge.get("relation") or "").strip().lower()
            if relation_key not in {"localcredreusesource", "localcredtodomainreuse"}:
                continue
            from_key = str(edge.get("from") or "").strip()
            to_key = str(edge.get("to") or "").strip()
            if from_key and to_key:
                existing_keys.add((from_key, relation_key, to_key))

        created = 0
        upserted = 0
        common_notes: dict[str, Any] = {
            "source": "sam_domain_reuse_validation",
            "credential_fingerprint": cluster_fingerprint,
            "credential_type": credential_type,
            "credential": credential_clean,
            "source_hosts": len(source_node_ids),
            "domain_users": len(domain_user_ids),
        }
        for source_id in sorted(source_node_ids):
            key = (source_id, "localcredreusesource", cluster_node_id)
            edge = upsert_edge(
                graph,
                index=edge_index,
                from_id=source_id,
                to_id=cluster_node_id,
                relation="LocalCredReuseSource",
                edge_type="sam_domain_reuse",
                status=status,
                notes=common_notes,
            )
            if edge:
                upserted += 1
                if key not in existing_keys:
                    created += 1

        for user_id in sorted(domain_user_ids):
            key = (cluster_node_id, "localcredtodomainreuse", user_id)
            edge = upsert_edge(
                graph,
                index=edge_index,
                from_id=cluster_node_id,
                to_id=user_id,
                relation="LocalCredToDomainReuse",
                edge_type="sam_domain_reuse",
                status=status,
                notes=common_notes,
            )
            if edge:
                upserted += 1
                if key not in existing_keys:
                    created += 1

        if upserted:
            save_attack_graph(shell, domain_clean, graph)
            marked_domain = mark_sensitive(domain_clean, "domain")
            print_info_debug(
                "[sam_domain_reuse] Upserted "
                f"{upserted} edge(s) (new={created}, hosts={len(source_node_ids)}, "
                f"users={len(domain_user_ids)}) in {marked_domain}."
            )
        return created
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        print_info_verbose(
            f"[sam_domain_reuse] Failed to persist SAM->domain reuse edges for {marked_domain}."
        )
        return 0


@_runtime_writer("upsert_domain_password_reuse_edges")
def upsert_domain_password_reuse_edges(
    shell: object,
    domain: str,
    *,
    source_usernames: list[str],
    target_usernames: list[str],
    credential: str,
    status: str = "discovered",
    evidence_source: str = "unknown",
) -> int:
    """Upsert compressed domain password/hash reuse edges.

    Materialized topology:
      User -> DomainPassReuseSource -> [Domain Password Reuse Cluster]
      Cluster -> DomainPassReuse -> User

    The cluster node keeps edge count linear and avoids O(N*M) pairwise meshes.
    """
    edge_index = EdgeUpsertIndex()
    from adscan_internal.principal_utils import is_machine_account

    domain_clean = str(domain or "").strip()
    credential_clean = str(credential or "").strip()
    if (
        not domain_clean
        or not credential_clean
        or not isinstance(source_usernames, list)
        or not isinstance(target_usernames, list)
    ):
        return 0

    normalized_sources = sorted(
        {
            str(username).strip()
            for username in source_usernames
            if isinstance(username, str)
            and str(username).strip()
            and not is_machine_account(str(username).strip())
        },
        key=lambda item: _normalize_account(item),
    )
    normalized_targets = sorted(
        {
            str(username).strip()
            for username in target_usernames
            if isinstance(username, str)
            and str(username).strip()
            and not is_machine_account(str(username).strip())
        },
        key=lambda item: _normalize_account(item),
    )
    if not normalized_sources or not normalized_targets:
        return 0

    participant_seed = {_normalize_account(user) for user in normalized_sources}
    participant_seed.update(_normalize_account(user) for user in normalized_targets)
    participant_seed.discard("")
    if len(participant_seed) < 2:
        return 0

    try:
        enabled_users = get_enabled_users_for_domain(shell, domain_clean)
        enabled_filter_applied = bool(enabled_users)
        if enabled_users:
            filtered_sources = [
                username
                for username in normalized_sources
                if _normalize_account(username) in enabled_users
            ]
            filtered_targets = [
                username
                for username in normalized_targets
                if _normalize_account(username) in enabled_users
            ]
        else:
            filtered_sources = list(normalized_sources)
            filtered_targets = list(normalized_targets)
        if not filtered_sources or not filtered_targets:
            return 0
        filtered_participants = {
            _normalize_account(user) for user in filtered_sources + filtered_targets
        }
        filtered_participants.discard("")
        if len(filtered_participants) < 2:
            return 0

        graph = load_attack_graph(shell, domain_clean)
        source_ids: set[str] = set()
        target_ids: set[str] = set()
        for username in filtered_sources:
            node_id = ensure_user_node_for_domain(
                shell,
                domain_clean,
                graph,
                username=username,
            )
            if node_id:
                source_ids.add(node_id)
        for username in filtered_targets:
            node_id = ensure_user_node_for_domain(
                shell,
                domain_clean,
                graph,
                username=username,
            )
            if node_id:
                target_ids.add(node_id)
        if not source_ids or not target_ids:
            return 0

        credential_type = (
            "hash"
            if bool(re.fullmatch(r"[0-9a-fA-F]{32}", credential_clean))
            else "password"
        )
        fingerprint = hashlib.sha256(
            f"{credential_type}:{credential_clean}".encode("utf-8")
        ).hexdigest()[:16]
        cluster_label = f"Domain Password Reuse [{fingerprint}]"
        cluster_node = {
            "name": cluster_label,
            "kind": ["Group"],
            "properties": {
                "name": cluster_label,
                "domain": domain_clean.upper(),
                "synthetic": True,
                "synthetic_source": "domain_password_reuse",
                "cluster_type": "domain_password_reuse",
                "credential_fingerprint": fingerprint,
                "credential_type": credential_type,
            },
        }
        upsert_nodes(graph, [cluster_node])
        cluster_node_id = _node_id(cluster_node)
        if not cluster_node_id:
            return 0

        existing_keys: set[tuple[str, str, str]] = set()
        for edge in graph.get("edges", []):
            if not isinstance(edge, dict):
                continue
            relation_key = str(edge.get("relation") or "").strip().lower()
            if relation_key not in {"domainpassreusesource", "domainpassreuse"}:
                continue
            from_key = str(edge.get("from") or "").strip()
            to_key = str(edge.get("to") or "").strip()
            if from_key and to_key:
                existing_keys.add((from_key, relation_key, to_key))

        common_notes: dict[str, Any] = {
            "source": "domain_password_reuse",
            "evidence_source": str(evidence_source or "unknown").strip() or "unknown",
            "credential_fingerprint": fingerprint,
            "credential_type": credential_type,
            "credential": credential_clean,
            "source_users": len(source_ids),
            "target_users": len(target_ids),
            "enabled_filter_applied": enabled_filter_applied,
        }

        created = 0
        upserted = 0
        for src_id in sorted(source_ids):
            key = (src_id, "domainpassreusesource", cluster_node_id)
            edge = upsert_edge(
                graph,
                index=edge_index,
                from_id=src_id,
                to_id=cluster_node_id,
                relation="DomainPassReuseSource",
                edge_type="domain_password_reuse",
                status=status,
                notes=common_notes,
            )
            if edge:
                upserted += 1
                if key not in existing_keys:
                    created += 1

        for dst_id in sorted(target_ids):
            key = (cluster_node_id, "domainpassreuse", dst_id)
            edge = upsert_edge(
                graph,
                index=edge_index,
                from_id=cluster_node_id,
                to_id=dst_id,
                relation="DomainPassReuse",
                edge_type="domain_password_reuse",
                status=status,
                notes=common_notes,
            )
            if edge:
                upserted += 1
                if key not in existing_keys:
                    created += 1

        if upserted:
            save_attack_graph(shell, domain_clean, graph)
            marked_domain = mark_sensitive(domain_clean, "domain")
            print_info_debug(
                "[domain_pass_reuse] Upserted "
                f"{upserted} edge(s) (new={created}, sources={len(source_ids)}, "
                f"targets={len(target_ids)}) in {marked_domain}."
            )
        return created
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        print_info_verbose(
            f"[domain_pass_reuse] Failed to persist DomainPassReuse edges for {marked_domain}."
        )
        return 0


@_runtime_writer("upsert_cve_host_edge")
def upsert_cve_host_edge(
    shell: object,
    domain: str,
    *,
    relation: str,
    target_ip: str,
    target_hostname: str | None = None,
    status: str = "discovered",
    notes: dict[str, Any] | None = None,
) -> bool:
    """Upsert a CVE discovery edge for a vulnerable host.

    The edge is recorded as: Domain Users -> <relation> -> Computer
    where relation is a friendly vulnerability label (e.g. PrintNightmare).
    """
    domain_clean = str(domain or "").strip()
    relation_clean = str(relation or "").strip()
    ip_clean = str(target_ip or "").strip()
    if not domain_clean or not relation_clean or not ip_clean:
        return False

    try:
        service = None
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
        if not service or not hasattr(service, "get_computer_node_by_name"):
            marked_domain = mark_sensitive(domain_clean, "domain")
            print_info_verbose(
                f"[netexec_edge] graph service unavailable for {marked_domain}; skipping CVE step creation."
            )
            return False

        node_props, fqdn = _resolve_netexec_target_computer_node(
            shell,
            service=service,
            domain=domain_clean,
            target_ip=ip_clean,
            target_hostname=target_hostname,
        )
        if not isinstance(node_props, dict) or not fqdn:
            return False

        graph = load_attack_graph(shell, domain_clean)

        entry_id = ensure_entry_node_for_domain(
            shell, domain_clean, graph, label="Domain Users"
        )
        comp_record = {
            "name": str(node_props.get("name") or fqdn),
            "kind": ["Computer"],
            "objectId": node_props.get("objectid") or node_props.get("objectId"),
            "properties": node_props,
        }
        upsert_nodes(graph, [comp_record])
        to_id = _node_id(comp_record)

        edge_notes: dict[str, Any] = {"source": "netexec", "ip": ip_clean}
        if fqdn:
            edge_notes["fqdn"] = fqdn
        if target_hostname:
            edge_notes["hostname"] = str(target_hostname).strip()
        if notes:
            edge_notes.update(notes)

        upsert_edge(
            graph,
            from_id=entry_id,
            to_id=to_id,
            relation=relation_clean,
            edge_type="cve_host",
            status=status,
            notes=edge_notes,
        )
        save_attack_graph(shell, domain_clean, graph)

        marked_rel = mark_sensitive(relation_clean, "service")
        host_label = str(
            node_props.get("samaccountname") or node_props.get("name") or fqdn or ""
        )
        marked_host = mark_sensitive(host_label, "hostname")
        print_info_debug(
            f"[netexec_edge] Recorded {marked_rel} CVE step for {marked_host}"
        )
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        print_info_verbose(
            f"[netexec_edge] Failed to record CVE step for {marked_domain}."
        )
        return False


@_runtime_writer("upsert_cve_takeover_edge")
def upsert_cve_takeover_edge(
    shell: object,
    domain: str,
    *,
    cve: str,
    status: str = "discovered",
    notes: dict[str, Any] | None = None,
    vulnerable_dc_labels: list[str] | None = None,
) -> bool:
    """Upsert CVE takeover edges: Domain Users -> CVE -> DC (one edge per vulnerable DC).

    Creates one edge per vulnerable DC computer node so the paths align with
    how BloodHound models these CVEs (Computer targets, not Domain node).
    Falls back to the domain node only when no DC labels are available.

    Args:
        shell: Shell instance used for workspace paths and BloodHound service access.
        domain: Target domain.
        cve: "nopac" or "zerologon" (case-insensitive).
        status: Edge status (default: discovered).
        notes: Optional notes (e.g., affected DC IPs, log path).
        vulnerable_dc_labels: SAM account names / hostnames of vulnerable DCs.
    """
    cve_norm = (cve or "").strip().lower()
    if cve_norm not in {"nopac", "zerologon"}:
        return False

    relation = "NoPac" if cve_norm == "nopac" else "Zerologon"
    graph = load_attack_graph(shell, domain)
    entry_id = ensure_entry_node_for_domain(shell, domain, graph, label="Domain Users")

    dc_labels = [lbl for lbl in (vulnerable_dc_labels or []) if lbl]
    if dc_labels:
        for dc_label in dc_labels:
            dc_id = ensure_computer_node_for_domain(
                shell, domain, graph, principal=dc_label
            )
            upsert_edge(
                graph,
                from_id=entry_id,
                to_id=dc_id,
                relation=relation,
                edge_type="cve_takeover",
                status=status,
                notes=notes,
            )
    else:
        # Fallback: no DC info available — edge to domain node
        domain_id = ensure_domain_node_for_domain(shell, domain, graph)
        upsert_edge(
            graph,
            from_id=entry_id,
            to_id=domain_id,
            relation=relation,
            edge_type="cve_takeover",
            status=status,
            notes=notes,
        )

    save_attack_graph(shell, domain, graph)
    return True


def ensure_user_node(graph: dict[str, Any], *, username: str) -> str:
    """Ensure a minimal user node exists for a username."""
    node = {
        "name": username,
        "kind": ["User"],
        "properties": {"samaccountname": username, "name": username},
    }
    upsert_nodes(graph, [node])
    return _node_id(node)


def ensure_user_node_for_domain(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    username: str,
) -> str:
    """Ensure a user node exists, preferring BloodHound-backed nodes when possible.

    Args:
        shell: Shell instance used to access the BloodHound service.
        domain: Target domain for the graph.
        graph: Attack graph to update.
        username: Username to resolve (prefer samAccountName).

    Returns:
        Node id for the ensured user node.
    """
    raw_username = str(username or "").strip()
    user_clean = _normalize_account(raw_username) or raw_username
    if not user_clean:
        return ensure_user_node(graph, username=user_clean)
    lookup_domain = (
        _extract_domain_from_principal_label(raw_username)
        or str(domain or "").strip().lower()
    )

    # A caller can hand a machine account here (a recovered ``DC01$`` hash).
    # When the directory records it as a computer, write the computer node: a
    # User node for ``WINTERFELL$`` was found in a lab graph, grading the domain
    # controller as an account.
    from adscan_internal.services.principal_kind import (  # noqa: PLC0415
        resolve_principal_kind,
    )

    if (
        resolve_principal_kind(
            shell,
            lookup_domain,
            raw_username,
            get_node=lambda _s, _d, *, label, _g=graph: _graph_node_by_label(_g, label),
        )
        == "computer"
    ):
        return ensure_computer_node_for_domain(
            shell, domain, graph, principal=raw_username
        )

    try:
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
            resolver = getattr(service, "get_user_node_by_samaccountname", None)
            if callable(resolver):
                node_props = resolver(lookup_domain, user_clean)
                if isinstance(node_props, dict) and (
                    node_props.get("samaccountname") or node_props.get("name")
                ):
                    canonical_domain = lookup_domain.upper()
                    canonical_name = str(node_props.get("name") or "").strip()
                    if not canonical_name:
                        canonical_name = f"{user_clean.upper()}@{canonical_domain}"
                        node_props["name"] = canonical_name
                    if "@" not in canonical_name:
                        canonical_name = f"{canonical_name.upper()}@{canonical_domain}"
                        node_props["name"] = canonical_name

                    sam = str(node_props.get("samaccountname") or "").strip()
                    if not sam and canonical_name:
                        sam = canonical_name.split("@", 1)[0]
                        node_props["samaccountname"] = sam.lower()
                    node_props.setdefault("domain", canonical_domain)

                    node_record = {
                        "name": canonical_name,
                        "kind": ["User"],
                        "objectId": node_props.get("objectid")
                        or node_props.get("objectId"),
                        "properties": node_props,
                    }
                    upsert_nodes(graph, [node_record])
                    marked_domain = mark_sensitive(lookup_domain, "domain")
                    marked_user = mark_sensitive(
                        str(node_record.get("name") or user_clean), "user"
                    )
                    marked_object_id = mark_sensitive(
                        str(node_record.get("objectId") or ""), "user"
                    )
                    print_info_debug(
                        f"[user_node] resolved from BloodHound for {marked_domain}: "
                        f"user={marked_user} objectid={marked_object_id}"
                    )
                    return _node_id(node_record)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(lookup_domain, "domain")
        marked_user = mark_sensitive(user_clean, "user")
        print_info_debug(
            f"[user_node] resolver failed for {marked_domain} user={marked_user}; falling back to synthetic: {exc}"
        )

    canonical_domain = lookup_domain.upper()
    canonical_name = f"{user_clean.upper()}@{canonical_domain}"
    node_record = {
        "name": canonical_name,
        "kind": ["User"],
        "properties": {
            "samaccountname": user_clean,
            "domain": canonical_domain,
            "name": canonical_name,
        },
    }
    _mark_synthetic_node_record(
        node_record,
        domain=lookup_domain,
        source="fallback_user_node",
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def _ensure_user_node_for_domain_synthetic(
    domain: str,
    graph: dict[str, Any],
    *,
    username: str,
) -> str:
    """Ensure a synthetic domain user node without querying external resolvers."""
    raw_username = str(username or "").strip()
    user_clean = _normalize_account(raw_username) or raw_username
    if not user_clean:
        return ensure_user_node(graph, username=user_clean)
    canonical_domain = str(domain or "").strip().upper()
    canonical_name = (
        f"{user_clean.upper()}@{canonical_domain}"
        if canonical_domain
        else user_clean.upper()
    )
    node_record = {
        "name": canonical_name,
        "kind": ["User"],
        "properties": {
            "samaccountname": user_clean,
            "domain": canonical_domain,
            "name": canonical_name,
        },
    }
    _mark_synthetic_node_record(
        node_record,
        domain=str(domain or "").strip(),
        source="principal_batch_synthetic_node",
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def ensure_computer_node_for_domain(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    principal: str,
) -> str:
    """Ensure a computer node exists, preferring BloodHound-backed nodes.

    Args:
        shell: Shell instance used to access the BloodHound service.
        domain: Target domain for the graph.
        graph: Attack graph to update.
        principal: Computer account identifier (samAccountName or hostname).

    Returns:
        Node id for the ensured computer node.
    """
    from adscan_internal.principal_utils import normalize_machine_account

    principal_clean = str(principal or "").strip()
    if not principal_clean:
        return ensure_user_node(graph, username=principal_clean)

    domain_clean = str(domain or "").strip()
    sam = normalize_machine_account(principal_clean)
    host_base = sam.rstrip("$")
    fqdn = (
        principal_clean.strip().rstrip(".")
        if "." in principal_clean and not principal_clean.endswith("$")
        else f"{host_base}.{domain_clean}".lower()
        if domain_clean
        else host_base.lower()
    )

    try:
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
            resolver = getattr(service, "get_computer_node_by_name", None)
            if callable(resolver) and fqdn:
                node_props = resolver(domain_clean, fqdn)
                if isinstance(node_props, dict) and (
                    node_props.get("samaccountname")
                    or node_props.get("name")
                    or node_props.get("objectid")
                    or node_props.get("objectId")
                ):
                    canonical_domain = domain_clean.upper()
                    canonical_name = str(node_props.get("name") or fqdn).strip()
                    if not canonical_name:
                        canonical_name = fqdn
                        node_props["name"] = canonical_name

                    sam_prop = str(node_props.get("samaccountname") or "").strip()
                    if not sam_prop and sam:
                        node_props["samaccountname"] = sam
                    node_props.setdefault("domain", canonical_domain)

                    node_record = {
                        "name": canonical_name,
                        "kind": ["Computer"],
                        "objectId": node_props.get("objectid")
                        or node_props.get("objectId"),
                        "properties": node_props,
                    }
                    upsert_nodes(graph, [node_record])
                    marked_domain = mark_sensitive(domain_clean, "domain")
                    marked_comp = mark_sensitive(
                        str(node_record.get("name") or sam), "host"
                    )
                    marked_object_id = mark_sensitive(
                        str(node_record.get("objectId") or ""), "user"
                    )
                    print_info_debug(
                        f"[computer_node] resolved from BloodHound for {marked_domain}: "
                        f"computer={marked_comp} objectid={marked_object_id}"
                    )
                    return _node_id(node_record)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_domain = mark_sensitive(domain_clean, "domain")
        marked_comp = mark_sensitive(principal_clean, "host")
        print_info_debug(
            f"[computer_node] resolver failed for {marked_domain} computer={marked_comp}; "
            f"falling back to synthetic: {exc}"
        )

    canonical_domain = domain_clean.upper()
    canonical_name = fqdn or sam or principal_clean
    node_record = {
        "name": canonical_name,
        "kind": ["Computer"],
        "properties": {
            "samaccountname": sam,
            "domain": canonical_domain,
            "name": canonical_name,
        },
    }
    _mark_synthetic_node_record(
        node_record, domain=domain_clean, source="fallback_computer_node"
    )
    upsert_nodes(graph, [node_record])
    return _node_id(node_record)


def ensure_principal_node_for_domain(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    principal: str,
    principal_kind: str | None = None,
) -> str:
    """Ensure a node exists for a user or computer principal.

    Args:
        shell: Shell instance used to access the BloodHound service.
        domain: Target domain for the graph.
        graph: Attack graph to update.
        principal: Principal identifier (user or computer).
        principal_kind: Optional hint ("user" or "computer").

    Returns:
        Node id for the ensured principal node.
    """
    from adscan_internal.principal_utils import is_machine_account

    from adscan_internal.services.principal_kind import (  # noqa: PLC0415
        resolve_principal_kind,
    )

    kind_hint = (principal_kind or "").strip().lower()
    if kind_hint not in {"user", "computer"}:
        kind_hint = ""
    # What the directory records wins over the caller's hint (a roasting caller
    # hints "user" for every target, and a machine account must not become a
    # User node because of it).
    resolved = resolve_principal_kind(
        shell,
        domain,
        principal,
        get_node=lambda _s, _d, *, label, _g=graph: _graph_node_by_label(_g, label),
    )
    if resolved in {"user", "computer"}:
        kind_hint = resolved

    # Directory evidence first. Only when nothing records the account does the
    # sAMAccountName convention (a machine account ends in ``$``) separate a
    # computer from a user: every caller passes a principal that HOLDS a
    # credential (a sprayed, roasted or recovered secret), so it is an account,
    # never a group, and the question left is only which kind of account. A
    # machine account ADscan created moments ago is the case this covers.
    if kind_hint == "computer" or (not kind_hint and is_machine_account(principal)):
        return ensure_computer_node_for_domain(
            shell, domain, graph, principal=principal
        )
    return ensure_user_node_for_domain(
        shell, domain, graph, username=str(principal or "").strip()
    )


def _with_crack_pass(
    shell: object, domain: str, username: str, notes: dict[str, Any] | None
) -> dict[str, Any]:
    """``notes`` plus ``crack_pass``: the client pass that recovered ``username``.

    Read from the per-account record every crack lane writes
    (``context_crack_attribution.record_crack_passes``), so a crack-resolved step
    (Kerberoast, AS-REP, timeroast, a captured NetNTLM) carries how its password
    fell, for the PDF narrative and the web edge panel. A pass token only, never
    the password; absent when no lane recorded one.
    """
    out = dict(notes or {})
    try:
        from adscan_core.reporting.recovery_passes import pass_account_key  # noqa: PLC0415
        from adscan_internal.services.context_crack_attribution import (  # noqa: PLC0415
            crack_pass_state,
        )

        passes, _ran = crack_pass_state(shell, domain)
        token = passes.get(pass_account_key(username))
        if token:
            out["crack_pass"] = token
    except Exception as exc:  # noqa: BLE001 - a note never fails the edge write
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return out


def _roast_entry_sources(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    roast_type: str,
    default_entry_label: str,
    entry_label: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    """Return the ``(entry node id, source notes)`` pairs a roasting edge is drawn from.

    The same sources the collector derivation draws
    (``graph_build.passes.roasting.derive_roasting_edges``), so the recorder
    updates the collector's edges in place: Authenticated Users for every
    roasting technique and, for AS-REP roasting, also the stored ``Unauthenticated
    (network access)`` entry, because the domain controller answers that request
    with no credential. An explicit ``entry_label`` names one source only.
    """
    if entry_label:
        return [(ensure_entry_node_for_domain(shell, domain, graph, label=entry_label), {})]
    sources = [
        (ensure_entry_node_for_domain(shell, domain, graph, label=default_entry_label), {})
    ]
    if roast_type == "asreproast":
        from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
            REACHED_VIA_NETWORK_ACCESS,
            unauthenticated_entry_notes,
        )

        ids = upsert_nodes(
            graph, [network_position_entry_node_record(domain, REACHED_VIA_NETWORK_ACCESS)]
        )
        entry_id = next(iter(ids.values()), "")
        if entry_id:
            sources.append(
                (entry_id, unauthenticated_entry_notes(REACHED_VIA_NETWORK_ACCESS))
            )
    return sources


@_runtime_writer("upsert_roast_entry_edge")
def upsert_roast_entry_edge(
    shell: object,
    domain: str,
    *,
    roast_type: str,
    username: str,
    status: str,
    notes: dict[str, Any] | None = None,
    entry_label: str | None = None,
) -> bool:
    """Upsert an entry-vector edge for roasting: Entry -> roast_type -> username."""
    roast_type_norm = (roast_type or "").strip().lower()
    relation_map = {
        # Authenticated Users (S-1-5-11) is the collector's SSOT source for
        # authenticated-bind roasting edges; using it makes the execution recorder
        # upsert the collector edge in place instead of inserting a Domain-Users-keyed
        # duplicate.
        "kerberoast": ("Kerberoasting", "user", "Authenticated Users"),
        "asreproast": ("ASREPRoasting", "user", "Authenticated Users"),
        "timeroast": ("Timeroasting", "computer", "ANONYMOUS LOGON"),
    }
    relation_info = relation_map.get(roast_type_norm)
    if relation_info is None:
        return False
    relation, principal_kind, default_entry_label = relation_info
    graph = load_attack_graph(shell, domain)
    sources = _roast_entry_sources(
        shell,
        domain,
        graph,
        roast_type=roast_type_norm,
        default_entry_label=default_entry_label,
        entry_label=entry_label,
    )
    principal_id = ensure_principal_node_for_domain(
        shell,
        domain,
        graph,
        principal=username,
        principal_kind=principal_kind,
    )
    if str(status or "").strip().lower() == "success":
        notes = _with_crack_pass(shell, domain, username, notes)
    for entry_id, source_notes in sources:
        edge_notes = dict(notes or {})
        edge_notes.update(source_notes)
        upsert_edge(
            graph,
            from_id=entry_id,
            to_id=principal_id,
            relation=relation,
            edge_type="entry_vector",
            status=status,
            notes=edge_notes,
        )
    save_attack_graph(shell, domain, graph)
    return True


@_runtime_writer("upsert_ldap_anonymous_bind_entry_edge")
def upsert_ldap_anonymous_bind_entry_edge(
    shell: object,
    domain: str,
    *,
    status: str = "success",
    entry_label: str = "ANONYMOUS LOGON",
    target_label: str = "Domain Users",
    notes: dict[str, Any] | None = None,
) -> bool:
    """Upsert an LDAP anonymous-bind entry edge: Anonymous -> LDAPAnonymousBind -> Domain Users."""
    graph = load_attack_graph(shell, domain)
    entry_id = ensure_entry_node_for_domain(shell, domain, graph, label=entry_label)
    target_id = ensure_entry_node_for_domain(shell, domain, graph, label=target_label)

    upsert_edge(
        graph,
        from_id=entry_id,
        to_id=target_id,
        relation="LDAPAnonymousBind",
        edge_type="entry_vector",
        status=status,
        notes=notes or {},
    )
    save_attack_graph(shell, domain, graph)
    return True


def network_position_entry_node_record(domain: str, reached_via: str) -> dict[str, Any]:
    """Return the stored ``Unauthenticated`` entry node for a network-position origin.

    The origin of a capture-derived credential (broadcast poisoning) is a POSITION
    on the network, not a directory principal: no account, no ACE. It is stored as
    the edge source so the raw graph tells the truth, and it carries the same
    shape the attack-path engine gives a share-read entry (kind, label, synthetic
    flag, ``reached_via``), so the engine admits it as a path start and every
    renderer recognizes it. One node per domain and origin kind; the segments the
    capture happened on travel on the edge notes.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        UNAUTHENTICATED_ENTRY_KIND,
        entry_label_for_reached_via,
    )

    domain_upper = str(domain or "").strip().upper()
    via = str(reached_via or "").strip()
    label = entry_label_for_reached_via(via)
    object_id = f"synthetic:unauthenticated:{domain_upper}:{via}"
    return {
        "name": label,
        "kind": [UNAUTHENTICATED_ENTRY_KIND],
        "objectId": object_id,
        "properties": {
            "name": label,
            "objectid": object_id,
            "domain": domain_upper,
            "synthetic": True,
            "synthetic_source": "unauthenticated_entry",
            "compromise_class": "unauthenticated_principal",
            "privilege_tier": "tier2",
            "reached_via": via,
        },
    }


@_runtime_writer("record_network_position_entry_edge")
def record_network_position_entry_edge(
    shell: object,
    domain: str,
    *,
    username: str,
    relation: str,
    reached_via: str,
    status: str = "success",
    notes: dict[str, Any] | None = None,
) -> bool:
    """Record ``<network position> -> relation -> <user>`` as an entry-vector edge.

    The ONE writer for a credential obtained from a position on the network with
    no account (a broadcast-poisoning capture cracked offline). The source is the
    stored ``Unauthenticated (<origin>)`` node, never Anonymous Logon: no
    directory identity holds this access, and Anonymous Logon is not a path start,
    so an edge sourced there never reached a listing. The notes carry the proven
    flag and the origin, which is what the reports, the web and the exposure
    figures read.

    Args:
        shell: Shell instance used for workspace path context.
        domain: Domain the recovered credential belongs to.
        username: sAMAccountName of the account whose password was recovered.
        relation: The step (``PoisonCaptureNtlmv2Crack`` or ``CrackNTLMv1``).
        reached_via: The origin token from
            ``adscan_core.reporting.unauthenticated_reach``.
        status: Edge status (``success``: the edge exists once the crack proved a
            usable credential).
        notes: Extra notes (the capture segments).

    Returns:
        True when the edge was recorded, False when the username was empty.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        REACHED_VIA_NOTE_KEY,
        UNAUTHENTICATED_REACHABLE_NOTE_KEY,
    )

    user_clean = str(username or "").strip()
    if not user_clean:
        return False
    graph = load_attack_graph(shell, domain)
    entry_ids = upsert_nodes(graph, [network_position_entry_node_record(domain, reached_via)])
    entry_id = next(iter(entry_ids.values()), "")
    if not entry_id:
        return False
    user_id = ensure_user_node_for_domain(shell, domain, graph, username=user_clean)
    edge_notes = dict(notes or {})
    edge_notes[UNAUTHENTICATED_REACHABLE_NOTE_KEY] = True
    edge_notes[REACHED_VIA_NOTE_KEY] = str(reached_via or "").strip()
    if str(status or "").strip().lower() == "success":
        edge_notes = _with_crack_pass(shell, domain, user_clean, edge_notes)
    upsert_edge(
        graph,
        from_id=entry_id,
        to_id=user_id,
        relation=relation,
        edge_type="entry_vector",
        status=status,
        notes=edge_notes,
    )
    # Inside the runtime-writer scope both upserts above are overlay ops already;
    # no legacy save of a mutated graph.
    return True


def upsert_poison_capture_ntlmv2_crack_edge(
    shell: object,
    domain: str,
    *,
    username: str,
    status: str = "success",
    notes: dict[str, Any] | None = None,
) -> bool:
    """Record a broadcast-poison NetNTLMv2 capture cracked offline into a password.

    ``Unauthenticated (network segment) -> PoisonCaptureNtlmv2Crack -> <user>``.
    Recorded ONLY on crack success: the capture alone is the name-resolution
    poisoning finding, and a NetNTLMv2 response is not usable until cracked.
    Distinct from the NTLMv1 step by design (that one is pass-the-hash capable).
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        REACHED_VIA_BROADCAST_POISONING,
    )

    return record_network_position_entry_edge(
        shell,
        domain,
        username=username,
        relation="PoisonCaptureNtlmv2Crack",
        reached_via=REACHED_VIA_BROADCAST_POISONING,
        status=status,
        notes=notes,
    )


def upsert_ntlmv1_crack_user_edge(
    shell: object,
    domain: str,
    *,
    username: str,
    status: str = "success",
    notes: dict[str, Any] | None = None,
) -> bool:
    """Record a broadcast-poison NetNTLMv1 USER capture cracked by wordlist.

    Reuses the ``CrackNTLMv1`` relation (whose catalog default stays
    ``unsupported`` for the machine-account coercion avenue) with an executed
    ``success`` status for this instance, sourced at the network position it was
    captured from. Gate the CALL on a user account captured by the poisoner: a
    machine account has a random password only rainbow tables recover, and a
    NetNTLMv1 from another origin is not a network-position entry.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        REACHED_VIA_BROADCAST_POISONING,
    )

    return record_network_position_entry_edge(
        shell,
        domain,
        username=username,
        relation="CrackNTLMv1",
        reached_via=REACHED_VIA_BROADCAST_POISONING,
        status=status,
        notes=notes,
    )


@_runtime_writer("upsert_password_spray_entry_edge")
def upsert_password_spray_entry_edge(
    shell: object,
    domain: str,
    *,
    username: str,
    password: str,
    spray_type: str | None = None,
    spray_category: str | None = None,
    status: str = "success",
    entry_label: str = "Domain Users",
) -> bool:
    """Upsert a spraying entry-vector edge: Entry -> spray relation -> principal.

    This records provenance in `attack_graph.json` so attack paths can be
    constructed dynamically from compromised users.

    Args:
        shell: Shell instance used to access the BloodHound service when available.
        domain: Target domain for the graph.
        username: User compromised via spraying.
        password: Password that was accepted for the user.
        spray_type: Human-friendly spray mode label (optional).
        spray_category: Stable internal spray mode key (optional).
        status: Edge status (default: success).
        entry_label: Label for the entry node (default: "Domain Users").

    Returns:
        True when the edge was recorded, False otherwise.
    """
    user_clean = str(username or "").strip()
    if not user_clean:
        return False

    spray_category_clean = str(spray_category or "").strip().lower()
    spray_type_clean = str(spray_type or "").strip().lower()

    relation = "PasswordSpray"
    if spray_category_clean == "computer_pre2k" or spray_type_clean == "computer pre2k":
        relation = "ComputerPre2k"
    elif spray_category_clean in {"useraspass", "useraspass_lower", "useraspass_upper"}:
        relation = "UserAsPass"
    elif (
        spray_category_clean == "blank_password" or spray_type_clean == "blank password"
    ):
        relation = "BlankPassword"

    graph = load_attack_graph(shell, domain)
    effective_entry_label = (
        "Domain Users" if relation == "ComputerPre2k" else entry_label
    )
    entry_id = ensure_entry_node_for_domain(
        shell,
        domain,
        graph,
        label=effective_entry_label or "Domain Users",
    )
    spray_kind_hint = None
    if str(spray_type or "").strip().lower() == "computer pre2k":
        spray_kind_hint = "computer"
    user_id = ensure_principal_node_for_domain(
        shell,
        domain,
        graph,
        principal=user_clean,
        principal_kind=spray_kind_hint,
    )

    notes: dict[str, Any] = {
        "username": user_clean,
        "password": str(password or ""),
    }
    if spray_type:
        notes["spray_type"] = str(spray_type)
    if spray_category:
        notes["spray_category"] = str(spray_category)

    upsert_edge(
        graph,
        from_id=entry_id,
        to_id=user_id,
        relation=relation,
        edge_type="entry_vector",
        status=status,
        notes=notes,
    )
    save_attack_graph(shell, domain, graph)
    return True


@_runtime_writer("update_roast_entry_edge_status")
def update_roast_entry_edge_status(
    shell: object,
    domain: str,
    *,
    roast_type: str,
    username: str,
    status: str,
    wordlist: str | None = None,
    entry_label: str | None = None,
    reason_code: str | None = None,
    credential_basis: str | None = None,
    basis_detail: Mapping[str, Any] | None = None,
) -> bool:
    """Update the roasting entry edge status and append wordlist attempt notes.

    This is the canonical way for cracking flows to update the graph without
    relying on any cached "attack path" structures.

    Args:
        reason_code: Optional structured reason code
            (:class:`adscan_core.reporting.attack_step_reason_codes.ReasonCode`
            value) describing WHY a non-proven roast stopped, e.g.
            ``"crack_failed"`` for a hash captured but not cracked. Stamped onto
            the edge notes (NOT rank-gated by status) so the report and the web
            CTEM render the cause to the client. A captured-but-not-cracked roast
            stamped ``attempted`` + ``crack_failed`` reads "we executed and hold
            the hash", never the collector default ``discovered`` that would
            render as a never-touched ``theoretical`` edge.
    """
    from adscan_core.reporting.attack_step_reason_codes import (
        normalize_reason_code,
    )

    reason_code_norm = normalize_reason_code(reason_code) if reason_code else ""
    roast_type_norm = (roast_type or "").strip().lower()
    relation_map = {
        # Authenticated Users (S-1-5-11) is the collector's SSOT source for
        # authenticated-bind roasting edges; using it makes the execution recorder
        # upsert the collector edge in place instead of inserting a Domain-Users-keyed
        # duplicate.
        "kerberoast": ("Kerberoasting", "user", "Authenticated Users"),
        "asreproast": ("ASREPRoasting", "user", "Authenticated Users"),
        "timeroast": ("Timeroasting", "computer", "ANONYMOUS LOGON"),
    }
    relation_info = relation_map.get(roast_type_norm)
    if relation_info is None:
        return False
    relation, principal_kind, default_entry_label = relation_info

    graph = load_attack_graph(shell, domain)
    sources = _roast_entry_sources(
        shell,
        domain,
        graph,
        roast_type=roast_type_norm,
        default_entry_label=default_entry_label,
        entry_label=entry_label,
    )
    principal_id = ensure_principal_node_for_domain(
        shell,
        domain,
        graph,
        principal=username,
        principal_kind=principal_kind,
    )

    now = _utc_now_iso()
    for entry_id, source_notes in sources:
        _write_roast_entry_edge_status(
            shell,
            domain,
            graph,
            entry_id=entry_id,
            principal_id=principal_id,
            relation=relation,
            username=username,
            status=status,
            wordlist=wordlist,
            reason_code_norm=reason_code_norm,
            source_notes=source_notes,
            now=now,
            credential_basis=(credential_basis or "").strip(),
            basis_detail=dict(basis_detail or {}),
        )
    save_attack_graph(shell, domain, graph)
    return True


#: The display fields a credential basis carries onto a roast edge's notes, read
#: by ``step_evidence`` to word the step's statement.
_CREDENTIAL_BASIS_FIELDS: tuple[str, ...] = ("recovered_on", "password_set_on", "hash_match")


def _stamp_credential_basis(
    notes: dict[str, Any], credential_basis: str, basis_detail: Mapping[str, Any] | None
) -> None:
    """Stamp ``credential_basis`` and its display fields onto a roast edge's notes.

    A reused earlier-recovery password marks the roast step success and sets
    ``credential_basis`` so ``step_evidence`` renders the reuse sentence instead
    of the generic proven line. A no-op for an ordinary crack (empty basis).
    """
    if not str(credential_basis or "").strip():
        return
    notes["credential_basis"] = str(credential_basis).strip()
    detail = basis_detail or {}
    for key in _CREDENTIAL_BASIS_FIELDS:
        value = detail.get(key)
        if value not in (None, ""):
            notes[key] = value


def _write_roast_entry_edge_status(
    shell: object,
    domain: str,
    graph: dict[str, Any],
    *,
    entry_id: str,
    principal_id: str,
    relation: str,
    username: str,
    status: str,
    wordlist: str | None,
    reason_code_norm: str,
    source_notes: dict[str, Any],
    now: str,
    credential_basis: str = "",
    basis_detail: Mapping[str, Any] | None = None,
) -> None:
    """Advance one roasting edge's status and append the attempt (one source)."""
    from adscan_core.reporting.attack_step_reason_codes import (  # noqa: PLC0415
        REASON_CODE_KEY,
    )

    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if (
            str(edge.get("from") or "") != entry_id
            or str(edge.get("to") or "") != principal_id
            or str(edge.get("relation") or "") != relation
        ):
            continue

        current = str(edge.get("status") or "discovered")
        status_changed = _status_rank(status) > _status_rank(current)
        if status_changed:
            edge["status"] = status
        edge["last_seen"] = now

        # Replaced, never mutated: a notes object (and its lists) may be shared.
        notes = dict(edge.get("notes")) if isinstance(edge.get("notes"), dict) else {}
        attempts = list(notes.get("attempts")) if isinstance(notes.get("attempts"), list) else []
        if wordlist:
            attempts.append({"wordlist": wordlist, "status": status, "at": now})
        else:
            attempts.append({"status": status, "at": now})
        notes["attempts"] = attempts
        notes.update(source_notes)
        # Stamp the structured reason code so the cause (e.g. hash captured but
        # not cracked) reaches the client. Written regardless of whether the
        # status rank advanced: the status may stay ``failed`` while the reason
        # is what the report and the web CTEM render.
        if reason_code_norm:
            notes[REASON_CODE_KEY] = reason_code_norm
        if str(edge.get("status") or "").strip().lower() == "success":
            notes = _with_crack_pass(shell, domain, username, notes)
        _stamp_credential_basis(notes, credential_basis, basis_detail)
        edge["notes"] = notes
        from adscan_internal.services import graph_runtime  # noqa: PLC0415

        graph_runtime.record_direct_writes(graph, edges=[edge])
        return

    notes: dict[str, Any] = dict(source_notes)
    if wordlist:
        notes["attempts"] = [{"wordlist": wordlist, "status": status, "at": now}]
    else:
        notes["attempts"] = [{"status": status, "at": now}]
    if reason_code_norm:
        notes[REASON_CODE_KEY] = reason_code_norm
    if str(status or "").strip().lower() == "success":
        notes = _with_crack_pass(shell, domain, username, notes)
    _stamp_credential_basis(notes, credential_basis, basis_detail)
    upsert_edge(
        graph,
        from_id=entry_id,
        to_id=principal_id,
        relation=relation,
        edge_type="entry_vector",
        status=status,
        notes=notes,
    )


def has_attack_paths_for_user(shell: object, domain: str, username: str) -> bool:
    """Return True when any dynamic path can be computed for a user.

    This includes group-originating paths via runtime `MemberOf` expansion, so
    it works even when the user node is not yet present in `attack_graph.json`.
    """
    return bool(
        compute_display_paths_for_user(
            shell,
            domain,
            username=username,
            max_depth=ATTACK_PATHS_MAX_DEPTH_USER,
            target="highvalue",
        )
    )


def _graph_node_by_label(graph: dict[str, Any], label: str) -> dict[str, Any] | None:
    """Return the node of an in-hand graph that ``label`` names, or ``None``."""
    node_id = _find_node_id_by_label(graph, label)
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    node = nodes_map.get(node_id) if node_id and isinstance(nodes_map, dict) else None
    return node if isinstance(node, dict) else None


def _node_label_quality_score(node: dict[str, Any]) -> int:
    """Prefer well-formed BloodHound-backed nodes over synthetic/unknown ones.

    Security principals (Group/User/Computer/Domain) outrank structural AD
    objects (OU/Container/CertTemplate) when label collides — e.g. an OU
    named "Domain Controllers" must NOT be returned in place of the
    Domain Controllers security group, otherwise edge-status updates land
    on the wrong node and runtime success/failure transitions are lost.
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


def _find_node_id_by_label(graph: dict[str, Any], label: str) -> str | None:
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return None
    _quality_score = _node_label_quality_score

    exact = str(label or "").strip().upper()
    if exact:
        exact_matches: list[tuple[int, str]] = []
        for node_id, node in nodes_map.items():
            if not isinstance(node, dict):
                continue
            node_label = str(node.get("label") or "").strip().upper()
            if node_label != exact:
                continue
            exact_matches.append((_quality_score(node), str(node_id)))
        if exact_matches:
            exact_matches.sort(key=lambda x: (-x[0], x[1]))
            return exact_matches[0][1]

    normalized = _normalize_account(label)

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

    # Deterministic: highest score, then stable ID ordering.
    matches.sort(key=lambda x: (-x[0], x[1]))
    return matches[0][1]


def _extract_domain_from_principal_label(value: str) -> str:
    """Extract the `domain.tld` suffix from `NAME@DOMAIN` labels."""
    raw = str(value or "").strip()
    if "@" not in raw:
        return ""
    return raw.rsplit("@", 1)[-1].strip().lower()


def _extract_domain_from_node(node: dict[str, Any], *, fallback_domain: str) -> str:
    """Return the effective node domain for membership lookup purposes."""
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    for candidate in (
        props.get("domain"),
        node.get("domain"),
        props.get("name"),
        node.get("label"),
        node.get("name"),
    ):
        text = str(candidate or "").strip()
        if not text:
            continue
        label_domain = _extract_domain_from_principal_label(text)
        if label_domain:
            return label_domain
        if "." in text and "@" not in text:
            return text.lower()
    return str(fallback_domain or "").strip().lower()


def _repair_duplicate_nodes_by_label(graph: dict[str, Any]) -> bool:
    """Repair graphs containing duplicate nodes that represent the same principal.

    We have seen historical graphs where the same principal label (e.g.
    `SVC-ALFRESCO@HTB.LOCAL`) is persisted under multiple node IDs, typically
    because one code path created a synthetic `User` node (ID derived from
    samAccountName) while another persisted an incomplete BloodHound node as
    `Unknown` (ID derived from objectId/SID).

    This breaks self-loop avoidance and can create confusing attack paths like:
        SVC-ALFRESCO -> Domain Users -> SVC-ALFRESCO -> ...

    Strategy:
      - Group nodes by *exact* label (case-insensitive).
      - Pick the best representative node (prefer non-Unknown, with properties).
      - Remap all edges from/to duplicates onto the representative.
      - Drop duplicate nodes and deduplicate edges by (from, relation, to).
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not isinstance(nodes_map, dict) or not isinstance(edges, list):
        return False

    # Build groups of node IDs sharing the same label.
    label_to_ids: dict[str, list[str]] = {}
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        label = str(node.get("label") or "").strip()
        if not label:
            continue
        label_to_ids.setdefault(label.lower(), []).append(str(node_id))

    duplicate_groups = {k: v for k, v in label_to_ids.items() if len(v) > 1}
    if not duplicate_groups:
        return False

    def _quality_score(node: dict[str, Any]) -> int:
        # Mirror the resolver preference: keep the most informative node.
        score = 0
        kind = _node_kind(node)
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        if kind != "Unknown":
            score += 50
        else:
            score -= 50
        if props:
            score += 10
        if (
            kind in {"User", "Computer"}
            and str(props.get("samaccountname") or "").strip()
        ):
            score += 30
        if (
            kind == "Group"
            and str(node.get("objectId") or props.get("objectid") or "").strip()
        ):
            score += 20
        if str(node.get("objectId") or "").strip():
            score += 5
        return score

    remap: dict[str, str] = {}
    removed: set[str] = set()

    for _, ids in duplicate_groups.items():
        scored: list[tuple[int, str]] = []
        for nid in ids:
            node = nodes_map.get(nid)
            if isinstance(node, dict):
                scored.append((_quality_score(node), nid))
        if not scored:
            continue
        scored.sort(key=lambda x: (-x[0], x[1]))
        keep_id = scored[0][1]
        for _, nid in scored[1:]:
            remap[nid] = keep_id
            removed.add(nid)

    if not remap:
        return False

    # Remap edges and dedupe.
    merged_edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        from_id = remap.get(str(edge.get("from") or ""), str(edge.get("from") or ""))
        to_id = remap.get(str(edge.get("to") or ""), str(edge.get("to") or ""))
        relation = str(edge.get("relation") or "")
        if not from_id or not to_id or not relation:
            continue
        key = (from_id, relation, to_id)
        existing = merged_edges.get(key)
        if not existing:
            new_edge = dict(edge)
            new_edge["from"] = from_id
            new_edge["to"] = to_id
            merged_edges[key] = new_edge
            continue

        # Merge status/notes/timestamps best-effort.
        existing_status = str(existing.get("status") or "discovered")
        new_status = str(edge.get("status") or "discovered")
        if _status_rank(new_status) > _status_rank(existing_status):
            existing["status"] = new_status
        existing_notes = existing.get("notes")
        if not isinstance(existing_notes, dict):
            existing_notes = {}
        edge_notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
        # Replaced, never mutated: a notes object may be shared between edges.
        existing["notes"] = {**existing_notes, **edge_notes}
        for ts_key in ("first_seen", "last_seen"):
            if ts_key in edge and ts_key not in existing:
                existing[ts_key] = edge[ts_key]

    graph["edges"] = list(merged_edges.values())

    # Drop removed nodes.
    for nid in removed:
        nodes_map.pop(nid, None)
    graph["nodes"] = nodes_map
    return True


def reconcile_entry_nodes(shell: object, domain: str, graph: dict[str, Any]) -> int:
    """Reconcile synthetic nodes with BloodHound-backed nodes when available.

    This upgrades nodes created via fallback (properties.synthetic=true) once
    BloodHound has data for the domain.
    """
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict) or not nodes_map:
        return 0

    if not hasattr(shell, "_get_graph_service"):
        return 0
    service = shell._get_graph_service()  # type: ignore[attr-defined]
    if not service:
        return 0

    reconciled = 0
    for node in list(nodes_map.values()):
        if not isinstance(node, dict):
            continue
        props = node.get("properties")
        if not isinstance(props, dict) or not props.get("synthetic"):
            continue

        kind = _node_kind(node)
        label = str(node.get("label") or node.get("name") or "").strip()
        if not label:
            continue

        node_props: dict[str, Any] | None = None
        if kind == "Domain" and hasattr(service, "get_domain_node"):
            node_props = service.get_domain_node(domain)  # type: ignore[attr-defined]
        elif kind in {"User", "Computer", "Group"}:
            lookup_name = label
            if kind == "User":
                lookup_name = _normalize_account(label)
            elif kind == "Group":
                lookup_name = _extract_group_name_from_bh(label)
            node_record = _resolve_bloodhound_principal_node(
                shell,
                domain,
                label,
                object_id=_extract_node_object_id(node),
                entry_kind=kind.lower(),
                graph=None,
                lookup_name=lookup_name,
            )
            node_props = (
                node_record.get("properties") if isinstance(node_record, dict) else None
            )

        if not isinstance(node_props, dict) or not (
            node_props.get("name")
            or node_props.get("objectid")
            or node_props.get("objectId")
        ):
            continue

        node_record = {
            "name": str(node_props.get("name") or label),
            "kind": [kind] if kind else node.get("kind") or ["Unknown"],
            "objectId": node_props.get("objectid") or node_props.get("objectId"),
            "properties": node_props,
        }
        upsert_nodes(graph, [node_record])
        reconciled += 1

    if reconciled:
        _repair_duplicate_nodes_by_label(graph)
    return reconciled


def _normalize_user_computer_labels(graph: dict[str, Any]) -> bool:
    """Ensure User/Computer nodes have domain + NAME@DOMAIN labels when possible."""
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return False

    graph_domain = str(graph.get("domain") or "").strip()
    domain_upper = graph_domain.upper() if graph_domain else ""
    if not domain_upper:
        return False

    changed = False
    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer"}:
            continue
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        sam = str(props.get("samaccountname") or "").strip()
        if not sam:
            continue
        if not str(props.get("domain") or "").strip():
            props["domain"] = domain_upper
            changed = True
        else:
            # Normalize domain casing.
            dom = str(props.get("domain") or "").strip()
            if dom and dom != dom.upper():
                props["domain"] = dom.upper()
                changed = True
        canonical = (
            f"{sam.upper()}@{str(props.get('domain') or domain_upper).strip().upper()}"
        )
        current_name = str(props.get("name") or "").strip()
        if not current_name or "@" not in current_name:
            props["name"] = canonical
            changed = True
        current_label = str(node.get("label") or "").strip()
        if current_label != canonical:
            node["label"] = canonical
            changed = True
        node["properties"] = props
        # Keep kind stable (it might have drifted).
        if node.get("kind") != kind:
            node["kind"] = kind
            changed = True
    return changed


def _normalize_domain_labels(graph: dict[str, Any]) -> bool:
    """Ensure Domain nodes use a canonical uppercase FQDN label."""
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return False

    graph_domain = str(graph.get("domain") or "").strip().upper()
    changed = False
    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        if _node_kind(node) != "Domain":
            continue

        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        canonical = _canonical_node_label(node)
        if not canonical and graph_domain:
            canonical = graph_domain
        if not canonical:
            continue

        if str(node.get("label") or "").strip() != canonical:
            node["label"] = canonical
            changed = True

        if str(props.get("name") or "").strip() != canonical:
            props["name"] = canonical
            changed = True

        if graph_domain and str(props.get("domain") or "").strip() != graph_domain:
            props["domain"] = graph_domain
            changed = True

        if node.get("properties") is not props:
            node["properties"] = props

    return changed


def _normalize_principal_kinds_from_snapshot(
    graph: dict[str, Any], snapshot: dict[str, Any] | None
) -> bool:
    """Align User/Computer node kinds with membership snapshot data."""
    if not snapshot or not isinstance(snapshot, dict):
        return False
    nodes_map = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    if not isinstance(nodes_map, dict):
        return False

    domain = str(graph.get("domain") or "").strip()
    if not domain:
        return False

    user_groups = snapshot.get("user_to_groups")
    computer_groups = snapshot.get("computer_to_groups")
    if not isinstance(user_groups, dict) and not isinstance(computer_groups, dict):
        return False

    changed = False
    user_to_computer: list[str] = []
    computer_to_user: list[str] = []
    for node in nodes_map.values():
        if not isinstance(node, dict):
            continue
        kind = _node_kind(node)
        if kind not in {"User", "Computer"}:
            continue
        label = _canonical_membership_label(domain, _canonical_node_label(node))
        if not label:
            continue

        in_user = isinstance(user_groups, dict) and label in user_groups
        in_computer = isinstance(computer_groups, dict) and label in computer_groups
        if in_computer and not in_user and kind != "Computer":
            node["kind"] = ["Computer"]
            changed = True
            user_to_computer.append(label)
        elif in_user and not in_computer and kind != "User":
            node["kind"] = ["User"]
            changed = True
            computer_to_user.append(label)

    if changed:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[attack_graph] normalized principal kinds using memberships.json for {marked_domain}: "
            f"user->computer={len(user_to_computer)}, computer->user={len(computer_to_user)}"
        )
        sample = user_to_computer[:3] + computer_to_user[:3]
        if sample:
            marked_sample = ", ".join(mark_sensitive(label, "user") for label in sample)
            print_info_debug(
                f"[attack_graph] kind normalization sample ({marked_domain}): {marked_sample}"
            )
    return changed


def _sort_display_paths(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from adscan_internal.services.attack_step_support_registry import (
        build_path_priority_key,
    )

    return sorted(records, key=build_path_priority_key)


def _record_has_executable_steps(record: dict[str, Any]) -> bool:
    """Return whether a display-path record includes at least one executable step."""
    raw_length = record.get("length")
    if isinstance(raw_length, int):
        return raw_length > 0
    if isinstance(raw_length, str) and raw_length.strip().isdigit():
        return int(raw_length.strip()) > 0

    relations = record.get("relations")
    if isinstance(relations, list):
        for relation in relations:
            if str(relation or "").strip().lower() not in _CONTEXT_RELATIONS_LOWER:
                return True
        return False

    steps = record.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            relation = str(step.get("action") or step.get("relation") or "").strip()
            if relation and relation.lower() not in _CONTEXT_RELATIONS_LOWER:
                return True
        return False

    return False


def _filter_zero_length_display_paths(
    records: list[dict[str, Any]],
    *,
    domain: str,
    scope: str,
) -> list[dict[str, Any]]:
    """Drop context-only display paths that have no executable attack steps."""
    filtered = [
        record
        for record in records
        if isinstance(record, dict) and _record_has_executable_steps(record)
    ]
    removed = len(records) - len(filtered)
    if removed > 0:
        print_info_debug(
            "[attack_paths] filtered non-actionable display paths: "
            f"domain={mark_sensitive(domain, 'domain')} scope={scope} removed={removed}"
        )
    return filtered


def _node_ids_without_memberof_edges(
    graph: dict[str, Any], *, node_ids: set[str]
) -> set[str]:
    """Return node IDs that do not currently have outgoing MemberOf edges."""
    pending = {str(node_id) for node_id in node_ids if str(node_id).strip()}
    if not pending:
        return set()

    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not isinstance(edges, list):
        return pending

    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if str(edge.get("relation") or "").strip() != "MemberOf":
            continue
        from_id = str(edge.get("from") or "").strip()
        if from_id in pending:
            pending.discard(from_id)
            if not pending:
                break
    return pending


def _stitch_principal_memberships_for_runtime_paths(
    shell: object,
    *,
    domain: str,
    runtime_graph: dict[str, Any],
    principal_node_ids: set[str],
    snapshot: dict[str, Any] | None,
    scope: str,
    materialized_artifacts: MaterializedAttackPathArtifacts | None = None,
) -> tuple[int, int]:
    """Ensure principals have outgoing membership edges in runtime graph.

    Returns:
        Tuple ``(snapshot_injected, runtime_injected)``.
    """
    missing = _node_ids_without_memberof_edges(
        runtime_graph, node_ids=principal_node_ids
    )
    if not missing:
        return 0, 0

    snapshot_injected = 0
    if snapshot:
        snapshot_injected = attack_paths_core._inject_memberof_edges_from_snapshot(  # noqa: SLF001
            runtime_graph,
            domain,
            snapshot,
            principal_node_ids=missing,
            recursive=True,
            node_id_by_label=(
                materialized_artifacts.node_id_by_label
                if materialized_artifacts is not None
                else None
            ),
            recursive_groups_by_principal=(
                materialized_artifacts.recursive_groups_by_principal
                if materialized_artifacts is not None
                else None
            ),
        )
        missing = _node_ids_without_memberof_edges(runtime_graph, node_ids=missing)

    runtime_injected = 0
    if missing:
        runtime_injected = _inject_runtime_recursive_memberof_edges(
            shell,
            domain=domain,
            runtime_graph=runtime_graph,
            principal_node_ids=missing,
            skip_tier0_principals=False,
        )

    if snapshot_injected or runtime_injected:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            f"[attack_paths] membership stitch scope={scope} domain={marked_domain} "
            f"principals={len(principal_node_ids)} snapshot_injected={snapshot_injected} "
            f"runtime_injected={runtime_injected}"
        )
    return snapshot_injected, runtime_injected


# Relocated to attack_graph_core (shell-free) so the shared core non-domain listing
# collapse consumes the SAME helpers; aliased here so existing callsites/imports are
# unchanged (incl. tests importing them from this module).
_build_snapshot_label_to_node = attack_graph_core.build_snapshot_label_to_node
_trim_trailing_memberof_edges = attack_graph_core.trim_trailing_memberof_edges
_record_terminal_is_hv = attack_graph_core.record_terminal_is_hv


def _record_terminal_is_terminal_target(
    rec: dict[str, Any],
    label_to_node: dict[str, Any],
) -> bool:
    """Return True when *rec*'s terminal should stop path discovery."""
    tgt_node = label_to_node.get(str(rec.get("target") or "")) or {}
    return attack_graph_core._node_is_terminal_target(tgt_node)  # noqa: SLF001


def _annotate_record_target_priority(
    record: dict[str, Any],
    *,
    target_node: dict[str, Any] | None,
    shell: object | None = None,
    domain: str | None = None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None = None,
    ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]]
    | None = None,
    adcs_available: bool | None = None,
) -> None:
    """Annotate one display record with ADscan-owned target priority fields."""
    node = target_node if isinstance(target_node, dict) else {}
    target_priority_class = attack_graph_core._node_target_priority_class(node)  # noqa: SLF001
    target_priority_rank = attack_graph_core._node_target_priority_rank(node)  # noqa: SLF001
    target_terminal_class = attack_graph_core._node_target_terminal_class(node)  # noqa: SLF001

    effective_terminal = _resolve_effective_principal_terminal_annotation(
        node,
        domain=domain,
        recursive_groups_by_principal=recursive_groups_by_principal,
    )
    if effective_terminal is not None:
        target_terminal_class, target_priority_rank = effective_terminal
    else:
        effective_terminal = _resolve_effective_ou_terminal_annotation(
            node,
            shell=shell,
            domain=domain,
            ou_contained_tierzero_groups_cache=ou_contained_tierzero_groups_cache,
            recursive_groups_by_principal=recursive_groups_by_principal,
        )
        if effective_terminal is not None:
            target_terminal_class, target_priority_rank = effective_terminal

    target_followup_status = _resolve_target_followup_status(
        node,
        target_terminal_class=target_terminal_class,
        domain=domain,
        recursive_groups_by_principal=recursive_groups_by_principal,
        shell=shell,
        ou_contained_tierzero_groups_cache=ou_contained_tierzero_groups_cache,
        adcs_available=adcs_available,
    )

    record["target_priority_class"] = target_priority_class
    record["target_priority_rank"] = target_priority_rank
    record["target_terminal_class"] = target_terminal_class
    record["target_followup_status"] = target_followup_status
    # Domain-object-first ordering within the Domain Compromised tier: a path
    # terminating at the Domain node itself (WriteDACL/GenericAll on the domain)
    # outranks one terminating at a direct-compromise principal (DA/DCs). The
    # sort key reads this flag right after terminal_class. ("Los que acaban en
    # el objeto dominio van primero SIEMPRE.")
    record["target_is_domain_object"] = (
        str(node.get("kind") or "").strip().lower() == "domain"
    )
    record["is_tier_zero"] = target_priority_class == "tierzero"
    record["target_is_high_value"] = target_priority_class in {"tierzero", "highvalue"}
    _annotate_effective_target_basis(
        record,
        node=node,
        shell=shell,
        domain=domain,
        recursive_groups_by_principal=recursive_groups_by_principal,
        ou_contained_tierzero_groups_cache=ou_contained_tierzero_groups_cache,
    )


def _resolve_effective_principal_terminal_annotation(
    node: dict[str, Any],
    *,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
) -> tuple[str, int] | None:
    """Return effective terminal semantics for a principal via recursive memberships."""
    if not isinstance(node, dict) or not recursive_groups_by_principal or not domain:
        return None

    base_terminal_class = attack_graph_core._node_target_terminal_class(node)  # noqa: SLF001
    if base_terminal_class != "direct_compromise":
        return None

    kind = attack_paths_core._node_kind(node)  # noqa: SLF001
    if kind not in {"User", "Computer"}:
        return None

    canonical_label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
        domain,
        attack_paths_core._canonical_node_label(node),  # noqa: SLF001
    )
    if not canonical_label:
        return None

    recursive_groups = recursive_groups_by_principal.get(canonical_label) or ()
    if not recursive_groups:
        return None

    membership = classify_privileged_membership(group_names=recursive_groups)
    decision = resolve_privileged_followup_decision(membership)

    if any(
        (
            membership.domain_admin,
            membership.administrators,
            membership.cert_publishers,
            membership.key_admins,
            membership.enterprise_key_admins,
        )
    ):
        return None

    if membership.backup_operators:
        return ("followup_terminal", 20)
    if membership.dns_admins:
        return ("followup_terminal", 30)
    if membership.account_operators:
        return ("graph_extension", 10)
    if any(
        (
            membership.exchange_windows_permissions,
            membership.exchange_trusted_subsystem,
        )
    ):
        return ("graph_extension", 15)
    if decision.future_followup_keys:
        return ("future_followup", 31)
    if decision.dependency_only_keys:
        return ("dependency_only", 32)
    return None


def _resolve_effective_principal_membership(
    node: dict[str, Any],
    *,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
):
    """Return recursive privileged membership for a final principal target."""
    if not isinstance(node, dict) or not recursive_groups_by_principal or not domain:
        return None

    kind = attack_paths_core._node_kind(node)  # noqa: SLF001
    if kind not in {"User", "Computer"}:
        return None

    canonical_label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
        domain,
        attack_paths_core._canonical_node_label(node),  # noqa: SLF001
    )
    if not canonical_label:
        return None

    recursive_groups = recursive_groups_by_principal.get(canonical_label) or ()
    if not recursive_groups:
        return None
    return classify_privileged_membership(group_names=recursive_groups)


_DIRECT_GROUP_REASON_DISPLAY_NAMES = {
    "administrators": "Administrators",
    "cert publishers": "Cert Publishers",
    "domain admins": "Domain Admins",
    "domain controllers": "Domain Controllers",
    "enterprise admins": "Enterprise Admins",
    "enterprise key admins": "Enterprise Key Admins",
    "incoming forest trust builders": "Incoming Forest Trust Builders",
    "key admins": "Key Admins",
    "read-only domain controllers": "Read-Only Domain Controllers",
    "schema admins": "Schema Admins",
}

_EFFECTIVE_GROUP_REASON_DISPLAY_NAMES = {
    "account operators": "Account Operators",
    "backup operators": "Backup Operators",
    "cert publishers": "Cert Publishers",
    "cryptographic operators": "Cryptographic Operators",
    "distributed com users": "Distributed COM Users",
    "dnsadmins": "DNSAdmins",
    "domain admins": "Domain Admins",
    "enterprise key admins": "Enterprise Key Admins",
    "exchange trusted subsystem": "Exchange Trusted Subsystem",
    "exchange windows permissions": "Exchange Windows Permissions",
    "incoming forest trust builders": "Incoming Forest Trust Builders",
    "key admins": "Key Admins",
    "performance log users": "Performance Log Users",
}

_SYNTHETIC_GROUP_REASON_SIDS = {
    "account operators": "S-1-5-32-548",
    "administrators": "S-1-5-32-544",
    "backup operators": "S-1-5-32-551",
    "cert publishers": "S-1-5-21-0-0-0-517",
    "cryptographic operators": "S-1-5-21-0-0-0-569",
    "distributed com users": "S-1-5-32-562",
    "dnsadmins": "S-1-5-21-0-0-0-1101",
    "domain admins": "S-1-5-21-0-0-0-512",
    "domain controllers": "S-1-5-21-0-0-0-516",
    "enterprise admins": "S-1-5-21-0-0-0-519",
    "enterprise key admins": "S-1-5-21-0-0-0-527",
    "exchange trusted subsystem": "S-1-5-21-0-0-0-1119",
    "exchange windows permissions": "S-1-5-21-0-0-0-1121",
    "incoming forest trust builders": "S-1-5-32-557",
    "key admins": "S-1-5-21-0-0-0-526",
    "performance log users": "S-1-5-32-559",
    "read-only domain controllers": "S-1-5-21-0-0-0-521",
    "schema admins": "S-1-5-21-0-0-0-518",
}


def _normalize_effective_target_basis_label(value: str) -> str:
    """Return a stable normalized label used to dedupe reason metadata."""
    return normalize_group_name(value)


def _display_effective_target_basis_label(value: str) -> str:
    """Return one compact human-readable label for target-basis rendering."""
    raw = str(value or "").strip()
    if not raw:
        return "Unknown"
    normalized = _normalize_effective_target_basis_label(raw)
    if normalized in _DIRECT_GROUP_REASON_DISPLAY_NAMES:
        return _DIRECT_GROUP_REASON_DISPLAY_NAMES[normalized]
    if normalized in _EFFECTIVE_GROUP_REASON_DISPLAY_NAMES:
        return _EFFECTIVE_GROUP_REASON_DISPLAY_NAMES[normalized]
    return raw


def _build_effective_target_basis_record(
    *,
    basis_kind: str,
    target_kind: str,
    target_label: str,
    terminal_class: str,
    priority_rank: int,
) -> dict[str, Any]:
    """Return one normalized effective-target-basis explanation record."""
    display_label = _display_effective_target_basis_label(target_label)
    return {
        "basis_kind": basis_kind,
        "target_kind": str(target_kind or "").strip(),
        "target_label": display_label,
        "normalized_target_label": _normalize_effective_target_basis_label(
            display_label
        ),
        "terminal_class": str(terminal_class or "pivot").strip().lower(),
        "priority_rank": int(priority_rank),
    }


def _build_effective_target_basis_record_from_node(
    node: dict[str, Any],
    *,
    basis_kind: str,
) -> dict[str, Any] | None:
    """Return explanation metadata for one node when it carries target semantics."""
    if not isinstance(node, dict):
        return None
    target_kind = attack_paths_core._node_kind(node)  # noqa: SLF001
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    target_label = str(props.get("name") or node.get("label") or "").strip()
    if not target_label:
        return None
    return _build_effective_target_basis_record(
        basis_kind=basis_kind,
        target_kind=target_kind,
        target_label=target_label,
        terminal_class=attack_graph_core._node_target_terminal_class(node),  # noqa: SLF001
        priority_rank=attack_graph_core._node_target_priority_rank(node),  # noqa: SLF001
    )


def _build_synthetic_tierzero_group_node(group_label: str) -> dict[str, Any] | None:
    """Return a synthetic Tier Zero group node for one recognized membership label."""
    raw = str(group_label or "").strip()
    if not raw:
        return None

    normalized = normalize_group_name(raw)
    is_recognized = normalized in _DIRECT_GROUP_REASON_DISPLAY_NAMES or any(
        (
            is_graph_extension_group(name=raw),
            is_followup_terminal_group(name=raw),
            is_future_followup_tier_zero_group(name=raw),
            is_dependency_only_tier_zero_group(name=raw),
            normalized in _EFFECTIVE_GROUP_REASON_DISPLAY_NAMES,
        )
    )
    if not is_recognized:
        return None

    return {
        "kind": "Group",
        "label": raw,
        "isTierZero": True,
        "properties": {
            "name": raw,
            "isTierZero": True,
            "objectid": _SYNTHETIC_GROUP_REASON_SIDS.get(normalized, ""),
        },
    }


def _dedupe_effective_target_basis_records(
    records: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return records deduped by basis kind, label, terminal class, and rank."""
    deduped: OrderedDict[tuple[str, str, str, int], dict[str, Any]] = OrderedDict()
    for record in records:
        if not isinstance(record, dict):
            continue
        basis_kind = str(record.get("basis_kind") or "").strip().lower()
        normalized_target_label = str(
            record.get("normalized_target_label")
            or _normalize_effective_target_basis_label(
                str(record.get("target_label") or "")
            )
        ).strip()
        terminal_class = str(record.get("terminal_class") or "pivot").strip().lower()
        try:
            priority_rank = int(record.get("priority_rank", 100))
        except (TypeError, ValueError):
            priority_rank = 100
        if not basis_kind or not normalized_target_label:
            continue
        key = (
            basis_kind,
            normalized_target_label,
            terminal_class,
            priority_rank,
        )
        deduped.setdefault(key, record)
    return list(deduped.values())


def _effective_target_basis_sort_key(
    record: dict[str, Any],
) -> tuple[int, int, int, str]:
    """Return one deterministic ordering key for effective target basis records."""
    terminal_class = str(record.get("terminal_class") or "pivot").strip().lower()
    try:
        priority_rank = int(record.get("priority_rank", 100))
    except (TypeError, ValueError):
        priority_rank = 100
    direct_bias = 0 if terminal_class == "direct_compromise" else 1
    label = str(record.get("target_label") or "").casefold()
    privileged_order = privileged_followup_order_for_group_name(
        str(record.get("target_label") or "")
    )
    if privileged_order is None:
        privileged_order = 999
    return (direct_bias, privileged_order, priority_rank, label)


def _select_effective_target_basis_records(
    records: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Return primary + extra explanation records using stable premium ordering."""
    deduped = _dedupe_effective_target_basis_records(records)
    if not deduped:
        return None, []
    ordered = sorted(deduped, key=_effective_target_basis_sort_key)
    return ordered[0], ordered[1:]


def _collect_effective_principal_basis_records(
    node: dict[str, Any],
    *,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
) -> list[dict[str, Any]]:
    """Return normalized explanation records for a principal target."""
    if not isinstance(node, dict) or not recursive_groups_by_principal or not domain:
        return []

    kind = attack_paths_core._node_kind(node)  # noqa: SLF001
    if kind not in {"User", "Computer"}:
        return []

    canonical_label = attack_paths_core._canonical_membership_label(  # noqa: SLF001
        domain,
        attack_paths_core._canonical_node_label(node),  # noqa: SLF001
    )
    if not canonical_label:
        return []

    recursive_groups = recursive_groups_by_principal.get(canonical_label) or ()
    if not recursive_groups:
        return []

    records: list[dict[str, Any]] = []
    for recursive_group in recursive_groups:
        synthetic_group = _build_synthetic_tierzero_group_node(
            str(recursive_group or "")
        )
        if synthetic_group is None:
            continue
        record = _build_effective_target_basis_record_from_node(
            synthetic_group,
            basis_kind="member_of",
        )
        if record is not None:
            records.append(record)
    return _dedupe_effective_target_basis_records(records)


def _resolve_effective_contained_object_annotation(
    node: dict[str, Any],
    *,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
) -> tuple[str, int]:
    """Return effective terminal semantics for one contained Tier Zero OU object."""
    effective_terminal = _resolve_effective_principal_terminal_annotation(
        node,
        domain=domain,
        recursive_groups_by_principal=recursive_groups_by_principal,
    )
    if effective_terminal is not None:
        return effective_terminal
    return (
        attack_graph_core._node_target_terminal_class(node),  # noqa: SLF001
        attack_graph_core._node_target_priority_rank(node),  # noqa: SLF001
    )


def _extract_node_distinguished_name(node: dict[str, Any]) -> str:
    """Return one normalized distinguished name for a graph node when present."""
    if not isinstance(node, dict):
        return ""
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return str(
        props.get("distinguishedname")
        or props.get("distinguishedName")
        or node.get("distinguishedname")
        or node.get("distinguishedName")
        or ""
    ).strip()


def _load_ou_contained_tierzero_objects(
    shell: object,
    *,
    domain: str,
    ou_distinguished_name: str,
) -> tuple[dict[str, Any], ...]:
    """Return best-effort tier-zero objects contained inside one OU via BloodHound."""
    domain_clean = str(domain or "").strip()
    ou_dn = str(ou_distinguished_name or "").strip()
    if not domain_clean or not ou_dn or not hasattr(shell, "_get_graph_service"):
        return ()
    try:
        service = shell._get_graph_service()  # type: ignore[attr-defined]
        get_objects = getattr(service, "get_tierzero_objects_in_ou", None)
        if not callable(get_objects):
            return ()
        rows = get_objects(domain_clean, ou_dn)
        if not rows:
            return ()

        objects: list[dict[str, Any]] = []
        for row in rows:
            node_data = row
            props = (
                node_data.get("properties")
                if isinstance(node_data.get("properties"), dict)
                else {}
            )
            labels = node_data.get("kinds") or node_data.get("labels")
            node_kind = ""
            if isinstance(labels, list):
                for label in labels:
                    label_clean = str(label or "").strip()
                    if label_clean in {"Group", "User", "Computer"}:
                        node_kind = label_clean
                        break
            if not node_kind:
                node_kind = str(node_data.get("kind") or "").strip()
            name = str(
                props.get("name")
                or node_data.get("name")
                or node_data.get("label")
                or ""
            ).strip()
            objectid = str(
                props.get("objectid")
                or node_data.get("objectid")
                or props.get("objectId")
                or node_data.get("objectId")
                or node_data.get("id")
                or ""
            ).strip()
            distinguishedname = str(
                props.get("distinguishedname")
                or node_data.get("distinguishedname")
                or props.get("distinguishedName")
                or node_data.get("distinguishedName")
                or ""
            ).strip()
            if not node_kind or not any((name, objectid, distinguishedname)):
                continue
            is_tier_zero = bool(
                node_data.get("isTierZero")
                or props.get("isTierZero")
                or node_data.get("istierzero")
                or props.get("istierzero")
                or node_data.get("highvalue")
                or props.get("highvalue")
                or "admin_tier_0" in str(node_data.get("system_tags") or "")
                or "admin_tier_0" in str(props.get("system_tags") or "")
            )
            highvalue = bool(
                node_data.get("highvalue")
                or props.get("highvalue")
                or "admin_tier_0" in str(node_data.get("system_tags") or "")
                or "admin_tier_0" in str(props.get("system_tags") or "")
            )
            objects.append(
                {
                    "kind": node_kind,
                    "label": name or objectid or distinguishedname,
                    "isTierZero": is_tier_zero,
                    "highvalue": highvalue,
                    "properties": {
                        "name": name or objectid or distinguishedname,
                        "objectid": objectid,
                        "distinguishedname": distinguishedname,
                        "isTierZero": is_tier_zero,
                        "highvalue": highvalue,
                    },
                }
            )
        return tuple(objects)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


def _collect_effective_ou_basis_records(
    node: dict[str, Any],
    *,
    shell: object | None,
    domain: str | None,
    ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]] | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None = None,
) -> list[dict[str, Any]]:
    """Return normalized explanation records for a Tier Zero OU target."""
    if not isinstance(node, dict) or shell is None or not domain:
        return []
    if attack_paths_core._node_kind(node) != "OU":  # noqa: SLF001
        return []

    distinguished_name = _extract_node_distinguished_name(node)
    if not distinguished_name:
        return []

    cache_key = distinguished_name.casefold()
    contained_objects = (
        ou_contained_tierzero_groups_cache.get(cache_key)
        if isinstance(ou_contained_tierzero_groups_cache, dict)
        else None
    )
    if contained_objects is None:
        contained_objects = _load_ou_contained_tierzero_objects(
            shell,
            domain=domain,
            ou_distinguished_name=distinguished_name,
        )
        if isinstance(ou_contained_tierzero_groups_cache, dict):
            ou_contained_tierzero_groups_cache[cache_key] = contained_objects

    if not contained_objects:
        return []

    records: list[dict[str, Any]] = []
    for contained_node in contained_objects:
        contained_kind = attack_paths_core._node_kind(contained_node)  # noqa: SLF001
        if contained_kind in {"User", "Computer"}:
            principal_records = _collect_effective_principal_basis_records(
                contained_node,
                domain=domain,
                recursive_groups_by_principal=recursive_groups_by_principal,
            )
            if principal_records:
                for principal_record in principal_records:
                    records.append(
                        {
                            **principal_record,
                            "basis_kind": "contains",
                        }
                    )
                continue

        contained_record = _build_effective_target_basis_record_from_node(
            contained_node,
            basis_kind="contains",
        )
        if contained_record is not None:
            records.append(contained_record)
    return _dedupe_effective_target_basis_records(records)


def _annotate_effective_target_basis(
    record: dict[str, Any],
    *,
    node: dict[str, Any],
    shell: object | None,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
    ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]] | None,
) -> None:
    """Annotate one attack-path record with explainable effective-target metadata."""
    basis_records: list[dict[str, Any]] = []
    kind = attack_paths_core._node_kind(node)  # noqa: SLF001
    if kind in {"User", "Computer"}:
        basis_records = _collect_effective_principal_basis_records(
            node,
            domain=domain,
            recursive_groups_by_principal=recursive_groups_by_principal,
        )
    elif kind == "OU":
        basis_records = _collect_effective_ou_basis_records(
            node,
            shell=shell,
            domain=domain,
            ou_contained_tierzero_groups_cache=ou_contained_tierzero_groups_cache,
            recursive_groups_by_principal=recursive_groups_by_principal,
        )

    primary_record, extra_records = _select_effective_target_basis_records(
        basis_records
    )
    record["effective_target_basis_kind"] = (
        str(primary_record.get("basis_kind") or "").strip().lower()
        if isinstance(primary_record, dict)
        else ""
    )
    record["effective_target_basis_primary"] = primary_record
    record["effective_target_basis_extras"] = extra_records
    record["effective_target_basis_count"] = len(basis_records)


def _resolve_effective_ou_terminal_annotation(
    node: dict[str, Any],
    *,
    shell: object | None,
    domain: str | None,
    ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]] | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None = None,
) -> tuple[str, int] | None:
    """Return effective terminal semantics for a Tier Zero OU via contained objects."""
    if not isinstance(node, dict) or shell is None or not domain:
        return None
    base_terminal_class = attack_graph_core._node_target_terminal_class(node)  # noqa: SLF001
    if base_terminal_class != "direct_compromise":
        return None
    if attack_paths_core._node_kind(node) != "OU":  # noqa: SLF001
        return None

    distinguished_name = _extract_node_distinguished_name(node)
    if not distinguished_name:
        return None

    cache_key = distinguished_name.casefold()
    cached_groups = (
        ou_contained_tierzero_groups_cache.get(cache_key)
        if isinstance(ou_contained_tierzero_groups_cache, dict)
        else None
    )
    if cached_groups is None:
        cached_groups = _load_ou_contained_tierzero_objects(
            shell,
            domain=domain,
            ou_distinguished_name=distinguished_name,
        )
        if isinstance(ou_contained_tierzero_groups_cache, dict):
            ou_contained_tierzero_groups_cache[cache_key] = cached_groups

    if not cached_groups:
        return None

    candidates: list[tuple[str, int]] = []
    for group_node in cached_groups:
        terminal_class, rank = _resolve_effective_contained_object_annotation(
            group_node,
            domain=domain,
            recursive_groups_by_principal=recursive_groups_by_principal,
        )
        if terminal_class == "direct_compromise":
            return None
        if terminal_class in {
            "followup_terminal",
            "graph_extension",
            "future_followup",
            "dependency_only",
        }:
            candidates.append((terminal_class, rank))

    if not candidates:
        return None
    return min(candidates, key=lambda item: item[1])


def _resolve_target_followup_status(
    node: dict[str, Any],
    *,
    target_terminal_class: str,
    domain: str | None,
    recursive_groups_by_principal: dict[str, tuple[str, ...]] | None,
    shell: object | None,
    ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]] | None,
    adcs_available: bool | None,
) -> str:
    """Return ADscan execution readiness for one terminal target.

    This is intentionally separate from ``target_terminal_class``:
    - terminal class = what the target means in the graph
    - followup status = how actionable that target is in ADscan today
    """
    terminal = str(target_terminal_class or "pivot").strip().lower()
    if not isinstance(node, dict):
        return "unavailable"

    effective_membership = _resolve_effective_principal_membership(
        node,
        domain=domain,
        recursive_groups_by_principal=recursive_groups_by_principal,
    )

    if effective_membership is not None:
        if effective_membership.dns_admins:
            return "unsupported"
        if any(
            (
                effective_membership.account_operators,
                effective_membership.exchange_windows_permissions,
                effective_membership.exchange_trusted_subsystem,
                effective_membership.backup_operators,
            )
        ):
            return "theoretical"
        decision = resolve_privileged_followup_decision(
            effective_membership,
            adcs_available=adcs_available,
        )
        if decision.future_followup_keys:
            return "unsupported"
        if decision.dependency_only_keys:
            return "unavailable"
        if is_adcs_tier_zero_group(node) and adcs_available is False:
            return "unavailable"

    if (
        isinstance(node, dict)
        and shell is not None
        and attack_paths_core._node_kind(node) == "OU"  # noqa: SLF001
    ):
        effective_terminal = _resolve_effective_ou_terminal_annotation(
            node,
            shell=shell,
            domain=domain,
            ou_contained_tierzero_groups_cache=ou_contained_tierzero_groups_cache,
            recursive_groups_by_principal=recursive_groups_by_principal,
        )
        if effective_terminal is not None:
            effective_terminal_class, _ = effective_terminal
            if effective_terminal_class == "graph_extension":
                return "theoretical"
            if effective_terminal_class == "followup_terminal":
                distinguished_name = _extract_node_distinguished_name(node)
                cache_key = distinguished_name.casefold()
                contained_groups = (
                    ou_contained_tierzero_groups_cache.get(cache_key)
                    if isinstance(ou_contained_tierzero_groups_cache, dict)
                    else ()
                ) or ()
                for group_node in contained_groups:
                    contained_terminal_class, _ = (
                        _resolve_effective_contained_object_annotation(
                            group_node,
                            domain=domain,
                            recursive_groups_by_principal=recursive_groups_by_principal,
                        )
                    )
                    if contained_terminal_class != "followup_terminal":
                        continue
                    membership = _resolve_effective_principal_membership(
                        group_node,
                        domain=domain,
                        recursive_groups_by_principal=recursive_groups_by_principal,
                    )
                    if membership is None:
                        sid_upper, _ = attack_graph_core._extract_node_sid_and_rid(
                            group_node
                        )  # noqa: SLF001
                        props = (
                            group_node.get("properties")
                            if isinstance(group_node.get("properties"), dict)
                            else {}
                        )
                        group_name = str(
                            props.get("name") or group_node.get("label") or ""
                        )
                        membership = classify_privileged_membership(
                            group_sids=[sid_upper],
                            group_names=[group_name],
                        )
                    if membership.dns_admins:
                        return "unsupported"
                return "theoretical"
            if effective_terminal_class == "future_followup":
                return "unsupported"
            if effective_terminal_class == "dependency_only":
                return "unavailable"

    if terminal == "direct_compromise":
        if is_adcs_tier_zero_group(node) and adcs_available is False:
            return "unavailable"
        return "actionable"
    if terminal == "followup_terminal":
        sid_upper, _ = attack_graph_core._extract_node_sid_and_rid(node)  # noqa: SLF001
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        group_name = str(props.get("name") or node.get("label") or "")
        membership = classify_privileged_membership(
            group_sids=[sid_upper], group_names=[group_name]
        )
        if membership.dns_admins:
            return "unsupported"
        return "theoretical"
    if terminal == "graph_extension":
        return "theoretical"
    if terminal == "future_followup":
        return "unsupported"
    if terminal == "dependency_only":
        return "unavailable"
    return "unavailable"


def _apply_stage7_and_decorate(
    records: list[dict[str, Any]],
    *,
    shell: object,
    domain: str,
    label_to_node: dict[str, Any],
    recursive_groups_by_principal: dict[str, Any] | None,
    runtime_graph: dict[str, Any] | None,
    base_graph: dict[str, Any],
    target_mode: str | None = None,
) -> list[dict[str, Any]]:
    """Stage 7 (target-priority tagging + path-based classification) + decorate.

    The SHELL-ONLY tail shared by BOTH scope paths of
    :func:`_apply_local_postprocessing_pipeline`. It changes only display metadata
    (never the path SET), which is why it lives CLI-side and the shell-free
    collapse SSOT (:func:`~adscan_internal.services.attack_paths_core.apply_nondomain_display_listing_collapse`)
    does not run it. ``_annotate_record_target_priority`` runs BEFORE
    ``apply_path_based_classification`` (the classifier reads the target-node fields
    the annotator populates).
    """
    # Stage 7: target-priority tagging using ADscan-owned semantics.
    _adcs_available = domain_has_adcs_for_attack_steps(shell, domain)
    _ou_contained_tierzero_groups_cache: dict[str, tuple[dict[str, Any], ...]] = {}
    _tier0_count = 0
    _hv_count = 0
    for rec in records:
        target_lookup_label = str(
            rec.get("terminal_target_label") or rec.get("target") or ""
        )
        tgt_node = label_to_node.get(target_lookup_label) or {}
        _annotate_record_target_priority(
            rec,
            target_node=tgt_node,
            shell=shell,
            domain=domain,
            recursive_groups_by_principal=recursive_groups_by_principal,
            ou_contained_tierzero_groups_cache=_ou_contained_tierzero_groups_cache,
            adcs_available=_adcs_available,
        )
        # Phase 3 — path-based compromise-class classifier overrides the
        # legacy target-node heuristic when they disagree (e.g. CanPSRemote
        # to a DC must be tier0_foothold, not direct_compromise).
        apply_path_based_classification(rec, tgt_node, target_mode=target_mode)
        if rec.get("target_priority_class") == "tierzero":
            _tier0_count += 1
        elif rec.get("target_priority_class") == "highvalue":
            _hv_count += 1
    print_info_debug(
        f"[local-pipeline] priority-tag: {_tier0_count} tierzero, {_hv_count} high-value, "
        f"{len(records) - _tier0_count - _hv_count} pivot"
    )
    print_info_debug(
        f"[local-pipeline] final: {len(records)} attack path(s) after all post-processing"
    )

    # Decorate seam — the ONE place the deferred per-step decoration is applied,
    # after every minimisation/filter/dedup stage across both the core and the
    # local-postprocessing pipeline. The DFS built LIGHT records (path_to_display_
    # record(..., decorate=False)); only these survivors pay the expensive
    # remediability + Privilege-Tier resolution. Idempotent, so it is a no-op on
    # already-decorated records (e.g. a cache-hit path). Uses the SAME graph the
    # DFS ran on (``runtime_graph``, which may carry injected group/membership
    # nodes absent from the persisted base graph) so the output is byte-identical
    # to eager decoration; falls back to the base graph only if a caller omits it.
    _decorate_graph = (
        runtime_graph
        if isinstance(runtime_graph, dict) and runtime_graph.get("nodes")
        else base_graph
    )
    attack_graph_core.decorate_display_records(_decorate_graph, records)

    return records


def _apply_local_postprocessing_pipeline(
    records: list[dict[str, Any]],
    *,
    shell: object,
    domain: str,
    scope: str,
    target: str,
    snapshot: dict[str, Any] | None,
    principal_count: int = 1,
    owned_labels: frozenset[str] | None = None,
    allow_owned_terminal_target: bool = False,
    target_mode: str = "object",
    display_friendly: bool | None = None,
    keep_longest: bool = False,
    runtime_graph: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Apply the shared post-processing pipeline to local DFS results.


    Pipeline stages:
        1.  Debug log raw output
        2.  terminal-MemberOf filter + trim (target=all/lowpriv; mirrors BH CE Cypher filter)
        2b. owned-terminal filter — after trim (terminals may change), before minimize
        3.  ADCS-dependent terminal filter
        4.  minimize_display_paths (redundant_memberof, repeated_labels)
        5.  Safety-net dedup (exact key)
        6.  apply_affected_user_metadata
        7.  filter_contained_paths (HV-aware keep_shortest or keep_longest by scope)
        8.  target_is_high_value tagging via snapshot nodes

    Stage ordering rationale: BH CE applies the non-terminal MemberOf filter at the Cypher
    level (before any Python post-processing). In local we mirror this by running it as the
    first Python stage — before minimize — so redundant_memberof cannot strip a trailing
    MemberOf edge and hide paths that should have been filtered.
    """
    _is_multi = principal_count > 1
    _target_mode_norm = str(target_mode or "object").strip().lower()

    # ``display_friendly`` controls UX-oriented post-processing — independent
    # of the target_mode discriminator.  Two behaviours toggle on it:
    #   - ``leading_memberof``: stripping the owned-user MemberOf prefix gives
    #     a cleaner display row but loses the executing principal — fine for
    #     the user-facing attack-paths panel, harmful for programmatic
    #     follow-up checks that need to know who runs each step.
    #   - ``contained_filter`` policy: ``keep_longest`` without
    #     ``preserve_prefix_paths`` collapses sub-paths into the longest kill
    #     chain — compact for display, but drops paths to specific target
    #     nodes when a longer extension exists.
    #
    # When unset, derive a sensible default: ``"object"`` mode is for
    # programmatic object-targeted queries (preserve everything), every other
    # mode is for the display panel (apply UX optimisations).  Existing
    # callers that pass ``target_mode="domain"`` get the legacy behaviour
    # automatically; new callers can opt out explicitly.
    if display_friendly is None:
        display_friendly = _target_mode_norm != "object"

    # Build label-to-node index once — reused by stage 2 (terminal MemberOf) and stage 7 (HV tag).
    # Must include attack graph nodes (domains, computers, CAs) because the membership snapshot
    # only carries user/group data; domain terminals like ESSOS.LOCAL are only in the attack graph.
    _base_graph = _load_attack_graph_for_paths(shell, domain)
    _label_to_node = _build_snapshot_label_to_node(snapshot, base_graph=_base_graph)
    _recursive_groups_by_principal = (
        _build_recursive_membership_closure(domain, snapshot) if snapshot else None
    )

    # Surface pipeline progress (stage + counts + timing) to any registered
    # observer. No-op when none is registered — the compute is unchanged; see
    # ``attack_path_progress``. Record the raw path count and graph size before
    # any filtering so the progress panel and the ``attack_path_compute_performance``
    # telemetry event both start from the true totals.
    _base_nodes = _base_graph.get("nodes") if isinstance(_base_graph, dict) else None
    _base_edges = _base_graph.get("edges") if isinstance(_base_graph, dict) else None
    _base_nodes_count = len(_base_nodes) if isinstance(_base_nodes, (list, dict)) else 0
    _base_edges_count = len(_base_edges) if isinstance(_base_edges, (list, dict)) else 0
    attack_path_progress.notify_graph_size(_base_nodes_count, _base_edges_count)
    attack_path_progress.notify_stage("raw", len(records))

    # Stage B of the memory gate — now that the DFS is done and ``raw_paths`` is
    # known (the term that most often blows the budget), project the FULL peak and
    # ABORT before the memory-heavy decoration/ordering stages below run. The DFS
    # left RSS flat; those stages are where it spikes. Aborting here saves both the
    # remaining CPU and the fatal allocation. A declared abort propagates to
    # get_attack_path_summaries, which records the coverage declaration.
    _gate_attack_path_memory_post_dfs(
        shell=shell,
        domain=domain,
        nodes=_base_nodes_count,
        edges=_base_edges_count,
        raw_paths=len(records),
        scope=scope,
        # For owned/user/principals scope the per-path blast radius is bounded by
        # the START-principal count, NOT the domain-wide enabled count — see
        # _estimate_affected_count_for_gate. ``principal_count`` is exactly that
        # start set size here (1 for owned-single/user, N for the principals set;
        # domain scope passes the sentinel 2 and ignores this value).
        start_principal_count=principal_count,
    )

    # NON-DOMAIN (owned / user / principals): delegate the whole path-SET collapse
    # to the ONE shared engine SSOT, then layer the shell-only stage-7 + decorate on
    # top. This is Task 2 of the single-ladder consolidation
    # (docs/superpowers/specs/2026-09-24-attack-path-collapse-single-ladder.md): the
    # service no longer owns a second copy of the owned/user/principals collapse —
    # the web CTEM already consumes the same SSOT via
    # compute_display_paths_with_fallback, so the two surfaces cannot diverge. The
    # shell affected-user annotator is injected so the containment filter sees the
    # SAME affected counts the CLI always computed (byte-identical SET);
    # classify=False because stage-7 below runs the richer annotate-then-classify.
    if scope != "domain":

        def _shell_affected_metadata(
            recs: list[dict[str, Any]],
        ) -> list[dict[str, Any]]:
            return _apply_affected_user_metadata(shell, domain, recs)

        records = attack_paths_core.apply_nondomain_display_listing_collapse(
            records,
            graph=_base_graph,
            domain=domain,
            snapshot=snapshot,
            scope=scope,
            target=target,
            target_mode=target_mode,
            owned_labels=owned_labels,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            principal_count=principal_count,
            affected_metadata_fn=_shell_affected_metadata,
            classify=False,
            notify_stages=True,
        )
        return _apply_stage7_and_decorate(
            records,
            shell=shell,
            domain=domain,
            label_to_node=_label_to_node,
            recursive_groups_by_principal=_recursive_groups_by_principal,
            runtime_graph=runtime_graph,
            base_graph=_base_graph,
            target_mode=target_mode,
        )

    # Log scope / rule matrix (mirrors BH CE pipeline header).
    _apply_leading = display_friendly and (
        scope == "domain" or (scope in {"owned", "principals"} and _is_multi)
    )
    _minimize_rules = "redundant_memberof + repeated_labels" + (
        " + leading_memberof" if _apply_leading else ""
    )
    if scope == "domain":
        _scope_filter = "filter_contained_paths[keep_longest]"
    elif scope in {"owned", "principals"} and _is_multi:
        _scope_filter = "filter_contained_paths[keep_shortest]"
    else:
        _scope_filter = "none (single principal)"
    print_info_debug(
        f"[local-pipeline] scope={scope!r} principal_count={principal_count} → "
        f"minimize: [{_minimize_rules}] | scope-filter: [{_scope_filter}] | "
        f"dedup: [exact key safety-net, all scopes]"
    )

    # Per-stage wall-clock so the aggregate ``post=…`` (logged by the caller) can
    # be attributed to the stage that actually spends it. Always on under
    # --debug (one monotonic() delta per stage; negligible cost). On the dense
    # Exchange-ACL graphs that explode to tens of thousands of paths, the
    # post-processing — minimize (O(L²) rewrites) and the contained /
    # prefix-dominated filters (O(L²) per path) — dominates total compute, so
    # this breakdown is what tells you which stage to optimise.
    _stage_mark = [time.monotonic()]

    def _stage_done(label: str, current_records: list[dict[str, Any]]) -> None:
        now = time.monotonic()
        print_info_debug(
            f"[local-pipeline] stage {label}: {now - _stage_mark[0]:.3f}s "
            f"(records={len(current_records)})"
        )
        _stage_mark[0] = now
        # Surface the stage boundary to the progress observer (no-op when none
        # is registered). This is the same seam the debug log uses — it does not
        # alter the records or the compute.
        attack_path_progress.notify_stage(label, len(current_records))


    _maybe_print_attack_paths_summary_debug(
        domain, records, stage_label="1/6 · raw local-dfs"
    )
    _stage_done("input+scope-filter", records)

    # Stage 2: Non-terminal MemberOf filter — mirrors BH CE _build_non_terminal_memberof_filter.
    #   Runs BEFORE minimize so redundant_memberof cannot strip a trailing MemberOf and hide
    #   paths that should be filtered.
    #   target="highvalue": skip — terminal is already constrained to HV by DFS, filter N/A.
    #   target="all":       filter paths ending in MemberOf UNLESS terminal node is HV/tier-0.
    #   target="lowpriv":   filter all paths ending in MemberOf (no exceptions).
    # Rationale: a path ending KERBEROAST → USER → MemberOf → NIGHT WATCH adds no attack value;
    # MemberOf is a property of the compromised principal, not an actionable next step.
    if target in {"all", "lowpriv"}:
        _except_hv_terminal = target == "all"
        _terminal_mo_trimmed = 0
        _terminal_mo_discarded = 0
        _terminal_mo_kept: list[dict[str, Any]] = []
        _terminal_mo_discarded_debug = attack_paths_core.SampledDebugLogger(
            prefix="[local-pipeline]",
            summary_label="terminal-memberof discarded",
        )
        _terminal_mo_trimmed_debug = attack_paths_core.SampledDebugLogger(
            prefix="[local-pipeline]",
            summary_label="terminal-memberof trimmed",
        )
        for rec in records:
            rels = rec.get("relations") or rec.get("rels") or []
            last_rel = str(rels[-1] if rels else "").strip().lower()
            if last_rel != "memberof":
                _terminal_mo_kept.append(rec)
                continue
            # Path ends in MemberOf. If HV terminal and except_hv=True, keep as-is.
            if _except_hv_terminal:
                tgt_label = str(rec.get("target") or "")
                tgt_node = _label_to_node.get(tgt_label) or {}
                if attack_graph_core._node_is_effectively_high_value(tgt_node):  # noqa: SLF001
                    _terminal_mo_kept.append(rec)
                    continue
            # Trim trailing MemberOf→non-HV edges instead of discarding the path.
            # BH CE naturally produces paths ending at the pre-MemberOf node (e.g. a
            # Computer) because its Cypher WHERE clause filters paths whose last edge
            # is MemberOf to a non-HV group.  Local DFS generates the extended path;
            # we mirror BH CE by stripping those trailing edges.
            trimmed = _trim_trailing_memberof_edges(
                rec,
                label_to_node=_label_to_node,
                except_hv=_except_hv_terminal,
            )
            if trimmed is None:
                _terminal_mo_discarded += 1
                _terminal_mo_discarded_debug.log(
                    f"[local-pipeline]   terminal-memberof discarded (degenerate after trim): "
                    f"{' → '.join(rec.get('nodes') or [])}"
                )
            else:
                _terminal_mo_trimmed += 1
                _terminal_mo_kept.append(trimmed)
                _terminal_mo_trimmed_debug.log(
                    f"[local-pipeline]   terminal-memberof trimmed: "
                    f"{' → '.join(rec.get('nodes') or [])} "
                    f"→→ {' → '.join(trimmed.get('nodes') or [])}"
                )
        _terminal_mo_discarded_debug.flush()
        _terminal_mo_trimmed_debug.flush()
        if _terminal_mo_trimmed or _terminal_mo_discarded:
            print_info_debug(
                f"[local-pipeline] terminal-memberof [{target!r}, except_hv={_except_hv_terminal}]: "
                f"trimmed {_terminal_mo_trimmed}, discarded {_terminal_mo_discarded} "
                f"→ {len(_terminal_mo_kept)} remain"
            )
        records = _terminal_mo_kept
    _maybe_print_attack_paths_summary_debug(
        domain,
        records,
        stage_label=f"2/6 · after terminal-memberof filter [{target!r}]",
    )
    _stage_done("terminal-memberof", records)

    # Stage 2b: Owned-terminal filter.
    # Placed here — after the terminal-MemberOf trim (which can change the final
    # node of a path) but BEFORE minimize (expensive O(n²) operation).  Removing
    # useless paths early reduces the work for all subsequent stages.
    #
    # Discards paths whose terminal node is already an owned/compromised principal.
    # A path ending at an owned node has zero exploitation value — the operator
    # already controls that node.  Paths that pass *through* an owned intermediate
    # are handled by the containment filter (stage 6): the shorter path from that
    # owned node is kept and the longer super-path dropped.
    #
    # Active for any scope EXCEPT "domain" (which is meant for full-graph audit
    # views and intentionally keeps the global topology).  When the caller does
    # not provide owned_labels (e.g. domain scope) the filter is a no-op.
    if owned_labels and scope != "domain" and not allow_owned_terminal_target:
        _owned_removed = 0
        _owned_kept: list[dict[str, Any]] = []
        _owned_removed_debug = attack_paths_core.SampledDebugLogger(
            prefix="[local-pipeline]",
            summary_label="owned-terminal removed",
        )
        for rec in records:
            term = _normalize_account(str(rec.get("target") or ""))
            if term in owned_labels:
                _owned_removed += 1
                _owned_removed_debug.log(
                    f"[local-pipeline]   owned-terminal removed: "
                    f"{' → '.join(rec.get('nodes') or [])}"
                )
            else:
                _owned_kept.append(rec)
        _owned_removed_debug.flush()
        if _owned_removed:
            print_info_debug(
                f"[local-pipeline] owned-terminal filter: removed {_owned_removed} path(s) "
                f"ending at owned principal(s) → {len(_owned_kept)} remain"
            )
        records = _owned_kept

    # Stage 3: minimize_display_paths.
    n_before_min = len(records)
    records = attack_paths_core.minimize_display_paths(
        records,
        domain=domain,
        snapshot=snapshot,
        scope=scope,
        principal_count=principal_count,
    )
    # A route the minimizer cut short is judged by its own terminal.
    attack_paths_core.restamp_rewritten_terminals(records, _label_to_node)
    n_minimized = sum(1 for r in records if r.get("meta", {}).get("minimized"))
    if n_minimized or n_before_min != len(records):
        print_info_debug(
            f"[local-pipeline] minimize: {n_before_min} → {len(records)}, "
            f"{n_minimized} record(s) modified"
        )
    _maybe_print_attack_paths_summary_debug(
        domain,
        records,
        stage_label=f"3/6 · after minimize (scope={scope}, {n_minimized} record(s) modified)",
    )
    _stage_done("minimize", records)

    # Stage 4: Safety-net dedup.
    seen: set[tuple[Any, ...]] = set()
    deduped: list[dict[str, Any]] = []
    n_dedup_removed = 0
    _dedup_removed_debug = attack_paths_core.SampledDebugLogger(
        prefix="[local-pipeline]",
        summary_label="dedup removed",
    )
    for rec in records:
        key = attack_graph_core.display_record_signature(rec)
        if key not in seen:
            seen.add(key)
            deduped.append(rec)
        else:
            n_dedup_removed += 1
            _dedup_removed_debug.log(
                f"[local-pipeline]   dedup removed: {' → '.join(rec.get('nodes') or [])}"
            )
    _dedup_removed_debug.flush()
    if n_dedup_removed:
        print_info_debug(
            f"[local-pipeline] dedup: removed {n_dedup_removed} duplicate(s) → {len(deduped)} remain"
        )
    records = deduped
    _maybe_print_attack_paths_summary_debug(
        domain,
        records,
        stage_label=f"4/6 · after dedup [{scope}] ({n_dedup_removed} removed)",
    )
    _stage_done("dedup", records)

    # Stage 5: affected-user metadata (shell-aware, no BH CE graph required).
    records = _apply_affected_user_metadata(
        shell,
        domain,
        records,
        drop_accountless_group_origins=scope == "domain",
    )
    _maybe_print_attack_paths_summary_debug(
        domain, records, stage_label=f"5/6 · after annotate_affected_users [{scope}]"
    )
    _stage_done("annotate-affected-users", records)

    # Stage 6: Containment filter.
    #
    # domain scope: the ``keep_longest`` flag is honored ONLY on the
    #   display_friendly branch (:16382, ``filter_domain_listing_paths``). The
    #   older "domain is always keep_longest" wording was wrong, but so is
    #   "the REPL vs client difference is keep_longest": the REAL driver is
    #   ``display_friendly``, and for the REPL the keep_longest flag is INERT.
    #   Read the dispatch below (:16315) to see why:
    #     • REPL listing (``run_show_attack_paths``): leaves display_friendly
    #       =None -> derived False (target_mode "object"), and defaults
    #       keep_longest=False. df=False routes it to BRANCH 1
    #       (``if not display_friendly``), which is scope-AGNOSTIC, runs
    #       ``filter_contained_paths_for_domain_listing(keep_shortest=True,
    #       preserve_prefix_paths=True)``, and NEVER reads keep_longest. So the
    #       REPL's keep_longest=False changes nothing — it is dead config on
    #       this path.
    #     • deliverable/report (``compute_report_attack_paths``), the persisted
    #       snapshot re-materializer, and the attack-path execution offer pass
    #       display_friendly=True + keep_longest=True. df=True + scope=="domain"
    #       routes them to the ELSE branch (:16382) ->
    #       ``filter_domain_listing_paths(keep_longest=True)``, the tier-aware
    #       domain filter WITH the affected-widening carve-out.
    #   These are two DIFFERENT filters, not one filter under two flags, so the
    #   REPL and client finding sets DIFFER MATERIALLY on a real domain — not
    #   merely in the length representative of a tied nested family. This
    #   REPL<->client divergence is KNOWN, unintended drift (Defect A/C in
    #   docs/superpowers/specs/2026-09-24-attack-path-collapse-single-ladder.md),
    #   pending consolidation of both branches onto one symmetric ladder. Do NOT
    #   assume the two surfaces agree until that lands.
    # owned/principals multi-principal: HV-aware keep_shortest regardless of
    #   target mode.  Rationale: owned principals are already compromised; the
    #   most direct route is the operational answer.
    # non-domain     : unified HV-aware keep_shortest + Pass-2 prefix removal.
    #   • Pass 1 (keep_shortest + HV priority): keep shorter path to same terminal;
    #     HV-terminal paths beat non-HV regardless of length (Case 2 + HV priority).
    #   • Pass 2: drop strict prefixes — if a shorter path is a prefix of a longer
    #     kept path (same source, different terminal) it is removed.  HV-terminal
    #     paths are never dropped even if they happen to be a prefix of a longer
    #     non-HV path (Case 1).
    #   Applies uniformly to all non-domain scopes (user, owned, principals) and
    #   all target modes (--all, --highvalue, --lowpriv).
    # In domain-mode, the maximal kill chain (terminating at the Domain object)
    # subsumes shorter prefix paths that stop at intermediate tier-0 groups
    # (e.g. ESC1→DA, Kerberoast→Admin). Use keep_longest so those prefixes are
    # collapsed. Outside domain-mode (or for legacy tier0 / impact modes) keep
    # the original keep_shortest+preserve_prefix behaviour that surfaces the
    # most direct route to each distinct HV/tier-0 target.
    # Contained-path filter strategy:
    #
    #   not display_friendly (programmatic / object-targeted) — SCOPE-AGNOSTIC,
    #   fires for EVERY scope incl. domain (this is the REPL domain-listing path)
    #     → keep_shortest + preserve_prefix_paths: most direct route from any
    #       source to the specific target object.  Super-paths that pass through
    #       an already-owned intermediate before reaching the target are dropped
    #       in favour of the shorter sub-path that starts directly from that
    #       owned intermediate.  preserve_prefix_paths ensures a shorter path
    #       ending AT the target is not removed if a longer path passes through
    #       it en route to a different node.  keep_longest is NOT read here — the
    #       REPL's keep_longest default is inert on this branch (see the Stage-6
    #       header above).
    #
    #   display_friendly, scope == "domain" (deliverable/report/snapshot/exec)
    #     → filter_domain_listing_paths honoring the threaded keep_longest flag
    #       (True in every current caller = holistic kill-chain, sub-paths are
    #       noise; False would be shortest-HV-aware). This is a DIFFERENT filter
    #       from the not-display_friendly branch above (tier-aware, with the
    #       affected-widening carve-out), which is why the REPL and the client
    #       domain listings diverge materially — see the Stage-6 header.
    #
    #   display_friendly, scope != "domain", tier0/impact target mode
    #     → keep_shortest HV-aware: most direct route to each distinct HV
    #       target; HV-terminal paths beat non-HV paths of equal/greater length.
    #
    #   display_friendly, scope != "domain", domain target mode
    #     → keep_longest: collapse Compromise Enabler / Foothold sub-paths
    #       into the longest Domain Breaker kill chain for compact display.
    # Stamp record["target_tier"] at the central choke-point — right before the
    # display filters consume it. _label_to_node is already built above; the
    # stamp lets the tier-aware filters keep higher-tier (Domain object) paths
    # from being trimmed against lower-tier ones.
    stamp_records_target_tier(records, label_to_node=_label_to_node)
    # Stamp the 4-tier domain-compromise rank (F5) on the SAME choke-point so the
    # prefix/contained filters can collapse redundant domain-tier subpaths (e.g. a
    # path truncated at the Domain Controllers group inside the full DCSync→Domain
    # chain) using the total order T4(object) > T3(breaker group) > T2(enabler) >
    # T1(host). _label_to_node is required here to recognize the Domain object as T4.
    stamp_records_domain_compromise_tier(records, label_to_node=_label_to_node)
    # Tier-descent noise prune (flag-gated, default OFF → byte-identical passthrough).
    # Runs right after the tier stamps (is_tier_zero / target_priority_class /
    # per-node ESAE tier are all resolvable here) and BEFORE the contained/prefix
    # filters, so those O(N^2) stages see the smaller set. Deletes only descending +
    # unprotected + non-pivot paths, with Protection A (peak-preservation) + the
    # per-source guard making it coverage-safe. On `target=highvalue` every terminal
    # is record-protected → nothing is pruned (byte-identical, the red line).
    _n_before_descent_prune = len(records)
    records = apply_tier_descent_prune(records, _label_to_node)
    if len(records) != _n_before_descent_prune:
        _maybe_print_attack_paths_summary_debug(
            domain,
            records,
            stage_label=(
                "6/6 · after tier-descent prune "
                f"({_n_before_descent_prune - len(records)} removed)"
            ),
        )
    # Domain scope ONLY (every non-domain scope delegated to the shared collapse
    # SSOT and returned above). Defect A fix (Task 4,
    # docs/superpowers/specs/2026-09-24-attack-path-collapse-single-ladder.md): the
    # domain listing ALWAYS runs the tier-aware shared filter
    # ``filter_domain_listing_paths`` — ``display_friendly`` no longer selects a
    # DIFFERENT filter (the former ``if not display_friendly`` programmatic branch),
    # it only gates whether the holistic keep_longest LENGTH is honored. This is the
    # deliberate step-5 split: the deliverable passes display_friendly=True +
    # keep_longest=True for the full validated kill-chain, while the REPL leaves
    # display_friendly False for the most-direct route. The REPL result is
    # byte-identical to the former programmatic keep_shortest branch on the snapshot
    # workspaces (Essos/Forest/Blackfield, domain/all + domain/highvalue, measured);
    # it only corrects the tie-break on fan-out domains to the tier-aware /
    # affected-widening rule the domain listing is supposed to use.
    _domain_keep_longest = bool(keep_longest) if display_friendly else False
    _mode_label = "keep_longest" if _domain_keep_longest else "shortest-hv-aware"
    result, n_contained = attack_graph_core.filter_domain_listing_paths(
        records,
        label_to_node=_label_to_node,
        keep_longest=_domain_keep_longest,
        # HV-scope filter: only a ``--target highvalue`` listing drops a non-HV
        # dead-end terminal (``--target all`` is meant to include non-HV terminals).
        restrict_to_hv_scope=(target == "highvalue"),
    )
    if n_contained:
        print_info_debug(
            f"[local-pipeline] contained filter [{_mode_label}, domain]: "
            f"removed {n_contained} path(s) → {len(result)} remain"
        )
    records = result
    _maybe_print_attack_paths_summary_debug(
        domain,
        records,
        stage_label=(
            f"6/6 · after contained filter [{_mode_label}, domain] ({n_contained} removed)"
        ),
    )
    _stage_done("contained-filter", records)

    # Stage 6c: deduplicate paths with identical attack core but different
    # trailing contextual edges (MemberOf, Contains…).  Must run BEFORE 6b so
    # the surviving core representative can be matched as a prefix of a longer
    # kill-chain by 6b.  Applied to all scopes — Stage 6 (per-scope contained
    # filter) handles most sub-path cases, but 6c/6b catch the trailing-structural
    # and class-aware patterns it misses.
    # Env-var ADSCAN_ATTACK_PATHS_DISABLE_DEDUP=1 disables Stages 6c+6b for
    # debugging — produces the raw pre-dedup baseline so you can diff against the
    # filtered result.
    _dedup_disabled = str(
        os.environ.get("ADSCAN_ATTACK_PATHS_DISABLE_DEDUP", "")
    ).strip() in {"1", "true", "yes"}
    if _dedup_disabled:
        print_info_debug(
            "[local-pipeline] dedup filters 6c+6b DISABLED via "
            "ADSCAN_ATTACK_PATHS_DISABLE_DEDUP — returning raw pre-dedup baseline"
        )
    _pre_6c = len(records)
    records, _n_ctx_dedup = (
        (records, 0)
        if _dedup_disabled
        else attack_graph_core.deduplicate_trailing_contextual_suffix_paths(records)
    )
    if _n_ctx_dedup:
        print_info_debug(
            f"[local-pipeline] trailing-contextual dedup: "
            f"removed {_n_ctx_dedup} path(s) sharing same attack core "
            f"→ {len(records)} remain (was {_pre_6c})"
        )
    _stage_done("contextual-dedup-6c", records)

    # Stage 6b: cross-target prefix-dominated-by-super-path elimination.
    # If path A is a strict contiguous prefix of path B and rank(B) >= rank(A),
    # drop A — the operator already sees A's nodes inside B.
    _pre_6b = len(records)
    records, _n_prefix_dominated = (
        (records, 0)
        if _dedup_disabled
        else attack_graph_core.filter_prefix_paths_dominated_by_super_path(records)
    )
    if _n_prefix_dominated:
        print_info_debug(
            f"[local-pipeline] prefix-dominated filter: "
            f"removed {_n_prefix_dominated} path(s) covered by higher-class super-paths "
            f"→ {len(records)} remain (was {_pre_6b})"
        )
    _stage_done("prefix-dominated-6b", records)

    # The well-known-group copy of an unauthenticated entry's route, judged on
    # the KEPT listing (the shared rule, applied last because the stages above
    # rewrite records after its early pass in the core pipeline).
    if str(scope or "").strip().lower() == "domain":
        records = attack_paths_core.suppress_wellknown_start_duplicates_of_unauthenticated_entry(
            records,
            runtime_graph if isinstance(runtime_graph, dict) else _base_graph,
            ignore_trailing_context=True,
        )

    # Stage 7 (target-priority tagging + path-based classification) and the
    # decorate seam are shell-only metadata. Both scopes end here.
    return _apply_stage7_and_decorate(
        records,
        shell=shell,
        domain=domain,
        label_to_node=_label_to_node,
        recursive_groups_by_principal=_recursive_groups_by_principal,
        runtime_graph=runtime_graph,
        base_graph=_base_graph,
        target_mode=target_mode,
    )


def compute_display_paths_for_user(
    shell: object,
    domain: str,
    *,
    username: str,
    max_depth: int,
    max_paths: int | None = None,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute the user-scope listing; ``max_paths`` keeps its top N routes.

    ``max_paths`` is applied to the FINAL listing (:func:`_apply_listing_cap`);
    ``enumeration_cap`` is the separate, declared resource bound on discovery.
    See :func:`_compute_display_paths_for_user_impl` for the computation.
    """
    if _graph_unavailable_gate(shell, domain, scope="user"):
        return []
    records = _compute_display_paths_for_user_impl(
        shell,
        domain,
        username=username,
        max_depth=max_depth,
        enumeration_cap=enumeration_cap,
        target=target,
        target_mode=target_mode,
        no_cache=no_cache,
        allow_owned_terminal_target=allow_owned_terminal_target,
        display_friendly=display_friendly,
        force_perterminal=force_perterminal,
    )
    return _apply_listing_cap(records, max_paths)


def _compute_display_paths_for_user_impl(
    shell: object,
    domain: str,
    *,
    username: str,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal dynamic paths from a specific user node.

    This function expands the starting point beyond the user node itself by
    optionally including recursive group memberships (when a BloodHound service
    is available at runtime).

    Implementation note:
        We expand memberships *before* computing attack paths by injecting
        ephemeral `MemberOf` edges in-memory (not persisted). This has two
        important properties:
          1) It surfaces group-originating attack paths as:
                <user> -MemberOf-> <group> -> ...
          2) It avoids confusing "self-loop" paths like:
                jon.snow -> Domain Users -> jon.snow -> ...
             because our DFS only returns simple paths (no repeated nodes).
    """
    _reset_attack_path_coverage_status_line(shell)
    started_at = time.monotonic()
    # no_cache is a HARD reset, not a skip-read: wipe every stale cache for the
    # domain so a later no_cache=False reader (the report/KPI stamp seam) also
    # recomputes fresh. Gated on not-force_perterminal so the internal bounded
    # memory-abort recovery (which re-enters with no_cache=True) does not wipe a
    # sibling scope's caches mid-recovery.
    if no_cache and not force_perterminal:
        _purge_attack_path_caches_for_domain(shell, domain)
    effective_depth = _effective_max_depth(max_depth, scope="user", target=target)
    print_info_debug(
        f"[local-pipeline] effective_depth={effective_depth} (requested={max_depth} scope='user' target={target!r})"
    )
    user_norm = str(username or "").strip().lower()
    cache_key = _attack_paths_cache_base_key(
        shell,
        domain,
        scope="user",
        params=(
            user_norm,
            int(effective_depth),
            enumeration_cap,
            target,
            str(target_mode or "object").strip().lower(),
            bool(attack_path_expand_terminal_memberships()),
            bool(force_perterminal),
        ),
    )
    cached = _attack_paths_cache_get(
        cache_key, domain=domain, scope="user", no_cache=no_cache, shell=shell
    )
    if cached is not None:
        cached = _filter_zero_length_display_paths(cached, domain=domain, scope="user")
        cached = _apply_affected_user_metadata(shell, domain, cached)
        _log_attack_path_compute_timing(
            domain=domain,
            scope="user",
            elapsed_seconds=max(0.0, time.monotonic() - started_at),
            path_count=len(cached),
            max_depth=effective_depth,
            target=target,
            target_mode=target_mode,
        )
        return cached

    base_graph = _load_attack_graph_for_paths(shell, domain)
    if not force_perterminal:
        # Proactive explosion routing for the DIRECT callers of this compute (see
        # ``compute_display_paths_for_domain``). The user's own node is the start
        # set; the predictor fires only when that principal reaches a control
        # mega-hub mesh.
        _user_start_node_id = _find_node_id_by_label(base_graph, username)
        _user_start_ids = {_user_start_node_id} if _user_start_node_id else set()
        if _service_scope_predicts_explosion(shell, base_graph, _user_start_ids):
            _routed_records = compute_display_paths_for_user(
                shell,
                domain,
                username=username,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                no_cache=no_cache,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                force_perterminal=True,
            )
            _cache_routed_result_under_outer_key(
                cache_key,
                _routed_records,
                domain=domain,
                scope="user",
                started_at=started_at,
                shell=shell,
                no_cache=no_cache,
            )
            return _routed_records
    snapshot = _load_membership_snapshot(shell, domain)
    materialized_artifacts = _load_or_build_materialized_attack_path_artifacts(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
    )
    prepared_graph = _load_or_build_prepared_runtime_graph(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
        expand_terminal_memberships=attack_path_expand_terminal_memberships(),
        materialized_artifacts=materialized_artifacts,
    )
    runtime_graph: dict[str, Any] = dict(prepared_graph)
    runtime_graph["nodes"] = dict(
        prepared_graph.get("nodes")
        if isinstance(prepared_graph.get("nodes"), dict)
        else {}
    )
    runtime_graph["edges"] = list(
        prepared_graph.get("edges")
        if isinstance(prepared_graph.get("edges"), list)
        else []
    )

    start_node_id = _find_node_id_by_label(runtime_graph, username)
    if not start_node_id:
        start_node_id = ensure_user_node_for_domain(
            shell, domain, runtime_graph, username=str(username or "").strip()
        )
    _stitch_principal_memberships_for_runtime_paths(
        shell,
        domain=domain,
        runtime_graph=runtime_graph,
        principal_node_ids={start_node_id} if start_node_id else set(),
        snapshot=snapshot,
        scope="user",
        materialized_artifacts=materialized_artifacts,
    )
    if (
        not snapshot
        and start_node_id
        and not _graph_has_persisted_memberships(runtime_graph)
    ):
        candidate_to_ids: set[str] = {start_node_id}
        if attack_path_expand_terminal_memberships():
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

        _inject_runtime_recursive_memberof_edges(
            shell,
            domain=domain,
            runtime_graph=runtime_graph,
            principal_node_ids=candidate_to_ids,
            skip_tier0_principals=True,
        )
    # The full attempt is a function CALL: what it builds dies with its frame
    # before a stop is recovered (``_attempt_or_abort``).
    def _full_attempt() -> tuple[Any, ...]:
        _dfs_t0 = time.monotonic()
        with attack_paths_core.track_enumeration_truncation() as _enumeration:
            records = _sort_display_paths(
                attack_paths_core.compute_display_paths_for_start_node(
                    runtime_graph,
                    domain=domain,
                    snapshot=snapshot,
                    start_node_id=start_node_id,
                    max_depth=effective_depth,
                    enumeration_cap=enumeration_cap,
                    target=target,
                    target_mode=target_mode,
                    expand_terminal_memberships=attack_path_expand_terminal_memberships(),
                    filter_shortest_paths=False,
                    materialized_artifacts=(
                        {
                            "node_id_by_label": materialized_artifacts.node_id_by_label,
                            "recursive_groups_by_principal": materialized_artifacts.recursive_groups_by_principal,
                        }
                        if materialized_artifacts is not None
                        else None
                    ),
                    force_perterminal=force_perterminal,
                )
            )
        _dfs_elapsed = time.monotonic() - _dfs_t0
        print_info_debug(
            f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s ({len(records)} raw paths, scope=user)"
        )
        _note_enumeration_cap_reached(
            _enumeration.truncated, enumeration_cap, domain=domain, scope="user"
        )
        records = _filter_zero_length_display_paths(records, domain=domain, scope="user")
        # Populate owned_labels so the owned-terminal filter can drop paths whose
        # final node is already a compromised principal (e.g. an attack path from
        # audit2020 → ... → SUPPORT when SUPPORT is already owned — that path has
        # zero operational value, we already control SUPPORT).
        try:
            _user_scope_owned = frozenset(
                _normalize_account(label)
                for label in get_attack_path_owned_principal_labels(shell, domain)
            )
        except Exception:  # noqa: BLE001
            _user_scope_owned = frozenset()
        records = _apply_local_postprocessing_pipeline(
            records,
            shell=shell,
            domain=domain,
            scope="user",
            target=target,
            snapshot=snapshot,
            principal_count=1,
            owned_labels=_user_scope_owned or None,
            allow_owned_terminal_target=allow_owned_terminal_target,
            target_mode=target_mode,
            display_friendly=display_friendly,
            runtime_graph=runtime_graph,
        )
        return records, _dfs_elapsed

    _attempt_result, _abort = _attempt_or_abort(_full_attempt)
    if _abort is not None:
        # The memory gate stopped discovery cleanly (mid-DFS or in the O(N²)
        # post-DFS projection). Mirror the domain-scope self-recovery so the
        # bounded result is CACHED under this function's outer (force_perterminal
        # =False) key — otherwise every caller re-runs the aborting full DFS.
        # ``force_perterminal`` already set means THIS run was the bounded fallback;
        # re-raise so the shared helper's nested-abort branch degrades to empty.
        if force_perterminal:
            raise _abort

        def _recompute_bounded_user() -> list[dict[str, Any]]:
            return compute_display_paths_for_user(
                shell,
                domain,
                username=str(username or "").strip(),
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                # Freshness: never serve/store a cached DFS result for the bounded
                # re-run; the recovered RESULT is cached under the outer key below.
                no_cache=True,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                force_perterminal=True,
            )

        return _recover_from_memory_abort(
            shell,
            domain,
            _abort,
            recompute_bounded=_recompute_bounded_user,
            cache_key=cache_key,
            scope="user",
            no_cache=no_cache,
        )
    records, _dfs_elapsed = _attempt_result
    _total_elapsed = max(0.0, time.monotonic() - started_at)
    print_info_debug(
        f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s | post={max(0.0, _total_elapsed - _dfs_elapsed):.3f}s"
        f" | total={_total_elapsed:.3f}s ({len(records)} paths, scope=user)"
    )
    _log_attack_path_compute_timing(
        domain=domain,
        scope="user",
        elapsed_seconds=_total_elapsed,
        path_count=len(records),
        max_depth=effective_depth,
        target=target,
        target_mode=target_mode,
    )
    _attack_paths_cache_put(
        cache_key,
        records,
        domain=domain,
        scope="user",
        compute_seconds=_total_elapsed,
        shell=shell,
        no_cache=no_cache,
    )
    return records


def _graph_unavailable_gate(shell: object, domain: str, *, scope: str | None) -> bool:
    """Whether ``domain``'s graph is not available, declaring discovery not run.

    The availability predicate (``graph_availability.domain_graph_unavailable_stage``)
    asked with the graph this compute would read: loading it is what a build or
    a file read does anyway (the cache key already loads it under the
    structural epoch), and it is what reveals a stop that happens on THIS load.
    When the graph is not available, discovery is declared NOT EVALUATED for
    the canonical scope (the coverage writer's scope rules apply) and the caller
    returns an empty listing without computing or caching anything.
    """
    from adscan_internal.services.graph_availability import (  # noqa: PLC0415
        declare_attack_paths_not_evaluated,
        domain_graph_unavailable_stage,
    )

    graph: Any = None
    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001 - the compute's own load reports it
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    stage = domain_graph_unavailable_stage(shell, domain, graph=graph)
    if not stage:
        return False
    declare_attack_paths_not_evaluated(shell, domain, stage, scope=scope)
    return True


def compute_display_paths_for_domain(
    shell: object,
    domain: str,
    *,
    max_depth: int,
    max_paths: int | None = None,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    keep_longest: bool = True,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal attack paths for a domain with optional high-value promotion.

    Thin wrapper that decides coverage OWNERSHIP before delegating to
    :func:`_compute_display_paths_for_domain_impl`: the per-domain coverage block
    describes the canonical domain listing only, so a capped, retargeted or
    shallower domain computation runs with coverage writes suppressed (see
    :func:`_is_canonical_domain_listing`). The route computation itself is
    unchanged.

    ``max_paths`` keeps the top N routes of the FINAL listing
    (:func:`_apply_listing_cap`), so the full listing is computed (and cached
    under the same key as the uncapped call) and only the result is cut.
    ``enumeration_cap`` is the separate, declared resource bound on discovery.
    """
    canonical = _is_canonical_domain_listing(
        max_depth=max_depth,
        max_paths=max_paths,
        enumeration_cap=enumeration_cap,
        target=target,
        target_mode=target_mode,
        keep_longest=keep_longest,
        allow_owned_terminal_target=allow_owned_terminal_target,
    )
    with _suppress_domain_coverage_write(not canonical):
        if _graph_unavailable_gate(shell, domain, scope="domain"):
            return []
        records = _compute_display_paths_for_domain_impl(
            shell,
            domain,
            max_depth=max_depth,
            enumeration_cap=enumeration_cap,
            target=target,
            target_mode=target_mode,
            no_cache=no_cache,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            keep_longest=keep_longest,
            force_perterminal=force_perterminal,
        )
    return _apply_listing_cap(records, max_paths)


#: Depth of the canonical domain listing. Owned by the report SSOT
#: (``report_attack_paths.REPORT_ATTACK_PATH_MAX_DEPTH``) and mirrored here so a
#: caller that imports only this module computes the same listing; locked by
#: ``tests/unit/services/test_canonical_domain_listing.py``.
CANONICAL_DOMAIN_LISTING_MAX_DEPTH = 10


def compute_canonical_domain_listing(
    shell: object,
    domain: str,
    *,
    no_cache: bool = False,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """The canonical domain listing: the routes the report, the web and the snapshot show.

    ONE set of parameters (``target="highvalue"``, ``target_mode="object"``,
    ``display_friendly=True``, ``keep_longest=True``, the canonical depth, no
    origin fold) for every consumer that must agree with the client deliverable:
    the report (``report_attack_paths.compute_report_attack_paths``), the scan-end
    snapshot (``rematerialize_attack_path_snapshot``) and the post-compromise
    phase that EXECUTES those routes. The post-compromise phase used the generic
    summaries entry point instead, whose object-mode default is not display
    friendly and which folds routes of different origins into one row, so it
    executed a different, smaller set than the report listed (7 routes against
    10 on the GOAD north Audit run).
    """
    return compute_display_paths_for_domain(
        shell,
        domain,
        max_depth=CANONICAL_DOMAIN_LISTING_MAX_DEPTH,
        target="highvalue",
        target_mode="object",
        display_friendly=True,
        keep_longest=True,
        no_cache=no_cache,
        force_perterminal=force_perterminal,
    )


def refresh_listing_step_statuses(
    shell: object, domain: str, records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Patch a computed listing's step and route statuses from the current graph.

    The cheap alternative to recomputing the listing after an execution: the
    route set stays as it was, each step takes its edge's current status through
    the display transform, and each route's status is re-derived from its steps.
    New routes an execution created (a new edge) appear only on a recompute.
    In place; returns ``records``. Best-effort, never raises.
    """
    return _rederive_cached_record_statuses(records, shell=shell, domain=domain)


def _compute_display_paths_for_domain_impl(
    shell: object,
    domain: str,
    *,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    keep_longest: bool = True,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal attack paths for a domain with optional high-value promotion.

    This is the backend used by `attack_paths <domain>` when no explicit start
    user (or "owned") is provided.

    When `target="highvalue"`, we still compute all maximal paths,
    then *promote* paths whose terminal node is not high value but is a member
    (recursively) of an effectively high-value group. The promotion appends a
    context-only `MemberOf` step so the operator can understand why the path is
    surfaced.
    """
    _reset_attack_path_coverage_status_line(shell)
    started_at = time.monotonic()
    # no_cache is a HARD reset, not a skip-read: wipe every stale cache for the
    # domain so a later no_cache=False reader (the report/KPI stamp seam) also
    # recomputes fresh. Gated on not-force_perterminal so the internal bounded
    # memory-abort recovery (which re-enters with no_cache=True) does not wipe a
    # sibling scope's caches mid-recovery.
    if no_cache and not force_perterminal:
        _purge_attack_path_caches_for_domain(shell, domain)
    effective_depth = _effective_max_depth(max_depth, scope="domain", target=target)
    print_info_debug(
        f"[local-pipeline] effective_depth={effective_depth} (requested={max_depth} scope='domain' target={target!r})"
    )
    cache_key = _attack_paths_cache_base_key(
        shell,
        domain,
        scope="domain",
        params=(
            int(effective_depth),
            enumeration_cap,
            target,
            str(target_mode or "object").strip().lower(),
            bool(attack_path_expand_terminal_memberships()),
            # keep_longest changes the domain-listing output (shortest HV-aware vs
            # holistic longest), so it MUST be part of the cache key — otherwise
            # alternating modes in one process returns stale results.
            bool(keep_longest),
            # The traversal engine changes the result set (DFS all-simple-paths vs
            # the bounded per-terminal fallback), so a fallback run must never
            # serve a cached DFS result or vice versa.
            bool(force_perterminal),
        ),
    )
    cached = _attack_paths_cache_get(
        cache_key, domain=domain, scope="domain", no_cache=no_cache, shell=shell
    )
    if cached is not None:
        # No coverage record on a cache hit, by design: the compute cache is
        # in-process, so whichever computation populated this entry already
        # declared its own coverage in THIS process (and a fallback result is
        # cached under the outer DFS key, so a hit cannot tell the two apart).
        # Re-declaring here could only overwrite a correct record with a guess.
        cached = _filter_zero_length_display_paths(
            cached, domain=domain, scope="domain"
        )
        cached = _apply_affected_user_metadata(
            shell, domain, cached, drop_accountless_group_origins=True
        )
        _log_attack_path_compute_timing(
            domain=domain,
            scope="domain",
            elapsed_seconds=max(0.0, time.monotonic() - started_at),
            path_count=len(cached),
            max_depth=effective_depth,
            target=target,
            target_mode=target_mode,
        )
        return cached

    base_graph = _load_attack_graph_for_paths(shell, domain)
    if not force_perterminal:
        # Proactive explosion routing (mirrors the inner beacon) for the DIRECT
        # callers of this service compute — the deliver/report path and the
        # attack-path execution reconciler bypass ``_compute_attack_path_summaries_inner``,
        # so without this they get NO proactive check and pay a full DFS abort
        # before the reactive memory-gate recovery. The reachability basis is the
        # real domain-scope source set (shared SSOT), so an orphan control mega-hub
        # no enabled user reaches never forces the bounded engine.
        _domain_start_ids = (
            attack_graph_core.derive_domain_scope_source_ids_for_graph(base_graph)
        )
        if _service_scope_predicts_explosion(
            shell, base_graph, _domain_start_ids, scope="domain"
        ):
            _predicted_records = compute_display_paths_for_domain(
                shell,
                domain,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                no_cache=no_cache,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                keep_longest=keep_longest,
                force_perterminal=True,
            )
            # The route set is a coverage-floored SAMPLE, so declare it IN BAND
            # with the paths it describes. Before this the proactive branch
            # recorded nothing at the service layer, so the deliverable derived
            # from it rendered a sampled set as complete.
            _handle_attack_path_sampled_coverage(
                shell,
                domain,
                scope="domain",
                reason=_REASON_PREDICTED_EXPLOSION,
            )
            _cache_routed_result_under_outer_key(
                cache_key,
                _predicted_records,
                domain=domain,
                scope="domain",
                started_at=started_at,
                shell=shell,
                no_cache=no_cache,
            )
            return _predicted_records
    snapshot = _load_membership_snapshot(shell, domain)
    materialized_artifacts = _load_or_build_materialized_attack_path_artifacts(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
    )
    prepared_graph = _load_or_build_prepared_runtime_graph(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
        expand_terminal_memberships=attack_path_expand_terminal_memberships(),
        materialized_artifacts=materialized_artifacts,
    )
    runtime_graph: dict[str, Any] = dict(prepared_graph)
    runtime_graph["nodes"] = dict(
        prepared_graph.get("nodes")
        if isinstance(prepared_graph.get("nodes"), dict)
        else {}
    )
    runtime_graph["edges"] = list(
        prepared_graph.get("edges")
        if isinstance(prepared_graph.get("edges"), list)
        else []
    )
    # Fold a PROVEN execution onto the traversable twin of the same logical hop
    # BEFORE the DFS reads adjacency, so a route whose root step ADscan actually
    # executed (recorded as a separate label-keyed entry edge the DFS never
    # sources from) renders ``partial`` on the cold recompute — not ``theoretical``
    # — matching the warm-served status. Applied to whatever graph this call built
    # or loaded (like the foreign-DC enrichment above) so a stale prepared-graph
    # cache can never bypass it; copy-on-write, so the shared prepared graph is
    # untouched; a no-execution workspace has no proven edge and is unchanged.
    reconcile_proven_execution_edge_status(runtime_graph)
    start_node_ids = _resolve_domain_enabled_low_priv_user_start_ids(
        shell, domain, runtime_graph
    )
    if (
        attack_path_expand_terminal_memberships()
        and not snapshot
        and not _graph_has_persisted_memberships(runtime_graph)
    ):
        candidate_to_ids: set[str] = set()
        for edge in runtime_graph["edges"]:
            if not isinstance(edge, dict):
                continue
            to_id = str(edge.get("to") or "")
            if to_id:
                candidate_to_ids.add(to_id)
        if candidate_to_ids:
            _inject_runtime_recursive_memberof_edges(
                shell,
                domain=domain,
                runtime_graph=runtime_graph,
                principal_node_ids=candidate_to_ids,
                skip_tier0_principals=True,
            )
    # The full attempt is a function CALL: what it builds dies with its frame
    # before a stop is recovered (``_attempt_or_abort``).
    def _full_attempt() -> tuple[Any, ...]:
        _dfs_t0 = time.monotonic()
        with attack_paths_core.track_enumeration_truncation() as _enumeration:
            records = _sort_display_paths(
                attack_paths_core.compute_display_paths_for_domain(
                    runtime_graph,
                    domain=domain,
                    snapshot=snapshot,
                    max_depth=effective_depth,
                    enumeration_cap=enumeration_cap,
                    target=target,
                    target_mode=target_mode,
                    expand_terminal_memberships=attack_path_expand_terminal_memberships(),
                    start_node_ids=start_node_ids,
                    materialized_artifacts=(
                        {
                            "node_id_by_label": materialized_artifacts.node_id_by_label,
                            "recursive_groups_by_principal": materialized_artifacts.recursive_groups_by_principal,
                        }
                        if materialized_artifacts is not None
                        else None
                    ),
                    keep_longest=keep_longest,
                    force_perterminal=force_perterminal,
                )
            )
        _dfs_elapsed = time.monotonic() - _dfs_t0
        # The size of the candidate set the DFS walked, before post-processing
        # collapses it: the COMPLETE coverage block states it, the same way a
        # BOUNDED block states how far discovery got before it stopped.
        _examined_route_count = len(records)
        _note_enumeration_cap_reached(
            _enumeration.truncated, enumeration_cap, domain=domain, scope="domain"
        )
        print_info_debug(
            f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s ({len(records)} raw paths, scope=domain)"
        )
        records = _filter_zero_length_display_paths(
            records, domain=domain, scope="domain"
        )
        records = _apply_local_postprocessing_pipeline(
            records,
            shell=shell,
            domain=domain,
            scope="domain",
            target=target,
            snapshot=snapshot,
            principal_count=2,  # domain scope is always treated as multi-principal
            allow_owned_terminal_target=allow_owned_terminal_target,
            target_mode=target_mode,
            display_friendly=display_friendly,
            keep_longest=keep_longest,
            runtime_graph=runtime_graph,
        )
        return records, _dfs_elapsed, _examined_route_count

    _attempt_result, _abort = _attempt_or_abort(_full_attempt)
    if _abort is not None:
        # The memory gate stopped discovery cleanly before it could be SIGKILLed
        # (either mid-DFS or in the O(N²) post-DFS projection). Stop the
        # coverage-bounded stop leaking out of the SERVICE layer at the SOURCE:
        # every DIRECT caller of this function (the PDF report, the snapshot
        # re-materializer) inherits the honest bounded fallback + coverage
        # declaration instead of a scary crash. When ``force_perterminal`` is
        # already set the run WAS the bounded fallback (either a direct caller asked
        # for it, or ``_recover_from_memory_abort`` re-entered here): re-raise so the
        # shared helper's nested-abort branch degrades to an empty set rather than
        # recovering a second time. Otherwise route through the ONE shared recovery,
        # whose ``recompute_bounded`` re-runs THIS function with the per-terminal
        # fallback engaged (CLAUDE.md § "A bounded computation is a data gap").
        if force_perterminal:
            raise _abort

        def _recompute_bounded_domain() -> list[dict[str, Any]]:
            return compute_display_paths_for_domain(
                shell,
                domain,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                # Freshness: never serve a cached DFS result for the bounded re-run.
                no_cache=True,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                keep_longest=keep_longest,
                force_perterminal=True,
            )

        return _recover_from_memory_abort(
            shell,
            domain,
            _abort,
            recompute_bounded=_recompute_bounded_domain,
            cache_key=cache_key,
            scope="domain",
            no_cache=no_cache,
        )
    records, _dfs_elapsed, _examined_route_count = _attempt_result
    _total_elapsed = max(0.0, time.monotonic() - started_at)
    # The full DFS walked every candidate route: declare COMPLETE coverage IN BAND
    # with this path set, overwriting any stale sampled/bounded declaration a
    # PREVIOUS run left behind. Skipped when ``force_perterminal`` is set — that
    # run IS the bounded engine (a direct caller asked for it, the proactive branch
    # re-entered, or the abort recovery did), and its own seam records the sampled
    # declaration.
    if not force_perterminal:
        _handle_attack_path_complete_coverage(
            shell,
            domain,
            scope="domain",
            examined_routes=_examined_route_count,
            reported_routes=len(records),
        )
    print_info_debug(
        f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s | post={max(0.0, _total_elapsed - _dfs_elapsed):.3f}s"
        f" | total={_total_elapsed:.3f}s ({len(records)} paths, scope=domain)"
    )
    _log_attack_path_compute_timing(
        domain=domain,
        scope="domain",
        elapsed_seconds=_total_elapsed,
        path_count=len(records),
        max_depth=effective_depth,
        target=target,
        target_mode=target_mode,
    )
    _attack_paths_cache_put(
        cache_key,
        records,
        domain=domain,
        scope="domain",
        compute_seconds=_total_elapsed,
        shell=shell,
        no_cache=no_cache,
    )
    return records


def _node_is_non_tier0_group(node: dict[str, Any]) -> bool:
    """Return True when node is a Group that is not already Tier-0.

    All non-Tier-0 groups are valid Phase 2 BFS sources: they may have
    ACL/AdminTo/CanRDP/CanPSRemote edges in the local graph that lead to
    domain compromise. Groups with no outbound edges terminate immediately
    in the BFS at negligible cost.
    """
    return _node_kind(node) == "Group" and not _node_is_effectively_high_value(node)


def _resolve_domain_enabled_low_priv_user_start_ids(
    shell: object,
    domain: str,
    graph: dict[str, Any],
) -> set[str]:
    """Return enabled low-priv user node ids for the requested domain."""
    nodes_map = graph.get("nodes")
    if not isinstance(nodes_map, dict):
        return set()

    enabled_users = get_enabled_users_for_domain(shell, domain)
    normalized_enabled_users = {
        _normalize_account(username)
        for username in (enabled_users or set())
        if _normalize_account(username)
    }
    normalized_domain = str(domain or "").strip().upper()
    identity_snapshot = load_or_build_identity_risk_snapshot(shell, domain)
    risk_users = (
        identity_snapshot.get("users") if isinstance(identity_snapshot, dict) else {}
    )
    if not isinstance(risk_users, dict):
        risk_users = {}

    start_node_ids: set[str] = set()
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        node = _enrich_node_enabled_metadata(shell, graph, node)
        nodes_map[str(node_id)] = node
        # The shared domain-scope start rule (an enabled account of the account
        # population: no gMSA/sMSA, no trust account), the SAME predicate the DFS
        # sources apply, ANDed with this function's domain, enabled-users and
        # direct-control conditions below.
        if not attack_graph_core.node_is_domain_route_start_account(node):
            continue

        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        node_domain = str(props.get("domain") or "").strip().upper()
        if not node_domain:
            label = _canonical_node_label(node)
            if "@" in label:
                node_domain = label.rsplit("@", 1)[-1].strip().upper()
        if node_domain != normalized_domain:
            continue

        normalized_username = _normalize_account(_canonical_node_label(node))
        if (
            normalized_enabled_users
            and normalized_username not in normalized_enabled_users
        ):
            continue
        risk_record = risk_users.get(normalized_username)
        if isinstance(risk_record, dict) and (
            bool(risk_record.get("has_direct_domain_control"))
            or bool(risk_record.get("is_control_exposed"))
        ):
            continue
        if risk_record is None and _node_is_effectively_high_value(node):
            continue
        start_node_ids.add(str(node_id))

    # Include all non-Tier-0 groups as additional BFS start nodes.
    # Any group with outbound ACL/AdminTo/CanRDP/CanPSRemote edges in the local
    # graph is a valid escalation source. Groups with no such edges terminate
    # immediately in the BFS at negligible cost, so no whitelist is needed.
    group_start_ids: set[str] = set()
    for node_id, node in nodes_map.items():
        if not isinstance(node, dict):
            continue
        if not _node_is_non_tier0_group(node):
            continue
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else {}
        )
        node_domain = str(props.get("domain") or "").strip().upper()
        if not node_domain:
            label = _canonical_node_label(node)
            if "@" in label:
                node_domain = label.rsplit("@", 1)[-1].strip().upper()
        if node_domain and node_domain != normalized_domain:
            continue
        group_start_ids.add(str(node_id))

    start_node_ids |= group_start_ids

    marked_domain = mark_sensitive(domain, "domain")
    print_info_debug(
        f"[attack_paths] domain start nodes resolved for {marked_domain}: "
        f"{len(start_node_ids)} nodes "
        f"(users={len(start_node_ids) - len(group_start_ids)}, non_tier0_groups={len(group_start_ids)})"
    )
    return start_node_ids


def _filter_contained_paths_for_domain_listing(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Remove paths that are fully contained within another longer path.

    This is used only for the domain-wide view (`attack_paths <domain>`), where
    showing both a path and its suffix/prefix variants is usually redundant.

    Notes:
        We treat containment as a *contiguous* subpath match on both nodes and
        relations. Only strictly shorter paths are removed.
    """
    if len(records) <= 1:
        return records, 0

    normalized: list[tuple[tuple[str, ...], tuple[str, ...], dict[str, Any]]] = []
    for record in records:
        nodes = record.get("nodes")
        rels = record.get("relations")
        if not isinstance(nodes, list) or not isinstance(rels, list):
            continue
        nodes_t = tuple(str(n) for n in nodes)
        rels_t = tuple(str(r) for r in rels)
        normalized.append((nodes_t, rels_t, record))

    normalized.sort(key=lambda item: len(item[1]), reverse=True)

    covered: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    kept: list[dict[str, Any]] = []
    removed = 0

    for nodes_t, rels_t, record in normalized:
        sig = (nodes_t, rels_t)
        if sig in covered:
            removed += 1
            continue
        kept.append(record)

        # Mark all contiguous subpaths as covered so we can drop them later.
        # Only mark strictly shorter subpaths.
        rel_len = len(rels_t)
        if rel_len <= 0:
            continue
        for start in range(0, rel_len):
            for end in range(start + 1, rel_len + 1):
                if end - start >= rel_len:
                    continue
                sub_nodes = nodes_t[start : end + 1]
                sub_rels = rels_t[start:end]
                covered.add((sub_nodes, sub_rels))

    return kept, removed


def _dedupe_exact_display_paths(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Remove exact duplicate paths based on nodes + relations."""
    return attack_paths_core.dedupe_exact_display_paths(records)


def get_owned_domain_usernames(shell: object, domain: str) -> list[str]:
    """Return domain usernames considered "owned" (compromised) for a domain.

    "Owned" users are those with stored *domain* credentials in
    `shell.domains_data[domain]["credentials"]`. This intentionally excludes
    any local (host/service) credentials.

    Args:
        shell: Shell instance holding `domains_data`.
        domain: Domain key used in `domains_data`.

    Returns:
        Sorted list of usernames. Empty when none are stored.
    """

    def _normalize_domain_key(value: str) -> str:
        # Be robust against accidental invisible marker usage in keys.
        zero_width = {"\u200b", "\u200c", "\u200d", "\u2060", "\u200e", "\u200f"}
        cleaned = "".join(ch for ch in (value or "") if ch not in zero_width)
        return cleaned.strip().lower()

    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return []
    domain_data = domains_data.get(domain)
    if domain_data is None:
        target_norm = _normalize_domain_key(domain)
        for key, value in domains_data.items():
            if not isinstance(key, str):
                continue
            if _normalize_domain_key(key) == target_norm:
                domain_data = value
                break
    if not isinstance(domain_data, dict):
        return []
    credentials = domain_data.get("credentials")
    if not isinstance(credentials, dict):
        return []
    # The client's cleanup account is never an owned principal that seeds a
    # route or runs a step, even when the run recovered its secret: it is
    # reserved for undoing ADscan's changes (``reserved_principals``).
    from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
        drop_reserved_principals,
    )

    return sorted(
        drop_reserved_principals(
            shell,
            domain,
            (str(username) for username in credentials.keys() if str(username).strip()),
            context="owned principals",
        )
    )


def get_owned_domain_usernames_for_attack_paths(
    shell: object,
    domain: str,
) -> list[str]:
    """Return the effective owned-user set for owned attack-path UX.

    Tier-0 owned users are only filtered once the domain is already marked as
    ``pwned``. Before that point, they remain visible so attack-path discovery
    can reflect the newly achieved compromise level.
    """
    owned = get_owned_domain_usernames(shell, domain)
    if not owned:
        return []

    domains_data = getattr(shell, "domains_data", None)
    domain_data = domains_data.get(domain) if isinstance(domains_data, dict) else None
    auth_state = (
        str(domain_data.get("auth") or "").strip().lower()
        if isinstance(domain_data, dict)
        else ""
    )
    if auth_state != "pwned":
        return owned

    filtered: list[str] = []
    skipped_tier0: list[str] = []
    risk_flags = classify_users_tier0_high_value(shell, domain=domain, usernames=owned)
    for username in owned:
        flags = risk_flags.get(normalize_samaccountname(username))
        if bool(getattr(flags, "is_tier0", False)):
            skipped_tier0.append(username)
            continue
        filtered.append(username)

    if skipped_tier0:
        print_info_debug(
            "[attack_paths] owned-user candidates skipped because the domain is already pwned and they are Tier-0: "
            f"domain={mark_sensitive(domain, 'domain')} "
            f"users={', '.join(mark_sensitive(user, 'user') for user in skipped_tier0)}"
        )

    return filtered


def _user_label_stem(value: object) -> str:
    """Return a SAM-like lowercase stem for a graph user label.

    Strips a ``DOMAIN\\`` prefix and an ``@domain`` suffix. Internal dots
    are preserved because user samaccountnames frequently contain them
    (e.g. ``l.wilson_adm`` → ``l.wilson_adm``, not ``l``).
    """

    token = str(value or "").strip()
    if "\\" in token:
        token = token.split("\\", 1)[1]
    if "@" in token:
        token = token.split("@", 1)[0]
    return token.strip().lower()


def _computer_label_stem(value: object) -> str:
    """Return a hostname-like lowercase stem for a graph computer label.

    Strips ``DOMAIN\\`` prefix, ``@domain`` suffix, the trailing ``$`` from
    a SAM, and any DNS suffix so ``DC01$@GARFIELD.HTB`` and
    ``DC01.garfield.htb`` both collapse to ``dc01``.
    """

    token = str(value or "").strip()
    if "\\" in token:
        token = token.split("\\", 1)[1]
    if "@" in token:
        token = token.split("@", 1)[0]
    token = token.strip().rstrip(".")
    if token.endswith("$"):
        token = token[:-1]
    if "." in token:
        token = token.split(".", 1)[0]
    return token.lower()


def get_graph_service_access_pairs(
    shell: object,
    domain: str,
    *,
    relation: str,
) -> frozenset[tuple[str, str]]:
    """Return ``(user_stem, computer_stem)`` pairs confirmed in the attack graph.

    Iterates the per-domain attack graph and collects every direct edge whose
    relation matches ``relation`` (e.g. ``CanPSRemote``, ``CanRDP``) and whose
    endpoints resolve to a User-kind source and a Computer-kind target. This
    is the ground truth for service-access affinity used by the pivot offer
    UX to filter owned users that actually hold the relation in the graph
    against a candidate pivot host.

    Args:
        shell: Shell instance providing workspace context.
        domain: Domain key for the per-domain attack graph.
        relation: BloodHound-style edge relation name (case-insensitive).

    Returns:
        Frozen set of ``(user_stem, computer_stem)`` tuples — user stems
        normalized via :func:`_user_label_stem` (preserves dots in SAMs)
        and computer stems via :func:`_computer_label_stem` (strips ``$``
        and DNS suffixes). Empty when the graph is missing or holds no
        matching direct edges.
    """

    relation_norm = str(relation or "").strip()
    if not relation_norm:
        return frozenset()

    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # pragma: no cover - defensive
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return frozenset()

    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    edges = graph.get("edges") if isinstance(graph, dict) else None
    if not isinstance(nodes, dict) or not isinstance(edges, list):
        return frozenset()

    relation_key = relation_norm.casefold()
    pairs: set[tuple[str, str]] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        edge_relation = str(edge.get("relation") or "").strip().casefold()
        if edge_relation != relation_key:
            continue
        source_id = str(edge.get("from") or "").strip()
        target_id = str(edge.get("to") or "").strip()
        if not source_id or not target_id:
            continue
        source_node = nodes.get(source_id)
        target_node = nodes.get(target_id)
        if not isinstance(source_node, dict) or not isinstance(target_node, dict):
            continue
        if _node_kind(source_node) != "User":
            continue
        if _node_kind(target_node) != "Computer":
            continue
        user_stem = _user_label_stem(source_node.get("label"))
        computer_stem = _computer_label_stem(target_node.get("label"))
        if not user_stem or not computer_stem:
            continue
        pairs.add((user_stem, computer_stem))

    return frozenset(pairs)


def get_attack_path_source_domains(shell: object, domain: str) -> list[str]:
    """Return domains that may legitimately source attack-path steps for `domain`."""
    domain_clean = str(domain or "").strip().lower()
    if not domain_clean:
        return []

    allowed: set[str] = {domain_clean}
    domains_data = getattr(shell, "domains_data", None)
    if isinstance(domains_data, dict):
        for candidate_domain, entry in domains_data.items():
            candidate = str(candidate_domain or "").strip().lower()
            if (
                not candidate
                or candidate == domain_clean
                or not isinstance(entry, dict)
            ):
                continue
            connectivity = entry.get("connectivity")
            summary = (
                connectivity.get("summary") if isinstance(connectivity, dict) else {}
            )
            if not isinstance(summary, dict):
                summary = {}
            if str(
                summary.get("source_domain") or ""
            ).strip().lower() == domain_clean and bool(summary.get("reachable")):
                allowed.add(candidate)

    raw_connectivity = getattr(shell, "domain_connectivity", None)
    if isinstance(raw_connectivity, dict):
        for candidate_domain, entry in raw_connectivity.items():
            candidate = str(candidate_domain or "").strip().lower()
            if (
                not candidate
                or candidate == domain_clean
                or not isinstance(entry, dict)
            ):
                continue
            summary = entry.get("summary")
            if not isinstance(summary, dict):
                continue
            if str(
                summary.get("source_domain") or ""
            ).strip().lower() == domain_clean and bool(summary.get("reachable")):
                allowed.add(candidate)

    return sorted(allowed)


def get_attack_path_owned_principal_labels(
    shell: object,
    domain: str,
    *,
    include_trusted_domains: bool = False,
) -> list[str]:
    """Return owned principals as canonical `NAME@DOMAIN` labels for pathing."""
    target_domains = (
        get_attack_path_source_domains(shell, domain)
        if include_trusted_domains
        else [str(domain or "").strip().lower()]
    )
    labels: list[str] = []
    for current_domain in target_domains:
        owned = get_owned_domain_usernames_for_attack_paths(shell, current_domain)
        if not owned:
            continue
        domain_upper = current_domain.upper()
        for username in owned:
            raw = str(username or "").strip()
            if not raw:
                continue
            if "@" in raw:
                left, _, right = raw.partition("@")
                if left and right:
                    labels.append(f"{left.strip().upper()}@{right.strip().upper()}")
                    continue
            labels.append(f"{raw.upper()}@{domain_upper}")
    return sorted(set(labels))


def compute_display_paths_for_owned_users(
    shell: object,
    domain: str,
    *,
    max_depth: int,
    max_paths: int | None = None,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal dynamic paths for all owned users in a domain.

    This is a convenience helper for the CLI `attack_paths <domain> owned`.

    Args:
        shell: Shell instance holding `domains_data` and BloodHound service access.
        domain: Domain name.
        max_depth: Max depth for path search.
        target: When "highvalue", only include paths whose terminal node
            is high value (Tier Zero / highvalue / admin_tier_0).

    Returns:
        Deduplicated list of UI-ready path dicts (same shape as `path_to_display_record`).
    """
    owned = get_attack_path_owned_principal_labels(
        shell,
        domain,
        include_trusted_domains=True,
    )
    if not owned:
        return []
    return compute_display_paths_for_principals(
        shell,
        domain,
        principals=owned,
        max_depth=max_depth,
        max_paths=max_paths,
        enumeration_cap=enumeration_cap,
        target=target,
        target_mode=target_mode,
        no_cache=no_cache,
        allow_owned_terminal_target=allow_owned_terminal_target,
        display_friendly=display_friendly,
        force_perterminal=force_perterminal,
    )


def _ask_or_get_attack_path_engine(shell: object) -> tuple[str, int]:
    """Return the attack-path engine and worker override to use.

    In production (non-dev) always returns ``("local", 0)`` — local DFS is
    faster and sequential execution currently benchmarks better than the
    parallel worker mode for the workloads ADscan computes by default.
    In development mode (``ADSCAN_SESSION_ENV=dev``) shows an interactive
    questionary selector so engineers can compare the local Python DFS engine
    against the rustworkx benchmark engine, and choose Sequential vs Parallel
    execution.

    Returns:
        Tuple of (engine, dev_workers) where engine is ``"local"`` or
        ``"rustworkx"`` and dev_workers is the worker count override
        (-1 = auto, 0 = sequential, used only for this computation).
    """
    # A selection pre-resolved by ``preselect_dev_engine_for_display`` (called
    # BEFORE the LiveSession alt-screen) short-circuits the pickers so they never
    # fire from inside the compute, where the alt-screen would hide the prompt and
    # hang the run. See that context manager for the rationale.
    _preselected = _PRESELECTED_DEV_ENGINE.get()
    if _preselected is not None:
        return _preselected

    # In production (non-dev) always use local DFS in sequential mode.
    is_dev = os.getenv("ADSCAN_SESSION_ENV", "").strip().lower() == "dev"
    if not is_dev:
        return "local", 0

    # An incidental non-interactive seam (the background-job drain / idle-prompt
    # harvest review) suppresses the dev picker for its scope — return the
    # production default rather than prompting on every render.
    if _SUPPRESS_DEV_ENGINE_PICKER.get():
        return "local", 0

    if not hasattr(shell, "_questionary_select"):
        return "local", 0

    options = [
        "Local  (Python DFS)",
        "rustworkx  (Rust-backed DFS)  [dev benchmark]",
    ]

    try:
        idx = _prompt_events.ask_as("attack_graph.ask_or_get_attack_path_engine.select_attack_path_engine", shell._questionary_select)(  # type: ignore[attr-defined]
            "Select attack path engine:",
            options,
            default_idx=0,
        )
    except Exception:  # noqa: BLE001
        return "local", 0

    engine = "rustworkx" if idx == 1 else "local"

    # For local engines, ask whether to use sequential or parallel execution.
    try:
        parallelism_idx = _prompt_events.ask_as("attack_graph.ask_or_get_attack_path_engine.parallelism_mode_dev_benchmark", shell._questionary_select)(  # type: ignore[attr-defined]
            "Parallelism mode  [dev benchmark]:",
            [
                "Sequential  (single process)",
                "Parallel  (auto workers)",
            ],
            default_idx=0,
        )
    except Exception:  # noqa: BLE001
        return engine, 0

    dev_workers = 0 if parallelism_idx == 0 else -1
    return engine, dev_workers


def _compute_rustworkx_display_paths(
    shell: object,
    domain: str,
    *,
    scope: str,
    username: str | None = None,
    principals: list[str] | None = None,
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    membership_sample_max: int = 3,
    keep_longest: bool = False,
) -> list[dict[str, Any]]:
    """Run the full local-DFS pipeline with rustworkx as the graph engine.

    Temporarily replaces ``attack_graph_core.compute_maximal_attack_paths`` and
    ``compute_maximal_attack_paths_from_start`` with their rustworkx-backed
    equivalents, then delegates to the standard scope-specific service functions
    (with ``no_cache=True`` to get fresh DFS timings).  Original functions are
    restored in a ``finally`` block.

    Dev-mode only — not called in production.
    """
    from adscan_internal.services import attack_graph_core as _ag_core
    from adscan_internal.services import attack_graph_core_rustworkx as _rw_engine

    if not _rw_engine.is_available():
        print_info_debug(
            "[engine=rustworkx] rustworkx not installed — falling back to local Python DFS"
        )
        # Fall through to local DFS by returning sentinel; caller handles this.
        return []

    _orig_domain_dfs = _ag_core.compute_maximal_attack_paths  # type: ignore[attr-defined]
    _orig_start_dfs = _ag_core.compute_maximal_attack_paths_from_start  # type: ignore[attr-defined]
    try:
        # Swap Python DFS with rustworkx variants (single-threaded CLI — safe).
        _ag_core.compute_maximal_attack_paths = (  # type: ignore[attr-defined]
            _rw_engine.compute_maximal_attack_paths_rustworkx
        )
        _ag_core.compute_maximal_attack_paths_from_start = (  # type: ignore[attr-defined]
            _rw_engine.compute_maximal_attack_paths_from_start_rustworkx
        )

        scope_norm = str(scope or "domain").strip().lower()
        _rw_t0 = time.perf_counter()

        if scope_norm == "domain":
            result = compute_display_paths_for_domain(
                shell,
                domain,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                no_cache=True,
                keep_longest=keep_longest,
            )
        elif scope_norm == "user":
            if not str(username or "").strip():
                return []
            result = compute_display_paths_for_user(
                shell,
                domain,
                username=str(username or "").strip(),
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                no_cache=True,
            )
        elif scope_norm == "owned":
            result = compute_display_paths_for_owned_users(
                shell,
                domain,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                no_cache=True,
            )
        elif scope_norm == "principals":
            normalized = [
                str(p or "").strip() for p in (principals or []) if str(p or "").strip()
            ]
            if not normalized:
                return []
            result = compute_display_paths_for_principals(
                shell,
                domain,
                principals=normalized,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                membership_sample_max=membership_sample_max,
                no_cache=True,
            )
        else:
            raise ValueError(f"Unsupported scope for rustworkx engine: {scope!r}")

        print_info_debug(
            f"[engine=rustworkx] {len(result)} path(s) in {time.perf_counter() - _rw_t0:.2f}s"
        )
        return result
    finally:
        _ag_core.compute_maximal_attack_paths = _orig_domain_dfs  # type: ignore[attr-defined]
        _ag_core.compute_maximal_attack_paths_from_start = _orig_start_dfs  # type: ignore[attr-defined]


# The safe "try, then fall back" primitives are shared with the web's live
# compute (``attack_paths_core.compute_display_paths_with_fallback``).
_release_aborted_attempt = attack_paths_core.release_stopped_attempt
_bounded_mode_may_start = attack_paths_core.bounded_mode_may_start
_attempt_or_abort = attack_paths_core.attempt_or_stop


def _recover_from_memory_abort(
    shell: object,
    domain: str,
    exc: "_AttackPathMemoryBudgetExceeded",
    *,
    recompute_bounded: "Callable[[], list[dict[str, Any]]]",
    cache_key: tuple[Any, ...] | None = None,
    scope: str | None = None,
    no_cache: bool = False,
) -> list[dict[str, Any]]:
    """Recover from a memory-gate abort by re-running the BOUNDED fallback (SSOT).

    The single place the coverage-bounded stop is turned into a real result. The
    memory gate stopped discovery cleanly before it could be SIGKILLed, raising
    :class:`_AttackPathMemoryBudgetExceeded`; this helper:

    It is the caching / operator-line / coverage-recording WRAPPER; its
    "which engine + recover" core is the shared fallback decision
    (:func:`attack_paths_core.proactive_fallback_predicted` upstream for the
    proactive half, the :class:`AttackPathCoverage` vocabulary here for the
    reactive half), so the service computes, deliver, the REPL and the web CTEM
    all speak one decision and one coverage declaration.

    1. gives the OPERATOR the real cause + remedy on the terminal and records the
       hard-abort ("bounded") client coverage declaration
       (:func:`_handle_attack_path_memory_abort`);
    2. marks the traversal engine as the bounded fallback
       (:func:`_record_attack_path_engine_used`);
    3. re-runs the computation ONCE through the caller-supplied ``recompute_bounded``
       closure, which must engage the bounded per-terminal fallback
       (``force_perterminal=True``) so the deliverable carries a real
       coverage-floored route set instead of an empty one;
    4. **caches the recovered coverage-bounded result under the caller's OUTER
       cache key** (when ``cache_key`` is provided), so a REPEAT call for the same
       ``(domain, params, graph epoch, budget)`` HITS the compute cache and returns
       the bounded result immediately, WITHOUT re-running the aborting full DFS. The
       outer key is the ``force_perterminal=False`` key the caller actually used, so
       the top-of-function ``_attack_paths_cache_get`` short-circuits the next call.
       The bounded recompute closure itself runs with ``no_cache=True`` (it must not
       serve/store under the DISTINCT ``force_perterminal=True`` key), so caching the
       RESULT here under the outer key is what closes the "re-run + re-abort every
       call" waste (the ~15s x N-at-exit regression). It is stored as a STOPPED
       result: in memory only (never on disk, so a later run recomputes; 14.0.x
       wrote it to disk under a key whose memory limit is ``None`` in a container
       started without one, and served the bounded set again after the operator
       added memory), and an in-process repeat recomputes once markedly more
       memory is available than at the stop; and
    5. overwrites the hard-abort record with the SAMPLED coverage declaration
       (:func:`_handle_attack_path_sampled_coverage`), since discovery ultimately
       DID return a floored set covering every reachable target.

    If the bounded recompute ITSELF blows the budget (should not happen — the
    fallback is bounded), the hard-abort ("bounded") record stands and an empty
    list is returned, exactly as before this recovery was centralized.

    This is the ONE implementation of the recovery, consumed by the service-layer
    scope computes (:func:`compute_display_paths_for_domain`,
    :func:`compute_display_paths_for_user`,
    :func:`compute_display_paths_for_principals` — each passing its OWN outer
    ``cache_key``) and, as a cheap pre-DFS-gate backstop with no key, the public
    summaries entry point (:func:`get_attack_path_summaries`), so the recovery
    logic can never drift across the seams (CLAUDE.md § "A bounded computation is a
    data gap").

    ``scope`` is both the cache-accounting label and the coverage-OWNERSHIP
    decision: an explicitly non-domain scope (``user``/``principals``/``owned``)
    does NOT write the per-domain coverage block, so an interactive query's
    fallback cannot relabel the canonical domain listing the deliverable renders.
    ``None`` (the report/deliver derivation and the summaries backstop default)
    IS the domain-listing path and does write.
    """
    # The stopped attempt ran in a function call that has returned, so its
    # locals live only in the frames of ``exc``'s traceback: clear them, collect
    # and trim the heap, THEN measure. Nothing the attempt built (raw routes,
    # DFS state, affected-user maps) may sit beside the bounded mode.
    _release_aborted_attempt(exc)
    _bounded_block = _handle_attack_path_memory_abort(shell, domain, exc, scope=scope)
    if _operator_declines_sampled_routes(shell, exc):
        # Stopped here at the operator's choice: nothing was examined, the hard
        # stop record stands (discovery not evaluated) and nothing is cached.
        if _bounded_block is not None:
            from adscan_core.reporting.attack_path_memory_gate import (
                attack_path_coverage_view,
            )

            _emit_attack_path_coverage_status_line(
                shell, attack_path_coverage_view(_bounded_block)
            )
        return []
    _record_attack_path_engine_used(shell, engine="fallback", reason="dfs_aborted")
    if not _bounded_mode_may_start():
        # Memory did not come back under the resume line (the loaded graph alone
        # may hold most of it): the bounded mode would stop too. The hard-abort
        # record stands with what was examined; no partial route set returns.
        print_warning(
            "Memory did not come back down after attack-path discovery stopped, "
            "so the bounded discovery was not started either. Raise the "
            "available memory and re-run to compute the routes."
        )
        if _bounded_block is not None:
            from adscan_core.reporting.attack_path_memory_gate import (
                attack_path_coverage_view,
            )

            _emit_attack_path_coverage_status_line(
                shell, attack_path_coverage_view(_bounded_block)
            )
        return []
    _recompute_started_at = time.monotonic()
    try:
        result = recompute_bounded()
    except _AttackPathMemoryBudgetExceeded:
        # The bounded fallback itself blew the budget — the hard-abort ("bounded")
        # record stands and the result is empty, exactly as before. The bounded
        # coverage boundary is a data-gap disclosure, so surface it to the operator
        # at INFO (no SAMPLED result will overwrite it here).
        if _bounded_block is not None:
            from adscan_core.reporting.attack_path_memory_gate import (
                attack_path_coverage_view,
            )

            _emit_attack_path_coverage_status_line(
                shell, attack_path_coverage_view(_bounded_block)
            )
        return []
    _handle_attack_path_sampled_coverage(shell, domain, scope=scope)
    if cache_key is not None:
        # Cache the recovered bounded result under the caller's OUTER key so the
        # next call for the same key short-circuits via _attack_paths_cache_get
        # instead of re-running the full DFS-until-abort + recovering again. The
        # budget is folded into the key (_attack_paths_cache_base_key), so a
        # raised state-limit / memory-ceiling re-run naturally misses and recomputes
        # a fuller set — never served this bounded result.
        _attack_paths_cache_put(
            cache_key,
            result,
            domain=domain,
            scope=str(scope or "").strip().lower(),
            compute_seconds=max(0.0, time.monotonic() - _recompute_started_at),
            shell=shell,
            no_cache=no_cache,
            # A STOP produced this result, not the graph: memory only, and an
            # in-process repeat with markedly more memory recomputes.
            stopped=True,
        )
    return result


def get_attack_path_summaries(
    shell: object,
    domain: str,
    *,
    scope: str = "domain",
    username: str | None = None,
    principals: list[str] | None = None,
    max_depth: int,
    max_paths: int | None = None,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    target_mode: str = "object",
    summary_filters: AttackPathSummaryFilters | None = None,
    membership_sample_max: int = 3,
    no_cache: bool = False,
    engine_override: str | None = None,
    dev_workers_override: int | None = None,
    render_debug_tables: bool = True,
    display_friendly: bool | None = None,
    keep_longest: bool = True,
) -> list[dict[str, Any]]:
    """Return user-facing attack-path summaries through the shell-aware layer.

    This is the single entry point callers should use for CLI/web summaries.
    It guarantees that all shell-aware post-processing is applied consistently:
    filtering, affected-user metadata, cache handling, and future UX-oriented
    enrichments.

    When BloodHound CE is available, prompts the user interactively to choose
    between the BloodHound Cypher engine and the local Python DFS engine.
    The choice is cached on the shell for the duration of the session.

    ``keep_longest`` only affects the ``domain`` scope: when False (default) the
    listing returns the most direct route to domain compromise; when True it
    returns the holistic longest kill chain. It is part of the domain-scope cache
    key, so alternating modes in one process does not return stale results.

    ``max_paths`` returns the top N routes of the FINAL listing, after every
    post-processing rule, the summary filters and the origin fold, in the
    listing's own order (:func:`_apply_listing_cap`): ``max_paths=1`` is exactly
    the first route of the uncapped listing. It never bounds discovery. A caller
    that needs a memory bound on discovery passes ``enumeration_cap`` instead,
    which is declared on the terminal when it truncates.
    """
    scope_norm = str(scope or "domain").strip().lower()

    # In dev mode an interactive selector lets engineers compare all three engines
    # and choose sequential vs parallel execution. Callers that need a silent
    # internal computation path can bypass prompts with explicit overrides.
    if engine_override is None:
        _engine, _dev_workers = _ask_or_get_attack_path_engine(shell)
    else:
        _engine = str(engine_override or "local").strip().lower() or "local"
        # Default to the module worker setting (env ADSCAN_ATTACK_PATH_WORKERS,
        # default 0 = SEQUENTIAL). Measured 2026-07: on real attack-path graphs
        # parallel gives no speedup (the cost is the shared-subtree re-walk /
        # per-principal downstream fan-out, not independent per-source work), it
        # was the source of an under-reporting coverage divergence vs sequential,
        # and its per-worker graph copies pressure memory on weak VMs. Sequential
        # is the correct production default; parallel stays available for
        # debugging via ADSCAN_ATTACK_PATH_WORKERS=-1, an explicit
        # dev_workers_override, or the dev interactive engine selector.
        _dev_workers = (
            int(dev_workers_override)
            if isinstance(dev_workers_override, int)
            else attack_graph_core._ATTACK_PATH_WORKERS  # noqa: SLF001
        )

    # Apply the resolved worker count for this computation, restoring the module
    # default in the finally. In production _dev_workers now equals the module
    # setting (sequential by default), so this is a no-op unless a debug override
    # (env / param / dev selector) explicitly requested parallel.
    _prev_graph_workers = attack_graph_core._ATTACK_PATH_WORKERS  # noqa: SLF001
    _prev_principal_workers = attack_paths_core._PRINCIPAL_WORKERS  # noqa: SLF001
    attack_graph_core._ATTACK_PATH_WORKERS = _dev_workers  # noqa: SLF001
    attack_paths_core._PRINCIPAL_WORKERS = _dev_workers  # noqa: SLF001

    # Coverage ownership for THIS call: a domain-scope summaries request that is
    # not the canonical listing (a route cap such as the recap's ``max_paths=1``,
    # a post-compute filter, another target/mode, a shallower depth) must not
    # write the per-domain coverage block, from here or from any nested writer.
    _coverage_suppress_token = (
        _DOMAIN_COVERAGE_WRITE_SUPPRESSED.set(True)
        if scope_norm == "domain"
        and not _is_canonical_domain_listing(
            max_depth=max_depth,
            max_paths=max_paths,
            enumeration_cap=enumeration_cap,
            target=target,
            target_mode=target_mode,
            keep_longest=keep_longest,
            allow_owned_terminal_target=False,
            summary_filters=summary_filters,
        )
        else None
    )
    def _summaries_attempt() -> list[dict[str, Any]]:
        with _attack_path_debug_summary_tables(render_debug_tables):
            return _compute_attack_path_summaries_inner(
                shell,
                domain,
                scope_norm=scope_norm,
                engine=_engine,
                username=username,
                principals=principals,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                summary_filters=summary_filters,
                membership_sample_max=membership_sample_max,
                no_cache=no_cache,
                display_friendly=display_friendly,
                keep_longest=keep_longest,
            )

    try:
        # The domain's graph is not available (its build or its directory read
        # stopped at the memory ceiling): discovery did not run, it is declared
        # so, and nothing records it as complete over an empty graph.
        if _graph_unavailable_gate(shell, domain, scope=scope_norm):
            return []
        # The full attempt is a CALL (``_attempt_or_abort``): a stop leaves the
        # ``except`` at once and is recovered below, after the attempt's frames
        # are released.
        result, _abort = _attempt_or_abort(_summaries_attempt)
        if _abort is None:
            # Declare the coverage of THIS computation, both ways. The pre-DFS
            # predictor may have routed the run to the bounded fallback engine (a very
            # large directory): then the route set is a coverage-floored SAMPLE and the
            # deliverable + web CTEM must never render it as complete. A full-DFS run
            # now records COMPLETE rather than "nothing new", which is what clears a
            # sampled declaration a PREVIOUS run latched onto the workspace.
            #
            # Scope-gated: the per-domain block describes the canonical DOMAIN listing
            # (the set the deliverable renders), so an interactive owned / user /
            # principals query cannot relabel it (see _COVERAGE_NON_OWNING_SCOPES).
            if getattr(shell, "_attack_path_engine_used", None) == "fallback":
                _handle_attack_path_sampled_coverage(
                    shell,
                    domain,
                    scope=scope_norm,
                    reason=getattr(shell, "_attack_path_fallback_reason", None),
                )
            else:
                _handle_attack_path_complete_coverage(shell, domain, scope=scope_norm)
            return _apply_listing_cap(result, max_paths)
        # The memory gate stopped discovery cleanly before it could be SIGKILLed.
        # Abort backstop (hybrid switch): the DFS blew the budget even though the
        # pre-DFS predictor did not fire. Route the whole recovery through the ONE
        # shared helper (operator line + hard-abort record + engine marker + bounded
        # re-run + sampled-coverage record). The bounded recompute here re-runs the
        # FULL inner (so the summaries-layer filters/postprocessing still apply)
        # with ``force_perterminal=True`` and forces the local engine — the
        # per-terminal fallback is a local-DFS entry-point concept, so a dev
        # "rustworkx" selection would just re-run (and re-abort) the same path.
        def _recompute_bounded_summaries() -> list[dict[str, Any]]:
            with _attack_path_debug_summary_tables(render_debug_tables):
                return _compute_attack_path_summaries_inner(
                    shell,
                    domain,
                    scope_norm=scope_norm,
                    engine="local",
                    username=username,
                    principals=principals,
                    max_depth=max_depth,
                    enumeration_cap=enumeration_cap,
                    target=target,
                    target_mode=target_mode,
                    summary_filters=summary_filters,
                    membership_sample_max=membership_sample_max,
                    no_cache=no_cache,
                    display_friendly=display_friendly,
                    keep_longest=keep_longest,
                    force_perterminal=True,
                )

        return _apply_listing_cap(
            _recover_from_memory_abort(
                shell,
                domain,
                _abort,
                recompute_bounded=_recompute_bounded_summaries,
                scope=scope_norm,
            ),
            max_paths,
        )
    finally:
        attack_graph_core._ATTACK_PATH_WORKERS = _prev_graph_workers  # noqa: SLF001
        attack_paths_core._PRINCIPAL_WORKERS = _prev_principal_workers  # noqa: SLF001
        if _coverage_suppress_token is not None:
            _DOMAIN_COVERAGE_WRITE_SUPPRESSED.reset(_coverage_suppress_token)


def get_owned_attack_path_summaries_to_target(
    shell: object,
    domain: str,
    *,
    target_label: str,
    terminal_relations: Iterable[str] | None = None,
    max_depth: int,
    max_paths: int | None = None,
    target_mode: str = "object",
    membership_sample_max: int = 3,
    no_cache: bool = False,
    engine_override: str | None = None,
    dev_workers_override: int | None = None,
    render_debug_tables: bool = True,
) -> list[dict[str, Any]]:
    """Return owned-scope attack-path summaries narrowed to a specific target.

    This helper exists for follow-up workflows that need the standard attack-path
    computation, but only for one concrete target object and optionally only when
    the final executable step matches one of a known set of relations.

    Defaults ``target_mode="object"`` because that is the semantically correct
    mode for "all owned-principal paths terminating at one specific node":
    it preserves the owned-user source through chained MemberOf+ACL paths
    (skips ``leading_memberof``) and uses a contained-filter that retains
    shorter paths to the target object even when a longer extension exists.
    Pass ``target_mode="domain"`` only if you want the legacy "subsume into the
    longest kill chain" behaviour, which is rarely correct for object-targeted
    queries.

    Args:
        shell: Active shell/session object.
        domain: Domain whose attack graph should be queried.
        target_label: Concrete summary target label to retain.
        terminal_relations: Optional final-step relation keys to retain.
        max_depth: Max graph depth for the underlying computation.
        max_paths: Optional cap on the FINAL listing: the top N routes after
            the target/relation filter, never a bound on discovery.
        target_mode: Existing attack-path target mode.
        membership_sample_max: Existing sample setting forwarded to summaries.
        no_cache: When True, bypass cached summary results.
        engine_override: Optional internal engine override to avoid interactive
            engine selection for programmatic prerequisite checks.
        dev_workers_override: Optional worker override paired with
            ``engine_override``.
        render_debug_tables: Whether to render debug attack-path tables during
            the underlying computation.

    Returns:
        Filtered list of summary dicts matching the requested target and, when
        provided, one of the requested terminal relations.
    """
    relation_filters = tuple(
        sorted(
            {
                str(relation or "").strip().lower()
                for relation in (terminal_relations or ())
                if str(relation or "").strip()
            }
        )
    )
    return get_attack_path_summaries(
        shell,
        domain,
        scope="owned",
        max_depth=max_depth,
        max_paths=max_paths,
        target="all",
        target_mode=target_mode,
        summary_filters=AttackPathSummaryFilters(
            target_labels=(target_label,),
            terminal_relations=relation_filters,
        ),
        membership_sample_max=membership_sample_max,
        no_cache=no_cache,
        engine_override=engine_override,
        dev_workers_override=dev_workers_override,
        render_debug_tables=render_debug_tables,
    )


def _build_target_label_index(
    shell: object, domain: str
) -> dict[str, dict[str, Any]]:
    """Return the {label: node} index the target-label filter matches against.

    Same index the attack-path compute builds internally: the membership
    snapshot (users/groups) merged with the attack-graph nodes (domains,
    computers, CAs, OUs). Every label a summary record can terminate at lives
    here, so it is the canonical name-space for resolving ``--target``.
    """
    snapshot = _load_membership_snapshot(shell, domain)
    base_graph = _load_attack_graph_for_paths(shell, domain)
    return _build_snapshot_label_to_node(snapshot, base_graph=base_graph)


def _object_ids_for_label(
    label: str, label_index: dict[str, dict[str, Any]]
) -> set[str]:
    """Return the objectId(s) a canonical label maps to in the graph.

    A node's SID is carried at the top level (``objectId``) or under
    ``properties``. Empty set when the label is unknown or carries no SID.
    """
    node = label_index.get(label)
    if not isinstance(node, dict):
        return set()
    ids: set[str] = set()
    for candidate in (
        node.get("objectId"),
        (node.get("properties") or {}).get("objectId")
        if isinstance(node.get("properties"), dict)
        else None,
    ):
        text = str(candidate or "").strip()
        if text:
            ids.add(text.upper())
    return ids


def _labels_sharing_object_ids(
    object_ids: set[str], label_index: dict[str, dict[str, Any]]
) -> set[str]:
    """Return every label whose node shares one of ``object_ids``.

    This is the multi-label OR resolver: the SAME principal (e.g. a Tier-0
    group) can appear in the graph under both a SID-keyed and a name-keyed
    label, and matching only one silently drops half the paths. Collecting all
    labels that share the SID guarantees the filter ORs both.
    """
    if not object_ids:
        return set()
    matches: set[str] = set()
    for label, node in label_index.items():
        if not isinstance(node, dict):
            continue
        node_ids = _object_ids_for_label(label, label_index)
        if node_ids & object_ids:
            matches.add(label)
    return matches


def _closest_target_candidates(
    user_target: str, label_index: dict[str, dict[str, Any]], *, limit: int = 8
) -> list[str]:
    """Return the labels most similar to a failed ``--target`` for the hint.

    Substring matches first (what the operator most likely meant), then a
    difflib similarity ranking over the remaining labels. Sampled from the real
    graph, never invented (mirrors the debug skill's "don't invent labels" rule).
    """
    import difflib

    needle = str(user_target or "").strip().upper()
    all_labels = sorted(label_index.keys())
    if not needle:
        return all_labels[:limit]

    substring = [label for label in all_labels if needle in label.upper()]
    remaining = [label for label in all_labels if label not in substring]
    fuzzy = difflib.get_close_matches(needle, remaining, n=limit, cutoff=0.4)
    ordered = substring + fuzzy
    return ordered[:limit]


def resolve_target_labels(
    shell: object, domain: str, user_target: str
) -> tuple[str, ...]:
    """Resolve an operator ``--target`` string to canonical graph label(s).

    The attack-path summary filter (``AttackPathSummaryFilters.target_labels``)
    matches summary records by their canonical terminal label. The operator,
    though, types a friendly name (``Domain Admins``, a host, an OU). This is
    the single resolver both the REPL flag and any future caller share, so the
    name-space is defined in exactly one place.

    Resolution ladder (first non-empty result wins, then always widened to all
    SID-twins):

    1. **Exact label** — the operator pasted a canonical label already in the
       graph label index (``DOMAIN ADMINS@ESSOS.LOCAL``, ``DC01$@CORP.LOCAL``,
       an OU distinguished name). Return it as-is.
    2. **Canonical membership label** — normalise the friendly name with the
       membership canonicalizer (handles ``name``, ``NAME@DOMAIN`` and
       ``DOMAIN\\name`` forms) and match it against the index.
    3. **Group-membership index** — if the canonical label is not a direct
       index entry but IS a known group in the membership snapshot, take it
       (a Tier-0 group present in memberships whose graph label form differs).
    4. **Host / OU** — covered by steps 1-2 (host ``SAM$@DOMAIN`` and OU DN both
       flow through the same index), so no special-casing.

    Whatever ladder step matches, the result is widened to EVERY label in the
    index that shares the matched node's objectId (SID). That is the multi-label
    OR guarantee: a group keyed by SID under one node and by name under another
    must return BOTH labels or paths silently vanish.

    Args:
        shell: Active shell/session object.
        domain: Domain whose attack graph defines the label name-space.
        user_target: The operator-supplied target string.

    Returns:
        A tuple of canonical labels (OR-matched by the summary filter). Empty
        when nothing resolves — the caller must then fail loudly with the
        closest-candidate hints from ``_closest_target_candidates`` rather than
        silently returning no paths.
    """
    raw = str(user_target or "").strip()
    if not raw:
        return ()

    label_index = _build_target_label_index(shell, domain)
    if not label_index:
        return ()

    matched: set[str] = set()

    # 1. Exact label match (case-insensitive against the canonical UPPER index).
    upper = raw.upper()
    if upper in label_index:
        matched.add(upper)
    else:
        for label in label_index:
            if label.upper() == upper:
                matched.add(label)
                break

    # 2. Canonical membership label (handles name / NAME@DOMAIN / DOMAIN\name).
    if not matched:
        canonical = _canonical_membership_label_full(domain, raw)
        if canonical and canonical in label_index:
            matched.add(canonical)
        elif canonical:
            for label in label_index:
                if label.upper() == canonical.upper():
                    matched.add(label)
                    break

        # 3. Group-membership index fallback — a group known to the membership
        #    snapshot whose graph label form is not a direct index entry.
        if not matched and canonical:
            snapshot = _load_membership_snapshot(shell, domain)
            try:
                user_members, computer_members, _ = (
                    attack_paths_core.build_group_member_index(snapshot, domain)
                )
            except Exception:  # noqa: BLE001 — best-effort fallback tier
                user_members, computer_members = {}, {}
            group_labels = set(user_members) | set(computer_members)
            # Sorted: a case-insensitive first-match must not pick in set order.
            for group_label in sorted(group_labels):
                if group_label.upper() == canonical.upper():
                    matched.add(group_label)
                    break

    if not matched:
        return ()

    # Widen to every SID-twin so a group present under both a SID-keyed and a
    # name-keyed label is OR-matched (the top correctness risk).
    widened: set[str] = set(matched)
    for label in list(matched):
        widened |= _labels_sharing_object_ids(
            _object_ids_for_label(label, label_index), label_index
        )

    return tuple(sorted(widened))


def _diagnose_zero_domain_paths(
    shell: object,
    domain: str,
    *,
    scope_norm: str,
    username: str | None,
    principals: list[str] | None,
    max_depth: int,
) -> None:
    """Explain why domain-mode returned zero paths.

    Inspects the persisted graph and reports the most likely break point in the
    kill chain so the operator does not have to reverse-engineer empty output.
    """
    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001
        print_warning(
            f"[attack_paths] no paths found in domain mode and graph could not be loaded: {exc}"
        )
        return

    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []

    domain_node_ids = {
        node_id
        for node_id, node in nodes.items()
        if isinstance(node, dict) and _node_is_domain(node)
    }
    tier0_node_ids = {
        node_id
        for node_id, node in nodes.items()
        if isinstance(node, dict) and _node_is_tier0(node)
    }

    dcsync_to_domain = 0
    actionable_to_domain = 0
    actionable_to_domain_relations: dict[str, int] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        to_id = str(edge.get("to") or "").strip()
        if to_id not in domain_node_ids:
            continue
        relation = str(edge.get("relation") or "").strip()
        relation_lc = relation.lower()
        if not _relation_is_actionable_for_source_filter(relation_lc):
            continue
        actionable_to_domain += 1
        actionable_to_domain_relations[relation] = (
            actionable_to_domain_relations.get(relation, 0) + 1
        )
        if relation_lc == "dcsync":
            dcsync_to_domain += 1

    maintenance = (
        graph.get("maintenance") if isinstance(graph.get("maintenance"), dict) else {}
    )
    pruned = int(maintenance.get("tier0_source_attack_edges_pruned") or 0)
    skip_summary = (
        maintenance.get("tier0_source_attack_edge_skips")
        if isinstance(maintenance.get("tier0_source_attack_edge_skips"), dict)
        else {}
    )
    skipped_total = int(skip_summary.get("total") or 0)

    marked_domain = mark_sensitive(domain, "domain")
    print_warning(f"[attack_paths] domain mode returned 0 paths for {marked_domain}")
    print_info(
        "[attack_paths] graph snapshot: "
        f"nodes={len(nodes)} edges={len(edges)} "
        f"domain_nodes={len(domain_node_ids)} tier0_nodes={len(tier0_node_ids)}"
    )
    print_info(
        "[attack_paths] kill-chain terminal edges to Domain: "
        f"actionable={actionable_to_domain} (DCSync={dcsync_to_domain})"
    )
    if actionable_to_domain_relations:
        breakdown = ", ".join(
            f"{rel}={count}"
            for rel, count in sorted(
                actionable_to_domain_relations.items(), key=lambda item: -item[1]
            )
        )
        print_info(f"[attack_paths] terminal-edge relation breakdown: {breakdown}")
    if pruned or skipped_total:
        print_warning(
            "[attack_paths] tier0-source filter activity: "
            f"persisted-edges-pruned={pruned} upsert-skips={skipped_total} "
            "(should be 0 for edges targeting the Domain object)"
        )

    if not domain_node_ids:
        print_error(
            "[attack_paths] no Domain-kind node found in graph — collector did not "
            "ingest the domain object. Re-run the domain collection."
        )
        return
    if actionable_to_domain == 0:
        print_error(
            "[attack_paths] no actionable edge terminates at the Domain node. "
            "Either no principal holds replication rights (DCSync, GenericAll on "
            "Domain) or the collector did not parse them. Inspect ACLs on the "
            "domain object and confirm GetChanges/GetChangesAll were collected."
        )
        return

    # We do reach the Domain via at least one edge — the break must be earlier.
    try:
        fallback = attack_graph_core.compute_maximal_attack_paths(
            graph,
            max_depth=max_depth,
            target="highvalue",
            terminal_mode="tier0",
        )
    except Exception as exc:  # noqa: BLE001
        print_warning(
            f"[attack_paths] tier0 fallback compute failed during diagnosis: {exc}"
        )
        return

    print_info(
        "[attack_paths] tier0-mode fallback would have produced "
        f"{len(fallback)} path(s). The break is between tier-0 and Domain — "
        "a tier-0 principal with kill-chain reach exists but is not connected "
        "to the Domain via an actionable edge."
    )

    if scope_norm == "user" and username:
        print_info(
            f"[attack_paths] scope=user username={mark_sensitive(username, 'user')}"
        )
    if scope_norm == "principals" and principals:
        sample = ", ".join(mark_sensitive(str(p or ""), "user") for p in principals[:5])
        print_info(f"[attack_paths] scope=principals sample=[{sample}]")


def _compute_attack_path_summaries_inner(
    shell: object,
    domain: str,
    *,
    scope_norm: str,
    engine: str,
    username: str | None,
    principals: list[str] | None,
    max_depth: int,
    enumeration_cap: int | None,
    target: str,
    target_mode: str,
    summary_filters: AttackPathSummaryFilters | None,
    membership_sample_max: int,
    no_cache: bool,
    display_friendly: bool | None = None,
    keep_longest: bool = False,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Inner implementation of compute_attack_path_summaries, engine-dispatched."""
    # Pre-discovery beacon: emit the base graph size + memory situation BEFORE
    # any engine's DFS runs, so a run that OOM-kills DURING discovery (a SIGKILL,
    # which skips the atexit telemetry drain) still leaves a diagnosable record.
    # Best-effort and synchronously flushed inside the helper.
    _emit_attack_path_discovery_started(
        shell,
        domain,
        scope=scope_norm,
        target=target,
        target_mode=target_mode,
    )

    # Stage A of the memory gate — project the graph-resident term BEFORE any DFS
    # runs. This is the only memory signal available pre-DFS; when the graph alone
    # would cross the ceiling, warn (interactive) or block cleanly (non-interactive)
    # now, so the resize-and-re-run remedy surfaces before an hour of DFS. The
    # size read is best-effort; a declared abort propagates to the public entry.
    _stage_a_nodes_count = 0
    _stage_a_edges_count = 0
    _stage_a_graph: Any = None
    _stage_a_nodes: Any = None
    _stage_a_edges: Any = None
    try:
        _stage_a_graph = load_attack_graph(shell, domain)
        _stage_a_nodes = (
            _stage_a_graph.get("nodes") if isinstance(_stage_a_graph, dict) else None
        )
        _stage_a_edges = (
            _stage_a_graph.get("edges") if isinstance(_stage_a_graph, dict) else None
        )
        _stage_a_nodes_count = (
            len(_stage_a_nodes) if isinstance(_stage_a_nodes, (list, dict)) else 0
        )
        _stage_a_edges_count = (
            len(_stage_a_edges) if isinstance(_stage_a_edges, (list, dict)) else 0
        )
    except Exception:  # noqa: BLE001 — the graph-size read is best-effort.
        _stage_a_nodes_count = 0
        _stage_a_edges_count = 0

    # Pre-DFS hybrid switch: run the cheap explosion predictor over the base
    # graph BEFORE the all-simple-paths DFS runs. A dense hub-mesh graph routes to
    # the BOUNDED per-terminal fallback engine here, so it never pays the ~2M-state
    # DFS abort cost. The routing uses the REACHABILITY-aware predictor
    # (:func:`predicts_explosion_reachable`): it counts a control mega-hub only when
    # an owned/start principal of THIS scope can actually reach it, so a mega-hub no
    # path traverses (an escalation group with no members, a frontier-stopped
    # Exchange mesh) no longer forces the bounded engine on a domain the full DFS
    # would complete. For domain scope the start set is ``None`` (all principals),
    # which falls back to the raw structural count — byte-identical to the previous
    # routing. Completing graphs on the byte-identity battery (Essos/Forest/
    # Blackfield) carry no mega-hub at all, so the DFS path stays byte-identical.
    # When the predictor fires we ALSO skip the size-linear pre-gate: the fallback
    # is bounded, so the DFS-oriented pre-gate would only abort a run it can
    # complete.
    if not force_perterminal and isinstance(_stage_a_graph, dict):
        _start_node_ids = _resolve_scope_start_node_ids(
            shell,
            domain,
            scope_norm=scope_norm,
            username=username,
            principals=principals,
            graph=_stage_a_graph,
        )
        # Routed through the SHARED fallback decision so the REPL, the service
        # wrappers and the web CTEM cannot answer "which engine" differently. The
        # start set is passed VERBATIM (``None`` for domain scope here), so the
        # routing is byte-identical to before the convergence. KNOWN remaining
        # divergence: the primitive DERIVES the domain-scope source set instead of
        # passing ``None``, which makes its predicate strictly less trigger-happy.
        # Aligning this seam to that is a routing change (it moves a domain from
        # the bounded engine to the full DFS) and therefore needs its own
        # before/after path-set validation, so it is deliberately not done here.
        _predicted_explosion = attack_paths_core.proactive_fallback_predicted(
            _stage_a_graph, scope=scope_norm, start_node_ids=_start_node_ids
        )
        if _predicted_explosion:
            force_perterminal = True
            _record_attack_path_engine_used(
                shell, engine="fallback", reason="predicted_explosion"
            )

    if not force_perterminal:
        _record_attack_path_engine_used(shell, engine="dfs", reason=None)
        # A declared abort from here propagates to get_attack_path_summaries, which
        # records the coverage declaration — do NOT wrap this in a swallowing except.
        # Skipped for the bounded fallback (the size-linear DFS pre-gate does not
        # apply to it).
        _gate_attack_path_memory_pre_dfs(_stage_a_nodes_count, _stage_a_edges_count)

    # Release this frame's references to the loaded graph before the compute
    # runs: the compute loads it again through the same memo, and a reload (a
    # ``no_cache`` purge, a new store generation) must replace the graph, not
    # sit beside a second copy this frame kept alive for the whole compute.
    _stage_a_graph = _stage_a_nodes = _stage_a_edges = None

    allow_owned_terminal_target = bool(
        isinstance(summary_filters, AttackPathSummaryFilters)
        and summary_filters.target_labels
    )
    if engine == "rustworkx":
        return _apply_attack_path_summary_filters(
            _compute_rustworkx_display_paths(
                shell,
                domain,
                scope=scope_norm,
                username=username,
                principals=list(principals or []),
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                target_mode=target_mode,
                membership_sample_max=membership_sample_max,
                keep_longest=keep_longest,
            ),
            filters=summary_filters,
        )

    _local_t0 = time.perf_counter()
    local_result: list[dict[str, Any]]
    if scope_norm == "domain":
        local_result = compute_display_paths_for_domain(
            shell,
            domain,
            max_depth=max_depth,
            enumeration_cap=enumeration_cap,
            target=target,
            target_mode=target_mode,
            no_cache=no_cache,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            keep_longest=keep_longest,
            force_perterminal=force_perterminal,
        )
    elif scope_norm == "user":
        if not str(username or "").strip():
            return []
        local_result = compute_display_paths_for_user(
            shell,
            domain,
            username=str(username or "").strip(),
            max_depth=max_depth,
            enumeration_cap=enumeration_cap,
            target=target,
            target_mode=target_mode,
            no_cache=no_cache,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            force_perterminal=force_perterminal,
        )
    elif scope_norm == "owned":
        local_result = compute_display_paths_for_owned_users(
            shell,
            domain,
            max_depth=max_depth,
            enumeration_cap=enumeration_cap,
            target=target,
            target_mode=target_mode,
            no_cache=no_cache,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            force_perterminal=force_perterminal,
        )
    elif scope_norm == "principals":
        normalized_principals = [
            str(principal or "").strip()
            for principal in (principals or [])
            if str(principal or "").strip()
        ]
        if not normalized_principals:
            return []
        local_result = compute_display_paths_for_principals(
            shell,
            domain,
            principals=normalized_principals,
            max_depth=max_depth,
            enumeration_cap=enumeration_cap,
            target=target,
            membership_sample_max=membership_sample_max,
            target_mode=target_mode,
            no_cache=no_cache,
            allow_owned_terminal_target=allow_owned_terminal_target,
            display_friendly=display_friendly,
            force_perterminal=force_perterminal,
        )
    else:
        raise ValueError(f"Unsupported attack path summary scope: {scope_norm!r}")
    print_info_debug(
        f"[engine={_effective_engine_label(shell, force_perterminal)}] {len(local_result)} path(s) in {time.perf_counter() - _local_t0:.2f}s"
    )
    if not local_result and str(target_mode or "").strip().lower() == "domain":
        _diagnose_zero_domain_paths(
            shell,
            domain,
            scope_norm=scope_norm,
            username=username,
            principals=principals,
            max_depth=max_depth,
        )
    filtered_result = _apply_attack_path_summary_filters(
        local_result,
        filters=summary_filters,
    )
    if scope_norm == "domain":
        # Axis-D story-level DISPLAY fold: collapse routes that reach the SAME
        # terminal via the SAME edge sequence but start from DIFFERENT origin
        # principals into ONE row carrying the N origins in ``origin_alternatives``
        # (attack_graph_core.fold_origin_stories). Applied HERE, on the domain
        # display LISTING only — the KPI/exposure source
        # (``compute_report_attack_paths``) never routes through
        # ``get_attack_path_summaries``, so the exposure counts stay
        # origin-sensitive (guardrail #1). It is a no-op when a domain has no origin
        # fan-out, so the byte-identity snapshot (Essos/Forest/Blackfield) is
        # preserved by construction. Report/web rendering of the folded rows is a
        # tracked follow-up (see the Axis-D spec).
        filtered_result = attack_graph_core.fold_origin_stories(filtered_result)
    return filtered_result


def _derive_display_status_from_steps(steps: list[dict[str, Any]]) -> str:
    """Derive a path's display status from its per-step statuses.

    SSOT — the logic (including the ``partial`` signal, doctrine-status
    precedence, and the support-registry fallback) is maintained ONCE in
    :func:`adscan_internal.services.attack_paths_core._derive_display_status_from_steps`.
    This module previously carried a byte-drifting duplicate; it now delegates so
    both display pipelines classify identically.
    """
    return attack_paths_core._derive_display_status_from_steps(steps)  # noqa: SLF001


def _strip_leading_relations(
    record: dict[str, Any],
    *,
    relations_to_strip: set[str],
) -> tuple[dict[str, Any], int]:
    """Return a copy of record with a leading relation prefix stripped.

    This is primarily used to collapse runtime `MemberOf` expansions when
    listing owned/principal paths: different users may share the same "core"
    escalation (e.g. Domain Users -> NoPac -> Domain).
    """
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


def compute_display_paths_for_principals(
    shell: object,
    domain: str,
    *,
    principals: list[str],
    max_depth: int,
    max_paths: int | None = None,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    membership_sample_max: int = 3,
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute the principals-scope listing; ``max_paths`` keeps its top N routes.

    ``max_paths`` is applied to the FINAL listing (:func:`_apply_listing_cap`);
    ``enumeration_cap`` is the separate, declared resource bound on discovery.
    See :func:`_compute_display_paths_for_principals_impl` for the computation.
    """
    if _graph_unavailable_gate(shell, domain, scope="principals"):
        return []
    records = _compute_display_paths_for_principals_impl(
        shell,
        domain,
        principals=principals,
        max_depth=max_depth,
        enumeration_cap=enumeration_cap,
        target=target,
        membership_sample_max=membership_sample_max,
        target_mode=target_mode,
        no_cache=no_cache,
        allow_owned_terminal_target=allow_owned_terminal_target,
        display_friendly=display_friendly,
        force_perterminal=force_perterminal,
    )
    return _apply_listing_cap(records, max_paths)


def _compute_display_paths_for_principals_impl(
    shell: object,
    domain: str,
    *,
    principals: list[str],
    max_depth: int,
    enumeration_cap: int | None = None,
    target: str = "highvalue",
    membership_sample_max: int = 3,
    target_mode: str = "object",
    no_cache: bool = False,
    allow_owned_terminal_target: bool = False,
    display_friendly: bool | None = None,
    force_perterminal: bool = False,
) -> list[dict[str, Any]]:
    """Compute maximal dynamic paths for a list of user principals.

    This is used to implement `attack_paths <domain> owned` without spamming one
    identical membership-originating path per owned user.
    """
    _reset_attack_path_coverage_status_line(shell)
    started_at = time.monotonic()
    # no_cache is a HARD reset, not a skip-read: wipe every stale cache for the
    # domain so a later no_cache=False reader (the report/KPI stamp seam) also
    # recomputes fresh. Gated on not-force_perterminal so the internal bounded
    # memory-abort recovery (which re-enters with no_cache=True) does not wipe a
    # sibling scope's caches mid-recovery.
    if no_cache and not force_perterminal:
        _purge_attack_path_caches_for_domain(shell, domain)
    effective_depth = _effective_max_depth(max_depth, scope="principals", target=target)
    print_info_debug(
        f"[local-pipeline] effective_depth={effective_depth} (requested={max_depth} scope='principals' target={target!r})"
    )
    normalized_principals = [str(p or "").strip().lower() for p in principals]
    normalized_principals = [p for p in normalized_principals if p]
    if not normalized_principals:
        _log_attack_path_compute_timing(
            domain=domain,
            scope="principals",
            elapsed_seconds=max(0.0, time.monotonic() - started_at),
            path_count=0,
            max_depth=effective_depth,
            target=target,
            target_mode=target_mode,
        )
        return []

    unique_principals = sorted(set(normalized_principals))
    principals_key = tuple(unique_principals)
    cache_key = _attack_paths_cache_base_key(
        shell,
        domain,
        scope="principals",
        params=(
            principals_key,
            int(effective_depth),
            enumeration_cap,
            target,
            int(membership_sample_max),
            str(target_mode or "object").strip().lower(),
            bool(force_perterminal),
        ),
    )
    cached = _attack_paths_cache_get(
        cache_key, domain=domain, scope="principals", no_cache=no_cache, shell=shell
    )
    if cached is not None:
        cached = _filter_zero_length_display_paths(
            cached, domain=domain, scope="principals"
        )
        cached = _apply_affected_user_metadata(shell, domain, cached)
        _log_attack_path_compute_timing(
            domain=domain,
            scope="principals",
            elapsed_seconds=max(0.0, time.monotonic() - started_at),
            path_count=len(cached),
            max_depth=effective_depth,
            target=target,
            target_mode=target_mode,
        )
        return cached

    snapshot = _load_membership_snapshot(shell, domain)
    snapshot_user_to_groups = (
        snapshot.get("user_to_groups") if isinstance(snapshot, dict) else None
    )
    snapshot_user_keys: set[str] = set()
    if isinstance(snapshot_user_to_groups, dict):
        for principal_label in snapshot_user_to_groups.keys():
            normalized = _normalize_account(str(principal_label or ""))
            if normalized:
                snapshot_user_keys.add(normalized)

    principal_coverage_keys = [
        _normalize_account(principal) or principal for principal in unique_principals
    ]
    covered_by_snapshot = (
        sum(
            1
            for principal_key in principal_coverage_keys
            if principal_key in snapshot_user_keys
        )
        if snapshot_user_keys
        else 0
    )
    snapshot_coverage_ratio = (
        covered_by_snapshot / len(unique_principals) if unique_principals else 0.0
    )

    base_graph = _load_attack_graph_for_paths(shell, domain)
    if not force_perterminal:
        # Proactive explosion routing for the DIRECT callers of this compute (see
        # ``compute_display_paths_for_domain``). Every listed principal that
        # resolves to a node seeds the reachability walk.
        _principal_start_ids: set[str] = set()
        for _principal_label in unique_principals:
            _principal_node_id = _find_node_id_by_label(base_graph, _principal_label)
            if _principal_node_id:
                _principal_start_ids.add(_principal_node_id)
        if _service_scope_predicts_explosion(shell, base_graph, _principal_start_ids):
            _routed_records = compute_display_paths_for_principals(
                shell,
                domain,
                principals=principals,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                membership_sample_max=membership_sample_max,
                target_mode=target_mode,
                no_cache=no_cache,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                force_perterminal=True,
            )
            _cache_routed_result_under_outer_key(
                cache_key,
                _routed_records,
                domain=domain,
                scope="principals",
                started_at=started_at,
                shell=shell,
                no_cache=no_cache,
            )
            return _routed_records
    materialized_artifacts = _load_or_build_materialized_attack_path_artifacts(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
    )
    prepared_graph = _load_or_build_prepared_runtime_graph(
        shell,
        domain=domain,
        base_graph=base_graph,
        snapshot=snapshot,
        expand_terminal_memberships=attack_path_expand_terminal_memberships(),
        materialized_artifacts=materialized_artifacts,
    )
    runtime_graph: dict[str, Any] = dict(prepared_graph)
    runtime_graph["nodes"] = dict(
        prepared_graph.get("nodes")
        if isinstance(prepared_graph.get("nodes"), dict)
        else {}
    )
    runtime_graph["edges"] = list(
        prepared_graph.get("edges")
        if isinstance(prepared_graph.get("edges"), list)
        else []
    )
    # Coverage-first default: keep BloodHound resolution unless an operator
    # explicitly enables synthetic batch mode for performance experiments.
    resolve_via_bloodhound = True
    if _ATTACK_PATH_ENABLE_SYNTHETIC_PRINCIPAL_BATCH and (
        _ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX > 0
        and len(unique_principals) > _ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX
    ):
        if (
            snapshot_user_keys
            and snapshot_coverage_ratio
            >= _ATTACK_PATH_PRINCIPAL_SYNTHETIC_MIN_SNAPSHOT_COVERAGE
        ):
            resolve_via_bloodhound = False
            marked_domain = mark_sensitive(domain, "domain")
            print_info_debug(
                "[attack_paths] synthetic batch mode enabled for principal resolution: "
                f"domain={marked_domain} principals={len(unique_principals)} "
                f"threshold={_ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX} "
                f"snapshot_coverage={snapshot_coverage_ratio:.2%}"
            )
        else:
            marked_domain = mark_sensitive(domain, "domain")
            print_info_debug(
                "[attack_paths] synthetic batch mode requested but not used "
                "(coverage guard): "
                f"domain={marked_domain} principals={len(unique_principals)} "
                f"threshold={_ATTACK_PATH_PRINCIPAL_BH_RESOLVE_MAX} "
                f"snapshot_coverage={snapshot_coverage_ratio:.2%} "
                f"required={_ATTACK_PATH_PRINCIPAL_SYNTHETIC_MIN_SNAPSHOT_COVERAGE:.2%}"
            )
    elif not _ATTACK_PATH_ENABLE_SYNTHETIC_PRINCIPAL_BATCH:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            "[attack_paths] coverage-first mode active: "
            f"domain={marked_domain} principal resolution via BloodHound"
        )
    principal_node_ids: set[str] = set()
    for username in unique_principals:
        if not _find_node_id_by_label(runtime_graph, username):
            if resolve_via_bloodhound:
                ensure_user_node_for_domain(
                    shell, domain, runtime_graph, username=str(username or "").strip()
                )
            else:
                _ensure_user_node_for_domain_synthetic(
                    domain,
                    runtime_graph,
                    username=str(username or "").strip(),
                )
        principal_id = _find_node_id_by_label(runtime_graph, username)
        if principal_id:
            principal_node_ids.add(principal_id)

    _stitch_principal_memberships_for_runtime_paths(
        shell,
        domain=domain,
        runtime_graph=runtime_graph,
        principal_node_ids=principal_node_ids,
        snapshot=snapshot,
        scope="principals",
        materialized_artifacts=materialized_artifacts,
    )
    # The full attempt is a function CALL: what it builds dies with its frame
    # before a stop is recovered (``_attempt_or_abort``).
    def _full_attempt() -> tuple[Any, ...]:
        _dfs_t0 = time.monotonic()
        with attack_paths_core.track_enumeration_truncation() as _enumeration:
            records = _sort_display_paths(
                attack_paths_core.compute_display_paths_for_principals(
                    runtime_graph,
                    domain=domain,
                    snapshot=snapshot,
                    principals=unique_principals,
                    max_depth=effective_depth,
                    enumeration_cap=enumeration_cap,
                    target=target,
                    membership_sample_max=membership_sample_max,
                    target_mode=target_mode,
                    filter_shortest_paths=False,
                    force_perterminal=force_perterminal,
                )
            )
        _dfs_elapsed = time.monotonic() - _dfs_t0
        print_info_debug(
            f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s ({len(records)} raw paths, scope=principals)"
        )
        _note_enumeration_cap_reached(
            _enumeration.truncated, enumeration_cap, domain=domain, scope="principals"
        )
        records = _filter_zero_length_display_paths(
            records, domain=domain, scope="principals"
        )
        records = _apply_local_postprocessing_pipeline(
            records,
            shell=shell,
            domain=domain,
            scope="principals",
            target=target,
            snapshot=snapshot,
            principal_count=len(unique_principals),
            owned_labels=frozenset(_normalize_account(p) for p in unique_principals),
            allow_owned_terminal_target=allow_owned_terminal_target,
            target_mode=target_mode,
            display_friendly=display_friendly,
            runtime_graph=runtime_graph,
        )
        return records, _dfs_elapsed

    _attempt_result, _abort = _attempt_or_abort(_full_attempt)
    if _abort is not None:
        # The memory gate stopped discovery cleanly (mid-DFS or in the O(N²)
        # post-DFS projection). Mirror the domain-scope self-recovery so the
        # bounded result is CACHED under this function's outer (force_perterminal
        # =False) key — otherwise every caller (owned scope delegates here) re-runs
        # the aborting full DFS. ``force_perterminal`` already set means THIS run was
        # the bounded fallback; re-raise so the shared helper degrades to empty.
        if force_perterminal:
            raise _abort

        def _recompute_bounded_principals() -> list[dict[str, Any]]:
            return compute_display_paths_for_principals(
                shell,
                domain,
                principals=principals,
                max_depth=max_depth,
                enumeration_cap=enumeration_cap,
                target=target,
                membership_sample_max=membership_sample_max,
                target_mode=target_mode,
                # Freshness: never serve/store a cached DFS result for the bounded
                # re-run; the recovered RESULT is cached under the outer key below.
                no_cache=True,
                allow_owned_terminal_target=allow_owned_terminal_target,
                display_friendly=display_friendly,
                force_perterminal=True,
            )

        return _recover_from_memory_abort(
            shell,
            domain,
            _abort,
            recompute_bounded=_recompute_bounded_principals,
            cache_key=cache_key,
            scope="principals",
            no_cache=no_cache,
        )
    records, _dfs_elapsed = _attempt_result
    _total_elapsed = max(0.0, time.monotonic() - started_at)
    print_info_debug(
        f"[engine={_engine_label(force_perterminal)}] dfs={_dfs_elapsed:.3f}s | post={max(0.0, _total_elapsed - _dfs_elapsed):.3f}s"
        f" | total={_total_elapsed:.3f}s ({len(records)} paths, scope=principals)"
    )
    _log_attack_path_compute_timing(
        domain=domain,
        scope="principals",
        elapsed_seconds=_total_elapsed,
        path_count=len(records),
        max_depth=effective_depth,
        target=target,
        target_mode=target_mode,
    )
    _attack_paths_cache_put(
        cache_key,
        records,
        domain=domain,
        scope="principals",
        compute_seconds=_total_elapsed,
        shell=shell,
        no_cache=no_cache,
    )
    return records
