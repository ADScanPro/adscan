"""CLI helpers for BloodHound-related commands.

This module handles ACE enumeration and other BloodHound operations.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.scan_policy import settings as policy_settings

from typing import TYPE_CHECKING, Any, Protocol
from collections import defaultdict
import os
import sys
import re
import time
from datetime import datetime, timezone

from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.box import ROUNDED, SIMPLE
from rich.console import Group
from rich.text import Text
from rich.panel import Panel

from adscan_core.theme import (
    ADSCAN_PRIMARY,
    COLOR_AMBER,
    COLOR_CRIMSON,
    COLOR_MUTED,
    COLOR_SAGE,
    COLOR_STEEL,
)

from adscan_internal import (
    print_error,
    print_exception,
    print_info,
    print_info_debug,
    print_info_table,
    print_info_list,
    print_info_verbose,
    print_success,
    print_success_verbose,
    print_warning,
    telemetry,
)
from adscan_internal.cli.ci_events import emit_event
from adscan_internal.cli.compromise_render import (
    render_kpi_panel,
    render_tiering_legend,
)
from adscan_internal.reporting_compat import handle_optional_report_service_exception
from adscan_internal.rich_output import mark_sensitive, print_panel, strip_sensitive_markers
from adscan_core.output._state import _get_console
from adscan_internal.services.directory_change_consent import (
    CHANGE_CLASS_ACCOUNT_ENABLED,
    confirm_directory_change,
)
from adscan_internal.services.high_value import (
    UserRiskFlags,
    classify_users_tier0_high_value,
    normalize_samaccountname,
)
from adscan_internal.services.identity_risk_service import (
    build_identity_risk_snapshot,
    CONTROL_EXPOSURE_IDENTITIES_FILENAME,
    DIRECT_DOMAIN_CONTROL_IDENTITIES_FILENAME,
    DOMAIN_COMPROMISE_ENABLERS_FILENAME,
    HIGH_IMPACT_PRIVILEGES_FILENAME,
    get_identity_risk_record,
    load_or_build_identity_risk_snapshot,
)
from adscan_internal.services.adcs_path_display import (
    resolve_adcs_display_target,
)
from adscan_internal.services.adcs_target_filter import (
    domain_has_adcs_for_attack_steps,
    path_contains_adcs_dependent_node,
)
from adscan_internal.services.attack_graph_service import (
    ATTACK_PATHS_MAX_DEPTH_USER,
    load_attack_graph,
)
from adscan_internal.services.attack_step_support_registry import (
    describe_search_mode_label,
)
from adscan_internal.workspaces import (
    domain_relpath,
    domain_subpath,
    resolve_workspace_cwd,
    write_json_file,
)

if TYPE_CHECKING:
    from adscan_internal.services.attack_path_progress import (
        AttackPathComputeProgress,
    )
    from adscan_internal.services.attack_path_counts import PathHeadline


# Compute-time path cap for `attack_paths` UX.
# Set to `None` (default) for unlimited path computation, or to a positive int.
ATTACK_PATHS_COMPUTE_DEFAULT_MAX: int | None = None


def _get_attack_paths_step_sample_limit() -> int:
    """Return maximum number of attack-step samples to print per discovery step."""
    raw = os.getenv("ADSCAN_ATTACK_PATHS_STEP_SAMPLE_LIMIT", "20")
    try:
        limit = int(raw)
    except (TypeError, ValueError):
        limit = 20
    return max(0, min(limit, 200))


def _get_attack_paths_step_show_samples() -> bool:
    """Return whether to show sampled steps (capped) to the user."""
    raw = os.getenv("ADSCAN_ATTACK_PATHS_STEP_SHOW_SAMPLES", "1").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _get_acl_sanitization_threshold() -> int:
    """Return the ACL per-source threshold above which sanitization is applied."""
    raw = os.getenv("ADSCAN_ATTACK_PATHS_ACL_SANITIZE_THRESHOLD", "100")
    try:
        threshold = int(raw)
    except (TypeError, ValueError):
        threshold = 100
    return max(0, threshold)


def _get_acl_sanitization_depth() -> int:
    """Return the bounded DFS depth used for noisy ACL source sanitization."""
    raw = os.getenv("ADSCAN_ATTACK_PATHS_ACL_SANITIZE_DEPTH", "5")
    try:
        depth = int(raw)
    except (TypeError, ValueError):
        depth = 5
    return max(1, min(depth, 12))


def _bloodhound_node_display_label(node: object) -> str:
    """Return a stable human-readable label for a BloodHound node payload."""
    if not isinstance(node, dict):
        return str(node or "").strip()
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    name = (
        props.get("name")
        or props.get("samaccountname")
        or props.get("samAccountName")
        or node.get("name")
        or node.get("samaccountname")
        or node.get("samAccountName")
        or node.get("label")
        or node.get("objectId")
        or ""
    )
    return str(name or "").strip()


def _bloodhound_node_primary_kind(node: object) -> str:
    """Return the primary BloodHound kind for one node payload."""
    if not isinstance(node, dict):
        return ""
    kind = node.get("kind") or node.get("labels") or node.get("type")
    if isinstance(kind, list) and kind:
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
            entry_text = str(entry or "").strip()
            if entry_text in preferred:
                return entry_text
        return str(kind[0] or "").strip()
    if isinstance(kind, str):
        return kind.strip()
    properties = node.get("properties")
    if isinstance(properties, dict):
        fallback = properties.get("type") or properties.get("objecttype")
        if isinstance(fallback, str):
            return fallback.strip()
    return ""


def _write_acl_object_control_coverage_sidecar(
    shell: BloodHoundShell,
    *,
    domain: str,
    valid_entries: list[dict[str, Any]],
    direct_entries: list[dict[str, Any]],
    promoted_entries: list[dict[str, Any]],
) -> dict[str, Any]:
    """Persist compact object-control coverage derived from raw ACL inventory."""
    from adscan_internal.services.attack_graph_service import _node_id
    from adscan_internal.workspaces import write_json_file

    direct_signatures: set[tuple[str, str, str]] = set()
    promoted_signatures: set[tuple[str, str, str]] = set()
    for entry in direct_entries:
        nodes = entry.get("nodes") or []
        rels = entry.get("rels") or []
        if len(nodes) < 2 or not rels:
            continue
        if not isinstance(nodes[0], dict) or not isinstance(nodes[1], dict):
            continue
        direct_signatures.add(
            (
                _node_id(nodes[0]),
                _node_id(nodes[1]),
                str(rels[0] or "").strip().lower(),
            )
        )
    for entry in promoted_entries:
        nodes = entry.get("nodes") or []
        rels = entry.get("rels") or []
        if len(nodes) < 2 or not rels:
            continue
        if not isinstance(nodes[0], dict) or not isinstance(nodes[1], dict):
            continue
        promoted_signatures.add(
            (
                _node_id(nodes[0]),
                _node_id(nodes[1]),
                str(rels[0] or "").strip().lower(),
            )
        )

    coverage_records: list[dict[str, Any]] = []
    seen_records: set[tuple[str, str, str]] = set()
    summary = {
        "records_total": 0,
        "retained_direct": 0,
        "retained_promoted": 0,
        "dropped": 0,
    }

    for entry in valid_entries:
        nodes = entry.get("nodes") or []
        rels = entry.get("rels") or []
        if len(nodes) < 2 or not rels:
            continue
        if not isinstance(nodes[0], dict) or not isinstance(nodes[1], dict):
            continue
        relation = str(rels[0] or "").strip()
        relation_norm = relation.lower()
        if relation_norm not in {"genericall", "genericwrite"}:
            continue
        target_kind = _bloodhound_node_primary_kind(nodes[1])
        if target_kind.lower() != "user":
            continue
        source_id = _node_id(nodes[0])
        target_id = _node_id(nodes[1])
        if not source_id or not target_id:
            continue
        signature = (source_id, target_id, relation_norm)
        if signature in seen_records:
            continue
        seen_records.add(signature)
        if signature in direct_signatures:
            disposition = "retained_direct"
        elif signature in promoted_signatures:
            disposition = "retained_promoted"
        else:
            disposition = "dropped"
        summary["records_total"] += 1
        summary[disposition] += 1
        coverage_records.append(
            {
                "source_id": source_id,
                "source_graph_id": source_id,
                "source_object_id": str(
                    nodes[0].get("objectId")
                    or (
                        nodes[0].get("properties")
                        if isinstance(nodes[0].get("properties"), dict)
                        else {}
                    ).get("objectid")
                    or ""
                ).strip(),
                "source": _bloodhound_node_display_label(nodes[0]),
                "target_id": target_id,
                "target_graph_id": target_id,
                "target_object_id": str(
                    nodes[1].get("objectId")
                    or (
                        nodes[1].get("properties")
                        if isinstance(nodes[1].get("properties"), dict)
                        else {}
                    ).get("objectid")
                    or ""
                ).strip(),
                "target": _bloodhound_node_display_label(nodes[1]),
                "relation": relation,
                "target_kind": target_kind,
                "disposition": disposition,
            }
        )

    payload = {
        "schema_version": "acl-object-control-coverage-1.1",
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "coverage": coverage_records,
        "summary": summary,
    }
    output_path = domain_subpath(
        shell._get_workspace_cwd(),
        shell.domains_dir,
        domain,
        "BH",
        "acl_object_control_coverage.json",
    )
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    write_json_file(output_path, payload)
    print_info_debug(
        "[bloodhound] ACL object-control coverage: "
        f"total={summary['records_total']} "
        f"retained_direct={summary['retained_direct']} "
        f"retained_promoted={summary['retained_promoted']} "
        f"dropped={summary['dropped']} "
        f"path={mark_sensitive(output_path, 'path')}"
    )
    return payload


def _sanitize_acl_paths_for_attack_graph(
    shell: BloodHoundShell,
    *,
    domain: str,
    graph: dict[str, Any],
    raw_paths: list[dict[str, Any]],
    max_depth: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return ACL edges to persist after per-source noise sanitization.

    Strategy:
    - Sources with fewer than ``X`` ACL edges are persisted directly.
    - Sources with ``>= X`` ACL edges are only persisted when one of their ACL
      edges participates in a bounded high-value path on an in-memory runtime
      graph that includes all ACL candidates plus the already-built graph.
    """
    from adscan_internal.services import attack_graph_core
    from adscan_internal.services.attack_graph_service import (  # local import avoids cycle
        _node_id,
        add_bloodhound_path_edges,
    )

    threshold = _get_acl_sanitization_threshold()
    sanitize_depth = max(max_depth, _get_acl_sanitization_depth())

    valid_entries: list[dict[str, Any]] = []
    source_to_entries: dict[str, list[dict[str, Any]]] = defaultdict(list)
    source_to_label: dict[str, str] = {}
    has_adcs: bool | None = None
    adcs_filtered_rows = 0
    adcs_filtered_samples: list[dict[str, str]] = []

    for entry in raw_paths:
        if not isinstance(entry, dict):
            continue
        nodes = entry.get("nodes") or []
        rels = entry.get("rels") or []
        if not isinstance(nodes, list) or not isinstance(rels, list):
            continue
        if len(nodes) < 2 or not rels:
            continue
        if not isinstance(nodes[0], dict) or not isinstance(nodes[1], dict):
            continue
        target_label = _bloodhound_node_display_label(nodes[1])
        if path_contains_adcs_dependent_node(nodes, domain, skip_first=True):
            if has_adcs is None:
                has_adcs = domain_has_adcs_for_attack_steps(shell, domain)
            if not has_adcs:
                adcs_filtered_rows += 1
                if len(adcs_filtered_samples) < 20:
                    adcs_filtered_samples.append(
                        {
                            "source": _bloodhound_node_display_label(nodes[0]),
                            "relation": str(rels[0] or ""),
                            "target": target_label,
                        }
                    )
                continue
        source_id = _node_id(nodes[0])
        if not source_id:
            continue
        source_to_entries[source_id].append(entry)
        source_to_label.setdefault(source_id, _bloodhound_node_display_label(nodes[0]))
        valid_entries.append(entry)

    report: dict[str, Any] = {
        "domain": domain,
        "threshold": threshold,
        "sanitization_depth": sanitize_depth,
        "total_acl_rows": len(valid_entries),
        "direct_sources": 0,
        "noisy_sources": 0,
        "direct_acl_rows": 0,
        "promoted_acl_rows": 0,
        "dropped_acl_rows": 0,
        "top_noisy_sources": [],
        "direct_samples": [],
        "promoted_samples": [],
        "retained_sources": [],
        "dropped_sources": [],
        "final_retained_sources_count": 0,
        "fully_dropped_sources_count": 0,
        "adcs_filtered_rows": adcs_filtered_rows,
        "adcs_filtered_samples": adcs_filtered_samples,
    }

    if threshold <= 0 or not valid_entries:
        report["direct_sources"] = len(source_to_entries)
        report["direct_acl_rows"] = len(valid_entries)
        try:
            _write_acl_object_control_coverage_sidecar(
                shell,
                domain=domain,
                valid_entries=valid_entries,
                direct_entries=valid_entries,
                promoted_entries=[],
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[bloodhound] failed to write ACL object-control coverage: {exc}"
            )
        return valid_entries, report

    direct_entries: list[dict[str, Any]] = []
    noisy_entries: dict[str, list[dict[str, Any]]] = {}
    for source_id, entries in source_to_entries.items():
        if len(entries) <= threshold:
            direct_entries.extend(entries)
        else:
            noisy_entries[source_id] = entries

    report["direct_sources"] = len(source_to_entries) - len(noisy_entries)
    report["noisy_sources"] = len(noisy_entries)
    report["direct_acl_rows"] = len(direct_entries)
    report["direct_samples"] = [
        {
            "source": _bloodhound_node_display_label((entry.get("nodes") or [None])[0]),
            "relation": str((entry.get("rels") or [""])[0] or ""),
            "target": _bloodhound_node_display_label(
                (entry.get("nodes") or [None, None])[1]
            ),
        }
        for entry in direct_entries[:20]
        if isinstance(entry, dict)
        and len(entry.get("nodes") or []) >= 2
        and (entry.get("rels") or [])
    ]
    direct_source_counts = {
        source_id: len(entries)
        for source_id, entries in source_to_entries.items()
        if source_id not in noisy_entries
    }

    if not noisy_entries:
        try:
            _write_acl_object_control_coverage_sidecar(
                shell,
                domain=domain,
                valid_entries=valid_entries,
                direct_entries=direct_entries,
                promoted_entries=[],
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[bloodhound] failed to write ACL object-control coverage: {exc}"
            )
        return valid_entries, report

    runtime_graph: dict[str, Any] = dict(graph)
    runtime_graph["nodes"] = dict(
        graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    )
    runtime_graph["edges"] = list(
        graph.get("edges") if isinstance(graph.get("edges"), list) else []
    )

    for entry in valid_entries:
        nodes = [node for node in (entry.get("nodes") or []) if isinstance(node, dict)]
        rels = entry.get("rels") or []
        if len(nodes) < 2 or not isinstance(rels, list):
            continue
        added = add_bloodhound_path_edges(
            runtime_graph,
            nodes=nodes,
            relations=[str(rel) for rel in rels],
            status="discovered",
            edge_type="graph_collection",
            log_creation=False,
            shell=shell,
        )
        _ = added

    noisy_rows: list[dict[str, Any]] = []
    for source_id, entries in noisy_entries.items():
        matched = attack_graph_core.collect_source_step_signatures_on_high_value_paths(
            runtime_graph,
            start_node_id=source_id,
            max_depth=sanitize_depth,
            target_mode="object",
        )

        source_report = {
            "source": source_to_label.get(source_id, source_id),
            "source_id": source_id,
            "acl_count": len(entries),
            "promoted_acl_count": 0,
        }

        for entry in entries:
            nodes = entry.get("nodes") or []
            rels = entry.get("rels") or []
            if len(nodes) < 2 or not rels:
                continue
            if not isinstance(nodes[0], dict) or not isinstance(nodes[1], dict):
                continue
            signature = (
                _node_id(nodes[0]),
                str(rels[0]),
                _node_id(nodes[1]),
            )
            if signature not in matched:
                continue
            noisy_rows.append(entry)
            source_report["promoted_acl_count"] += 1
            if len(report["promoted_samples"]) < 20:
                report["promoted_samples"].append(
                    {
                        "source": _bloodhound_node_display_label(nodes[0]),
                        "relation": str(rels[0] or ""),
                        "target": _bloodhound_node_display_label(nodes[1]),
                    }
                )

        report["top_noisy_sources"].append(source_report)

    kept_paths = direct_entries + noisy_rows
    report["promoted_acl_rows"] = len(noisy_rows)
    report["dropped_acl_rows"] = len(valid_entries) - len(kept_paths)
    report["top_noisy_sources"] = sorted(
        report["top_noisy_sources"],
        key=lambda item: (
            -int(item.get("acl_count", 0)),
            str(item.get("source") or "").lower(),
        ),
    )[:20]
    retained_sources: list[dict[str, Any]] = []
    dropped_sources: list[dict[str, Any]] = []
    for source_id, count in sorted(
        direct_source_counts.items(),
        key=lambda item: (-int(item[1]), source_to_label.get(item[0], item[0]).lower()),
    ):
        retained_sources.append(
            {
                "source": source_to_label.get(source_id, source_id),
                "source_id": source_id,
                "retained_acl_count": count,
                "retention_mode": "direct",
            }
        )
    for item in report["top_noisy_sources"]:
        promoted_count = int(item.get("promoted_acl_count", 0) or 0)
        source_id = str(item.get("source_id") or "")
        source_name = str(item.get("source") or source_id)
        if promoted_count > 0:
            retained_sources.append(
                {
                    "source": source_name,
                    "source_id": source_id,
                    "retained_acl_count": promoted_count,
                    "retention_mode": "sanitized",
                }
            )
        else:
            dropped_sources.append(
                {
                    "source": source_name,
                    "source_id": source_id,
                    "original_acl_count": int(item.get("acl_count", 0) or 0),
                }
            )
    retained_sources = sorted(
        retained_sources,
        key=lambda item: (
            -int(item.get("retained_acl_count", 0)),
            str(item.get("source") or "").lower(),
        ),
    )
    dropped_sources = sorted(
        dropped_sources,
        key=lambda item: (
            -int(item.get("original_acl_count", 0)),
            str(item.get("source") or "").lower(),
        ),
    )
    report["retained_sources"] = retained_sources
    report["dropped_sources"] = dropped_sources
    report["final_retained_sources_count"] = len(retained_sources)
    report["fully_dropped_sources_count"] = len(dropped_sources)

    try:
        output_path = domain_subpath(
            shell._get_workspace_cwd(),
            shell.domains_dir,
            domain,
            "BH",
            "acl_sanitization_report.json",
        )
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        write_json_file(output_path, report)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[bloodhound] failed to write ACL sanitization report: {exc}")

    try:
        _write_acl_object_control_coverage_sidecar(
            shell,
            domain=domain,
            valid_entries=valid_entries,
            direct_entries=direct_entries,
            promoted_entries=noisy_rows,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[bloodhound] failed to write ACL object-control coverage: {exc}"
        )

    print_info_debug(
        "[bloodhound] ACL sanitization: "
        f"total={report['total_acl_rows']} direct={report['direct_acl_rows']} "
        f"promoted={report['promoted_acl_rows']} dropped={report['dropped_acl_rows']} "
        f"adcs_filtered={report['adcs_filtered_rows']} "
        f"threshold={threshold} depth={sanitize_depth}"
    )
    for item in report["adcs_filtered_samples"][:20]:
        print_info_debug(
            "[bloodhound] ACL ADCS-filtered step: "
            f"{mark_sensitive(str(item.get('source') or ''), 'user')} -> "
            f"{str(item.get('relation') or '')} -> "
            f"{mark_sensitive(str(item.get('target') or ''), 'user')}"
        )
    print_info_debug(
        "[bloodhound] ACL sanitization final sources: "
        f"retained={report['final_retained_sources_count']} "
        f"dropped={report['fully_dropped_sources_count']}"
    )
    for item in report["retained_sources"][:20]:
        print_info_debug(
            "[bloodhound] ACL retained source: "
            f"{mark_sensitive(str(item.get('source') or ''), 'user')} "
            f"mode={item.get('retention_mode')} "
            f"retained={item.get('retained_acl_count')}"
        )
    for item in report["top_noisy_sources"]:
        print_info_debug(
            "[bloodhound] ACL noisy source: "
            f"{mark_sensitive(str(item.get('source') or ''), 'user')} "
            f"count={item.get('acl_count')} promoted={item.get('promoted_acl_count')}"
        )
    for item in report["dropped_sources"][:20]:
        print_info_debug(
            "[bloodhound] ACL dropped source: "
            f"{mark_sensitive(str(item.get('source') or ''), 'user')} "
            f"original={item.get('original_acl_count')}"
        )

    return kept_paths, report


def _resolve_attack_paths_compute_cap(max_display: int) -> int | None:
    """Return compute-time cap for attack-path enumeration.

    Default behavior is controlled by `ATTACK_PATHS_COMPUTE_DEFAULT_MAX`.
    `None` means unlimited (legacy behavior).

    Env overrides:
        ADSCAN_ATTACK_PATHS_COMPUTE_MAX:
            - positive int => hard cap
            - 0 / negative => unlimited
    """
    hard_cap_raw = os.getenv("ADSCAN_ATTACK_PATHS_COMPUTE_MAX", "").strip()
    if hard_cap_raw:
        try:
            hard_cap = int(hard_cap_raw)
            if hard_cap <= 0:
                return None
            return hard_cap
        except ValueError:
            pass

    _ = max_display
    if ATTACK_PATHS_COMPUTE_DEFAULT_MAX is None:
        return None
    return max(1, int(ATTACK_PATHS_COMPUTE_DEFAULT_MAX))


def _summarize_high_value_session_paths(
    *,
    shell: BloodHoundShell,
    domain: str,
    paths: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, set[str]]], int]:
    """Return host->segmented-users session map and valid edge count for HasSession paths."""
    host_to_users: dict[str, dict[str, set[str]]] = {}
    valid_edges = 0

    for entry in paths:
        if not isinstance(entry, dict):
            continue
        nodes = entry.get("nodes")
        rels = entry.get("rels")
        if (
            not isinstance(nodes, list)
            or len(nodes) < 2
            or not isinstance(rels, list)
            or not rels
            or str(rels[0] or "").strip().lower() != "hassession"
        ):
            continue

        host_node = nodes[0] if isinstance(nodes[0], dict) else None
        user_node = nodes[1] if isinstance(nodes[1], dict) else None
        if not isinstance(host_node, dict) or not isinstance(user_node, dict):
            continue

        host_name = str(
            host_node.get("label")
            or host_node.get("name")
            or (
                host_node.get("properties", {}).get("name")
                if isinstance(host_node.get("properties"), dict)
                else ""
            )
            or ""
        ).strip()
        user_name = str(
            user_node.get("label")
            or user_node.get("name")
            or (
                user_node.get("properties", {}).get("name")
                if isinstance(user_node.get("properties"), dict)
                else ""
            )
            or ""
        ).strip()
        if not host_name or not user_name:
            continue

        normalized_user = normalize_samaccountname(user_name)
        identity_record = (
            get_identity_risk_record(
                shell,
                domain=domain,
                samaccountname=normalized_user,
            )
            if normalized_user
            else None
        )
        bucket = "control_exposure"
        if isinstance(identity_record, dict):
            if bool(identity_record.get("has_direct_domain_control")):
                bucket = "direct_domain_control"
            elif bool(identity_record.get("is_domain_compromise_enabler")):
                bucket = "domain_compromise_enabler"
            elif bool(identity_record.get("has_high_impact_privilege")):
                bucket = "high_impact_privilege"
            elif bool(identity_record.get("is_control_exposed")):
                bucket = "control_exposure"

        valid_edges += 1
        host_bucket = host_to_users.setdefault(
            host_name,
            {
                "direct_domain_control": set(),
                "domain_compromise_enabler": set(),
                "high_impact_privilege": set(),
                "control_exposure": set(),
            },
        )
        host_bucket.setdefault(bucket, set()).add(user_name)

    return host_to_users, valid_edges


def _print_high_value_session_summary(
    shell: BloodHoundShell,
    *,
    domain: str,
    paths: list[dict[str, Any]],
    max_hosts: int = 20,
    max_users_per_host: int = 4,
) -> None:
    """Render a focused UX summary for control-exposed session relationships."""
    host_to_users, valid_edges = _summarize_high_value_session_paths(
        shell=shell,
        domain=domain,
        paths=paths,
    )
    if not host_to_users or valid_edges <= 0:
        return

    marked_domain = mark_sensitive(domain, "domain")
    total_hosts = len(host_to_users)
    direct_domain_control_users = {
        user
        for users in host_to_users.values()
        for user in users.get("direct_domain_control", set())
    }
    domain_compromise_enabler_users = {
        user
        for users in host_to_users.values()
        for user in users.get("domain_compromise_enabler", set())
    }
    high_impact_privilege_users = {
        user
        for users in host_to_users.values()
        for user in users.get("high_impact_privilege", set())
    }
    control_exposure_users = {
        user
        for users in host_to_users.values()
        for user in users.get("control_exposure", set())
    }
    total_users = (
        len(direct_domain_control_users)
        + len(domain_compromise_enabler_users)
        + len(high_impact_privilege_users)
        + len(control_exposure_users)
    )

    # Single composed panel: header KPIs + canonical compromise-class
    # KPI panel + per-host detail table land in one ``Panel(Group(...))``
    # so the renderer creates a single spatial unit (no nested cards, no
    # stacked borders). The TUI design rule: borders serve content, not
    # ego — collapse stacks once they read as one story.
    border, glyph, _ = _severity_palette(
        critical_hit=bool(direct_domain_control_users),
        high_hit=bool(domain_compromise_enabler_users or high_impact_privilege_users),
        has_findings=valid_edges > 0,
    )

    header_lines = Text()
    header_lines.append("Domain  ", style="dim")
    header_lines.append(f"{marked_domain}\n", style=f"bold {ADSCAN_PRIMARY}")
    header_lines.append(
        "Active sessions from control-exposed identities have been observed on the hosts below.\n",
        style="default",
    )
    header_lines.append("Relationships  ", style="dim")
    header_lines.append(f"{valid_edges:>4d}", style="bold")
    header_lines.append("    ", style="default")
    header_lines.append("Hosts  ", style="dim")
    header_lines.append(f"{total_hosts:>4d}", style="bold")
    header_lines.append("    ", style="default")
    header_lines.append("Identities  ", style="dim")
    header_lines.append(f"{total_users:>4d}", style="bold")

    # Tier 0 Exposure rollup — accounts that sit inside the Tier 0 containment
    # boundary (direct domain control, or one-technique escalation-capable).
    # This is the SSOT "validated path to Tier 0" bucket the client report and
    # web both headline, surfaced here so the operator reads the same rollup.
    tier0_exposed = (
        len(direct_domain_control_users)
        + len(domain_compromise_enabler_users)
        + len(high_impact_privilege_users)
    )
    if tier0_exposed:
        header_lines.append("    ", style="default")
        header_lines.append("Tier 0 Exposure  ", style="dim")
        header_lines.append(
            f"{tier0_exposed:>4d}",
            style=f"bold {COLOR_CRIMSON}"
            if direct_domain_control_users
            else f"bold {COLOR_AMBER}",
        )

    # Canonical compromise-class KPI panel (CLAUDE.md § Nomenclature
    # Standard). Legacy ``high_impact_privilege`` folds into Privileged
    # Escalator. Compromise Enabler is path-derived, not surfaced here.
    kpi_panel = render_kpi_panel(
        domain_breaker=(len(direct_domain_control_users), 0),
        privileged_escalator=(
            len(domain_compromise_enabler_users) + len(high_impact_privilege_users),
            0,
        ),
        compromise_enabler=(0, 0),
        title=f"Compromise Exposure  ·  {marked_domain}",
    )

    table = Table(
        title=(
            f"Sessions by Host  (showing {min(total_hosts, max_hosts)} of {total_hosts})"
            if total_hosts > max_hosts
            else "Sessions by Host"
        ),
        title_style="bold",
        show_header=True,
        header_style="dim bold",
        box=SIMPLE,
        pad_edge=False,
        padding=(0, 1),
    )
    table.add_column("Host", overflow="fold")
    table.add_column("Direct", justify="right")
    table.add_column("Enabler", justify="right")
    table.add_column("Exposed", justify="right")
    table.add_column("Sample identities", overflow="fold")

    ordered = sorted(
        host_to_users.items(),
        key=lambda item: (
            -len(item[1].get("direct_domain_control", set())),
            -len(item[1].get("domain_compromise_enabler", set())),
            -(
                len(item[1].get("high_impact_privilege", set()))
                + len(item[1].get("control_exposure", set()))
            ),
            item[0].lower(),
        ),
    )
    for rank, (host, segmented_users) in enumerate(ordered[:max_hosts]):
        direct_users = segmented_users.get("direct_domain_control", set())
        enabler_users = segmented_users.get("domain_compromise_enabler", set())
        other_users = segmented_users.get(
            "high_impact_privilege", set()
        ) | segmented_users.get("control_exposure", set())
        user_list = sorted(
            direct_users | enabler_users | other_users,
            key=str.lower,
        )
        shown = user_list[:max_users_per_host]
        users_text = ", ".join(mark_sensitive(u, "user") for u in shown)
        extra = len(user_list) - len(shown)
        if extra > 0:
            users_text = f"{users_text}  (+{extra} more)"
        # Top-ranked host gets a star glyph so the eye lands on the
        # worst offender without us reordering the table or using
        # side-stripe borders (banned by impeccable).
        host_label = mark_sensitive(host, "hostname")
        host_cell = Text(
            f"* {host_label}" if rank == 0 and direct_users else f"  {host_label}",
            style=f"bold {COLOR_CRIMSON}"
            if direct_users
            else (f"bold {COLOR_AMBER}" if enabler_users else "default"),
        )
        table.add_row(
            host_cell,
            _count_cell(len(direct_users), hot=True, severity=COLOR_CRIMSON),
            _count_cell(len(enabler_users), hot=True, severity=COLOR_AMBER),
            _count_cell(len(other_users), hot=False, severity=COLOR_STEEL),
            Text(users_text, style="default"),
        )

    next_action = Text()
    next_action.append("Next:  ", style="dim")
    if direct_domain_control_users:
        next_action.append(
            "isolate the direct-control identities first; rotate their secrets and review session origin hosts before tackling enabler accounts.",
            style="default",
        )
    elif domain_compromise_enabler_users or high_impact_privilege_users:
        next_action.append(
            "rotate enabler-tier secrets and audit logon hosts; these accounts shorten the path to Tier 0.",
            style="default",
        )
    else:
        next_action.append(
            "review session locations of the listed identities and reduce standing access.",
            style="default",
        )

    # Compact tiering legend (axis 1) from the SSOT glossary, so the operator
    # reads the same Privilege Tier definitions the client deliverable carries.
    legend_panel = render_tiering_legend()

    panel = Panel(
        Group(
            header_lines,
            Text(""),
            kpi_panel,
            Text(""),
            table,
            Text(""),
            next_action,
            Text(""),
            legend_panel,
        ),
        title=Text(f" {glyph}  Control-Exposure Session Exposure ", style="bold"),
        title_align="left",
        border_style=border,
        box=ROUNDED,
        padding=(1, 2),
    )
    _get_console().print(panel)


def _severity_palette(
    *,
    critical_hit: bool,
    high_hit: bool,
    has_findings: bool,
) -> tuple[str, str, str]:
    """Return ``(border_style, glyph, posture_style)`` for a tiered finding.

    Single source of truth so the four hygiene panels do not drift in
    their severity-to-color mapping. Pairing color with a glyph (``!!``,
    ``!``, ``?``, ``ok``) keeps the panels usable under ``NO_COLOR`` and
    in 16-ANSI terminals, per the TUI design rule that color must never
    be the only carrier of meaning.
    """
    if critical_hit:
        return COLOR_CRIMSON, "!!", f"bold {COLOR_CRIMSON}"
    if high_hit:
        return COLOR_AMBER, "!", f"bold {COLOR_AMBER}"
    if has_findings:
        return COLOR_STEEL, "?", f"bold {COLOR_STEEL}"
    return COLOR_SAGE, "ok", f"bold {COLOR_SAGE}"


def _count_cell(value: int, *, hot: bool, severity: str) -> Text:
    """Right-aligned count cell. Number first, color reserved for severity.

    Zero counts are muted regardless of the column severity so the eye
    skips them; non-zero counts only colorise when the cell represents
    an actionable severity tier. Pure logic-free presentation helper.
    """
    if value <= 0:
        return Text(f"{value:>4d}", style=COLOR_MUTED)
    if not hot:
        return Text(f"{value:>4d}", style="bold")
    return Text(f"{value:>4d}", style=f"bold {severity}")


def _ranked_priority_cell(
    *,
    rank: str,
    label: str,
    glyph: str,
    color: str,
    is_top: bool,
) -> Text:
    """Format the leftmost ranking column for hygiene segmentation tables.

    ``rank`` carries the canonical P0/P1/P2 token (keeps machine-readable
    keys intact for grep). ``glyph`` and ``color`` encode the same
    severity in a NO_COLOR-safe pair. ``is_top`` adds a star prefix on
    the highest active tier so the eye lands there first without us
    having to reorder rows or resort to side-stripe borders.
    """
    star = "* " if is_top else "  "
    return Text(
        f"{star}{glyph} {rank}  {label}", style=f"bold {color}" if is_top else color
    )


class BloodHoundShell(Protocol):
    """Protocol for shell methods needed by BloodHound CLI helpers."""

    def _get_graph_service(self) -> object: ...

    def _filter_aces_by_adcs_requirement(
        self, aces: list[dict]
    ) -> tuple[list[dict], list[dict]]: ...

    def _extract_acl_header(self, output: str) -> str | None: ...

    def _format_acl_block(self, ace_block: dict) -> str: ...

    @property
    def domains_data(self) -> dict: ...

    @property
    def console(self) -> Any: ...

    def _get_workspace_cwd(self) -> str: ...

    def _ensure_kerberos_environment_for_command(
        self,
        target_domain: str,
        auth_domain: str,
        username: str,
        command: str,
    ) -> bool: ...

    def _questionary_select(
        self, title: str, options: list[str], default_idx: int = 0
    ) -> int | None: ...

    def _questionary_checkbox(
        self,
        title: str,
        options: list[str],
        default_values: list[str] | None = None,
    ) -> list[str] | None: ...

    def dns_find_dcs(self, target_domain: str) -> None: ...

    @property
    def domains(self) -> list[str]: ...

    @property
    def domains_dir(self) -> str: ...

    @property
    def domain(self) -> str | None: ...

    def run_command(
        self, command: str, timeout: int | None = None, cwd: str | None = None
    ) -> Any: ...

    def _write_user_list_file(
        self, domain: str, filename: str, users: list[str]
    ) -> str: ...

    def _write_domain_list_file(
        self, domain: str, filename: str, values: list[str]
    ) -> str: ...

    def check_high_value(
        self, domain: str, username: str, *, logging: bool = True
    ) -> bool: ...

    def _postprocess_user_list_file(
        self,
        domain: str,
        filename: str,
        *,
        trigger_followups: bool = True,
        source: str | None = None,
    ) -> None: ...

    def _process_computers_list(
        self, domain: str, comp_file: str, computers: list[str]
    ) -> None: ...

    def _display_items(self, items: list[str], label: str) -> None: ...

    def update_report_field(self, domain: str, key: str, value: Any) -> None: ...

    def is_computer_dc(self, domain: str, target_host: str) -> bool: ...

    @property
    def auto(self) -> bool: ...

    @property
    def type(self) -> str: ...

    @property
    def license_mode(self) -> str: ...

    def do_check_dns(self, domain: str) -> bool: ...

    def do_update_resolv_conf(self, resolv_conf_line: str) -> None: ...

    def convert_hostnames_to_ips_and_scan(
        self, domain: str, computers_file: str, nmap_dir: str
    ) -> None: ...

    def enable_user(
        self, domain: str, username: str, password: str, target_username: str
    ) -> bool: ...

    def exploit_force_change_password(
        self,
        domain: str,
        username: str,
        password: str,
        target_user: str,
        target_domain: str,
        *,
        prompt_for_user_privs_after: bool = True,
        target_kind: str | None = None,
    ) -> bool: ...

    def exploit_generic_all_user(
        self,
        domain: str,
        username: str,
        password: str,
        target_user: str,
        target_domain: str,
        *,
        prompt_for_password_fallback: bool = True,
        prompt_for_user_privs_after: bool = True,
        prompt_for_method_choice: bool = True,
    ) -> bool: ...

    def exploit_control_computer_object(
        self,
        domain: str,
        username: str,
        password: str,
        target_computer: str,
        target_domain: str,
        *,
        prompt_for_user_privs_after: bool = True,
        prompt_for_method_choice: bool = True,
    ) -> bool: ...

    def exploit_write_spn(
        self,
        domain: str,
        username: str,
        password: str,
        target_user: str,
        target_domain: str,
    ) -> bool: ...

    def exploit_generic_all_ou(
        self,
        domain: str,
        username: str,
        password: str,
        target_ou: str,
        target_domain: str,
        *,
        followup_after: bool = True,
    ) -> bool: ...

    def exploit_add_member(
        self,
        domain: str,
        username: str,
        password: str,
        target_group: str,
        new_member: str,
        target_domain: str,
        *,
        enumerate_aces_after: bool = True,
    ) -> bool: ...

    def exploit_gmsa_account(
        self,
        domain: str,
        username: str,
        password: str,
        target_account: str,
        target_domain: str,
        *,
        prompt_for_user_privs_after: bool = True,
    ) -> bool: ...

    def exploit_laps_password(
        self,
        domain: str,
        username: str,
        password: str,
        target_computer: str,
        target_domain: str,
        *,
        prompt_for_user_privs_after: bool = True,
    ) -> bool: ...

    def exploit_write_dacl(
        self,
        domain: str,
        username: str,
        password: str,
        target_user: str,
        target_domain: str,
        target_type: str,
        *,
        followup_after: bool = True,
    ) -> bool: ...

    def exploit_write_owner(
        self,
        domain: str,
        username: str,
        password: str,
        target_user: str,
        target_domain: str,
        target_type: str,
        *,
        followup_after: bool = True,
    ) -> bool: ...

    def dcsync(
        self,
        domain: str,
        username: str,
        password: str,
        target_domain: str | None = None,
    ) -> None: ...


def _certipy_relation_template_tag(relation: str) -> str:
    """Normalize a BH ESC relation to the base Certipy vulnerability tag."""
    rel_upper = str(relation or "").strip().upper()
    if not rel_upper.startswith("ADCSESC"):
        return ""
    esc_tag = rel_upper.replace("ADCS", "", 1)
    if re.fullmatch(r"ESC\d+[A-Z]", esc_tag):
        return esc_tag[:-1]
    return esc_tag


def _has_certipy_display_notes(note: object) -> bool:
    """Return True when a relation note already carries template or CA display data."""
    if not isinstance(note, dict):
        return False
    return bool(
        note.get("enterpriseca_name")
        or note.get("enterpriseca")
        or note.get("template")
        or note.get("templates")
        or note.get("templates_summary")
    )


def _summarize_adcs_detector_path_signatures(
    paths: list[dict[str, Any]],
) -> set[str]:
    """Collapse ADCS path output into stable detector-parity signatures."""
    signatures: set[str] = set()
    for entry in paths:
        if not isinstance(entry, dict):
            continue
        nodes = entry.get("nodes") if isinstance(entry.get("nodes"), list) else []
        rels = entry.get("rels") if isinstance(entry.get("rels"), list) else []
        notes_by_relation_index = (
            entry.get("notes_by_relation_index")
            if isinstance(entry.get("notes_by_relation_index"), dict)
            else {}
        )
        if len(nodes) < 2 or not rels:
            continue
        relation_names = []
        for rel in rels:
            if isinstance(rel, dict):
                relation_names.append(
                    str(
                        rel.get("type")
                        or rel.get("label")
                        or rel.get("kind")
                        or rel.get("name")
                        or ""
                    )
                )
            else:
                relation_names.append(str(rel))
        for rel_idx, rel in enumerate(relation_names):
            if rel_idx + 1 >= len(nodes):
                break
            rel_upper = str(rel or "").strip().upper()
            if not rel_upper.startswith("ADCSESC"):
                continue
            left = _bloodhound_node_display_label(nodes[rel_idx])
            right = _bloodhound_node_display_label(nodes[rel_idx + 1])
            note = notes_by_relation_index.get(rel_idx)
            note_dict = note if isinstance(note, dict) else None
            display_right = _canonicalize_adcs_detector_parity_target(
                relation=rel_upper,
                note=note_dict,
                fallback_target=right,
            )
            signatures.add(f"{left} -> {rel_upper} -> {display_right}")
    return signatures


def _canonicalize_adcs_detector_parity_target(
    *,
    relation: str,
    note: dict[str, Any] | None,
    fallback_target: str,
) -> str:
    """Normalize ADCS display targets so parity compares semantics, not summaries."""
    relation_upper = str(relation or "").strip().upper()
    if relation_upper in {"ADCSESC8", "ADCSESC11", "ADCSESC6A", "ADCSESC7"}:
        ca_name = str(
            (note or {}).get("enterpriseca_name")
            or (note or {}).get("enterpriseca")
            or ""
        ).strip()
        if ca_name:
            return ca_name

    if relation_upper == "ADCSESC3":
        return "ESC3_TEMPLATE_SCOPE"

    return resolve_adcs_display_target(
        relation_upper,
        note,
        fallback_target=fallback_target,
    )


def _load_writable_user_attribute_discovery(
    shell: BloodHoundShell,
    *,
    target_domain: str,
    graph: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Load custom writable-attribute attack steps discovered via LDAP ACL parsing."""
    paths: list[dict[str, Any]] = []
    try:
        from adscan_internal.services.attack_graph_service import (
            get_writable_user_attribute_paths,
        )

        paths = get_writable_user_attribute_paths(shell, target_domain, graph=graph)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[writable-attrs] Writable-attribute discovery load failed: {exc}"
        )
    return paths


def _load_rodc_prp_control_discovery(
    shell: BloodHoundShell,
    *,
    target_domain: str,
    graph: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Load custom delegated RODC PRP control attack steps discovered via LDAP ACL parsing."""
    paths: list[dict[str, Any]] = []
    try:
        from adscan_internal.services.attack_graph_service import (
            get_rodc_prp_control_paths,
        )

        paths = get_rodc_prp_control_paths(shell, target_domain, graph=graph)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[rodc-prp] Delegated RODC PRP discovery load failed: {exc}")
    return paths


def run_enumerate_user_aces(shell: BloodHoundShell, args: str) -> None:
    """Parse arguments and initiate user ACE enumeration.

    Usage:
        enumerate_user_aces <domain> <user> <password>
        enumerate_user_aces -d <domain> -u <user> -p <password>

    Both forms are permanently supported. In the flag form, a secret value
    starting with "-" needs the "=" spelling: --password=-Str0ngP@ss!

    Mirrors the legacy ``do_enumerate_user_aces`` entrypoint but keeps argument
    parsing and CLI usage/help text outside of `adscan.py`.
    """
    from adscan_internal.cli.repl_args import ReplArgumentParser, parse_command_args

    usage = "enumerate_user_aces <domain> <user> <password>  |  enumerate_user_aces -d <domain> -u <user> -p <password>"
    parser = ReplArgumentParser(prog="enumerate_user_aces", add_help=False)
    parser.add_argument("-d", "--domain", required=True)
    parser.add_argument("-u", "--username", required=True)
    parser.add_argument("-p", "--password", required=True)

    namespace = parse_command_args(
        tokens_source=args,
        legacy_field_order=("domain", "username", "password"),
        parser=parser,
        usage=usage,
    )
    if namespace is None:
        return
    shell.ask_for_enumerate_user_aces(namespace.domain, namespace.username, namespace.password)  # type: ignore[attr-defined]


def run_attack_paths(
    shell: BloodHoundShell,
    target_domain: str,
    *,
    max_depth: int = 6,  # requested actionable-edge budget; bounded by _effective_max_depth (user+all caps at 6)
    build_only: bool = False,
    seen_path_keys: set[tuple[Any, ...]] | None = None,
) -> None:
    """Enumerate theoretical attack steps from low-priv users.

    Today, this phase focuses on ACL/ACE-style effective relationships derived
    from group membership + rights edges in BloodHound CE. The resulting graph
    is then used to compute maximal attack paths for CLI display.

    ``seen_path_keys`` is a cross-call de-duplication ledger threaded straight to
    ``run_show_attack_paths``. The multi-domain scan phase passes ONE shared set
    across its per-domain display sweep so a cross-domain path discoverable from
    several trust-connected domains is shown once. ``None`` (every other caller)
    means no de-duplication.
    """
    if target_domain not in shell.domains:
        marked_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_domain}' is not configured. Please add or select a valid domain."
        )
        return

    print_info_debug(
        "[attack_paths] Native graph enabled; delegating legacy "
        "bloodhound_attack_paths entrypoint to local attack graph summaries."
    )
    run_show_attack_paths(
        shell,
        target_domain,
        start_user="owned",
        max_display=20,
        max_depth=max_depth,
        target="all",
        target_mode="object",
        display_friendly=True,
        allow_execution=not build_only,
        seen_path_keys=seen_path_keys,
    )
    return


def persist_bloodhound_membership_snapshot(
    shell: BloodHoundShell, target_domain: str
) -> tuple[int, int, int]:
    """Persist direct BloodHound MemberOf relationships to `memberships.json`.

    This snapshot belongs to Phase 1 domain inventory because it captures static
    domain membership state alongside users, computers and LAPS coverage.
    """

    print_info_debug(
        "[native-graph] Membership snapshot already persisted by native collection; "
        "skipping BloodHound CE relationship enrichment."
    )
    return 0, 0, 0

    if target_domain not in shell.domains:
        marked_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_domain}' is not configured. Please add or select a valid domain."
        )
        return 0, 0, 0

    service = shell._get_graph_service()
    client = getattr(service, "client", None)
    execute_query = getattr(client, "execute_query", None)
    if not callable(execute_query):
        print_info_debug(
            "[bloodhound] Membership snapshot skipped: CE client unavailable."
        )
        return 0, 0, 0

    user_query = f"""
    MATCH p=(u:User)-[:MemberOf]->(g:Group)
    WHERE toLower(coalesce(u.name, "")) ENDS WITH toLower('@{target_domain}')
    RETURN p
    """
    computer_query = f"""
    MATCH p=(c:Computer)-[:MemberOf]->(g:Group)
    WHERE toLower(coalesce(c.domain, "")) = toLower('{target_domain}')
    RETURN p
    """
    group_query = f"""
    MATCH p=(g:Group)-[:MemberOf]->(pg:Group)
    WHERE toLower(coalesce(g.name, "")) ENDS WITH toLower('@{target_domain}')
    RETURN p
    """

    from datetime import datetime, timezone
    from adscan_internal.services.attack_graph_service import add_bloodhound_path_edges
    from adscan_internal.workspaces import domain_subpath, write_json_file

    membership_graph: dict[str, object] = {
        "domain": target_domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": "membership-1.0",
        "nodes": {},
        "edges": [],
        "version": 2,
    }

    def _append_graph_data(graph_data: dict[str, object], *, label: str) -> int:
        if not isinstance(graph_data, dict):
            return 0
        nodes_map = graph_data.get("nodes", {})
        edges = graph_data.get("edges", [])
        if not isinstance(nodes_map, dict) or not isinstance(edges, list):
            return 0
        print_info_debug(
            f"[bloodhound] Membership snapshot {label} nodes={len(nodes_map)} edges={len(edges)}"
        )

        def _lookup_node(key: object) -> dict | None:
            if key in nodes_map:
                node = nodes_map.get(key)
                return node if isinstance(node, dict) else None
            str_key = str(key)
            node = nodes_map.get(str_key)
            return node if isinstance(node, dict) else None

        added = 0
        skipped_missing_nodes = 0
        missing_examples: list[dict[str, object]] = []
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            relation = edge.get("label") or edge.get("kind") or ""
            if str(relation) != "MemberOf":
                continue
            source = edge.get("source")
            target = edge.get("target")
            if not source or not target:
                continue
            src_node = _lookup_node(source)
            dst_node = _lookup_node(target)
            if not isinstance(src_node, dict) or not isinstance(dst_node, dict):
                skipped_missing_nodes += 1
                if len(missing_examples) < 3:
                    missing_examples.append(
                        {
                            "source": source,
                            "target": target,
                            "source_type": type(source).__name__,
                            "target_type": type(target).__name__,
                            "label": relation,
                        }
                    )
                continue
            add_bloodhound_path_edges(
                membership_graph,
                nodes=[src_node, dst_node],
                relations=["MemberOf"],
                status="discovered",
                edge_type="membership_snapshot",
                log_creation=False,
                shell=shell,
            )
            added += 1

        if skipped_missing_nodes:
            print_info_debug(
                f"[bloodhound] Membership snapshot {label} skipped {skipped_missing_nodes} "
                "edges due to missing nodes."
            )
            if missing_examples:
                print_info_debug(
                    f"[bloodhound] Membership snapshot {label} missing node examples: "
                    f"{missing_examples}"
                )
        return added

    user_edges = 0
    computer_edges = 0
    group_edges = 0
    try:
        user_graph = client.execute_query_with_relationships(user_query)
        user_edges = _append_graph_data(user_graph, label="user")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    try:
        computer_graph = client.execute_query_with_relationships(computer_query)
        computer_edges = _append_graph_data(computer_graph, label="computer")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    try:
        group_graph = client.execute_query_with_relationships(group_query)
        group_edges = _append_graph_data(group_graph, label="group")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    workspace_cwd = resolve_workspace_cwd(shell)
    output_path = domain_subpath(
        workspace_cwd, shell.domains_dir, target_domain, "memberships.json"
    )
    write_json_file(output_path, membership_graph)
    return user_edges, group_edges, computer_edges


def _execution_allowed_for_start(
    *,
    allow_execution: bool,
    start_user_norm: str,
    start_users: list[str] | None,
    domain_auth: str,
    owned_norm: set[str],
) -> bool:
    """Whether attack-path EXECUTION may be offered for this start selection.

    Execution only makes sense from a principal we already CONTROL (owned): you
    cannot run an attack path from a start node you have not compromised. Allowed
    when the ``owned`` scope is used (all owned users), the domain is already
    ``pwned``, OR the explicit start principal(s) are themselves owned — e.g.
    ``attack_paths manager.htb raven`` when ``raven`` is in the domain's owned
    set. A non-owned explicit start user still LISTS paths but is never offered
    execution. ``owned_norm`` is the sAMAccountName-normalised (lowercased,
    ``@domain`` stripped) owned set; ``start_user_norm`` is the already-lowered
    single start token; ``start_users`` is the multi-user (principals) list.
    """
    if not allow_execution:
        return False
    if start_user_norm == "owned" or domain_auth == "pwned":
        return True
    if start_users:  # principals (multi-user) scope: every start must be owned
        return bool(owned_norm) and all(
            (u or "").split("@", 1)[0].strip().lower() in owned_norm
            for u in start_users
        )
    if start_user_norm and start_user_norm != "owned":
        return start_user_norm.split("@", 1)[0] in owned_norm
    return False


def _render_attack_path_preflight(shell: object, target_domain: str) -> None:
    """Render the graph-stats pre-flight panel once per domain per command.

    A best-effort, static one-shot panel shown before the attack-path compute: the
    graph scale, the heaviest control-hub fan-outs, and the raw control mega-hub
    count. It does NOT predict a routing verdict (sampled vs. full discovery) —
    the structural mega-hub count diverges from the real reachability +
    Tier-0-aware routing decision, which is only known AFTER the compute runs; the
    authoritative bounded/complete status is surfaced post-run instead. It reads
    counts off the loaded graph and runs the cheap predictor — it NEVER triggers a
    path compute. A shell-scoped set (kept off ``domains_data`` so it never reaches
    ``save_workspace_data``) de-duplicates the render across a multi-call command
    (a per-domain scan sweep) so the same domain's pre-flight prints once.

    Interactive only: non-interactive (`adscan ci`) runs get the collapsed
    one-liner from the discovery beacon instead, so the CI log is not flooded with
    a multi-line panel per domain.
    """
    try:
        from adscan_internal.interaction import is_non_interactive

        if is_non_interactive(shell):
            return
        shown: set[str] = getattr(shell, "_attack_path_preflight_shown", None)  # type: ignore[assignment]
        if not isinstance(shown, set):
            shown = set()
            setattr(shell, "_attack_path_preflight_shown", shown)
        key = str(target_domain).strip().lower()
        if key in shown:
            return
        shown.add(key)
        from adscan_internal.services.graph_stats_service import (
            build_graph_stats,
            render_graph_stats_panel,
        )

        stats = build_graph_stats(shell, target_domain)
        if stats.nodes == 0 and stats.edges == 0:
            return
        render_graph_stats_panel(stats, target_domain)
    except Exception:  # noqa: BLE001 — the pre-flight must never break discovery.
        pass


def _format_compute_duration(seconds: float) -> str:
    """Return a compact human duration (e.g. ``2h 14m 03s`` / ``19.2s``)."""
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return f"{seconds:.1f}s"
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    return f"{minutes}m {secs:02d}s"


def _render_compute_progress_bar(fraction: float, width: int = 26) -> str:
    """Return a block-character progress bar (``█`` filled, ``░`` empty).

    Always paired with a literal ``N / M`` count at the call site so the bar is
    never the sole signal (color-blind / monochrome safe).
    """
    fraction = max(0.0, min(1.0, float(fraction)))
    filled = int(round(fraction * width))
    return "█" * filled + "░" * max(0, width - filled)


# Per-checklist-state glyph + style — symbol carries the meaning so the panel
# reads without color (accessibility), color reinforces it.
_CHECKLIST_STATE_GLYPHS: dict[str, tuple[str, str]] = {
    "done": ("✓", "green"),
    "running": ("▶", "bold cyan"),
    "pending": ("·", "dim"),
}


def _load_attack_paths_snapshot(shell: object, target_domain: str) -> Any:
    """Return the persisted ``attack_paths_snapshot.json`` payload, or ``None``.

    Best-effort: any missing/unreadable artifact yields ``None`` (the proven
    override just falls back to the k figures). Sourced so the reachable-routes
    panel can show the k-independent proven ``exploited`` count under sampled
    coverage, where ``path_axis`` has collapsed.
    """
    try:
        from adscan_internal.workspaces import read_json_file

        workspace_cwd = resolve_workspace_cwd(shell)
        domains_dir = getattr(shell, "domains_dir", "domains")
        snapshot_path = domain_subpath(
            workspace_cwd, domains_dir, target_domain, "attack_paths_snapshot.json"
        )
        if not os.path.exists(snapshot_path):
            return None
        return read_json_file(snapshot_path)
    except Exception:  # noqa: BLE001 — a missing snapshot just means "no override"
        return None


def _load_exposure_kpis_from_report(shell: object, target_domain: str) -> Any:
    """Return ``domains[<domain>].exposure_kpis`` from ``technical_report.json``.

    The interactive REPL session's ``domains_data`` does NOT carry the
    ``exposure_kpis`` block (it is stamped into ``technical_report.json`` only by
    the report/LITE flow), so the reachable-routes panel falls back to reading it
    from the persisted report when it is absent in memory. Best-effort: any
    missing/unreadable artifact yields ``None``.
    """
    try:
        from adscan_internal.workspaces import read_json_file

        workspace_cwd = resolve_workspace_cwd(shell)
        report_path = os.path.join(workspace_cwd, "technical_report.json")
        if not os.path.exists(report_path):
            return None
        report = read_json_file(report_path)
        domains = report.get("domains") if isinstance(report, dict) else None
        if not isinstance(domains, dict):
            return None
        domain_block = domains.get(target_domain)
        if isinstance(domain_block, dict):
            return domain_block.get("exposure_kpis")
        return None
    except Exception:  # noqa: BLE001 — a missing report just means "no reachability"
        return None


def _load_exposure_source_count(shell: object, target_domain: str) -> int:
    """Enabled principals with a validated route to a Tier-0 target (best-effort).

    The impactful magnitude the pre-flight already computes
    (``GraphStats.exposure_source_count``) — recomputed here so the reachable-
    routes panel can headline it distinctly from the Tier-0 asset count. Returns
    0 on any failure (the panel simply omits the line).
    """
    try:
        from adscan_internal.services.graph_stats_service import build_graph_stats

        stats = build_graph_stats(shell, target_domain)
        return int(getattr(stats, "exposure_source_count", 0) or 0)
    except Exception:  # noqa: BLE001 — a missing count just omits the line
        return 0


def _resolve_attack_path_reachability_headline(
    shell: object, target_domain: str
) -> "tuple[PathHeadline | None, int, int, str | None]":
    """Resolve the shared attack-path headline for a domain (best-effort).

    Reads the SSOT (``client_path_totals_for_domain`` in ``attack_path_counts``),
    so k-vs-reachability is never re-derived here. Returns ``(headline,
    reachable_tier0, exposure_source_count, tier2_exposure_sentence)``;
    ``(None, 0, 0, None)`` when nothing can be resolved. Under the control-mega-
    hub sampled fallback the k figures collapse to 0, so the headline reads the
    reachability set instead of a bare zero. ``tier2_exposure_sentence`` is the
    standard-user exposure ratio — the client headline that excludes the machine
    accounts the permissive ``exposure_source_count`` folds in.
    """
    try:
        from adscan_internal.services.attack_path_counts import (
            client_path_totals_for_domain,
        )

        domains_data = getattr(shell, "domains_data", {}) or {}
        domain_data = (
            domains_data.get(target_domain)
            if isinstance(domains_data, dict)
            else None
        )
        if not isinstance(domain_data, dict):
            return None, 0, 0, None
        kpis = domain_data.get("exposure_kpis")
        if not isinstance(kpis, dict):
            # The REPL session does not stamp exposure_kpis into domains_data;
            # fall back to the persisted report so reachability is available.
            kpis = _load_exposure_kpis_from_report(shell, target_domain)
        # Prefer the FRESHLY-loaded in-memory graph over the persisted
        # exposure_kpis block: the REPL / --no-cache path holds a just-recomputed
        # graph, while the persisted block can be a stale pre-fix stamp (the 100%
        # tier2 figure that contradicts the same run's fresh DFS). The tier2 ratio
        # and the exposure-source count are cheap, k-independent set algebra, so we
        # re-derive them from the graph in hand and only fall back to the persisted
        # block / a second load when no graph is available.
        graph = None
        try:
            loaded = load_attack_graph(shell, target_domain)
            if isinstance(loaded, dict):
                graph = loaded
        except Exception:  # noqa: BLE001 — best-effort; the persisted block stands
            graph = None
        if graph is not None and isinstance(kpis, dict):
            from adscan_internal.services.attack_graph_service import (
                _resolve_tier2_exposure_for_graph,
            )

            fresh_tier2 = _resolve_tier2_exposure_for_graph(graph)
            if fresh_tier2 is not None:
                kpis = {**kpis, "tier2_exposure": fresh_tier2.as_dict()}
        snapshot = _load_attack_paths_snapshot(shell, target_domain)
        totals = client_path_totals_for_domain(kpis, snapshot=snapshot)
        domain_compromised = (
            str(domain_data.get("auth", "")).strip().lower() == "pwned"
        )
        if graph is not None:
            from adscan_internal.services.attack_graph_service import (
                _resolve_exposure_source_count_for_graph,
            )

            # Same computation build_graph_stats uses, over the graph in hand;
            # coerce the best-effort ``None`` to 0 to keep the int contract (an
            # empty / unresolvable graph simply omits the line).
            source_count = _resolve_exposure_source_count_for_graph(graph) or 0
        else:
            source_count = _load_exposure_source_count(shell, target_domain)
        return (
            totals.render_headline(domain_compromised),
            int(totals.reachable_tier0),
            source_count,
            totals.render_tier2_exposure_headline(),
        )
    except Exception:  # noqa: BLE001 — the panel must never break the flow
        return None, 0, 0, None


def _headline_has_reachability(headline: "PathHeadline | None") -> bool:
    """True when a headline carries reachable/sampled/compromised exposure.

    The gate for showing the reachable-routes panel instead of a bare "0" /
    "No attack paths recorded": a genuinely clean domain (no reachable routes,
    complete coverage, not compromised) keeps the honest empty message.
    """
    return bool(
        headline is not None
        and (headline.sampled or headline.reachable > 0 or headline.compromised)
    )


def _render_sampled_reachability_rows(
    headline: "PathHeadline",
    tier0_reachable: int,
    exposure_source_count: int = 0,
    tier2_exposure_sentence: "str | None" = None,
) -> list[Any]:
    """Return the operator rows for a sampled-materialization reachable result.

    Turns a bounded result into immediate offensive value: the sampling cause
    (control mega-hubs) + the shared headline sentence + the magnitude of the
    exposure and a pointer to the choke points that cut the most routes. The
    headline sentence is the shared :meth:`ClientPathTotals.render_headline`
    label, so the CLI, report and web quote the SAME figure in the SAME units: a
    route count when the sample surfaced routes, and the reachable-Tier-0 ASSET
    figure under its own asset label when it surfaced none. A terminal count is
    never printed as a route count.

    The exposure magnitude line headlines the standard-user ratio
    (``tier2_exposure_sentence`` — "N% of standard user accounts hold a reachable
    path to full domain compromise"), which is the client-meaningful figure: it
    excludes the machine accounts that the permissive ``exposure_source_count``
    folds in via ``Authenticated Users`` (~half the count on a large domain).
    ``exposure_source_count`` is the fallback for an older workspace with no
    stamped ratio. ``tier0_reachable`` (assets) is a DISTINCT quantity, labelled
    as such.
    """
    rows: list[Any] = [
        Text("Materialization sampled (control mega-hubs).", style="bold"),
        Text(headline.label, style="yellow"),
    ]
    if tier2_exposure_sentence:
        rows.append(Text(f"{tier2_exposure_sentence}.", style="dim"))
    elif exposure_source_count > 0:
        principal_word = "principal" if exposure_source_count == 1 else "principals"
        hold_word = "holds" if exposure_source_count == 1 else "hold"
        rows.append(
            Text(
                f"{exposure_source_count:,} {principal_word} {hold_word} a reachable "
                "path to Tier 0.",
                style="dim",
            )
        )
    if tier0_reachable > 0:
        asset_word = "asset" if tier0_reachable == 1 else "assets"
        rows.append(
            Text(f"{tier0_reachable:,} Tier-0 {asset_word} reachable.", style="dim")
        )
    rows.append(
        Text("See choke points for the fixes that cut the most routes.", style="dim")
    )
    return rows


def _attack_path_scope_phrase(
    *,
    start_user: str | None,
    start_users: list[str] | None,
) -> str:
    """Name the starting set a route count was computed from.

    A bare "Attack paths computed: 26" read as the domain's route inventory,
    while the final summary of the same run said 10. The two answer different
    questions (routes from the accounts this run starts from, against routes
    across the domain), so the on-screen figure carries its scope.
    """
    start_user_norm = (start_user or "").strip().lower()
    if start_user_norm == "owned":
        return "from the accounts you control"
    if start_users and len(start_users) > 1:
        return f"from {len(start_users)} selected accounts"
    if start_user:
        return f"from {mark_sensitive(start_user, 'user')}"
    return "across the domain"


def _route_count_phrase(count: int, scope_phrase: str) -> str:
    """Return ``"26 routes from ..."`` (or the bare number with no scope)."""
    if not scope_phrase:
        return f"{count:,}"
    noun = "route" if count == 1 else "routes"
    return f"{count:,} {noun} {scope_phrase}"


def _raw_walk_rows(progress: "AttackPathComputeProgress") -> list[Any]:
    """Return the raw graph-walk count row, under ``--debug`` only.

    The raw walk count is combinatorial and depth-sensitive (CLAUDE.md and
    ``attack_path_counts`` bar it from every panel), so a default run never
    shows it; a maintainer debugging the engine still sees it, labelled for
    what it is.
    """
    from adscan_core.output._state import is_debug_mode

    if not progress.raw_paths or not is_debug_mode():
        return []
    return [
        Text(
            f"Raw graph walks (debug, not a route count): {progress.raw_paths:,}",
            style="dim",
        )
    ]


def _render_attack_path_compute_progress(
    progress: "AttackPathComputeProgress",
    headline: "PathHeadline | None" = None,
    scope_phrase: str = "",
) -> Panel:
    """Build the live progress panel for the attack-path compute.

    Reads the mutable ``progress`` snapshot on every render so the elapsed timer,
    the per-principal DFS bar + ETA, and the post-DFS phase checklist all advance
    under the ``LiveSession`` auto-refresh even while the compute blocks the main
    thread between stage boundaries.
    """
    elapsed = progress.elapsed()
    done = progress.stage == "Complete"
    rows: list[Any] = []

    if done:
        # A control-mega-hub sampled materialization can return 0 concrete
        # routes even though the reachability set proves the domain is exposed.
        # Report the reachable figure so a bare "0" never reads as "nothing
        # found" (the reachable-routes panel below carries the actionable copy).
        #
        # Key the "sampled" label on the ACTUAL materialization-coverage signal
        # (``headline.sampled``, derived from the engine-stamped sampled/bounded
        # mode), NOT on "0 paths + any reachability". A COMPLETED DFS that returned
        # 0 routes is the true answer, not a truncation, and must read "complete"
        # (the honest "no validated routes"), never "Materialization sampled".
        sampled_materialization = headline is not None and bool(
            getattr(headline, "sampled", False)
        )
        if sampled_materialization:
            rows.append(
                Text.assemble(
                    ("Materialization sampled: ", "bold"),
                    (headline.label, "yellow"),  # type: ignore[union-attr]
                )
            )
        else:
            rows.append(
                Text.assemble(
                    ("Attack paths computed: ", "bold"),
                    (
                        _route_count_phrase(progress.final_paths, scope_phrase),
                        "green",
                    ),
                )
            )
        rows.extend(_raw_walk_rows(progress))
        if progress.nodes or progress.edges:
            rows.append(
                Text(
                    f"Graph: {progress.nodes:,} nodes · {progress.edges:,} edges",
                    style="dim",
                )
            )
        rows.append(
            Text(f"Elapsed: {_format_compute_duration(elapsed)}", style="dim")
        )
        return Panel(
            Group(*rows),
            title="Attack Paths · sampled"
            if sampled_materialization
            else "Attack Paths · complete",
            border_style="green",
            box=ROUNDED,
            padding=(0, 1),
        )

    # --- DFS phase — real progress bar + honest ETA --------------------------
    fraction = progress.principal_fraction()
    if fraction is not None:
        eta = progress.principal_eta_seconds()
        pct = int(round(fraction * 100))
        bar = Text.assemble(
            ("Enumerating paths  ", "bold"),
            ("[", "dim"),
            (_render_compute_progress_bar(fraction), "cyan"),
            ("] ", "dim"),
            (f"{progress.principals_done:,} / {progress.principals_total:,}", "bold"),
            (f"  ({pct}%)", "dim"),
        )
        if eta is not None and fraction < 1.0:
            bar.append(f"   ETA ~{_format_compute_duration(eta)}", style="cyan")
        rows.append(bar)
    else:
        # Pre-DFS graph prep / an indeterminate phase before the first principal.
        rows.append(Text.assemble(("Stage: ", "bold"), (progress.stage, "cyan")))

    # --- Post-DFS phase checklist (pending / running / done) -----------------
    checklist = progress.pipeline_checklist()
    if checklist:
        for label, state in checklist:
            glyph, style = _CHECKLIST_STATE_GLYPHS.get(state, ("·", "dim"))
            row_style = style if state != "pending" else "dim"
            rows.append(
                Text.assemble(
                    ("  ", ""),
                    (f"{glyph} ", style),
                    (label, row_style),
                )
            )

    rows.extend(_raw_walk_rows(progress))
    if progress.nodes or progress.edges:
        rows.append(
            Text(
                f"Graph: {progress.nodes:,} nodes · {progress.edges:,} edges",
                style="dim",
            )
        )
    rows.append(Text(f"Elapsed: {_format_compute_duration(elapsed)}", style="dim"))
    return Panel(
        Group(*rows),
        title=f"Attack Paths · {progress.stage}",
        border_style="cyan",
        box=ROUNDED,
        padding=(0, 1),
    )


class _AttackPathComputeProgressRenderable:
    """Rich renderable that re-reads the live progress snapshot each frame."""

    def __init__(
        self,
        progress: "AttackPathComputeProgress",
        headline: "PathHeadline | None" = None,
        scope_phrase: str = "",
    ) -> None:
        self._progress = progress
        #: Resolved once the compute is done, so the final frame (and the
        #: alt-screen-pop summary) can show reachable routes when a sampled
        #: materialization returned 0 concrete paths.
        self.headline = headline
        #: Which starting set the route count was computed from.
        self.scope_phrase = scope_phrase

    def __rich__(self) -> Panel:
        return _render_attack_path_compute_progress(
            self._progress, self.headline, self.scope_phrase
        )


def _emit_attack_path_compute_telemetry(
    shell: Any,
    domain: str,
    progress: "AttackPathComputeProgress",
) -> None:
    """Emit the one-shot ``attack_path_compute_performance`` event.

    Counts + per-stage seconds only (no path content / principal names). Skipped
    on a cache hit (no stage ran), so a fast re-run does not emit noise. This is
    what makes a future multi-hour compute diagnosable from a session recording.
    """
    if not progress.has_run():
        return
    from adscan_core import telemetry

    try:
        from adscan_internal.cli.common import build_lab_event_fields

        properties: dict[str, Any] = {
            "domain": mark_sensitive(domain, "domain"),
            **progress.telemetry_properties(),
        }
        try:
            properties.update(build_lab_event_fields(shell=shell, include_slug=False))
        except Exception:  # noqa: BLE001 — lab fields are best-effort enrichment
            pass
        telemetry.capture("attack_path_compute_performance", properties)
    except Exception as exc:  # noqa: BLE001 — telemetry must never break the flow
        telemetry.capture_exception(exc)
        from adscan_core.rich_output import print_exception

        print_exception(exception=exc)


def run_show_attack_paths(
    shell: BloodHoundShell,
    target_domain: str,
    *,
    start_user: str | None = None,
    start_users: list[str] | None = None,
    index: int | None = None,
    max_display: int = 10,
    max_depth: int = ATTACK_PATHS_MAX_DEPTH_USER,
    target: str = "highvalue",
    target_mode: str = "object",
    display_friendly: bool | None = None,
    allow_execution: bool = True,
    max_path_steps: int | None = None,
    no_cache: bool = False,
    keep_longest: bool = False,
    seen_path_keys: set[tuple[Any, ...]] | None = None,
    target_labels: tuple[str, ...] = (),
    terminal_relations: tuple[str, ...] = (),
) -> None:
    """Show attack paths and optionally a detailed path.

    ``keep_longest`` only affects the ``domain`` scope (no explicit start user /
    ``owned``): when False (default) the listing shows the most direct route to
    domain compromise; when True it shows the holistic longest kill chain.

    ``seen_path_keys`` is a cross-call de-duplication ledger keyed by
    ``(source, target, relations, status)``. When provided, any computed path
    whose key is already present is dropped BEFORE display/execution, and the
    surviving keys are added to the set. The multi-domain scan phase threads ONE
    shared set through its per-domain display sweep so a cross-domain path that a
    trust-connected domain's owned start set also discovers is shown exactly once
    (under the first domain that lists it), with full coverage preserved. Every
    other caller passes ``None`` (no de-duplication, byte-identical behaviour).

    ``target_labels`` narrows the result to paths that terminate at a specific
    named object (a group, host or OU) resolved via ``resolve_target_labels``.
    It is a POST-compute label filter over the identical ``target``-class compute
    — the returned set is a strict subset. Empty (the default) leaves the compute
    byte-identical.

    ``terminal_relations`` keeps only paths whose last real step uses one of the
    given relations (lower-case keys). It goes through the same summary filter
    as ``target_labels``, and that filter is applied by the one ``_compute_paths``
    closure used both for the first listing and for every post-execution refresh,
    so the execution loop can never be handed a path outside the filter.
    """
    from adscan_internal.services.attack_graph_service import (
        AttackPathSummaryFilters,
        get_attack_paths_cache_stats,
        get_attack_path_summaries,
        get_owned_domain_usernames_for_attack_paths,
    )
    from adscan_internal.services.membership_snapshot import (
        get_membership_snapshot_cache_stats,
    )
    from adscan_internal.services.cache_metrics import diff_stats
    from adscan_internal.rich_output import (
        print_attack_path_detail,
        print_attack_paths_summary,
    )
    from adscan_internal.cli.attack_path_execution import offer_attack_path_execution

    def _maybe_offer_execution(summary: dict[str, Any]) -> bool:
        # No TTY check here. ``_handle_path_detail`` is only reached when
        # the operator either picked a path from the questionary menu
        # (proves interactivity) or explicitly passed
        # ``--attack-path-index N`` (clear intent). The previous
        # ``sys.stdin.isatty()`` check was redundant AND wrong under
        # prompt_toolkit-managed shells where stdin is wrapped and
        # ``isatty()`` returns False even though the operator IS sitting
        # at an interactive terminal. ``offer_attack_path_execution`` is
        # never reached from ``adscan ci`` (CI takes the non-interactive
        # branch in ``_interactive_detail_loop`` and calls
        # ``offer_attack_paths_for_execution_summaries`` instead), so
        # there is no risk of ``Confirm.ask`` blocking a non-interactive
        # run via this code path.
        return offer_attack_path_execution(
            shell,
            domain=target_domain,
            summary=summary,
            allowed=execution_allowed_for_scope,
        )

    def _interactive_detail_loop(
        path_refs: list[dict[str, Any]],
    ) -> None:
        """Interactive selection loop over attack paths.

        Share-credential-hunt selection used to live in this menu but moved
        to its own dedicated phase ("SMB Share Exposure", after Password
        Spraying) so the attack-paths UX stays focused on path execution.
        """
        from adscan_internal.interaction import is_non_interactive as _is_non_interactive

        is_ci = bool(os.getenv("CI") or os.getenv("GITHUB_ACTIONS"))
        _non_interactive = is_ci or not sys.stdin.isatty() or _is_non_interactive(shell)

        # Share-credential hunt moved to its own phase (Phase 5: Share
        # Credential Hunt). The legacy helpers `_is_share_only`,
        # `_build_deduped_shares`, `_access_str`, `_SHARE_REL_KEYS`, and
        # `_ACCESS_LABELS` that used to live here were removed with that
        # migration — share rows no longer appear in the attack-paths menu.

        def _path_type_tag(path: dict[str, Any]) -> str:
            if str(path.get("compromise_class") or "").strip().lower() == "tier0_control":
                return "T0 Control"
            cls = (
                str(
                    path.get("outcome_class")
                    or path.get("compromise_class")
                    or path.get("target_outcome")
                    or ""
                )
                .strip()
                .lower()
            )
            if cls == "direct_compromise" or "domain_breaker" in cls:
                return "Domain Control"
            if cls == "tier0_foothold":
                return "T0 Foothold"
            if (
                cls in {"followup_terminal", "graph_extension"}
                or "privileged_escalator" in cls
            ):
                return "Escalation"
            if cls == "pivot":
                return "Pivot"
            return "Path"

        def _path_source_target(path: dict[str, Any]) -> tuple[str, str]:
            nodes = path.get("nodes") if isinstance(path.get("nodes"), list) else []
            source = str(path.get("source") or (nodes[0] if nodes else "") or "")
            target = str(path.get("target") or (nodes[-1] if nodes else "") or "")
            if not source or not target:
                title = str(path.get("title") or "")
                if "->" in title:
                    parts = [p.strip() for p in title.split("->")]
                    source = source or (parts[0] if parts else "")
                    target = target or (parts[-1] if parts else "")
            return source, target

        def _mark_node(name: str, path: dict[str, Any] | None = None) -> str:
            # The CLI node SSOT: humanized, intra-domain realm dropped (the
            # domain is in the panel header), marked for telemetry. ``path`` is
            # the route the node belongs to: it says whether the node is a group,
            # which keeps the directory's own casing.
            from adscan_core.output._attack_paths import format_cli_node
            from adscan_core.reporting.principal_display import node_identity_scope

            with node_identity_scope(records=[path] if path else None):
                return format_cli_node(name, target_domain)

        def _handle_path_detail(path: dict[str, Any], display_idx: int) -> None:
            print_attack_path_detail(
                target_domain,
                path,
                index=display_idx,
                search_mode_label=summary_search_mode_label,
            )
            # ``_maybe_offer_execution`` returns "did state change / should we
            # refresh": True on real execution OR a blocked-path pivot probe
            # that persisted viability evidence; False on No / config-closed /
            # gate-refused with no pivot. Capture it — recompute the whole path
            # set only when something the sort key reads actually changed.
            executed = _maybe_offer_execution(path)
            # Recompute + re-render the attack-paths table only when execution
            # or a pivot probe actually changed state.  Reasons:
            #   - Execution succeeded → edge status moved to attempted/
            #     exploited and the canonical sort key (status_order)
            #     deprioritises it on the next render.
            #   - Path was blocked + pivot probe ran → new persisted
            #     pivot evidence is consumed by the inference layer and
            #     the annotation now marks every path sharing the same
            #     unreachable target with ``viability_rank=1`` so the
            #     canonical sort buries them.
            #   - User declined / gate refused / inference skipped probe
            #     → ``executed`` is False and nothing sort-relevant was
            #     persisted (readiness metadata is a copy, never saved), so
            #     the current view is already correct — skip the wasted
            #     cache-drop + DFS + minimize.
            # In CTF AND audit workspaces, once the domain is compromised the
            # owned-scope path list is exhausted — skip the recompute +
            # re-display so the operator lands cleanly on the post-compromise
            # flow without an extra engine-selection prompt or path list.
            # CTF: post-compromise is flags/cleanup. Audit: the holistic
            # remaining-paths view is rendered later from the DOMAIN scope by
            # the "Audit Post-Compromise: Remaining Attack Paths" block in
            # run_enumeration (paths to domain compromise from ANY low-priv,
            # not just from owned users) — re-offering owned-scope paths here
            # would be redundant and misleading.
            _now_pwned = (
                str(
                    getattr(shell, "domains_data", {})
                    .get(target_domain, {})
                    .get("auth")
                    or ""
                )
                .strip()
                .lower()
                == "pwned"
            )
            if _now_pwned and policy_settings.policy_environment(shell) is not None:
                return
            if not executed:
                # No execution and no pivot probe persisted anything the sort
                # key reads — the current view is already correct, so skip the
                # DFS + minimize entirely.
                return
            # Symmetry with the CI/non-interactive flow: recompute so the
            # operator sees the freshest post-execution state. The structural
            # epoch is the sole cache arbiter — no imperative drop. The
            # execution just wrote to the on-disk graph, so ``_compute_paths()``
            # (which calls ``get_attack_path_summaries``) MISSes on a topology
            # change (a new derived/AdminTo edge -> re-keyed -> fresh compute) or
            # HITs-with-status-re-derive on a status-only write. Either way the
            # returned set reflects the write.
            path_refs[:] = _compute_paths()
            if path_refs:
                # Annotate before sort/render so the canonical sort key
                # reads ``meta["execution_target_viability_status"]``
                # (now updated with the latest pivot-probe evidence).
                # Without this, paths sharing the just-confirmed
                # unreachable target would re-surface at the top.
                try:
                    from adscan_internal.cli.attack_path_execution import (
                        _annotate_execution_readiness as _annotate,
                    )
                    path_refs[:] = _annotate(
                        shell,
                        domain=target_domain,
                        summaries=path_refs,
                        context_username=None,
                        context_password=None,
                    )
                except Exception as _annotate_exc:
                    telemetry.capture_exception(_annotate_exc)
                    print_exception(exception=_annotate_exc)
                _sorted = print_attack_paths_summary(
                    target_domain,
                    path_refs,
                    max_display=max_display,
                    max_path_steps=max_path_steps,
                    search_mode_label=summary_search_mode_label,
                    show_sections=show_sections,
                )
                if _sorted:
                    path_refs[:] = _sorted

        # `_handle_share_scan` used to live here. The share credential hunt
        # moved to its own dedicated phase (Phase 7: SMB Share Exposure,
        # after Password Spraying), so the attack-paths menu no longer
        # offers it — keeping the UX focused on path execution only.

        # The interactive menu below lists the top ``max_display`` routes: that
        # cap is for a human reading a menu. The unattended branch hands the
        # execution seam the FULL list (see the comment there).
        attack_paths = path_refs[:max_display]

        while True:
            # ── CI / non-interactive fallback ──────────────────────────────────
            if _non_interactive:
                if not path_refs:
                    return
                from adscan_internal import print_info_debug as _dbg
                # Mirror the interactive gate: only EXECUTE when the start
                # principal is owned (scope=owned / domain pwned / explicit owned
                # user). A non-owned start user lists paths but is not executed —
                # you cannot run an attack path from a principal you don't control.
                if not execution_allowed_for_scope:
                    _dbg(
                        f"[attack_paths] non-interactive: listing only, execution "
                        f"NOT offered (start principal not owned): "
                        f"start_user={start_user_norm!r} domain={target_domain}"
                    )
                    return
                _dbg(
                    f"[attack_paths] non-interactive execution: "
                    f"is_ci={is_ci!r} isatty={sys.stdin.isatty()!r} "
                    f"paths={len(path_refs)} domain={target_domain}"
                )
                # Use the execution framework that auto-selects and auto-confirms
                # in non-interactive mode, rather than _handle_path_detail which
                # gates on sys.stdin.isatty() and blocks execution in `adscan ci`.
                #
                # ``recompute_summaries`` is the closure that re-runs the
                # original scan with the same scope/principals/depth/target
                # the operator (or ``adscan ci``) invoked. Wiring it here is
                # what stops the infinite re-prompt loop after a successful
                # execution: without it, ``_refresh_summaries`` reuses the
                # closure-captured ``summaries`` list (computed BEFORE the
                # attack ran, with ``status='theoretical'``), the path stays
                # actionable by :func:`_path_is_actionable_for_execution_prompt`,
                # and the loop re-selects the same path forever.
                #
                # Every other caller of ``offer_attack_paths_for_execution_summaries``
                # in ``attack_path_execution.py`` already passes this callback —
                # the CI branch was the only outlier. The structural test in
                # ``tests/unit/cli/test_attack_path_ci_refresh_callback.py``
                # locks the invariant so future regressions fail loud.
                #
                # We intentionally do NOT pass ``execute_only_statuses`` or
                # ``auto_continue_theoretical_in_non_interactive`` here —
                # both are now the canonical defaults inside the function
                # for non-interactive callers (theoretical-only filter,
                # auto-converge when no theoretical remain). Keeping them
                # implicit here makes the policy live in one place and
                # ensures future callers that forget to pass them still
                # inherit the safe behaviour.
                from adscan_internal.cli.attack_path_execution import (
                    offer_attack_paths_for_execution_summaries as _offer_exec,
                )
                # Hand over the FULL route list with the display cap kept as
                # the display cap: the panel then reads "Found 26, showing 20"
                # rather than presenting the truncated 20 as everything found,
                # and an unattended run is not silently limited to the first 20
                # candidates by a limit that exists for a human reading a menu
                # (the post-execution refresh already re-offers from the full
                # recompute, so the first round must not be narrower than the
                # rest). The snapshot labels name the computation that produced
                # the list, so no consumer mistakes an owned-scope listing for
                # the domain listing.
                _offer_exec(
                    shell,
                    target_domain,
                    summaries=path_refs,
                    max_display=max_display,
                    recompute_summaries=_compute_paths,
                    snapshot_scope=_snapshot_scope,
                    snapshot_target=_snapshot_target,
                    snapshot_target_mode=_snapshot_target_mode,
                )
                return

            # ── Structured questionary menu with sections ──────────────────────
            try:
                import questionary as _q  # type: ignore
                from adscan_core.prompting import questionary_style

                _SEP = "─" * 76
                choices: list[Any] = []

                if attack_paths:
                    choices.append(_q.Separator(f"  Attack Paths  {'─' * 58}"))
                    for i, path in enumerate(attack_paths):
                        source, target = _path_source_target(path)
                        tag = _path_type_tag(path)
                        status = str(path.get("status") or "theoretical")
                        status_suffix = (
                            f"  [{status}]" if status != "theoretical" else ""
                        )
                        label = (
                            f"  {i + 1}.  [{tag}]  "
                            f"{_mark_node(source, path)} → {_mark_node(target, path)}{status_suffix}"
                        )
                        choices.append(_q.Choice(title=label, value=f"path:{i}"))

                choices.append(_q.Separator(f"  {_SEP}"))
                choices.append(_q.Choice(title="  Exit", value="exit"))

                result = _q.select(
                    "Select an action:",
                    choices=choices,
                    style=questionary_style(_q),
                ).ask()

                if result is None or result == "exit":
                    return
                if isinstance(result, str) and result.startswith("path:"):
                    idx = int(result.split(":", 1)[1])
                    _handle_path_detail(attack_paths[idx], idx + 1)
                    # CTF and audit: if the execution just compromised the
                    # domain, exit the owned-scope selection loop. The audit
                    # holistic remaining-paths view is rendered later from the
                    # DOMAIN scope by the post-compromise block in
                    # run_enumeration; re-offering owned-scope paths here is
                    # redundant once the domain is owned.
                    _pwned_after = (
                        str(
                            getattr(shell, "domains_data", {})
                            .get(target_domain, {})
                            .get("auth")
                            or ""
                        )
                        .strip()
                        .lower()
                        == "pwned"
                    )
                    if _pwned_after and policy_settings.policy_environment(shell) is not None:
                        return
                    continue

            except Exception:
                # ── Plain text fallback (no questionary) ──────────────────────
                flat: list[str] = [
                    f"{i + 1}. [{_path_type_tag(p)}] "
                    + _mark_node(_path_source_target(p)[0], p)
                    + " → "
                    + _mark_node(_path_source_target(p)[1], p)
                    for i, p in enumerate(attack_paths)
                ]
                flat.append("0. Exit")

                if hasattr(shell, "_questionary_select"):
                    flat_with_exit = flat[:-1] + ["Exit"]
                    sel = _prompt_events.ask_as("attack_graph_reports.run_show_attack_paths.interactive_detail_loop.select_action", shell._questionary_select)("Select an action:", flat_with_exit)
                    if sel is None or sel >= len(flat_with_exit) - 1:
                        return
                    if sel < len(attack_paths):
                        _handle_path_detail(attack_paths[sel], sel + 1)
                        _pwned_after = (
                            str(
                                getattr(shell, "domains_data", {})
                                .get(target_domain, {})
                                .get("auth")
                                or ""
                            )
                            .strip()
                            .lower()
                            == "pwned"
                        )
                        if _pwned_after and policy_settings.policy_environment(shell) is not None:
                            return
                    continue

                raw = _prompt_events.ask_as("attack_graph_reports.run_show_attack_paths.interactive_detail_loop.select_0_exit", Prompt.ask)("Select (0 to exit)", default="1")
                try:
                    n = int(raw)
                except ValueError:
                    n = 1
                if n <= 0:
                    return
                if 1 <= n <= len(attack_paths):
                    _handle_path_detail(attack_paths[n - 1], n)
                continue

    if target_domain not in shell.domains:
        marked_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_domain}' is not configured. Please add or select a valid domain."
        )
        return

    cache_before = get_attack_paths_cache_stats(domain=target_domain)
    membership_cache_before = get_membership_snapshot_cache_stats()

    start_user_norm = (start_user or "").strip().lower()
    # The scope label persisted with the attack-path snapshot: the SAME branch
    # ``_compute_paths`` takes below, so the file says which listing it holds.
    _snapshot_scope = (
        "owned"
        if start_user_norm == "owned"
        else "principals"
        if start_users and len(start_users) > 1
        else "user"
        if start_user
        else "domain"
    )

    # Domain-wide all-targets is a DEV-ONLY lens (see attack_path_domain_all_policy).
    # Domain scope = no explicit start user / users / owned. On that combination in
    # a production run, coerce target="all" → "highvalue": the all-targets domain
    # sweep cannot complete on a large directory and the report/execution flows
    # never use it. A maintainer's dev session keeps it (the engine and the debug
    # script are never touched).
    _is_domain_scope = (
        not start_user_norm and not start_user and not (start_users and len(start_users) > 1)
    )
    if _is_domain_scope:
        from adscan_internal.services.attack_path_domain_all_policy import (
            DOMAIN_ALL_UNSUPPORTED_NOTE,
            is_domain_scope_all_targets,
            is_dev_override_active,
        )

        if is_domain_scope_all_targets("domain", target):
            if is_dev_override_active():
                print_warning(
                    "Running domain-wide all-targets discovery (dev override). This "
                    "mode can exhaust memory and bound out on a large directory."
                )
            else:
                print_warning(DOMAIN_ALL_UNSUPPORTED_NOTE)
                target = "highvalue"
    # Snapshot labels, bound under their own names: the detail loop below binds
    # a local ``target`` of its own (a path's endpoint).
    _snapshot_target = target
    _snapshot_target_mode = target_mode

    # Two-section display (HV first + pivot section) is active when target="all".
    show_sections = target == "all"
    # When show_sections is active the panel header already shows 🎯/⚠ counts,
    # so the "Mode:" label is redundant — suppress it.
    summary_search_mode_label = (
        None
        if show_sections
        else describe_search_mode_label("low_priv")
        if target == "lowpriv"
        else describe_search_mode_label("direct_compromise")
        if str(target_mode or "impact").strip().lower() == "tier0"
        else describe_search_mode_label("followup_terminal")
    )
    domain_auth = (
        str(getattr(shell, "domains_data", {}).get(target_domain, {}).get("auth") or "")
        .strip()
        .lower()
    )
    # Execution is only meaningful from a principal we already CONTROL (owned):
    # you cannot run an attack path starting at a node you have not compromised.
    # Offered when the `owned` scope (all owned users) is used, the domain is
    # already pwned, OR the explicit start principal(s) are themselves owned
    # (e.g. `attack_paths manager.htb raven` when raven is in domains_data
    # owned). A non-owned explicit start user still LISTS paths but is never
    # offered execution.
    _owned_norm = {
        (u or "").split("@", 1)[0].strip().lower()
        for u in get_owned_domain_usernames_for_attack_paths(shell, target_domain)
    }
    _owned_norm.discard("")
    execution_allowed_for_scope = _execution_allowed_for_start(
        allow_execution=allow_execution,
        start_user_norm=start_user_norm,
        start_users=start_users,
        domain_auth=domain_auth,
        owned_norm=_owned_norm,
    )
    max_paths_compute = _resolve_attack_paths_compute_cap(max_display)

    from adscan_internal.services.attack_path_progress import (
        AttackPathComputeProgress,
    )

    _compute_progress = AttackPathComputeProgress(started_at=time.monotonic())

    def _sort_paths(paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # Canonical UX ordering — same single source of truth used by the
        # table renderer and any selector prompt downstream. The canonical
        # key already groups by priority class (Tier 0 → high-value → pivot)
        # before applying choke-point ranking, so sectioned mode does not
        # need a secondary regroup.
        from adscan_internal.rich_output import order_attack_paths_for_display

        _order_t0 = time.monotonic()
        ordered = order_attack_paths_for_display(paths)
        _compute_progress.record_ordering(time.monotonic() - _order_t0)
        return ordered

    _terminal_relations = tuple(
        str(relation or "").strip().lower()
        for relation in (terminal_relations or ())
        if str(relation or "").strip()
    )
    _summary_filters = (
        AttackPathSummaryFilters(
            target_labels=tuple(target_labels),
            terminal_relations=_terminal_relations,
        )
        if target_labels or _terminal_relations
        else None
    )

    def _compute_paths() -> list[dict[str, Any]]:
        if start_user_norm == "owned":
            owned_users = get_owned_domain_usernames_for_attack_paths(
                shell, target_domain
            )
            if not owned_users:
                marked_domain = mark_sensitive(target_domain, "domain")
                print_warning(
                    f"No eligible owned domain users found for {marked_domain}."
                )
                return []
            owned_paths = get_attack_path_summaries(
                shell,
                target_domain,
                scope="owned",
                max_depth=max_depth,
                enumeration_cap=max_paths_compute,
                target=target,
                target_mode=target_mode,
                summary_filters=_summary_filters,
                display_friendly=display_friendly,
                no_cache=no_cache,
            )
            if not owned_paths:
                marked_domain = mark_sensitive(target_domain, "domain")
                scope = (
                    "Tier-0 targets" if target_mode == "tier0" else "high-value targets"
                )
                print_warning(
                    "No attack paths found for owned users in "
                    f"{marked_domain} (users: {len(owned_users)}). "
                    f"Try `attack_paths <domain> owned --all` to include all targets "
                    f"instead of only {scope.lower()}."
                )
                return []
            return _sort_paths(owned_paths)
        if start_users and len(start_users) > 1:
            principal_paths = get_attack_path_summaries(
                shell,
                target_domain,
                scope="principals",
                principals=start_users,
                max_depth=max_depth,
                enumeration_cap=max_paths_compute,
                target=target,
                target_mode=target_mode,
                summary_filters=_summary_filters,
                display_friendly=display_friendly,
                no_cache=no_cache,
            )
            if not principal_paths:
                marked_users = ", ".join(mark_sensitive(u, "user") for u in start_users)
                print_warning(f"No attack paths found for users: {marked_users}.")
            return _sort_paths(principal_paths)
        if start_user:
            user_paths = get_attack_path_summaries(
                shell,
                target_domain,
                scope="user",
                username=start_user,
                max_depth=max_depth,
                enumeration_cap=max_paths_compute,
                target=target,
                target_mode=target_mode,
                summary_filters=_summary_filters,
                display_friendly=display_friendly,
                no_cache=no_cache,
            )
            return _sort_paths(user_paths)
        domain_paths = get_attack_path_summaries(
            shell,
            target_domain,
            scope="domain",
            max_depth=max_depth,
            enumeration_cap=max_paths_compute,
            target=target,
            target_mode=target_mode,
            summary_filters=_summary_filters,
            display_friendly=display_friendly,
            no_cache=no_cache,
            keep_longest=keep_longest,
        )
        return _sort_paths(domain_paths)

    # Pre-flight: a static one-shot panel showing the graph scale, the top control
    # hubs and whether discovery WILL route to the sampled fallback engine — the
    # routing decision ADscan already takes silently. Rendered ONCE per domain per
    # command (a shell-scoped guard covers a multi-call command so a scan sweep
    # does not repeat it), before the compute. It reads counts off the graph and
    # runs the cheap predictor only — it never triggers a path compute.
    _render_attack_path_preflight(shell, target_domain)

    # The compute is a single blocking synchronous call whose containment filter
    # can run for a very long time on large graphs (2h+ on a 774-host scan). Wrap
    # it in a LiveSession so the operator sees the current stage, running path
    # count, elapsed and throughput instead of a frozen elapsed-only counter. The
    # panel refreshes from the stage boundaries the compute already crosses (via
    # the ``attack_path_progress`` observer) — the compute stays synchronous and
    # its results are byte-identical. Non-interactive / CI runs auto-fall back to
    # the inline digest (collapsed, one line per stage).
    from adscan_core.tui import LiveSession, LiveSessionConfig
    from adscan_internal.services import attack_path_progress as _app_progress
    from adscan_internal.services.attack_graph_service import (
        preselect_dev_engine_for_display,
    )

    _progress_renderable = _AttackPathComputeProgressRenderable(
        _compute_progress,
        scope_phrase=_attack_path_scope_phrase(
            start_user=start_user, start_users=start_users
        ),
    )

    def _compute_progress_summary(console: Any) -> None:
        try:
            console.print(
                _render_attack_path_compute_progress(
                    _compute_progress,
                    _progress_renderable.headline,
                    _progress_renderable.scope_phrase,
                )
            )
        except Exception:  # noqa: BLE001 — the recap must never break the flow
            pass

    # Resolve the dev engine/parallelism selection BEFORE entering the LiveSession
    # alt-screen — otherwise the in-compute questionary pickers fire underneath the
    # alt-screen (hidden, unanswerable) and the run hangs until Ctrl-C. No-op in
    # production (resolves to local/sequential without prompting).
    with preselect_dev_engine_for_display(shell), LiveSession(
        _progress_renderable,
        config=LiveSessionConfig(refresh_per_second=8, alt_screen=True),
        summary=_compute_progress_summary,
    ) as _progress_session:
        _compute_progress.on_update = lambda _p: _progress_session.update(
            _progress_renderable
        )
        with _app_progress.track_compute_progress(_compute_progress):
            path_refs = _compute_paths()
        _compute_progress.mark_done(final_paths=len(path_refs))
        # Materialization returned 0 concrete routes but the domain may still be
        # reachable (control-mega-hub sampled fallback). Resolve the shared
        # headline so the final compute frame + the summary reprint show the
        # reachable figure instead of a bare "0".
        if not path_refs:
            _reach_headline, _, _, _ = _resolve_attack_path_reachability_headline(
                shell, target_domain
            )
            if _headline_has_reachability(_reach_headline):
                _progress_renderable.headline = _reach_headline
        _progress_session.update(_progress_renderable)

    _emit_attack_path_compute_telemetry(shell, target_domain, _compute_progress)

    cache_after = get_attack_paths_cache_stats(domain=target_domain)
    membership_cache_after = get_membership_snapshot_cache_stats()

    cache_delta = diff_stats(
        before=cache_before,
        after=cache_after,
        keys=("hits", "misses", "stores", "skips", "evictions", "invalidations"),
    )
    snapshot_delta = diff_stats(
        before=membership_cache_before,
        after=membership_cache_after,
        keys=("hits", "misses", "reloads", "loaded"),
    )

    print_info_debug(
        "[attack_paths] cache summary: "
        f"domain={mark_sensitive(target_domain, 'domain')} "
        f"paths_hits={cache_delta['hits']} paths_misses={cache_delta['misses']} "
        f"paths_stores={cache_delta['stores']} paths_skips={cache_delta['skips']} "
        f"paths_evictions={cache_delta['evictions']} paths_invalidations={cache_delta['invalidations']} "
        f"membership_hits={snapshot_delta['hits']} membership_misses={snapshot_delta['misses']} "
        f"membership_reloads={snapshot_delta['reloads']} membership_loaded={snapshot_delta['loaded']}"
    )

    # Share-exposure data is computed and displayed by the dedicated Phase 7
    # "SMB Share Exposure" (see ``share_exposure_phase.run_smb_share_exposure_phase``)
    # rather than mixed into the attack-paths UX. The attack-paths flow
    # now stays focused on path execution only.

    # Cross-call de-duplication for the multi-domain phase display sweep. Each
    # per-domain owned view is computed over the trust-union owned set (full
    # coverage), so a cross-domain path is discoverable from more than one
    # domain's view. The shared ``seen_path_keys`` ledger keeps each unique path
    # (keyed by source/target/relations/status) in exactly the FIRST domain that
    # lists it, dropping the duplicate from later domains before display AND
    # execution. When ``seen_path_keys`` is None (every non-phase caller) this is
    # a no-op.
    if seen_path_keys is not None and path_refs:
        def _path_dedup_key(path: dict[str, Any]) -> tuple[Any, ...]:
            return (
                path.get("source"),
                path.get("target"),
                tuple(path.get("relations") or []),
                path.get("status"),
            )

        deduped: list[dict[str, Any]] = []
        for _path in path_refs:
            _k = _path_dedup_key(_path)
            if _k in seen_path_keys:
                continue
            seen_path_keys.add(_k)
            deduped.append(_path)
        path_refs = deduped

    if not path_refs and _terminal_relations:
        # The filter emptied the listing. Say so instead of the domain-wide
        # reachability panel, which would describe routes the filter excluded.
        print_warning(
            "No attack path in this scope ends with "
            f"{', '.join(_terminal_relations)}. Nothing was executed."
        )
        return

    if not path_refs:
        # A control-mega-hub sampled materialization can return 0 concrete routes
        # while the reachability set still proves the domain is exposed. Give the
        # operator the actionable reachable-routes panel (routes + Tier-0 reach +
        # choke-point pointer) instead of a bare "No attack paths recorded".
        _reach_headline, _reach_tier0, _reach_sources, _reach_tier2 = (
            _resolve_attack_path_reachability_headline(shell, target_domain)
        )
        if _headline_has_reachability(_reach_headline):
            print_panel(
                Group(
                    *_render_sampled_reachability_rows(
                        _reach_headline, _reach_tier0, _reach_sources, _reach_tier2
                    )
                ),
                title="[bold]Attack paths · reachable[/]",
                border_style="yellow",
                title_align="left",
                padding=(1, 2),
            )
        else:
            print_warning("No attack paths recorded for this domain.")
        return

    # Annotate execution readiness BEFORE the table sort. The canonical sort
    # key in ``order_attack_paths_for_display`` reads
    # ``meta["execution_target_viability_status"]`` to demote paths whose
    # exec target is unreachable from the current vantage. Without this,
    # the table and the execution-selector below would sort differently —
    # the table would surface unreachable-target paths first while the
    # execution flow correctly buries them.
    try:
        from adscan_internal.cli.attack_path_execution import (
            _annotate_execution_readiness as _annotate,
        )
        path_refs = _annotate(
            shell,
            domain=target_domain,
            summaries=path_refs,
            context_username=None,
            context_password=None,
        )
    except Exception as _annotate_exc:
        telemetry.capture_exception(_annotate_exc)
        print_exception(exception=_annotate_exc)
        # Non-fatal: fall through with un-annotated paths so the table still
        # renders. The viability deboost is lost for this call but the
        # execution-selector will still annotate later.

    # Privilege blast radius: collapse any source+right that fans out over many
    # targets into ONE capability line above the per-path table (the table rows
    # below are unchanged). Presentation-only view over the same materialized
    # graph — see ``attack_fanout_rollup``. Best-effort; never blocks the table.
    try:
        from adscan_internal.cli.post_scan_suggestions import build_recap_fanout_steps
        from adscan_internal.cli.widgets.scan_recap import (
            render_fanout_capability_lines,
        )

        _fanout_steps = build_recap_fanout_steps(shell, target_domain, max_steps=5)
        _fanout_lines = render_fanout_capability_lines(_fanout_steps, with_header=False)
        if _fanout_lines:
            print_panel(
                Group(*_fanout_lines),
                title="[bold]Privilege blast radius[/]",
                border_style=ADSCAN_PRIMARY,
                title_align="left",
                padding=(1, 2),
            )
    except Exception as _fanout_exc:  # noqa: BLE001 - never block the listing
        telemetry.capture_exception(_fanout_exc)
        print_exception(exception=_fanout_exc)

    _sorted_refs = print_attack_paths_summary(
        target_domain,
        path_refs,
        max_display=max_display,
        max_path_steps=max_path_steps,
        search_mode_label=summary_search_mode_label,
        show_sections=show_sections,
    )

    # Index-based selection must address the same canonical UX order as the
    # rendered table; otherwise a user-provided `--attack-path-index N` would
    # pick a different path than the one shown at row N.
    indexable_refs = _sorted_refs or path_refs

    if index is None:
        _interactive_detail_loop(indexable_refs)
        return

    if index < 1 or index > len(indexable_refs):
        print_warning("Invalid path index.")
        return

    selected = indexable_refs[index - 1]
    print_attack_path_detail(
        target_domain,
        selected,
        index=index,
        search_mode_label=summary_search_mode_label,
    )
    _maybe_offer_execution(selected)


def run_show_attack_steps(
    shell: BloodHoundShell,
    target_domain: str,
    *,
    start_user: str | None = None,
    max_display: int = 10,
    relation_filter: str | None = None,
) -> None:
    """Show raw attack-graph steps (edges) for a domain (optionally for one user)."""
    from adscan_internal.rich_output import (
        print_attack_steps_summary,
        print_error,
        print_warning,
    )
    from adscan_internal.rich_output import mark_sensitive
    from adscan_internal.services.attack_graph_service import (
        compute_display_steps_for_domain,
    )

    def _render_local_cred_domain_reuse_clusters(
        *,
        graph: dict[str, Any],
        relation_terms: set[str] | None,
    ) -> None:
        """Render compact summary for LocalCredToDomainReuse clusters."""
        if start_user:
            return
        if relation_terms and not (
            {"localcredtodomainreuse", "localcredreusesource"} & relation_terms
        ):
            return

        nodes = graph.get("nodes")
        edges = graph.get("edges")
        if not isinstance(nodes, dict) or not isinstance(edges, list):
            return

        def _node_label(node_id: str) -> str:
            node = nodes.get(node_id)
            if not isinstance(node, dict):
                return node_id
            return str(node.get("label") or node.get("name") or node_id)

        cluster_meta: dict[str, dict[str, str]] = {}
        for node_id, node in nodes.items():
            if not isinstance(node, dict):
                continue
            props = node.get("properties")
            if not isinstance(props, dict):
                continue
            if str(props.get("cluster_type") or "").strip() != "local_credential_reuse":
                continue
            cluster_meta[str(node_id)] = {
                "fingerprint": str(props.get("credential_fingerprint") or "").strip(),
                "credential_type": str(props.get("credential_type") or "").strip()
                or "-",
            }

        if not cluster_meta:
            return

        hosts_by_cluster: dict[str, set[str]] = {
            cluster_id: set() for cluster_id in cluster_meta
        }
        users_by_cluster: dict[str, set[str]] = {
            cluster_id: set() for cluster_id in cluster_meta
        }
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            relation = str(edge.get("relation") or "").strip().lower()
            src_id = str(edge.get("from") or "").strip()
            dst_id = str(edge.get("to") or "").strip()
            if (
                relation == "localcredreusesource"
                and dst_id in hosts_by_cluster
                and src_id
            ):
                hosts_by_cluster[dst_id].add(_node_label(src_id))
            elif (
                relation == "localcredtodomainreuse"
                and src_id in users_by_cluster
                and dst_id
            ):
                users_by_cluster[src_id].add(_node_label(dst_id))

        rows_with_key: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
        for cluster_id, meta in cluster_meta.items():
            hosts = sorted(hosts_by_cluster.get(cluster_id, set()), key=str.lower)
            users = sorted(users_by_cluster.get(cluster_id, set()), key=str.lower)
            if not hosts and not users:
                continue
            hosts_preview = ", ".join(
                mark_sensitive(host, "hostname") for host in hosts[:3]
            )
            users_preview = ", ".join(
                mark_sensitive(user, "user") for user in users[:3]
            )
            if len(hosts) > 3:
                hosts_preview += f" (+{len(hosts) - 3} more)"
            if len(users) > 3:
                users_preview += f" (+{len(users) - 3} more)"
            rows_with_key.append(
                (
                    (-len(users), -len(hosts), str(meta.get("fingerprint") or "")),
                    {
                        "Credential Cluster": mark_sensitive(
                            str(meta.get("fingerprint") or "-"), "service"
                        ),
                        "Credential Type": str(meta.get("credential_type") or "-"),
                        "Source Hosts": len(hosts),
                        "Domain Users": len(users),
                        "Hosts": hosts_preview or "-",
                        "Users": users_preview or "-",
                    },
                )
            )

        if not rows_with_key:
            return
        rows = [row for _, row in sorted(rows_with_key, key=lambda item: item[0])]
        print_info_table(
            rows,
            [
                "Credential Cluster",
                "Credential Type",
                "Source Hosts",
                "Domain Users",
                "Hosts",
                "Users",
            ],
            title="Local Credential Reuse (Domain) Clusters",
        )

    if target_domain not in shell.domains:
        marked_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_domain}' is not configured. Please add or select a valid domain."
        )
        return

    steps = compute_display_steps_for_domain(shell, target_domain, username=start_user)
    wanted_relations: set[str] | None = None
    if relation_filter:
        wanted_relations = {
            part.strip().lower()
            for part in str(relation_filter).split(",")
            if part.strip()
        }
        steps = [
            step
            for step in steps
            if str(step.get("action") or "").strip().lower() in wanted_relations
        ]
    if not steps:
        if start_user:
            print_warning(
                f"No attack steps recorded for user {mark_sensitive(start_user, 'user')}."
            )
        else:
            print_warning("No attack steps recorded for this domain.")
        return

    print_attack_steps_summary(
        target_domain,
        steps,
        max_display=max_display,
        start_user=start_user,
    )
    try:
        graph = load_attack_graph(shell, target_domain)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return
    if isinstance(graph, dict):
        _render_local_cred_domain_reuse_clusters(
            graph=graph,
            relation_terms=wanted_relations,
        )


def enumerate_user_aces(
    shell: BloodHoundShell,
    domain: str,
    username: str,
    password: str,
    group: str | None = None,
    cross_domain: bool | None = None,
) -> None:
    """Enumerate critical ACEs via BloodHound CE and offer exploitation.

    This function was extracted from the legacy ``enumerate_user_aces`` method
    in `adscan.py` to separate CLI orchestration from the shell class.
    """
    try:
        pwned_domains: list[str] = []
        if cross_domain:
            pwned_domains = [
                dom
                for dom, data in shell.domains_data.items()
                if data.get("auth", "").lower() == "pwned"
            ]

        used_high_value_filter = False
        output = ""

        if group:
            marked_group = mark_sensitive(group, "user")
            marked_domain = mark_sensitive(domain, "domain")
            print_info(
                f"Enumerating ACEs for group {marked_group} on high-value targets"
            )
            used_high_value_filter = True
            raw_aces = shell._get_graph_service().get_critical_aces(  # type: ignore[attr-defined]
                source_domain=domain,
                high_value=True,
                username=group,
                target_domain="all",
                relation="all",
            )
        elif cross_domain:
            marked_domain = mark_sensitive(domain, "domain")
            print_info(f"Enumerating ACEs for domain {marked_domain} on other domains")
            raw_aces = shell._get_graph_service().get_critical_aces(  # type: ignore[attr-defined]
                source_domain=domain,
                high_value=False,
                username="all",
                target_domain="all",
                relation="all",
            )
            if pwned_domains:
                blocked = {d.lower() for d in pwned_domains}
                raw_aces = [
                    a
                    for a in raw_aces
                    if str(a.get("targetDomain") or "").lower() not in blocked
                ]
        else:
            marked_username = mark_sensitive(username, "user")
            marked_domain = mark_sensitive(domain, "domain")
            print_info(
                f"Enumerating ACEs for user {marked_username} on high-value targets"
            )
            used_high_value_filter = True
            raw_aces = shell._get_graph_service().get_critical_aces(  # type: ignore[attr-defined]
                source_domain=domain,
                high_value=True,
                username=username,
                target_domain="all",
                relation="all",
            )

        aces = []
        for ace in raw_aces or []:
            source_domain_value = str(ace.get("sourceDomain") or domain)
            target_domain_value = str(ace.get("targetDomain") or domain)
            if source_domain_value.lower() == "n/a":
                source_domain_value = domain
            if target_domain_value.lower() == "n/a":
                target_domain_value = domain

            aces.append(
                {
                    "origen": ace.get("source", ""),
                    "tipoorigen": ace.get("sourceType", "Unknown"),
                    "dominio_origen": source_domain_value,
                    "destino": ace.get("target", ""),
                    "tipodestino": ace.get("targetType", "Unknown"),
                    "dominio_destino": target_domain_value,
                    "acl": ace.get("relation", ""),
                    "target_enabled": bool(ace.get("targetEnabled", True)),
                    "target_object_id": ace.get("targetObjectId", ""),
                }
            )

        # If no high-value ACEs were found and high-value filter was used, retry without it
        if not aces and not cross_domain and used_high_value_filter:
            print_error("No high-value ACEs found, retrying without --high-value...")
            used_high_value_filter = False
            if group:
                marked_group = mark_sensitive(group, "user")
                print_info(f"Enumerating ACEs for group {marked_group}")
            elif not cross_domain:
                marked_username = mark_sensitive(username, "user")
                print_info(f"Enumerating ACEs for user {marked_username}")
            raw_aces = shell._get_graph_service().get_critical_aces(  # type: ignore[attr-defined]
                source_domain=domain,
                high_value=False,
                username=(group or username or "all"),
                target_domain="all",
                relation="all",
            )
            aces = []
            for ace in raw_aces or []:
                source_domain_value = str(ace.get("sourceDomain") or domain)
                target_domain_value = str(ace.get("targetDomain") or domain)
                if source_domain_value.lower() == "n/a":
                    source_domain_value = domain
                if target_domain_value.lower() == "n/a":
                    target_domain_value = domain
                aces.append(
                    {
                        "origen": ace.get("source", ""),
                        "tipoorigen": ace.get("sourceType", "Unknown"),
                        "dominio_origen": source_domain_value,
                        "destino": ace.get("target", ""),
                        "tipodestino": ace.get("targetType", "Unknown"),
                        "dominio_destino": target_domain_value,
                        "acl": ace.get("relation", ""),
                        "target_enabled": bool(ace.get("targetEnabled", True)),
                        "target_object_id": ace.get("targetObjectId", ""),
                    }
                )

        if aces:
            aces_to_process = []
            retried_without_high_value = False

            while True:
                filtered_aces, skipped_aces = shell._filter_aces_by_adcs_requirement(
                    aces
                )

                if filtered_aces:
                    header_section = shell._extract_acl_header(output)
                    if header_section:
                        shell.console.print(header_section)  # type: ignore[attr-defined]
                    for ace_block in filtered_aces:
                        shell.console.print(shell._format_acl_block(ace_block))  # type: ignore[attr-defined]
                    aces_to_process = filtered_aces
                    break

                if (
                    not cross_domain
                    and used_high_value_filter
                    and not retried_without_high_value
                ):
                    if not aces:
                        print_error(
                            "No high-value ACEs found, retrying without --high-value..."
                        )
                    else:
                        print_info(
                            "No actionable high-value ACEs found, retrying without --high-value..."
                        )
                    retried_without_high_value = True
                    used_high_value_filter = False

                    raw_aces = shell._get_graph_service().get_critical_aces(  # type: ignore[attr-defined]
                        source_domain=domain,
                        high_value=False,
                        username=(group or username or "all"),
                        target_domain="all",
                        relation="all",
                    )
                    aces = []
                    for ace in raw_aces or []:
                        source_domain_value = str(ace.get("sourceDomain") or domain)
                        target_domain_value = str(ace.get("targetDomain") or domain)
                        if source_domain_value.lower() == "n/a":
                            source_domain_value = domain
                        if target_domain_value.lower() == "n/a":
                            target_domain_value = domain

                        aces.append(
                            {
                                "origen": ace.get("source", ""),
                                "tipoorigen": ace.get("sourceType", "Unknown"),
                                "dominio_origen": source_domain_value,
                                "destino": ace.get("target", ""),
                                "tipodestino": ace.get("targetType", "Unknown"),
                                "dominio_destino": target_domain_value,
                                "acl": ace.get("relation", ""),
                                "target_enabled": bool(ace.get("targetEnabled", True)),
                            }
                        )
                    continue

                if skipped_aces:
                    print_info(
                        "No actionable ACEs after filtering ADCS-dependent entries."
                    )
                else:
                    print_error("No ACEs found for this user")
                return

            # Process ACEs and offer exploitation options
            if aces_to_process:
                _process_aces_for_exploitation(
                    shell,
                    aces_to_process,
                    domain,
                    username,
                    password,
                    cross_domain=cross_domain,
                )
        else:
            print_warning("No critical ACEs found for enumeration.")

    except Exception as exc:
        telemetry.capture_exception(exc)
        print_info_debug(
            f"ACE enumeration failure details: type={type(exc).__name__} message={exc}"
        )
        marked_domain = mark_sensitive(domain, "domain")
        print_error(f"Error enumerating ACEs for domain {marked_domain}.")
        print_exception(show_locals=False, exception=exc)


def _process_aces_for_exploitation(
    shell: BloodHoundShell,
    aces_to_process: list[dict],
    domain: str,
    username: str,
    password: str,
    *,
    cross_domain: bool | None = None,
) -> None:
    """Process ACEs and offer exploitation options (legacy parity).

    Every option that writes to the client's directory asks through
    ``confirm_directory_change`` (default no in an assessment workspace, yes in a
    disposable-lab one), so an unattended run never auto-approves a write. The
    writes themselves are recorded by the seams this menu calls
    (``cli/exploits.py``), the same seams the attack-path step uses, so each
    change reaches the environment-change ledger and the exit cleanup once.
    """
    exchange_ace = None
    for ace in aces_to_process:
        if (
            "genericall" in ace.get("acl", "").lower()
            and ace.get("destino", "").lower() == "exchange windows permissions"
        ):
            exchange_ace = ace
            print_warning(
                "There is an ACE with GenericAll on 'Exchange Windows Permissions'"
            )
            break

    for ace in aces_to_process:
        try:
            acl = ace.get("acl", "").lower()
            target_username = ace.get("destino", "")
            target_domain = ace.get("dominio_destino", "")
            display_name = mark_sensitive(target_username, "user")

            if cross_domain:
                username = ace.get("origen", username)
                password = shell.domains_data[domain]["credentials"][username]

            if "forcechangepassword" in acl:
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_forcechangepassword_privilege", confirm_directory_change)(
                    shell,
                    "Do you want to exploit the ForceChangePassword privilege on "
                    f"{display_name}?",
                    check_id="step:forcechangepassword",
                )
                if respuesta:
                    shell.exploit_force_change_password(
                        domain,
                        username,
                        password,
                        target_username,
                        target_domain,
                    )

            if "writespn" in acl:
                target_type = ace.get("tipodestino", "").lower()
                if target_type not in {"user", "computer"}:
                    print_warning(
                        f"WriteSPN exploitation is only supported for user/computer targets (got {target_type})."
                    )
                else:
                    respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_writespn_targeted_kerberoast", confirm_directory_change)(
                        shell,
                        "Do you want to exploit WriteSPN (Targeted Kerberoast) on "
                        f"{display_name}?",
                        check_id="step:writespn",
                    )
                    if respuesta:
                        shell.exploit_write_spn(
                            domain,
                            username,
                            password,
                            target_username,
                            target_domain,
                        )

            if "genericall" in acl or "genericwrite" in acl:
                if exchange_ace is not None and ace != exchange_ace:
                    continue

                target_type = ace.get("tipodestino", "").lower()
                if target_type in ("user", "computer"):
                    if not ace.get("target_enabled", True):
                        print_warning(f"Target user {display_name} is disabled.")
                        enable_respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.try_enable_account_first", confirm_directory_change)(
                            shell, "Do you want to try to enable the account first?",
                            change_class=CHANGE_CLASS_ACCOUNT_ENABLED,
                        )
                        if enable_respuesta:
                            if not shell.enable_user(
                                domain, username, password, target_username
                            ):
                                print_error(
                                    f"Could not enable {display_name}. Skipping exploitation."
                                )
                                continue
                        else:
                            print_info(
                                f"Skipping exploitation for disabled user {display_name}."
                            )
                            continue

                    respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_genericall_genericwrite_privilege", confirm_directory_change)(
                        shell,
                        "Do you want to exploit the GenericAll/GenericWrite "
                        f"privilege on {display_name}?",
                        check_id="step:genericall",
                    )
                    if respuesta:
                        shell.exploit_generic_all_user(
                            domain,
                            username,
                            password,
                            target_username,
                            target_domain,
                        )
                elif target_type == "ou":
                    # The technique is OU inheritance abuse, and only GenericAll
                    # can add the inheritable entry (GenericWrite has no
                    # WRITE_DAC).
                    respuesta = "genericall" in acl and _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_genericall_privilege", confirm_directory_change)(
                        shell,
                        "Do you want to exploit the GenericAll "
                        f"privilege on {display_name}?",
                        check_id="step:ouinheritanceabuse",
                    )
                    if respuesta:
                        shell.exploit_generic_all_ou(
                            domain,
                            username,
                            password,
                            target_username,
                            target_domain,
                        )
                elif target_type == "group":
                    respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_genericall_genericwrite_privilege_2", confirm_directory_change)(
                        shell,
                        "Do you want to exploit the GenericAll/GenericWrite "
                        f"privilege on {display_name}?",
                        check_id="step:addmember",
                    )
                    if respuesta:
                        marked_username = mark_sensitive(username, "user")
                        changed_username = strip_sensitive_markers(
                            _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.enter_user_add", Prompt.ask)(
                                "Enter the user you want to add: ",
                                default=marked_username,
                            )
                        ).strip()
                        shell.exploit_add_member(
                            domain,
                            username,
                            password,
                            target_username,
                            changed_username,
                            target_domain,
                        )

            if "addself" in acl:
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_addself_privilege", confirm_directory_change)(
                    shell,
                    f"Do you want to exploit the AddSelf privilege on {display_name}?",
                    check_id="step:addself",
                )
                if respuesta:
                    shell.exploit_add_member(
                        domain,
                        username,
                        password,
                        target_username,
                        username,
                        target_domain,
                    )

            if "addmember" in acl:
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_addmember_privilege", confirm_directory_change)(
                    shell,
                    f"Do you want to exploit the AddMember privilege on {display_name}?",
                    check_id="step:addmember",
                )
                if respuesta:
                    marked_username = mark_sensitive(username, "user")
                    changed_username = strip_sensitive_markers(
                        _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.enter_user_add_2", Prompt.ask)(
                            "Enter the user you want to add: ",
                            default=marked_username,
                        )
                    ).strip()
                    shell.exploit_add_member(
                        domain,
                        username,
                        password,
                        target_username,
                        changed_username,
                        target_domain,
                    )

            if "readgmsapassword" in acl:
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_readgmsapassword_privilege", Confirm.ask)(
                    "Do you want to exploit the ReadGMSAPassword privilege on "
                    f"{display_name}?",
                    default=True,
                )
                if respuesta:
                    shell.exploit_gmsa_account(
                        domain, username, password, target_username, target_domain
                    )

            if "readlapspassword" in acl:
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_readlapspassword_privilege", Confirm.ask)(
                    "Do you want to exploit the ReadLAPSPassword privilege on "
                    f"{display_name}?",
                    default=True,
                )
                if respuesta:
                    target_computer = f"{target_username.rstrip('$')}.{target_domain}"
                    shell.exploit_laps_password(
                        domain, username, password, target_computer, target_domain
                    )

            if "writedacl" in acl:
                target_type = ace.get("tipodestino", "").lower()
                if target_type in ("user", "group", "domain"):
                    marked_destino = mark_sensitive(
                        target_username, "domain" if target_type == "domain" else "user"
                    )
                    respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_writedacl_privilege", confirm_directory_change)(
                        shell,
                        "Do you want to exploit the WriteDacl privilege on "
                        f"{marked_destino}?",
                        check_id="step:writedacl",
                    )
                    if respuesta:
                        writedacl_ok = bool(
                            shell.exploit_write_dacl(
                                domain,
                                username,
                                password,
                                target_username,
                                target_domain,
                                target_type,
                            )
                        )
                        # The follow-up is a technique of its own (GenericAll on
                        # the user, AddMember on the group), so it passes its own
                        # consent: an unattended run performs it only when the
                        # scan policy enables that technique too.
                        if writedacl_ok and target_type == "domain":
                            shell.ask_for_dcsync(domain, username, password)
                        elif (
                            writedacl_ok
                            and target_type == "user"
                            and _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.writedacl_applied_exploit_genericall", confirm_directory_change)(
                                shell,
                                "WriteDacl applied. Do you want to exploit GenericAll on "
                                f"{marked_destino} now?",
                                check_id="step:genericall",
                            )
                        ):
                            shell.exploit_generic_all_user(
                                domain,
                                username,
                                password,
                                target_username,
                                target_domain,
                                prompt_for_user_privs_after=True,
                            )
                        elif (
                            writedacl_ok
                            and target_type == "group"
                            and _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.writedacl_applied_add_member", confirm_directory_change)(
                                shell,
                                "WriteDacl applied. Do you want to add a member to "
                                f"{marked_destino} now?",
                                check_id="step:addmember",
                            )
                        ):
                            marked_username = mark_sensitive(username, "user")
                            changed_username = strip_sensitive_markers(
                                _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.enter_user_add_3", Prompt.ask)(
                                    "Enter the user you want to add: ",
                                    default=marked_username,
                                )
                            ).strip()
                            shell.exploit_add_member(
                                domain,
                                username,
                                password,
                                target_username,
                                changed_username,
                                target_domain,
                            )

            if "writeowner" in acl:
                target_type = ace.get("tipodestino", "").lower()
                if target_type in ("group", "user"):
                    respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_writeowner_privilege", confirm_directory_change)(
                        shell,
                        "Do you want to exploit the WriteOwner privilege on "
                        f"{display_name}?",
                        check_id="step:writeowner",
                    )
                    if respuesta:
                        writeowner_ok = bool(
                            shell.exploit_write_owner(
                                domain,
                                username,
                                password,
                                target_username,
                                target_domain,
                                target_type,
                            )
                        )
                        if writeowner_ok:
                            marked_destino = mark_sensitive(target_username, "user")
                            writedacl_respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.writeowner_applied_successfully_try", confirm_directory_change)(
                                shell,
                                "WriteOwner applied successfully. Do you want to "
                                f"try WriteDacl on {marked_destino} now?",
                                check_id="step:writedacl",
                            )
                            if writedacl_respuesta:
                                shell.exploit_write_dacl(
                                    domain,
                                    username,
                                    password,
                                    target_username,
                                    target_domain,
                                    target_type,
                                )

            if "dcsync" in acl:
                marked_destino = mark_sensitive(target_username, "domain")
                respuesta = _prompt_events.ask_as("attack_graph_reports.process_aces_for_exploitation.exploit_dcsync_privilege_domain", Confirm.ask)(
                    "Do you want to exploit the DCSync privilege on domain "
                    f"{marked_destino}?",
                    default=True,
                )
                if respuesta:
                    shell.dcsync(domain, username, password)

        except Exception as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            continue


def parse_acls(output: str) -> list[dict]:
    """Parse the output of bloodhound-cli acl and return a list of ACEs.

    This function was extracted from the legacy ``parse_acls`` method
    in `adscan.py` to separate BloodHound parsing logic from the shell class.

    Args:
        output: The raw output string from bloodhound-cli acl command

    Returns:
        List of ACE dictionaries with keys: origen, tipoorigen, dominio_origen,
        destino, tipodestino, dominio_destino, acl, target_enabled
    """
    aces = []
    current_ace = {}

    # Split the output into lines
    lines = output.strip().split("\n")

    for line in lines:
        line = line.strip()

        # Skip empty lines and headers
        if not line or line.startswith("ACEs for user:") or line.startswith("==="):
            continue

        # If we find a separator line, save the current ACE and start a new one
        if line.startswith("---"):
            if current_ace:
                # Default target_enabled to True if not found
                if "target_enabled" not in current_ace:
                    current_ace["target_enabled"] = True

                # Check that we have all the required fields before adding
                required_fields = [
                    "origen",
                    "tipoorigen",
                    "dominio_origen",
                    "destino",
                    "tipodestino",
                    "dominio_destino",
                    "acl",
                ]
                if all(field in current_ace for field in required_fields):
                    aces.append(current_ace)
            current_ace = {}
            continue

        # Process data line
        if ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()

            # Map the keys
            key_mapping = {
                "source": "origen",
                "source type": "tipoorigen",
                "source domain": "dominio_origen",
                "target": "destino",
                "target type": "tipodestino",
                "target domain": "dominio_destino",
                "relation": "acl",
            }

            if key in key_mapping:
                current_ace[key_mapping[key]] = value
            elif key == "target enabled":  # Handle the new key
                # The value will be 'False' when the target is disabled.
                current_ace["target_enabled"] = value.lower() == "true"

    # Add the last ACE if it exists and the file doesn't end with a separator
    if current_ace:
        if "target_enabled" not in current_ace:
            current_ace["target_enabled"] = True
        required_fields = [
            "origen",
            "tipoorigen",
            "dominio_origen",
            "destino",
            "tipodestino",
            "dominio_destino",
            "acl",
        ]
        if all(field in current_ace for field in required_fields):
            aces.append(current_ace)

    return aces


# ============================================================================
# User Enumeration Functions
# ============================================================================


def run_users(shell: BloodHoundShell, target_domain: str) -> None:
    """Create BloodHound user lists for the specified domain.

    ADscan writes the enabled-user inventory plus the product-owned control
    exposure inventories used by the rest of the platform.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate users for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    run_all_users(shell, target_domain)
    run_control_exposure_identities(shell, target_domain)
    run_direct_domain_control_identities(shell, target_domain)
    run_domain_compromise_enablers(shell, target_domain)
    run_high_impact_privileges(shell, target_domain)


def run_all_users(shell: BloodHoundShell, target_domain: str) -> None:
    """Create a BloodHound user list for the specified domain and save it to a file.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate users for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return

    from adscan_internal.cli.intelligence import run_native_identity_inventory

    run_native_identity_inventory(shell, target_domain)
    return

    try:
        users = shell._get_graph_service().get_users(domain=target_domain)
        shell._write_user_list_file(target_domain, "enabled_users.txt", users)
        shell._postprocess_user_list_file(
            target_domain,
            "enabled_users.txt",
            source="bloodhound_enabled_users",
        )
        build_identity_risk_snapshot(shell, target_domain)
        emit_event(
            "coverage",
            phase="domain_analysis",
            phase_label="Domain Analysis",
            category="identity_inventory",
            domain=target_domain,
            metric_type="enabled_users",
            count=len(users),
            message=f"Enabled identity inventory updated: {len(users)} active users discovered.",
        )
        return
    except Exception as e:
        telemetry.capture_exception(e)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"The user inventory query failed for {marked_target_domain}. Run the domain collection and retry."
        )
        print_exception(show_locals=False, exception=e)
        return


def run_control_exposure_identities(shell: BloodHoundShell, target_domain: str) -> None:
    """Persist the ADscan control-exposure identity inventory for one domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate admin users for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    try:
        snapshot = load_or_build_identity_risk_snapshot(shell, target_domain)
        users = (
            snapshot.get("control_exposure_identities")
            if isinstance(snapshot, dict)
            else []
        )
        if not isinstance(users, list):
            users = []
        shell._write_user_list_file(
            target_domain, CONTROL_EXPOSURE_IDENTITIES_FILENAME, users
        )
        shell._postprocess_user_list_file(
            target_domain,
            CONTROL_EXPOSURE_IDENTITIES_FILENAME,
            source="adscan_identity_control_exposure_identities",
        )
        return
    except Exception as e:
        telemetry.capture_exception(e)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"The control exposure inventory query failed for {marked_target_domain}. Run the domain collection and retry."
        )
        print_exception(show_locals=False, exception=e)
        return


def run_direct_domain_control_identities(
    shell: BloodHoundShell, target_domain: str
) -> None:
    """Persist the direct-domain-control identity inventory for one domain."""
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    try:
        snapshot = load_or_build_identity_risk_snapshot(shell, target_domain)
        users = (
            snapshot.get("direct_domain_control_identities")
            if isinstance(snapshot, dict)
            else []
        )
        if not isinstance(users, list):
            users = []
        shell._write_user_list_file(
            target_domain, DIRECT_DOMAIN_CONTROL_IDENTITIES_FILENAME, users
        )
        shell._postprocess_user_list_file(
            target_domain,
            DIRECT_DOMAIN_CONTROL_IDENTITIES_FILENAME,
            source="adscan_identity_direct_domain_control",
            trigger_followups=False,
        )
        return
    except Exception as e:
        telemetry.capture_exception(e)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"The direct domain control inventory query failed for {marked_target_domain}. Run the domain collection and retry."
        )
        print_exception(show_locals=False, exception=e)
        return


def run_domain_compromise_enablers(shell: BloodHoundShell, target_domain: str) -> None:
    """Persist the domain-compromise-enabler identity inventory for one domain."""
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    try:
        snapshot = load_or_build_identity_risk_snapshot(shell, target_domain)
        users = (
            snapshot.get("domain_compromise_enablers")
            if isinstance(snapshot, dict)
            else []
        )
        if not isinstance(users, list):
            users = []
        shell._write_user_list_file(
            target_domain, DOMAIN_COMPROMISE_ENABLERS_FILENAME, users
        )
        shell._postprocess_user_list_file(
            target_domain,
            DOMAIN_COMPROMISE_ENABLERS_FILENAME,
            source="adscan_identity_domain_compromise_enablers",
            trigger_followups=False,
        )
        return
    except Exception as e:
        telemetry.capture_exception(e)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"The domain compromise enabler inventory query failed for {marked_target_domain}. Run the domain collection and retry."
        )
        print_exception(show_locals=False, exception=e)
        return


def run_high_impact_privileges(shell: BloodHoundShell, target_domain: str) -> None:
    """Persist the high-impact privilege inventory for one domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate users for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    try:
        snapshot = load_or_build_identity_risk_snapshot(shell, target_domain)
        users = (
            snapshot.get("high_impact_privileges") if isinstance(snapshot, dict) else []
        )
        if not isinstance(users, list):
            users = []
        shell._write_user_list_file(
            target_domain, HIGH_IMPACT_PRIVILEGES_FILENAME, users
        )
        shell._postprocess_user_list_file(
            target_domain,
            HIGH_IMPACT_PRIVILEGES_FILENAME,
            source="adscan_identity_high_impact_privileges",
            trigger_followups=False,
        )
        return
    except Exception as e:
        telemetry.capture_exception(e)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"The high-impact privilege inventory query failed for {marked_target_domain}. Run the domain collection and retry."
        )
        print_exception(show_locals=False, exception=e)
        return


def ask_for_users(shell: BloodHoundShell, target_domain: str) -> None:
    """Ask user if they want to enumerate BloodHound users for the domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate users for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    if shell.auto:
        run_users(shell, target_domain)
    else:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        if _prompt_events.ask_as("attack_graph_reports.users", Confirm.ask)(
            f"Do you want to enumerate users for the domain {marked_target_domain} from the collected graph?",
            default=True,
        ):
            run_users(shell, target_domain)


# ============================================================================
# Password Policy Functions
# ============================================================================


def _segment_password_policy_users(
    shell: BloodHoundShell,
    *,
    domain: str,
    users: list[str],
) -> dict[str, object]:
    """Split risky users into direct-control, control-exposed, and standard segments.

    ADscan's own accounts (scan, cleanup, created) are not part of any segment:
    this is the one seam every password-policy and stale-account list passes.
    """
    from adscan_internal.services.scan_own_accounts import without_scan_own_accounts  # noqa: PLC0415

    ordered_users: list[str] = []
    normalized_to_display: dict[str, str] = {}
    for user in without_scan_own_accounts(shell, domain, users):
        display = str(user or "").strip()
        normalized = normalize_samaccountname(display)
        if not display or not normalized or normalized in normalized_to_display:
            continue
        normalized_to_display[normalized] = display
        ordered_users.append(display)

    flags = classify_users_tier0_high_value(
        shell,
        domain=domain,
        usernames=ordered_users,
    )

    direct_domain_control_users: list[str] = []
    control_exposure_users: list[str] = []
    standard_users: list[str] = []
    for user in ordered_users:
        normalized = normalize_samaccountname(user)
        risk = flags.get(normalized, UserRiskFlags())
        if risk.is_tier0:
            direct_domain_control_users.append(user)
        elif risk.is_high_value:
            control_exposure_users.append(user)
        else:
            standard_users.append(user)

    return {
        "all_users": ordered_users or None,
        "direct_domain_control_users": direct_domain_control_users or None,
        "control_exposure_users": control_exposure_users or None,
        "standard_users": standard_users or None,
        "total_count": len(ordered_users),
        "direct_domain_control_count": len(direct_domain_control_users),
        "control_exposure_count": len(control_exposure_users),
        "standard_count": len(standard_users),
    }


def _persist_password_policy_segment_artifacts(
    shell: BloodHoundShell,
    *,
    domain: str,
    base_filename: str,
    segmented_users: dict[str, object],
) -> dict[str, str]:
    """Write segmented user lists to workspace artifacts."""
    base_name = os.path.splitext(base_filename)[0]
    artifact_paths: dict[str, str] = {}
    mapping = {
        "direct_domain_control_users": f"{base_name}_direct_domain_control.txt",
        "control_exposure_users": f"{base_name}_control_exposure.txt",
        "standard_users": f"{base_name}_standard.txt",
    }
    for segment_key, filename in mapping.items():
        users = segmented_users.get(segment_key)
        if isinstance(users, list) and users:
            artifact_paths[segment_key] = shell._write_user_list_file(
                domain,
                filename,
                users,
            )
    return artifact_paths


def _render_identity_hygiene_segmentation_summary(
    *,
    domain: str,
    title: str,
    posture_label: str,
    total_label: str,
    no_findings_posture: str,
    direct_posture: str,
    control_posture: str,
    standard_posture: str,
    segmented_users: dict[str, object],
    artifact_paths: dict[str, str],
    context_lines: list[str] | None = None,
) -> None:
    """Render a consistent tiered identity-risk summary for hygiene checks.

    Args:
        domain: Domain name being assessed.
        title: Panel/table title for this check.
        posture_label: Label for the summary posture line.
        total_label: Label for the total affected identity count.
        no_findings_posture: Posture text when no matching identities exist.
        direct_posture: Posture text when direct domain-control identities exist.
        control_posture: Posture text when control-exposed identities exist.
        standard_posture: Posture text when only standard identities exist.
        segmented_users: Output from `_segment_password_policy_users`.
        artifact_paths: Segment artifact paths returned by `_persist_password_policy_segment_artifacts`.
        context_lines: Optional extra summary lines, such as stale-user thresholds.
    """
    direct_users = segmented_users.get("direct_domain_control_users") or []
    control_users = segmented_users.get("control_exposure_users") or []
    standard_users = segmented_users.get("standard_users") or []
    total_count = int(segmented_users.get("total_count") or 0)
    direct_count = int(segmented_users.get("direct_domain_control_count") or 0)
    control_count = int(segmented_users.get("control_exposure_count") or 0)
    standard_count = int(segmented_users.get("standard_count") or 0)

    posture = (
        direct_posture
        if direct_count
        else control_posture
        if control_count
        else standard_posture
        if total_count
        else no_findings_posture
    )
    border_style, glyph, posture_style = _severity_palette(
        critical_hit=bool(direct_count),
        high_hit=bool(control_count),
        has_findings=bool(total_count),
    )
    artifact_count = sum(1 for path in artifact_paths.values() if path)

    # Header: number first, label second (TUI design § 4 hierarchy
    # recipe). Color reserved for the posture severity slot. Hygiene
    # metrics live in a compact two-column grid rather than seven flat
    # lines so the panel reads as one block, not a list.
    header = Text()
    header.append("Domain  ", style="dim")
    header.append(
        f"{mark_sensitive(domain, 'domain')}\n", style=f"bold {ADSCAN_PRIMARY}"
    )
    for ctx in context_lines or []:
        header.append(f"{ctx}\n", style="dim")
    header.append(f"{posture_label}  ", style="dim")
    header.append(f"{posture}\n", style=posture_style)
    header.append(f"{total_label}  ", style="dim")
    header.append(f"{total_count}", style="bold")
    header.append("    Direct  ", style="dim")
    header.append(
        f"{direct_count}",
        style=f"bold {COLOR_CRIMSON}" if direct_count else COLOR_MUTED,
    )
    header.append("    Exposed  ", style="dim")
    header.append(
        f"{control_count}",
        style=f"bold {COLOR_AMBER}" if control_count else COLOR_MUTED,
    )
    header.append("    Standard  ", style="dim")
    header.append(
        f"{standard_count}",
        style=f"bold {COLOR_STEEL}" if standard_count else COLOR_MUTED,
    )
    header.append("    Artifacts  ", style="dim")
    header.append(f"{artifact_count}", style="bold")

    if total_count == 0:
        _get_console().print(
            Panel(
                header,
                title=Text(f" {glyph}  {title} ", style="bold"),
                title_align="left",
                border_style=border_style,
                box=ROUNDED,
                padding=(1, 2),
            )
        )
        return

    table = Table(
        title="Breakdown by Priority",
        title_style="bold",
        show_header=True,
        header_style="dim bold",
        box=SIMPLE,
        pad_edge=False,
        padding=(0, 1),
    )
    table.add_column("Priority", no_wrap=True)
    table.add_column("Identities", justify="right", no_wrap=True)
    table.add_column("Why it matters", max_width=72)
    table.add_column("Artifact", style="dim", max_width=34)

    # The highest non-empty tier gets a star prefix + accent color so the
    # eye lands on it instantly. Lower tiers carry their own muted color
    # and stay readable. Glyph pairing (!!, !, ?) keeps the hierarchy
    # legible under NO_COLOR.
    top_key = (
        "direct"
        if direct_count
        else "control"
        if control_count
        else "standard"
        if standard_count
        else None
    )
    table.add_row(
        _ranked_priority_cell(
            rank="P0",
            label="Direct control",
            glyph="!!",
            color=COLOR_CRIMSON,
            is_top=top_key == "direct",
        ),
        _count_cell(direct_count, hot=True, severity=COLOR_CRIMSON),
        Text(
            "Identities on the direct domain-control boundary. Treat as immediate remediation."
            if direct_count
            else "No direct domain-control identities found.",
            style="default" if direct_count else COLOR_MUTED,
        ),
        Text(
            _format_segment_artifact(artifact_paths, "direct_domain_control_users"),
            style="dim",
        ),
    )
    table.add_row(
        _ranked_priority_cell(
            rank="P1",
            label="Control exposed",
            glyph="!",
            color=COLOR_AMBER,
            is_top=top_key == "control",
        ),
        _count_cell(control_count, hot=True, severity=COLOR_AMBER),
        Text(
            "Not direct-control accounts; their graph exposure can still enable escalation."
            if control_count
            else "No additional control-exposed identities found.",
            style="default" if control_count else COLOR_MUTED,
        ),
        Text(
            _format_segment_artifact(artifact_paths, "control_exposure_users"),
            style="dim",
        ),
    )
    table.add_row(
        _ranked_priority_cell(
            rank="P2",
            label="Standard",
            glyph="?",
            color=COLOR_STEEL,
            is_top=top_key == "standard",
        ),
        _count_cell(standard_count, hot=False, severity=COLOR_STEEL),
        Text(
            "Hygiene findings without known control exposure; still reduce them to shrink attack surface."
            if standard_count
            else "No standard identities found.",
            style="default" if standard_count else COLOR_MUTED,
        ),
        Text(
            _format_segment_artifact(artifact_paths, "standard_users"),
            style="dim",
        ),
    )

    # Action footer per panel (TUI § 3 progressive disclosure). Tells
    # the pentester the very next move that matches the worst tier
    # surfaced, so the panel ends with intent, not data.
    next_action = Text()
    next_action.append("Next:  ", style="dim")
    if direct_count:
        next_action.append(
            "rotate or disable the P0 identities immediately; they short-circuit Tier 0.",
            style="default",
        )
    elif control_count:
        next_action.append(
            "review P1 identities for excess privilege; remove standing access where possible.",
            style="default",
        )
    elif standard_count:
        next_action.append(
            "trim P2 hygiene findings as part of normal AD maintenance to shrink attack surface.",
            style="default",
        )
    else:
        next_action.append(
            "no remediation needed for this check.",
            style=COLOR_MUTED,
        )

    samples_renderable = _build_identity_hygiene_samples_renderable(
        direct_users=direct_users,
        control_users=control_users,
        standard_users=standard_users,
        direct_count=direct_count,
        control_count=control_count,
        standard_count=standard_count,
    )

    body: list[Any] = [header, Text(""), table]
    if samples_renderable is not None:
        body.extend([Text(""), samples_renderable])
    body.extend([Text(""), next_action])

    _get_console().print(
        Panel(
            Group(*body),
            title=Text(f" {glyph}  {title} ", style="bold"),
            title_align="left",
            border_style=border_style,
            box=ROUNDED,
            padding=(1, 2),
        )
    )


def _format_segment_artifact(artifact_paths: dict[str, str], segment_key: str) -> str:
    """Return a compact artifact name for summary tables."""
    artifact_path = artifact_paths.get(segment_key)
    if not artifact_path:
        return "N/A"
    return mark_sensitive(os.path.basename(artifact_path), "path")


def _render_identity_hygiene_samples(
    *,
    direct_users: object,
    control_users: object,
    standard_users: object,
    direct_count: int,
    control_count: int,
    standard_count: int,
) -> None:
    """Render small identity samples using one consistent naming scheme.

    Preserved for backward compatibility; the segmentation panel now
    composes samples inline via ``_build_identity_hygiene_samples_renderable``
    so they live inside the same ``Panel(Group(...))`` as the breakdown
    table. Direct callers (if any) still get the legacy stacked panels.
    """
    samples = [
        ("P0 direct control sample", direct_users, direct_count, "!!"),
        ("P1 control-exposed sample", control_users, control_count, "!"),
        ("P2 standard sample", standard_users, standard_count, "?"),
    ]
    for title, users, count, glyph in samples:
        if not isinstance(users, list) or not users:
            continue
        print_info_list(
            [mark_sensitive(user, "user") for user in users[:5]],
            title=f"{glyph}  {title}  ({count} total)",
            icon="-",
        )


def _build_identity_hygiene_samples_renderable(
    *,
    direct_users: object,
    control_users: object,
    standard_users: object,
    direct_count: int,
    control_count: int,
    standard_count: int,
) -> Group | None:
    """Return a single Rich Group with up to three labeled sample blocks.

    Used by the segmentation panel so samples live inside the parent
    Panel (no nested cards, single spatial unit). Returns ``None`` when
    every segment is empty so the caller can skip the spacer row.
    """
    samples = [
        ("P0 direct control", direct_users, direct_count, "!!", COLOR_CRIMSON),
        ("P1 control exposed", control_users, control_count, "!", COLOR_AMBER),
        ("P2 standard", standard_users, standard_count, "?", COLOR_STEEL),
    ]
    blocks: list[Text] = []
    for title, users, count, glyph, color in samples:
        if not isinstance(users, list) or not users:
            continue
        line = Text()
        line.append(f"{glyph}  ", style=f"bold {color}")
        line.append(f"{title}  ", style=f"bold {color}")
        line.append(f"({count} total)\n", style="dim")
        line.append(
            "    " + ", ".join(mark_sensitive(user, "user") for user in users[:5]),
            style="default",
        )
        if len(users) > 5:
            line.append(f"  (+{len(users) - 5} more)", style="dim")
        blocks.append(line)
    if not blocks:
        return None
    rendered: list[Text] = []
    for idx, block in enumerate(blocks):
        if idx > 0:
            rendered.append(Text(""))
        rendered.append(block)
    return Group(*rendered)


def _render_password_policy_user_summary(
    *,
    domain: str,
    title: str,
    segmented_users: dict[str, object],
    artifact_paths: dict[str, str],
) -> None:
    """Render one premium summary for password policy hygiene findings."""
    _render_identity_hygiene_segmentation_summary(
        domain=domain,
        title=title,
        posture_label="Risk posture",
        total_label="Affected users",
        no_findings_posture="No matching users identified",
        direct_posture="Critical: direct domain-control identities affected",
        control_posture="High: control-exposed identities affected",
        standard_posture="Moderate: limited to standard identities",
        segmented_users=segmented_users,
        artifact_paths=artifact_paths,
    )


def _build_segmented_user_details(
    raw_records: list[dict[str, object]],
    segmented_users: dict[str, object],
) -> dict[str, list[dict[str, object]]]:
    """Attach per-user metadata to direct-control/control-exposure/standard segments."""
    records_by_normalized: dict[str, dict[str, object]] = {}
    for record in raw_records:
        if not isinstance(record, dict):
            continue
        normalized = normalize_samaccountname(str(record.get("samaccountname") or ""))
        if normalized:
            records_by_normalized[normalized] = record

    details: dict[str, list[dict[str, object]]] = {}
    for segment_key in (
        "direct_domain_control_users",
        "control_exposure_users",
        "standard_users",
    ):
        users = segmented_users.get(segment_key)
        if not isinstance(users, list):
            continue
        rows: list[dict[str, object]] = []
        for user in users:
            normalized = normalize_samaccountname(str(user or ""))
            row = dict(records_by_normalized.get(normalized) or {})
            row["samaccountname"] = user
            rows.append(row)
        details[segment_key] = rows
    return details


def _render_stale_enabled_user_summary(
    *,
    domain: str,
    title: str,
    segmented_users: dict[str, object],
    artifact_paths: dict[str, str],
    stale_days: int,
) -> None:
    """Render one premium summary for enabled-but-stale users."""
    _render_identity_hygiene_segmentation_summary(
        domain=domain,
        title=title,
        posture_label="Hygiene posture",
        total_label="Stale enabled users",
        no_findings_posture="No stale enabled users identified",
        direct_posture="Critical: stale direct domain-control identities remain enabled",
        control_posture="High: stale control-exposed identities remain enabled",
        standard_posture="Moderate: stale exposure limited to standard identities",
        segmented_users=segmented_users,
        artifact_paths=artifact_paths,
        context_lines=[f"Threshold: {stale_days} days without observed logon activity"],
    )


def _load_workspace_user_list(
    shell: BloodHoundShell,
    *,
    domain: str,
    filename: str,
) -> list[str]:
    """Load one workspace user list file preserving display values."""
    workspace_cwd = shell._get_workspace_cwd()
    file_path = domain_subpath(workspace_cwd, shell.domains_dir, domain, filename)
    if not os.path.exists(file_path):
        return []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
            return [line.strip() for line in handle if line.strip()]
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[user-lists] failed to read {file_path}: {exc}")
        return []


_SPRAWL_POSTURE: dict[str, str] = {
    "critical": "Critical: Tier 0 concentration far above what this domain's size explains",
    "high": "High: Tier 0 concentration well above what this domain's size explains",
    "medium": "Medium: Tier 0 concentration above what this domain's size explains",
    "low": "Low: Tier 0 concentration slightly above what this domain's size explains",
    "none": "Controlled: Tier 0 concentration is plausible for this domain's size",
}


def _calculate_control_exposure_sprawl(
    *,
    population_accounts: list[str],
    tier_by_account: dict[str, str],
    client_declared: set[str] | None = None,
    tier0_by_control: dict[str, str] | None = None,
) -> dict[str, object]:
    """Grade Tier 0 concentration with the privileged-population model (one SSOT).

    ``population_accounts`` is the account population (``resolve_account_population``),
    ``tier_by_account`` the stamped tier of each (the shared account grader), so the
    count reads the same tiers as every other surface, client overrides included.
    The verdict carries every input so the methodology annex can recompute it.
    """
    from adscan_core.reporting.privilege_population_model import (  # noqa: PLC0415
        BAND_ORDER,
        concentration,
    )

    population = sorted({str(u).strip().lower() for u in population_accounts if str(u).strip()})
    total = len(population)
    tiers = {name: str(tier_by_account.get(name) or "tier2") for name in population}
    tier0_users = sorted(n for n, t in tiers.items() if t.startswith("tier0"))
    tier0_direct = [n for n in tier0_users if tiers[n] == "tier0_direct"]
    tier1_users = [n for n, t in tiers.items() if t == "tier1"]
    ordinary = total - len(tier0_users) - len(tier1_users)
    verdict_t0 = concentration(len(tier0_users), "tier0", total, ordinary=ordinary)
    verdict_direct = concentration(len(tier0_direct), "tier0_direct", total)
    verdict_t1 = concentration(len(tier1_users), "tier1", total)
    band = max(verdict_t0.band, verdict_direct.band, key=BAND_ORDER.index)
    ratio = (len(tier0_users) / total) if total else 0.0
    declared = sorted(n for n in tier0_users if n in (client_declared or set()))
    # Tier 0 by control: an admin grant on a Tier 0 host, in no Tier 0 group. Counted
    # like any Tier 0 account; listed with the host so the client reviews each one
    # the way it reviews a Domain Admins member.
    by_control = [
        {"account": n, "host": (tier0_by_control or {})[n]}
        for n in tier0_users
        if n in (tier0_by_control or {})
    ]
    return {
        "enabled_user_count": total,
        "control_exposure_count": len(tier0_users),
        "control_exposure_ratio": round(ratio, 4),
        "control_exposure_percentage": round(ratio * 100, 2),
        "control_exposure_users": tier0_users or None,
        "exceeds_threshold": band != "none",
        "posture": _SPRAWL_POSTURE[band],
        "band": band,
        "concentration": {
            "tier0": verdict_t0.as_dict(),
            "tier0_direct": verdict_direct.as_dict(),
            "tier1": verdict_t1.as_dict(),
        },
        "client_declared_tier0": declared or None,
        "tier0_by_control": by_control or None,
    }


def _render_control_exposure_sprawl_summary(
    *,
    domain: str,
    metrics: dict[str, object],
) -> None:
    """Render a premium summary for control-exposure identity sprawl."""
    enabled_count = int(metrics.get("enabled_user_count") or 0)
    privileged_count = int(metrics.get("control_exposure_count") or 0)
    percentage = float(metrics.get("control_exposure_percentage") or 0.0)
    posture = str(metrics.get("posture") or "Unknown")
    privileged_users = metrics.get("control_exposure_users") or []

    band = str(metrics.get("band") or "none")
    critical = band == "critical"
    high = band in {"high", "medium"}
    border_style, glyph, posture_style = _severity_palette(
        critical_hit=critical,
        high_hit=high,
        has_findings=privileged_count > 0,
    )

    # Headline: ratio reads as the metric that matters most, so it goes
    # first and largest. Number-first / label-second per TUI § 4. The
    # baseline figures sit on the same row in muted text so the eye does
    # not weight them equally with the ratio.
    headline = Text()
    headline.append(f"{percentage:.2f}%  ", style=f"bold {posture_style.split()[-1]}")
    headline.append("of enabled accounts are Tier 0\n", style="default")
    headline.append("Domain  ", style="dim")
    headline.append(
        f"{mark_sensitive(domain, 'domain')}", style=f"bold {ADSCAN_PRIMARY}"
    )
    headline.append("    Enabled  ", style="dim")
    headline.append(f"{enabled_count}", style="bold")
    headline.append("    Exposed  ", style="dim")
    headline.append(
        f"{privileged_count}",
        style=f"bold {COLOR_CRIMSON}"
        if critical
        else (f"bold {COLOR_AMBER}" if high else "bold"),
    )
    headline.append("\n", style="default")
    headline.append("Assessment  ", style="dim")
    headline.append(posture, style=posture_style)

    table = Table(
        title="Concentration Detail",
        title_style="bold",
        show_header=True,
        header_style="dim bold",
        box=SIMPLE,
        pad_edge=False,
        padding=(0, 1),
    )
    table.add_column("Metric")
    table.add_column("Value", justify="right", no_wrap=True)
    table.add_column("Interpretation", max_width=72)
    table.add_row(
        Text("Enabled users", style="default"),
        Text(str(enabled_count), style="bold"),
        Text(
            "Active identity baseline used for hygiene ratio calculations.",
            style=COLOR_MUTED,
        ),
    )
    table.add_row(
        Text("Control-exposed identities", style="default"),
        _count_cell(
            privileged_count,
            hot=critical or high,
            severity=COLOR_CRIMSON if critical else COLOR_AMBER,
        ),
        Text(
            "Accounts graded Tier 0 in the account population.",
            style=COLOR_MUTED,
        ),
    )
    tier0_verdict = (metrics.get("concentration") or {}).get("tier0") or {}
    if tier0_verdict:
        table.add_row(
            Text("Expected for this size", style="default"),
            Text(f"{float(tier0_verdict.get('expected') or 0):.1f}", style="bold"),
            Text(
                f"Tier 0 accounts are {float(tier0_verdict.get('ratio') or 0):.1f}x what a domain of "
                f"{enabled_count} accounts plausibly needs (band: {band}).",
                style=COLOR_MUTED,
            ),
        )
    table.add_row(
        Text("Control exposure ratio", style="default"),
        Text(
            f"{percentage:.2f}%",
            style=(
                f"bold {COLOR_CRIMSON}"
                if critical
                else f"bold {COLOR_AMBER}"
                if high
                else "bold"
            ),
        ),
        Text(
            (
                "Elevated control-exposure concentration increases standing access and widens the blast radius of credential compromise."
                if bool(metrics.get("exceeds_threshold"))
                else "Control-exposure concentration appears comparatively contained."
            ),
            style="default",
        ),
    )

    body: list[Any] = [headline, Text(""), table]
    if isinstance(privileged_users, list) and privileged_users:
        sample_line = Text()
        sample_line.append("Sample  ", style="dim")
        sample_line.append(f"({privileged_count} total)\n", style="dim")
        sample_line.append(
            "    "
            + ", ".join(mark_sensitive(user, "user") for user in privileged_users[:8]),
            style="default",
        )
        if len(privileged_users) > 8:
            sample_line.append(f"  (+{len(privileged_users) - 8} more)", style="dim")
        body.extend([Text(""), sample_line])

    # Action footer: pentester reads the panel from top to bottom; the
    # final line tells them what to do, not what they just saw.
    next_action = Text()
    next_action.append("Next:  ", style="dim")
    if critical:
        next_action.append(
            "trim the control-exposed pool urgently; review tier-0 nesting and remove standing membership where possible.",
            style="default",
        )
    elif high:
        next_action.append(
            "audit the control-exposed identities for legitimate need; convert standing access to just-in-time where feasible.",
            style="default",
        )
    elif privileged_count > 0:
        next_action.append(
            "monitor concentration over time; budget hygiene work proportional to growth.",
            style=COLOR_MUTED,
        )
    else:
        next_action.append(
            "no remediation needed; keep the concentration ratio under observation.",
            style=COLOR_MUTED,
        )
    body.extend([Text(""), next_action])

    _get_console().print(
        Panel(
            Group(*body),
            title=Text(f" {glyph}  Control-Exposure Identity Sprawl ", style="bold"),
            title_align="left",
            border_style=border_style,
            box=ROUNDED,
            padding=(1, 2),
        )
    )


def run_tier0_highvalue_sprawl(shell: BloodHoundShell, domain: str) -> None:
    """Assess Tier 0 concentration against the domain's size (privileged-population model)."""
    marked_domain = mark_sensitive(domain, "domain")
    print_info(f"Assessing Tier 0 concentration on domain {marked_domain}")
    try:
        from adscan_internal.services.account_population import (  # noqa: PLC0415
            resolve_account_population,
        )
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            classify_accounts_by_privilege_tier,
            load_attack_graph,
        )

        population = resolve_account_population(shell, domain)
        if not population.available:
            print_warning(
                f"Tier 0 concentration not assessed on {marked_domain}: the account population could not be read."
            )
            return
        accounts = population.sorted_accounts()
        _breakdown, tier_map = classify_accounts_by_privilege_tier(shell, domain, accounts)
        tier_by_account = {str(k).strip().lower(): str(v) for k, v in (tier_map or {}).items()}
        graph = load_attack_graph(shell, domain)
        metrics = _calculate_control_exposure_sprawl(
            population_accounts=accounts,
            tier_by_account=tier_by_account,
            client_declared=_client_declared_tier0_accounts(graph),
            tier0_by_control=_tier0_by_control_accounts(graph),
        )
        execute_tier0_highvalue_sprawl(shell, domain=domain, metrics=metrics)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to assess Tier 0 concentration.")
        print_exception(show_locals=False, exception=exc)


def run_privileged_group_standing_members(shell: BloodHoundShell, domain: str) -> None:
    """Report standing members of the groups Microsoft says must stay empty.

    Spec ``2026-12-08-tier-policy-and-privilege-concentration-ssot`` section 7;
    detection in ``services/privileged_group_standing_members``. The built-in
    Administrator in Schema/Enterprise Admins of the forest root and the designated
    cleanup account in Enterprise Admins are observations, never the finding.
    """
    marked_domain = mark_sensitive(domain, "domain")
    try:
        from adscan_core.reporting.technical_report import (  # noqa: PLC0415
            record_technical_finding,
            retract_technical_finding,
        )
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            load_attack_graph,
        )
        from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
            cleanup_account_names,
        )
        from adscan_internal.services.graph_queries.inventories import (  # noqa: PLC0415
            get_account_population_nodes,
        )
        from adscan_internal.services.privileged_group_standing_members import (  # noqa: PLC0415
            has_finding,
            standing_members,
        )

        graph = load_attack_graph(shell, domain)
        if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), dict):
            print_info_debug(f"[standing-members] no graph for {marked_domain}")
            return
        population_objects = {id(n) for n in get_account_population_nodes(graph, domain)}
        population_ids = [k for k, n in graph["nodes"].items() if id(n) in population_objects]
        groups = standing_members(
            graph, population_ids=population_ids, cleanup_names=cleanup_account_names()
        )
        found = has_finding(groups)
        populated_nesting = any(
            member.get("population") for group in groups for member in group.members
        )
        details = {
            "groups": [group.as_dict() for group in groups],
            # Flat list the affected-assets derivation reads: one record per
            # standing member, qualified by the group it sits in.
            "standing_members": [
                {**member, "group": group.label} for group in groups for member in group.members
            ],
            "member_count": sum(len(group.members) for group in groups),
            "observation_count": sum(len(group.observations) for group in groups),
        }
        if not found:
            retract_technical_finding(shell, domain, key="privileged_group_standing_members")
        record_technical_finding(
            shell,
            domain,
            key="privileged_group_standing_members",
            value=found,
            severity="critical" if populated_nesting else None,
            details=details,
        )
        for group in groups:
            for member in group.members:
                print_warning(
                    f"{mark_sensitive(member['member'], 'user')} is a standing member of "
                    f"{mark_sensitive(group.label, 'user')}, a group that should stay empty."
                )
            for observation in group.observations:
                print_info_verbose(
                    f"{mark_sensitive(observation['member'], 'user')} in "
                    f"{mark_sensitive(group.label, 'user')}: observation ({observation['reason']})."
                )
        if not found:
            print_info(f"No standing members in the groups that should stay empty on {marked_domain}.")
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        print_error("Failed to check the groups that should stay empty.")


def _tier0_by_control_accounts(graph: object) -> dict[str, str]:
    """sAMAccountName -> host, for the accounts that are Tier 0 by control.

    Read from the stamps the tier finalisation left (``node_is_tier0_by_control``
    and the host its ``tier_admin_floor`` names), never re-derived from edges.
    """
    from adscan_core.reporting.tier_basis import tier_control_of  # noqa: PLC0415
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        node_is_tier0_by_control,
    )

    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    out: dict[str, str] = {}
    for node in (nodes or {}).values() if isinstance(nodes, dict) else ():
        if not isinstance(node, dict) or str(node.get("kind") or "").lower() != "user":
            continue
        if not node_is_tier0_by_control(node):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        name = str(props.get("samaccountname") or "").strip().lower()
        host, _group = tier_control_of(props)
        if name:
            out[name] = host
    return out


def _client_declared_tier0_accounts(graph: object) -> set[str]:
    """sAMAccountNames whose Tier 0 comes from the client's own override."""
    from adscan_core.tier_override import OVERRIDE_PROPERTY  # noqa: PLC0415

    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    out: set[str] = set()
    for node in (nodes or {}).values() if isinstance(nodes, dict) else ():
        props = node.get("properties") if isinstance(node, dict) else None
        if not isinstance(props, dict) or not isinstance(props.get(OVERRIDE_PROPERTY), dict):
            continue
        if str(props.get("privilege_tier") or "").startswith("tier0"):
            name = str(props.get("samaccountname") or "").strip().lower()
            if name:
                out.add(name)
    return out


def run_pwdneverexpires(shell: BloodHoundShell, domain: str) -> None:
    """Create a list of users with password never expires in the specified domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        domain: Domain name to query
    """
    marked_domain = mark_sensitive(domain, "domain")
    print_info(
        f"Searching for users with password never expiring on domain {marked_domain}"
    )
    try:
        users = shell._get_graph_service().get_users(
            domain=domain, filter_type="pwd_never_expires"
        )
        shell._write_user_list_file(domain, "pwdneverexpires.txt", users)
        execute_passnotreq(shell, None, domain, "pwdneverexpires.txt", users=users)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to query graph for password-never-expires users.")
        print_exception(show_locals=False, exception=exc)


def run_passnotreq(shell: BloodHoundShell, domain: str) -> None:
    """Create a list of users with password not required in the specified domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        domain: Domain name to query
    """
    marked_domain = mark_sensitive(domain, "domain")
    print_info(
        f"Searching for users with password not required on domain {marked_domain}"
    )
    try:
        users = shell._get_graph_service().get_users(
            domain=domain, filter_type="pwd_not_required"
        )
        shell._write_user_list_file(domain, "passnotreq.txt", users)
        execute_passnotreq(shell, None, domain, "passnotreq.txt", users=users)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to query graph for password-not-required users.")
        print_exception(show_locals=False, exception=exc)


def run_stale_enabled_users(
    shell: BloodHoundShell,
    domain: str,
    *,
    stale_days: int = 180,
) -> None:
    """Create a list of enabled users with stale logon activity in the domain."""
    marked_domain = mark_sensitive(domain, "domain")
    print_info(
        f"Searching for enabled stale users on domain {marked_domain} "
        f"(threshold: {stale_days} days)"
    )
    try:
        records = shell._get_graph_service().get_stale_enabled_users(
            domain=domain,
            stale_days=stale_days,
        )
        users = [
            str(record.get("samaccountname") or "").strip()
            for record in records
            if isinstance(record, dict)
            and str(record.get("samaccountname") or "").strip()
        ]
        shell._write_user_list_file(domain, "stale_enabled_users.txt", users)
        execute_stale_enabled_users(
            shell,
            None,
            domain,
            "stale_enabled_users.txt",
            users=users,
            records=records,
            stale_days=stale_days,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to query graph for stale enabled users.")
        print_exception(show_locals=False, exception=exc)


def execute_passnotreq(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    file: str,
    users: list[str] | None = None,
) -> None:
    """Execute the BloodHound command to find users with specific password policies.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        command: Command string (legacy, not used when users is provided)
        domain: Domain name
        file: Output filename
        users: List of users (if None, will read from file)
    """
    try:
        if users is None:
            print_info_verbose(f"Executing graph query for {file}: {command}")
            completed_process = shell.run_command(command, timeout=300)
            errors = completed_process.stderr
            if completed_process.returncode != 0:
                marked_domain = mark_sensitive(domain, "domain")
                print_error(
                    f"Error creating the user list from the directory inventory for domain {marked_domain}:"
                )
                if errors:
                    print_error(errors.strip())
                return

            workspace_cwd = shell._get_workspace_cwd()
            users_file = domain_subpath(workspace_cwd, shell.domains_dir, domain, file)
            try:
                with open(users_file, "r", encoding="utf-8") as f:
                    users = [line.strip() for line in f if line.strip()]
            except Exception as e:
                telemetry.capture_exception(e)
                print_error("Error reading the users file.")
                print_exception(show_locals=False, exception=e)
                return

        # Define the key to update based on the file
        if file == "passnotreq.txt":
            key = "password_not_req"
            title = "Password Not Required Risk Segmentation"
        elif file == "pwdneverexpires.txt":
            key = "password_never_expires"
            title = "Password Never Expires Risk Segmentation"
        else:
            key = file
            title = "Users"

        segmented_users = _segment_password_policy_users(
            shell,
            domain=domain,
            users=users or [],
        )
        artifact_paths = _persist_password_policy_segment_artifacts(
            shell,
            domain=domain,
            base_filename=file,
            segmented_users=segmented_users,
        )
        value = segmented_users if users else False
        shell.update_report_field(domain, key, value)
        _render_password_policy_user_summary(
            domain=domain,
            title=title,
            segmented_users=segmented_users,
            artifact_paths=artifact_paths,
        )
    except Exception as e:
        telemetry.capture_exception(e)
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Error creating the user list from the directory inventory for domain {marked_domain}: {str(e)}"
        )
        print_exception(show_locals=False, exception=e)


def execute_stale_enabled_users(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    file: str,
    *,
    users: list[str] | None = None,
    records: list[dict[str, object]] | None = None,
    stale_days: int = 180,
) -> None:
    """Execute stale-enabled-user rendering and persist structured evidence."""
    try:
        if users is None:
            print_info_verbose(f"Executing graph query for {file}: {command}")
            completed_process = shell.run_command(command, timeout=300)
            if completed_process.returncode != 0:
                marked_domain = mark_sensitive(domain, "domain")
                print_error(
                    f"Error creating the stale-enabled-user list from the directory inventory for domain {marked_domain}:"
                )
                if completed_process.stderr:
                    print_error(completed_process.stderr.strip())
                return
            workspace_cwd = shell._get_workspace_cwd()
            users_file = domain_subpath(workspace_cwd, shell.domains_dir, domain, file)
            with open(users_file, "r", encoding="utf-8") as handle:
                users = [line.strip() for line in handle if line.strip()]

        segmented_users = _segment_password_policy_users(
            shell,
            domain=domain,
            users=users or [],
        )
        segmented_details = _build_segmented_user_details(
            records or [], segmented_users
        )
        artifact_paths = _persist_password_policy_segment_artifacts(
            shell,
            domain=domain,
            base_filename=file,
            segmented_users=segmented_users,
        )
        details = {
            **segmented_users,
            "stale_days_threshold": stale_days,
            "segmented_details": segmented_details,
        }
        value = segmented_users if users else False
        shell.update_report_field(domain, "stale_enabled_users", value)
        try:
            from adscan_core.reporting.technical_report import record_technical_finding

            record_technical_finding(
                shell,
                domain,
                key="stale_enabled_users",
                value=bool(users),
                details=details,
                evidence=[
                    {
                        "type": "artifact",
                        "summary": "Stale enabled user accounts",
                        "artifact_path": domain_relpath(
                            shell.domains_dir, domain, file
                        ),
                    }
                ],
            )
        except Exception as exc:  # pragma: no cover
            if not handle_optional_report_service_exception(
                exc,
                action="Technical finding sync",
                debug_printer=print_info_debug,
                prefix="[stale-users]",
            ):
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(
                    f"[stale-users] Failed to persist technical finding: {exc}"
                )

        _render_stale_enabled_user_summary(
            domain=domain,
            title="Stale Enabled Users Risk Segmentation",
            segmented_users=segmented_users,
            artifact_paths=artifact_paths,
            stale_days=stale_days,
        )
    except Exception as e:
        telemetry.capture_exception(e)
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Error creating the stale-enabled-user list from the directory inventory for domain {marked_domain}: {str(e)}"
        )
        print_exception(show_locals=False, exception=e)


def execute_tier0_highvalue_sprawl(
    shell: BloodHoundShell,
    *,
    domain: str,
    metrics: dict[str, object],
) -> None:
    """Persist and render control-exposure identity concentration metrics."""
    try:
        affected_users = metrics.get("control_exposure_users")
        if not isinstance(affected_users, list):
            affected_users = []

        artifact_path = shell._write_user_list_file(
            domain,
            "control_exposure_sprawl.txt",
            affected_users,
        )
        value = {
            **metrics,
            "artifact_path": domain_relpath(
                shell.domains_dir,
                domain,
                "control_exposure_sprawl.txt",
            ),
        }
        shell.update_report_field(domain, "control_exposure_sprawl", value)
        try:
            from adscan_core.reporting.privilege_population_model import (  # noqa: PLC0415
                band_severity,
            )
            from adscan_core.reporting.technical_report import (  # noqa: PLC0415
                record_technical_finding,
                retract_technical_finding,
            )

            # The detector used to write ``control_exposure_sprawl``, a key the
            # catalog does not know (title, knowledge and compliance mapping live
            # under ``tier0_highvalue_sprawl``). Write the catalog key and drop the
            # legacy one a previous run left in this workspace.
            retract_technical_finding(shell, domain, key="control_exposure_sprawl")
            if not metrics.get("exceeds_threshold"):
                # A re-derived verdict owns this finding: a plausible count now
                # retires a finding an earlier run (or the old flat rule) left.
                retract_technical_finding(shell, domain, key="tier0_highvalue_sprawl")
            record_technical_finding(
                shell,
                domain,
                key="tier0_highvalue_sprawl",
                value=bool(metrics.get("exceeds_threshold")),
                severity=band_severity(str(metrics.get("band") or "none")),
                details=value,
                evidence=[
                    {
                        "type": "artifact",
                        "summary": "Tier 0 accounts within the account population",
                        "artifact_path": domain_relpath(
                            shell.domains_dir,
                            domain,
                            "control_exposure_sprawl.txt",
                        ),
                    },
                ],
            )
        except Exception as exc:  # pragma: no cover
            if not handle_optional_report_service_exception(
                exc,
                action="Technical finding sync",
                debug_printer=print_info_debug,
                prefix="[identity-sprawl]",
            ):
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_info_debug(
                    f"[identity-sprawl] Failed to persist technical finding: {exc}"
                )

        print_info_debug(
            f"[identity-sprawl] Wrote intersection artifact to {mark_sensitive(artifact_path, 'path')}"
        )
        _render_control_exposure_sprawl_summary(
            domain=domain,
            metrics=metrics,
        )
    except Exception as e:
        telemetry.capture_exception(e)
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Error assessing control-exposure identity concentration for domain {marked_domain}: {str(e)}"
        )
        print_exception(show_locals=False, exception=e)


# ============================================================================
# Tier-0 Access Exposure (axis 2 — Compromise Reach)
# ============================================================================
#
# "Which non-privileged principals can reach a Tier-0 asset, and by what means"
# is an axis-2 (Compromise Reach) finding: it reports what a Tier-2 principal can
# TAKE OVER via a validated access edge onto a DC / ADCS CA / Exchange server. It
# NEVER re-tiers the principal — a Tier-2 user with CanRDP to a DC stays Tier 2
# (axis 1, GRANT); only its REACH is Tier 0. The delta between the two axes IS
# the finding.

# ---------------------------------------------------------------------------
# Severity threshold table — a clearly-marked, tunable constant table.
# ---------------------------------------------------------------------------
#
# Three design principles, each with its source, encoded below:
#
#  1. COLLAPSE BY TIER. Any Tier-0 asset is equally security-sensitive — a DC, an
#     ADCS certification authority, and an on-prem Exchange server are all in the
#     identity control plane and effectively in control of each other (Microsoft
#     AD DS Tier Model / Enterprise Access Model: "the security sensitivity of
#     all Tier 0 assets is equivalent"). So severity does NOT sub-grade by the
#     specific target's directness (tier0_direct DC vs tier0_escalation_capable
#     CA/Exchange). The reached asset is still recorded per-record (target /
#     target_role / target_tier) so the client sees WHICH asset — it just does
#     not fragment the severity. Safe because Tier 0 is DETERMINISTIC
#     (control-plane group membership), not the lower-confidence Tier-1 heuristic
#     — there is no false-Tier-0 risk to hedge against.
#
#  2. GRADE BY ACCESS STRENGTH. What the attacker can DO on the asset is what
#     moves severity: full local admin → SYSTEM/LSASS (AdminTo) > an interactive/
#     remote session at the privilege you land with (CanRDP/CanPSRemote/
#     ExecuteDCOM) > a DB sysadmin role reaching the host only via an extra,
#     often-disabled step (SQLAdmin) > a DB session with no host code-execution
#     (SQLAccess). This is the control-strength SSOT ``edge_control_strength``
#     (full > session > conditional_exec > low), never re-derived here.
#       - AdminTo (full): CRITICAL on presence. Full admin over ANY Tier-0 host
#         is control of a Tier-0 asset (CIS 2.2.7 requires DC logon rights to be
#         Administrators-only; a non-Tier-0 admin on a DC is already a failed
#         control), as reliable in practice as DCSync for domain compromise.
#       - Session: HIGH on presence. CIS 2.2.7 makes any non-Tier-0 principal
#         with logon/RDP rights to a DC a failed control, so it is HIGH the
#         moment one exists — never held at MEDIUM pending a concentration cut.
#       - SQLAdmin (conditional_exec): HIGH on presence [engineering judgment —
#         no public benchmark grades DB-role reach onto a Tier-0 host].
#       - SQLAccess (low): MEDIUM on presence [engineering judgment — no public
#         benchmark].
#
#  3. ESCALATE BY CONCENTRATION, never de-escalate. When the SAME kind of access
#     is held broadly, a single ordinary credential is more likely all that
#     stands between the attacker and the control plane, so concentration raises
#     the band ONE step. The cutoff is the privileged-population model's
#     (``privilege_population_model.access_is_concentrated``): more holders than a
#     role-sized group of Tier 0 could be, for this domain's size. Concentration
#     ONLY escalates; a count below the cutoff never lowers a presence severity.

# Access strengths grouped by what the reached access GRANTS. Kept as a display/
# bucketing grouping, NOT a re-derivation of control strength — the SSOT is
# ``edge_control_strength`` (full / session / conditional_exec / low).
_TIER0_ACCESS_ADMIN_STRENGTHS: frozenset[str] = frozenset({"full"})  # AdminTo → SYSTEM
_TIER0_ACCESS_SESSION_STRENGTHS: frozenset[str] = frozenset({"session"})  # CanRDP/PSRemote/DCOM
_TIER0_ACCESS_SQLADMIN_STRENGTHS: frozenset[str] = frozenset({"conditional_exec"})  # SQLAdmin
_TIER0_ACCESS_SQLACCESS_STRENGTHS: frozenset[str] = frozenset({"low"})  # SQLAccess


def _calculate_tier0_access_exposure(
    *,
    records: list[dict[str, Any]],
    enabled_users: list[str],
) -> dict[str, Any]:
    """Compute the Tier-0 access exposure block + concentration finding (Layer 1/2).

    Args:
        records: Output of ``get_principals_with_tier0_access`` — one entry per
            (principal, target, relation) with ``principal_tier``,
            ``target_tier``, ``control_strength``, ``via_group``.
        enabled_users: The enabled human-user baseline (the concentration
            denominator).

    Returns:
        The persisted ``tier0_access_exposure`` block: the raw ``records``, the
        severity verdict, the concentration ratios segmented by admin-vs-session
        and target directness, and the unique principals/targets involved.
    """
    enabled_keys = {
        normalize_samaccountname(user)
        for user in enabled_users
        if str(user).strip()
    }
    enabled_keys.discard(None)  # type: ignore[arg-type]
    enabled_count = len(enabled_keys)

    # Bucket exposed principals by ACCESS STRENGTH only — severity is collapsed
    # by tier (any Tier-0 asset is equally sensitive), so the specific target's
    # directness never splits the counts. The target IS still recorded per-record
    # for reporting; it just does not fragment severity.
    admin_principals: set[str] = set()  # AdminTo (full) → CRITICAL on presence
    session_principals: set[str] = set()  # CanRDP/PSRemote/DCOM → HIGH on presence
    sqladmin_principals: set[str] = set()  # SQLAdmin → HIGH on presence
    sqlaccess_principals: set[str] = set()  # SQLAccess → MEDIUM on presence
    all_principals: set[str] = set()
    targets: set[str] = set()

    for record in records:
        principal = str(record.get("principal") or "").strip()
        if not principal:
            continue
        all_principals.add(principal)
        target = str(record.get("target") or "").strip()
        if target:
            targets.add(target)
        strength = str(record.get("control_strength") or "").strip().lower()
        if strength in _TIER0_ACCESS_ADMIN_STRENGTHS:
            admin_principals.add(principal)
        elif strength in _TIER0_ACCESS_SESSION_STRENGTHS:
            session_principals.add(principal)
        elif strength in _TIER0_ACCESS_SQLADMIN_STRENGTHS:
            sqladmin_principals.add(principal)
        else:
            sqlaccess_principals.add(principal)

    def _ratio(principals: set[str]) -> float:
        return (len(principals) / enabled_count) if enabled_count else 0.0

    def _is_concentrated(principals: set[str]) -> bool:
        """More holders than a role could explain (privileged-population model)."""
        from adscan_core.reporting.privilege_population_model import (  # noqa: PLC0415
            access_is_concentrated,
        )

        return access_is_concentrated(len(principals), enabled_count)

    session_ratio = _ratio(session_principals)
    sqlaccess_ratio = _ratio(sqlaccess_principals)
    exposed_ratio = _ratio(all_principals)

    # Severity — the strongest access bucket wins, then concentration escalates
    # (never de-escalates) by one band. Collapsed by tier: any Tier-0 target.
    session_concentrated = _is_concentrated(session_principals)
    sqlaccess_concentrated = _is_concentrated(sqlaccess_principals)
    if admin_principals:
        # AdminTo → any Tier-0 asset = full admin control = CRITICAL, always.
        severity = "critical"
    elif session_principals and session_concentrated:
        # Session on ≥1 Tier-0 asset is HIGH; broad concentration escalates it.
        severity = "critical"
    elif session_principals or sqladmin_principals:
        # Session (CIS 2.2.7 failed control on presence) or SQLAdmin = HIGH.
        severity = "high"
    elif sqlaccess_principals and sqlaccess_concentrated:
        # SQLAccess is MEDIUM on presence, escalated to HIGH by concentration.
        severity = "high"
    elif sqlaccess_principals:
        severity = "medium"
    elif all_principals:
        severity = "low"
    else:
        severity = "none"

    return {
        "records": records,
        "detected": bool(all_principals),
        "severity": severity,
        "enabled_user_count": enabled_count,
        "exposed_principal_count": len(all_principals),
        "exposed_ratio": round(exposed_ratio, 4),
        "exposed_percentage": round(exposed_ratio * 100, 2),
        # Counts by access strength (tier-collapsed — a target-agnostic view).
        "admin_to_tier0_count": len(admin_principals),
        "session_tier0_count": len(session_principals),
        "session_tier0_percentage": round(session_ratio * 100, 2),
        "session_tier0_concentrated": session_concentrated,
        "sqladmin_tier0_count": len(sqladmin_principals),
        "sqlaccess_tier0_count": len(sqlaccess_principals),
        "sqlaccess_tier0_percentage": round(sqlaccess_ratio * 100, 2),
        "sqlaccess_tier0_concentrated": sqlaccess_concentrated,
        "exposed_principals": sorted(all_principals) or None,
        "tier0_targets": sorted(targets) or None,
    }


# Human-readable labels for the access relations (vendor-neutral, client-safe).
_TIER0_ACCESS_RELATION_LABELS: dict[str, str] = {
    "adminto": "local administrator",
    "canpsremote": "remote PowerShell session",
    "canrdp": "remote desktop session",
    "executedcom": "DCOM execution",
    "sqladmin": "database administrator",
    "sqlaccess": "database session",
}


def _humanize_access_relation(relation: str) -> str:
    """Return a vendor-neutral, client-safe phrase for an access relation."""
    return _TIER0_ACCESS_RELATION_LABELS.get(
        str(relation or "").strip().lower(), str(relation or "").strip() or "access"
    )


def _render_tier0_access_exposure_summary(
    *,
    domain: str,
    block: dict[str, Any],
) -> None:
    """Render the graded Tier-0 access exposure panel (Layer 3, CLI)."""
    records = block.get("records") or []
    enabled_count = int(block.get("enabled_user_count") or 0)
    exposed_count = int(block.get("exposed_principal_count") or 0)
    percentage = float(block.get("exposed_percentage") or 0.0)
    severity = str(block.get("severity") or "none")

    critical = severity == "critical"
    high = severity == "high"
    border_style, glyph, posture_style = _severity_palette(
        critical_hit=critical,
        high_hit=high,
        has_findings=exposed_count > 0,
    )

    headline = Text()
    if exposed_count:
        headline.append(
            f"{exposed_count} of {enabled_count}  ",
            style=f"bold {posture_style.split()[-1]}",
        )
        headline.append(
            "enabled accounts can reach a Tier-0 asset\n", style="default"
        )
        headline.append("Domain  ", style="dim")
        headline.append(
            f"{mark_sensitive(domain, 'domain')}", style=f"bold {ADSCAN_PRIMARY}"
        )
        headline.append("    Concentration  ", style="dim")
        headline.append(f"{percentage:.2f}%", style="bold")
    else:
        headline.append(
            "No non-privileged account has a validated path onto a Tier-0 asset.",
            style=COLOR_SAGE,
        )

    body: list[Any] = [headline]

    if records:
        # Group by (target, relation, target_role) so the graded list reads by
        # asset and access means, ordered strongest-control-first.
        _strength_rank = {"full": 4, "conditional_exec": 3, "session": 2, "low": 1}
        grouped: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
        for record in records:
            key = (
                str(record.get("target") or ""),
                str(record.get("relation") or ""),
                str(record.get("target_role") or ""),
                str(record.get("control_strength") or ""),
            )
            grouped.setdefault(key, []).append(record)

        table = Table(
            title="Tier-0 Access Detail",
            title_style="bold",
            show_header=True,
            header_style="dim bold",
            box=SIMPLE,
            pad_edge=False,
            padding=(0, 1),
        )
        table.add_column("Tier-0 asset")
        table.add_column("Access")
        table.add_column("Principals", justify="right", no_wrap=True)
        table.add_column("Who")

        for key in sorted(
            grouped,
            key=lambda k: (-_strength_rank.get(k[3], 0), k[2], k[0], k[1]),
        ):
            target, relation, role, strength = key
            entries = grouped[key]
            principals = sorted(
                {str(e.get("principal") or "") for e in entries if e.get("principal")}
            )
            # Every target here is a Tier-0 asset by construction, and severity
            # is tier-collapsed: full local admin (CRITICAL) and any session
            # onto a Tier-0 asset (HIGH) both read as hot rows.
            hot = strength in ("full", "session")
            asset_cell = Text()
            asset_cell.append(mark_sensitive(target, "hostname"), style="bold")
            if role:
                asset_cell.append(f"  [{role}]", style=COLOR_MUTED)
            access_cell = Text(_humanize_access_relation(relation), style="default")
            if len(principals) > 10:
                who_cell = Text(f"{len(principals)} accounts", style=COLOR_MUTED)
            else:
                who_cell = Text(
                    ", ".join(mark_sensitive(p, "user") for p in principals),
                    style="default",
                )
            table.add_row(
                asset_cell,
                access_cell,
                _count_cell(
                    len(principals),
                    hot=hot,
                    severity=COLOR_CRIMSON if hot else COLOR_AMBER,
                ),
                who_cell,
            )
        body.extend([Text(""), table])

    next_action = Text()
    next_action.append("Next:  ", style="dim")
    if critical:
        next_action.append(
            "an account outside the Tier-0 tier holds local administrator rights on a "
            "domain controller — remove the standing grant and rebuild it as a "
            "least-privilege, just-in-time role.",
            style="default",
        )
    elif high:
        next_action.append(
            "trim who can open a session on your Tier-0 assets; move interactive "
            "administration onto dedicated privileged workstations and accounts.",
            style="default",
        )
    elif exposed_count:
        next_action.append(
            "review each account's need to reach a Tier-0 asset and reduce the "
            "standing set to the minimum operationally required.",
            style=COLOR_MUTED,
        )
    else:
        next_action.append(
            "Tier-0 asset access is contained; keep it under observation.",
            style=COLOR_SAGE,
        )
    body.extend([Text(""), next_action])

    _get_console().print(
        Panel(
            Group(*body),
            title=Text(f" {glyph}  Tier-0 Access Exposure ", style="bold"),
            title_align="left",
            border_style=border_style,
            box=ROUNDED,
            padding=(1, 2),
        )
    )


def _persist_and_render_tier0_access_exposure(
    shell: BloodHoundShell,
    *,
    domain: str,
    records: list[dict[str, Any]],
    enabled_users: list[str],
) -> None:
    """Compute, persist and render the Tier-0 access exposure (Layers 1-3)."""
    try:
        block = _calculate_tier0_access_exposure(
            records=records,
            enabled_users=enabled_users,
        )

        exposed_principals = block.get("exposed_principals") or []
        artifact_path = shell._write_user_list_file(
            domain,
            "tier0_access_exposure.txt",
            exposed_principals if isinstance(exposed_principals, list) else [],
        )
        value = {
            **block,
            "artifact_path": domain_relpath(
                shell.domains_dir,
                domain,
                "tier0_access_exposure.txt",
            ),
        }
        shell.update_report_field(domain, "tier0_access_exposure", value)
        # The block stays as a summary view (CLI panel, report block, the web's
        # Tier 0 access panel). It is no longer a finding: since 2026-12-07 each
        # access edge that crosses a tier is its own finding, built from the graph
        # (cross_tier_local_admin / _remote_session / _sql_admin / _sql_login),
        # and finding_succession.py keeps the history continuous.

        print_info_debug(
            f"[tier0-access] Wrote Tier-0 access artifact to "
            f"{mark_sensitive(artifact_path, 'path')}"
        )
        _render_tier0_access_exposure_summary(domain=domain, block=block)
    except Exception as exc:
        telemetry.capture_exception(exc)
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Error assessing Tier-0 access exposure for domain {marked_domain}: {str(exc)}"
        )
        print_exception(show_locals=False, exception=exc)


# ============================================================================
# DC Access Functions
# ============================================================================


def run_dc_access(shell: BloodHoundShell, domain: str) -> None:
    """Report which non-privileged principals can reach a Tier-0 asset (axis 2).

    Implements the Tier-0 access exposure capability (Layers 1-3): it reads the
    materialized attack graph for every access edge (AdminTo / CanPSRemote /
    CanRDP / ExecuteDCOM / SQLAdmin / SQLAccess) from a NON-Tier-0 principal onto
    a Tier-0 asset (a DC, an ADCS CA, an Exchange server), persists the
    ``tier0_access_exposure`` summary block (a view; the findings are the per-edge
    cross-tier access findings built from the graph),
    and renders the graded CLI panel. A Tier-2 principal with such reach stays
    Tier 2 — only its REACH is Tier 0.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        domain: Domain name to query
    """
    marked_domain = mark_sensitive(domain, "domain")
    print_info(
        f"Assessing Tier-0 asset access exposure on domain {marked_domain}"
    )
    try:
        records = shell._get_graph_service().get_principals_with_tier0_access(domain)
        enabled_users = _load_workspace_user_list(
            shell,
            domain=domain,
            filename="enabled_users.txt",
        )
        if not enabled_users:
            enabled_users = shell._get_graph_service().get_users(domain=domain)
        execute_dc_access(shell, None, domain, records=records, enabled_users=enabled_users)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to assess Tier-0 asset access exposure.")
        print_exception(show_locals=False, exception=exc)


def execute_dc_access(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    paths: list[dict] | None = None,
    *,
    records: list[dict[str, Any]] | None = None,
    enabled_users: list[str] | None = None,
) -> None:
    """Persist + render the Tier-0 access exposure, or run the legacy DC-access path.

    When ``records`` is supplied (the current path from :func:`run_dc_access`), it
    computes the concentration block, persists ``tier0_access_exposure`` +
    the technical finding, and renders the graded panel. When only ``paths`` /
    ``command`` are supplied (the legacy BloodHound-service call site), it keeps
    the original grouped print behaviour.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        command: Command string (legacy, not used when paths/records is provided)
        domain: Domain name
        paths: Legacy list of access path dictionaries
        records: Tier-0 access records from ``get_principals_with_tier0_access``
        enabled_users: Enabled human-user baseline (concentration denominator)
    """
    if records is not None:
        _persist_and_render_tier0_access_exposure(
            shell,
            domain=domain,
            records=records,
            enabled_users=enabled_users or [],
        )
        return
    try:
        if paths is None:
            print_info_verbose(f"Executing DC access check: {command}")
            completed_process = shell.run_command(command, timeout=300)
            stdout = completed_process.stdout
            stderr = completed_process.stderr

            if completed_process.returncode != 0:
                marked_domain = mark_sensitive(domain, "domain")
                print_error(
                    f"Error executing the domain controller access check for domain {marked_domain} (Return Code: {completed_process.returncode}):"
                )
                if stderr:
                    print_error(f"Stderr: {stderr.strip()}")
                elif stdout:
                    print_error(f"Stdout: {stdout.strip()}")
                return

            if stderr:
                marked_domain = mark_sensitive(domain, "domain")
                print_warning(
                    f"Warnings/errors from the domain controller access check for domain {marked_domain}: {stderr.strip()}"
                )

            paths = []
            if stdout:
                paths = parse_acls(stdout)
            else:
                marked_domain = mark_sensitive(domain, "domain")
                print_warning(
                    f"No output received from the domain controller access check for domain {marked_domain}."
                )

        aces = []
        for entry in paths or []:
            if "acl" in entry and "destino" in entry:
                aces.append(entry)
                continue
            # BloodHoundService returns dicts like: {source, target, path}
            src = entry.get("source") or ""
            tgt = entry.get("target") or ""
            relation = entry.get("relation") or ""
            path_text = entry.get("path") or ""
            if not relation and path_text:
                match = re.search(r"\\(([^)]+)\\)\\s*$", path_text)
                if match:
                    relation = match.group(1)

            if src and tgt:
                aces.append(
                    {
                        "origen": src,
                        "tipoorigen": "User",
                        "dominio_origen": domain,
                        "destino": tgt,
                        "tipodestino": "Computer",
                        "dominio_destino": domain,
                        "acl": relation or "Unknown",
                        "target_enabled": True,
                    }
                )

        # Group the ACEs by target (destino) and relation (acl)
        groups = {}
        for ace in aces:
            target = ace.get("destino")
            relation = ace.get("acl")
            account = ace.get("origen")
            if target and relation and account:
                key = (target, relation)
                groups.setdefault(key, []).append(account)

        # Display the results:
        # If there are more than 10 accounts, display the count.
        # Otherwise, list the account names.
        for (target, relation), accounts in groups.items():
            if len(accounts) > 10:
                print_warning(
                    f"Target: {target}, Relation: {relation} -> Accounts count: {len(accounts)}"
                )
            else:
                accounts_list = ", ".join(accounts)
                print_warning(
                    f"Target: {target}, Relation: {relation} -> Accounts: {accounts_list}"
                )

    except Exception as e:
        telemetry.capture_exception(e)
        print_exception(exception=e)
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"The domain controller access check failed for domain {marked_domain}: {str(e)}"
        )


# ============================================================================
# KRBTGT Functions
# ============================================================================


def _parse_bloodhound_epoch(value: object) -> datetime | None:
    """Convert BloodHound epoch-like values to an aware UTC datetime."""
    if value in (None, "", 0, "0"):
        return None
    try:
        parsed = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
    if parsed <= 0:
        return None
    try:
        return datetime.fromtimestamp(parsed, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _resolve_krbtgt_last_change(
    records: list[dict[str, object]],
) -> tuple[datetime | None, dict[str, object] | None]:
    """Return the best ``krbtgt`` password-last-change record from BloodHound data."""
    for record in records:
        if not isinstance(record, dict):
            continue
        username = str(record.get("samaccountname") or "").strip().lower()
        if username != "krbtgt":
            continue
        last_change = _parse_bloodhound_epoch(record.get("pwdlastset"))
        if last_change is not None:
            return last_change, record
    return None, None


def run_krbtgt(shell: BloodHoundShell, domain: str) -> None:
    """Check the ``krbtgt`` password age using the active BloodHound service.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        domain: Domain name to check
    """
    marked_domain = mark_sensitive(domain, "domain")
    print_info(f"Checking krbtgt's last password change on domain {marked_domain}")
    try:
        records = shell._get_graph_service().get_password_last_change(
            domain=domain,
            user="krbtgt",
            enabled_only=False,
        )
        execute_krbtgt(shell, None, domain, records=records)
    except Exception as e:
        telemetry.capture_exception(e)
        print_error(
            f"Failed to read the krbtgt password age from the collected directory data in domain {marked_domain}"
        )
        print_exception(show_locals=False, exception=e)


def execute_krbtgt(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    *,
    records: list[dict[str, object]] | None = None,
) -> None:
    """Persist ``krbtgt`` password age from BloodHound query data.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        command: Legacy compatibility argument, unused when records are provided
        domain: Domain name
        records: Structured BloodHound password-last-change records
    """
    try:
        if records is None:
            print_info_debug(
                "[krbtgt] Legacy execute path invoked without structured records; querying BloodHound service."
            )
            records = shell._get_graph_service().get_password_last_change(
                domain=domain,
                user="krbtgt",
                enabled_only=False,
            )
    except Exception as e:
        telemetry.capture_exception(e)
        print_exception(exception=e)
        print_error(f"Error retrieving krbtgt password age data: {e}")
        return

    last_change, record = _resolve_krbtgt_last_change(records or [])
    if last_change is None:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Unable to resolve krbtgt password last change from the collected directory data in domain {marked_domain}"
        )
        return

    now = datetime.now(timezone.utc)
    diff = now - last_change
    flag = diff.days >= 365
    shell.update_report_field(domain, "krbtgt_pass", flag)

    marked_domain = mark_sensitive(domain, "domain")
    date_str = last_change.strftime("%Y-%m-%d %H:%M:%S %Z")
    posture = "stale" if flag else "recent"
    print_success(
        f"krbtgt password was last changed on {date_str} in domain {marked_domain}"
    )
    print_info_debug(
        "[krbtgt] password age assessment: "
        f"domain={marked_domain} "
        f"days_since_change={diff.days} "
        f"posture={posture} "
        f"record={record}"
    )


# ============================================================================
# Computer Enumeration Functions
# ============================================================================


def ask_for_computers(shell: BloodHoundShell, target_domain: str) -> None:
    """Ask user if they want to enumerate BloodHound computers for the domain.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computers for
    """
    if shell.auto:
        run_computers(shell, target_domain)
    else:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        answer = _prompt_events.ask_as("attack_graph_reports.computers", Confirm.ask)(
            f"Do you want to enumerate computers for the domain {marked_target_domain} from the collected graph?"
        )
        if answer:
            run_computers(shell, target_domain)


def run_computers(shell: BloodHoundShell, target_domain: str) -> None:
    """Create computer lists for the specified domain using BloodHound.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computers for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    run_computers_all(shell, target_domain)
    persist_bloodhound_membership_snapshot(shell, target_domain)
    if policy_settings.aims_at_domain_compromise(shell):
        return
    if shell.auto:
        run_computers_with_laps(shell, target_domain)
        run_computers_without_laps(shell, target_domain)
    else:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        if _prompt_events.ask_as("attack_graph_reports.run_computers", Confirm.ask)(
            f"Do you want to enumerate computers with/without LAPS for the domain {marked_target_domain}?"
        ):
            run_computers_with_laps(shell, target_domain)
            run_computers_without_laps(shell, target_domain)
        marked_target_domain = mark_sensitive(target_domain, "domain")


def run_computers_all(shell: BloodHoundShell, target_domain: str) -> None:
    """Create a list of enabled computers for the specified domain using BloodHound.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computers for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return

    from adscan_internal.cli.intelligence import run_native_host_inventory

    run_native_host_inventory(shell, target_domain)
    return

    try:
        computers = shell._get_graph_service().get_computers(domain=target_domain)
        emit_event(
            "coverage",
            phase="domain_analysis",
            phase_label="Domain Analysis",
            category="host_inventory",
            domain=target_domain,
            metric_type="enabled_hosts",
            count=len(computers),
            message=f"Enabled host inventory updated: {len(computers)} active computers discovered.",
        )
        shell._process_computers_list(target_domain, "enabled_computers.txt", computers)
    except Exception as exc:
        telemetry.capture_exception(exc)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Error enumerating computers from the directory inventory for domain {marked_target_domain}."
        )
        print_exception(show_locals=False, exception=exc)


def run_computers_with_laps(shell: BloodHoundShell, target_domain: str) -> None:
    """Create a list of enabled computers with LAPS for the specified domain using BloodHound.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computers for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    marked_target_domain = mark_sensitive(target_domain, "domain")
    print_info(
        f"Searching for enabled computers with LAPS on domain {marked_target_domain}"
    )
    try:
        from adscan_internal.cli.intelligence import _host_inventory_name
        from adscan_internal.services.attack_graph_service import load_attack_graph
        from adscan_internal.services.graph_queries import get_laps_computers

        graph = load_attack_graph(shell, target_domain)
        computers = [
            _host_inventory_name(computer, target_domain)
            for computer in get_laps_computers(graph, target_domain)
        ]
        computers = [computer for computer in computers if computer]
        execute_laps(
            shell,
            None,
            target_domain,
            "enabled_computers_with_laps.txt",
            computers=computers,
        )
        return

        computers = shell._get_graph_service().get_computers(
            domain=target_domain, laps_filter=True
        )
        execute_laps(
            shell,
            None,
            target_domain,
            "enabled_computers_with_laps.txt",
            computers=computers,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Error enumerating LAPS-enabled computers.")
        print_exception(show_locals=False, exception=exc)


def run_computers_without_laps(shell: BloodHoundShell, target_domain: str) -> None:
    """Create a list of enabled computers without LAPS for the specified domain using BloodHound.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computers for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    marked_target_domain = mark_sensitive(target_domain, "domain")
    print_info(
        f"Searching for enabled computers without LAPS on domain {marked_target_domain}"
    )
    try:
        from adscan_internal.cli.intelligence import _host_inventory_name
        from adscan_internal.services.attack_graph_service import load_attack_graph
        from adscan_internal.services.graph_queries import get_non_laps_computers

        graph = load_attack_graph(shell, target_domain)
        computers = [
            _host_inventory_name(computer, target_domain)
            for computer in get_non_laps_computers(graph, target_domain)
        ]
        computers = [computer for computer in computers if computer]
        execute_laps(
            shell,
            None,
            target_domain,
            "enabled_computers_without_laps.txt",
            computers=computers,
        )
        return

        computers = shell._get_graph_service().get_computers(
            domain=target_domain, laps_filter=False
        )
        execute_laps(
            shell,
            None,
            target_domain,
            "enabled_computers_without_laps.txt",
            computers=computers,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Error enumerating non-LAPS computers.")
        print_exception(show_locals=False, exception=exc)


def execute_laps(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    comp_file: str,
    computers: list[str] | None = None,
) -> None:
    """Execute the BloodHound LAPS computer enumeration command and process the output.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        command: Command string (legacy, not used when computers is provided)
        domain: Domain name
        comp_file: Output filename
        computers: List of computers (if None, will execute command)
    """
    try:
        if computers is None:
            print_info_verbose("Executing LAPS computer enumeration")
            completed_process = shell.run_command(command, timeout=300)
            errors = completed_process.stderr
            if completed_process.returncode != 0:
                marked_domain = mark_sensitive(domain, "domain")
                print_error(
                    f"Error enumerating computers in domain with/without LAPS {marked_domain}."
                )
                if errors:
                    print_error(errors)
                return
        else:
            errors = ""

        if computers is not None:
            shell._write_domain_list_file(domain, comp_file, computers)

        marked_domain = mark_sensitive(domain, "domain")
        print_success_verbose(
            f"LAPS computer list ({comp_file}) successfully generated for domain {marked_domain}."
        )
        # Path to the computers file within the domain directory
        workspace_cwd = shell._get_workspace_cwd()
        computers_file = domain_subpath(
            workspace_cwd, shell.domains_dir, domain, comp_file
        )
        try:
            # Read the computers file (ignoring empty lines)
            with open(computers_file, "r", encoding="utf-8") as file:
                computers = [line.strip() for line in file if line.strip()]
            count = len(computers)

            # Classify computers into DCs and non-DCs
            dc_list = []
            non_dc_list = []
            for computer in computers:
                if shell.is_computer_dc(domain, computer):
                    dc_list.append(computer)
                else:
                    non_dc_list.append(computer)
            count_dc = len(dc_list)
            count_non_dc = len(non_dc_list)

            def _write_host_list(path: str, hosts: list[str]) -> None:
                with open(path, "w", encoding="utf-8") as file_handle:
                    for host in hosts:
                        file_handle.write(host + "\n")

            def _render_laps_inventory_panel(
                *,
                laps_state_label: str,
                border_style: str,
                dc_file: str | None,
                non_dc_file: str | None,
            ) -> None:
                marked_domain_local = mark_sensitive(domain, "domain")
                marked_main_file = mark_sensitive(
                    os.path.join(shell.domains_dir, domain, comp_file), "path"
                )
                marked_dc_file = mark_sensitive(dc_file, "path") if dc_file else "N/A"
                marked_non_dc_file = (
                    mark_sensitive(non_dc_file, "path") if non_dc_file else "N/A"
                )
                dc_ratio = (count_dc / count * 100.0) if count > 0 else 0.0
                non_dc_ratio = (count_non_dc / count * 100.0) if count > 0 else 0.0
                print_panel(
                    "\n".join(
                        [
                            f"Domain: {marked_domain_local}",
                            f"LAPS state: {laps_state_label}",
                            f"Total enabled computers: {count}",
                            f"Domain Controllers: {count_dc} ({dc_ratio:.1f}%)",
                            f"Non-DC computers: {count_non_dc} ({non_dc_ratio:.1f}%)",
                            "",
                            "Artifacts",
                            f"- Full inventory: {marked_main_file}",
                            f"- DC subset: {marked_dc_file}",
                            f"- Non-DC subset: {marked_non_dc_file}",
                        ]
                    ),
                    title="LAPS Inventory Summary",
                    border_style=border_style,
                    fit=True,
                )

                dc_preview = [mark_sensitive(host, "hostname") for host in dc_list[:5]]
                non_dc_preview = [
                    mark_sensitive(host, "hostname") for host in non_dc_list[:5]
                ]
                if dc_preview:
                    print_info_list(
                        dc_preview,
                        title=f"DC sample ({len(dc_list)} total)",
                        icon="🖥️",
                    )
                if non_dc_preview:
                    print_info_list(
                        non_dc_preview,
                        title=f"Non-DC sample ({len(non_dc_list)} total)",
                        icon="💻",
                    )

            # Depending on the file (with or without LAPS), print and generate the corresponding files
            if comp_file == "enabled_computers_with_laps.txt":
                marked_domain = mark_sensitive(domain, "domain")
                print_success(
                    f"LAPS-enabled inventory generated for domain {marked_domain} ({count} hosts)."
                )
                emit_event(
                    "coverage",
                    phase="domain_analysis",
                    phase_label="Domain Analysis",
                    category="laps_inventory",
                    domain=domain,
                    metric_type="laps_enabled_hosts",
                    count=count,
                    message=f"Managed local administrator protection confirmed on {count} hosts.",
                )
                dc_file = None
                non_dc_file = None
                if dc_list:
                    dc_file = os.path.join(
                        shell.domains_dir,
                        domain,
                        "enabled_computers_with_laps_dcs.txt",
                    )
                    _write_host_list(dc_file, dc_list)
                if non_dc_list:
                    non_dc_file = os.path.join(
                        shell.domains_dir,
                        domain,
                        "enabled_computers_with_laps_non_dcs.txt",
                    )
                    _write_host_list(non_dc_file, non_dc_list)
                _render_laps_inventory_panel(
                    laps_state_label="Enabled",
                    border_style="green",
                    dc_file=dc_file,
                    non_dc_file=non_dc_file,
                )

            elif comp_file == "enabled_computers_without_laps.txt":
                marked_domain = mark_sensitive(domain, "domain")
                print_success(
                    f"LAPS-missing inventory generated for domain {marked_domain} ({count} hosts)."
                )
                emit_event(
                    "coverage",
                    phase="domain_analysis",
                    phase_label="Domain Analysis",
                    category="laps_inventory",
                    domain=domain,
                    metric_type="laps_missing_hosts",
                    count=count,
                    message=f"Managed local administrator protection is missing on {count} hosts.",
                )
                dc_file = None
                non_dc_file = None
                if dc_list:
                    dc_file = os.path.join(
                        shell.domains_dir,
                        domain,
                        "enabled_computers_without_laps_dcs.txt",
                    )
                    _write_host_list(dc_file, dc_list)
                if non_dc_list:
                    non_dc_file = os.path.join(
                        shell.domains_dir,
                        domain,
                        "enabled_computers_without_laps_non_dcs.txt",
                    )
                    _write_host_list(non_dc_file, non_dc_list)
                _render_laps_inventory_panel(
                    laps_state_label="Not enabled",
                    border_style="yellow",
                    dc_file=dc_file,
                    non_dc_file=non_dc_file,
                )

                value = {
                    "all_computers": computers if computers else None,
                    "dcs": dc_list if dc_list else None,
                    "non_dcs": non_dc_list if non_dc_list else None,
                }

                shell.update_report_field(domain, "laps", value)

        except Exception as e:
            telemetry.capture_exception(e)
            print_error("Error reading the computers file.")
            print_exception(show_locals=False, exception=e)

    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing graph query.")
        print_exception(show_locals=False, exception=e)


# ============================================================================
# Session Enumeration Functions
# ============================================================================


def run_sessions(shell: BloodHoundShell, target_domain: str) -> None:
    """Create a list of computers with Domain Admin sessions for the specified domain using BloodHound.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        target_domain: Domain name to enumerate computer sessions for
    """
    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return
    marked_target_domain = mark_sensitive(target_domain, "domain")
    print_info_verbose(
        f"Searching for Domain Admin sessions on non DC computers on domain {marked_target_domain}"
    )
    try:
        sessions = shell._get_graph_service().get_sessions(
            domain=target_domain, domain_admin_only=True
        )
        execute_sessions(
            shell,
            None,
            target_domain,
            "computers_da_sessions.txt",
            sessions=sessions,
        )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Error querying graph for sessions.")
        print_exception(show_locals=False, exception=exc)


def execute_sessions(
    shell: BloodHoundShell,
    command: str | None,
    domain: str,
    comp_file: str,
    sessions: list[dict] | None = None,
) -> None:
    """Execute the BloodHound session enumeration command and process the output.

    Args:
        shell: Shell instance implementing BloodHoundShell protocol
        command: Command string (legacy, not used when sessions is provided)
        domain: Domain name
        comp_file: Output filename
        sessions: List of session dictionaries (if None, will execute command)
    """
    try:
        if sessions is None:
            print_info("Searching for Domain Admin sessions on non DC computers")
            completed_process = shell.run_command(command, timeout=300)
            errors = completed_process.stderr
            if completed_process.returncode != 0:
                marked_domain = mark_sensitive(domain, "domain")
                print_error(
                    f"Error enumerating computers with DA sessions in domain {marked_domain}."
                )
                if errors:
                    print_error(errors)
                return
            sessions = []

        da_computers = []
        for entry in sessions or []:
            computer = str(entry.get("computer") or "").strip()
            if computer:
                da_computers.append(computer)

        da_computers = list(dict.fromkeys([c.lower() for c in da_computers]))

        if not da_computers:
            shell._write_domain_list_file(domain, comp_file, ["No sessions found."])
            shell.update_report_field(domain, "da_sessions", None)
            return

        shell._write_domain_list_file(domain, comp_file, da_computers)
        shell.update_report_field(domain, "da_sessions", da_computers)
        shell._display_items(da_computers, "Computers with Domain Admin sessions")
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing graph sessions query.")
        print_exception(show_locals=False, exception=e)


# ============================================================================
# Collector Functions
# ============================================================================
