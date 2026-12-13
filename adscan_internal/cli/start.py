"""Start command orchestration helpers.

This module contains small, dependency-light helpers used by `handle_start`
to keep `adscan.py` slimmer while preserving the exact runtime behaviour.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.async_bridge import run_on_new_loop
from adscan_core.scan_policy import settings as policy_settings

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal
import argparse
import ipaddress
import time
import os
import re
import sys

from adscan_core.pal.platform import is_windows
from adscan_internal import (
    print_error,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_warning,
    print_instruction,
    telemetry,
    print_exception,
    print_panel,
    print_success,
)
from adscan_internal.rich_output import (
    confirm_ask,
    mark_sensitive,
    prompt_ask,
    questionary_select_index,
)
from adscan_internal.cli.ci_events import emit_phase
from adscan_internal.cli.session_preflight import (
    SessionPreflightConfig,
    SessionPreflightDeps,
    run_session_preflight,
)
from adscan_internal.services.posture_orchestration import ensure_posture_fresh
from adscan_internal.cli.enterprise_license_gate import (
    PHASE_UNAUTH,
    ensure_environment_admitted,
)
from adscan_internal.services.posture_probe import ProbePhase
from adscan_internal.services.cracking_benchmark import warm_benchmark_async
from adscan_internal.services.background_jobs import (
    maybe_launch_poisoning_job,
    reconcile_jobs_at_scan_end,
    settle_and_apply_background_cracks,
)
from rich.prompt import Confirm, Prompt
from rich.text import Text
from adscan_internal.workspaces.subpaths import domain_relpath
from adscan_internal.cli.common import (
    build_lab_event_fields,
    mark_workspace_start_scan_completed,
    should_show_workspace_getting_started,
)
from adscan_internal.cli.dns import (
    confirm_domain_pdc_mapping,
    finalize_domain_context,
    infer_domain_from_candidate_ip,
    infer_domain_from_fqdn,
    offer_a_record_fallback,
    persist_pdc_preflight_result,
    preflight_domain_pdc,
    prompt_known_domain_and_pdc_interactive,
)
from adscan_internal.models.domain import resolve_dns_server
from adscan_internal.services._kerberos_spn import is_ip_address
from adscan_internal.cli.host_file_picker import (
    is_full_container_runtime,
    maybe_import_host_file_to_workspace,
    select_host_file_via_gui,
)
from adscan_core.outbound_links import cta_markup, cta_url
from adscan_core.path_utils import get_effective_user_home
from adscan_internal.services.network_preflight_service import (
    DC_REACHABILITY_TCP_PORTS,
    DC_REACHABILITY_TIMEOUT_SECONDS,
    RouteAssessment,
    assess_target_reachability,
    get_interface_ipv4_addresses,
)
from adscan_internal.services.session_compromise_state_service import (
    mark_session_compromise_evaluable,
)
from adscan_internal.services.engagement_timeline_record import (
    record_engagement_timeline_for_session,
)
from adscan_internal.services.scan_outcome_telemetry import emit_scan_outcome, write_scan_summary
from adscan_internal.services.scan_control_bridge import operator_scan_scope
from adscan_core.scan_control import ScanAbortRequested, scan_control
from adscan_core.rich_output_collection import (
    SessionHeader,
    print_session_header,
)


@dataclass(frozen=True)
class _NetworkPreflightCheck:
    """One network preflight validation result row."""

    name: str
    status: Literal["ok", "warn", "fail"]
    detail: str
    suggestion: str | None = None


@dataclass(frozen=True)
class _DcDiscoveryRecoveryDecision:
    """Next-step decision after an operator declines or misses DC discovery."""

    action: Literal["retry_scope", "switch_context", "cancel"]
    hosts: str | None = None


# Shell attribute recording that the current start attempt got past setup and
# into the scan itself. See :func:`mark_scan_launched`.
_SCAN_LAUNCHED_ATTR = "_start_scan_launched"


@dataclass(frozen=True)
class DomainContextResult:
    """Outcome of the target-context wizard.

    ``cancelled`` and ``blind`` are deliberately distinct. Collapsing both into
    a bare ``None`` made backing out of a sub-prompt indistinguishable from
    explicitly choosing host-range discovery, so an operator who answered "yes,
    I know the target" and then changed their mind was marched into the
    discovery mode they had just declined.
    """

    outcome: Literal["resolved", "blind", "cancelled"]
    domain: str | None = None
    dc_ip: str | None = None

    @property
    def resolved(self) -> bool:
        """Whether a usable ``(domain, dc_ip)`` pair was confirmed."""
        return self.outcome == "resolved"

    @property
    def blind(self) -> bool:
        """Whether the operator explicitly asked for host-range discovery."""
        return self.outcome == "blind"

    @property
    def cancelled(self) -> bool:
        """Whether the operator backed out without answering."""
        return self.outcome == "cancelled"

    @property
    def context(self) -> tuple[str, str] | None:
        """The ``(domain, dc_ip)`` pair, or ``None`` when not resolved."""
        if self.resolved and self.domain and self.dc_ip:
            return self.domain, self.dc_ip
        return None


_DOMAIN_CONTEXT_CANCELLED = DomainContextResult(outcome="cancelled")
_DOMAIN_CONTEXT_BLIND = DomainContextResult(outcome="blind")


# IPv4-shaped token (four dot-separated 1-3 digit groups). Used to catch a
# malformed IP typed into the domain field that ``is_ip_address`` rejects but
# that is clearly not a DNS domain name.
_IPV4_SHAPED_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

_LAB_STRONG_INFERENCE_THRESHOLD = 0.90
_USER_CONFIRMED_LAB_STATES = {"manual", "accepted_inference"}

_DOMAIN_INFERENCE_METHOD_COPY: dict[str, tuple[str, str, str]] = {
    "hosts": (
        "Domain identified via /etc/hosts entry.",
        "Host",
        "[bold]» Domain Identified[/bold]",
    ),
    "ldap": (
        "Domain identified via LDAP fingerprint.",
        "LDAP result",
        "[bold]» Domain Identified  ·  LDAP[/bold]",
    ),
    "smb": (
        "Domain identified via SMB fingerprint.",
        "SMB result",
        "[bold]» Domain Identified  ·  SMB[/bold]",
    ),
    "ptr": (
        "Domain identified via reverse DNS (PTR).",
        "PTR hostname",
        "[bold]» Domain Identified  ·  PTR[/bold]",
    ),
}


def _has_explicit_lab_context(shell: Any) -> bool:
    """Return True when the current lab context came from explicit user input.

    Inferred contexts always populate ``lab_inference_source``. This lets us
    distinguish user-selected provider/lab values from tentative, replaceable
    inference results.
    """
    has_context = bool(
        getattr(shell, "lab_provider", None) or getattr(shell, "lab_name", None)
    )
    if getattr(shell, "lab_confirmation_state", None) in _USER_CONFIRMED_LAB_STATES:
        return has_context
    return has_context and not getattr(shell, "lab_inference_source", None)


def _infer_domain_from_candidate_ip_with_ux(
    shell: Any,
    *,
    candidate_ip: str,
    mode_label: str,
    timeout_seconds: int = 60,
    interactive: bool | None = None,
    credential: tuple[str, str] | None = None,
) -> str | None:
    """Infer a domain from a candidate DC/DNS IP and render consistent UX.

    Args:
        credential: Optional ``(username, password)`` the operator already
            supplied for this scan (authenticated flows only). Used as a
            RETRY when the anonymous LDAP rootDSE read fails — a hardened DC
            that blocks anonymous LDAP still answers a bind the operator
            already holds valid creds for, instead of dead-ending to manual
            domain entry despite holding credentials. ``None`` (default)
            keeps unauthenticated flows anonymous-only.
    """
    interactive_mode = bool(sys.stdin.isatty()) if interactive is None else interactive
    marked_ip = mark_sensitive(candidate_ip, "ip")
    print_info(
        "Probing DC/DNS IP for domain identity "
        "(hosts -> LDAP -> SMB -> PTR)..."
    )

    inferred_domain, method, hostname = infer_domain_from_candidate_ip(
        shell,
        candidate_ip=candidate_ip,
        timeout_seconds=timeout_seconds,
        credential=credential,
    )
    if not inferred_domain or not method:
        return None

    headline, value_label, title = _DOMAIN_INFERENCE_METHOD_COPY.get(
        method,
        (
            "Domain identified.",
            "Result",
            "[bold]» Domain Identified[/bold]",
        ),
    )

    marked_domain = mark_sensitive(inferred_domain, "domain")
    marked_host = mark_sensitive(hostname, "host") if hostname else None
    value = (
        f"{marked_domain} (host: {marked_host})"
        if method in {"ldap", "smb"} and marked_host
        else marked_host or marked_domain
    )
    print_panel(
        f"[bold green]✓[/bold green] [bold]{headline}[/bold]\n\n"
        f"  IP        {marked_ip}\n"
        f"  {value_label:<9} {value}\n"
        f"  Domain    [bold]{marked_domain}[/bold]\n\n"
        "[dim]Next step: validate the domain and PDC via DNS SRV.[/dim]",
        title=title,
        border_style="green",
        padding=(1, 2),
    )
    telemetry.capture(
        "domain_inference",
        properties={
            "mode": mode_label,
            "method": method,
            "result": "success",
            "interactive": interactive_mode,
        },
    )

    if not interactive_mode:
        return inferred_domain

    if _prompt_events.ask_as("start.infer_domain_from_candidate_ip_with_ux", Confirm.ask)(
        Text(f"Use {marked_domain} and validate?", style="cyan"),
        default=True,
    ):
        return inferred_domain
    return None


def _reconcile_hostname_domain_with_ip_fingerprints(
    shell: Any,
    *,
    hostname: str,
    candidate_ip: str,
    hostname_domain: str,
    mode_label: str,
    timeout_seconds: int = 60,
    interactive: bool | None = None,
) -> tuple[str | None, str | None]:
    """Cross-check hostname-suffix inference against the resolved IP fingerprint."""
    interactive_mode = bool(sys.stdin.isatty()) if interactive is None else interactive
    ip_domain, method, discovered_host = infer_domain_from_candidate_ip(
        shell,
        candidate_ip=candidate_ip,
        timeout_seconds=timeout_seconds,
    )
    marked_hostname = mark_sensitive(hostname, "host")
    marked_ip = mark_sensitive(candidate_ip, "ip")
    marked_hostname_domain = mark_sensitive(hostname_domain, "domain")

    if not ip_domain or not method:
        print_info_debug(
            f"[domain_infer] Hostname-only cross-check could not infer a domain from "
            f"{marked_ip}; keeping hostname-derived domain {marked_hostname_domain} "
            f"for {marked_hostname}."
        )
        telemetry.capture(
            "hostname_domain_crosscheck",
            properties={
                "mode": mode_label,
                "result": "ip_inference_unavailable",
            },
        )
        return hostname_domain, None

    marked_ip_domain = mark_sensitive(ip_domain, "domain")
    if ip_domain == hostname_domain:
        print_info_debug(
            f"[domain_infer] Hostname-only cross-check matched via {method}: "
            f"{marked_hostname_domain} for {marked_hostname} -> {marked_ip}"
        )
        telemetry.capture(
            "hostname_domain_crosscheck",
            properties={
                "mode": mode_label,
                "result": "match",
                "method": method,
            },
        )
        method_label = {
            "hosts": "/etc/hosts",
            "ldap": "LDAP",
            "smb": "SMB",
            "ptr": "PTR",
        }.get(method, method.upper())
        confidence_line = (
            f"Cross-check: {method_label} confirmed {marked_hostname_domain}"
        )
        return hostname_domain, confidence_line

    detail_label = {
        "hosts": "Resolved host",
        "ldap": "LDAP fingerprint",
        "smb": "SMB fingerprint",
        "ptr": "PTR result",
    }.get(method, "IP inference")
    detail_value = (
        f"{marked_ip_domain} (host: {mark_sensitive(discovered_host, 'host')})"
        if discovered_host and method in {"ldap", "smb"}
        else marked_ip_domain
    )
    print_panel(
        "[bold yellow]⚠[/bold yellow]  [bold]Domain mismatch between hostname suffix and resolved IP.[/bold]\n\n"
        f"  Hostname               {marked_hostname}\n"
        f"  Resolved IP            {marked_ip}\n"
        f"  Hostname suffix domain {marked_hostname_domain}\n"
        f"  {detail_label:<22} {detail_value}\n\n"
        f"[bold]Recommended:[/bold] adopt [bold]{marked_ip_domain}[/bold] from the {detail_label.lower()}, "
        "then validate via DNS SRV.",
        title="[bold]» Hostname vs IP Cross-Check[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )
    print_info_debug(
        f"[domain_infer] Hostname-only cross-check mismatch: hostname_domain="
        f"{marked_hostname_domain} ip_domain={marked_ip_domain} method={method} "
        f"hostname={marked_hostname} ip={marked_ip}"
    )
    telemetry.capture(
        "hostname_domain_crosscheck",
        properties={
            "mode": mode_label,
            "result": "mismatch",
            "method": method,
        },
    )

    if not interactive_mode:
        print_warning(
            "Hostname-derived domain did not match the resolved IP fingerprint. "
            "Using the IP-derived domain for validation."
        )
        return ip_domain, None

    if _prompt_events.ask_as("start.reconcile_hostname_domain_with_ip_fingerprints.instead_recommended", Confirm.ask)(
        Text(
            f"Use {marked_ip_domain} instead of {marked_hostname_domain}? (recommended)",
            style="cyan",
        ),
        default=True,
    ):
        return ip_domain, None

    if _prompt_events.ask_as("start.reconcile_hostname_domain_with_ip_fingerprints.keep_hostname_suffix_continue", Confirm.ask)(
        Text(
            f"Keep {marked_hostname_domain} from the hostname suffix and continue?",
            style="cyan",
        ),
        default=False,
    ):
        return hostname_domain, None
    return None, None


def _current_lab_inference_confidence(shell: Any) -> float | None:
    """Return the current inference confidence, normalized to float."""
    raw_value = getattr(shell, "lab_inference_confidence", None)
    if raw_value is None:
        return None
    try:
        return float(raw_value)
    except (TypeError, ValueError):
        return None


def _should_replace_existing_inference(shell: Any, new_confidence: float) -> bool:
    """Return True when a new inference should replace the current one."""
    if _has_explicit_lab_context(shell):
        return False
    current_confidence = _current_lab_inference_confidence(shell)
    if current_confidence is None:
        return True
    return float(new_confidence) >= current_confidence


def _apply_lab_inference_result_to_shell(shell: Any, result: Any) -> bool:
    """Apply an inferred lab result to the shell when policy allows it.

    Stronger or first-time inference results may replace older inferred values.
    Explicit user-selected context is preserved.
    """
    if not _should_replace_existing_inference(shell, float(result.confidence)):
        return False

    explicit_provider = bool(
        getattr(shell, "lab_provider", None)
        and not getattr(shell, "lab_inference_source", None)
    )
    explicit_lab = bool(
        getattr(shell, "lab_name", None)
        and not getattr(shell, "lab_inference_source", None)
    )

    if result.lab_provider and not explicit_provider:
        shell.lab_provider = result.lab_provider

    if result.lab_name and not explicit_lab:
        existing_provider = getattr(shell, "lab_provider", None)
        if not existing_provider or existing_provider == result.lab_provider:
            shell.lab_name = result.lab_name
            shell.lab_name_whitelisted = result.lab_name_whitelisted

    shell.lab_inference_source = result.source.value
    shell.lab_inference_confidence = float(result.confidence)
    shell.lab_confirmation_state = None
    return True


def _clear_inferred_lab_context(shell: Any) -> None:
    """Clear inferred lab metadata and inferred lab values from the shell."""
    if getattr(shell, "lab_inference_source", None):
        shell.lab_provider = None
        shell.lab_name = None
        shell.lab_name_whitelisted = None
    shell.lab_inference_source = None
    shell.lab_inference_confidence = None
    if getattr(shell, "lab_confirmation_state", None) == "accepted_inference":
        shell.lab_confirmation_state = None


def _set_user_selected_lab_context(
    shell: Any,
    *,
    provider: str,
    lab_name: str,
    whitelisted: bool,
) -> None:
    """Persist a manual operator choice as explicit lab context."""
    shell.lab_provider = provider
    shell.lab_name = lab_name
    shell.lab_name_whitelisted = whitelisted
    shell.lab_inference_source = None
    shell.lab_inference_confidence = None
    shell.lab_confirmation_state = "manual"


def _accept_inferred_lab_context(shell: Any) -> None:
    """Mark the current inferred lab context as confirmed by the operator."""
    if getattr(shell, "lab_provider", None) or getattr(shell, "lab_name", None):
        shell.lab_confirmation_state = "accepted_inference"


def maybe_offer_post_scan_lab_confirmation(shell: Any) -> None:
    """Prompt once at scan end when lab context is weak or still unknown.

    Policy:
    - Strong inference (>= 0.90): accepted silently.
    - Weak inference (< 0.90): prompt once to accept or skip.
    - Unknown lab/provider: no free-text prompt; keep provider context and use
      `provider/unknown` downstream when applicable.
    """
    # Lab identification is genuinely environment.
    if not policy_settings.is_lab(shell):
        return
    if getattr(shell, "_lab_prompt_shown", False):
        return

    provider = getattr(shell, "lab_provider", None)
    lab_name = getattr(shell, "lab_name", None)
    inference_source = getattr(shell, "lab_inference_source", None)
    confidence = _current_lab_inference_confidence(shell)
    confirmation_state = getattr(shell, "lab_confirmation_state", None)

    if confirmation_state == "accepted_inference":
        return

    should_prompt = not provider or (
        inference_source
        and (confidence is None or confidence < _LAB_STRONG_INFERENCE_THRESHOLD)
    )
    if not should_prompt:
        return

    shell._lab_prompt_shown = True
    shell.console.print()

    if inference_source and provider and lab_name:
        marked_provider = mark_sensitive(provider, "provider")
        marked_lab = mark_sensitive(lab_name, "lab")
        percent = int(round((confidence or 0.0) * 100))
        print_panel(
            "[bold]Lab context inferred from scan and workspace signals.[/bold]\n\n"
            f"  Provider    {marked_provider}\n"
            f"  Lab         {marked_lab}\n"
            f"  Source      {inference_source}\n"
            f"  Confidence  [bold]{percent}%[/bold]\n\n"
            "[dim]Accept to lock this attribution, or reject to leave the lab as unknown.[/dim]",
            title="[bold]» Lab Attribution[/bold]",
            border_style="cyan",
            padding=(1, 2),
        )
        try:
            if _prompt_events.ask_as("start.maybe_offer_post_scan_lab_confirmation", Confirm.ask)("Use this inferred lab context?", default=True):
                _accept_inferred_lab_context(shell)
                if hasattr(shell, "save_workspace_data"):
                    try:
                        shell.save_workspace_data()
                    except Exception:  # noqa: BLE001
                        pass
                return
        except (EOFError, KeyboardInterrupt):
            return

        # Explicit rejection means we should not keep the weak inferred value.
        _clear_inferred_lab_context(shell)
        print_info_debug(
            "[domain_inference] post-scan confirmation: free-text lab entry disabled; "
            "falling back to provider/unknown when provider context exists"
        )
        if hasattr(shell, "save_workspace_data"):
            try:
                shell.save_workspace_data()
            except Exception:  # noqa: BLE001
                pass
    return


def _workspace_has_domain_data(shell: Any) -> bool:
    """Return True when the workspace has domain data worth cleaning.

    We only prompt the user to clean the workspace when there is existing domain
    state (e.g. previous scans) to avoid a noisy prompt on first run.
    """

    try:
        domains_data = getattr(shell, "domains_data", None)
    except Exception:
        return False
    return bool(domains_data)


def _get_workspace_cleanup_confirmation_name(shell: Any) -> str:
    """Return the workspace name required to confirm cleanup.

    Args:
        shell: ADscan shell carrying the active workspace context.
    """
    workspace_name = str(getattr(shell, "current_workspace", "") or "").strip()
    if workspace_name:
        return workspace_name

    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "").strip()
    if workspace_dir:
        return os.path.basename(workspace_dir.rstrip(os.sep))

    return ""


def _sweep_expired_downloaded_files(shell: Any) -> None:
    """Drop the downloaded file copies whose retention has run out, at scan start.

    One of the three cheap moments the sweep runs at (the others are opening a
    workspace and ``workspace purge-secrets``), so nothing needs a background
    timer. Best effort: a sweep never stops a scan from starting.
    """
    try:
        from adscan_internal.services.share_content_retention import (  # noqa: PLC0415
            sweep_workspace_downloads,
        )

        sweep_workspace_downloads(shell, trigger="scan_start")
    except Exception as exc:  # noqa: BLE001 - never block a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _prompt_workspace_cleanup(shell: Any) -> None:
    """Prompt to clean the workspace with a strong confirmation."""
    if not _workspace_has_domain_data(shell):
        return
    confirmation_name = _get_workspace_cleanup_confirmation_name(shell)
    if not confirmation_name:
        print_warning(
            "Workspace cleanup skipped because no active workspace name is available."
        )
        return

    print_panel(
        "[bold]This workspace already contains domain data from a previous run.[/bold]\n\n"
        "[bold yellow]⚠[/bold yellow]  [bold]Clean before scanning if:[/bold]\n"
        "    the previous scan errored or aborted\n"
        "    stale data is causing conflicts or stale findings\n"
        "    domain attribution looks corrupted or outdated\n"
        "    you want a clean baseline for this engagement\n\n"
        "[bold green]✓[/bold green]  [bold]Safe to skip if:[/bold]\n"
        "    the previous scan completed successfully\n"
        "    you intend to build on existing data\n"
        "    you are resuming or adding new domains\n\n"
        "[dim]Alternatives:[/dim]\n"
        "    [yellow]clear_all[/yellow]            clean manually later\n"
        "    [yellow]workspace create[/yellow]     start with a new workspace\n\n"
        "[dim]Cleanup removes this workspace's scan data. It keeps the session settings and the "
        "engagement history: earlier runs, delivered reports, the scope record, the record of "
        "removed secrets and the command history.[/dim]",
        title="[bold]» Workspace Preparation[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )

    prompt_text = Text(
        "Do you want to clean the workspace before starting the scan?", style="cyan"
    )
    if not _prompt_events.ask_as("start.prompt_workspace_cleanup.confirm_ask", Confirm.ask)(
        prompt_text,
        default=False,
    ):
        return

    print_panel(
        "[bold red]⚠[/bold red]  [bold]Destructive operation. Type the workspace name to confirm:[/bold]\n\n"
        f"   [bold yellow]{mark_sensitive(confirmation_name, 'workspace')}[/bold yellow]\n\n"
        "[dim]Case-sensitive. Type `exit` to cancel without changes.[/dim]",
        title="[bold]» Confirm Workspace Cleanup[/bold]",
        border_style="red",
        padding=(1, 2),
    )

    for _ in range(5):
        confirmation_prompt = Text("Type exactly: ", style="cyan")
        confirmation_prompt.append(confirmation_name, style="bold yellow")
        confirmation_prompt.append(" (or 'exit' to cancel)")
        confirmation = _prompt_events.ask_as("start.prompt_workspace_cleanup.prompt_ask", Prompt.ask)(
            confirmation_prompt,
            default="",
            show_default=False,
        )
        confirmation_clean = confirmation.strip()
        if confirmation_clean == "exit":
            print_warning("Workspace cleanup cancelled by operator.")
            return
        if confirmation_clean == confirmation_name:
            break
        print_warning("Workspace name did not match.")
    else:
        print_warning("Workspace cleanup cancelled; confirmation failed.")
        return

    print_info("[dim]Cleaning workspace...[/dim]")
    shell.do_clear_all("")
    print_success("[bold]✓[/bold] Workspace cleaned successfully!")
    time.sleep(0.5)  # Small delay for better UX


def _select_option_interactive(
    shell: Any,
    *,
    message: str,
    options: list[str],
    default_index: int = 0,
) -> int | None:
    """Select an option interactively with a best-effort UX.

    Prefers the shell's ``_questionary_select`` UI when available and falls back
    to the centralized ``questionary_select_index`` helper, which auto-resolves
    to ``default_index`` in unattended runs. The fallback must never be a raw
    ``Prompt.ask``: Docker allocates a TTY for ``adscan ci``, so a raw prompt
    looks answerable and simply blocks on stdin forever.

    Returns:
        The selected index, or ``None`` when the operator cancelled.
    """
    try:
        selector = getattr(shell, "_questionary_select", None)
        if callable(selector):
            try:
                idx = _prompt_events.ask_as("start.select_option_interactive.selector", selector)(message, options, default_index)
            except TypeError:
                idx = _prompt_events.ask_as("start.select_option_interactive.selector_2", selector)(message, options)
            if idx is None:
                return None
            if isinstance(idx, int) and 0 <= idx < len(options):
                return idx
    except Exception:
        pass

    return _prompt_events.ask_as("start.select_option_interactive.questionary_select_index", questionary_select_index)(
        title=message,
        options=options,
        default_idx=default_index,
        shell=shell,
    )


def _reset_scan_launch_marker(shell: Any) -> None:
    """Clear the scan-launched marker before a start attempt."""
    try:
        setattr(shell, _SCAN_LAUNCHED_ATTR, False)
    except Exception:  # noqa: BLE001 - advisory marker, never blocks a scan
        pass


def mark_scan_launched(shell: Any) -> None:
    """Record that setup is over and the scan itself is running.

    Read by :func:`_handle_start_wizard_interrupt`. An interrupt after this
    point must never be reported as "nothing was executed": by then the run may
    already hold verified credentials and workspace artifacts, and telling the
    operator otherwise has cost a captured domain credential — they believed
    the panel, chose to retry, and confirmed the workspace cleanup it offers.
    """
    try:
        setattr(shell, _SCAN_LAUNCHED_ATTR, True)
    except Exception:  # noqa: BLE001 - advisory marker, never blocks a scan
        pass
    # First safe point after setup: a "stop the scan" chosen during setup is
    # honoured here, before any scan work starts.
    scan_control().checkpoint()


def _scan_has_launched(shell: Any) -> bool:
    """Return whether the current start attempt got past setup into the scan."""
    return bool(getattr(shell, _SCAN_LAUNCHED_ATTR, False))


def _summarize_preserved_scan_state(shell: Any) -> list[str]:
    """Describe what an interrupted scan already stored, in operator terms."""
    lines: list[str] = []

    workspace = str(getattr(shell, "current_workspace", "") or "").strip()
    if workspace:
        lines.append(
            f"workspace [bold]{workspace}[/bold] holds everything collected so far"
        )

    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return lines

    domains: list[str] = []
    domain_credentials = 0
    local_credentials = 0
    kerberos_tickets = 0
    for domain, state in domains_data.items():
        if not isinstance(state, dict):
            continue
        domains.append(str(domain))
        stored = state.get("credentials")
        if isinstance(stored, dict):
            domain_credentials += len(stored)
        tickets = state.get("kerberos_tickets")
        if isinstance(tickets, dict):
            kerberos_tickets += len(tickets)
        per_host = state.get("local_credentials")
        if isinstance(per_host, dict):
            for services in per_host.values():
                if not isinstance(services, dict):
                    continue
                for users in services.values():
                    local_credentials += len(users) if isinstance(users, dict) else 1

    if domains:
        marked = ", ".join(mark_sensitive(name, "domain") for name in domains[:3])
        suffix = f" (+{len(domains) - 3} more)" if len(domains) > 3 else ""
        lines.append(f"domain context initialized for {marked}{suffix}")
    if domain_credentials:
        lines.append(
            f"{domain_credentials} domain credential(s) captured and stored"
        )
    if local_credentials:
        lines.append(f"{local_credentials} local (host) credential(s) stored")
    if kerberos_tickets:
        lines.append(f"{kerberos_tickets} Kerberos ticket(s) minted")

    return lines


def _print_interrupted_scan_panel(shell: Any, *, command_name: str) -> None:
    """Report an interrupt that landed after the scan had already started."""
    body_lines = [
        f"[bold yellow]✕[/bold yellow]  [bold]{command_name} interrupted while the scan was running.[/bold]",
        "",
        "This is a partial scan, not a cancelled setup. Results collected before",
        "the interrupt are already written to the workspace.",
    ]
    preserved = _summarize_preserved_scan_state(shell)
    if preserved:
        body_lines.append("")
        body_lines.append("[bold]Kept:[/bold]")
        body_lines.extend(f"    [cyan]›[/cyan]  {line}" for line in preserved)
    body_lines.extend(
        [
            "",
            "[bold]What to do next:[/bold]",
            "    [cyan]›[/cyan]  run [bold]info[/bold] to review what was captured",
            f"    [cyan]›[/cyan]  re-run [bold]{command_name}[/bold] to continue on this workspace",
            "    [cyan]›[/cyan]  only clean the workspace if you mean to discard these results",
        ]
    )
    print_panel(
        "\n".join(body_lines),
        title="[bold]» Scan Interrupted[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )


def _handle_start_wizard_interrupt(
    shell: Any,
    *,
    command_name: str,
    switch_command: str | None = None,
) -> str:
    """Guide recovery when a start flow is interrupted.

    Two very different situations reach this seam and conflating them is
    destructive: an interrupt DURING setup (nothing ran, retrying is free) and
    an interrupt AFTER the scan launched (results already exist). Only the
    first gets the recovery menu, whose "retry" path re-enters the
    workspace-cleanup prompt.

    Returns one of ``retry``, ``switch``, or ``return``. Unattended sessions and
    interrupted scans always return ``return`` because there is no safe
    automatic recovery.
    """
    from adscan_internal.interaction import is_non_interactive

    scan_launched = _scan_has_launched(shell)
    interactive = not is_non_interactive(shell)
    telemetry.capture(
        "start_wizard_interrupted",
        properties={
            "command": command_name,
            "interactive": interactive,
            "switch_command": switch_command,
            "scan_launched": scan_launched,
        },
    )
    print_info_debug(
        f"[start] flow interrupted for {command_name}; "
        f"scan_launched={scan_launched} switch_target={switch_command or 'none'}"
    )

    if scan_launched:
        _print_interrupted_scan_panel(shell, command_name=command_name)
        return "return"

    if not interactive:
        print_warning(
            f"{command_name} setup was cancelled. Returning without starting the scan."
        )
        return "return"

    bullet_lines = [
        "• no scan has started yet",
        "• your current workspace remains unchanged",
        "• you can retry the wizard or return to the CLI safely",
    ]
    if switch_command:
        bullet_lines.append(
            f"• if you opened the wrong wizard, switch to [bold]{switch_command}[/bold]"
        )

    print_panel(
        f"[bold yellow]✕[/bold yellow]  [bold]{command_name} wizard cancelled before scan launch.[/bold]\n\n"
        "Nothing was executed, your workspace is unchanged.\n\n"
        + "\n".join(bullet_lines),
        title="[bold]» Setup Cancelled[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )

    options = ["Retry this setup"]
    if switch_command:
        options.append(f"Switch to {switch_command}")
    options.append("Return to the CLI")
    action_idx = _select_option_interactive(
        shell,
        message="How do you want to continue?",
        options=options,
        default_index=0,
    )
    if action_idx == 0:
        return "retry"
    if switch_command and action_idx == 1:
        return "switch"
    return "return"


def _show_host_range_discovery_intro() -> None:
    """Render the discovery-mode guidance before asking for a target range."""
    print_info(
        "Host-range discovery mode enabled\n"
        "[dim]We'll scan the specified host range to discover domains first[/dim]"
    )
    print_warning(
        "[bold]Important:[/bold] Provide a range that actually contains DCs",
        panel=True,
        items=[
            "Include AD members (workstations/servers)",
            "LDAP (389) is preferred; SMB (445) is only a fallback",
            "Single IP or CIDR (e.g., 10.10.10.100 or 10.10.10.0/24)",
        ],
    )


def _containing_slash24(ip: str | None) -> str | None:
    """Return the /24 that contains ``ip``, or ``None`` when it is not an IPv4."""
    candidate = str(ip or "").strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_network(f"{candidate}/24", strict=False))
    except ValueError:
        return None


def _suggest_discovery_scope(shell: Any) -> tuple[str, str] | None:
    """Derive a plausible discovery scope from what the session already knows.

    ADscan holds two signals by the time it asks for a range: a DC/PDC IP the
    operator supplied or that discovery confirmed, and the IPv4 of the
    configured interface. Either beats the hardcoded lab range that used to be
    offered here — an operator who accepted it scanned 256 unrelated hosts.

    Returns:
        ``(cidr, source_label)`` for the best suggestion, or ``None`` when the
        session knows nothing to base one on (in which case the operator is
        asked for a range with no default rather than a misleading one).
    """
    dc_ip = str(getattr(shell, "pdc", "") or "").strip()
    if not dc_ip:
        domains_data = getattr(shell, "domains_data", None)
        if isinstance(domains_data, dict):
            for state in domains_data.values():
                if isinstance(state, dict) and state.get("pdc"):
                    dc_ip = str(state["pdc"]).strip()
                    break
    scope = _containing_slash24(dc_ip)
    if scope:
        return scope, "the DC you provided"

    interface = str(getattr(shell, "interface", "") or "").strip()
    local_ip = str(getattr(shell, "myip", "") or "").strip()
    if not local_ip and interface:
        addresses = get_interface_ipv4_addresses(interface)
        local_ip = addresses[0] if addresses else ""
    scope = _containing_slash24(local_ip)
    if scope:
        return scope, f"interface {interface}" if interface else "your local address"

    return None


# One octet of an Nmap target expression: a number, an ``a-b`` range, or a
# comma-separated list of either (``10.10.10.1-50``, ``10.10.10.1,5,20-30``).
_NMAP_OCTET_RE = re.compile(r"^\d{1,3}(?:-\d{1,3})?(?:,\d{1,3}(?:-\d{1,3})?)*$")
# RFC 1123 hostname: labels of letters/digits/hyphens, not starting or ending
# with a hyphen, optionally fully qualified.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)


def _octets_are_valid_nmap_ranges(host_part: str) -> bool:
    """Return whether ``host_part`` is a dotted expression of valid octet terms."""
    octets = host_part.split(".")
    if len(octets) != 4:
        return False
    for octet in octets:
        if not _NMAP_OCTET_RE.match(octet):
            return False
        if any(int(bound) > 255 for bound in re.findall(r"\d{1,3}", octet)):
            return False
    return True


def validate_discovery_scope(value: str) -> tuple[bool, str | None]:
    """Validate a discovery target expression before it reaches the scanner.

    The scanner rejects a malformed expression with "Unable to split netmask"
    and scans nothing, which downstream is indistinguishable from a range that
    genuinely holds no domain controllers — so the operator is told to widen a
    range that was never scanned, and a typo costs an entire recovery cycle.
    Catching it here keeps the diagnosis where the operator can act on it.

    Accepts anything the scanner accepts as ONE target: an IP or CIDR, an
    octet-range expression (``10.10.10.1-50``), or a hostname.

    Args:
        value: Raw operator input.

    Returns:
        ``(True, None)`` when usable, otherwise ``(False, reason)`` where the
        reason is a short operator-facing explanation.
    """
    candidate = str(value or "").strip()
    if not candidate:
        return False, "no target was entered"
    if any(char.isspace() for char in candidate):
        # The expression is passed to the scanner as a single argument, so a
        # space-separated list never reaches it as several targets.
        return False, "enter one target expression, not a space-separated list"

    try:
        ipaddress.ip_network(candidate, strict=False)
        return True, None
    except ValueError:
        pass

    host_part, separator, prefix = candidate.partition("/")
    if separator:
        if not prefix.isdigit() or not 0 <= int(prefix) <= 32:
            return False, "the netmask after '/' must be a number from 0 to 32"
    if _octets_are_valid_nmap_ranges(host_part):
        return True, None

    if host_part == candidate and _HOSTNAME_RE.match(candidate) and any(
        char.isalpha() for char in candidate
    ):
        return True, None

    return False, "not a valid IP, CIDR range, host range, or hostname"


def _prompt_domain_discovery_hosts(
    shell: Any,
    *,
    default_hosts: str | None = None,
) -> str | None:
    """Prompt for discovery scope with UX tailored to domain discovery."""
    default_value = str(default_hosts or getattr(shell, "hosts", "") or "").strip()
    if not default_value:
        suggestion = _suggest_discovery_scope(shell)
        if suggestion:
            default_value, source = suggestion
            print_info(
                f"Suggested scope [bold]{mark_sensitive(default_value, 'host')}[/bold], "
                f"derived from {source}. [dim]Replace it if the DCs live elsewhere.[/dim]"
            )
    # No default at all when nothing could be derived: a wrong default costs the
    # operator a full scan of an unrelated range, an empty one costs a keystroke.
    prompt_kwargs = {"default": default_value} if default_value else {}
    while True:
        hosts_input = _prompt_events.ask_as("start.prompt_domain_discovery_hosts", Prompt.ask)(
            Text(
                "Enter a host range/IP for domain discovery "
                "(single IP or CIDR, e.g., 10.10.10.100 or 10.10.10.0/24)",
                style="cyan",
            ),
            **prompt_kwargs,
        ).strip()
        if not hosts_input:
            print_warning("Domain discovery cancelled before any targets were scanned.")
            return None
        is_valid, reason = validate_discovery_scope(hosts_input)
        if not is_valid:
            print_warning(
                f"[bold]That target expression can't be scanned:[/bold] {reason}.",
                panel=True,
                items=[
                    f"Entered: {mark_sensitive(hosts_input, 'host')}",
                    "Single IP        10.10.10.100",
                    "CIDR range       10.10.10.0/24",
                    "Host range       10.10.10.1-50",
                    "Hostname         dc01.contoso.local",
                ],
            )
            from adscan_internal.interaction import is_non_interactive

            if is_non_interactive(shell):
                # Nothing will type a different value; re-prompting would spin.
                return None
            continue
        shell.hosts = hosts_input
        _warn_if_single_discovery_target(hosts_input)
        return hosts_input


def _prompt_dc_discovery_recovery(
    shell: Any,
    *,
    current_target: str,
    reason: Literal["scope_rejected", "invalid_scope", "no_candidates"],
) -> _DcDiscoveryRecoveryDecision:
    """Guide the operator to the best next step after discovery cannot continue.

    Unattended runs get no menu. Every option here needs a human to supply a
    DIFFERENT scope, and in a non-interactive run both prompts auto-resolve to
    their defaults — "try a different host range" followed by the same host
    range, forever. That is not a hypothetical: session
    9a75ef12-962f-4954-aa66-0b80923c0f9f burned 188 identical scans of one IP
    over ten minutes until the operator hit Ctrl+C. So `adscan ci` is told what
    to change and stops.
    """
    from adscan_core.engagement_scope_cli import (  # noqa: PLC0415
        SCOPE_EMPTIED_DISCOVERY_HEADLINE,
        scope_emptied_discovery_guidance,
    )
    from adscan_internal.interaction import is_non_interactive

    # The engagement scope left the discovery nothing to contact: no host was
    # asked, so "no controller found, widen the range" would be false twice.
    emptied_by_scope = reason == "no_candidates" and bool(
        getattr(shell, "_last_dc_discovery_excluded_by_scope", False)
    )

    if is_non_interactive(shell):
        if emptied_by_scope:
            print_warning(
                SCOPE_EMPTIED_DISCOVERY_HEADLINE,
                panel=True,
                items=[
                    f"Range given: {mark_sensitive(current_target, 'host')}",
                    *scope_emptied_discovery_guidance(unattended=True),
                ],
            )
        elif reason == "invalid_scope":
            print_warning(
                "The target expression could not be parsed, so nothing was scanned.",
                panel=True,
                items=[
                    f"Expression given: {mark_sensitive(current_target, 'host')}",
                    "Re-run with a valid target, e.g. --hosts 10.10.10.0/24",
                    "Or skip discovery entirely by passing the domain and DC IP",
                ],
            )
        else:
            print_warning(
                "No domain controllers were found in this scope, and an unattended "
                "run cannot pick a new one.",
                panel=True,
                items=[
                    f"Scope scanned: {mark_sensitive(current_target, 'host')}",
                    "Re-run with a wider range, e.g. --hosts 10.10.10.0/24",
                    "Or skip discovery entirely by passing the domain and DC IP",
                ],
            )
        return _DcDiscoveryRecoveryDecision(action="cancel")

    if reason == "invalid_scope":
        # Never advise widening a range that was never scanned — the expression
        # itself was rejected, so the only useful next step is a correct one.
        body = (
            "[bold]No scan was run: the target expression could not be parsed.[/bold]\n\n"
            "This is a syntax problem, not a coverage problem — widening the range\n"
            "would not help. Enter a valid IP, CIDR, host range, or hostname."
        )
        title = "[bold]» Fix the Target Expression[/bold]"
        options = [
            "Enter a valid host range/IP (recommended)",
            "Switch to known domain/DC input instead",
            "Cancel start_unauth for now",
        ]
    elif reason == "scope_rejected":
        body = (
            "[bold]No scan was run.[/bold]\n\n"
            "You stopped the discovery pass before scanning the large range.\n"
            "Let's tighten the scope and keep momentum."
        )
        title = "[bold]» Refine Discovery Scope[/bold]"
        options = [
            "Refine the host range/CIDR and try again (recommended)",
            "Switch to known domain/DC input instead",
            "Cancel start_unauth for now",
        ]
    elif emptied_by_scope:
        body = (
            f"[bold]{SCOPE_EMPTIED_DISCOVERY_HEADLINE}[/bold]\n\n"
            + "\n".join(scope_emptied_discovery_guidance(unattended=False))
        )
        title = "[bold]» Discovery Held Back by the Engagement Scope[/bold]"
        options = [
            "Enter a host range/IP that is inside the scope (recommended)",
            "Switch to known domain/DC input instead",
            "Cancel start_unauth for now",
        ]
    else:
        body = (
            "[bold]Discovery completed, but no likely DCs were found.[/bold]\n\n"
            "This usually means the range missed AD-connected hosts or the DC subnet.\n"
            "You can refine the target or switch to direct domain context."
        )
        title = "[bold]» Next Discovery Step[/bold]"
        options = [
            "Try a different host range/CIDR (recommended)",
            "Switch to known domain/DC input instead",
            "Cancel start_unauth for now",
        ]

    range_label = "Range given" if emptied_by_scope else "Current scope"
    print_panel(
        f"{body}\n\n{range_label}: {mark_sensitive(current_target, 'host')}",
        title=title,
        border_style="cyan",
        padding=(1, 2),
    )
    selection = _select_option_interactive(
        shell,
        message="Choose how you want to proceed:",
        options=options,
        default_index=0,
    )
    if selection in {None, 2}:
        return _DcDiscoveryRecoveryDecision(action="cancel")
    if selection == 1:
        return _DcDiscoveryRecoveryDecision(action="switch_context")

    new_hosts = _prompt_domain_discovery_hosts(shell, default_hosts=current_target)
    if not new_hosts:
        return _DcDiscoveryRecoveryDecision(action="cancel")
    return _DcDiscoveryRecoveryDecision(action="retry_scope", hosts=new_hosts)


def _offer_cleanup_account(shell: Any, domain: str) -> None:
    """The client's cleanup-only account, before any step can change the directory.

    Asked once per workspace (default No, remembered either way; skipped when
    unattended or when automatic reversion is off). A saved account is announced
    in one line instead. Used solely to undo ADscan's changes, never for the
    assessment. Shared by ``start unauth`` and ``start auth``.
    """
    from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
        offer_cleanup_credential_prompt,
    )

    offer_cleanup_credential_prompt(shell, domain=domain)
    # With an account set, state what it can undo here, now (printed, never
    # asked). A fresh workspace knows no domain yet; the checklist is then
    # printed again before the first attack step, once the directory is read.
    from adscan_internal.services.cleanup_capability import print_once  # noqa: PLC0415

    print_once(shell, force=True)


def _maybe_ask_operator_role_at_startup(shell) -> None:
    """Ask the once-ever operator-role question at the first interactive scan.

    Runs at the start of ``start_auth`` / ``start_unauth`` (both converge here
    after the type/interface prompts). It is once-ever, tied to the didactic mode
    (the answer is persisted and steers what the didactic card emphasises and
    which commercial CTA the operator sees). In non-interactive / CI / offline /
    telemetry-off runs it renders nothing and never blocks — the survey's own
    ``survey_suppressed`` gate plus the centralized prompt helper handle that.
    Best-effort: a failure here never aborts the scan.
    """
    try:
        from adscan_internal.services.operator_survey import (  # noqa: PLC0415
            ask_operator_role_at_startup,
        )

        ask_operator_role_at_startup(shell)
    except Exception as exc:  # noqa: BLE001
        from adscan_core import telemetry  # noqa: PLC0415
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _run_start_unauth_impl(shell, args: str | None) -> bool:
    """Start unauthenticated scan using the legacy PentestShell implementation.

    This helper mirrors :meth:`PentestShell.do_start_unauth` while keeping the
    orchestration logic in this module so that `adscan.py` can be slimmer.

    Returns:
        ``True`` only when an unauthenticated scan actually started in this call
        (enumeration / service discovery ran). ``False`` on every early bail
        before a scan runs (missing type, invalid/missing target,
        cancelled discovery, preflight abort) and when the flow delegates to
        :func:`run_start_auth` (which emits its own post-scan panel). The caller
        uses this to gate the post-scan "Scan complete" panel.
    """
    # Interactive configuration prompts
    if not shell._prompt_type_if_missing():
        return False

    # No interface prompt here: only broadcast poisoning needs a named NIC, so the
    # question is asked where poisoning is decided (maybe_launch_poisoning_job).

    if not shell._prompt_auto_if_missing():
        return False

    # Once-ever operator-role question, at the first interactive scan (before the
    # heavy work). Feeds the didactic emphasis + the commercial CTA lane; silent
    # and non-blocking in CI / offline / telemetry-off.
    _maybe_ask_operator_role_at_startup(shell)

    # Ask if user wants to clean workspace before starting scan (only if needed)
    _prompt_workspace_cleanup(shell)
    _sweep_expired_downloaded_files(shell)

    # Warm the cracking hardware benchmark early + non-blocking (daemon thread,
    # idempotent) so the effort selector / auto-crack has real time estimates by
    # the time the scan reaches the crack step. No-op when already cached-fresh.
    warm_benchmark_async(shell)

    # Scan-type guidance steers credentialed users towards start_auth. The long
    # explainer PANEL is show-once onboarding (key `scan_type_explainer`): once an
    # operator has read it, we don't repeat the wall of text on every later scan —
    # the cheap yes/no prompt below stays every time. In non-interactive/CI mode
    # the panel is skipped as noise and the flag is NOT consumed, so the first real
    # interactive user still sees it. (See adscan_core.first_run_notices.)
    from adscan_internal.interaction import is_non_interactive  # noqa: PLC0415
    from adscan_core.first_run_notices import (  # noqa: PLC0415
        NOTICE_SCAN_TYPE_EXPLAINER,
        mark_shown,
        should_show_once,
    )

    if not is_non_interactive(shell) and should_show_once(NOTICE_SCAN_TYPE_EXPLAINER):
        print_panel(
            "[bold]Pick the scan mode that matches what you already hold.[/bold]\n\n"
            "[bold cyan]›[/bold cyan]  [bold cyan]Authenticated[/bold cyan]   "
            "[dim](recommended if you have valid domain credentials)[/dim]\n"
            "    covers every unauthenticated check, plus full authenticated enumeration\n"
            "    deeper attack-path graph, ACL analysis, ADCS, kerberoasting, lateral moves\n"
            "    [dim]requires:[/dim] domain, DC/PDC IP, username, and password or NTLM hash\n\n"
            "[bold yellow]›[/bold yellow]  [bold yellow]Unauthenticated[/bold yellow]  "
            "[dim](black-box, no credentials yet)[/dim]\n"
            "    domain discovery, anonymous and guest enumeration, AS-REP roasting\n"
            "    initial-access primitives and credential-recovery vectors\n"
            "    [dim]requires:[/dim] a target IP range or a known DC IP",
            title="[bold]» Choose Scan Type[/bold]",
            border_style="cyan",
            padding=(1, 2),
        )
        mark_shown(NOTICE_SCAN_TYPE_EXPLAINER)

    # The credentials yes/no is a per-scan decision (one Enter skips it) and is a
    # SAFEGUARD-class question about THIS scan, so it always renders — never
    # show-once. It gates on TTY, not on is_non_interactive, to keep existing CI
    # behaviour identical.
    if sys.stdin.isatty():
        cred_prompt = Text.assemble(
            ("Do you have domain credentials? ", "cyan"),
            ("(If yes, we recommend using ", ""),
            ("start_auth", "bold"),
            (" instead)", ""),
        )
        if _prompt_events.ask_as("start.run_start_unauth_impl.confirm_ask", Confirm.ask)(cred_prompt, default=False):
            print_panel(
                "[bold green]✓[/bold green]  [bold]Switching to authenticated scan.[/bold]\n\n"
                "We will guide you through:\n"
                "    [bold]1.[/bold] credentials (username + password or NTLM hash)\n"
                "    [bold]2.[/bold] target context (domain and DC) with live validation\n\n"
                "[dim]No credentials after all? Return any time with [yellow]start_unauth[/yellow].[/dim]",
                title="[bold]» Authenticated Scan[/bold]",
                border_style="green",
                padding=(1, 2),
            )
            # Delegated: run_start_auth emits its own post-scan panel, so this
            # call must not also emit one.
            run_start_auth(shell, None)
            return False

        print_info("Continuing with unauthenticated scan")

        # SHOW-ONCE onboarding: the signed unauth playbook / note goes here (the
        # operator has just committed to the unauthenticated path). It is show-once
        # (key `unauth_playbook`) AND additionally gated so it is skipped when the
        # didactic level is OFF (a senior operator asked for no teaching). Same
        # store as the panel above (mounted state dir), so a host launcher and the
        # container agree on whether it has been seen.
        #
        # TODO(onboarding-note): another agent is authoring the actual unauth
        # playbook note signed by Yeray. When it lands, wrap its render exactly
        # like this and drop this scaffold:
        #
        #     from adscan_internal.services.didactic_service import (
        #         ExplainLevel, resolve_explain_level,
        #     )
        #     from adscan_core.first_run_notices import (
        #         NOTICE_UNAUTH_PLAYBOOK, mark_shown, should_show_once,
        #     )
        #     if (
        #         resolve_explain_level(shell) is not ExplainLevel.OFF
        #         and should_show_once(NOTICE_UNAUTH_PLAYBOOK)
        #     ):
        #         render_unauth_playbook_note()   # <- the not-yet-written note
        #         mark_shown(NOTICE_UNAUTH_PLAYBOOK)
    else:
        print_info(
            "[dim]Tip: If you have credentials, use `start_auth` for full coverage.[/dim]"
        )

    # Collect domain context: allow partial inputs (domain only, IP only, hostname only).
    known_domain: str | None = None
    known_pdc_ip: str | None = None
    skip_domain_discovery = False

    if not args:  # Only ask if domain not provided as argument
        print_panel(
            "[bold]Tell ADscan what you already know.[/bold] Any of these skips discovery:\n\n"
            "    [cyan]›[/cyan]  domain FQDN          [dim]e.g. contoso.local[/dim]\n"
            "    [cyan]›[/cyan]  DC or DNS IP         [dim]e.g. 10.10.10.100[/dim]\n"
            "    [cyan]›[/cyan]  DC hostname (FQDN)   [dim]e.g. dc01.contoso.local[/dim]\n\n"
            "[dim]Nothing on hand? Decline below and ADscan will run host-range discovery.[/dim]",
            title="[bold]» Target Context[/bold]",
            border_style="blue",
            padding=(1, 2),
        )

        if _prompt_events.ask_as("start.run_start_unauth_impl.know_domain_information_domain", Confirm.ask)(
            Text(
                "Do you know any domain information (domain/IP/hostname)?", style="cyan"
            ),
            default=True,
        ):
            result = _domain_context_wizard_for_unauth(shell)
            if result.cancelled:
                # Backing out of the follow-up select is NOT "I know nothing":
                # the operator just told us they DO know the target. Offer the
                # wizard once more instead of silently starting the host-range
                # discovery they declined a moment ago.
                print_info(
                    "No target context captured yet. Let's try that once more —\n"
                    "[dim]pick 'I know nothing' if you'd rather run host-range discovery.[/dim]"
                )
                result = _domain_context_wizard_for_unauth(shell)

            context = result.context
            if context is not None:
                known_domain, known_pdc_ip = context
                skip_domain_discovery = True
                shell.hosts = known_pdc_ip
                shell.domains_data.setdefault(known_domain, {})["pdc"] = known_pdc_ip
                finalize_domain_context(
                    shell,
                    domain=known_domain,
                    pdc_ip=known_pdc_ip,
                    interactive=bool(sys.stdin.isatty()),
                    make_active=True,
                )
                print_info(
                    f"Domain set to: {mark_sensitive(known_domain, 'domain')}\n"
                    f"DC/PDC set to: {mark_sensitive(known_pdc_ip, 'ip')}\n"
                    "[dim]Skipping host-range discovery, proceeding with direct enumeration...[/dim]"
                )
            elif result.cancelled and not _prompt_events.ask_as("start.run_start_unauth_impl.still_no_target_context", confirm_ask)(
                "Still no target context. Scan a host range to discover the domain instead?",
                default=False,
            ):
                print_warning(
                    "start_unauth cancelled: no target context and no host range to scan."
                )
                return False

        if not skip_domain_discovery:
            _show_host_range_discovery_intro()

    # Args mode supports a few "shortcuts" for power users:
    # - `start_unauth <domain>` (attempt DNS-based PDC discovery)
    # - `start_unauth <domain> <dc_ip>` (validate and optionally correct to PDC)
    # - `start_unauth <dc_ip>` (attempt PTR-based domain inference, then validate)
    if args:
        import ipaddress

        parts = args.strip().split()
        if len(parts) not in {1, 2}:
            print_error("Usage: start_unauth <domain|dc_ip> [dc_ip]")
            return False

        service = shell._get_dns_discovery_service()

        first = parts[0].strip()
        domain: str | None = None
        candidate_ip: str | None = None

        # Case: `start_unauth <dc_ip>`
        is_first_ip = False
        try:
            ipaddress.ip_address(first)
            is_first_ip = True
        except ValueError:
            is_first_ip = False

        if is_first_ip and len(parts) == 1:
            candidate_ip = first
            domain = _infer_domain_from_candidate_ip_with_ux(
                shell,
                candidate_ip=candidate_ip,
                mode_label="unauth",
                timeout_seconds=60,
                interactive=bool(sys.stdin.isatty()),
            )

            if not domain:
                if not sys.stdin.isatty():
                    print_error(
                        "Domain inference failed and interactive input is not available. "
                        "Provide the domain explicitly: `start_unauth <domain> <dc_ip>`."
                    )
                    return False
                print_info(
                    "Could not infer the domain automatically; requesting input."
                )
                domain = (
                    _prompt_events.ask_as("start.run_start_unauth_impl.enter_domain_name_e", Prompt.ask)(
                        Text(
                            "Enter the domain name (e.g., contoso.local)", style="cyan"
                        )
                    )
                    .strip()
                    .lower()
                )
            if not domain or is_ip_address(domain):
                print_error(
                    "That looks like an IP address, not a domain (FQDN). Provide the "
                    "domain as a DNS name (e.g., contoso.local): `start_unauth <domain> <dc_ip>`."
                )
                return False
            if "." not in domain:
                print_error(
                    "Domain must be a FQDN (e.g., contoso.local), not a NetBIOS name."
                )
                return False

        # Case: `start_unauth <domain> [dc_ip]`
        if not is_first_ip:
            domain = first.strip().lower()
            if is_ip_address(domain):
                print_error(
                    "That looks like an IP address, not a domain (FQDN). Provide the "
                    "domain as a DNS name (e.g., contoso.local): `start_unauth <domain> <dc_ip>`."
                )
                return False
            if "." not in domain:
                print_error(
                    "Domain must be a FQDN (e.g., contoso.local), not a NetBIOS name."
                )
                return False

            candidate_ip = parts[1].strip() if len(parts) == 2 else None
            if candidate_ip:
                try:
                    ipaddress.ip_address(candidate_ip)
                except ValueError:
                    print_error(
                        f"Invalid DC/PDC IP address: {mark_sensitive(candidate_ip, 'ip')}"
                    )
                    return False
            else:
                # Domain-only args: attempt to discover PDC via system DNS first.
                pdc_ip, pdc_hostname = service.discover_pdc(domain=domain)
                if pdc_ip:
                    marked_pdc = mark_sensitive(pdc_ip, "ip")
                    marked_domain = mark_sensitive(domain, "domain")
                    marked_hostname = (
                        mark_sensitive(pdc_hostname, "hostname")
                        if pdc_hostname
                        else None
                    )
                    discovered_line = (
                        f"{marked_pdc} ({marked_hostname})"
                        if marked_hostname
                        else marked_pdc
                    )
                    print_panel(
                        "[bold green]✓[/bold green]  [bold]PDC located via DNS SRV.[/bold]\n\n"
                        f"  Domain  {marked_domain}\n"
                        f"  PDC     {discovered_line}\n",
                        title="[bold]» PDC Discovery[/bold]",
                        border_style="green",
                        padding=(1, 2),
                    )
                    if sys.stdin.isatty():
                        if _prompt_events.ask_as("start.run_start_unauth_impl.validate_scan", Confirm.ask)(
                            Text(
                                f"Validate and use {marked_pdc} for this scan?",
                                style="cyan",
                            ),
                            default=True,
                        ):
                            candidate_ip = pdc_ip
                    else:
                        candidate_ip = pdc_ip
                if not candidate_ip:
                    fallback_ip = offer_a_record_fallback(
                        shell=shell,
                        service=service,
                        domain=domain,
                        fallback_hint="use host-range discovery",
                        confirm=False,
                    )
                    if fallback_ip:
                        candidate_ip = fallback_ip

            if not candidate_ip:
                if not sys.stdin.isatty():
                    print_error(
                        "No DC/DNS IP provided and PDC discovery failed. Provide a DC IP: "
                        "`start_unauth <domain> <dc_ip>`."
                    )
                    return False
                print_info("PDC discovery failed; please provide a DC/DNS IP.")
                candidate_ip = _prompt_events.ask_as("start.run_start_unauth_impl.enter_dc_dns_ip", Prompt.ask)(
                    Text(
                        "Enter a DC/DNS IP address for this domain (e.g., 10.10.10.100)",
                        style="cyan",
                    )
                ).strip()
                try:
                    ipaddress.ip_address(candidate_ip)
                except ValueError:
                    print_error(
                        f"Invalid DC/DNS IP address: {mark_sensitive(candidate_ip, 'ip')}"
                    )
                    return False

        decision = preflight_domain_pdc(
            shell,
            domain=domain,
            candidate_ip=candidate_ip,
            interactive=bool(sys.stdin.isatty()),
            mode_label="unauth",
        )
        if decision.action == "reenter":
            validated = prompt_known_domain_and_pdc_interactive(
                shell, mode_label="unauth"
            )
            if validated is None:
                # Fall back to discovery flow.
                args = None
                known_domain = None
                known_pdc_ip = None
                skip_domain_discovery = False
            else:
                known_domain, known_pdc_ip = validated
                skip_domain_discovery = True
                shell.hosts = known_pdc_ip
                shell.domains_data.setdefault(known_domain, {})["pdc"] = known_pdc_ip
                if known_domain and known_pdc_ip:
                    finalize_domain_context(
                        shell,
                        domain=known_domain,
                        pdc_ip=known_pdc_ip,
                        interactive=bool(sys.stdin.isatty()),
                        make_active=True,
                    )
        elif decision.action == "fallback":
            args = None
            known_domain = None
            known_pdc_ip = None
            skip_domain_discovery = False
        else:
            known_domain, known_pdc_ip = decision.domain, decision.pdc_ip
            skip_domain_discovery = True
            if known_pdc_ip:
                persist_pdc_preflight_result(shell, decision)
                shell.hosts = known_pdc_ip
                shell.domains_data.setdefault(known_domain, {})["pdc"] = known_pdc_ip
                finalize_domain_context(
                    shell,
                    domain=known_domain,
                    pdc_ip=known_pdc_ip,
                    interactive=bool(sys.stdin.isatty()),
                    make_active=True,
                )

        if not skip_domain_discovery:
            # User opted to fall back to discovery mode, ignore the domain arg.
            _show_host_range_discovery_intro()
            target_input = _prompt_domain_discovery_hosts(shell)
            if not target_input:
                return False
            target = target_input
            domain = None
            known_domain = None
            known_pdc_ip = None
        else:
            computers_file = os.path.join(
                "domains",
                known_domain or domain,
                "enabled_computers_ips.txt",
            )
            if os.path.exists(computers_file) and os.path.getsize(computers_file) > 0:
                target = computers_file
            elif known_pdc_ip:
                target = known_pdc_ip
            else:
                print_error(
                    "Domain provided but no DC target is available. Provide a DC IP: "
                    "`start_unauth <domain> <pdc_ip>` or use domain discovery mode."
                )
                return False

    else:
        # Original behavior using shell.hosts
        if skip_domain_discovery and known_domain:
            if not known_pdc_ip:
                print_error(
                    "Direct domain enumeration requires a DC IP. Choose domain discovery "
                    "or provide the PDC/DC IP when prompted."
                )
                return False
            target = known_pdc_ip
            domain = known_domain
        else:
            target_input = _prompt_domain_discovery_hosts(shell)
            if not target_input:
                return False
            target = target_input
            domain = known_domain

    interactive_mode = bool(sys.stdin.isatty())
    if skip_domain_discovery and known_domain and known_pdc_ip:
        if not _run_start_network_preflight(
            shell,
            mode_label="start_unauth (known domain)",
            interface=getattr(shell, "interface", None),
            interactive=interactive_mode,
            target_ip=known_pdc_ip,
            require_dc_ports=True,
            domain=known_domain or domain,
        ):
            return False
    else:
        if not _run_start_network_preflight(
            shell,
            mode_label="start_unauth (discovery)",
            interface=getattr(shell, "interface", None),
            interactive=interactive_mode,
            hosts_expression=str(target),
            domain=known_domain or domain,
        ):
            return False

    # Scan policy: chosen once the domain context is settled and before the scan
    # starts (one Enter keeps the workspace's last policy; non-interactive runs
    # never prompt). A cancel here is a cancelled wizard, not a partial scan.
    from adscan_internal.cli.scan_policy_selector import (
        choose_scan_policy_for_start,
        scan_policy_header_value,
    )

    if not choose_scan_policy_for_start(shell).proceed:
        return False

    # Professional scan initialization header
    from adscan_internal import print_operation_header

    scan_details = {
        "Scan Type": "Unauthenticated",
        "Workspace Type": shell.type.upper() if shell.type else "N/A",
        "Target": domain if domain else target,
        "Scan Policy": scan_policy_header_value(shell),
        "Auto Mode": "Enabled" if shell.auto else "Disabled",
        "Interface": shell.interface or "per-target route",
    }

    if skip_domain_discovery and known_domain:
        scan_details["Mode"] = "Direct Enumeration (Domain Known)"
        if known_pdc_ip:
            scan_details["PDC/DC"] = known_pdc_ip

    print_operation_header(
        "Starting Unauthenticated Scan", details=scan_details, icon="🚀"
    )

    # Setup is over; from here on an interrupt is a partial scan, not a
    # cancelled wizard.
    mark_scan_launched(shell)

    # Mark scan mode for telemetry
    shell.scan_mode = "unauth"
    shell.domain_validated_cred_counts = {}
    # Use a monotonic clock for scan timing so duration metrics are not
    # affected if the system clock is adjusted during the scan.
    shell.scan_start_time = time.monotonic()

    # Reset scan-level metrics for case studies
    # Note: Attack path metrics are computed from attack_graph.json at scan completion
    shell._scan_first_credential_time = None
    shell._scan_compromise_time = None
    mark_session_compromise_evaluable(shell)

    # If domain is known, skip service discovery and proceed directly
    if skip_domain_discovery and known_domain:
        # Add domain to shell.domains if not already there
        if not hasattr(shell, "domains"):
            shell.domains = []
        if known_domain not in shell.domains:
            shell.domains.append(known_domain)
        # Unconditional: the call is idempotent and it is what reconciles the
        # `dir`/`pdc` keys that make this domain context usable. Skipping it on
        # a reused workspace is how every domain-scoped command ended up
        # refused with "Domain context not initialized".
        shell.create_sub_workspace_for_domain(known_domain, known_pdc_ip)
        # Offer broadcast poisoning as a background job, under the same rules as
        # the authenticated path (consent panel interactive, auto-launch
        # unattended unless opted out). Unconditional on purpose: the seam owns
        # idempotency through the job registry's ``(kind, scope)`` key, so a
        # repeat call is a no-op. A "first time for this domain" guard here was
        # always False, because ``finalize_domain_context`` had already added
        # the domain to ``shell.domains``, and it silently kept every
        # unauthenticated scan from poisoning.
        maybe_launch_poisoning_job(
            shell, known_domain, getattr(shell, "interface", None)
        )

        # Check DNS for the known domain
        if known_pdc_ip:
            dns_ok = shell.do_check_dns(known_domain, known_pdc_ip)
        else:
            dns_ok = shell.do_check_dns(known_domain)
        if not dns_ok:
            print_warning(
                f"[bold]⚠️  DNS resolution issue for domain[/bold] {mark_sensitive(known_domain, 'domain')}\n"
                "The scan will continue, but some enumeration may fail without proper DNS resolution."
            )

        if not _ensure_unauth_target_list(
            shell,
            domain=known_domain,
            pdc_ip=known_pdc_ip,
        ):
            return False

        # Enterprise environment count — before any assessment activity in the
        # domain (the posture probe below is the first). No-op outside an
        # Enterprise license that limits environments.
        if not ensure_environment_admitted(
            shell, known_domain, dc_ip=known_pdc_ip, phase=PHASE_UNAUTH
        ):
            return False

        _offer_cleanup_account(shell, known_domain)

        # Skip to enumeration for this domain
        run_on_new_loop(
            ensure_posture_fresh(
                shell,
                domain=known_domain,
                dc_ip=known_pdc_ip,
                phase=ProbePhase.UNAUTH,
            )
        )
        _maybe_apply_domain_inference(shell, known_domain)
        mark_workspace_start_scan_completed(shell, "start_unauth")
        shell.workspace_save()
        if not shell._is_ctf_domain_pwned(known_domain):
            shell.ask_for_unauth_scan(known_domain)
        # NOTE: scan_outcome telemetry and scan_summary.json are written once
        # at the shared post-scan seam in ``run_start_unauth`` (after
        # ``scan_ran`` is True), never here. Unlike the onboarding marker
        # above (which only needs to be set once a scan has *launched*),
        # ``ask_for_unauth_scan`` below can discover credentials and drive a
        # full unauth->auth compromise (roast/crack/DCSync); writing the
        # summary before it ran captured pre-compromise state. See the
        # equally-shared seam in ``_run_start_auth_impl`` for the auth mirror.
        return True
    else:
        # Original flow: scan services to discover domains
        # List of services to scan
        # services = ['smb', 'rdp', 'winrm', 'mssql']
        services = ["smb"]
        # Telemetry: track unauthenticated scan start
        properties = {
            "type": shell.type,
            "interface": shell.interface,
            "auto": shell.auto,
        }
        properties.update(build_lab_event_fields(shell=shell, include_slug=True))
        properties["preflight_check_passed"] = bool(shell.preflight_check_passed)
        properties["preflight_check_fix_attempted"] = bool(
            shell.preflight_check_fix_attempted
        )
        properties["preflight_check_overridden"] = bool(
            shell.preflight_check_overridden
        )
        # Attribution key shared with the rest of the unauth->credential funnel:
        # ``workspace_type`` (audit/ctf segment) + ``workspace_id_hash`` (stable
        # per-(install, workspace) id) so a later credential can be joined back to
        # this session. SSOT helper — do not re-derive the hash inline.
        from adscan_internal.cli.common import build_workspace_attribution_fields

        properties.update(build_workspace_attribution_fields(shell))
        telemetry.capture("start_unauth", properties)

        # Scan each service sequentially
        for service in services:
            if service == "smb" and not domain:
                from adscan_internal.cli.dns import (
                    select_domain_from_rows,
                    discover_domains_from_candidate_ips,
                    preflight_domain_pdc_from_candidates,
                )
                from adscan_internal.cli.nmap import (
                    discover_dc_candidates_with_nmap_details,
                )

                selected_summary = None
                # Scopes already scanned to zero candidates. Re-scanning one of
                # them cannot produce a different answer, so a "retry" that
                # lands back on a scanned scope ends the flow instead of
                # spinning. This backstops the recovery prompt itself: whatever
                # supplies the new scope, the loop only continues on a scope it
                # has not tried.
                exhausted_scopes: set[str] = set()
                while True:
                    candidate_port_map = discover_dc_candidates_with_nmap_details(
                        shell, hosts=target, ports=[88, 389, 53]
                    )
                    candidates = sorted(candidate_port_map.keys())
                    if not candidates:
                        cancelled_by_user = bool(
                            getattr(
                                shell, "_last_dc_discovery_cancelled_by_user", False
                            )
                        )
                        invalid_target = bool(
                            getattr(shell, "_last_dc_discovery_invalid_target", False)
                        )
                        if not cancelled_by_user and not invalid_target:
                            # Only a scope that was actually SCANNED is
                            # exhausted. A scope the operator declined to scan,
                            # or one the scanner refused to parse, is still
                            # worth a second look after they correct it.
                            exhausted_scopes.add(str(target).strip())
                        if invalid_target:
                            recovery_reason = "invalid_scope"
                        elif cancelled_by_user:
                            recovery_reason = "scope_rejected"
                        else:
                            recovery_reason = "no_candidates"
                        recovery = _prompt_dc_discovery_recovery(
                            shell,
                            current_target=str(target),
                            reason=recovery_reason,
                        )
                        if recovery.action == "cancel":
                            return False
                        if recovery.action == "switch_context":
                            # No blind option here: host-range discovery is
                            # exactly what just came up empty, so offering it
                            # again would send the operator back into the
                            # failure they are recovering from.
                            context = _domain_context_wizard_for_unauth(
                                shell, allow_blind=False
                            ).context
                            if context is None:
                                print_warning(
                                    "No target context was entered, so there is nothing "
                                    "left to scan in this run.",
                                    panel=True,
                                    items=[
                                        "Re-run `start_unauth <domain> <dc_ip>` once you "
                                        "have the domain and a DC IP",
                                        "Or re-run `start_unauth` and give a host range "
                                        "that contains a DC",
                                    ],
                                )
                                return False
                            known_domain, known_pdc_ip = context
                            break
                        next_target = str(recovery.hosts or target).strip()
                        if next_target in exhausted_scopes:
                            print_warning(
                                "That scope was already scanned and found no "
                                "domain controllers. Widen the range or provide "
                                "the domain and DC IP directly.",
                                panel=True,
                                items=[
                                    f"Scope: {mark_sensitive(next_target, 'host')}"
                                ],
                            )
                            return False
                        target = next_target
                        shell.hosts = str(target)
                        continue

                    summaries = discover_domains_from_candidate_ips(
                        shell,
                        candidate_ips=candidates,
                        candidate_open_ports=candidate_port_map,
                    )
                    if not summaries:
                        print_warning(
                            "No domains inferred from candidate DC/DNS IPs. "
                            "Try a broader range or provide domain + DC IP."
                        )
                        return False

                    rows = [
                        (summary.domain, len(summary.candidate_ips), summary.methods)
                        for summary in summaries
                    ]
                    selected_domain = select_domain_from_rows(
                        shell,
                        rows=rows,
                        prompt="Multiple domains discovered. Select one to proceed:",
                        title="[bold]» Candidate Domains[/bold]",
                    )
                    if not selected_domain:
                        return False
                    selected_summary = next(
                        summary
                        for summary in summaries
                        if summary.domain == selected_domain
                    )

                    decision = preflight_domain_pdc_from_candidates(
                        shell,
                        domain=selected_summary.domain,
                        candidate_ips=selected_summary.candidate_ips,
                        interactive=bool(sys.stdin.isatty()),
                        mode_label="unauth",
                        candidate_open_ports=candidate_port_map,
                    )
                    if decision.action != "use" or not decision.pdc_ip:
                        if decision.action == "reenter":
                            context = prompt_known_domain_and_pdc_interactive(
                                shell, mode_label="unauth"
                            )
                            if context is None:
                                return False
                            known_domain, known_pdc_ip = context
                            break
                        return False
                    known_domain, known_pdc_ip = decision.domain, decision.pdc_ip
                    persist_pdc_preflight_result(shell, decision)
                    break

                if not known_domain or not known_pdc_ip:
                    return False

                if not hasattr(shell, "domains"):
                    shell.domains = []
                if known_domain not in shell.domains:
                    shell.domains.append(known_domain)
                # Unconditional and idempotent — see the note at the
                # known-domain branch above.
                shell.create_sub_workspace_for_domain(known_domain, known_pdc_ip)

                finalize_domain_context(
                    shell,
                    domain=known_domain,
                    pdc_ip=known_pdc_ip,
                    interactive=bool(sys.stdin.isatty()),
                    make_active=True,
                )
                # Background poisoning launch for the discovered primary domain.
                maybe_launch_poisoning_job(
                    shell, known_domain, getattr(shell, "interface", None)
                )
                if selected_summary is not None:
                    print_panel(
                        "[bold green]✓[/bold green]  [bold]Discovery complete. Locking target context.[/bold]\n\n"
                        f"  Domain               {mark_sensitive(known_domain, 'domain')}\n"
                        f"  PDC / DC             {mark_sensitive(known_pdc_ip, 'ip')}\n"
                        f"  Candidates scanned   {len(selected_summary.candidate_ips)}\n\n"
                        "[dim]Proceeding to unauthenticated enumeration.[/dim]",
                        title="[bold]» Ready to Enumerate[/bold]",
                        border_style="green",
                        padding=(1, 2),
                    )
                else:
                    print_panel(
                        "[bold green]✓[/bold green]  [bold]Target context confirmed. Skipping discovery.[/bold]\n\n"
                        f"  Domain    {mark_sensitive(known_domain, 'domain')}\n"
                        f"  PDC / DC  {mark_sensitive(known_pdc_ip, 'ip')}\n\n"
                        "[dim]Proceeding to unauthenticated enumeration.[/dim]",
                        title="[bold]» Ready to Enumerate[/bold]",
                        border_style="green",
                        padding=(1, 2),
                    )

                if not _ensure_unauth_target_list(
                    shell,
                    domain=known_domain,
                    pdc_ip=known_pdc_ip,
                ):
                    return False

                if not ensure_environment_admitted(
                    shell, known_domain, dc_ip=known_pdc_ip, phase=PHASE_UNAUTH
                ):
                    continue

                _offer_cleanup_account(shell, known_domain)

                run_on_new_loop(
                    ensure_posture_fresh(
                        shell,
                        domain=known_domain,
                        dc_ip=known_pdc_ip,
                        phase=ProbePhase.UNAUTH,
                    )
                )
                _maybe_apply_domain_inference(shell, known_domain)
                shell.workspace_save()
                if not shell._is_ctf_domain_pwned(known_domain):
                    shell.ask_for_unauth_scan(known_domain)
                continue

    # Reached only after the discovery/enumeration branch ran a scan.
    return True


def _warn_if_single_discovery_target(hosts_expression: str | None) -> None:
    """Warn when discovery scope is a single host and may miss domain context."""
    target = str(hosts_expression or "").strip()
    if not target:
        return
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return

    print_warning(
        "[bold]Very narrow discovery scope detected:[/bold] single target host.",
        panel=True,
        items=[
            "Domain discovery may fail if this host is not AD-connected.",
            "Prefer a CIDR that includes likely DCs and AD members (e.g., /24).",
            "If possible, use a known DC/DNS IP via the domain context wizard.",
        ],
    )


def _extract_probe_ip_from_hosts_expression(hosts_expression: str | None) -> str | None:
    """Return a representative IPv4 from a hosts expression for route checks."""
    target = str(hosts_expression or "").strip()
    if not target:
        return None

    first_token = next((part.strip() for part in target.split(",") if part.strip()), "")
    if not first_token:
        return None

    try:
        return str(ipaddress.ip_address(first_token))
    except ValueError:
        pass

    try:
        network = ipaddress.ip_network(first_token, strict=False)
    except ValueError:
        network = None
    if network is not None:
        host_iter = network.hosts()
        first_host = next(host_iter, None)
        return str(first_host) if first_host else str(network.network_address)

    range_match = re.match(
        r"^(?P<prefix>\d{1,3}(?:\.\d{1,3}){2}\.)(?P<start>\d{1,3})-(?P<end>\d{1,3})$",
        first_token,
    )
    if range_match:
        candidate = f"{range_match.group('prefix')}{range_match.group('start')}"
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return None

    if "-" in first_token:
        left, _sep, _right = first_token.partition("-")
        left = left.strip()
        try:
            return str(ipaddress.ip_address(left))
        except ValueError:
            return None

    return None


def _build_network_preflight_panel_body(
    *,
    mode_label: str,
    interface: str,
    checks: list[_NetworkPreflightCheck],
    target_ip: str | None = None,
    hosts_expression: str | None = None,
) -> str:
    """Build a consistent, professional panel body for network preflight results."""
    has_failure = any(check.status == "fail" for check in checks)
    has_warning = any(check.status == "warn" for check in checks)
    if has_failure:
        verdict = "[bold red]✗[/bold red]  [bold]Network preflight failed. Scan cannot proceed safely.[/bold]"
    elif has_warning:
        verdict = "[bold yellow]⚠[/bold yellow]  [bold]Network preflight raised warnings. Review before continuing.[/bold]"
    else:
        verdict = "[bold green]✓[/bold green]  [bold]Network preflight passed.[/bold]"

    lines = [
        verdict,
        "",
        f"  Mode       {mode_label}",
        f"  Interface  {interface}",
    ]
    if target_ip:
        lines.append(f"  Target     {mark_sensitive(target_ip, 'ip')}")
    elif hosts_expression:
        lines.append(f"  Scope      {mark_sensitive(hosts_expression, 'host')}")
    lines.append("")

    status_icon = {
        "ok": "[bold green]✓[/bold green]",
        "warn": "[bold yellow]⚠[/bold yellow]",
        "fail": "[bold red]✗[/bold red]",
    }
    for check in checks:
        lines.append(f"  {status_icon[check.status]}  [bold]{check.name}[/bold]  ·  {check.detail}")

    suggestions = [check.suggestion for check in checks if check.suggestion]
    if suggestions:
        lines.append("")
        lines.append("[bold]Recommended next steps:[/bold]")
        for suggestion in suggestions:
            lines.append(f"    [cyan]›[/cyan]  {suggestion}")

    return "\n".join(lines)


def _list_local_interfaces_with_ipv4() -> list[tuple[str, list[str]]]:
    """Return local interfaces and their IPv4 addresses, route-relevant first.

    Loopback is excluded. Each entry is ``(interface_name, [ipv4, ...])``;
    interfaces without an IPv4 address are kept (shown as ``no IPv4``) so the
    operator still sees the full picture.
    """
    from adscan_core.pal import net as pal_net

    interfaces: list[tuple[str, list[str]]] = []
    try:
        for iface in pal_net.interface_names():
            if str(iface).strip().lower() in {"lo", "lo0"}:
                continue
            interfaces.append((str(iface), get_interface_ipv4_addresses(str(iface))))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return interfaces


def _apply_interface_switch(shell: Any, *, interface: str) -> str | None:
    """Switch the active interface and refresh the derived source IP.

    Updates the single source of truth (``shell.interface`` + ``shell.myip``)
    used downstream for source-IP/listener binding (coercion, relay, myip
    substitution). Non-destructive: it only rebinds the local source vantage.

    Returns:
        The refreshed source IP, or ``None`` when it could not be resolved.
    """
    shell.interface = interface
    setter = getattr(shell, "set_interface_ip", None)
    new_ip: str | None = None
    if callable(setter):
        new_ip = setter(interface)
    else:  # pragma: no cover - shells always expose set_interface_ip
        addrs = get_interface_ipv4_addresses(interface)
        if addrs:
            new_ip = addrs[0]
            shell.myip = new_ip
    saver = getattr(shell, "save_workspace_data", None)
    if callable(saver):
        try:
            saver()
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(
                f"[network-preflight] failed to persist interface switch: {exc}"
            )
    return new_ip


def _maybe_offer_interface_switch_on_route_mismatch(
    shell: Any,
    *,
    mode_label: str,
    configured_interface: str | None,
    mismatch_route: RouteAssessment,
    target_ip: str | None,
    hosts_expression: str | None,
    require_dc_ports: bool,
    interactive: bool,
    domain: str | None = None,
    configured_interface_is_dead: bool = False,
) -> bool | None:
    """Offer to switch to the interface that actually routes to the target.

    Fires only on a route/interface MISMATCH (the kernel route uses a different
    interface than the configured one) and never when the SELECTED operating
    interface (``configured_interface``) is a Ligolo TUN — that is a name-based
    property of the configured interface, independent of tunnel alive/active
    state and of the route-actual interface (a Ligolo TUN intentionally has no
    normal source IP / default route, so a route mismatch against it is
    meaningless).

    Two regimes, chosen by ``configured_interface_is_dead``:

    * **Advisory (default).** The configured interface is itself usable (it has
      an IPv4) and merely differs from the route the kernel picked — a benign
      multi-homed / policy-routing situation. The confirm defaults to NO (keep
      current) and non-interactive runs keep the configured interface. This is
      the conservative, byte-identical legacy behaviour.
    * **Recovery.** The configured interface is stale/IP-less — a dead-end that
      would otherwise abort the scan — while the route the kernel picked resolves
      through an interface that DOES carry a valid IPv4 (verified via the PAL).
      ADscan already computed that interface and its source address, so it can
      recover: interactive runs OFFER the switch with the confirm defaulting to
      YES (a single Enter adopts it), and non-interactive runs AUTO-ADOPT it
      rather than dead-ending. Only entered when the route interface is provably
      usable, so recovery never trades a dead interface for another dead one.

    The interface select defaults to the interface the route actually uses, so a
    single Enter does the right thing.

    Returns:
        ``None`` when no switch happened (caller keeps its normal flow), or the
        bool result of re-running the preflight after the switch was applied.
    """
    route_interface = str(mismatch_route.route_interface or "").strip()
    if not route_interface:
        return None

    # Recovery is only safe when the route-actual interface is provably usable.
    # Verify through the PAL (never trust a name alone): a non-empty IPv4 set on
    # the route interface, corroborated by the route's own source address, means
    # switching to it recovers the scan rather than swapping one dead interface
    # for another. If the route interface has no IPv4 either, fall back to the
    # advisory regime so we never auto-adopt a second dead-end.
    route_interface_ipv4 = get_interface_ipv4_addresses(route_interface)
    route_interface_is_usable = bool(route_interface_ipv4) or bool(
        str(mismatch_route.source_ip or "").strip()
    )
    is_recovery = configured_interface_is_dead and route_interface_is_usable

    # Skip entirely when the SELECTED operating interface is a Ligolo TUN. This is
    # a property of the configured interface BY ITS NATURE (name), independent of
    # whether the tunnel is currently live and independent of the route-actual
    # interface: a Ligolo TUN intentionally has no normal source IP / default
    # route, so a route "mismatch" against it is meaningless.
    try:
        from adscan_internal.services.pivot_runtime_state_service import is_ligolo_interface

        if is_ligolo_interface(configured_interface):
            print_info_debug(
                "[network-preflight] interface-switch offer skipped: "
                "configured interface is a Ligolo TUN."
            )
            return None
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    marked_route_src = (
        mark_sensitive(mismatch_route.source_ip, "ip")
        if mismatch_route.source_ip
        else "[unknown]"
    )
    if is_recovery:
        prompt = (
            f"The configured interface '{configured_interface or '[unset]'}' has no usable "
            f"IPv4 address, but the route to the target goes via '{route_interface}' "
            f"(source {marked_route_src}), which does. "
            "Switch to the interface that actually routes to the target?"
        )
    else:
        prompt = (
            f"Route to the target goes via '{route_interface}' (source {marked_route_src}), "
            f"not the configured '{configured_interface or '[unset]'}'. "
            "Switch to the interface that actually routes to the target?"
        )

    from adscan_internal.interaction import is_non_interactive

    if is_non_interactive(shell):
        if is_recovery:
            # Recovery: the configured interface is a dead-end but ADscan already
            # computed a usable route interface. Auto-adopt it rather than
            # aborting the scan unattended.
            print_info(
                f"Configured interface '{configured_interface or '[unset]'}' has no usable "
                f"IPv4; auto-switching to route-detected interface '{route_interface}' "
                f"(source {marked_route_src})."
            )
            return _switch_interface_and_revalidate(
                shell,
                mode_label=mode_label,
                chosen_interface=route_interface,
                configured_interface=configured_interface,
                target_ip=target_ip,
                hosts_expression=hosts_expression,
                require_dc_ports=require_dc_ports,
                interactive=interactive,
                domain=domain,
            )
        # Advisory: the configured interface is usable, keep it, never switch.
        print_info_debug(
            "[network-preflight] non-interactive; keeping configured interface "
            f"'{configured_interface or '[unset]'}' despite route mismatch."
        )
        return None

    if not interactive:
        return None

    # Recovery defaults the confirm to YES (a single Enter adopts the interface
    # ADscan already proved routes to the target); the advisory regime keeps the
    # conservative default of NO.
    if not _prompt_events.ask_as("start.maybe_offer_interface_switch_on_route_mismatch.confirm_ask", confirm_ask)(prompt, default=is_recovery):
        return None

    interfaces = _list_local_interfaces_with_ipv4()
    if not interfaces:
        print_warning(
            "Could not enumerate local network interfaces; keeping current interface."
        )
        return None

    options: list[str] = []
    default_idx = 0
    for idx, (iface_name, ipv4_addrs) in enumerate(interfaces):
        if ipv4_addrs:
            marked = ", ".join(mark_sensitive(addr, "ip") for addr in ipv4_addrs)
            options.append(f"{iface_name}  ({marked})")
        else:
            options.append(f"{iface_name}  (no IPv4)")
        if iface_name == route_interface:
            default_idx = idx

    selected_idx = _prompt_events.ask_as("start.maybe_offer_interface_switch_on_route_mismatch.select_interface_scan", questionary_select_index)(
        title="Select the interface to use for this scan:",
        options=options,
        default_idx=default_idx,
        shell=shell,
    )
    if selected_idx is None:
        print_info("Keeping the current interface.")
        return None

    chosen_interface = interfaces[selected_idx][0]
    if chosen_interface == (configured_interface or ""):
        print_info(f"Interface unchanged ('{chosen_interface}').")
        return None

    return _switch_interface_and_revalidate(
        shell,
        mode_label=mode_label,
        chosen_interface=chosen_interface,
        configured_interface=configured_interface,
        target_ip=target_ip,
        hosts_expression=hosts_expression,
        require_dc_ports=require_dc_ports,
        interactive=interactive,
        domain=domain,
    )


def _switch_interface_and_revalidate(
    shell: Any,
    *,
    mode_label: str,
    chosen_interface: str,
    configured_interface: str | None,
    target_ip: str | None,
    hosts_expression: str | None,
    require_dc_ports: bool,
    interactive: bool,
    domain: str | None = None,
) -> bool:
    """Apply an interface switch, record it, and re-run the preflight.

    Single implementation of the "adopt ``chosen_interface`` then re-validate"
    sequence, shared by the interactive select path and the non-interactive
    recovery auto-adopt path so they can never drift.
    """
    new_ip = _apply_interface_switch(shell, interface=chosen_interface)
    if new_ip:
        print_success(
            f"Interface switched to '{chosen_interface}' "
            f"(source {mark_sensitive(new_ip, 'ip')}). Re-validating route…"
        )
    else:
        print_warning(
            f"Switched to '{chosen_interface}', but it has no IPv4 address. "
            "Re-validating route…"
        )

    telemetry.capture(
        "start_network_preflight_interface_switch",
        properties={
            "mode": mode_label,
            "route_interface": chosen_interface,
            "switched": True,
        },
    )

    # Re-validate so the warning reconciles with the new interface.
    return _run_start_network_preflight(
        shell,
        mode_label=mode_label,
        interface=chosen_interface,
        interactive=interactive,
        target_ip=target_ip,
        hosts_expression=hosts_expression,
        require_dc_ports=require_dc_ports,
        domain=domain,
    )


def _log_local_network_inventory(iface: str, route: RouteAssessment | None) -> None:
    """Record the raw interface + route evidence behind an interface verdict.

    This is the diagnostic a failed preflight recording never had: which
    interfaces the container actually sees, what addresses each carries, and
    the verbatim route line the kernel returned.
    """
    try:
        inventory = ", ".join(
            f"{name}={'/'.join(addrs) if addrs else 'no-ipv4'}"
            for name, addrs in _list_local_interfaces_with_ipv4()
        )
        print_info_debug(f"network-preflight interface inventory: {inventory or 'none'}")
        if route is not None:
            print_info_debug(
                "network-preflight route: "
                f"ok={route.ok} reason={route.reason} "
                f"dev={route.route_interface or 'unknown'} "
                f"src={mark_sensitive(route.source_ip or 'unknown', 'ip')} "
                f"raw={route.raw_line or 'none'}"
            )
        else:
            print_info_debug(
                f"network-preflight route: not probed for interface '{iface or 'unset'}'"
            )
    except Exception as exc:  # noqa: BLE001 - diagnostics never block a scan
        print_exception(exception=exc)


def _build_interface_preflight_check(
    shell: Any,
    *,
    iface: str,
    route: RouteAssessment | None,
) -> _NetworkPreflightCheck:
    """Judge the local interface, reconciled against the kernel's own route.

    ``netifaces`` reporting no IPv4 for an interface is not proof the interface
    is unusable — point-to-point tunnels and partial container views of the host
    network both produce it. When the kernel resolves the route to the target
    through THIS interface and hands back a source address, that source address
    is the authoritative answer: it becomes the session's source IP and the
    check degrades to a warning. Hard-failing on the netifaces answer alone
    aborted scans whose DC was demonstrably reachable on 53/88/389/445/636, and
    the operator's only recourse was "continue anyway".
    """
    if not iface:
        _log_local_network_inventory(iface, route)
        return _NetworkPreflightCheck(
            name="Interface",
            status="fail",
            detail="No network interface configured.",
            suggestion="Set an interface before scanning (e.g., `set interface tun0`).",
        )

    ipv4_addrs = get_interface_ipv4_addresses(iface)
    if ipv4_addrs:
        return _NetworkPreflightCheck(
            name="Interface",
            status="ok",
            detail=f"Interface '{iface}' is up with IPv4 {mark_sensitive(ipv4_addrs[0], 'ip')}.",
        )

    _log_local_network_inventory(iface, route)

    route_source_ip = str(getattr(route, "source_ip", "") or "").strip()
    route_interface = str(getattr(route, "route_interface", "") or "").strip()
    if route is not None and route.ok and route_source_ip and route_interface == iface:
        try:
            from adscan_internal.services.listener_ip import (  # noqa: PLC0415
                record_interface_myip,
            )

            record_interface_myip(shell, route_source_ip)
        except Exception as exc:  # noqa: BLE001 - adoption is best effort
            print_exception(exception=exc)
        return _NetworkPreflightCheck(
            name="Interface",
            status="warn",
            detail=(
                f"No IPv4 is reported for interface '{iface}', but the route to the target "
                f"originates from it with source {mark_sensitive(route_source_ip, 'ip')}. "
                "Using that address."
            ),
            suggestion="If callbacks fail, confirm the tunnel address with `ip -4 addr`.",
        )

    return _NetworkPreflightCheck(
        name="Interface",
        status="fail",
        detail=f"Interface '{iface}' has no IPv4 address assigned.",
        suggestion="Reconnect VPN/tunnel and confirm interface has an IPv4 address.",
    )


def _run_start_network_preflight(
    shell: Any,
    *,
    mode_label: str,
    interface: str | None,
    interactive: bool,
    target_ip: str | None = None,
    hosts_expression: str | None = None,
    require_dc_ports: bool = False,
    domain: str | None = None,
) -> bool:
    """Validate local interface/routing reachability before starting scans.

    Split-DC/DNS (issue #15): when ``domain`` is set and a separate ``dns_server``
    is configured for it, the TCP/53 reachability check targets that DNS server
    instead of the DC/PDC — in a segmented network the DC legitimately serves no
    DNS, so probing 53 on it would raise a false warning. With no ``dns_server``
    the DC is probed for 53 exactly as before (byte-identical).
    """
    checks: list[_NetworkPreflightCheck] = []
    iface = (interface or "").strip()

    # The route probe runs FIRST: its source IP is direct evidence that the
    # kernel can originate traffic from this interface, which the interface
    # verdict below reconciles against.
    probe_target = target_ip or _extract_probe_ip_from_hosts_expression(
        hosts_expression
    )
    route_assessment: RouteAssessment | None = None
    if probe_target:
        route_assessment = assess_target_reachability(
            shell,
            target_ip=probe_target,
            expected_interface=iface or None,
            tcp_ports=(),
        ).route

    # With no interface configured there is nothing to judge: callbacks resolve
    # per target from the kernel route, and only poisoning needs a named NIC (it
    # asks for one itself). The route check below still gives the reachability
    # verdict.
    if iface:
        checks.append(
            _build_interface_preflight_check(shell, iface=iface, route=route_assessment)
        )

    mismatch_route: RouteAssessment | None = None
    if probe_target and route_assessment is not None:
        marked_probe = mark_sensitive(probe_target, "ip")
        if not route_assessment.ok:
            checks.append(
                _NetworkPreflightCheck(
                    name="Route check",
                    status="fail",
                    detail=f"No usable route to {marked_probe}.",
                    suggestion="Confirm VPN routing to the target subnet before scanning.",
                )
            )
        elif route_assessment.reason == "route_interface_mismatch":
            mismatch_route = route_assessment
            marked_src = (
                mark_sensitive(route_assessment.source_ip, "ip")
                if route_assessment.source_ip
                else "[unknown]"
            )
            checks.append(
                _NetworkPreflightCheck(
                    name="Route check",
                    status="warn",
                    detail=(
                        f"Route to {marked_probe} uses interface '{route_assessment.route_interface}' "
                        f"(source {marked_src}), not '{iface}'."
                    ),
                    suggestion="If this is unexpected, verify active VPN interface and policy routing.",
                )
            )
        else:
            marked_src = (
                mark_sensitive(route_assessment.source_ip, "ip")
                if route_assessment.source_ip
                else "[unknown]"
            )
            route_summary = (
                f"Route to {marked_probe} via interface '{route_assessment.route_interface}' (source {marked_src})."
                if route_assessment.route_interface
                else f"Route to {marked_probe} is present."
            )
            checks.append(
                _NetworkPreflightCheck(
                    name="Route check",
                    status="ok",
                    detail=route_summary,
                )
            )

    if require_dc_ports and target_ip:
        reachability = assess_target_reachability(
            shell,
            target_ip=target_ip,
            expected_interface=iface or None,
            tcp_ports=DC_REACHABILITY_TCP_PORTS,
            timeout_seconds=DC_REACHABILITY_TIMEOUT_SECONDS,
        )
        open_ports = list(reachability.open_ports)
        marked_target = mark_sensitive(target_ip, "ip")
        probed_ports_label = "/".join(str(p) for p in DC_REACHABILITY_TCP_PORTS)
        if not open_ports:
            checks.append(
                _NetworkPreflightCheck(
                    name="DC service reachability",
                    status="fail",
                    detail=f"Could not connect to TCP {probed_ports_label} on {marked_target}.",
                    suggestion="Verify routing/firewall rules and confirm the target is a DC/PDC.",
                )
            )
        else:
            checks.append(
                _NetworkPreflightCheck(
                    name="DC service reachability",
                    status="ok",
                    detail=f"Reachable ports on {marked_target}: {', '.join(str(p) for p in open_ports)}.",
                )
            )
            # Split-DC/DNS (issue #15): a separate DNS server serves the AD zone,
            # so probe TCP/53 on the DNS server, not the DC (which serves no DNS
            # and would otherwise raise a false warning). Absent -> the DC's own
            # 53 result is used, byte-identical to before.
            dns_server = (
                resolve_dns_server(shell.domains_data.get(domain, {}))
                if domain and getattr(shell, "domains_data", None)
                else None
            )
            if dns_server:
                dns_reachability = assess_target_reachability(
                    shell,
                    target_ip=dns_server,
                    expected_interface=iface or None,
                    tcp_ports=(53,),
                    timeout_seconds=DC_REACHABILITY_TIMEOUT_SECONDS,
                )
                marked_dns = mark_sensitive(dns_server, "ip")
                if 53 in dns_reachability.open_ports:
                    checks.append(
                        _NetworkPreflightCheck(
                            name="DNS reachability",
                            status="ok",
                            detail=f"DNS reachability on {marked_dns}: TCP 53 is reachable.",
                        )
                    )
                else:
                    checks.append(
                        _NetworkPreflightCheck(
                            name="DNS reachability",
                            status="warn",
                            detail=(
                                f"DNS reachability on {marked_dns}: TCP 53 is not reachable. "
                                "DNS validation may fail."
                            ),
                            suggestion="Ensure the DNS server for this domain is reachable from this host.",
                        )
                    )
            elif 53 not in open_ports:
                checks.append(
                    _NetworkPreflightCheck(
                        name="DNS reachability",
                        status="warn",
                        detail=f"TCP 53 is not reachable on {marked_target}. DNS validation may fail.",
                        suggestion="Ensure DNS service on the selected DC/PDC is reachable from this host.",
                    )
                )

    failures = [check for check in checks if check.status == "fail"]
    warnings = [check for check in checks if check.status == "warn"]

    if not failures and not warnings:
        print_info_verbose(
            f"Network preflight passed for {mode_label} using interface '{iface}'."
        )
        return True

    panel_body = _build_network_preflight_panel_body(
        mode_label=mode_label,
        interface=iface or "[unset]",
        checks=checks,
        target_ip=target_ip,
        hosts_expression=hosts_expression,
    )
    panel_style = "red" if failures else "yellow"
    panel_title = "[bold]» Network Preflight[/bold]"
    print_panel(
        panel_body,
        title=panel_title,
        border_style=panel_style,
        padding=(1, 2),
    )

    telemetry.capture(
        "start_network_preflight_result",
        properties={
            "mode": mode_label,
            "has_failures": bool(failures),
            "warning_count": len(warnings),
            "target_provided": bool(target_ip),
            "hosts_expression_provided": bool(hosts_expression),
        },
    )

    # Recovery: the configured interface is itself dead (no usable IPv4) while a
    # route mismatch points at a usable interface. This is the dead-end case that
    # used to abort the scan with "Interface <x> has no IPv4 address" even though
    # ADscan had already computed a working interface. The interface-switch offer
    # must fire here too — not only on the no-failures advisory path — so it can
    # recover instead of forcing a manual `set interface`.
    interface_check_failed = any(
        check.name == "Interface" and check.status == "fail" for check in checks
    )
    if mismatch_route is not None and (not failures or interface_check_failed):
        switched = _maybe_offer_interface_switch_on_route_mismatch(
            shell,
            mode_label=mode_label,
            configured_interface=iface or None,
            mismatch_route=mismatch_route,
            target_ip=target_ip,
            hosts_expression=hosts_expression,
            require_dc_ports=require_dc_ports,
            interactive=interactive,
            domain=domain,
            configured_interface_is_dead=interface_check_failed,
        )
        if switched is not None:
            # Interface was switched and the route check re-ran with it.
            return switched

    if not failures:
        emit_phase("network_preflight")
        return True

    if interactive:
        continue_anyway = _prompt_events.ask_as("start.run_start_network_preflight", Confirm.ask)(
            Text(
                "Continue scan anyway despite failed network preflight checks?",
                style="cyan",
            ),
            default=False,
        )
        if continue_anyway:
            print_warning("Continuing scan despite failed network preflight checks.")
            return True
        print_error("Scan aborted due to network preflight failures.")
        return False

    print_error(
        "Aborting scan due to network preflight failures (non-interactive mode)."
    )
    return False


def _ensure_unauth_target_list(
    shell: Any,
    *,
    domain: str,
    pdc_ip: str | None,
) -> bool:
    """Ensure we have a target list for unauthenticated SMB guest enumeration."""

    def _normalize_guest_target_tokens(raw_value: Any) -> list[str]:
        """Normalize guest SMB targets from comma/space-separated user input."""
        if isinstance(raw_value, (list, tuple, set)):
            tokens = [str(item).strip() for item in raw_value if str(item).strip()]
        else:
            raw = str(raw_value or "").strip()
            if not raw:
                return []
            tokens = re.split(r"[,\s]+", raw)
        normalized: list[str] = []
        seen: set[str] = set()
        for token in tokens:
            value = str(token).strip()
            if not value:
                continue
            key = value.casefold()
            if key in seen:
                continue
            seen.add(key)
            normalized.append(value)
        return normalized

    def _set_guest_targets(tokens: list[str]) -> None:
        """Persist selected guest SMB targets in the domain runtime context."""
        domain_data = shell.domains_data.setdefault(domain, {})
        domain_data["guest_smb_targets"] = list(tokens)

    existing_targets = _normalize_guest_target_tokens(
        shell.domains_data.get(domain, {}).get("guest_smb_targets")
    )
    if existing_targets:
        _set_guest_targets(existing_targets)
        return True

    enabled_computers = domain_relpath(
        shell.domains_dir, domain, "enabled_computers_ips.txt"
    )
    smb_ips = domain_relpath(shell.domains_dir, domain, "smb", "ips.txt")

    for candidate in (enabled_computers, smb_ips):
        if os.path.exists(candidate) and os.path.getsize(candidate) > 0:
            return True

    if not sys.stdin.isatty():
        non_interactive_targets = _normalize_guest_target_tokens(
            getattr(shell, "hosts", None)
        )
        if not non_interactive_targets and pdc_ip:
            non_interactive_targets = [pdc_ip]
        if non_interactive_targets:
            _set_guest_targets(non_interactive_targets)
            marked_targets = mark_sensitive(" ".join(non_interactive_targets), "host")
            print_info(
                "No host list detected; defaulting guest SMB enumeration to "
                f"{marked_targets}."
            )
            return True
        return False

    marked_domain = mark_sensitive(domain, "domain")
    marked_pdc = mark_sensitive(pdc_ip, "ip") if pdc_ip else "[unknown]"
    print_panel(
        "[bold yellow]›[/bold yellow]  [bold]Guest SMB enumeration needs a target list.[/bold]\n\n"
        f"  Domain    {marked_domain}\n"
        f"  PDC / DC  {marked_pdc}\n\n"
        "Provide one or more ranges or IPs directly, supply a file, "
        "or use only the validated DC for a quick check.",
        title="[bold]» SMB Targets Required[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )

    options: list[str] = []
    if pdc_ip:
        options.append("Use only the validated PDC/DC (fast)")
    options.extend(
        [
            "Provide host ranges/IPs directly",
            "Provide a file with target IPs",
            "Cancel and return",
        ]
    )
    choice = _select_option_interactive(
        shell,
        message="Select how you want to provide SMB targets:",
        options=options,
        default_index=0,
    )
    if choice is None:
        return False

    selected = options[choice]
    if selected.startswith("Use only") and pdc_ip:
        _set_guest_targets([pdc_ip])
        print_info(
            "Target list created with the validated PDC/DC only "
            f"({mark_sensitive(pdc_ip, 'ip')})."
        )
        return True

    if selected.startswith("Provide host ranges"):
        from adscan_internal.cli.smb import confirm_large_smb_target_scope

        default_hosts = str(getattr(shell, "hosts", "") or pdc_ip or "").strip()
        while True:
            ranges_input = _prompt_events.ask_as("start.ensure_unauth_target_list.enter_smb_target_ranges", Prompt.ask)(
                Text(
                    "Enter SMB target ranges/IPs "
                    "(comma/space-separated, e.g., 192.168.10.0/24, 192.168.11.0/24)",
                    style="cyan",
                ),
                default=default_hosts,
            ).strip()
            if not ranges_input:
                return False
            target_tokens = _normalize_guest_target_tokens(ranges_input)
            if not target_tokens:
                print_warning("No valid SMB targets were provided. Please try again.")
                continue
            if not confirm_large_smb_target_scope(
                shell,
                targets=target_tokens,
                prompt_context="Provide SMB targets",
            ):
                print_info("Large SMB target scope rejected. Enter a narrower scope.")
                default_hosts = ranges_input
                continue
            _set_guest_targets(target_tokens)
            shell.hosts = ", ".join(target_tokens)
            marked_targets = mark_sensitive(" ".join(target_tokens), "host")
            print_instruction(
                f"Guest SMB targets configured: {marked_targets}. "
                "Enumeration will run directly against these targets."
            )
            return True

    if selected.startswith("Provide a file"):
        in_container_runtime = is_full_container_runtime(shell)
        while True:
            file_path = ""
            # Inside the FULL container runtime the file the operator wants lives on
            # the HOST filesystem (host ~/.adscan ↔ container /opt/adscan); a raw path
            # typed in the container view never resolves. Open the host GUI picker so
            # the selection comes from the host filesystem, then import it into the
            # mounted workspace so the path is container-visible. Fall back to a manual
            # prompt if the picker is unavailable.
            if in_container_runtime:
                file_path = (
                    _prompt_events.ask_as("start.ensure_unauth_target_list.select_file_smb_target", select_host_file_via_gui)(
                        shell,
                        title=(
                            "Select the file with SMB target IPs/ranges for domain "
                            f"{domain}"
                        ),
                        initial_dir=str(get_effective_user_home()),
                        log_prefix="start",
                    )
                    or ""
                ).strip()
                if not file_path:
                    print_info_debug(
                        "[start] Host GUI picker not used/failed; "
                        "falling back to manual path prompt"
                    )

            if not file_path:
                file_path = _prompt_events.ask_as("start.ensure_unauth_target_list.enter_path_file_smb", Prompt.ask)(
                    Text("Enter path to file with SMB targets", style="cyan")
                ).strip()
            if not file_path:
                return False

            # Import the host file into the mounted workspace so the path resolves
            # inside the container before we check for its existence.
            file_path = maybe_import_host_file_to_workspace(
                shell,
                domain=domain,
                source_path=file_path,
                dest_dir="smb_targets_custom",
                log_prefix="start",
            )

            if not os.path.exists(file_path):
                print_warning("File not found. Please enter a valid path.")
                continue
            with open(file_path, encoding="utf-8") as handle:
                lines = [line.strip() for line in handle if line.strip()]
            if not lines:
                print_warning("The file is empty. Provide a file with targets.")
                continue
            target_tokens = _normalize_guest_target_tokens(" ".join(lines))
            if not target_tokens:
                print_warning("No valid targets were found in the file.")
                continue
            os.makedirs(os.path.dirname(smb_ips), exist_ok=True)
            with open(smb_ips, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            _set_guest_targets([smb_ips])
            print_info(f"Loaded {len(lines)} target(s) into {smb_ips}.")
            return True

    return False


def _resolved_domain_context(pair: tuple[str, str] | None) -> DomainContextResult:
    """Wrap a ``(domain, dc_ip)`` helper return as a wizard outcome."""
    if pair and pair[0] and pair[1]:
        return DomainContextResult(outcome="resolved", domain=pair[0], dc_ip=pair[1])
    return _DOMAIN_CONTEXT_CANCELLED


def _domain_context_wizard_for_unauth(
    shell: Any, *, allow_blind: bool = True
) -> DomainContextResult:
    """Collect domain context for unauthenticated scans.

    Args:
        allow_blind: Whether to offer "I know nothing (use host-range
            discovery)". Recovery paths reached *because* host-range discovery
            already failed pass ``False`` — re-offering the option that just
            came up empty is a dead end.
    """
    return _domain_context_wizard(
        shell, allow_blind=allow_blind, mode_label="unauth"
    )


def _domain_context_wizard_for_auth(
    shell: Any,
    *,
    credential: tuple[str, str] | None = None,
) -> DomainContextResult:
    """Collect domain context for authenticated scans (no blind discovery option).

    Args:
        credential: Optional ``(username, password)`` already captured for this
            authenticated scan. Forwarded to the "I know only a DC/DNS IP"
            branch so a failed anonymous LDAP rootDSE read retries
            authenticated with the creds the operator already supplied,
            instead of dead-ending to manual domain entry.
    """
    return _domain_context_wizard(
        shell, allow_blind=False, mode_label="auth", credential=credential
    )


def _domain_context_wizard(
    shell: Any,
    *,
    allow_blind: bool,
    mode_label: Literal["unauth", "auth"],
    credential: tuple[str, str] | None = None,
) -> DomainContextResult:
    """Collect the best available (domain, dc_ip) context from partial user inputs.

    Args:
        shell: Interactive shell.
        allow_blind: When True, include a "I know nothing" option whose
            selection yields a ``blind`` outcome.
        mode_label: Telemetry label describing which start flow is using the wizard.
        credential: Optional ``(username, password)`` already captured for this
            scan. Only consumed by the "I know only a DC/DNS IP" branch as a
            RETRY when the anonymous LDAP domain-identity probe fails.
            Anonymous-first stays the default — creds are never sent unless
            the anonymous attempt already failed. ``None`` for unauthenticated
            flows (no credentials to retry with).

    Returns:
        A :class:`DomainContextResult`: ``resolved`` with the confirmed
        ``(domain, dc_ip)``, ``blind`` when the operator explicitly chose
        host-range discovery, or ``cancelled`` when they backed out. The last
        two are distinct on purpose — see :class:`DomainContextResult`.
    """
    import ipaddress

    from rich.prompt import Confirm, Prompt
    from rich.text import Text

    options = [
        "🌐 I know the domain (FQDN) and a DC/DNS IP (recommended)",
        "🌐 I know only the domain (FQDN)",
        "🧭 I know only a DC/DNS IP",
        "🧭 I know only a DC hostname (FQDN)",
    ]
    if allow_blind:
        options.append("🕳️ I know nothing (use host-range discovery)")

    from adscan_internal.interaction import is_non_interactive

    selection = _select_option_interactive(
        shell,
        message="What do you know about the target?",
        options=options,
        default_index=2 if is_non_interactive(shell) else 0,
    )
    if selection is None:
        return _DOMAIN_CONTEXT_CANCELLED
    if allow_blind and selection == 4:
        return _DOMAIN_CONTEXT_BLIND

    service = shell._get_dns_discovery_service()

    fallback_hint = (
        "use host-range discovery"
        if allow_blind
        else "re-enter values (or use start_unauth)"
    )

    def _prompt_domain() -> str | None:
        while True:
            domain_input = (
                _prompt_events.ask_as("start.domain_context_wizard.prompt_domain", Prompt.ask)(
                    Text("Enter the domain name (e.g., contoso.local)", style="cyan")
                )
                .strip()
                .lower()
            )
            if not domain_input:
                return None
            if is_ip_address(domain_input):
                print_warning(
                    "[bold]⚠️  That looks like an IP address, not a domain (FQDN).[/bold]\n"
                    "The domain name should be a DNS name like [yellow]contoso.local[/yellow], "
                    f"not an IP like {mark_sensitive(domain_input, 'ip')}."
                )
                continue
            if _IPV4_SHAPED_RE.match(domain_input):
                print_warning(
                    "[bold]⚠️  That looks like a malformed IP address, not a domain (FQDN).[/bold]\n"
                    f"{mark_sensitive(domain_input, 'ip')} is not a valid IPv4 address. "
                    "Enter a DNS domain name like [yellow]contoso.local[/yellow]."
                )
                continue
            if "." not in domain_input:
                print_warning(
                    f"[bold]⚠️  Invalid domain format:[/bold] {mark_sensitive(domain_input, 'domain')}\n"
                    "Domain must be a FQDN (e.g., [yellow]contoso.local[/yellow])"
                )
                continue
            return domain_input

    def _prompt_ip() -> str | None:
        while True:
            ip_input = _prompt_events.ask_as("start.domain_context_wizard.prompt_ip", Prompt.ask)(
                Text("Enter a DC/DNS IP address (e.g., 10.10.10.100)", style="cyan"),
                default="",
            ).strip()
            if not ip_input:
                return None
            try:
                ipaddress.ip_address(ip_input)
            except ValueError:
                print_warning(
                    f"[bold]⚠️  Invalid IP address format:[/bold] {mark_sensitive(ip_input, 'ip')}\n"
                    "Please enter a valid IPv4 address (e.g., [yellow]10.10.10.100[/yellow])"
                )
                continue
            return ip_input

    def _confirm_and_preflight(domain: str, ip: str) -> DomainContextResult:
        return _resolved_domain_context(
            confirm_domain_pdc_mapping(
                shell,
                domain=domain,
                candidate_ip=ip,
                interactive=True,
                mode_label=mode_label,
                on_reenter=lambda: prompt_known_domain_and_pdc_interactive(
                    shell, mode_label=mode_label
                ),
            )
        )

    # 0) domain + IP
    if selection == 0:
        return _resolved_domain_context(
            prompt_known_domain_and_pdc_interactive(shell, mode_label=mode_label)
        )

    # 1) domain only
    if selection == 1:
        domain = _prompt_domain()
        if not domain:
            return _DOMAIN_CONTEXT_CANCELLED
        pdc_ip, pdc_hostname = service.discover_pdc(domain=domain)
        if pdc_ip:
            marked_domain = mark_sensitive(domain, "domain")
            marked_pdc = mark_sensitive(pdc_ip, "ip")
            marked_hostname = (
                mark_sensitive(pdc_hostname, "hostname") if pdc_hostname else None
            )
            discovered_line = (
                f"{marked_pdc} ({marked_hostname})" if marked_hostname else marked_pdc
            )
            print_panel(
                "[bold green]✓[/bold green]  [bold]PDC located via DNS SRV.[/bold]\n\n"
                f"  Domain  {marked_domain}\n"
                f"  PDC     {discovered_line}\n\n"
                "[dim]Next step: validate and lock this DC/PDC for the scan.[/dim]",
                title="[bold]» PDC Discovery[/bold]",
                border_style="green",
                padding=(1, 2),
            )
            if _prompt_events.ask_as("start.domain_context_wizard.validate_scan", Confirm.ask)(
                Text(f"Validate and use {marked_pdc} for this scan?", style="cyan"),
                default=True,
            ):
                return _confirm_and_preflight(domain, pdc_ip)

        # When the only DNS resolvers we have are public (1.1.1.1, 8.8.8.8, ...),
        # they hold no authority for an internal AD zone: SRV already failed and
        # the A-record fallback would fail the same way. Skip that second lookup
        # and take the operator straight to the DC/DNS-IP prompt, explaining why.
        internal_resolver_available = True
        checker = getattr(service, "internal_resolver_available", None)
        if callable(checker):
            try:
                internal_resolver_available = bool(checker())
            except Exception as exc:  # noqa: BLE001 - best-effort; never block the flow
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                internal_resolver_available = True

        if internal_resolver_available:
            print_info(
                "No PDC found via SRV; trying A/hosts lookup for a DC/DNS candidate..."
            )
            fallback_ip = offer_a_record_fallback(
                shell=shell,
                service=service,
                domain=domain,
                fallback_hint=fallback_hint,
                confirm=False,
            )
            if fallback_ip:
                return _confirm_and_preflight(domain, fallback_ip)

            panel_body = (
                "[bold yellow]⚠[/bold yellow]  [bold]Could not resolve the PDC from the domain name.[/bold]\n\n"
                f"  Domain    {mark_sensitive(domain, 'domain')}\n\n"
                f"Provide a DC or DNS IP to continue, or {fallback_hint}."
            )
        else:
            # No internal resolver configured: state the cause plainly so the
            # operator understands this is expected, not a hang or a bug.
            panel_body = (
                "[bold yellow]⚠[/bold yellow]  [bold]This domain won't resolve from your current DNS.[/bold]\n\n"
                f"  Domain    {mark_sensitive(domain, 'domain')}\n\n"
                "An internal Active Directory domain is only known to its own DNS, which\n"
                "runs on the domain controllers. Your resolver is public and holds no\n"
                "record for it, so DNS discovery can't find the DC on its own.\n\n"
                f"Point ADscan at a DC or DNS IP to continue, or {fallback_hint}."
            )

        print_panel(
            panel_body,
            title="[bold]» Additional Information Needed[/bold]",
            border_style="yellow",
            padding=(1, 2),
        )
        if _prompt_events.ask_as("start.domain_context_wizard.know_dc_dns_ip", Confirm.ask)(
            Text("Do you know a DC/DNS IP for this domain?", style="cyan"),
            default=True,
        ):
            ip = _prompt_ip()
            if not ip:
                return _DOMAIN_CONTEXT_CANCELLED
            return _confirm_and_preflight(domain, ip)
        return _DOMAIN_CONTEXT_CANCELLED

    # 2) IP only
    if selection == 2:
        ip = _prompt_ip()
        if not ip:
            return _DOMAIN_CONTEXT_CANCELLED
        inferred_domain = _infer_domain_from_candidate_ip_with_ux(
            shell,
            candidate_ip=ip,
            mode_label=mode_label,
            timeout_seconds=60,
            credential=credential,
        )
        if inferred_domain:
            return _confirm_and_preflight(inferred_domain, ip)

        print_info("Could not infer the domain automatically; requesting input.")
        print_panel(
            "[bold yellow]⚠[/bold yellow]  [bold]Could not infer the domain from this IP.[/bold]\n\n"
            f"  IP    {mark_sensitive(ip, 'ip')}\n\n"
            f"Enter the domain manually, or {fallback_hint}.",
            title="[bold]» Domain Inference Failed[/bold]",
            border_style="yellow",
            padding=(1, 2),
        )
        domain = _prompt_domain()
        if not domain:
            return _DOMAIN_CONTEXT_CANCELLED
        return _confirm_and_preflight(domain, ip)

    # 3) hostname only
    hostname = (
        _prompt_events.ask_as("start.domain_context_wizard.enter_dc_hostname_fqdn", Prompt.ask)(
            Text(
                "Enter the DC hostname (FQDN) (e.g., dc01.contoso.local)", style="cyan"
            )
        )
        .strip()
        .lower()
    )
    if not hostname or "." not in hostname:
        print_warning("A DC hostname must be a FQDN (e.g., dc01.contoso.local).")
        return _DOMAIN_CONTEXT_CANCELLED
    inferred_domain = infer_domain_from_fqdn(hostname)
    if not inferred_domain:
        print_warning("Could not infer a domain from the provided hostname.")
        return _DOMAIN_CONTEXT_CANCELLED

    ip_candidates = service.resolve_ipv4_addresses_robust(hostname)
    if not ip_candidates:
        print_panel(
            "[bold yellow]⚠[/bold yellow]  [bold]Could not resolve the DC hostname to an IP.[/bold]\n\n"
            f"  Hostname  {mark_sensitive(hostname, 'host')}\n\n"
            f"Provide a DC or DNS IP to use as a resolver, or {fallback_hint}.",
            title="[bold]» Hostname Resolution Failed[/bold]",
            border_style="yellow",
            padding=(1, 2),
        )
        resolver_ip = _prompt_ip()
        if not resolver_ip:
            return _DOMAIN_CONTEXT_CANCELLED
        ip_candidates = service.resolve_ipv4_addresses_robust(
            hostname, resolver=resolver_ip
        )
        if not ip_candidates:
            return _DOMAIN_CONTEXT_CANCELLED

    chosen_ip = ip_candidates[0]
    if len(ip_candidates) > 1:
        opt = [f"{ip}" for ip in ip_candidates]
        idx = _select_option_interactive(
            shell,
            message="Multiple IPs found for that hostname. Choose one:",
            options=opt,
            default_index=0,
        )
        if idx is None:
            return _DOMAIN_CONTEXT_CANCELLED
        chosen_ip = ip_candidates[idx]

    reconciled_domain, crosscheck_line = (
        _reconcile_hostname_domain_with_ip_fingerprints(
            shell,
            hostname=hostname,
            candidate_ip=chosen_ip,
            hostname_domain=inferred_domain,
            mode_label=mode_label,
            timeout_seconds=60,
            interactive=True,
        )
    )
    if not reconciled_domain:
        return _DOMAIN_CONTEXT_CANCELLED
    inferred_domain = reconciled_domain

    marked_domain = mark_sensitive(inferred_domain, "domain")
    marked_ip = mark_sensitive(chosen_ip, "ip")
    marked_host = mark_sensitive(hostname, "host")
    context_lines = [
        "[bold green]✓[/bold green]  [bold]Domain and IP derived from the DC hostname.[/bold]",
        "",
        f"  Hostname         {marked_host}",
        f"  Resolved IP      {marked_ip}",
        f"  Inferred domain  [bold]{marked_domain}[/bold]",
    ]
    if crosscheck_line:
        context_lines.append(crosscheck_line)
    print_panel(
        "\n".join(context_lines),
        title="[bold]» Hostname Context[/bold]",
        border_style="green",
        padding=(1, 2),
    )
    if not _prompt_events.ask_as("start.domain_context_wizard.validate_proceed_values", Confirm.ask)(
        Text("Validate and proceed with these values?", style="cyan"),
        default=True,
    ):
        return _DOMAIN_CONTEXT_CANCELLED
    return _confirm_and_preflight(inferred_domain, chosen_ip)


def maybe_relaunch_into_venv(
    *,
    is_frozen: bool,
    is_venv: Callable[[], bool],
    venv_path: str,
    tools_install_dir: str,
    argv: list[str],
    script_path: str,
    track_docs_link_shown: Callable[[str, str], None],
) -> None:
    """Relaunch `adscan start` inside the venv when running as a script.

    Behaviour matches the original `handle_start` logic:
    - If not in venv and not frozen, execve into `<VENV_PATH>/bin/python`.
    - If venv python missing, print guidance and exit(1).
    - If execve fails, capture telemetry and exit(1).

    Windows-native is treated exactly like the frozen case: the bundle's
    embedded ``py\\python.exe`` IS the runtime, there is no managed venv at
    ``~/.adscan/venv`` (and its ``bin/python`` POSIX layout does not exist on
    Windows), so no relaunch is possible or wanted — return early.
    """
    if is_venv() or is_frozen or is_windows():
        return

    print_info_verbose("Not in venv and running as script. Relaunching...")
    venv_python = os.path.join(venv_path, "bin", "python")
    if not os.path.exists(venv_python):
        print_error(f"Virtual environment Python not found at {venv_python}.")
        print_instruction("Please run: adscan install")
        print_info(
            "💡 "
            + cta_markup("install_error", "Troubleshooting installation errors")
        )
        track_docs_link_shown("install_error", cta_url("install_error"))
        sys.exit(1)

    try:
        current_env = os.environ.copy()
        tool_paths = [os.path.join(venv_path, "bin")]
        if os.path.isdir(tools_install_dir):
            tool_paths.append(tools_install_dir)
            for item in os.listdir(tools_install_dir):
                item_path = os.path.join(tools_install_dir, item)
                if os.path.isdir(item_path):
                    tool_paths.append(item_path)
        current_env["PATH"] = (
            os.pathsep.join(tool_paths) + os.pathsep + current_env.get("PATH", "")
        )

        original_args = argv[1:]
        if original_args and original_args[0] == "start":
            exec_args = [venv_python, script_path] + original_args
        else:
            exec_args = [venv_python, script_path, "start"] + original_args

        print_info_verbose(f"Relaunching with: {' '.join(exec_args)}")
        os.execve(venv_python, exec_args, current_env)
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_error("Failed to relaunch in virtual environment.")
        print_exception(show_locals=False, exception=exc)
        sys.exit(1)


def prepend_tools_to_path(*, tools_install_dir: str) -> None:
    """Prepend tool directories under `tools_install_dir` to PATH.

    This mirrors the original `handle_start` behaviour and is intentionally
    conservative (only adds tool subdirectories, not venv/bin).
    """
    current_env_path = os.environ.get("PATH", "")
    tool_bin_paths_to_add: list[str] = []
    if os.path.isdir(tools_install_dir):
        for tool_name_dir_item in os.listdir(tools_install_dir):
            tool_dir_path_item = os.path.join(tools_install_dir, tool_name_dir_item)
            if os.path.isdir(tool_dir_path_item):
                tool_bin_paths_to_add.append(tool_dir_path_item)
    if tool_bin_paths_to_add:
        os.environ["PATH"] = (
            os.pathsep.join(tool_bin_paths_to_add) + os.pathsep + current_env_path
        )


@dataclass(frozen=True)
class StartSessionConfig:
    """Configuration for the legacy `adscan start` flow."""

    venv_path: str
    tools_install_dir: str
    requested_pro: bool
    verbose_mode: bool
    debug_mode: bool
    #: The parsed ``adscan start`` arguments (the ``--scope-*`` flags are read
    #: from it once the startup workspace is open). ``None`` = no flags.
    startup_args: Any = None


@dataclass(frozen=True)
class StartSessionDeps:
    """Dependency bundle for starting an interactive session."""

    is_frozen: bool
    is_venv: Callable[[], bool]
    argv: list[str]
    script_path: str
    track_docs_link_shown: Callable[[str, str], None]
    build_preflight_args: Callable[[], object]
    handle_check: Callable[[object], bool]
    get_last_check_extra: Callable[[], dict[str, object]]
    resolve_license_mode: Callable[[bool], object]
    create_shell: Callable[[object, object], object]
    console: object
    is_first_run: Callable[[], bool]
    show_first_run_helper: Callable[[Any | None], None]
    mark_first_run_complete: Callable[[], None]
    confirm_ask: Callable[[str, bool], bool]
    exit: Callable[[int], None]
    stdin_isatty: Callable[[], bool] = lambda: sys.stdin.isatty()
    get_env: Callable[[str], str | None] = staticmethod(os.getenv)
    monotonic: Callable[[], float] = staticmethod(time.monotonic)


def run_start_session(*, config: StartSessionConfig, deps: StartSessionDeps) -> None:
    """Run the legacy interactive start flow.

    This wraps the original `handle_start` implementation in `adscan.py` while
    avoiding direct imports of `PentestShell` to prevent circular dependencies.
    """
    maybe_relaunch_into_venv(
        is_frozen=deps.is_frozen,
        is_venv=deps.is_venv,
        venv_path=config.venv_path,
        tools_install_dir=config.tools_install_dir,
        argv=deps.argv,
        script_path=deps.script_path,
        track_docs_link_shown=deps.track_docs_link_shown,
    )

    if deps.is_frozen:
        print_info_verbose(
            "Running as a compiled application. Skipping venv relaunch check."
        )

    # Enterprise license gate (same seam as `adscan ci`; no-op outside
    # Enterprise). Reports stay reachable through `adscan deliver` / `report`.
    from adscan_internal.cli.enterprise_license_gate import (
        LICENSE_BLOCKED_EXIT_CODE,
        ensure_license_allows_new_scan,
    )

    if not ensure_license_allows_new_scan("start"):
        deps.exit(LICENSE_BLOCKED_EXIT_CODE)
        return

    preflight_result = run_session_preflight(
        config=SessionPreflightConfig(
            command_name="start",
            docs_placement="start_preflight_failed",
            allow_unsafe_override=True,
        ),
        deps=SessionPreflightDeps(
            build_preflight_args=deps.build_preflight_args,
            handle_check=deps.handle_check,
            get_last_check_extra=deps.get_last_check_extra,
            track_docs_link_shown=deps.track_docs_link_shown,
            confirm_ask=deps.confirm_ask,
            exit=deps.exit,
            stdin_isatty=deps.stdin_isatty,
            get_env=deps.get_env,
        ),
    )
    preflight_ok = preflight_result.passed
    preflight_fix_attempted = preflight_result.fix_attempted
    preflight_overridden = preflight_result.overridden

    try:
        prepend_tools_to_path(tools_install_dir=config.tools_install_dir)

        from rich.text import Text
        from adscan_internal.rich_output import BRAND_COLORS, print_panel

        _accent = BRAND_COLORS["info"]
        welcome_text = Text.from_markup(
            "\n"
            f"[bold {_accent}]ADscan[/bold {_accent}]   [dim]·[/dim]   "
            "[bold]Active Directory attack surface, mapped end to end.[/bold]\n\n"
            "[dim]Posture detection  ·  graph collection  ·  attack-path analysis  ·  evidence-ready reports[/dim]\n",
            justify="center",
        )
        print_panel(
            welcome_text,
            title=f"[bold {_accent}]» ADscan[/bold {_accent}]",
            subtitle="[dim]initialising session...[/dim]",
            border_style=_accent,
            padding=(1, 2),
        )

        license_mode = deps.resolve_license_mode(config.requested_pro)
        shell = deps.create_shell(deps.console, license_mode)
        setattr(shell, "session_command_type", "start")

        if not _ensure_workspace_selected_for_start(shell):
            return

        # The --scope flags apply to the workspace opened at startup, after its
        # own recorded scope was loaded and after a confirmation summary, before
        # any scan step. Declining keeps the recorded scope.
        _apply_startup_asset_scope(shell, config.startup_args, deps.confirm_ask)

        shell.preflight_check_passed = bool(preflight_ok)
        shell.preflight_check_fix_attempted = bool(preflight_fix_attempted)
        shell.preflight_check_overridden = bool(preflight_overridden)

        from adscan_internal.cli.common import build_telemetry_context

        telemetry_context = build_telemetry_context(
            shell=shell, trigger="session_start"
        )

        telemetry.set_cli_telemetry(shell.telemetry, context=telemetry_context)

        session_properties: dict[str, object] = {
            "$set": {"installation_status": "installed"}
        }
        session_properties.update(
            build_lab_event_fields(shell=shell, include_slug=False)
        )
        session_properties["verbose_mode"] = config.verbose_mode
        session_properties["debug_mode"] = config.debug_mode
        session_properties["preflight_check_passed"] = bool(preflight_ok)
        session_properties["preflight_check_fix_attempted"] = bool(
            preflight_fix_attempted
        )
        session_properties["preflight_check_overridden"] = bool(preflight_overridden)
        telemetry.capture("session_start", properties=session_properties)

        shell._session_start_time = deps.monotonic()

        if should_show_workspace_getting_started(shell):
            deps.show_first_run_helper(deps.track_docs_link_shown)

        # --- Premium session header ---
        try:
            _start_domain = str(getattr(shell, "current_domain", "") or "")
            _start_dc = ""
            _start_user = ""
            _domains_data = getattr(shell, "domains_data", {}) or {}
            if _start_domain and isinstance(_domains_data, dict):
                _domain_info = _domains_data.get(_start_domain, {}) or {}
                _start_dc = str(_domain_info.get("pdc", "") or "")
                _start_user = str(_domain_info.get("username", "") or "")
            _start_cred = (
                f"{_start_user} / {_start_domain.upper()}"
                if _start_user and _start_domain
                else _start_user
            )
            print_session_header(
                SessionHeader(
                    workspace=str(getattr(shell, "current_workspace", "") or ""),
                    target_domain=_start_domain,
                    dc_ip=_start_dc,
                    credential_label=_start_cred,
                    scan_mode="start",
                )
            )
        except Exception:  # noqa: BLE001 - cosmetic header must never block start
            pass

        shell.run()
    except Exception as exc:  # noqa: BLE001 - preserve legacy catch-all behaviour
        telemetry.capture_exception(exc)
        print_error("An error occurred while running the shell.")
        print_exception(show_locals=False, exception=exc)
        raise


def _apply_startup_asset_scope(
    shell: Any, startup_args: Any, ask: Callable[[str, bool], bool]
) -> None:
    """Apply the ``--scope-*`` flags of ``adscan start`` to the opened workspace.

    Shows the summary and asks (narrowing defaults to Yes, widening to No);
    unattended it prints the same summary as lines and never prompts. A
    configuration error (an excluded domain controller) is printed, not fatal:
    the operator is in the shell and fixes it with the ``scope`` command.
    """
    from rich.markup import escape  # noqa: PLC0415

    from adscan_core.engagement_scope_cli import scope_error_line  # noqa: PLC0415
    from adscan_core.engagement_scope_model import ScopeSyntaxError  # noqa: PLC0415
    from adscan_internal.cli.asset_scope_cmd import (  # noqa: PLC0415
        apply_scope_request,
        resolve_scope_request,
        scope_configuration_errors,
    )

    try:
        request = resolve_scope_request(startup_args) if startup_args is not None else None
        apply_scope_request(shell, request, confirm=True, ask=ask)
    except ScopeSyntaxError as exc:
        print_error(escape(scope_error_line(exc)))
        return
    except Exception as exc:  # noqa: BLE001 - the shell still opens; the scope is shown by `scope`
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("The engagement scope could not be applied; check it with the scope command.")
        return
    for error in scope_configuration_errors(shell, domain=str(getattr(shell, "domain", "") or "")):
        print_error(escape(error))


def _ensure_workspace_selected_for_start(shell: Any) -> bool:
    """Require an active workspace before entering the interactive shell.

    Startup prompts are a special case: entering the shell without a workspace
    leads to partial failures later because many commands assume workspace
    persistence exists. If the user cancels the workspace picker, we keep them
    in a small startup loop where the only valid actions are retry, create, or
    exit the `start` flow cleanly.
    """

    shell.ensure_workspaces_dir()
    if getattr(shell, "current_workspace", None):
        return True

    while not getattr(shell, "current_workspace", None):
        shell.workspace_select()
        if getattr(shell, "current_workspace", None):
            return True

        print_panel(
            "[bold yellow]⚠[/bold yellow]  [bold]Active workspace required before entering the shell.[/bold]\n\n"
            "You cancelled the workspace selection prompt.\n\n"
            "[bold]Why a workspace matters:[/bold]\n"
            "    scan state, credentials, and artefacts are persisted there\n"
            "    domain sub-workspaces are created under it\n"
            "    continuing without one leads to partial failures later\n\n"
            "[dim]Pick an action below to continue cleanly.[/dim]",
            title="[bold]» Workspace Required[/bold]",
            border_style="yellow",
            padding=(1, 2),
        )

        action_options = [
            "Retry workspace selection",
            "Create a new workspace",
            "Exit ADscan start",
        ]
        action_idx = getattr(shell, "_questionary_select")(
            "Select how to continue:",
            action_options,
        )

        if action_idx == 0:
            continue

        if action_idx == 1:
            shell.workspace_create()
            if getattr(shell, "current_workspace", None):
                return True
            print_warning(
                "Workspace creation was cancelled. No shell session was started."
            )
            continue

        print_warning("Start cancelled before entering the interactive shell.")
        return False

    return True


def finalize_authenticated_scan_end(shell, verb: str) -> None:
    """Run the scan-end steps that close an authenticated scan: re-materialize the
    web-consumed attack-path snapshot, render the post-scan panels, reconcile the
    background jobs.

    The SINGLE owner of the closing so ``run_start_auth`` and the workspace-load
    resume offer cannot drift on it. The resume offer used to call the
    enumeration directly and skipped this entirely, so a resumed scan never
    re-materialized the attack-path snapshot and never rendered the "Scan
    complete" moment — the two paths now close through this one function.
    """
    # Re-materialize the web-consumed attack-path snapshot as a pure projection
    # of the reconciled graph BEFORE the loot card / web handoff, so a
    # compromised domain is never ingested as all-theoretical. Single
    # scan-finalization seam for both `adscan start` and `adscan ci`.
    from adscan_internal.cli.attack_path_execution import (
        rematerialize_attack_path_snapshots_at_scan_end,
    )

    # Order (founder decision 2026-11-20): settle the background cracks (an
    # unattended run waits for them) and apply what they recovered to the graph,
    # then let the scan-end reconciliation activate and execute the credentials
    # that complete a path, and ONLY THEN re-materialize the web-consumed
    # snapshot — so a password cracked near the end of the scan is in this scan's
    # listing and report, never the next one's.
    settle_and_apply_background_cracks(shell)
    reconcile_jobs_at_scan_end(shell)
    rematerialize_attack_path_snapshots_at_scan_end(shell)
    _emit_post_scan_panels(shell, verb)


def run_authenticated_enumeration_and_finalize(
    shell, domain: str, *, verb: str = "start_auth"
) -> None:
    """Run the authenticated enumeration of ``domain`` and then the scan-end steps.

    The single owner of "run the authenticated scan to its end" used by the
    workspace-load resume offer, so it closes through the SAME
    :func:`finalize_authenticated_scan_end` seam ``run_start_auth`` uses. The
    resume offer previously called ``do_enum_domain_auth`` directly and the
    scan-end steps (``run_start_auth`` runs them after the enumeration) never
    fired on that path.
    """
    shell.do_enum_domain_auth(domain)
    finalize_authenticated_scan_end(shell, verb)


def _emit_post_scan_panels(shell, verb: str) -> None:
    """Render the post-scan moment (exposure report, premium recap, first-scan flag).

    Ordering is deliberate and is the whole point of routing this through one
    seam. The exposure report is resolved FIRST (rendered automatically on an
    engagement, offered on a lab, skipped in PRO where the deliverable kit owns
    the CTA) so the recap that follows can point at the artifact instead of the
    raw technical JSON. The one-line lab offer is printed LAST, as a footnote to
    the result rather than a second surface competing with it.

    Threads ``shell`` into :func:`print_post_scan_suggestions` so it can build
    the premium end-of-scan recap (findings + headline attack path + outcome)
    from the live scan artifacts. Best-effort throughout: report rendering,
    panel rendering, or flag persistence failures must never propagate into the
    success path of a scan flow.
    """
    try:
        from adscan_internal.services.post_scan_report import run_post_scan_report

        run_post_scan_report(shell, verb)
    except Exception:  # noqa: BLE001 - the report must not break the success path
        pass
    try:
        from adscan_internal.cli.post_scan_suggestions import (
            print_post_scan_suggestions,
        )

        print_post_scan_suggestions(verb, shell=shell)
    except Exception:  # noqa: BLE001 - UX panel must not break the success path
        pass
    try:
        # What the scan policy kept from running, once, with the command that
        # turns each item back on. Silent when the policy skipped nothing.
        from adscan_internal.services.scan_policy_notice import (
            print_policy_skip_recap,
        )

        print_policy_skip_recap(shell)
    except Exception:  # noqa: BLE001 - the recap must not break the success path
        pass
    try:
        # Where the measured remediation plan comes from (CLI scans only; the
        # platform has its own Remediation page). Spec § 5.3.
        from adscan_internal.services.scan_headline_blocks import (
            print_remediation_plan_hint,
        )

        print_remediation_plan_hint()
    except Exception:  # noqa: BLE001 - the hint must not break the success path
        pass
    try:
        from adscan_internal.services.post_scan_report import (
            print_post_scan_report_offer,
        )

        print_post_scan_report_offer(shell)
    except Exception:  # noqa: BLE001 - a hint must not break the success path
        pass
    try:
        from adscan_internal.cli.first_run_panel import mark_first_scan_done

        mark_first_scan_done()
    except Exception:  # noqa: BLE001
        pass


def _operator_stop_resume_phase(shell: Any) -> str:
    """The human phase title a stopped scan resumes from, or ``""`` when none.

    Reads the persisted checkpoint for the scan's domain so the stop notice can
    name the exact phase a later Resume re-enters at. Never raises.
    """
    try:
        from adscan_internal.services import scan_progress as sp  # noqa: PLC0415

        domain = str(getattr(shell, "domain", "") or "").strip()
        if not domain:
            return ""
        record = sp.read_scan_progress(shell, domain)
        from adscan_core.scan_policy.settings import scan_phase_family  # noqa: PLC0415

        scan_type = str(record.get("scan_type") or scan_phase_family(shell))
        phase_id = sp.resume_phase_id(shell, domain, scan_type)
        if not phase_id:
            return ""
        from adscan_internal.services.scan_phases import get_phase  # noqa: PLC0415

        phase = get_phase(phase_id)
        return str(getattr(phase, "title", "") or phase_id)
    except Exception:  # noqa: BLE001 - a notice line must never break the stop
        return ""


def _print_operator_stopped_panel(shell: Any, *, command_name: str) -> None:
    """Report a scan the operator stopped from the Ctrl+C menu (or ``ci`` SIGINT)."""
    body_lines = [
        f"[bold yellow]■[/bold yellow]  [bold]{command_name} stopped by the operator.[/bold]",
        "",
        "Results collected before the stop are kept in the workspace, and the",
        "report declares what was not assessed.",
    ]
    preserved = _summarize_preserved_scan_state(shell)
    if preserved:
        body_lines.append("")
        body_lines.append("[bold]Kept:[/bold]")
        body_lines.extend(f"    [cyan]›[/cyan]  {line}" for line in preserved)
    resume_phase = _operator_stop_resume_phase(shell)
    if resume_phase:
        body_lines.extend(
            [
                "",
                f"This scan can be resumed later from [bold]{resume_phase}[/bold]: reopen",
                "this workspace and choose Resume. Everything collected is kept.",
            ]
        )
    body_lines.extend(
        [
            "",
            "[bold]What to do next:[/bold]",
            "    [cyan]›[/cyan]  run [bold]info[/bold] to review what was captured",
            f"    [cyan]›[/cyan]  re-run [bold]{command_name}[/bold] to continue on this workspace",
        ]
    )
    print_panel(
        "\n".join(body_lines),
        title="[bold]» Scan Stopped[/bold]",
        border_style="yellow",
        padding=(1, 2),
    )


#: Scan scopes opened by a scan entry point of this module. An entry nested in
#: one of these (``start_auth`` handing over to ``start_unauth``) leaves the
#: stopped-scan finalisation to the outer entry, which owns the scan.
_SCAN_ENTRY_KINDS = frozenset({"start_auth", "start_unauth"})


def _owns_nested_stop(outer_kind: str) -> bool:
    """Whether a scan entry nested in a scope of ``outer_kind`` finalises a stop.

    ``adscan ci`` opens one scope around its whole run (so a SIGINT in its
    preflight is a clean stop too) and runs ``start_auth`` / ``start_unauth``
    inside it. The outermost scope swallows the abort, so the nested entry never
    sees ``last_scan_aborted``; it finalises the stopped scan itself (outcome,
    summary, snapshot, the "Scan stopped" panel) and lets the abort reach ``ci``.
    """
    return bool(outer_kind) and outer_kind not in _SCAN_ENTRY_KINDS


def _nested_scan_stopped(outer_kind: str) -> bool:
    """A nested entry's scan ended with a stop pending that nothing raised."""
    return _owns_nested_stop(outer_kind) and scan_control().abort_requested()


def _finalize_operator_stopped_scan(shell: Any, verb: str) -> None:
    """Close a scan the operator stopped, the same way a finished one closes.

    The abort unwound through every ``finally`` (rollback, ledger) on its way
    here. What remains is what the natural end of the scan does: the outcome and
    the summary, the engagement timeline, the web snapshot and the background
    jobs. Each step is best-effort, so one failure never hides the others.
    """
    telemetry.capture("scan_stopped_by_operator", properties={"command": verb})
    steps: list[tuple[str, Any]] = [
        ("scan_outcome", lambda: emit_scan_outcome(shell, verb)),
        (
            "scan_summary",
            lambda: write_scan_summary(
                shell, verb, getattr(shell, "current_workspace_dir", None) or ""
            ),
        ),
        ("engagement_timeline", lambda: record_engagement_timeline_for_session(shell)),
    ]
    from adscan_internal.cli.attack_path_execution import (  # noqa: PLC0415
        rematerialize_attack_path_snapshots_at_scan_end,
    )

    # A stopped scan settles, drains and applies the background cracks and
    # reconciles before the snapshot, same order as a clean end (the settle's
    # wait is bounded by the same policy setting).
    steps.append(
        ("background_cracks", lambda: settle_and_apply_background_cracks(shell))
    )
    steps.append(("background_jobs", lambda: reconcile_jobs_at_scan_end(shell)))
    steps.append(
        ("attack_path_snapshot", lambda: rematerialize_attack_path_snapshots_at_scan_end(shell))
    )
    for name, step in steps:
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - finalisation is best-effort
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"[start] operator-stop finalisation step {name} failed")
    if hasattr(shell, "save_workspace_data"):
        try:
            shell.save_workspace_data()
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    _print_operator_stopped_panel(shell, command_name=verb)


def run_start_unauth(shell, args: str | None) -> None:
    """Start unauthenticated scan using the legacy PentestShell implementation.

    This helper mirrors :meth:`PentestShell.do_start_unauth` while keeping the
    orchestration logic in this module so that `adscan.py` can be slimmer.
    """
    while True:
        _reset_scan_launch_marker(shell)
        outer_kind = scan_control().scan_kind
        try:
            try:
                with operator_scan_scope(shell, "start_unauth") as control:
                    scan_ran = _run_start_unauth_impl(shell, args)
            except ScanAbortRequested:
                # Only reachable nested: the outermost scope swallows the abort.
                if _owns_nested_stop(outer_kind):
                    _finalize_operator_stopped_scan(shell, "start_unauth")
                raise
            if control.last_scan_aborted or _nested_scan_stopped(outer_kind):
                _finalize_operator_stopped_scan(shell, "start_unauth")
                return
            # Only render the post-scan "Scan complete" panel when a scan
            # actually ran. Early bails (no interface, invalid/missing target,
            # cancelled discovery, preflight abort) and delegation to
            # run_start_auth return False so we don't render a false completion.
            if scan_ran:
                # scan_outcome telemetry + scan_summary.json are written HERE,
                # once, for both unauth branches — never inside
                # ``_run_start_unauth_impl`` itself. Both branches only return
                # True (making scan_ran True) AFTER
                # ``shell.ask_for_unauth_scan(...)`` has already run to
                # completion, and that call is what can discover credentials
                # mid-scan and drive a full unauth->auth compromise
                # (Kerberoast/AS-REP roast -> crack -> DCSync). Writing the
                # summary any earlier captures pre-compromise state on a
                # domain that ends up fully owned. This mirrors the
                # already-correct auth seam, where ``add_credential`` (which
                # drives the same compromise pipeline synchronously) runs
                # before its own summary write in ``_run_start_auth_impl``.
                #
                # NOTE: the workspace-onboarding "scan started" marker
                # (``mark_workspace_start_scan_completed``) deliberately stays
                # inside ``_run_start_unauth_impl`` (its original position),
                # not here — it only needs to be set once a scan has
                # *launched*, has no ordering dependency on compromise, and
                # moving it into this wrapper would change the wrapper's
                # shell contract (it would then require a real ``shell`` with
                # a ``.variables`` dict, breaking callers/tests that drive
                # this wrapper with a minimal stand-in).
                emit_scan_outcome(shell, "start_unauth")
                write_scan_summary(
                    shell,
                    "start_unauth",
                    getattr(shell, "current_workspace_dir", None) or "",
                )
                # The engagement record a regulated client reconciles its own
                # alerts against. Written here, with the scan outcome, because
                # the clock each instant came from is resolved from in-scan
                # state a later renderer no longer has.
                record_engagement_timeline_for_session(shell)
                # Re-materialize the web-consumed attack-path snapshot as a pure
                # projection of the reconciled graph BEFORE the loot card / web
                # handoff, so a compromised domain is never ingested as
                # all-theoretical. Single scan-finalization seam for both
                # `adscan start` and `adscan ci` (ci routes through this).
                from adscan_internal.cli.attack_path_execution import (
                    rematerialize_attack_path_snapshots_at_scan_end,
                )

                # Same order as the authenticated close: settle + apply the
                # background cracks, reconcile (activate + execute), THEN the
                # snapshot. An unauthenticated scan's first credential is the
                # poisoning crack, so draining it before the snapshot is what
                # puts it in this scan's report.
                settle_and_apply_background_cracks(shell)
                reconcile_jobs_at_scan_end(shell)
                rematerialize_attack_path_snapshots_at_scan_end(shell)
                _emit_post_scan_panels(shell, "start_unauth")
            return
        except (EOFError, KeyboardInterrupt):
            action = _handle_start_wizard_interrupt(
                shell,
                command_name="start_unauth",
                switch_command="start_auth",
            )
            if action == "retry":
                continue
            if action == "switch":
                run_start_auth(shell, None)
            return


def _run_start_auth_impl(shell, args: str | None) -> bool:
    """Start authenticated scan using the legacy PentestShell implementation.

    This helper mirrors :meth:`PentestShell.do_start_auth` while also supporting
    a guided interactive mode when the user runs `start_auth` without arguments.

    Returns:
        ``True`` only when an authenticated scan actually started in this call
        (the credential/enumeration path ran). ``False`` on every early bail
        before a scan runs (missing type, cancelled creds, invalid
        target, preflight/DNS abort) and when the flow delegates to
        :func:`run_start_unauth` (which emits its own post-scan panel). The
        caller uses this to gate the post-scan "Scan complete" panel.
    """
    # Interactive configuration prompts
    if not shell._prompt_type_if_missing():
        return False

    # No interface prompt here: only broadcast poisoning needs a named NIC, so the
    # question is asked where poisoning is decided (maybe_launch_poisoning_job).

    if not shell._prompt_auto_if_missing():
        return False

    # Once-ever operator-role question, at the first interactive scan (before the
    # heavy work). Feeds the didactic emphasis + the commercial CTA lane; silent
    # and non-blocking in CI / offline / telemetry-off.
    _maybe_ask_operator_role_at_startup(shell)

    # Smart-resume front door — when this workspace already holds results for one
    # or more scanned domains and the operator ran ``start_auth`` with NO positional
    # args interactively, offer a single clean selector: continue an initialized
    # domain (reuse the stored credential, zero preamble) or scan a new one. Gated
    # strictly on ``is_non_interactive`` + no args so ``adscan ci`` (args-mode auth)
    # is byte-identical and never engages the front door.
    from adscan_internal.interaction import is_non_interactive

    if not (args or "").strip() and not is_non_interactive(shell):
        from adscan_internal.cli.start_resume_frontdoor import (
            NEW_SCAN,
            detect_resumable_domains,
            prompt_credential_reuse,
            prompt_frontdoor_choice,
        )

        resumable = detect_resumable_domains(shell)
        if resumable:
            choice = prompt_frontdoor_choice(shell, resumable)
            if choice != NEW_SCAN:
                selected = choice.domain
                # Warm the cracking benchmark on the continue paths too (the
                # normal call below is skipped when we return early here).
                warm_benchmark_async(shell)
                if choice.mode == "continue":
                    # Primary one-click resume (the collapse): reuse the stored
                    # credential (no credential re-prompt) AND predecide RESUME so
                    # ``_run_enum_domain_auth`` skips BOTH the workspace-action
                    # panel and the phase-scope prompt — a single front-door
                    # prompt, nothing else. This reuses the exact one-shot flag the
                    # reload-offer collapse already established; the consumer reads
                    # and clears it, so a later direct enum_domain_auth / start_auth
                    # in the same session still gets the genuine four-action panel.
                    # No extra bind is issued, so this is badPwdCount-safe.
                    from adscan_internal.cli.workspace_resume_panel import (
                        WorkspaceAction,
                    )

                    finalize_domain_context(
                        shell,
                        domain=selected.domain,
                        pdc_ip=selected.pdc,
                        interactive=True,
                        make_active=True,
                    )
                    try:
                        shell._resume_action_predecided = WorkspaceAction.RESUME
                    except Exception:  # noqa: BLE001 - a set failure just re-shows the panel
                        pass
                    shell.do_enum_domain_auth(selected.domain)
                    return True

                # choice.mode == "other": deliberate opt-in to the full
                # alternative surface. Reproduce today's flow exactly — offer
                # reuse vs a different credential — and NEVER predecide RESUME, so
                # the genuine four-action panel (Resume / Refresh / Replay /
                # Inspect) renders unchanged.
                cred = prompt_credential_reuse(shell, selected)
                if cred == "reuse":
                    # Reuse the stored credential and hand off WITHOUT the flag so
                    # the workspace-action panel + phase-scope prompt both render.
                    finalize_domain_context(
                        shell,
                        domain=selected.domain,
                        pdc_ip=selected.pdc,
                        interactive=True,
                        make_active=True,
                    )
                    shell.do_enum_domain_auth(selected.domain)
                    return True
                # "Use a different credential": pre-seed the stored domain + pdc
                # and run the normal machinery so the UNVERIFIED credential is
                # live-verified before a fresh authenticated pass.
                username, password = cred
                finalize_domain_context(
                    shell,
                    domain=selected.domain,
                    pdc_ip=selected.pdc,
                    interactive=True,
                    make_active=True,
                )
                return _start_auth_with_params(
                    shell,
                    domain=selected.domain,
                    pdc_ip=selected.pdc,
                    username=username,
                    password=password,
                )
            # choice == NEW_SCAN: fall through to today's full flow, unchanged.

    # Ask if user wants to clean workspace before starting scan (only if needed)
    _prompt_workspace_cleanup(shell)
    _sweep_expired_downloaded_files(shell)

    # Warm the cracking hardware benchmark early + non-blocking (daemon thread,
    # idempotent) so the effort selector / auto-crack has real time estimates by
    # the time the scan reaches the crack step. No-op when already cached-fresh.
    warm_benchmark_async(shell)

    from adscan_internal.cli.repl_args import ReplArgumentParser, parse_command_args

    args_list = (args or "").strip().split() if args else []
    namespace = None
    if args_list:
        usage = (
            "start_auth <domain> <pdc_ip> <username> <password_or_hash>  |  "
            "start_auth -d <domain> --dc-ip <pdc_ip> -u <username> -p <password_or_hash>"
        )
        if len(args_list) == 4:
            namespace = argparse.Namespace(
                domain=args_list[0],
                dc_ip=args_list[1],
                username=args_list[2],
                password=args_list[3],
            )
        else:
            flag_parser = ReplArgumentParser(prog="start_auth", add_help=False)
            flag_parser.add_argument("-d", "--domain", required=True)
            flag_parser.add_argument("--dc-ip", dest="dc_ip", required=True)
            flag_parser.add_argument("-u", "--username", required=True)
            flag_parser.add_argument("-p", "--password", required=True)
            namespace = parse_command_args(
                tokens_source=args,
                legacy_field_order=("domain", "dc_ip", "username", "password"),
                parser=flag_parser,
                usage=usage,
            )

        if namespace is None:
            if not sys.stdin.isatty():
                print_error(
                    "You must provide: <domain> <pdc_ip> <username> <password_or_hash>."
                )
                print_info(f"Usage: {usage}")
                return False
            # Interactive recovery for partial/mistyped args.
            print_warning(
                "Arguments were incomplete/invalid. Switching to guided setup..."
            )
        else:
            domain, pdc_ip, username, password = (
                namespace.domain,
                namespace.dc_ip,
                namespace.username,
                namespace.password,
            )
            decision = preflight_domain_pdc(
                shell,
                domain=domain,
                candidate_ip=pdc_ip,
                interactive=bool(sys.stdin.isatty()),
                mode_label="auth",
            )
            if decision.action == "use" and decision.pdc_ip:
                persist_pdc_preflight_result(shell, decision)
                domain = decision.domain
                pdc_ip = decision.pdc_ip
            elif decision.action in {"reenter", "fallback"} and sys.stdin.isatty():
                print_panel(
                    "[bold yellow]⚠[/bold yellow]  [bold]Could not validate the provided domain/DC target.[/bold]\n\n"
                    "Switching to guided target selection so the correct DC/PDC is locked.",
                    title="[bold]» Target Validation[/bold]",
                    border_style="yellow",
                    padding=(1, 2),
                )
                context = _domain_context_wizard_for_auth(
                    shell, credential=(username, password)
                ).context
                if context is None:
                    print_error(
                        "A valid DC/PDC target is required for authenticated scanning."
                    )
                    return False
                domain, pdc_ip = context
            finalize_domain_context(
                shell,
                domain=domain,
                pdc_ip=pdc_ip,
                interactive=bool(sys.stdin.isatty()),
                make_active=True,
            )
            return _start_auth_with_params(
                shell,
                domain=domain,
                pdc_ip=pdc_ip,
                username=username,
                password=password,
            )

    if not sys.stdin.isatty():
        print_error("Interactive input is not available.")
        print_info("Usage: start_auth <domain> <pdc_ip> <username> <password_or_hash>")
        return False

    creds = _prompt_auth_credentials_interactive(shell)
    if creds is None:
        # Cancelled the credential entry (no credentials on hand). Do not
        # dead-end the operator: offer the unauthenticated scan, which discovers
        # the domain and can surface a first credential on its own. Guarded on
        # interactivity so a non-interactive session never blocks on the offer.
        if not is_non_interactive(shell) and _prompt_events.ask_as("start.run_start_auth_impl.no_credentials_entered_switch", confirm_ask)(
            "No credentials entered. Switch to start_unauth to discover the domain first?",
            default=False,
        ):
            # run_start_unauth emits its own post-scan panel; do not emit another.
            run_start_unauth(shell, None)
        return False
    username, password = creds

    print_panel(
        "[bold]Now we need a target so those credentials can be validated.[/bold]\n\n"
        "Provide whatever you hold and ADscan will validate it live:\n"
        "    [cyan]›[/cyan]  domain FQDN\n"
        "    [cyan]›[/cyan]  DC or PDC IP\n"
        "    [cyan]›[/cyan]  DC hostname (FQDN)\n",
        title="[bold]» Target Context[/bold]",
        border_style="blue",
        padding=(1, 2),
    )

    from rich.prompt import Confirm
    from rich.text import Text

    while True:
        context = _domain_context_wizard_for_auth(
            shell, credential=(username, password)
        ).context
        if context is not None:
            domain, pdc_ip = context
            finalize_domain_context(
                shell,
                domain=domain,
                pdc_ip=pdc_ip,
                interactive=True,
                make_active=True,
            )
            return _start_auth_with_params(
                shell,
                domain=domain,
                pdc_ip=pdc_ip,
                username=username,
                password=password,
            )

        print_panel(
            "[bold yellow]⚠[/bold yellow]  [bold]Authenticated scanning needs a reachable DC/PDC.[/bold]\n\n"
            "If you do not know the domain and a reachable DC IP, switch to\n"
            "[bold yellow]start_unauth[/bold yellow] to discover the domain first.",
            title="[bold]» Missing Target Information[/bold]",
            border_style="yellow",
            padding=(1, 2),
        )
        if _prompt_events.ask_as("start.run_start_auth_impl.switch_start_unauth_instead", Confirm.ask)(
            Text("Switch to start_unauth instead?", style="cyan"),
            default=False,
        ):
            # Delegated: run_start_unauth emits its own post-scan panel, so this
            # call must not also emit one.
            run_start_unauth(shell, None)
            return False
        if not _prompt_events.ask_as("start.run_start_auth_impl.try_entering_target_context", Confirm.ask)(
            Text("Try entering the target context again?", style="cyan"), default=True
        ):
            return False


def _prompt_auth_credentials_interactive(shell: Any) -> tuple[str, str] | None:
    """Prompt for username + password/hash for an authenticated scan.

    Empty input is an explicit CANCEL: an operator who chose an authenticated
    scan but has no credentials on hand leaves the prompt cleanly (the caller
    then offers ``start_unauth``) instead of being trapped in an endless
    "cannot be empty, try again" loop. A wrong-but-non-empty entry can still be
    re-entered a couple of times via the confirm step.

    Non-interactive sessions (``adscan ci`` / the web PoV worker) never block on
    this prompt — Docker keeps a TTY under ``-it`` so a raw prompt would hang
    forever, so they cancel immediately and let the caller fall back to an
    args-driven or unauthenticated path.

    Returns:
        (username, password_or_hash) or None if cancelled.
    """
    from adscan_internal.interaction import is_non_interactive
    from rich.text import Text

    if is_non_interactive(shell):
        print_info_debug(
            "start_auth: non-interactive session; cancelling credential prompt "
            "(caller falls back to start_unauth / args-driven auth)."
        )
        return None

    print_panel(
        "[bold]Domain credentials power the authenticated scan.[/bold]\n\n"
        "No credentials on hand? Leave the username blank to cancel and switch "
        "to [bold yellow]start_unauth[/bold yellow] instead.\n\n"
        "[dim]Accepted formats:[/dim]\n"
        "    [cyan]›[/cyan]  cleartext password\n"
        "    [cyan]›[/cyan]  NTLM hash in [yellow]LM:NT[/yellow] form\n"
        "    [cyan]›[/cyan]  AES key (for Kerberos-only environments)",
        title="[bold]» Credentials[/bold]",
        border_style="cyan",
        padding=(1, 2),
    )

    # A small retry allowance covers the "not these creds, re-enter" path only.
    # Empty input is never a retry — it always cancels (returns None).
    for _attempt in range(3):
        username = _prompt_events.ask_as("start.prompt_auth_credentials_interactive.enter_username_blank_cancel", prompt_ask)(
            Text("Enter the username (blank to cancel)", style="cyan"), default=""
        ).strip()
        if not username:
            print_info("No username entered — cancelling credential entry.")
            return None

        password = _prompt_events.ask_as("start.prompt_auth_credentials_interactive.enter_password_ntlm_hash", prompt_ask)(
            Text(
                "Enter the password or NTLM hash (input hidden, blank to cancel)",
                style="cyan",
            ),
            default="",
            # Masked on screen; the answer is mark_sensitive'd in telemetry by
            # the prompt helper (password_mode).
            password=True,
        ).strip()
        if not password:
            print_info("No password/hash entered — cancelling credential entry.")
            return None

        cred_type = "NTLM hash" if shell.is_hash(password) else "Password"
        print_panel(
            "[bold green]✓[/bold green]  [bold]Credentials captured. Confirm before validation.[/bold]\n\n"
            f"  Username   {mark_sensitive(username, 'user')}\n"
            f"  Type       {cred_type}\n\n"
            "[dim]Credentials will be verified live against the target domain.[/dim]",
            title="[bold]» Confirm Credentials[/bold]",
            border_style="green",
            padding=(1, 2),
        )

        if _prompt_events.ask_as("start.prompt_auth_credentials_interactive.proceed_credentials", confirm_ask)("Proceed with these credentials?", default=True):
            return username, password

        if not _prompt_events.ask_as("start.prompt_auth_credentials_interactive.re_enter_credentials", confirm_ask)("Re-enter credentials?", default=True):
            return None

    return None


def _maybe_apply_domain_inference(shell: Any, domain: str | None) -> None:
    """Apply domain-based lab/workspace inference to the shell when context is missing.

    Runs inference from the domain name and populates shell attributes
    (``type``, ``lab_provider``, ``lab_name``, ``lab_name_whitelisted``) only
    when they are not already explicitly set.  After updating the shell it
    persists the new values via ``save_workspace_data`` so subsequent sessions
    on the same workspace inherit the inferred context.

    This function is best-effort: any exception during inference or persistence
    is silently swallowed so that it can never block a scan.

    Args:
        shell: The PentestShell instance (or any compatible object).
        domain: Fully qualified domain name being scanned.  Inference is
            skipped when this is ``None`` or empty.
    """
    if not domain:
        print_info_debug("[domain_inference] skip: domain is empty")
        return

    # Lab attribution runs regardless of the scan policy. It names the lab
    # provider and lab only (telemetry, wording); it never chooses or changes the
    # policy, which alone decides how the scan behaves. Skipping it under a
    # policy for a real environment left a lab run indistinguishable from a real
    # customer engagement in the telemetry review queue.
    marked_domain = mark_sensitive(domain, "domain")
    explicit_context_locked = _has_explicit_lab_context(shell)
    current_provider: str | None = (
        getattr(shell, "lab_provider", None) if explicit_context_locked else None
    )
    current_lab: str | None = (
        getattr(shell, "lab_name", None) if explicit_context_locked else None
    )

    # Explicitly selected provider+lab: nothing to infer.
    if current_provider and current_lab:
        print_info_debug(
            f"[domain_inference] skip for {marked_domain}: "
            f"context already set (provider={current_provider} lab={current_lab})"
        )
        return

    try:
        from adscan_core.domain_inference import (
            InferenceSource,
            infer_from_ctf_context,
        )

        result = infer_from_ctf_context(
            domain,
            workspace_name=getattr(shell, "current_workspace", None),
            pdc_hostname=getattr(shell, "pdc_hostname", None),
            current_lab_provider=current_provider,
            current_lab_name=current_lab,
        )
    except Exception as exc:  # noqa: BLE001
        print_info_debug(f"[domain_inference] error for {marked_domain}: {exc}")
        return

    if result.source is InferenceSource.DEFAULT:
        # No confident signal: no lab is named. The scan policy, not this
        # inference, decides how the scan behaves.
        print_info_debug(
            f"[domain_inference] default fallback for {marked_domain}: "
            f"no TLD/GOAD/name/pdc/sld match"
        )
        return

    if not _apply_lab_inference_result_to_shell(shell, result):
        print_info_debug(
            f"[domain_inference] skipped weaker result for {marked_domain}: "
            f"source={result.source.value} confidence={result.confidence:.2f}"
        )
        return

    print_info_debug(
        f"[domain_inference] {result.source.value} matched for {marked_domain}: "
        f"provider={getattr(shell, 'lab_provider', None)} "
        f"lab={getattr(shell, 'lab_name', None)} "
        f"whitelisted={getattr(shell, 'lab_name_whitelisted', None)} "
        f"confidence={result.confidence:.2f}"
    )

    # Persist updated lab context to workspace variables (best-effort).
    if hasattr(shell, "save_workspace_data"):
        try:
            shell.save_workspace_data()
        except Exception:  # noqa: BLE001
            pass


def _maybe_upgrade_inference_from_pdc(shell: Any, domain: str | None) -> None:
    """Upgrade lab inference metadata once PDC hostname is known.

    ``_maybe_apply_domain_inference`` fires at scan-start, before
    ``dns_find_dcs`` has resolved the PDC hostname.  This function is called
    *after* ``shell.pdc_hostname`` is populated so that
    ``infer_from_pdc_hostname`` can run with real data.

    Behaviour:
    * Explicit user-selected context is preserved.
    * Inferred context may be upgraded when the PDC-based result is stronger
      than the current inferred result.
    * Best-effort: any exception is silently swallowed so the scan is never
      interrupted.

    Args:
        shell: The PentestShell instance.
        domain: Fully qualified domain name being scanned.
    """
    if not domain:
        return
    if policy_settings.policy_environment(shell) == "real":
        return

    pdc_hostname: str | None = getattr(shell, "pdc_hostname", None)
    if not pdc_hostname:
        return

    try:
        from adscan_core.domain_inference import (  # noqa: PLC0415
            InferenceSource,
            infer_from_ctf_context,
        )

        explicit_context_locked = _has_explicit_lab_context(shell)

        result = infer_from_ctf_context(
            domain,
            workspace_name=getattr(shell, "current_workspace", None),
            pdc_hostname=pdc_hostname,
            current_lab_provider=(
                getattr(shell, "lab_provider", None)
                if explicit_context_locked
                else None
            ),
            current_lab_name=(
                getattr(shell, "lab_name", None) if explicit_context_locked else None
            ),
        )
        if result.source is InferenceSource.DEFAULT:
            return

        if not _apply_lab_inference_result_to_shell(shell, result):
            return
        print_info_debug(
            f"[domain_inference] pdc_hostname update: "
            f"source={result.source.value} confidence={result.confidence:.2f} "
            f"pdc_hostname={mark_sensitive(pdc_hostname, 'hostname')}"
        )
        if hasattr(shell, "save_workspace_data"):
            try:
                shell.save_workspace_data()
            except Exception:  # noqa: BLE001
                pass

    except Exception:  # noqa: BLE001
        pass


def _start_auth_with_params(
    shell: Any,
    *,
    domain: str,
    pdc_ip: str,
    username: str,
    password: str,
) -> bool:
    """Run the authenticated scan flow for validated parameters.

    Returns:
        ``True`` when the authenticated scan started (credential added and
        enumeration kicked off); ``False`` when it bailed before scanning
        (network preflight failed, DNS resolution failed).
    """
    _maybe_apply_domain_inference(shell, domain)
    # The operator supplied this credential for the scan: they vouch for it, so
    # it may read the directory before the engagement scope can place it. An
    # account the scope already excludes is a configuration error, stated here
    # before anything is sent.
    from adscan_internal.services.engagement_scope_principals import (  # noqa: PLC0415
        note_operator_credential,
        scan_credential_scope_error,
    )

    credential_error = scan_credential_scope_error(shell, domain=domain, username=username)
    if credential_error:
        from rich.markup import escape  # noqa: PLC0415

        print_error(escape(credential_error))
        return False
    # The cleanup account is never a scan credential, interactive or unattended.
    from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
        is_reserved_cleanup_principal,
        operator_credential_reserved_error,
    )

    if is_reserved_cleanup_principal(shell, domain, username):
        print_error(operator_credential_reserved_error(username))
        return False
    note_operator_credential(shell, domain=domain, username=username)
    interactive_mode = bool(sys.stdin.isatty())
    if not _run_start_network_preflight(
        shell,
        mode_label="start_auth",
        interface=getattr(shell, "interface", None),
        interactive=interactive_mode,
        target_ip=pdc_ip,
        require_dc_ports=True,
        domain=domain,
    ):
        return False

    # Scan policy: after the DC and the credential, before the scan starts.
    from adscan_internal.cli.scan_policy_selector import (
        choose_scan_policy_for_start,
        scan_policy_header_value,
    )

    if not choose_scan_policy_for_start(shell).proceed:
        return False

    # Professional scan initialization header
    from adscan_internal import print_operation_header

    cred_type = "Hash" if shell.is_hash(password) else "Password"
    print_operation_header(
        "Starting Authenticated Scan",
        details={
            "Scan Type": "Authenticated",
            "Workspace Type": shell.type.upper() if shell.type else "N/A",
            "Domain": domain,
            "PDC IP": pdc_ip,
            "Username": username,
            "Credential Type": cred_type,
            "Scan Policy": scan_policy_header_value(shell),
            "Auto Mode": "Enabled" if shell.auto else "Disabled",
            "Interface": shell.interface or "per-target route",
        },
        icon="🔐",
    )

    if not shell.do_check_dns(domain, pdc_ip):
        return False

    # Enterprise environment count — before the credential is used against the
    # domain. The authenticated enumeration seam re-checks (cheap memo hit, or
    # an upgrade of a provisional identity).
    if not ensure_environment_admitted(shell, domain, dc_ip=pdc_ip, phase=PHASE_UNAUTH):
        return False

    _offer_cleanup_account(shell, domain)

    # Offer broadcast poisoning as a background job HERE — after the domain
    # subworkspace + DNS are ready, and BEFORE ``add_credential`` below (which
    # runs the whole authenticated scan: posture -> trust enum -> every phase,
    # blocking until done). Launching here mirrors the start_unauth seam so the
    # listener captures DURING the authenticated scan, not after it (the old call
    # site fired only once the scan had already finished). Consent-gated,
    # idempotent by interface (kind="poisoning", scope="poisoning@<iface>"): the
    # trust-enum loop that later creates sibling-domain subworkspaces on the SAME
    # interface hits ``find_active`` and no-ops, so this never re-prompts. In auth
    # scans the value is harvesting ADDITIONAL credentials off the segment while
    # the scan runs — broadening the compromise at zero extra operator effort.
    maybe_launch_poisoning_job(shell, domain, getattr(shell, "interface", None))

    # Setup is over; from here on an interrupt is a partial scan, not a
    # cancelled wizard.
    mark_scan_launched(shell)

    shell.scan_mode = "auth"
    shell.domain_validated_cred_counts = {}
    shell.scan_start_time = time.monotonic()

    # Reset scan-level metrics for case studies
    # Note: Attack path metrics are computed from attack_graph.json at scan completion
    shell._scan_first_credential_time = None
    shell._scan_compromise_time = None
    mark_session_compromise_evaluable(shell)

    properties = {
        "type": shell.type,
        "interface": shell.interface,
        "auto": shell.auto,
    }
    properties.update(build_lab_event_fields(shell=shell, include_slug=True))
    properties["preflight_check_passed"] = bool(shell.preflight_check_passed)
    properties["preflight_check_fix_attempted"] = bool(
        shell.preflight_check_fix_attempted
    )
    properties["preflight_check_overridden"] = bool(shell.preflight_check_overridden)

    if shell.current_workspace:
        import hashlib
        from adscan_internal.telemetry import TELEMETRY_ID

        workspace_unique_id = f"{TELEMETRY_ID}:{shell.current_workspace}"
        properties["workspace_id_hash"] = hashlib.sha256(
            workspace_unique_id.encode()
        ).hexdigest()[:12]

    telemetry.capture("start_auth", properties)
    print_info_debug(
        "[start_auth] verified input context prepared; authenticated enumeration "
        f"will be forced after credential validation for domain "
        f"{mark_sensitive(domain, 'domain')}"
    )
    emit_phase("credential_setup")
    print_info_verbose(
        f"Adding credential for domain {mark_sensitive(domain, 'domain')} "
        f"with PDC IP {mark_sensitive(pdc_ip, 'ip')}"
    )
    # NOTE: posture probe is intentionally NOT triggered here. Running it
    # before ``shell.add_credential`` would (a) execute auth probes against
    # an unverified credential, risking false-positive auth-rejection
    # signals, and (b) render the probe UX before the workspace for the
    # domain is even initialized. The canonical convergence point is the
    # PEP ``ensure_posture_fresh()`` invoked at the top of
    # ``do_enum_authenticated`` (adscan.py), which fires AFTER credential
    # verification, AFTER workspace creation, AFTER Kerberos TGT, and
    # BEFORE trust enumeration. ``shell.add_credential`` triggers that
    # flow, so the probe still runs; just at the right moment.
    shell.add_credential(
        domain,
        username,
        password,
        pdc_ip=pdc_ip,
        force_authenticated_enumeration=True,
        # Consolidation: the workspace-resume panel (_run_enum_domain_auth) is now
        # the single decision surface for an already-initialized domain. Panel 1
        # (rerun-full vs privs-only) is removed; a genuinely-new domain has no
        # prior graph so the resume panel auto-resolves to REFRESH (no prompt),
        # identical to today's first run.
        prompt_when_already_authenticated=False,
        # This is the scan's own STARTING credential (the INPUT to the
        # authenticated scan), not a credential compromised during it. Tag its
        # provenance ``authenticated_scan`` so the compromise SSOT excludes it
        # from counters / panel / telemetry / PostHog (it stays a fully owned
        # principal for attack-path discovery) — see
        # session_compromise_state_service.NON_COMPROMISE_ORIGINS.
        mark_user_compromised=False,
        credential_origin="authenticated_scan",
    )
    mark_workspace_start_scan_completed(shell, "start_auth")
    emit_scan_outcome(shell, "start_auth")
    write_scan_summary(shell, "start_auth", shell.current_workspace_dir or "")
    record_engagement_timeline_for_session(shell)
    if hasattr(shell, "save_workspace_data"):
        try:
            shell.save_workspace_data()
        except Exception:  # noqa: BLE001 - onboarding persistence is best effort
            pass
    return True


def run_start_auth(shell, args: str | None) -> None:
    """Start authenticated scan using the legacy PentestShell implementation.

    This helper mirrors :meth:`PentestShell.do_start_auth` while also supporting
    a guided interactive mode when the user runs `start_auth` without arguments.
    """
    while True:
        _reset_scan_launch_marker(shell)
        outer_kind = scan_control().scan_kind
        try:
            try:
                with operator_scan_scope(shell, "start_auth") as control:
                    scan_ran = _run_start_auth_impl(shell, args)
            except ScanAbortRequested:
                # Only reachable nested: the outermost scope swallows the abort.
                if _owns_nested_stop(outer_kind):
                    _finalize_operator_stopped_scan(shell, "start_auth")
                raise
            if control.last_scan_aborted or _nested_scan_stopped(outer_kind):
                _finalize_operator_stopped_scan(shell, "start_auth")
                return
            # Only render the post-scan "Scan complete" panel when a scan
            # actually ran. Early bails (no interface, cancelled creds, invalid
            # target, preflight/DNS abort) and delegation to run_start_unauth
            # return False so we don't render a false completion.
            if scan_ran:
                # The scan-end steps (snapshot re-materialisation + post-scan
                # panels + job reconcile) are owned by the single seam the resume
                # offer also closes through, so the two paths cannot drift.
                finalize_authenticated_scan_end(shell, "start_auth")
            return
        except (EOFError, KeyboardInterrupt):
            action = _handle_start_wizard_interrupt(
                shell,
                command_name="start_auth",
                switch_command="start_unauth",
            )
            if action == "retry":
                continue
            if action == "switch":
                run_start_unauth(shell, None)
            return
