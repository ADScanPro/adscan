"""Enumeration orchestration helpers extracted from adscan.py.

Thin module that centralizes enum-related prompts and flows to keep the
main CLI entrypoint slim. All functions expect the main application
instance (`self`) as first argument.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.scan_policy import settings as policy_settings

import os

from rich.prompt import Prompt
from rich.table import Table

from adscan_internal import telemetry
from adscan_internal.reporting_compat import handle_optional_report_service_exception
from adscan_internal.rich_output import (
    BRAND_COLORS,
    print_info,
    print_info_list,
    print_info_verbose,
    print_panel,
    print_panel_with_table,
    print_success,
    print_warning,
    print_error,
    print_exception,
    confirm_operation,
    mark_sensitive,
    ScanProgressTracker,
)
from adscan_core.rich_output_collection import (
    SessionHeader,
    SessionLootCard,
    print_session_header,
    print_session_loot_card,
)


def ask_for_enum_shares(self, domain: str, username: str, password: str) -> None:
    """Prompt user to enumerate SMB shares with authenticated access.

    Consent seam of ``module:new_credential.share_access`` (re-running the share
    collection as this account; it also needs ``module:domain_collection.shares``).
    Off: nothing is asked and nothing is sent. The default is yes only under a
    scan policy in force, so an unattended run maps shares only when the policy
    turns the check on.
    """
    from adscan_internal.services.scan_phases import (  # noqa: PLC0415
        NEW_CREDENTIAL_SHARE_ACCESS_CHECK_ID,
    )
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        gate_check_runner,
        policy_active,
    )

    if not gate_check_runner(self, NEW_CREDENTIAL_SHARE_ACCESS_CHECK_ID):
        return
    pdc = self.domains_data.get(domain, {}).get("pdc", "N/A")

    if _prompt_events.ask_as("enum.enum_shares", confirm_operation)(
        operation_name="Authenticated Share Enumeration",
        description="Enumerates all accessible SMB shares and their permissions for the authenticated user",
        context={
            "Domain": domain,
            "PDC": pdc,
            "Username": username,
            "Credential Type": "Hash" if self.is_hash(password) else "Password",
        },
        default=policy_active(self),
        icon="📁",
    ):
        self.smb_auth_shares(domain, username, password)


def ask_for_found_credentials(self, domain: str) -> None:
    """Prompt to register found credentials for a given domain."""
    user = _prompt_events.ask_as("enum.found_credentials.enter_user_have_found", Prompt.ask)("Enter the user for which you have found credentials")
    passwd = _prompt_events.ask_as("enum.found_credentials.enter_possible_password_user", Prompt.ask)("Enter the possible password for the user", password=True)
    if user != "n" and passwd != "n":
        self.update_domain_data(domain, username=user, password=passwd)
        # Operator manually supplied this credential — a self-introduced
        # (non-compromise) origin, excluded from the compromised-credential
        # counters via NON_COMPROMISE_ORIGINS.
        self.add_credential(domain, user, passwd, credential_origin="user_provided")


def ask_for_enum_trusts(self, domain: str) -> None:
    """Prompt user to perform domain trust enumeration."""
    self.do_enum_trusts(domain)


def ask_for_enum_domain_auth(self, domain: str) -> None:
    """Prompt user to perform authenticated domain enumeration (graph collection)."""
    self.do_sync_clock_with_pdc(domain)
    if self.auto:
        self.do_enum_domain_auth(domain)
    else:
        pdc = self.domains_data.get(domain, {}).get("pdc", "N/A")
        from adscan_internal.cli.common import (
            resolve_effective_username_for_domain,
        )

        username = resolve_effective_username_for_domain(self, domain)

        if _prompt_events.ask_as("enum.enum_domain_auth", confirm_operation)(
            operation_name="Authenticated Domain Enumeration",
            description="Performs domain intelligence collection and comprehensive domain analysis",
            context={
                "Domain": domain,
                "PDC": pdc,
                "Username": username,
                "Collection": "Domain Intelligence (All objects, ACLs, Sessions)",
                "Phase": "Primary reconnaissance",
            },
            default=True,
            icon="🔬",
            show_panel=True,
        ):
            self.do_enum_domain_auth(domain)


def ask_for_enum_configs(self, domain: str) -> None:
    """Prompt for configuration enumeration."""
    if self.auto:
        do_enum_configs(self, domain)
    else:
        pdc = self.domains_data.get(domain, {}).get("pdc", "N/A")
        from adscan_internal.cli.common import (
            resolve_effective_username_for_domain,
        )

        username = resolve_effective_username_for_domain(self, domain)
        if _prompt_events.ask_as("enum.enum_configs", confirm_operation)(
            operation_name="Configuration Enumeration",
            description=(
                "Audits domain configuration: relay posture, password policies, "
                "obsolete OS, LDAP signing, SMBv1 exposure, and privileged-identity sprawl"
            ),
            context={
                "Domain": domain,
                "PDC": pdc,
                "Username": username,
                "Steps": "12 checks",
            },
            default=True,
            icon="⚙",
            show_panel=True,
        ):
            do_enum_configs(self, domain)


def do_enum_configs(self, domain: str) -> None:
    """Performs configuration enumeration for the domain."""

    from adscan_internal.cli.common import resolve_effective_username_for_domain

    username = resolve_effective_username_for_domain(self, domain)
    pdc = self.domains_data.get(domain, {}).get("pdc", "N/A")

    # --- Premium session header ---
    try:
        _en_domain = str(domain or "")
        _en_dc = str(pdc or "") if pdc and pdc != "N/A" else ""
        _en_user = str(username or "") if username and username != "N/A" else ""
        _en_cred = (
            f"{_en_user} / {_en_domain.upper()}"
            if _en_user and _en_domain
            else _en_user
        )
        print_session_header(
            SessionHeader(
                workspace=str(getattr(self, "current_workspace", "") or ""),
                target_domain=_en_domain,
                dc_ip=_en_dc,
                credential_label=_en_cred,
                scan_mode="enum",
            )
        )
    except Exception:  # noqa: BLE001 - cosmetic header must never block enum
        pass

    tracker = ScanProgressTracker(
        "Domain Configuration Enumeration",
        total_steps=12,
    )
    tracker.start(details={"Domain": domain, "PDC": pdc, "Username": username})

    # Step 1: Relay List Generation
    tracker.start_step(
        "Relay List Generation", details="Identifying relay-vulnerable hosts"
    )
    try:
        self.do_generate_relay_list(domain)
        tracker.complete_step(details="Relay list generated")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Relay list error: {str(e)[:50]}")

    # Step 2: Password Not Required
    tracker.start_step(
        "Password Not Required Check",
        details="Finding accounts with weak password policies",
    )
    try:
        self.do_passnotreq(domain)
        tracker.complete_step(details="Password policy check completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Password check error: {str(e)[:50]}")

    # Step 3: Password Never Expires
    tracker.start_step(
        "Password Never Expires Check",
        details="Finding accounts with non-expiring passwords",
    )
    try:
        self.do_pwdneverexpires(domain)
        tracker.complete_step(details="Password expiry check completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Expiry check error: {str(e)[:50]}")

    # Step 4: Stale Enabled Users
    tracker.start_step(
        "Stale Enabled Users Check",
        details="Finding enabled identities with prolonged inactivity",
    )
    try:
        self.do_stale_enabled_users(domain)
        tracker.complete_step(details="Stale enabled user hygiene check completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Stale user check error: {str(e)[:50]}")

    # Step 5: Tier-0 / High-Value Identity Sprawl
    tracker.start_step(
        "Tier-0 / High-Value Identity Sprawl",
        details="Measuring privileged identity concentration against enabled-user baseline",
    )
    try:
        self.do_tier0_highvalue_sprawl(domain)
        from adscan_internal.cli.attack_graph_reports import (  # noqa: PLC0415
            run_privileged_group_standing_members,
        )

        run_privileged_group_standing_members(self, domain)
        tracker.complete_step(details="Privileged identity concentration assessed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Identity sprawl error: {str(e)[:50]}")

    # Step 6: Krbtgt Analysis
    tracker.start_step(
        "Krbtgt Account Analysis",
        details="Analyzing krbtgt privileges and exposure",
    )
    try:
        self.do_krbtgt(domain)
        tracker.complete_step(details="Krbtgt analysis completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Krbtgt analysis error: {str(e)[:50]}")

    # Step 7: Tier-0 Access Exposure
    tracker.start_step(
        "Tier-0 Access Exposure",
        details="Checking which non-privileged accounts can reach a Tier-0 asset",
    )
    try:
        self.do_dc_access(domain)
        tracker.complete_step(details="Tier-0 access exposure assessed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Tier-0 access error: {str(e)[:50]}")

    # Step 8: LAPS Coverage Fallback
    tracker.start_step(
        "LAPS Coverage Fallback",
        details="Reuses Phase 1 LAPS inventory or regenerates it if missing",
    )
    try:
        from adscan_internal.workspaces import domain_subpath

        workspace_cwd = getattr(self, "current_workspace_dir", None) or os.getcwd()
        with_laps = domain_subpath(
            workspace_cwd, self.domains_dir, domain, "enabled_computers_with_laps.txt"
        )
        without_laps = domain_subpath(
            workspace_cwd,
            self.domains_dir,
            domain,
            "enabled_computers_without_laps.txt",
        )

        if os.path.exists(with_laps) and os.path.exists(without_laps):
            tracker.complete_step(details="Phase 1 LAPS inventory already available")
        else:
            self.do_computers_with_laps(domain)
            self.do_computers_without_laps(domain)
            tracker.complete_step(details="LAPS fallback inventory generated")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"LAPS fallback error: {str(e)[:50]}")

    # Step 9: Password Policy
    tracker.start_step(
        "Password Policy Audit",
        details="Reading the domain password policy from the native posture system",
    )
    try:
        self.do_password_policy(domain)
        tracker.complete_step(details="Password policy captured")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Password policy error: {str(e)[:50]}")

    # Step 10: Obsolete Operating Systems
    tracker.start_step(
        "Obsolete Operating Systems Audit",
        details="Capturing obsolete hosts from the native collector's LDAP inventory",
    )
    try:
        self.do_obsolete_os_audit(domain)
        tracker.complete_step(details="Obsolete operating system audit completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"Obsolete OS audit error: {str(e)[:50]}")

    # Step 11: LDAP Signing / Channel Binding
    tracker.start_step(
        "LDAP Security Posture Audit",
        details="Capturing LDAP signing and channel binding posture on Domain Controllers",
    )
    try:
        self.do_ldap_security_audit(domain)
        tracker.complete_step(
            details="LDAP signing and channel binding posture captured"
        )
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"LDAP posture audit error: {str(e)[:50]}")

    # Step 12: SMBv1 Exposure
    tracker.start_step(
        "SMBv1 Exposure Audit",
        details="Capturing hosts that still expose SMBv1 across the selected SMB scope",
    )
    try:
        self.do_smbv1_audit(domain)
        tracker.complete_step(details="SMBv1 exposure audit completed")
    except Exception as e:  # noqa: BLE001
        tracker.fail_step(details=f"SMBv1 audit error: {str(e)[:50]}")

    tracker.print_summary()

    # --- End-of-run loot card ---
    try:
        _loot_domain = str(domain or getattr(self, "current_domain", "") or "")
        _domains_data = getattr(self, "domains_data", {}) or {}
        _domain_info = (
            _domains_data.get(_loot_domain, {})
            if isinstance(_domains_data, dict)
            else {}
        ) or {}
        _owned = list(_domain_info.get("owned_accounts", []) or [])
        print_session_loot_card(
            SessionLootCard(
                domain=_loot_domain,
                owned_accounts=_owned,
            )
        )
    except Exception:  # noqa: BLE001 - loot card is cosmetic, never block exit
        pass


_RELAY_LIST_ENUM_TIMEOUT_SECONDS = 1800


def _is_dc_relay_target(self, domain: str, host: str) -> bool:
    """Return whether a relay target looks like a Domain Controller."""
    candidate = str(host or "").strip().lower()
    if not candidate:
        return False

    if hasattr(self, "is_computer_dc"):
        try:
            return bool(self.is_computer_dc(domain, host))
        except Exception as exc:  # pragma: no cover
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    domain_data = (
        self.domains_data.get(domain, {}) if hasattr(self, "domains_data") else {}
    )
    dc_candidates: set[str] = set()
    for key in ("pdc_hostname", "pdc", "pdc_fqdn"):
        value = str(domain_data.get(key) or "").strip().lower()
        if value:
            dc_candidates.add(value)
    if domain_data.get("dcs"):
        for raw in str(domain_data.get("dcs") or "").split(","):
            value = raw.strip().lower()
            if value:
                dc_candidates.add(value)
    if domain_data.get("dcs_hostnames"):
        for raw in str(domain_data.get("dcs_hostnames") or "").split(","):
            value = raw.strip().lower()
            if value:
                dc_candidates.add(value)

    if candidate in dc_candidates:
        return True
    if "." in candidate and candidate.split(".", 1)[0] in dc_candidates:
        return True
    if f"{candidate}.{domain}".lower() in dc_candidates:
        return True
    return False


def _write_host_list(path: str, hosts: list[str]) -> None:
    """Write one hostname per line to a text artifact."""
    with open(path, "w", encoding="utf-8") as file_handle:
        for host in hosts:
            file_handle.write(host + "\n")


def _render_smb_signing_summary_panel(
    *,
    domain: str,
    total_targets: int,
    dc_targets: list[str],
    non_dc_targets: list[str],
    main_file: str,
    dc_file: str | None,
    non_dc_file: str | None,
) -> None:
    """Render a premium summary for SMB signing-disabled relay targets."""
    marked_domain = mark_sensitive(domain, "domain")
    marked_main_file = mark_sensitive(main_file, "path")
    marked_dc_file = mark_sensitive(dc_file, "path") if dc_file else "N/A"
    marked_non_dc_file = mark_sensitive(non_dc_file, "path") if non_dc_file else "N/A"

    dc_count = len(dc_targets)
    non_dc_count = len(non_dc_targets)
    dc_ratio = (dc_count / total_targets * 100.0) if total_targets else 0.0
    non_dc_ratio = (non_dc_count / total_targets * 100.0) if total_targets else 0.0
    risk_label = (
        "Critical relay posture: Domain Controllers exposed"
        if dc_count
        else "High relay posture: member hosts exposed"
    )
    risk_border = BRAND_COLORS["error"] if dc_count else BRAND_COLORS["warning"]

    next_step = (
        "Next: coerce a DC toward a relay listener to escalate to SYSTEM / DA."
        if dc_count
        else "Next: use relay targets for lateral movement or credential re-use."
    )
    print_panel(
        "\n".join(
            [
                f"[bold]{risk_label}[/bold]",
                "",
                f"Unsigned SMB targets: {total_targets}",
                f"  Domain Controllers : {dc_count} ({dc_ratio:.1f}%)",
                f"  Non-DC hosts       : {non_dc_count} ({non_dc_ratio:.1f}%)",
                f"  Domain             : {marked_domain}",
                "",
                "Artifacts",
                f"  Full target list : {marked_main_file}",
                f"  DC subset        : {marked_dc_file}",
                f"  Non-DC subset    : {marked_non_dc_file}",
                "",
                f"[dim]{next_step}[/dim]",
            ]
        ),
        title="SMB Signing Exposure",
        border_style=risk_border,
        fit=True,
    )

    table = Table(
        title="SMB Relay Target Breakdown",
        show_header=True,
        header_style="bold " + BRAND_COLORS["info"],
    )
    table.add_column("Scope", style="cyan")
    table.add_column("Count", justify="right", style="white")
    table.add_column("Risk", style="white")
    table.add_column("Assessment", style="white", max_width=68)
    table.add_row(
        "Domain Controllers",
        str(dc_count),
        "Critical" if dc_count else "None",
        (
            "Unsigned SMB on DCs materially increases relay impact and makes coercion-based "
            "full-domain compromise paths far more realistic."
            if dc_count
            else "No DC exposure identified in the relay target set."
        ),
    )
    table.add_row(
        "Non-DC hosts",
        str(non_dc_count),
        "High" if non_dc_count else "None",
        (
            "Signing-disabled member hosts remain useful relay targets for lateral movement "
            "and credential re-use."
            if non_dc_count
            else "No non-DC relay targets identified."
        ),
    )
    print_panel_with_table(table, border_style=risk_border)

    dc_preview = [mark_sensitive(host, "hostname") for host in dc_targets[:5]]
    non_dc_preview = [mark_sensitive(host, "hostname") for host in non_dc_targets[:5]]
    if dc_preview:
        print_info_list(dc_preview, title=f"DC sample ({dc_count} total)", icon="🖥️")
    if non_dc_preview:
        print_info_list(
            non_dc_preview,
            title=f"Non-DC sample ({non_dc_count} total)",
            icon="💻",
        )


def execute_generate_relay_list(self, domain: str) -> None:
    """Render + record the SMB relay-target list written natively by run_smb_relay_targets (SMB negotiate signing-posture sweep; no subprocess)."""
    try:
        marked_domain = mark_sensitive(domain, "domain")
        print_info_verbose(f"Relay list generated in domain {marked_domain}")
        relay_file = os.path.join(
            self.domains_dir, domain, "smb", "relay_targets.txt"
        )

        # Check if the file exists before opening it
        if os.path.exists(relay_file):
            try:
                with open(relay_file, "r", encoding="utf-8") as file:
                    comps = [line.strip() for line in file if line.strip()]
                count = len(comps)
                dc_targets = [
                    host
                    for host in comps
                    if _is_dc_relay_target(self, domain, host)
                ]
                non_dc_targets = [
                    host
                    for host in comps
                    if not _is_dc_relay_target(self, domain, host)
                ]
                dc_count = len(dc_targets)
                non_dc_count = len(non_dc_targets)
                marked_domain = mark_sensitive(domain, "domain")
                if count == 0:
                    print_success(
                        f"No unsigned SMB relay targets found in domain {marked_domain}."
                    )
                elif dc_count > 0:
                    print_warning(
                        f"Found {count} unsigned SMB relay targets in domain {marked_domain}, "
                        f"including {dc_count} Domain Controller"
                        f"{'' if dc_count == 1 else 's'}."
                    )
                else:
                    print_success(
                        f"Found {count} unsigned SMB relay targets in domain {marked_domain}. "
                        "No Domain Controllers were identified in the target set."
                    )

                dc_file = None
                non_dc_file = None
                if dc_targets:
                    dc_file = os.path.join(
                        self.domains_dir, domain, "smb", "relay_targets_dcs.txt"
                    )
                    _write_host_list(dc_file, dc_targets)
                if non_dc_targets:
                    non_dc_file = os.path.join(
                        self.domains_dir,
                        domain,
                        "smb",
                        "relay_targets_non_dcs.txt",
                    )
                    _write_host_list(non_dc_file, non_dc_targets)

                if count:
                    _render_smb_signing_summary_panel(
                        domain=domain,
                        total_targets=count,
                        dc_targets=dc_targets,
                        non_dc_targets=non_dc_targets,
                        main_file=relay_file,
                        dc_file=dc_file,
                        non_dc_file=non_dc_file,
                    )

                if comps:
                    try:
                        from adscan_core.reporting.technical_report import (
                            record_technical_finding,
                        )

                        record_technical_finding(
                            self,
                            domain,
                            key="smb_relay_targets",
                            value={
                                "all_computers": comps,
                                "dcs": dc_targets or None,
                                "non_dcs": non_dc_targets or None,
                            },
                            details={
                                "count": count,
                                "domain_controller_count": dc_count,
                                "non_domain_controller_count": non_dc_count,
                                "all_computers": comps,
                                "dcs": dc_targets or None,
                                "non_dcs": non_dc_targets or None,
                            },
                            evidence=[
                                {
                                    "type": "artifact",
                                    "summary": "SMB relay targets list",
                                    "artifact_path": relay_file,
                                },
                                *(
                                    [
                                        {
                                            "type": "artifact",
                                            "summary": "SMB relay targets - Domain Controllers",
                                            "artifact_path": dc_file,
                                        }
                                    ]
                                    if dc_file
                                    else []
                                ),
                                *(
                                    [
                                        {
                                            "type": "artifact",
                                            "summary": "SMB relay targets - Non-DC hosts",
                                            "artifact_path": non_dc_file,
                                        }
                                    ]
                                    if non_dc_file
                                    else []
                                ),
                            ],
                        )
                    except Exception as exc:  # pragma: no cover
                        if not handle_optional_report_service_exception(
                            exc,
                            action="Technical finding sync",
                            debug_printer=print_info,
                            prefix="[relay-list]",
                        ):
                            telemetry.capture_exception(exc)
                            print_exception(exception=exc)
                if comps:
                    self.update_report_field(
                        domain,
                        "smb_relay_targets",
                        {
                            "all_computers": comps,
                            "dcs": dc_targets or None,
                            "non_dcs": non_dc_targets or None,
                        },
                    )
                else:
                    current_value = (
                        self.report.get(domain, {})
                        .get("vulnerabilities", {})
                        .get("smb_relay_targets")
                        if getattr(self, "report", None)
                        else None
                    )
                    if current_value in (None, "NS", False):
                        self.update_report_field(domain, "smb_relay_targets", False)
            except Exception as e:  # noqa: BLE001
                telemetry.capture_exception(e)
                print_error("Error reading the relay file.")
                print_exception(show_locals=False, exception=e)
        else:
            marked_domain = mark_sensitive(domain, "domain")
            print_warning(
                f"No output relay file found for domain {marked_domain}. "
                "The scan might have found no candidates or failed to write results."
            )
    except Exception as e:  # noqa: BLE001
        telemetry.capture_exception(e)
        print_error("Error generating relay list.")
        print_exception(show_locals=False, exception=e)


def _cve_scope_summary(*, has_credentials: bool, shell: object = None) -> str:
    """Return the operator-facing CVE list for the DC-scoped confirmation panel.

    Data-driven from the native CVE catalog so the panel can never drift
    from what the scan actually runs (same principle as the
    cheatsheet-drift protection). The DC scope runs every DC-scoped check
    PLUS the all-hosts checks (coercion, PrintNightmare, ...) that also
    apply to a domain controller — exactly :func:`cve_akas_for_target`
    with ``is_dc=True``. When no credential is configured, checks that
    require authentication are dropped so the panel matches the
    unauthenticated reality.

    Args:
        has_credentials: Whether a domain credential is available for the
            scan (drops auth-only checks from the displayed list when
            ``False``).
        shell: The pentest shell; when it carries a scan policy, the probes
            the policy excludes are dropped so the panel lists only what runs.

    Returns:
        A comma-separated, human-readable CVE list (e.g.
        ``"PetitPotam, PrinterBug, Zerologon, NoPac, ..."``).
    """

    from adscan_internal.services.cve_scanner.catalog import cves_for_target
    from adscan_internal.services.scan_policy_enforcement import cve_excluded

    akas: list[str] = []
    seen: set[str] = set()
    for cve in cves_for_target(is_dc=True):
        if cve.requires_auth and not has_credentials:
            continue
        if shell is not None and cve_excluded(shell, cve.id):
            continue
        if cve.aka not in seen:
            seen.add(cve.aka)
            akas.append(cve.aka)
    return ", ".join(akas) if akas else "—"


def ask_for_enum_cve(self, target_domain: str) -> None:
    """Prompt user to enumerate CVE vulnerabilities."""
    from adscan_internal.services.scan_phases import phase_is_enabled

    if not phase_is_enabled(self, "audit_extras"):
        from adscan_internal.services.scan_policy_notice import announce_phase_skip

        announce_phase_skip(self, "audit_extras", label="CVE Verification")
        return
    # A re-run judges the domain controller afresh: an earlier "it stopped
    # answering" mark is dropped now and written again only if it recurs.
    from adscan_internal.services.target_loss import begin_target_watch

    begin_target_watch(self, target_domain, "audit_extras")
    if self.auto:
        # CVE target scope (audit_extras.target_scope). ``default`` keeps today's
        # behavior — DCs always, plus every host for the audit engagement.
        # ``domain_controllers`` narrows to DCs only; ``all_hosts`` forces the
        # every-host pass regardless of engagement. Absent config = ``default``.
        from adscan_internal.services.scan_phases import resolve_cve_target_scope

        scope = resolve_cve_target_scope(self)
        self.do_enum_cve_dcs(target_domain)
        run_all_hosts = (
            scope == "all_hosts"
            or (scope == "default" and policy_settings.runs_full_assessment(self))
        )
        if run_all_hosts:
            self.do_enum_cve_all(target_domain)
    else:
        from adscan_internal.cli.common import (
            resolve_effective_username_for_domain,
        )

        pdc = self.domains_data.get(target_domain, {}).get("pdc", "N/A")
        # SSOT: a trusted domain reached over a cross-realm referral IS credentialed
        # (the auth domain's user), so the CVE scope + panel reflect that rather than
        # falling to an anonymous "N/A".
        username = resolve_effective_username_for_domain(self, target_domain)
        cves_to_check = _cve_scope_summary(
            has_credentials=username != "N/A", shell=self
        )

        if _prompt_events.ask_as("enum.enum_cve.cve_enumeration", confirm_operation)(
            operation_name="CVE Enumeration",
            description=(
                "Scans domain controllers for known vulnerabilities "
                "(read-only detection, no exploitation)"
            ),
            context={
                "Domain": target_domain,
                "PDC": pdc,
                "Username": username,
                "CVEs": cves_to_check,
            },
            default=True,
            icon="🐛",
            show_panel=True,
        ):
            if policy_settings.aims_at_domain_compromise(self):
                # Domain-compromise objective: only enumerate DCs to save time
                self.do_enum_cve_dcs(target_domain)
            else:
                # Show menu for scope selection
                menu_idx = _prompt_events.ask_as("enum.enum_cve.select_cve_enumeration_scope", self._questionary_select)(
                    f"Select CVE enumeration scope for {target_domain}",
                    options=[
                        "Domain Controllers only",
                        "All domain hosts",
                        "Cancel",
                    ],
                    default_idx=0,
                )
                if menu_idx is None or menu_idx == 2:
                    print_info("CVE enumeration cancelled by user.")
                    return
                if menu_idx == 0:
                    self.do_enum_cve_dcs(target_domain)
                elif menu_idx == 1:
                    self.do_enum_cve_dcs(target_domain)
                    self.do_enum_cve_all(target_domain)


def ask_for_enum_cve_takeover(self, target_domain: str) -> None:
    """Prompt user to scan DCs for high-impact takeover CVEs.

    This is intended for early phases where we want a fast answer to:
    "Is there a direct, critical path to domain takeover via a known DC CVE?"

    It is deliberately narrower than `ask_for_enum_cve`:
    - Scope is always Domain Controllers (no "all hosts" scan)
    - CVEs: Zerologon (+ NoPac when credentials exist)
    """
    if self.domains_data[target_domain]["auth"] == "pwned":
        return

    domain_credentials = self.domains_data.get(target_domain, {})
    username = domain_credentials.get("username")
    password = domain_credentials.get("password")

    cves_to_check = _cve_scope_summary(has_credentials=bool(username and password))
    pdc = self.domains_data.get(target_domain, {}).get("pdc", "N/A")

    if self.auto:
        self.do_enum_cve_dcs(target_domain)
        return

    if _prompt_events.ask_as("enum.enum_cve_takeover", confirm_operation)(
        operation_name="CVE Takeover Scan",
        description=(
            "Scans domain controllers for high-impact takeover CVEs "
            "(read-only detection, no exploitation)"
        ),
        context={
            "Domain": target_domain,
            "PDC": pdc,
            "Username": username if username else "N/A (Anonymous)",
            "Target": "Domain Controllers",
            "CVEs": cves_to_check,
        },
        default=True,
        icon="🧨",
        show_panel=True,
    ):
        self.do_enum_cve_dcs(target_domain)
