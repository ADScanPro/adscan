"""Legacy CI command handler.

This module contains the orchestration logic for `adscan ci` (legacy mode).
It is intentionally decoupled from `adscan.py` by injecting the shell factory.
"""

from __future__ import annotations

from adscan_core.scan_policy import settings as policy_settings

from dataclasses import dataclass
from pathlib import Path
import os
import re
import shutil
import time
from typing import Any, Callable, Optional

from adscan_internal import (
    print_error,
    print_exception,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_success,
    print_warning,
    telemetry,
)
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.cli.ci_events import emit_phase, emit_scan_plan
from adscan_internal.cli.session_preflight import (
    SessionPreflightConfig,
    SessionPreflightDeps,
    run_session_preflight,
)
from adscan_internal.workspaces import (
    activate_workspace,
    create_workspace_dir,
    write_initial_workspace_variables,
)
from adscan_internal.workspaces.retention import (
    auto_workspace_name,
    close_run_workspace,
)
from adscan_core.rich_output_collection import (
    PhaseChapter,
    SessionHeader,
    SessionLootCard,
    print_ci_attended_callout,
    print_ci_autonomous_callout,
    print_phase_chapter,
    print_session_header,
    print_session_loot_card,
)

try:
    from adscan_internal.services.report_service import (
        ReportService,
        ReportGenerationConfig,
    )
except ImportError:  # pragma: no cover - public LITE repo excludes report generation
    ReportService = None  # type: ignore[assignment]
    ReportGenerationConfig = None  # type: ignore[assignment]


# Coarse CLI-only banner strip for `adscan ci`. ci.py orchestrates a few
# boundaries it can confidently identify in this file; the inner scan phases
# (enumeration, kerberos, ACL, collection, exploitation) live inside
# shell.do_start_auth / do_start_unauth.
#
# This list is purely cosmetic terminal text — it is NOT the machine-readable
# scan plan and feeds nothing the web consumes. The canonical plan (chapters →
# phases → subphases, with the stable ids the structured ``phase`` /
# ``scan_plan`` events and the web render) is the single source of truth in
# ``adscan_internal.services.scan_phases``; this banner is a deliberately
# coarser operator-facing wrapper around it.
_CI_PHASES: tuple[tuple[str, str], ...] = (
    ("Preflight", "DNS validation, connectivity, and credential sanity checks."),
    ("Reconnaissance", "Domain mapping, trust enumeration, and authentication."),
    ("Scan", "Users, groups, kerberoast, ACLs, graph collection, and exploitation."),
    ("Reporting", "Compile findings, render report, and stage artefacts."),
    ("Loot", "Owned accounts, attack-path materialisation, and summary."),
)


#: The banner phases this run completed (1-indexed). Reset when a run starts.
#: The strip ticks a phase only when it is in here, so a run that stops in
#: preflight never closes with "Reconnaissance, Scan, Reporting" ticked.
_CI_PHASES_DONE: set[int] = set()

#: The banner phases this run ENTERED (1-indexed), done or not. A stop the
#: operator asked for inside the scan (Ctrl+C, the platform's stop) unwinds out
#: of ``start_auth`` / ``start_unauth`` before they return, so phase 2 is never
#: marked done; it was entered all the same, and what it found is kept.
_CI_PHASES_ENTERED: set[int] = set()

#: What ``ci`` prints instead of the loot card when the scan itself never
#: started: there are no results to summarise, and the reason is already above.
CI_NOT_STARTED_NOTICE = (
    "The scan stopped before its first phase, so there are no results to "
    "summarise. The reason is stated above."
)


def _chapter(number: int) -> PhaseChapter:
    """Build a PhaseChapter for the given 1-indexed phase number."""
    title, subtitle = _CI_PHASES[number - 1]
    return PhaseChapter(
        number=number,
        title=title,
        subtitle=subtitle,
        all_phases=tuple(name for name, _ in _CI_PHASES),
        done=frozenset(_CI_PHASES_DONE),
    )


def _mark_ci_phases_done(*numbers: int) -> None:
    """Record banner phases as completed by this run."""
    _CI_PHASES_DONE.update(numbers)


def _enter_ci_chapter(number: int) -> None:
    """Record that this run entered banner phase ``number`` and print its chapter."""
    _CI_PHASES_ENTERED.add(number)
    print_phase_chapter(_chapter(number))


def ci_scan_started(*, operator_stopped: bool = False) -> bool:
    """Whether this run got past preflight into the scan.

    True when phase 2 or 3 completed, and also when the operator stopped the
    scan after it entered phase 2: the scan ran, the stop cut it short, and
    what it found is summarised. A run that failed in phase 2 on its own (a
    refused credential, for instance) without completing it still reads as
    not started, with its reason above.
    """
    if _CI_PHASES_DONE & {2, 3}:
        return True
    return operator_stopped and bool(_CI_PHASES_ENTERED & {2, 3})


@dataclass(frozen=True)
class CiConfig:
    """Configuration for running the legacy CI flow."""

    args: object
    requested_pro: bool


@dataclass(frozen=True)
class CiDeps:
    """Dependency bundle for running CI."""

    enable_auto_mode: Callable[[], None]
    build_preflight_args: Callable[[], object]
    handle_check: Callable[[object], bool]
    get_last_check_extra: Callable[[], dict[str, object]]
    track_docs_link_shown: Callable[[str, str], None]
    resolve_license_mode: Callable[[bool], object]
    create_shell: Callable[[object, object], object]
    console: object
    exit: Callable[[int], None]


_ADCS_ESC_RELATION_RE = re.compile(r"^adcsesc\d+", re.IGNORECASE)


def _build_ci_loot_card(
    shell: object,
    domain: str,
    *,
    elapsed_seconds: float,
) -> SessionLootCard:
    """Assemble a populated end-of-run loot card from the scan artifacts.

    Reads the FRESH, re-materialized attack-path snapshot (persisted at the
    scan-finalization seam just before this runs), the reconciled attack graph,
    and the technical-report findings so the card reflects the real outcome
    instead of the ``0 / 0 / ESC 0`` stub. Every read is best-effort — a missing
    artifact degrades a single metric to its default, never blocks exit.
    """
    domains_data = getattr(shell, "domains_data", {}) or {}
    domain_info = (
        domains_data.get(domain, {}) if isinstance(domains_data, dict) else {}
    ) or {}
    owned = list(domain_info.get("owned_accounts", []) or [])

    da_paths = 0
    da_paths_reach = 0
    totals_read = False
    adcs_esc_count = 0
    kerberoastable = 0
    asreproastable = 0
    critical = 0
    high = 0
    total_nodes = 0

    ws_dir = getattr(shell, "current_workspace_dir", "") or ""
    domains_dir = getattr(shell, "domains_dir", "domains") or "domains"

    # --- attack-path counts: DA routes ------------------------------------
    # ``da_paths`` drives the "← PWNED" banner, so it is the END-TO-END WALKED
    # count, never a reach count: a domain-breaker route that was only attempted
    # must not render as PWNED (the exposure-validation doctrine). ``reach`` is
    # the identified-route figure the recap panel prints, carried so a zero can
    # say which zero it is.
    #
    # Both come from the cardinality SSOT, whose first rule is that every
    # human-facing attack-path count comes from there. This site used to walk
    # ``attack_paths_snapshot.json`` itself, which is exactly how the card and
    # the recap panel ended up stating different answers to one question seconds
    # apart, and how a workspace with no readable snapshot printed "No paths
    # found" as though the domain had been measured clean.
    try:
        from adscan_internal.services.attack_path_counts import (
            client_path_totals_for_shell,
        )

        totals = client_path_totals_for_shell(shell, domain)
        da_paths = max(0, int(totals.effective_proven_full_domain_compromise))
        da_paths_reach = max(0, int(totals.paths_full_domain_compromise))
        totals_read = True
    except Exception as exc:  # noqa: BLE001 - the card must never break the run
        # Previously swallowed, which is how a failed count became an absence of
        # findings on the card. It still must not break the run, so it is logged
        # and the card reports the gap.
        totals_read = False
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    # --- attack-path snapshot: ADCS ESC discovery count --------------------
    # A discovery count over the route inventory, not a path cardinality, so it
    # is not one of the SSOT's named figures and is still read here.
    try:
        from adscan_internal.workspaces import domain_subpath
        from adscan_internal.cli.attack_path_execution import (
            ATTACK_PATH_SNAPSHOT_FILENAME,
        )
        import json as _json

        snap_path = domain_subpath(
            ws_dir, domains_dir, domain, ATTACK_PATH_SNAPSHOT_FILENAME
        )
        if os.path.exists(snap_path):
            from adscan_core.reporting.attack_path_snapshot_scope import (
                domain_listing_snapshot_paths,
            )

            with open(snap_path, "r", encoding="utf-8") as fh:
                snap = _json.load(fh)
            # Only the DOMAIN listing: an operator-scope snapshot holds the
            # routes from the run's own accounts, a subset the card must not
            # present as the domain's ADCS exposure.
            for path in domain_listing_snapshot_paths(snap):
                relations = path.get("relations") or []
                if isinstance(relations, list) and any(
                    _ADCS_ESC_RELATION_RE.match(str(rel or "")) for rel in relations
                ):
                    adcs_esc_count += 1
    except Exception:  # noqa: BLE001
        pass

    # --- attack graph: node count + roastable counts -----------------------
    try:
        from adscan_internal.services.attack_graph_service import load_attack_graph

        graph = load_attack_graph(shell, domain)
        if graph.get("nodes"):
            nodes = graph.get("nodes")
            total_nodes = len(nodes) if isinstance(nodes, (list, dict)) else 0
            kerb_targets: set[str] = set()
            asrep_targets: set[str] = set()
            for edge in graph.get("edges", []) or []:
                if not isinstance(edge, dict):
                    continue
                rel = str(edge.get("relation") or edge.get("label") or "").strip().lower()
                target = str(edge.get("target") or edge.get("to") or "")
                if rel == "kerberoasting" and target:
                    kerb_targets.add(target)
                elif rel in {"asreproast", "asreproasting"} and target:
                    asrep_targets.add(target)
            kerberoastable = len(kerb_targets)
            asreproastable = len(asrep_targets)
    except Exception:  # noqa: BLE001
        pass

    # --- technical report findings: critical / high rollup -----------------
    # The SAME histogram the recap panel prints and the client report counts
    # (``summarize_findings``: alias-collapsed, reportable findings only, on the
    # contextual band the scan authored). The card used to bucket the raw
    # recorded ``severity`` itself, so it read "0 / 8" a few lines above a recap
    # reading "2 critical · 9 high" for the same run.
    try:
        from adscan_core.reporting.technical_report import summarize_findings

        _findings = summarize_findings(shell, domain=domain)  # type: ignore[arg-type]
        critical = int(_findings.critical)
        high = int(_findings.high)
    except Exception as exc:  # noqa: BLE001 - the card must never break the run
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    return SessionLootCard(
        domain=domain,
        elapsed_seconds=max(0.0, float(elapsed_seconds)),
        da_paths=da_paths,
        da_paths_reach=da_paths_reach,
        # A zero only means "no route" when the counts were read AND there was a
        # graph to read them from. Either precondition missing is a data gap, and
        # the card says so rather than crediting the domain with a clean result.
        paths_assessed=bool(totals_read and total_nodes > 0),
        adcs_esc_count=adcs_esc_count,
        kerberoastable=kerberoastable,
        asreproastable=asreproastable,
        critical_findings=critical,
        high_findings=high,
        total_nodes=total_nodes,
        owned_accounts=owned,
    )


def _record_scan_compliance_frameworks(shell: object, args: object) -> list[str]:
    """Hand the scan's ``--frameworks`` selection to its finalization seam.

    The scan end stamps the compliance block for these frameworks, so the web's
    Compliance page reflects the scan without a report being rendered. The value
    was already validated by :func:`_ci_compliance_scope_ok`; an invalid one
    here (a LITE run, which skips that gate) records nothing.
    """
    from adscan_internal.cli.attack_path_execution import (
        SCAN_COMPLIANCE_FRAMEWORKS_ATTR,
    )
    from adscan_internal.cli.common import _parse_frameworks

    try:
        selected = _parse_frameworks(getattr(args, "frameworks", None)) or []
    except ValueError:
        selected = []
    try:
        setattr(shell, SCAN_COMPLIANCE_FRAMEWORKS_ATTR, list(selected))
    except Exception:  # noqa: BLE001 - a frozen test double carries no selection
        pass
    return list(selected)


def _print_ci_mode_callout(shell: Any) -> None:
    """The ``ci`` callout matching the run's execution decision.

    A run whose policy decides during the scan asks the console about attack
    steps and scope, so the unattended "no prompts" callout would be false
    there. Every other decision (unattended, map only) keeps the autonomous one.
    """
    from adscan_core.scan_policy.execution import (  # noqa: PLC0415
        DECISION_ATTENDED,
        execution_decision,
    )

    try:
        attended = execution_decision(shell) == DECISION_ATTENDED
    except Exception as exc:  # noqa: BLE001 - a callout never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        attended = False
    if attended:
        print_ci_attended_callout()
    else:
        print_ci_autonomous_callout()


def _ci_workspace_dir(args: object) -> Optional[str]:
    """The ``--workspace`` directory when it already exists (saved-policy lookup)."""
    name = str(getattr(args, "workspace", "") or "").strip()
    if not name:
        return None
    from adscan_core.paths import get_workspaces_dir  # noqa: PLC0415

    path = get_workspaces_dir() / name
    return str(path) if path.is_dir() else None


def _ci_policy_choices(workspace_dir: Optional[str]) -> list:
    """The policies a ``ci`` run could name: built-ins, then saved, with scope."""
    from adscan_core.scan_policy.legacy_type_notice import PolicyChoice  # noqa: PLC0415
    from adscan_internal.services.saved_scan_policies import (  # noqa: PLC0415
        SCOPE_LABELS,
        list_policies,
    )

    try:
        policies = list_policies(workspace_dir)
    except Exception as exc:  # noqa: BLE001 - the guidance still names the built-ins
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []
    return [
        PolicyChoice(
            flag_value=p.slug,
            label=p.name,
            scope=SCOPE_LABELS.get(p.scope, p.scope).lower(),
        )
        for p in policies
    ]


def resolve_ci_policy_environment(args: object) -> tuple[bool, Optional[str]]:
    """The ``adscan ci`` policy gate: the run must name a scan policy. FAIL FAST.

    Runs before the preflight and before anything touches the network. A run
    names its policy with ``--policy`` (a built-in or a saved policy), or with a
    ``checks`` section in ``--scan-config`` (how the Enterprise worker and a run
    plan deliver theirs, possibly modified for that one scan). The retired
    ``--type`` names none: alone it is refused with the guidance panel; next to a
    policy it is ignored with one warning line. All copy lives in
    :mod:`adscan_core.scan_policy.legacy_type_notice`.

    Returns:
        ``(ok, environment)``: ``ok`` is False when the run must stop (the panel
        was printed); ``environment`` is the named policy's (``lab`` / ``real``)
        when it could be read before the run, else ``None``.
    """
    from adscan_core.scan_policy import legacy_type_notice as guidance  # noqa: PLC0415
    from adscan_core.scan_policy.policy import (  # noqa: PLC0415
        effective_environment,
        policy_display_name,
    )
    from adscan_internal.services.saved_scan_policies import find_policy  # noqa: PLC0415
    from adscan_internal.services.scan_config import ScanConfigError  # noqa: PLC0415
    from rich.markup import escape as escape_markup  # noqa: PLC0415

    legacy_type = str(getattr(args, "type", None) or "").strip().lower()
    policy_name = str(getattr(args, "policy", None) or "").strip()
    workspace_dir = _ci_workspace_dir(args)

    definition = None
    if policy_name:
        found = find_policy(policy_name, workspace_dir)
        if found is None:
            guidance.print_notice(
                guidance.build_missing_policy_notice(
                    _ci_policy_choices(workspace_dir), unknown_name=policy_name
                )
            )
            return False, None
        definition = found.definition
    else:
        try:
            checks = getattr(resolve_ci_scan_config(args), "checks", None)
        except ScanConfigError:
            # Reported with its own message once the run loads the config.
            return True, None
        if checks is not None and not checks.is_default:
            definition = checks.definition

    if definition is None:
        choices = _ci_policy_choices(workspace_dir)
        if legacy_type and guidance.legacy_type_builtin(legacy_type):
            guidance.print_notice(guidance.build_ci_type_notice(legacy_type, choices=choices))
        else:
            guidance.print_notice(guidance.build_missing_policy_notice(choices))
        return False, None
    if legacy_type and guidance.legacy_type_builtin(legacy_type):
        print_warning(
            escape_markup(
                guidance.ci_type_ignored_line(
                    legacy_type, policy_named=policy_display_name(definition)
                )
            )
        )
    return True, effective_environment(definition)


def _ci_compliance_scope_ok(args: object, environment: Optional[str] = None) -> bool:
    """Pre-scan gate: a run for a real environment that will report needs a scoped framework.

    Returns ``True`` when the run may proceed. Prints the canonical error and
    returns ``False`` when a run under a policy for a real environment asked for
    a report without choosing a compliance framework.

    LITE is exempt by construction: the LITE exposure report carries no
    compliance mapping at all, so there is nothing to scope. A lab has no
    regulatory regime, and an unknown environment is a data gap, so neither
    requires one (the SSOT documents both).

    ``--frameworks`` also scopes the SCAN's own compliance mapping (stamped at
    scan end, with or without a report), so an invalid value is refused here
    whether or not a report was asked for: a typo must not silently produce a
    scan with no mapping.

    Args:
        args: The parsed ``ci`` arguments.
        environment: The environment of the policy the run names
            (:func:`resolve_ci_policy_environment`); it is what the scan is about
            to record as its workspace's environment.
    """
    from adscan_core import tier

    if not tier.is_pro():
        return True

    from adscan_internal.cli.common import _parse_frameworks

    try:
        explicit = _parse_frameworks(getattr(args, "frameworks", None))
    except ValueError as exc:
        print_error(str(exc))
        return False

    if not getattr(args, "generate_report", False):
        return True

    from adscan_core.scan_policy.policy import (  # noqa: PLC0415
        workspace_type_for_environment,
    )
    from adscan_internal.services.compliance_scope import (
        missing_framework_error,
        resolve_compliance_scope,
    )

    scope = resolve_compliance_scope(
        explicit=explicit,
        engagement_type=workspace_type_for_environment(environment),
    )
    if scope.missing_required:
        print_error(missing_framework_error())
        return False
    return True


def _apply_auto_revert_flag(shell: Any, flag: Optional[str]) -> None:
    """Fold ``--auto-revert on|off`` into ``scan_config.durable_changes``."""
    if flag not in ("on", "off"):
        return
    import dataclasses  # noqa: PLC0415

    enabled = flag == "on"
    config = getattr(shell, "scan_config", None)
    durable = getattr(config, "durable_changes", None)
    if config is None or durable is None:
        return
    shell.scan_config = dataclasses.replace(
        config,
        durable_changes=dataclasses.replace(durable, auto_revert=enabled, keep=None),
    )
    print_info(
        "Automatic reversion of ADscan's directory changes: "
        f"{'on' if enabled else 'off'} (--auto-revert)."
    )


def _apply_downloaded_file_flags(shell: Any, args: object) -> None:
    """Fold ``--downloaded-files`` / ``--downloaded-files-expiry`` onto the session.

    The per-run choice over the scan policy's ``downloaded_files`` and
    ``downloaded_file_expiry`` settings, read back by
    ``share_content_retention.retention_plan_for_shell``. Same shape as
    ``--auto-revert``: the flag wins over the policy for this run only.
    """
    from adscan_internal.services.share_content_retention import (  # noqa: PLC0415
        SHELL_EXPIRY_ATTR,
        SHELL_KEEP_ATTR,
    )

    keep = str(getattr(args, "downloaded_files", None) or "").strip().lower()
    if keep:
        setattr(shell, SHELL_KEEP_ATTR, keep)
    days = getattr(args, "downloaded_files_expiry", None)
    if days is not None:
        setattr(shell, SHELL_EXPIRY_ATTR, int(days))
    if keep or days is not None:
        from adscan_internal.services.share_content_retention import (  # noqa: PLC0415
            retention_plan_for_shell,
        )

        plan = retention_plan_for_shell(shell)
        print_info(
            f"Downloaded file copies: {plan.mode}, "
            + (f"kept {plan.days} day(s)" if plan.expires else "kept until the workspace is deleted")
            + ". The findings are the same whichever is chosen."
        )


def _apply_environment_language_flags(shell: Any, args: object) -> None:
    """Fold ``--environment-languages`` / ``--environment-languages-mode`` onto the session.

    This run's choice over the scan policy's ``environment_languages`` and
    ``environment_languages_mode``, read by the environment language profile.
    An unknown code is refused with the valid ones, before anything runs.
    """
    from adscan_core.scan_policy import settings as policy_settings  # noqa: PLC0415
    from adscan_internal.services.environment_language_profile import (  # noqa: PLC0415
        SHELL_LANGUAGES_ATTR,
        SHELL_MODE_ATTR,
    )

    raw = getattr(args, "environment_languages", None)
    mode = getattr(args, "environment_languages_mode", None)
    if raw is not None:
        setting = policy_settings.SETTINGS_BY_KEY[policy_settings.ENVIRONMENT_LANGUAGES]
        if not setting.accepts(raw):
            print_warning(
                "--environment-languages takes codes of "
                f"{', '.join(setting.values)}; '{raw}' ignored, the scan policy decides."
            )
        else:
            setattr(shell, SHELL_LANGUAGES_ATTR, setting.normalize(raw))
    if mode is not None:
        setattr(shell, SHELL_MODE_ATTR, str(mode).strip().lower())
    if raw is not None or mode is not None:
        print_info(
            "Environment languages for this run: "
            + (getattr(shell, SHELL_LANGUAGES_ATTR, None) or "detected")
            + f" ({getattr(shell, SHELL_MODE_ATTR, None) or 'add'})."
        )


def resolve_ci_scan_config(args: object):
    """Return the run's validated ``ScanConfig``.

    Precedence: an inline ``scan_config_data`` mapping (set when the run comes
    from a RunPlan, whose scan configuration travels inside the plan), then an
    explicit ``args.scan_config`` path, then the launcher's ``ADSCAN_SCAN_CONFIG``
    mount. None of them = ``DEFAULT_SCAN_CONFIG``, today's behaviour.

    Raises:
        ScanConfigError: The configuration is malformed.
    """
    from adscan_internal.services.scan_config import (  # noqa: PLC0415
        load_scan_config,
        parse_scan_config,
    )

    data = getattr(args, "scan_config_data", None)
    if isinstance(data, dict):
        return parse_scan_config(data)
    scan_config_path = (
        getattr(args, "scan_config", None) or os.environ.get("ADSCAN_SCAN_CONFIG") or ""
    )
    return load_scan_config(scan_config_path)


def _apply_ci_asset_scope(shell: Any, args: object, deps: Any) -> bool:
    """Record the run's asset scope (flags, else the scan-config section).

    Unattended: never prompts; prints the summary as lines. Returns False (after
    ``deps.exit(2)``) on a syntax error or a scope configuration error, so the
    run stops before its first network contact.
    """
    from adscan_core.engagement_scope_cli import scope_error_line  # noqa: PLC0415
    from adscan_core.engagement_scope_model import ScopeSyntaxError  # noqa: PLC0415
    from adscan_internal.cli.asset_scope_cmd import (  # noqa: PLC0415
        apply_scope_request,
        resolve_scope_request,
        scope_stops_unattended_run,
    )

    try:
        # What the operator named for this run (the target domain, a domain
        # controller of it, its name server), told to the scope BEFORE it is
        # recorded: the scope's names are then looked up through the domain's
        # own name server, and the controller is judged as a controller.
        from adscan_internal.services.engagement_scope import declare_scan_target  # noqa: PLC0415

        declare_scan_target(
            shell,
            domain=str(getattr(args, "domain", "") or ""),
            dc_ip=str(getattr(args, "dc_ip", "") or "") or None,
            dns_server=str(getattr(args, "dns_server", "") or "") or None,
        )
        request = resolve_scope_request(args, getattr(shell, "scan_config", None))
        apply_scope_request(shell, request, confirm=False)
    except ScopeSyntaxError as exc:
        from rich.markup import escape  # noqa: PLC0415

        print_error(escape(scope_error_line(exc)))
        deps.exit(2)
        return False
    if scope_stops_unattended_run(
        shell,
        domain=str(getattr(args, "domain", "") or ""),
        dc_ip=str(getattr(args, "dc_ip", "") or "") or None,
        username=str(getattr(args, "username", "") or ""),
    ):
        deps.exit(2)
        return False
    return True


#: ``ci_resume_decision`` reasons.
CI_RESUME_INTERRUPTED = "interrupted"
CI_FRESH_REQUESTED = "fresh_requested"
CI_FRESH_OTHER_ACCOUNT = "other_account"
CI_FRESH_OTHER_SCOPE = "other_scope"
CI_FRESH_NO_INTERRUPTED_SCAN = "no_interrupted_scan"


def ci_resume_decision(shell: Any, *, domain: str, username: str) -> tuple[bool, str]:
    """Decide whether an authenticated ``ci`` run resumes the workspace or starts clean.

    A ``ci`` run resumes when the workspace holds an INTERRUPTED scan of the same
    domain by the same account: its ``scan_progress`` or ``collection_progress``
    record is still ``running`` (an operator stop, the platform's stop, a killed
    container). That is the headless resume the host-granular collection design
    promises ("a later ``adscan ci`` resume picks it up") and the one the web
    worker relies on when it seeds a resumed run's execution workspace from the
    logical one. Everything else starts clean, as ``ci`` always did.

    ``ADSCAN_COLLECTOR_FRESH`` (the collector's existing "fresh full sweep"
    switch) asks for a clean start even over an interrupted scan.

    A resumed run also runs under the SAME engagement scope as the scan it
    resumes (equal digests of the allow and deny lists). Under other lists the
    result would mix two engagements: hosts excluded since keep what was read
    from them, and hosts added since are skipped by the phases already
    complete. So a changed scope starts clean. The scope record itself is never
    cleared: its lineage (``record_id`` and revisions) carries on either way.

    Returns:
        ``(resume, reason)``, ``reason`` one of the ``CI_*`` constants above.
    """
    from adscan_internal.services import collection_progress, scan_progress  # noqa: PLC0415

    domain = str(domain or "").strip()
    interrupted = bool(domain) and (
        scan_progress.is_incomplete(shell, domain)
        or collection_progress.is_incomplete(shell, domain)
    )
    if not interrupted:
        return False, CI_FRESH_NO_INTERRUPTED_SCAN
    if collection_progress.collector_fresh_requested():
        return False, CI_FRESH_REQUESTED
    domains_data = getattr(shell, "domains_data", None)
    entry = domains_data.get(domain) if isinstance(domains_data, dict) else None
    stored_user = str((entry or {}).get("username") or "").strip().casefold()
    if stored_user and stored_user != str(username or "").strip().casefold():
        return False, CI_FRESH_OTHER_ACCOUNT
    from adscan_internal.services.scan_scope_lineage import (  # noqa: PLC0415
        asset_scope_change_since_scan,
    )

    # The one comparison the interactive resume offers ask too. Unattended,
    # nobody is there to weigh a changed scope, so any change starts clean.
    if not asset_scope_change_since_scan(shell, domain).same:
        return False, CI_FRESH_OTHER_SCOPE
    return True, CI_RESUME_INTERRUPTED


def _ci_stopped_phase_title(shell: Any, domain: str) -> str:
    """Title of the phase the interrupted scan stopped in, ``""`` when unknown."""
    try:
        from adscan_internal.services import scan_progress  # noqa: PLC0415

        phases = tuple(scan_progress.incomplete_phases(shell, domain))
        if not phases:
            return ""
        return scan_progress.phase_titles(phases[:1])[0]
    except Exception:  # noqa: BLE001 - a notice detail never blocks the run
        return ""


def prepare_ci_workspace_for_auth_scan(shell: Any, *, domain: str, username: str) -> bool:
    """Resume the workspace's interrupted scan, or clear the workspace; say which.

    Never leaves the operator guessing: a resumed run prints what it keeps, a
    clean start over an earlier scan prints that the earlier results go. The
    clear itself is ``do_clear_all``, which closes the session's graph stores
    before it deletes them.

    Returns:
        Whether the run resumes.
    """
    resume, reason = ci_resume_decision(shell, domain=domain, username=username)
    shown_domain = mark_sensitive(str(domain), "domain")
    if resume:
        if not getattr(shell, "_ci_workspace_notice_shown", False):
            stopped_in = _ci_stopped_phase_title(shell, domain)
            where = f" It stopped during {stopped_in}." if stopped_in else ""
            print_info(
                f"Resuming the interrupted scan of {shown_domain} in this workspace.{where} "
                "What it collected is kept, and the hosts and phases it finished are not "
                "run again. To start over instead, run ci with a new --workspace."
            )
        print_info_debug(f"[ci] workspace kept for resume: reason={reason}")
        return True
    if reason == CI_FRESH_REQUESTED:
        print_info(
            "Starting a fresh scan, as ADSCAN_COLLECTOR_FRESH asks: the interrupted "
            "scan's results in this workspace are cleared."
        )
    elif reason == CI_FRESH_OTHER_ACCOUNT:
        print_info(
            "Starting a fresh scan: the interrupted scan in this workspace ran as "
            "another account, so its results are cleared."
        )
    elif reason == CI_FRESH_OTHER_SCOPE:
        print_info(
            "Starting a fresh scan: the engagement scope changed since the "
            "interrupted scan in this workspace, so its results are cleared. The "
            "scope record and its history are kept."
        )
    elif getattr(shell, "domains_data", None) and not getattr(
        shell, "_ci_workspace_notice_shown", False
    ):
        print_info("Starting a fresh scan: this workspace's earlier results are cleared.")
    shell.do_clear_all(None)
    return False


#: The only writer whose workspace snapshot ``ci`` may clear without an explicit
#: flag. Every ``ci`` run clears its workspace so each scan starts from the
#: starting credential alone, which keeps scans comparable; a snapshot written by
#: a previous ``ci`` run is exactly that, so replacing it is the contract. A
#: snapshot an operator built by hand with ``adscan start`` (or ``execute`` /
#: ``recheck`` on that workspace) is NOT, and wiping it without a word is the
#: data loss this guard prevents.
_CI_CLEARABLE_WRITERS = frozenset({"ci"})


def ci_clear_would_discard_interactive_work(shell: Any) -> tuple[bool, str]:
    """Whether a ``ci`` clear of this workspace would wipe interactive operator work.

    Reads the command that last wrote the workspace snapshot (captured from the
    persisted ``variables.json`` at load, before any autosave of this session
    re-stamps it) and whether a substantive snapshot exists. A workspace that is
    blank, or whose last writer was a previous ``ci`` run, is free to clear.

    Returns:
        ``(discard, summary)`` — ``discard`` is True when the clear would remove
        a snapshot built outside ``ci``; ``summary`` is a short, operator-facing
        description of what the workspace holds (empty when ``discard`` is False).
    """
    prior = str(getattr(shell, "workspace_prior_session_command", "") or "").strip().lower()
    if not prior or prior in _CI_CLEARABLE_WRITERS:
        return False, ""
    domains_data = getattr(shell, "domains_data", None)
    domains = [d for d in (getattr(shell, "domains", None) or []) if d]
    has_snapshot = bool(domains) or bool(domains_data)
    if not has_snapshot:
        return False, ""
    count = len(domains) or (len(domains_data) if isinstance(domains_data, dict) else 0)
    noun = "domain" if count == 1 else "domains"
    return True, f"{count} {noun} from an interactive `adscan {prior}` session"


def _ci_run_will_clear(shell: Any, args: Any) -> bool:
    """Whether this ``ci`` run clears the workspace before scanning.

    Unauth always clears. Auth clears unless it resumes an interrupted scan of
    the same domain, account and scope (``ci_resume_decision``), which keeps the
    workspace. A resumed run never wipes, so it is never gated.
    """
    if str(getattr(args, "mode", "") or "").strip().lower() != "auth":
        return True
    resume, _ = ci_resume_decision(
        shell,
        domain=str(getattr(args, "domain", "") or ""),
        username=str(getattr(args, "username", "") or ""),
    )
    return not resume


def _ci_prior_scan_date(shell: Any) -> str:
    """``YYYY-MM-DD`` of the scan this workspace holds, ``""`` when unknown."""
    from adscan_internal.services.scan_progress import read_scan_progress  # noqa: PLC0415

    stamps: list[str] = []
    domains_data = getattr(shell, "domains_data", None)
    if isinstance(domains_data, dict):
        for domain in domains_data:
            updated = str(read_scan_progress(shell, str(domain)).get("updated_at") or "")
            if updated:
                stamps.append(updated)
    if stamps:
        return max(stamps)[:10]
    return ""


def _ci_earlier_run_count(workspace_dir: Any) -> int:
    """How many runs the workspace's engagement ledger records (0 when none)."""
    if not workspace_dir:
        return 0
    try:
        from adscan_core.engagement.store import (  # noqa: PLC0415
            EngagementStoreError,
            open_store,
            store_path,
        )

        path = store_path(workspace_dir)
        if not path.is_file():
            return 0
        store = open_store(path)
        try:
            return len(store.runs())
        finally:
            store.close()
    except (EngagementStoreError, OSError):
        return 0
    except Exception:  # noqa: BLE001 - a notice detail never blocks the run
        return 0


def _claim_ci_engagement_history(shell: Any) -> bool:
    """Hold the workspace's engagement history for this run; ``False`` refuses it.

    Kept on the shell until the ledger is written (:func:`_release_ci_engagement_history`);
    an early return keeps it to the end of the process, which releases it.
    """
    from adscan_core.engagement_history_lock import (  # noqa: PLC0415
        HOLDER_SCAN,
        EngagementHistoryBusy,
        claim_engagement_history,
    )

    workspace_dir = getattr(shell, "current_workspace_dir", None)
    if not workspace_dir:
        return True
    try:
        shell._engagement_history_claim = claim_engagement_history(  # noqa: SLF001
            workspace_dir, holder=HOLDER_SCAN
        )
    except EngagementHistoryBusy as exc:
        print_error(
            f"The scan did not start: {exc}. Both write this workspace's engagement history "
            "and the one that ends last would drop the other's, so start the scan again once "
            "it has finished, or scan into another workspace."
        )
        return False
    except OSError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("The scan did not start: the workspace's engagement history could not be locked.")
        return False
    return True


def _release_ci_engagement_history(shell: Any) -> None:
    claim = getattr(shell, "_engagement_history_claim", None)
    if claim is not None:
        claim.release()
        shell._engagement_history_claim = None  # noqa: SLF001


def announce_ci_workspace_replacement(shell: Any, args: Any) -> None:
    """Say, before anything is cleared, what this ``ci`` run does to the workspace.

    ``ci`` replaces the scan snapshot in an existing workspace and keeps the
    engagement history; users mistake that for ``adscan recheck``, which clears
    nothing. A blank workspace (a new name, the web worker's execution
    workspace) has nothing to replace and prints nothing. A run that resumes a
    stopped scan says so instead.
    """
    domains_data = getattr(shell, "domains_data", None)
    if not domains_data:
        return
    when = _ci_prior_scan_date(shell)
    of_date = f" of {when}" if when else ""
    mode = str(getattr(args, "mode", "") or "").strip().lower()
    if mode == "auth":
        domain = str(getattr(args, "domain", "") or "")
        resume, _ = ci_resume_decision(
            shell, domain=domain, username=str(getattr(args, "username", "") or "")
        )
        if resume:
            stopped_in = _ci_stopped_phase_title(shell, domain)
            where = f", stopped at {stopped_in}" if stopped_in else ""
            print_info(
                f"Resuming the scan{of_date}{where}. What it collected is kept. "
                "To start over, use another --workspace name."
            )
            shell._ci_workspace_notice_shown = True
            return
    runs = _ci_earlier_run_count(getattr(shell, "current_workspace_dir", None))
    history = (
        f"keeps the history ({runs} earlier {'run' if runs == 1 else 'runs'})"
        if runs
        else "keeps the history"
    )
    print_info(
        f"This workspace already holds a scan{of_date}. ci replaces it and {history}. "
        "To start fresh, use another --workspace name. To check what was fixed "
        "without a new scan, run `adscan recheck`."
    )
    shell._ci_workspace_notice_shown = True


def guard_ci_clear_against_interactive_work(shell: Any, args: Any) -> Optional[int]:
    """Refuse, or announce, a ``ci`` clear that would discard interactive work.

    Returns an exit code to abort the run when the clear would wipe an operator's
    hand-built ``adscan start`` work and ``--overwrite-interactive`` was not
    passed; ``None`` to continue. With the flag set it names what will be
    replaced and continues. Never prompts: ``ci`` is unattended, and the web
    worker runs on a blank execution workspace that holds no interactive work, so
    this is a no-op there.
    """
    if not _ci_run_will_clear(shell, args):
        return None
    discard, summary = ci_clear_would_discard_interactive_work(shell)
    if not discard:
        return None
    if getattr(args, "overwrite_interactive", False):
        print_warning(
            f"Replacing this workspace's interactive work ({summary}), as "
            "--overwrite-interactive asks."
        )
        return None
    print_error(
        f"This workspace holds {summary}. `adscan ci` would clear it so each scan "
        "starts from its starting credential. Re-run with --overwrite-interactive "
        "to replace it, or scan into a different --workspace."
    )
    return 2


def _enter_ci_phase(phase_id: str, domain: str) -> None:
    """Declare a ``ci`` preflight phase to the scan control plane.

    Raises :class:`ScanAbortRequested` when a stop is pending (the boundary
    contract), and names the phase a stop that lands here is recorded against,
    so ``coverage.json`` says where the run was stopped.
    """
    from adscan_core.scan_control import scan_control  # noqa: PLC0415

    control = scan_control()
    if control.in_scan():
        control.enter_phase(phase_id, domain=str(domain or "") or None)


def _ci_run_auth_scan(shell: Any, args: Any) -> bool:
    """The authenticated ``ci`` scan: preflight, workspace preparation, ``start_auth``."""
    required = [args.domain, args.dc_ip, args.username, args.password]
    if not all(required):
        print_error(
            "Auth mode requires --domain, --dc-ip, --username, and --password"
        )
        return False
    if getattr(shell, "scan_policy", None) is None:
        print_error("The run has no scan policy. Pass --policy NAME (see: adscan policy list).")
        return False
    # No interface requirement here: only broadcast poisoning needs a named
    # NIC, and the poisoning seam skips it with a warning when none was given.
    if shell.auto is None:
        print_error(
            "Auto mode not found. Please configure it using 'set auto <value>'."
        )
        return False
    # Declare the full ordered plan up-front so the web renders the
    # engine-declared chapters → phases → subphases dynamically.
    from adscan_internal.services.scan_phases import (
        COMMAND_AUDIT,
        COMMAND_CI_AUTH,
    )

    emit_scan_plan(
        COMMAND_AUDIT if policy_settings.runs_full_assessment(shell) else COMMAND_CI_AUTH,
        getattr(shell, "scan_config", None),
    )
    # Chapter 1: Preflight (DNS validation, connectivity)
    print_phase_chapter(_chapter(1))
    emit_phase("dns_validation")
    _enter_ci_phase("dns_validation", args.domain)
    if not shell.do_check_dns(args.domain, args.dc_ip):
        return False
    emit_phase("dns_configuration")
    _enter_ci_phase("dns_configuration", args.domain)
    # Resume the workspace's interrupted scan of this domain, or start clean,
    # and say which (F30: ci used to clear unconditionally, so a stopped run
    # could never be resumed and the web's resume seeding was wiped).
    prepare_ci_workspace_for_auth_scan(
        shell, domain=str(args.domain), username=str(args.username)
    )
    shell.scan_mode = None
    # Chapter 2: Reconnaissance + Chapter 3: Scan are merged here because
    # the entire authenticated scan pipeline runs inside do_start_auth
    # without external phase boundaries we can hook from this file.
    _mark_ci_phases_done(1)
    _enter_ci_chapter(2)
    shell.do_start_auth(
        f"{args.domain} {args.dc_ip} {args.username} {args.password}"
    )
    if getattr(shell, "scan_mode", None) != "auth":
        return False
    _mark_ci_phases_done(2, 3)
    domain_data = shell.domains_data.get(args.domain)
    if not domain_data:
        print_warning("Authentication scan did not populate domain data.")
        return False
    username_key = args.username.lower()
    if username_key not in domain_data.get("credentials", {}):
        print_warning("Authenticated credential not stored; treating as failure.")
        return False
    return True


def _ci_run_unauth_scan(shell: Any, args: Any) -> bool:
    """The unauthenticated ``ci`` scan: workspace clear, ``start_unauth``."""
    if not args.hosts and not getattr(args, "dc_ip", None):
        print_error("Unauth mode requires --hosts or --dc-ip")
        return False
    if getattr(shell, "scan_policy", None) is None:
        print_error("The run has no scan policy. Pass --policy NAME (see: adscan policy list).")
        return False
    # No interface requirement here: only broadcast poisoning needs a named
    # NIC, and the poisoning seam skips it with a warning when none was given.
    if shell.auto is None:
        print_error(
            "Auto mode not found. Please configure it using 'set auto <value>'."
        )
        return False

    shell.hosts = args.hosts
    shell.do_clear_all(None)
    shell.scan_mode = None
    # Declare the unauth plan up-front for the web renderer.
    from adscan_internal.services.scan_phases import COMMAND_CI_UNAUTH

    emit_scan_plan(COMMAND_CI_UNAUTH, getattr(shell, "scan_config", None))
    # Chapter 2: Reconnaissance — the unauth path is pure recon.
    _mark_ci_phases_done(1)
    _enter_ci_chapter(2)
    if getattr(args, "dc_ip", None):
        shell.do_start_unauth(str(args.dc_ip))
    else:
        shell.do_start_unauth(None)
    if getattr(shell, "scan_mode", None) != "unauth":
        return False
    _mark_ci_phases_done(2, 3)
    if not shell.domains_data:
        print_warning(
            "Unauthenticated scan completed but did not discover any domains."
        )
        return False
    return True


def run_ci_scan(shell: Any, args: Any) -> tuple[bool, bool]:
    """Run the scan of one ``ci`` invocation inside ONE scan scope.

    The scope spans the whole scan, from the run's coverage record to the end of
    ``start_auth`` / ``start_unauth`` (which open theirs inside this one and share
    it): a SIGINT anywhere in it is the clean stop, exit 3 with the stop in
    ``coverage.json``, never the shell's immediate shutdown. Before, the ci
    preflight, the workspace preparation and the scan-end steps ran outside any
    scope, so a Ctrl+C there took the old shutdown path (F29).

    Returns:
        ``(success, operator_stopped)``. A scan stopped by SIGINT or the
        platform's "stop the scan" ran its normal finalisation (artifacts,
        coverage gap), but it is not a successful assessment.
    """
    from adscan_internal.services.engagement.coverage_recorder import (  # noqa: PLC0415
        start_run_coverage,
    )
    from adscan_internal.services.scan_control_bridge import (  # noqa: PLC0415
        operator_scan_scope,
    )

    # Coverage evidence for the reconciliation rule: which checks ran, from which
    # vantage. Written as "interrupted" now so a crash closes nothing.
    start_run_coverage(shell, authenticated=args.mode == "auth")
    success = False
    with operator_scan_scope(shell, "ci") as control:
        if args.mode == "auth":
            success = _ci_run_auth_scan(shell, args)
        else:
            success = _ci_run_unauth_scan(shell, args)
    return bool(success), bool(control.last_scan_aborted)


def ci_scan_finished_by_operator() -> bool:
    """Whether the scan that just ended was finished early by the operator.

    "Finish now" (``finish_scan``): the phases left were skipped, the closing
    ones ran. Read after :func:`run_ci_scan` returned.
    """
    from adscan_core.scan_control import scan_control  # noqa: PLC0415

    return bool(scan_control().last_scan_finished)


def run_ci(*, config: CiConfig, deps: CiDeps) -> int:
    """Run a non-interactive scan suitable for CI pipelines.

    Behaviour matches the original `handle_ci` implementation in `adscan.py`.
    """
    args = config.args
    _ci_started_at = time.monotonic()
    _CI_PHASES_DONE.clear()
    _CI_PHASES_ENTERED.clear()

    deps.enable_auto_mode()

    # Enterprise license gate — FAIL FAST, before anything else. A missing,
    # invalid or expired license on the appliance refuses NEW assessments with a
    # clear reason and exit 78, which the appliance worker maps to a client-safe
    # message. No-op (silent) for LITE and PRO without the Enterprise marker.
    from adscan_internal.cli.enterprise_license_gate import (
        LICENSE_BLOCKED_EXIT_CODE,
        ensure_license_allows_new_scan,
    )

    if not ensure_license_allows_new_scan("ci", workspace_dir=_ci_workspace_dir(args)):
        return LICENSE_BLOCKED_EXIT_CODE

    license_mode = deps.resolve_license_mode(config.requested_pro)

    # Scan-policy gate — FAIL FAST, before the preflight and before any network
    # activity. An unattended scan runs only under a policy the run names.
    policy_ok, policy_environment = resolve_ci_policy_environment(args)
    if not policy_ok:
        deps.exit(2)
        return 2

    # Compliance-scope gate — FAIL FAST, before the scan.
    #
    # A run for a real environment that will produce a report needs its
    # compliance framework scoped up front: it comes from the signed scope, not
    # from anything the binary can infer. Refusing here (rather than at the
    # report phase) means the operator is told before a long scan, not after it.
    # The late gate in ``run_generate_report`` still covers every other entry
    # point; both read the environment of the policy the scan runs under.
    if not _ci_compliance_scope_ok(args, policy_environment):
        return 1

    # Retention gate — FAIL FAST. ``--ephemeral`` deletes the workspace that
    # holds the report, so a report run must say where the report goes.
    if not _ci_retention_flags_ok(args):
        return 2

    # Deliverable gate — FAIL FAST. Retired report flags print their one
    # deprecation line, and --only / --emit / the branding posture are checked
    # now, so a typo or an un-entitled white-label surfaces before the scan.
    if not _announce_report_options(args):
        return 2

    # Engagement-scope gate — FAIL FAST, before the preflight and before any
    # network contact. The launcher already refused a syntax error before Docker
    # started; this is the same parser again, and the only check on the native
    # Windows runtime, which has no launcher.
    from adscan_internal.cli.asset_scope_cmd import (  # noqa: PLC0415
        validate_scope_flags_or_exit,
    )

    if not validate_scope_flags_or_exit(args, exit_fn=deps.exit):
        return 2

    preflight_result = run_session_preflight(
        config=SessionPreflightConfig(
            command_name="ci",
            docs_placement="ci_preflight_failed",
            allow_unsafe_override=False,
        ),
        deps=SessionPreflightDeps(
            build_preflight_args=deps.build_preflight_args,
            handle_check=deps.handle_check,
            get_last_check_extra=deps.get_last_check_extra,
            track_docs_link_shown=deps.track_docs_link_shown,
            confirm_ask=lambda _prompt, _default: False,
            exit=deps.exit,
        ),
    )

    # ``license_mode`` was resolved above, before the fail-fast gates.
    shell = deps.create_shell(deps.console, license_mode)
    shell.session_command_type = "ci"
    _record_scan_compliance_frameworks(shell, args)

    # Store a client logo passed via --client-logo in THIS workspace (the launcher
    # already staged the file into the mounted volume and forwards a
    # container-visible path), so the post-scan report co-brands its cover with
    # the client's mark. Best-effort; a cosmetic logo never blocks a scan.
    _client_logo_arg = (getattr(args, "client_logo", None) or "").strip()
    if _client_logo_arg:
        try:
            from adscan_internal.services.client_logo import (
                is_supported_logo_suffix,
                store_workspace_client_logo,
            )

            if is_supported_logo_suffix(_client_logo_arg):
                # Stored in THIS workspace only (never install-wide), so a later
                # run for another client cannot pick it up. The flag now names the
                # stored copy, which the report step forwards to ``deliver``.
                _stored_logo = store_workspace_client_logo(
                    getattr(shell, "current_workspace_dir", "") or "",
                    _client_logo_arg,
                )
                if _stored_logo:
                    args.client_logo = _stored_logo
                else:
                    print_warning(
                        "Client logo file was not found; the report keeps the "
                        "ADscan mark only."
                    )
            else:
                print_warning(
                    "Unsupported --client-logo file type; the report keeps the "
                    "ADscan mark only."
                )
        except Exception as exc:  # noqa: BLE001 — cosmetic; never block a scan
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # Load the optional scan configuration (--scan-config). The launcher
    # bind-mounts the file read-only and points ADSCAN_SCAN_CONFIG at it; an
    # explicit ``args.scan_config`` (when the engine parser declares it) takes
    # precedence. Absent / empty = DEFAULT_SCAN_CONFIG = today's interactive
    # behavior, so the no-config path is byte-for-byte unchanged. The resolved
    # config is stored on the shell so the gated decision points (trust enum,
    # attack-path execution) consult one SSOT.
    from adscan_internal.services.scan_config import (
        DEFAULT_SCAN_CONFIG,
        ScanConfigError,
    )

    try:
        shell.scan_config = resolve_ci_scan_config(args)
    except ScanConfigError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Invalid scan configuration: {exc}")
        deps.exit(2)
        return 2
    if not shell.scan_config.is_default:
        print_info("Scan configuration applied from --scan-config.")
        print_info_verbose(
            "Scan config: "
            f"disabled_phases={list(shell.scan_config.phases.disabled)} "
            f"trust_policy={shell.scan_config.trust_enumeration.policy} "
            f"attack_path_policy={shell.scan_config.attack_paths.policy}"
        )
    else:
        # Keep the attribute present and well-typed even on the default path so
        # downstream getattr(shell, "scan_config", ...) always finds it.
        shell.scan_config = DEFAULT_SCAN_CONFIG

    # --policy <name> names a saved policy; a scan config's ``checks`` section is
    # the other way to give one. Both at once is ambiguous, so the run refuses
    # before anything is resolved (the policy itself is looked up once the
    # workspace is open, because a workspace policy wins over a global one).
    from adscan_internal.services.saved_scan_policies import (
        SavedPolicyError,
        ensure_single_policy_source,
    )

    policy_name = str(getattr(args, "policy", None) or "").strip()
    try:
        ensure_single_policy_source(shell.scan_config, policy_name)
    except SavedPolicyError as exc:
        print_error(str(exc))
        deps.exit(2)
        return 2

    # --read-only / --no-attack-paths: force the attack-path policy to 'none' so
    # paths are still computed and reported but never executed. The CLI flag maps
    # onto the same knob as ``attack_paths.policy: none`` in --scan-config, and
    # takes precedence over whatever the YAML/env config resolved to.
    if getattr(args, "read_only", False):
        import dataclasses

        from adscan_internal.services.scan_config import ATTACK_PATH_POLICY_NONE

        shell.scan_config = dataclasses.replace(
            shell.scan_config,
            attack_paths=dataclasses.replace(
                shell.scan_config.attack_paths,
                policy=ATTACK_PATH_POLICY_NONE,
                selected=(),
            ),
        )
        print_info("Read-only mode: attack paths will be mapped and reported, not executed.")

    # --auto-revert on|off: the ONE automatic-reversion switch, applied onto the
    # same scan-config knob (durable_changes.auto_revert) so every consumer reads
    # one value; the flag wins over the file, like --read-only.
    _apply_auto_revert_flag(shell, getattr(args, "auto_revert", None))
    # --downloaded-files / --downloaded-files-expiry: this run's choice over the
    # policy's, for what the file reviews keep of the copies they made.
    _apply_downloaded_file_flags(shell, args)
    # --environment-languages / --environment-languages-mode: this run's
    # languages over the policy's (the profile still detects and reports).
    _apply_environment_language_flags(shell, args)

    shell.preflight_check_passed = bool(preflight_result.passed)
    shell.preflight_check_fix_attempted = bool(preflight_result.fix_attempted)
    shell.preflight_check_overridden = bool(preflight_result.overridden)
    shell.ensure_workspaces_dir()

    created_workspace = False
    if getattr(args, "workspace", None):
        ws_dir = os.path.join(shell.workspaces_dir, args.workspace)
        if not os.path.isdir(ws_dir):
            create_workspace_dir(shell.workspaces_dir, args.workspace)
            write_initial_workspace_variables(
                workspace_name=args.workspace,
                workspace_path=ws_dir,
                workspace_type=None,
            )
            created_workspace = True
        # Route activation through the SSOT so the environment-change ledger (and
        # acl_cleanup_actions) is initialized. WITHOUT this, `ci` bypassed
        # activate_workspace and shell.environment_change_ledger stayed None, so
        # EVERY rollback/cleanup registration silently no-opped — and the paid
        # deliverable + the web Enterprise product then FALSELY attested "no
        # modifications to Active Directory" even after real AD writes (e.g. a
        # shadow-cred KeyCredentialLink). activate_workspace only mutates
        # in-memory state (no dir creation), so it is safe for an existing dir.
        activate_workspace(
            shell, workspaces_dir=shell.workspaces_dir, workspace_name=args.workspace
        )
        shell.load_workspace_data(shell.current_workspace_dir)
    else:
        ws = auto_workspace_name("ci", getattr(args, "domain", None), shell.workspaces_dir)
        ws_dir = os.path.join(shell.workspaces_dir, ws)
        os.makedirs(ws_dir, exist_ok=True)
        activate_workspace(
            shell, workspaces_dir=shell.workspaces_dir, workspace_name=ws
        )
        shell.load_workspace_data(shell.current_workspace_dir)
        created_workspace = True

    # This run clears the workspace's snapshot and records itself in the
    # engagement history: hold the history until that is written, so a platform
    # scan of the same workspace (which replaces the ledger when it ends) cannot
    # run beside it. Inside the platform this is the run's own execution
    # workspace, which nothing else claims.
    if not _claim_ci_engagement_history(shell):
        return 2

    # The client's cleanup-only account: passed with this run (--cleanup-* flags,
    # then ADSCAN_CLEANUP_* environment, then the scan config section; held for
    # this run only), else the one saved in the workspace, announced as such.
    # After the workspace load on purpose: the load restores the saved account.
    from adscan_core.cleanup_account_cli import CleanupAccountArguments  # noqa: PLC0415
    from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
        load_cleanup_credential_for_run,
    )

    load_cleanup_credential_for_run(
        shell, arguments=CleanupAccountArguments.from_namespace(args)
    )
    # The asset-level engagement scope, recorded after the workspace load (the
    # load rehydrates the scope an earlier run recorded) and before anything is
    # sent. A run that names a scope replaces the recorded one; a run that names
    # none keeps it. A domain controller the scope excludes, or an allow entry
    # the directory shows to be ambiguous, stops the run here with exit 2.
    if not _apply_ci_asset_scope(shell, args, deps):
        return 2
    # With an account set, state what it can undo in scope (printed, never asked:
    # ``ci`` is unattended). A fresh workspace knows no domain yet; the checklist
    # is printed again before the first attack step, once the directory is read.
    from adscan_internal.services.cleanup_capability import print_once  # noqa: PLC0415

    print_once(shell, force=True)

    # --- Premium session header ---
    _ci_domain = str(getattr(args, "domain", "") or "")
    _ci_dc = str(getattr(args, "dc_ip", "") or "")
    _ci_user = str(getattr(args, "username", "") or "")
    _ci_cred = (
        f"{_ci_user} / {_ci_domain.upper()}" if _ci_user and _ci_domain else _ci_user
    )
    print_session_header(
        SessionHeader(
            workspace=str(shell.current_workspace or ""),
            target_domain=_ci_domain,
            dc_ip=_ci_dc,
            credential_label=_ci_cred,
            scan_mode="ci",
        )
    )

    # Scan policy (``checks``) and scan pace (``pacing``, ``--pacing``,
    # ``--pacing-set``): resolved once, after the workspace is open so its
    # persisted controls are the fallback, and before anything sends traffic.
    # A policy that cannot be resolved aborts the run (exit 2), exactly like a
    # malformed scan config: a policy never degrades to "run everything".
    from adscan_internal.cli.scan_policy_cmd import print_ci_scan_controls
    from adscan_internal.services.scan_controls import (
        ScanControlsError,
        apply_ci_scan_controls,
        print_execution_decision,
        stamp_unattended_entry,
    )

    if policy_name:
        from adscan_internal.services.saved_scan_policies import scan_config_with_saved_policy

        try:
            shell.scan_config = scan_config_with_saved_policy(
                shell.scan_config, policy_name, workspace_dir=shell.current_workspace_dir
            )
        except SavedPolicyError as exc:
            print_error(str(exc))
            deps.exit(2)
            return 2

    # --pace-profile <name>: a saved pace profile, looked up once the workspace
    # is open (a workspace profile wins over a global one). An unknown name
    # aborts the run like an unknown policy.
    pace_profile = None
    pace_profile_name = str(getattr(args, "pace_profile", None) or "").strip()
    if pace_profile_name:
        from adscan_internal.cli.pace_profile_cmd import resolve_ci_profile  # noqa: PLC0415
        from adscan_internal.services.saved_pace_profiles import (  # noqa: PLC0415
            SavedPaceProfileError,
        )

        try:
            pace_profile = resolve_ci_profile(pace_profile_name, shell.current_workspace_dir)
        except SavedPaceProfileError as exc:
            print_error(str(exc))
            deps.exit(2)
            return 2

    # The run entry decides whether the policy's attack steps run on their own
    # (execution spec § 4). Stamped before the policy so every gate sees it.
    stamp_unattended_entry(shell, "ci")
    # A scheduled run on the platform carries its own execution mode: it runs
    # the policy's enabled attack steps on its own (founder decision
    # 2026-11-23). The policy's step set is unchanged.
    from adscan_core.scan_policy.execution import stamp_run_execution  # noqa: PLC0415

    stamp_run_execution(shell, getattr(shell.scan_config, "run_execution", None))
    try:
        print_ci_scan_controls(
            apply_ci_scan_controls(
                shell,
                scan_config=shell.scan_config,
                cli_level=getattr(args, "pacing", None),
                cli_assignments=getattr(args, "pacing_set", None),
                workspace_dir=shell.current_workspace_dir,
                non_interactive=True,
                pace_profile=pace_profile,
            )
        )
    except ScanControlsError as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Invalid scan policy or scan pace: {exc}")
        deps.exit(2)
        return 2
    # One-shot callout framing how this run decides, printed once the policy
    # and its execution mode are known: "no prompts, defaults applied" for an
    # unattended run, the two questions the console answers for a run whose
    # policy decides during the scan. Always shown: the cost of redundancy is
    # much lower than an operator surprised by a decision taken (or asked).
    _print_ci_mode_callout(shell)
    print_execution_decision(shell)
    # The steps the policy leaves out for want of a cleanup account, all named,
    # and the ways out with today's flags. Printed, never asked: an unattended
    # run keeps the policy's defaults.
    from adscan_internal.cli.cleanup_dependent_notice import (  # noqa: PLC0415
        print_ci_notice,
    )

    print_ci_notice(shell)
    # Lab / CTF on the Enterprise appliance: refused unless the client's
    # administrator turned it on (adscan_core.scan_policy.lab_policy). Exit 78
    # with the reason beside the run, like a license refusal, so the worker
    # stores the same sentence.
    from adscan_internal.cli.enterprise_license_gate import (  # noqa: PLC0415
        LICENSE_BLOCKED_EXIT_CODE as _LAB_REFUSED_EXIT,
        ensure_lab_policy_allowed,
    )

    if not ensure_lab_policy_allowed(shell):
        deps.exit(_LAB_REFUSED_EXIT)
        return _LAB_REFUSED_EXIT

    # Refuse to silently wipe an operator's interactive ``adscan start`` work.
    # Checked BEFORE the pace autosave below, which would re-stamp the workspace
    # as a ``ci`` snapshot on disk and defeat the guard on a retry.
    _interactive_guard_rc = guard_ci_clear_against_interactive_work(shell, args)
    if _interactive_guard_rc is not None:
        deps.exit(_interactive_guard_rc)
        return _interactive_guard_rc
    announce_ci_workspace_replacement(shell, args)

    try:
        shell.save_workspace_data()
    except Exception as exc:  # noqa: BLE001 - persisting the pace is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    from adscan_internal.cli.common import build_telemetry_context
    from adscan_internal.services.scan_controls import workspace_type  # noqa: PLC0415

    telemetry_context = build_telemetry_context(shell=shell, trigger="ci_start")

    telemetry.set_cli_telemetry(shell.telemetry, context=telemetry_context)
    session_properties = {
        "$set": {"installation_status": "installed"},
        "mode": "ci",
        "scan_type": workspace_type(shell),
        "scan_mode": getattr(args, "mode", None),
        "preflight_check_passed": bool(preflight_result.passed),
        "preflight_check_fix_attempted": bool(preflight_result.fix_attempted),
        "preflight_check_overridden": bool(preflight_result.overridden),
        **telemetry_context,
    }
    telemetry.capture("session_start", properties=session_properties)

    shell.interface = args.interface
    # Split-DC/DNS (issue #15): a separate AD-zone DNS server for segmented
    # networks. Stash it session-wide so every resolver-update path picks it up
    # (unauth discovers the domain FROM the DC, so the domain key may not exist
    # yet), and persist it under the known domain for auth mode.
    _ci_dns_server = str(getattr(args, "dns_server", "") or "").strip()
    if _ci_dns_server:
        shell._pending_dns_server = _ci_dns_server
        _ci_dns_domain = str(getattr(args, "domain", "") or "").strip()
        if _ci_dns_domain:
            shell.domains_data.setdefault(_ci_dns_domain, {})["dns_server"] = _ci_dns_server
    try:
        from adscan_internal.services.myip_staleness import check_and_refresh_myip

        check_and_refresh_myip(shell, context="ci_start")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_verbose(
            "CI could not auto-configure myip from the selected interface: "
            f"{mark_sensitive(str(exc), 'detail')}"
        )
    shell.auto = True

    from adscan_internal.services.engagement.coverage_recorder import (
        finalize_run_coverage,
    )

    # Engagement history (PRO): a workspace scanned before the ledger existed is
    # imported from its flat artifacts now, before this run overwrites them.
    from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415

    from adscan_internal.services.engagement.importer import (  # noqa: PLC0415
        import_before_run,
    )

    import_before_run(shell.current_workspace_dir, at=_dt.now(_tz.utc).isoformat())
    success, operator_stopped = run_ci_scan(shell, args)
    # "Finish now": the operator ended the scan early and asked for the report
    # with what was found. Not a success (the phases left were not run, and the
    # exit status says "incomplete"), but the deliverable is rendered: its
    # operator-stop block declares every phase that did not run.
    operator_finished = (not operator_stopped) and ci_scan_finished_by_operator()
    if operator_finished:
        # The record the platform reads to land this exit 3 as a finished
        # assessment, in this run's own summary (never seeded into a later run).
        from adscan_core.scan_control import scan_control  # noqa: PLC0415
        from adscan_internal.services.scan_outcome_telemetry import (  # noqa: PLC0415
            stamp_operator_finish,
        )

        _finish = scan_control().last_finish_request
        stamp_operator_finish(
            shell,
            requested_by=str(getattr(_finish, "requested_by", "") or ""),
            source=str(getattr(_finish, "source", "") or ""),
        )
    if operator_stopped or operator_finished:
        success = False
    # The license refused every environment this run tried to assess (its
    # environment entitlement is used up): no report, and exit 78 below so the
    # appliance worker stores the license reason. A refused TRUSTED forest
    # beside an admitted primary one does not land here.
    from adscan_internal.cli.enterprise_license_gate import (  # noqa: PLC0415
        environment_refused_for_run,
        record_scan_identity_usage,
    )

    environment_refused = environment_refused_for_run(shell)
    if environment_refused:
        success = False
    # A run that reached its end is still not a successful assessment when the
    # target domain's collection and attack-path discovery never completed: it
    # holds no evidence about whether the domain resisted compromise. Exit with
    # a status of its own so the appliance worker records it as incomplete, and
    # never render a deliverable from it.
    assessment_gap: tuple[str, ...] = ()
    if success and args.mode == "auth":
        assessment_gap = _ci_assessment_gap(shell, str(args.domain or ""))
        if assessment_gap:
            success = False
    finalize_run_coverage(shell, success=bool(success))
    if args.mode == "auth" and args.domain and shell.current_workspace_dir:
        # technical_report.json carries the same completeness verdict as the
        # exit status and coverage.json (scan_progress SSOT).
        from adscan_internal.services.scan_progress import (  # noqa: PLC0415
            sync_assessment_integrity_to_report,
        )

        sync_assessment_integrity_to_report(shell, str(args.domain), create=True)
    # Licence usage: scoped Enterprise licences record enabled identities; a PRO
    # licence records each domain's band, size counts and how the run ended
    # (read from the coverage just finalised). From the workspace now, before
    # an ephemeral workspace is removed below.
    record_scan_identity_usage(shell)

    # Flag validation is a lab activity (genuinely environment), and only for a
    # lab that has flags: a GOAD run has none, so it must not exit 2 for them.
    should_validate_flags = (
        success and policy_settings.is_lab(shell) and _ci_lab_has_capture_flags(shell)
    )
    flags_valid = not should_validate_flags
    if should_validate_flags and shell.current_workspace_dir:
        flags_dir = os.path.join(shell.current_workspace_dir, "flags")
        user_flag_path = os.path.join(flags_dir, "user.txt")
        root_flag_path = os.path.join(flags_dir, "root.txt")

        user_flag_exists = os.path.exists(user_flag_path)
        root_flag_exists = os.path.exists(root_flag_path)

        if user_flag_exists and root_flag_exists:
            flag_pattern = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
            try:
                with open(user_flag_path, "r", encoding="utf-8") as file:
                    user_flag = file.read().strip()
                with open(root_flag_path, "r", encoding="utf-8") as file:
                    root_flag = file.read().strip()

                if flag_pattern.match(user_flag) and flag_pattern.match(root_flag):
                    flags_valid = True
                    print_success("Flags validation passed:")
                    print_success(f"   User flag: {user_flag}")
                    print_success(f"   Root flag: {root_flag}")
                else:
                    print_warning("Flags found but format is invalid:")
                    if not flag_pattern.match(user_flag):
                        print_warning(f"   User flag format invalid: {user_flag}")
                    if not flag_pattern.match(root_flag):
                        print_warning(f"   Root flag format invalid: {root_flag}")
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_error("Error reading flag files.")
                print_exception(show_locals=False, exception=exc)
        else:
            missing = []
            if not user_flag_exists:
                missing.append("user.txt")
            if not root_flag_exists:
                missing.append("root.txt")
            print_warning(f"Flag files not found: {', '.join(missing)}")

    # Resolve the durable operator_confirmed AD objects (machine account, RBCD,
    # KeyCredentialLink) BEFORE the report renders, so the deliverable shows
    # their final state (reverted / kept / manual_required) instead of
    # "in progress". do_exit() calls the same hook again; it is a no-op then,
    # because every resolved entry is terminal.
    try:
        from adscan_internal.cli.relay_rbcd import (  # noqa: PLC0415
            run_operator_confirmed_exit_cleanup,
        )

        run_operator_confirmed_exit_cleanup(shell)
    except Exception as exc:  # noqa: BLE001 — never block the report on cleanup
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
    # The final retry pass, before the report, so the deliverable shows what the
    # best credential of the run could still undo (do_exit runs it again for
    # whatever the ACL exit cleanup leaves; already-tried principals are skipped).
    try:
        from adscan_internal.services.final_revert_pass import (  # noqa: PLC0415
            run_final_revert_retry_pass,
        )

        run_final_revert_retry_pass(shell)
    except Exception as exc:  # noqa: BLE001 — never block the report on cleanup
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)

    # The scan-policy disclosure was stamped during execution, before the revert
    # pass above confirmed the reverts, so its persisted cleanup-account verdict
    # counts undercount what was reverted. Re-derive them from the now-final
    # ledger so the persisted technical_report (and the web platform that ingests
    # it) reads the same section-14 truth the report renderers reconcile to.
    try:
        from adscan_internal.services.revert_permission import (  # noqa: PLC0415
            restamp_persisted_revert_verdicts,
        )

        restamp_persisted_revert_verdicts(shell)
    except Exception as exc:  # noqa: BLE001 — never block the report on a refresh
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)

    report_file_path = None
    # A finished-early run renders the report too, never after a licence
    # refusal or a scope error (nothing there may be reported as an assessment).
    from adscan_internal.services.engagement_scope_principals import (  # noqa: PLC0415
        run_scope_error as _run_scope_error,
    )

    deliverable_requested = ci_delivers_report(
        success=bool(success),
        operator_finished=operator_finished,
        environment_refused=bool(environment_refused),
        scope_error=bool(_run_scope_error(shell)),
        flags_valid=flags_valid,
        report_requested=bool(getattr(args, "generate_report", False)),
    )
    if deliverable_requested:
        # Chapter 4: Reporting
        print_phase_chapter(_chapter(4))
        emit_phase("report_generation")
        print_info("Generating report as requested...")
        # The deliverables state the assessment duration: bring it up to the
        # moment they are rendered (the scan body wrote it minutes ago, before
        # the technical report and the final cleanup pass).
        try:
            from adscan_internal.services.scan_outcome_telemetry import (  # noqa: PLC0415
                restamp_scan_summary_duration,
            )

            restamp_scan_summary_duration(shell)
        except Exception as exc:  # noqa: BLE001 - never block the report on timing
            telemetry.capture_exception(exc)
            print_exception(show_locals=False, exception=exc)
        if shell.current_workspace_dir:
            report_json_path = os.path.join(
                shell.current_workspace_dir, "technical_report.json"
            )
            report_format = "pdf"
            frameworks_raw = getattr(args, "frameworks", None)
            frameworks = (
                [f.strip() for f in frameworks_raw.split(",") if f.strip()]
                if frameworks_raw
                else None
            )
            # A render that raises must never turn a finished scan into a
            # failed one: the results stand, the deliverable is reported failed
            # (exit CI_EXIT_DELIVERABLE_FAILED) and can be rendered again.
            try:
                report_file_path = _run_ci_report_generation(
                    shell,
                    args,
                    report_json_path=report_json_path,
                    report_format=report_format,
                    frameworks=frameworks,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(show_locals=False, exception=exc)
                report_file_path = None
            if not report_file_path:
                print_warning("Report generation failed")
        else:
            print_warning("Workspace directory not available, cannot generate report")

    from adscan_core.ci_exit_codes import (  # noqa: PLC0415
        CI_EXIT_ASSESSMENT_INCOMPLETE,
        CI_EXIT_DELIVERABLE_FAILED,
    )

    exit_code = resolve_ci_exit_code(
        success=bool(success),
        flags_valid=flags_valid,
        should_validate_flags=should_validate_flags,
        environment_refused=bool(environment_refused),
        license_blocked_exit_code=LICENSE_BLOCKED_EXIT_CODE,
        assessment_gap=assessment_gap,
        deliverable_failed=deliverable_requested and not report_file_path,
        operator_stopped=operator_stopped or operator_finished,
    )
    # A run the engagement scope ended (the directory showed the scan credential
    # to be an excluded account) is a configuration error, like one caught
    # before the first contact: exit 2, never "incomplete" and never 0.
    from adscan_internal.services.engagement_scope_principals import (  # noqa: PLC0415
        run_scope_error,
    )

    scope_ended_run = bool(run_scope_error(shell))
    if scope_ended_run:
        from rich.markup import escape  # noqa: PLC0415

        print_error(escape(run_scope_error(shell)))
        exit_code = 2
    if scope_ended_run:
        # Its own line: not a flags failure, and not a stop somebody asked for.
        print_error(
            "CI scan stopped: the account it signs in with is excluded from the "
            "engagement scope, so nothing more was sent. Use an account inside the "
            "scope, or correct the scope, and run it again."
            + ("" if report_file_path else " No report was generated.")
        )
    elif exit_code == 0 and should_validate_flags:
        print_success("CI scan finished successfully with flags validated.")
    elif exit_code == 0:
        print_success("CI scan finished successfully.")
    elif exit_code == 2:
        print_error("CI scan completed but flags validation failed.")
    elif exit_code == CI_EXIT_DELIVERABLE_FAILED:
        print_error(
            "CI scan completed and its results are in the workspace, but the "
            "deliverable did not render. Render it again without rescanning: "
            "adscan deliver --workspace <name> with the same report options."
        )
    elif environment_refused:
        print_error(
            "CI scan stopped: the license does not allow assessing this target "
            "(see the license message above)."
        )
    elif operator_finished and exit_code == CI_EXIT_ASSESSMENT_INCOMPLETE:
        print_warning(
            "CI scan finished early by the operator: the phases left were not run, "
            "pending changes were undone, and the report covers what was found "
            "and states what was not run."
            + ("" if report_file_path else " The report did not render.")
        )
    elif operator_stopped and exit_code == CI_EXIT_ASSESSMENT_INCOMPLETE:
        print_error(
            "CI scan stopped before it finished (interrupt or platform request). "
            "Results collected so far are in the workspace and the coverage record "
            f"declares what was not assessed. {_incomplete_run_report_sentence(shell)}"
        )
    elif exit_code == CI_EXIT_ASSESSMENT_INCOMPLETE:
        print_error(
            f"CI scan incomplete for {mark_sensitive(str(args.domain), 'domain')}: "
            f"{_describe_phases(assessment_gap)} did not complete, so this run "
            "cannot say whether the domain held. "
            f"{_incomplete_run_report_sentence(shell)} See the log above for the "
            "step that ended the scan early."
        )
        for detail in _describe_gap_details(shell, str(args.domain or ""), assessment_gap):
            print_error(f"  {detail}")
    else:
        print_error("CI scan failed. Check the logs above for details.")

    artifact_report_path = None
    if report_file_path and os.path.exists(report_file_path):
        print_success(f"Report generated successfully: {report_file_path}")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            artifacts_dir = os.path.join(os.getcwd(), "artifacts")
            os.makedirs(artifacts_dir, exist_ok=True)
            artifact_report_path = os.path.join(
                artifacts_dir, os.path.basename(report_file_path)
            )
            try:
                shutil.copy2(report_file_path, artifact_report_path)
                print_info(
                    f"Report copied to artifacts directory: {artifact_report_path}"
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning(f"Failed to copy report to artifacts directory: {exc}")
                artifact_report_path = None

    # Engine contract (adscan run --plan): note which workspace this run used and
    # whether the run is about to remove it. Nothing is written here; legacy ci
    # behaves exactly as before. `adscan run` writes run_summary.json and the
    # artifact manifest after this handler (and so after do_exit) returns, and
    # never for a workspace the run removed.
    from adscan_internal.services.engagement.run_summary import (  # noqa: PLC0415
        note_run_workspace,
    )

    # The workspace and its report are the run's output, so ci KEEPS its
    # workspace by default (adscan_internal/workspaces/retention.py).
    # ``--ephemeral`` opts in to deleting the workspace this run created.
    # ``--output DIR`` copies the report out (the launcher mounts DIR).
    copied_report_path = _copy_ci_report_out(
        report_file_path,
        getattr(args, "output", None),
        kit_files=getattr(args, "_ci_kit_files", None),
    )
    ephemeral_requested = bool(getattr(args, "ephemeral", False))
    ephemeral = bool(created_workspace and ephemeral_requested)
    # Never delete the only copy of the report the run was asked for (the
    # up-front gate requires --output; this covers a copy that failed).
    report_at_risk = ephemeral and _workspace_holds_undelivered_report(
        shell.current_workspace_dir,
        report_file_path,
        copied_out_to=copied_report_path or artifact_report_path,
    )
    workspace_removed = ephemeral and not report_at_risk
    note_run_workspace(shell.current_workspace_dir, removed=workspace_removed)
    # Engagement history (PRO / Enterprise): reconcile this run against the
    # workspace's ledger and keep its evidence in runs/<run_id>/. Never for a
    # workspace this run is about to remove; never fails the scan.
    if not workspace_removed:
        from adscan_internal.services.engagement.ledger_writer import (  # noqa: PLC0415
            record_ci_run_in_ledger,
        )

        record_ci_run_in_ledger(shell.current_workspace_dir, clock_released=False)
    # The history is written; let it go before the workspace may be removed.
    _release_ci_engagement_history(shell)

    if report_at_risk:
        print_warning(
            f"Workspace '{mark_sensitive(shell.current_workspace, 'workspace')}' kept "
            "despite --ephemeral: the report could not be copied out and would have "
            "been deleted with it."
        )
    # Shared with ``execute``: delete with --ephemeral (a failed run keeps only
    # logs/), otherwise say where the workspace and the report are.
    close_run_workspace(
        name=shell.current_workspace,
        workspace_dir=shell.current_workspace_dir,
        created=created_workspace,
        ephemeral=workspace_removed or (ephemeral_requested and not created_workspace),
        failed=exit_code != 0,
        report_path=report_file_path,
    )

    # --- End-of-run loot card ---
    try:
        if ci_scan_started(operator_stopped=operator_stopped or operator_finished):
            # Chapter 5: Loot — final act, the loot card is its centrepiece.
            if deliverable_requested and report_file_path:
                _mark_ci_phases_done(4)
            print_phase_chapter(_chapter(5))
            _loot_domain = str(
                getattr(args, "domain", "") or getattr(shell, "current_domain", "") or ""
            )
            print_session_loot_card(
                _build_ci_loot_card(
                    shell,
                    _loot_domain,
                    elapsed_seconds=time.monotonic() - _ci_started_at,
                )
            )
        else:
            # The run stopped in preflight (or was refused before it): no phase
            # ran, so nothing is ticked and there is no summary of results.
            print_warning(CI_NOT_STARTED_NOTICE)
    except Exception:  # noqa: BLE001
        pass  # loot card is cosmetic — never block exit

    shell.do_exit(exit=False)
    return exit_code


def ci_delivers_report(
    *,
    success: bool,
    operator_finished: bool,
    environment_refused: bool,
    scope_error: bool,
    flags_valid: bool,
    report_requested: bool,
) -> bool:
    """Whether ``adscan ci`` renders the deliverable for how the run ended.

    A successful run does when it was asked to. A run the operator finished
    early ("Finish now") does too: the report covers what was found and states
    every phase that did not run. Nothing else that is not a success does: a
    crash, a stop, a licence refusal or a scope error never yields a report that
    could be read as an assessment.
    """
    if not report_requested or not flags_valid:
        return False
    if success:
        return True
    return bool(operator_finished and not environment_refused and not scope_error)


def resolve_ci_exit_code(
    *,
    success: bool,
    flags_valid: bool,
    should_validate_flags: bool,
    environment_refused: bool,
    license_blocked_exit_code: int,
    assessment_gap: tuple[str, ...],
    deliverable_failed: bool = False,
    operator_stopped: bool = False,
) -> int:
    """Return ``adscan ci``'s exit status for how the run ended.

    ``operator_stopped`` (the scan control plane stopped the scan: a SIGINT or
    the platform's stop request) reads as an incomplete assessment, never 0.

    ``success`` is already False when ``assessment_gap`` is non-empty (the
    handler clears it), so an incomplete assessment can never read 0: that
    false green is what the release gate's exit-3 row exists to catch.

    ``deliverable_failed`` (a report was asked for after a complete scan and did
    not render) maps to ``CI_EXIT_DELIVERABLE_FAILED`` only when the scan itself
    would have exited 0: it never masks a failed or incomplete scan, and never
    makes a completed one read as failed.
    """
    from adscan_core.ci_exit_codes import (  # noqa: PLC0415
        CI_EXIT_ASSESSMENT_INCOMPLETE,
        CI_EXIT_DELIVERABLE_FAILED,
    )

    if success and (assessment_gap or operator_stopped):
        success = False
    if success:
        if should_validate_flags and not flags_valid:
            return 2
        if deliverable_failed:
            return CI_EXIT_DELIVERABLE_FAILED
        return 0
    if environment_refused:
        return license_blocked_exit_code
    if assessment_gap or operator_stopped:
        return CI_EXIT_ASSESSMENT_INCOMPLETE
    return 1


def _ci_assessment_gap(shell: Any, domain: str) -> tuple[str, ...]:
    """Return the core phases the target domain never completed in this run.

    Empty when a domain was proven compromised (proof needs no further
    evidence) and when collection and attack-path discovery completed. Same
    SSOT as the end-of-scan panel, so the panel and the exit status agree.
    """
    try:
        from adscan_internal.services.scan_outcome_scope import (  # noqa: PLC0415
            resolve_scan_outcome_scope,
        )
        from adscan_internal.services.scan_progress import (  # noqa: PLC0415
            authenticated_assessment_gap,
        )

        if resolve_scan_outcome_scope(shell).domain_compromised:
            return ()
        return authenticated_assessment_gap(shell, domain, verb="start_auth")
    except Exception as exc:  # noqa: BLE001 - never turn a judged run into a crash
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        return ()


def _incomplete_run_report_sentence(shell: Any) -> str:
    """What an incomplete run leaves behind, stated truthfully.

    An incomplete run never renders the client report, but the scan data it
    collected is written as it goes, ``technical_report.json`` included, and that
    file records which phases did not finish. Saying "no report" while that
    file sits in the workspace sent the release gate looking for a bug.
    """
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    if workspace_dir and os.path.isfile(os.path.join(workspace_dir, "technical_report.json")):
        return (
            "No client report was rendered. The data collected so far is in the "
            "workspace (technical_report.json), marked as incomplete."
        )
    return "No report was generated."


def _describe_phases(phase_ids: tuple[str, ...]) -> str:
    """Join the operator-facing titles of ``phase_ids`` ("A and B")."""
    from adscan_internal.services.scan_progress import phase_titles  # noqa: PLC0415

    return " and ".join(phase_titles(phase_ids))


def _describe_gap_details(
    shell: Any, domain: str, phase_ids: tuple[str, ...]
) -> tuple[str, ...]:
    """Return "<Phase>: <what did not finish>" for each phase marked incomplete."""
    try:
        from adscan_internal.services.scan_progress import (  # noqa: PLC0415
            incomplete_phases,
            phase_titles,
        )

        marks = incomplete_phases(shell, domain)
        lines: list[str] = []
        for phase_id, title in zip(phase_ids, phase_titles(phase_ids)):
            detail = str((marks.get(phase_id) or {}).get("detail") or "").strip()
            if detail:
                lines.append(f"{title}: {detail[:1].upper()}{detail[1:]}.")
        return tuple(lines)
    except Exception as exc:  # noqa: BLE001 - a detail line never changes the verdict
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        return ()


def run_generate_report(
    shell: object,
    report_file: str,
    report_format: str = "pdf",
    report_profile: str = "full",
    frameworks: Optional[list] = None,
    *,
    engine: str = "",
    renderer: str = "",
    template: str = "",
    theme: str = "",
    display_name: str = "",
    language: Optional[str] = None,
) -> Optional[str]:
    """Generate a report from technical report JSON.

    Args:
        shell: Shell instance with license_mode and event_bus
        report_file: Path to technical_report.json
        report_format: Format to generate. Public CLI flows pass "pdf".
        report_profile: Report profile ("full", "technical", "executive")
        frameworks: Compliance frameworks the operator explicitly selected.
            Valid values: ``adscan_core.compliance_frameworks.FRAMEWORK_KEYS``.
            There is NO default: an empty selection renders no compliance
            mapping, and an AUDIT engagement refuses to render at all until the
            operator chooses (see
            ``adscan_internal.services.compliance_scope``, the resolution SSOT
            shared with ``adscan deliver``).
        engine: PDF engine ("chromium" — the only supported engine). Empty = env/default.
        renderer: Attack-path renderer ("graphviz" | "cytoscape"). Empty = env/default.
        template: Report template ("legacy" | "premium"). Empty = env/default.
        theme: Report theme ("corporate_light" | "editorial" | ""). Empty = env/default.
        language: Requested report language (``--lang``). ``None`` follows the
            workspace's ``report_language`` variable, then English. A document
            the registry does not yet list in the language renders whole in
            English with one notice line.

    Returns:
        Path to generated report file, or None on failure
    """
    if ReportService is None or ReportGenerationConfig is None:
        # LITE — the PRO report service is stripped from the image. Render the
        # self-contained HTML exposure report from the scan's own data instead.
        # This is the single LITE render path shared by the REPL
        # ``generate_report`` verb and ``adscan ci`` (the tier decides the
        # output; there is no flag). Returns the written ``.html`` path so CI's
        # artifact handling picks it up like any other report.
        from adscan_internal.services.post_scan_report import (
            TRIGGER_CI,
            generate_report_with_telemetry,
            get_post_scan_report_path,
        )

        # An engagement workspace already had its exposure report rendered at
        # scan completion. Re-rendering here would write a second timestamped
        # pair of files and print the same panel twice, so reuse the artifact
        # this run already produced.
        already_rendered = get_post_scan_report_path(shell)
        if already_rendered and os.path.exists(already_rendered):
            return already_rendered

        return generate_report_with_telemetry(
            shell, trigger=TRIGGER_CI, report_file=report_file, language=language
        )

    if not os.path.exists(report_file):
        print_error(f"Report file not found: {report_file}")
        return None

    report_format_lower = report_format.lower()
    if report_format_lower not in {"word", "pdf"}:
        print_error(f"Invalid format '{report_format}'. Valid formats: word, pdf")
        return None
    report_profile_lower = report_profile.lower()
    if report_profile_lower not in {"full", "technical", "executive", "sample"}:
        print_error(
            f"Invalid profile '{report_profile}'. "
            "Valid profiles: full, technical, executive, sample"
        )
        return None

    workspace_dir = Path(os.path.dirname(report_file)) if report_file else Path.cwd()

    # Compliance scoping — resolved through the SSOT ``adscan deliver`` also
    # calls, so the two entry points can never disagree about the same
    # decision again. An AUDIT engagement refuses to render a conformance
    # verdict the operator never scoped; a ctf or unclassified workspace
    # renders with no mapping and says so out loud. Reached by BOTH
    # ``adscan ci --generate-report`` and ``adscan report`` (which calls this
    # function), so neither needs its own framework default.
    from adscan_internal.services.compliance_scope import (
        announce_compliance_scope,
        missing_framework_error,
        persist_compliance_decision,
        resolve_compliance_scope,
    )

    scope = resolve_compliance_scope(
        explicit=frameworks, shell=shell, workspace_dir=workspace_dir
    )
    if scope.missing_required:
        print_error(
            missing_framework_error(
                rerender_hint=(
                    f"adscan report --workspace {workspace_dir.name} "
                    "--frameworks <keys>"
                )
            )
        )
        return None
    announce_compliance_scope(scope)
    # Record the decision this render runs under, so the report states an
    # explicit "no framework applies" as the assessor's decision.
    persist_compliance_decision(scope)
    frameworks = scope.as_list()

    report_path = Path(report_file)
    print_info_verbose(
        f"Using technical report source: {mark_sensitive(str(report_path), 'path')}"
    )

    report_service = ReportService(
        event_bus=getattr(shell, "event_bus", None),
        license_mode=getattr(shell, "license_mode", None),
    )

    config = ReportGenerationConfig(
        report_file=report_path,
        format=report_format_lower,
        profile=report_profile_lower,
        workspace_dir=workspace_dir,
        frameworks=frameworks,
        engine=engine,
        renderer=renderer,
        template=template,
        theme=theme,
        display_name=display_name,
        # The session's live change ledger. This report renders mid-run, before
        # the ledger file is necessarily flushed, so without it the engagement
        # integrity statement reads "the record could not be read" on exactly
        # the run that produced the record.
        ledger=getattr(shell, "environment_change_ledger", None),
    )

    from adscan_core.reporting.i18n import report_language_scope
    from adscan_internal.services.report_language import (
        document_language,
        resolve_run_language,
    )

    try:
        report_language = document_language(
            "executive",
            resolve_run_language(language, shell=shell, workspace_dir=workspace_dir),
        )
    except ValueError as exc:
        print_error(str(exc))
        return None
    with report_language_scope(report_language):
        result_path = report_service.generate_report(config)

    # Offer to open the freshly generated report. Auto-skipped in non-interactive
    # contexts (TTY check + ADSCAN_NONINTERACTIVE), so this is safe to call from
    # both the shell `generate_report` command and `adscan ci`.
    if result_path is not None:
        from adscan_internal.services.host_open import prompt_and_open

        result_path_obj = Path(result_path) if not isinstance(result_path, Path) else result_path
        if result_path_obj.is_file():
            prompt_and_open(result_path_obj, prompt="Open the report now?")

    return str(result_path) if result_path else None



def _ci_lab_has_capture_flags(shell: Any) -> bool:
    """Whether the lab this run targets publishes capture flags to validate.

    Asked only on a lab policy. A GOAD run has no ``user.txt`` / ``root.txt``,
    so treating their absence as "flags validation failed" (exit 2) reported a
    complete, successful run as a failure to every unattended caller and skipped
    the report it asked for. An unknown lab keeps the check (see
    ``lab_publishes_capture_flags``).
    """
    from adscan_core.lab_catalog import lab_publishes_capture_flags  # noqa: PLC0415

    if lab_publishes_capture_flags(getattr(shell, "lab_provider", None)):
        return True
    print_info(
        "This lab publishes no capture flags, so flag validation does not apply "
        "to this run."
    )
    return False


def _ci_retention_flags_ok(args: object) -> bool:
    """Refuse ``--ephemeral --generate-report`` without ``--output``.

    Refusing before the scan, rather than deleting the report or silently
    keeping the workspace after it, is the only option that neither throws away
    the run's output nor contradicts the flag the operator passed.
    """
    if not getattr(args, "ephemeral", False) or not getattr(args, "generate_report", False):
        return True
    if getattr(args, "output", None):
        return True
    print_error(
        "--ephemeral deletes the workspace that holds the report: pass --output DIR "
        "to keep a copy of the report, or drop --ephemeral to keep the workspace."
    )
    return False


def _copy_ci_report_out(
    report_file_path: Optional[str],
    output_dir: Optional[str],
    *,
    kit_files: Optional[list] = None,
) -> Optional[str]:
    """Copy the generated report (and its HTML twin) into ``--output``.

    When the run rendered more than the report (``--only report,playbook``),
    the kit ZIP and every other PDF it produced are copied too, so the folder
    holds what was asked for. A report-only run copies the PDF and its HTML
    twin, as it always has.

    Returns:
        The copied PDF path, or None when there was nothing to copy or it failed.
    """
    if not output_dir or not report_file_path or not os.path.exists(report_file_path):
        return None
    try:
        # The shared deliverable-destination SSOT copies (the REPL copy step and
        # the LITE report use the same function); the workspace copy stays.
        from adscan_core.deliverable_destination import copy_to_destination  # noqa: PLC0415

        html_twin = os.path.splitext(report_file_path)[0] + ".html"
        files = [report_file_path, html_twin]
        produced_pdfs = [f for f in (kit_files or []) if str(f).lower().endswith(".pdf")]
        if len(produced_pdfs) > 1:
            files += [str(f) for f in kit_files or [] if str(f) not in files]
        copy_to_destination(files, output_dir)
        copied = os.path.join(output_dir, os.path.basename(report_file_path))
        print_success(f"Report copied to the --output folder: {os.path.basename(copied)}")
        return copied
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(f"Could not copy the report to --output: {exc}")
        return None


def _workspace_holds_undelivered_report(
    workspace_dir: Optional[str],
    report_file_path: Optional[str],
    *,
    copied_out_to: Optional[str] = None,
) -> bool:
    """True when the only copy of the generated report lives in ``workspace_dir``.

    ``ci`` removes the workspace it auto-created at the end of the run. Before
    this check, ``--generate-report`` wrote the PDF into that workspace and the
    same run then deleted it, so the operator got a success line pointing at a
    file that no longer existed.

    Args:
        workspace_dir: The run's workspace directory.
        report_file_path: The report the run generated, if any.
        copied_out_to: Where the report was copied outside the workspace, if it
            was (the GitHub Actions artifact copy).

    Returns:
        True when removing the workspace would remove the report.
    """
    if not workspace_dir or not report_file_path:
        return False
    if not os.path.exists(report_file_path):
        return False
    if copied_out_to and os.path.exists(copied_out_to):
        return False
    workspace_root = os.path.abspath(workspace_dir)
    report = os.path.abspath(report_file_path)
    try:
        return os.path.commonpath([workspace_root, report]) == workspace_root
    except ValueError:
        return False

def _run_ci_report_generation(
    shell: object,
    args: object,
    *,
    report_json_path: str,
    report_format: str,
    frameworks: Optional[list] = None,
) -> Optional[str]:
    """Render ``adscan ci --generate-report`` through the ``deliver`` kit pipeline.

    One pipeline renders every deliverable: ``ci`` builds the ``deliver``
    namespace from the shared report-options model
    (``adscan_core.report_options``) and runs it in-process, so a scan and its
    branded deliverable are one command and render exactly as ``adscan deliver``
    would on the same workspace. The selection defaults to the Security
    Assessment Report alone (:data:`CI_DEFAULT_ONLY`); ``--only`` widens it.

    The PDF it returns is the headline Security Assessment Report of this run
    (published by ``run_deliver`` on the namespace), which CI's artifact copy
    and ``--output`` plumbing consume. Every file the kit produced is kept on
    ``args`` for ``--output`` when the selection is wider than the report.

    LITE images strip the kit engine; ``ci`` is PRO-only there, so the fallback
    to :func:`run_generate_report` (the LITE exposure report) is defensive.

    Returns:
        The path to the Security Assessment Report PDF, or ``None`` on failure.
    """
    try:
        from adscan_internal.cli.deliver import run_deliver_sync as _run_deliver_sync
    except ModuleNotFoundError:
        return run_generate_report(shell, report_json_path, report_format, frameworks=frameworks)

    ns = _ci_deliver_namespace(args, workspace_dir=Path(report_json_path).parent, frameworks=frameworks)
    # The kit reads the change ledger from the workspace. Flush the session's
    # live ledger first: on a first run the file can trail the session by a
    # moment, and the report would then say the record could not be read. This
    # is a read-only, records-nothing flush, so it uses the quiet SSOT accessor
    # (``active_ledger``) rather than a bare getattr or the warning write-seam.
    from adscan_internal.services.ledger_guard import active_ledger  # noqa: PLC0415

    ledger = active_ledger(shell)
    if ledger is not None:
        try:
            ledger.flush()
        except Exception as exc:  # noqa: BLE001 - the render reads what is on disk
            telemetry.capture_exception(exc)
            print_exception(show_locals=False, exception=exc)
    setattr(ns, "_shell", shell)
    rc = _run_deliver_sync(ns)
    if rc != 0:
        return None
    setattr(args, "_ci_kit_files", list(getattr(ns, "_kit_copy_files", []) or []))
    # ``run_deliver`` publishes the headline artefact it actually produced on
    # the namespace. Take it from there rather than rebuilding a staging path:
    # each run stages into its own directory (so a kit can never bundle an
    # earlier run's PDF), and a reconstructed path is exactly how CI used to
    # pick up a stale report when the current run had not produced one.
    headline = getattr(ns, "_headline_pdf", "") or ""
    return headline if headline and Path(headline).is_file() else None


def _ci_deliver_namespace(
    args: object,
    *,
    workspace_dir: Path,
    frameworks: Optional[list],
) -> Any:
    """The ``deliver`` namespace for a CI render, built from the shared model.

    Every deliverable option is copied verbatim from the ``ci`` namespace, so
    nothing ``deliver`` accepts can be lost on the way. Three CI rules apply on
    top: the selection defaults to the report alone, the client falls back to
    the retired ``--display-name`` (and the run plan's ``display_name``), and the
    frameworks are the ones the scan resolved.
    """
    import argparse as _argparse

    from adscan_core.report_options import CI_DEFAULT_ONLY, report_option_values

    values = report_option_values(args)  # type: ignore[arg-type]
    values["only"] = values.get("only") or CI_DEFAULT_ONLY
    values["client"] = (
        values.get("client") or (getattr(args, "display_name", "") or "").strip() or None
    )
    values["frameworks"] = ",".join(frameworks) if frameworks else None
    ns = _argparse.Namespace(
        workspace=str(workspace_dir),
        output=None,
        progress_model=None,
        debug=bool(getattr(args, "debug", False)),
        **values,
    )
    # ``ci`` already said it once, before the scan (see _announce_report_options).
    setattr(ns, "_branding_notice_shown", True)
    # Telemetry tells a scan's report apart from a ``deliver`` run.
    setattr(ns, "_report_entry", "ci")
    # A retired theme was announced before the scan too; do not repeat it, but
    # keep the fact for the theme telemetry.
    from adscan_core.report_options import retired_theme_requested

    if retired_theme_requested(ns):
        setattr(ns, "_retired_theme_notice_shown", True)
    return ns


def _announce_report_options(args: object) -> bool:
    """Validate and announce the deliverable options before the scan starts.

    A scan can run for hours, so a typo in ``--only`` or ``--emit`` and a
    white-label request the install cannot honour are reported at the start,
    not after the scan. Retired report flags print their one deprecation line
    here too. Validation only applies when a report was requested.

    Returns:
        ``False`` when a deliverable option is invalid (the caller exits 2).
    """
    from adscan_core.report_options import (
        CI_DEFAULT_ONLY,
        parse_emit_values,
        parse_only_slugs,
        report_deprecation_notices,
    )

    for notice in report_deprecation_notices(args):  # type: ignore[arg-type]
        print_warning(notice)
    if not getattr(args, "generate_report", False):
        return True
    try:
        parse_only_slugs(getattr(args, "only", None) or CI_DEFAULT_ONLY)
        parse_emit_values(getattr(args, "emit", None))
    except ValueError as exc:
        print_error(str(exc))
        return False
    try:
        from adscan_internal.services.report_branding import whitelabel_downgrade_notice

        notice = whitelabel_downgrade_notice(getattr(args, "branding", None), env=os.environ)
    except Exception as exc:  # noqa: BLE001 - a notice never blocks a scan
        telemetry.capture_exception(exc)
        print_exception(show_locals=False, exception=exc)
        notice = None
    if notice:
        print_warning(notice)
    return True
