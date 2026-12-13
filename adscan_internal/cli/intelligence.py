"""Native Phase 1 orchestration for collection and inventory artifacts."""

from __future__ import annotations

from adscan_core.scan_policy import settings as policy_settings

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, NamedTuple, TYPE_CHECKING, Any

from adscan_internal import telemetry
from adscan_internal.rich_output import (
    mark_sensitive,
    print_error,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_warning,
)
from adscan_internal.services.attack_graph_service import load_attack_graph
from adscan_internal.services.collector.collection_integrity import (
    begin_collection_attempt,
    declare_collection_integrity,
)
from adscan_internal.services.collector.models import (
    COLLECTION_SCOPE_DOMAIN_COMPROMISE,
    COLLECTION_SCOPE_FULL_ASSESSMENT,
)
from adscan_internal.services.collector.orchestrator import (
    CollectionOrchestrator,
    CollectionTiming,
    DomainScope,
)
from adscan_internal.services.collector.audit_analyzer import (
    _days_since_filetime as _ft_to_days,
)
from adscan_internal.services.graph_queries import (
    get_enabled_computers,
    get_enabled_users,
)
from adscan_core.credential_origins import normalize_account_name
from adscan_core.rich_output import print_exception

if TYPE_CHECKING:
    from adscan_core.rich_output_collection import TacticalFinding
    from adscan_core.rich_output_collection import TacticalFindings


@dataclass(frozen=True)
class CollectionCredential:
    """Credential material consumed by CollectionOrchestrator."""

    username: str | None
    password: str | None
    use_kerberos: bool
    ccache_path: str | None = None
    aes_key: str | None = None


def build_collection_credential(
    shell: Any,
    domain: str,
    *,
    auth_username: str | None = None,
    auth_password: str | None = None,
    use_kerberos: bool | None = None,
    ccache_path: str | None = None,
    aes_key: str | None = None,
) -> CollectionCredential:
    """Extract collector credentials from shell domain metadata.

    The username and every piece of secret material come from the SAME
    principal (pairing SSOT ``resolve_principal_credential``): an explicit
    ``auth_username`` is paired with its own password / stored secret, never with
    the domain's active password, ccache or AES key, which belong to whichever
    principal is active. Mixing them sent a wrong secret for a real account on
    every bind (an account-lockout hazard).
    """
    from adscan_internal.services.credential_store_service import (  # noqa: PLC0415
        resolve_principal_credential,
    )

    domain_data = _domain_data(shell, domain)
    auth_mode = str(domain_data.get("auth") or "").strip().lower()
    resolved = resolve_principal_credential(
        getattr(shell, "domains_data", {}),
        domain=domain,
        username=auth_username,
        secret=auth_password,
    )
    username = resolved.username if resolved is not None else None
    active_user = str(domain_data.get("username") or "").strip().lower()
    is_active_principal = bool(username) and str(username).strip().lower() == active_user
    return CollectionCredential(
        username=username or None,
        password=(resolved.secret if resolved is not None else None) or None,
        use_kerberos=(auth_mode == "kerberos")
        if use_kerberos is None
        else use_kerberos,
        ccache_path=ccache_path
        or (domain_data.get("ccache_path") if is_active_principal else None)
        or None,
        aes_key=aes_key
        or (domain_data.get("aes_key") if is_active_principal else None)
        or None,
    )


def _active_principal_aes_key(
    domain_data: dict[str, Any], username: str | None
) -> str | None:
    """Return the domain's stored AES key only when it belongs to ``username``.

    ``domain_data["aes_key"]`` is part of the ACTIVE principal's material; handing
    it to a different username is a wrong-secret pre-auth (a ``badPwdCount``
    increment) on that account.
    """
    active = str(domain_data.get("username") or "").strip().lower()
    if not active or str(username or "").strip().lower() != active:
        return None
    return str(domain_data.get("aes_key") or "").strip() or None


def _domain_data(shell: Any, domain: str) -> dict[str, Any]:
    data = getattr(shell, "domains_data", {}).get(domain, {})
    return data if isinstance(data, dict) else {}


def _has_collection_credential(domain_data: dict[str, Any]) -> bool:
    """Return True when domain metadata has material usable for LDAP collection."""
    return bool(
        domain_data.get("username")
        and (
            domain_data.get("password")
            or domain_data.get("ccache_path")
            or domain_data.get("aes_key")
        )
    )


def _resolve_auth_domain(
    shell: Any, target_domain: str, auth_domain: str | None
) -> str:
    """Resolve the credential domain for native graph collection."""
    explicit_domain = str(auth_domain or "").strip().lower()
    if explicit_domain:
        return explicit_domain

    target_data = _domain_data(shell, target_domain)
    stored_auth_domain = str(target_data.get("auth_domain") or "").strip().lower()
    if stored_auth_domain:
        return stored_auth_domain
    if _has_collection_credential(target_data):
        return target_domain

    current_domain = str(getattr(shell, "domain", "") or "").strip().lower()
    if current_domain and _has_collection_credential(
        _domain_data(shell, current_domain)
    ):
        return current_domain

    return target_domain


def _prepare_native_kerberos_credential(
    shell: Any,
    target_domain: str,
    auth_domain: str,
    credential: CollectionCredential,
    *,
    requested_use_kerberos: bool | None,
) -> CollectionCredential:
    """Prefer Kerberos when ADscan can prepare a ticket for native collection."""
    if requested_use_kerberos is False or not credential.username:
        return credential

    ensure_kerberos = getattr(shell, "_ensure_kerberos_environment_for_command", None)
    if not callable(ensure_kerberos):
        return credential

    try:
        kerberos_ready = bool(
            ensure_kerberos(
                target_domain,
                auth_domain,
                credential.username,
                "adscan-native-graph -k",
            )
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] Kerberos preparation failed: {exc}")
        return credential

    if not kerberos_ready:
        return credential

    auth_domain_data = _domain_data(shell, auth_domain)

    # If the credential already carries its OWN ccache, use it directly.
    if credential.ccache_path:
        return CollectionCredential(
            username=credential.username,
            password=None,
            use_kerberos=True,
            ccache_path=credential.ccache_path,
            aes_key=credential.aes_key or _active_principal_aes_key(auth_domain_data, credential.username),
        )

    # Otherwise mint/get a ccache for THIS EXACT principal from its stored secret
    # (a password, or an NT hash / AES key recovered via DCSync), posture-aware
    # (AES etype + correct salt when AES is enforced). Never fall back to another
    # principal's active ccache (the domain's "active" ccache_path or KRB5CCNAME,
    # which after a DA step is the DA's ticket) — doing so silently re-attributes
    # the whole collection and its sessions to the wrong user. That was the
    # daenerys-labelled refresh actually authenticating as administrator. This is
    # the single-source-of-truth ensure_user_ccache exists to enforce.
    from adscan_internal.services.kerberos_ticket_service import ensure_user_ccache

    dc_ip = str(auth_domain_data.get("pdc") or "").strip() or None
    user_ccache: str | None = None
    try:
        user_ccache = ensure_user_ccache(
            shell,
            user=credential.username,
            domain=auth_domain,
            credential=credential.password or None,  # None -> look up stored hash/AES
            dc_ip=dc_ip,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "native collection: ensure_user_ccache failed for "
            f"{mark_sensitive(credential.username, 'user')}: {exc}"
        )

    if not user_ccache:
        # Could not mint a ccache for this exact principal. Do NOT hijack another
        # principal's active ccache — return the original credential so the
        # transport authenticates as THIS user via its own secret (inline TGT /
        # NTLM), correctly attributed.
        print_info_debug(
            "native collection: no per-user ccache minted for "
            f"{mark_sensitive(credential.username, 'user')}; using its own credential "
            "(not another principal's active ccache)"
        )
        return credential

    return CollectionCredential(
        username=credential.username,
        password=None,
        use_kerberos=True,
        ccache_path=user_ccache,
        aes_key=credential.aes_key or _active_principal_aes_key(auth_domain_data, credential.username),
    )


def _resolve_dc_info(shell: Any, domain: str) -> tuple[str, str | None]:
    """Return DC IP and optional hostname for a domain."""
    domain_data = _domain_data(shell, domain)
    dc_ip = str(domain_data.get("pdc") or "").strip()
    if not dc_ip:
        raise RuntimeError(
            f"No PDC/DC IP configured for domain {mark_sensitive(domain, 'domain')}"
        )
    dc_hostname = str(domain_data.get("pdc_hostname") or "").strip() or None
    return dc_ip, dc_hostname


def _emit_collector_operation_progress(
    target_domain: str,
    *,
    label: str,
    detail: str | None = None,
    current: int | None = None,
    rate: float | None = None,
    elapsed_seconds: float | None = None,
    done: bool = False,
) -> None:
    """Emit one current-operation tick for the share collector long step.

    Live observability only — surfaces "SMB collector · N objects · domain"
    on the platform's current-operation view. The collection has no known object
    total up front, so it is INDETERMINATE: it carries a running ``current`` plus
    the live ``rate`` (objects/sec) and ``elapsed`` but NO ETA (never fabricate
    one without a total). Best-effort and a no-op unless the structured event
    sink is enabled (see ``emit_operation_progress``).

    Pass ``done=True`` on the FINAL tick (collection finished) so the platform's
    live strip clears the operation immediately instead of freezing on the last
    object count.
    """
    try:
        from adscan_internal.cli.ci_events import emit_operation_progress  # noqa: PLC0415

        emit_operation_progress(
            # Web contract: the operation KEY stays "share_collector" (the web
            # matches on it for isHostEnrichmentSweep / the stop button / the
            # widget gate). Only the user-facing label/message reads "SMB
            # collector" now. A full key rename is a deferred CLI↔web change.
            operation="share_collector",
            label=label,
            phase="domain_collection",
            phase_label="Domain Collection",
            current=current,
            rate=rate,
            elapsed_seconds=elapsed_seconds,
            detail=detail,
            done=done,
            message=(
                f"{label} · {current} objects · {detail}"
                if current is not None and detail
                else None
            ),
        )
    except Exception as exc:  # noqa: BLE001 — telemetry must never abort collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


# Minimum wall-clock gap between two live "objects pulled" ticks. Throttles the
# collector progress callback so a fast-growing node count emits at a calm ~1s
# cadence on the platform's current-operation strip instead of flooding it.
_COLLECTOR_PROGRESS_THROTTLE_SECS = 1.2


def _make_collector_progress_callback(target_domain: str):
    """Build a throttled progress callback for the share collector long step.

    The returned callable accepts the running object count and emits at most one
    ``emit_operation_progress`` tick per ``_COLLECTOR_PROGRESS_THROTTLE_SECS``,
    so a climbing count surfaces as live motion ("SMB collector · N objects ·
    domain") without spamming the event sink. The throttle rate-limits emission
    frequency only; the count carried is always the latest value at emit time.
    Pure observability and a no-op without a structured event sink (see
    ``emit_operation_progress``).

    The callback feeds each running count into a shared :class:`ProgressEstimator`
    (the same throughput/elapsed computation the CLI ``ProgressDashboard`` uses)
    so the emitted tick carries the live objects/sec rate and elapsed — matching
    the terminal — without forking a second estimator.
    """
    from adscan_core.tui.progress_dashboard import ProgressEstimator  # noqa: PLC0415

    estimator = ProgressEstimator()
    state = {"last_emit": 0.0}

    def _callback(current: int) -> None:
        # Always observe so rate/elapsed stay accurate even on throttled ticks.
        estimator.observe(int(current))
        now = time.monotonic()
        if now - state["last_emit"] < _COLLECTOR_PROGRESS_THROTTLE_SECS:
            return
        state["last_emit"] = now
        rate = estimator.rate
        _emit_collector_operation_progress(
            target_domain,
            label="SMB collector",
            detail=target_domain,
            current=int(current),
            rate=rate if rate > 0 else None,
            elapsed_seconds=estimator.elapsed_seconds,
        )

    return _callback


def _make_host_progress_callback(target_domain: str):
    """Build a DETERMINATE host-phase progress callback for the share collector.

    The per-host SMB sweep knows its host list up front (LDAP + the 445 gate ran
    first), so unlike the object-count callback it can report a real
    ``hosts done / total`` AND a rolling ETA. The returned callable receives a
    :class:`HostPhaseProgress` snapshot (computed by the SAME
    :class:`ProgressDashboard` that drives the CLI rich.live panel) and routes it
    through :func:`emit_operation_progress` under the SHARED ``share_collector``
    operation key, so the platform's current-operation strip shows
    "342 / 1,847 hosts · ETA 12m" — matching the terminal exactly.

    The host_collector throttles the emit cadence itself (and always fires the
    terminal snapshot), so this callback does no throttling. The ``finished``
    snapshot stamps ``done=True`` so the web strip clears instead of freezing on
    the last host. Best-effort: a telemetry failure never aborts collection.
    """

    def _callback(progress: Any) -> None:
        try:
            from adscan_internal.cli.ci_events import (  # noqa: PLC0415
                emit_operation_progress,
            )

            emit_operation_progress(
                # Web contract: key stays "share_collector" (see note above);
                # only the displayed label/message reads "SMB collector".
                operation="share_collector",
                label="SMB collector",
                phase="domain_collection",
                phase_label="Domain Collection",
                current=int(progress.done),
                total=int(progress.total) if progress.total else None,
                rate=progress.rate,
                eta_seconds=progress.eta_seconds,
                elapsed_seconds=progress.elapsed_seconds,
                detail=target_domain,
                done=bool(progress.finished),
                # Host-keyed message so the strip reads in hosts, not objects.
                message=(
                    f"SMB collector · {int(progress.done)} of {int(progress.total)} "
                    f"hosts · {target_domain}"
                    if progress.total
                    else None
                ),
            )
        except Exception as exc:  # noqa: BLE001 — telemetry must never abort collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    return _callback


def _make_host_stage_timing_beacon(shell: Any, target_domain: str):
    """Build a telemetry beacon for the RUNNING SMB host-phase timing.

    The post-collection ``native_collection_performance`` event only fires when
    collection RETURNS, so a run that never completes — a large estate that runs
    for hours and is then Ctrl+C'd, or an OOM ``SIGKILL`` — leaves no timing in
    the field, exactly the case we most need to size. This beacon is invoked by
    the host_collector on its 250-host progress tick AND on the abort/interrupt
    drain with a snapshot of the live :class:`HostPhaseTiming`, and it FLUSHES
    synchronously (:func:`telemetry.drain_telemetry_dispatch`) so the event
    survives a ``SIGKILL`` / Ctrl+C landing right after — mirroring the
    attack-path discovery beacon. All figures are counts or monotonic-measured
    durations (stage sums, per-host p50/p95/max, outcome histogram, budget
    timeouts) — no host names/IPs. Fully best-effort: it never raises into the
    sweep.

    The host_collector is a shell-free pure service, so the beacon is built here
    (where ``shell`` and the event shape live) and injected as an opaque callable
    — the same layering as ``host_progress_callback``.
    """

    def _beacon(timing: Any, done: int, total: int, *, flush: bool = False) -> None:
        try:
            from adscan_internal.services.collector.host_collector import (  # noqa: PLC0415
                _percentile,
            )

            durations = list(getattr(timing, "per_host_durations", []) or [])
            properties: dict[str, Any] = {
                "domain": mark_sensitive(target_domain, "domain"),
                "hosts_done": int(done),
                "hosts_total": int(total),
                "stage_negotiate_s": round(float(getattr(timing, "negotiate", 0.0)), 2),
                "stage_samr_s": round(float(getattr(timing, "samr", 0.0)), 2),
                "stage_shares_s": round(float(getattr(timing, "shares", 0.0)), 2),
                "host_p50_s": round(_percentile(durations, 50), 2),
                "host_p95_s": round(_percentile(durations, 95), 2),
                "host_max_s": round(max(durations), 2) if durations else 0.0,
                "budget_timeouts": int(getattr(timing, "host_budget_timeouts", 0)),
                "host_outcomes": dict(getattr(timing, "outcome_counts", {}) or {}),
            }
            try:
                from adscan_core.lab_context import (  # noqa: PLC0415
                    build_workspace_telemetry_fields,
                )

                properties.update(
                    build_workspace_telemetry_fields(
                        workspace_type=getattr(shell, "type", None)
                    )
                )
            except Exception:  # noqa: BLE001 — enrichment is best-effort.
                pass
            try:
                from adscan_internal.cli.common import (  # noqa: PLC0415
                    build_lab_event_fields,
                )

                properties.update(
                    build_lab_event_fields(shell=shell, include_slug=False)
                )
            except Exception:  # noqa: BLE001 — lab fields are best-effort.
                pass

            telemetry.capture("native_collection_progress", properties)
            # On the ABORT/interrupt drain, force the beacon onto the wire NOW so a
            # SIGKILL / Ctrl+C landing right after cannot lose it — the atexit disk
            # drain never runs under SIGKILL, so this bounded flush is what makes the
            # final event survive (same as the attack-path discovery beacon). The
            # periodic per-tick beacons stay BUFFERED (flush=False): a synchronous
            # flush every 250 hosts would block the event loop up to 2.5s mid-sweep,
            # and the normal dispatch drains them anyway; only the terminal drain
            # (the run that never completes) needs the guaranteed send.
            if flush:
                try:
                    telemetry.drain_telemetry_dispatch(total_timeout=2.5)
                except Exception:  # noqa: BLE001 — flush is best-effort.
                    pass
        except Exception as exc:  # noqa: BLE001 — beacon must never abort collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    return _beacon


def _resolve_host_cap(shell: Any) -> int:
    """Resolve the active-host cap from the scan config.

    Reads ``shell.scan_config.host_cap`` (the SSOT set by ``adscan ci`` / the web
    scan-config form). Absent/malformed config → 0 (unlimited), so a plain
    interactive run is byte-for-byte the full sweep. The collector still honors
    ``ADSCAN_COLLECTOR_HOST_CAP`` for an env override; this only forwards an
    explicit scan-config value.
    """
    try:
        cap = int(getattr(getattr(shell, "scan_config", None), "host_cap", 0) or 0)
        return cap if cap > 0 else 0
    except Exception:  # noqa: BLE001 — a bad config must never break collection
        return 0


def _resolve_post_host_sweep(
    *,
    shell: Any,
    domain: str,
    host_cancellation: Any,
    domain_timings: Any,
) -> str:
    """Decide what to do after the per-host SMB sweep returns.

    Only an OPERATOR early-stop over Ctrl+C (``requested_source == "cli"``) with
    hosts left to enrich, in an INTERACTIVE run, gets the decision prompt. Every
    other outcome — a completed sweep, a platform-sentinel stop, a proactive
    scale-gate cap/skip, or a non-interactive run — returns ``"stop"`` so the
    scan simply continues with whatever was collected.

    Returns one of ``"continue"`` / ``"stop"`` / ``"exit"``. On ``"exit"`` this
    raises ``KeyboardInterrupt`` (the ONLY exit path, and only ever reached by a
    deliberate menu choice), so it never returns ``"exit"`` to the caller.
    """
    from adscan_internal.cli.host_sweep_decision import (  # noqa: PLC0415
        DECISION_CONTINUE,
        DECISION_EXIT,
        DECISION_STOP,
        coverage_from_timing,
        resolve_host_sweep_stop_decision,
    )

    # Only an operator Ctrl+C stop is a candidate for the prompt. A platform
    # "Stop" (sentinel) or a completed/capped sweep continues silently.
    try:
        requested = bool(host_cancellation.is_requested())
        source = getattr(host_cancellation, "requested_source", "")
    except Exception:  # noqa: BLE001 — a token read must never break the scan
        return DECISION_STOP
    if not requested or source != "cli":
        return DECISION_STOP

    timing = domain_timings.get(domain) if hasattr(domain_timings, "get") else None
    coverage = coverage_from_timing(getattr(timing, "host_coverage", None))
    if coverage is None or coverage.remaining <= 0:
        # Nothing left to enrich (or no coverage recorded): continuing would be a
        # no-op, so proceed with what was collected.
        return DECISION_STOP

    decision = resolve_host_sweep_stop_decision(
        shell=shell, domain=domain, coverage=coverage
    )
    if decision == DECISION_EXIT:
        # The deliberate, explicit exit. Raise so the run ends here — this is the
        # only place Ctrl+C-initiated flow can end ADscan, and it took a menu
        # choice to get here.
        raise KeyboardInterrupt
    return DECISION_CONTINUE if decision == DECISION_CONTINUE else DECISION_STOP


def _make_scale_gate_callback(shell: Any) -> "Callable[[int], Any]":
    """Build the scale-gate decision callback threaded into the host collector.

    Called once by the collector with the 445-reachable host count, at the seam
    where the identity graph is complete and the per-host SMB sweep has not
    started. It renders the premium panel + three-choice prompt (interactive) or
    auto-resolves to the capped default (non-interactive) and returns a
    ``ScaleGateDecision`` the collector honours. Threads ``shell`` so the
    non-interactive predicate resolves correctly under ``adscan ci``.
    """

    def _decide(reachable_hosts: int) -> Any:
        from adscan_internal.services.collector.scale_gate import (
            resolve_scale_gate_choice,
        )

        return resolve_scale_gate_choice(
            reachable_hosts=int(reachable_hosts), shell=shell
        )

    return _decide


def run_native_collection(
    shell: Any,
    target_domain: str,
    *,
    auth_username: str | None = None,
    auth_password: str | None = None,
    auth_domain: str | None = None,
    use_kerberos: bool | None = None,
    ccache_path: str | None = None,
    aes_key: str | None = None,
) -> list[str]:
    """Collect and persist native graph artifacts for one Phase 1 domain."""
    collector_result: Any = None
    try:
        dc_ip, dc_hostname = _resolve_dc_info(shell, target_domain)
        domain_data = _domain_data(shell, target_domain)
        resolved_auth_domain = _resolve_auth_domain(shell, target_domain, auth_domain)
        auth_domain_data = _domain_data(shell, resolved_auth_domain)
        credential = build_collection_credential(
            shell,
            resolved_auth_domain,
            auth_username=auth_username,
            auth_password=auth_password,
            use_kerberos=use_kerberos,
            ccache_path=ccache_path,
            aes_key=aes_key,
        )
        credential = _prepare_native_kerberos_credential(
            shell,
            target_domain,
            resolved_auth_domain,
            credential,
            requested_use_kerberos=use_kerberos,
        )
        auth_kdc = str(
            domain_data.get("auth_kdc") or auth_domain_data.get("pdc") or dc_ip
        )
        scope = DomainScope(
            domain=target_domain,
            dc_address=dc_ip,
            auth_domain=resolved_auth_domain,
            auth_kdc=auth_kdc,
            kerberos_target_hostname=dc_hostname,
        )

        # monotonic: the host wall clock is stepped mid-scan for DC sync, which
        # would corrupt any wall-clock elapsed measured across the step.
        started = time.monotonic()
        # The collection scope follows the policy's objective: a full assessment
        # adds the directory-hygiene collection.
        collection_scope = (
            COLLECTION_SCOPE_FULL_ASSESSMENT
            if policy_settings.runs_full_assessment(shell)
            else COLLECTION_SCOPE_DOMAIN_COMPROMISE
        )
        from adscan_internal import get_console
        from adscan_internal.cli.widgets.intelligence_update import (
            render_intelligence_update,
        )
        from adscan_internal.services.domain_posture import get_posture
        from adscan_internal.services.posture_sink import (
            make_workspace_posture_sink,
        )

        posture_sink = make_workspace_posture_sink(
            shell.domains_data,
            on_finding=lambda finding: get_console().print(
                render_intelligence_update(finding)
            ),
        )
        posture_snapshot = get_posture(shell.domains_data, domain=target_domain)

        from adscan_internal.cli._collection_selector import (
            resolve_collection_selection,
        )

        # Config-first then interactive: when a --scan-config disables one or
        # more optional collectors under phases.steps['domain_collection'], the
        # selection is built from it without prompting; otherwise the interactive
        # prompt runs exactly as today (default = ALL collectors). LDAP always
        # runs regardless.
        selection = resolve_collection_selection(shell, target_domain)
        # Persist the MSSQL toggle for later re-collection triggers (e.g. the
        # ask_for_user_privs followup re-running the collector for a new
        # credential). The Phase-2 MSSQL collector below is gated directly on
        # ``selection.collect_mssql``; the SMB toggles are consumed inline.
        try:
            domain_data["_collect_mssql"] = bool(selection.collect_mssql)
        except Exception:  # noqa: BLE001 — selection persistence is best-effort
            pass

        # Live current-operation telemetry — announce the collector starting so
        # the platform's "current operation" surface lights up at the head of a
        # long step, then reports the object count it pulled at completion. Pure
        # observability: the collector's own logic is untouched.
        _emit_collector_operation_progress(
            target_domain, label="SMB collector", detail=target_domain
        )

        # Operator early-stop for the per-host SMB enrichment sweep. ONE
        # cooperative-cancellation token, two triggers: the CLI Ctrl+C handler
        # (in-process flag) and the platform "Stop host enrichment" button (a
        # sentinel file in this scan's workspace root the collector polls). The
        # token's predicate checks both; the fan-out drains in-flight hosts and
        # continues the scan with the partial host set.
        from adscan_internal.cli.host_sweep_stop import (  # noqa: PLC0415
            HostSweepCancellation,
            cli_host_sweep_stop,
        )
        from adscan_internal.services.collector.host_sweep_cancellation import (  # noqa: PLC0415
            host_sweep_stop_sentinel_path,
        )

        _workspace_root = getattr(shell, "current_workspace_dir", None)

        # This attempt is judged on its own: an earlier attempt's "incomplete"
        # mark is dropped here and re-raised below only if THIS one is cut off.
        begin_collection_attempt(shell, target_domain)

        def _run_sweep_once() -> tuple[Any, Any, Any, Any]:
            # A FRESH cancellation token per sweep pass so a "continue enriching"
            # resume is not pre-cancelled by the prior stop. The panic-proof
            # Ctrl+C handler NEVER exits — it only requests this token's stop and
            # returns; the exit decision is made below, at the call site.
            host_cancellation = HostSweepCancellation(
                sentinel_path=(
                    host_sweep_stop_sentinel_path(_workspace_root)
                    if _workspace_root
                    else None
                )
            )
            # The operator-stoppable "SMB host enrichment" step wraps the
            # per-host sweep ONLY (the orchestrator enters it), never the
            # directory read, the AD CS probes or the graph save: a Ctrl+C there
            # is not a stop of host enrichment, and with both SMB stages
            # deselected the step is never opened.
            result = CollectionOrchestrator().collect_scope(
                shell=shell,
                scopes=[scope],
                credential=credential,
                collection_scope=collection_scope,
                collect_smb=selection.collect_samr,
                collect_shares=selection.collect_shares,
                posture_sink=posture_sink,
                posture_snapshot=posture_snapshot,
                progress_callback=_make_collector_progress_callback(target_domain),
                host_progress_callback=_make_host_progress_callback(target_domain),
                host_stage_timing_beacon=_make_host_stage_timing_beacon(
                    shell, target_domain
                ),
                host_cancellation=host_cancellation,
                host_cap=_resolve_host_cap(shell),
                scale_gate_callback=_make_scale_gate_callback(shell),
                host_sweep_scope=lambda: cli_host_sweep_stop(
                    host_cancellation, shell=shell
                ),
            )
            return result[0], result[1], result[2], host_cancellation

        # Sweep, then offer the post-stop decision. On "continue enriching" the
        # sweep is re-entered; the collector's own resume skip-set (persisted
        # per-host progress) means the second pass skips already-enriched hosts
        # rather than re-scanning them. The loop only repeats on an operator
        # early-stop that the operator then chooses to continue.
        while True:
            counters, collection_results, domain_timings, host_cancellation = (
                _run_sweep_once()
            )
            _decision = _resolve_post_host_sweep(
                shell=shell,
                domain=target_domain,
                host_cancellation=host_cancellation,
                domain_timings=domain_timings,
            )
            if _decision == "continue":
                # Resume the sweep from where it stopped (skip-set applies).
                continue
            break
        elapsed = time.monotonic() - started
        domain_counters = counters.get(target_domain, {})
        _emit_collector_operation_progress(
            target_domain,
            label="SMB collector",
            detail=target_domain,
            current=int(domain_counters.get("nodes", 0) or 0),
            done=True,
        )
        timing = domain_timings.get(target_domain, CollectionTiming())
        print_info_verbose(
            "[intelligence] native collection complete "
            f"domain={mark_sensitive(target_domain, 'domain')} "
            f"nodes={domain_counters.get('nodes', 0)} "
            f"edges={domain_counters.get('edges', 0)} "
            f"elapsed={elapsed:.1f}s "
            f"| ldap={timing.ldap:.1f}s "
            f"adcs={timing.adcs:.1f}s "
            f"host={timing.host_total:.1f}s "
            f"(neg={timing.host_negotiate:.1f}s "
            f"samr={timing.host_samr:.1f}s "
            f"shares={timing.host_shares:.1f}s) "
            f"dns={timing.dns:.1f}s "
            f"post={timing.post_processing:.1f}s"
        )
        _surface_host_enrichment_coverage(shell, target_domain, timing)
        collector_result = collection_results.get(target_domain)
        # Did the collection read the whole directory? A stage cut off mid-read
        # marks Domain Collection incomplete (the run then cannot read as a
        # completed assessment) and the summary panel says what was not read.
        unread_parts = declare_collection_integrity(
            shell, target_domain, collector_result
        )
        # Set the shell's logical domain context to the domain we just collected
        # BEFORE the persist calls below, so save_domain_data() can write
        # variables.json. See _ensure_shell_domain_context for why the automated
        # scan path leaves it unset otherwise.
        _ensure_shell_domain_context(shell, target_domain)
        # Gate the ADCS-ESC finding set BEFORE anything reads or persists it.
        # _populate_adcs_metadata writes the domains_data ADCS flags the ESC15
        # CA-resolution consumes, so it must run first; _run_esc15_confirmation_phase
        # then confirms each ESC15 candidate and removes a hardened (CVE-2024-49019
        # patched) edge from the saved graph. This block MUST precede
        # _print_collection_summary_from_graph (whose tactical-findings panel counts
        # ADCSESC* edges) and _persist_collector_findings, or a patched CA shows a
        # false-positive "ADCS ESC paths" count in the live panel for an edge the
        # confirm dismisses moments later. Both calls depend only on the shell
        # domain context, the in-memory collector_result, and the already-persisted
        # attack graph — nothing the persist calls below produce — so running them
        # here is correct. Opt-out: ADSCAN_NO_ESC15_CONFIRM.
        _populate_adcs_metadata(shell, target_domain, collector_result)
        # What the client's cleanup account can undo, now that this domain's
        # SID, memberships and CAs are known: the first point where the checklist
        # is complete, and BEFORE the AD CS confirmations below request any
        # certificate. Records the block the report and the web read.
        from adscan_internal.services.cleanup_capability import (  # noqa: PLC0415
            refresh_after_collection,
        )

        refresh_after_collection(shell, target_domain)
        _run_esc15_confirmation_phase(
            shell,
            target_domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=resolved_auth_domain,
            auth_kdc=auth_kdc,
        )
        # ESC14 (weak explicit certificate mapping) active confirmation — same
        # early position as the ESC15 confirm, for the same reason: the decisive
        # existence condition (the DCs' StrongCertificateBindingEnforcement mode)
        # is invisible to passive LDAP, so this non-destructive registry read must
        # gate the ADCSESC14 edges BEFORE the tactical-findings panel counts them
        # and before the findings are persisted. Opt-out: ADSCAN_NO_ESC14_CONFIRM.
        _run_esc14_confirmation_phase(
            shell,
            target_domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=resolved_auth_domain,
            auth_kdc=auth_kdc,
        )
        # ESC9 / ESC10 (implicit certificate mapping) active confirmation — same
        # early position and reason as the ESC14/ESC15 confirms: the decisive
        # existence condition (the DCs' StrongCertificateBindingEnforcement mode) is
        # invisible to passive LDAP, so this non-destructive probe must gate the
        # ADCSESC9 / ADCSESC10 edges BEFORE the tactical-findings panel counts them
        # and before the findings are persisted. It reuses the SCBE read the ESC14
        # confirm just memoized (shared observation SSOT), so the DC registry is
        # probed once per scan. Opt-out: ADSCAN_NO_ESC9_CONFIRM.
        _run_esc9_confirmation_phase(
            shell,
            target_domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=resolved_auth_domain,
            auth_kdc=auth_kdc,
        )
        _print_collection_summary_from_graph(
            shell, target_domain, elapsed, unread_parts=unread_parts
        )
        # The posture inventory is merged into BEFORE the findings persist,
        # because the anti-malware control reading emitted there is derived
        # from the merged inventory (every host any run examined), not from
        # this run's hosts alone.
        _persist_defensive_posture_inventory(
            shell, target_domain, collector_result, _workspace_root
        )
        _persist_collector_findings(shell, target_domain, collector_result)
        # Drawn AFTER the findings are recorded: the hygiene panel shows each
        # row's stamped finding rating, so the finding must exist first.
        _print_collector_enrichment_panel(collector_result, target_domain, shell=shell)
        # Record the client-facing endpoint-defense block from what collection
        # just observed. The dump paths record it again after each attempt;
        # this call is what makes a collection-only scan (no credential dump
        # anywhere) still report which hosts were examined, rather than
        # omitting the section as though nothing had been looked at.
        try:
            from adscan_internal.services.endpoint_defense_attempts import (
                record_endpoint_defense_for_domain,
            )

            record_endpoint_defense_for_domain(shell, target_domain)
        except Exception as exc:  # noqa: BLE001 — never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        _persist_machine_pwd_rotation_interval(shell, target_domain, collector_result)
        # ADCS metadata + ESC15 (EKUwu / CVE-2024-49019) confirmation moved EARLIER
        # — see the block right after _ensure_shell_domain_context above. The passive
        # LDAP detector cannot see the CA's patch state, so the active confirmation
        # must gate the graph BEFORE the tactical-findings panel counts ADCSESC*
        # edges and before the findings are persisted.
        # Unified Phase-2 reachability: now that the graph (and enabled_computers)
        # exist, run the single nmap port scan that feeds every collector + the
        # post-auth sweeps + the Phase-3 reachability UI. render=False (Phase 3
        # presents from the persisted report), auto=True (no operator prompt).
        # ADSCAN_NO_PORT_SCAN opts out → collectors keep their existing async
        # floor and Phase 3 falls back to its legacy operator-prompted scan.
        # Best-effort: a scan failure must never abort collection.
        # Seam 4 — nmap port-scan wall-clock (monotonic). The phase may be skipped
        # internally (ADSCAN_NO_PORT_SCAN) and still returns fast → ~0.0s.
        _nmap_started = time.monotonic()
        _run_phase2_port_scan(shell, target_domain)
        nmap_port_scan_s = time.monotonic() - _nmap_started
        # MSSQL authorization collector — Phase-2 peer that consumes the
        # mssql/ips.txt the scan just produced. Uses the already-built
        # CollectionCredential (incl. ccache) so the SSOT detects Kerberos
        # correctly. Gated by the operator's collector selection.
        # Seam 5 — MSSQL collection wall-clock. Defaults to 0.0 when the phase is
        # not selected (or when there are no MSSQL instances → the SSOT returns fast).
        mssql_collection_s = 0.0
        if getattr(selection, "collect_mssql", True):
            _mssql_started = time.monotonic()
            _run_phase2_mssql_collection(shell, target_domain, credential)
            mssql_collection_s = time.monotonic() - _mssql_started
        # Seam 6 — emit AFTER nmap + MSSQL so the event spans the FULL collection.
        # elapsed_full_collection_s is monotonic across the whole do_native_collection.
        # Best-effort / fail-open: a telemetry failure never touches the scan.
        _emit_collection_performance_telemetry(
            shell,
            target_domain,
            domain_counters,
            timing,
            nmap_port_scan_s=nmap_port_scan_s,
            mssql_collection_s=mssql_collection_s,
            elapsed_full_collection_s=time.monotonic() - started,
        )
        # Collection has now resolved the enabled computers to IPs, so an AD
        # segment with no domain controller (a workstation VLAN — where LLMNR
        # victims are) is routable for the first time. Re-run the poisoning
        # launch so a newly found segment gets a background job while the rest
        # of the scan runs. Idempotent per interface; primary domain only (the
        # trust-enum loop must not add a seam); best-effort.
        try:
            from adscan_internal.services.background_jobs import (  # noqa: PLC0415
                reevaluate_poisoning_after_collection,
            )

            reevaluate_poisoning_after_collection(shell, target_domain)
        except Exception as exc:  # noqa: BLE001 — never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Native collection failed: {exc}")
        # The collection ended early: whatever it persisted is not the whole
        # directory, so the phase is incomplete (never silently "done").
        declare_collection_integrity(shell, target_domain, collector_result, aborted=exc)
        # The collector long step ended (in error) — clear the live strip so the
        # "SMB collector" operation never freezes on its last tick after a
        # failed collection. Best-effort, mirrors the success-path done emit.
        _emit_collector_operation_progress(
            target_domain, label="SMB collector", detail=target_domain, done=True
        )
    return []


def _run_phase2_port_scan(shell: Any, target_domain: str) -> None:
    """Run the unified Phase-2 nmap port scan that feeds every collector + sweep.

    Writes ``enabled_computers.txt`` from the freshly built graph, then runs the
    important-port scan producer (``render=False``, ``auto=True``) so every
    ``{service}/ips.txt`` and ``network_reachability_report.json`` exist before
    the MSSQL collector / post-auth sweeps / Phase-3 Host Inventory consume them.

    The scan is additive — the SMB collector keeps its own async 445 floor inside
    ``collect_scope`` (unchanged). Opt-out via ``ADSCAN_NO_PORT_SCAN``: the scan is
    skipped entirely, collectors keep their existing async-connect behavior, and
    Phase-3 Host Inventory falls back to its legacy operator-prompted scan.

    Best-effort: any failure is captured and swallowed — it must never abort
    collection.
    """
    import os

    if os.getenv("ADSCAN_NO_PORT_SCAN"):
        print_info_debug(
            "[phase2-scan] ADSCAN_NO_PORT_SCAN set; skipping the unified nmap "
            f"port scan for {mark_sensitive(target_domain, 'domain')} "
            "(collectors fall back to their async-connect floor)."
        )
        return
    try:
        from adscan_internal.workspaces import DEFAULT_DOMAIN_LAYOUT, domain_subpath

        graph = load_attack_graph(shell, target_domain)
        hosts = [
            _host_inventory_name(computer, target_domain)
            for computer in get_enabled_computers(graph, target_domain)
        ]
        hosts = [host for host in hosts if host]
        if not hosts:
            print_info_debug(
                "[phase2-scan] no enabled computers in the graph for "
                f"{mark_sensitive(target_domain, 'domain')}; skipping port scan."
            )
            return

        workspace_cwd = getattr(shell, "current_workspace_dir", None) or os.getcwd()
        computers_file = domain_subpath(
            workspace_cwd, shell.domains_dir, target_domain, "enabled_computers.txt"
        )
        nmap_dir = domain_subpath(
            workspace_cwd,
            shell.domains_dir,
            target_domain,
            DEFAULT_DOMAIN_LAYOUT.nmap,
        )
        os.makedirs(os.path.dirname(computers_file), exist_ok=True)
        os.makedirs(nmap_dir, exist_ok=True)

        # Write enabled_computers.txt directly (deduped) WITHOUT going through
        # shell._process_computers_list, which would itself trigger the scan and
        # the reachability render — we run the scan ourselves with render=False.
        seen: set[str] = set()
        deduped: list[str] = []
        for host in hosts:
            key = host.strip().lower()
            if not key or key in seen:
                continue
            seen.add(key)
            deduped.append(host.strip())
        with open(computers_file, "w", encoding="utf-8") as handle:
            handle.write("\n".join(deduped) + "\n" if deduped else "")

        print_info_debug(
            "[phase2-scan] running unified important-port scan for "
            f"{mark_sensitive(target_domain, 'domain')} "
            f"({len(deduped)} enabled computers)."
        )
        # render=False: Phase-3 Host Inventory presents the summary from the
        # persisted report. auto=True: no operator confirmation prompt.
        shell.convert_hostnames_to_ips_and_scan(
            target_domain, computers_file, nmap_dir, render=False, auto=True
        )
    except Exception as exc:  # noqa: BLE001 — scan failure must not abort collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[phase2-scan] unified port scan failed for "
            f"{mark_sensitive(target_domain, 'domain')}: {exc}"
        )


def _run_phase2_mssql_collection(
    shell: Any,
    target_domain: str,
    credential: "CollectionCredential",
) -> None:
    """Run the MSSQL authorization collector as a Phase-2 peer (after the scan).

    Consumes ``mssql/ips.txt`` (produced by :func:`_run_phase2_port_scan`) and the
    already-built :class:`CollectionCredential`. The secret is resolved
    ccache-first (``ccache_path`` → ``password`` → ``aes_key``); the SSOT
    (:func:`run_mssql_authorization_collection`) detects a ``.ccache`` path and
    forces Kerberos. This fixes the prior bug where the Phase-3 wrapper read empty
    ``shell.username`` / ``shell.password`` under ccache auth and skipped MSSQL.

    Best-effort: any failure is captured and swallowed.
    """
    try:
        username = (credential.username or "").strip()
        secret = (
            credential.ccache_path or credential.password or credential.aes_key or ""
        )
        if not username or not secret:
            print_info_debug(
                "[mssql-collector] no held credential for "
                f"{mark_sensitive(target_domain, 'domain')}; skipping authorization "
                "collection."
            )
            return
        from adscan_internal.cli.privileges import run_mssql_authorization_collection

        run_mssql_authorization_collection(
            shell,
            domain=target_domain,
            username=username,
            password=secret,
        )

        # Post-compromise: the collection credential is often a domain admin,
        # which is NOT a SQL sysadmin by default (since SQL Server 2008) and reads
        # only the narrow roster its own login can see. The first pass above
        # already surfaced the sysadmin role members (resolved read-only), so now
        # re-collect as a sysadmin we actually hold a credential for — that login
        # reads the FULL roster. Keep-richest guards against the narrower passes
        # overwriting it. Bounded to a couple of extra passes.
        from adscan_internal.services.mssql_sysadmin import select_owned_mssql_sysadmin

        tried: set[str] = {username}
        for _ in range(2):
            picked = select_owned_mssql_sysadmin(shell, target_domain, exclude=tuple(tried))
            if not picked:
                break
            sysadmin_user, sysadmin_secret = picked
            tried.add(sysadmin_user)
            print_info_debug(
                "[mssql-collector] re-collecting as held SQL sysadmin "
                f"{mark_sensitive(sysadmin_user, 'user')} for the full roster"
            )
            run_mssql_authorization_collection(
                shell,
                domain=target_domain,
                username=sysadmin_user,
                password=sysadmin_secret,
            )
    except Exception as exc:  # noqa: BLE001 — MSSQL collection must not abort the phase
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[mssql-collector] Phase-2 authorization collection failed for "
            f"{mark_sensitive(target_domain, 'domain')}: {exc}"
        )


def _emit_collection_performance_telemetry(
    shell: Any,
    domain: str,
    counters: dict[str, int],
    timing: "CollectionTiming",
    *,
    nmap_port_scan_s: float = 0.0,
    mssql_collection_s: float = 0.0,
    elapsed_full_collection_s: float = 0.0,
) -> None:
    """Emit the observability-only ``native_collection_performance`` event.

    Extends the existing event with a per-phase ``stage_seconds`` map spanning the
    FULL collection (LDAP through post-nmap/MSSQL) plus the host-fan-out
    distribution (445-gate, per-host p50/p95/max, outcome histogram). All figures
    are counts or monotonic durations — no secrets, no host names/IPs. ``nmap`` and
    ``mssql`` default to ``0.0`` when a phase was skipped (flag / no instances) so a
    skipped phase never breaks the shape. Fully fail-open: a telemetry failure is
    captured and swallowed, never propagated to the scan.
    """
    try:
        from adscan_core.lab_context import build_workspace_telemetry_fields
        from adscan_internal.cli.common import build_lab_event_fields

        # Per-phase wall-clock map. Every value is a monotonic-measured duration.
        stage_seconds: dict[str, float] = {
            "ldap": round(timing.ldap, 2),
            "adcs": round(timing.adcs, 2),
            "dns": round(timing.dns, 2),
            "post_processing": round(timing.post_processing, 2),
            "gate_probe": round(timing.gate_probe, 2),
            "host_wall": round(timing.host_wall, 2),
            "persist": round(timing.persist, 2),
            "nmap_port_scan": round(nmap_port_scan_s, 2),
            "mssql_collection": round(mssql_collection_s, 2),
        }
        properties: dict[str, Any] = {
            "domain": mark_sensitive(domain, "domain"),
            "nodes": counters.get("nodes", 0),
            "edges": counters.get("edges", 0),
            # Retain every existing elapsed_*_s key for continuity.
            **timing.as_dict(),
            "stage_seconds": stage_seconds,
            # Host fan-out distribution (counts + duration percentiles).
            "host_count": int(timing.host_count),
            "reachable_445": int(timing.reachable_445),
            "concurrency": int(timing.concurrency),
            "dead_host_count": int(timing.dead_host_count),
            "budget_timeouts": int(timing.budget_timeouts),
            "host_p50_s": round(timing.host_p50, 2),
            "host_p95_s": round(timing.host_p95, 2),
            "host_max_s": round(timing.host_max, 2),
            "host_outcomes": dict(timing.host_outcomes or {}),
            "elapsed_full_collection_s": round(elapsed_full_collection_s, 2),
        }
        # Collection-performance rows are only actionable once they can be split
        # by audit vs lab — a GOAD run and a 40k-object estate have nothing to
        # say to each other. Shared normalizer, safe-listed field.
        properties.update(
            build_workspace_telemetry_fields(
                workspace_type=getattr(shell, "type", None)
            )
        )
        try:
            properties.update(build_lab_event_fields(shell=shell, include_slug=False))
        except Exception:  # noqa: BLE001
            pass
        telemetry.capture("native_collection_performance", properties)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _surface_host_enrichment_coverage(
    shell: Any,
    domain: str,
    timing: "CollectionTiming",
) -> None:
    """Record + show the SMB host-enrichment coverage when the sweep was bounded.

    No-op when the sweep ran to completion (full coverage). When the sweep was
    bounded — an operator early stop (CLI Ctrl+C / platform button), a proactive
    scale-gate cap or skip, or an env/scan-config host cap — it:

      * prints a transparent coverage line to the operator; and
      * persists the client-facing ``host_enrichment_coverage`` data-gap block
        into ``technical_report.json`` so the PDF report, the LITE report AND the
        web CTEM render the SAME audit-defensible statement — the identity graph
        is 100%, host enrichment is X of Y (representative-first), the rest not
        evaluated. An early stop ALSO persists the legacy ``collection_coverage``
        block for continuity with existing consumers.

    Best-effort: a persistence failure never aborts the scan.
    """
    from adscan_core.reporting.host_enrichment_coverage import (
        PART_SESSIONS_LOCAL_ADMINS,
        REASON_DESELECTED,
    )

    coverage = getattr(timing, "host_coverage", None) or {}
    reason = str(coverage.get("reason") or "").strip()
    if coverage.get("early_stopped") and not reason:
        reason = "early_stop"
    if reason not in ("cap", "skip", "early_stop", REASON_DESELECTED):
        return
    swept = int(coverage.get("hosts_swept", 0))
    total = int(coverage.get("hosts_total", 0))
    remaining = int(coverage.get("hosts_remaining", max(0, total - swept)))
    source = str(coverage.get("source") or "cli")
    deselected_parts = list(coverage.get("deselected_parts") or [])

    if reason == REASON_DESELECTED:
        if len(deselected_parts) != 1:
            print_info(
                "SMB host enrichment not run: both SMB sub-collections were "
                "deselected, so no host was contacted for sessions, local "
                "administrators or shares. The report records them as not "
                "collected."
            )
        else:
            missing = (
                "Sessions and local administrators"
                if deselected_parts[0] == PART_SESSIONS_LOCAL_ADMINS
                else "Shares and share permissions"
            )
            print_info(
                f"{missing} not collected: deselected for this scan. The report "
                "records them as not collected."
            )
    elif reason == "early_stop":
        print_warning(
            "SMB host enrichment stopped early "
            f"({'platform' if source == 'platform' else 'operator'}). Coverage — "
            f"identity graph: 100% (full domain); host enrichment: {swept:,} of "
            f"{total:,} hosts (representative-first); {remaining:,} remaining. The "
            "scan continues with the collected host data."
        )
    elif reason == "skip":
        print_info(
            "SMB host enrichment skipped. Coverage — identity graph: 100% (full "
            f"domain); host enrichment: 0 of {total:,} reachable hosts. Attack "
            "paths and reach are computed on the complete identity graph."
        )
    else:  # cap
        print_info(
            "SMB host enrichment scoped to the highest-value hosts. Coverage — "
            f"identity graph: 100% (full domain); host enrichment: {swept:,} of "
            f"{total:,} reachable hosts (representative-first); {remaining:,} not "
            "evaluated in this run."
        )

    try:
        from adscan_core.reporting.host_enrichment_coverage import (
            build_host_enrichment_coverage,
        )
        from adscan_core.reporting.technical_report import (
            record_host_enrichment_coverage,
        )

        record_host_enrichment_coverage(
            shell,
            domain,
            coverage=build_host_enrichment_coverage(
                bounded=True,
                reason=reason,
                hosts_swept=swept,
                hosts_total=total,
                deselected_parts=deselected_parts,
            ),
        )
    except Exception as exc:  # noqa: BLE001 — coverage persistence is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] host-enrichment coverage persist failed: {exc}")

    if reason != "early_stop":
        return
    # Preserve the legacy collection_coverage block for the early-stop path so
    # existing consumers (web ingestion) keep reading it unchanged.
    try:
        from adscan_core.reporting.technical_report import (
            record_collection_coverage,
        )

        record_collection_coverage(
            shell,
            domain,
            coverage={
                "early_stopped": True,
                "identity_graph_complete": True,
                "hosts_swept": swept,
                "hosts_total": total,
                "hosts_remaining": remaining,
                "ordering": "representative_first",
                "stopped_by": source,
                "statement": (
                    "Identity graph: 100% (full domain). Host enrichment: "
                    f"{swept} of {total} hosts (representative-first). "
                    f"{remaining} remaining queued."
                ),
            },
        )
    except Exception as exc:  # noqa: BLE001 — coverage persistence is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] collection-coverage persist failed: {exc}")


def _ensure_shell_domain_context(shell: Any, target_domain: str) -> None:
    """Point the shell's logical domain context at ``target_domain`` (in-memory).

    Thin wrapper around the shared SSOT ``ensure_shell_domain_context``
    (``adscan_internal/cli/common.py``) — kept as a local alias so existing call
    sites in this module do not need to change. See the SSOT docstring for the
    full rationale (which flows need this and why).
    """
    from adscan_internal.cli.common import ensure_shell_domain_context

    ensure_shell_domain_context(shell, target_domain)


def _persist_defensive_posture_inventory(
    shell: Any,
    domain: str,
    result: Any,
    workspace_root: Any,
) -> None:
    """Write ``domains/<domain>/inventory/defensive_posture.json`` for the web CTEM.

    Reconstructs one :class:`HostFingerprint` per admin-assessed Computer node
    from the ``endpoint_products`` / ``edr_active`` / ``av_active`` /
    ``endpoint_posture_assessed`` properties the Fase-2b registry stage stamps
    (see ``services/collector/host_collector.py::_do_endpoint_protection_inventory``)
    and hands them to :func:`write_defensive_posture_inventory` — the SSOT
    writer the web backend's Defensive Posture surface already ingests
    (``asset_ingestion_service.py`` / ``defensive_posture_parser.py`` /
    ``defensive_posture_service.py``). Only assessed hosts are included; an
    unassessed host is simply absent from the file (never a false "no
    protection" record). Best-effort: never breaks collection persistence.
    """
    if result is None or not workspace_root:
        return
    try:
        from adscan_internal.services.host_intelligence.inventory_writer import (
            write_defensive_posture_inventory,
        )
        from adscan_internal.services.host_intelligence.models import (
            DetectedProduct,
            HostFingerprint,
        )

        from adscan_core.reporting.endpoint_capability import (
            credential_guard_from_registry,
            lsa_protection_from_registry,
        )

        fingerprints: dict[str, Any] = {}
        dns_names: dict[str, str] = {}
        hardening: dict[str, dict[str, str]] = {}
        for node in getattr(result, "nodes", {}).values():
            props = getattr(node, "properties", None) or {}
            if props.get("endpoint_posture_assessed") is not True:
                continue
            host_object_id = str(getattr(node, "object_id", "") or "").strip()
            if not host_object_id:
                continue
            # A detected product IS installed. Whether it protects the host is
            # what ``active`` (observed) and ``activity_unconfirmed`` (its
            # real-time-protection state was assumed, not read) carry. The old
            # reconstruction wrote ``installed=active``, so an antivirus seen
            # installed with protection off was serialized as not installed.
            products = []
            for p in props.get("endpoint_products") or []:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                unconfirmed = bool(p.get("activity_unconfirmed"))
                observed_active = bool(p.get("active"))
                products.append(
                    DetectedProduct(
                        name=str(p.get("name") or ""),
                        category=str(p.get("category") or ""),
                        installed=True,
                        running=observed_active or unconfirmed,
                        svc_start=-1,
                        realtime_protection=observed_active or unconfirmed,
                        realtime_protection_confirmed=not unconfirmed,
                    )
                )
            fingerprints[host_object_id] = HostFingerprint(
                target_ip="",
                products=products,
            )
            # Read off the SAME registry stage the lsa_protection finding
            # reads, so the per-host state and the finding cannot disagree. A
            # value the stage never read stays "not_checked", never "off".
            hardening[host_object_id] = {
                "lsa_protection": lsa_protection_from_registry(
                    props.get("reg_lsa_runasppl_state"),
                    props.get("reg_lsa_runasppl"),
                ),
                "credential_guard": credential_guard_from_registry(
                    lsa_state=props.get("reg_lsa_lsacfgflags_state"),
                    lsa_value=props.get("reg_lsa_lsacfgflags"),
                    policy_state=props.get("reg_deviceguard_policy_lsacfgflags_state"),
                    policy_value=props.get("reg_deviceguard_policy_lsacfgflags"),
                ),
            }
            host_name = str(getattr(node, "name", "") or "").strip()
            if host_name:
                dns_names[host_object_id] = host_name
        if not fingerprints:
            return
        observed_at = datetime.now(timezone.utc)
        # MERGED into the domain's inventory, never replaced by this run: a
        # collection that reaches only some hosts (another was access-denied
        # or unreachable this time) used to overwrite the file and erase the
        # hosts an earlier run had examined, which is how a host examined with
        # its antivirus off vanished from the Endpoint Defense section and
        # from the anti-malware verdict.
        write_defensive_posture_inventory(
            workspace_root,
            domain,
            fingerprints,
            dns_name_lookup=dns_names,
            hardening_lookup=hardening,
            observed_at_lookup={host_id: observed_at for host_id in fingerprints},
            merge_existing=True,
        )
    except Exception as exc:  # noqa: BLE001 — inventory write never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] defensive posture inventory write failed: {exc}")


#: The finding for a password an earlier scan recovered and nobody changed.
KNOWN_UNROTATED_PASSWORD_FINDING_KEY = "password_known_not_rotated"


def _record_known_unrotated_password_finding(
    shell: Any,
    domain: str,
    result: Any,
    safe_record: Any,
) -> None:
    """Record the accounts that still have a password an earlier scan recovered.

    The collection just read each account's key version (``kvno``) and
    ``pwdLastSet``; the credential testing ledger holds when an earlier scan of
    this workspace recovered which account's password, per password epoch. An
    account whose epoch is unchanged since that recovery still authenticates
    with a password that was reported. The epochs are also recorded in the
    ledger here (for the accounts it holds), which is what dates a password
    change between two scans. Names and dates only: never the password.
    """
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        epochs_from_collected_users,
        known_unrotated_passwords,
        observe_collected_epochs,
    )

    epochs = epochs_from_collected_users(getattr(result, "nodes", {}).values())
    if not epochs:
        return
    rows = known_unrotated_passwords(shell, domain, epochs=epochs)
    observe_collected_epochs(shell, domain, epochs)
    if not rows:
        return
    safe_record(
        key=KNOWN_UNROTATED_PASSWORD_FINDING_KEY,
        details={
            "count": len(rows),
            "oldest_known_since": rows[0]["known_since"],
            # One record per account, oldest first, with the date its password
            # was first recovered: the affected-assets qualifier shows it.
            "accounts": [
                {"samaccountname": row["account"], "known_since": row["known_since"][:10]}
                for row in rows
            ],
            "username": rows[0]["account"],
        },
    )


def _record_recovered_password_finding(
    shell: Any,
    domain: str,
    result: Any,
    safe_record: Any,
) -> None:
    """Record the measured password-recovery outcome as a client finding.

    Intersects the ONE recovered set (``services.recovered_password_finding``:
    the credential store's client-side recoveries and the credential-testing
    derivation) with the ENABLED-user population. The ratio is against enabled
    users because that is the population the client can act on and the only
    denominator they can check against their own directory, and the severity
    keys on the admin-like count rather than the volume. The same derivation
    refreshes the finding whenever the recovery picture changes later
    (``credential_testing_state.record_credential_testing_for_domain``).

    Method-neutral by design: which method ran is declared once, separately, by
    the cracking coverage block.
    """
    from adscan_internal.services.collector.audit_analyzer import (  # noqa: PLC0415
        RECOVERED_PASSWORD_FINDING_KEY,
    )
    from adscan_internal.services.recovered_password_finding import (  # noqa: PLC0415
        recovered_password_finding_details,
    )

    compliance = getattr(result, "password_compliance", None)
    entries = list(getattr(compliance, "entries", None) or ())
    enabled = [
        str(getattr(entry, "samaccountname", "") or "").strip()
        for entry in entries
        if str(getattr(entry, "samaccountname", "") or "").strip()
    ]
    admin_like = [
        str(getattr(entry, "samaccountname", "") or "").strip()
        for entry in entries
        if getattr(entry, "is_admin_like", False)
        and str(getattr(entry, "samaccountname", "") or "").strip()
    ]
    extra: list[str] = []
    try:
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            recovered_account_set,
        )

        extra = list(recovered_account_set(shell, domain))
    except Exception as exc:  # noqa: BLE001 - the store alone still reports
        print_exception(exception=exc)
    details = recovered_password_finding_details(
        shell,
        domain,
        enabled_usernames=enabled,
        admin_like_usernames=admin_like,
        extra_recovered=extra,
    )
    if details is None:
        return
    safe_record(key=RECOVERED_PASSWORD_FINDING_KEY, details=details)


def _latent_template_write_findings(
    shell: Any, domain: str, result: Any
) -> list[dict[str, Any]]:
    """Templates no live authority publishes that a principal outside Tier 0 can rewrite.

    One entry per template: ``{"template", "template_dn", "holders"}``. The
    holders pass the SAME finding gate as every tier-gated right
    (``attack_graph_findings.edge_qualifies_as_finding``): a Tier 0 holder,
    a group that is Tier 0 by delegation and a machine identity are not
    findings here either.
    """
    from adscan_internal.services import attack_graph_service  # noqa: PLC0415
    from adscan_internal.services.attack_graph_findings import (  # noqa: PLC0415
        edge_qualifies_as_finding,
    )

    nodes = getattr(result, "nodes", {}) or {}
    latent_edges = [
        edge
        for edge in getattr(result, "edges", []) or []
        if str(getattr(edge, "relation", "")) == "ADCSESC4"
        and (getattr(edge, "notes", None) or {}).get("template_published") is False
    ]
    if not latent_edges:
        return []
    graph = attack_graph_service.load_attack_graph(shell, domain) or {}
    graph_nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    id_by_sid: dict[str, str] = {}
    for node_id, node in graph_nodes.items():
        if not isinstance(node, dict):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        sid = str(props.get("objectid") or node.get("objectId") or "").strip().upper()
        if sid:
            id_by_sid.setdefault(sid, str(node_id))
    domains_data = getattr(shell, "domains_data", {}) or {}

    by_template: dict[str, dict[str, Any]] = {}
    for edge in latent_edges:
        template_id = str(edge.target_object_id or "").upper()
        template = nodes.get(template_id)
        source_id = id_by_sid.get(str(edge.source_object_id or "").upper())
        target_id = id_by_sid.get(template_id) or source_id
        if not source_id or not target_id:
            continue
        probe_edge = {"from": source_id, "to": target_id, "relation": "ADCSESC4"}
        if not edge_qualifies_as_finding(probe_edge, graph_nodes, domains_data):
            continue
        source_node = graph_nodes.get(source_id) or {}
        holder = str(source_node.get("label") or source_node.get("name") or source_id)
        name = str(
            (getattr(template, "properties", {}) or {}).get("cn")
            or str(getattr(template, "name", "") or "").split("@", 1)[0]
            or template_id
        )
        slot = by_template.setdefault(
            template_id,
            {
                "template": name,
                "template_dn": str(getattr(template, "distinguished_name", "") or ""),
                "holders": [],
            },
        )
        if holder not in slot["holders"]:
            slot["holders"].append(holder)
    return sorted(by_template.values(), key=lambda entry: entry["template"].casefold())


#: Rights over a GPO that let the holder change what the GPO does.
_GPO_CONTROL_RELATIONS = frozenset(
    {"GenericAll", "GenericWrite", "WriteDACL", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights"}
)


def _latent_gpo_control_findings(shell: Any, domain: str, result: Any) -> list[dict[str, Any]]:
    """GPOs that apply to nobody, with the holders outside Tier 0 that control them.

    One entry per GPO: ``{"gpo", "gpo_dn", "holders", "links", "enabled_links"}``.
    Holders pass ``attack_graph_findings.holder_qualifies_for_latent_finding``.
    """
    from adscan_internal.services import attack_graph_service  # noqa: PLC0415
    from adscan_internal.services.attack_graph_findings import (  # noqa: PLC0415
        holder_qualifies_for_latent_finding,
    )
    from adscan_internal.services.graph_build.passes.prunes import (  # noqa: PLC0415
        gpo_is_latent,
    )

    nodes = getattr(result, "nodes", {}) or {}
    latent_ids = {oid for oid, node in nodes.items() if gpo_is_latent(node)}
    if not latent_ids:
        return []
    edges = [
        edge
        for edge in getattr(result, "edges", []) or []
        if str(getattr(edge, "target_object_id", "")).upper() in latent_ids
        and str(getattr(edge, "relation", "")) in _GPO_CONTROL_RELATIONS
    ]
    if not edges:
        return []
    graph = attack_graph_service.load_attack_graph(shell, domain) or {}
    graph_nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    node_by_sid: dict[str, dict[str, Any]] = {}
    for node in graph_nodes.values():
        if not isinstance(node, dict):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        sid = str(props.get("objectid") or node.get("objectId") or "").strip().upper()
        if sid:
            node_by_sid.setdefault(sid, node)

    by_gpo: dict[str, dict[str, Any]] = {}
    for edge in edges:
        source = node_by_sid.get(str(edge.source_object_id or "").upper())
        if source is None or not holder_qualifies_for_latent_finding(source):
            continue
        gpo_id = str(edge.target_object_id or "").upper()
        gpo = nodes.get(gpo_id)
        effect = (getattr(gpo, "properties", {}) or {}).get("gpo_effect") or {}
        slot = by_gpo.setdefault(
            gpo_id,
            {
                "gpo": str(getattr(gpo, "name", "") or gpo_id),
                "gpo_dn": str(getattr(gpo, "distinguished_name", "") or ""),
                "links": int(effect.get("links") or 0),
                "enabled_links": int(effect.get("enabled_links") or 0),
                "holders": [],
            },
        )
        holder = str(source.get("label") or source.get("name") or "")
        if holder and holder not in slot["holders"]:
            slot["holders"].append(holder)
    return sorted(
        (entry for entry in by_gpo.values() if entry["holders"]),
        key=lambda entry: entry["gpo"].casefold(),
    )


def _scan_own_names(shell: Any, domain: str) -> frozenset[str]:
    """Names of the accounts that belong to the assessment itself (empty without a shell)."""
    if shell is None:
        return frozenset()
    from adscan_internal.services.scan_own_accounts import scan_own_account_names  # noqa: PLC0415

    return scan_own_account_names(shell, domain)


def _client_audit_findings(shell: Any, domain: str, result: Any) -> list[Any]:
    """The audit findings about the CLIENT's directory: ADscan's own accounts are not among them.

    The scan account and the accounts the assessment created are real objects
    in the directory, so every account-hygiene check (password never expires,
    stale, RC4-only, password not required...) sees them. They are filtered
    here, once, for every category. The client's cleanup account is NOT
    filtered: it is the client's account and its hygiene is reported.
    """
    findings = list(getattr(result, "audit_findings", None) or [])
    own = _scan_own_names(shell, domain)
    if not own:
        return findings
    return [f for f in findings if normalize_account_name(getattr(f, "samaccountname", "")) not in own]


def _persist_collector_findings(
    shell: Any,
    domain: str,
    result: Any,
) -> None:
    """Write collector findings to technical_report.json."""
    if result is None:
        return
    try:
        from adscan_core.reporting.technical_report import record_technical_finding
    except ImportError:
        return

    def _safe_record(**kwargs: Any) -> None:
        try:
            record_technical_finding(shell, domain, **kwargs)
        except Exception as exc:  # noqa: BLE001
            from adscan_internal import telemetry as _tel

            _tel.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"[intelligence] technical finding persist failed: {exc}")

    # ── Registry-hardening POSITIVE evidence (OBSERVED-GOOD → conformant) ──
    # The Fase-2b admin-gated registry stage emits the insecure values as
    # findings above; the OBSERVED-GOOD values are positive-control evidence for
    # the SAME controls (third-state doctrine). Emitted per-host, aggregated to a
    # domain-level control_evidence entry with the coverage denominator.
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_registry_positives,
        )

        emit_registry_positives(
            shell, domain, list(getattr(result, "nodes", {}).values())
        )
    except Exception as exc:  # noqa: BLE001 — positive emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] registry positives emit failed: {exc}")

    # ── Endpoint-protection POSITIVE evidence (defensive-posture inventory) ─
    # The same Fase-2b admin-gated stage inventories installed AV/EDR products;
    # emitted as domain-level control_evidence with the coverage denominator,
    # mirroring the registry-hardening positives immediately above.
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_endpoint_protection_positive,
        )

        emit_endpoint_protection_positive(
            shell, domain, list(getattr(result, "nodes", {}).values())
        )
    except Exception as exc:  # noqa: BLE001 — positive emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] endpoint protection positives emit failed: {exc}")

    # ── AD CS segregation of duties (role separation on each owned CA) ──────
    # Governance evidence, never a finding: read from the CA's own flag and
    # security descriptor, which the ADCS collector read on the ESC7 interface
    # (or, for the flag only, what the cleanup account's reversal-capability
    # probe read in this run; ``refresh_after_collection`` ran just above).
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_ca_role_separation_evidence,
        )

        emit_ca_role_separation_evidence(
            shell, domain, list(getattr(result, "nodes", {}).values())
        )
    except Exception as exc:  # noqa: BLE001 — evidence emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] CA role separation emit failed: {exc}")

    # ── SMBv1 POSITIVE evidence (active NT LM 0.12 negotiate probe) ────────
    # The SMB negotiate stage probes SMBv1 per host; a host that answered and
    # REFUSED SMBv1 is an observed-good twin of the smb_v1_enabled finding.
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_smbv1_positive,
        )

        emit_smbv1_positive(shell, domain, list(getattr(result, "nodes", {}).values()))
    except Exception as exc:  # noqa: BLE001 — positive emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] SMBv1 positive emit failed: {exc}")

    # ── Domain-policy POSITIVE evidence (reversible encryption off, MAQ == 0) ──
    # Both verdicts are definitive directory reads on the default domain policy
    # (result.domain_policy) — the observed-good twins of reversible_encryption_enabled
    # and machine_account_quota_risk. Standalone controls (not folded into the
    # composite password-policy positive) so one passing knob greens on its own.
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_domain_policy_positives,
        )

        # ``psos`` so the reversible-storage positive checks BOTH policy scopes
        # the negative finding checks (domain root + every fine-grained policy),
        # which is what makes that green earned rather than assumed from the
        # domain default alone.
        emit_domain_policy_positives(
            shell,
            domain,
            getattr(result, "domain_policy", None),
            psos=getattr(result, "psos", None),
        )
    except Exception as exc:  # noqa: BLE001 — positive emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] domain policy positives emit failed: {exc}")

    # ── Enumerated-surface evidence (the TECHNIQUE layer, not configuration) ──
    # The positives above all read configuration, which is the layer every
    # directory-auditing product reads. These record the outcome of an
    # ENUMERATION: how many accounts the collector read the Kerberos attributes
    # of, how many security descriptors it parsed, how many principals it
    # evaluated the replication right for. Green only where a surface was walked
    # and nothing met the abusable condition; not_assessed where it was not
    # walked or its precondition is absent; nothing at all where the walk did
    # find exposure, because that is a finding.
    try:
        from adscan_internal.services.positive_control_evidence import (
            emit_enumerated_surface_positives,
        )

        emit_enumerated_surface_positives(
            shell, domain, getattr(result, "enumerated_surfaces", None)
        )
    except Exception as exc:  # noqa: BLE001 — positive emit never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[intelligence] enumerated surface positives emit failed: {exc}"
        )

    # ── Recovered account passwords (the measured password-recovery outcome) ──
    # The run's most client-actionable output had no finding at all: 227 cleartext
    # passwords, 122 on currently-enabled accounts out of 1,172, 4 of them
    # administrative, and the report carried only policy and hygiene findings
    # derived from directory attributes. The outcome reached the client as rows in
    # a credential appendix.
    #
    # Recorded HERE because the derivation needs both halves and this is the one
    # seam that holds them: the collection result (the enabled-user population and
    # the is_admin_like flags) and the shell (the credential store holding what was
    # actually recovered). The derivation itself is pure and lives with the other
    # audit analysis.
    try:
        _record_recovered_password_finding(shell, domain, result, _safe_record)
    except Exception as exc:  # noqa: BLE001 — a finding never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] recovered-password finding failed: {exc}")

    # ── Passwords an earlier scan recovered and nobody changed ──
    # Recorded HERE for the same reason: the collection holds the key versions
    # just read, and the credential testing ledger holds what earlier scans
    # recovered. The finding is the date gap between the two.
    try:
        _record_known_unrotated_password_finding(shell, domain, result, _safe_record)
    except Exception as exc:  # noqa: BLE001 — a finding never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] known-unrotated-password finding failed: {exc}")

    # ── Shadow credentials ────────────────────────────────────────────────
    shadow = getattr(result, "shadow_credential_findings", None) or []
    if shadow:
        _safe_record(
            key="shadow_credentials_present",
            details={
                "count": len(shadow),
                "objects": [
                    {
                        "samaccountname": f.samaccountname,
                        "kind": f.kind,
                        "key_count": f.key_count,
                        "distinguished_name": f.distinguished_name,
                    }
                    for f in shadow
                ],
            },
        )

    # ── Trust posture ─────────────────────────────────────────────────────
    # Judged trust-posture weaknesses (TGT delegation enabled across a forest
    # trust / SID filtering not enforced), derived at the trust collector seam
    # from the already-decoded trustAttributes. One finding per canonical key,
    # each carrying the affected trusts as structured evidence. Both keys are
    # gated into the web CTEM by ``VULN_CATALOG_META`` (drift-locked), so this
    # single emit reaches the PDF and the web product.
    trust_issues = getattr(result, "trust_posture_findings", None) or []
    if trust_issues:
        by_key: dict[str, list[Any]] = {}
        for issue in trust_issues:
            key = getattr(issue, "finding_key", "") or ""
            if key:
                by_key.setdefault(key, []).append(issue)
        for finding_key, issues in by_key.items():
            _safe_record(
                key=finding_key,
                details={
                    "count": len(issues),
                    "trusts": [
                        issue.to_dict()
                        if hasattr(issue, "to_dict")
                        else {
                            "partner": getattr(issue, "partner", ""),
                            "trust_type": getattr(issue, "trust_type", ""),
                            "direction": getattr(issue, "direction", ""),
                            "reason": getattr(issue, "reason", ""),
                            "attribute_flags": list(
                                getattr(issue, "attribute_flags", ()) or ()
                            ),
                        }
                        for issue in issues
                    ],
                    "partners": [getattr(issue, "partner", "") for issue in issues],
                },
            )

    # ── Kerberos web-service (HTTP SPN) relay/coercion surface ────────────
    # Every principal (user / service account / gMSA / computer) that publishes
    # a Kerberos web service via an HTTP/* SPN, derived at post-collection from
    # the already-collected serviceprincipalnames. One finding carrying the
    # affected principals as structured evidence. The canonical key is gated
    # into the web CTEM by ``VULN_CATALOG_META`` (drift-locked), so this single
    # emit reaches the PDF and the web product.
    http_spn = getattr(result, "http_spn_findings", None) or []
    if http_spn:
        from adscan_internal.services.collector.models import (
            HTTP_SPN_RELAY_FINDING_KEY,
        )

        _safe_record(
            key=HTTP_SPN_RELAY_FINDING_KEY,
            details={
                "count": len(http_spn),
                "accounts": [
                    f.to_dict()
                    if hasattr(f, "to_dict")
                    else {
                        "samaccountname": getattr(f, "samaccountname", ""),
                        "kind": getattr(f, "kind", ""),
                        "http_spns": list(getattr(f, "http_spns", ()) or ()),
                    }
                    for f in http_spn
                ],
                "principals": [getattr(f, "samaccountname", "") for f in http_spn],
            },
        )

    # ── Decommissioned CA still trusted in NTAuthCertificates ──────────────
    # A CA whose host is gone (NXDOMAIN + no Computer object) but whose own
    # certificate is STILL in CN=NTAuthCertificates: AD keeps trusting
    # certificates that retired authority issued for authentication (PKINIT).
    # HONEST / CONDITIONAL — ADscan observes the trust anchor, not the retired
    # key's custody, so whether it can be realized depends on key recovery
    # (a property of how the CA host was decommissioned). Emitted in ALL scopes
    # (real exposure, not audit-only). The canonical key is gated into the web
    # CTEM by ``VULN_CATALOG_META`` (drift-locked), so this single emit reaches
    # the PDF and the web product.
    orphaned_ntauth_cas = [
        node
        for node in getattr(result, "nodes", {}).values()
        if str(getattr(node, "kind", "")) == "EnterpriseCA"
        and getattr(node, "properties", {}).get("is_orphaned_ca")
        and getattr(node, "properties", {}).get("in_ntauth_store")
    ]
    if orphaned_ntauth_cas:
        cas_evidence: list[dict[str, Any]] = []
        for ca in orphaned_ntauth_cas:
            props = getattr(ca, "properties", {}) or {}
            thumbprints = [str(t) for t in (props.get("ntauth_thumbprints") or [])]
            if not thumbprints and props.get("ntauth_thumbprint"):
                thumbprints = [str(props.get("ntauth_thumbprint"))]
            cas_evidence.append(
                {
                    "ca_host": str(props.get("dns_hostname") or ""),
                    "ca_object_dn": str(getattr(ca, "distinguished_name", "") or ""),
                    "thumbprints": thumbprints,
                }
            )
        _safe_record(
            key="adcs_orphaned_ca_ntauth",
            details={
                "count": len(cas_evidence),
                "certificate_authorities": cas_evidence,
                "ca_hosts": [c["ca_host"] for c in cas_evidence if c["ca_host"]],
                # First matched thumbprint across the affected CAs — surfaced for
                # the operator; the remediation command keeps the <THUMBPRINT>
                # fill-in because the admin removes each thumbprint the NTAuth
                # viewstore lists (there may be more than one).
                "thumbprint": next(
                    (t for c in cas_evidence for t in c["thumbprints"]),
                    "",
                ),
            },
        )

    # ── Decommissioned CA object still registered (NOT in NTAuth) ─────────
    # The low-severity hygiene sibling of the finding above: an orphaned CA
    # (host gone, no computer object) whose certificate is no longer trusted
    # for authentication. It still advertises an enrollment service and lists
    # templates as published, and the collector's publication gate already
    # stops it from publishing anything for the escalations. Same orphan
    # decision (``adcs_collector.ca_reach_by_id``), same emit seam.
    orphaned_plain_cas = [
        node
        for node in getattr(result, "nodes", {}).values()
        if str(getattr(node, "kind", "")) == "EnterpriseCA"
        and getattr(node, "properties", {}).get("is_orphaned_ca")
        and not getattr(node, "properties", {}).get("in_ntauth_store")
    ]
    if orphaned_plain_cas:
        plain_evidence: list[dict[str, Any]] = []
        for ca in orphaned_plain_cas:
            props = getattr(ca, "properties", {}) or {}
            published = props.get("certificate_templates") or []
            if not isinstance(published, (list, tuple)):
                published = [published]
            plain_evidence.append(
                {
                    "ca_name": str(getattr(ca, "name", "") or "").split("@", 1)[0],
                    "ca_host": str(props.get("dns_hostname") or ""),
                    "ca_object_dn": str(getattr(ca, "distinguished_name", "") or ""),
                    "published_templates": sorted(
                        {str(t).strip() for t in published if str(t).strip()},
                        key=str.casefold,
                    ),
                }
            )
        _safe_record(
            key="adcs_orphaned_ca",
            details={
                "count": len(plain_evidence),
                "certificate_authorities": plain_evidence,
                "ca_hosts": [c["ca_host"] for c in plain_evidence if c["ca_host"]],
            },
        )

    # ── Write access to a template no live authority publishes (latent) ──
    # Not an attack step: the template cannot be requested from anyone, so
    # the collector's ESC4 edge on it is never derived into a route
    # (``passes.adcs.template_is_latent``). It is still a finding, low, because
    # the moment an administrator publishes the template it is exploitable.
    try:
        latent = _latent_template_write_findings(shell, domain, result)
    except Exception as exc:  # noqa: BLE001 - one finding never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        latent = []
    if latent:
        _safe_record(
            key="adcs_unpublished_template_write_acl",
            details={
                "count": len(latent),
                "templates": latent,
                "grants": [
                    {"principal": holder, "template": entry["template"]}
                    for entry in latent
                    for holder in entry["holders"]
                ],
                "principals": sorted(
                    {holder for entry in latent for holder in entry["holders"]},
                    key=str.casefold,
                ),
            },
        )

    # ── Control over a GPO that applies to nobody (latent) ────────────────
    # Not an attack step: the GPO has no enabled link to the domain, a site or
    # an OU with users or computers, so editing it changes nothing until it is
    # linked (``passes.prunes.gpo_is_latent``). Low, because linking it is one
    # administrative action away.
    try:
        latent_gpos = _latent_gpo_control_findings(shell, domain, result)
    except Exception as exc:  # noqa: BLE001 - one finding never breaks persistence
        from adscan_internal import telemetry as _tel

        _tel.capture_exception(exc)
        print_exception(exception=exc)
        latent_gpos = []
    if latent_gpos:
        _safe_record(
            key="gpo_latent_control",
            details={
                "count": len(latent_gpos),
                "gpos": latent_gpos,
                "grants": [
                    {"principal": holder, "gpo": entry["gpo"]}
                    for entry in latent_gpos
                    for holder in entry["holders"]
                ],
                "principals": sorted(
                    {holder for entry in latent_gpos for holder in entry["holders"]},
                    key=str.casefold,
                ),
            },
        )

    # ── Audit findings (audit scope only) ─────────────────────────────────
    audit = _client_audit_findings(shell, domain, result)
    if not audit:
        return

    by_cat: dict[str, list[Any]] = {}
    for f in audit:
        by_cat.setdefault(f.category, []).append(f)

    # Map audit-finding categories to canonical vuln_catalog keys (one map,
    # shared with the hygiene widget, which reads each row's stamped rating).
    from adscan_internal.services.collector.hygiene_finding_keys import (  # noqa: PLC0415
        HYGIENE_CATEGORY_FINDING_KEYS,
    )

    for category, findings in by_cat.items():
        vuln_key = HYGIENE_CATEGORY_FINDING_KEYS.get(category)
        if not vuln_key:
            continue
        details: dict[str, Any] = {
            "count": len(findings),
            "severity_summary": findings[0].severity if findings else "",
            "accounts": [
                {
                    "samaccountname": f.samaccountname,
                    "object_id": f.object_id,
                    "detail": f.detail,
                }
                for f in findings
            ],
        }
        # Surface the structured observed values (e.g. the concrete password
        # policy knobs for ``weak_password_policy``) into the finding details
        # so the report/web can compare observed-vs-recommended per knob.
        # Findings without structured observation carry an empty dict.
        observed = next(
            (dict(f.observed) for f in findings if getattr(f, "observed", None)),
            None,
        )
        if observed:
            details["observed"] = observed
        _safe_record(
            key=vuln_key,
            details=details,
        )


def _persist_machine_pwd_rotation_interval(shell: Any, domain: str, result: Any) -> None:
    """Stash the recovered machine-password rotation interval into domains_data.

    Lets the Timeroast threshold use the real GPO value instead of the 30d default.
    Only stored when a GPO sets an explicit max age AND rotation is NOT disabled —
    a disabled-rotation domain intentionally leaves it unset so the low default
    keeps every stale machine a candidate (coverage). Best-effort.
    """
    try:
        policy = getattr(result, "machine_password_policy", None)
        if policy is None:
            return
        domain_data = shell.domains_data.setdefault(domain, {})
        max_age = getattr(policy, "max_age_days", None)
        disabled = bool(getattr(policy, "disable_password_change", False))
        if isinstance(max_age, int) and max_age > 0 and not disabled:
            domain_data["machine_pwd_rotation_days"] = max_age
        else:
            domain_data.pop("machine_pwd_rotation_days", None)
        domain_data["machine_pwd_rotation_disabled"] = disabled
    except Exception as exc:  # noqa: BLE001 — best-effort persistence
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _populate_adcs_metadata(shell: Any, domain: str, result: Any) -> None:
    """Bridge Phase 2 ADCS collection into the Phase 3 metadata cache.

    Phase 2 (native domain collection) already enumerates CAs/templates into
    the graph. This extracts the enrollment server + CA name from the
    ALREADY-COLLECTED result and writes the same ``domains_data[domain]`` ADCS
    flags Phase 3 sets, so the Phase 3 metadata step consumes this verdict
    instead of re-running a second ``ADCSCollector.collect()`` (same dedup
    pattern applied to massdns). When ``result`` is ``None`` (no native
    collection ran) the flags are left absent and Phase 3 still falls back.
    """
    try:
        from adscan_internal.cli.adcs import populate_adcs_metadata_from_collection

        populate_adcs_metadata_from_collection(shell, domain=domain, result=result)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[intelligence] ADCS metadata populate failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )


def _run_esc15_confirmation_phase(
    shell: Any,
    domain: str,
    *,
    credential: Any,
    dc_ip: str | None,
    auth_domain: str | None,
    auth_kdc: str | None,
) -> None:
    """Confirm ESC15 candidates for ``domain`` and gate their graph edges.

    Thin bridge to the collection-stage confirmation phase. Best-effort: a
    failure must never abort collection (the phase itself swallows errors and
    leaves the edge confirmation-pending, the honest default).
    """
    try:
        from adscan_internal.cli.esc15_confirmation_phase import (
            run_esc15_confirmation_phase,
        )

        run_esc15_confirmation_phase(
            shell,
            domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=auth_domain,
            auth_kdc=auth_kdc,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[intelligence] ESC15 confirmation phase failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )


def _run_esc14_confirmation_phase(
    shell: Any,
    domain: str,
    *,
    credential: Any,
    dc_ip: str | None,
    auth_domain: str | None,
    auth_kdc: str | None,
) -> None:
    """Confirm ESC14 candidates for ``domain`` and gate their graph edges.

    Thin bridge to the collection-stage confirmation phase. Best-effort: a
    failure must never abort collection (the phase itself swallows errors and
    leaves the edge confirmation-pending, the honest default).
    """
    try:
        from adscan_internal.cli.esc14_confirmation_phase import (
            run_esc14_confirmation_phase,
        )

        run_esc14_confirmation_phase(
            shell,
            domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=auth_domain,
            auth_kdc=auth_kdc,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[intelligence] ESC14 confirmation phase failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )


def _run_esc9_confirmation_phase(
    shell: Any,
    domain: str,
    *,
    credential: Any,
    dc_ip: str | None,
    auth_domain: str | None,
    auth_kdc: str | None,
) -> None:
    """Confirm ESC9/10 candidates for ``domain`` and gate their graph edges.

    Thin bridge to the collection-stage confirmation phase. Best-effort: a
    failure must never abort collection (the phase itself swallows errors and
    leaves the edges confirmation-pending, the honest default).
    """
    try:
        from adscan_internal.cli.esc9_confirmation_phase import (
            run_esc9_confirmation_phase,
        )

        run_esc9_confirmation_phase(
            shell,
            domain,
            credential=credential,
            dc_ip=dc_ip,
            auth_domain=auth_domain,
            auth_kdc=auth_kdc,
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[intelligence] ESC9 confirmation phase failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )


def _print_collection_summary_from_graph(
    shell: Any,
    domain: str,
    elapsed: float,
    *,
    unread_parts: tuple[str, ...] = (),
) -> None:
    """Render collection counters from the persisted attack graph.

    ``unread_parts`` (from ``collection_integrity.declare_collection_integrity``)
    turns the panel into "Collection Incomplete" and names what was not read.
    """
    try:
        from adscan_core.rich_output_collection import (
            CollectionSummary,
            print_collection_summary,
        )

        graph = load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
        edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
        kind_counts: dict[str, int] = {}
        for node in nodes.values():
            kind = str(node.get("kind") or "Unknown")
            kind_counts[kind] = kind_counts.get(kind, 0) + 1

        acl_relations = {
            "AllExtendedRights",
            "GenericAll",
            "GenericWrite",
            "WriteDACL",
            "WriteOwner",
        }
        print_collection_summary(
            CollectionSummary(
                domain=domain,
                users=kind_counts.get("User", 0),
                computers=kind_counts.get("Computer", 0),
                groups=kind_counts.get("Group", 0),
                ous=kind_counts.get("OU", 0),
                gpos=kind_counts.get("GPO", 0),
                memberof_edges=sum(
                    1 for edge in edges if edge.get("relation") == "MemberOf"
                ),
                acl_edges=sum(
                    1 for edge in edges if edge.get("relation") in acl_relations
                ),
                gplink_edges=sum(
                    1 for edge in edges if edge.get("relation") == "GPLink"
                ),
                trustedby_edges=sum(
                    1 for edge in edges if edge.get("relation") == "TrustedBy"
                ),
                elapsed_seconds=elapsed,
                unread_parts=tuple(unread_parts),
            )
        )
        _print_tactical_findings(
            domain, nodes, edges, getattr(shell, "domains_data", None)
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] collection summary failed: {exc}")


def _print_tactical_findings(
    domain: str,
    nodes: dict[str, Any],
    edges: list[dict[str, Any]],
    domains_data: Any = None,
) -> None:
    """Build and render the post-collection tactical findings panel."""
    try:
        from adscan_core.rich_output_collection import print_tactical_findings

        tf = _build_tactical_findings(domain, nodes, edges, domains_data)
        print_tactical_findings(tf)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"[intelligence] tactical findings failed: {exc}")


# Relations that produce tactical findings (excludes pure graph topology edges)
_TACTICAL_RELATIONS: frozenset[str] = frozenset(
    {
        "DCSync",
        "GetChangesAll",
        "GetChanges",
        "GetChangesInFilteredSet",
        "GenericAll",
        "WriteDACL",
        "WriteOwner",
        "Owns",
        "AllExtendedRights",
        "GenericWrite",
        "ForceChangePassword",
        "AddMember",
        "AddSelf",
        "ReadLAPSPassword",
        "SyncLAPSPassword",
        "ReadGMSAPassword",
        "WriteSPN",
        "AddKeyCredentialLink",
        "HasShadowCredentials",
        "HasSession",
        "AdminTo",
        "CanRDP",
        "CanPSRemote",
        "ReadShare",
        "WriteShare",
        "FullControlShare",
        "WriteAccountRestrictions",
        "WriteLogonScript",
        "AllowedToDelegate",
        "ManageRODCPrp",
    }
)
_CONTAINER_SCOPE_RELATIONS: frozenset[str] = frozenset(
    {
        "ReadLAPSPassword",
        "SyncLAPSPassword",
    }
)
_CONTAINER_SCOPE_KINDS: frozenset[str] = frozenset({"OU", "Container"})
_CONTROL_ACL_RELATIONS: frozenset[str] = frozenset(
    {
        "AllExtendedRights",
        "GenericAll",
        "GenericWrite",
        "WriteDACL",
        "WriteOwner",
        "Owns",
        "ForceChangePassword",
        "AddMember",
        "AddSelf",
        "WriteSPN",
        "AddKeyCredentialLink",
        "WriteAccountRestrictions",
        "WriteLogonScript",
        "AllowedToDelegate",
        "ManageRODCPrp",
    }
)
_NOISY_WELL_KNOWN_CONTROL_SOURCES: frozenset[str] = frozenset(
    {
        "creator owner",
        "principal self",
    }
)
_NOISY_EXTENDED_RIGHTS_SOURCES: frozenset[str] = frozenset(
    {
        "authenticated users",
        "everyone",
        "principal self",
    }
)

# The same sources by SID (authoritative; the names above are additions for a
# node that carries no SID).
_NOISY_WELL_KNOWN_CONTROL_SOURCE_SIDS: frozenset[str] = frozenset(
    {"S-1-3-0", "S-1-5-10"}  # Creator Owner, Principal Self
)
_NOISY_EXTENDED_RIGHTS_SOURCE_SIDS: frozenset[str] = frozenset(
    {"S-1-5-11", "S-1-1-0", "S-1-5-10"}  # Authenticated Users, Everyone, Principal Self
)

# High-value target kinds — findings targeting these always float to the top
_HIGH_VALUE_KINDS: frozenset[str] = frozenset({"Domain", "Group", "Computer", "User"})

# Privileged group name fragments that mark a target as high-value
_PRIVILEGED_GROUP_FRAGMENTS: tuple[str, ...] = (
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "print operators",
    "server operators",
    "domain controllers",
    "group policy creator",
    "dns admins",
    "protected users",
)


class _ShadowRow(NamedTuple):
    """One rendered row of the Shadow Credentials panel."""

    samaccountname: str
    kind: str
    key_count: int
    location: str
    is_tier0: bool


class _ShadowSelection(NamedTuple):
    """Scale-bounded view of the shadow-credential findings.

    ``rows`` is already capped and ordered for display; the counts describe the
    FULL finding set so the summary can state totals honestly even when the
    table is collapsed.
    """

    rows: list[_ShadowRow]
    total: int
    users: int
    computers: int
    tier0: int
    hidden: int
    hidden_users: int
    hidden_computers: int


#: How many shadow-credential objects the CLI table renders before collapsing
#: the remainder into a summary line. A Windows Hello for Business rollout can
#: populate msDS-KeyCredentialLink on hundreds or thousands of user objects, so
#: the panel must stay bounded regardless of finding count.
_SHADOW_ROW_CAP = 15


def _dn_parent_container(distinguished_name: str) -> str:
    """Return the object's immediate parent container RDN (e.g. ``OU=Servers``).

    Gives the operator a cheap "where does this live" signal to spot an object
    outside the expected WHfB scope, without dumping the whole DN. Returns an
    empty string when the DN has no parent component.
    """
    if not distinguished_name:
        return ""
    # Split on unescaped commas only (a literal ``\,`` inside an RDN is not a
    # separator).
    parts: list[str] = []
    buf = ""
    escaped = False
    for ch in distinguished_name:
        if escaped:
            buf += ch
            escaped = False
        elif ch == "\\":
            buf += ch
            escaped = True
        elif ch == ",":
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)
    # parts[0] is the object's own RDN; parts[1] is its parent container.
    for candidate in parts[1:]:
        candidate = candidate.strip()
        if candidate.upper().startswith(("DC=",)):
            break  # reached the domain suffix; no meaningful container
        if candidate:
            return candidate
    return ""


def _select_shadow_credential_rows(
    findings: list[Any],
    nodes: dict[str, Any],
    *,
    cap: int = _SHADOW_ROW_CAP,
) -> _ShadowSelection:
    """Order and cap shadow-credential findings for the CLI panel.

    Ordering surfaces the highest-signal objects first: Tier-0 assets, then
    computer objects (Windows Hello for Business populates user objects, so a
    key credential on a computer is more anomalous), then most keys, then name.
    Every Tier-0 object is always shown (they are the alarming ones); the rest
    fill the remaining slots up to ``cap``. This is a pure function so the
    scale-bounding behaviour can be unit-tested without rendering.
    """
    enriched: list[_ShadowRow] = []
    for finding in findings:
        object_id = str(getattr(finding, "object_id", "") or "")
        node = nodes.get(object_id.upper()) if object_id else None
        is_tier0 = _node_is_tier0_stamped(node)
        enriched.append(
            _ShadowRow(
                samaccountname=str(getattr(finding, "samaccountname", "") or ""),
                kind=str(getattr(finding, "kind", "") or ""),
                key_count=int(getattr(finding, "key_count", 0) or 0),
                location=_dn_parent_container(
                    str(getattr(finding, "distinguished_name", "") or "")
                ),
                is_tier0=is_tier0,
            )
        )

    def _is_computer(row: _ShadowRow) -> bool:
        return row.kind.strip().lower() == "computer"

    enriched.sort(
        key=lambda r: (
            0 if r.is_tier0 else 1,
            0 if _is_computer(r) else 1,
            -r.key_count,
            r.samaccountname.lower(),
        )
    )

    tier0_rows = [r for r in enriched if r.is_tier0]
    other_rows = [r for r in enriched if not r.is_tier0]
    if len(tier0_rows) >= cap:
        shown = tier0_rows
    else:
        shown = tier0_rows + other_rows[: cap - len(tier0_rows)]

    hidden_rows = enriched[len(shown):]
    return _ShadowSelection(
        rows=shown,
        total=len(enriched),
        users=sum(1 for r in enriched if r.kind.strip().lower() == "user"),
        computers=sum(1 for r in enriched if _is_computer(r)),
        tier0=len(tier0_rows),
        hidden=len(hidden_rows),
        hidden_users=sum(1 for r in hidden_rows if r.kind.strip().lower() == "user"),
        hidden_computers=sum(1 for r in hidden_rows if _is_computer(r)),
    )


def _print_collector_enrichment_panel(
    result: Any,
    domain: str,
    *,
    shell: Any = None,
) -> None:
    """Render post-collection enrichment panels from CollectionResult.

    Shows Shadow Credentials, RC4-only kerberoast priority targets, and
    (audit mode only) domain hygiene findings. Each panel is shown only when
    relevant data exists.
    """
    try:
        from adscan_internal.services.collector.models import (
            CollectionResult as _CollectionResult,
        )

        if not isinstance(result, _CollectionResult):
            return
    except Exception:
        return

    from rich.table import Table

    from adscan_internal.rich_output import (
        BRAND_COLORS,
        print_panel,
        print_panel_with_table,
    )

    marked_domain = mark_sensitive(domain, "domain")

    # ── Panel 1: Shadow Credentials ──────────────────────────────────────────
    #
    # A pre-existing ``msDS-KeyCredentialLink`` entry is a PERSISTENCE indicator,
    # not an attack ADscan can execute: authenticating through it needs the
    # private key of whoever registered it (Windows Hello for Business, or an
    # attacker who planted a backdoor). So this panel frames every object as an
    # IoC to investigate, never an action ADscan performs. It is also bounded
    # for scale: a WHfB rollout can populate the attribute on thousands of
    # objects, so the table caps and collapses the remainder.
    shadow_findings = list(result.shadow_credential_findings or [])
    if shadow_findings:
        sel = _select_shadow_credential_rows(
            shadow_findings, getattr(result, "nodes", {}) or {}
        )

        tier0_line = ""
        if sel.tier0:
            verb = "sits" if sel.tier0 == 1 else "sit"
            tier0_line = (
                f"\n[bold yellow]{sel.tier0} of them {verb} on Tier-0 asset(s)"
                "[/bold yellow]; review those first."
            )
        print_panel(
            f"[bold]{sel.total}[/bold] object(s) already carry a key credential "
            f"({sel.users} user(s), {sel.computers} computer(s)) on "
            f"{marked_domain}."
            f"{tier0_line}\n"
            "A key credential permits PKINIT logon as the object and NT-hash "
            "recovery without the account password, and it survives a password "
            "reset. Using one needs the matching private key, which ADscan does "
            "not hold. Whoever registered it does.\n"
            "Legitimate entries come from [bold]Windows Hello for Business"
            "[/bold] enrolment. An entry outside a WHfB rollout is a persistence "
            "backdoor to investigate: confirm the writer, or treat the account "
            "as already compromised.",
            title="[bold yellow]Shadow Credentials Present "
            "(msDS-KeyCredentialLink)[/bold yellow]",
            border_style=BRAND_COLORS["warning"],
        )

        table = Table(
            show_header=True,
            header_style="bold yellow",
            show_edge=False,
            pad_edge=False,
        )
        table.add_column("Object", style="white", min_width=24, overflow="fold")
        table.add_column("Kind", style="dim", width=9)
        table.add_column("Keys", justify="right", style="yellow", width=5)
        table.add_column("Location", style="dim", overflow="ellipsis", max_width=22)
        table.add_column("Tier", width=7)
        for row in sel.rows:
            marked_sam = mark_sensitive(row.samaccountname, "user")
            marked_loc = (
                mark_sensitive(row.location, "path") if row.location else "[dim]·[/dim]"
            )
            tier_cell = "[bold red]Tier 0[/bold red]" if row.is_tier0 else "[dim]·[/dim]"
            table.add_row(
                marked_sam,
                row.kind,
                str(row.key_count),
                marked_loc,
                tier_cell,
                style="bold" if row.is_tier0 else None,
            )
        if sel.hidden:
            table.caption = (
                f"… and {sel.hidden} more ({sel.hidden_users} user(s), "
                f"{sel.hidden_computers} computer(s)). "
                "Full inventory in the client report and the workspace."
            )
            table.caption_style = "dim italic"
        print_panel_with_table(
            table,
            title=f"Shadow Credential Objects ({sel.total})",
            border_style=BRAND_COLORS["warning"],
        )

    # ── Panel 2: RC4-only Kerberoast Priority ────────────────────────────────
    rc4_nodes = [
        node
        for node in result.nodes.values()
        if node.kind in ("User", "Computer")
        and node.properties.get("rc4_only")
        and node.properties.get("hasspn")
    ]
    if rc4_nodes:
        table = Table(
            show_header=True,
            header_style="bold yellow",
            show_edge=False,
            pad_edge=False,
        )
        table.add_column("Account", style="white", min_width=28)
        table.add_column("Kind", style="dim", width=10)
        table.add_column("SPNs", justify="right", style="cyan", width=5)
        table.add_column("Pwd Age (days)", justify="right", style="red")
        for node in rc4_nodes:
            spns = node.properties.get("serviceprincipalnames") or []
            pwdlastset = node.properties.get("pwdlastset")
            days_val = _ft_to_days(pwdlastset)
            pwd_days = str(int(days_val)) if days_val is not None else ""
            table.add_row(
                mark_sensitive(node.samaccountname, "user"),
                node.kind,
                str(len(spns)),
                pwd_days,
            )
        print_panel(
            f"[bold]{len(rc4_nodes)}[/bold] SPN-bearing account(s) lack AES "
            f"encryption support on {marked_domain}.\n"
            "RC4 Kerberos tickets crack [bold yellow]significantly faster[/bold "
            "yellow] than AES offline. Prioritise these in kerberoasting.",
            title="[bold yellow]RC4-Only Kerberoast Priority[/bold yellow]",
            border_style=BRAND_COLORS["warning"],
        )
        print_panel_with_table(
            table,
            title=f"RC4-Only SPN Accounts ({len(rc4_nodes)})",
            border_style=BRAND_COLORS["warning"],
        )

    # ── Panel 3: Domain Hygiene Audit (audit scope only) ──────────────────────
    #
    # CONVERTED to the shared widget contract — proof of "one definition, both
    # renderers". The hygiene findings are tapped (still-structured
    # ``AuditFinding`` objects + ``DomainPolicy``) into a ``finding-table``
    # widget + a ``kpi-strip`` widget by ``widget_builders``. The CLI panel is
    # then drawn by the GENERIC ``widget_render.render_widget`` — there is no
    # bespoke hygiene-panel string-building here any more. The SAME widget
    # payload is emitted live + persisted via ``publish_widget`` so the web
    # premium component renders the identical contract. A third panel of an
    # existing widget type would need only a builder + a ``publish_widget``
    # call; no new render code on either side.
    audit_findings = _client_audit_findings(shell, domain, result)
    domain_policy = result.domain_policy

    if result.collection_scope == COLLECTION_SCOPE_FULL_ASSESSMENT and (audit_findings or domain_policy):
        from adscan_internal.cli.widgets.widget_artifacts import publish_widget
        from adscan_internal.cli.widgets.widget_builders import (
            build_hygiene_kpi_widget,
            build_hygiene_widget,
        )
        from adscan_internal.cli.widgets.widget_render import render_widget

        from adscan_internal.services.graph_queries.inventories import (
            count_account_population,
        )
        from adscan_internal.cli.widgets.widget_builders import stamped_finding_ratings

        # The domain's enabled-account population: the one definition behind
        # every "N enabled users" figure, scoped to this domain, so the panel
        # divides by the figure the exposure KPIs show beside it. Counting every
        # collected User object read "20/28" next to "ENABLED ACCOUNTS 22": the
        # synthetic well-known principals (SYSTEM, Anonymous Logon...) carry no
        # enabled flag, and no domain was required. ADscan's own accounts stay
        # out of every numerator (``_client_audit_findings``), so a hygiene
        # count is always a part of this population.
        total_enabled_users = count_account_population(result.nodes.values(), domain)
        # Each row that is reported as a finding shows that finding's stamped
        # rating (recorded just before this panel), never the audit's own.
        try:
            from adscan_core.reporting.technical_report import (  # noqa: PLC0415
                _load_technical_report,
            )

            finding_ratings = stamped_finding_ratings(_load_technical_report(shell), domain)
        except Exception as exc:  # noqa: BLE001 - the panel falls back to the audit severity
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            finding_ratings = {}
        total_computers = sum(1 for n in result.nodes.values() if n.kind == "Computer")
        pwd_last_changed = (
            getattr(domain_policy, "pwd_policy_last_changed", None)
            if domain_policy is not None
            else None
        )

        kpi_widget = build_hygiene_kpi_widget(
            domain=domain,
            audit_findings=audit_findings,
            total_enabled_users=total_enabled_users,
            total_computers=total_computers,
        )
        hygiene_widget = build_hygiene_widget(
            domain=domain,
            audit_findings=audit_findings,
            total_enabled_users=total_enabled_users,
            total_computers=total_computers,
            pwd_policy_last_changed=pwd_last_changed,
            finding_ratings=finding_ratings,
        )

        # Render ONCE via the generic renderer (defined as data, drawn here).
        render_widget(kpi_widget.to_payload())
        render_widget(hygiene_widget.to_payload())

        # Emit live + persist for the web (same payload, both halves).
        publish_widget(shell, domain=domain, widget=kpi_widget)
        publish_widget(shell, domain=domain, widget=hygiene_widget)
    elif result.collection_scope != COLLECTION_SCOPE_FULL_ASSESSMENT:
        print_info_verbose(
            "[collector] Directory-hygiene findings skipped: the scan policy's "
            "objective is domain compromise. A full-assessment objective adds them."
        )


def _node_display_name(node: dict[str, Any]) -> str:
    props = node.get("properties") or {}
    display_name = str(props.get("display_name") or "").strip()
    if display_name:
        return display_name
    for key in ("samaccountname", "dnshostname", "name"):
        v = str(props.get(key) or "").strip()
        if v:
            if v.upper().endswith("@WELLKNOWN"):
                return v.rsplit("@", 1)[0]
            return v
    fallback = str(node.get("name") or node.get("label") or "").strip()
    if fallback.upper().endswith("@WELLKNOWN"):
        return fallback.rsplit("@", 1)[0]
    return fallback


def _node_is_tier0_stamped(node: Any) -> bool:
    """Return whether a graph node is Tier 0 via the stamped ``privilege_tier`` SSOT.

    Reads the membership+ACL-aware STAMPED ``privilege_tier``
    (:func:`~adscan_internal.services.compromise_class.node_is_tier0_by_stamped_label`),
    so this surface inherits the full tiering: the AAD Connect / MSOL sync-account
    Tier-0 promotion, the Exchange control plane, Account/Backup/Server/Print
    Operators and the RODC class — a signal the legacy raw ``isTierZero`` /
    ``highvalue`` collector flags miss. Falls back to those legacy raw flags ONLY
    when the node carries no stamp (an older graph, or a synthetic node), so a
    stamped graph never reads a stale raw tag. Never raises.
    """
    from adscan_internal.services.compromise_class import (
        node_is_tier0_by_stamped_label,
        node_stamped_privilege_tier,
    )

    if not isinstance(node, dict):
        return False
    if node_stamped_privilege_tier(node) is not None:
        return node_is_tier0_by_stamped_label(node)
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    return (
        bool(node.get("isTierZero"))
        or bool((props or {}).get("isTierZero"))
        or bool(node.get("highvalue"))
    )


def _node_is_high_value(node: dict[str, Any]) -> bool:
    if _node_is_tier0_stamped(node):
        return True
    kind = str(node.get("kind") or "")
    if kind == "Domain":
        return True
    if kind == "Group":
        # The built-in group's SID decides (its name is localized on a domain
        # created in another language); the English fragments only add to it.
        if _node_is_builtin_privileged_group_sid(node):
            return True
        name = _node_display_name(node).casefold()
        return any(frag in name for frag in _PRIVILEGED_GROUP_FRAGMENTS)
    return False


def _node_is_builtin_privileged_group_sid(node: dict[str, Any]) -> bool:
    """True when a group node's SID is a built-in privileged or protected group."""
    from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
        PROTECTED_USERS_RID,
        node_sid,
        sid_has_domain_rid,
        sid_rid,
    )
    from adscan_internal.services.privileged_group_classifier import (  # noqa: PLC0415
        is_tier_zero_target_sid,
    )

    sid = node_sid(node)
    rid = sid_rid(sid)
    if not sid or rid is None or rid >= 1000:
        # RIDs from 1000 up are created objects, never a built-in group.
        return False
    return is_tier_zero_target_sid(sid) or sid_has_domain_rid(sid, PROTECTED_USERS_RID)


def _normalized_tactical_principal_name(value: str) -> str:
    """Return a stable comparison key for tactical principal names."""
    name = str(value or "").strip().casefold()
    if "@" in name:
        name = name.rsplit("@", 1)[0].strip()
    return " ".join(name.split())


def _is_noisy_tactical_control_edge(
    *,
    relation: str,
    source_node: dict[str, Any],
    target_node: dict[str, Any],
) -> bool:
    """Return True for default/schema ACL rows that should not lead tactical UX."""
    if relation not in _CONTROL_ACL_RELATIONS:
        return False

    from adscan_internal.services.builtin_principal_identity import (  # noqa: PLC0415
        node_sid,
    )

    source_name = _normalized_tactical_principal_name(_node_display_name(source_node))
    source_sid = node_sid(source_node)
    if (
        source_sid in _NOISY_WELL_KNOWN_CONTROL_SOURCE_SIDS
        or source_name in _NOISY_WELL_KNOWN_CONTROL_SOURCES
    ):
        return True
    if relation == "AllExtendedRights" and (
        source_sid in _NOISY_EXTENDED_RIGHTS_SOURCE_SIDS
        or source_name in _NOISY_EXTENDED_RIGHTS_SOURCES
    ):
        return True

    target_kind = str(target_node.get("kind") or "")
    return target_kind in _CONTAINER_SCOPE_KINDS


def _filter_container_scope_findings(
    findings: list["TacticalFinding"],
) -> list["TacticalFinding"]:
    """Hide inherited container-scope rows when concrete targets are present."""
    concrete_sources: set[tuple[str, str]] = {
        (finding.right, finding.source.casefold())
        for finding in findings
        if finding.right in _CONTAINER_SCOPE_RELATIONS
        and finding.target_type not in _CONTAINER_SCOPE_KINDS
    }
    if not concrete_sources:
        return findings
    return [
        finding
        for finding in findings
        if not (
            finding.right in _CONTAINER_SCOPE_RELATIONS
            and finding.target_type in _CONTAINER_SCOPE_KINDS
            and (finding.right, finding.source.casefold()) in concrete_sources
        )
    ]


# ---------------------------------------------------------------------------
# Severity classification — fourth canonical dimension (2026-05-02)
# ---------------------------------------------------------------------------
#
# Each TacticalFinding gets a canonical Severity computed by
# adscan_internal.services.severity.compute_edge_severity. Severity is a pure
# function of (source.compromise_class, target.compromise_class, edge_kind,
# target_is_tier0_asset, target_is_domain) — never a property of the relation
# label. This is the rule that removes the 444-CRIT noise observed on HTB
# Forest where >95% of entries were tautologies of the AD hierarchy.
#
# Reference: adscan-obsidian/business/12_nomenclature_standard.md
#            § "Severidad de edges — cuarta dimensión canónica".

# Group-name fragments → CompromiseClass. Comparison is case-insensitive over
# the node display name (samaccountname / name / label).
_DOMAIN_BREAKER_GROUPS: frozenset[str] = frozenset(
    name.lower()
    for name in (
        "Domain Admins",
        "Enterprise Admins",
        "Administrators",
        "BUILTIN\\Administrators",
        "Domain Controllers",
        "Enterprise Domain Controllers",
        "Read-only Domain Controllers",
        "krbtgt",
    )
)

_TIER0_ASSET_NAME_FRAGMENTS: tuple[str, ...] = (
    # Exchange role markers (server name conventions / CN suffixes)
    "exchange",
    # ADCS CA hosts often include these tokens; the ADCS CA target is
    # typically detected via the ``isTierZero`` system tag, but name-based
    # detection is the fallback.
    "-ca",
    "ca01",
    "ca02",
    "rootca",
    "issuingca",
)


# Well-known SIDs that are Tier 0 by definition (Domain Breakers).
_DOMAIN_BREAKER_WELL_KNOWN_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM (LocalSystem)
        "S-1-5-32-544",  # BUILTIN\Administrators
    }
)

# Well-known SIDs that map to Privileged Escalator groups.
_PRIVILEGED_ESCALATOR_WELL_KNOWN_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-32-548",  # BUILTIN\Account Operators
        "S-1-5-32-549",  # BUILTIN\Server Operators
        "S-1-5-32-550",  # BUILTIN\Print Operators
        "S-1-5-32-551",  # BUILTIN\Backup Operators
    }
)

# Unauthenticated principals — Anonymous Logon (S-1-5-7), Network (S-1-5-2),
# Everyone (S-1-1-0). Edges from these principals are real in the graph but
# only exploitable when null sessions / Pre-Windows 2000 Compatible Access
# are enabled. Surface them as HIGH (not CRITICAL) with a runtime caveat.
_UNAUTHENTICATED_PRINCIPAL_SIDS: frozenset[str] = frozenset(
    {"S-1-5-7", "S-1-5-2", "S-1-1-0"}
)
_UNAUTHENTICATED_PRINCIPAL_NAMES: frozenset[str] = frozenset(
    n.lower()
    for n in (
        "anonymous logon",
        "nt authority\\anonymous logon",
        "anonymous",
        "everyone",
        "network",
        "nt authority\\network",
    )
)


def _node_object_id(node: dict[str, Any]) -> str:
    """Return the node's object SID (upper-case, stripped) — best-effort."""
    if not node:
        return ""
    for key in ("objectId", "objectid", "object_id"):
        v = node.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip().upper()
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if isinstance(props, dict):
        for key in ("objectid", "objectId", "object_id", "objectsid"):
            v = props.get(key)
            if isinstance(v, str) and v.strip():
                return v.strip().upper()
    return ""


def _is_unauthenticated_principal(node: dict[str, Any]) -> bool:
    """Return True for Anonymous Logon / Network / Everyone-style nodes.

    Also True for the stored ``Unauthenticated (<origin>)`` entry node (a
    position on the network, such as a broadcast-poisoning origin): it holds no
    credential either.
    """
    from adscan_core.reporting.unauthenticated_reach import (  # noqa: PLC0415
        UNAUTHENTICATED_ENTRY_KIND,
        is_unauthenticated_entry_label,
    )

    kind = node.get("kind")
    if isinstance(kind, list):
        kind = kind[0] if kind else ""
    if str(kind or "") == UNAUTHENTICATED_ENTRY_KIND or is_unauthenticated_entry_label(
        node.get("label")
    ):
        return True
    sid = _node_object_id(node)
    if sid:
        # Some collectors suffix SIDs with the domain (S-1-5-7@DOMAIN).
        head = sid.split("@", 1)[0]
        if head in {s.upper() for s in _UNAUTHENTICATED_PRINCIPAL_SIDS}:
            return True
        # Trailing well-known SID after a domain prefix
        for ws in _UNAUTHENTICATED_PRINCIPAL_SIDS:
            if head.endswith(ws.upper()):
                return True
    name = _node_display_name(node).strip().lower()
    if name in _UNAUTHENTICATED_PRINCIPAL_NAMES:
        return True
    return False


def _node_compromise_class(node: dict[str, Any]):
    """Best-effort canonical CompromiseClass for one graph node.

    Reads only static node attributes — no graph traversal — because the
    Tactical Findings panel runs immediately after collection, before
    attack-path materialisation. The class is therefore "membership-only";
    multi-hop COMPROMISE_ENABLER classifications come from the materializer.

    Recognition order (highest impact wins):

    1. Unauthenticated principals (Anonymous Logon, Network, Everyone)
       → ``UNAUTHENTICATED_PRINCIPAL`` — capped at HIGH severity even when
       the edge crosses into Tier 0, because exploitation requires a
       runtime predicate (null session enabled).
    2. Well-known Tier 0 SIDs (LocalSystem, BUILTIN\\Administrators)
       → ``DOMAIN_BREAKER``.
    3. Well-known Privileged Escalator SIDs (Account/Server/Print/Backup
       Operators) → ``PRIVILEGED_ESCALATOR``.
    4. Name-based group matches (legacy heuristic).
    """
    from adscan_internal.services.compromise_class import (
        CompromiseClass,
        _PRIVILEGED_ESCALATOR_GROUP_NAMES,
    )

    if not node:
        return None

    # Rule 1 — unauthenticated principals: highest precedence so the
    # severity matrix caps the row at HIGH instead of CRITICAL.
    if _is_unauthenticated_principal(node):
        return CompromiseClass.UNAUTHENTICATED_PRINCIPAL

    # Rule 2/3 — SID-based well-known classification.
    sid = _node_object_id(node)
    if sid:
        head = sid.split("@", 1)[0]
        candidates = {head}
        # Strip a domain SID prefix to compare against BUILTIN\* SIDs.
        for ws in (
            _DOMAIN_BREAKER_WELL_KNOWN_SIDS | _PRIVILEGED_ESCALATOR_WELL_KNOWN_SIDS
        ):
            if head.endswith(ws.upper()):
                candidates.add(ws.upper())
        for cand in candidates:
            if cand in {s.upper() for s in _DOMAIN_BREAKER_WELL_KNOWN_SIDS}:
                return CompromiseClass.DOMAIN_BREAKER
            if cand in {s.upper() for s in _PRIVILEGED_ESCALATOR_WELL_KNOWN_SIDS}:
                return CompromiseClass.PRIVILEGED_ESCALATOR

    # Rule 4 — name-based matches.
    name = _node_display_name(node).strip().lower()
    if not name:
        return None
    if any(frag in name for frag in _DOMAIN_BREAKER_GROUPS):
        return CompromiseClass.DOMAIN_BREAKER
    # exact-match check too
    if name in _DOMAIN_BREAKER_GROUPS:
        return CompromiseClass.DOMAIN_BREAKER
    if name in _PRIVILEGED_ESCALATOR_GROUP_NAMES:
        return CompromiseClass.PRIVILEGED_ESCALATOR
    return None


_EXCHANGE_NAME_FRAGMENTS: tuple[str, ...] = (
    "exchange",
    "exch0",
    "exch-",
    "msexch",
    "mail",
)
_ADCS_CA_NAME_FRAGMENTS: tuple[str, ...] = (
    "-ca",
    "ca01",
    "ca02",
    "rootca",
    "issuingca",
    "pki",
    "adcs",
    "certsrv",
)


def _name_matches_role(name: str, fragments: tuple[str, ...]) -> bool:
    return any(frag in name for frag in fragments)


def _node_tier0_asset_role(node: dict[str, Any]) -> str | None:
    """Return Tier 0 asset role string ("DC" / "Exchange" / "ADCS CA" / "Tier 0").

    ``is_dc`` (snake or in ``properties``) is the **authoritative** DC signal —
    if True, the role is "DC" regardless of the host name. Exchange and ADCS
    detection only fire when the DC flag is unset, so a DC named ``MAILSRV``
    is not miscategorised.

    When the node is Tier 0 (``isTierZero``) but the name does not match any
    known role, return the generic ``"Tier 0"`` rather than assuming DC. This
    is the honest answer and avoids the HTB Forest false positive where
    ``EXCH01$`` was rendered as ``[DC]``.
    """
    if not node:
        return None
    kind = str(node.get("kind") or "")
    props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
    if not isinstance(props, dict):
        props = {}
    name = _node_display_name(node).lower()

    # Authoritative DC signal — wins over any name-based heuristic.
    if bool(node.get("is_dc")) or bool(props.get("is_dc")):
        return "DC"

    # Read the membership+ACL-aware STAMPED privilege_tier SSOT (never the raw
    # isTierZero flag). Falls back to the legacy raw flags only for an unstamped
    # node (see _node_is_tier0_stamped).
    is_tier0 = _node_is_tier0_stamped(node)

    if kind == "Computer":
        if _name_matches_role(name, _EXCHANGE_NAME_FRAGMENTS):
            return "Exchange"
        if _name_matches_role(name, _ADCS_CA_NAME_FRAGMENTS):
            return "ADCS CA"
        if is_tier0:
            # Tier 0 host but the name does not match a known role.
            # Honest fallback — never silently label as DC.
            return "Tier 0"
    return None


def _resolve_target_privilege_tier(
    target_node: dict[str, Any],
    *,
    target_role: str | None,
    target_is_domain: bool,
):
    """Resolve the target node's graded :class:`PrivilegeTier`.

    Delegates to the shared SSOT
    :func:`compromise_class.privilege_tier_for_computer_node` (DC / Tier-0-asset
    / server / workstation grading) — see that function's docstring for the
    full derivation. Returns ``None`` for a non-computer, non-domain target
    (group/user) — the existing compromise-class rules already grade those.
    """
    from adscan_internal.services.compromise_class import (
        PrivilegeTier,
        privilege_tier_for_computer_node,
    )

    if target_is_domain:
        # The Domain object is the canonical Tier 0 direct terminal.
        return PrivilegeTier.TIER0_DIRECT

    kind = str(target_node.get("kind") or "")
    if kind != "Computer":
        # Group / user / container target — defer to compromise-class grading.
        return None

    # target_role was resolved upstream by _node_tier0_asset_role (ADCS CA /
    # Exchange / generic Tier 0 tag) — any non-None role is the degraded
    # is_tier0_asset signal.
    return privilege_tier_for_computer_node(
        target_node, is_tier0_asset=target_role is not None
    )


def _compute_finding_severity(
    *,
    source_node: dict[str, Any],
    target_node: dict[str, Any],
    relation: str,
    edge: dict[str, Any] | None = None,
) -> tuple[str, str | None, bool, bool]:
    """Compute the canonical severity for one tactical finding.

    Args:
        source_node: The finding's source node dict.
        target_node: The finding's target node dict.
        relation: The raw relation label of the edge.
        edge: The raw graph edge dict, when available — carries
            ``notes.unauthenticated_reachable`` (a proven no-credential reach),
            which uplifts an unauthenticated-source finding into Tier 0.

    Returns:
        (severity_value, target_role, target_is_tier0_asset,
        source_is_unauthenticated).
    """
    from adscan_internal.services.compromise_class import CompromiseClass
    from adscan_internal.services.edge_kind import classify_edge_kind, edge_control_strength
    from adscan_internal.services.severity import (
        EdgeSeverityInput,
        compute_edge_severity,
        edge_credential_recovered,
        edge_proven_unauthenticated_reachable,
    )

    src_cls = _node_compromise_class(source_node)
    tgt_cls = _node_compromise_class(target_node)
    target_role = _node_tier0_asset_role(target_node)
    target_is_t0_asset = target_role is not None
    target_is_domain = str(target_node.get("kind") or "").lower() == "domain"
    kind = classify_edge_kind(relation)
    sev = compute_edge_severity(
        EdgeSeverityInput(
            source_compromise_class=src_cls,
            target_compromise_class=tgt_cls,
            edge_kind=kind,
            target_privilege_tier=_resolve_target_privilege_tier(
                target_node, target_role=target_role, target_is_domain=target_is_domain
            ),
            edge_control_strength=edge_control_strength(relation),
            target_is_tier0_asset=target_is_t0_asset,
            target_is_domain=target_is_domain,
            proven_unauthenticated_reachable=edge_proven_unauthenticated_reachable(edge),
            relation=relation,
            credential_recovered=edge_credential_recovered(edge),
        )
    )
    src_unauth = src_cls is CompromiseClass.UNAUTHENTICATED_PRINCIPAL
    return sev.value, target_role, target_is_t0_asset, src_unauth


def _note_flag_is_true(value: Any) -> bool:
    """Interpret a note value (bool / ``"1"`` / ``"true"`` / ...) as truthy."""
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _adcs_edge_display_status(edge: dict[str, Any]) -> str:
    """Return the operator-facing display status for an ``ADCSESC*`` edge.

    Maps the edge's raw status plus any collection-stage ESC14/ESC15 confirm
    marker to one honest Exposure-Validation token. Proven wins (the engine's
    ``_PROVEN_STATUSES`` SSOT → ``confirmed``); a ``not_vulnerable`` edge is a
    patched/positive-control ``hardened``; a ``confirmation_pending`` note or an
    ``unsupported`` (data-gap) status is ``confirmation-pending``; ``attempted``
    stays ``attempted`` and never attributes the stop to a defensive control;
    everything else (``discovered`` / unset) is ``theoretical``.
    """
    from adscan_internal.services.path_state import _PROVEN_STATUSES

    status = str(edge.get("status") or "").strip().lower()
    notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
    if status in _PROVEN_STATUSES:
        return "confirmed"
    if _note_flag_is_true(notes.get("esc15_confirmed")) or _note_flag_is_true(
        notes.get("esc14_confirmed")
    ):
        return "confirmed"
    if status == "not_vulnerable":
        return "hardened"
    if _note_flag_is_true(notes.get("confirmation_pending")) or status == "unsupported":
        return "confirmation-pending"
    if status == "attempted":
        return "attempted"
    return "theoretical"


def _cn_from_dn(dn: str) -> str:
    """Extract the leaf CN value from a distinguished name, else ``""``."""
    first = str(dn or "").split(",", 1)[0].strip()
    if first[:3].upper() == "CN=":
        return first[3:].strip()
    return ""


def _adcs_edge_template_name(
    edge: dict[str, Any], to_node: dict[str, Any], domain: str
) -> str | None:
    """Return the humanized certificate-template name for an ``ADCSESC*`` edge.

    The template lives in the edge ``notes`` dict (NOT ``details.template``):
    ``template_used_for_run`` is preferred, then a ``CertTemplate`` entry in
    ``vulnerable_resources``, then the leaf CN of ``template_dn``. Returns
    ``None`` when the TARGET node already is the certificate template (so the
    panel does not render the template name twice).
    """
    if str((to_node or {}).get("kind") or "").strip().lower() == "certtemplate":
        return None
    notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}

    name = str(notes.get("template_used_for_run") or "").strip()
    if name:
        return name

    for resource in notes.get("vulnerable_resources") or []:
        if (
            isinstance(resource, dict)
            and str(resource.get("kind") or "").strip().lower() == "certtemplate"
        ):
            res_name = str(resource.get("name") or "").strip()
            if res_name:
                from adscan_internal.services.node_label_display import (
                    format_graph_node_label,
                )

                return format_graph_node_label(res_name, domain)

    cn = _cn_from_dn(str(notes.get("template_dn") or ""))
    return cn or None


#: Display-status strength, strongest first, to collapse several edges with the
#: same (ESC, target, template) into one line keeping the best-proven status.
_ADCS_STATUS_RANK: dict[str, int] = {
    "confirmed": 0,
    "confirmation-pending": 1,
    "attempted": 2,
    "hardened": 3,
    "theoretical": 4,
}


def _build_tactical_findings(
    domain: str,
    nodes: dict[str, Any],
    edges: list[dict[str, Any]],
    domains_data: Any = None,
) -> "TacticalFindings":
    from adscan_core.rich_output_collection import (
        AdcsEscFinding,
        TacticalFinding,
        TacticalFindings,
    )
    from adscan_internal.services.attack_graph_findings import edge_qualifies_as_finding
    from adscan_internal.services.node_label_display import format_graph_node_label

    findings: list[TacticalFinding] = []
    kerberoastable: list[str] = []
    asreproastable: list[str] = []
    adcs_esc_count = 0
    # One deduplicated enumerated line per (ESC technique × target × template).
    adcs_esc_by_key: dict[tuple[str, str, str], AdcsEscFinding] = {}

    for edge in edges:
        relation = str(edge.get("relation") or "")

        if relation == "Kerberoasting":
            target_node = nodes.get(str(edge.get("to") or ""))
            if target_node:
                kerberoastable.append(_node_display_name(target_node))
            continue

        if relation == "ASREPRoasting":
            target_node = nodes.get(str(edge.get("to") or ""))
            if target_node:
                asreproastable.append(_node_display_name(target_node))
            continue

        if relation.startswith("ADCSESC"):
            from_node = nodes.get(str(edge.get("from") or ""))
            to_node = nodes.get(str(edge.get("to") or ""))
            if not from_node or not to_node:
                continue
            # Shared tier-jump finding gate (same SSOT the PRO/LITE report and
            # web CTEM apply): a tier-gated ADCS ESC (ESC1/3/4/5/7/13/14/15)
            # whose source already sits in Tier 0 over its own same-forest
            # estate (e.g. an RODC's own ESC path) is redundant and suppressed,
            # exactly as the reports suppress it. A CONDITION ESC (ESC8, web
            # enrollment) always qualifies.
            if not edge_qualifies_as_finding(edge, nodes, domains_data):
                continue
            adcs_esc_count += 1
            sev_val, target_role, t0_asset, src_unauth = _compute_finding_severity(
                source_node=from_node,
                target_node=to_node,
                relation=relation,
                edge=edge,
            )
            findings.append(
                TacticalFinding(
                    right=relation,
                    source=_node_display_name(from_node),
                    source_type=str(from_node.get("kind") or ""),
                    target=_node_display_name(to_node),
                    target_type=str(to_node.get("kind") or ""),
                    target_is_high_value=_node_is_high_value(to_node),
                    canonical_severity=sev_val,
                    target_role=target_role,
                    target_is_tier0_asset=t0_asset,
                    edge_kind="control",  # ADCSESC* classified as control
                    source_is_unauthenticated=src_unauth,
                )
            )
            # Enumerated line: ESC<n> → <humanized target> (template <T>) · status.
            # The label is humanized through the node-label SSOT; the status is
            # the honest display token for the edge; dedup by technique × target
            # × template, keeping the strongest-proven status when several
            # enrollment principals share the same line.
            esc_label = relation[len("ADCSESC"):]
            esc_label = f"ESC{esc_label}" if esc_label else relation
            raw_target = str(to_node.get("label") or to_node.get("name") or "")
            _target_kind = to_node.get("kind")
            if isinstance(_target_kind, (list, tuple)):
                _target_kind = _target_kind[0] if _target_kind else ""
            _target_props = to_node.get("properties")
            esc_target = (
                format_graph_node_label(
                    raw_target,
                    domain,
                    kind=str(_target_kind or ""),
                    samaccountname=str(
                        (_target_props or {}).get("samaccountname") or ""
                    )
                    if isinstance(_target_props, dict)
                    else "",
                )
                or raw_target
            )
            esc_template = _adcs_edge_template_name(edge, to_node, domain)
            esc_status = _adcs_edge_display_status(edge)
            esc_key = (
                esc_label,
                esc_target.casefold(),
                (esc_template or "").casefold(),
            )
            existing = adcs_esc_by_key.get(esc_key)
            if existing is None or _ADCS_STATUS_RANK.get(
                esc_status, 9
            ) < _ADCS_STATUS_RANK.get(existing.status, 9):
                adcs_esc_by_key[esc_key] = AdcsEscFinding(
                    esc_label=esc_label,
                    target=esc_target,
                    template=esc_template,
                    status=esc_status,
                )
            continue

        if relation not in _TACTICAL_RELATIONS:
            continue

        from_node = nodes.get(str(edge.get("from") or ""))
        to_node = nodes.get(str(edge.get("to") or ""))
        if not from_node or not to_node:
            continue
        if _is_noisy_tactical_control_edge(
            relation=relation,
            source_node=from_node,
            target_node=to_node,
        ):
            continue
        # Shared tier-jump finding gate (same SSOT the PRO/LITE report and web
        # CTEM apply). A TIER-GATED control/escalation relation (the generic
        # control ACLs, DCSync, LAPS/gMSA read, RBCD write, constrained
        # delegation) is a finding ONLY on an upward or cross-forest crossing —
        # so a Tier-0 source administering its own same-forest estate (a DC,
        # an MSOL/AAD Connect sync account, Account/Backup/Server/Print
        # Operators) is suppressed as redundant. CONDITION relations (access /
        # session edges, etc.) always qualify, leaving them unchanged.
        if not edge_qualifies_as_finding(edge, nodes, domains_data):
            continue

        is_hv = _node_is_high_value(to_node)
        sev_val, target_role, t0_asset, src_unauth = _compute_finding_severity(
            source_node=from_node,
            target_node=to_node,
            relation=relation,
            edge=edge,
        )
        from adscan_internal.services.edge_kind import classify_edge_kind

        edge_kind_value = classify_edge_kind(relation).value
        findings.append(
            TacticalFinding(
                right=relation,
                source=_node_display_name(from_node),
                source_type=str(from_node.get("kind") or ""),
                target=_node_display_name(to_node),
                target_type=str(to_node.get("kind") or ""),
                target_is_high_value=is_hv,
                canonical_severity=sev_val,
                target_role=target_role,
                target_is_tier0_asset=t0_asset,
                edge_kind=edge_kind_value,
                source_is_unauthenticated=src_unauth,
            )
        )

    # Deduplicate — keep one finding per (right, source, target) triple
    seen: set[tuple[str, str, str]] = set()
    unique: list[TacticalFinding] = []  # type: ignore[name-defined]
    for f in findings:
        key = (f.right, f.source.casefold(), f.target.casefold())
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique = _filter_container_scope_findings(unique)

    # Order the enumerated ESC lines by proven-strength (confirmed first), then
    # by technique and target for a stable, triage-friendly listing.
    adcs_esc_paths = sorted(
        adcs_esc_by_key.values(),
        key=lambda e: (
            _ADCS_STATUS_RANK.get(e.status, 9),
            e.esc_label,
            e.target.casefold(),
        ),
    )

    return TacticalFindings(
        domain=domain,
        findings=unique,
        kerberoastable=sorted(set(kerberoastable)),
        asreproastable=sorted(set(asreproastable)),
        adcs_esc_count=adcs_esc_count,
        adcs_esc_paths=adcs_esc_paths,
    )


def _inventory_name(properties: dict[str, Any]) -> str:
    """Return the most useful inventory display name from graph properties."""
    for key in ("samaccountname", "dnshostname", "name"):
        value = str(properties.get(key) or "").strip()
        if value:
            return value
    return ""


def _host_inventory_name(properties: dict[str, Any], domain: str) -> str:
    """Return a resolver-friendly hostname for a computer inventory entry."""
    dns_name = str(properties.get("dnshostname") or "").strip().rstrip(".")
    if dns_name:
        return dns_name

    name = str(properties.get("name") or "").strip().rstrip(".")
    if "." in name and "@" not in name:
        return name

    samaccountname = str(properties.get("samaccountname") or "").strip().rstrip("$")
    if not samaccountname:
        return ""
    normalized_domain = domain.strip().rstrip(".")
    return (
        f"{samaccountname}.{normalized_domain}" if normalized_domain else samaccountname
    )


def run_native_identity_inventory(shell: Any, target_domain: str) -> None:
    """Populate enabled_users.txt from the native attack graph."""
    try:
        from adscan_internal.cli.ci_events import emit_event
        from adscan_internal.services.identity_risk_service import (
            build_identity_risk_snapshot,
        )

        graph = load_attack_graph(shell, target_domain)
        users = [
            _inventory_name(user) for user in get_enabled_users(graph, target_domain)
        ]
        users = [user for user in users if user]
        shell._write_user_list_file(target_domain, "enabled_users.txt", users)
        shell._postprocess_user_list_file(
            target_domain,
            "enabled_users.txt",
            source="native_graph_enabled_users",
        )
        build_identity_risk_snapshot(shell, target_domain)
        emit_event(
            "coverage",
            phase="domain_analysis",
            phase_label="Domain Intelligence",
            category="identity_inventory",
            domain=target_domain,
            metric_type="enabled_users",
            count=len(users),
            message=f"Identity inventory updated: {len(users)} active users discovered.",
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Native identity inventory failed: {exc}")


def run_identity_inventory(shell: Any, target_domain: str) -> None:
    """Populate identity inventory artifacts from ADscan's local graph."""
    run_native_identity_inventory(shell, target_domain)


def run_native_host_inventory(shell: Any, target_domain: str) -> None:
    """Populate enabled_computers.txt from the native attack graph."""
    try:
        from adscan_internal.cli.ci_events import emit_event

        graph = load_attack_graph(shell, target_domain)
        hosts = [
            _host_inventory_name(computer, target_domain)
            for computer in get_enabled_computers(graph, target_domain)
        ]
        hosts = [host for host in hosts if host]
        shell._process_computers_list(
            target_domain,
            "enabled_computers.txt",
            hosts,
        )
        emit_event(
            "coverage",
            phase="domain_analysis",
            phase_label="Domain Intelligence",
            category="host_inventory",
            domain=target_domain,
            metric_type="enabled_hosts",
            count=len(hosts),
            message=f"Host inventory updated: {len(hosts)} active computers discovered.",
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(f"Native host inventory failed: {exc}")


def run_host_inventory(shell: Any, target_domain: str) -> None:
    """Populate host inventory artifacts from ADscan's local graph."""
    run_native_host_inventory(shell, target_domain)


def run_attack_path_discovery(
    shell: Any,
    target_domain: str,
    *,
    max_depth: int = 6,  # requested actionable-edge budget; bounded by _effective_max_depth (user+all caps at 6)
    build_only: bool = False,
    seen_path_keys: set[tuple[Any, ...]] | None = None,
) -> None:
    """Build and display attack paths from ADscan's local attack graph.

    ``build_only`` is honoured strictly: when False the table renders and
    execution is enabled; when True the table is suppressed and only the
    graph artefacts are persisted. There is no silent ``build_only=True``
    pre-pass anymore: collection persists every domain's ``attack_graph.json``
    before the attack-paths phase runs, so the FIRST display compute already
    sees the full merged, trust-coupled graph (the merge is read-time). The
    trust pivot now INTERLEAVES per domain — it calls the phase seam once per
    domain (each ``build_only=False``) threading one shared ``seen_path_keys``
    ledger, and runs that domain's phases-3+ before the next domain.

    Earlier this helper auto-flipped ``effective_build_only = True`` when
    the workspace had multiple configured domains, on the assumption that
    a cross-domain merge would follow.  That assumption only holds when
    the caller orchestrates the merge explicitly (the multi-domain pivot
    flow in ``cli/domains.py``).  Phase 4 of ``run_enumeration`` calls
    this helper one domain at a time and does NOT invoke the merge, so
    the auto-flip silently gated execution forever in multi-domain
    workspaces.  Trust the caller's explicit ``build_only``.

    ``seen_path_keys`` is a cross-call de-duplication ledger for the multi-
    domain scan: the trust pivot threads ONE shared set through every per-domain
    call (now interleaved with each domain's phases-3+) so a cross-domain path
    discoverable from several trust-connected domains is shown once (under the
    first domain that lists it), while each domain's view is still computed over
    its full trust-union owned set so no path is lost. ``None`` (every other
    caller) means no de-dup.
    """
    from adscan_internal.services.scan_phases import phase_is_enabled

    # ``phases.disabled`` may turn off the discovery phase entirely. Only the
    # interactive discovery/execution pass (``build_only=False``) is skipped;
    # silent ``build_only=True`` graph builds still run because other phases
    # depend on those artefacts.
    if not build_only and not phase_is_enabled(shell, "attack_paths_discovery"):
        from adscan_internal.services.scan_policy_notice import announce_phase_skip

        announce_phase_skip(shell, "attack_paths_discovery", label="Attack Paths Discovery")
        return

    from adscan_internal.cli.attack_graph_reports import run_attack_paths

    run_attack_paths(
        shell,
        target_domain,
        max_depth=max_depth,
        build_only=build_only,
        seen_path_keys=seen_path_keys,
    )
