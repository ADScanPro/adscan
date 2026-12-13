"""Scan-flow seam: the single launch-decision function for poisoning jobs.

``maybe_launch_poisoning_job`` is the SSOT for whether a poisoning job starts.
It is called at the primary-scan entry points (unauth + auth). The
``(kind, scope)`` idempotency guard makes a repeat call a no-op, so the same
function is safe to call from multiple entry points without double-launching —
and it must NOT be called from the trust-enumeration loop (which creates
secondary subworkspaces but is not a primary scan entry).
"""
from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

from adscan_core.scan_policy import settings as policy_settings

import os
from typing import Any, Iterable, Optional

from adscan_core import telemetry
from adscan_core.poisoning_decision import resolve_poisoning
from adscan_core.rich_output import (
    confirm_ask,
    print_exception,
    print_info,
    print_info_debug,
    print_info_verbose,
    print_instruction,
    print_warning,
)
from adscan_internal.interaction import is_non_interactive
from adscan_internal.services.background_jobs.poisoning_job import PoisoningJobRuntime
from adscan_internal.services.background_jobs.poisoning_interface import (
    choose_poisoning_interface,
    choose_poisoning_interfaces,
    warn_poisoning_skipped_no_interface,
)
from adscan_internal.services.background_jobs.registry import (
    BackgroundJob,
    get_or_create_registry,
)
from adscan_internal.services.background_jobs.results_bus import (
    make_registry_result_sink,
)
from adscan_internal.services.background_jobs.writeshare_bait_job import (
    WriteShareBaitJobRuntime,
)

_CI_OPT_OUT_ENV = "ADSCAN_NO_POISONING"
_POISONING_KIND = "poisoning"
_WRITESHARE_BAIT_KIND = "writeshare_bait"

# Hard opt-out for the write-share NTLMv2-bait background job (parity with
# ``ADSCAN_NO_POISONING`` — a monitored / out-of-scope engagement kill switch).
_WRITESHARE_BAIT_OPT_OUT_ENV = "ADSCAN_NO_WRITESHARE_BAIT"


def _scan_policy_allows_job(shell: Any, kind: str) -> bool:
    """True unless the active scan policy excludes job ``kind`` (refuses once)."""
    from adscan_internal.services.scan_policy_enforcement import (  # noqa: PLC0415
        job_excluded,
        refuse,
    )

    if not job_excluded(shell, kind):
        return True
    refuse(shell, f"module:{kind}", surface="job")
    return False


def _env_flag_set(name: str) -> bool:
    """True when environment variable ``name`` is set to a truthy value."""
    return str(os.environ.get(name, "")).strip().lower() in {"1", "true", "yes"}


def _ci_opt_out() -> bool:
    """True when the non-interactive opt-OUT env disables the auto-launch."""
    return _env_flag_set(_CI_OPT_OUT_ENV)


def writeshare_bait_enabled(shell: Any) -> bool:
    """Return whether ADscan should run the write-share NTLMv2-bait job.

    SSOT accessor for the ``--scan-config`` ``writeshare_bait.enabled`` toggle
    (:class:`adscan_internal.services.scan_config.WriteShareBaitConfig`). The
    write-share bait plants a coercing file on a writable share and waits for a
    browsing user to leak a NetNTLMv2 — a wait-for-a-victim technique that runs
    as a background job, so this resolver mirrors the poisoning / pivoting
    enable resolution.

    Precedence, strongest first:

    1. ``ADSCAN_NO_WRITESHARE_BAIT=1`` (hard opt-out) → ``False``,
       unconditionally — even over an explicit ``scan_config`` enable.
    2. ``scan_config.writeshare_bait.enabled`` explicitly set (not ``None``) →
       authoritative, overrides the workspace-type default in both directions.
    3. Otherwise → the workspace-type default: ``ctf`` workspaces default to
       ``True`` (a lab/CTF engagement has no client-facing OPSEC concern and can
       wait for a share to be browsed); every other workspace type (``audit`` —
       a real client engagement) defaults to ``False``, keeping a bait file left
       on a client share opt-in only.

    Safe no-op default: returns ``False`` whenever ``shell`` has no
    ``scan_config`` attribute, no ``writeshare_bait`` section, or a malformed
    value, AND the workspace type cannot be resolved to ``ctf``. Never raises.

    Args:
        shell: The active shell/session, expected to carry a ``scan_config``
            attribute (:class:`~adscan_internal.services.scan_config.ScanConfig`)
            when a ``--scan-config`` file was supplied, and a ``type`` attribute
            identifying the workspace kind (``"ctf"`` / ``"audit"``).

    Returns:
        ``True`` when explicitly enabled (and not env-opted-out), or when unset
        and the workspace is a CTF workspace. ``False`` otherwise.
    """
    # (1) Hard env opt-out — strongest precedence.
    if _env_flag_set(_WRITESHARE_BAIT_OPT_OUT_ENV):
        return False

    # (2) Explicit scan_config toggle is authoritative.
    try:
        scan_config = getattr(shell, "scan_config", None)
        writeshare_bait = getattr(scan_config, "writeshare_bait", None)
        enabled = getattr(writeshare_bait, "enabled", None)
        if enabled is not None:
            return bool(enabled)
    except Exception:  # noqa: BLE001 — a bad shell attr must never break the gate
        pass

    # (3) No explicit config → the scan policy's writable-share bait setting
    # (Lab / CTF: automatic; a real environment: ask, never unattended).
    try:
        return (
            policy_settings.policy_setting(shell, policy_settings.WRITESHARE_BAIT)
            == policy_settings.WRITESHARE_BAIT_AUTOMATIC
        )
    except Exception:  # noqa: BLE001 — a bad shell attr must never break the gate
        return False


def _render_writeshare_bait_consent_panel(scope: str, bait_count: int) -> None:
    """Concise didactic consent panel for the write-share-bait offer."""
    from adscan_core.rich_output import print_panel  # noqa: PLC0415

    print_panel(
        f"ADscan can plant NTLMv2-capture bait on {bait_count} writable share(s) on "
        f"[bold]{scope}[/bold]. A file whose icon points at ADscan's listener is "
        "dropped in each; a user who simply BROWSES the folder is coerced into an "
        "NTLM authentication ADscan captures — no click required.\n\n"
        "[dim]This runs as a BACKGROUND job: the scan continues while the bait waits. "
        "The bait is a modification to the client's share — it is tracked and removed "
        "at scan end (or with 'stop_writeshare'). On a monitored / out-of-scope "
        "engagement, decline.[/dim]",
        title="[bold]Write-Share NTLMv2 Bait[/bold]",
        title_align="left",
        border_style="yellow",
    )


def maybe_launch_writeshare_bait_job(
    shell: Any,
    domain: str,
    *,
    target_host: str,
    targets: list[Any],
    creds: dict[str, Any],
    listener_ip: str,
    file_type: str = "url",
    use_kerberos: bool = False,
    kdc_host: Optional[str] = None,
    spn_host: Optional[str] = None,
    listener_bind_ip: Optional[str] = None,
    pivot_plan: Any = None,
    consent_granted: bool = False,
) -> Optional[BackgroundJob]:
    """Decide + launch a write-share NTLMv2-bait background job. Best-effort.

    Mirrors :func:`maybe_launch_poisoning_job`: no-target guard → idempotency
    (``(kind, scope=target_host)``) → hard env opt-out → the
    :func:`writeshare_bait_enabled` gate (ctf default-on, audit default-off unless
    the ``--scan-config`` toggle enables it) → interactive consent (default = the
    resolved enable) / non-interactive auto-launch iff enabled → plant + register.
    Returns the job on launch (or the existing active job), else ``None``. Never
    raises — a launch failure must not abort the scan.

    ``consent_granted`` short-circuits the interactive per-host confirm: when the
    caller already collected consent up front (the writable-share capture
    multi-select, where selecting a host IS the consent to plant on it), passing
    ``True`` plants without re-prompting. It has no effect non-interactively (that
    branch still auto-launches only when ``writeshare_bait_enabled``).
    """
    try:
        if not target_host or not targets or not listener_ip:
            return None
        # Scan policy (spec 2026-11-04 § 7.2 S6): an excluded job never plants.
        if not _scan_policy_allows_job(shell, _WRITESHARE_BAIT_KIND):
            return None
        scope = str(target_host)
        registry = get_or_create_registry(shell)

        existing = registry.find_active(_WRITESHARE_BAIT_KIND, scope)
        if existing is not None:
            return existing

        if _env_flag_set(_WRITESHARE_BAIT_OPT_OUT_ENV):
            return None

        enabled = writeshare_bait_enabled(shell)
        if is_non_interactive(shell):
            if not enabled:
                return None
        elif consent_granted:
            # Consent was already given up front: the operator selected this host
            # in the writable-share capture multi-select, which IS the per-host
            # consent (the one list replaced the N per-host prompts). The explicit
            # selection overrides the posture default exactly as a per-host "yes"
            # would, so do not re-prompt here.
            pass
        else:
            _render_writeshare_bait_consent_panel(scope, len(targets))
            consent = _prompt_events.ask_as("scan_seam.maybe_launch_writeshare_bait_job", confirm_ask)(
                f"Plant NTLMv2 bait on {len(targets)} writable share(s) on {scope}?",
                default=enabled,
            )
            if not consent:
                print_instruction(
                    "Skipped. The bait can be planted from the share-exposure step."
                )
                return None

        job = registry.create(kind=_WRITESHARE_BAIT_KIND, scope=scope)
        sink = make_registry_result_sink(registry)
        runtime = WriteShareBaitJobRuntime(
            shell,
            domain=domain,
            target_host=target_host,
            listener_ip=listener_ip,
            creds=creds,
            targets=targets,
            sink=sink,
            job_id=job.id,
            scope=scope,
            file_type=file_type,
            use_kerberos=use_kerberos,
            kdc_host=kdc_host,
            spn_host=spn_host,
            listener_bind_ip=listener_bind_ip,
            pivot_plan=pivot_plan,
        )
        if not runtime.start():
            registry.mark(job.id, state="failed")
            failure = getattr(runtime, "start_failure", None)
            if failure:
                print_warning(
                    f"Write-share NTLMv2 bait was not planted on {scope}: {failure}"
                )
            return None
        registry.attach_runtime(job.id, runtime)
        print_info(
            f"Write-share NTLMv2 bait planted on {scope} ({len(targets)} share(s)). "
            "Captures appear as users browse the share; 'jobs' for status, "
            "'stop_writeshare' to stop and remove the bait."
        )
        return job
    except Exception as exc:  # noqa: BLE001 — a launch failure must not abort the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def stop_writeshare_bait_jobs(shell: Any) -> list[str]:
    """Stop every active write-share-bait job — removes its bait + releases :445.

    The convenience verb behind ``stop_writeshare`` (parity with
    ``stop_poisoning``). Stopping via the registry drives each runtime's
    ``stop()`` — which removes the planted bait (reconciling the env-change
    ledger) and releases the shared :445 broker consumer, so :445 stays up only
    if another consumer (poisoning) still holds it. Returns the scopes stopped.
    Never raises.
    """
    stopped: list[str] = []
    try:
        registry = get_or_create_registry(shell)
        for job in registry.active():
            if job.kind == _WRITESHARE_BAIT_KIND:
                registry.stop(job.id)
                stopped.append(job.scope)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return stopped


def _configured_poisoning_enabled(shell: Any) -> Optional[bool]:
    """Read the operator-configured poisoning toggle off ``shell.scan_config``.

    Reads the ``--scan-config`` ``poisoning.enabled`` key (SSOT:
    :class:`adscan_internal.services.scan_config.PoisoningConfig`). Returns
    ``None`` when unset — a plain interactive session with no ``scan_config``,
    or a config that omits the ``poisoning`` section — so the caller falls back
    to the workspace-type default. Defensive: never raises on a missing
    attribute or an unexpected value type.
    """
    try:
        scan_config = getattr(shell, "scan_config", None)
        poisoning = getattr(scan_config, "poisoning", None)
        enabled = getattr(poisoning, "enabled", None)
        return enabled if isinstance(enabled, bool) else None
    except Exception:  # noqa: BLE001 — a bad shell attr must never break the gate
        return None


def _render_poisoning_consent_panel(
    scope: Optional[str], *, segments: tuple[Any, ...] = ()
) -> None:
    """Render the premium, didactic consent panel for the poisoning offer.

    Carries the value (why it matters), the L2 scope, the noise/OPSEC cost, and
    the background-job controls, so the confirm line below can stay a clean
    one-liner. ``scope`` is the interface when one is already configured, else
    ``None`` (the operator is asked which interface right after). Best-effort: a
    rendering failure never blocks the offer. Rich wraps the copy, so it stays
    readable down to an 80-column terminal.
    """
    try:
        from rich.console import Group  # noqa: PLC0415
        from rich.text import Text  # noqa: PLC0415

        from adscan_core.rich_output import print_panel  # noqa: PLC0415
        from adscan_core.theme import (  # noqa: PLC0415
            ADSCAN_PRIMARY,
            ADSCAN_PRIMARY_BRIGHT,
        )

        lede = Text()
        lede.append("Answer ")
        lede.append("LLMNR / NBT-NS / mDNS", style=f"bold {ADSCAN_PRIMARY}")
        lede.append(
            " name lookups on this segment and capture the NetNTLM hash of any host "
            "that resolves a bad name — a low-effort way to capture credentials off "
            "the network while the scan runs."
        )

        def _row(label: str, value: str, value_style: str = "") -> Text:
            row = Text("  ")
            row.append(f"{label:<9}", style=f"bold {ADSCAN_PRIMARY_BRIGHT}")
            row.append(value, style=value_style)
            return row

        segment_names = [str(getattr(s, "interface", "") or "") for s in segments]
        segment_names = [n for n in segment_names if n]
        if scope:
            where = f"Layer-2 segment on {scope} only — does not cross routers"
        elif len(segment_names) >= 2:
            where = (
                f"The Layer-2 segment behind each of {', '.join(segment_names)} "
                "(the interfaces with an AD asset routed through them) — does not "
                "cross routers"
            )
        else:
            where = "Layer-2 segment on the interface you choose only — does not cross routers"
        rows = Group(
            _row("Scope", where),
            _row("Runs", "Non-blocking — the scan continues while it captures"),
            _row("Noise", "Generates network traffic a monitored network may flag", "yellow"),
            _row("Control", "'jobs' for status · 'stop_poisoning' stops it anytime"),
        )

        footer = Text()
        footer.append("Launch now, or anytime later with the ", style="dim")
        footer.append("poisoning", style=f"bold {ADSCAN_PRIMARY}")
        footer.append(" command.", style="dim")

        print_panel(
            Group(lede, Text(""), rows, Text(""), footer),
            title="📡  Broadcast Poisoning",
            subtitle=(
                f"interface {scope}"
                if scope
                else (
                    f"{len(segment_names)} segment interfaces"
                    if len(segment_names) >= 2
                    else "choose an interface"
                )
            ),
            border_style=ADSCAN_PRIMARY,
            title_align="left",
        )
    except Exception as exc:  # noqa: BLE001 — a panel must never block the offer
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _active_poisoning_job(registry: Any, interface: Optional[str]) -> Optional[BackgroundJob]:
    """Return the live poisoning job this launch would duplicate, if any.

    Idempotency is keyed on ``(kind, scope)`` with scope ``poisoning@<iface>``
    so a client given one interface per VLAN can run one job per interface: with
    an interface resolved, only a job on THAT interface matches. Only when there
    is no interface to key on (it is about to be asked for) does any live
    poisoning job count, so a session that already runs one is not re-asked.
    """
    if interface:
        return registry.find_active(_POISONING_KIND, interface)
    for job in registry.active():
        if job.kind == _POISONING_KIND:
            return job
    return None


def maybe_launch_poisoning_job(
    shell: Any, domain: str, interface: Optional[str]
) -> Optional[BackgroundJob]:
    """Decide + launch a broadcast-poisoning background job. Best-effort.

    This is also where the network interface is asked for: poisoning is the only
    technique that needs a named NIC (it binds one interface and that cannot be
    inferred), so the question lives beside the decision that needs it instead of
    at scan startup. Order: idempotency guard -> decision gate -> interface ->
    launch. The decision precedence (SSOT:
    :func:`adscan_core.poisoning_decision.resolve_poisoning`, shared with the web
    form and the Celery command builder), strongest first:

    1. ``ADSCAN_NO_POISONING=1`` (hard opt-out) → skip, unconditionally.
    2. ``scan_config.poisoning.enabled`` set (not ``None``) → authoritative:
       ``True`` launches, ``False`` skips — overriding the policy's default,
       in BOTH interactive and non-interactive runs.
    3. Otherwise → the scan policy's ``poisoning`` setting: on auto-launches
       (interactive prompt pre-set to Yes), off does not (prompt pre-set to No).

    The interface, once poisoning resolves ON:

    * **Interactive:** no interface set → the shared picker; one already set →
      confirm or switch, the keep-current answer pre-selected. Declining skips
      poisoning, announced.
    * **Non-interactive:** never prompts. Keeps the interface that is set; with
      none, poisoning is SKIPPED with a visible warning (never a crash, never
      silence).

    Returns the job on launch (or the existing active job), else ``None``.
    Never raises.
    """
    try:
        # Scan policy (spec 2026-11-04 § 7.2 S6): an excluded job never launches,
        # ahead of every consent, interface or idempotency decision.
        if not _scan_policy_allows_job(shell, _POISONING_KIND):
            return None
        registry = get_or_create_registry(shell)

        # Idempotency: a poisoning job is already running → no re-prompt, no
        # relaunch (the trust-enum loop and both scan entry points converge here).
        current_interface = str(interface or "").strip() or None
        existing = _active_poisoning_job(registry, current_interface)
        if existing is not None:
            return existing

        policy_default = policy_settings.policy_setting(shell, policy_settings.POISONING)
        # The policy always answers the setting (its explicit value or its
        # environment's default), so the environment is not read again here.
        resolution = resolve_poisoning(
            environment=None,
            configured_enabled=_configured_poisoning_enabled(shell),
            env_opt_out=_ci_opt_out(),
            policy_default=policy_default,
        )
        if not resolution.enabled and not (
            resolution.defaulted and not is_non_interactive(shell)
        ):
            # Off by env/config, or off by the ctf default in an unattended run.
            # (A ctf default is still OFFERED interactively, pre-set to "skip".)
            return None

        # Poisoning harvests a first credential on a real engagement; CTF boxes
        # rarely escalate through it. The default-launch answer follows the scan
        # policy's poisoning setting (Lab / CTF: off, offered; real: on).
        is_ctf = policy_default != policy_settings.POISONING_ON
        current = current_interface
        # Interfaces with an AD segment behind them (callback-capable AND an
        # in-scope asset routed through them). On an appliance with one NIC per
        # client segment this is the list of segments the client cabled.
        segments = () if current else _segment_interfaces(shell)

        if is_non_interactive(shell):
            # Unattended (adscan ci — the web/PoV worker path): audit auto-launches
            # (the money path); an explicit enable launches too. Never prompt.
            # A named interface is the operator's chosen noise footprint and is
            # never widened; with none named, every segment interface is poisoned.
            if current:
                # A named interface is the operator's chosen footprint: explicit,
                # never widened after collection.
                scopes: tuple[str, ...] = (current,)
                _record_poisoning_mode(shell, _MODE_EXPLICIT)
            elif segments:
                scopes = tuple(s.interface for s in segments)
                _record_poisoning_mode(shell, _MODE_AUTOMATIC)
            else:
                # No interface and nothing known yet: this is still the automatic
                # decision, so the post-collection widening starts the segments
                # collection goes on to find.
                _record_poisoning_mode(shell, _MODE_AUTOMATIC)
                warn_poisoning_skipped_no_interface(shell)
                return None
        else:
            if not resolution.authoritative:
                # No explicit config: the didactic consent panel, then the
                # interface question that carries the yes/no (audit → launch,
                # ctf → skip pre-selected).
                _render_poisoning_consent_panel(current, segments=segments)
            default_launch = resolution.authoritative or not is_ctf
            all_segment_ifaces = tuple(s.interface for s in segments)
            if len(segments) >= 2:
                scopes = choose_poisoning_interfaces(
                    shell, default_launch=default_launch, segments=segments
                )
            else:
                chosen = choose_poisoning_interface(shell, default_launch=default_launch)
                scopes = (chosen,) if chosen else ()
            if not scopes:
                # The operator was offered poisoning and declined: the single
                # decision is "no", so the post-collection widening never runs
                # and never re-asks this session.
                _record_poisoning_mode(shell, _MODE_DECLINED)
                print_instruction(
                    "Skipped. Start it anytime with the 'poisoning' command."
                )
                return None
            # The one decision: taking every known AD segment is AUTOMATIC (widen
            # onto what collection finds); narrowing to a subset is EXPLICIT (the
            # operator chose the footprint, so it is never widened).
            _record_poisoning_mode(
                shell,
                _MODE_AUTOMATIC
                if set(scopes) == set(all_segment_ifaces)
                else _MODE_EXPLICIT,
            )

        # A poisoning job this workspace left wedged in ``running`` (its session
        # died before finalizing) was reconciled to ``stopped`` at registry load;
        # say so once as we start a fresh one, so a silent non-launch cannot be
        # mistaken for "nothing to do".
        if any(registry.take_reconciled_notice(_POISONING_KIND, scope) for scope in scopes):
            print_info(
                "An earlier poisoning job did not finish before its session ended. "
                "Starting a new one."
            )

        first_job: Optional[BackgroundJob] = None
        for scope in scopes:
            job = _launch_poisoning_on(shell, registry, scope)
            if first_job is None and job is not None:
                first_job = job
        _refresh_network_interface_usage(shell)
        return first_job
    except Exception as exc:  # noqa: BLE001 — a launch failure must not abort the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


#: Shell attribute: the interface-selection decision the operator made ONCE at
#: scan start. ``automatic`` starts on the known AD segments and widens onto the
#: ones collection finds; ``explicit`` is a named interface that is never
#: widened; ``declined`` never launches and is never re-asked. The coverage
#: block reads it to say whether the widening ran.
_POISONING_MODE_ATTR = "_poisoning_mode"
_MODE_AUTOMATIC = "automatic"
_MODE_EXPLICIT = "explicit"
_MODE_DECLINED = "declined"
#: Shell attribute: the union of interfaces seen as AD segments at any poisoning
#: DECISION this session. The coverage block reads it so an interface whose AD
#: asset was only discovered AFTER poisoning started reads "no known AD asset
#: behind it when poisoning started", not a generic "not tested".
_POISONING_SEGMENTS_SEEN_ATTR = "_poisoning_segments_seen"


def _record_poisoning_mode(shell: Any, mode: str) -> None:
    """Record the one interface-selection decision (automatic/explicit/declined)."""
    try:
        setattr(shell, _POISONING_MODE_ATTR, mode)
    except Exception as exc:  # noqa: BLE001 - a frozen shell just does not widen
        telemetry.capture_exception(exc)


def reevaluate_poisoning_after_collection(shell: Any, domain: str) -> None:
    """Widen AUTOMATIC poisoning onto AD segments found only after the scan began.

    The operator decided ONCE, at scan start (:func:`maybe_launch_poisoning_job`):
    automatic, a specific interface, or no. Only the AUTOMATIC decision widens.
    The initial launch runs before collection, so on a fresh workspace only the
    interfaces routed to the recorded domain controllers (and any in-scope scope
    ranges) are poisoned. The authenticated collection then resolves the enabled
    computers to IPs, which can reveal a workstation VLAN with no DC (where LLMNR
    victims are). This re-runs the segment mapping with those IPs and starts a
    job on each NEW interface, silently, while the rest of the scan runs. It
    never prompts: a specific interface is never widened, a decline is never
    re-asked, and automatic was already consented to. Called once per primary
    domain only, never inside the trust-enum subworkspace loop. Never raises.
    """
    try:
        # Only the primary domain re-evaluates: the trust-enum loop collects
        # sibling domains and CLAUDE.md forbids a launch seam in that loop.
        if str(domain or "") != str(getattr(shell, "domain", "") or ""):
            return
        # The single decision gates the widening. Only AUTOMATIC widens; an
        # explicit interface and a decline do not (and leave no second prompt).
        if getattr(shell, _POISONING_MODE_ATTR, None) != _MODE_AUTOMATIC:
            return
        if not _scan_policy_allows_job(shell, _POISONING_KIND):
            return
        registry = get_or_create_registry(shell)
        segments = _segment_interfaces(shell)
        new_segments = [
            s
            for s in segments
            if registry.find_active(_POISONING_KIND, s.interface) is None
        ]
        if not new_segments:
            return
        for segment in new_segments:
            job = _launch_poisoning_on(shell, registry, segment.interface, quiet=True)
            if job is not None:
                print_info(
                    f"Broadcast poisoning also started on {segment.interface}, where "
                    "collection found Active Directory hosts behind it."
                )
        _refresh_network_interface_usage(shell)
    except Exception as exc:  # noqa: BLE001 — a re-evaluation must not abort the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _segment_interfaces(shell: Any) -> tuple[Any, ...]:
    """Interfaces worth poisoning: callback-capable with an AD segment behind them.

    Thin seam over the SSOT :mod:`adscan_internal.services.network_segments`. An
    AD segment is any interface the kernel routes an in-scope AD asset through:
    a recorded domain controller, an enabled computer collection resolved, OR a
    representative address of a client-authorised engagement asset-scope range
    (``include_scope_ranges=True``) — so a workstation VLAN with no DC that the
    client put in scope still selects its NIC before collection has run.

    Best-effort: a mapping failure returns no segment, which keeps the old
    behaviour (ask, or skip with the visible warning when unattended).
    """
    try:
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            collect_in_scope_asset_ips,
            map_interface_segments,
            poisoning_interfaces,
        )

        assets = collect_in_scope_asset_ips(shell, include_scope_ranges=True)
        mapped = map_interface_segments(shell, asset_ips=assets)
        _declare_excluded_segments(shell, mapped)
        segments = poisoning_interfaces(mapped)
        _record_segments_seen(shell, segments)
        return segments
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ()


#: Shell attribute: interfaces whose automatic exclusion was already declared.
_EXCLUDED_DECLARED_ATTR = "_poisoning_excluded_interfaces_declared"


def _declare_excluded_segments(shell: Any, segments: Iterable[Any]) -> None:
    """Say, once per interface, that AD traffic uses it but automatic selection left it out.

    The exclusion is never silent: the operator learns which interface, why (its
    AD assets are reached only through a gateway, on a virtual interface, so a
    callback may not arrive) and how to force it. Never raises.
    """
    try:
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            excluded_interface_line,
        )

        declared = getattr(shell, _EXCLUDED_DECLARED_ATTR, None)
        if not isinstance(declared, set):
            declared = set()
        for segment in segments:
            if not getattr(segment, "excluded_gateway_only", False):
                continue
            name = str(getattr(segment, "interface", "") or "")
            if not name or name in declared:
                continue
            declared.add(name)
            print_warning(
                excluded_interface_line(
                    name, segment.addresses, segment.routed_asset_count
                )
            )
        setattr(shell, _EXCLUDED_DECLARED_ATTR, declared)
    except Exception as exc:  # noqa: BLE001 - a declaration aid, never a blocker
        telemetry.capture_exception(exc)


def _record_segments_seen(shell: Any, segments: tuple[Any, ...]) -> None:
    """Union the segment interfaces into the session's 'seen at launch' set."""
    try:
        seen = getattr(shell, _POISONING_SEGMENTS_SEEN_ATTR, None)
        if not isinstance(seen, set):
            seen = set()
        seen.update(str(getattr(s, "interface", "") or "") for s in segments)
        seen.discard("")
        setattr(shell, _POISONING_SEGMENTS_SEEN_ATTR, seen)
    except Exception as exc:  # noqa: BLE001 - a frozen shell just records nothing
        telemetry.capture_exception(exc)


def _refresh_network_interface_usage(shell: Any) -> None:
    """Rewrite the per-scan interface usage record (best-effort, never raises)."""
    try:
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            write_network_interface_usage,
        )

        write_network_interface_usage(shell)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _launch_poisoning_on(
    shell: Any, registry: Any, scope: str, *, quiet: bool = False
) -> Optional[BackgroundJob]:
    """Launch (or return the live) poisoning job on ONE interface.

    ``quiet`` suppresses the generic "started on <iface>" line, for a caller that
    prints its own (the post-collection widening says where and why instead).
    """
    # Idempotency on the resolved interface (an operator switch may land on an
    # interface that already has a job).
    existing = registry.find_active(_POISONING_KIND, scope)
    if existing is not None:
        return existing

    # Only an operator DECLARATION is announced on every interface (it wins for
    # every target by design). An interface-derived myip belongs to one NIC, so
    # announcing it on another segment would send victims to an address they
    # cannot reach; without a declaration the poisoner answers each victim with
    # its own interface's address on the victim's subnet.
    from adscan_internal.services.listener_ip import myip_is_declared  # noqa: PLC0415
    from adscan_internal.services.network_segments import (  # noqa: PLC0415
        ROLE_POISONING,
        record_interface_role,
    )

    advertised_ip = getattr(shell, "myip", None) if myip_is_declared(shell) else None
    job = registry.create(kind=_POISONING_KIND, scope=scope)
    sink = make_registry_result_sink(registry)
    runtime = PoisoningJobRuntime(
        shell,
        interface=scope,
        advertised_ip=advertised_ip,
        sink=sink,
        job_id=job.id,
    )
    if not runtime.start():
        registry.mark(job.id, state="failed")
        print_warning(
            f"Background poisoning could not start on {scope}; the scan continues "
            "without it on that interface."
        )
        return None
    registry.attach_runtime(job.id, runtime)
    record_interface_role(shell, scope, ROLE_POISONING)
    if not quiet:
        print_info(
            f"Background poisoning started on {scope}. Results appear as they land; "
            "'jobs' for status, 'stop_poisoning' to stop."
        )
    return job


# Job kinds that run to COMPLETION on their own (a finite crack) vs an
# INDEFINITE listener (poisoning) that captures until told to stop. The
# scan-end keep/stop choice is a real one only for the indefinite listeners:
# a finite crack always finishes, and killing it wastes GPU work already spent
# and can lose a credential that was seconds from cracking — so cracks are
# never offered for stop and never killed here (`jobs stop <id>` still works on
# demand). They surface via the harvest review as they land.
_FINITE_JOB_KINDS: frozenset[str] = frozenset({"cracking"})


def _reconcile_unattributed_captures(shell: Any) -> None:
    """Re-file reserved-bucket captures into the domains they now resolve to.

    Reports what moved, because an operator who watched a hash land with no
    domain needs to know it has one now. Never raises: a failed re-file leaves
    the material exactly where it was, which is already honest.
    """
    try:
        from adscan_internal.services.captured_credential_attribution import (  # noqa: PLC0415
            reconcile_unattributed_captures,
        )

        refiled = reconcile_unattributed_captures(shell)
        if not refiled:
            return
        domains = sorted({domain for _principal, domain in refiled})
        count = len(refiled)
        print_info(
            f"Attributed {count} captured credential{'s' if count != 1 else ''} to "
            f"{', '.join(domains)} — available for cracking under "
            f"{'those domains' if len(domains) != 1 else 'that domain'}."
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _declare_network_interface_usage(shell: Any) -> None:
    """Write the final interface usage record and tell the operator what it says.

    Operator-facing only: which configured interfaces had no in-scope AD asset
    behind them, and which AD segments broadcast poisoning did not cover when it
    ran elsewhere. Client-facing wording is the host-reach coverage block's job,
    whose ``vantage`` and ``idle_interfaces`` come from the same segment map. Never raises.
    """
    try:
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            excluded_interface_lines,
            unpoisoned_segment_lines,
            unused_interface_lines,
            write_network_interface_usage,
        )

        record = write_network_interface_usage(shell)
        notes = (
            excluded_interface_lines(record)
            + unused_interface_lines(record)
            + unpoisoned_segment_lines(record)
        )
        if not notes:
            return
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            interface_usage_summary_line,
        )

        print_info(interface_usage_summary_line(record, len(notes)))
        # The full per-interface list belongs to the verbose view and its transcript.
        print_info_verbose("Network interfaces this scan did not use for every segment:")
        for line in notes:
            print_info_verbose(f"  {line}")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _crack_end_note(registry: Any, job_ids: Iterable[str]) -> str:
    """Words how the cracks that were running ended, from each job's real state.

    ``done`` means the ladder walked every candidate; ``stopped`` or ``failed``
    means it ended before that (its own budget, a stop, an engine error).
    """
    ids = set(job_ids)
    states = [
        str(getattr(job, "state", ""))
        for job in registry.list_jobs()
        if getattr(job, "id", None) in ids
    ]
    total = len(states) or len(ids)
    cut_short = sum(1 for state in states if state in {"stopped", "failed"})
    if cut_short == 0:
        return "Every crack finished"
    if cut_short == total:
        return "Every crack ended without trying every candidate"
    return f"Every crack ended, {cut_short} of {total} before trying every candidate"


def _operator_finished_scan() -> bool:
    """Whether the operator asked to finish the scan now ("Finish now")."""
    try:
        from adscan_core.scan_control import scan_control  # noqa: PLC0415

        return scan_control().finish_requested()
    except Exception:  # noqa: BLE001 - an unreadable control plane changes nothing
        return False


def settle_and_apply_background_cracks(shell: Any) -> None:
    """At scan end, bring the background cracks' results into this scan.

    An unattended scan waits for the cracks still running, up to the policy's
    ``background_crack_wait`` minutes, so a password recovered close to the end
    of the scan reaches this scan's attack graph, credential testing record and
    report rather than the next one. An interactive scan does not wait: its
    operator reads the crack at the prompt as it finishes. Then, in both,
    whatever finished is drained and applied on the foreground thread (the drain
    moves each crack's attack step through the crack-outcome seam and records
    the testing block). The caller runs this BEFORE the scan-end activation and
    the attack-path re-materialization, so the activation acts on the applied
    credentials and the snapshot reflects the moved steps.

    Best-effort: never raises.
    """
    try:
        # Scan end: no attack-path discovery is left to wait for, so the results
        # the scan held (scan_progress.background_results_held) drain now.
        from adscan_internal.services.scan_progress import (  # noqa: PLC0415
            release_background_results_for_scan,
        )

        release_background_results_for_scan(shell)
        _wait_for_background_cracks(shell)
        drain = getattr(shell, "_drain_and_render_background_notifications", None)
        if callable(drain):
            drain()
        handed_over = hand_over_running_cracks(shell)
        if handed_over is None:
            _announce_recovery_left_without_owner(shell)
        _declare_recovery_left_to_the_service(shell)
        # The whole recovery picture, once: what the stages in the scan flow
        # and the stage that ran in the background recovered between them, and
        # whether every stage ran to the end. Mid-scan the operator was only
        # told what the quick stages had found.
        from adscan_internal.services.cracking.local_nt_crack import (  # noqa: PLC0415
            render_recovery_summary_at_scan_end,
        )

        render_recovery_summary_at_scan_end(shell)
    except Exception as exc:  # noqa: BLE001 — a settle never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _announce_recovery_left_without_owner(shell: Any) -> None:
    """Say what recovery a run with no owner leaves, and how to resume it.

    A run the platform owns (its continuation or its password recovery
    service) resumes the work itself, so only a plain unattended run prints the
    ``adscan recover`` line. Never raises.
    """
    try:
        from adscan_core import scan_continuation  # noqa: PLC0415
        from adscan_internal.services.password_recovery import routing, summary  # noqa: PLC0415

        if scan_continuation.owner_declared() or routing.service_owner_declared():
            return
        summary.announce_recovery_left(shell)
    except Exception as exc:  # noqa: BLE001 - a summary line never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _declare_recovery_left_to_the_service(shell: Any) -> None:
    """State in this scan's report that the service continues its open recovery jobs.

    The report is written now, never held for recovery (spec 2026-12-09
    section 16): the accounts the recovery service still works on are declared
    through ``resource_coverage`` ("continues after the assessment"), and the
    platform issues a new report version when they settle. Only a run the
    service owns; a plain run prints the ``adscan recover`` line instead.
    Never raises.
    """
    try:
        from adscan_internal.services.password_recovery import routing  # noqa: PLC0415
        from adscan_internal.services.password_recovery.coverage import (  # noqa: PLC0415
            declare_store_coverage,
        )

        if routing.service_owner_declared():
            declare_store_coverage(shell)
    except Exception as exc:  # noqa: BLE001 - a coverage line never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


#: Printed when the policy continues password recovery after the scan but no
#: platform owns this run (a plain ``adscan ci``): the cracks stop as before.
CONTINUATION_NOT_AVAILABLE_LINE = (
    "This policy continues password recovery after the scan only when the platform "
    "runs it. Here the cracks still running {wait} are stopped."
)


def _wait_phrase(minutes: int) -> str:
    if minutes <= 0:
        return "when the scan ends"
    return f"after the {minutes}-minute wait"


def _crack_account_tier(shell: Any, *, user: str, domain: str) -> Any:
    """The :class:`PrivilegeTier` of a cracked account, or ``None``. Never raises."""
    try:
        from adscan_internal.services.captured_credential_policy import (  # noqa: PLC0415
            classify_principal,
        )
        from adscan_internal.services.credential_harvest_classification import (  # noqa: PLC0415
            classify_harvested_principal_tier,
        )

        account_type = classify_principal(user, getattr(shell, "domains_data", None), domain)
        return classify_harvested_principal_tier(
            shell, domain=domain, username=user, account_type=account_type
        )
    except Exception as exc:  # noqa: BLE001 - a tier read never blocks the scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _workspace_relative(path: str, workspace_dir: str) -> str:
    """``path`` relative to the workspace when it lives inside it, else as given.

    A live scan writes into its EXECUTION workspace, which is promoted into the
    logical one at the end, so an absolute path into the run directory stops
    resolving after promotion. A relative reference keeps working.

    Compared with ``abspath``, never ``realpath``: on the Enterprise appliance
    the ``cracking`` directories are links into a memory-backed directory
    (``adscan_core.workspace_runtime_files``), and resolving the link would put
    the file outside the workspace. The workspace-relative name is what the
    next engine run restores from the sealed copy.
    """
    try:
        if path and workspace_dir:
            abs_path = os.path.abspath(path)
            abs_ws = os.path.abspath(workspace_dir)
            if os.path.commonpath([abs_path, abs_ws]) == abs_ws:
                return os.path.relpath(abs_path, abs_ws)
    except (OSError, ValueError):
        pass
    return path


def _crack_handover_record(shell: Any, runtime: Any, workspace_dir: str) -> dict[str, Any]:
    """What ``recover_passwords`` needs to resume one crack after the scan."""
    from adscan_internal.services.credential_ledger_state import scan_id  # noqa: PLC0415

    user = str(getattr(runtime, "user", "") or "")
    domain = str(getattr(runtime, "domain", "") or getattr(shell, "domain", "") or "")
    tier = _crack_account_tier(shell, user=user, domain=domain)
    return {
        "domain": domain,
        "user": user,
        "mode": str(getattr(runtime, "mode", "") or ""),
        "ntlm_version": str(getattr(runtime, "ntlm_version", "") or ""),
        "effort": str(getattr(runtime, "max_effort", "") or ""),
        "capture_origin": str(getattr(runtime, "capture_origin", "") or ""),
        "hash_ref": _workspace_relative(str(getattr(runtime, "hash_file", "") or ""), workspace_dir),
        "tiers_total": len(list(getattr(runtime, "tiers", []) or [])),
        "privilege_tier": getattr(tier, "value", None),
        # The credential-testing ledger counts a pass from THIS scan without
        # asking; the continuation runs as the same scan so the tiers this
        # scan already finished are left out (credential_ledger_state.scan_id).
        "ledger_scan_id": scan_id(shell),
    }


def _declare_recovery_continues(shell: Any, per_domain: dict[str, tuple[str, ...]]) -> None:
    """Declare, per domain, that password recovery continues after this report.

    Through the ``resource_coverage`` SSOT, so this scan's report, the LITE
    report and the platform all state the same boundary: the passwords still
    being recovered are not shown strong, and a new report version states the
    result. The continuation replaces this entry when it ends. Never raises.
    """
    try:
        from adscan_core.reporting.resource_coverage import (  # noqa: PLC0415
            REASON_CONTINUES_AFTER_SCAN,
            STAGE_PASSWORD_RECOVERY,
            build_resource_coverage,
        )
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            record_stage_coverage,
        )

        for domain, names in per_domain.items():
            count = len(names)
            if not domain or not count:
                continue
            record_stage_coverage(
                shell,
                domain,
                build_resource_coverage(
                    stage=STAGE_PASSWORD_RECOVERY,
                    unit="accounts",
                    examined=0,
                    total=count,
                    reason=REASON_CONTINUES_AFTER_SCAN,
                ),
                replace_stage=STAGE_PASSWORD_RECOVERY,
            )
    except Exception as exc:  # noqa: BLE001 — declaring a boundary never fails a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def hand_over_running_cracks(shell: Any) -> Optional[dict[str, Any]]:
    """Hand the cracks still running after the wait to the platform, if the policy says so.

    Only an unattended run whose policy continues password recovery after the
    scan (``background_crack_wait`` in ``continue`` mode) AND whose invocation
    declares a platform owner (``adscan_core.scan_continuation``) hands over. A
    run without an owner says once that its cracks stop after the wait, and the
    session end stops them as before.

    Each crack is stopped gracefully (the cracker flushes its potfile and the
    crack reports the passes it finished), its partial result is drained and
    applied through the crack-outcome seam (so THIS scan's report says what was
    tested), then the job is parked ``handed_over`` with what a resume needs and
    the continuation is recorded in the workspace's manifest, which travels with
    the promotion. Returns the manifest entry, or ``None`` when nothing was
    handed over. Never raises.
    """
    try:
        if not is_non_interactive(shell):
            return None
        if (
            policy_settings.background_crack_after_wait(shell)
            != policy_settings.BACKGROUND_CRACK_AFTER_WAIT_CONTINUE
        ):
            return None
        registry = get_or_create_registry(shell)
        jobs = _running_crack_jobs(registry)
        if not jobs:
            return None
        from adscan_core import scan_continuation  # noqa: PLC0415

        if not scan_continuation.owner_declared():
            print_info(
                CONTINUATION_NOT_AVAILABLE_LINE.format(
                    wait=_wait_phrase(policy_settings.background_crack_wait_minutes(shell))
                )
            )
            return None
        workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
        if not workspace_dir:
            return None
        parked: list[tuple[str, dict[str, Any]]] = []
        for job in jobs:
            runtime = registry.get_runtime(getattr(job, "id", ""))
            if runtime is None:
                continue
            handover = _crack_handover_record(shell, runtime, workspace_dir)
            registry.stop(job.id)
            parked.append((job.id, handover))
        if not parked:
            return None
        drain = getattr(shell, "_drain_and_render_background_notifications", None)
        if callable(drain):
            drain()
        for job_id, handover in parked:
            registry.hand_over(job_id, handover=handover)
        tier0_values = {"tier0_direct", "tier0_escalation_capable"}
        # Counted in ACCOUNTS still to recover, through the continuation's own
        # derivation: a batch job holds many accounts, and counting jobs made
        # this report say "2 accounts" for a continuation of 6.
        from adscan_internal.services.background_jobs.password_recovery import (  # noqa: PLC0415
            handover_pending_accounts,
        )

        per_domain = handover_pending_accounts(shell, [h for _job, h in parked], workspace_dir)
        accounts = sum(len(names) for names in per_domain.values())
        tier0 = sum(
            1
            for _job, h in parked
            if h.get("privilege_tier") in tier0_values
            and str(h.get("user") or "").casefold()
            in {n.casefold() for n in per_domain.get(str(h.get("domain") or ""), ())}
        )
        entry = scan_continuation.record_handover(
            workspace_dir,
            kind=scan_continuation.PASSWORD_RECOVERY,
            job_ids=[job_id for job_id, _h in parked],
            summary={"accounts": accounts, "tier0_accounts": tier0, "recovered": 0},
        )
        _declare_recovery_continues(shell, per_domain)
        print_info(
            f"Password recovery continues after the scan for {accounts} "
            f"account{'s' if accounts != 1 else ''}. The platform keeps cracking and "
            "issues a new report version when it ends."
        )
        print_info_debug(
            f"crack-handover: continuation={entry.get('id')} jobs={len(parked)} tier0={tier0}"
        )
        return entry
    except Exception as exc:  # noqa: BLE001 — a hand-over never blocks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def _wait_for_background_cracks(shell: Any) -> None:
    """Block an unattended scan's end for its running cracks, within the budget.

    Durations on ``time.monotonic`` (ADscan steps the wall clock mid-scan).
    No-op interactively, when the budget is ``0``, or when nothing is running.
    """
    if not is_non_interactive(shell):
        return
    minutes = policy_settings.background_crack_wait_minutes(shell)
    if minutes <= 0:
        return
    if _operator_finished_scan():
        # "Finish now": the operator asked to end the scan, so its end is not
        # held for the cracks. What they already proved is applied by the
        # drain that follows; the rest stop at exit, reported as tested in part.
        print_info_debug("background-crack-settle: skipped, the operator finished the scan")
        return
    registry = get_or_create_registry(shell)

    def _running() -> int:
        return sum(
            1
            for job in registry.active()
            if getattr(job, "kind", "") == "cracking"
            and getattr(job, "state", "") in {"running", "yielded"}
        )

    if _running() == 0:
        return
    from adscan_core.scan_control.visible_wait import visible_wait  # noqa: PLC0415

    def _running_line(count: int) -> str:
        return f"{count} crack{'s' if count != 1 else ''} still running."

    started = _running()
    started_ids = [
        job.id
        for job in registry.active()
        if getattr(job, "kind", "") == "cracking"
        and getattr(job, "state", "") in {"running", "yielded"}
    ]
    with visible_wait(
        "Waiting for the background cracks still running, before validating and "
        "reporting what they recover.",
        cap_seconds=minutes * 60,
        step_id="background_crack_settle",
        label="Waiting for background password cracks",
    ) as wait:
        wait.set_status(_running_line(started))
        while wait.remaining() > 0:
            running = _running()
            if running == 0:
                wait.observed(_crack_end_note(registry, started_ids))
                print_info_debug("background-crack-settle: every crack finished within the budget")
                return
            wait.set_status(_running_line(running))
            if not wait.sleep(5.0):
                break
        if not wait.should_stop() and _running():
            wait.gave_up(
                "The cracks still running stop at exit and are reported as tested in part."
            )
    print_info_debug(
        f"background-crack-settle: {_running()} crack(s) still running after the "
        f"{minutes}-minute budget; they are stopped at exit and reported as tested in part"
    )


_EXIT_WAIT_LABEL = "Wait for them"
_EXIT_STOP_LABEL = "Stop now (what was tested is recorded)"


def _running_crack_jobs(registry: Any) -> list[Any]:
    return [
        job
        for job in registry.active()
        if getattr(job, "kind", "") == "cracking"
        and getattr(job, "state", "") in {"running", "yielded"}
    ]


def _format_minutes(seconds: int) -> str:
    minutes = max(1, int(round(seconds / 60.0)))
    return f"about {minutes} minute{'s' if minutes != 1 else ''}"


def _crack_exit_rows(shell: Any, registry: Any, jobs: list[Any]) -> tuple[list[str], Optional[int]]:
    """One line per running crack (account, tier, measured remaining time).

    Returns the lines and the total measured remaining seconds, ``None`` when
    any crack has no measured estimate.
    """
    from adscan_internal.services.compromise_class import (  # noqa: PLC0415
        privilege_tier_label,
    )
    from adscan_internal.services.credential_harvest_classification import (  # noqa: PLC0415
        classify_harvested_principal_tier,
    )
    from adscan_internal.services.captured_credential_policy import (  # noqa: PLC0415
        classify_principal,
    )
    from adscan_internal.services.credential_harvest_view import (  # noqa: PLC0415
        parse_cracking_job_scope,
    )
    from adscan_internal.rich_output import mark_sensitive  # noqa: PLC0415

    lines: list[str] = []
    total: Optional[int] = 0
    for job in jobs:
        user, _mode = parse_cracking_job_scope(getattr(job, "scope", ""))
        runtime = registry.get_runtime(getattr(job, "id", ""))
        domain = str(getattr(runtime, "domain", "") or getattr(shell, "domain", "") or "")
        tier_text = "not graded"
        try:
            account_type = classify_principal(user, getattr(shell, "domains_data", None), domain)
            tier = classify_harvested_principal_tier(
                shell, domain=domain, username=user, account_type=account_type
            )
            if tier is not None:
                tier_text = privilege_tier_label(tier)
        except Exception as exc:  # noqa: BLE001 - a tier read never blocks the exit
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        remaining: Optional[int] = None
        estimate = getattr(runtime, "remaining_seconds_estimate", None)
        if callable(estimate):
            try:
                remaining = estimate()
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        if remaining is None:
            total = None
            when = "no measured estimate yet"
        else:
            if total is not None:
                total += remaining
            when = f"{_format_minutes(remaining)} left"
        lines.append(f"{mark_sensitive(user, 'user')} ({tier_text}): {when}")
    return lines, total


def offer_wait_for_running_cracks_at_exit(shell: Any) -> None:
    """Interactive exit with background cracks running: ask, never stop silently.

    Lists each running crack (account, tier, measured remaining time) and asks
    through the centralized prompt helper whether to wait for them or stop now.
    The default is to wait when every crack has a measured estimate and their
    total fits within the policy's ``background_crack_wait``; otherwise to stop.
    Waiting keeps draining each finished crack through the foreground drain
    (which applies it through the crack-outcome seam) until none is running,
    and returns to the exit. Stopping leaves them to the session end, which
    records what each one tested, cut short. A non-interactive run never reaches
    this prompt: its scan end already waited within the same budget.

    Never raises.
    """
    try:
        if is_non_interactive(shell):
            return
        registry = get_or_create_registry(shell)
        jobs = _running_crack_jobs(registry)
        if not jobs:
            return
        from adscan_core.rich_output import questionary_select_index  # noqa: PLC0415

        lines, total = _crack_exit_rows(shell, registry, jobs)
        count = len(jobs)
        print_warning(
            f"{count} password crack{'s are' if count != 1 else ' is'} still running in "
            "the background:"
        )
        for line in lines:
            print_info(f"  {line}", spacing="none")
        budget_seconds = policy_settings.background_crack_wait_minutes(shell) * 60
        wait_by_default = total is not None and total <= budget_seconds
        choice = _prompt_events.ask_as("scan_seam.offer_wait_for_running_cracks_at_exit", questionary_select_index)(
            title="Exit now or wait for the cracks to finish?",
            options=[_EXIT_WAIT_LABEL, _EXIT_STOP_LABEL],
            default_idx=0 if wait_by_default else 1,
            shell=shell,
        )
        if choice != 0:
            print_info(
                "Stopping the cracks. Each account is recorded with the passes it "
                "completed, as tested in part."
            )
            return
        _wait_for_cracks_at_exit(shell, registry)
    except Exception as exc:  # noqa: BLE001 - the exit always proceeds
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _wait_for_cracks_at_exit(shell: Any, registry: Any) -> None:
    """Wait for the running cracks, applying each one as it finishes."""
    from adscan_core.scan_control.visible_wait import visible_wait  # noqa: PLC0415

    drain = getattr(shell, "_drain_and_render_background_notifications", None)

    def _running_line(count: int) -> str:
        return f"{count} crack{'s' if count != 1 else ''} still running."

    # No maximum: the operator chose to wait for them. Results that land during
    # the wait are applied by the drain and shown when the wait ends.
    with visible_wait(
        "Waiting for the background cracks to finish.",
        cap_seconds=None,
        step_id="exit_wait_for_cracks",
        label="Waiting for background password cracks",
    ) as wait:
        waited_ids = [job.id for job in _running_crack_jobs(registry)]
        while True:
            running = len(_running_crack_jobs(registry))
            if running == 0:
                wait.observed(_crack_end_note(registry, waited_ids))
                break
            wait.set_status(_running_line(running))
            if not wait.sleep(2.0):
                print_info("Stopped waiting. The cracks still running are stopped at exit.")
                break
            if callable(drain):
                drain()
    if callable(drain):
        drain()


def reconcile_jobs_at_scan_end(shell: Any) -> None:
    """At scan end, render the harvest summary and reconcile background jobs.

    Split by job lifecycle:

    * **Finite cracks** run to completion and are neither offered for stop nor
      killed — a one-liner notes they keep running and their results surface via
      the harvest review.
    * **Indefinite listeners** (broadcast poisoning) get the keep-or-stop prompt
      (default keep). Stopping them does NOT stop the cracks.
    """
    # Deferred attribution, BEFORE the harvest summary so it reports the domains
    # the material now belongs to. A capture that landed in the reserved bucket
    # early in the scan — the poisoning job launches at the scan-entry seam, well
    # before LDAP collection records a NetBIOS name or a DC — is attributable by
    # now, and re-filing it is what puts the hash in front of the domain's
    # cracking, relay and attack-path consumers instead of leaving it orphaned.
    # Deliberately ahead of every early return below: it must run unattended too.
    _reconcile_unattributed_captures(shell)
    # Same placement, same reason: by scan end the collection has resolved the
    # computers, so this is the complete answer to "which NIC reached which AD
    # segment", and a configured NIC nothing used is declared, never silent.
    _declare_network_interface_usage(shell)

    try:
        _render_scan_end_harvest_summary(shell)
        registry = get_or_create_registry(shell)
        active = registry.active()
        if not active:
            return
        if is_non_interactive(shell):
            return  # unattended runs keep jobs running; finalize() handles exit

        cracking_jobs = [j for j in active if j.kind in _FINITE_JOB_KINDS]
        listeners = [j for j in active if j.kind not in _FINITE_JOB_KINDS]

        # Finite cracks: never prompted, never killed — they run to completion.
        # A crack paused for the scan's own crack (``yielded``) is still running:
        # it resumes on its own, so it counts here too.
        running_cracks = [j for j in cracking_jobs if j.state in {"running", "yielded"}]
        if running_cracks:
            n = len(running_cracks)
            print_info(
                f"{n} credential crack{'s' if n != 1 else ''} still running in the "
                "background — results surface as they land; review with 'harvest' "
                "or 'jobs'."
            )

        # Indefinite listeners: the keep/stop choice applies ONLY to these.
        if not listeners:
            return
        summary = ", ".join(
            f"{j.kind}@{j.scope} ({int(j.result_summary.get('captured', 0))} captured)"
            for j in listeners
        )
        keep = _prompt_events.ask_as("scan_seam.reconcile_jobs_at_scan_end", confirm_ask)(
            f"Poisoning still capturing: {summary}. Keep capturing?",
            default=True,
        )
        if keep:
            print_instruction(
                "Left running. Stop it anytime with 'stop_poisoning' "
                "(or 'jobs' to view, 'jobs stop <id>' for one interface)."
            )
            return
        for job in listeners:
            registry.stop(job.id)
        # Only the listeners were stopped; any finite crack keeps running.
        if running_cracks:
            print_info("Stopped background poisoning. Credential cracks continue to completion.")
        else:
            print_info("Stopped background poisoning.")
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _render_scan_end_harvest_summary(shell: Any) -> None:
    """Render the persisted credential_harvest.json summary at scan end.

    The end-of-scan ROLL-UP: one consolidated view across ALL harvest sources
    (poisoning + spraying + kerberoasting + AS-REP roasting), ordered by
    priority (Privilege Tier first, Compromise Reach second) via the shared
    ``build_credential_harvest_panel`` — NOT a duplicate of the per-source
    panels each producer already rendered mid-scan.

    Renders the standing panel unconditionally (a quick executive recap of
    everything harvested this session), then branches on interactivity:

    * **Interactive** — offers the operator-driven review actions (add+scan /
      retry-crack / copy hash) via ``offer_credential_harvest_actions``.
    * **Non-interactive** (``adscan ci`` / the web-PoV worker) — no operator,
      so ``activate_and_escalate_harvest_ci`` value-prioritizes by the
      now-complete attack graph: it escalates THOROUGH cracking for Tier 0 /
      path-to-Tier-0 principals first and auto-activates the background-cracked
      credentials that complete a validated path to domain compromise. Still
      prompt-free — every decision auto-resolves (this module's CI contract).

    Best-effort: never raises. The caller wraps this in its own try/except, so
    a summary failure never breaks scan-end reconciliation.
    """
    from adscan_internal.cli.widgets.credential_harvest_panel import (  # noqa: PLC0415
        activate_and_escalate_harvest_ci,
        build_credential_harvest_panel,
        offer_credential_harvest_actions,
    )
    from adscan_internal.services.credential_harvest_view import (  # noqa: PLC0415
        load_effective_harvest_records,
    )

    domain = str(getattr(shell, "domain", "") or "")
    # Effective view = finished captures PLUS a "cracking…" row for every crack
    # still running. A fast scan can end while a background crack is mid-flight;
    # without the in-progress rows the panel would be empty even though a hash
    # was captured and is being worked — the operator must SEE that.
    records = load_effective_harvest_records(shell, domain)
    if not records:
        return
    console = getattr(shell, "console", None)
    panel = build_credential_harvest_panel(records)
    if console is not None:
        console.print(panel)
    if _operator_finished_scan():
        # "Finish now": the scan end contacts nothing new. No escalated
        # cracking, no credential activated to run another route, no prompt.
        return
    if is_non_interactive(shell):
        # CI / non-interactive (adscan ci — the web/PoV worker): no operator to
        # review, so value-prioritize by the now-complete attack graph. Escalate
        # THOROUGH cracking for Tier 0 / path-to-Tier-0 principals first, and
        # auto-activate the background-cracked credentials that complete a
        # validated path to domain compromise (the money-path deliverable).
        activate_and_escalate_harvest_ci(shell, domain, records)
    else:
        offer_credential_harvest_actions(shell, domain, records)
