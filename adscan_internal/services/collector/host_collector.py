"""Unified per-host collector for ADscan.

Single SMB session per host that runs SAMR (sessions, builtin groups) and
SRVSVC (share enumeration with security descriptors) on the same authenticated
``aiosmb`` machine.  Replaces the legacy two-phase flow that opened two
separate SMB sessions per host.

All Computer nodes in the CollectionResult are processed concurrently up to
``concurrency`` simultaneous SMB sessions.  IP resolution must have happened
upstream via ``dns_resolver.resolve_computer_nodes``.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, TYPE_CHECKING

from rich.console import RenderableType
from rich.text import Text

from adscan_core import telemetry
from adscan_core.scan_pacing import active_pacing, component_pacing
from adscan_core.scan_pacing.pacing_consumers import consumer as _pacing_consumer
from adscan_core.scan_pacing.pacing_runtime import Outcome, active_runtime
from adscan_core.rich_output import (
    print_info,
    print_info_debug,
    print_info_verbose,
    print_warning,
)
from adscan_core.interaction import is_non_interactive
from adscan_core.theme import COLOR_AMBER, COLOR_MUTED
from adscan_core.tui.patience_notice import (
    PatienceNoticeConfig,
    maybe_show_patience_notice,
)
from adscan_core.tui.progress_dashboard import (
    ProgressDashboard,
    ProgressDashboardConfig,
)

if TYPE_CHECKING:
    from adscan_internal.services.collector.host_sweep_cancellation import (
        HostSweepCancellation,
    )

from adscan_internal.services.collector.models import (
    CollectionResult,
    CollectorEdge,
    is_collectable_computer_host,
    is_disabled_computer_account,
)

from adscan_internal.services.collector.share_collector import (
    ShareCollectorConfig,
    _ShareInfo,
    mask_to_edge_kinds,
    parse_sd_aces,
    shares_acl_fully_read,
)
from adscan_internal.services.collector.share_ntfs_verification import (
    VERIFICATION_FOLDER_ACL_ONLY,
    VERIFICATION_NTFS_COMPUTED,
    VERIFICATION_SHARE_ACL_ONLY,
    ClosureBuildStopped,
    build_sid_group_closure,
    compute_effective_file_masks,
    decide_verification_tier,
    principal_is_per_principal_evaluable,
)
from adscan_internal.services.collector.smb_collector import (
    SMBCollectorConfig,
    sid_to_object_id,
)
from adscan_internal.services.collector.well_known_sids import (
    NON_GRANTEE_SIDS,
    _node_primary_group_id,
)
from adscan_internal.services.registry_read_state import registry_value_absent
from adscan_core.rich_output import print_exception


# Domain Controllers (516) + Read-only DCs (521) are the identity control plane —
# the single highest-signal hosts. Mirrors well_known_sids._DC_PRIMARY_GROUP_RIDS;
# kept as a local frozenset so the ordering helper has no import cycle risk.
_DC_PRIMARY_GROUP_RIDS = frozenset({516, 521})


# Pacing values live in the scan-pacing SSOT (consumer ``collector.smb_hosts``).
# The ``_DEFAULT`` names below are the default-level values, kept for the call
# sites and tests that import them; the live values come from ``_pacing()``.
_SMB_HOSTS = _pacing_consumer("collector.smb_hosts")
_HOST_CONCURRENCY_DEFAULT = _SMB_HOSTS.param("concurrency").default  # 20
_HOST_TIMEOUT_DEFAULT = _SMB_HOSTS.param("per_host_timeout_s").default  # 20

# Hard wall-clock bound on the AUTHENTICATED SMB connect (the per-host
# `smb_machine_with_fallback` enter: Kerberos getST + negotiate + session-setup,
# plus the Kerberos→NTLM fallback). This is the one connect step that otherwise
# rides only the transport's SOFT ``timeout=`` per internal op, so on a host that
# opens TCP/445 but STALLS the SMB session (security appliances, honeypots/EDR,
# printers/IoT, half-open firewalls — common at enterprise scale) the soft
# timeouts sum to ~2-3× per-op (~53s observed) before failing.
#
# Value grounded in the field-proven collectors (studied in reference/): the
# 445 gate above is the TCP pre-check those tools do first (bloodhound.py
# ``tcp_ping(445)``; NetExec ``_is_port_open(1s)``); AFTER that pre-check they
# bound the connect aggressively — bloodhound.py ``set_connect_timeout(1.0)``,
# NetExec ``set_connect_timeout(5)`` (vs impacket's 60s default that an unbounded
# connect would ride). Note both only bound the TCP/RPC SOCKET connect and can
# still hang on a post-TCP SMB-session stall; ADscan bounds the FULL
# authenticated session (negotiate + getST + session-setup), so it is strictly
# more robust. A real authed session (TCP already gated) is <3s typical and <8s
# pathological even with per-host getST under KDC load at scale, so 10s never
# cuts a healthy host while capping a stalled one ~tightly — between NetExec's
# 5s and an audit-tool completeness margin (we prefer not to skip a real-but-slow
# host the way bloodhound's 1s would). Tune via ``ADSCAN_COLLECTOR_CONNECT_TIMEOUT``.
_HOST_CONNECT_TIMEOUT_DEFAULT = _SMB_HOSTS.param("connect_timeout_s").default  # 10

# Hard wall-clock bound on the per-host SMB connection TEARDOWN
# (``machine_cm.__aexit__``). Teardown runs INSIDE the worker's semaphore slot but
# OUTSIDE the ``per_host_budget`` ``wait_for`` that wraps the collection body, and
# rides only the vendor's internal ``wait_for(terminate, 5)`` / ``wait_for(disconnect,
# 1)``. If a wedged host parks an ``await`` those inner bounds do not cover (a
# half-open socket during ``__aexit__``, a re-parked cancel), the slot is held with
# the budget already satisfied — so ``budget_timeouts`` never advances and the
# semaphore starves the sweep. This is the exact field signature of the large-estate
# freeze (drains ~250 hosts, then ``done`` freezes for HOURS with budget_timeouts=0).
# Teardown of a healthy host is near-instant (the vendor already tries 5s+1s), so a
# 10s outer bound never cuts a real teardown while it guarantees a wedged one frees
# the slot fast. Tune via ``ADSCAN_COLLECTOR_TEARDOWN_TIMEOUT``.
_HOST_TEARDOWN_TIMEOUT_DEFAULT = _SMB_HOSTS.param("teardown_timeout_s").default  # 10

# Hard per-host wall-clock SAFETY NET for the full collection of one host
# (negotiate + auth-connect + SAMR + shares). Every per-op step is already a hard
# ``asyncio.wait_for`` bound EXCEPT the authenticated connect, which relies on the
# transport's soft ``timeout=`` param; this generous ceiling guarantees a hung
# host can never hold a worker slot indefinitely, WITHOUT cutting a host that
# respects the intended per-op limits (their worst-case sum, ~140s with the
# fallback, sits below this). It is a safety net, not a perf knob — tune it DOWN
# via the env var only once a measured per-host duration distribution is in hand.
_HOST_BUDGET_DEFAULT = _SMB_HOSTS.param("per_host_budget_s").default  # 180

# Lever C -- RTT-adaptive per-host ENUMERATION timeout.
#
# ``_do_samr`` bounds each SAMR/SRVSVC enum stage on ``per_host_timeout`` (default
# 20s). But a host that opens 445 yet FILTERS the IPC$ named pipes (EDR, hardened
# member, appliance) still burns the full per_host_timeout of dead-wait per stage
# before the ``wait_for`` fires -- and at 1-2k-host scale that dead-wait dominates
# the phase wall-clock. The 445 gate already measured the TCP-connect RTT for every
# reachable IP; a LOW RTT PROVES the link is fast, so a much tighter enum bound is
# safe on that host (a live pipe answers in well under a second on a fast link).
# When RTT is unknown or high we stay at the full per_host_timeout -- this ONLY
# reclaims dead-wait on hosts the gate proved fast, and NEVER shortens a slow/VPN
# host (correctness-preserving on the constrained environments ADscan targets).
#
# Bound: ``timeout = clamp(_ENUM_TIMEOUT_BASE + rtt_s * _ENUM_RTT_MULT,
#                          _ENUM_TIMEOUT_FLOOR, per_host_timeout)``.
# floor 8s so a live-but-loaded pipe under KDC/SAMR pressure is never cut; base 6s
# fixed overhead; +30s of budget per second of RTT so a 200ms link -> ~12s, a
# 400ms link -> ~18s, and anything >~470ms RTT stays at the 20s ceiling.
_ENUM_TIMEOUT_FLOOR = 8
_ENUM_TIMEOUT_BASE = 6
_ENUM_RTT_MULT = 30


def _adaptive_enum_timeout(rtt_ms: float | None, per_host_timeout: int) -> int:
    """RTT-adaptive per-host SAMR/SRVSVC enum timeout, clamped to a safe band.

    Tightens the enum bound ONLY when the 445 gate proved the link fast (low
    TCP-connect RTT); returns the full ``per_host_timeout`` when RTT is unknown or
    high, so slow/VPN and unmeasured hosts are unchanged. The result is always in
    ``[_ENUM_TIMEOUT_FLOOR, per_host_timeout]`` (the ceiling is the caller's own
    per-host timeout, so this can only ever REDUCE dead-wait, never extend it).

    Best-effort: any unparsable override or bad input falls back to
    ``per_host_timeout``. Overrides come from the scan pacing
    (``collector.smb_hosts``), which still honours the deprecated
    ``ADSCAN_COLLECTOR_ENUM_TIMEOUT`` (explicit int, wins over adaptation) and
    ``ADSCAN_COLLECTOR_ENUM_ADAPTIVE=0`` (disable adaptation).
    """
    pacing = _pacing()
    override = pacing["enum_timeout_override_s"]
    if override is not None:
        return int(override)
    if not pacing["enum_adaptive"]:
        return per_host_timeout
    # No proof the link is fast -> stay generous.
    if rtt_ms is None or rtt_ms <= 0:
        return per_host_timeout
    derived = int(_ENUM_TIMEOUT_BASE + (rtt_ms / 1000.0) * _ENUM_RTT_MULT)
    return max(_ENUM_TIMEOUT_FLOOR, min(per_host_timeout, derived))


# Emit a running per-host-phase progress line (and the timing beacon) every N
# completed hosts, so a slow run surfaces its duration distribution live instead
# of only at the end.
_HOST_PROGRESS_TICK = 250

# Host-granular Domain-Collection crash-resume: each swept host is committed to
# the domain's graph store as its own unit the moment it is merged (see
# ``collection_commit_host``). There is no mid-sweep graph checkpoint any more:
# a commit costs milliseconds whatever was collected before, so durability is
# per host and the cost no longer grows with the directory.

# Operator stop. Hosts still working when a stop arrives get this long to finish
# (most finish in seconds); the rest are cancelled and reported as not swept. A
# queued host never waits for a slot to learn the sweep is stopping.
_STOP_GRACE_SECS = 20.0
# How often the stop token (thread-safe; set by the menu thread or the platform's
# control file) is turned into the loop's stop event for hosts waiting on a slot.
_STOP_POLL_SECS = 0.25
# After cancelling, how long to wait for the cancelled hosts to unwind (their
# connection teardown is itself bounded) before returning without them.
_CANCEL_SETTLE_SECS = 5.0
# "Stop the scan" escape hatch (see ``collect_domain_hosts``): beyond the stop
# grace and the cancel settle, how long the bridge waits before cancelling the
# whole sweep, then before abandoning a worker whose loop is blocked.
_ABORT_BRIDGE_MARGIN_SECS = 10.0
_ABORT_ABANDON_SECS = 10.0

# Minimum wall-clock gap between two live host-phase progress emits to the
# platform's current-operation strip. Matches the share collector's object-count
# cadence (``_COLLECTOR_PROGRESS_THROTTLE_SECS`` in intelligence.py) so a fast
# fan-out surfaces calm ~1s motion instead of flooding the event sink.
_HOST_EMIT_THROTTLE_SECS = 1.2

# Stall watchdog (DIAGNOSTIC — see _stall_watchdog). The SMB collector has been
# observed to deadlock on large directories (completes ~250 hosts, then ``done``
# freezes for HOURS with budget_timeouts=0 and no further activity, until the
# operator Ctrl+C's — the leading theory is a per-host connect coroutine that
# ``asyncio.wait_for`` times out on but cannot CANCEL, so the worker slot is never
# freed and the semaphore starves the sweep). When it stalls it prints nothing, so
# the stuck ``await`` cannot be named from a recording. This watchdog makes the
# stall LOUD and NAMED: it checks every ``_STALL_CHECK_INTERVAL_FACTOR ×
# per_host_budget`` seconds whether ``done`` advanced while work is still
# dispatched, and if not it logs a ``collector-timing STALL`` line plus the parked
# state of every in-flight host. Two structural seams that produced this exact
# signature (``budget_timeouts=0`` at the freeze) are now bounded: the connection
# TEARDOWN (``_bounded_teardown`` — an unbudgeted ``__aexit__`` that held the slot)
# and the mid-sweep persistence (a host is now queued as one store unit and
# committed on the committer's thread; the loop never waits on a lock or a disk). The watchdog runs on its own thread so it still
# reports when the loop itself is blocked, and NAMES the stuck host+stage.
_STALL_CHECK_INTERVAL_FACTOR = 2.0
# Never let the check interval collapse to a tight busy-loop if per_host_budget is
# tiny (tests / a misconfigured budget); floor it so the watchdog stays cheap.
_STALL_CHECK_INTERVAL_FLOOR_SECS = 5.0
# Max per-stuck-host detail lines emitted per stall report. The whole in-flight
# set is at most the semaphore concurrency (~20), so this is generous.
_STALL_DETAIL_CAP = 32


def _host_is_server(node: Any) -> bool:
    """True when a Computer node's ``operatingSystem`` marks it a member server."""
    os_str = str((getattr(node, "properties", None) or {}).get("os") or "").casefold()
    return "server" in os_str


def _host_last_logon(node: Any) -> int:
    """Most-recent ``lastLogonTimestamp`` as an int (0 when absent/unparseable)."""
    try:
        return int((getattr(node, "properties", None) or {}).get("lastlogon") or 0)
    except (TypeError, ValueError):
        return 0


def _host_name(node: Any) -> str:
    """Stable display key for a host node (name, else object_id)."""
    return str(getattr(node, "name", "") or getattr(node, "object_id", "") or "")


def _computer_tier_rank(
    node: Any,
    *,
    group_closure: dict[str, frozenset[str]] | None,
    nodes_by_id: dict[str, Any] | None,
) -> int:
    """Privilege-Tier sort rank for one Computer node (HIGHER == swept earlier).

    Reuses the SSOT :func:`privilege_tier_for_computer` so the sweep order keys on
    the SAME computer Privilege Tier the /assets TierBadge and the severity engine
    use — NOT a parallel taxonomy. Tier 0 (direct then escalation-capable,
    e.g. DCs and ADCS Certificate-Authority hosts) ranks ahead of Tier 1 (member
    servers) ahead of Tier 2 (workstations). The integer rank comes from the
    canonical ``_PRIVILEGE_TIER_RANK`` map (TIER0_DIRECT=3 … TIER2=0).

    The computer's transitive group SIDs (the input ``privilege_tier_for_computer``
    classifies on) come from the ``group_closure`` already built for the NTFS
    verification pass — no extra work. Group NAMES are resolved from ``nodes_by_id``
    so name-only Tier 0 groups (DnsAdmins / Exchange) still classify. The DC
    fast-path (primaryGroupID 516/521), member-server OS marker, and the
    ``highvalue`` degraded fallback feed the same SSOT call, exactly like
    ``inventory_persistence._classify_principals_by_membership``.

    FALLBACK (tier unresolvable — no graph/closure at collection time, or the
    import fails): rank by the DC-primaryGroupID / server-OS heuristic so a Tier-0
    DC still sorts first and a server ahead of a workstation. Never raises, never
    drops a host.

    Returns a rank in ``0..3`` (higher first).
    """
    try:
        from adscan_internal.services.compromise_class import (  # noqa: PLC0415
            _PRIVILEGE_TIER_RANK,
            privilege_tier_for_computer,
        )
    except Exception:  # noqa: BLE001 — fall back to the heuristic below
        return _host_tier_rank_fallback(node)

    oid = str(getattr(node, "object_id", "") or "").upper()
    is_dc = _node_primary_group_id(node) in _DC_PRIMARY_GROUP_RIDS

    group_tokens: list[str] | None = None
    if group_closure is not None and oid:
        group_sids = group_closure.get(oid)
        if group_sids:
            tokens: list[str] = []
            for gsid in group_sids:
                tokens.append(gsid)
                grp = (nodes_by_id or {}).get(gsid)
                grp_name = getattr(grp, "name", "") if grp is not None else ""
                if grp_name:
                    tokens.append(grp_name)
            group_tokens = tokens

    tier = privilege_tier_for_computer(
        group_names=group_tokens,
        sid=getattr(node, "object_id", None),
        is_dc=is_dc,
        is_tier0_asset=bool(getattr(node, "highvalue", False)),
        is_server=_host_is_server(node),
    )
    return _PRIVILEGE_TIER_RANK.get(tier, 0)


def _host_tier_rank_fallback(node: Any) -> int:
    """Heuristic tier rank when the Privilege-Tier SSOT is unavailable.

    Same band ordering the SSOT would produce from role signals alone, so the
    sweep stays representative-first even with no graph closure: DC (3) → Tier-0
    tagged / unconstrained-delegation (2) → server (1) → workstation (0).
    """
    if _node_primary_group_id(node) in _DC_PRIMARY_GROUP_RIDS:
        return 3
    if bool(getattr(node, "highvalue", False)) or bool(
        (getattr(node, "properties", None) or {}).get("unconstraineddelegation")
    ):
        return 2
    if _host_is_server(node):
        return 1
    return 0


def order_hosts_representative_first(
    nodes: list[Any],
    *,
    group_closure: dict[str, frozenset[str]] | None = None,
    nodes_by_id: dict[str, Any] | None = None,
) -> list[Any]:
    """Sort host nodes so the highest-signal hosts are swept FIRST.

    Front-loads reach quality so the marginal-value curve of the SMB sweep is
    visible early — the operator watching the live strip sees the estate's most
    important hosts (Tier 0 DCs + ADCS CAs, then Tier 1 servers) reported in the
    first minutes, not buried behind thousands of Tier 2 workstations. The
    ordering is a STABLE, total sort (every tie resolves deterministically) so the
    same estate always sweeps in the same order, run to run.

    PRIMARY key — the computer **Privilege Tier** from the SSOT
    :func:`compromise_class.privilege_tier_for_computer` (see
    :func:`_computer_tier_rank`). One rule front-loads ALL Tier 0 hosts — Domain
    Controllers, ADCS Certificate Authorities (Cert Publishers members), and any
    other Tier 0 computer — not only DCs by primaryGroupID. Falls back to the
    DC/server heuristic when the tier can't be resolved (no graph closure at
    collection time).

    SECONDARY keys (within one tier, deterministic): member servers before
    workstations, then most-recent ``lastLogonTimestamp`` DESCENDING (a live,
    recently-authenticated host outranks a stale one), then node name ASCENDING.

    Args:
        nodes: The reachable Computer nodes to dispatch for SMB collection.
        group_closure: SID → transitive group-SID frozenset (from
            ``_build_member_of_closure``). Drives the Privilege-Tier classifier;
            None routes every host through the heuristic fallback.
        nodes_by_id: Upper-cased object_id → node, used to resolve group NAMES for
            the classifier (name-only Tier 0 groups). Optional.

    Returns:
        A new list ordered representative-first. Pure: never mutates ``nodes``.
    """

    def _sort_key(node: Any) -> tuple[int, int, int, str]:
        # Negate so a HIGHER tier rank and a MORE-recent logon sort EARLIER; a
        # server (1) sorts before a workstation (0) within the same tier band.
        return (
            -_computer_tier_rank(node, group_closure=group_closure, nodes_by_id=nodes_by_id),
            -(1 if _host_is_server(node) else 0),
            -_host_last_logon(node),
            _host_name(node),
        )

    return sorted(nodes, key=_sort_key)


def _apply_host_cap(dispatch_nodes: list, host_cap: int) -> tuple[list, int]:
    """Truncate the representative-first dispatch list to at most ``host_cap`` hosts.

    The input MUST already be ordered representative-first (Tier 0 / DCs / ADCS
    first) so the kept prefix is always the highest-value hosts. Emits a LOUD,
    non-debug warning when it actually caps — never a silent cap.

    Args:
        dispatch_nodes: The representative-first ordered host nodes to dispatch.
        host_cap: Max hosts to keep. ``0`` (or negative) means unlimited — a
            no-op that returns the list unchanged and ``0`` skipped.

    Returns:
        ``(kept_nodes, skipped_capped)`` — the (possibly truncated) prefix and the
        count of hosts dropped by the cap (``0`` when the cap did not apply).
    """
    if host_cap <= 0 or len(dispatch_nodes) <= host_cap:
        return dispatch_nodes, 0
    capped_total = len(dispatch_nodes)
    skipped_capped = capped_total - host_cap
    kept = dispatch_nodes[:host_cap]
    print_warning(
        f"SMB sweep capped to {host_cap} of {capped_total} reachable hosts "
        "(representative-first: Tier 0 collected first); "
        f"{skipped_capped} hosts skipped to bound scan time. "
        "Set host_cap=0 (or ADSCAN_COLLECTOR_HOST_CAP=0) for a full sweep."
    )
    return kept, skipped_capped


def emit_samr_srvsvc_denial_notice(denied_hosts: int, attempted_hosts: int) -> None:
    """Emit ONE operator line summarising expected SAMR/SRVSVC access denials.

    Access denied on SAMR (local-group enumeration) or SRVSVC (session
    enumeration) simply means the authenticating principal is not a local admin
    on that host — the EXPECTED outcome across most member servers at enterprise
    scale, not a per-host failure. The per-host denial is suppressed at the SAMR
    service layer (see ``native_samr_service._report_samr_exception``); this
    aggregates the count into a single informational line so the operator still
    sees the coverage without the terminal — and the session recording — being
    flooded with one red error per denied host. No-op when nothing was denied.
    """
    if denied_hosts <= 0 or attempted_hosts <= 0:
        return
    print_info(
        f"{denied_hosts}/{attempted_hosts} host(s) denied SAMR/SRVSVC enumeration "
        "(access denied — the scan principal is not a local admin there; expected)."
    )


@dataclass(frozen=True)
class HostPhaseProgress:
    """One determinate snapshot of the per-host SMB sweep for the web strip.

    Carries exactly the numbers the platform's current-operation strip renders —
    hosts ``done`` of ``total`` plus the rolling ``rate`` / ``eta_seconds`` /
    ``elapsed_seconds`` computed by the SAME :class:`ProgressDashboard` that
    drives the CLI rich.live panel, so the web reads identically to the terminal.
    ``done=True`` marks the terminal snapshot (the sweep finished).
    """

    done: int
    total: int
    rate: float | None
    eta_seconds: float | None
    elapsed_seconds: float | None
    finished: bool = False

# Phase 2 reachability gate (445/tcp) -- pre-filter unreachable hosts before
# paying the full per-host SMB collection timeout. The connect probe is cheap,
# so concurrency runs far above the ~20 used for full collection.
_GATE_CONCURRENCY_DEFAULT = _SMB_HOSTS.param("gate_concurrency").default  # 256
_GATE_TIMEOUT_DEFAULT = _SMB_HOSTS.param("gate_timeout_s").default  # 5.0 s, above L2's 3.0 for VPN RTT


def _pacing() -> Any:
    """The SMB host collector's resolved pacing parameters."""
    return component_pacing(active_pacing(), "collector.smb_hosts")
_GATE_PORT = 445


def _env_int_floor0(name: str, default: int) -> int:
    """Read a non-negative int env var; ``0`` is the "unlimited" sentinel.

    Used for ``host_cap`` only (scope, not pacing: the pacing knobs resolve in
    ``adscan_core.scan_pacing``). A negative or unparsable value falls back to
    ``default``.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
        return value if value >= 0 else default
    except ValueError:
        return default


@dataclass
class HostCollectorConfig:
    """Combined credentials + tuning for the unified host phase."""

    smb: SMBCollectorConfig
    share: ShareCollectorConfig
    # Pacing fields resolve through the scan-pacing SSOT (level, overrides, the
    # deprecated ADSCAN_COLLECTOR_* env vars, the policy ceiling).
    concurrency: int = field(default_factory=lambda: _pacing()["concurrency"])
    per_host_timeout: int = field(
        default_factory=lambda: _pacing()["per_host_timeout_s"]
    )  # seconds; applied per SMB host operation (negotiate + SAMR + shares combined)
    connect_timeout: int = field(
        default_factory=lambda: _pacing()["connect_timeout_s"]
    )  # seconds; HARD bound on the authenticated SMB connect (incl. Kerberos→NTLM
    # fallback) — the one step that otherwise rides only the soft transport
    # timeout, so a TCP-open-but-SMB-stalled host fails fast instead of summing
    # ~2-3× per-op. Frees the worker slot at scale; per_host_budget is the net.
    per_host_budget: int = field(
        default_factory=lambda: _pacing()["per_host_budget_s"]
    )  # seconds; hard wall-clock ceiling for the WHOLE per-host collection (safety net)
    gate_concurrency: int = field(
        default_factory=lambda: _pacing()["gate_concurrency"]
    )  # 445/tcp reachability-gate probe fan-out (cheap connect probe)
    gate_timeout: float = field(
        default_factory=lambda: _pacing()["gate_timeout_s"]
    )  # seconds; per-host 445 connect-probe budget
    host_cap: int = field(
        default_factory=lambda: _env_int_floor0("ADSCAN_COLLECTOR_HOST_CAP", 0)
    )  # max hosts the SMB sweep enriches (0 = unlimited). The sweep is ordered
    # representative-first (Tier 0 / DCs / ADCS first), so a positive cap always
    # collects the highest-value hosts and bounds the wall-clock of the sweep at
    # ~2k-host scale. Env override mirrors the ``concurrency`` knob.
    collect_samr: bool = True  # gates _do_samr per host (sessions + builtin groups)
    collect_shares: bool = True  # gates _do_shares per host
    # Gates _do_registry per host (admin-gated HKLM credential-protection reads over
    # \winreg). Only reads on hosts where the scan principal is a local admin; a
    # non-admin host short-circuits at the ADMIN$ gate at ~zero cost.
    collect_registry: bool = True
    # Optional observability hook for the DETERMINATE host-phase progress (hosts
    # done / total + rolling ETA). Invoked throttled during the fan-out and once
    # at completion with a :class:`HostPhaseProgress`. None (default) is a no-op,
    # leaving collection byte-for-byte identical. The CLI layer (intelligence.py)
    # supplies one that routes the snapshot through ``emit_operation_progress`` so
    # the web strip shows "342 / 1,847 hosts · ETA 12m" — the host_collector
    # itself never imports the CLI event sink (clean service/CLI layering).
    host_progress_callback: "Callable[[HostPhaseProgress], None] | None" = None
    # Cooperative early-stop token for the per-host sweep (SSOT predicate checking
    # the CLI in-process flag OR the platform sentinel file). When None (default)
    # the sweep can never be stopped early — byte-for-byte the legacy behaviour. A
    # caller that wants the operator STOP (CLI Ctrl+C / platform button) supplies
    # one; the fan-out checks it at the dispatch boundary, drains in-flight hosts,
    # and returns the partial set. See ``host_sweep_cancellation``.
    cancellation: "HostSweepCancellation | None" = None
    # The collection stage's memory guard (``adscan_core.memory_guard``), set by
    # the orchestrator's stage boundary. The sweep runs on a worker thread, so it
    # only asks ``over_line()``: crossing the line stops dispatching exactly like
    # an operator stop (``stop_source`` "memory"), and the boundary thread
    # declares the stop. ``None`` leaves the sweep unwatched.
    memory_guard: Any = None
    # Host-granular Domain-Collection crash-resume (Slice 1). All optional /
    # fail-open; the defaults (empty set + None callbacks) leave collection
    # byte-for-byte identical to a run without resume. Supplied by the
    # orchestrator so this pure service never imports the shell/workspace SSOT
    # (``services/collection_progress``) — it only invokes opaque callables.
    #  * ``resumed_host_ids`` — UPPER-cased graph ``object_id``s already enriched
    #    in a prior interrupted run; the fan-out skips them before dispatch.
    resumed_host_ids: "frozenset[str]" = field(default_factory=frozenset)
    #  * ``collection_on_sweep_start(hosts_total)`` — fired ONCE when the post-cap
    #    dispatch size is known; marks ``collection_progress`` running.
    collection_on_sweep_start: "Callable[[int], None] | None" = None
    #  * ``collection_commit_host(object_id, edges, properties)`` — called on
    #    the loop thread once per swept host, right after its merge, with the
    #    host's UPPER-cased ``object_id``, the edges the merge added for it and
    #    the node properties the merge set. It must not block: the orchestrator
    #    queues the host as one store unit committed on a writer thread
    #    (``collector.store_writer.HostUnitCommitter``), and that commit is the
    #    host's done-mark for a resume.
    collection_commit_host: "Callable[[str, list[Any], dict[str, Any]], None] | None" = None
    # Seconds the hosts still working at an operator stop get to finish before
    # they are cancelled and reported as not swept.
    stop_grace_seconds: float = _STOP_GRACE_SECS
    # Optional telemetry beacon for the running per-stage timing. Invoked on the
    # ``_HOST_PROGRESS_TICK`` boundary and on the abort/interrupt drain with a
    # snapshot of the LIVE :class:`HostPhaseTiming` plus done/total, so a run that
    # never completes — a huge estate that runs for hours and is then Ctrl+C'd /
    # OOM-killed — still leaves the timing decomposition in telemetry. The
    # post-collection ``native_collection_performance`` event (intelligence.py)
    # only fires when collection RETURNS, so it is lost on such a run. None
    # (default) is a no-op. The CLI layer supplies one that captures + SYNCHRONOUSLY
    # flushes the beacon (it owns ``shell`` and the event shape); this pure service
    # never imports the CLI event sink — same clean layering as the callbacks above.
    stage_timing_beacon: "Callable[[HostPhaseTiming, int, int], None] | None" = None
    # Scale-aware host-enrichment gate (shell-free, opaque callable — same layering
    # as the resume/progress callbacks). Invoked ONCE with the 445-reachable host
    # count, after the gate and before the per-host sweep dispatches, only when a
    # positive cap has not already been set. It returns the effective cap to apply
    # (``0`` = full sweep) or signals a skip via the returned object, so a large
    # directory turns hours of unbounded sweep into a 30-second informed choice.
    # None (default) is a no-op: no gate, byte-for-byte the pre-gate behaviour. The
    # CLI layer supplies one that renders the premium panel + prompt (interactive)
    # or auto-resolves to the capped default (non-interactive) — this pure service
    # never imports the CLI prompt sink. See ``services/collector/scale_gate.py``.
    #   signature: (reachable_hosts: int) -> ScaleGateDecision-like with
    #   ``.effective_host_cap: int``, ``.skip_enrichment: bool``, ``.reason: str``.
    scale_gate_callback: "Callable[[int], Any] | None" = None
    # Engagement-scope partition (shell-free, opaque callable, same layering as
    # the callbacks above). Invoked ONCE with the collectable computer nodes,
    # BEFORE the 445 gate, and returns ``(allowed, refused)``: a host the client
    # excluded then receives no packet at all, not even the reachability probe.
    # The orchestrator supplies one bound to the session's scope SSOT
    # (``engagement_scope.partition_targets_in_scope``). None (the pure-service
    # callers: lab scripts, unit tests) means no engagement to hold the sweep to.
    # A callback that raises is NOT swallowed: an unknown verdict contacts nobody.
    scope_partition: "Callable[[list[Any]], tuple[list[Any], list[Any]]] | None" = None
    # The same question asked AGAIN for one computer, right before a worker
    # contacts it. The partition above answers at the start of a sweep that can
    # run for hours; the scope can be replaced meanwhile, and what the session
    # knows about a host does not stay current for ever. False keeps the host
    # from being contacted (marked like the ones the partition left out). A
    # callback that raises keeps the host out too.
    scope_admit: "Callable[[Any], bool] | None" = None


@dataclass
class HostCollectionResult:
    """Per-host raw output. Edge construction happens at the domain level."""

    smb_props: dict[str, Any] = field(default_factory=dict)
    session_usernames: list[tuple[str, str]] = field(
        default_factory=list
    )  # (username, ip_address) from SAMR NetSessEnum
    builtin_groups: dict[str, list[str]] = field(default_factory=dict)
    shares: list[_ShareInfo] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)


@dataclass
class HostPhaseTiming:
    """Aggregated timing for the unified host phase across all hosts."""

    negotiate: float = 0.0
    samr: float = 0.0
    shares: float = 0.0
    registry: float = 0.0
    # Count of Computer nodes excluded from SMB collection specifically because
    # they are disabled accounts (cannot authenticate). Surfaced for telemetry;
    # other exclusion reasons (gMSA, non-SMB) are not counted here.
    disabled_skipped: int = 0
    # 445/tcp reachability-gate metrics (spec section 8). Set by the gate block
    # in _collect_domain_hosts_async; zero when the gate is skipped or fails open.
    gate_probe_ms: float = 0.0
    candidate_count: int = 0
    reachable_445_count: int = 0
    timeouts_avoided_estimate: float = 0.0
    # Per-host MEASUREMENT (observability for the perf investigation — not a knob).
    # Wall-clock duration of each collect_one_host, a single-bucket outcome
    # histogram, and the count of hosts the safety net had to abandon. These let
    # us SEE the real duration distribution (p50/p95/max) instead of guessing
    # where the time goes.
    per_host_durations: list[float] = field(default_factory=list)
    outcome_counts: dict[str, int] = field(default_factory=dict)
    host_budget_timeouts: int = 0
    # Per-STAGE outcome counters, counted ONLY for hosts we reached with a live
    # connection (connect/auth failures live in outcome_counts above). This is
    # what tells us whether a stage's failures are `denied` (permission — normal,
    # nothing to fix) vs `abort` (connection dropped — maybe transient/recoverable)
    # vs `timeout` — the exact split needed to decide a shares reconnect-retry.
    stage_outcomes: dict[str, dict[str, int]] = field(
        default_factory=lambda: {"sessions": {}, "localadmins": {}, "shares": {}}
    )
    # Per-host list of (hostname, ip) whose SHARE stage ABORTED (connection dropped
    # mid-RPC) even after the single fresh-connection retry — populated only for
    # reached hosts. This is the exact set needed to distinguish a genuine "no
    # shares" result from an incomplete/failed enumeration in the operator
    # notification (a list, never a set — this is JSON-persisted via domains_data).
    shares_aborted_hosts: list[tuple[str, str]] = field(default_factory=list)
    # Operator early-stop coverage (set ONLY when the sweep was halted early via
    # the cooperative-cancellation token). ``early_stopped`` flags the stop;
    # ``swept_before_stop`` / ``total_dispatch`` are the X-of-Y coverage the
    # report + web surface so the partial sweep is transparent and audit-
    # defensible; ``stop_source`` records which trigger fired ('cli'/'platform').
    early_stopped: bool = False
    swept_before_stop: int = 0
    total_dispatch: int = 0
    stop_source: str = ""
    # Hosts that were still working when the stop's grace period ran out and
    # were cancelled. Not swept; included in ``total_dispatch -
    # swept_before_stop`` like the queued hosts the stop never dispatched.
    cancelled_in_flight: int = 0
    # Host-cap coverage (``host_cap`` / ``ADSCAN_COLLECTOR_HOST_CAP``). When a
    # positive cap truncated the representative-first reachable set, ``host_capped``
    # flags it and ``capped_skipped`` is the number of reachable hosts left
    # un-enriched (Tier 0 always collected first). Distinct from the early-stop
    # fields so the coverage statement can report both reasons exactly.
    host_capped: bool = False
    capped_skipped: int = 0
    # Proactive scale-gate coverage. Set by the scale gate (``scale_gate_callback``)
    # when the operator (or the non-interactive capped default) bounded the sweep
    # BEFORE it ran, as opposed to the reactive ``host_capped`` (env/scan-config cap
    # applied inside ``_apply_host_cap``) or ``early_stopped`` (Ctrl+C mid-sweep).
    # ``scale_gate_reason`` is the client-facing coverage-gap reason ('cap'/'skip');
    # ``scale_gate_reachable`` is the reachable denominator at the gate. Carried up
    # so the CLI records ONE host-enrichment coverage statement regardless of which
    # bounding mechanism fired. Empty/zero when the gate was inert or ran full.
    scale_gate_reason: str = ""
    scale_gate_reachable: int = 0

    # Host-granular resume coverage (Slice 1). ``resumed_skipped`` is the number
    # of hosts skipped this run because a prior interrupted sweep already enriched
    # them (they are on the persisted partial graph). Distinct from the early-stop
    # and host-cap fields so the surfaces read "enriched N new; K already collected
    # in a prior run" rather than conflating resume with a fresh partial sweep.
    resumed_skipped: int = 0
    # Engagement-scope coverage. Computers the engagement scope keeps out of the
    # sweep (the client excluded them, or the scan could not confirm them inside
    # the scope). They were not contacted at all, so they are in no other count
    # here: not a candidate, not unreachable, not capped. Distinct from every
    # other skip so the surfaces read "not assessed: excluded from the
    # engagement scope" and never "offline" or "no access".
    skipped_out_of_scope: int = 0
    # True when the scope left NO computer to sweep (the sweep never started).
    all_out_of_scope: bool = False
    # Object ids of the hosts this sweep FULLY examined: reached, authenticated,
    # every stage answered (outcome ``ok``). Feeds the run's coverage record so
    # a host-scoped item (an AdminTo edge, a session) on one of these hosts can
    # be closed by its absence; any other host's items stay unclosable. A list,
    # never a set (JSON-safe, mirrors ``shares_aborted_hosts``).
    examined_host_ids: list[str] = field(default_factory=list)
    # The subset of ``examined_host_ids`` where every listed share's SHARE-LEVEL
    # security descriptor was read. Only SRVSVC level 502 (local administrator)
    # returns it (``share_sd_bytes``). The SMB2 QueryInfo on the share root
    # returns the root FOLDER's NTFS DACL, a different object that does NOT
    # carry the share-level grant, so a share read only that way is not counted
    # (gate finding R53). A share whose share-level descriptor the account could
    # not read is not evidence that its access was removed: the
    # share-permission findings close only on these hosts.
    share_acl_examined_host_ids: list[str] = field(default_factory=list)

    @property
    def total(self) -> float:
        return self.negotiate + self.samr + self.shares + self.registry

    @property
    def shares_reached_hosts(self) -> int:
        """Hosts we reached with a live connection that RAN the share stage.

        ``sum`` of the per-outcome ``shares`` counters — the ``N`` in the
        notification's "failed on M of N reachable hosts". Connect/auth/budget
        failures never attempted a stage, so they are excluded by construction.
        """
        return int(sum((self.stage_outcomes.get("shares") or {}).values()))


@dataclass
class _InflightHost:
    """Parked state of ONE in-flight per-host task, for the stall watchdog.

    ``stage`` is the coroutine the host is currently parked in
    (``dispatch``/``negotiate``/``connect``/``samr``/``shares``) — the exact
    un-cancellable ``await`` the stall investigation could not name from a
    recording. ``started`` is a monotonic timestamp (elapsed is derived, per the
    clock-step doctrine — never wall-clock).
    """

    ip: str
    stage: str = "dispatch"
    started: float = 0.0


class _InflightRegistry:
    """Live map of in-flight per-host tasks → their parked stage.

    A plain dict keyed by a monotonic token. Mutated only from the single
    event-loop thread (the fan-out and the per-host coroutines), so no lock is
    needed. The watchdog reads a snapshot. Registration/stage updates are pushed
    through a per-host callback so ``collect_one_host`` stays decoupled from the
    registry (it only calls an opaque ``stage_report(stage)``).
    """

    def __init__(self) -> None:
        self._hosts: dict[int, _InflightHost] = {}
        self._next = 0

    def register(self, ip: str, *, now: float) -> int:
        token = self._next
        self._next += 1
        self._hosts[token] = _InflightHost(ip=ip, stage="dispatch", started=now)
        return token

    def set_stage(self, token: int, stage: str) -> None:
        host = self._hosts.get(token)
        if host is not None:
            host.stage = stage

    def unregister(self, token: int) -> None:
        self._hosts.pop(token, None)

    def snapshot(self) -> list[_InflightHost]:
        return list(self._hosts.values())


def _format_stall_lines(
    registry: "_InflightRegistry",
    *,
    done: int,
    total: int,
    frozen_for_s: float,
    budget_timeouts: int,
    inflight: int,
    elapsed_s: float,
    now: float,
) -> list[str]:
    """Build the ``collector-timing STALL`` diagnostic lines (bracket-free markers).

    Turns a silent multi-hour freeze into a named report: WHERE the sweep is stuck
    (``done``/``total``, how long ``done`` has been frozen), plus the parked state
    of every in-flight host so the un-cancellable ``await`` is identified — per
    stuck host ``host=<ip> stage=<negotiate|connect|samr|shares|dispatch>
    elapsed=<s>``, plus a per-stage count and the oldest per-host elapsed. Pure
    formatter (no I/O) so it is unit-testable; the watchdog does the emit.
    """
    lines: list[str] = [
        "collector-timing STALL: done frozen at "
        f"{done}/{total} for {frozen_for_s:.0f}s "
        f"(inflight={inflight}, budget_timeouts={budget_timeouts}, "
        f"phase-elapsed={elapsed_s:.0f}s)"
    ]
    hosts = registry.snapshot()
    if not hosts:
        return lines
    stage_counts: dict[str, int] = {}
    oldest = 0.0
    for h in hosts:
        stage_counts[h.stage] = stage_counts.get(h.stage, 0) + 1
        oldest = max(oldest, now - h.started)
    stage_hist = ", ".join(f"{k}={v}" for k, v in sorted(stage_counts.items()))
    lines.append(
        f"collector-timing STALL stages: {stage_hist} · "
        f"oldest-inflight={oldest:.0f}s"
    )
    # Per-stuck-host detail, oldest first (the most likely culprit). Capped so a
    # large stuck set (~20 slots) never floods, but that is the whole in-flight
    # set at the semaphore's concurrency — well within one screen.
    for h in sorted(hosts, key=lambda x: x.started)[:_STALL_DETAIL_CAP]:
        lines.append(
            f"collector-timing STALL parked: host={h.ip} stage={h.stage} "
            f"elapsed={now - h.started:.0f}s"
        )
    return lines


def _classify_host_outcome(errors: dict[str, str]) -> str:
    """Map one host's per-op error dict to a single outcome bucket.

    Pure helper for the per-host outcome histogram. Order matters: hard failures
    (budget / connect / auth) are checked first; then the per-STAGE errors
    (sessions / localadmins / shares) are aggregated via the same classifier so
    a swallowed-but-recorded permission denial lands in ``access_denied`` (the
    expected no-local-admin case) rather than ``other_error``, and a connection
    abort/timeout during a stage surfaces as such.
    """
    if not errors:
        return "ok"
    if "host_budget" in errors:
        return "budget_timeout"
    if "connect" in errors:
        return "connect_fail"
    if str(errors.get("auth", "")).startswith("access_denied"):
        return "access_denied"  # cred is not local admin — fast + expected
    if errors.get("auth"):
        return "auth_error"
    buckets = {
        _classify_stage_error(errors.get(k))
        for k in ("sessions", "builtin_groups", "shares")
        if errors.get(k)
    }
    if "abort" in buckets:
        return "rpc_abort"  # 445 open but the connection dropped mid-RPC
    if "timeout" in buckets:
        return "rpc_timeout"  # 445 open but RPC stalled to the per-op timeout
    if "denied" in buckets:
        return "access_denied"  # no local admin on this host — expected, not a failure
    return "other_error"


# Outcomes that are NOT host failures: a clean collect, or the expected
# no-local-admin denial (we still got whatever the share/SID layer allows). The
# dashboard ✓/⚠ split uses this so denied-but-collected hosts read as success.
_NON_FAILURE_OUTCOMES = frozenset({"ok", "access_denied"})


def _classify_stage_error(err: str | None) -> str:
    """Bucket one stage's error string: ok / timeout / denied / abort / other.

    Pure helper. ``err`` is the value stored in ``HostCollectionResult.errors``
    for a stage (``None`` when the stage succeeded). Distinguishes a permission
    denial (normal, unfixable) from a connection drop (maybe transient) so the
    per-stage histogram can answer "would a reconnect-retry recover shares?".
    """
    if not err:
        return "ok"
    e = err.lower()
    if e == "timeout" or "timeout" in e:
        return "timeout"
    if "access_denied" in e or "access denied" in e:
        return "denied"
    if (
        "connection_aborted" in e
        or "connection aborted" in e
        or "connectionterminated" in e
        or "connection closed" in e
        or "connection reset" in e
    ):
        return "abort"
    return "other"


def _percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile of ``values`` (pure; 0.0 on empty)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def _format_stage_breakdown_lines(timing: HostPhaseTiming) -> list[str]:
    """Build the per-stage time-decomposition lines from running-sum accumulators.

    Pure formatter over the LIVE accumulators (``negotiate``/``samr``/``shares``
    sums + ``stage_outcomes``), so it can surface a PARTIAL decomposition mid-sweep
    (progress tick) or on an aborted/interrupted drain — not only on natural
    completion. Returns the ``collector-timing stage time ...`` running-sum line
    plus one ``collector-timing stage <stage>: ...`` line per stage with recorded
    outcomes. ``connection-overhead`` needs the per-host wall-clock sum, so it is
    included only when durations have been recorded (the completion path); on a
    mid-sweep tick it is omitted (the sums are still meaningful as a ratio).
    """
    lines: list[str] = []
    # WHERE the time goes, by stage (sums across hosts; concurrent so they
    # overlap — read the RATIO, not the absolute). `connection-overhead` = total
    # host-work minus the three RPC stages = authenticated connect + teardown +
    # event-loop scheduling. If overhead dominates → the bottleneck is the
    # connection layer (setup/teardown — where the abort/leak lived), NOT the RPC
    # enumeration; if `shares` (or `samr`) dominates → that stage is the cost.
    stage_sum = timing.negotiate + timing.samr + timing.shares + timing.registry
    durations = timing.per_host_durations
    if durations:
        wall_sum = sum(durations)
        overhead = max(0.0, wall_sum - stage_sum)
        lines.append(
            "collector-timing stage time (host-work sums): "
            f"negotiate={timing.negotiate:.0f}s samr={timing.samr:.0f}s "
            f"shares={timing.shares:.0f}s registry={timing.registry:.0f}s "
            f"· connection-overhead≈{overhead:.0f}s "
            f"· total host-work={wall_sum:.0f}s"
        )
    else:
        lines.append(
            "collector-timing stage time (host-work sums): "
            f"negotiate={timing.negotiate:.0f}s samr={timing.samr:.0f}s "
            f"shares={timing.shares:.0f}s registry={timing.registry:.0f}s "
            f"· stage-sum={stage_sum:.0f}s"
        )
    # Per-stage outcomes (live-connection hosts only). `denied` = permission
    # (normal, nothing to fix); `abort` = connection dropped (the recoverable
    # case — decides whether a shares reconnect-retry is worth adding).
    for _stage in ("sessions", "localadmins", "shares"):
        _counts = timing.stage_outcomes.get(_stage) or {}
        if _counts:
            _line = ", ".join(f"{k}={v}" for k, v in sorted(_counts.items()))
            lines.append(f"collector-timing stage {_stage}: {_line}")
    return lines


def _log_host_phase_stats(timing: HostPhaseTiming, total_hosts: int) -> None:
    """Emit the measured per-host duration distribution + outcome histogram.

    This is the data that answers 'where does the SMB-collection time actually
    go' — p50/p95/max wall-clock per host, the single-bucket outcome counts, and
    the slowest durations (no host labels: keeps the line free of sensitive
    hostnames/IPs while still revealing the tail shape).
    """
    durations = timing.per_host_durations
    if not durations:
        return
    hist = ", ".join(f"{k}={v}" for k, v in sorted(timing.outcome_counts.items()))
    print_info_debug(
        f"collector-timing host-phase: {len(durations)}/{total_hosts} hosts · "
        f"per-host wall-clock p50={_percentile(durations, 50):.1f}s "
        f"p95={_percentile(durations, 95):.1f}s max={max(durations):.1f}s · "
        f"budget_timeouts={timing.host_budget_timeouts} · outcomes: {hist or 'none'}"
    )
    slowest = sorted(durations, reverse=True)[:10]
    if slowest:
        print_info_debug(
            "collector-timing slowest per-host durations (s): "
            + ", ".join(f"{d:.0f}" for d in slowest)
        )
    for _line in _format_stage_breakdown_lines(timing):
        print_info_debug(_line)


async def _do_negotiate(
    target_ip: str,
    smb_cfg: SMBCollectorConfig,
    out: HostCollectionResult,
    timing: HostPhaseTiming,
) -> None:
    from adscan_internal.services.collector.smb_collector import negotiate_only

    t = time.monotonic()
    try:
        props = await negotiate_only(target_ip, smb_cfg.port, smb_cfg.per_host_timeout)
        if props:
            out.smb_props.update(props)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.errors["negotiate"] = f"{type(exc).__name__}: {exc}"
    finally:
        timing.negotiate += time.monotonic() - t


async def _do_samr(
    machine: Any,
    per_host_timeout: int,
    out: HostCollectionResult,
    timing: HostPhaseTiming,
    self_user: str | None = None,
    target_ip: str | None = None,
    enum_timeout: int | None = None,
) -> None:
    """Collect SRVSVC sessions + SAMR BUILTIN local-group members for one host.

    The two stages use INDEPENDENT DCE-RPC pipes (SRVSVC vs SAMR), but they are
    awaited SEQUENTIALLY over the ONE authenticated SMB2 connection — NOT
    concurrently. aiosmb's ``SMBConnection`` is not concurrency-safe across pipes:
    its ``SequenceWindow`` / SMB2 credit accounting is mutated on both send and
    receive and its ``OutstandingResponses`` dicts are shared, so two independent
    send→recv loops over one connection desync the credit window, the server RSTs
    the TCP connection, and every later RPC on that ``machine`` — including the
    reused-connection share stage — fails with ``CONNECTION_ABORTED``. This was
    reproduced live against GOAD (regression from commit ``dedfe333`` / "Lever A",
    which ran the two stages under ``asyncio.gather``); a send-serialization lock,
    even process-global, did NOT fix it (the race is on the receive-side credit
    bookkeeping). Sequential is the proven-clean end state — one authenticated
    connection per host (one AS-REQ / one bind: the lockout / scale posture is
    preserved) and identical edges are emitted. Do NOT reintroduce concurrent
    multi-pipe RPC over a single connection; if per-host scale ever demands it, the
    robust route is one connection per concurrent pipe. Locked by
    ``tests/unit/vendor/test_aiosmb_single_connection_concurrency.py``.

    ``enum_timeout`` (Lever C) is the RTT-adaptive per-op budget; it falls back to
    ``per_host_timeout`` when not provided (unknown/slow env → generous default).
    """
    from adscan_internal.services.collector.smb_collector import (
        collect_builtin_group_members,
        collect_sessions,
    )

    timeout = enum_timeout if enum_timeout is not None else per_host_timeout

    async def _collect_sessions_stage() -> None:
        try:
            sessions, sess_err = await asyncio.wait_for(
                collect_sessions(machine, self_user=self_user, target_ip=target_ip),
                timeout=timeout,
            )
            out.session_usernames = sessions
            if sess_err:
                # Failure the collector handled gracefully (denial / connection
                # drop). Record it so the per-stage outcome telemetry is accurate
                # — without it, a swallowed abort would miscount as "ok".
                out.errors["sessions"] = sess_err
        except asyncio.TimeoutError:
            out.errors["sessions"] = "timeout"
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            out.errors["sessions"] = f"{type(exc).__name__}: {exc}"

    async def _collect_builtin_stage() -> None:
        try:
            builtin_groups, builtin_err = await asyncio.wait_for(
                collect_builtin_group_members(machine), timeout=timeout
            )
            out.builtin_groups = builtin_groups
            if builtin_err:
                out.errors["builtin_groups"] = builtin_err
        except asyncio.TimeoutError:
            out.errors["builtin_groups"] = "timeout"
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            out.errors["builtin_groups"] = f"{type(exc).__name__}: {exc}"

    t = time.monotonic()
    try:
        # SEQUENTIAL over the one connection — never asyncio.gather (see docstring:
        # concurrent multi-pipe RPC over a single aiosmb connection RSTs the socket).
        await _collect_sessions_stage()
        await _collect_builtin_stage()
    finally:
        timing.samr += time.monotonic() - t


# ---------------------------------------------------------------------------
# Registry hardening stage (admin-gated remote-registry read over \winreg)
# ---------------------------------------------------------------------------
#
# HKLM registry values that record host-local credential-protection posture. Each
# is read over the SAME authenticated SMB connection via the native aiosmb
# ``\winreg`` DCE-RPC pipe (``RRPRPC.from_smbconnection``), AFTER the SAMR/SRVSVC
# stages and SEQUENTIALLY (never gathered — one op in flight per connection).
#
# The read is ADMIN-GATED: the RemoteRegistry pipe and these HKLM keys require
# local administrator on the target, so the stage first proves the SSOT admin
# signal (an ADMIN$ tree-connect, the same probe the privilege sweep uses) and
# short-circuits at ~zero cost on a non-admin host.
#
# Each raw read produces one of three states, persisted per-key onto the Computer
# node's properties so the audit analyzer can derive both the weakness AND (for a
# follow-up positive-evidence emit) the observed-good state:
#   * ``present`` — value read; the decoded int is stored under ``<prop_key>``.
#   * ``absent``  — the value does not exist (ERROR_FILE_NOT_FOUND); some findings
#                   treat absence as insecure (RunAsPPL / NoLmHash), others as
#                   secure (WDigest UseLogonCredential).
#   * ``error``   — open/query failed for any other reason (NOT admin's fault of
#                   the value): the key is NOT_ASSESSED (never green, never a
#                   false weakness).
# The ``<prop_key>_state`` companion carries which of the three it was.
_REG_HKLM_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
_REG_HKLM_WDIGEST = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
_REG_HKLM_MSV1_0 = r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
#: Where Group Policy writes the Credential Guard setting. The direct setting
#: is ``LsaCfgFlags`` under ``_REG_HKLM_LSA``. Both are CONFIGURATION: whether
#: Credential Guard is running needs WMI ``Win32_DeviceGuard``, which this stage
#: deliberately does not query (see adscan_core.reporting.endpoint_capability).
_REG_HKLM_DEVICEGUARD_POLICY = r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"

#: Registry-read spec: (property_key, subkey_path, value_name). The property_key
#: is the ``smb_props`` namespace the Computer node carries into the audit stage.
_REGISTRY_READS: tuple[tuple[str, str, str], ...] = (
    ("reg_lsa_runasppl", _REG_HKLM_LSA, "RunAsPPL"),
    ("reg_wdigest_uselogoncredential", _REG_HKLM_WDIGEST, "UseLogonCredential"),
    ("reg_lsa_nolmhash", _REG_HKLM_LSA, "NoLmHash"),
    ("reg_lsa_lmcompatibilitylevel", _REG_HKLM_LSA, "LmCompatibilityLevel"),
    ("reg_msv1_0_ntlmminclientsec", _REG_HKLM_MSV1_0, "NTLMMinClientSec"),
    ("reg_msv1_0_ntlmminserversec", _REG_HKLM_MSV1_0, "NTLMMinServerSec"),
    ("reg_lsa_allowcustomsspsaps", _REG_HKLM_LSA, "AllowCustomSSPsAPs"),
    # Credential Guard configuration, two more value reads on the same pipe.
    ("reg_lsa_lsacfgflags", _REG_HKLM_LSA, "LsaCfgFlags"),
    ("reg_deviceguard_policy_lsacfgflags", _REG_HKLM_DEVICEGUARD_POLICY, "LsaCfgFlags"),
)

#: The per-key read state written alongside each value (see the docstring above).
REG_STATE_PRESENT = "present"
REG_STATE_ABSENT = "absent"
REG_STATE_ERROR = "error"


#: The classifier lives in ``services/registry_read_state`` so the LSASS
#: fingerprint's ``RunAsPPL`` read and this stage share one definition of
#: "absent" versus "failed".
_reg_value_absent = registry_value_absent


async def _do_registry(
    machine: Any,
    target_ip: str,
    host_label: str,
    per_host_timeout: int,
    out: HostCollectionResult,
    timing: HostPhaseTiming,
    enum_timeout: int | None = None,
    smb_config: Any = None,
) -> None:
    """Admin-gated read of the host-local credential-protection registry values.

    Runs AFTER the SAMR/SRVSVC stages, over the SAME authenticated ``machine``
    connection, and STRICTLY SEQUENTIALLY — the ``\\winreg`` pipe is opened and
    every value read one-op-in-flight (never ``asyncio.gather``, per the
    single-connection multi-pipe limitation documented on ``_do_samr``).

    Best-effort throughout: a failed admin probe, a ``\\winreg`` open failure, or a
    per-value read error never raises and never aborts host collection; the stage
    simply records what it could observe. Concurrency across hosts is provided by
    the caller's per-host semaphore, exactly as for SAMR/SRVSVC.

    ``smb_config`` (optional) is the :class:`SMBConfig` for THIS host, forwarded
    to the defensive-posture-inventory sub-stage (see
    ``_do_endpoint_protection_inventory``). When ``None`` (e.g. a caller that
    predates this parameter), the sub-stage is skipped — byte-for-byte the
    registry-only legacy behaviour.
    """
    timeout = enum_timeout if enum_timeout is not None else per_host_timeout
    t = time.monotonic()
    try:
        conn = getattr(machine, "connection", None)
        if conn is None:
            out.errors["registry"] = "no_connection"
            return

        # SSOT admin gate — an ADMIN$ tree-connect (the same signal the SMB
        # privilege sweep uses). RemoteRegistry + these HKLM keys are
        # admin-only, so a non-admin session short-circuits here at ~zero cost.
        try:
            unc = f"\\\\{host_label}\\ADMIN$"
            tree, tc_err = await asyncio.wait_for(conn.tree_connect(unc), timeout=timeout)
        except asyncio.TimeoutError:
            out.errors["registry"] = "admin_probe_timeout"
            return
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            out.errors["registry"] = f"admin_probe:{type(exc).__name__}: {exc}"
            return
        if tc_err is not None or tree is None:
            # Not a local admin here — expected on most hosts; not a failure.
            out.smb_props["reg_admin_gate"] = False
            print_info_debug(
                f"[host-collector] registry stage skipped on {target_ip}: "
                "not a local admin (ADMIN$ denied) — expected, no findings."
            )
            return
        out.smb_props["reg_admin_gate"] = True

        # Open the \winreg pipe on the SAME connection (Kerberos-native, reuses
        # the SMB gssapi context) and read every value sequentially.
        await _read_registry_values(conn, target_ip, out, timeout)

        # Defensive-posture inventory (endpoint protection products) — admin-gated
        # on the SAME ADMIN$ proof as the registry reads above, run AFTER them so
        # the registry pipe is fully closed first (it opens its OWN fresh SMB
        # sessions, never the shared ``machine``/``conn`` — see the docstring on
        # ``_do_endpoint_protection_inventory``).
        if smb_config is not None:
            await _do_endpoint_protection_inventory(
                smb_config, target_ip, out, timeout
            )
    except asyncio.TimeoutError:
        out.errors["registry"] = "timeout"
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.errors["registry"] = f"{type(exc).__name__}: {exc}"
    finally:
        timing.registry += time.monotonic() - t


async def _do_endpoint_protection_inventory(
    smb_config: Any,
    target_ip: str,
    out: HostCollectionResult,
    timeout: int,
) -> None:
    """Record installed AV/EDR products on this host as a DEFENSIVE-POSTURE fact.

    This is inventory, not an attack: it reuses the existing
    :class:`HostFingerprintService` (LSARPC / service-registry / IPC$ pipe
    detection, already used by the remote-exec cascade and dump orchestrators)
    to record which endpoint-protection products are present, so the compliance
    deliverable can evidence anti-malware controls (ISO A.8.7, PCI Req 5,
    DORA art. 10) with an OBSERVED fact rather than silence.

    Gated on ``reg_admin_gate`` having already been proven ``True`` by the
    caller — the fingerprint probes (LSARPC lookups, service-registry reads,
    IPC$ pipe enumeration) work for any authenticated user, but the RTP toggle
    read needs RemoteRegistry, and restricting this stage to admin-proven hosts
    keeps its cost bounded and its semantics symmetric with the registry stage
    it rides alongside.

    ``HostFingerprintService.fingerprint()`` opens its OWN fresh, isolated SMB
    sessions per probe (never the shared ``machine``/``conn`` used by the
    registry reads) — so running it here does not violate the
    single-connection-no-concurrent-pipes rule: it is separate connections,
    not concurrent operations on the connection already in use.

    Best-effort: any failure (import, connect, probe) leaves
    ``endpoint_posture_assessed`` unset so the analyzer treats the host as
    NOT_ASSESSED rather than manufacturing a false "no protection" signal.
    """
    try:
        from adscan_internal.services.host_intelligence.fingerprint_service import (
            HostFingerprintService,
        )

        fp = await asyncio.wait_for(
            HostFingerprintService().fingerprint(smb_config), timeout=timeout * 4
        )
        if fp.error:
            print_info_debug(
                f"[host-collector] endpoint-protection inventory on {target_ip} "
                f"errored: {fp.error} — leaving endpoint_posture_assessed unset."
            )
            return
        detected = fp.detected_products
        # ``active`` is OBSERVED active only. A product whose real-time
        # protection state could not be read carries ``activity_unconfirmed``
        # instead, so reporting never reads an assumed "on" as protection.
        out.smb_props["endpoint_products"] = [
            {
                "name": p.name,
                "category": p.category,
                "active": p.observed_active,
                "activity_unconfirmed": p.activity_unconfirmed,
            }
            for p in detected
        ]
        out.smb_props["edr_active"] = any(
            p.category == "edr" and p.observed_active for p in detected
        )
        out.smb_props["av_active"] = any(
            p.category == "av" and p.observed_active for p in detected
        )
        out.smb_props["endpoint_posture_assessed"] = True
        print_info_debug(
            f"[host-collector] endpoint-protection inventory on {target_ip}: "
            f"{len(detected)} product(s) detected "
            f"(edr_active={out.smb_props['edr_active']}, "
            f"av_active={out.smb_props['av_active']})"
        )
    except asyncio.TimeoutError:
        print_info_debug(
            f"[host-collector] endpoint-protection inventory on {target_ip} timed out"
        )
    except Exception as exc:  # noqa: BLE001 — best-effort inventory, never aborts collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[host-collector] endpoint-protection inventory on {target_ip} failed: {exc}"
        )


async def _read_registry_values(
    conn: Any,
    target_ip: str,
    out: HostCollectionResult,
    timeout: int,
) -> None:
    """Open ``\\winreg`` and read every value in ``_REGISTRY_READS`` sequentially.

    The registry-service class is imported from the native aiosmb stack. On a
    failed pipe open every key is left as its default (absent → NOT_ASSESSED via
    the analyzer), so the finding logic never manufactures a false weakness from a
    connection problem.
    """
    from aiosmb.dcerpc.v5.interfaces.remoteregistry import HKEY, RRPRPC

    rrp_service, open_err = await asyncio.wait_for(
        RRPRPC.from_smbconnection(conn), timeout=timeout
    )
    if open_err is not None or rrp_service is None:
        # \winreg not reachable (RemoteRegistry service disabled / stopped). Admin
        # was proven, but the values could not be assessed — leave them unset.
        out.errors["registry"] = f"winreg_open:{open_err}"
        print_info_debug(
            f"[host-collector] registry stage on {target_ip}: \\winreg open failed "
            f"({open_err}) — RemoteRegistry likely disabled; values NOT_ASSESSED."
        )
        return
    try:
        for prop_key, subkey_path, value_name in _REGISTRY_READS:
            await _read_one_registry_value(
                rrp_service, HKEY, prop_key, subkey_path, value_name, out, timeout
            )
    finally:
        try:
            await asyncio.wait_for(rrp_service.close(), timeout=timeout)
        except Exception:  # noqa: BLE001 — best-effort close; connection discarded regardless
            pass


async def _read_one_registry_value(
    rrp_service: Any,
    hkey_enum: Any,
    prop_key: str,
    subkey_path: str,
    value_name: str,
    out: HostCollectionResult,
    timeout: int,
) -> None:
    """Read a single HKLM value; store ``<prop_key>`` + ``<prop_key>_state``.

    Best-effort per key (a failure on one value never blocks the others). The
    subkey handle is opened and closed per read so one denied/absent key cannot
    strand a handle. Kept SEQUENTIAL over the one connection.
    """
    key_handle = None
    try:
        key_handle, open_err = await asyncio.wait_for(
            rrp_service.OpenKey(hkey_enum.LOCAL_MACHINE, subkey_path), timeout=timeout
        )
        if open_err is not None or key_handle is None:
            # The whole subkey is missing → the value is absent by extension.
            if _reg_value_absent(open_err):
                out.smb_props[f"{prop_key}_state"] = REG_STATE_ABSENT
            else:
                out.smb_props[f"{prop_key}_state"] = REG_STATE_ERROR
            return

        _val_type, value, q_err = await asyncio.wait_for(
            rrp_service.QueryValue(key_handle, value_name), timeout=timeout
        )
        if q_err is not None:
            if _reg_value_absent(q_err):
                out.smb_props[f"{prop_key}_state"] = REG_STATE_ABSENT
            else:
                out.smb_props[f"{prop_key}_state"] = REG_STATE_ERROR
            return

        out.smb_props[f"{prop_key}_state"] = REG_STATE_PRESENT
        # QueryValue returns the decoded value (unpack_vals=True): an int for
        # DWORD. Store the int when possible; fall back to the raw value.
        try:
            out.smb_props[prop_key] = int(value)
        except (TypeError, ValueError):
            out.smb_props[prop_key] = value
    except asyncio.TimeoutError:
        out.smb_props[f"{prop_key}_state"] = REG_STATE_ERROR
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.smb_props[f"{prop_key}_state"] = REG_STATE_ERROR
    finally:
        if key_handle is not None:
            try:
                await asyncio.wait_for(
                    rrp_service.CloseKey(key_handle), timeout=timeout
                )
            except Exception:  # noqa: BLE001 — best-effort handle close
                pass


async def _do_shares(
    machine: Any,
    target_ip: str,
    share_cfg: ShareCollectorConfig,
    per_host_timeout: int,
    out: HostCollectionResult,
    timing: HostPhaseTiming,
) -> None:
    from adscan_internal.services.collector.share_collector import (
        collect_shares_for_host,
    )

    t = time.monotonic()
    try:
        shares, shares_err = await asyncio.wait_for(
            collect_shares_for_host(machine, share_cfg, target_ip),
            timeout=per_host_timeout * 2,
        )
        out.shares = shares
        if shares_err:
            # Failure the share collector handled gracefully (e.g. a connection
            # abort, or level-1 also denied). Record it so the per-stage outcome
            # telemetry distinguishes denied vs abort — the exact signal that
            # decides whether a shares reconnect-retry is worth adding.
            out.errors["shares"] = shares_err
    except asyncio.TimeoutError:
        out.errors["shares"] = "timeout"
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.errors["shares"] = f"{type(exc).__name__}: {exc}"
    finally:
        timing.shares += time.monotonic() - t


async def _bounded_teardown(machine_cm: Any, target_ip: str) -> None:
    """Close an SMB connection context manager under a HARD wall-clock bound.

    ``machine_cm.__aexit__`` runs inside the worker's semaphore slot but outside the
    per-host budget ``wait_for``; a host that wedges the teardown ``await`` (a
    half-open socket, a re-parked cancel that the vendor's inner ``wait_for(terminate,
    5)`` / ``wait_for(disconnect, 1)`` do not cover) would otherwise hold the slot
    forever with ``budget_timeouts`` never advancing — the exact large-estate freeze.
    This wraps the teardown in ``asyncio.wait_for(_HOST_TEARDOWN_TIMEOUT_DEFAULT)`` so
    the slot is guaranteed to free; a timed-out teardown is logged with a bracket-free,
    countable ``collector-timing teardown-timeout`` marker and swallowed (best-effort
    cleanup must never propagate). All other exceptions are swallowed too — teardown of
    a dead host commonly errors, and the connection is being discarded regardless.
    """
    teardown_budget = _pacing()["teardown_timeout_s"]
    try:
        await asyncio.wait_for(
            machine_cm.__aexit__(None, None, None),  # pylint: disable=no-member
            timeout=teardown_budget,
        )
    except asyncio.TimeoutError:
        # A wedged teardown — name it so it is countable in a recording, then move on.
        # The slot MUST free; the connection is abandoned (the sweep is read-only work,
        # so a leaked half-open socket is far cheaper than a held worker slot).
        print_info_debug(
            f"collector-timing teardown-timeout host={target_ip} "
            f"budget={teardown_budget}s"
        )
    except Exception:  # noqa: BLE001 — best-effort cleanup; a dead host often errors on close
        pass


async def _do_shares_with_retry(
    machine: Any,
    smb_config: Any,
    target_ip: str,
    share_cfg: ShareCollectorConfig,
    per_host_timeout: int,
    connect_timeout: int,
    out: HostCollectionResult,
    timing: HostPhaseTiming,
) -> None:
    """Run the share stage; on a connection ABORT retry ONCE on a fresh connection.

    Defense in depth (independent of the sequential-SAMR root-cause fix): the
    share inventory is the highest-value output of the SMB sweep and must not be
    silently zeroed by ANY mid-RPC connection drop — a slow host, a server
    idle-close, a VPN blip, or the abort class this file's ``_do_samr`` docstring
    describes. When the first attempt (over the reused ``machine``) records an
    ``abort``-classified share error — and ONLY ``abort``, never ``denied`` or
    ``timeout`` — open ONE fresh ``smb_machine_with_fallback`` connection and
    re-run the share collection exactly once. Bounded + abort-only: a healthy host
    pays zero extra auth, and a locked-out / permission-denied host is never
    re-sprayed (respects the domain-lockout constraint). Proven to recover live
    against GOAD (fresh 2nd connection → shares enumerate cleanly).
    """
    await _do_shares(machine, target_ip, share_cfg, per_host_timeout, out, timing)
    if _classify_stage_error(out.errors.get("shares")) != "abort":
        return

    # Abort-only, single fresh-connection retry. Preserve the original abort
    # marker so a retry that also fails still records the share stage as aborted
    # (never silently "ok") for the per-stage outcome telemetry + notification.
    original_err = out.errors.get("shares")
    out.errors.pop("shares", None)
    print_info_debug(
        f"[host-collector] share stage aborted on {target_ip}; retrying once on a "
        "fresh SMB connection (bounded, abort-only)."
    )

    from adscan_internal.services.smb_transport import smb_machine_with_fallback

    t = time.monotonic()
    try:
        machine_cm = smb_machine_with_fallback(smb_config)
        fresh_machine = await asyncio.wait_for(
            machine_cm.__aenter__(),  # pylint: disable=no-member
            timeout=connect_timeout,
        )
        try:
            await _do_shares(
                fresh_machine, target_ip, share_cfg, per_host_timeout, out, timing
            )
        finally:
            # Hard-bound teardown so a wedged host cannot hold the worker slot.
            await _bounded_teardown(machine_cm, target_ip)
    except Exception as exc:  # noqa: BLE001 — retry is best-effort; keep the abort recorded
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.errors["shares"] = original_err
    finally:
        timing.shares += time.monotonic() - t


async def collect_one_host(
    target_ip: str,
    target_hostname: str | None,
    config: HostCollectorConfig,
    timing: HostPhaseTiming,
    rtt_ms: float | None = None,
    stage_report: "Callable[[str], None] | None" = None,
) -> HostCollectionResult:
    """Run negotiate + SAMR + SRVSVC against a single host on ONE SMB session.

    ``rtt_ms`` is the 445-gate TCP-connect RTT for this host (``None`` when the
    gate did not measure it). It feeds Lever C's RTT-adaptive enum timeout so a
    proven-fast host that filters the IPC$ pipes stops burning the full
    ``per_host_timeout`` of dead-wait per SAMR stage; slow/unknown-RTT hosts keep
    the generous ``per_host_timeout`` unchanged.

    ``stage_report`` (DIAGNOSTIC, optional) is the stall watchdog's per-host stage
    hook: called with the coroutine this host is ABOUT to enter
    (``negotiate``/``connect``/``samr``/``shares``) so the watchdog can name the
    parked ``await`` if the sweep stalls. None (default) is a no-op — pure-service
    / lab callers pay nothing.
    """
    from adscan_internal.services.smb_transport import (
        SMBAccessDeniedError,
        SMBAuthError,
        SMBConfig,
        SMBConnectionError,
        smb_machine_with_fallback,
    )

    def _stage(name: str) -> None:
        if stage_report is not None:
            stage_report(name)

    out = HostCollectionResult()
    runtime = active_runtime()

    async def _paced(stage: str) -> bool:
        """Pace the next SEQUENTIAL stage on this host; False if the safeguard paused it."""
        if await runtime.before_op(target_ip):
            return True
        out.errors.setdefault(
            "paused",
            f"paused_by_safeguard: {target_ip} stopped responding earlier in the "
            f"assessment; '{stage}' and later stages were not run",
        )
        return False

    if not await _paced("negotiate"):
        return out
    _stage("negotiate")
    await _do_negotiate(target_ip, config.smb, out, timing)

    smb_config = SMBConfig(
        target_ip=target_ip,
        target_hostname=target_hostname,
        domain=config.smb.domain,
        auth_domain=config.smb.auth_domain,
        username=config.smb.username,
        password=config.smb.password,
        nt_hash=config.smb.nt_hash,
        aes_key=config.smb.aes_key,
        ccache_path=config.smb.ccache_path,
        use_kerberos=config.smb.use_kerberos,
        kdc_ip=config.smb.kdc_ip or config.smb.dc_address,
        port=config.smb.port,
        timeout=config.per_host_timeout,
        posture_sink=config.smb.posture_sink,
        posture_snapshot=config.smb.posture_snapshot,
    )

    try:
        # Hard-bound the authenticated connect. ``smb_machine_with_fallback``
        # enters via __aenter__ (Kerberos getST + negotiate + session-setup, plus
        # the NTLM fallback) and is the ONLY step not already wrapped in a hard
        # ``wait_for`` — it rides the transport's soft ``timeout=`` per internal
        # op, so a TCP-open-but-SMB-stalled host can burn ~2-3× per_host_timeout
        # (~53s observed) before failing. wait_for caps it at ``connect_timeout``;
        # the resulting TimeoutError is recorded as a connect failure by the
        # handler below, freeing the worker slot fast. The post-connect RPC stages
        # keep their own per-op bounds. (Cancelling a hung connect is safe — the
        # vendor aiosmb fix cancels the keepalive/incoming tasks on teardown, so
        # no task leak; confirmed in-flight 0 at scale.)
        machine_cm = smb_machine_with_fallback(smb_config)
        # smb_machine_with_fallback is an @asynccontextmanager; pylint can't infer
        # __aenter__/__aexit__ through the decorator (false-positive no-member).
        # `connect` is the stage the stall investigation suspects is stuck (the
        # wait_for that times out but may not cancel the native connect coroutine).
        if not await _paced("connect"):
            return out
        _stage("connect")
        connect_started = time.monotonic()
        try:
            machine = await asyncio.wait_for(
                machine_cm.__aenter__(),  # pylint: disable=no-member
                timeout=config.connect_timeout,
            )
        except BaseException as connect_exc:
            runtime.record_exception(target_ip, connect_exc)
            raise
        runtime.record(target_ip, Outcome.OK, time.monotonic() - connect_started)
        try:
            if config.collect_samr and await _paced("samr"):
                _stage("samr")
                await _do_samr(
                    machine,
                    config.per_host_timeout,
                    out,
                    timing,
                    self_user=config.smb.username,
                    target_ip=target_ip,
                    enum_timeout=_adaptive_enum_timeout(rtt_ms, config.per_host_timeout),
                )
            if config.collect_shares and await _paced("shares"):
                _stage("shares")
                await _do_shares_with_retry(
                    machine,
                    smb_config,
                    target_ip,
                    config.share,
                    config.per_host_timeout,
                    config.connect_timeout,
                    out,
                    timing,
                )
            if config.collect_registry and await _paced("registry"):
                # Admin-gated HKLM credential-protection reads over \winreg — LAST
                # stage on the shared connection, run SEQUENTIALLY after shares
                # (one op in flight per connection; never gathered).
                _stage("registry")
                await _do_registry(
                    machine,
                    target_ip,
                    target_hostname or target_ip,
                    config.per_host_timeout,
                    out,
                    timing,
                    enum_timeout=_adaptive_enum_timeout(rtt_ms, config.per_host_timeout),
                    smb_config=smb_config,
                )
        finally:
            # Hard-bound teardown so a wedged host cannot hold the worker slot with
            # the per-host budget already satisfied (the ``budget_timeouts=0`` freeze).
            await _bounded_teardown(machine_cm, target_ip)
    except SMBAuthError as exc:
        out.errors["auth"] = f"{type(exc).__name__}: {exc}"
        if "AP_REP" in str(exc) or "asn1_structs" in str(exc):
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            # NOT a parser bug: a Kerberos AP/KDC rejection — typically a stale-DNS
            # wrong-host SPN (the IP's live host differs from the targeted name).
            # The transport SPN retry + the dedupe gate normally heal this; if it
            # still surfaces here, no live FQDN candidate resolved for the IP.
            print_info_debug(
                f"[host-collector] Kerberos AP/KDC rejection on {target_ip} "
                "(likely stale-DNS wrong-host SPN; no live candidate resolved). "
                "See the duplicate_dns_fqdn hygiene finding."
            )
    except SMBAccessDeniedError as exc:
        out.errors["auth"] = f"access_denied: {exc}"
    except asyncio.TimeoutError:
        # Only the authenticated-connect wait_for can surface a TimeoutError here
        # — the RPC stages catch their own. Distinct, greppable message so a
        # bounded connect-stall is visible in the collector-timing telemetry
        # (separate from a fast RST connect refusal).
        out.errors["connect"] = (
            f"connect_timeout: SMB authenticated session exceeded "
            f"{config.connect_timeout}s (host reachable on 445 but the SMB "
            f"connect stalled — bounded to free the worker slot)"
        )
    except SMBConnectionError as exc:
        out.errors["connect"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        out.errors["unexpected"] = f"{type(exc).__name__}: {exc}"

    return out


def _build_sid_to_node(result: CollectionResult) -> dict[str, Any]:
    sid_to_node: dict[str, Any] = {}
    for node in result.nodes.values():
        oid = str(node.object_id or "").strip().upper()
        if oid:
            sid_to_node[oid] = node
    return sid_to_node


def _build_member_of_closure(
    result: CollectionResult,
    *,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, frozenset[str]]:
    """Build SID → transitive-group-SID closure from MemberOf edges.

    Used by the NTFS effective-access verification to expand each principal's
    group set before evaluating it against the share/NTFS security descriptors.
    The MemberOf edges (including the virtual well-known ones injected by
    ``well_known_sids.py``) are already present in ``result.edges`` by the time
    the host phase runs.

    ``should_stop`` is passed to :func:`build_sid_group_closure` (the sweep's
    memory guard); a stop raises ``ClosureBuildStopped``.
    """
    member_of_pairs = [
        (edge.source_object_id, edge.target_object_id)
        for edge in result.edges
        if edge.relation == "MemberOf"
    ]
    return build_sid_group_closure(member_of_pairs, should_stop=should_stop)


def _share_access_candidates(share: _ShareInfo) -> list[tuple[str, int, bool]]:
    """Principals to grade on one share: ``(sid, raw_mask, named_only_by_ntfs)``.

    The share's own ACEs always. When BOTH layers were read, also every
    principal the folder's NTFS DACL names and the share ACL does not: effective
    access is share ∩ NTFS, so the population that can actually read is often
    named only by the folder (a default NETLOGON grants Everyone on the share and
    Authenticated Users on the folder; the intersection is Authenticated Users,
    which the share ACL never names). Those extra principals are emitted only
    with their computed intersection.
    """
    rows: list[tuple[str, int, bool]] = [
        (str(sid), int(mask or 0), False) for sid, mask in share.aces
    ]
    if not (share.share_sd_bytes and share.ntfs_sd_bytes):
        return rows
    seen = {str(sid).strip().upper() for sid, _mask, _ntfs in rows}
    for sid, mask in share.ntfs_read_set or parse_sd_aces(share.ntfs_sd_bytes):
        sid_u = str(sid).strip().upper()
        if not sid_u or sid_u in seen:
            continue
        seen.add(sid_u)
        rows.append((sid_u, int(mask or 0), True))
    return rows


def _resolve_share_verification(
    share: _ShareInfo,
    *,
    sid_upper: str,
    principal_kind: str,
    group_closure: dict[str, frozenset[str]],
) -> tuple[str, int | None, int | None, int | None]:
    """Decide the verification tier + access masks for one (principal, share).

    Conservative by construction: only upgrades to ``ntfs_computed`` when BOTH
    SDs were read AND the principal's group closure is confident AND the winacl
    intersection actually produced a mask. Any uncertainty keeps the
    ``share_acl_only`` tier with no effective mask (the raw share-ACL edge still
    exists — we never drop it).

    Returns ``(verification_tier, effective_mask, share_mask, ntfs_mask)`` where
    any of the masks may be ``None``. ``share_mask`` / ``ntfs_mask`` are the two
    operands the effective access was intersected from (``ntfs_computed`` only,
    so the view can render the share / NTFS / effective breakdown).

    A BROAD authentication SID (Authenticated Users / Everyone / Users / Domain
    Users) is graded exactly like any other principal: from its LITERAL ACE in
    the DACL(s). Its own grant is evaluable without enumerating its (uncountable)
    membership, so with both SDs readable it reaches ``ntfs_computed`` directly
    (``principal_is_per_principal_evaluable`` is True for it). The collector
    NEVER attributes a per-caller MxAc (MAXIMUM_ALLOWED) mask to a broad group:
    MxAc reports the scanning token's WHOLE-TOKEN maximum, so under a privileged
    refresh (a Domain Admin) it over-reports Full Control via Domain Admins onto
    the Authenticated Users ACE — the false "every domain user has Full Control
    to SYSVOL". See CLAUDE.md "Who can ACCESS a share".
    """
    eval_possible = bool(share.ntfs_sd_bytes) and principal_is_per_principal_evaluable(
        sid_upper, group_closure, principal_kind=principal_kind
    )
    tier = decide_verification_tier(
        share_sd_readable=bool(share.share_sd_bytes),
        ntfs_sd_readable=bool(share.ntfs_sd_bytes),
        per_principal_eval_possible=eval_possible,
    )
    if tier != VERIFICATION_NTFS_COMPUTED:
        # A single-layer lead (NTFS unreadable, or only one layer read): the
        # edge kind falls back to the principal's RAW direct ACE from the layer
        # that WAS read — an honest upper bound, never a per-caller MxAc mask.
        # ``share_acl_only`` when the share's permissions were read,
        # ``folder_acl_only`` when only the root folder's NTFS DACL was (level
        # 502 refused) — the tier names the layer actually read. A later
        # privileged collection that reads BOTH layers reconciles it up to
        # ``ntfs_computed`` (graph_build/passes/shares.py).
        return tier, None, None, None

    group_sids = list(group_closure.get(sid_upper, frozenset()))
    masks = compute_effective_file_masks(
        share.share_sd_bytes,
        share.ntfs_sd_bytes,
        principal_sid=sid_upper,
        group_sids=group_sids,
    )
    if masks is None:
        # Intersection failed (parse error, evaluator unavailable). Stay
        # conservative — the raw share-ACL edge remains, only the tag downgrades.
        return VERIFICATION_SHARE_ACL_ONLY, None, None, None
    share_mask, ntfs_mask, effective = masks
    return VERIFICATION_NTFS_COMPUTED, int(effective), int(share_mask), int(ntfs_mask)


def _merge_host_into_graph(
    node: Any,
    host_data: HostCollectionResult,
    sid_to_node: dict[str, Any],
    samaccount_to_node: dict[str, Any],
    result: CollectionResult,
    group_closure: dict[str, frozenset[str]] | None = None,
) -> tuple[int, int, int, dict[str, int]]:
    """Merge per-host raw data into the CollectionResult.

    Returns (n_has_session, n_admin_to_like, n_share_edges, sd_source_counts).
    """
    group_closure = group_closure or {}
    for k, v in host_data.smb_props.items():
        node.properties[k] = v

    computer_oid = str(node.object_id or "").strip().upper()
    n_session = 0
    n_admin = 0
    n_share = 0
    sd_source_counts: dict[str, int] = {}

    # HasSession edges — O(1) lookup via pre-built samaccount_to_node index
    for username, _ip in host_data.session_usernames:
        uname_lower = username.lower()
        matched_user = samaccount_to_node.get(uname_lower) or samaccount_to_node.get(
            uname_lower.split("@")[0]
        )
        if matched_user is None:
            continue
        result.add_edge(
            CollectorEdge(
                source_object_id=computer_oid,
                target_object_id=str(matched_user.object_id or "").upper(),
                relation="HasSession",
                source="smb",
                method="srvsvc",
            )
        )
        n_session += 1

    # AdminTo / CanRDP / CanPSRemote edges
    for relation, sids in host_data.builtin_groups.items():
        for sid_str in sids:
            member_oid = sid_to_object_id(sid_str)
            member_node = sid_to_node.get(member_oid)
            if member_node is None or member_node.kind not in (
                "User",
                "Group",
                "Computer",
            ):
                continue
            result.add_edge(
                CollectorEdge(
                    source_object_id=member_oid,
                    target_object_id=computer_oid,
                    relation=relation,
                    source="smb",
                    method="samr",
                )
            )
            n_admin += 1

    # Share edges + names.
    #
    # NTFS-aware verification: a share-ACL grant alone over-reports access. The
    # real access is share-ACL ∩ NTFS-folder-ACL. Each edge is tagged with a
    # verification tier AND, when the effective access is CONFIRMED, that
    # intersection drives the edge KIND (a confirmed read-only share never emits
    # a WriteShare — see the emission below):
    #   * ntfs_computed   — both SDs read + per-principal winacl intersection.
    #                       Effective mask drives the kind + stored in notes. A
    #                       broad auth SID (Authenticated Users / Everyone / …)
    #                       reaches this tier too: its ACE is literal in the DACL,
    #                       so it is intersected directly — never a per-caller
    #                       MxAc mask projected onto the group (that over-reports
    #                       under a privileged refresh; CLAUDE.md "Who can ACCESS
    #                       a share").
    #   * share_acl_only  — NTFS SD unreadable AND not confirmable for this
    #                       principal (e.g. Helpdesk). The RAW share-ACL edge is
    #                       PRESERVED as an unverified write lead (recall).
    #   * folder_acl_only — share SD not read (level 502 refused), only the root
    #                       folder's NTFS DACL: its ACE drives the kind and is
    #                       kept as an unverified lead, worded "folder-level".
    if host_data.shares:
        node.properties["smb_shares"] = [s.name for s in host_data.shares]
        for share in host_data.shares:
            sd_source_counts[share.sd_source] = (
                sd_source_counts.get(share.sd_source, 0) + 1
            )
            for sid_str, mask, ntfs_only in _share_access_candidates(share):
                sid_upper = sid_str.strip().upper()
                if sid_upper in NON_GRANTEE_SIDS:
                    # Creator Owner / Creator Group / Owner Rights are owner/creator
                    # ABSTRACTIONS, not principals you can authenticate as. Their ACE
                    # is an inheritance/owner template, never a usable folder-access
                    # grant — emitting an edge from them is a false capability (e.g.
                    # Creator Owner:Full on a read-only share → bogus WriteShare).
                    continue
                principal = sid_to_node.get(sid_upper)
                if principal is None or principal.kind not in (
                    "User",
                    "Group",
                    "Computer",
                ):
                    continue
                (
                    verification,
                    effective_mask,
                    share_level_mask,
                    ntfs_level_mask,
                ) = _resolve_share_verification(
                    share,
                    sid_upper=sid_upper,
                    principal_kind=principal.kind,
                    group_closure=group_closure,
                )
                # The CONFIRMED effective access (share ∩ NTFS) drives the edge
                # KIND when we have it: a share-ACL WRITE that the NTFS folder
                # (ntfs_computed) denies is emitted as ReadShare, never a false
                # WriteShare. When the effective access is NOT confirmable
                # (share_acl_only / folder_acl_only — only one layer readable, or
                # a principal whose group closure is not confident, e.g. a
                # Helpdesk grant we cannot evaluate), the RAW direct-ACE mask
                # from the layer that WAS read drives the kind so the unverified
                # lead is preserved (recall).
                # effective ⊆ raw (it is an intersection), so this only ever
                # downgrades/drops edges — never invents one.
                if ntfs_only and effective_mask is None:
                    # A principal named only by the folder's DACL is an edge only
                    # when both layers were intersected for it: its share-level
                    # grant was never read on its own, so a raw folder ACE is no
                    # lead for it.
                    continue
                kind_mask = effective_mask if effective_mask is not None else mask
                for relation in mask_to_edge_kinds(kind_mask):
                    notes: dict[str, Any] = {
                        "share_name": share.name,
                        "sd_source": share.sd_source,
                        "verification": verification,
                    }
                    if effective_mask is not None:
                        notes["effective_mask"] = effective_mask
                    # Component masks the effective access was intersected from
                    # (ntfs_computed only) so the share-exposure view can render
                    # the share / NTFS / effective breakdown. A single-layer lead
                    # carries only the operand it was read from, and the view
                    # words it from the tier (share_credential_verification).
                    if share_level_mask is not None:
                        notes["share_mask"] = share_level_mask
                    if ntfs_level_mask is not None:
                        notes["ntfs_mask"] = ntfs_level_mask
                    elif verification == VERIFICATION_FOLDER_ACL_ONLY:
                        # The lead came from the folder's own ACE for this
                        # principal: record it as the NTFS operand (the share
                        # operand stays absent, it was not read).
                        notes["ntfs_mask"] = int(mask)
                    result.add_edge(
                        CollectorEdge(
                            source_object_id=sid_upper,
                            target_object_id=computer_oid,
                            relation=relation,
                            source="smb",
                            method=f"share_acl:{share.name}",
                            notes=notes,
                        )
                    )
                    n_share += 1

    return n_session, n_admin, n_share, sd_source_counts


def _pick_live_node(ip_nodes: list[Any]) -> Any:
    """Return the LIVE node among several that resolve to one IP.

    Stale DNS / IP reuse can leave two enabled computer accounts pointing at one
    IP (e.g. a decommissioned HOST01 sharing the IP with the live HOST02). The
    live machine is the most-recently-authenticated one (highest
    lastLogonTimestamp). Prefer enabled nodes; fall back to the first when no
    liveness signal exists (the transport SPN retry then backstops correctness).
    """
    def _is_enabled(node: Any) -> bool:
        # enabled may live on the node field (production CollectorNode) or in
        # properties (some builders/tests); only an explicit False disables.
        val = getattr(node, "enabled", None)
        if val is None:
            val = (getattr(node, "properties", None) or {}).get("enabled")
        return val is not False

    enabled = [n for n in ip_nodes if _is_enabled(n)]
    pool = enabled or ip_nodes

    def _last_logon(node: Any) -> int:
        try:
            return int((getattr(node, "properties", None) or {}).get("lastlogon") or 0)
        except (TypeError, ValueError):
            return 0

    return max(pool, key=_last_logon)


#: ``smb_gate`` marker of a computer the engagement scope kept out of the sweep.
#: The node stays in the graph (mapped from directory data) with no SMB facts.
SMB_GATE_OUTSIDE_SCOPE = "not assessed: excluded from the engagement scope"


def _apply_engagement_scope(
    computers: list[Any],
    config: HostCollectorConfig,
    timing: HostPhaseTiming,
) -> list[Any]:
    """Drop the computers the engagement scope keeps out, before any probe.

    One call of the config's ``scope_partition`` for the whole sweep (constant
    work per host, no per-host rescan of the scope). A refused computer is
    marked on its node so the graph says why it carries no SMB facts, and is
    counted in ``timing.skipped_out_of_scope``. Without a partition (no session)
    the list is returned untouched.

    Not fail-open, unlike the reachability gate below: a partition that raises
    propagates, because an unknown verdict must contact nobody.
    """
    partition = getattr(config, "scope_partition", None)
    if partition is None:
        return computers
    allowed, refused = partition(list(computers))
    for node in refused:
        try:
            node.properties["smb_gate"] = SMB_GATE_OUTSIDE_SCOPE
        except Exception:  # noqa: BLE001 - a marker never decides the sweep
            pass
    timing.skipped_out_of_scope = len(refused)
    if refused:
        print_info_debug(
            f"[host-collector] engagement scope: {len(refused)} computer(s) left "
            f"out before the 445 gate; {len(allowed)} in scope"
        )
    return list(allowed)


async def _gate_reachable_445(
    nodes: list[Any],
    config: HostCollectorConfig,
    timing: HostPhaseTiming,
    resolve_target_ip: Any,
) -> list[Any]:
    """445/tcp reachability gate -- return the subset of ``nodes`` worth probing.

    Builds one connect-probe per unique resolved IP, re-probes the offline set
    once (VPN-loss insurance), and partitions ``nodes`` into reachable vs
    offline. Offline nodes are marked in place (``smb_gate`` property + the
    ``errors``-channel vocabulary) and stay in the graph with no SMB edges.

    FAIL-OPEN (spec section 7): any exception in the gate path returns the FULL
    node list so coverage is never reduced below the no-gate behavior.
    """
    from adscan_internal.services.host_reachability_filter import (
        ReachabilityFilterResult,
        filter_reachable_hosts,
        print_reachability_summary,
    )

    try:
        # A2 -- candidate IP set (dedup, one probe per IP). Nodes massdns could
        # not resolve have no IP to probe or connect to; count them so the
        # summary can surface them instead of silently dropping them.
        ip_to_nodes: dict[str, list[Any]] = {}
        no_ip_count = 0
        for node in nodes:
            target_ip = resolve_target_ip(node)
            if not target_ip:
                no_ip_count += 1
                continue
            ip_to_nodes.setdefault(target_ip, []).append(node)
        candidate_ips = list(ip_to_nodes.keys())
        if not candidate_ips:
            return nodes  # nothing to gate -- keep today's behavior

        # A3 -- probe + VPN-loss insurance re-probe of the offline set only.
        reach = await filter_reachable_hosts(
            candidate_ips,
            _GATE_PORT,
            timeout=config.gate_timeout,
            max_concurrency=config.gate_concurrency,
        )
        gate_probe_ms = reach.elapsed_ms
        # Lever C -- carry the per-IP TCP-connect RTT of the 445 probe so
        # collect_one_host can tighten the SAMR enum timeout on proven-fast hosts.
        rtt_by_ip: dict[str, float] = {
            ip: p.elapsed_ms for ip, p in reach.raw_results.items() if p.status == "open"
        }
        if reach.offline:
            reach2 = await filter_reachable_hosts(
                list(reach.offline),
                _GATE_PORT,
                timeout=config.gate_timeout,
                max_concurrency=config.gate_concurrency,
            )
            gate_probe_ms += reach2.elapsed_ms
            rtt_by_ip.update(
                {ip: p.elapsed_ms for ip, p in reach2.raw_results.items() if p.status == "open"}
            )
            reachable_ips = set(reach.reachable) | set(reach2.reachable)
        else:
            reachable_ips = set(reach.reachable)
        # A4 -- partition into reachable vs offline HOST NODES. Reachability is
        # probed once per unique IP (deduped above), but collection runs per host
        # node, so the partition and every operator-facing count below is in
        # host-node units. Offline nodes stay in the graph (marked) with no SMB
        # edges.
        reachable_nodes: list[Any] = []
        offline_nodes: list[Any] = []
        duplicate_dns_skipped = 0
        for ip, ip_nodes in ip_to_nodes.items():
            if ip in reachable_ips:
                if len(ip_nodes) > 1:
                    # Stale DNS / IP reuse: >1 enabled computer maps to one live
                    # IP. Collect the LIVE host once (most-recent lastLogon); skip
                    # the ghost(s) for SMB — the duplicate_dns_fqdn hygiene finding
                    # already reports them. This avoids the wasted Kerberos attempt
                    # against the stale name (cifs/<ghost> → KRB_ERR_GENERIC) and
                    # the misleading "AP_REP parse bug" debug line. The transport
                    # SPN retry remains the backstop when lastLogon is unavailable.
                    live = _pick_live_node(ip_nodes)
                    live.properties["_gate_rtt_ms"] = rtt_by_ip.get(ip)
                    reachable_nodes.append(live)
                    for node in ip_nodes:
                        if node is not live:
                            node.properties["smb_gate"] = (
                                f"duplicate DNS — superseded by live host at {ip}"
                            )
                            duplicate_dns_skipped += 1
                else:
                    for node in ip_nodes:
                        node.properties["_gate_rtt_ms"] = rtt_by_ip.get(ip)
                    reachable_nodes.extend(ip_nodes)
            else:
                for node in ip_nodes:
                    # Reuse collect_one_host's error vocabulary; persist on the
                    # node so the marker survives into the graph (the node stays,
                    # just gets no SMB edges).
                    node.properties["smb_gate"] = "445 closed/filtered"
                    offline_nodes.append(node)
        offline_count = len(offline_nodes)
        if duplicate_dns_skipped:
            print_info_debug(
                f"[host-collector] skipped {duplicate_dns_skipped} duplicate-DNS "
                "ghost node(s); collected the live host per shared IP"
            )

        # Premium operator line, in host-node units with the FINAL elapsed (incl.
        # the VPN-loss re-probe). Reuses the shared summary vocabulary; the IP
        # dedup detail is kept to the debug line below so the operator sees one
        # consistent unit (hosts). reachable + offline always reconcile.
        print_reachability_summary(
            ReachabilityFilterResult(
                port=_GATE_PORT,
                reachable=tuple(str(id(n)) for n in reachable_nodes),
                offline=tuple(str(id(n)) for n in offline_nodes),
                elapsed_ms=gate_probe_ms,
                raw_results={},
            ),
            service_label="SMB",
        )

        # A5 -- per-collector timing telemetry (structured + debug). All counts
        # are host-node units; the unique-IP count is surfaced as an explicit,
        # labeled detail so the numbers always reconcile (reachable + offline =
        # total hosts), and timeouts-avoided is one skipped SMB attempt per
        # offline host (not per IP).
        timing.gate_probe_ms = gate_probe_ms
        timing.candidate_count = len(candidate_ips)
        timing.reachable_445_count = len(reachable_nodes)
        timing.timeouts_avoided_estimate = offline_count * config.per_host_timeout
        avoided_min = timing.timeouts_avoided_estimate / 60.0
        total_hosts = len(reachable_nodes) + offline_count
        no_ip_note = (
            f"; {no_ip_count} unresolved (no IP), skipped" if no_ip_count else ""
        )
        print_info_debug(
            f"collector-timing gate: {len(reachable_nodes)}/{total_hosts} hosts "
            f"reachable on {_GATE_PORT}/tcp in {gate_probe_ms / 1000:.1f}s "
            f"({offline_count} offline, skipped; "
            f"~{avoided_min:.0f}min of SMB timeouts avoided; "
            f"deduped to {len(candidate_ips)} unique IPs probed{no_ip_note})"
        )
        return reachable_nodes
    except Exception as exc:  # noqa: BLE001 -- FAIL-OPEN: never reduce coverage
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"collector-timing gate failed open ({type(exc).__name__}: {exc}); "
            "collecting all hosts (no coverage loss)"
        )
        return nodes


# Footer affordance shown at the foot of the live SMB-collection panel so the
# operator KNOWS the sweep can be stopped cleanly mid-run. Calm and dim: an
# affordance, not a warning. Only rendered on an interactive TTY (under
# ``is_non_interactive`` Ctrl+C is a no-op — the platform stops via the
# sentinel — so showing the hint would be misleading).
_STOP_AFFORDANCE_LINE = (
    "Ctrl+C for options  ·  stop enrichment here and continue the scan with "
    "the hosts collected so far"
)


def _build_stop_footer_provider(
    cancellation: Optional[Any],
    inflight_count: Callable[[], int],
) -> Callable[[], Optional[RenderableType]]:
    """Build the per-frame footer provider for the SMB-collection dashboard.

    Pulled once per rendered frame (see ``ProgressDashboard.set_footer_provider``)
    so it reflects the CURRENT cooperative-cancellation state the instant it
    changes. Two states, one line:

    * Not yet requested — a calm, dim affordance telling the operator Ctrl+C
      stops the enrichment here and continues the scan (Gap 1: make the
      early-stop discoverable).
    * Requested — an immediate, reassuring "stopping…" line naming how many
      hosts are still draining, so the operator sees their stop took effect
      (Gap 2). A fresh Ctrl+C reopens the operator menu (skip the phase, stop
      the scan), so those choices stay discoverable.

    The provider reads the thread-safe ``cancellation`` token (flipped on the
    MAIN thread by the SIGINT handler) and the live in-flight count; it renders
    on the worker thread inside ``render()``. It NEVER prompts or reads stdin.
    """

    def _provider() -> Optional[RenderableType]:
        requested = bool(cancellation is not None and cancellation.is_requested())
        if not requested:
            return Text(_STOP_AFFORDANCE_LINE, style=COLOR_MUTED)
        try:
            n = max(0, int(inflight_count()))
        except Exception:  # noqa: BLE001 — a count glitch must never break the render
            n = 0
        if n == 1:
            in_flight = "finishing 1 host already in flight"
        elif n > 1:
            in_flight = f"finishing {n} hosts already in flight"
        else:
            in_flight = "finishing the hosts already in flight"
        line = Text("Stopping:  ", style=f"bold {COLOR_AMBER}")
        line.append(
            f"{in_flight}, a few seconds more.  ",
            style=COLOR_AMBER,
        )
        line.append("Ctrl+C for more options.", style=COLOR_MUTED)
        return line

    return _provider


def _build_smb_progress_dashboard(timing: HostPhaseTiming) -> ProgressDashboard:
    """Construct the SMB-collection progress dashboard.

    ``total`` is the gate's reachable-445 count (the X/N denominator). The
    last-item line masks the host via the ``"hostname"`` data_type so the
    telemetry mirror never leaks an unmasked host.
    """
    return ProgressDashboard(
        ProgressDashboardConfig(
            title="SMB Collection",
            total=timing.reachable_445_count,
            unit="hosts",
            last_item_type="hostname",
        )
    )


class _HostEdgeRecorder:
    """Stands in for the ``CollectionResult`` during one host's merge and records
    the edges the merge adds, so the host's store unit carries exactly them
    (the result's edge list is never re-read: it may be a single-pass stream)."""

    __slots__ = ("_result", "edges_added")

    def __init__(self, result: Any) -> None:
        self._result = result
        self.edges_added: list[Any] = []

    def add_edge(self, edge: Any) -> None:
        self._result.add_edge(edge)
        if getattr(edge, "source_object_id", "") and getattr(edge, "target_object_id", ""):
            self.edges_added.append(edge)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._result, name)


def _changed_properties(before: dict[str, Any], after: Any) -> dict[str, Any]:
    """The node properties a merge set: new keys, and keys whose value changed."""
    if not isinstance(after, dict):
        return {}
    missing = object()
    return {k: v for k, v in after.items() if before.get(k, missing) is not v}


async def _cancel_and_settle(*futures: "asyncio.Future[Any]") -> None:
    """Cancel helper futures and let them finish, so none outlives the sweep."""
    live = [f for f in futures if not f.done()]
    for fut in live:
        fut.cancel()
    if live:
        await asyncio.wait(live)


async def _drain_workers(
    workers: list["asyncio.Future[Any]"],
    *,
    stop_event: asyncio.Event,
    grace: float,
    progress: dict[str, int],
) -> None:
    """Wait for the sweep's workers; on a stop, bound the wait.

    Without a stop this returns when every worker has run out of hosts. Once
    ``stop_event`` is set, workers stop pulling hosts and queued hosts leave at
    once; hosts still working get ``grace`` seconds, then their workers are
    cancelled (each cancelled host is counted as not swept by the worker) and
    given ``_CANCEL_SETTLE_SECS`` to unwind. Whatever still has not unwound is
    left to the caller's cleanup: the stop never waits on it.
    """
    pending: set[Any] = {t for t in workers if not t.done()}
    stop_wait = asyncio.ensure_future(stop_event.wait())
    try:
        while pending and not stop_event.is_set():
            done, _ = await asyncio.wait(
                pending | {stop_wait}, return_when=asyncio.FIRST_COMPLETED
            )
            pending -= done
    finally:
        await _cancel_and_settle(stop_wait)
    if not pending:
        return
    stop_t0 = time.monotonic()
    print_info_debug(
        f"collector-timing stop: working={progress.get('inflight', 0)} "
        f"queued={max(0, progress.get('queued', 0))} grace={grace:.0f}s"
    )
    _done, pending = await asyncio.wait(pending, timeout=max(0.0, grace))
    if not pending:
        print_info_debug(
            f"collector-timing stop: drained in {time.monotonic() - stop_t0:.1f}s"
        )
        return
    print_info_debug(
        f"collector-timing stop: cancelling {progress.get('inflight', 0)} host(s) "
        f"still working after {grace:.0f}s"
    )
    for task in pending:
        task.cancel()
    _done, still = await asyncio.wait(pending, timeout=_CANCEL_SETTLE_SECS)
    if still:
        print_info_debug(
            f"collector-timing stop: {len(still)} worker(s) did not unwind within "
            f"{_CANCEL_SETTLE_SECS:.0f}s; returning without them"
        )


class _StallWatchdog:
    """DIAGNOSTIC: names a sweep whose ``done`` stops advancing (see the constants).

    Runs on its OWN daemon thread, not on the event loop. A watchdog on the loop
    cannot see the one freeze that matters most: the loop itself blocked by a
    synchronous call, which is exactly the shape of the large-directory stall
    (``done`` frozen, ``budget_timeouts=0``). It only reads counters and a
    snapshot of the in-flight registry; it never mutates the sweep.
    """

    def __init__(
        self,
        *,
        progress: dict[str, int],
        registry: "_InflightRegistry",
        timing: "HostPhaseTiming",
        total_hosts: int,
        phase_started: float,
        interval: float,
    ) -> None:
        self._progress = progress
        self._registry = registry
        self._timing = timing
        self._total = total_hosts
        self._phase_started = phase_started
        self._interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_done = 0
        self._last_change_at = phase_started

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name="adscan-host-sweep-watchdog", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=1.0)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self._check()
            except Exception as exc:  # noqa: BLE001 — watchdog must never break the sweep
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

    def _check(self) -> None:
        now = time.monotonic()
        done = int(self._progress.get("done", 0))
        inflight = int(self._progress.get("inflight", 0))
        if done != self._last_done:
            self._last_done = done
            self._last_change_at = now
            return
        # Only a STALL if work is still dispatched and there are hosts left: a
        # finished sweep is not a stall.
        if inflight <= 0 or done >= self._total:
            return
        for line in _format_stall_lines(
            self._registry,
            done=done,
            total=self._total,
            frozen_for_s=now - self._last_change_at,
            budget_timeouts=self._timing.host_budget_timeouts,
            inflight=inflight,
            elapsed_s=now - self._phase_started,
            now=now,
        ):
            print_info_debug(line)



def _memory_stop_before_dispatch(timing: HostPhaseTiming, candidates: int) -> HostPhaseTiming:
    """``timing`` of a sweep stopped at the memory line before its first host."""
    timing.early_stopped = True
    timing.stop_source = "memory"
    timing.swept_before_stop = 0
    timing.total_dispatch = int(candidates)
    print_info_verbose(
        "[host-collector] SMB enrichment not started: memory is at the collection "
        f"stage's line; 0 of {int(candidates)} hosts swept (identity graph complete)."
    )
    return timing


async def _collect_domain_hosts_async(
    result: CollectionResult,
    config: HostCollectorConfig,
) -> HostPhaseTiming:
    from adscan_internal.services.collector.smb_collector import (
        resolve_target_hostname,
        resolve_target_ip,
    )

    timing = HostPhaseTiming()
    computers = [n for n in result.nodes.values() if is_collectable_computer_host(n)]
    timing.disabled_skipped = sum(
        1 for n in result.nodes.values() if is_disabled_computer_account(n)
    )
    if timing.disabled_skipped:
        print_info_debug(
            f"[host-collector] skipped {timing.disabled_skipped} disabled "
            "computer accounts"
        )
    if not computers:
        return timing

    # Engagement scope, BEFORE the reachability gate: a computer the client
    # excluded gets no 445 probe either. Everything below (the gate, the scale
    # gate, the cap, the resume set, the progress totals) then counts in-scope
    # computers only.
    computers = _apply_engagement_scope(computers, config, timing)
    if not computers:
        timing.all_out_of_scope = True
        return timing

    # 445/tcp reachability gate (Component A). FAIL-OPEN inside the helper:
    # a gate bug returns the full host list so coverage never drops.
    dispatch_nodes = await _gate_reachable_445(
        computers, config, timing, resolve_target_ip
    )

    # Upfront patience notice — threshold-gated on the reachable count. Silent
    # for small estates; a single line under non-interactive (`adscan ci`).
    maybe_show_patience_notice(
        PatienceNoticeConfig(
            operation="SMB collection",
            unit="hosts",
            threshold=200,
            env_var="ADSCAN_PATIENCE_THRESHOLD_SMB_COLLECTION",
        ),
        count=timing.reachable_445_count or len(dispatch_nodes),
        non_interactive=is_non_interactive(),
    )

    # Scale-aware host-enrichment gate. On a large directory the reachable count
    # is now known and the sweep has NOT started — the one seam where the operator
    # can make an informed choice before hours of enrichment. The callback renders
    # the panel + prompt (interactive) or auto-resolves to the capped default
    # (non-interactive). Runs off this event loop (a prompt reads stdin) and is
    # inert below the threshold. Best-effort: any failure leaves the sweep to run
    # as it would have (full), never worse.
    reachable_now = timing.reachable_445_count or len(dispatch_nodes)
    scale_gate_cb = getattr(config, "scale_gate_callback", None)
    # Only engage the gate when a positive cap is not ALREADY in force (an
    # explicit scan-config / env cap has already made the decision — e.g.
    # `adscan ci` defaults host_cap to 150). The interactive `start` path arrives
    # here with host_cap == 0 (unlimited), which is exactly the unbounded sweep
    # the gate exists to turn into an informed choice.
    _existing_cap = int(getattr(config, "host_cap", 0) or 0)
    if scale_gate_cb is not None and _existing_cap <= 0:
        try:
            decision = await asyncio.to_thread(scale_gate_cb, int(reachable_now))
        except Exception as exc:  # noqa: BLE001 — the gate must never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            decision = None
        if decision is not None:
            gate_reason = str(getattr(decision, "reason", "") or "")
            if bool(getattr(decision, "skip_enrichment", False)):
                # Operator declined SMB enrichment. Skip the whole per-host sweep;
                # the identity graph is already complete. Record the coverage gap
                # so the report/web declare it (no hosts swept of the reachable set).
                timing.scale_gate_reason = gate_reason or "skip"
                timing.scale_gate_reachable = int(reachable_now)
                timing.total_dispatch = int(reachable_now)
                return timing
            gate_cap = int(getattr(decision, "effective_host_cap", 0) or 0)
            if gate_cap > 0:
                # Apply the chosen cap by overriding the config's host_cap for the
                # _apply_host_cap step below (representative-first keeps the
                # highest-value hosts). Record the gate reason for the coverage
                # statement so a proactive cap reads distinctly from a full sweep.
                config.host_cap = gate_cap
                timing.scale_gate_reason = gate_reason or "cap"
                timing.scale_gate_reachable = int(reachable_now)

    # The preparation below (the SID map and every principal's transitive group
    # closure) grows with the directory, not with the hosts swept. When memory is
    # already at the collection stage's line (an earlier stage of the run stopped
    # there, the collection result is still held), or crosses it while the
    # closure is built, the sweep stops before contacting any host and reports it
    # like any memory stop: no host swept, every candidate declared not checked.
    prep_guard = getattr(config, "memory_guard", None)
    prep_should_stop = prep_guard.over_line if prep_guard is not None else None
    if prep_should_stop is not None and prep_should_stop():
        return _memory_stop_before_dispatch(timing, len(computers))
    sid_to_node = _build_sid_to_node(result)

    # Build the MemberOf group closure once before fan-out — used by the NTFS
    # effective-access verification to expand each principal's group set AND by the
    # representative-first ordering below (the computer Privilege-Tier classifier
    # reads each host's transitive group SIDs from it).
    try:
        group_closure = (
            _build_member_of_closure(result)
            if prep_should_stop is None
            else _build_member_of_closure(result, should_stop=prep_should_stop)
        )
    except ClosureBuildStopped:
        return _memory_stop_before_dispatch(timing, len(computers))

    # Representative-first ordering: sweep the highest-signal hosts FIRST so reach
    # quality is front-loaded and the marginal-value curve is visible early on the
    # live strip. Keyed on the computer Privilege Tier (SSOT — Tier 0 DCs + ADCS
    # CAs, then Tier 1 servers, then Tier 2 workstations); the group closure +
    # node map feed the SSOT classifier. Pure sort over data already collected — it
    # never adds, drops, or mutates a node, so coverage and the gate's reachable
    # set are unchanged.
    dispatch_nodes = order_hosts_representative_first(
        dispatch_nodes, group_closure=group_closure, nodes_by_id=sid_to_node
    )

    # Host cap (time-bound active scanning on large estates). The list above is
    # already ordered representative-first (Tier 0 / DCs / ADCS first), so the cap
    # always keeps the highest-value hosts. Pure helper so the slice + the loud log
    # + the skipped count are unit-testable without standing up the fan-out.
    dispatch_nodes, skipped_capped = _apply_host_cap(
        dispatch_nodes, int(getattr(config, "host_cap", 0) or 0)
    )

    # Host-granular Domain-Collection crash-resume (Slice 1). ``hosts_total`` is
    # the FULL swept set across a run and its resume (post-cap, PRE resume-skip),
    # so it is stable whether this is a fresh run or a reload — the resume offer +
    # coverage read consistently ("enriched N new of M; K already collected").
    # Announce the sweep start (marks ``collection_progress`` running) BEFORE the
    # skip so the total is the full set, not the remainder.
    hosts_total_for_resume = len(dispatch_nodes)
    _on_sweep_start = getattr(config, "collection_on_sweep_start", None)
    if _on_sweep_start is not None:
        try:
            _on_sweep_start(hosts_total_for_resume)
        except Exception as exc:  # noqa: BLE001 — checkpoint must never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # Skip hosts already enriched in a prior interrupted run. The done-set is the
    # durable projection of that sweep's merges, keyed by graph ``object_id`` (SID,
    # alias-independent). Reuse it directly as the skip filter — do NOT re-derive
    # "done" from graph edges (a host with zero sessions/admins/shares was still
    # collected and leaves no distinguishing edge). Applied AFTER the cap so the
    # cap never drops an already-done host. ``skipped_resumed`` is distinct from
    # ``skipped_stopped`` (early stop) and ``skipped_capped`` (host cap).
    resumed_host_ids = getattr(config, "resumed_host_ids", frozenset()) or frozenset()
    skipped_resumed = 0
    if resumed_host_ids:
        _pre_resume = len(dispatch_nodes)
        dispatch_nodes = [
            n
            for n in dispatch_nodes
            if str(getattr(n, "object_id", "") or "").upper() not in resumed_host_ids
        ]
        skipped_resumed = _pre_resume - len(dispatch_nodes)
        if skipped_resumed:
            print_info_verbose(
                f"[host-collector] resume: skipping {skipped_resumed} host(s) "
                "already enriched in a prior interrupted run; sweeping the "
                f"remaining {len(dispatch_nodes)} of {hosts_total_for_resume}."
            )

    # Build SAM-account lookup once before fan-out — O(1) per session in _merge_host_into_graph
    samaccount_to_node: dict[str, Any] = {}
    for n in result.nodes.values():
        if n.kind not in ("User", "Computer"):
            continue
        sam = str(getattr(n, "samaccountname", "") or "").strip().lower()
        if sam:
            samaccount_to_node[sam] = n

    # Shrinks under the scan-wide strain safeguard; identical to
    # asyncio.Semaphore(config.concurrency) while no host is strained.
    sem = active_runtime().semaphore(config.concurrency)

    # Nothing on the event-loop thread ever waits on a thread lock or on disk:
    # a host's store commit is queued (``collection_commit_host``) and written on
    # the committer's own thread.

    totals = {"session": 0, "admin": 0, "share": 0}
    sd_source_counts: dict[str, int] = {}

    # Live progress dashboard (headline UX). ``total`` = reachable-445 count.
    # ``LiveSession`` falls back to inline logging on non-TTY/CI and under
    # ``ADSCAN_NO_LIVE=1`` automatically — no branch here. Presentation-only:
    # the dashboard NEVER gates ``add_edge`` (graph topology is unchanged), and
    # any error inside ``update()`` is swallowed so the fan-out always finishes.
    dashboard = _build_smb_progress_dashboard(timing)
    # Resume: a prior interrupted run already enriched ``skipped_resumed`` hosts,
    # which are not in this run's dispatch set. Seed the bar so it reads
    # "resumed + new of M" and reaches 100% at the end, instead of restarting at
    # 0% and stalling below full (the dashboard total is the FULL reachable set).
    # The rate/ETA still measure only this run's completions (no seed poisoning).
    if skipped_resumed:
        # Presentation only, like every dashboard call: a failure here must not
        # abort host collection.
        try:
            dashboard.set_completed_before(int(skipped_resumed))
        except Exception as exc:  # noqa: BLE001 — presentation must never break the fan-out
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    # ``inflight`` counts the hosts WORKING (holding a worker slot, at most the
    # concurrency); ``queued`` the hosts not started yet. The stop footer and the
    # dashboard read ``inflight``, so "finishing N hosts" never counts the queue.
    progress = {
        "done": 0,
        "ok": 0,
        "err": 0,
        "inflight": 0,
        "queued": len(dispatch_nodes),
        "skipped_stopped": 0,
        "cancelled_in_flight": 0,
        "skipped_capped": skipped_capped,
        "skipped_resumed": skipped_resumed,
    }
    # Stall-watchdog state (DIAGNOSTIC). The registry tracks the parked stage of
    # each in-flight host so a freeze can be NAMED, not just detected. The phase
    # start is monotonic (elapsed only — never wall-clock, per the clock-step
    # doctrine).
    inflight_registry = _InflightRegistry()
    phase_started = time.monotonic()

    def _safe_update(**kwargs: Any) -> None:
        # Fail-open: a dashboard render glitch must never abort collection.
        try:
            dashboard.update(**kwargs)
        except Exception as exc:  # noqa: BLE001 — presentation must never break the fan-out
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    def _gauge() -> dict[str, int]:
        return {"in_flight": progress["inflight"], "queued": max(0, progress["queued"])}

    # Determinate host-phase progress to the platform's current-operation strip.
    # Reads rate/ETA/elapsed straight off the SAME dashboard the CLI rich.live
    # panel renders, so the web matches the terminal exactly. Throttled to a calm
    # cadence; the callback is best-effort and a no-op when none is supplied.
    total_hosts = len(dispatch_nodes)
    # The FULL reachable set across this run and its resume, so the web bar reads
    # the same "resumed + new of M" the CLI panel does (and reaches 100% on a
    # resumed run) instead of restarting at 0% over the remainder.
    full_total = total_hosts + int(skipped_resumed)
    emit_state = {"last_emit": 0.0}

    def _emit_host_progress(*, finished: bool = False) -> None:
        callback = getattr(config, "host_progress_callback", None)
        if callback is None:
            return
        now = time.monotonic()
        if not finished and now - emit_state["last_emit"] < _HOST_EMIT_THROTTLE_SECS:
            return
        emit_state["last_emit"] = now
        try:
            callback(
                HostPhaseProgress(
                    done=int(skipped_resumed) + progress["done"],
                    total=full_total,
                    rate=dashboard.rate or None,
                    eta_seconds=dashboard.eta_seconds,
                    elapsed_seconds=dashboard.elapsed,
                    finished=finished,
                )
            )
        except Exception as exc:  # noqa: BLE001 — progress emit must never abort collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    cancellation = getattr(config, "cancellation", None)
    memory_guard = getattr(config, "memory_guard", None)
    # The FIRST cause that stopped the sweep, and only that one: an operator
    # stop followed by memory crossing the line (or the reverse) is declared
    # once, by the cause that actually ended the work ("operator" or "memory").
    stop_cause = {"cause": ""}
    # Loop-local: created inside this coroutine and dropped with it.
    stop_event = asyncio.Event()

    def _stop_with(cause: str) -> bool:
        if not stop_cause["cause"]:
            stop_cause["cause"] = cause
        stop_event.set()
        return True

    def _stop_requested() -> bool:
        if stop_event.is_set():
            return True
        if cancellation is not None and cancellation.is_requested():
            return _stop_with("operator")
        if memory_guard is not None and memory_guard.over_line():
            return _stop_with("memory")
        return False

    # Operator early-stop affordance in the live panel footer. Only on an
    # interactive TTY: under ``is_non_interactive`` (``adscan ci``) Ctrl+C is a
    # no-op (the platform stops via the sentinel), so the hint would mislead.
    # The provider is pulled once per 10fps frame, so the calm affordance flips
    # to the "stopping…" state on the NEXT frame the instant the SIGINT handler
    # sets the cancellation flag on the main thread — no extra push, no stdin
    # read on the render/worker path (Gaps 1 and 2).
    if not is_non_interactive():
        dashboard.set_footer_provider(
            _build_stop_footer_provider(
                cancellation,
                inflight_count=lambda: progress["inflight"],
            )
        )

    # ------------------------------------------------------------------
    # Per-host store commit (the host's durable done-mark)
    # ------------------------------------------------------------------
    commit_host_cb = getattr(config, "collection_commit_host", None)

    def _commit_host(node: Any, recorder: "_HostEdgeRecorder", props_before: dict[str, Any]) -> None:
        """Hand one merged host to the store committer. Loop thread; never blocks."""
        if commit_host_cb is None:
            return
        oid = str(getattr(node, "object_id", "") or "").strip().upper()
        if not oid:
            return
        try:
            commit_host_cb(
                oid,
                list(recorder.edges_added),
                _changed_properties(props_before, getattr(node, "properties", None)),
            )
        except Exception as exc:  # noqa: BLE001 — a commit must never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # ------------------------------------------------------------------
    # Per-host work. Called by a worker that already holds a slot.
    # ------------------------------------------------------------------
    async def _sweep_host(node: Any, target_ip: str) -> None:
        had_error = False
        cancelled = False
        n_s = n_a = n_sh = 0
        target_hostname = resolve_target_hostname(node)
        host_data = HostCollectionResult()
        # Start the per-host clock AFTER acquiring the slot, so the measured
        # duration is the actual collection WORK, not the time spent queueing.
        host_t0 = time.monotonic()
        # Register in the stall-watchdog registry so a freeze can name the
        # exact host + stage stuck. Diagnostic-only, mutated from this loop
        # thread; the per-host stage_report hook updates the parked stage.
        reg_token = inflight_registry.register(target_ip, now=host_t0)
        progress["inflight"] += 1
        progress["queued"] -= 1
        _safe_update(**_gauge())

        def _report_stage(stage: str, _t: int = reg_token) -> None:
            inflight_registry.set_stage(_t, stage)

        try:
            try:
                # SAFETY NET: hard wall-clock ceiling for the whole host. Every
                # per-op step is already wait_for-bounded EXCEPT the authed
                # connect (soft transport timeout), so this guarantees a hung
                # host can never hold a worker slot indefinitely. The budget is
                # generous (well above the intended per-op sum) → it never cuts
                # a host that behaves; it only kills genuine hangs.
                host_data = await asyncio.wait_for(
                    collect_one_host(
                        target_ip,
                        target_hostname,
                        config,
                        timing,
                        rtt_ms=node.properties.get("_gate_rtt_ms"),
                        stage_report=_report_stage,
                    ),
                    timeout=config.per_host_budget,
                )
            except asyncio.TimeoutError:
                host_data = HostCollectionResult()
                host_data.errors["host_budget"] = (
                    f"exceeded {config.per_host_budget}s total budget"
                )
                timing.host_budget_timeouts += 1
            # ``_merge_host_into_graph`` is the ONLY writer to ``result`` during
            # the sweep (appends edges + writes node properties). It is
            # synchronous and runs between two awaits. The recorder captures
            # what it adds for this host, which becomes the host's store unit.
            props_before = dict(getattr(node, "properties", None) or {})
            recorder = _HostEdgeRecorder(result)
            n_s, n_a, n_sh, src_counts = _merge_host_into_graph(
                node, host_data, sid_to_node, samaccount_to_node, recorder, group_closure
            )
            totals["session"] += n_s
            totals["admin"] += n_a
            totals["share"] += n_sh
            for k, v in src_counts.items():
                sd_source_counts[k] = sd_source_counts.get(k, 0) + v
            # Host-granular resume: commit THIS host as one store unit. Every
            # dispatched host that reaches the merge (success OR a connect/auth
            # failure) is "collected" for resume purposes — a resume re-touches
            # only the remaining hosts, so a host down in the first run is not
            # retried (strictly LESS SMB noise; the escape hatch is a fresh full
            # re-run). The unit holds the host's facts and its done-mark together.
            _commit_host(node, recorder, props_before)
        except asyncio.CancelledError:
            # The stop's grace period ran out while this host was still working:
            # it was never swept, and is reported as such (not as an error).
            cancelled = True
            progress["cancelled_in_flight"] += 1
            raise
        finally:
            progress["inflight"] -= 1
            inflight_registry.unregister(reg_token)
            if cancelled:
                _safe_update(**_gauge())
            else:
                # Per-host MEASUREMENT (observability).
                timing.per_host_durations.append(time.monotonic() - host_t0)
                _errors = host_data.errors
                _outcome = _classify_host_outcome(_errors)
                timing.outcome_counts[_outcome] = (
                    timing.outcome_counts.get(_outcome, 0) + 1
                )
                if _outcome == "ok":
                    _oid = str(getattr(node, "object_id", "") or "").strip().upper()
                    if _oid:
                        timing.examined_host_ids.append(_oid)
                        if config.collect_shares and shares_acl_fully_read(host_data.shares):
                            timing.share_acl_examined_host_ids.append(_oid)
                # Dashboard ✓/⚠: a host is only a FAILURE for hard problems — an
                # expected no-local-admin denial (or a clean collect) is success.
                had_error = _outcome not in _NON_FAILURE_OUTCOMES
                # Per-stage outcomes, ONLY for hosts we reached with a live
                # connection (connect/auth/budget failures never attempted the
                # stages and are already in outcome_counts). For those hosts, the
                # absence of a stage key means that stage succeeded.
                _conn_failed = bool({"auth", "connect", "host_budget"} & set(_errors))
                if not _conn_failed:
                    _stage_keys = []
                    if config.collect_samr:
                        _stage_keys += [
                            ("sessions", "sessions"),
                            ("localadmins", "builtin_groups"),
                        ]
                    if config.collect_shares:
                        _stage_keys += [("shares", "shares")]
                    for _stage, _err_key in _stage_keys:
                        _o = _classify_stage_error(_errors.get(_err_key))
                        _bucket = timing.stage_outcomes[_stage]
                        _bucket[_o] = _bucket.get(_o, 0) + 1
                    # Retain the affected hosts (not just counts) so the operator
                    # notification can list WHICH hosts had share collection fail
                    # — a genuine "no shares" result vs an incomplete enumeration.
                    if config.collect_shares and (
                        _classify_stage_error(_errors.get("shares")) == "abort"
                    ):
                        timing.shares_aborted_hosts.append(
                            (target_hostname or "", target_ip)
                        )
        progress["done"] += 1
        if progress["done"] % _HOST_PROGRESS_TICK == 0:
            _emit_progress_tick()
        if had_error:
            progress["err"] += 1
        else:
            progress["ok"] += 1
        _safe_update(
            done=progress["done"],
            success=progress["ok"],
            error=progress["err"],
            last=target_hostname or target_ip,
            last_detail=f"shares {n_sh} · sessions {n_s} · admins {n_a}",
            **_gauge(),
        )
        # Determinate "X / N hosts · ETA" to the web strip (throttled).
        _emit_host_progress()

    def _emit_progress_tick() -> None:
        # live_tasks is the leak gauge: if it climbs monotonically with hosts
        # processed (rather than staying ~flat at ~concurrency), per-host
        # internal tasks are leaking — the signature of the aiosmb teardown
        # bug fixed in vendor/aiosmb (disconnect cancels before the close).
        try:
            live_tasks = len(asyncio.all_tasks())
        except RuntimeError:
            live_tasks = -1
        print_info_debug(
            f"collector-timing progress: {progress['done']}/{total_hosts} "
            f"hosts · working={progress['inflight']} queued={max(0, progress['queued'])} · "
            f"p95={_percentile(timing.per_host_durations, 95):.1f}s · "
            f"budget_timeouts={timing.host_budget_timeouts} · "
            f"live_tasks={live_tasks}"
        )
        # Surface the running per-stage decomposition every tick so a long or
        # never-completing sweep still reveals WHERE the time went — the
        # completion-only emit in _log_host_phase_stats never fires on such a
        # run. Best-effort (never raise into the sweep).
        try:
            for _stage_line in _format_stage_breakdown_lines(timing):
                print_info_debug(_stage_line)
        except Exception as exc:  # noqa: BLE001 — instrumentation must never break collection
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        # Telemetry beacon of the running timing — so an aborted/OOM-killed run
        # (which never reaches the post-collection native_collection_performance
        # event) still leaves the timing decomposition in the field. Best-effort.
        _beacon = getattr(config, "stage_timing_beacon", None)
        if _beacon is not None:
            try:
                _beacon(timing, progress["done"], total_hosts)
            except Exception as exc:  # noqa: BLE001 — beacon must never break collection
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

    # ------------------------------------------------------------------
    # Worker pool: ``concurrency`` workers pull hosts in representative-first
    # order. A host waiting for a slot races the slot against the stop, so a
    # queued host never needs a slot to learn the sweep is stopping.
    # ------------------------------------------------------------------
    node_iter = iter(dispatch_nodes)
    task_errors: list[BaseException] = []

    async def _acquire_slot_or_stop() -> bool:
        if _stop_requested():
            return False
        acquire = asyncio.ensure_future(sem.acquire())
        stop_wait = asyncio.ensure_future(stop_event.wait())
        try:
            await asyncio.wait({acquire, stop_wait}, return_when=asyncio.FIRST_COMPLETED)
        except BaseException:
            acquire.cancel()
            await _cancel_and_settle(stop_wait)
            await _settle_acquire(acquire)
            raise
        await _cancel_and_settle(stop_wait)
        if acquire.done() and not acquire.cancelled() and acquire.exception() is None:
            if _stop_requested():
                await sem.release_async()
                return False
            return True
        acquire.cancel()
        await _settle_acquire(acquire)
        return False

    async def _settle_acquire(acquire: "asyncio.Future[Any]") -> None:
        """Release a slot an ``acquire`` won despite being cancelled."""
        try:
            await acquire
        except asyncio.CancelledError:
            return
        except Exception:  # noqa: BLE001 — a failed acquire holds nothing
            return
        await sem.release_async()

    scope_admit = getattr(config, "scope_admit", None)

    async def _scope_admits(node: Any) -> bool:
        if scope_admit is None:
            return True
        try:
            return bool(await asyncio.to_thread(scope_admit, node))
        except Exception as exc:  # noqa: BLE001 - an unknown verdict contacts nobody
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            return False

    async def _worker() -> None:
        while True:
            if _stop_requested():
                return
            node = next(node_iter, None)
            if node is None:
                return
            target_ip = resolve_target_ip(node)
            if not target_ip:
                progress["queued"] -= 1
                continue
            if not await _acquire_slot_or_stop():
                # Never dispatched: no connect, no auth. Counted so the coverage
                # statement is exact.
                progress["queued"] -= 1
                progress["skipped_stopped"] += 1
                return
            try:
                if not await _scope_admits(node):
                    # The engagement scope keeps this computer out NOW (asked
                    # right before the contact): no connect, no auth.
                    progress["queued"] -= 1
                    timing.skipped_out_of_scope += 1
                    try:
                        node.properties["smb_gate"] = SMB_GATE_OUTSIDE_SCOPE
                    except Exception:  # noqa: BLE001 - a marker never decides the sweep
                        pass
                    continue
                await _sweep_host(node, target_ip)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — one host never ends the sweep
                task_errors.append(exc)
            finally:
                await sem.release_async()

    async def _stop_watcher() -> None:
        """Turn the thread-safe stop token into the loop's ``stop_event``."""
        while not _stop_requested():
            await asyncio.sleep(_STOP_POLL_SECS)

    stop_grace = float(getattr(config, "stop_grace_seconds", None) or _STOP_GRACE_SECS)
    watchdog = _StallWatchdog(
        progress=progress,
        registry=inflight_registry,
        timing=timing,
        total_hosts=total_hosts,
        phase_started=phase_started,
        interval=max(
            _STALL_CHECK_INTERVAL_FLOOR_SECS,
            _STALL_CHECK_INTERVAL_FACTOR * float(getattr(config, "per_host_budget", 180)),
        ),
    )

    async with dashboard.async_live_session():
        n_workers = max(1, min(int(config.concurrency), total_hosts)) if total_hosts else 0
        workers = [asyncio.ensure_future(_worker()) for _ in range(n_workers)]
        watcher = (
            asyncio.ensure_future(_stop_watcher())
            if cancellation is not None or memory_guard is not None
            else None
        )
        watchdog.start()
        sweep_completed = False
        try:
            await _drain_workers(
                workers,
                stop_event=stop_event,
                grace=stop_grace,
                progress=progress,
            )
            sweep_completed = True
        finally:
            watchdog.stop()
            if watcher is not None:
                watcher.cancel()
            # On any exit (normal, a stop, a cancelled sweep) no task of this
            # sweep outlives it.
            leftover = [t for t in workers if not t.done()]
            if watcher is not None and not watcher.done():
                leftover.append(watcher)
            for task in leftover:
                task.cancel()
            if leftover:
                await asyncio.wait(leftover, timeout=_CANCEL_SETTLE_SECS)
            # Hosts never pulled from the queue after a stop are not swept.
            for node in node_iter:
                if resolve_target_ip(node):
                    progress["skipped_stopped"] += 1
            progress["queued"] = 0
            # Drain the partial per-stage decomposition when the sweep did NOT
            # finish normally (cancelled after hours on a huge estate). On the
            # normal path the completion-path _log_host_phase_stats below emits
            # a superset. Best-effort: never raise into the unwind.
            if not sweep_completed:
                try:
                    for _drain_line in _format_stage_breakdown_lines(timing):
                        print_info_debug(_drain_line)
                except Exception as exc:  # noqa: BLE001 — drain must never break the unwind
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                _drain_beacon = getattr(config, "stage_timing_beacon", None)
                if _drain_beacon is not None:
                    try:
                        # flush=True: the terminal beacon on an aborted run must be
                        # forced onto the wire before a following SIGKILL loses it.
                        _drain_beacon(timing, progress["done"], total_hosts, flush=True)
                    except Exception as exc:  # noqa: BLE001 — beacon must never break the unwind
                        telemetry.capture_exception(exc)
                        print_exception(exception=exc)
    results: list = list(task_errors)
    timing.cancelled_in_flight = int(progress["cancelled_in_flight"])

    # Operator early-stop coverage. If the cooperative token fired, some hosts
    # were never dispatched (they returned at the boundary above). Record the
    # exact X-of-Y so the report + web can surface a transparent, audit-
    # defensible coverage statement ("Host enrichment: X of Y hosts; remaining
    # queued") instead of hiding the partial sweep. The identity graph is
    # already 100% (LDAP ran before this phase). When no stop fired this stays
    # the no-op default and coverage reads as full.
    timing.total_dispatch = total_hosts
    # Host-granular resume coverage: hosts skipped because a prior interrupted run
    # already enriched them. Surfaced distinctly from the early-stop / host-cap
    # records so the coverage statement stays honest on a resumed sweep.
    timing.resumed_skipped = int(progress["skipped_resumed"])
    # Flag a partial sweep ONLY when hosts were actually left un-dispatched. A
    # stop that fired after the last host was already in flight drains to full
    # coverage — no "partial" statement needed (it would read "X of X, 0
    # remaining"). The drain itself is always honoured; this only gates the
    # coverage record.
    # A host cancelled after the stop's grace period was never swept either: it
    # counts in the remaining hosts exactly like a queued one.
    not_swept = progress["skipped_stopped"] + progress["cancelled_in_flight"]
    if not_swept > 0:
        timing.early_stopped = True
        timing.swept_before_stop = progress["done"]
        if stop_cause["cause"] == "memory":
            timing.stop_source = "memory"
        else:
            timing.stop_source = (
                (cancellation.requested_source if cancellation else "") or "cli"
            )
        print_info_verbose(
            "[host-collector] SMB enrichment stopped early "
            f"({timing.stop_source}): swept {progress['done']} of {total_hosts} "
            f"hosts; {progress['skipped_stopped']} queued and "
            f"{progress['cancelled_in_flight']} still working at the stop were not "
            "swept (identity graph complete)."
        )

    # Host-cap coverage. When the representative-first reachable set was truncated
    # by ``host_cap``, record the exact reachable-minus-swept delta so the
    # report + web coverage statement reads "enriched N of M reachable hosts
    # (highest-value first); remaining bounded by host cap" — the identity graph is
    # already 100% (LDAP ran before this phase). Distinct from the early-stop
    # record; both can be absent (full sweep) or set independently.
    if progress["skipped_capped"] > 0:
        timing.host_capped = True
        timing.capped_skipped = int(progress["skipped_capped"])
        reachable_total = total_hosts + int(progress["skipped_capped"])
        print_info_verbose(
            "[host-collector] SMB enrichment host-capped: enriched "
            f"{total_hosts} of {reachable_total} reachable host(s) "
            "(representative-first: Tier 0 collected first); "
            f"{progress['skipped_capped']} host(s) bounded by host cap "
            "(identity graph complete)."
        )

    # Terminal host-phase snapshot — sweep finished; the strip can clear instead
    # of freezing on the last throttled tick. Always fires (bypasses the throttle).
    _emit_host_progress(finished=True)
    for r in results:
        if isinstance(r, Exception):
            telemetry.capture_exception(r)
            print_info_debug(f"[host-collector] task raised: {type(r).__name__}: {r}")

    # Measured per-host duration distribution + outcome histogram (the data that
    # tells us where the SMB-collection time actually went).
    _log_host_phase_stats(timing, len(dispatch_nodes))

    # SAMR/SRVSVC access-denied hosts (no local admin) are the expected common
    # case at scale; the per-host red error is suppressed at the SAMR service
    # layer, so surface a single aggregate coverage line here instead.
    if config.collect_samr:
        _samr_attempted = sum((timing.stage_outcomes.get("localadmins") or {}).values())
        emit_samr_srvsvc_denial_notice(
            denied_hosts=int(timing.outcome_counts.get("access_denied", 0)),
            attempted_hosts=_samr_attempted,
        )

    # Operator notification — distinguish the three share-collection states so an
    # aborted enumeration (coverage unknown) is never rendered as "0 shares"
    # (genuine absence). Loud warning panel on abort; one quiet info line when the
    # sweep ran clean and found nothing; silent when shares were found (the
    # exposure panel renders them later).
    if config.collect_shares:
        from adscan_internal.services.collector.share_collection_notify import (
            emit_collection_complete_share_notice,
        )

        emit_collection_complete_share_notice(
            aborted_hosts=timing.shares_aborted_hosts,
            reached_hosts=timing.shares_reached_hosts,
            share_count=int(totals["share"]),
        )

    relation_counts = Counter(e.relation for e in result.edges)
    signing_required = sum(
        1 for n in computers if n.properties.get("smb_signing_required")
    )
    print_info_verbose(
        f"[host-collector] HasSession={relation_counts['HasSession']} "
        f"AdminTo={relation_counts['AdminTo']} CanRDP={relation_counts['CanRDP']} "
        f"CanPSRemote={relation_counts['CanPSRemote']} "
        f"signing_required={signing_required}/{len(computers)}"
    )
    read_e = relation_counts["ReadShare"]
    write_e = relation_counts["WriteShare"]
    full_e = relation_counts["FullControlShare"]
    src_summary = (
        ", ".join(f"{k}={v}" for k, v in sorted(sd_source_counts.items())) or "none"
    )
    # Verification-tier breakdown across all share-access edges (TAG, not DROP —
    # counts confirm topology is unchanged; only metadata differs).
    verification_counts = Counter(
        str((e.notes or {}).get("verification") or VERIFICATION_SHARE_ACL_ONLY)
        for e in result.edges
        if e.relation in ("ReadShare", "WriteShare", "FullControlShare")
    )
    verif_summary = (
        ", ".join(f"{k}={v}" for k, v in sorted(verification_counts.items())) or "none"
    )
    print_info_verbose(
        f"[host-collector] shares={sum(len(n.properties.get('smb_shares', [])) for n in computers)} "
        f"edges={totals['share']} (Read={read_e} Write={write_e} FullControl={full_e}) "
        f"sd_sources=({src_summary}) verification=({verif_summary})"
    )
    return timing


def collect_domain_hosts(
    result: CollectionResult,
    config: HostCollectorConfig,
) -> HostPhaseTiming:
    """Synchronous entry point.

    Creates a fresh event loop in a worker thread (matches the legacy SMB/Share
    collectors' pattern so the orchestrator can keep being synchronous).

    "Stop the scan" must always be able to leave. The sweep honours an abort by
    itself (queued hosts leave at once, working hosts get the stop grace, then
    are cancelled), so normally this returns within the grace. If the sweep's
    loop is blocked and does not, the bridge cancels its top task and, failing
    that, abandons the worker thread; either way the abort unwinds the scan.
    """
    from adscan_core.async_bridge import (  # noqa: PLC0415
        WorkerAbandoned,
        run_in_worker_thread_abortable,
    )
    from adscan_core.scan_control import ScanAbortRequested, scan_control  # noqa: PLC0415

    control = scan_control()

    def _abort_requested() -> bool:
        try:
            control.poll()
            return control.abort_requested()
        except Exception:  # noqa: BLE001 - a control-plane glitch never ends the sweep
            return False

    stop_grace = float(getattr(config, "stop_grace_seconds", None) or _STOP_GRACE_SECS)
    try:
        return run_in_worker_thread_abortable(
            _collect_domain_hosts_async(result, config),
            abort_requested=_abort_requested,
            grace=stop_grace + _CANCEL_SETTLE_SECS + _ABORT_BRIDGE_MARGIN_SECS,
            abandon_after=_ABORT_ABANDON_SECS,
        )
    except (WorkerAbandoned, asyncio.CancelledError) as exc:
        if not control.abort_requested():
            raise
        print_info_debug(
            f"collector-timing stop: host sweep left behind on abort ({type(exc).__name__})"
        )
        raise ScanAbortRequested(control.abort_request()) from exc
