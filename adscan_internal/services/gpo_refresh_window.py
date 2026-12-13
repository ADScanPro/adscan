"""The effective Group Policy refresh window of a computer. Pure logic, one SSOT.

A computer applies a planted Group Policy change at its next background policy
refresh. How long that is depends on the refresh settings of the GPOs that apply
to the computer (:mod:`gpo_refresh_settings`), resolved by GPO precedence, with
the Windows defaults when nothing configures it:

* a DOMAIN CONTROLLER refreshes every **5 minutes**, offset **0**;
* any other computer refreshes every **90 minutes**, plus a random extra up to
  **30 minutes**.

``DisableBkGroupPolicy=1`` means background refresh never runs, so a planted
change applies only at the next restart.

The window the executor and the report both read is the DOMAIN-policy answer: a
per-computer LOCAL policy override is not readable without administrator access
on that computer, so a local override that shortened or lengthened the interval
is NOT reflected here. The derivation states its confidence (``confirmed``) so
a surface can say when the reach could not be fully confirmed.

Dependency-light (stdlib + the refresh-settings dataclass + the reason tokens),
so the executor (``adscan_internal``) and the report both call this ONE function
and never re-derive the window.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from adscan_core.scan_policy.execution import (
    REASON_GPO_BACKGROUND_REFRESH_DISABLED,
    REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT,
    REASON_GPO_TARGET_UNREACHABLE,
)
from adscan_internal.services.gpo_refresh_settings import GpoRefreshSettings

#: The GPO node property the collector stamps the parsed refresh settings under.
GPO_REFRESH_SETTINGS_PROPERTY = "gpo_refresh_settings"
#: Relation of the GPO -> Computer reach edge.
_REACH_RELATION = "gpoimmediatetask"
#: primaryGroupID of a domain controller computer account.
_DC_PRIMARY_GROUP_IDS = {"516", "521"}

#: Windows OS defaults (MS-GPOL / documented Group Policy behaviour).
DC_DEFAULT_INTERVAL_MINUTES = 5
DC_DEFAULT_OFFSET_MINUTES = 0
MEMBER_DEFAULT_INTERVAL_MINUTES = 90
MEMBER_DEFAULT_OFFSET_MINUTES = 30

#: A small headroom added to the interval + max offset, so ADscan waits a little
#: past the worst-case refresh before judging the change was not applied. Two
#: minutes covers the gap between a client's refresh timer firing and the
#: Immediate Scheduled Task's payload creating and registering the account.
DEFAULT_MARGIN_MINUTES = 2

#: The step-detail key the executor stamps the window under, so the report and
#: the web render the client sentence from the same numbers (one SSOT).
WINDOW_DETAIL_KEY = "gpo_refresh_window"


@dataclass(frozen=True)
class ApplicableGpo:
    """One GPO that applies to the target computer, with its precedence.

    ``precedence`` is a single integer the caller computes from the reach model
    (enforced links and link specificity): HIGHER wins. ``confirmed`` is False
    when the reach could not be fully confirmed (an uncollected ``gPOptions``
    left block-inheritance unknown), so the window is reported as unconfirmed.
    """

    settings: GpoRefreshSettings
    precedence: int
    confirmed: bool = True
    label: str = ""


@dataclass(frozen=True)
class RefreshWindow:
    """A computer's effective refresh window, with where each value came from."""

    is_dc: bool
    interval_minutes: int
    max_offset_minutes: int
    margin_minutes: int
    background_disabled: bool
    #: ``"configured"`` when a GPO set the interval/offset, else ``"windows_default"``.
    source: str
    #: False when any applicable GPO's reach could not be fully confirmed.
    confirmed: bool
    #: Label of the GPO that set the effective interval, ``""`` for the default.
    setting_gpo: str = ""

    @property
    def max_to_apply_minutes(self) -> int:
        """Worst-case minutes until a planted change applies: interval + offset + margin."""
        return self.interval_minutes + self.max_offset_minutes + self.margin_minutes

    def to_detail(self) -> dict[str, object]:
        """JSON-safe window facts stamped on a step for the report/web sentence."""
        return {
            "is_dc": self.is_dc,
            "interval_minutes": self.interval_minutes,
            "max_offset_minutes": self.max_offset_minutes,
            "margin_minutes": self.margin_minutes,
            "max_to_apply_minutes": self.max_to_apply_minutes,
            "background_disabled": self.background_disabled,
            "source": self.source,
            "confirmed": self.confirmed,
            "setting_gpo": self.setting_gpo,
        }


@dataclass(frozen=True)
class WaitDecision:
    """Whether to plant and wait, or skip the step because the wait is too long.

    ``reason`` is a ``not_executed`` reason token (``""`` when ``plant`` is True).
    """

    plant: bool
    reason: str = ""


def _pick(ordered: list[ApplicableGpo], field_name: str) -> tuple[object, str]:
    """The value of ``field_name`` from the highest-precedence GPO that sets it.

    Returns ``(value, gpo_label)``; ``(None, "")`` when no applicable GPO sets it.
    """
    for gpo in ordered:
        value = getattr(gpo.settings, field_name)
        if value is not None:
            return value, gpo.label
    return None, ""


def derive_refresh_window(
    *,
    is_dc: bool,
    applicable: list[ApplicableGpo],
    margin_minutes: int = DEFAULT_MARGIN_MINUTES,
) -> RefreshWindow:
    """Derive the effective refresh window from the applicable GPOs by precedence.

    Each of the five refresh values is resolved independently: the one from the
    highest-precedence GPO that sets it wins, and a value no GPO sets falls back
    to the Windows default for the computer kind (DC or member). This mirrors how
    a client applies administrative-template registry policy per value.
    """
    ordered = sorted(applicable, key=lambda g: g.precedence, reverse=True)

    interval_field = "refresh_time_dc_minutes" if is_dc else "refresh_time_minutes"
    offset_field = "refresh_offset_dc_minutes" if is_dc else "refresh_offset_minutes"

    interval, interval_src = _pick(ordered, interval_field)
    offset, _ = _pick(ordered, offset_field)
    bg, _ = _pick(ordered, "background_disabled")

    default_interval = DC_DEFAULT_INTERVAL_MINUTES if is_dc else MEMBER_DEFAULT_INTERVAL_MINUTES
    default_offset = DC_DEFAULT_OFFSET_MINUTES if is_dc else MEMBER_DEFAULT_OFFSET_MINUTES

    configured = interval is not None or offset is not None
    interval_value = int(interval) if isinstance(interval, int) else default_interval
    offset_value = int(offset) if isinstance(offset, int) else default_offset
    confirmed = all(g.confirmed for g in applicable) if applicable else True

    return RefreshWindow(
        is_dc=is_dc,
        interval_minutes=max(0, interval_value),
        max_offset_minutes=max(0, offset_value),
        margin_minutes=max(0, int(margin_minutes)),
        background_disabled=bool(bg),
        source="configured" if configured else "windows_default",
        confirmed=confirmed,
        setting_gpo=interval_src if configured else "",
    )


#: The Group Policy Preferences Scheduled Tasks CSE GUID the plant registers in
#: ``gPCMachineExtensionNames``; a published client-side-extension identifier.
SCHEDULED_TASKS_CSE_GUID = "CAB54552-DEEA-4691-817E-ED4A4D1AFC72"


def evaluate_version_consistency(
    ad_version: int | None,
    gpt_version: int | None,
    machine_extension_names: str | None,
    *,
    required_cse: str = SCHEDULED_TASKS_CSE_GUID,
) -> bool | None:
    """Whether a GPO's version advanced consistently after the plant. Pure.

    A client applies a GPO change only when the directory ``versionNumber`` and
    the SYSVOL ``GPT.ini`` version agree (both advanced, so both positive and
    equal) AND the Preferences Scheduled Tasks CSE is registered in
    ``gPCMachineExtensionNames`` (without it a client never runs the item).
    Returns ``True`` when consistent, ``False`` when a version is 0, they differ,
    or the CSE is missing, and ``None`` when a version could not be read (so the
    caller treats an unreadable version as inconclusive, never a block).
    """
    if ad_version is None or gpt_version is None:
        return None
    if ad_version <= 0 or gpt_version <= 0:
        return False
    if ad_version != gpt_version:
        return False
    return required_cse.upper() in str(machine_extension_names or "").upper()


def target_is_domain_controller(node: Mapping[str, Any] | None) -> bool:
    """Whether a computer graph node is a domain controller.

    Reads the collected ``isdc`` flag or the DC/RODC ``primaryGroupID``; a DC has
    no local SAM, so the derivation reads the DC refresh fields for it.
    """
    if not isinstance(node, Mapping):
        return False
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    if bool(props.get("isdc")):
        return True
    return str(props.get("primarygroupid") or "") in _DC_PRIMARY_GROUP_IDS


def _edge_precedence(enforced: bool, som_dn: str) -> int:
    """A single precedence integer for one GPO link reaching the target.

    Enforced links win over non-enforced; among enforced the one linked HIGHER in
    the hierarchy wins (closer to the domain root); among non-enforced the one
    linked CLOSER to the computer wins (deeper SOM). This mirrors how a client
    applies conflicting administrative-template values.
    """
    depth = str(som_dn or "").count(",")
    if enforced:
        return 10_000 - depth
    return depth


def reach_edge_computer_ids(edge: Mapping[str, Any]) -> list[str]:
    """Node ids of the computers one ``GPOImmediateTask`` edge runs on.

    A member computer is the edge's own target. A writable domain controller is
    not: the edge targets the domain's ``BUILTIN\\Administrators`` and names the
    domain controllers in ``notes.target_hosts``.
    """
    notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else {}
    hosts = notes.get("target_hosts")
    if isinstance(hosts, list) and hosts:
        return [
            str(h.get("target_host_node_id") or "")
            for h in hosts
            if isinstance(h, Mapping) and h.get("target_host_node_id")
        ]
    return [str(edge.get("to") or "")]


def reach_edge_notes_for_computer(
    edge: Mapping[str, Any], computer_node_id: str
) -> Mapping[str, Any] | None:
    """The link facts of ``edge`` for one computer, or None when it does not reach it."""
    want = str(computer_node_id or "")
    notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else {}
    hosts = notes.get("target_hosts")
    if isinstance(hosts, list) and hosts:
        for host in hosts:
            if isinstance(host, Mapping) and str(host.get("target_host_node_id") or "") == want:
                return {**notes, **host}
        return None
    if str(edge.get("to") or "") != want:
        return None
    return notes


def applicable_gpos_from_graph(
    graph: Mapping[str, Any], target_node_id: str
) -> list[ApplicableGpo]:
    """Build the :class:`ApplicableGpo` list for one computer from the attack graph.

    Reuses the ``GPOImmediateTask`` edges the graph already carries (which GPOs reach
    the target, and whether the link is enforced / its inheritance confirmed) and
    the refresh settings the collector stamped on each GPO node. A GPO that
    reaches the target but configures no refresh value is still returned (empty
    settings), so its confirmed flag counts toward the window's confidence.
    """
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    want = str(target_node_id or "")
    out: list[ApplicableGpo] = []
    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        if str(edge.get("relation") or "").strip().lower() != _REACH_RELATION:
            continue
        notes = reach_edge_notes_for_computer(edge, want)
        if notes is None:
            continue
        gpo_node = nodes.get(str(edge.get("from") or ""))
        if not isinstance(gpo_node, Mapping):
            continue
        props = gpo_node.get("properties") if isinstance(gpo_node.get("properties"), Mapping) else {}
        settings = GpoRefreshSettings.from_dict(props.get(GPO_REFRESH_SETTINGS_PROPERTY))
        enforced = bool(notes.get("enforced"))
        label = str(props.get("displayname") or gpo_node.get("label") or edge.get("from") or "")
        out.append(
            ApplicableGpo(
                settings=settings,
                precedence=_edge_precedence(enforced, str(notes.get("som_dn") or "")),
                confirmed=bool(notes.get("inheritance_confirmed", True)),
                label=label,
            )
        )
    return out


def select_gpo_node_updates(
    graph: Mapping[str, Any], refresh_settings_by_gpo: Mapping[str, Any]
) -> list[tuple[str, dict[str, Any]]]:
    """Match collected refresh settings to GPO nodes, by policy GUID. Pure.

    Returns ``(node_id, merged_node_payload)`` for each GPO node whose ``objectId``
    equals a collected GUID: the existing node with ``gpo_refresh_settings`` set
    on its ``properties`` (everything else kept), so upserting it MERGES into the
    existing node rather than creating a duplicate. A GUID with no matching GPO
    node is skipped (never invents a node).
    """
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    by_guid = {
        str(guid or "").upper().strip("{}"): settings
        for guid, settings in refresh_settings_by_gpo.items()
        if str(guid or "").strip()
    }
    out: list[tuple[str, dict[str, Any]]] = []
    for node_id, node in nodes.items():
        if not isinstance(node, Mapping) or str(node.get("kind")) != "GPO":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        oid = str(
            node.get("objectId") or props.get("objectid") or props.get("objectId") or ""
        ).upper().strip("{}")
        settings = by_guid.get(oid)
        if settings is None:
            continue
        payload = dict(node)
        merged = dict(props)
        merged[GPO_REFRESH_SETTINGS_PROPERTY] = dict(settings)
        payload["properties"] = merged
        out.append((str(node_id), payload))
    return out


def persist_gpo_refresh_settings(
    shell: Any, domain: str, refresh_settings_by_gpo: Mapping[str, Any]
) -> int:
    """Stamp collected refresh settings onto their GPO nodes. Best-effort.

    Reuses :func:`select_gpo_node_updates` to merge into the existing GPO node
    (keyed by GUID) through the one graph writer (``graph_runtime``), so the
    executor's window derivation and the report read the same persisted facts.
    Returns the number of GPO nodes updated; never raises (a write failure just
    leaves the window to derive from the OS defaults).
    """
    if not refresh_settings_by_gpo:
        return 0
    try:
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            load_attack_graph,
        )
        from adscan_internal.services.graph_runtime import (  # noqa: PLC0415
            record_runtime_node,
        )

        graph = load_attack_graph(shell, domain)
        updates = select_gpo_node_updates(graph, refresh_settings_by_gpo)
        written = 0
        for _node_id, payload in updates:
            if record_runtime_node(shell, domain, payload, origin="gpo_refresh_settings"):
                written += 1
        return written
    except Exception as exc:  # noqa: BLE001
        from adscan_core.rich_output import print_exception  # noqa: PLC0415

        print_exception(exception=exc)
        return 0


def wait_decision(window: RefreshWindow, *, cap_minutes: int = 20) -> WaitDecision:
    """Decide whether the GPOImmediateTask step plants and waits, or is not executed.

    Background refresh disabled is checked first: a change would only apply at
    restart, so planting one ADscan will not wait for is never worth the risk.
    Otherwise the worst-case time to apply must fit the blocking wait cap.
    """
    if window.background_disabled:
        return WaitDecision(plant=False, reason=REASON_GPO_BACKGROUND_REFRESH_DISABLED)
    if window.max_to_apply_minutes > max(0, int(cap_minutes)):
        return WaitDecision(plant=False, reason=REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT)
    return WaitDecision(plant=True, reason="")


def plant_decision(
    window: RefreshWindow,
    *,
    cap_minutes: int = 20,
    target_is_dc: bool,
    target_reachable: bool,
) -> WaitDecision:
    """The full pre-plant gate: the wait-cap gate plus the reachability rule.

    A MEMBER computer must be reachable from the scanning vantage, because the
    confirmation (and the revert-time check) authenticate to it; unreachable, do
    not plant a change ADscan cannot verify. A DOMAIN CONTROLLER needs no
    specific-host reachability: its "local" account is a domain account and the
    membership is confirmed through the directory from ANY reachable DC, so the
    reachability rule does not apply to it.
    """
    base = wait_decision(window, cap_minutes=cap_minutes)
    if not base.plant:
        return base
    if not target_is_dc and not target_reachable:
        return WaitDecision(plant=False, reason=REASON_GPO_TARGET_UNREACHABLE)
    return WaitDecision(plant=True, reason="")


# ── Forced refresh (optional): wait vs force vs not-executed ──────────────────
#: Strategy modes for the GPOImmediateTask wait.
STRATEGY_WAIT = "wait"
STRATEGY_FORCE = "force"
STRATEGY_NOT_EXECUTED = "not_executed"


@dataclass(frozen=True)
class RefreshStrategy:
    """How the GPOImmediateTask step gets the target to apply the change.

    ``mode`` is :data:`STRATEGY_WAIT` (wait for the next scheduled refresh),
    :data:`STRATEGY_FORCE` (trigger the refresh so a long window need not be
    waited out), or :data:`STRATEGY_NOT_EXECUTED` (nothing planted). ``reason``
    is the not-executed token when ``mode`` is not-executed.
    """

    mode: str
    reason: str = ""


def refresh_strategy(
    window: RefreshWindow,
    *,
    cap_minutes: int = 20,
    force_enabled: bool,
    admin_actor_available: bool,
    target_is_dc: bool,
    target_reachable: bool,
) -> RefreshStrategy:
    """Decide wait / force / not-executed (founder flow 2026-11-23).

    A member must be reachable (to confirm and, if forcing, to trigger). Forcing
    needs the policy to allow it AND an administrator actor on the target. A
    forced ``gpupdate /force`` is a foreground refresh, so it applies even when
    background refresh is disabled and regardless of the window length; without
    the ability to force, a window longer than the cap or a disabled background
    refresh is not executed with its reason.
    """
    can_force = bool(force_enabled and admin_actor_available)
    if not target_is_dc and not target_reachable:
        return RefreshStrategy(STRATEGY_NOT_EXECUTED, REASON_GPO_TARGET_UNREACHABLE)
    if window.background_disabled:
        return (
            RefreshStrategy(STRATEGY_FORCE)
            if can_force
            else RefreshStrategy(STRATEGY_NOT_EXECUTED, REASON_GPO_BACKGROUND_REFRESH_DISABLED)
        )
    if window.max_to_apply_minutes > max(0, int(cap_minutes)):
        return (
            RefreshStrategy(STRATEGY_FORCE)
            if can_force
            else RefreshStrategy(STRATEGY_NOT_EXECUTED, REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT)
        )
    # The window fits the cap: wait, or force to shorten when enabled and able.
    return RefreshStrategy(STRATEGY_FORCE if can_force else STRATEGY_WAIT)


@dataclass(frozen=True)
class ForceActorCandidate:
    """One candidate account to trigger the refresh with, in preference order.

    ``kind`` is ``"owned_admin"`` (an owned credential already proven admin on
    the target), ``"domain_admin"`` (an owned Domain Admin, post-compromise) or
    ``"cleanup"`` (the cleanup account). ``controlled_by_assessment`` is True for
    the first two (for the honest report wording), False for the cleanup account.
    """

    kind: str
    username: str
    controlled_by_assessment: bool = True


def select_force_refresh_actor(
    candidates: list[ForceActorCandidate],
    is_admin_probe: "Any",
) -> "ForceActorCandidate | None":
    """The first candidate that probes as administrator on the target, else ``None``.

    ``is_admin_probe(candidate) -> bool`` is a LIVE authenticated check through
    the native stack (and so passes through the auth-attempt guard, which bounds
    failed sign-ins). The order of ``candidates`` is the preference ladder the
    caller builds from the actor SSOT's building blocks; this never re-derives
    it. Pure walk, so the ladder and the fall-through are locked at L1.
    """
    for candidate in candidates:
        try:
            if is_admin_probe(candidate):
                return candidate
        except Exception:  # noqa: BLE001 - a failed probe is "not this one"
            continue
    return None


__all__ = (
    "DC_DEFAULT_INTERVAL_MINUTES",
    "DC_DEFAULT_OFFSET_MINUTES",
    "DEFAULT_MARGIN_MINUTES",
    "GPO_REFRESH_SETTINGS_PROPERTY",
    "MEMBER_DEFAULT_INTERVAL_MINUTES",
    "MEMBER_DEFAULT_OFFSET_MINUTES",
    "SCHEDULED_TASKS_CSE_GUID",
    "WINDOW_DETAIL_KEY",
    "STRATEGY_FORCE",
    "STRATEGY_NOT_EXECUTED",
    "STRATEGY_WAIT",
    "ApplicableGpo",
    "ForceActorCandidate",
    "RefreshStrategy",
    "RefreshWindow",
    "WaitDecision",
    "applicable_gpos_from_graph",
    "derive_refresh_window",
    "evaluate_version_consistency",
    "persist_gpo_refresh_settings",
    "plant_decision",
    "refresh_strategy",
    "select_force_refresh_actor",
    "select_gpo_node_updates",
    "target_is_domain_controller",
    "wait_decision",
)
