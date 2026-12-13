"""Detect and auto-repair stale myip when the network interface IP changes.

When ADscan stores a workspace, it persists ``myip`` alongside the interface
name (e.g. ``tun0``).  If the machine reboots or the VPN reconnects, DHCP may
assign a different IP to that interface.  The stored ``myip`` then points to a
dead address, causing reverse-connection operations (Ligolo pivot, reverse
shells) to silently time out.

This module provides:

- :func:`detect_myip_staleness` – pure staleness check, no side-effects.
- :func:`check_and_refresh_myip` – check + auto-update ``shell.myip`` + display
  a premium Rich warning so the user understands what changed and why. This
  also initializes ``myip`` from the configured interface when it was missing.

Typical call sites
------------------
- ``adscan_internal/workspaces/loader.py`` – after workspace variables are
  applied, so every workspace load validates the IP up-front.
- ``adscan_internal/services/pivot_service.py`` – inside
  ``_resolve_ligolo_connect_host``, so the Ligolo agent always gets the current
  IP even if the workspace was loaded with a stale one.
"""

from __future__ import annotations

from typing import Any

from adscan_internal import telemetry
from adscan_internal.rich_output import (
    mark_sensitive,
    print_info_debug,
    print_info_verbose,
    print_success,
    print_warning,
)
from adscan_core.rich_output import print_exception
from adscan_internal.services.listener_ip import (
    interface_can_receive_callback,
    myip_is_declared,
    record_interface_myip,
    resolve_interface_kind,
)


# ---------------------------------------------------------------------------
# Pure detection helpers
# ---------------------------------------------------------------------------


def _get_interface_current_ip(interface: str) -> str | None:
    """Return the first IPv4 address currently assigned to *interface*, or None."""
    try:
        from adscan_internal.services.network_preflight_service import (
            get_interface_ipv4_addresses,
        )

        ips = get_interface_ipv4_addresses(interface)
        return ips[0] if ips else None
    except Exception as exc:
        print_info_debug(f"[myip] Failed to query interface {interface!r}: {exc}")
        return None


def detect_myip_staleness(
    interface: str | None,
    stored_ip: str | None,
) -> dict[str, Any]:
    """Check whether *stored_ip* matches the IP currently on *interface*.

    Args:
        interface: Network interface name stored in the workspace (e.g. ``tun0``).
        stored_ip: ``myip`` value persisted in the workspace variables.

    Returns:
        A dict with the following keys:

        - ``interface`` (str | None): the interface name.
        - ``stored_ip`` (str | None): the value originally stored.
        - ``current_ip`` (str | None): the IP currently on the interface.
        - ``is_stale`` (bool): True when stored_ip ≠ current_ip.
        - ``is_missing`` (bool): True when an interface exists but stored_ip is
          empty and a current interface IP can be used to initialize it.
        - ``no_ip_on_interface`` (bool): True when the interface exists but has
          no IPv4 address (VPN not connected?).
        - ``check_skipped`` (bool): True when the check could not be performed
          because the interface is unknown.
    """
    result: dict[str, Any] = {
        "interface": interface,
        "stored_ip": stored_ip,
        "current_ip": None,
        "is_stale": False,
        "is_missing": False,
        "no_ip_on_interface": False,
        "check_skipped": False,
    }

    if not interface:
        result["check_skipped"] = True
        return result

    current_ip = _get_interface_current_ip(interface)
    result["current_ip"] = current_ip

    if current_ip is None:
        result["no_ip_on_interface"] = True
        return result

    if not stored_ip:
        result["is_missing"] = True
        return result

    result["is_stale"] = current_ip != stored_ip
    return result


# ---------------------------------------------------------------------------
# UX display
# ---------------------------------------------------------------------------


def _display_ip_changed_warning(
    *,
    interface: str,
    stored_ip: str,
    current_ip: str,
    context: str,
) -> None:
    """Render a premium Rich warning panel describing the IP change."""
    ctx_suffix = f" ({context})" if context else ""
    marked_old = mark_sensitive(stored_ip, "host")
    marked_new = mark_sensitive(current_ip, "host")
    print_warning(
        f"[bold]myip[/bold] on interface [bold cyan]{interface}[/bold cyan] "
        f"has changed{ctx_suffix}",
        items=[
            f"Previous IP:  [dim]{marked_old}[/dim]",
            f"Current IP:   [bold green]{marked_new}[/bold green]  [dim](auto-updated)[/dim]",
            "Likely cause: DHCP renewal after VPN reconnect or host reboot",
        ],
        panel=True,
        spacing="before",
    )
    print_success(
        f"myip automatically updated to [bold]{marked_new}[/bold].",
        spacing="after",
    )


def _display_no_ip_warning(
    *,
    interface: str,
    stored_ip: str,
    context: str,
) -> None:
    """Warn that the interface has no IPv4 address (VPN not connected?)."""
    ctx_suffix = f" ({context})" if context else ""
    marked_stored = mark_sensitive(stored_ip, "host")
    print_warning(
        f"Interface [bold cyan]{interface}[/bold cyan] has no IPv4 address assigned{ctx_suffix}.",
        items=[
            f"Stored myip:  [dim]{marked_stored}[/dim]",
            f"Is the VPN connected? Run [bold]set iface {interface}[/bold] to refresh once connected.",
        ],
        panel=True,
        spacing="before",
    )


def _display_ip_initialized_warning(
    *,
    interface: str,
    current_ip: str,
    context: str,
) -> None:
    """Render a warning panel when ``myip`` is initialized from an interface."""
    ctx_suffix = f" ({context})" if context else ""
    marked_current = mark_sensitive(current_ip, "host")
    print_warning(
        f"[bold]myip[/bold] was not configured, but interface [bold cyan]{interface}[/bold cyan] "
        f"has an IPv4 address{ctx_suffix}.",
        items=[
            f"Current IP:   [bold green]{marked_current}[/bold green]  [dim](auto-configured)[/dim]",
            "ADscan needs this value for reverse-connect workflows such as Ligolo pivots.",
        ],
        panel=True,
        spacing="before",
    )
    print_success(
        f"myip automatically configured as [bold]{marked_current}[/bold].",
        spacing="after",
    )


def _persist_myip_update(shell: Any, *, context: str) -> None:
    """Best-effort persist of an automatic ``myip`` update."""
    saver = getattr(shell, "save_workspace_data", None)
    if not callable(saver):
        saver = getattr(shell, "workspace_save", None)
    if not callable(saver):
        return
    try:
        saver()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            f"[myip] Failed to persist automatic myip update context={context!r}: {exc}"
        )


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def _known_asset_ips(shell: Any) -> list[str]:
    """In-scope AD asset IPs known so far, so an on-link lab NIC is judged usable."""
    try:
        from adscan_internal.services.network_segments import (  # noqa: PLC0415
            collect_in_scope_asset_ips,
        )

        return collect_in_scope_asset_ips(shell)
    except Exception:  # noqa: BLE001 - judge by kind only
        return []


def check_and_refresh_myip(
    shell: Any,
    *,
    context: str = "",
) -> str | None:
    """Validate ``shell.myip`` against the current interface IP and auto-fix.

    Reads ``shell.interface`` and ``shell.myip``, checks whether the IP has
    changed since the workspace was saved, and updates ``shell.myip`` in place
    if a newer IP is detected.  Always shows clear Rich output when the IP
    has changed or the interface has no address.

    Args:
        shell: ADscan shell instance with ``.myip`` and ``.interface`` attrs.
        context: Short human-readable label shown in the warning
                 (e.g. ``"workspace load"``, ``"Ligolo pivot"``).

    Returns:
        The current (possibly refreshed) ``myip``, or ``None`` if undetermined.
    """
    interface = str(getattr(shell, "interface", "") or "").strip()
    stored_ip = str(getattr(shell, "myip", "") or "").strip()

    # An operator-declared myip (``set myip <ip>``) is an assertion, not a guess:
    # it usually names an address on NO local interface (a pivot, a NAT front),
    # so "differs from the interface IP" is expected and must never be repaired.
    if stored_ip and myip_is_declared(shell):
        print_info_debug(
            "[myip] Staleness check skipped: myip was declared by the operator."
        )
        return stored_ip

    if not interface:
        print_info_debug("[myip] Staleness check skipped: no interface configured.")
        return stored_ip or None

    staleness = detect_myip_staleness(interface=interface, stored_ip=stored_ip)

    if staleness["check_skipped"]:
        print_info_debug(
            f"[myip] Staleness check skipped: interface={interface!r} stored_ip={stored_ip!r}"
        )
        return stored_ip or None

    if staleness["no_ip_on_interface"]:
        if stored_ip:
            _display_no_ip_warning(
                interface=interface,
                stored_ip=stored_ip,
                context=context,
            )
        else:
            print_info_debug(f"[myip] {interface} has no IPv4 — VPN not connected?")
        return stored_ip or None

    current_ip = staleness["current_ip"]

    if staleness["is_missing"]:
        # Only an address a target can call back to is worth recording as the
        # session myip. A container bridge, a veth end (which is what a
        # bridge-mode container's own eth0 is) or a Hyper-V vEthernet with no AD
        # host on its subnet carries an address no AD target can dial back to (a
        # hypervisor vmnet/virbr the DCs sit on is accepted: an on-link asset
        # reached us there with no router), so recording it would
        # seed the whole listener-IP ladder with a wrong value AND announce a
        # configuration decision ADscan never actually made. The ladder resolves
        # the callback address per target instead (the kernel route toward each
        # host), so leaving myip unset here is strictly more honest than guessing.
        # The verdict comes from the kernel, not from the interface's name: see
        # listener_ip.resolve_interface_kind.
        if not interface_can_receive_callback(
            interface, asset_ips=_known_asset_ips(shell)
        ):
            kind = resolve_interface_kind(interface)
            print_info_debug(
                f"[myip] Not auto-configuring from {interface!r} ({current_ip}): the "
                f"kernel reports it as {kind.value}, whose address is unreachable "
                "from an AD target. The listener-IP ladder resolves the callback "
                "address per target instead."
            )
            telemetry.capture(
                "myip_virtual_interface_skipped",
                {
                    "interface": interface,
                    "interface_kind": kind.value,
                    "context": context,
                },
            )
            return stored_ip or None

        try:
            _display_ip_initialized_warning(
                interface=interface,
                current_ip=current_ip,
                context=context,
            )
        except Exception as exc:  # never let display failure block the update
            print_info_debug(f"[myip] Display error: {exc}")

        record_interface_myip(shell, current_ip)
        _persist_myip_update(shell, context=context)
        print_info_verbose(
            f"[myip] Auto-configured: interface={interface} new={current_ip} context={context!r}"
        )
        telemetry.capture(
            "myip_auto_configured",
            {
                "interface": interface,
                "context": context,
            },
        )
        return current_ip

    if not staleness["is_stale"]:
        print_info_debug(
            f"[myip] IP is current: interface={interface} myip={stored_ip}"
        )
        return stored_ip

    # IP changed — auto-update and show premium UX
    try:
        _display_ip_changed_warning(
            interface=interface,
            stored_ip=stored_ip,
            current_ip=current_ip,
            context=context,
        )
    except Exception as exc:  # never let display failure block the update
        print_info_debug(f"[myip] Display error: {exc}")

    record_interface_myip(shell, current_ip)
    _persist_myip_update(shell, context=context)
    print_info_verbose(
        f"[myip] Auto-updated: interface={interface} old={stored_ip} new={current_ip} context={context!r}"
    )
    telemetry.capture(
        "myip_auto_updated",
        {
            "interface": interface,
            "context": context,
        },
    )
    return current_ip
