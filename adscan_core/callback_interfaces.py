"""Can a target call back to this interface? The kernel-first verdict.

The SSOT for "what kind of interface is this, and can a remote AD target dial
an address on it", shared by every surface that has to decide or show it: the
CLI callback ladder (``adscan_internal.services.listener_ip``, which re-exports
these names), the interface picker, the segment map, and the web backend's
interface list (which ships ``adscan_core`` but never ``adscan_internal``).

The kernel is the authority (:func:`adscan_core.pal.net.interface_kind`); this
module adds only the policy the kernel cannot express on its own. Dependency
light on purpose: stdlib plus the PAL.
"""

from __future__ import annotations

import ipaddress
from typing import Callable, Iterable, Mapping

from adscan_core.pal import net as pal_net
from adscan_core.pal.net import InterfaceKind

#: ``target ip -> local source ip`` the kernel would use (no packet is sent).
RouteLookup = Callable[[str], "str | None"]

#: BEST-EFFORT FALLBACK, not the primary classification. Interface names that
#: look like container/bridge plumbing whose address lives only on this host.
#: Consulted ONLY where the OS declines to type the interface
#: (:attr:`InterfaceKind.UNKNOWN`): Windows, whose ``psutil`` backend carries no
#: adapter kind, and an unreadable ``/sys``. On Linux the kernel answers and this
#: list is never reached. Matched case-insensitively as a NAME PREFIX.
#:
#: It deliberately excludes ``tun``/``tap``/``wg``/``tailscale``/``zt``/``ppp``
#: (VPN and overlay tunnels an operator legitimately pivots AD traffic through:
#: HTB and GOAD are reached over ``tun0``) and ``vlan``/``bond``/``eth``/``en``/
#: ``wl`` (real NICs and client VLAN subinterfaces). It SHRANK when the kernel
#: became the primary signal: ``nerdctl``, ``cni``, ``cbr``, ``kube``,
#: ``flannel``, ``antrea``, ``genev`` and ``vxlan`` were dropped because every
#: one of them is a bridge, a vxlan, a geneve, a veth or a dummy that
#: :func:`adscan_core.pal.net.interface_kind` types from the kernel, and none of
#: them can appear on Windows, which is the only platform the fallback serves in
#: practice. What remains, and why:
#:   docker / br- / podman : Docker/Podman bridge networks (local only)
#:   veth                  : container veth pair ends
#:   virbr / vnet          : libvirt/KVM NAT bridge and guest taps
#:   cali / tunl           : Calico workload ifaces and its IPIP device
#:   vethernet             : Windows Hyper-V / WSL virtual switch
#:   loopback pseudo-...   : the Windows loopback adapter
_VIRTUAL_INTERFACE_NAME_PREFIXES: tuple[str, ...] = (
    "docker",
    "br-",
    "podman",
    "veth",
    "virbr",
    "vnet",
    "cali",
    "tunl",
    "vethernet",
    "loopback pseudo-interface",
)

#: Interface names that are virtual by EXACT match (no useful prefix). ``lo`` is
#: already rejected by its loopback address, but naming it keeps the predicate
#: honest for callers that classify by name alone.
_VIRTUAL_INTERFACE_NAMES: frozenset[str] = frozenset({"lo", "ovs-system"})

#: Names the KERNEL types as a usable tunnel but which are in fact hypervisor or
#: container-network plumbing, so the name is the only discriminator there is:
#:
#:   tunl* : the IP-in-IP device a Calico node runs. ``ARPHRD_TUNNEL`` is
#:           indistinguishable from an operator's own IPIP tunnel to a VPS.
#:   vnet* : a libvirt guest TAP, which carries a ``tun_flags`` attribute
#:           exactly like an OpenVPN ``tun0``.
#:
#: Deliberately NOT ``tun``: ``tun0`` is the callback interface for an HTB or
#: GOAD engagement over VPN, and ``"tun0".startswith("tunl")`` is False, which is
#: the point of spelling the prefix with the l. This list can only ever DEMOTE a
#: kernel verdict of ``TUNNEL``; it never overrides ``PHYSICAL``, so an operator
#: who renames a real NIC is not punished for the name they chose.
_KERNEL_BLIND_VIRTUAL_NAME_PREFIXES: tuple[str, ...] = ("tunl", "vnet")

#: Kinds whose addresses no remote AD target can dial back to BY DEFAULT, that
#: is, when no Active Directory asset is known to be on-link on the interface.
#: The kind is a proxy for "what this interface reaches", and it is a wrong
#: proxy on a hypervisor host: a VMware host-only ``vmnet`` adapter or a libvirt
#: ``virbr`` bridge is virtual, and the lab domain controllers sit directly on
#: its subnet. The discriminator is reachability: an asset on-link on the
#: interface reached it with no router in between, so it can reach us back
#: there (see :func:`kind_can_receive_callback`). Loopback is never promoted.
_NON_CALLBACK_INTERFACE_KINDS: frozenset[InterfaceKind] = frozenset(
    {
        InterfaceKind.BRIDGE,
        InterfaceKind.VIRTUAL_OTHER,
        InterfaceKind.LOOPBACK,
    }
)


def interface_name_is_virtual(interface_name: object) -> bool:
    """Return whether a NIC NAME looks like container/bridge/overlay plumbing.

    The BEST-EFFORT FALLBACK, not the primary classification: prefer
    :func:`resolve_interface_kind` (kernel-first), which consults this only where
    the OS declines to type the interface. Kept as a public, named function
    because "what the name suggests" and "what the kernel knows" are genuinely
    different claims, and collapsing them would hide which one answered.

    The classification is NAME-based (see
    :data:`_VIRTUAL_INTERFACE_NAME_PREFIXES`) and case-insensitive. VPN tunnels
    an operator legitimately pivots through (``tun``/``tap``/``wg``/
    ``tailscale``/``zt``/``ppp``) are NOT virtual by this test: ``tun0`` is the
    callback interface for an HTB or GOAD engagement over VPN.
    """

    name = str(interface_name or "").strip().lower()
    if not name:
        return False
    if name in _VIRTUAL_INTERFACE_NAMES:
        return True
    return name.startswith(_VIRTUAL_INTERFACE_NAME_PREFIXES)


def resolve_interface_kind(interface_name: object) -> InterfaceKind:
    """Return what kind of interface this is, asking the kernel first.

    The SSOT for "what is this interface" everywhere in ADscan that has to decide
    whether an address can receive a coerced callback. The kernel is the
    authority (:func:`adscan_core.pal.net.interface_kind` reads
    ``/sys/class/net``); this function adds the two policy adjustments the kernel
    cannot make on its own, and nothing else:

    * A kernel verdict of ``TUNNEL`` whose NAME is known hypervisor or CNI
      plumbing is demoted (see
      :data:`_KERNEL_BLIND_VIRTUAL_NAME_PREFIXES`). ``ARPHRD_TUNNEL`` and a
      ``tun_flags`` attribute are the same bytes for a Calico ``tunl0``, a
      libvirt guest tap and an operator's own OpenVPN ``tun0``.
    * When the OS says ``UNKNOWN`` (Windows, or an unreadable ``/sys``) the NAME
      heuristic answers instead: a recognised plumbing name reads
      ``VIRTUAL_OTHER``, anything else stays ``UNKNOWN``. ``UNKNOWN`` is left as
      ``UNKNOWN`` rather than promoted to ``PHYSICAL``, because "the OS did not
      say" is not evidence of a real NIC, and the consumers below already treat
      it as usable without needing it relabelled.

    Why the kernel and not the name. A bridge-mode container (macOS Docker
    Desktop, or any run without ``--network host``) sees its own ``eth0``, a veth
    end carrying an address no AD target can dial. ``eth0`` is a real NIC's name
    by every naming convention there is, so no name list can ever demote it,
    while the kernel files it under ``devices/virtual/net`` with no backing
    device. A VMware ``vmnet`` adapter types the same way (virtual, no backing
    device); whether a target can call back there is NOT decided by the kind
    alone but by whether an AD asset is on-link on it (see
    :func:`kind_can_receive_callback`), because on a hypervisor lab host the
    domain controllers live on exactly that adapter's subnet.
    """

    # Linux interface names are case-SENSITIVE, so the kernel lookup gets the
    # name verbatim; only the name comparisons below fold case.
    raw = str(interface_name or "").strip()
    name = raw.lower()
    try:
        kind = pal_net.interface_kind(raw)
    except Exception:  # noqa: BLE001 - inconclusive, fall through to the name
        kind = InterfaceKind.UNKNOWN

    if kind is InterfaceKind.UNKNOWN:
        if interface_name_is_virtual(name):
            return InterfaceKind.VIRTUAL_OTHER
        return InterfaceKind.UNKNOWN
    if kind is InterfaceKind.TUNNEL and name.startswith(
        _KERNEL_BLIND_VIRTUAL_NAME_PREFIXES
    ):
        return InterfaceKind.VIRTUAL_OTHER
    return kind


def interface_can_receive_callback(
    interface_name: object,
    *,
    asset_ips: Iterable[str] | None = None,
    networks: Iterable[str] | None = None,
    addresses: Iterable[str] | None = None,
    route_lookup: RouteLookup | None = None,
) -> bool:
    """Return whether a target could dial back to an address on this interface.

    ``False`` only for a kind that provably reaches nothing off this host (a
    container bridge, virtual plumbing, loopback) AND on which no known AD asset
    is on-link. A real NIC, a VLAN or bond, a tunnel, and an interface the OS
    declines to type all return ``True``: "unknown" must never read as
    "unusable", or an unrecognised Windows adapter would silently lose the
    operator their callback address.

    Args:
        interface_name: The interface to judge.
        asset_ips: In-scope AD asset addresses known so far. When one of them is
            on-link on this interface (:func:`count_on_link_assets`) a bridge or
            virtual interface is callback-capable: that is the hypervisor lab
            network the domain controllers live on. ``None`` judges by kind only.
        networks, addresses, route_lookup: Injectable facts for
            :func:`count_on_link_assets` (tests); default to the PAL and the
            kernel route.
    """

    kind = resolve_interface_kind(interface_name)
    on_link = 0
    if asset_ips is not None and kind in _NON_CALLBACK_INTERFACE_KINDS:
        on_link = count_on_link_assets(
            interface_name,
            asset_ips,
            networks=networks,
            addresses=addresses,
            route_lookup=route_lookup,
        )
    return kind_can_receive_callback(kind, on_link_assets=on_link)


def kind_can_receive_callback(kind: InterfaceKind, *, on_link_assets: int = 0) -> bool:
    """Return whether an interface of ``kind`` can receive a coerced callback.

    The policy half of :func:`interface_can_receive_callback`, for a caller that
    already holds the kind (or injects one in a test) and must not re-ask the
    kernel.

    ``on_link_assets`` is how many in-scope AD assets are directly connected to
    the interface (same subnet, the kernel routes to them through it with no
    gateway). Any on-link asset makes a bridge or virtual interface
    callback-capable, because that asset reaches us there without a router: a
    VMware ``vmnet`` or a libvirt ``virbr`` the lab domain controllers live on.
    A bridge-mode container's veth end stays non-callback, because its AD
    assets are only reached THROUGH its gateway, never on-link. Loopback is
    never callback-capable.
    """

    if kind is InterfaceKind.LOOPBACK:
        return False
    if on_link_assets > 0:
        return True
    return kind not in _NON_CALLBACK_INTERFACE_KINDS


def _ipv4_or_none(value: object) -> str | None:
    text = str(value or "").strip()
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if parsed.version != 4 or parsed.is_unspecified or parsed.is_loopback:
        return None
    return str(parsed)


def _default_route_lookup(target: str) -> str | None:
    # Lazy: the egress guard is engine plumbing, and the web backend (which
    # imports this module) never passes assets, so it never reaches this.
    from adscan_core.net_egress_guard import route_source_ip  # noqa: PLC0415

    return route_source_ip(target)


def count_on_link_assets(
    interface_name: object,
    asset_ips: Iterable[str],
    *,
    networks: Iterable[str] | None = None,
    addresses: Iterable[str] | None = None,
    route_lookup: RouteLookup | None = None,
) -> int:
    """Count the AD assets directly connected to ``interface_name`` (on-link).

    An asset is on-link when BOTH hold:

    * it lies inside one of the interface's own connected IPv4 networks (its
      address and netmask, the subnet the kernel installs a gatewayless route
      for), and
    * the kernel's route toward it leaves with a source address that belongs to
      this interface, so no more specific route sends it elsewhere (a VPN that
      captures the subnet, a second NIC on an overlapping range).

    No packet is sent: the route is a connected UDP socket's ``getsockname``.
    A failed lookup is inconclusive and counts nothing. Never raises.

    Args:
        interface_name: The interface to test.
        asset_ips: Candidate asset addresses (non-IPv4 values are skipped).
        networks: The interface's connected networks as CIDR strings (defaults
            to :func:`adscan_core.pal.net.interface_ipv4_networks_for`).
        addresses: The interface's IPv4 addresses (defaults to the PAL).
        route_lookup: ``target -> source ip`` (defaults to the kernel route).
    """

    name = str(interface_name or "").strip()
    if not name:
        return 0
    try:
        nets_raw = (
            list(networks)
            if networks is not None
            else pal_net.interface_ipv4_networks_for(name)
        )
        nets = []
        for raw in nets_raw or []:
            try:
                net = ipaddress.ip_network(str(raw), strict=False)
            except ValueError:
                continue
            # A default-route-sized "network" says nothing about adjacency.
            if net.version == 4 and net.prefixlen > 0:
                nets.append(net)
        if not nets:
            return 0
        own = {
            ip
            for ip in (
                _ipv4_or_none(a)
                for a in (
                    addresses
                    if addresses is not None
                    else pal_net.interface_ipv4_addresses_for(name)
                )
                or []
            )
            if ip
        }
        if not own:
            return 0
        lookup = route_lookup or _default_route_lookup
        count = 0
        for raw in asset_ips or []:
            ip = _ipv4_or_none(raw)
            if ip is None:
                continue
            parsed = ipaddress.ip_address(ip)
            if not any(parsed in net for net in nets):
                continue
            try:
                source = _ipv4_or_none(lookup(ip))
            except Exception:  # noqa: BLE001 - inconclusive for this asset
                source = None
            if source is not None and source in own:
                count += 1
        return count
    except Exception:  # noqa: BLE001 - inconclusive: judge by kind only
        return 0


def on_link_asset_counts(
    interfaces: Mapping[str, Iterable[str]] | Iterable[str],
    asset_ips: Iterable[str],
) -> dict[str, int]:
    """Return ``name -> on-link asset count`` for several interfaces at once."""

    assets = list(asset_ips or [])
    names = interfaces.keys() if isinstance(interfaces, Mapping) else interfaces
    return {str(name): count_on_link_assets(name, assets) for name in names}


def describe_interface_kind(kind: InterfaceKind, *, on_link_assets: int = 0) -> str:
    """Return a short operator-facing note on what ``kind`` means for a callback.

    Used to ANNOTATE an interface the operator is choosing, never to hide it:
    inside a bridge-mode container the only interface is a veth end, and a
    picker that removed it would leave the operator nothing to choose.
    A bridge or virtual interface with an on-link AD asset is described as the
    lab network it is, never as one a target cannot call back to.
    """

    if on_link_assets > 0 and kind is not InterfaceKind.LOOPBACK and (
        kind in _NON_CALLBACK_INTERFACE_KINDS
    ):
        return "virtual interface, AD hosts on this subnet can call back here"

    notes = {
        # Only shown for a kind with NO on-link AD asset; a hypervisor bridge the
        # domain controllers sit on is callback-capable and reads as such.
        InterfaceKind.BRIDGE: "container bridge, a target cannot call back here",
        InterfaceKind.VIRTUAL_OTHER: "virtual interface, a target cannot call back here",
        InterfaceKind.LOOPBACK: "loopback, a target cannot call back here",
        InterfaceKind.TUNNEL: "tunnel",
        InterfaceKind.STACKED: "VLAN or bond",
    }
    return notes.get(kind, "")


__all__ = [
    "count_on_link_assets",
    "describe_interface_kind",
    "interface_can_receive_callback",
    "interface_name_is_virtual",
    "kind_can_receive_callback",
    "on_link_asset_counts",
    "resolve_interface_kind",
]
