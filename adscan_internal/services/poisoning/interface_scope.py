"""Which datagrams a responder may answer: one interface, and its own networks.

A responder (LLMNR, mDNS, NBT-NS, the mitm6 DNS and DHCPv6 answers) is started
for ONE interface, the one the assessment uses. Those protocols are link-local,
so a datagram it may answer arrives on that interface from an address on one of
that interface's own networks. A datagram that arrived on another interface of
the host, or from an address outside those networks, belongs to a network
nobody authorised, and is discarded before it is read as a query.

The UDP sockets enforce the interface themselves where the platform allows
(``scope_udp_socket_to_interface`` in ``vendor/asysocks``); this module is the
per-datagram check on top of it, and the only check where the platform cannot
bind a socket to an interface or report the arrival interface (Windows).

Every UDP responder answers through :meth:`InterfaceScope.refusal`; locked by
``tests/unit/services/test_udp_responders_check_interface_scope.py``.
"""

from __future__ import annotations

import ipaddress
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from adscan_internal.rich_output import mark_sensitive, print_info_debug
from adscan_internal.services.poisoning import query_ledger as ql

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")


@dataclass(frozen=True)
class InterfaceScope:
    """The interface a responder serves and the networks it may answer.

    ``ifindex`` is ``None`` when the arrival interface of a datagram cannot be
    compared (the platform does not report it, or the index is unknown); the
    source-network check then stands alone. With no readable network nothing
    is answered: an interface the engine cannot place is outside the scope.

    An IPv6 link-local source (``fe80::/10``) names no network by itself: the
    same address space exists on every interface. It is admitted only when
    ``ipv6_link_local`` is set, by a responder whose socket or capture is tied
    to this interface, and it still has to pass the arrival-interface check.
    """

    interface_name: str
    ifindex: int | None
    networks: tuple[_Network, ...]
    ipv6_link_local: bool = False

    @classmethod
    def build(
        cls,
        interface_name: str,
        *,
        ifindex: int | None,
        networks: Iterable[str],
        ipv6_link_local: bool = False,
    ) -> InterfaceScope:
        parsed: list[_Network] = []
        for raw in networks:
            try:
                network = ipaddress.ip_network(str(raw).strip(), strict=False)
            except ValueError:
                continue
            if network.version == 6 and network.subnet_of(_LINK_LOCAL_V6):
                continue  # link-local is the flag's business, never a network
            if network not in parsed:
                parsed.append(network)
        index = ifindex if isinstance(ifindex, int) and ifindex > 0 else None
        return cls(
            interface_name=interface_name,
            ifindex=index,
            networks=tuple(parsed),
            ipv6_link_local=bool(ipv6_link_local),
        )

    @property
    def checks_arrival_interface(self) -> bool:
        return self.ifindex is not None

    @property
    def answers_anything(self) -> bool:
        return bool(self.networks) or self.ipv6_link_local

    def refusal(self, source_ip: str, *, arrival_ifindex: int | None) -> str | None:
        """Why a datagram from ``source_ip`` is discarded, or ``None`` to read it.

        ``arrival_ifindex`` is the interface the kernel says the datagram
        arrived on (``None`` when it did not say).
        """

        text = str(source_ip or "").strip().split("%", 1)[0]
        if text.lower().startswith("::ffff:") and "." in text:
            text = text[7:]
        try:
            source = ipaddress.ip_address(text)
        except ValueError:
            return ql.DROP_SOURCE_UNREADABLE
        if self.ifindex is not None:
            if arrival_ifindex is None:
                return ql.DROP_ARRIVAL_UNKNOWN
            if arrival_ifindex != self.ifindex:
                return ql.DROP_OTHER_INTERFACE
        if source.version == 6 and source in _LINK_LOCAL_V6:
            return None if self.ipv6_link_local else ql.DROP_OFF_SUBNET
        for network in self.networks:
            if network.version == source.version and source in network:
                return None
        return ql.DROP_OFF_SUBNET

    def describe(self) -> str:
        """One debug phrase saying what is enforced, and what could not be."""

        if not self.answers_anything:
            return (
                f"no network could be read on {self.interface_name}: "
                "nothing will be answered"
            )
        names = [str(network) for network in self.networks]
        if self.ipv6_link_local:
            names.append(f"link-local addresses of {self.interface_name}")
        networks = ", ".join(names)
        if self.checks_arrival_interface:
            return (
                f"answers only datagrams that arrive on {self.interface_name} "
                f"from {networks}"
            )
        return (
            f"answers only sources in {networks}; the arrival interface of a "
            "datagram is not reported on this platform, so it is not checked"
        )


class ScopeDiscards:
    """Counts datagrams a responder discarded unread, per source network.

    For a responder without a query ledger. One aggregated debug line per
    interval (only when something was discarded) and one total at the end; a
    discarded datagram is never itemised. Thread-safe enough for its use: a
    counter increment per datagram, from one reader at a time.
    """

    def __init__(
        self,
        label: str,
        *,
        summary_interval: float = ql.DEFAULT_SUMMARY_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], object] = print_info_debug,
    ) -> None:
        self._label = label
        self._interval = max(1.0, float(summary_interval))
        self._clock = clock
        self._log = log
        self._interval_drops: Counter[tuple[str, str]] = Counter()
        self._overall: Counter[tuple[str, str]] = Counter()
        self._started = clock()

    def record(self, *, source_ip: str, reason: str) -> None:
        """Count one discarded datagram. Never raises."""

        try:
            key = (reason, ql.source_network_label(source_ip))
            self._interval_drops[key] += 1
            self._overall[key] += 1
            if self._clock() - self._started >= self._interval:
                self.summarize()
        except Exception:  # noqa: BLE001 - observability must never break a responder
            return

    def summarize(self, *, final: bool = False) -> None:
        """Log the interval (or total) line when something was discarded."""

        try:
            drops = self._overall if final else self._interval_drops
            count = sum(drops.values())
            if count:
                window = "total" if final else f"last {int(self._interval)}s"
                parts = ", ".join(
                    f"{n} from {mark_sensitive(network, 'ip')} ({ql.drop_text(reason)})"
                    for (reason, network), n in sorted(
                        drops.items(), key=lambda item: (-item[1], item[0])
                    )[:10]
                )
                self._log(
                    f"{self._label}: {window}: {count} datagrams discarded "
                    f"unanswered, outside this interface's scope: {parts}"
                )
        except Exception:  # noqa: BLE001
            pass
        finally:
            self._interval_drops.clear()
            self._started = self._clock()

    def totals(self) -> dict[tuple[str, str], int]:
        return dict(self._overall)


__all__ = ["InterfaceScope", "ScopeDiscards"]
