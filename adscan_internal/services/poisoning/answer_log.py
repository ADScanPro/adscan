"""Which host ADscan's poisoners answered, on which interface, by which protocol.

A broadcast-poisoning capture arrives on the shared SMB capture listener with
only the address it came from. To tell the client WHERE poisoning worked (which
segment, which protocol the host fell back to, which name it was looking up),
each poisoned answer is logged here as the poisoner sends it, and a capture is
matched to the answer ADscan sent to the same address.

A capture with no matching answer was not produced by a poisoned answer from
ADscan (a share bait, a coerced authentication, or a host that authenticated on
its own): it is never attributed to a segment or a protocol.

Thread-safe (``threading.Lock``): the poisoners run on their job's private event
loop and the capture handlers on consumer threads, so no asyncio primitive is
shared. Bounded: at most :data:`MAX_HOSTS_PER_INTERFACE` answered hosts are kept
per interface (oldest dropped), plus a per-protocol answer count that is never
truncated, so memory does not grow with the client's network.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

#: Answered hosts kept per interface. A segment with more broadcasting hosts
#: keeps the most recent ones for capture matching; counts stay complete.
MAX_HOSTS_PER_INTERFACE = 4096

#: Client-facing protocol names, keyed by the poisoner's token.
PROTOCOL_LABELS: dict[str, str] = {"llmnr": "LLMNR", "nbtns": "NBT-NS", "mdns": "mDNS"}


@dataclass(frozen=True, slots=True)
class PoisonedAnswer:
    """One poisoned answer ADscan sent."""

    interface: str
    protocol: str
    victim_ip: str
    queried_name: str
    at: str


class AnswerLog:
    """The poisoned answers of this process, by interface."""

    def __init__(self, *, max_hosts: int = MAX_HOSTS_PER_INTERFACE) -> None:
        self._lock = threading.Lock()
        self._max_hosts = max(1, int(max_hosts))
        self._by_interface: dict[str, OrderedDict[str, PoisonedAnswer]] = {}
        self._counts: dict[str, dict[str, int]] = {}
        # (interface, host address, requested name) -> how often it was seen and
        # when first and last. The client reads the pattern (a name asked every
        # few minutes points at something scheduled); ADscan states no cause.
        self._requests: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
        self._dropped_requests = 0

    def record(self, interface: str, protocol: str, victim_ip: str, queried_name: str) -> None:
        """Log one answer. Never raises."""
        iface = str(interface or "").strip()
        ip = str(victim_ip or "").strip()
        proto = str(protocol or "").strip().lower()
        if not iface or not ip or not proto:
            return
        answer = PoisonedAnswer(
            interface=iface,
            protocol=proto,
            victim_ip=ip,
            queried_name=str(queried_name or "").strip(),
            at=datetime.now(UTC).replace(microsecond=0).isoformat(),
        )
        with self._lock:
            hosts = self._by_interface.setdefault(iface, OrderedDict())
            hosts.pop(ip, None)
            hosts[ip] = answer
            while len(hosts) > self._max_hosts:
                hosts.popitem(last=False)
            counts = self._counts.setdefault(iface, {})
            counts[proto] = counts.get(proto, 0) + 1
            key = (iface, ip, answer.queried_name.casefold())
            entry = self._requests.get(key)
            if entry is None:
                entry = {
                    "interface": iface,
                    "source_ip": ip,
                    "queried_name": answer.queried_name,
                    "protocols": [],
                    "count": 0,
                    "first_seen": answer.at,
                    "last_seen": answer.at,
                }
                self._requests[key] = entry
            entry["count"] += 1
            entry["last_seen"] = answer.at
            if proto not in entry["protocols"]:
                entry["protocols"].append(proto)
            self._requests.move_to_end(key)
            while len(self._requests) > self._max_hosts * 4:
                self._requests.popitem(last=False)
                self._dropped_requests += 1

    def find(self, source_ip: str) -> PoisonedAnswer | None:
        """The latest answer ADscan sent to ``source_ip`` on any interface."""
        ip = str(source_ip or "").strip().removeprefix("::ffff:")
        if not ip:
            return None
        with self._lock:
            latest: PoisonedAnswer | None = None
            for hosts in self._by_interface.values():
                answer = hosts.get(ip)
                if answer is not None and (latest is None or answer.at >= latest.at):
                    latest = answer
            return latest

    def answer_counts(self) -> dict[str, dict[str, int]]:
        """``{interface: {protocol: answers sent}}``, a copy."""
        with self._lock:
            return {iface: dict(counts) for iface, counts in self._counts.items()}

    def requests(self) -> list[dict[str, Any]]:
        """Every (interface, host, requested name) seen, with count and first/last seen."""
        with self._lock:
            return [dict(entry, protocols=list(entry["protocols"])) for entry in self._requests.values()]

    def dropped_requests(self) -> int:
        """How many (host, name) entries the bound evicted, for the coverage block."""
        with self._lock:
            return self._dropped_requests

    def clear(self) -> None:
        with self._lock:
            self._by_interface.clear()
            self._counts.clear()
            self._requests.clear()
            self._dropped_requests = 0


#: The process-wide log. Plain data under a ``threading.Lock``, never an asyncio
#: object, so it is safe across the poisoners' event loops and consumer threads.
ANSWER_LOG = AnswerLog()


def capture_context(source_ip: str, *, coerced_by: Any = ()) -> dict[str, Any]:
    """What a capture from ``source_ip`` adds to its record: the matching answer.

    ``answered`` is False when ADscan sent no poisoned answer to that address, and
    then no interface, protocol or name is claimed.

    ``coerced_by`` names the coercion consumers of the shared capture that
    claimed this source while they were coercing it
    (``NtlmCaptureObservation.coerced_by``). Such a capture is the coercion's,
    whatever the poisoner answered that host before: the match here is by
    address, and a coerced host that also broadcast a lookup would otherwise be
    credited to poisoning. It is recorded ``answered`` False and ``coerced`` True.
    """
    ip = str(source_ip or "").strip().removeprefix("::ffff:")
    if any(str(item or "").strip() for item in (coerced_by or ())):
        return {"source_ip": ip, "answered": False, "coerced": True}
    answer = ANSWER_LOG.find(ip) if ip else None
    if answer is None:
        return {"source_ip": ip, "answered": False}
    return {
        "source_ip": ip,
        "answered": True,
        "interface": answer.interface,
        "protocol": answer.protocol,
        "queried_name": answer.queried_name,
    }


__all__ = [
    "ANSWER_LOG",
    "AnswerLog",
    "MAX_HOSTS_PER_INTERFACE",
    "PROTOCOL_LABELS",
    "PoisonedAnswer",
    "capture_context",
]
