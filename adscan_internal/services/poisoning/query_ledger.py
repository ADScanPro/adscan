"""Bounded debug record of what a name-resolution responder saw and decided.

Without it, a poisoning job that captured nothing is ambiguous: the responder
may never have received a query (wrong interface, no broadcast traffic on the
segment), or it may have answered and no authentication came back (the
querier ignored the answer, or SMB/HTTP never reached the listener). This
ledger records, at debug level, each query the responder sees (protocol,
querying address, requested name) and the decision taken for it (answered, or
skipped with its reason).

It is bounded so a chatty segment cannot flood the log:

* the first occurrence of each ``(querying address, name, decision)`` is logged
  once, as it arrives;
* repeats are only counted, and a periodic summary (one line per protocol per
  interval, only when something arrived) gives the totals per decision and the
  most repeated queries;
* at most ``max_keys`` distinct triples are tracked; anything past that is
  counted as overflow and still appears in the per-decision totals.

Names and addresses go through ``mark_sensitive`` so they stay readable in the
debug log and are scrubbed from telemetry. The ledger is owned by one
responder and used only from its event-loop task, so it needs no lock.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable

from adscan_internal.rich_output import mark_sensitive, print_info_debug

ANSWERED = "answered"

# Skip reasons. One token per meaning; the debug line spells them out.
SKIP_OWN_ADDRESS = "own_address"
SKIP_IP_DENYLIST = "ip_denylist"
SKIP_OUT_OF_SCOPE = "out_of_scope"
SKIP_OWN_PROBE = "own_probe"
SKIP_NAME_FILTERED = "name_filtered"
SKIP_NO_IPV4 = "no_ipv4"
SKIP_NO_REPLY = "no_reply"
SKIP_NO_SOCKET = "no_socket"
SKIP_UNPARSED = "unparsed"

# Datagrams the responder must not even read as queries: they arrived on
# another interface, or from an address outside this interface's networks.
# They are counted per source network, never itemised per querier.
DROP_OTHER_INTERFACE = "other_interface"
DROP_ARRIVAL_UNKNOWN = "arrival_unknown"
DROP_OFF_SUBNET = "off_subnet"
DROP_SOURCE_UNREADABLE = "source_unreadable"

_DROP_TEXT: dict[str, str] = {
    DROP_OTHER_INTERFACE: "arrived on another interface",
    DROP_ARRIVAL_UNKNOWN: "arrival interface not reported",
    DROP_OFF_SUBNET: "source outside this interface's networks",
    DROP_SOURCE_UNREADABLE: "source address not readable",
}

_DECISION_TEXT: dict[str, str] = {
    ANSWERED: "answered",
    SKIP_OWN_ADDRESS: "skipped (our own address)",
    SKIP_IP_DENYLIST: "skipped (querier on the deny list)",
    SKIP_OUT_OF_SCOPE: "skipped (querier outside the engagement scope)",
    SKIP_OWN_PROBE: "skipped (our own probe)",
    SKIP_NAME_FILTERED: "skipped (name not in the allow list)",
    SKIP_NO_IPV4: "skipped (no IPv4 address to advertise)",
    SKIP_NO_REPLY: "skipped (no answer could be built for this query)",
    SKIP_NO_SOCKET: "skipped (responder socket not ready)",
    SKIP_UNPARSED: "skipped (datagram is not a query)",
}

DEFAULT_SUMMARY_INTERVAL_SECONDS = 60.0
DEFAULT_MAX_KEYS = 1024
_SUMMARY_TOP = 5

_Key = tuple[str, str, str]


def source_network_label(source_ip: str) -> str:
    """The network a discarded datagram came from, as a /24 (or /64) label."""

    import ipaddress  # noqa: PLC0415

    try:
        address = ipaddress.ip_address(str(source_ip or "").strip().split("%", 1)[0])
    except ValueError:
        return "unreadable source"
    prefix = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def drop_text(reason: str) -> str:
    """Human wording of why a datagram was discarded unread."""

    return _DROP_TEXT.get(reason, reason)


def decision_text(decision: str) -> str:
    """Human wording of a decision token (the token itself when unknown)."""

    return _DECISION_TEXT.get(decision, decision)


class QueryLedger:
    """Per-responder, bounded record of queries seen and decisions taken."""

    def __init__(
        self,
        protocol: str,
        *,
        summary_interval: float = DEFAULT_SUMMARY_INTERVAL_SECONDS,
        max_keys: int = DEFAULT_MAX_KEYS,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], object] = print_info_debug,
    ) -> None:
        self._protocol = protocol
        self._summary_interval = max(1.0, float(summary_interval))
        self._max_keys = max(1, int(max_keys))
        self._clock = clock
        self._log = log
        self._seen: dict[_Key, int] = {}
        self._interval_keys: Counter[_Key] = Counter()
        self._interval_totals: Counter[str] = Counter()
        self._interval_overflow = 0
        self._overall_totals: Counter[str] = Counter()
        self._overflow = 0
        self._interval_drops: Counter[tuple[str, str]] = Counter()
        self._overall_drops: Counter[tuple[str, str]] = Counter()
        self._interval_started = clock()

    # -- recording ---------------------------------------------------------

    def record(self, *, querier_ip: str, queried_name: str, decision: str) -> None:
        """Record one query and its decision. Never raises."""

        try:
            self._record(querier_ip, queried_name, decision)
        except Exception:  # noqa: BLE001 - observability must never break a responder
            return

    def _record(self, querier_ip: str, queried_name: str, decision: str) -> None:
        name = str(queried_name or "")
        key: _Key = (str(querier_ip or ""), name.casefold(), decision)
        self._overall_totals[decision] += 1
        self._interval_totals[decision] += 1
        if key in self._seen:
            self._seen[key] += 1
            self._interval_keys[key] += 1
        elif len(self._seen) < self._max_keys:
            self._seen[key] = 1
            self._interval_keys[key] += 1
            self._log(
                f"poisoner {self._protocol}: query from "
                f"{mark_sensitive(key[0], 'ip')} for "
                f"{mark_sensitive(name or '-', 'hostname')}: {decision_text(decision)}"
            )
        else:
            self._overflow += 1
            self._interval_overflow += 1
        self._maybe_summarize()

    def record_out_of_interface_scope(self, *, source_ip: str, reason: str) -> None:
        """Count one datagram discarded before it was read as a query. Never raises.

        Only the count and the source network are kept: a neighbouring network
        can send hundreds of these a minute, and none of them is a query this
        responder was asked to see.
        """

        try:
            key = (reason, source_network_label(source_ip))
            self._interval_drops[key] += 1
            self._overall_drops[key] += 1
            self._maybe_summarize()
        except Exception:  # noqa: BLE001 - observability must never break a responder
            return

    # -- summaries ---------------------------------------------------------

    def _maybe_summarize(self) -> None:
        if self._clock() - self._interval_started >= self._summary_interval:
            self.summarize()

    def summarize(self, *, final: bool = False) -> None:
        """Log the interval summary (if anything arrived) and start a new one."""

        try:
            self._summarize(final=final)
        except Exception:  # noqa: BLE001 - observability must never break a responder
            pass
        finally:
            self._interval_keys.clear()
            self._interval_totals.clear()
            self._interval_drops.clear()
            self._interval_overflow = 0
            self._interval_started = self._clock()

    def _summarize_drops(self, *, final: bool) -> None:
        drops = self._overall_drops if final else self._interval_drops
        count = sum(drops.values())
        if count == 0:
            return
        label = "total" if final else f"last {int(self._summary_interval)}s"
        parts = ", ".join(
            f"{n} from {mark_sensitive(network, 'ip')} ({_DROP_TEXT.get(reason, reason)})"
            for (reason, network), n in sorted(
                drops.items(), key=lambda item: (-item[1], item[0])
            )[:_SUMMARY_TOP * 2]
        )
        self._log(
            f"poisoner {self._protocol}: {label}: {count} datagrams discarded "
            f"unanswered, outside this interface's scope: {parts}"
        )

    def _summarize(self, *, final: bool) -> None:
        self._summarize_drops(final=final)
        totals = self._overall_totals if final else self._interval_totals
        count = sum(totals.values())
        if count == 0:
            if final:
                self._log(f"poisoner {self._protocol}: stopped, no query was seen")
            return
        parts = ", ".join(
            f"{decision_text(decision)} {n}"
            for decision, n in sorted(totals.items(), key=lambda item: (-item[1], item[0]))
        )
        label = "total" if final else f"last {int(self._summary_interval)}s"
        line = f"poisoner {self._protocol}: {label}: {count} queries, {parts}"
        if not final:
            repeated = [(k, n) for k, n in self._interval_keys.most_common(_SUMMARY_TOP) if n > 1]
            if repeated:
                line += "; most repeated: " + ", ".join(
                    f"{mark_sensitive(k[0], 'ip')} {mark_sensitive(k[1] or '-', 'hostname')} "
                    f"{k[2]} x{n}"
                    for k, n in repeated
                )
        overflow = self._overflow if final else self._interval_overflow
        if overflow:
            line += f"; {overflow} not itemised (distinct-query cap {self._max_keys} reached)"
        self._log(line)

    # -- introspection (tests, summaries) ------------------------------------

    def totals(self) -> dict[str, int]:
        """Overall count per decision since the ledger was created."""

        return dict(self._overall_totals)

    def out_of_interface_scope_totals(self) -> dict[tuple[str, str], int]:
        """Overall discarded-datagram count per ``(reason, source network)``."""

        return dict(self._overall_drops)


__all__ = [
    "ANSWERED",
    "DEFAULT_MAX_KEYS",
    "DEFAULT_SUMMARY_INTERVAL_SECONDS",
    "DROP_ARRIVAL_UNKNOWN",
    "DROP_OFF_SUBNET",
    "DROP_OTHER_INTERFACE",
    "DROP_SOURCE_UNREADABLE",
    "QueryLedger",
    "SKIP_IP_DENYLIST",
    "SKIP_NAME_FILTERED",
    "SKIP_NO_IPV4",
    "SKIP_NO_REPLY",
    "SKIP_NO_SOCKET",
    "SKIP_OUT_OF_SCOPE",
    "SKIP_OWN_ADDRESS",
    "SKIP_OWN_PROBE",
    "SKIP_UNPARSED",
    "decision_text",
    "drop_text",
    "source_network_label",
]
