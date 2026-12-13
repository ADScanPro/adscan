"""Time to domain compromise per starting position, measured by this process.

One run can prove two starting positions (an authenticated scan that also
listens for broadcast name resolution): the domain account the client supplied,
and the network alone, with no account. Each has its own clock, and the report
states each figure with its own route, never one route's time under the other's
starting position (a 15.1.0 cover once paired "with no credentials" with the
supplied account's time).

This module keeps the two monotonic instants that are not already on the shell
(when the broadcast listener became ready, and when each credential provenance
was first recorded) and folds them into the ``time_to_compromise_by_start``
block of ``scan_summary.json`` (schema 1.4). Everything here is monotonic: the
wall clock is stepped mid-scan for Kerberos, so ``at`` timestamps are never
subtracted.

The network figure in a scan that started from an account is measured from
the listener becoming ready to the later of (a) the first recovery of a
credential captured by answering a broadcast lookup, for an account the stamped
tier grades ``tier0_direct``, and (b) proven domain compromise. Without both,
there is no network figure: a capture that never led to a domain-control
account is not a route to compromise.

Shell attributes only (never ``domains_data``), so nothing here reaches the
persisted workspace JSON. Best-effort: never raises.
"""

from __future__ import annotations

import time
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

#: Starting-position keys of ``time_to_compromise_by_start``.
START_SUPPLIED_ACCOUNT = "supplied_account"
START_NETWORK_POSITION = "network_position"

#: Scan entry tokens of ``scan_entry``.
SCAN_ENTRY_AUTHENTICATED = "authenticated"
SCAN_ENTRY_UNAUTHENTICATED = "unauthenticated"

#: How the network route was reached, when this module measured it.
VIA_BROADCAST_POISONING = "broadcast_poisoning"

#: The provenance slug a credential recovered from an answered broadcast
#: capture carries (``credential_harvest_record.CAPTURE_POISONING``).
_POISONING_ORIGIN = "poisoning"
_TIER0_DIRECT = "tier0_direct"

_LISTEN_ATTR = "_scan_poisoning_listen_started"
_ORIGIN_TIMES_ATTR = "_scan_credential_origin_times"


def record_poisoning_listen_start(shell: Any) -> None:
    """Remember when the first broadcast listener of this run became ready."""
    try:
        if getattr(shell, _LISTEN_ATTR, None) is None:
            setattr(shell, _LISTEN_ATTR, time.monotonic())
    except Exception:  # noqa: BLE001 - a minimal shell stand-in has no attributes
        pass


def record_credential_origin_time(shell: Any, *, domain: str, username: str, origin: str) -> None:
    """Remember when ``username``'s credential first came from ``origin`` in this run."""
    try:
        times = getattr(shell, _ORIGIN_TIMES_ATTR, None)
        if not isinstance(times, dict):
            times = {}
            setattr(shell, _ORIGIN_TIMES_ATTR, times)
        key = (
            str(domain or "").strip().lower(),
            str(username or "").strip().lower(),
            str(origin or "").strip().lower(),
        )
        times.setdefault(key, time.monotonic())
    except Exception:  # noqa: BLE001 - a minimal shell stand-in has no attributes
        pass


def scan_entry(shell: Any) -> str | None:
    """``authenticated`` or ``unauthenticated``: how this scan started, or ``None``."""
    mode = str(getattr(shell, "scan_mode", "") or "").strip().lower()
    if mode == "auth":
        return SCAN_ENTRY_AUTHENTICATED
    if mode == "unauth":
        return SCAN_ENTRY_UNAUTHENTICATED
    return None


def _minutes(start: Any, end: Any) -> float | None:
    if not isinstance(start, (int, float)) or not isinstance(end, (int, float)):
        return None
    if isinstance(start, bool) or isinstance(end, bool):
        return None
    return round(max(0.0, float(end) - float(start)) / 60.0, 2)


def _tier0_direct(workspace_dir: str, domain: str, username: str, cache: dict[str, Any]) -> bool:
    """Whether the stamped tier grades ``username`` of ``domain`` Tier 0 direct."""
    try:
        if domain not in cache:
            from adscan_internal.services.affected_assets_struct import (  # noqa: PLC0415
                load_asset_index,
            )

            cache[domain] = load_asset_index(workspace_dir, domain)
        node = cache[domain].lookup(username)
        return bool(node) and str(getattr(node, "tier", "") or "") == _TIER0_DIRECT
    except Exception as exc:  # noqa: BLE001 - no graph means no proven tier
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def network_capture_time(shell: Any, workspace_dir: str) -> float | None:
    """Monotonic instant the first Tier 0 direct credential came from a broadcast capture."""
    times = getattr(shell, _ORIGIN_TIMES_ATTR, None)
    if not isinstance(times, dict) or not workspace_dir:
        return None
    cache: dict[str, Any] = {}
    found: list[float] = []
    for (domain, username, origin), at in times.items():
        if origin != _POISONING_ORIGIN or not isinstance(at, (int, float)):
            continue
        if _tier0_direct(workspace_dir, domain, username, cache):
            found.append(float(at))
    return min(found) if found else None


def build_time_to_compromise_by_start(
    shell: Any, workspace_dir: str, *, domain_compromised: bool
) -> dict[str, Any]:
    """The ``time_to_compromise_by_start`` block: one entry per proven starting position.

    Empty when the domain was not compromised. ``supplied_account`` is the
    scan-start-to-compromise time of a scan that started from an account;
    ``network_position`` is either that same time for a scan that started
    unauthenticated, or the listener-to-compromise time measured above.
    """
    out: dict[str, Any] = {}
    try:
        if not domain_compromised:
            return out
        compromise = getattr(shell, "_scan_compromise_time", None)
        scan_start = getattr(shell, "scan_start_time", None)
        entry = scan_entry(shell)
        overall = _minutes(scan_start, compromise)
        if entry == SCAN_ENTRY_AUTHENTICATED and overall:
            out[START_SUPPLIED_ACCOUNT] = {"minutes": overall}
        elif entry == SCAN_ENTRY_UNAUTHENTICATED and overall:
            out[START_NETWORK_POSITION] = {"minutes": overall}
            return out
        listen = getattr(shell, _LISTEN_ATTR, None)
        capture = network_capture_time(shell, workspace_dir)
        if listen is None or capture is None or not isinstance(compromise, (int, float)):
            return out
        minutes = _minutes(listen, max(float(capture), float(compromise)))
        if minutes:
            out[START_NETWORK_POSITION] = {"minutes": minutes, "via": VIA_BROADCAST_POISONING}
    except Exception as exc:  # noqa: BLE001 - best effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return out


__all__ = [
    "SCAN_ENTRY_AUTHENTICATED",
    "SCAN_ENTRY_UNAUTHENTICATED",
    "START_NETWORK_POSITION",
    "START_SUPPLIED_ACCOUNT",
    "VIA_BROADCAST_POISONING",
    "build_time_to_compromise_by_start",
    "network_capture_time",
    "record_credential_origin_time",
    "record_poisoning_listen_start",
    "scan_entry",
]
