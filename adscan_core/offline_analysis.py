"""Offline analysis: a run that computes over a saved workspace and contacts no host.

``adscan remediation`` (the remediation plan and its "what if" simulations, run
from the CLI or by the platform's worker) loads a workspace and recomputes its
attack paths. It promises to contact no host of the assessed environment: no
directory query, no Kerberos ticket, no clock probe, no name resolution. Every
input is already in the workspace.

This module is the single source of truth for that promise:

* :func:`begin_offline_analysis` arms it for the process, and
  :func:`offline_analysis_active` is what every network FALLBACK asks before it
  runs (the recursive-membership LDAP fallback, the shell LDAP query seam, the
  clock guard, the workspace loader's DNS restore). A fallback that is not
  allowed returns "unknown" and records the gap with :func:`note_offline_gap`;
  it never guesses and never reaches the network.
* the socket-level net under those checks is the offline analysis hold of
  ``adscan_core.net_egress_guard``: a contact that slips past every check is
  refused before any packet leaves, and reported as a defect.

Kept separate from ``adscan_core.offline`` (``ADSCAN_OFFLINE``), which closes
the product's EXTERNAL services (telemetry, wordlists, lookups). An offline
analysis closes the ASSESSED environment; the two are independent.

Dependency-light (stdlib plus ``adscan_core``), so the launcher, the engine and
tests can read it.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

_lock = threading.Lock()
_active = False
_gaps: Counter[str] = Counter()

#: Gap kind: a principal's group membership the workspace does not hold, which
#: a live run would have read from the directory.
GAP_MEMBERSHIP = "membership_not_in_workspace"

#: Gap kind: a directory query a live run would have sent.
GAP_DIRECTORY_QUERY = "directory_query_skipped"


def begin_offline_analysis(
    *, addresses: Iterable[Any] = (), name_suffixes: Iterable[Any] = ()
) -> None:
    """Arm the offline analysis for this process (idempotent; updates the hold).

    Args:
        addresses: Addresses the workspace records for the environment.
        name_suffixes: The environment's DNS suffixes (its domains).
    """
    global _active  # noqa: PLW0603
    from adscan_core import net_egress_guard  # noqa: PLC0415

    with _lock:
        _active = True
    net_egress_guard.hold_offline_analysis(addresses=addresses, name_suffixes=name_suffixes)


def end_offline_analysis() -> None:
    """Disarm the offline analysis and release the socket hold."""
    global _active  # noqa: PLW0603
    from adscan_core import net_egress_guard  # noqa: PLC0415

    with _lock:
        _active = False
        _gaps.clear()
    net_egress_guard.release_offline_analysis()


def offline_analysis_active(shell: Any = None) -> bool:
    """Whether this run is an offline analysis (process-wide, or flagged on ``shell``)."""
    if _active:
        return True
    return bool(shell is not None and getattr(shell, "offline_analysis", False))


def note_offline_gap(kind: str) -> None:
    """Record one lookup an offline analysis did not make (counted per kind)."""
    with _lock:
        _gaps[str(kind or "unknown")] += 1


def offline_gaps() -> dict[str, int]:
    """The lookups not made so far, by kind (empty when every input was present)."""
    with _lock:
        return dict(_gaps)


def environment_identity(domains_data: Mapping[str, Any] | None) -> tuple[list[str], list[str]]:
    """``(addresses, dns suffixes)`` a workspace records for its environment.

    Read from ``domains_data``: every domain name (its suffix) and every
    address-shaped value of the controller fields. Best-effort; anything not
    an address is left to the hold's private-range rule.
    """
    addresses: list[str] = []
    suffixes: list[str] = []
    if not isinstance(domains_data, Mapping):
        return addresses, suffixes
    for name, entry in domains_data.items():
        if str(name or "").strip():
            suffixes.append(str(name).strip())
        if not isinstance(entry, Mapping):
            continue
        for key in ("dc_ip", "pdc", "pdc_ip", "dcs", "dc_ips", "dns"):
            value = entry.get(key)
            values = value if isinstance(value, (list, tuple, set)) else [value]
            for item in values:
                text = str(item or "").strip()
                if text and any(ch.isdigit() for ch in text) and ("." in text or ":" in text):
                    addresses.append(text)
    return addresses, suffixes


__all__ = (
    "GAP_DIRECTORY_QUERY",
    "GAP_MEMBERSHIP",
    "begin_offline_analysis",
    "end_offline_analysis",
    "environment_identity",
    "note_offline_gap",
    "offline_analysis_active",
    "offline_gaps",
)
