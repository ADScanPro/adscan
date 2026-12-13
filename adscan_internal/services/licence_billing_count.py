"""The account count a PRO licence's size band is taken from: ONE derivation.

Billing is client-facing money, so the band reads the client-facing account
population (:func:`adscan_internal.services.graph_queries.inventories.is_account_population_member`:
live, enabled, no inter-domain trust account, no managed service account),
never ``enabled_users.txt``, which is the attack inventory (it keeps gMSAs on
purpose). Two sources feed it and both go through :func:`count_population`:

* the collector's directory read, at the licence count point
  (:func:`count_from_collection`): the user objects it returned;
* the stored attack graph (:func:`count_from_graph`): at scan end, and when a
  resumed or replayed run analyses a stored directory without collecting it.

So the band a collection report carries and the band the scan end reports are
the same figure for the same directory.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception


def _domain_of(subject: Any) -> str:
    if isinstance(subject, dict):
        props = subject.get("properties") if isinstance(subject.get("properties"), dict) else subject
        return str(props.get("domain") or "")
    return str(getattr(subject, "domain", "") or "")


def count_population(subjects: Iterable[Any], domain: str) -> int:
    """User subjects of ``domain`` that are in the account population (graph nodes or collector nodes)."""
    from adscan_internal.services.graph_queries.inventories import (  # noqa: PLC0415
        is_account_population_member,
    )

    wanted = str(domain or "").strip().rstrip(".").upper()
    total = 0
    for subject in subjects:
        kind = subject.get("kind") if isinstance(subject, dict) else getattr(subject, "kind", None)
        if kind != "User":
            continue
        if wanted and _domain_of(subject).strip().rstrip(".").upper() != wanted:
            continue
        if is_account_population_member(subject):
            total += 1
    return total


def count_from_collection(result: Any, domain: str) -> int | None:
    """The population the directory read returned. ``None`` when it cannot be counted. Never raises."""
    try:
        nodes = getattr(result, "nodes", None) or {}
        return count_population(nodes.values(), domain)
    except Exception as exc:  # noqa: BLE001 - the band then waits for the scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def count_from_graph(shell: Any, domain: str) -> int | None:
    """The population of ``domain`` in its stored attack graph. ``None`` when there is none. Never raises."""
    try:
        from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415

        graph = load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph, dict) else None
        if not isinstance(nodes, dict) or not nodes:
            return None
        return count_population(nodes.values(), domain)
    except Exception as exc:  # noqa: BLE001 - a band is never worth a crash
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = ["count_from_collection", "count_from_graph", "count_population"]
