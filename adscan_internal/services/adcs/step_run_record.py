"""Which certification authority an executed AD CS step went through.

An AD CS step is one edge that can rest on several templates and several
authorities (its instances, ``adscan_core.reporting.adcs_step_instances``). The
run proves the step through ONE of them, and the client text names it. The
template is recorded by each execution branch (``template_used_for_run``); the
authority is resolved for every ESC by ONE function,
``attack_path_execution.resolve_esc_execution_ca``, so it is recorded there and
added to the step's status writes at the single status seam
(``attack_graph_service.update_edge_status_by_labels``), never per branch.

The record is per step: the route loop clears it before each step, and a write
for another relation never reads it.
"""

from __future__ import annotations

from typing import Any

from adscan_core.adcs_relations import is_adcs_relation
from adscan_core.reporting.adcs_step_instances import CA_HOST_USED_KEY, CA_USED_KEY

_ATTR = "_adcs_step_run_ca"


def begin_step(shell: Any) -> None:
    """Forget the authority recorded for the previous step."""
    try:
        setattr(shell, _ATTR, None)
    except Exception:  # noqa: BLE001 - a shell that refuses attributes records nothing
        return


def record_execution_ca(shell: Any, *, ca_name: str, ca_fqdn: str | None, ca_host: str = "") -> None:
    """Record the authority the step being executed resolved to."""
    name = str(ca_name or "").strip()
    host = str(ca_fqdn or "").strip().rstrip(".").lower()
    if not host and ca_host and not str(ca_host).replace(".", "").isdigit():
        host = str(ca_host).strip().rstrip(".").lower()
    if not (name or host):
        return
    try:
        setattr(shell, _ATTR, {CA_USED_KEY: name, CA_HOST_USED_KEY: host})
    except Exception:  # noqa: BLE001
        return


def with_execution_ca(shell: Any, relation: str, notes: dict[str, Any] | None) -> dict[str, Any] | None:
    """``notes`` plus the authority this AD CS step went through, when recorded."""
    if not is_adcs_relation(relation):
        return notes
    record = getattr(shell, _ATTR, None)
    if not isinstance(record, dict) or not record:
        return notes
    merged = dict(notes or {})
    for key, value in record.items():
        if value and not merged.get(key):
            merged[key] = value
    return merged


__all__ = ["begin_step", "record_execution_ca", "with_execution_ca"]
