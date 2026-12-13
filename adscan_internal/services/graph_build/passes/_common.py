"""Helpers shared by the derivation passes (bodies moved from ``collector/persistence.py``)."""

from __future__ import annotations

from typing import Any

from adscan_internal.services import attack_graph_service


def _upsert_derived_edge(
    graph: dict[str, Any],
    *,
    from_id: str,
    to_id: str,
    relation: str,
    notes: dict[str, Any],
    edge_index: "attack_graph_service.EdgeUpsertIndex",
    status: str = "discovered",
) -> int:
    edge = attack_graph_service.upsert_edge(
        graph,
        index=edge_index,
        from_id=from_id,
        to_id=to_id,
        relation=relation,
        edge_type="native_derived",
        status=status,
        notes=notes,
        log_creation=False,
    )
    return 1 if edge else 0


def _node_bool_property(node: Any, key: str) -> bool:
    return bool(node.properties.get(key))


def _node_list_property(node: Any, key: str) -> list[str]:
    value = node.properties.get(key)
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def host_identity_notes(node: dict[str, Any] | None, node_id: str) -> dict[str, Any]:
    """The host a technique runs on, as edge notes: label, DNS name, DN, node id.

    Carried on every step whose prose, finding or remediation has to name the
    computer even when the step's target node is something else (a group), the
    way an AD CS step keeps its template and CA.
    """
    props = (node or {}).get("properties") if isinstance(node, dict) else None
    props = props if isinstance(props, dict) else {}
    return {
        "target_host": str((node or {}).get("label") or node_id),
        "target_host_dnshostname": str(props.get("dnshostname") or ""),
        "target_host_dn": str(
            props.get("distinguishedname") or props.get("distinguished_name") or ""
        ),
        "target_host_samaccountname": str(props.get("samaccountname") or ""),
        "target_host_node_id": str(node_id),
    }


def delegation_context_notes(
    graph: dict[str, Any], *, source_id: str, target_id: str
) -> dict[str, Any]:
    """Who delegates and onto which host, for a delegation-class edge.

    The delegating account (label, DN) and the target host's identity, plus the
    arrival class the target decides (access on a member computer, compromise
    on a writable domain controller). The narrative and the remediation of the
    step read these: the fix is on the delegation, never on the group a route
    reaches afterwards.
    """
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        ARRIVAL_CLASS_NOTE_KEY,
        arrival_class_for_target,
    )

    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), dict) else {}
    source = nodes.get(source_id) if isinstance(nodes.get(source_id), dict) else {}
    target = nodes.get(target_id) if isinstance(nodes.get(target_id), dict) else {}
    source_props = source.get("properties") if isinstance(source.get("properties"), dict) else {}
    return {
        "delegating_account": str(source.get("label") or source_id),
        "delegating_account_dn": str(
            source_props.get("distinguishedname") or source_props.get("distinguished_name") or ""
        ),
        **host_identity_notes(target, target_id),
        ARRIVAL_CLASS_NOTE_KEY: arrival_class_for_target(target),
    }
