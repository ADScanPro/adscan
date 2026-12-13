"""Where an AD CS finding lives: the certificate authorities its edges name.

In an AD CS attack step the certificate authority is not the step's endpoint:
the step says what compromises what (``Domain Users -> ADCSESC1 -> Domain
Admins``), and where the issue lives is recorded in the edge notes. So the
finding has to carry the CA too, as a "where the weakness lives" affected asset,
resolved from the SAME edge notes the template already resolves from (founder,
2026-11-28).

ONE derivation, from the notes of the attack-graph edges the finding links
(``details.attack_graph_edges[*].notes``), the same notes the remediation engine
reads (``adscan_core.graph_suppression.edge_template_references``):

* ``vulnerable_resources`` entries of kind ``EnterpriseCA`` (object id and name);
* ``ca_name``: the certificate authority an escalation depends on, by name;
* the CA-setting observations of a step that rests on a CA's own setting
  (``adscan_core.reporting.adcs_ca_settings``).

Deduplicated by object id or name, sorted by name. The template already reaches
the finding through the affected-assets struct (resolved against the attack
graph's template index), so this module is the CA sibling only: its result is
consumed by :mod:`adscan_internal.services.affected_assets_struct`, which emits a
``ca`` affected-asset entity carrying the CA's object id as its ``node_id``.
Stdlib only: imported by the engine's affected-assets builder.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from adscan_core.reporting.adcs_ca_settings import step_ca_setting_observations


def _entry(object_id: Any, name: Any, host: Any = "") -> dict[str, str]:
    entry: dict[str, str] = {}
    if str(object_id or "").strip():
        entry["object_id"] = str(object_id).strip()
    if str(name or "").strip():
        entry["name"] = str(name).strip()
    if str(host or "").strip():
        entry["host"] = str(host).strip()
    return entry


def _authority_key(value: Any) -> str:
    text = str(value or "").strip()
    if text.upper().startswith("CN="):
        text = text[3:].split(",", 1)[0]
    return text.upper()


def _merge(found: list[dict[str, str]], candidate: dict[str, str]) -> None:
    """Add ``candidate`` unless an entry already names the same CA (id or name)."""
    if not candidate:
        return
    keys = {_authority_key(candidate.get("object_id")), _authority_key(candidate.get("name"))} - {""}
    for existing in found:
        existing_keys = {_authority_key(existing.get("object_id")), _authority_key(existing.get("name"))} - {""}
        if keys & existing_keys:
            for field in ("object_id", "name", "host"):
                if field in candidate and field not in existing:
                    existing[field] = candidate[field]
            return
    found.append(candidate)


def certificate_authorities(edges: Iterable[Any]) -> list[dict[str, str]]:
    """The certificate authorities the given attack-graph edges' notes name.

    Each entry is ``{"object_id", "name", "host"}`` (any may be absent when the
    notes do not carry it; ``host`` is the DNS name of the CA's host), deduplicated by object id or name, sorted by name. An edge
    that names no CA (ESC4 and the write-ACL ESCs) contributes none.
    """
    authorities: list[dict[str, str]] = []
    for edge in edges or ():
        notes = edge.get("notes") if isinstance(edge, Mapping) else None
        if not isinstance(notes, Mapping):
            continue
        ca_resources = [
            resource
            for resource in notes.get("vulnerable_resources") or ()
            if isinstance(resource, Mapping)
            and str(resource.get("kind") or "").strip().lower() == "enterpriseca"
        ]
        for resource in ca_resources:
            # The step records ONE CA host: it is this CA's only when the step
            # names a single authority.
            host = notes.get("ca_host") if len(ca_resources) == 1 else ""
            _merge(authorities, _entry(resource.get("object_id"), resource.get("name"), host))
        ca_name = notes.get("ca_name")
        if isinstance(ca_name, str):
            _merge(authorities, _entry("", ca_name, notes.get("ca_host")))
        # A template-based escalation names its authority only as the CA that
        # PUBLISHES the template: the object a template is unpublished from, and
        # the host a request is sent to.
        for publisher in notes.get("publishing_cas") or ():
            if isinstance(publisher, Mapping):
                _merge(authorities, _entry("", publisher.get("name"), publisher.get("dns_hostname")))
        # A step that rests on a CA's own SETTING and lists only templates (the
        # CA accepts a requested subject alternative name): the CA the scan
        # recorded the setting on, or the one CA that publishes its templates.
        for observation in step_ca_setting_observations(
            str(edge.get("relation") or ""), notes
        ):
            _merge(authorities, _entry("", observation.get("ca"), observation.get("ca_host")))

    return sorted(
        authorities,
        key=lambda entry: (str(entry.get("name") or "").upper(), str(entry.get("object_id") or "")),
    )


__all__ = ("certificate_authorities",)
