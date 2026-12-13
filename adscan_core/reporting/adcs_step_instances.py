"""The template and certification-authority instances inside one AD CS step.

Why this exists
---------------
The vulnerability is the STEP, not the template: ``Domain Users -> ADCSESC1 ->
Domain Admins`` is one attack-graph edge whatever number of templates give it,
so routes and path counts do not multiply per template. Before this module the
edge carried ONE status for all of them, and a template published only by an
authority that never answered read as executed because a sibling template was
(release gate 15.1.0, lab condition t04).

So the step carries its INSTANCES: for a template escalation one per
``(template, publishing authority)``, for an authority escalation (ESC6, ESC7,
ESC8, ESC11) one per vulnerable authority. Each instance has its own state:

* ``executed`` — the instance the run went through (only that one);
* ``confirmed_by_configuration`` — the same step was already proven through
  another instance, and this one is configured the same way;
* ``data_gap`` — its authority did not answer (or was not contacted);
* ``attempted`` — the run went through it and did not complete;
* ``not_run`` — mapped by configuration, the step was not executed;
* ``hygiene`` — its authority is decommissioned.

One proof per step: ADscan never issues a certificate per instance to validate
each one (every issuance is another change in the client's PKI).

The structure (which template, which authority, how the authority answered) is
written by the graph build into the edge notes under :data:`INSTANCES_KEY`. The
state is DERIVED here from the edge's execution status and the run record the
executor writes (``template_used_for_run``, ``ca_used_for_run``), so an older
graph that predates the stored list still reads through the same function
(:func:`step_instance_records` rebuilds it from ``vulnerable_resources``).

Pure: stdlib plus the shared i18n runtime. The engine, both reports and the web
backend call it.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES
from typing import Any, Final, Mapping, Sequence

from adscan_core.reporting.i18n import pgettext, pgettext_noop, tr

#: Edge-notes key of the stored instance list (written by the AD CS graph pass).
INSTANCES_KEY: Final[str] = "adcs_instances"
#: Run record: the template the executed step enrolled from.
TEMPLATE_USED_KEY: Final[str] = "template_used_for_run"
#: Run record: the certification authority the executed step used.
CA_USED_KEY: Final[str] = "ca_used_for_run"
#: Run record: that authority's host name.
CA_HOST_USED_KEY: Final[str] = "ca_host_used_for_run"

INSTANCE_EXECUTED: Final[str] = "executed"
INSTANCE_CONFIRMED: Final[str] = "confirmed_by_configuration"
INSTANCE_DATA_GAP: Final[str] = "data_gap"
INSTANCE_ATTEMPTED: Final[str] = "attempted"
INSTANCE_NOT_RUN: Final[str] = "not_run"
INSTANCE_HYGIENE: Final[str] = "hygiene"

INSTANCE_STATES: Final[tuple[str, ...]] = (
    INSTANCE_EXECUTED,
    INSTANCE_ATTEMPTED,
    INSTANCE_CONFIRMED,
    INSTANCE_DATA_GAP,
    INSTANCE_NOT_RUN,
    INSTANCE_HYGIENE,
)

_REACH_REACHABLE: Final[str] = "reachable"
_REACH_UNREACHABLE: Final[str] = "unreachable"
_REACH_ORPHANED: Final[str] = "orphaned"
_REACH_NOT_CONTACTED: Final[str] = "not_contacted"

_PROVEN_STATUSES: Final[frozenset[str]] = PROVEN_STATUSES
_ATTEMPTED_STATUSES: Final[frozenset[str]] = FAILED_STATUSES
#: Only a run that found no authority answering makes an instance a data gap. An
#: ``unsupported`` step (detected and not exercised) leaves each instance at its
#: reach: an authority that answered stays "mapped, not executed", never "did not
#: answer".
_UNAVAILABLE_STATUSES: Final[frozenset[str]] = frozenset({"unavailable"})

_STATE_LABELS: Final[dict[str, str]] = {
    INSTANCE_EXECUTED: pgettext_noop("adcs instance state", "Executed"),
    INSTANCE_ATTEMPTED: pgettext_noop("adcs instance state", "Attempted"),
    INSTANCE_CONFIRMED: pgettext_noop("adcs instance state", "Confirmed by configuration"),
    INSTANCE_DATA_GAP: pgettext_noop("adcs instance state", "Not validated (data gap)"),
    INSTANCE_NOT_RUN: pgettext_noop("adcs instance state", "Not executed"),
    INSTANCE_HYGIENE: pgettext_noop("adcs instance state", "Decommissioned authority"),
}


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _key(value: Any) -> str:
    """A name as a comparison key: realm suffix dropped, case folded."""
    return _clean(value).split("@", 1)[0].strip().rstrip(".").casefold()


def _dn_cn(dn: Any) -> str:
    first = _clean(dn).split(",", 1)[0].strip()
    return first[3:].strip() if first.upper().startswith("CN=") else ""


def _authorities(value: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return out
    for entry in value:
        if not isinstance(entry, Mapping):
            continue
        name = _clean(entry.get("name")).split("@", 1)[0].strip()
        host = _clean(entry.get("dns_hostname")).rstrip(".").lower()
        if not (name or host):
            continue
        out.append({"name": name, "dns_hostname": host, "reach": _clean(entry.get("reach")).lower()})
    return out


def build_step_instances(
    vulnerable_resources: Any, publishing_cas: Any = None
) -> list[dict[str, str]]:
    """The structural instances of one AD CS step, from its resources.

    A certificate-template resource yields one instance per authority that
    publishes it (its own ``publishing_cas``, else the step's); with no
    authority recorded, one instance with no authority (a graph that predates
    the record). An Enterprise CA resource yields one instance, the authority
    itself. Any other resource (the account an ESC14 mapping points at) is not
    an instance. A decommissioned authority is no instance while the template
    has a live one: it issues nothing.
    """
    step_cas = _authorities(publishing_cas)
    by_host = {a["dns_hostname"]: a for a in step_cas if a["dns_hostname"]}
    by_name = {_key(a["name"]): a for a in step_cas if a["name"]}
    instances: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(entry: dict[str, str]) -> None:
        ident = (_key(entry.get("template_object_id") or entry.get("template")), _key(entry.get("ca_host") or entry.get("ca")))
        if ident in seen:
            return
        seen.add(ident)
        instances.append(entry)

    if not isinstance(vulnerable_resources, Sequence) or isinstance(vulnerable_resources, (str, bytes)):
        return instances
    for resource in vulnerable_resources:
        if not isinstance(resource, Mapping):
            continue
        kind = _clean(resource.get("kind")).lower()
        name = _clean(resource.get("name")).split("@", 1)[0].strip()
        if kind == "certtemplate":
            cas = _authorities(resource.get("publishing_cas")) or step_cas
            live = [a for a in cas if a["reach"] != _REACH_ORPHANED]
            for authority in live or cas or [{"name": "", "dns_hostname": "", "reach": ""}]:
                _add(
                    {
                        "template": name or _dn_cn(resource.get("distinguished_name")),
                        "template_object_id": _clean(resource.get("object_id")),
                        "template_dn": _clean(resource.get("distinguished_name")),
                        "ca": authority["name"],
                        "ca_host": authority["dns_hostname"],
                        "reach": authority["reach"],
                    }
                )
        elif kind == "enterpriseca":
            recorded = by_name.get(_key(name)) or {}
            host = _clean(resource.get("dns_hostname")).rstrip(".").lower() or recorded.get("dns_hostname", "")
            if not recorded and host:
                recorded = by_host.get(host, {})
            _add(
                {
                    "template": "",
                    "template_object_id": "",
                    "template_dn": "",
                    "ca": name,
                    "ca_object_id": _clean(resource.get("object_id")),
                    "ca_host": host,
                    "reach": recorded.get("reach", "") or (_REACH_ORPHANED if resource.get("is_orphaned_ca") else ""),
                }
            )
    return instances


def step_instance_records(notes: Any) -> list[dict[str, str]]:
    """The stored instances of a step, or the same list rebuilt from its resources."""
    notes_map: Mapping[str, Any] = notes if isinstance(notes, Mapping) else {}
    stored = notes_map.get(INSTANCES_KEY)
    if isinstance(stored, Sequence) and not isinstance(stored, (str, bytes)):
        records = [dict(entry) for entry in stored if isinstance(entry, Mapping)]
        if records:
            return records
    built = build_step_instances(notes_map.get("vulnerable_resources"), notes_map.get("publishing_cas"))
    if built:
        return built
    # A step recorded by its run alone (an authority escalation relayed at run
    # time carries no resources): the authority the run went through is its
    # instance, so the step still names the authority it was proven on. The
    # run's template there is the vehicle, not the weakness, so it is no
    # instance of its own.
    ca_used = _clean(notes_map.get(CA_USED_KEY))
    ca_host_used = _clean(notes_map.get(CA_HOST_USED_KEY)).rstrip(".").lower()
    if ca_used or ca_host_used:
        return [
            {
                "template": "",
                "template_object_id": "",
                "template_dn": "",
                "ca": ca_used.split("@", 1)[0].strip(),
                "ca_host": ca_host_used,
                "reach": _REACH_REACHABLE,
            }
        ]
    return []


def _template_keys(instance: Mapping[str, Any]) -> set[str]:
    keys = {
        _key(instance.get("template")),
        _key(instance.get("template_object_id")),
        _key(_dn_cn(instance.get("template_dn"))),
    }
    return {k for k in keys if k}


def _ca_keys(instance: Mapping[str, Any]) -> set[str]:
    keys = {_key(instance.get("ca")), _key(instance.get("ca_host")), _key(instance.get("ca_object_id"))}
    host = _clean(instance.get("ca_host"))
    if "." in host:
        keys.add(_key(host.split(".", 1)[0]))
    return {k for k in keys if k}


def _used_instance_index(records: Sequence[Mapping[str, Any]], notes: Mapping[str, Any]) -> int | None:
    """Which instance the run went through, or ``None`` when it cannot be said.

    A recorded template narrows to its instances (a template that is none of
    them is the run's vehicle, as in ESC8, and narrows nothing); a recorded
    authority narrows further. Among what is left, one instance whose authority
    answered is the one; several (no authority recorded) is not attributable.
    """
    candidates = list(range(len(records)))
    used_template = _key(notes.get(TEMPLATE_USED_KEY))
    if used_template:
        narrowed = [i for i in candidates if used_template in _template_keys(records[i])]
        if narrowed:
            candidates = narrowed
    used_ca = {k for k in (_key(notes.get(CA_USED_KEY)), _key(notes.get(CA_HOST_USED_KEY))) if k}
    host_used = _clean(notes.get(CA_HOST_USED_KEY))
    if "." in host_used:
        used_ca.add(_key(host_used.split(".", 1)[0]))
    if used_ca:
        narrowed = [i for i in candidates if used_ca & _ca_keys(records[i])]
        if narrowed:
            candidates = narrowed
    if len(candidates) == 1:
        return candidates[0]
    answered = [i for i in candidates if _clean(records[i].get("reach")).lower() in ("", _REACH_REACHABLE)]
    if len(answered) == 1:
        return answered[0]
    return None


def _base_state(reach: str) -> str:
    if reach in (_REACH_UNREACHABLE, _REACH_NOT_CONTACTED):
        return INSTANCE_DATA_GAP
    if reach == _REACH_ORPHANED:
        return INSTANCE_HYGIENE
    return INSTANCE_NOT_RUN


def derive_step_instances(*, status: Any, notes: Any) -> list[dict[str, Any]]:
    """Every instance of one AD CS step with its own state.

    Each entry is the stored structure plus ``state`` and, for an instance
    confirmed by configuration, ``proven_with`` (the template and authority the
    step was proven through; empty when the run did not record it).
    """
    notes_map: Mapping[str, Any] = notes if isinstance(notes, Mapping) else {}
    records = step_instance_records(notes_map)
    status_name = _clean(status).lower()
    used = _used_instance_index(records, notes_map) if records else None
    proven_with: dict[str, str] = {}
    if used is not None:
        proven_with = {"template": _clean(records[used].get("template")), "ca": _clean(records[used].get("ca"))}
    out: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        reach = _clean(record.get("reach")).lower()
        base = _base_state(reach)
        state = base
        entry: dict[str, Any] = dict(record)
        if status_name in _PROVEN_STATUSES:
            if index == used:
                state = INSTANCE_EXECUTED
            elif base == INSTANCE_NOT_RUN:
                state = INSTANCE_CONFIRMED
                entry["proven_with"] = dict(proven_with)
        elif status_name in _ATTEMPTED_STATUSES:
            if index == used:
                state = INSTANCE_ATTEMPTED
        elif status_name in _UNAVAILABLE_STATUSES:
            # The run found no authority that answered: nothing here was verified.
            if base == INSTANCE_NOT_RUN:
                state = INSTANCE_DATA_GAP
        entry["state"] = state
        out.append(entry)
    return out


def proven_instance(instances: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The instance the step was proven through, or ``None``."""
    return next((i for i in instances if i.get("state") == INSTANCE_EXECUTED), None)


def step_state_from_instances(instances: Sequence[Mapping[str, Any]]) -> str:
    """The step's state read from its instances (executed when one ran)."""
    states = {str(i.get("state") or "") for i in instances}
    for state in (INSTANCE_EXECUTED, INSTANCE_ATTEMPTED):
        if state in states:
            return state
    if states and states <= {INSTANCE_DATA_GAP, INSTANCE_HYGIENE}:
        return INSTANCE_DATA_GAP if INSTANCE_DATA_GAP in states else INSTANCE_HYGIENE
    return INSTANCE_NOT_RUN if states else ""


def instance_state_label(state: Any) -> str:
    """The client label of an instance state, or ``""``."""
    text = _STATE_LABELS.get(str(state or ""), "")
    return pgettext("adcs instance state", text) if text else ""


def instance_label(instance: Mapping[str, Any]) -> str:
    """``<template> on <CA>`` (or the authority alone for an authority escalation)."""
    template = _clean(instance.get("template"))
    ca = _clean(instance.get("ca")) or _clean(instance.get("ca_host"))
    if template and ca:
        return tr("{template} on {ca}", template=template, ca=ca)
    return template or ca


def _sentence(instance: Mapping[str, Any]) -> str:
    state = str(instance.get("state") or "")
    template = _clean(instance.get("template"))
    ca = _clean(instance.get("ca")) or _clean(instance.get("ca_host"))
    where = instance_label(instance)
    if state == INSTANCE_EXECUTED:
        return tr("The escalation ran through {where}.", where=where)
    if state == INSTANCE_ATTEMPTED:
        return tr("The escalation was attempted through {where} and did not complete.", where=where)
    if state == INSTANCE_CONFIRMED:
        proven = instance.get("proven_with") if isinstance(instance.get("proven_with"), Mapping) else {}
        through = instance_label(proven) if proven else ""
        if through:
            return tr("Step already proven through {through}; this instance is configured the same way.", through=through)
        return tr("Step proven; the run did not record which template and authority it went through.")
    if state == INSTANCE_DATA_GAP:
        if _clean(instance.get("reach")).lower() == _REACH_NOT_CONTACTED:
            return tr("{ca} belongs to another domain and was not contacted from this one.", ca=ca or where)
        return tr("Not verified: {ca} did not answer from the assessment vantage.", ca=ca or where)
    if state == INSTANCE_HYGIENE:
        return tr("{ca} is decommissioned and issues no certificate.", ca=ca or where)
    if template or ca:
        return tr("Mapped from the configuration; the step was not executed.")
    return ""


def step_instance_views(instances: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Render-ready rows of a step's instances, ordered executed first.

    The one shape the PDF report, the LITE report and the web read, so an
    instance is worded identically wherever a client meets it.
    """
    # Proven first, then what is configured the same way, then what was only
    # mapped, and last what could not be verified.
    order = {
        state: rank
        for rank, state in enumerate(
            (
                INSTANCE_EXECUTED,
                INSTANCE_ATTEMPTED,
                INSTANCE_CONFIRMED,
                INSTANCE_NOT_RUN,
                INSTANCE_DATA_GAP,
                INSTANCE_HYGIENE,
            )
        )
    }
    views: list[dict[str, str]] = []
    for instance in sorted(
        instances,
        key=lambda i: (order.get(str(i.get("state") or ""), len(order)), _key(i.get("template")), _key(i.get("ca"))),
    ):
        state = str(instance.get("state") or "")
        views.append(
            {
                "template": _clean(instance.get("template")),
                "ca": _clean(instance.get("ca")),
                "ca_host": _clean(instance.get("ca_host")),
                "label": instance_label(instance),
                "state": state,
                "state_label": instance_state_label(state),
                "sentence": _sentence(instance),
            }
        )
    return views


def proven_with_line(instances: Sequence[Mapping[str, Any]]) -> str:
    """One client sentence naming what the step was proven with, or ``""``."""
    used = proven_instance(instances)
    if used is None:
        return ""
    # A template whose authority is unknown adds nothing the step's own status
    # and template name do not already say.
    if _clean(used.get("template")) and not (_clean(used.get("ca")) or _clean(used.get("ca_host"))):
        return ""
    return tr("Proven through {where}.", where=instance_label(used))


def _strongest(states: Sequence[str]) -> str:
    order = {state: rank for rank, state in enumerate(INSTANCE_STATES)}
    present = [s for s in states if s in order]
    return min(present, key=lambda s: order[s]) if present else ""


def finding_step_instances(details: Any) -> list[dict[str, Any]]:
    """Every instance of every AD CS step a finding (or one step) carries.

    The ONE reader behind the finding, its affected assets, its remediation
    prose and the step summaries: ``details`` is a finding's details (its
    ``attack_graph_edges``, each with ``status`` and ``notes``) or one step's
    details (the edge notes spread, with ``status``). The same instance reached
    by several steps keeps its strongest state (executed over the rest).
    """
    if not isinstance(details, Mapping):
        return []
    sources: list[tuple[Any, Any]] = []
    edges = details.get("attack_graph_edges")
    if isinstance(edges, Sequence) and not isinstance(edges, (str, bytes)):
        for edge in edges:
            if isinstance(edge, Mapping):
                sources.append((edge.get("status"), edge.get("notes")))
    if not sources:
        sources.append((details.get("status") or details.get("graph_status"), details))
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for status, notes in sources:
        for instance in derive_step_instances(status=status, notes=notes):
            ident = (_key(instance.get("template")), _key(instance.get("ca") or instance.get("ca_host")))
            current = merged.get(ident)
            if current is None or _strongest([current["state"], instance["state"]]) == instance["state"] != current["state"]:
                merged[ident] = instance
    return list(merged.values())


def object_instance_state(
    instances: Sequence[Mapping[str, Any]], *, template: Any = "", ca: Any = ""
) -> str:
    """The state of one template or one authority across its instances, or ``""``."""
    template_key = _key(template)
    ca_key = _key(ca)
    if not (template_key or ca_key):
        return ""
    states = [
        str(i.get("state") or "")
        for i in instances
        if (
            template_key
            and template_key in _template_keys(i)
            # A template named WITH its authority is that one instance.
            and (not ca_key or ca_key in _ca_keys(i))
        )
        or (not template_key and ca_key and ca_key in _ca_keys(i))
    ]
    return _strongest(states)


def template_authorities(
    instances: Sequence[Mapping[str, Any]], *names: Any
) -> list[dict[str, str]]:
    """The authorities a template is an instance on, the strongest state first.

    ``names`` are the spellings the template may carry (display name, common
    name, object id); an instance matches when any of them is one of its
    template keys. Each entry is ``{"ca", "ca_host"}``, one per authority, so a
    template published by two authorities is named as two instances. ``[]`` when
    no instance of the template records an authority.
    """
    keys = {_key(name) for name in names if _key(name)}
    if not keys:
        return []
    order = {state: rank for rank, state in enumerate(INSTANCE_STATES)}
    matched = [
        i
        for i in instances
        if keys & _template_keys(i) and (_clean(i.get("ca")) or _clean(i.get("ca_host")))
    ]
    matched.sort(key=lambda i: (order.get(str(i.get("state") or ""), len(order)), _key(i.get("ca"))))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for instance in matched:
        ca = _clean(instance.get("ca"))
        host = _clean(instance.get("ca_host"))
        ident = _key(ca or host)
        if ident in seen:
            continue
        seen.add(ident)
        out.append({"ca": ca or host, "ca_host": host})
    return out


_SHORT_MARKERS: Final[dict[str, str]] = {
    INSTANCE_EXECUTED: pgettext_noop("adcs instance marker", "proven"),
    INSTANCE_ATTEMPTED: pgettext_noop("adcs instance marker", "attempted"),
    INSTANCE_CONFIRMED: pgettext_noop("adcs instance marker", "same configuration"),
    INSTANCE_DATA_GAP: pgettext_noop("adcs instance marker", "not verified"),
    INSTANCE_HYGIENE: pgettext_noop("adcs instance marker", "decommissioned authority"),
}


def instance_marker(state: str) -> str:
    """The short state marker a list of instances carries, or ``""`` for not run."""
    marker = _SHORT_MARKERS.get(str(state or ""), "")
    return pgettext("adcs instance marker", marker) if marker else ""


def marked_template_names(instances: Sequence[Mapping[str, Any]]) -> list[str]:
    """Each template, with its authority and state marker, the proven one first.

    ``["ESC1 on ESSOS-CA (proven)", "SILENT-ESC1 on SILENT-CA (not verified)"]``.
    Markers appear only when there are several instances to tell apart and
    something about the step is known beyond the configuration (a run, or an
    authority that did not answer); otherwise the templates are listed plainly. ``[]`` when the instances name no template.
    """
    with_template = [i for i in instances if _clean(i.get("template"))]
    if not with_template:
        return []
    states = {str(i.get("state") or "") for i in with_template}
    # One instance has nothing to tell apart: the step's own status says it.
    marked = len(with_template) > 1 and bool(states - {INSTANCE_NOT_RUN})
    out: list[str] = []
    for view in step_instance_views(with_template):
        label = view["label"] if marked else view["template"]
        marker = instance_marker(view["state"]) if marked else ""
        text = tr("{name} ({marker})", name=label, marker=marker) if marker else label
        if text not in out:
            out.append(text)
    return out


__all__ = [
    "CA_HOST_USED_KEY",
    "CA_USED_KEY",
    "INSTANCES_KEY",
    "INSTANCE_ATTEMPTED",
    "INSTANCE_CONFIRMED",
    "INSTANCE_DATA_GAP",
    "INSTANCE_EXECUTED",
    "INSTANCE_HYGIENE",
    "INSTANCE_NOT_RUN",
    "INSTANCE_STATES",
    "TEMPLATE_USED_KEY",
    "build_step_instances",
    "derive_step_instances",
    "finding_step_instances",
    "instance_marker",
    "instance_state_label",
    "marked_template_names",
    "object_instance_state",
    "instance_label",
    "proven_instance",
    "proven_with_line",
    "step_instance_records",
    "step_instance_views",
    "step_state_from_instances",
    "template_authorities",
]
