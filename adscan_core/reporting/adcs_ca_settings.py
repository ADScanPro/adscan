"""What a scan OBSERVED of a certification authority's own settings, as a stored fact.

Three AD CS weaknesses rest on a setting of the certification authority (CA), not
on a template or a permission:

* a certificate request may name any subject alternative name in a request
  attribute (the CA policy module's ``EDITF_ATTRIBUTESUBJECTALTNAME2`` edit flag);
* the CA's RPC enrollment interface accepts requests that are not encrypted
  (``IF_ENFORCEENCRYPTICERTREQUEST`` not set in ``InterfaceFlags``);
* the CA's web enrollment endpoint accepts NTLM sign-ins an attacker can relay
  (HTTP, or HTTPS without Extended Protection for Authentication).

The collector reads all three on the CA host and hands them to the detectors.
This module is the vocabulary under which the SAME readings are stored on the CA
object (one ``ca_setting_*`` property per setting), so every later consumer (the
graph build, the remediation planner, a report) reads one fact instead of
inferring the setting from whether an edge exists.

Each setting is a TRI-STATE string, never a boolean: the third state,
:data:`SETTING_NOT_READ`, means the reading did not complete (no administrator of
the CA host, an unreadable registry value, an endpoint that did not answer). A
consumer must never treat "not read" as either of the other two: the collector's
detectors already stay silent on a value that was not read, and a remediation
lever must not claim to fix what was not observed.

Stdlib only: imported by the collector, the graph build and the planner.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

#: The reading did not complete. Never "safe" and never "vulnerable".
SETTING_NOT_READ: Final[str] = "not_read"

#: A request attribute may name the subject alternative name (ESC6). Each
#: setting is its OWN property of the CA object, so a change to one of them (a
#: simulated fix) never rewrites the other two.
SETTING_REQUEST_SUPPLIED_SAN: Final[str] = "ca_setting_request_supplied_san"
SAN_ENABLED: Final[str] = "enabled"
SAN_DISABLED: Final[str] = "disabled"

#: Encryption of certificate requests on the RPC enrollment interface (ESC11).
SETTING_RPC_REQUEST_ENCRYPTION: Final[str] = "ca_setting_rpc_request_encryption"
RPC_ENCRYPTION_ENFORCED: Final[str] = "enforced"
RPC_ENCRYPTION_NOT_ENFORCED: Final[str] = "not_enforced"

#: Whether the web enrollment endpoint accepts a sign-in that can be relayed (ESC8).
SETTING_WEB_ENROLLMENT: Final[str] = "ca_setting_web_enrollment"
WEB_ENROLLMENT_RELAYABLE: Final[str] = "relayable"
WEB_ENROLLMENT_NOT_RELAYABLE: Final[str] = "not_relayable"

#: The state of each setting once the client has corrected it: what a simulated
#: fix sets, and the state under which the build derives no step from the CA.
CA_SETTING_SAFE_STATE: Final[Mapping[str, str]] = {
    SETTING_REQUEST_SUPPLIED_SAN: SAN_DISABLED,
    SETTING_RPC_REQUEST_ENCRYPTION: RPC_ENCRYPTION_ENFORCED,
    SETTING_WEB_ENROLLMENT: WEB_ENROLLMENT_NOT_RELAYABLE,
}

#: The state under which each setting produces an attack step.
CA_SETTING_EXPOSED_STATE: Final[Mapping[str, str]] = {
    SETTING_REQUEST_SUPPLIED_SAN: SAN_ENABLED,
    SETTING_RPC_REQUEST_ENCRYPTION: RPC_ENCRYPTION_NOT_ENFORCED,
    SETTING_WEB_ENROLLMENT: WEB_ENROLLMENT_RELAYABLE,
}

#: The AD CS step relation each setting produces (upper-case graph relation).
CA_SETTING_BY_RELATION: Final[Mapping[str, str]] = {
    "ADCSESC6": SETTING_REQUEST_SUPPLIED_SAN,
    "ADCSESC8": SETTING_WEB_ENROLLMENT,
    "ADCSESC11": SETTING_RPC_REQUEST_ENCRYPTION,
}

#: Every setting with the states it may take besides :data:`SETTING_NOT_READ`.
CA_SETTING_STATES: Final[Mapping[str, frozenset[str]]] = {
    SETTING_REQUEST_SUPPLIED_SAN: frozenset({SAN_ENABLED, SAN_DISABLED}),
    SETTING_RPC_REQUEST_ENCRYPTION: frozenset(
        {RPC_ENCRYPTION_ENFORCED, RPC_ENCRYPTION_NOT_ENFORCED}
    ),
    SETTING_WEB_ENROLLMENT: frozenset({WEB_ENROLLMENT_RELAYABLE, WEB_ENROLLMENT_NOT_RELAYABLE}),
}

#: Template resource note (on an ESC6 step): the names of the CAs whose
#: request-supplied-SAN setting the step rests on for that template.
SAN_SETTING_CAS_KEY: Final[str] = "san_setting_cas"

#: Template resource note: ``True`` when :data:`SAN_SETTING_CAS_KEY` lists EVERY
#: CA that can carry the step for that template. ``False`` when a CA that
#: publishes the template had its setting not read: fixing the listed CAs then
#: cannot be shown to remove the step.
SAN_SETTING_CAS_COMPLETE_KEY: Final[str] = "san_setting_cas_complete"


def registry_setting_states(registry: Any) -> dict[str, str]:
    """The two registry-decided settings, from a CA registry probe result.

    ``registry`` is the collector's ``CARegistryProbeResult`` or ``None`` (the
    probe did not run). A value whose registry key was not readable is
    :data:`SETTING_NOT_READ`, exactly the condition under which the detectors
    emit nothing for it.
    """
    states = {
        SETTING_REQUEST_SUPPLIED_SAN: SETTING_NOT_READ,
        SETTING_RPC_REQUEST_ENCRYPTION: SETTING_NOT_READ,
    }
    if registry is None:
        return states
    if bool(getattr(registry, "edit_flags_readable", False)):
        states[SETTING_REQUEST_SUPPLIED_SAN] = (
            SAN_ENABLED
            if bool(getattr(registry, "editf_attributesubjectaltname2_enabled", False))
            else SAN_DISABLED
        )
    if bool(getattr(registry, "interface_flags_readable", False)):
        states[SETTING_RPC_REQUEST_ENCRYPTION] = (
            RPC_ENCRYPTION_ENFORCED
            if bool(getattr(registry, "enforce_encrypt_icertrequest", False))
            else RPC_ENCRYPTION_NOT_ENFORCED
        )
    return states


def web_enrollment_state(web: Any) -> str:
    """The web enrollment setting, from a web enrollment probe result.

    ``relayable`` when the probe found an endpoint offering a relayable sign-in,
    ``not_relayable`` ONLY when it proved there is none
    (``esc8_absence_certain``), :data:`SETTING_NOT_READ` otherwise (no probe, an
    unresolved host, a timeout).
    """
    if web is None or bool(getattr(web, "could_not_verify", False)):
        return SETTING_NOT_READ
    if bool(getattr(web, "web_enrollment_enabled", False)):
        return WEB_ENROLLMENT_RELAYABLE
    if bool(getattr(web, "esc8_absence_certain", False)):
        return WEB_ENROLLMENT_NOT_RELAYABLE
    return SETTING_NOT_READ


def observed_ca_settings(properties: Any) -> dict[str, str] | None:
    """The stored readings of a CA object, or ``None`` when it stores none.

    ``None`` is a CA collected before the readings were stored: a consumer then
    knows nothing about its settings (it is not "not read on this scan", it is
    "no record"), and falls back to what the step itself names.
    """
    if not isinstance(properties, Mapping):
        return None
    if not any(setting in properties for setting in CA_SETTING_STATES):
        return None
    out: dict[str, str] = {}
    for setting, allowed in CA_SETTING_STATES.items():
        value = str(properties.get(setting) or "").strip().lower()
        out[setting] = value if value in allowed else SETTING_NOT_READ
    return out


def ca_setting_state(properties: Any, setting: str) -> str | None:
    """One stored setting of a CA object; ``None`` when the CA stores no readings."""
    observed = observed_ca_settings(properties)
    if observed is None:
        return None
    return observed.get(setting, SETTING_NOT_READ)


#: Step note: what was read of the setting on each CA the step concerns. A list
#: of ``{"ca", "ca_host", "setting", "state", "recorded"}``; ``recorded`` is
#: ``True`` when ``state`` is the reading stored on the CA object, ``False`` when
#: the collection stored none and the entry only names the CA the step was
#: raised on (``state`` is then empty: nothing is asserted about its value).
CA_SETTING_OBSERVATIONS_KEY: Final[str] = "ca_setting_observations"


def _authority_key(name: Any) -> str:
    return str(name or "").split("@", 1)[0].strip().casefold()


def _step_authorities(notes: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(name, host)`` of each CA a CA-setting step's notes name, in first-seen order."""
    found: dict[str, tuple[str, str]] = {}

    def _add(name: Any, host: Any) -> None:
        label = str(name or "").split("@", 1)[0].strip()
        if not label:
            return
        key = label.casefold()
        known = found.get(key)
        host_text = str(host or "").strip().rstrip(".").lower()
        if known is None or (not known[1] and host_text):
            found[key] = (known[0] if known else label, host_text or (known[1] if known else ""))

    single_host = str(notes.get("ca_host") or "").strip()
    for entry in notes.get("publishing_cas") or ():
        if isinstance(entry, Mapping) and str(entry.get("reach") or "") != "orphaned":
            _add(entry.get("name"), entry.get("dns_hostname"))
    resources = [r for r in notes.get("vulnerable_resources") or () if isinstance(r, Mapping)]
    for resource in resources:
        kind = str(resource.get("kind") or "").strip().lower()
        if kind == "enterpriseca":
            _add(resource.get("name"), "")
        elif kind == "certtemplate":
            for entry in resource.get("publishing_cas") or ():
                if isinstance(entry, Mapping) and str(entry.get("reach") or "") != "orphaned":
                    _add(entry.get("name"), entry.get("dns_hostname"))
    if len(found) == 1 and single_host:
        key = next(iter(found))
        if not found[key][1]:
            found[key] = (found[key][0], single_host.rstrip(".").lower())
    return list(found.values())


def build_ca_setting_observations(
    relation: str,
    notes: Any,
    properties_by_authority: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """What was read of the setting behind a CA-setting step, per CA it concerns.

    ``relation`` is the step relation (``ADCSESC6`` / ``ADCSESC8`` /
    ``ADCSESC11``; any other returns ``[]``). ``notes`` are the step's notes (the
    CAs it names). ``properties_by_authority`` maps a CA name (realm suffix
    dropped, case-folded) to the CA object's properties, when the caller holds
    the inventory: the entry then carries the STORED reading. Without it, or for
    a CA that stores none, the entry names the CA and asserts no value.
    """
    setting = CA_SETTING_BY_RELATION.get(str(relation or "").strip().upper())
    if setting is None or not isinstance(notes, Mapping):
        return []
    out: list[dict[str, Any]] = []
    authorities = _step_authorities(notes)
    for name, host in authorities:
        properties = (properties_by_authority or {}).get(_authority_key(name))
        state = ca_setting_state(properties, setting)
        entry: dict[str, Any] = {
            "ca": name,
            "ca_host": host,
            "setting": setting,
            "state": state or "",
            "recorded": state is not None,
        }
        # How the web enrollment endpoint answered, when the step is about ONE
        # CA (the step records one transport reading): ``http`` when it answers
        # over HTTP, ``https_without_extended_protection`` when only HTTPS
        # answers and Extended Protection was read as not enforced.
        transport = _web_transport(notes) if setting == SETTING_WEB_ENROLLMENT else ""
        if transport and len(authorities) == 1:
            entry["transport"] = transport
        out.append(entry)
    return out


WEB_TRANSPORT_HTTP: Final[str] = "http"
WEB_TRANSPORT_HTTPS_NO_EPA: Final[str] = "https_without_extended_protection"


def _web_transport(notes: Mapping[str, Any]) -> str:
    """The relayable transport a web enrollment step observed, or ``""``."""
    raw = notes.get("esc8_transport")
    if not isinstance(raw, Mapping) or not raw.get("observed"):
        return ""
    if raw.get("http_available"):
        return WEB_TRANSPORT_HTTP
    if raw.get("https_available") and raw.get("epa_enforced") is False:
        return WEB_TRANSPORT_HTTPS_NO_EPA
    return ""


def step_ca_setting_observations(relation: str, notes: Any) -> list[dict[str, Any]]:
    """The observations a step carries, or the fallback its own notes allow.

    The build stamps :data:`CA_SETTING_OBSERVATIONS_KEY` from the stored CA
    readings. A step built before that (or a finding's summarized notes that kept
    only the resources) still names its CAs: the fallback lists them with
    ``recorded=False`` and no value, so a reader states where the weakness is
    without claiming a reading the scan did not store.
    """
    if not isinstance(notes, Mapping):
        return []
    stamped = notes.get(CA_SETTING_OBSERVATIONS_KEY)
    if isinstance(stamped, (list, tuple)):
        clean = [dict(item) for item in stamped if isinstance(item, Mapping) and item.get("ca")]
        if clean:
            # The transport reading is recorded on the step when it is executed,
            # after the build stamped the observations: fold it in here.
            transport = _web_transport(notes)
            if transport and len(clean) == 1 and clean[0].get("setting") == SETTING_WEB_ENROLLMENT:
                clean[0].setdefault("transport", transport)
            return clean
    return build_ca_setting_observations(relation, notes)


__all__ = (
    "CA_SETTING_BY_RELATION",
    "CA_SETTING_EXPOSED_STATE",
    "CA_SETTING_OBSERVATIONS_KEY",
    "CA_SETTING_SAFE_STATE",
    "CA_SETTING_STATES",
    "RPC_ENCRYPTION_ENFORCED",
    "RPC_ENCRYPTION_NOT_ENFORCED",
    "SAN_DISABLED",
    "SAN_ENABLED",
    "SAN_SETTING_CAS_COMPLETE_KEY",
    "SAN_SETTING_CAS_KEY",
    "SETTING_NOT_READ",
    "SETTING_REQUEST_SUPPLIED_SAN",
    "SETTING_RPC_REQUEST_ENCRYPTION",
    "SETTING_WEB_ENROLLMENT",
    "WEB_TRANSPORT_HTTP",
    "WEB_TRANSPORT_HTTPS_NO_EPA",
    "WEB_ENROLLMENT_NOT_RELAYABLE",
    "WEB_ENROLLMENT_RELAYABLE",
    "build_ca_setting_observations",
    "ca_setting_state",
    "observed_ca_settings",
    "step_ca_setting_observations",
    "registry_setting_states",
    "web_enrollment_state",
)
