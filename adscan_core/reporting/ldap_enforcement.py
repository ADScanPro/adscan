"""LDAP signing and channel binding on a domain controller: three honest states.

Import-safe SSOT (stdlib + typing only). LDAP signing and LDAP channel binding
are enforced by DOMAIN CONTROLLERS, so the state belongs to a DC and is never
derived for any other host.

The scan already measured it, in two shapes the platform already holds:

* a stamped finding (``ldap_security_posture``) that lists the weak host among
  its affected assets, and
* positive control evidence (``ldap_signing_required`` and
  ``ldap_channel_binding_required``) written only when the domain controller
  was OBSERVED enforcing the control.

This module only combines them, it measures nothing. ``not_enforced`` needs the
finding to list THIS host, ``enforced`` needs both positive records, and
anything else is ``not_assessed``: the absence of a finding is not evidence of
enforcement (CLAUDE.md, "Persist the POSITIVE result too").
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Optional

from adscan_core.reporting.adscan_severity import reported_finding_severity

#: Catalog key of the finding that covers signing and channel binding together.
LDAP_FINDING_KEY = "ldap_security_posture"

#: The two positive control keys, both required to call a domain enforced.
SIGNING_EVIDENCE_KEY = "ldap_signing_required"
CHANNEL_BINDING_EVIDENCE_KEY = "ldap_channel_binding_required"

#: ``DomainRecord.stats`` block the ingestion lifts the evidence into.
LDAP_ENFORCEMENT_EVIDENCE_KEY = "ldap_enforcement_evidence"

STATE_NOT_ENFORCED = "not_enforced"
STATE_ENFORCED = "enforced"
STATE_NOT_ASSESSED = "not_assessed"

_STATUS_OBSERVED = "observed"


def read_ldap_enforcement_evidence(domain_entry: Any) -> Optional[dict[str, bool]]:
    """The observed-enforced facts of one domain, or ``None`` when none was observed.

    Reads the domain's ``control_evidence`` list. Only a record whose status is
    ``observed`` counts; ``contradicted`` and ``incomplete`` never do.
    """
    entry = domain_entry if isinstance(domain_entry, Mapping) else {}
    records = entry.get("control_evidence")
    observed: set[str] = set()
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, Mapping):
            continue
        key = str(record.get("key") or "").strip()
        status = str(record.get("status") or "").strip().lower()
        if status == _STATUS_OBSERVED and key in (
            SIGNING_EVIDENCE_KEY,
            CHANNEL_BINDING_EVIDENCE_KEY,
        ):
            observed.add(key)
    if not observed:
        return None
    return {
        "signing_enforced": SIGNING_EVIDENCE_KEY in observed,
        "channel_binding_enforced": CHANNEL_BINDING_EVIDENCE_KEY in observed,
    }


def derive_ldap_enforcement(
    *,
    is_dc: bool,
    host_findings: Iterable[Mapping[str, Any]],
    evidence: Optional[Mapping[str, Any]],
) -> Optional[dict[str, Any]]:
    """The tile state for one computer, or ``None`` for a non-DC.

    Args:
        is_dc: Whether the computer is a domain controller. Anything else gets
            no value at all.
        host_findings: The open findings that list THIS host among their
            affected assets (``id``, ``key``, ``title``, ``severity``).
        evidence: The domain's lifted observed-enforced facts, if any.
    """
    if not is_dc:
        return None
    for finding in host_findings:
        if str(finding.get("key") or "") == LDAP_FINDING_KEY:
            return {
                "state": STATE_NOT_ENFORCED,
                "severity": reported_finding_severity(finding) or None,
                "finding_id": str(finding.get("id") or "") or None,
                "finding_title": str(finding.get("title") or "") or None,
            }
    facts = evidence if isinstance(evidence, Mapping) else {}
    state = (
        STATE_ENFORCED
        if facts.get("signing_enforced") and facts.get("channel_binding_enforced")
        else STATE_NOT_ASSESSED
    )
    return {"state": state, "severity": None, "finding_id": None, "finding_title": None}


__all__ = [
    "LDAP_ENFORCEMENT_EVIDENCE_KEY",
    "LDAP_FINDING_KEY",
    "STATE_ENFORCED",
    "STATE_NOT_ASSESSED",
    "STATE_NOT_ENFORCED",
    "derive_ldap_enforcement",
    "read_ldap_enforcement_evidence",
]
