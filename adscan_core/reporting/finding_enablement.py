"""Which findings are the precondition of another finding in the same assessment.

A posture finding graded in isolation can read as housekeeping while it is, in
this very directory, the way in for something serious. The machine account
quota is the canonical case: any domain user may create a computer account,
which on its own changes little, and which is exactly what a noPac attack and an
ESC14 enrollment through a new machine account need. Graded alone it printed a
priority of 0.1 beside the High findings it makes possible.

The severity overlay sees one finding at a time, so this cross-finding fact is
stamped once, at the report's save seam (``technical_report.stamp_adscan_severity_report``),
onto the enabling finding's details as ``enables_findings``. The contextual
rules read it as the ``enables_present_finding`` condition. Only a dependency
the scan OBSERVED counts: the dependent finding must be present in the same
domain, and where the dependency is conditional (an ESC14 enrollment that does
not go through a new machine account) the dependent's own record must say it.

Pure logic, stdlib only.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from adscan_core.cvss.models import ENABLES_FINDINGS_DETAIL_KEY


def _always(_finding: Mapping[str, Any]) -> bool:
    return True


def _esc14_enrolls_through_machine_account(finding: Mapping[str, Any]) -> bool:
    """Whether an ESC14 finding's enrollment goes through a new machine account."""
    details = finding.get("details")
    if not isinstance(details, Mapping):
        return False
    for edge in details.get("attack_graph_edges") or []:
        notes = edge.get("notes") if isinstance(edge, Mapping) else None
        if not isinstance(notes, Mapping):
            continue
        if "machineaccountquota" in str(notes.get("esc14a_enroll_path") or "").casefold():
            return True
    return False


#: Enabling finding key -> {dependent finding key: predicate on the dependent}.
#: A predicate says whether THIS dependent instance actually relies on the
#: enabler. Add an entry only for a dependency the scan's own record proves.
FINDING_PRECONDITIONS: dict[str, dict[str, Callable[[Mapping[str, Any]], bool]]] = {
    "machine_account_quota_risk": {
        # noPac requests a ticket for a computer account the attacker controls,
        # which the quota lets any domain user create.
        "nopac": _always,
        "adcs_esc14": _esc14_enrolls_through_machine_account,
    },
}


def stamp_finding_enablement(findings: Iterable[Any]) -> bool:
    """Stamp ``enables_findings`` on every enabling finding of one domain.

    Args:
        findings: The finding records of ONE domain (``technical_report.json``).

    Returns:
        ``True`` when any record changed. A finding whose dependents are gone
        loses the stamp, so a later scan cannot keep a stale elevation.
    """
    records = [f for f in findings if isinstance(f, dict)]
    by_key: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_key.setdefault(str(record.get("key") or "").strip(), []).append(record)
    changed = False
    for enabler_key, dependents in FINDING_PRECONDITIONS.items():
        enabled = sorted(
            dependent_key
            for dependent_key, relies_on in dependents.items()
            if any(relies_on(dep) for dep in by_key.get(dependent_key, ()))
        )
        for record in by_key.get(enabler_key, ()):
            details = record.get("details")
            if not isinstance(details, dict):
                if not enabled:
                    continue
                details = {}
                record["details"] = details
            if enabled:
                if details.get(ENABLES_FINDINGS_DETAIL_KEY) != enabled:
                    details[ENABLES_FINDINGS_DETAIL_KEY] = enabled
                    changed = True
            elif ENABLES_FINDINGS_DETAIL_KEY in details:
                details.pop(ENABLES_FINDINGS_DETAIL_KEY, None)
                changed = True
    return changed


__all__ = ["FINDING_PRECONDITIONS", "stamp_finding_enablement"]
