"""Remediation helpers that survive the removal of the scan-time fix ranking.

The Security Assessment Report, the LITE report and the post-scan web no longer
rank fixes by routes closed ("Start Here") and no longer carry a post-assessment
containment block (founder decisions
``backlog/decisions/2026-11-28-remediation-the-sar-diagnoses-the-client-s-plan-from-the.md``,
Addendum 2, and
``backlog/decisions/2026-11-28-no-post-assessment-containment-advice-adscan-never-asks-the.md``).
A "closes N routes" figure now comes only from a generated, simulated
remediation plan; the internal candidate heuristic the plan engine seeds from is
:func:`adscan_internal.services.technique_priority.compute_technique_priorities`,
never a client figure.

What stays here are the ranking-free helpers other surfaces still read:

- :func:`compute_by_design_notes` - techniques that need no change because they
  are how Active Directory works for their holder;
- :func:`proven_step_technique_keys` - which techniques ADscan proved at least
  one step of;
- :func:`attach_finding_xrefs` - point a row at the finding(s) it is reported as;
- :func:`count_mapped_and_executed_paths` - the mapped/executed route totals.

Guard: ``tests/unit/test_no_scan_time_remediation_ranking_or_containment.py``.
Dependency-light: never imports ``adscan_internal.pro``.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from adscan_internal.services.attack_step_catalog import (
    finding_refs_for_technique,
    get_attack_step_entry,
)
from adscan_internal.services.technique_priority import iter_domain_tagged_paths


def compute_by_design_notes(domains_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the techniques the work order leaves out because no change is needed.

    The inherent techniques of the shared derivation
    (:func:`~adscan_internal.services.technique_priority.compute_inherent_techniques`),
    kept only when the report ALSO lists them as a finding: that is when a reader
    meets the technique in Technical Findings and asks why the work order skips
    it. Scaffolding with no finding of its own (a domain controller's membership
    of its own group) is not worth a line.

    Returns:
        ``[{"technique", "label", "why_not", "paths", "domains", "finding_refs"}]``.
    """
    from adscan_internal.services.technique_priority import (  # noqa: PLC0415
        compute_inherent_techniques,
    )

    notes: list[dict[str, Any]] = []
    for entry in compute_inherent_techniques(iter_domain_tagged_paths(domains_data)):
        catalog_entry = get_attack_step_entry(entry["technique"])
        if catalog_entry is None or not str(catalog_entry.vuln_key or "").strip():
            continue
        refs = finding_refs_for_technique(entry["technique"], entry.get("domains") or [])
        notes.append({**entry, "finding_refs": refs})
    return notes


def proven_step_technique_keys(paths: Any) -> set[str]:
    """Technique keys ADscan proved AT LEAST ONE STEP of, across ``paths``.

    Per STEP, not per path: a technique proven as a step inside a partial route
    (its chain not walked end to end) counts, which the end-to-end
    ``exploited_paths`` counter misses. A step whose own status is theoretical
    never counts. Keys are the lower-cased edge tokens the technique ranking
    uses. ``paths`` is a list of display records, or ``[{"attack_paths": [...]}]``
    domain entries.
    """
    from adscan_internal.services.path_state import _PROVEN_STATUSES  # noqa: PLC0415

    proven: set[str] = set()
    for item in paths or ():
        if not isinstance(item, Mapping):
            continue
        nested = item.get("attack_paths")
        records = nested if isinstance(nested, list) else [item]
        for path in records:
            if not isinstance(path, Mapping):
                continue
            steps = path.get("steps")
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, Mapping):
                    continue
                if str(step.get("status") or "").strip().lower() not in _PROVEN_STATUSES:
                    continue
                for key in ("action", "relation", "type"):
                    value = step.get(key)
                    if isinstance(value, str) and value.strip():
                        proven.add(value.strip().lower())
                        break
    return proven


def attach_finding_xrefs(
    start_here: dict[str, Any] | None,
    findings: Sequence[Mapping[str, Any]],
) -> None:
    """Stamp each ranked row with the document finding(s) it points to.

    The report prints the fix's steps, commands and verification on the
    finding, once. The ranked row names the action and refers the reader to
    that finding by its document id and title (``finding_xrefs``:
    ``[{"fid", "anchor", "title", "domain", "key"}]``), in the order the findings
    appear. ``findings`` is the document's finding list in print order, each
    carrying ``key``, ``domain`` and ``title``. A reference with no printed
    finding is dropped, so a row never points at nothing.
    """
    if not isinstance(start_here, dict):
        return
    index: dict[tuple[str, str], tuple[int, Mapping[str, Any]]] = {}
    for position, finding in enumerate(findings, 1):
        key = str(finding.get("key") or "").strip().lower()
        domain = str(finding.get("domain") or "").strip().lower()
        if key and (domain, key) not in index:
            index[(domain, key)] = (position, finding)
    # The by-design note points at its finding the same way a ranked row does.
    for row in [*(start_here.get("rows") or []), *(start_here.get("by_design") or [])]:
        if not isinstance(row, dict):
            continue
        xrefs: list[dict[str, str]] = []
        for ref in row.get("finding_refs") or []:
            if not isinstance(ref, Mapping):
                continue
            hit = index.get(
                (
                    str(ref.get("domain") or "").strip().lower(),
                    str(ref.get("key") or "").strip().lower(),
                )
            )
            if hit is None:
                continue
            position, finding = hit
            xrefs.append(
                {
                    "fid": f"F-{position:03d}",
                    "anchor": f"finding-f-{position:03d}",
                    "title": str(finding.get("title") or ""),
                    "domain": str(finding.get("domain") or ""),
                    "key": str(finding.get("key") or ""),
                }
            )
        xrefs.sort(key=lambda x: x["fid"])
        row["finding_xrefs"] = xrefs


def count_mapped_and_executed_paths(
    domains_data: list[dict[str, Any]],
) -> tuple[int, int]:
    """Return ``(mapped, executed)`` path totals over a per-domain listing.

    Mapped is every path record; executed is the proven bucket
    (``path_state._PROVEN_STATUSES``), the same set the PRO PDF and the free
    report use for "executed end to end", so the "N of M executed" figure is
    equal by construction wherever it is printed.
    """
    from adscan_internal.services.path_state import _PROVEN_STATUSES  # noqa: PLC0415

    mapped = 0
    executed = 0
    for domain_data in domains_data or ():
        if not isinstance(domain_data, Mapping):
            continue
        for path in domain_data.get("attack_paths") or ():
            if not isinstance(path, Mapping):
                continue
            mapped += 1
            if str(path.get("status") or "").strip().lower() in _PROVEN_STATUSES:
                executed += 1
    return mapped, executed
