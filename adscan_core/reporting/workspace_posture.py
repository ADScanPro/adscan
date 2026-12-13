"""A workspace's posture score, from its scan artifacts, as the reports compute it.

The posture score has six inputs: the open findings per severity band and two
path figures (routes to full domain compromise, distinct Tier 0 assets reached).
The SAR and the free report derive them in one way:

* findings: every reportable record (:func:`iter_reportable_findings`), counted
  under the band the scan stamped (``reported_finding_severity``);
* routes to full domain compromise: the engine-stamped ``exposure_kpis``
  ``path_axis.domain_breaker`` open-exposure count of each assessed domain;
* Tier 0 assets: :func:`~adscan_core.reporting.posture_inputs.derive_posture_path_inputs`
  over the engine's attack-path records.

This module composes those SAME functions over what a scan leaves on disk, so a
surface that cannot run the engine (the launcher's welcome screen on the host,
the workbench side panel) states the score the reports state. Those two surfaces
used to read top-level ``findings`` / ``paths_to_da`` keys that
``technical_report.json`` has never had, and scored every workspace 100/100
"Healthy", a compromised one included.

A workspace with no readable report, or none of whose domains was assessed, is
NOT ASSESSED (``None``), never a clean score: absence of a measurement is not a
measurement.

Standard library plus ``adscan_core`` only: the host launcher imports it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from adscan_core.posture_score import PostureInputs, PostureScore, compute_posture_score
from adscan_core.reporting.adscan_severity import reported_finding_severity
from adscan_core.reporting.domain_scope import (
    TECHNICAL_REPORT_FILENAME,
    WORKSPACE_DOMAINS_DIR,
    classify_report_domains,
)
from adscan_core.reporting.finding_aliases import collapse_finding_aliases
from adscan_core.reporting.finding_vuln_map import is_reportable_finding
from adscan_core.reporting.posture_inputs import derive_posture_path_inputs

#: The per-domain artifact the engine writes at the end of attack-path discovery.
ATTACK_PATH_SNAPSHOT_FILENAME = "attack_paths_snapshot.json"

#: The bands a finding is counted under.
_BANDS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class WorkspacePosture:
    """The posture of one assessed workspace and the inputs behind it."""

    score: PostureScore
    severity_counts: dict[str, int] = field(default_factory=dict)
    paths_to_da: int = 0
    tier0_exposed: int = 0
    assessed_domains: tuple[str, ...] = ()

    @property
    def findings_count(self) -> int:
        """Every reportable finding, all bands."""
        return sum(self.severity_counts.values())


def iter_reportable_findings(domains: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``(domain_name, finding)`` for every record the report counts.

    The single source of truth for WHICH records are findings, applied in
    order: alias-family collapse, the reportable gate, then the empty-title
    drop. The free report builds its rows from this and the scan-complete
    telemetry derives its findings denominator from it, so every figure is
    measured against the finding count the customer reads.

    Args:
        domains: The ``domains`` mapping of a ``technical_report.json`` payload.
            Anything else yields nothing.
    """
    if not isinstance(domains, dict):
        return
    for domain_name, entry in domains.items():
        if not isinstance(entry, dict):
            continue
        findings = entry.get("findings")
        if not isinstance(findings, list):
            continue
        for finding in collapse_finding_aliases(findings):
            if not isinstance(finding, dict):
                continue
            if not is_reportable_finding(finding):
                continue
            if not str(finding.get("title") or "").strip():
                continue
            yield str(domain_name), finding


def reportable_severity_counts(domains: Any) -> dict[str, int]:
    """Count reportable findings per band, under the band the scan stamped."""
    counts = {band: 0 for band in _BANDS}
    for _domain, finding in iter_reportable_findings(domains):
        band = reported_finding_severity(finding)
        if band in counts:
            counts[band] += 1
    return counts


def open_full_domain_compromise_routes(exposure_kpis: Any) -> int | None:
    """Return a domain's open routes to full domain compromise, or ``None``.

    The engine-stamped ``exposure_kpis`` ``path_axis.domain_breaker`` bucket's
    ``exposure_total`` (its ``total`` for a snapshot written before that field
    existed). ``None`` when the domain carries no ``path_axis`` block.
    """
    if not isinstance(exposure_kpis, Mapping):
        return None
    path_axis = exposure_kpis.get("path_axis")
    if not isinstance(path_axis, Mapping):
        return None
    bucket = path_axis.get("domain_breaker")
    if not isinstance(bucket, Mapping):
        return 0
    raw = bucket.get("exposure_total", bucket.get("total"))
    try:
        return max(0, int(raw or 0))
    except (TypeError, ValueError):
        return 0


def load_path_snapshot_records(
    workspace_dir: Path | str, domains: Iterable[str]
) -> list[dict[str, Any]]:
    """Return the engine's attack-path records for ``domains``, verbatim.

    A domain whose snapshot is absent or unreadable contributes nothing.
    """
    records: list[dict[str, Any]] = []
    for domain in domains:
        path = Path(workspace_dir) / WORKSPACE_DOMAINS_DIR / str(domain) / ATTACK_PATH_SNAPSHOT_FILENAME
        try:
            snapshot = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        paths = snapshot.get("paths") if isinstance(snapshot, dict) else None
        if isinstance(paths, list):
            records.extend(p for p in paths if isinstance(p, dict))
    return records


def workspace_posture_from_report(
    report: Any, workspace_dir: Path | str
) -> WorkspacePosture | None:
    """Return the posture of a parsed ``technical_report.json``, or ``None``.

    ``None`` means not assessed: no ``domains`` block, or no assessed domain.
    """
    if not isinstance(report, Mapping):
        return None
    domains = report.get("domains")
    if not isinstance(domains, dict) or not domains:
        return None
    assessed = classify_report_domains(domains).assessed
    if not assessed:
        return None
    counts = reportable_severity_counts(domains)
    stamped = [
        open_full_domain_compromise_routes(
            (domains.get(name) or {}).get("exposure_kpis")
            if isinstance(domains.get(name), Mapping)
            else None
        )
        for name in assessed
    ]
    stamped_total = (
        sum(value for value in stamped if value is not None)
        if any(value is not None for value in stamped)
        else None
    )
    paths_to_da, tier0_exposed = derive_posture_path_inputs(
        load_path_snapshot_records(workspace_dir, assessed),
        paths_to_da=stamped_total,
    )
    score = compute_posture_score(
        PostureInputs(
            critical_findings=counts["critical"],
            high_findings=counts["high"],
            medium_findings=counts["medium"],
            low_findings=counts["low"],
            paths_to_da=paths_to_da,
            tier0_exposed=tier0_exposed,
        )
    )
    return WorkspacePosture(
        score=score,
        severity_counts=counts,
        paths_to_da=paths_to_da,
        tier0_exposed=tier0_exposed,
        assessed_domains=tuple(assessed),
    )


def load_workspace_posture(workspace_dir: Path | str) -> WorkspacePosture | None:
    """Return a workspace's posture from disk, or ``None`` when not assessed.

    Never raises: an unreadable report is not assessed.
    """
    path = Path(workspace_dir) / TECHNICAL_REPORT_FILENAME
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return workspace_posture_from_report(report, workspace_dir)


__all__ = [
    "ATTACK_PATH_SNAPSHOT_FILENAME",
    "WorkspacePosture",
    "iter_reportable_findings",
    "load_path_snapshot_records",
    "load_workspace_posture",
    "open_full_domain_compromise_routes",
    "reportable_severity_counts",
    "workspace_posture_from_report",
]
