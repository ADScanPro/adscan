"""Shared local Windows loot analysis helpers across transports."""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any

from adscan_internal.cli.ntlm_hash_finding_flow import (
    render_ntlm_hash_findings_flow,
)
from adscan_internal.cli.scan_outcome_flow import (
    artifact_records_extracted_nothing,
    persist_artifact_processing_report,
    render_artifact_processing_summary,
    render_no_extracted_findings_preview,
)
from adscan_internal.services.credsweeper_service import (
    get_default_credsweeper_jobs,
)
from adscan_internal.services.loot_credential_analysis_service import (
    ENGINE_CREDSWEEPER,
    run_loot_credential_analysis,
)
from adscan_internal.services.share_content_retention import split_artifact_records
from adscan_internal.services.spidering_service import ArtifactProcessingRecord


@dataclass(frozen=True, slots=True)
class WindowsCredentialLootAnalysisSummary:
    """Normalized summary for one credential-oriented local loot phase.

    ``evidence_sources`` and ``review_sources`` carry what the analysis found so
    the caller can keep only the copies that yielded evidence (or that the
    operator must open) and delete the rest: any string in them that resolves to
    a fetched file is kept. See :func:`share_content_retention.retain_share_evidence`.
    """

    total_findings: int
    files_with_findings: int
    structured_files_with_findings: int
    loot_rel: str
    evidence_sources: tuple[Any, ...] = ()
    review_sources: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class WindowsArtifactLootAnalysisSummary:
    """Normalized summary for one artifact-oriented local loot phase.

    ``evidence_sources`` / ``review_sources``: see
    :class:`WindowsCredentialLootAnalysisSummary`.
    """

    artifact_hits: int
    report_path: str | None = None
    loot_rel: str | None = None
    evidence_sources: tuple[Any, ...] = ()
    review_sources: tuple[Any, ...] = ()


def count_grouped_credential_findings(
    findings: dict[str, list[tuple[str, float | None, str, int | None, str]]],
) -> tuple[int, int]:
    """Return total findings and number of files with at least one finding."""
    total = 0
    files: set[str] = set()
    for entries in findings.values():
        if not isinstance(entries, list):
            continue
        total += len(entries)
        for entry in entries:
            if isinstance(entry, tuple) and len(entry) >= 5 and entry[4]:
                files.add(str(entry[4]))
    return total, len(files)


def list_files_under_path(root_path: str) -> list[str]:
    """Return all regular files under one local root."""
    collected: list[str] = []
    for current_root, _, files in os.walk(root_path):
        for filename in files:
            collected.append(os.path.join(current_root, filename))
    return collected


class WindowsLootAnalysisService:
    """Analyze already downloaded Windows loot independently of transport."""

    def analyze_credential_phase(
        self,
        shell: Any,
        *,
        domain: str,
        host: str,
        username: str,
        loot_dir: str,
        phase: str,
        phase_label: str,
        source_share: str,
        source_artifact: str,
        phase_root_abs: str,
    ) -> WindowsCredentialLootAnalysisSummary | None:
        """Run shared credential analysis over one local loot directory."""
        credsweeper_path = str(getattr(shell, "credsweeper_path", "") or "").strip()
        if not credsweeper_path:
            return None

        analysis_result = run_loot_credential_analysis(
            shell,
            domain=domain,
            loot_dir=loot_dir,
            phase=phase,
            phase_label=phase_label,
            candidate_files=len(list_files_under_path(loot_dir)),
            analysis_context={
                "ai_configured": False,
                "credential_analysis_engine_by_phase": {phase: ENGINE_CREDSWEEPER},
            },
            ai_history_path="",
            credsweeper_path=credsweeper_path,
            credsweeper_output_dir=os.path.join(phase_root_abs, "credsweeper"),
            jobs=get_default_credsweeper_jobs(),
            credsweeper_findings=None,
        )
        findings = dict(analysis_result.findings)
        structured_stats = shell._get_spidering_service().process_local_structured_files(
            root_path=loot_dir,
            phase=phase,
            domain=domain,
            source_hosts=[host],
            source_shares=[source_share],
            auth_username=username,
            apply_actions=True,
        )
        total_findings, files_with_findings = count_grouped_credential_findings(findings)
        structured_files_with_findings = int(
            structured_stats.get("files_with_findings", 0) or 0
        )
        ntlm_hash_findings = structured_stats.get("ntlm_hash_findings")
        if findings:
            shell.handle_found_credentials(
                findings,
                domain,
                source_hosts=[host],
                source_shares=[source_share],
                auth_username=username,
                source_artifact=source_artifact,
            )
        loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
        if isinstance(ntlm_hash_findings, list) and ntlm_hash_findings:
            render_ntlm_hash_findings_flow(
                shell,
                domain=domain,
                loot_dir=loot_dir,
                loot_rel=loot_rel,
                phase_label=phase_label,
                ntlm_hash_findings=[
                    item for item in ntlm_hash_findings if isinstance(item, dict)
                ],
                source_scope=f"{source_share.upper()} file NTLM hash findings from {phase_label}",
                fallback_source_hosts=[host],
                fallback_source_shares=[source_share],
            )
        preview_review_paths: list[str] = []
        if not findings and structured_files_with_findings == 0:
            preview_review_paths = list(
                render_no_extracted_findings_preview(
                    loot_dir=loot_dir,
                    loot_rel=loot_rel,
                    analyzed_count=len(list_files_under_path(loot_dir)),
                    category="credential",
                    phase_label=phase_label,
                    preview_limit=5,
                )
                or ()
            )
        return WindowsCredentialLootAnalysisSummary(
            total_findings=total_findings,
            files_with_findings=files_with_findings,
            structured_files_with_findings=structured_files_with_findings,
            loot_rel=loot_rel,
            evidence_sources=(
                findings,
                {
                    "evidence_paths": list(structured_stats.get("evidence_paths") or []),
                    "ntlm_hash_findings": list(
                        structured_stats.get("ntlm_hash_findings") or []
                    ),
                },
            ),
            review_sources=(
                list(structured_stats.get("review_paths") or []),
                preview_review_paths,
            ),
        )

    def analyze_artifact_phase(
        self,
        shell: Any,
        *,
        domain: str,
        host: str,
        username: str,
        loot_dir: str,
        phase_label: str,
        source_share: str,
        phase_root_abs: str,
    ) -> WindowsArtifactLootAnalysisSummary:
        """Run shared artifact analysis over one local loot directory."""
        from adscan_core.tui.progress_dashboard import ProgressDashboardConfig
        from adscan_internal.services.loot_progress import live_progress

        from adscan_internal.services.share_content_retention import (
            discard_analysed_copy,
            retention_plan_for_shell,
        )

        spidering_service = shell._get_spidering_service()
        artifact_records: list[ArtifactProcessingRecord] = []
        candidate_files = list_files_under_path(loot_dir)
        total_files = len(candidate_files)
        # One file at a time, so a policy that keeps no copy drops each one as
        # its own analysis ends rather than at the end of the phase.
        retention_plan = retention_plan_for_shell(shell)
        # Live per-file analysis progress: an X / N files bar + ETA over the
        # artifact loop. DISPLAY-ONLY and fail-open — every file is processed
        # identically whether or not the live surface builds.
        with live_progress(
            ProgressDashboardConfig(
                title=f"SMB Share Exposure · Artifact Analysis · {phase_label}",
                total=total_files,
                unit="files",
                last_item_type="path",
            )
        ) as analysis_dashboard:
            for index, file_path in enumerate(candidate_files, start=1):
                artifact_records.append(
                    spidering_service.process_found_file(
                        file_path,
                        domain,
                        "ext",
                        source_hosts=[host],
                        source_shares=[source_share],
                        auth_username=username,
                        enable_legacy_zip_callbacks=False,
                        apply_actions=True,
                    )
                )
                discard_analysed_copy(file_path, loot_dir=loot_dir, plan=retention_plan)
                if analysis_dashboard is not None:
                    try:
                        analysis_dashboard.update(done=index, last=file_path)
                    except Exception:  # noqa: BLE001 -- render must not abort analysis
                        pass
        loot_rel = os.path.relpath(loot_dir, shell._get_workspace_cwd())
        report_path: str | None = None
        preview_review_paths: list[str] = []
        if artifact_records:
            report_path = persist_artifact_processing_report(
                phase_root_abs=phase_root_abs,
                records=artifact_records,
            )
            render_artifact_processing_summary(
                shell,
                phase_label=phase_label,
                records=artifact_records,
                report_path=report_path,
            )
            if artifact_records_extracted_nothing(artifact_records) and not (
                # The preview exists so the operator can decide which copies to
                # open by hand. A policy that keeps none has said it will not.
                retention_plan.discards_immediately
            ):
                preview_review_paths = list(
                    render_no_extracted_findings_preview(
                        loot_dir=loot_dir,
                        loot_rel=loot_rel,
                        analyzed_count=len(list_files_under_path(loot_dir)),
                        category="artifact",
                        phase_label=phase_label,
                        preview_limit=5,
                    )
                    or ()
                )
        elif list_files_under_path(loot_dir) and not retention_plan.discards_immediately:
            preview_review_paths = list(
                render_no_extracted_findings_preview(
                    loot_dir=loot_dir,
                    loot_rel=loot_rel,
                    analyzed_count=len(list_files_under_path(loot_dir)),
                    category="artifact",
                    phase_label=phase_label,
                    preview_limit=5,
                )
                or ()
            )
        evidence_paths, review_paths = split_artifact_records(artifact_records)
        return WindowsArtifactLootAnalysisSummary(
            artifact_hits=len(artifact_records),
            report_path=report_path,
            loot_rel=loot_rel,
            evidence_sources=(evidence_paths,),
            review_sources=(review_paths, preview_review_paths),
        )


__all__ = [
    "WindowsArtifactLootAnalysisSummary",
    "WindowsCredentialLootAnalysisSummary",
    "WindowsLootAnalysisService",
    "count_grouped_credential_findings",
    "list_files_under_path",
]
