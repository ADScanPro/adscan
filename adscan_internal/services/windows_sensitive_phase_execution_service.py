"""Shared orchestration for one downloaded Windows sensitive-data phase."""

from __future__ import annotations

from dataclasses import dataclass
import os
import time
from typing import Any, Callable

from adscan_core import telemetry
from adscan_internal import print_exception, print_info, print_warning
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.share_content_retention import (
    ContentReviewKind,
    announce_budget_reached,
    content_review_kind_for_transport,
    record_share_content_outcome,
    retain_reviewed_content,
)
from adscan_internal.services.smb_sensitive_file_policy import (
    SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
    SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
)
from adscan_internal.services.windows_artifact_acquisition_service import (
    WindowsArtifactAcquisitionResult,
    persist_fetch_report,
    summarize_fetch_skip_reasons,
)
from adscan_internal.services.windows_loot_analysis_service import (
    WindowsLootAnalysisService,
)


PhaseFetcher = Callable[[], WindowsArtifactAcquisitionResult]


@dataclass(frozen=True, slots=True)
class WindowsSensitivePhaseExecutionResult:
    """Normalized outcome for one transport-agnostic Windows sensitive phase."""

    completed: bool
    phase: str
    loot_dir: str
    candidate_files: int
    phase_excluded_candidates: int
    fetched_files: int = 0
    fetch_seconds: float = 0.0
    analysis_seconds: float = 0.0
    fetch_report_path: str | None = None
    credential_findings: int = 0
    files_with_findings: int = 0
    artifact_hits: int = 0
    aborted_due_to_auth_invalid: bool = False
    auth_invalid_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the historical dict shape expected by current CLI callers."""
        payload: dict[str, Any] = {
            "completed": self.completed,
            "phase": self.phase,
            "loot_dir": self.loot_dir,
            "candidate_files": self.candidate_files,
            "phase_excluded_candidates": self.phase_excluded_candidates,
            "fetched_files": self.fetched_files,
            "fetch_seconds": float(self.fetch_seconds),
            "analysis_seconds": float(self.analysis_seconds),
        }
        if self.fetch_report_path is not None:
            payload["fetch_report_path"] = self.fetch_report_path
        if self.credential_findings:
            payload["credential_findings"] = int(self.credential_findings)
        else:
            payload["credential_findings"] = 0
        if self.files_with_findings:
            payload["files_with_findings"] = int(self.files_with_findings)
        else:
            payload["files_with_findings"] = 0
        if self.artifact_hits:
            payload["artifact_hits"] = int(self.artifact_hits)
        else:
            payload["artifact_hits"] = 0
        if self.aborted_due_to_auth_invalid:
            payload["aborted_due_to_auth_invalid"] = True
            payload["auth_invalid_reason"] = self.auth_invalid_reason
        return payload


class WindowsSensitivePhaseExecutionService:
    """Run one downloaded Windows-sensitive phase independently of transport."""

    def execute_phase(
        self,
        shell: Any,
        *,
        domain: str,
        host: str,
        username: str,
        phase: str,
        phase_label: str,
        phase_root_abs: str,
        loot_dir: str,
        selected_entries_count: int,
        phase_excluded_total: int,
        fetcher: PhaseFetcher,
        source_share: str,
        source_artifact: str,
        transport_label: str,
        content_state_dir: str | None = None,
        deferred_file_count: int = 0,
        disk_budget_bytes: int = 0,
        content_review: Any = None,
    ) -> WindowsSensitivePhaseExecutionResult:
        """Fetch and analyze one local loot phase.

        With ``content_review`` (``services/remote_content_review``, credential
        phases) the fetcher reviews each file in memory and writes only what is
        kept; its findings are the phase's, and the files the disk budget left out
        while it ran are added to ``deferred_file_count``.

        Once a phase is analyzed, the copies it fetched are pruned to the files
        that yielded evidence (the disk twin of the share review): everything a
        finding does not name is deleted, and a host read only in part because
        the byte budget deferred some files (``deferred_file_count`` > 0), or a
        file flagged for a manual look that the cap left out, is a declared gap
        under the transport's content-review stage. ``content_state_dir`` is the
        domain directory the per-review state file lives in; retention and the
        gap declaration are skipped when it is absent (a lab call with no shell).
        """
        from adscan_internal import print_info_debug

        print_info_debug(
            f"[execute_phase] start: transport={transport_label} phase={phase} "
            f"loot_dir={mark_sensitive(loot_dir, 'path')} "
            f"selected_entries={selected_entries_count}"
        )
        fetch_started_at = time.perf_counter()
        try:
            fetch_result = fetcher()
            review_findings = content_review.finish() if content_review is not None else None
        finally:
            if content_review is not None:
                content_review.close()
        fetch_duration_seconds = time.perf_counter() - fetch_started_at
        if content_review is not None:
            counts = content_review.counts
            deferred_file_count = int(deferred_file_count) + counts.budget_gaps + counts.stopped
            disk_budget_bytes = int(disk_budget_bytes or getattr(content_review.budget, "total", 0) or 0)
            print_info_debug(
                f"[execute_phase] in-memory review: transport={transport_label} phase={phase} "
                f"reviewed_in_memory={counts.reviewed_in_memory} "
                f"bytes_reviewed_in_memory={counts.bytes_reviewed_in_memory} "
                f"read_in_ranges={counts.read_in_ranges} bytes_read_in_ranges={counts.bytes_read_in_ranges} "
                f"kept={counts.kept} copied_classic={counts.copied_classic} "
                f"unread_budget={counts.unread_budget} kept_not_written={counts.kept_not_written} "
                f"stopped={counts.stopped} memory_peak={content_review.review.memory.peak}"
            )
        print_info_debug(
            f"[execute_phase] fetch done: transport={transport_label} phase={phase} "
            f"downloaded={len(list(fetch_result.downloaded_files))} "
            f"fetch_seconds={fetch_duration_seconds:.2f} "
            f"auth_invalid={fetch_result.auth_invalid_abort}"
        )
        fetch_report_path = persist_fetch_report(
            phase_root_abs=phase_root_abs,
            fetch_result=fetch_result,
        )
        fetch_skip_summary = summarize_fetch_skip_reasons(
            list(fetch_result.skipped_files or []) + list(fetch_result.per_file_failures or [])
        )
        downloaded_files = list(fetch_result.downloaded_files)

        if fetch_result.auth_invalid_abort:
            print_warning(
                f"Deterministic {transport_label} phase aborted early because the "
                f"{transport_label} credentials became invalid during the fetch stage."
            )
            return WindowsSensitivePhaseExecutionResult(
                completed=False,
                phase=phase,
                loot_dir=loot_dir,
                candidate_files=selected_entries_count,
                phase_excluded_candidates=phase_excluded_total,
                fetched_files=len(downloaded_files),
                fetch_seconds=float(fetch_duration_seconds),
                fetch_report_path=fetch_report_path,
                aborted_due_to_auth_invalid=True,
                auth_invalid_reason=fetch_result.auth_invalid_reason,
            )

        analysis_service = WindowsLootAnalysisService()
        if phase in {
            SMB_SENSITIVE_SCAN_PHASE_TEXT_CREDENTIALS,
            SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
        }:
            print_info_debug(
                f"[execute_phase] starting credential analysis: "
                f"transport={transport_label} phase={phase} "
                f"loot_files={len(downloaded_files)}"
            )
            analysis_started_at = time.perf_counter()
            credential_summary = analysis_service.analyze_credential_phase(
                shell,
                domain=domain,
                host=host,
                username=username,
                loot_dir=loot_dir,
                phase=phase,
                phase_label=phase_label,
                source_share=source_share,
                source_artifact=source_artifact,
                phase_root_abs=phase_root_abs,
                precomputed_findings=review_findings,
            )
            analysis_duration_seconds = time.perf_counter() - analysis_started_at
            print_info_debug(
                f"[execute_phase] credential analysis done: "
                f"transport={transport_label} phase={phase} "
                f"summary={'None' if credential_summary is None else 'ok'} "
                f"analysis_seconds={analysis_duration_seconds:.2f}"
            )

            print_info(
                f"Deterministic {transport_label} phase summary: "
                f"phase={mark_sensitive(phase_label, 'text')} "
                f"candidate_files={selected_entries_count} "
                f"phase_excluded_candidates={phase_excluded_total} "
                f"fetched_files={len(downloaded_files)} "
                f"reviewed_in_memory={content_review.counts.reviewed_in_memory if content_review is not None else 0} "
                f"fetch_seconds={fetch_duration_seconds:.2f} "
                f"analysis_seconds={analysis_duration_seconds:.2f} "
                f"fetch_skipped_access_denied={fetch_skip_summary['access_denied']} "
                f"fetch_skipped_file_in_use={fetch_skip_summary['file_in_use']} "
                f"fetch_skipped_other={fetch_skip_summary['other']} "
                f"files_with_findings={credential_summary.files_with_findings + credential_summary.structured_files_with_findings} "
                f"credential_like_findings={credential_summary.total_findings} "
                f"loot={mark_sensitive(credential_summary.loot_rel, 'path')} "
                f"fetch_report={mark_sensitive(os.path.relpath(fetch_report_path, shell._get_workspace_cwd()), 'path')}"
            )
            self._retain_phase_content(
                shell,
                domain=domain,
                host=host,
                phase=phase,
                phase_label=phase_label,
                loot_dir=loot_dir,
                phase_root_abs=phase_root_abs,
                source_share=source_share,
                evidence_sources=credential_summary.evidence_sources,
                review_sources=credential_summary.review_sources,
                content_state_dir=content_state_dir,
                deferred_file_count=deferred_file_count,
                disk_budget_bytes=disk_budget_bytes,
            )
            return WindowsSensitivePhaseExecutionResult(
                completed=True,
                phase=phase,
                loot_dir=loot_dir,
                candidate_files=selected_entries_count,
                phase_excluded_candidates=phase_excluded_total,
                fetched_files=len(downloaded_files),
                fetch_seconds=float(fetch_duration_seconds),
                analysis_seconds=float(analysis_duration_seconds),
                fetch_report_path=fetch_report_path,
                credential_findings=int(credential_summary.total_findings),
                files_with_findings=int(
                    credential_summary.files_with_findings
                    + credential_summary.structured_files_with_findings
                ),
            )

        print_info_debug(
            f"[execute_phase] starting artifact analysis: "
            f"transport={transport_label} phase={phase} "
            f"loot_files={len(downloaded_files)}"
        )
        analysis_started_at = time.perf_counter()
        artifact_summary = analysis_service.analyze_artifact_phase(
            shell,
            domain=domain,
            host=host,
            username=username,
            loot_dir=loot_dir,
            phase_label=phase_label,
            source_share=source_share,
            phase_root_abs=phase_root_abs,
        )
        analysis_duration_seconds = time.perf_counter() - analysis_started_at
        print_info_debug(
            f"[execute_phase] artifact analysis done: "
            f"transport={transport_label} phase={phase} "
            f"artifact_hits={artifact_summary.artifact_hits} "
            f"analysis_seconds={analysis_duration_seconds:.2f}"
        )
        print_info(
            f"Deterministic {transport_label} artifact summary: "
            f"phase={mark_sensitive(phase_label, 'text')} "
            f"candidate_files={selected_entries_count} "
            f"phase_excluded_candidates={phase_excluded_total} "
            f"fetched_files={len(downloaded_files)} "
            f"fetch_seconds={fetch_duration_seconds:.2f} "
            f"analysis_seconds={analysis_duration_seconds:.2f} "
            f"fetch_skipped_access_denied={fetch_skip_summary['access_denied']} "
            f"fetch_skipped_file_in_use={fetch_skip_summary['file_in_use']} "
            f"fetch_skipped_other={fetch_skip_summary['other']} "
            f"artifact_hits={artifact_summary.artifact_hits} "
            f"loot={mark_sensitive(str(artifact_summary.loot_rel or ''), 'path')} "
            f"fetch_report={mark_sensitive(os.path.relpath(fetch_report_path, shell._get_workspace_cwd()), 'path')}"
        )
        self._retain_phase_content(
            shell,
            domain=domain,
            host=host,
            phase=phase,
            phase_label=phase_label,
            loot_dir=loot_dir,
            phase_root_abs=phase_root_abs,
            source_share=source_share,
            evidence_sources=artifact_summary.evidence_sources,
            review_sources=artifact_summary.review_sources,
            content_state_dir=content_state_dir,
            deferred_file_count=deferred_file_count,
            disk_budget_bytes=disk_budget_bytes,
        )
        return WindowsSensitivePhaseExecutionResult(
            completed=True,
            phase=phase,
            loot_dir=loot_dir,
            candidate_files=selected_entries_count,
            phase_excluded_candidates=phase_excluded_total,
            fetched_files=len(downloaded_files),
            fetch_seconds=float(fetch_duration_seconds),
            analysis_seconds=float(analysis_duration_seconds),
            fetch_report_path=fetch_report_path,
            artifact_hits=artifact_summary.artifact_hits,
        )

    def _retain_phase_content(
        self,
        shell: Any,
        *,
        domain: str,
        host: str,
        phase: str,
        phase_label: str,
        loot_dir: str,
        phase_root_abs: str,
        source_share: str,
        evidence_sources: tuple[Any, ...],
        review_sources: tuple[Any, ...],
        content_state_dir: str | None,
        deferred_file_count: int,
        disk_budget_bytes: int,
    ) -> None:
        """Prune the fetched copies to what the policy keeps, and declare gaps.

        The one seam a reviewed WinRM / database-server phase ends through, once
        its findings are reported: prune and record the copies for expiry through
        the retention SSOT
        (:func:`~adscan_internal.services.share_content_retention.retain_reviewed_content`),
        and record the host as read only in part when the byte budget deferred
        files or the manual-look cap left files out. Never raises: retention must
        not break a review that already produced its findings.
        """
        kind: ContentReviewKind = content_review_kind_for_transport(source_share)
        try:
            result = retain_reviewed_content(
                shell,
                domain=domain,
                loot_dir=loot_dir,
                phase_label=phase_label,
                evidence_sources=evidence_sources,
                review_sources=review_sources,
            )
            announce_budget_reached(
                phase_label=phase_label,
                partial=1 if deferred_file_count > 0 else 0,
                budget_bytes=int(disk_budget_bytes or 0),
            )
            if content_state_dir is not None:
                record_share_content_outcome(
                    shell,
                    domain=domain,
                    state_dir=content_state_dir,
                    phase=f"{host}|{phase}",
                    shares=[(host, source_share)],
                    partial_shares=(
                        [(host, source_share)] if deferred_file_count > 0 else []
                    ),
                    review_not_kept=result.review_not_kept,
                    kind=kind,
                )
        except Exception as exc:  # noqa: BLE001 - retention never breaks a finished review
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_warning(
                f"Could not prune the reviewed copies of "
                f"{mark_sensitive(phase_label, 'text')}; they stay in the workspace "
                "until it is deleted."
            )


__all__ = [
    "WindowsSensitivePhaseExecutionResult",
    "WindowsSensitivePhaseExecutionService",
]
