"""The share secret engine's answer, in the shape every content review consumes.

Every content review in ADscan (shares, mounted shares, WinRM and MSSQL loot,
spidering, LDAP descriptions, the unauthenticated inventory, decrypted documents)
goes through :mod:`adscan_internal.services.secret_review_service`, which calls
this module: files on disk through :func:`engine_path_findings`, in-memory
payloads through :func:`engine_target_findings`, one file's bytes through
:func:`engine_file_bytes_report`. Findings come back grouped as
``{rule_name: [(value, score, line, line_num, path), ...]}``.

The engine is the only scanner a build runs. CredSweeper, the previous scanner,
survives only as the dev/test parity oracle under ``tests/oracles/credsweeper``.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable
from typing import Any

from adscan_internal.services.share_secrets.analyzer import (
    AnalysisReport,
    GroupedFindings,
    ShareSecretAnalyzer,
    analyze_bytes,
)
from adscan_internal.services.share_secrets.selector import DOC_PROFILE, TEXT_PROFILE, native_selector_available

__all__ = [
    "engine_file_bytes_report",
    "engine_path_findings",
    "log_engine_report",
    "engine_target_findings",
    "likelihood_band",
]

_LOCK = threading.Lock()


def _profile(rules_profile: str | None, doc: bool) -> str:
    if doc or (rules_profile or "").endswith("_doc"):
        return DOC_PROFILE
    return TEXT_PROFILE


_ANALYZERS: dict[tuple[str, bool, bool], ShareSecretAnalyzer] = {}


def _analyzer(profile: str, read_documents: bool, include_custom_rules: bool) -> ShareSecretAnalyzer:
    key = (profile, read_documents, include_custom_rules)
    with _LOCK:
        analyzer = _ANALYZERS.get(key)
        first = not _ANALYZERS
        if analyzer is None:
            analyzer = ShareSecretAnalyzer(
                profile=profile, read_documents=read_documents, include_custom_rules=include_custom_rules
            )
            _ANALYZERS[key] = analyzer
    if first:
        from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

        selector = "native" if native_selector_available() else "reference"
        print_info_debug(f"Secret review: share secret engine, {selector} selector")
    return analyzer


def _log_report(origin: str, report: AnalysisReport) -> None:
    from adscan_core.rich_output import print_info_debug  # noqa: PLC0415

    unported = sum(1 for c in report.candidates if c.filters_unported)
    print_info_debug(
        f"Secret review ({origin}): files={report.files_seen} read={report.files_read} "
        f"skipped_by_path_rules={report.files_skipped_by_path_rules} "
        f"left_to_artefact_review={report.files_left_to_artefact_review} binary={report.files_binary} "
        f"documents={report.documents_read} lines={report.lines_read} selected={report.lines_selected} "
        f"candidates={len(report.candidates)} filters_unported={unported} gaps={len(report.gaps)} "
        f"excluded={dict(sorted(report.exclusions.items()))} "
        f"stopped={report.stopped}"
    )


def engine_path_findings(
    path_to_scan: str,
    *,
    rules_profile: str | None,
    doc: bool,
    include_custom_rules: bool,
) -> GroupedFindings:
    """The engine's findings for a file or directory, as the path seam returns them."""
    analyzer = _analyzer(_profile(rules_profile, doc), doc, include_custom_rules)
    report = analyzer.analyze_path(path_to_scan)
    _log_report("path", report)
    return report.grouped()


def engine_target_findings(
    targets: Iterable[Any],
    *,
    rules_profile: str | None,
    doc: bool,
    include_custom_rules: bool,
) -> GroupedFindings:
    """The engine's findings for in-memory payloads (``content`` bytes and a ``file_path``)."""
    analyzer = _analyzer(_profile(rules_profile, doc), doc, include_custom_rules)
    merged = AnalysisReport()
    for target in targets:
        part = analyze_bytes(analyzer, bytes(target.content), str(target.file_path))
        merged.candidates.extend(part.candidates)
        merged.files_seen += part.files_seen
        merged.files_read += part.files_read
        merged.lines_read += part.lines_read
        merged.lines_selected += part.lines_selected
        merged.gaps.extend(part.gaps)
    _log_report("in-memory", merged)
    return merged.grouped()


def engine_file_bytes_report(
    data: bytes | None,
    path: str,
    relative: str,
    *,
    rules_profile: str | None,
    doc: bool,
    include_custom_rules: bool,
    size_budget: bool = True,
) -> AnalysisReport:
    """The engine's report for one share file read into memory (findings name ``path``).

    ``data=None`` analyses the file at ``path`` on disk instead, with the same
    ``relative`` path the path rules see. ``size_budget=False``: the review read
    this document above the path rules' size budget on purpose (see
    ``ShareSecretAnalyzer.analyze_file_bytes``).

    Analysed exactly as the same file on disk (``ShareSecretAnalyzer.analyze_file_bytes``),
    so a review that reads in memory and one that copies first report the same.
    """
    analyzer = _analyzer(_profile(rules_profile, doc), doc, include_custom_rules)
    if data is None:
        return analyzer.analyze_file(path, relative)
    return analyzer.analyze_file_bytes(data, path, relative, size_budget=size_budget)


def log_engine_report(origin: str, report: AnalysisReport) -> None:
    """One debug line for a review's merged report."""
    _log_report(origin, report)


def likelihood_band(score: object) -> str | None:
    """How likely a reported value is a password someone typed: ``high``, ``medium``, ``low``.

    Read from the score the engine put in the grouped findings. ``None`` when the
    judge is off, so a record never carries a band it was not graded on.
    """
    from adscan_internal.services.share_secrets.judge import load_judge  # noqa: PLC0415

    judge = load_judge()
    if not judge.available:
        return None
    return judge.band_for_probability(score)
