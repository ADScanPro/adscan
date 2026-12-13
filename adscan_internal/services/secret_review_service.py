"""The secret review every source of content goes through: the share secret engine.

Shares (copied or read in memory), WinRM and MSSQL loot, decrypted documents,
spidered files and LDAP description fields are all reviewed here, and this module
only calls the engine seam (``share_secrets.seam``). The previous scanner,
CredSweeper, is not part of any runtime: it survives only as the parity oracle of
the engine under ``tests/oracles/credsweeper/``.

Findings come back in the grouped shape the credential pipeline consumes:
``{rule_name: [(value, score, line, line_num, path), ...]}``.
"""

from __future__ import annotations

import os
import shutil
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug, print_info_verbose, print_warning
from adscan_internal.services.share_secrets.analyzer import GroupedFindings
from adscan_internal.services.smb_sensitive_file_policy import resolve_effective_sensitive_extension
from adscan_internal.services.xml_sanitization_service import (
    build_sanitized_xml_analysis_copy,
    contains_unescaped_xml_ampersand,
    create_analysis_temp_root,
)

#: Rule profiles a caller asks for (the engine maps them to its text or document
#: profile, ``seam._profile``). The values are the historical profile names.
SECRET_REVIEW_PROFILE_DEFAULT = "default"
SECRET_REVIEW_PROFILE_FILESYSTEM = "filesystem"
SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT = "filesystem_text"
SECRET_REVIEW_PROFILE_FILESYSTEM_DOC = "filesystem_doc"
SECRET_REVIEW_PROFILE_LDAP_DESCRIPTION = "ldap_description"


@dataclass(frozen=True)
class TextTarget:
    """One payload reviewed in memory (an LDAP description, a decoded field)."""

    content: bytes
    file_path: str
    file_type: str
    info: str = ""


def count_grouped_findings(findings: GroupedFindings) -> int:
    """Findings across every rule of a grouped result."""
    return sum(len(items) for items in findings.values())


def merge_grouped_findings(left: GroupedFindings, right: GroupedFindings) -> GroupedFindings:
    """Merge two grouped results, dropping exact duplicates."""
    merged: GroupedFindings = {key: list(values) for key, values in left.items()}
    for rule_name, entries in right.items():
        existing = set(merged.get(rule_name, []))
        for entry in entries:
            if entry in existing:
                continue
            merged.setdefault(rule_name, []).append(entry)
            existing.add(entry)
    return merged


def _remap_paths(findings: GroupedFindings, aliases: dict[str, str]) -> GroupedFindings:
    if not aliases:
        return findings
    return {
        rule: [(value, score, line, num, aliases.get(str(path), str(path))) for value, score, line, num, path in items]
        for rule, items in findings.items()
    }


def _needs_sanitized_xml(file_path: str) -> bool:
    """An XML file with a bare ``&`` is reviewed through a well-formed copy."""
    if resolve_effective_sensitive_extension(Path(file_path).name, allowed_extensions={".xml"}) != ".xml":
        return False
    try:
        text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return False
    return contains_unescaped_xml_ampersand(text)


class SecretReviewService:
    """Review files, directories and in-memory payloads for secrets (the engine)."""

    def analyze_path(
        self,
        path_to_scan: str,
        *,
        rules_profile: str = SECRET_REVIEW_PROFILE_DEFAULT,
        doc: bool = False,
        include_custom_rules: bool = False,
    ) -> GroupedFindings:
        """Review a file or a whole directory."""
        from adscan_internal.services.loot_progress import count_files_under, indeterminate_scan_spinner  # noqa: PLC0415
        from adscan_internal.services.share_secrets.seam import engine_path_findings  # noqa: PLC0415

        if not os.path.exists(path_to_scan):
            print_warning(f"File or directory not found for the secret review: {path_to_scan}")
            return {}
        directory = os.path.isdir(path_to_scan)
        if directory:
            print_info_verbose(f"Reviewing path for secrets: {path_to_scan}")
        # One opaque call: an honest spinner with the file count, display only.
        spinner = (
            indeterminate_scan_spinner(
                "SMB Share Exposure · Secret Scan",
                label=f"Scanning {count_files_under(path_to_scan)} files for secrets…",
            )
            if directory
            else nullcontext()
        )
        with spinner:
            findings = engine_path_findings(
                path_to_scan, rules_profile=rules_profile, doc=doc, include_custom_rules=include_custom_rules
            )
        if not findings and directory:
            print_info_verbose("No secrets found in the reviewed files.")
        return findings

    def analyze_file(
        self,
        file_path: str,
        *,
        rules_profile: str = SECRET_REVIEW_PROFILE_DEFAULT,
        doc: bool = False,
        include_custom_rules: bool = False,
    ) -> GroupedFindings:
        """Review one file; an XML file with a bare ``&`` goes through a sanitized copy."""
        from adscan_internal.services.share_secrets.seam import engine_path_findings  # noqa: PLC0415

        if not os.path.exists(file_path):
            print_warning(f"File not found for the secret review: {file_path}")
            return {}
        target = str(file_path)
        aliases: dict[str, str] = {}
        cleanup: str | None = None
        if _needs_sanitized_xml(target):
            try:
                temp_root = create_analysis_temp_root(
                    prefix=".adscan_xml_file_", preferred_parent=Path(file_path).resolve().parent
                )
                cleanup = str(temp_root)
                text = Path(file_path).read_text(encoding="utf-8", errors="replace")
                sanitized = build_sanitized_xml_analysis_copy(source_path=str(file_path), text=text, temp_root=temp_root)
                target = str(sanitized)
                aliases[target] = str(file_path)
                print_info_debug(f"secret review: sanitized XML copy for {file_path}")
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        try:
            findings = engine_path_findings(
                target, rules_profile=rules_profile, doc=doc, include_custom_rules=include_custom_rules
            )
            return _remap_paths(findings, aliases)
        finally:
            if cleanup:
                shutil.rmtree(cleanup, ignore_errors=True)

    def analyze_texts(
        self,
        targets: Iterable[TextTarget | Any],
        *,
        rules_profile: str = SECRET_REVIEW_PROFILE_DEFAULT,
        doc: bool = False,
        include_custom_rules: bool = False,
    ) -> GroupedFindings:
        """Review in-memory payloads (anything with ``content`` bytes and a ``file_path``)."""
        from adscan_internal.services.share_secrets.seam import engine_target_findings  # noqa: PLC0415

        items = list(targets)
        if not items:
            return {}
        return engine_target_findings(
            items, rules_profile=rules_profile, doc=doc, include_custom_rules=include_custom_rules
        )


__all__ = (
    "SECRET_REVIEW_PROFILE_DEFAULT",
    "SECRET_REVIEW_PROFILE_FILESYSTEM",
    "SECRET_REVIEW_PROFILE_FILESYSTEM_DOC",
    "SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT",
    "SECRET_REVIEW_PROFILE_LDAP_DESCRIPTION",
    "SecretReviewService",
    "TextTarget",
    "count_grouped_findings",
    "merge_grouped_findings",
)
