"""In-memory CredSweeper execution helpers.

This service executes the installed CredSweeper library directly over in-memory
byte payloads without writing files to disk. It is intended for benchmarks and
future streamed SMB analysis workflows where a caller already has byte content
available from another transport such as ``rclone cat``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import logging

from adscan_internal import (
    print_instruction,
    print_warning,
    print_warning_debug,
    telemetry,
)
from adscan_internal.services.numpy_baseline_diagnostic import (
    is_numpy_baseline_failure,
    numpy_baseline_instructions,
    numpy_baseline_warning,
)
from adscan_internal.services.base_service import BaseService
from adscan_internal.services.credsweeper_candidates import (
    normalize_credsweeper_candidates,
)
from adscan_internal.services.credsweeper_service import (
    CREDSWEEPER_RULES_PROFILE_DEFAULT,
    drive_credsweeper_scan,
    get_credsweeper_rules_paths,
    resolve_credsweeper_drop_ml_none_for_ruleset,
)
from adscan_internal.services.smb_sensitive_file_policy import (
    DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS,
)
from adscan_core.rich_output import print_exception


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class InMemoryCredSweeperTarget:
    """One in-memory content target for CredSweeper library execution."""

    content: bytes
    file_path: str
    file_type: str
    info: str = ""


def _load_credsweeper_library() -> tuple[Any, Any, Any]:
    """Load CredSweeper library classes from the installed PyPI package."""
    from credsweeper import (  # type: ignore  # pylint: disable=import-error
        ByteContentProvider,
        CredSweeper,
        DataContentProvider,
    )

    return CredSweeper, ByteContentProvider, DataContentProvider


class CredSweeperLibraryService(BaseService):
    """Execute CredSweeper as a Python library over byte payloads."""

    def analyze_targets_with_options(
        self,
        targets: list[InMemoryCredSweeperTarget],
        *,
        rules_path: Optional[str] = None,
        include_custom_rules: bool = False,
        rules_profile: str = CREDSWEEPER_RULES_PROFILE_DEFAULT,
        drop_ml_none: bool | None = None,
        ml_threshold: str = "0.1",
        doc: bool = False,
        depth: bool = False,
        no_filters: bool = False,
        jobs: int | None = None,
        find_by_ext: bool = False,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Analyze in-memory byte targets with CredSweeper library semantics."""
        findings: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        if not targets:
            return findings

        primary_rules, custom_rules = get_credsweeper_rules_paths(profile=rules_profile)
        selected_primary = rules_path or primary_rules
        rulesets: list[tuple[str, Optional[str], bool, str]] = [
            (
                "primary",
                selected_primary,
                resolve_credsweeper_drop_ml_none_for_ruleset(
                    ruleset_label="primary",
                    drop_ml_none=drop_ml_none,
                ),
                ml_threshold,
            ),
        ]
        if include_custom_rules and custom_rules:
            rulesets.append(
                (
                    "custom",
                    custom_rules,
                    resolve_credsweeper_drop_ml_none_for_ruleset(
                        ruleset_label="custom",
                        drop_ml_none=drop_ml_none,
                    ),
                    "0.0",
                )
            )

        for _label, selected_rules, selected_drop_ml_none, selected_ml_threshold in rulesets:
            if not selected_rules:
                continue
            try:
                run_findings = self._run_ruleset(
                    targets=targets,
                    rules_path=selected_rules,
                    drop_ml_none=selected_drop_ml_none,
                    ml_threshold=selected_ml_threshold,
                    doc=doc,
                    depth=depth,
                    no_filters=no_filters,
                    jobs=jobs,
                    find_by_ext=find_by_ext,
                )
            except Exception as exc:  # noqa: BLE001
                if is_numpy_baseline_failure(str(exc)):
                    # CPU lacks the x86-64-v2 baseline NumPy 2.x needs (typically a
                    # VM with a generic virtual CPU). Name the cause + fix ONCE via
                    # the shared SSOT instead of a per-ruleset traceback, and skip
                    # credential scanning cleanly (the scan continues; honest gap).
                    telemetry.capture(
                        "credsweeper_numpy_baseline_unsupported",
                        properties={"seam": "library_in_memory"},
                    )
                    if not getattr(self, "_numpy_baseline_warned", False):
                        print_warning(numpy_baseline_warning("Credential scanning"))
                        for line in numpy_baseline_instructions():
                            print_instruction(line)
                        self._numpy_baseline_warned = True
                    continue
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning(
                    "CredSweeper library analysis failed for one in-memory ruleset."
                )
                print_warning_debug(
                    f"CredSweeper library ruleset failure: {type(exc).__name__}: {exc}"
                )
                logger.exception("CredSweeper library ruleset failure")
                continue
            findings = self._merge_grouped_findings(findings, run_findings)

        # Local-language label pre-pass for the in-memory path (mirrors the disk
        # seam in credsweeper_service): decode with the payload's real encoding
        # (UTF-8, UTF-16, the registered legacy code pages), normalize labels of
        # the languages the scanner has no rule for to the English it reads,
        # scan, and map findings back to the original line and value.
        cjk_findings = self._scan_cjk_normalized_targets(
            targets=targets,
            rulesets=rulesets,
            doc=doc,
            depth=depth,
            no_filters=no_filters,
            jobs=jobs,
            find_by_ext=find_by_ext,
        )
        if cjk_findings:
            findings = self._merge_grouped_findings(findings, cjk_findings)

        # Global table-aware augmentation for the in-memory (byte-payload) path.
        # CredSweeper flattens document tables so a secret cell is scanned apart
        # from its label; for every PDF/XLSX/DOCX byte target we ALSO reconstruct
        # each table row as "key: value" text and scan that, merging the extra
        # findings. This mirrors the disk-based seam in credsweeper_service so
        # byte-payload origins (unauth inventory, LDAP description scans) inherit
        # table-aware extraction too.
        table_findings = self._augment_targets_with_table_extraction(
            targets=targets,
            drop_ml_none=drop_ml_none,
        )
        if table_findings:
            findings = self._merge_grouped_findings(findings, table_findings)
        return findings

    def _scan_cjk_normalized_targets(
        self,
        *,
        targets: list[InMemoryCredSweeperTarget],
        rulesets: list[tuple[str, Optional[str], bool, str]],
        doc: bool,
        depth: bool,
        no_filters: bool,
        jobs: int | None,
        find_by_ext: bool,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Scan label-normalized copies of text payloads labelled in another language.

        Binary documents (and ``depth`` scans, which go through the document
        provider) are left to CredSweeper and the table layer. Best-effort: a
        failure never degrades the base result.
        """
        from adscan_internal.services.credential_label_engine import (  # noqa: PLC0415
            decode_text_bytes,
            normalized_scan_text,
            remap_normalized_findings,
        )

        if depth:
            return {}
        normalized_targets: list[InMemoryCredSweeperTarget] = []
        original_lines: dict[str, list[str]] = {}
        for target in targets:
            file_type = str(target.file_type or "").strip().lower()
            if not file_type.startswith("."):
                file_type = f".{file_type}"
            if file_type in DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS:
                continue
            decoded = decode_text_bytes(target.content)
            if decoded is None:
                continue
            prepared = normalized_scan_text(decoded.text)
            if prepared is None:
                continue
            normalized_text, lines = prepared
            original_lines[target.file_path] = lines
            normalized_targets.append(
                InMemoryCredSweeperTarget(
                    content=normalized_text.encode("utf-8"),
                    file_path=target.file_path,
                    file_type=target.file_type,
                    info=target.info,
                )
            )
        if not normalized_targets:
            return {}

        raw: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        for label, selected_rules, selected_drop_ml_none, _selected_ml_threshold in rulesets:
            if not selected_rules:
                continue
            try:
                run_findings = self._run_ruleset(
                    targets=normalized_targets,
                    rules_path=selected_rules,
                    drop_ml_none=selected_drop_ml_none,
                    # The normalized copy is the anchor and the remap guard is the
                    # FP control; CredSweeper's English ML scores a normalized
                    # non-English finding near zero. Run every ruleset at 0.0, as
                    # the disk overlay does (mirrors credsweeper_service).
                    ml_threshold="0.0",
                    doc=doc,
                    depth=False,
                    no_filters=no_filters,
                    jobs=jobs,
                    find_by_ext=find_by_ext,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning_debug(
                    f"CredSweeper local-language label pre-pass failed ({label}): "
                    f"{type(exc).__name__}"
                )
                continue
            raw = self._merge_grouped_findings(raw, run_findings)

        def _line(path: str, line_num: int) -> Optional[str]:
            lines = original_lines.get(path)
            if not lines or line_num < 1 or line_num > len(lines):
                return None
            return lines[line_num - 1]

        return remap_normalized_findings(raw, original_line=_line)

    def _augment_targets_with_table_extraction(
        self,
        *,
        targets: list[InMemoryCredSweeperTarget],
        drop_ml_none: bool | None,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Reconstruct tables from byte targets and scan them for credentials.

        For each PDF/XLSX/DOCX byte target, reconstruct its tables into
        ``key: value`` text and scan that as an in-memory text target. The
        reconstructed lines are plain text, so they are scanned with the
        ``filesystem_text`` rulesets (code + narrative-doc rules) rather than the
        caller's document-mode profile, with the custom ruleset at ``0.0`` so a
        weak-but-real secret is not ML-gated out. Findings keep the original
        target's logical path. Best-effort: any failure is swallowed so the base
        result is never degraded.
        """
        from adscan_internal.services.credsweeper_service import (
            CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT,
        )
        from adscan_internal.services.document_table_credentials import (
            is_table_reconstruction_type,
            reconstruct_document_table_text_from_bytes,
        )

        primary_rules, custom_rules = get_credsweeper_rules_paths(
            profile=CREDSWEEPER_RULES_PROFILE_FILESYSTEM_TEXT
        )
        rulesets: list[tuple[str, Optional[str], bool, str]] = []
        if primary_rules:
            rulesets.append((
                "primary",
                primary_rules,
                resolve_credsweeper_drop_ml_none_for_ruleset(
                    ruleset_label="primary", drop_ml_none=drop_ml_none
                ),
                "0.1",
            ))
        if custom_rules:
            rulesets.append((
                "custom",
                custom_rules,
                resolve_credsweeper_drop_ml_none_for_ruleset(
                    ruleset_label="custom", drop_ml_none=drop_ml_none
                ),
                "0.0",
            ))
        if not rulesets:
            return {}

        aggregate: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {}
        for target in targets:
            if not is_table_reconstruction_type(target.file_type):
                continue
            try:
                reconstructed_text = reconstruct_document_table_text_from_bytes(
                    target.content,
                    file_type=target.file_type,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
                print_warning_debug(
                    f"CredSweeper table reconstruction failed for {target.file_path}: "
                    f"{type(exc).__name__}"
                )
                continue
            if not reconstructed_text:
                continue
            from adscan_internal.services.credential_label_engine import (  # noqa: PLC0415
                normalized_scan_text,
                remap_normalized_findings,
            )

            # A header in another language (密碼 | 帳號) is normalized to the English label
            # CredSweeper reads; findings are mapped back to the original row.
            prepared = normalized_scan_text(reconstructed_text)
            scan_text = prepared[0] if prepared else reconstructed_text
            text_target = InMemoryCredSweeperTarget(
                content=scan_text.encode("utf-8", errors="replace"),
                file_path=target.file_path,
                file_type="txt",
                info=target.info,
            )
            for _label, selected_rules, selected_drop_ml_none, selected_ml_threshold in rulesets:
                if not selected_rules:
                    continue
                # A table normalized from a non-English header is anchored by the
                # normalization + remap guard, not by CredSweeper's English ML;
                # run at 0.0 so the row is not gated out (mirrors the disk path).
                row_ml_threshold = "0.0" if prepared is not None else selected_ml_threshold
                try:
                    run_findings = self._run_ruleset(
                        targets=[text_target],
                        rules_path=selected_rules,
                        drop_ml_none=selected_drop_ml_none,
                        ml_threshold=row_ml_threshold,
                        doc=False,
                        depth=False,
                        no_filters=False,
                        jobs=None,
                        find_by_ext=False,
                    )
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    print_warning_debug(
                        f"CredSweeper table text scan failed for {target.file_path}: "
                        f"{type(exc).__name__}"
                    )
                    continue
                if prepared is not None:
                    row_lines = prepared[1]
                    run_findings = remap_normalized_findings(
                        run_findings,
                        original_line=lambda _path, line, rows=row_lines: (
                            rows[line - 1] if 0 < line <= len(rows) else None
                        ),
                    )
                aggregate = self._merge_grouped_findings(aggregate, run_findings)
        return aggregate

    def _run_ruleset(
        self,
        *,
        targets: list[InMemoryCredSweeperTarget],
        rules_path: str,
        drop_ml_none: bool,
        ml_threshold: str,
        doc: bool,
        depth: bool,
        no_filters: bool,
        jobs: int | None,
        find_by_ext: bool,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Execute one CredSweeper ruleset over one batch of byte targets."""
        CredSweeper, ByteContentProvider, DataContentProvider = (
            _load_credsweeper_library()
        )
        pool_count = max(1, int(jobs or 1))
        analyzer = CredSweeper(
            rule_path=rules_path,
            stdout=False,
            use_filters=not no_filters,
            pool_count=pool_count,
            ml_threshold=float(ml_threshold),
            find_by_ext=find_by_ext,
            depth=1 if depth else 0,
            doc=doc,
            thrifty=False,
        )
        providers = [
            self._build_provider_for_target(
                target=target,
                byte_provider_cls=ByteContentProvider,
                data_provider_cls=DataContentProvider,
                doc=doc,
                depth=depth,
            )
            for target in targets
        ]
        drive_credsweeper_scan(analyzer, providers)
        return self._normalize_candidates(
            candidates=list(analyzer.credential_manager.get_credentials()),
            drop_ml_none=drop_ml_none,
        )

    @staticmethod
    def _build_provider_for_target(
        *,
        target: InMemoryCredSweeperTarget,
        byte_provider_cls: Any,
        data_provider_cls: Any,
        doc: bool,
        depth: bool,
    ) -> Any:
        """Build the correct CredSweeper content provider for one target.

        DataContentProvider is for actual binary documents (PDF, DOCX, etc.).
        For plain-text content — .txt, .log, .yaml, or anything not in
        DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS — ByteContentProvider reads lines
        correctly and is always preferred.

        The `doc` flag in CredSweeper controls RULE SELECTION (target=[doc]
        rules vs target=[code] rules), not the content provider. We honour the
        distinction here: doc=True selects doc rules but still uses
        ByteContentProvider for non-binary content so the rules can actually
        read the lines.  DataContentProvider is reserved for the genuine binary
        formats it was built for.
        """
        normalized_type = str(target.file_type or "").strip().lower()
        is_binary_doc = normalized_type in DOCUMENT_LIKE_CREDENTIAL_EXTENSIONS
        # depth always needs DataContentProvider (archive/nested scanning)
        use_data_provider = depth or is_binary_doc
        if use_data_provider:
            return data_provider_cls(
                data=target.content,
                file_path=target.file_path,
                file_type=target.file_type,
                info=target.info,
            )
        return byte_provider_cls(
            content=target.content,
            file_path=target.file_path,
            file_type=target.file_type,
            info=target.info,
        )

    @staticmethod
    def _normalize_candidates(
        *,
        candidates: list[Any],
        drop_ml_none: bool,
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Normalize CredSweeper Candidate objects into ADscan grouped findings.

        Delegates to the one normalization SSOT, which keeps only the secret of
        a paired finding (never the account name it is paired with).
        """
        return normalize_credsweeper_candidates(candidates, drop_ml_none=drop_ml_none)

    @staticmethod
    def _merge_grouped_findings(
        left: Dict[str, List[Tuple[str, Optional[float], str, int, str]]],
        right: Dict[str, List[Tuple[str, Optional[float], str, int, str]]],
    ) -> Dict[str, List[Tuple[str, Optional[float], str, int, str]]]:
        """Merge two grouped CredSweeper findings dictionaries."""
        merged: Dict[str, List[Tuple[str, Optional[float], str, int, str]]] = {
            rule_name: list(entries) for rule_name, entries in left.items()
        }
        seen: set[Tuple[str, str, int, str]] = set()
        for rule_name, entries in merged.items():
            for entry in entries:
                seen.add((rule_name, entry[0], entry[3], entry[4]))

        for rule_name, entries in right.items():
            bucket = merged.setdefault(rule_name, [])
            for entry in entries:
                dedup_key = (rule_name, entry[0], entry[3], entry[4])
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                bucket.append(entry)
        return merged


__all__ = [
    "CredSweeperLibraryService",
    "InMemoryCredSweeperTarget",
]
