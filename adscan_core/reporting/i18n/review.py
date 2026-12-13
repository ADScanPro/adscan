"""Native-speaker review of a language's translations, kept as data.

A language whose tables were written without a native speaker on the team
(Traditional Chinese) must not reach a client until one signs them off. The
sign-off is recorded here, one :class:`TableReview` per message table: which
documents the table carries copy for, whether it was reviewed, by whom and
when. A document claimed in such a language is "pending native review" while
any table it prints is unreviewed, and every command that renders it prints
:func:`review_notice` as a warning.

A language with no entry in :data:`NATIVE_REVIEW` needs no sign-off here
(English is the source; the Spanish tables were written and reviewed in house).

Standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from adscan_core.reporting.i18n.languages import LANGUAGES, resolve_language_code

#: A table shared by every document of the language.
EVERY_DOCUMENT = "*"

_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True)
class TableReview:
    """The native review of one message table.

    Attributes:
        table: Repo-relative path of the table module.
        documents: Slugs of the documents (``report_documents``) whose copy the
            table carries, or ``("*",)`` for copy every document can print.
        reviewed: Whether a native speaker signed the table off.
        reviewer: Who signed it off (a name or a role the team recognises).
        date: The ISO 8601 date of the sign-off.
    """

    table: str
    documents: tuple[str, ...]
    reviewed: bool = False
    reviewer: str = ""
    date: str = ""

    def problems(self) -> list[str]:
        """What is inconsistent in the record (the test asserts there is nothing)."""
        out: list[str] = []
        if self.reviewed and not (self.reviewer.strip() and _ISO_DATE.match(self.date)):
            out.append(f"{self.table}: a reviewed table names its reviewer and an ISO date")
        if not self.reviewed and (self.reviewer or self.date):
            out.append(f"{self.table}: an unreviewed table carries no reviewer or date")
        if not self.documents:
            out.append(f"{self.table}: name the documents the table carries copy for")
        return out


#: The documents that print the finding and attack-step catalogs.
_CATALOG_DOCUMENTS = ("executive-report", "technical-report", "playbook", "coverage-matrix", "lite")

#: The documents that print the credential-testing coverage and its recovery vocabulary.
_CREDENTIAL_TESTING_DOCUMENTS = ("executive-report", "technical-report", "playbook", "coverage-matrix", "password-hygiene", "lite")

#: Language code to the review record of every table of that language.
NATIVE_REVIEW: dict[str, tuple[TableReview, ...]] = {
    "zh-TW": (
        TableReview("adscan_core/reporting/i18n/zh_tw/shared.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/progress_core.py", ("progress",)),
        TableReview("adscan_core/reporting/i18n/zh_tw/lite.py", ("lite",)),
        TableReview(
            "adscan_core/reporting/i18n/zh_tw/recovery_passes.py", ("executive-report", "technical-report", "password-hygiene")
        ),
        TableReview("adscan_internal/pro/reporting/i18n_zh_tw/progress.py", ("progress",)),
        TableReview("adscan_internal/pro/reporting/i18n_zh_tw/sar_executive.py", ("executive-report", "technical-report",)),
        TableReview("adscan_core/reporting/i18n/zh_tw/executive_chains.py", ("executive-report", "technical-report")),
        TableReview("adscan_core/reporting/i18n/zh_tw/poisoning.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/severity_model.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/collapsed_routes.py", ("executive-report", "technical-report", "lite")),
        TableReview("adscan_internal/pro/reporting/i18n_zh_tw/poisoning.py", ("executive-report", "technical-report",)),
        # Phase 2: the shared copy the LITE report, the SAR and the coverage report print.
        TableReview("adscan_core/reporting/i18n/zh_tw/shared_copy_a.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/shared_copy_b.py", (EVERY_DOCUMENT,)),
        # Phase 3: the rest of the shared copy, the engine-stamped copy and the label tables.
        TableReview("adscan_core/reporting/i18n/zh_tw/shared_copy_c.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/shared_copy_d.py", (EVERY_DOCUMENT,)),
        # Shared copy whose translation lived only in a PRO table (2026-12-06).
        TableReview("adscan_core/reporting/i18n/zh_tw/shared_copy_e.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/scan_policy_disclosure.py", (EVERY_DOCUMENT,)),
        # Scan-policy check titles and cleanup-account lines (2026-12-06).
        TableReview("adscan_core/reporting/i18n/zh_tw/scan_policy_checks.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/regulatory_titles.py", ("executive-report", "technical-report", "coverage-matrix")),
        # The scope block, the integrity record and the history by measure
        # (2026-12-01): every kit document, the progress report and the console.
        TableReview("adscan_core/reporting/i18n/zh_tw/assessment_evidence.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/engine_copy.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/labels.py", (EVERY_DOCUMENT,)),
        TableReview("adscan_core/reporting/i18n/zh_tw/technique_labels.py", (EVERY_DOCUMENT,)),
        TableReview(
            "adscan_core/reporting/i18n/zh_tw/password_hygiene.py", ("executive-report", "technical-report", "password-hygiene", "lite")
        ),
        # The companion documents (quick-start sheet, Navigator, Playbook, coverage and password hygiene).
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/cheatsheet_navigator.py", ("cheatsheet", "navigator")
        ),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/credential_testing.py", ("executive-report", "technical-report", "password-hygiene")
        ),
        TableReview("adscan_internal/pro/reporting/i18n_zh_tw/playbook.py", ("playbook",)),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/coverage_hygiene.py",
            ("executive-report", "technical-report", "playbook", "coverage-matrix", "password-hygiene"),
        ),
        *(
            TableReview(f"adscan_core/reporting/i18n/zh_tw/{table}.py", _CREDENTIAL_TESTING_DOCUMENTS)
            for table in ("credential_testing", "recovery_sources", "spray_categories")
        ),
        # The rest of the Security Assessment Report: its diagrams, step copy, template, context and compliance.
        TableReview("adscan_core/reporting/i18n/zh_tw/diagrams.py", ("executive-report", "technical-report", "coverage-matrix", "lite")),
        TableReview(
            "adscan_core/reporting/i18n/zh_tw/step_catalog.py", (*_CATALOG_DOCUMENTS, "password-hygiene")
        ),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/catalog_labels.py", ("executive-report", "technical-report", "playbook", "coverage-matrix")
        ),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/sar_template.py",
            ("executive-report", "technical-report", "playbook", "coverage-matrix", "password-hygiene", "lite"),
        ),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/sar_context.py", ("executive-report", "technical-report", "playbook", "coverage-matrix")
        ),
        TableReview(
            "adscan_internal/pro/reporting/i18n_zh_tw/compliance.py", ("executive-report", "technical-report", "playbook", "coverage-matrix")
        ),
        # The two catalogs, printed by every document that prints findings or attack steps.
        TableReview("adscan_core/reporting/vuln_catalog_meta_zh_tw.py", _CATALOG_DOCUMENTS),
        *(
            TableReview(f"adscan_internal/pro/reporting/vuln_catalog_zh_tw/{chunk}.py", _CATALOG_DOCUMENTS)
            for chunk in ("acl_delegation", "adcs_pki", "kerberos_credentials", "posture_hosts")
        ),
        *(
            TableReview(f"adscan_internal/services/attack_step_catalog_zh_tw/{chunk}.py", _CATALOG_DOCUMENTS)
            for chunk in ("narratives_a", "narratives_b")
        ),
    ),
}


def pending_tables(slug: str, lang: str) -> tuple[str, ...]:
    """The unreviewed tables a document prints in ``lang`` (empty when none or not required)."""
    code = resolve_language_code(lang)
    return tuple(
        review.table
        for review in NATIVE_REVIEW.get(code, ())
        if not review.reviewed and (EVERY_DOCUMENT in review.documents or slug in review.documents)
    )


def review_notice(slug: str, title: str, lang: str) -> str | None:
    """The warning a command prints when it renders a document still pending native review."""
    code = resolve_language_code(lang)
    if not pending_tables(slug, code):
        return None
    return (
        f"{title} in {LANGUAGES[code].english_name} ({code}) is pending native review. "
        "Have a native speaker review it before it reaches a client."
    )


def language_status_label(slug: str, lang: str) -> str:
    """``"zh-TW"`` or ``"zh-TW (pending native review)"``, for listings and the kit manifest."""
    code = resolve_language_code(lang)
    return f"{code} (pending native review)" if pending_tables(slug, code) else code


__all__ = [
    "EVERY_DOCUMENT",
    "NATIVE_REVIEW",
    "TableReview",
    "language_status_label",
    "pending_tables",
    "review_notice",
]
