"""Registry of client documents and the languages each one renders completely.

The report language is a property of the shared layer, but readiness is per
document: a document claims a language only when its translation is complete
(guard 9, ``tests/unit/i18n/test_document_registry.py``, now requires every
document to claim every registered language). A kit requested in a language a
document does not claim renders that document whole in English with one notice
line, never half in each language (:func:`render_language_for`).

Every template under ``adscan_internal/pro/reporting/templates/``, every bonus
document, every kit slug and the LITE report belong to exactly one entry, so a
new deliverable cannot ship without deciding its languages.

Slugs never change across languages (the kit manifest, ``--only`` and the
web's selection key on them); only the output filename does, declared per
language and always ASCII.

Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from adscan_core.reporting.i18n.languages import LANGUAGES, SOURCE_LANGUAGE, resolve_language_code
from adscan_core.reporting.i18n.review import language_status_label, review_notice

_PRO = "adscan_internal/pro/reporting"
_TEMPLATES = f"{_PRO}/templates"


#: The Security Assessment Report's own copy: its context builders (Task 10 of
#: the plan) and its compliance sections (Task 11).
_SAR_MODULES: tuple[str, ...] = (
    "html_pdf_generator",
    "orchestrator",
    "executive_summary_render",
    "findings_overview_render",
    "appendices_render",
    "scope_methodology_render",
    "remediation_roadmap_render",
    "attack_path_render",
    "attack_path_narratives",
    "attack_path_composition",
    "attack_path_collapse_render",
    "hero_attack_path",
    "detected_posture_render",
    "snapshot_render",
    "chart_render",
    "mitre_render",
    "finding_databinding",
    "finding_specifics",
    "finding_runbook",
    "endpoint_defense_appendix",
    "credential_provenance_databinding",
    "report_builder",
    "remediation_engine",
    "affected_assets_exports",
    "framework_registry",
    "compliance_section_builder",
    "compliance_engine",
    "compliance_mapping",
    "compliance_artifact",
    "ens_compliance",
    "ens_compliance_render",
    "dora_compliance",
    "dora_compliance_render",
    "nis2_compliance",
    "pci_dss_compliance",
    "pci_dss_compliance_render",
    "iso27001_compliance_render",
    "cis_compliance",
    "cis_os_benchmark",
)


@dataclass(frozen=True)
class ReportDocument:
    """One client document.

    Attributes:
        slug: Stable key (kit slug, bonus key, ``lite``), never translated.
        title: The English document title, used in notices.
        templates: Repo-relative template paths. The LITE report's template is
            a string inside its module, named ``<module>::_TEMPLATE``.
        modules: Repo-relative Python modules whose copy only this document
            prints. Shared copy (``adscan_core/reporting``, the label modules)
            is required by every document and is not listed.
        languages: Languages the document renders completely, source first.
        filenames: Language to output filename (or filename pattern / prefix,
            as the document's writer uses it). ASCII only.
    """

    slug: str
    title: str
    templates: tuple[str, ...]
    modules: tuple[str, ...]
    languages: tuple[str, ...]
    filenames: Mapping[str, str]


def _doc(
    slug: str,
    title: str,
    *,
    templates: tuple[str, ...],
    modules: tuple[str, ...],
    filenames: Mapping[str, str],
    languages: tuple[str, ...] = (SOURCE_LANGUAGE,),
) -> ReportDocument:
    return ReportDocument(slug, title, templates, modules, languages, filenames)


REPORT_DOCUMENTS: Mapping[str, ReportDocument] = {
    doc.slug: doc
    for doc in (
        # The Security Assessment Report was split (2026-12-05) into an
        # Executive Report and a Technical Report. Both render from the same
        # premium template (two profiles of it) and the same SAR modules, so
        # each prints a subset of the copy guard 9 already proved complete in
        # all three languages; neither adds a message the SAR did not carry.
        _doc(
            "executive-report",
            "Executive Report",
            templates=(f"{_TEMPLATES}/premium/report.html",),
            modules=(
                *(f"{_PRO}/{name}.py" for name in _SAR_MODULES),
                "adscan_internal/services/report_attack_paths.py",
            ),
            filenames={
                "en": "AD_Executive_Report.pdf",
                "es": "Informe_Ejecutivo_AD.pdf",
                "zh-TW": "AD_Executive_Report_zh-TW.pdf",
            },
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "technical-report",
            "Technical Report",
            templates=(f"{_TEMPLATES}/premium/report.html",),
            modules=tuple(f"{_PRO}/{name}.py" for name in _SAR_MODULES),
            filenames={
                "en": "AD_Technical_Report.pdf",
                "es": "Informe_Tecnico_AD.pdf",
                "zh-TW": "AD_Technical_Report_zh-TW.pdf",
            },
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "playbook",
            "AD Hardening Playbook",
            templates=(f"{_TEMPLATES}/playbook/playbook.html",),
            modules=(f"{_PRO}/playbook_content.py", f"{_PRO}/playbook_databinding.py"),
            filenames={
                "en": "AD_Hardening_Playbook.pdf",
                "es": "Playbook_Bastionado_AD.pdf",
                "zh-TW": "AD_Hardening_Playbook_zh-TW.pdf",
            },
            # Waited on the same shared copy the SAR waited on (see above).
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "coverage-matrix",
            "AD Control Coverage Report",
            templates=(f"{_TEMPLATES}/coverage_report/coverage_report.html",),
            modules=(f"{_PRO}/coverage_report_databinding.py",),
            filenames={
                "en": "AD_Control_Coverage_Report.pdf",
                "es": "Informe_Cobertura_Controles_AD.pdf",
                "zh-TW": "AD_Control_Coverage_Report_zh-TW.pdf",
            },
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "password-hygiene",
            "AD Password Hygiene Report",
            templates=(f"{_TEMPLATES}/password_hygiene/password_hygiene.html",),
            modules=(f"{_PRO}/password_hygiene_databinding.py",),
            filenames={
                "en": "AD_Password_Hygiene_Report.pdf",
                "es": "Informe_Higiene_Contrasenas_AD.pdf",
                "zh-TW": "AD_Password_Hygiene_Report_zh-TW.pdf",
            },
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "progress",
            "Progress Report",
            templates=(f"{_TEMPLATES}/progress/report.html",),
            modules=(f"{_PRO}/progress_report_render.py",),
            filenames={
                "en": "{subject}-progress-{start}-to-{end}.pdf",
                "es": "{subject}-progreso-{start}-a-{end}.pdf",
                "zh-TW": "{subject}-progress-{start}-to-{end}-zh-TW.pdf",
            },
            # zh-TW: complete (guard 3) and pending native review
            # (adscan_core.reporting.i18n.review), which every render warns about.
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "cheatsheet",
            "Quick-Start Cheat Sheet",
            templates=(f"{_TEMPLATES}/cheatsheet/cheatsheet.html",),
            modules=(f"{_PRO}/cheatsheet_content.py",),
            filenames={"en": "Quick_Start_Cheatsheet.pdf", "es": "Guia_Rapida.pdf", "zh-TW": "Quick_Start_Cheatsheet_zh-TW.pdf"},
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "navigator",
            "MITRE ATT&CK Navigator extras",
            templates=(),
            modules=(f"{_PRO}/mitre_navigator_html.py",),
            # ATT&CK Navigator is MITRE's product name: the file keeps it.
            filenames={"en": "navigator.html", "es": "navigator.html", "zh-TW": "navigator.html"},
            languages=("en", "es", "zh-TW"),
        ),
        _doc(
            "lite",
            "Exposure Report",
            templates=("adscan_internal/services/lite_html_report.py::_TEMPLATE",),
            modules=("adscan_internal/services/lite_html_report.py",),
            filenames={"en": "adscan_exposure_report", "es": "adscan_informe_exposicion", "zh-TW": "adscan_exposure_report_zh-TW"},
            # Waited on the same shared copy as the two above.
            languages=("en", "es", "zh-TW"),
        ),
    )
}

#: Languages rolled out document by document, with the plan. A document claims
#: such a language once its translation is complete (guard 3 checks the claim
#: against every message the document can print); until then it renders whole
#: in English with one notice line. Every registered language NOT listed here
#: is claimed by every document (guard 9), which is what keeps a finished
#: language finished.
LANGUAGE_ROLLOUT: Mapping[str, str] = {
    "zh-TW": (
        "Phase 1: the Progress Report, then the LITE exposure report and the Executive Report. "
        "Phase 2: the Technical Report, the Playbook and the bonus documents "
        "(docs/superpowers/specs/2026-11-18-zh-tw-review-packet.md)."
    ),
}


def render_language_for(slug: str, requested: str | None) -> tuple[str, str | None]:
    """The language to render a document in, and the notice when it falls back.

    Args:
        slug: A :data:`REPORT_DOCUMENTS` key.
        requested: The requested language (code, name or alias).

    Returns:
        ``(language, None)`` when the document claims the language, otherwise
        ``(source language, one-line notice)``.

    Raises:
        KeyError: Unknown document.
        ValueError: Unknown language.
    """
    document = REPORT_DOCUMENTS[slug]
    language = resolve_language_code(requested)
    if language in document.languages:
        return language, None
    notice = (
        f"{document.title} is not available in {LANGUAGES[language].english_name} yet; "
        f"rendered in {LANGUAGES[SOURCE_LANGUAGE].english_name}."
    )
    return SOURCE_LANGUAGE, notice


def review_notice_for(slug: str, language: str) -> str | None:
    """The warning for a document rendered in a language still pending native review.

    ``None`` when the document does not claim the language (it renders in
    English, and :func:`render_language_for` already said so) or when every
    table it prints in that language has been signed off
    (``adscan_core.reporting.i18n.review``).
    """
    document = REPORT_DOCUMENTS[slug]
    code = resolve_language_code(language)
    if code not in document.languages:
        return None
    return review_notice(slug, document.title, code)


def document_language_label(slug: str, language: str) -> str:
    """The language a document renders in, marked when it is pending native review.

    ``zh-TW (pending native review)`` for a claimed language whose tables are
    not signed off; the plain code otherwise, and the source language when the
    document does not claim ``language``.
    """
    rendered, _notice = render_language_for(slug, language)
    return language_status_label(slug, rendered)


def output_filename(slug: str, language: str) -> str:
    """The output filename (or pattern) of a document; the source one when it does not claim ``language``."""
    document = REPORT_DOCUMENTS[slug]
    code = resolve_language_code(language)
    if code not in document.languages:
        code = SOURCE_LANGUAGE
    return document.filenames[code]
