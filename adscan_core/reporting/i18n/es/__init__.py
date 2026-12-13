"""Spanish message tables of the shared (``adscan_core``) report copy.

Each module is owned by one package of the report-language plan, so
translators never edit the same file. ``TABLES`` lists them; the runtime
merges them and refuses a message translated two different ways.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.es import (
    assessment_evidence,
    collapsed_routes,
    core_copy_a,
    core_copy_b,
    core_copy_c,
    credential_testing,
    diagrams,
    engine_copy,
    executive_chains,
    hygiene_progress_core,
    labels,
    lite,
    poisoning,
    severity_model,
    recovery_passes,
    recovery_sources,
    regulatory_titles,
    scan_policy_checks,
    scan_policy_disclosure,
    spray_categories,
    step_catalog,
    technique_labels,
)

TABLES = (
    assessment_evidence.MESSAGES,
    labels.MESSAGES,
    core_copy_a.MESSAGES,
    core_copy_b.MESSAGES,
    core_copy_c.MESSAGES,
    lite.MESSAGES,
    hygiene_progress_core.PASSWORD_HYGIENE,
    hygiene_progress_core.PROGRESS,
    spray_categories.MESSAGES,
    recovery_passes.MESSAGES,
    recovery_sources.MESSAGES,
    credential_testing.MESSAGES,
    step_catalog.MESSAGES,
    technique_labels.MESSAGES,
    engine_copy.MESSAGES,
    executive_chains.MESSAGES,
    poisoning.MESSAGES,
    severity_model.MESSAGES,
    collapsed_routes.MESSAGES,
    diagrams.MESSAGES,
    regulatory_titles.MESSAGES,
    scan_policy_disclosure.MESSAGES,
    scan_policy_checks.MESSAGES,
)
