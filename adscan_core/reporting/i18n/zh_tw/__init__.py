"""Traditional Chinese (zh-TW) message tables of the shared (``adscan_core``) report copy.

Written for a Taiwanese public-sector reader against ``glossary_zh_tw`` and the
zh-TW style rules (``languages.TRADITIONAL_CHINESE``). Every table is pending
native review until ``adscan_core.reporting.i18n.review`` records its sign-off.
``TABLES`` lists them; the runtime merges them and refuses a message translated
two different ways.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.zh_tw import (
    assessment_evidence,
    collapsed_routes,
    credential_testing,
    diagrams,
    engine_copy,
    executive_chains,
    labels,
    lite,
    password_hygiene,
    poisoning,
    severity_model,
    progress_core,
    recovery_passes,
    recovery_sources,
    regulatory_titles,
    scan_policy_checks,
    scan_policy_disclosure,
    shared,
    shared_copy_a,
    shared_copy_b,
    shared_copy_c,
    shared_copy_d,
    shared_copy_e,
    spray_categories,
    step_catalog,
    technique_labels,
)

TABLES = (
    assessment_evidence.MESSAGES,
    shared.MESSAGES,
    progress_core.MESSAGES,
    lite.MESSAGES,
    recovery_passes.MESSAGES,
    poisoning.MESSAGES,
    severity_model.MESSAGES,
    collapsed_routes.MESSAGES,
    shared_copy_a.MESSAGES,
    shared_copy_b.MESSAGES,
    credential_testing.MESSAGES,
    recovery_sources.MESSAGES,
    spray_categories.MESSAGES,
    diagrams.MESSAGES,
    step_catalog.MESSAGES,
    shared_copy_c.MESSAGES,
    shared_copy_d.MESSAGES,
    shared_copy_e.MESSAGES,
    engine_copy.MESSAGES,
    executive_chains.MESSAGES,
    labels.MESSAGES,
    technique_labels.MESSAGES,
    password_hygiene.MESSAGES,
    regulatory_titles.MESSAGES,
    scan_policy_disclosure.MESSAGES,
    scan_policy_checks.MESSAGES,
)
