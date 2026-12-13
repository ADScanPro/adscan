"""The share secret engine's Python facade (design spec 2026-12-09, section 2.1).

The only importer of the compiled ``adscan_secret_engine`` module. Today it exposes
the stage 0 path decision and line selection (:mod:`.selector`) and document
decoding (:mod:`.documents`); extraction and the judge follow.
"""

from adscan_internal.services.share_secrets.selector import (
    ARTEFACT_LARGE,
    ARTEFACT_SMALL,
    CONTENT,
    DOC_PROFILE,
    PROFILES,
    SKIP,
    SNIFF,
    TEXT_PROFILE,
    LineSelector,
    PathDecision,
    PathRuleSet,
    SelectorBackend,
    SelectorInfo,
    SecretEngineMissing,
    SelectorUnavailable,
    engine_required,
    load_path_rules,
    load_selector,
    native_selector_available,
)

__all__ = [
    "ARTEFACT_LARGE",
    "ARTEFACT_SMALL",
    "CONTENT",
    "DOC_PROFILE",
    "PROFILES",
    "SKIP",
    "SNIFF",
    "TEXT_PROFILE",
    "LineSelector",
    "PathDecision",
    "PathRuleSet",
    "SelectorBackend",
    "SelectorInfo",
    "SecretEngineMissing",
    "SelectorUnavailable",
    "engine_required",
    "load_path_rules",
    "load_selector",
    "native_selector_available",
]
