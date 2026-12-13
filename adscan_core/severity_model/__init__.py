"""Per-instance AD severity model (spec docs/superpowers/specs/2026-12-07-per-instance-ad-severity-model.md).

One pure, stdlib-only SSOT that grades one attack-step instance from its tier
jump, access strength, reach and evidence, and a step-finding from its worst
instance. Read by the engine stamp, the web backend, the report renderers, the
remediation plan order, the audit tool and the public calculator export.
"""

from __future__ import annotations

from adscan_core.severity_model.facts import (
    AccountFacts,
    InstanceFacts,
    evidence_for_status,
    jump_for,
    reach_for,
    technique_facts,
)
from adscan_core.severity_model.finding import FindingGrade, grade_finding
from adscan_core.severity_model.instance import InstanceGrade, NotAFinding, grade_instance
from adscan_core.severity_model.tables import (
    MODEL_VERSION,
    Band,
    Control,
    Evidence,
    Jump,
    Reach,
    TechniqueClass,
    tables_digest,
)
from adscan_core.severity_model.vector import VectorError, decode, encode

__all__ = [
    "MODEL_VERSION",
    "AccountFacts",
    "Band",
    "Control",
    "Evidence",
    "FindingGrade",
    "InstanceFacts",
    "InstanceGrade",
    "Jump",
    "NotAFinding",
    "Reach",
    "TechniqueClass",
    "VectorError",
    "decode",
    "encode",
    "evidence_for_status",
    "grade_finding",
    "grade_instance",
    "jump_for",
    "reach_for",
    "tables_digest",
    "technique_facts",
]
