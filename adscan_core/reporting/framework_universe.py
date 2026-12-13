"""The transcribed requirement universe of a framework, and what this assessment left unchecked in it.

Judge finding A10 (2026-12-03, verification 1). The scope block printed
"DORA: 0 of the 6 measures related to the checks, out of 13 DORA requirements
an identity and directory assessment can evidence", and the next line defines a
measure not assessed as one no check reaches. A reader subtracts: 7 requirements
the document itself says AD evidence can speak to, with no check, counted as
0 not assessed. And the 13 were not listed anywhere an auditor could read them.

So, for a framework whose universe is transcribed, this module is the one place
that names the universe and counts what in it is not assessed:

* ENS: the 73 measures of Anexo II (:mod:`ens_applicability`).
* DORA: the requirements that count toward the published denominator
  (:mod:`regulatory_universe`), the identity and directory subset.
* NIS2: the ten points of Article 21(2) (:mod:`regulatory_universe`).

ISO 27001, PCI DSS and CIS have no transcribed universe: their counts stay on
the measures related to the checks and no total is stated (never a guess).

A universe member is NOT ASSESSED when no check of this assessment reaches it
(it is not among the related measures) or when it is related and its evidence
state is ``not_assessed``. That is the definition the scope block prints under
the count, applied to the whole universe.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.compliance_frameworks import FRAMEWORK_KEYS

def _ens_universe() -> tuple[str, ...]:
    from adscan_core.reporting.ens_applicability import (  # noqa: PLC0415
        anexo_ii_measure_ids,
    )

    return tuple(anexo_ii_measure_ids())


def _dora_universe() -> tuple[str, ...]:
    from adscan_core.reporting.regulatory_universe import denominator_ids  # noqa: PLC0415

    return tuple(denominator_ids("dora"))


def _nis2_universe() -> tuple[str, ...]:
    from adscan_core.reporting.regulatory_universe import unit_ids  # noqa: PLC0415

    return tuple(unit_ids("nis2"))


#: The loader of each transcribed universe, by registry key. A framework with
#: no entry has no transcribed universe.
_UNIVERSE_LOADERS: dict[str, Any] = {
    "ens": _ens_universe,
    "dora": _dora_universe,
    "nis2": _nis2_universe,
}

#: Frameworks with a transcribed universe, in the registry's order (the order
#: the reports list them). Derived, never a typed list of keys.
UNIVERSE_FRAMEWORKS: tuple[str, ...] = tuple(
    key for key in FRAMEWORK_KEYS if key in _UNIVERSE_LOADERS
)

_NOT_ASSESSED = "not_assessed"


def universe_ids(framework: str) -> tuple[str, ...]:
    """The framework's universe as engine requirement ids, in normative order.

    Empty for a framework with no transcribed universe, or when the
    transcription cannot be read (no total is stated rather than a wrong one).
    """
    loader = _UNIVERSE_LOADERS.get(str(framework or "").strip().lower())
    if loader is None:
        return ()
    try:
        return loader()
    except Exception:  # noqa: BLE001 - no universe rather than a wrong one
        return ()


def universe_counts(framework: str, related_states: Mapping[str, str]) -> dict[str, int]:
    """``universe_total`` and ``universe_not_assessed`` for one framework, or ``{}``.

    Args:
        framework: The framework key.
        related_states: Evidence state per related requirement id (the
            measures related to the checks).
    """
    ids = universe_ids(framework)
    if not ids:
        return {}
    not_assessed = sum(
        1 for uid in ids if str(related_states.get(uid) or _NOT_ASSESSED) == _NOT_ASSESSED
    )
    return {"universe_total": len(ids), "universe_not_assessed": not_assessed}


def _unit_reference(framework: str, uid: str) -> tuple[str, str]:
    """Citation and title of one universe member, in the report language."""
    if framework == "ens":
        from adscan_core.reporting.ens_applicability import measure_name  # noqa: PLC0415

        return uid, measure_name(uid)
    from adscan_core.reporting.i18n.official_texts import (  # noqa: PLC0415
        official_requirement_text,
    )
    from adscan_core.reporting.regulatory_universe import framework_units  # noqa: PLC0415

    official = official_requirement_text(framework, uid)
    if official is not None:
        return official.reference, official.title
    for unit in framework_units(framework):
        if unit.unit_id == uid:
            return unit.reference, unit.title
    return uid, ""


def universe_rows(
    framework: str,
    related: Iterable[Mapping[str, Any]],
    *,
    not_assessed_label: str,
) -> list[dict[str, Any]]:
    """One row per universe member, in normative order.

    A related member keeps the citation, name and state the related measure
    carries, so the two lists can never cite one requirement two ways. A member
    no check reaches reads ``not_assessed``.

    Args:
        framework: The framework key.
        related: The related measures, each with ``measure_id``, ``citation``,
            ``name``, ``evidence_state`` and ``evidence_state_label``.
        not_assessed_label: The client label of ``not_assessed``.
    """
    key = str(framework or "").strip().lower()
    by_id = {str(m.get("measure_id") or ""): m for m in related if isinstance(m, Mapping)}
    rows: list[dict[str, Any]] = []
    for uid in universe_ids(key):
        measure = by_id.get(uid)
        if measure is not None:
            rows.append(
                {
                    "measure_id": uid,
                    "citation": str(measure.get("citation") or uid),
                    "name": str(measure.get("name") or ""),
                    "evidence_state": str(measure.get("evidence_state") or _NOT_ASSESSED),
                    "evidence_state_label": str(measure.get("evidence_state_label") or ""),
                    "related_to_checks": True,
                }
            )
            continue
        citation, name = _unit_reference(key, uid)
        rows.append(
            {
                "measure_id": uid,
                "citation": citation,
                "name": name,
                "evidence_state": _NOT_ASSESSED,
                "evidence_state_label": not_assessed_label,
                "related_to_checks": False,
            }
        )
    return rows


__all__ = ["UNIVERSE_FRAMEWORKS", "universe_counts", "universe_ids", "universe_rows"]
