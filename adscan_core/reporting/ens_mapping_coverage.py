"""What share of the ENS regime an assessment actually measures, stated once.

The compliance section of a Security Assessment Report prints a conformance
figure over the Anexo II measures this engine maps. A minority of the annex's 73
measures are mapped at all: some (the organisational, facilities and personnel
families) are measures no reading of Active Directory can evidence, and the rest
are measures no check of this engine tests today. A short
denominator left unexplained reads as if it were the ENS, so the share is stated
rather than implied. The mapped count is passed in, never assumed here, so the
sentence re-derives when a measure is mapped or dropped.

Two things make that statement a shared derivation rather than a sentence beside
one renderer.

The first is that the exigible total MOVES. Anexo II holds 73 measures; 52 are
required at every category, and a declared scope resolves the rest up or down
(a CCN-STIC 890A system at BAJO in all five dimensions is exigible for 38). So
the same document on two clients prints two denominators, and a reader comparing
them can only tell why if the figure says what it is a fraction of.

The second is that two paid documents in one kit print it. The Security
Assessment Report states it inside its ENS scope header; the AD Control Coverage
Report needs it because it counts control AREAS and otherwise never says what
share of the regime those areas are. Written twice, the two would eventually
disagree, which is the drift this repo keeps paying for. So the FIGURES are
derived here, once, and each document reads the register written for its
audience from the same block.

:func:`build_ens_mapping_coverage` is the whole surface. It takes the resolved
applicability of the scope the assessment ran against, plus the measure ids this
engine maps, and returns the figures and both registers. Pure logic: no IO, no
console, no network, and no knowledge of which document is asking.
"""

from __future__ import annotations

from typing import Any, Iterable

from adscan_core.reporting.ens_applicability import (
    ApplicabilityState,
    anexo_ii_measure_ids,
    measure_family,
)
from adscan_core.reporting.i18n import _, format_int, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences

#: Key this block is carried under inside an ENS scope header. One name, so the
#: producer and every reader cannot drift apart on where it lives.
MAPPING_COVERAGE_KEY = "mapping_coverage"

#: The exigible total follows the client's declared scope.
BASIS_DECLARED = "declared_scope"

#: Nothing is declared, so the exigible total is the common core: the measures
#: Anexo II requires at every category. Honest without implying a category.
BASIS_COMMON_CORE = "common_core"

#: No measure carries a verdict at all (an unsupported normative version, a
#: profile whose own table this build does not hold, a scope out of the declared
#: profile's scope of application). There is no fraction to state, so none is.
BASIS_UNRESOLVED = "unresolved"


#: The Anexo II families whose subject is organisational, the physical
#: facilities or the personnel: a directory holds nothing that speaks to them.
#: The measures are derived from the annex catalog's own family of each
#: measure (``ens_applicability.measure_family``), never listed by hand.
DIRECTORY_INDEPENDENT_FAMILIES: tuple[str, ...] = ("org", "mp.if", "mp.per")


def directory_independent_measure_ids() -> tuple[str, ...]:
    """The Anexo II measures of :data:`DIRECTORY_INDEPENDENT_FAMILIES` (15 under RD 311/2022)."""
    return tuple(
        mid
        for mid in anexo_ii_measure_ids()
        if measure_family(mid) in DIRECTORY_INDEPENDENT_FAMILIES
    )


def _unmeasurable_clause(remaining: int, *, here: bool) -> str:
    """The clause accounting for the exigible measures no check reaches.

    It says only what is true of every one of them: no check of this
    assessment tests it (the definition of "not assessed" the scope block and
    the evidence index print). Until 2026-12-03 it called them all
    organisational, physical or personnel measures; Anexo II holds only 15 of
    those (:func:`directory_independent_measure_ids`), and the remainder also
    held op.exp.1, op.mon.1, mp.com.1 (judge, verification 2). Drafted by
    ``adscan-draft`` (briefs-cumplimiento/v5). ``here`` is kept for the callers.
    """
    del here
    return trn(
        "The remaining measure is not tested by any check in this assessment, so it is neither assessed nor reported as satisfied.",
        "The remaining {n} are not tested by any check in this assessment, so they are neither assessed nor reported as satisfied.",
        remaining,
        n=format_int(remaining),
    )


def _beyond_core_clause(
    beyond_core: int, reported_total: int, *, here: bool = False
) -> str:
    """The clause accounting for a mapped measure the common core does not hold.

    Why this clause exists, and why it is not optional. The share statement is
    a fraction of the EXIGIBLE set, and the engine also maps measures whose
    exigibility follows a categorisation nobody declared. Those still carry a
    control card, so the section renders more cards than the fraction's
    numerator names: a real kit stated "measures 12 of the 52" on one page
    while the facing page's grid totalled 13, and the per-block breakdown
    independently summed to 13. Both figures were right about their own set,
    which is what made it a presentation defect rather than an arithmetic one.

    So the statement names the measures beyond the core and the total they add
    up to, and the total is the count of cards the section reports. The clause
    disappears when every mapped measure is inside the exigible set, which is
    the case for any declared scope, so no declared-scope sentence moves.
    """
    if beyond_core <= 0:
        return ""
    if here:
        return trn(
            " It also assesses one further measure whose exigibility follows the categorisation, "
            "so {total} measures in all.",
            " It also assesses {n} further measures whose exigibility follows the categorisation, "
            "so {total} measures in all.",
            beyond_core,
            n=format_int(beyond_core),
            total=format_int(reported_total),
        )
    return trn(
        " It also assesses one further measure whose exigibility follows the categorisation, "
        "so {total} controls are reported below.",
        " It also assesses {n} further measures whose exigibility follows the categorisation, "
        "so {total} controls are reported below.",
        beyond_core,
        n=format_int(beyond_core),
        total=format_int(reported_total),
    )


def _not_assessed_clause(not_assessed: int, outside: int = 0, exigible: int = 0) -> str:
    """The clause for the related measures this assessment did not evaluate.

    They carry a card in the evidence index under "Not assessed", so the share
    statement neither counts them as measured nor leaves them unexplained.
    ``not_assessed`` counts those inside the exigible set, so measured, not
    assessed and the unmeasurable remainder add up to the exigible total;
    ``outside`` counts those beyond it, stated in a sentence of their own.
    Provisional wording written by the agent on 2026-12-03 (judge finding A8),
    queued for ``adscan-draft``.
    """
    from adscan_core.reporting.control_evidence_state import (  # noqa: PLC0415
        EVIDENCE_NOT_ASSESSED,
        evidence_state_label,
    )

    label = evidence_state_label(EVIDENCE_NOT_ASSESSED)
    clause = ""
    if not_assessed > 0:
        clause = trn(
            " One more related measure reads \"{label}\" because no check in this assessment "
            "produced evidence for it.",
            " {n} more related measures read \"{label}\" because no check in this assessment "
            "produced evidence for them.",
            not_assessed,
            n=format_int(not_assessed),
            label=label,
        )
    if outside > 0:
        clause += trn(
            " One related measure outside these {exigible} also reads \"{label}\".",
            " {n} related measures outside these {exigible} also read \"{label}\".",
            outside,
            n=format_int(outside),
            exigible=format_int(exigible),
            label=label,
        )
    return clause


def _assessment_statement(
    *,
    basis: str,
    measured: int,
    exigible: int,
    remaining: int,
    beyond_core: int,
    reported_total: int,
    not_assessed: int = 0,
    not_assessed_outside: int = 0,
) -> str:
    """The register the Security Assessment Report's scope header prints.

    Reads as a clause inside the per-state breakdown that precedes it, which is
    why it opens on the assessment rather than on the annex.
    """
    if basis == BASIS_UNRESOLVED:
        return ""
    if basis == BASIS_COMMON_CORE:
        opening = tr(
            "This assessment measures {measured} of the {exigible} measures Anexo II requires at every "
            "system category, which are the ones it assesses while no category is declared.",
            measured=format_int(measured),
            exigible=format_int(exigible),
        )
    else:
        opening = tr(
            "This assessment measures {measured} of the {exigible} Anexo II measures exigible for this system.",
            measured=format_int(measured),
            exigible=format_int(exigible),
        )
    beyond = _beyond_core_clause(beyond_core, reported_total) + _not_assessed_clause(
        not_assessed, not_assessed_outside, exigible
    )
    return f"{opening}{beyond} {_unmeasurable_clause(remaining, here=False)}"


def _coverage_statement(
    *,
    basis: str,
    measured: int,
    exigible: int,
    remaining: int,
    annex_total: int,
    undeclared: int,
    beyond_core: int,
    reported_total: int,
    not_assessed: int = 0,
    not_assessed_outside: int = 0,
) -> str:
    """The register the AD Control Coverage Report prints.

    Written for procurement and for an auditor reading two coverage reports side
    by side, so it opens on the annex, names the exigible total as a fraction of
    it, and closes by saying that the total follows the scope. Without that last
    sentence the figure moves between two clients with nothing on the page
    accounting for it.
    """
    if basis == BASIS_UNRESOLVED:
        return ""
    annex = tr("Anexo II of the ENS holds {n} security measures.", n=format_int(annex_total))
    if basis == BASIS_COMMON_CORE:
        body = tr(
            "No system category is declared for this assessment, so it covers the {exigible} measures "
            "Anexo II requires at every category, and this report measures {measured} of them.",
            exigible=format_int(exigible),
            measured=format_int(measured),
        ) + _beyond_core_clause(beyond_core, reported_total, here=True) + _not_assessed_clause(
            not_assessed, not_assessed_outside, exigible
        )
        closing = tr(
            "Declaring the scope resolves the other {undeclared} measures and moves the exigible total "
            "up or down from {exigible}.",
            undeclared=format_int(undeclared),
            exigible=format_int(exigible),
        )
    else:
        body = tr(
            "Of those, {exigible} are exigible for the system declared for this assessment, and this "
            "report measures {measured} of them.",
            exigible=format_int(exigible),
            measured=format_int(measured),
        ) + _not_assessed_clause(not_assessed, not_assessed_outside, exigible)
        closing = _(
            "The exigible total follows the declared scope, so a report on a "
            "system scoped differently states a different one."
        )
    return (
        join_sentences((annex, body, _unmeasurable_clause(remaining, here=True), closing))
    )


def build_ens_mapping_coverage(
    resolution: Any,
    mapped_measure_ids: Iterable[str],
    not_assessed_ids: Iterable[str] = (),
) -> dict[str, Any]:
    """Return the regime-coverage block for one resolved ENS scope.

    Args:
        resolution: The :class:`~adscan_core.reporting.ens_applicability.EnsScopeResolution`
            for the scope the assessment ran against.
        mapped_measure_ids: The Anexo II measure ids this engine maps to a
            check. Passed in rather than imported, because the mapping is a PRO
            report asset and this module stays in ``adscan_core``, which the
            appliance ships whole and the web backend can import.
        not_assessed_ids: The mapped measures whose evidence state came back
            ``not_assessed`` in this assessment (``control_evidence_state``).
            When given, "measures" counts only the measures the assessment
            actually evaluated and the rest is stated apart, so the share never
            claims a measure the evidence index marks "Not assessed" (judge
            finding A8, 2026-12-03). Omitted: every mapped measure counts, the
            behaviour of a caller with no evidence states (the web stamp).

    Returns:
        The figures, the resolved ``basis``, and both registers
        (``statement`` for the Security Assessment Report's scope header,
        ``coverage_statement`` for the AD Control Coverage Report). Both are
        empty strings when no measure carries a verdict, because there is then
        no fraction to state and printing "0 of 0" would be worse than silence.
    """
    annex_ids = set(anexo_ii_measure_ids())
    mapped = {str(mid) for mid in mapped_measure_ids or ()} & annex_ids
    measures = getattr(resolution, "measures", {}) or {}
    required = {
        measure_id
        for measure_id, measure in measures.items()
        if getattr(measure, "state", None) is ApplicabilityState.REQUIRED
    }
    undeclared = sum(
        1
        for measure in measures.values()
        if getattr(measure, "state", None)
        is ApplicabilityState.EXIGIBILITY_UNDECLARED
    )
    declared = bool(getattr(resolution, "declared", False))

    not_assessed = {str(mid) for mid in not_assessed_ids or ()} & mapped
    measured = len((required & mapped) - not_assessed)
    remaining = len(required - mapped)
    # Mapped measures the exigible set does not hold. They still carry a
    # control card, so the section reports more cards than ``measured`` names,
    # and a statement that leaves them out contradicts the grid on the facing
    # page. ``reported_total`` is the count of cards, derived from the SAME
    # mapped set the requirement catalog is built from, so the two cannot drift.
    beyond_core = len((mapped - required) - not_assessed)
    reported_total = len(mapped - not_assessed)
    not_assessed_total = len(not_assessed)
    not_assessed_inside = len(not_assessed & required)
    if not required:
        basis = BASIS_UNRESOLVED
    elif declared:
        basis = BASIS_DECLARED
    else:
        basis = BASIS_COMMON_CORE

    return {
        "basis": basis,
        "declared": declared,
        "anexo_ii_total": len(annex_ids),
        "mapped_total": len(mapped),
        "unmapped_total": len(annex_ids) - len(mapped),
        # Of the unmapped measures, those of the organisational, facilities and
        # personnel families (derived from the catalog). The rest are measures
        # no check tests today, never "not observable from a directory".
        "unmapped_directory_independent_total": len(
            set(directory_independent_measure_ids()) - mapped
        ),
        "required_total": len(required),
        "required_and_mapped_total": measured,
        "required_and_unmapped_total": remaining,
        "exigibility_undeclared_total": undeclared,
        # Mapped but outside the exigible set, and the total the section's
        # control cards therefore come to. The ONE pair a renderer reads when
        # it has to reconcile its grid total against the share statement.
        "mapped_beyond_exigible_total": beyond_core,
        "reported_control_total": reported_total,
        "related_not_assessed_total": not_assessed_total,
        "statement": _assessment_statement(
            basis=basis,
            measured=measured,
            exigible=len(required),
            remaining=remaining,
            beyond_core=beyond_core,
            reported_total=reported_total,
            not_assessed=not_assessed_inside,
            not_assessed_outside=not_assessed_total - not_assessed_inside,
        ),
        "coverage_statement": _coverage_statement(
            basis=basis,
            measured=measured,
            exigible=len(required),
            remaining=remaining,
            annex_total=len(annex_ids),
            undeclared=undeclared,
            beyond_core=beyond_core,
            reported_total=reported_total,
            not_assessed=not_assessed_inside,
            not_assessed_outside=not_assessed_total - not_assessed_inside,
        ),
    }


__all__ = [
    "BASIS_COMMON_CORE",
    "BASIS_DECLARED",
    "BASIS_UNRESOLVED",
    "DIRECTORY_INDEPENDENT_FAMILIES",
    "MAPPING_COVERAGE_KEY",
    "build_ens_mapping_coverage",
    "directory_independent_measure_ids",
]
