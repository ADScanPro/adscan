"""Client-facing wording of the coverage-aware lifecycle (single copy source).

Every surface that shows an item (CLI, PDF, web CTEM) renders these strings, so
the same state cannot be worded two ways. Dependency-light: the web backend
imports it.

Two facts per item, never merged:

* ``Last verified <date>``: the last run whose coverage actually observed the
  item (or proved its absence);
* ``Not re-checked in the latest scan``: the latest run did not re-run the check
  that observes it, so its status was left alone.

Wording rule (Exposure Validation): a non-check is never attributed to a
defensive control. The reasons name what ADscan did or could not do.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from adscan_core.engagement.sources import BASIS_LABELS
from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, tr
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.i18n.formatting import full_stop, label_then

NOT_RECHECKED_PREFIX = gettext_noop("Not re-checked in the latest scan")

#: Noun for the item, per kind, used in the notice sentence.
_NOUNS = {"finding": "finding", "step": "step", "path": "route"}

#: Second sentence of the notice, by kind, WITHOUT its trailing period: the
#: default clause (the check did not run) and the ``check_partial`` clause (the
#: check ran on only part of the scope). A partial reason never reads "did not
#: run" (it ran, just not everywhere) — the two together were a contradiction a
#: web badge showed next to "covered only part of the scope" (gate finding R53).
_CLAUSE_DEFAULT = {
    "finding": gettext_noop("The check that observes this finding did not run on this scope"),
    "step": gettext_noop("The check that observes this step did not run on this scope"),
    "path": gettext_noop("None of the steps of this route could be re-checked"),
}
_CLAUSE_PARTIAL = {
    "finding": gettext_noop("The check that observes this finding ran on only part of this scope"),
    "step": gettext_noop("The check that observes this step ran on only part of this scope"),
    "path": gettext_noop("None of the steps of this route could be re-checked"),
}

_NOTICE = {kind: f"{NOT_RECHECKED_PREFIX}. {clause}." for kind, clause in _CLAUSE_DEFAULT.items()}

_REASON_DETAIL = {
    "run_incomplete": gettext_noop("The latest scan did not finish."),
    "coverage_unknown": gettext_noop("ADscan has no record of what the latest scan checked, so nothing was closed from it."),
    "artifact_unreadable": gettext_noop("The latest scan's results could not be read, so nothing was closed from them."),
    "ingestion_incomplete": gettext_noop("The platform could not load all of the latest scan's results, so nothing was closed from them."),
    "graph_not_current": gettext_noop("The latest scan did not finish building its relationship graph, so the previous one is kept and nothing was closed from it."),
    "no_spec": gettext_noop("No re-check is defined for it yet."),
    "never_auto": gettext_noop("Only a deliberate re-check closes it, since its absence from a scan proves nothing."),
    "check_skipped": gettext_noop("That check did not produce a result in the latest scan."),
    "check_partial": gettext_noop("That check covered only part of the scope in the latest scan."),
    "check_failed": gettext_noop("That check failed in the latest scan."),
    "scope_mismatch": gettext_noop("That check did not cover this domain in the latest scan."),
    "vantage": gettext_noop("The latest scan had less access than the scan that last observed it."),
    "step_unverified": gettext_noop("No step of the route could be re-checked in the latest scan."),
    "succeeds_retired_finding": gettext_noop(
        "This finding has an updated identifier. It replaces a finding ADscan retired. The weakness is the same, and it keeps the date it was first seen."
    ),
    "no_step_evidence": gettext_noop("The route could not be tied to a recorded step."),
    "object_not_seen": gettext_noop(
        "The object it acts on did not appear in what the latest scan could read, "
        "and the scan could not establish whether it was deleted or is hidden from "
        "its account."
    ),
}

#: The client words for a register row's lifecycle state (an attack route or a
#: finding: ``active``/``open``, ``reopened``, ``remediated``, ``accepted``). The
#: raw token reached a client screen as "active"; every surface prints these.
LIFECYCLE_STATUS_LABELS: dict[str, str] = {
    "active": gettext_noop("Open"),
    "open": gettext_noop("Open"),
    "reopened": gettext_noop("Reopened"),
    "remediated": gettext_noop("No longer detected"),
    # Closed with the object it acts on: never a fix, so never "No longer
    # detected" (gate finding R54).
    "object_removed": gettext_noop("Object no longer in the directory"),
    "accepted": gettext_noop("Risk accepted"),
}


def lifecycle_status_label(status: object) -> str:
    """Client label for a lifecycle state token; ``""`` when unknown."""
    raw = getattr(status, "value", status)
    label = LIFECYCLE_STATUS_LABELS.get(str(raw or "").strip().lower(), "")
    return gettext(label) if label else ""


NOT_VERIFIED_LABEL = gettext_noop("Not verified yet")
VERIFIED_PREFIX = gettext_noop("Last verified")

#: Why an item closed with its object (the history line, by kind). Says what
#: happened and what it is not: the condition was never seen to change.
_OBJECT_REMOVED_NOTE = {
    "finding": gettext_noop("Closed because the object this finding concerns is no longer in the directory. It is not recorded as a fix."),
    "step": gettext_noop("Closed because the object this step acts on is no longer in the directory. It is not recorded as a fix."),
    "path": gettext_noop("Closed because an object one of this route's steps acts on is no longer in the directory. It is not recorded as a fix."),
}


def object_removed_note(kind: str) -> str:
    """The history sentence for an item closed because its object left the directory."""
    return gettext(_OBJECT_REMOVED_NOTE.get(kind, _OBJECT_REMOVED_NOTE["finding"]))

ALL_COPY_STRINGS: tuple[str, ...] = (
    *_NOTICE.values(),
    *(f"{clause}." for clause in _CLAUSE_PARTIAL.values()),
    *_REASON_DETAIL.values(),
    *BASIS_LABELS.values(),
    NOT_VERIFIED_LABEL,
    VERIFIED_PREFIX,
    *_OBJECT_REMOVED_NOTE.values(),
)


def reason_detail(reason_code: Optional[str]) -> str:
    """Return the client-safe sentence for a reconciliation reason code.

    A code qualified with the read that was not obtained
    (``check_skipped:host_registry_not_read``) reads as its sentence followed by
    that read, worded once in ``adscan_core.engagement.sources``.
    """
    code, _sep, basis = str(reason_code or "").partition(":")
    detail = gettext(_REASON_DETAIL.get(code, "")) if code in _REASON_DETAIL else ""
    label = gettext(BASIS_LABELS.get(basis, "")) if basis in BASIS_LABELS else ""
    if detail and label:
        return f"{detail} {label[0].upper()}{label[1:]}."
    return detail


def _compose_notice(kind: str, reason: Optional[str]) -> str:
    """The full "not re-checked" notice: a lead, one clause, and the read that failed.

    A reason qualified with an unread source (``check_partial:share_permissions_not_read``,
    ``check_skipped:host_registry_not_read``) reads as a single clause naming what
    could not be read, so CLI, PDF and web show one coherent sentence. A partial
    reason uses the "ran on only part of this scope" clause, never "did not run".
    A reason with no basis keeps the existing lead + detail wording.
    """
    code, _sep, basis_token = str(reason or "").partition(":")
    basis = gettext(BASIS_LABELS[basis_token]) if basis_token in BASIS_LABELS else ""
    prefix = gettext(NOT_RECHECKED_PREFIX)
    if basis:
        clauses = _CLAUSE_PARTIAL if code == "check_partial" else _CLAUSE_DEFAULT
        clause = gettext(clauses.get(kind, clauses["finding"]))
        return f"{prefix}. " + tr("{clause}: {basis}.", clause=clause, basis=basis)
    if code == "check_partial":
        clause = gettext(_CLAUSE_PARTIAL.get(kind, _CLAUSE_PARTIAL["finding"]))
        return label_then(prefix, clause + full_stop())
    if code == "object_not_seen":
        # The check ran; what is missing is the object, never "did not run".
        return label_then(prefix, gettext(_REASON_DETAIL[code]))
    notice = label_then(prefix, gettext(_CLAUSE_DEFAULT.get(kind, _CLAUSE_DEFAULT['finding'])) + full_stop())
    detail = reason_detail(reason)
    return join_sentences((notice, detail)) if detail else notice


def _date_label(when: Optional[datetime]) -> str:
    if when is None:
        return ""
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc)
    return when.date().isoformat()


def build_lifecycle_view(
    evaluation_state: Optional[str],
    evaluation_reason: Optional[str],
    last_verified_at: Optional[datetime],
    *,
    kind: str = "finding",
    fallback_seen: Optional[datetime] = None,
) -> dict[str, Any]:
    """Build the lifecycle block every surface renders.

    Args:
        evaluation_state: ``not_reevaluated`` or anything else (``NULL`` = evaluated).
        evaluation_reason: Stable reason code of a ``not_reevaluated`` state.
        last_verified_at: When a run last observed the item or proved it absent.
        kind: ``finding``, ``step`` or ``path`` (selects the noun).
        fallback_seen: Date to show when ``last_verified_at`` is unknown (rows
            written before coverage existed): the last time the item was seen.

    Returns:
        ``{not_reevaluated, reason_code, short_label, notice, last_verified_at,
        last_verified_label}``. ``short_label`` (the badge text) and ``notice``
        (the full sentence) are empty unless not re-evaluated.
    """
    when = last_verified_at or fallback_seen
    label = f"{gettext(VERIFIED_PREFIX)} {_date_label(when)}" if when else gettext(NOT_VERIFIED_LABEL)
    not_reevaluated = evaluation_state == "not_reevaluated"
    notice = ""
    if not_reevaluated:
        notice = _compose_notice(kind, evaluation_reason)
    return {
        "not_reevaluated": not_reevaluated,
        "reason_code": evaluation_reason if not_reevaluated else None,
        "short_label": gettext(NOT_RECHECKED_PREFIX) if not_reevaluated else "",
        "notice": notice,
        "last_verified_at": when,
        "last_verified_label": label,
    }
