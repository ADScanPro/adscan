"""What a target-dependent step yields: access on a host, or a compromise (shared SSOT).

A delegation-class step (``AllowedToDelegate``, ``AllowedToAct``, ``SPNJack``,
``Ntlmv1RelayRBCD``) and ``GPOImmediateTask`` are worth different things on
different targets:

* a MEMBER computer: ACCESS, local administrator on that host. The host's own
  credentials are read by the next step.
* a WRITABLE DOMAIN CONTROLLER, or a group (the domain's built-in
  Administrators): a COMPROMISE. The route holds the target itself, with no
  session to turn into ownership.

The engine decides the class from the target and stamps it on the edge notes
(``adscan_internal.services.post_exploitation.access_followups``), which reach
every step as ``details["arrival_class"]``. This module is the dependency-light
half every renderer reads (the report, the web backend): the vocabulary, the
default of an unstamped step, and the per-step predicates. Stdlib only.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from adscan_core.reporting.i18n import gettext, gettext_noop

ARRIVAL_CLASS_NOTE_KEY: Final[str] = "arrival_class"
ARRIVAL_ACCESS: Final[str] = "access"
ARRIVAL_COMPROMISE: Final[str] = "compromise"

#: The delegation-class steps.
DELEGATION_CLASS_RELATIONS: Final[frozenset[str]] = frozenset(
    {"allowedtodelegate", "allowedtoact", "spnjack", "ntlmv1relayrbcd"}
)
#: The MSSQL SYSTEM escalations (SeImpersonate, and token theft as its fallback,
#: run inside the same escalation session). Both mint a TEMPORARY ADMIN ACCOUNT
#: with SYSTEM and hand it on, and what that account is depends on the target
#: exactly like GPOImmediateTask: local administrator on a member (so the route
#: goes on through DumpLSA, which recovers the host's machine credential), a
#: member of the domain's BUILTIN\Administrators on a writable DC (so the route
#: goes on through that group's replication right). It is never the host machine
#: account itself.
MSSQL_SYSTEM_ESCALATION_RELATIONS: Final[frozenset[str]] = frozenset(
    {"mssqlseimpersonateescalation", "mssqltokentheftescalation"}
)
#: Every relation whose arrival class depends on its target.
ARRIVAL_CLASS_RELATIONS: Final[frozenset[str]] = (
    DELEGATION_CLASS_RELATIONS
    | frozenset({"gpoimmediatetask"})
    | MSSQL_SYSTEM_ESCALATION_RELATIONS
)
#: The class a step that carries no stamp is read as (an older graph, or a step
#: dict that lost its notes): what each relation meant before the stamp.
UNSTAMPED_ARRIVAL_CLASS: Final[dict[str, str]] = {
    "allowedtodelegate": ARRIVAL_COMPROMISE,
    "allowedtoact": ARRIVAL_COMPROMISE,
    "spnjack": ARRIVAL_COMPROMISE,
    "ntlmv1relayrbcd": ARRIVAL_ACCESS,
    "gpoimmediatetask": ARRIVAL_ACCESS,
    # An unstamped escalation step reads as the member case (local admin), the
    # one that claims less; a recorded escalation onto Administrators is stamped
    # from its target by ``stamp_arrival_classes`` before any gate reads it.
    "mssqlseimpersonateescalation": ARRIVAL_ACCESS,
    "mssqltokentheftescalation": ARRIVAL_ACCESS,
}

__all__ = [
    "ARRIVAL_ACCESS",
    "ARRIVAL_CLASS_NOTE_KEY",
    "ARRIVAL_CLASS_RELATIONS",
    "ARRIVAL_COMPROMISE",
    "DELEGATION_CLASS_RELATIONS",
    "MSSQL_SYSTEM_ESCALATION_RELATIONS",
    "UNSTAMPED_ARRIVAL_CLASS",
    "arrival_step_summary",
    "record_owned_arrivals",
    "relation_key",
    "resolve_arrival_class",
    "step_arrival_class",
    "step_arrival_owned",
]


def relation_key(relation: Any) -> str:
    """Lower-cased relation with punctuation dropped (``Ntlmv1_Relay_RBCD`` too)."""
    return "".join(ch for ch in str(relation or "").strip().lower() if ch.isalnum())


def resolve_arrival_class(relation: Any, notes: Mapping[str, Any] | None) -> str | None:
    """The arrival class of one edge or step, or None for other relations."""
    rel = relation_key(relation)
    if rel not in ARRIVAL_CLASS_RELATIONS:
        return None
    stamped = ""
    if isinstance(notes, Mapping):
        stamped = str(notes.get(ARRIVAL_CLASS_NOTE_KEY) or "").strip().lower()
    if stamped in {ARRIVAL_ACCESS, ARRIVAL_COMPROMISE}:
        return stamped
    return UNSTAMPED_ARRIVAL_CLASS[rel]


def step_arrival_class(step: Mapping[str, Any] | None) -> str | None:
    """:func:`resolve_arrival_class` of a display-record step (``action`` + ``details``)."""
    if not isinstance(step, Mapping):
        return None
    details = step.get("details")
    return resolve_arrival_class(
        step.get("action") or step.get("relation"),
        details if isinstance(details, Mapping) else None,
    )


def step_arrival_owned(relation: Any, details: Mapping[str, Any] | None) -> bool:
    """True when this step COMPROMISES its target (the route holds it on arrival)."""
    return resolve_arrival_class(relation, details) == ARRIVAL_COMPROMISE


def record_owned_arrivals(record: Mapping[str, Any] | None) -> list[bool]:
    """Per step of a route record: whether the step owns its target on arrival.

    Parallel to the record's ``relations``. A step of a relation whose class
    does not depend on the target is False (its catalog state decides).
    """
    if not isinstance(record, Mapping):
        return []
    relations = list(record.get("relations") or [])
    steps = list(record.get("steps") or [])
    out: list[bool] = []
    for index, relation in enumerate(relations):
        step = steps[index] if index < len(steps) else None
        details = step.get("details") if isinstance(step, Mapping) else None
        out.append(
            step_arrival_owned(
                relation, details if isinstance(details, Mapping) else None
            )
        )
    return out


#: One-line summary of a step when it COMPROMISES its target, for the relations
#: whose catalog summary describes the access case ("local administrator access
#: on a computer"). A relation absent here keeps its catalog summary in both
#: cases, because that summary does not say which.
_COMPROMISE_STEP_SUMMARIES: Final[dict[str, str]] = {
    "gpoimmediatetask": gettext_noop(
        "Membership of the domain's built-in Administrators group, through a "
        "writable Group Policy object that applies to a domain controller"
    ),
    "ntlmv1relayrbcd": gettext_noop(
        "Relay of a domain controller's NTLMv1 authentication into "
        "resource-based delegation, which yields a service ticket as that "
        "domain controller's own account"
    ),
}


def arrival_step_summary(relation: Any, details: Mapping[str, Any] | None) -> str:
    """The step's one-line summary when it compromises its target, else "".

    "" means "use the catalog summary": an access arrival, a relation whose
    summary is the same either way, or a relation that has no class.
    """
    if not step_arrival_owned(relation, details):
        return ""
    summary = _COMPROMISE_STEP_SUMMARIES.get(relation_key(relation))
    return gettext(summary) if summary else ""
