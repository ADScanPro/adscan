"""What each kind of operator decision IS, for every surface that tells someone about it.

A scan whose policy says "decide during the scan" asks the console through ONE
bridge (``adscan_internal.interactive_requests``): every question carries a
``context`` with its ``category`` (and, for attack-path decisions, its
``decision``). This registry turns that declared context into what a person is
told: a title that says what is waiting, a summary, where it is answered, what
the scan does when nobody answers in time, and which permission answers it.

The web's notification bell, the pending-decision strip on the scan pages and
the scan's own banner all read it, so a new decision point needs ONE entry here
and no notification code. A structural test
(``tests/unit/core/test_interaction_kinds_registry.py``) fails when the engine
asks a question whose category this registry does not know.

Stdlib only: the engine, the backend and the worker import it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

__all__ = [
    "ANSWERED_ON_ATTACK_PATHS",
    "ANSWERED_ON_SCAN_PAGE",
    "INTERACTION_KINDS",
    "InteractionKind",
    "kind_for",
]

#: Answered on the scan's attack-paths page, where the routes are drawn.
ANSWERED_ON_ATTACK_PATHS = "attack_paths"
#: Answered in place on the scan pages (overview and console), as a full prompt.
ANSWERED_ON_SCAN_PAGE = "scan_page"


def _count(context: Mapping[str, Any]) -> Optional[int]:
    value = context.get("candidate_count")
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _offered_count(context: Mapping[str, Any]) -> Optional[int]:
    """How many routes the offer puts up for a decision (``offered_paths``), when it says."""
    offered = context.get("offered_paths")
    return len(offered) if isinstance(offered, list) else None


def _remaining_count(context: Mapping[str, Any]) -> Optional[int]:
    """The routes the offer still validates (``routes_remaining``), when it says.

    The same figure the route progress counts ("N of M routes"), so the
    notification, the scan page's progress and its route card agree.
    """
    value = context.get("routes_remaining")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _paths_title(context: Mapping[str, Any]) -> str:
    """Say how many routes the operator can choose from, never the mapped total alone.

    ``candidate_count`` is every mapped route of the listing; routes the policy
    or the engagement scope keep out are mapped but not offered. The title
    counts the routes still to validate (``routes_remaining``, the route
    progress's own figure), else the offered ones, and names the mapped total
    beside it when they differ.
    """
    mapped = _count(context)
    offered = _offered_count(context)
    remaining = _remaining_count(context) if offered is not None else None
    count = remaining if remaining else offered if offered is not None else mapped
    if count is None or count <= 0:
        return "Attack paths are ready for your decision"
    noun = "attack path is" if count == 1 else "attack paths are"
    title = f"{count} {noun} ready for your decision"
    if offered is not None and mapped is not None and mapped > count:
        title = f"{title} ({mapped} mapped)"
    return title


def _fixed(text: str) -> Callable[[Mapping[str, Any]], str]:
    return lambda _context: text


@dataclass(frozen=True)
class InteractionKind:
    """One kind of decision a running scan can wait on."""

    key: str
    category: str
    #: ``context["decision"]`` this kind matches; None matches the category's other questions.
    decision: Optional[str]
    title: Callable[[Mapping[str, Any]], str]
    summary: str
    #: :data:`ANSWERED_ON_ATTACK_PATHS` or :data:`ANSWERED_ON_SCAN_PAGE`.
    answered_on: str
    #: What the scan does when nobody answers before the timeout.
    timeout_outcome: str
    #: The permission that answers it (``app.core.permissions``).
    answer_permission: str = "scan.control"
    #: Only matches a question that names a ``candidate_count`` (a list to choose from).
    needs_candidates: bool = False

    def matches(self, context: Mapping[str, Any]) -> bool:
        if str(context.get("category") or "") != self.category:
            return False
        decision = context.get("decision")
        if self.decision is not None:
            return decision == self.decision
        if decision:
            return False
        return _count(context) is not None if self.needs_candidates else True


INTERACTION_KINDS: tuple[InteractionKind, ...] = (
    InteractionKind(
        key="attack_path_step_gate",
        category="attack_path_execution",
        decision="attack_path_step_gate",
        title=_fixed("An attack step is waiting for your approval"),
        summary="Review what the step does and what it changes, then run it or stop the route.",
        answered_on=ANSWERED_ON_ATTACK_PATHS,
        timeout_outcome="Nobody answered in time, so the scan skipped the step.",
    ),
    InteractionKind(
        key="attack_path_change_gate",
        category="attack_path_execution",
        decision="attack_path_change_gate",
        title=_fixed("A change to your directory is waiting for your approval"),
        summary="Review what the step would change and approve or skip it.",
        answered_on=ANSWERED_ON_ATTACK_PATHS,
        timeout_outcome="Nobody answered in time, so the scan made no change.",
    ),
    InteractionKind(
        key="attack_path_selection",
        category="attack_path_execution",
        decision=None,
        needs_candidates=True,
        title=_paths_title,
        summary="Choose which attack path the scan runs next.",
        answered_on=ANSWERED_ON_ATTACK_PATHS,
        timeout_outcome="Nobody answered in time, so the scan ran no attack path.",
    ),
    InteractionKind(
        key="attack_path_confirm",
        category="attack_path_execution",
        decision=None,
        title=_fixed("An attack path step is waiting for your decision"),
        summary="Confirm or decline what the scan asks before it continues.",
        answered_on=ANSWERED_ON_ATTACK_PATHS,
        timeout_outcome="Nobody answered in time, so the scan took the safe default.",
    ),
    InteractionKind(
        key="trust_scope",
        category="trust_scope",
        decision=None,
        title=_fixed("Decide which trusted domains to include"),
        summary="Choose which trusted domains this assessment covers.",
        answered_on=ANSWERED_ON_SCAN_PAGE,
        timeout_outcome="Nobody answered in time, so the scan assessed the origin domain only.",
    ),
    InteractionKind(
        key="license_declaration",
        category="license_declaration",
        decision=None,
        title=_fixed("Confirm who owns a forest the scan found"),
        summary="The scan reached a forest with no trust to this workspace's. Say whether it belongs to the same organization.",
        answered_on=ANSWERED_ON_SCAN_PAGE,
        timeout_outcome="Nobody answered in time, so the scan left that forest out.",
        answer_permission="license.declare",
    ),
    InteractionKind(
        key="rodc_followup",
        category="rodc_followup",
        decision=None,
        title=_fixed("Choose the attack path for the read-only domain controller"),
        summary="Pick the route the scan uses to take control of the read-only domain controller.",
        answered_on=ANSWERED_ON_ATTACK_PATHS,
        timeout_outcome="Nobody answered in time, so the scan did not follow it up.",
    ),
)

#: Any question no entry matches still reaches people, worded generically.
_FALLBACK = InteractionKind(
    key="decision",
    category="",
    decision=None,
    title=_fixed("The scan is waiting for your decision"),
    summary="Open the scan to answer.",
    answered_on=ANSWERED_ON_ATTACK_PATHS,
    timeout_outcome="Nobody answered in time, so the scan took the safe default.",
)


def kind_for(context: Optional[Mapping[str, Any]]) -> InteractionKind:
    """The registered kind of a question, or the generic fallback for an unknown one."""
    ctx = context if isinstance(context, Mapping) else {}
    for kind in INTERACTION_KINDS:
        if kind.matches(ctx):
            return kind
    return _FALLBACK


def is_registered(context: Optional[Mapping[str, Any]]) -> bool:
    """Whether a question's declared context names a registered kind (not the fallback)."""
    return kind_for(context) is not _FALLBACK
