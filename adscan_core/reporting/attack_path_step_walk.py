"""How a person walks an attack route: one step at a time, asked before each step that runs.

Founder requirement, 2026-11-27. In every interactive mode (the REPL of
``adscan start`` and the web platform under "Decide during scan") a route runs
ONE STEP AT A TIME, and a person approves each step that will actually execute,
at the moment it is about to execute. There is no "run the whole route" choice
there. An unattended run (``adscan ci`` under an unattended policy) is unchanged.

This module is the single answer, for both surfaces, to two questions:

* :func:`decide_step_walk`: what happens to THIS step of the route, from its
  status. A step already validated, or attempted earlier, is never asked about:
  it passes with one status line (:func:`skip_line`) and the walk moves on. Only
  a step that will really execute reaches the confirmation.
* :func:`build_step_card`: what the confirmation shows. The relation, the
  source and the target, what the step does, whether it changes the directory
  and how that change is undone. The REPL renders it as a panel; the web
  receives the same dictionary in the relayed decision's context and renders
  the same card. A change a step makes inside itself (the SQL Server setting
  that enables command execution) is named here, so approving the step
  approves it and the operator is never asked twice.

Stdlib plus :mod:`adscan_core.scan_policy`; never imports ``adscan_internal``.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES
from dataclasses import dataclass
from typing import Any, Final, Mapping

# ── What happens to one step of the walk ─────────────────────────────────────
WALK_EXECUTE: Final[str] = "execute"
WALK_SKIP: Final[str] = "skip"
#: The route cannot continue past this step (it did not complete earlier and
#: the steps after it depend on it). Nothing is asked: the route stops here.
WALK_STOP: Final[str] = "stop"

#: Why a step was passed over without being asked about. Carried on the
#: ``step_finished`` event (``skip_kind``) so the web prints the same line.
SKIP_ALREADY_VALIDATED: Final[str] = "already_validated"
SKIP_VALIDATED_IN_THIS_RUN: Final[str] = "validated_in_this_run"
SKIP_ATTEMPTED_EARLIER: Final[str] = "attempted_earlier"
SKIP_KINDS: Final[frozenset[str]] = frozenset(
    {SKIP_ALREADY_VALIDATED, SKIP_VALIDATED_IN_THIS_RUN, SKIP_ATTEMPTED_EARLIER}
)

#: Why a step that already has a status runs again (stated on its card).
RERUN_OPERATOR_CHOSE_START: Final[str] = "operator_chose_start"
RERUN_NEEDED_TO_CONTINUE: Final[str] = "needed_to_continue"
RERUN_FORCED: Final[str] = "forced"

_SUCCEEDED: Final[frozenset[str]] = PROVEN_STATUSES
_ATTEMPTED: Final[frozenset[str]] = FAILED_STATUSES | {"partial"}

_SKIP_HEADLINES: Final[dict[str, str]] = {
    SKIP_ALREADY_VALIDATED: "Already validated, skipped.",
    SKIP_VALIDATED_IN_THIS_RUN: "Validated earlier in this run, skipped.",
    SKIP_ATTEMPTED_EARLIER: "Attempted earlier and not run again, skipped.",
}

_RERUN_NOTES: Final[dict[str, str]] = {
    RERUN_OPERATOR_CHOSE_START: (
        "This step already ran. The route starts here, so it runs again."
    ),
    RERUN_NEEDED_TO_CONTINUE: (
        "This step was validated earlier. It runs again because what it produced is "
        "not available now, and the next step needs it."
    ),
    RERUN_FORCED: "This step was validated earlier. It runs again on request.",
}


@dataclass(frozen=True)
class WalkDecision:
    """What the walk does with one step."""

    action: str
    skip_kind: str = ""
    rerun_reason: str = ""

    @property
    def asks(self) -> bool:
        """True when the operator is asked before this step (it will execute)."""
        return self.action == WALK_EXECUTE


def normalize_step_status(status: Any) -> str:
    """``success`` / ``attempted`` / ``""`` (never run) for a persisted step status."""
    token = str(status or "").strip().lower()
    if token in _SUCCEEDED:
        return "success"
    if token in _ATTEMPTED:
        return "attempted"
    return ""


def decide_step_walk(
    status: Any,
    *,
    step_mode: bool,
    bypassable: bool | None = None,
    implicitly_satisfied: bool = False,
    operator_chose_start: bool = False,
    force_rerun_success: bool = False,
) -> WalkDecision:
    """Decide one step of a route walk from its status. The ONE rule for both surfaces.

    Args:
        status: The step's persisted status.
        step_mode: True when a person approves each step (every interactive
            mode). False for an unattended run, whose behaviour is unchanged.
        bypassable: Whether the route can continue past the step without
            running it (the credential the next step needs is held). Only read
            for a step that already has a status; ``None`` counts as False.
        implicitly_satisfied: Another step of THIS run already produced what
            this step produces (a chained step).
        operator_chose_start: In an interactive session the operator picked this
            already-run step as the route's starting step: re-running it is what
            they asked for.
        force_rerun_success: ``ADSCAN_ATTACK_PATH_RERUN_SUCCESS_STEPS``.

    Returns:
        ``execute`` (asked about in step mode), ``skip`` (one status line, never
        asked) or ``stop`` (the route cannot continue; never asked).
    """
    state = normalize_step_status(status)
    if not state:
        return WalkDecision(WALK_EXECUTE)
    if implicitly_satisfied:
        return WalkDecision(WALK_SKIP, skip_kind=SKIP_VALIDATED_IN_THIS_RUN)
    if state == "success" and force_rerun_success:
        return WalkDecision(WALK_EXECUTE, rerun_reason=RERUN_FORCED)
    if step_mode and operator_chose_start:
        return WalkDecision(WALK_EXECUTE, rerun_reason=RERUN_OPERATOR_CHOSE_START)
    if bypassable:
        return WalkDecision(
            WALK_SKIP,
            skip_kind=SKIP_ALREADY_VALIDATED if state == "success" else SKIP_ATTEMPTED_EARLIER,
        )
    if step_mode and state == "success":
        # It must run again for the route to continue: it will really execute,
        # so it is asked about like any other step.
        return WalkDecision(WALK_EXECUTE, rerun_reason=RERUN_NEEDED_TO_CONTINUE)
    # An attempted step is never retried inside a walk, and an unattended run
    # never re-runs a step on its own: the route stops at it.
    return WalkDecision(WALK_STOP)


def skip_headline(skip_kind: str) -> str:
    """The explanation headline of a step passed over for its status."""
    return _SKIP_HEADLINES.get(str(skip_kind or ""), "")


def skip_line(position: int, skip_kind: str) -> str:
    """The one status line printed for a skipped step: ``Step 2 already validated, skipped.``"""
    headline = skip_headline(skip_kind)
    if not headline:
        return ""
    lead = f"Step {position}" if position > 0 else "Step"
    return f"{lead} {headline[0].lower()}{headline[1:]}"


def rerun_note(reason: str) -> str:
    """The card line that says why an already-run step runs again, or ``""``."""
    return _RERUN_NOTES.get(str(reason or ""), "")


# ── What the confirmation shows ──────────────────────────────────────────────
#: When a step's change is declared nowhere (a relation with no check).
NO_DECLARED_CHANGE: Final[str] = "ADscan declares no change to your environment for this step."
#: An access right executed through the technique chosen for its target.
DERIVED_RIGHT_CHANGE: Final[str] = (
    "May write to your environment, through the technique your scan policy enables "
    "for this target. Every change is recorded, and the run result lists each one "
    "with how it was undone."
)
#: The in-step change kinds a step's declared scope covers. A change named here
#: is part of what the step card already stated, so approving the step approves
#: it and no second question is asked.
CHANGE_KIND_SCOPE: Final[dict[str, str]] = {
    "mssql_xp_cmdshell_enabled": "sql_server",
}


def _alnum(value: str) -> str:
    return "".join(ch for ch in str(value or "").lower() if ch.isalnum())


def _check_for(relation_key: str) -> Any:
    """The registry check of a relation, under any of its spellings.

    The graph writes ``XpCmdshell`` where the registry keys ``xp_cmdshell``;
    both reduce to the same alphanumeric key, as the step dispatcher compares.
    """
    try:
        from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415

        registry = load_registry()
        check = registry.check_for_relation(relation_key)
        if check is not None:
            return check
        wanted = _alnum(relation_key)
        if not wanted:
            return None
        for candidate in registry.checks:
            for relation in candidate.relations or ():
                if _alnum(relation) == wanted:
                    return candidate
        return None
    except Exception:  # noqa: BLE001 - the card degrades to "not declared"
        return None


def step_change_statement(relation_key: str) -> dict[str, Any]:
    """Whether a step changes the environment, and how the change is undone.

    Read from the check registry, the same declaration the scan policy and the
    report use. Returns ``{"changes": bool | None, "change": str, "undo": str,
    "scope": [..]}``; ``changes`` is ``None`` when nothing is declared.
    """
    from adscan_core.scan_policy.model import (  # noqa: PLC0415
        ENV_NONE,
        ENV_NOT_APPLICABLE,
        ENVIRONMENT_CHANGE_LABELS,
        WRITING_ENVIRONMENT_CHANGES,
    )

    check = _check_for(relation_key)
    if check is None:
        return {"changes": None, "change": NO_DECLARED_CHANGE, "undo": "", "scope": []}
    if getattr(check, "is_derived_right", False):
        writing = False
        for technique_id in check.techniques_for(None):
            try:
                from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415

                technique = load_registry().get(technique_id)
            except Exception:  # noqa: BLE001
                technique = None
            if technique is not None and technique.environment_change in WRITING_ENVIRONMENT_CHANGES:
                writing = True
                break
        if writing:
            return {"changes": True, "change": DERIVED_RIGHT_CHANGE, "undo": "", "scope": ["directory"]}
        return {"changes": False, "change": ENVIRONMENT_CHANGE_LABELS[ENV_NONE], "undo": "", "scope": []}
    env = str(check.environment_change or "")
    if env in {ENV_NONE, ENV_NOT_APPLICABLE}:
        return {"changes": False, "change": ENVIRONMENT_CHANGE_LABELS[ENV_NONE], "undo": "", "scope": []}
    label = ENVIRONMENT_CHANGE_LABELS.get(env) or NO_DECLARED_CHANGE
    return {
        "changes": env in WRITING_ENVIRONMENT_CHANGES or None,
        "change": label,
        "undo": str(check.rollback_detail or "").strip(),
        "scope": [str(item) for item in (check.change_scope or ())],
    }


def build_step_card(
    *,
    position: int,
    total: int,
    relation: str,
    relation_key: str,
    technique: str,
    relation_label: str,
    from_display: str,
    to_display: str,
    summary: str = "",
    mitre_id: str = "",
    rerun_reason: str = "",
    note: str = "",
) -> dict[str, Any]:
    """The card a person approves before one step runs. Same dict on both surfaces.

    Every string is plain text (no console markup, no sensitive markers): the
    REPL marks the node labels when it renders, the web prints it as is.
    """
    change = step_change_statement(relation_key)
    return {
        "position": int(position),
        "total": int(total),
        "relation": str(relation or ""),
        "relation_label": str(relation_label or relation or ""),
        "technique": str(technique or relation_label or relation or ""),
        "from_display": str(from_display or ""),
        "to_display": str(to_display or ""),
        "summary": str(summary or "").strip(),
        "mitre_id": str(mitre_id or ""),
        "changes": change["changes"],
        "change": change["change"],
        "undo": change["undo"],
        "change_scope": list(change["scope"]),
        "rerun_note": rerun_note(rerun_reason),
        "note": str(note or "").strip(),
    }


def step_card_question(card: Mapping[str, Any]) -> str:
    """The yes / no question under the card. "No" stops the route."""
    position = int(card.get("position") or 0)
    total = int(card.get("total") or 0)
    lead = f"Run step {position} of {total} now?" if position and total else "Run this step now?"
    return f"{lead} No stops the route here."


def card_covers_change(card: Mapping[str, Any] | None, change_kind: str) -> bool:
    """True when the approved card already named this in-step change."""
    if not isinstance(card, Mapping) or not card.get("changes"):
        return False
    scope = CHANGE_KIND_SCOPE.get(str(change_kind or ""))
    return bool(scope) and scope in (card.get("change_scope") or [])


__all__ = [
    "CHANGE_KIND_SCOPE",
    "DERIVED_RIGHT_CHANGE",
    "NO_DECLARED_CHANGE",
    "RERUN_FORCED",
    "RERUN_NEEDED_TO_CONTINUE",
    "RERUN_OPERATOR_CHOSE_START",
    "SKIP_ALREADY_VALIDATED",
    "SKIP_ATTEMPTED_EARLIER",
    "SKIP_KINDS",
    "SKIP_VALIDATED_IN_THIS_RUN",
    "WALK_EXECUTE",
    "WALK_SKIP",
    "WALK_STOP",
    "WalkDecision",
    "build_step_card",
    "card_covers_change",
    "decide_step_walk",
    "normalize_step_status",
    "rerun_note",
    "skip_headline",
    "skip_line",
    "step_card_question",
    "step_change_statement",
]
