"""A step the scan policy keeps off, reached by a route in interactive ``adscan start``.

Founder decision, 2026-11-27. The scan policy keeps its value: what a person
switched off on purpose never interrupts a route. What this module settles is
the step that is off only because the BASE policy's default says so (a pentester
who launched Audit without looking), which used to stop a route and leave them
to leave the walk, edit the policy and launch again.

Per check, not per policy, the provenance of an "off" decides:

* :data:`OFF_EXPLICIT`: the person's own choice (an exclusion by id or by family
  in their policy, a legacy phase or step disable, "keep new checks off", or an
  earlier "keep it off" answer). The route stops at the step with one line and
  nothing is asked.
* :data:`OFF_INHERITED`: the base's default. In an interactive ``start`` it is
  asked ONCE, the first time a route the person chose reaches it, with three
  answers (:data:`ANSWER_TURN_ON`, :data:`ANSWER_NOT_NOW`,
  :data:`ANSWER_KEEP_OFF`). The first and the last become explicit choices in
  the workspace policy, so the question never returns for that technique.
* :data:`OFF_LOCKED`: never executed by ADscan, or a check this registry does
  not know. Never asked.

Anything outside the engagement scope is never asked either: the caller passes
``in_scope``. An unattended run (``adscan ci``, ``adscan execute``, the web
worker) is unchanged: the policy is a hard stop and nothing here asks. The one
gate is :func:`decide_policy_off_step`; the walk uses nothing else.

Stdlib plus :mod:`adscan_core.scan_policy`; never imports ``adscan_internal``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Final, Iterable, Sequence

from adscan_core.scan_policy.model import (
    ENV_MANUAL_CLEANUP,
    ENV_NOT_REVERSIBLE,
    INTERFERENCE_TRANSIENT,
    LOCKED_ALWAYS_RUNS,
    LOCKED_NEVER_EXECUTED,
    LOCKOUT_NONE,
    LOCKOUT_NOT_APPLICABLE,
    UNDECLARED,
    WRITING_ENVIRONMENT_CHANGES,
    CheckDefinition,
    lockout_statement,
)
from adscan_core.scan_policy.policy import (
    BASE_PRODUCTION_SENSITIVE,
    BASE_SAFE_FOR_PRODUCTION,
    BUILTIN_LABELS,
    NEW_CHECKS_DISABLED,
    ScanPolicyDefinition,
)
from adscan_core.scan_policy.registry import CheckRegistry, load_registry
from adscan_core.scan_policy.resolve import ResolvedScanPolicy, _split_selectors

# ── Where an "off" comes from ────────────────────────────────────────────────
OFF_NONE: Final[str] = ""
OFF_INHERITED: Final[str] = "inherited"
OFF_EXPLICIT: Final[str] = "explicit"
OFF_LOCKED: Final[str] = "locked"

#: How the listing and the stop line name each provenance.
OFF_PROVENANCE_LABELS: Final[dict[str, str]] = {
    OFF_INHERITED: "default",
    OFF_EXPLICIT: "your choice",
}

# ── What the walk does with the step ─────────────────────────────────────────
LIVE_RUN: Final[str] = "run"
LIVE_ASK: Final[str] = "ask"
LIVE_STOP: Final[str] = "stop"

# ── The three answers (index order of the question) ──────────────────────────
ANSWER_TURN_ON: Final[str] = "turn_on"
ANSWER_NOT_NOW: Final[str] = "not_now"
ANSWER_KEEP_OFF: Final[str] = "keep_off"
ANSWERS: Final[tuple[str, ...]] = (ANSWER_TURN_ON, ANSWER_NOT_NOW, ANSWER_KEEP_OFF)
ANSWER_LABELS: Final[dict[str, str]] = {
    ANSWER_TURN_ON: "Turn it on and continue",
    ANSWER_NOT_NOW: "Not now",
    ANSWER_KEEP_OFF: "Keep it off and don't ask again",
}
#: A resolution with nobody to answer (a non-interactive prompt) never runs it.
DEFAULT_ANSWER: Final[str] = ANSWER_NOT_NOW

#: The answers that change the policy, as recorded in the workspace's history.
LIVE_CHANGE_TURNED_ON: Final[str] = "turned_on"
LIVE_CHANGE_KEPT_OFF: Final[str] = "kept_off"
ANSWER_CHANGE: Final[dict[str, str]] = {
    ANSWER_TURN_ON: LIVE_CHANGE_TURNED_ON,
    ANSWER_KEEP_OFF: LIVE_CHANGE_KEPT_OFF,
}


@dataclass(frozen=True)
class OffState:
    """Why one check is off, and what turns it on.

    Attributes:
        check_id: The check.
        provenance: :data:`OFF_NONE` (it runs), :data:`OFF_INHERITED`,
            :data:`OFF_EXPLICIT` or :data:`OFF_LOCKED`.
        enable_ids: The checks to switch on explicitly so this one runs: the
            check itself, or the checks it needs that are off by default.
        reasons: Why the base turns it off, one plain sentence each.
    """

    check_id: str
    provenance: str
    enable_ids: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyOffDecision:
    """What the walk does with a step the policy keeps off."""

    action: str
    provenance: str
    check_ids: tuple[str, ...] = ()
    #: The check the question is about (the first one off by default).
    ask_check_id: str = ""
    enable_ids: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    #: True when the question would be asked but the run cannot ask it (an
    #: unattended run, a step outside the scope).
    askable_elsewhere: bool = False
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def asks(self) -> bool:
        return self.action == LIVE_ASK


def _explicit_off_ids(resolved: ResolvedScanPolicy, reg: CheckRegistry) -> set[str]:
    """Every check the person's own policy switches off (never the base)."""
    definition = resolved.definition
    scratch_unknown: list[str] = []
    scratch_warnings: list[str] = []
    off_ids, off_families = _split_selectors(
        definition.disabled, reg, scratch_unknown, scratch_warnings
    )
    on_ids, on_families = _split_selectors(
        definition.enabled, reg, scratch_unknown, scratch_warnings
    )
    explicit: set[str] = set(off_ids)
    for check in reg.checks:
        cid = check.check_id
        # The resolution order: an id beats a family, a family beats the base.
        if cid not in on_ids and check.family in off_families:
            explicit.add(cid)
        elif (
            definition.new_checks == NEW_CHECKS_DISABLED
            and definition.saved_at_registry_version > 0
            and check.introduced_in > definition.saved_at_registry_version
            and cid not in on_ids
            and check.family not in on_families
        ):
            explicit.add(cid)
    for phase_id in resolved.legacy_disabled_phases:
        explicit.update(c.check_id for c in reg.checks_for_phase(phase_id))
    for phase_id, subs in resolved.legacy_disabled_steps:
        for sub_id in subs:
            check = reg.check_for_subphase(phase_id, sub_id)
            if check is not None:
                explicit.add(check.check_id)
    explicit.update(resolved.legacy_right_rules)
    return explicit


def _own_provenance(
    resolved: ResolvedScanPolicy, check: CheckDefinition | None, explicit: set[str]
) -> str:
    if check is None:
        return OFF_LOCKED
    cid = check.check_id
    if cid in resolved.effective_ids:
        return OFF_NONE
    if check.locked_state == LOCKED_NEVER_EXECUTED or cid in resolved.never_executed_ids:
        return OFF_LOCKED
    if check.locked_state == LOCKED_ALWAYS_RUNS:
        return OFF_LOCKED
    if cid in explicit:
        return OFF_EXPLICIT
    # The base's default (an access right with no technique on included).
    return OFF_INHERITED


def base_off_reasons(
    resolved: ResolvedScanPolicy, check: CheckDefinition
) -> tuple[str, ...]:
    """Why the base turns ``check`` off, from its registry metadata."""
    reasons: list[str] = []
    cid = check.check_id
    if cid in resolved.revert_excluded_ids:
        from adscan_core.scan_policy.cleanup_dependent import (  # noqa: PLC0415
            cleanup_dependent_check,
        )

        entry = cleanup_dependent_check(resolved, cid)
        if entry is not None:
            reasons.append(entry.reason)
    env = str(check.environment_change or "")
    if env == ENV_MANUAL_CLEANUP:
        reasons.append("Its change needs a manual cleanup by your team.")
    elif env == ENV_NOT_REVERSIBLE:
        reasons.append("Its change cannot be undone.")
    elif env == UNDECLARED:
        reasons.append("What it changes in your environment is not declared yet.")
    elif (
        env in WRITING_ENVIRONMENT_CHANGES
        and resolved.definition.base in {BASE_PRODUCTION_SENSITIVE, BASE_SAFE_FOR_PRODUCTION}
        and cid not in resolved.revert_excluded_ids
    ):
        reasons.append("It writes to your environment.")
    if check.lockout_risk not in {LOCKOUT_NOT_APPLICABLE, LOCKOUT_NONE}:
        reasons.append(
            lockout_statement(str(check.lockout_risk or UNDECLARED), str(check.lockout_guard or ""))
        )
    if check.service_interference == INTERFERENCE_TRANSIENT:
        reasons.append("It makes servers or clients authenticate to the scanner while it runs.")
    if not reasons:
        reasons.append("Your policy's base keeps it off by default.")
    return tuple(reasons)


def check_off_state(
    resolved: ResolvedScanPolicy | None,
    check_id: str,
    registry: CheckRegistry | None = None,
) -> OffState:
    """Where the "off" of ``check_id`` comes from under ``resolved``.

    A check off only because a check it needs is off takes the provenance of
    that chain: explicit (or locked) when anything in it is, inherited
    otherwise, and then every inherited link is part of what turning it on
    switches on.
    """
    cid = str(check_id or "")
    if resolved is None:
        return OffState(cid, OFF_NONE)
    reg = registry or load_registry()
    explicit = _explicit_off_ids(resolved, reg)
    check = reg.get(cid)
    own = _own_provenance(resolved, check, explicit)
    if own != OFF_INHERITED or check is None:
        return OffState(cid, own)
    # Walk what keeps it off: its own selection, or the checks it needs.
    enable: list[str] = []
    reasons: list[str] = []
    worst = OFF_INHERITED
    pending: list[str] = [cid]
    seen: set[str] = set()
    while pending:
        current = pending.pop(0)
        if current in seen:
            continue
        seen.add(current)
        current_check = reg.get(current)
        provenance = _own_provenance(resolved, current_check, explicit)
        if provenance == OFF_NONE:
            continue
        if provenance in {OFF_LOCKED, OFF_EXPLICIT} or current_check is None:
            # A locked link outranks an explicit one: it is never askable.
            if worst != OFF_LOCKED:
                worst = provenance if current_check is not None else OFF_LOCKED
            continue
        blocker = resolved.dependency_excluded.get(current)
        if blocker:
            # Selected on, held off by what it needs: the blocker is the switch.
            pending.append(str(blocker))
        else:
            enable.append(current)
            reasons.extend(base_off_reasons(resolved, current_check))
        pending.extend(r for r in current_check.requires if r not in resolved.effective_ids)
    if worst != OFF_INHERITED:
        return OffState(cid, worst)
    if not enable:
        # Nothing the person can switch on would run it.
        return OffState(cid, OFF_LOCKED)
    return OffState(cid, OFF_INHERITED, tuple(enable), tuple(dict.fromkeys(reasons)))


def decide_policy_off_step(
    resolved: ResolvedScanPolicy | None,
    check_ids: Sequence[str],
    *,
    interactive: bool,
    in_scope: bool,
    registry: CheckRegistry | None = None,
) -> PolicyOffDecision:
    """THE answer to "ask, stop or run" for a step the policy keeps off.

    Args:
        resolved: The active policy.
        check_ids: The checks that keep the step off (one, or for an access
            right every technique it could run through on its target).
        interactive: True only in an interactive ``adscan start`` with a person
            at the terminal (never ``ci``, ``execute``, the web worker or an
            auto mode).
        in_scope: The step's acting object and target are inside the
            engagement scope.

    Returns:
        :data:`LIVE_RUN` when nothing keeps it off, :data:`LIVE_ASK` when the
        person should be asked, :data:`LIVE_STOP` otherwise.
    """
    ids = tuple(dict.fromkeys(str(c) for c in check_ids if str(c or "").strip()))
    if resolved is None:
        return PolicyOffDecision(LIVE_RUN, OFF_NONE, ids)
    if not ids:
        return PolicyOffDecision(LIVE_STOP, OFF_LOCKED, ids)
    reg = registry or load_registry()
    states = [check_off_state(resolved, cid, reg) for cid in ids]
    if any(state.provenance == OFF_NONE for state in states):
        return PolicyOffDecision(LIVE_RUN, OFF_NONE, ids)
    inherited = [state for state in states if state.provenance == OFF_INHERITED]
    if not inherited:
        provenance = (
            OFF_EXPLICIT
            if any(state.provenance == OFF_EXPLICIT for state in states)
            else OFF_LOCKED
        )
        return PolicyOffDecision(LIVE_STOP, provenance, ids)
    first = inherited[0]
    if not (interactive and in_scope):
        return PolicyOffDecision(
            LIVE_STOP,
            OFF_INHERITED,
            ids,
            ask_check_id=first.check_id,
            enable_ids=first.enable_ids,
            reasons=first.reasons,
            askable_elsewhere=True,
        )
    return PolicyOffDecision(
        LIVE_ASK,
        OFF_INHERITED,
        ids,
        ask_check_id=first.check_id,
        enable_ids=first.enable_ids,
        reasons=first.reasons,
    )


def definition_with_switches(
    definition: ScanPolicyDefinition,
    *,
    include: Iterable[str] = (),
    exclude: Iterable[str] = (),
) -> ScanPolicyDefinition:
    """``definition`` with selectors switched on / off explicitly, as ``policy include`` does.

    A selector leaves whichever list it was in and joins the one asked for; the
    identity is marked modified for this scan, so the disclosure names the
    policy the person changed and not the built-in as it ships.
    """
    on = [str(s) for s in include if str(s or "").strip()]
    off = [str(s) for s in exclude if str(s or "").strip()]
    touched = set(on) | set(off)
    enabled = [s for s in definition.enabled if s not in touched] + on
    disabled = [s for s in definition.disabled if s not in touched] + off
    identity = definition.identity
    if identity.name and not identity.modified_for_this_scan:
        identity = replace(identity, modified_for_this_scan=True)
    return replace(
        definition,
        enabled=tuple(dict.fromkeys(enabled)),
        disabled=tuple(dict.fromkeys(disabled)),
        identity=identity,
    )


@dataclass(frozen=True)
class OffSummary:
    """What a policy keeps off among the attack steps, for the start-of-scan summary."""

    total: int
    by_default: int
    by_choice: int
    never: int
    families: tuple[tuple[str, int], ...]
    top_titles: tuple[str, ...]


def policy_off_summary(
    resolved: ResolvedScanPolicy | None,
    registry: CheckRegistry | None = None,
    *,
    top: int = 3,
) -> OffSummary | None:
    """The attack steps ``resolved`` will not execute, counted by family and provenance."""
    if resolved is None:
        return None
    from adscan_core.scan_policy.families import FAMILIES_BY_ID  # noqa: PLC0415

    reg = registry or load_registry()
    explicit = _explicit_off_ids(resolved, reg)
    off = [
        c
        for c in reg.checks
        if c.is_attack_step and c.check_id not in resolved.effective_ids
    ]
    never = sum(1 for c in off if _own_provenance(resolved, c, explicit) == OFF_LOCKED)
    switchable = [c for c in off if _own_provenance(resolved, c, explicit) != OFF_LOCKED]
    by_choice = sum(1 for c in switchable if c.check_id in explicit)
    counts: dict[str, int] = {}
    for check in switchable:
        counts[check.family] = counts.get(check.family, 0) + 1
    families = tuple(
        sorted(
            (
                (getattr(FAMILIES_BY_ID.get(fid), "label", fid) or fid, n)
                for fid, n in counts.items()
            ),
            key=lambda item: (-item[1], item[0]),
        )
    )
    titles = tuple(c.title or c.check_id for c in switchable[:top])
    return OffSummary(
        total=len(switchable),
        by_default=len(switchable) - by_choice,
        by_choice=by_choice,
        never=never,
        families=families,
        top_titles=titles,
    )


def policy_off_summary_lines(summary: OffSummary | None) -> list[str]:
    """The lines shown when a person picks the policy for an interactive scan."""
    if summary is None:
        return []
    if not summary.total:
        return ["This policy executes every attack step ADscan offers."]
    family_text = ", ".join(f"{label} ({n})" for label, n in summary.families[:4])
    if len(summary.families) > 4:
        family_text += f" and {len(summary.families) - 4} more"
    noun = "attack step" if summary.total == 1 else "attack steps"
    lines = [f"Not executed under this policy: {summary.total} {noun}, in {family_text}."]
    if summary.top_titles:
        lines.append("Among them: " + ", ".join(summary.top_titles) + ".")
    if summary.by_default:
        lines.append(
            f"{summary.by_default} of them are off by default. When a route you choose "
            "reaches one, ADscan asks once whether to turn it on."
        )
    if summary.by_choice:
        lines.append(f"{summary.by_choice} are off by your own choice and are never asked about.")
    lines.append("Change the policy at any time with the 'policy' command.")
    return lines


# ── Copy (operator-facing CLI text) ──────────────────────────────────────────
def stop_line(title: str, provenance: str) -> str:
    """The one line printed where a route stops at a step the policy keeps off."""
    subject = title or "This step"
    if provenance == OFF_INHERITED:
        return f"Stopped: {subject} is off by default in your scan policy."
    return f"Stopped: {subject} is turned off in your scan policy."


def not_now_line(title: str) -> str:
    """The line after "Not now"."""
    return (
        f"{title or 'This step'} was not run. ADscan asks again the next time a route "
        "needs it."
    )


def listing_stop_label(position: int, title: str, provenance: str) -> str:
    """The route-list label: ``stops at step 1: Kerberoasting is off in your policy (default)``."""
    lead = f"stops at step {position}" if position > 0 else "stops"
    tag = OFF_PROVENANCE_LABELS.get(provenance, "")
    suffix = f" ({tag})" if tag else ""
    return f"{lead}: {title or 'a step'} is off in your policy{suffix}"


def ask_note(policy_name: str, reasons: Iterable[str], enable_titles: Sequence[str]) -> str:
    """The card line under the question: why the base keeps the step off."""
    name = f"'{policy_name}'" if policy_name else "your scan policy"
    head = f"Off by default in {name}."
    body = " ".join(str(r).strip() for r in reasons if str(r or "").strip())
    text = f"{head} {body}".strip()
    if len(enable_titles) > 1:
        text += " Turning it on also turns on " + ", ".join(enable_titles[1:]) + "."
    return text


def ask_question(position: int, total: int) -> str:
    """The question under the card."""
    lead = f"Step {position} of {total} is off by default in your scan policy." if (
        position and total
    ) else "This step is off by default in your scan policy."
    return f"{lead} What do you want to do?"


def base_label(resolved: ResolvedScanPolicy | None) -> str:
    """The base's name, for the start-of-scan summary."""
    if resolved is None:
        return ""
    return BUILTIN_LABELS.get(resolved.definition.base, resolved.definition.base)


__all__ = [
    "ANSWERS",
    "ANSWER_CHANGE",
    "ANSWER_KEEP_OFF",
    "ANSWER_LABELS",
    "ANSWER_NOT_NOW",
    "ANSWER_TURN_ON",
    "DEFAULT_ANSWER",
    "LIVE_ASK",
    "LIVE_CHANGE_KEPT_OFF",
    "LIVE_CHANGE_TURNED_ON",
    "LIVE_RUN",
    "LIVE_STOP",
    "OFF_EXPLICIT",
    "OFF_INHERITED",
    "OFF_LOCKED",
    "OFF_NONE",
    "OFF_PROVENANCE_LABELS",
    "OffState",
    "OffSummary",
    "PolicyOffDecision",
    "ask_note",
    "ask_question",
    "base_label",
    "base_off_reasons",
    "check_off_state",
    "decide_policy_off_step",
    "definition_with_switches",
    "listing_stop_label",
    "not_now_line",
    "policy_off_summary",
    "policy_off_summary_lines",
    "stop_line",
]
