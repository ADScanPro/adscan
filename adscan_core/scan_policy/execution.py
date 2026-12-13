"""Whether an attack step runs on its own, is decided live, or is only mapped.

ONE decision, :func:`execution_decision`, keyed on the run's ENTRY POINT and on
the active policy's execution mode. The gates (:mod:`adscan_core.scan_policy.gate`),
the consent rule for directory writes and the operator-decision relay all read
it, so no caller decides it on its own.

* **Interactive** (``adscan start``, the REPL): always ``attended``, whatever
  the policy says. A policy only subtracts there; an enabled step is still
  confirmed live. Unattended execution of attack steps is a PRO capability and
  lives in ``adscan ci``.
* **Unattended entry** (``adscan ci``, ``adscan execute``, the web worker that
  runs ``ci``): the policy's mode decides. ``unattended`` runs exactly the
  enabled steps without asking. ``attended`` asks the operator through the
  remote bridge when one is connected (the web), and otherwise maps the steps
  without executing any (``map_only``), which the coverage block discloses.
* **No policy**: :data:`DECISION_LEGACY`, today's behaviour, unchanged.

An unstamped shell is interactive: a new entry point cannot become unattended by
forgetting to declare itself. The entry is stamped once, by
:func:`stamp_run_entry`, at the ``ci`` and ``execute`` entry points.

Stdlib only; never imports ``adscan_internal``.

Design: docs/superpowers/specs/2026-11-04-scan-policy-two-groups-three-states.md § 4.
"""

from __future__ import annotations

from typing import Any

from adscan_core.reporting import scan_policy_copy as _copy
from adscan_core.scan_policy.policy import EXECUTION_ATTENDED, EXECUTION_MODES, EXECUTION_UNATTENDED

#: Run entry points.
ENTRY_INTERACTIVE = "interactive"
ENTRY_CI = "ci"
ENTRY_EXECUTE = "execute"
#: ``adscan recheck`` at depth exercise / walk, run without an operator.
ENTRY_RECHECK = "recheck"
#: Entries that may run attack steps without a person at the keyboard.
UNATTENDED_ENTRIES: frozenset[str] = frozenset({ENTRY_CI, ENTRY_EXECUTE, ENTRY_RECHECK})

#: Shell attributes this module owns.
ATTR_RUN_ENTRY = "scan_run_entry"
ATTR_OPERATOR_PRESENT = "scan_operator_present"
#: The run-level execution mode (``run_execution`` scan-config section), a
#: mapping ``{mode, reason, schedule, set_by}`` or ``None``.
ATTR_RUN_EXECUTION = "scan_run_execution"

# ── Run-level execution mode (scheduled runs) ────────────────────────────────
# A scheduled run on the Enterprise platform runs unattended whatever its policy
# (founder decision 2026-11-23): the schedule, not the policy, says who approves
# the steps. The policy's STEP SET is never touched; only the approval.
# Design: docs/superpowers/specs/2026-11-23-scheduled-runs-unattended.md.

#: Run-level modes. ``unattended``: the run executes the policy's enabled attack
#: steps on its own. ``attended``: an analyst decides each of them during the
#: scan, whatever the policy's own mode (a relayed question that times out is
#: not run; with no console connected the steps are mapped, not run).
RUN_EXECUTION_UNATTENDED = "unattended"
RUN_EXECUTION_ATTENDED = "attended"
RUN_EXECUTION_MODES: tuple[str, ...] = (RUN_EXECUTION_UNATTENDED, RUN_EXECUTION_ATTENDED)
#: Why a run carries a run-level mode. Only scheduled runs do today.
RUN_EXECUTION_REASON_SCHEDULED = "scheduled"
RUN_EXECUTION_REASONS: tuple[str, ...] = (RUN_EXECUTION_REASON_SCHEDULED,)
#: Keys of the ``run_execution`` section.
RUN_EXECUTION_KEYS: frozenset[str] = frozenset({"mode", "reason", "schedule", "set_by"})

#: Decisions.
DECISION_UNATTENDED = "unattended"
DECISION_ATTENDED = "attended"
DECISION_MAP_ONLY = "map_only"
DECISION_LEGACY = "legacy"

#: An interactive scan confirms every attack step with the operator, whatever
#: the policy's mode (see the module docstring). Worded once: the CLI's policy
#: views state it inside :data:`INTERACTIVE_SCOPE_NOTE`, and the policy
#: comparison under an unattended policy's "who decides" cell.
INTERACTIVE_STEPS_CONFIRMED = "Attack steps are confirmed one by one in an interactive scan"
#: Stated wherever a policy is shown in an interactive surface.
INTERACTIVE_SCOPE_NOTE = (
    "Interactive scans only use a policy's exclusions; unattended execution of attack "
    f"steps is part of adscan ci (PRO). {INTERACTIVE_STEPS_CONFIRMED}; a policy only "
    "removes them here."
)

#: Operator-decision categories that are ATTACK-STEP decisions. Under an
#: unattended decision they are never relayed to a remote operator: the policy
#: already answered them.
ATTACK_STEP_DECISION_CATEGORIES: frozenset[str] = frozenset(
    {"attack_path_execution", "rodc_followup"}
)
#: The trust-scope question ("which trusted domains join this scan?"). The policy
#: answers it too: its ``scope_expansion`` setting says whether a trusted domain
#: is followed on its own (Lab / CTF) or stays out unless the request named it
#: (every real-environment policy). Relaying it to the web operator turned an
#: unattended Audit run into an attended one (release gate 14.0.0, Audit row).
TRUST_SCOPE_DECISION_CATEGORY = "trust_scope"
#: Every operator-decision category an unattended policy answers on its own.
POLICY_ANSWERED_DECISION_CATEGORIES: frozenset[str] = frozenset(
    {*ATTACK_STEP_DECISION_CATEGORIES, TRUST_SCOPE_DECISION_CATEGORY}
)

#: Client-facing statement of a run that mapped the attack steps without an
#: operator to decide them. Worded once; the coverage block and the CLI print it.
#: Worded (and translated on read) in ``adscan_core.reporting.scan_policy_copy``.
MAP_ONLY_STATEMENT = _copy.MAP_ONLY_STATEMENT
#: The same fact, announced when the run STARTS, so the operator learns before
#: the scan that no step will run rather than discovering it in the recap.
MAP_ONLY_START_STATEMENT = (
    "No operator is connected, and the scan policy asks one to approve each attack "
    "step, so this run maps the attack paths and executes none of their steps."
)

# ── The three reasons a mapped attack step did not run ──────────────────────
# Each has its own label on every surface (CLI, both reports, the web), and
# none of them may be read as a defence that held. Founder wording, 2026-11-08.
#
# 1. Excluded by the scan policy: the check is off. Label:
#    ``adscan_core.scan_policy.annotate.NOT_EXECUTED_BY_POLICY_LABEL``.
# 2. Awaiting approval: an attended policy, and nobody answered (no operator
#    connected, or the relayed decision timed out). Nobody decided "no", so it
#    is never worded as a decision.
# 3. Declined: an operator answered "no" during the scan, recorded with WHO and
#    WHEN.

#: Label printed beside a step a map-only run did not execute (reason 2).
MAP_ONLY_STEP_LABEL = _copy.MAP_ONLY_STEP_LABEL
#: Step-note reason token of reason 2. The engine's refusal record uses the same
#: value (``scan_policy_enforcement.REASON_OPERATOR_REQUIRED``).
REASON_AWAITING_APPROVAL = "operator_required"
#: Step-note reason token of reason 3.
REASON_OPERATOR_DECLINED = "operator_declined"
#: Label of reason 3, before the who/when suffix (:func:`operator_declined_label`).
OPERATOR_DECLINED_LABEL = _copy.OPERATOR_DECLINED_LABEL


#: A later step of the same route that never ran because an earlier step was
#: left awaiting approval (reason 2) or declined (reason 3). Worded like the
#: engagement-scope continuation (``depends on a step outside the engagement
#: scope``): it names what it waited on and never reads as a failure.
DEPENDS_ON_AWAITING_APPROVAL_LABEL = _copy.DEPENDS_ON_AWAITING_APPROVAL_LABEL
DEPENDS_ON_DECLINED_STEP_LABEL = _copy.DEPENDS_ON_DECLINED_STEP_LABEL


# ── A not-run step always says why ───────────────────────────────────────────
# Every step whose status is "not executed" carries exactly one reason. The
# engine notes the step it stopped at; the steps behind it, and a step nobody
# was asked about, are completed by ``annotate.annotate_policy_exclusions``
# from the reasons below. A step after a not-executed step inherits the
# "depends on" form of that step's reason.

#: Reason token of a step left unrun behind a step the scan policy excludes.
REASON_DEPENDS_ON_POLICY_EXCLUDED = "depends_on_step_excluded_by_scan_policy"
DEPENDS_ON_POLICY_EXCLUDED_LABEL = _copy.DEPENDS_ON_POLICY_EXCLUDED_LABEL
#: Reason token of a step left unrun behind a step that ran and did not complete
#: (or that ADscan withheld or could not run).
REASON_DEPENDS_ON_INCOMPLETE_STEP = "depends_on_incomplete_step"
DEPENDS_ON_INCOMPLETE_STEP_LABEL = _copy.DEPENDS_ON_INCOMPLETE_STEP_LABEL
#: Reason 2 on a step of an attended run that no operator was asked about.
AWAITING_APPROVAL_NOT_ASKED_LABEL = _copy.AWAITING_APPROVAL_NOT_ASKED_LABEL
#: Reason token of a mapped step an unattended run did not get to, and of the
#: steps behind it. Nothing stopped it: it was mapped and not run.
REASON_NOT_RUN_IN_ASSESSMENT = "not_run_in_this_assessment"
NOT_RUN_IN_ASSESSMENT_LABEL = _copy.NOT_RUN_IN_ASSESSMENT_LABEL
#: Reason token of a step whose automated chain for THIS variant is not
#: available, so nothing was sent to the domain controller: the step is mapped
#: and the manual command validates it by hand. It equals
#: ``ReasonCode.NOT_AUTOMATED`` (``attack_step_reason_codes``) on purpose, so the
#: one token names the cause for the coverage gate (as a ``not_executed_reason``)
#: and for the client note (as a ``reason_code``). The decisive case: an
#: ``AllowedToDelegate`` edge with no protocol transition, whose plain
#: S4U2Self + S4U2Proxy chain cannot work and whose Kerberos-only variant is not
#: automated yet. A genuine refusal by the directory is NOT this reason, and a
#: missing prerequisite is ``PRECONDITION_MISSING``, never this.
REASON_NOT_AUTOMATED = "not_automated"
NOT_AUTOMATED_LABEL = (
    "Not executed: ADscan does not automate this step in this run; the manual "
    "command validates it by hand."
)
#: Reason tokens of the two-phase validation (founder decisions 2026-11-17).
#: Their labels are worded, and translated, in
#: ``adscan_core.reporting.route_execution_gap`` (``REASON_LABELS``).
#:
#: The engine held no credential for the account that takes the step (noted on
#: the step's edge by the executor when it could not start the route).
REASON_NO_SOURCE_CREDENTIAL = "no_source_credential"
#: The step obtains the account the assessment started with: never needed, so
#: how an attacker would get it was mapped, not performed (derived by the
#: annotation from the post-compromise record's start principals).
REASON_ASSESSMENT_START_CREDENTIAL = "assessment_start_credential"
#: The domain fell and the policy's objective is domain compromise, so the scan
#: stopped there by design (derived from the post-compromise record).
REASON_OBJECTIVE_REACHED = "objective_reached"
#: The step would act as the client's cleanup account: ADscan keeps that
#: account to undo its own changes and never acts as it, even after recovering
#: its secret (noted on the step's edge by the executor; ``reserved_principals``).
REASON_RESERVED_CLEANUP_ACCOUNT = "reserved_cleanup_account"
#: An ESC enrollment-impersonation step whose selected executing identity already
#: IS the privileged account it would impersonate (e.g. the actor resolver chose
#: an owned Domain Admin as the source member of ``Domain Users`` for an ESC1
#: escalation to Domain Admins). Nothing was sent to the CA: enrolling a cert to
#: impersonate the account you already hold proves nothing, so the escalation was
#: mapped and not performed as that identity. Labelled (and translated) in
#: ``route_execution_gap.REASON_LABELS``.
REASON_ESC_ACTOR_IS_TARGET = "escalation_actor_is_target"
#: The post-compromise phase ran, and the scan policy's route limit left this
#: route out (derived from the post-compromise record).
REASON_POST_COMPROMISE_ROUTE_LIMIT = "post_compromise_route_limit"
#: The scan policy turns the post-compromise route phase off, so the routes the
#: other accounts have to the domain were mapped and not executed (derived from
#: the post-compromise record; distinct from the objective stopping at
#: compromise, which is ``objective_reached``).
REASON_POST_COMPROMISE_PHASE_OFF = "post_compromise_phase_disabled"
#: The GPOImmediateTask step was NOT executed because the target computer's Group
#: Policy refresh window (interval + maximum random offset + a small margin) is
#: longer than the blocking wait ADscan will hold for a change it can verify.
#: Nothing was planted. The client sentence names the window and the cap; it is
#: worded (and translated) in ``route_execution_gap.gpo_refresh_window_sentence``.
REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT = "gpo_refresh_window_exceeds_wait"
#: The GPOImmediateTask step was NOT executed because the target computer's domain
#: policy disables background Group Policy refresh, so a planted change would
#: only apply at the next restart, which ADscan does not wait for. Nothing was
#: planted.
REASON_GPO_BACKGROUND_REFRESH_DISABLED = "gpo_background_refresh_disabled"
#: The GPOImmediateTask step was NOT executed because the target computer was not
#: reachable from the scanning vantage on the port the confirmation needs.
#: ADscan plants a change only when it can verify the change applied, so nothing
#: was planted. A limit of the assessment's network position, never a finding
#: about the environment and never a credit to a control.
REASON_GPO_TARGET_UNREACHABLE = "gpo_target_unreachable"
#: The reasons the annotation derives from the post-compromise record on every
#: pass (dropped and derived again, never replayed from a stale file).
POST_COMPROMISE_DERIVED_REASONS: frozenset[str] = frozenset(
    {
        REASON_ASSESSMENT_START_CREDENTIAL,
        REASON_OBJECTIVE_REACHED,
        REASON_POST_COMPROMISE_ROUTE_LIMIT,
        REASON_POST_COMPROMISE_PHASE_OFF,
    }
)

#: The tokens the annotation completes a route with. None of them is a decision
#: or an exclusion of its own, so a route's cause is never read from them.
INHERITED_STEP_REASONS: frozenset[str] = frozenset(
    {
        REASON_DEPENDS_ON_POLICY_EXCLUDED,
        REASON_DEPENDS_ON_INCOMPLETE_STEP,
        REASON_NOT_RUN_IN_ASSESSMENT,
    }
)


def dependent_step_label(reason: str) -> str:
    """The label of a step left unrun behind an operator decision, or ``""``.

    ``reason`` is the decision note's reason token (reason 2 or reason 3).
    """
    token = str(reason or "").strip().lower()
    if token == REASON_AWAITING_APPROVAL:
        return DEPENDS_ON_AWAITING_APPROVAL_LABEL
    if token == REASON_OPERATOR_DECLINED:
        return DEPENDS_ON_DECLINED_STEP_LABEL
    return ""


def awaiting_approval_label(timeout_seconds: int | None = None, *, absent_since: str = "") -> str:
    """Reason 2's label; names the wait when a relayed decision timed out.

    The cause comes from the one wording shared with the route and domain
    sentences (``reach_claim.awaiting_approval_cause``), rendered in English
    because step labels are stored in English and localised on read.
    """
    from adscan_core.reporting.i18n.runtime import report_language_scope  # noqa: PLC0415
    from adscan_core.reporting.reach_claim import awaiting_approval_cause  # noqa: PLC0415

    if not absent_since and not (timeout_seconds and timeout_seconds > 0):
        return MAP_ONLY_STEP_LABEL
    with report_language_scope("en"):
        cause = awaiting_approval_cause(int(timeout_seconds or 0), absent_since)
        return _copy.awaiting_approval_label(cause)


def operator_declined_label(declined_by: str = "", declined_at: str = "") -> str:
    """Reason 3's label with who declined and when, as recorded at the decision.

    ``declined_at`` is an ISO-8601 UTC stamp; only its date and minute are shown.
    """
    return _copy.english(lambda: _copy.operator_declined_label(declined_by, declined_at))


def stamp_run_entry(shell: Any, entry: str, *, operator_present: bool = False) -> None:
    """Record how this run was started. Called once, at the run's entry point.

    Args:
        shell: The run's shell.
        entry: :data:`ENTRY_CI`, :data:`ENTRY_EXECUTE` or :data:`ENTRY_INTERACTIVE`.
        operator_present: True when a person can answer a decision during the
            run (the web's remote bridge). Ignored for an interactive entry,
            where there is always one.
    """
    value = str(entry or ENTRY_INTERACTIVE).strip().lower()
    if value not in UNATTENDED_ENTRIES:
        value = ENTRY_INTERACTIVE
    try:
        setattr(shell, ATTR_RUN_ENTRY, value)
        setattr(
            shell,
            ATTR_OPERATOR_PRESENT,
            True if value == ENTRY_INTERACTIVE else bool(operator_present),
        )
    except Exception:  # noqa: BLE001 - a frozen test double stays interactive
        return


def run_entry(shell: Any) -> str:
    """The stamped entry point, :data:`ENTRY_INTERACTIVE` when never stamped."""
    value = getattr(shell, ATTR_RUN_ENTRY, None)
    return value if isinstance(value, str) and value in UNATTENDED_ENTRIES else ENTRY_INTERACTIVE


def normalize_run_execution(raw: Any) -> dict[str, str] | None:
    """The ``run_execution`` section as ``{mode, reason, schedule, set_by}``, or ``None``.

    An unknown mode or reason reads as no section (the policy's own mode), never
    as unattended: only a recognised, explicit choice removes the operator.
    """
    if raw is None:
        return None
    getter = getattr(raw, "get", None)
    if not callable(getter):
        return None
    mode = str(getter("mode") or "").strip().lower()
    reason = str(getter("reason") or "").strip().lower()
    if mode not in RUN_EXECUTION_MODES or reason not in RUN_EXECUTION_REASONS:
        return None
    return {
        "mode": mode,
        "reason": reason,
        "schedule": " ".join(str(getter("schedule") or "").split())[:255],
        "set_by": " ".join(str(getter("set_by") or "").split())[:255],
    }


def stamp_run_execution(shell: Any, section: Any) -> None:
    """Record the run-level execution mode (the scan config's ``run_execution``).

    Called once by the unattended entry point, after :func:`stamp_run_entry`.
    """
    try:
        setattr(shell, ATTR_RUN_EXECUTION, normalize_run_execution(section))
    except Exception:  # noqa: BLE001 - a frozen test double keeps the policy's mode
        return


def run_execution(shell: Any) -> dict[str, str] | None:
    """The run-level execution mode honoured for this run, or ``None``.

    Honoured only for an unattended entry: an interactive run always decides
    each step live, whatever a schedule or a scan config says.
    """
    if run_entry(shell) not in UNATTENDED_ENTRIES:
        return None
    raw = getattr(shell, ATTR_RUN_EXECUTION, None)
    return normalize_run_execution(raw) if isinstance(raw, dict) else None


def scheduled_unattended(shell: Any) -> bool:
    """True when this run executes unattended because a schedule said so."""
    section = run_execution(shell)
    return bool(
        section
        and section["mode"] == RUN_EXECUTION_UNATTENDED
        and section["reason"] == RUN_EXECUTION_REASON_SCHEDULED
    )


def effective_run_mode(policy_mode: str | None, run_mode: str | None) -> str | None:
    """The execution mode a run obeys: the run-level choice, else the policy's.

    ``None`` stays ``None`` (no policy, legacy behaviour): a run-level mode
    never invents a policy.
    """
    if policy_mode is None:
        return None
    if policy_mode not in EXECUTION_MODES:
        # A broken or empty policy mode stays broken (map-only): a run-level
        # choice never turns an unreadable policy into an unattended run.
        return policy_mode
    if run_mode == RUN_EXECUTION_UNATTENDED:
        return EXECUTION_UNATTENDED
    if run_mode == RUN_EXECUTION_ATTENDED:
        return EXECUTION_ATTENDED
    return policy_mode


def operator_present(shell: Any) -> bool:
    """Whether a person can answer a decision during this run."""
    if run_entry(shell) == ENTRY_INTERACTIVE:
        return True
    return getattr(shell, ATTR_OPERATOR_PRESENT, False) is True


def decide(entry: str, *, operator: bool, policy_mode: str | None) -> str:
    """The pure decision table (spec § 4). ``policy_mode`` ``None`` = no policy."""
    if policy_mode is None:
        return DECISION_LEGACY
    if entry not in UNATTENDED_ENTRIES:
        return DECISION_ATTENDED
    if policy_mode == EXECUTION_UNATTENDED:
        return DECISION_UNATTENDED
    if policy_mode == EXECUTION_ATTENDED and operator:
        return DECISION_ATTENDED
    return DECISION_MAP_ONLY


def execution_decision(shell: Any) -> str:
    """How attack steps run in this run: unattended, attended, map-only or legacy."""
    from adscan_core.scan_policy.gate import active_policy  # noqa: PLC0415

    policy = active_policy(shell)
    mode: str | None = None
    if policy is not None:
        try:
            mode = str(policy.execution_mode)
        except Exception:  # noqa: BLE001 - a broken policy object is map-only
            mode = ""
    section = run_execution(shell)
    mode = effective_run_mode(mode, section["mode"] if section else None)
    return decide(run_entry(shell), operator=operator_present(shell), policy_mode=mode)


def policy_asks_operator(shell: Any) -> bool:
    """True when the active policy's execution mode is ``attended`` ("Decide during scan").

    Read from the POLICY, not from :func:`execution_decision`: an interactive
    entry is always ``attended`` whatever the policy says, while this answers
    whether the policy itself asked for a person to decide each attack step.
    That is what makes the conservative choice the default of every attack-step
    decision (step through, never "run continuously"). False without a policy.
    """
    from adscan_core.scan_policy.gate import active_policy  # noqa: PLC0415

    policy = active_policy(shell)
    if policy is None:
        return False
    if scheduled_unattended(shell):
        # The schedule answered for the operator: no step waits for one.
        return False
    try:
        return str(policy.execution_mode) == EXECUTION_ATTENDED
    except Exception:  # noqa: BLE001 - a broken policy object asks, conservatively
        return True


def silence_must_not_run(shell: Any) -> bool:
    """True when an UNANSWERED attack-step decision must resolve to "do not run".

    Every decision except one an unattended policy already answered: with a
    policy in force, only the ``unattended`` decision lets a decision resolve to
    running something without a person saying so. Without a policy (legacy) the
    historical behaviour is kept. Callers use it for the no-answer branch only:
    a timed-out relay, or a run with nobody to ask.
    """
    try:
        decision = execution_decision(shell)
    except Exception:  # noqa: BLE001 - unknown decision: never run on silence
        return True
    return decision not in {DECISION_UNATTENDED, DECISION_LEGACY}


def suppress_remote_decision(shell: Any, category: str | None) -> bool:
    """True when a relayed operator decision must resolve locally instead.

    Under an unattended decision the policy answered every attack-step decision
    and the trust-scope question already; relaying either to the web operator
    would turn an unattended run into an attended one. The local resolution is
    the policy's own answer (the prompt helpers' non-interactive default).
    """
    if str(category or "") not in POLICY_ANSWERED_DECISION_CATEGORIES:
        return False
    try:
        return execution_decision(shell) == DECISION_UNATTENDED
    except Exception:  # noqa: BLE001 - keep relaying when the decision is unknown
        return False


# ── What "Decide during scan" puts to the operator ───────────────────────────
# Founder decision 2026-11-27 (backlog decision
# ``2026-11-27-decide-during-scan-asks-only-what-the-signed-policy-cannot``): the
# scan policy is the client's signed instruction and decides every technique in
# advance, attack steps included. Two questions remain: each concrete step of a
# discovered route (for trust: it acts on real accounts and hosts only the scan
# finds, so a person approves each execution), and which trusted domains enter
# the scope (unknown until the scan enumerates them). One rule for PRO and
# Enterprise; there is no edition input below on purpose.

#: The categories a scan under a policy relays to the operator. Every other
#: question resolves locally to its safe default (the prompt helpers'
#: non-interactive answer) and is logged, never asked.
RELAYABLE_DECISION_CATEGORIES: frozenset[str] = frozenset(
    {*ATTACK_STEP_DECISION_CATEGORIES, TRUST_SCOPE_DECISION_CATEGORY}
)
#: The licence's "same organization" question (Enterprise, format 2 licences
#: with the organizations entitlement). Not a technique and not a scope choice
#: the policy could have made: the licence asks an administrator whether a forest
#: with no trust path belongs to the client, and its own seam
#: (``enterprise_license_gate._ask_declaration``) decides when it may ask. Kept
#: relayed, outside the two kinds, pending the founder's confirmation.
LICENSE_DECLARATION_DECISION_CATEGORY = "license_declaration"
#: Categories outside the two kinds that still relay, each with its reason.
RELAYED_OUTSIDE_THE_POLICY: dict[str, str] = {
    LICENSE_DECLARATION_DECISION_CATEGORY: (
        "the licence's admission question to an administrator, not a decision the scan policy makes"
    ),
}


def relay_operator_decision(shell: Any, category: str | None) -> bool:
    """Whether a question that opted into the relay goes to the operator.

    The ONE answer for every edition (the shell's relay seam reads it):

    * No policy on the run (:data:`DECISION_LEGACY`, e.g. the connection check's
      trust picker): unchanged, the question relays.
    * An attack-step decision or the trust scope: relays unless an unattended
      policy already answered it (:func:`suppress_remote_decision`).
    * :data:`RELAYED_OUTSIDE_THE_POLICY`: relays; its own seam decides.
    * Anything else: never relayed. The policy decided what may run, so the
      question takes its safe default locally.
    """
    token = str(category or "")
    try:
        decision = execution_decision(shell)
    except Exception:  # noqa: BLE001 - unknown decision: only the two kinds relay
        decision = None
    if decision == DECISION_LEGACY:
        return True
    if token in RELAYED_OUTSIDE_THE_POLICY:
        return True
    if token not in RELAYABLE_DECISION_CATEGORIES:
        return False
    return decision != DECISION_UNATTENDED


__all__ = (
    "INTERACTIVE_SCOPE_NOTE",
    "INTERACTIVE_STEPS_CONFIRMED",
    "LICENSE_DECLARATION_DECISION_CATEGORY",
    "RELAYABLE_DECISION_CATEGORIES",
    "RELAYED_OUTSIDE_THE_POLICY",
    "relay_operator_decision",
    "ATTACK_STEP_DECISION_CATEGORIES",
    "ATTR_OPERATOR_PRESENT",
    "ATTR_RUN_ENTRY",
    "ATTR_RUN_EXECUTION",
    "RUN_EXECUTION_KEYS",
    "RUN_EXECUTION_MODES",
    "RUN_EXECUTION_ATTENDED",
    "RUN_EXECUTION_REASONS",
    "RUN_EXECUTION_REASON_SCHEDULED",
    "RUN_EXECUTION_UNATTENDED",
    "effective_run_mode",
    "normalize_run_execution",
    "run_execution",
    "scheduled_unattended",
    "stamp_run_execution",
    "DECISION_ATTENDED",
    "DECISION_LEGACY",
    "DECISION_MAP_ONLY",
    "DECISION_UNATTENDED",
    "ENTRY_CI",
    "ENTRY_EXECUTE",
    "ENTRY_RECHECK",
    "ENTRY_INTERACTIVE",
    "MAP_ONLY_START_STATEMENT",
    "MAP_ONLY_STATEMENT",
    "MAP_ONLY_STEP_LABEL",
    "OPERATOR_DECLINED_LABEL",
    "POLICY_ANSWERED_DECISION_CATEGORIES",
    "POST_COMPROMISE_DERIVED_REASONS",
    "REASON_ASSESSMENT_START_CREDENTIAL",
    "REASON_GPO_BACKGROUND_REFRESH_DISABLED",
    "REASON_GPO_REFRESH_WINDOW_EXCEEDS_WAIT",
    "REASON_GPO_TARGET_UNREACHABLE",
    "REASON_NO_SOURCE_CREDENTIAL",
    "REASON_OBJECTIVE_REACHED",
    "REASON_POST_COMPROMISE_ROUTE_LIMIT",
    "REASON_POST_COMPROMISE_PHASE_OFF",
    "REASON_AWAITING_APPROVAL",
    "REASON_OPERATOR_DECLINED",
    "TRUST_SCOPE_DECISION_CATEGORY",
    "UNATTENDED_ENTRIES",
    "awaiting_approval_label",
    "decide",
    "DEPENDS_ON_AWAITING_APPROVAL_LABEL",
    "DEPENDS_ON_DECLINED_STEP_LABEL",
    "dependent_step_label",
    "operator_declined_label",
    "execution_decision",
    "operator_present",
    "policy_asks_operator",
    "run_entry",
    "silence_must_not_run",
    "stamp_run_entry",
    "suppress_remote_decision",
)
