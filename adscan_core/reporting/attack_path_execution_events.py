"""Vocabulary of the attack-path execution events (schema v2).

One run of an attack path emits, through the same technical-event transport the
web already relays (``source = attack_path_execution``), these stages:

* ``run_started``  carries the plan: every step, its kind and its catalog text;
* ``step_started`` when an executable step begins;
* ``step_finished`` with the honest outcome and, when it did not succeed, the
  two-layer explanation;
* ``run_finished`` exactly once per run, with the result summary;
* ``followup_started`` / ``followup_finished`` around work a step handed off to
  run after its outcome was reported (offline password recovery, the lab
  post-compromise actions). They come after the step's ``step_finished`` and,
  for the last step, after ``run_finished``.

Each v2 event's ``details`` carries ``schema = 2``, ``run_id`` and an
``execution`` dict. The legacy stages (``step_attempting`` ...) are unchanged.

This module is the single definition of the stage names, step kinds and step
outcomes, plus the status-to-outcome mapping. It is pure (stdlib + sibling
``adscan_core.reporting`` modules) so the engine and the web backend import it;
the Celery relay, which never imports ``adscan_core``, mirrors
:data:`EXECUTION_RELAY_KEYS` under a contract test.

Outcome rules (Exposure-Validation doctrine): a step either proved something
(``success``), ran without completing (``attempted``), was not run for safety
(``safety_blocked``, only from the destructive-action classifier marker), was
found closed by an observed configuration (``closed_by_configuration``) or not
vulnerable (``not_vulnerable``), was not run because a precondition was missing
or the operator stopped (``skipped``), was not run because its result was
already in hand (``not_needed``), or was never reached (``not_reached``).
No outcome says a security product stopped a step.
"""

from __future__ import annotations

from typing import Any, Final, Mapping

from adscan_core.reporting.i18n import gettext, gettext_noop

#: Version stamped on every v2 event (``details["schema"]``).
EXECUTION_EVENT_SCHEMA: Final[int] = 2

# ── Stages ───────────────────────────────────────────────────────────────────
STAGE_RUN_STARTED: Final[str] = "run_started"
STAGE_STEP_STARTED: Final[str] = "step_started"
STAGE_STEP_FINISHED: Final[str] = "step_finished"
STAGE_RUN_FINISHED: Final[str] = "run_finished"
#: Work a step hands off to run after its own outcome is reported (the offline
#: password recovery of a replicated credential database, the lab
#: post-compromise actions). Emitted after the step's ``step_finished`` and,
#: for the last step, after ``run_finished``: the work is a follow-up of the
#: route, never part of how long the step took.
STAGE_FOLLOWUP_STARTED: Final[str] = "followup_started"
STAGE_FOLLOWUP_FINISHED: Final[str] = "followup_finished"
EXECUTION_STAGES: Final[frozenset[str]] = frozenset(
    {
        STAGE_RUN_STARTED,
        STAGE_STEP_STARTED,
        STAGE_STEP_FINISHED,
        STAGE_RUN_FINISHED,
        STAGE_FOLLOWUP_STARTED,
        STAGE_FOLLOWUP_FINISHED,
    }
)

# ── Follow-ups ───────────────────────────────────────────────────────────────
#: Offline recovery of the passwords behind the hashes a step obtained.
FOLLOWUP_OFFLINE_PASSWORD_RECOVERY: Final[str] = "offline_password_recovery"
#: The lab post-compromise actions (flag collection and the dump it needs).
FOLLOWUP_POST_COMPROMISE_ACTIONS: Final[str] = "post_compromise_actions"
#: Checking where credentials a dump obtained are reused (other hosts, domain).
FOLLOWUP_CREDENTIAL_REUSE_VALIDATION: Final[str] = "credential_reuse_validation"
#: Every follow-up kind with the line the run view prints while it runs. One
#: table, so the CLI and the web word a follow-up the same way.
FOLLOWUP_LABELS: Final[Mapping[str, str]] = {
    FOLLOWUP_OFFLINE_PASSWORD_RECOVERY: "Recovering passwords from the obtained hashes, offline",
    FOLLOWUP_POST_COMPROMISE_ACTIONS: "Running the post-compromise actions",
    FOLLOWUP_CREDENTIAL_REUSE_VALIDATION: "Checking where the obtained credentials are reused",
}
#: The run-view line for a follow-up kind this table does not know.
FOLLOWUP_FALLBACK_LABEL: Final[str] = "Running a follow-up of this route"


def followup_label(kind: str) -> str:
    """The run-view line for a follow-up ``kind`` (a generic line when unknown)."""
    return FOLLOWUP_LABELS.get(str(kind or ""), FOLLOWUP_FALLBACK_LABEL)

# ── Step kinds ───────────────────────────────────────────────────────────────
KIND_EXECUTABLE: Final[str] = "executable"
KIND_CONTEXTUAL: Final[str] = "contextual"
KIND_POLICY_BLOCKED: Final[str] = "policy_blocked"
STEP_KINDS: Final[frozenset[str]] = frozenset(
    {KIND_EXECUTABLE, KIND_CONTEXTUAL, KIND_POLICY_BLOCKED}
)

# ── Step outcomes ────────────────────────────────────────────────────────────
OUTCOME_SUCCESS: Final[str] = "success"
OUTCOME_ATTEMPTED: Final[str] = "attempted"
OUTCOME_SAFETY_BLOCKED: Final[str] = "safety_blocked"
OUTCOME_CLOSED_BY_CONFIGURATION: Final[str] = "closed_by_configuration"
OUTCOME_NOT_VULNERABLE: Final[str] = "not_vulnerable"
OUTCOME_SKIPPED: Final[str] = "skipped"
OUTCOME_NOT_REACHED: Final[str] = "not_reached"
#: READ-ONLY legacy outcome: a step an earlier build did not run because what it
#: would obtain was already held. The engine no longer writes it (a step runs
#: even when its material is held, CLAUDE.md), so it only renders the note an
#: older workspace carries. It never completes a route.
OUTCOME_NOT_NEEDED: Final[str] = "not_needed"
STEP_OUTCOMES: Final[frozenset[str]] = frozenset(
    {
        OUTCOME_SUCCESS,
        OUTCOME_ATTEMPTED,
        OUTCOME_SAFETY_BLOCKED,
        OUTCOME_CLOSED_BY_CONFIGURATION,
        OUTCOME_NOT_VULNERABLE,
        OUTCOME_SKIPPED,
        OUTCOME_NOT_NEEDED,
        OUTCOME_NOT_REACHED,
    }
)

# ── Steps not run because they were not needed (legacy, read only) ──────────
#: Edge-note key the engine writes on a step it deliberately did not run.
NOT_EXECUTED_REASON_KEY: Final[str] = "not_executed_reason"
#: The credential of the target account was already held. Written by builds
#: before 2026-11-26 only; kept so an older workspace still renders what
#: happened then. Nothing may write it again (locked by
#: ``tests/unit/cli/test_steps_execute_even_when_the_material_is_held.py``).
NOT_NEEDED_CREDENTIAL_ALREADY_HELD: Final[str] = "credential_already_held"

#: Every "not needed" reason, with the client wording each surface prints: the
#: step chip in the reports and the web (``label``) and the run summary
#: (``headline`` / ``detail``). One table, so no surface words it its own way.
NOT_NEEDED_REASONS: Final[Mapping[str, Mapping[str, str]]] = {
    NOT_NEEDED_CREDENTIAL_ALREADY_HELD: {
        "label": gettext_noop("Not needed, the account's credential was already held"),
        "headline": gettext_noop(
            "Not needed. The credential of the target account was already held, "
            "so nothing was changed on that account."
        ),
        "detail": gettext_noop("The path continued as that account with the credential already in hand."),
    },
}


def not_needed_reason(notes: Mapping[str, Any] | None) -> str:
    """The "not needed" reason recorded on a step, or ``""`` when there is none."""
    if not isinstance(notes, Mapping):
        return ""
    reason = str(notes.get(NOT_EXECUTED_REASON_KEY) or "").strip().lower()
    return reason if reason in NOT_NEEDED_REASONS else ""


# ── Steps declined before acting: the change could not be shown undoable ─────
#: A certificate step: no account could be established, by the CA itself, to
#: revoke the certificate there (reversible by construction, § 5.1).
NOT_EXECUTED_REVERSAL_NOT_PROVEN: Final[str] = "reversal_not_proven"
#: A certificate step whose every authority belongs to another domain and was
#: never contacted from this domain's collection. Nobody asked the CA whether a
#: certificate could be revoked, so "no account could be confirmed to revoke"
#: would be a second, weaker reason beside the true one (gate 15.1.0, ESC14 on a
#: parent-domain CA). Derived from the step's own publishing authorities by
#: :func:`declined_reason`, never stamped by a caller.
NOT_EXECUTED_AUTHORITY_NOT_CONTACTED: Final[str] = "authority_not_contacted"
#: A directory change: the policy allows no manual cleanup and the cleanup
#: account could not be confirmed to undo it in that domain.
NOT_EXECUTED_REVERT_NOT_PERMITTED: Final[str] = "revert_not_permitted"
#: An "Accounts and privileges" switch of the scan policy is off (the values
#: equal ``account_effects.AccountEffect.reason``; locked by a test).
NOT_EXECUTED_LOCAL_ADMIN_CREATION_OFF: Final[str] = "local_admin_creation_off"
NOT_EXECUTED_TIER0_ACCOUNT_CREATION_OFF: Final[str] = "tier0_account_creation_off"
NOT_EXECUTED_TIER0_GROUP_GRANT_OFF: Final[str] = "tier0_group_grant_off"
NOT_EXECUTED_COMPUTER_ACCOUNT_CREATION_OFF: Final[str] = "computer_account_creation_off"

#: A takeover of the account this assessment runs as: the one declared
#: exception to "a step runs even when its material is held" (founder decision
#: 2026-11-26). Equals ``adscan_core.scan_policy.execution.REASON_ASSESSMENT_START_CREDENTIAL``
#: (locked by a test); kept literal so this module stays import-light.
NOT_EXECUTED_ASSESSMENT_START_CREDENTIAL: Final[str] = "assessment_start_credential"

#: Every "declined before acting" reason, worded once for the run view, the
#: run record and the web relay. Never a failure (nothing was attempted) and
#: never "the step stopped": the step was deliberately not run.
DECLINED_REASONS: Final[Mapping[str, Mapping[str, str]]] = {
    NOT_EXECUTED_REVERSAL_NOT_PROVEN: {
        # The chip every report and the platform draw beside the step.
        "label": gettext_noop(
            "Not executed: no account could be confirmed to revoke the "
            "certificate on this certification authority."
        ),
        "headline": gettext_noop(
            "Not run. ADscan could not confirm that an account can revoke the "
            "certificate on this CA, so it requested none."
        ),
        "detail": gettext_noop(
            "The weakness is still reported. An account holding \"Issue and Manage "
            "Certificates\" on the CA closes this gap."
        ),
    },
    NOT_EXECUTED_AUTHORITY_NOT_CONTACTED: {
        "label": gettext_noop(
            "Not executed: the certificate authority belongs to another domain and was "
            "not contacted from this domain's collection."
        ),
        "headline": gettext_noop(
            "Not run. The certificate authority belongs to another domain and is assessed "
            "with that domain, so ADscan requested no certificate from it here."
        ),
        "detail": gettext_noop("The weakness is still reported."),
    },
    NOT_EXECUTED_ASSESSMENT_START_CREDENTIAL: {
        # Same wording as the route-gap label of this reason, so one translation.
        "label": gettext_noop(
            "Not executed: the assessment started with this account, so how an attacker "
            "would obtain it was mapped, not performed."
        ),
        "headline": gettext_noop(
            "Not run. This is the account the assessment runs as, so ADscan did not "
            "take it over."
        ),
        "detail": gettext_noop(
            "The route continued as that account, the credential supplied for this assessment."
        ),
    },
    NOT_EXECUTED_REVERT_NOT_PERMITTED: {
        "label": gettext_noop(
            "Not executed: the cleanup account could not be confirmed to undo this change."
        ),
        "headline": gettext_noop(
            "Not run. The scan policy accepts no manual cleanup, and the cleanup "
            "account could not be confirmed to undo this change."
        ),
        "detail": gettext_noop("The weakness is still reported."),
    },
    # The "Accounts and privileges" switches of the scan policy
    # (``adscan_core.scan_policy.account_effects``): one reason per switch, so
    # the chip names the setting that kept the step from running.
    NOT_EXECUTED_LOCAL_ADMIN_CREATION_OFF: {
        "label": gettext_noop(
            "Not executed: the scan policy does not allow creating a local "
            "administrator on a computer that is not a domain controller."
        ),
        "headline": gettext_noop(
            "Not run. The scan policy setting \"Create a local administrator on a "
            "computer that is not a domain controller\" is off."
        ),
        "detail": gettext_noop(
            "The weakness is still reported. The setting is off in this policy, either "
            "because it was turned off or because no account known before the scan could "
            "undo the change."
        ),
    },
    NOT_EXECUTED_TIER0_ACCOUNT_CREATION_OFF: {
        "label": gettext_noop(
            "Not executed: the scan policy does not allow creating a temporary account "
            "with domain-level privilege."
        ),
        "headline": gettext_noop(
            "Not run. The scan policy setting \"Create a temporary account with "
            "domain-level privilege\" is off."
        ),
        "detail": gettext_noop(
            "The weakness is still reported. The setting is off in this policy, either "
            "because it was turned off or because no account known before the scan could "
            "undo the change."
        ),
    },
    NOT_EXECUTED_TIER0_GROUP_GRANT_OFF: {
        "label": gettext_noop(
            "Not executed: the scan policy does not allow adding an existing account to "
            "a protected (Tier 0) group."
        ),
        "headline": gettext_noop(
            "Not run. The scan policy setting \"Add an existing account to a protected "
            "(Tier 0) group\" is off."
        ),
        "detail": gettext_noop(
            "The weakness is still reported. Removing the account from the group later "
            "would leave adminCount and the protected access list on it, so this setting "
            "is off unless you turn it on."
        ),
    },
    NOT_EXECUTED_COMPUTER_ACCOUNT_CREATION_OFF: {
        "label": gettext_noop(
            "Not executed: the scan policy does not allow creating computer accounts."
        ),
        "headline": gettext_noop(
            "Not run. The scan policy setting \"Create computer accounts\" is off."
        ),
        "detail": gettext_noop(
            "The weakness is still reported. The setting is off in this policy, either "
            "because it was turned off or because no account known before the scan could "
            "undo the change."
        ),
    },
}


def declined_reason(notes: Mapping[str, Any] | None, reasons: Any = ()) -> str:
    """The "declined before acting" reason of a step, or ``""``.

    Read from the step's notes (``not_executed_reason``) or, when a branch
    reported it as the step's reason, from ``reasons``. The ONE derivation every
    surface reads: a certificate step recorded as ``reversal_not_proven`` whose
    every authority was never contacted (another domain's CA) resolves to
    :data:`NOT_EXECUTED_AUTHORITY_NOT_CONTACTED`, so the chip and the AD CS
    data-gap note state the same single reason.
    """
    reason = ""
    if isinstance(notes, Mapping):
        token = str(notes.get(NOT_EXECUTED_REASON_KEY) or "").strip().lower()
        if token in DECLINED_REASONS:
            reason = token
    if not reason:
        for item in reasons or ():
            token = str(item or "").strip().lower()
            if token in DECLINED_REASONS:
                reason = token
                break
    if reason == NOT_EXECUTED_REVERSAL_NOT_PROVEN and isinstance(notes, Mapping):
        from adscan_core.reporting.adcs_finding_state import (  # noqa: PLC0415
            authorities_never_contacted,
        )

        if authorities_never_contacted(notes):
            return NOT_EXECUTED_AUTHORITY_NOT_CONTACTED
    return reason


def _translated(text: Any) -> str:
    """A table wording in the active report language (the tables keep their English)."""
    value = str(text or "")
    return gettext(value) if value else ""


def declined_explanation(reason: str) -> dict[str, str]:
    """The run-summary explanation of a step declined before acting."""
    entry = DECLINED_REASONS.get(str(reason or "").strip().lower()) or {}
    return {
        "code": "",
        "reason_code": str(reason or ""),
        "headline": gettext(str(entry.get("headline") or gettext_noop("Not run in this execution."))),
        "detail": _translated(entry.get("detail")),
        "next_step": "",
    }


def not_needed_explanation(reason: str) -> dict[str, str]:
    """The run-summary explanation shape for a step that was not needed."""
    entry = NOT_NEEDED_REASONS.get(str(reason or "").strip().lower()) or {}
    return {
        "code": "",
        "reason_code": str(reason or ""),
        "headline": gettext(str(entry.get("headline") or gettext_noop("Not needed in this run."))),
        "detail": _translated(entry.get("detail")),
        "next_step": "",
    }

# ── Run results ──────────────────────────────────────────────────────────────
#: Every executable step succeeded.
RESULT_COMPLETED: Final[str] = "completed"
#: At least one step succeeded, the path did not complete.
RESULT_PARTIAL: Final[str] = "partial"
#: No step succeeded.
RESULT_STOPPED: Final[str] = "stopped"
#: The run never started a step (refused by a readiness gate or by the operator).
RESULT_NOT_STARTED: Final[str] = "not_started"
RUN_RESULTS: Final[frozenset[str]] = frozenset(
    {RESULT_COMPLETED, RESULT_PARTIAL, RESULT_STOPPED, RESULT_NOT_STARTED}
)

# ── Run result sentences ─────────────────────────────────────────────────────
#: How a route's run result names the steps after its stop, says it left no
#: change, and names a change it announced and then withdrew because it was
#: never applied. One wording for the CLI panel and the web console: the engine
#: stamps these sentences into the ``run_finished`` summary
#: (``not_reached_sentence``, ``no_changes_sentence``, each
#: ``withdrawn_changes[*].sentence``) and both surfaces print them as given.
NOT_REACHED_IN_RUN_PREFIX: Final[str] = "Not reached in this run: "
NO_CHANGES_LEFT_SENTENCE: Final[str] = "No changes were left in the environment."
WITHDRAWN_CHANGE_PREFIX: Final[str] = "Announced and not applied, nothing to undo: "


def not_reached_in_run_sentence(techniques: Any) -> str:
    """``Not reached in this run: A, B``, or ``""`` when no step was left unreached.

    Args:
        techniques: The technique names of the steps after the stop, in route
            order (blank names are skipped).
    """
    names = [str(name or "").strip() for name in (techniques or ())]
    names = [name for name in names if name]
    if not names:
        return ""
    return NOT_REACHED_IN_RUN_PREFIX + ", ".join(names)


def withdrawn_change_sentence(kind: Any, target: Any) -> str:
    """``Announced and not applied, nothing to undo: <kind> on <target>``."""
    kind_text = str(kind or "").strip()
    target_text = str(target or "").strip()
    if kind_text and target_text:
        return f"{WITHDRAWN_CHANGE_PREFIX}{kind_text} on {target_text}"
    return WITHDRAWN_CHANGE_PREFIX + (kind_text or target_text)


# ── Execution modes ──────────────────────────────────────────────────────────
MODE_CONTINUOUS: Final[str] = "continuous"
MODE_STEP: Final[str] = "step"
EXECUTION_MODES: Final[frozenset[str]] = frozenset({MODE_CONTINUOUS, MODE_STEP})

#: ``context["decision"]`` of the retired "how to run this route" question.
#: Nothing asks it since 2026-11-27 (a route where a person decides is walked
#: one step at a time); kept so a reader of older events recognises it.
DECISION_EXECUTION_MODE: Final[str] = "attack_path_execution_mode"
#: ``context["decision"]`` of the per-step confirmation in step mode. Its
#: context carries ``step_card`` (``attack_path_step_walk.build_step_card``).
DECISION_STEP_GATE: Final[str] = "attack_path_step_gate"
#: ``context["decision"]`` of the approval a step-mode run asks for a change made
#: INSIDE an approved step (e.g. the SQL Server command-execution setting). It is
#: deliberately NOT run-owned: the console shows it as its own approve-or-skip
#: decision beside the run panel.
DECISION_CHANGE_GATE: Final[str] = "attack_path_change_gate"

#: Keys of a v2 event's ``details`` that every relay hop must forward verbatim.
#: Mirrored by ``appliance/celery/adscan_celery/tasks.py`` (contract-tested).
EXECUTION_RELAY_KEYS: Final[tuple[str, ...]] = ("schema", "run_id", "execution")

_PROVEN_STATUSES: Final[frozenset[str]] = frozenset(
    {"success", "succeeded", "exploited", "domain_compromised", "completed"}
)
_ATTEMPTED_STATUSES: Final[frozenset[str]] = frozenset(
    {"attempted", "failed", "error", "partial", "aborted"}
)


def outcome_from_status(status: Any, notes: Mapping[str, Any] | None = None) -> str:
    """Map a persisted step status (and its notes) to a step outcome.

    ``blocked`` only becomes ``safety_blocked`` when the destructive-action
    classifier stamped ``blocked_kind = dangerous_destructive``; any other
    ``blocked`` is a step that was not run for a missing precondition
    (``skipped``). This mirrors the report's bucket rule, so the live view and
    the deliverable never disagree on what a stop means.
    """

    token = str(status or "").strip().lower()
    notes = notes or {}
    blocked_kind = str(notes.get("blocked_kind") or "").strip().lower()
    if token in _PROVEN_STATUSES:
        return OUTCOME_SUCCESS
    if token not in _ATTEMPTED_STATUSES and not_needed_reason(notes):
        # Put back to "discovered" with the reason: deliberately not run.
        return OUTCOME_NOT_NEEDED
    if token not in _ATTEMPTED_STATUSES and declined_reason(notes):
        # Declined before acting (the change could not be shown undoable).
        return OUTCOME_SKIPPED
    if token == "closed_by_configuration":
        return OUTCOME_CLOSED_BY_CONFIGURATION
    if token == "not_vulnerable":
        return OUTCOME_NOT_VULNERABLE
    if token == "blocked":
        if blocked_kind == "dangerous_destructive":
            return OUTCOME_SAFETY_BLOCKED
        return OUTCOME_SKIPPED
    if token in {"unavailable", "unsupported", "cancelled", "skipped"}:
        return OUTCOME_SKIPPED
    if token in _ATTEMPTED_STATUSES:
        return OUTCOME_ATTEMPTED
    return ""


def is_terminal_outcome(outcome: Any) -> bool:
    """Return whether ``outcome`` is a known step outcome."""

    return str(outcome or "") in STEP_OUTCOMES


def summarize_run_result(outcomes: list[str], *, executable_total: int) -> str:
    """Return the run result for the ordered outcomes of its executable steps."""

    if not any(outcome in {OUTCOME_SUCCESS, OUTCOME_ATTEMPTED} for outcome in outcomes) and not any(
        outcome in {OUTCOME_SAFETY_BLOCKED, OUTCOME_CLOSED_BY_CONFIGURATION, OUTCOME_NOT_VULNERABLE}
        for outcome in outcomes
    ):
        return RESULT_NOT_STARTED
    succeeded = sum(1 for outcome in outcomes if outcome == OUTCOME_SUCCESS)
    # Only steps that RAN and succeeded complete a route. A step not run (a
    # legacy "not needed" note, written when a held credential skipped the
    # step) was not validated, so the route reads partial.
    if executable_total > 0 and succeeded >= executable_total:
        return RESULT_COMPLETED
    if succeeded > 0:
        return RESULT_PARTIAL
    return RESULT_STOPPED


def sanitize_execution_block(value: Any, *, depth: int = 0) -> Any:
    """Return a JSON-safe copy of an ``execution`` block for relay hops.

    Keeps dicts, lists, strings, numbers, booleans and ``None``; drops anything
    else. Depth-capped so a malformed artifact cannot blow up a relay.
    """

    if depth > 6:
        return None
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {
            str(key): sanitize_execution_block(item, depth=depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_execution_block(item, depth=depth + 1) for item in value]
    return None


def relay_fields(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Extract the v2 fields every relay hop forwards, sanitized.

    Returns an empty dict for a legacy (v1) event so a hop can splat it
    unconditionally.
    """

    if not isinstance(details, Mapping):
        return {}
    schema = details.get("schema")
    if not isinstance(schema, int) or schema < EXECUTION_EVENT_SCHEMA:
        return {}
    execution = details.get("execution")
    return {
        "schema": schema,
        "run_id": str(details.get("run_id") or "").strip() or None,
        "execution": sanitize_execution_block(execution) if isinstance(execution, Mapping) else None,
    }


__all__ = [
    "NOT_REACHED_IN_RUN_PREFIX",
    "NO_CHANGES_LEFT_SENTENCE",
    "WITHDRAWN_CHANGE_PREFIX",
    "not_reached_in_run_sentence",
    "withdrawn_change_sentence",
    "FOLLOWUP_CREDENTIAL_REUSE_VALIDATION",
    "FOLLOWUP_LABELS",
    "FOLLOWUP_OFFLINE_PASSWORD_RECOVERY",
    "FOLLOWUP_POST_COMPROMISE_ACTIONS",
    "STAGE_FOLLOWUP_FINISHED",
    "STAGE_FOLLOWUP_STARTED",
    "followup_label",
    "DECISION_EXECUTION_MODE",
    "DECISION_STEP_GATE",
    "EXECUTION_EVENT_SCHEMA",
    "EXECUTION_MODES",
    "EXECUTION_RELAY_KEYS",
    "EXECUTION_STAGES",
    "KIND_CONTEXTUAL",
    "KIND_EXECUTABLE",
    "KIND_POLICY_BLOCKED",
    "MODE_CONTINUOUS",
    "MODE_STEP",
    "OUTCOME_ATTEMPTED",
    "OUTCOME_CLOSED_BY_CONFIGURATION",
    "OUTCOME_NOT_NEEDED",
    "OUTCOME_NOT_REACHED",
    "DECLINED_REASONS",
    "NOT_EXECUTED_REASON_KEY",
    "NOT_EXECUTED_REVERSAL_NOT_PROVEN",
    "NOT_EXECUTED_AUTHORITY_NOT_CONTACTED",
    "NOT_EXECUTED_REVERT_NOT_PERMITTED",
    "declined_explanation",
    "declined_reason",
    "NOT_EXECUTED_ASSESSMENT_START_CREDENTIAL",
    "NOT_NEEDED_CREDENTIAL_ALREADY_HELD",
    "NOT_NEEDED_REASONS",
    "not_needed_reason",
    "not_needed_explanation",
    "OUTCOME_NOT_VULNERABLE",
    "OUTCOME_SAFETY_BLOCKED",
    "OUTCOME_SKIPPED",
    "OUTCOME_SUCCESS",
    "RESULT_COMPLETED",
    "RESULT_NOT_STARTED",
    "RESULT_PARTIAL",
    "RESULT_STOPPED",
    "RUN_RESULTS",
    "STAGE_RUN_FINISHED",
    "STAGE_RUN_STARTED",
    "STAGE_STEP_FINISHED",
    "STAGE_STEP_STARTED",
    "STEP_KINDS",
    "STEP_OUTCOMES",
    "is_terminal_outcome",
    "outcome_from_status",
    "relay_fields",
    "sanitize_execution_block",
    "summarize_run_result",
]
