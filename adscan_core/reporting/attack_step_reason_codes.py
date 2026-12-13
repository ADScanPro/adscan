"""Structured reason codes for an attack step's non-proven outcome.

An attack step has a SMALL, closed top-level status vocabulary (``success`` /
``attempted`` / ``blocked`` / ...), where each value is a distinct machine
consequence. That vocabulary deliberately does NOT encode WHY a step stopped: a
Kerberoast whose hash was captured but not cracked, an authentication that was
rejected, and a host that was never reachable all land on the same top-level
``attempted`` status. Overloading the status set with a token per cause would
explode it and break every consumer that switches on the small set.

The reason code is the second level: a structured, closed enum describing WHY
an ``attempted`` (or otherwise non-proven) step did not complete, stamped onto
the step / edge WITHOUT changing the top-level status. It is the one field that
carries the cause to the client, so a report and the web CTEM can tell the
reader "the hash is captured, the password was not recovered" instead of a bare
"stopped at Kerberoasting".

Pure data: an enum plus a code -> client-note map and a small render-ready view.
No IO, no console, no network. Safe to import from ``adscan_core``, the LITE
runtime, the PRO report renderer, and the web backend alike, mirroring
:mod:`adscan_core.reporting.adcs_finding_state`. The web backend (a separate
process that must never import ``adscan_internal``) reads the stamped code back
from the ingested edge notes and renders the SAME note the deliverable does, so
the two surfaces cannot word the same cause differently.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from adscan_core.reporting.i18n import gettext, gettext_noop

#: Key the reason code is stamped under, on a step's ``details`` dict, on an
#: attack-graph edge's ``notes`` dict, and (once ingested) in the web's
#: ``properties.graph_notes``. One name so the writer, the PDF report and the web
#: CTEM cannot drift apart on where the value lives.
REASON_CODE_KEY = "reason_code"


class ReasonCode(str, Enum):
    """Why a non-proven attack step did not complete.

    A ``str`` enum so a member is JSON-serialisable as its value and compares
    equal to the raw token a consumer reads back from persisted notes.
    """

    #: A roastable hash was captured, but the password was not recovered with the
    #: engagement wordlist. The weakness is proven (the account is roastable and
    #: we hold the material); only the offline crack did not land.
    CRACK_FAILED = "crack_failed"
    #: A roastable hash was captured and a recovery pass ran against it, but the
    #: pass stopped at its time budget before working through its candidates. A
    #: bounded computation, never "the password held": what the pass did not
    #: reach is untested, so the account is not shown to have a strong password.
    CRACK_TIME_CAPPED = "crack_time_capped"
    #: A crackable hash was captured and no recovery pass has finished against it
    #: yet. Nothing is said about the password: it is untested, not strong.
    CRACK_PENDING = "crack_pending"
    #: A roastable hash was captured and no password recovery pass ran against
    #: it in this assessment (none was started, and none is running). Nothing is
    #: said about the password: it is untested, not strong.
    CRACK_NOT_RUN = "crack_not_run"
    #: A roastable hash was captured, but no password recovery engine could run
    #: on the assessment host (no compute device, no engine installed). A limit
    #: of the assessment host, never a finding about the environment.
    CRACK_ENGINE_UNAVAILABLE = "crack_engine_unavailable"
    #: A roastable hash was captured and the operator chose not to run password
    #: recovery against it in this assessment.
    CRACK_SKIPPED_BY_OPERATOR = "crack_skipped_by_operator"
    #: An ADCS certificate was issued from a vulnerable template, but Pass-the-
    #: Certificate authentication with it did not complete. The template is still
    #: proven vulnerable; the authentication step is what stopped.
    CERT_ISSUED_NOT_AUTHED = "cert_issued_not_authed"
    #: Authentication did not succeed with the credential in hand.
    AUTH_FAILED = "auth_failed"
    #: The target host was not reachable from the current vantage point.
    TARGET_UNREACHABLE = "target_unreachable"
    #: The target refused the request outright.
    REJECTED = "rejected"
    #: No suitable relay target was available to complete the attack.
    NO_RELAY_TARGET = "no_relay_target"
    #: ADscan ran a command through a logged-on session but could not confirm it
    #: executed as that user. The session follow-up (a ScheduledTask identity
    #: hand-off) ran its check and the host returned a refusal or no output, so
    #: the step is honest that it did not run as the intended principal.
    SESSION_HANDOFF_FAILED = "session_handoff_failed"
    #: A credential dump ran and did not finish, so no secrets were recovered.
    #: The dump operation itself did not complete (the host closed the read, a
    #: hive could not be opened or parsed). Distinct from a dump that completed
    #: and simply did not hold the account this path needed.
    DUMP_FAILED = "dump_failed"
    #: The step ran and recovered no usable credential for the target account.
    #: A dump that completed without the needed account, a spray that found no
    #: valid password, a roast whose material never yielded a credential. The
    #: step did run; it produced nothing this path can continue with.
    CREDENTIAL_NOT_RECOVERED = "credential_not_recovered"
    #: A coercion request was sent, but the target never authenticated back.
    COERCION_NO_CALLBACK = "coercion_no_callback"
    #: The scanning host could not open the local listener the step needs (a
    #: relay or capture port already in use on the host, or refused to it), so
    #: the target was never asked to authenticate. A limit of the assessment
    #: host: it says nothing about the environment and never credits a control.
    LISTENER_UNAVAILABLE = "listener_unavailable"
    #: This step is not automated and was not executed in this run.
    NOT_AUTOMATED = "not_automated"
    #: Something the step needs before it can act (a target account, the data
    #: that addresses the target) was not available in this run.
    PRECONDITION_MISSING = "precondition_missing"
    #: A step that requests a service ticket on behalf of another account found
    #: nobody it may impersonate on the target: the domain controller's own
    #: account and every Domain Admin are protected, marked as sensitive, or
    #: refused a network logon there. The delegation exists; this run could not
    #: use it.
    NO_IMPERSONATION_PRINCIPAL = "no_impersonation_principal"
    #: The step proved the write it needs (it changed the object and the change
    #: took), but the change was removed before its effect could run on the
    #: target, so execution there was not observed. The GPO Immediate Scheduled
    #: Task plant reverted inline is the case: write access to the GPO is
    #: proven, code execution on the computers it applies to is not.
    WRITE_PROVEN_EXECUTION_NOT_OBSERVED = "write_proven_execution_not_observed"
    #: The GPO Immediate Scheduled Task was planted, but a read-back of the GPO
    #: in SYSVOL did not find the item ADscan wrote (with the item-level target
    #: it set), so the write did not persist where it would apply. Write access
    #: is still proven; the change was not published.
    GPO_PLANT_NOT_PERSISTED = "gpo_plant_not_persisted"
    #: The GPO item was written, but the GPO version did not advance consistently
    #: (the directory ``versionNumber`` and the SYSVOL ``GPT.ini`` version did not
    #: both increment and match, or the Preferences client-side-extension GUIDs
    #: were not registered), so clients would not pick the change up.
    GPO_PLANT_VERSION_NOT_ADVANCED = "gpo_plant_version_not_advanced"
    #: The GPO item was published on the DC ADscan wrote to, but had not yet
    #: replicated to the DC the target computer reads policy from, so the target
    #: would not apply it within the wait.
    GPO_PLANT_NOT_REPLICATED = "gpo_plant_not_replicated"
    #: The GPO item was published and verified, ADscan waited the computer's
    #: expected refresh window, and the change was not observed applying on the
    #: target within the wait. The client sentence names the window and the wait;
    #: it is worded in ``route_execution_gap.gpo_refresh_window_sentence``.
    GPO_REFRESH_NOT_OBSERVED_IN_WINDOW = "gpo_refresh_not_observed_in_window"
    #: The GPO item was published and verified, but ADscan's checks did not cover
    #: the computer's whole refresh window (the wait cap is shorter than the
    #: window after a refresh that could not be forced, or the checks could not
    #: be made), so whether the policy applied is NOT OBSERVED. Never worded as
    #: "did not apply"; the sentence names what was covered and the window.
    GPO_CHECKS_ENDED_BEFORE_REFRESH_WINDOW = "gpo_checks_ended_before_refresh_window"
    #: The created account was never seen during the wait, but the cleanup found
    #: and removed it by name, so the policy DID apply. The step stays attempted
    #: (no sign-in as the account proved its administrator rights).
    GPO_ACCOUNT_FOUND_AT_CLEANUP = "gpo_account_found_at_cleanup"
    #: The operator stopped the GPOImmediateTask wait during the scan. The planted
    #: change was reverted; the step is attempted, never a finding about the
    #: environment.
    GPO_WAIT_STOPPED_BY_OPERATOR = "gpo_wait_stopped_by_operator"
    #: The created local administrator was NOT observed by authenticating within
    #: the wait, but the read-only revert-time check found it present on the
    #: target: the task did run, so the reach is proven; confirmation came from
    #: the revert-time check rather than the in-wait poll.
    GPO_CONFIRMED_AT_REVERT = "gpo_confirmed_at_revert"
    #: Operating-system commands ran on the host, and the escalation to the
    #: highest local privilege was tried with every technique that applies to
    #: the account the commands run as, without reaching it. Says what ran and
    #: did not land; never credits a control.
    ESCALATION_NOT_REACHED = "escalation_not_reached"
    #: The escalation reached the highest local privilege, but the temporary
    #: account it created could not be added to the administrators group, so
    #: the route was not continued with it.
    ADMIN_GROUP_ADD_FAILED = "admin_group_add_failed"
    #: The step ran and did not complete, and nothing the scan recorded states
    #: the cause with certainty. The neutral category: it never guesses a cause
    #: and never credits a defensive control (Exposure-Validation doctrine).
    #: Every attempted step that no other category explains carries this one,
    #: so no attempted step reaches a client without a reason.
    CAUSE_NOT_RECORDED = "cause_not_recorded"


#: Client-facing note for each reason code, worded once here and read by every
#: surface. English, anti-slop (no em-dash, no offensive-tool names): the cause
#: is stated vendor-neutrally, so the prose is safe in a paid deliverable.
_REASON_CODE_NOTES: dict[str, str] = {
    ReasonCode.CRACK_FAILED.value: gettext_noop(
        "Hash captured; password not recovered with the engagement wordlist. "
        "A stronger offline attack may succeed."
    ),
    ReasonCode.CRACK_TIME_CAPPED.value: gettext_noop(
        "Hash captured; the password recovery pass stopped at its time budget "
        "before trying every candidate, so the password is not shown to be strong."
    ),
    ReasonCode.CRACK_PENDING.value: gettext_noop(
        "Hash captured; no password recovery pass has finished against it yet, "
        "so nothing is known about the password."
    ),
    ReasonCode.CRACK_NOT_RUN.value: gettext_noop(
        "Hash captured; no password recovery pass ran against it in this "
        "assessment, so nothing is known about the password."
    ),
    ReasonCode.CRACK_ENGINE_UNAVAILABLE.value: gettext_noop(
        "Hash captured; no password recovery engine could run on the assessment "
        "host, so the password was not tested. This is a limit of the assessment "
        "host, not a finding about the environment."
    ),
    ReasonCode.CRACK_SKIPPED_BY_OPERATOR.value: gettext_noop(
        "Hash captured; the operator chose not to run password recovery against "
        "it in this assessment, so the password was not tested."
    ),
    ReasonCode.CERT_ISSUED_NOT_AUTHED.value: gettext_noop(
        "Certificate issued (the template is vulnerable); authentication with it "
        "did not complete."
    ),
    ReasonCode.AUTH_FAILED.value: gettext_noop(
        "Authentication did not succeed with the credential in hand."
    ),
    ReasonCode.TARGET_UNREACHABLE.value: gettext_noop(
        "The target host was not reachable from the current vantage point."
    ),
    ReasonCode.REJECTED.value: gettext_noop("The target refused the request."),
    ReasonCode.NO_RELAY_TARGET.value: gettext_noop(
        "No suitable relay target was available to complete the attack."
    ),
    ReasonCode.SESSION_HANDOFF_FAILED.value: gettext_noop(
        "A command was run through the logged-on session, but it did not run as "
        "the session's user, so the session could not be used as that principal."
    ),
    ReasonCode.DUMP_FAILED.value: gettext_noop(
        "The credential dump did not complete, so no secrets were recovered "
        "from the host."
    ),
    ReasonCode.CREDENTIAL_NOT_RECOVERED.value: gettext_noop(
        "The step ran and recovered no usable credential for the target account."
    ),
    ReasonCode.COERCION_NO_CALLBACK.value: gettext_noop(
        "The coercion request was sent, but the target never authenticated back."
    ),
    ReasonCode.LISTENER_UNAVAILABLE.value: gettext_noop(
        "The scanning host could not open the listener this step needs, so the "
        "target was never asked to authenticate. This is a limit of the "
        "assessment host, not a finding about the environment."
    ),
    ReasonCode.NOT_AUTOMATED.value: gettext_noop(
        "This step is not automated and was not run; the manual command above "
        "validates it by hand."
    ),
    ReasonCode.PRECONDITION_MISSING.value: gettext_noop(
        "Something the step needs before it can act was not available in this "
        "run, so it stopped before acting on the target."
    ),
    ReasonCode.NO_IMPERSONATION_PRINCIPAL.value: gettext_noop(
        "The delegation is in place, but no account could be impersonated "
        "through it in this run. The target's own account and every Domain "
        "Admin are protected, marked as sensitive, or were refused a logon there."
    ),
    ReasonCode.WRITE_PROVEN_EXECUTION_NOT_OBSERVED.value: gettext_noop(
        "Write access to the Group Policy object is proven. The test change was "
        "removed before any computer applied it, so it was not observed running "
        "on the target."
    ),
    ReasonCode.GPO_PLANT_NOT_PERSISTED.value: gettext_noop(
        "Write access to the Group Policy object is proven, but a read-back did "
        "not find the change in the policy store, so it was not published to the "
        "computers the policy applies to."
    ),
    ReasonCode.GPO_PLANT_VERSION_NOT_ADVANCED.value: gettext_noop(
        "Write access to the Group Policy object is proven, but the policy "
        "version did not advance consistently after the change, so computers "
        "would not pick it up."
    ),
    ReasonCode.GPO_PLANT_NOT_REPLICATED.value: gettext_noop(
        "The change was published on one domain controller but had not yet "
        "replicated to the one this computer reads policy from, so it was not "
        "applied within the wait."
    ),
    ReasonCode.GPO_REFRESH_NOT_OBSERVED_IN_WINDOW.value: gettext_noop(
        "The change was published and ADscan checked the computer through its "
        "expected Group Policy refresh window without seeing the change apply."
    ),
    ReasonCode.GPO_CHECKS_ENDED_BEFORE_REFRESH_WINDOW.value: gettext_noop(
        "The change was published, but ADscan's checks did not cover the "
        "computer's whole Group Policy refresh window, so whether the change "
        "applied was not observed."
    ),
    ReasonCode.GPO_ACCOUNT_FOUND_AT_CLEANUP.value: gettext_noop(
        "ADscan did not see the change apply during the wait, but when it undid "
        "the change it found and removed the account the policy had created, so "
        "the policy did apply."
    ),
    ReasonCode.GPO_WAIT_STOPPED_BY_OPERATOR.value: gettext_noop(
        "The operator stopped the wait for this computer to apply the Group "
        "Policy change. The change was reverted."
    ),
    ReasonCode.GPO_CONFIRMED_AT_REVERT.value: gettext_noop(
        "The created administrator was confirmed present on the target when the "
        "change was undone, so the policy did apply; confirmation came from the "
        "cleanup check rather than the in-wait poll."
    ),
    ReasonCode.ESCALATION_NOT_REACHED.value: gettext_noop(
        "Commands ran on the host, but the escalation to full control of the host "
        "did not succeed with the techniques that apply to the account the "
        "commands run as."
    ),
    ReasonCode.ADMIN_GROUP_ADD_FAILED.value: gettext_noop(
        "The escalation reached full control of the host, but the temporary "
        "account it created could not be added to the administrators group, so "
        "the route was not continued with it."
    ),
    ReasonCode.CAUSE_NOT_RECORDED.value: gettext_noop(
        "The step was run and did not complete. The scan recorded no cause it "
        "can state with certainty."
    ),
}

#: The closed set of valid reason-code tokens.
VALID_REASON_CODES: frozenset[str] = frozenset(_REASON_CODE_NOTES)


def normalize_reason_code(code: Any) -> str:
    """Return the canonical reason-code token, or ``""`` when not a known code.

    Accepts a :class:`ReasonCode`, its string value, or any token in any casing.
    An unknown / missing value yields ``""`` so a consumer can treat "no reason
    recorded" and "unrecognised token" identically (render nothing), never raise.
    """

    if isinstance(code, ReasonCode):
        return code.value
    token = str(code or "").strip().lower()
    return token if token in VALID_REASON_CODES else ""


def reason_code_client_note(code: Any) -> str:
    """Return the client-facing note for a reason code, or ``""`` when unknown."""

    note = _REASON_CODE_NOTES.get(normalize_reason_code(code), "")
    return gettext(note) if note else ""


def reason_code_view(code: Any) -> dict[str, Any]:
    """Return the render-ready view of a reason code.

    The one shape the writeup, the PDF report and the web CTEM all read, so the
    same cause is worded identically wherever a client meets it:

      * ``has_reason`` - whether to surface a reason line at all;
      * ``reason_code`` - the machine token (``crack_failed`` / ...);
      * ``client_note`` - the client-facing sentence.

    An absent / unrecognised code yields ``has_reason=False`` so a step with no
    recorded reason renders exactly as it did before.
    """

    token = normalize_reason_code(code)
    note = _REASON_CODE_NOTES.get(token, "")
    if not token or not note:
        return {"has_reason": False, "reason_code": "", "client_note": ""}
    return {"has_reason": True, "reason_code": token, "client_note": gettext(note)}


__all__ = [
    "REASON_CODE_KEY",
    "ReasonCode",
    "VALID_REASON_CODES",
    "normalize_reason_code",
    "reason_code_client_note",
    "reason_code_view",
]
