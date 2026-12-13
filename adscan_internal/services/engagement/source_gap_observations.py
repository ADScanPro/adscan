"""Record when a domain-level source was not read, at the code that read it.

Some detector families are decided from a source a completed run can still
leave unread: the Group Policy files in SYSVOL (a template the account cannot
open), a pre-authentication probe of the domain controller that got no
definitive answer, the coerced capture that reveals the NTLM version, the web
enrollment endpoint of a certification authority. An item from such a family
that is absent from a later run was not observed absent when its source was not
read, so its absence is not a fix.

These families are not ``instrumented`` (``adscan_core.engagement.detectors``):
they do not record an observation for every outcome of every run. Each records
its own observation when it ran, and in particular when its source could not be
read (``not_assessed``) or was read only in part (complete is ``False``).
Reconciliation honours a recorded gap through ``recorded_gap_checks``
(``adscan_core.engagement.specs.spec_for``), and
``tests/unit/core/engagement/test_source_declarations.py`` locks each family to
the call site that records it (``RECORDS_ITS_GAP``).

Every builder here is pure (no IO, no shell) so its verdict is unit-testable;
the ``observe_*`` wrapper hands it to ``coverage_recorder.note_observation`` and
never raises: coverage must never break the scan.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from adscan_core import telemetry
from adscan_core.engagement.observations import Outcome
from adscan_core.rich_output import print_exception

#: Detector check ids (``adscan_core.engagement.detectors``). Persisted in
#: observation records, so an id is never renamed.
CHECK_MACHINE_PASSWORD_ROTATION = "policy.machine_password_rotation"
CHECK_GPP_HUNT = "hunt.gpp"
CHECK_LDAP_ANONYMOUS = "probe.ldap_anonymous"
CHECK_SMB_NULL_SESSION = "probe.smb_null_session"
CHECK_NTLMV1 = "probe.ntlmv1"

#: Coverage reasons recorded on the family's observation (stable codes).
REASON_SYSVOL_NOT_READ = "sysvol_not_read"
REASON_SYSVOL_PARTLY_READ = "sysvol_templates_not_read"
REASON_SYSVOL_OUT_OF_SCOPE = "sysvol_outside_engagement_scope"
REASON_GPP_DENIED = "group_policy_files_not_readable"
REASON_GPP_UNREACHABLE = "domain_controller_not_reachable"
REASON_GPP_OUT_OF_SCOPE = "domain_controllers_outside_engagement_scope"
REASON_GPP_PARTIAL = "group_policy_walk_cut_short"
REASON_DC_NOT_ANSWERED = "dc_probe_not_answered"
REASON_DC_OUT_OF_SCOPE = "dc_outside_engagement_scope"


@dataclass(frozen=True)
class SourceObservation:
    """One family's observation for one run, as ``note_observation`` keywords."""

    check_id: str
    outcome: Outcome
    complete: bool
    reason: str = ""

    def as_fields(self) -> dict[str, Any]:
        """Keyword arguments for ``note_observation`` (domain-scoped)."""
        return {
            "scope_kind": "domain",
            "complete": self.complete,
            "examined": 1 if self.outcome in (Outcome.CLEAR, Outcome.FINDING) else 0,
            "total": 1,
            "reason": "" if self.complete else self.reason,
        }


def _note(shell: Any, domain: str, observation: Optional[SourceObservation]) -> None:
    """Hand an observation to the run's recorder. Never raises."""
    if observation is None:
        return
    try:
        from adscan_internal.services.engagement.coverage_recorder import (  # noqa: PLC0415
            note_observation,
        )

        note_observation(
            shell,
            observation.check_id,
            observation.outcome,
            domain=domain,
            **observation.as_fields(),
        )
    except Exception as exc:  # noqa: BLE001 - coverage never breaks the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


# -- SYSVOL: machine-account password rotation ---------------------------------


def build_machine_password_rotation_observation(
    policy: Any, *, finding: bool, out_of_scope: bool = False
) -> SourceObservation:
    """The rotation family's observation from one SYSVOL template read.

    Args:
        policy: The ``MachinePasswordPolicy`` the read returned, or ``None``
            when the SYSVOL session could not be opened.
        finding: Whether the scan's own grader emitted a rotation finding.
        out_of_scope: The engagement scope kept the SYSVOL read out.
    """
    if out_of_scope:
        return SourceObservation(
            CHECK_MACHINE_PASSWORD_ROTATION,
            Outcome.NOT_ASSESSED,
            False,
            REASON_SYSVOL_OUT_OF_SCOPE,
        )
    if policy is None or int(getattr(policy, "inspected_gpos", 0) or 0) == 0:
        return SourceObservation(
            CHECK_MACHINE_PASSWORD_ROTATION,
            Outcome.NOT_ASSESSED,
            False,
            REASON_SYSVOL_NOT_READ,
        )
    complete = int(getattr(policy, "unread_gpos", 0) or 0) == 0
    return SourceObservation(
        CHECK_MACHINE_PASSWORD_ROTATION,
        Outcome.FINDING if finding else Outcome.CLEAR,
        complete,
        REASON_SYSVOL_PARTLY_READ,
    )


def observe_machine_password_rotation(
    shell: Any,
    domain: str,
    policy: Any,
    *,
    finding: bool,
    out_of_scope: bool = False,
) -> None:
    """Record the SYSVOL rotation read, its gap included. Never raises."""
    _note(
        shell,
        domain,
        build_machine_password_rotation_observation(
            policy, finding=finding, out_of_scope=out_of_scope
        ),
    )


# -- SYSVOL: Group Policy Preferences credential hunt ---------------------------


def build_gpp_hunt_observation(result: Any) -> Optional[SourceObservation]:
    """The GPP hunt's observation from one ``GPPHarvestResult``.

    ``done`` is a definitive walk (a finding when it recovered a credential,
    clear otherwise), complete unless a time or file budget cut the walk short.
    Any other status means the policy files were not read: denied, no domain
    controller reachable, or every controller outside the engagement scope.
    """
    if result is None:
        return None
    status = str(getattr(result, "status", "") or "")
    has_findings = bool(getattr(result, "has_findings", False))
    if status == "done" or has_findings:
        incomplete = bool(getattr(result, "incomplete", False))
        return SourceObservation(
            CHECK_GPP_HUNT,
            Outcome.FINDING if has_findings else Outcome.CLEAR,
            not incomplete,
            REASON_GPP_PARTIAL,
        )
    error = str(getattr(result, "error", "") or "").lower()
    if status == "skipped":
        reason = REASON_GPP_OUT_OF_SCOPE if "scope" in error else REASON_GPP_UNREACHABLE
    elif status == "denied":
        reason = REASON_GPP_DENIED
    else:
        reason = REASON_GPP_UNREACHABLE
    return SourceObservation(CHECK_GPP_HUNT, Outcome.NOT_ASSESSED, False, reason)


def observe_gpp_hunt(shell: Any, domain: str, result: Any) -> None:
    """Record the GPP hunt's read of the policy files, its gap included."""
    _note(shell, domain, build_gpp_hunt_observation(result))


# -- Pre-authentication probes of the domain controller --------------------------

#: Probe statuses that are a definitive answer from the domain controller.
_DEFINITIVE_OPEN = "open"
_DEFINITIVE_REFUSED = "denied"


def build_dc_probe_observation(check_id: str, results: Any) -> Optional[SourceObservation]:
    """A pre-authentication probe family's observation from its probe results.

    ``results`` is one probe result or a sequence of them (the null-session
    probe may be aimed at several hosts). A probe that found the surface open
    anywhere is a finding; a definitive refusal everywhere it answered is clear;
    no definitive answer at all (a timeout, an unreachable controller, an
    unclassified error, a probe the engagement scope kept out) is not assessed.
    ``None`` means the probe was not attempted in this run: nothing is recorded.
    """
    if results is None:
        return None
    items = list(results) if isinstance(results, (list, tuple)) else [results]
    if not items:
        return None
    statuses = [str(getattr(r, "status", "") or "") for r in items]
    if _DEFINITIVE_OPEN in statuses:
        return SourceObservation(check_id, Outcome.FINDING, True)
    definitive = [
        s for s, r in zip(statuses, items)
        if s == _DEFINITIVE_REFUSED and not getattr(r, "unreachable", False)
    ]
    if definitive:
        complete = len(definitive) == len(items)
        return SourceObservation(check_id, Outcome.CLEAR, complete, REASON_DC_NOT_ANSWERED)
    reason = REASON_DC_OUT_OF_SCOPE if "excluded" in statuses else REASON_DC_NOT_ANSWERED
    return SourceObservation(check_id, Outcome.NOT_ASSESSED, False, reason)


def observe_dc_probe(shell: Any, domain: str, check_id: str, results: Any) -> None:
    """Record a pre-authentication probe's answer, or its absence. Never raises."""
    _note(shell, domain, build_dc_probe_observation(check_id, results))


# -- The coerced capture that reveals the NTLM version ---------------------------


#: The probe's skip reason when NTLM is refused domain-wide (observed at high
#: confidence by the posture system, ``ntlm_capture._ntlm_disabled_by_posture``).
SKIP_NTLM_DISABLED = "ntlm_disabled"


def build_ntlmv1_observation(auth_type: Any, *, skip_reason: Any = None) -> SourceObservation:
    """The NTLMv1 family's observation from one coerced-capture probe.

    Only a captured authentication is a definitive answer: NTLMv1 is a finding,
    NTLMv2 is clear. A probe skipped because the domain refuses NTLM outright
    (an observed, high-confidence posture) is clear as well: no NTLM version is
    accepted. Anything else (no capture, the trigger failed, the listener could
    not bind, the operator declined) left the NTLM version unread.
    """
    value = str(auth_type or "").strip()
    if value == "NTLMv1":
        return SourceObservation(CHECK_NTLMV1, Outcome.FINDING, True)
    if value == "NTLMv2" or str(skip_reason or "") == SKIP_NTLM_DISABLED:
        return SourceObservation(CHECK_NTLMV1, Outcome.CLEAR, True)
    return SourceObservation(CHECK_NTLMV1, Outcome.NOT_ASSESSED, False, REASON_DC_NOT_ANSWERED)


def observe_ntlmv1_probe(
    shell: Any, domain: str, auth_type: Any, *, skip_reason: Any = None
) -> None:
    """Record the coerced-capture NTLM version read, its gap included."""
    _note(shell, domain, build_ntlmv1_observation(auth_type, skip_reason=skip_reason))


__all__ = (
    "CHECK_GPP_HUNT",
    "CHECK_LDAP_ANONYMOUS",
    "CHECK_MACHINE_PASSWORD_ROTATION",
    "CHECK_NTLMV1",
    "CHECK_SMB_NULL_SESSION",
    "SourceObservation",
    "build_dc_probe_observation",
    "build_gpp_hunt_observation",
    "build_machine_password_rotation_observation",
    "build_ntlmv1_observation",
    "observe_dc_probe",
    "observe_gpp_hunt",
    "observe_machine_password_rotation",
    "observe_ntlmv1_probe",
)
