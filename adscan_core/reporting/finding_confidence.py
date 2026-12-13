"""Which findings rest on an INFERENCE rather than an observation.

Import-safe SSOT (stdlib, typing and the i18n marker only) so every tier reads one declaration: the
PRO report, the LITE report, the compliance annex and the paid web CTEM.

Most findings are observations. ADscan asked the directory a question and the
directory answered: this template allows requester-supplied subject names, this
account's hash replicated, this negotiate carried SMBv1. The grade can be stated
flatly because the condition was measured.

A few are not. Their condition is **indistinguishable from a benign one at
ADscan's vantage**, and the discriminator that separates the two lives with the
client, not in the directory. A directory-synchronization account replicating to
a tenant that carries none of the organization's own identity tokens is the
canonical case: the rights are real and the tenant is genuinely foreign-named,
but whether the deployment is authorized is a fact only the identity owners hold.

For those, two things change, and this module is what both read:

* the finding is graded at the level the EVIDENCE supports, with the escalation
  stated in its own prose (reported high, critical once confirmed unauthorized),
  rather than asserting the worst reading as fact;
* in the compliance annex it REQUESTS client evidence instead of asserting a
  non-conformity. Asserting a non-conformity on an inference is the same
  falsehood class as greening a control nobody tested, and it is exactly where
  an auditor pushes back.

**This is not a licence to hedge.** Per CLAUDE.md § "Grading a condition that is
indistinguishable from benign", the hedge is the LAST resort: first exhaust the
discriminators the workspace already holds (object type, privilege tier,
population scale, timestamps, correlation with a known-good source) and SEGMENT
the finding by what they separate. A key belongs here only when a discriminator
cannot settle it. Adding a key is a decision to report less certainty, so it
needs the same justification as adding a finding.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_core.reporting.i18n import gettext_noop

#: Findings whose condition ADscan cannot distinguish from a benign one, where no
#: workspace discriminator settles it and the deciding fact is the client's.
#:
#: * ``unauthorized_external_tenant_replication`` — a replication-privileged
#:   synchronization account whose target tenant carries none of the
#:   organization's identity tokens. The tenant really is foreign-named; whether
#:   it is an authorized deployment (a parent company, an acquired entity, a
#:   trading name, a provider's own tenant) is held by the identity owners.
#: * ``shadow_credentials_present`` — accounts carrying a key credential that the
#:   directory's own enrolment population does not account for. The discriminators
#:   have ALREADY run here (see
#:   :mod:`adscan_core.reporting.shadow_credential_segmentation`: a rollout at
#:   scale is reported separately and never reaches this finding), so what is left
#:   is genuinely undecidable at this vantage: whether these specific accounts were
#:   enrolled is a fact the client's enrolment records hold.
#: * ``adcs_esc15`` — ESC15 / EKUwu (CVE-2024-49019). The passive LDAP detector
#:   sees a schema-v1 EnrolleeSuppliesSubject template but CANNOT observe the
#:   issuing CA's patch state, which is the exploitability existence condition.
#:   ADscan confirms it actively during collection
#:   (:mod:`adscan_internal.services.adcs.esc15_confirmation`): a
#:   confirmed-vulnerable instance stamps ``confirmation_resolved`` on its finding
#:   details and is graded a hard non-conformity, a hardened CA drops the finding
#:   entirely, and an instance the confirmation could not run against (no enroll
#:   rights / CA unreachable / opt-out) stays here by default — reported honestly
#:   as "critical if confirmed; CA patch state not actively verified".
#: * ``adcs_esc14`` — ESC14 (weak explicit certificate mapping). The passive LDAP
#:   detector sees the template shape but CANNOT observe the domain controllers'
#:   ``StrongCertificateBindingEnforcement`` mode, which is the exploitability
#:   existence condition (weak explicit mappings are refused at Full enforcement).
#:   ADscan confirms it actively during collection
#:   (:mod:`adscan_internal.services.adcs.esc14_confirmation`). SCBE < 2 is
#:   NECESSARY but NOT SUFFICIENT: an instance is graded a hard non-conformity
#:   (stamps ``confirmation_resolved``) ONLY when a DC accepts weak mappings AND an
#:   abusable mapping / write access is also established (a ``role=puppet`` target
#:   for variant A, or a reachable weak ``altSecurityIdentities`` mapping for
#:   variants B/C/D). Full enforcement on every DC drops the finding entirely, and
#:   an instance that is only template-shape (weak DC but no established abuse), or
#:   that the confirmation could not run against (DC unreachable / value absent /
#:   opt-out / no credential), stays here by default.
#: * ``nopac`` / ``printnightmare`` / ``certighost`` — CVEs whose check infers
#:   the flaw instead of observing it. ADscan never runs the exploit, and these
#:   checks read a side effect of the patch level: the KDC issuing a ticket
#:   without a PAC on request (noPac), an exposed print spooler whose OS build
#:   is below the July 2021 fix or whose Point and Print policy allows
#:   non-admin driver installs, read from the registry (PrintNightmare),
#:   the certificate authority host's build revision below the July 2026 fix
#:   with the chase flag set (Certighost). Each is graded High (a CVE confirmed
#:   by a non-disruptive probe, Zerologon or MS17-010, is Critical), and its
#:   prose names the patch the client checks to settle it. Founder decision,
#:   2026-11-05: severity follows the source of certainty.
CONFIRMATION_PENDING_FINDING_KEYS: frozenset[str] = frozenset(
    {
        "unauthorized_external_tenant_replication",
        "shadow_credentials_present",
        "adcs_esc15",
        "adcs_esc14",
        "nopac",
        "printnightmare",
        "certighost",
    }
)

#: The conformity status a control carries when its only evidence is a
#: confirmation-pending finding. Distinct from ``not_assessed``: ADscan did test
#: the control and found something, it simply cannot close the verdict without a
#: fact the client supplies. Excluded from the conformance score exactly like
#: ``not_assessed`` (never counted as a pass, never counted as a gap), but
#: labelled so the client sees an action rather than a silence.
PENDING_CLIENT_EVIDENCE_STATUS = "pending_client_evidence"

#: The grade each confirmation-pending finding carries while it awaits the
#: client's fact, and the grade it takes once that fact confirms it:
#: ``key -> (evidence_band, confirmed_band)``.
#:
#: Per CLAUDE.md § "Grading a condition that is indistinguishable from benign":
#: report the grade the EVIDENCE supports and name what it becomes once
#: confirmed. Reporting the confirmed grade on an inference asserts as fact what
#: only the client can settle; reporting the hedged grade silently understates a
#: real compromise. The stamper (``technical_report.stamp_adscan_severity``)
#: caps the recorded band at the evidence grade while the instance is pending,
#: restores the confirmed grade once ``confirmation_resolved`` lands, and records
#: the confirmed grade beside it so every surface states the escalation without
#: re-deriving it.
#:
#: Only keys whose CATALOG band is the confirmed grade need an entry. The CVE
#: inferences (noPac, PrintNightmare, Certighost) and the tenant / key-credential
#: findings are authored High in the catalog and state the escalation in their
#: own prose already.
CONFIRMATION_PENDING_GRADES: dict[str, tuple[str, str]] = {
    "adcs_esc14": ("high", "critical"),
    "adcs_esc15": ("high", "critical"),
}

#: The band a pending finding the attack-step model grades is held at while the
#: client's fact is pending. One rule for every such finding (auditor review 3,
#: N2): the model's own band, when worse, becomes the grade once confirmed.
PENDING_MODEL_EVIDENCE_BAND = "high"


def model_graded_pending_keys() -> list[str]:
    """Confirmation-pending finding keys the per-instance model grades, sorted.

    Read from the catalog projection (``severity_model.catalog_profile``) through
    the finding's step relation, never retyped, so a pending finding that the
    model starts or stops grading moves in and out of this list by itself.
    """
    from adscan_core.reporting.vuln_catalog_meta import (  # noqa: PLC0415
        VULN_CATALOG_STEP_RELATIONS,
    )
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415

    out = []
    for key in sorted(CONFIRMATION_PENDING_FINDING_KEYS):
        relation = VULN_CATALOG_STEP_RELATIONS.get(key)
        row = TECHNIQUE_PROFILE.get(str(relation or "")) if relation else None
        if row and row.get("model_graded", True) and row.get("grades_finding"):
            out.append(key)
    return out


#: The finding-record field carrying the grade a pending finding takes once
#: confirmed. Absent on every finding that is not pending.
SEVERITY_ONCE_CONFIRMED_FIELD = "severity_once_confirmed"

#: The fact the client checks to settle each graded pending finding, worded for
#: the finding card. Marked for translation; a surface renders it through its
#: own translation call.
CONFIRMATION_CHECKS: dict[str, str] = {
    "adcs_esc14": gettext_noop(
        "ADscan could not read the certificate binding enforcement mode of the domain "
        "controllers, which decides whether a weak mapping is accepted. To confirm it, read "
        "StrongCertificateBindingEnforcement under HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc "
        "on every domain controller. A value of 2 refuses the weak mapping, 0 or 1 accepts it, and no "
        "value leaves the default of the installed updates in force."
    ),
    "cross_tier_local_admin": gettext_noop(
        "Part of this access rests on a Group Policy setting ADscan could not settle (a WMI "
        "filter, item-level targeting, security filtering or a policy file it could not read), "
        "and each step names which one. To confirm it, run gpresult /h on the computer the step "
        "names and check that the account is a member of its local Administrators group."
    ),
    "cross_tier_remote_session": gettext_noop(
        "Part of this access rests on a setting ADscan could not settle (a sign-in right it could "
        "not read, a WMI filter, item-level targeting or security filtering), and each step names "
        "which one. To confirm it, run gpresult /h on the computer the step names, check that the "
        "account is a member of the local group the step names, and for Remote Desktop that Allow "
        "log on through Remote Desktop Services lists it and Deny log on through Remote Desktop "
        "Services does not."
    ),
    "adcs_esc15": gettext_noop(
        "ADscan could not observe the patch level of the issuing certification authority. "
        "To confirm it, check that the authority has the November 2024 security update for "
        "CVE-2024-49019 installed."
    ),
}


def once_confirmed_line(key: Any, current_band: Any, once_band: Any) -> str:
    """The card line of a finding held at its evidence grade, or ``""``.

    One wording for every surface (the PDF card, the free report and the
    platform): the band the finding is rated at, the band it takes once the
    client confirms it, and the fact to check when one is declared. Empty when
    no escalation applies (no once-confirmed band, or the same band).

    Args:
        key: Finding key (selects the declared check, if any).
        current_band: The band the finding is rated and counted at.
        once_band: The recorded ``severity_once_confirmed`` band.
    """
    from adscan_core.reporting.adscan_severity import severity_band_label  # noqa: PLC0415
    from adscan_core.reporting.i18n import gettext, tr  # noqa: PLC0415

    once = str(once_band or "").strip().lower()
    current = str(current_band or "").strip().lower()
    if not once or not current or once == current:
        return ""
    line = tr(
        "Rated {severity} on the evidence ADscan could observe, and {confirmed} once "
        "confirmed.",
        severity=severity_band_label(current),
        confirmed=severity_band_label(once),
    )
    check = CONFIRMATION_CHECKS.get(str(key or "").strip())
    if check:
        from adscan_core.reporting.i18n.formatting import join_sentences  # noqa: PLC0415

        return join_sentences([line, gettext(check)])
    return line


def confirmation_pending_grade(key: Any, details: Any = None) -> tuple[str, str] | None:
    """Return ``(evidence_band, confirmed_band)`` for a PENDING finding, else ``None``.

    ``None`` when the finding is not awaiting a client fact this run (resolved,
    or never an inference), or when its key declares no grade in
    :data:`CONFIRMATION_PENDING_GRADES`.

    Args:
        key: Finding key.
        details: The finding's details mapping (carries the per-instance
            ``confirmation_resolved`` / ``confirmation_pending`` markers).

    Returns:
        The declared band pair, or ``None``.
    """
    if not isinstance(key, str):
        return None
    grade = CONFIRMATION_PENDING_GRADES.get(key.strip())
    if grade is None:
        return None
    if not finding_requires_client_confirmation(key, details):
        return None
    return grade


def finding_requires_client_confirmation(key: Any, details: Any = None) -> bool:
    """Return whether *key* names a finding awaiting a client-held fact.

    A finding type is confirmation-pending either because it is ALWAYS an
    inference at ADscan's vantage (the static
    :data:`CONFIRMATION_PENDING_FINDING_KEYS`) or because THIS instance carries a
    per-instance marker. The per-instance marker wins, so a finding that is
    normally an inference but was actively RESOLVED this run (``ESC15`` confirmed
    exploitable, which stamps ``confirmation_resolved``) is graded a hard
    non-conformity, and a finding not in the static set that was left pending this
    run (``confirmation_pending``) still routes to pending evidence.

    Args:
        key: Candidate finding key. Any non-string, or a key outside the
            declaration (and with no per-instance marker), is ``False``.
        details: Optional per-finding details dict. ``confirmation_resolved``
            truthy forces ``False`` (actively confirmed this run), as does
            an executed graded instance; otherwise ``confirmation_pending``
            truthy forces ``True``.

    Returns:
        ``True`` when the finding is graded on an inference and the compliance
        annex must request evidence rather than assert a non-conformity.
    """
    if isinstance(details, Mapping):
        if _is_truthy(details.get("confirmation_resolved")):
            return False
        if _has_executed_instance(details):
            # An executed step is proven, not inferred: only what rests on an
            # inference is held (fourth review, item 7). Checked BEFORE the
            # per-instance marker, because collection leaves
            # ``confirmation_pending`` set when it could not read the binding
            # registry, and executing the step never clears it (fifth review).
            return False
        if _is_truthy(details.get("confirmation_pending")):
            return True
    if not isinstance(key, str):
        return False
    return key.strip() in CONFIRMATION_PENDING_FINDING_KEYS


def _has_executed_instance(details: Mapping[str, Any]) -> bool:
    """Whether any graded instance of the finding was executed (its evidence is proven)."""
    rows = details.get("severity_instances")
    if not isinstance(rows, list):
        return False
    from adscan_core.severity_model.instance import is_proven  # noqa: PLC0415
    from adscan_core.severity_model.vector import decode  # noqa: PLC0415

    for row in rows:
        vector = row.get("vector") if isinstance(row, Mapping) else None
        if not isinstance(vector, str) or not vector:
            continue
        try:
            if is_proven(decode(vector)):
                return True
        except Exception:  # noqa: BLE001 - an unreadable vector proves nothing
            continue
    return False


def _is_truthy(value: Any) -> bool:
    """Return whether *value* is a truthy flag (handles ``"false"`` / ``"0"``)."""
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


__all__ = [
    "CONFIRMATION_PENDING_FINDING_KEYS",
    "CONFIRMATION_PENDING_GRADES",
    "PENDING_MODEL_EVIDENCE_BAND",
    "model_graded_pending_keys",
    "SEVERITY_ONCE_CONFIRMED_FIELD",
    "once_confirmed_line",
    "confirmation_pending_grade",
    "PENDING_CLIENT_EVIDENCE_STATUS",
    "finding_requires_client_confirmation",
]
