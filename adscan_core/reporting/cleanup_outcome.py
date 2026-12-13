"""What the client is told about ONE change ADscan made: ONE module, every surface.

This module owns the whole per-change cleanup vocabulary. Whether a change is
still in place, why it is, whose action it needs, how a kept change is labelled,
and how the figure of changes still in place is split. ``cleanup_disclosures``
states the few SECTION-level facts that are not a restatement of a change's
outcome (the account that did the reverting, the machine-account quota, the
account kept by agreement, the certificates revoked) and re-exports the
vocabulary below, so there is one definition and one import path.


A change the assessment made and did not remove can be in place for reasons
that ask very different things of the client:

* **kept by decision**: automatic reversion was off, or the operator chose to
  keep it. Nobody tried to undo it. Neutral.
* **needs rights**: automatic reversion was on, but no account available to the
  assessment had the rights to undo it (no cleanup account was provided and no
  domain administrator account was obtained). A missing input, not a fault, and
  the client can close it by providing a cleanup account.
* **revert failed**: ADscan had what it needed and the revert, or the re-read
  that confirms it, failed. ADscan's responsibility, shown as an error with the
  recorded reason and the accounts it tried.
* **reverted, not confirmed**: the revert ran but no account could read the
  object back.
* **no automatic undo**: no automatic revert exists for the change (a reset
  password whose previous value was never held).

The engine decides the ``manual_reason`` at the moment it gives up on a revert
(``revert_credentials.stamp_revert_rights``, from the candidates it had and the
attempts it recorded); this module only maps that recorded reason onto the
outcome and its client copy. It never infers a reason from error text.

The PRO report, the free report, the CLI exit panel and the web CTEM all read
this module, so the same change can never be described differently on two
surfaces. Stdlib only: the web backend bundles ``adscan_core``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping, Optional

from adscan_core.reporting.i18n import gettext, gettext_noop, npgettext, pgettext, pgettext_noop, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences

__all__ = [
    "OUTCOME_IN_PROGRESS",
    "OUTCOME_REVERTED",
    "OUTCOME_KEPT",
    "OUTCOME_NEEDS_RIGHTS",
    "OUTCOME_FAILED",
    "OUTCOME_UNCONFIRMED",
    "OUTCOME_NO_AUTOMATIC_UNDO",
    "OUTCOME_ORDER",
    "OUTCOME_COPY",
    "REASON_NO_PRIVILEGED_CREDENTIAL",
    "REASON_NO_PRIVILEGED_CREDENTIAL_LABEL",
    "RIGHTS_SENSITIVE_REASONS",
    "REVERT_ROLE_LABELS",
    "ELEVATED_REVERT_ROLES",
    "OutcomeCopy",
    "cleanup_outcome",
    "outcome_copy",
    "revert_attempt_rows",
    "client_revert_error",
    "group_by_outcome",
    "outcome_tally",
    "outcome_is_still_in_place",
    "MANUAL_REASON_NEUTRALIZED",
    "MANUAL_REASON_NEUTRALIZED_LABEL",
    "RETAINED_ACCOUNT_METHOD",
    "KEPT_REASON_AUTO_REVERT_OFF",
    "KEPT_REASON_OPERATOR",
    "KEPT_REASON_RETAINED",
    "KEPT_LABEL_DEFAULT",
    "kept_reason_label",
    "STILL_IN_PLACE_LABEL",
    "still_in_place_count",
    "cleanup_counters",
    "OUTCOME_ON_RESUME",
    "OUTCOME_INTERRUPTED",
    "OUTCOME_REMOVED_OUTSIDE",
    "OUTCOME_ATTESTED",
    "RUN_STATE_RUNNING",
    "RUN_STATE_INTERRUPTED",
    "RUN_STATE_ENDED",
    "REVERT_SCHEDULED_KEY",
    "REVERT_SCHEDULED_BY_KEY",
    "SCHEDULED_BY_CLEANUP_ACCOUNT",
    "SCHEDULED_BY_PRIVILEGED_ACCOUNT",
    "scheduled_reverter_role",
    "scheduled_reverter_words",
    "is_revert_scheduled",
    "scheduled_revert_status_label",
    "RESUMABLE_REVERT_KINDS",
    "surface_bucket",
    "interrupted_scan_notice",
]

# ── Reasons and labels a ledger record carries ────────────────────────────────
# Every label below keeps its English: the ledger stores it (scan artifacts carry
# no language), other modules match stored text against it, and the platform
# serves it as is. A report reads it through the functions of this module, which
# translate it into the active report language.
#: ``manual_reason`` for a computer account ADscan created and could only
#: DISABLE: it is unusable, but it still exists and still holds a quota slot.
MANUAL_REASON_NEUTRALIZED = "neutralized_not_deleted"
MANUAL_REASON_NEUTRALIZED_LABEL = gettext_noop(
    "Disabled, not deleted. It still counts against the computer-account quota"
)

#: The ledger ``method`` of the one computer account kept under ``retain_one``.
RETAINED_ACCOUNT_METHOD = gettext_noop("Computer account kept by agreement for continuous validation")

#: Why a change was left in place on purpose (the ledger ``kept_reason``). A
#: kept change is not a failure: nobody tried to undo it. It is still something
#: the client has to remove or accept, so every surface lists it with the
#: command that removes it and counts it among the changes left in place.
KEPT_REASON_AUTO_REVERT_OFF = "auto_revert_off"
KEPT_REASON_OPERATOR = "operator_choice"
KEPT_REASON_RETAINED = "retained_by_agreement"

#: Label of a kept change whose reason was not recorded (older workspaces).
KEPT_LABEL_DEFAULT = gettext_noop("Left in place on purpose")

_KEPT_REASON_LABELS: dict[str, str] = {
    KEPT_REASON_AUTO_REVERT_OFF: gettext_noop(
        "Left in place because automatic reversion was off for this assessment"
    ),
    KEPT_REASON_OPERATOR: gettext_noop("Left in place at the operator's request"),
    KEPT_REASON_RETAINED: RETAINED_ACCOUNT_METHOD,
}


def kept_reason_label(reason: Optional[str], method: Optional[str] = None) -> str:
    """Client-facing label for a change left in place on purpose.

    The per-row reason WITHIN the ``kept_by_decision`` outcome, so it is finer
    than that outcome's chip and must never contradict it.

    Args:
        reason: The ledger ``kept_reason`` (one of ``KEPT_REASON_*``), if recorded.
        method: The ledger ``method``; the computer account kept by agreement is
            recognised by it on records written before ``kept_reason`` existed.

    Returns:
        A label that reads as a deliberate state, never as a failed revert.
    """
    key = str(reason or "").strip().lower()
    if key in _KEPT_REASON_LABELS:
        return gettext(_KEPT_REASON_LABELS[key])
    if str(method or "") == RETAINED_ACCOUNT_METHOD:
        return gettext(RETAINED_ACCOUNT_METHOD)
    return gettext(KEPT_LABEL_DEFAULT)


# ── Outcome keys ──────────────────────────────────────────────────────────────
OUTCOME_IN_PROGRESS = "in_progress"
OUTCOME_REVERTED = "reverted"
OUTCOME_KEPT = "kept_by_decision"
OUTCOME_NEEDS_RIGHTS = "needs_rights"
OUTCOME_FAILED = "revert_failed"
OUTCOME_UNCONFIRMED = "revert_unconfirmed"
OUTCOME_NO_AUTOMATIC_UNDO = "no_automatic_undo"

#: The scan ended before the change was undone, and ADscan CAN undo it, but
#: only when an operator asks (founder decision 2026-11-25: ADscan never
#: reverts a leftover change on its own, a resumed scan included). The key keeps
#: its historical string so stored and served values stay readable.
OUTCOME_ON_RESUME = "undone_on_resume"
#: Someone removed the change outside ADscan, and a read-only check found it
#: gone (``verification_method`` ``observed_absent_outside_adscan``). Verified.
OUTCOME_REMOVED_OUTSIDE = "removed_outside_adscan"
#: The operator stated the change was removed by hand; no read-only check exists
#: for it (``verification_method`` ``operator_attested``). Never verified.
OUTCOME_ATTESTED = "attested_by_operator"
#: The scan ended before the change was undone and ADscan will not undo it.
OUTCOME_INTERRUPTED = "interrupted_needs_team"

# ── What the caller knows about the run the changes belong to ─────────────────
#: The engine is still running: an unsettled revert is still coming.
RUN_STATE_RUNNING = "running"
#: The scan stopped with its checkpoint saved and can be resumed.
RUN_STATE_INTERRUPTED = "interrupted"
#: The scan is over and cannot be resumed.
RUN_STATE_ENDED = "ended"

#: Ledger key of a revert scheduled for a pass that has not run yet (the final
#: pass of the run). The record underneath is already a complete manual entry,
#: so a session that dies before that pass still leaves the client the command.
REVERT_SCHEDULED_KEY = "revert_scheduled"

#: Ledger key naming WHO the scheduled revert runs as (a role token below, never
#: an account name or a secret). Written beside :data:`REVERT_SCHEDULED_KEY` and
#: removed with it (environment_changes 1.6), so a surface that reads the record
#: later (the platform, the run result) says who will undo the change.
REVERT_SCHEDULED_BY_KEY = "revert_scheduled_by"
#: The client's cleanup-only account.
SCHEDULED_BY_CLEANUP_ACCOUNT = "cleanup_account"
#: A privileged account the run verified (no cleanup account was offered first).
SCHEDULED_BY_PRIVILEGED_ACCOUNT = "privileged_account"

_SCHEDULED_BY_WORDS: dict[str, str] = {
    SCHEDULED_BY_CLEANUP_ACCOUNT: gettext_noop("the cleanup account"),
    SCHEDULED_BY_PRIVILEGED_ACCOUNT: gettext_noop("a privileged account verified during the run"),
}
#: What the account reads as when the record does not say: a record written
#: before 1.6, or a revert scheduled before the run held an account able to do
#: it (the end-of-run pass picks the account then).
_SCHEDULED_BY_UNKNOWN = gettext_noop("the best credential available then")

#: The change kind whose undo is a revocation rather than a revert.
_ISSUED_CERTIFICATE_KIND = "issued_certificate"


def scheduled_reverter_role(value: Any) -> str:
    """The role token for who a scheduled revert runs as (``""`` when unknown).

    Accepts a token or the English words the engine announces it with
    (``"the cleanup account"``), so a caller holding either stores the token.
    """
    raw = str(value or "").strip().lower()
    if raw in _SCHEDULED_BY_WORDS:
        return raw
    for role, words in _SCHEDULED_BY_WORDS.items():
        if raw == words:
            return role
    return ""


def scheduled_reverter_words(role: Any) -> str:
    """Who a scheduled revert runs as, in client words, in the active language."""
    return gettext(_SCHEDULED_BY_WORDS.get(scheduled_reverter_role(role), _SCHEDULED_BY_UNKNOWN))


def is_revert_scheduled(change: Mapping[str, Any]) -> bool:
    """Whether a ledger record's revert is still scheduled for a pass of this run."""
    return isinstance(change, Mapping) and bool(change.get(REVERT_SCHEDULED_KEY))


def scheduled_revert_status_label(change: Mapping[str, Any]) -> str:
    """The status of a change whose revert is scheduled for the end of the run.

    The one wording the run result (terminal and platform) and the platform's
    cleanup list use for such a change. It is stored as a complete manual
    record so a session that dies first still leaves the client the command,
    but while the run goes on it is pending, and saying "Requires manual
    cleanup" told a client watching the run they had work to do that ADscan was
    about to do. A certificate is revoked, everything else reverted.
    """
    who = scheduled_reverter_words(change.get(REVERT_SCHEDULED_BY_KEY))
    if str(change.get("kind") or "").strip().lower() == _ISSUED_CERTIFICATE_KIND:
        return tr("Pending, revoked at the end of the run by {who}", who=who)
    return tr("Pending, reverted at the end of the run by {who}", who=who)

#: Change kinds ADscan can undo from the ledger record alone, so a change an
#: interrupted or ended scan left behind can be reverted when an OPERATOR asks
#: (the workspace's Pending changes section, the CLI ``revert_interrupted``).
#: ADscan never does it on its own (founder decision 2026-11-25). The engine's
#: dispatcher handles exactly these (``final_revert_pass.DISPATCHED_KINDS``; a
#: test keeps the two equal). A kind that is not here is undone only by the
#: session that made it, or by hand with its command.
RESUMABLE_REVERT_KINDS: frozenset[str] = frozenset(
    {
        "machine_account_created",
        "computer_account_created",
        "rbcd_delegation_added",
        "keycredentiallink_added",
        "shadow_credentials_added",
        "dacl_ace_added",
        "owner_changed",
        "spn_added",
        "group_membership_changed",
        "group_membership_added",
        "account_enabled",
        "issued_certificate",
        "mssql_xp_cmdshell_enabled",
        "gpo_sysvol_dir_created",
        "gpo_sysvol_file_created",
        "gpo_gpt_ini_modified",
        "gpo_ldap_attribute_modified",
        "user_created",
        "gpo_force_refresh_task",
    }
)

#: Display order: what the client must act on first, the good side last.
OUTCOME_ORDER: tuple[str, ...] = (
    OUTCOME_IN_PROGRESS,
    OUTCOME_ON_RESUME,
    OUTCOME_INTERRUPTED,
    OUTCOME_FAILED,
    OUTCOME_NEEDS_RIGHTS,
    OUTCOME_UNCONFIRMED,
    OUTCOME_NO_AUTOMATIC_UNDO,
    OUTCOME_KEPT,
    OUTCOME_ATTESTED,
    OUTCOME_REMOVED_OUTSIDE,
    OUTCOME_REVERTED,
)

#: Outcomes of a change that is no longer in the client's directory, each
#: worded for how that is known: ADscan undid it and read it back, someone else
#: removed it and ADscan read it back, or the operator stated it (not verified).
_NOT_IN_PLACE = frozenset({"reverted", "removed_outside_adscan", "attested_by_operator"})

# ── The reason the engine records when no account had the rights ──────────────
#: Automatic reversion was on and the revert ran out of candidates, and none of
#: them was the client cleanup account or a verified privileged account. Set by
#: ``revert_credentials.stamp_revert_rights`` at the moment the revert ends.
REASON_NO_PRIVILEGED_CREDENTIAL = "no_privileged_credential"
REASON_NO_PRIVILEGED_CREDENTIAL_LABEL = gettext_noop(
    "No account available to the assessment had the rights to undo it"
)

#: Reasons a revert ends with when it ran out of credentials or was refused.
#: Which outcome they mean depends on whether an account with the rights was
#: available, so the engine re-stamps them (``no_privileged_credential`` when no
#: elevated account existed) at the moment it gives up.
RIGHTS_SENSITIVE_REASONS: frozenset[str] = frozenset(
    {"revert_failed", "access_denied", "missing_credential", REASON_NO_PRIVILEGED_CREDENTIAL}
)

#: Revert roles that carry the rights to undo a change: the client cleanup
#: account (passed with the run or saved in the workspace) and the
#: highest-privilege account the run verified (Domain Admins, Enterprise Admins,
#: the RID-500 Administrator).
ELEVATED_REVERT_ROLES: frozenset[str] = frozenset({"cleanup", "cleanup_saved", "privileged"})

#: What each revert role is called on a client surface ("Performed as", the
#: accounts a failed revert tried). ``cleanup_taxonomy.REVERT_ROLE_PERFORMED_AS``
#: is this map.
REVERT_ROLE_LABELS: dict[str, str] = {
    "cleanup": gettext_noop("Client cleanup account"),
    # The same account, saved in the workspace by an earlier session. Starts
    # with the "cleanup" label: cleanup_disclosures matches that prefix.
    "cleanup_saved": gettext_noop("Client cleanup account saved in the workspace"),
    "privileged": gettext_noop("Verified privileged account"),
    "creator": gettext_noop("Account that made the change"),
    "session": gettext_noop("Assessment account"),
    "target_ticket": gettext_noop("Account compromised in the step"),
    # A change the operator cleaned up by hand and attested; never a re-read.
    "operator": gettext_noop("Operator, after manual cleanup"),
}

_ATTEMPT_OUTCOME_LABELS: dict[str, str] = {
    "reverted": pgettext_noop("revert attempt", "reverted"),
    "failed": pgettext_noop("revert attempt", "failed"),
    "unconfirmed": pgettext_noop("revert attempt", "ran, not confirmed"),
}

_REASON_OUTCOME: dict[str, str] = {
    REASON_NO_PRIVILEGED_CREDENTIAL: OUTCOME_NEEDS_RIGHTS,
    "missing_credential": OUTCOME_NEEDS_RIGHTS,
    # A computer account the creator could only disable: the copy already asks
    # for a cleanup account so ADscan can delete it.
    MANUAL_REASON_NEUTRALIZED: OUTCOME_NEEDS_RIGHTS,
    "revert_failed": OUTCOME_FAILED,
    "access_denied": OUTCOME_FAILED,
    "session_died": OUTCOME_FAILED,
    "missing_metadata": OUTCOME_FAILED,
    "revert_unconfirmed": OUTCOME_UNCONFIRMED,
    # The session ended during the write and the read-back was impossible:
    # the client is asked to check, never told it failed or that it is gone.
    "write_outcome_unknown": OUTCOME_UNCONFIRMED,
    "operator_declined": OUTCOME_KEPT,
    "not_attempted": OUTCOME_NO_AUTOMATIC_UNDO,
    "original_secret_unknown": OUTCOME_NO_AUTOMATIC_UNDO,
    "password_restored_from_hash": OUTCOME_NO_AUTOMATIC_UNDO,
}


@dataclass(frozen=True)
class OutcomeCopy:
    """The client copy of one outcome.

    Attributes:
        key: One of the ``OUTCOME_*`` keys.
        title: Section heading.
        chip: Short label on a single change.
        tally: The phrase this outcome contributes to the split under the
            "still in place" figure ("3 left in place on purpose, 1 revert
            failed"). Each outcome has its own, so the figure is never a single
            phrase covering cases that need different actions.
        explanation: What happened and whose action it needs, as prose.
        next_step: What the client does next, or "".
        tone: Presentation tone (``good``, ``pending``, ``neutral``, ``access``,
            ``error``, ``check``, ``action``). Every surface maps it to its own
            palette; the four outcomes a client must tell apart never share one.
        responsibility: ``adscan`` when the outcome is ADscan's to own,
            ``client`` when it needs an input or action from the client, ``""``
            otherwise.
        cta_label: The call to action that leads to the cleanup-account setting,
            or "" when the outcome has none.
        cta_where: Where that setting lives, for a surface that cannot link to
            it (the reports, the CLI), or "".
    """

    key: str
    title: str
    chip: str
    tally: str
    explanation: str
    next_step: str
    tone: str
    responsibility: str = ""
    cta_label: str = ""
    cta_where: str = ""

    def as_dict(self) -> dict[str, str]:
        """The copy as a plain dict (what a template or the API serves)."""
        return asdict(self)

    def localized(self) -> "OutcomeCopy":
        """The same copy in the active report language.

        :data:`OUTCOME_COPY` keeps its English (the platform serves it as is);
        a document reads an outcome through :func:`outcome_copy` or
        :func:`group_by_outcome`, which return this.
        """
        return OutcomeCopy(
            key=self.key,
            title=_translated(self.title),
            chip=_translated(self.chip),
            tally=_translated(self.tally),
            explanation=_translated(self.explanation),
            next_step=_translated(self.next_step),
            tone=self.tone,
            responsibility=self.responsibility,
            cta_label=_translated(self.cta_label),
            cta_where=_translated(self.cta_where),
        )


def _translated(text: str) -> str:
    return pgettext("cleanup outcome", text) if text else ""


OUTCOME_COPY: dict[str, OutcomeCopy] = {
    OUTCOME_IN_PROGRESS: OutcomeCopy(
        key=OUTCOME_IN_PROGRESS,
        title=pgettext_noop("cleanup outcome", "Pending rollback"),
        chip=pgettext_noop("cleanup outcome", "Pending"),
        tally=pgettext_noop("cleanup outcome", "still being reverted"),
        explanation=pgettext_noop("cleanup outcome", 
            "ADscan is tracking these changes and reverts them at the end of the scan."
        ),
        next_step="",
        tone="pending",
    ),
    OUTCOME_ON_RESUME: OutcomeCopy(
        key=OUTCOME_ON_RESUME,
        title=pgettext_noop("cleanup outcome", "ADscan can undo it when you ask"),
        chip=pgettext_noop("cleanup outcome", "Undo on request"),
        tally=pgettext_noop("cleanup outcome", "ADscan can undo on request"),
        explanation=pgettext_noop("cleanup outcome",
            "The scan ended before ADscan undid these changes, so they are still in place. "
            "ADscan does not undo them on its own. An operator reverts them from the "
            "workspace's Pending changes section, and ADscan reads each object back to "
            "confirm it."
        ),
        next_step=pgettext_noop("cleanup outcome",
            "Review them in the workspace's Pending changes section and revert the ones you "
            "choose. The command shown with each one removes it by hand."
        ),
        tone="neutral",
    ),
    OUTCOME_INTERRUPTED: OutcomeCopy(
        key=OUTCOME_INTERRUPTED,
        title=pgettext_noop("cleanup outcome", "Not undone before the scan ended"),
        chip=pgettext_noop("cleanup outcome", "Needs your team"),
        tally=pgettext_noop("cleanup outcome", "not undone before the scan ended"),
        explanation=pgettext_noop("cleanup outcome", 
            "The scan ended before ADscan undid these changes, and ADscan will not undo "
            "them itself. They are still in place."
        ),
        next_step=pgettext_noop("cleanup outcome", 
            "Your team removes each one. Where a command is shown, it removes the change."
        ),
        tone="action",
        responsibility="client",
    ),
    OUTCOME_FAILED: OutcomeCopy(
        key=OUTCOME_FAILED,
        title=pgettext_noop("cleanup outcome", "Revert failed"),
        chip=pgettext_noop("cleanup outcome", "Revert failed"),
        tally=pgettext_noop("cleanup outcome", "revert failed"),
        explanation=pgettext_noop("cleanup outcome", 
            "ADscan could not complete the revert of these changes, and the cause is on "
            "ADscan's side. Each change shows the reason recorded and the accounts ADscan "
            "tried."
        ),
        next_step=pgettext_noop("cleanup outcome", 
            "Remove each change with the command shown, and send the recorded reason to "
            "ADscan support so it can be fixed."
        ),
        tone="error",
        responsibility="adscan",
    ),
    OUTCOME_NEEDS_RIGHTS: OutcomeCopy(
        key=OUTCOME_NEEDS_RIGHTS,
        title=pgettext_noop("cleanup outcome", "Needs an account with the rights to undo it"),
        chip=pgettext_noop("cleanup outcome", "Needs a cleanup account"),
        tally=pgettext_noop("cleanup outcome", "waiting for an account with the rights"),
        explanation=pgettext_noop("cleanup outcome", 
            "Automatic reversion was on, but the assessment had no account with the rights "
            "to undo these changes. No cleanup account was provided for this domain and no "
            "domain administrator account was obtained, so at most ADscan could try the "
            "account that made the change. What was missing is an account, and providing "
            "one closes it."
        ),
        next_step=pgettext_noop("cleanup outcome", 
            "Provide a cleanup account with domain administrator rights when you launch "
            "the next assessment, and ADscan reverts changes like these itself. Until "
            "then, run the command shown for each one."
        ),
        tone="access",
        responsibility="client",
        cta_label=pgettext_noop("cleanup outcome", "Set a cleanup account"),
        cta_where=pgettext_noop("cleanup outcome", 
            "In the platform, the cleanup account is set in the new-scan form. In the "
            "command-line tool, start asks for it, and cleanup_credential set saves it for "
            "the workspace."
        ),
    ),
    OUTCOME_UNCONFIRMED: OutcomeCopy(
        key=OUTCOME_UNCONFIRMED,
        title=pgettext_noop("cleanup outcome", "Reverted, not confirmed"),
        chip=pgettext_noop("cleanup outcome", "Not confirmed"),
        tally=pgettext_noop("cleanup outcome", "not confirmed as reverted"),
        explanation=pgettext_noop("cleanup outcome", 
            "The revert ran and the directory accepted it, but no account could read the "
            "object back to confirm the change is gone."
        ),
        next_step=pgettext_noop("cleanup outcome", 
            "Check each object. If the change is still there, the command shown removes it."
        ),
        tone="check",
        responsibility="client",
    ),
    OUTCOME_NO_AUTOMATIC_UNDO: OutcomeCopy(
        key=OUTCOME_NO_AUTOMATIC_UNDO,
        title=pgettext_noop("cleanup outcome", "No automatic undo"),
        chip=pgettext_noop("cleanup outcome", "No automatic undo"),
        tally=pgettext_noop("cleanup outcome", "with no automatic undo"),
        explanation=pgettext_noop("cleanup outcome", 
            "These changes have no automatic revert, for example a password reset whose "
            "previous value the assessment never held."
        ),
        next_step=pgettext_noop("cleanup outcome", "Your team completes each one with the step shown."),
        tone="action",
        responsibility="client",
    ),
    OUTCOME_KEPT: OutcomeCopy(
        key=OUTCOME_KEPT,
        title=pgettext_noop("cleanup outcome", "Left in place on purpose"),
        chip=pgettext_noop("cleanup outcome", "Kept by decision"),
        tally=pgettext_noop("cleanup outcome", "left in place on purpose"),
        explanation=pgettext_noop("cleanup outcome", 
            "Nobody tried to undo these changes. Automatic reversion was off for this "
            "assessment, or the operator chose to keep them, so they are still in the "
            "directory."
        ),
        next_step=pgettext_noop("cleanup outcome", 
            "Remove each one with its command, or record that your team accepts it."
        ),
        tone="neutral",
    ),
    OUTCOME_REMOVED_OUTSIDE: OutcomeCopy(
        key=OUTCOME_REMOVED_OUTSIDE,
        title=pgettext_noop("cleanup outcome", "Removed outside ADscan, verified"),
        chip=pgettext_noop("cleanup outcome", "Removed outside ADscan"),
        tally=pgettext_noop("cleanup outcome", "removed outside ADscan and verified"),
        explanation=pgettext_noop("cleanup outcome",
            "These changes were removed outside ADscan. ADscan read each object back and "
            "confirmed the change is gone."
        ),
        next_step="",
        tone="good",
    ),
    OUTCOME_ATTESTED: OutcomeCopy(
        key=OUTCOME_ATTESTED,
        title=pgettext_noop("cleanup outcome", "Confirmed by the operator, not verified"),
        chip=pgettext_noop("cleanup outcome", "Operator confirmed, not verified"),
        tally=pgettext_noop("cleanup outcome", "confirmed by the operator, not verified"),
        explanation=pgettext_noop("cleanup outcome",
            "An operator stated these changes were removed by hand. ADscan cannot read "
            "these objects back, so the removal is not verified."
        ),
        next_step=pgettext_noop("cleanup outcome",
            "Run the command shown with each one if you want to be sure it is gone."
        ),
        tone="check",
    ),
    OUTCOME_REVERTED: OutcomeCopy(
        key=OUTCOME_REVERTED,
        title=pgettext_noop("cleanup outcome", "Reverted and confirmed"),
        chip=pgettext_noop("cleanup outcome", "Reverted"),
        tally=pgettext_noop("cleanup outcome", "reverted and confirmed"),
        explanation=pgettext_noop("cleanup outcome", 
            "ADscan undid these changes and read each object back to confirm the change "
            "is gone."
        ),
        next_step="",
        tone="good",
    ),
}


def _text(change: Mapping[str, Any], key: str) -> str:
    return str(change.get(key) or "").strip().lower()


def surface_bucket(bucket: Any, change: Mapping[str, Any]) -> str:
    """The bucket a change is SHOWN in, given the bucket of its raw status.

    One correction to the status bucket: a change whose revert is scheduled for
    a pass that has not run yet (:data:`REVERT_SCHEDULED_KEY`) is stored as a
    complete manual record, but it is pending, not manual. Showing it as manual
    told a client "no automatic undo" about certificates ADscan was about to
    revoke, or could revoke when an operator asks.

    The platform calls this, because it knows the state of the run and words a
    pending change accordingly (:func:`cleanup_outcome` with ``run_state``). A
    report does not: it is written with no engine running, so a revert still
    scheduled there never ran, and the record keeps the manual entry it is
    stored as.
    """
    key = str(bucket or "").strip().lower()
    if key == "manual" and isinstance(change, Mapping) and change.get(REVERT_SCHEDULED_KEY):
        return "in_progress"
    return key


def cleanup_outcome(change: Mapping[str, Any], *, run_state: str = "") -> str:
    """The outcome of one normalized change (``bucket`` plus ``manual_reason``).

    A row that already carries a known ``outcome`` is taken at its word, so a
    surface holding the normalized record does not re-derive what the ledger
    stamped. Anything else is derived here. A manual change whose reason is
    missing or unknown reads as a failed revert: the safe direction, since it
    never turns ADscan's failure into a request for the client's input.

    Args:
        change: The normalized row (``bucket``, ``manual_reason``, ``kind``).
        run_state: What the caller knows about the run (``RUN_STATE_*``), or
            ``""`` when it knows nothing (a report, written when the run is
            over and nothing is unsettled). It only matters for a change whose
            revert never settled. While the engine runs, that revert is still
            coming. Once the engine is gone it is not: ADscan can undo the kinds
            in :data:`RESUMABLE_REVERT_KINDS` when an operator asks, and
            everything else needs the client's team.
    """
    stamped = _text(change, "outcome")
    if stamped in OUTCOME_COPY:
        return stamped
    bucket = _text(change, "bucket")
    if bucket == "reverted":
        method = _text(change, "verification_method")
        if method == "operator_attested":
            return OUTCOME_ATTESTED
        if method == "observed_absent_outside_adscan":
            return OUTCOME_REMOVED_OUTSIDE
        return OUTCOME_REVERTED
    if bucket == "kept":
        return OUTCOME_KEPT
    state = str(run_state or "").strip().lower()
    # Once the engine is gone (interrupted or ended), a kind ADscan has a
    # dispatcher for can be undone on request; it is never undone on its own.
    resumable = (
        state in (RUN_STATE_INTERRUPTED, RUN_STATE_ENDED)
        and _text(change, "kind") in RESUMABLE_REVERT_KINDS
    )
    if bucket == "manual":
        reason = _text(change, "manual_reason")
        if resumable and reason == "session_died":
            # Recorded by a session that ended before it could try the revert.
            return OUTCOME_ON_RESUME
        return _REASON_OUTCOME.get(reason, OUTCOME_FAILED)
    if state in (RUN_STATE_INTERRUPTED, RUN_STATE_ENDED):
        return OUTCOME_ON_RESUME if resumable else OUTCOME_INTERRUPTED
    return OUTCOME_IN_PROGRESS


def interrupted_scan_notice(changes: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """What an interrupted scan's banner says about the changes it left in place.

    Args:
        changes: The scan's rows, each with the ``outcome`` derived for an
            interrupted run (``cleanup_outcome(..., run_state=RUN_STATE_INTERRUPTED)``).

    Returns:
        ``still_in_place``, ``undone_on_resume``, ``needs_team`` and ``notice``.
        ``notice`` is empty when nothing is still in place.
    """
    still = on_resume = 0
    for change in changes:
        if not isinstance(change, Mapping):
            continue
        key = cleanup_outcome(change, run_state=RUN_STATE_INTERRUPTED)
        if not outcome_is_still_in_place(key):
            continue
        still += 1
        if key == OUTCOME_ON_RESUME:
            on_resume += 1
    needs_team = still - on_resume
    notice = ""
    if still:
        head = trn(
            "1 change made by this scan is still in place.",
            "{n} changes made by this scan are still in place.",
            still,
        )
        if on_resume == still:
            tail = trn(
                "ADscan does not undo it on its own: revert it from the workspace's Pending "
                "changes section.",
                "ADscan does not undo them on its own: revert them from the workspace's Pending "
                "changes section.",
                still,
            )
        elif on_resume:
            tail = trn(
                "ADscan can undo {resume} of them when you ask, from the workspace's Pending "
                "changes section. The other one needs your team: see the Cleanup tab.",
                "ADscan can undo {resume} of them when you ask, from the workspace's Pending "
                "changes section. The other {n} need your team: see the Cleanup tab.",
                needs_team,
                resume=on_resume,
            )
        else:
            tail = trn(
                "ADscan cannot undo it. It needs your team: see the Cleanup tab.",
                "ADscan cannot undo them. They need your team: see the Cleanup tab.",
                still,
            )
        notice = join_sentences((head, tail))
    return {
        "still_in_place": still,
        "undone_on_resume": on_resume,
        "needs_team": needs_team,
        "notice": notice,
    }


def outcome_is_still_in_place(key: str) -> bool:
    """Whether a change with this outcome is still in the client's directory.

    The ONE predicate behind both halves of the rule: a change still in place
    is counted in the still-in-place figure AND carries the instruction that
    removes it. Everything except a change known gone qualifies, a revert still
    running included, so a session that dies mid-revert leaves a record with
    its command rather than an empty cell.
    """
    return str(key or "") not in _NOT_IN_PLACE


def outcome_copy(key: str) -> OutcomeCopy:
    """The copy of one outcome (in-progress for an unknown key)."""
    return OUTCOME_COPY.get(str(key or ""), OUTCOME_COPY[OUTCOME_IN_PROGRESS]).localized()


def revert_attempt_rows(attempts: Optional[Iterable[Any]]) -> list[dict[str, str]]:
    """The accounts a revert tried, in client words, in the order they were tried.

    Args:
        attempts: The ledger's ``revert_credential_attempts`` (``principal``,
            ``role``, ``outcome``); anything else is skipped.

    Returns:
        ``{"account", "role", "role_label", "outcome", "outcome_label"}`` rows. No
        secret is ever recorded on an attempt, so none can appear here.
    """
    rows: list[dict[str, str]] = []
    for attempt in attempts or ():
        if not isinstance(attempt, Mapping):
            continue
        role = str(attempt.get("role") or "").strip()
        outcome = str(attempt.get("outcome") or "").strip().lower()
        outcome_label = _ATTEMPT_OUTCOME_LABELS.get(outcome) or ("" if outcome else _ATTEMPT_OUTCOME_LABELS["failed"])
        rows.append(
            {
                "account": str(attempt.get("principal") or "").strip(),
                "role": role,
                "role_label": gettext(REVERT_ROLE_LABELS.get(role) or REVERT_ROLE_LABELS["session"]),
                "outcome": outcome,
                # An outcome token this module does not know is shown as recorded.
                "outcome_label": pgettext("revert attempt", outcome_label) if outcome_label else outcome,
            }
        )
    return rows


#: Names of the libraries the engine is built on. A revert error can carry one
#: from an exception message; the client reads the reason, not the stack.
_INTERNAL_NAMES_RE = None
#: What stands in for a library name inside the engine's recorded reason. The
#: reason is the engine's own English sentence, shown as recorded, so the word
#: that replaces a name inside it stays English too.
_INTERNAL_NAME_REPLACEMENT = "the directory client"


def client_revert_error(error: Any, *, limit: int = 300) -> str:
    """The recorded reason a revert failed, fit to show a client.

    The reason is the engine's own sentence ("Revert as Verified privileged
    account was not confirmed: the directory refused the change") or an
    exception message. Library names are replaced with what they are, and an
    overlong message is cut at a word boundary.
    """
    import re  # noqa: PLC0415

    global _INTERNAL_NAMES_RE  # noqa: PLW0603
    if _INTERNAL_NAMES_RE is None:
        _INTERNAL_NAMES_RE = re.compile(
            r"\b(?:kerbad|aiosmb|badldap|badauth|winacl|asysocks|aardwolf|pypykatz|impacket"
            r"|minikerberos|msldap|asyauth)\b(?:\.[\w.]+)?",
            re.IGNORECASE,
        )
    text = " ".join(str(error or "").split())
    if not text:
        return ""
    text = _INTERNAL_NAMES_RE.sub(_INTERNAL_NAME_REPLACEMENT, text)
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + "..."
    return text


def group_by_outcome(changes: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Normalized changes grouped by outcome, in :data:`OUTCOME_ORDER`.

    Returns:
        One ``{**OutcomeCopy.as_dict(), "changes": [...]}`` per outcome that has
        at least one change. Changes keep their input order.
    """
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for change in changes:
        if not isinstance(change, Mapping):
            continue
        groups.setdefault(cleanup_outcome(change), []).append(change)
    return [
        {**OUTCOME_COPY[key].localized().as_dict(), "changes": groups[key]}
        for key in OUTCOME_ORDER
        if groups.get(key)
    ]


# ── The figure of changes still in place, and its split ───────────────────────
#: Headline of the figure every surface shows for what the client still has to
#: deal with. A change left in place on purpose is not a failure, but it is in
#: the directory all the same, so it is never left out of this figure.
STILL_IN_PLACE_LABEL = gettext_noop("Still in place")


def still_in_place_count(*, manual_required: int, kept: int, in_progress: int) -> int:
    """Every recorded change not confirmed as reverted.

    The ONE definition of the ledger's ``pending_manual`` figure: a revert that
    failed or was never confirmed, a change left in place on purpose, and a
    change whose revert has not settled yet are all still in the directory.
    """
    return int(manual_required) + int(kept) + int(in_progress)


def outcome_tally(changes: Iterable[Mapping[str, Any]]) -> list[tuple[str, int]]:
    """``(outcome key, count)`` for the changes still in place, in display order.

    The outcomes of a change no longer in place are excluded (reverted,
    removed outside ADscan, attested by the operator).
    """
    counts: dict[str, int] = {}
    for change in changes:
        if not isinstance(change, Mapping):
            continue
        key = cleanup_outcome(change)
        if not outcome_is_still_in_place(key):
            continue
        counts[key] = counts.get(key, 0) + 1
    return [(key, counts[key]) for key in OUTCOME_ORDER if counts.get(key)]


def _count(summary: Mapping[str, Any], *keys: str) -> int:
    for key in keys:
        value = summary.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return max(value, 0)
    return 0


def _tally_phrase(key: str, count: int) -> str:
    """``"3 left in place on purpose"``: one outcome's part of the split, agreeing with its count.

    The English is the outcome's :attr:`OutcomeCopy.tally` after the count; a
    translation agrees the phrase with the number, so each outcome has its own
    counted message.
    """
    if key == OUTCOME_IN_PROGRESS:
        text = npgettext("cleanup tally", "{n} still being reverted", "{n} still being reverted", count)
    elif key == OUTCOME_ON_RESUME:
        text = npgettext(
            "cleanup tally",
            "{n} ADscan can undo on request",
            "{n} ADscan can undo on request",
            count,
        )
    elif key == OUTCOME_INTERRUPTED:
        text = npgettext(
            "cleanup tally", "{n} not undone before the scan ended", "{n} not undone before the scan ended", count
        )
    elif key == OUTCOME_FAILED:
        text = npgettext("cleanup tally", "{n} revert failed", "{n} revert failed", count)
    elif key == OUTCOME_NEEDS_RIGHTS:
        text = npgettext(
            "cleanup tally",
            "{n} waiting for an account with the rights",
            "{n} waiting for an account with the rights",
            count,
        )
    elif key == OUTCOME_UNCONFIRMED:
        text = npgettext("cleanup tally", "{n} not confirmed as reverted", "{n} not confirmed as reverted", count)
    elif key == OUTCOME_NO_AUTOMATIC_UNDO:
        text = npgettext("cleanup tally", "{n} with no automatic undo", "{n} with no automatic undo", count)
    elif key == OUTCOME_KEPT:
        text = npgettext("cleanup tally", "{n} left in place on purpose", "{n} left in place on purpose", count)
    else:
        text = npgettext("cleanup tally", "{n} reverted and confirmed", "{n} reverted and confirmed", count)
    return text.format(n=count)


def cleanup_counters(
    summary: Mapping[str, Any] | None,
    changes: Optional[Iterable[Mapping[str, Any]]] = None,
) -> dict[str, Any]:
    """The cleanup figures and their split, worded once for every surface.

    The split names each outcome separately, because the four reasons a change
    is still in place ask different things of the client: one is a decision,
    one needs an account the assessment did not have, one is a revert that
    failed, and one ran without being confirmed. Wording them as a single
    phrase told a client that changes nobody had tried to revert were "not
    confirmed as reverted", which reads as an attempt that fell short.

    Args:
        summary: A cleanup summary (``reverted_confirmed``, ``manual_required``,
            ``kept``, ``in_progress``; legacy keys accepted).
        changes: The normalized rows, when the caller holds them. The split is
            worded per outcome from these; a caller with only a summary gets a
            split that states no outcome it cannot know.

    Returns:
        ``reverted``, ``still_in_place``, ``kept``, ``not_confirmed``, ``label``
        and ``split``. ``split`` is empty when nothing is still in place.
    """
    summary = summary if isinstance(summary, Mapping) else {}
    reverted = _count(summary, "reverted_confirmed", "reverted")
    manual = _count(summary, "manual_required", "failed")
    kept = _count(summary, "kept")
    in_progress = _count(summary, "in_progress", "pending")
    still = still_in_place_count(manual_required=manual, kept=kept, in_progress=in_progress)
    not_confirmed = manual + in_progress
    split = ""
    if still:
        tally = outcome_tally(changes or ())
        # Only when the rows account for the whole figure: a split that does not
        # add up to the number beside it is worse than a general phrase.
        if tally and sum(count for _, count in tally) == still:
            split = ", ".join(_tally_phrase(key, count) for key, count in tally)
        else:
            # Only the counts a summary alone can justify, and never a zero.
            parts = []
            if kept:
                parts.append(_tally_phrase(OUTCOME_KEPT, kept))
            if not_confirmed:
                still_to_resolve = npgettext(
                    "cleanup tally", "{n} still to resolve", "{n} still to resolve", not_confirmed
                )
                parts.append(still_to_resolve.format(n=not_confirmed))
            split = ", ".join(parts)
    return {
        "reverted": reverted,
        "still_in_place": still,
        "kept": kept,
        "not_confirmed": not_confirmed,
        "label": gettext(STILL_IN_PLACE_LABEL),
        "split": split,
    }
