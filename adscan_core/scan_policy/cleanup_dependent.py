"""Steps a scan policy leaves out for want of a cleanup account: ONE derivation, its words.

A ``reverted_when_permitted`` check (an AD CS enrollment, the RBCD computer
account, shadow credentials) writes a change the assessment's own credentials
cannot remove. Under a policy that lists no change for manual cleanup
(``unrevertable_changes = skip``: Audit, Production-sensitive) it is on BY
DEFAULT only when the cleanup account is known, before the attack phase, to be
able to undo that change (:func:`adscan_core.scan_policy.resolve.resolve_policy`
puts the others in ``revert_excluded_ids``). An explicit per-check choice always
wins and never appears here: an explicit "on" runs, an explicit "off" is the
policy's own exclusion.

Before this module the cause was worded in five places, two of them wrong: a
step skipped for want of the account read "The scan policy turns this step
off. Include it in the scan policy to run it." (a fix that does not work), and
the coverage table said "none was supplied" even when an account WAS supplied
and only lacked the right. Every surface now reads :func:`cleanup_dependent_view`:

* the engine's skip notice and attack-path run explanation
  (``skip_notice.explanation_fields``), the reason a route is not offered, the
  live "turn it on?" card (``live_enable.base_off_reasons``);
* the step chip and the route-gap sentence (fixed per cause, translated:
  :mod:`adscan_core.scan_policy.cleanup_dependent_labels`);
* the coverage table, the policy summary and the web policy views;
* the ``adscan ci`` pre-launch notice and the ``adscan start`` cleanup-account
  question.

Three causes when a scan has a run context, one more for a policy read on its
own: no cleanup account supplied; one supplied and checked but not confirmed to
hold the right (named, with where); one supplied whose rights are not
established yet (the checklist runs once the directory is read). It is never a
"blocked" step and never a claim about a defensive control: the step did not run
because ADscan cannot promise to undo it.

Pure and stdlib only (``adscan_core``): the engine, the CLI and the web backend
read the same view.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from adscan_core.cleanup_account_cli import DOMAIN_FLAGS, PASSWORD_FLAGS, USERNAME_FLAGS
from adscan_core.scan_policy.cleanup_dependent_labels import (
    NO_ACCOUNT_STEP_LABEL,
    NOT_YET_CONFIRMED_STEP_LABEL,
    POLICY_VIEW_STEP_LABEL,
    RIGHT_NOT_CONFIRMED_STEP_LABEL,
)
from adscan_core.scan_policy.families import FAMILIES_BY_ID
from adscan_core.scan_policy.model import (
    GROUP_ATTACK_STEPS,
    GROUP_LABELS,
    REVERT_RIGHT_LABELS,
    CheckDefinition,
)
from adscan_core.scan_policy.policy import policy_display_name
from adscan_core.scan_policy.registry import CheckRegistry, load_registry
from adscan_core.scan_policy.resolve import ResolvedScanPolicy, RevertPermissionContext
from adscan_core.scan_policy.revert_rights import (
    SCOPE_CA,
    revert_right,
)

# ── causes ───────────────────────────────────────────────────────────────────
#: No cleanup account is supplied for the run.
CAUSE_NO_ACCOUNT = "no_cleanup_account"
#: A cleanup account is supplied and was checked; it was not confirmed to hold a right.
CAUSE_RIGHT_NOT_CONFIRMED = "right_not_confirmed"
#: A cleanup account is supplied; its rights are not established yet (before collection).
CAUSE_NOT_YET_CONFIRMED = "not_yet_confirmed"
#: A policy read without a run (editor, preview, export): the condition only.
CAUSE_POLICY_VIEW = "depends_on_cleanup_account"
CAUSES: tuple[str, ...] = (
    CAUSE_NO_ACCOUNT,
    CAUSE_RIGHT_NOT_CONFIRMED,
    CAUSE_NOT_YET_CONFIRMED,
    CAUSE_POLICY_VIEW,
)

#: The step chip of each cause (stored on a not-run step, translated at render).
STEP_LABELS: Mapping[str, str] = {
    CAUSE_NO_ACCOUNT: NO_ACCOUNT_STEP_LABEL,
    CAUSE_RIGHT_NOT_CONFIRMED: RIGHT_NOT_CONFIRMED_STEP_LABEL,
    CAUSE_NOT_YET_CONFIRMED: NOT_YET_CONFIRMED_STEP_LABEL,
    CAUSE_POLICY_VIEW: POLICY_VIEW_STEP_LABEL,
}

#: Title of the terminal notice (``adscan ci``, ``adscan start``).
NOTICE_TITLE = "Steps that need a cleanup account"

# ── ways out ─────────────────────────────────────────────────────────────────
WAY_SUPPLY_ACCOUNT = "supply_cleanup_account"
WAY_LIST_FOR_MANUAL_CLEANUP = "list_for_manual_cleanup"
WAY_CONTINUE_WITHOUT = "continue_without"

#: Where a way out is typed. The web form needs no command.
SURFACE_CI = "ci"
SURFACE_SHELL = "shell"
SURFACES: tuple[str, ...] = (SURFACE_CI, SURFACE_SHELL)

#: The commands that exist today, per surface (kept here so a renamed flag or
#: variable is changed once; the env names are locked by a test against the store).
_CLEANUP_FLAG_COMMAND = (
    f"adscan ci ... {USERNAME_FLAGS[0]} <account> {DOMAIN_FLAGS[0]} <domain> "
    f"{PASSWORD_FLAGS[0]} -   (asks for the password or NT hash without showing it)"
)
_CLEANUP_ENV_COMMAND = (
    "ADSCAN_CLEANUP_USERNAME=<account> ADSCAN_CLEANUP_SECRET=<password or NT hash> "
    "ADSCAN_CLEANUP_DOMAIN=<domain> adscan ci ..."
)
_CLEANUP_SCAN_CONFIG = (
    "scan configuration: cleanup_credential: {username: <account>, domain: <domain>, "
    "secret_env: ADSCAN_CLEANUP_SECRET}"
)
_CLEANUP_SHELL_COMMAND = "cleanup_credential set <domain>"



def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _join(items: Iterable[str], word: str = "and") -> str:
    values = [str(i) for i in items if str(i or "").strip()]
    values = list(dict.fromkeys(values))
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    return f"{', '.join(values[:-1])} {word} {values[-1]}"


def _subject(checks: Iterable["CleanupDependentCheck"]) -> str:
    """``18 attack steps`` / ``17 attack steps and 1 check``."""
    items = list(checks)
    steps = sum(1 for c in items if c.group == GROUP_ATTACK_STEPS)
    others = len(items) - steps
    parts = []
    if steps:
        parts.append(_plural(steps, "attack step", "attack steps"))
    if others:
        parts.append(_plural(others, "check", "checks"))
    return " and ".join(parts)


# ── what a right asks of the account ─────────────────────────────────────────


@dataclass(frozen=True)
class RightNeed:
    """One revert right a check needs, and what holding it asks of the account.

    Attributes:
        token: The ``REVERT_RIGHT_*`` value.
        scope: ``domain`` / ``forest`` / ``ca``.
        undoes: Completes "an account allowed to ..." (the undo itself).
        requirement: What the account must hold, as the client grants it.
        unconfirmed_in: Where the run checked it and did not confirm it.
    """

    token: str
    scope: str
    undoes: str
    requirement: str
    unconfirmed_in: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "scope": self.scope,
            "undoes": self.undoes,
            "requirement": self.requirement,
            "unconfirmed_in": list(self.unconfirmed_in),
        }


def right_requirement(token: str) -> str:
    """What an account must hold to own ``token``, in the words an administrator grants.

    Worded in :mod:`adscan_core.reporting.scan_policy_copy` (stored in English).
    """
    from adscan_core.reporting import scan_policy_copy as copy  # noqa: PLC0415

    return copy.english(lambda: copy.revert_right_requirement(token))


def _need(token: str, context: RevertPermissionContext | None) -> RightNeed:
    right = revert_right(token)
    unconfirmed: tuple[str, ...] = ()
    if context is not None:
        unconfirmed = dict(context.unconfirmed_rights).get(token, ())
    return RightNeed(
        token=token,
        scope=right.scope if right is not None else "",
        undoes=REVERT_RIGHT_LABELS.get(token, token),
        requirement=right_requirement(token),
        unconfirmed_in=tuple(unconfirmed),
    )


# ── one check ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CleanupDependentCheck:
    """One check left out at its default state for want of a cleanup account.

    Attributes:
        check_id / title: The check.
        family / family_label / group / group_label: Where it sits in the policy.
        cause: One of :data:`CAUSES`.
        rights: Every revert right its change needs.
        missing: The rights the run did not confirm (all of them when no
            account is supplied or nothing is established yet).
        leaves: What the change it makes is, in client words.
    """

    check_id: str
    title: str
    family: str
    family_label: str
    group: str
    group_label: str
    cause: str
    rights: tuple[RightNeed, ...]
    missing: tuple[RightNeed, ...]
    leaves: str

    @property
    def step_label(self) -> str:
        """The chip a not-run step of this check carries (stored English, translated at render)."""
        return STEP_LABELS[self.cause]

    @property
    def reason(self) -> str:
        """Why it did not run, one sentence (operator and web copy)."""
        return cause_sentence(self.cause, self.missing)

    @property
    def offer_reason(self) -> str:
        """The reason a route whose next step is this check is not offered for execution."""
        return f"Not executed: {self.title} is off by default. {self.reason}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "family": self.family,
            "family_label": self.family_label,
            "group": self.group,
            "group_label": self.group_label,
            "cause": self.cause,
            "reason": self.reason,
            "step_label": self.step_label,
            "leaves": self.leaves,
            "rights": [r.to_dict() for r in self.rights],
            "missing_rights": [r.token for r in self.missing],
        }


def cause_sentence(cause: str, missing: Iterable[RightNeed]) -> str:
    """The one sentence for a check left out by ``cause``.

    ``missing`` names the rights not confirmed: the sentence says what the
    account needs, so the operator asks the client for exactly that (a CA
    permission for a certificate step, never domain administration). Worded in
    :mod:`adscan_core.reporting.scan_policy_copy` (stored in English).
    """
    from adscan_core.reporting import scan_policy_copy as copy  # noqa: PLC0415

    needs = [(n.token, n.unconfirmed_in) for n in missing]
    return copy.english(lambda: copy.cleanup_cause_sentence(cause, needs))


def cause_for(context: RevertPermissionContext | None) -> str:
    """The cause every left-out check of a run shares (it depends on the run, not the check)."""
    if context is None:
        return CAUSE_POLICY_VIEW
    if not context.cleanup_account_supplied:
        return CAUSE_NO_ACCOUNT
    if not context.rights_checked:
        return CAUSE_NOT_YET_CONFIRMED
    return CAUSE_RIGHT_NOT_CONFIRMED


def _leaves(check: CheckDefinition) -> str:
    """What the change is, from the rights' checklist subjects."""
    subjects = []
    for token in check.revert_rights:
        right = revert_right(token)
        if right is not None and right.row_label:
            subjects.append(right.row_label)
    return _join(subjects)


def _missing(
    check: CheckDefinition, cause: str, context: RevertPermissionContext | None
) -> tuple[RightNeed, ...]:
    needs = tuple(_need(t, context) for t in check.revert_rights)
    if cause in (CAUSE_NO_ACCOUNT, CAUSE_POLICY_VIEW) or context is None:
        return needs
    # With an account supplied, a CA right is established by the CA at issuance
    # (``resolve._revert_known_possible``): only directory rights keep it off.
    directory = tuple(n for n in needs if n.scope != SCOPE_CA)
    return tuple(n for n in directory if n.token not in context.verified_rights) or directory


def cleanup_dependent_check(
    resolved: ResolvedScanPolicy, check_id: str, registry: CheckRegistry | None = None
) -> CleanupDependentCheck | None:
    """The entry of ``check_id`` when the policy leaves it out for want of an account, else ``None``."""
    if check_id not in resolved.revert_excluded_ids:
        return None
    reg = registry or load_registry()
    check = reg.get(check_id)
    if check is None:
        return None
    context = resolved.revert_permission
    cause = cause_for(context)
    family = FAMILIES_BY_ID.get(check.family)
    return CleanupDependentCheck(
        check_id=check.check_id,
        title=check.title or check.check_id,
        family=check.family,
        family_label=family.label if family is not None else check.family,
        group=check.group,
        group_label=GROUP_LABELS.get(check.group, ""),
        cause=cause,
        rights=tuple(_need(t, context) for t in check.revert_rights),
        missing=_missing(check, cause, context),
        leaves=_leaves(check),
    )


# ── the view ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class WayOut:
    """One way to proceed, with the commands that exist today per surface."""

    way: str
    label: str
    detail: str
    commands: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "way": self.way,
            "label": self.label,
            "detail": self.detail,
            "commands": {k: list(v) for k, v in self.commands.items()},
        }


@dataclass(frozen=True)
class CleanupDependentView:
    """Every check a policy leaves out at its default state for want of a cleanup account."""

    policy_name: str
    cause: str
    checks: tuple[CleanupDependentCheck, ...]

    @property
    def empty(self) -> bool:
        return not self.checks

    @property
    def check_ids(self) -> tuple[str, ...]:
        return tuple(c.check_id for c in self.checks)

    @property
    def headline(self) -> str:
        """What happens, one sentence (``""`` when nothing applies)."""
        return view_headline(self.cause, self.checks, self.policy_name)

    @property
    def families(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        """``((family label, (titles, ...)), ...)``, every name, in family order."""
        order: dict[str, list[str]] = {}
        for check in sorted(self.checks, key=_check_order):
            order.setdefault(check.family_label, []).append(check.title)
        return tuple((label, tuple(titles)) for label, titles in order.items())

    @property
    def ways_out(self) -> tuple[WayOut, ...]:
        return ways_out(self.cause, self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": not self.empty,
            "policy_name": self.policy_name,
            "cause": self.cause,
            "headline": self.headline,
            "count": len(self.checks),
            "checks": [c.to_dict() for c in self.checks],
            "families": [
                {"label": label, "titles": list(titles)} for label, titles in self.families
            ],
            "ways_out": [w.to_dict() for w in self.ways_out],
        }


def _check_order(check: CleanupDependentCheck) -> tuple[int, str]:
    family = FAMILIES_BY_ID.get(check.family)
    return (family.order if family is not None else 99, check.title.lower())


def view_headline(cause: str, checks: Iterable[CleanupDependentCheck], policy_name: str) -> str:
    """The sentence that opens every notice of this cause (stored in English).

    Worded in :mod:`adscan_core.reporting.scan_policy_copy`, where a render
    rebuilds it in its own language.
    """
    from adscan_core.reporting import scan_policy_copy as copy  # noqa: PLC0415

    items = list(checks)
    steps = sum(1 for c in items if c.group == GROUP_ATTACK_STEPS)
    return copy.english(
        lambda: copy.cleanup_dependent_headline(
            cause, steps=steps, others=len(items) - steps, policy_name=policy_name
        )
    )


def ways_out(cause: str, checks: Iterable[CleanupDependentCheck]) -> tuple[WayOut, ...]:
    """The three ways to proceed, as structured data with today's commands."""
    from adscan_core.scan_policy.settings import (  # noqa: PLC0415
        SETTINGS_BY_KEY,
        UNREVERTABLE_CHANGES,
        UNREVERTABLE_CHANGES_LIST,
    )

    items = list(checks)
    if not items:
        return ()
    requirements = _join(
        dict.fromkeys(n.requirement for c in items for n in (c.missing or c.rights))
    )
    setting = SETTINGS_BY_KEY[UNREVERTABLE_CHANGES]
    choice = next((c[1] for c in setting.choices if c[0] == UNREVERTABLE_CHANGES_LIST), "")
    supply_label = (
        "Supply a cleanup account that holds the right"
        if cause == CAUSE_RIGHT_NOT_CONFIRMED
        else "Supply a cleanup account"
    )
    return (
        WayOut(
            way=WAY_SUPPLY_ACCOUNT,
            label=supply_label,
            detail=(
                f"The account needs {requirements}. ADscan uses it only to undo its own "
                "changes, never for the assessment, and confirms what it can undo before "
                "any of these steps runs."
            ),
            commands={
                SURFACE_CI: (_CLEANUP_FLAG_COMMAND, _CLEANUP_ENV_COMMAND, _CLEANUP_SCAN_CONFIG),
                SURFACE_SHELL: (_CLEANUP_SHELL_COMMAND,),
            },
        ),
        WayOut(
            way=WAY_LIST_FOR_MANUAL_CLEANUP,
            label="List the changes for manual cleanup",
            detail=(
                f"Set the scan policy setting '{setting.label}' to '{choice}'. These steps "
                "then run, and a change no available account can undo is listed in the "
                "report with the steps your team runs to remove it."
            ),
            commands={
                SURFACE_CI: (
                    "scan configuration: checks: {settings: {"
                    f"{UNREVERTABLE_CHANGES}: {UNREVERTABLE_CHANGES_LIST}}}}}",
                ),
                SURFACE_SHELL: (
                    f"policy create <name> --set {UNREVERTABLE_CHANGES}="
                    f"{UNREVERTABLE_CHANGES_LIST}",
                    "policy use <name>",
                ),
            },
        ),
        WayOut(
            way=WAY_CONTINUE_WITHOUT,
            label="Continue without them",
            detail=(
                "The scan runs every other step. The report states that each of these "
                "did not run and why."
            ),
        ),
    )


def cleanup_dependent_view(
    resolved: ResolvedScanPolicy | None, registry: CheckRegistry | None = None
) -> CleanupDependentView:
    """THE view: the checks ``resolved`` leaves out for want of a cleanup account.

    Empty when there is no policy, when the policy lists such changes for
    manual cleanup, or when the account covers every one. Only checks at their
    DEFAULT state are here (``resolve_policy`` never puts an explicit choice in
    ``revert_excluded_ids``).
    """
    if resolved is None:
        return CleanupDependentView(policy_name="", cause=CAUSE_POLICY_VIEW, checks=())
    reg = registry or load_registry()
    entries = [
        entry
        for cid in sorted(resolved.revert_excluded_ids)
        if (entry := cleanup_dependent_check(resolved, cid, reg)) is not None
    ]
    entries.sort(key=_check_order)
    return CleanupDependentView(
        policy_name=policy_display_name(resolved.definition),
        cause=cause_for(resolved.revert_permission),
        checks=tuple(entries),
    )


# ── what the cleanup account needs, for the New scan form ────────────────────

#: The minimum, stated before any account is known: one named right per kind
#: of change, held where that change is made.
ACCOUNT_MINIMUM_LINE = (
    "At minimum, the account needs, for each kind of change, the right that undoes it, "
    "held where that change is made."
)

#: The recommendation and its reason (founder, 2026-11-30): one Enterprise Admin
#: of the forest covers every domain of that forest and the forest configuration,
#: so a scan of several domains of one forest needs one cleanup account, not one
#: per domain. Recommended, never required; a trust carries nothing across.
ACCOUNT_RECOMMENDATION_LINE = (
    "Recommended: one account in Enterprise Admins of the forest root. It can undo the "
    "changes in every domain of that forest and in the forest configuration, which holds "
    "the certificate templates, so a scan that covers several domains of one forest needs "
    "a single cleanup account instead of one per domain. A trusted forest needs its own "
    "account: an Enterprise Admin of one forest holds nothing across a forest trust. After "
    "you validate the account, the checklist shows exactly which domains and certification "
    "authorities it covers."
)


def requirement_rows(view: CleanupDependentView) -> list[dict[str, Any]]:
    """One row per distinct requirement the left-out checks share, with who needs it.

    A check whose change needs two rights (a computer account and a certificate)
    is counted under each. Rows follow the revert-right checklist order; each
    names the families and how many checks of each need it.
    """
    rows: dict[str, dict[str, Any]] = {}
    for check in sorted(view.checks, key=_check_order):
        for need in check.missing or check.rights:
            row = rows.get(need.requirement)
            if row is None:
                right = revert_right(need.token)
                row = rows[need.requirement] = {
                    "requirement": need.requirement,
                    "scope": need.scope,
                    "tokens": [],
                    "undoes": [],
                    "count": 0,
                    "families": {},
                    "check_ids": [],
                    "_order": right.checklist_order if right is not None else 999,
                }
            if need.token not in row["tokens"]:
                row["tokens"].append(need.token)
                row["undoes"].append(need.undoes)
            if check.check_id in row["check_ids"]:
                continue
            row["check_ids"].append(check.check_id)
            row["count"] += 1
            row["families"][check.family_label] = row["families"].get(check.family_label, 0) + 1
    out = []
    for row in sorted(rows.values(), key=lambda r: (r["_order"], r["requirement"])):
        row.pop("_order")
        row["families"] = [{"label": k, "count": v} for k, v in row["families"].items()]
        row["subject"] = _subject(c for c in view.checks if c.check_id in row["check_ids"])
        out.append(row)
    return out


def _form_summary_lines(view: CleanupDependentView) -> tuple[str, str]:
    """``(coverage_line, decision_line)`` for the form's summary rail."""
    if view.empty:
        return "", ""
    subject = _subject(view.checks)
    if view.cause == CAUSE_NOT_YET_CONFIRMED:
        return f"{subject} more once the cleanup account is confirmed", ""
    if view.cause in (CAUSE_NO_ACCOUNT, CAUSE_RIGHT_NOT_CONFIRMED):
        return (
            f"{subject} more with a cleanup account",
            f"{subject[0].upper()}{subject[1:]} will be mapped, not executed.",
        )
    return f"{subject} more with a cleanup account", ""


def cleanup_account_form_view(view: CleanupDependentView) -> dict[str, Any]:
    """What the New scan form says about the cleanup account, for ``view``'s policy."""
    coverage_line, decision_line = _form_summary_lines(view)
    return {
        # "18 attack steps": the subject every form line about these steps uses.
        "subject": _subject(view.checks) if not view.empty else "",
        # The summary rail: under the coverage figure, and the decision a launch
        # asks for when these steps would be mapped and not executed.
        "coverage_line": coverage_line,
        "decision_line": decision_line,
        "minimum_line": ACCOUNT_MINIMUM_LINE,
        "recommendation_line": ACCOUNT_RECOMMENDATION_LINE,
        "requirement_rows": requirement_rows(view),
    }


#: States of a policy's "Steps that need a cleanup account" comparison cell.
CELL_NEEDS_ACCOUNT = "needs_account"
CELL_LISTED = "listed_for_manual_cleanup"
CELL_NONE = "none"


def policy_cleanup_cell(
    resolved: ResolvedScanPolicy | None, registry: CheckRegistry | None = None
) -> dict[str, str]:
    """The comparison cell for one policy: what it does with these steps.

    ``needs_account`` when steps are left out for want of a cleanup account (the
    count and cause of ``resolved``'s run context); ``listed`` when the policy
    runs such steps without one and lists what nobody can undo for manual
    cleanup; ``none`` when the policy runs no step whose change only a cleanup
    account can undo.
    """
    if resolved is None:
        return {"state": CELL_NONE, "value": "None", "note": ""}
    reg = registry or load_registry()
    view = cleanup_dependent_view(resolved, reg)
    if not view.empty:
        cause = view.cause
        if cause == CAUSE_NOT_YET_CONFIRMED:
            note = "Run once the cleanup account is confirmed to undo their change"
        else:
            note = "Run only with a cleanup account able to undo their change"
        return {"state": CELL_NEEDS_ACCOUNT, "value": _subject(view.checks), "note": note}
    from adscan_core.scan_policy.model import ENV_REVERTED_WHEN_PERMITTED  # noqa: PLC0415

    runs_them = any(
        (c := reg.get(cid)) is not None and c.environment_change == ENV_REVERTED_WHEN_PERMITTED
        for cid in resolved.effective_ids
    )
    if runs_them and resolved.lists_unrevertable_changes:
        return {
            "state": CELL_LISTED,
            "value": "Run without one",
            "note": "What no account can undo is listed for your team",
        }
    return {"state": CELL_NONE, "value": "None", "note": ""}


#: Coverage-table label of a row persisted before the cause was recorded.
UNKNOWN_CAUSE_LABEL = "Not executed: no cleanup account was confirmed to undo its change."


def step_label_for(cause: Any) -> str:
    """The chip of ``cause``; a neutral one for a block written before causes existed."""
    return STEP_LABELS.get(str(cause or ""), UNKNOWN_CAUSE_LABEL)


def cleanup_skip_reason(reason: str, policy_name: str) -> str:
    """The skip notice's reason sentence: the policy's default, and why."""
    text = str(reason or "").strip() or cause_sentence(CAUSE_NO_ACCOUNT, ())
    lowered = text[0].lower() + text[1:]
    if policy_name:
        return f"The scan policy '{policy_name}' leaves it out by default: {lowered}"
    return f"It is left out by default: {lowered}"


def cleanup_enable_lead(cause: str) -> str:
    """The words before the cleanup-account command in a skip notice."""
    if cause == CAUSE_RIGHT_NOT_CONFIRMED:
        return "Supply one that holds that right with "
    if cause == CAUSE_NOT_YET_CONFIRMED:
        return "To use another account, run "
    return "Supply one with "


def cleanup_next_step(cause: str, *, shell_command: bool = True) -> str:
    """The way back, for a run's explanation (``shell_command`` False: ``adscan ci``, the web)."""
    if cause == CAUSE_NOT_YET_CONFIRMED:
        return (
            "No action is needed: the step runs once the cleanup account is confirmed to "
            "undo its change."
        )
    manual = "or set the scan policy to list such changes for manual cleanup."
    if shell_command:
        return f"{cleanup_enable_lead(cause)}'{_CLEANUP_SHELL_COMMAND}', {manual}"
    holds = " that holds that right" if cause == CAUSE_RIGHT_NOT_CONFIRMED else ""
    return f"Supply a cleanup account{holds} for the scan, {manual}"


def summary_line(view: CleanupDependentView) -> str:
    """The policy summary's sentence for these steps, naming every one, or ``""``."""
    from adscan_core.reporting import scan_policy_copy as copy  # noqa: PLC0415

    if view.empty:
        return ""
    steps = sum(1 for c in view.checks if c.group == GROUP_ATTACK_STEPS)
    return copy.english(
        lambda: copy.cleanup_dependent_summary_line(
            view.cause,
            steps=steps,
            others=len(view.checks) - steps,
            policy_name=view.policy_name,
            titles=[c.title for c in view.checks],
        )
    )


def cleanup_stop_label(position: int, title: str) -> str:
    """The route-list label of a route stopped at a cleanup-dependent step."""
    lead = f"stops at step {position}" if position > 0 else "stops"
    return f"{lead}: {title or 'a step'} needs a cleanup account able to undo its change"


def is_cleanup_step_label(label: Any) -> bool:
    """Whether a stored step label is one of this cause's chips."""
    return str(label or "").strip() in set(STEP_LABELS.values())


def cleanup_unlock_line(titles: Iterable[str]) -> str:
    """The sentence beside a route a cleanup-dependent step kept from being proven, or ``""``."""
    from adscan_core.reporting import scan_policy_copy as copy  # noqa: PLC0415

    return copy.english(lambda: copy.cleanup_unlock_line(titles))


__all__ = (
    "ACCOUNT_MINIMUM_LINE",
    "ACCOUNT_RECOMMENDATION_LINE",
    "CELL_LISTED",
    "CELL_NEEDS_ACCOUNT",
    "CELL_NONE",
    "cleanup_account_form_view",
    "policy_cleanup_cell",
    "requirement_rows",
    "CAUSES",
    "CAUSE_NOT_YET_CONFIRMED",
    "CAUSE_NO_ACCOUNT",
    "CAUSE_POLICY_VIEW",
    "CAUSE_RIGHT_NOT_CONFIRMED",
    "CleanupDependentCheck",
    "NOTICE_TITLE",
    "CleanupDependentView",
    "RightNeed",
    "STEP_LABELS",
    "SURFACES",
    "SURFACE_CI",
    "SURFACE_SHELL",
    "WAY_CONTINUE_WITHOUT",
    "WAY_LIST_FOR_MANUAL_CLEANUP",
    "WAY_SUPPLY_ACCOUNT",
    "WayOut",
    "UNKNOWN_CAUSE_LABEL",
    "cause_for",
    "cause_sentence",
    "cleanup_enable_lead",
    "cleanup_next_step",
    "cleanup_stop_label",
    "cleanup_skip_reason",
    "step_label_for",
    "summary_line",
    "cleanup_dependent_check",
    "cleanup_dependent_view",
    "cleanup_unlock_line",
    "is_cleanup_step_label",
    "right_requirement",
    "view_headline",
    "ways_out",
)
