"""Accounts and privileges: the EFFECT switches of a scan policy.

A technique says HOW a step acts (add a member, plant a scheduled task through
Group Policy, escalate through SQL Server). An effect says WHAT the step leaves
behind in the client's estate, whatever technique produced it (founder
decisions, 2026-11-23). Four effects are switched on their own, layered over
the techniques:

* ``create_local_admin``: a NEW local account created as an administrator of a
  computer that is NOT a domain controller (a Group Policy scheduled task on a
  member, the SQL Server escalation on a member server).
* ``create_tier0_account``: a NEW, temporary account created with domain-level
  (Tier 0) privilege: a domain account added to Domain Admins, or created in a
  domain controller's BUILTIN\\Administrators. Deleted entirely afterwards.
* ``grant_tier0_to_existing_account``: an EXISTING account added to a Tier 0
  (AdminSDHolder-protected) group. Tier 0 is decided from directory data (the
  stamped privilege tier, ``adminCount``), never a name.
* ``create_computer_account``: a computer account created under the domain's
  machine-account quota (RBCD with a new computer, a KCD or ESC14 helper).

The technique declares nothing: the executor decides, from directory data when
the step runs, which effect THIS step produces (a domain controller or a member,
a new account or an existing one, a Tier 0 group or an ordinary one) and asks
the policy. The policy's answer is fixed before the attack phase, from how each
change is undone (``revert_mode``):

* ``self_provided``: the step's own success hands ADscan the means to undo it.
  An account created as an administrator (of a member, or of the domain) can
  remove what the step planted and then delete itself as the last operation,
  confirmed by a re-read (a privileged credential ADscan already holds, or the
  cleanup account, goes first; a delete that is not confirmed is listed for
  manual cleanup). A step that fails creates no account, and its plant is
  undone with the author's own write right. Knowable before the scan, so the
  Audit default is ON with or without a cleanup account.
* ``never``: not fully reversible whatever account is held. Adding an existing
  account to a protected group leaves SDProp's residue on that account once it
  is removed (``adminCount=1`` and the AdminSDHolder access list with
  inheritance off), which ADscan lists for manual cleanup. Audit default OFF.
* ``rights``: undone only by an account holding the listed revert rights (a
  computer account created under the quota: its creator holds no delete right).
  Audit default ON only when the cleanup account was verified for them.

An EXPLICIT choice (the policy's ``settings`` block, or a per-scan override)
always wins: "on" runs even when no account can undo the change, and the change
is listed for manual cleanup with the exact steps; "off" never runs. Lab / CTF
(which lists unrevertable changes for manual cleanup) defaults every effect on;
Production-sensitive defaults every effect off. Nothing here re-decides at run
time. Stdlib only; never imports ``adscan_internal``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from adscan_core.scan_policy.model import REVERT_RIGHT_DELETE_COMPUTER_ACCOUNT

EFFECT_CREATE_LOCAL_ADMIN = "create_local_admin"
EFFECT_CREATE_TIER0_ACCOUNT = "create_tier0_account"
EFFECT_GRANT_TIER0_TO_EXISTING = "grant_tier0_to_existing_account"
EFFECT_CREATE_COMPUTER_ACCOUNT = "create_computer_account"

#: How each effect's change is undone.
REVERT_SELF_PROVIDED = "self_provided"
REVERT_NEVER = "never"
REVERT_RIGHTS = "rights"

#: Setting values (one setting per effect, key = effect id).
EFFECT_ON = "on"
EFFECT_OFF = "off"

#: The policy-editor group the settings are shown under.
GROUP_ACCOUNTS_AND_PRIVILEGES = "accounts_privileges"
#: The settings that decide what a scan leaves in the directory (reverting its
#: changes, and what happens to a change no available account can undo).
GROUP_DIRECTORY_CHANGES = "directory_changes"
GROUP_LABELS: Mapping[str, str] = {
    GROUP_DIRECTORY_CHANGES: "What the scan leaves in your directory",
    GROUP_ACCOUNTS_AND_PRIVILEGES: "Accounts and privileges",
}

# Why an effect is on or off for a resolved policy (the disclosure reads it).
BASIS_EXPLICIT_ON = "explicit_on"
BASIS_EXPLICIT_OFF = "explicit_off"
#: On by default: the policy lists unrevertable changes for cleanup (Lab / CTF).
BASIS_DEFAULT_ON = "default_on"
#: On by default: the step's own success provides the means to undo it.
BASIS_DEFAULT_ON_SELF_REVERTING = "default_on_self_reverting"
#: On by default: the cleanup account was verified to be able to undo it.
BASIS_DEFAULT_ON_REVERTIBLE = "default_on_revertible"
#: Off because the base keeps it off (Production-sensitive).
BASIS_DEFAULT_OFF = "default_off"
#: Off by default: no account known before the scan can undo it.
BASIS_DEFAULT_OFF_UNREVERTABLE = "default_off_unrevertable"
#: Off by default: it can never be undone completely (the SDProp residue).
BASIS_DEFAULT_OFF_RESIDUE = "default_off_residue"


@dataclass(frozen=True)
class AccountEffect:
    """One effect switch.

    Attributes:
        key: Effect id, also the policy setting key.
        label: Client-facing switch name (the setting label).
        description: One sentence on what the switch governs.
        revert_mode: ``self_provided`` / ``never`` / ``rights``.
        reason: ``not_executed_reason`` recorded on a step the switch kept from
            running (worded in ``attack_path_execution_events.DECLINED_REASONS``).
        revert_rights: For ``rights``: the tokens an account needs to undo it.
    """

    key: str
    label: str
    description: str
    revert_mode: str
    reason: str
    revert_rights: tuple[str, ...] = ()


ACCOUNT_EFFECTS: tuple[AccountEffect, ...] = (
    AccountEffect(
        key=EFFECT_CREATE_LOCAL_ADMIN,
        label="Create a local administrator on a computer that is not a domain controller",
        description=(
            "Steps that create a new local account in the Administrators group of a "
            "member server or workstation, such as a Group Policy scheduled task or a "
            "SQL Server escalation on that computer. The account is deleted afterwards."
        ),
        revert_mode=REVERT_SELF_PROVIDED,
        reason="local_admin_creation_off",
    ),
    AccountEffect(
        key=EFFECT_CREATE_TIER0_ACCOUNT,
        label="Create a temporary account with domain-level privilege",
        description=(
            "Steps that create a new account with control of the domain, such as a "
            "Domain Admins member or an administrator of a domain controller. ADscan "
            "removes what the step planted and deletes the account afterwards."
        ),
        revert_mode=REVERT_SELF_PROVIDED,
        reason="tier0_account_creation_off",
    ),
    AccountEffect(
        key=EFFECT_GRANT_TIER0_TO_EXISTING,
        label="Add an existing account to a protected (Tier 0) group",
        description=(
            "Steps that add an account that already exists to a group protected by "
            "AdminSDHolder. Removing it again does not undo everything: the account "
            "keeps adminCount set to 1 and the protected access list, which your team "
            "clears by hand with the steps the report gives."
        ),
        revert_mode=REVERT_NEVER,
        reason="tier0_group_grant_off",
    ),
    AccountEffect(
        key=EFFECT_CREATE_COMPUTER_ACCOUNT,
        label="Create computer accounts",
        description=(
            "Steps that add a computer account to the domain under its machine account "
            "quota, such as resource-based constrained delegation through a new computer."
        ),
        revert_mode=REVERT_RIGHTS,
        reason="computer_account_creation_off",
        revert_rights=(REVERT_RIGHT_DELETE_COMPUTER_ACCOUNT,),
    ),
)

ACCOUNT_EFFECTS_BY_KEY: dict[str, AccountEffect] = {e.key: e for e in ACCOUNT_EFFECTS}
ACCOUNT_EFFECT_KEYS: tuple[str, ...] = tuple(ACCOUNT_EFFECTS_BY_KEY)
ACCOUNT_EFFECT_REASONS: frozenset[str] = frozenset(e.reason for e in ACCOUNT_EFFECTS)

#: The bases whose built-in keeps every effect off (Production-sensitive, its
#: earlier name, and the read-only detection base).
BASES_EFFECTS_OFF: frozenset[str] = frozenset(
    {"production_sensitive", "safe_for_production", "detection_only"}
)


@dataclass(frozen=True)
class EffectDecision:
    """Whether a resolved policy lets one effect happen, and why.

    Attributes:
        effect: The effect id.
        enabled: Whether steps producing it run.
        basis: One of the ``BASIS_*`` codes.
        revertible: Whether its change is known, before the scan, to be
            undoable (self-provided, verified rights, or a policy listing
            unrevertable changes for manual cleanup).
    """

    effect: str
    enabled: bool
    basis: str
    revertible: bool

    @property
    def enabled_without_revert_path(self) -> bool:
        """Turned on by the user although no known account can undo it."""
        return self.enabled and self.basis == BASIS_EXPLICIT_ON and not self.revertible

    def to_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect,
            "enabled": self.enabled,
            "basis": self.basis,
            "revertible": self.revertible,
        }


def _explicit_value(explicit: Mapping[str, Any] | None, key: str) -> str:
    if not isinstance(explicit, Mapping):
        return ""
    value = str(explicit.get(key) or "").strip().lower()
    return value if value in (EFFECT_ON, EFFECT_OFF) else ""


def effect_revertible(effect: AccountEffect, verified_rights: Iterable[str]) -> bool:
    """Whether ``effect``'s change is known to be undoable with ``verified_rights``."""
    if effect.revert_mode == REVERT_SELF_PROVIDED:
        return True
    if effect.revert_mode == REVERT_NEVER:
        return False
    held = {str(t) for t in verified_rights}
    return bool(effect.revert_rights) and all(r in held for r in effect.revert_rights)


def decide_account_effects(
    explicit: Mapping[str, Any] | None,
    *,
    base: str | None,
    lists_unrevertable: bool,
    verified_rights: Iterable[str] = (),
) -> dict[str, EffectDecision]:
    """Every effect's decision for a policy, fixed before the attack phase.

    Args:
        explicit: The policy's explicit ``settings`` block (per-scan overrides
            folded in).
        base: The policy's base (``production_sensitive`` keeps every default off).
        lists_unrevertable: The policy runs a change no account can undo and
            lists it for manual cleanup (``unrevertable_changes``, Lab's default).
        verified_rights: Revert-right tokens the cleanup account was verified,
            read-only, to hold in every in-scope domain before the attack phase.

    Returns:
        ``{effect: EffectDecision}``.
    """
    rights = tuple(verified_rights)
    out: dict[str, EffectDecision] = {}
    for effect in ACCOUNT_EFFECTS:
        undoable = effect_revertible(effect, rights)
        revertible = bool(lists_unrevertable) or undoable
        value = _explicit_value(explicit, effect.key)
        if value == EFFECT_ON:
            decision = EffectDecision(effect.key, True, BASIS_EXPLICIT_ON, revertible)
        elif value == EFFECT_OFF:
            decision = EffectDecision(effect.key, False, BASIS_EXPLICIT_OFF, revertible)
        elif str(base or "") in BASES_EFFECTS_OFF:
            decision = EffectDecision(effect.key, False, BASIS_DEFAULT_OFF, revertible)
        elif lists_unrevertable:
            decision = EffectDecision(effect.key, True, BASIS_DEFAULT_ON, True)
        elif undoable and effect.revert_mode == REVERT_SELF_PROVIDED:
            decision = EffectDecision(effect.key, True, BASIS_DEFAULT_ON_SELF_REVERTING, True)
        elif undoable:
            decision = EffectDecision(effect.key, True, BASIS_DEFAULT_ON_REVERTIBLE, True)
        elif effect.revert_mode == REVERT_NEVER:
            decision = EffectDecision(effect.key, False, BASIS_DEFAULT_OFF_RESIDUE, False)
        else:
            decision = EffectDecision(effect.key, False, BASIS_DEFAULT_OFF_UNREVERTABLE, False)
        out[effect.key] = decision
    return out


def effect_label(key: str) -> str:
    """The client-facing switch name of an effect (``""`` when unknown)."""
    effect = ACCOUNT_EFFECTS_BY_KEY.get(str(key or ""))
    return effect.label if effect is not None else ""


def effect_reason(key: str) -> str:
    """The ``not_executed_reason`` of an effect (``""`` when unknown)."""
    effect = ACCOUNT_EFFECTS_BY_KEY.get(str(key or ""))
    return effect.reason if effect is not None else ""


__all__ = (
    "ACCOUNT_EFFECTS",
    "ACCOUNT_EFFECTS_BY_KEY",
    "ACCOUNT_EFFECT_KEYS",
    "ACCOUNT_EFFECT_REASONS",
    "AccountEffect",
    "BASES_EFFECTS_OFF",
    "BASIS_DEFAULT_OFF",
    "BASIS_DEFAULT_OFF_RESIDUE",
    "BASIS_DEFAULT_OFF_UNREVERTABLE",
    "BASIS_DEFAULT_ON",
    "BASIS_DEFAULT_ON_REVERTIBLE",
    "BASIS_DEFAULT_ON_SELF_REVERTING",
    "BASIS_EXPLICIT_OFF",
    "BASIS_EXPLICIT_ON",
    "EFFECT_CREATE_COMPUTER_ACCOUNT",
    "EFFECT_CREATE_LOCAL_ADMIN",
    "EFFECT_CREATE_TIER0_ACCOUNT",
    "EFFECT_GRANT_TIER0_TO_EXISTING",
    "EFFECT_OFF",
    "EFFECT_ON",
    "EffectDecision",
    "GROUP_ACCOUNTS_AND_PRIVILEGES",
    "GROUP_DIRECTORY_CHANGES",
    "GROUP_LABELS",
    "REVERT_NEVER",
    "REVERT_RIGHTS",
    "REVERT_SELF_PROVIDED",
    "decide_account_effects",
    "effect_label",
    "effect_reason",
    "effect_revertible",
)
