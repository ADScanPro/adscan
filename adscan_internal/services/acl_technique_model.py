"""ACL rights are executed through techniques: the SSOT of that mapping.

An ACL right (GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns,
AllExtendedRights, WriteAccountRestrictions) is not something a scan policy
switches on or off. What the policy switches are the TECHNIQUES a right is
executed through, and which ones apply depends on the kind of object the right
is held over: on a user, shadow credentials, a targeted Kerberoast or a
password reset; on a computer, shadow credentials or RBCD; on a group, adding a
member; on a GPO, Group Policy abuse; on an OU, OU inheritance abuse; on the
domain object, granting replication rights.

This module declares, once:

* :data:`RIGHT_TECHNIQUES`: per right and per target kind, the technique checks
  in the dispatcher's preference order (``cli/ace_step_execution.py`` and the
  helpers it calls). A (right, kind) pair absent from the map has no technique
  implemented: the step is unsupported, never excluded by the policy.
* :data:`TECHNIQUE_DECLARATIONS`: the techniques that have no graph relation of
  their own (they are only ever reached through a right), with the change kinds
  they write. Their safety metadata is derived from those kinds by the same
  derivation every other check uses, so a technique's ``environment_change``,
  revert requirement and events are its own, not a right's worst case.

The registry builder copies the map onto each right's record
(``technique_candidates``), so the runtime gate (``scan_policy_enforcement``)
and every surface read it from the snapshot.

Inventory and revert analysis:
docs/superpowers/specs/2026-11-23-acl-rights-to-techniques-matrix.md.
"""

from __future__ import annotations

from dataclasses import dataclass

# ── technique check ids ──────────────────────────────────────────────────────
SHADOW_CREDENTIALS = "step:addkeycredentiallink"
TARGETED_KERBEROAST = "step:writespn"
PASSWORD_RESET = "step:forcechangepassword"
ADD_MEMBER = "step:addmember"
RBCD = "step:rbcd"
GRANT_REPLICATION_RIGHTS = "step:grantreplicationrights"
DCSYNC = "step:dcsync"
OU_INHERITANCE_ABUSE = "step:ouinheritanceabuse"
GROUP_POLICY_ABUSE = "step:grouppolicyabuse"
READ_LAPS_PASSWORD = "step:readlapspassword"

# ── target kinds (graph node kinds, lower-cased) ─────────────────────────────
KIND_USER = "user"
KIND_COMPUTER = "computer"
KIND_GROUP = "group"
KIND_GPO = "gpo"
KIND_OU = "ou"
KIND_DOMAIN = "domain"

_USER_TECHNIQUES = (SHADOW_CREDENTIALS, TARGETED_KERBEROAST, PASSWORD_RESET)
_USER_TECHNIQUES_NO_RESET = (SHADOW_CREDENTIALS, TARGETED_KERBEROAST)
_COMPUTER_TECHNIQUES = (SHADOW_CREDENTIALS, RBCD)

#: Per right, per target kind: the techniques in the dispatcher's preference
#: order. GenericWrite carries no WRITE_DAC, so it neither resets a password
#: (``password_reset_target.RESET_GRANTING_RELATIONS``) nor adds an ACE (no OU
#: inheritance abuse, no replication grant). WriteOwner is implemented only on
#: users and groups (``describe_ace_relation_support``).
RIGHT_TECHNIQUES: dict[str, dict[str, tuple[str, ...]]] = {
    "genericall": {
        KIND_USER: _USER_TECHNIQUES,
        KIND_COMPUTER: _COMPUTER_TECHNIQUES,
        KIND_GROUP: (ADD_MEMBER,),
        KIND_GPO: (GROUP_POLICY_ABUSE,),
        KIND_OU: (OU_INHERITANCE_ABUSE,),
        KIND_DOMAIN: (GRANT_REPLICATION_RIGHTS,),
    },
    "genericwrite": {
        KIND_USER: _USER_TECHNIQUES_NO_RESET,
        KIND_COMPUTER: _COMPUTER_TECHNIQUES,
        KIND_GROUP: (ADD_MEMBER,),
        KIND_GPO: (GROUP_POLICY_ABUSE,),
    },
    "owns": {
        KIND_USER: _USER_TECHNIQUES,
        KIND_COMPUTER: _COMPUTER_TECHNIQUES,
        KIND_GROUP: (ADD_MEMBER,),
        KIND_OU: (OU_INHERITANCE_ABUSE,),
        KIND_DOMAIN: (GRANT_REPLICATION_RIGHTS,),
    },
    "writedacl": {
        KIND_USER: _USER_TECHNIQUES,
        KIND_COMPUTER: _COMPUTER_TECHNIQUES,
        KIND_GROUP: (ADD_MEMBER,),
        KIND_OU: (OU_INHERITANCE_ABUSE,),
        KIND_DOMAIN: (GRANT_REPLICATION_RIGHTS,),
    },
    "writeowner": {
        KIND_USER: _USER_TECHNIQUES,
        KIND_GROUP: (ADD_MEMBER,),
    },
    "allextendedrights": {
        KIND_USER: (PASSWORD_RESET,),
        KIND_COMPUTER: (READ_LAPS_PASSWORD,),
        KIND_DOMAIN: (DCSYNC,),
    },
    "writeaccountrestrictions": {
        KIND_COMPUTER: (RBCD,),
    },
}

#: The rights above. A right's own registry entry is derived (not a toggle).
RIGHT_RELATIONS: frozenset[str] = frozenset(RIGHT_TECHNIQUES)


@dataclass(frozen=True)
class TechniqueDeclaration:
    """A technique reached only through a right (no graph relation of its own).

    Attributes:
        check_id: The registry id.
        title: Client-facing name.
        family: Policy family.
        change_kinds: What it writes (ledger change kinds); its safety metadata
            is derived from these exactly like a catalog step's.
        event_ids: Windows events it typically produces.
        mitre: MITRE ATT&CK technique id.
        relations: Graph relations folded into it (Group Policy abuse owns the
            GPOImmediateTask step: the control step on the GPO and GPOImmediateTask are
            one technique, on together or off together).
        required_revert_rights: Revert rights only an account holding them can
            exercise, beyond what the change kinds already require.
        revert_self_provided: The technique's own success provides the means
            to undo it (``REVERT_REQUIRES_SELF_PROVIDED``). Group Policy abuse
            creates an administrator on the item-targeted computer: that account
            removes the plant and is deleted last; a failed run creates none and
            the plant is undone with the author's GPO write right.
        description: One sentence a client reads.
    """

    check_id: str
    title: str
    family: str
    change_kinds: tuple[str, ...]
    event_ids: tuple[str, ...]
    mitre: str
    relations: tuple[str, ...] = ()
    required_revert_rights: tuple[str, ...] = ()
    revert_self_provided: bool = False
    description: str = ""


TECHNIQUE_DECLARATIONS: tuple[TechniqueDeclaration, ...] = (
    TechniqueDeclaration(
        check_id=RBCD,
        title="Resource-based constrained delegation (RBCD)",
        family="delegation_trusts",
        # A computer account under the machine-account quota when none is held,
        # and msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer
        # (cli/delegations.py, services/machine_account_provisioning_service.py).
        change_kinds=("machine_account_created", "rbcd_delegation_added"),
        event_ids=("5136", "4741", "4769"),
        mitre="T1558",
        description=(
            "Lets an account ADscan controls act on behalf of other users on a "
            "computer it can write to."
        ),
    ),
    TechniqueDeclaration(
        check_id=GRANT_REPLICATION_RIGHTS,
        title="Grant replication rights on the domain (DCSync)",
        family="acl_abuse",
        # The DS-Replication ACEs on the domain object (exploits.py
        # run_exploit_write_dacl, rights_type "dcsync"); replicating the secrets
        # afterwards is the DCSync check.
        change_kinds=("dacl_ace_added",),
        event_ids=("5136",),
        mitre="T1098",
        description=(
            "Grants an account ADscan controls the right to replicate the domain's "
            "secrets, using a right it holds on the domain object."
        ),
    ),
    TechniqueDeclaration(
        check_id=OU_INHERITANCE_ABUSE,
        title="OU inheritance abuse",
        family="acl_abuse",
        # One inheritable full-control ACE on the OU (exploits.py
        # run_exploit_generic_all_ou); its children inherit it.
        change_kinds=("dacl_ace_added",),
        event_ids=("5136",),
        mitre="T1098",
        description=(
            "Adds an inheritable full-control entry on an organizational unit, so "
            "the objects in it inherit control for an account ADscan controls."
        ),
    ),
    TechniqueDeclaration(
        check_id=GROUP_POLICY_ABUSE,
        title="Group Policy abuse",
        family="lateral_movement",
        change_kinds=(
            "gpo_sysvol_dir_created",
            "gpo_sysvol_file_created",
            "gpo_gpt_ini_modified",
            "gpo_ldap_attribute_modified",
            "scheduled_task_created",
            "user_created",
            "group_membership_added",
        ),
        event_ids=("5136", "5145", "4698", "4702", "4720", "4732"),
        mitre="T1484.001",
        relations=("gpoimmediatetask",),
        revert_self_provided=True,
        description=(
            "Uses a write right on a Group Policy object to run one scheduled task "
            "on a single computer the policy applies to, then removes it."
        ),
    ),
)

#: Graph relations folded into a declared technique (no check of their own).
FOLDED_INTO_TECHNIQUE: dict[str, str] = {
    relation: decl.check_id for decl in TECHNIQUE_DECLARATIONS for relation in decl.relations
}

#: Check ids that existed before and now resolve to another id. Recorded in the
#: registry's ``RETIRED`` map so a saved policy naming the old id keeps working.
RENAMED_CHECKS: dict[str, str] = {
    "step:gpoappliesto": GROUP_POLICY_ABUSE,
    "step:addself": ADD_MEMBER,
}


def normalize_target_kind(kind: object) -> str:
    """A graph node kind in the map's vocabulary (``"User"`` -> ``"user"``)."""
    return str(kind or "").strip().lower()


def candidate_techniques(right: str, target_kind: str) -> tuple[str, ...]:
    """The techniques ``right`` is executed through on ``target_kind``."""
    return RIGHT_TECHNIQUES.get(str(right or "").strip().lower(), {}).get(
        normalize_target_kind(target_kind), ()
    )


__all__ = (
    "ADD_MEMBER",
    "DCSYNC",
    "FOLDED_INTO_TECHNIQUE",
    "GRANT_REPLICATION_RIGHTS",
    "GROUP_POLICY_ABUSE",
    "OU_INHERITANCE_ABUSE",
    "PASSWORD_RESET",
    "RBCD",
    "READ_LAPS_PASSWORD",
    "RENAMED_CHECKS",
    "RIGHT_RELATIONS",
    "RIGHT_TECHNIQUES",
    "SHADOW_CREDENTIALS",
    "TARGETED_KERBEROAST",
    "TECHNIQUE_DECLARATIONS",
    "TechniqueDeclaration",
    "candidate_techniques",
    "normalize_target_kind",
)
