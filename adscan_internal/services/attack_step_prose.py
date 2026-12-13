"""Runtime client copy of the attack-step catalog, in the active report language.

The authored catalog prose (narratives, per-edge remediation, verification
intros, entry descriptions) is translated through overlays
(``attack_step_catalog_es``). This module holds the OTHER half: the sentences
and phrases :mod:`attack_step_catalog` composes at render time and splices
into that prose as placeholder values (``{acl_abuse_clause}``,
``{gpp_access_clause}``, ``{source_type}``, ``{xp_cmdshell_plan}``...), the
structural and dynamic-identity remediation, the endpoint-posture sentences
and the attack-path summary. Every one of them is a message of the
report-language runtime, so a Spanish report never carries an English clause
inside a Spanish sentence. Outside a language scope (the scan writers, the web
backend) every function returns the English byte for byte.

Messages held in module-level tables are marked with ``gettext_noop`` and
translated when read, never at import (a table translated at import would
freeze in whichever language first imported it). The Spanish lives in
``adscan_core/reporting/i18n/es/step_catalog.py``. This module is in the
report-language guards' scope (``tests/unit/i18n/scope.py``), so a new
English sentence added here without a translation fails CI; new runtime copy
of the step catalog belongs here, not in ``attack_step_catalog.py``.

Conventions a translator of the catalog overlays relies on:

* ``{source_type}`` / ``{target_type}`` are a bare object noun with no article
  (Spanish ``usuario``, ``grupo``, ``equipo``, ``cuenta con privilegios``), so
  a translation names the object and puts the noun in parentheses after it,
  ``{source} ({source_type})``. That reads correctly in any position and needs
  no article agreement or contraction (``a``/``de`` + ``el``) from the value.
* ``{acl_abuse_short}`` follows a comma and reads as a consequence clause.
* ``{xp_cmdshell_plan}`` completes "In this path, ..." as a clause.
* ``{execution_identity}`` / ``{connecting_login}`` / ``{template}`` are noun
  phrases with their article.

Public like the catalog itself (LITE-safe): imports only the stdlib runtime.
"""

from __future__ import annotations

from typing import Mapping, Sequence

from adscan_core.reporting.i18n.formatting import join_items, join_sentences
from adscan_core.reporting.i18n import (
    gettext,
    gettext_noop,
    pgettext,
    pgettext_noop,
    tr,
    trn,
)

# ── Object nouns and fallback phrases ────────────────────────────────────────

_OBJECT_NOUN_CONTEXT = "object noun"

#: The prose noun for a Group Policy object (its ``{target_type}`` / class token
#: is ``gpo``, but the client-facing noun is the full phrase). Kept as a named
#: constant so the catalog's ``_typed_object_noun`` and this module agree.
GPO_OBJECT_NOUN: str = pgettext_noop("object noun", "Group Policy object")

#: The nouns ``_typed_object_noun`` returns, marked for translation.
_OBJECT_NOUNS: frozenset[str] = frozenset(
    {
        pgettext_noop("object noun", "user"),
        pgettext_noop("object noun", "group"),
        pgettext_noop("object noun", "computer"),
        pgettext_noop("object noun", "domain"),
        GPO_OBJECT_NOUN,
        pgettext_noop("object noun", "privileged account"),
        pgettext_noop("object noun", "principal"),
    }
)


def object_noun(noun: str) -> str:
    """The prose noun for an object class (``{source_type}`` / ``{target_type}``)."""
    return pgettext(_OBJECT_NOUN_CONTEXT, noun) if noun in _OBJECT_NOUNS else noun


def source_fallback() -> str:
    """``{source}`` when the step names no source."""
    return gettext("the source principal")


def target_fallback() -> str:
    """``{target}`` when the step names no target."""
    return gettext("the target object")


def member_of(source: str) -> str:
    """``{actor}`` for a collective source whose acting member is unknown."""
    return tr("a member of {source}", source=source)


def this_principal() -> str:
    """The structural-hierarchy remediation's subject when the source is unnamed."""
    return gettext("this principal")


def execution_identity_fallback() -> str:
    """``{execution_identity}`` when the step names no SQL execution account."""
    return gettext("the SQL Server service account")


def connecting_login_fallback() -> str:
    """``{connecting_login}`` when the step names no SQL login."""
    return gettext("the connecting login")


def template_fallback() -> str:
    """``{template}`` when the step names no certificate template."""
    return gettext("the affected certificate template")


def xp_cmdshell_plan(*, already_enabled: bool, requires_enable: bool) -> str:
    """``{xp_cmdshell_plan}``: whether OS commands run directly or need enabling first."""
    if already_enabled:
        return gettext(
            "xp_cmdshell is already enabled on the host, so commands run directly"
        )
    if requires_enable:
        return gettext(
            "the attacker enables xp_cmdshell (and disables it again afterward), then runs commands"
        )
    return gettext("commands run through the SQL Server service")


#: What an intro SENTENCE says when a value the command needs is unknown. A
#: ``<privileged_user>`` fill-in is right inside a command and wrong inside a
#: sentence, so prose reads the plain phrase instead.
INTRO_FALLBACKS: dict[str, str] = {
    "impersonated_user": gettext_noop("a privileged account"),
    "ca_name": gettext_noop("the certificate authority"),
    "template_name": gettext_noop("the certificate template"),
    "target_spn": gettext_noop("the service"),
    "dc_fqdn": gettext_noop("the domain controller"),
    "dc_ip": gettext_noop("the domain controller"),
    "domain": gettext_noop("the domain"),
    "executing_principal": gettext_noop("the account that holds the right"),
    "auth_user": gettext_noop("the scan account"),
}


def intro_fallback(key: str) -> str | None:
    """The localized intro fallback for ``key``, or ``None`` when it has none."""
    value = INTRO_FALLBACKS.get(key)
    return gettext(value) if value is not None else None


# ── Object-class-aware ACL abuse ─────────────────────────────────────────────


def acl_abuse_prose(cls: str, target: str) -> tuple[str, str]:
    """The object-class-aware abuse CLAUSE (long) + compact phrase (short).

    Client-facing PROSE, vendor-neutral (no offensive-tool names; technique
    names like Shadow Credentials / DCSync are allowed, as elsewhere in the
    catalog). ``target`` is the display label, already humanized.
    """
    if cls == "group":
        return (
            tr(
                "Because {target} is a security group, the abuse is to add a principal the "
                "attacker controls as a member of the group and inherit every right the group's "
                "membership confers, which leads to compromise of the access {target} grants.",
                target=target,
            ),
            gettext("enabling takeover by adding a controlled principal to the group"),
        )
    if cls == "computer":
        return (
            tr(
                "The source can write Shadow Credentials (msDS-KeyCredentialLink) to obtain a "
                "certificate and authenticate as {target}, or configure resource-based constrained "
                "delegation to impersonate a privileged user to it, either of which leads to full "
                "compromise of {target}.",
                target=target,
            ),
            gettext(
                "enabling takeover via Shadow Credentials or resource-based constrained delegation"
            ),
        )
    if cls == "domain":
        return (
            gettext(
                "The source can grant itself the directory-replication rights "
                "(DS-Replication-Get-Changes and DS-Replication-Get-Changes-All) on the domain "
                "object and then chain a DCSync to replicate every secret in the directory, krbtgt "
                "included, which leads to full domain compromise."
            ),
            gettext("enabling a DCSync of the entire directory"),
        )
    if cls == "gpo":
        return (
            tr(
                "The source can edit {target} and add an Immediate Scheduled Task that runs as "
                "SYSTEM on every computer the policy applies to, which takes over each of those "
                "computers. When the policy reaches a domain controller, that is full domain "
                "compromise.",
                target=target,
            ),
            gettext(
                "enabling code execution as SYSTEM on every computer the policy applies to"
            ),
        )
    if cls == "user":
        return (
            tr(
                "The source can reset the target's password, add Shadow Credentials "
                "(msDS-KeyCredentialLink) to obtain a PKINIT certificate, or set a "
                "servicePrincipalName to make the account kerberoastable, any of which leads to "
                "full compromise of {target}.",
                target=target,
            ),
            gettext(
                "enabling takeover via a password reset, Shadow Credentials or a servicePrincipalName"
            ),
        )
    # Unknown object class: describe every avenue honestly, assert no single class.
    return (
        tr(
            "The abuse depends on {target}'s object class: a group is taken over by adding a "
            "controlled principal as a member; a user by resetting its password or adding Shadow "
            "Credentials; a computer by adding Shadow Credentials or resource-based constrained "
            "delegation; the domain object by granting DCSync replication rights. Any of these "
            "leads to compromise of {target}.",
            target=target,
        ),
        gettext("enabling takeover of the target object"),
    )


def acl_abuse_intro(kind: str) -> str:
    """The intro sentence of one object-class-aware ACL abuse command.

    Kept as a template: ``{target}`` is filled later by the intro renderer.
    """
    if kind == "shadow":
        return gettext(
            "Write a key credential to {target} (Shadow Credentials) and authenticate as it with "
            "PKINIT. The tool removes the key it added once it has recovered the account's NT hash."
        )
    if kind == "add_member":
        return gettext(
            "Add the principal you control to {target}, then request a new ticket so the "
            "membership is part of it."
        )
    if kind == "rbcd":
        return gettext(
            "Where PKINIT is not available, configure resource-based constrained delegation from "
            "an account you control to {target} instead, then request a service ticket to the host "
            "as a privileged user."
        )
    if kind == "dcsync":
        return gettext(
            "Grant the principal you control the two directory replication rights on the domain "
            "object, then replicate the domain secrets with them."
        )
    if kind == "gpo_task":
        return gettext(
            "Edit the Group Policy object to add an Immediate Scheduled Task, scoped by "
            "item-level targeting to a single named computer, that runs as SYSTEM on that "
            "computer at its next policy refresh:"
        )
    if kind == "reset_password":
        return gettext(
            "Where PKINIT is not available, reset the password of {target} instead. This changes "
            "the account's real password, so agree it with the account owner first."
        )
    if kind == "unknown_group":
        return gettext(
            "If {target} is a group, add the principal you control as a member."
        )
    if kind == "unknown_account":
        return gettext(
            "If {target} is a user or computer, write a key credential to it (Shadow Credentials) "
            "and authenticate as it with PKINIT."
        )
    raise KeyError(kind)


# The object-class-aware REMEDIATION fragments for the ACL-control overlays.
# Each names the sub-rights that apply to the TARGET's object class (a group's
# only ACL abuse is write-member; the user/computer-only primitives never reach
# a group). Native Microsoft / dsacls only, vendor-neutral, with the real
# object DN and a scoped alternative. Placeholders: {target}, {target_dn},
# {netbios_domain}; ``{{`` / ``}}`` are literal PowerShell braces.
_ACL_REMEDIATION_FRAGMENTS: dict[str, dict[str, str]] = {
    "group": {
        "acl_full_control_rationale": gettext_noop(
            "Because {target} is a security group, full control means the holder can add any "
            "principal it chooses (including itself) as a member and inherit every right the group's "
            "membership confers, so leaving the ACE in place restores the takeover: which is why "
            "narrowing it to the exact delegation needed is the fix and auditing it is not."
        ),
        "acl_scoped_grant_example": gettext_noop(
            'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" /G '
            '"{netbios_domain}\\<delegatedGroup>:WP;member"` (write to the `member` attribute only) '
            "when managing this group's membership is genuinely delegated."
        ),
        "acl_inheritance_hardening": gettext_noop(
            "Keep {target} out of the organisational units that ordinary delegation applies to, and "
            "block ACL inheritance on the containers that hold your privileged groups, so a future "
            "broad grant cannot reach the group by inheritance."
        ),
        "genericwrite_attr_rationale": gettext_noop(
            "GenericWrite over a security group is a takeover because it covers the `member` "
            "attribute: the holder writes itself (or any principal it controls) into the group and "
            "inherits every right the group's membership confers. A scoped grant such as `dsacls "
            '"{target_dn}" /G "{netbios_domain}\\<group>:WP;description"` gives the delegation an '
            "attribute it needs and not `member`."
        ),
        "genericwrite_written_check": gettext_noop(
            "Clear anything already written through the ACE before removing it, or the takeover "
            'survives the fix. Read the current members: `Get-ADGroupMember "{target_dn}"` (or `Get-'
            'ADObject "{target_dn}" -Properties member`), then remove any principal that was added '
            'through the ACE and does not belong with `Remove-ADGroupMember "{target_dn}" -Members '
            "<principal>`."
        ),
        "genericwrite_residue_sweep": gettext_noop(
            'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
            "Object {{ $_.ActiveDirectoryRights -match 'GenericWrite|WriteProperty|GenericAll' -and "
            "$_.AccessControlType -eq 'Allow' }}` lists every principal that can write this group; "
            "anything other than Domain Admins, Enterprise Admins or SYSTEM is the same finding under"
            " a different principal."
        ),
        "genericwrite_audit": gettext_noop(
            "Audit the change: Event ID 5136 records the modified access control list on the object, "
            "and Event ID 4728 / 4729 record additions to and removals from the group. Both require "
            "DS Access / account-management auditing to be enabled."
        ),
    },
    "computer": {
        "acl_full_control_rationale": gettext_noop(
            "GenericAll carries key-credential write (Shadow Credentials: a certificate the machine "
            "account can then authenticate with) and msDS-AllowedToActOnBehalfOfOtherIdentity write "
            "(resource-based constrained delegation) in one ACE, so either one left in place restores"
            " the takeover: which is why narrowing it is the fix and auditing it is not."
        ),
        "acl_scoped_grant_example": gettext_noop(
            'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" /G '
            '"{netbios_domain}\\<delegatedGroup>:WP;servicePrincipalName"` when only service-principal'
            " management is genuinely delegated."
        ),
        "acl_inheritance_hardening": gettext_noop(
            "Keep {target} out of the organisational units that ordinary delegation applies to, so a "
            "future broad grant cannot reach the host by inheritance."
        ),
        "genericwrite_attr_rationale": gettext_noop(
            "GenericWrite over a computer is a takeover because two of the attributes it covers each "
            "hand over the host on their own: msDS-KeyCredentialLink (Shadow Credentials: a "
            "certificate the machine account can authenticate with) and msDS-"
            "AllowedToActOnBehalfOfOtherIdentity (which lets another host impersonate any user to "
            'this one). A scoped grant such as `dsacls "{target_dn}" /G '
            '"{netbios_domain}\\<group>:WP;servicePrincipalName"` gives the delegation its attribute '
            "and none of those."
        ),
        "genericwrite_written_check": gettext_noop(
            "Clear anything already written through the ACE before removing it, or the takeover "
            'survives the fix. Check the two attributes on {target}: `Get-ADComputer "{target_dn}" '
            "-Properties msDS-KeyCredentialLink, msDS-AllowedToActOnBehalfOfOtherIdentity`. A key "
            "credential nobody deliberately enrolled or a populated delegation attribute should be "
            'cleared with `Set-ADObject "{target_dn}" -Clear <attribute>`.'
        ),
        "genericwrite_residue_sweep": gettext_noop(
            "Sweep for the same exposure elsewhere: `Get-ADObject -LDAPFilter '(msDS-"
            "KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink | Select-Object "
            "DistinguishedName` lists every object carrying a key credential, which on a domain that "
            "does not use Windows Hello for Business should be close to empty."
        ),
        "genericwrite_audit": gettext_noop(
            "Audit the change: Event ID 5136 records the modified access control list and any "
            "subsequent write to msDS-KeyCredentialLink or msDS-AllowedToActOnBehalfOfOtherIdentity "
            "on the object. It requires DS Access auditing to be enabled on the container."
        ),
    },
    "domain": {
        "acl_full_control_rationale": gettext_noop(
            "Full control over the domain object carries the write needed to grant the two directory-"
            "replication rights (DS-Replication-Get-Changes and DS-Replication-Get-Changes-All) that "
            "authorise a replication of every secret in the directory, krbtgt included, so leaving "
            "the ACE in place restores full domain compromise: which is why narrowing it is the fix "
            "and auditing it is not."
        ),
        "acl_scoped_grant_example": gettext_noop(
            "Use the Delegation of Control wizard to grant only the specific administrative task "
            "genuinely required on the domain object, never full control."
        ),
        "acl_inheritance_hardening": gettext_noop(
            "Keep ordinary delegation off the domain head and the Domain Controllers organisational "
            "unit, so a future broad grant cannot reach the domain object by inheritance."
        ),
        "genericwrite_attr_rationale": gettext_noop(
            "GenericWrite over the domain object is a takeover because it lets the holder write the "
            "directory-replication rights (DS-Replication-Get-Changes and -Get-Changes-All) that "
            "authorise a replication of every secret. Grant only the specific administrative task "
            "genuinely required, never a broad write."
        ),
        "genericwrite_written_check": gettext_noop(
            "Clear anything already written through the ACE before removing it, or the takeover "
            'survives the fix. Read the domain ACL: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
            "Object {{ $_.ObjectType -in "
            "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }}` (the "
            "two GUIDs are the Get-Changes and Get-Changes-All replication rights); anything granted "
            "to a principal other than Domain Admins, Enterprise Admins, Domain Controllers or SYSTEM"
            ' should be removed with `dsacls "{target_dn}" /R "<principal>"`.'
        ),
        "genericwrite_residue_sweep": gettext_noop(
            'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
            "Object {{ $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|GenericWrite' -and "
            "$_.AccessControlType -eq 'Allow' }}` lists every principal that can write the domain "
            "object; anything other than Domain Admins, Enterprise Admins or SYSTEM is the same "
            "finding under a different principal."
        ),
        "genericwrite_audit": gettext_noop(
            "Audit the change: Event ID 5136 records the modified access control list and Event ID "
            "4662 records the directory-replication access itself. Both require DS Access auditing to"
            " be enabled on the container."
        ),
    },
    "user": {
        "acl_full_control_rationale": gettext_noop(
            "GenericAll carries password reset, key-credential write (Shadow Credentials), "
            "servicePrincipalName write and script-path write in one ACE, so any one of them left in "
            "place restores the takeover: which is why narrowing it is the fix and auditing it is "
            "not."
        ),
        "acl_scoped_grant_example": gettext_noop(
            'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" /G '
            '"{netbios_domain}\\<helpdeskGroup>:CA;Reset Password"` when password reset is genuinely '
            "required."
        ),
        "acl_inheritance_hardening": gettext_noop(
            "Add {target} to Protected Users, and keep Tier 0 accounts out of the organisational "
            "units that ordinary delegation applies to, so a future broad grant cannot reach them by "
            "inheritance."
        ),
        "genericwrite_attr_rationale": gettext_noop(
            "GenericWrite is a takeover because three of the attributes it covers each hand over the "
            "account on their own: msDS-KeyCredentialLink (a certificate the account can then "
            "authenticate with), servicePrincipalName (which exposes the account's password hash to "
            "offline cracking), and msDS-AllowedToActOnBehalfOfOtherIdentity (which lets another host"
            ' impersonate any user to this one). A scoped grant such as `dsacls "{target_dn}" /G '
            '"{netbios_domain}\\<group>:WP;description"` gives the delegation its attribute and none '
            "of those."
        ),
        "genericwrite_written_check": gettext_noop(
            "Clear anything already written through the ACE before removing it, or the takeover "
            'survives the fix. Check the three attributes on {target}: `Get-ADObject "{target_dn}" '
            "-Properties msDS-KeyCredentialLink, servicePrincipalName, msDS-"
            "AllowedToActOnBehalfOfOtherIdentity`. A key credential nobody deliberately enrolled, an "
            "unexpected service principal name, or a populated delegation attribute should be cleared"
            ' with `Set-ADObject "{target_dn}" -Clear <attribute>`.'
        ),
        "genericwrite_residue_sweep": gettext_noop(
            "Sweep for the same exposure elsewhere: `Get-ADObject -LDAPFilter '(msDS-"
            "KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink | Select-Object "
            "DistinguishedName` lists every object carrying a key credential, which on a domain that "
            "does not use Windows Hello for Business should be close to empty."
        ),
        "genericwrite_audit": gettext_noop(
            "Audit the change: Event ID 5136 records the modified access control list and any "
            "subsequent write to msDS-KeyCredentialLink or servicePrincipalName on the object. It "
            "requires DS Access auditing to be enabled on the container."
        ),
    },
    "": {
        "acl_full_control_rationale": gettext_noop(
            "Full control in one ACE carries the object's most sensitive writes: for a group adding "
            "members, for a user a password reset / Shadow Credentials / servicePrincipalName, for a "
            "computer Shadow Credentials or resource-based constrained delegation, for the domain "
            "object the replication rights that authorise a replication of every secret. Leaving any "
            "one of them in place restores the takeover, which is why narrowing it to the exact "
            "delegation needed is the fix and auditing it is not."
        ),
        "acl_scoped_grant_example": gettext_noop(
            "Use the Delegation of Control wizard, or a scoped, attribute-level ACE, so only the "
            "specific delegation the principal needs is granted, never full control."
        ),
        "acl_inheritance_hardening": gettext_noop(
            "Keep {target} out of the organisational units that ordinary delegation applies to, so a "
            "future broad grant cannot reach it by inheritance."
        ),
        "genericwrite_attr_rationale": gettext_noop(
            "GenericWrite is a takeover because the attributes it covers depend on the object's "
            "class: the `member` attribute for a group, msDS-KeyCredentialLink / servicePrincipalName"
            " / msDS-AllowedToActOnBehalfOfOtherIdentity for a user or computer, the replication "
            "rights for the domain object. Several of them hand over the object on their own. Grant "
            "only the specific attribute the delegation needs, never a broad write."
        ),
        "genericwrite_written_check": gettext_noop(
            "Clear anything already written through the ACE before removing it, or the takeover "
            "survives the fix. Read the writable attributes on {target} appropriate to its object "
            "class (group membership, or the key-credential / servicePrincipalName / delegation "
            "attributes for an account) and clear any value that was not deliberately set with `Set-"
            'ADObject "{target_dn}" -Clear <attribute>`.'
        ),
        "genericwrite_residue_sweep": gettext_noop(
            'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
            "Object {{ $_.ActiveDirectoryRights -match 'GenericWrite|WriteProperty|GenericAll' -and "
            "$_.AccessControlType -eq 'Allow' }}` lists every principal that can write this object; "
            "anything other than Domain Admins, Enterprise Admins or SYSTEM is the same finding under"
            " a different principal."
        ),
        "genericwrite_audit": gettext_noop(
            "Audit the change: Event ID 5136 records the modified access control list on the object. "
            "It requires DS Access auditing to be enabled on the container."
        ),
    },
}


def acl_remediation_fragments(
    cls: str, *, target: str, target_dn: str, netbios_domain: str
) -> dict[str, str]:
    """The seven object-class-aware ACL remediation fragments, fully substituted.

    Returned substituted because the caller inserts each value as a
    placeholder VALUE that ``str.format`` does not re-expand.
    """
    table = _ACL_REMEDIATION_FRAGMENTS.get(cls, _ACL_REMEDIATION_FRAGMENTS[""])
    return {
        key: tr(
            message, target=target, target_dn=target_dn, netbios_domain=netbios_domain
        )
        for key, message in table.items()
    }


# ── Credential found in a file (GPP / share secret) ─────────────────────────


def gpp_access_clause(
    *, unauthenticated: bool, guest: bool, share: str, source: str, target: str
) -> str:
    """WHO could read the SYSVOL cpassword file, stated honestly for the bind used."""
    if unauthenticated:
        where = (
            tr("the {share} share", share=share)
            if share
            else gettext("a non-standard SMB share")
        )
        if guest:
            return tr(
                "Normally SYSVOL needs an authenticated domain user to read, but here the file sat "
                "on {where}, reachable over an SMB guest session that required no real domain "
                "credential, so the value stored for {target} was recovered with no account at all.",
                where=where,
                target=target,
            )
        return tr(
            "Normally SYSVOL needs an authenticated domain user to read, but here the file sat on "
            "{where}, exposed to an anonymous SMB null session, so the value stored for {target} "
            "was recovered before any authentication, with no credential at all.",
            where=where,
            target=target,
        )
    return tr(
        "SYSVOL is readable by every authenticated domain user by design, so any account with "
        "domain credentials, in this path {source}, can retrieve and decrypt the value stored for "
        "{target}.",
        source=source,
        target=target,
    )


def share_secret_access_clause(
    *,
    unauthenticated: bool,
    guest: bool,
    share: str,
    sprayed: bool,
    source: str,
    target: str,
    matched_offline: bool = False,
) -> str:
    """WHO could read the credential-bearing file on a share, and how it was confirmed.

    ``matched_offline``: the password was compared with a credential the
    assessment already held for the account, with no sign-in. It wins over
    ``sprayed``: no guess was sent.
    """
    if matched_offline:
        confirm = tr(
            "was confirmed as the current password of {target} by comparing it offline with the "
            "credential already recovered for that account, without a sign-in",
            target=target,
        )
    elif sprayed:
        confirm = tr("was confirmed against {target} by spraying it", target=target)
    else:
        confirm = tr("authenticated as {target}", target=target)
    if unauthenticated:
        where = (
            tr("the {share} share", share=share)
            if share
            else gettext("a network share")
        )
        if guest:
            return tr(
                "The file sat on {where}, reachable over an SMB guest session: an unknown username "
                "with a blank password that the target mapped to the built-in Guest account, so a "
                "password read there with no valid domain credential {confirm}.",
                where=where,
                confirm=confirm,
            )
        return tr(
            "The file sat on {where}, reachable over an anonymous SMB null session, so a password "
            "read there before any authentication, with no credential at all, {confirm}.",
            where=where,
            confirm=confirm,
        )
    return tr(
        "{source} located the file while browsing SMB shares it already had authenticated access "
        "to, and the password read there {confirm}, readable to any account holding the same "
        "share permission.",
        source=source,
        confirm=confirm,
    )


def share_secret_rotation_bullet(target: str) -> str:
    """The remediation bullet that rotates the exposed account."""
    return tr(
        "Rotate {target} immediately and treat it as compromised: it was exposed for an unknown "
        "length of time with no way to confirm who else read it.",
        target=target,
    )


def share_secret_remediation_bullets(
    *,
    unauthenticated: bool,
    guest: bool,
    share: str,
    authorized_group: str,
    target: str,
) -> tuple[str, str, str, str]:
    """The four reached-via-aware remediation bullets (access, account, file, rotation).

    ``authorized_group`` is the quoted NT-account fill-in a tightened ACL grants
    (``'CORP\\<authorized_group>'``); commands keep every value verbatim.
    """
    share_ref = (
        tr("the {share} share", share=share) if share else gettext("the affected share")
    )
    params = {
        "share": share,
        "share_ref": share_ref,
        "authorized_group": authorized_group,
    }
    remove_bullet = tr(
        "Remove the credential-bearing file from {share_ref}, or replace it with a version that "
        "carries no secret, once the access path below is closed.",
        **params,
    )
    rotate_bullet = share_secret_rotation_bullet(target)
    if unauthenticated and guest:
        if share:
            access_bullet = tr(
                "Remove the credential-less grant on {share_ref}: run Get-SmbShareAccess -Name "
                "'{share}' to list the current grantees, then revoke both broad entries with "
                "Revoke-SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force and "
                "Revoke-SmbShareAccess -Name '{share}' -AccountName 'Guest' -Force (repeat for "
                "'Guests' if that group carries the grant instead), so neither principal keeps "
                "read. Apply the same removal on the underlying NTFS folder: $Path = (Get-SmbShare "
                "-Name '{share}').Path; icacls $Path /remove:g Everyone; icacls $Path /remove:g "
                "Guest; Get-Acl $Path | Format-List, confirming that neither Everyone nor "
                "Guest/Guests remains on either ACL.",
                **params,
            )
        else:
            access_bullet = gettext(
                "Remove the credential-less grant on the affected share: revoke both the 'Everyone' "
                "and the 'Guest' (or 'Guests') entries from the share ACL with "
                "Revoke-SmbShareAccess, and from the underlying NTFS folder's DACL with icacls "
                "/remove:g, since either one left in place still lets the guest logon through. "
                "Confirm with Get-SmbShareAccess and Get-Acl that neither principal remains on "
                "either ACL."
            )
        account_bullet = gettext(
            "Disable the built-in Guest account so guest logon cannot be used as a workaround for "
            "the removed grant: Get-LocalUser -Name Guest | Disable-LocalUser, then confirm with "
            "Get-LocalUser -Name Guest that Enabled reads False."
        )
        return access_bullet, account_bullet, remove_bullet, rotate_bullet
    if unauthenticated:
        access_bullet = tr(
            "Close the null-session read at the server, not the individual share: set the registry "
            "value HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\"
            "RestrictNullSessAccess to 1 with Set-ItemProperty, and remove {share_name}'s name "
            "from the NullSessionShares multi-string value under the same key. Where "
            "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\EveryoneIncludesAnonymous is enabled, "
            "set it back to 0 as well, then confirm with Get-SmbServerConfiguration | "
            "Select-Object RestrictNullSessAccess.",
            share_name=share or gettext("this share"),
        )
        if share:
            account_bullet = tr(
                "If {share_ref} is not required for unauthenticated access, remove it entirely with "
                "Remove-SmbShare -Name '{share}' -Force; where it must remain reachable, restrict it "
                "to named accounts with Grant-SmbShareAccess -Name '{share}' -AccountName "
                "{authorized_group} -AccessRight Read -Force after revoking the broad grant, "
                "substituting the group that needs it for the fill-in.",
                **params,
            )
        else:
            account_bullet = gettext(
                "If the affected share is not required for unauthenticated access, remove it "
                "entirely with Remove-SmbShare; where it must remain reachable, restrict it to "
                "named accounts with Grant-SmbShareAccess after revoking the broad grant."
            )
        return access_bullet, account_bullet, remove_bullet, rotate_bullet
    if share:
        access_bullet = tr(
            "Restrict {share_ref} to the accounts that actually need it: review the current grants "
            "with Get-SmbShareAccess -Name '{share}', revoke the broad grant with "
            "Revoke-SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force (and "
            "'Authenticated Users' if present), then grant only the specific group that needs it "
            "with Grant-SmbShareAccess -Name '{share}' -AccountName {authorized_group} -AccessRight "
            "Read -Force, substituting that group for the fill-in.",
            **params,
        )
        account_bullet = tr(
            "Apply the matching restriction on the underlying NTFS folder: $Path = (Get-SmbShare "
            "-Name '{share}').Path; icacls $Path /remove:g Everyone; then grant read to the same "
            "named group on that path, and confirm with Get-Acl $Path that only the intended "
            "accounts remain.",
            **params,
        )
    else:
        access_bullet = gettext(
            "Restrict the affected share to the accounts that actually need it: review the current "
            "grants with Get-SmbShareAccess, revoke the broad grant to Everyone (and Authenticated "
            "Users, if present) with Revoke-SmbShareAccess, then grant only the specific group "
            "that needs it with Grant-SmbShareAccess."
        )
        account_bullet = gettext(
            "Apply the matching restriction on the underlying NTFS folder with icacls, removing the "
            "broad Everyone grant and adding read for the same named group, then confirm with "
            "Get-Acl that only the intended accounts remain."
        )
    return access_bullet, account_bullet, remove_bullet, rotate_bullet


# ── Remediation that replaces the per-edge advice ────────────────────────────

#: What a step out of an already-Tier-0-direct principal tells the client
#: INSTEAD of "remove it". Rendered against the step's own source.
STRUCTURAL_HIERARCHY_REMEDIATION: str = gettext_noop(
    "No change is required at this step: {source} is part of the domain's Tier 0 control plane, "
    "so this relationship is how Active Directory is built rather than a misconfiguration. When "
    "this step sits inside a longer chain, the exposure belongs to the earlier step that lets a "
    "lower-privileged principal take control of {source}. Remediate there."
)

#: What a membership step tells the client when the TARGET is a DYNAMIC identity
#: with no manageable member list (Everyone / Authenticated Users / Domain Users /
#: a logon-type group): scope what the identity is GRANTED instead.
DYNAMIC_IDENTITY_MEMBERSHIP_REMEDIATION: tuple[str, ...] = (
    gettext_noop(
        "{source} is a member of {target} because Windows assigns that membership automatically "
        "at logon; {target} has no editable member list, so the membership itself cannot be "
        "removed. Remediate the earlier step instead: scope what {target} is GRANTED. Tighten the "
        "ACL or the world-readable attribute the chain abused so that {target} no longer confers "
        "that access (for example, restrict read permission on the account attribute that leaked "
        "a credential to a named, tier-appropriate group)."
    ),
    gettext_noop(
        "Audit every object whose DACL grants rights to {target}, and replace the broad grant with "
        "a specific, tier-appropriate group. Verify with dsacls or "
        '(Get-Acl "AD:{target_dn}").Access.'
    ),
)


# ── Endpoint-posture context (credential reads) ──────────────────────────────
# Exposure Validation: a posture sentence states observed facts side by side
# and NEVER attributes a non-completion to a product. Each cell is a tuple of
# whole sentences joined with one space, so a translation never splits one.

LSASS_DID_NOT_COMPLETE_LEAD = gettext_noop(
    "The LSASS credential read did not complete on this host; the cause was not conclusively "
    "determined."
)
DPAPI_DID_NOT_COMPLETE_LEAD = gettext_noop(
    "The DPAPI-protected secret read did not complete on this host; the cause was not "
    "conclusively determined."
)
REGISTRY_DID_NOT_COMPLETE_LEAD = gettext_noop(
    "The registry-protected credential read did not complete on this host; the cause was not "
    "conclusively determined."
)

_ATTEMPTED_POSTURE_CONTEXT: dict[str, str] = {
    "edr_av_active": gettext_noop(
        "Endpoint protection was active here (endpoint detection and response ({product}) "
        "alongside antivirus), recorded as context, not as the cause."
    ),
    "edr_only": gettext_noop(
        "Endpoint detection and response ({product}) was active here, recorded as context, not as "
        "the cause."
    ),
    "av_only": gettext_noop(
        "Antivirus ({product}) was active here, recorded as context, not as the cause."
    ),
    "none_observed": gettext_noop("No endpoint protection was observed here."),
}


def _posture_matrix(
    lead: str, succeeded: Mapping[str, str]
) -> dict[str, tuple[str, ...]]:
    cells: dict[str, tuple[str, ...]] = {
        f"succeeded__{k}": (v,) for k, v in succeeded.items()
    }
    cells.update(
        {f"attempted__{k}": (lead, v) for k, v in _ATTEMPTED_POSTURE_CONTEXT.items()}
    )
    cells["attempted__posture_unknown"] = (lead,)
    return cells


LSASS_POSTURE_PARTS = _posture_matrix(
    LSASS_DID_NOT_COMPLETE_LEAD,
    {
        "edr_av_active": gettext_noop(
            "Endpoint protection was active on this host (endpoint detection and response "
            "({product}) alongside antivirus), and the credentials in LSASS were recovered "
            "regardless."
        ),
        "edr_only": gettext_noop(
            "Endpoint detection and response ({product}) was active on this host, and the "
            "credentials in LSASS were recovered regardless."
        ),
        "av_only": gettext_noop(
            "Antivirus ({product}) was active on this host with no endpoint detection and response "
            "observed, and the credentials in LSASS were recovered."
        ),
        "none_observed": gettext_noop(
            "No endpoint protection was observed on this host, and the credentials in LSASS were "
            "recovered."
        ),
    },
)

DPAPI_POSTURE_PARTS = _posture_matrix(
    DPAPI_DID_NOT_COMPLETE_LEAD,
    {
        "edr_av_active": gettext_noop(
            "Endpoint protection was active on this host (endpoint detection and response "
            "({product}) alongside antivirus), and the DPAPI master keys and the secrets they "
            "protect were recovered regardless."
        ),
        "edr_only": gettext_noop(
            "Endpoint detection and response ({product}) was active on this host, and the DPAPI "
            "master keys and the secrets they protect were recovered regardless."
        ),
        "av_only": gettext_noop(
            "Antivirus ({product}) was active on this host with no endpoint detection and response "
            "observed, and the DPAPI master keys and the secrets they protect were recovered."
        ),
        "none_observed": gettext_noop(
            "No endpoint protection was observed on this host, and the DPAPI master keys and the "
            "secrets they protect were recovered."
        ),
    },
)

REGISTRY_POSTURE_PARTS = _posture_matrix(
    REGISTRY_DID_NOT_COMPLETE_LEAD,
    {
        "edr_av_active": gettext_noop(
            "Endpoint protection was active on this host (endpoint detection and response "
            "({product}) alongside antivirus), and the credentials were recovered regardless."
        ),
        "edr_only": gettext_noop(
            "Endpoint detection and response ({product}) was active on this host, and the "
            "credentials were recovered regardless."
        ),
        "av_only": gettext_noop(
            "Antivirus ({product}) was active on this host with no endpoint detection and response "
            "observed, and the credentials were recovered."
        ),
        "none_observed": gettext_noop(
            "No endpoint protection was observed on this host, and the credentials were recovered."
        ),
    },
)

#: Basis + verification for an interference that CAN be assessed: a repeated
#: interruption on the sensitive read while a product's presence was
#: independently confirmed by fingerprinting.
REGISTRY_ASSESSED_INTERFERENCE_BASIS = gettext_noop(
    "ADscan assesses with high confidence that this host's endpoint protection interrupted the "
    "read: the interruption recurred across every retry and struck only the credential-bearing "
    "stage, which is the signature of endpoint interception rather than a transient fault. Where "
    "more than one product is active, which of them acted is not determined."
)
REGISTRY_ASSESSED_INTERFERENCE_VERIFY = gettext_noop(
    "Correlate this host and timeframe in your own console. A detection there confirms the "
    "control worked as intended; its absence means the read was interrupted without being "
    "recorded, which is itself a gap worth investigating."
)

REGISTRY_ATTEMPTED_ASSESSED_PARTS: dict[str, tuple[str, ...]] = {
    key: (
        lead,
        REGISTRY_ASSESSED_INTERFERENCE_BASIS,
        REGISTRY_ASSESSED_INTERFERENCE_VERIFY,
    )
    for key, lead in {
        "edr_av_active": gettext_noop(
            "The registry-protected credential read did not complete on this host. Endpoint "
            "protection was active throughout (endpoint detection and response ({product}) "
            "alongside antivirus), and the pipe carrying the read was repeatedly interrupted while "
            "retrieving credential material."
        ),
        "edr_only": gettext_noop(
            "The registry-protected credential read did not complete on this host. Endpoint "
            "detection and response ({product}) was active throughout, and the pipe carrying the "
            "read was repeatedly interrupted while retrieving credential material."
        ),
        "av_only": gettext_noop(
            "The registry-protected credential read did not complete on this host. Antivirus "
            "({product}) was active throughout, and the pipe carrying the read was repeatedly "
            "interrupted while retrieving credential material."
        ),
    }.items()
}

REGISTRY_SOURCE_METHOD_SENTENCES: dict[str, str] = {
    "inline": gettext_noop(
        "The credentials were recovered via the inline registry read (no disk artifact)."
    ),
    "savekey": gettext_noop(
        "The credentials were recovered via the registry hive export method (the hive was written "
        "to disk during the read)."
    ),
}


def english_text(parts: Sequence[str]) -> str:
    """A cell in English, its sentences joined (the matrix's legacy string form)."""
    return " ".join(parts)


def render_parts(parts: Sequence[str], *, product: str = "") -> str:
    """A cell in the active language, ``{product}`` filled where a sentence names it."""
    return join_sentences(
        tr(part, product=product) if "{product}" in part else gettext(part)
        for part in parts
    )


def product_fallback() -> str:
    """How a posture sentence names a product it saw but could not name."""
    return gettext("endpoint protection")


def registry_interference_sentence(*, product_confirmed: bool, product: str) -> str:
    """The repeated-interruption sentence of a registry read (never a causal claim on its own)."""
    if product_confirmed:
        return join_sentences(
            (
                tr(
                    "The pipe used for this read was repeatedly interrupted while retrieving "
                    "credential material, with {product} active on this host throughout.",
                    product=product,
                ),
                gettext(REGISTRY_ASSESSED_INTERFERENCE_BASIS),
                gettext(REGISTRY_ASSESSED_INTERFERENCE_VERIFY),
            )
        )
    return gettext(
        "The pipe used for this read was repeatedly interrupted while retrieving credential "
        "material, for a cause not conclusively determined."
    )


# ── Attack-path summary ──────────────────────────────────────────────────────

#: The closing sentence per path status. ``blocked`` without the safety marker
#: is never stated as a control stopping it (Exposure Validation).
PATH_STATUS_SENTENCES: dict[str, str] = {
    "exploited": gettext_noop(
        "This attack path was successfully exploited during active testing."
    ),
    "attempted": gettext_noop(
        "This attack path was probed but not fully executed in the engagement window."
    ),
    "blocked": gettext_noop(
        "This attack path was withheld from live execution as a safety precaution."
    ),
    "closed_by_configuration": gettext_noop(
        "This attack path targets an avenue your environment's configuration already closes."
    ),
    "partial": gettext_noop(
        "This attack path had part of its chain validated by live execution, but was not run "
        "end-to-end."
    ),
    # A step was detected and not exercised (``unsupported``): nothing says the
    # target was silent, so it is never worded as a reachability gap.
    "unsupported": gettext_noop(
        "This attack path was mapped from configuration analysis and not run end to end, since "
        "one step was detected but not exercised in this assessment."
    ),
    # A runtime data gap (``unavailable``): the avenue had no surface to test.
    "unavailable": gettext_noop(
        "This attack path was not assessed in this engagement: no reachable surface was available "
        "to test the avenue."
    ),
    "theoretical": gettext_noop(
        "This attack path is a theoretical route derived from configuration analysis."
    ),
}

#: Where a safety abstention fell on a route carrying the safety marker.
PATH_SAFETY_POSITION_SENTENCES: dict[str, str] = {
    "terminal": gettext_noop(
        "This attack path ends at a step ADscan deliberately did not execute, because running it "
        "would disrupt production. Only that final act was declined, so the exposure stands."
    ),
    "mid_chain": gettext_noop(
        "This attack path passes through a step ADscan deliberately did not execute, because "
        "running it would disrupt production, so the hops beyond that point were not walked."
    ),
}


def path_source_fallback() -> str:
    """The summary's start when the path names no source."""
    return gettext("an unprivileged foothold")


def path_target_fallback() -> str:
    """The summary's end when the path names no target."""
    return gettext("the target principal")


def path_reach_sentence(*, source: str, target: str, step_count: int) -> str:
    """'Starting from X, an attacker can reach Y in N steps.'"""
    return trn(
        "Starting from {source}, an attacker can reach {target} in {n} step.",
        "Starting from {source}, an attacker can reach {target} in {n} steps.",
        step_count,
        source=source,
        target=target,
    )


def path_target_sentence(target: str) -> str:
    """The summary's opening when the path has no node list."""
    return tr("This path targets {target}.", target=target)


def path_techniques_sentence(techniques: Sequence[str]) -> str:
    """The techniques the path uses, in path order (empty when none)."""
    if not techniques:
        return ""
    if len(techniques) == 1:
        return tr("The path abuses {technique}.", technique=techniques[0])
    if len(techniques) == 2:
        return tr(
            "The path chains {first} and {second}.",
            first=techniques[0],
            second=techniques[1],
        )
    return tr(
        "The path chains {head}, and {last}.",
        head=join_items(techniques[:-1]),
        last=techniques[-1],
    )


def path_status_sentence(text: str) -> str:
    """One of :data:`PATH_STATUS_SENTENCES` / :data:`PATH_SAFETY_POSITION_SENTENCES`, localized."""
    return gettext(text)
