"""Native PowerShell building blocks for the client's cleanup instructions.

The engine's cleanup taxonomy builds every instruction from these, and the web
CTEM (which cannot import the engine) calls :func:`effective_stored_instruction`
on each ingested ledger record, so a stored instruction an earlier version
wrote that does not work is replaced by the working one on every surface.

Stdlib only: the web backend bundles ``adscan_core``.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core.reporting.i18n import _, tr
from adscan_core.reporting.i18n.formatting import join_sentences

__all__ = [
    "KIND_OWNER_CHANGED",
    "ps_quote",
    "is_dn",
    "bare_name",
    "dn_expression",
    "adsi_path",
    "owner_restore_instruction",
    "KIND_MSSQL_XP_CMDSHELL_ENABLED",
    "mssql_xp_cmdshell_instruction",
    "stored_instruction_is_superseded",
    "effective_stored_instruction",
    "GROUP_MEMBERSHIP_KINDS",
    "change_object_label",
]

#: Ledger kinds that record a member added to a group (mirrors the cleanup
#: taxonomy's group-membership kinds).
GROUP_MEMBERSHIP_KINDS = frozenset({"group_membership_added", "group_membership_changed"})


def change_object_label(
    kind: Any,
    *,
    target: Any = "",
    object_dn: Any = "",
    detail: Mapping[str, Any] | None = None,
) -> str:
    """The object a client reads for one recorded change, in every surface.

    A group-membership change has two objects, the member and the group, and a
    row that names one of them does not say what was changed: the ledger's
    ``remediation_object_dn`` is the member for one writer and the group for
    another, so "Group membership · Stark" did not say who was added, and
    "Group membership · adscan1119155372" did not say to which group (an add to
    Domain Admins). The label names both. Every other kind keeps the object the
    ledger records (``object_dn``, else ``target``).

    Read from the record's own values: ``detail`` when the caller holds it,
    else the ``member -> group`` form the writers store in ``target``.
    """
    target_text = str(target or "").strip()
    fallback = str(object_dn or "").strip() or target_text
    if str(kind or "").strip().lower() not in GROUP_MEMBERSHIP_KINDS:
        return fallback
    info = detail if isinstance(detail, Mapping) else {}
    group = str(info.get("target_group") or info.get("group") or "").strip()
    member = str(info.get("added_user") or info.get("username") or "").strip()
    if (not group or not member) and "->" in target_text:
        left, right = (part.strip() for part in target_text.split("->", 1))
        member = member or left
        group = group or right
    member = bare_name(member)
    group = bare_name(group)
    if member and group:
        return tr("{member} added to {group}", member=member, group=group)
    return fallback

#: Ledger ``kind`` of an object whose owner the assessment changed (mirrors
#: ``cleanup_taxonomy.KIND_OWNER_CHANGED``).
KIND_OWNER_CHANGED = "owner_changed"

#: The command lines the instructions carry, as ``str.format`` templates. A
#: command is never translated (spec § 6.2): only the prose around it follows
#: the report language.
_COMMANDS: dict[str, str] = {
    "owner_restore": (
        "  Import-Module ActiveDirectory\n"
        "  $dn = {dn}\n"
        "  $entry = [ADSI]{path}\n"
        "  $entry.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner\n"
        "  $entry.psbase.ObjectSecurity.SetOwner({identity_type}{owner})\n"
        "  $entry.psbase.CommitChanges()"
    ),
    "owner_check": "  ([ADSI]{path}).psbase.ObjectSecurity.GetOwner({identity_type}).Value",
    "xp_restore_query": "EXEC sp_configure 'xp_cmdshell', {xp}; RECONFIGURE;",
    "xp_and_advanced_restore_query": (
        "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; "
        "EXEC sp_configure 'xp_cmdshell', {xp}; RECONFIGURE; "
        "EXEC sp_configure 'show advanced options', {adv}; RECONFIGURE;"
    ),
    "sql_run": '  Invoke-Sqlcmd -ServerInstance {instance} -Query "{query}"',
    "sql_check": (
        "  Invoke-Sqlcmd -ServerInstance {instance} -Query "
        "\"SELECT name, value_in_use FROM sys.configurations WHERE name IN "
        "('xp_cmdshell', 'show advanced options');\""
    ),
}

#: Fill-in tokens a command carries in place of a value the assessment did not
#: record. They sit inside command lines, so they stay English like the command.
_COMMAND_FILL_INS: dict[str, str] = {
    "previous_owner": "<previous owner, from your change records>",
    "unrecorded_value": "<value before the change>",
    "sql_instance": "<SQL Server instance>",
}


def ps_quote(value: str) -> str:
    """A PowerShell single-quoted literal (embedded quotes doubled)."""
    return "'" + str(value or "").replace("'", "''") + "'"


def is_dn(value: str) -> bool:
    """Whether a value reads as a distinguished name."""
    return "=" in str(value or "") and "," in str(value or "")


def bare_name(value: str) -> str:
    """``DOMAIN\\\\name`` / ``name@realm`` reduced to the account name."""
    name = str(value or "").strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip()


def dn_expression(target: str, object_dn: str = "") -> str:
    """A PowerShell expression that yields the object's distinguished name.

    The ledger frequently records a sAMAccountName (``KingsGuard``), and the
    directory cmdlets need a DN, so a bare name is resolved inline rather than
    left for the client to look up.
    """
    if is_dn(object_dn):
        return ps_quote(object_dn)
    if is_dn(target):
        return ps_quote(target)
    name = bare_name(target)
    return (
        f"(Get-ADObject -LDAPFilter {ps_quote(f'(sAMAccountName={name})')})"
        ".DistinguishedName"
    )


def adsi_path(domain: str) -> str:
    """The ``[ADSI]`` path of ``$dn``, bound to the object's domain when known.

    Naming the domain makes the bind locate a domain controller of THAT domain,
    so the instruction also works from a host joined to another domain of the
    forest.
    """
    server = str(domain or "").strip()
    return f'"LDAP://{server}/$dn"' if server else '"LDAP://$dn"'


def owner_restore_instruction(
    entry_target: str, object_dn: str, detail: Mapping[str, Any], domain: str = ""
) -> str:
    """Restore a changed owner, then read the owner back.

    The write goes through ``DirectoryEntry`` with ``SecurityMasks = Owner``,
    which sends the LDAP SD-flags control for the owner alone, so the DACL is
    left as it is. ``Set-ADObject -Replace @{nTSecurityDescriptor=...}`` is NOT
    used: on a lab domain controller it returned without error and left the
    owner unchanged (2026-11-06).
    """
    original_sid = str(detail.get("original_owner_sid") or "").strip()
    original_name = str(detail.get("original_owner") or "").strip()
    target_label = bare_name(entry_target) or entry_target or _("the object")
    if original_sid:
        identity_type = "[System.Security.Principal.SecurityIdentifier]"
        owner_value = original_sid
        owner_text = tr("its previous owner ({owner})", owner=original_sid)
        expected = original_sid
    elif original_name:
        identity_type = "[System.Security.Principal.NTAccount]"
        owner_value = original_name
        owner_text = tr("its previous owner ({owner})", owner=original_name)
        expected = original_name
    else:
        identity_type = "[System.Security.Principal.NTAccount]"
        owner_value = _COMMAND_FILL_INS["previous_owner"]
        owner_text = _("its previous owner")
        expected = _("the previous owner")
    path = adsi_path(domain)
    intro = tr(
        "The owner of {target} was changed during the engagement. Set it back to {owner}. The commands below "
        "write the owner only, so the object's permissions stay as they are. Run them as a domain administrator.",
        target=target_label,
        owner=owner_text,
    )
    commands = _COMMANDS["owner_restore"].format(
        dn=dn_expression(entry_target, object_dn),
        path=path,
        identity_type=identity_type,
        owner=ps_quote(owner_value),
    )
    check = tr("Then confirm the owner. The check reads it back and should print {expected}.", expected=expected)
    return "\n".join(
        [intro, commands, check, _COMMANDS["owner_check"].format(path=path, identity_type=identity_type)]
    )


#: Ledger ``kind`` of an ``xp_cmdshell`` the assessment turned on.
KIND_MSSQL_XP_CMDSHELL_ENABLED = "mssql_xp_cmdshell_enabled"

#: What a command carries in place of a value the assessment did not record.
_UNRECORDED_VALUE = _COMMAND_FILL_INS["unrecorded_value"]


def _recorded_setting(value: Any) -> tuple[str, bool]:
    """A recorded ``sp_configure`` value as ``(text for the command, recorded)``."""
    if value is None:
        return _UNRECORDED_VALUE, False
    if isinstance(value, bool):
        return ("1" if value else "0"), True
    text = str(value).strip().lower()
    if text in ("1", "true"):
        return "1", True
    if text in ("0", "false"):
        return "0", True
    return _UNRECORDED_VALUE, False


def mssql_xp_cmdshell_instruction(entry_target: str, detail: Mapping[str, Any]) -> str:
    """Put back BOTH settings an ``xp_cmdshell`` enable changed, then read them.

    Turning ``xp_cmdshell`` on also turns ``show advanced options`` on, so the
    instruction restores each to the value the ledger recorded before the
    change. A value that was not recorded (a linked server, or a read that
    failed) is never assumed: the command carries a fill-in token and the text
    says what the product default is.

    Args:
        entry_target: The ledger record's ``target`` (the instance).
        detail: The record's ``detail`` (``host``, ``linked_server``,
            ``original_xp_cmdshell``, ``original_advanced_options``).

    Returns:
        Prose lines followed by indented commands, no comments.
    """
    linked = str(detail.get("linked_server") or "").strip()
    host = str(detail.get("host") or "").strip()
    instance = linked or host or bare_name(entry_target) or str(entry_target or "").strip()
    instance = instance or _COMMAND_FILL_INS["sql_instance"]
    where = (
        tr("{linked}, a linked server reached through {host}", linked=linked, host=host)
        if linked and host
        else instance
    )
    xp_value, xp_known = _recorded_setting(detail.get("original_xp_cmdshell"))
    adv_value, adv_known = _recorded_setting(detail.get("original_advanced_options"))
    notes: list[str] = []
    if not xp_known and not adv_known:
        notes.append(_("ADscan did not record either value before the change. The SQL Server default for both is 0."))
    elif not xp_known:
        notes.append(
            _("ADscan did not record the value of 'xp_cmdshell' before the change. The SQL Server default is 0.")
        )
    elif not adv_known:
        notes.append(
            _(
                "ADscan did not record the value of 'show advanced options' before the change. "
                "The SQL Server default is 0."
            )
        )
    if adv_known and adv_value == "1":
        intro = tr(
            "'xp_cmdshell' was enabled on {where} during the engagement. 'show advanced "
            "options' was already on before the change and stays on. Set 'xp_cmdshell' back "
            "to its value before the change ({xp}).",
            where=where,
            xp=xp_value,
        )
        query = _COMMANDS["xp_restore_query"].format(xp=xp_value)
    else:
        intro = tr(
            "Two SQL Server settings were changed on {where} during the engagement: "
            "'xp_cmdshell' was enabled, and 'show advanced options' was turned on to allow "
            "it. Set both back to their values before the change: 'xp_cmdshell' to "
            "{xp} and 'show advanced options' to {adv}.",
            where=where,
            xp=xp_value,
            adv=adv_value,
        )
        query = _COMMANDS["xp_and_advanced_restore_query"].format(xp=xp_value, adv=adv_value)
    lines = [join_sentences([intro, *notes, _("Run this as a sysadmin.")])]
    lines.append(_COMMANDS["sql_run"].format(instance=ps_quote(instance), query=query))
    lines.append(_("Then confirm both running values."))
    lines.append(_COMMANDS["sql_check"].format(instance=ps_quote(instance)))
    return "\n".join(lines)


#: Stored instructions an earlier version wrote that do not do what they say,
#: per kind, as lower-case substrings.
_SUPERSEDED_MARKERS: dict[str, tuple[str, ...]] = {
    # The owner restore through ``Set-ADObject -Replace @{nTSecurityDescriptor}``
    # left the owner unchanged on a domain controller (lab, 2026-11-06).
    KIND_OWNER_CHANGED: ("-replace @{ntsecuritydescriptor",),
}


#: What a stored instruction of a kind must mention to be complete, as
#: lower-case substrings. One that lacks any of them is rebuilt.
_REQUIRED_MARKERS: dict[str, tuple[str, ...]] = {
    # Earlier versions restored 'xp_cmdshell' alone, to an assumed 0, and left
    # 'show advanced options' as the assessment had set it.
    KIND_MSSQL_XP_CMDSHELL_ENABLED: ("show advanced options",),
}


def _stored(entry: Mapping[str, Any]) -> str:
    return str(
        entry.get("remediation_command") or entry.get("manual_cleanup_instructions") or ""
    )


def stored_instruction_is_superseded(entry: Mapping[str, Any]) -> bool:
    """Whether the instruction stored on a ledger record is a known non-working form."""
    if not isinstance(entry, Mapping):
        return False
    kind = str(entry.get("kind") or "").strip()
    stored = _stored(entry).lower()
    if not stored.strip():
        return False
    required = _REQUIRED_MARKERS.get(kind)
    if required and any(marker not in stored for marker in required):
        return True
    markers = _SUPERSEDED_MARKERS.get(kind)
    if not markers:
        return False
    return any(marker in stored for marker in markers)


def _rebuild(entry: Mapping[str, Any]) -> str:
    detail = entry.get("detail") if isinstance(entry.get("detail"), Mapping) else {}
    detail = detail or {}
    kind = str(entry.get("kind") or "").strip()
    if kind == KIND_OWNER_CHANGED:
        target = str(detail.get("target_object") or entry.get("target") or "")
        object_dn = str(entry.get("remediation_object_dn") or detail.get("target_dn") or "")
        domain = str(detail.get("target_domain") or entry.get("domain") or "")
        return owner_restore_instruction(target, object_dn, detail, domain)
    if kind == KIND_MSSQL_XP_CMDSHELL_ENABLED:
        return mssql_xp_cmdshell_instruction(str(entry.get("target") or ""), detail)
    return ""


def effective_stored_instruction(entry: Mapping[str, Any]) -> str:
    """The stored instruction of a record, rebuilt when it is a superseded form.

    Args:
        entry: A persisted ledger record.

    Returns:
        The stored instruction, or the working one rebuilt from the record's
        own values when the stored one is known not to work. Empty when the
        record stores nothing.
    """
    if not isinstance(entry, Mapping):
        return ""
    if stored_instruction_is_superseded(entry):
        rebuilt = _rebuild(entry)
        if rebuilt:
            return rebuilt
    return _stored(entry)
