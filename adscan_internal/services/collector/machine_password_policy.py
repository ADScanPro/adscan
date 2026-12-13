"""Recover the machine-account password rotation policy from GPO SYSVOL templates.

The two settings that govern whether (and how often) domain members rotate their
computer-account passwords are GPO **Security Options**, NOT domain LDAP
attributes:

- "Domain member: Maximum machine account password age" → Netlogon registry value
  ``MaximumPasswordAge`` (default 30 days).
- "Domain member: Disable machine account password changes" → ``DisablePasswordChange``
  (and the member-side ``RefusePasswordChange``). When set, members never rotate,
  so every machine password is static and a durable Timeroast/cracking target.

Both live in each GPO's SYSVOL template at
``…\\Policies\\{GUID}\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf`` under
the ``[Registry Values]`` section. SYSVOL is readable by any authenticated domain
user (that is how every member applies policy at boot), so the collector can
recover these with the same credentials it already holds — no admin required.

This module is best-effort: a blocked 445, a missing GptTmpl.inf, or an
unparseable template returns ``None`` and never breaks collection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from adscan_core import telemetry
from adscan_core.rich_output import print_info_debug
from adscan_core.rich_output import print_exception

# Registry value paths as they appear (case-insensitively) in [Registry Values].
_NETLOGON = r"machine\system\currentcontrolset\services\netlogon\parameters"
_KEY_MAX_AGE = _NETLOGON + r"\maximumpasswordage"
_KEY_DISABLE = _NETLOGON + r"\disablepasswordchange"
_KEY_REFUSE = _NETLOGON + r"\refusepasswordchange"

_GUID_RE = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
_MAX_GPOS = 200
_PER_FILE_MAX_BYTES = 512 * 1024


@dataclass(frozen=True)
class MachinePasswordPolicy:
    """Effective machine-account password rotation policy recovered from GPOs."""

    max_age_days: int | None  # from a GPO; None = no GPO sets it → host default (30)
    disable_password_change: bool  # any inspected GPO disables/refuses rotation
    source_gpos: tuple[str, ...]  # GPO labels that set a machine-password value
    inspected_gpos: int  # how many GptTmpl.inf templates were read successfully
    # GPOs whose security template exists but could not be read (access denied,
    # a transport error, the walk capped at ``_MAX_GPOS``). A GPO without a
    # GptTmpl.inf sets no security option and is not counted: that is a definite
    # answer, not a gap. Non-zero means the verdict covers only part of the GPOs.
    unread_gpos: int = 0

    @property
    def complete(self) -> bool:
        """Whether every GPO's security template was read or proven absent."""
        return self.unread_gpos == 0


#: States of one GPO's security template read.
TEMPLATE_READ = "read"
#: The GPO has no GptTmpl.inf: it sets no security option (a definite answer).
TEMPLATE_ABSENT = "absent"
#: The template could not be read (access denied, a transport error, the cap).
TEMPLATE_UNREAD = "unread"


@dataclass(frozen=True)
class GpoSecurityTemplate:
    """What one GPO's SYSVOL security template (GptTmpl.inf) says, per GPO.

    Kept per GPO because which GPO wins a setting depends on where the GPO is
    linked (the graph build resolves that per computer), never on a merge of
    every template. ``privilege_rights`` holds only the logon rights
    (:data:`LOGON_RIGHTS`).
    """

    guid: str
    label: str
    state: str  # TEMPLATE_READ / TEMPLATE_ABSENT / TEMPLATE_UNREAD
    privilege_rights: dict[str, tuple[str, ...]]
    reason: str = ""
    #: ``[Group Membership]`` (Restricted Groups), from
    #: :func:`parse_gpttmpl_group_membership`: ``{"members": {group: principals},
    #: "memberof": {principal: groups}}``. Empty when the template sets none.
    group_membership: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)
    #: The GPO's ``Machine\Preferences\Groups\Groups.xml`` read: one of the
    #: ``TEMPLATE_*`` states, or ``""`` when it was not attempted.
    preferences_state: str = ""
    preferences_reason: str = ""
    #: The local-group items of that file, in file order
    #: (:func:`adscan_internal.services.gpo_local_groups.parse_groups_xml`, as dicts).
    local_group_preferences: tuple[dict[str, Any], ...] = ()


#: NT status names meaning "this GPO has no security template" (a definite
#: answer: the GPO sets no security option), as opposed to a read refused or cut.
_ABSENT_TEMPLATE_MARKERS = (
    "OBJECT_NAME_NOT_FOUND",
    "OBJECT_PATH_NOT_FOUND",
    "NO_SUCH_FILE",
)


def is_absent_template_error(exc: BaseException) -> bool:
    """Whether a GptTmpl.inf read failed only because the file does not exist."""
    text = f"{type(exc).__name__} {exc} {getattr(exc, 'ntstatus', '')}".upper()
    return any(marker in text for marker in _ABSENT_TEMPLATE_MARKERS)


def _decode_inf(data: bytes) -> str:
    """Decode a GptTmpl.inf (usually UTF-16-LE with BOM) to text, best-effort."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    for encoding in ("utf-16", "utf-8-sig", "latin-1"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return data.decode("latin-1", errors="replace")


def parse_gpttmpl_section(text: str, section: str) -> dict[str, str]:
    """Return one ``[section]`` of a GptTmpl.inf as ``{lowercased_key: raw_value}``.

    The security template is an INF file: ``[Section]`` headers, then
    ``key = value`` lines. Keys are case-folded; values keep their raw text.
    A section that appears twice is merged, the later line winning.
    """
    wanted = section.strip().casefold()
    values: dict[str, str] = {}
    in_section = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip().casefold() == wanted
            continue
        if not in_section or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip().casefold()] = value.strip()
    return values


def parse_gpttmpl_registry_values(text: str) -> dict[str, str]:
    """Return the ``[Registry Values]`` section as ``{lowercased_key: raw_value}``.

    Values keep their raw ``TYPE,DATA`` form (e.g. ``4,30`` = REG_DWORD 30).
    """
    return parse_gpttmpl_section(text, "Registry Values")


#: The user rights a security template can assign that decide whether an
#: account may sign in to a computer, and how (``[Privilege Rights]``).
LOGON_RIGHTS: frozenset[str] = frozenset(
    {
        "seinteractivelogonright",
        "sedenyinteractivelogonright",
        "seremoteinteractivelogonright",
        "sedenyremoteinteractivelogonright",
        "senetworklogonright",
        "sedenynetworklogonright",
        "sebatchlogonright",
        "sedenybatchlogonright",
        "seservicelogonright",
        "sedenyservicelogonright",
    }
)


def parse_privilege_right_entries(raw: str) -> tuple[str, ...]:
    """Split one ``[Privilege Rights]`` value into its principals.

    A principal is written ``*S-1-5-32-555`` (a SID) or by name
    (``CONTOSO\\Helpdesk``, ``Remote Desktop Users``). A SID keeps its
    upper-cased ``S-1-...`` form without the star; a name is kept as written.
    An empty value (``SeRemoteInteractiveLogonRight =``) is the right assigned
    to nobody, which is a setting, not an absence: it returns ``()``.
    """
    entries: list[str] = []
    for part in str(raw or "").split(","):
        token = part.strip().strip('"').strip()
        if not token:
            continue
        if token.startswith("*"):
            token = token[1:].strip().upper()
        entries.append(token)
    return tuple(entries)


def parse_gpttmpl_privilege_rights(
    text: str, *, rights: frozenset[str] = LOGON_RIGHTS
) -> dict[str, tuple[str, ...]]:
    """Return the logon rights a template sets, ``{lowercased_right: principals}``.

    Only the rights in ``rights`` are kept, so what the collector stores stays
    small whatever else the template carries. A right present with no principal
    maps to ``()`` (assigned to nobody).
    """
    section = parse_gpttmpl_section(text, "Privilege Rights")
    return {
        key: parse_privilege_right_entries(value)
        for key, value in section.items()
        if key in rights
    }


def _principal_token(raw: str) -> str:
    """One Restricted Groups principal or group: ``S-1-...`` upper-cased, a name as written."""
    token = str(raw or "").strip().strip('"').strip()
    if token.startswith("*"):
        token = token[1:].strip().upper()
    return token


def parse_gpttmpl_group_membership(text: str) -> dict[str, dict[str, tuple[str, ...]]]:
    """Return the ``[Group Membership]`` section (Restricted Groups).

    ``<group>__Members = a,b`` REPLACES the local group's membership with the
    list (an empty list empties it); ``<principal>__Memberof = g1,g2`` ADDS the
    principal to each group. Returns ``{"members": {group: principals},
    "memberof": {principal: groups}}``; a group or principal is ``S-1-...``
    (upper-cased, no star) or a name as written. Empty when the section is absent.
    """
    members: dict[str, tuple[str, ...]] = {}
    memberof: dict[str, tuple[str, ...]] = {}
    for raw in _section_lines(text, "Group Membership"):
        key, _, value = raw.partition("=")
        name, sep, kind = key.strip().rpartition("__")
        if not sep or not name.strip():
            continue
        subject = _principal_token(name)
        values = parse_privilege_right_entries(value)
        if kind.strip().casefold() == "members":
            members[subject] = values
        elif kind.strip().casefold() == "memberof":
            memberof[subject] = values
    if not members and not memberof:
        return {}
    return {"members": members, "memberof": memberof}


def _section_lines(text: str, section: str) -> list[str]:
    """The ``key = value`` lines of one INF section, keys with their original case."""
    wanted = section.strip().casefold()
    lines: list[str] = []
    in_section = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip().casefold() == wanted
            continue
        if in_section and "=" in line:
            lines.append(line)
    return lines


def _dword(raw: str | None) -> int | None:
    """Parse the DATA of a ``TYPE,DATA`` registry value (e.g. ``4,30`` → 30)."""
    if raw is None:
        return None
    part = raw.split(",")[-1].strip()
    try:
        return int(part, 0)
    except ValueError:
        return None


def extract_machine_password_settings(
    text: str,
) -> tuple[int | None, bool | None, bool | None]:
    """Return ``(max_age_days, disable_password_change, refuse_password_change)``.

    Each element is ``None`` when the GPO does not set that value.
    """
    values = parse_gpttmpl_registry_values(text)
    max_age = _dword(values.get(_KEY_MAX_AGE))
    disable = values.get(_KEY_DISABLE)
    refuse = values.get(_KEY_REFUSE)
    disable_b = (_dword(disable) == 1) if disable is not None else None
    refuse_b = (_dword(refuse) == 1) if refuse is not None else None
    return max_age, disable_b, refuse_b


def normalize_gpo_guid(value: str) -> str | None:
    """Extract the ``{GUID}`` from a GPO name or gpcFileSysPath; ``None`` if absent."""
    match = _GUID_RE.search(str(value or ""))
    return match.group(0).upper() if match else None


async def _read_group_preferences(machine, *, dc_unc_host: str, domain_fqdn: str, guid: str):
    """Read (or take the shared parse of) one GPO's GPP ``Groups.xml``.

    One read per file in the session: when the GPP credential harvester already
    parsed it, its record is reused; when this read is first, the parse (local
    group items and any ``cpassword``) is recorded for the harvester
    (:mod:`adscan_internal.services.sysvol_policy_reads`). Never raises.
    """
    from adscan_internal.services.gpo_local_groups import (  # noqa: PLC0415
        FILE_ABSENT,
        FILE_READ,
        FILE_UNREAD,
        parse_groups_xml,
    )
    from adscan_internal.services.gpp_credential_harvester import (  # noqa: PLC0415
        cpassword_leaks_from_text,
    )
    from adscan_internal.services.smb_transport import read_unc_file_bytes  # noqa: PLC0415
    from adscan_internal.services.sysvol_policy_reads import (  # noqa: PLC0415
        GroupsXmlRead,
        groups_xml_relative_path,
        record_groups_xml,
        recorded_groups_xml,
    )

    shared = recorded_groups_xml(domain_fqdn, guid)
    if shared is not None:
        return shared
    unc = f"\\\\{dc_unc_host}\\SYSVOL\\{domain_fqdn}\\" + groups_xml_relative_path(guid)
    try:
        data = await read_unc_file_bytes(machine, unc, max_bytes=_PER_FILE_MAX_BYTES)
    except Exception as read_exc:  # noqa: BLE001 — classified below
        if is_absent_template_error(read_exc):
            read = GroupsXmlRead(state=FILE_ABSENT)
            record_groups_xml(domain_fqdn, guid, read)
            return read
        print_info_debug(f"gpo-local-groups: Groups.xml not read: {read_exc}")
        return GroupsXmlRead(state=FILE_UNREAD, reason="read_failed")
    try:
        items = tuple(item.as_dict() for item in parse_groups_xml(bytes(data or b"")))
    except ValueError as parse_exc:
        print_info_debug(f"gpo-local-groups: Groups.xml not parsed: {parse_exc}")
        return GroupsXmlRead(state=FILE_UNREAD, reason="parse_failed")
    text = bytes(data or b"").decode("utf-8", errors="ignore")
    leaks = cpassword_leaks_from_text(
        unc, text, source_share="SYSVOL", source_target=dc_unc_host
    )
    read = GroupsXmlRead(state=FILE_READ, preference_items=items, cpassword_leaks=leaks)
    record_groups_xml(domain_fqdn, guid, read)
    return read


async def read_machine_password_policy(
    *,
    smb_config,
    dc_unc_host: str,
    domain_fqdn: str,
    gpo_specs: Iterable[tuple[str, str]],
    max_gpos: int = _MAX_GPOS,
    templates_out: list[GpoSecurityTemplate] | None = None,
) -> MachinePasswordPolicy | None:
    """Read each GPO's SYSVOL GptTmpl.inf over SMB and aggregate the machine policy.

    Args:
        smb_config: an ``SMBConfig`` already targeting the DC that hosts SYSVOL.
        dc_unc_host: host portion for the SYSVOL UNC (matches ``smb_config``'s target).
        domain_fqdn: dotted domain used in the SYSVOL path.
        gpo_specs: iterable of ``(label, guid_or_path)`` for every collected GPO.
        templates_out: when given, receives one :class:`GpoSecurityTemplate` per
            GPO (read, absent or unread with the reason), from the same read of
            each file, so the logon-right derivation needs no second pass over
            SYSVOL.

    Returns:
        The aggregated :class:`MachinePasswordPolicy`, or ``None`` when there was
        no GPO to read or the SYSVOL session could not be opened at all
        (best-effort: never raises). ``unread_gpos`` counts the templates that
        exist but could not be read; when no template at all was read it counts
        every GPO, because the Default Domain Policy always carries one, so an
        empty read means the path or the access was wrong, never "no setting".
    """
    from adscan_internal.services.smb_transport import (
        read_unc_file_bytes,
        smb_machine_with_fallback,
    )

    specs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, raw in gpo_specs:
        guid = normalize_gpo_guid(raw) or normalize_gpo_guid(label)
        if guid and guid not in seen:
            seen.add(guid)
            specs.append((label or guid, guid))
    if not specs:
        return None

    max_age_found: int | None = None
    disabled = False
    source_gpos: list[str] = []
    inspected = 0
    # Templates beyond the cap are never opened: a declared part of the gap.
    unread = max(0, len(specs) - max_gpos)

    def _record(
        guid: str,
        label: str,
        state: str,
        rights=None,
        reason: str = "",
        *,
        membership=None,
        preferences=None,
    ) -> None:
        if templates_out is not None:
            pref = preferences
            templates_out.append(
                GpoSecurityTemplate(
                    guid=guid,
                    label=label,
                    state=state,
                    privilege_rights=dict(rights or {}),
                    reason=reason,
                    group_membership=dict(membership or {}),
                    preferences_state=pref.state if pref is not None else "",
                    preferences_reason=pref.reason if pref is not None else "",
                    local_group_preferences=tuple(pref.preference_items) if pref is not None else (),
                )
            )

    for label, guid in specs[max_gpos:]:
        _record(guid, label, TEMPLATE_UNREAD, reason="gpo_read_cap")

    try:
        async with smb_machine_with_fallback(smb_config) as machine:
            for label, guid in specs[:max_gpos]:
                unc = (
                    f"\\\\{dc_unc_host}\\SYSVOL\\{domain_fqdn}\\Policies\\{guid}"
                    "\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"
                )
                preferences = (
                    await _read_group_preferences(
                        machine, dc_unc_host=dc_unc_host, domain_fqdn=domain_fqdn, guid=guid
                    )
                    if templates_out is not None
                    else None
                )
                try:
                    data = await read_unc_file_bytes(
                        machine, unc, max_bytes=_PER_FILE_MAX_BYTES
                    )
                except Exception as read_exc:  # noqa: BLE001 — classified below
                    # A missing GptTmpl.inf is normal (the GPO sets no security
                    # option); any other failure leaves this GPO unread.
                    if not is_absent_template_error(read_exc):
                        unread += 1
                        _record(
                            guid, label, TEMPLATE_UNREAD, reason="read_failed",
                            preferences=preferences,
                        )
                        print_info_debug(
                            f"machine-pwd-policy: GPO template not read: {read_exc}"
                        )
                    else:
                        _record(guid, label, TEMPLATE_ABSENT, preferences=preferences)
                    continue
                inspected += 1
                text = _decode_inf(data)
                _record(
                    guid,
                    label,
                    TEMPLATE_READ,
                    parse_gpttmpl_privilege_rights(text),
                    membership=parse_gpttmpl_group_membership(text),
                    preferences=preferences,
                )
                max_age, disable, refuse = extract_machine_password_settings(text)
                if disable or refuse or max_age is not None:
                    source_gpos.append(label)
                if disable or refuse:
                    disabled = True
                if max_age is not None:
                    max_age_found = (
                        max_age if max_age_found is None else max(max_age_found, max_age)
                    )
    except Exception as exc:  # noqa: BLE001 — best-effort, never break collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"machine-pwd-policy: SYSVOL read failed: {exc}")
        if templates_out is not None:
            recorded = {template.guid for template in templates_out}
            for label, guid in specs:
                if guid not in recorded:
                    _record(guid, label, TEMPLATE_UNREAD, reason="sysvol_unreachable")
        return None

    if inspected == 0:
        # Nothing read: never a clean answer (see Returns).
        unread = len(specs)
    return MachinePasswordPolicy(
        max_age_days=max_age_found,
        disable_password_change=disabled,
        source_gpos=tuple(source_gpos),
        unread_gpos=unread,
        inspected_gpos=inspected,
    )


def collect_machine_password_policy_sync(
    *,
    smb_config,
    dc_unc_host: str,
    domain_fqdn: str,
    gpo_specs: Iterable[tuple[str, str]],
    templates_out: list[GpoSecurityTemplate] | None = None,
) -> MachinePasswordPolicy | None:
    """Synchronous wrapper: run the async SYSVOL read in a fresh event loop.

    Mirrors ``collect_domain_hosts`` so the synchronous collector orchestrator can
    call it without owning an event loop. Best-effort: returns ``None`` on failure.
    """
    from adscan_core.async_bridge import run_in_worker_thread  # noqa: PLC0415

    specs = list(gpo_specs)
    try:
        return run_in_worker_thread(
            read_machine_password_policy(
                smb_config=smb_config,
                dc_unc_host=dc_unc_host,
                domain_fqdn=domain_fqdn,
                gpo_specs=specs,
                templates_out=templates_out,
            )
        )
    except Exception as exc:  # noqa: BLE001 — best-effort, never break collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"machine-pwd-policy: sync wrapper failed: {exc}")
        return None
