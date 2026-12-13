"""What Group Policy makes a member of a computer's local groups (pure, stdlib only).

Two Group Policy sources change who belongs to a computer's local groups, and
both are readable by any domain user from SYSVOL:

* **Restricted Groups**, ``[Group Membership]`` of the GPO's ``GptTmpl.inf``
  (parsed by ``collector.machine_password_policy.parse_gpttmpl_group_membership``):
  ``<group>__Members`` REPLACES the group's membership (the highest-precedence
  GPO that sets it wins the whole list); ``<principal>__Memberof`` ADDS the
  principal to each listed group (additive across GPOs).
* **Group Policy Preferences, Local Users and Groups**,
  ``Machine\\Preferences\\Groups\\Groups.xml``: per group item an action
  (Create, Replace, Update, Delete), ``deleteAllUsers`` / ``deleteAllGroups`` and
  member ``ADD`` / ``REMOVE`` lines, applied in GPO order, the later one winning.
  An item may carry item-level targeting (``<Filters>``), which ADscan does not
  evaluate.

This module resolves, for one local group and the ordered list of GPOs that
apply to a set of computers (``gpo_reach_model.gpo_application_order``), which
principals Group Policy makes members, and which of those rest on something
ADscan did not evaluate (confirmation-pending). It never asserts a membership a
not-evaluated element could cancel. Design:
``docs/superpowers/specs/2026-12-09-gpo-granted-local-access.md``.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # noqa: S405 - parses a policy file from SYSVOL, no DTD
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

#: The local groups that carry access, by SID, with the relation each grants.
ADMINISTRATORS_SID = "S-1-5-32-544"
REMOTE_DESKTOP_USERS_SID = "S-1-5-32-555"
REMOTE_MANAGEMENT_USERS_SID = "S-1-5-32-580"
DISTRIBUTED_COM_USERS_SID = "S-1-5-32-562"

LOCAL_GROUP_RELATIONS: dict[str, str] = {
    ADMINISTRATORS_SID: "AdminTo",
    REMOTE_DESKTOP_USERS_SID: "CanRDP",
    REMOTE_MANAGEMENT_USERS_SID: "CanPSRemote",
    DISTRIBUTED_COM_USERS_SID: "ExecuteDCOM",
}

#: English names a policy may use for those groups (GPP writes "(built-in)").
_GROUP_NAMES: dict[str, str] = {
    "administrators": ADMINISTRATORS_SID,
    "remote desktop users": REMOTE_DESKTOP_USERS_SID,
    "remote management users": REMOTE_MANAGEMENT_USERS_SID,
    "distributed com users": DISTRIBUTED_COM_USERS_SID,
}

#: Reasons a grant is confirmation-pending (edge notes ``gpo_grant_pending``).
PENDING_ITEM_TARGETING = "item_level_targeting_not_evaluated"
PENDING_WMI_FILTER = "wmi_filter_not_evaluated"
PENDING_SECURITY_FILTER = "security_filtering_not_read"
PENDING_UNREAD_TEMPLATE = "policy_file_unread"
PENDING_SOURCES_OVERLAP = "restricted_groups_and_preferences_overlap"
PENDING_GROUP_DELETE = "preference_deletes_group"

#: Policy file states (same vocabulary as the security-template read).
FILE_READ = "read"
FILE_ABSENT = "absent"
FILE_UNREAD = "unread"

_SID_RE = re.compile(r"^S-1-[0-9-]+$", re.IGNORECASE)


def local_group_sid(token: str) -> str:
    """The SID of a local group named by SID or by its English built-in name, or ``""``."""
    raw = str(token or "").strip().strip("*").strip()
    if _SID_RE.match(raw):
        return raw.upper()
    name = raw.rsplit("\\", 1)[-1].casefold()
    name = name.replace("(built-in)", "").strip()
    return _GROUP_NAMES.get(name, "")


def principal_key(token: str) -> str:
    """A stable key for a member: ``S-1-...`` upper-cased, otherwise the name case-folded."""
    raw = str(token or "").strip().strip("*").strip()
    if _SID_RE.match(raw):
        return raw.upper()
    return raw.casefold()


# --------------------------------------------------------------------------- #
# Groups.xml
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PreferenceMember:
    """One ``<Member>`` line of a preference group item."""

    key: str  # principal_key of the sid, else of the name
    name: str
    action: str  # "ADD" / "REMOVE"


@dataclass(frozen=True)
class PreferenceGroupItem:
    """One ``<Group>`` item of ``Groups.xml`` (the local-group preference)."""

    group_sid: str  # "" when the group cannot be identified
    group_name: str
    action: str  # "C" / "R" / "U" / "D"
    delete_all_users: bool
    delete_all_groups: bool
    members: tuple[PreferenceMember, ...]
    targeted: bool  # item-level targeting present (not evaluated)
    disabled: bool

    def as_dict(self) -> dict[str, Any]:
        """The JSON shape stored with the GPO's security template datum."""
        return {
            "group_sid": self.group_sid,
            "group_name": self.group_name,
            "action": self.action,
            "delete_all_users": self.delete_all_users,
            "delete_all_groups": self.delete_all_groups,
            "members": [
                {"key": m.key, "name": m.name, "action": m.action} for m in self.members
            ],
            "targeted": self.targeted,
            "disabled": self.disabled,
        }

    @classmethod
    def from_dict(cls, body: Mapping[str, Any]) -> "PreferenceGroupItem":
        """Read back :meth:`as_dict`."""
        members = tuple(
            PreferenceMember(
                key=str(m.get("key") or ""),
                name=str(m.get("name") or ""),
                action=str(m.get("action") or "").upper(),
            )
            for m in (body.get("members") or ())
            if isinstance(m, Mapping)
        )
        return cls(
            group_sid=str(body.get("group_sid") or ""),
            group_name=str(body.get("group_name") or ""),
            action=str(body.get("action") or "U").upper(),
            delete_all_users=bool(body.get("delete_all_users")),
            delete_all_groups=bool(body.get("delete_all_groups")),
            members=members,
            targeted=bool(body.get("targeted")),
            disabled=bool(body.get("disabled")),
        )


def _flag(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes"}


def _decode_xml(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def parse_groups_xml(data: bytes) -> tuple[PreferenceGroupItem, ...]:
    """Parse the local-group items of a GPP ``Groups.xml``.

    Local user items (``<User>``) are ignored here; their ``cpassword`` is the
    GPP credential harvester's concern. A file that is not well-formed raises
    ``ValueError`` so the caller records it as unread, never as "no setting".
    """
    if not data:
        return ()
    text = _decode_xml(data)
    if "<!DOCTYPE" in text.upper():
        raise ValueError("Groups.xml carries a DTD")
    try:
        root = ET.fromstring(text)  # noqa: S314 - no DTD (refused above)
    except ET.ParseError as exc:
        raise ValueError(f"Groups.xml is not well-formed: {exc}") from exc
    items: list[PreferenceGroupItem] = []
    for group in root.iter():
        if _local_name(group.tag) != "Group":
            continue
        props = next((c for c in group if _local_name(c.tag) == "Properties"), None)
        if props is None:
            continue
        group_name = str(props.get("groupName") or group.get("name") or "")
        group_sid = local_group_sid(props.get("groupSid") or "") or local_group_sid(group_name)
        members: list[PreferenceMember] = []
        for container in props:
            if _local_name(container.tag) != "Members":
                continue
            for member in container:
                if _local_name(member.tag) != "Member":
                    continue
                sid = str(member.get("sid") or "").strip()
                name = str(member.get("name") or "").strip()
                key = principal_key(sid) if sid else principal_key(name)
                if not key:
                    continue
                members.append(
                    PreferenceMember(
                        key=key, name=name or sid, action=str(member.get("action") or "").upper()
                    )
                )
        items.append(
            PreferenceGroupItem(
                group_sid=group_sid,
                group_name=group_name,
                action=str(props.get("action") or "U").strip().upper()[:1] or "U",
                delete_all_users=_flag(props.get("deleteAllUsers")),
                delete_all_groups=_flag(props.get("deleteAllGroups")),
                members=tuple(members),
                targeted=any(_local_name(c.tag) == "Filters" and len(c) > 0 for c in group),
                disabled=_flag(group.get("disabled")),
            )
        )
    return tuple(items)


def _local_name(tag: Any) -> str:
    text = str(tag or "")
    return text.rsplit("}", 1)[-1]


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class GpoGroupInputs:
    """What one applied GPO says about local groups, for the resolution.

    Attributes:
        gpo_id: The GPO's graph node id.
        label: The GPO's display name.
        template_state: The GptTmpl.inf read (``FILE_*``).
        restricted_members: ``{group_sid: principal keys}`` (``__Members``).
        restricted_memberof: ``{principal_key: group_sids}`` (``__Memberof``).
        preferences_state: The Groups.xml read (``FILE_*``).
        preference_items: The local-group items, file order.
        pending_reason: Why this GPO's applicability is not settled (WMI
            filter, security filtering not read), or ``""``.
    """

    gpo_id: str
    label: str
    template_state: str
    restricted_members: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    restricted_memberof: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    preferences_state: str = FILE_ABSENT
    preference_items: tuple[PreferenceGroupItem, ...] = ()
    pending_reason: str = ""


@dataclass(frozen=True)
class GroupGrant:
    """A principal Group Policy makes a member of one local group."""

    principal: str  # principal_key
    gpos: tuple[str, ...]  # gpo_ids that grant it
    pending_reason: str = ""  # "" when asserted


def _members_for(group_sid: str, mapping: Mapping[str, tuple[str, ...]]) -> tuple[str, ...] | None:
    for key, members in mapping.items():
        if local_group_sid(key) == group_sid:
            return tuple(principal_key(m) for m in members if principal_key(m))
    return None


def resolve_group_grants(
    group_sid: str, ordered: Sequence[GpoGroupInputs]
) -> tuple[GroupGrant, ...]:
    """The principals Group Policy makes members of ``group_sid``.

    Args:
        group_sid: The local group (one of :data:`LOCAL_GROUP_RELATIONS`).
        ordered: The GPOs that apply, LOWEST precedence first (application
            order: the last one wins a replacing setting).

    Returns:
        One :class:`GroupGrant` per principal, sorted by principal key. A grant
        that a not-evaluated element could cancel carries ``pending_reason``.
    """
    grants: dict[str, dict[str, Any]] = {}

    def _grant(principal: str, gpo: GpoGroupInputs, pending: str = "") -> None:
        entry = grants.setdefault(principal, {"gpos": [], "pending": ""})
        if gpo.gpo_id not in entry["gpos"]:
            entry["gpos"].append(gpo.gpo_id)
        reason = pending or gpo.pending_reason
        if reason and not entry["pending"]:
            entry["pending"] = reason

    def _pend_all(reason: str) -> None:
        for entry in grants.values():
            if not entry["pending"]:
                entry["pending"] = reason

    # 1. Restricted Groups __Members: the highest-precedence GPO that sets it wins.
    winner_index = -1
    for index in range(len(ordered) - 1, -1, -1):
        gpo = ordered[index]
        if gpo.template_state == FILE_READ and _members_for(group_sid, gpo.restricted_members) is not None:
            winner_index = index
            break
    # A template above the winner (or anywhere, with no winner) that could not
    # be read may replace the whole list.
    unread_above_winner = any(
        g.template_state == FILE_UNREAD for g in ordered[winner_index + 1 :]
    )
    winner = ordered[winner_index] if winner_index >= 0 else None
    if winner is not None:
        for principal in _members_for(group_sid, winner.restricted_members) or ():
            _grant(principal, winner)

    # 2. Restricted Groups __Memberof: additive from every applied GPO.
    for gpo in ordered:
        if gpo.template_state != FILE_READ:
            continue
        for principal, groups in gpo.restricted_memberof.items():
            if any(local_group_sid(g) == group_sid for g in groups):
                key = principal_key(principal)
                if key:
                    _grant(key, gpo)

    # 3. Preferences, applied in GPO order on top.
    touched_by_preferences = False
    for gpo in ordered:
        if gpo.preferences_state == FILE_UNREAD:
            # A preference we could not read may remove any member.
            touched_by_preferences = True
            _pend_all(PENDING_UNREAD_TEMPLATE)
            continue
        for item in gpo.preference_items:
            if item.disabled or item.group_sid != group_sid:
                continue
            touched_by_preferences = True
            if item.action == "D":
                # Deleting a built-in group fails, but which members survive is not settled.
                _pend_all(PENDING_GROUP_DELETE)
                continue
            clears = item.action == "R" or item.delete_all_users or item.delete_all_groups
            if clears:
                if item.targeted:
                    _pend_all(PENDING_ITEM_TARGETING)
                else:
                    grants.clear()
            for member in item.members:
                if member.action == "REMOVE":
                    if member.key in grants:
                        if item.targeted:
                            grants[member.key]["pending"] = (
                                grants[member.key]["pending"] or PENDING_ITEM_TARGETING
                            )
                        else:
                            grants.pop(member.key)
                elif member.action == "ADD":
                    _grant(
                        member.key, gpo, PENDING_ITEM_TARGETING if item.targeted else ""
                    )

    if winner is not None and touched_by_preferences:
        # Which client-side extension runs last decides the result.
        _pend_all(PENDING_SOURCES_OVERLAP)
    if unread_above_winner:
        _pend_all(PENDING_UNREAD_TEMPLATE)

    return tuple(
        GroupGrant(principal=key, gpos=tuple(entry["gpos"]), pending_reason=entry["pending"])
        for key, entry in sorted(grants.items())
    )


def groups_touched(gpo: GpoGroupInputs) -> set[str]:
    """The access-carrying local groups this GPO's settings mention."""
    touched: set[str] = set()
    for key in gpo.restricted_members:
        sid = local_group_sid(key)
        if sid in LOCAL_GROUP_RELATIONS:
            touched.add(sid)
    for groups in gpo.restricted_memberof.values():
        for group in groups:
            sid = local_group_sid(group)
            if sid in LOCAL_GROUP_RELATIONS:
                touched.add(sid)
    for item in gpo.preference_items:
        if item.group_sid in LOCAL_GROUP_RELATIONS:
            touched.add(item.group_sid)
    return touched


def preference_items_from_bodies(bodies: Iterable[Any]) -> tuple[PreferenceGroupItem, ...]:
    """Read stored preference item dicts back into items."""
    return tuple(
        PreferenceGroupItem.from_dict(body) for body in bodies or () if isinstance(body, Mapping)
    )


__all__ = [
    "ADMINISTRATORS_SID",
    "DISTRIBUTED_COM_USERS_SID",
    "FILE_ABSENT",
    "FILE_READ",
    "FILE_UNREAD",
    "GpoGroupInputs",
    "GroupGrant",
    "LOCAL_GROUP_RELATIONS",
    "PENDING_GROUP_DELETE",
    "PENDING_ITEM_TARGETING",
    "PENDING_SECURITY_FILTER",
    "PENDING_SOURCES_OVERLAP",
    "PENDING_UNREAD_TEMPLATE",
    "PENDING_WMI_FILTER",
    "PreferenceGroupItem",
    "PreferenceMember",
    "REMOTE_DESKTOP_USERS_SID",
    "REMOTE_MANAGEMENT_USERS_SID",
    "groups_touched",
    "local_group_sid",
    "parse_groups_xml",
    "preference_items_from_bodies",
    "principal_key",
    "resolve_group_grants",
]
