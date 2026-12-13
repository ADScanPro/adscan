"""The sentence a client reads about access a Group Policy grants on member computers (SSOT).

The graph pass ``graph_build/passes/gpo_local_access.py`` draws ``AdminTo`` /
``CanRDP`` / ``CanPSRemote`` / ``ExecuteDCOM`` from a GPO that makes a principal
a member of a member computer's local group, and records on the edge notes:

* ``source``: ``"derived_gpo_local_access"``;
* ``gpo_labels``: the policies that grant it; ``local_group_sid``: the group;
* on the ONE edge that stands for the computers no route continues from:
  ``scope_node``, ``folded_hosts``, ``scope_total_hosts``, ``scope_where``;
* ``gpo_grant_pending``: why the grant is a lead, when it is.

This module words that once, for the PDF step and the web edge panel.
Import-safe (stdlib and the i18n runtime only), so the web backend reads it too.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

GPO_LOCAL_ACCESS_SOURCE = "derived_gpo_local_access"

#: The local groups by SID, by their built-in English names. Not translated: a
#: group keeps the name a computer gives it, and the scan does not read the
#: computer's language, so the SID's English name is the one stated.
_GROUPS: dict[str, str] = {
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-580": "Remote Management Users",
    "S-1-5-32-562": "Distributed COM Users",
}

_ONE_HOST = gettext_noop(
    "The Group Policy {gpos} makes this account a member of the local {group} group "
    "on this computer."
)
_SCOPE = gettext_noop(
    "The Group Policy {gpos} makes this account a member of the local {group} group "
    "on every computer under {where} ({total}). {folded} of them lead no further and "
    "are counted in this step; any other one appears as its own step."
)
_LEAD = gettext_noop("This step is a lead, not proven: {reason}.")

#: Why a grant is a lead, keyed by the pass's reason code.
_REASONS: dict[str, str] = {
    "item_level_targeting_not_evaluated": gettext_noop(
        "the setting uses item-level targeting, which ADscan does not evaluate"
    ),
    "wmi_filter_not_evaluated": gettext_noop(
        "the policy carries a WMI filter, which ADscan does not evaluate"
    ),
    "security_filtering_not_read": gettext_noop(
        "the security filtering of the policy could not be read"
    ),
    "policy_file_unread": gettext_noop(
        "a policy file that could change this membership could not be read"
    ),
    "restricted_groups_and_preferences_overlap": gettext_noop(
        "Restricted Groups and Group Policy Preferences both set this group, and which "
        "one applies last was not established"
    ),
    "preference_deletes_group": gettext_noop(
        "a Group Policy Preference deletes and recreates this group"
    ),
    "block_inheritance_not_collected": gettext_noop(
        "the inheritance settings of the containers were not collected"
    ),
    "site_link_not_placed": gettext_noop("a policy linked to a site could change it"),
    "logon_right_not_settled": gettext_noop(
        "the sign-in rights of these computers could not be settled"
    ),
}


def gpo_grant_note(notes: Mapping[str, Any] | None) -> str:
    """The client sentence for a Group Policy local-access step, or ``""``."""
    if not isinstance(notes, Mapping) or notes.get("source") != GPO_LOCAL_ACCESS_SOURCE:
        return ""
    labels = [str(label) for label in notes.get("gpo_labels") or () if str(label).strip()]
    gpos = ", ".join(labels)
    sid = str(notes.get("local_group_sid") or "").upper()
    group = _GROUPS.get(sid, sid)
    if notes.get("scope_node"):
        line = gettext(_SCOPE).format(
            gpos=gpos,
            group=group,
            where=str(notes.get("scope_where") or ""),
            total=int(notes.get("scope_total_hosts") or 0),
            folded=int(notes.get("folded_hosts") or 0),
        )
    else:
        line = gettext(_ONE_HOST).format(gpos=gpos, group=group)
    reason_code = str(notes.get("gpo_grant_pending") or "").strip().lower()
    if reason_code:
        reason = _REASONS.get(reason_code) or _REASONS["policy_file_unread"]
        line = f"{line} {gettext(_LEAD).format(reason=gettext(reason))}"
    return line


__all__ = ["GPO_LOCAL_ACCESS_SOURCE", "gpo_grant_note"]
