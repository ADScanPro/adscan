"""The sentence a client reads about the sign-in right behind a remote-session step (SSOT).

A Remote Desktop step onto a domain controller needs two things: membership of a
group the controller accepts, and the "Allow log on through Remote Desktop
Services" user right the controller's Group Policy assigns. The graph pass
(``graph_build/passes/builtin_remote_access.py``) settles the second from the
policy files it read and records the verdict on the edge notes:

* ``logon_right``: ``"allowed"`` or ``"unknown"`` (a denied right removes the edge,
  so it never reaches a surface);
* ``logon_right_reason``: why it could not be settled (``"unknown"`` only);
* ``logon_right_gpo``: the policy that decides it, when one does.

This module words that verdict once, for the PDF step and the web edge panel.
Import-safe (stdlib and the i18n runtime only), so the web backend reads it too.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

#: Edge ``notes`` keys written by the graph pass.
LOGON_RIGHT_NOTE = "logon_right"
LOGON_RIGHT_REASON_NOTE = "logon_right_reason"
LOGON_RIGHT_GPO_NOTE = "logon_right_gpo"

_ALLOWED = gettext_noop(
    "ADscan read the Remote Desktop sign-in right of this domain controller, and it "
    "allows this account."
)
_ALLOWED_BY_GPO = gettext_noop(
    "ADscan read the Remote Desktop sign-in right of this domain controller. The Group "
    "Policy {gpo} grants it to this account."
)
_UNKNOWN = gettext_noop(
    "This step is a lead, not a proven session: ADscan could not settle whether this "
    "domain controller lets the account sign in through Remote Desktop, because {reason}."
)

#: Why the right could not be settled, keyed by the pass's reason code.
_REASONS: dict[str, str] = {
    "templates_not_read": gettext_noop("the policy files were not read in this scan"),
    "not_read": gettext_noop("the policy files were not read in this scan"),
    "template_unread": gettext_noop("a policy file that could decide it could not be read"),
    "template_not_collected": gettext_noop(
        "a policy file that could decide it was not collected"
    ),
    "wmi_filter_not_evaluated": gettext_noop(
        "the deciding policy carries a WMI filter, which ADscan does not evaluate"
    ),
    "site_link_not_placed": gettext_noop("a policy linked to a site could decide it"),
    "link_order_not_collected": gettext_noop(
        "the order of the policy links was not collected"
    ),
    "block_inheritance_not_collected": gettext_noop(
        "the inheritance settings of the containers were not collected"
    ),
    "principal_names_not_resolved": gettext_noop(
        "the policy names accounts ADscan could not resolve"
    ),
}


def logon_right_note(notes: Mapping[str, Any] | None) -> str:
    """The client sentence for a step's recorded logon-right verdict, or ``""``.

    Args:
        notes: The step's edge notes (or the step details that carry them).

    Returns:
        The sentence in the active report language, or ``""`` when the step
        carries no verdict.
    """
    if not isinstance(notes, Mapping):
        return ""
    state = str(notes.get(LOGON_RIGHT_NOTE) or "").strip().lower()
    gpo = str(notes.get(LOGON_RIGHT_GPO_NOTE) or "").strip()
    if state == "allowed":
        if gpo:
            return gettext(_ALLOWED_BY_GPO).format(gpo=gpo)
        return gettext(_ALLOWED)
    if state == "unknown":
        reason_code = str(notes.get(LOGON_RIGHT_REASON_NOTE) or "").strip().lower()
        reason = _REASONS.get(reason_code) or _REASONS["templates_not_read"]
        return gettext(_UNKNOWN).format(reason=gettext(reason))
    return ""


__all__ = [
    "LOGON_RIGHT_GPO_NOTE",
    "LOGON_RIGHT_NOTE",
    "LOGON_RIGHT_REASON_NOTE",
    "logon_right_note",
]
