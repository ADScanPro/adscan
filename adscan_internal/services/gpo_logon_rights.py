"""Which accounts a Group Policy logon right lets sign in to one computer. Pure logic.

A user right such as "Allow log on through Remote Desktop Services"
(``SeRemoteInteractiveLogonRight``) is assigned in the ``[Privilege Rights]``
section of a GPO's SYSVOL security template (GptTmpl.inf). A user right is NOT
merged across GPOs: the GPO applied last that sets it replaces every earlier
value. So the effective right on a computer is the value of the
highest-precedence GPO that sets it, or the computer's built-in default when no
GPO does. Precedence is the application order of MS-GPOL 3.2.5.1.5, computed
once in :func:`adscan_internal.services.gpo_reach_model.gpo_application_order`.

This module answers with three outcomes and never guesses:

* ``RIGHT_SET``: a GPO that applies decides the right, and nothing that could
  change the answer is unknown;
* ``RIGHT_DEFAULT``: every GPO that could apply was read and none sets it, so
  the computer's documented default holds (the caller supplies it);
* ``RIGHT_UNKNOWN``: something that could change the answer was not observed
  (a template not read, a block-inheritance state not collected that changes the
  winner, a WMI filter ADscan does not evaluate, an AD site link, the order of
  two GPOs on one container), with the reason.

Not evaluated, and stated as such by the callers: GPO security filtering (who
holds "Apply group policy" on the GPO) and the computer's local security policy,
which a GPO overrides but which holds when no GPO sets the right.

Stdlib only, so the graph-build pass and any later reader share it.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

from adscan_internal.services.gpo_reach_model import (
    AppliedGpo,
    GpoLink,
    gpo_application_order,
)

#: "Allow log on through Remote Desktop Services" (lower-cased template key).
REMOTE_INTERACTIVE_LOGON_RIGHT = "seremoteinteractivelogonright"
#: "Deny log on through Remote Desktop Services".
DENY_REMOTE_INTERACTIVE_LOGON_RIGHT = "sedenyremoteinteractivelogonright"

#: The built-in value on a domain controller when no GPO sets the right.
#: Microsoft, "Allow log on through Remote Desktop Services": "Domain Controller
#: Effective Default Settings: Administrators".
DC_DEFAULT_REMOTE_INTERACTIVE: tuple[str, ...] = ("S-1-5-32-544",)

RIGHT_SET = "set"
RIGHT_DEFAULT = "default"
RIGHT_UNKNOWN = "unknown"

#: Why a right could not be settled (the ``reason`` of a ``RIGHT_UNKNOWN``).
REASON_NOT_READ = "templates_not_read"
REASON_TEMPLATE_UNREAD = "template_unread"
REASON_TEMPLATE_MISSING = "template_not_collected"
REASON_WMI_FILTER = "wmi_filter_not_evaluated"
REASON_SITE_LINK = "site_link_not_placed"
REASON_LINK_ORDER = "link_order_not_collected"
REASON_BLOCK_INHERITANCE = "block_inheritance_not_collected"
REASON_UNRESOLVED_NAMES = "principal_names_not_resolved"

#: The most unknown block-inheritance states enumerated before giving up.
_MAX_UNKNOWN_BLOCK_STATES = 6

TEMPLATE_READ = "read"
TEMPLATE_ABSENT = "absent"
TEMPLATE_UNREAD = "unread"


@dataclass(frozen=True)
class GpoTemplateView:
    """The part of one GPO's security template the resolution needs."""

    state: str  # TEMPLATE_READ / TEMPLATE_ABSENT / TEMPLATE_UNREAD
    rights: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class GpoMeta:
    """What the directory says about one GPO beyond its links."""

    label: str
    computer_settings_disabled: bool = False
    wmi_filtered: bool = False


@dataclass(frozen=True)
class RightResolution:
    """The effective value of one user right on one computer."""

    state: str
    entries: tuple[str, ...] = ()
    deciding_gpo: str = ""
    reason: str = ""


def _ancestor_soms(object_dn: str, domain_root_dn: str) -> list[str]:
    object_cf = object_dn.strip().casefold()
    root_cf = domain_root_dn.strip().casefold()
    soms: list[str] = []
    rest = object_cf
    while "," in rest:
        rest = rest.split(",", 1)[1].strip()
        if rest == root_cf:
            soms.append(rest)
            break
        if rest.startswith("ou="):
            soms.append(rest)
    return soms


def _resolve_with_known_blocks(
    *,
    right: str,
    object_dn: str,
    links_by_gpo: dict[str, list[GpoLink]],
    block_states: dict[str, bool],
    domain_root_dn: str,
    templates: dict[str, GpoTemplateView],
    meta: dict[str, GpoMeta],
    default_entries: tuple[str, ...],
) -> RightResolution:
    order = gpo_application_order(
        object_dn=object_dn,
        links_by_gpo=links_by_gpo,
        block_inheritance_by_dn=block_states,
        domain_root_dn=domain_root_dn,
    )

    def _label(gpo_id: str) -> str:
        info = meta.get(gpo_id)
        return info.label if info and info.label else gpo_id

    def _setting(applied: AppliedGpo) -> tuple[str, tuple[str, ...] | None]:
        """``("", value)`` when read, ``(reason, None)`` when it cannot be told."""
        info = meta.get(applied.gpo_id)
        if info is not None and info.computer_settings_disabled:
            return "", None
        template = templates.get(applied.gpo_id)
        if template is None:
            return REASON_TEMPLATE_MISSING, None
        if template.state == TEMPLATE_ABSENT:
            return "", None
        if template.state != TEMPLATE_READ:
            return REASON_TEMPLATE_UNREAD, None
        return "", template.rights.get(right)

    winner: AppliedGpo | None = None
    winner_value: tuple[str, ...] = ()
    for applied in reversed(order.ordered):
        reason, value = _setting(applied)
        if reason:
            return RightResolution(
                state=RIGHT_UNKNOWN, reason=reason, deciding_gpo=_label(applied.gpo_id)
            )
        if value is None:
            continue
        info = meta.get(applied.gpo_id)
        if info is not None and info.wmi_filtered:
            return RightResolution(
                state=RIGHT_UNKNOWN,
                reason=REASON_WMI_FILTER,
                deciding_gpo=_label(applied.gpo_id),
            )
        if applied.link.link_position is None:
            # Two GPOs on the same container that set different values: which
            # one wins is the link order, which this collection did not record.
            for other in order.ordered:
                if (
                    other.gpo_id == applied.gpo_id
                    or other.som_rank != applied.som_rank
                    or other.link.enforced != applied.link.enforced
                ):
                    continue
                other_reason, other_value = _setting(other)
                if other_reason or (
                    other_value is not None and set(other_value) != set(value)
                ):
                    return RightResolution(
                        state=RIGHT_UNKNOWN,
                        reason=REASON_LINK_ORDER,
                        deciding_gpo=_label(applied.gpo_id),
                    )
        winner, winner_value = applied, value
        break

    # A GPO linked to an AD site applies by the computer's subnet, which the
    # directory does not record. A non-enforced one applies before the domain
    # and the OUs, so it only matters when none of them sets the right; an
    # enforced one is never placed with certainty.
    for site in order.site_links:
        if winner is not None and not site.link.enforced:
            continue
        reason, value = _setting(site)
        if reason or value is not None:
            return RightResolution(
                state=RIGHT_UNKNOWN,
                reason=REASON_SITE_LINK,
                deciding_gpo=_label(site.gpo_id),
            )
    if winner is not None:
        return RightResolution(
            state=RIGHT_SET,
            entries=tuple(winner_value),
            deciding_gpo=_label(winner.gpo_id),
        )
    return RightResolution(state=RIGHT_DEFAULT, entries=tuple(default_entries))


def resolve_logon_right(
    *,
    right: str,
    object_dn: str,
    links_by_gpo: dict[str, list[GpoLink]],
    block_inheritance_by_dn: dict[str, bool | None],
    domain_root_dn: str,
    templates: dict[str, GpoTemplateView] | None,
    meta: dict[str, GpoMeta],
    default_entries: tuple[str, ...],
) -> RightResolution:
    """Return the effective value of ``right`` on the computer at ``object_dn``.

    Args:
        right: Lower-cased template key (e.g. :data:`REMOTE_INTERACTIVE_LOGON_RIGHT`).
        object_dn: The computer's distinguished name.
        links_by_gpo: Every GPO's enabled links, by GPO node id.
        block_inheritance_by_dn: Case-folded SOM DN -> blocks inheritance;
            ``None`` (or absent) when its ``gPOptions`` was not collected. Each
            unknown state on the computer's path is tried both ways, and the
            answer stands only when both agree.
        domain_root_dn: The domain object's DN.
        templates: Each GPO's template view, by GPO node id; ``None`` when the
            collection read no template at all.
        meta: Each GPO's label, computer-settings flag and WMI filter flag.
        default_entries: The value when no GPO sets the right.
    """
    if templates is None:
        return RightResolution(state=RIGHT_UNKNOWN, reason=REASON_NOT_READ)
    soms = _ancestor_soms(object_dn, domain_root_dn)
    # A block on the computer's farthest SOM (the domain) changes nothing:
    # nothing on the path sits above it.
    known: dict[str, bool] = {}
    unknown: list[str] = []
    for som in soms[:-1] if soms else []:
        state = block_inheritance_by_dn.get(som)
        if state is None:
            unknown.append(som)
        else:
            known[som] = bool(state)
    if len(unknown) > _MAX_UNKNOWN_BLOCK_STATES:
        return RightResolution(state=RIGHT_UNKNOWN, reason=REASON_BLOCK_INHERITANCE)
    outcomes: list[RightResolution] = []
    for combo in product((False, True), repeat=len(unknown)):
        states = dict(known)
        states.update(zip(unknown, combo))
        outcomes.append(
            _resolve_with_known_blocks(
                right=right,
                object_dn=object_dn,
                links_by_gpo=links_by_gpo,
                block_states=states,
                domain_root_dn=domain_root_dn,
                templates=templates,
                meta=meta,
                default_entries=default_entries,
            )
        )
    first = outcomes[0]
    for other in outcomes[1:]:
        if other.state != first.state or set(other.entries) != set(first.entries):
            if other.state == RIGHT_UNKNOWN:
                return other
            if first.state == RIGHT_UNKNOWN:
                return first
            return RightResolution(
                state=RIGHT_UNKNOWN, reason=REASON_BLOCK_INHERITANCE
            )
    return first


#: Principals every authenticated account holds in its logon token.
_UNIVERSAL_TOKEN_SIDS: frozenset[str] = frozenset({"S-1-1-0", "S-1-5-11"})

ACCESS_ALLOWED = "allowed"
ACCESS_DENIED = "denied"
ACCESS_UNKNOWN = "unknown"


@dataclass(frozen=True)
class LogonVerdict:
    """Whether a principal's token passes one allow right and its deny right."""

    access: str  # ACCESS_ALLOWED / ACCESS_DENIED / ACCESS_UNKNOWN
    reason: str = ""
    deciding_gpo: str = ""
    allow_state: str = ""


def _split_entries(
    entries: tuple[str, ...], resolve_name
) -> tuple[set[str], list[str]]:
    sids: set[str] = set()
    unresolved: list[str] = []
    for entry in entries:
        token = str(entry or "").strip()
        if not token:
            continue
        if token.upper().startswith("S-1-"):
            sids.add(token.upper())
            continue
        resolved = resolve_name(token) if resolve_name else None
        if resolved:
            sids.add(str(resolved).upper())
        else:
            unresolved.append(token)
    return sids, unresolved


def logon_verdict(
    *,
    allow: RightResolution,
    deny: RightResolution,
    token_sids: set[str],
    resolve_name=None,
) -> LogonVerdict:
    """Decide whether a token holding ``token_sids`` may use the logon right.

    The token always carries Everyone and Authenticated Users (an account that
    signs in is authenticated). A name the template wrote instead of a SID is
    resolved through ``resolve_name`` (name -> SID or ``None``); a name that
    stays unresolved makes the verdict unknown only where it could change it.
    """
    token = {sid.upper() for sid in token_sids} | set(_UNIVERSAL_TOKEN_SIDS)
    if allow.state == RIGHT_UNKNOWN:
        return LogonVerdict(
            access=ACCESS_UNKNOWN,
            reason=allow.reason,
            deciding_gpo=allow.deciding_gpo,
            allow_state=allow.state,
        )
    allow_sids, allow_unresolved = _split_entries(allow.entries, resolve_name)
    if not token & allow_sids:
        if allow_unresolved:
            return LogonVerdict(
                access=ACCESS_UNKNOWN,
                reason=REASON_UNRESOLVED_NAMES,
                deciding_gpo=allow.deciding_gpo,
                allow_state=allow.state,
            )
        return LogonVerdict(
            access=ACCESS_DENIED,
            deciding_gpo=allow.deciding_gpo,
            allow_state=allow.state,
        )
    if deny.state == RIGHT_UNKNOWN:
        return LogonVerdict(
            access=ACCESS_UNKNOWN,
            reason=deny.reason,
            deciding_gpo=deny.deciding_gpo,
            allow_state=allow.state,
        )
    deny_sids, deny_unresolved = _split_entries(deny.entries, resolve_name)
    if token & deny_sids:
        return LogonVerdict(
            access=ACCESS_DENIED,
            deciding_gpo=deny.deciding_gpo or allow.deciding_gpo,
            allow_state=allow.state,
        )
    if deny_unresolved:
        return LogonVerdict(
            access=ACCESS_UNKNOWN,
            reason=REASON_UNRESOLVED_NAMES,
            deciding_gpo=deny.deciding_gpo,
            allow_state=allow.state,
        )
    return LogonVerdict(
        access=ACCESS_ALLOWED,
        deciding_gpo=allow.deciding_gpo,
        allow_state=allow.state,
    )


__all__ = (
    "ACCESS_ALLOWED",
    "ACCESS_DENIED",
    "ACCESS_UNKNOWN",
    "DC_DEFAULT_REMOTE_INTERACTIVE",
    "DENY_REMOTE_INTERACTIVE_LOGON_RIGHT",
    "GpoMeta",
    "GpoTemplateView",
    "LogonVerdict",
    "REMOTE_INTERACTIVE_LOGON_RIGHT",
    "RIGHT_DEFAULT",
    "RIGHT_SET",
    "RIGHT_UNKNOWN",
    "RightResolution",
    "logon_verdict",
    "resolve_logon_right",
)
