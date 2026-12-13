"""Severity instances for information read without a credential.

A guest SMB session or an anonymous (null) session controls nothing: it is
graded by WHAT it disclosed, never by a tier jump and never by the route the
information later enables (founder rule, 2026-12-08). This module is the one
place the unauthenticated probe and enrichment seams build those instances, so
the finding they stamp carries the same row shape the engine's step instances
carry (``instance_severity_facts.severity_instances_for_edges``).

A secret found in what was read is its own finding (GPP passwords, a password in
a share or a description) and is never folded in here.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from adscan_core.severity_model.facts import InstanceFacts
from adscan_core.severity_model.tables import (
    DISCLOSURE_TECHNIQUES,
    Evidence,
    Jump,
    Reach,
)
from adscan_core.severity_model.vector import encode

#: Guest session whose shares were readable on a member server.
GUEST_SHARE_READ = "guestshareread"
#: Guest session whose shares were readable on a domain controller (SYSVOL and
#: NETLOGON: logon scripts and Group Policy files of the whole domain).
GUEST_SHARE_READ_DC = "guestsharereaddc"
#: Guest session that listed the domain's accounts by RID cycling.
GUEST_RID_CYCLING = "guestridcycling"
#: Null session that read the accounts and their descriptions over MS-SAMR.
NULL_SESSION_SAMR = "nullsessionsamr"
#: Null session the host accepted, through which no account was disclosed.
NULL_SESSION_EMPTY = "nullsessionempty"
#: Directory read over an anonymous LDAP bind.
LDAP_ANONYMOUS_READ = "ldapanonymousread"


def disclosure_instance_row(technique: str, *, accounts_listed: int = 0) -> dict[str, Any]:
    """One ``severity_instances`` row for an unauthenticated disclosure.

    Args:
        technique: A key of :data:`~adscan_core.severity_model.tables.DISCLOSURE_TECHNIQUES`.
        accounts_listed: How many accounts the session disclosed (evidence only;
            the grade does not scale with it).

    Raises:
        KeyError: ``technique`` is not a disclosure technique.
    """
    if technique not in DISCLOSURE_TECHNIQUES:
        raise KeyError(technique)
    vector = encode(
        InstanceFacts(
            technique=technique,
            jump=Jump.DISCLOSURE,
            reach=Reach.UNAUTH,
            evidence=Evidence.PROVEN,
        )
    )
    return {
        "vector": vector,
        "from": "",
        "to": "",
        "relation": technique,
        "reach_n": 0,
        "reach_population": 0,
        "reachers": [],
        "reachers_overflow": 0,
        "unauthenticated": True,
        "symbolic": False,
        "routes_to_domain": 0,
        "accounts_listed": max(0, int(accounts_listed)),
    }


def guest_session_instance_rows(
    *, rid_cycling_accounts: int, on_domain_controller: bool = False
) -> list[dict[str, Any]]:
    """The instances of the ``smb_guest_shares`` finding.

    The share read is always one, graded by WHERE it was read: on a domain
    controller (Medium) or on a member server only (Low). The account list is a
    second instance when RID cycling over the guest session returned accounts,
    so the finding takes the worse of the two only when it was observed.
    """
    share_read = GUEST_SHARE_READ_DC if on_domain_controller else GUEST_SHARE_READ
    rows = [disclosure_instance_row(share_read)]
    if rid_cycling_accounts > 0:
        rows.append(disclosure_instance_row(GUEST_RID_CYCLING, accounts_listed=rid_cycling_accounts))
    return rows


def null_session_instance_rows(*, samr_accounts: int) -> list[dict[str, Any]]:
    """The instances of the ``smb_null_domain`` finding.

    An account list when SAMR returned accounts (Medium); otherwise the session
    was accepted and disclosed nothing through it (Low), never graded above the
    session that listed accounts.
    """
    if samr_accounts <= 0:
        return [disclosure_instance_row(NULL_SESSION_EMPTY)]
    return [disclosure_instance_row(NULL_SESSION_SAMR, accounts_listed=samr_accounts)]


def ldap_anonymous_instance_rows() -> list[dict[str, Any]]:
    """The instance of the ``ldap_anonymous`` finding: the directory read anonymously."""
    return [disclosure_instance_row(LDAP_ANONYMOUS_READ)]


def recorded_disclosure_instance_rows(key: str, details: Any) -> list[dict[str, Any]]:
    """The instances a disclosure finding recorded before it carried any.

    A record written by an older engine names what the session disclosed in its
    details but carries no ``severity_instances``. Where that record says enough
    to tell the instance, it is graded like a new one, so an older workspace
    never grades the same disclosure higher than a new scan (fifth review: an
    older empty null session stood at Medium 69 above an account list at 55).
    Where it does not (a guest session, which never recorded the host role), no
    instance is derived and the disclosure cap alone applies.
    """
    if not isinstance(details, Mapping) or details.get("severity_instances"):
        return []
    if key == "smb_null_domain":
        count = details.get("samr_users_enumerated")
        if isinstance(count, bool) or not isinstance(count, int):
            return []
        return null_session_instance_rows(samr_accounts=count)
    if key == "ldap_anonymous":
        return ldap_anonymous_instance_rows()
    return []


__all__ = [
    "GUEST_RID_CYCLING",
    "GUEST_SHARE_READ",
    "GUEST_SHARE_READ_DC",
    "LDAP_ANONYMOUS_READ",
    "NULL_SESSION_EMPTY",
    "NULL_SESSION_SAMR",
    "disclosure_instance_row",
    "guest_session_instance_rows",
    "ldap_anonymous_instance_rows",
    "null_session_instance_rows",
    "recorded_disclosure_instance_rows",
]
