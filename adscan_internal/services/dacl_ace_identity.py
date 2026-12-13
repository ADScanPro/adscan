"""The exact identity of an access control entry, and the rules that keep a revert exact.

ADscan adds access control entries to a client's directory (a full-control
entry on a user, group or computer, an inheritable one on an OU, the two
replication rights on the domain object, the enrolment right on a template).
Undoing that must remove the entry ADscan added and NOTHING the client owned.
Two defects came from matching by "the trustee holds this right" instead of by
the entry itself:

* the revert removed every entry of the trustee carrying the right, so an
  equivalent entry the trustee already held before the step went with it (the
  client's own configuration destroyed by the cleanup);
* the confirming re-read failed whenever the trustee kept ANY entry on the
  object, so a correct revert was reported as not confirmed.

This module is the single source of truth for both halves:

* :class:`AceIdentity` names one explicit entry exactly: trustee SID, entry
  type, access mask, inheritance flags, object type and inherited object type.
  It is what the change ledger records (``added_aces``, ``pre_trustee_aces``).
* :func:`remove_one_each` removes ONE explicit occurrence per recorded identity,
  so a duplicate the client holds survives even if the directory kept both.
* :func:`exact_removal_confirmed` is the re-read rule: each added identity is no
  more present than before the step, and every entry the trustee held before
  the step is still there.
* :func:`plan_grant` decides which wanted entries are already effective (a
  no-op, never recorded) and which must be appended.

Pure logic over duck-typed winacl ACE objects (``Sid``, ``AceType``, ``Mask``,
``AceFlags``, ``ObjectType``, ``InheritedObjectType``); the ACE builders import
winacl lazily.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

#: AceFlags bits that are part of an entry's identity (OBJECT_INHERIT,
#: CONTAINER_INHERIT, NO_PROPAGATE_INHERIT, INHERIT_ONLY).
_IDENTITY_FLAG_MASK = 0x0F
CONTAINER_INHERIT_ACE = 0x02
INHERIT_ONLY_ACE = 0x08
#: A copy the domain controller propagated from a parent: never ADscan's to add,
#: match or remove on this object.
INHERITED_ACE = 0x10

ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05

#: The expanded directory full-control mask (``ADS_ACCESS_MASK.GENERIC_ALL``).
GENERIC_ALL_MASK = 0x000F01FF
CONTROL_ACCESS_MASK = 0x00000100

#: DS-Replication-Get-Changes and DS-Replication-Get-Changes-All.
REPLICATION_RIGHT_GUIDS: tuple[str, ...] = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
)
#: Certificate-Enrollment extended right.
ENROLL_RIGHT_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"

RIGHT_GENERIC_ALL = "genericAll"
RIGHT_GENERIC_ALL_INHERITED = "genericAllInherited"
RIGHT_DCSYNC = "dcsync"
RIGHT_ENROLL = "enroll"


def _int(value: Any) -> int:
    if value is None:
        return 0
    inner = getattr(value, "value", value)
    try:
        return int(inner)
    except (TypeError, ValueError):
        return 0


def _guid(value: Any) -> str:
    text = str(value or "").strip().lower()
    return "" if text in {"", "none"} else text


@dataclass(frozen=True, order=True)
class AceIdentity:
    """One explicit access control entry, named exactly.

    Attributes:
        trustee_sid: The trustee's SID, upper-cased.
        ace_type: The ACE type byte (0x00 allowed, 0x05 allowed-object, ...).
        mask: The access mask.
        ace_flags: The inheritance flags (``AceFlags & 0x0F``).
        object_type: The object type GUID, lower-cased, or ``""``.
        inherited_object_type: The inherited object type GUID, or ``""``.
    """

    trustee_sid: str
    ace_type: int
    mask: int
    ace_flags: int = 0
    object_type: str = ""
    inherited_object_type: str = ""

    def to_record(self) -> dict[str, Any]:
        """JSON-safe form, as the change ledger stores it."""
        return {
            "trustee_sid": self.trustee_sid,
            "ace_type": self.ace_type,
            "mask": self.mask,
            "ace_flags": self.ace_flags,
            "object_type": self.object_type,
            "inherited_object_type": self.inherited_object_type,
        }

    @classmethod
    def from_record(cls, data: Any) -> "AceIdentity | None":
        """Rebuild from :meth:`to_record`; ``None`` for anything malformed."""
        if not isinstance(data, Mapping):
            return None
        sid = str(data.get("trustee_sid") or "").strip().upper()
        if not sid.startswith("S-1-"):
            return None
        try:
            return cls(
                trustee_sid=sid,
                ace_type=int(data.get("ace_type", 0)),
                mask=int(data.get("mask", 0)),
                ace_flags=int(data.get("ace_flags", 0)) & _IDENTITY_FLAG_MASK,
                object_type=_guid(data.get("object_type")),
                inherited_object_type=_guid(data.get("inherited_object_type")),
            )
        except (TypeError, ValueError):
            return None


def is_inherited(ace: Any) -> bool:
    """Whether ``ace`` is a copy propagated from a parent object."""
    return bool(_int(getattr(ace, "AceFlags", 0)) & INHERITED_ACE)


def ace_identity(ace: Any) -> AceIdentity | None:
    """The identity of one parsed or built ACE (``None`` when it names no SID)."""
    sid = str(getattr(ace, "Sid", "") or "").strip().upper()
    if not sid:
        return None
    return AceIdentity(
        trustee_sid=sid,
        ace_type=_int(getattr(ace, "AceType", 0)),
        mask=_int(getattr(ace, "Mask", 0)),
        ace_flags=_int(getattr(ace, "AceFlags", 0)) & _IDENTITY_FLAG_MASK,
        object_type=_guid(getattr(ace, "ObjectType", None)),
        inherited_object_type=_guid(getattr(ace, "InheritedObjectType", None)),
    )


def explicit_trustee_aces(aces: Iterable[Any], trustee_sid: str) -> list[AceIdentity]:
    """The trustee's explicit (non-inherited) entries, in DACL order."""
    wanted = str(trustee_sid or "").strip().upper()
    out: list[AceIdentity] = []
    for ace in aces or ():
        if is_inherited(ace):
            continue
        ident = ace_identity(ace)
        if ident is not None and ident.trustee_sid == wanted:
            out.append(ident)
    return out


def identities_from_records(records: Any) -> list[AceIdentity]:
    """Parse a ledger list of identity records, dropping malformed ones."""
    if not isinstance(records, (list, tuple)):
        return []
    out = []
    for rec in records:
        ident = AceIdentity.from_record(rec)
        if ident is not None:
            out.append(ident)
    return out


def records_from_identities(identities: Iterable[AceIdentity]) -> list[dict[str, Any]]:
    """The JSON-safe ledger form of ``identities``."""
    return [ident.to_record() for ident in identities]


# ── what each right writes, and when it is already effective ─────────────────


def wanted_identities(right_name: str, trustee_sid: str) -> list[AceIdentity]:
    """The exact entries ADscan writes for ``right_name`` (one per entry).

    ``genericAll`` is one allowed entry with the full-control mask and no
    inheritance; ``genericAllInherited`` the same with CONTAINER_INHERIT (an OU's
    children inherit it); ``dcsync`` the two replication extended rights;
    ``enroll`` the Certificate-Enrollment extended right. Also the legacy
    reading of a ledger record written before entries were recorded exactly.
    """
    sid = str(trustee_sid or "").strip().upper()
    if not sid:
        return []
    right = str(right_name or "").strip()
    lowered = right.lower()
    if lowered == RIGHT_DCSYNC.lower():
        return [
            AceIdentity(sid, ACCESS_ALLOWED_OBJECT_ACE_TYPE, CONTROL_ACCESS_MASK, 0, guid)
            for guid in REPLICATION_RIGHT_GUIDS
        ]
    if lowered == RIGHT_ENROLL.lower():
        return [
            AceIdentity(
                sid, ACCESS_ALLOWED_OBJECT_ACE_TYPE, CONTROL_ACCESS_MASK, 0, ENROLL_RIGHT_GUID
            )
        ]
    if lowered == RIGHT_GENERIC_ALL_INHERITED.lower():
        return [AceIdentity(sid, ACCESS_ALLOWED_ACE_TYPE, GENERIC_ALL_MASK, CONTAINER_INHERIT_ACE)]
    return [AceIdentity(sid, ACCESS_ALLOWED_ACE_TYPE, GENERIC_ALL_MASK, 0)]


def _grants(ace: Any, wanted: AceIdentity) -> bool:
    """Whether ``ace`` already confers what ``wanted`` would add on this object.

    Effective-right semantics, so ADscan never writes a right the trustee
    already has: same trustee, an allowed entry that applies to this object
    (not inherit-only), and a mask containing the wanted one. An extended right
    is held by an allowed-object entry for that GUID, or by a plain allowed entry
    carrying CONTROL_ACCESS (all extended rights). An inheritable entry is only
    satisfied by one that also propagates (CONTAINER_INHERIT), explicit or
    inherited, since an inherited inheritable copy propagates too.
    """
    ident = ace_identity(ace)
    if ident is None or ident.trustee_sid != wanted.trustee_sid:
        return False
    flags = _int(getattr(ace, "AceFlags", 0))
    if flags & INHERIT_ONLY_ACE:
        return False
    if wanted.ace_flags & CONTAINER_INHERIT_ACE and not flags & CONTAINER_INHERIT_ACE:
        return False
    if (ident.mask & wanted.mask) != wanted.mask:
        return False
    if ident.inherited_object_type:
        return False
    if wanted.object_type:
        if ident.ace_type == ACCESS_ALLOWED_ACE_TYPE:
            return True
        return ident.ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE and (
            ident.object_type in {"", wanted.object_type}
        )
    return ident.ace_type == ACCESS_ALLOWED_ACE_TYPE


@dataclass(frozen=True)
class GrantPlan:
    """Which wanted entries to append, and what the trustee held before.

    Attributes:
        to_add: The identities to append (already effective ones left out).
        pre_trustee_aces: The trustee's explicit entries before the write.
    """

    to_add: tuple[AceIdentity, ...]
    pre_trustee_aces: tuple[AceIdentity, ...]

    @property
    def changes(self) -> bool:
        return bool(self.to_add)


def plan_grant(aces: Sequence[Any], wanted: Iterable[AceIdentity]) -> GrantPlan:
    """Decide the append set for ``wanted`` against the current DACL entries."""
    wanted_list = list(wanted)
    sid = wanted_list[0].trustee_sid if wanted_list else ""
    to_add = tuple(w for w in wanted_list if not any(_grants(ace, w) for ace in aces))
    return GrantPlan(to_add=to_add, pre_trustee_aces=tuple(explicit_trustee_aces(aces, sid)))


def build_ace(identity: AceIdentity) -> Any:
    """A winacl ACE object for ``identity`` (allowed or allowed-object)."""
    from winacl.dtyp.ace import (  # noqa: PLC0415
        ACCESS_ALLOWED_ACE,
        ACCESS_ALLOWED_OBJECT_ACE,
        ACE_OBJECT_PRESENCE,
    )
    from winacl.dtyp.guid import GUID  # noqa: PLC0415
    from winacl.dtyp.sid import SID  # noqa: PLC0415

    if identity.ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE:
        ace = ACCESS_ALLOWED_OBJECT_ACE()
        ace.AceFlags = identity.ace_flags
        ace.Mask = identity.mask
        presence = ACE_OBJECT_PRESENCE.NONE
        if identity.object_type:
            ace.ObjectType = GUID.from_string(identity.object_type)
            presence |= ACE_OBJECT_PRESENCE.ACE_OBJECT_TYPE_PRESENT
        if identity.inherited_object_type:
            ace.InheritedObjectType = GUID.from_string(identity.inherited_object_type)
            presence |= ACE_OBJECT_PRESENCE.ACE_INHERITED_OBJECT_TYPE_PRESENT
        ace.Flags = presence
        ace.Sid = SID.from_string(identity.trustee_sid)
        return ace
    if identity.ace_type != ACCESS_ALLOWED_ACE_TYPE:
        raise ValueError(f"unsupported ACE type {identity.ace_type:#x}")
    ace = ACCESS_ALLOWED_ACE()
    ace.AceFlags = identity.ace_flags
    ace.Mask = identity.mask
    ace.Sid = SID.from_string(identity.trustee_sid)
    return ace


# ── the revert and its confirming re-read ────────────────────────────────────


def remove_one_each(
    aces: Sequence[Any], identities: Iterable[AceIdentity]
) -> tuple[list[Any], list[AceIdentity]]:
    """Remove ONE explicit occurrence per identity; return (new aces, removed).

    Inherited copies are never touched. Removing one occurrence (the last one,
    which is where ADscan appended it) means an identical entry the client held
    survives even when the directory kept both.
    """
    remaining = list(aces)
    removed: list[AceIdentity] = []
    for ident in identities:
        for index in range(len(remaining) - 1, -1, -1):
            ace = remaining[index]
            if is_inherited(ace):
                continue
            if ace_identity(ace) == ident:
                del remaining[index]
                removed.append(ident)
                break
    return remaining, removed


def exact_removal_confirmed(
    aces: Sequence[Any],
    *,
    added: Sequence[AceIdentity],
    pre_trustee_aces: Sequence[AceIdentity] | None,
) -> bool:
    """The re-read rule after a revert.

    Confirmed when each identity ADscan added is no more present than it was
    before the step, and, when the pre-step entries are known, every explicit
    entry the trustee held before the step is still present. Other entries the
    trustee holds do not fail it: they are the client's.
    """
    if not added:
        return False
    sid = added[0].trustee_sid
    current = Counter(explicit_trustee_aces(aces, sid))
    before = Counter(pre_trustee_aces or ())
    for ident in set(added):
        if current[ident] > before[ident]:
            return False
    if pre_trustee_aces is not None:
        for ident, count in before.items():
            if current[ident] < count:
                return False
    return True


def subtract_identities(
    pre: Iterable[AceIdentity], pending: Iterable[AceIdentity]
) -> list[AceIdentity]:
    """``pre`` minus the entries another pending ADscan change added (multiset)."""
    remaining = Counter(pending)
    out: list[AceIdentity] = []
    for ident in pre:
        if remaining[ident] > 0:
            remaining[ident] -= 1
            continue
        out.append(ident)
    return out


__all__ = [
    "ACCESS_ALLOWED_ACE_TYPE",
    "ACCESS_ALLOWED_OBJECT_ACE_TYPE",
    "AceIdentity",
    "CONTAINER_INHERIT_ACE",
    "ENROLL_RIGHT_GUID",
    "GENERIC_ALL_MASK",
    "GrantPlan",
    "INHERITED_ACE",
    "REPLICATION_RIGHT_GUIDS",
    "RIGHT_DCSYNC",
    "RIGHT_ENROLL",
    "RIGHT_GENERIC_ALL",
    "RIGHT_GENERIC_ALL_INHERITED",
    "ace_identity",
    "build_ace",
    "exact_removal_confirmed",
    "explicit_trustee_aces",
    "identities_from_records",
    "is_inherited",
    "plan_grant",
    "records_from_identities",
    "remove_one_each",
    "subtract_identities",
    "wanted_identities",
]
