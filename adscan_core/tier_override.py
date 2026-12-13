"""Client Privilege-Tier override: the ONE guard and the workspace artifact.

A client corrects the Privilege Tier (axis 1, what a principal or asset IS
GRANTED) of a user, group or computer: "this account legitimately administers
that server, it is Tier 1". The correction is a tier, not a finding dismissal:
the finding gate keeps deciding from tiers, and now reads the client's.

Two consumers apply the same rule and must never disagree:

* the web platform, which records the override (Postgres) and overlays it where
  it serves tier data (``adscan_web/backend/app/services/tier_override_*``);
* the engine, which applies it at the one tier-finalisation step of the graph
  (``adscan_internal/services/tier_finalization.py``) so findings, severity,
  ordering, KPIs and the report see it.

So the guard lives here, in the dependency-light layer both can import
(stdlib only: the web backend, the worker and the engine all import it).

The rule (spec ``2026-12-08-client-tier-override-end-to-end``):

* a deterministic Tier 0 verdict (any Tier 0 stamp, or a Tier 0 basis read from
  the directory) is never moved by an override; raising to Tier 0 is allowed;
* a broad or dynamic identity (Everyone, Authenticated Users, Domain Users,
  Domain Computers ...) is never re-tiered: a broad holder is always a finding;
* the guard is evaluated against the ENGINE verdict, never against a tier an
  earlier override wrote (basis :data:`CLIENT_OVERRIDE_BASIS`).

The artifact ``tier_overrides.json`` (workspace root) is the engine input,
written by the platform's worker before a scan. It is a versioned file
(``output_formats.OUTPUT_FORMATS["tier_overrides"]``, schema
``tier_overrides.v1.json``) because an integrator may read or write it too.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

# ── Tier vocabulary (mirror of adscan_internal PrivilegeTier values) ─────────
TIER0_DIRECT = "tier0_direct"
TIER0_ESCALATION_CAPABLE = "tier0_escalation_capable"
TIER1 = "tier1"
TIER2 = "tier2"

#: The two Tier 0 values: the ESAE containment boundary.
TIER0_VALUES = frozenset({TIER0_DIRECT, TIER0_ESCALATION_CAPABLE})

#: Tier values a client may assign.
VALID_OVERRIDE_TIERS = frozenset({TIER0_DIRECT, TIER0_ESCALATION_CAPABLE, TIER1, TIER2})

#: Bases that mark a DETERMINISTIC Tier 0 verdict (mirror of the engine's
#: ``TierBasis.TIER0_GROUP`` / ``TIER0_CONTROL``), plus the confirmed Azure AD
#: Connect sync account. Every other basis is an inference the client may correct.
DETERMINISTIC_TIER0_BASES = frozenset(
    {"tier0_group", "tier0_control", "control_plane_sync_account"}
)

#: The ``privilege_tier_basis`` of a tier the client assigned. Never a
#: deterministic basis: the guard reads the engine verdict behind it.
CLIENT_OVERRIDE_BASIS = "client_override"

#: Node property carrying the override's provenance once applied by the engine:
#: ``{tier, engine_tier, engine_basis, set_by, set_at, reason}``.
OVERRIDE_PROPERTY = "privilege_tier_override"

#: Object classes a client may re-tier.
VALID_OBJECT_TYPES = frozenset({"user", "computer", "group"})

#: The workspace-root file the engine reads.
TIER_OVERRIDES_FILENAME = "tier_overrides.json"

#: Reason codes of a decision (stable tokens; the web maps them to HTTP errors).
REASON_OK = "ok"
REASON_LOCKED_TIER0 = "locked_tier0"
REASON_BROAD_IDENTITY = "broad_identity"
REASON_INVALID_TARGET = "invalid_target"
#: A built-in Tier 0 object (RID 500, krbtgt, Domain/Enterprise/Schema Admins,
#: BUILTIN\Administrators, the Operators groups, DnsAdmins, the domain
#: controllers): identified by SID/RID, never lowered.
REASON_BUILTIN_LOCKED = "builtin_locked"
#: The object holds its tier through a group: it cannot go below that group.
REASON_GROUP_FLOOR = "group_floor"
#: A Tier 0 the object holds by CONTROL (administers or controls a Tier 0 asset).
REASON_CONTROL_LOCKED = "control_locked"

#: Warning tokens of an accepted change (the change goes ahead; the client is told).
WARNING_LOWERED_ADMIN_REPORTED = "lowered_admin_reported"

#: Bases that mean the tier comes from a RIGHT the object holds over a host or a
#: Tier 0 object (mirror of the engine's ``TierBasis`` values). A Tier 0 obtained
#: this way is never lowered; a Tier 1 may be, with a warning.
CONTROL_BASES = frozenset({"tier0_control", "admin_grant", "admin_grant_group"})

_TIER_RANK = {TIER2: 0, TIER1: 1, TIER0_ESCALATION_CAPABLE: 2, TIER0_DIRECT: 3}
_TIER_SHORT = {
    TIER0_DIRECT: "Tier 0",
    TIER0_ESCALATION_CAPABLE: "Tier 0",
    TIER1: "Tier 1",
    TIER2: "Tier 2",
}

# ── Broad / dynamic identities ───────────────────────────────────────────────
#: Exact SIDs of the broad and dynamic populations. A domain-relative one
#: (Domain Users 513, Domain Guests 514, Domain Computers 515) is matched by RID.
_BROAD_EXACT_SIDS = frozenset(
    {
        "S-1-1-0",  # Everyone
        "S-1-5-7",  # Anonymous Logon
        "S-1-5-2",  # Network
        "S-1-5-4",  # Interactive
        "S-1-5-11",  # Authenticated Users
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-32-546",  # BUILTIN\Guests
        "S-1-5-32-554",  # Pre-Windows 2000 Compatible Access
    }
)
_BROAD_DOMAIN_RIDS = ("-513", "-514", "-515")
#: Names, for an object that arrives without a SID (lower-case, no domain).
_BROAD_NAMES = frozenset(
    {
        "everyone",
        "anonymous logon",
        "network",
        "interactive",
        "authenticated users",
        "users",
        "guests",
        "domain users",
        "domain guests",
        "domain computers",
        "pre-windows 2000 compatible access",
    }
)


def _name_key(name: Optional[str]) -> str:
    """Lower-case name with any ``@domain`` / ``DOMAIN\\`` qualifier and ``$`` removed."""
    value = str(name or "").strip().lower()
    if "\\" in value:
        value = value.rsplit("\\", 1)[1]
    if "@" in value:
        value = value.split("@", 1)[0]
    return value.rstrip("$").strip()


def is_broad_identity(sid: Optional[str] = None, name: Optional[str] = None) -> bool:
    """Whether a principal is a broad or dynamic population (never re-tierable).

    Everyone, Authenticated Users, BUILTIN\\Users / Guests, Domain Users /
    Guests / Computers, Anonymous, Network, Interactive, Pre-Windows 2000
    Compatible Access. Decided by SID first; the name is a fallback for an
    object recorded without one.
    """
    s = str(sid or "").strip().upper()
    if s:
        if s in _BROAD_EXACT_SIDS:
            return True
        if s.startswith("S-1-5-21-") and s.endswith(_BROAD_DOMAIN_RIDS):
            return True
    return _name_key(name) in _BROAD_NAMES


# ── Built-in Tier 0 objects ──────────────────────────────────────────────────
_BUILTIN_EXACT_SIDS = frozenset(
    {
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-32-548",  # Account Operators
        "S-1-5-32-549",  # Server Operators
        "S-1-5-32-550",  # Print Operators
        "S-1-5-32-551",  # Backup Operators
    }
)
#: Domain-relative RIDs: Administrator, krbtgt, Domain Admins, Domain Controllers,
#: Schema Admins, Enterprise Admins, Read-only Domain Controllers.
_BUILTIN_DOMAIN_RIDS = ("-500", "-502", "-512", "-516", "-518", "-519", "-521")
#: DnsAdmins has no fixed RID (it is created per domain), so it is matched by name.
_BUILTIN_NAME_ALWAYS = frozenset({"dnsadmins"})
#: Names, for an object that arrives without a SID (lower-case, no domain).
_BUILTIN_NAMES = frozenset(
    {
        "administrator",
        "krbtgt",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "administrators",
        "account operators",
        "server operators",
        "print operators",
        "backup operators",
        "domain controllers",
        "read-only domain controllers",
    }
)


def is_builtin_tier0(
    sid: Optional[str] = None,
    name: Optional[str] = None,
    *,
    domain_controller: bool = False,
) -> bool:
    """Whether an object is a built-in Tier 0 object whose tier is never lowered.

    Decided by SID/RID; the name is used only when no SID is known (and always for
    DnsAdmins, which has no fixed RID). A domain controller computer is built-in
    by role (``domain_controller``).
    """
    if domain_controller:
        return True
    key = _name_key(name)
    if key in _BUILTIN_NAME_ALWAYS:
        return True
    s = str(sid or "").strip().upper()
    if s:
        if s in _BUILTIN_EXACT_SIDS:
            return True
        return s.startswith("S-1-5-21-") and s.endswith(_BUILTIN_DOMAIN_RIDS)
    return key in _BUILTIN_NAMES


# ── The guard ────────────────────────────────────────────────────────────────
def normalize_tier(value: Optional[str]) -> Optional[str]:
    """Return the canonical lower-cased tier value, or ``None`` when absent."""
    v = str(value or "").strip().lower()
    return v or None


def is_deterministic_tier0(
    engine_tier: Optional[str], engine_basis: Optional[str] = None
) -> bool:
    """Whether an ENGINE verdict is a deterministic (locked) Tier 0.

    True for any Tier 0 value (the engine has no inferred path to Tier 0), or a
    deterministic Tier 0 basis. A tier the client assigned
    (:data:`CLIENT_OVERRIDE_BASIS`) is never deterministic: callers pass the
    engine verdict behind it (:func:`engine_verdict`).
    """
    basis = str(engine_basis or "").strip().lower()
    if basis == CLIENT_OVERRIDE_BASIS:
        return False
    if normalize_tier(engine_tier) in TIER0_VALUES:
        return True
    return basis in DETERMINISTIC_TIER0_BASES


def is_overridable(engine_tier: Optional[str], engine_basis: Optional[str] = None) -> bool:
    """Whether an object's engine verdict may be overridden at all."""
    return not is_deterministic_tier0(engine_tier, engine_basis)


@dataclass(frozen=True)
class TierChangeWarning:
    """A consequence of an ACCEPTED change the client is told about."""

    #: One of the ``WARNING_*`` tokens.
    code: str
    #: Client-safe explanation (English).
    message: str


@dataclass(frozen=True)
class TierChangeEffect:
    """What a change to a GROUP does to its members (nested), before confirming."""

    #: The tier the group is set to.
    tier: str
    #: Members whose tier rises to at least ``tier``.
    raised: int = 0
    #: Members whose tier falls (no higher tier from another path).
    lowered: int = 0
    #: Members that keep a higher tier through another path.
    kept: int = 0
    #: Client-safe one-line summary (English), "" when nothing changes.
    message: str = ""


@dataclass(frozen=True)
class OverrideDecision:
    """The outcome of evaluating a requested override against the engine verdict."""

    allowed: bool
    #: One of the ``REASON_*`` tokens.
    reason_code: str
    #: Client-safe explanation (English).
    message: str
    #: Consequences of an accepted change.
    warnings: tuple[TierChangeWarning, ...] = ()
    #: For a group: the effect on its members.
    effect: Optional[TierChangeEffect] = None


@dataclass(frozen=True)
class TierGroupFloor:
    """The highest tier an object holds through a group it belongs to (nested)."""

    #: The group that confers it (display name).
    group_name: str
    #: That group's EFFECTIVE tier (a client override on the group included).
    tier: str


@dataclass(frozen=True)
class TierMember:
    """One (nested) member of a group, as the effect of a group change needs it."""

    name: str
    #: The member's current tier (``None`` = Tier 2).
    tier: Optional[str]
    #: The highest tier the member holds WITHOUT this group (its own verdict and
    #: every other group it belongs to); ``None`` = Tier 2.
    floor_without_group: Optional[str] = None
    #: Only accounts are counted in the effect ("this makes N accounts Tier 0").
    is_account: bool = True


@dataclass(frozen=True)
class TierSubject:
    """Everything the guard needs to know about the object a client re-tiers."""

    object_type: str
    name: str
    #: The ENGINE verdict (never a tier an override wrote, see :func:`engine_verdict`).
    engine_tier: Optional[str]
    engine_basis: Optional[str] = None
    sid: str = ""
    #: A domain controller computer (built-in by role).
    domain_controller: bool = False
    #: The highest-tier group the object belongs to, if it confers any tier.
    group_floor: Optional[TierGroupFloor] = None
    #: For a group: its members, nested (users, computers, groups).
    members: tuple[TierMember, ...] = ()
    #: The caller's own broad-identity verdict (OR-ed with :func:`is_broad_identity`).
    broad_identity: bool = False


_LOCKED_MESSAGE = (
    "This is a Tier 0 verdict read directly from your directory (a Domain "
    "Controller, membership of a control-plane group, or control over a Tier 0 "
    "asset). Tier 0 is a containment boundary and cannot be changed by an "
    "override."
)
_BROAD_MESSAGE = (
    "This is a broad identity that every account or computer of the domain "
    "belongs to (such as Everyone, Authenticated Users or Domain Users). A right "
    "it holds is held by the whole domain, so its tier cannot be re-assigned."
)
_INVALID_MESSAGE = (
    "The requested tier is not a valid Privilege Tier. Choose Tier 0, Tier 1 or Tier 2."
)


_BUILTIN_MESSAGE = (
    "This is a built-in Tier 0 object of Active Directory (such as the "
    "Administrator account, krbtgt, Domain Admins, an Operators group or a domain "
    "controller). Its tier is set by the directory and cannot be lowered."
)
_CONTROL_MESSAGE = (
    "This object is Tier 0 because it administers or controls a Tier 0 asset. "
    "Remove that access in your directory to change its tier; an override cannot "
    "lower it."
)
_GROUP_FLOOR_MESSAGE = (
    "This {kind} is {tier} through its membership of {group}. To change its tier, "
    "remove it from that group."
)
_LOWERED_ADMIN_WARNING = (
    "This object administers servers of a higher tier. Once lowered, its "
    "administrative access to those servers will be reported as escalations."
)


def tier_rank(tier: Optional[str]) -> int:
    """Rank of a tier value (Tier 2 = 0 ... Tier 0 direct = 3; unknown = Tier 2)."""
    return _TIER_RANK.get(normalize_tier(tier) or TIER2, 0)


def _engine_rank(engine_tier: Optional[str], engine_basis: Optional[str]) -> int:
    """Rank of an engine verdict; a Tier 0 basis with no tier value ranks as Tier 0."""
    rank = tier_rank(engine_tier)
    if is_deterministic_tier0(engine_tier, engine_basis):
        rank = max(rank, _TIER_RANK[TIER0_ESCALATION_CAPABLE])
    return rank


def _higher(a: Optional[str], b: Optional[str]) -> Optional[str]:
    return a if tier_rank(a) >= tier_rank(b) else b


def _count_phrase(count: int) -> str:
    return "1 account" if count == 1 else f"{count} accounts"


def group_change_effect(
    members: Iterable[TierMember], requested_tier: str
) -> TierChangeEffect:
    """The effect of setting a group to ``requested_tier`` on its (nested) members.

    Raising a group raises every member to at least that tier. Lowering it lowers
    only the members whose tier came from this group: a member that holds a higher
    tier through another path keeps it.
    """
    req = normalize_tier(requested_tier) or TIER2
    raised = lowered = kept = 0
    for member in members:
        if not member.is_account:
            continue
        current = tier_rank(member.tier)
        new = tier_rank(_higher(req, member.floor_without_group))
        if new > current:
            raised += 1
        elif new < current:
            if tier_rank(member.floor_without_group) > tier_rank(req):
                kept += 1
            lowered += 1
    label = _TIER_SHORT.get(req, "Tier 2")
    parts: list[str] = []
    if raised:
        parts.append(f"This makes {_count_phrase(raised)} {label}.")
    if lowered:
        parts.append(f"This lowers {_count_phrase(lowered)}.")
    return TierChangeEffect(req, raised, lowered, kept, " ".join(parts))


def evaluate_change(subject: TierSubject, requested_tier: Optional[str]) -> OverrideDecision:
    """Decide whether the client may set ``requested_tier`` on ``subject``.

    The ONE guard of a client tier change, shared by the web platform, the engine
    and the ``tier`` command. In order:

    1. the requested tier must be valid;
    2. a broad or dynamic identity is never re-tiered, in either direction;
    3. a built-in Tier 0 object (by SID/RID) is never lowered;
    4. a Tier 0 held by control (administers a Tier 0 asset) is never lowered;
    5. an object never goes below the tier of a group it belongs to (nested);
    6. any other deterministic Tier 0 is never lowered.

    Raising is always allowed (except a broad identity). Lowering a Tier 1 held by
    administering Tier 1 servers is allowed, with a warning. A group change carries
    its effect on the members.
    """
    req = normalize_tier(requested_tier)
    if req not in VALID_OVERRIDE_TIERS:
        return OverrideDecision(False, REASON_INVALID_TARGET, _INVALID_MESSAGE)
    if subject.broad_identity or is_broad_identity(subject.sid, subject.name):
        return OverrideDecision(False, REASON_BROAD_IDENTITY, _BROAD_MESSAGE)
    engine_tier = normalize_tier(subject.engine_tier)
    basis = str(subject.engine_basis or "").strip().lower()
    if basis == CLIENT_OVERRIDE_BASIS:
        basis = ""
    lowering = tier_rank(req) < _engine_rank(engine_tier, basis)
    if lowering and is_builtin_tier0(
        subject.sid, subject.name, domain_controller=subject.domain_controller
    ):
        return OverrideDecision(False, REASON_BUILTIN_LOCKED, _BUILTIN_MESSAGE)
    if lowering and engine_tier in TIER0_VALUES and basis in CONTROL_BASES:
        return OverrideDecision(False, REASON_CONTROL_LOCKED, _CONTROL_MESSAGE)
    floor = subject.group_floor
    if floor is not None and tier_rank(req) < tier_rank(floor.tier):
        message = _GROUP_FLOOR_MESSAGE.format(
            kind="group" if str(subject.object_type).lower() == "group" else "account",
            tier=_TIER_SHORT.get(normalize_tier(floor.tier) or TIER2, "Tier 2"),
            group=floor.group_name or "a group",
        )
        return OverrideDecision(False, REASON_GROUP_FLOOR, message)
    if lowering and is_deterministic_tier0(engine_tier, basis):
        return OverrideDecision(False, REASON_LOCKED_TIER0, _LOCKED_MESSAGE)
    warnings: list[TierChangeWarning] = []
    if lowering and basis in CONTROL_BASES:
        warnings.append(
            TierChangeWarning(WARNING_LOWERED_ADMIN_REPORTED, _LOWERED_ADMIN_WARNING)
        )
    effect = None
    if str(subject.object_type or "").strip().lower() == "group" and subject.members:
        effect = group_change_effect(subject.members, req)
    return OverrideDecision(True, REASON_OK, "Override accepted.", tuple(warnings), effect)


def override_applies(
    engine_tier: Optional[str],
    engine_basis: Optional[str],
    override_tier: Optional[str],
) -> bool:
    """Whether a recorded override is honoured at read time.

    It is, unless it would LOWER a deterministic Tier 0 verdict (a Tier 0 stamp that
    appeared after the override was recorded wins). The read-time re-check of every
    surface (engine, web register, attack-graph projection) goes through here.
    """
    override = normalize_tier(override_tier)
    if override is None:
        return False
    if is_deterministic_tier0(engine_tier, engine_basis):
        return tier_rank(override) >= _engine_rank(engine_tier, engine_basis)
    return True


_TIERS_LOW_TO_HIGH = (TIER2, TIER1, TIER0_ESCALATION_CAPABLE, TIER0_DIRECT)


def change_lock(subject: TierSubject) -> Optional[OverrideDecision]:
    """Why the client may not LOWER ``subject`` at all, or ``None`` when it may.

    The refusal of the guard for the lowest tier below the object's own, so the
    control can be disabled with the reason shown. A broad identity is locked in
    both directions; any other lock only stops lowering (raising stays possible).
    """
    if subject.broad_identity or is_broad_identity(subject.sid, subject.name):
        return OverrideDecision(False, REASON_BROAD_IDENTITY, _BROAD_MESSAGE)
    current = _engine_rank(subject.engine_tier, subject.engine_basis)
    if subject.group_floor is not None:
        current = max(current, tier_rank(subject.group_floor.tier))
    if current == 0:
        return None
    probe = evaluate_change(subject, _TIERS_LOW_TO_HIGH[current - 1])
    return None if probe.allowed else probe


def lowest_allowed_tier(subject: TierSubject) -> Optional[str]:
    """The lowest tier the client may set on ``subject`` (``None``: no change allowed)."""
    for tier in _TIERS_LOW_TO_HIGH:
        if evaluate_change(subject, tier).allowed:
            return tier
    return None


def evaluate_override(
    engine_tier: Optional[str],
    engine_basis: Optional[str],
    requested_tier: Optional[str],
    *,
    broad_identity: bool = False,
) -> OverrideDecision:
    """Decide whether the client may set ``requested_tier`` on an object.

    Args:
        engine_tier: The ENGINE verdict (never a tier an override wrote).
        engine_basis: The engine's ``privilege_tier_basis``.
        requested_tier: The tier the client asks for.
        broad_identity: The object is a broad or dynamic identity
            (:func:`is_broad_identity`, or the engine's own predicate).
    """
    req = normalize_tier(requested_tier)
    if req not in VALID_OVERRIDE_TIERS:
        return OverrideDecision(False, REASON_INVALID_TARGET, _INVALID_MESSAGE)
    if broad_identity:
        return OverrideDecision(False, REASON_BROAD_IDENTITY, _BROAD_MESSAGE)
    if is_deterministic_tier0(engine_tier, engine_basis) and tier_rank(req) < _engine_rank(
        engine_tier, engine_basis
    ):
        return OverrideDecision(False, REASON_LOCKED_TIER0, _LOCKED_MESSAGE)
    return OverrideDecision(True, REASON_OK, "Override accepted.")


def effective_badge_value(tier: Optional[str]) -> Optional[str]:
    """Map a tier value to the badge convention (Tier 2 / unknown => ``None``)."""
    value = normalize_tier(tier)
    if value in TIER0_VALUES or value == TIER1:
        return value
    return None


def resolve_effective_tier(
    engine_tier: Optional[str],
    engine_basis: Optional[str],
    override_tier: Optional[str],
) -> Optional[str]:
    """The FINAL badge tier after the override overlay (``None`` = Tier 2).

    The override wins unless it would LOWER a deterministic Tier 0, so a Tier 0
    stamp that appears after an override was recorded still wins; raising (for
    instance an escalation-capable Tier 0 to direct) is honoured.
    """
    override = normalize_tier(override_tier)
    if override is None:
        return effective_badge_value(engine_tier)
    if not override_applies(engine_tier, engine_basis, override):
        return effective_badge_value(engine_tier)
    return effective_badge_value(override)


def engine_verdict(node_or_props: Any) -> tuple[Optional[str], Optional[str]]:
    """``(tier, basis)`` the ENGINE assigned to a graph node, behind any override.

    A node the engine applied an override to carries the engine verdict in
    :data:`OVERRIDE_PROPERTY`; every other node carries it as its own
    ``privilege_tier`` / ``privilege_tier_basis``. Accepts a node (properties
    nested) or a properties mapping.
    """
    if not isinstance(node_or_props, Mapping):
        return None, None
    props = node_or_props.get("properties")
    props = props if isinstance(props, Mapping) else node_or_props
    applied = props.get(OVERRIDE_PROPERTY)
    if isinstance(applied, Mapping):
        return (
            normalize_tier(applied.get("engine_tier")),
            normalize_tier(applied.get("engine_basis")),
        )
    tier = props.get("privilege_tier") or node_or_props.get("privilege_tier")
    basis = props.get("privilege_tier_basis") or node_or_props.get("privilege_tier_basis")
    return normalize_tier(tier if isinstance(tier, str) else None), normalize_tier(
        basis if isinstance(basis, str) else None
    )


# ── The artifact ─────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class TierOverrideRecord:
    """One client override as the engine reads it."""

    object_type: str
    domain: str
    name: str
    tier: str
    object_sid: str = ""
    reason: str = ""
    set_by: str = ""
    set_at: str = ""

    def to_json(self) -> dict[str, Any]:
        """The record as written in ``tier_overrides.json``."""
        out: dict[str, Any] = {
            "object_type": self.object_type,
            "domain": self.domain,
            "name": self.name,
            "tier": self.tier,
        }
        for key in ("object_sid", "reason", "set_by", "set_at"):
            value = getattr(self, key)
            if value:
                out[key] = value
        return out


def _record_from_json(raw: Any) -> Optional[TierOverrideRecord]:
    if not isinstance(raw, Mapping):
        return None
    otype = str(raw.get("object_type") or "").strip().lower()
    domain = str(raw.get("domain") or "").strip().lower()
    name = str(raw.get("name") or "").strip()
    tier = normalize_tier(raw.get("tier"))
    if otype not in VALID_OBJECT_TYPES or not name or tier is None:
        return None
    return TierOverrideRecord(
        object_type=otype,
        domain=domain,
        name=name,
        tier=tier,
        object_sid=str(raw.get("object_sid") or "").strip().upper(),
        reason=str(raw.get("reason") or "").strip(),
        set_by=str(raw.get("set_by") or "").strip(),
        set_at=str(raw.get("set_at") or "").strip(),
    )


@dataclass(frozen=True)
class TierOverrideSet:
    """The client overrides of one workspace, indexed for node lookup."""

    records: tuple[TierOverrideRecord, ...] = ()
    _by_sid: Mapping[str, TierOverrideRecord] = field(default_factory=dict, compare=False)
    _by_key: Mapping[tuple[str, str, str], TierOverrideRecord] = field(
        default_factory=dict, compare=False
    )

    @classmethod
    def of(cls, records: Iterable[TierOverrideRecord]) -> "TierOverrideSet":
        """Build the set; a later record for the same object replaces an earlier one."""
        ordered: dict[tuple[str, str, str], TierOverrideRecord] = {}
        for record in records:
            ordered[(record.object_type, record.domain, _name_key(record.name))] = record
        by_sid = {r.object_sid: r for r in ordered.values() if r.object_sid}
        return cls(tuple(ordered.values()), by_sid, dict(ordered))

    def __bool__(self) -> bool:
        return bool(self.records)

    def lookup(
        self,
        *,
        object_type: str,
        sid: Optional[str],
        domain: Optional[str],
        names: Iterable[Optional[str]],
    ) -> Optional[TierOverrideRecord]:
        """The override for an object: by SID first, else by (type, domain, name)."""
        if not self.records:
            return None
        s = str(sid or "").strip().upper()
        if s and s in self._by_sid:
            return self._by_sid[s]
        otype = str(object_type or "").strip().lower()
        dom = str(domain or "").strip().lower()
        for name in names:
            key = _name_key(name)
            if dom and key.endswith("." + dom):
                key = key[: -len(dom) - 1]
            if not key:
                continue
            hit = self._by_key.get((otype, dom, key))
            if hit is not None:
                return hit
        return None

    def digest(self) -> str:
        """Stable digest of the set ("" when empty), for the build fingerprint."""
        if not self.records:
            return ""
        doc = sorted(
            (json.dumps(r.to_json(), sort_keys=True) for r in self.records)
        )
        return hashlib.sha256("\n".join(doc).encode("utf-8")).hexdigest()


EMPTY_TIER_OVERRIDES = TierOverrideSet()


def tier_overrides_path(workspace_dir: str | os.PathLike[str]) -> str:
    """``<workspace>/tier_overrides.json``."""
    return os.path.join(os.fspath(workspace_dir), TIER_OVERRIDES_FILENAME)


def parse_tier_overrides(document: Any) -> TierOverrideSet:
    """The override set of a parsed ``tier_overrides.json`` (empty when unreadable).

    A file of a major this build does not read is ignored as a whole; a record
    that is not a valid override is skipped.
    """
    from adscan_core.engagement.output_formats import (  # noqa: PLC0415
        SCHEMA_VERSION_KEY,
        is_readable_marker,
    )

    if not isinstance(document, Mapping):
        return EMPTY_TIER_OVERRIDES
    if not is_readable_marker("tier_overrides", document.get(SCHEMA_VERSION_KEY)):
        return EMPTY_TIER_OVERRIDES
    raw = document.get("overrides")
    if not isinstance(raw, list):
        return EMPTY_TIER_OVERRIDES
    records = [r for r in (_record_from_json(item) for item in raw) if r is not None]
    return TierOverrideSet.of(records)


def load_tier_overrides(workspace_dir: str | os.PathLike[str] | None) -> TierOverrideSet:
    """Read ``<workspace>/tier_overrides.json``; empty when absent or unreadable."""
    if not workspace_dir:
        return EMPTY_TIER_OVERRIDES
    path = tier_overrides_path(workspace_dir)
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return EMPTY_TIER_OVERRIDES
    return parse_tier_overrides(document)


def tier_overrides_document(
    records: Iterable[TierOverrideRecord], *, generated_at: str | None = None
) -> dict[str, Any]:
    """The ``tier_overrides.json`` document for ``records`` (the one writer's shape)."""
    from adscan_core.engagement.output_formats import (  # noqa: PLC0415
        SCHEMA_VERSION_KEY,
        output_marker,
    )

    return {
        SCHEMA_VERSION_KEY: output_marker("tier_overrides"),
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "overrides": [r.to_json() for r in TierOverrideSet.of(records).records],
    }


def write_tier_overrides(
    workspace_dir: str | os.PathLike[str], records: Iterable[TierOverrideRecord]
) -> Optional[str]:
    """Write (atomically) or remove ``tier_overrides.json``; returns the path written.

    No record removes the file, so a workspace without overrides carries none.
    """
    path = tier_overrides_path(workspace_dir)
    records = list(records)
    if not records:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return None
    document = tier_overrides_document(records)
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tier_overrides.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return path


__all__ = (
    "CLIENT_OVERRIDE_BASIS",
    "CONTROL_BASES",
    "REASON_BUILTIN_LOCKED",
    "REASON_CONTROL_LOCKED",
    "REASON_GROUP_FLOOR",
    "TierChangeEffect",
    "TierChangeWarning",
    "TierGroupFloor",
    "TierMember",
    "TierSubject",
    "WARNING_LOWERED_ADMIN_REPORTED",
    "change_lock",
    "evaluate_change",
    "lowest_allowed_tier",
    "override_applies",
    "group_change_effect",
    "is_builtin_tier0",
    "tier_rank",
    "DETERMINISTIC_TIER0_BASES",
    "EMPTY_TIER_OVERRIDES",
    "OVERRIDE_PROPERTY",
    "OverrideDecision",
    "REASON_BROAD_IDENTITY",
    "REASON_INVALID_TARGET",
    "REASON_LOCKED_TIER0",
    "REASON_OK",
    "TIER0_DIRECT",
    "TIER0_ESCALATION_CAPABLE",
    "TIER0_VALUES",
    "TIER1",
    "TIER2",
    "TIER_OVERRIDES_FILENAME",
    "TierOverrideRecord",
    "TierOverrideSet",
    "VALID_OBJECT_TYPES",
    "VALID_OVERRIDE_TIERS",
    "effective_badge_value",
    "engine_verdict",
    "evaluate_override",
    "is_broad_identity",
    "is_deterministic_tier0",
    "is_overridable",
    "load_tier_overrides",
    "normalize_tier",
    "parse_tier_overrides",
    "resolve_effective_tier",
    "tier_overrides_document",
    "tier_overrides_path",
    "write_tier_overrides",
)
