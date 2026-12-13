"""NTFS-aware effective-access verification for SMB share-access edges.

The share collector reads SHARE-level ACLs (and, on a fallback, the NTFS
folder-root SD). A share-level grant is necessary but NOT sufficient for real
access: the effective access of a principal is the *intersection* of the
share permissions and the NTFS folder permissions. A share ACL that grants
``Change`` on a folder whose NTFS DACL denies write yields read-only effective
access — emitting a ``WriteShare`` edge from the share ACL alone is a false
positive.

This module isolates the pure-logic decisions so they are unit-testable
without touching the live SMB/winacl path:

* :func:`decide_verification_tier` — given which SDs were readable and whether
  per-principal evaluation was possible, return the verification tier.
* :func:`build_sid_group_closure` — conservative transitive expansion of a
  principal's group SIDs from the collector's ``MemberOf`` edges. Group
  expansion is the bug-prone part: when the closure cannot be computed
  confidently the caller must NOT upgrade the tier to ``ntfs_computed``.
* :func:`effective_mask_has_read` / :func:`effective_mask_has_write` —
  classify an effective file-access mask.
* :func:`hunt_gate_decision` — the share-hunting READ-gate decision: should a
  share be offered for credential hunting, and should it be deprioritized as
  NTFS-unverified.
* :func:`resolve_share_access` — the single source of truth for "is this
  share genuinely accessible to THIS principal, and what real ACL entries
  prove it". Computes the EFFECTIVE (share ∩ NTFS) grant whenever both SDs
  are readable; never reports accessible from the share-level ACL alone or
  from an unconfirmed MaximalAccess probe mask.

The actual winacl ``EvaluateSidAgainstDescriptor`` intersection lives in
:func:`compute_effective_file_mask`, which is a thin wrapper over the offline
evaluator already vendored at
``vendor/aiosmb/aiosmb/commons/utils/faccess.py``. It is import-guarded so the
pure-logic helpers above remain importable in environments without winacl.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional

from adscan_core.reporting.share_access_mask import (  # noqa: F401  (re-exported)
    effective_mask_has_read,
    effective_mask_has_write,
    effective_mask_relations,
    mask_to_access_label,
)
from adscan_core.reporting.well_known_principals import (
    credential_less_readset_sids,
    is_domain_guest_account_sid,
)
from adscan_internal.services.collector.share_collector import parse_sd_aces

# ---------------------------------------------------------------------------
# Verification tiers (metadata tag on the share-access edge — never an edge
# kind, never collapsed into severity).
# ---------------------------------------------------------------------------

# The tokens are defined once in the client-copy SSOT (dependency-light, also read
# by the web backend); imported here so the collector can never stamp a token the
# copy layer does not word.
#
# * ``ntfs_computed``   — effective access computed by intersecting share SD ∩
#   NTFS folder-root SD per principal. High value but APPROXIMATE (group
#   expansion).
# * ``share_acl_only``  — only the share-level ACL was read (NTFS SD unreadable or
#   per-principal evaluation not possible). A real lead, NTFS-unverified.
# * ``folder_acl_only`` — only the root folder's NTFS DACL was read (SRVSVC level
#   502 refused without local admin). A real lead, share permissions unread: the
#   reverse of ``share_acl_only``, so it is never worded "share-level".
# * ``self_mxac``       — effective access observed against the operator's OWN
#   live token via MaximalAccess (``query_effective_root_access``).
from adscan_core.reporting.share_credential_verification import (
    VERIFICATION_FOLDER_ACL_ONLY,
    VERIFICATION_NTFS_COMPUTED,
    VERIFICATION_SELF_MXAC,
    VERIFICATION_SHARE_ACL_ONLY,
)

#: Default tag for back-compat when nothing else applies.
DEFAULT_VERIFICATION = VERIFICATION_SHARE_ACL_ONLY


def is_everyone_sid(sid: str) -> bool:
    """True for Everyone / World (S-1-1-0)."""
    return (sid or "").strip().upper() == "S-1-1-0"


def is_authenticated_users_sid(sid: str) -> bool:
    """True for Authenticated Users (S-1-5-11) or Domain Users (RID 513).

    Domain Users is included because, like Authenticated Users, its
    membership is implicit (the OS-computed primary group) rather than a
    confident, enumerable closure — see the module docstring on
    :func:`build_sid_group_closure`.
    """
    s = (sid or "").strip().upper()
    return s == "S-1-5-11" or s.endswith("-513")


def is_users_sid(sid: str) -> bool:
    """True for BUILTIN\\Users (S-1-5-32-545)."""
    return (sid or "").strip().upper() == "S-1-5-32-545"


def is_broad_auth_sid(sid: str) -> bool:
    """True for Authenticated Users / Everyone / Users / Domain Users (RID 513).

    The UNION of :func:`is_everyone_sid`, :func:`is_authenticated_users_sid`
    and :func:`is_users_sid` — kept, byte-identical to before the split, for
    the existing authenticated-broad-source callers (the MxAc trigger in
    ``share_collector.py`` and the self_mxac tag in ``host_collector.py``).
    Those callers ask "does this share/edge grant a broad AUTHENTICATED
    population?" — a different question from
    :func:`filter_readset_to_token`'s "can a CREDENTIAL-LESS token use this
    grant?" (Authenticated Users / BUILTIN\\Users answer the first question
    True and the second False). Do not change what this returns.
    """
    return is_everyone_sid(sid) or is_authenticated_users_sid(sid) or is_users_sid(sid)


def filter_readset_to_token(
    read_set: Iterable[Mapping[str, object]],
    reached_via: str,
    everyone_includes_anonymous: bool = False,
) -> list[Mapping[str, object]]:
    """Drop read-set entries a credential-less (guest/null) token cannot use.

    A read-set record (``{"sid", "label", ...}``, the mxac/read-set SSOT
    shape — see ``affected_assets_struct.py``) authorizes a real domain
    principal or a broad AUTHENTICATED population. Neither is provable for a
    guest/null-session foothold: the token that session actually carries only
    holds the fixed well-known set from
    :func:`~adscan_core.reporting.well_known_principals.credential_less_readset_sids`
    (plus, for a guest token, the domain Guest account itself, matched
    separately since it is domain-specific). Crucially, an entry that is
    Authenticated-Users-only (S-1-5-11) is DROPPED — it does not authorize a
    credential-less read even though it authorizes nearly every real user.

    Args:
        read_set: The measured read-set records, each carrying at least a
            ``"sid"`` key.
        reached_via: ``"guest_session"`` or ``"null_session"`` — which
            credential-less token reached this read-set. An unrecognized
            value drops every entry (fail-closed).
        everyone_includes_anonymous: Passed through to
            :func:`~adscan_core.reporting.well_known_principals.credential_less_readset_sids`
            — whether the DC's anonymous-Everyone policy applies.

    Returns:
        The subset of ``read_set`` entries whose SID the token can actually
        use, in original order, with every field preserved.
    """
    allowed = credential_less_readset_sids(reached_via, everyone_includes_anonymous)
    is_guest = reached_via == "guest_session"
    kept: list[Mapping[str, object]] = []
    for entry in read_set:
        sid = str(entry.get("sid") or "").strip().upper()
        if sid in allowed:
            kept.append(entry)
        elif is_guest and is_domain_guest_account_sid(sid):
            kept.append(entry)
    return kept


def decide_verification_tier(
    *,
    share_sd_readable: bool,
    ntfs_sd_readable: bool,
    per_principal_eval_possible: bool,
) -> str:
    """Return the verification tier for a share-access edge.

    The tier is purely a function of *what evidence we have*, decided BEFORE
    any winacl evaluation runs:

    * ``ntfs_computed`` — requires BOTH the share SD and the NTFS folder-root
      SD readable, AND that per-principal evaluation was possible (the
      principal's group closure could be expanded confidently).
    * ``share_acl_only`` — the share-level ACL was read and the intersection
      was not possible (NTFS SD unreadable or the closure not confident).
    * ``folder_acl_only`` — only the root folder's NTFS DACL was read; the
      share's own permissions were not (level 502 refused). The lead was built
      from the folder layer, so it must never read "share-level".

    Args:
        share_sd_readable: The share-level security descriptor was parsed.
        ntfs_sd_readable: The NTFS folder-root security descriptor was parsed.
        per_principal_eval_possible: The principal's SID group closure could be
            expanded confidently (see :func:`build_sid_group_closure`).

    Returns:
        One of :data:`VERIFICATION_NTFS_COMPUTED`,
        :data:`VERIFICATION_SHARE_ACL_ONLY` or
        :data:`VERIFICATION_FOLDER_ACL_ONLY`.
    """
    if share_sd_readable and ntfs_sd_readable and per_principal_eval_possible:
        return VERIFICATION_NTFS_COMPUTED
    if not share_sd_readable and ntfs_sd_readable:
        return VERIFICATION_FOLDER_ACL_ONLY
    return VERIFICATION_SHARE_ACL_ONLY


class ClosureBuildStopped(Exception):
    """:func:`build_sid_group_closure` gave up because ``should_stop`` said so."""


#: SIDs expanded between two calls to ``should_stop``.
_CLOSURE_STOP_CHECK_EVERY = 1024


def build_sid_group_closure(
    member_of_edges: Iterable[tuple[str, str]],
    *,
    max_depth: int = 16,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, frozenset[str]]:
    """Build per-SID transitive group membership closures from MemberOf edges.

    Each edge is ``(member_sid, group_sid)`` meaning *member is a member of
    group*. The closure of a SID is the set of all group SIDs it transitively
    belongs to (NOT including the SID itself).

    Conservative by construction:

    * Cycle-safe — a visited set prevents infinite loops on circular
      memberships (rare but possible across forests).
    * Depth-capped — pathological chains beyond ``max_depth`` stop expanding;
      such a SID is still returned but its closure may be partial. Callers use
      :func:`is_closure_confident` to decide whether to trust it.

    Args:
        member_of_edges: Iterable of ``(member_sid, group_sid)`` upper-cased
            SID pairs. Non-string / empty entries are skipped.
        max_depth: Maximum transitive expansion depth (defense against
            pathological membership graphs at enterprise scale).
        should_stop: Asked every few thousand SIDs (a memory guard's
            ``over_line``). The closure of a large, densely nested directory
            holds every principal's whole group set, so it can outgrow the
            memory the run has; a ``True`` abandons it.

    Raises:
        ClosureBuildStopped: ``should_stop`` returned ``True``. Nothing partial
            is returned.

    Returns:
        Mapping of ``member_sid -> frozenset(group_sids)``. SIDs that appear
        only as a group (never as a member) are absent.
    """
    direct: dict[str, set[str]] = {}
    for edge in member_of_edges:
        try:
            member, group = edge
        except (TypeError, ValueError):
            continue
        m = str(member or "").strip().upper()
        g = str(group or "").strip().upper()
        if not m or not g or m == g:
            continue
        direct.setdefault(m, set()).add(g)

    closure: dict[str, frozenset[str]] = {}
    for index, sid in enumerate(direct):
        if (
            should_stop is not None
            and index % _CLOSURE_STOP_CHECK_EVERY == 0
            and should_stop()
        ):
            raise ClosureBuildStopped
        seen: set[str] = set()
        stack: list[tuple[str, int]] = [(sid, 0)]
        while stack:
            current, depth = stack.pop()
            if depth >= max_depth:
                continue
            for grp in direct.get(current, ()):  # pylint: disable=consider-using-dict-items
                if grp in seen:
                    continue
                seen.add(grp)
                stack.append((grp, depth + 1))
        # Exclude the seed SID from its own closure even when a membership
        # cycle (A -> B -> A) would otherwise reintroduce it. The principal's
        # own SID is matched separately by the winacl evaluator.
        seen.discard(sid)
        closure[sid] = frozenset(seen)
    return closure


def is_closure_confident(
    sid: str,
    closure: Mapping[str, frozenset[str]],
    *,
    principal_kind: str | None = None,
) -> bool:
    """Return True when the principal's group closure can be trusted for NTFS eval.

    Conservative rule — be cautious and refuse to upgrade the tier when
    uncertain:

    * A principal that appears in ``closure`` (it has at least one resolved
      MemberOf edge) is confident — the membership data covers it.
    * A principal absent from ``closure`` is only confident when it is a kind
      that legitimately has no group memberships in our collected data and we
      can evaluate it against just its own SID plus the well-known
      ``Everyone`` / ``Authenticated Users`` groups injected by the evaluator.
      We treat Users and Computers as evaluable-with-empty-closure (their own
      SID still matches direct ACEs); Groups absent from the closure are
      treated as NOT confident because a group with no resolved parent edges
      may simply be missing membership data.

    Args:
        sid: The principal SID (upper-cased).
        closure: Output of :func:`build_sid_group_closure`.
        principal_kind: ``"User"`` / ``"Group"`` / ``"Computer"`` when known.

    Returns:
        True when per-principal NTFS evaluation may upgrade the tier.
    """
    sid_u = str(sid or "").strip().upper()
    if not sid_u:
        return False
    if sid_u in closure:
        return True
    kind = str(principal_kind or "").strip().lower()
    # Groups with no resolved parent edges: membership data may be missing —
    # refuse to upgrade rather than risk a wrong effective mask.
    if kind == "group":
        return False
    # Users / Computers (or unknown) can be evaluated against their own SID
    # plus the well-known populations every signed-in account carries
    # (principal_access_token).
    return True


def principal_is_per_principal_evaluable(
    sid: str,
    closure: Mapping[str, frozenset[str]],
    *,
    principal_kind: str | None = None,
) -> bool:
    """Return True when a principal's effective access is computable per-principal.

    "Evaluable per-principal" means the winacl intersection
    (:func:`compute_effective_file_masks`) can be trusted for this SID — the
    precondition for upgrading a (both-DACLs-readable) edge to
    :data:`VERIFICATION_NTFS_COMPUTED`.

    Two independent reasons a principal qualifies:

    * **A broad authentication SID** (Authenticated Users / Everyone / Users /
      Domain Users — :func:`is_broad_auth_sid`) appears **literally** in the
      DACL. Its OWN grant is therefore evaluable directly from the ACE, with no
      need to enumerate its (uncountable, OS-computed) membership — no confident
      group closure is required. This is the decisive correction for the
      privileged-MxAc contamination: a broad SID must be graded from its literal
      DACL ACE (``ntfs_computed`` when both layers are readable), NEVER routed to
      the per-caller MxAc fallback, whose whole-token mask over-reports under a
      privileged refresh (a Domain Admin's Full Control attributed to
      Authenticated Users). See CLAUDE.md "Who can ACCESS a share".
    * **Any other principal** is evaluable only when its group closure is
      confident (:func:`is_closure_confident`), because its effective access
      depends on groups it belongs to, which the closure must cover.

    Args:
        sid: The principal SID (upper-cased).
        closure: Output of :func:`build_sid_group_closure`.
        principal_kind: ``"User"`` / ``"Group"`` / ``"Computer"`` when known.

    Returns:
        True when per-principal NTFS evaluation may upgrade the tier.
    """
    if is_broad_auth_sid(sid):
        return True
    return is_closure_confident(sid, closure, principal_kind=principal_kind)


def hunt_gate_decision(
    *,
    verification: str,
    has_effective_read: bool,
) -> tuple[bool, bool]:
    """Decide whether a share should be offered for credential hunting.

    Hunting needs effective READ. The gate:

    * No effective read at all → not offered (``allowed=False``).
    * Effective read AND ``ntfs_computed`` → offered, not deprioritized.
    * Effective read but only ``share_acl_only`` (or ``self_mxac`` is fully
      trusted) → offered but deprioritized/flagged as NTFS-unverified so the
      operator knows the read is share-ACL-only, not NTFS-confirmed.

    Args:
        verification: One of the ``VERIFICATION_*`` tiers.
        has_effective_read: Whether the share's effective access includes read.

    Returns:
        ``(allowed, deprioritized)``. ``allowed`` gates whether the share is
        offered at all; ``deprioritized`` flags NTFS-unverified leads.
    """
    if not has_effective_read:
        return (False, False)
    tier = str(verification or DEFAULT_VERIFICATION)
    if tier in (VERIFICATION_NTFS_COMPUTED, VERIFICATION_SELF_MXAC):
        return (True, False)
    return (True, True)


#: Well-known SIDs the access token of a principal implies by construction.
_SID_EVERYONE = "S-1-1-0"
_SID_ANONYMOUS = "S-1-5-7"
_SID_AUTHENTICATED_USERS = "S-1-5-11"
_SID_BUILTIN_USERS = "S-1-5-32-545"
_SID_BUILTIN_GUESTS = "S-1-5-32-546"
_AUTHENTICATED_TOKEN = frozenset(
    {_SID_EVERYONE, _SID_AUTHENTICATED_USERS, _SID_BUILTIN_USERS}
)


def _implied_token_sids(sid: str) -> frozenset[str]:
    """Well-known groups EVERY member of ``sid`` carries in its logon token.

    The grant a principal "has" on a DACL is what holds for each of its members,
    so its evaluation token is its own SID, its group closure and only the
    well-known populations all of its members belong to:

    * Everyone and Anonymous imply nothing: a grant to Authenticated Users does
      NOT reach every member of Everyone (anonymous and guest sessions are not
      authenticated users), so Everyone must never be credited with it.
    * Guests (and Domain Guests) imply only Everyone.
    * Authenticated Users and BUILTIN\\Users imply Everyone, Authenticated Users
      and BUILTIN\\Users (Authenticated Users is a default member of Users).
    * Any other principal (a user, a computer, a concrete group) signs in with a
      credential, so it carries Everyone, Authenticated Users and Users.

    This replaces the evaluator's fixed injection of Everyone, Authenticated
    Users, Users AND Guests into every token, which credited Everyone with the
    Authenticated Users ACE (a NETLOGON read projected onto anonymous callers)
    and gave a share's Everyone row the Full Control of its Authenticated Users
    row.
    """
    s = str(sid or "").strip().upper()
    if s in (_SID_EVERYONE, _SID_ANONYMOUS):
        return frozenset()
    if s == _SID_BUILTIN_GUESTS or (s.startswith("S-1-5-21-") and s.endswith("-514")):
        return frozenset({_SID_EVERYONE})
    return _AUTHENTICATED_TOKEN


def principal_access_token(sid: str, group_sids: Iterable[str]) -> list[str]:
    """The SID set a DACL is evaluated against for ``sid`` (single source of truth).

    Own SID, its directory group closure and the well-known populations every
    member of it carries (:func:`_implied_token_sids`). Used by the
    per-principal share ∩ NTFS evaluation and by the single-layer raw-mask read,
    so both layers grade a principal with the same token.
    """
    s = str(sid or "").strip().upper()
    token: set[str] = {s} if s else set()
    token.update(str(g).strip().upper() for g in group_sids if str(g).strip())
    token.update(_implied_token_sids(s))
    return sorted(token)


def _evaluate_descriptor_mask(sd: Any, sid: str, token: list[str]) -> int:
    """Access mask the DACL of ``sd`` grants a caller holding ``token``.

    Mirrors the vendored evaluator's handling of the two degenerate DACLs (no
    DACL grants everything, an empty DACL grants nothing) and asks winacl for
    MAXIMUM_ALLOWED against the explicit token, with no group injected.
    """
    from winacl.functions.rights_calc import EvaluateSidAgainstDescriptor  # noqa: PLC0415

    if sd.Dacl is None:
        return 0x001F01FF  # FILE_ALL_ACCESS
    if len(sd.Dacl.aces) == 0:
        return 0
    _granted, rights = EvaluateSidAgainstDescriptor(sd, sid, 0x02000000, list(token))
    return int(rights or 0)


def compute_effective_file_masks(
    share_sd_bytes: Optional[bytes],
    ntfs_sd_bytes: Optional[bytes],
    *,
    principal_sid: str,
    group_sids: Iterable[str],
) -> Optional[tuple[int, int, int]]:
    """Intersect share SD ∩ NTFS folder-root SD for one principal via winacl.

    Like :func:`compute_effective_file_mask` but returns the THREE component
    masks the breakdown is built from: ``(share_mask, ntfs_mask,
    effective_mask)`` where ``effective_mask = share_mask & ntfs_mask``.
    Returns ``None`` when either SD is missing/unparseable (the caller then
    keeps the ``share_acl_only`` tier).

    Surfacing the two operands — not just their AND — lets the share-exposure
    view render "Share: Full Control / NTFS: Read / Effective: Read" so the
    headline effective access is shown next to the values it was derived from,
    making an NTFS-restricted share grant legible rather than a bare number.

    Both layers are evaluated against the same token,
    :func:`principal_access_token`: the principal's own SID, its closure and only
    the well-known populations every one of its members holds. A broad
    population is therefore never credited with a grant made to a narrower one
    (Everyone with the Authenticated Users ACE).
    """
    if not share_sd_bytes or not ntfs_sd_bytes:
        return None
    try:
        from winacl.dtyp.security_descriptor import SECURITY_DESCRIPTOR  # noqa: PLC0415
    except Exception:
        return None

    try:
        share_sd = SECURITY_DESCRIPTOR.from_bytes(share_sd_bytes)
        ntfs_sd = SECURITY_DESCRIPTOR.from_bytes(ntfs_sd_bytes)
    except Exception:
        return None

    sid_u = str(principal_sid or "").strip().upper()
    if not sid_u:
        return None
    token = principal_access_token(sid_u, group_sids)

    try:
        share_mask = _evaluate_descriptor_mask(share_sd, sid_u, token)
        ntfs_mask = _evaluate_descriptor_mask(ntfs_sd, sid_u, token)
    except Exception:
        return None

    return share_mask, ntfs_mask, share_mask & ntfs_mask


def compute_effective_file_mask(
    share_sd_bytes: Optional[bytes],
    ntfs_sd_bytes: Optional[bytes],
    *,
    principal_sid: str,
    group_sids: Iterable[str],
) -> Optional[int]:
    """Intersect share SD ∩ NTFS folder-root SD for one principal via winacl.

    Returns the effective file-access mask, or ``None`` when either SD is
    missing/unparseable (the caller then keeps the ``share_acl_only`` tier).

    Thin wrapper over :func:`compute_effective_file_masks` keeping the
    single-value contract for callers that only need the AND.
    """
    masks = compute_effective_file_masks(
        share_sd_bytes,
        ntfs_sd_bytes,
        principal_sid=principal_sid,
        group_sids=group_sids,
    )
    if masks is None:
        return None
    return masks[2]


@dataclass
class ShareAccessResult:
    """The verified answer to "can this principal read this share" — and why.

    ``accessible`` is the single field a caller should trust for "is this
    share genuinely usable by this principal". It is computed EFFECTIVE
    (share ∩ NTFS) whenever both layers were readable — never from the
    share-level ACL alone, and never from a MaximalAccess probe mask that was
    not itself confirmed against the real NTFS security descriptor.
    """

    accessible: bool
    read_set: list[tuple[str, int]] = field(default_factory=list)
    graph_verification: str = VERIFICATION_SHARE_ACL_ONLY


def _mask_for_principal(
    aces: Iterable[tuple[str, int]],
    principal_sid: str,
    group_sids: Iterable[str],
) -> int:
    """OR together the ALLOW-ACE masks that apply to a principal.

    Matches by the principal's own SID or any of its group SIDs — the raw,
    un-intersected share-level (or NTFS-level) grant for that principal.
    """
    candidates = set(principal_access_token(principal_sid, group_sids))
    candidates.discard("")
    mask = 0
    for sid, ace_mask in aces:
        if str(sid or "").strip().upper() in candidates:
            mask |= int(ace_mask or 0)
    return mask


def resolve_share_access(
    *,
    share_sd_bytes: Optional[bytes],
    ntfs_sd_bytes: Optional[bytes],
    principal_sid: str,
    group_sids: Iterable[str] = (),
) -> ShareAccessResult:
    """Resolve a principal's REAL effective access to a share (share ∩ NTFS).

    This is the single source of truth for "is this share genuinely
    accessible to this principal, and what real ACL entries prove it" — it
    replaces two shortcuts that over-report access:

    * trusting the SHARE-level ACL alone, which says nothing about the NTFS
      folder DACL independently DENYING the same principal (the Cicada
      DEV/NETLOGON/SYSVOL guest-session over-report);
    * trusting a MaximalAccess probe mask on its own, without confirming it
      against the real NTFS security descriptor.

    Args:
        share_sd_bytes: The share-level security descriptor, or ``None``/empty
            when unreadable.
        ntfs_sd_bytes: The NTFS folder-root security descriptor, or
            ``None``/empty when unreadable.
        principal_sid: The connecting identity's SID.
        group_sids: The principal's known group SIDs. May be empty (e.g. a
            credential-less guest/null token) — the winacl evaluator still
            injects the well-known Everyone / Authenticated Users / BUILTIN
            groups on top of whatever is passed here.

    Returns:
        A :class:`ShareAccessResult`. When BOTH security descriptors are
        readable and the winacl intersection succeeds, ``accessible``
        reflects the EFFECTIVE (share ∩ NTFS) grant, ``read_set`` is the real
        NTFS ACEs, and ``graph_verification`` is ``ntfs_computed``. When only
        the folder's NTFS descriptor was read (the share's own permissions need
        local administrator rights), it answers from that one layer, tagged
        ``folder_acl_only``: never ``ntfs_computed``, which would be an
        intersection of the folder DACL with itself. Otherwise it falls back to
        the raw share-level ACL for that principal — the honest, NTFS-unverified
        ``share_acl_only`` tier — and never claims more access than the share
        layer alone actually shows.
    """
    if ntfs_sd_bytes and not share_sd_bytes:
        folder_aces = parse_sd_aces(ntfs_sd_bytes)
        folder_mask = _mask_for_principal(folder_aces, principal_sid, group_sids)
        return ShareAccessResult(
            accessible=effective_mask_has_read(folder_mask),
            read_set=folder_aces,
            graph_verification=VERIFICATION_FOLDER_ACL_ONLY,
        )
    if share_sd_bytes and ntfs_sd_bytes:
        masks = compute_effective_file_masks(
            share_sd_bytes,
            ntfs_sd_bytes,
            principal_sid=principal_sid,
            group_sids=group_sids,
        )
        if masks is not None:
            _share_mask, _ntfs_mask, effective_mask = masks
            return ShareAccessResult(
                accessible=effective_mask_has_read(effective_mask),
                read_set=parse_sd_aces(ntfs_sd_bytes),
                graph_verification=VERIFICATION_NTFS_COMPUTED,
            )
    # NTFS unreadable, or the intersection could not be evaluated (parse
    # error / evaluator unavailable) — honest share-level-only fallback.
    # Never claim NTFS-confirmed access when NTFS was never actually read.
    share_aces = parse_sd_aces(share_sd_bytes) if share_sd_bytes else []
    share_mask = _mask_for_principal(share_aces, principal_sid, group_sids)
    return ShareAccessResult(
        accessible=effective_mask_has_read(share_mask),
        read_set=share_aces,
        graph_verification=VERIFICATION_SHARE_ACL_ONLY,
    )


__all__ = [
    "VERIFICATION_FOLDER_ACL_ONLY",
    "VERIFICATION_NTFS_COMPUTED",
    "VERIFICATION_SHARE_ACL_ONLY",
    "VERIFICATION_SELF_MXAC",
    "DEFAULT_VERIFICATION",
    "decide_verification_tier",
    "build_sid_group_closure",
    "is_closure_confident",
    "principal_is_per_principal_evaluable",
    "effective_mask_has_read",
    "effective_mask_has_write",
    "effective_mask_relations",
    "mask_to_access_label",
    "hunt_gate_decision",
    "compute_effective_file_mask",
    "compute_effective_file_masks",
    "principal_access_token",
    "ShareAccessResult",
    "resolve_share_access",
]
