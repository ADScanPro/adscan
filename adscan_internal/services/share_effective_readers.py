"""Who can read a share file: share permissions AND the folder's NTFS DACL, per principal.

The single answer to "which principals are the source of a credential found in a
share file". A share permission is necessary and never sufficient: a principal
reads the file only when the share grants it AND the NTFS DACL grants it, with
Deny entries applied, and the attack graph reads "group -> credential" as
"every member gets it". So a principal is a SOURCE only when every member it
stands for has that effective read.

The rule (founder decision, 2026-11-27):

1. **Each side is expanded to its effective population**: the union of its
   Allow entries minus its Deny entries. Concrete groups (custom groups and
   built-ins such as Domain Admins, Administrators, Server Operators) are
   expanded to their members through the directory membership (nested groups and
   the implicit primary group included), once per group and cached for the
   :class:`SidMembership`. Users, computers and atomic identities (SYSTEM) are
   themselves.
2. **Broad well-known populations stay symbolic** (:func:`is_symbolic_population`):
   Everyone, Authenticated Users, Domain Users, Domain Computers, Anonymous
   Logon, Guests, Interactive, Network, BUILTIN\\Users. Their real membership
   holds accounts ADscan cannot enumerate (computer accounts, accounts of trusted
   domains and forests, the guest), so they are never expanded. Two symbolic
   grants meet by containment (Everyone contains Authenticated Users contains a
   domain group); a symbolic grant against concrete entries yields the concrete
   entries it contains (the concrete side wins, minus Denies).
3. **The two sides are intersected**, then **compressed for the graph**: a
   concrete group whose whole membership lies inside the intersection stands for
   its members as one source (largest first, no member counted twice); the rest
   are individual principals.
4. **Tier 0 never becomes a source** (Domain Admins, Administrators, the
   operators, SYSTEM...): it already controls the domain, so an edge from it is
   structural noise. Tier 0 is read only through the stamped privilege tier SSOT
   (``compromise_class.node_is_tier0_by_stamped_label``), injected as
   ``is_tier0``. Tier 0 readers stay listed as readers.
5. **Nothing is guessed.** A group whose membership is unknown is kept only where
   containment is provable from the SIDs; otherwise the read set is UNPROVEN and
   its entries keep their single-layer tier as leads, never widened to a broader
   principal. Individual sources beyond :data:`INDIVIDUAL_SOURCE_BOUND` are
   declared as bounded (``bounded``), never silently dropped.

Pure: stdlib plus ``adscan_core``, no I/O, no shell. Memory: one
:class:`SidMembership` per run holds the direct-member index and the per-group
closures it was asked for; each share is resolved and its result discarded.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from adscan_core.reporting.share_credential_verification import (
    VERIFICATION_NTFS_COMPUTED,
    VERIFICATION_SELF_MXAC,
)
from adscan_core.reporting.well_known_principals import (
    is_authenticated_population_sid,
    sid_population_contains,
)

#: Individual (user/computer) sources one share file may carry. A partial
#: overlap of two custom groups or a Deny inside a group turns into one edge per
#: account; each one is a separate route start in the domain listing, so past
#: this many the file's exposure is a population that a group names better than
#: a list. Beyond it the remaining accounts are declared (``bounded``), kept as
#: readers, and never presented as the whole set.
INDIVIDUAL_SOURCE_BOUND = 200

#: Depth cap of a membership walk (pathological nesting at enterprise scale).
_MAX_DEPTH = 32

_EVERYONE = "S-1-1-0"

#: Well-known populations that are never expanded (rule 2). Domain-relative ones
#: are matched by RID below.
_SYMBOLIC_FIXED: frozenset[str] = frozenset(
    {
        _EVERYONE,
        "S-1-5-11",  # Authenticated Users
        "S-1-5-7",  # Anonymous Logon
        "S-1-5-4",  # Interactive
        "S-1-5-2",  # Network
        "S-1-5-3",  # Batch
        "S-1-5-6",  # Service
        "S-1-5-1",  # Dialup
        "S-1-5-13",  # Terminal Server User
        "S-1-5-14",  # Remote Interactive Logon
        "S-1-5-15",  # This Organization
        "S-1-5-1000",  # Other Organization
        "S-1-5-9",  # Enterprise Domain Controllers
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-32-546",  # BUILTIN\Guests
        "S-1-5-32-554",  # Pre-Windows 2000 Compatible Access
    }
)
#: Domain Users, Domain Guests, Domain Computers, Domain Controllers stand for
#: "every account of that kind" and hold the implicit primary group.
_SYMBOLIC_DOMAIN_RIDS: frozenset[str] = frozenset({"513", "514", "515", "516"})


def _norm(sid: Any) -> str:
    return str(sid or "").strip().upper()


def is_symbolic_population(sid: str) -> bool:
    """Whether ``sid`` is a broad population ADscan never expands (rule 2)."""
    s = _norm(sid)
    if s in _SYMBOLIC_FIXED:
        return True
    return s.startswith("S-1-5-21-") and s.rsplit("-", 1)[-1] in _SYMBOLIC_DOMAIN_RIDS


# --------------------------------------------------------------------------- #
# Membership view
# --------------------------------------------------------------------------- #


class SidMembership:
    """SID-keyed directory membership with cached transitive closures.

    Built once per run from the graph (or the ``memberships.json`` export, same
    shape): ``nodes`` (``{id: node}``) and ``MemberOf`` edges (``from`` member,
    ``to`` group). The primary group (``primaryGroupID``), which Active Directory
    leaves out of ``memberOf``, is added from the node. A group's closure is
    computed the first time it is asked for and cached.
    """

    def __init__(self, nodes: Mapping[str, Any] | Iterable[Any] | None, edges: Iterable[Any] | None) -> None:
        self._sid_by_id: dict[str, str] = {}
        self._kind: dict[str, str] = {}
        self._label: dict[str, str] = {}
        self._node: dict[str, Mapping[str, Any]] = {}
        self._direct: dict[str, set[str]] = {}
        self._leaves: dict[str, frozenset[str]] = {}
        self._groups: dict[str, frozenset[str]] = {}
        items: Iterable[tuple[str, Any]]
        if isinstance(nodes, Mapping):
            items = nodes.items()
        else:
            items = ((str((n or {}).get("id") or ""), n) for n in (nodes or ()) if isinstance(n, Mapping))
        for node_id, node in items:
            if not isinstance(node, Mapping):
                continue
            sid = _node_sid(node, node_id)
            if not sid:
                continue
            self._sid_by_id[str(node_id)] = sid
            self._kind[sid] = _node_kind(node)
            self._label[sid] = _node_label(node)
            self._node[sid] = node
        for edge in edges or ():
            if not isinstance(edge, Mapping):
                continue
            if str(edge.get("relation") or "").strip().lower() != "memberof":
                continue
            member = self._resolve_id(edge.get("from"))
            group = self._resolve_id(edge.get("to"))
            if member and group and member != group:
                self._direct.setdefault(group, set()).add(member)
        for sid, node in self._node.items():
            if self._kind.get(sid) not in {"user", "computer"}:
                continue
            primary = _primary_group_sid(sid, node)
            if primary and primary != sid:
                self._direct.setdefault(primary, set()).add(sid)

    def _resolve_id(self, value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        sid = self._sid_by_id.get(text)
        if sid:
            return sid
        tail = text.split(":", 1)[1] if text.lower().startswith("name:") else text
        return _norm(tail) if _norm(tail).startswith("S-1-") else ""

    def kind(self, sid: str) -> str:
        """``user`` / ``computer`` / ``group`` / ``""`` (unknown)."""
        return self._kind.get(_norm(sid), "")

    def label(self, sid: str) -> str:
        return self._label.get(_norm(sid), "")

    def node(self, sid: str) -> Mapping[str, Any] | None:
        return self._node.get(_norm(sid))

    def is_leaf(self, sid: str) -> bool:
        """A principal that is itself (a user, a computer, an atomic identity)."""
        s = _norm(sid)
        kind = self._kind.get(s, "")
        if kind in {"user", "computer"}:
            return True
        if kind == "group" or s in self._direct:
            return False
        # SYSTEM, LOCAL SERVICE, ...: well-known atomic identities, never groups.
        return s.startswith("S-1-5-") and not s.startswith(("S-1-5-21-", "S-1-5-32-")) and not is_symbolic_population(s)

    def leaves(self, sid: str) -> frozenset[str] | None:
        """Every user/computer/atomic member of ``sid``, transitively; ``None`` = unknown.

        A leaf answers itself. A group the directory data names answers its
        closure (possibly empty). A SID the data does not know is unresolvable.
        """
        s = _norm(sid)
        if self.is_leaf(s):
            return frozenset({s})
        if s in self._leaves:
            return self._leaves[s]
        if self._kind.get(s) != "group" and s not in self._direct:
            return None
        leaves: set[str] = set()
        groups: set[str] = set()
        stack: list[tuple[str, int]] = [(s, 0)]
        seen = {s}
        while stack:
            current, depth = stack.pop()
            if depth >= _MAX_DEPTH:
                continue
            for member in self._direct.get(current, ()):
                if member in seen:
                    continue
                seen.add(member)
                if self.is_leaf(member):
                    leaves.add(member)
                else:
                    groups.add(member)
                    stack.append((member, depth + 1))
        self._leaves[s] = frozenset(leaves)
        self._groups[s] = frozenset(groups)
        return self._leaves[s]

    def nested_groups(self, sid: str) -> frozenset[str]:
        """The groups nested inside ``sid`` (after :meth:`leaves` resolved it)."""
        s = _norm(sid)
        if s not in self._groups:
            self.leaves(s)
        return self._groups.get(s, frozenset())

    def is_member(self, group: str, principal: str) -> bool:
        """Whether ``principal`` (a user or group) sits inside ``group``, transitively."""
        g, p = _norm(group), _norm(principal)
        if self.leaves(g) is None:
            return False
        return p in (self._leaves.get(g) or frozenset()) or p in (self._groups.get(g) or frozenset())


def _node_sid(node: Mapping[str, Any], node_id: Any) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    for value in (node.get("objectId"), node.get("objectid"), props.get("objectid"), props.get("objectId")):
        text = _norm(value)
        if text.startswith("S-1-"):
            return text
    text = str(node_id or "")
    tail = _norm(text.split(":", 1)[1] if text.lower().startswith("name:") else text)
    return tail if tail.startswith("S-1-") else ""


def _node_kind(node: Mapping[str, Any]) -> str:
    kind = node.get("kind") or node.get("type") or ""
    if isinstance(kind, (list, tuple)):
        values = [str(k).lower() for k in kind]
        for wanted in ("user", "computer", "group"):
            if wanted in values:
                return wanted
        return values[0] if values else ""
    return str(kind).strip().lower()


def _node_label(node: Mapping[str, Any]) -> str:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return str(node.get("label") or node.get("name") or props.get("name") or "").strip()


def _primary_group_sid(sid: str, node: Mapping[str, Any]) -> str:
    if not sid.startswith("S-1-5-21-"):
        return ""
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    for key in ("primarygroupid", "primaryGroupID", "primary_group_id"):
        value = node.get(key, props.get(key))
        try:
            rid = int(value)
        except (TypeError, ValueError):
            continue
        return f"{sid.rpartition('-')[0]}-{rid}"
    return ""


# --------------------------------------------------------------------------- #
# The rule
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AclEntry:
    """One ACE of a share or folder DACL that grants (or, ``deny``, denies) read."""

    sid: str
    label: str = ""
    deny: bool = False
    verification: str = ""
    method: str = ""


@dataclass
class EffectiveReadSet:
    """The result for one share: sources, the other readers, and what was not proven."""

    #: Principals each standing for readers all of whom read the file (rule 1-4).
    sources: list[dict[str, str]] = field(default_factory=list)
    #: Readers that are not sources: covered by a source, Tier 0, beyond the bound.
    others: list[dict[str, str]] = field(default_factory=list)
    #: Entries whose read could not be proven (unknown membership, an unexpressible
    #: Deny), with the tier they were read at. Leads, never sources.
    unproven: list[dict[str, str]] = field(default_factory=list)
    #: ``{"total": n, "kept": k}`` when individual sources passed the bound.
    bounded: dict[str, int] | None = None


def _contains(outer: str, inner: str, membership: SidMembership | None) -> bool:
    """Every principal of ``inner`` is in ``outer``, provably."""
    # Default built-in memberships stay off: an effective read must be proven,
    # and an administrator can remove Authenticated Users from BUILTIN\\Users.
    if sid_population_contains(outer, inner):
        return True
    if membership is None:
        return False
    if is_symbolic_population(outer):
        # A symbolic population contains a principal its directory data names
        # as a member (Domain Users holds its users through the primary group).
        return membership.is_member(outer, inner)
    if membership.is_member(outer, inner):
        return True
    inner_leaves = membership.leaves(inner)
    outer_leaves = membership.leaves(outer)
    return bool(inner_leaves) and outer_leaves is not None and inner_leaves <= outer_leaves


@dataclass
class _Side:
    allows: list[AclEntry]
    denies: list[AclEntry]


def _split(entries: Sequence[AclEntry]) -> _Side:
    side = _Side(allows=[], denies=[])
    for entry in entries:
        sid = _norm(entry.sid)
        if not sid:
            continue
        (side.denies if entry.deny else side.allows).append(entry)
    return side


def _entry_record(sid: str, label: str, verification: str, method: str, kind: str) -> dict[str, str]:
    return {"sid": sid, "label": label, "verification": verification, "method": method, "kind": kind}


def effective_share_readers(
    share_entries: Sequence[AclEntry],
    ntfs_entries: Sequence[AclEntry],
    *,
    membership: SidMembership | None = None,
    is_tier0: Callable[[str], bool] | None = None,
    label_for: Callable[[str], str] | None = None,
    bound: int = INDIVIDUAL_SOURCE_BOUND,
) -> EffectiveReadSet:
    """Resolve who reads a share file from BOTH layers (module docstring, rules 1-5).

    Args:
        share_entries: The share's permission entries that grant or deny read.
        ntfs_entries: The folder NTFS DACL entries that grant or deny read.
        membership: The run's :class:`SidMembership`. ``None``: no group is
            expandable, only SID containment applies.
        is_tier0: The stamped privilege tier SSOT for a SID (rule 4). ``None``:
            nothing is withheld as Tier 0.
        label_for: Display label of a SID when the entries and the membership
            name none.
        bound: :data:`INDIVIDUAL_SOURCE_BOUND`.
    """
    share = _split(share_entries)
    ntfs = _split(ntfs_entries)
    result = EffectiveReadSet()
    labels: dict[str, str] = {}
    tiers: dict[str, str] = {}
    methods: dict[str, str] = {}
    self_mxac_share = any(e.verification == VERIFICATION_SELF_MXAC for e in share.allows)
    for entry in [*share.allows, *ntfs.allows, *share.denies, *ntfs.denies]:
        sid = _norm(entry.sid)
        labels.setdefault(sid, str(entry.label or "").strip())
        tiers.setdefault(sid, entry.verification)
        methods.setdefault(sid, entry.method)

    def _label(sid: str) -> str:
        name = labels.get(sid) or (membership.label(sid) if membership else "")
        if not name and label_for is not None:
            name = label_for(sid) or ""
        return name or sid

    def _kind(sid: str) -> str:
        if is_symbolic_population(sid):
            return "group"
        kind = membership.kind(sid) if membership else ""
        if kind:
            return kind
        return "user" if membership is not None and membership.is_leaf(sid) else "group"

    def _unproven(entries: Iterable[AclEntry]) -> None:
        seen = {r["sid"] for r in result.unproven}
        for entry in entries:
            sid = _norm(entry.sid)
            if sid in seen:
                continue
            seen.add(sid)
            result.unproven.append(
                _entry_record(sid, _label(sid), entry.verification, entry.method, _kind(sid))
            )

    # -- rule 1/2/3: intersect the allows -------------------------------------
    symbolic: set[str] = set()  # symbolic principals in the intersection
    whole: set[str] = set()  # concrete groups kept whole (membership unknown, containment proven)
    leaves: set[str] = set()  # individual principals in the intersection
    unresolved: list[AclEntry] = []

    def _expand(entry: AclEntry) -> frozenset[str] | None:
        return membership.leaves(entry.sid) if membership is not None else (
            frozenset({_norm(entry.sid)}) if _is_atomic(entry.sid) else None
        )

    for left, right in ((share, ntfs), (ntfs, share)):
        for a in left.allows:
            sa = _norm(a.sid)
            for b in right.allows:
                sb = _norm(b.sid)
                a_sym, b_sym = is_symbolic_population(sa), is_symbolic_population(sb)
                if a_sym and b_sym:
                    if _contains(sa, sb, membership):
                        symbolic.add(sb)
                    elif _contains(sb, sa, membership):
                        symbolic.add(sa)
                    continue
                if a_sym and not b_sym:
                    # The concrete side wins where the population contains it.
                    if _contains(sa, sb, membership):
                        members = _expand(b)
                        if members is None:
                            whole.add(sb)
                        else:
                            leaves.update(members)
                    elif membership is not None and (members := membership.leaves(sb)) is not None:
                        leaves.update(m for m in members if _contains(sa, m, membership))
                    continue
                if b_sym:
                    continue  # handled when the pair is visited the other way round
                if left is ntfs:
                    continue  # concrete x concrete: visit each pair once
                if sa == sb:
                    members = _expand(a)
                    if members is None:
                        whole.add(sa)
                    else:
                        leaves.update(members)
                    continue
                la, lb = _expand(a), _expand(b)
                if la is None or lb is None:
                    if la is not None and membership is not None and membership.is_member(sb, sa):
                        leaves.update(la)
                    elif lb is not None and membership is not None and membership.is_member(sa, sb):
                        leaves.update(lb)
                    else:
                        unresolved.extend((a, b))
                    continue
                leaves.update(la & lb)

    # -- rule 1: Deny entries --------------------------------------------------
    for deny in [*share.denies, *ntfs.denies]:
        sd = _norm(deny.sid)
        denied = _expand(deny) if not is_symbolic_population(sd) else None
        if denied is None and not is_symbolic_population(sd):
            # A Deny whose members are unknown: nothing it might cover is proven.
            _unproven([*share.allows, *ntfs.allows])
            return result
        if denied is not None:
            leaves.difference_update(denied)
        else:
            leaves.difference_update({leaf for leaf in leaves if _contains(sd, leaf, membership)})
        for group in list(whole):
            if _contains(sd, group, membership):
                whole.discard(group)
            elif sd == group or (membership is not None and membership.is_member(group, sd)):
                whole.discard(group)
                unresolved.append(AclEntry(group, labels.get(group, ""), False, tiers.get(group, ""), methods.get(group, "")))
        for population in list(symbolic):
            if _contains(sd, population, membership):
                symbolic.discard(population)
            elif _contains(population, sd, membership):
                # "Authenticated Users except X" names no principal: unproven.
                symbolic.discard(population)
                unresolved.append(
                    AclEntry(population, labels.get(population, ""), False, tiers.get(population, ""), methods.get(population, ""))
                )


    # -- rule 3: compress ------------------------------------------------------
    # A symbolic population covers the narrower ones and every principal inside it.
    narrowest = {p for p in symbolic if not any(q != p and _contains(q, p, membership) for q in symbolic)}
    covered_leaves = {leaf for leaf in leaves if any(_contains(p, leaf, membership) for p in narrowest)}
    covered_whole = {g for g in whole if any(_contains(p, g, membership) for p in narrowest)}
    open_leaves = set(leaves) - covered_leaves

    candidates: set[str] = set()
    if membership is not None:
        for entry in [*share.allows, *ntfs.allows]:
            sid = _norm(entry.sid)
            if is_symbolic_population(sid) or membership.is_leaf(sid):
                continue
            if membership.leaves(sid) is not None:
                candidates.add(sid)
                candidates.update(membership.nested_groups(sid))
    groups_kept: list[str] = []
    remaining = set(open_leaves)
    ranked = sorted(
        (
            (len(members), sid)
            for sid in candidates
            if (members := membership.leaves(sid) if membership else None)
        ),
        key=lambda item: (-item[0], item[1]),
    )
    for _size, sid in ranked:
        members = membership.leaves(sid) if membership else None
        if members and members <= remaining:
            groups_kept.append(sid)
            remaining -= members

    def _tier_of(sid: str) -> str:
        if self_mxac_share and is_authenticated_population_sid(sid):
            return VERIFICATION_SELF_MXAC
        return VERIFICATION_NTFS_COMPUTED

    def _method_of(sid: str) -> str:
        return methods.get(sid) or "share_acl∩ntfs"

    def _record(sid: str) -> dict[str, str]:
        return _entry_record(sid, _label(sid), _tier_of(sid), _method_of(sid), _kind(sid))

    def _tier0(sid: str) -> bool:
        return bool(is_tier0 and is_tier0(sid))

    # Rule 4: Tier 0 is neither a source nor a listed reader.
    for sid in [*sorted(narrowest), *sorted(whole - covered_whole), *groups_kept]:
        if not _tier0(sid):
            result.sources.append(_record(sid))
    individual = [
        sid
        for sid in sorted(remaining, key=lambda s: (_label(s).casefold(), s))
        if not _tier0(sid)
    ]
    if len(individual) > bound:
        result.bounded = {"total": len(individual), "kept": bound}
        result.others.extend(_record(sid) for sid in individual[bound:])
        individual = individual[:bound]
    result.sources.extend(_record(sid) for sid in individual)

    # The named entries a source stands for stay visible as readers.
    all_leaves = leaves | covered_leaves
    listed = {r["sid"] for r in [*result.sources, *result.others, *result.unproven]}
    for entry in [*share.allows, *ntfs.allows]:
        sid = _norm(entry.sid)
        if sid in listed or _tier0(sid):
            continue
        if sid in symbolic or sid in whole or sid in all_leaves:
            reads = True
        elif membership is not None and not is_symbolic_population(sid):
            members = membership.leaves(sid)
            reads = bool(members) and members <= all_leaves
        else:
            reads = False
        if reads:
            listed.add(sid)
            result.others.append(_record(sid))
    # A pair that could not be intersected is unproven only for a principal no
    # other pair proved.
    proven = {r["sid"] for r in [*result.sources, *result.others]} | symbolic | whole | leaves
    _unproven(entry for entry in unresolved if _norm(entry.sid) not in proven)
    result.unproven = [r for r in result.unproven if not _tier0(r["sid"])]
    return result


def _is_atomic(sid: str) -> bool:
    s = _norm(sid)
    return s.startswith("S-1-5-") and not s.startswith(("S-1-5-21-", "S-1-5-32-")) and not is_symbolic_population(s)


__all__ = (
    "INDIVIDUAL_SOURCE_BOUND",
    "AclEntry",
    "EffectiveReadSet",
    "SidMembership",
    "effective_share_readers",
    "is_symbolic_population",
)
