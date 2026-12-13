"""Which computers a Group Policy object effectively applies to. Pure logic.

A writable GPO reaches the computers under the containers it is linked to. The
set is computed from the GPO's enabled gPLinks and the computers' distinguished
names already in the inventory, honouring the two precedence rules that change
WHICH objects a link reaches:

* **Enforced link** (bit 1 of a gPLink entry's options): applies to every
  object below the linked container regardless of block inheritance.
* **Block inheritance** (bit 0 of a container's ``gPOptions``): a container
  blocks policies linked ABOVE it, so a non-enforced link at an ancestor does
  not reach objects below a blocking descendant.

``gPOptions`` is read per container; when it was not collected the block state
is unknown, so the reach is reported with ``inheritance_confirmed=False`` and
is NEVER silently assumed to inherit or to be blocked. A link whose scope
cannot be resolved from a DN (a SITE link, where membership is by IP subnet) is
not turned into per-computer reach here; the caller reports the site link
separately.

Dependency-light (stdlib + dataclasses) so the graph-build pass and the
writable-GPO filter can share one implementation.
"""

from __future__ import annotations

from dataclasses import dataclass


#: Bit 0 of ``gPOptions`` (MS-GPOL 2.2.4): block policy inheritance at this SOM.
GPO_BLOCK_INHERITANCE = 0x1
#: Bit 1 of a gPLink entry's options (MS-GPOL 2.2.2): the link is enforced.
GPO_LINK_ENFORCED = 0x2


@dataclass(frozen=True)
class GpoLink:
    """One enabled link of a GPO to a scope-of-management (SOM).

    ``som_dn`` is case-folded. ``som_kind`` is ``"domain"`` / ``"ou"`` /
    ``"container"`` / ``"site"``. A site link's computer membership cannot be
    derived from a DN, so it is carried but produces no per-computer reach.
    """

    som_dn: str
    som_kind: str
    enforced: bool
    #: Position of this entry in the SOM's ``gPLink`` value (0 = first), which
    #: MS-GPOL 2.2.2 makes the link order. ``None`` when the collection did not
    #: record it (stores collected before 15.1.1).
    link_position: int | None = None


@dataclass(frozen=True)
class ComputerReach:
    """Whether (and how) one GPO reaches one computer."""

    computer_node_id: str
    som_dn: str
    enforced: bool
    #: True only when ``gPOptions`` was collected for every container between the
    #: linked SOM and the computer and none of them blocks inheritance (or the
    #: link is enforced, which overrides block inheritance). False means the
    #: reach assumes inheritance is not blocked because the data to confirm it
    #: was not collected.
    inheritance_confirmed: bool


def _ancestor_dns(dn_cf: str) -> list[str]:
    """Every strict ancestor DN of ``dn_cf`` (case-folded), nearest parent first."""
    ancestors: list[str] = []
    rest = dn_cf
    while "," in rest:
        rest = rest.split(",", 1)[1].strip()
        if rest:
            ancestors.append(rest)
    return ancestors


def _is_under(child_dn_cf: str, som_dn_cf: str) -> bool:
    """Whether ``child_dn_cf`` is at or below the SOM ``som_dn_cf`` (case-folded)."""
    if not som_dn_cf:
        return False
    return child_dn_cf == som_dn_cf or child_dn_cf.endswith("," + som_dn_cf)


def computers_reached_by_gpo(
    *,
    links: list[GpoLink],
    computers: list[tuple[str, str]],
    block_inheritance_by_dn: dict[str, bool | None],
    domain_root_dn: str,
) -> list[ComputerReach]:
    """Return the computers a GPO reaches through its enabled links.

    Args:
        links: The GPO's enabled links (disabled links already filtered out).
        computers: ``(distinguished_name, node_id)`` for every computer.
        block_inheritance_by_dn: Case-folded container DN -> block-inheritance
            state: ``True`` blocks, ``False`` does not, ``None`` means the
            container's ``gPOptions`` was not collected (unknown).
        domain_root_dn: The domain object's DN (its subtree is the whole domain).

    Returns:
        One :class:`ComputerReach` per computer the GPO reaches, deduplicated to
        the strongest link (enforced and confirmed win). A computer reached only
        through a site link is omitted.
    """
    domain_root_cf = domain_root_dn.strip().casefold()
    best: dict[str, ComputerReach] = {}
    for dn, node_id in computers:
        comp_cf = dn.strip().casefold()
        if not comp_cf:
            continue
        for link in links:
            if link.som_kind == "site":
                continue  # membership is by subnet, not DN
            som_cf = link.som_dn.strip().casefold()
            applies_scope = (
                som_cf == domain_root_cf and domain_root_cf != ""
            ) or _is_under(comp_cf, som_cf)
            if not applies_scope:
                continue
            confirmed, blocked = _resolve_inheritance(
                comp_cf=comp_cf,
                som_cf=som_cf if som_cf != domain_root_cf else domain_root_cf,
                enforced=link.enforced,
                block_inheritance_by_dn=block_inheritance_by_dn,
            )
            if blocked:
                continue
            reach = ComputerReach(
                computer_node_id=node_id,
                som_dn=link.som_dn,
                enforced=link.enforced,
                inheritance_confirmed=confirmed,
            )
            best[node_id] = _stronger(best.get(node_id), reach)
    return list(best.values())


def _resolve_inheritance(
    *,
    comp_cf: str,
    som_cf: str,
    enforced: bool,
    block_inheritance_by_dn: dict[str, bool | None],
) -> tuple[bool, bool]:
    """Return ``(inheritance_confirmed, blocked)`` for one link reaching one computer.

    An enforced link overrides block inheritance, so it is confirmed and never
    blocked. Otherwise walk the containers strictly between the SOM and the
    computer: a confirmed blocking one blocks the link; an uncollected one
    leaves the reach unconfirmed (still applies).
    """
    if enforced:
        return True, False
    confirmed = True
    for ancestor in _ancestor_dns(comp_cf):
        if ancestor == som_cf:
            break  # reached the linked SOM; containers above it do not matter
        state = block_inheritance_by_dn.get(ancestor, None)
        if state is True:
            return True, True  # a confirmed block overrides; reach ruled out
        if state is None:
            confirmed = False  # unknown gPOptions: cannot confirm inheritance
    return confirmed, False


@dataclass(frozen=True)
class AppliedGpo:
    """One GPO in the order Group Policy applies it to one object.

    Attributes:
        gpo_id: The GPO's node id.
        link: The link through which it applies.
        som_rank: The SOM's distance from the domain root (domain = 0, each OU
            below it one more), so two entries with the same rank share a SOM
            depth on the object's path.
    """

    gpo_id: str
    link: GpoLink
    som_rank: int


@dataclass(frozen=True)
class ApplicationOrder:
    """The GPOs that apply to one object, in the order they are applied.

    The LAST entry setting a value wins (MS-GPOL policy processing: later GPOs override
    earlier ones). Site-linked GPOs are not in ``ordered``: which site an object
    is in is decided by its IP subnet at run time, so they are listed apart in
    ``site_links`` and a reader decides what an unplaced site GPO means for it.
    """

    ordered: tuple[AppliedGpo, ...]
    site_links: tuple[AppliedGpo, ...]


def gpo_application_order(
    *,
    object_dn: str,
    links_by_gpo: dict[str, list[GpoLink]],
    block_inheritance_by_dn: dict[str, bool],
    domain_root_dn: str,
) -> ApplicationOrder:
    """Return the domain and OU GPOs that apply to ``object_dn``, in application order.

    Follows the list construction of MS-GPOL 3.2.5.1.5 ("GPO Search"): walk the
    SOMs from the object's own OU up to the domain; within a SOM take the gPLink
    entries in their stored order; a non-enforced link is PREPENDED to the
    non-enforced list (so the nearest OU's first entry ends last, and applies
    last), an enforced link is APPENDED to the enforced list; once a SOM blocks
    inheritance only enforced links of the SOMs above it still count. The result
    is the non-enforced list followed by the enforced list, which is the order
    the client applies them in, so the last entry setting a value wins.

    The caller resolves every block-inheritance state first: this function takes
    them as known. ``block_inheritance_by_dn`` is case-folded DN -> blocks; a DN
    absent from it does not block. Entries without a ``link_position`` keep the
    order they were given in.

    Args:
        object_dn: The DN of the computer (or user) the policy applies to.
        links_by_gpo: Every GPO's enabled links (disabled links already removed).
        block_inheritance_by_dn: Known block-inheritance state per SOM DN.
        domain_root_dn: The domain object's DN.
    """
    object_cf = object_dn.strip().casefold()
    root_cf = domain_root_dn.strip().casefold()
    # SOMs on the object's path, nearest first: OUs, then the domain. A
    # container (CN=) is not a SOM (MS-GPOL 3.2.5.1.3).
    soms: list[str] = []
    for ancestor in _ancestor_dns(object_cf):
        if ancestor == root_cf:
            soms.append(ancestor)
            break
        if ancestor.startswith("ou="):
            soms.append(ancestor)
    if root_cf and root_cf not in soms and _is_under(object_cf, root_cf):
        soms.append(root_cf)
    depth = len(soms)
    links_by_som: dict[str, list[tuple[str, GpoLink]]] = {}
    site_entries: list[AppliedGpo] = []
    for gpo_id, links in links_by_gpo.items():
        for link in links:
            if link.som_kind == "site":
                site_entries.append(AppliedGpo(gpo_id=gpo_id, link=link, som_rank=-1))
                continue
            som_cf = link.som_dn.strip().casefold()
            if som_cf in soms:
                links_by_som.setdefault(som_cf, []).append((gpo_id, link))
    non_enforced: list[AppliedGpo] = []
    enforced: list[AppliedGpo] = []
    enforced_only = False
    for index, som in enumerate(soms):
        rank = depth - 1 - index
        entries = sorted(
            links_by_som.get(som, []),
            key=lambda item: (
                item[1].link_position is None,
                item[1].link_position if item[1].link_position is not None else 0,
            ),
        )
        for gpo_id, link in entries:
            applied = AppliedGpo(gpo_id=gpo_id, link=link, som_rank=rank)
            if link.enforced:
                enforced.append(applied)
            elif not enforced_only:
                non_enforced.insert(0, applied)
        if block_inheritance_by_dn.get(som):
            enforced_only = True
    return ApplicationOrder(
        ordered=tuple(non_enforced + enforced), site_links=tuple(site_entries)
    )


def _stronger(
    current: ComputerReach | None, candidate: ComputerReach
) -> ComputerReach:
    """Keep the stronger of two reaches for the same computer (enforced/confirmed win)."""
    if current is None:
        return candidate
    current_rank = (current.enforced, current.inheritance_confirmed)
    candidate_rank = (candidate.enforced, candidate.inheritance_confirmed)
    return candidate if candidate_rank > current_rank else current


#: SIDs every computer's token carries (Everyone, Authenticated Users).
_ALWAYS_IN_COMPUTER_TOKEN = ("S-1-1-0", "S-1-5-11")


def gpo_security_filter_verdict(
    *,
    allow: list[str] | tuple[str, ...] | None,
    deny: list[str] | tuple[str, ...] | None,
    token_sids: set[str],
) -> bool | None:
    """Whether a GPO's security filtering lets it apply to a computer.

    A GPO applies to a computer only when the computer's token holds the Apply
    Group Policy right on it (an allow ACE for a SID in the token) and no deny of
    that right names a SID in the token.

    Args:
        allow: SIDs granted Apply Group Policy (``None`` when the GPO's security
            descriptor was not read).
        deny: SIDs denied it.
        token_sids: The computer's SID and the SIDs of its groups (upper-cased).
            Everyone and Authenticated Users are added here.

    Returns:
        ``True`` (applies), ``False`` (filtered out), or ``None`` when the
        descriptor was not read (unknown, never "applies to everyone").
    """
    if allow is None:
        return None
    token = {str(sid).upper() for sid in token_sids} | set(_ALWAYS_IN_COMPUTER_TOKEN)
    if any(str(sid).upper() in token for sid in deny or ()):
        return False
    return any(str(sid).upper() in token for sid in allow)


def gpo_security_filter_is_default(
    allow: list[str] | tuple[str, ...] | None, deny: list[str] | tuple[str, ...] | None
) -> bool:
    """Whether the filtering applies the GPO to every computer (Authenticated Users, no deny)."""
    if allow is None or deny:
        return False
    return any(str(sid).upper() in _ALWAYS_IN_COMPUTER_TOKEN for sid in allow)
