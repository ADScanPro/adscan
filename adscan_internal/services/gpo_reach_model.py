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


def _stronger(
    current: ComputerReach | None, candidate: ComputerReach
) -> ComputerReach:
    """Keep the stronger of two reaches for the same computer (enforced/confirmed win)."""
    if current is None:
        return candidate
    current_rank = (current.enforced, current.inheritance_confirmed)
    candidate_rank = (candidate.enforced, candidate.inheritance_confirmed)
    return candidate if candidate_rank > current_rank else current
