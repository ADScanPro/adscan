"""Which canonical route the scan's own account can walk: the report headline's route.

The report headline states what the account the assessment was given could
reach. It is chosen here, once, from the canonical domain listing (the same
routes the SAR, the LITE report and the web CTEM draw), never from a separate
computation and never from credential provenance:

* **Candidates** are the listed routes the scan account can walk: its own
  routes (the route starts at the account), and the routes whose starting
  principal CONTAINS the account by directory membership. The membership comes
  from the membership SSOT (the engine resolves it once into a
  :func:`scan_account_membership_block`), plus the two identities every
  authenticated account holds by construction, Authenticated Users and
  Everyone. A membership ADscan itself created during the run is excluded by
  the engine before it reaches this module: "the account is a member of X"
  must be a fact about the client's directory, not about the assessment.
* **Choice**, in order: a route walked end to end beats one that was not; then
  a route that reaches the domain itself beats a route that stops at another
  Tier 0 objective; then the shorter route; then fixed tie-breaks (reach rank,
  the shorter membership chain, source, target, listing position), so the same
  listing always yields the same headline.
* **Honesty.** The selection says whether the route was executed end to end
  (``executed``). A surface never words a route that was not as "validated":
  it states it was confirmed by configuration and not run end to end.

Narrative rule (founder decision, 2026-11-19): a route's story comes ONLY from
the route computation. Credential provenance (``credentials_meta[*].origins``)
never builds, prepends or names a step of a route. If an acquisition was real,
it is already an edge of the graph (Kerberoasting from Authenticated Users to
the roasted account) and the canonical route carries it on its own. Locked by
``tests/unit/pro/reporting/test_route_narrative_never_reads_provenance.py``.

Dependency-light on purpose (stdlib only): the PRO report, the LITE report and
the web backend can all import it.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES

__all__ = [
    "HEADLINE_REACH_CLASSES",
    "IMPLICIT_MEMBERSHIP_SIDS",
    "canonical_principal_label",
    "route_membership",
    "scan_account_membership_block",
    "scan_account_route_rank",
    "select_scan_account_route",
]

#: What a headline route may reach, in the order a tie between two routes of
#: the same execution state is broken. The domain itself first; then the other
#: Tier 0 objectives, strongest first. A route that only advances toward Tier 0
#: (``compromise_enabler``) is not a headline.
HEADLINE_REACH_CLASSES: tuple[str, ...] = (
    "domain_breaker",
    "tier0_control",
    "privileged_escalator",
    "tier0_foothold",
)

#: Identities every authenticated domain account holds by construction
#: (Everyone, Authenticated Users). A route that starts at one of them is open to
#: the scan account even when the membership snapshot does not list the implicit
#: membership (an older workspace).
IMPLICIT_MEMBERSHIP_SIDS = frozenset({"S-1-1-0", "S-1-5-11"})

#: Route statuses a headline may describe. A route the client's configuration
#: closes, a step ADscan declined for safety, or a route ADscan had no surface to
#: walk reaches nothing, so it is never the headline.
_DESCRIBABLE_STATUSES = frozenset(FULLY_EXECUTED_PATH_STATUSES) | {
    "partial",
    "theoretical",
    "attempted",
}

#: The tiers that make an account Tier 0 (the stamped ``privilege_tier``). A
#: Tier 0 scan account has no delta to headline: it already controls the domain.
_TIER0_TIERS = frozenset({"tier0", "tier0_direct", "tier0_escalation_capable"})


def canonical_principal_label(value: Any, domain: str = "") -> str:
    """``NAME@REALM`` upper-cased, the membership snapshot's key form.

    A bare name takes ``domain`` as its realm; an empty value yields "".
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "@" in raw:
        left, _, right = raw.partition("@")
        if left.strip() and right.strip():
            return f"{left.strip().upper()}@{right.strip().upper()}"
    if not domain:
        return raw.upper()
    return f"{raw.upper()}@{str(domain).strip().upper()}"


def scan_account_membership_block(
    *,
    account: str,
    domain: str,
    groups: Mapping[str, str] | None,
) -> dict[str, Any]:
    """The account's resolved memberships, in the shape the selector reads.

    Args:
        account: The scan account (sAMAccountName or ``NAME@REALM``).
        domain: The domain the account and the routes belong to.
        groups: Every group the account belongs to (transitively), as
            ``{group_label: via_label}``; ``via_label`` is the direct group the
            membership runs through, or "" when the account is a direct member.

    Returns:
        ``{"account", "domain", "groups"}`` with canonical labels.
    """
    normalized: dict[str, str] = {}
    for group, via in (groups or {}).items():
        group_label = canonical_principal_label(group, domain)
        if not group_label:
            continue
        via_label = canonical_principal_label(via, domain) if via else ""
        normalized[group_label] = "" if via_label == group_label else via_label
    return {
        "account": canonical_principal_label(account, domain),
        "domain": str(domain or "").strip().lower(),
        "groups": normalized,
    }


def _first_step_details(path: Mapping[str, Any]) -> Mapping[str, Any]:
    steps = path.get("steps")
    if isinstance(steps, list) and steps and isinstance(steps[0], Mapping):
        details = steps[0].get("details")
        if isinstance(details, Mapping):
            return details
    return {}


def route_membership(
    path: Mapping[str, Any], block: Mapping[str, Any]
) -> tuple[str, str] | None:
    """How the scan account reaches this route's starting principal, or ``None``.

    Returns:
        ``("", "")`` when the route starts at the account itself;
        ``(source_label, via_label)`` when the account is a member of the
        starting principal (``via_label`` "" for a direct or implicit
        membership); ``None`` when the account cannot walk the route.
    """
    account = str(block.get("account") or "")
    if not account:
        return None
    domain = str(block.get("domain") or "")
    source = canonical_principal_label(path.get("source"), domain)
    if not source:
        return None
    if source == account:
        return ("", "")
    groups = block.get("groups")
    if isinstance(groups, Mapping) and source in groups:
        return (source, str(groups.get(source) or ""))
    source_sid = str(_first_step_details(path).get("source_sid") or "").strip().upper()
    if source_sid in IMPLICIT_MEMBERSHIP_SIDS:
        return (source, "")
    return None


def _route_hop_count(path: Mapping[str, Any]) -> int:
    """Every hop of the route, structural group membership included."""
    steps = path.get("steps")
    if isinstance(steps, list) and steps:
        return len(steps)
    relations = path.get("relations")
    return len(relations) if isinstance(relations, list) else 0


def _route_step_count(path: Mapping[str, Any]) -> int:
    """The route's TECHNIQUE steps: the one step count every client surface states.

    A structural group-membership hop is a fact of the directory, not a step
    ADscan validated, so it is not counted (the route card's reconciling
    footnote, ``kit_facts.chain_reconcile_clause``, says how many hops were
    structural). The headline counted every hop and stated "4 validated steps"
    above a card reading "3 technique steps across a 4-hop chain" (gate 15.1.0).
    SSOT: :func:`adscan_core.reporting.kit_facts.count_chain_reconciliation`.
    """
    from adscan_core.reporting.kit_facts import count_chain_reconciliation  # noqa: PLC0415

    steps = path.get("steps")
    if isinstance(steps, list) and steps:
        technique_steps, _hops, _structural = count_chain_reconciliation(steps)
        return technique_steps
    relations = path.get("relations")
    if isinstance(relations, list):
        technique_steps, _hops, _structural = count_chain_reconciliation(
            [{"relation": str(relation or "")} for relation in relations]
        )
        return technique_steps
    return 0


def _account_tier(paths: Iterable[Mapping[str, Any]], account: str) -> str:
    """The scan account's stamped privilege tier, read from the listing itself.

    The engine stamps each route's affected accounts with their tier
    (``meta.affected_users_tier_map``) and each step with its endpoints' tiers;
    both come from the tier SSOT, so no second derivation is needed. "" when no
    route carries it.
    """
    sam = account.split("@", 1)[0].lower()
    for path in paths:
        meta = path.get("meta")
        tier_map = meta.get("affected_users_tier_map") if isinstance(meta, Mapping) else None
        if isinstance(tier_map, Mapping):
            for name, tier in tier_map.items():
                if str(name or "").split("@", 1)[0].strip().lower() == sam and tier:
                    return str(tier).strip().lower()
        for step in path.get("steps") or ():
            details = step.get("details") if isinstance(step, Mapping) else None
            if not isinstance(details, Mapping):
                continue
            if canonical_principal_label(details.get("from")) == account:
                tier = str(details.get("source_privilege_tier") or "").strip().lower()
                if tier:
                    return tier
    return ""


def scan_account_route_rank(selection: Mapping[str, Any]) -> tuple[Any, ...]:
    """Sort key of a selection: executed, then reaches the domain, then shorter.

    The same key orders the candidates of one domain and the per-domain
    headlines of a multi-domain report, so the headline of the whole document is
    chosen by the rule that chose each domain's.
    """
    reach = str(selection.get("compromise_class") or "")
    reach_rank = (
        HEADLINE_REACH_CLASSES.index(reach) if reach in HEADLINE_REACH_CLASSES else len(HEADLINE_REACH_CLASSES)
    )
    return (
        0 if selection.get("executed") else 1,
        0 if reach == "domain_breaker" else 1,
        int(selection.get("hop_count") or selection.get("step_count") or 0),
        reach_rank,
        len([part for part in selection.get("membership_chain") or () if part]),
        str(selection.get("source") or ""),
        str(selection.get("target") or ""),
        str(selection.get("domain") or ""),
        int(selection.get("index") or 0),
    )


def select_scan_account_route(
    paths: Iterable[Any], block: Mapping[str, Any] | None
) -> dict[str, Any] | None:
    """Choose the canonical route the scan account can walk, for the headline.

    Args:
        paths: The domain's canonical route listing (each a route record with
            ``source``, ``status``, ``compromise_class``, ``steps``, ``meta``).
        block: :func:`scan_account_membership_block` for this domain.

    Returns:
        ``None`` when no listed route qualifies or the scan account is itself
        Tier 0. Otherwise ``{"index", "path", "account", "domain", "source",
        "target", "membership_chain", "executed", "compromise_class",
        "step_count", "hop_count", "account_tier"}``: ``index`` is the route's position in
        ``paths``; ``membership_chain`` is ``(via, source)`` with "" for parts
        that do not apply (``("", "")`` for the account's own route).
    """
    if not isinstance(block, Mapping) or not block.get("account"):
        return None
    listed = [path if isinstance(path, Mapping) else None for path in paths or ()]
    real = [path for path in listed if path is not None]
    account = str(block.get("account"))
    tier = _account_tier(real, account)
    if tier in _TIER0_TIERS:
        return None

    candidates: list[dict[str, Any]] = []
    for index, path in enumerate(listed):
        if path is None:
            continue
        status = str(path.get("status") or "").strip().lower()
        if status not in _DESCRIBABLE_STATUSES:
            continue
        reach = str(path.get("compromise_class") or "").strip().lower()
        if reach not in HEADLINE_REACH_CLASSES:
            continue
        membership = route_membership(path, block)
        if membership is None:
            continue
        source_label, via_label = membership
        hop_count = _route_hop_count(path)
        if hop_count <= 0:
            continue
        step_count = _route_step_count(path)
        candidates.append(
            {
                "index": index,
                "path": path,
                "account": account,
                "domain": str(block.get("domain") or ""),
                "source": source_label,
                "target": str(path.get("target") or ""),
                "membership_chain": (via_label, source_label),
                "executed": status in FULLY_EXECUTED_PATH_STATUSES,
                "compromise_class": reach,
                "step_count": step_count,
                "hop_count": hop_count,
                "account_tier": tier,
            }
        )
    if not candidates:
        return None
    candidates.sort(key=scan_account_route_rank)
    return candidates[0]
