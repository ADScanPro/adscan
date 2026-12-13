"""Per-user exposure ranking: rank accounts by how many compromise paths reach them.

This is the *transpose* of the affected-users data the deliverable already
carries. Instead of "path P affects users A, B, C", it answers the question a
client actually asks first — "which of my accounts is the most exposed?" — by
counting, per account, how many distinct domain-compromise attack paths can
REACH (execute against) it. A client then reads a single, decisive line:
"user1 is the most exposed account — reachable by 4 compromise paths, 2 of
them validated."

Two design constraints shape the shape it returns:

* **Scale.** A 1k-2k-user domain must never render 1000 rows. The ranking keeps
  the first ``top_n`` accounts individually and COLLAPSES the long tail into
  buckets keyed by the exact reachable-path count. A small, distinctive bucket
  (a handful of accounts all reachable by the same N paths) still lists its
  names — that is a finding a client wants to see; a large bucket collapses to a
  count.
* **Exposure-Validation honesty.** "Reachable" (a route exists) and "proven"
  (ADscan executed the route) are kept SEPARATE per account and never conflated.
  A later renderer words the first as "can reach" and the second as "validated";
  this module never merges them.

Pure logic: no IO, no console, no network, and — deliberately — no import from
``adscan_internal`` or the engine/native stack. Safe to import from the stripped
LITE build and the web backend alike.
"""

from __future__ import annotations

from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.formatting import format_int
from adscan_core.reporting.i18n.runtime import tr, trn
from adscan_core.reporting.principal_display import humanize_principal_for_prose

#: Path display statuses that count as PROVEN (ADscan actually executed the
#: route end to end). Mirrors the proven-token set used across the reporting
#: layer; kept local so this module stays dependency-free.
_PROVEN_STATUSES = FULLY_EXECUTED_PATH_STATUSES


def _path_is_proven(path: Mapping[str, Any]) -> bool:
    """Return True when a path record's status marks it as proven/executed."""
    return str(path.get("status", "")).strip().lower() in _PROVEN_STATUSES


def affected_user_key(name: str) -> str:
    """Case-folded, realm-stripped comparison key (``user@realm`` -> ``user``).

    The ONE key an affected account is compared and counted by. A path's
    ``meta.affected_users`` names an account either bare (``adscan``, when a
    broad group was resolved to its members) or as the graph label
    (``ADSCAN@CORP.EXAMPLE``, when the route starts from that principal), while
    ``meta.affected_users_tier_map`` is keyed bare. Compared without this key the
    two forms never met: a route starting from an ordinary user counted no
    ordinary user, and its fix then read "no ordinary user account runs through
    this technique". Matches the exposure KPI's own user key, so an exclusion
    persisted as a bare sAMAccountName also removes the UPN form.
    """
    key = name.strip().lower()
    if key.startswith("name:"):
        key = key[len("name:") :]
    if "@" in key:
        local = key.split("@", 1)[0]
        if local:
            key = local
    return key


_account_key = affected_user_key


def population_exclusions(domain_entries: Any) -> frozenset[str]:
    """The accounts the exposure KPIs left OUT of their population, per domain.

    Reads ``exposure_kpis.excluded_service_accounts`` (the machine-managed
    service accounts, a gMSA among them, that the engine removes from the
    measured population: SSOT ``services/account_population``) from each
    domain entry of ``technical_report["domains"]`` (a mapping) or a sequence
    of domain dicts. A caller that already resolved the population passes its
    exclusions straight to :func:`build_user_exposure_ranking` instead.
    """
    entries = (
        list(domain_entries.values())
        if isinstance(domain_entries, Mapping)
        else list(domain_entries or ())
    )
    found: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        kpis = entry.get("exposure_kpis")
        if not isinstance(kpis, Mapping):
            continue
        for name in kpis.get("excluded_service_accounts") or ():
            if isinstance(name, str) and name.strip():
                found.add(_account_key(name))
    return frozenset(found)


def _clean_display_name(name: str) -> str:
    """Strip stray leading/trailing underscores from a service-account name.

    Directory service accounts are frequently stored with cosmetic underscore
    padding (``___vmware_conv_sa___``, ``__vmware_user__``) that reads as noise in
    a client deliverable. Trim only the leading/trailing runs — internal
    underscores are part of the real ``sAMAccountName`` and are preserved — and
    fall back to the original when trimming would leave nothing (an all-underscore
    token). Pure display cleanup; the ranking still keys on the raw name.
    """
    stripped = name.strip().strip("_")
    return stripped or name


def _build_domain_tier2_set(paths: Iterable[Mapping[str, Any]]) -> set[str] | None:
    """The DOMAIN-level ordinary Tier-2 user set, from every path's tier map.

    Aggregates ``meta.affected_users_tier_map`` across ALL paths and returns the
    accounts graded ``tier2`` (lower-cased). Must be domain-level, not per-path:
    only the broad-group paths resolve full membership and carry a tier map, so a
    per-path filter would leak every single-user path's account. This yields the
    one ordinary-Tier-2 population the exposure-KPI headline counts. Returns
    ``None`` when NO path carries any tier data (an old snapshot) so the caller
    degrades to an unfiltered ranking rather than an empty one.
    """
    result: set[str] = set()
    saw_tier_data = False
    for path in paths or ():
        if not isinstance(path, Mapping):
            continue
        meta = path.get("meta")
        if not isinstance(meta, Mapping):
            continue
        tier_map = meta.get("affected_users_tier_map")
        if not isinstance(tier_map, Mapping) or not tier_map:
            continue
        saw_tier_data = True
        for user, tier in tier_map.items():
            if (
                isinstance(user, str)
                and user.strip()
                and str(tier).strip().lower() == "tier2"
            ):
                result.add(affected_user_key(user))
    return result if saw_tier_data else None


def _path_domain(path: Mapping[str, Any], fallback: str = "") -> str:
    """The domain a path record belongs to (``_domain`` tag, then ``domain``)."""
    for key in ("_domain", "domain"):
        value = path.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def _display_account(name: str, domain: str) -> str:
    """How an affected account is SHOWN: the humanization SSOT, lower-cased.

    ``ADSCAN@CORP.EXAMPLE`` in a ``corp.example`` record reads ``adscan``: the
    realm of the report's own domain is noise in a client table, and the same
    account was printed bare on one row and ``adscan@corp.example`` on the next.
    A realm that differs from the record's domain is kept, since that is
    information. With no domain to compare against the name is kept as written.
    """
    text = name.strip()
    if not domain or "@" not in text:
        return text.lower()
    try:
        shown = humanize_principal_for_prose(label=text, kind="User", report_domain=domain)
    except Exception:  # noqa: BLE001 - a label never breaks the ranking
        shown = text
    return (shown or text).strip().lower()


def _affected_users(
    path: Mapping[str, Any],
    tier2_set: set[str] | None = None,
    excluded: frozenset[str] = frozenset(),
    report_domain: str = "",
) -> dict[str, str]:
    """Extract the ordinary **Tier-2** affected users from ``meta``, by account key.

    Returns ``{account key: name as the record wrote it, lower-cased}``. An
    account is COUNTED by its key (:func:`affected_user_key`), so the bare form
    and the graph-label form of one account are one person; it is SHOWN by the
    name the record carries.

    Reads ``meta.affected_users`` and FILTERS it to ``tier2_set`` — the DOMAIN-level
    ordinary Tier-2 population the caller built once (:func:`_build_domain_tier2_set`)
    — the SAME "standard user" population the exposure-KPI headline counts. A Tier-0
    account (already privileged; ranking it as "most exposed" is meaningless — it IS
    the target) and any account outside that ordinary-Tier-2 set are dropped, so the
    per-user ranking and its ``total_exposed_users`` agree with the KPI's ordinary
    figure rather than the raw affected set (which mixes Tier-0 + untiered accounts).

    ``tier2_set`` is ``None`` only when the whole domain carried no tier data (an old
    snapshot); the list is then kept UNFILTERED — a best-effort degrade. Returns an
    empty set when the field is absent or not a list. Non-string / blank entries are
    dropped. Never raises.
    """
    meta = path.get("meta")
    if not isinstance(meta, Mapping):
        return {}
    raw = meta.get("affected_users")
    if not isinstance(raw, (list, tuple, set)):
        return {}
    names: dict[str, str] = {}
    domain = _path_domain(path, report_domain)
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            continue
        key = affected_user_key(entry)
        if key in excluded or (tier2_set is not None and key not in tier2_set):
            continue
        shown = _display_account(entry, domain)
        # A FOREIGN realm (kept by the humanizer only when it differs from the
        # record's domain) says more than the bare form; keep it.
        if key not in names or ("@" in shown and "@" not in names[key]):
            names[key] = shown
    return names


def count_validated_accounts(
    paths: Iterable[Mapping[str, Any]],
    *,
    compromise_classes: Iterable[str] = ("domain_breaker",),
    excluded_users: Iterable[str] | None = None,
) -> int | None:
    """Count the ordinary Tier 2 accounts holding a route ADscan VALIDATED end to end.

    The proof half of the headline account pair ("K of those N, validated end to
    end"). It counts the same population as :func:`build_user_exposure_ranking`
    (the domain-level Tier 2 set, minus ``excluded_users``) and the same notion
    of proof (:data:`_PROVEN_STATUSES`: a route executed end to end). A route
    proven only in part (``partial``) never counts.

    Only routes of ``compromise_classes`` count, so the figure pairs with the
    reach figure of the same class (``domain_breaker``: full domain compromise).
    The domain-level Tier 2 set is still built from every path, because only the
    broad-group paths carry a tier map.

    Returns ``None`` when the count cannot be stated rather than an undercount:
    the paths carry no tier data at all (an older snapshot), or a validated
    route's accounts were never named (a broad group whose membership did not
    resolve). A reader then states no proof count.
    """
    classes = {str(c).strip().lower() for c in compromise_classes if str(c).strip()}
    materialized = [p for p in paths if isinstance(p, Mapping)]
    tier2_set = _build_domain_tier2_set(materialized)
    if tier2_set is None:
        return None
    excluded = frozenset(
        _account_key(name)
        for name in (excluded_users or ())
        if isinstance(name, str) and name.strip()
    )
    validated: set[str] = set()
    for path in materialized:
        if str(path.get("compromise_class") or "").strip().lower() not in classes:
            continue
        if not _path_is_proven(path):
            continue
        meta = path.get("meta")
        named = meta.get("affected_users") if isinstance(meta, Mapping) else None
        if not named and isinstance(meta, Mapping) and meta.get("affected_users_all_enabled"):
            return None
        validated.update(_affected_users(path, tier2_set, excluded))
    return len(validated)


def build_user_exposure_ranking(
    paths: Iterable[Mapping[str, Any]],
    *,
    top_n: int = 15,
    name_bucket_max: int = 5,
    excluded_users: Iterable[str] | None = None,
    report_domain: str = "",
) -> dict[str, Any]:
    """Rank accounts by how many distinct compromise paths can reach them.

    The ranking counts the SAME population as the exposure-KPI headline: the
    ordinary Tier-2 accounts, minus the accounts the KPI excluded from its
    population (``excluded_users``, the machine-managed service accounts; read
    them with :func:`population_exclusions`). Without the exclusion a gMSA
    graded Tier 2 stayed in the ranking, which then read "Of 7 accounts a route
    can reach" beside a headline counting 6.

    Args:
        excluded_users: Accounts outside the measured population, as the KPI
            persisted them (``exposure_kpis.excluded_service_accounts``).
            Compared case-folded and realm-stripped. ``None`` keeps everyone.
        paths: The attack-path records. Each is a mapping that may carry
            ``meta.affected_users`` (a list of principal names) and a
            ``status`` string. Records without affected users contribute
            nothing to the ranking.
        top_n: How many top-ranked accounts to return individually in
            ``top_users``. The remainder collapse into ``buckets``.
        name_bucket_max: A collapsed bucket lists its member names only when it
            holds this many accounts or fewer; larger buckets collapse to a
            count with ``users=None``.
        report_domain: The domain the records belong to, for a caller that
            passes one domain's untagged list. A record's own ``_domain`` /
            ``domain`` tag wins. An account of that domain is shown without its
            realm; one of another domain keeps it.

    Returns:
        A pure JSON-safe render model:

        ``{"top_users": [{"name", "reachable_paths", "proven_paths"}],``
        ``"buckets": [{"route_count", "user_count", "has_proven", "users"}],``
        ``"total_exposed_users", "max_reachable",``
        ``"uniform", "is_ranked", "population_statement",``
        ``"shared_route_count", "shared_proven_count"}``

        ``uniform`` is ``True`` when every exposed account shares the identical
        exposure profile (the same reachable-path count AND the same proven
        count), so a per-account ranking discriminates nothing — on a bridged
        domain every ordinary user is equally, maximally exposed. In that case
        ``is_ranked`` is ``False`` and ``population_statement`` carries the one
        honest population sentence a renderer shows INSTEAD of the fake row list;
        ``shared_route_count`` / ``shared_proven_count`` are the values every
        account shares. When exposure varies, ``uniform`` is ``False``,
        ``is_ranked`` is ``True``, ``population_statement`` is ``""`` and the
        named ranking is the thing to render.

        Empty or degenerate input yields a well-formed empty model
        (``top_users=[]``, ``buckets=[]``, totals ``0``, ``uniform=False``); this
        function never raises.
    """
    top_n = max(int(top_n), 0)
    name_bucket_max = max(int(name_bucket_max), 0)

    # Per-user tallies: reachable = distinct paths that list the user;
    # proven = how many of those are executed. A set of path identities is not
    # needed because we iterate each path once and each contributes at most one
    # to a given user.
    reachable: dict[str, int] = {}
    proven: dict[str, int] = {}
    # Counted by account key, shown by the name the records carry.
    shown: dict[str, str] = {}

    # The DOMAIN-level ordinary Tier-2 population, resolved ONCE so every path's
    # affected users filter to the SAME set the exposure-KPI headline counts (only
    # the broad-group paths carry a tier map, so it is aggregated across all paths).
    # Materialize the iterable because we pass over it twice.
    materialized = [p for p in paths if isinstance(p, Mapping)]
    tier2_set = _build_domain_tier2_set(materialized)
    excluded = frozenset(
        _account_key(name)
        for name in (excluded_users or ())
        if isinstance(name, str) and name.strip()
    )

    for path in materialized:
        users = _affected_users(path, tier2_set, excluded, report_domain)
        if not users:
            continue
        is_proven = _path_is_proven(path)
        for user, name in users.items():
            if user not in shown or ("@" in name and "@" not in shown[user]):
                shown[user] = name
            reachable[user] = reachable.get(user, 0) + 1
            if is_proven:
                proven[user] = proven.get(user, 0) + 1

    # Rank: reachable desc, proven desc, name asc.
    ranked = sorted(
        reachable.keys(),
        key=lambda name: (-reachable[name], -proven.get(name, 0), shown[name]),
    )

    total_exposed_users = len(ranked)
    max_reachable = reachable[ranked[0]] if ranked else 0

    top_users = [
        {
            "name": _clean_display_name(shown[name]),
            "reachable_paths": reachable[name],
            "proven_paths": proven.get(name, 0),
        }
        for name in ranked[:top_n]
    ]

    # Collapse the tail into buckets keyed by exact reachable_paths, descending.
    tail = ranked[top_n:]
    grouped: dict[int, list[str]] = {}
    for name in tail:
        grouped.setdefault(reachable[name], []).append(name)

    buckets: list[dict[str, Any]] = []
    for route_count in sorted(grouped.keys(), reverse=True):
        keys = grouped[route_count]
        names = sorted(shown[key] for key in keys)
        user_count = len(names)
        has_proven = any(proven.get(key, 0) > 0 for key in keys)
        buckets.append(
            {
                "route_count": route_count,
                "user_count": user_count,
                "has_proven": has_proven,
                "users": (
                    [_clean_display_name(n) for n in names]
                    if user_count <= name_bucket_max
                    else None
                ),
            }
        )

    # Uniform-exposure detection. When every exposed account shares the identical
    # (reachable, proven) profile there is no discriminator: a per-account ranking
    # would list N alphabetical rows all reading "reaches K routes, M validated"
    # and misleadingly tell the client to harden THOSE named accounts, when the
    # real finding is that the ENTIRE ordinary population is equally, maximally
    # exposed through the same shared chains. A renderer collapses this to one
    # population sentence instead of the fake ranking.
    profiles = {(reachable[name], proven.get(name, 0)) for name in ranked}
    uniform = total_exposed_users >= 2 and len(profiles) == 1
    shared_route_count = max_reachable if uniform else 0
    shared_proven_count = proven.get(ranked[0], 0) if uniform else 0
    population_statement = (
        _build_population_statement(
            total_exposed_users, shared_route_count, shared_proven_count
        )
        if uniform
        else ""
    )

    return {
        "top_users": top_users,
        "buckets": buckets,
        "total_exposed_users": total_exposed_users,
        "max_reachable": max_reachable,
        "uniform": uniform,
        "is_ranked": not uniform,
        "population_statement": population_statement,
        "shared_route_count": shared_route_count,
        "shared_proven_count": shared_proven_count,
    }


def _build_population_statement(
    total_exposed: int, route_count: int, proven_count: int
) -> str:
    """Return the honest population sentence for the uniform-exposure case.

    Client-safe, human-grade English (no em-dash, no percentage): states that
    exposure is uniform across the whole ordinary population, so the finding is
    the population rather than a ranking of interchangeable accounts. The
    hardening advice it invites is population-level (fix the shared chain), never
    "add these specific accounts to Protected Users".

    **Names its own population.** The report prints this within a page of the
    Tier-0 reach figure, which spans every enabled domain account in scope and
    counts only the routes landing on a Tier 0 host or the domain object. The two
    therefore carry different numbers by design, and an unqualified "all N users
    share the same exposure" under a zero in that figure reads as the report
    contradicting itself. Saying which accounts this one counts (ordinary,
    non-administrative, holding at least one route) lets a reader hold both
    without either number changing. Deliberately layout-neutral: no "above" or
    "below", because LITE omits the Tier-0 card at zero and the web CTEM orders
    its panels independently.

    **The single-route case gets its own lead.** With one shared route the
    uniformity is the whole finding and a ranking would separate nothing, so the
    sentence leads with the shared chain and the fact that closing it clears the
    whole population. Nothing is softened: one route to Tier 0 held by every
    ordinary account is still the headline.
    """
    # Always plural: the caller builds this only when exposure is uniform, which
    # requires at least two exposed accounts (one account is a ranking of one).
    population = tr(
        "{total} ordinary, non-administrative accounts with at least one route",
        total=format_int(total_exposed),
    )
    proven_clause = ""
    if proven_count > 0:
        # "them" already refers to the routes, so the noun is not repeated:
        # "2 of them validated end to end", not "2 of them routes validated".
        proven_clause = trn(
            ", {n} of them validated end to end",
            ", {n} of them validated end to end",
            proven_count,
            n=format_int(proven_count),
        )
    if route_count == 1:
        return tr(
            "All {population} hold the same route{proven}, so none of "
            "them is less exposed than another and ranking them would separate "
            "nothing. A single shared chain carries the whole population, and "
            "closing it clears the exposure for all {total}.",
            population=population,
            proven=proven_clause,
            total=format_int(total_exposed),
        )
    return tr(
        "There is no low-risk ordinary account here: all {population} reach the "
        "same {routes}{proven}. Harden the shared "
        "chains the whole population funnels through rather than any single "
        "account.",
        population=population,
        routes=trn("{n} compromise route", "{n} compromise routes", route_count, n=format_int(route_count)),
        proven=proven_clause,
    )
