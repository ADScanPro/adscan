"""Which fixes eliminate the most attack paths — one derivation, both tiers.

Every ADscan document that answers *"if I fix one thing, how many compromise
routes close?"* reads its numbers from here: the free exposure report's choke-point
table, the paid deliverable's "Attack Technique Priorities" ranking, the remediation
roadmap document, and the web CTEM's remediation page.

WHY THIS MODULE EXISTS
----------------------
That question used to be derived twice — once in
:mod:`adscan_internal.services.attack_surface_analysis` for LITE and once in
:mod:`adscan_internal.pro.reporting.remediation_engine` for PRO — and the two copies
drifted. The paid report ranked the built-in nesting ``DOMAIN ADMINS ∈
ADMINISTRATORS`` as a client's second remediation priority, twenty paths and 65% of
the total, advising them to remove a membership Windows will not let them remove.
The free report was correct, because only its copy filtered group memberships. A
shared predicate closed that one hole; this module closes the class it belonged
to. Which edges a client can actually change is now decided per EDGE INSTANCE by
:mod:`~adscan_internal.services.remediability` — a relation-name filter
suppressed every ``MemberOf``, including the 48% that are an ordinary
``Remove-ADGroupMember`` away, and admitted every ``DCSync``, including the ones
held by a domain controller that cannot give them up.

WHAT IS SHARED AND WHAT IS NOT
------------------------------
Shared (here): normalising a path's status, deciding whether a path describes
client exposure at all, reading a path's distinct techniques from whichever shape
the caller holds, excluding steps the client cannot change, counting paths and
principals and proven executions per technique, and joining the attack-step
catalog's remediation and MITRE metadata.

Not shared (per document): how the ranking is *scored and presented*. PRO weights
path coverage against blast radius, severity and exploitation evidence into an
impact score and ranks on it; LITE shows the coverage arithmetic and leaves the
"how" to the paid deliverable. Those live with their documents, over one derivation.

INPUT SHAPES
------------
Two path shapes reach this module and both are accepted, because the callers
genuinely hold different records:

* the persisted snapshot / attack-graph record — carries ``relations`` *and*
  ``steps``, plus ``nodes``, ``source`` and ``status``;
* the report/web render record — carries only ``steps`` (each a mapping with an
  ``action``), plus ``status``.

``steps`` is preferred when present and ``relations`` is the fallback, so a caller
holding either one gets the same answer. On a real workspace the two agree edge for
edge; ``relations`` exists for records that never carried step detail.
"""

from __future__ import annotations


import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from adscan_core.reporting.i18n import trn
from adscan_core.reporting.user_exposure_ranking import affected_user_key
from adscan_internal.services.attack_relation_labels import (
    format_business_relation_label,
)
from adscan_internal.services.path_state import carries_client_exposure
from adscan_internal.services.remediability import (
    classify_edge_remediability,
    remediability_for_step,
    remediability_in_chain,
)


__all__ = [
    "TechniquePriority",
    "compute_inherent_techniques",
    "compute_technique_priorities",
    "complexity_rank",
    "carries_client_exposure",
    "domain_affected_user_total",
    "iter_domain_tagged_paths",
    "normalize_path_status",
    "path_technique_keys",
    "status_for_severity",
    "status_severity",
    "technique_label",
]


# ── Status vocabulary ─────────────────────────────────────────────────────────
#
# Attack PATH display statuses, collapsed onto the buckets the remediation
# ranking distinguishes. Lower severity number = worse.
#
# `partial` is its OWN bucket, never folded into `attempted` or `theoretical`: a
# chain with at least one proven step is demonstrated evidence, and flattening it
# hides exactly the validation the product sells (CLAUDE.md § Nomenclature
# Standard, "Status vocabularies").
#
# `unsupported` / `unavailable` / `closed_by_configuration` sit BELOW
# `theoretical` rather than above `attempted`. They are not degrees of exposure:
# the first two are an ADscan data gap and the third is observed hardening, so
# labelling a technique "unsupported" when it also carries theoretical routes
# reads as a worse finding than it is. Nothing they touch reaches a remediation
# row (see `carries_client_exposure`); the ordering only governs how a mixed
# census is displayed.

_STATUS_SEVERITY: dict[str, int] = {
    "exploited": 0,
    "success": 0,
    "succeeded": 0,
    "domain_compromised": 0,
    "partial": 1,
    "blocked": 2,
    "attempted": 3,
    "failed": 3,
    "error": 3,
    "theoretical": 4,
    "unsupported": 5,
    "unavailable": 5,
    "closed_by_configuration": 6,
}

#: Inverse of the normalised buckets, for rendering ``worst_status``.
_SEVERITY_TO_STATUS: dict[int, str] = {
    0: "exploited",
    1: "partial",
    2: "blocked",
    3: "attempted",
    4: "theoretical",
    5: "unsupported",
    6: "closed_by_configuration",
}

#: How much exploitation EVIDENCE a path status carries, for the paid ranking's
#: impact score. Distinct from ``_STATUS_SEVERITY``, which orders how bad a
#: status is to display: a safety abstention is a serious finding but proves no
#: execution, so it weighs the same as a theoretical hop here.
#:
#: ``partial`` sits at the top with ``exploited`` because both rest on execution
#: ADscan actually performed — a partially-validated chain has a demonstrated
#: segment, which is a different kind of fact from "we tried and nothing landed".
#: How far the execution got is carried by ``exploited_paths``, not by this
#: weight.
_STATUS_EVIDENCE_WEIGHT: dict[str, int] = {
    "exploited": 3,
    "partial": 3,
    "attempted": 2,
    "theoretical": 1,
    "blocked": 1,
}

_COMPLEXITY_ORDER: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "very_high": 3,
}


def normalize_path_status(raw: Any) -> str:
    """Collapse any attack-path status token onto one of five display buckets.

    Args:
        raw: A raw status from a snapshot record, a render record, or a
            :class:`~adscan_internal.services.path_state.PathState` value.

    Returns:
        One of ``exploited`` / ``blocked`` / ``unsupported`` / ``attempted`` /
        ``theoretical``. Unknown tokens read as ``theoretical`` — the ranking must
        never claim evidence it does not have.
    """
    token = str(raw or "theoretical").strip().lower()
    return _SEVERITY_TO_STATUS.get(_STATUS_SEVERITY.get(token, 4), "theoretical")


def status_severity(status: str) -> int:
    """Return the display severity of a status; lower is worse."""
    return _STATUS_SEVERITY.get(str(status or "").strip().lower(), 4)


def status_for_severity(severity: int) -> str:
    """Return the display bucket a severity number stands for.

    The inverse of :func:`status_severity`, for callers that accumulate the
    worst severity across a set of paths and then need to name it.
    """
    return _SEVERITY_TO_STATUS.get(int(severity), "theoretical")


def complexity_rank(complexity: str) -> int:
    """Return the sort rank of a remediation complexity; lower is cheaper."""
    return _COMPLEXITY_ORDER.get(str(complexity or "").strip().lower(), 1)


def technique_label(technique: str) -> str:
    """Return the client-facing name of one technique.

    Delegates to the business-headline SSOT
    (:func:`~adscan_internal.services.attack_relation_labels.format_business_relation_label`),
    which renders ``"Replicate Directory Secrets (DCSync)"`` — the phrase an
    executive reads, the token an engineer verifies. Before this, each tier kept
    its own map: the paid ranking said ``"DCSync (Domain Replication)"`` while the
    same document's path steps said ``"Replicate Directory Secrets (DCSync)"``, and
    the web panel fell through to the bare token ``"dumplsa"``.
    """
    raw = str(technique or "").strip()
    if not raw:
        return ""
    try:
        label = format_business_relation_label(raw)
    except Exception:  # pragma: no cover - defensive; a label is never fatal
        label = ""
    # The raw relation token, verbatim. The label SSOT already returns the token
    # for a relation it does not carry, so this branch is reached only when the
    # call raised; prettifying the token by English title case would be the one
    # word of the row a Spanish reader could not place.
    return label or raw


def finding_technique_labels(key: str) -> set[str]:
    """Return the client-facing technique labels a finding key can appear as.

    Resolves the finding's graph-relation aliases via the affected-assets SSOT
    (:func:`~adscan_internal.services.affected_assets._relation_aliases_for_vulnerability`),
    then names each alias through :func:`technique_label` — the SAME business-
    headline vocabulary the ``remediation_start_here`` rows carry. A posture
    finding with no graph edge (LDAP signing, RC4, NTLM) resolves to no path-
    technique label and so never matches a priority row. Best-effort: any failure
    yields an empty set.

    This is the ONE mapper both paid deliverables share to align a finding with
    the paths-broken ranking, so the Security Assessment Report and the Hardening
    Playbook can never disagree about which finding a priority row names.
    """
    try:
        from adscan_internal.services.affected_assets import (  # noqa: PLC0415
            _relation_aliases_for_vulnerability,
        )
    except Exception:  # noqa: BLE001 — a missing SSOT degrades to "not on path"
        return set()

    labels: set[str] = set()
    for alias in _relation_aliases_for_vulnerability(str(key or "")):
        label = technique_label(alias)
        if label:
            labels.add(label)
    return labels


def order_findings_by_priority(
    findings: Sequence[Mapping[str, Any]],
    priority_labels: Sequence[str],
) -> list[Any]:
    """Order findings to match the paths-broken priority ranking. Stable.

    ``priority_labels`` is the ordered technique-label list the paths-broken
    ranking produces (``remediation_start_here`` rows, or the ``action_label`` of
    :func:`compute_technique_priorities`). Every finding whose technique matches a
    priority row leads, in priority order — a finding's rank is the MINIMUM
    priority index across its matching labels (via :func:`finding_technique_labels`).
    Findings that match no priority row follow, keeping their incoming order (the
    caller's severity/CVSS order), so nothing is dropped and off-path ordering is
    unchanged.

    Returns a new list of the SAME finding objects; the input is never mutated.
    When ``priority_labels`` is empty the input order is preserved verbatim, so a
    workspace with no persisted ranking degrades to the legacy severity order.
    """
    label_rank: dict[str, int] = {}
    for idx, label in enumerate(priority_labels):
        lbl = str(label or "").strip()
        if lbl and lbl not in label_rank:
            label_rank[lbl] = idx
    findings_list = list(findings)
    if not label_rank:
        return findings_list
    unmatched_rank = len(label_rank)

    def _rank(finding: Any) -> int:
        key = ""
        if isinstance(finding, Mapping):
            key = str(finding.get("key") or "")
        matched = [label_rank[lbl] for lbl in finding_technique_labels(key) if lbl in label_rank]
        return min(matched) if matched else unmatched_rank

    return [
        finding
        for _, finding in sorted(
            enumerate(findings_list), key=lambda pair: (_rank(pair[1]), pair[0])
        )
    ]


def finding_priority_rank(finding: Mapping[str, Any], priority_labels: Sequence[str]) -> int | None:
    """Return a finding's 1-based ADscan-Priority position, or ``None`` if off-path.

    The position is derived from the SAME ``priority_labels`` order
    :func:`order_findings_by_priority` sorts by: the finding's rank is the minimum
    matching priority index, expressed 1-based. A finding whose technique is not on
    any validated-path priority row returns ``None`` (it has no paths-broken rank).
    """
    label_rank: dict[str, int] = {}
    for idx, label in enumerate(priority_labels):
        lbl = str(label or "").strip()
        if lbl and lbl not in label_rank:
            label_rank[lbl] = idx
    if not label_rank:
        return None
    key = str(finding.get("key") or "") if isinstance(finding, Mapping) else ""
    matched = [label_rank[lbl] for lbl in finding_technique_labels(key) if lbl in label_rank]
    return min(matched) + 1 if matched else None


# ── Reading one path ──────────────────────────────────────────────────────────


def _step_action(step: Any) -> str:
    """Return the relation a step exercises, from either step shape."""
    if isinstance(step, Mapping):
        for key in ("action", "relation", "type"):
            value = step.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""
    if isinstance(step, str):
        return step.strip()
    return ""


def _step_source_label(step: Any, *, report_domain: str = "") -> str:
    """Return the principal that HOLDS the privilege this step exercises.

    The holder is the step's SOURCE: the object a client acts on when the fix is
    "revoke this from that account". Read from the step's own details (the shape
    the engine stamps) so it is the real principal, never a label composed here.

    The result is CLIENT-FACING — it names the holder in the ranked remediation
    row the report and the web CTEM both show — so it goes through the prose
    humanization SSOT. That is what keeps the synthetic ``@WELLKNOWN`` realm, a
    shouting ``NAME@DOMAIN`` UPN and a bare ``S-1-5-…`` SID out of a label a
    client reads. The value is display-only (never a matching or lookup key), so
    humanizing it here is safe for every consumer.

    Args:
        step: One attack-path step, in either accepted shape.
        report_domain: The report's own domain, so an intra-domain ``@realm``
            suffix is stripped while a genuinely foreign realm is kept for
            disambiguation. Prefer the step's own stamped domain when it has one.
    """
    return _step_principal_label(step, side="source", report_domain=report_domain)


def _step_target_label(step: Any, *, report_domain: str = "") -> str:
    """Return the principal this step ACTS ON (its target), humanized like the source.

    A configuration fix names the target, not the holder: "Move {target} to a
    group managed service account" for a roasted account. Same reading and
    humanization as :func:`_step_source_label`.
    """
    return _step_principal_label(step, side="target", report_domain=report_domain)


#: The detail and step keys each side of a step is read from, in preference order.
_SIDE_KEYS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "source": ("source", ("source_samaccountname", "from", "source"), ("from", "source")),
    "target": ("target", ("target_samaccountname", "to", "target"), ("to", "target")),
}


def _step_principal_label(step: Any, *, side: str, report_domain: str = "") -> str:
    """One side of a step as the client-facing principal name (see the two callers)."""
    if not isinstance(step, Mapping):
        return ""
    prefix, detail_keys, step_keys = _SIDE_KEYS[side]
    details = step.get("details")
    raw = ""
    samaccountname = ""
    kind = ""
    if isinstance(details, Mapping):
        samaccountname = str(details.get(f"{prefix}_samaccountname") or "").strip()
        kind = str(details.get(f"{prefix}_kind") or "").strip()
        stamped_domain = str(details.get("domain") or "").strip()
        if stamped_domain:
            report_domain = stamped_domain
        for key in detail_keys:
            value = details.get(key)
            if isinstance(value, str) and value.strip():
                raw = value.strip()
                break
    if not raw:
        for key in step_keys:
            value = step.get(key)
            if isinstance(value, str) and value.strip():
                raw = value.strip()
                break
    if not raw:
        return ""
    try:
        from adscan_internal.services.well_known_principals import (
            humanize_principal_for_prose,
        )

        return humanize_principal_for_prose(
            label=raw,
            samaccountname=samaccountname,
            kind=kind,
            report_domain=report_domain,
        )
    except Exception:  # pragma: no cover - humanization is best-effort
        return raw


def path_technique_keys(path: Mapping[str, Any]) -> list[str]:
    """Return the distinct remediable technique keys one path exercises.

    Deduplicated, status-filtered and structural-filtered, in path order. All
    three matter:

    * A chain that uses ``GenericWrite`` twice is still one path. Counting the
      repeat pushed ``paths_eliminated`` above the number of paths that exist,
      which reads as nonsense beside a percentage.
    * A path that describes no client exposure — their configuration already
      closed the avenue, or ADscan had no surface to walk it — exercises nothing
      anyone should be asked to fix, so it yields no keys at all. Predicate:
      :func:`carries_client_exposure`.
    * A step the client cannot change is not a fix. That verdict belongs to the
      EDGE INSTANCE, not the relation: most group memberships are removable and
      most directory-replication rights are not, and the relation name cannot
      tell the two apart. SSOT:
      :mod:`~adscan_internal.services.remediability`, whose verdict the engine
      stamps onto every display-path step at derivation time (where the graph
      nodes are in hand). A step with no stamp — a snapshot record, or the web's
      thinner path shape — falls back to what the relation alone supports, which
      keeps a group membership suppressed rather than guessing.

    A technique survives when ANY instance of it on this path is remediable, so
    a domain where ``MemberOf`` is sometimes ``DOMAIN ADMINS ∈ ADMINISTRATORS``
    and sometimes ``BB.MORGAN ∈ IT`` reports the second without resurrecting the
    first.

    This function is where "what could a client fix on this path" is decided,
    so every consumer of the ranking reads the same answer. Filtering here
    rather than inside the ranking loop keeps any future per-path walk (a cover
    union, a drill-down) from counting a path the ranking has written off.

    Keys stay as the lower-cased edge token the record carries; catalog lookups
    normalise separately, so two spellings of one technique are two rows here
    exactly as they are two rows in the attack path.
    """
    if not carries_client_exposure(path.get("status")):
        return []

    ordered: list[str] = []
    seen: set[str] = set()

    def _add(raw: Any, step: Any = None) -> None:
        key = str(raw or "").strip().lower()
        if not key or key in seen:
            return
        verdict = remediability_for_step(step) or classify_edge_remediability(key)
        if not verdict.is_remediable:
            return
        seen.add(key)
        ordered.append(key)

    steps = path.get("steps")
    if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes)) and steps:
        saw_action = False
        for step in steps:
            action = _step_action(step)
            if action:
                saw_action = True
            _add(action, step)
        if saw_action:
            # Every action on this path was read, and any that survived are in
            # `ordered`. Falling through to `relations` here would re-read the
            # SAME edges without their endpoint facts and resurrect the ones the
            # instance rules just excluded.
            return ordered
        # A step shape we do not recognise yielded no actions at all — fall
        # through to `relations` rather than reporting the path as technique-free.

    relations = path.get("relations")
    if isinstance(relations, Sequence) and not isinstance(relations, (str, bytes)):
        for relation in relations:
            _add(relation)
    return ordered


def _normalize_account_population(
    account_population: Iterable[str] | None,
) -> set[str] | None:
    """The account population as reach-comparison keys, or ``None`` when absent.

    The names come from the account-population SSOT (``resolve_account_population``,
    which already excludes inter-domain trust and managed service accounts), keyed
    through :func:`affected_user_key` so they meet the tier map's own keys.
    """
    if account_population is None:
        return None
    keys = {affected_user_key(name) for name in account_population if isinstance(name, str) and name.strip()}
    return keys or None


def _build_domain_tier2_set(
    paths: Iterable[Mapping[str, Any]],
    account_population: Iterable[str] | None = None,
) -> set[str] | None:
    """The DOMAIN-level ordinary Tier-2 user set, from every path's tier map.

    Aggregates ``meta.affected_users_tier_map`` across ALL paths and returns the
    accounts graded ``tier2`` (lower-cased). This must be domain-level, not
    per-path: only the broad-group paths (a handful) resolve full membership and
    carry a tier map, while the many single-user paths carry none — so a per-path
    filter would leak every single-user path's account. Aggregating gives the one
    ordinary-Tier-2 population the exposure-KPI headline counts (its "N of M
    standard users" figure). Returns ``None`` when NO path carries any tier data
    (an old snapshot) so callers degrade to an unfiltered union rather than a zero
    reach; returns a (possibly empty) set otherwise.

    ``account_population`` (when given, the sAMAccountNames from the account-
    population SSOT) is intersected with the result, so a principal a path reaches
    that is NOT a member of the domain's account population — an inter-domain
    trust account such as ``PARENT$`` that a cross-domain route touches — is
    dropped. Without it the reach set over-counts against the exposure KPI, which
    filters through that population (measured on a North GOAD run: 16 vs the KPI's
    15, the trust account the difference). The KPI is the canonical figure, so the
    reach must read the same population.
    """
    population_keys = _normalize_account_population(account_population)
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
    if not saw_tier_data:
        return None
    if population_keys is not None:
        result &= population_keys
    return result


def _path_affected_users(
    path: Mapping[str, Any], tier2_set: set[str] | None = None
) -> set[str]:
    """Return the distinct ordinary **Tier-2** users one path exposes, lower-cased.

    The set is read from the path record's ``meta.affected_users`` and FILTERED to
    ``tier2_set`` — the DOMAIN-level ordinary Tier-2 population the caller built once
    via :func:`_build_domain_tier2_set` (the SAME "ordinary (non-administrative)
    user" population the exposure-KPI headline counts, its "N of M standard users
    hold a reachable path" figure). A Tier-0 account (already privileged — its "path
    to Tier 0" is meaningless and the KPI explicitly excludes it) and any account
    not in the ordinary-Tier-2 set are dropped, so the reach numerator/denominator
    agree with the KPI's ordinary figure instead of the raw affected set (which
    mixes Tier-0 + untiered accounts). Lower-cased so ``SVC_TGS`` and ``svc_tgs``
    fold to one person, which keeps the per-technique union and the domain union
    self-consistent (one account once).

    ``tier2_set`` is ``None`` ONLY when the whole domain carried no tier data (an
    old snapshot that predates the stamp); the list is then kept UNFILTERED — a
    best-effort degrade so an old workspace still ranks rather than collapsing to
    zero reach. Returns an empty set when there is no ``meta.affected_users`` at
    all; never raises.
    """
    meta = path.get("meta")
    if not isinstance(meta, Mapping):
        return set()
    users = meta.get("affected_users")
    if not isinstance(users, (list, tuple, set)):
        return set()
    # One key for both sides: the affected list names an account bare or as its
    # graph label (``ADSCAN@CORP.EXAMPLE``), the tier map names it bare.
    names = {affected_user_key(u) for u in users if isinstance(u, str) and u.strip()}
    if tier2_set is not None:
        return names & tier2_set
    return names


# --------------------------------------------------------------------------- #
# The exposure of a listing: one measure for the plan, the simulation and the
# report. Public on purpose: no surface re-derives a piece of it.
# --------------------------------------------------------------------------- #

#: The evidence weight of a route by its display status (see the table above).
STATUS_EVIDENCE_WEIGHT: Mapping[str, int] = _STATUS_EVIDENCE_WEIGHT


def account_population_keys(account_population: Iterable[str] | None) -> set[str] | None:
    """The report's account population as comparison keys, or ``None`` when absent."""
    return _normalize_account_population(account_population)


def route_evidence_weight(path: Mapping[str, Any]) -> int:
    """How much evidence one OPEN route carries: 3 run end to end or partly, 2 attempted, 1 otherwise.

    A status the table does not grade (a step ADscan has no surface to run)
    weighs 1: the route is open, and nothing was demonstrated on it.
    """
    return _STATUS_EVIDENCE_WEIGHT.get(normalize_path_status(path.get("status")), 1)


def route_starting_accounts(
    path: Mapping[str, Any], population_keys: set[str] | None = None
) -> set[str]:
    """The accounts that can START one route, inside the report's population.

    ``meta.affected_users`` (the membership SSOT's expansion of the route's
    source: every account for a route from a broad group, one for a route from a
    named account), intersected with ``population_keys`` when given so the count
    is over the same population the report states. Unfiltered when the caller
    has no population.
    """
    accounts = _path_affected_users(path, None)
    return accounts & population_keys if population_keys is not None else accounts


def listing_account_routes(
    routes: Iterable[Mapping[str, Any]], population_keys: set[str] | None = None
) -> int:
    """How many (account, route) pairs a set of open routes holds.

    Each open route counts once per account that can start it
    (:func:`route_starting_accounts`, inside the report's population). The
    difference between two listings is what a change removed: a route closed for
    everyone removes all its accounts, a route narrowed from 100 accounts to 1
    removes 99 (the route it was is gone, the one it became counts 1), and a
    route that comes into view adds its own.
    """
    return sum(
        len(route_starting_accounts(route, population_keys))
        for route in routes
        if isinstance(route, Mapping)
    )


def route_exposure_weight(
    route: Mapping[str, Any], population_keys: set[str] | None = None
) -> float:
    """The weight of ONE open route, from the per-instance severity model's factors.

    ``reach(accounts that can start it) x product of each step's likelihood``,
    the same reach brackets and the same likelihood (executed steps 1.0, the
    others discounted by the technique's exploitability) that grade a finding's
    instances (``adscan_core.severity_model.route``, spec 2026-12-07 section 7).
    One model orders the plan and grades the findings. A route nobody in the
    population can start weighs 0, like a closed one.
    """
    from adscan_core.severity_model.route import route_weight  # noqa: PLC0415

    starters = route_starting_accounts(route, population_keys)
    if not starters:
        return 0.0
    population = len(population_keys) if population_keys is not None else len(starters)
    return route_weight(
        starting_accounts=len(starters),
        population=population,
        steps=_route_steps_for_weight(route),
    )


def _route_steps_for_weight(route: Mapping[str, Any]) -> list[Any]:
    """One ``RouteStep`` per step: its technique and what this run observed of it."""
    from adscan_core.severity_model import evidence_for_status  # noqa: PLC0415
    from adscan_core.severity_model.route import RouteStep  # noqa: PLC0415
    from adscan_core.severity_model.tables import Evidence  # noqa: PLC0415

    route_status = normalize_path_status(route.get("status"))
    route_evidence = (
        Evidence.PROVEN
        if route_status == "exploited"
        else Evidence.ATTEMPTED
        if route_status == "attempted"
        else Evidence.THEORETICAL
    )
    steps = route.get("steps")
    out: list[Any] = []
    if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes)):
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            technique = str(step.get("action") or step.get("relation") or "")
            if technique.strip().lower() == "memberof":
                continue
            status = step.get("status")
            evidence = evidence_for_status(status) if status else route_evidence
            out.append(RouteStep(technique=technique, evidence=evidence))
    return out or [RouteStep(technique="", evidence=route_evidence)]


def listing_exposure(
    routes: Iterable[Mapping[str, Any]], population_keys: set[str] | None = None
) -> float:
    """The exposure of a set of open routes: the sum of :func:`route_exposure_weight`.

    The ONE definition, for the plan, the simulation and any report figure.
    Always measured over a REAL listing (today's, a change's own build, a point
    of a plan, a simulated selection); never estimated from how many routes a
    step appears in. Rounded to two decimals so stored figures compare equal.
    """
    total = sum(
        route_exposure_weight(route, population_keys) for route in routes if isinstance(route, Mapping)
    )
    return round(total, 2)


def _path_source_kind(path: Mapping[str, Any]) -> str:
    """Return the object kind of the principal a path STARTS from, lower-cased.

    Read from the first step's ``details.source_kind``, which the engine stamps
    from the graph node (directory data, never the name's shape). ``""`` when the
    record does not carry it.
    """
    steps = path.get("steps")
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)) or not steps:
        return ""
    first = steps[0]
    details = first.get("details") if isinstance(first, Mapping) else None
    if not isinstance(details, Mapping):
        return ""
    return str(details.get("source_kind") or "").strip().lower()


def domain_affected_user_total(
    paths: Iterable[Mapping[str, Any]],
    account_population: Iterable[str] | None = None,
) -> int:
    """Return the size of the UNION of ``meta.affected_users`` over all paths.

    The domain denominator for the affected-user REACH metric. Numerator (a
    technique's per-technique union) and denominator (this) come from the SAME
    ``_path_affected_users`` source, so reach_pct is self-consistent by
    construction — never crossed with the ``tier2_exposure_total`` /
    ``affected_principal_count`` populations (the documented two-denominator trap
    in :mod:`adscan_internal.services.exposure_score_service`). Overlap-honest: a
    user counted in ten paths is one person here.
    """
    materialized = [p for p in (paths or ()) if isinstance(p, Mapping)]
    tier2_set = _build_domain_tier2_set(materialized, account_population)
    union: set[str] = set()
    for path in materialized:
        union |= _path_affected_users(path, tier2_set)
    return len(union)


def _path_principal(path: Mapping[str, Any]) -> str:
    """Return the normalised principal a path starts from, or ``""``."""
    source = path.get("source")
    if not isinstance(source, str) or not source.strip():
        nodes = path.get("nodes")
        if isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)):
            for node in nodes:
                if isinstance(node, str) and node.strip():
                    source = node
                    break
    return str(source or "").strip().upper()


def _path_domain(path: Mapping[str, Any], fallback: str) -> str:
    """Return the domain a path belongs to."""
    for key in ("_domain", "domain"):
        value = path.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def iter_domain_tagged_paths(
    domains_data: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Flatten ``[{name, attack_paths}, …]`` into paths tagged with their domain.

    The adapter for callers that hold the per-domain report structure. Tagging
    rather than passing the domain alongside keeps one code path for both inputs,
    and keeps the domain attached to the path when a caller concatenates several
    domains' lists — the shape in which a multi-domain forest reaches the report.
    """
    tagged: list[dict[str, Any]] = []
    for domain_data in domains_data or ():
        if not isinstance(domain_data, Mapping):
            continue
        domain_name = str(domain_data.get("name") or "")
        for path in domain_data.get("attack_paths") or ():
            if not isinstance(path, Mapping):
                continue
            record = dict(path)
            record.setdefault("_domain", domain_name)
            tagged.append(record)
    return tagged


# ── The result ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TechniquePriority:
    """One attack technique, and what fixing it would close.

    Every figure any tier shows about a technique is here. A document picks the
    columns it renders and adds its own ordering; none of them recompute a figure.
    """

    #: The edge token as the attack graph emits it, lower-cased (``"dcsync"``).
    technique: str
    #: Client-facing name from the business-headline SSOT.
    label: str
    #: Attack paths this technique appears in.
    paths_affected: int
    #: Paths in the whole analysed set, the denominator of :attr:`share`.
    total_paths: int
    #: Distinct principals whose paths use this technique. "12 paths" is abstract;
    #: "12 paths, 9 accounts" is the number a client acts on.
    affected_principals: int
    #: Paths using this technique that ADscan executed end to end.
    exploited_paths: int
    #: Domains the technique was seen in, sorted.
    domains: tuple[str, ...]
    #: Worst path status among those paths, as a display bucket.
    worst_status: str
    #: Numeric form of :attr:`worst_status`; lower is worse.
    worst_status_severity: int
    #: Strongest exploitation evidence among the affected paths (3 proven … 1 none).
    max_status_weight: int
    remediation_complexity: str
    remediation_complexity_rank: int
    remediation_effort: str
    #: Remediation rendered against a representative step, so ``{source}`` and
    #: ``{target}`` reach the client as real principal names.
    remediation_steps: tuple[str, ...]
    can_fully_mitigate: bool
    mitre_technique_id: str | None
    mitre_technique_name: str | None
    #: Distinct affected USERS this technique exposes — the size of the UNION of
    #: each affected path's ``meta.affected_users``. This is the LEAD remediation
    #: metric (a fix whose technique is exposed to 1,172 people outranks one that
    #: breaks more graph paths but touches fewer people). Overlap-honest: it is a
    #: set union, so it is never summed across techniques (Kerberoast and ESC8 can
    #: both cover the same population). ``0`` when the paths carry no
    #: ``meta.affected_users`` (an older snapshot), which degrades reach to the
    #: legacy path-count lead rather than fabricating a number.
    reach_users: int = 0
    #: The distinct object kinds (``user`` / ``group`` / ``computer`` / ...) of the
    #: principals this technique's paths START from, sorted. ``"unknown"`` stands
    #: for a path whose record carries no source kind. The copy reads it to say
    #: where a fix's paths originate; it never assumes a kind.
    source_kinds: tuple[str, ...] = ()
    #: The HOLDER-aware remediation verdict, taken from the instance of this
    #: technique the client can actually CHANGE, not from the technique itself.
    #:
    #: Remediability is a property of the holder, not of the technique: directory
    #: replication is how a domain controller works and cannot be revoked from
    #: it, while the identical right on a line-of-business application server is
    #: an ACE somebody added and somebody can remove. Reading
    #: :attr:`can_fully_mitigate` and :attr:`remediation_effort` from the
    #: technique catalog alone threw that distinction away, and the copy then read
    #: "nothing to do here" on a finding whose single fix was to revoke one ACE.
    #:
    #: ``remediability_kind`` is a ``RemediationKind`` value,
    #: ``remediability_verb`` the imperative sentence naming the change, and
    #: ``holder_label`` the principal that HOLDS the privilege (the object a
    #: client acts on). All three are ``""`` when no step carried the engine's
    #: stamp, which degrades to the technique-level guidance rather than
    #: inventing a holder.
    remediability_kind: str = ""
    remediability_verb: str = ""
    holder_label: str = ""
    #: How many DISTINCT changes the remediable instances of this technique call
    #: for (one per holder change: robb.stark out of Administrators, wang.xm out
    #: of a custom group...). A row standing for four removals is not "closed in
    #: one change", and a surface that says so contradicts its own work order.
    #: ``0`` when no instance carried the engine's stamp, so the count is unknown
    #: and no surface may claim a single change.
    holder_change_count: int = 0
    #: The holders whose change the ranked row's sentence NAMES (the same changes
    #: ``remediability_verb`` lists, at most :data:`MAX_HOLDER_CHANGES`). Read by
    #: the credential-testing decoration to tell the accounts the row already
    #: names from the other accounts of the same technique.
    named_holders: tuple[str, ...] = ()
    #: For a technique whose steps act through a writable Group Policy object
    #: (its control right, or the GPOImmediateTask step itself): the widest such
    #: GPO's reach view (counts and link sites, never a computer list), so the
    #: row can say how many computers the fix protects beyond the one route.
    #: ``None`` for every other technique.
    gpo_reach: dict[str, Any] | None = None

    @property
    def share(self) -> float:
        """Fraction of all analysed paths this technique appears in."""
        return self.paths_affected / self.total_paths if self.total_paths else 0.0

    @property
    def share_pct(self) -> int:
        """:attr:`share` as a whole percentage, the form both documents print."""
        return round(self.share * 100)


# ── The derivation ────────────────────────────────────────────────────────────


def _with_assessed_domain(step: Mapping[str, Any], domain: str) -> dict[str, Any]:
    """Return a copy of ``step`` whose details carry the assessed domain.

    A sampled step is rendered OUTSIDE the path pipeline that normally stamps
    ``details["domain"]``, so the catalog could not resolve the NetBIOS prefix of
    a ``dsacls`` principal and a literal ``<domain_name>`` reached the Start Here
    block. The domain the path belongs to is known here; never overrides a
    domain the step already carries.
    """
    rendered = dict(step)
    details = rendered.get("details")
    details_map = dict(details) if isinstance(details, Mapping) else {}
    if domain and not str(details_map.get("domain") or "").strip():
        details_map["domain"] = domain
    rendered["details"] = details_map
    return rendered


def _path_gpo_reach_by_gpo(steps: Sequence[Any]) -> dict[str, dict[str, Any]]:
    """Each GPO on a path (by its step label) mapped to its reach view.

    Read from the path's ``GPOImmediateTask`` steps, whose details carry the view
    the reach edge was stamped with, so a control-right step onto the same GPO
    earlier in the path can name the same reach.
    """
    from adscan_core.reporting.gpo_reach_presentation import (  # noqa: PLC0415
        GPO_REACH_RELATION,
        reach_view_from_details,
    )

    by_gpo: dict[str, dict[str, Any]] = {}
    for step in steps:
        if not isinstance(step, Mapping) or _step_action(step).lower() != GPO_REACH_RELATION:
            continue
        details = step.get("details")
        view = reach_view_from_details(details)
        if view is None or not isinstance(details, Mapping):
            continue
        label = str(details.get("from") or "").strip().lower()
        if label:
            by_gpo[label] = view
    return by_gpo


def _step_gpo_reach(
    step: Mapping[str, Any], by_gpo: Mapping[str, dict[str, Any]]
) -> dict[str, Any] | None:
    """The GPO reach a step acts through, or ``None``.

    The ``GPOImmediateTask`` step carries it; a step whose TARGET is a Group Policy
    object (the control right over it) takes the reach of that GPO on the path.
    """
    from adscan_core.reporting.gpo_reach_presentation import (  # noqa: PLC0415
        reach_view_from_details,
    )

    details = step.get("details")
    if not isinstance(details, Mapping):
        return None
    own = reach_view_from_details(details)
    if own is not None:
        return own
    if str(details.get("target_kind") or "").strip().lower() != "gpo":
        return None
    return by_gpo.get(str(details.get("to") or "").strip().lower())


#: How many distinct holder changes a ranked row names before it summarises the
#: rest. Three keeps the row one short paragraph; the attack paths name the rest.
MAX_HOLDER_CHANGES = 3


def _principals_named_in(verb: str, candidates: Sequence[str]) -> list[str]:
    """The candidates the sentence ``verb`` actually names, in candidate order.

    Matched as whole names, case-insensitively, so ``jon`` never matches
    ``jon.snow``.
    """
    named: list[str] = []
    for name in candidates:
        text = str(name or "").strip()
        if not text or text in named:
            continue
        pattern = r"(?<![\w.$\\@-])" + re.escape(text) + r"(?![\w$\\@-]|\.\w)"
        if re.search(pattern, verb or "", re.IGNORECASE):
            named.append(text)
    return named


def _named_holders(state: Mapping[str, Any]) -> tuple[str, ...]:
    """The principals the row's sentence names, in the order it names them.

    Read from each shown change's sentence, not assumed to be its holder: a
    holder change ("Remove robb.stark from Administrators") names the holder,
    while a configuration change on the target ("Move jon.snow to a group
    managed service account", for a roast whose holder is Authenticated Users)
    names the target. A change whose sentence names neither keeps its holder,
    the value this field carried before it read the sentence.
    """
    changes = state.get("holder_changes") or {}
    ordered = sorted(
        enumerate(changes.items()),
        key=lambda item: (-len(item[1][1]["paths"]), item[0]),
    )
    names: list[str] = []
    for _index, (_verb, change) in ordered[:MAX_HOLDER_CHANGES]:
        named = list(change.get("named") or ())
        if not named:
            holder = str(change.get("holder") or "").strip()
            named = [holder] if holder else []
        for name in named:
            if name not in names:
                names.append(name)
    return tuple(names)


def _holder_action(state: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return ``(kind, verb, holder)`` for one technique row, from its instances.

    The row's action must cover the paths the row counts. One technique row can
    stand for several holders (``robb.stark`` in Administrators and two accounts
    in a custom group), and a row that named only the first told the client one
    change closes paths it does not. So the distinct changes are listed, the one
    closing the most paths first, up to :data:`MAX_HOLDER_CHANGES`, and any rest
    is summarised. ``kind`` and ``holder`` come from the leading change.

    With no change that can be named concretely, the verb is ``""`` and each
    surface falls back to the technique's catalog guidance.
    """
    changes = state.get("holder_changes") or {}
    ordered = sorted(
        enumerate(changes.items()),
        key=lambda item: (-len(item[1][1]["paths"]), item[0]),
    )
    if not ordered:
        return (
            str(state.get("first_kind") or ""),
            "",
            str(state.get("first_holder") or ""),
        )
    shown = [verb for _index, (verb, _change) in ordered[:MAX_HOLDER_CHANGES]]
    sentence = " ".join(shown)
    extra = len(ordered) - len(shown)
    if extra > 0:
        sentence += " " + trn(
            "The same change is needed for {n} more holder, named on the attack paths.",
            "The same change is needed for {n} more holders, named on the attack paths.",
            extra,
        )
    lead = ordered[0][1][1]
    return str(lead.get("kind") or ""), sentence, str(lead.get("holder") or "")


def compute_inherent_techniques(
    paths: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Return the techniques on client-exposure paths that need NO change, by design.

    A technique is listed when every instance of it on a path that carries
    client exposure is non-remediable AND inherent: how Active Directory works
    for that holder (a domain controller's replication right, a child domain's
    reach into its forest root). Those never become a ranked fix, and a report
    that lists them as findings owes the reader one sentence on why the work
    order skips them. A technique with even one remediable instance is not
    listed: it is a ranked row.

    Returns:
        ``[{"technique", "label", "why_not", "paths", "domains"}]``, the
        technique on the most paths first. ``why_not`` is the client-facing
        reason of the first inherent instance seen.
    """
    seen: dict[str, dict[str, Any]] = {}
    remediable: set[str] = set()
    for path in paths or ():
        if not isinstance(path, Mapping) or not carries_client_exposure(path.get("status")):
            continue
        path_domain = _path_domain(path, "")
        steps = path.get("steps")
        step_list = (
            list(steps)
            if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes))
            else []
        )
        counted_here: set[str] = set()
        for index, step in enumerate(step_list):
            key = _step_action(step).lower()
            if not key:
                continue
            verdict = remediability_in_chain(step_list, index) or classify_edge_remediability(key)
            if verdict.is_remediable:
                remediable.add(key)
                continue
            if not verdict.inherent:
                continue
            entry = seen.setdefault(
                key,
                {
                    "technique": key,
                    "label": technique_label(key),
                    "why_not": verdict.why_not,
                    "paths": 0,
                    "domains": set(),
                },
            )
            if key not in counted_here:
                entry["paths"] += 1
                counted_here.add(key)
            if path_domain:
                entry["domains"].add(path_domain)
    out = [
        {**entry, "domains": sorted(entry["domains"])}
        for key, entry in seen.items()
        if key not in remediable
    ]
    out.sort(key=lambda entry: -int(entry["paths"]))
    return out


def _catalog_metadata(
    technique: str, sample_step: Any, domain: str = ""
) -> dict[str, Any]:
    """Return remediation + MITRE metadata for one technique.

    Imported lazily: the attack-step catalog is a large module and the appliance
    backend imports this one for figures alone on paths where no catalog is
    present. A missing catalog degrades to neutral defaults rather than failing
    the ranking.
    """
    defaults: dict[str, Any] = {
        "remediation_complexity": "medium",
        "remediation_effort": "",
        "remediation_steps": (),
        "can_fully_mitigate": True,
        "mitre_technique_id": None,
        "mitre_technique_name": None,
    }
    try:
        from adscan_internal.services.attack_step_catalog import (  # noqa: PLC0415
            get_attack_step_entry,
            render_step_remediation,
        )
    except Exception:
        return defaults

    try:
        entry = get_attack_step_entry(technique)
    except Exception:
        entry = None
    if entry is None:
        return defaults

    steps: tuple[str, ...] = tuple(entry.remediation_steps or ())
    if isinstance(sample_step, Mapping):
        try:
            rendered = render_step_remediation(_with_assessed_domain(sample_step, domain))
        except Exception:
            rendered = []
        if rendered:
            steps = tuple(rendered)

    return {
        "remediation_complexity": entry.remediation_complexity or "medium",
        "remediation_effort": entry.remediation_effort or "",
        "remediation_steps": steps,
        "can_fully_mitigate": bool(entry.can_fully_mitigate),
        "mitre_technique_id": entry.mitre_technique_id,
        "mitre_technique_name": entry.mitre_technique_name,
    }


def compute_technique_priorities(
    paths: Iterable[Mapping[str, Any]],
    *,
    domain: str = "",
    total_paths: int | None = None,
    account_population: Iterable[str] | None = None,
) -> list[TechniquePriority]:
    """Rank the techniques that carry the most attack paths.

    Args:
        paths: Attack-path records in either accepted shape (see the module
            docstring). Records may carry ``_domain``; otherwise ``domain``
            applies. Non-mapping entries are skipped.
        domain: Domain to attribute paths that do not name one themselves.
        total_paths: Denominator for :attr:`TechniquePriority.share`. Defaults to
            the number of usable records. Pass it explicitly when the caller
            counted the paths itself, so the report's percentages match the path
            count printed beside them.

    Returns:
        One entry per remediable technique, ordered by paths covered, then by
        cheapest remediation, then by worst status. Ties keep the order the paths
        were traversed in, so two documents built from the same records agree row
        for row.

        Only paths that describe client exposure contribute
        (:func:`carries_client_exposure`), so a technique whose every path was
        closed by the client's own configuration — or that ADscan had no surface
        to walk — produces no entry at all. ``total_paths`` is unaffected: the
        denominator stays the path total the document prints beside the table.
    """
    accumulators: dict[str, dict[str, Any]] = {}
    counted = 0

    # The DOMAIN-level ordinary Tier-2 population, resolved ONCE so every path's
    # affected users filter to the SAME set the exposure-KPI headline counts. Only
    # the broad-group paths carry a tier map, so it must be aggregated across all
    # paths (a per-path filter leaks the single-user paths). Materialize the
    # iterable because we pass over it twice (build the set, then accumulate).
    materialized_paths = list(paths or ())
    tier2_set = _build_domain_tier2_set(materialized_paths, account_population)

    for path in materialized_paths:
        if not isinstance(path, Mapping):
            continue
        # Every usable record counts toward the denominator — the document still
        # lists the path — while a path carrying no client exposure yields no
        # techniques (``path_technique_keys``) and so touches no accumulator.
        counted += 1

        status = normalize_path_status(path.get("status"))
        severity = status_severity(status)
        evidence = _STATUS_EVIDENCE_WEIGHT.get(status, 1)
        path_domain = _path_domain(path, domain)
        principal = _path_principal(path)
        path_users = _path_affected_users(path, tier2_set)

        steps = path.get("steps")
        step_list = (
            list(steps)
            if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes))
            else []
        )

        path_gpo_reach = _path_gpo_reach_by_gpo(step_list)

        for technique in path_technique_keys(path):
            state = accumulators.get(technique)
            if state is None:
                state = {
                    "paths_affected": 0,
                    "principals": set(),
                    "affected_users": set(),
                    "source_kinds": set(),
                    "domains": set(),
                    "exploited_paths": 0,
                    "worst_severity": severity,
                    "max_evidence": 0,
                    "sample_step": None,
                    # Holder-aware remediation: every DISTINCT change the
                    # remediable instances of this technique call for, with the
                    # paths each one closes (see the holder loop below).
                    "holder_changes": {},
                }
                accumulators[technique] = state

            state["paths_affected"] += 1
            if principal:
                state["principals"].add(principal)
            # Accumulate the per-technique affected-USER union (the reach lead).
            # A set union, so a user on several of this technique's paths counts
            # once — the overlap-honesty rule.
            state["affected_users"] |= path_users
            state["source_kinds"].add(_path_source_kind(path) or "unknown")
            if path_domain:
                state["domains"].add(path_domain)
            if status == "exploited":
                state["exploited_paths"] += 1
            state["worst_severity"] = min(state["worst_severity"], severity)
            state["max_evidence"] = max(state["max_evidence"], evidence)

            # A representative step, used only to resolve the templated
            # remediation's {source}/{target} into real principals. Prefer one
            # carrying a details dict, where those names actually live; a step
            # without one still beats nothing, because the catalog degrades to a
            # generic client-safe phrase rather than printing a placeholder.
            #
            # It must also be an instance the client can actually change. A path
            # can carry both kinds of one technique — ``BB.MORGAN ∈ IT`` and
            # ``DOMAIN ADMINS ∈ ADMINISTRATORS`` — and naming the second one in
            # the remediation would print the exact advice this filtering exists
            # to remove: take Domain Admins out of Administrators.
            sample = state["sample_step"]
            path_key = id(path)
            for step_index, step in enumerate(step_list):
                if (
                    not isinstance(step, Mapping)
                    or _step_action(step).lower() != technique
                ):
                    continue
                # The verdict completed with chain context: a session-borne
                # dump or task names the host it runs on, which only the chain
                # carries. Read-only, so a persisted record is never mutated.
                verdict = remediability_in_chain(step_list, step_index)
                if verdict is not None and not verdict.is_remediable:
                    continue
                # EVERY remediable instance's change, with the paths it closes.
                # One technique row can stand for several holders (three
                # different group memberships), and naming only the first one
                # told the client a single change closes paths it does not.
                if verdict is not None and not state.get("first_kind"):
                    state["first_kind"] = verdict.kind.value
                    state["first_holder"] = _step_source_label(
                        step, report_domain=path_domain
                    )
                if verdict is not None and verdict.verb:
                    if verdict.verb not in state["holder_changes"]:
                        holder = _step_source_label(step, report_domain=path_domain)
                        target = _step_target_label(step, report_domain=path_domain)
                        state["holder_changes"][verdict.verb] = {
                            "paths": set(),
                            "kind": verdict.kind.value,
                            "holder": holder,
                            # The principals the sentence itself names, so a
                            # consumer that lists "the other accounts" leaves
                            # out the one the row already printed.
                            "named": _principals_named_in(
                                verdict.verb, (holder, target)
                            ),
                        }
                    change = state["holder_changes"][verdict.verb]
                    change["paths"].add(path_key)
                step_reach = _step_gpo_reach(step, path_gpo_reach)
                if step_reach is not None and (
                    state.get("gpo_reach") is None
                    or step_reach["total_computers"]
                    > state["gpo_reach"]["total_computers"]
                ):
                    state["gpo_reach"] = step_reach
                has_details = isinstance(step.get("details"), Mapping)
                if sample is None or (
                    has_details and not isinstance(sample.get("details"), Mapping)
                ):
                    sample = dict(step)
                    state["sample_step"] = sample

    denominator = counted if total_paths is None else max(int(total_paths), 0)

    results: list[TechniquePriority] = []
    for technique, state in accumulators.items():
        metadata = _catalog_metadata(
            technique,
            state["sample_step"],
            sorted(state["domains"])[0] if state["domains"] else domain,
        )
        worst_severity = int(state["worst_severity"])
        holder_kind, holder_verb, holder_label = _holder_action(state)
        results.append(
            TechniquePriority(
                technique=technique,
                label=technique_label(technique),
                paths_affected=int(state["paths_affected"]),
                total_paths=denominator,
                affected_principals=len(state["principals"]),
                exploited_paths=int(state["exploited_paths"]),
                domains=tuple(sorted(state["domains"])),
                worst_status=_SEVERITY_TO_STATUS.get(worst_severity, "theoretical"),
                worst_status_severity=worst_severity,
                max_status_weight=int(state["max_evidence"]),
                remediation_complexity=str(metadata["remediation_complexity"]),
                remediation_complexity_rank=complexity_rank(
                    str(metadata["remediation_complexity"])
                ),
                remediation_effort=str(metadata["remediation_effort"]),
                remediation_steps=tuple(metadata["remediation_steps"]),
                # Holder-aware when the engine stamped the instance: a technique
                # whose remediable holder was identified IS mitigable for that
                # holder, whatever the technique-level catalog flag says about the
                # technique in general. Only a technique with NO remediable
                # instance reaches here at all (the key filter drops those), so a
                # stamped verdict can only ever confirm mitigability.
                can_fully_mitigate=(
                    True if holder_kind else bool(metadata["can_fully_mitigate"])
                ),
                mitre_technique_id=metadata["mitre_technique_id"],
                mitre_technique_name=metadata["mitre_technique_name"],
                reach_users=len(state["affected_users"]),
                source_kinds=tuple(sorted(state["source_kinds"])),
                remediability_kind=holder_kind,
                remediability_verb=holder_verb,
                holder_label=holder_label,
                holder_change_count=len(state.get("holder_changes") or {}),
                named_holders=_named_holders(state),
                gpo_reach=state.get("gpo_reach"),
            )
        )

    results.sort(
        key=lambda entry: (
            -entry.paths_affected,
            entry.remediation_complexity_rank,
            entry.worst_status_severity,
        )
    )
    return results
