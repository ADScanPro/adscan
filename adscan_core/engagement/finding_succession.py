"""Retired finding keys and their successors — the finding-history SSOT.

When a finding key is RETIRED and replaced by one or more new keys (not merged
into one, which is the alias mechanism's job), the two surfaces that track a
finding over time — the engagement ledger (``adscan_core.engagement.reconcile``)
and the web platform's finding lifecycle — must not read the old key's
disappearance as a remediation and the new keys' appearance as new weaknesses
when nothing about the directory changed. Both consult this map.

Decided 2026-12-07: ``tier0_access_exposure`` (one finding for every non-Tier-0
principal with access to a Tier 0 asset) is retired in favour of per-relation
access findings graded by the per-instance model.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: Retired key -> the keys that replace it. A retired key is never emitted by a
#: new scan; its successors are ordinary findings in their own right.
RETIRED_FINDING_SUCCESSORS: dict[str, tuple[str, ...]] = {
    "tier0_access_exposure": (
        "cross_tier_local_admin",
        "cross_tier_remote_session",
        "cross_tier_sql_admin",
        "cross_tier_sql_login",
    ),
    # Decided 2026-12-12: an account whose password an earlier assessment
    # recovered and that still has it is an account whose password the
    # assessment holds, listed by ``recovered_account_passwords`` like every
    # other held password. Its scope is the same population, so no scope map.
    "password_known_not_rotated": ("recovered_account_passwords",),
}

#: What the retired key covered, as the tier-jump tokens of the severity vector
#: (``<prefix>.<technique>.<jump>...``): ``tier0_access_exposure`` named access to a
#: Tier 0 asset only. A successor continues the retired finding only for the
#: exposure the retired one covered; a successor whose every place climbs to
#: Tier 1 is a weakness the retired finding never reported, so it is new (second
#: auditor review, section 4).
RETIRED_FINDING_SCOPE: dict[str, frozenset[str]] = {
    "tier0_access_exposure": frozenset({"t2t0d", "t1t0d", "t2t0e", "t1t0e"}),
}

#: Successor key -> its retired predecessor (built once, the inverse).
_PREDECESSOR: dict[str, str] = {
    successor: retired
    for retired, successors in RETIRED_FINDING_SUCCESSORS.items()
    for successor in successors
}


def is_retired_finding(key: str) -> bool:
    """Whether ``key`` is a retired finding key (no longer emitted)."""
    return str(key or "").strip() in RETIRED_FINDING_SUCCESSORS


def successors_of(key: str) -> tuple[str, ...]:
    """The keys that replace a retired finding key, or ``()``."""
    return RETIRED_FINDING_SUCCESSORS.get(str(key or "").strip(), ())


def predecessor_of(key: str) -> str | None:
    """The retired key a successor replaces, or ``None``."""
    return _PREDECESSOR.get(str(key or "").strip())


def superseded_by_present(key: str, present_keys: frozenset[str]) -> bool:
    """Whether a retired ``key`` is superseded by a successor present this run.

    When true, the retired key's absence is a supersession (a replacement), never
    a remediation.
    """
    return bool(set(successors_of(key)) & set(present_keys))


def _instance_jumps(finding: Mapping[str, Any]) -> set[str]:
    """The tier-jump tokens of a finding's graded places (empty when unknown)."""
    jumps: set[str] = set()
    details = (
        finding.get("details")
        if isinstance(finding.get("details"), Mapping)
        else finding
    )
    rows = details.get("severity_instances") if isinstance(details, Mapping) else None
    vectors = (
        [row.get("vector") for row in rows if isinstance(row, Mapping)]
        if isinstance(rows, list)
        else []
    )
    vectors.append(finding.get("adscan_severity_vector"))
    for vector in vectors:
        parts = str(vector or "").strip().lower().split(".")
        if len(parts) >= 3:
            jumps.add(parts[2])
    return jumps


def successor_continues_retired(key: str, finding: Mapping[str, Any]) -> bool:
    """Whether a successor finding continues its retired predecessor.

    True only when ``key`` replaces a retired key and at least one of the
    finding's graded places lies inside what the retired key covered. A finding
    whose places are unknown is not a continuation: it is reported as new rather
    than hidden behind a predecessor that may never have covered it.

    Args:
        key: The finding key.
        finding: The finding record (``details.severity_instances`` and the
            stamped ``adscan_severity_vector`` are read), or its ``details``.
    """
    retired = predecessor_of(key)
    if retired is None:
        return False
    scope = RETIRED_FINDING_SCOPE.get(retired)
    if scope is None:
        return True
    return bool(_instance_jumps(finding) & scope)


def successor_adds_places_beyond_retired(key: str, finding: Mapping[str, Any]) -> bool:
    """Whether a continuing successor also covers places its predecessor never did.

    True when the finding continues its retired predecessor
    (:func:`successor_continues_retired`) and some of its graded places lie
    outside what the retired key covered (for ``tier0_access_exposure``: the
    places that climb to Tier 1). Those places are newly reported even though
    the finding itself is a continuation, and the progress delta says so.
    """
    if not successor_continues_retired(key, finding):
        return False
    scope = RETIRED_FINDING_SCOPE.get(predecessor_of(key) or "")
    if scope is None:
        return False
    return bool(_instance_jumps(finding) - scope)
