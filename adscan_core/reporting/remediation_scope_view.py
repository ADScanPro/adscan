"""The remediation view per scope, read verbatim from what the scan stamped.

No scan-time surface ranks fixes by the routes they close any more ("Start
here" is gone): a "closes N routes" figure comes only from a generated
remediation plan (founder decision
``backlog/decisions/2026-11-28-remediation-the-sar-diagnoses-the-client-s-plan-from-the.md``,
Addendum 2). What a scope still carries is "Most exposed accounts"
(``user_exposure``), stamped per domain in the choke block and once for the
whole workspace at the top-level :data:`WORKSPACE_REMEDIATION_KEY`.

This is the read side every surface shares. A ``remediation_start_here`` lead an
older engine stamped is never served (:func:`start_here_from_block` returns
``None``), so the Remediation page, the progress report and the notifications
cannot quote a scan-time ranking. The field stays in each view, empty, for one
release so an existing client reads the absence, with the reason
:data:`REASON_PLAN_ON_DEMAND`.

Dependency-light by contract (stdlib only), so the web backend imports it in the
appliance, where ``adscan_internal`` is absent, and its tests run anywhere.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping, Sequence

#: Top-level ``technical_report.json`` key of the workspace-wide block. Like
#: ``attack_fanout_rollup`` it is workspace-scoped, not a domain.
WORKSPACE_REMEDIATION_KEY = "workspace_remediation"

#: Version of the workspace block's shape.
WORKSPACE_REMEDIATION_SCHEMA_VERSION = 1

#: The derivation marker the per-domain choke block carries (see
#: ``chokepoint_cardinality.PATH_DERIVED_BLOCKS_KEY``, which imports this value so
#: the writer and this reader cannot drift).
PATH_DERIVED_BLOCKS_KEY = "path_derived_blocks"

#: The scope id of the all-domains view.
WORKSPACE_SCOPE = "workspace"

#: Why a scope carries no "Start here" model. Each is a different statement to a
#: client, so they are kept apart rather than collapsed into "empty":
#:
#: * not computed: the scan predates the block, or its derivation never ran, so
#:   nothing can be said about this scope's priorities;
#: * no attack paths: the derivation ran and found no attack path to rank;
#: * nothing to rank: there were attack paths, none of them carrying a fix the
#:   client can make (closed by configuration, or a data gap).
REASON_NOT_COMPUTED = "not_computed"
REASON_NO_ATTACK_PATHS = "no_attack_paths"
REASON_NOTHING_TO_RANK = "nothing_to_rank"
#: The scan stamps no fix ranking: the measured plan is generated on demand.
REASON_PLAN_ON_DEMAND = "plan_on_demand"


def start_here_from_block(block: Any) -> dict[str, Any] | None:  # noqa: ARG001
    """Retired: no scan-time fix ranking is served, from any block.

    Always ``None``. A ``remediation_start_here`` lead an older engine stamped
    stays on disk until the next scan re-stamps the block, and is never served
    in the meantime. Kept for one release so callers read the absence.
    """
    return None


def user_exposure_from_block(block: Any) -> dict[str, Any] | None:
    """Return the stamped "Most exposed accounts" ranking of a block, as-is.

    ``None`` when absent or when it names no account.
    """
    if not isinstance(block, Mapping):
        return None
    exposure = block.get("user_exposure")
    if isinstance(exposure, dict) and exposure.get("top_users"):
        return exposure
    return None


def _view(
    scope: str,
    domains: list[str],
    *,
    start_here: dict[str, Any] | None,
    user_exposure: dict[str, Any] | None,
    reason: str,
) -> dict[str, Any]:
    present = start_here is not None
    return {
        "scope": scope,
        "domains": list(domains),
        "present": present,
        "reason": "" if present else reason,
        # Deep copies: the caller serializes these, and a mutation on the way out
        # must never reach the block a later request reads.
        "remediation_start_here": copy.deepcopy(start_here),
        "user_exposure": copy.deepcopy(user_exposure),
    }


def domain_remediation_view(domain: str, block: Any) -> dict[str, Any]:
    """Return one domain's scope view from its persisted choke block."""
    reason = REASON_NOT_COMPUTED
    if isinstance(block, Mapping) and isinstance(block.get(PATH_DERIVED_BLOCKS_KEY), Mapping):
        reason = REASON_PLAN_ON_DEMAND
    return _view(
        domain,
        [domain],
        start_here=None,
        user_exposure=user_exposure_from_block(block),
        reason=reason,
    )


def _workspace_view_from_block(block: Mapping[str, Any]) -> dict[str, Any]:
    domains = [str(d) for d in block.get("domains") or [] if isinstance(d, str)]
    return _view(
        WORKSPACE_SCOPE,
        domains,
        start_here=None,
        user_exposure=user_exposure_from_block(block),
        reason=REASON_PLAN_ON_DEMAND,
    )


def build_remediation_scopes(
    domain_blocks: Sequence[tuple[str, Any]],
    *,
    workspace_block: Any,
) -> dict[str, Any]:
    """Return ``{"workspace": view, "domains": [view, ...]}`` for the web route.

    Args:
        domain_blocks: ``(domain, chokepoint_cardinality block or None)`` pairs,
            in the order the page lists the domains.
        workspace_block: The top-level :data:`WORKSPACE_REMEDIATION_KEY` block, or
            ``None`` when the scan predates it.

    The workspace view is the stamped workspace block when there is one. Without
    it, a workspace whose ONLY stamped domain is one domain still gets that
    domain's model as its workspace view: over one domain the SAR's composition
    and the per-domain stamp are the same two calls on the same paths. Over two
    or more stamped domains it reports "not computed", never a sum.
    """
    domain_views = [domain_remediation_view(name, block) for name, block in domain_blocks]

    if isinstance(workspace_block, Mapping) and workspace_block.get("schema_version"):
        workspace = _workspace_view_from_block(workspace_block)
    else:
        stamped = [
            (name, block)
            for name, block in domain_blocks
            if isinstance(block, Mapping) and isinstance(block.get(PATH_DERIVED_BLOCKS_KEY), Mapping)
        ]
        if len(stamped) == 1:
            name, block = stamped[0]
            single = domain_remediation_view(name, block)
            workspace = dict(single, scope=WORKSPACE_SCOPE)
        else:
            workspace = _view(
                WORKSPACE_SCOPE,
                [],
                start_here=None,
                user_exposure=None,
                reason=REASON_NOT_COMPUTED,
            )

    return {"workspace": workspace, "domains": domain_views}


def start_here_top_actions(scopes: Any, *, limit: int = 3) -> list[dict[str, Any]]:  # noqa: ARG001
    """Retired: no scan-time fix ranking exists to quote, so always ``[]``.

    The executive progress report and the assessment notifications quoted the
    leading "Start here" rows; with no ranking stamped they quote none. Kept for
    one release so callers read the absence.
    """
    return []


def start_here_top_action(scopes: Any) -> dict[str, Any] | None:  # noqa: ARG001
    """Retired: no scan-time fix ranking exists to quote, so always ``None``."""
    return None


__all__ = [
    "PATH_DERIVED_BLOCKS_KEY",
    "REASON_NOTHING_TO_RANK",
    "REASON_NOT_COMPUTED",
    "REASON_NO_ATTACK_PATHS",
    "REASON_PLAN_ON_DEMAND",
    "WORKSPACE_REMEDIATION_KEY",
    "WORKSPACE_REMEDIATION_SCHEMA_VERSION",
    "WORKSPACE_SCOPE",
    "build_remediation_scopes",
    "domain_remediation_view",
    "start_here_from_block",
    "start_here_top_action",
    "start_here_top_actions",
    "user_exposure_from_block",
]
