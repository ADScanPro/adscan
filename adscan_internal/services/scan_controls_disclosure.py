"""Stamp the scan-policy and assessment-pace disclosure blocks for a run.

Engine-side half of the disclosure (the pure builders live in
``adscan_core.scan_policy.coverage`` and
``adscan_core.reporting.scan_pacing_disclosure``). Reads the run's state off the
shell (the resolved policy, where it came from, a pending ``policy clear``, the
engine's refusal records, the published pace and the strain safeguard's report)
and records both blocks for every domain of the run in ``technical_report.json``.

Called from the scan-finalization seam
(``attack_path_execution.rematerialize_attack_path_snapshots_at_scan_end``)
twice: first, before findings are reconciled, so a stub-shell writer already
sees the excluded detections (S7) and the scan-end compliance stamp sees the
block; then with the canonical listing, to fill ``routes_not_executed``.
Idempotent; best-effort; never raises into the scan.

``policy clear`` contract (scan-policy spec D-1): the first run after the clear
discloses it, then the workspace record is marked ``disclosed_at`` and later
runs no longer repeat it. A new policy replaces the record entirely.
"""

from __future__ import annotations

import os
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

#: Shell attribute: the clear record this session has already disclosed.
_CLEAR_DISCLOSED_ATTR = "_scan_policy_clear_disclosed"
#: Shell attribute: this process continues a scan that already ended.
_POST_SCAN_CONTINUATION_ATTR = "_post_scan_continuation"


def mark_post_scan_continuation(shell: Any) -> None:
    """Declare that ``shell`` continues a scan that ended (no attack phase here).

    The coverage and pace blocks are a record of what the SCAN executed. A
    continuation (password recovery after the scan) resolves the policy in
    another context (the cleanup account was removed at scan end), so it must
    not re-derive them: the seam keeps the scan's record and refreshes only the
    figures that depend on the route listing it re-computed.
    """
    try:
        setattr(shell, _POST_SCAN_CONTINUATION_ATTR, True)
    except Exception as exc:  # noqa: BLE001 - a marker never breaks the caller
        telemetry.capture_exception(exc)


def is_post_scan_continuation(shell: Any) -> bool:
    """Whether ``shell`` was marked by :func:`mark_post_scan_continuation`."""
    return getattr(shell, _POST_SCAN_CONTINUATION_ATTR, False) is True


def _run_domains(shell: Any) -> list[str]:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return []
    return [d for d in domains_data if isinstance(d, str) and d.strip()]


def _pending_clear(shell: Any) -> Mapping[str, Any] | None:
    disclosed = getattr(shell, _CLEAR_DISCLOSED_ATTR, None)
    if isinstance(disclosed, Mapping):
        return disclosed
    cleared = getattr(shell, "scan_policy_cleared", None)
    if not isinstance(cleared, Mapping) or not cleared:
        return None
    if cleared.get("disclosed_at"):
        return None
    if getattr(shell, "scan_policy", None) is not None:
        # A new policy applies to this run; the clear is superseded.
        return None
    return cleared


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as handle:
            return [ln.strip() for ln in handle if ln.strip()]
    except OSError:
        return []


def _hosts_by_domain(shell: Any, domains: Iterable[str]) -> dict[str, set[str]]:
    """Known hosts (IPs and names) of each run domain, from the recorded inventory."""
    domains_data = getattr(shell, "domains_data", None) or {}
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    result: dict[str, set[str]] = {}
    for domain in domains:
        hosts: set[str] = set()
        data = domains_data.get(domain) if isinstance(domains_data, dict) else None
        if isinstance(data, dict):
            for key in ("pdc", "dc_ip", "pdc_hostname_fqdn", "dc_fqdn"):
                value = data.get(key)
                if isinstance(value, str) and value.strip():
                    hosts.add(value.strip())
            for value in data.get("dcs") or ():
                if isinstance(value, str) and value.strip():
                    hosts.add(value.strip())
        if workspace_dir:
            base = os.path.join(workspace_dir, "domains", domain)
            for name in ("dcs.txt", "enabled_computers_ips.txt", "enabled_computers.txt"):
                hosts.update(_read_lines(os.path.join(base, name)))
        result[domain] = hosts
    return result


def _pacing_block(shell: Any, domain: str | None = None) -> dict[str, Any]:
    """The ``scan_pacing`` block, its strain narrowed to ``domain``'s hosts when given."""
    from adscan_core.reporting.scan_pacing_disclosure import (
        build_scan_pacing_disclosure,
        strain_for_domain,
    )
    from adscan_core.scan_pacing import active_pacing
    from adscan_core.scan_pacing.pacing_runtime import active_runtime

    resolved_pacing = getattr(shell, "scan_pacing", None) or active_pacing()
    strain: Mapping[str, Any] | None = None
    try:
        strain = active_runtime().strain_report()
    except Exception as exc:  # noqa: BLE001 - disclosure states what it has
        telemetry.capture_exception(exc)
    if domain and strain is not None:
        strain = strain_for_domain(
            strain,
            domain=domain,
            hosts_by_domain=_hosts_by_domain(shell, _run_domains(shell)),
        )
    return build_scan_pacing_disclosure(
        resolved_pacing,
        strain=strain,
        fast_downgraded=bool(getattr(shell, "scan_pacing_fast_downgraded", False)),
    )


def _reversal_capability_block(shell: Any) -> dict[str, Any] | None:
    """The cleanup-account capability block this run established, or ``None``.

    The run records it once the directory is collected (``cleanup_capability``);
    the disclosure reads that FINAL record. One taken before collection, or none
    at all, is established now, read-only (``capability_block_for_report``).
    """
    from adscan_internal.services.cleanup_capability import (  # noqa: PLC0415
        capability_block_for_report,
    )

    return capability_block_for_report(shell)


def build_blocks(
    shell: Any, *, listings: Mapping[str, Iterable[Any]] | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return ``(scan_policy_coverage, scan_pacing)`` for the run on ``shell``."""
    from adscan_core.reporting.scan_pacing_disclosure import scan_pacing_disclosure_view
    from adscan_core.scan_policy import gate
    from adscan_core.scan_policy.execution import execution_decision, run_execution
    from adscan_core.scan_policy.coverage import build_scan_policy_coverage
    from adscan_core.version import get_version
    from adscan_internal.services.revert_permission import (
        in_scope_run_domains,
        record_domain_verdicts,
        verdicts_for_report,
    )
    from adscan_internal.services.scan_policy_enforcement import refusals
    from adscan_internal.services.spray_policy_service import (
        resolve_password_attempt_rules,
    )

    pacing_block = _pacing_block(shell)
    # The verdict per in-scope domain is stated even when no gated write was reached.
    # A domain outside the engagement scope is never assessed, so it gets none.
    record_domain_verdicts(shell, in_scope_run_domains(shell, _run_domains(shell)))

    try:
        version = get_version()
    except Exception:  # noqa: BLE001
        version = ""
    policy_block = build_scan_policy_coverage(
        gate.active_policy(shell),
        source=str(getattr(shell, "scan_policy_source", "") or ""),
        refusals=refusals(shell),
        cleared=_pending_clear(shell),
        posture_probe_disabled=bool(os.environ.get("ADSCAN_NO_POSTURE_PROBE")),
        engine_version=version,
        pacing_applied=scan_pacing_disclosure_view(pacing_block),
        execution_decision=execution_decision(shell),
        password_attempts=resolve_password_attempt_rules(shell).to_dict(),
        revert_verdicts=[v.to_dict() for v in verdicts_for_report(shell)],
        reversal_capability=_reversal_capability_block(shell),
        agreed_policy=getattr(getattr(shell, "scan_config", None), "agreed_policy", None),
        run_execution=run_execution(shell),
        operator_live_changes=_live_policy_changes(shell),
    )
    if listings:
        _apply_listing_figures(policy_block, listings)
    return policy_block, pacing_block


def _apply_listing_figures(
    policy_block: dict[str, Any], listings: Mapping[str, Iterable[Any]]
) -> None:
    """Fill the figures that depend on the route listing, from ``policy_block``. In place.

    Display metadata only (never the path set or a status), the same annotation
    the report seam applies, so the count matches what renders. The excluded
    relations come from the block itself, so a continuation counts against the
    scan's own resolution.
    """
    from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
        annotate_policy_exclusions,
        count_routes_not_executed,
        excluded_relations_from_block,
    )
    from adscan_core.scan_policy.coverage import (  # noqa: PLC0415
        ROUTES_BY_OPERATOR_DECISION_KEY,
    )

    relations = excluded_relations_from_block(policy_block)
    total = 0
    decisions: dict[str, Any] = {"declined": 0, "no_answer": 0, "timeout_seconds": 0}
    for records in listings.values():
        batch = [r for r in (records or ()) if isinstance(r, dict)]
        annotate_policy_exclusions(batch, relations)
        total += count_routes_not_executed(batch)
        _count_operator_decisions(batch, decisions)
    policy_block["routes_not_executed"] = total
    if decisions["declined"] or decisions["no_answer"]:
        policy_block[ROUTES_BY_OPERATOR_DECISION_KEY] = decisions
    else:
        policy_block.pop(ROUTES_BY_OPERATOR_DECISION_KEY, None)


def _count_operator_decisions(records: list[dict[str, Any]], into: dict[str, Any]) -> None:
    """Add the routes an operator decision left unexecuted to ``into``.

    Read from the annotated listing (the same step notes the report labels): a
    route whose first cause is ``operator_declined`` was declined; one stopped on
    an approval request that waited and got no answer counts as ``no_answer``,
    with the longest wait. A map-only run's "left to an operator" is neither.
    """
    from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
        route_awaiting_question,
        route_awaiting_wait_seconds,
        route_not_executed_cause,
    )
    from adscan_core.scan_policy.execution import (  # noqa: PLC0415
        REASON_AWAITING_APPROVAL,
        REASON_OPERATOR_DECLINED,
    )

    for record in records:
        cause = route_not_executed_cause(record)
        if cause == REASON_OPERATOR_DECLINED:
            into["declined"] += 1
        elif cause == REASON_AWAITING_APPROVAL:
            waited = route_awaiting_wait_seconds(record)
            if waited > 0:
                into["no_answer"] += 1
                into["timeout_seconds"] = max(into["timeout_seconds"], waited)
                # Which question went unanswered, so the platform names it (a
                # step approval inside a chosen route, or the route choice).
                question = route_awaiting_question(record) or "unknown"
                questions = into.setdefault("questions", {})
                questions[question] = int(questions.get(question) or 0) + 1


def _stamp_decided_steps(shell: Any, domain: str, block: dict[str, Any]) -> None:
    """Record the attack steps an operator decision kept from running in ``domain``. In place.

    Read from the domain's attack graph (the edge notes the decision seam
    writes), so a decision about a step that is on no route of the client
    listing is stated too, each with its own reason. Never raises.
    """
    from adscan_core.scan_policy.coverage import OPERATOR_DECIDED_STEPS_KEY  # noqa: PLC0415

    try:
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            load_attack_graph,
        )
        from adscan_internal.services.operator_decisions import (  # noqa: PLC0415
            decided_steps_from_graph,
        )

        rows = decided_steps_from_graph(load_attack_graph(shell, domain))
    except Exception as exc:  # noqa: BLE001 - the disclosure still renders
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        rows = []
    if rows:
        block[OPERATOR_DECIDED_STEPS_KEY] = [{**row, "domain": domain} for row in rows]
    else:
        block.pop(OPERATOR_DECIDED_STEPS_KEY, None)


def _live_policy_changes(shell: Any) -> list[dict[str, Any]]:
    """The checks the operator turned on live in this run (interactive ``start``)."""
    try:
        from adscan_internal.services.policy_off_step import (  # noqa: PLC0415
            live_policy_changes,
        )

        return live_policy_changes(shell)
    except Exception as exc:  # noqa: BLE001 - the disclosure still renders
        telemetry.capture_exception(exc)
        return []


def _in_engagement_scope(shell: Any, domain: str) -> bool:
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            domain_in_engagement_scope,
        )

        return bool(domain_in_engagement_scope(shell, domain))
    except Exception as exc:  # noqa: BLE001 - unknown scope: state nothing for it
        telemetry.capture_exception(exc)
        return False


def stamp_scan_controls_disclosure(
    shell: Any, *, listings: Mapping[str, Iterable[Any]] | None = None
) -> None:
    """Record both blocks for every domain of the run. Never raises."""
    try:
        domains = _run_domains(shell)
        if not domains or not getattr(shell, "current_workspace_dir", None):
            return
        if is_post_scan_continuation(shell):
            _restamp_continuation(shell, domains, listings)
            return
        from adscan_core.reporting.technical_report import (
            record_forest_dns_name,
            record_scan_pacing,
            record_scan_policy_coverage,
        )

        policy_block, pacing_block = build_blocks(shell, listings=listings)
        from adscan_core.reporting.scan_pacing_disclosure import (
            scan_pacing_disclosure_view,
        )

        for domain in domains:
            # The pace is a property of the run, but the servers the safeguard
            # slowed belong to a domain: each statement names only its own.
            domain_pacing = _pacing_block(shell, domain)
            domain_policy = dict(policy_block)
            domain_policy["pacing_applied"] = scan_pacing_disclosure_view(domain_pacing)
            if not _in_engagement_scope(shell, domain):
                # What the cleanup account can undo is a statement about the
                # in-scope forests; a domain the engagement does not cover
                # (a trust partner only mapped) carries none.
                domain_policy.pop("reversal_capability", None)
            # Whether the post-compromise phase ran for this domain (and what the
            # route limit left out), or why not: the annotation reads it to say
            # why a step did not run, on the report and the web alike.
            from adscan_internal.services.post_compromise_validation import (  # noqa: PLC0415
                post_compromise_record_for,
            )
            from adscan_core.reporting.route_execution_gap import (  # noqa: PLC0415
                POST_COMPROMISE_KEY,
            )

            domain_policy[POST_COMPROMISE_KEY] = post_compromise_record_for(shell, domain)
            _stamp_decided_steps(shell, domain, domain_policy)
            record_scan_policy_coverage(shell, domain, block=domain_policy)
            record_scan_pacing(shell, domain, block=domain_pacing)
            # The forest the scope block names beside the domain, from recorded
            # data only (no network at scan end).
            from adscan_internal.services.forest_topology import (  # noqa: PLC0415
                known_forest_root,
            )

            record_forest_dns_name(
                shell, domain, forest=known_forest_root(shell, domain) or ""
            )

        cleared = policy_block.get("cleared")
        if isinstance(cleared, Mapping) and cleared and not isinstance(
            getattr(shell, _CLEAR_DISCLOSED_ATTR, None), Mapping
        ):
            from adscan_internal.services.scan_controls import (
                mark_policy_clear_disclosed,
            )

            setattr(shell, _CLEAR_DISCLOSED_ATTR, dict(cleared))
            mark_policy_clear_disclosed(getattr(shell, "current_workspace_dir", None))
    except Exception as exc:  # noqa: BLE001 - disclosure never breaks the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _restamp_continuation(
    shell: Any, domains: Iterable[str], listings: Mapping[str, Iterable[Any]] | None
) -> None:
    """Keep each domain's recorded block; refresh only its route-listing figures.

    The scan's resolution (exclusions, the cleanup-dependent view, the safety
    summary, the counts, the cleanup account's verdicts and capability, the
    post-compromise record) and its pace block stay as the scan wrote them. A
    domain the scan recorded no block for gets none: deriving one here is the
    re-resolution this path exists to avoid.
    """
    from adscan_core.reporting.technical_report import (  # noqa: PLC0415
        read_scan_policy_coverage,
        record_scan_policy_coverage,
    )

    if not listings:
        return
    for domain in domains:
        recorded = read_scan_policy_coverage(shell, domain)
        if recorded is None:
            continue
        block = dict(recorded)
        _apply_listing_figures(block, listings)
        if block != recorded:
            record_scan_policy_coverage(shell, domain, block=block)


__all__ = [
    "build_blocks",
    "is_post_scan_continuation",
    "mark_post_scan_continuation",
    "stamp_scan_controls_disclosure",
]
