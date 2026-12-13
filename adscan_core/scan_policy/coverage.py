"""Scan-policy coverage: what the run's policy excluded, stated once for every surface.

A check the policy switched off did not run. Under the Exposure-Validation
doctrine that is a boundary of the assessment, in the same family as the
cracking and vantage coverage gaps: the deliverable says what was left out and
why, and the area reads as not assessed, never as clean.

This module is the SSOT for both halves (the ``cracking_coverage`` pattern):

* :func:`build_scan_policy_coverage` turns the resolved policy (plus what the
  engine actually refused during the run) into the block persisted by
  :func:`adscan_core.reporting.technical_report.record_scan_policy_coverage`
  under ``domains[<domain>]["scan_policy_coverage"]``; and
* :func:`scan_policy_coverage_view` turns that persisted block into the render
  shape the PRO report, the LITE report and the web CTEM all read, so no two
  surfaces word the same boundary differently.

A default run (no policy) still writes a block: ``complete: true`` under the
built-in Full validation. That is a positive, observed statement about the run,
not an absence.

Stdlib only (plus ``adscan_core.scan_policy``): importable from the engine, the
LITE runtime, the PRO renderer and the web backend.

Design: docs/superpowers/specs/2026-11-04-scan-policy-checks-by-family-design.md § 8.1.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.scan_policy.cleanup_dependent import (
    cleanup_dependent_check,
    cleanup_dependent_view,
    step_label_for,
)
from adscan_core.scan_policy.execution import (
    DECISION_ATTENDED,
    DECISION_MAP_ONLY,
    DECISION_UNATTENDED,
    MAP_ONLY_STATEMENT,
    MAP_ONLY_STEP_LABEL,
    REASON_AWAITING_APPROVAL,
    REASON_OPERATOR_DECLINED,
    effective_run_mode,
    normalize_run_execution,
)
from adscan_core.reporting import scan_policy_copy as copy
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.i18n.runtime import gettext
from adscan_core.reporting.i18n.stored import localized_stored_text
from adscan_core.scan_policy.scheduled_execution import scheduled_execution_line
from adscan_core.scan_policy.agreed import (
    AGREED_POLICY_KEY,
    agreed_policy_line,
    compare_to_agreed,
)
from adscan_core.scan_policy.families import FAMILIES, FAMILIES_BY_ID
from adscan_core.scan_policy.model import (
    EXECUTION_ACTIVE,
    EXECUTION_GRAPH,
    GROUP_ATTACK_STEPS,
    GROUP_COLLECTION,
    GROUP_LABELS,
    GROUPS,
    KIND_DETECTION,
    KIND_TECHNIQUE,
    LOCKED_NEVER_EXECUTED,
    CheckDefinition,
)
from adscan_core.scan_policy.policy import (
    BASE_FULL_VALIDATION,
    BUILTIN_LABELS,
    EXECUTION_MODE_LABELS,
    EXECUTION_UNATTENDED,
    builtin_definition,
    effective_password_attempts,
    password_attempts_line,
    policy_display_name,
)
from adscan_core.scan_policy.new_checks import (
    new_checks_since_saved,
    unreviewed_checks_ran_line,
)
from adscan_core.scan_policy.registry import CheckRegistry, load_registry
from adscan_core.scan_policy.settings import changed_settings, changed_settings_line
from adscan_core.scan_policy.resolve import (
    REASON_EXCLUDED_BY_POLICY,
    REASON_NEEDS_CLEANUP_ACCOUNT,
    ResolvedScanPolicy,
    resolve_policy,
)
from adscan_core.scan_policy.summary import (
    build_policy_safety_summary,
    policy_sends_password_attempts,
)

#: Per-domain key in ``technical_report.json`` and in the renderer's ``report_data``.
SCAN_POLICY_COVERAGE_KEY = "scan_policy_coverage"
SCHEMA_VERSION = 2
#: Key of the run-level execution mode in the block (a scheduled run).
RUN_EXECUTION_KEY = "run_execution"

#: What a check the policy kept off means for the assessment, by how the check
#: produces its result (two-groups spec § 6). Client-facing labels.
OUTCOME_MAPPED_NOT_EXECUTED = "mapped_not_executed"
OUTCOME_NOT_ASSESSED = "not_assessed"
OUTCOME_NOT_CHECKED = "not_checked"
OUTCOME_NOT_COLLECTED = "not_collected"
#: Worded (and translated) in ``adscan_core.reporting.scan_policy_copy``.
OUTCOME_LABELS: dict[str, str] = dict(copy.OUTCOME_LABELS)

#: ``excluded[].reason`` for a check switched off because something it needs is off.
REASON_DEPENDENCY_EXCLUDED = "dependency_excluded"

#: Report label of a check left out for want of a cleanup account is worded per
#: cause by ``cleanup_dependent`` (no account supplied, one supplied without the
#: right, one not confirmed yet): never one sentence for all three.

#: The ``not_assessed_reason`` a compliance control carries when its evidence
#: depends on a check the policy excluded.
NOT_ASSESSED_REASON = "excluded_by_scan_policy"

#: Positive controls that only one CVE probe can produce (see
#: ``positive_control_evidence._CVE_NOT_VULNERABLE_POSITIVES``; a unit test locks
#: the two tables together). When that probe is excluded the control cannot
#: turn green, and the compliance card says why.
POSITIVE_CONTROL_CVE_PRODUCERS: dict[str, str] = {
    "zerologon_not_vulnerable": "CVE-2020-1472",
    "nopac_not_vulnerable": "CVE-2021-42278",
    "ms17_010_not_present": "CVE-2017-0144",
}

#: Where the policy of a run came from, in client words.
SOURCE_LABELS: dict[str, str] = dict(copy.SOURCE_LABELS)

#: How this run treated attack steps, in client words. The map-only sentence is
#: also part of the statement, because it changes what every route means.
EXECUTION_LINES: dict[str, str] = {
    DECISION_UNATTENDED: copy.EXECUTION_LINES["unattended"],
    DECISION_ATTENDED: copy.EXECUTION_LINES["attended"],
    DECISION_MAP_ONLY: MAP_ONLY_STATEMENT,
}

#: Refusal surfaces, in client words, for the "reached and not run" line.
_MAX_ROWS = 40


def _family_label(family_id: str) -> str:
    family = FAMILIES_BY_ID.get(family_id)
    return family.label if family is not None else family_id


def _family_order(family_id: str) -> int:
    family = FAMILIES_BY_ID.get(family_id)
    return family.order if family is not None else 99


def _runnable(registry: CheckRegistry) -> list:
    return [c for c in registry.checks if c.locked_state != LOCKED_NEVER_EXECUTED]


def outcome_for(check: CheckDefinition) -> str:
    """What switching ``check`` off means for the assessment."""
    if check.group == GROUP_COLLECTION:
        return OUTCOME_NOT_COLLECTED
    if check.group == GROUP_ATTACK_STEPS and check.kind == KIND_TECHNIQUE:
        if check.execution == EXECUTION_GRAPH:
            return OUTCOME_MAPPED_NOT_EXECUTED
        if check.execution == EXECUTION_ACTIVE:
            return OUTCOME_NOT_ASSESSED
    return OUTCOME_NOT_CHECKED


#: Separates an ACL right from a target kind in ``excluded_relation_checks``
#: (``genericwrite@gpo``): a right is excluded per kind, by its techniques.
RIGHT_KIND_SEPARATOR = "@"


def map_only_relation_checks(
    resolved: ResolvedScanPolicy, registry: CheckRegistry | None = None
) -> dict[str, str]:
    """``{relation: check_id}`` of every enabled attack step a map-only run did not execute."""
    reg = registry or load_registry()
    out: dict[str, str] = {}
    for check in reg.checks:
        if not check.is_attack_step or check.locked_state == LOCKED_NEVER_EXECUTED:
            continue
        if check.check_id not in resolved.effective_ids:
            continue
        for relation in check.relations:
            out.setdefault(str(relation).strip().lower(), check.check_id)
    return dict(sorted(out.items()))


def excluded_relation_checks(
    resolved: ResolvedScanPolicy, registry: CheckRegistry | None = None
) -> dict[str, str]:
    """``{relation: check_id}`` for every technique relation the policy keeps from running.

    Hard-blocked techniques are left out: the safety policy refuses them and
    labels them itself, so the scan policy never claims them.
    """
    reg = registry or load_registry()
    out: dict[str, str] = {}
    for check in reg.checks:
        if check.kind == KIND_DETECTION or check.locked_state == LOCKED_NEVER_EXECUTED:
            continue
        if check.is_derived_right and check.check_id not in tuple(
            getattr(resolved, "legacy_right_rules", ()) or ()
        ):
            # An ACL right is excluded per target kind: when every technique it
            # runs through on that kind is off. Keyed ``<relation>@<kind>`` with
            # the first of those techniques, read by the annotation against the
            # step's stamped ``target_kind``.
            for kind, techniques in check.technique_candidates:
                if techniques and not any(t in resolved.effective_ids for t in techniques):
                    for relation in check.relations:
                        out.setdefault(
                            f"{str(relation).strip().lower()}{RIGHT_KIND_SEPARATOR}{kind}",
                            techniques[0],
                        )
            continue
        if check.check_id in resolved.effective_ids:
            continue
        for relation in check.relations:
            out.setdefault(str(relation).strip().lower(), check.check_id)
    return dict(sorted(out.items()))


def excluded_control_keys(
    resolved: ResolvedScanPolicy, registry: CheckRegistry | None = None
) -> list[str]:
    """Positive-control keys whose only producer the policy excluded."""
    reg = registry or load_registry()
    keys: list[str] = []
    for control_key, cve_id in POSITIVE_CONTROL_CVE_PRODUCERS.items():
        check = reg.check_for_cve(cve_id)
        if check is not None and check.check_id not in resolved.effective_ids:
            keys.append(control_key)
    return sorted(keys)


def _summarise_refusals(
    refusals: Iterable[Mapping[str, Any]], registry: CheckRegistry
) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for item in refusals or ():
        if not isinstance(item, Mapping):
            continue
        check_id = str(item.get("check_id") or "").strip()
        if not check_id:
            continue
        check = registry.get(check_id)
        entry = grouped.setdefault(
            check_id,
            {
                "check_id": check_id,
                "title": check.title if check is not None else check_id,
                "family": check.family if check is not None else "",
                "count": 0,
                "surfaces": [],
            },
        )
        entry["count"] += 1
        surface = str(item.get("surface") or "").strip()
        if surface and surface not in entry["surfaces"]:
            entry["surfaces"].append(surface)
    return sorted(
        grouped.values(),
        key=lambda e: (_family_order(e["family"]), str(e["title"]).lower()),
    )


def build_scan_policy_coverage(
    resolved: ResolvedScanPolicy | None,
    *,
    registry: CheckRegistry | None = None,
    source: str = "",
    refusals: Iterable[Mapping[str, Any]] = (),
    routes_not_executed: int | None = None,
    cleared: Mapping[str, Any] | None = None,
    posture_probe_disabled: bool = False,
    engine_version: str = "",
    pacing_applied: Mapping[str, Any] | None = None,
    execution_decision: str = "",
    password_attempts: Mapping[str, Any] | None = None,
    revert_verdicts: Iterable[Mapping[str, Any]] = (),
    reversal_capability: Mapping[str, Any] | None = None,
    agreed_policy: Mapping[str, Any] | None = None,
    run_execution: Mapping[str, Any] | None = None,
    operator_live_changes: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build the persisted coverage block for one run.

    Args:
        resolved: The run's resolved policy, or ``None`` when no policy applies
            (the block then states the built-in Full validation, complete).
        registry: The check registry; the committed snapshot when omitted.
        source: Where the policy came from (``scan_config``, ``repl``,
            ``workspace``, ``unreadable``).
        refusals: The engine's refusal records (``shell._scan_policy_refusals``).
        routes_not_executed: Routes carrying an excluded, not-run step, filled at
            scan end from the canonical listing.
        cleared: The operator's ``policy clear`` record when this run is the
            first after it (D-1), else ``None``.
        posture_probe_disabled: ``ADSCAN_NO_POSTURE_PROBE`` was set (D-10).
        engine_version: Engine version string, for the record.
        pacing_applied: The assessment-pace view, so the policy export and the
            report state checks and pace together.
        execution_decision: How this run treated attack steps
            (:func:`adscan_core.scan_policy.execution.execution_decision`).
            ``map_only`` adds every enabled attack step to the not-executed set.
        password_attempts: The password-attempt rules the run used
            (``PasswordAttemptRules.to_dict()``); when omitted, the policy's own
            (:func:`effective_password_attempts`), so the margin is stated the
            way the pace is.
        revert_verdicts: What the run established, per domain, about the cleanup
            account (``RevertPermissionVerdict.to_dict()``), for the statement of
            which steps ran or did not because of it.
        reversal_capability: The cleanup-account capability block
            (``adscan_core.reporting.reversal_capability``), so the report states
            per forest, domain and CA what the account could undo. ``None`` when
            the run did not check one.
        operator_live_changes: The checks the operator turned on during an
            interactive run when a route reached a step the policy kept off by
            default (``adscan_core.scan_policy.live_enable``), with who and when.
        agreed_policy: The policy agreed with the client for the engagement
            (``{name, revision, digest}``, from the scan config's
            ``agreed_policy``), or ``None``. Stamped with whether this run's
            digest matches it (``adscan_core.scan_policy.agreed``).
        run_execution: The run-level execution mode the run honoured
            (``execution.run_execution``: a scheduled run's ``{mode, reason,
            schedule, set_by}``), or ``None``. Recorded apart from the policy,
            so the agreed-policy comparison (by digest) never sees it.

    Returns:
        A JSON-safe block. Always carries ``statement``.
    """
    reg = registry or load_registry()
    policy_set = resolved is not None
    if resolved is None:
        resolved = resolve_policy(builtin_definition(BASE_FULL_VALIDATION), reg)
    definition = resolved.definition
    identity = definition.identity

    excluded: list[dict[str, Any]] = []
    for check in reg.checks:
        if check.check_id in resolved.effective_ids or check.locked_state == LOCKED_NEVER_EXECUTED:
            continue
        if check.is_paired_detection:
            # Folded into its owner's row: the detection is reported whenever the
            # owner maps it, and its owner's outcome says why it was not.
            continue
        if check.is_derived_right and check.check_id not in tuple(
            getattr(resolved, "legacy_right_rules", ()) or ()
        ):
            # An ACL right is not a switch: the techniques it runs through have
            # their own rows, and the client units ("N of M attack steps") never
            # count it, so a row of its own would be counted twice.
            continue
        cleanup_entry = None
        if check.check_id in resolved.dependency_excluded:
            reason = REASON_DEPENDENCY_EXCLUDED
        elif check.check_id in resolved.revert_excluded_ids:
            reason = REASON_NEEDS_CLEANUP_ACCOUNT
            cleanup_entry = cleanup_dependent_check(resolved, check.check_id, reg)
        else:
            reason = REASON_EXCLUDED_BY_POLICY
        row: dict[str, Any] = {
            "check_id": check.check_id,
            "title": check.title or check.check_id,
            "family": check.family,
            "kind": check.kind,
            "group": check.group,
            "outcome": outcome_for(check),
            "reason": reason,
        }
        if reason == REASON_DEPENDENCY_EXCLUDED:
            blocker = resolved.dependency_excluded.get(check.check_id, "")
            blocker_check = reg.get(blocker)
            row["blocked_by"] = blocker
            row["blocked_by_title"] = blocker_check.title if blocker_check else blocker
        if cleanup_entry is not None:
            row["cleanup_cause"] = cleanup_entry.cause
            row["cleanup_reason"] = cleanup_entry.reason
        excluded.append(row)
    excluded.sort(key=lambda r: (_family_order(r["family"]), r["kind"], str(r["title"]).lower()))

    families: list[dict[str, Any]] = []
    runnable = _runnable(reg)
    for family in FAMILIES:
        members = [c for c in runnable if c.family == family.family_id]
        if not members:
            continue
        enabled = sum(1 for c in members if c.check_id in resolved.effective_ids)
        families.append(
            {
                "family": family.family_id,
                "label": family.label,
                "enabled": enabled,
                "total": len(members),
                "excluded": len(members) - enabled,
            }
        )

    counts: dict[str, dict[str, int]] = {}
    for kind in (KIND_TECHNIQUE, KIND_DETECTION):
        members = [c for c in runnable if c.kind == kind]
        enabled = sum(1 for c in members if c.check_id in resolved.effective_ids)
        counts[kind] = {"enabled": enabled, "total": len(members), "excluded": len(members) - enabled}
    never_executed = sum(1 for c in reg.checks if c.locked_state == LOCKED_NEVER_EXECUTED)

    group_counts: dict[str, dict[str, int]] = {}
    for group in GROUPS:
        members = [c for c in runnable if c.group == group and not c.is_paired_detection]
        enabled = sum(1 for c in members if c.check_id in resolved.effective_ids)
        group_counts[group] = {
            "enabled": enabled,
            "total": len(members),
            "excluded": len(members) - enabled,
        }

    map_only = execution_decision == DECISION_MAP_ONLY
    relation_checks = excluded_relation_checks(resolved, reg)
    cleanup_view = cleanup_dependent_view(resolved, reg)
    cleanup_ids = set(cleanup_view.check_ids)
    # Which excluded relations are off for want of a cleanup account: the
    # annotation words their step chip by this cause, never as a policy choice.
    relation_causes = {
        relation: cleanup_view.cause
        for relation, check_id in relation_checks.items()
        if check_id in cleanup_ids
    }
    relation_labels: dict[str, str] = {}
    if map_only:
        for relation, check_id in map_only_relation_checks(resolved, reg).items():
            if relation not in relation_checks:
                relation_checks[relation] = check_id
                relation_labels[relation] = MAP_ONLY_STEP_LABEL
        relation_checks = dict(sorted(relation_checks.items()))

    complete = not excluded and not map_only
    block: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "policy_set": policy_set,
        "policy": {
            "name": policy_display_name(definition),
            "id": identity.policy_id,
            "revision": int(identity.revision or 0),
            "base": definition.base,
            "base_label": BUILTIN_LABELS.get(definition.base, definition.base),
            "modified_for_this_scan": bool(identity.modified_for_this_scan),
            "digest": resolved.digest,
            "source": str(source or ("default" if not policy_set else "")),
        },
        "registry_version": resolved.registry_version,
        "engine_version": str(engine_version or ""),
        "complete": complete,
        "excluded": excluded,
        "unknown_ids": list(resolved.unknown_ids),
        "warnings": list(resolved.warnings),
        "families": families,
        "counts": counts,
        "group_counts": group_counts,
        "execution_mode": resolved.execution_mode,
        "execution_decision": str(execution_decision or ""),
        "never_executed_count": never_executed,
        "safety_summary": build_policy_safety_summary(resolved, reg),
        "excluded_relations": sorted(relation_checks),
        "excluded_relation_checks": relation_checks,
        "excluded_relation_labels": relation_labels,
        "excluded_relation_causes": relation_causes,
        "excluded_finding_keys": sorted(resolved.excluded_finding_keys),
        "excluded_control_keys": excluded_control_keys(resolved, reg),
        "refusals": _summarise_refusals(refusals, reg),
        "routes_not_executed": routes_not_executed,
        "cleared": dict(cleared) if isinstance(cleared, Mapping) and cleared else None,
        "posture_probe_disabled": bool(posture_probe_disabled),
        "pacing_applied": dict(pacing_applied) if isinstance(pacing_applied, Mapping) else None,
        # Checks the saved policy gained since it was saved and nobody has
        # reviewed; the ones that ran are named in the disclosure.
        "new_checks": (
            notice.to_dict()
            if policy_set
            and (notice := new_checks_since_saved(definition, registry=reg, resolved=resolved))
            is not None
            else None
        ),
        "password_attempts": (
            dict(password_attempts)
            if isinstance(password_attempts, Mapping) and password_attempts
            else effective_password_attempts(definition if policy_set else None)
        ),
        # Behaviour settings the policy changed from its environment's defaults
        # (a built-in changes none, so its disclosure is unchanged).
        "changed_settings": changed_settings(definition) if policy_set else {},
        # The checks that hinge on the cleanup account, and what the run
        # established about it in each domain.
        "revert_permission": {
            "conditional": sorted(resolved.revert_conditional_ids),
            "excluded": sorted(resolved.revert_excluded_ids),
            # The checks the policy turned on although no known account can
            # undo them: a render rebuilds that sentence in its language.
            "explicit_unrevertable": sorted(resolved.explicit_unrevertable_ids),
            "verdicts": [dict(v) for v in (revert_verdicts or ()) if isinstance(v, Mapping)],
        },
        # The steps left out at their default state for want of a cleanup
        # account, with the cause per step and the ways out (the SSOT view the
        # CLI notice and the web render unchanged).
        "cleanup_dependent": cleanup_view.to_dict(),
    }
    if isinstance(reversal_capability, Mapping) and reversal_capability.get("forests"):
        block["reversal_capability"] = dict(reversal_capability)
    live = _normalize_live_changes(operator_live_changes)
    if live:
        block[OPERATOR_LIVE_CHANGES_KEY] = live
    comparison = compare_to_agreed(
        agreed_policy,
        ran_name=block["policy"]["name"],
        ran_revision=block["policy"]["revision"],
        ran_digest=resolved.digest,
    )
    if comparison is not None:
        block[AGREED_POLICY_KEY] = comparison
    normalized_run = normalize_run_execution(run_execution)
    if normalized_run is not None:
        block[RUN_EXECUTION_KEY] = normalized_run
        # ``execution_mode`` is the mode the run OBEYED (the policy's own stays
        # in ``policy_execution_mode``): a scheduled run under a "decide during
        # scan" policy ran unattended, so its labels (the mode label, and an
        # unreached step's "not executed in this assessment") must not read as
        # a run that waited for an operator.
        effective = effective_run_mode(block["execution_mode"], normalized_run["mode"])
        if effective and effective != block["execution_mode"]:
            block["policy_execution_mode"] = block["execution_mode"]
            block["execution_mode"] = effective
    block["statement"] = _statement(block)
    return block


#: Block key of the checks the operator turned on during an interactive run.
OPERATOR_LIVE_CHANGES_KEY = "operator_live_changes"


def _normalize_live_changes(entries: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Only "turned on" answers change what ran; one row per check, first answer kept."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries or ():
        if not isinstance(entry, Mapping) or entry.get("change") != "turned_on":
            continue
        ids = [str(i) for i in (entry.get("check_ids") or [entry.get("check_id")]) if i]
        titles = [str(t) for t in (entry.get("titles") or ()) if t]
        for index, check_id in enumerate(ids):
            if check_id in seen:
                continue
            seen.add(check_id)
            out.append(
                {
                    "check_id": check_id,
                    "title": titles[index] if index < len(titles) else check_id,
                    "by": str(entry.get("by") or ""),
                    "at": str(entry.get("at") or ""),
                }
            )
    return out


def operator_live_changes_line(changes: Any) -> str:
    """One sentence naming the checks the operator turned on during the run, or ``""``."""
    return copy.operator_live_changes_line(changes)


# ── statements (client-facing; worded in adscan_core.reporting.scan_policy_copy) ──


def _statement(block: Mapping[str, Any]) -> str:
    """The persisted statement: always English, whatever render triggered the build."""
    return copy.english(lambda: copy.coverage_statement(block))


def _routes_line(count: Any) -> str:
    return copy.routes_line(count)


def _refusal_line(refusals: Any) -> str:
    return copy.refusal_line(refusals)


def _cleared_line(cleared: Any) -> str:
    return copy.cleared_line(cleared)


def scan_policy_coverage_view(block: Any) -> dict[str, Any]:
    """Render shape for the PDF, the LITE report and the web CTEM.

    ``prominent`` is True when the run did not use the default: then the
    surfaces show the safety summary, the per-family table and the excluded
    list. At the default the surfaces show ``headline`` only, one line.
    """
    if not isinstance(block, Mapping) or not block.get("statement"):
        return {"present": False}
    policy = block.get("policy") if isinstance(block.get("policy"), Mapping) else {}
    excluded = [r for r in (block.get("excluded") or ()) if isinstance(r, Mapping)]
    policy_set = bool(block.get("policy_set"))
    cleared_line = _cleared_line(block.get("cleared"))
    map_only = block.get("execution_decision") == DECISION_MAP_ONLY
    prominent = bool(policy_set and (excluded or not block.get("complete", True))) or bool(
        cleared_line
    )
    families = [
        {
            "label": copy.family_label(
                str(f.get("family") or ""),
                str(f.get("label") or _family_label(str(f.get("family") or ""))),
            ),
            "enabled": int(f.get("enabled") or 0),
            "total": int(f.get("total") or 0),
            "excluded": int(f.get("excluded") or 0),
        }
        for f in (block.get("families") or ())
        if isinstance(f, Mapping) and int(f.get("excluded") or 0) > 0
    ]
    excluded_rows = []
    for row in excluded[:_MAX_ROWS]:
        reason = str(row.get("reason") or "")
        if reason == REASON_DEPENDENCY_EXCLUDED:
            reason_label = copy.dependency_excluded_label(
                copy.localized_check_title(
                    str(row.get("blocked_by_title") or row.get("blocked_by") or ""),
                    str(row.get("blocked_by") or ""),
                )
            )
        elif reason == REASON_NEEDS_CLEANUP_ACCOUNT:
            reason_label = gettext(step_label_for(row.get("cleanup_cause")))
            detail = str(row.get("cleanup_reason") or "").strip()
            if detail:
                reason_label = join_sentences(
                    [
                        reason_label,
                        copy.localized_cleanup_reason(
                            detail, str(row.get("check_id") or ""), str(row.get("cleanup_cause") or ""), block
                        ),
                    ]
                )
        else:
            reason_label = copy.outcome_label(str(row.get("outcome") or ""))
        group = str(row.get("group") or "")
        excluded_rows.append(
            {
                "title": copy.localized_check_title(
                    str(row.get("title") or row.get("check_id") or ""), str(row.get("check_id") or "")
                ),
                "family": copy.family_label(
                    str(row.get("family") or ""), _family_label(str(row.get("family") or ""))
                ),
                "group": copy.group_label(group) if group in GROUP_LABELS else "",
                "kind": copy.kind_label(row.get("kind") == KIND_DETECTION),
                "reason": reason_label,
            }
        )
    never = int(block.get("never_executed_count") or 0)
    never_line = copy.never_executed_line(never) if prominent else ""
    unknown = [str(u) for u in (block.get("unknown_ids") or ()) if str(u).strip()]
    unknown_line = copy.unknown_checks_line(len(unknown))
    posture_line = (
        gettext(copy.POSTURE_PROBE_OFF_LINE) if block.get("posture_probe_disabled") else ""
    )
    # The statement is stored in English by the scan; read it in the render's
    # language, rebuilt from the same block (an older wording is kept as stored).
    statement = localized_stored_text(
        block.get("statement"), lambda: copy.coverage_statement(block)
    )
    if policy_set:
        headline = statement
    else:
        headline = gettext(copy.DEFAULT_POLICY_HEADLINE)
    safety = block.get("safety_summary") if isinstance(block.get("safety_summary"), Mapping) else {}
    safety_statement = (
        localized_stored_text(safety.get("statement"), lambda: copy.safety_statement(safety))
        if prominent
        else ""
    )
    digest = str(policy.get("digest") or "")
    algo, _, hexpart = digest.partition(":")
    return {
        "present": True,
        "policy_set": policy_set,
        "prominent": prominent,
        "headline": headline,
        "statement": statement,
        "policy_name": str(policy.get("name") or ""),
        "policy_revision": int(policy.get("revision") or 0),
        "base_label": str(policy.get("base_label") or ""),
        "source_label": copy.source_label(str(policy.get("source") or "")),
        "digest": digest,
        "digest_short": f"{algo}:{hexpart[:12]}" if hexpart else digest,
        "safety_statement": safety_statement,
        "families": families,
        "excluded": excluded_rows,
        "excluded_total": len(excluded),
        "excluded_omitted": max(0, len(excluded) - _MAX_ROWS),
        "routes_line": _routes_line(block.get("routes_not_executed")),
        "refusal_line": _refusal_line(block.get("refusals")),
        "cleared_line": cleared_line,
        "never_executed_line": never_line,
        "unknown_line": unknown_line,
        "posture_line": posture_line,
        "execution_mode_label": (
            EXECUTION_MODE_LABELS.get(str(block.get("execution_mode") or ""), "")
            if policy_set
            else ""
        ),
        "execution_line": (
            copy.execution_line(str(block.get("execution_decision") or "")) if policy_set else ""
        ),
        # Set when a schedule made the run unattended: who approved the steps.
        # Every surface prints it whatever the policy (like the agreed line).
        "scheduled_execution_line": scheduled_execution_line(
            block.get(RUN_EXECUTION_KEY),
            decision=str(block.get("execution_decision") or ""),
        ),
        "map_only": map_only,
        "new_checks_line": unreviewed_checks_ran_line(block.get("new_checks")),
        # The password-attempt margin, stated whatever the policy, like the pace.
        "password_attempts_line": password_attempts_line(
            block.get("password_attempts"),
            sends_password_attempts=policy_sends_password_attempts(block.get("safety_summary")),
        ),
        "settings_line": changed_settings_line(block.get("changed_settings")),
        # Checks the operator turned on live in an interactive run (one derivation).
        "operator_changes_line": operator_live_changes_line(
            block.get(OPERATOR_LIVE_CHANGES_KEY)
        ),
        "revert_permission_line": revert_permission_line(block),
        # The steps left out for want of a cleanup account, served as the scan
        # recorded them (absent in a block written before the view existed).
        "cleanup_dependent": (
            dict(block["cleanup_dependent"])
            if isinstance(block.get("cleanup_dependent"), Mapping)
            else {"present": False}
        ),
        # What the cleanup account could undo, per forest, domain and CA: the
        # same derivation as the pre-scan checklist (one view, every surface).
        "reversal_capability": _reversal_capability_view(block),
        # Whether the run used the policy agreed for the engagement, and one
        # sentence when it did not (adscan_core.scan_policy.agreed).
        "agreed_policy_matches": _agreed_matches(block),
        "agreed_policy_line": agreed_policy_line(
            block.get(AGREED_POLICY_KEY),
            ran_name=str(policy.get("name") or ""),
            ran_revision=int(policy.get("revision") or 0),
            ran_digest=digest,
        ),
        # Structured figures for the console's fact strip, from the same block
        # the sentences above are worded from (one derivation, never re-counted).
        **_fact_figures(block, excluded, safety, never),
    }


#: Why an excluded check did not run, as a machine key a surface groups by.
EXCLUDED_CAUSE_POLICY = "policy"
EXCLUDED_CAUSE_DEPENDENCY = "dependency"
EXCLUDED_CAUSE_CLEANUP_ACCOUNT = "cleanup_account"
_EXCLUDED_CAUSE_BY_REASON: Mapping[str, str] = {
    REASON_EXCLUDED_BY_POLICY: EXCLUDED_CAUSE_POLICY,
    REASON_DEPENDENCY_EXCLUDED: EXCLUDED_CAUSE_DEPENDENCY,
    REASON_NEEDS_CLEANUP_ACCOUNT: EXCLUDED_CAUSE_CLEANUP_ACCOUNT,
}


def excluded_cause(row: Mapping[str, Any]) -> str:
    """The cause key of one excluded block row (``policy`` when unknown)."""
    return _EXCLUDED_CAUSE_BY_REASON.get(str(row.get("reason") or ""), EXCLUDED_CAUSE_POLICY)


def _count_line(enabled: int, total: int, singular: str, plural: str) -> str:
    return f"{enabled} of {total} {singular if total == 1 else plural}"


def _fact_figures(
    block: Mapping[str, Any],
    excluded: list[Mapping[str, Any]],
    safety: Mapping[str, Any],
    never: int,
) -> dict[str, Any]:
    """The figures behind the coverage sentences, for a surface that shows them as cells.

    Every count comes from the block the sentences are built from: the safety
    summary's two groups (attack steps, vulnerability checks), the excluded rows
    by cause, the never-executed count, the cleanup-account summary and the
    routes an operator decision left unexecuted.
    """
    by_cause: dict[str, int] = {
        EXCLUDED_CAUSE_POLICY: 0,
        EXCLUDED_CAUSE_DEPENDENCY: 0,
        EXCLUDED_CAUSE_CLEANUP_ACCOUNT: 0,
    }
    for row in excluded:
        by_cause[excluded_cause(row)] += 1
    figures: dict[str, Any] = {
        "excluded_causes": [excluded_cause(row) for row in excluded[:_MAX_ROWS]],
        "excluded_by_cause": by_cause,
        "never_executed_count": never,
    }
    if "attack_steps_total" in safety:
        steps_on = int(safety.get("attack_steps_enabled") or 0)
        steps_total = int(safety.get("attack_steps_total") or 0)
        vulns_on = int(safety.get("vulnerability_checks_enabled") or 0)
        vulns_total = int(safety.get("vulnerability_checks_total") or 0)
        figures["ran"] = {
            "attack_steps_enabled": steps_on,
            "attack_steps_total": steps_total,
            "vulnerability_checks_enabled": vulns_on,
            "vulnerability_checks_total": vulns_total,
            "attack_steps_line": _count_line(steps_on, steps_total, "attack step", "attack steps"),
            "vulnerability_checks_line": _count_line(
                vulns_on, vulns_total, "vulnerability check", "vulnerability checks"
            ),
            "attack_steps_not_run": steps_total - steps_on,
            "not_run_line": (
                f"{steps_total - steps_on} "
                f"{'attack step' if steps_total - steps_on == 1 else 'attack steps'}"
            ),
        }
        steps_by_cause = _attack_steps_by_cause(excluded)
        if sum(steps_by_cause.values()) == steps_total - steps_on:
            # Served only when the rows account for the figure exactly, so the
            # breakdown can never disagree with the number it explains.
            cleanup_cause = (
                str((block.get("cleanup_dependent") or {}).get("cause") or "")
                if isinstance(block.get("cleanup_dependent"), Mapping)
                else ""
            )
            figures["ran"]["attack_steps_not_run_by_cause"] = steps_by_cause
            figures["ran"]["not_run_breakdown_line"] = not_run_breakdown_line(
                steps_by_cause, cleanup_cause
            )
    cleanup = block.get("cleanup_dependent") if isinstance(block.get("cleanup_dependent"), Mapping) else {}
    pending = int(cleanup.get("count") or 0) if cleanup.get("present") else 0
    if pending and str(cleanup.get("cause") or "") == "not_yet_confirmed":
        figures["ran_pending_line"] = (
            f"{pending} more once the cleanup account is confirmed"
        )
    figures["cleanup_account_summary"] = cleanup_account_summary(block)
    figures["operator_decisions"] = operator_decisions_view(block.get(ROUTES_BY_OPERATOR_DECISION_KEY))
    figures["operator_decided_steps"] = operator_decided_steps_view(block.get(OPERATOR_DECIDED_STEPS_KEY))
    return figures


def _attack_steps_by_cause(excluded: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Excluded attack steps (the client unit) per cause key."""
    out = {
        EXCLUDED_CAUSE_CLEANUP_ACCOUNT: 0,
        EXCLUDED_CAUSE_POLICY: 0,
        EXCLUDED_CAUSE_DEPENDENCY: 0,
    }
    for row in excluded:
        if row.get("group") == GROUP_ATTACK_STEPS and row.get("kind") == KIND_TECHNIQUE:
            out[excluded_cause(row)] += 1
    return out


def not_run_breakdown_line(by_cause: Mapping[str, Any], cleanup_cause: str = "") -> str:
    """``"18 without a cleanup account · 8 excluded by the policy"``, or ``""``.

    One phrase per cause with a count, in a fixed order (cleanup account,
    policy, dependency). The cleanup phrase follows the
    cleanup-dependent view's cause: an account being confirmed is "waiting",
    a missing one is "without".
    """
    cleanup_phrase = (
        "waiting for the cleanup account"
        if cleanup_cause == "not_yet_confirmed"
        else "without a cleanup account"
    )
    phrases = {
        EXCLUDED_CAUSE_CLEANUP_ACCOUNT: cleanup_phrase,
        EXCLUDED_CAUSE_POLICY: "excluded by the policy",
        EXCLUDED_CAUSE_DEPENDENCY: "off because a check it needs is off",
    }
    parts = []
    for cause, phrase in phrases.items():
        try:
            n = int(by_cause.get(cause) or 0)
        except (TypeError, ValueError):
            n = 0
        if n > 0:
            parts.append(f"{n} {phrase}")
    return " · ".join(parts)


def cleanup_account_summary(block: Any) -> dict[str, Any]:
    """One answer about the cleanup account, from the checklist and the cleanup-dependent view.

    ``state`` is ``not_supplied``, ``being_confirmed``, ``can_undo_all``,
    ``cannot_undo_some`` or ``unknown``; ``line`` is the one-line answer and
    ``places_line`` names the places the checklist answered for. Never a guess:
    a run with neither record reads ``unknown`` with an empty line.
    """
    from adscan_core.reporting.reversal_capability import (  # noqa: PLC0415
        ANSWER_NO,
        ANSWER_UNCONFIRMED,
        ANSWER_YES,
    )

    if not isinstance(block, Mapping):
        return {"state": "unknown", "principal": "", "line": "", "places_line": ""}
    cleanup = block.get("cleanup_dependent") if isinstance(block.get("cleanup_dependent"), Mapping) else {}
    cause = str(cleanup.get("cause") or "") if cleanup.get("present") else ""
    view = _reversal_capability_view(block)
    principal = ""
    rows: list[Mapping[str, Any]] = []
    for forest in view.get("forests") or ():
        if not principal and forest.get("principal"):
            principal = str(forest["principal"])
        rows += [r for r in forest.get("rows") or () if isinstance(r, Mapping)]
    for check in view.get("account_checks") or ():
        if not principal and check.get("principal"):
            principal = str(check["principal"])
    required = [r for r in rows if r.get("required")]
    lacking = sum(
        len(r.get("subjects") or [r.get("subject")])
        for r in required
        if r.get("answer") in (ANSWER_NO, ANSWER_UNCONFIRMED)
    )
    yes_places = [str(r.get("place") or "") for r in required if r.get("answer") == ANSWER_YES]
    places = list(dict.fromkeys(p for p in yes_places if p))
    places_line = ""
    if places and not lacking:
        joined = places[0] if len(places) == 1 else ", ".join(places[:-1]) + f" and {places[-1]}"
        places_line = f"{joined}: yes"
    # The checklist named the account and answered for it: it was supplied,
    # whatever a cleanup-dependent view says (a view re-derived where the
    # account was gone must never turn a verified account into "Not supplied").
    verified = bool(principal) and any(
        r.get("answer") in (ANSWER_YES, ANSWER_NO, ANSWER_UNCONFIRMED) for r in required
    )
    if not verified and (
        cause == "no_cleanup_account"
        or (view.get("present") and not view.get("cleanup_account_supplied") and not principal)
    ):
        state, line = "not_supplied", "Not supplied"
    elif cause == "not_yet_confirmed":
        state, line = "being_confirmed", "being confirmed"
    elif lacking:
        state = "cannot_undo_some"
        line = f"cannot undo {lacking} {'kind' if lacking == 1 else 'kinds'} of change"
    elif required:
        state, line = "can_undo_all", "can undo every change in scope"
    else:
        state, line = "unknown", ""
    return {
        "state": state,
        "principal": principal,
        "line": line,
        "places_line": places_line,
        "yes_count": sum(1 for r in required if r.get("answer") == ANSWER_YES),
        "required_count": len(required),
    }


#: Block key: routes an operator decision left unexecuted, split by how it went.
ROUTES_BY_OPERATOR_DECISION_KEY = "routes_by_operator_decision"
#: Block key: every attack step an operator decision kept from running, one row
#: per step, read from the attack graph at the disclosure seam (not from a route
#: listing, so a decision about a step on no listed route is still stated).
#: Row: ``{relation, technique_phrase, technique_token, source, target, reason,
#: declined_by?, declined_at?, timeout_seconds?, absent_since?, question?,
#: over_several_routes, domain?}``; ``reason`` is ``operator_declined`` or
#: ``operator_required`` (awaiting approval). Absent when there are none.
OPERATOR_DECIDED_STEPS_KEY = "operator_decided_steps"


def operator_decided_steps_view(raw: Any) -> dict[str, Any]:
    """The decided-steps register, worded in the report language.

    ``rows`` carry the technique headline, the two objects it joins (display
    form) and the outcome in the step chip's own words. ``declined`` (an answer
    about that step), ``stopped`` (one answer for every route left, "Don't run a
    route now") and ``awaiting`` (a question nobody answered) are counted apart,
    never folded together.
    """
    from adscan_core.path_offer import display_label  # noqa: PLC0415

    rows: list[dict[str, Any]] = []
    declined = awaiting = stopped = 0
    for entry in raw if isinstance(raw, (list, tuple)) else ():
        if not isinstance(entry, Mapping):
            continue
        reason = str(entry.get("reason") or "")
        if reason == REASON_OPERATOR_DECLINED and entry.get("over_several_routes") is True:
            stopped += 1
            kind = "stopped"
        elif reason == REASON_OPERATOR_DECLINED:
            declined += 1
            kind = "declined"
        elif reason == REASON_AWAITING_APPROVAL:
            awaiting += 1
            kind = "awaiting"
        else:
            continue
        domain = str(entry.get("domain") or "") or None
        rows.append(
            {
                "kind": kind,
                "title": copy.decided_step_title(
                    str(entry.get("technique_phrase") or entry.get("relation") or ""),
                    str(entry.get("technique_token") or ""),
                ),
                "source": display_label(str(entry.get("source") or ""), domain),
                "target": display_label(str(entry.get("target") or ""), domain),
                "outcome": copy.decided_step_outcome(entry),
                "declined_by": str(entry.get("declined_by") or ""),
                "declined_at": str(entry.get("declined_at") or ""),
            }
        )
    return {
        "present": bool(rows),
        "heading": gettext(copy.OPERATOR_DECISIONS_HEADING) if rows else "",
        "summary": copy.decided_steps_summary(declined, awaiting, stopped),
        "declined": declined,
        "awaiting": awaiting,
        "stopped": stopped,
        "rows": rows,
    }


def operator_decisions_view(raw: Any) -> dict[str, Any]:
    """The routes an operator decision kept from running, worded once.

    ``raw`` is ``{declined, no_answer, timeout_seconds}`` written at the
    disclosure seam from the annotated listing. ``declined_line`` /
    ``no_answer_line`` are ``""`` when the count is 0.
    """
    if not isinstance(raw, Mapping):
        return {
            "declined": 0,
            "no_answer": 0,
            "declined_line": "",
            "no_answer_line": "",
            "no_answer_title": "",
        }
    declined = max(0, int(raw.get("declined") or 0))
    no_answer = max(0, int(raw.get("no_answer") or 0))
    minutes = max(0, int(raw.get("timeout_seconds") or 0)) // 60

    def routes(n: int) -> str:
        return f"{n} {'route was' if n == 1 else 'routes were'}"

    declined_line = (
        f"{routes(declined)} mapped, not executed: an operator declined to run them."
        if declined
        else ""
    )
    if no_answer and minutes:
        no_answer_line = (
            f"{routes(no_answer)} mapped, not executed: no operator answered within "
            f"{minutes} minutes."
        )
    elif no_answer:
        no_answer_line = f"{routes(no_answer)} mapped, not executed: no operator answered."
    else:
        no_answer_line = ""
    return {
        "declined": declined,
        "no_answer": no_answer,
        "timeout_minutes": minutes,
        "declined_line": declined_line,
        "no_answer_line": no_answer_line,
        "no_answer_title": _no_answer_title(raw.get("questions")) if no_answer else "",
    }


#: How each unanswered question is named (``annotate.QUESTION_*``).
_QUESTION_NAMES = {"step_approval": "a step approval", "route_choice": "a route choice"}


def _no_answer_title(questions: Any) -> str:
    """The headline over the routes no answer left unexecuted, from what went unanswered.

    Names the question kinds the stopped routes recorded: the approval of a step
    inside a chosen route, the choice of which route to run, or both. A record
    without the kind (written before it existed) reads as an operator question.
    """
    kinds = questions if isinstance(questions, Mapping) else {}
    named = [name for key, name in _QUESTION_NAMES.items() if int(kinds.get(key) or 0) > 0]
    if not named:
        return "Nobody answered an operator question"
    return "Nobody answered " + " and ".join(named)


def _agreed_matches(block: Mapping[str, Any]) -> bool | None:
    """True/False against the agreed policy; ``None`` when none was agreed."""
    agreed = block.get(AGREED_POLICY_KEY)
    if not isinstance(agreed, Mapping) or not isinstance(agreed.get("matches"), bool):
        return None
    return bool(agreed["matches"])


def _reversal_capability_view(block: Mapping[str, Any]) -> dict[str, Any]:
    from adscan_core.reporting.reversal_capability import (  # noqa: PLC0415
        checklist_text_lines,
        reversal_capability_view,
    )

    raw = block.get("reversal_capability")
    if not isinstance(raw, Mapping):
        return {"present": False, "forests": [], "nobody_rows": [], "lines": [], "text_lines": []}
    view = reversal_capability_view(raw)
    view["text_lines"] = checklist_text_lines(view)
    return view


def revert_permission_line(block: Any) -> str:
    """What the run did about the cleanup account, or ``""``.

    The policy-level lines (which steps hinge on the account) come from the
    safety summary; the per-domain verdicts say what the run established.
    """
    from adscan_core.scan_policy.revert_permission import (  # noqa: PLC0415
        RevertPermissionVerdict,
        verdict_line,
    )

    if not isinstance(block, Mapping):
        return ""
    safety = block.get("safety_summary") if isinstance(block.get("safety_summary"), Mapping) else {}
    # The policy-level lines are stored in English; each is rebuilt in the
    # render's language from what the block records. The verdicts are worded
    # here, in the render's language.
    parts = copy.localized_revert_permission_lines(safety.get("revert_permission_lines") or (), block)
    section = block.get("revert_permission") if isinstance(block.get("revert_permission"), Mapping) else {}
    for raw in section.get("verdicts") or ():
        if isinstance(raw, Mapping):
            parts.append(verdict_line(RevertPermissionVerdict.from_mapping(raw)))
    return join_sentences(parts)


def merged_scan_policy_block(entries: Iterable[Any]) -> Mapping[str, Any] | None:
    """The one block a multi-domain run is disclosed from, or ``None``.

    The policy resolution is the same for every domain, but the stamp is not
    identical: an out-of-scope domain (a trust partner only mapped) carries no
    ``reversal_capability``, and the pace and post-compromise record are per
    domain. So the choice must not depend on the order the domains arrive in:

    * the block with the most exclusions wins (a run that stamped domains at
      different moments prints the stricter statement);
    * on a tie, an in-scope block (one carrying the cleanup-account checklist)
      wins over an out-of-scope one;
    * if the winner still carries no checklist and another domain's block
      does, the newest checklist is carried onto a copy of the winner, because
      the checklist is a run-level statement about the in-scope forests.

    The report and the web both disclose through this function (directly or
    through :func:`merge_scan_policy_coverage`), so they cannot pick different
    domains' blocks.
    """
    best: Mapping[str, Any] | None = None
    capability: Mapping[str, Any] | None = None
    decided: list[dict[str, Any]] = []
    for entry in entries or ():
        if not isinstance(entry, Mapping):
            continue
        block = entry.get(SCAN_POLICY_COVERAGE_KEY)
        if not isinstance(block, Mapping) or not block.get("statement"):
            continue
        # Each domain records the decisions taken about its own steps: the
        # run-level register is all of them.
        for row in block.get(OPERATOR_DECIDED_STEPS_KEY) or ():
            if isinstance(row, Mapping) and row not in decided:
                decided.append(dict(row))
        raw = block.get("reversal_capability")
        if isinstance(raw, Mapping) and (
            capability is None
            or str(raw.get("checked_at") or "") > str(capability.get("checked_at") or "")
        ):
            capability = raw
        if best is None or _merge_rank(block) > _merge_rank(best):
            best = block
    if best is None:
        return None
    if capability is not None and not isinstance(best.get("reversal_capability"), Mapping):
        best = {**best, "reversal_capability": dict(capability)}
    if decided:
        best = {**best, OPERATOR_DECIDED_STEPS_KEY: decided}
    return best


def _merge_rank(block: Mapping[str, Any]) -> tuple[int, bool]:
    return (
        len(block.get("excluded") or ()),
        isinstance(block.get("reversal_capability"), Mapping),
    )


def run_was_unattended(entries: Iterable[Any]) -> bool:
    """True only when the run's stamped execution mode is ``unattended``.

    Read from the block every domain stamps (``execution_mode`` is the mode the
    run OBEYED, a scheduled run's override included). A run decided step by step
    (``attended``), a map-only run, or a workspace with no stamp is never
    described as unattended: a client-facing "unattended" claim rests on this.
    """
    block = merged_scan_policy_block(entries)
    if not isinstance(block, Mapping):
        return False
    return str(block.get("execution_mode") or "").strip().lower() == EXECUTION_UNATTENDED


def merge_scan_policy_coverage(entries: Iterable[Any]) -> dict[str, Any]:
    """One view for a multi-domain report, from :func:`merged_scan_policy_block`."""
    return scan_policy_coverage_view(merged_scan_policy_block(entries))


def policy_excluded_keys(json_data: Mapping[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    """``(finding_keys, control_keys)`` the run's policy excluded, across domains.

    Read by the compliance engine from the renderer's ``report_data``. Empty
    when no block is present (an older workspace, or a run without a policy).
    """
    findings: set[str] = set()
    controls: set[str] = set()
    for value in (json_data or {}).values():
        if not isinstance(value, Mapping):
            continue
        block = value.get(SCAN_POLICY_COVERAGE_KEY)
        if not isinstance(block, Mapping):
            continue
        findings.update(str(k) for k in (block.get("excluded_finding_keys") or ()) if k)
        controls.update(str(k) for k in (block.get("excluded_control_keys") or ()) if k)
    return frozenset(findings), frozenset(controls)


__all__ = (
    "run_was_unattended",
    "NOT_ASSESSED_REASON",
    "OPERATOR_DECIDED_STEPS_KEY",
    "POSITIVE_CONTROL_CVE_PRODUCERS",
    "REASON_DEPENDENCY_EXCLUDED",
    "SCAN_POLICY_COVERAGE_KEY",
    "EXECUTION_LINES",
    "OUTCOME_LABELS",
    "OUTCOME_MAPPED_NOT_EXECUTED",
    "OUTCOME_NOT_ASSESSED",
    "OUTCOME_NOT_CHECKED",
    "OUTCOME_NOT_COLLECTED",
    "SCHEMA_VERSION",
    "SOURCE_LABELS",
    "build_scan_policy_coverage",
    "excluded_control_keys",
    "excluded_relation_checks",
    "map_only_relation_checks",
    "RIGHT_KIND_SEPARATOR",
    "outcome_for",
    "merge_scan_policy_coverage",
    "merged_scan_policy_block",
    "operator_decided_steps_view",
    "policy_excluded_keys",
    "scan_policy_coverage_view",
)
