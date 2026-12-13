"""The engine half of the post-compromise phase record and the no-credential note.

A full assessment validates in two phases (see
``adscan_core.reporting.route_execution_gap``). This module writes what the
engine knows and the deliverables must say:

* :func:`record_post_compromise_phase`: the phase ran for a domain, with the
  route limit in force and the routes the limit left out. Persisted under
  ``domains_data[<domain>]["post_compromise_validation"]``, so a resumed or
  re-rendered run reads it.
* :func:`post_compromise_record_for`: the record for a domain at scan end; when
  the phase never ran it is DERIVED from the domain's state and the policy
  (objective reached, domain not compromised, or not run), never left blank.
  The scan-controls disclosure writes it into the domain's coverage block.
* :func:`record_no_source_credential`: the executor could not start a route
  because it held no credential for the account that takes its first pending
  step; the reason is noted on that step's edge (status unchanged).
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.reporting.route_execution_gap import (
    POST_COMPROMISE_KEY,
    STATE_NOT_COMPROMISED,
    STATE_NOT_RUN,
    STATE_OBJECTIVE_REACHED,
    STATE_PHASE_DISABLED,
    STATE_RAN,
    build_post_compromise_record,
)
from adscan_core.rich_output import mark_sensitive, print_exception, print_info_debug
from adscan_core.scan_policy import settings as policy_settings
from adscan_core.scan_policy.annotate import NOTE_REASON_KEY, account_token, status_is_not_run
from adscan_core.scan_policy.execution import (
    REASON_NO_SOURCE_CREDENTIAL,
    REASON_RESERVED_CLEANUP_ACCOUNT,
)


def _domain_record(shell: Any, domain: str) -> dict[str, Any] | None:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return None
    record = domains_data.get(domain)
    return record if isinstance(record, dict) else None


def _start_principals(record: Mapping[str, Any] | None) -> list[str]:
    if not isinstance(record, Mapping):
        return []
    user = str(record.get("username") or "").strip()
    return [user] if user else []


def assessment_start_accounts(shell: Any, domain: str) -> list[str]:
    """The accounts this assessment runs as in ``domain``, normalized (``account_token``).

    The same start principals :func:`is_assessment_start_account` compares
    against, for a caller that filters a set of accounts. Never raises.
    """
    try:
        principals = _start_principals(_domain_record(shell, str(domain or "")))
        return [t for t in (account_token(p) for p in principals) if t]
    except Exception as exc:  # noqa: BLE001 - an unreadable record names nobody
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []


def is_assessment_start_account(shell: Any, domain: str, account: Any) -> bool:
    """Whether ``account`` is the account this assessment runs as in ``domain``.

    The ONE answer behind the ``assessment_start_credential`` reason: the same
    start principals the post-compromise record carries (and the annotation
    labels a step with), compared through the same normalization
    (:func:`adscan_core.scan_policy.annotate.account_token`). Never raises.
    """
    try:
        token = account_token(account)
        if not token:
            return False
        principals = _start_principals(_domain_record(shell, str(domain or "")))
        return token in {account_token(p) for p in principals}
    except Exception as exc:  # noqa: BLE001 - an unreadable record refuses nothing
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def record_post_compromise_phase(
    shell: Any,
    domain: str,
    *,
    route_limit: int = 0,
    limited_routes: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any] | None:
    """Persist that the post-compromise phase ran for ``domain``. Never raises."""
    try:
        record = _domain_record(shell, domain)
        if record is None:
            return None
        built = build_post_compromise_record(
            STATE_RAN,
            route_limit=route_limit,
            start_principals=_start_principals(record),
            limited_routes=limited_routes,
        )
        record[POST_COMPROMISE_KEY] = built
        print_info_debug(
            "[post-compromise] phase recorded: "
            f"domain={mark_sensitive(domain, 'domain')} limit={built['route_limit']} "
            f"left_out={len(built['routes_not_validated_by_limit'])}"
        )
        return built
    except Exception as exc:  # noqa: BLE001 - the record never breaks the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


def post_compromise_record_for(shell: Any, domain: str) -> dict[str, Any]:
    """The domain's post-compromise record, derived when the phase never ran.

    Ran (recorded by the phase) wins. Otherwise: the domain is not compromised
    -> ``domain_not_compromised``; it is, and the policy aims at domain
    compromise -> ``objective_reached``; it is under a full assessment and the
    phase did not run in this run -> ``not_run``. Never raises.
    """
    record = _domain_record(shell, domain)
    principals = _start_principals(record)
    try:
        existing = record.get(POST_COMPROMISE_KEY) if record is not None else None
        if isinstance(existing, Mapping) and existing.get("state") == STATE_RAN:
            return dict(existing)
        compromised = (
            str((record or {}).get("auth") or "").strip().lower() == "pwned"
        )
        if not compromised:
            state = STATE_NOT_COMPROMISED
        elif policy_settings.aims_at_domain_compromise(shell):
            state = STATE_OBJECTIVE_REACHED
        elif not policy_settings.post_compromise_phase_enabled(shell):
            # A full assessment whose policy turns the route phase off: the other
            # accounts' routes were mapped and not executed by design, distinct
            # from the operator stopping the run.
            state = STATE_PHASE_DISABLED
        else:
            state = STATE_NOT_RUN
        return build_post_compromise_record(state, start_principals=principals)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return build_post_compromise_record(STATE_NOT_RUN, start_principals=principals)


def _followup_of_proven_access(
    steps: list[Any], step: Mapping[str, Any], index: int
) -> bool:
    """Whether ``step`` is an engine-manufactured follow-up of a SUCCEEDED access step."""
    from adscan_internal.cli.attack_path_execution import (  # noqa: PLC0415
        manufactured_followup_primary_is_proven,
        manufactured_followup_primary_step_index,
    )
    from adscan_internal.services.post_exploitation.access_followups import (  # noqa: PLC0415
        step_is_engine_manufactured_followup,
    )

    relation = str(step.get("action") or "").strip().lower()
    details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
    if not step_is_engine_manufactured_followup(relation, step_details=details):
        return False
    typed_steps = [s if isinstance(s, dict) else {} for s in steps]
    primary = manufactured_followup_primary_step_index(
        steps=typed_steps,
        step_index=index,
        relation=relation,
        from_label=str(details.get("from") or "").strip(),
    )
    return manufactured_followup_primary_is_proven(typed_steps, primary)


def _actor_is_reserved_cleanup_account(
    shell: Any, *, domain: str, nodes: list[Any], steps: list[Any], index: int
) -> bool:
    """Whether the step at ``index`` (1-based) would act as the cleanup account.

    True when the step's source is the cleanup account, or is reached from it
    only through membership (``svc -> MemberOf -> Administrators -> DCSync``: the
    group step would run as its member), or when every held candidate for the
    step is the cleanup account (the actor SSOT's reserved tag).
    """
    from adscan_internal.services.attack_paths_core import (  # noqa: PLC0415
        _CONTEXT_RELATIONS_LOWER,
    )
    from adscan_internal.services.reserved_principals import (  # noqa: PLC0415
        RESERVED_PRINCIPALS_ONLY_TAG,
        is_reserved_cleanup_principal,
    )

    cursor = index
    while cursor >= 1:
        source = str(nodes[cursor - 1] or "")
        if is_reserved_cleanup_principal(shell, domain, source):
            return True
        if cursor < 2:
            break
        prior = steps[cursor - 2] if cursor - 2 < len(steps) else None
        relation = str((prior or {}).get("action") or "").strip().lower() if isinstance(prior, Mapping) else ""
        if relation not in _CONTEXT_RELATIONS_LOWER:
            break
        cursor -= 1
    try:
        from adscan_internal.cli.ace_step_execution import (  # noqa: PLC0415
            resolve_execution_candidates,
        )

        step = steps[index - 1] if index - 1 < len(steps) else {}
        relation = str((step or {}).get("action") or "") if isinstance(step, Mapping) else ""
        candidates, tag = resolve_execution_candidates(
            shell,
            domain=domain,
            context_username=None,
            summary={"steps": steps, "nodes": nodes},
            from_label=str(nodes[index - 1] or ""),
            relation=relation.strip().lower() or None,
            strict_source=True,
        )
        return not candidates and tag == RESERVED_PRINCIPALS_ONLY_TAG
    except Exception as exc:  # noqa: BLE001 - the plain reason is still true
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def record_no_source_credential(
    shell: Any, *, domain: str, summary: Mapping[str, Any]
) -> bool:
    """Note ``no_source_credential`` on the route's first never-run step. Never raises.

    The note goes on the step's graph edge with its status unchanged, through
    the same writer the operator decisions use; edge notes travel into the
    step's ``details``, where the annotation labels it.
    """
    try:
        nodes = summary.get("nodes") if isinstance(summary.get("nodes"), list) else []
        steps = summary.get("steps") if isinstance(summary.get("steps"), list) else []
        from adscan_internal.services.attack_paths_core import (  # noqa: PLC0415
            _CONTEXT_RELATIONS_LOWER,
        )

        for position, step in enumerate(steps, start=1):
            if not isinstance(step, Mapping):
                continue
            relation = str(step.get("action") or "").strip()
            if not relation or relation.lower() in _CONTEXT_RELATIONS_LOWER:
                continue
            status = str(step.get("status") or "").strip().lower()
            if not status_is_not_run(status):
                continue
            index = int(step.get("step") or position)
            if index < 1 or index >= len(nodes):
                return False
            if _followup_of_proven_access(steps, step, index):
                # Its acting credential is the holder of the access step that
                # already succeeded, never the principal the step is sourced at,
                # so "no credential for its source" would be a false statement.
                print_info_debug(
                    "[post-compromise] no source credential NOT noted on a follow-up "
                    f"of a proven access step: domain={mark_sensitive(domain, 'domain')} "
                    f"step={index} relation={mark_sensitive(relation, 'detail')}"
                )
                return False
            from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
                update_edge_status_by_labels,
            )

            reason = (
                REASON_RESERVED_CLEANUP_ACCOUNT
                if _actor_is_reserved_cleanup_account(
                    shell, domain=domain, nodes=nodes, steps=steps, index=index
                )
                else REASON_NO_SOURCE_CREDENTIAL
            )
            update_edge_status_by_labels(
                shell,
                domain,
                from_label=str(nodes[index - 1] or ""),
                relation=relation,
                to_label=str(nodes[index] or ""),
                status=status or "theoretical",
                notes={NOTE_REASON_KEY: reason},
            )
            print_info_debug(
                f"[post-compromise] {reason} noted: "
                f"domain={mark_sensitive(domain, 'domain')} step={index} "
                f"relation={mark_sensitive(relation, 'detail')}"
            )
            return True
        return False
    except Exception as exc:  # noqa: BLE001 - the note never breaks the scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


__all__ = [
    "assessment_start_accounts",
    "is_assessment_start_account",
    "post_compromise_record_for",
    "record_no_source_credential",
    "record_post_compromise_phase",
]
