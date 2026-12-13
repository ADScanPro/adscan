"""The validation rule: on a compromised domain, every step that did not run says why.

A full assessment validates in two phases (``adscan_core.reporting.route_execution_gap``).
On a domain the run compromised, every route of the canonical listing either ran
end to end, or each step that did not run carries a reason the client can read:
the scan policy excluded it, an operator declined or did not answer, it is
outside the engagement scope, ADscan held no credential for its account, it
obtains the assessment's starting account, the policy stops at compromise, the
route limit left it out, it would act as the reserved cleanup account, its
change could not be shown undoable, ADscan does not
automate this step's variant, or it waits on an earlier step
that did not run. A never-run step with
none of those (``not_run_in_this_assessment`` or nothing) is a defect, and so is
an attempted step without a recorded cause.

:func:`classify_domain` is the rule, pure and dependency-light: the release-gate
checker (``scripts/check_step_execution_coverage.py``) feeds it the canonical
listing and the workspace's records, and the unit tests feed it fabricated
routes. Developer-facing; no client copy.

Per-step rules applied (founder decision 2026-11-17): a ``success`` step is never
re-run; an ``attempted`` step is not retried, so it only needs a recorded cause;
a never-run step in policy and scope whose source credential is held must have
run. For a follow-up the path engine manufactured from an access step, the
credential that takes it is the access step's, so once that step succeeded a
``no_source_credential`` note on the follow-up is a defect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from adscan_core.reporting.route_execution_gap import DECLARED_NOT_EXECUTED_REASONS
from adscan_core.scan_policy.execution import (
    REASON_POST_COMPROMISE_PHASE_OFF,
    REASON_NO_SOURCE_CREDENTIAL,
)

#: Flag kinds.
UNEXPLAINED_NOT_RUN = "UNEXPLAINED_NOT_RUN"
ATTEMPTED_WITHOUT_CAUSE = "ATTEMPTED_WITHOUT_CAUSE"
NO_SOURCE_CREDENTIAL_BUT_HELD = "NO_SOURCE_CREDENTIAL_BUT_HELD"
PARTIAL_ROUTE_NOT_COMPLETED = "PARTIAL_ROUTE_NOT_COMPLETED"
#: A control edge out of an account ADscan holds that never ran and sits on no
#: listed route: no step of the report carries it, so no reason is ever stated.
UNLISTED_CONTROL_EDGE_NOT_RUN = "UNLISTED_CONTROL_EDGE_NOT_RUN"
#: A step of the route was confirmed with a credential ANOTHER route produced
#: (``acted_as.own_material`` is False), so the route reads ``partial`` although
#: every step ran. With the route-material lineage right this never happens on a
#: lab where every route can prove itself: one is a product defect to fix, not a
#: label to accept. Counted apart from :data:`FAILING_KINDS` (it says nothing
#: about an unexplained step); the checker fails on it with
#: ``--fail-on-foreign-material`` (release-gate condition
#: ``no-route-proven-with-foreign-material``).
FOREIGN_MATERIAL_ROUTE = "FOREIGN_MATERIAL_ROUTE"
#: The kinds that fail the gate (a route flag summarises its step flags).
FAILING_KINDS: frozenset[str] = frozenset(
    {
        UNEXPLAINED_NOT_RUN,
        ATTEMPTED_WITHOUT_CAUSE,
        NO_SOURCE_CREDENTIAL_BUT_HELD,
        UNLISTED_CONTROL_EDGE_NOT_RUN,
    }
)

#: Control edges ADscan has no executor for, by ``(relation, target kind)``
#: (``"*"`` = any kind), each with the reason. An unlisted, never-run edge of
#: one of these is not flagged: there is nothing ADscan could have run. Add an
#: entry only with the real reason; an edge ADscan CAN execute belongs on a
#: route or in a flag, never here.
NO_EXECUTOR_EDGES: dict[tuple[str, str], str] = {
    ("genericwrite", "container"): (
        "A property write on a plain container grants no takeover primitive; "
        "the objects inside it carry their own edges."
    ),
    ("genericall", "container"): (
        "Full control of a plain container is not executed directly; the "
        "objects inside it carry their own edges."
    ),
    ("writedacl", "container"): "A DACL grant on a plain container is not executed directly.",
    ("writeowner", "container"): "An ownership change on a plain container is not executed directly.",
    ("owns", "container"): "Ownership of a plain container is not executed directly.",
    ("genericwrite", "domain"): (
        "GenericWrite on the domain head grants no DACL write, so there is no "
        "replication-rights primitive to execute."
    ),
}

#: Reasons that explain a not-run step on a compromised domain. The
#: ``depends_on_*`` family is accepted by prefix.
EXPLAINED_REASONS: frozenset[str] = DECLARED_NOT_EXECUTED_REASONS - {
    # Declared, but not an explanation on a step of a compromised domain: the
    # phase cannot be off there (it is what validates that domain's routes).
    REASON_POST_COMPROMISE_PHASE_OFF,
}

#: Attempted-step causes that say nothing.
_NO_CAUSE = frozenset({"", "cause_not_recorded"})
_STRUCTURAL = frozenset({"memberof", "contains", "trustedby"})
_NOT_RUN = frozenset({"", "discovered", "theoretical", "pending", "unknown", "not_executed"})
_ATTEMPTED = frozenset({"attempted", "failed", "error"})
_SUCCEEDED = frozenset({"success", "succeeded"})


@dataclass
class DomainCoverage:
    """The verdict for one domain."""

    domain: str
    compromised: bool
    assessed: bool
    skipped_reason: str = ""
    routes_total: int = 0
    end_to_end: int = 0
    partial: int = 0
    flags: list[dict[str, Any]] = field(default_factory=list)

    @property
    def failing(self) -> list[dict[str, Any]]:
        return [f for f in self.flags if f["kind"] in FAILING_KINDS]

    @property
    def foreign_material_routes(self) -> int:
        """Routes with a step confirmed by another route's credential."""
        return len({f["route"] for f in self.flags if f["kind"] == FOREIGN_MATERIAL_ROUTE})

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "compromised": self.compromised,
            "assessed": self.assessed,
            "skipped_reason": self.skipped_reason,
            "routes_total": self.routes_total,
            "end_to_end": self.end_to_end,
            "partial": self.partial,
            "flags": list(self.flags),
            "failing": len(self.failing),
            "foreign_material_routes": self.foreign_material_routes,
        }


def _account(label: Any) -> str:
    text = str(label or "").strip().lower()
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    return text.split("@", 1)[0]


def _attempted_cause(details: Mapping[str, Any]) -> str:
    """The recorded cause of an attempted step (``reason_code`` or its view)."""
    code = str(details.get("reason_code") or "").strip().lower()
    if code:
        return code
    view = details.get("status_reason_view")
    if isinstance(view, Mapping):
        return str(view.get("reason_code") or view.get("code") or "").strip().lower()
    return ""


def _previous_step_succeeded(steps: list[Any], position: int) -> bool:
    """Whether the nearest earlier non-structural step (1-based ``position``) succeeded."""
    for prior in reversed(steps[: position - 1]):
        if not isinstance(prior, Mapping):
            continue
        relation = str(prior.get("action") or prior.get("relation") or "").strip().lower()
        status = str(prior.get("status") or "").strip().lower()
        if relation in _STRUCTURAL or status == "structural":
            continue
        return status in _SUCCEEDED
    return False


def classify_domain(
    domain: str,
    records: Iterable[Mapping[str, Any]],
    *,
    compromised: bool,
    full_assessment: bool,
    held_credentials: Iterable[str] = (),
    is_manufactured_followup: Callable[[str, Mapping[str, Any]], bool] | None = None,
) -> DomainCoverage:
    """Apply the rule to one domain's annotated canonical listing.

    Args:
        domain: The domain.
        records: The canonical listing, ANNOTATED (each not-run step carries its
            ``details.not_executed_reason``).
        compromised: Whether the run compromised the domain (``auth == pwned``).
        full_assessment: Whether the policy's objective is a full assessment. A
            domain-compromise objective stops at compromise by design, so its
            domains are reported as not assessed by this rule.
        held_credentials: Account names ADscan held a credential for, to check
            a ``no_source_credential`` note against.
        is_manufactured_followup: ``(relation, details) -> bool``, the engine's
            recogniser of a step the path engine manufactured from a preceding
            access step (a dump or task off ``AdminTo`` / ``HasSession``). Such a
            step is sourced at the artifact it produces, not at the account that
            takes it, so its ``from`` says nothing about the credential it needs:
            when the access step before it succeeded, a ``no_source_credential``
            note on it is false whatever ``held_credentials`` holds. Injected by
            the checker so this module stays dependency-light.
    """
    held = {_account(name) for name in held_credentials or () if str(name or "").strip()}
    out = DomainCoverage(domain=domain, compromised=compromised, assessed=False)
    routes = [r for r in records or () if isinstance(r, Mapping)]
    out.routes_total = len(routes)
    if not compromised:
        out.skipped_reason = "domain not compromised"
        return out
    if not full_assessment:
        out.skipped_reason = "the policy's objective is domain compromise"
        return out
    out.assessed = True
    for index, route in enumerate(routes, start=1):
        status = str(route.get("status") or "").strip().lower()
        if status in {"exploited", "domain_compromised", "success"}:
            out.end_to_end += 1
        elif status == "partial":
            out.partial += 1
        route_flagged = False
        steps = route.get("steps") if isinstance(route.get("steps"), list) else []
        for position, step in enumerate(steps, start=1):
            if not isinstance(step, Mapping):
                continue
            relation = str(step.get("action") or step.get("relation") or "")
            step_status = str(step.get("status") or "").strip().lower()
            if relation.strip().lower() in _STRUCTURAL or step_status == "structural":
                continue
            details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
            base = {
                "route": index,
                "route_status": status,
                "source": str(route.get("source") or ""),
                "target": str(route.get("target") or ""),
                "step": int(step.get("step") or position),
                "relation": relation,
                "from": str(details.get("from") or ""),
                "to": str(details.get("to") or ""),
            }
            if step_status in _ATTEMPTED:
                cause = _attempted_cause(details)
                if cause in _NO_CAUSE:
                    out.flags.append({**base, "kind": ATTEMPTED_WITHOUT_CAUSE, "evidence": cause or "none"})
                    route_flagged = True
                continue
            if step_status not in _NOT_RUN:
                acted_as = details.get("acted_as")
                if isinstance(acted_as, Mapping) and acted_as.get("own_material") is False:
                    out.flags.append(
                        {
                            **base,
                            "kind": FOREIGN_MATERIAL_ROUTE,
                            "evidence": (
                                f"ran as {acted_as.get('principal') or 'unknown'}, a "
                                "credential another route produced"
                            ),
                        }
                    )
                continue
            reason = str(details.get("not_executed_reason") or "").strip().lower()
            if reason == REASON_NO_SOURCE_CREDENTIAL:
                evidence = ""
                if (
                    is_manufactured_followup is not None
                    and is_manufactured_followup(relation, details)
                    and _previous_step_succeeded(steps, position)
                ):
                    evidence = "follow-up of an access step that succeeded"
                elif _account(details.get("from")) in held:
                    evidence = "credential held"
                if evidence:
                    out.flags.append({**base, "kind": NO_SOURCE_CREDENTIAL_BUT_HELD, "evidence": evidence})
                    route_flagged = True
                continue
            if reason in EXPLAINED_REASONS or reason.startswith("depends_on_"):
                continue
            # "" or not_run_in_this_assessment: nothing explains it.
            out.flags.append(
                {
                    **base,
                    "kind": UNEXPLAINED_NOT_RUN,
                    "evidence": (
                        f"reason={reason or 'none'}; source credential "
                        f"{'held' if _account(details.get('from')) in held else 'not held'}"
                    ),
                }
            )
            route_flagged = True
        if route_flagged and status == "partial":
            out.flags.append(
                {
                    "route": index,
                    "route_status": status,
                    "source": str(route.get("source") or ""),
                    "target": str(route.get("target") or ""),
                    "kind": PARTIAL_ROUTE_NOT_COMPLETED,
                    "evidence": "a step of this partly proven route has no accepted reason",
                }
            )
    return out


def _node_label(nodes: Mapping[str, Any], node_id: Any) -> str:
    node = nodes.get(str(node_id)) if isinstance(nodes, Mapping) else None
    if isinstance(node, Mapping):
        return str(node.get("label") or node.get("name") or node_id or "")
    return str(node_id or "")


def _node_kind(nodes: Mapping[str, Any], node_id: Any) -> str:
    node = nodes.get(str(node_id)) if isinstance(nodes, Mapping) else None
    if isinstance(node, Mapping):
        return str(node.get("kind") or node.get("type") or "").strip().lower()
    return ""


def _listed_edges(records: Iterable[Mapping[str, Any]]) -> set[tuple[str, str, str]]:
    listed: set[tuple[str, str, str]] = set()
    for route in records or ():
        if not isinstance(route, Mapping):
            continue
        for step in route.get("steps") if isinstance(route.get("steps"), list) else []:
            if not isinstance(step, Mapping):
                continue
            details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
            listed.add(
                (
                    str(details.get("from") or "").strip().lower(),
                    str(step.get("action") or step.get("relation") or "").strip().lower(),
                    str(details.get("to") or "").strip().lower(),
                )
            )
    return listed


def unlisted_control_edge_flags(
    graph: Mapping[str, Any],
    records: Iterable[Mapping[str, Any]],
    *,
    held_credentials: Iterable[str] = (),
    excluded_relations: Iterable[str] | Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Never-run control edges out of a held account that sit on no listed route.

    The route rule (:func:`classify_domain`) only sees steps of listed routes, so
    a control edge ADscan could have taken from an account it holds, but that
    leads to no listed route, never states why it did not run. This walks the
    attack graph instead. An edge is flagged when it is a control edge
    (``kind == "control"``), its status is a never-run status, its source is an
    account whose credential ADscan holds, it is not a step of any listed route,
    its target is not itself a held account (the takeover would not be needed),
    and :data:`NO_EXECUTOR_EDGES` does not declare it unexecutable. Call it only
    for a domain :func:`classify_domain` assessed.

    Args:
        graph: The domain's ``attack_graph.json`` (``nodes`` dict or list, ``edges``).
        records: The canonical listing (the same records the route rule reads).
        held_credentials: Account names ADscan held a credential for.
        excluded_relations: The relations the run's scan policy excluded (the
            coverage block's, through ``annotate.excluded_relations_from_block``).
            An unlisted edge of such a relation has its reason: the policy kept
            it from running, exactly as the listing annotation says of a listed
            step the executor never reached. It is not flagged.
    """
    from adscan_core.scan_policy.annotate import excluded_relation_index  # noqa: PLC0415

    excluded = excluded_relation_index(excluded_relations)
    held = {_account(name) for name in held_credentials or () if str(name or "").strip()}
    if not isinstance(graph, Mapping) or not held:
        return []
    raw_nodes = graph.get("nodes")
    if isinstance(raw_nodes, list):
        nodes: Mapping[str, Any] = {
            str(n.get("id")): n for n in raw_nodes if isinstance(n, Mapping) and n.get("id") is not None
        }
    else:
        nodes = raw_nodes if isinstance(raw_nodes, Mapping) else {}
    listed = _listed_edges(records)
    flags: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for edge in graph.get("edges") if isinstance(graph.get("edges"), list) else []:
        if not isinstance(edge, Mapping):
            continue
        if str(edge.get("kind") or "").strip().lower() != "control":
            continue
        if str(edge.get("status") or "").strip().lower() not in _NOT_RUN:
            continue
        relation = str(edge.get("relation") or "").strip()
        rel = relation.lower()
        source = _node_label(nodes, edge.get("from"))
        target = _node_label(nodes, edge.get("to"))
        if _node_kind(nodes, edge.get("from")) not in {"user", "computer", ""}:
            continue
        if _account(source) not in held:
            continue
        key = (source.strip().lower(), rel, target.strip().lower())
        if key in listed or key in seen:
            continue
        target_kind = _node_kind(nodes, edge.get("to"))
        if target_kind in {"user", "computer"} and _account(target) in held:
            continue
        if (rel, target_kind) in NO_EXECUTOR_EDGES or (rel, "*") in NO_EXECUTOR_EDGES:
            continue
        if rel in excluded or (target_kind and f"{rel}@{target_kind}" in excluded):
            continue
        seen.add(key)
        flags.append(
            {
                "route": 0,
                "route_status": "unlisted",
                "source": source,
                "target": target,
                "relation": relation,
                "from": source,
                "to": target,
                "kind": UNLISTED_CONTROL_EDGE_NOT_RUN,
                "evidence": f"source credential held; target kind {target_kind or 'unknown'}",
            }
        )
    return flags


def unique_edge_count(flags: Iterable[Mapping[str, Any]], kind: str) -> int:
    """How many distinct ``(from, relation, to)`` edges carry a flag of ``kind``."""
    return len(
        {
            (str(f.get("from")).lower(), str(f.get("relation")).lower(), str(f.get("to")).lower())
            for f in flags
            if f.get("kind") == kind
        }
    )


__all__ = (
    "ATTEMPTED_WITHOUT_CAUSE",
    "DomainCoverage",
    "EXPLAINED_REASONS",
    "FAILING_KINDS",
    "FOREIGN_MATERIAL_ROUTE",
    "NO_SOURCE_CREDENTIAL_BUT_HELD",
    "PARTIAL_ROUTE_NOT_COMPLETED",
    "NO_EXECUTOR_EDGES",
    "UNEXPLAINED_NOT_RUN",
    "UNLISTED_CONTROL_EDGE_NOT_RUN",
    "classify_domain",
    "unique_edge_count",
    "unlisted_control_edge_flags",
)
