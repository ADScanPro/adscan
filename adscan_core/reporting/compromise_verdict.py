"""What a scan may say about whether a domain was compromised: the verdict SSOT.

"This domain held" is a claim about the client's directory, and the only
evidence that supports it is an attempt: every route to full domain compromise
was tried and none completed. A route ADscan mapped but never executed proves
nothing either way. The release gate found a Production-sensitive scan that
mapped one route to domain compromise, executed none of its steps (the policy
asks an operator to approve each step and none was present), and closed with
"no full compromise: this domain held". The domain did not hold; ADscan was not
allowed to try.

So every surface that states the outcome reads it here, from the per-domain
``exposure_kpis`` block the scan stamps (the ``path_axis.domain_breaker``
counts behind every "routes to full domain compromise" figure, plus the
operator-decision route counts) and the ``scan_policy_coverage`` block beside it.

Verdicts:

* ``domain_compromised`` -- a route was walked end to end, or the caller holds
  proof of Domain Admin control.
* ``assessment_incomplete`` -- the core phases did not complete (the caller
  passes which), so nothing below can be claimed.
* ``routes_awaiting_operator`` -- every unexecuted route waits for an operator's
  approval that never came (reason 2 below).
* ``routes_not_executed`` -- routes to domain compromise were left unexecuted
  for any mix of reasons; each reason is stated with its route count.
* ``held`` -- routes existed and every one was attempted without completing, or
  closed by a configuration ADscan observed. The only state that may say the
  domain held.
* ``no_route_found`` -- the analysis found no route to domain compromise. Not
  "held": nothing was tried because there was nothing to try.

The four reasons a mapped route did not run, each with its own wording on
every surface (founder decisions, 2026-11-08 and 2026-11-09):

1. ``excluded_by_scan_policy`` -- the scan policy excludes a step (the check is off).
2. ``operator_required`` -- awaiting approval: an attended policy, and nobody
   answered (no operator connected, or the relayed decision timed out). Nobody
   decided "no", so it is never worded as a decision.
3. ``operator_declined`` -- an operator answered "no" during the scan.
4. ``outside_engagement_scope`` -- a step acts on, or from, a domain outside the
   engagement scope (``adscan_core.reporting.engagement_scope``). Scope is
   contractual, so the route is mapped and never executed, in any run mode.

A route walked only in part stopped for a reason of its own, read from the
route itself (``route_execution_gap``) and never from the run-wide policy
figure: a step that ran and did not complete (``step_attempted``), a step ADscan
did not execute for a reason stated on the route, such as a safeguard
(``step_not_executed``), or a step run with another route's credential
(``foreign_material``). The engine stamps the per-route split as
:data:`ROUTE_CAUSES_KEY`; the release-candidate SAR once read "13 routes were
not executed because your scan policy excludes a step on them" when none of
them carried an excluded step (nine had a step that failed, four a safeguard).

A route can also be unexecuted for none of them (an operator never reached it,
or only its entry step ran); that is stated as "in this assessment".

Stdlib only, so the CLI, both report tiers and the web backend share it.
"""

from __future__ import annotations

from adscan_core.reporting.step_evidence import FAILED_STATUSES, PROVEN_STATUSES
from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n import _, format_list, gettext, gettext_noop, npgettext, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.reach_claim import awaiting_approval_cause

__all__ = [
    "NOT_EXECUTED_AWAITING_OPERATOR",
    "NOT_EXECUTED_OPERATOR_DECLINED",
    "NOT_EXECUTED_OUTSIDE_SCOPE",
    "NOT_EXECUTED_POLICY_EXCLUDED",
    "NOT_EXECUTED_THIS_RUN",
    "OPERATOR_DECISION_ROUTES_KEY",
    "ROUTE_CAUSES_KEY",
    "ROUTE_FOREIGN_MATERIAL",
    "ROUTE_STEP_ATTEMPTED",
    "ROUTE_STEP_NOT_EXECUTED",
    "unproven_route_causes",
    "OUTSIDE_SCOPE_DOMAINS_KEY",
    "OUTSIDE_SCOPE_OBJECTS_KEY",
    "OUTSIDE_SCOPE_UNCONFIRMED_KEY",
    "outside_scope_domains_of",
    "outside_scope_objects_of",
    "unconfirmed_scope_objects_of",
    "COMPROMISE_EVENT_TYPE",
    "REPLICATION_EVENT_TYPE",
    "REPLICATION_NOT_RUN_KEY",
    "REACH_ATTEMPTED",
    "REACH_ENTRY_PROVEN",
    "REACH_MAPPED",
    "REACH_PROVEN",
    "VERDICT_ASSESSMENT_INCOMPLETE",
    "VERDICT_DOMAIN_COMPROMISED",
    "VERDICT_HELD",
    "VERDICT_NO_ROUTE_FOUND",
    "VERDICT_ROUTES_AWAITING_OPERATOR",
    "VERDICT_ROUTES_NOT_EXECUTED",
    "UNEXECUTED_VERDICTS",
    "CompromiseVerdict",
    "aggregate_awaiting_wait_seconds",
    "aggregate_reach_evidence",
    "HEADLINE_VALIDATED",
    "scope_headline",
    "operator_awaiting_wait_seconds",
    "OPERATOR_AWAITING_WAIT_KEY",
    "compromise_proven_from_events",
    "derive_compromise_verdict",
    "statement_sentences",
    "not_executed_reason_from_coverage",
    "operator_decision_route_counts",
    "replication_not_run_from_events",
    "verdict_from_kpis",
    "verdict_from_report_entry",
]

VERDICT_DOMAIN_COMPROMISED = "domain_compromised"
VERDICT_ASSESSMENT_INCOMPLETE = "assessment_incomplete"
VERDICT_ROUTES_AWAITING_OPERATOR = "routes_awaiting_operator"
VERDICT_ROUTES_NOT_EXECUTED = "routes_not_executed"
VERDICT_HELD = "held"
VERDICT_NO_ROUTE_FOUND = "no_route_found"
#: Verdicts whose routes to domain compromise were mapped and not run.
UNEXECUTED_VERDICTS = frozenset({VERDICT_ROUTES_AWAITING_OPERATOR, VERDICT_ROUTES_NOT_EXECUTED})

#: The reason tokens. They are the engine's own step-note values
#: (``adscan_core.scan_policy.annotate.NOT_EXECUTED_REASON`` and
#: ``adscan_core.scan_policy.execution.REASON_*``), repeated as literals so this
#: module stays a leaf; a unit test locks them together.
NOT_EXECUTED_POLICY_EXCLUDED = "excluded_by_scan_policy"
NOT_EXECUTED_AWAITING_OPERATOR = "operator_required"
NOT_EXECUTED_OPERATOR_DECLINED = "operator_declined"
#: ``adscan_core.reporting.engagement_scope.NOT_EXECUTED_OUTSIDE_SCOPE``.
NOT_EXECUTED_OUTSIDE_SCOPE = "outside_engagement_scope"
NOT_EXECUTED_THIS_RUN = ""
#: A route walked only in part because a step on it ran and did not complete.
ROUTE_STEP_ATTEMPTED = "step_attempted"
#: A route that stopped at a step ADscan did not execute for a reason the route
#: itself states (a safeguard, no credential for the acting account, a step
#: ADscan does not automate): never a scan-policy exclusion.
ROUTE_STEP_NOT_EXECUTED = "step_not_executed"
#: A route every step of which ran, one with a credential another route produced.
ROUTE_FOREIGN_MATERIAL = "foreign_material"
#: Reasons the engine notes on the step itself; counted per route into
#: :data:`OPERATOR_DECISION_ROUTES_KEY`.
_STEP_NOTED_REASONS = (
    NOT_EXECUTED_OUTSIDE_SCOPE,
    NOT_EXECUTED_OPERATOR_DECLINED,
    NOT_EXECUTED_AWAITING_OPERATOR,
)

#: ``exposure_kpis`` key: ``{reason: routes}`` for the routes to full domain
#: compromise a step-level note kept from running (``operator_declined`` /
#: ``operator_required`` / ``outside_engagement_scope``). Absent when there are
#: none. The key keeps its historical name so persisted blocks still read.
OPERATOR_DECISION_ROUTES_KEY = "operator_decision_routes"
#: ``exposure_kpis`` key: ``{cause: routes}`` for EVERY unproven route to full
#: domain compromise (status partial or not run), each counted once under the
#: cause read from the route itself (:func:`unproven_route_causes`). Always
#: stamped by an engine that knows it (``{}`` when there are none), so its
#: presence tells the verdict to stop applying the run-wide policy figure.
ROUTE_CAUSES_KEY = "unproven_route_causes"
#: ``exposure_kpis`` key: how long the relayed approval requests behind the
#: routes awaiting approval waited before they timed out (seconds, the longest).
#: Absent when no request timed out, which is how the verdict tells "nobody
#: answered in time" from "nobody was there to ask".
OPERATOR_AWAITING_WAIT_KEY = "operator_awaiting_wait_seconds"
#: ``exposure_kpis`` key: why the domain's credential database was NOT replicated
#: although the domain was proven compromised (the DCSync step was reached with a
#: verified replication-capable account we control, then declined by the operator,
#: excluded by the scan policy, or left awaiting an approval). One of
#: ``operator_declined`` / ``excluded_by_scan_policy`` / ``operator_required``.
#: Absent when a replication ran, or the compromise came another way. Stamped from
#: the domain's technical events (:func:`replication_not_run_from_events`).
REPLICATION_NOT_RUN_KEY = "replication_not_run"
#: Technical event the ``promote_to_pwned`` SSOT records; its ``details`` carry
#: ``replication_not_run`` when the promotion came without a replication.
COMPROMISE_EVENT_TYPE = "domain_compromise"
#: Technical event recorded when a full credential replication completed.
REPLICATION_EVENT_TYPE = "credential_replication"
_REPLICATION_NOT_RUN_REASONS = frozenset(
    {"operator_declined", "excluded_by_scan_policy", "operator_required"}
)
#: ``exposure_kpis`` key: the out-of-scope domains the unexecuted routes to full
#: domain compromise pass through, so the verdict can name them. Absent when
#: there are none.
OUTSIDE_SCOPE_DOMAINS_KEY = "outside_scope_domains"
#: ``exposure_kpis`` key: the hosts and accounts the ASSET scope excluded on
#: those routes (inside an in-scope domain), so the verdict names the object and
#: never calls the client's own domain outside the scope. Absent when none.
OUTSIDE_SCOPE_OBJECTS_KEY = "outside_scope_objects"
#: ``exposure_kpis`` key: the objects on those routes the engine could not
#: confirm as within the scope (left alone as a precaution). Absent when none.
OUTSIDE_SCOPE_UNCONFIRMED_KEY = "outside_scope_unconfirmed_objects"

#: How far the strongest route to domain compromise was executed. Drives the
#: reach phrase (``reach_claim``) so a mapped route is never described as having
#: its entry step proven.
REACH_PROVEN = "proven"
REACH_ENTRY_PROVEN = "entry_proven"
REACH_ATTEMPTED = "attempted"
REACH_MAPPED = "mapped"

_REACH_ORDER = (REACH_PROVEN, REACH_ENTRY_PROVEN, REACH_ATTEMPTED, REACH_MAPPED)
#: Order reasons are stated in, and the tie-break for one aggregated reason.
_REASON_ORDER = (
    NOT_EXECUTED_OUTSIDE_SCOPE,
    NOT_EXECUTED_OPERATOR_DECLINED,
    NOT_EXECUTED_AWAITING_OPERATOR,
    NOT_EXECUTED_POLICY_EXCLUDED,
    ROUTE_STEP_ATTEMPTED,
    ROUTE_STEP_NOT_EXECUTED,
    ROUTE_FOREIGN_MATERIAL,
    NOT_EXECUTED_THIS_RUN,
)

#: Status tokens of a ``path_axis`` bucket, grouped by what they prove. Mirrors
#: the engine vocabulary (``path_state`` / ``exposure_score_service``) and the
#: web tiers (``exposure_kpis_view``). Any token not listed is NOT an attempt:
#: an unknown status can never support "held".
_PROVEN = FULLY_EXECUTED_PATH_STATUSES
_ENTRY_PROVEN = frozenset({"partial"})
_ATTEMPTED = FAILED_STATUSES | {"blocked"}
_CLOSED = frozenset({"closed_by_configuration", "not_vulnerable"})
_NON_STATUS_KEYS = frozenset({"total", "exposure_total", "safety_withheld"})


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _recap_reason_phrase(reason: str, count: int, *, awaiting_cause: str, entry_only: bool) -> str:
    """The CLI recap line for one reason: ``"N routes to domain compromise <why>"``."""
    if reason == NOT_EXECUTED_POLICY_EXCLUDED:
        return trn(
            "{n} route to domain compromise not executed, your scan policy excludes a step",
            "{n} routes to domain compromise not executed, your scan policy excludes a step",
            count,
        )
    if reason == NOT_EXECUTED_AWAITING_OPERATOR:
        return trn(
            "{n} route to domain compromise mapped, awaiting approval ({cause})",
            "{n} routes to domain compromise mapped, awaiting approval ({cause})",
            count,
            cause=awaiting_cause,
        )
    if reason == NOT_EXECUTED_OPERATOR_DECLINED:
        return trn(
            "{n} route to domain compromise not executed, the operator chose not to run it",
            "{n} routes to domain compromise not executed, the operator chose not to run them",
            count,
        )
    if reason == NOT_EXECUTED_OUTSIDE_SCOPE:
        return trn(
            "{n} route to domain compromise not executed, outside the engagement scope",
            "{n} routes to domain compromise not executed, outside the engagement scope",
            count,
        )
    if reason == ROUTE_STEP_ATTEMPTED:
        return trn(
            "{n} route to domain compromise walked in part, a step on it ran and did not complete",
            "{n} routes to domain compromise walked in part, a step on each ran and did not complete",
            count,
        )
    if reason == ROUTE_STEP_NOT_EXECUTED:
        return trn(
            "{n} route to domain compromise not walked end to end, ADscan did not execute a step on it",
            "{n} routes to domain compromise not walked end to end, ADscan did not execute a step on each",
            count,
        )
    if reason == ROUTE_FOREIGN_MATERIAL:
        return trn(
            "{n} route to domain compromise ran with a credential from another route",
            "{n} routes to domain compromise ran with a credential from another route",
            count,
        )
    if entry_only:
        return trn(
            "{n} route to domain compromise not walked end to end in this run",
            "{n} routes to domain compromise not walked end to end in this run",
            count,
        )
    return trn(
        "{n} route to domain compromise mapped, not executed in this run",
        "{n} routes to domain compromise mapped, not executed in this run",
        count,
    )


def _reason_sentence(reason: str, count: int, *, awaiting_cause: str, entry_only: bool) -> str:
    """``"N routes to full domain compromise <why>"`` for one reason, as a sentence."""
    if reason == NOT_EXECUTED_POLICY_EXCLUDED:
        return trn(
            "{n} route to full domain compromise was not executed because your scan policy excludes a step on it",
            "{n} routes to full domain compromise were not executed because your scan policy excludes a step on "
            "them",
            count,
        )
    if reason == NOT_EXECUTED_AWAITING_OPERATOR:
        return trn(
            "{n} route to full domain compromise was mapped and awaits approval, because {cause}",
            "{n} routes to full domain compromise were mapped and await approval, because {cause}",
            count,
            cause=awaiting_cause,
        )
    if reason == NOT_EXECUTED_OPERATOR_DECLINED:
        return trn(
            "{n} route to full domain compromise was not executed because the operator chose not to run it",
            "{n} routes to full domain compromise were not executed because the operator chose not to run them",
            count,
        )
    if reason == NOT_EXECUTED_OUTSIDE_SCOPE:
        return trn(
            "{n} route to full domain compromise was mapped and not executed because a step on it is outside the "
            "engagement scope",
            "{n} routes to full domain compromise were mapped and not executed because a step on them is outside "
            "the engagement scope",
            count,
        )
    if reason == ROUTE_STEP_ATTEMPTED:
        return trn(
            "{n} route to full domain compromise was walked only in part, because a step on it ran and did not "
            "complete",
            "{n} routes to full domain compromise were walked only in part, because a step on each ran and did not "
            "complete",
            count,
        )
    if reason == ROUTE_STEP_NOT_EXECUTED:
        return trn(
            "{n} route to full domain compromise was not walked end to end, because ADscan did not execute one of "
            "its steps, for the reason stated on the route",
            "{n} routes to full domain compromise were not walked end to end, because ADscan did not execute a "
            "step on each, for the reason stated on that route",
            count,
        )
    if reason == ROUTE_FOREIGN_MATERIAL:
        return trn(
            "{n} route to full domain compromise ran every step, one of them with a credential ADscan obtained "
            "through another route",
            "{n} routes to full domain compromise ran every step, one of them with a credential ADscan obtained "
            "through another route",
            count,
        )
    if entry_only:
        return trn(
            "{n} route to full domain compromise was walked only in part",
            "{n} routes to full domain compromise were walked only in part",
            count,
        )
    return trn(
        "{n} route to full domain compromise was mapped and not executed in this assessment",
        "{n} routes to full domain compromise were mapped and not executed in this assessment",
        count,
    )


#: The headline beside the exposure-to-domain-compromise figure, one per
#: outcome. "Validated" is reserved for a route walked end to end: the release
#: gate found the platform printing "Validated exposure to domain compromise"
#: beside "Proven exposure 0%" for a scan that executed no route.
HEADLINE_VALIDATED = gettext_noop("Validated exposure to domain compromise")
HEADLINE_COMPROMISE_PROVEN = gettext_noop("Full domain compromise proven")
HEADLINE_MAPPED_AWAITING = gettext_noop("Mapped exposure to domain compromise, awaiting approval")
HEADLINE_MAPPED_NOT_EXECUTED = gettext_noop("Mapped exposure to domain compromise, not walked end to end")
HEADLINE_HELD_ATTEMPTED = gettext_noop("Every route to domain compromise was attempted, none completed")
HEADLINE_HELD_CLOSED = gettext_noop("Every route to domain compromise is closed by configuration")
HEADLINE_NO_ROUTE = gettext_noop("No route to domain compromise found")
HEADLINE_INCOMPLETE = gettext_noop("Assessment incomplete, so the outcome cannot be stated")
#: Statement order when several domains share one headline (strongest first).
_HEADLINE_KIND_ORDER = (
    VERDICT_DOMAIN_COMPROMISED,
    VERDICT_ASSESSMENT_INCOMPLETE,
    VERDICT_ROUTES_NOT_EXECUTED,
    VERDICT_ROUTES_AWAITING_OPERATOR,
    VERDICT_HELD,
    VERDICT_NO_ROUTE_FOUND,
)


def _join_clauses(clauses: list[str]) -> str:
    """Join cause clauses as sentences in the report language; the last one is left open.

    The caller's template closes the last sentence, so a language whose full
    stop is not "." (Chinese "。") never receives a half-width stop between two
    of its own sentences.
    """
    capitalised = [c[0].upper() + c[1:] for c in clauses if c]
    if not capitalised:
        return ""
    closed = [tr("{clause}.", clause=c) for c in capitalised[:-1]]
    return join_sentences([*closed, capitalised[-1]])


@dataclass(frozen=True)
class CompromiseVerdict:
    """The outcome a surface may state for one domain.

    Every count is a ROUTE count over routes to full domain compromise.
    ``routes`` is the open-exposure figure every "routes to full domain
    compromise" headline prints, so the verdict and the headline cannot differ.
    ``causes`` splits the unexecuted routes by reason, in statement order.
    """

    kind: str
    routes: int = 0
    proven: int = 0
    entry_proven: int = 0
    attempted: int = 0
    not_executed: int = 0
    closed: int = 0
    causes: tuple[tuple[str, int], ...] = field(default_factory=tuple)
    missing_phases: tuple[str, ...] = ()
    outside_scope_domains: tuple[str, ...] = ()
    #: Excluded hosts or accounts the unexecuted routes pass through (display form).
    outside_scope_objects: tuple[str, ...] = ()
    #: Objects those routes pass through that could not be confirmed as in scope.
    unconfirmed_scope_objects: tuple[str, ...] = ()
    #: The recorded wait of the approval requests that timed out (seconds); 0
    #: when the routes awaiting approval had nobody to ask.
    awaiting_wait_seconds: int = 0
    #: Why the credential replication did not run on a domain proven compromised
    #: (:data:`REPLICATION_NOT_RUN_KEY`); empty when it ran or does not apply.
    replication_not_run: str = ""

    @property
    def not_completed(self) -> int:
        """Routes not attempted in full (mapped, entry step only, withheld)."""
        return self.not_executed + self.entry_proven

    @property
    def not_executed_reason(self) -> str:
        """The single reason to name when a surface can state only one."""
        return self.causes[0][0] if self.causes else NOT_EXECUTED_THIS_RUN

    @property
    def reach_evidence(self) -> str:
        """How far the strongest route was executed (``REACH_*``)."""
        if self.proven > 0:
            return REACH_PROVEN
        if self.entry_proven > 0:
            return REACH_ENTRY_PROVEN
        if self.attempted > 0 and self.not_executed == 0:
            return REACH_ATTEMPTED
        return REACH_MAPPED

    def recap_phrase(self) -> str:
        """The short outcome line the CLI recap prints beside the domain name."""
        if self.kind == VERDICT_HELD:
            if self.closed and not self.attempted:
                return _("no full compromise: every route to domain compromise is closed by configuration")
            if self.closed:
                return _(
                    "no full compromise: every route to domain compromise was attempted or closed by "
                    "configuration, none completed"
                )
            return _("no full compromise: every route to domain compromise was attempted, none completed")
        if self.kind in UNEXECUTED_VERDICTS:
            if len(self.causes) == 1:
                reason, count = self.causes[0]
                return _recap_reason_phrase(
                    reason,
                    count,
                    awaiting_cause=awaiting_approval_cause(self.awaiting_wait_seconds),
                    entry_only=bool(self.entry_proven and not self.not_executed),
                )
            parts = ", ".join(_short_reason(reason, count) for reason, count in self.causes)
            return trn(
                "{n} route to domain compromise not executed ({parts})",
                "{n} routes to domain compromise not executed ({parts})",
                self.not_completed,
                parts=parts,
            )
        if self.kind == VERDICT_NO_ROUTE_FOUND:
            return _("no route to domain compromise found")
        if self.kind == VERDICT_ASSESSMENT_INCOMPLETE:
            return _("assessment incomplete")
        return _("full domain compromise")

    def headline(self) -> str:
        """The short headline a surface prints beside the exposure figure.

        "Validated" leads only when a route to full domain compromise was walked
        end to end. A route that was mapped and not executed reads as mapped; the
        reasons are stated by :meth:`sentence`, beside the headline.
        """
        if self.proven > 0:
            return gettext(HEADLINE_VALIDATED)
        if self.kind == VERDICT_DOMAIN_COMPROMISED:
            # Domain Admin control proven by other evidence; no route was walked
            # end to end, so the figure beside it is not "validated".
            return gettext(HEADLINE_COMPROMISE_PROVEN)
        if self.kind == VERDICT_ASSESSMENT_INCOMPLETE:
            return gettext(HEADLINE_INCOMPLETE)
        if self.kind == VERDICT_ROUTES_AWAITING_OPERATOR:
            return gettext(HEADLINE_MAPPED_AWAITING)
        if self.kind == VERDICT_ROUTES_NOT_EXECUTED:
            return gettext(HEADLINE_MAPPED_NOT_EXECUTED)
        if self.kind == VERDICT_HELD:
            if self.closed and not self.attempted:
                return gettext(HEADLINE_HELD_CLOSED)
            return gettext(HEADLINE_HELD_ATTEMPTED)
        return gettext(HEADLINE_NO_ROUTE)

    @property
    def states_detail(self) -> bool:
        """Whether :meth:`sentence` says more than a headline can.

        True for a verdict whose routes were left unexecuted or whose outcome is
        not determined, and for a compromised domain whose credential
        replication did not run or whose other routes were left unexecuted for a
        stated reason. A surface that lists the verdict sentences under its
        headline lists exactly these (:func:`statement_sentences`).
        """
        if self.kind in UNEXECUTED_VERDICTS:
            return True
        if self.kind == VERDICT_DOMAIN_COMPROMISED:
            return bool(self.replication_not_run or self._stated_open_causes())
        return False

    def _stated_open_causes(self) -> tuple[tuple[str, int], ...]:
        """The unexecuted routes of a compromised domain that carry a stated reason.

        A route a compromised domain left "not executed in this assessment" has
        nothing to tell the reader once the domain fell, so it is not stated.
        """
        return tuple((r, n) for r, n in self.causes if n and r != NOT_EXECUTED_THIS_RUN)

    def _cause_clauses(self, causes: Iterable[tuple[str, int]]) -> list[str]:
        """One clause per reason a group of routes did not run, in statement order."""
        clauses = []
        entry_only = bool(self.entry_proven and not self.not_executed)
        for reason, count in causes:
            if reason == NOT_EXECUTED_OUTSIDE_SCOPE and self.outside_scope_domains:
                clause = _outside_scope_sentence(
                    count, self.outside_scope_domains, entry_proven=self.entry_proven > 0
                )
            elif reason == NOT_EXECUTED_OUTSIDE_SCOPE and (
                self.outside_scope_objects or self.unconfirmed_scope_objects
            ):
                clause = _asset_scope_sentence(
                    count,
                    self.outside_scope_objects,
                    self.unconfirmed_scope_objects,
                    entry_proven=self.entry_proven > 0,
                )
            else:
                clause = _reason_sentence(
                    reason,
                    count,
                    awaiting_cause=awaiting_approval_cause(self.awaiting_wait_seconds),
                    entry_only=entry_only,
                )
            clauses.append(clause)
        return clauses

    def sentence(self) -> str:
        """A full client sentence (or two) for a report or the platform."""
        if self.kind == VERDICT_DOMAIN_COMPROMISED:
            if self.replication_not_run:
                outcome = _replication_not_run_sentence(
                    self.replication_not_run, self.awaiting_wait_seconds
                )
            else:
                outcome = _("Full domain compromise was proven.")
            open_causes = self._stated_open_causes()
            if not open_causes:
                return outcome
            # The domain fell; the routes left unexecuted are stated for what
            # they are, never as a doubt about the outcome.
            routes = _join_clauses(self._cause_clauses(open_causes))
            return tr("{outcome} {routes}.", outcome=outcome, routes=routes)
        if self.kind == VERDICT_ASSESSMENT_INCOMPLETE:
            return _("The assessment did not complete, so it cannot show whether the domain resisted compromise.")
        if self.kind == VERDICT_NO_ROUTE_FOUND:
            return _("No route to full domain compromise was found.")
        if self.kind == VERDICT_HELD:
            if self.closed and not self.attempted:
                return _("Every route to full domain compromise is closed by the domain's own configuration.")
            if self.closed:
                return _(
                    "Every route to full domain compromise was attempted or closed by configuration, and none "
                    "completed."
                )
            return _("Every route to full domain compromise was attempted, and none completed.")
        lead = _join_clauses(self._cause_clauses(self.causes))
        return tr("{routes}. The assessment cannot say whether the domain held.", routes=lead)

    def to_dict(self) -> dict[str, Any]:
        """JSON shape for a persisted block or an API response."""
        return {
            "kind": self.kind,
            "routes": self.routes,
            "proven": self.proven,
            "entry_proven": self.entry_proven,
            "attempted": self.attempted,
            "not_executed": self.not_executed,
            "closed": self.closed,
            "causes": [{"reason": r, "routes": n} for r, n in self.causes],
            "outside_scope_domains": list(self.outside_scope_domains),
            "outside_scope_objects": list(self.outside_scope_objects),
            "unconfirmed_scope_objects": list(self.unconfirmed_scope_objects),
            "awaiting_wait_seconds": self.awaiting_wait_seconds,
            "replication_not_run": self.replication_not_run,
            "reach_evidence": self.reach_evidence,
            "recap_phrase": self.recap_phrase(),
            "headline": self.headline(),
            "sentence": self.sentence(),
        }


def _replication_not_run_sentence(reason: str, awaiting_wait_seconds: int = 0) -> str:
    """The verdict sentence for a domain proven compromised without a replication.

    An approval nobody gave names what happened (``awaiting_approval_cause``):
    the operator did not answer within the recorded wait, or nobody was there to
    ask.
    """
    if reason == NOT_EXECUTED_OPERATOR_DECLINED:
        return _(
            "Full domain compromise was proven: ADscan controls an account that can replicate the domain's "
            "credentials. The credential replication itself was not performed because the operator chose not "
            "to run it."
        )
    if reason == NOT_EXECUTED_POLICY_EXCLUDED:
        return _(
            "Full domain compromise was proven: ADscan controls an account that can replicate the domain's "
            "credentials. The credential replication itself was not performed because your scan policy "
            "excludes it."
        )
    return tr(
        "Full domain compromise was proven: ADscan controls an account that can replicate the domain's "
        "credentials. The credential replication itself was not performed because {cause}.",
        cause=awaiting_approval_cause(awaiting_wait_seconds),
    )


def compromise_proven_from_events(events: Iterable[Any] | None) -> bool:
    """Whether the domain's technical events record its compromise.

    The ``promote_to_pwned`` SSOT records a :data:`COMPROMISE_EVENT_TYPE` event
    when it promotes the domain, and only then, so a report entry that carries
    no ``auth`` marker (the persisted ``technical_report.json``) still knows the
    domain fell.
    """
    for event in events or ():
        if isinstance(event, Mapping) and str(event.get("type") or "") == COMPROMISE_EVENT_TYPE:
            return True
    return False


def statement_sentences(
    verdicts: Iterable[CompromiseVerdict], *, include_incomplete: bool = False
) -> list[str]:
    """The verdict sentences a surface lists under its headline, one per domain.

    The domains whose routes were left unexecuted, the compromised domains whose
    credential replication did not run or whose other routes were left
    unexecuted for a stated reason (:attr:`CompromiseVerdict.states_detail`),
    and, with ``include_incomplete``, the domains whose outcome is not
    determined. The SAR, the LITE report and the platform read this list.
    """
    out: list[str] = []
    for verdict in verdicts:
        if not isinstance(verdict, CompromiseVerdict):
            continue
        if verdict.states_detail or (
            include_incomplete and verdict.kind == VERDICT_ASSESSMENT_INCOMPLETE
        ):
            out.append(verdict.sentence())
    return out


def replication_not_run_from_events(events: Iterable[Any] | None) -> str:
    """Why the domain was proven compromised without a credential replication.

    Reads the domain's technical events in order: the latest
    :data:`COMPROMISE_EVENT_TYPE` event that carries a ``replication_not_run``
    reason sets it, and any later :data:`REPLICATION_EVENT_TYPE` (a full
    replication that completed) clears it. Returns ``""`` when none applies.
    """
    reason = ""
    for event in events or ():
        if not isinstance(event, Mapping):
            continue
        kind = str(event.get("type") or "")
        if kind == REPLICATION_EVENT_TYPE:
            reason = ""
        elif kind == COMPROMISE_EVENT_TYPE:
            details = event.get("details")
            value = str((details or {}).get("replication_not_run") or "") if isinstance(details, Mapping) else ""
            if value in _REPLICATION_NOT_RUN_REASONS:
                reason = value
    return reason


def _asset_scope_sentence(
    count: int, excluded: tuple[str, ...], unconfirmed: tuple[str, ...], *, entry_proven: bool
) -> str:
    """The fourth reason's sentence for objects inside an in-scope domain.

    ``excluded`` are the hosts and accounts the client excluded ("excluded from
    the engagement scope"); ``unconfirmed`` those the engine could not confirm as
    within the scope ("not confirmed as within the engagement scope"). Each is
    named in its own words, and neither ever reads as a domain the client owns
    being "outside" the scope.
    """
    parts: list[str] = []
    if excluded:
        parts.append(
            trn(
                "{names}, which is excluded from the engagement scope",
                "{names}, which are excluded from the engagement scope",
                len(excluded),
                names=format_list(list(excluded)),
            )
        )
    if unconfirmed:
        parts.append(
            trn(
                "{names}, which was not confirmed as within the engagement scope",
                "{names}, which were not confirmed as within the engagement scope",
                len(unconfirmed),
                names=format_list(list(unconfirmed)),
            )
        )
    where = tr("{excluded}, or {unconfirmed}", excluded=parts[0], unconfirmed=parts[1]) if len(parts) == 2 else parts[0]
    if entry_proven:
        return trn(
            "{n} route to full domain compromise was walked up to {where}, and not executed past it",
            "{n} routes to full domain compromise were walked up to {where}, and not executed past it",
            count,
            where=where,
        )
    return trn(
        "{n} route to full domain compromise was mapped and not executed because it passes through {where}",
        "{n} routes to full domain compromise were mapped and not executed because they pass through {where}",
        count,
        where=where,
    )


def _outside_scope_sentence(count: int, domains: tuple[str, ...], *, entry_proven: bool) -> str:
    """The fourth reason's sentence, naming the out-of-scope domains it crosses."""
    names = list(domains)
    where = format_list(names)
    if len(names) == 1:
        if entry_proven:
            return trn(
                "{n} route to full domain compromise was walked up to {where}, which is outside the engagement "
                "scope, and not executed past it",
                "{n} routes to full domain compromise were walked up to {where}, which is outside the engagement "
                "scope, and not executed past it",
                count,
                where=where,
            )
        return trn(
            "{n} route to full domain compromise was mapped and not executed because it passes through {where}, "
            "which is outside the engagement scope",
            "{n} routes to full domain compromise were mapped and not executed because they pass through {where}, "
            "which is outside the engagement scope",
            count,
            where=where,
        )
    if entry_proven:
        return trn(
            "{n} route to full domain compromise was walked up to {where}, which are outside the engagement "
            "scope, and not executed past it",
            "{n} routes to full domain compromise were walked up to {where}, which are outside the engagement "
            "scope, and not executed past it",
            count,
            where=where,
        )
    return trn(
        "{n} route to full domain compromise was mapped and not executed because it passes through {where}, "
        "which are outside the engagement scope",
        "{n} routes to full domain compromise were mapped and not executed because they pass through {where}, "
        "which are outside the engagement scope",
        count,
        where=where,
    )


def outside_scope_domains_of(records: Iterable[Any]) -> list[str]:
    """The out-of-scope domains the unproven routes to full domain compromise cross.

    Read from the engine's own step notes through the shared route split
    (``engagement_scope.split_route_at_scope``), on the routes whose stopping
    cause is the engagement scope, so it holds before any report annotation
    runs. Sorted, de-duplicated.
    """
    from adscan_core.reporting.engagement_scope import (  # noqa: PLC0415
        split_route_at_scope,
    )
    from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
        route_not_executed_cause,
    )

    found: set[str] = set()
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("compromise_class") or "").strip().lower() != "domain_breaker":
            continue
        if str(record.get("status") or "").strip().lower() in _PROVEN:
            continue
        if route_not_executed_cause(record) != NOT_EXECUTED_OUTSIDE_SCOPE:
            continue
        steps = record.get("steps")
        if isinstance(steps, list):
            split = split_route_at_scope(steps)
            found.update(split.out_domains)
            # A route stopped by a certification authority of an out-of-scope
            # domain passes through that domain to obtain its certificate.
            found.update(domain for _ca, domain in split.out_authorities if domain)
    return sorted(found)


def outside_scope_objects_of(records: Iterable[Any]) -> list[str]:
    """The excluded hosts and accounts the unproven routes to full compromise cross.

    The asset-scope twin of :func:`outside_scope_domains_of`, read from the same
    route split, in display form (the humanization SSOT). In route order,
    de-duplicated. Only the client's exclusions; the objects the engine could
    not confirm as in scope are :func:`unconfirmed_scope_objects_of`.
    """
    return _asset_objects_of(records, unconfirmed=False)


def unconfirmed_scope_objects_of(records: Iterable[Any]) -> list[str]:
    """The objects those routes cross that could not be confirmed as in scope."""
    return _asset_objects_of(records, unconfirmed=True)


def _asset_objects_of(records: Iterable[Any], *, unconfirmed: bool) -> list[str]:
    from adscan_core.reporting.engagement_scope import (  # noqa: PLC0415
        asset_objects_display,
        split_route_at_scope,
    )
    from adscan_core.scan_policy.annotate import (  # noqa: PLC0415
        route_not_executed_cause,
    )

    found: list[str] = []
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("compromise_class") or "").strip().lower() != "domain_breaker":
            continue
        if str(record.get("status") or "").strip().lower() in _PROVEN:
            continue
        if route_not_executed_cause(record) != NOT_EXECUTED_OUTSIDE_SCOPE:
            continue
        steps = record.get("steps")
        if isinstance(steps, list):
            split = split_route_at_scope(steps)
            found.extend(split.unconfirmed_objects if unconfirmed else split.out_objects)
    return asset_objects_display(found)


def _short_reason(reason: str, count: int) -> str:
    """``"2 excluded by your scan policy"``: one reason's part of the CLI recap split."""
    if reason == NOT_EXECUTED_POLICY_EXCLUDED:
        text = npgettext("route count", "{n} excluded by your scan policy", "{n} excluded by your scan policy", count)
    elif reason == NOT_EXECUTED_AWAITING_OPERATOR:
        text = npgettext("route count", "{n} awaiting approval", "{n} awaiting approval", count)
    elif reason == NOT_EXECUTED_OPERATOR_DECLINED:
        text = npgettext("route count", "{n} declined by the operator", "{n} declined by the operator", count)
    elif reason == NOT_EXECUTED_OUTSIDE_SCOPE:
        text = npgettext("route count", "{n} outside the engagement scope", "{n} outside the engagement scope", count)
    elif reason == ROUTE_STEP_ATTEMPTED:
        text = npgettext(
            "route count", "{n} with a step that did not complete", "{n} with a step that did not complete", count
        )
    elif reason == ROUTE_STEP_NOT_EXECUTED:
        text = npgettext(
            "route count", "{n} with a step ADscan did not execute", "{n} with a step ADscan did not execute", count
        )
    elif reason == ROUTE_FOREIGN_MATERIAL:
        text = npgettext(
            "route count",
            "{n} run with another route's credential",
            "{n} run with another route's credential",
            count,
        )
    elif reason == NOT_EXECUTED_THIS_RUN:
        text = npgettext("route count", "{n} not reached in this run", "{n} not reached in this run", count)
    else:
        text = npgettext("route count", "{n} not executed", "{n} not executed", count)
    return text.format(n=count)


def operator_decision_route_counts(records: Iterable[Any]) -> dict[str, int]:
    """Count the unproven full-domain-compromise routes each step note stopped.

    Reads the first not-run step's engine note on each record
    (``annotate.route_not_executed_cause``); the two operator-decision reasons
    and the engagement scope are counted here.
    """
    from adscan_core.scan_policy.annotate import route_not_executed_cause  # noqa: PLC0415

    counts: dict[str, int] = {}
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("compromise_class") or "").strip().lower() != "domain_breaker":
            continue
        if str(record.get("status") or "").strip().lower() in _PROVEN:
            continue
        cause = route_not_executed_cause(record)
        if cause in _STEP_NOTED_REASONS:
            counts[cause] = counts.get(cause, 0) + 1
    return counts


#: Step reasons that are the scan policy's own switches: the check is off, or a
#: switch keeps the account or grant the step needs from being created
#: (``scan_policy.account_effects``), or the step waited behind an excluded one.
_POLICY_STEP_REASONS = frozenset(
    {
        NOT_EXECUTED_POLICY_EXCLUDED,
        "depends_on_step_excluded_by_scan_policy",
        "local_admin_creation_off",
        "tier0_account_creation_off",
        "tier0_group_grant_off",
        "computer_account_creation_off",
    }
)
#: Step reasons that say nothing about why THIS route stopped short (the route
#: was mapped and not reached, its first step is the account the assessment
#: started from, or the post-compromise phase's own scope stated elsewhere).
_UNSTATED_STEP_REASONS = frozenset(
    {
        "",
        "not_run_in_assessment",
        "depends_on_incomplete_step",
        "assessment_start_credential",
        "objective_reached",
        "post_compromise_route_limit",
        "post_compromise_phase_off",
    }
)
_PROVEN_STEP = PROVEN_STATUSES
_STRUCTURAL_STEP_RELATIONS = frozenset({"memberof", "contains", "trustedby"})


def _first_unrun_step_reason(record: Mapping[str, Any]) -> str:
    """The noted reason of the first real step of ``record`` that did not succeed."""
    steps = record.get("steps")
    for step in steps if isinstance(steps, list) else ():
        if not isinstance(step, Mapping):
            continue
        relation = str(step.get("action") or step.get("relation") or "").strip().lower()
        status = str(step.get("status") or "").strip().lower()
        if relation in _STRUCTURAL_STEP_RELATIONS or status == "structural" or status in _PROVEN_STEP:
            continue
        details = step.get("details") if isinstance(step.get("details"), Mapping) else {}
        return str(details.get("not_executed_reason") or "").strip().lower()
    return ""


def unproven_route_cause(record: Any) -> str:
    """Why one unproven route to full domain compromise stopped short, from the route.

    Reads where the route's first gap is (``route_execution_gap``): a step that
    ran and did not complete, a step another route's credential ran, a policy
    switch, an operator decision or the engagement scope (through
    ``annotate.route_not_executed_cause``, which knows the decision-dependent
    forms), or a step ADscan did not execute for a reason the route states.
    ``""`` when the route itself states none (mapped and not reached). Pass
    records annotated with the policy exclusions when the caller has them.
    """
    if not isinstance(record, Mapping):
        return NOT_EXECUTED_THIS_RUN
    from adscan_core.reporting.route_execution_gap import (  # noqa: PLC0415
        REASON_FOREIGN_MATERIAL,
        route_execution_gap,
    )
    from adscan_core.scan_policy.annotate import route_not_executed_cause  # noqa: PLC0415

    gap_reason = str(route_execution_gap(record).get("reason") or "").strip().lower()
    if gap_reason == "attempted":
        return ROUTE_STEP_ATTEMPTED
    if gap_reason == REASON_FOREIGN_MATERIAL:
        return ROUTE_FOREIGN_MATERIAL
    reason = gap_reason or _first_unrun_step_reason(record)
    if reason in _POLICY_STEP_REASONS:
        return NOT_EXECUTED_POLICY_EXCLUDED
    noted = route_not_executed_cause(record)
    if reason in _UNSTATED_STEP_REASONS or reason in _STEP_NOTED_REASONS or reason.startswith("depends_on_"):
        # An operator decision, the scope, or nothing of its own: the annotated
        # step notes say which (a later excluded step on a mapped route included).
        return noted if noted in _REASON_ORDER else NOT_EXECUTED_THIS_RUN
    return ROUTE_STEP_NOT_EXECUTED


def unproven_route_causes(records: Iterable[Any]) -> dict[str, int]:
    """``{cause: routes}`` over the unproven routes to full domain compromise.

    Counts each route whose status is partial or not run (proven, attempted and
    configuration-closed routes are counted by status already) under
    :func:`unproven_route_cause`, so the verdict words every route by its own
    cause and never by the run-wide policy figure. ``{}`` when there are none.
    """
    known = _PROVEN | _ATTEMPTED | _CLOSED
    counts: dict[str, int] = {}
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("compromise_class") or "").strip().lower() != "domain_breaker":
            continue
        if str(record.get("status") or "").strip().lower() in known:
            continue
        cause = unproven_route_cause(record)
        counts[cause] = counts.get(cause, 0) + 1
    return counts


def operator_awaiting_wait_seconds(records: Iterable[Any]) -> int:
    """The recorded wait behind the routes to full domain compromise awaiting approval.

    Read from the step the route stopped at (``annotate.route_awaiting_wait_seconds``):
    the longest wait among the unproven routes whose cause is an approval nobody
    gave. 0 when none of them recorded one (nobody was there to ask).
    """
    from adscan_core.scan_policy.annotate import route_awaiting_wait_seconds  # noqa: PLC0415

    longest = 0
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if str(record.get("compromise_class") or "").strip().lower() != "domain_breaker":
            continue
        if str(record.get("status") or "").strip().lower() in _PROVEN:
            continue
        longest = max(longest, route_awaiting_wait_seconds(record))
    return longest


def not_executed_reason_from_coverage(
    scan_policy_coverage: Mapping[str, Any] | None,
) -> str:
    """Why this run's mapped routes did not execute, from the stamped policy block.

    ``operator_required`` when the policy left every attack step to an operator
    and none was present (``execution_decision == "map_only"``): no step of any
    route could run, whatever the policy enables. Otherwise
    ``excluded_by_scan_policy`` when a reported route carries a step the policy
    excludes, and ``""`` (this run) when the policy is not the reason.
    """
    if not isinstance(scan_policy_coverage, Mapping):
        return NOT_EXECUTED_THIS_RUN
    if str(scan_policy_coverage.get("execution_decision") or "") == "map_only":
        return NOT_EXECUTED_AWAITING_OPERATOR
    if _int(scan_policy_coverage.get("routes_not_executed")) > 0:
        return NOT_EXECUTED_POLICY_EXCLUDED
    return NOT_EXECUTED_THIS_RUN


def derive_compromise_verdict(
    domain_breaker: Mapping[str, Any] | None,
    *,
    domain_compromised: bool = False,
    missing_phases: Iterable[str] = (),
    not_executed_reason: str = NOT_EXECUTED_THIS_RUN,
    operator_decisions: Mapping[str, Any] | None = None,
    outside_scope_domains: Iterable[str] = (),
    awaiting_wait_seconds: int = 0,
    outside_scope_objects: Iterable[str] = (),
    unconfirmed_scope_objects: Iterable[str] = (),
    replication_not_run: str = "",
    route_causes: Mapping[str, Any] | None = None,
) -> CompromiseVerdict:
    """Return the verdict for one domain's ``path_axis.domain_breaker`` bucket.

    Args:
        domain_breaker: The stamped bucket (per-status counts plus ``total``,
            ``exposure_total`` and ``safety_withheld``). ``None`` reads as no
            route found.
        domain_compromised: Proof of Domain Admin control held by the caller
            (the ``pwned`` marker), which outranks every count.
        missing_phases: Core phases that did not complete; any makes the
            verdict ``assessment_incomplete``.
        not_executed_reason: The run-wide reason for the unexecuted routes no
            operator decision covers (:func:`not_executed_reason_from_coverage`).
        operator_decisions: ``{operator_declined|operator_required|
            outside_engagement_scope: routes}`` (the stamped
            :data:`OPERATOR_DECISION_ROUTES_KEY` block).
        awaiting_wait_seconds: The stamped :data:`OPERATOR_AWAITING_WAIT_KEY`,
            so "awaits approval" names an unanswered request rather than an
            absent operator when one was asked.
        replication_not_run: The stamped :data:`REPLICATION_NOT_RUN_KEY`; worded
            only on a ``domain_compromised`` verdict.
        route_causes: The stamped :data:`ROUTE_CAUSES_KEY` (``{cause: routes}``
            for every unproven route). When present it is the whole split: the
            run-wide ``not_executed_reason`` and ``operator_decisions`` are not
            applied, so no route is worded by a cause it does not carry. When
            absent (a block stamped before the key existed), the run-wide reason
            applies only to routes nothing of which ran; a route walked in part
            is never attributed to it.
    """
    bucket = domain_breaker if isinstance(domain_breaker, Mapping) else {}
    counts = {
        str(k).strip().lower(): _int(v)
        for k, v in bucket.items()
        if str(k) not in _NON_STATUS_KEYS
    }
    proven = sum(n for k, n in counts.items() if k in _PROVEN)
    entry_proven = sum(n for k, n in counts.items() if k in _ENTRY_PROVEN)
    attempted_raw = sum(n for k, n in counts.items() if k in _ATTEMPTED)
    # A route withheld for safety is counted under ``blocked``: ADscan declined
    # to run it, so it is not an attempt.
    withheld = min(_int(bucket.get("safety_withheld")), attempted_raw)
    attempted = attempted_raw - withheld
    closed = sum(n for k, n in counts.items() if k in _CLOSED)
    known = _PROVEN | _ENTRY_PROVEN | _ATTEMPTED | _CLOSED
    not_executed = sum(n for k, n in counts.items() if k not in known) + withheld
    routes = proven + entry_proven + attempted + not_executed
    if bucket.get("exposure_total") is not None:
        # The headline figure. Not-assessed routes sit outside it but still
        # block a "held" claim through ``not_executed``.
        routes = max(_int(bucket.get("exposure_total")), proven + entry_proven + attempted)
    missing = tuple(str(p) for p in missing_phases if str(p or "").strip())

    # Split the unexecuted routes by reason: the operator decisions recorded on
    # their steps first, then the run-wide reason for the rest.
    remaining = not_executed + entry_proven
    by_reason: dict[str, int] = {}
    if isinstance(route_causes, Mapping):
        # Every unproven route counted under its own cause by the engine.
        for reason in _REASON_ORDER:
            n = min(_int(route_causes.get(reason)), remaining)
            if n:
                by_reason[reason] = by_reason.get(reason, 0) + n
                remaining -= n
        if remaining:
            by_reason[NOT_EXECUTED_THIS_RUN] = by_reason.get(NOT_EXECUTED_THIS_RUN, 0) + remaining
    else:
        for reason in _STEP_NOTED_REASONS:
            n = min(_int((operator_decisions or {}).get(reason)), remaining)
            if n:
                by_reason[reason] = by_reason.get(reason, 0) + n
                remaining -= n
        if remaining:
            run_reason = str(not_executed_reason or "")
            if run_reason not in _REASON_ORDER:
                run_reason = NOT_EXECUTED_THIS_RUN
            # The run-wide reason says nothing about a route walked in part:
            # only routes nothing of which ran may take it.
            mapped_only = min(remaining, not_executed)
            if mapped_only:
                by_reason[run_reason] = by_reason.get(run_reason, 0) + mapped_only
                remaining -= mapped_only
            if remaining:
                by_reason[NOT_EXECUTED_THIS_RUN] = by_reason.get(NOT_EXECUTED_THIS_RUN, 0) + remaining
    causes = tuple((r, by_reason[r]) for r in _REASON_ORDER if by_reason.get(r))
    scope_domains = tuple(
        dict.fromkeys(
            str(d).strip().lower() for d in (outside_scope_domains or ()) if str(d or "").strip()
        )
    )

    scope_objects = tuple(
        dict.fromkeys(
            str(o).strip() for o in (outside_scope_objects or ()) if str(o or "").strip()
        )
    )
    unconfirmed_objects = tuple(
        dict.fromkeys(
            str(o).strip() for o in (unconfirmed_scope_objects or ()) if str(o or "").strip()
        )
    )

    def _make(kind: str) -> CompromiseVerdict:
        return CompromiseVerdict(
            kind=kind,
            routes=max(routes, not_executed + entry_proven if kind in UNEXECUTED_VERDICTS else 0),
            proven=proven,
            entry_proven=entry_proven,
            attempted=attempted,
            not_executed=not_executed,
            closed=closed,
            causes=causes,
            missing_phases=missing,
            outside_scope_domains=scope_domains,
            outside_scope_objects=scope_objects,
            unconfirmed_scope_objects=unconfirmed_objects,
            awaiting_wait_seconds=_int(awaiting_wait_seconds),
            replication_not_run=(
                str(replication_not_run or "")
                if kind == VERDICT_DOMAIN_COMPROMISED
                and str(replication_not_run or "") in _REPLICATION_NOT_RUN_REASONS
                else ""
            ),
        )

    if domain_compromised or proven > 0:
        return _make(VERDICT_DOMAIN_COMPROMISED)
    if missing:
        return _make(VERDICT_ASSESSMENT_INCOMPLETE)
    if entry_proven + not_executed > 0:
        only_awaiting = [r for r, _n in causes] == [NOT_EXECUTED_AWAITING_OPERATOR]
        return _make(
            VERDICT_ROUTES_AWAITING_OPERATOR if only_awaiting else VERDICT_ROUTES_NOT_EXECUTED
        )
    if attempted + closed > 0:
        return _make(VERDICT_HELD)
    return _make(VERDICT_NO_ROUTE_FOUND)


def verdict_from_report_entry(
    entry: Mapping[str, Any] | None,
    *,
    domain_compromised: bool | None = None,
    missing_phases: Iterable[str] = (),
) -> CompromiseVerdict:
    """Return the verdict for one ``technical_report.json`` domain entry.

    Reads ``exposure_kpis`` (the ``domain_breaker`` bucket and the operator
    decision counts) and ``scan_policy_coverage``. ``domain_compromised``
    defaults to the entry's own ``auth == "pwned"`` marker, or the
    promotion event among its ``events`` (the persisted report shape).
    """
    entry = entry if isinstance(entry, Mapping) else {}
    if domain_compromised is None:
        # The live ``domains_data`` carries ``auth == "pwned"``; the persisted
        # report entry carries the promotion's own event instead.
        domain_compromised = str(entry.get("auth") or "").strip().lower() == "pwned" or (
            compromise_proven_from_events(entry.get("events"))
        )
    if not tuple(missing_phases or ()):
        # The phases the entry itself records as not completed (an operator
        # stop, a lost domain controller): a verdict never claims "held" over them.
        from adscan_core.reporting.phase_section_coverage import (  # noqa: PLC0415
            verdict_missing_phases,
        )

        missing_phases = verdict_missing_phases(entry)
    kpis = entry.get("exposure_kpis")
    kpis_map = kpis if isinstance(kpis, Mapping) else {}
    if REPLICATION_NOT_RUN_KEY not in kpis_map:
        # An entry whose KPI block was stamped before its events (or has no KPI
        # block at all): derive the reason from the events themselves, the source
        # the stamp reads.
        reason = replication_not_run_from_events(entry.get("events"))
        if reason:
            kpis = {**kpis_map, REPLICATION_NOT_RUN_KEY: reason}
    return verdict_from_kpis(
        kpis,
        entry.get("scan_policy_coverage"),
        domain_compromised=bool(domain_compromised),
        missing_phases=missing_phases,
    )


#: Key the engine stamps into ``exposure_kpis``: the titles of the core phases
#: (``phase_section_coverage.VERDICT_PHASES``) the domain did not complete.
#: Read by :func:`verdict_from_kpis`, so the web's persisted KPI block carries it.
INCOMPLETE_CORE_PHASES_KEY = "incomplete_core_phases"


def verdict_from_kpis(
    exposure_kpis: Mapping[str, Any] | None,
    scan_policy_coverage: Mapping[str, Any] | None,
    *,
    domain_compromised: bool = False,
    missing_phases: Iterable[str] = (),
) -> CompromiseVerdict:
    """The verdict from the two stamped blocks (the web's persisted shape).

    ``missing_phases`` defaults to the core phases the engine stamped into the
    KPI block as not completed (:data:`INCOMPLETE_CORE_PHASES_KEY`), so a domain
    a "Skip phase" or "Finish now" stopped short of never reads "held" on any
    surface that reads the stamped KPIs.
    """
    kpis = exposure_kpis if isinstance(exposure_kpis, Mapping) else {}
    if not tuple(missing_phases or ()):
        stamped = kpis.get(INCOMPLETE_CORE_PHASES_KEY)
        missing_phases = tuple(str(p) for p in stamped) if isinstance(stamped, (list, tuple)) else ()
    path_axis = kpis.get("path_axis")
    bucket = path_axis.get("domain_breaker") if isinstance(path_axis, Mapping) else None
    decisions = kpis.get(OPERATOR_DECISION_ROUTES_KEY)
    scope_domains = kpis.get(OUTSIDE_SCOPE_DOMAINS_KEY)
    scope_objects = kpis.get(OUTSIDE_SCOPE_OBJECTS_KEY)
    unconfirmed_objects = kpis.get(OUTSIDE_SCOPE_UNCONFIRMED_KEY)
    route_causes = kpis.get(ROUTE_CAUSES_KEY)
    return derive_compromise_verdict(
        bucket,
        domain_compromised=domain_compromised,
        missing_phases=missing_phases,
        not_executed_reason=not_executed_reason_from_coverage(scan_policy_coverage),
        operator_decisions=decisions if isinstance(decisions, Mapping) else None,
        outside_scope_domains=scope_domains if isinstance(scope_domains, (list, tuple)) else (),
        awaiting_wait_seconds=_int(kpis.get(OPERATOR_AWAITING_WAIT_KEY)),
        outside_scope_objects=scope_objects if isinstance(scope_objects, (list, tuple)) else (),
        unconfirmed_scope_objects=(
            unconfirmed_objects if isinstance(unconfirmed_objects, (list, tuple)) else ()
        ),
        replication_not_run=str(kpis.get(REPLICATION_NOT_RUN_KEY) or ""),
        route_causes=route_causes if isinstance(route_causes, Mapping) else None,
    )


def scope_headline(verdicts: Iterable[CompromiseVerdict]) -> str:
    """One headline for several domains stated together (an "all domains" view).

    "Validated" leads only when some domain proved a route end to end; otherwise
    the strongest outcome in :data:`_HEADLINE_KIND_ORDER` speaks for the scope,
    so a scope never claims more than its strongest domain proves.
    """
    items = [v for v in verdicts if isinstance(v, CompromiseVerdict)]
    proven = [v for v in items if v.proven > 0]
    if proven:
        return proven[0].headline()
    for kind in _HEADLINE_KIND_ORDER:
        match = [v for v in items if v.kind == kind]
        if match:
            # Among held domains, an attempted route outranks a configuration close.
            match.sort(key=lambda v: 0 if v.attempted else 1)
            return match[0].headline()
    return gettext(HEADLINE_NO_ROUTE)


def aggregate_awaiting_wait_seconds(verdicts: Iterable[CompromiseVerdict]) -> int:
    """The longest recorded approval wait across domains (0 when none timed out).

    Passed beside :func:`aggregate_reach_evidence`'s reason to the reach phrase,
    so a multi-domain document names the same cause the per-domain verdicts do.
    """
    longest = 0
    for verdict in verdicts:
        if isinstance(verdict, CompromiseVerdict):
            longest = max(longest, int(verdict.awaiting_wait_seconds or 0))
    return longest


def aggregate_reach_evidence(
    verdicts: Iterable[CompromiseVerdict],
) -> tuple[str | None, str]:
    """Return the strongest ``REACH_*`` across domains and the reason to name.

    A multi-domain document states one reach phrase. It may claim only what the
    strongest domain proves; the reason is the first, in statement order, that
    any domain's unexecuted routes carry. ``None`` evidence when no domain
    carries a stamped route to full domain compromise (an artifact without the
    KPI block): the caller then keeps its historical wording rather than
    asserting "not executed" off an absence of data.
    """
    best: str | None = None
    reasons: set[str] = set()
    for verdict in verdicts:
        if not isinstance(verdict, CompromiseVerdict) or verdict.routes <= 0:
            continue
        if best is None or _REACH_ORDER.index(verdict.reach_evidence) < _REACH_ORDER.index(best):
            best = verdict.reach_evidence
        reasons.update(r for r, n in verdict.causes if n)
    for reason in _REASON_ORDER:
        if reason in reasons:
            return best, reason
    return best, NOT_EXECUTED_THIS_RUN
