"""Assessment-to-assessment delta and period aggregation (single source of truth).

Every surface that tells a client how their exposure moved between assessments
reads this module: the assessment summary sent when a scan is ingested, the
periodic executive digest, the immediate regression alert, and the executive
progress report (PDF). They cannot disagree on what was new, what was closed or
what was not re-checked, because none of them derives it.

Pure by contract: stdlib plus sibling ``adscan_core`` modules, no ORM, no web
framework, no clock. A thin adapter turns persisted rows into the value types
below (``app/services/assessment_progress_source.py`` in the web backend) and
passes them in.

The rules every consumer inherits:

* **Not re-checked is never closed.** An item is closed only when its lifecycle
  recorded a closure. A route the latest run could not re-check keeps its status
  (the coverage-aware reconcile in ``adscan_core.engagement.reconcile``), so it
  lands in ``not_reevaluated``, never in ``closed_verified``.
* **Verified means an assessment observed it.** A closure counts as verified
  only when the closing transition came from an assessment. Accepting a risk or
  dismissing a finding is the client's decision and is reported apart.
* **A regression compares like for like.** It is a route executed end to end
  that the previous assessment did not map at all (or had closed and verified),
  a route the previous assessment tried without getting through that now
  succeeds, or a domain newly compromised through one of those. A route the
  previous assessment only mapped and this one executed is "newly validated",
  not a regression: the domain did not change, the evidence did. A route only
  mapped, or one whose entry step alone is proven, never alerts (Exposure
  Validation).
* **A replaced finding is neither new nor closed.** When a retired finding key
  is replaced by successors (``adscan_core.engagement.finding_succession``), the
  retired row closes as superseded into no bucket, a successor that continues it
  stays open (not new) and inherits its first sighting, and a successor covering
  exposure the retired key never covered is new.
* **No figure without an assessment.** A period with no assessment carries the
  age of the last verification and nothing else, so an older scan's numbers can
  never read as the period's state.

Ordering. History rows are stamped by ingestion, which runs before the scan row
is marked complete and on a host whose wall clock ADscan may step to the domain
controller's. So an event written by an assessment is placed AT that assessment
(by its scan id), not by its own timestamp. Only events with no assessment (a
person's decision) are placed by their clock.
"""

from __future__ import annotations

import calendar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

from adscan_core.reporting.i18n import gettext_noop, pgettext, pgettext_noop
from adscan_core.reporting.execution_status import (
    DOMAIN_COMPROMISED_STATE,
    WEB_PROVEN_PATH_STATUSES,
)
from adscan_core.reporting.password_recovery_figures import (
    PasswordRecoveryReading,
    RemediatedPassword,
    password_recovery_reading_view,
)
from adscan_core.reporting.privilege_tier_labels import (
    PRIVILEGE_TIER_TOKEN_ORDER,
    privilege_tier_label_for_token,
)

__all__ = [
    "Assessment",
    "AssessmentDelta",
    "BUCKET_LABELS",
    "bucket_label",
    "CADENCES",
    "ComplianceReading",
    "FrameworkMeasureHistory",
    "MeasureHistory",
    "MeasurePoint",
    "MeasureReading",
    "VERIFICATION_ASSESSMENT",
    "VERIFICATION_METHODS",
    "VERIFICATION_RECHECK",
    "build_measure_history",
    "measure_readings_from_requirements",
    "verification_method_label",
    "DEFAULT_CADENCE",
    "EVIDENCE_LABELS",
    "ExposureReading",
    "ExposureSeriesPoint",
    "FAILED_ATTEMPT_STATUSES",
    "HeadlineFigures",
    "KindActivity",
    "MAPPED_EVIDENCE_LABEL",
    "PasswordRecoveryPeriod",
    "PasswordRecoveryReading",
    "build_password_recovery_period",
    "password_recovery_period_view",
    "ItemBuckets",
    "ItemRef",
    "PeriodActivity",
    "PeriodSummary",
    "Regressions",
    "SEVERITY_ORDER",
    "SeverityBand",
    "StartHereAction",
    "StatusEvent",
    "TrackedItem",
    "TrendPoint",
    "EXPOSURE_SERIES_BAND_NOTE",
    "grades_moved_by_method_note",
    "grading_method_break_note",
    "re_expressed_note",
    "build_exposure_series",
    "compute_assessment_delta",
    "evidence_label",
    "previous_period_window",
    "summarize_period",
]

#: Severity bands a finding count is split into, worst first. One vocabulary for
#: the per-scan trend the web charts and any future per-object section read.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# ── Vocabulary ──────────────────────────────────────────────────────────────

#: Lifecycle statuses meaning "the route still exists". ACCEPTED is a client
#: decision to live with the route; the route is still there, so it stays present
#: (dropping it would report an accepted risk as resolved). Same set as the web
#: scan diff (``scan_diff_service._PATH_PRESENT_LIKE``).
ROUTE_PRESENT_STATUSES = frozenset({"active", "reopened", "accepted"})

#: Lifecycle statuses meaning "the finding is open". ACCEPTED and FALSE_POSITIVE
#: are client decisions and take the finding off the open set, reported apart.
FINDING_PRESENT_STATUSES = frozenset({"open", "reopened"})

#: The closing status an assessment writes when it proved the item absent.
REMEDIATED_STATUS = "remediated"

#: What every per-assessment band count means: a finding is counted at the grade
#: it carries today, because a past grade is not recorded per assessment. A grade
#: method change (severity model 1.2) can therefore move a past point's band
#: without anything in the directory changing; each surface that shows the
#: series states it (auditor review 3, B3).
EXPOSURE_SERIES_BAND_NOTE = gettext_noop(
    "Assessments made before ADscan kept each finding's grade per assessment "
    "show their findings at the grade they carry today, which can differ from "
    "the grade that assessment reported."
)


def re_expressed_note(count: int) -> str:
    """The one line stating findings re-expressed from a retired finding.

    The shared wording the progress report and the platform print (auditor
    review 3, B4): a successor that continues a retired finding is not new,
    but the Tier 1 places it covers were never reported before. ``""`` when
    there is none.
    """
    if count <= 0:
        return ""
    from adscan_core.reporting.i18n import trn  # noqa: PLC0415

    return trn(
        "{n} finding re-expressed from a retired finding; its Tier 1 places are "
        "newly reported.",
        "{n} findings re-expressed from a retired finding; their Tier 1 places are "
        "newly reported.",
        count,
        n=count,
    )

def grading_method_break_note(version: str) -> str:
    """The one line marking the first assessment graded by a new method version.

    Shared by the platform's history and the Progress report (fourth review,
    item 4): the series breaks there, because grades before it were set by
    another method, not because the directory changed. ``""`` without a version.
    """
    if not version:
        return ""
    from adscan_core.reporting.i18n import tr  # noqa: PLC0415

    return tr(
        "First assessment graded by the ADscan attack-step model {version}. Grades "
        "before it were set by an earlier method, so a band can move here without "
        "anything changing in your directory.",
        version=version,
    )


def grades_moved_by_method_note(count: int, version: str) -> str:
    """The notice that some grades moved since the previous assessment because the method changed.

    Counted from the bands each assessment stored, never from a report file, so
    it holds on a new scan whatever the workspace kept. ``""`` when none moved.
    """
    if count <= 0:
        return ""
    from adscan_core.reporting.i18n import trn  # noqa: PLC0415

    return trn(
        "{n} finding shows a different grade from the previous assessment because the "
        "grading method changed to the ADscan attack-step model {version}, not because "
        "your directory did.",
        "{n} findings show a different grade from the previous assessment because the "
        "grading method changed to the ADscan attack-step model {version}, not because "
        "your directory did.",
        count,
        n=count,
        version=version,
    )


#: The closing status of a retired finding whose successors report the same
#: exposure under new keys. It is neither fixed nor a team decision, so it
#: closes into no bucket: the exposure goes on under the successors.
SUPERSEDED_STATUS = "superseded"

#: Execution tokens meaning the route was walked end to end (the shared SSOT).
VALIDATED_EXECUTION_STATUSES = frozenset(WEB_PROVEN_PATH_STATUSES) | {
    DOMAIN_COMPROMISED_STATE
}

NOT_REEVALUATED_STATE = "not_reevaluated"

#: Digest cadences. ``off`` sends nothing.
CADENCES = ("weekly", "monthly", "quarterly", "off")
DEFAULT_CADENCE = "monthly"

#: Execution tokens meaning the previous assessment TRIED the route and it did
#: not get through: it did not complete, or the configuration closed it. A
#: route in one of these states that now succeeds is a like-for-like change in
#: the domain, so it is a regression. A safety abstention (``blocked``) is
#: ADscan's own restraint and a route only mapped (``theoretical``) was never
#: tried: neither is a comparison, so their success now is "newly validated".
FAILED_ATTEMPT_STATUSES = frozenset({"attempted", "closed_by_configuration"})

#: How an assessment verified the state it reports. ``assessment`` is a
#: complete repeat assessment of the domain (a scheduled or on-demand scan);
#: ``recheck`` a targeted re-check of earlier findings (``adscan recheck``).
VERIFICATION_ASSESSMENT = "assessment"
VERIFICATION_RECHECK = "recheck"
VERIFICATION_METHODS: tuple[str, ...] = (VERIFICATION_ASSESSMENT, VERIFICATION_RECHECK)
#: The label of each method (drafted by the external writer, adscan-draft run
#: ``2026-12-01-adscan-private-tool-alcance-cierre-integridad-*``).
VERIFICATION_METHOD_LABELS: Mapping[str, str] = {
    VERIFICATION_ASSESSMENT: pgettext_noop("verification method", "full repeat domain assessment"),
    VERIFICATION_RECHECK: pgettext_noop(
        "verification method", "targeted finding re-check via adscan recheck"
    ),
}


def verification_method_label(method: Optional[str]) -> str:
    """The label of a verification method in the active report language."""
    label = VERIFICATION_METHOD_LABELS.get(_token(method)) or VERIFICATION_METHOD_LABELS[
        VERIFICATION_ASSESSMENT
    ]
    return pgettext("verification method", label)


#: Client-facing bucket names, one wording for every surface (email, Slack,
#: the platform and the progress PDF).
BUCKET_LABELS: Mapping[str, str] = {
    "new": pgettext_noop("progress bucket", "New"),
    "still_open": pgettext_noop("progress bucket", "Still open"),
    "closed_verified": pgettext_noop("progress bucket", "Closed and verified"),
    "closed_by_decision": pgettext_noop("progress bucket", "Accepted or dismissed by your team"),
    "not_reevaluated": pgettext_noop("progress bucket", "Not re-checked in this assessment"),
}

#: What the evidence for one route is, keyed by the stored web execution token
#: (``adscan_core.reporting.execution_status``). Lower case: it is shown in
#: parentheses after the route. Anything not listed was mapped, not executed.
EVIDENCE_LABELS: Mapping[str, str] = {
    "domain_compromised": pgettext_noop("route evidence", "executed end to end"),
    "success": pgettext_noop("route evidence", "executed end to end"),
    "partial": pgettext_noop("route evidence", "proven in part"),
    "blocked": pgettext_noop("route evidence", "not executed for safety"),
    "attempted": pgettext_noop("route evidence", "attempted, not completed"),
    "closed_by_configuration": pgettext_noop("route evidence", "closed by configuration"),
}
MAPPED_EVIDENCE_LABEL = pgettext_noop("route evidence", "mapped, not executed")


def evidence_label(execution_status: Optional[str]) -> str:
    """Return the client wording of a route's evidence (never stronger than proven)."""
    label = EVIDENCE_LABELS.get(str(execution_status or "").strip().lower(), MAPPED_EVIDENCE_LABEL)
    return pgettext("route evidence", label)


def bucket_label(bucket: str) -> str:
    """Return the client name of a progress bucket in the active report language.

    :data:`BUCKET_LABELS` keeps its English (the platform's notifications read
    it directly); a document reads the bucket name through this function.
    """
    label = BUCKET_LABELS.get(str(bucket or "").strip().lower(), "")
    return pgettext("progress bucket", label) if label else ""


# ── Value types (what the adapter hands in) ─────────────────────────────────


@dataclass(frozen=True)
class HeadlineFigures:
    """Headline figures one assessment stamped, read from its own snapshot.

    ``None`` means the assessment did not stamp the figure. A consumer says
    "Not recorded", never ``0``.
    """

    routes_to_full_compromise: Optional[int] = None
    routes_executed_end_to_end: Optional[int] = None
    tier0_foothold_routes: Optional[int] = None
    ordinary_accounts_with_path: Optional[int] = None
    ordinary_accounts_total: Optional[int] = None
    #: ``ordinary_accounts_with_path`` as a share of ``ordinary_accounts_total``,
    #: as the engine computed it (the Overview hero's numeral).
    ordinary_accounts_pct: Optional[float] = None
    #: Of ``ordinary_accounts_with_path``, the accounts whose route ADscan
    #: executed end to end. ``None`` on an assessment stamped before the count
    #: existed: a consumer then states the reach alone, never a guessed count.
    validated_accounts: Optional[int] = None

    def get(self, name: str) -> Optional[int]:
        """Return a figure by name (``None`` when unknown or unstamped)."""
        return getattr(self, name, None)


@dataclass(frozen=True)
class StartHereAction:
    """The first row of the "Start here" ranking the assessment stamped."""

    label: str
    line: str = ""
    proven: bool = False


@dataclass(frozen=True)
class ExposureReading:
    """The AD Exposure Score one assessment stamped (``summary.exposure``).

    Percentages of the maximum exposure score, higher is worse. ``None`` means
    the assessment did not stamp the figure.
    """

    overall_pct: Optional[float] = None
    proven_pct: Optional[float] = None


@dataclass(frozen=True)
class MeasureReading:
    """One framework measure at one assessment: its open findings, or not assessed.

    ``open_findings`` is ``None`` when the assessment did not evaluate the
    measure (evidence state ``not_assessed``): a consumer prints "not
    assessed", never ``0``, because not evaluated is not closed. Built by
    :func:`measure_readings_from_requirements` from the persisted coverage.
    """

    key: str
    citation: str
    name: str = ""
    evidence_state: str = ""
    open_findings: Optional[int] = None


@dataclass(frozen=True)
class ComplianceReading:
    """One framework's stamped evidence counts at one assessment.

    Only frameworks the engagement selected are stamped, so a reading exists
    only for those. There is no score (removed 2026-12-01): a single figure per
    framework reads as a compliance grade. The trend is the number of measures
    with open findings (:attr:`open_findings`), the evidence of closure an
    auditor reads between assessments.
    """

    key: str
    label: str
    related_measures: int = 0
    open_findings: int = 0
    client_evidence: int = 0
    no_findings: int = 0
    not_assessed: int = 0
    #: Per measure, the open findings this assessment recorded (the history
    #: by measure reads it). Empty on a reading built before it existed.
    measures: tuple["MeasureReading", ...] = ()

    def evidence_counts(self) -> dict[str, int]:
        """The counts by evidence state, keyed as the SSOT keys them."""
        return {
            "related_measures": self.related_measures,
            "open_findings": self.open_findings,
            "client_evidence": self.client_evidence,
            "no_findings": self.no_findings,
            "not_assessed": self.not_assessed,
        }


#: The Compromise Reach ladder, worst first (mirrors ``compromise_class.
#: COMPROMISE_REACH_ORDER``, locked by test). ``none`` sits below it.
REACH_LADDER: tuple[str, ...] = (
    "domain_breaker",
    "tier0_control",
    "tier0_foothold",
    "privileged_escalator",
    "compromise_enabler",
)
REACH_NONE = "none"
#: The classes that reach Tier 0 (the first four of the ladder).
TIER0_REACH_CLASSES: frozenset[str] = frozenset(REACH_LADDER[:4])
#: A raise into one of these is a regression the alert sends; every other
#: reach change goes to the digest.
REACH_ALERT_CLASSES: frozenset[str] = frozenset({"domain_breaker", "tier0_control"})


def reach_rank(reach_class: Optional[str]) -> int:
    """Ladder position of a reach class (0 = full domain compromise).

    ``none`` and any unknown token rank below every class.
    """
    try:
        return REACH_LADDER.index(str(reach_class or ""))
    except ValueError:
        return len(REACH_LADDER)


@dataclass(frozen=True)
class ObjectReachRef:
    """One object's Compromise Reach as one assessment recorded it."""

    object_id: str
    label: str
    kind: str
    reach_class: str


@dataclass(frozen=True)
class Assessment:
    """One completed, ingested assessment of a workspace.

    ``start_here`` is the first "Start here" row; ``start_here_actions`` the
    leading rows in their stamped order (the first equals ``start_here``).
    """

    scan_id: str
    completed_at: datetime
    figures: Optional[HeadlineFigures] = None
    start_here: Optional[StartHereAction] = None
    exposure: Optional[ExposureReading] = None
    compliance: tuple[ComplianceReading, ...] = ()
    start_here_actions: tuple[StartHereAction, ...] = ()
    #: How the assessment verified what it reports (:data:`VERIFICATION_METHODS`).
    method: str = "assessment"
    #: The language-neutral scope facts the assessment stamped
    #: (``adscan_core.reporting.assessment_scope_block``), or ``None``.
    scope: Optional[Mapping[str, object]] = None
    #: The domain whose coverage :attr:`compliance` describes (the one the
    #: compliance view follows), or ``""`` when not recorded.
    compliance_domain: str = ""
    #: Per reach class (plus ``none``), the accounts whose best reach is that
    #: class, as the scan stamped them (``exposure_kpis.reach_by_class``);
    #: ``None`` when the scan recorded no reach.
    reach_by_class: Optional[Mapping[str, int]] = None
    #: Each account's reach at this assessment, keyed by durable object id;
    #: ``None`` when the assessment recorded no reach (an older scan).
    object_reach: Optional[Mapping[str, ObjectReachRef]] = None
    #: How the workspace's weak passwords stood at this assessment, as the scan
    #: stamped them (``adscan_core.reporting.password_recovery_figures``);
    #: ``None`` when the assessment stamped no block ("Not recorded", never 0).
    password_recovery: Optional[PasswordRecoveryReading] = None


@dataclass(frozen=True)
class StatusEvent:
    """One recorded transition (lifecycle or execution status).

    ``scan_id`` is set when an assessment wrote the event; ``by_assessment`` is
    False when a person did (accepting a risk, dismissing a finding).
    """

    status: str
    at: datetime
    scan_id: Optional[str] = None
    by_assessment: bool = True


@dataclass(frozen=True)
class TrackedItem:
    """A route or finding with its recorded history.

    Attributes:
        kind: ``"route"`` or ``"finding"``.
        reaches_tier0: For a route, whether its compromise class reaches a
            Tier 0 asset (decided by the caller from the shared tier predicate).
        reaches_full_compromise: For a route, whether it ends in full domain
            compromise.
        evaluation_state / last_reevaluated_scan_id: The row's coverage-aware
            reconcile stamp. It describes the LATEST ingested assessment only.
        current_execution_status: Fallback for rows written before execution
            history existed.
    """

    item_id: str
    kind: str
    domain: str
    title: str
    status_events: tuple[StatusEvent, ...] = ()
    execution_events: tuple[StatusEvent, ...] = ()
    first_seen: Optional[datetime] = None
    evaluation_state: Optional[str] = None
    last_reevaluated_scan_id: Optional[str] = None
    current_execution_status: Optional[str] = None
    reaches_tier0: bool = False
    reaches_full_compromise: bool = False
    severity: Optional[str] = None
    #: The ``item_id`` of a retired finding this one replaces and continues
    #: (``adscan_core.engagement.finding_succession``): it covers the same
    #: exposure under a new key, so while the retired one was open it is
    #: not new, and its open stretch starts where the retired one's did. Left
    #: empty for a successor that covers exposure the retired one never did.
    continues_item_id: Optional[str] = None
    #: The band each assessment stamped on this item, by scan id (the web's
    #: ``finding_scan_band``). A point is drawn at the band it had then; a scan
    #: with no entry (ingested before the band was kept) falls back to
    #: :attr:`severity`, today's band, and the series says so.
    band_by_scan: Optional[Mapping[str, str]] = None
    #: The grading-method version each assessment graded this item under, by
    #: scan id (the web's ``finding_scan_band.model_version``): ``""`` for a
    #: grade set before the per-instance model, absent when not recorded. A
    #: change between two assessments is a series break, never a change in the
    #: directory (fourth review, item 4).
    grading_version_by_scan: Optional[Mapping[str, str]] = None
    #: For a successor that continues a retired finding: it also covers places
    #: the retired finding never reported (its Tier 1 places). Those are newly
    #: reported even though the finding itself is not new.
    adds_places_beyond_predecessor: bool = False


# ── Result types ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ItemRef:
    """One item as it stood at the later assessment of a comparison."""

    item_id: str
    kind: str
    domain: str
    title: str
    execution_status: Optional[str] = None
    validated: bool = False
    severity: Optional[str] = None


@dataclass(frozen=True)
class ItemBuckets:
    """Where each item landed between two assessments."""

    new: tuple[ItemRef, ...] = ()
    still_open: tuple[ItemRef, ...] = ()
    closed_verified: tuple[ItemRef, ...] = ()
    closed_by_decision: tuple[ItemRef, ...] = ()
    not_reevaluated: tuple[ItemRef, ...] = ()

    @property
    def open_count(self) -> int:
        """Items open at the later assessment (new, still open, not re-checked)."""
        return len(self.new) + len(self.still_open) + len(self.not_reevaluated)


@dataclass(frozen=True)
class Regressions:
    """Alert-worthy changes, compared like for like with the previous assessment.

    * ``new_validated_routes``: executed end to end now and ABSENT from the
      previous assessment's mapping (never seen, or closed and verified then).
    * ``newly_succeeding_routes``: present before, where the previous
      assessment tried it and it did not get through
      (:data:`FAILED_ATTEMPT_STATUSES`), and it succeeds now.
    * ``domains_newly_compromised``: a domain with no full-compromise route
      executed before, compromised now through one of the two kinds above.

    A route the previous assessment only mapped and this one executed is not a
    regression; it is reported as newly validated.
    """

    new_validated_routes: tuple[ItemRef, ...] = ()
    domains_newly_compromised: tuple[str, ...] = ()
    newly_succeeding_routes: tuple[ItemRef, ...] = ()
    #: Accounts whose reach rose into :data:`REACH_ALERT_CLASSES` (full domain
    #: compromise or Tier 0 control), including accounts seen for the first time.
    reach_raised: tuple["ReachChange", ...] = ()

    @property
    def any(self) -> bool:
        """True when at least one regression happened."""
        return bool(
            self.new_validated_routes
            or self.newly_succeeding_routes
            or self.domains_newly_compromised
            or self.reach_raised
        )


@dataclass(frozen=True)
class AssessmentDelta:
    """What changed from ``previous`` to ``current``.

    ``previous`` is ``None`` for the first assessment of a workspace: a baseline,
    with every open item in ``new`` and no regression (there is nothing to
    regress from).
    """

    previous: Optional[Assessment]
    current: Assessment
    routes: ItemBuckets
    findings: ItemBuckets
    newly_validated: tuple[ItemRef, ...]
    regressions: Regressions
    #: Findings that continue a retired finding and also cover places it never
    #: reported (their Tier 1 places): still open, and partly newly reported.
    re_expressed: tuple[ItemRef, ...] = ()
    #: Whether every finding open at ``current`` is drawn at the band that
    #: assessment stamped (``False`` when one fell back to today's band).
    bands_recorded: bool = True
    #: The grading-method version ``current`` graded its findings under
    #: (``None`` when not recorded, ``""`` before the per-instance model).
    grading_version: Optional[str] = None
    #: ``current`` is the first assessment graded under its method version: the
    #: grades before it were set by another method (a series break).
    grading_method_changed: bool = False
    #: Findings open at both assessments whose recorded band differs only
    #: because the grading method changed between them (read from the bands
    #: each assessment stored, never from a report file).
    grades_moved_by_method: tuple[ItemRef, ...] = ()
    #: Per-account reach changes; ``None`` when either assessment recorded none.
    reach: Optional["ReachTransitions"] = None

    @property
    def is_baseline(self) -> bool:
        """True when there is no earlier assessment to compare against."""
        return self.previous is None

    def figure_change(self, name: str) -> tuple[Optional[int], Optional[int]]:
        """Return ``(previous, current)`` for a headline figure."""
        prev = (
            self.previous.figures.get(name)
            if self.previous is not None and self.previous.figures is not None
            else None
        )
        cur = self.current.figures.get(name) if self.current.figures is not None else None
        return prev, cur


@dataclass(frozen=True)
class TrendPoint:
    """One assessment on a trend line, with what that assessment stamped."""

    scan_id: str
    completed_at: datetime
    figures: Optional[HeadlineFigures]
    exposure: Optional[ExposureReading] = None
    compliance: tuple[ComplianceReading, ...] = ()


@dataclass(frozen=True)
class SeverityBand:
    """A finding count split by ADscan severity (no CVSS), worst first.

    ``total`` is the sum of the bands, carried explicitly so a reader never has
    to re-add them.
    """

    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    def as_dict(self) -> dict[str, int]:
        """The band as a plain dict (the API serialises this shape directly)."""
        return {
            "total": self.total,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
        }


def _band(refs: Iterable[ItemRef]) -> SeverityBand:
    counts = {s: 0 for s in SEVERITY_ORDER}
    total = 0
    for ref in refs:
        total += 1
        token = _token(ref.severity)
        if token in counts:
            counts[token] += 1
    return SeverityBand(total=total, **counts)


@dataclass(frozen=True)
class ExposureSeriesPoint:
    """One assessment on the exposure trend: open/new/closed findings + Tier 0 routes.

    Open, new and closed come from the per-step delta against the preceding
    assessment (the same :func:`compute_assessment_delta` the digest, the
    regression alert and the Progress report read), banded by severity. The
    route figures are the ones the assessment stamped in its own snapshot
    (``None`` when it stamped none, never ``0``). ``completed_at`` is a label
    only; the series is ordered by assessment, and the web maps each ``scan_id``
    to its snapshot number.
    """

    scan_id: str
    completed_at: datetime
    open_findings: SeverityBand
    new_findings: SeverityBand
    closed_findings: SeverityBand
    routes_to_full_compromise: Optional[int] = None
    #: Whether the bands of this point are the ones its assessment stamped.
    #: ``False`` for an assessment ingested before the band was kept: its
    #: findings are drawn at today's band (:data:`EXPOSURE_SERIES_BAND_NOTE`).
    bands_recorded: bool = True
    routes_tier0_foothold: Optional[int] = None
    #: The grading-method version of this assessment (``None`` not recorded).
    grading_version: Optional[str] = None
    #: This is the first assessment graded under its method version: the
    #: series breaks here (:func:`grading_method_break_note`).
    grading_method_changed: bool = False
    #: Findings whose stored band moved from the previous assessment only
    #: because the method changed (:func:`grades_moved_by_method_note`).
    grades_moved_by_method: int = 0
    #: The weak-password figures this assessment stamped (``None`` not recorded).
    password_recovery: Optional[PasswordRecoveryReading] = None

    @property
    def routes_to_tier0_total(self) -> Optional[int]:
        """Full-compromise plus foothold routes, or ``None`` when neither stamped."""
        parts = [
            v
            for v in (self.routes_to_full_compromise, self.routes_tier0_foothold)
            if v is not None
        ]
        return sum(parts) if parts else None


def build_exposure_series(
    assessments: Sequence[Assessment],
    items: Sequence[TrackedItem],
    *,
    latest_scan_id: Optional[str] = None,
    limit: Optional[int] = None,
) -> tuple[ExposureSeriesPoint, ...]:
    """Per-assessment open/new/closed findings (by severity) and Tier 0 routes.

    One point per assessment, oldest to newest. Each point's finding bands are
    derived from :func:`compute_assessment_delta` against the preceding
    assessment, so this series and the Progress report cannot disagree: closed
    means an assessment observed the closure (never "not re-checked"), and the
    first assessment reports every open finding as new. ``limit`` keeps only the
    most recent ``limit`` points (``0`` keeps none).
    """
    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    points: list[ExposureSeriesPoint] = []
    previous: Optional[Assessment] = None
    for assessment in ordered:
        delta = compute_assessment_delta(
            previous,
            assessment,
            items,
            latest_scan_id=latest_scan_id,
            assessments=ordered,
        )
        findings = delta.findings
        figures = assessment.figures
        points.append(
            ExposureSeriesPoint(
                scan_id=assessment.scan_id,
                completed_at=_utc(assessment.completed_at),
                open_findings=_band(
                    (*findings.new, *findings.still_open, *findings.not_reevaluated)
                ),
                new_findings=_band(findings.new),
                closed_findings=_band(findings.closed_verified),
                routes_to_full_compromise=(
                    figures.get("routes_to_full_compromise") if figures is not None else None
                ),
                routes_tier0_foothold=(
                    figures.get("tier0_foothold_routes") if figures is not None else None
                ),
                bands_recorded=delta.bands_recorded,
                grading_version=delta.grading_version,
                grading_method_changed=delta.grading_method_changed,
                grades_moved_by_method=len(delta.grades_moved_by_method),
                password_recovery=assessment.password_recovery,
            )
        )
        previous = assessment
    if limit is not None and limit >= 0:
        points = points[-limit:] if limit else []
    return tuple(points)


@dataclass(frozen=True)
class KindActivity:
    """What happened to one kind of item (Tier 0 routes, or findings) in a period.

    Unlike :attr:`PeriodSummary.overall`, which compares only the state at the
    start with the state at the end, this counts the assessments inside the
    period one by one, so an item found and fixed within the same period is
    both found and closed.

    * ``found``: first seen (or reopened) by an assessment inside the period.
    * ``closed_verified``: closed by an assessment that observed the closure,
      and still closed at the end of the period. A closure reopened later in
      the period is not counted.
    * ``closed_by_decision``: accepted or dismissed by the client's team, and
      still so at the end.
    * ``not_reevaluated``: open at the end, not re-checked by the last
      assessment. Never closed.
    * ``open_at_end``: open at the end (new, still open or not re-checked).
    * ``remediation_days``: per verified closure, the days from the item being
      opened to the assessment that observed it closed.
    * ``remediation_severities``: the severity of each of those closures, in the
      same order as ``remediation_days`` (``None`` for an item without one).
    """

    found: tuple[ItemRef, ...] = ()
    closed_verified: tuple[ItemRef, ...] = ()
    closed_by_decision: tuple[ItemRef, ...] = ()
    not_reevaluated: tuple[ItemRef, ...] = ()
    open_at_end: int = 0
    remediation_days: tuple[float, ...] = ()
    remediation_severities: tuple[Optional[str], ...] = ()
    #: Findings re-expressed from a retired finding whose Tier 1 places are
    #: newly reported (:func:`re_expressed_note`), once each across the period.
    re_expressed: tuple[ItemRef, ...] = ()

    @property
    def mean_days_to_remediate(self) -> Optional[float]:
        """Mean of :attr:`remediation_days`, ``None`` without a verified closure."""
        if not self.remediation_days:
            return None
        return sum(self.remediation_days) / len(self.remediation_days)

    def remediation_days_by_severity(self) -> dict[str, tuple[float, ...]]:
        """:attr:`remediation_days` grouped by severity band, worst first.

        Only the bands with at least one verified closure appear. A closure
        reopened later is not here (see :attr:`closed_verified`), so a
        "remediated" count read from this never includes a finding open again.
        """
        grouped: dict[str, list[float]] = {}
        for days, severity in zip(self.remediation_days, self.remediation_severities):
            token = _token(severity)
            if token in SEVERITY_ORDER:
                grouped.setdefault(token, []).append(days)
        return {s: tuple(grouped[s]) for s in SEVERITY_ORDER if s in grouped}


@dataclass(frozen=True)
class PeriodActivity:
    """Activity inside a period: Tier 0 routes and findings."""

    routes: KindActivity = field(default_factory=KindActivity)
    findings: KindActivity = field(default_factory=KindActivity)


@dataclass(frozen=True)
class PeriodSummary:
    """State across a ``[window_start, window_end)`` period.

    ``overall`` compares the state at the period start (``baseline``, the last
    assessment before the window) with the state at its end (``end``, the last
    assessment inside it). ``regressions`` collects every regression seen at ANY
    step inside the period, so one that was later closed is still reported.
    """

    window_start: datetime
    window_end: datetime
    assessments_in_period: tuple[Assessment, ...]
    baseline: Optional[Assessment]
    end: Optional[Assessment]
    overall: Optional[AssessmentDelta]
    steps: tuple[AssessmentDelta, ...]
    regressions: Regressions
    trend: tuple[TrendPoint, ...]
    last_verified_at: Optional[datetime]
    days_since_last_verification: Optional[int]
    next_scheduled_at: Optional[datetime] = None
    baseline_in_period: bool = False
    activity: PeriodActivity = field(default_factory=PeriodActivity)
    #: Accounts per reach class at each assessment of the trend.
    reach_series: tuple["ReachSeriesPoint", ...] = ()
    #: Time for an account to stop reaching full compromise, and Tier 0.
    reach_exit: tuple["ReachExit", ...] = ()
    #: Weak passwords at the start and end of the period, and the ones changed in it.
    password_recovery: Optional["PasswordRecoveryPeriod"] = None

    @property
    def has_assessment(self) -> bool:
        """True when at least one assessment completed inside the window."""
        return bool(self.assessments_in_period)


# ── Internals ───────────────────────────────────────────────────────────────


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _token(value: Optional[str]) -> str:
    return str(value or "").strip().lower()


@dataclass(frozen=True)
class _Timeline:
    """Maps an assessment's scan id to its place in time."""

    at_by_scan: Mapping[str, datetime] = field(default_factory=dict)

    def effective_at(self, event: StatusEvent) -> datetime:
        if event.scan_id and event.scan_id in self.at_by_scan:
            return self.at_by_scan[event.scan_id]
        return _utc(event.at)

    def latest_at_or_before(
        self, events: Iterable[StatusEvent], boundary: datetime
    ) -> Optional[StatusEvent]:
        chosen: Optional[StatusEvent] = None
        chosen_key: Optional[tuple[datetime, datetime]] = None
        for event in events:
            eff = self.effective_at(event)
            if eff > boundary:
                continue
            key = (eff, _utc(event.at))
            if chosen_key is None or key >= chosen_key:
                chosen, chosen_key = event, key
        return chosen

    def latest_in(
        self, events: Iterable[StatusEvent], after: Optional[datetime], until: datetime
    ) -> Optional[StatusEvent]:
        chosen: Optional[StatusEvent] = None
        chosen_key: Optional[tuple[datetime, datetime]] = None
        for event in events:
            eff = self.effective_at(event)
            if eff > until or (after is not None and eff <= after):
                continue
            key = (eff, _utc(event.at))
            if chosen_key is None or key >= chosen_key:
                chosen, chosen_key = event, key
        return chosen


def _present_statuses(item: TrackedItem) -> frozenset[str]:
    return ROUTE_PRESENT_STATUSES if item.kind == "route" else FINDING_PRESENT_STATUSES


def _present_at(item: TrackedItem, boundary: datetime, timeline: _Timeline) -> bool:
    event = timeline.latest_at_or_before(item.status_events, boundary)
    if event is not None:
        return _token(event.status) in _present_statuses(item)
    if item.continues_item_id:
        # A successor that continues a retired finding inherits that finding's
        # first sighting for time to remediate only. It did not exist before its
        # own first status event, so it is never present before it: the retired
        # finding is what an earlier period counts (auditor review 3, B4).
        return False
    # A row written before its first history entry existed: present from the
    # moment it was first seen.
    return item.first_seen is not None and _utc(item.first_seen) <= boundary


def _execution_at(
    item: TrackedItem, boundary: datetime, timeline: _Timeline
) -> Optional[str]:
    if not item.execution_events:
        return _token(item.current_execution_status) or None
    event = timeline.latest_at_or_before(item.execution_events, boundary)
    return _token(event.status) if event is not None else None


def _band_at(
    item: TrackedItem, scan_id: Optional[str], scan_order: Sequence[str] = ()
) -> tuple[Optional[str], bool]:
    """The band ``item`` carried at ``scan_id``, and whether it was recorded.

    The band an assessment stamped when it graded the item. An assessment that
    did not re-grade it (the item was not re-checked) carries the band of the
    latest earlier assessment that did (``scan_order``, oldest first). With no
    recorded band at or before ``scan_id`` it falls back to today's band
    (``item.severity``) and the second value is ``False`` so the series says so.
    """
    recorded_bands = item.band_by_scan or {}
    if scan_id and recorded_bands:
        band = recorded_bands.get(scan_id)
        if band:
            return band, True
        if scan_id in scan_order:
            for earlier in reversed(scan_order[: list(scan_order).index(scan_id)]):
                band = recorded_bands.get(earlier)
                if band:
                    return band, True
    return item.severity, False


def _grading_version(items: Iterable[TrackedItem], scan_id: Optional[str]) -> Optional[str]:
    """The grading-method version an assessment graded its findings under.

    Read from the version each finding's stored band carries for that scan
    (the newest version wins when two coexist). ``None`` when no finding
    recorded one: an assessment ingested before the version was kept.
    """
    if not scan_id:
        return None
    seen: list[str] = []
    for item in items:
        versions = item.grading_version_by_scan or {}
        if scan_id in versions:
            seen.append(str(versions[scan_id] or ""))
    if not seen:
        return None
    return max(seen, key=lambda v: tuple(int(p) for p in v.split(".") if p.isdigit()) if v else ())


def _ref(
    item: TrackedItem,
    execution_status: Optional[str],
    scan_id: Optional[str] = None,
    scan_order: Sequence[str] = (),
) -> ItemRef:
    severity, _recorded = _band_at(item, scan_id, scan_order)
    return ItemRef(
        item_id=item.item_id,
        kind=item.kind,
        domain=item.domain,
        title=item.title,
        execution_status=execution_status,
        validated=_token(execution_status) in VALIDATED_EXECUTION_STATUSES,
        severity=severity,
    )


def _not_rechecked(
    item: TrackedItem, current: Assessment, latest_scan_id: Optional[str]
) -> bool:
    """Whether ``current`` did not re-check an item present before and after.

    The row's reconcile stamp describes the LATEST ingested assessment only, so
    it is trusted for that one. For an older assessment the answer is unknown,
    and unknown is reported as still open: never as closed, never as a
    not-re-checked claim the data cannot support.
    """
    if item.last_reevaluated_scan_id and item.last_reevaluated_scan_id == current.scan_id:
        return False
    if latest_scan_id is None or current.scan_id != latest_scan_id:
        return False
    return _token(item.evaluation_state) == NOT_REEVALUATED_STATE


def _sort_refs(refs: list[ItemRef]) -> tuple[ItemRef, ...]:
    return tuple(
        sorted(refs, key=lambda r: (not r.validated, r.domain.lower(), r.title.lower()))
    )


def _timeline_for(assessments: Sequence[Assessment]) -> _Timeline:
    return _Timeline({a.scan_id: _utc(a.completed_at) for a in assessments})


def _opened_at(
    item: TrackedItem, closed_at: datetime, timeline: _Timeline
) -> Optional[datetime]:
    """When the open stretch that ``closed_at`` ended began.

    Walks the item's status events in their assessment order: the stretch starts
    at the first present event after the last absence, and ends at the closure.
    Falls back to ``first_seen`` for a row whose history predates the events.
    """
    present = _present_statuses(item)
    open_since: Optional[datetime] = None
    closed_before = False
    ordered = sorted(
        item.status_events, key=lambda e: (timeline.effective_at(e), _utc(e.at))
    )
    for event in ordered:
        eff = timeline.effective_at(event)
        if eff >= closed_at:
            break
        if _token(event.status) in present:
            if open_since is None:
                open_since = eff
        else:
            open_since = None
            closed_before = True
    if item.first_seen is not None:
        first = _utc(item.first_seen)
        if open_since is None:
            open_since = first if first <= closed_at else None
        elif not closed_before and first < open_since:
            # The first open stretch starts at ``first_seen`` when that is
            # earlier: a finding that continues a retired one inherits its
            # first sighting, so time to remediate counts from there.
            open_since = first
    return open_since


def _kind_activity(
    kind: str,
    steps: Sequence[AssessmentDelta],
    overall: AssessmentDelta,
    items_by_id: Mapping[str, TrackedItem],
    timeline: _Timeline,
) -> KindActivity:
    """Count one kind's activity across the period's assessments, in order."""

    def _buckets(delta: AssessmentDelta) -> ItemBuckets:
        return delta.routes if kind == "route" else delta.findings

    end = _buckets(overall)
    open_ids = {r.item_id for r in (*end.new, *end.still_open, *end.not_reevaluated)}
    found: dict[str, ItemRef] = {}
    closed: dict[str, tuple[ItemRef, datetime]] = {}
    decided: dict[str, ItemRef] = {}
    re_expressed: dict[str, ItemRef] = {}
    for step in steps:
        if kind == "finding":
            for ref in step.re_expressed:
                re_expressed.setdefault(ref.item_id, ref)
        buckets = _buckets(step)
        for ref in buckets.new:
            found.setdefault(ref.item_id, ref)
        step_at = _utc(step.current.completed_at)
        for ref in buckets.closed_verified:
            closed[ref.item_id] = (ref, step_at)
            decided.pop(ref.item_id, None)
        for ref in buckets.closed_by_decision:
            decided[ref.item_id] = ref
            closed.pop(ref.item_id, None)
    closed = {k: v for k, v in closed.items() if k not in open_ids}
    decided = {k: v for k, v in decided.items() if k not in open_ids}

    days: list[float] = []
    severities: list[Optional[str]] = []
    for item_id, (_ref, closed_at) in sorted(closed.items()):
        item = items_by_id.get(item_id)
        if item is None:
            continue
        opened = _opened_at(item, closed_at, timeline)
        if opened is not None:
            days.append(max(0.0, (closed_at - opened).total_seconds() / 86400.0))
            severities.append(item.severity)

    return KindActivity(
        found=_sort_refs(list(found.values())),
        closed_verified=_sort_refs([ref for ref, _at in closed.values()]),
        closed_by_decision=_sort_refs(list(decided.values())),
        not_reevaluated=end.not_reevaluated,
        open_at_end=end.open_count,
        remediation_days=tuple(days),
        remediation_severities=tuple(severities),
        re_expressed=_sort_refs(list(re_expressed.values())),
    )


# ── Public API ──────────────────────────────────────────────────────────────


def compute_assessment_delta(
    previous: Optional[Assessment],
    current: Assessment,
    items: Iterable[TrackedItem],
    *,
    latest_scan_id: Optional[str] = None,
    assessments: Optional[Sequence[Assessment]] = None,
) -> AssessmentDelta:
    """Compare two assessments of one workspace.

    Args:
        previous: The earlier assessment, or ``None`` for a baseline.
        current: The later assessment.
        items: Every route and finding of the workspace with its history.
        latest_scan_id: The workspace's latest ingested assessment, the one the
            rows' reconcile stamp describes.
        assessments: Every known assessment, so events written by one are placed
            at it. Defaults to ``previous`` and ``current``.

    Returns:
        The :class:`AssessmentDelta`. Routes are Tier 0 routes only; findings
        are every finding.
    """
    known = list(assessments or [])
    for a in (previous, current):
        if a is not None and a.scan_id not in {k.scan_id for k in known}:
            known.append(a)
    timeline = _timeline_for(known)
    scan_order = tuple(
        a.scan_id for a in sorted(known, key=lambda a: _utc(a.completed_at))
    )
    cur_at = _utc(current.completed_at)
    prev_at = _utc(previous.completed_at) if previous is not None else None

    buckets: dict[str, dict[str, list[ItemRef]]] = {
        kind: {name: [] for name in BUCKET_LABELS} for kind in ("route", "finding")
    }
    newly_validated: list[ItemRef] = []
    new_validated_routes: list[ItemRef] = []
    newly_succeeding_routes: list[ItemRef] = []
    #: Domains with a full-compromise route that regressed (new, or tried and
    #: failed before), and domains already compromised at the previous one.
    compromised_by_regression: set[str] = set()
    compromised_before: set[str] = set()

    items = list(items)
    by_id = {item.item_id: item for item in items}
    re_expressed: list[ItemRef] = []
    #: Whether a finding open now was drawn at today's band for want of the
    #: band this assessment stamped.
    bands_unrecorded = False

    for item in items:
        if item.kind == "route" and not item.reaches_tier0:
            continue
        if item.kind not in buckets:
            continue
        present_now = _present_at(item, cur_at, timeline)
        present_before = (
            _present_at(item, prev_at, timeline) if prev_at is not None else False
        )
        exec_now = _execution_at(item, cur_at, timeline)
        exec_before = (
            _execution_at(item, prev_at, timeline) if prev_at is not None else None
        )
        ref = _ref(item, exec_now, current.scan_id, scan_order)
        if item.kind == "finding" and present_now:
            _, recorded = _band_at(item, current.scan_id, scan_order)
            if not recorded:
                bands_unrecorded = True
        target = buckets[item.kind]
        is_route = item.kind == "route"
        validated_before = _token(exec_before) in VALIDATED_EXECUTION_STATUSES

        # Like for like: a route is a regression only when the previous
        # assessment had no such route, or tried it and did not get through.
        regressed = False
        if is_route and ref.validated and previous is not None and present_now:
            if not present_before:
                new_validated_routes.append(ref)
                regressed = True
            elif _token(exec_before) in FAILED_ATTEMPT_STATUSES:
                newly_succeeding_routes.append(ref)
                regressed = True

        if is_route and item.reaches_full_compromise:
            if regressed:
                compromised_by_regression.add(item.domain)
            if present_before and validated_before:
                compromised_before.add(item.domain)

        predecessor = by_id.get(item.continues_item_id or "")
        continues_open = (
            predecessor is not None
            and prev_at is not None
            and _present_at(predecessor, prev_at, timeline)
        )

        if present_now and not present_before and continues_open:
            # The same exposure as an open retired finding, under a new key.
            target["still_open"].append(ref)
            if item.adds_places_beyond_predecessor:
                re_expressed.append(ref)
        elif present_now and not present_before:
            target["new"].append(ref)
        elif present_now and present_before:
            if _not_rechecked(item, current, latest_scan_id):
                target["not_reevaluated"].append(ref)
            else:
                target["still_open"].append(ref)
            if is_route and ref.validated and not validated_before and not regressed:
                newly_validated.append(ref)
        elif present_before and not present_now:
            closing = timeline.latest_in(item.status_events, prev_at, cur_at)
            if closing is not None and _token(closing.status) == SUPERSEDED_STATUS:
                # Replaced by its successors, which carry the exposure on.
                continue
            verified = (
                closing is not None
                and _token(closing.status) == REMEDIATED_STATUS
                and closing.by_assessment
                and closing.scan_id is not None
            )
            # A closed item is counted at the band it had when last seen.
            closed_ref = _ref(
                item,
                exec_before,
                previous.scan_id if previous is not None else None,
                scan_order,
            )
            target["closed_verified" if verified else "closed_by_decision"].append(
                closed_ref
            )

    version_now = _grading_version(items, current.scan_id)
    version_before = (
        _grading_version(items, previous.scan_id) if previous is not None else None
    )
    method_changed = (
        previous is not None
        and bool(version_now)
        and (version_before or "") != version_now
    )
    moved: list[ItemRef] = []
    if method_changed and previous is not None:
        for item in items:
            if item.kind != "finding":
                continue
            if not (
                _present_at(item, cur_at, timeline) and _present_at(item, prev_at, timeline)
            ):
                continue
            band_now, now_recorded = _band_at(item, current.scan_id, scan_order)
            band_before, before_recorded = _band_at(item, previous.scan_id, scan_order)
            if (
                now_recorded
                and before_recorded
                and _token(band_now)
                and _token(band_before)
                and _token(band_now) != _token(band_before)
            ):
                moved.append(_ref(item, _execution_at(item, cur_at, timeline), current.scan_id, scan_order))

    def _buckets(kind: str) -> ItemBuckets:
        return ItemBuckets(**{name: _sort_refs(refs) for name, refs in buckets[kind].items()})

    newly_compromised = tuple(
        sorted(compromised_by_regression - compromised_before, key=str.lower)
    )
    reach = compute_reach_transitions(previous, current)
    return AssessmentDelta(
        previous=previous,
        current=current,
        routes=_buckets("route"),
        findings=_buckets("finding"),
        newly_validated=_sort_refs(newly_validated),
        regressions=Regressions(
            new_validated_routes=_sort_refs(new_validated_routes),
            domains_newly_compromised=newly_compromised,
            newly_succeeding_routes=_sort_refs(newly_succeeding_routes),
            reach_raised=reach.alerting if reach is not None else (),
        ),
        re_expressed=_sort_refs(re_expressed),
        bands_recorded=not bands_unrecorded,
        grading_version=version_now,
        grading_method_changed=method_changed,
        grades_moved_by_method=_sort_refs(moved),
        reach=reach,
    )


def summarize_period(
    window_start: datetime,
    window_end: datetime,
    assessments: Sequence[Assessment],
    items: Sequence[TrackedItem],
    *,
    latest_scan_id: Optional[str] = None,
    next_scheduled_at: Optional[datetime] = None,
    as_of: Optional[datetime] = None,
) -> PeriodSummary:
    """Aggregate a workspace's progress over ``[window_start, window_end)``.

    Works for any window: a digest period, a board quarter, "since onboarding".

    Args:
        window_start: Inclusive start.
        window_end: Exclusive end.
        assessments: Every completed, ingested assessment of the workspace (any
            order; those outside the window give the start state and the age of
            the last verification).
        items: Every route and finding with its history.
        latest_scan_id: See :func:`compute_assessment_delta`.
        next_scheduled_at: The next scheduled assessment, if any.
        as_of: Reference instant for the verification age (default the end of
            the window).
    """
    start = _utc(window_start)
    end = _utc(window_end)
    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    in_period = tuple(a for a in ordered if start <= _utc(a.completed_at) < end)
    before = [a for a in ordered if _utc(a.completed_at) < start]
    baseline = before[-1] if before else None
    verified_by_end = [a for a in ordered if _utc(a.completed_at) < end]
    last_verified_at = (
        _utc(verified_by_end[-1].completed_at) if verified_by_end else None
    )
    reference = _utc(as_of) if as_of is not None else end
    days_since = (
        max(0, (reference - last_verified_at).days) if last_verified_at is not None else None
    )

    if not in_period:
        return PeriodSummary(
            window_start=start,
            window_end=end,
            assessments_in_period=(),
            baseline=baseline,
            end=None,
            overall=None,
            steps=(),
            regressions=Regressions(),
            trend=(),
            last_verified_at=last_verified_at,
            days_since_last_verification=days_since,
            next_scheduled_at=next_scheduled_at,
        )

    final = in_period[-1]
    baseline_in_period = baseline is None and len(in_period) >= 2
    start_state = in_period[0] if baseline_in_period else baseline
    overall = compute_assessment_delta(
        start_state, final, items, latest_scan_id=latest_scan_id, assessments=ordered
    )
    steps: list[AssessmentDelta] = []
    previous = baseline
    for assessment in in_period:
        steps.append(
            compute_assessment_delta(
                previous,
                assessment,
                items,
                latest_scan_id=latest_scan_id,
                assessments=ordered,
            )
        )
        previous = assessment

    seen_routes: dict[str, ItemRef] = {}
    seen_succeeding: dict[str, ItemRef] = {}
    seen_domains: list[str] = []
    seen_reach: dict[str, ReachChange] = {}
    for step in steps:
        for change in step.regressions.reach_raised:
            seen_reach.setdefault(change.object_id, change)
        for ref in step.regressions.new_validated_routes:
            seen_routes.setdefault(ref.item_id, ref)
        for ref in step.regressions.newly_succeeding_routes:
            seen_succeeding.setdefault(ref.item_id, ref)
        for domain in step.regressions.domains_newly_compromised:
            if domain not in seen_domains:
                seen_domains.append(domain)

    trend_source = ([baseline] if baseline is not None else []) + list(in_period)
    # ``baseline`` here is still the pre-window assessment: the trend starts there.
    timeline = _timeline_for(ordered)
    items_by_id = {item.item_id: item for item in items}
    activity = PeriodActivity(
        routes=_kind_activity("route", steps, overall, items_by_id, timeline),
        findings=_kind_activity("finding", steps, overall, items_by_id, timeline),
    )
    return PeriodSummary(
        window_start=start,
        window_end=end,
        assessments_in_period=in_period,
        baseline=start_state,
        end=final,
        overall=overall,
        steps=tuple(steps),
        regressions=Regressions(
            new_validated_routes=_sort_refs(list(seen_routes.values())),
            domains_newly_compromised=tuple(seen_domains),
            newly_succeeding_routes=_sort_refs(list(seen_succeeding.values())),
            reach_raised=_sort_reach(list(seen_reach.values())),
        ),
        reach_series=build_reach_series(trend_source),
        reach_exit=(
            reach_time_to_exit(ordered, REACH_EXIT_FULL_COMPROMISE, until=end),
            reach_time_to_exit(ordered, REACH_EXIT_TIER0, until=end),
        ),
        trend=tuple(
            TrendPoint(
                a.scan_id,
                _utc(a.completed_at),
                a.figures,
                exposure=a.exposure,
                compliance=a.compliance,
            )
            for a in trend_source
        ),
        last_verified_at=last_verified_at,
        days_since_last_verification=days_since,
        next_scheduled_at=next_scheduled_at,
        baseline_in_period=baseline_in_period,
        activity=activity,
        password_recovery=build_password_recovery_period(
            ordered, start_state=start_state, end_state=final, window_start=start, window_end=end
        ),
    )


# ── Weak passwords over time ────────────────────────────────────────────────


@dataclass(frozen=True)
class PasswordRecoveryPeriod:
    """Weak passwords across a period, read from what each assessment stamped.

    ``start`` and ``end`` are the readings of the period's first state and last
    assessment (``None`` when that assessment stamped no block: "Not recorded").
    ``remediated`` lists the weak passwords FIRST observed changed (and not
    recovered again) by an assessment inside the period, once each: an account
    every later assessment still reports as changed is not counted again, and
    one recovered again after its change is not counted at all (it is weak
    again). The time to remediate is from its recovery to its change.
    """

    start: Optional[PasswordRecoveryReading]
    end: Optional[PasswordRecoveryReading]
    remediated: tuple[RemediatedPassword, ...] = ()

    def remediation_days_by_tier(self) -> dict[str, tuple[float, ...]]:
        """Days to remediate per privilege tier token, for the closures with both dates."""
        grouped: dict[str, list[float]] = {}
        for row in self.remediated:
            if row.days is not None:
                grouped.setdefault(row.tier, []).append(row.days)
        return {tier: tuple(days) for tier, days in grouped.items()}

    def mean_days_to_remediate_by_tier(self) -> dict[str, float]:
        """Mean of :meth:`remediation_days_by_tier`, per tier, rounded to 0.1 day."""
        return {
            tier: round(sum(days) / len(days), 1)
            for tier, days in self.remediation_days_by_tier().items()
            if days
        }


def _remediation_identity(row: RemediatedPassword) -> tuple[str, str, str]:
    stamp = row.recovered_at.isoformat() if row.recovered_at is not None else ""
    return (row.domain, row.account_key, stamp)


def build_password_recovery_period(
    assessments: Sequence[Assessment],
    *,
    start_state: Optional[Assessment],
    end_state: Optional[Assessment],
    window_start: datetime,
    window_end: datetime,
) -> Optional[PasswordRecoveryPeriod]:
    """The weak-password figures of a period (``None`` when no assessment stamped any).

    Only an assessment that observed the change counts a remediation: the
    stamped ``remediated`` rows already require a password epoch read from the
    directory that provably differs from the recovered one, so an account that
    was simply not re-checked is never in it. Each remediation counts in the
    period of the FIRST assessment that observed it. A remediation the LAST
    assessment of the period no longer reports (the account was recovered
    again, or is in progress again) is not counted.
    """
    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    if not any(a.password_recovery is not None for a in ordered):
        return None
    start = _utc(window_start)
    end = _utc(window_end)
    first_seen: dict[tuple[str, str, str], tuple[datetime, RemediatedPassword]] = {}
    for assessment in ordered:
        reading = assessment.password_recovery
        if reading is None or _utc(assessment.completed_at) >= end:
            continue
        for row in reading.remediated_accounts:
            first_seen.setdefault(_remediation_identity(row), (_utc(assessment.completed_at), row))
    final_reading = end_state.password_recovery if end_state is not None else None
    still_remediated = (
        {_remediation_identity(r) for r in final_reading.remediated_accounts}
        if final_reading is not None
        else None
    )
    in_period = tuple(
        row
        for identity, (seen_at, row) in first_seen.items()
        if start <= seen_at < end and (still_remediated is None or identity in still_remediated)
    )
    return PasswordRecoveryPeriod(
        start=start_state.password_recovery if start_state is not None else None,
        end=final_reading,
        remediated=tuple(sorted(in_period, key=lambda r: (r.domain, r.account_key))),
    )


def password_recovery_period_view(
    period: Optional[PasswordRecoveryPeriod],
    *,
    tier_label: Any = privilege_tier_label_for_token,
) -> Optional[dict[str, Any]]:
    """The period's weak-password figures as the History and the Progress report show them.

    ``None`` when no assessment of the period stamped the block ("Not
    recorded"). ``start``/``end`` are the reading views (each ``None`` when that
    assessment stamped nothing); ``remediated`` counts the passwords changed in
    the period and ``remediation_by_tier`` gives, per tier, how many (and how
    many of them carry both dates, ``dated``/``undated``) and the
    mean days from recovery to change (``None`` when no closure has both dates).
    """
    if period is None:
        return None
    by_tier_days = period.remediation_days_by_tier()
    counts_by_tier: dict[str, int] = {}
    for row in period.remediated:
        counts_by_tier[row.tier] = counts_by_tier.get(row.tier, 0) + 1
    rows = []
    for token in PRIVILEGE_TIER_TOKEN_ORDER:
        count = counts_by_tier.get(token)
        if not count:
            continue
        days = by_tier_days.get(token) or ()
        rows.append(
            {
                "tier": token,
                "label": str(tier_label(token) or ""),
                "remediated": count,
                # The average covers only the changes with both dates; ``dated``
                # is how many those are, ``undated`` the rest of the tier.
                "dated": len(days),
                "undated": count - len(days),
                "mean_days": round(sum(days) / len(days), 1) if days else None,
            }
        )
    return {
        "start": password_recovery_reading_view(period.start, tier_label=tier_label),
        "end": password_recovery_reading_view(period.end, tier_label=tier_label),
        "remediated": len(period.remediated),
        "remediation_by_tier": rows,
    }


# ── Compromise Reach over time ──────────────────────────────────────────────


@dataclass(frozen=True)
class ReachChange:
    """One account whose reach changed between two assessments.

    ``previous_class`` is ``None`` when the account was not observed by the
    earlier assessment (a new account, or one the earlier scan did not record).
    """

    object_id: str
    label: str
    kind: str
    previous_class: Optional[str]
    current_class: str


@dataclass(frozen=True)
class ReachTransitions:
    """How each account's reach moved from one assessment to the next.

    * ``lowered``: observed in both, its best reach went down (a fix worked).
    * ``raised``: observed in both, its best reach went up.
    * ``entered``: observed only now, and it reaches some class.
    * ``not_observed``: reached some class before and is absent now. Counted
      apart, never as lowered: an account the scan did not see is not fixed.
    """

    lowered: tuple[ReachChange, ...] = ()
    raised: tuple[ReachChange, ...] = ()
    entered: tuple[ReachChange, ...] = ()
    not_observed: int = 0

    @property
    def alerting(self) -> tuple[ReachChange, ...]:
        """Raises (and new accounts) into :data:`REACH_ALERT_CLASSES`."""
        return _sort_reach(
            [
                change
                for change in (*self.raised, *self.entered)
                if change.current_class in REACH_ALERT_CLASSES
            ]
        )


@dataclass(frozen=True)
class ReachSeriesPoint:
    """Accounts per reach class at one assessment; ``None`` = not recorded."""

    scan_id: str
    completed_at: datetime
    by_class: Optional[Mapping[str, int]]

    @property
    def tier0(self) -> Optional[int]:
        """Accounts whose best reach is any Tier 0 class."""
        if self.by_class is None:
            return None
        return sum(int(self.by_class.get(cls) or 0) for cls in TIER0_REACH_CLASSES)


#: The two exit figures the progress report states.
REACH_EXIT_FULL_COMPROMISE = "domain_breaker"
REACH_EXIT_TIER0 = "tier0"


@dataclass(frozen=True)
class ReachExit:
    """How long accounts took to stop reaching a class.

    ``scope`` is :data:`REACH_EXIT_FULL_COMPROMISE` or :data:`REACH_EXIT_TIER0`.
    ``mean_days`` averages the accounts that exited (``None`` when none did);
    ``still_open`` counts the accounts that reach it at the last recorded
    assessment.
    """

    scope: str
    exited: int = 0
    still_open: int = 0
    mean_days: Optional[float] = None


def _sort_reach(changes: list[ReachChange]) -> tuple[ReachChange, ...]:
    return tuple(
        sorted(changes, key=lambda c: (reach_rank(c.current_class), c.label.lower(), c.object_id))
    )


def compute_reach_transitions(
    previous: Optional[Assessment], current: Assessment
) -> Optional[ReachTransitions]:
    """Compare each account's reach between two assessments.

    ``None`` when either assessment recorded no per-account reach (an older
    scan), so a surface says "not recorded" rather than "no change".
    """
    if previous is None or previous.object_reach is None or current.object_reach is None:
        return None
    before = previous.object_reach
    now = current.object_reach
    lowered: list[ReachChange] = []
    raised: list[ReachChange] = []
    entered: list[ReachChange] = []
    for object_id, ref in now.items():
        old = before.get(object_id)
        if old is None:
            if reach_rank(ref.reach_class) < len(REACH_LADDER):
                entered.append(
                    ReachChange(object_id, ref.label, ref.kind, None, ref.reach_class)
                )
            continue
        delta = reach_rank(ref.reach_class) - reach_rank(old.reach_class)
        if delta == 0:
            continue
        change = ReachChange(object_id, ref.label, ref.kind, old.reach_class, ref.reach_class)
        (lowered if delta > 0 else raised).append(change)
    not_observed = sum(
        1
        for object_id, old in before.items()
        if object_id not in now and reach_rank(old.reach_class) < len(REACH_LADDER)
    )
    return ReachTransitions(
        lowered=_sort_reach(lowered),
        raised=_sort_reach(raised),
        entered=_sort_reach(entered),
        not_observed=not_observed,
    )


def build_reach_series(assessments: Sequence[Assessment]) -> tuple[ReachSeriesPoint, ...]:
    """Accounts per reach class at each assessment, oldest first."""
    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    return tuple(
        ReachSeriesPoint(
            scan_id=a.scan_id,
            completed_at=_utc(a.completed_at),
            by_class=dict(a.reach_by_class) if a.reach_by_class is not None else None,
        )
        for a in ordered
    )


def reach_time_to_exit(
    assessments: Sequence[Assessment],
    scope: str,
    *,
    until: Optional[datetime] = None,
) -> ReachExit:
    """Mean time for an account to stop reaching ``scope``.

    An account enters at the first assessment where its reach is in scope
    (``domain_breaker``, or any Tier 0 class) and exits at the first later
    assessment that observed it below. Assessments without per-account reach
    are skipped; an account a later assessment did not observe has not exited.
    """
    limit = (
        reach_rank(REACH_EXIT_FULL_COMPROMISE) if scope == REACH_EXIT_FULL_COMPROMISE
        else len(TIER0_REACH_CLASSES) - 1
    )
    recorded = [
        a
        for a in sorted(assessments, key=lambda a: _utc(a.completed_at))
        if a.object_reach is not None and (until is None or _utc(a.completed_at) < _utc(until))
    ]
    entered_at: dict[str, datetime] = {}
    durations: list[float] = []
    for assessment in recorded:
        at = _utc(assessment.completed_at)
        for object_id, ref in (assessment.object_reach or {}).items():
            in_scope = reach_rank(ref.reach_class) <= limit
            if in_scope:
                entered_at.setdefault(object_id, at)
            elif object_id in entered_at:
                start = entered_at.pop(object_id)
                durations.append((at - start).total_seconds() / 86400.0)
    still_open = 0
    if recorded:
        last = recorded[-1].object_reach or {}
        still_open = sum(1 for ref in last.values() if reach_rank(ref.reach_class) <= limit)
    return ReachExit(
        scope=scope,
        exited=len(durations),
        still_open=still_open,
        mean_days=(round(sum(durations) / len(durations), 1) if durations else None),
    )


def previous_period_window(cadence: str, now: datetime) -> tuple[datetime, datetime]:
    """Return the last COMPLETED ``[start, end)`` period for a digest cadence.

    Weekly periods run Monday 00:00 to Monday 00:00 UTC; monthly and quarterly
    periods follow the calendar.

    Raises:
        ValueError: for ``off`` or an unknown cadence.
    """
    now = _utc(now)
    token = _token(cadence)
    if token == "weekly":
        this_monday = (now - timedelta(days=now.weekday())).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        return this_monday - timedelta(days=7), this_monday
    if token == "monthly":
        end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        start = _add_months(end, -1)
        return start, end
    if token == "quarterly":
        quarter_first_month = 3 * ((now.month - 1) // 3) + 1
        end = now.replace(
            month=quarter_first_month, day=1, hour=0, minute=0, second=0, microsecond=0
        )
        return _add_months(end, -3), end
    raise ValueError(f"No period for cadence {cadence!r}")


def _add_months(value: datetime, months: int) -> datetime:
    index = value.year * 12 + (value.month - 1) + months
    year, month = divmod(index, 12)
    day = min(value.day, calendar.monthrange(year, month + 1)[1])
    return value.replace(year=year, month=month + 1, day=day)


# ── History by measure (closure evidence) ───────────────────────────────────


def measure_readings_from_requirements(
    requirements: Iterable[Mapping[str, object]],
) -> tuple[MeasureReading, ...]:
    """One :class:`MeasureReading` per persisted requirement of a coverage block.

    Reads the engine's enriched requirements (``compliance_artifact``): the
    evidence state through the shared SSOT (``control_evidence_state``) and the
    open findings as the findings plus the contrary-evidence controls the
    requirement carries. A requirement with open findings only through attack
    routes counts its routes, so a measure that reads "with open findings" is
    never counted as zero. A not-assessed requirement has ``None``.
    """
    from adscan_core.reporting.control_evidence_state import (  # noqa: PLC0415
        EVIDENCE_NOT_ASSESSED,
        EVIDENCE_OPEN_FINDINGS,
        evidence_state,
    )
    from adscan_core.reporting.requirement_citation import (  # noqa: PLC0415
        requirement_citation,
        requirement_display_name,
    )

    out: list[MeasureReading] = []
    for req in requirements or ():
        if not isinstance(req, Mapping):
            continue
        key = str(req.get("id") or "").strip()
        if not key:
            continue
        state = evidence_state(req.get("conformity_status"))
        count: Optional[int]
        if state == EVIDENCE_NOT_ASSESSED:
            count = None
        elif state == EVIDENCE_OPEN_FINDINGS:
            findings = req.get("findings") or ()
            contrary = req.get("contrary_evidence") or ()
            count = len(findings) + len(contrary)
            if count == 0:
                count = len(req.get("attack_paths") or ()) or 1
        else:
            count = 0
        out.append(
            MeasureReading(
                key=key,
                citation=str(req.get("citation") or requirement_citation(req) or key),
                name=str(requirement_display_name(req) or ""),
                evidence_state=state,
                open_findings=count,
            )
        )
    return tuple(out)


@dataclass(frozen=True)
class MeasurePoint:
    """One measure at one assessment. ``open_findings`` ``None`` = not assessed."""

    scan_id: str
    completed_at: datetime
    method: str
    open_findings: Optional[int]
    evidence_state: str = ""


@dataclass(frozen=True)
class MeasureHistory:
    """One framework measure across assessments, with its closure evidence.

    ``closed_at`` / ``closed_scan_id`` / ``closed_method`` name the assessment
    that observed the measure's open findings drop to zero, when it is still at
    zero at the last assessment that evaluated it. A later assessment that did
    not evaluate the measure does not reopen it (not re-checked is not
    reopened) nor confirm it again; one that finds open findings again clears
    the closure. Never a percentage.
    """

    framework_key: str
    framework_label: str
    key: str
    citation: str
    name: str
    points: tuple[MeasurePoint, ...]
    closed_at: Optional[datetime] = None
    closed_scan_id: Optional[str] = None
    closed_method: Optional[str] = None

    @property
    def latest_open(self) -> Optional[int]:
        """Open findings at the last assessment that evaluated the measure."""
        for point in reversed(self.points):
            if point.open_findings is not None:
                return point.open_findings
        return None


@dataclass(frozen=True)
class FrameworkMeasureHistory:
    """The measures of one framework that had open findings at some assessment."""

    key: str
    label: str
    measures: tuple[MeasureHistory, ...]


def build_measure_history(
    assessments: Sequence[Assessment],
) -> tuple[FrameworkMeasureHistory, ...]:
    """Open findings per framework measure, assessment by assessment (oldest first).

    The evidence of closure an auditor reads between assessments (DORA art.
    24.5, RTS 2024/1774 art. 10.2.g, CCN-STIC 802 section 33): "op.mon.3: 4 open
    in March, 0 in June after the repeat assessment". Only measures with open
    findings at some assessment are listed; frameworks in the order the latest
    assessment stamped them. Counts only, never a ratio, never summed across
    frameworks.
    """
    ordered = sorted(assessments, key=lambda a: _utc(a.completed_at))
    frameworks: dict[str, str] = {}
    order: list[str] = []
    for assessment in reversed(ordered):
        for reading in assessment.compliance:
            if reading.key not in frameworks:
                frameworks[reading.key] = reading.label
                order.append(reading.key)
    result: list[FrameworkMeasureHistory] = []
    for fw_key in order:
        measures: dict[str, dict[str, object]] = {}
        for assessment in ordered:
            reading = next((c for c in assessment.compliance if c.key == fw_key), None)
            by_key = {m.key: m for m in (reading.measures if reading is not None else ())}
            for key in by_key:
                if key not in measures:
                    measures[key] = {"meta": by_key[key]}
        rows: list[MeasureHistory] = []
        for key, entry in measures.items():
            meta = entry["meta"]
            points: list[MeasurePoint] = []
            for assessment in ordered:
                reading = next((c for c in assessment.compliance if c.key == fw_key), None)
                if reading is None:
                    continue
                measure = next((m for m in reading.measures if m.key == key), None)
                points.append(
                    MeasurePoint(
                        scan_id=assessment.scan_id,
                        completed_at=_utc(assessment.completed_at),
                        method=_token(assessment.method) or VERIFICATION_ASSESSMENT,
                        open_findings=measure.open_findings if measure is not None else None,
                        evidence_state=measure.evidence_state if measure is not None else "",
                    )
                )
            if not any((p.open_findings or 0) > 0 for p in points):
                continue
            closed: Optional[MeasurePoint] = None
            previous: Optional[int] = None
            for point in points:
                if point.open_findings is None:
                    continue
                if point.open_findings > 0:
                    closed = None
                elif previous is not None and previous > 0:
                    closed = point
                previous = point.open_findings
            rows.append(
                MeasureHistory(
                    framework_key=fw_key,
                    framework_label=frameworks[fw_key],
                    key=key,
                    citation=meta.citation,  # type: ignore[attr-defined]
                    name=meta.name,  # type: ignore[attr-defined]
                    points=tuple(points),
                    closed_at=closed.completed_at if closed else None,
                    closed_scan_id=closed.scan_id if closed else None,
                    closed_method=closed.method if closed else None,
                )
            )
        # Still open first (most open findings), then the verified closures.
        rows.sort(key=lambda r: (r.closed_at is not None, -(r.latest_open or 0), r.citation))
        if rows:
            result.append(
                FrameworkMeasureHistory(key=fw_key, label=frameworks[fw_key], measures=tuple(rows))
            )
    return tuple(result)

