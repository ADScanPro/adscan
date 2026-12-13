"""Exposure report for the LITE (community) tier — one template, HTML + PDF.

This is the LITE counterpart to the PRO deliverable kit. From ONE template it
emits two copies of the same report:

* a self-contained ``.html`` — inline CSS, inline SVG, no external assets, no
  CDN, no network at view time — so the file survives being emailed as an
  attachment and opens anywhere with no reader;
* a paginated ``.pdf``, rendered from that same markup through the shared
  Chromium engine (:mod:`adscan_internal.services.report_engines`, the same
  engine the PRO kit renders through). Corporate mail gateways routinely strip
  or quarantine HTML attachments, and a CISO putting something in front of a
  board or an auditor forwards a PDF — the artifact's whole job is to
  circulate, so it exists in the format that circulates.

Both are drawn on the shared design system
(:mod:`adscan_internal.services.report_design`): the same warm-bone paper, the
same type stacks, the same severity scale and the same components as the paid
deliverable. What differs is COMPOSITION, not craft — this is a short document
someone forwards to their manager, so it opens on a masthead rather than a
cover page and states its verdict in one sentence instead of a full-page
spread. The free report is the only artifact most people ever see; it is the
sample of the work, and it is dressed accordingly.

PDF-vs-HTML is deliberately NOT the paid boundary: Chromium ships in the LITE
image, so withholding a format we can already produce would be an artificial
limitation. The paid boundary is absent capability, listed below.

It is the free-tier artifact a team can circulate internally: a scored
one-pager built from the user's own scan.

The commercial boundary is deliberate and lives here. This report includes only
the evidence LITE already computes:

* the 0-100 posture score (:mod:`adscan_core.posture_score`),
* the severity breakdown of findings,
* the findings themselves (title, severity, ATT&CK mapping — the LITE slice),
  each naming the objects it affects, resolved through the tier-shared
  :mod:`adscan_internal.services.affected_assets` so a finding names the same
  account, host, share or certificate template it names in the paid kit,
* the validated attack paths with each step's honest status.

It EXCLUDES everything that makes a consultant pay for PRO: compliance mapping
(DORA / NIS2 / ENS / ISO 27001 / PCI), a remediation roadmap, white-labelling /
custom branding, and anything CTEM / continuous. Those stay in the PRO kit.

LITE-safety (hard constraints — the whole ``adscan_internal/pro`` tree is
physically deleted from the LITE image):

* This module imports NOTHING from ``adscan_internal.pro`` /
  ``adscan_internal.reporting`` at module level. It reads finding metadata from
  the LITE-safe :data:`~adscan_core.reporting.vuln_catalog_meta.VULN_CATALOG_META`
  slice, attack-step prose from the LITE-safe
  :mod:`adscan_internal.services.attack_step_catalog` (whose PRO lookups are all
  lazy + best-effort, degrading cleanly when PRO is absent), and affected assets
  from the tier-shared :mod:`adscan_internal.services.affected_assets_struct`.
* A LITE ``technical_report.json`` has findings with ``key``, ``title``,
  ``severity``, ``status`` but NO rich ``knowledge`` prose and no ``cvss_base``
  (both are omitted by the recorder in LITE). This renderer never reads those
  fields, so a PRO-produced JSON renders identically to a LITE one — the report
  is the LITE shape regardless of which tier produced the input.

Honesty (CLAUDE.md § Nomenclature Standard):

* Compromise-reach labels come only from
  :func:`adscan_internal.services.compromise_class.compromise_reach_label_short`
  — never hand-rolled. The FULL form (``compromise_reach_label``) is a LEGEND
  DEFINITION, not a per-row caption: it opens with "Validated path to …", which
  on a THEORETICAL row contradicts the status chip beside it. This document has
  no legend, so it never carries the full form at all.
* A step or path that did not succeed is never attributed to a defensive
  control. The status labels are the doctrine-legal ones: "Validated",
  "Partially Validated", "Attempted", "Not Executed for Safety", "Attack
  Surface Reduced", "Not Assessed", "Theoretical".
* "Proven" is tested against the SSOT set
  :data:`~adscan_internal.services.path_state._PROVEN_STATUSES`, never a bare
  ``== "exploited"`` literal.
"""

from __future__ import annotations

import functools

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, select_autoescape

from adscan_core.rendered_reports import LITE_REPORT_FILENAME_PREFIX
from adscan_core import telemetry
from adscan_core.operator_role import CtaLane, resolve_cta_lane
from adscan_core.reporting.collapsed_route_members import collapsed_route_summary
from adscan_core.reporting.constrained_delegation import (
    CONSTRAINED_DELEGATION_VULN_KEY,
    finding_variant_view,
    step_variant_view,
)
from adscan_core.reporting.credential_testing import (
    CREDENTIAL_TESTING_KEY,
    apply_credential_outcomes,
    credential_step_phrases,
)
from adscan_core.reporting.affected_asset_roles import asset_status_display, role_label_display
from adscan_core.reporting.poisoning_coverage import (
    POISONING_COVERAGE_KEY,
    POISONING_FINDING_KEY,
    lite_step_line,
    poisoning_outcome_line,
)
from adscan_core.reporting.cleanup_disclosures import (
    STILL_IN_PLACE_LABEL,
    cleanup_counters,
    still_in_place_count,
)
from adscan_core.reporting.cleanup_outcome import (
    OUTCOME_COPY,
    OUTCOME_ORDER,
    OUTCOME_REVERTED,
    cleanup_outcome,
    outcome_copy,
)
from adscan_core.reporting.cleanup_commands import GROUP_MEMBERSHIP_KINDS
from adscan_core.reporting.cleanup_remediation import remediation_steps
from adscan_core.reporting.i18n import (
    _,
    format_datetime,
    format_percent_auto,
    get_language,
    gettext,
    gettext_noop,
    pgettext,
    pgettext_noop,
    tr,
    trn,
)
from adscan_core.reporting.i18n.jinja import install_report_i18n
from adscan_core.outbound_links import (
    cta_display_url,
    cta_link_style,
    cta_markup,
    cta_placement_for_lane,
    cta_url,
)
from adscan_core.reporting.exposure_partial import exposure_partial_state
from adscan_core.posture_score import (
    BAND_ACCEPTABLE,
    BAND_ELEVATED,
    BAND_HEALTHY,
    CRITICAL_BAND_TOP,
    PostureInputs,
    PostureScore,
    compute_posture_score,
)
from adscan_core.reporting.adscan_severity import (
    authored_adscan_rating,
    severity_band_label,
    recorded_baseline_severity,
    reported_finding_severity,
)
from adscan_core.reporting.attack_path_memory_gate import (
    exposure_population_reconciliation,
    merge_attack_path_coverage,
)
from adscan_core.reporting.endpoint_defense import merge_endpoint_defense
from adscan_core.reporting.execution_failure_explanations import (
    is_attempted_step_status,
    step_status_reason_view,
)
from adscan_core.reporting.host_reach_coverage import merge_host_reach_coverage
from adscan_core.reporting.scan_pacing_disclosure import merge_scan_pacing
from adscan_core.scan_policy.annotate import record_has_policy_exclusion, step_reason_chip
from adscan_core.scan_policy.annotate import route_unlock_line as policy_route_unlock_line
from adscan_core.scan_policy.coverage import merge_scan_policy_coverage
from adscan_core.reporting.resource_coverage import (
    STAGES_DECLARED_ELSEWHERE,
    merge_resource_coverage,
)
from adscan_core.reporting.operator_stop_coverage import (
    merge_operator_stop_coverage,
)
from adscan_core.reporting.guest_access_coverage import merge_guest_access_coverage
from adscan_core.reporting.mssql_rce_coverage import merge_mssql_rce_coverage
from adscan_core.reporting.gpo_reach_presentation import (
    GPO_REACH_RELATION,
    reach_view_from_details,
)
from adscan_core.reporting.host_enrichment_coverage import (
    merge_host_enrichment_coverage,
)
from adscan_core.reporting.user_exposure_ranking import (
    build_user_exposure_ranking,
    population_exclusions,
)
from adscan_core.reporting.domain_scope import (
    classify_report_domains,
    format_discovered_domains_note,
)
from adscan_core.reporting.engagement_scope import (
    BEYOND_SCOPE_KPI_KEY,
    beyond_scope_reach_view,
    combine_beyond_scope_blocks,
    load_engagement_scope,
    merge_asset_scope_coverage,
)
from adscan_core.reporting.principal_display import (
    declares_node_identities,
    format_graph_node_label,
    humanize_principal_for_prose,
)
# The SSOT of WHICH records are findings lives in adscan_core so the launcher's
# welcome screen and the workbench count the same set this report does.
from adscan_core.reporting.workspace_posture import iter_reportable_findings
from adscan_core.reporting.compromise_verdict import (
    aggregate_awaiting_wait_seconds,
    aggregate_reach_evidence,
    statement_sentences,
    verdict_from_report_entry,
)
from adscan_core.reporting.reach_claim import (
    full_compromise_reach_phrase,
    reaches_full_compromise_clause,
    ordinary_accounts_reach_sentence,
    tier0_reach_sub_phrase,
    unlisted_reach_sentence,
    validated_accounts_sentence,
)
from adscan_core.reporting.severity_methodology import severity_methodology_view
from adscan_core.reporting.share_credential_verification import (
    source_verification_label_for_step,
)
from adscan_core.reporting.finding_confidence import (
    SEVERITY_ONCE_CONFIRMED_FIELD,
    once_confirmed_line,
)
from adscan_core.reporting.technical_report import (
    _get_technical_report_path,
    method_changed_in_report,
)
from adscan_core.reporting.time_to_compromise import (
    AssessmentDuration,
    TimeToCompromise,
    assessment_duration_from_summary,
    load_scan_summary,
    time_to_compromise_figures as _time_to_compromise_figures,
)
from adscan_core.reporting.unauthenticated_reach import (
    UNAUTHENTICATED_REACH_BADGE,
    path_is_unauthenticated_reachable,
    step_is_unauthenticated_reachable,
    step_reached_via,
    unauthenticated_domain_breaker_present,
    unauthenticated_headline,
    unauthenticated_reach_view,
)
from adscan_core.reporting.i18n import active_report_language
from adscan_core.reporting.vuln_catalog_meta import VULN_CATALOG_META, vuln_category, vuln_title
from adscan_core.rich_output import (
    print_error,
    print_exception,
    print_warning,
)
from adscan_internal.services.adcs_path_display import (
    extract_adcs_authority_names,
    extract_adcs_template_names,
)
from adscan_core.reporting.file_evidence import (
    file_evidence_method_line,
    file_evidence_omitted_line,
    file_evidence_view,
)
from adscan_core.reporting.i18n.formatting import join_items, join_sentences
from adscan_internal.services.affected_assets import (
    build_affected_assets_pair_rows,
    build_affected_assets_role_rows,
    stored_entity_adcs_label,
    stored_entity_metric,
    stored_entity_tier_basis,
)
from adscan_internal.services.affected_asset_rules import Representation, rule_for
from adscan_internal.services.affected_assets_struct import (
    SERIALIZED_KEY,
    TYPE_DOMAIN,
)
from adscan_internal.services.attack_graph_findings import (
    reconcile_workspace_attack_graph_findings,
)
from adscan_internal.services.attack_path_presentation import (
    order_paths_for_client_presentation,
)
from adscan_internal.services.attack_relation_labels import (
    format_business_relation_label,
    format_relation_label,
)
from adscan_internal.services.attack_step_catalog import (
    get_attack_step_entry,
    get_exploitation_relation_vuln_keys,
    localized_step_entry,
    render_step_narrative,
)
from adscan_internal.services.attack_step_support_registry import (
    CONTEXT_ONLY_RELATIONS,
)
from adscan_internal.services.attack_surface_analysis import (
    compute_attack_surface_analysis,
    top_remediation_targets,
)
from adscan_internal.services.brand_assets import (
    brand_favicon_data_uri,
    brand_logo_svg_markup,
)
from adscan_internal.services.attack_path_counts import (
    ClientPathTotals,
    PathHeadline,
    client_path_totals_from_kpis,
    iter_distinct_hardening_avenues,
)
from adscan_internal.services.compromise_class import (
    CompromiseClass,
    compromise_reach_label_short,
    tier_glossary,
)
from adscan_internal.services.destructive_action_policy import (
    path_is_safety_abstention,
)
from adscan_internal.services.environment_change_ledger import (
    EnvironmentChangeResolution,
    resolve_environment_changes,
)
from adscan_internal.services.client_exposure_figures import aggregate_reach_completeness
from adscan_internal.services.exposure_score_service import (
    DomainUserReach,
    aggregate_tier0_population,
    derive_domain_user_reach,
    derive_posture_path_inputs,
    report_tier_for_record,
)
from adscan_internal.services.path_state import (
    _PROVEN_STATUSES,
    client_status_label,
    client_status_tone,
)
from adscan_core.reporting.remediation_box import (
    EDITION_LITE,
    ORIGIN_UNKNOWN,
    RemediationBox,
    sar_remediation_box,
)
from adscan_internal.services.report_design import embed_report_fonts, load_design_css

# How many attack paths to render before collapsing the rest into an honest
# "N more omitted" note. A dump of every path is not an artifact anyone
# forwards; the client-presentation ordering puts the most valuable ones first.
MAX_RENDERED_PATHS = 15

# How many attack paths with a step the scan policy excluded are printed beyond
# the top slice. The scan-policy note says each excluded step is marked as not
# executed; the policy-cut paths are the evidence for it, so they are printed
# even when they rank below the top slice (up to this many).
MAX_POLICY_CUT_EXTRA_PATHS = 15

# How many steps of a single path to render inline before summarising the tail.
MAX_RENDERED_STEPS = 10

_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low")

# Attack-step relations that are pure graph-expansion context, not a technique a
# reader needs narrated (kept out of the step list so the story reads cleanly).
#
# Derived from the ONE registry SSOT, never hand-listed: a relation the catalog
# registers as ``context`` has to reach this document the same way it reaches
# the engine, and the literal this replaced ({"memberof", "hassession"}) was
# already short of the registry, so a new contextual relation would have been
# narrated here as if it were a technique. The registry is LITE-safe — its whole
# module-level dependency closure is ``attack_step_catalog``, which this module
# already imports above.
_CONTEXT_RELATIONS: frozenset[str] = frozenset(
    str(relation).strip().lower() for relation in CONTEXT_ONLY_RELATIONS
)

#: Where the report lands is declared once (adscan_core.rendered_reports): the
#: workspace secret purge keeps it as a rendered report by that name.
_REPORT_FILENAME_PREFIX = LITE_REPORT_FILENAME_PREFIX
# The upgrade links inside the rendered HTML/PDF document. The terminal
# panel that announces the report uses the ``report_ready_panel``
# placement instead, so a click from the document and a click from the
# shell stay distinguishable.
_PRO_URL = cta_url("lite_report")
#: The Enterprise-demo door for the report (report-sourced, so a click from a
#: forwarded document is attributed). The colophon leads with this when the CTA
#: lane resolves to ENTERPRISE (see :attr:`LiteReportModel.cta_lane_enterprise`).
_ENTERPRISE_URL = cta_url("lite_report_enterprise_demo")
#: The partner door for the report: the operator said they would build ADscan
#: into a platform or service they sell (PTaaS, MSSP).
_PARTNER_URL = cta_url("lite_report_partner")
#: The learning lane's link for the report: lab walkthroughs, no sales ask.
_LEARN_URL = cta_url("lite_report_learn")
_LITE_REPO_URL = "https://github.com/ADScanPro/adscan"

#: The house theme. Warm bone paper, editorial serif display, one deep-teal
#: accent — the same tokens the paid deliverable renders on.
LITE_THEME = "editorial"

#: Heading of the operator-stop block when the coverage SSOT supplies none.
#: The SSOT words the heading in the report language whenever it has one; this
#: is only the fallback, so it is translated where it is read.
_OPERATOR_STOP_HEADING_DEFAULT = gettext_noop("Stopped by the operator")

#: The label above the reference-environment note. Also the string the tests
#: look for when they assert an ordinary render carries no such note. Marked for
#: translation but held in English here: it is read at import time, so the
#: render translates it (:func:`render_report_html`) rather than freezing
#: whichever language first imported this module.
REFERENCE_ENVIRONMENT_LABEL = gettext_noop("About this environment")

#: The half of the reference-environment note the caller does NOT get to write.
#: Whoever publishes a sample supplies the description of the environment; this
#: sentence is fixed, because the reason the note exists at all is to convert
#: "obviously a training lab" into evidence that the document was not staged.
#: It also settles the two accounts a reader will spot — the login the
#: assessment ran as, and any credential it recovered: they are in the tables
#: because the report does not special-case its own footprint, and hiding them
#: would make the sample less honest, not more presentable.
REFERENCE_ENVIRONMENT_ASSURANCE = gettext_noop(
    "Everything below is that scan's real output, including the account the "
    "assessment itself ran as."
)


# --- Status presentation (client-safe, doctrine-legal) ----------------------
#
# The path/step ``status`` vocabulary is derived by
# ``attack_paths_core._derive_display_status_from_steps``:
#   exploited | partial | attempted | unavailable | blocked | unsupported |
#   closed_by_configuration | theoretical
# (step statuses also include success / failed / error).
#
# The LABEL and the TONE are the shared SSOT ``path_state.client_status_label``
# / ``client_status_tone`` (the paid deliverable and the web CTEM render the
# same vocabulary, so no surface can name or colour a status differently). The
# tone is a CSS-class token this document's stylesheet maps to a colour.


def status_presentation(status: object) -> tuple[str, str]:
    """Return the ``(label, tone)`` for a path/step status.

    ``tone`` is a stable CSS-class token the template maps to a colour. Both
    halves come from the shared SSOT (:func:`client_status_label` /
    :func:`client_status_tone`), which already answers every proven status in
    :data:`_PROVEN_STATUSES` with ``("Validated", "proven")`` and defaults to
    Theoretical. This used to carry its own ``"Validated"`` literal for the
    proven case; it was byte-identical to the SSOT's, so it bought nothing and
    was one more place a status could be worded differently (in a translated
    report it would have printed English beside a translated chip).
    """
    token = str(status or "").strip().lower()
    return (client_status_label(token), client_status_tone(token))


#: The four posture bands, declared for the message extractor.
#: :mod:`adscan_core.posture_score` answers with the English band name and sits
#: outside the report-language scope: it computes a number, it does not write
#: copy. This document is its only client-facing consumer, so the band's name is
#: translated here, once, rather than in two casings at two call sites.
_POSTURE_BAND_LABELS: tuple[str, ...] = (
    pgettext_noop("posture band", "Healthy"),
    pgettext_noop("posture band", "Acceptable"),
    pgettext_noop("posture band", "Elevated"),
    pgettext_noop("posture band", "Critical"),
)


def _posture_band_label(label: str) -> str:
    """The posture band's name in the active report language.

    A band name the scorer does not publish passes through as given, so an
    older artifact is reported as recorded instead of being counted as a
    missing translation.
    """
    token = str(label or "").strip()
    if token not in _POSTURE_BAND_LABELS:
        return token
    return pgettext("posture band", token)


def _score_tone(score: int) -> str:
    """Map a 0-100 score to a stable band tone token for the template."""
    if score >= BAND_HEALTHY:
        return "healthy"
    if score >= BAND_ACCEPTABLE:
        return "acceptable"
    if score >= BAND_ELEVATED:
        return "elevated"
    return "critical"


# --- Model ------------------------------------------------------------------


@dataclass(frozen=True)
class AssetLabel:
    """One affected-asset label for a LITE finding row, with its tier + role.

    ``text`` is the humanized object name (for a PAIRING finding, the composed
    pair ``logged-on-user signed in to host (IP)``); ``tier`` is the compact privilege-tier
    badge (``Tier 0`` / ``Tier 1`` / ``Tier 2``) or ``""``; ``role`` is the
    finding-specific client role (``holder``, ``roastable-target`` …) or ``""``.
    """

    text: str
    tier: str = ""
    #: Axis-1 confidence + client-safe basis for the tier verdict (``inferred:
    #: member server by operating-system role``), shown on demand (tooltip) next to
    #: the badge. ``""`` for a plain Tier-2 / unstamped asset.
    tier_basis: str = ""
    tier_confidence: str = ""
    role: str = ""
    #: The concrete per-asset measured value for a staleness/age/obsolete-OS
    #: finding (``Last rotated 2017-05-23 (~3,418 days ago)`` / ``Windows Server
    #: 2003``), or ``""`` for a non-staleness asset.
    metric: str = ""
    #: For a ROASTING account (kerberoast / asreproast / timeroast): the honest
    #: per-account outcome — ``cracked`` / ``attempted`` / ``exposed``, from the
    #: stamped entity's ``crack_status``. ``""`` for every other finding.
    crack_status: str = ""
    #: For a DIRECTORY-ATTRIBUTE SECRET row whose finding carries BOTH states:
    #: ``authenticated`` when the leaked value opened this object,
    #: ``unproven`` when the directory refused it for the account holding it,
    #: from the stamped entity's ``secret_status``. ``""`` elsewhere.
    secret_status: str = ""
    #: What the two status badges read, from the shared label SSOT
    #: (``asset_status_display``); the tokens above stay the CSS hook and the
    #: sort key and are never printed.
    crack_label: str = ""
    secret_label: str = ""
    #: For an AD CS template or authority: its state as an instance of the step
    #: (proven, same configuration, not verified), from the stamped entity.
    adcs_label: str = ""
    #: For a PAIRING row, the per-endpoint tiers so the client sees BOTH tiers of
    #: the ESAE violation (a Tier-0 user on a Tier-1 host), ordered as ``text``
    #: reads: ``({"text","tier","tier_basis"}, ...)``. Empty for a non-pair row.
    pair_endpoints: tuple[dict[str, str], ...] = ()
    #: The connector between the two endpoints (`` signed in to `` / `` → ``). ``""`` otherwise.
    pair_connector: str = ""
    #: A broad built-in identity's reach (``Any account that can sign in to the
    #: domain``). ``""`` otherwise.
    scope_note: str = ""
    #: On an attack-step finding, the role group this label sits in and its
    #: heading (``Who can exploit it`` …), from the shared role SSOT. Labels
    #: arrive ordered by group. ``""`` on any other finding.
    role_group: str = ""
    role_group_label: str = ""


@dataclass(frozen=True)
class FindingRow:
    """One finding as rendered: LITE fields only (no knowledge prose).

    ``assets`` names the objects the finding is about — the accounts, hosts,
    shares, certificate templates and files an administrator can open, disable
    or revoke, each carrying its privilege-tier badge and finding-specific role.
    It is capped at :data:`_INLINE_ASSET_CAP` and ``assets_overflow`` carries how
    many were left out, so a posture finding covering a thousand hosts states its
    scale instead of running for pages.
    """

    title: str
    severity: str
    category: str
    mitre: tuple[dict[str, str], ...] = ()
    domain: str = ""
    assets: tuple[AssetLabel, ...] = ()
    assets_overflow: int = 0
    #: The numeric behind ``severity``: the contextual rating this report counts
    #: the finding at. ``None`` for an artifact written before the rating was
    #: persisted, and the card then shows the band alone, exactly as it always
    #: did, rather than an invented figure.
    score: Optional[float] = None
    #: The BASELINE band and its numeric, what the technique is worth in any
    #: directory. Carried only when this directory's own conditions RAISED the
    #: rating, which is the case the reader needs explained; when the two agree
    #: there is nothing to reconcile and the card stays one chip.
    baseline_severity: str = ""
    baseline_score: Optional[float] = None
    #: The worst instance's ADscan vector when the per-instance model graded
    #: the finding (``adscan_core.severity_model``), printed under the chip.
    severity_vector: str = ""
    #: The grading method and the reach sentence, for the free report's method
    #: notice and "n of N" line (review items B4 / B7).
    severity_method: str = ""
    severity_reach: str = ""
    #: The grade a finding held at its evidence band takes once the client
    #: confirms it, in the shared wording (finding_confidence.once_confirmed_line).
    once_confirmed: str = ""
    #: The files this finding was read out of, each named well enough for the
    #: client's administrator to open it on their own server: a scan may keep no
    #: copy of them (the Production-sensitive default), so the finding carries
    #: the locator, the host, the share and why the file was flagged. ONE
    #: derivation, shared with the PRO report and the web
    #: (``adscan_core.reporting.file_evidence``).
    files: tuple[dict[str, Any], ...] = ()
    #: One line for the files the cap left out of ``files`` (``""`` when none).
    files_omitted_line: str = ""
    files_method_line: str = ""
    #: Which constrained-delegation shape the finding carries
    #: (constrained_delegation SSOT view), ``""`` for every other finding.
    delegation_variant_heading: str = ""
    delegation_variant_label: str = ""
    #: The broadcast-poisoning outcome in counts ("N accounts captured from K
    #: hosts on X of Y network interfaces, M passwords recovered"), on the
    #: poisoning finding only. Counts and nothing else: the register of hosts,
    #: names and interfaces is the paid report's (decided 2026-11-20). SSOT:
    #: ``poisoning_coverage.poisoning_outcome_line``.
    poisoning_outcome: str = ""
    #: The one change that fixes this finding, from the attack-step catalog
    #: (:func:`finding_fix_line`). The same one-line action the free report
    #: printed per technique before; never a route count.
    fix: str = ""

    @property
    def severity_label(self) -> str:
        """The band's client label, read at render time.

        :attr:`severity` stays the lowercase token the stylesheet keys its
        colour on and the engine records; this is the word the chip PRINTS. The
        chip is uppercased in CSS, so the template lowercases this and the ink
        on the page is what it always was in English while a translated report
        gets the band in its own language instead of the recorded token.
        """
        return severity_band_label(self.severity) or self.severity

    @property
    def baseline_severity_label(self) -> str:
        """The baseline band's client label; ``""`` when no baseline is carried."""
        return severity_band_label(self.baseline_severity) or self.baseline_severity


@dataclass(frozen=True)
class PathStepRow:
    """One narrated attack-path step.

    ``technique`` is the client headline (the business phrase from the shared
    label SSOT); ``narrative`` is the sentence underneath it, with the raw
    edge-token prefix the catalog templates carry for the CLI stripped off. A
    step whose object could not be resolved still names its source and target,
    so no line in the document describes nothing.
    """

    order: int
    technique: str
    narrative: str
    status_label: str
    status_tone: str
    #: "Not executed, excluded by the scan policy" when the policy kept this
    #: step from running (shared annotation, adscan_core.scan_policy.annotate).
    not_executed_label: str = ""
    #: Why an attempted step did not complete, from the shared reason SSOT
    #: (execution_failure_explanations). Empty for any other status.
    status_reason: str = ""
    #: Why the account's password fell on a spray or crack step (the spray
    #: category, the cracking pass), from the reader the SAR step and the web
    #: edge panel share. Never the password.
    credential_phrases: tuple[str, ...] = ()
    #: Which constrained-delegation shape the step is, as one client line
    #: (constrained_delegation SSOT: heading and label). ``""`` for any other
    #: relation.
    delegation_variant_heading: str = ""
    delegation_variant_label: str = ""
    #: A broadcast-poisoning capture step's one line, with no host, no
    #: requested name and no interface (``poisoning_coverage.lite_step_line``).
    capture_line: str = ""


@dataclass(frozen=True)
class AttackPathRow:
    """One validated / candidate attack path as rendered."""

    index: int
    source: str
    target: str
    domain: str
    #: SHORT compromise-reach label ("Full domain compromise"). Deliberately the
    #: only reach wording the row carries: the FULL SSOT sentence is a legend
    #: definition that asserts "Validated path to …", so rendering it per row
    #: contradicts a THEORETICAL / PARTIALLY VALIDATED chip on the same line.
    reach_label_short: str
    status_label: str
    status_tone: str
    length: int
    steps: tuple[PathStepRow, ...]
    #: The technique spine, e.g. ``"Certificate Template Takeover →
    #: Replicate Directory Secrets"``. Twelve paths can share one route; what
    #: tells them apart is how they get there.
    via: str = ""
    extra_steps: int = 0
    #: When many near-identical paths differ only in which account is the pivot,
    #: the engine collapses them into this one row and records the full set. This
    #: note names the interchangeable accounts so the reader knows every
    #: credential to rotate, e.g. "Opened by any of 50 accounts (1 validated)".
    via_accounts_note: str = ""
    #: Axis-D origin fold. How many distinct FOOTHOLD principals reach this same
    #: finding by the same chain to the same terminal (1 when this row is a single
    #: route). >1 marks a folded row that stands for several of the identified
    #: routes — the value that keeps the routes-vs-findings counts from being
    #: misread. SSOT: ``attack_graph_core.fold_origin_stories``.
    origin_route_count: int = 1
    #: The humanized "Reachable from N footholds: a, b, …" line for a folded row,
    #: naming each distinct origin principal in client-safe form. Empty for a
    #: single-origin route. SSOT:
    #: ``report_attack_paths.build_origin_footholds_summary``.
    origin_footholds_summary: str = ""
    #: The sentence naming the other domains the route's Tier-0 asset also
    #: leads to. Empty for a single-domain route.
    #: SSOT: ``adscan_core.reporting.cross_domain_reach.also_reaches_domains_line``.
    also_reaches_summary: str = ""
    #: "Enabling <check> in the scan policy would let ADscan prove this route."
    #: Empty unless the policy kept the route from being walked end to end.
    #: SSOT: ``adscan_core.scan_policy.annotate.policy_unlock_line``.
    policy_unlock_line: str = ""
    #: The route drawn as a diagram (inline SVG), by the same engine and palette
    #: the paid deliverable draws its routes with. A picture of the steps listed
    #: below it, nothing more. Empty when the diagram could not be drawn on this
    #: host, and the row then reads exactly as it did before diagrams existed.
    #: Filled by :func:`attach_route_diagrams`, never by the pure builders.
    diagram_svg: str = ""
    #: The route record the diagram is drawn from. Kept off the template, the
    #: comparison and the repr: it is the input of :func:`attach_route_diagrams`.
    diagram_source: Optional[Mapping[str, Any]] = field(
        default=None, repr=False, compare=False
    )


@dataclass(frozen=True)
class ChokePointRow:
    """One entry in the choke-point ranking: fix this, and N paths close."""

    rank: int
    technique: str
    paths_eliminated: int
    share: int
    principals: int


@dataclass(frozen=True)
class EnvironmentChangeRow:
    """One directory change ADscan made, as disclosed to the client."""

    kind: str
    target: str
    object_dn: str
    domain: str
    status_label: str
    status_tone: str
    detail: str
    performed_at: str
    #: Cleanup instruction as ordered steps in the shared command shape
    #: (``intro``, ``command``, ``platform``, ``caption``, ``outro``): prose shown
    #: above each command, the command block holding only the command.
    steps: tuple[dict[str, str], ...] = ()
    #: Why the change is where it is (``cleanup_outcome`` key) and its chip.
    outcome: str = ""
    chip: str = ""
    #: A revert that failed with the rights to do it: the reason it recorded
    #: and the accounts it tried (``role_label``, ``account``, ``outcome_label``).
    revert_error: str = ""
    attempts: tuple[dict[str, str], ...] = ()
    #: The object as the client reads it, from the shared derivation
    #: (``cleanup_commands.change_object_label``): a group membership names the
    #: member and the group. ``object_detail`` is the recorded object only when
    #: it adds something the label does not already say.
    object_label: str = ""
    table_name: str = ""
    object_detail: str = ""


@dataclass(frozen=True)
class ChangeOutcomeGroup:
    """Changes still in place that share one outcome, with its shared copy."""

    key: str
    title: str
    explanation: str
    next_step: str
    cta_where: str
    tone: str
    rows: tuple[EnvironmentChangeRow, ...] = ()


@dataclass(frozen=True)
class ChangeDisclosure:
    """The scan's write ledger, as the client is owed it.

    Rendered whether or not this run wrote anything: "we changed nothing" is a
    statement the client needs to have in writing, and a section that only
    appears when something went wrong teaches the reader that its absence means
    nothing was checked.

    :attr:`determined` is what keeps that statement honest. All-zero counts have
    two very different causes — a ledger that was read and holds nothing, and no
    ledger at all — and only the first may be reported as a clean run. When the
    record could not be read the document says exactly that.
    """

    total: int
    reverted: int
    manual_required: int
    kept: int
    in_progress: int
    manual_rows: tuple[EnvironmentChangeRow, ...] = ()
    reverted_rows: tuple[EnvironmentChangeRow, ...] = ()
    other_rows: tuple[EnvironmentChangeRow, ...] = ()
    #: False when no write ledger could be read for this scan.
    determined: bool = True
    #: Every change still in place, grouped by why (``cleanup_outcome``).
    outcome_groups: tuple[ChangeOutcomeGroup, ...] = ()

    @property
    def needs_action(self) -> bool:
        """True when a change could not be undone (or is still being undone)."""
        return bool(self.manual_required or self.in_progress)

    @property
    def awaiting_client(self) -> int:
        """Every change still in place for the client to remove or accept.

        Includes the changes left in place on purpose: not a failure, but not
        done either, so they are never counted as nothing outstanding. The
        definition is shared with the paid report and the web
        (``cleanup_disclosures.still_in_place_count``).
        """
        return still_in_place_count(
            manual_required=self.manual_required,
            kept=self.kept,
            in_progress=self.in_progress,
        )

    @property
    def awaiting_label(self) -> str:
        """Headline of the figure, worded once for every surface."""
        return gettext(STILL_IN_PLACE_LABEL)

    @property
    def awaiting_split(self) -> str:
        """The split under the figure, naming each outcome and its count."""
        rows = self.manual_rows + self.other_rows
        return str(
            cleanup_counters(
                {
                    "manual_required": self.manual_required,
                    "kept": self.kept,
                    "in_progress": self.in_progress,
                    "reverted_confirmed": self.reverted,
                },
                [{"outcome": r.outcome} for r in rows],
            )["split"]
        )

    @property
    def clean_run(self) -> bool:
        """True only when a ledger was read AND it holds nothing."""
        return self.determined and self.total == 0


@dataclass(frozen=True)
class FindingAssetCoverage:
    """How many findings name something the reader can act on.

    The ratio of :attr:`with_locator` to :attr:`total` is how much work the
    document pushes back onto the client's administrator: a finding that names
    only its domain leaves them to find the affected object themselves.

    :attr:`with_affected_assets` is the honest denominator for that ratio. A
    run whose findings carry no structured assets at all (nothing was stamped)
    is a different fact from a run whose findings resolved to the bare domain,
    and collapsing the two would read as a quality regression that never
    happened.
    """

    total: int = 0
    with_affected_assets: int = 0
    with_locator: int = 0


@dataclass(frozen=True)
class SeveritySlice:
    """One segment of the proportional severity bar."""

    key: str
    label: str
    count: int
    share: float


@dataclass(frozen=True)
class HardeningAvenueRow:
    """One attack avenue this environment's configuration already closes.

    ``technique`` is the client headline (the business phrase from the shared
    label SSOT); ``reason`` is the specific configuration ADscan observed to
    close it — read verbatim off the closed-by-configuration path's own step
    detail (the engine spreads the edge ``notes`` into the step ``details``, so
    ``blocked_reason`` is on-disk data, not a re-derivation here). Positive by
    construction: this is where existing hardening stopped an attacker, never a
    claim that a defensive product detected or blocked anything.
    """

    technique: str
    reason: str


@dataclass(frozen=True)
class HardeningObserved:
    """The "attack surface already reduced" positive callout, resolved.

    An avenue ADscan tried to walk and found closed with certainty by the
    client's own configuration or topology (enforced LDAP signing and channel
    binding defeating an NTLM relay, a single-domain-controller topology that
    mitigates self-relay). It is the credibility move that reads a document as
    an honest assessment rather than a list of only bad news: it names what the
    client already did right.

    ``count`` is the shared cross-tier cardinality
    (:attr:`~adscan_internal.services.attack_path_counts.ClientPathTotals.paths_closed_by_configuration`),
    so the free report, the paid deliverable and the platform agree on how many
    avenues were closed. ``rows`` names each one for the reader.

    ``present`` is ``False`` — and the callout is omitted — on a run that closed
    no avenue by configuration, so the document says nothing rather than an
    empty positive.

    Doctrine (CLAUDE.md § Exposure Validation): this is a POSITIVE fact about
    OBSERVED configuration, excluded from the exposure score, and NEVER phrased
    as a defensive product (EDR / AV / MDI) blocking an attack.
    """

    present: bool
    count: int
    rows: tuple[HardeningAvenueRow, ...]


@dataclass(frozen=True)
class TierGlossaryRow:
    """One entry in the compact Tier 0/1/2 legend.

    Straight from the shared SSOT
    :func:`~adscan_internal.services.compromise_class.tier_glossary`, so the free
    report, the paid deliverable and the platform define the tiers identically.
    The mandatory client glossary (CLAUDE.md § Nomenclature Standard) is what
    lets a bank auditor confirm how ADscan classified each object — in
    particular the Tier 0 direct-vs-escalation-capable split.
    """

    tier: str
    label: str
    groups: str
    meaning: str


@dataclass(frozen=True)
class LiteReportModel:
    """Everything the template needs, fully resolved and client-safe."""

    workspace_name: str
    domain_label: str
    #: ASSESSED domains only — the count the cover and the page footers print, so
    #: it must mean what a reader takes it to mean: domains this scan enumerated.
    #: A domain reached over a trust and never enumerated is carried in
    #: ``discovered_domains`` instead. SSOT: adscan_core.reporting.domain_scope.
    domain_count: int
    #: Domains named by the scan but never enumerated — unmeasured surface,
    #: reported in its own right and excluded from every figure.
    discovered_domains: tuple[str, ...]
    #: One sentence naming those domains, or empty when there are none.
    discovered_domains_note: str
    generated_at: str
    # The verdict — one sentence, the thing the document is about. Composed in
    # Python (see :func:`build_verdict`) so the template interpolates values
    # instead of branching on them, and so the wording is testable.
    verdict_figure: str
    verdict_text: str
    verdict_tone: str
    #: The blast radius in accounts, not paths — the second line of the verdict
    #: and the figure a CISO repeats. Empty when the artifact carries no KPI
    #: block, in which case the document says nothing rather than a bare zero.
    verdict_reach: str
    #: The zero-credential LEAD, set ONLY when the engine proved a path to full
    #: domain compromise that began from an unauthenticated foothold (no account).
    #: It sits ABOVE the verdict because "no credentials needed" outranks any
    #: count. Empty otherwise, and the line is then omitted. SSOT copy:
    #: :func:`adscan_core.reporting.unauthenticated_reach.unauthenticated_headline`.
    verdict_unauthenticated_lead: str
    # Ledger figures — the finding load and the paths to full domain
    # compromise. The score is a SUPPORTING figure beside them, never the hero
    # (the PRO report deliberately demoted it and this mirrors that decision).
    priority_findings: int
    paths_to_domain_compromise: int
    tier0_exposed: int
    bottom_line: str
    #: True when attack-path materialization fell back to SAMPLED coverage on a
    #: control mega-hub, so ``paths_to_domain_compromise`` above is the
    #: k-independent reachable-set cardinality (from the shared
    #: :class:`~adscan_internal.services.attack_path_counts.ClientPathTotals`
    #: effective figure) rather than an enumerated path count. On a complete run
    #: it is ``False`` and every path figure is byte-identical to before.
    paths_coverage_sampled: bool
    #: The card sub-line + verdict note shown under sampled coverage, stating what
    #: the reachable figure represents. Empty on a complete run (the sub-line then
    #: reads the usual "of N identified attack paths").
    paths_coverage_note: str
    # Brand assets, resolved from the shared SSOT. Inline SVG so the file stays
    # self-contained; empty string when unavailable and the template falls back
    # to the text wordmark (same shape as the PRO templates' ``brand_logo``).
    brand_logo_svg: str
    favicon_data_uri: str
    score: int
    score_label: str
    score_tone: str
    severity_counts: dict[str, int]
    severity_slices: tuple[SeveritySlice, ...]
    total_findings: int
    findings: tuple[FindingRow, ...]
    paths: tuple[AttackPathRow, ...]
    paths_total: int
    paths_omitted: int
    #: How many UNFOLDED routes the rendered rows represent (the top-slice count
    #: before the Axis-D origin fold). ``paths|length`` (rendered rows) may be
    #: fewer than this when same-story different-origin routes fold into one row;
    #: this figure keeps the routes-vs-findings wording honest so a folded listing
    #: is never misread as fewer routes than were actually shown.
    paths_rendered_routes: int
    #: True when at least one rendered row is an Axis-D origin fold (stands for >1
    #: route). Gates the routes-vs-findings wording so a no-fold document stays
    #: byte-identical.
    paths_folded: bool
    proven_paths: int
    #: Routes ADscan CONFIRMED and deliberately did not execute, because the
    #: technique would have disrupted production. Stated as its own figure, with
    #: the restraint attributed to ADscan: it is never worded as a control in the
    #: client's environment stopping the attack (CLAUDE.md § Exposure
    #: Validation), and never as a gap in this scan's coverage. Counted through
    #: the shared predicate the paid deliverable's headline figure and the
    #: "Not Executed for Safety" bucket both use, so the two tiers cannot name a
    #: different set of routes. ``0`` leaves the clause out entirely.
    paths_withheld_for_safety: int
    choke_points: tuple[ChokePointRow, ...]
    changes: ChangeDisclosure
    #: Where the measured remediation plan comes from (the box that replaced the
    #: scan-time "Start here" ranking), worded by
    #: :func:`adscan_core.reporting.remediation_box.sar_remediation_box`.
    remediation_box: Optional[RemediationBox] = None
    #: How many paths carry a validated segment without being proven end to end.
    #: Not rendered as its own figure today; carried so the document's own
    #: proof mix can be measured (see :func:`derive_report_content_metrics`).
    partial_paths: int = 0
    #: Why the unexecuted routes to full domain compromise did not run, one
    #: sentence per domain, from the verdict SSOT
    #: (:meth:`CompromiseVerdict.sentence`): the operator's refusal, the scan
    #: policy's exclusion and a missing approval each keep their own words.
    #: Empty when every route ran or none was found.
    verdict_not_executed: str = ""
    #: "Reach beyond your scope": one entry per in-scope domain and the domain
    #: outside the engagement scope its routes continue into (sentence, gravity,
    #: mapped route count), from the shared ``engagement_scope`` view. Counted in
    #: none of the figures above. Empty when no route leaves the scope.
    beyond_scope_reach: tuple[dict[str, Any], ...] = ()
    #: Affected-asset coverage of the findings above. The rows themselves carry
    #: the assets; this is the roll-up of how many name something the reader can
    #: act on, which is what the content telemetry reports.
    finding_assets: FindingAssetCoverage = FindingAssetCoverage()
    #: The assessed CLIENT's own logo as a ``data:`` URI, placed ALONGSIDE (never
    #: instead of) the ADscan mark in the masthead. Empty string renders only the
    #: ADscan mark. Resolved through the shared SSOT
    #: :mod:`~adscan_internal.services.client_logo`, so both tiers co-brand from
    #: the one persisted logo. Suppressing the ADscan mark (full white-label) is a
    #: separate paid boundary and is deliberately NOT done here.
    client_logo_uri: str = ""
    #: One sentence describing the environment this report was produced from,
    #: set ONLY when the document is a published sample rather than an
    #: assessment of someone's estate. Empty on every scan: no product code
    #: path fills it, no flag reaches it and no workspace file declares it —
    #: the only caller that can is the sample generator under ``scripts/``,
    #: which is not part of the runtime. That is deliberate. A consultancy
    #: report that told a client their own directory was a reference lab would
    #: be far worse than the objection this paragraph answers, so the field
    #: cannot be reached from anywhere a client engagement runs.
    #: See :data:`REFERENCE_ENVIRONMENT_ASSURANCE` for the half the caller does
    #: not get to write.
    reference_environment: str = ""
    #: Client-facing coverage boundary for attack-path discovery, set ONLY when
    #: discovery had to stop under a memory ceiling in one or more domains. Empty
    #: on a complete run — the attack-paths section then reads exactly as before.
    #: A bounded run states the boundary so it never reads as exhaustive. SSOT:
    #: :mod:`adscan_core.reporting.attack_path_memory_gate`.
    attack_path_coverage_statement: str = ""
    #: One clause reconciling the exposure-population figures a SAMPLED coverage
    #: note anchors on: the all-principals total (groups and computers included),
    #: the user accounts among them, and the non-administrative subset. Empty
    #: unless the run was sampled and the three counts nest coherently. SSOT:
    #: :func:`adscan_core.reporting.attack_path_memory_gate.exposure_population_reconciliation`.
    attack_path_coverage_reconciliation: str = ""
    #: Client-facing coverage boundary for the SMB host-enrichment sweep, set ONLY
    #: when the sweep was bounded on a large directory (a scale-gate cap or skip,
    #: or an operator early stop) in one or more domains. Empty on a full sweep —
    #: the section then reads exactly as before. A bounded sweep states the
    #: boundary so it never reads as exhaustive; the identity graph is always 100%.
    #: SSOT: :mod:`adscan_core.reporting.host_enrichment_coverage`.
    host_enrichment_coverage_statement: str = ""
    #: Hosts guest SMB access was never asked of, or empty.
    #: SSOT: :mod:`adscan_core.reporting.guest_access_coverage`.
    guest_access_coverage_statement: str = ""
    #: SQL Server accounts not checked for OS-command execution, or empty.
    #: SSOT: :mod:`adscan_core.reporting.mssql_rce_coverage`.
    mssql_rce_coverage_statement: str = ""
    #: Client-facing statements for every step the operator stopped, phase
    #: skipped or scan stopped early, in order. Empty when nothing was stopped.
    #: SSOT: :mod:`adscan_core.reporting.operator_stop_coverage`.
    operator_stop_statements: tuple[str, ...] = ()
    #: Heading of that block: "Stopped by the operator", or a neutral one when
    #: the engagement scope (not an operator) ended the run. Same SSOT.
    operator_stop_heading: str = _OPERATOR_STOP_HEADING_DEFAULT
    #: Client-facing statement of every pipeline stage that stopped at the
    #: memory ceiling (collection, graph build or export, the render), in the
    #: same words as the PRO report and the platform. Attack-path discovery is
    #: stated by ``attack_path_coverage_statement`` instead. Empty when every
    #: stage finished. SSOT: :mod:`adscan_core.reporting.resource_coverage`.
    resource_coverage_statement: str = ""
    #: The title over that statement, from the coverage SSOT (it names a bounded
    #: measurement instead of calling the whole assessment incomplete).
    resource_coverage_headline: str = ""
    #: Network reach of the assessment over the enabled computers: the report-wide
    #: view from the tier-shared SSOT, with ``scope_statement`` (always, when a
    #: block was recorded), ``has_gap`` and the per-segment rows. Empty mapping
    #: when the scan recorded no block (the document then reads as before). A
    #: computer the assessment could not reach is absent from every host-level
    #: section, so it is declared here rather than left to read as clean.
    #: SSOT: :mod:`adscan_core.reporting.host_reach_coverage`.
    host_reach_coverage: Mapping[str, Any] = field(default_factory=dict)
    #: Engagement scope: the hosts and accounts the client excluded from the
    #: assessment, as the tier-shared view (``asset_scope_coverage_view`` /
    #: ``merge_asset_scope_coverage``). Empty mapping when the run had no asset
    #: scope. An excluded object was never contacted or acted on, so it is a
    #: declared coverage gap, never a finding and never clean.
    #: SSOT: :mod:`adscan_core.reporting.engagement_scope`.
    asset_scope_coverage: Mapping[str, Any] = field(default_factory=dict)
    #: Scope and method: the scan policy and the assessment pace, as the shared
    #: views (adscan_core.scan_policy.coverage / scan_pacing_disclosure).
    scan_policy: Mapping[str, Any] = field(default_factory=dict)
    #: Routes with a step the scan policy excluded, printed after the top slice
    #: (``_build_path_rows``), so the omitted-paths note names them.
    paths_policy_extra: int = 0
    scan_pacing: Mapping[str, Any] = field(default_factory=dict)
    #: The "attack surface already reduced" positive callout: avenues this
    #: environment's configuration closed with certainty. Present only when the
    #: run closed at least one; count is the shared cross-tier cardinality.
    #: SSOT: :mod:`adscan_internal.services.attack_path_counts`.
    hardening: HardeningObserved = HardeningObserved(
        present=False, count=0, rows=()
    )
    #: Endpoint defense: which hosts were examined for antivirus and endpoint
    #: detection, and what the techniques ADscan ran did where a product was
    #: confirmed active. Stored as the shared SSOT's own render view rather
    #: than a LITE-side dataclass, so the free report cannot word the same
    #: observation differently from the paid one. Empty dict (and the section
    #: omitted) when no host was examined. Carries COUNTS and no coverage rate
    #: on purpose: ADscan examines the hosts it touches, not the estate.
    #: SSOT: :mod:`adscan_core.reporting.endpoint_defense`.
    endpoint_defense: dict[str, Any] = field(default_factory=dict)
    #: The headline exposure figure, LABELLED distinctly from the posture score:
    #: the share of accounts with a validated path to Tier 0 — ADscan's thesis as
    #: a number. Read from the shared
    #: :class:`~adscan_internal.services.exposure_score_service.DomainUserReach`
    #: SSOT, and drawn from the SAME branch the verdict prose leads with, so the
    #: card and the sentence can never quote different numbers: the ordinary
    #: (non-Tier-0) share when the engine's Tier split reconciles, otherwise the
    #: directory-wide share. ``exposure_reach_label`` / ``exposure_reach_sub``
    #: carry the matching wording so a reader knows which population it counts;
    #: ``exposure_reach_available`` is ``False`` only when there is no reach to
    #: state at all (no KPI block, or nothing reaches Tier 0), and the figure is
    #: then omitted rather than printed as an unbacked zero.
    exposure_reach_pct: float = 0.0
    exposure_reach_available: bool = False
    #: The figure's key line, e.g. "Ordinary accounts exposed" (Tier split
    #: reconciled) or "Domain accounts exposed" (directory-wide fallback).
    exposure_reach_label: str = ""
    #: The figure's sub-line, e.g. "have a validated path to Tier 0 · higher is
    #: worse". Always ends with the direction cue so the card can never read as
    #: the opposite-polarity posture score beside it.
    exposure_reach_sub: str = ""
    #: The exposure figures rest on an assessment the operator cut short (the
    #: shared reader :mod:`adscan_core.reporting.exposure_partial`, the same one
    #: the paid report calls). The figures are then stated as partial, with the
    #: engine's sentence, and are not comparable with a complete scan.
    exposure_partial: bool = False
    exposure_partial_statement: str = ""
    #: How long this engagement took to reach proven domain compromise, resolved
    #: through the tier-shared SSOT
    #: :func:`adscan_core.reporting.time_to_compromise.time_to_compromise_from_summary`
    #: so the free report and the paid kit state one duration in one wording. It
    #: carries the whole card: the numeral, the labels, the forwardable sentence
    #: and the one qualifier. ``None`` on any run that did not reach compromise,
    #: and the callout is then OMITTED entirely rather than printing a zero or a
    #: dash, which would read as an instantaneous compromise.
    time_to_compromise: Optional[TimeToCompromise] = None
    #: Every time-to-compromise figure, one per proven starting position, the
    #: no-account route first (``time_to_compromise_figures``). The lead one is
    #: :attr:`time_to_compromise`.
    time_to_compromise_figures: list[TimeToCompromise] = field(default_factory=list)
    #: How long the WHOLE assessment ran, resolved through the same tier-shared
    #: SSOT
    #: (:func:`adscan_core.reporting.time_to_compromise.assessment_duration_from_summary`).
    #: A different question from the figure above and therefore a different slot:
    #: it belongs to scope and method, because what a reader needs it for is
    #: deciding whether recurring validation fits a change window. It renders on
    #: a run that compromised nothing as readily as on one that took the domain,
    #: and its label says "assessment duration" where the other says "time to
    #: domain compromise", so the two can never be read as one number.
    assessment_duration: Optional[AssessmentDuration] = None
    #: "Most Exposed Accounts" (IA v2) — the transpose of the affected-user data:
    #: which accounts the most compromise paths can REACH. The render model from
    #: the import-safe SSOT
    #: :func:`adscan_core.reporting.user_exposure_ranking.build_user_exposure_ranking`
    #: (``{top_users, buckets, total_exposed_users, max_reachable}``), consumed
    #: verbatim — reachable ("can reach") and proven ("validated") kept separate,
    #: scale-safe (top-N named, long tail collapsed). ``None`` when no path carries
    #: an affected-user list (an older snapshot), and the sub-block is then omitted.
    user_exposure: Optional[dict[str, Any]] = None
    #: The compact Tier 0/1/2 legend (CLAUDE.md § Nomenclature Standard makes it
    #: mandatory). From the shared SSOT
    #: :func:`~adscan_internal.services.compromise_class.tier_glossary`, so every
    #: surface defines the tiers identically.
    tier_glossary: tuple[TierGlossaryRow, ...] = ()
    #: The published method behind the severity this report counts by, from the
    #: shared SSOT :func:`adscan_core.reporting.severity_methodology.severity_methodology_view`.
    #: This document's counts group findings by the CONTEXTUAL rating (what the
    #: technique is worth once this directory's own conditions are read), the same
    #: band the paid report and the platform count on, so the method has to be
    #: stated here too: publishing a number without the method it came from is
    #: exactly the objection the no-CVSS decision exists to avoid. Consumed
    #: verbatim, never re-authored, so the free and paid documents define the
    #: grade identically.
    severity_methodology: Optional[dict[str, Any]] = None
    pro_url: str = _PRO_URL
    repo_url: str = _LITE_REPO_URL
    #: The Enterprise-demo door for the report's primary upsell, resolved through
    #: the role+OS CTA-lane SSOT (:func:`~adscan_core.operator_role.resolve_cta_lane`).
    #: This document proved compromise on the reader's OWN directory, so the reader
    #: is plausibly the org's security owner (a CISO/sysadmin) who belongs in the
    #: Enterprise lane, not the pentester ``/pro`` lane. Both doors are always
    #: surfaced; ``cta_lane_enterprise`` decides which one LEADS.
    enterprise_url: str = _ENTERPRISE_URL
    #: True when the resolved CTA lane is ENTERPRISE (buyer role, or an unknown role
    #: on a Windows host — a sysadmin on their own domain-joined box). The colophon
    #: then LEADS with the Enterprise platform and mentions the PRO CLI kit second;
    #: otherwise it leads with the PRO client kit and mentions Enterprise second.
    cta_lane_enterprise: bool = False
    #: The resolved CTA lane's value (``"pro"``, ``"enterprise"``, ``"partner"``
    #: or ``"learn"``). Selects which close the colophon renders; the partner
    #: close points at ``partner_url`` and the learning close at ``learn_url``
    #: with no sales ask.
    cta_lane: str = "pro"
    partner_url: str = _PARTNER_URL
    learn_url: str = _LEARN_URL
    #: The key printed once, under the first route diagram: every shape and
    #: line style any drawn route uses, so it decodes the later routes too.
    #: Empty when no route was drawn.
    path_diagram_legend: tuple[Any, ...] = ()
    #: The attack-path overview block (``services.attack_path_overview``):
    #: starts, the ranked fixes they pass through, the Tier 0 objects reached,
    #: with route counts. ``None`` when there is no route.
    attack_path_overview: Optional[dict[str, Any]] = field(default=None, compare=False)
    #: The overview drawn (inline SVG) and its key, filled by
    #: :func:`attach_route_diagrams`. Empty when it could not be drawn here.
    attack_path_overview_svg: str = ""
    attack_path_overview_legend: tuple[Any, ...] = ()


# --- Pure builders ----------------------------------------------------------


def _severity_method_label(method: object) -> str:
    """The grading method in words for the free report (review item B7)."""
    from adscan_core.severity_model.words import method_label  # noqa: PLC0415

    return method_label(method)


def _severity_reach_line(reach: object) -> str:
    """The "n of N standard accounts" line for the free report (review item B4)."""
    from adscan_core.severity_model.words import reach_sentence  # noqa: PLC0415

    return reach_sentence(dict(reach) if isinstance(reach, dict) else None)


def _finding_mitre(key: str) -> tuple[dict[str, str], ...]:
    """Return the ATT&CK technique cells for a finding key (LITE slice)."""
    meta = VULN_CATALOG_META.get(str(key)) or {}
    mitre = meta.get("mitre")
    if not isinstance(mitre, list):
        return ()
    cells: list[dict[str, str]] = []
    for item in mitre:
        if not isinstance(item, dict):
            continue
        tid = str(item.get("id") or "").strip()
        name = str(item.get("name") or "").strip()
        if tid:
            cells.append({"id": tid, "name": name})
    return tuple(cells)


#: How many affected assets a finding row lists inline. A posture finding can
#: cover every host in the estate; the row states the first few and then says
#: how many more there are, so the document keeps its shape.
_INLINE_ASSET_CAP = 6


def _finding_asset_entities(finding: Any) -> list[dict[str, Any]]:
    """Return the structured affected-asset entities stamped on one finding."""
    if not isinstance(finding, dict):
        return []
    details = finding.get("details")
    if not isinstance(details, dict):
        return []
    entities = details.get(SERIALIZED_KEY)
    if not isinstance(entities, list):
        return []
    return [entity for entity in entities if isinstance(entity, dict)]


def _entity_label(entity: dict[str, Any]) -> str:
    """Return the reader-facing label for one entity, or ``""`` when unnamed.

    The structured affected-asset entities carry the RAW directory label in
    ``display`` / ``identifier`` — a collector that shouts an account or computer
    (``SMATIKVISION$``) would otherwise print it that way beside a correctly
    lower-cased ``appsrv2$`` on the same finding. Route a principal / machine
    through the prose humanization SSOT (the SAME seam the flat affected-assets
    list uses) so a shouting user/computer reads lower-case and a localized
    built-in group keeps its OWN directory language (never translated). A
    template / CA / share / artifact keeps its exact CN casing — a remediation
    command references it verbatim, so single-token CNs are preserved.
    """
    raw = (
        str(entity.get("display") or "").strip()
        or str(entity.get("identifier") or "").strip()
    )
    if not raw:
        return ""
    etype = str(entity.get("type") or "").strip().lower()
    if etype in ("user", "group", "computer"):
        return humanize_principal_for_prose(label=raw, kind=etype)
    if etype in ("host", TYPE_DOMAIN):
        return format_graph_node_label(raw, "")
    return raw


def finding_asset_state(finding: Any) -> tuple[bool, bool]:
    """Return ``(has_affected_assets, has_locator)`` for one finding record.

    Both answers come from the structured affected-asset entities the engine
    stamped onto the finding's ``details``; nothing is resolved or recomputed
    here.

    * ``has_affected_assets`` — the finding carries at least one entity at all.
      This is the denominator that keeps the second figure readable: zero here
      means the run never stamped assets, which is a different fact from a
      finding that names only its domain.
    * ``has_locator`` — at least one entity is something an administrator can
      act on: an account, a host, a share, a certificate template, a CA, an
      artifact. The bare domain object does not count, because it is the
      fallback every scope emits when no concrete asset resolved.
    """
    has_assets = False
    for entity in _finding_asset_entities(finding):
        if not _entity_label(entity):
            continue
        has_assets = True
        if str(entity.get("type") or "").strip().lower() != TYPE_DOMAIN:
            return (True, True)
    return (has_assets, False)


#: CRACKED roasting accounts lead, then attempted, then merely exposed.
_CRACK_LABEL_SORT_RANK: dict[str, int] = {"cracked": 0, "attempted": 1, "exposed": 2}


def _entity_tier_badge(entity: dict[str, Any]) -> str:
    """Return the compact privilege-tier badge (``Tier 0``) for an entity, or ``""``.

    Reads the stamped ``tier_label`` (``Tier 0: Domain Control``) and keeps only
    the leading tier token, so the row shows ``Tier 0`` beside the object. Empty
    for an unstamped entity, so a legacy finding renders no badge.
    """
    text = str(entity.get("tier_label") or "").strip()
    if not text:
        return ""
    return text.split(":", 1)[0].strip()


#: Affected-asset role labels the free report leaves out: the broadcasting
#: hosts of the poisoning finding are the paid register's (decided 2026-11-20).
_PAID_ONLY_ASSET_ROLES = frozenset({"broadcasting-host"})


def _without_paid_only_assets(finding: Any) -> Any:
    """``finding`` with the paid-only affected assets removed from its entities."""
    if not isinstance(finding, dict):
        return finding
    details = finding.get("details")
    entities = details.get(SERIALIZED_KEY) if isinstance(details, dict) else None
    if not isinstance(entities, list):
        return finding
    kept = [
        e
        for e in entities
        if not (isinstance(e, dict) and str(e.get("role_label") or "") in _PAID_ONLY_ASSET_ROLES)
    ]
    if len(kept) == len(entities):
        return finding
    return {**finding, "details": {**details, SERIALIZED_KEY: kept}}


def _finding_asset_labels(finding: Any) -> tuple[tuple[AssetLabel, ...], int]:
    """Return the capped asset labels for a finding row plus the overflow count.

    A PAIRING finding (HasSession, ForceChangePassword, shadow-creds, LAPS, gMSA,
    RBCD, NTLMv1-relay) renders its per-edge pairs as a pair
    (``logged-on-user signed in to host (IP)``) via the shared affected-assets SSOT, so the
    reader sees who-can-do-what-to-whom rather than two unrelated flat lists.

    Otherwise, locators come first — an account, host, share, certificate template
    or file is what the reader acts on, while the bare domain object is the
    fallback the resolver emits when nothing concrete was found, and it is worth
    showing only when it is all there is. Every label carries its privilege-tier
    badge and finding-specific role.
    """
    key = str(finding.get("key") or "") if isinstance(finding, dict) else ""
    details = finding.get("details") if isinstance(finding, dict) else None
    if key and rule_for(key).representation is Representation.PAIRING:
        pair_rows = build_affected_assets_pair_rows(key, details or {})
        if pair_rows:
            shown = tuple(
                AssetLabel(
                    text=row.text,
                    tier=row.tier_badge or "",
                    tier_basis=row.tier_basis or "",
                    tier_confidence=row.tier_confidence or "",
                    role=role_label_display(row.role_label),
                    metric=row.metric or "",
                    pair_endpoints=tuple(
                        {
                            "text": ep.text,
                            "tier": ep.tier_badge or "",
                            "tier_basis": ep.tier_basis or "",
                            "tier_confidence": ep.tier_confidence or "",
                        }
                        for ep in row.pair_endpoints
                    ),
                    pair_connector=row.pair_connector or "",
                )
                for row in pair_rows[:_INLINE_ASSET_CAP]
            )
            return shown, max(0, len(pair_rows) - len(shown))

    # Attack-step findings: the SAME role-grouped rows the PDF report prints
    # (who can exploit it / what it exposes / where the weakness lives), capped
    # per group so a long exposed list never hides who can exploit it.
    if key:
        role_rows = build_affected_assets_role_rows(key, details or {})
        if role_rows:
            shown_rows: list[AssetLabel] = []
            per_group: dict[str, int] = {}
            for row in role_rows:
                group = row.role_group or ""
                if per_group.get(group, 0) >= _INLINE_ASSET_CAP:
                    continue
                per_group[group] = per_group.get(group, 0) + 1
                shown_rows.append(
                    AssetLabel(
                        text=row.text,
                        tier=row.tier_badge or "",
                        tier_basis=row.tier_basis or "",
                        tier_confidence=row.tier_confidence or "",
                        role=role_label_display(row.role_label),
                        metric=row.metric or "",
                        crack_status=row.crack_status or "",
                        secret_status=row.secret_status or "",
                        crack_label=asset_status_display(row.crack_status),
                        secret_label=asset_status_display(row.secret_status),
                        scope_note=row.scope_note or "",
                        role_group=group,
                        role_group_label=row.role_group_label or "",
                    )
                )
            return tuple(shown_rows), max(0, len(role_rows) - len(shown_rows))

    locators: list[AssetLabel] = []
    fallback: list[AssetLabel] = []
    for entity in _finding_asset_entities(finding):
        label = _entity_label(entity)
        if not label:
            continue
        row = AssetLabel(
            text=label,
            tier=_entity_tier_badge(entity),
            tier_basis=stored_entity_tier_basis(entity),
            tier_confidence=str(entity.get("tier_confidence") or "").strip(),
            role=role_label_display(entity.get("role_label")),
            metric=stored_entity_metric(entity),
            crack_status=str(entity.get("crack_status") or "").strip(),
            secret_status=str(entity.get("secret_status") or "").strip(),
            crack_label=asset_status_display(entity.get("crack_status")),
            secret_label=asset_status_display(entity.get("secret_status")),
            adcs_label=stored_entity_adcs_label(entity),
        )
        bucket = (
            fallback
            if str(entity.get("type") or "").strip().lower() == TYPE_DOMAIN
            else locators
        )
        if label not in [existing.text for existing in bucket]:
            bucket.append(row)
    ordered = locators or fallback
    # CRACKED roasting accounts lead so the proven credential recovery is first;
    # a no-op for any finding whose labels carry no crack status (stable sort).
    if any(item.crack_status for item in ordered):
        ordered.sort(
            key=lambda item: _CRACK_LABEL_SORT_RANK.get(
                item.crack_status.strip().lower(), 3
            )
        )
    shown = tuple(ordered[:_INLINE_ASSET_CAP])
    return shown, max(0, len(ordered) - len(shown))


def reportable_finding_keys(domains: Any) -> list[str]:
    """Return one catalog key per finding the report counts, in report order.

    The key is what joins a finding to the attack-graph relations it can appear
    as. A finding with no key still contributes an entry (an empty string), so
    the list length always equals the document's finding count.
    """
    return [
        str(finding.get("key") or "")
        for _domain, finding in iter_reportable_findings(domains)
    ]


def reportable_finding_severity_counts(domains: Any) -> dict[str, int]:
    """Return the report's finding count per severity band.

    The exact figures the document's severity strip prints, derived by the same
    function that builds the document (:func:`_collect_findings`), so a consumer
    that quotes them (the run summary) cannot count differently.
    """
    if not isinstance(domains, dict):
        return {sev: 0 for sev in _SEVERITY_ORDER}
    return dict(_collect_findings(domains, multi_domain=len(domains) > 1)[1])


@functools.lru_cache(maxsize=1)
def _relations_by_finding_key() -> dict[str, tuple[str, ...]]:
    """``{finding key: (technique relations, ...)}`` from the catalog."""
    out: dict[str, list[str]] = {}
    for relation, key in sorted(get_exploitation_relation_vuln_keys().items()):
        out.setdefault(str(key).strip().lower(), []).append(relation)
    return {key: tuple(relations) for key, relations in out.items()}


#: The step whose remediation fixes a control right over an object of this
#: kind, whatever the right. A write over a Group Policy object is abused only
#: through the policy (an Immediate Scheduled Task on every computer it applies
#: to), so its fix is the Group Policy one (take the edit rights away, or keep
#: the policy off the computers it should not reach), never the account-takeover
#: fix the same right carries over a user. Keyed by the lower-cased kind of the
#: controlled object (``remediation_option_scope.finding_target_kinds``).
_FIX_RELATION_BY_TARGET_KIND: dict[str, str] = {"gpo": "gpoimmediatetask"}


def _instance_relations(finding: Mapping[str, Any] | None) -> tuple[str, ...]:
    """The relations of the finding's OWN instances, in the order it lists them.

    Read from the finding's attack-graph edges (the instances the finding sync
    kept), so the fix line describes the right the client actually has to
    remove, not the first technique that maps to the same finding key.
    """
    if not isinstance(finding, Mapping):
        return ()
    out: list[str] = []
    for scope in (finding, finding.get("details")):
        if not isinstance(scope, Mapping):
            continue
        edges = scope.get("attack_graph_edges")
        if not isinstance(edges, list):
            continue
        for edge in edges:
            relation = str((edge or {}).get("relation") or "").strip().lower() if isinstance(edge, Mapping) else ""
            if relation and relation not in out:
                out.append(relation)
    return tuple(out)


def finding_fix_line(key: str, finding: Mapping[str, Any] | None = None) -> str:
    """The one action that fixes a finding, or ``""`` when the catalog has none.

    Read from the attack-step catalog (LITE-safe) in the report language: the
    technique whose finding this is carries a one-line remediation effort, which
    is the change to make. It states what to change and never how many attack
    paths that closes.

    With the finding record, the line is the one of ITS instances: when every
    object the finding controls is of a kind with its own fix (a Group Policy
    object), that fix; otherwise the fix of the right its first instance holds.
    The catalog's techniques for the key are the fallback, for a finding that
    records no instance.
    """
    from adscan_core.reporting.remediation_option_scope import (  # noqa: PLC0415
        finding_target_kinds,
    )

    token = str(key or "").strip().lower()
    relations: list[str] = []
    details = finding.get("details") if isinstance(finding, Mapping) else None
    kinds = finding_target_kinds(details) if isinstance(details, Mapping) else frozenset()
    kind_relations = {_FIX_RELATION_BY_TARGET_KIND.get(kind) for kind in kinds}
    if kinds and None not in kind_relations:
        relations.extend(sorted(r for r in kind_relations if r))
    relations.extend(_instance_relations(finding))
    relations.extend(_relations_by_finding_key().get(token) or ((token,) if token else ()))
    for relation in dict.fromkeys(relations):
        try:
            entry = get_attack_step_entry(relation)
            # The catalog is English; the report reads it in its own language.
            entry = localized_step_entry(entry) if entry is not None else None
        except Exception:  # noqa: BLE001 - a missing line never blocks the report
            entry = None
        if entry is None:
            continue
        try:
            entry = localized_step_entry(entry)
        except Exception:  # noqa: BLE001 - an untranslated line stays in English
            pass
        effort = str(getattr(entry, "remediation_effort", "") or "").strip()
        if effort:
            return effort
    return ""


def _collect_findings(
    domains: dict[str, Any], *, multi_domain: bool
) -> tuple[list[FindingRow], dict[str, int], FindingAssetCoverage]:
    """Flatten findings across domains into rows, severity counts and coverage.

    Reads ONLY the LITE-safe fields (key, title, severity, category). The rich
    ``knowledge`` object and ``cvss_base`` are deliberately never read, so a
    PRO-produced JSON renders exactly like a LITE one.

    Which records qualify is decided by :func:`iter_reportable_findings`, which
    applies two shared gates owned by ``adscan_core.reporting``: alias-family
    duplicates collapse to one entry, so a weakness two producers observed is
    listed once at one severity; and :func:`is_reportable_finding` drops legacy
    metric residue — counters such as
    ``smb_samr_descriptions_credentials_count`` that older builds wrote into
    ``findings[]`` before the recorder routed metrics to control evidence. The
    paid report has always applied that gate; applying it here is what stops the
    free report from listing a coverage counter as a medium finding.

    Counts on the band the scan AUTHORED (``reported_finding_severity``): the
    contextual rating, which is what the paid report and the platform count on
    too, degrading to the recorded baseline for an artifact that carries no
    rating. The method behind it is published in this report's own severity
    annex, because a count whose method is not stated is the figure a reader
    stops trusting.
    """
    counts: dict[str, int] = {sev: 0 for sev in _SEVERITY_ORDER}
    rows: list[FindingRow] = []
    with_assets = 0
    with_locator = 0
    for domain_name, finding in iter_reportable_findings(domains):
        severity = reported_finding_severity(finding)
        # The title in the report language, from the catalog SSOT. The title
        # stored in the artifact was worded by the scan, in English, and a
        # translated report that printed it would show English finding names
        # beside translated prose. An unknown key keeps the stored title.
        key = str(finding.get("key") or "")
        title = vuln_title(key) or str(finding.get("title") or "").strip()
        # The category comes from the same catalog SSOT, for the same reason the
        # title does: the artifact's value was worded by the scan in English,
        # and the paid report reads the translated catalog, so printing the
        # stored value here showed the two tiers different categories for one
        # scan. A key the catalog does not carry keeps the stored value, which
        # is all there is to show.
        category = vuln_category(key) or str(finding.get("category") or "General").strip()
        if severity in counts:
            counts[severity] += 1
        has_assets, has_locator = finding_asset_state(finding)
        with_assets += int(has_assets)
        with_locator += int(has_locator)
        # A roasted account's badge, refined from the domain's credential
        # testing block exactly as the paid report and the platform do.
        _entry = domains.get(domain_name) if isinstance(domains, Mapping) else None
        finding = apply_credential_outcomes(
            finding,
            _entry.get(CREDENTIAL_TESTING_KEY) if isinstance(_entry, Mapping) else None,
            key,
        )
        assets, assets_overflow = _finding_asset_labels(_without_paid_only_assets(finding))
        # The evidence behind the band, READ from the rating the scan authored
        # and never recomputed here. This report's own severity annex promises
        # the card carries the baseline beside the grade it is counted at, and
        # until now the card carried neither: no score appeared anywhere in the
        # document and the word "baseline" appeared once, in the unkept promise.
        # The baseline pair is carried only when the context RAISED the rating,
        # which is the one case a reader has something to reconcile.
        rating = authored_adscan_rating(finding)
        baseline_band = ""
        baseline_score: Optional[float] = None
        if rating is not None and rating.elevated:
            baseline_band = recorded_baseline_severity(finding)
            baseline_score = rating.baseline
        _variant = (
            finding_variant_view(finding.get("details"))
            if key == CONSTRAINED_DELEGATION_VULN_KEY
            else None
        )
        rows.append(
            FindingRow(
                title=title,
                severity=severity if severity in counts else "low",
                category=category,
                mitre=_finding_mitre(key),
                domain=domain_name if multi_domain else "",
                assets=assets,
                assets_overflow=assets_overflow,
                score=rating.score if rating is not None else None,
                baseline_severity=baseline_band,
                baseline_score=baseline_score,
                severity_vector=str(finding.get("adscan_severity_vector") or ""),
                severity_method=_severity_method_label(finding.get("adscan_severity_method")),
                severity_reach=_severity_reach_line(finding.get("adscan_severity_reach")),
                once_confirmed=once_confirmed_line(
                    key, severity, finding.get(SEVERITY_ONCE_CONFIRMED_FIELD)
                ),
                files=tuple(file_evidence_view(finding.get("details"))),
                files_omitted_line=file_evidence_omitted_line(finding.get("details")),
                files_method_line=file_evidence_method_line(finding.get("details")),
                delegation_variant_heading=(_variant or {}).get("heading", ""),
                delegation_variant_label=(_variant or {}).get("label", ""),
                poisoning_outcome=(
                    poisoning_outcome_line(_entry.get(POISONING_COVERAGE_KEY))
                    if key == POISONING_FINDING_KEY and isinstance(_entry, Mapping)
                    else ""
                ),
                fix=finding_fix_line(key, finding),
            )
        )
    rows.sort(
        key=lambda r: (
            _SEVERITY_ORDER.index(r.severity) if r.severity in _SEVERITY_ORDER else 99,
            r.title.lower(),
        )
    )
    coverage = FindingAssetCoverage(
        total=len(rows),
        with_affected_assets=with_assets,
        with_locator=with_locator,
    )
    return rows, counts, coverage


def _humanize_relation(relation: str) -> str:
    """Split a PascalCase relation into a readable label as a last resort."""
    if not relation:
        return _("Attack step")
    out: list[str] = []
    for i, ch in enumerate(relation):
        if ch.isupper() and i > 0 and not relation[i - 1].isupper():
            out.append(" ")
        out.append(ch)
    return "".join(out).strip()


def _technique_phrase(relation: str) -> str:
    """Return the plain-language name of a technique, no edge token attached.

    The shared SSOT :func:`format_business_relation_label` renders
    ``"Replicate Directory Secrets (DCSync)"``: the phrase for the executive,
    the token for the engineer. In this document the token is dropped from the
    step headline and the path spine — both are read as running text, where a
    parenthetical on every line is noise — and the technical detail lives in
    the sentence underneath. When the SSOT has no business phrase for an edge,
    the technical label IS the answer and comes through unchanged.
    """
    label = format_business_relation_label(str(relation or "")).strip()
    if label.endswith(")") and "(" in label:
        return label[: label.rindex("(")].strip()
    return label


def _step_endpoints(step: dict[str, Any]) -> tuple[str, str]:
    """Return the ``(source, target)`` principals a step runs between.

    Reads the persisted step shape directly (``details.from`` / ``details.to``
    / ``details.display_to``, with the flat step keys as a fallback) and returns
    empty strings when a side is genuinely unknown — unlike the catalog's
    placeholder resolver, which substitutes a generic phrase. The caller needs
    to know the difference: a clause naming "the target object" is noise, so it
    is better left out.
    """
    details = step.get("details") if isinstance(step.get("details"), dict) else {}

    def _pick(*keys: str) -> str:
        for key in keys:
            value = details.get(key) if isinstance(details, dict) else None
            if isinstance(value, str) and value.strip():
                return value.strip()
        for key in keys:
            value = step.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""

    # Both endpoints are stored RAW (the ``from`` / ``source`` side has no display
    # variant, so it is always the shouting collector label). Humanize ON EMIT
    # through the shared prose SSOT so this client deliverable never shouts a
    # principal (``SVC_TGS@ACTIVE.HTB`` -> ``svc_tgs``, ``BACKUP OPERATORS`` ->
    # ``Backup Operators``), matching the rest of the report. ``from_kind`` /
    # ``to_kind`` are passed when the step carries them so a shouting GROUP reads
    # as words rather than lower case.
    source = _pick("from", "source")
    target = _pick("display_to", "to", "target")
    source_kind = _pick("from_kind", "source_kind")
    target_kind = _pick("to_kind", "target_kind")
    return (
        humanize_principal_for_prose(label=source, kind=source_kind) if source else "",
        humanize_principal_for_prose(label=target, kind=target_kind) if target else "",
    )


def _step_affected_object(step: dict[str, Any]) -> str:
    """Name the concrete object a step abuses, when the data carries one.

    Today that is the ADCS surface, which is exactly where the placeholder
    narratives live: a certificate template for the template-level escalations,
    the issuing authority for the CA-level ones. Both come from the shared
    extractors in ``adcs_path_display`` (the abused object is recorded under
    ``vulnerable_resources`` / ``template_used_for_run``, never as a flat
    ``details.template``).
    """
    details = step.get("details") if isinstance(step.get("details"), dict) else {}
    if not isinstance(details, dict):
        return ""
    templates = extract_adcs_template_names(details)
    if templates:
        # Each template with its authority and instance state (proven, same
        # configuration, not verified), from the one reader of AD CS instances.
        from adscan_core.reporting.adcs_step_instances import (  # noqa: PLC0415
            finding_step_instances,
            marked_template_names,
        )

        marked = marked_template_names(
            finding_step_instances({**details, "status": details.get("status") or step.get("status") or ""})
        )
        return trn(
            "certificate template {names}",
            "certificate templates {names}",
            len(templates),
            names=", ".join(marked or templates),
        )
    authorities = extract_adcs_authority_names(details)
    if authorities:
        return trn(
            "certificate authority {names}",
            "certificate authorities {names}",
            len(authorities),
            names=", ".join(authorities),
        )
    return ""


def _with_source_verification(narrative: str, step: dict[str, Any]) -> str:
    """Append the share-credential source verification level, when the step has one.

    A share-file-credential step (GPP password/autologon, or a password recovered
    from a share or file) carries a verification tag recording how the read that
    exposed the secret was established. The client sentence for that level comes
    from the shared SSOT, so the level reads identically in the report and the web
    platform. A step with no tag (or an out-of-scope relation) is returned
    unchanged: no label is fabricated.
    """
    label = source_verification_label_for_step(step)
    if label:
        narrative = label if not narrative else join_sentences((narrative.rstrip(), label))
    # The SO-WHAT for a CISO: this step needed NO credential (proven over a null
    # session). Gated to the proven attribute only; absent => unchanged.
    if step_is_unauthenticated_reachable(step):
        # The SO-WHAT of the step's own origin (a share read, a capture on the
        # segment, network access alone), from the same view the PRO report reads.
        so_what = unauthenticated_reach_view(reached_via=step_reached_via(step))["so_what"]
        badge = f"{gettext(UNAUTHENTICATED_REACH_BADGE)}. {so_what}"
        narrative = badge if not narrative else join_sentences((narrative.rstrip(), badge))
    return narrative


def _step_narrative(step: dict[str, Any]) -> str:
    """Resolve a client-safe step narrative, with the source verification level.

    Thin wrapper over :func:`_step_narrative_base` that appends the share-credential
    source verification sentence (from the shared SSOT) when the step carries one,
    so every LITE narrative fallback path inherits the label uniformly.
    """
    return _with_gpo_reach_pro_line(
        _with_source_verification(_step_narrative_base(step), step), step
    )


def _with_gpo_reach_pro_line(narrative: str, step: dict[str, Any]) -> str:
    """Name what the paid report adds on a writable-GPO step (the LITE/PRO split).

    The free report states the GPO's reach by its counts (the step narrative
    already carries them); the list of computers is the paid report's detail,
    so the step closes with the one line that says so.
    """
    relation = str(step.get("action") or step.get("relation") or "").strip().lower()
    if relation != GPO_REACH_RELATION or reach_view_from_details(step.get("details")) is None:
        return narrative
    line = _(
        "The PRO report lists each computer the policy applies to, with the commands to fix "
        "and verify."
    )
    return join_sentences((narrative.rstrip(), line)) if narrative else line


def _step_narrative_base(step: dict[str, Any]) -> str:
    """Resolve a client-safe narrative for one step, LITE fallbacks in order.

    1. short catalog narrative template, 2. full catalog narrative template,
    3. the catalog entry's ``description``, augmented with the object the step
    abuses and the principals it runs between, 4. a humanised relation label.
    The PRO-only prose paths inside the catalog are lazy + best-effort, so this
    never requires PRO.

    Level 3 is where the placeholder lines came from. A catalog description like
    "ADCS ESC2 privilege escalation path" is true and names nothing; the step's
    own data knows which template and which principals, so the sentence is
    completed from the data rather than left as a label. No technique semantics
    are authored here — that stays in the catalog SSOT.
    """
    relation = str(step.get("action") or step.get("relation") or "").strip()
    text = render_step_narrative(step, short=True) or render_step_narrative(step)
    if text:
        return text.strip()

    entry = get_attack_step_entry(relation)
    entry = localized_step_entry(entry) if entry is not None else None
    description = (
        str(entry.description).strip()
        if entry is not None and entry.description
        else ""
    )
    # A description that opens with the edge token ("ADCS ESC8 privilege
    # escalation path") only restates the technique headline this step already
    # carries. Printing both is a line that says the same thing twice; the
    # objects resolved below are what the reader does not already have.
    technical = format_relation_label(relation).strip().lower()
    if technical and description.lower().startswith(technical):
        description = ""

    affected = _step_affected_object(step)
    source, target = _step_endpoints(step)
    known = f"{description} {affected}".lower()
    endpoints = ""
    if (
        source
        and target
        and source.lower() not in known
        and target.lower() not in known
    ):
        endpoints = f"from {source} to {target}"

    if description:
        clauses = [c for c in (f"on {affected}" if affected else "", endpoints) if c]
        body = description.rstrip(".")
        return f"{body}, {', '.join(clauses)}." if clauses else f"{body}."
    if affected:
        tail = f", {endpoints}" if endpoints else ""
        return f"Targets {affected}{tail}."
    if endpoints:
        return f"Runs {endpoints}."
    return f"{_humanize_relation(relation)}."


def _step_status_reason(step: dict[str, Any], relation: str) -> str:
    """The client sentence for an attempted step, "" for any other status."""
    details = step.get("details")
    details = details if isinstance(details, dict) else {}
    view = details.get("status_reason_view")
    if not isinstance(view, dict):
        view = step_status_reason_view(step.get("status"), details, relation=relation)
    if not isinstance(view, dict) or not view.get("has_reason"):
        return ""
    if not is_attempted_step_status(step.get("status"), details):
        return ""
    return str(view.get("client_note") or "")


def _build_path_steps(
    steps: list[dict[str, Any]],
) -> tuple[list[PathStepRow], int, list[str]]:
    """Narrate an attack path's steps (skipping pure context edges).

    Returns ``(rows, extra, techniques)``. ``techniques`` is the distinct
    technique spine in path order, used to tell otherwise-identical paths apart
    in their headers.
    """
    rows: list[PathStepRow] = []
    techniques: list[str] = []
    order = 0
    for step in steps:
        if not isinstance(step, dict):
            continue
        relation = str(step.get("action") or step.get("relation") or "").strip()
        if relation.lower() in _CONTEXT_RELATIONS:
            continue
        order += 1
        label, tone = status_presentation(step.get("status"))
        # The step headline carries the full SSOT label — business phrase plus
        # the canonical edge token in parentheses, which is the one place in
        # the document the technical reader gets it. The spine below the route
        # line takes the phrase alone: a parenthetical on every hop of a
        # running line is noise.
        phrase = _technique_phrase(relation)
        if phrase and phrase not in techniques:
            techniques.append(phrase)
        _variant = step_variant_view(relation, step.get("details"))
        rows.append(
            PathStepRow(
                order=order,
                technique=format_business_relation_label(relation).strip(),
                narrative=_step_narrative(step),
                status_label=label,
                status_tone=tone,
                not_executed_label=step_reason_chip(step.get("details")),
                status_reason=_step_status_reason(step, relation),
                credential_phrases=tuple(
                    phrase
                    for phrase in credential_step_phrases(step.get("details")).values()
                    if phrase
                ),
                delegation_variant_heading=(_variant or {}).get("heading", ""),
                delegation_variant_label=(_variant or {}).get("label", ""),
                capture_line=lite_step_line(relation),
            )
        )
    extra = 0
    if len(rows) > MAX_RENDERED_STEPS:
        extra = len(rows) - MAX_RENDERED_STEPS
        rows = rows[:MAX_RENDERED_STEPS]
    return rows, extra, techniques


def _reach_label_short(compromise_class: str) -> str:
    """Return the SHORT compromise-reach label from the SSOT.

    Short, not full, on purpose. The full form is the legend definition
    ("Path to full domain compromise, confirmed by configuration (control of a
    Tier 0 asset)") and this document renders no legend — see :class:`AttackPathRow`.
    """
    try:
        cls = CompromiseClass(str(compromise_class or "").strip().lower())
    except ValueError:
        cls = CompromiseClass.NONE
    return compromise_reach_label_short(cls)


def _build_path_rows(
    raw_paths: list[dict[str, Any]], *, multi_domain: bool
) -> tuple[list[AttackPathRow], int, int, int, int, tuple[int, int]]:
    """Order paths PROVEN-first (SSOT), fold same-story origins, build render rows.

    Returns ``(rows, total, proven, partial, rendered_routes, policy_extra)``.
    ``policy_extra`` is ``(printed, left_out)``: how many routes with a step the
    scan policy excluded were printed beyond the top slice
    (:data:`MAX_POLICY_CUT_EXTRA_PATHS`), and how many such routes the cap left
    out of the document. ``total`` /
    ``proven`` / ``partial`` are counted on the CANONICAL, UNFOLDED path set, so
    every count the headline / KPIs / omitted-count arithmetic reads stays
    byte-identical — only the RENDERED rows fold (guardrail #1). ``rendered_routes``
    is how many UNFOLDED routes the rendered rows stand for (the pre-fold count of
    the top-:data:`MAX_RENDERED_PATHS` slice), so the caller derives the omitted
    count from it exactly as before.

    The Axis-D origin fold (:func:`~adscan_internal.services.attack_graph_core.fold_origin_stories`,
    the SAME shared SSOT the PRO deliverable and the web CTEM render through) is
    applied to the rendered slice: N routes that reach the same terminal by the
    same chain from N different foothold principals collapse into ONE row carrying
    the origins, so a fan-out-heavy domain stops printing ~one near-identical row
    per foothold. It is a no-op on a domain with no origin fan-out. The ``proven``
    and ``partial`` tallies cover every path the document accounts for, not just
    the rendered rows — the tail is disclosed as an honest "N more" note rather
    than dropped, so the counts have to match it.
    """
    from adscan_core.reporting.cross_domain_reach import also_reaches_domains_line
    from adscan_core.reporting.route_step_actor import number_proving_paths
    from adscan_internal.services.attack_graph_core import fold_origin_stories
    from adscan_internal.services.report_attack_paths import (
        build_origin_footholds_summary,
    )

    ordered = order_paths_for_client_presentation(raw_paths)
    proven = 0
    partial = 0
    for p in ordered:
        if not isinstance(p, dict):
            continue
        status = str(p.get("status") or "").strip().lower()
        if status in _PROVEN_STATUSES:
            proven += 1
        elif status == "partial":
            partial += 1
    # The unfolded top-of-list slice the report renders. Its COUNT is the
    # canonical "routes shown" figure the omitted-count arithmetic reads
    # (``rendered_routes`` below), so it stays byte-identical to before; the FOLD
    # only changes how those routes are GROUPED into rendered rows, never the
    # counts. Folding the slice (not the whole listing) keeps the omitted count
    # byte-identical: the routes represented in the render are exactly the same
    # top slice as before, now shown as fewer, non-duplicated findings.
    rendered_slice = [p for p in ordered[:MAX_RENDERED_PATHS] if isinstance(p, dict)]
    # The routes a scan-policy exclusion kept from running are printed too, after
    # the top slice: they are what "each excluded step is marked as not
    # executed" refers to.
    policy_cut_tail = [
        p
        for p in ordered[MAX_RENDERED_PATHS:]
        if isinstance(p, dict) and record_has_policy_exclusion(p)
    ]
    policy_extra_routes = policy_cut_tail[:MAX_POLICY_CUT_EXTRA_PATHS]
    rendered_slice.extend(policy_extra_routes)
    rendered_routes = len(rendered_slice)
    folded_slice = [
        p for p in fold_origin_stories([dict(p) for p in rendered_slice]) if isinstance(p, dict)
    ]
    # A step this route reused from another route names the printed route that
    # proved it ("Proven on Path 06"), by this document's own numbering.
    number_proving_paths(
        [(position, path) for position, path in enumerate(folded_slice, 1)],
        number_of=lambda n: f"{n:02d}",
    )

    rows: list[AttackPathRow] = []
    for path in folded_slice:
        if not isinstance(path, dict):
            continue
        reach_short = _reach_label_short(str(path.get("compromise_class") or ""))
        status_label, status_tone = status_presentation(path.get("status"))
        steps = path.get("steps") if isinstance(path.get("steps"), list) else []
        step_rows, extra, techniques = _build_path_steps(steps)
        if not techniques:
            # A record with relations but no narrated steps still gets a spine:
            # the header has to tell this path apart from the eleven others
            # sharing its route line, and the relation list is the same data.
            techniques = _relation_techniques(path.get("relations"))
        nodes = path.get("nodes") if isinstance(path.get("nodes"), list) else []
        # The route endpoints are raw attack-graph node labels (a shouting UPN, a
        # machine account, a ``@WELLKNOWN`` sentinel, the SHOUTING domain node).
        # Humanize both through the node-label SSOT so the "reachable via" line
        # names a principal/host/domain the SAME client-facing way as the report
        # graph and the web CTEM (``fileserver$`` / ``Domain Admins`` / ``corp.example``),
        # never the raw collector label.
        path_domain = str(path.get("_domain") or "")
        source = format_graph_node_label(
            str(path.get("source") or (nodes[0] if nodes else "")), path_domain
        )
        target = format_graph_node_label(
            str(path.get("target") or (nodes[-1] if nodes else "")), path_domain
        )
        try:
            origin_route_count = int(path.get("origin_route_count") or 1)
        except (TypeError, ValueError):
            origin_route_count = 1
        # The humanized "Reachable from N footholds: …" line for a folded row
        # (empty for a single-origin route), through the shared Axis-D SSOT so the
        # origins render client-safe exactly as the PRO deliverable and web CTEM.
        origin_footholds_summary = (
            build_origin_footholds_summary(path, report_domain=path_domain) or ""
        )
        rows.append(
            AttackPathRow(
                index=len(rows) + 1,
                source=source,
                target=target,
                domain=str(path.get("_domain") or "") if multi_domain else "",
                reach_label_short=reach_short,
                status_label=status_label,
                status_tone=status_tone,
                length=int(path.get("length") or len(step_rows)),
                steps=tuple(step_rows),
                via=_format_via(techniques),
                extra_steps=extra,
                via_accounts_note=_format_via_accounts_note(path, path_domain),
                origin_route_count=origin_route_count,
                origin_footholds_summary=origin_footholds_summary,
                also_reaches_summary=also_reaches_domains_line(
                    path.get("also_reaches_domains")
                ),
                policy_unlock_line=policy_route_unlock_line(path.get("meta")),
                diagram_source=path,
            )
        )
    return (
        rows,
        len(ordered),
        proven,
        partial,
        rendered_routes,
        (len(policy_extra_routes), len(policy_cut_tail) - len(policy_extra_routes)),
    )


def _scan_policy_for_printed_paths(
    view: Mapping[str, Any], left_out: int, policy_cut_total: int
) -> Mapping[str, Any]:
    """The scan-policy view, its routes line worded for the paths this document prints.

    The shared line says each policy-cut route "is shown"; when the print cap
    left some out, it states how many the document prints instead.
    """
    if left_out <= 0 or not isinstance(view, Mapping) or not view.get("routes_line"):
        return view
    from adscan_core.reporting.scan_policy_copy import routes_line  # noqa: PLC0415

    if policy_cut_total <= 0:
        return view
    return {
        **view,
        "routes_line": routes_line(policy_cut_total, shown=max(0, policy_cut_total - left_out)),
    }


def _format_via_accounts_note(path: dict[str, Any], report_domain: str = "") -> str:
    """The sentence under a collapsed route: who stands behind it, with each outcome.

    The shared derivation the PRO report and the web CTEM print too
    (:func:`adscan_core.reporting.collapsed_route_members.collapsed_route_summary`):
    for a fold through several accounts or computers it names which one ADscan
    walked end to end and which it did not (for a password to recover: recovered,
    or not recovered), and it never lists a group as a member. ``""`` for a route
    that is not a fold.
    """
    try:
        return collapsed_route_summary(path, report_domain=str(report_domain or ""))
    except Exception:  # noqa: BLE001 - a sentence never breaks the render
        return ""


#: How many techniques the path spine names before it elides. Three is what
#: fits on one line at the header's size, and a fourth adds nothing to telling
#: two paths apart.
_MAX_VIA_TECHNIQUES = 3


def _relation_techniques(relations: Any) -> list[str]:
    """Distinct technique phrases from a path's ``relations`` list, in order."""
    if not isinstance(relations, list):
        return []
    out: list[str] = []
    for raw in relations:
        token = str(raw or "").strip()
        if not token or token.lower() in _CONTEXT_RELATIONS:
            continue
        phrase = _technique_phrase(token)
        if phrase and phrase not in out:
            out.append(phrase)
    return out


def _format_via(techniques: list[str]) -> str:
    """Compose the technique spine shown under a path's route line."""
    named = [t for t in techniques if t]
    if not named:
        return ""
    if len(named) <= _MAX_VIA_TECHNIQUES:
        return " → ".join(named)
    head = " → ".join(named[:_MAX_VIA_TECHNIQUES])
    remaining = len(named) - _MAX_VIA_TECHNIQUES
    return f"{head} → +{remaining} more"


def _count_score_inputs(
    counts: dict[str, int], raw_paths: list[dict[str, Any]]
) -> PostureInputs:
    """Translate finding counts + paths into :class:`PostureInputs`.

    The two path-derived inputs come from the SHARED SSOT
    (:func:`~adscan_internal.services.exposure_score_service.derive_posture_path_inputs`),
    the exact derivation the PRO report uses, so the same workspace yields the
    same score on both tiers. Never re-derive them here.
    """
    paths_to_da, tier0_exposed = derive_posture_path_inputs(raw_paths)
    return PostureInputs(
        critical_findings=counts.get("critical", 0),
        high_findings=counts.get("high", 0),
        medium_findings=counts.get("medium", 0),
        low_findings=counts.get("low", 0),
        paths_to_da=paths_to_da,
        tier0_exposed=tier0_exposed,
    )


#: How many choke points the ranking shows. The point of the table is that a
#: short list of fixes covers most of the exposure; a long one restates the
#: path list and loses the argument.
MAX_CHOKE_POINTS = 6


def build_choke_points(
    raw_paths: list[dict[str, Any]], *, limit: int = MAX_CHOKE_POINTS
) -> tuple[ChokePointRow, ...]:
    """Rank the techniques that carry the most attack paths.

    "You are exposed 25 ways" is a problem statement with no handle on it. The
    same 25 paths usually run through a handful of techniques, so naming those
    turns the finding into a short list of decisions. That ranking is computed
    by the shared SSOT
    :func:`~adscan_internal.services.attack_surface_analysis.compute_attack_surface_analysis`
    — the same derivation the paid deliverable ranks its remediation on, so the
    two tiers never disagree about which fix matters most.

    What LITE renders is the ranking and its arithmetic: how many paths close,
    what share of the total that is, and how many principals it covers. HOW to
    close each one is the paid deliverable's remediation section and is
    deliberately not derived here.

    Args:
        raw_paths: The union of every domain's attack-path records.
        limit: Maximum rows to return.

    Returns:
        Ranked rows, highest path coverage first. Empty when there are no paths.
    """
    if not raw_paths:
        return ()
    analysis = compute_attack_surface_analysis(raw_paths)
    if analysis.total_paths <= 0:
        return ()
    rows: list[ChokePointRow] = []
    # Relation targets only: a technique is a decision the client can make once,
    # where a single over-connected object is a symptom of one of them.
    for target in top_remediation_targets(analysis, top_n=limit * 3):
        if target.target_type != "relation" or target.paths_eliminated <= 0:
            continue
        rows.append(
            ChokePointRow(
                rank=len(rows) + 1,
                technique=_technique_phrase(target.target_id),
                paths_eliminated=target.paths_eliminated,
                share=round(target.elimination_rate * 100),
                principals=target.affected_principals,
            )
        )
        if len(rows) >= limit:
            break
    return tuple(rows)


#: Status tones for the change ledger, mapped from the cleanup taxonomy's
#: buckets onto the design system's chip tones. ``manual`` is the one the
#: client must act on, so it carries the same weight as an unresolved finding.
_CHANGE_BUCKET_TONE: dict[str, str] = {
    "reverted": "hardening",
    "manual": "critical",
    "kept": "attempted",
    "in_progress": "attempted",
}


def _display_timestamp(value: Any) -> str:
    """Render an ISO-8601 ledger timestamp the way a person reads a date.

    ``2026-07-25T14:00:24+00:00`` is a machine field; a client document says
    ``July 25, 2026 · 14:00 UTC``, the same format the masthead uses. Anything
    unparseable is passed through unchanged rather than dropped, so a
    hand-edited or future-schema value still appears.
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return format_datetime(parsed)


def _change_rows(
    entries: list[dict[str, Any]], bucket: str
) -> tuple[EnvironmentChangeRow, ...]:
    """Project normalized ledger records into render rows."""
    tone = _CHANGE_BUCKET_TONE.get(bucket, "gap")
    rows: list[EnvironmentChangeRow] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        label = str(entry.get("manual_reason_label") or "").strip()
        # A change still in place shows WHY (the reason label) AND HOW to remove
        # it (the instruction, prose above commands): the free report is the
        # copy that gets forwarded to the domain owner, so it carries both.
        steps: tuple[dict[str, str], ...] = ()
        if bucket in ("manual", "kept", "in_progress"):
            raw_steps = entry.get("remediation_steps")
            if not isinstance(raw_steps, list):
                raw_steps = remediation_steps(str(entry.get("remediation_command") or ""))
            steps = tuple(
                {
                    "intro": str(s.get("intro") or ""),
                    "command": str(s.get("command") or ""),
                    "platform": str(s.get("platform") or "windows"),
                    "caption": str(s.get("caption") or ""),
                    "outro": str(s.get("outro") or ""),
                }
                for s in raw_steps
                if isinstance(s, dict)
            )
        outcome = str(
            entry.get("outcome")
            or cleanup_outcome({"bucket": bucket, "manual_reason": entry.get("manual_reason")})
        )
        # Read through the accessor, which answers in the active report
        # language; ``OUTCOME_COPY`` itself keeps its English (the platform
        # serves it as is). Membership is still tested against the table, so an
        # unrecognised outcome falls back to the ledger's own label exactly as
        # before rather than to the accessor's in-progress default.
        copy = outcome_copy(outcome) if outcome in OUTCOME_COPY else None
        chip = (
            str(entry.get("status_label") or "")
            if bucket == "kept"
            else (copy.chip if copy else str(entry.get("status_label") or ""))
        )
        attempts = tuple(
            {
                "role_label": str(a.get("role_label") or ""),
                "account": str(a.get("account") or ""),
                "outcome_label": str(a.get("outcome_label") or ""),
            }
            for a in (entry.get("revert_attempts") or [])
            if isinstance(a, dict)
        )
        detail = label
        object_dn = str(entry.get("object_dn") or "")
        target = str(entry.get("target") or "")
        # The shared label (object first, a group membership as "member added to
        # group"). The Undone table names a change by its target, and a group
        # membership by the shared label, with the object below when it adds
        # something.
        object_label = str(entry.get("object_label") or object_dn or target)
        membership = str(entry.get("kind") or "").strip().lower() in GROUP_MEMBERSHIP_KINDS
        table_name = object_label if membership else (target or object_label)
        performed_at = _display_timestamp(
            entry.get("verified_at")
            or entry.get("reverted_at")
            or entry.get("registered_at")
        )
        rows.append(
            EnvironmentChangeRow(
                kind=str(entry.get("kind_display") or entry.get("kind") or "Change"),
                target=str(entry.get("target") or ""),
                object_dn=str(entry.get("object_dn") or ""),
                object_label=object_label,
                table_name=table_name,
                object_detail=(
                    object_dn if object_dn and object_dn not in table_name else ""
                ),
                domain=str(entry.get("domain") or ""),
                status_label=str(entry.get("status_label") or ""),
                status_tone=tone,
                detail=detail,
                performed_at=performed_at,
                steps=steps,
                outcome=outcome,
                chip=chip,
                revert_error=str(entry.get("revert_error") or ""),
                attempts=attempts,
            )
        )
    return tuple(rows)


#: Chip tones for each outcome, on the design system's chip vocabulary. The four
#: a client must tell apart (kept, needs rights, failed, not confirmed) never
#: share a tone.
_OUTCOME_CHIP_TONE: dict[str, str] = {
    "error": "critical",
    "access": "low",
    "check": "partial",
    "action": "attempted",
    "neutral": "info",
    "pending": "theoretical",
    "good": "hardening",
}


def _outcome_groups(
    rows: tuple[EnvironmentChangeRow, ...],
) -> tuple[ChangeOutcomeGroup, ...]:
    """Rows still in place grouped by outcome, in the shared display order."""
    groups: list[ChangeOutcomeGroup] = []
    for key in OUTCOME_ORDER:
        if key == OUTCOME_REVERTED:
            continue
        members = tuple(r for r in rows if r.outcome == key)
        if not members:
            continue
        copy = outcome_copy(key)
        tone = _OUTCOME_CHIP_TONE.get(copy.tone, "gap")
        groups.append(
            ChangeOutcomeGroup(
                key=key,
                title=copy.title,
                explanation=copy.explanation,
                next_step=copy.next_step,
                cta_where=copy.cta_where,
                tone=tone,
                rows=tuple(
                    replace(r, status_tone=tone) for r in members
                ),
            )
        )
    return tuple(groups)


def build_change_disclosure(
    resolution: EnvironmentChangeResolution,
) -> ChangeDisclosure:
    """Build the write-ledger disclosure from the resolved change record.

    A scan that validates an attack path writes to the directory: it enrolls a
    certificate, mints a machine account, edits a template. Those writes are
    tracked in the environment-change ledger and reverted, and the client is
    owed a statement of what was touched and whether anything is still
    outstanding — the free report is routinely forwarded to the domain owner,
    so it is the copy that has to carry it.

    The input is a resolution, never a raw block, because the report renders
    while the session is still open: whether a ledger could be read at all is
    part of the answer, and a caller that hands over only "no block" must not
    have that read as a clean run
    (:func:`~adscan_internal.services.environment_change_ledger.resolve_environment_changes`).

    Bucketing and labels come from the ledger SSOT (which reads the
    ``cleanup_taxonomy`` vocabulary). Nothing is classified here.

    Args:
        resolution: The resolved record for this scan.

    Returns:
        A :class:`ChangeDisclosure`. All-zero and ``determined=False`` when no
        ledger could be read — the document then says the record is unavailable
        instead of claiming nothing was touched.
    """
    determined = resolution.determined
    report = resolution.cleanup_report() if determined else None
    if not isinstance(report, dict):
        return ChangeDisclosure(
            total=0,
            reverted=0,
            manual_required=0,
            kept=0,
            in_progress=0,
            determined=determined,
        )

    def _bucket(name: str) -> list[dict[str, Any]]:
        value = report.get(name)
        return value if isinstance(value, list) else []

    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    manual = _bucket("manual")
    reverted = _bucket("reverted")
    kept = _bucket("kept")
    in_progress = _bucket("in_progress")

    def _count(key: str, fallback: int) -> int:
        value = summary.get(key)
        return int(value) if isinstance(value, int) else fallback

    return ChangeDisclosure(
        total=_count(
            "total", len(manual) + len(reverted) + len(kept) + len(in_progress)
        ),
        reverted=len(reverted),
        manual_required=len(manual),
        kept=len(kept),
        in_progress=len(in_progress),
        manual_rows=_change_rows(manual, "manual"),
        reverted_rows=_change_rows(reverted, "reverted"),
        other_rows=_change_rows(kept, "kept")
        + _change_rows(in_progress, "in_progress"),
        determined=True,
        outcome_groups=_outcome_groups(
            _change_rows(manual, "manual")
            + _change_rows(kept, "kept")
            + _change_rows(in_progress, "in_progress")
        ),
    )


def build_bottom_line(
    *,
    score: PostureScore,
    counts: dict[str, int],
    paths_to_da: int,
    tier0_exposed: int,
) -> str:
    """Compose the BOTTOM LINE sentence explaining the score.

    Mirrors the PRO report's "BOTTOM LINE" pattern: give the number, WHY it sits
    there, and WHAT would lift it. A score with no explanation is a verdict; a
    score with its drivers named is a scoreboard the client can play against.

    When the critical floor fired (``critical_floor_applied``), say so plainly
    and name what lifts the cap: a floored score cannot move while any path to
    full domain compromise remains, so the client must know that closing paths
    is the precondition for the number improving at all.

    Args:
        score: The computed :class:`PostureScore` (its ``components`` carry the
            per-penalty breakdown and the ``critical_floor_applied`` flag).
        counts: Severity counts keyed ``critical``/``high``/``medium``/``low``.
        paths_to_da: Paths reaching full domain compromise.
        tier0_exposed: Distinct Tier-0 assets reached.

    Returns:
        A client-safe paragraph. Never claims a defensive control did anything.
    """
    components = score.components or {}
    floored = bool(components.get("critical_floor_applied"))
    critical = counts.get("critical", 0)
    high = counts.get("high", 0)
    priority = critical + high

    parts: list[str] = []

    # 1. The number and the band. Posture, not exposure: the scale runs the
    #    other way (100 is healthy), and calling a 2 an "exposure score" in a
    #    document titled Exposure Report reads as "2% exposed, we are fine".
    parts.append(
        tr(
            "The posture score is {score} of 100, in the {band} band.",
            score=score.score,
            band=_posture_band_label(score.label).lower(),
        )
    )

    # 2. WHY it sits there — lead with the dominant driver.
    if paths_to_da > 0:
        parts.append(
            trn(
                "{n} attack path reaches full domain compromise, which is the "
                "finding that matters most here regardless of how the severity "
                "counts read.",
                "{n} attack paths reach full domain compromise, which is the "
                "finding that matters most here regardless of how the severity "
                "counts read.",
                paths_to_da,
            )
        )
    elif tier0_exposed > 0:
        parts.append(
            trn(
                "{n} Tier 0 asset is reachable, which drives the score more "
                "than the severity counts do.",
                "{n} Tier 0 assets are reachable, which drives the score more "
                "than the severity counts do.",
                tier0_exposed,
            )
        )
    elif priority > 0:
        parts.append(
            trn(
                "{n} high-priority finding ({critical} critical, {high} high) "
                "drive the score.",
                "{n} high-priority findings ({critical} critical, {high} high) "
                "drive the score.",
                priority,
                critical=critical,
                high=high,
            )
        )
    else:
        parts.append(
            _("No paths to domain compromise and no high-priority findings were identified.")
        )

    # 3. The floor, stated plainly, with what lifts the cap.
    if floored:
        parts.append(
            tr(
                "While any of those remain, the score is capped at {cap} no "
                "matter how many findings are closed, so closing them is what "
                "lets the number move at all.",
                cap=CRITICAL_BAND_TOP,
            )
        )

    # 4. WHAT lifts it, concrete and honest about what LITE can point at. The
    # findings are ordered by severity and no scan-time figure says how many
    # routes a fix closes (founder decision 2026-11-28: only a generated plan
    # makes that claim), so this never points at a route ranking.
    if paths_to_da > 0 or tier0_exposed > 0:
        if priority > 0:
            parts.append(
                trn(
                    "Cut the paths first by closing the {n} high-priority "
                    "finding ({critical} critical, {high} high), listed below "
                    "in order of severity.",
                    "Cut the paths first by closing the {n} high-priority "
                    "findings ({critical} critical, {high} high), listed below "
                    "in order of severity.",
                    priority,
                    critical=critical,
                    high=high,
                )
            )
        else:
            parts.append(_("Work through the findings listed below, most severe first."))
    elif priority > 0:
        parts.append(
            _("Closing the critical and high findings below is what moves the score.")
        )

    return join_sentences(parts)


def reach_walked_end_to_end(raw_paths: Sequence[Mapping[str, Any]]) -> bool:
    """Return True when at least one route to full domain compromise was WALKED.

    Mirrors the PRO ``reach_end_to_end_proven`` gate (``html_pdf_generator``): a
    reach claim may say "a validated path to full domain compromise" only when a
    T1 (full-domain-compromise) route was actually executed end to end — a raw
    status in the shared :data:`_PROVEN_STATUSES` set. Otherwise the route is
    mapped with only its entry step proven, and the honest phrase is used. This
    keeps the free and paid documents from wording the same partial-only
    workspace differently (the reach-vs-execution cross-tier honesty class).
    """
    for record in raw_paths:
        if not isinstance(record, Mapping):
            continue
        if (
            str(record.get("status") or "").strip().lower() in _PROVEN_STATUSES
            and report_tier_for_record(record) == "T1"
        ):
            return True
    return False


#: The card sub-line + verdict note shown when attack-path materialization fell
#: back to SAMPLED coverage (a control mega-hub). The headline figure stays a
#: ROUTE count; the note states the coverage boundary that route count was found
#: within. (No em-dash: this is client-facing prose.)
_SAMPLED_COVERAGE_NOTE = gettext_noop(
    "sampled coverage: every reachable Tier-0 target represented"
)


def _report_domain_compromised(domains: Mapping[str, Any]) -> bool:
    """True when any assessed domain carries the promote ``auth == "pwned"`` verdict.

    The ``promote_to_pwned`` SSOT stamps ``auth = "pwned"`` on a domain once
    control of a Domain Admin is proven. This reads the SAME oracle ``kit_facts``
    does, so the LITE headline never renders "0 / no attack paths" on a domain
    ADscan actually compromised, even when the materialized path set collapsed
    under the control-mega-hub fallback. This builder is pure and has no workspace
    to fall back to ``variables.json``, so it reads the in-memory ``domains``
    entry only; a domain whose ``auth`` is unreadable falls back to the report's
    own proven-path signal.
    """
    if not isinstance(domains, Mapping):
        return False
    for entry in domains.values():
        if isinstance(entry, Mapping):
            if str(entry.get("auth") or "").strip().lower() == "pwned":
                return True
    return False


def _aggregate_client_path_totals(domains: Mapping[str, Any]) -> ClientPathTotals:
    """Sum every assessed domain's :class:`ClientPathTotals` into one.

    Each domain's totals are read from its engine-stamped ``exposure_kpis`` block
    through the shared SSOT (:func:`client_path_totals_from_kpis`), then merged
    (:meth:`ClientPathTotals.merged_with`) so a multi-domain session's headline
    reads one effective figure and one coverage mode. No snapshot is passed: the
    pure builder has no workspace, so the proven-``exploited`` override defaults
    to 0 (honest); the k / reachability figures come entirely from
    ``exposure_kpis``.
    """
    totals = ClientPathTotals()
    if not isinstance(domains, Mapping):
        return totals
    for entry in domains.values():
        if not isinstance(entry, Mapping):
            continue
        totals = totals.merged_with(
            client_path_totals_from_kpis(entry.get("exposure_kpis"))
        )
    return totals


def build_verdict(
    *,
    paths_to_da: int,
    paths_total: int,
    end_to_end_proven: bool = False,
    headline: PathHeadline | None = None,
    reach_evidence: str | None = None,
    reach_reason: str = "",
    reach_awaiting_wait: int = 0,
    entry_proven_routes: int = 0,
    mapped_routes: int = 0,
) -> tuple[str, str, str]:
    """Compose the one-sentence verdict the report opens with.

    Returns ``(figure, text, tone)``. The figure is set large beside the
    sentence, so it carries the number and the text carries the claim. Tone is
    a CSS token: ``critical`` when at least one path reaches full domain
    compromise, ``ok`` when none does.

    The wording never overstates: a route that reaches full domain compromise
    but was not walked end to end says so (entry step proven, chain mapped),
    resolved through the shared reach-claim SSOT so the free and paid documents
    cannot drift apart on this sentence.

    ``headline`` carries the shared figures from
    :meth:`~adscan_internal.services.attack_path_counts.ClientPathTotals.render_headline`,
    whose ``reachable`` is a ROUTE count in every coverage mode. It is read here
    when the caller's own ``paths_to_da``/``paths_total`` would state a false
    "0 / no attack paths" (a sampled run, or a compromised domain with an empty
    materialized set), and when even the shared route count is 0 on a proven
    compromise the verdict states the compromise rather than a bare 0. On a
    complete run the headline is inert here and the wording is byte-identical to
    before.
    """
    # Only override when the raw materialized figures would collapse to a false
    # "0 / no attack paths": under sampled coverage, or on a compromised domain
    # whose materialized set is empty. A complete run that already materialized
    # routes (``paths_total > 0``) keeps the existing wording byte-identical.
    if headline is not None and (
        headline.sampled or (headline.compromised and paths_total <= 0)
    ):
        reachable = headline.reachable
        if reachable > 0:
            suffix = _(" (sampled coverage)") if headline.sampled else ""
            return (
                str(reachable),
                trn(
                    "reachable route to full domain compromise{suffix}.",
                    "reachable routes to full domain compromise{suffix}.",
                    reachable,
                    suffix=suffix,
                ),
                "critical",
            )
        if headline.compromised:
            # The promote oracle proved full domain compromise but no route figure
            # survived the fallback: state the compromise, never a bare "0".
            return (
                "",
                _("full domain compromise was achieved in this environment."),
                "critical",
            )
    if paths_total <= 0:
        return ("0", _("attack paths were identified in this environment."), "ok")
    if paths_to_da <= 0:
        return (
            "0",
            trn(
                "of the {n} identified attack path reaches full domain compromise.",
                "of the {n} identified attack paths reaches full domain compromise.",
                paths_total,
            ),
            "ok",
        )
    clause = reaches_full_compromise_clause(
        end_to_end_proven,
        plural=paths_to_da != 1,
        evidence=reach_evidence,
        reason=reach_reason,
        awaiting_wait_seconds=reach_awaiting_wait,
        entry_proven_routes=entry_proven_routes,
        mapped_routes=mapped_routes,
    )
    return (
        str(paths_to_da),
        trn(
            "of {n} identified attack path {clause}.",
            "of {n} identified attack paths {clause}.",
            paths_total,
            clause=clause,
        ),
        "critical",
    )


def _build_sprawl_lead(
    sprawl: Mapping[str, Any],
    reach: DomainUserReach,
    *,
    end_to_end_proven: bool = False,
    reach_evidence: str | None = None,
    reach_reason: str = "",
    reach_awaiting_wait: int = 0,
    partial_routes: int = 0,
) -> str:
    """Compose the SPRAWL headline, with path exposure demoted to its tail.

    Used only where the engine set ``leads`` — a quarter or more of the account
    population already holds Tier 0, or nobody is left outside it. There the
    question the path figure answers, does the tier separation hold, has no
    subject: these accounts need no route because they are the destination.

    The tail states what remains. Where no ordinary population is left, saying
    so is the honest reading and "0 of 0" is not — that shape is real, a
    production domain where every user sat in a Tier 0 escalation group, and it
    is the most severe finding available.

    The tail's denominator is the sprawl stat's own ``ordinary_count``, not
    :attr:`DomainUserReach.ordinary_total`. The two answer the same question
    from different evidence and only agree when every Tier 0 account happens to
    hold a path: the reach figure subtracts the Tier 0 accounts it OBSERVED on a
    path, which is deliberately conservative where the population's split is
    unknown, while here it is known and stated in the very same sentence. Taking
    the reach denominator would print "40 already hold Tier 0 … of the remaining
    88" against a hundred accounts — a sentence that contradicts its own
    arithmetic.
    """
    count = int(sprawl.get("tier0_count", 0) or 0)
    total = int(sprawl.get("domain_user_count", 0) or 0)
    ordinary_total = int(sprawl.get("ordinary_count", 0) or 0)
    pct = round(float(sprawl.get("pct", 0.0) or 0.0))
    # Two agreement axes in one sentence: the noun agrees with the POPULATION,
    # the verb with the HOLDERS. One plural message cannot carry both, so the
    # verb is branched in code and the noun pluralised by the language's own
    # rules, which is how the paid report's template states the same sentence.
    share_pct = format_percent_auto(pct)
    if count == 1:
        lead = trn(
            "{holders} of {n} domain user account ({pct}) already holds Tier 0 "
            "privilege by group membership: none of them needs an attack path; "
            "each one is the destination.",
            "{holders} of {n} domain user accounts ({pct}) already holds Tier 0 "
            "privilege by group membership: none of them needs an attack path; "
            "each one is the destination.",
            total,
            holders=count,
            pct=share_pct,
        )
    else:
        lead = trn(
            "{holders} of {n} domain user account ({pct}) already hold Tier 0 "
            "privilege by group membership: none of them needs an attack path; "
            "each one is the destination.",
            "{holders} of {n} domain user accounts ({pct}) already hold Tier 0 "
            "privilege by group membership: none of them needs an attack path; "
            "each one is the destination.",
            total,
            holders=count,
            pct=share_pct,
        )
    if sprawl.get("degenerate") or ordinary_total <= 0:
        return "{lead} {tail}".format(
            lead=lead,
            tail=_(
                "No account sits outside the administrative tier, so there is "
                "no ordinary population left for path exposure to be measured "
                "against."
            ),
        )
    # Cap at the population that is genuinely ordinary. The reach figure counts
    # accounts observed on a path; if its Tier 0 attribution is lower than the
    # population's, the surplus lands here and would otherwise read as more
    # ordinary accounts exposed than exist.
    affected = min(reach.ordinary_affected, ordinary_total)
    if reach.ordinary_available and affected > 0:
        phrase = full_compromise_reach_phrase(
            end_to_end_proven,
            evidence=reach_evidence,
            reason=reach_reason,
            awaiting_wait_seconds=reach_awaiting_wait,
        )
        # "8 of the remaining 8" reads as a typo: say "all" when it is all.
        if affected == ordinary_total:
            body = trn(
                "The 1 remaining ordinary (non-administrative) account also "
                "has {phrase}.",
                "All {n} remaining ordinary (non-administrative) accounts also "
                "have {phrase}.",
                ordinary_total,
                phrase=phrase,
            )
        elif affected == 1:
            # Fewer affected than remain, so at least two remain: the noun is
            # plural here whatever the language's rules, and only the verb
            # agrees with the affected count.
            body = tr(
                "{affected} of the remaining {n} ordinary (non-administrative) "
                "accounts also has {phrase}.",
                affected=affected,
                n=ordinary_total,
                phrase=phrase,
            )
        else:
            body = tr(
                "{affected} of the remaining {n} ordinary (non-administrative) "
                "accounts also have {phrase}.",
                affected=affected,
                n=ordinary_total,
                phrase=phrase,
            )
        # The proof half of the account pair, only when the tail counts the
        # same accounts the proof count is drawn from (the same gate the paid
        # report applies).
        if affected == reach.ordinary_affected:
            proof = validated_accounts_sentence(
                reach.ordinary_validated,
                reach.ordinary_affected,
                partial_routes=partial_routes,
            )
            if proof:
                body = join_sentences((body, proof))
        return f"{lead} {body}{_tier1_remainder(sprawl)}"
    return "{lead} {tail}".format(
        lead=lead,
        tail=_(
            "Tier separation is the finding here; path exposure is measured "
            "against what remains of it."
        ),
    )


def _tier1_remainder(sprawl: Mapping[str, Any]) -> str:
    """Name the Tier 1 accounts the sprawl sentence's arithmetic leaves out.

    "Ordinary" is the Tier 2 population (the same people ``tier2_exposure``, the
    remediation reach and the paid report count), so "5 already hold Tier 0 ...
    of the remaining 9 ordinary" only reconciles with a population of 15 when
    the one Tier 1 server administrator is named. Empty when there is none.
    """
    from adscan_core.reporting.privilege_tier_labels import (  # noqa: PLC0415
        tier1_remainder_sentence,
    )

    sentence = str(sprawl.get("tier1_sentence") or "") or tier1_remainder_sentence(
        sprawl.get("tier1_count", 0), sprawl.get("tier1_accounts") or ()
    )
    return f" {sentence}" if sentence else ""


def _build_sprawl_tail(sprawl: Mapping[str, Any] | None) -> str:
    """Count the population the ordinary headline left out, in one clause.

    The ordinary figure excludes the accounts that already hold Tier 0, which is
    only defensible while the reader can see how many that is — otherwise the
    exclusion hides the population rather than cleaning the number. The paid
    report prints this same clause beside its own headline; the free one must
    not be the surface that omits it.

    Empty when the artifact carries no graded population (an older scan), so an
    absent figure stays absent rather than being reported as zero.
    """
    if not sprawl or not sprawl.get("available"):
        return ""
    count = int(sprawl.get("tier0_count", 0) or 0)
    total = int(sprawl.get("domain_user_count", 0) or 0)
    if count <= 0 or total <= 0:
        return ""
    pct = round(float(sprawl.get("pct", 0.0) or 0.0))
    # Same two axes as the lead sentence: the noun agrees with the population,
    # the two verbs with the holders.
    share_pct = format_percent_auto(pct)
    if count == 1:
        body = trn(
            "A further {holders} of the {n} account assessed ({pct}) already "
            "holds Tier 0 privilege by group membership and is excluded from "
            "the figure above.",
            "A further {holders} of the {n} accounts assessed ({pct}) already "
            "holds Tier 0 privilege by group membership and is excluded from "
            "the figure above.",
            total,
            holders=count,
            pct=share_pct,
        )
    else:
        body = trn(
            "A further {holders} of the {n} account assessed ({pct}) already "
            "hold Tier 0 privilege by group membership and are excluded from "
            "the figure above.",
            "A further {holders} of the {n} accounts assessed ({pct}) already "
            "hold Tier 0 privilege by group membership and are excluded from "
            "the figure above.",
            total,
            holders=count,
            pct=share_pct,
        )
    return f" {body}"


def build_verdict_reach(
    reach: DomainUserReach,
    sprawl: Mapping[str, Any] | None = None,
    *,
    end_to_end_proven: bool = False,
    reach_evidence: str | None = None,
    reach_reason: str = "",
    reach_awaiting_wait: int = 0,
    partial_routes: int = 0,
) -> str:
    """Compose the account-population line that sits under the verdict.

    "25 of 31 paths" counts inventory. "6 of 6 ordinary domain user accounts
    have a validated path to full domain compromise" counts people, which is the
    unit the reader owns and the one that makes the finding land. The figures
    come from the engine-stamped KPI block via the shared derivation, never
    recomputed.

    Two figures, and which one leads is the engine's call, not this renderer's:

    * PRIVILEGE SPRAWL — how many accounts already hold Tier 0 — answers *do you
      have tiering at all?* It takes the headline where
      :func:`~adscan_internal.services.compromise_class.derive_tier0_population_stat`
      set ``leads``, because a domain where a quarter of the population is
      already inside the containment boundary has no separation left for the
      path figure to interrogate.
    * PATH EXPOSURE — how many ORDINARY accounts reach Tier 0 through a route —
      answers *does your tiering hold?* It leads otherwise, and it excludes the
      already-privileged accounts from both numerator and denominator, because
      a domain administrator "reaching" full domain compromise is the
      directory's own hierarchy restated. That exclusion is reported with its
      count beside it (see :func:`_build_sprawl_tail`), which is what makes it
      cleaning the number rather than hiding the population.

    Both figures, the precedence between them and the wording are the ones the
    paid report and the platform print, so one scan cannot yield three different
    readings of one fact. The plain reach figure stays as the fallback for an
    artifact whose Tier split did not reconcile.

    Returns an empty string when the artifact carries no KPI block and no graded
    population: a document that says nothing there is honest, one that prints a
    zero it cannot stand behind is not.
    """
    sprawl_leads = bool(sprawl and sprawl.get("available") and sprawl.get("leads"))
    if sprawl_leads and sprawl is not None:
        return _build_sprawl_lead(
            sprawl,
            reach,
            end_to_end_proven=end_to_end_proven,
            reach_evidence=reach_evidence,
            reach_reason=reach_reason,
            reach_awaiting_wait=reach_awaiting_wait,
            partial_routes=partial_routes,
        )
    if not reach.available or reach.affected <= 0 or reach.total <= 0:
        return ""
    if reach.ordinary_available and reach.ordinary_affected > 0:
        phrase = full_compromise_reach_phrase(
            end_to_end_proven,
            evidence=reach_evidence,
            reason=reach_reason,
            awaiting_wait_seconds=reach_awaiting_wait,
        )
        sentence = ordinary_accounts_reach_sentence(
            reach.ordinary_affected,
            reach.ordinary_total,
            pct=reach.ordinary_pct,
            phrase=phrase,
        )
        # The proof half of the account pair: of these ordinary accounts, how
        # many hold a route ADscan executed end to end. Worded by the shared
        # SSOT the paid report and the web Overview print; empty on a scan
        # that did not record the count.
        proof = validated_accounts_sentence(
            reach.ordinary_validated,
            reach.ordinary_affected,
            partial_routes=partial_routes,
        )
        if proof:
            sentence = join_sentences((sentence, proof))
        # The ordinary figure is the Tier 2 population and the tail counts the
        # Tier 0 holders; the Tier 1 accounts are named so the three add up to
        # the accounts assessed, as the paid report states it.
        tier1 = _tier1_remainder(sprawl) if sprawl and sprawl.get("available") else ""
        return f"{sentence}{_build_sprawl_tail(sprawl)}{tier1}"
    if reach.is_every_account:
        return trn(
            "{affected} of {n} domain user account hold a path to full domain "
            "compromise: every account in the domain.",
            "{affected} of {n} domain user accounts hold a path to full domain "
            "compromise: every account in the domain.",
            reach.total,
            affected=reach.affected,
        )
    return trn(
        "{affected} of {n} domain user account hold a path to full domain "
        "compromise ({pct} of the directory).",
        "{affected} of {n} domain user accounts hold a path to full domain "
        "compromise ({pct} of the directory).",
        reach.total,
        affected=reach.affected,
        pct=format_percent_auto(reach.pct),
    )


@dataclass(frozen=True)
class ExposureFigure:
    """The one exposure percentage a CISO forwards, with its own labels.

    ``available`` is the SAME condition the verdict prose uses to decide whether
    to state a reach at all, so the card and the sentence appear together and
    quote the same number. ``pct`` and the two labels are drawn from whichever
    branch the prose leads with — the ordinary (non-Tier-0) share when the
    engine's Tier split reconciles, otherwise the directory-wide share.
    """

    available: bool
    pct: float
    #: Figure key line, e.g. "Ordinary accounts exposed".
    label: str
    #: Figure sub-line, always ending in the direction cue "higher is worse".
    sub: str


def build_exposure_figure(
    reach: DomainUserReach,
    *,
    end_to_end_proven: bool = False,
    reach_evidence: str | None = None,
    reach_reason: str = "",
    reach_awaiting_wait: int = 0,
) -> ExposureFigure:
    """Resolve the ledger's headline exposure figure from the shared reach SSOT.

    Mirrors :func:`build_verdict_reach`'s branch selection EXACTLY so the ledger
    figure and the verdict sentence can never disagree: the ordinary
    (non-administrative) share when the engine's Tier breakdown reconciled, and
    the directory-wide share as the honest fallback when it did not. The figure
    was previously gated on the ordinary split alone, so it vanished from the
    one page a reader forwards whenever the split did not reconcile — exactly the
    messier real-client artifact where the number matters most.

    The sub-line always ends in "higher is worse" so the card cannot be read as
    the opposite-polarity posture score set beside it (higher is safer).

    Returns an unavailable figure when there is no reach to state — no KPI block,
    or nothing reaches Tier 0 — so the ledger omits it rather than print a zero
    it cannot stand behind.
    """
    if not reach.available or reach.affected <= 0 or reach.total <= 0:
        return ExposureFigure(available=False, pct=0.0, label="", sub="")
    if reach.ordinary_available and reach.ordinary_affected > 0:
        return ExposureFigure(
            available=True,
            pct=reach.ordinary_pct,
            label=_("Ordinary accounts exposed"),
            sub=tr(
                "{phrase} · higher is worse",
                phrase=tier0_reach_sub_phrase(
                    end_to_end_proven,
                    evidence=reach_evidence,
                    reason=reach_reason,
                    awaiting_wait_seconds=reach_awaiting_wait,
                ),
            ),
        )
    return ExposureFigure(
        available=True,
        pct=reach.pct,
        label=_("Domain accounts exposed"),
        sub=_("hold a path to full domain compromise · higher is worse"),
    )


def build_severity_slices(counts: dict[str, int]) -> tuple[SeveritySlice, ...]:
    """Turn severity counts into the proportional bar's segments.

    Shares are percentages of the total finding count, rounded to two decimals
    so the segments add up on the page. A severity with no findings still gets
    a slice — the legend lists every level, and a zero there is information.
    """
    total = sum(max(0, counts.get(sev, 0)) for sev in _SEVERITY_ORDER)
    denominator = total if total > 0 else 1
    return tuple(
        SeveritySlice(
            key=sev,
            # The band's client label from the shared SSOT, which answers in the
            # report language. ``sev.capitalize()`` produced the same four words
            # in English and would have printed them untranslated.
            label=severity_band_label(sev) or sev.capitalize(),
            count=counts.get(sev, 0),
            share=round(counts.get(sev, 0) / denominator * 100, 2),
        )
        for sev in _SEVERITY_ORDER
    )


#: Polished client-facing phrasings for the known configuration-close reasons,
#: keyed by a substring of the engine's ``blocked_reason``. The engine strings are
#: correct and English, but written for an operator; these read as the positive
#: fact the callout is about, and they NEVER attribute the close to a defensive
#: product. Any unmapped reason falls through unchanged (already client-safe).
#: Keys are substrings of the engine's own ``blocked_reason``, matched in order
#: and never shown; values are the client sentences they select, marked for
#: translation and translated where they are read.
_HARDENING_REASON_PHRASES: dict[str, str] = {
    "channel binding": gettext_noop(
        "LDAP signing and channel binding are enforced, defeating an NTLM relay to LDAP"
    ),
    "signing is enforced": gettext_noop(
        "LDAP signing is enforced, defeating an NTLM relay to LDAP"
    ),
    "reflection": gettext_noop(
        "the single-domain-controller topology mitigates NTLM self-relay"
    ),
    # AD CS relay to a certification authority on the domain's only DC
    # (``relay_status_constants.ADCS_SELF_RELAY_CLIENT_SENTENCE``).
    "also hosts the certificate authority": gettext_noop(
        "Not exploitable in this topology: the domain's only domain controller also "
        "hosts the certificate authority, and a host's authentication cannot be "
        "relayed back to itself."
    ),
}


def _hardening_reason_phrase(reason: str) -> str:
    """Return the client-facing sentence for a configuration-close reason.

    Maps the engine's ``blocked_reason`` to a polished, positive phrasing where
    one is known, and passes an unmapped reason through cleaned of a leading
    dash. Never names a defensive product — this describes OBSERVED configuration
    (CLAUDE.md § Exposure Validation).
    """
    text = str(reason or "").strip()
    lowered = text.lower()
    chosen = ""
    for needle, phrase in _HARDENING_REASON_PHRASES.items():
        if needle in lowered:
            chosen = gettext(phrase)
            break
    # Unmapped: keep the engine's own English, tidied. It is already client-safe
    # (an observed configuration/topology fact), just written tersely — and a
    # reason only the engine's operator vocabulary has words for is reported as
    # recorded rather than guessed at in another language.
    if not chosen:
        chosen = text.lstrip("-— ").strip() or _("Closed by configuration")
    # Rendered as its own sentence after the technique lead-in, so it opens with a
    # capital.
    return chosen[:1].upper() + chosen[1:] if chosen else chosen


#: What each closed avenue WOULD have achieved, keyed by a substring of the raw
#: relation token. Two avenues can share ONE root-cause configuration (a single
#: DC mitigates every NTLM self-relay variant), which without this clause makes
#: their lines read as a copy-paste. Naming the outcome each avenue targeted
#: keeps them distinct while the shared root cause stays honest on both. Written
#: vendor-neutral (technique, not tool) — client-facing prose (CLAUDE.md).
_HARDENING_AVENUE_OUTCOME: tuple[tuple[str, str], ...] = (
    (
        "shadowcred",
        gettext_noop(
            "Relaying the captured authentication would have written shadow "
            "credentials to seize the target account"
        ),
    ),
    (
        "rbcd",
        gettext_noop(
            "Relaying the captured authentication would have granted "
            "resource-based delegation over the target host"
        ),
    ),
    (
        "constraineddeleg",
        gettext_noop(
            "Relaying the captured authentication would have added a "
            "constrained-delegation path onto the target host"
        ),
    ),
)


def _hardening_avenue_reason(relation: str, reason: str) -> str:
    """Compose an avenue's line: what it would have achieved, then the root cause.

    Two avenues closed by the SAME configuration (e.g. a single-DC topology that
    mitigates every NTLM self-relay variant) would otherwise carry the identical
    root-cause sentence and read as boilerplate. Prepending the per-avenue
    OUTCOME clause — derived from the relation, so it differs per avenue — keeps
    each line distinct while the shared root cause stays truthful on both. An
    avenue with no known outcome clause falls back to the root cause alone.
    """
    root = _hardening_reason_phrase(reason)
    token = str(relation or "").lower()
    for needle, outcome in _HARDENING_AVENUE_OUTCOME:
        if needle in token:
            # "<outcome clause>, but <root cause>." — the outcome distinguishes
            # the avenue, the shared root cause (lower-cased into the clause)
            # states the observed fact that closes it.
            root_body = root[:1].lower() + root[1:] if root else root
            return tr(
                "{outcome}, but {cause}",
                outcome=gettext(outcome),
                cause=root_body,
            )
    return root


def build_hardening_observed(
    domains: dict[str, Any], raw_paths: list[dict[str, Any]]
) -> HardeningObserved:
    """Resolve the "attack surface already reduced" positive callout.

    The COUNT is the number of distinct AVENUES the reader sees listed (the
    deduplicated rows), because the lead prose reads "N attacker avenues" and
    lists exactly those rows. The shared cross-tier cardinality
    (:func:`~adscan_internal.services.attack_path_counts.client_path_totals_from_kpis`
    ``paths_closed_by_configuration``) counts closed-by-config PATHS — several of
    which can run through ONE avenue — so it is used only as the fallback count
    when no per-avenue rows resolved (an older graph), never as the avenue count
    above a shorter list.

    The ROWS name each avenue for the reader, read off the closed-by-config
    paths already in ``raw_paths`` — their technique (the shared business-label
    SSOT) and the specific configuration ADscan observed to close it
    (``details.blocked_reason``, on-disk data the engine spread from the edge
    ``notes``). Deduplicated by ``(technique, reason)`` so N identical closes on
    N hosts read as one avenue, not N lines.

    Returns an empty (``present=False``) callout when nothing was closed by
    configuration, so the document omits the section rather than showing an
    empty positive.
    """
    totals = None
    if isinstance(domains, dict):
        for entry in domains.values():
            if not isinstance(entry, dict):
                continue
            kpis = entry.get("exposure_kpis")
            if not isinstance(kpis, Mapping):
                continue
            domain_totals = client_path_totals_from_kpis(kpis)
            totals = domain_totals if totals is None else totals.merged_with(domain_totals)
    count = totals.paths_closed_by_configuration if totals is not None else 0

    # The distinct AVENUES are derived by the cross-tier SSOT
    # (:func:`~adscan_internal.services.attack_path_counts.iter_distinct_hardening_avenues`)
    # so the free LITE callout and the paid PRO "hardening observed" headline lead
    # with the SAME number — a client reading both must never see the paid report
    # appear to have "found more" hardening. LITE builds its client-safe prose
    # from each avenue's raw ``(relation, reason)``; it does NOT dedup a second
    # time.
    rows: list[HardeningAvenueRow] = []
    for relation, reason in iter_distinct_hardening_avenues(raw_paths):
        technique = _technique_phrase(relation) if relation else ""
        # A relation the shared label SSOT has no business phrase for comes back
        # as its raw edge token (no spaces) — off-register for client prose, so
        # humanize it rather than print a BloodHound token. The reason line
        # already carries the substance, so an unhumanizable token can also just
        # be dropped; humanizing keeps the row's lead-in useful.
        if technique and " " not in technique and technique == relation:
            technique = _humanize_relation(relation)
        # Compose the per-avenue reason: what THIS avenue would have achieved,
        # then the shared root cause. Two avenues closed by one configuration
        # then read as distinct avenues, not a copy-paste of one sentence.
        phrase = _hardening_avenue_reason(relation, reason)
        rows.append(HardeningAvenueRow(technique=technique, reason=phrase))

    # The callout counts distinct AVENUES (the deduplicated rows), because the
    # lead prose says "N attacker avenues" and lists exactly those rows — so the
    # number and the list must agree. The KPI cardinality
    # (``paths_closed_by_configuration``) counts closed-by-config PATHS, and
    # several paths can traverse ONE avenue (e.g. two chains both starting with
    # the same relay), so using it as the avenue count reads "4 avenues" above a
    # list of 2. When there are no rows (an older graph with the count stamped
    # but no matching path record), fall back to the KPI count so the positive
    # still shows, just without per-avenue lines.
    present = count > 0 or bool(rows)
    resolved_count = len(rows) if rows else count
    return HardeningObserved(
        present=present, count=resolved_count, rows=tuple(rows)
    )


def build_tier_glossary_rows() -> tuple[TierGlossaryRow, ...]:
    """Resolve the compact Tier 0/1/2 legend from the shared SSOT.

    Content comes verbatim from
    :func:`~adscan_internal.services.compromise_class.tier_glossary` (label,
    which groups, one-line meaning), so no second tier vocabulary is authored
    here.
    """
    return tuple(
        TierGlossaryRow(
            tier=str(entry.get("tier") or ""),
            label=str(entry.get("label") or ""),
            groups=str(entry.get("groups") or ""),
            meaning=str(entry.get("meaning") or ""),
        )
        for entry in tier_glossary()
    )


def _now_display() -> str:
    """Return a human-readable UTC timestamp for the report footer/cover."""
    return format_datetime(datetime.now(timezone.utc))


def _no_framework_decision(technical_report: Any) -> bool:
    """Whether the technical report records the "no framework applies" decision."""
    from adscan_core.reporting.technical_report import (  # noqa: PLC0415
        compliance_decision_from_report,
    )

    decision = compliance_decision_from_report(technical_report)
    return bool(decision is not None and decision.none_declared)


@declares_node_identities(records="raw_paths")
def build_report_model(
    *,
    workspace_name: str,
    technical_report: dict[str, Any],
    raw_paths: list[dict[str, Any]],
    generated_at: Optional[str] = None,
    environment_changes: Optional[EnvironmentChangeResolution] = None,
    client_logo_uri: str = "",
    reference_environment: str = "",
    scan_summary: Optional[Mapping[str, Any]] = None,
    engagement_scope: Optional[Mapping[str, Any]] = None,
    account_population: Iterable[str] | None = None,
) -> LiteReportModel:
    """Build the fully-resolved, client-safe report model from loaded data.

    Pure (no I/O). ``technical_report`` is the parsed ``technical_report.json``;
    ``raw_paths`` is the union of every domain's canonical attack-path summaries
    (from :func:`~adscan_internal.services.report_attack_paths.compute_report_attack_paths`),
    each optionally tagged with a ``_domain`` key. Safe to call with a
    PRO-produced ``technical_report`` — the PRO-only fields are ignored.

    ``environment_changes`` carries what the caller could read about this scan's
    writes to the directory. It is a parameter rather than a lookup because the
    report renders while the session is still open, so the freshest record lives
    in the live ledger and the workspace file, not in the technical report — the
    block there is attached at exit and is absent on a first run. Omit it and the
    model falls back to that block alone, which yields "record unavailable"
    rather than a clean run when it is missing.

    ``scan_summary`` is the parsed ``scan_summary.json`` record for this run
    (:func:`~adscan_core.reporting.time_to_compromise.load_scan_summary`). It is
    a parameter for the same reason as ``environment_changes``: reading it is I/O and this
    builder stays pure. Omit it and the document simply carries no time to
    compromise, which is the correct behaviour for a run that never produced one.

    ``reference_environment`` is for ONE caller: the sample generator that
    produces the published example report. Pass it and the document opens by
    naming the lab it was scanned from; leave it and the document says nothing
    of the kind. **Do not wire it to a flag, a config key or a workspace
    marker.** A client engagement must have no route to it at all — being told
    your own directory is a reference lab would be a far worse defect than the
    objection the note answers — and "there is no route" is a property this
    parameter has only while its sole caller lives outside the runtime.
    """
    domains = technical_report.get("domains")
    if not isinstance(domains, dict):
        domains = {}
    # A trust-discovered domain sits in this mapping exactly like an enumerated
    # one. Counting the mapping put "3 DOMAINS (…)" in every page footer of a
    # document whose body covered one — so the cover, the footer and the scope
    # tile all read the ASSESSED set. SSOT: adscan_core.reporting.domain_scope.
    domain_scope = classify_report_domains(domains)
    domain_names = list(domain_scope.assessed)
    multi_domain = len(domain_names) > 1

    findings, counts, finding_assets = _collect_findings(
        domains, multi_domain=multi_domain
    )
    path_rows, paths_total, proven, partial, rendered_routes, (policy_extra, policy_left_out) = (
        _build_path_rows(raw_paths, multi_domain=multi_domain)
    )
    # Any rendered row that stands for >1 origin route is an Axis-D fold. Gates the
    # routes-vs-findings wording so a no-fold document (the common case) stays
    # byte-identical while a fan-out domain states clearly that a shown finding
    # can represent several of the identified routes.
    paths_folded = any(row.origin_route_count > 1 for row in path_rows)
    # Effective attack-path figures. Under the control-mega-hub SAMPLED fallback
    # the materialized path set (k) collapses to 0, so the client headline must
    # read the k-independent reachable-set cardinality from the shared SSOT
    # instead of a false 0, and it must never render "0 / no attack paths" on a
    # domain the promote oracle marked compromised. On a complete run these are
    # inert: the effective figure equals k and every value below is byte-identical
    # to before (the override is gated strictly on sampled coverage).
    domain_compromised = _report_domain_compromised(domains)
    path_totals = _aggregate_client_path_totals(domains)
    path_headline = path_totals.render_headline(domain_compromised)
    coverage_sampled = path_totals.effective_reach_is_sampled
    inputs = _count_score_inputs(counts, raw_paths)
    if coverage_sampled:
        # Feed the reachable figure to the card AND the posture score so neither
        # reads a false 0 when materialization sampled. paths_total (the
        # materialized-table denominator) stays honest and unchanged.
        inputs = replace(inputs, paths_to_da=path_headline.reachable)
    score: PostureScore = compute_posture_score(inputs)
    bottom_line = build_bottom_line(
        score=score,
        counts=counts,
        paths_to_da=inputs.paths_to_da,
        tier0_exposed=inputs.tier0_exposed,
    )

    if not domain_names:
        domain_label = _("the assessed environment")
    elif multi_domain:
        domain_label = trn(
            "{n} domain ({names})",
            "{n} domains ({names})",
            len(domain_names),
            names=join_items(sorted(domain_names)),
        )
    else:
        domain_label = domain_names[0]

    # Whether any route to full domain compromise was actually WALKED end to end
    # — the gate for "validated" vs "mapped, entry proven" reach wording. Mirrors
    # the PRO ``reach_end_to_end_proven`` gate so the two tiers cannot word the
    # same partial-only workspace differently.
    reach_end_to_end_proven = reach_walked_end_to_end(raw_paths)
    # How far the unproven routes were executed, and why the rest did not run:
    # the verdict SSOT over every domain's stamped blocks, so a route nobody
    # executed is never described as having its entry step proven, and the
    # three not-executed reasons keep their own words.
    domain_verdicts = [
        verdict_from_report_entry(entry)
        for entry in domains.values()
        if isinstance(entry, dict)
    ]
    reach_evidence, reach_reason = aggregate_reach_evidence(domain_verdicts)
    reach_awaiting_wait = aggregate_awaiting_wait_seconds(domain_verdicts)
    verdict_figure, verdict_text, verdict_tone = build_verdict(
        paths_to_da=inputs.paths_to_da,
        paths_total=paths_total,
        end_to_end_proven=reach_end_to_end_proven,
        headline=path_headline,
        reach_evidence=reach_evidence,
        reach_reason=reach_reason,
        reach_awaiting_wait=reach_awaiting_wait,
        entry_proven_routes=sum(v.entry_proven for v in domain_verdicts),
        mapped_routes=sum(v.not_executed for v in domain_verdicts),
    )
    # Why the routes did not run, in the shared not-executed vocabulary (the
    # operator's "no", the policy's exclusion, the missing approval), the same
    # sentence the paid report states beside its headline.
    verdict_not_executed = join_sentences(statement_sentences(domain_verdicts))
    # Reach beyond the engagement scope, from each domain's stamped KPI block
    # (the same view the paid report and the web read).
    beyond_scope_view = beyond_scope_reach_view(
        combine_beyond_scope_blocks(
            *[
                entry["exposure_kpis"].get(BEYOND_SCOPE_KPI_KEY)
                for entry in domains.values()
                if isinstance(entry, dict) and isinstance(entry.get("exposure_kpis"), dict)
            ]
        )
    )
    beyond_scope_reach: list[dict[str, Any]] = (
        list(beyond_scope_view["entries"]) if beyond_scope_view else []
    )
    # Zero-credential LEAD: set only when the engine proved a path to full domain
    # compromise that began from an unauthenticated foothold. It leads the verdict
    # because "no account needed" outranks any count. The route figure is the
    # count of proven no-credential entry routes; the domain-level present flag
    # (any domain's exposure_kpis) is the gate. SSOT copy: unauthenticated_reach.
    _unauth_present = any(
        unauthenticated_domain_breaker_present(entry.get("exposure_kpis"))
        for entry in domains.values()
        if isinstance(entry, dict)
    )
    verdict_unauthenticated_lead = ""
    if _unauth_present:
        _unauth_routes = sum(
            1 for p in raw_paths if path_is_unauthenticated_reachable(p)
        )
        verdict_unauthenticated_lead = unauthenticated_headline(_unauth_routes)
    # Time to compromise: the one figure a board member repeats. Resolved here,
    # beside the zero-credential gate, because the prose asserts the starting
    # position and that assertion is only honest when the engine PROVED a
    # no-credential entry — the same ``_unauth_present`` signal, not the scan
    # mode. The tier-shared SSOT owns both the arithmetic and the wording, so the
    # paid kit cannot state the same duration differently. ``None`` on a run that
    # never reached compromise, and the template then omits the callout.
    # The domain NAME is taken from the scan-summary record itself rather than
    # this document's ``domain_label``: the duration and the name then come from
    # one measurement, and a multi-domain label ("2 domains (a, b)") can never be
    # interpolated into a sentence that is about the one domain that fell.
    time_to_compromise_figures = _time_to_compromise_figures(
        scan_summary,
        unauthenticated_start=_unauth_present,
    )
    time_to_compromise = time_to_compromise_figures[0] if time_to_compromise_figures else None
    # The whole assessment's runtime, off the SAME persisted record. Resolved
    # unconditionally: unlike the figure above it does not depend on the
    # engagement having reached anything, and on a clean run it is the only time
    # measurement the document can honestly state.
    assessment_duration = assessment_duration_from_summary(scan_summary)
    # Two figures off one artifact: how many ordinary accounts REACH Tier 0,
    # and how many are already IN it. The second is what makes excluding the
    # administrators from the first defensible, and where it is pathological it
    # takes the headline — the engine decides which, so the free document, the
    # paid one and the platform cannot read one scan three ways.
    domain_user_reach = derive_domain_user_reach(domains)
    verdict_reach = build_verdict_reach(
        domain_user_reach,
        aggregate_tier0_population(domains),
        end_to_end_proven=reach_end_to_end_proven,
        reach_evidence=reach_evidence,
        reach_reason=reach_reason,
        reach_awaiting_wait=reach_awaiting_wait,
        partial_routes=sum(v.entry_proven for v in domain_verdicts),
    )
    # The accounts the figure counts through their reach with no listed route,
    # declared after it (the shared derivation the paid report and the web use):
    # the report never claims a route it cannot show.
    _unlisted = aggregate_reach_completeness(domains, "domain_breaker")
    _unlisted_line = unlisted_reach_sentence(
        int(_unlisted.get("count") or 0), _unlisted.get("accounts") or []
    )
    if verdict_reach and _unlisted_line:
        verdict_reach = f"{verdict_reach} {_unlisted_line}"
    # The headline exposure figure, LABELLED distinctly from the posture score.
    # Resolved from the SAME shared DomainUserReach SSOT and the SAME branch the
    # verdict prose leads with (ordinary share when the Tier split reconciled,
    # directory-wide share otherwise), so the ledger card and the verdict
    # sentence can never quote different numbers — and the figure appears
    # whenever the prose states a reach, not only on the subset of artifacts
    # whose Tier split happens to reconcile.
    _exposure_partial = exposure_partial_state(
        domains[name] for name in domain_names
    )
    exposure_figure = build_exposure_figure(
        domain_user_reach,
        end_to_end_proven=reach_end_to_end_proven,
        reach_evidence=reach_evidence,
        reach_reason=reach_reason,
        reach_awaiting_wait=reach_awaiting_wait,
    )

    # Bridge the three exposure-population figures a SAMPLED coverage note leaves
    # unreconciled: the all-principals total the note anchors on, the user
    # accounts among them, and the non-administrative subset. Sourced from the
    # SAME DomainUserReach SSOT the exposure figure uses, so the free and paid
    # tiers word the reconciliation identically. Empty unless sampled.
    _lite_coverage_view = merge_attack_path_coverage(domains.values())
    attack_path_coverage_reconciliation = ""
    if _lite_coverage_view.get("sampled") and domain_user_reach.ordinary_available:
        attack_path_coverage_reconciliation = exposure_population_reconciliation(
            exposure_source_count=_lite_coverage_view.get("exposure_source_count"),
            user_account_count=domain_user_reach.affected,
            ordinary_user_count=domain_user_reach.ordinary_affected,
        )

    # The report's primary upsell routes by the role+OS CTA lane, NEVER a hardcoded
    # /pro (CLAUDE.md § "Commercial CTA is ROLE- and OS-aware"). This document proved
    # compromise on the reader's OWN directory, so the reader is plausibly the org's
    # security owner (CISO/sysadmin) who buys the Enterprise platform, not the
    # pentester who buys the /pro CLI. Best-effort: resolve_cta_lane never raises.
    _report_lane = resolve_cta_lane()
    cta_lane_enterprise = _report_lane is CtaLane.ENTERPRISE

    # Re-derive each domain's cleanup-account revert verdict counts from the FINAL
    # change ledger before the scan-policy view is built, so the policy prose
    # ("made N changes, of which M are confirmed reverted") reads the same ledger
    # the environment-change disclosure does, not the scan-time counter captured
    # before the final revert pass confirmed the reverts. SSOT:
    # revert_permission.reconcile_report_coverage_verdicts. Mirrors the PRO SAR.
    from adscan_internal.services.revert_permission import (  # noqa: PLC0415
        reconcile_report_coverage_verdicts,
    )

    _lite_change_block = technical_report.get("environment_changes")
    reconcile_report_coverage_verdicts(
        domains.values(),
        _lite_change_block.get("changes")
        if isinstance(_lite_change_block, dict)
        else None,
    )

    model = LiteReportModel(
        workspace_name=workspace_name,
        domain_label=domain_label,
        domain_count=len(domain_names),
        discovered_domains=domain_scope.discovered,
        discovered_domains_note=format_discovered_domains_note(
            domain_scope, engagement_scope=engagement_scope
        ),
        generated_at=generated_at or _now_display(),
        verdict_figure=verdict_figure,
        verdict_text=verdict_text,
        verdict_tone=verdict_tone,
        verdict_unauthenticated_lead=verdict_unauthenticated_lead,
        verdict_reach=verdict_reach,
        verdict_not_executed=verdict_not_executed,
        beyond_scope_reach=tuple(beyond_scope_reach),
        priority_findings=counts.get("critical", 0) + counts.get("high", 0),
        paths_to_domain_compromise=inputs.paths_to_da,
        tier0_exposed=inputs.tier0_exposed,
        bottom_line=bottom_line,
        paths_coverage_sampled=coverage_sampled,
        paths_coverage_note=gettext(_SAMPLED_COVERAGE_NOTE) if coverage_sampled else "",
        # Charcoal-ink master mark: the document is set on warm bone paper.
        # ``brand_assets`` names its variants after the BACKGROUND, so the
        # light-paper mark is "light".
        brand_logo_svg=brand_logo_svg_markup("light"),
        favicon_data_uri=brand_favicon_data_uri("light"),
        score=score.score,
        score_label=_posture_band_label(score.label),
        score_tone=_score_tone(score.score),
        severity_counts=counts,
        severity_slices=build_severity_slices(counts),
        total_findings=sum(counts.values()),
        findings=tuple(findings),
        paths=tuple(path_rows),
        paths_total=paths_total,
        # Byte-identical to before: the omitted count is derived from how many
        # UNFOLDED routes the render represents (the top-slice count), NOT from the
        # folded row count — so the Axis-D fold, which only regroups those routes
        # into fewer rendered rows, never moves this figure (guardrail #1).
        paths_omitted=max(0, paths_total - rendered_routes),
        paths_rendered_routes=rendered_routes,
        paths_policy_extra=policy_extra,
        paths_folded=paths_folded,
        proven_paths=proven,
        paths_withheld_for_safety=sum(
            1 for _p in raw_paths if path_is_safety_abstention(_p)
        ),
        choke_points=build_choke_points(raw_paths),
        # Where the measured remediation plan comes from: the box that replaced
        # the scan-time "Start here" ranking (no route-cut figure, no
        # containment advice). TODO(WP-F): resolve the scan origin through
        # ``adscan_core.reporting.scan_origin`` once it lands; the LITE row is
        # the same for every origin, so the box does not depend on it here.
        remediation_box=sar_remediation_box(ORIGIN_UNKNOWN, EDITION_LITE, None),
        changes=build_change_disclosure(
            environment_changes
            if environment_changes is not None
            else resolve_environment_changes(
                report_block=technical_report.get("environment_changes")
            )
        ),
        partial_paths=partial,
        finding_assets=finding_assets,
        client_logo_uri=client_logo_uri,
        reference_environment=str(reference_environment or "").strip(),
        attack_path_coverage_statement=(_lite_coverage_view.get("statement") or ""),
        attack_path_coverage_reconciliation=attack_path_coverage_reconciliation,
        host_enrichment_coverage_statement=(
            merge_host_enrichment_coverage(domains.values()).get("statement") or ""
        ),
        guest_access_coverage_statement=(
            merge_guest_access_coverage(domains.values()).get("statement") or ""
        ),
        mssql_rce_coverage_statement=(
            merge_mssql_rce_coverage(domains.values()).get("statement") or ""
        ),
        operator_stop_statements=tuple(
            merge_operator_stop_coverage(domains.values()).get("statements") or ()
        ),
        operator_stop_heading=str(
            merge_operator_stop_coverage(domains.values()).get("heading")
            or gettext(_OPERATOR_STOP_HEADING_DEFAULT)
        ),
        resource_coverage_statement=(
            merge_resource_coverage(
                domains, exclude_stages=STAGES_DECLARED_ELSEWHERE
            ).get("statement")
            or ""
        ),
        resource_coverage_headline=(
            merge_resource_coverage(
                domains, exclude_stages=STAGES_DECLARED_ELSEWHERE
            ).get("headline")
            or ""
        ),
        host_reach_coverage=merge_host_reach_coverage(domains.values()),
        asset_scope_coverage=merge_asset_scope_coverage(domains) or {},
        scan_policy=_scan_policy_for_printed_paths(
            merge_scan_policy_coverage(domains.values()),
            policy_left_out,
            sum(1 for _p in raw_paths if record_has_policy_exclusion(_p)),
        ),
        scan_pacing=merge_scan_pacing(domains.values()),
        hardening=build_hardening_observed(domains, raw_paths),
        exposure_reach_pct=exposure_figure.pct,
        exposure_reach_available=exposure_figure.available,
        exposure_reach_label=exposure_figure.label,
        exposure_reach_sub=exposure_figure.sub,
        exposure_partial=_exposure_partial.partial,
        exposure_partial_statement=_exposure_partial.statement,
        # Most Exposed Accounts (IA v2): the transpose of the affected-user data,
        # from the SAME ``raw_paths`` (carrying ``meta.affected_users``) the reach
        # metric reads, via the import-safe ranking SSOT. The template omits the
        # sub-block when ``top_users`` is empty (no path carries an affected user).
        time_to_compromise=time_to_compromise,
        time_to_compromise_figures=time_to_compromise_figures,
        assessment_duration=assessment_duration,
        user_exposure=build_user_exposure_ranking(
            raw_paths, excluded_users=population_exclusions(domains)
        ),
        tier_glossary=build_tier_glossary_rows(),
        # The free report maps no framework; its methodology note still words
        # the absence as the assessor's decision when one was recorded.
        severity_methodology=severity_methodology_view(
            no_framework_applies=_no_framework_decision(technical_report),
            method_changed=method_changed_in_report(technical_report),
        ),
        # Endpoint defense, merged across domains by the shared SSOT. The free
        # report carries the two statements and the per-state counts; the
        # per-technique table stays in the paid deliverable.
        endpoint_defense=merge_endpoint_defense(
            domains.values() if isinstance(domains, dict) else ()
        ),
        cta_lane_enterprise=cta_lane_enterprise,
        cta_lane=str(getattr(_report_lane, "value", "pro")),
    )
    # The attack-path overview that opens the paths section: where the routes
    # start and the Tier 0 object each reaches. The same derivation the
    # deliverable and the platform use, over the same records.
    try:
        from adscan_internal.services.attack_path_overview import (  # noqa: PLC0415
            build_overview,
        )

        overview = build_overview(raw_paths, domain="")
    except Exception as exc:  # noqa: BLE001 - the overview never blocks the report
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        overview = None
    return replace(model, attack_path_overview=overview) if overview else model


# --- What the document says (measurement, never content) --------------------


@dataclass(frozen=True)
class ReportContentMetrics:
    """Counts describing what one rendered report SAYS.

    The report funnel already records that a document was produced. This
    records whether the document was worth producing, in the only two terms
    that matter to the reader:

    * how many findings name something the reader can act on
      (:attr:`findings_with_locator` against :attr:`findings_total`) — the work
      the deliverable pushes back onto the client's administrator;
    * how much of the proof survived the trip from the engine to the page
      (:attr:`paths_rendered_exploited` against the engine's own count) — the
      one claim the product is built on.

    Counts only. No hostname, path, account or finding title is ever carried
    here: this rides to an analytics backend, which learns the shape of a
    deliverable and nothing about the environment it describes.
    """

    findings_total: int = 0
    findings_with_affected_assets: int = 0
    findings_with_locator: int = 0
    findings_critical: int = 0
    findings_high: int = 0
    findings_medium: int = 0
    findings_low: int = 0
    #: Every path the document accounts for: the ones it renders in full plus
    #: the tail it discloses as "N more". Comparable to the engine's own count.
    paths_rendered_total: int = 0
    paths_rendered_exploited: int = 0
    paths_rendered_partial: int = 0

    def as_event_properties(self) -> dict[str, int]:
        """Return the counts as flat telemetry properties."""
        return {
            "findings_total": int(self.findings_total),
            "findings_with_affected_assets": int(self.findings_with_affected_assets),
            "findings_with_locator": int(self.findings_with_locator),
            "findings_critical": int(self.findings_critical),
            "findings_high": int(self.findings_high),
            "findings_medium": int(self.findings_medium),
            "findings_low": int(self.findings_low),
            "paths_rendered_total": int(self.paths_rendered_total),
            "paths_rendered_exploited": int(self.paths_rendered_exploited),
            "paths_rendered_partial": int(self.paths_rendered_partial),
        }


def derive_report_content_metrics(model: LiteReportModel) -> ReportContentMetrics:
    """Read the content counts off an already-built report model.

    Pure and free: every figure is already resolved on the model, so this adds
    no work to a render and cannot disagree with the document it describes.
    """
    counts = model.severity_counts if isinstance(model.severity_counts, dict) else {}
    assets = model.finding_assets or FindingAssetCoverage()
    return ReportContentMetrics(
        findings_total=int(model.total_findings),
        findings_with_affected_assets=int(assets.with_affected_assets),
        findings_with_locator=int(assets.with_locator),
        findings_critical=int(counts.get("critical", 0)),
        findings_high=int(counts.get("high", 0)),
        findings_medium=int(counts.get("medium", 0)),
        findings_low=int(counts.get("low", 0)),
        paths_rendered_total=int(model.paths_total),
        paths_rendered_exploited=int(model.proven_paths),
        paths_rendered_partial=int(model.partial_paths),
    )


# --- Rendering --------------------------------------------------------------


def figure_digits(value: float) -> str:
    """The digits of a percentage figure, in the active language's notation.

    ``45`` and ``12.5`` in English, ``45`` and ``12,5`` in Spanish: the shortest
    form that carries the value, which is what ``'%g'|format`` gave before the
    document had a language.

    The percent sign is NOT included. It lives in the template's own ``<small>``
    element, set smaller than the figure, so
    :func:`~adscan_core.reporting.i18n.format_percent_auto` cannot be used here:
    it returns the sign inside the string, which would move it out of that
    element and change the English render. The separator comes from the language
    registry, the same datum ``format_percent_auto`` reads.
    """
    separator = get_language(active_report_language()).numbers.decimal_separator
    return f"{float(value):g}".replace(".", separator)


def render_report_html(model: LiteReportModel) -> str:
    """Render the model to a single self-contained HTML string.

    The faces are declared as local ``adscan-font:`` references (see
    ``report_design.fonts``): the PDF engine answers them from the package, and
    nothing in the document ever reaches the network. The ``.html`` written to
    disk inlines them (see :func:`generate_lite_report_artifacts`).

    Args:
        model: The resolved report model.

    Returns:
        One HTML document with all CSS inline.
    """
    from adscan_internal.services.report_design.terminal import install_terminal  # noqa: PLC0415
    from adscan_internal.services.report_design.vendor_icon_catalog import install_vendor_icon  # noqa: PLC0415

    env = install_vendor_icon(
        install_report_i18n(
            install_terminal(Environment(autoescape=select_autoescape(["html", "xml"])))
        )
    )
    template = env.from_string(_TEMPLATE)
    return template.render(
        m=model,
        design_css=load_design_css(LITE_THEME),
        # Translated here, at render time, not where the constants are declared:
        # they are module-level, so translating at import would freeze whichever
        # language first imported this module.
        reference_environment_label=gettext(REFERENCE_ENVIRONMENT_LABEL),
        reference_environment_assurance=gettext(REFERENCE_ENVIRONMENT_ASSURANCE),
        figure_digits=figure_digits,
    )


def _attach_overview_diagram(model: LiteReportModel) -> LiteReportModel:
    """The model with its attack-path overview drawn, when it can be here."""
    if not model.attack_path_overview:
        return model
    try:
        from adscan_internal.services.report_diagrams.route_diagrams import (  # noqa: PLC0415
            render_overview_diagram,
        )

        svg, legend = render_overview_diagram(model.attack_path_overview)
    except Exception as exc:  # noqa: BLE001 - the report keeps its tables
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return model
    if not svg:
        return model
    return replace(
        model, attack_path_overview_svg=svg, attack_path_overview_legend=tuple(legend)
    )


def attach_route_diagrams(model: LiteReportModel) -> LiteReportModel:
    """Return the model with each printed route drawn as a diagram.

    Only the routes the document already prints are drawn (at most
    :data:`MAX_RENDERED_PATHS`), each from the record its row was built from,
    through the renderer the paid deliverable uses
    (``services/report_diagrams``). A route that cannot be drawn on this host
    keeps its row exactly as before: the step list is the content, the diagram
    a picture of it. Never raises.

    Args:
        model: A model from :func:`build_report_model`.

    Returns:
        The model with ``diagram_svg`` set on every drawn row and the key in
        ``path_diagram_legend``; the same model when nothing could be drawn.
    """
    model = _attach_overview_diagram(model)
    sources = [row.diagram_source for row in model.paths]
    if not model.paths or any(source is None for source in sources):
        return model
    try:
        from adscan_internal.services.report_diagrams.route_diagrams import (  # noqa: PLC0415
            merge_route_legends,
            render_route_diagrams,
        )

        diagrams = render_route_diagrams(sources)  # type: ignore[arg-type]
    except Exception as exc:  # noqa: BLE001 - the report keeps its step lists
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return model
    if not any(diagrams):
        return model
    paths = tuple(
        replace(row, diagram_svg=diagram.svg) if diagram is not None else row
        for row, diagram in zip(model.paths, diagrams)
    )
    return replace(
        model, paths=paths, path_diagram_legend=merge_route_legends(diagrams)
    )


# Page geometry for the PDF. The same values are declared in the template's
# ``@page`` rule, so the result is identical whichever of the two Chromium
# honours — and the generous bottom margin is the band the running footer is
# drawn into.
LITE_PDF_MARGIN: dict[str, str] = {
    "top": "13mm",
    "right": "12mm",
    "bottom": "16mm",
    "left": "12mm",
}


def _pdf_footer_template(domain_label: str) -> str:
    """Return the Chromium running-footer template for the PDF.

    Chromium renders header/footer templates in their own document, isolated
    from the page's stylesheet, and substitutes the ``pageNumber`` /
    ``totalPages`` spans. So every style has to be inline and every font has to
    be one the renderer always has.
    """
    return (
        '<div style="width:100%;box-sizing:border-box;padding:0 13mm;'
        "font-family:Helvetica,Arial,sans-serif;font-size:6.5pt;color:#968b7d;"
        "letter-spacing:0.09em;text-transform:uppercase;"
        "display:flex;justify-content:space-between;align-items:center;"
        '-webkit-print-color-adjust:exact;">'
        # The running footer's own line. ``&middot;`` is an entity Chromium
        # renders, so the message carries it as written and only the domain is
        # escaped before it goes in.
        + "<span>"
        + tr(
            "ADscan &middot; Active Directory Exposure Report &middot; {domain}",
            domain=escape(domain_label),
        )
        + "</span>"
        '<span><span class="pageNumber"></span> / <span class="totalPages"></span></span>'
        "</div>"
    )


def build_pdf_options(model: LiteReportModel) -> dict[str, Any]:
    """Return the engine options that paginate this report."""
    return {
        "format": "A4",
        "print_background": True,
        "prefer_css_page_size": True,
        "margin": dict(LITE_PDF_MARGIN),
        "display_header_footer": True,
        # An empty template still prints Chromium's default title/date header.
        "header_template": "<span></span>",
        "footer_template": _pdf_footer_template(model.domain_label),
    }


def render_report_pdf(
    model: LiteReportModel, *, html_text: Optional[str] = None
) -> bytes:
    """Render the report to PDF bytes through the shared Chromium engine.

    Same model, same template and the same design system as
    :func:`render_report_html` — the pagination lives in the shared print layer
    plus the template's ``@page`` rule, and the running footer in the engine
    options. The engine itself (``adscan_internal.services.report_engines``) is
    shared with the PRO deliverable kit: there is exactly one HTML-to-PDF
    implementation in ADscan.

    The faces come from the package through the engine, so the PDF reads in
    the same typography as the paid deliverable and the render makes no
    outbound connection, online or air-gapped.

    Args:
        model: The resolved report model.
        html_text: An already-rendered HTML string to use as-is.

    Returns:
        Raw PDF bytes.

    Raises:
        EngineRenderError: If Chromium is unavailable or the render fails.
    """
    from adscan_internal.services.report_engines import EngineRenderError, get_engine

    engine = get_engine("chromium")
    available, reason = engine.is_available()
    if not available:
        raise EngineRenderError(f"Chromium engine unavailable: {reason}")
    if html_text is None:
        html_text = render_report_html(model)
    return engine.render_pdf(
        html_text,
        base_url=None,
        options=build_pdf_options(model),
    )


# --- Orchestration (I/O) ----------------------------------------------------


def _compute_report_paths(
    workspace_dir: str, domains: list[str]
) -> list[dict[str, Any]]:
    """Compute and tag the per-domain canonical attack-path picture for the report.

    Derives each domain's paths from the reconciled attack graph via the shared
    SSOT :func:`~adscan_internal.services.report_attack_paths.compute_report_attack_paths`,
    the SAME domain-scoped computation the PRO kit uses — so both tiers show the
    same exposure. This deliberately does NOT read the interactive path snapshot:
    that file is a point-in-time projection of whatever query last wrote it (any
    scope/target, including a single-principal listing an operator was
    investigating), which is not the domain's exposure.
    Recomputing every time also makes the report deterministic. Each path is
    tagged with its ``_domain`` so a multi-domain report can label it.
    """
    from adscan_internal.services.report_attack_paths import (
        compute_report_attack_paths,
    )

    collected: list[dict[str, Any]] = []
    for domain in domains:
        for path in compute_report_attack_paths(workspace_dir, domain):
            if isinstance(path, dict):
                tagged = dict(path)
                tagged["_domain"] = domain
                collected.append(tagged)
    return collected


def _stamp_affected_assets(
    workspace_dir: str, domains: list[str], raw_paths: list[dict[str, Any]]
) -> bool:
    """Resolve each domain's affected assets into the technical report.

    Runs the tier-shared resolution seam
    (:func:`~adscan_internal.services.affected_assets_struct.stamp_workspace_affected_assets`)
    that the paid kit also calls, so a finding names the same object in both
    artifacts. Without this the free report knows a finding's title and severity
    but not which account, host or file it is about — which is the difference
    between a document a reader can act on and one they cannot.

    Best-effort by construction: the seam swallows its own failures, so a
    missing attack graph or an unwritable report leaves the findings unstamped
    and the document simply omits the assets.

    Returns:
        ``True`` when any domain's findings changed on disk.
    """
    from adscan_internal.services.affected_assets_struct import (
        stamp_workspace_affected_assets,
    )

    changed = False
    for domain in domains:
        domain_paths = [
            path for path in raw_paths if str(path.get("_domain") or "") == domain
        ]
        changed |= stamp_workspace_affected_assets(
            workspace_dir, domain, attack_paths=domain_paths or None
        )
    return changed


def _stamp_domain_assessments(
    workspace_dir: str, domains: list[str], raw_domains: Any = None
) -> bool:
    """Record the assessed/discovered verdict for each domain in the workspace.

    The tier-shared resolver decides (:func:`resolve_domain_assessment`) and the
    LITE-safe recorder persists, so both artifacts and ``adscan_web`` read one
    verdict rather than each re-inferring it from the absence of findings — which
    a genuinely clean assessed domain would also produce.

    Best-effort: an unreadable or unwritable workspace leaves no marker and the
    model falls back to the inference in
    :mod:`adscan_core.reporting.domain_scope`.

    Returns:
        ``True`` when the technical report was rewritten.
    """
    from adscan_internal.services.report_attack_paths import stamp_domain_assessment

    entries = raw_domains if isinstance(raw_domains, dict) else {}
    changed = False
    for domain in domains:
        if stamp_domain_assessment(workspace_dir, domain, entries.get(domain)):
            changed = True
    return changed


def _stamp_chokepoints(
    workspace_dir: str,
    domains: list[str],
    raw_paths: list[dict[str, Any]],
    raw_domains: Any = None,
) -> bool:
    """Stamp the choke-point cardinality block for each domain (LITE flow).

    The choke-point "Start here" section of the LITE report reads
    ``domains[<domain>]["chokepoint_cardinality"]["ranked_chokepoints"]``, which
    is computed and persisted by the tier-shared, LITE-safe SSOT
    :func:`~adscan_internal.services.chokepoint_cardinality.stamp_chokepoint_cardinality_for_domain`.
    In a PRO run the same seam is stamped by the PRO report service; but the LITE
    render flow never calls that path, so without this the community report's
    choke section renders empty. This mirrors the PRO seam's reachability
    derivation exactly (same graph load, same start-id + terminal builders, same
    ``bounded`` resolution) so both tiers produce the identical block.

    Seeds each domain's slice of ``raw_paths`` onto the in-memory report entry
    before stamping, exactly as ``_stamp_affected_assets`` filters on
    ``_domain``. Two of the block's sub-blocks are derived from the domain's
    attack paths — ``remediation_start_here`` (the client's "Start Here" work
    order) and ``user_exposure`` ("Most Exposed Accounts") — and only a PRO run
    ever populated ``attack_paths`` on the report entry, so a workspace scanned
    AND rendered in LITE used to persist a choke block with neither. The paid web
    CTEM reads both from the persisted block, and the PRO Playbook silently omits
    a domain that has no ``remediation_start_here``, so the two paid surfaces
    were the ones losing them. The seed is in-memory only: the stamp persists
    just its own block, so ``attack_paths: []`` stays on disk as designed.

    Always re-derives (``no_cache=True``), exactly like ``_stamp_exposure_kpis``:
    the render recomputes ``raw_paths`` fresh from the reconciled graph, and a
    block persisted in ``technical_report.json`` (by the scan-end seam, a PRO
    run, or a previous LITE render) may describe an EARLIER graph. The old
    skip-if-derived pre-check saved one graph load per domain and cost nothing
    else (every stamp derives from the same canonical listing), but it let a
    stale ranking outlive the graph it was computed from.

    Best-effort by construction: every domain is guarded, so a missing/unreadable
    attack graph leaves that domain's choke block absent and the document simply
    omits the section rather than failing generation.

    Returns:
        ``True`` when any domain's block was stamped to disk.
    """
    from types import SimpleNamespace

    from adscan_internal.services.chokepoint_cardinality import (
        resolve_choke_bounded,
        stamp_chokepoint_cardinality_for_domain,
    )

    entries = raw_domains if isinstance(raw_domains, dict) else {}
    changed = False
    for domain in domains:
        try:
            shell = SimpleNamespace(current_workspace_dir=str(workspace_dir))
            domain_data = entries.get(domain)
            if not isinstance(domain_data, dict):
                domain_data = {}
            # The paths this domain's "Start Here" and "Most Exposed Accounts"
            # sub-blocks are derived from. Already computed once for this render
            # by the shared report SSOT (``_compute_report_paths``), so this is a
            # filter, not a recompute.
            domain_data["attack_paths"] = [
                path for path in raw_paths if str(path.get("_domain") or "") == domain
            ]

            # Mirror the PRO seam: reachability is computed over the BASE attack
            # graph (load_attack_graph), normalizing the node dict->list shape,
            # then the real reachable value-terminal id set is used as the choke
            # scope. See report_service.ensure_report_attack_paths.
            from adscan_internal.services.attack_graph_service import (
                _resolve_domain_enabled_low_priv_user_start_ids,
                load_attack_graph,
            )
            from adscan_internal.services.attack_reachability import (
                compute_reachable_terminals,
            )

            graph = load_attack_graph(shell, domain)
            start_ids = _resolve_domain_enabled_low_priv_user_start_ids(
                shell, domain, graph
            )
            raw_nodes = graph.get("nodes")
            norm_graph = {
                "nodes": (
                    list(raw_nodes.values())
                    if isinstance(raw_nodes, dict)
                    else (raw_nodes or [])
                ),
                "edges": graph.get("edges") or [],
            }
            reachable_terminals = compute_reachable_terminals(
                norm_graph, start_node_ids=start_ids, target="all"
            )
            value_terminal_ids = {
                str(t.node_id) for t in reachable_terminals if t.node_id
            }
            if not value_terminal_ids:
                continue

            # The LITE flow has no scan-shell engine marker; the persisted
            # coverage block (H4) is the authoritative capped-run signal.
            bounded = resolve_choke_bounded(domain_data, engine_marker_bounded=False)
            stamp_chokepoint_cardinality_for_domain(
                shell=shell,
                domain=domain,
                norm_graph=norm_graph,
                value_terminals=value_terminal_ids,
                bounded=bounded,
                domain_data=domain_data,
                no_cache=True,
            )
            changed = True
        except Exception as exc:  # noqa: BLE001 - a report never fails on this
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return changed


def _stamp_exposure_kpis(
    workspace_dir: str,
    domains: list[str],
    raw_paths: list[dict[str, Any]],
    raw_domains: Any = None,
) -> bool:
    """Stamp the exposure-KPI block for each domain (LITE flow).

    The headline exposure figure of the LITE report reads
    ``domains[<domain>]["exposure_kpis"]["user_axis"]`` (via
    ``derive_domain_user_reach``), which is computed and persisted by the
    tier-shared, LITE-safe SSOT
    :func:`~adscan_internal.services.exposure_score_service.stamp_exposure_kpis_for_domain`.
    In a PRO run the same seam is stamped by the PRO report service; the LITE
    render flow never calls that path, so without this the community report's
    headline figure AND its user-reach verdict prose render empty. This mirrors
    ``_stamp_chokepoints`` exactly — same tier-shared SSOT, same idempotency.

    Always re-derives: the LITE render recomputes ``raw_paths`` fresh from the
    reconciled graph every run (``_compute_report_paths``) and renders once, so it
    re-derives the KPI block from those fresh paths (``no_cache=True``) rather than
    trust a persisted ``exposure_kpis`` block. A persisted block can be STALE across
    runs — a prior run wrote it, then an attack-path engine fix changed the exposure
    — and the old idempotency reuse kept rendering the pre-fix figure. The block is
    recomputed and the persisted copy overwritten on every render.

    Best-effort by construction: every domain is guarded inside the SSOT, so a
    missing/unreadable attack graph leaves that domain's block absent and the
    document degrades to an empty figure rather than failing generation.

    Returns:
        ``True`` when any domain's block was stamped to disk.
    """
    from types import SimpleNamespace

    from adscan_internal.services.exposure_score_service import (
        stamp_exposure_kpis_for_domain,
    )

    entries = raw_domains if isinstance(raw_domains, dict) else {}
    changed = False
    for domain in domains:
        try:
            shell = SimpleNamespace(
                current_workspace_dir=str(workspace_dir), domains_dir="domains"
            )
            domain_data = entries.get(domain)
            if not isinstance(domain_data, dict):
                domain_data = {}
            # The LITE render recomputes raw_paths fresh from the reconciled graph
            # every run (see _compute_report_paths — it never trusts the persisted
            # path snapshot, for determinism), and it renders ONCE per process, so
            # it must re-derive the KPI block from those fresh paths rather than
            # trust a persisted exposure_kpis block. A persisted block can be STALE
            # across runs — e.g. a prior run (or an older ADscan whose stamp had
            # coverage_mode=None) wrote it, then an attack-path ENGINE fix changed
            # the exposure, but the stale block survived the idempotency guard and
            # the headline figure kept rendering the pre-fix number. no_cache=True
            # bypasses the SSOT guard and overwrites the persisted block. (There is
            # no within-process double-stamp to dedup here: PRO's two-call report
            # flow is a separate process/tier; the LITE render stamps each domain
            # once.)
            summaries = [
                path for path in raw_paths if str(path.get("_domain") or "") == domain
            ]
            stamp_exposure_kpis_for_domain(
                shell,
                domain,
                summaries=summaries,
                domain_data=domain_data,
                no_cache=True,
            )
            # The SSOT persisted to disk; signal a re-read to the caller.
            if isinstance(domain_data.get("exposure_kpis"), dict):
                changed = True
        except Exception as exc:  # noqa: BLE001 - a report never fails on this
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return changed


@dataclass(frozen=True)
class LiteReportArtifacts:
    """What one LITE report generation produced.

    Both files come from the same model and the same template. The ``.html``
    always exists — it is the copy that opens anywhere with no reader and
    survives being forwarded. The ``.pdf`` is the copy that circulates through
    a mail gateway and lands in front of a board or an auditor; it is absent
    only when Chromium could not run, which never fails the generation.
    """

    html_path: str
    pdf_path: Optional[str] = None
    #: What the document says, in counts. Carried here so the instrumented
    #: caller can record it without re-reading the workspace or rebuilding the
    #: model. ``None`` only when the model could not be built.
    content: Optional[ReportContentMetrics] = None


def _stamp_report_sources(
    tr_path: Path, workspace_dir: str
) -> Optional[tuple[dict[str, Any], list[str], list[dict[str, Any]]]]:
    """Reconcile, compute and persist the report-time blocks the LITE model reads.

    Runs in the SOURCE language whatever language the report renders in:
    ``technical_report.json`` is a versioned contract the web platform and
    integrators read in English, and the blocks stamped here (affected assets,
    exposure KPIs, choke points, kit facts) carry prose. The document
    translates them on read, the way every kit document reading the file does.

    Returns:
        ``(technical_report, domain_names, raw_paths)``, or ``None`` when the
        report is unreadable.
    """
    from adscan_core.reporting.i18n import (  # noqa: PLC0415
        SOURCE_LANGUAGE,
        report_language_scope,
    )
    from adscan_internal.workspaces import read_json_file

    with report_language_scope(SOURCE_LANGUAGE):
        # Reconcile the findings against the attack graph BEFORE reading them.
        # The per-save sync during a scan normally leaves the two artifacts in
        # agreement; this is the backstop for a workspace produced by an earlier
        # build, so a document can never state a finding count that contradicts
        # the graph it renders paths from. Resolved against the same
        # ``workspace_dir`` the path computation and the affected-asset stamp
        # use, so all three read one workspace (a live scan's is the ``.run_*``
        # execution root, not the logical one).
        reconcile_workspace_attack_graph_findings(
            workspace_dir, technical_report_path=str(tr_path)
        )

        technical_report = read_json_file(str(tr_path))
        if not isinstance(technical_report, dict):
            print_error("The technical report is unreadable; cannot build the report.")
            return None

        domains = technical_report.get("domains")
        domain_names = (
            [str(d) for d in domains.keys() if isinstance(d, str) and d]
            if isinstance(domains, dict)
            else []
        )

        raw_paths = _compute_report_paths(workspace_dir, domain_names)

        # Record, per domain, whether this engagement actually enumerated it, so
        # the cover and the page footers count coverage rather than every domain
        # name the scan ever met. Resolved from the workspace (did the collector
        # produce a graph?) so a clean assessed domain is not mistaken for an
        # untouched one; the marker is persisted, so the PRO kit and the web read
        # the same verdict. Best-effort — the model falls back to inference.
        if _stamp_domain_assessments(workspace_dir, domain_names, domains):
            restamped_scope = read_json_file(str(tr_path))
            if isinstance(restamped_scope, dict):
                technical_report = restamped_scope

        # Resolve what each finding is ABOUT before the model is built. The seam
        # writes back to the workspace's technical report, so re-read it when it
        # changed rather than resolving a second time in memory.
        if _stamp_affected_assets(workspace_dir, domain_names, raw_paths):
            restamped = read_json_file(str(tr_path))
            if isinstance(restamped, dict):
                technical_report = restamped

        # Stamp the exposure-KPI block (path-axis + user-axis blast radius) for
        # each domain. The PRO report service computes+persists it in its own
        # attack-path seam; the LITE render flow never calls that path, so in a
        # LITE build (pro/ stripped) the block would be absent and the headline
        # exposure figure would render empty. This tier-shared, LITE-safe seam
        # produces the identical block. Idempotent — a domain a prior PRO run
        # already stamped is skipped. Re-read the report when anything was
        # written so the model reads the stamped block.
        if _stamp_exposure_kpis(
            workspace_dir,
            domain_names,
            raw_paths,
            technical_report.get("domains"),
        ):
            restamped_kpis = read_json_file(str(tr_path))
            if isinstance(restamped_kpis, dict):
                technical_report = restamped_kpis

        # Stamp the choke-point cardinality block ("Start here" remediation) for
        # each domain. The PRO report service computes+persists it in its own
        # attack-path seam; the LITE render flow never calls that path, so in a
        # LITE build (pro/ stripped) the block would be absent and the choke
        # section would render empty. This tier-shared, LITE-safe seam produces
        # the identical block. The already-computed paths go in with it, because
        # the "Start Here" work order and the "Most Exposed Accounts" sub-block
        # are derived from them and the paid web CTEM and the PRO Playbook read
        # both from this persisted block. Idempotent — a domain a prior PRO run
        # already stamped is skipped. Re-read the report when anything was
        # written so the model reads the stamped block.
        if _stamp_chokepoints(
            workspace_dir,
            domain_names,
            raw_paths,
            technical_report.get("domains"),
        ):
            restamped_choke = read_json_file(str(tr_path))
            if isinstance(restamped_choke, dict):
                technical_report = restamped_choke

        # Kit-facts SSOT — stamp the derived cross-document scalars onto the model
        # AFTER every source block (exposure_kpis, chokepoint) is present, so the
        # free report and the paid kit read ONE canonical value via
        # ``read_kit_fact`` instead of each re-deriving it. Mirrors the PRO seam in
        # ``report_service.ensure_report_attack_paths``. Best-effort; never raises.
        try:
            from adscan_core.reporting.kit_facts import build_kit_facts

            build_kit_facts(technical_report, workspace_dir)
        except Exception as exc:  # noqa: BLE001 - a report never fails on this
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

        return technical_report, domain_names, raw_paths


def generate_lite_report_artifacts(
    shell: Any,
    *,
    report_file: Optional[str] = None,
    output_path: Optional[str] = None,
    asked_for_the_kit: bool = False,
) -> Optional[LiteReportArtifacts]:
    """Generate the LITE exposure report as both HTML and PDF.

    Resolves the technical report + per-domain attack-path snapshots from the
    active workspace, builds the client-safe model, renders one self-contained
    ``.html`` file plus the paginated ``.pdf`` beside it, and prints a success
    panel with a short pointer to PRO. This is the single LITE render entry
    point behind the REPL ``generate_report`` / ``deliver`` verbs and
    ``adscan ci``.

    Args:
        shell: The active CLI shell (workspace context).
        report_file: Explicit path to ``technical_report.json``; defaults to the
            shell's resolved technical-report path.
        output_path: Explicit output ``.html`` path; defaults to a timestamped
            file at the workspace root. The PDF is written alongside it with a
            ``.pdf`` suffix.
        asked_for_the_kit: The operator typed ``deliver``, so the panel spells
            out what the paid kit adds instead of the one-line pointer.

    Returns:
        The produced artifacts, or ``None`` on failure (no workspace,
        unreadable report, or an HTML render/write error).
    """
    try:
        tr_path = (
            Path(report_file)
            if report_file
            else Path(_get_technical_report_path(shell))
        )
        if not tr_path.exists():
            print_error(
                "No scan data found yet. Run a scan first, then generate the report."
            )
            return None

        workspace_dir = str(
            getattr(shell, "current_workspace_dir", None) or tr_path.parent
        )

        stamped = _stamp_report_sources(tr_path, workspace_dir)
        if stamped is None:
            return None
        technical_report, domain_names, raw_paths = stamped

        workspace_name = str(
            getattr(shell, "current_workspace", None)
            or (domain_names[0] if domain_names else Path(workspace_dir).name)
        )

        # Read the write ledger from the live session first. The report renders
        # before the session ends, so the ``environment_changes`` block inside
        # technical_report.json is written LATER (at exit) and on a first run is
        # simply not there — reading it alone made a scan that minted machine
        # accounts and mutated templates tell the client nothing was touched.
        # Co-brand the masthead with the assessed client's own logo when one has
        # been stored for THIS workspace (--client-logo or the deliver picker). Shared SSOT resolves +
        # embeds it as a data-URI; empty string renders only the ADscan mark.
        from adscan_internal.services.client_logo import resolve_client_logo_data_uri

        changes_resolution = resolve_environment_changes(
            ledger=getattr(shell, "environment_change_ledger", None),
            workspace_dir=workspace_dir,
            report_block=technical_report.get("environment_changes"),
        )
        # The account population (union across in-scope domains) the remediation
        # reach filters to, so the free report's Start-Here reach counts the SAME
        # population the exposure KPI headlines and the paid/web surfaces use
        # (trust and managed service accounts excluded). Best-effort.
        from adscan_internal.services.chokepoint_cardinality import (  # noqa: PLC0415
            resolve_account_population_keys,
        )

        _lite_population: set[str] = set()
        for _dn in domain_names:
            _lite_population.update(resolve_account_population_keys(shell, _dn) or [])
        model = build_report_model(
            workspace_name=workspace_name,
            technical_report=technical_report,
            raw_paths=raw_paths,
            account_population=_lite_population or None,
            engagement_scope=load_engagement_scope(workspace_dir),
            environment_changes=changes_resolution,
            client_logo_uri=resolve_client_logo_data_uri(workspace_dir=workspace_dir),
            # How long this run took to reach proven domain compromise. The same
            # persisted record the paid kit reads, so the two tiers state one
            # duration. Absent on a workspace produced before the scan-outcome
            # seam wrote it, and the callout is then omitted.
            scan_summary=load_scan_summary(workspace_dir),
        )
        # Drawn here, not in the pure builder: laying a route out needs the
        # headless browser, and a host without one keeps the step lists.
        model = attach_route_diagrams(model)
        html_text = render_report_html(model)

        if output_path:
            out_path = Path(output_path)
        else:
            # A sortable machine stamp for the filename, not a date anyone
            # reads: the document's own dates go through ``format_datetime``
            # and filenames stay identical in every report language.
            stamp = f"{datetime.now():%Y%m%d_%H%M%S}"
            out_path = Path(workspace_dir) / f"{_REPORT_FILENAME_PREFIX}_{stamp}.html"

        out_path.parent.mkdir(parents=True, exist_ok=True)
        # The file on disk carries its faces inline, so it opens anywhere in
        # the report's own typography with no network and nothing beside it.
        out_path.write_text(embed_report_fonts(html_text), encoding="utf-8")

        pdf_path = _write_report_pdf(model, out_path)

        _print_report_ready_panel(
            str(out_path), pdf_path, asked_for_the_kit=asked_for_the_kit
        )
        return LiteReportArtifacts(
            html_path=str(out_path),
            pdf_path=pdf_path,
            content=derive_report_content_metrics(model),
        )
    except Exception as exc:  # noqa: BLE001 - report generation must never crash the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error("Failed to generate the exposure report.")
        return None


def generate_lite_html_report(
    shell: Any,
    *,
    report_file: Optional[str] = None,
    output_path: Optional[str] = None,
    asked_for_the_kit: bool = False,
) -> Optional[str]:
    """Generate the LITE exposure report and return the ``.html`` path.

    Thin wrapper over :func:`generate_lite_report_artifacts` for the callers
    that carry a single report path (the REPL verbs and ``adscan ci``). The
    ``.pdf`` is written alongside regardless; the HTML is what is returned
    because it is the artifact that always exists.
    """
    artifacts = generate_lite_report_artifacts(
        shell,
        report_file=report_file,
        output_path=output_path,
        asked_for_the_kit=asked_for_the_kit,
    )
    return artifacts.html_path if artifacts else None


def _write_report_pdf(model: LiteReportModel, html_path: Path) -> Optional[str]:
    """Write the PDF next to the HTML; return its path, or ``None`` on failure.

    Best-effort by design: the HTML is already on disk and is the artifact the
    operator was promised, so a missing Chromium degrades to "one file instead
    of two" rather than failing the whole generation. The traceback still
    reaches the debug log so the absence is diagnosable.
    """
    pdf_path = html_path.with_suffix(".pdf")
    try:
        pdf_path.write_bytes(render_report_pdf(model))
        return str(pdf_path)
    except Exception as exc:  # noqa: BLE001 - the HTML report stands on its own
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_warning(
            "The PDF copy of the exposure report could not be rendered; "
            "the self-contained HTML report was written."
        )
        return None


#: The post-generation panel's copy. Lines on the OPERATOR's terminal, which
#: stays English in every report language (spec § 6.8, § 12): the report is the
#: translated artifact, the shell that produced it is not. Held here as one
#: table, the same shape every other operator-facing copy block in the reporting
#: layer uses, so the report-language guards can see at a glance that none of it
#: is client copy.
_OPERATOR_COPY: dict[str, str] = {
    "panel_title": "Exposure report ready",
    "two_copies": (
        "Two copies of the same report. The PDF is the one that gets past a "
        "mail gateway and in front of a board; the HTML is self-contained and "
        "opens anywhere with no reader."
    ),
    "html_only": (
        "Self-contained HTML: no external files, so it survives being "
        "forwarded or attached to an email."
    ),
    "what_it_carries": (
        "It carries the exposure score, every finding with its severity and "
        "ATT&CK mapping, and the attack paths ADscan proved by executing them."
    ),
    "send_it": (
        "Send it to whoever owns the domain. Those paths stay open until "
        "someone closes them."
    ),
    "kit_lead": "This is the free exposure report. The client kit adds:",
    # "or", not "and": the kit carries the regimes the operator selects, never
    # all of them. Kept under 70 characters so the bullet does not wrap on an
    # 80-column terminal (see the same note on adscan_core.pro_upsell._KIT_ITEMS).
    "kit_item_report": "  Security Assessment Report mapped to DORA, NIS2, ENS or ISO 27001",
    "kit_item_remediation": "  Per-finding remediation your client's sysadmin can execute",
    "kit_item_playbook": "  AD Hardening Playbook",
    "kit_item_coverage": "  AD Control Coverage Report",
    "kit_item_branding": "  Your branding, not ours",
    "kit_close": "An evening of writing, or a ZIP at the end of the engagement.",
    "lane_enterprise": (
        "Validated continuously on your own domain, with a report your board "
        "and auditors can read: "
    ),
    "lane_partner": "Deliver this from your own platform or service: ",
    "lane_learn": "Step-by-step walkthroughs on public practice labs: ",
    "lane_pro": (
        "Client-ready version mapped to your engagement's regime, per-finding "
        "remediation and your own branding: "
    ),
}


def _print_report_ready_panel(
    path: str,
    pdf_path: Optional[str] = None,
    *,
    asked_for_the_kit: bool = False,
) -> None:
    """Print the post-generation success panel.

    Leads with what the operator GOT (the shareable files), then a single dim
    line naming the paid, client-ready version. Built from Rich ``Text`` objects
    (never markup strings) so an absolute path in the body can never be misread
    as Rich markup.

    This is a peak-value moment — the operator just received the free LITE
    report and is shown what the paid step adds — printed live at the
    operator's own prompt (never inside a document that could be forwarded
    to a stranger, unlike the report's internal ``lite_report`` CTA). So it
    routes by the persisted operator role like the launcher/deliver PRO
    gates: a buyer sees the Enterprise-demo link, a pentester (or unknown
    role) keeps the unchanged ``/pro`` link.
    """
    from rich.console import Group
    from rich.text import Text

    from adscan_core.rich_output import print_panel

    lane = resolve_cta_lane()
    placement = cta_placement_for_lane(lane, surface="report_ready_panel")

    # The PDF leads when it exists: it is the copy that gets forwarded onward.
    lines: list[Text] = []
    if pdf_path:
        lines.append(Text(pdf_path, style="bold"))
    lines.append(Text(path, style="bold"))
    lines.append(Text(""))

    lines.append(
        Text(_OPERATOR_COPY["two_copies" if pdf_path else "html_only"])
    )

    lines.extend(
        [
            Text(""),
            Text(_OPERATOR_COPY["what_it_carries"]),
            Text(""),
            Text(_OPERATOR_COPY["send_it"]),
            Text(""),
        ]
    )

    if asked_for_the_kit:
        # The operator typed `deliver`, not `report`. They asked for the client
        # kit by name, so they are owed a straight answer about what the kit is
        # rather than the one-line pointer the report on-ramps get. Same
        # artifact, fuller answer, because the intent expressed was different.
        lines.extend(
            [
                Text(_OPERATOR_COPY["kit_lead"]),
                Text(""),
                Text(_OPERATOR_COPY["kit_item_report"]),
                Text(_OPERATOR_COPY["kit_item_remediation"]),
                Text(_OPERATOR_COPY["kit_item_playbook"]),
                Text(_OPERATOR_COPY["kit_item_coverage"]),
                Text(_OPERATOR_COPY["kit_item_branding"]),
                Text(""),
                Text(_OPERATOR_COPY["kit_close"]),
                Text(""),
                Text(
                    cta_display_url(placement),
                    style=cta_link_style(placement),
                ),
            ]
        )
    else:
        # One dim line naming the next step for THIS operator's lane.
        if lane is CtaLane.ENTERPRISE:
            lead = _OPERATOR_COPY["lane_enterprise"]
        elif lane is CtaLane.PARTNER:
            lead = _OPERATOR_COPY["lane_partner"]
        elif lane is CtaLane.LEARN:
            lead = _OPERATOR_COPY["lane_learn"]
        else:
            lead = _OPERATOR_COPY["lane_pro"]
        lines.append(
            Text.from_markup(
                lead + cta_markup(placement, cta_display_url(placement)),
                style="dim",
            )
        )

    print_panel(
        Group(*lines), title=_OPERATOR_COPY["panel_title"], border_style="green"
    )


def find_latest_exposure_report(shell: Any) -> Optional[str]:
    """Return the newest generated exposure-report ``.html`` in the workspace.

    Used by the LITE ``deliver`` upsell so it can point at an already-generated
    report instead of telling the operator to generate one again. Best-effort:
    returns ``None`` when there is no workspace or no report yet.
    """
    try:
        workspace_dir = getattr(shell, "current_workspace_dir", None)
        if not workspace_dir:
            return None
        candidates = sorted(
            Path(str(workspace_dir)).glob(f"{_REPORT_FILENAME_PREFIX}_*.html"),
            key=lambda f: f.stat().st_mtime,
            reverse=True,
        )
        return str(candidates[0]) if candidates else None
    except Exception:  # noqa: BLE001 - best effort, absence is a valid answer
        return None


# --- Template (self-contained, inline CSS + inline SVG) ---------------------

_TEMPLATE = r"""<!DOCTYPE html>
<html lang="{{ report_lang }}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% trans domain=m.domain_label, generated=m.generated_at %}ADscan Exposure Report - {{ domain }} - {{ generated }}{% endtrans %}</title>
<meta name="description" content="{% trans domain=m.domain_label, generated=m.generated_at %}Active Directory exposure report for {{ domain }}, generated {{ generated }} with ADscan.{% endtrans %}">
{% if m.favicon_data_uri %}<link rel="icon" href="{{ m.favicon_data_uri }}">{% endif %}
<style>
{# The shared design system: theme tokens, reset and base type, the component
   grammar and the print rules. Same source the paid deliverable renders on.
   `safe` because it is bundled CSS, not user data — autoescaping it turns
   every child combinator into `&gt;` and silently kills those rules. #}
{{ design_css | safe }}
{{ terminal_css() }}

/* ═══════════════════════════════════════════════════════════════════════════
   Composition — this document only.

   A short report someone forwards to their manager. It opens on a masthead
   rather than a cover page, states its verdict in one sentence, and separates
   its sections with rules instead of boxes. Everything visual it uses beyond
   this file comes from the design system above.
   ═══════════════════════════════════════════════════════════════════════════ */

/* ── Sheet ──────────────────────────────────────────────────────────────── */
.sheet { max-width: 186mm; margin: 0 auto; }

@media screen {
  html, body { background: var(--bg-3); }
  /* A paper simulation, not a web page: the same document at the same scale,
     nudged up so body copy is comfortable on a laptop. `zoom` is the one
     property that scales absolute point sizes uniformly; where it is not
     supported the sheet simply renders at true A4 scale. */
  body { padding: 14mm 6mm 22mm; zoom: 1.12; }
  .sheet {
    background: var(--bg-0);
    padding: 14mm 14mm 16mm;
    box-shadow: 0 1px 2px rgba(28,24,21,.06), 0 12px 32px rgba(28,24,21,.09);
  }
}
@media screen and (max-width: 760px) {
  body { padding: 0; zoom: 1; }
  .sheet { padding: 10mm 6mm 12mm; box-shadow: none; }
}

/* ── Masthead ───────────────────────────────────────────────────────────── */
.masthead { border-top: 2px solid var(--accent); padding-top: 4mm; }
.masthead-row {
  display: flex; align-items: center; justify-content: space-between;
  gap: 6mm; margin-bottom: 9mm;
}
/* 11mm, the same physical size the paid deliverable sets its cover mark at, so
   the two tiers sign their work identically. At the previous 8mm the lockup's
   letterforms sat at roughly body-text height and the mark read as page
   furniture rather than as a signature on a document that gets forwarded to a
   CISO. It stays subordinate to the 30pt domain name below it, which is the
   headline. The running footer keeps the name as TEXT and gains no mark: a
   per-page logo band is brochure register, and this audience reads real
   penetration-test reports, which do not carry one. */
.masthead-mark { display: flex; align-items: center; gap: 5mm; }
.masthead-mark svg { display: block; height: 11mm; width: auto; }
.masthead-mark .wordmark {
  font-family: var(--font-serif); font-weight: 800; font-size: 18pt;
  letter-spacing: -0.4px; color: var(--text);
}
/* Co-brand lockup: a hairline divider then the client's own logo, set slightly
   smaller than the 11mm ADscan mark so ours stays the primary signature and the
   client's reads as "prepared for". object-fit keeps any aspect ratio intact and
   the max-width stops a wide wordmark from crowding the Confidential tag. */
.masthead-mark .cobrand-divider {
  display: inline-block; width: 1px; height: 9mm; background: var(--line-2);
}
.masthead-mark .client-logo {
  display: block; height: 9mm; width: auto; max-width: 56mm; object-fit: contain;
}
.masthead-tag {
  font-size: 6pt; font-weight: 700; letter-spacing: 0.24em;
  text-transform: uppercase; color: var(--text-4);
  border: 1px solid var(--line-2); border-radius: 999px; padding: 1.4mm 3mm;
  white-space: nowrap;
}
.doc-title {
  font-family: var(--font-serif); font-weight: 700;
  font-size: 30pt; line-height: 1.02; letter-spacing: -1.2px;
  color: var(--text); margin-top: 3mm; word-break: break-word;
}
.doc-standfirst {
  font-size: 9pt; color: var(--text-3); line-height: 1.55;
  margin-top: 3mm; max-width: 62ch;
}
.masthead .ds-meta { padding-bottom: 5mm; border-bottom: 1px solid var(--line-2); }

/* ── Reference-environment note (published samples only) ─────────────────
   Set as an apparatus note, not as content: it sits between the masthead and
   the verdict, at the smallest size in the document, so it answers "what am I
   looking at" without competing with the figure the page is built around.
   Kept whole across a page break — three lines of provenance split over two
   sheets would undercut the credibility it exists to establish. */
.refenv {
  margin-top: 3mm; page-break-inside: avoid; break-inside: avoid;
}
.refenv-k {
  font-family: var(--font-mono); font-size: 6pt; font-weight: 700;
  letter-spacing: 0.2em; text-transform: uppercase; color: var(--text-4);
  page-break-after: avoid; break-after: avoid;
}
/* Full column measure, matching the document's other apparatus type
   (.ds-fineprint): a narrower one would run this note to four or five lines
   and push the severity strip off page one, which lands it alone on page two. */
.refenv-t {
  font-size: 7.5pt; color: var(--text-3); line-height: 1.5;
  margin-top: 1.2mm;
}
/* The note pays for its own height instead of charging it to the page.
   Measured, because the arithmetic is the whole point: page one is 268mm of
   printable column and its last element ends at 259mm, so there are 9mm going
   spare and the note wants about 17. Left alone it evicts the severity strip,
   which then holds page two by itself — a worse defect than the one the note
   answers. So the cover's two largest gaps give back what the note takes.
   Scoped to the adjacent sibling, so a real report — which never renders the
   note — keeps its page-one rhythm to the millimetre. */
.refenv + .lede .ds-verdict { margin-top: 5mm; }
.refenv + .lede .ds-cols { margin-top: 6mm; }

/* ── Lede: the verdict, then the ledger ─────────────────────────────────── */
.lede { page-break-inside: avoid; }
/* The zero-credential lead, when present: the single most severe fact, set above
   the verdict in the critical colour. It takes the 12mm top margin so the verdict
   below tucks in under it rather than both claiming the gap. */
.lede .ds-verdict-lead {
  max-width: 40ch; margin-top: 12mm; margin-bottom: 0;
  font-family: var(--font-serif); font-weight: 800; font-size: 13.5pt;
  line-height: 1.3; letter-spacing: -0.2px; color: var(--critical);
}
.lede .ds-verdict-lead + .ds-verdict { margin-top: 4mm; }
/* Time to compromise: the one figure a board member repeats, so it opens the
   document and the duration itself is the largest thing in the sentence. Set in
   the serif at reading size rather than as a bare numeral in the figure strip —
   a duration only carries its meaning inside the sentence that says what it
   measured, and the strip beside it already holds the counts. The accent rail
   marks it as the document's lead statement without a second colour. */
.lede .ds-ttc { margin-top: 12mm; max-width: 52ch; padding-left: 4mm;
  border-left: 2px solid var(--critical); }
.lede .ds-ttc-t {
  margin: 0; font-family: var(--font-serif); font-weight: 800; font-size: 15pt;
  line-height: 1.28; letter-spacing: -0.3px; color: var(--text);
}
/* The duration is the figure the reader takes away, so it never breaks across
   two lines: "in 1" at the end of one line and "minute 33 seconds" on the next
   costs it most of its force. */
.lede .ds-ttc-t b { color: var(--critical); font-weight: 800; white-space: nowrap; }
.lede .ds-ttc-q {
  margin: 2.5mm 0 0; font-size: 7.5pt; line-height: 1.5; color: var(--text-3);
}
/* The lead statement already took the top gap, so the elements under it tuck in
   rather than both claiming 12mm. */
.lede .ds-ttc + .ds-verdict-lead,
.lede .ds-ttc + .ds-verdict,
.lede .ds-ttc-group + .ds-verdict-lead,
.lede .ds-ttc-group + .ds-verdict { margin-top: 6mm; }
/* Two proven starting positions: side by side, so the lede still fits its page. */
.lede .ds-ttc-pair { display: grid; grid-template-columns: 1fr 1fr; gap: 6mm; margin-top: 12mm; }
.lede .ds-ttc-pair .ds-ttc { margin-top: 0; max-width: none; }
.lede .ds-ttc-pair .ds-ttc-t { font-size: 11pt; line-height: 1.3; letter-spacing: -0.2px; }
.lede .ds-ttc-pair .ds-ttc-q { margin-top: 2mm; font-size: 7pt; }
.lede .ds-verdict { max-width: 30ch; margin-top: 12mm; }
.lede .ds-cols { margin-top: 12mm; }
.lede .ds-col { padding-top: 5mm; }

/* ── Sections ───────────────────────────────────────────────────────────── */
.ds-section { margin-top: 12mm; }
/* Page one is the executive page: masthead, verdict, ledger, bottom line and
   the severity split. The evidence starts on its own page — deliberately,
   rather than by accident of where the first table row happened to fall. */
.section-new-page { break-before: page; page-break-before: always; }

/* ── Keep-with-previous: no short trailing note orphaned onto a fresh page ──
   A small trailing note (the audit bridge under the tier table, the "how to
   read this" footnote under Start Here, the write-ledger note) is
   `break-inside: avoid`, so when it does not fit at the foot of a page it moves
   WHOLE to the next one. Following a table, it then lands ALONE on a near-blank
   sheet — a recurring class, not one render. Weld such a note to the block it
   explains from both sides, using `break-*: avoid`, the primitive this document
   already proves Chromium honours: the note asks not to break before it, and a
   table immediately followed by such a note asks not to break after it. The
   engine then pulls the table's tail forward with the note instead of leaving a
   blank page. Scoped to a note that ENDS its section, so a note mid-section is
   untouched. */
.ds-doc .ds-section > .ds-fineprint:last-child {
  break-before: avoid; page-break-before: avoid;
}
.ds-doc .ds-section > table:has(+ .ds-fineprint:last-child) {
  break-after: avoid; page-break-after: avoid;
}

/* ── Findings table ─────────────────────────────────────────────────────── */
.findings-table { table-layout: fixed; }
.findings-table th.col-finding { width: 42%; }
/* The severity cell carries the band, its figure, and the baseline reference
   beneath it when the rating was raised. The chip does not wrap, so the column
   is widened to hold "CRITICAL 9.5" rather than push it past the cell. */
.findings-table th.col-sev { width: 17%; }
.findings-table th.col-attck { width: 25%; }
.findings-table th.col-domain { width: 16%; }
.finding-name { font-weight: 600; color: var(--text); line-height: 1.35; }
.finding-cat {
  font-size: 7pt; letter-spacing: 0.1em; text-transform: uppercase;
  color: var(--text-4); margin-top: 0.8mm;
}
/* The one change that fixes the finding (catalog action line). */
.finding-fix { font-size: 8pt; color: var(--text-2); line-height: 1.45; margin-top: 1mm; }
.finding-fix-k {
  font-size: 6.5pt; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase;
  color: var(--text-3); margin-right: 1mm;
}
/* The objects a finding is about. Set in the mono stack because these are
   identifiers a reader copies into a console, and allowed to wrap mid-token so
   a long UNC path or FQDN cannot push the column open. */
.finding-assets {
  margin-top: 1.4mm; font-family: var(--font-mono); font-size: 6.8pt;
  line-height: 1.5; color: var(--text-2); overflow-wrap: anywhere;
}
.finding-asset + .finding-asset::before {
  content: "·"; color: var(--text-4); margin: 0 1.2mm;
}
.finding-assets-more { color: var(--text-4); margin-left: 1.2mm; }
/* Broadcast poisoning: the outcome in counts, under the finding name. */
.finding-poisoning { margin-top: 1.2mm; font-size: 7.2pt; line-height: 1.5; color: var(--text-2); }
/* Attack-step role group (who can exploit it / what it exposes / where the
   weakness lives): starts its own line, in the sans eyebrow style. */
.finding-asset-group {
  display: block; margin-top: 0.8mm; font-family: var(--font-sans);
  font-size: 5.8pt; font-weight: 700; letter-spacing: 0.6px;
  text-transform: uppercase; color: var(--text-4);
}
.finding-asset-group:first-child { margin-top: 0; }
.asset-tier {
  display: inline-block; font-family: var(--font-sans); font-weight: 700;
  font-size: 5.6pt; letter-spacing: 0.3px; text-transform: uppercase;
  padding: 0 1mm; border-radius: 1.4px; margin-right: 1mm; vertical-align: 0.5px;
  background: rgba(148,163,184,0.14); color: var(--text-4);
  border: 1px solid var(--line-2);
}
.asset-tier.t0 { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-bd); }
.asset-tier.t1 { background: var(--amber-bg); color: var(--amber); border-color: var(--amber-bd); }
.asset-role { font-family: var(--font-sans); font-size: 5.8pt; color: var(--text-4); font-style: italic; margin-left: 1mm; }
.asset-metric { font-family: var(--font-sans); font-size: 6.2pt; color: var(--text-3); margin-left: 1mm; }
/* Roasting per-account crack status — CRACKED is the proven credential recovery. */
.crack-badge {
  display: inline-block; font-family: var(--font-sans); font-weight: 700;
  font-size: 5.6pt; letter-spacing: 0.3px; text-transform: uppercase;
  padding: 0 1mm; border-radius: 1.4px; margin-left: 1mm; vertical-align: 0.5px;
  background: rgba(148,163,184,0.14); color: var(--text-4);
  border: 1px solid var(--line-2);
}
.crack-badge.crack-cracked, .crack-badge.crack-recovered_elsewhere { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-bd); }
.crack-badge.crack-attempted { background: var(--amber-bg); color: var(--amber); border-color: var(--amber-bd); }
.crack-badge.crack-time_capped { background: var(--amber-bg); color: var(--amber); border-color: var(--amber-bd); }
/* Directory-attribute secret, per row: AUTHENTICATED is the working credential;
   UNPROVEN is the value the directory refused for the account holding it. Shown
   only when one finding carries both. */
.secret-badge {
  display: inline-block; font-family: var(--font-sans); font-weight: 700;
  font-size: 5.6pt; letter-spacing: 0.3px; text-transform: uppercase;
  padding: 0 1mm; border-radius: 1.4px; margin-left: 1mm; vertical-align: 0.5px;
  background: rgba(148,163,184,0.14); color: var(--text-4);
  border: 1px solid var(--line-2);
}
.secret-badge.secret-authenticated { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-bd); }
.attck {
  display: inline-block; font-family: var(--font-mono); font-size: 6.5pt;
  color: var(--accent); border: 1px solid rgba(14,110,120,0.28);
  border-radius: 3px; padding: 0.4mm 1.4mm; margin: 0 1mm 1mm 0;
  white-space: nowrap;
}

/* ── Choke points ───────────────────────────────────────────────────────── */
.choke-table { table-layout: fixed; }
.choke-table th.col-rank { width: 7%; text-align: right; }
.choke-table th.col-tech { width: 43%; }
.choke-table th.col-paths { width: 32%; }
.choke-table th.col-princ { width: 18%; }
.choke-tech { font-weight: 600; color: var(--text); line-height: 1.35; }
.choke-n { font-family: var(--font-mono); font-weight: 600; color: var(--text-2); }
/* Structural-choke durability badge on a "Start here" fix (no alternate route). */
.ds-choke-badge {
  display: inline-block;
  margin-top: 3px;
  padding: 1px 7px;
  border: 1px solid var(--accent, #0E6E78);
  border-radius: 999px;
  font-size: 8pt;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--accent, #0E6E78);
  line-height: 1.4;
}
/* "Proven" pill on a "Start here" fix ADscan executed against the directory —
   the "validated, not estimated" signal. Filled (the structural-choke badge is
   outlined) so the eye lands on the fixes that close the most paths. Inline,
   so it also renders inside the caption and the "how to read this" note. */
.ds-proven-badge {
  display: inline-block;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--accent, #0E6E78);
  color: #fff;
  font-size: 7.5pt;
  font-weight: 700;
  letter-spacing: 0.04em;
  line-height: 1.6;
  vertical-align: 12%;
}
/* "Largest single reduction" pill on the "Start here" fix that removes the most
   attack paths, flagged where the proven-first order does not rank it #1. A filled
   warm amber, deliberately distinct from the teal proven/choke pills and the red
   critical accent: it highlights the single biggest lever without reading as a
   severity. */
.ds-largest-badge {
  display: inline-block;
  margin-top: 3px;
  padding: 1px 8px;
  border-radius: 999px;
  background: #B4690E;
  color: #fff;
  font-size: 8pt;
  font-weight: 700;
  letter-spacing: 0.02em;
  line-height: 1.4;
}

/* ── Hardening callout ───────────────────────────────────────────────────
   The one positive on the executive page: avenues configuration already
   closed. Built on the design system's green (the same hue the config-close
   status chip uses), a top accent rule not a side stripe, mirroring the .ds-note
   shape so it reads as the same family of aside. Kept whole across a page break
   so the positive is not split from its list. */
.hardening {
  border-top: 2px solid var(--green);
  border-bottom: 1px solid var(--line);
  background: rgba(47,111,79,0.05);
  padding: 4.5mm 5mm 5mm;
  page-break-inside: avoid; break-inside: avoid;
}
.hardening-k {
  font-size: 6.5pt; font-weight: 700; letter-spacing: 0.26em;
  text-transform: uppercase; color: var(--green); margin-bottom: 2.5mm;
}
.hardening-lead {
  font-family: var(--font-serif); font-size: 10.5pt; font-style: italic;
  line-height: 1.6; color: var(--text-2); max-width: 68ch; margin: 0;
}
ul.hardening-list { margin: 3mm 0 0; padding-left: 5mm; }
ul.hardening-list > li {
  font-size: 8.5pt; color: var(--text-2); line-height: 1.5; margin: 0 0 1.8mm;
}
.hardening-tech { font-weight: 700; color: var(--text); }

/* ── Tier legend ─────────────────────────────────────────────────────────
   The mandatory Tier 0/1/2 glossary. A hairline reference table, not a boxed
   card — the register the paid deliverable renders its legend in. */
.tier-table { table-layout: fixed; }
.tier-table th.col-tier { width: 26%; }
.tier-table th.col-tier-groups { width: 40%; }
.tier-table th.col-tier-meaning { width: 34%; }
/* The published severity method. Two columns, same hairline table as the tier
   legend it sits beside, so the reference pages read as one register. */
.sevmeth-table { table-layout: fixed; }
.sevmeth-sub { font-size: 10pt; margin: 5mm 0 2mm; }
.sevmeth-grid { margin-top: 3mm; font-size: 7.5pt; }
.sevmeth-grid caption { text-align: left; font-weight: 700; padding-bottom: 1mm; }
.sevmeth-grid td.mono, .ds-fineprint .mono { font-family: var(--font-mono); }
.sevmeth-table th.col-sevmeth-k { width: 26%; }
.sevmeth-table th.col-sevmeth-b { width: 74%; }
.tier-label { font-weight: 700; color: var(--text); line-height: 1.35; }
.tier-groups { font-size: 8pt; color: var(--text-2); line-height: 1.45; }
.tier-meaning { font-size: 8pt; color: var(--text-3); line-height: 1.45; }

/* The prioritized "Start here" remediation ranking (validated cut set). */
.ds-headline {
  font-family: var(--font-display); font-size: 11pt; font-weight: 600;
  color: var(--text); line-height: 1.4; margin: 0 0 3.5mm;
}
.remediation-table { table-layout: fixed; }
.remediation-table th.col-rank { width: 7%; text-align: right; }
.remediation-table th.col-object { width: 33%; }
.remediation-table th.col-target { width: 27%; }
.remediation-table th.col-rsev { width: 15%; }
.remediation-table th.col-routes { width: 18%; }
/* Inline "paths removed" bar in the Start Here impact cell: a proportional
   encode of each fix's all-status blast radius (the paths it removes), so the
   eye ranks impact at a glance without reading every prose line. Widths are
   normalised to the largest row, so the biggest lever (the row the "Largest
   single reduction" badge marks) is always the longest bar even when the
   proven-first order ranks it lower. The prose count stays below it. */
.impact-bar {
  height: 3px; border-radius: 999px; background: var(--line-2);
  margin: 0 0 1.8mm; overflow: hidden; page-break-inside: avoid;
}
.impact-bar > span {
  display: block; height: 100%; min-width: 2px;
  background: var(--accent); border-radius: 999px;
}

/* ── Attack paths ───────────────────────────────────────────────────────── */
.path + .path { margin-top: 5mm; }
.path {
  border-top: 1px solid var(--line-2); padding-top: 4mm;
  page-break-inside: avoid;
}
.path-head {
  display: flex; align-items: baseline; justify-content: space-between;
  gap: 4mm;
}
/* The status chip is the fixed element in this row and the route line is what
   gives: without this the chip was squeezed, wrapped to two lines and lifted
   itself off the baseline it shares with the path index. `min-width: 0` lets
   the left column actually shrink (a flex item defaults to min-width:auto and
   would otherwise push the chip instead of wrapping its own route line). */
.path-head > div { min-width: 0; }
.path-head > .chip { flex: none; }
/* Twelve paths can share one route line. The index makes each block
   referenceable in conversation ("path 07"), and the spine underneath is what
   actually tells them apart. */
.path-ix {
  font-family: var(--font-mono); font-size: 6.5pt; font-weight: 700;
  letter-spacing: 0.16em; color: var(--text-4); margin-bottom: 1.2mm;
}
.path-via {
  font-size: 7.5pt; color: var(--text-2); margin-top: 1.5mm; line-height: 1.45;
}
.path-via .ds-arrow { color: var(--accent); margin: 0 1mm; }
.path-accounts { font-size: 7.5pt; color: var(--text-2); margin-top: 1mm; line-height: 1.45; }
.path-more { font-size: 7.5pt; color: var(--text-4); margin-top: 2mm; }
/* The step technique reads as a lead-in to its own sentence, not as a label
   floating above it: same line, weight carries the distinction. */
.step-tech { font-weight: 700; color: var(--text); }
.omitted {
  margin-top: 6mm; padding: 3.5mm 4mm; background: var(--bg-1);
  border: 1px solid var(--line); font-size: 7.5pt; color: var(--text-3);
  line-height: 1.5;
}
.omitted b { color: var(--text-2); }
.empty { font-size: 8.5pt; color: var(--text-3); font-style: italic; }
.omitted a, .ds-fineprint a { color: var(--accent); font-weight: 600; text-decoration: none; }

/* Every command this document prints renders through terminal_block()
   (adscan_internal/services/report_design/terminal.py), the shared client
   command block; terminal_css() emits its stylesheet below the design system. */
/* One change still in place, grouped by why (shared outcome copy). */
.change-group { margin-top: 6mm; }
.change-group-t { font-size: 10pt; font-weight: 700; color: var(--text); display: flex; gap: 2mm; align-items: baseline; }
.change-group-n { font-family: var(--font-mono); font-size: 8pt; color: var(--text-3); font-weight: 400; }
.change-group-d { font-size: 8pt; color: var(--text-2); line-height: 1.5; margin: 1mm 0 0; }
.change-group-next { font-size: 8pt; color: var(--text); line-height: 1.5; margin: 1mm 0 0; }
.change-card {
  border: 1px solid var(--line); border-radius: 1.5mm; padding: 2.5mm 3mm; margin-top: 2.5mm;
  page-break-inside: avoid; break-inside: avoid;
}
.change-card-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2mm; }
.change-fail {
  margin-top: 1.6mm; padding: 1.6mm 2.2mm; border: 1px solid var(--critical-bd);
  background: var(--critical-bg); border-radius: 1mm; font-size: 7.5pt; line-height: 1.45;
  color: var(--text-2);
}
.change-fail b { color: var(--text); }
.change-fail ol { margin: 0.6mm 0 0 4mm; padding: 0; }
/* ── Change disclosure ──────────────────────────────────────────────────── */
.changes-caption {
  font-size: 6.5pt; font-weight: 700; letter-spacing: 0.2em;
  text-transform: uppercase; color: var(--text-4); margin-top: 7mm;
}
.changes-table { table-layout: fixed; margin-top: 2mm; }
.changes-table th.col-change { width: 26%; }
.changes-table th.col-object { width: 44%; }
.changes-table th.col-state { width: 30%; }
.change-obj {
  font-family: var(--font-mono); font-size: 7pt; color: var(--text-3);
  margin-top: 0.8mm; word-break: break-all; line-height: 1.35;
}
.change-detail { font-size: 7.5pt; color: var(--text-3); margin-top: 1mm; line-height: 1.4; }

/* ── Closing call to action ───────────────────────────────────────────────
   The report's highest-intent moment: the reader has just seen the domain fall.
   A thin footer line stranded on a near-blank last page wastes it. So the close
   is a back cover with real mass — an eyebrow, a benefit-led headline naming the
   outcome the next step delivers, one clear action, and the second door named
   for the other buyer. The provenance sign-off drops to a quiet rule beneath it.
   Kept whole so the ask is never split across a page break. */
.colophon { margin-top: 10mm; page-break-inside: avoid; }
.close { border-top: 2px solid var(--accent); padding-top: 6mm; }
.close-k {
  font-size: 6.5pt; font-weight: 700; letter-spacing: 0.24em;
  text-transform: uppercase; color: var(--accent); margin-bottom: 3mm;
}
.close-title {
  font-family: var(--font-serif); font-weight: 700;
  font-size: 17pt; line-height: 1.16; letter-spacing: -0.4px;
  color: var(--text); max-width: 32ch; margin: 0 0 4mm;
}
.close-lead {
  font-size: 9.5pt; color: var(--text-2); line-height: 1.6;
  max-width: 66ch; margin: 0 0 4.5mm;
}
.close-action {
  font-size: 10pt; color: var(--text); font-weight: 600;
  line-height: 1.55; margin: 0 0 3mm;
}
.close-secondary {
  font-size: 8.5pt; color: var(--text-3); line-height: 1.55;
  max-width: 66ch; margin: 0;
}
.close-action a, .close-secondary a {
  color: var(--accent); font-weight: 700; text-decoration: none;
}
.colophon-sign {
  margin-top: 9mm; padding-top: 3mm; border-top: 1px solid var(--line-2);
  font-size: 7pt; color: var(--text-4); line-height: 1.5;
}
.colophon-sign a { color: var(--text-3); font-weight: 600; text-decoration: none; }

/* ── Print ──────────────────────────────────────────────────────────────── */
/* Geometry, plus the sheet colour. The pagination behaviour lives in the
   shared print layer, and the running footer is drawn by the engine into the
   bottom margin (Chromium has no @page margin boxes), configured in
   LITE_PDF_MARGIN.

   The background belongs HERE and nowhere else. Chromium does not propagate
   the root element's background into the @page margin area, so a document
   whose paper colour is only set on html/body prints a warm text column
   floating on a white border — the artifact reads as a screenshot of a page
   rather than as a page. Declaring it on @page fills the whole sheet, which
   is why the paid deliverable is full-bleed. */
@page { size: A4; margin: 13mm 12mm 16mm; background: var(--bg-0); }
@media print {
  /* A hairline of inner clearance, because Chromium clips at the printable
     box: an element whose own border lands exactly ON that edge prints
     without it. That is how the old severity strip shipped a card with three
     sides, and it catches anything flush-right — a status chip, the
     Confidential pill, the severity bar. One millimetre costs nothing and
     closes the whole class. */
  .sheet { max-width: none; padding: 0 1mm; }
  .doc-title { font-size: 26pt; }
}
</style>
</head>
<body class="ds-doc">
<div class="sheet">

  <header class="masthead">
    <div class="masthead-row">
      <div class="masthead-mark">
        {# Trusted, bundled brand asset (adscan_internal/assets/logos), resolved
           through the shared brand_assets SSOT — safe to inline unescaped. #}
        {% if m.brand_logo_svg %}{{ m.brand_logo_svg | safe }}{% else %}<span class="wordmark" translate="no">ADscan</span>{% endif %}
        {# Assessed client's own logo, ALONGSIDE the ADscan mark (never replacing
           it — full white-label is a separate paid boundary). A data-URI, so the
           file stays self-contained and the mark survives the Chromium render. #}
        {% if m.client_logo_uri %}<span class="cobrand-divider" aria-hidden="true"></span><img class="client-logo" src="{{ m.client_logo_uri }}" alt="{% trans %}Client logo{% endtrans %}">{% endif %}
      </div>
      <div class="masthead-tag">{% trans %}Confidential{% endtrans %}</div>
    </div>

    <div class="ds-eyebrow">{% trans %}Active Directory Exposure Report{% endtrans %}</div>
    <h1 class="doc-title">{{ m.domain_label }}</h1>
    {# The second sentence must stay true for a THEORETICAL path as well as a
       validated one. It once read "every path below was walked by the scanner",
       which the badges contradicted on the same render (1 of 15 walked) and
       which the attack-paths section lead contradicted three pages later. State
       what is actually guaranteed: the paths are derived from this directory,
       and each step is labelled with how far it was taken. #}
    <p class="doc-standfirst">
      {% trans %}Where an attacker can get to from inside this environment, and how far.
      Every path below was mapped from the directory's own configuration; each
      step is labelled with what was proven and what was not.{% endtrans %}
    </p>

    <div class="ds-meta">
      <div>
        <div class="ds-meta-k">{% trans %}Report date{% endtrans %}</div>
        <div class="ds-meta-v">{{ m.generated_at }}</div>
      </div>
      <div>
        <div class="ds-meta-k">{% trans %}Scope{% endtrans %}</div>
        <div class="ds-meta-v">{% trans n=m.domain_count %}{{ n }} domain assessed{% pluralize n %}{{ n }} domains assessed{% endtrans %}</div>
      </div>
      <div>
        <div class="ds-meta-k">{% trans %}Findings{% endtrans %}</div>
        <div class="ds-meta-v">{{ m.total_findings }}</div>
      </div>
      <div>
        <div class="ds-meta-k">{% trans %}Produced with{% endtrans %}</div>
        <div class="ds-meta-v" translate="no">ADscan LITE</div>
      </div>
    </div>
  </header>

  {# Only a PUBLISHED SAMPLE carries this, and only because a stranger reading
     the document cold would otherwise place it themselves — a ten-account
     domain with characters out of a novel reads as a training lab, and reads
     as too small to say anything about a four-thousand-seat estate. Naming
     the environment first turns that from a doubt into the reason the sample
     exists: one document that shows every technique class. A real engagement
     can never reach this block; see LiteReportModel.reference_environment. #}
  {% if m.reference_environment %}
  <section class="refenv">
    <div class="refenv-k">{{ reference_environment_label }}</div>
    <p class="refenv-t">{{ m.reference_environment }}{{ sentence_gap }}{{ reference_environment_assurance }}</p>
  </section>
  {% endif %}

  <section class="lede">
    {# TIME TO COMPROMISE — the single most valuable fact this engagement
       produced, so it opens the document. The whole sentence (including the
       no-credential starting position, which is what makes the duration land)
       comes from the tier-shared SSOT, so the paid kit states it word for word.
       Omitted entirely on a run that did not reach compromise: that run has no
       time to compromise, and a zero or a dash in this slot would read as an
       instantaneous one. The emphasis uses the SSOT's own split of its sentence
       around the duration, so no wording and no string surgery lives here. #}
    {% set _ttc_figures = m.time_to_compromise_figures or ([m.time_to_compromise] if m.time_to_compromise else []) %}
    {% if _ttc_figures %}
    <div class="ds-ttc-group{% if _ttc_figures | length > 1 %} ds-ttc-pair{% endif %}">
    {% for _ttc in _ttc_figures %}
    <div class="ds-ttc">
      <p class="ds-ttc-t">{{ _ttc.headline_before }}<b>{{ _ttc.duration_text }}</b>{{ _ttc.headline_after }}</p>
      <p class="ds-ttc-q">{{ _ttc.qualifier }}</p>
    </div>
    {% endfor %}
    </div>
    {% endif %}
    {# The zero-credential lead: the single most severe fact, when a path to full
       domain compromise was proven from an unauthenticated foothold. It leads the
       verdict because "no account needed" outranks any count. Omitted otherwise. #}
    {% if m.verdict_unauthenticated_lead %}<p class="ds-verdict-lead">{{ m.verdict_unauthenticated_lead }}</p>{% endif %}
    <p class="ds-verdict">
      <span class="ds-verdict-n{% if m.verdict_tone == 'ok' %} ds-tone-ok{% endif %}">{{ m.verdict_figure }}</span>
      {{ m.verdict_text }}
    </p>
    {% if m.verdict_reach %}<p class="ds-verdict-sub">{{ m.verdict_reach }}</p>{% endif %}
    {% if m.verdict_not_executed %}<p class="ds-verdict-sub">{{ m.verdict_not_executed }}</p>{% endif %}

    <div class="ds-cols">
      {# The exposure figure, LABELLED so it can never read as the posture score
         beside it: the share of accounts with a validated path to Tier 0 — the
         product's thesis as a number, and the one figure shared with the paid
         deliverable and the platform. It is drawn as a percentage of exposed
         people, which runs the OPPOSITE way to the posture score (higher is
         worse here, higher is safer there), so its sub-line states its
         direction. The label and sub-line come from the model, which picks the
         ordinary-account share when the Tier split reconciled and the
         directory-wide share otherwise, matching the verdict sentence exactly.
         Omitted only when there is no reach to state at all. #}
      {% if m.exposure_reach_available %}
      <div class="ds-col">
        <div class="ds-figure-v{% if m.exposure_reach_pct %} critical{% endif %}">{{ figure_digits(m.exposure_reach_pct) }}<small>%</small></div>
        <div class="ds-figure-k">{{ m.exposure_reach_label }}</div>
        <div class="ds-figure-sub">{{ m.exposure_reach_sub }}</div>
      </div>
      {% endif %}
      <div class="ds-col">
        <div class="ds-figure-v{% if m.priority_findings %} critical{% endif %}">{{ m.priority_findings }}</div>
        <div class="ds-figure-k">{% trans %}High-priority findings{% endtrans %}</div>
        <div class="ds-figure-sub">{% trans critical=m.severity_counts['critical'], high=m.severity_counts['high'] %}{{ critical }} critical &middot; {{ high }} high{% endtrans %}</div>
      </div>
      <div class="ds-col">
        <div class="ds-figure-v{% if m.paths_to_domain_compromise %} critical{% endif %}">{{ m.paths_to_domain_compromise }}</div>
        <div class="ds-figure-k">{% trans %}Paths to full domain compromise{% endtrans %}</div>
        {% if m.paths_coverage_sampled %}
        <div class="ds-figure-sub">{{ m.paths_coverage_note }}</div>
        {% else %}
        <div class="ds-figure-sub">{% trans n=m.paths_total %}of {{ n }} identified attack path{% pluralize n %}of {{ n }} identified attack paths{% endtrans %}</div>
        {% endif %}
      </div>
      {# Posture, not exposure: this scale runs the other way (100 is healthy).
         Labelling it "exposure" inside a document called an Exposure Report is
         how a 2 gets read as "2% exposed, we are fine". The sub-line carries
         the exposure reading beside it so the two are never confused. #}
      <div class="ds-col">
        <div class="ds-figure-v{% if m.score_tone == 'critical' %} critical{% else %} accent{% endif %}">{{ m.score }}<small>/100</small></div>
        <div class="ds-figure-k">{% trans %}Posture score{% endtrans %}</div>
        <div class="ds-figure-sub">{% trans band=m.score_label %}{{ band }} &middot; higher is safer{% endtrans %}</div>
      </div>
    </div>
  </section>

  {% if m.exposure_partial %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k"><span class="chip info">{% trans %}Partial assessment{% endtrans %}</span> {% trans %}Not comparable with a complete scan{% endtrans %}</div>
      <div class="ds-note-t">{{ m.exposure_partial_statement }}</div>
    </div>
  </section>
  {% endif %}

  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Bottom line{% endtrans %}</div>
      <div class="ds-note-t">{{ m.bottom_line }}</div>
    </div>
  </section>

  {# Most Exposed Accounts (IA v2) — the transpose of the exposure figure above:
     which accounts the most compromise paths can REACH. A lighter version of the
     PRO sub-block: the top accounts named, then the rest collapsed to a count.
     "Can reach" (reachable) and "validated" (proven) kept separate. Every figure
     is passed through verbatim from build_user_exposure_ranking. #}
  {% if m.user_exposure and m.user_exposure.top_users %}
  <section class="ds-section">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Exposure{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}Most exposed accounts{% endtrans %}</h2>
      {% if m.user_exposure.uniform %}
      {# Uniform exposure: every ordinary account shares the identical profile, so
         a per-account ranking discriminates nothing and naming accounts to harden
         would mislead. State the population fact once; the fix is the shared chain,
         not a per-account control list. #}
      <p class="ds-section-lead">{{ m.user_exposure.population_statement }}</p>
      {% else %}
      <p class="ds-section-lead">
        {% trans n=m.user_exposure.total_exposed_users %}Of {{ n }} account a
        compromise path can reach, these are the most exposed. Make them a monitoring and hardening
        priority: add them to Protected Users, enforce administrative tiering, and deploy LAPS on
        the hosts they can reach.{% pluralize n %}Of {{ n }} accounts a
        compromise path can reach, these are the most exposed. Make them a monitoring and hardening
        priority: add them to Protected Users, enforce administrative tiering, and deploy LAPS on
        the hosts they can reach.{% endtrans %}
      </p>
      {% endif %}
    </div>
    {% if m.user_exposure.uniform %}
    <div class="ds-fineprint">
      {% trans %}Because every ordinary account is equally exposed, the fix is not a per-account
      control list: break the shared chain the whole population funnels through (see the
      attack paths in this report), enforce administrative tiering, and deploy LAPS on
      the hosts these accounts can reach.{% endtrans %}
    </div>
    {% else %}
    <table class="adscan-table remediation-table">
      <thead>
        <tr>
          <th class="col-rank">#</th>
          <th class="col-object">{% trans %}Account{% endtrans %}</th>
          <th class="col-routes">{% trans %}Compromise paths that reach it{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for u in m.user_exposure.top_users %}
        <tr>
          <td class="ds-rank">{{ loop.index }}</td>
          <td><div class="choke-tech">{{ u.name }}</div></td>
          <td>{% trans n=u.reachable_paths %}Can reach {{ n }} compromise path{% pluralize n %}Can reach {{ n }} compromise paths{% endtrans %}{% if u.proven_paths > 0 %}{% trans proven=u.proven_paths %}, {{ proven }} validated end to end{% endtrans %}{% endif %}.</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% if m.user_exposure.buckets %}
    <div class="ds-fineprint">
      {% for b in m.user_exposure.buckets %}{% if b.users %}{{ b.users | join(', ') }}{% else %}{% trans n=b.user_count %}{{ n }} further account{% pluralize n %}{{ n }} further accounts{% endtrans %}{% endif %}{% trans n=b.route_count %} each reach {{ n }} compromise route{% pluralize n %} each reach {{ n }} compromise routes{% endtrans %}{% if b.has_proven %}{% trans %}, some validated{% endtrans %}{% endif %}.{% if not loop.last %} {% endif %}{% endfor %}
    </div>
    {% endif %}
    {% endif %}
    {# The account count here ("a compromise path can reach") is a DIFFERENT measure
       from the total population assessed shown in the exposure figure above: it
       counts only the accounts that sit on at least one compromise path, so the two
       totals can differ by a small margin. Stated so the reader does not read the
       gap as a rounding error. #}
    <div class="ds-fineprint">
      {% trans %}&ldquo;Accounts a compromise path can reach&rdquo; counts the ordinary
      (non-administrative) accounts on at least one compromise route of any kind.
      The exposure figure at the top of this report counts the same accounts, but
      only those whose route reaches full domain compromise.{% endtrans %}
    </div>
  </section>
  {% endif %}

  {# ASSESSMENT DURATION — how long the whole run took, which is a different
     question from the time to domain compromise on the cover and therefore sits
     here, in the document's scope commentary, rather than competing with it. A
     reader needs this one to decide whether repeating the assessment fits a
     change window, so the sentence states that rather than just the figure. The
     label carries the distinction from the cover figure; neither renders in the
     other's slot. Rendered whenever the scan recorded a runtime, including on a
     run that compromised nothing: a clean assessment occupied the same window,
     and this is then the only time measurement the document can state. Wording
     comes from the tier-shared SSOT, so the paid kit says it word for word. #}
  {% if m.assessment_duration %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{{ m.assessment_duration.card_label }}</div>
      <div class="ds-note-t">{{ m.assessment_duration.statement }}</div>
    </div>
  </section>
  {% endif %}

  {# SCOPE AND METHOD: the scan policy and the assessment pace, the same
     sentences the paid kit prints (tier-shared SSOT views). One line each at the
     defaults; the full statement, and the excluded families, when a policy
     narrowed the run or the pace differed. #}
  {% if m.scan_policy and m.scan_policy.present %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Scan policy{% endtrans %}</div>
      <div class="ds-note-t">{% if m.scan_policy.prominent %}{{ m.scan_policy.statement }}{% if m.scan_policy.cleared_line %}{{ sentence_gap }}{{ m.scan_policy.cleared_line }}{% endif %}{% if m.scan_policy.families %}{{ sentence_gap }}{% trans %}The families it narrowed are{% endtrans %}{{ sentence_gap }}{% for f in m.scan_policy.families %}{{ f.label }} ({% trans excluded=f.excluded, total=f.total %}{{ excluded }} of {{ total }}{% endtrans %}){{ list_separator if not loop.last else full_stop }}{% endfor %}{% endif %}{% if m.scan_policy.routes_line %}{{ sentence_gap }}{{ m.scan_policy.routes_line }}{% endif %}{% if m.scan_policy.execution_line and not m.scan_policy.map_only %}{{ sentence_gap }}{{ m.scan_policy.execution_line }}{% endif %}{% else %}{{ m.scan_policy.headline }}{% endif %}{% if m.scan_policy.agreed_policy_line %}{{ sentence_gap }}{{ m.scan_policy.agreed_policy_line }}{% endif %}{% if m.scan_policy.scheduled_execution_line %}{{ sentence_gap }}{{ m.scan_policy.scheduled_execution_line }}{% endif %}{% if m.scan_policy.new_checks_line %}{{ sentence_gap }}{{ m.scan_policy.new_checks_line }}{% endif %}{% if m.scan_policy.password_attempts_line %}{{ sentence_gap }}{{ m.scan_policy.password_attempts_line }}{% endif %}{% if m.scan_policy.settings_line %}{{ sentence_gap }}{{ m.scan_policy.settings_line }}{% endif %}{% if m.scan_policy.operator_changes_line %}{{ sentence_gap }}{{ m.scan_policy.operator_changes_line }}{% endif %}{% if m.scan_policy.revert_permission_line %}{{ sentence_gap }}{{ m.scan_policy.revert_permission_line }}{% endif %}{% if m.scan_policy.reversal_capability and m.scan_policy.reversal_capability.present %}{% for forest in m.scan_policy.reversal_capability.forests %}{% for line in forest.lines %}{{ sentence_gap }}{{ line }}{% endfor %}{% endfor %}{% for line in m.scan_policy.reversal_capability.lines %}{{ sentence_gap }}{{ line }}{% endfor %}{% endif %}</div>
    </div>
    {# The excluded checks, one row each, from the same shared view the paid
       report renders, so both reports name the same excluded steps. #}
    {% if m.scan_policy.prominent and m.scan_policy.excluded %}
    <table class="adscan-table excluded-checks-table">
      <thead>
        <tr><th>{% trans %}Excluded check{% endtrans %}</th><th>{% trans %}Family{% endtrans %}</th><th>{% trans %}Group{% endtrans %}</th><th>{% trans %}What it means{% endtrans %}</th></tr>
      </thead>
      <tbody>
        {% for row in m.scan_policy.excluded %}
        <tr><td>{{ row.title }}</td><td>{{ row.family }}</td><td>{{ row.group or row.kind }}</td><td>{{ row.reason }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
    {% if m.scan_policy.excluded_omitted %}
    <p class="ds-note-t">{% trans n=m.scan_policy.excluded_omitted %}{{ n }} further excluded check is counted in the family table and not listed one by one.{% pluralize n %}{{ n }} further excluded checks are counted in the family table and not listed one by one.{% endtrans %}</p>
    {% endif %}
    {% endif %}
    {# Every attack step an operator decision kept from running, each with its
       own reason, from the same shared view the paid report renders. #}
    {% set ds = m.scan_policy.operator_decided_steps %}
    {% if ds and ds.present %}
    <p class="ds-note-t">{{ ds.summary }}</p>
    <table class="adscan-table excluded-checks-table">
      <thead>
        <tr><th>{% trans %}Attack step{% endtrans %}</th><th>{% trans %}From{% endtrans %}</th><th>{% trans %}To{% endtrans %}</th><th>{% trans %}Why it did not run{% endtrans %}</th></tr>
      </thead>
      <tbody>
        {% for row in ds.rows %}
        <tr><td>{{ row.title }}</td><td>{{ row.source }}</td><td>{{ row.target }}</td><td>{{ row.outcome }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
    {% endif %}
  </section>
  {% endif %}
  {% if m.scan_pacing and m.scan_pacing.present %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Assessment pace{% endtrans %}</div>
      <div class="ds-note-t">{{ m.scan_pacing.headline }}</div>
    </div>
  </section>
  {% endif %}

  {# NETWORK REACH: which enabled computers answered over the network from where
     the assessment ran, and which segments produced no answer at all. A
     computer the assessment could not reach is absent from every host-level
     section, so without this note it would read as checked and clean. Lighter
     than the paid kit (sentence plus vantage, no per-segment table); the
     sentence is the SAME one, from the tier-shared SSOT. #}
  {% if m.host_reach_coverage and m.host_reach_coverage.scope_statement %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Network reach{% endtrans %}</div>
      <div class="ds-note-t">{{ m.host_reach_coverage.scope_statement }}{% if m.host_reach_coverage.vantage_label %}{{ sentence_gap }}{{ m.host_reach_coverage.vantage_label }}{% endif %}{% if m.host_reach_coverage.idle_interfaces_label %}{{ sentence_gap }}{{ m.host_reach_coverage.idle_interfaces_label }}{% endif %}{% if m.host_reach_coverage.excluded_interfaces_label %}{{ sentence_gap }}{{ m.host_reach_coverage.excluded_interfaces_label }}{% endif %}</div>
    </div>
  </section>
  {% endif %}

  {# ENGAGEMENT SCOPE: the hosts and accounts the client asked ADscan to leave
     alone, or the only ones it was allowed to assess. An excluded object
     received no traffic and no action, so it is a declared coverage gap the
     client requested, never a finding and never clean. Lighter than the paid
     kit (the disclosure plus a short list, no full table); the sentences are
     the SAME, from the tier-shared SSOT. #}
  {% if m.asset_scope_coverage and m.asset_scope_coverage.present and m.asset_scope_coverage.statement %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Engagement scope{% endtrans %}</div>
      <div class="ds-note-t">{{ m.asset_scope_coverage.statement }}{% if m.asset_scope_coverage.dc_statement %}{{ sentence_gap }}{{ m.asset_scope_coverage.dc_statement }}{% endif %}{% if m.asset_scope_coverage.routes_statement %}{{ sentence_gap }}{{ m.asset_scope_coverage.routes_statement }}{% endif %}</div>
    </div>
    {% if m.asset_scope_coverage.rows %}
    <table class="ds-table">
      <thead>
        <tr><th>{% trans %}Excluded object{% endtrans %}</th><th>{% trans %}Type{% endtrans %}</th><th>{% trans %}Status{% endtrans %}</th></tr>
      </thead>
      <tbody>
        {% for row in m.asset_scope_coverage.rows %}
        <tr><td>{{ row.object }}{% if row.correlation %}<br>{{ row.correlation }}{% endif %}</td><td>{{ row.kind_label }}</td><td>{{ row.status_label }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
    {% if m.asset_scope_coverage.rows_omitted %}
    <p class="ds-note-t">{% trans n=m.asset_scope_coverage.rows_omitted %}{{ n }} further excluded object is counted in the figures above and not listed here.{% pluralize n %}{{ n }} further excluded objects are counted in the figures above and not listed here.{% endtrans %}</p>
    {% endif %}
    {% endif %}
    {# Objects ADscan could not confirm as within the scope and left alone: a
       separate population from the client's exclusions, each with what would
       settle it. #}
    {% if m.asset_scope_coverage.unconfirmed_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Not confirmed as within the scope{% endtrans %}</div>
      <div class="ds-note-t">{{ m.asset_scope_coverage.unconfirmed_statement }}{% if m.asset_scope_coverage.unconfirmed_routes_statement %}{{ sentence_gap }}{{ m.asset_scope_coverage.unconfirmed_routes_statement }}{% endif %}</div>
    </div>
    {% if m.asset_scope_coverage.unconfirmed_rows %}
    <table class="ds-table">
      <thead>
        <tr><th>{% trans %}Object left alone{% endtrans %}</th><th>{% trans %}What was missing{% endtrans %}</th><th>{% trans %}What would settle it{% endtrans %}</th></tr>
      </thead>
      <tbody>
        {% for row in m.asset_scope_coverage.unconfirmed_rows %}
        <tr><td>{{ row.object }}</td><td>{{ row.cause_label }}{% if row.correlation %}{{ sentence_gap }}{{ row.correlation }}{% endif %}</td><td>{{ row.remedy }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
    {% endif %}
    {% endif %}
    {% if m.asset_scope_coverage.unresolved_statement %}
    <p class="ds-note-t">{{ m.asset_scope_coverage.unresolved_statement }}</p>
    {% endif %}
    {# What became of each entry as it was written; an exclusion that matched
       nothing leads (engagement_scope.entry_rows_display). #}
    {% if m.asset_scope_coverage.entry_table %}
    <table class="ds-table">
      <thead>
        <tr><th>{% trans %}Scope entry, as written{% endtrans %}</th><th>{% trans %}List{% endtrans %}</th><th>{% trans %}What it matched{% endtrans %}</th><th>{% trans %}Outcome{% endtrans %}</th></tr>
      </thead>
      <tbody>
        {% for row in m.asset_scope_coverage.entry_table %}
        <tr><td>{{ row.value }}</td><td>{{ row.list_label }}</td><td>{{ row.matched_text }}</td><td><strong>{% if row.is_error %}{% trans %}Check this entry:{% endtrans %}{{ sentence_gap }}{% endif %}{{ row.outcome_label }}</strong>{{ full_stop }}{{ sentence_gap }}{{ row.statement }}</td></tr>
        {% endfor %}
      </tbody>
    </table>
    {% if m.asset_scope_coverage.entry_rows_omitted %}
    <p class="ds-note-t">{% trans n=m.asset_scope_coverage.entry_rows_omitted %}{{ n }} further scope entry is not listed here.{% pluralize n %}{{ n }} further scope entries are not listed here.{% endtrans %}</p>
    {% endif %}
    {% endif %}
  </section>
  {% endif %}

  {# A domain reached over a trust but never enumerated contributes to nothing
     above, so it is stated separately rather than counted as scope. Naming it
     is the useful part: it is the surface this engagement did not measure. #}
  {# Reach beyond the engagement scope: a route that compromised an in-scope
     domain continues into a domain the client excluded. Counted in none of the
     figures above; mapped, never executed, never hidden. #}
  {% if m.beyond_scope_reach %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Reach beyond your scope{% endtrans %}</div>
      {% for bs in m.beyond_scope_reach %}
      <div class="ds-note-t">{{ bs.sentence }}{{ sentence_gap }}{{ bs.gravity }}{{ sentence_gap }}({{ bs.routes_label }}{{ full_stop }})</div>
      {% endfor %}
    </div>
  </section>
  {% endif %}

  {% if m.discovered_domains_note %}
  <section class="ds-section">
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Not assessed{% endtrans %}</div>
      <div class="ds-note-t">{{ m.discovered_domains_note }}</div>
    </div>
  </section>
  {% endif %}

  <section class="ds-section">
    <div class="sev-bar-wrap">
      <div class="sev-bar-label">{% trans n=m.total_findings %}Severity distribution &middot; {{ n }} finding{% pluralize n %}Severity distribution &middot; {{ n }} findings{% endtrans %}</div>
      <div class="sev-bar">
        {% for s in m.severity_slices %}{% if s.count %}<div class="sev-bar-seg {{ s.key }}" style="width: {{ s.share }}%"></div>{% endif %}{% endfor %}
      </div>
      <div class="sev-legend">
        {% for s in m.severity_slices %}
        <div class="sev-legend-item"><span class="sev-legend-dot {{ s.key }}"></span>{{ s.label }} <span class="sev-legend-n">{{ s.count }}</span></div>
        {% endfor %}
      </div>
    </div>
  </section>

  {# The tier legend sits here, closing the executive summary page: it is reference
     that pairs with the severity distribution above (both answer "how do I read the
     rest of this document"), and placing it here fills what was an empty lower half
     of the page and gets the mandatory legend in front of the reader BEFORE the
     evidence uses the vocabulary. Trust infrastructure for an auditor: it
     pre-answers "how did you classify this?" and makes the Tier 0 direct-vs-
     escalation-capable split explicit — a Backup Operator is inside the same
     containment boundary as a Domain Admin. Content is the shared SSOT
     (compromise_class.tier_glossary), so the free report, the paid deliverable and
     the platform define the tiers identically. It flows on the executive page (no
     forced break) so it fills rather than opening a page of its own. #}
  {% if m.tier_glossary %}
  <section class="ds-section">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Reference{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}How assets are tiered{% endtrans %}</h2>
      <p class="ds-section-lead">
        {% trans %}The Microsoft tiered administration model. A tier is a containment boundary:
        compromise of any Tier&nbsp;0 asset can lead to control of the whole domain, whether
        directly or through one known escalation. This is how every object and path in this
        report is classified.{% endtrans %}
      </p>
    </div>
    <table class="adscan-table tier-table">
      <thead>
        <tr>
          <th class="col-tier">{% trans %}Tier{% endtrans %}</th>
          <th class="col-tier-groups">{% trans %}Who is in it{% endtrans %}</th>
          <th class="col-tier-meaning">{% trans %}What that means{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for t in m.tier_glossary %}
        <tr>
          <td><div class="tier-label">{{ t.label }}</div></td>
          <td class="tier-groups">{{ t.groups }}</td>
          <td class="tier-meaning">{{ t.meaning }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {# Why this tiering matters to an audit: it is the classification an assessor
       will ask ADscan to defend. Stating it here, before the evidence uses the
       vocabulary, is the trust move — and it fills the lower band of this page
       rather than opening the evidence on a half-empty one. #}
    <div class="ds-fineprint">
      {% trans %}<b>Why this matters to your audit.</b> An assessor's first question is how each
      object was classified. Two splits above answer it in advance: an escalation-capable
      Tier&nbsp;0 group (for example Backup or Account Operators) sits inside the same
      containment boundary as Domain Admins, because one known technique carries it to
      the domain; and a standard account with a validated path to Tier&nbsp;0 is the
      finding that matters, since that is your tiering being crossed rather than the
      directory's own hierarchy restated.{% endtrans %}
    </div>
  </section>
  {% endif %}

  {# How the severity this report counts by is arrived at. It belongs here, in
     the same reference register as the tier legend, because the counts above
     group findings by the CONTEXTUAL grade: what each technique is worth once
     this directory's own conditions are read, which is the grade the paid
     report and the platform count on as well. A figure published without its
     method is the figure an assessor queries first, and that is the whole
     reason this document rates on its own model rather than on a decimal
     nobody can recompute. Content is the shared SSOT
     (adscan_core.reporting.severity_methodology), consumed verbatim so the free
     and paid documents cannot define the grade differently. #}
  {% if m.severity_methodology and m.severity_methodology.finding %}
  <section class="ds-section">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Reference{% endtrans %}</div>
      <h2 class="ds-section-title">{{ m.severity_methodology.finding.heading }}</h2>
      {# The lead is the SSOT's own. The "what the counts group by" sentence it
         used to carry here is already on the third input below, two inches
         down the same block, and reading it twice in one breath is the kind of
         repetition a client notices. #}
      <p class="ds-section-lead">{{ m.severity_methodology.finding.lead }}</p>
    </div>
    <table class="adscan-table sevmeth-table">
      <thead>
        <tr>
          <th class="col-sevmeth-k">{% trans %}Input{% endtrans %}</th>
          <th class="col-sevmeth-b">{% trans %}What it reads{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for item in m.severity_methodology.finding.inputs %}
        <tr>
          <td><div class="tier-label">{{ item.name }}</div></td>
          <td class="tier-meaning">{{ item.body }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% if m.severity_methodology.bands and m.severity_methodology.bands.rows %}
    <table class="adscan-table sevmeth-table">
      <thead>
        <tr>
          <th class="col-sevmeth-k">{% trans %}Band{% endtrans %}</th>
          <th class="col-sevmeth-b">{% trans %}Score{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for row in m.severity_methodology.bands.rows %}
        <tr>
          <td><div class="tier-label">{{ row.label }}</div></td>
          <td class="tier-meaning">{{ row.range }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% endif %}
    {% if m.severity_methodology.finding.rules %}
    <div class="ds-fineprint">
      <b>{% trans %}What follows from it.{% endtrans %}</b>{{ sentence_gap }}{% for rule in m.severity_methodology.finding.rules %}{{ rule }}{{ sentence_gap if not loop.last }}{% endfor %}
    </div>
    {% endif %}
    {% set _inst = m.severity_methodology.instance %}
    {% if _inst %}
    {# The per-instance model, the same block the paid report prints, so a
       printed vector recomputes from this document alone. #}
    <h3 class="sevmeth-sub">{{ _inst.heading }}</h3>
    <div class="ds-fineprint">{{ _inst.lead }}{{ sentence_gap }}{{ _inst.composition }}</div>
    <table class="adscan-table sevmeth-table">
      <thead>
        <tr>
          <th class="col-sevmeth-k">{% trans %}Input{% endtrans %}</th>
          <th class="col-sevmeth-b">{% trans %}What it reads{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for item in _inst.inputs %}
        <tr>
          <td><div class="tier-label">{{ item.name }}</div></td>
          <td class="tier-meaning">{{ item.body }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% for line in _inst.formula %}<div class="ds-fineprint">{{ line }}</div>{% endfor %}
    <div class="ds-fineprint">{% for rule in _inst.rules %}{{ rule }}{{ sentence_gap if not loop.last }}{% endfor %}</div>
    <div class="ds-fineprint">{{ _inst.not_graded }}</div>
    {% for table in _inst.tables %}
    <table class="adscan-table sevmeth-grid">
      <caption>{{ table.title }}</caption>
      <thead><tr>{% for col in table.columns %}<th>{{ col }}</th>{% endfor %}</tr></thead>
      <tbody>
        {% for row in table.rows %}
        <tr>{% for cell in row %}<td{% if loop.index0 == 1 %} class="mono"{% endif %}>{{ cell }}</td>{% endfor %}</tr>
        {% endfor %}
      </tbody>
    </table>
    {% endfor %}
    {% if _inst.examples %}
    <h3 class="sevmeth-sub">{{ _inst.examples_heading }}</h3>
    {% for ex in _inst.examples %}
    <div class="ds-fineprint"><span class="mono">{{ ex.vector }}</span>{{ sentence_gap }}{% for line in ex.lines %}{{ line }}{{ sentence_gap if not loop.last }}{% endfor %}</div>
    {% endfor %}
    {% endif %}
    <div class="ds-fineprint">{{ _inst.version }}</div>
    {% endif %}
    {% if m.severity_methodology.method_change %}
    <div class="ds-fineprint">
      <b>{{ m.severity_methodology.method_change.heading }}{{ full_stop }}</b>{{ sentence_gap }}{{ m.severity_methodology.method_change.body }}
    </div>
    {% endif %}
    {# The paid report's "why no CVSS column appears" annex is deliberately NOT
       rendered here. It defends the absence of a score column against a
       regulated reader's expectation, which is a question the paid audit
       deliverable is asked and this document is not: this report prints no
       score column at all, and four paragraphs of regulatory argument would
       cost more of a nine-page document than the absence needs. What this
       document does owe the reader, the method behind the grade it counts by,
       is above. #}
  </section>
  {% endif %}

  {# Page-break bookkeeping for the post-executive page. The FIRST content section
     after the executive page opens a fresh page; every later section flows
     naturally. The positive hardening callout, when present, IS that first
     section — so it opens the page and the section after it does NOT force a
     second break, which is what previously stranded the callout alone at the top
     of an otherwise blank page. Each candidate section below forces its break
     only while this flag is still False, then sets it. #}
  {% set _page2 = namespace(broken=False) %}

  {# The one positive on the executive page. An attacker's avenue that this
     environment's own configuration closes with certainty is a finding worth
     stating in its own right: it names what the client already did right, which
     is what reads the document as an honest assessment rather than a list of
     only bad news. Doctrine (Exposure Validation): this is OBSERVED
     configuration, excluded from every score, and never a claim that a security
     PRODUCT detected or blocked anything. Shown only when an avenue was closed;
     the count is the shared cross-tier cardinality. It leads the post-executive
     page (rather than being wedged onto page one, where it does not fit, or
     orphaned onto its own blank page): it deliberately opens the page and the
     next section flows beneath it. #}
  {% if m.hardening.present %}
  <section class="ds-section section-new-page">
    {% set _page2.broken = True %}
    <div class="hardening">
      <div class="hardening-k">{% trans %}Attack surface already reduced{% endtrans %}</div>
      <p class="hardening-lead">
        {% trans n=m.hardening.count %}{{ n }} attacker avenue that would otherwise appear below is already
        closed by this environment's own configuration. ADscan observed the closure
        directly at the protocol level, so the avenue is
        not presently exploitable. This is hardening you already have.{% pluralize n %}{{ n }} attacker avenues
        that would otherwise appear below are already
        closed by this environment's own configuration. ADscan observed the closure
        directly at the protocol level, so the avenues are
        not presently exploitable. This is hardening you already have.{% endtrans %}
      </p>
      {% if m.hardening.rows %}
      <ul class="hardening-list">
        {% for a in m.hardening.rows %}
        <li>
          {% if a.technique %}<span class="hardening-tech">{{ a.technique }}.</span> {% endif %}{{ a.reason }}.
        </li>
        {% endfor %}
      </ul>
      {% endif %}
    </div>
  </section>
  {% endif %}

  {# ENDPOINT DEFENSE — the lighter, free-tier cut of the paid section. Carries
     the two statements and the per-state counts; the per-technique efficacy
     table stays in the Client Deliverable Kit. COUNTS, never a rate: ADscan
     examines the hosts a technique needed to reach, not the estate, so on a
     measured engagement (173 computers, 8 examined) both obvious percentages
     are false. Omitted entirely when no host was examined.
     SSOT: adscan_core.reporting.endpoint_defense. #}
  {% if m.endpoint_defense.present %}
    {# The finding before the methodology, from the same authored sentences the
       paid report prints. Nothing is softened; only the order changes. #}
    {% if m.endpoint_defense.verdict_lines %}
    <div class="ds-note">
      {% for line in m.endpoint_defense.verdict_lines %}
      <p style="margin:0 0 1.5mm 0"><b>{{ line }}</b></p>
      {% endfor %}
    </div>
    {% endif %}
  <section class="ds-section{% if not _page2.broken %} section-new-page{% endif %}">
    {% set _page2.broken = True %}
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Your own defences{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}Endpoint defence, as observed{% endtrans %}</h2>
      <p class="ds-section-lead">
        {{ m.endpoint_defense.coverage_statement }}
      </p>
    </div>
    <table class="adscan-table tier-table">
      <thead>
        <tr>
          <th class="col-tier">{% trans %}Observed state{% endtrans %}</th>
          <th class="col-tier-groups">{% trans %}Hosts{% endtrans %}</th>
          <th class="col-tier-meaning">{% trans %}What that means{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% if m.endpoint_defense.posture_counts.active %}
        <tr>
          <td><div class="tier-label">{% trans %}Observed active{% endtrans %}</div></td>
          <td class="tier-groups">{{ format_int(m.endpoint_defense.posture_counts.active) }}</td>
          <td class="tier-meaning">{% trans %}A product was running with real-time protection on when it was examined.{% endtrans %}</td>
        </tr>
        {% endif %}
        {% if m.endpoint_defense.posture_counts.installed_inactive %}
        <tr>
          <td><div class="tier-label">{% trans %}Installed, not active{% endtrans %}</div></td>
          <td class="tier-groups">{{ format_int(m.endpoint_defense.posture_counts.installed_inactive) }}</td>
          <td class="tier-meaning">{% trans %}Present but not protecting the host: the service is disabled, or real-time protection is off. This is protection the host appears to have and does not.{% endtrans %}</td>
        </tr>
        {% endif %}
        {% if m.endpoint_defense.posture_counts.none_detected %}
        <tr>
          <td><div class="tier-label">{% trans %}None detected{% endtrans %}</div></td>
          <td class="tier-groups">{{ format_int(m.endpoint_defense.posture_counts.none_detected) }}</td>
          <td class="tier-meaning">{% trans %}Examined, and no product was found. Not a statement that the host has none: a product ADscan does not recognise reads the same way.{% endtrans %}</td>
        </tr>
        {% endif %}
        {% if m.endpoint_defense.posture_counts.undetermined %}
        <tr>
          <td><div class="tier-label">{% trans %}Undetermined{% endtrans %}</div></td>
          <td class="tier-groups">{{ format_int(m.endpoint_defense.posture_counts.undetermined) }}</td>
          <td class="tier-meaning">{% trans %}The check did not complete, so protection here is unknown. Deliberately not counted as unprotected.{% endtrans %}</td>
        </tr>
        {% endif %}
        {% if m.endpoint_defense.posture_counts.not_assessed %}
        <tr>
          <td><div class="tier-label">{% trans %}Not examined{% endtrans %}</div></td>
          <td class="tier-groups">{{ format_int(m.endpoint_defense.posture_counts.not_assessed) }}</td>
          <td class="tier-meaning">{% trans %}ADscan did not examine endpoint protection on these hosts in this assessment, so nothing here says anything about them.{% endtrans %}</td>
        </tr>
        {% endif %}
      </tbody>
    </table>
    {# The capability class: which KINDS of product were active, counted from
       active products only. Lighter than the paid section (counts, no host
       rows) and never a protection grade. The Tier 0 recommendation is the
       same authored sentence the paid report prints; it names no host here.
       SSOT: adscan_core.reporting.endpoint_capability. #}
    {% if m.endpoint_defense.has_capability %}
    <table class="adscan-table tier-table">
      <thead>
        <tr>
          <th class="col-tier">{% trans %}Active on the host{% endtrans %}</th>
          <th class="col-tier-groups">{% trans %}Hosts{% endtrans %}</th>
          <th class="col-tier-meaning">{% trans %}What that means{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for row in m.endpoint_defense.capability_rows %}
        <tr>
          <td><div class="tier-label">{{ row.label }}</div></td>
          <td class="tier-groups">{{ format_int(row.hosts) }}</td>
          <td class="tier-meaning">{{ row.meaning }}</td>
        </tr>
        {% endfor %}
        {% for idle in m.endpoint_defense.inactive_rows %}
        <tr>
          <td><div class="tier-label">{{ idle.label }}</div></td>
          <td class="tier-groups">{{ format_int(idle.hosts) }}</td>
          <td class="tier-meaning">{{ idle.meaning }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    <div class="ds-fineprint">{{ m.endpoint_defense.capability_scope_note }}</div>
    {% endif %}
    {% if m.endpoint_defense.tier0_edr_recommendation.text %}
    <div class="ds-note">
      <p style="margin:0"><b>{% trans %}Recommendation.{% endtrans %}</b>{{ sentence_gap }}{{ m.endpoint_defense.tier0_edr_recommendation.text }}</p>
    </div>
    {% endif %}
    {% if m.endpoint_defense.has_efficacy %}
    <div class="ds-fineprint">
      <b>{% trans %}What the active products did.{% endtrans %}</b>{{ sentence_gap }}{{ m.endpoint_defense.efficacy_statement }}{{ sentence_gap }}
      {%- trans n=m.endpoint_defense.pairs_on_protected_hosts, hosts=format_int(m.endpoint_defense.pairs_on_protected_hosts) %}A technique that completed recovered credential material from a host whose
      product was active at the time, so the product did not stop it. A technique
      recorded as interrupted was cut off on every attempt, at the point where it
      read credential material; that is assessed with high confidence as the
      product interrupting it, which is neither a claim that the attack was
      blocked nor a detection. These figures count what happened; they do not
      say which host was which, nor whether either of them controls your
      domain, and confirming any of it in your own console needs the host and
      the time. The paid Client Deliverable Kit carries the
      {{ hosts }} host
      row
      behind these figures, each with that host's privilege tier and the
      UTC window to search.{% pluralize n %}A technique that completed recovered credential material from a host whose
      product was active at the time, so the product did not stop it. A technique
      recorded as interrupted was cut off on every attempt, at the point where it
      read credential material; that is assessed with high confidence as the
      product interrupting it, which is neither a claim that the attack was
      blocked nor a detection. These figures count what happened; they do not
      say which host was which, nor whether either of them controls your
      domain, and confirming any of it in your own console needs the host and
      the time. The paid Client Deliverable Kit carries the
      {{ hosts }} host
      rows
      behind these figures, each with that host's privilege tier and the
      UTC window to search.{% endtrans %}
    </div>
    {% endif %}
  </section>
  {% endif %}

  {# Where the scan-time "Start here" ranking used to be. This report diagnoses;
     how many attack paths each fix closes is measured only by a generated
     remediation plan, a PRO capability. Worded once by
     ``adscan_core.reporting.remediation_box`` for this report, the paid kit and
     the platform; no route-cut figure and no containment advice. #}
  {% if m.remediation_box %}
  {% set _plan_url = m.enterprise_url if m.cta_lane_enterprise else m.pro_url %}
  <section class="ds-section{% if not _page2.broken %} section-new-page{% endif %}">
    {% set _page2.broken = True %}
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Remediation plan{% endtrans %}</div>
      <h2 class="ds-section-title">{{ m.remediation_box.title }}</h2>
      <p class="ds-section-lead">{{ m.remediation_box.body }}</p>
      {% if m.remediation_box.offer_pro %}
      <p class="ds-section-lead"><a href="{{ _plan_url }}" translate="no">ADscan PRO</a></p>
      {% endif %}
    </div>
    <div class="ds-fineprint">{% trans %}Each finding below names the change that fixes it. They are ordered by severity, and no figure here claims how many attack paths a fix closes.{% endtrans %}</div>
  </section>
  {% endif %}

  {# No ranked fix list and no choke-point table: no scan-time surface ranks
     fixes by the routes they close (founder decision 2026-11-28). #}

  {# The tier legend now closes the executive summary page (moved up, above), so
     the evidence sections open a clean "Evidence" page of their own. #}
  <section class="ds-section section-new-page">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Evidence{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}Findings{% endtrans %}</h2>
      <p class="ds-section-lead">
        {% trans %}Each finding names the objects it affects and the MITRE ATT&amp;CK techniques it enables.
        A finding that names only the domain is one where no single object carries it.{% endtrans %}
      </p>
    </div>
    {% if m.findings %}
    <table class="adscan-table findings-table">
      <thead>
        <tr>
          <th class="col-finding">{% trans %}Finding &amp; affected assets{% endtrans %}</th>
          <th class="col-sev">{% trans %}Severity{% endtrans %}</th>
          <th class="col-attck" translate="no">ATT&amp;CK</th>
          {% if m.findings[0].domain %}<th class="col-domain">{% trans %}Domain{% endtrans %}</th>{% endif %}
        </tr>
      </thead>
      <tbody>
        {% for f in m.findings %}
        <tr>
          <td>
            <div class="finding-name">{{ f.title }}</div>
            <div class="finding-cat">{{ f.category }}</div>
            {% if f.fix %}<div class="finding-fix"><span class="finding-fix-k">{% trans %}Fix{% endtrans %}</span> {{ f.fix }}</div>{% endif %}
            {% if f.delegation_variant_label %}<div class="finding-cat"><b>{{ f.delegation_variant_heading }}</b>{{ sentence_gap }}{{ f.delegation_variant_label }}</div>{% endif %}
            {% if f.assets %}
            <div class="finding-assets">
              {%- for a in f.assets %}{% if a.role_group_label and (loop.first or a.role_group != loop.previtem.role_group) %}<span class="finding-asset-group">{{ a.role_group_label }}</span>{% endif %}<span class="finding-asset">{% if a.pair_endpoints and a.pair_endpoints|length == 2 %}{% for ep in a.pair_endpoints %}{% if ep.tier %}<span class="asset-tier {% if ep.tier == 'Tier 0' %}t0{% elif ep.tier == 'Tier 1' %}t1{% endif %}"{% if ep.tier_basis %} title="{{ ep.tier_basis }}"{% endif %}>{{ ep.tier }}</span>{% endif %}{{ ep.text }}{% if not loop.last %}{{ a.pair_connector }}{% endif %}{% endfor %}{% else %}{% if a.tier %}<span class="asset-tier {% if a.tier == 'Tier 0' %}t0{% elif a.tier == 'Tier 1' %}t1{% endif %}"{% if a.tier_basis %} title="{{ a.tier_basis }}"{% endif %}>{{ a.tier }}</span>{% endif %}{{ a.text }}{% endif %}{% if a.scope_note %}<span class="asset-metric">&middot; {{ a.scope_note }}</span>{% endif %}{% if a.metric %}<span class="asset-metric">&middot; {{ a.metric }}</span>{% endif %}{% if a.crack_label %}<span class="crack-badge crack-{{ a.crack_status }}">{{ a.crack_label }}</span>{% endif %}{% if a.secret_label %}<span class="secret-badge secret-{{ a.secret_status }}">{{ a.secret_label }}</span>{% endif %}{% if a.adcs_label %}<span class="asset-metric">&middot; {{ a.adcs_label }}</span>{% endif %}{% if a.role %}<span class="asset-role">{{ a.role }}</span>{% endif %}</span>{% endfor -%}
              {%- if f.assets_overflow %}<span class="finding-assets-more">{% trans n=f.assets_overflow %}and {{ n }} more{% pluralize n %}and {{ n }} more{% endtrans %}</span>{% endif -%}
            </div>
            {% endif %}
            {# The files this finding was read out of. ADscan may hold no copy of
               them, so the locator, the server and the reason are what lets the
               administrator open the file themselves. #}
            {# Broadcast poisoning: the outcome in counts only. The register of
               hosts, the names they looked up and the interfaces tested is the
               paid report's. #}
            {% if f.poisoning_outcome %}
            <div class="finding-poisoning">{{ f.poisoning_outcome }}{{ sentence_gap }}{% trans url=m.pro_url %}The <a href="{{ url }}">ADscan PRO</a> report lists each broadcasting host, the names it was looking for and the interfaces tested.{% endtrans %}</div>
            {% endif %}
            {% if f.files %}
            <ul class="finding-files">
              {%- for file in f.files %}
              <li><code>{{ file.locator }}</code>{{ file.suffix }}{{ full_stop }}{{ sentence_gap }}{{ file.reason }}{% if file.summary %}{{ sentence_gap }}{{ file.summary }}{% endif %}{% if file.likelihood %}{{ sentence_gap }}{{ file.likelihood }}{% endif %}{% if file.readers and file.readers.line %}{{ sentence_gap }}{{ file.readers.line }}{% endif %}{% if file.owner %}{{ sentence_gap }}{{ file.owner }}{% endif %}{% if file.action %}{{ sentence_gap }}{{ file.action }}{% endif %}</li>
              {%- endfor %}
              {%- if f.files_omitted_line %}<li class="finding-files-more">{{ f.files_omitted_line }}</li>{% endif -%}
              {%- if f.files_method_line %}<li class="finding-files-more">{{ f.files_method_line }}</li>{% endif -%}
            </ul>
            {% endif %}
          </td>
          {# The band the finding is COUNTED at, its ADscan vector, and the
             baseline band beneath it when this directory's own conditions raised
             the rating. No number is printed: the annex states the 0 to 100
             scale and the vector recomputes the score, so a 0 to 10 figure here
             would contradict it (auditor review 3, N4; spec decision 4). #}
          <td>
            <span class="chip {{ f.severity }}">{{ f.severity_label|lower }}</span>
            {% if f.severity_vector %}
            <div class="finding-baseline-ref" translate="no">{{ f.severity_vector }}</div>
            {% endif %}
            {% if f.severity_reach %}<div class="finding-baseline-ref">{{ f.severity_reach }}</div>{% endif %}
            {% if f.severity_method %}<div class="finding-baseline-ref">{{ f.severity_method }}</div>{% endif %}
            {% if f.once_confirmed %}<div class="finding-baseline-ref">{{ f.once_confirmed }}</div>{% endif %}
            {% if f.baseline_severity and not f.severity_vector %}
            <div class="finding-baseline-ref">{% trans band=f.baseline_severity_label|lower %}catalog baseline {{ band }}{% endtrans %}</div>
            {% endif %}
          </td>
          <td>
            {% for t in f.mitre %}<span class="attck" title="{{ t.name }}">{{ t.id }}</span>{% endfor %}
            {% if not f.mitre %}<span class="ds-muted">-</span>{% endif %}
          </td>
          {% if f.domain %}<td class="ds-muted">{{ f.domain }}</td>{% endif %}
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
    <p class="empty">{% trans %}No findings were recorded for this scan.{% endtrans %}</p>
    {% endif %}
  </section>

  <section class="ds-section">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Evidence{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}Attack paths{% endtrans %}</h2>
      <p class="ds-section-lead">
        {% if m.proven_paths %}{% trans n=m.proven_paths %}{{ n }} path validated end to end.{% pluralize n %}{{ n }} paths
        validated end to end.{% endtrans %}{{ sentence_gap }}{% endif %}{% if m.paths_withheld_for_safety %}{% trans n=m.paths_withheld_for_safety %}{{ n }} path
        confirmed and deliberately not executed, to avoid disrupting production.{% pluralize n %}{{ n }} paths
        confirmed and deliberately not executed, to avoid disrupting production.{% endtrans %}{{ sentence_gap }}{% endif %}{% trans %}Each step
        carries its honest outcome. A step that did
        not succeed is never attributed to a defensive control.{% endtrans %}
      </p>
    </div>
    {% if m.attack_path_coverage_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Coverage limit{% endtrans %}</div>
      <div class="ds-note-t">{{ m.attack_path_coverage_statement }}{% if m.attack_path_coverage_reconciliation %}{{ sentence_gap }}{{ m.attack_path_coverage_reconciliation }}{% endif %}</div>
    </div>
    {% endif %}
    {% if m.host_enrichment_coverage_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Host enrichment scope{% endtrans %}</div>
      <div class="ds-note-t">{{ m.host_enrichment_coverage_statement }}</div>
    </div>
    {% endif %}
    {% if m.guest_access_coverage_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Guest access scope{% endtrans %}</div>
      <div class="ds-note-t">{{ m.guest_access_coverage_statement }}</div>
    </div>
    {% endif %}
    {% if m.mssql_rce_coverage_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Database server scope{% endtrans %}</div>
      <div class="ds-note-t">{{ m.mssql_rce_coverage_statement }}</div>
    </div>
    {% endif %}
    {% if m.resource_coverage_statement %}
    <div class="ds-note">
      <div class="ds-note-k">{% if m.resource_coverage_headline %}{{ m.resource_coverage_headline }}{% else %}{% trans %}Assessment not completed{% endtrans %}{% endif %}</div>
      <div class="ds-note-t">{{ m.resource_coverage_statement }}</div>
    </div>
    {% endif %}
    {% if m.operator_stop_statements %}
    <div class="ds-note">
      <div class="ds-note-k">{{ m.operator_stop_heading }}</div>
      {% for _line in m.operator_stop_statements %}<div class="ds-note-t">{{ _line }}</div>{% endfor %}
    </div>
    {% endif %}
    {# Routes vs findings. When several routes reach the same target by the same
       technique from different footholds, ADscan shows the group once as one
       finding and names every foothold — so a finding below can stand for more
       than one route. Only appears when a fold actually happened, so a document
       with no fan-out is unchanged. #}
    {% if m.paths_folded %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Routes vs findings{% endtrans %}</div>
      <div class="ds-note-t">
        {% trans %}Some findings below are reachable from several different footholds by the
        same chain to the same target. ADscan groups each such fan-out into one
        finding and names every foothold it opens from, so a single finding can
        represent more than one attack route.{% endtrans %}
      </div>
    </div>
    {% endif %}
    {# The overview: where the routes start and the Tier 0 object each reaches,
       with how many routes run along each line. The same derivation and drawing
       as the paid deliverable. #}
    {% if m.attack_path_overview_svg %}
    <div class="ds-overview">
      <div class="ds-diagram">{{ m.attack_path_overview_svg|safe }}</div>
      <p class="ds-diagram-key-ref">{% trans %}Each line carries the attack paths that run from a starting point to the Tier 0 object they reach.{% endtrans %}</p>
      {% if m.attack_path_overview_legend %}
      <div class="ds-diagram-key">
        <div class="ds-diagram-key-row">
          {% for item in m.attack_path_overview_legend if item.kind == 'node' %}
          <div class="ds-diagram-key-item">{% if item.swatch %}<span class="ds-swatch-svg">{{ item.swatch|safe }}</span>{{ item.label }}{% else %}<span class="ds-swatch is-{{ item.form }}{{ ' is-ring' if item.ring }}" style="{% if item.ring %}border: 0.55mm solid {{ item.ring }}{% else %}background: {{ item.color }}{% endif %}"></span>{{ item.label }}{% endif %}</div>
          {% endfor %}
          {% for item in m.attack_path_overview_legend if item.kind == 'edge' %}
          <div class="ds-diagram-key-item">{% if item.swatch %}<span class="ds-swatch-svg">{{ item.swatch|safe }}</span>{% else %}<span class="ds-swatch-line" style="border-top: {{ '%.1f'|format(item.width) }}px {{ item.form }} {{ item.color }}; color: {{ item.color }}"></span>{% endif %}{{ item.label }}</div>
          {% endfor %}
        </div>
      </div>
      {% endif %}
    </div>
    {% endif %}
    {% if m.paths %}
    {% set diagram_key = namespace(shown=false) %}
    {% for p in m.paths %}
    <div class="path">
      <div class="path-head">
        <div>
          <div class="path-ix">{% trans index='%02d'|format(p.index) %}Path {{ index }}{% endtrans %}</div>
          <div class="ds-route">{{ p.source }}<span class="ds-arrow">&rarr;</span>{{ p.target }}</div>
          {% if p.via %}<div class="path-via">{% if p.steps %}{% set _steps = p.steps|length %}{% trans n=(_steps if not p.extra_steps else _steps + 1), count='%s%s'|format(_steps, '+' if p.extra_steps else '') %}{{ count }} step, via{% pluralize n %}{{ count }} steps, via{% endtrans %}{{ sentence_gap }}{% else %}{% trans %}Via{% endtrans %}{{ sentence_gap }}{% endif %}{{ p.via }}</div>{% endif %}
          {# SHORT reach label only. The full SSOT sentence opens with
             "Validated path to …" and would contradict the status chip on the
             same line for a theoretical or partially-validated path. #}
          <div class="ds-reach">{{ p.reach_label_short }}{% if p.domain %} &middot; {{ p.domain }}{% endif %}</div>
          {% if p.via_accounts_note %}<div class="path-accounts">{{ p.via_accounts_note }}</div>{% endif %}
          {% if p.origin_footholds_summary %}<div class="path-accounts">{{ p.origin_footholds_summary }}</div>{% endif %}
          {% if p.also_reaches_summary %}<div class="path-accounts">{{ p.also_reaches_summary }}</div>{% endif %}
          {% if p.policy_unlock_line %}<div class="path-accounts">{{ p.policy_unlock_line }}</div>{% endif %}
        </div>
        <span class="chip {{ p.status_tone }}">{{ p.status_label }}</span>
      </div>
      {# The route drawn as a chain: a picture of the steps listed below it,
         by the engine and palette the paid deliverable uses. The first drawn
         route carries the key for every shape and line any route draws; the
         later ones point back at it rather than repeat it. #}
      {% if p.diagram_svg %}
      <div class="ds-diagram">{{ p.diagram_svg|safe }}</div>
      {% if not diagram_key.shown and m.path_diagram_legend %}
      {% set diagram_key.shown = true %}
      <div class="ds-diagram-key">
        <div class="ds-diagram-key-row">
          {% for item in m.path_diagram_legend if item.kind == 'node' %}
          <div class="ds-diagram-key-item">{% if item.swatch %}<span class="ds-swatch-svg">{{ item.swatch|safe }}</span>{{ item.label }}{% else %}<span class="ds-swatch is-{{ item.form }}{{ ' is-ring' if item.ring }}{{ ' is-in-place' if item.in_place }}{{ ' is-state-' ~ item.state if item.state }}" style="{% if item.ring %}border: 0.55mm solid {{ item.ring }}{% elif item.state in ('access', 'access_mapped') %}border-color: {{ item.color }}{% elif not item.in_place and not item.state %}background: {{ item.color }}{% endif %}"></span>{{ item.label }}{% endif %}</div>
          {% endfor %}
          {% for item in m.path_diagram_legend if item.kind == 'edge' %}
          <div class="ds-diagram-key-item">{% if item.swatch %}<span class="ds-swatch-svg">{{ item.swatch|safe }}</span>{% else %}<span class="ds-swatch-line{{ ' is-tee' if item.marker == 'tee' }}" style="border-top: {{ '%.1f'|format(item.width) }}px {{ item.form }} {{ item.color }}; color: {{ item.color }}"></span>{% endif %}{{ item.label }}</div>
          {% endfor %}
        </div>
        <div class="ds-diagram-key-ref">{% trans %}Every route diagram in this report uses these shapes and lines.{% endtrans %}</div>
      </div>
      {% elif diagram_key.shown %}
      <div class="ds-diagram-key-ref">{% trans %}Shapes and lines are explained under the first route diagram.{% endtrans %}</div>
      {% endif %}
      {% endif %}
      {% if p.steps %}
      <ol class="ds-steps">
        {% for s in p.steps %}
        <li>
          <span class="ds-step-txt">{% if s.technique %}<span class="step-tech">{{ s.technique }}.</span> {% endif %}{{ s.narrative }}</span>
          <span class="chip {{ s.status_tone }} ds-step-status">{{ s.status_label }}</span>
          {% if s.not_executed_label %}<span class="chip ds-step-status">{{ s.not_executed_label }}</span>{% endif %}
          {% if s.status_reason %}<div class="ds-step-reason">{{ s.status_reason }}</div>{% endif %}
          {%- for c in s.credential_phrases %}<div class="ds-step-reason">{{ c }}</div>{% endfor %}
          {% if s.delegation_variant_label %}<div class="ds-step-reason"><b>{{ s.delegation_variant_heading }}</b>{{ sentence_gap }}{{ s.delegation_variant_label }}</div>{% endif %}
          {%- if s.capture_line %}<div class="ds-step-reason">{{ s.capture_line }}</div>{% endif %}
        </li>
        {% endfor %}
      </ol>
      {% if p.extra_steps %}<div class="path-more">{% trans n=p.extra_steps %}+ {{ n }} further step in this path.{% pluralize n %}+ {{ n }} further steps in this path.{% endtrans %}</div>{% endif %}
      {% endif %}
    </div>
    {% endfor %}
    {% if m.paths_omitted %}
    <div class="omitted">
      <b>{% trans n=m.paths_omitted %}{{ n }} further path is not printed here.{% pluralize n %}{{ n }} further paths are not printed here.{% endtrans %}</b>{{ sentence_gap }}
      {%- if m.paths_folded %}{% trans routes=m.paths_rendered_routes - m.paths_policy_extra, total=m.paths_total, grouped=m.paths|length %}This document shows the {{ routes }} highest-impact routes of {{ total }}, grouped into the {{ grouped }} findings above (routes reaching the same target from different footholds are shown once);{% endtrans %}{% else %}{% trans shown=m.paths_rendered_routes - m.paths_policy_extra, total=m.paths_total %}This document shows the {{ shown }} highest-impact of {{ total }};{% endtrans %}{% endif %}{{ sentence_gap }}
      {%- if m.paths_policy_extra %}{% trans n=m.paths_policy_extra %}it also prints {{ n }} more path that includes a step your scan policy excluded;{% pluralize n %}it also prints {{ n }} more paths that include a step your scan policy excluded;{% endtrans %}{{ sentence_gap }}{% endif %}
      {%- trans url=m.pro_url %}the rest reach the same or lower severity. Every one of them is in the scan data on disk,
      and the full set is enumerated path by path in the
      <a href="{{ url }}">ADscan PRO</a> deliverable.{% endtrans %}
    </div>
    {% endif %}
    {% else %}
    <p class="empty">{% trans %}No attack paths were materialised for this scan.{% endtrans %}</p>
    {% endif %}
    <div class="ds-fineprint">
      {% trans %}<b>Status legend.</b> Validated: proven end to end. Partially Validated: at
      least one step proven. Attempted: tried, did not complete. Not Executed for Safety:
      deliberately not run to avoid disruption. Attack Surface Reduced: an avenue
      observed closed by configuration. Not Assessed: outside this scan's coverage.
      Theoretical: derived from configuration, not executed.{% endtrans %}
    </div>
  </section>

  {# Written whether or not this run touched anything. A section that appears
     only when something went wrong teaches the reader that its absence means
     nothing was checked; a clean run is a statement the client is owed in
     writing. Buckets, labels and status vocabulary come from the cleanup
     ledger SSOT. #}
  <section class="ds-section">
    <div class="ds-section-head">
      <div class="ds-eyebrow">{% trans %}Accountability{% endtrans %}</div>
      <h2 class="ds-section-title">{% trans %}Changes made to your environment{% endtrans %}</h2>
      <p class="ds-section-lead">
        {% trans %}Proving an attack path sometimes requires writing to Active Directory: enrolling a
        certificate, creating an account, changing a permission. Reading credentials off a
        server also means writing a temporary file on it. Every write is recorded as it
        happens and undone at the end, and this is the complete record for this scan.{% endtrans %}
      </p>
    </div>

    {% if not m.changes.determined %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Record not available{% endtrans %}</div>
      <div class="ds-note-t">
        {% trans %}The write record for this scan could not be read, so this report cannot state whether
        anything was changed. Check <code translate="no">environment_changes.json</code> in the workspace before
        treating the directory as untouched.{% endtrans %}
      </div>
    </div>
    {% elif m.changes.total == 0 %}
    <div class="ds-note">
      <div class="ds-note-k">{% trans %}Nothing was changed{% endtrans %}</div>
      <div class="ds-note-t">
        {% trans %}This scan made no writes to the directory and left no files on your hosts. Nothing
        needs to be undone.{% endtrans %}
      </div>
    </div>
    {% else %}
    <div class="ds-cols">
      <div class="ds-col">
        <div class="ds-figure-v">{{ m.changes.total }}</div>
        <div class="ds-figure-k">{% trans %}Changes made{% endtrans %}</div>
        <div class="ds-figure-sub">{% trans %}recorded as they happened{% endtrans %}</div>
      </div>
      <div class="ds-col">
        <div class="ds-figure-v">{{ m.changes.reverted }}</div>
        <div class="ds-figure-k">{% trans %}Undone and confirmed{% endtrans %}</div>
        <div class="ds-figure-sub">{% trans %}re-read afterwards to verify{% endtrans %}</div>
      </div>
      <div class="ds-col">
        <div class="ds-figure-v{% if m.changes.needs_action %} critical{% endif %}">{{ m.changes.awaiting_client }}</div>
        <div class="ds-figure-k">{{ m.changes.awaiting_label }}</div>
        <div class="ds-figure-sub">{% if m.changes.awaiting_client %}{{ m.changes.awaiting_split }}{% else %}{% trans %}nothing outstanding{% endtrans %}{% endif %}</div>
      </div>
    </div>

    {# Every change still in place, grouped by WHY, with the shared outcome
       copy (adscan_core.reporting.cleanup_outcome; the paid report and the
       platform use the same groups). Each command goes through
       terminal_block. #}
    {% for g in m.changes.outcome_groups %}
    <div class="change-group">
      <div class="change-group-t"><span class="chip {{ g.tone }}">{{ g.title }}</span><span class="change-group-n">{{ g.rows | length }}</span></div>
      <p class="change-group-d">{{ g.explanation }}</p>
      {% if g.next_step %}<p class="change-group-next">{{ g.next_step }}</p>{% endif %}
      {% if g.cta_where %}<p class="change-group-d">{{ g.cta_where }}</p>{% endif %}
      {% for c in g.rows %}
      <div class="change-card">
        <div class="change-card-head">
          <span class="finding-name">{{ c.kind }}</span>
          {% if c.chip %}<span class="chip {{ c.status_tone }}">{{ c.chip }}</span>{% endif %}
          {% if c.domain %}<span class="finding-cat">{{ c.domain }}</span>{% endif %}
        </div>
        <div class="change-obj">{{ c.object_label or c.object_dn or c.target }}</div>
        {% if c.outcome == 'revert_failed' %}
        <div class="change-fail">
          <b>{{ c.detail or _('The revert did not complete') }}{{ full_stop }}</b>
          {% if c.revert_error %}<br><b>{% trans %}Recorded reason.{% endtrans %}</b>{{ sentence_gap }}{{ c.revert_error }}{% endif %}
          {% if c.attempts %}<br><b>{% trans %}Accounts ADscan tried{% endtrans %}</b>
          <ol>{% for a in c.attempts %}<li>{{ a.role_label }}{% if a.account %} ({{ a.account }}){% endif %}, {{ a.outcome_label }}</li>{% endfor %}</ol>{% endif %}
        </div>
        {% elif c.detail and c.outcome != 'kept_by_decision' %}
        <div class="change-detail">{{ c.detail }}{{ full_stop }}</div>
        {% endif %}
        {% for step in c.steps %}{{ terminal_block(step) }}{% endfor %}
      </div>
      {% endfor %}
    </div>
    {% endfor %}

    {% if m.changes.reverted_rows %}
    <div class="changes-caption">{% trans %}Undone{% endtrans %}</div>
    <table class="adscan-table changes-table">
      <thead>
        <tr>
          <th class="col-change">{% trans %}Change{% endtrans %}</th>
          <th class="col-object">{% trans %}Object{% endtrans %}</th>
          <th class="col-state">{% trans %}Undone at{% endtrans %}</th>
        </tr>
      </thead>
      <tbody>
        {% for c in m.changes.reverted_rows %}
        <tr>
          <td>
            <div class="finding-name">{{ c.kind }}</div>
            {% if c.domain %}<div class="finding-cat">{{ c.domain }}</div>{% endif %}
          </td>
          <td>
            <div class="finding-name">{{ c.table_name or c.target }}</div>
            {% if c.object_detail %}<div class="change-obj">{{ c.object_detail }}</div>{% endif %}
          </td>
          <td>
            <span class="chip {{ c.status_tone }}">{{ c.status_label }}</span>
            {% if c.performed_at %}<div class="change-detail">{{ c.performed_at }}</div>{% endif %}
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% endif %}
    {% endif %}

    <div class="ds-fineprint">
      {% if not m.changes.determined %}
      {% trans %}<b>Nothing is being claimed here.</b> This section reports the write ledger, and the ledger
      could not be read for this scan. Absence of a record is not evidence that the directory was
      left untouched.{% endtrans %}
      {% elif m.changes.needs_action %}
      {% trans %}<b>Action required.</b> Some changes above could not be undone automatically. Each one names
      the exact object and the command that reverses it. Until that is done, the change is still
      in place.{% endtrans %}
      {% elif m.changes.kept %}
      {% trans %}<b>Action required.</b> Nothing failed to revert, but the changes above were left in place on
      purpose and are still in your directory. Remove each one with the command shown, or record
      that your team accepts it.{% endtrans %}
      {% elif m.changes.total %}
      {% trans %}<b>Nothing is outstanding.</b> Every change was reversed and then re-read to confirm the
      object was back to its original state.{% endtrans %}
      {% else %}
      {% trans %}This section is written on every scan, including this one. When a change cannot be undone
      automatically it appears here with the exact object, so it is never left to be discovered
      later.{% endtrans %}
      {% endif %}
    </div>
  </section>

  <footer class="colophon">
    {% if m.cta_lane == "partner" %}
    {# The operator would build ADscan into a platform or service they sell
       (PTaaS, MSSP): the next step is partner terms, not a seat of the CLI. #}
    <div class="close">
      <div class="close-k">{% trans %}Where to take this{% endtrans %}</div>
      <h2 class="close-title">{% trans %}Deliver this from your own service.{% endtrans %}</h2>
      <p class="close-lead">
        {% trans %}Platforms and MSSPs run this same engine inside the service they sell:
        their runner starts the assessment at the client site, and their dashboard
        reads the results from versioned files with a published schema.{% endtrans %}
      </p>
      <p class="close-action">
        {% trans %}Partner terms and how platforms integrate:{% endtrans %}
        <a href="{{ m.partner_url }}">{% trans %}ADscan for partners{% endtrans %}</a>.
      </p>
    </div>
    {% elif m.cta_lane == "learn" %}
    {# A student, CTF player or learner: no sales ask. Point at the lab
       walkthroughs that take each technique apart. #}
    <div class="close">
      <div class="close-k">{% trans %}Where to take this{% endtrans %}</div>
      <h2 class="close-title">{% trans %}See how each step works.{% endtrans %}</h2>
      <p class="close-lead">
        {% trans %}The lab walkthroughs run ADscan on public practice domains, from a fresh
        box to Domain Admin, with the reasoning behind each step.{% endtrans %}
      </p>
      <p class="close-action">
        {% trans url=m.learn_url %}Start with the <a href="{{ url }}">lab walkthroughs</a>.{% endtrans %}
      </p>
    </div>
    {% elif m.cta_lane_enterprise %}
    {# The reader runs their OWN directory (a CISO/sysadmin): lead with the
       Enterprise platform that validates it continuously, and name the PRO CLI
       kit second for the consultant case. #}
    <div class="close">
      <div class="close-k">{% trans %}Where to take this{% endtrans %}</div>
      <h2 class="close-title">{% trans %}Prove your domain stays closed, every quarter.{% endtrans %}</h2>
      <p class="close-lead">
        {% trans %}This report is one snapshot. Your directory changes every week, and the
        next change can reopen a path you just closed. ADscan Enterprise re-runs
        this validation continuously against your own domain and turns every
        finding into a board-ready and auditor-ready report your team keeps
        current, mapped to DORA, NIS2, ENS, ISO 27001 or PCI DSS.{% endtrans %}
      </p>
      <p class="close-action">
        {% trans %}See it run on your own domain:{% endtrans %}
        <a href="{{ m.enterprise_url }}" translate="no">ADscan Enterprise</a>.
      </p>
      <p class="close-secondary">
        {% trans pro=m.pro_url %}Running this for a client instead? <a href="{{ pro }}">ADscan PRO</a>
        packages it as the deliverable you hand them, with the step-by-step
        remediation each fix above needs.{% endtrans %}
      </p>
    </div>
    {% else %}
    {# Pentester/consultant (or unknown role, non-Windows): lead with the PRO client
       kit, and name the Enterprise platform second for the domain-owner case. #}
    <div class="close">
      <div class="close-k">{% trans %}Where to take this{% endtrans %}</div>
      <h2 class="close-title">{% trans %}Turn this into the report your client acts on.{% endtrans %}</h2>
      <p class="close-lead">
        {% trans %}ADscan PRO packages this assessment as the deliverable you hand over: how
        to close each technique above, written for the administrator who applies
        it, and the same evidence mapped to the regime the engagement answers to,
        whether that is DORA, NIS2, ENS, ISO 27001 or PCI DSS.{% endtrans %}
      </p>
      <p class="close-action">
        {% trans %}Package your next engagement:{% endtrans %}
        <a href="{{ m.pro_url }}" translate="no">ADscan PRO</a>.
      </p>
      <p class="close-secondary">
        {% trans ent=m.enterprise_url %}Assessing your own directory? <a href="{{ ent }}">ADscan Enterprise</a>
        runs these checks continuously and reports the trend over time.{% endtrans %}
      </p>
    </div>
    {% endif %}
    <div class="colophon-sign">
      {% trans %}Generated with ADscan LITE, the free Active Directory exposure scanner:{% endtrans %}
      <a href="{{ m.repo_url }}" translate="no">{{ m.repo_url }}</a>.
    </div>
  </footer>

</div>
</body>
</html>
"""


__all__ = (
    "AttackPathRow",
    "ChangeDisclosure",
    "ChokePointRow",
    "EnvironmentChangeRow",
    "ExposureFigure",
    "FindingAssetCoverage",
    "FindingRow",
    "HardeningAvenueRow",
    "HardeningObserved",
    "LITE_PDF_MARGIN",
    "LITE_THEME",
    "LiteReportArtifacts",
    "LiteReportModel",
    "MAX_CHOKE_POINTS",
    "MAX_RENDERED_PATHS",
    "PathStepRow",
    "ReportContentMetrics",
    "SeveritySlice",
    "TierGlossaryRow",
    "build_bottom_line",
    "build_change_disclosure",
    "build_choke_points",
    "build_exposure_figure",
    "build_hardening_observed",
    "build_pdf_options",
    "build_report_model",
    "build_severity_slices",
    "build_tier_glossary_rows",
    "build_verdict",
    "build_verdict_reach",
    "derive_report_content_metrics",
    "find_latest_exposure_report",
    "finding_asset_state",
    "generate_lite_html_report",
    "generate_lite_report_artifacts",
    "iter_reportable_findings",
    "render_report_html",
    "reportable_finding_keys",
    "render_report_pdf",
    "status_presentation",
)
