"""The SAR remediation box: the diagnosis is shown, the measured plan is on demand.

The Security Assessment Report (and the LITE report, and the post-scan web
surface) no longer rank fixes by routes closed and no longer give post-assessment
containment advice (founder decisions
``backlog/decisions/2026-11-28-remediation-the-sar-diagnoses-the-client-s-plan-from-the.md``
and ``...no-post-assessment-containment-advice-adscan-never-asks-the.md``). Where
the "Start here" ranking used to sit, a small box tells the reader where the
MEASURED remediation plan comes from. A "closes N routes" figure appears only when
a generated plan exists, and then it is quoted from that plan, never computed here.

This module is the ONE place PRO, LITE and the web word that box, so the three
cannot drift. The selector is pure: it takes the scan ORIGIN (platform vs CLI,
resolved once at scan time and stamped; see ``adscan_core.reporting.scan_origin``),
the EDITION rendering the box, and an optional reference to a plan generated for
THIS scan. It never reads a workspace, never resolves the CTA lane and never
carries a route-cut figure of its own.

Dependency-light by contract: ``__future__`` + typing + the shared i18n layer
only. It must never import ``adscan_internal`` or any engine code, so LITE and the
appliance backend reach it unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass

from adscan_core.reporting.i18n import format_int, gettext, tr

#: Scan origin values (mirror ``adscan_core.reporting.scan_origin``). A workspace
#: scanned before the origin was stamped reads ``UNKNOWN`` and takes the CLI /
#: edition-only wording, never a guessed "platform".
ORIGIN_PLATFORM = "platform"
ORIGIN_CLI = "cli"
ORIGIN_UNKNOWN = "unknown"

#: Rendering edition. PRO is the paid CLI kit; LITE is the free exposure report.
EDITION_PRO = "pro"
EDITION_LITE = "lite"

#: Box states, so a renderer branches on an explicit value, never on the copy.
STATE_PLAN = "plan"
STATE_GENERATE_PLATFORM = "generate_platform"
STATE_GENERATE_CLI = "generate_cli"
STATE_PRO_OFFER = "pro_offer"


@dataclass(frozen=True)
class PlanRef:
    """A remediation plan generated for the scan the box is rendered on.

    The box NAMES the plan from this reference; it does not compute anything. The
    ``routes_*`` pair, when present, is the plan's own measured headline (verified
    routes before and after the planned fixes) and is the only route-cut figure
    the box ever shows, because it is quoted from the generated plan.

    Attributes:
        version: The plan's 1-based version for this workspace.
        generated_at: A display date the caller already formatted in the report
            language; the box never formats a date itself.
        routes_before: Verified routes to compromise before the plan, or ``None``
            when the plan did not record a headline.
        routes_after: Verified routes remaining after the planned fixes, or
            ``None``.
    """

    version: int
    generated_at: str
    routes_before: int | None = None
    routes_after: int | None = None


@dataclass(frozen=True)
class RemediationBox:
    """The rendered box, worded once for every surface.

    Attributes:
        state: One of the ``STATE_*`` constants, so a renderer styles the box
            without parsing its copy.
        title: The box heading.
        body: The box sentence(s), already in the report language.
        offer_pro: True when the box offers the PRO plan capability and the
            renderer should attach the commercial CTA through the role/OS lane
            SSOT. The box never resolves the lane itself.
        plan: The named plan when ``state == STATE_PLAN``, else ``None``.
    """

    state: str
    title: str
    body: str
    offer_pro: bool
    plan: PlanRef | None


def _plan_body(plan: PlanRef) -> str:
    """Name the generated plan, quoting its own before/after headline if present."""
    if plan.routes_before is not None and plan.routes_after is not None:
        return tr(
            "Remediation plan v{version}, generated {date}. Verified routes to "
            "compromise fall from {before} before the plan to {after} after the "
            "planned fixes. The AD Hardening Playbook lays it out as a phased plan.",
            version=format_int(plan.version),
            date=plan.generated_at,
            before=format_int(plan.routes_before),
            after=format_int(plan.routes_after),
        )
    return tr(
        "Remediation plan v{version}, generated {date}. The AD Hardening Playbook "
        "lays it out as a phased plan.",
        version=format_int(plan.version),
        date=plan.generated_at,
    )


def sar_remediation_box(
    origin: str,
    edition: str,
    plan_ref: PlanRef | None = None,
) -> RemediationBox:
    """Return the remediation box for one ``(origin, edition, plan)`` combination.

    The selector, worded once so PRO, LITE and the web never diverge:

    * a plan generated for THIS scan (any origin) is NAMED, and its own verified
      before/after headline is the only route-cut figure the box carries;
    * LITE (any origin) offers the verified plan as a PRO capability, with the
      commercial CTA left to the renderer's role/OS lane;
    * a PRO scan with no plan points at where the measured plan is generated: the
      platform's Remediation page for a platform scan, the ``adscan remediation``
      command (or the platform) for a CLI or unknown-origin scan.

    The box carries no route-cut figure of its own and no containment advice.

    Args:
        origin: One of the ``ORIGIN_*`` constants. ``ORIGIN_UNKNOWN`` takes the
            CLI wording and never guesses "platform".
        edition: ``EDITION_PRO`` or ``EDITION_LITE``.
        plan_ref: The plan generated for this scan, or ``None``.

    Returns:
        The worded :class:`RemediationBox`.
    """
    if plan_ref is not None:
        return RemediationBox(
            state=STATE_PLAN,
            title=gettext("Your remediation plan"),
            body=_plan_body(plan_ref),
            offer_pro=False,
            plan=plan_ref,
        )
    if str(edition).strip().lower() == EDITION_LITE:
        return RemediationBox(
            state=STATE_PRO_OFFER,
            title=gettext("Verified remediation plan"),
            body=gettext(
                "The verified remediation plan is a PRO capability. It measures how "
                "many routes each fix closes and lays out a phased plan with owners "
                "and deadlines."
            ),
            offer_pro=True,
            plan=None,
        )
    if str(origin).strip().lower() == ORIGIN_PLATFORM:
        return RemediationBox(
            state=STATE_GENERATE_PLATFORM,
            title=gettext("Generate your remediation plan"),
            body=gettext(
                "Generate your verified remediation plan on this workspace's "
                "Remediation page. It measures how many routes each fix closes and "
                "lays out a phased plan with owners and deadlines."
            ),
            offer_pro=False,
            plan=None,
        )
    return RemediationBox(
        state=STATE_GENERATE_CLI,
        title=gettext("Generate your remediation plan"),
        body=gettext(
            "Generate it with the adscan remediation command, or on the Remediation "
            "page in the ADscan platform."
        ),
        offer_pro=False,
        plan=None,
    )
