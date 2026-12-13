"""Single source of truth for promoting a domain to ``pwned`` state.

Multiple code paths discover that the engagement has reached "domain
compromise" — Domain Admin group membership, krbtgt hash extraction,
NTDS dump, etc. Before this module each of those paths duplicated the
same telemetry / session-state / victory-hint / CTF-trigger sequence,
which was both error-prone and hard to evolve.

Call :func:`promote_to_pwned` from every such path. It is idempotent —
the second call for the same domain returns ``False`` and is a no-op.
"""

from __future__ import annotations

from adscan_core.scan_policy import settings as policy_settings

import time
from enum import StrEnum
from typing import Any

import rich.box

from adscan_core import tier
from adscan_core.outbound_links import cta_markup
from adscan_internal import (
    print_info_debug,
    telemetry,
)
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.session_compromise_state_service import (
    mark_session_domain_compromised,
)
from adscan_core.rich_output import print_exception


class CompromiseEvidence(StrEnum):
    """What proves the domain is compromised.

    The string value is recorded in telemetry, so do not rename
    casually — downstream dashboards filter on these.

    ``pwned`` doctrine (2026-08-28): a domain is ``pwned`` once ADscan has
    PROVEN control over a Domain Admin — ``DOMAIN_ADMIN_MEMBERSHIP`` is the
    canonical condition, promoted at the DCSync attack-STEP off the verified-DA
    actor (fires even when the operator skips the full credential dump).
    ``KRBTGT_HASH_EXTRACTED`` still promotes (extracting krbtgt is trivially
    full domain compromise) but it is no longer the *required* condition —
    krbtgt is decoupled from the ``pwned`` decision and stays valuable only as
    forgeable persistence material. See ``adscan-obsidian/business/
    12_nomenclature_standard.md`` § "pwned = control probado sobre un Domain
    Admin".
    """

    DOMAIN_ADMIN_MEMBERSHIP = "domain_admin_membership"
    # A principal ADscan controls holds explicit replication (DCSync) rights on
    # the domain through a collected ACL grant, without being a member of Domain
    # Admins / Enterprise Admins / Administrators. Replicating the credential
    # database is full domain compromise, so this promotes ``pwned`` exactly like
    # DA membership.
    REPLICATION_RIGHTS_VERIFIED = "replication_rights_verified"
    KRBTGT_HASH_EXTRACTED = "krbtgt_hash_extracted"
    TIER0_HASH_EXTRACTED = "tier0_hash_extracted"
    TIER0_PASSWORD_OBTAINED = "tier0_password_obtained"
    DCSYNC_RIGHTS_GRANTED = "dcsync_rights_granted"
    NTDS_DUMP = "ntds_dump"
    # A cross-domain escalation (RaiseChild child->parent, CrossOrgTgtDelegation
    # trusted->trusting forest) compromised this domain from an already-owned one.
    CROSS_DOMAIN_ESCALATION = "cross_domain_escalation"


def is_full_ntds_replicated(shell, domain: str) -> bool:
    """True once a full DCSync ("all") has replicated this domain's NTDS.

    Set by ``run_dcsync`` (via :func:`mark_full_ntds_replicated`) only on a
    successful "all" run. The post-compromise pipeline (CTF *and* audit) reads
    this to run the full replication EXACTLY ONCE: it dumps "all" when this is
    False (the compromise was reached without a full dump — e.g. DA-group
    membership, or an ESC8 DC-account targeted dump that only extracted the DA)
    and skips it when True (an attack-path DCSync step already dumped "all").
    """
    dd = getattr(shell, "domains_data", {}) or {}
    return bool((dd.get(domain) or {}).get("dcsync_all_done"))


def mark_full_ntds_replicated(
    shell, domain: str, *, executed_as: str | None = None
) -> None:
    """Record that the full NTDS ("all") has been replicated for ``domain``.

    Single source of truth for the ``dcsync_all_done`` marker consumed by
    :func:`is_full_ntds_replicated`. Best-effort: never raises.

    A full replication also proves the terminal DCSync step of an attack path,
    so it records the ONE ``DCSync -> Domain`` attack-graph edge the executing
    principal replicated through. That is what turns a real takeover —
    including one performed by a standalone DCSync run from an
    already-Domain-Admin context, which never flows through the per-path
    execution machinery — into an ``exploited`` attack-path step instead of
    "probed but not fully executed".

    Args:
        shell: The ADscan shell instance.
        domain: Domain key in ``shell.domains_data``.
        executed_as: The principal ADscan authenticated as to perform the
            replication. It is what names the edge when no DCSync attack-path
            step is executing: a replication is evidence only for the grant its
            executor actually held, so without it nothing is marked (a
            ``Domain Controllers`` grant ADscan never used is a directory fact,
            not a demonstrated execution).
    """
    dd = getattr(shell, "domains_data", None)
    if isinstance(dd, dict):
        try:
            dd.setdefault(domain, {})["dcsync_all_done"] = True
        except Exception:  # noqa: BLE001
            pass

    # Record the proven DCSync on its own attack-path step (SSOT: the edge
    # status in attack_graph.json). Lazy import — attack_graph_service is a
    # heavy module and importing it at module load would create an import cycle.
    try:
        from adscan_internal.services.attack_graph_service import (
            record_executed_dcsync_edge,
        )

        record_executed_dcsync_edge(shell, domain, user=executed_as)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    # A completed full replication CLEARS any earlier "replication not performed"
    # reason the verdict carries: the domain fell AND its credentials were
    # replicated. Recorded as a technical event the verdict reads
    # (``compromise_verdict.REPLICATION_EVENT_TYPE``), because ``promote_to_pwned``
    # is idempotent and will not restamp the compromise event if a decline
    # promoted the domain first. Best-effort, never raises.
    try:
        from adscan_internal.reporting_compat import (
            load_optional_report_service_attr,
        )

        record_technical_event = load_optional_report_service_attr(
            "record_technical_event",
            action="Technical event sync",
            debug_printer=print_info_debug,
        )
        if callable(record_technical_event):
            record_technical_event(
                shell,
                domain,
                event_type="credential_replication",
                message=f"Full credential replication completed for {domain}",
                details={"domain": domain, "executed_as": executed_as or ""},
            )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def _compromise_instant(shell) -> float:
    """The monotonic instant the compromise counts at, operator waits removed.

    Time to domain compromise measures ADscan, not the people it asked: every
    second the scan sat on an operator question between the scan start and now
    (an attack step to approve, a route to choose, a local prompt) is taken off,
    through the one operator-wait clock (``adscan_core.operator_wait``). The
    same rule covers a DCSync step that ran (its approval came before the dump)
    and one settled without running (declined, or nobody answered: the wait
    ended right before this call). Every consumer subtracts the scan start from
    the instant returned here, so they all read the same figure.
    """
    now = time.monotonic()
    start = getattr(shell, "scan_start_time", None)
    if not isinstance(start, (int, float)) or isinstance(start, bool) or start <= 0:
        return now
    try:
        from adscan_core.operator_wait import operator_wait_seconds  # noqa: PLC0415

        waited = operator_wait_seconds(float(start), now)
    except Exception as exc:  # noqa: BLE001 - best effort, never block the promotion
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        waited = 0.0
    return max(float(start), now - waited)


def promote_to_pwned(
    shell,
    *,
    domain: str,
    evidence: CompromiseEvidence,
    username: str,
    credential: str | None,
    evidence_ref: str | None = None,
    compromise_summary: str | None = None,
    ctf_actions: set[str] | None = None,
    replication_not_run: str | None = None,
) -> bool:
    """Mark ``domain`` as pwned and run the standard side-effects.

    Args:
        shell: The ADscan shell instance.
        domain: Domain key in ``shell.domains_data``.
        evidence: What proves the compromise. Stored in telemetry.
        username: Username that produced the evidence (DA member, krbtgt
            owner, etc.).
        credential: The credential value, if any (password, NT hash,
            ccache path). Stored in the CTF post-compromise context so
            queued actions can use it. Sensitive.
        evidence_ref: Optional path to the artifact that proves it
            (e.g. NTDS dump file inside the workspace).
        compromise_summary: Optional pre-rendered Rich summary string
            for the "Domain Compromised" panel. When ``None`` a
            default summary is built.
        ctf_actions: Optional set of lab post-compromise actions (flag
            collection) to queue when the scan policy is for a lab. Defaults to
            ``{"flags"}``. Pass e.g. ``{"flags", "dcsync"}`` for the
            full DA-membership flow.
        replication_not_run: Why the credential database was NOT replicated
            although control of the domain is proven (``operator_declined`` /
            ``excluded_by_scan_policy`` / ``operator_required``). Recorded on the
            ``domain_compromise`` technical event so the report and the web state
            "Domain compromised; credential replication not performed". ``None``
            when a replication ran or is expected.

    Returns:
        ``True`` if this call promoted the domain, ``False`` if it was
        already in ``pwned`` state (idempotent no-op).
    """
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        print_info_debug(
            f"[domain_compromise] shell has no domains_data; cannot promote {domain}"
        )
        return False
    entry = domains_data.get(domain)
    if not isinstance(entry, dict):
        print_info_debug(
            f"[domain_compromise] domain {domain!r} not found in domains_data"
        )
        return False

    if entry.get("auth") == "pwned":
        return False

    entry["auth"] = "pwned"

    # 1. Telemetry — match the legacy payload at adscan.py:21931.
    summary_text: str | None = compromise_summary
    try:
        from adscan_core.lab_context import build_workspace_telemetry_fields
        from adscan_internal.cli.common import build_lab_event_fields

        duration_seconds: float | None = None
        duration_minutes: float | None = None
        proven_instant = _compromise_instant(shell)
        if getattr(shell, "scan_start_time", None):
            duration_seconds = max(0.0, proven_instant - shell.scan_start_time)
            duration_minutes = round(duration_seconds / 60.0, 2)

        properties: dict[str, Any] = {
            "scan_mode": getattr(shell, "scan_mode", None),
            "duration_minutes": duration_minutes,
            "type": getattr(shell, "type", None),
            "auto": getattr(shell, "auto", None),
            "evidence": str(evidence),
        }
        # ``type`` is not a safe-listed telemetry string (it arrives
        # pseudonymized); ``workspace_type`` is what lets a compromise row be
        # filtered to real audits. Shared normalizer, so the value matches
        # every other event's audit/ctf split.
        properties.update(
            build_workspace_telemetry_fields(
                workspace_type=getattr(shell, "type", None)
            )
        )
        # ``workspace_id_hash`` closes the funnel: it joins this compromise back to
        # the same session's ``start_unauth`` / ``first_cred_found`` rows.
        try:
            from adscan_internal.cli.common import (  # noqa: PLC0415
                compute_workspace_id_hash,
            )

            _workspace_id_hash = compute_workspace_id_hash(shell)
            if _workspace_id_hash:
                properties["workspace_id_hash"] = _workspace_id_hash
        except Exception:  # noqa: BLE001
            pass
        try:
            properties.update(build_lab_event_fields(shell=shell, include_slug=True))
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        telemetry.capture("domain_compromise", properties)

        if (
            hasattr(shell, "_scan_compromise_time")
            and shell._scan_compromise_time is None
        ):
            shell._scan_compromise_time = proven_instant
        mark_session_domain_compromised(shell)

        if hasattr(shell, "_session_victories"):
            try:
                shell._session_victories.append("domain_compromise")
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

        if summary_text is None:
            marked_domain = mark_sensitive(domain, "domain")
            if duration_minutes is not None:
                summary_text = (
                    f"Domain [bold]{marked_domain}[/bold] compromised in "
                    f"[bold green]{duration_minutes:.2f} minute(s)[/bold green]."
                )
            else:
                summary_text = (
                    f"Domain [bold]{marked_domain}[/bold] has been compromised."
                )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    # 2. Record technical event for the report writer.
    try:
        from adscan_internal.reporting_compat import (
            load_optional_report_service_attr,
        )

        record_technical_event = load_optional_report_service_attr(
            "record_technical_event",
            action="Technical event sync",
            debug_printer=print_info_debug,
        )
        if callable(record_technical_event):
            try:
                record_technical_event(
                    shell,
                    domain,
                    event_type="domain_compromise",
                    message=f"Domain compromise via {evidence}",
                    details={
                        "username": username,
                        "domain": domain,
                        "evidence": str(evidence),
                        "evidence_ref": evidence_ref,
                        **(
                            {"replication_not_run": str(replication_not_run)}
                            if replication_not_run
                            else {}
                        ),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    # 3. Victory hint + GitHub star CTA — defined in adscan.py at module
    # level. Imported lazily to avoid a circular import at package load.
    try:
        import adscan as _adscan_module  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        _adscan_module = None  # type: ignore[assignment]

    if _adscan_module is not None:
        should_show = getattr(_adscan_module, "should_show_victory_hint", None)
        show_explicit = getattr(_adscan_module, "show_victory_hint_explicit", None)
        try:
            if (
                callable(should_show)
                and callable(show_explicit)
                and should_show("da_compromise", "explicit")
            ):
                # Branch the CTA by the operator's role. A buyer testing their OWN
                # estate (internal security / sysadmin-blue-team / CISO) sees the
                # Enterprise demo lane; a platform/PTaaS/MSSP that embeds or
                # resells sees the partner door; a learner sees the lab
                # walkthroughs (no sales ask); a consultant / unknown role sees
                # /pro (the safe default). See ``operator_role_cta``.
                from adscan_internal.services.operator_role_cta import (  # noqa: PLC0415
                    CtaLane,
                    is_enterprise_lane,
                    resolve_cta_lane,
                )

                _victory_lane = resolve_cta_lane()

                if tier.is_pro():
                    # A PRO user already owns the deliverable kit: no upsell.
                    victory_message = (
                        "[bold green]You've just proven full domain compromise."
                        "[/bold green]\n\n"
                        "Domain Admin access confirmed. Document it before the "
                        "engagement window closes."
                    )
                elif _victory_lane is CtaLane.PARTNER:
                    victory_message = (
                        "[bold green]You've just proven full domain compromise."
                        "[/bold green]\n\n"
                        "Domain Admin access confirmed. If your platform or service "
                        "should deliver this to its own clients, ADscan can run "
                        "inside it under partner terms.\n"
                        "Partner terms and the application → "
                        f"{cta_markup('victory_partner')}"
                    )
                elif _victory_lane is CtaLane.LEARN:
                    victory_message = (
                        "[bold green]You've just proven full domain compromise."
                        "[/bold green]\n\n"
                        "Domain Admin access confirmed. Every step that got you "
                        "here is in this session's output.\n"
                        "Lab walkthroughs that explain each step of a path like this → "
                        f"{cta_markup('victory_learn')}"
                    )
                elif is_enterprise_lane():
                    victory_message = (
                        "[bold green]You've just proven full domain compromise "
                        "in your own AD.[/bold green]\n\n"
                        "Domain Admin access confirmed. This is exactly the exposure "
                        "ADscan Enterprise validates continuously.\n\n"
                        "[bold]Next step:[/bold] ADscan Enterprise re-checks this "
                        "path over time and gives you the board/auditor-ready report.\n"
                        "Book a demo → "
                        f"{cta_markup('victory_enterprise_demo')}"
                    )
                else:
                    victory_message = (
                        "[bold green]You've just proven full domain compromise."
                        "[/bold green]\n\n"
                        "Domain Admin access confirmed. This is the finding your "
                        "client is paying you to discover.\n\n"
                        "[bold]Next step:[/bold] Document it before the engagement "
                        "window closes.\n"
                        "Generate a board-ready report → "
                        f"{cta_markup('victory_da_compromise')}"
                    )
                show_explicit(
                    victory_type="da_compromise",
                    title="🎯 Major Win: Domain Admin Compromised!",
                    message=victory_message,
                )
            # The session-exit rating -> star funnel owns the single star ask at
            # peak goodwill for value-moment sessions (Hormozi give:ask — one
            # primary ask). Suppress the inline star here when that funnel will
            # run this session; keep it for a repeat session the funnel has
            # already rated. The renderer itself refuses the Enterprise edition
            # and any non-interactive run, so this call cannot put a community
            # ask in front of a platform client reading the live console.
            from adscan_internal.services.session_rating import (
                rating_funnel_will_run,
                show_github_star_cta,
            )

            if not rating_funnel_will_run(shell, value_tier="domain_compromise"):
                show_github_star_cta(
                    shell,
                    trigger="domain_compromise",
                    extra_props={"evidence": str(evidence)},
                )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)

    # 4. Insert derived edge in the attack graph.
    # TODO(adscan): add a clean primitive in attack_graph_service —
    # ``upsert_domain_compromise_derived_edge(shell, domain, source_user,
    # evidence, evidence_ref)`` — and call it from here. For now the
    # graph is updated by the existing path-state machinery downstream.

    # 5a. Shared cross-domain escalation (mode-agnostic — ctf AND audit). Queue
    # ONLY: an escalation fires an attack step (coerce/DCSync) and re-materializes
    # the graph, so it MUST NOT run inline here (promote_to_pwned frequently fires
    # mid-DCSync). It is drained at a safe checkpoint (execute_cross_domain_escalation),
    # BEFORE the mode-specific followups, so reaching another domain opens surface
    # they then cover. Fires each applicable technique (CrossOrgTgtDelegation,
    # RaiseChild, ...) only when its trust condition holds.
    try:
        from adscan_internal.services.cross_domain_escalation import (
            queue_cross_domain_escalation,
        )

        queue_cross_domain_escalation(
            shell, domain=domain, username=username, credential=credential or ""
        )
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    # 5b. Mode-specific post-compromise hook. The caller's action set drives BOTH
    # the CTF and the audit branch: "dcsync" requests a full DCSync ("all") of the
    # domain credential database. It is set by paths that have NOT already dumped
    # the NTDS (DA-group membership) and omitted by the secretsdump-driven paths
    # (krbtgt / Tier-0 hash already extracted) so neither mode replicates twice.
    post_compromise_actions = set(ctf_actions) if ctf_actions else {"flags"}
    # Flag collection is a lab activity (genuinely environment).
    if policy_settings.is_lab(shell):
        try:
            shell._ctf_queue_post_compromise_actions(
                domain,
                username,
                credential or "",
                actions=post_compromise_actions,
                compromise_summary=summary_text,
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        else:
            # The promotion often fires inside an attack-path step (DCSync as a
            # route's last step). The actions (a full dump, flag collection)
            # follow from the compromise but are not the step: run them once the
            # step's outcome is reported, so the step does not read as running
            # while they work. Outside a step they run at once, as before.
            from adscan_core.reporting.attack_path_execution_events import (  # noqa: PLC0415
                FOLLOWUP_POST_COMPROMISE_ACTIONS,
            )
            from adscan_internal.services.attack_path_execution_run import (  # noqa: PLC0415
                run_after_step_settles,
            )

            def _run_lab_post_compromise_actions() -> None:
                try:
                    shell._ctf_execute_post_compromise_actions(domain)
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)

            run_after_step_settles(
                shell, FOLLOWUP_POST_COMPROMISE_ACTIONS, _run_lab_post_compromise_actions
            )
    else:
        # Non-CTF: render the compromise panel here so callers do not
        # have to. Matches the legacy presentation in adscan.py:22011.
        if summary_text:
            try:
                from adscan_internal.rich_output import print_panel

                print_panel(
                    summary_text,
                    title="[bold green]Domain Compromised[/bold green]",
                    border_style="green",
                    box=rich.box.ROUNDED,
                    padding=(1, 2),
                    expand=False,
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

        # Audit post-compromise hook (symmetric with the CTF branch above).
        # QUEUE — do not run inline: promote_to_pwned frequently fires mid
        # attack-path execution (e.g. DCSync as a terminal step), and the
        # audit pipeline re-runs the attack-path engine, which must not run
        # re-entrantly. A safe checkpoint drains the queue (graph re-collection
        # AS the obtained DA + host credential-harvesting campaign).
        if policy_settings.runs_full_assessment(shell):
            try:
                # DCSync-"all" is decided STATE-driven inside the executor
                # (is_full_ntds_replicated), not by the caller — so it runs once
                # regardless of which compromise path fired. See post_da.py.
                shell._queue_audit_post_compromise_actions(
                    domain, username, credential or ""
                )
            except Exception as exc:  # noqa: BLE001
                telemetry.capture_exception(exc)
                print_exception(exception=exc)

    return True


__all__ = ["CompromiseEvidence", "promote_to_pwned"]
