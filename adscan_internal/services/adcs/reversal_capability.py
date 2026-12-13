"""The AD CS issuance gate: establish the revoke right on THIS CA before issuing.

Reversible-by-construction § 5.1, the ordering rule::

    establish the reversal capability  →  issue  →  use  →  revoke and confirm

never ``issue → discover we cannot revoke → disclose a manual item``.

Under a policy that allows no manual cleanup (Audit, Production-sensitive), a
certificate is requested only once an account in the revert cascade
(``revert_credentials.revert_candidates``: the client's cleanup account first,
then the highest-privilege credential the run verified) is established, by the
CA itself, to hold the right to revoke it there (``revert_rights`` token
``revoke_certificate``, probed by ``revert_right_probes.ca_probe``: the four
facts of § 6). Anything short of that is not undoable and the step declines,
before any write and before any coercion: ``reversal_not_proven``. A policy that
accepts manual cleanup (Lab / CTF, Full validation) passes straight through,
exactly as before, and a certificate nobody revokes is disclosed for manual
revocation.

Two seams call it, so no ESC can forget it: the single native enrollment seam
``cert_request.request_certificate_native`` (every template-based ESC) and the
relay entries in ``esc_relay`` (ESC8 / ESC11, before coercion). The ESC runner
asks it once more up front so a flow that writes something before it enrolls
(ESC4's template, ESC9's UPN) declines before that write too. The answer is
memoized per CA and account (``revert_right_probes``), so asking at several
seams costs one read.
"""

from __future__ import annotations

from typing import Any, Iterator, Optional

from adscan_core import telemetry
from adscan_core.reporting.attack_path_execution_events import (
    NOT_EXECUTED_REVERSAL_NOT_PROVEN,
)
from adscan_core.rich_output import print_exception, print_info, print_info_debug
from adscan_core.scan_policy.model import REVERT_RIGHT_REVOKE_CERTIFICATE
from adscan_core.scan_policy.revert_rights import (
    RightVerdict,
    ca_key,
    revert_right,
)
from adscan_internal.rich_output import mark_sensitive

#: Edge note / result token of a certificate step declined because no account
#: could be established to revoke the certificate on that CA. Distinct from a
#: policy exclusion: the client's action is to supply the right, not to change
#: the policy. Never "blocked" (the safety policy), never "attempted".
NOT_EXECUTED_REASON = NOT_EXECUTED_REVERSAL_NOT_PROVEN
#: ``domains_data[<domain>]`` key holding the per-CA issuance verdicts.
ISSUANCE_VERDICT_KEY = "reversal_capability_issuance"
_SHELL_REFUSALS_ATTR = "_reversal_not_proven_refusals"


def _policy_requires_proof(shell: Any) -> bool:
    """True only under a policy that accepts no manual cleanup."""
    from adscan_internal.services.revert_permission import (  # noqa: PLC0415
        policy_accepts_manual_cleanup,
    )

    accepts = policy_accepts_manual_cleanup(shell)
    return accepts is False


def _record_verdict(shell: Any, domain: str, verdict: RightVerdict) -> None:
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict):
        return
    for key, bucket in domains_data.items():
        if isinstance(key, str) and key.strip().lower() == domain.strip().lower() and isinstance(bucket, dict):
            store = bucket.setdefault(ISSUANCE_VERDICT_KEY, {})
            if isinstance(store, dict):
                store[verdict.target] = verdict.to_dict()
            return


def refusal_line(*, ca_name: str, verdicts: list[RightVerdict]) -> str:
    """The operator line for a declined certificate step (§ 10.3). Worded once."""
    from adscan_core.reporting.reversal_capability import reason_text  # noqa: PLC0415

    right = revert_right(REVERT_RIGHT_REVOKE_CERTIFICATE)
    permission = right.console_name if right is not None else "Issue and Manage Certificates"
    tried = [v for v in verdicts if v.principal]
    if not tried:
        why = "no account that could revoke it was available"
    else:
        parts = [
            f"{v.principal}, {reason_text(v.reason) or 'it could not be confirmed'}"
            for v in tried[:3]
        ]
        why = "; ".join(parts)
    return (
        f"ADscan did not request a certificate from {ca_name}, because it could not "
        f"confirm that an account can revoke it there ({why}). The weakness is still "
        f'reported. An account holding "{permission}" on {ca_name} closes this gap.'
    )


def ca_revert_candidates(
    shell: Any, *, ca_domain: str, origin_domain: str = "", exclude: Any = ()
) -> list[Any]:
    """Candidates for the revoke right on a CA (``ca_connection.ca_revert_candidates``)."""
    from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
        ca_revert_candidates as _candidates,
    )

    return _candidates(
        shell, ca_domain=ca_domain, origin_domain=origin_domain, exclude=exclude
    )


def revoke_right_verdicts(
    shell: Any, *, ca_domain: str, ca_name: str, ca_host: str, candidates: Any
) -> Iterator[tuple[Any, RightVerdict]]:
    """Yield ``(candidate, verdict)`` for ``revoke_certificate`` on THIS CA, lazily.

    The one question every certificate seam asks before it uses an account on
    a CA (``ca_connection.ca_right_verdicts`` with the registry token).
    """
    from adscan_internal.services.adcs.ca_connection import (  # noqa: PLC0415
        ca_right_verdicts,
    )

    yield from ca_right_verdicts(
        shell,
        token=REVERT_RIGHT_REVOKE_CERTIFICATE,
        ca_domain=ca_domain,
        ca_name=ca_name,
        ca_host=ca_host,
        candidates=candidates,
    )


def issuance_permitted(
    shell: Any,
    *,
    domain: str,
    ca_name: str,
    ca_host: str,
    surface: str,
    technique: str = "",
) -> bool:
    """Whether a certificate may be requested from this CA now. Never raises.

    False first, whatever the policy, when the domain that owns the CA host is
    outside the engagement scope: the request writes into that CA's database,
    so the step is refused with the scope reason (one operator line and a
    ``withheld`` row through the scope SSOT), never recorded as "not
    reversible". Then True without probing when no policy is active or the
    policy accepts manual cleanup. Otherwise True only once an account in the
    revert cascade is established to hold the revoke right on THIS CA; an
    error declines.
    """
    if shell is None:
        return True
    if not _authority_in_scope(
        shell, domain=domain, ca_name=ca_name, ca_host=ca_host, surface=surface, technique=technique
    ):
        return False
    try:
        if not _policy_requires_proof(shell):
            return True
    except Exception as exc:  # noqa: BLE001 - an unreadable policy fails closed
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    host = str(ca_host or "").strip()
    name = str(ca_name or "").strip()
    target_key = ca_key(host, name)
    verdicts: list[RightVerdict] = []
    ca_domain = str(domain or "").strip().lower()
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            domain_in_engagement_scope,
            host_owner_domain,
        )

        origin_domain = ca_domain
        ca_domain = host_owner_domain(shell, host, collecting_domain=ca_domain) or ca_domain
        if host and name and domain_in_engagement_scope(shell, ca_domain):
            candidates = ca_revert_candidates(
                shell, ca_domain=ca_domain, origin_domain=origin_domain
            )
            for candidate, verdict in revoke_right_verdicts(
                shell, ca_domain=ca_domain, ca_name=name, ca_host=host, candidates=candidates
            ):
                verdicts.append(verdict)
                if verdict.permitted:
                    _record_verdict(shell, ca_domain, verdict)
                    print_info_debug(
                        "reversal-capability proven "
                        f"ca={mark_sensitive(target_key, 'hostname')} "
                        f"principal={mark_sensitive(candidate.username, 'user')} "
                        f"role={candidate.role} surface={surface}"
                    )
                    return True
    except Exception as exc:  # noqa: BLE001 - unestablished means not undoable
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if verdicts:
        _record_verdict(shell, ca_domain, verdicts[0])
    _record_refusal(shell, ca_name=name or target_key, verdicts=verdicts, surface=surface, technique=technique)
    for graph_domain in dict.fromkeys(d for d in (str(domain or "").strip(), ca_domain) if d):
        stamp_declined_ca_steps(shell, domain=graph_domain)
    return False


def _authority_in_scope(
    shell: Any, *, domain: str, ca_name: str, ca_host: str, surface: str, technique: str
) -> bool:
    """The CA axis of the engagement scope, asked through the scope SSOT. Never raises."""
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            require_authority_in_scope,
        )

        return require_authority_in_scope(
            shell,
            ca_host=ca_host or ca_name,
            ca_name=ca_name,
            origin_domain=str(domain or ""),
            surface=surface,
            technique=technique,
        )
    except Exception as exc:  # noqa: BLE001 - an unread verdict never issues
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


#: Attack steps whose execution needs a certificate authority to ISSUE a
#: certificate (template enrollment, the relays to web enrollment or RPC, the
#: mapping abuses, and ESC7, whose ManageCA / ManageCertificates right approves
#: a pending request so the CA issues it): the steps this gate declines when
#: nobody can revoke there. ESC5 is not one: its execution makes no CA issue.
ISSUING_RELATIONS: frozenset[str] = frozenset(
    {
        "adcsesc1", "adcsesc2", "adcsesc3", "adcsesc4", "adcsesc6", "adcsesc6a", "adcsesc6b",
        "adcsesc7", "adcsesc8", "adcsesc9", "adcsesc9a", "adcsesc9b", "adcsesc10", "adcsesc10a",
        "adcsesc10b", "adcsesc11", "adcsesc13", "adcsesc14", "adcsesc15",
        "coerceandrelayntlmtoadcs",
    }
)

#: Statuses of a step that has not run: the only ones a declined CA re-marks.
_NOT_RUN_STATUSES = frozenset({"", "discovered", "theoretical", "pending", "not_executed"})


def _issuing_authorities(notes: Any, fallback_ca: str) -> list[str]:
    """The authorities a step can obtain its certificate from (casefolded names).

    A template step: the live authorities that publish its template
    (``publishing_cas``, orphaned ones excluded). A CA step: the vulnerable CA it
    names. Older steps with neither fall back to the domain's recorded CA.
    """
    from adscan_core.reporting.adcs_finding_state import (  # noqa: PLC0415
        CA_REACH_ORPHANED,
        PUBLISHING_CAS_KEY,
        normalize_publishing_cas,
    )

    notes_map = notes if isinstance(notes, dict) else {}
    publishing = normalize_publishing_cas(notes_map.get(PUBLISHING_CAS_KEY))
    if publishing:
        return [
            entry["name"].casefold()
            for entry in publishing
            if entry["reach"] != CA_REACH_ORPHANED and entry["name"]
        ]
    names = [
        str(entry.get("name") or "").split("@", 1)[0].strip().casefold()
        for entry in (notes_map.get("vulnerable_resources") or [])
        if isinstance(entry, dict)
        and str(entry.get("kind") or "").strip().lower() == "enterpriseca"
        and entry.get("name")
    ]
    if names:
        return names
    named = str(notes_map.get("ca_name") or fallback_ca or "").split("@", 1)[0].strip()
    return [named.casefold()] if named else []


def stamp_declined_ca_steps(shell: Any, *, domain: str) -> int:
    """Mark every step that needs a declined CA to issue as ``reversal_not_proven``.

    The ONE place a declined CA reaches the graph. The gate is asked by the step
    that happens to run first; every other step that would have to obtain its
    certificate from the same authority (ESC1 to ESC4, ESC6, ESC7, ESC8, ESC9, ESC10,
    ESC11, ESC13, ESC14, ESC15, the relay to web enrollment) is declined for the
    same reason, whether or not the run ever reached it, and says so with the CA
    named. A step is re-marked only when it has not run and EVERY authority it
    could use was declined this session, so a template another CA can still
    issue keeps its route. Never raises; returns how many steps were marked.
    """
    declined = {
        str(refusal.get("ca") or "").split("@", 1)[0].strip().casefold()
        for refusal in reversal_refusals(shell)
    }
    declined.discard("")
    if not declined or not domain:
        return 0
    marked = 0
    try:
        from adscan_internal.services import (  # noqa: PLC0415
            attack_graph_service,
            graph_runtime,
        )
        from adscan_internal.services.graph_runtime_edits import (  # noqa: PLC0415
            edge_ref_for_edge,
        )

        graph = attack_graph_service.load_attack_graph(shell, domain) or {}
        domain_entry = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
        fallback_ca = str(domain_entry.get("ca") or graph.get("ca_name") or "")
        for edge in list(graph.get("edges") or ()):
            if not isinstance(edge, dict):
                continue
            if str(edge.get("relation") or "").strip().lower() not in ISSUING_RELATIONS:
                continue
            if str(edge.get("status") or "").strip().lower() not in _NOT_RUN_STATUSES:
                continue
            notes = edge.get("notes") if isinstance(edge.get("notes"), dict) else {}
            if notes.get("not_executed_reason") == NOT_EXECUTED_REASON:
                continue
            authorities = _issuing_authorities(notes, fallback_ca)
            if not authorities or not all(name in declined for name in authorities):
                continue
            if graph_runtime.patch_runtime_edge(
                shell,
                domain,
                edge_ref_for_edge(edge),
                notes={
                    "not_executed_reason": NOT_EXECUTED_REASON,
                    "ca_name": ", ".join(sorted({a.upper() for a in authorities})),
                },
                status="theoretical",
                origin="reversal_not_proven",
            ):
                marked += 1
    except Exception as exc:  # noqa: BLE001 - marking is best-effort, never blocks the gate
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if marked:
        print_info_debug(f"reversal-capability: {marked} certificate step(s) marked {NOT_EXECUTED_REASON}")
    return marked


def _record_refusal(
    shell: Any, *, ca_name: str, verdicts: list[RightVerdict], surface: str, technique: str
) -> None:
    refusals = getattr(shell, _SHELL_REFUSALS_ATTR, None)
    if not isinstance(refusals, list):
        refusals = []
        try:
            setattr(shell, _SHELL_REFUSALS_ATTR, refusals)
        except Exception:  # noqa: BLE001
            pass
    first = not any(r.get("ca") == ca_name for r in refusals)
    refusals.append(
        {
            "ca": ca_name,
            "surface": surface,
            "technique": technique,
            "reasons": [v.reason for v in verdicts],
        }
    )
    if first:
        print_info(mark_sensitive(refusal_line(ca_name=ca_name, verdicts=verdicts), "detail"))
    else:
        # Every declined step is visible; the full reason was printed once per CA.
        what = technique or "This certificate step"
        print_info(
            f"{what} did not run on {mark_sensitive(ca_name, 'hostname')}, for the reason "
            "given above for this CA."
        )


def reversal_refusals(shell: Any) -> list[dict[str, Any]]:
    """Certificate steps declined this session for want of a proven revoke right."""
    refusals = getattr(shell, _SHELL_REFUSALS_ATTR, None)
    return list(refusals) if isinstance(refusals, list) else []


async def require_reversal_capability(
    shell: Any,
    *,
    domain: str,
    ca_name: str,
    ca_host: str,
    surface: str,
    technique: str = "",
) -> Optional[str]:
    """Async form for the issuance seams: ``None`` to proceed, else the refusal token.

    The probe itself drives its own short-lived connection through the async
    bridge (``run_async_sync`` offloads it to a worker thread under a running
    loop), so nothing bound to this loop is created or kept. A CA whose domain
    is outside the engagement scope returns the scope token, never the
    reversibility one.
    """
    if not _authority_in_scope(
        shell, domain=domain, ca_name=ca_name, ca_host=ca_host, surface=surface, technique=technique
    ):
        from adscan_core.reporting.engagement_scope import (  # noqa: PLC0415
            NOT_EXECUTED_OUTSIDE_SCOPE,
        )

        return NOT_EXECUTED_OUTSIDE_SCOPE
    if issuance_permitted(
        shell, domain=domain, ca_name=ca_name, ca_host=ca_host, surface=surface, technique=technique
    ):
        return None
    return NOT_EXECUTED_REASON


async def esc_reversal_refusal(config: Any, *, technique: str, surface: str) -> Any:
    """``None`` to proceed, else the declined ``EscResult`` for an ESC flow.

    Shared by the ESC runner and the relay entries (ESC8, ESC11), which ask
    before any write and before any coercion.
    """
    from adscan_internal.services.adcs.esc_types import EscResult  # noqa: PLC0415

    refusal = await require_reversal_capability(
        getattr(config, "shell", None),
        domain=str(getattr(config, "domain", "") or ""),
        ca_name=str(getattr(config, "ca_name", "") or ""),
        ca_host=str(getattr(config, "ca_fqdn", "") or getattr(config, "ca_host", "") or ""),
        surface=surface,
        technique=technique,
    )
    if refusal is None:
        return None
    return EscResult(
        success=False,
        esc=int(getattr(config, "esc", 0) or 0),
        error=refusal,
        evidence={"not_executed_reason": refusal, "certificate_issued": False},
    )


__all__ = [
    "ISSUING_RELATIONS",
    "ca_revert_candidates",
    "revoke_right_verdicts",
    "stamp_declined_ca_steps",
    "esc_reversal_refusal",
    "ISSUANCE_VERDICT_KEY",
    "NOT_EXECUTED_REASON",
    "issuance_permitted",
    "refusal_line",
    "require_reversal_capability",
    "reversal_refusals",
]
