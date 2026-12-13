"""DNS discovery service for ADscan.

This module extracts the DNS discovery helpers from the monolithic `adscan.py`.
It is intentionally focused on discovery primitives used across multiple flows:

- SRV record discovery via direct DNS queries
- IPv4 address resolution with layered resolver fallbacks
- PDC discovery via a specific resolver with UDP→TCP fallback

The service is CLI-friendly: it uses `adscan_internal.rich_output` for debug
messages and centralizes DNS transport through dnspython instead of shelling out
to external CLI resolvers.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Protocol
import ipaddress
import re
import socket
import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.reversename
import dns.rdatatype

from adscan_internal import telemetry
from adscan_internal.services.network_preflight_service import (
    NetworkPreflightHost,
    assess_target_reachability,
)
from adscan_internal.rich_output import (
    mark_sensitive,
    print_error_context,
    print_info_debug,
    print_info_verbose,
    print_exception,
    print_warning,
    print_warning_debug,
)


class _DNSDiscoveryHost(Protocol):
    """Host interface required by DNSDiscoveryService."""

    def run_command(self, command: str, **kwargs):  # noqa: ANN001
        ...


@dataclass(frozen=True)
class DNSDiscoveryRuntime:
    """Runtime configuration and helpers for DNSDiscoveryService."""

    dig_compat_flags: str


@dataclass(frozen=True)
class DNSQueryResult:
    """Structured DNS query result used internally by the discovery service."""

    answers: list[str]
    error: str | None = None
    rcode: str | None = None


def is_dns_resolution_error(error_output: str) -> bool:
    """Return True if output indicates a DNS resolution failure."""
    normalized = (error_output or "").lower()
    return any(
        needle in normalized
        for needle in (
            "could not resolve host",
            "temporary failure in name resolution",
            "name resolution",
            "nodename nor servname provided",
        )
    )


def is_host_resolvable(hostname: str, *, timeout_seconds: int = 6) -> bool:
    """Return True if the system can resolve a hostname using the current resolver."""
    hostname = (hostname or "").strip()
    if not hostname:
        return False
    try:
        socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        return True
    except Exception:
        return False


def _is_loopback_ip(value: str) -> bool:
    """Return True if value is a loopback IP address."""
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_private_or_loopback_ip(value: str) -> bool:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(parsed.is_private or parsed.is_loopback)


def _is_valid_ipv4(value: str) -> bool:
    """Return True when value is a syntactically valid IPv4 address."""
    candidate = str(value or "").strip()
    if not candidate:
        return False
    try:
        return ipaddress.ip_address(candidate).version == 4
    except ValueError:
        return False


def normalize_ipv4_candidates(candidates: list[str | None]) -> list[str]:
    """Normalize, deduplicate and IPv4-validate a candidate list (order-preserving).

    Single source of truth for IPv4 validate/dedup across the DC/PDC selection
    path. Strips empty/whitespace values, drops anything that is not a valid
    IPv4 literal, and removes duplicates while preserving first-seen order.

    Args:
        candidates: Raw candidate values (may include None / whitespace).

    Returns:
        Deduplicated list of valid IPv4 strings in first-seen order.
    """
    normalized: list[str] = []
    for candidate in candidates:
        value = str(candidate or "").strip()
        if not value or not _is_valid_ipv4(value):
            continue
        if value not in normalized:
            normalized.append(value)
    return normalized


def choose_preferred_pdc_ip(
    ip_candidates: list[str],
    *,
    preferred_ips: list[str | None] | None = None,
    reference_ip: str | None = None,
) -> str | None:
    """Select the best IP from DNS answers, preferring known PDC addresses.

    Args:
        ip_candidates: List of IP addresses from DNS resolution
        preferred_ips: List of preferred IPs (e.g., known PDC IPs) in priority order
        reference_ip: Reference IP to match subnet (first two octets)

    Returns:
        Selected IP address or None if no valid candidate
    """
    if not ip_candidates:
        if preferred_ips:
            for pref in preferred_ips:
                if pref and _is_valid_ipv4(pref):
                    return pref
        return None

    normalized: list[str] = []
    for ip_val in ip_candidates:
        if ip_val and _is_valid_ipv4(ip_val) and ip_val not in normalized:
            normalized.append(ip_val)

    if not normalized:
        if preferred_ips:
            for pref in preferred_ips:
                if pref and _is_valid_ipv4(pref):
                    return pref
        return None

    fallback_pref: str | None = None
    if preferred_ips:
        for pref in preferred_ips:
            if not pref or not _is_valid_ipv4(pref):
                continue
            if pref in normalized:
                return pref
            if fallback_pref is None:
                fallback_pref = pref

    if reference_ip and _is_valid_ipv4(reference_ip):
        ref_parts = reference_ip.split(".")
        for candidate in normalized:
            cand_parts = candidate.split(".")
            if len(ref_parts) >= 2 and len(cand_parts) >= 2:
                if cand_parts[:2] == ref_parts[:2]:
                    return candidate

    for candidate in normalized:
        if not _is_loopback_ip(candidate):
            return candidate

    if fallback_pref:
        return fallback_pref

    return normalized[0]


# Ports that DEFINE a domain controller: LDAP + Kerberos. Probing these (not
# DNS/53) is what binds reachability to "is this a usable KDC/DC", per spec.
DC_REACHABILITY_PROBE_PORTS: tuple[int, ...] = (389, 88)

# Per-probe TCP budget. The local-lab default (2.0s) is too tight for VPN RTT
# to HTB/segmented client networks; 5.0s is the AD-constraints §7bis guidance.
# Amplio != infinito — this is a hard ceiling, never unbounded.
DC_REACHABILITY_VPN_BUDGET_SECONDS: float = 5.0


@dataclass(frozen=True)
class DcIpSelection:
    """Outcome of reachability-aware DC/KDC IP selection for one FQDN.

    Attributes:
        selected_ip: The chosen DC/KDC IP, or None only when there are no
            valid candidates at all (never None merely because probes timed out).
        candidates: Full ordered candidate set actually considered (provided
            first, then DNS), de-duplicated and IPv4-validated.
        reachable_ips: Subset of candidates that passed route + at least one
            open probe port.
        source_by_ip: Per-IP provenance for audit ("provided" | "dns").
        reason: One of "provided_reachable" | "dns_reachable" |
            "pure_fallback_unverified" | "cross_domain_unreachable" | "none".
        unreachable_dns_ip: The target realm's OWN best DNS A-record IP, even
            when ``selected_ip is None``. ALWAYS a realm-authoritative A-record
            (drawn from ``dns_candidates``), NEVER a provided/source resolver IP
            — so a caller can persist it as a pivot-retry breadcrumb for a
            cross-domain-unreachable realm without re-introducing the cross-realm
            DC-IP leak (the connectivity record stays ``reachable=False`` so it is
            never selected as a KDC pre-pivot). None when there are no DNS
            A-record candidates at all.
    """

    selected_ip: str | None
    candidates: list[str]
    reachable_ips: list[str]
    source_by_ip: dict[str, str]
    reason: str
    unreachable_dns_ip: str | None = None
    #: Candidates the engagement scope excludes. They were never probed and are
    #: never selected; a caller records them so the excluded domain controller
    #: stays known (the lockout authority, for one) without being contacted.
    scope_excluded_ips: list[str] = field(default_factory=list)


#: ``DcIpSelection.reason`` when every candidate is excluded from the scope.
DC_SELECTION_EXCLUDED_BY_SCOPE = "excluded_by_engagement_scope"

#: Shell attribute: per domain, the PDC emulator the engagement scope excludes
#: (``{"ip": ..., "hostname": ...}``). Session state, never ``domains_data``.
_SCOPE_EXCLUDED_PDC_ATTR = "_engagement_scope_excluded_pdc"


def _report_resolved_to_engagement_scope(host: Any, name: str, addresses: list[str]) -> None:
    """Report every address a name resolved to (a domain controller's included).

    ``host`` is the shell the discovery runs for when it is one; the report
    falls back to the registered session otherwise. The name of a domain is
    skipped by the reporting call itself: its A records are its controllers'.
    """
    if not addresses:
        return
    from adscan_internal.services.engagement_scope_targets import (  # noqa: PLC0415
        report_resolved_addresses,
    )

    shell = host if hasattr(host, "domains_data") else None
    report_resolved_addresses({name: addresses}, shell=shell)


def _dc_candidates_in_scope(
    host: Any,
    candidates: list[str],
    *,
    fqdn: str | None,
    domain: str | None,
    resolved: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Split DC candidates by the engagement scope, before any probe.

    The scope SSOT decides (``engagement_scope.partition_targets_in_scope``,
    directory purpose: locating a domain controller is LDAP and Kerberos). The
    addresses the name resolved to (``resolved``: the DNS answers for ``fqdn``,
    never an address the operator supplied, which may be another controller's)
    are reported first, so an entry naming the domain controller excludes each
    of its addresses and the controller is recognised at each of them. Returns
    ``(allowed, excluded)``; without an asset scope every candidate is allowed.
    """
    from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
        Contact,
        asset_scope_recorded,
        note_host_addresses,
        partition_targets_in_scope,
    )

    if not candidates:
        return [], []
    # The DOMAIN half first: an address the session attributes to a domain a
    # recorded decision keeps out (one of its controllers, or a name under its
    # DNS suffix) is never a candidate, whatever domain is being located. The
    # wire's own ladder decides, so a controller of an in-scope domain always
    # stays and an undecided domain refuses nothing.
    domain_refused = _domain_scope_refused_candidates(host, candidates)
    if domain_refused:
        candidates = [ip for ip in candidates if ip not in domain_refused]
    if not candidates or not asset_scope_recorded(host):
        return list(candidates), list(domain_refused)
    if fqdn and resolved:
        note_host_addresses(host, host=fqdn, addresses=resolved)
    split = partition_targets_in_scope(
        host,
        candidates,
        contact=Contact("ldap"),
        surface="dc_selection",
        what="Domain controller selection",
        domain=domain,
    )
    return list(split.allowed), [*domain_refused, *(str(item) for item in split.refused_items)]


def dc_addresses_in_scope(
    host: Any,
    candidates: list[str],
    *,
    domain: str | None,
    fqdn: str | None = None,
    resolved: list[str] | None = None,
) -> list[str]:
    """The domain-controller addresses the engagement scope lets ``host`` contact.

    The public form of the DC-selection decision (:func:`_dc_candidates_in_scope`)
    for a seam that already holds a controller's address and contacts it next
    (the forest-identity ping, the forest-topology lookup). A refusal is
    recorded under ``dc_selection`` and announced once. Without any scope every
    candidate is returned.
    """
    allowed, _excluded = _dc_candidates_in_scope(
        host,
        [str(ip).strip() for ip in candidates or [] if str(ip or "").strip()],
        fqdn=fqdn,
        domain=domain,
        resolved=resolved,
    )
    return allowed


def _domain_scope_refused_candidates(host: Any, candidates: list[str]) -> list[str]:
    """The candidates the engagement DOMAIN scope refuses (directory contact, LDAP)."""
    if not hasattr(host, "domains_data"):
        return []
    from adscan_core.net_egress_guard import DOMAIN_OUTSIDE_SCOPE  # noqa: PLC0415
    from adscan_internal.services.engagement_scope_wire import (  # noqa: PLC0415
        domain_wire_verdict,
    )

    refused: list[str] = []
    for ip in candidates:
        try:
            token, _cacheable = domain_wire_verdict(host, ip, 389)
        except Exception as exc:  # noqa: BLE001 - the wire stays the backstop
            telemetry.capture_exception(exc)
            continue
        if token == DOMAIN_OUTSIDE_SCOPE:
            refused.append(ip)
    return refused


def note_scope_excluded_pdc(
    host: Any, *, domain: str | None, hostname: str | None, ips: list[str]
) -> None:
    """Remember that ``domain``'s PDC emulator is excluded from the scope."""
    name = str(domain or "").strip().rstrip(".").lower()
    if not name or not ips:
        return
    try:
        store = getattr(host, _SCOPE_EXCLUDED_PDC_ATTR, None)
        if not isinstance(store, dict):
            store = {}
            setattr(host, _SCOPE_EXCLUDED_PDC_ATTR, store)
        store[name] = {"ip": str(ips[0]), "hostname": str(hostname or "")}
    except Exception:  # noqa: BLE001 - a frozen double keeps no session state
        pass


def scope_excluded_pdc(host: Any, domain: str | None) -> dict[str, str] | None:
    """The PDC emulator of ``domain`` the scope excludes, when one was seen."""
    store = getattr(host, _SCOPE_EXCLUDED_PDC_ATTR, None)
    if not isinstance(store, dict):
        return None
    entry = store.get(str(domain or "").strip().rstrip(".").lower())
    return dict(entry) if isinstance(entry, dict) else None


def select_reachable_dc_ip(
    *,
    reachability_host: NetworkPreflightHost,
    dns_candidates: list[str],
    provided_ips: list[str | None] | None = None,
    reference_ip: str | None = None,
    probe_ports: tuple[int, ...] = DC_REACHABILITY_PROBE_PORTS,
    expected_interface: str | None = None,
    timeout_seconds: float = DC_REACHABILITY_VPN_BUDGET_SECONDS,
    cross_domain: bool = False,
    fqdn: str | None = None,
    domain: str | None = None,
) -> DcIpSelection:
    """Select a reachable DC/KDC IP among the candidates the engagement scope allows.

    The engagement scope is applied FIRST, to every input a later step could
    pick from (the probe loop, the subnet hint, the pure fallback): a domain
    controller the scope excludes is never probed, never selected and never the
    fallback. The selection itself is :func:`_select_reachable_dc_ip_in_scope`
    (see it for the reachability and realm rules, which are unchanged).

    Args:
        reachability_host: Host handle exposing ``run_command`` (the shell).
        dns_candidates: A-records of the domain controller name.
        provided_ips: Operator-provided / known-reachable IPs.
        reference_ip: Subnet-match hint for the pure-selector fallback only.
        probe_ports: TCP ports defining a DC (default 389/88).
        expected_interface: Optional expected route interface.
        timeout_seconds: Per-probe TCP budget.
        cross_domain: Resolving a DIFFERENT (trusted) realm's DC.
        fqdn: The domain controller name the DNS candidates were resolved from,
            when the caller knows it. Reported to the engagement scope so an
            entry naming the host excludes each of its addresses.
        domain: The domain the candidates belong to, when known.

    Returns:
        A ``DcIpSelection``. ``scope_excluded_ips`` lists the candidates the
        scope excludes; when every candidate is excluded the result is
        ``selected_ip=None, reason="excluded_by_engagement_scope"``.
    """
    requested: list[str] = []
    for ip_val in (
        *normalize_ipv4_candidates(list(provided_ips or [])),
        *normalize_ipv4_candidates(list(dns_candidates or [])),
    ):
        if not _is_loopback_ip(ip_val) and ip_val not in requested:
            requested.append(ip_val)
    allowed, scope_excluded = _dc_candidates_in_scope(
        reachability_host,
        requested,
        fqdn=fqdn,
        domain=domain,
        resolved=[ip for ip in normalize_ipv4_candidates(list(dns_candidates or []))],
    )
    if scope_excluded:
        excluded = set(scope_excluded)
        dns_candidates = [ip for ip in (dns_candidates or []) if str(ip).strip() not in excluded]
        provided_ips = [
            ip for ip in (provided_ips or []) if ip and str(ip).strip() not in excluded
        ]
        if reference_ip and str(reference_ip).strip() in excluded:
            reference_ip = None
        if not allowed:
            return DcIpSelection(
                selected_ip=None,
                candidates=[],
                reachable_ips=[],
                source_by_ip={},
                reason=DC_SELECTION_EXCLUDED_BY_SCOPE,
                unreachable_dns_ip=None,
                scope_excluded_ips=scope_excluded,
            )
    selection = _select_reachable_dc_ip_in_scope(
        reachability_host=reachability_host,
        dns_candidates=dns_candidates,
        provided_ips=provided_ips,
        reference_ip=reference_ip,
        probe_ports=probe_ports,
        expected_interface=expected_interface,
        timeout_seconds=timeout_seconds,
        cross_domain=cross_domain,
    )
    if scope_excluded:
        return replace(selection, scope_excluded_ips=scope_excluded)
    return selection


def _select_reachable_dc_ip_in_scope(
    *,
    reachability_host: NetworkPreflightHost,
    dns_candidates: list[str],
    provided_ips: list[str | None] | None = None,
    reference_ip: str | None = None,
    probe_ports: tuple[int, ...] = DC_REACHABILITY_PROBE_PORTS,
    expected_interface: str | None = None,
    timeout_seconds: float = DC_REACHABILITY_VPN_BUDGET_SECONDS,
    cross_domain: bool = False,
) -> DcIpSelection:
    """Reachability-aware DC/KDC IP selection composing candidate union + probes.

    Composes (1) candidate-set construction (provided_ips FIRST, then DNS
    A-records — the rule that fixes the multi-homed PingPong bug), (2) a route
    + TCP-port reachability probe of LDAP/Kerberos ports (389/88, NOT 53), and
    (3) a deterministic pure-selector fallback when no candidate is verifiably
    reachable.

    Reachability is the PRIMARY selection key; candidate order is only the
    tiebreaker among equally-reachable IPs. Because provided IPs come first, a
    reachable operator-provided IP beats a reachable DNS IP.

    Observe-vs-infer safeguard: a timeout never yields a negative verdict and
    nothing is cached. If every candidate's ports are filtered/timed out (vs
    explicitly refused with RST), the result is treated as INCONCLUSIVE and the
    function falls back to the pure selector (``choose_preferred_pdc_ip``) —
    it never returns ``selected_ip=None`` on a transient VPN hiccup. The next
    call re-probes cleanly. No ``PostureSignal`` is emitted here (this is
    route/port reachability, not DC hardening).

    The Kerberos SPN invariant is preserved: this returns an IP for the KDC
    network address ONLY. The FQDN flows separately into the SPN field; the
    caller must never leak the selected IP into a Kerberos SPN.

    Args:
        reachability_host: Host handle exposing ``run_command`` (the shell).
        dns_candidates: A-records from ``resolve_ipv4_addresses_robust``.
        provided_ips: Operator-provided / known-reachable IPs (HIGH priority).
        reference_ip: Subnet-match hint for the pure-selector fallback only;
            NOT auto-injected as a candidate.
        probe_ports: TCP ports defining a DC (default 389/88).
        expected_interface: Optional expected route interface.
        timeout_seconds: Per-probe TCP budget (VPN-tuned default).
        cross_domain: When True, this is resolving a DIFFERENT (trusted) realm's
            DC. In that mode a provided/reference IP is treated as a DNS RESOLVER
            ONLY — never as a DC candidate. Only an IP that is present in the
            target realm's own A-records (``dns_candidates``) AND reachable may be
            selected. If no DNS-derived IP is reachable the result is
            ``selected_ip=None, reason="cross_domain_unreachable"`` — the source
            realm's DC IP must NEVER be substituted as the foreign realm's PDC
            (it is the wrong KDC → KDC_ERR_WRONG_REALM). Defaults to False, which
            preserves the same-domain behavior byte-for-byte.

    Returns:
        A ``DcIpSelection`` describing the chosen IP, the candidate set, the
        reachable subset, per-IP provenance, and the selection reason.
    """
    # 1. Candidate-set construction (§4): provided FIRST, then DNS, de-duped.
    provided_clean = normalize_ipv4_candidates(list(provided_ips or []))
    dns_clean = normalize_ipv4_candidates(list(dns_candidates or []))

    # Best realm-authoritative A-record for the discovered-but-unreachable
    # breadcrumb. ALWAYS drawn from the target realm's own DNS answers
    # (``dns_clean``), so it is NEVER a provided/source resolver IP. Surfaced on
    # every return (notably the cross_domain_unreachable verdicts where
    # ``selected_ip is None``) so the caller can persist a pivot-retry breadcrumb
    # carrying the realm's REAL DC IP without leaking the source realm's DC.
    best_dns_ip = dns_clean[0] if dns_clean else None

    source_by_ip: dict[str, str] = {}
    candidates: list[str] = []
    for ip_val in (*provided_clean, *dns_clean):
        if _is_loopback_ip(ip_val):
            continue
        if ip_val not in source_by_ip:
            source_by_ip[ip_val] = "provided" if ip_val in provided_clean else "dns"
            candidates.append(ip_val)

    if not candidates:
        return DcIpSelection(
            selected_ip=None,
            candidates=[],
            reachable_ips=[],
            source_by_ip={},
            reason="none",
            unreachable_dns_ip=best_dns_ip,
        )

    # 2. Probe each candidate; reachable iff route.ok AND any probe port open.
    reachable_ips: list[str] = []
    # DNS-derived candidates (target realm's own A-records) that have a working
    # route, regardless of port verdict. Used by the cross_domain fallback to
    # distinguish "route exists, ports inconclusive/closed" (observe-vs-infer:
    # admissible unverified fallback) from "no route at all" (definitively
    # discovered-but-unreachable → no leak of the source realm's DC).
    dns_routed: list[str] = []
    dns_set = set(dns_clean)
    any_filtered = False
    for candidate in candidates:
        try:
            assessment = assess_target_reachability(
                reachability_host,
                target_ip=candidate,
                expected_interface=expected_interface,
                tcp_ports=tuple(probe_ports),
                timeout_seconds=timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001 — never let a probe failure crash selection.
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            any_filtered = True
            continue

        if assessment.route.ok and candidate in dns_set:
            dns_routed.append(candidate)

        if assessment.route.ok and any(
            assessment.is_port_open(port) for port in probe_ports
        ):
            reachable_ips.append(candidate)
        elif assessment.route.ok and any(
            assessment.is_port_filtered(port) for port in probe_ports
        ):
            # Route works but ports timed out → inconclusive, not "closed".
            any_filtered = True

    # 3. Among reachable candidates, prefer a DNS-resolved (realm-authoritative)
    #    IP over a provided/known IP. The target domain's DNS A-records resolve
    #    THAT domain's DC FQDN, so a reachable DNS IP is guaranteed to serve the
    #    target realm. The provided/known IP, by contrast, can belong to a
    #    DIFFERENT realm: trust enumeration calls this with the SOURCE domain's
    #    resolver/DC IP as `provided_ips` while querying a TRUSTED domain's PDC.
    #    That source-realm DC is reachable on 389/88 but is the WRONG KDC for the
    #    target realm — selecting it sends the cross-realm TGS to the wrong KDC
    #    (observed: essos DC chosen for sevenkingdoms.local PDC → KDC_ERR_WRONG_REALM).
    #    So the provided IP wins ONLY when no DNS A-record is reachable — which is
    #    exactly the multi-homed case it was added for (DNS gave only an
    #    unroutable internal IP; the operator-provided IP for THIS same domain is
    #    the reachable one). DNS-reachable-first is realm-safe and preserves that.
    if reachable_ips:
        # "DNS-resolved" = present in the target domain's A-record set
        # (``dns_clean``), regardless of whether it is ALSO an operator-provided
        # IP. Use set membership, NOT the first-seen ``source_by_ip`` label: an
        # IP that is both provided AND a DNS A-record is still realm-authoritative
        # and must win over a provided-ONLY IP from a different realm.
        dns_reachable = [ip for ip in reachable_ips if ip in dns_set]
        if cross_domain:
            # Cross-domain: a provided/reference IP is a DNS RESOLVER for the
            # foreign realm, NOT a DC candidate for it. ONLY a reachable IP from
            # the target realm's own A-records may win. If none of the target's
            # A-records are reachable, fall through to the cross-domain
            # unreachable verdict below — never substitute the source realm's DC.
            if dns_reachable:
                selected = dns_reachable[0]
                return DcIpSelection(
                    selected_ip=selected,
                    candidates=candidates,
                    reachable_ips=reachable_ips,
                    source_by_ip=source_by_ip,
                    reason="dns_reachable",
                    unreachable_dns_ip=best_dns_ip,
                )
        else:
            selected = dns_reachable[0] if dns_reachable else reachable_ips[0]
            reason = (
                "provided_reachable"
                if source_by_ip.get(selected) == "provided"
                else "dns_reachable"
            )
            return DcIpSelection(
                selected_ip=selected,
                candidates=candidates,
                reachable_ips=reachable_ips,
                source_by_ip=source_by_ip,
                reason=reason,
                unreachable_dns_ip=best_dns_ip,
            )

    # 4. Nothing verifiably reachable → deterministic pure-selector fallback.
    # This preserves today's behavior exactly and, critically, NEVER returns
    # None on a transient timeout (observe-vs-infer): a VPN hiccup must not
    # trip the "PDC not reachable" panel. `any_filtered` is informational here
    # — the fallback path is identical for closed and filtered, because in both
    # cases we have no positive proof and must not infer a negative verdict.
    _ = any_filtered
    if cross_domain:
        # Cross-domain pure fallback: the foreign realm's A-records are the ONLY
        # admissible source. preferred_ips / reference_ip belong to the SOURCE
        # realm (resolver) and must NOT be substitutable as the foreign PDC.
        #
        # Discovered-but-unreachable verdict: if NONE of the target realm's own
        # A-records even have a working ROUTE, the realm is genuinely unreachable
        # from this vantage — return None so the caller marks it
        # discovered-but-unreachable and stops. NEVER leak the source realm's DC.
        #
        # Observe-vs-infer: a routed A-record whose ports were closed/filtered is
        # still an admissible UNVERIFIED fallback (a transient port hiccup must
        # not bury a real target DC), but the source realm's IP is never one.
        if not dns_routed:
            return DcIpSelection(
                selected_ip=None,
                candidates=candidates,
                reachable_ips=[],
                source_by_ip=source_by_ip,
                reason="cross_domain_unreachable",
                unreachable_dns_ip=best_dns_ip,
            )
        fallback = choose_preferred_pdc_ip(
            dns_routed,
            preferred_ips=None,
            reference_ip=None,
        )
        if not fallback:
            return DcIpSelection(
                selected_ip=None,
                candidates=candidates,
                reachable_ips=[],
                source_by_ip=source_by_ip,
                reason="cross_domain_unreachable",
                unreachable_dns_ip=best_dns_ip,
            )
        return DcIpSelection(
            selected_ip=fallback,
            candidates=candidates,
            reachable_ips=[],
            source_by_ip=source_by_ip,
            reason="pure_fallback_unverified",
            unreachable_dns_ip=best_dns_ip,
        )

    fallback = choose_preferred_pdc_ip(
        dns_clean,
        preferred_ips=list(provided_ips or []) or None,
        reference_ip=reference_ip,
    )
    return DcIpSelection(
        selected_ip=fallback,
        candidates=candidates,
        reachable_ips=[],
        source_by_ip=source_by_ip,
        reason="pure_fallback_unverified",
        unreachable_dns_ip=best_dns_ip,
    )


def preflight_install_dns(
    hostnames: list[str],
    *,
    attempts: int = 3,
    backoff_seconds: int = 3,
    context_label: str = "network preflight",
) -> bool:
    """Ensure required hostnames can be resolved before running git/pip installs."""
    hostnames = [name.strip() for name in hostnames if name and name.strip()]
    if not hostnames:
        return True

    for attempt in range(1, attempts + 1):
        failed = [name for name in hostnames if not is_host_resolvable(name)]
        if not failed:
            return True
        if attempt < attempts:
            wait_s = backoff_seconds * attempt
            print_warning(
                f"{context_label}: DNS resolution failed for {', '.join(failed)}; "
                f"retrying ({attempt}/{attempts}) in {wait_s}s..."
            )
            time.sleep(wait_s)
            continue

    print_error_context(
        "DNS resolution is not working for required install hosts.",
        context={"hosts": ", ".join(hostnames)},
        suggestions=[
            "Check /etc/resolv.conf (nameserver entries)",
            f"Verify DNS: getent hosts {hostnames[0]}",
            "If you're on a VPN/lab, ensure public DNS resolution works (GitHub/PyPI) or configure a working resolver",
            "Then re-run: adscan install --verbose",
        ],
        show_exception=False,
        exception=None,
    )
    return False


class DNSDiscoveryService:
    """DNS discovery helpers used by domain/collector workflows."""

    def __init__(self, host: _DNSDiscoveryHost, runtime: DNSDiscoveryRuntime):
        self._host = host
        self._rt = runtime

    def _note_pdc_scope_exclusion(
        self,
        domain: str,
        hostname: str | None,
        ip_candidates: list[str],
        selection: DcIpSelection,
    ) -> None:
        """Remember a PDC emulator the engagement scope excludes.

        The PDC emulator is the lockout authority. When the scope excludes it,
        the scan runs against another domain controller and must know it is a
        replica (lockout counters read there are not authoritative), so the
        excluded PDC's identity is kept, from DNS data, without contacting it.
        """
        excluded = [ip for ip in ip_candidates if ip in set(selection.scope_excluded_ips)]
        if excluded:
            note_scope_excluded_pdc(
                self._host, domain=domain, hostname=hostname, ips=excluded
            )

    def _resolve_query_nameservers(self, resolver: str | None) -> list[str]:
        """Return resolver IPs to use for a DNS query in priority order."""
        if resolver:
            return [resolver]
        return self._get_resolv_conf_nameservers(include_loopback=True)

    def _extract_dns_answers(
        self,
        response: dns.message.Message,
        *,
        rdtype: str,
    ) -> list[str]:
        """Extract normalized answers from a dnspython response."""
        normalized_rdtype = rdtype.upper()
        answers: list[str] = []

        for rrset in response.answer:
            if dns.rdatatype.to_text(rrset.rdtype).upper() != normalized_rdtype:
                continue
            for item in rrset:
                if normalized_rdtype == "SRV":
                    value = item.target.to_text().rstrip(".")
                elif normalized_rdtype == "A":
                    value = item.address
                elif normalized_rdtype == "PTR":
                    value = item.target.to_text().rstrip(".")
                else:
                    value = item.to_text().strip()
                if value and value not in answers:
                    answers.append(value)

        return answers

    def _query_dns_records(
        self,
        *,
        qname: str,
        rdtype: str,
        resolver: str | None = None,
        tcp: bool = False,
        timeout_seconds: int = 2,
        tries: int = 1,
        checking_disabled: bool = False,
    ) -> DNSQueryResult:
        """Query DNS records directly with dnspython and return structured results."""
        normalized_qname = (qname or "").strip().rstrip(".")
        if not normalized_qname:
            return DNSQueryResult(answers=[], error="invalid_name")

        try:
            query_name = dns.name.from_text(normalized_qname)
        except Exception:
            return DNSQueryResult(answers=[], error="invalid_name")

        try:
            rdtype_value = dns.rdatatype.from_text(rdtype.upper())
        except Exception:
            return DNSQueryResult(answers=[], error="invalid_type")

        nameservers = self._resolve_query_nameservers(resolver)
        if not nameservers:
            return DNSQueryResult(answers=[], error="no_servers")

        last_error: str | None = "no_servers"
        last_rcode: str | None = None

        for nameserver in nameservers:
            if not nameserver:
                continue
            marked_nameserver = mark_sensitive(nameserver, "ip")
            for _attempt in range(max(1, tries)):
                try:
                    message = dns.message.make_query(
                        query_name,
                        rdtype_value,
                        use_edns=False,
                    )
                    if checking_disabled:
                        message.flags |= dns.flags.CD

                    if tcp:
                        response = dns.query.tcp(
                            message,
                            where=nameserver,
                            timeout=timeout_seconds,
                        )
                    else:
                        response = dns.query.udp(
                            message,
                            where=nameserver,
                            timeout=timeout_seconds,
                            ignore_unexpected=True,
                        )
                except dns.exception.Timeout:
                    last_error = "timeout"
                    continue
                except OSError as exc:
                    last_error = "no_servers"
                    print_info_debug(
                        f"[dns] Query transport failure via {marked_nameserver}: {exc}"
                    )
                    continue
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    last_error = "command_failed"
                    print_info_debug(
                        f"[dns] Query failure for {mark_sensitive(normalized_qname, 'domain')} "
                        f"via {marked_nameserver}: {exc}"
                    )
                    continue

                rcode_text = dns.rcode.to_text(response.rcode()).lower()
                last_rcode = rcode_text
                if response.rcode() == dns.rcode.NOERROR:
                    return DNSQueryResult(
                        answers=self._extract_dns_answers(response, rdtype=rdtype),
                        error=None,
                        rcode=rcode_text,
                    )
                if response.rcode() == dns.rcode.NXDOMAIN:
                    return DNSQueryResult(
                        answers=[],
                        error="nxdomain",
                        rcode=rcode_text,
                    )
                if response.rcode() == dns.rcode.SERVFAIL:
                    return DNSQueryResult(
                        answers=[],
                        error="servfail",
                        rcode=rcode_text,
                    )
                if response.rcode() == dns.rcode.REFUSED:
                    return DNSQueryResult(
                        answers=[],
                        error="refused",
                        rcode=rcode_text,
                    )
                return DNSQueryResult(
                    answers=[],
                    error=f"rcode_{rcode_text}",
                    rcode=rcode_text,
                )

        return DNSQueryResult(answers=[], error=last_error, rcode=last_rcode)

    def dig_srv_records(
        self,
        *,
        srv_name: str,
        resolver: str | None = None,
        tcp: bool = False,
        timeout_seconds: int = 2,
        tries: int = 1,
    ) -> tuple[list[str], str | None]:
        """Query SRV records and return target hostnames."""
        normalized_srv = (srv_name or "").strip().rstrip(".")
        if not normalized_srv:
            return [], "invalid_srv_name"
        query_result = self._query_dns_records(
            qname=normalized_srv,
            rdtype="SRV",
            resolver=resolver,
            tcp=tcp,
            timeout_seconds=timeout_seconds,
            tries=tries,
        )
        if query_result.error == "invalid_name":
            return [], "invalid_srv_name"
        if query_result.error in {"timeout", "no_servers"}:
            return [], "no_servers"
        if query_result.error == "command_failed":
            return [], "command_failed"
        return query_result.answers, None

    def dig_srv_records_robust(
        self,
        *,
        srv_name: str,
        resolver: str | None = None,
        tcp: bool = False,
        timeout_seconds: int = 2,
        tries: int = 1,
        allow_fallback: bool = True,
    ) -> tuple[list[str], str | None]:
        """Query SRV records with layered resolver fallbacks."""
        targets, err = self.dig_srv_records(
            srv_name=srv_name,
            resolver=resolver,
            tcp=tcp,
            timeout_seconds=timeout_seconds,
            tries=tries,
        )
        if targets:
            print_info_debug("[dns] dig_srv_records_robust used primary resolver")
            return targets, err

        if not tcp:
            targets_tcp, err_tcp = self.dig_srv_records(
                srv_name=srv_name,
                resolver=resolver,
                tcp=True,
                timeout_seconds=timeout_seconds,
                tries=tries,
            )
            if targets_tcp:
                print_info_debug("[dns] dig_srv_records_robust used TCP fallback")
                return targets_tcp, err_tcp
            if err is None:
                err = err_tcp

        if not allow_fallback:
            return [], err

        if self._should_try_systemd_stub_resolver():
            targets, err = self.dig_srv_records(
                srv_name=srv_name,
                resolver="127.0.0.53",
                tcp=tcp,
                timeout_seconds=timeout_seconds,
                tries=tries,
            )
            if targets:
                print_info_debug(
                    "[dns] dig_srv_records_robust used systemd-resolved stub"
                )
                return targets, err

        get_resolv_nameservers = getattr(self, "_get_resolv_conf_nameservers", None)
        if not callable(get_resolv_nameservers):
            print_info_debug(
                "[dns] dig_srv_records_robust: resolv.conf nameserver check unavailable in this runtime"
            )
            return [], err

        attempted_resolvers: list[str] = []
        for ns in get_resolv_nameservers(include_loopback=False):
            if not ns:
                continue
            if resolver and ns == resolver:
                continue
            attempted_resolvers.append(ns)
            targets, err = self.dig_srv_records(
                srv_name=srv_name,
                resolver=ns,
                tcp=tcp,
                timeout_seconds=timeout_seconds,
                tries=tries,
            )
            if targets:
                print_info_debug(
                    f"[dns] dig_srv_records_robust used resolver {mark_sensitive(ns, 'ip')}"
                )
                return targets, err

        if attempted_resolvers:
            marked = [mark_sensitive(ns, "ip") for ns in attempted_resolvers]
            print_info_debug(
                f"[dns] dig_srv_records_robust exhausted resolver fallbacks: {', '.join(marked)}"
            )

        return [], err
    def resolve_ipv4_addresses(
        self,
        fqdn: str,
        resolver: str | None = None,
        *,
        tcp: bool = False,
    ) -> list[str]:
        """Resolve IPv4 addresses for a hostname via direct DNS queries."""
        marked_fqdn = mark_sensitive(fqdn, "domain")
        print_info_debug(
            f"[_resolve_ipv4_addresses] Resolving IPv4 for FQDN: {marked_fqdn}, resolver: {resolver}"
        )
        query_result = self._query_dns_records(
            qname=fqdn,
            rdtype="A",
            resolver=resolver,
            tcp=tcp,
            timeout_seconds=30,
            tries=1,
        )
        candidates = [
            candidate
            for candidate in query_result.answers
            if candidate and _is_valid_ipv4(candidate) and not _is_loopback_ip(candidate)
        ]

        candidates = [
            c for c in candidates if c and _is_valid_ipv4(c) and not _is_loopback_ip(c)
        ]
        candidates = list(dict.fromkeys(candidates))
        print_info_debug(
            f"[_resolve_ipv4_addresses] Final IP candidates for {marked_fqdn}: {candidates}"
        )
        _report_resolved_to_engagement_scope(self._host, fqdn, candidates)
        return candidates

    def resolve_ipv4_addresses_robust(
        self,
        fqdn: str,
        resolver: str | None = None,
        *,
        tcp: bool = False,
    ) -> list[str]:
        """Resolve IPv4 addresses for a hostname with layered fallbacks."""
        candidates = self.resolve_ipv4_addresses(fqdn, resolver=resolver, tcp=tcp)
        if candidates:
            print_info_debug("[dns] resolve_ipv4_addresses_robust used primary resolver")
            return candidates

        hosts_candidates = self._resolve_ipv4_via_getent(fqdn)
        if hosts_candidates:
            print_info_debug("[dns] resolve_ipv4_addresses_robust used /etc/hosts")
            return hosts_candidates

        if self._should_try_systemd_stub_resolver():
            stub_candidates = self.resolve_ipv4_addresses(
                fqdn, resolver="127.0.0.53", tcp=tcp
            )
            if stub_candidates:
                print_info_debug(
                    "[dns] resolve_ipv4_addresses_robust used systemd-resolved stub"
                )
                return stub_candidates

        attempted_resolvers: list[str] = []
        for ns in self._get_resolv_conf_nameservers(include_loopback=False):
            if not ns:
                continue
            if resolver and ns == resolver:
                continue
            attempted_resolvers.append(ns)
            candidates = self.resolve_ipv4_addresses(fqdn, resolver=ns, tcp=tcp)
            if candidates:
                print_info_debug(
                    f"[dns] resolve_ipv4_addresses_robust used resolver {mark_sensitive(ns, 'ip')}"
                )
                return candidates

        if attempted_resolvers:
            marked = [mark_sensitive(ns, "ip") for ns in attempted_resolvers]
            print_info_debug(
                f"[dns] resolve_ipv4_addresses_robust exhausted resolver fallbacks: {', '.join(marked)}"
            )
        return []

    def reverse_resolve_fqdn(
        self,
        ip: str,
        resolver: str | None = None,
        *,
        tcp: bool = False,
    ) -> str | None:
        """Reverse-resolve an IP address to a hostname (PTR).

        This is a best-effort helper used to normalize NetExec/IP-based findings
        back into BloodHound computer objects (which are typically modeled by
        hostname/FQDN, not raw IPs).

        Args:
            ip: IPv4 address to reverse-resolve.
            resolver: Optional resolver IP to use (e.g. ADscan's local Unbound).
            tcp: Use TCP for DNS lookups when needed.

        Returns:
            Resolved hostname/FQDN without a trailing dot, or None if the PTR
            lookup fails.
        """
        ip_clean = (ip or "").strip()
        if not ip_clean:
            return None

        marked_ip = mark_sensitive(ip_clean, "ip")
        print_info_debug(
            f"[dns_reverse] Resolving PTR for IP: {marked_ip}, resolver: {resolver}"
        )

        try:
            reverse_name = dns.reversename.from_address(ip_clean).to_text().rstrip(".")
            query_result = self._query_dns_records(
                qname=reverse_name,
                rdtype="PTR",
                resolver=resolver,
                tcp=tcp,
                timeout_seconds=30,
                tries=1,
            )
            for candidate in query_result.answers:
                lower_candidate = candidate.lower()
                if not re.match(r"^[a-z0-9.-]+$", lower_candidate):
                    print_info_debug(
                        f"[dns_reverse] PTR ignored invalid hostname for {marked_ip}: {candidate}"
                    )
                    continue
                try:
                    ipaddress.ip_address(candidate.rstrip("."))
                except ValueError:
                    pass
                else:
                    print_info_debug(
                        f"[dns_reverse] PTR ignored IP-literal hostname for {marked_ip}: {candidate}"
                    )
                    continue
                marked_candidate = mark_sensitive(candidate, "host")
                print_info_debug(
                    f"[dns_reverse] PTR resolved {marked_ip} -> {marked_candidate}"
                )
                return candidate
            print_info_verbose(
                f"[dns_reverse] PTR lookup failed for {marked_ip}; no hostname could be resolved."
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_info_verbose(
                f"[dns_reverse] PTR lookup failed for {marked_ip} due to an exception."
            )
            print_exception(show_locals=False, exception=exc)

        return None

    def reverse_resolve_fqdn_robust(
        self,
        ip: str,
        resolver: str | None = None,
        preferred_resolvers: list[str] | None = None,
        *,
        tcp: bool = False,
    ) -> str | None:
        """Reverse-resolve an IP address with layered fallbacks."""
        resolved = self.reverse_resolve_fqdn(ip, resolver=resolver, tcp=tcp)
        if resolved:
            print_info_debug("[dns] reverse_resolve_fqdn_robust used primary resolver")
            return resolved

        reverse_getent = getattr(self, "_reverse_resolve_via_getent", None)
        if callable(reverse_getent):
            hosts_candidate = reverse_getent(ip)
            if hosts_candidate:
                print_info_debug("[dns] reverse_resolve_fqdn_robust used /etc/hosts")
                return hosts_candidate
        else:
            print_info_debug(
                "[dns] reverse_resolve_fqdn_robust: getent fallback unavailable in this runtime"
            )

        preferred_list = [r for r in (preferred_resolvers or []) if r]
        if resolver and resolver in preferred_list:
            preferred_list = [r for r in preferred_list if r != resolver]

        if preferred_list:
            for candidate_resolver in preferred_list:
                resolved = self.reverse_resolve_fqdn(
                    ip, resolver=candidate_resolver, tcp=tcp
                )
                if resolved:
                    print_info_debug(
                        f"[dns] reverse_resolve_fqdn_robust used preferred resolver "
                        f"{mark_sensitive(candidate_resolver, 'ip')}"
                    )
                    return resolved

        should_try_stub = getattr(self, "_should_try_systemd_stub_resolver", None)
        if callable(should_try_stub):
            if should_try_stub():
                stub_candidate = self.reverse_resolve_fqdn(
                    ip, resolver="127.0.0.53", tcp=tcp
                )
                if stub_candidate:
                    print_info_debug(
                        "[dns] reverse_resolve_fqdn_robust used systemd-resolved stub"
                    )
                    return stub_candidate
        else:
            print_info_debug(
                "[dns] reverse_resolve_fqdn_robust: systemd-resolved stub check unavailable in this runtime"
            )

        allow_public = True
        try:
            parsed_ip = ipaddress.ip_address(ip)
            allow_public = not parsed_ip.is_private
        except ValueError:
            allow_public = True
        if not allow_public:
            print_info_debug(
                "[dns] reverse_resolve_fqdn_robust: skipping public resolvers for private IP"
            )

        attempted_resolvers: list[str] = []
        for ns in self._get_resolv_conf_nameservers(include_loopback=False):
            if not ns:
                continue
            if resolver and ns == resolver:
                continue
            if preferred_list and ns in preferred_list:
                continue
            if not allow_public and not _is_private_or_loopback_ip(ns):
                continue
            attempted_resolvers.append(ns)
            resolved = self.reverse_resolve_fqdn(ip, resolver=ns, tcp=tcp)
            if resolved:
                print_info_debug(
                    f"[dns] reverse_resolve_fqdn_robust used resolver {mark_sensitive(ns, 'ip')}"
                )
                return resolved

        if attempted_resolvers:
            marked = [mark_sensitive(ns, "ip") for ns in attempted_resolvers]
            print_info_debug(
                f"[dns] reverse_resolve_fqdn_robust exhausted resolver fallbacks: {', '.join(marked)}"
            )
        return None


    def _get_resolv_conf_nameservers(self, *, include_loopback: bool) -> list[str]:
        nameservers: list[str] = []
        # Windows has no resolv.conf: the host resolver (usually the DC) is
        # authoritative there, so there is nothing to read.
        from adscan_core.pal.paths import system_resolv_conf

        resolv_conf = system_resolv_conf()
        if resolv_conf is None:
            return nameservers
        try:
            with open(resolv_conf, encoding="utf-8") as rf:
                for raw in rf:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            ns = parts[1].strip()
                            if not ns:
                                continue
                            if not include_loopback and _is_loopback_ip(ns):
                                continue
                            if ns not in nameservers:
                                nameservers.append(ns)
        except OSError as exc:
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"[dns] Failed to read {resolv_conf}: {exc}")
        return nameservers

    def _should_try_systemd_stub_resolver(self) -> bool:
        return "127.0.0.53" in self._get_resolv_conf_nameservers(
            include_loopback=True
        )

    def internal_resolver_available(self) -> bool:
        """Report whether any configured resolver could reach an internal AD zone.

        An internal Active Directory domain never resolves through a public
        recursive resolver (1.1.1.1, 8.8.8.8, ...): those servers hold no
        authority for a `.local`/private forest zone, so a domain-only start
        against them is guaranteed to fail SRV *and* A-record discovery. This
        predicate lets the caller reach the "provide a DC/DNS IP" prompt without
        first running a second, equally-doomed lookup.

        Returns ``True`` (do not short-circuit) whenever there is any resolver
        that could plausibly forward to an internal DNS server: a private-range
        nameserver, or a loopback stub (systemd-resolved / dnsmasq forwards to
        whatever upstream a VPN pushed, which may well be internal). It returns
        ``False`` only when *every* configured nameserver is a public IP and
        none is a loopback stub, i.e. the resolver set demonstrably cannot see
        the internal zone. When ``/etc/resolv.conf`` yields nothing at all the
        result is ``True`` (conservative: never suppress the working fallback on
        missing information).
        """
        nameservers = self._get_resolv_conf_nameservers(include_loopback=True)
        if not nameservers:
            return True
        for ns in nameservers:
            if _is_private_or_loopback_ip(ns):
                return True
        return False

    def _resolve_ipv4_via_getent(self, fqdn: str) -> list[str]:
        fqdn_clean = (fqdn or "").strip()
        if not fqdn_clean:
            return []
        marked_fqdn = mark_sensitive(fqdn_clean, "domain")
        cmd = f"getent hosts {fqdn_clean}"
        result = self._host.run_command(cmd, timeout=15, ignore_errors=True)
        if not result or not result.stdout:
            return []
        candidates: list[str] = []
        for raw in result.stdout.splitlines():
            parts = raw.strip().split()
            if not parts:
                continue
            ip = parts[0].strip()
            if not ip or _is_loopback_ip(ip):
                continue
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
                if ip not in candidates:
                    candidates.append(ip)
        if candidates:
            print_info_debug(
                f"[dns] getent resolved {marked_fqdn} -> {candidates}"
            )
        _report_resolved_to_engagement_scope(self._host, fqdn_clean, candidates)
        return candidates

    def _reverse_resolve_via_getent(self, ip: str) -> str | None:
        ip_clean = (ip or "").strip()
        if not ip_clean:
            return None
        marked_ip = mark_sensitive(ip_clean, "ip")
        cmd = f"getent hosts {ip_clean}"
        result = self._host.run_command(cmd, timeout=15, ignore_errors=True)
        if not result or not result.stdout:
            return None
        candidates: list[str] = []
        for raw in result.stdout.splitlines():
            parts = raw.strip().split()
            if len(parts) < 2:
                continue
            if parts[0].strip() != ip_clean:
                continue
            for candidate in parts[1:]:
                cleaned = candidate.strip().rstrip(".")
                if not cleaned:
                    continue
                if not re.match(r"^[a-z0-9.-]+$", cleaned.lower()):
                    continue
                if "." not in cleaned:
                    continue
                candidates.append(cleaned)

        if not candidates:
            return None

        selected = max(candidates, key=lambda value: (value.count("."), len(value)))
        print_info_debug(
            f"[dns_reverse] getent resolved {marked_ip} -> {mark_sensitive(selected, 'host')}"
        )
        return selected

    def find_pdc_via_resolver(self, *, domain: str, resolver_ip: str) -> str | None:
        """Resolve the PDC IP for a domain using a specific resolver.

        Uses direct SRV lookups and supports TCP fallback (useful when UDP/53 is blocked).
        Returns the first resolved IPv4 address for the SRV target.
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain or not resolver_ip:
            return None

        marked_domain = mark_sensitive(normalized_domain, "domain")
        marked_ip = mark_sensitive(resolver_ip, "ip")

        srv_name = f"_ldap._tcp.pdc._msdcs.{normalized_domain}"
        marked_srv = f"_ldap._tcp.pdc._msdcs.{marked_domain}"

        print_info_debug(
            f"[dns_find_pdc_resolv] Executing PDC SRV query for {marked_srv} via {marked_ip}"
        )

        srv_targets, _ = self.dig_srv_records_robust(
            srv_name=srv_name,
            resolver=resolver_ip,
            tcp=False,
            allow_fallback=False,
        )
        if not srv_targets:
            print_warning_debug(
                f"[dns_find_pdc_resolv] No PDC SRV answer via UDP for {marked_domain} via resolver {marked_ip}. "
                "Attempting TCP fallback."
            )
            srv_targets, _ = self.dig_srv_records_robust(
                srv_name=srv_name,
                resolver=resolver_ip,
                tcp=True,
                allow_fallback=False,
            )
        if not srv_targets:
            return None

        # Resolve the first SRV target to an IP.
        target = srv_targets[0].strip()
        if not target:
            return None
        ips = self.resolve_ipv4_addresses_robust(
            target.rstrip("."), resolver=resolver_ip, tcp=False
        )
        return ips[0] if ips else None

    def dc_addresses_in_scope(
        self,
        candidates: list[str],
        *,
        domain: str | None,
        fqdn: str | None = None,
        resolved: list[str] | None = None,
    ) -> list[str]:
        """The domain-controller addresses the engagement scope lets this session contact.

        The same decision DC selection applies (:func:`_dc_candidates_in_scope`:
        the domain half first, then the asset half for a directory contact), for
        a caller that already holds the addresses and has to ask before its own
        contact. A refusal is recorded and announced there. Without any scope
        every candidate is returned.
        """
        return dc_addresses_in_scope(
            self._host, candidates, domain=domain, fqdn=fqdn, resolved=resolved
        )

    def find_pdc_in_scope_via_resolver(self, *, domain: str, resolver_ip: str) -> str | None:
        """The PDC emulator of ``domain`` through ``resolver_ip``, only when the scope admits it.

        The scope-aware twin of :meth:`find_pdc_via_resolver` for a caller that
        contacts the controller next: the SRV target's name and every address
        it resolved to are reported to the scope first, so an entry naming the
        controller (or an allow-list that leaves it out) is honoured before any
        packet reaches it. Returns None when the controller is out of scope or
        cannot be located; the caller treats both as "not reachable".
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain or not resolver_ip:
            return None
        srv_targets, _ = self.dig_srv_records_robust(
            srv_name=f"_ldap._tcp.pdc._msdcs.{normalized_domain}",
            resolver=resolver_ip,
            tcp=False,
            allow_fallback=False,
        )
        target = (srv_targets[0] if srv_targets else "").strip().rstrip(".")
        if not target:
            return None
        ips = self.resolve_ipv4_addresses_robust(target, resolver=resolver_ip, tcp=False)
        if not ips:
            return None
        allowed = self.dc_addresses_in_scope(
            list(ips), domain=normalized_domain, fqdn=target, resolved=list(ips)
        )
        return allowed[0] if allowed else None

    def discover_pdc_srv_target(self, *, domain: str, resolver_ip: str) -> str | None:
        """Return the first PDC SRV target hostname for a domain via a resolver.

        This is a utility for higher-level callers that need the hostname label (PDC hostname)
        for /etc/hosts updates and later FQDN construction.
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain or not resolver_ip:
            return None

        srv_name = f"_ldap._tcp.pdc._msdcs.{normalized_domain}"
        targets, _ = self.dig_srv_records_robust(
            srv_name=srv_name, resolver=resolver_ip, tcp=False
        )
        if not targets:
            targets, _ = self.dig_srv_records_robust(
                srv_name=srv_name, resolver=resolver_ip, tcp=True
            )

        if not targets:
            return None
        return targets[0].strip().rstrip(".") or None

    def find_pdc_with_selection(
        self,
        *,
        domain: str,
        resolver_ip: str,
        preferred_ips: list[str | None] | None = None,
        reference_ip: str | None = None,
        cross_domain: bool = False,
        return_selection: bool = False,
    ) -> (
        tuple[str | None, str | None]
        | tuple[str | None, str | None, DcIpSelection | None]
    ):
        """Resolve PDC IP and hostname using a specific resolver with IP selection.

        This extends find_pdc_via_resolver to include preferred IP selection logic
        and returns both the selected IP and the hostname.

        Args:
            domain: Domain name to query
            resolver_ip: DNS resolver IP to use
            preferred_ips: List of preferred IPs in priority order
            reference_ip: Reference IP for subnet matching
            cross_domain: When True, resolve a DIFFERENT (trusted) realm's DC;
                the resolver/reference IP is a DNS resolver only, never a DC
                candidate (see ``select_reachable_dc_ip``).
            return_selection: When True, return a 3-tuple appending the full
                ``DcIpSelection`` (or None when SRV resolution never succeeded).
                Used by the cross-domain trust-enum path to recover the trusted
                realm's OWN real A-record IP (``selection.unreachable_dns_ip``)
                for a pivot-retry breadcrumb even when ``selected_ip is None``.
                Defaults to False, preserving the legacy 2-tuple contract.

        Returns:
            ``(selected_ip, hostname)`` — or ``(selected_ip, hostname,
            selection)`` when ``return_selection=True``. ``(None, None)`` /
            ``(None, None, None)`` when the PDC could not be discovered at all.
        """

        def _ret(
            selected: str | None,
            hostname: str | None,
            selection: "DcIpSelection | None",
        ):
            if return_selection:
                return selected, hostname, selection
            return selected, hostname

        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain or not resolver_ip:
            return _ret(None, None, None)

        marked_domain = mark_sensitive(normalized_domain, "domain")
        marked_ip = mark_sensitive(resolver_ip, "ip")

        srv_name = f"_ldap._tcp.pdc._msdcs.{normalized_domain}"
        marked_srv = f"_ldap._tcp.pdc._msdcs.{marked_domain}"

        srv_targets: list[str] = []
        print_info_debug(
            f"[dns_find_pdc_resolv] Executing PDC SRV query for {marked_srv} via {marked_ip}"
        )

        srv_targets, _ = self.dig_srv_records_robust(
            srv_name=srv_name,
            resolver=resolver_ip,
            tcp=False,
            allow_fallback=False,
        )
        if not srv_targets:
            print_warning_debug(
                f"[dns_find_pdc_resolv] No PDC SRV answer via UDP for {marked_domain} via resolver {marked_ip}. "
                "Attempting TCP fallback."
            )
            srv_targets, _ = self.dig_srv_records_robust(
                srv_name=srv_name,
                resolver=resolver_ip,
                tcp=True,
                allow_fallback=False,
            )

        if not srv_targets:
            print_warning_debug(
                f"[dns_find_pdc_resolv] No PDC SRV answer for {marked_domain} via resolver {marked_ip}"
            )
            return _ret(None, None, None)

        hostname = srv_targets[0].rstrip(".")
        if not hostname:
            return _ret(None, None, None)

        pdc_hostname = hostname.split(".")[0]
        fqdn = f"{pdc_hostname}.{normalized_domain}"
        ip_candidates = self.resolve_ipv4_addresses_robust(
            fqdn, resolver=resolver_ip, tcp=False
        )

        selection = select_reachable_dc_ip(
            reachability_host=self._host,
            dns_candidates=ip_candidates,
            provided_ips=preferred_ips,
            reference_ip=reference_ip,
            cross_domain=cross_domain,
            fqdn=fqdn,
            domain=normalized_domain,
        )
        selected_ip = selection.selected_ip
        self._note_pdc_scope_exclusion(
            normalized_domain, pdc_hostname, ip_candidates, selection
        )

        if selected_ip:
            marked_ip_candidates = mark_sensitive(ip_candidates, "ip")
            print_info_debug(
                f"[DNS] Selected PDC IP via resolver {marked_ip} for {marked_domain}: "
                f"{selected_ip} (reason={selection.reason}, candidates={marked_ip_candidates})"
            )
            return _ret(selected_ip, pdc_hostname, selection)

        marked_ip_candidates = mark_sensitive(ip_candidates, "ip")
        print_warning_debug(
            f"[DNS] Resolver {marked_ip} returned candidates {marked_ip_candidates} but none selected for {marked_domain}"
        )
        # Legacy 2-tuple callers keep the exact (None, None) contract. Only the
        # 3-tuple (return_selection) path surfaces the real hostname + selection
        # so the cross-domain breadcrumb can carry the realm's own DC identity.
        return _ret(None, pdc_hostname if return_selection else None, selection)

    def discover_domain_controllers(
        self,
        *,
        domain: str,
        pdc_ip: str | None = None,
        preferred_ips: list[str | None] | None = None,
        cross_domain: bool = False,
    ) -> tuple[list[str], list[str], dict[str, str]]:
        """Discover all domain controllers for a domain via SRV records.

        Args:
            domain: Domain name to query
            pdc_ip: Optional known PDC IP for IP selection preference
            preferred_ips: Optional list of preferred IPs for selection

        Returns:
            Tuple of (dc_ips, dc_hostnames, dc_ip_to_hostname):
            - dc_ips: List of unique DC IP addresses
            - dc_hostnames: List of DC hostnames (FQDNs)
            - dc_ip_to_hostname: Mapping of IP -> hostname for each DC
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain:
            return [], [], {}

        marked_domain = mark_sensitive(normalized_domain, "domain")
        marked_pdc_ip = mark_sensitive(pdc_ip, "ip") if pdc_ip else None
        print_info_debug(
            f"[dns_find_dcs] Starting DC discovery for domain: {marked_domain}, pdc_ip: {marked_pdc_ip}"
        )

        srv_name = f"_ldap._tcp.dc._msdcs.{normalized_domain}"
        if pdc_ip:
            print_info_debug(
                f"[dns_find_dcs] Executing SRV query for _ldap._tcp.dc._msdcs.{marked_domain} via {mark_sensitive(pdc_ip, 'ip')}"
            )
        else:
            print_info_debug(
                f"[dns_find_dcs] Executing SRV query for _ldap._tcp.dc._msdcs.{marked_domain}"
            )

        dc_hostnames, srv_error = self.dig_srv_records_robust(
            srv_name=srv_name, resolver=pdc_ip, tcp=False
        )
        if srv_error:
            print_info_debug(
                f"[dns_find_dcs] SRV query returned no results for {marked_domain}: error={srv_error}"
            )
        print_info_debug(
            f"[dns_find_dcs] Found {len(dc_hostnames)} DC hostname(s): {dc_hostnames}"
        )

        dc_ip_to_hostname: dict[str, str] = {}

        # For each hostname, resolve its IP
        for dc in dc_hostnames:
            print_info_debug(f"[dns_find_dcs] Resolving IP for DC hostname: {dc}")
            ip_candidates = self.resolve_ipv4_addresses_robust(dc, resolver=pdc_ip)
            print_info_debug(f"[dns_find_dcs] IP candidates for {dc}: {ip_candidates}")

            # Build preferred IPs list. The caller-provided ``preferred_ips``
            # apply to every DC. The resolver/PDC ``pdc_ip`` is injected as a
            # first-class candidate ONLY when this DC's own DNS A-records prove
            # it IS the PDC (i.e. ``pdc_ip`` appears in ``ip_candidates``).
            # Injecting ``pdc_ip`` for every hostname would let a genuine
            # multi-DC domain mis-map the PDC's address onto a different
            # (non-PDC) DC whenever ``pdc_ip`` happens to be reachable on the
            # probe port (389/88) but is not that DC's real address. Single-DC
            # domains (e.g. PingPong) are unaffected: the one DC == PDC, so its
            # A-records contain ``pdc_ip`` and the injection still applies.
            pref_list = preferred_ips or []
            if pdc_ip and pdc_ip in ip_candidates and pdc_ip not in pref_list:
                pref_list = [pdc_ip] + pref_list

            # Leak #2 (applies even same-domain): a reference_ip that is NOT
            # one of THIS hostname's resolved A-records must never be
            # substitutable as its address. Restrict the subnet-match hint to a
            # reference IP that genuinely belongs to this DC's candidate set.
            reference_ip = pdc_ip if pdc_ip in ip_candidates else None
            selection = select_reachable_dc_ip(
                reachability_host=self._host,
                dns_candidates=ip_candidates,
                provided_ips=pref_list if pref_list else None,
                reference_ip=reference_ip,
                cross_domain=cross_domain,
                fqdn=str(dc or "").strip().rstrip(".") or None,
                domain=str(domain or "").strip().rstrip(".").lower() or None,
            )
            selected_ip = selection.selected_ip

            marked_reference_ip = (
                mark_sensitive(reference_ip, "ip") if reference_ip else None
            )
            marked_selected_ip = (
                mark_sensitive(selected_ip, "ip") if selected_ip else None
            )
            marked_candidates = mark_sensitive(ip_candidates, "ip")
            print_info_debug(
                f"[dns_find_dcs] IP selection for DC hostname {dc}: "
                f"reference_ip={marked_reference_ip}, candidates={marked_candidates}, selected={marked_selected_ip}"
            )

            if selected_ip:
                print_info_debug(f"[dns_find_dcs] Selected IP for {dc}: {selected_ip}")
                dc_ip_to_hostname.setdefault(selected_ip, dc)
            else:
                print_warning_debug(
                    f"[dns_find_dcs] Could not select IP for {dc} from candidates {ip_candidates}"
                )

        dc_ips = list(dc_ip_to_hostname.keys())
        print_info_debug(f"[dns_find_dcs] Final DC IPs list: {dc_ips}")

        return dc_ips, dc_hostnames, dc_ip_to_hostname

    def discover_pdc(
        self,
        *,
        domain: str,
        preferred_ips: list[str | None] | None = None,
        cross_domain: bool = False,
    ) -> tuple[str | None, str | None]:
        """Discover PDC for a domain using SRV queries.

        Args:
            domain: Domain name to query
            preferred_ips: Optional list of preferred IPs for selection

        Returns:
            Tuple of (selected_ip, hostname) or (None, None) if not found
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain:
            return None, None

        marked_domain = mark_sensitive(normalized_domain, "domain")
        print_info_debug(
            f"[dns_find_pdc] Starting PDC discovery for domain: {marked_domain}"
        )

        srv_name = f"_ldap._tcp.pdc._msdcs.{normalized_domain}"
        marked_srv = f"_ldap._tcp.pdc._msdcs.{marked_domain}"
        print_info_debug(
            f"[dns_find_pdc] Executing PDC SRV query: {marked_srv}"
        )

        targets, _srv_error = self.dig_srv_records_robust(srv_name=srv_name)
        if not targets:
            print_warning_debug(
                f"[dns_find_pdc] No PDC hostname found in SRV query result for domain {marked_domain}"
            )
            return None, None

        pdc_hostname = targets[0].split(".")[0]
        fqdn = f"{pdc_hostname}.{normalized_domain}"
        marked_fqdn = mark_sensitive(fqdn, "domain")
        marked_pdc_hostname_1 = mark_sensitive(pdc_hostname, "hostname")
        print_info_debug(
            f"[dns_find_pdc] Found PDC hostname: {marked_pdc_hostname_1}, FQDN: {marked_fqdn}"
        )

        ip_candidates = self.resolve_ipv4_addresses_robust(fqdn)
        print_info_debug(
            f"[dns_find_pdc] IP candidates for PDC FQDN {marked_fqdn}: {ip_candidates}"
        )

        selection = select_reachable_dc_ip(
            reachability_host=self._host,
            dns_candidates=ip_candidates,
            provided_ips=preferred_ips,
            cross_domain=cross_domain,
            fqdn=fqdn,
            domain=normalized_domain,
        )
        selected_ip = selection.selected_ip
        self._note_pdc_scope_exclusion(
            normalized_domain, pdc_hostname, ip_candidates, selection
        )

        if selected_ip:
            marked_domain = mark_sensitive(normalized_domain, "domain")
            print_info_debug(
                f"[DNS] Selected PDC IP for {marked_domain}: {selected_ip} "
                f"(reason={selection.reason}, candidates={ip_candidates})"
            )
            return selected_ip, pdc_hostname

        marked_domain = mark_sensitive(normalized_domain, "domain")
        print_warning_debug(
            f"[DNS] Could not determine PDC IP from candidates {ip_candidates} for {marked_domain}"
        )
        return None, None

    def verify_dns_resolution(
        self,
        *,
        domain: str,
        resolver_ip: str,
    ) -> tuple[bool, str | None]:
        """Verify DNS resolution for a domain via SRV records and apex A record.

        Args:
            domain: Domain name to verify
            resolver_ip: DNS resolver IP to use for verification

        Returns:
            Tuple of (is_resolvable, error_kind):
            - is_resolvable: True if DNS resolution is working
            - error_kind: Error kind if not resolvable ("timeout", "no_answer", "servfail", etc.)
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain:
            return False, "invalid_domain"

        marked_domain = mark_sensitive(normalized_domain, "domain")

        srv_names = [
            f"_ldap._tcp.dc._msdcs.{normalized_domain}",
            f"_ldap._tcp.pdc._msdcs.{normalized_domain}",
        ]

        # Try SRV records first
        for srv_name in srv_names:
            srv_result = self._query_dns_records(
                qname=srv_name,
                rdtype="SRV",
                resolver=resolver_ip,
                tcp=False,
                timeout_seconds=15,
                tries=1,
            )
            if srv_result.answers:
                return True, None
            if srv_result.error == "timeout":
                print_warning(
                    f"Local DNS resolver did not respond in time while verifying {marked_domain}."
                )
                return False, "timeout"

        # As a last resort, try resolving the domain itself (may still be NXDOMAIN in AD labs)
        apex_result = self._query_dns_records(
            qname=normalized_domain,
            rdtype="A",
            resolver=resolver_ip,
            tcp=False,
            timeout_seconds=10,
            tries=1,
        )
        if apex_result.error == "timeout":
            print_warning(
                f"Local DNS resolver did not respond in time while verifying {marked_domain}."
            )
            return False, "timeout"

        if apex_result.answers:
            return True, None

        # Check for SERVFAIL and detect whether checking-disabled queries would succeed.
        for srv_name in srv_names:
            verbose_result = self._query_dns_records(
                qname=srv_name,
                rdtype="SRV",
                resolver=resolver_ip,
                tcp=False,
                timeout_seconds=15,
                tries=1,
            )
            if verbose_result.error != "servfail":
                continue
            print_info_debug(
                f"[dns] SRV status for {marked_domain}: SERVFAIL"
            )
            cd_result = self._query_dns_records(
                qname=srv_name,
                rdtype="SRV",
                resolver=resolver_ip,
                tcp=False,
                timeout_seconds=15,
                tries=1,
                checking_disabled=True,
            )
            if cd_result.answers:
                return False, "servfail"

        return False, "no_answer"

    def resolve_ipv4_addresses_with_resolver(
        self, fqdn: str, *, resolver: str, tcp: bool = False
    ) -> list[str]:
        """Resolve IPv4 addresses using a fixed resolver only (no fallbacks)."""
        normalized = (fqdn or "").strip()
        if not normalized or not resolver:
            return []
        marked_fqdn = mark_sensitive(normalized, "host")
        marked_resolver = mark_sensitive(resolver, "ip")
        print_info_debug(
            f"[dns] resolve_ipv4_addresses_with_resolver: {marked_fqdn} via {marked_resolver}"
        )
        return self.resolve_ipv4_addresses(normalized, resolver=resolver, tcp=tcp)

    def select_working_resolver_for_domain(
        self,
        domain: str,
        *,
        preferred_resolvers: list[str] | None = None,
    ) -> str | None:
        """Pick a resolver that can answer SRV queries for the domain.

        This is used to avoid per-host fallback storms in large domains by
        selecting a working resolver once and reusing it for bulk lookups.
        """
        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain:
            return None

        srv_name = f"_ldap._tcp.dc._msdcs.{normalized_domain}"
        candidates: list[str] = []
        for resolver in preferred_resolvers or []:
            if resolver and resolver not in candidates:
                candidates.append(resolver)

        get_resolv_nameservers = getattr(self, "_get_resolv_conf_nameservers", None)
        if callable(get_resolv_nameservers):
            for ns in get_resolv_nameservers(include_loopback=True):
                if ns and ns not in candidates:
                    candidates.append(ns)

        if not candidates:
            return None

        marked_domain = mark_sensitive(normalized_domain, "domain")
        for resolver in candidates:
            marked_resolver = mark_sensitive(resolver, "ip")
            print_info_debug(
                f"[dns] Testing resolver {marked_resolver} for {marked_domain}"
            )
            targets, error = self.dig_srv_records_robust(
                srv_name=srv_name,
                resolver=resolver,
                tcp=False,
                allow_fallback=False,
            )
            if targets:
                print_info_debug(
                    f"[dns] Selected resolver {marked_resolver} for {marked_domain}"
                )
                return resolver
            print_info_debug(
                f"[dns] Resolver {marked_resolver} did not answer SRV "
                f"(error={error})"
            )

        return None

    def check_dns_resolution(
        self,
        *,
        domain: str,
        resolver_ip: str | None = None,
        auto_configure: bool = True,
        allow_fallback: bool = True,
    ) -> tuple[bool, str | None]:
        """Check DNS resolution for a domain and optionally auto-configure if needed.

        This method verifies that DNS resolution is working for a domain by:
        1. Checking if the system resolver is using the local Unbound instance
        2. Querying SRV records for domain controllers
        3. Testing IP resolution for DC hostnames
        4. Optionally attempting auto-configuration if resolution fails

        Args:
            domain: Domain name to check
            resolver_ip: Optional resolver IP to use (if None, uses system resolver)
            auto_configure: If True, attempts to auto-configure DNS when resolution fails

        Returns:
            Tuple of (is_working, error_kind):
            - is_working: True if DNS resolution is working correctly
            - error_kind: Error kind if not working ("timeout", "no_answer", "servfail", etc.)
        """
        from adscan_internal.rich_output import (
            print_info_debug,
            print_success_verbose,
            print_warning_debug,
        )

        normalized_domain = (domain or "").strip().rstrip(".")
        if not normalized_domain:
            return False, "invalid_domain"

        marked_domain = mark_sensitive(normalized_domain, "domain")
        marked_resolver_ip = mark_sensitive(resolver_ip, "ip") if resolver_ip else None

        print_info_debug(
            f"[check_dns_resolution] Starting DNS check for domain: {marked_domain}, "
            f"resolver_ip: {marked_resolver_ip}"
        )

        srv_name = f"_ldap._tcp.dc._msdcs.{normalized_domain}"

        # Query SRV records using system resolver (validates what the rest of the tooling will use)
        print_info_debug(
            f"[check_dns_resolution] Executing SRV query for _ldap._tcp.dc._msdcs.{marked_domain}"
        )

        srv_targets, srv_error = self.dig_srv_records_robust(
            srv_name=srv_name,
            resolver=resolver_ip,
            tcp=False,
            allow_fallback=allow_fallback,
        )

        no_servers = srv_error == "no_servers"
        error_found = srv_error in {"timeout", "command_failed", "invalid_srv_name"}

        print_info_debug(
                f"[check_dns_resolution] SRV targets={len(srv_targets)}, srv_error={srv_error}"
            )

        if not srv_targets:
            # A successful DNS invocation can still return an empty answer set.
            # For AD domains, missing SRV records typically means conditional forwarding isn't active.
            print_warning_debug(
                f"[check_dns_resolution] SRV query returned no targets for {marked_domain} "
                f"(srv_error={srv_error})."
            )

            if error_found or no_servers:
                if auto_configure and resolver_ip:
                    print_info_debug(
                        "[check_dns_resolution] Auto-configuration requested but resolver_ip provided, "
                        "skipping auto-config"
                    )
                    return False, srv_error or "no_targets"
                return False, srv_error or "no_targets"

            # If no error but no targets, DNS may be partially working
            return False, "no_targets"

        # DNS SRV query succeeded, verify we can actually resolve DC hostnames to IPs
        print_info_debug(
            "[check_dns_resolution] SRV query succeeded, extracting DC hostnames from output"
        )
        dc_hostnames = srv_targets
        print_info_debug(
            f"[check_dns_resolution] Found {len(dc_hostnames)} DC hostname(s) in SRV response: "
            f"{dc_hostnames}"
        )

        if dc_hostnames:
            # Test if we can actually resolve at least one DC hostname to an IP
            test_fqdn = dc_hostnames[0].rstrip(".")  # Remove trailing dot if present
            print_info_debug(
                f"[check_dns_resolution] Testing IP resolution for first DC: {test_fqdn}"
            )
            test_ips = self.resolve_ipv4_addresses_robust(
                test_fqdn, resolver=resolver_ip
            )
            print_info_debug(
                f"[check_dns_resolution] IP resolution test for {test_fqdn} returned: {test_ips}"
            )

            if not test_ips:
                print_warning_debug(
                    f"[check_dns_resolution] DNS SRV query succeeded but cannot resolve DC hostname "
                    f"{test_fqdn} to IP"
                )
                print_warning_debug(
                    "[check_dns_resolution] This indicates DNS is partially working (SRV records) "
                    "but A record resolution may be failing"
                )
                # Still return True because SRV query worked, but log the issue
            else:
                print_info_debug(
                    f"[check_dns_resolution] Successfully resolved {test_fqdn} to IP(s): {test_ips}"
                )
        else:
            print_warning_debug(
                "[check_dns_resolution] SRV query succeeded but no DC hostnames found in response"
            )

        print_success_verbose("DNS resolution is working correctly.")
        return True, None
