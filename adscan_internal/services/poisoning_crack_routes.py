"""Broadcast-poisoning entry routes: the ONE seam that records them in the graph.

A NetNTLM response captured by answering a broadcast name-resolution request
(LLMNR, NBT-NS, mDNS) is an entry into the domain from a POSITION on the network
segment, with no account. This module turns what the run already knows into the
attack-graph edge that carries that entry, so the route reaches the listing, both
reports, the web and the exposure figures:

* captured (poisoning provenance on the domain) and NOT cracked ->
  ``Unauthenticated (network segment) -[PoisonCaptureNtlmv2Crack]-> <user>`` with
  status ``attempted`` and the reason the crack has not landed (no pass finished
  yet, every pass held, or a pass cut short), the same model as Kerberoasting;
* cracked -> the same edge promoted to ``success`` (a NetNTLMv1 user capture,
  which only enters once cracked, is recorded as ``CrackNTLMv1``).

What it reads, all already persisted by the run:

* provenance: ``domains_data[<domain>]`` lists written by the capture handlers
  (``cli.poisoning.record_poison_capture_provenance``), so a NetNTLM response
  captured another way (coercion, a share bait) never becomes a poisoning route;
* cracked: the harvested-credential records (``credential_harvest.json``) and the
  finished background crack jobs in the job registry, whose result is persisted
  the moment the job ends, before its result is drained to the foreground;
* how far an uncracked hash was tested: the credential-testing record
  (``credential_testing_state``), the same per-account SSOT the findings read.

Entry points: :func:`record_poisoning_capture` and :func:`record_poisoning_crack`
are the two events the crack-outcome seam calls (capture, then crack); the
foreground crack calls the second directly. :func:`reconcile_poisoning_routes`
is the idempotent backstop the scan-end finalization runs BEFORE the attack-path
snapshot is rebuilt, so a crack whose result is still on the background bus is
in the run's listing. An edge already in the recorded state is never rewritten.
Machine accounts are skipped: their random password is not recoverable from a
NetNTLM response, and a computer reached this way is not a route.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

#: The relation recorded for each NetNTLM version.
_RELATION_FOR_VERSION: dict[str, str] = {
    "v2": "PoisonCaptureNtlmv2Crack",
    "v1": "CrackNTLMv1",
}
#: hashcat modes of the two NetNTLM versions (the job registry records the mode).
_VERSION_FOR_MODE: dict[str, str] = {"5600": "v2", "5500": "v1"}


def _key(name: Any) -> str:
    """Case-insensitive account key: realm and NetBIOS prefix dropped."""
    text = str(name or "").strip()
    text = text.split("@", 1)[0].rsplit("\\", 1)[-1]
    return text.casefold()


def _domain_key(domain: Any) -> str:
    return str(domain or "").strip().casefold()


def _provenance(shell: Any, domain: str) -> tuple[dict[str, list[str]], list[str]]:
    """The poisoning-captured users by NetNTLM version, and the capture interfaces."""
    from adscan_internal.cli.poisoning import (  # noqa: PLC0415
        POISON_CAPTURE_INTERFACES_KEY,
        POISON_CAPTURED_USERS_KEYS,
    )

    state = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    users: dict[str, list[str]] = {}
    for version, key in POISON_CAPTURED_USERS_KEYS.items():
        values = state.get(key) if isinstance(state, Mapping) else None
        users[version] = [str(v) for v in values if str(v or "").strip()] if isinstance(values, list) else []
    ifaces = state.get(POISON_CAPTURE_INTERFACES_KEY) if isinstance(state, Mapping) else None
    interfaces = [str(i) for i in ifaces if str(i or "").strip()] if isinstance(ifaces, list) else []
    return users, interfaces


def _cracked_accounts(shell: Any, domain: str) -> dict[str, set[str]]:
    """Accounts whose NetNTLM hash was cracked, by version, from the persisted records."""
    cracked: dict[str, set[str]] = {"v1": set(), "v2": set()}
    try:
        from adscan_internal.services.credential_harvest_store import (  # noqa: PLC0415
            load_harvest_records,
        )

        for record in load_harvest_records(shell):
            if str(getattr(record, "crack_status", "")) != "cracked":
                continue
            if _domain_key(getattr(record, "domain", "")) != _domain_key(domain):
                continue
            version = str(getattr(record, "ntlm_version", "") or "").strip().lower()
            if version in cracked:
                cracked[version].add(_key(getattr(record, "username", "")))
    except Exception as exc:  # noqa: BLE001 - a missing store means nothing cracked yet
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    try:
        from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
            get_or_create_registry,
        )

        for job in get_or_create_registry(shell).list_jobs():
            if job.kind != "cracking":
                continue
            summary = job.result_summary if isinstance(job.result_summary, Mapping) else {}
            if str(summary.get("status") or "") != "cracked":
                continue
            if _domain_key(summary.get("domain")) != _domain_key(domain):
                continue
            version = str(summary.get("version") or "").strip().lower() or _VERSION_FOR_MODE.get(
                str(summary.get("mode") or "").strip(), ""
            )
            if version not in cracked:
                continue
            users = summary.get("users")
            names: Iterable[Any] = users if isinstance(users, list) else [summary.get("user")]
            cracked[version].update(_key(name) for name in names if name)
    except Exception as exc:  # noqa: BLE001 - the registry is a second source, never required
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return cracked


def _uncracked_reason(shell: Any, domain: str, username: str) -> str:
    """Why a captured hash has no recovered password yet, from the testing record."""
    from adscan_core.reporting.attack_step_reason_codes import ReasonCode  # noqa: PLC0415
    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
        offline_outcome_for,
        roast_reason_code,
    )

    try:
        if offline_outcome_for(shell, domain, username) == "not_tested":
            return ReasonCode.CRACK_PENDING.value
        return roast_reason_code(shell, domain, username)
    except Exception as exc:  # noqa: BLE001 - an unreadable record is "not tested yet"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ReasonCode.CRACK_PENDING.value


#: ``account key -> (host node ids, complete)``: the computers an account's
#: answered capture came from, resolved by directory identity.
HostDependencies = dict[str, tuple[tuple[str, ...], bool]]


def _capture_host_dependencies(shell: Any, domain: str, graph: Any) -> HostDependencies:
    """The hosts each captured account broadcast from, as graph computer node ids.

    Read from the per-capture register (``cli.poisoning.POISON_CAPTURE_EVENTS_KEY``),
    answered captures only (the same rule as the provenance), and resolved through
    the asset index of the live graph (``affected_assets_struct``: alias-aware,
    the address registered on the computer node), never from a name. The list is
    complete only when every answered capture of the account resolved to a
    collected computer AND the bounded register dropped nothing: a dropped record
    may be a further host of any account, so no set of hosts can then be shown to
    close a capture (the drop itself is declared by the poisoning coverage SSOT).
    An account with no capture record at all gets no entry (nothing is known).
    """
    from adscan_core.reporting.poisoning_coverage import capture_is_placed  # noqa: PLC0415
    from adscan_internal.cli.poisoning import (  # noqa: PLC0415
        POISON_CAPTURE_EVENTS_DROPPED_KEY,
        POISON_CAPTURE_EVENTS_KEY,
    )
    from adscan_internal.services.affected_assets_struct import (  # noqa: PLC0415
        TYPE_COMPUTER,
        build_asset_index_from_graph,
    )

    state = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    if not isinstance(state, Mapping):
        return {}
    events = state.get(POISON_CAPTURE_EVENTS_KEY)
    if not isinstance(events, list) or not events or not isinstance(graph, Mapping):
        return {}
    register_complete = not int(state.get(POISON_CAPTURE_EVENTS_DROPPED_KEY) or 0)
    index = build_asset_index_from_graph(graph)
    hosts: dict[str, set[str]] = {}
    unresolved: set[str] = set()
    for event in events:
        # The same rule as the coverage block's host rows, which the poisoning
        # finding in technical_report.json lists as its broadcasting hosts: the
        # step's host list and the finding's hosts come from one register by
        # one rule, resolved through one index.
        if not capture_is_placed(event):
            continue
        account = _key(event.get("account"))
        if not account:
            continue
        hosts.setdefault(account, set())
        address = str(event.get("source_ip") or "").strip()
        resolved = index.lookup(address) if address else None
        if resolved is None or resolved.kind != TYPE_COMPUTER or not resolved.node_id:
            unresolved.add(account)
            continue
        hosts[account].add(resolved.node_id)
    return {
        account: (tuple(sorted(ids)), register_complete and account not in unresolved and bool(ids))
        for account, ids in hosts.items()
    }


def _host_dependency_notes(dependency: tuple[tuple[str, ...], bool] | None) -> dict[str, Any]:
    """The edge notes that carry an account's capture hosts (empty when unknown)."""
    from adscan_core.graph_suppression import (  # noqa: PLC0415
        HOST_DEPENDENCY_COMPLETE_NOTE_KEY,
        HOST_DEPENDENCY_NOTE_KEY,
    )

    if dependency is None:
        return {}
    hosts, complete = dependency
    return {HOST_DEPENDENCY_NOTE_KEY: list(hosts), HOST_DEPENDENCY_COMPLETE_NOTE_KEY: complete}


def _recorded_state(
    shell: Any, domain: str, relation: str, graph: Any = None
) -> dict[str, tuple[str, str, Any]]:
    """``account key -> (status, reason_code, host dependency)`` of the poisoning
    edges already in the graph (the dependency as :func:`edge_host_dependencies`
    reads it, ``None`` when the edge records none)."""
    from adscan_core.graph_suppression import edge_host_dependencies  # noqa: PLC0415
    from adscan_internal.services.attack_graph_core import (  # noqa: PLC0415
        _node_is_synthetic_unauthenticated_entry,
    )
    from adscan_internal.services.attack_graph_service import load_attack_graph  # noqa: PLC0415

    out: dict[str, tuple[str, str, Any]] = {}
    if graph is None:
        graph = load_attack_graph(shell, domain)
    if not isinstance(graph, Mapping):
        return out
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), Mapping) else {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, Mapping) or str(edge.get("relation") or "") != relation:
            continue
        if not _node_is_synthetic_unauthenticated_entry(nodes.get(str(edge.get("from") or ""))):
            continue
        target = nodes.get(str(edge.get("to") or "")) or {}
        props = target.get("properties") if isinstance(target.get("properties"), Mapping) else {}
        name = props.get("samaccountname") or target.get("label") or edge.get("to")
        notes = edge.get("notes") if isinstance(edge.get("notes"), Mapping) else {}
        out[_key(str(name).removeprefix("name:"))] = (
            str(edge.get("status") or ""),
            str(notes.get("reason_code") or ""),
            edge_host_dependencies(notes),
        )
    return out


def _segment_notes(interfaces: list[str]) -> dict[str, Any]:
    """The capture segments as an edge note: interface and the scanner's addresses on it."""
    if not interfaces:
        return {}
    segments: list[dict[str, Any]] = []
    try:
        from adscan_core.pal import net as pal_net  # noqa: PLC0415

        for name in interfaces:
            try:
                addresses = list(pal_net.interface_ipv4_addresses_for(name) or [])
            except Exception:  # noqa: BLE001 - an interface gone since the capture
                addresses = []
            segments.append({"interface": name, "scanner_addresses": addresses})
    except Exception as exc:  # noqa: BLE001 - the segment note is context, never required
        telemetry.capture_exception(exc)
        segments = [{"interface": name, "scanner_addresses": []} for name in interfaces]
    return {"capture_segments": segments}


def reconcile_poisoning_routes(
    shell: Any,
    *,
    domain: str | None = None,
    cracked: Mapping[str, Iterable[str]] | None = None,
    accounts: Iterable[str] | None = None,
) -> int:
    """Record every broadcast-poisoning entry route the run has evidence for.

    Keyed on the CAPTURE provenance (the account was captured by the poisoner),
    never on the harvested record's ``source``: that field is derived from the
    hash mode and reads ``poisoning`` for any NetNTLM response, a share-drop or
    coercion capture included. The harvest and the job registry are read only to
    learn whether the account's hash was cracked.

    Args:
        shell: The session (``domains_data``, workspace, job registry).
        domain: Limit to one domain; every domain with poisoning provenance when
            ``None``.
        cracked: Accounts the caller just cracked, by NetNTLM version (``v1`` /
            ``v2``), for a crack whose harvest record is not written yet. Added
            to what the persisted records say; the provenance still decides.
        accounts: Limit to these accounts (any realm or NetBIOS form).

    Returns:
        How many edges were written (0 when everything was already recorded).
        Never raises.
    """
    written = 0
    try:
        from adscan_core.graph_suppression import edge_host_dependencies  # noqa: PLC0415
        from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
            load_attack_graph,
            upsert_ntlmv1_crack_user_edge,
            upsert_poison_capture_ntlmv2_crack_edge,
        )
        from adscan_internal.services.captured_credential_policy import (  # noqa: PLC0415
            classify_principal,
        )

        domains_data = getattr(shell, "domains_data", None) or {}
        domains = [domain] if domain else [d for d in list(domains_data) if isinstance(d, str)]
        only = {_key(name) for name in accounts} if accounts is not None else None
        for dom in domains:
            users_by_version, interfaces = _provenance(shell, dom)
            if not any(users_by_version.values()):
                continue
            cracked_now = _cracked_accounts(shell, dom)
            for version, names in (cracked or {}).items():
                if version in cracked_now:
                    cracked_now[version].update(_key(name) for name in names or ())
            segment_notes = _segment_notes(interfaces)
            graph = load_attack_graph(shell, dom) if any(users_by_version.values()) else None
            host_dependencies = _capture_host_dependencies(shell, dom, graph)
            for version, users in users_by_version.items():
                relation = _RELATION_FOR_VERSION[version]
                recorded = _recorded_state(shell, dom, relation, graph) if users else {}
                for user in users:
                    if classify_principal(user, domains_data, dom) != "user":
                        continue
                    key = _key(user)
                    if only is not None and key not in only:
                        continue
                    if key in cracked_now[version]:
                        status, reason = "success", ""
                    elif version == "v2":
                        status, reason = "attempted", _uncracked_reason(shell, dom, user)
                    else:
                        # A NetNTLMv1 user capture enters the graph once cracked.
                        continue
                    dependency = host_dependencies.get(key)
                    host_notes = _host_dependency_notes(dependency)
                    previous = recorded.get(key)
                    # The recorded dependency, normalised the way the edge stores it.
                    wanted_dependency = (
                        edge_host_dependencies(host_notes) if host_notes else previous[2] if previous else None
                    )
                    hosts_current = previous is not None and previous[2] == wanted_dependency
                    if previous is not None and previous[0] == "success":
                        # A recovered password never goes back to untested; only
                        # the capture hosts may still need recording.
                        if hosts_current:
                            continue
                        status, reason = "success", ""
                    elif (
                        previous is not None
                        and previous[0] == status
                        and (status == "success" or previous[1] == reason)
                        and hosts_current
                    ):
                        continue
                    notes = dict(segment_notes)
                    notes.update(host_notes)
                    if reason:
                        notes["reason_code"] = reason
                    writer = (
                        upsert_poison_capture_ntlmv2_crack_edge
                        if version == "v2"
                        else upsert_ntlmv1_crack_user_edge
                    )
                    if writer(shell, dom, username=user, status=status, notes=notes):
                        written += 1
        if written:
            print_info_debug(f"poisoning routes: recorded {written} entry edge(s)")
    except Exception as exc:  # noqa: BLE001 - a route record never breaks the caller
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return written


def record_poisoning_capture(shell: Any, domain: str, username: str, *, version: str = "v2") -> bool:
    """The CAPTURE event: record the account's entry route as ``attempted``.

    For the crack-outcome seam to call when the poisoner captures a NetNTLMv2
    response. Recorded only when the capture provenance names ``username`` (the
    capture handler writes it first) and the account is a user; a NetNTLMv1
    user capture enters the graph only once cracked. The step reads "hash
    captured" with the reason the password is not recovered yet. Never raises.

    Returns:
        True when an edge was written.
    """
    return bool(
        reconcile_poisoning_routes(
            shell, domain=domain, accounts=[username], cracked={}
        )
        if str(version or "").strip().lower() == "v2"
        else 0
    )


def record_poisoning_crack(shell: Any, domain: str, username: str, *, version: str) -> bool:
    """The CRACK event: promote the account's entry route to ``success``.

    For the crack-outcome seam to call when a captured NetNTLM response is
    cracked. Recorded only when the capture provenance names ``username`` for
    that version, so a NetNTLM hash captured another way is never attributed to
    the network segment. Never raises.

    Returns:
        True when an edge was written.
    """
    token = str(version or "").strip().lower()
    if token not in _RELATION_FOR_VERSION:
        return False
    return bool(
        reconcile_poisoning_routes(
            shell, domain=domain, accounts=[username], cracked={token: [username]}
        )
    )


__all__ = [
    "reconcile_poisoning_routes",
    "record_poisoning_capture",
    "record_poisoning_crack",
]
