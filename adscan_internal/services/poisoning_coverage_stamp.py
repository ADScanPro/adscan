"""Engine half of the broadcast-poisoning coverage block: gather, resolve, stamp.

Reads what the run recorded and hands it to the pure derivation
(``adscan_core.reporting.poisoning_coverage.build_poisoning_coverage``), then
stamps the block per domain in ``technical_report.json``:

* the poisoning jobs of this session (registry): one per interface, with how
  long the poisoners listened (``time.monotonic``, from the job runtime);
* the poisoned answers of this process (``services.poisoning.answer_log``): which
  host asked for which name, how often, first and last seen, by protocol;
* the per-capture records persisted at the capture drain
  (``domains_data[<domain>]["poison_capture_events"]``);
* the scanner's addresses and networks on each interface (``pal.net``);
* the interfaces with in-scope AD assets routed through them where poisoning did
  not run (the per-scan interface usage record, ``network_segments``);
* host names, alias-aware, from the directory inventory (``load_asset_index``);
  an address the inventory does not hold stays an address, never a guess;
* recovered accounts, from the credential-testing SSOT.

A host is attributed to a domain when the inventory of that domain holds its
address or a capture of that domain came from it. With one domain in the
session every answered host belongs to it.

When this process ran no poisoning (a later resume, the prompt after the scan),
the block already stamped is kept: it is the record of the run that listened.

Called at scan end, before the attack-path snapshot is re-materialized. Never
raises.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug


def _poisoning_jobs(shell: Any) -> list[dict[str, Any]]:
    """``[{interface, listened_seconds}]`` for the poisoning jobs of this session."""
    from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
        get_or_create_registry,
    )

    out: dict[str, int] = {}
    registry = get_or_create_registry(shell)
    for job in registry.list_jobs():
        if getattr(job, "kind", "") != "poisoning":
            continue
        interface = str(getattr(job, "scope", "") or "").strip()
        if not interface:
            continue
        seconds = 0
        runtime = registry.get_runtime(getattr(job, "id", ""))
        if runtime is not None and hasattr(runtime, "listened_seconds"):
            try:
                seconds = int(runtime.listened_seconds())
            except Exception:  # noqa: BLE001
                seconds = 0
        if not seconds:
            summary = getattr(job, "result_summary", None)
            if isinstance(summary, Mapping):
                try:
                    seconds = int(summary.get("listened_seconds") or 0)
                except (TypeError, ValueError):
                    seconds = 0
        out[interface] = max(out.get(interface, 0), seconds)
    return [{"interface": k, "listened_seconds": v} for k, v in out.items()]


def _interface_rows(jobs: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    from adscan_core.pal import net as pal_net  # noqa: PLC0415
    from adscan_internal.services.poisoning.answer_log import ANSWER_LOG  # noqa: PLC0415

    counts = ANSWER_LOG.answer_counts()
    rows = []
    for job in jobs:
        name = str(job.get("interface") or "")
        rows.append(
            {
                "interface": name,
                "scanner_addresses": list(pal_net.interface_ipv4_addresses_for(name) or []),
                "networks": list(pal_net.interface_ipv4_networks_for(name) or []),
                "listened_seconds": int(job.get("listened_seconds") or 0),
                "answers": dict(counts.get(name) or {}),
            }
        )
    return rows


def _not_poisoned(shell: Any, poisoned: set[str]) -> list[dict[str, Any]]:
    from adscan_core.pal import net as pal_net  # noqa: PLC0415
    from adscan_internal.services.network_segments import (  # noqa: PLC0415
        STATUS_USED,
        USAGE_ATTR,
        write_network_interface_usage,
    )

    record = getattr(shell, USAGE_ATTR, None)
    if not isinstance(record, Mapping):
        record = write_network_interface_usage(shell)
    # Interfaces seen as AD segments at any poisoning DECISION this session. An
    # interface absent from this set but routing an AD asset now had its asset
    # discovered AFTER poisoning started, which the gap wording distinguishes.
    seen = getattr(shell, "_poisoning_segments_seen", None)
    seen_at_launch = seen if isinstance(seen, set) else set()
    out = []
    for name, entry in ((record or {}).get("interfaces") or {}).items():
        if not isinstance(entry, Mapping) or entry.get("status") != STATUS_USED or name in poisoned:
            continue
        out.append(
            {
                "interface": name,
                "scanner_addresses": list(entry.get("addresses") or []),
                "networks": list(pal_net.interface_ipv4_networks_for(name) or []),
                "routed_asset_count": int(entry.get("routed_asset_count") or 0),
                "known_at_launch": name in seen_at_launch,
            }
        )
    return out


def _host_names(shell: Any, domain: str, addresses: Iterable[str]) -> dict[str, str]:
    """``{address: host name}`` the domain's inventory resolves (alias-aware)."""
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace_dir:
        return {}
    from adscan_internal.services.affected_assets_struct import load_asset_index  # noqa: PLC0415

    try:
        index = load_asset_index(workspace_dir, domain)
    except Exception as exc:  # noqa: BLE001 - no inventory yet means no names
        telemetry.capture_exception(exc)
        return {}
    names: dict[str, str] = {}
    for address in addresses:
        node = index.lookup(address) if address else None
        if node is None:
            continue
        name = str(getattr(node, "fqdn", "") or getattr(node, "name", "") or "").strip()
        if name:
            names[address] = name
    return names


def stamp_poisoning_coverage_for_all_domains(shell: Any) -> int:
    """Stamp the block for every domain this session poisoned for. Returns how many."""
    stamped = 0
    try:
        from adscan_core.reporting.clock_frame import CLOCK_SYNC_KEY  # noqa: PLC0415
        from adscan_core.reporting.poisoning_coverage import build_poisoning_coverage  # noqa: PLC0415
        from adscan_core.reporting.technical_report import record_poisoning_coverage  # noqa: PLC0415
        from adscan_internal.cli.poisoning import (  # noqa: PLC0415
            POISON_CAPTURE_EVENTS_DROPPED_KEY,
            POISON_CAPTURE_EVENTS_KEY,
        )
        from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
            recovered_account_set,
        )
        from adscan_internal.services.poisoning.answer_log import ANSWER_LOG  # noqa: PLC0415

        jobs = _poisoning_jobs(shell)
        if not jobs:
            return 0
        interfaces = _interface_rows(jobs)
        requests = ANSWER_LOG.requests()
        not_poisoned = _not_poisoned(shell, {row["interface"] for row in interfaces})
        domains_data = getattr(shell, "domains_data", None) or {}
        domains = [d for d in domains_data if isinstance(d, str) and d.strip()]
        from adscan_core.workspace_domain_buckets import (  # noqa: PLC0415
            UNATTRIBUTED_CREDENTIALS_BUCKET,
        )

        domains = [d for d in domains if d != UNATTRIBUTED_CREDENTIALS_BUCKET]
        for domain in domains:
            state = domains_data.get(domain) or {}
            events = state.get(POISON_CAPTURE_EVENTS_KEY) if isinstance(state, Mapping) else None
            events = [e for e in events if isinstance(e, Mapping)] if isinstance(events, list) else []
            addresses = {str(r.get("source_ip") or "") for r in requests} | {
                str(e.get("source_ip") or "") for e in events
            }
            names = _host_names(shell, domain, sorted(a for a in addresses if a))
            captured_from = {str(e.get("source_ip") or "") for e in events}
            if len(domains) == 1:
                domain_requests = list(requests)
            else:
                domain_requests = [
                    r for r in requests
                    if str(r.get("source_ip") or "") in names
                    or str(r.get("source_ip") or "") in captured_from
                ]
            block = build_poisoning_coverage(
                interfaces=interfaces,
                requests=domain_requests,
                captures=events,
                not_poisoned=not_poisoned,
                host_names=names,
                recovered_accounts=list(recovered_account_set(shell, domain)),
                records_dropped=int(state.get(POISON_CAPTURE_EVENTS_DROPPED_KEY) or 0)
                + ANSWER_LOG.dropped_requests(),
                # First and last seen are host-clock stamps; the domain's
                # clock record places each in its clock while it is in reach.
                clock_sync=state.get(CLOCK_SYNC_KEY) if isinstance(state, Mapping) else None,
                selection_mode=str(getattr(shell, "_poisoning_mode", "") or "automatic"),
            )
            record_poisoning_coverage(shell, domain, block=block)
            stamped += 1
        print_info_debug(f"poisoning coverage: stamped {stamped} domain(s)")
    except Exception as exc:  # noqa: BLE001 - a coverage stamp never breaks scan end
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return stamped


__all__ = ["stamp_poisoning_coverage_for_all_domains"]
