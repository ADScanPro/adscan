"""Where broadcast poisoning ran, what it heard, and where each capture came from.

ONE derivation, consumed by every surface that states it: the poisoning finding
(the register of broadcasting hosts plus the per-interface coverage), the attack
step of a captured account (its own capture only), the PRO report, the LITE
report and the web CTEM. Mirrors ``cracking_coverage``: the engine builds a
persisted block per domain (:func:`build_poisoning_coverage`), stamps it in
``technical_report.json`` under :data:`POISONING_COVERAGE_KEY`, and every
renderer reads it through :func:`poisoning_coverage_view` or
:func:`capture_step_line`, so no two surfaces word the same fact differently.

Why it exists: a scanner with several network interfaces on a segmented network
may poison one segment and not another. A client fixes name resolution on the
hosts that broadcast, so the report has to name those hosts, the segment each
was on, and the names they were looking up (the clue to what triggered the
broadcast: a share or a script pointing at a server that no longer exists, a
mapped drive, a typo, automatic proxy discovery).

Honesty rules, enforced here so no renderer can break them:

* An absence is never a property of the network. A segment where nothing was
  captured reads "no capture observed in N minutes on <interface>", never "no
  LLMNR on this segment": the hosts may simply not have looked a name up while
  ADscan listened.
* A segment with in-scope AD assets where poisoning did not run is a declared
  coverage gap.
* ADscan states what it observed on the network and no cause behind it: which
  host asked for which name, how often, when first and last. Which process asked
  is not observable from the network and is never written.
* A capture with no poisoned answer from ADscan behind it (a share bait, a
  coerced authentication) is never attributed to a segment or a protocol.

Absolute stamps (first and last seen) are recorded as the host clock read them
and printed with their clock frame through ``clock_frame`` by the caller that
holds the domain's clock record; durations are measured on ``time.monotonic``.

Pure logic, stdlib only: no console, no network, no ``adscan_internal`` import,
so both report tiers and the web backend can read it.
"""

from __future__ import annotations

import copy
import ipaddress
from typing import Any, Iterable, Mapping

from adscan_core.reporting.clock_frame import (
    FRAME_UNVERIFIED,
    combine_window_frame,
    format_instant_for_client,
    resolve_frame_from_record,
    summary_frame_label,
)
from adscan_core.reporting.i18n import gettext, gettext_noop, npgettext, tr, trn

POISONING_COVERAGE_KEY = "poisoning_coverage"
POISONING_COVERAGE_SCHEMA_VERSION = 1

#: Client-facing protocol names, keyed by the poisoner's token.
PROTOCOL_LABELS: dict[str, str] = {"llmnr": "LLMNR", "nbtns": "NBT-NS", "mdns": "mDNS"}

#: The name Windows looks up to discover a web proxy automatically.
WPAD_NAME = "wpad"

#: The finding the register belongs to (``vuln_catalog``).
POISONING_FINDING_KEY = "llmnr_nbtns_poisoning"

#: Attack-step relations whose source is a broadcast-poisoning capture. The
#: step's target is the captured account.
CAPTURE_RELATIONS = frozenset({"poisoncapturentlmv2crack"})

#: Finding detail key the affected-asset seam reads the broadcasting hosts from
#: (``affected_assets_struct``); filled from this block, never persisted twice.
BROADCASTING_HOSTS_DETAIL_KEY = "_broadcasting_hosts"


def _text(value: Any) -> str:
    return str(value or "").strip()


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _network_for(address: str, networks: Iterable[str]) -> str:
    """The first of ``networks`` that contains ``address``, or ``""``."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return ""
    for network in networks:
        try:
            if ip in ipaddress.IPv4Network(network, strict=False):
                return str(network)
        except ValueError:
            continue
    return ""


def capture_is_placed(event: Mapping[str, Any]) -> bool:
    """Whether a capture record is a broadcast-poisoning capture ON a known segment.

    ADscan's poisoner answered the host that sent it (so it is not a share-bait
    or coerced authentication on the shared listener) and the answer names the
    interface. The ONE rule for "this host broadcast and this account was captured
    from it": the coverage block's host rows (and so the poisoning finding's
    broadcasting hosts in ``technical_report.json``) and the capture step's host
    list (``poisoning_crack_routes``, read by the per-host remediation) both use it.
    """
    return isinstance(event, Mapping) and bool(event.get("answered")) and bool(_text(event.get("interface")))


def build_poisoning_coverage(
    *,
    interfaces: Iterable[Mapping[str, Any]] = (),
    requests: Iterable[Mapping[str, Any]] = (),
    captures: Iterable[Mapping[str, Any]] = (),
    not_poisoned: Iterable[Mapping[str, Any]] = (),
    host_names: Mapping[str, str] | None = None,
    recovered_accounts: Iterable[str] = (),
    records_dropped: int = 0,
    clock_sync: Mapping[str, Any] | None = None,
    selection_mode: str = "automatic",
) -> dict[str, Any]:
    """Build the persisted block for one domain.

    Args:
        interfaces: One per interface poisoning listened on: ``interface``,
            ``scanner_addresses`` (list), ``networks`` (CIDR list),
            ``listened_seconds`` (monotonic), ``answers`` (``{protocol: n}``).
        requests: The poisoned answers by ``(interface, source_ip,
            queried_name)``: ``protocols``, ``count``, ``first_seen``,
            ``last_seen`` (ISO-8601, as the host clock read them).
        captures: Per-capture records (``cli.poisoning.POISON_CAPTURE_EVENTS_KEY``):
            ``account``, ``version``, ``source_ip``, ``answered``, ``interface``,
            ``protocol``, ``queried_name``.
        not_poisoned: Interfaces with in-scope AD assets routed through them where
            poisoning did not run: ``interface``, ``scanner_addresses``,
            ``networks``, ``routed_asset_count``.
        host_names: ``{address: host name}`` resolved from the directory
            inventory. An address with no entry is shown as the address alone.
        recovered_accounts: Accounts whose password was recovered (any
            technique), from the credential-testing SSOT, lowercased or not.
        records_dropped: Capture or request records the engine's bounds left
            out, declared rather than read as complete.
        clock_sync: The domain's clock-sync record
            (``domains_data[<domain>]["clock_sync"]``). Each first and last
            seen is placed in its clock here, where the record is in reach, and
            carried as ``first_seen_frame`` / ``last_seen_frame``: a later
            process rendering the block cannot resolve it. No record places
            nothing (unverified), never assumed.

    Returns:
        The block (JSON-safe). Hosts are ordered by interface then address.
    """
    names = {_text(k): _text(v) for k, v in (host_names or {}).items() if _text(k)}
    recovered = {_text(a).casefold() for a in recovered_accounts if _text(a)}
    iface_rows: dict[str, dict[str, Any]] = {}
    for entry in interfaces:
        name = _text(entry.get("interface"))
        if not name:
            continue
        iface_rows[name] = {
            "interface": name,
            "scanner_addresses": [_text(a) for a in entry.get("scanner_addresses") or [] if _text(a)],
            "networks": [_text(n) for n in entry.get("networks") or [] if _text(n)],
            "listened_seconds": _int(entry.get("listened_seconds")),
            "answers": {
                _text(p): _int(n)
                for p, n in (entry.get("answers") or {}).items()
                if _text(p) in PROTOCOL_LABELS
            },
            "hosts": 0,
            "captures": 0,
        }

    hosts: dict[tuple[str, str], dict[str, Any]] = {}

    def _host(interface: str, address: str) -> dict[str, Any]:
        key = (interface, address)
        row = hosts.get(key)
        if row is None:
            networks = (iface_rows.get(interface) or {}).get("networks") or []
            row = {
                "interface": interface,
                "network": _network_for(address, networks),
                "source_ip": address,
                "host": names.get(address, ""),
                "requests": [],
                "captures": [],
                "times_seen": 0,
            }
            hosts[key] = row
        return row

    for entry in requests:
        interface, address = _text(entry.get("interface")), _text(entry.get("source_ip"))
        if not interface or not address:
            continue
        row = _host(interface, address)
        count = _int(entry.get("count"))
        row["times_seen"] += count
        row["requests"].append(
            {
                "name": _text(entry.get("queried_name")),
                "protocols": [
                    _text(p) for p in entry.get("protocols") or [] if _text(p) in PROTOCOL_LABELS
                ],
                "count": count,
                "first_seen": _text(entry.get("first_seen")),
                "last_seen": _text(entry.get("last_seen")),
                "first_seen_frame": resolve_frame_from_record(
                    clock_sync, entry.get("first_seen")
                ).frame,
                "last_seen_frame": resolve_frame_from_record(
                    clock_sync, entry.get("last_seen")
                ).frame,
            }
        )

    not_placed = 0
    seen_captures: set[tuple[str, str, str]] = set()
    for event in captures:
        account = _text(event.get("account"))
        if not account:
            continue
        if not capture_is_placed(event):
            not_placed += 1
            continue
        interface, address = _text(event.get("interface")), _text(event.get("source_ip"))
        key = (interface, address, account.casefold())
        if key in seen_captures:
            continue
        seen_captures.add(key)
        row = _host(interface, address)
        row["captures"].append(
            {
                "account": account,
                "version": _text(event.get("version")),
                "protocol": _text(event.get("protocol")),
                "queried_name": _text(event.get("queried_name")),
                "recovered": account.casefold() in recovered,
            }
        )
        if interface in iface_rows:
            iface_rows[interface]["captures"] += 1

    for (interface, _address), row in hosts.items():
        row["requests"].sort(key=lambda r: (-r["count"], r["name"].casefold()))
        row["captures"].sort(key=lambda c: c["account"].casefold())
        if interface in iface_rows:
            iface_rows[interface]["hosts"] += 1

    gaps = []
    for entry in not_poisoned:
        name = _text(entry.get("interface"))
        if not name or name in iface_rows:
            continue
        gaps.append(
            {
                "interface": name,
                "scanner_addresses": [_text(a) for a in entry.get("scanner_addresses") or [] if _text(a)],
                "networks": [_text(n) for n in entry.get("networks") or [] if _text(n)],
                "routed_asset_count": _int(entry.get("routed_asset_count")),
                # True only when this interface was a KNOWN AD segment at a
                # poisoning decision. False means its AD asset was discovered
                # later (by collection), which the gap wording states plainly.
                "known_at_launch": bool(entry.get("known_at_launch", True)),
            }
        )

    mode = _text(selection_mode).casefold()
    if mode not in ("automatic", "explicit", "declined"):
        mode = "automatic"
    return {
        "schema_version": POISONING_COVERAGE_SCHEMA_VERSION,
        "ran": bool(iface_rows),
        # How the interfaces were chosen, so a surface can say whether the
        # post-collection widening ran: automatic widens onto segments found
        # during the scan; explicit (a named interface) never widens; declined
        # never ran.
        "selection_mode": mode,
        "interfaces": sorted(iface_rows.values(), key=lambda r: r["interface"]),
        "hosts": [hosts[k] for k in sorted(hosts, key=lambda k: (k[0], _sort_ip(k[1])))],
        "not_poisoned": sorted(gaps, key=lambda r: r["interface"]),
        "captures_not_placed": not_placed,
        "records_dropped": _int(records_dropped),
    }


def _sort_ip(address: str) -> tuple[int, str]:
    try:
        return (int(ipaddress.IPv4Address(address)), "")
    except ValueError:
        return (1 << 33, address)




# ── Rendering ────────────────────────────────────────────────────────────────
#
# Every client sentence below is marked for the report language and worded once
# here, so the PDF reports and the web cannot phrase the same fact two ways.


def _minutes(seconds: int) -> int:
    return max(1, round(seconds / 60)) if seconds > 0 else 0


def _duration(minutes: int) -> str:
    if minutes <= 0:
        return gettext("less than a minute")
    return trn("{n} minute", "{n} minutes", minutes)


def _hosts(count: int) -> str:
    # A context of its own: "{n} host" alone is a key other copy may own.
    return npgettext("poisoning", "{n} host", "{n} hosts", count).format(n=count)


def _segment_label(interface: str, networks: Iterable[str]) -> str:
    nets = ", ".join(n for n in networks if n)
    return f"{interface} ({nets})" if nets else interface


def _account_key(value: Any) -> str:
    """``alice`` from ``CORP\\alice``, ``alice@corp.example`` or ``name:ALICE@...``."""
    text = _text(value)
    if text.lower().startswith("name:"):
        text = text[5:]
    return text.split("@", 1)[0].rsplit("\\", 1)[-1].strip().casefold()


def host_label(row: Mapping[str, Any]) -> str:
    """``host (address)``, or the address alone when no name is known."""
    address = _text(row.get("source_ip"))
    host = _text(row.get("host"))
    if host and address:
        return f"{host} ({address})"
    return host or address


def protocol_label(tokens: Iterable[str]) -> str:
    return ", ".join(PROTOCOL_LABELS[t] for t in tokens if t in PROTOCOL_LABELS)


def interface_line(row: Mapping[str, Any]) -> str:
    """One line per interface poisoning listened on. Absence is never a verdict."""
    segment = _segment_label(_text(row.get("interface")), row.get("networks") or [])
    minutes = _minutes(_int(row.get("listened_seconds")))
    hosts = _int(row.get("hosts"))
    captures = _int(row.get("captures"))
    if captures:
        return tr(
            "On {segment}, ADscan listened for {duration}, answered name lookups "
            "broadcast by {hosts} and captured {captures}.",
            segment=segment,
            duration=_duration(minutes),
            hosts=_hosts(hosts),
            captures=trn("{n} authentication", "{n} authentications", captures),
        )
    if hosts:
        return tr(
            "On {segment}, ADscan listened for {duration} and answered name lookups "
            "broadcast by {hosts}. No authentication followed.",
            segment=segment,
            duration=_duration(minutes),
            hosts=_hosts(hosts),
        )
    return tr(
        "On {segment}, no capture was observed in {duration} of listening.",
        segment=segment,
        duration=_duration(minutes or 1),
    )


def gap_line(row: Mapping[str, Any]) -> str:
    """A segment with AD assets where poisoning did not run: a coverage gap.

    An interface whose AD asset was only discovered AFTER poisoning started
    (``known_at_launch`` false) reads that way, distinct from one that was a
    known segment poisoning did not cover. Never "no broadcast resolution here".
    """
    segment = _segment_label(_text(row.get("interface")), row.get("networks") or [])
    assets = _int(row.get("routed_asset_count"))
    if not bool(row.get("known_at_launch", True)):
        return trn(
            "On {segment}, no known Active Directory asset was behind this interface "
            "when broadcast poisoning started; {n} Active Directory asset is reached "
            "through it now, discovered later in the scan, so this segment was not tested.",
            "On {segment}, no known Active Directory asset was behind this interface "
            "when broadcast poisoning started; {n} Active Directory assets are reached "
            "through it now, discovered later in the scan, so this segment was not tested.",
            assets,
            segment=segment,
        )
    return trn(
        "On {segment}, {n} Active Directory asset is reached through this interface, "
        "but broadcast poisoning did not run on it, so this segment was not tested.",
        "On {segment}, {n} Active Directory assets are reached through this interface, "
        "but broadcast poisoning did not run on it, so this segment was not tested.",
        assets,
        segment=segment,
    )


def capture_step_line(row: Mapping[str, Any], capture: Mapping[str, Any]) -> str:
    """The attack step's own capture: interface, segment, host and requested name."""
    segment = _segment_label(
        _text(row.get("interface")), [row.get("network")] if row.get("network") else []
    )
    name = _text(capture.get("queried_name"))
    host = host_label(row)
    if name:
        return tr(
            "Captured on {segment} from {host}, which was resolving {name}.",
            segment=segment,
            host=host,
            name=name,
        )
    return tr("Captured on {segment} from {host}.", segment=segment, host=host)


def find_capture(block: Mapping[str, Any] | None, account: str) -> tuple[dict, dict] | None:
    """The (host row, capture) of ``account`` in ``block``, or ``None``."""
    target = _account_key(account)
    if not target:
        return None
    for row in (block or {}).get("hosts") or []:
        for capture in row.get("captures") or []:
            if _text(capture.get("account")).casefold() == target:
                return row, capture
    return None


def is_capture_relation(relation: Any) -> bool:
    """Whether an attack-step relation is a broadcast-poisoning capture."""
    return _text(relation).casefold() in CAPTURE_RELATIONS


def step_capture_line(block: Mapping[str, Any] | None, relation: Any, account: Any) -> str:
    """The PRO / web step line for a capture step, ``""`` for any other step.

    ``account`` is the step's target (the captured account) in any of the
    shapes a step carries it.
    """
    if not is_capture_relation(relation):
        return ""
    found = find_capture(block, _text(account))
    if found is None:
        return ""
    return capture_step_line(*found)


def requests_wpad(block: Mapping[str, Any] | None) -> bool:
    """Whether any host was looking up the automatic proxy discovery name."""
    for row in (block or {}).get("hosts") or []:
        for request in row.get("requests") or []:
            if _text(request.get("name")).casefold() == WPAD_NAME:
                return True
    return False


#: One remediation sentence, used when a host was looking up ``wpad``.
WPAD_REMEDIATION = gettext_noop(
    "At least one host was looking up wpad, the name Windows uses to find a web "
    "proxy automatically. Turn off automatic proxy detection by Group Policy where "
    "no proxy is discovered this way, or publish a wpad name in DNS that your "
    "organization controls, so no other device on the segment can answer it."
)


#: The attack-step line the free (LITE) report prints: no host, no requested
#: name, no interface. The per-capture detail is the paid surfaces' (PRO SAR,
#: web), decided 2026-11-20; the operator's terminal still shows every capture.
LITE_STEP_LINE = gettext_noop("Captured by broadcast poisoning on the local network segment.")


def lite_step_line(relation: Any) -> str:
    """The LITE step line for a capture step, ``""`` for any other step."""
    return gettext(LITE_STEP_LINE) if is_capture_relation(relation) else ""


def poisoning_outcome_counts(block: Mapping[str, Any] | None) -> dict[str, int]:
    """The outcome in counts, the ONE figure set the LITE and PRO surfaces share.

    ``accounts`` captured (distinct, placed on a segment), from ``hosts``
    broadcasting hosts with a capture, on ``interfaces_with_capture`` of
    ``interfaces_listened`` interfaces, with ``recovered`` passwords. LITE
    prints these; PRO and the web print the register they are counted from, so
    the two can never disagree.
    """
    data = block if isinstance(block, Mapping) else {}
    accounts: dict[str, bool] = {}
    hosts = 0
    for row in data.get("hosts") or []:
        captures = row.get("captures") or []
        if captures:
            hosts += 1
        for capture in captures:
            key = _text(capture.get("account")).casefold()
            if key:
                accounts[key] = accounts.get(key, False) or bool(capture.get("recovered"))
    interfaces = data.get("interfaces") or []
    return {
        "accounts": len(accounts),
        "hosts": hosts,
        "interfaces_with_capture": sum(1 for r in interfaces if _int(r.get("captures"))),
        "interfaces_listened": len(interfaces),
        "recovered": sum(1 for v in accounts.values() if v),
    }


def poisoning_outcome_line(block: Mapping[str, Any] | None) -> str:
    """The outcome in counts as one sentence, ``""`` when nothing was captured.

    The free report's whole statement of the register: no host, no name, no
    interface, only the figures :func:`poisoning_outcome_counts` derives.
    """
    counts = poisoning_outcome_counts(block)
    if not counts["accounts"]:
        return ""
    return tr(
        "{accounts} captured from {hosts} on {interfaces}, {recovered}.",
        accounts=trn("{n} account", "{n} accounts", counts["accounts"]),
        hosts=_hosts(counts["hosts"]),
        interfaces=trn(
            "{n} of {total} network interface",
            "{n} of {total} network interfaces",
            counts["interfaces_listened"],
            n=counts["interfaces_with_capture"],
            total=counts["interfaces_listened"],
        ),
        recovered=trn(
            "{n} password recovered", "{n} passwords recovered", counts["recovered"]
        ),
    )


def broadcasting_host_addresses(block: Mapping[str, Any] | None) -> list[str]:
    """The address of every host in the register, in register order, deduplicated."""
    seen: list[str] = []
    for row in (block or {}).get("hosts") or []:
        address = _text(row.get("source_ip"))
        if address and address not in seen:
            seen.append(address)
    return seen


def _request_view(request: Mapping[str, Any]) -> dict[str, Any]:
    first_frame = _text(request.get("first_seen_frame")) or FRAME_UNVERIFIED
    last_frame = _text(request.get("last_seen_frame")) or FRAME_UNVERIFIED
    return {
        "name": _text(request.get("name")),
        "protocols": protocol_label(request.get("protocols") or []),
        "count": _int(request.get("count")),
        "first_seen": format_instant_for_client(request.get("first_seen")),
        "last_seen": format_instant_for_client(request.get("last_seen")),
        "frame": combine_window_frame(first_frame, last_frame),
    }


def _listener_key(row: Mapping[str, Any]) -> tuple[str, int]:
    """One listener: the interface and how long it listened (the same run)."""
    return (_text(row.get("interface")), _int(row.get("listened_seconds")))


def listener_interface_rows(
    block: Mapping[str, Any] | None, listener_blocks: Iterable[Any] = ()
) -> list[dict[str, Any]]:
    """The block's interface rows, with what the WHOLE listener observed.

    The listener is shared by every domain of a run, while each domain's block
    keeps only the hosts and captures attributed to that domain. An interface
    line states a fact about the interface ("no capture was observed in 13
    minutes"), so read from one domain's block it would deny captures the same
    listener made for another domain. Here each interface row takes the hosts
    and captures of every block that recorded the same listener (same interface,
    same listening time), counted once. With no sibling blocks the row is
    returned as stamped. Pure.
    """
    data = block if isinstance(block, Mapping) else {}
    rows = [dict(r) for r in data.get("interfaces") or () if isinstance(r, Mapping)]
    hosts: dict[tuple[str, int], set[str]] = {}
    captures: dict[tuple[str, int], set[tuple[str, str]]] = {}
    for other in (data, *listener_blocks):
        if not isinstance(other, Mapping):
            continue
        seconds = {
            _text(r.get("interface")): _int(r.get("listened_seconds"))
            for r in other.get("interfaces") or ()
            if isinstance(r, Mapping)
        }
        for host in other.get("hosts") or ():
            if not isinstance(host, Mapping):
                continue
            interface = _text(host.get("interface"))
            if interface not in seconds:
                continue
            key = (interface, seconds[interface])
            address = _text(host.get("source_ip"))
            hosts.setdefault(key, set()).add(address)
            for capture in host.get("captures") or ():
                if isinstance(capture, Mapping) and _text(capture.get("account")):
                    captures.setdefault(key, set()).add(
                        (address, _text(capture.get("account")).casefold())
                    )
    for row in rows:
        key = _listener_key(row)
        row["hosts"] = max(_int(row.get("hosts")), len(hosts.get(key, ())))
        row["captures"] = max(_int(row.get("captures")), len(captures.get(key, ())))
    return rows


def poisoning_coverage_view(
    block: Mapping[str, Any] | None, *, listener_blocks: Iterable[Any] = ()
) -> dict[str, Any]:
    """The render shape every paid surface reads: rows, lines, notes and the WPAD note.

    ``present`` says whether there is anything to state (poisoning ran, or a
    segment with AD assets was left out). First and last seen are printed
    with the clock they came from, named once in ``stamps_note``.

    ``listener_blocks`` are the other domains' blocks of the same report: the
    per-interface lines then state what the shared listener observed, never a
    "no capture" a sibling domain's captures contradict
    (:func:`listener_interface_rows`).
    """
    data = block if isinstance(block, Mapping) else {}
    rows = []
    frames: list[str] = []
    for row in data.get("hosts") or []:
        requests = [_request_view(r) for r in row.get("requests") or []]
        frames.extend(r["frame"] for r in requests if r["first_seen"] or r["last_seen"])
        rows.append(
            {
                "host": host_label(row),
                "source_ip": _text(row.get("source_ip")),
                "segment": _segment_label(
                    _text(row.get("interface")), [row["network"]] if row.get("network") else []
                ),
                "requested_names": requests,
                "accounts": [
                    # An account name reads lower-cased, as every client
                    # surface prints a sAMAccountName (names are case-insensitive).
                    {"account": _text(c.get("account")).lower(), "recovered": bool(c.get("recovered"))}
                    for c in row.get("captures") or []
                ],
                "times_seen": _int(row.get("times_seen")),
            }
        )
    notes = []
    not_placed = _int(data.get("captures_not_placed"))
    if not_placed:
        notes.append(
            trn(
                "{n} capture on the shared listener had no poisoned answer from ADscan "
                "behind it, so it is not attributed to a segment.",
                "{n} captures on the shared listener had no poisoned answer from ADscan "
                "behind them, so they are not attributed to a segment.",
                not_placed,
            )
        )
    dropped = _int(data.get("records_dropped"))
    if dropped:
        notes.append(
            trn(
                "The register is bounded. {n} further record was observed and not kept.",
                "The register is bounded. {n} further records were observed and not kept.",
                dropped,
            )
        )
    if _text(data.get("selection_mode")) == "explicit" and (data.get("not_poisoned") or []):
        # The operator named one interface, so the automatic widening onto
        # segments found during the scan did not run. State it so the gaps below
        # read as a deliberate choice, not a miss.
        notes.append(
            gettext(
                "Broadcast poisoning ran only on the interface chosen for this scan. "
                "Segments found later were not added."
            )
        )
    stamps_note = ""
    if frames:
        frame = frames[0]
        for other in frames[1:]:
            frame = combine_window_frame(frame, other)
        stamps_note = tr(
            "First and last seen are given in the {clock}.", clock=summary_frame_label(frame)
        )
    interface_lines = [interface_line(r) for r in listener_interface_rows(data, listener_blocks)]
    gap_lines = [gap_line(r) for r in data.get("not_poisoned") or []]
    return {
        "present": bool(data.get("ran") or gap_lines),
        "ran": bool(data.get("ran")),
        "rows": rows,
        "selection_mode": _text(data.get("selection_mode")) or "automatic",
        "interface_lines": interface_lines,
        "gap_lines": gap_lines,
        "notes": notes,
        "stamps_note": stamps_note,
        "wpad_remediation": gettext(WPAD_REMEDIATION) if requests_wpad(data) else "",
        "outcome_line": poisoning_outcome_line(data),
    }


def rebase_poisoning_recovered(block: Any, recovered_accounts: Iterable[str]) -> dict[str, Any] | None:
    """The block with each capture marked recovered when its account is in the set.

    The block is stamped at scan end, while a password recovered later (a
    background crack, a continuation) would otherwise leave the capture reading
    "not recovered" beside the same account read as recovered everywhere else.
    Only promotes: a capture already marked recovered stays so. Returns the new
    block, or ``None`` when nothing changed or there is no block. Pure.
    """
    if not isinstance(block, Mapping):
        return None
    recovered = {_text(a).casefold() for a in recovered_accounts if _text(a)}
    if not recovered:
        return None
    changed = False
    out = copy.deepcopy(dict(block))
    for host in out.get("hosts") or ():
        if not isinstance(host, dict):
            continue
        for capture in host.get("captures") or ():
            if not isinstance(capture, dict) or capture.get("recovered"):
                continue
            if _text(capture.get("account")).casefold() in recovered:
                capture["recovered"] = True
                changed = True
    return out if changed else None


def iter_poisoning_coverage(domain_entries: Any) -> list[dict[str, Any]]:
    """``[{"domain", "view"}]`` for every ``(name, entry)`` carrying a block worth stating."""
    out: list[dict[str, Any]] = []
    items = domain_entries.items() if isinstance(domain_entries, Mapping) else domain_entries or ()
    blocks = [
        (name, entry.get(POISONING_COVERAGE_KEY))
        for name, entry in items
        if isinstance(entry, Mapping) and isinstance(entry.get(POISONING_COVERAGE_KEY), Mapping)
    ]
    for name, block in blocks:
        view = poisoning_coverage_view(
            block, listener_blocks=[other for _n, other in blocks if other is not block]
        )
        if view["present"]:
            out.append({"domain": _text(name), "view": view})
    return out


__all__ = [
    "BROADCASTING_HOSTS_DETAIL_KEY",
    "CAPTURE_RELATIONS",
    "LITE_STEP_LINE",
    "POISONING_COVERAGE_KEY",
    "POISONING_COVERAGE_SCHEMA_VERSION",
    "POISONING_FINDING_KEY",
    "rebase_poisoning_recovered",
    "PROTOCOL_LABELS",
    "WPAD_NAME",
    "WPAD_REMEDIATION",
    "broadcasting_host_addresses",
    "build_poisoning_coverage",
    "capture_step_line",
    "find_capture",
    "capture_is_placed",
    "gap_line",
    "host_label",
    "interface_line",
    "listener_interface_rows",
    "is_capture_relation",
    "iter_poisoning_coverage",
    "lite_step_line",
    "poisoning_coverage_view",
    "poisoning_outcome_counts",
    "poisoning_outcome_line",
    "protocol_label",
    "requests_wpad",
    "step_capture_line",
]
