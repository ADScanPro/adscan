"""Network-reach coverage: the client-facing statement, derived once.

The identity graph comes from the directory, so it covers every computer object
whatever the network looks like. Everything ADscan learns about a computer
itself (its exposed services, shares, logged-on sessions, local settings,
endpoint defence, host-level attack steps) needs the assessment to reach that
computer over the network. On a segmented estate the scanning host sees only the
segments it is connected or routed to, and the computers elsewhere are silently
absent from every host-level section.

An absent computer reads, to a client, as a computer that was checked and found
clean. Under the Exposure-Validation doctrine that is a **data gap**, in the
same family as ``unsupported`` and the other coverage blocks: the deliverable
states how many enabled computers answered, which network segments produced no
answer at all, and what the client can do to cover them. It never turns the
assessment's own position into a verdict about the client's network (an
unanswered segment is not "well segmented"; ADscan observed its own reach, not
the client's filtering policy).

This module is the SSOT for both halves, mirroring
:mod:`adscan_core.reporting.cracking_coverage` and
:mod:`adscan_core.reporting.host_enrichment_coverage`:

* :func:`build_host_reach_coverage` turns the engine's measurement (the enabled
  computer list plus the per-domain ``network_reachability_report.json``) into
  the block persisted by
  :func:`adscan_core.reporting.technical_report.record_host_reach_coverage`;
* :func:`host_reach_coverage_view` turns that persisted block back into the
  render-ready shape the PRO report, the LITE report and the web platform all
  read; and
* :func:`merge_host_reach_coverage` folds every domain into the one report-wide
  view.

Pure logic: no IO, no console, no network. Safe to import from ``adscan_core``,
the LITE runtime, the PRO report renderer and the web backend alike.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.formatting import format_int
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import active_report_language, gettext, gettext_noop, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences

#: Per-domain key this block is stamped under, in ``technical_report.json``, in
#: the renderer's ``report_data`` and in the web's per-domain stats. One name, so
#: the writer, the PDF, the LITE report and the web cannot drift apart.
HOST_REACH_COVERAGE_KEY = "host_reach_coverage"

#: Reachability-report statuses that mean the address ANSWERED from the
#: assessment's network position. Mirrors the status vocabulary written by the
#: engine's reachability report builder (``cli/nmap.py``).
_RESPONSIVE_STATUSES: frozenset[str] = frozenset(
    {
        "responsive",
        "open_service_observed",
        "host_responded_no_important_ports_open",
        "responded_to_discovery",
    }
)

#: Segment states, worst first.
SEGMENT_UNREACHED = "unreached"
SEGMENT_PARTIAL = "partial"
SEGMENT_REACHED = "reached"

_SEGMENT_STATE_ORDER: dict[str, int] = {
    SEGMENT_UNREACHED: 0,
    SEGMENT_PARTIAL: 1,
    SEGMENT_REACHED: 2,
}

_SEGMENT_STATE_LABELS: dict[str, str] = {
    SEGMENT_UNREACHED: gettext_noop("No computer answered"),
    SEGMENT_PARTIAL: gettext_noop("Some computers did not answer"),
    SEGMENT_REACHED: gettext_noop("Every computer answered"),
}

#: How many segment rows a renderer shows; the rest are counted, never dropped
#: silently.
MAX_SEGMENT_ROWS = 12

#: How many hostnames each persisted segment row keeps as a recognisable sample.
_HOSTNAME_PREVIEW = 5

#: How many silent segments the sentence names before it counts the rest.
_SEGMENTS_NAMED_IN_STATEMENT = 3


def _directory_clause(gap: int) -> str:
    """The reminder that directory-derived findings are not undersold."""
    if gap == 1:
        return gettext(
            "Findings drawn from the directory itself, such as accounts, groups, "
            "permissions and certificate templates, still include it."
        )
    return gettext(
        "Findings drawn from the directory itself, such as accounts, groups, "
        "permissions and certificate templates, still include them."
    )


def _normalize_host(value: Any) -> str:
    return str(value or "").strip().rstrip(".").lower()


def segment_for_address(address: Any) -> str:
    """Return the network segment an address belongs to, as a CIDR string.

    IPv4 folds to its ``/24`` and IPv6 to its ``/64``, the granularity the
    engine's reachability report already uses for its prefix hints. An
    unparseable value yields ``""``.
    """
    try:
        parsed = ipaddress.ip_address(str(address or "").strip())
    except ValueError:
        return ""
    prefix = 24 if parsed.version == 4 else 64
    return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))


def ip_entry_is_reached(entry: Any) -> bool:
    """Return whether one address entry of the reachability report answered.

    An address answered when its status is a responsive status, its
    classification starts with ``reachable``, or it exposed at least one open
    port. Anything else (no response, likely offline, unknown) is not reached.
    """
    if not isinstance(entry, Mapping):
        return False
    status = str(entry.get("status") or "").strip().lower()
    if status in _RESPONSIVE_STATUSES:
        return True
    classification = str(entry.get("classification") or "").strip().lower()
    if classification.startswith("reachable"):
        return True
    ports = entry.get("open_ports")
    return isinstance(ports, (list, tuple)) and len(ports) > 0


def _join_names(names: list[str], extra: int) -> str:
    """Join segment names for prose: ``a``, ``a and b``, ``a, b and 2 more``."""
    if extra > 0:
        return tr("{names} and {n} more", names=", ".join(names), n=format_int(extra))
    if len(names) <= 1:
        return "".join(names)
    return tr("{head} and {last}", head=", ".join(names[:-1]), last=names[-1])


def _compose_statement(
    *,
    in_scope: int,
    reached: int,
    not_reached: int,
    not_attempted: int,
    not_measured: int,
    silent_segments: list[str],
    scattered: int,
    excluded: int = 0,
    unconfirmed: int = 0,
    legacy_pair: bool = False,
) -> str:
    """Render the client-facing sentence for one domain or the report-wide fold.

    ``legacy_pair`` reproduces the wording before a pair of computers read as
    "both", so a statement an earlier scan stored is recognised as ADscan's own.

    States what was and was not reached and what the client can do. Never the
    internal reason, never a verdict about the client's network. ``excluded``
    computers (the client's engagement scope) are outside every figure here and
    stated in one closing sentence, never as computers that did not answer.
    """
    # The figures cover only the computers left in scope when the engagement
    # scope set some aside, so they must not read as the whole directory.
    where = (
        gettext("in the directory and in scope")
        if excluded > 0 or unconfirmed > 0
        else gettext("in the directory")
    )
    body = _compose_reach_statement(
        in_scope=in_scope,
        reached=reached,
        not_reached=not_reached,
        not_attempted=not_attempted,
        not_measured=not_measured,
        silent_segments=silent_segments,
        scattered=scattered,
        where=where,
        legacy_pair=legacy_pair,
    )
    if not body:
        return body
    tails: list[str] = []
    if excluded == 1:
        tails.append(
            gettext(
                "One further enabled computer was excluded from the engagement scope at "
                "your request. It was not contacted and is not counted above."
            )
        )
    elif excluded > 1:
        tails.append(
            tr(
                "A further {n} enabled computers were excluded from the engagement "
                "scope at your request. They were not contacted and are not counted above.",
                n=format_int(excluded),
            )
        )
    if unconfirmed == 1:
        tails.append(
            gettext(
                "One further enabled computer could not be confirmed as within the "
                "engagement scope, so it was left alone and is not counted above."
            )
        )
    elif unconfirmed > 1:
        tails.append(
            tr(
                "A further {n} enabled computers could not be confirmed as "
                "within the engagement scope, so they were left alone and are not counted above.",
                n=format_int(unconfirmed),
            )
        )
    return join_sentences([body, *tails])


def _compose_reach_statement(
    *,
    in_scope: int,
    reached: int,
    not_reached: int,
    not_attempted: int,
    not_measured: int,
    silent_segments: list[str],
    scattered: int,
    where: str = "",
    legacy_pair: bool = False,
) -> str:
    """The reach sentence over the in-scope computers (see :func:`_compose_statement`).

    ``where`` names the population ("in the directory", or "in the directory and
    in scope" when the engagement scope set computers aside).
    """
    if in_scope <= 0:
        return ""
    where = where or gettext("in the directory")
    if not_measured >= in_scope:
        if in_scope == 1:
            return tr(
                "Network reachability was not measured in this assessment, so the one enabled "
                "computer {where} was not assessed over the network. {clause} Running the "
                "assessment with network discovery enabled will cover it.",
                where=where,
                clause=_directory_clause(in_scope),
            )
        return tr(
            "Network reachability was not measured in this assessment, so none of the {n} "
            "enabled computers {where} was assessed over the network. {clause} Running the "
            "assessment with network discovery enabled will cover them.",
            n=format_int(in_scope),
            where=where,
            clause=_directory_clause(in_scope),
        )
    gap = not_reached + not_attempted + not_measured
    if gap <= 0:
        if in_scope == 1:
            return tr(
                "The one enabled computer {where} answered over the network from where "
                "the assessment ran.",
                where=where,
            )
        if in_scope == 2 and not legacy_pair:
            # "All 2" reads as a template; a pair is "both".
            return tr(
                "Both enabled computers {where} answered over the network from where "
                "the assessment ran.",
                where=where,
            )
        return tr(
            "All {n} enabled computers {where} answered over the network from where "
            "the assessment ran.",
            n=format_int(in_scope),
            where=where,
        )

    single = gap == 1
    parts: list[str] = [
        trn(
            "{reached} of {n} enabled computer {where} answered over the network from where "
            "the assessment ran.",
            "{reached} of {n} enabled computers {where} answered over the network from where "
            "the assessment ran.",
            in_scope,
            reached=format_int(reached),
            n=format_int(in_scope),
            where=where,
        ),
        gettext(
            "The remaining computer was not assessed over the network, so its "
            "services, shares, sessions and local settings are not covered by this report."
        )
        if single
        else tr(
            "The remaining {n} were not assessed over the network, so their "
            "services, shares, sessions and local settings are not covered by this report.",
            n=format_int(gap),
        ),
    ]
    if silent_segments:
        count = len(silent_segments)
        if count == 1:
            parts.append(
                tr("No computer answered at all in the network segment {segment}.", segment=silent_segments[0])
            )
        else:
            named = silent_segments[:_SEGMENTS_NAMED_IN_STATEMENT]
            parts.append(
                tr(
                    "No computer answered at all in {n} network segments ({segments}).",
                    n=format_int(count),
                    segments=_join_names(named, count - len(named)),
                )
            )
    if scattered:
        if silent_segments:
            parts.append(
                gettext("One more did not answer in a segment where other computers did.")
                if scattered == 1
                else tr(
                    "A further {n} did not answer in segments where other computers did.",
                    n=format_int(scattered),
                )
            )
        elif scattered == gap:
            parts.append(
                gettext("It did not answer in a segment where other computers did.")
                if single
                else gettext("They did not answer in segments where other computers did.")
            )
        else:
            parts.append(
                tr(
                    "Of these, {n} did not answer in segments where other computers did.",
                    n=format_int(scattered),
                )
            )
    if not_attempted:
        parts.append(
            gettext(
                "No network address could be found in the directory's DNS for it, "
                "so there was nothing to test."
            )
            if single
            else tr(
                "No network address could be found in the directory's DNS for {n} of them, "
                "so there was nothing to test.",
                n=format_int(not_attempted),
            )
        )
    if not_measured:
        parts.append(
            gettext("Network reachability was not measured for it.")
            if single
            else tr("Network reachability was not measured for {n} of them.", n=format_int(not_measured))
        )
    if silent_segments:
        parts.append(
            gettext(
                "Giving the scanning host a network path to that segment, through an "
                "interface on the segment or a route and firewall rule, and re-running "
                "the assessment will cover it."
            )
            if len(silent_segments) == 1
            else gettext(
                "Giving the scanning host a network path to those segments, through an "
                "interface on the segment or a route and firewall rule, and re-running "
                "the assessment will cover them."
            )
        )
    elif single:
        parts.append(
            gettext(
                "Re-running the assessment while that computer is online, or from a "
                "network position that reaches it, will cover it."
            )
        )
    else:
        parts.append(
            gettext(
                "Re-running the assessment while those computers are online, or from "
                "a network position that reaches them, will cover them."
            )
        )
    parts.append(_directory_clause(gap))
    return join_sentences(parts)


def _clean_interface_rows(rows: Any) -> list[dict[str, Any]]:
    """Keep ``{name, address[, routed_asset_count]}`` rows with a name."""
    out: list[dict[str, Any]] = []
    for row in rows or ():
        if not isinstance(row, Mapping):
            continue
        name = str(row.get("name") or "").strip()
        if not name:
            continue
        clean: dict[str, Any] = {
            "name": name,
            "address": str(row.get("address") or "").strip(),
        }
        if "routed_asset_count" in row:
            try:
                clean["routed_asset_count"] = int(row.get("routed_asset_count") or 0)
            except (TypeError, ValueError):
                clean["routed_asset_count"] = 0
        out.append(clean)
    return out


def _clean_vantage(vantage: Any, report: Any) -> dict[str, Any]:
    """Merge the caller's vantage with the report's own pivot annotation.

    The block records HOW the assessment reached the network (``mode``, the
    client's own ``pivot_host``, how many adapters it was connected through),
    never the scanning host's interface names or addresses: the block reaches
    the client's report, the platform and the JSON exports, and those are the
    assessor's machine details, not the client's.
    """
    out: dict[str, Any] = {
        "mode": "direct",
        "pivot_host": "",
        "interface_count": 0,
        "known": False,
    }
    if isinstance(vantage, Mapping):
        for key in ("mode", "pivot_host"):
            value = str(vantage.get(key) or "").strip()
            if value:
                out[key] = value
        out["interface_count"] = len(_clean_interface_rows(vantage.get("interfaces")))
        out["known"] = bool(
            str(vantage.get("interface") or "").strip()
            or str(vantage.get("address") or "").strip()
            or out["interface_count"]
        )
    report_vantage = report.get("vantage") if isinstance(report, Mapping) else None
    if isinstance(report_vantage, Mapping):
        mode = str(report_vantage.get("mode") or "").strip()
        if mode:
            out["mode"] = mode
        pivot = str(report_vantage.get("pivot_host") or "").strip()
        if pivot:
            out["pivot_host"] = pivot
    return out


def _segment_rows(
    segment_hosts: Mapping[str, set[str]],
    segment_reached: Mapping[str, set[str]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for segment, hosts in segment_hosts.items():
        reached_hosts = segment_reached.get(segment, set())
        total = len(hosts)
        reached = len(reached_hosts)
        if reached == 0:
            state = SEGMENT_UNREACHED
        elif reached < total:
            state = SEGMENT_PARTIAL
        else:
            state = SEGMENT_REACHED
        rows.append(
            {
                "segment": segment,
                "computers": total,
                "reached": reached,
                "not_reached": total - reached,
                "state": state,
                "hostnames_preview": sorted(hosts - reached_hosts)[:_HOSTNAME_PREVIEW],
            }
        )
    return _sort_segment_rows(rows)


def _segment_sort_key(row: Mapping[str, Any]) -> tuple:
    segment = str(row.get("segment") or "")
    try:
        network = ipaddress.ip_network(segment, strict=False)
        address_key: tuple = (network.version, int(network.network_address))
    except ValueError:
        address_key = (9, 0)
    return (
        _SEGMENT_STATE_ORDER.get(str(row.get("state") or ""), 3),
        -int(row.get("not_reached") or 0),
        address_key,
        segment,
    )


def _sort_segment_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=_segment_sort_key)


def host_reach_states(reachability_report: Any) -> dict[str, str]:
    """``computer name -> "reached" | "not_reached"`` for the computers the
    reachability pass resolved and tried.

    The same rule the coverage block counts with (:func:`ip_entry_is_reached`
    over every address the report lists for the host), exposed per host so
    another block can say which computers answered without deriving it again.
    A computer the report does not list, or lists with no address, is absent:
    it was not measured.
    """
    report = reachability_report if isinstance(reachability_report, Mapping) else None
    if report is None:
        return {}
    states: dict[str, str] = {}
    for host in report.get("hosts") or ():
        if not isinstance(host, Mapping):
            continue
        name = _normalize_host(host.get("hostname"))
        ips = [ip for ip in host.get("ips") or () if isinstance(ip, Mapping) and ip.get("ip")]
        if not name or not ips:
            continue
        if any(ip_entry_is_reached(ip) for ip in ips) or states.get(name) == "reached":
            states[name] = "reached"
        else:
            states[name] = "not_reached"
    return states


def build_host_reach_coverage(
    *,
    enabled_computers: Iterable[Any],
    reachability_report: Any,
    vantage: Any = None,
    idle_interfaces: Any = None,
    excluded_interfaces: Any = None,
    excluded_hosts: Iterable[Any] = (),
    unconfirmed_hosts: Iterable[Any] = (),
) -> dict[str, Any]:
    """Build the ``host_reach_coverage`` block for one domain.

    ``excluded_hosts`` are names (DNS name, short name, account name) of the
    computers the client excluded from the engagement scope
    (``engagement_scope.excluded_host_aliases``). They leave every figure here,
    because ADscan never contacted them on purpose, and are counted in
    ``computers_excluded_by_scope`` instead of reading as computers that did not
    answer. ``unconfirmed_hosts`` are the computers the engine could not confirm
    as within the scope and left alone; they leave the figures the same way and
    are counted in ``computers_unconfirmed_scope``.

    Args:
        enabled_computers: The enabled computer objects in scope (the engine's
            ``enabled_computers.txt``). Empty falls back to the hosts the
            reachability report lists.
        reachability_report: The parsed ``network_reachability_report.json``
            payload, or ``None`` when no reachability pass ran for the domain
            (every in-scope computer is then ``not_measured``).
        vantage: Where the assessment ran from: ``interface`` / ``address``
            (and optionally ``mode`` / ``pivot_host`` and per-interface
            ``interfaces`` rows). A pivot annotation in the report itself is
            folded in.
        idle_interfaces: ``{name, address}`` rows for the network interfaces a
            target could call back to but that no in-scope AD host was reached
            through: a configured adapter on a segment the assessment did not
            cover. Declared, so an unused adapter never reads as covered.
        excluded_interfaces: ``{name, address}`` rows for the interfaces AD
            traffic used but that automatic poisoning and callback selection left
            out: their assets are reached only through a gateway on a virtual
            interface, so a callback may not arrive. Counted as
            ``excluded_interface_count`` (only when non-zero, so a block without
            one is unchanged); the operator output names each one.

    Returns:
        The block to hand to ``record_host_reach_coverage``. Always carries
        ``statement``.
    """
    report = reachability_report if isinstance(reachability_report, Mapping) else None
    host_ips: dict[str, list[Mapping[str, Any]]] = {}
    if report is not None:
        for host in report.get("hosts") or ():
            if not isinstance(host, Mapping):
                continue
            name = _normalize_host(host.get("hostname"))
            if not name:
                continue
            ips = [
                ip
                for ip in host.get("ips") or ()
                if isinstance(ip, Mapping) and ip.get("ip")
            ]
            host_ips.setdefault(name, []).extend(ips)

    scope: list[str] = []
    seen: set[str] = set()
    for value in enabled_computers or ():
        name = _normalize_host(value)
        if name and name not in seen:
            seen.add(name)
            scope.append(name)
    if not scope:
        scope = sorted(host_ips)
    excluded_names = {_normalize_host(h) for h in excluded_hosts or () if _normalize_host(h)}
    unconfirmed_names = {
        _normalize_host(h) for h in unconfirmed_hosts or () if _normalize_host(h)
    }
    excluded_count = 0
    unconfirmed_count = 0
    if excluded_names or unconfirmed_names:
        kept: list[str] = []
        for name in scope:
            forms = {name, name.split(".", 1)[0]}
            if forms & excluded_names:
                excluded_count += 1
            elif forms & unconfirmed_names:
                unconfirmed_count += 1
            else:
                kept.append(name)
        scope = kept

    reached_hosts: set[str] = set()
    unreached_hosts: set[str] = set()
    not_attempted = 0
    not_measured = 0
    segment_hosts: dict[str, set[str]] = {}
    segment_reached: dict[str, set[str]] = {}

    for name in scope:
        if report is None:
            not_measured += 1
            continue
        ips = host_ips.get(name) or []
        if not ips:
            not_attempted += 1
            continue
        answered = False
        for entry in ips:
            segment = str(
                entry.get("prefix_hint") or ""
            ).strip() or segment_for_address(entry.get("ip"))
            hit = ip_entry_is_reached(entry)
            answered = answered or hit
            if not segment:
                continue
            segment_hosts.setdefault(segment, set()).add(name)
            if hit:
                segment_reached.setdefault(segment, set()).add(name)
        (reached_hosts if answered else unreached_hosts).add(name)

    segments = _segment_rows(segment_hosts, segment_reached)
    silent = [row["segment"] for row in segments if row["state"] == SEGMENT_UNREACHED]
    silent_set = set(silent)
    scattered = sum(
        1
        for name in unreached_hosts
        if not any(name in segment_hosts.get(seg, set()) for seg in silent_set)
    )
    in_scope = len(scope)
    gap = len(unreached_hosts) + not_attempted + not_measured
    block: dict[str, Any] = {
        "measured": report is not None,
        "complete": gap == 0,
        "computers_in_scope": in_scope,
        "computers_reached": len(reached_hosts),
        "computers_not_reached": len(unreached_hosts),
        "computers_not_attempted": not_attempted,
        "computers_not_measured": not_measured,
        "unreached_segments": len(silent),
        "scattered_not_reached": scattered,
        "segments": segments,
        "vantage": _clean_vantage(vantage, report),
        "idle_interface_count": len(_clean_interface_rows(idle_interfaces)),
        "statement": _compose_statement(
            in_scope=in_scope,
            reached=len(reached_hosts),
            not_reached=len(unreached_hosts),
            not_attempted=not_attempted,
            not_measured=not_measured,
            silent_segments=silent,
            scattered=scattered,
            excluded=excluded_count,
            unconfirmed=unconfirmed_count,
        ),
    }
    excluded_iface_count = len(_clean_interface_rows(excluded_interfaces))
    if excluded_iface_count:
        block["excluded_interface_count"] = excluded_iface_count
    # Absent without an asset scope, so the block of a scan with none is
    # byte-identical to before.
    if excluded_count:
        block["computers_excluded_by_scope"] = excluded_count
    if unconfirmed_count:
        block["computers_unconfirmed_scope"] = unconfirmed_count
    return block


def _vantage_label(vantage: Any) -> str:
    """Client-facing sentence on where the assessment ran from, with no host detail.

    Names neither an interface nor an address of the scanning host: those are
    the assessor's machine, not something the client acts on. What the client
    needs (which segments were and were not reached) is in the segment rows and
    the coverage statement. Reads both the current block (``interface_count``,
    ``known``) and one persisted before it (raw ``interface`` / ``address`` /
    ``interfaces`` keys), counting them without ever printing them.
    """
    if not isinstance(vantage, Mapping):
        return ""
    pivot = str(vantage.get("pivot_host") or "").strip()
    pivoted = str(vantage.get("mode") or "").strip() == "pivot_assisted" and pivot
    count = _int(vantage, "interface_count") or len(
        _clean_interface_rows(vantage.get("interfaces"))
    )
    known = bool(
        vantage.get("known")
        or count
        or str(vantage.get("interface") or "").strip()
        or str(vantage.get("address") or "").strip()
    )
    if not known and not pivoted:
        return ""
    if count >= 2:
        if pivoted:
            return tr(
                "Assessed from a host connected to several network segments, "
                "with additional reach through a pivot on {pivot}.",
                pivot=pivot,
            )
        return gettext("Assessed from a host connected to several network segments.")
    if pivoted:
        return tr(
            "Assessed from a single network position inside the engagement network, "
            "with additional reach through a pivot on {pivot}.",
            pivot=pivot,
        )
    return gettext("Assessed from a single network position inside the engagement network.")


def _idle_interfaces_label(count: int) -> str:
    """Client-facing sentence on connected segments no in-scope computer was reached through.

    ``count`` is the number of such segments; nothing about them is named.
    """
    n = max(0, int(count or 0))
    if n <= 0:
        return ""
    if n == 1:
        return gettext(
            "One network segment the scanning host was connected to had no in-scope "
            "computer reached through it, so no computer on that segment was assessed."
        )
    return tr(
        "{n} network segments the scanning host was connected to had no in-scope "
        "computer reached through them, so no computer on those segments was assessed.",
        n=n,
    )


def _excluded_interfaces_label(count: int) -> str:
    """Client-facing sentence on interfaces left out of automatic callback selection.

    Names nothing about the scanning host, like :func:`_idle_interfaces_label`.
    """
    n = max(0, int(count or 0))
    if n <= 0:
        return ""
    if n == 1:
        return gettext(
            "One network interface reached in-scope computers only through a gateway "
            "and was left out of automatic credential capture, because a computer on "
            "that network may not be able to connect back to it."
        )
    return tr(
        "{n} network interfaces reached in-scope computers only through a gateway "
        "and were left out of automatic credential capture, because a computer on "
        "those networks may not be able to connect back to them.",
        n=n,
    )


def _idle_count(block: Mapping[str, Any]) -> int:
    """Idle adapters a block records: the count, or a legacy block's rows."""
    if "idle_interface_count" in block:
        return _int(block, "idle_interface_count")
    return len(_clean_interface_rows(block.get("idle_interfaces")))


def _int(mapping: Mapping[str, Any], key: str) -> int:
    try:
        return max(0, int(mapping.get(key) or 0))
    except (TypeError, ValueError):
        return 0


def _empty_view() -> dict[str, Any]:
    return {
        "present": False,
        "has_gap": False,
        "statement": "",
        "scope_statement": "",
        "computers_in_scope": 0,
        "computers_reached": 0,
        "computers_not_reached": 0,
        "computers_not_attempted": 0,
        "computers_not_measured": 0,
        "unreached_segments": 0,
        "segments": [],
        "segments_omitted": 0,
        "vantage_label": "",
        "idle_interfaces_label": "",
        "excluded_interfaces_label": "",
    }


def _statement_in_report_language(
    coverage: Mapping[str, Any], *, legacy_pair: bool = False
) -> str:
    """Re-word a recorded reach statement from the block's own counts.

    The recorded ``statement`` is the English the scan wrote and an English
    render keeps it. Another language words the same counts, segments and
    scope exclusions again (the derivation the writer used).
    """
    rows = _sort_segment_rows([dict(r) for r in coverage.get("segments") or () if isinstance(r, Mapping)])
    silent = [str(r.get("segment") or "") for r in rows if r.get("state") == SEGMENT_UNREACHED]
    return _compose_statement(
        in_scope=_int(coverage, "computers_in_scope"),
        reached=_int(coverage, "computers_reached"),
        not_reached=_int(coverage, "computers_not_reached"),
        not_attempted=_int(coverage, "computers_not_attempted"),
        not_measured=_int(coverage, "computers_not_measured"),
        silent_segments=[s for s in silent if s],
        scattered=_int(coverage, "scattered_not_reached"),
        excluded=_int(coverage, "computers_excluded_by_scope"),
        unconfirmed=_int(coverage, "computers_unconfirmed_scope"),
        legacy_pair=legacy_pair,
    )


def host_reach_coverage_view(coverage: Any) -> dict[str, Any]:
    """Return the render-ready view of a persisted ``host_reach_coverage`` block.

    The one shape the PRO report, the LITE report and the web platform read, so
    a reach gap is worded identically wherever a client meets it.

    Returns a mapping with ``present`` (a block was recorded), ``has_gap``
    (surface the declaration), ``statement`` (empty when complete),
    ``scope_statement`` (the recorded sentence whether or not there is a gap,
    for a scope note that also affirms full reach), the per
    computer counts, ``segments`` (the rows with at least one computer that did
    not answer, worst first, capped at :data:`MAX_SEGMENT_ROWS`, each with a
    ``state_label``), ``segments_omitted`` and ``vantage_label``.

    An absent or unreadable block yields ``present=False``/``has_gap=False``: a
    scan predating this record renders exactly as it did before.
    """
    if not isinstance(coverage, Mapping):
        return _empty_view()
    complete = bool(coverage.get("complete", True))
    in_scope = _int(coverage, "computers_in_scope")
    statement = str(coverage.get("statement") or "").strip()
    if statement and active_report_language() != SOURCE_LANGUAGE:
        statement = _statement_in_report_language(coverage) or statement
    elif statement and in_scope == 2:
        # A scan before a pair read as "both" stored "All 2 enabled computers";
        # that sentence is ADscan's own, so it is worded again from the counts.
        if statement == _statement_in_report_language(coverage, legacy_pair=True):
            statement = _statement_in_report_language(coverage) or statement
    rows: list[dict[str, Any]] = []
    for row in coverage.get("segments") or ():
        if not isinstance(row, Mapping):
            continue
        if _int(row, "not_reached") <= 0:
            continue
        state = str(row.get("state") or "")
        rows.append(
            {
                "segment": str(row.get("segment") or ""),
                "computers": _int(row, "computers"),
                "reached": _int(row, "reached"),
                "not_reached": _int(row, "not_reached"),
                "state": state,
                "state_label": gettext(_SEGMENT_STATE_LABELS[state]) if state in _SEGMENT_STATE_LABELS else "",
                "hostnames_preview": [
                    str(h) for h in row.get("hostnames_preview") or () if str(h).strip()
                ],
            }
        )
    rows = _sort_segment_rows(rows)
    has_gap = bool(not complete and statement and in_scope > 0)
    return {
        "present": True,
        "has_gap": has_gap,
        "statement": statement if has_gap else "",
        "scope_statement": statement if in_scope > 0 else "",
        "computers_in_scope": in_scope,
        "computers_reached": _int(coverage, "computers_reached"),
        "computers_not_reached": _int(coverage, "computers_not_reached"),
        "computers_not_attempted": _int(coverage, "computers_not_attempted"),
        "computers_not_measured": _int(coverage, "computers_not_measured"),
        "computers_excluded_by_scope": _int(coverage, "computers_excluded_by_scope"),
        "computers_unconfirmed_scope": _int(coverage, "computers_unconfirmed_scope"),
        "unreached_segments": _int(coverage, "unreached_segments"),
        "segments": rows[:MAX_SEGMENT_ROWS],
        "segments_omitted": max(0, len(rows) - MAX_SEGMENT_ROWS),
        "vantage_label": _vantage_label(coverage.get("vantage")),
        "idle_interfaces_label": _idle_interfaces_label(
            _idle_count(coverage)
        ),
        "excluded_interfaces_label": _excluded_interfaces_label(
            _int(coverage, "excluded_interface_count")
        ),
    }


def merge_host_reach_coverage(domain_entries: Any) -> dict[str, Any]:
    """Fold every domain's recorded block into one report-wide view.

    Counts are summed, segments shared by several domains are summed into one
    row, and a gap in any domain is a gap for the whole report. A single
    recorded block keeps its RECORDED statement (a later wording change cannot
    rewrite what a delivered report said); several are re-derived from the
    summed counts. Non-mapping entries and entries without a block are skipped;
    nothing recorded anywhere yields the pre-existing render.
    """
    blocks: list[Mapping[str, Any]] = []
    for entry in domain_entries or ():
        if not isinstance(entry, Mapping):
            continue
        block = entry.get(HOST_REACH_COVERAGE_KEY)
        if isinstance(block, Mapping):
            blocks.append(block)
    if not blocks:
        return _empty_view()
    if len(blocks) == 1:
        return host_reach_coverage_view(blocks[0])

    totals = {
        key: sum(_int(block, key) for block in blocks)
        for key in (
            "computers_in_scope",
            "computers_reached",
            "computers_not_reached",
            "computers_not_attempted",
            "computers_not_measured",
            "scattered_not_reached",
            "computers_excluded_by_scope",
            "computers_unconfirmed_scope",
        )
    }
    merged_segments: dict[str, dict[str, Any]] = {}
    for block in blocks:
        for row in block.get("segments") or ():
            if not isinstance(row, Mapping):
                continue
            segment = str(row.get("segment") or "")
            if not segment:
                continue
            slot = merged_segments.setdefault(
                segment,
                {
                    "segment": segment,
                    "computers": 0,
                    "reached": 0,
                    "not_reached": 0,
                    "hostnames_preview": [],
                },
            )
            slot["computers"] += _int(row, "computers")
            slot["reached"] += _int(row, "reached")
            slot["not_reached"] += _int(row, "not_reached")
            for host in row.get("hostnames_preview") or ():
                if (
                    host not in slot["hostnames_preview"]
                    and len(slot["hostnames_preview"]) < _HOSTNAME_PREVIEW
                ):
                    slot["hostnames_preview"].append(host)
    rows: list[dict[str, Any]] = []
    for slot in merged_segments.values():
        if slot["reached"] == 0:
            slot["state"] = SEGMENT_UNREACHED
        elif slot["not_reached"] > 0:
            slot["state"] = SEGMENT_PARTIAL
        else:
            slot["state"] = SEGMENT_REACHED
        rows.append(slot)
    rows = _sort_segment_rows(rows)
    silent = [row["segment"] for row in rows if row["state"] == SEGMENT_UNREACHED]

    vantages: list[str] = []
    for block in blocks:
        label = _vantage_label(block.get("vantage"))
        if label and label not in vantages:
            vantages.append(label)
    gap = (
        totals["computers_not_reached"]
        + totals["computers_not_attempted"]
        + totals["computers_not_measured"]
    )
    merged = {
        **totals,
        "measured": all(bool(block.get("measured", True)) for block in blocks),
        "complete": gap == 0,
        "unreached_segments": len(silent),
        "segments": rows,
        "vantage": None,
        # Idle adapters are a property of the scanning host, not of one domain,
        # so every domain block carries the same count: the largest wins.
        "idle_interface_count": max(_idle_count(block) for block in blocks),
        "excluded_interface_count": max(
            _int(block, "excluded_interface_count") for block in blocks
        ),
        "statement": _compose_statement(
            in_scope=totals["computers_in_scope"],
            reached=totals["computers_reached"],
            not_reached=totals["computers_not_reached"],
            not_attempted=totals["computers_not_attempted"],
            not_measured=totals["computers_not_measured"],
            silent_segments=silent,
            scattered=totals["scattered_not_reached"],
            excluded=totals["computers_excluded_by_scope"],
            unconfirmed=totals["computers_unconfirmed_scope"],
        ),
    }
    view = host_reach_coverage_view(merged)
    view["vantage_label"] = join_sentences(vantages)
    return view


__all__ = [
    "HOST_REACH_COVERAGE_KEY",
    "MAX_SEGMENT_ROWS",
    "SEGMENT_PARTIAL",
    "SEGMENT_REACHED",
    "SEGMENT_UNREACHED",
    "build_host_reach_coverage",
    "host_reach_coverage_view",
    "ip_entry_is_reached",
    "merge_host_reach_coverage",
    "segment_for_address",
]
