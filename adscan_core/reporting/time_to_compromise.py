"""Time to compromise: the single most valuable fact an engagement produces.

An engagement that starts from nothing but an IP address and ends holding the
domain has one figure a board member repeats verbatim, and it is not a finding
count: it is how long it took. The scan already measures it and already persists
it (``<workspace>/scan_summary.json`` carries ``time_to_compromise_minutes``,
written by the scan-outcome seam off a monotonic clock), and until this module
existed no deliverable stated it. The free report and the paid kit both now read
the figure from here, so the two tiers cannot quote a different number or word it
differently, per ``CLAUDE.md`` § "Dual-tier reporting" (the derivation of a shared
headline figure belongs in the shared layer, never formatted twice).

The copy is the deliverable, not the decimal. ``1.55`` is a developer artifact;
"ADscan held full control of cicada.htb in 1 minute 33 seconds" is a sentence a
CISO forwards unedited. So this module owns the prose as well as the arithmetic.

Three honesty rules decide whether the figure renders at all, and they are the
reason this is a resolver rather than a formatter:

* **Only a run that reached compromise states a time to compromise.** A scan
  that did not is not a fast scan and not a slow one: there is no such duration.
  The resolver returns ``None`` and every surface OMITS the card. It never
  renders a zero, a dash or an empty slot, which would read as "compromised in
  no time at all" to the one reader who matters.
* **The clock measures what it measures.** It is the elapsed time from the start
  of this scan to proven domain compromise, from the network position the
  engagement ran from. It is not a claim about how fast any attacker would be,
  and the qualifier says exactly that in one sentence rather than a paragraph of
  hedging.
* **The zero-credential framing is asserted only when it was proven, and only
  for the route it was proven on.** "Starting with no credentials" is what makes
  the number land, and it is also a factual claim about the entry point. A run
  can prove two starting positions (the supplied account, and the network
  alone), each with its own clock, stamped per position in
  ``time_to_compromise_by_start`` (scan_summary 1.4). Each figure is worded for
  its own position and never borrows the other's time: a 15.1.0 cover paired
  "no credentials" with the supplied account's time because the unauthenticated
  signal and the scan's single figure came from two different routes. The
  network figure leads when there is one. A record without the per-position
  block makes no claim about the starting position.

The SECOND figure this module owns answers a different question and therefore
gets a different slot. ``duration_minutes`` is how long the whole assessment
ran, and what a CISO needs it for is capacity planning: whether recurring
validation fits inside a change window. So it lives in the scope-and-method part
of each deliverable, not on the cover, it renders even when nothing was
compromised (a clean run still costs the same window), and its label says
"assessment duration" where the other says "time to domain compromise" so no
reader can take one for the other. The two are never placed in the same slot
competing: a cover that offered both would make the reader choose which number
the document is about.

``time_to_first_cred_minutes`` is persisted beside both and is deliberately NOT
rendered. It is a weaker version of the compromise story, and two durations
competing for one slot is worse than one that lands.

Pure logic plus one small JSON read: no console, no network, no
``adscan_internal`` import. Safe to import from ``adscan_core``, the LITE
runtime, the PRO report renderer and the web backend alike.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, tr, trn

#: The persisted record the figure is read from, written at every scan-completion
#: seam by ``adscan_internal.services.scan_outcome_telemetry.write_scan_summary``.
SCAN_SUMMARY_FILENAME = "scan_summary.json"

#: The compromise-status token that means full domain control. Mirrors
#: ``SESSION_COMPROMISE_STATUS_DOMAIN`` as a stable protocol string so this module
#: stays free of any engine import.
COMPROMISE_STATUS_DOMAIN = "domain"

#: The card's key line. Identical on both tiers, so a reader who meets the free
#: report first and the paid kit later sees one label for one number.
CARD_LABEL = gettext_noop("Time to domain compromise")

#: The qualifier of a figure measured from the network position the scan ran
#: on (an unauthenticated scan's single figure). States the measurement's
#: boundary without hedging the result, and without implying a prediction about
#: other attackers.
QUALIFIER = gettext_noop(
    "Measured from the start of this scan to proven domain compromise, on the "
    "network position this engagement ran from."
)
#: The qualifier of a figure that does not measure a network position: the
#: supplied-account figure (its card already names the account), and a record
#: written before the per-position block, which cannot say which position its
#: one time belongs to. Naming "the network position" there was false on a
#: cover whose other card IS the network-position route (gate 15.1.0).
QUALIFIER_SCAN = gettext_noop(
    "Measured from the start of this scan to proven domain compromise."
)

#: Sub-line under the figure when the entry point was proven credential-free.
CARD_SUB_UNAUTHENTICATED = gettext_noop("From scan start, holding no credentials")
#: Sub-line otherwise.
CARD_SUB_DEFAULT = gettext_noop("From the start of this scan")

#: Per-starting-position wording (scan_summary 1.4). Drafted by the writer and
#: judged; the network sentence names how the route was reached because that
#: is what made the time possible, and says "in this assessment" because the
#: route depends on someone signing in while ADscan listens.
HEADLINE_NETWORK_POISONING = gettext_noop(
    "With no account, ADscan answered network broadcast name lookups in this "
    "assessment, captured administrator authentication, recovered the password, "
    "and held full control of {target} in {duration}."
)
HEADLINE_SUPPLIED_ACCOUNT = gettext_noop(
    "From the domain account you provided, ADscan held full control of {target} in {duration}."
)
CARD_SUB_NETWORK = gettext_noop("From the network, with no account")
CARD_SUB_SUPPLIED_ACCOUNT = gettext_noop("From the domain account you provided")
QUALIFIER_NETWORK = gettext_noop(
    "Timing ran from when ADscan began listening on the network to proven domain "
    "compromise in this assessment. This route depended on someone signing in "
    "while ADscan was listening, so the time varies by network and day."
)

#: Starting positions of ``time_to_compromise_by_start`` (scan_summary 1.4),
#: in the order the figures are stated: the network route leads, because
#: holding the domain with no account is the larger result.
START_NETWORK_POSITION = "network_position"
START_SUPPLIED_ACCOUNT = "supplied_account"
BY_START_KEY = "time_to_compromise_by_start"
SCAN_ENTRY_KEY = "scan_entry"
SCAN_ENTRY_UNAUTHENTICATED = "unauthenticated"
VIA_BROADCAST_POISONING = "broadcast_poisoning"

#: The whole assessment's elapsed-time label. Deliberately unlike
#: :data:`CARD_LABEL`: the two figures sit in different parts of the deliverable
#: and the LABELS, not the position, are what keep a reader from reading one as
#: the other.
ASSESSMENT_DURATION_LABEL = gettext_noop("Assessment duration")

#: Sub-line under the assessment duration. Says which interval was measured,
#: without implying anything about what the assessment reached.
ASSESSMENT_DURATION_SUB = gettext_noop("Elapsed time, start to finish")


def _hours(count: int) -> str:
    return trn("{n} hour", "{n} hours", count)


def _minutes(count: int) -> str:
    return trn("{n} minute", "{n} minutes", count)


def _seconds(count: int) -> str:
    return trn("{n} second", "{n} seconds", count)


def format_duration_prose(seconds: int) -> str:
    """Render a duration the way a person says it out loud.

    Minutes and seconds, spelled out, because this string lands inside a sentence
    a board member reads: "1 minute 33 seconds", "45 seconds", "2 minutes". A
    zero component is dropped rather than printed, and anything past an hour
    drops the seconds, which stop carrying meaning at that scale.

    Args:
        seconds: Whole seconds, at least 1.

    Returns:
        The spoken form. Empty string for a non-positive input, which the
        resolver never produces (it refuses the figure instead).
    """

    total = int(seconds)
    if total <= 0:
        return ""
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        parts = [_hours(hours)]
        if minutes:
            parts.append(_minutes(minutes))
        return " ".join(parts)
    parts = []
    if minutes:
        parts.append(_minutes(minutes))
    if secs or not parts:
        parts.append(_seconds(secs))
    return " ".join(parts)


def format_duration_compact(seconds: int) -> str:
    """Render the same duration for a KPI numeral: ``1m 33s``, ``45s``, ``1h 02m``."""

    total = int(seconds)
    if total <= 0:
        return ""
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


@dataclass(frozen=True)
class TimeToCompromise:
    """The resolved figure and every string a surface needs to render it.

    Every consumer reads the prose from here rather than composing its own, so
    the free report, the paid report and the web cannot word the same measurement
    three ways. A surface that only has room for a numeral uses
    :attr:`card_value` with :attr:`card_label`; one with room for a sentence uses
    :attr:`headline`, and the sentence is self-contained.
    """

    #: Whole seconds from scan start to proven domain compromise.
    seconds: int
    #: The persisted figure in minutes, carried through unrounded for telemetry
    #: and tests. Never rendered: a decimal of minutes is not how anyone speaks.
    minutes: float
    #: The domain the engagement took control of, as the scan recorded it. Empty
    #: when the record carries no domain, and the prose then says "the domain".
    domain_label: str
    #: True when the engine PROVED a route to full domain compromise whose entry
    #: needed no credential. Gates the zero-credential clause in the prose.
    unauthenticated_start: bool
    #: "1 minute 33 seconds".
    duration_text: str
    #: "1m 33s" — for a KPI numeral.
    card_value: str
    #: The card's key line.
    card_label: str = CARD_LABEL
    #: The card's sub-line, which carries the starting position.
    card_sub: str = CARD_SUB_DEFAULT
    #: The full sentence, self-contained and forwardable.
    headline: str = ""
    #: :attr:`headline` split around :attr:`duration_text`, so a surface can set
    #: the duration in its own emphasis without authoring the sentence or running
    #: a string replace over rendered markup. Concatenating the three parts with
    #: the duration between them reproduces :attr:`headline` exactly.
    headline_before: str = ""
    headline_after: str = ""
    #: The measurement's boundary, in one sentence.
    qualifier: str = QUALIFIER_SCAN
    #: The starting position this figure measures (``network_position``,
    #: ``supplied_account``), or empty for a record that does not say.
    start: str = ""


def _positive_minutes(value: Any) -> Optional[float]:
    """Return the value as positive finite minutes, or ``None`` if it is not one.

    ``bool`` is rejected explicitly: it is an ``int`` subclass, and ``True``
    arriving here would render as a one-minute compromise.
    """

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    minutes = float(value)
    if not math.isfinite(minutes) or minutes <= 0:
        return None
    return minutes


def _domain_compromise_proven(summary: Mapping[str, Any]) -> bool:
    """True when the record attests full domain control, by either of its markers."""

    if bool(summary.get("domain_compromised")):
        return True
    status = str(summary.get("compromise_status") or "").strip().lower()
    return status == COMPROMISE_STATUS_DOMAIN


def _figure(
    *,
    minutes: float,
    label: str,
    headline_message: str,
    card_sub: str,
    qualifier: str,
    unauthenticated_start: bool,
    start: str,
) -> Optional[TimeToCompromise]:
    seconds = int(round(minutes * 60))
    if seconds < 1:
        # A sub-second compromise is a measurement artifact, not a result worth
        # printing: "0 seconds" reads as a broken number rather than a fast one.
        return None
    duration_text = format_duration_prose(seconds)
    target = label.strip() or gettext("the domain")
    headline = tr(headline_message, target=target, duration=duration_text)
    # Split on the LAST occurrence: the duration is the sentence's closing clause,
    # and a domain whose name happened to contain the duration text would
    # otherwise move the emphasis onto the wrong token.
    before, _, after = headline.rpartition(duration_text)
    return TimeToCompromise(
        seconds=seconds,
        minutes=minutes,
        domain_label=label,
        unauthenticated_start=unauthenticated_start,
        duration_text=duration_text,
        card_value=format_duration_compact(seconds),
        card_label=gettext(CARD_LABEL),
        card_sub=gettext(card_sub),
        headline=headline,
        headline_before=before,
        headline_after=after,
        qualifier=gettext(qualifier),
        start=start,
    )


_HEADLINE_UNAUTHENTICATED = gettext_noop(
    "Starting with no credentials and only the IP of your domain "
    "controller, ADscan held full control of {target} in {duration}."
)
_HEADLINE_NEUTRAL = gettext_noop("ADscan held full control of {target} in {duration}.")


def _by_start_minutes(by_start: Mapping[str, Any], start: str) -> tuple[Optional[float], str]:
    entry = by_start.get(start)
    if not isinstance(entry, Mapping):
        return None, ""
    return _positive_minutes(entry.get("minutes")), str(entry.get("via") or "").strip()


def time_to_compromise_figures(
    summary: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> list[TimeToCompromise]:
    """Every time-to-compromise figure this record supports, the network route first.

    Pure, never raises. A record stamped with ``time_to_compromise_by_start``
    (scan_summary 1.4) yields one figure per proven starting position, each
    worded for its own position:

    * ``network_position`` with ``via: broadcast_poisoning``: the poisoning
      sentence, measured from the listener (an authenticated scan that also
      proved the no-account route);
    * ``network_position`` without it (an unauthenticated scan): the
      zero-credential sentence when ``unauthenticated_start`` proves it, else
      the neutral one;
    * ``supplied_account``: the supplied-account sentence.

    A record without the block (written before 1.4, or a run with no scan
    entry) yields the single legacy figure, which claims no starting position
    unless the record says the scan started unauthenticated.

    Args:
        summary: The parsed ``scan_summary.json`` mapping.
        unauthenticated_start: Whether the engine PROVED a no-credential route to
            full domain compromise (:mod:`~adscan_core.reporting.unauthenticated_reach`).
            It never makes a supplied-account figure read as credential-free.
        domain_label: Overrides the record's own ``domain``.

    Returns:
        The figures, or an empty list when compromise is unproven or no duration
        is usable. Empty means OMIT the card. Never substitute a zero.
    """

    if not isinstance(summary, Mapping) or not _domain_compromise_proven(summary):
        return []
    label = str(domain_label or summary.get("domain") or "").strip()
    unauth = bool(unauthenticated_start)
    scan_started_unauthenticated = (
        str(summary.get(SCAN_ENTRY_KEY) or "").strip().lower() == SCAN_ENTRY_UNAUTHENTICATED
    )
    by_start = summary.get(BY_START_KEY)
    figures: list[Optional[TimeToCompromise]] = []
    if isinstance(by_start, Mapping) and by_start:
        net_minutes, via = _by_start_minutes(by_start, START_NETWORK_POSITION)
        if net_minutes is not None:
            if via == VIA_BROADCAST_POISONING:
                figures.append(
                    _figure(
                        minutes=net_minutes,
                        label=label,
                        headline_message=HEADLINE_NETWORK_POISONING,
                        card_sub=CARD_SUB_NETWORK,
                        qualifier=QUALIFIER_NETWORK,
                        unauthenticated_start=True,
                        start=START_NETWORK_POSITION,
                    )
                )
            else:
                proven = unauth and scan_started_unauthenticated
                figures.append(
                    _figure(
                        minutes=net_minutes,
                        label=label,
                        headline_message=_HEADLINE_UNAUTHENTICATED if proven else _HEADLINE_NEUTRAL,
                        card_sub=CARD_SUB_UNAUTHENTICATED if proven else CARD_SUB_DEFAULT,
                        qualifier=QUALIFIER,
                        unauthenticated_start=proven,
                        start=START_NETWORK_POSITION,
                    )
                )
        acct_minutes, _via = _by_start_minutes(by_start, START_SUPPLIED_ACCOUNT)
        if acct_minutes is not None:
            figures.append(
                _figure(
                    minutes=acct_minutes,
                    label=label,
                    headline_message=HEADLINE_SUPPLIED_ACCOUNT,
                    card_sub=CARD_SUB_SUPPLIED_ACCOUNT,
                    qualifier=QUALIFIER_SCAN,
                    unauthenticated_start=False,
                    start=START_SUPPLIED_ACCOUNT,
                )
            )
    else:
        minutes = _positive_minutes(summary.get("time_to_compromise_minutes"))
        if minutes is not None:
            proven = unauth and scan_started_unauthenticated
            figures.append(
                _figure(
                    minutes=minutes,
                    label=label,
                    headline_message=_HEADLINE_UNAUTHENTICATED if proven else _HEADLINE_NEUTRAL,
                    card_sub=CARD_SUB_UNAUTHENTICATED if proven else CARD_SUB_DEFAULT,
                    qualifier=QUALIFIER_SCAN,
                    unauthenticated_start=proven,
                    start="",
                )
            )
    return [f for f in figures if f is not None]


def time_to_compromise_from_summary(
    summary: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> Optional[TimeToCompromise]:
    """The LEAD figure (:func:`time_to_compromise_figures`), or ``None``.

    Kept for a surface with room for one figure. ``None`` means OMIT the card.
    Never substitute a zero.
    """

    figures = time_to_compromise_figures(
        summary, unauthenticated_start=unauthenticated_start, domain_label=domain_label
    )
    return figures[0] if figures else None


def load_scan_summary(workspace_dir: Any) -> Optional[dict[str, Any]]:
    """Read ``<workspace_dir>/scan_summary.json``. Best-effort; ``None`` when absent.

    The one I/O half of this module, kept separate so the resolver above stays
    pure and both tiers' pure model builders can take the loaded record as an
    argument.
    """

    root = str(workspace_dir or "").strip()
    if not root:
        return None
    path = os.path.join(root, SCAN_SUMMARY_FILENAME)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def load_time_to_compromise(
    workspace_dir: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> Optional[TimeToCompromise]:
    """Convenience: load the record and resolve the figure in one call."""

    return time_to_compromise_from_summary(
        load_scan_summary(workspace_dir),
        unauthenticated_start=unauthenticated_start,
        domain_label=domain_label,
    )


def load_time_to_compromise_figures(
    workspace_dir: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> list[TimeToCompromise]:
    """Convenience: load the record and resolve every figure in one call."""

    return time_to_compromise_figures(
        load_scan_summary(workspace_dir),
        unauthenticated_start=unauthenticated_start,
        domain_label=domain_label,
    )


@dataclass(frozen=True)
class AssessmentDuration:
    """How long the whole assessment ran, and the strings a surface renders it with.

    A separate type from :class:`TimeToCompromise` on purpose. They answer
    different questions ("what does it cost to assess me" against "how fast do we
    fall"), they render in different parts of the document, and one of them gates
    on proven compromise while the other does not. Collapsing them into one
    optional-field object would make every consumer re-decide which half it is
    holding, and the first consumer to get that wrong would print a scan's
    runtime as its time to domain control.
    """

    #: Whole seconds the assessment ran, start to finish.
    seconds: int
    #: The persisted figure in minutes, carried through unrounded. Never
    #: rendered: a decimal of minutes is not how anyone speaks.
    minutes: float
    #: "2 minutes 16 seconds".
    duration_text: str
    #: "2m 16s" — for a KPI numeral.
    card_value: str
    #: The card's key line.
    card_label: str = ASSESSMENT_DURATION_LABEL
    #: The card's sub-line, naming the interval measured.
    card_sub: str = ASSESSMENT_DURATION_SUB
    #: The scope-and-method sentence, self-contained and forwardable.
    statement: str = ""


def _compose_duration_statement(duration_text: str) -> str:
    """Compose the scope-and-method sentence for the whole assessment's runtime.

    The second clause is the figure's reason for being in the document: a reader
    deciding whether to run this quarterly needs to know what window it occupies.
    It claims nothing about what the assessment found, so the sentence is equally
    true on a run that compromised the domain and on one that did not.
    """

    return tr(
        "This assessment ran for {duration}, start to finish. That is the "
        "elapsed time to budget for repeating it on the same estate.",
        duration=duration_text,
    )


def assessment_duration_from_summary(summary: Any) -> Optional[AssessmentDuration]:
    """Resolve the whole assessment's runtime from a loaded scan-summary record.

    Pure, never raises. Deliberately does NOT gate on proven compromise: a scan
    that found nothing still occupied the window it occupied, and that figure is
    the only time measurement such a run can honestly state.

    Args:
        summary: The parsed ``scan_summary.json`` mapping. Anything else returns
            ``None``.

    Returns:
        The resolved figure, or ``None`` when the record carries no usable
        duration (absent, non-numeric, non-positive, or under a second). ``None``
        means OMIT, exactly as it does for the compromise figure: a dash or a
        zero in the slot would read as a scan that never ran.
    """

    if not isinstance(summary, Mapping):
        return None
    minutes = _positive_minutes(summary.get("duration_minutes"))
    if minutes is None:
        return None
    seconds = int(round(minutes * 60))
    if seconds < 1:
        return None
    duration_text = format_duration_prose(seconds)
    return AssessmentDuration(
        seconds=seconds,
        minutes=minutes,
        duration_text=duration_text,
        card_value=format_duration_compact(seconds),
        card_label=gettext(ASSESSMENT_DURATION_LABEL),
        card_sub=gettext(ASSESSMENT_DURATION_SUB),
        statement=_compose_duration_statement(duration_text),
    )


def load_assessment_duration(workspace_dir: Any) -> Optional[AssessmentDuration]:
    """Convenience: load the record and resolve the assessment's runtime."""

    return assessment_duration_from_summary(load_scan_summary(workspace_dir))


def _figure_payload(ttc: TimeToCompromise) -> dict[str, Any]:
    return {
        "seconds": ttc.seconds,
        "minutes": ttc.minutes,
        "domain_label": ttc.domain_label,
        "unauthenticated_start": ttc.unauthenticated_start,
        "start": ttc.start,
        "duration_text": ttc.duration_text,
        "card_value": ttc.card_value,
        "card_label": ttc.card_label,
        "card_sub": ttc.card_sub,
        "headline": ttc.headline,
        "qualifier": ttc.qualifier,
    }


def scan_timing_payload(
    summary: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> Optional[dict[str, Any]]:
    """Resolve BOTH figures into one JSON-safe blob, for a consumer that persists.

    This exists for the web platform, which cannot hold a frozen dataclass in
    Postgres and must not re-author the prose on its way to a browser. Both
    surfaces then render strings this module composed, so the paid platform and
    the paid PDF cannot word one measurement two ways, and a TypeScript copy of
    either sentence never has to exist.

    Args:
        summary: The parsed ``scan_summary.json`` mapping.
        unauthenticated_start: Whether the engine PROVED a no-credential route to
            full domain compromise. Resolved by the caller through the same
            :mod:`~adscan_core.reporting.unauthenticated_reach` signal the
            deliverables use, never from the scan mode.
        domain_label: Overrides the record's own ``domain``.

    Returns:
        ``{"time_to_compromise": {...}?, "time_to_compromise_by_start": [...]?,
        "assessment_duration": {...}?}`` with
        each half present only when it resolved, or ``None`` when NEITHER did.
        ``None`` means persist nothing, so a row carrying no timing is
        distinguishable from one whose scan produced no compromise.
    """

    figures = time_to_compromise_figures(
        summary,
        unauthenticated_start=unauthenticated_start,
        domain_label=domain_label,
    )
    duration = assessment_duration_from_summary(summary)
    if not figures and duration is None:
        return None
    payload: dict[str, Any] = {}
    if figures:
        items = [_figure_payload(ttc) for ttc in figures]
        # The lead figure, kept under its 1.x key for an older reader.
        payload["time_to_compromise"] = items[0]
        # Every figure, the network route first (each with its own position).
        payload["time_to_compromise_by_start"] = items
    if duration is not None:
        payload["assessment_duration"] = {
            "seconds": duration.seconds,
            "minutes": duration.minutes,
            "duration_text": duration.duration_text,
            "card_value": duration.card_value,
            "card_label": duration.card_label,
            "card_sub": duration.card_sub,
            "statement": duration.statement,
        }
    return payload


def load_scan_timing_payload(
    workspace_dir: Any,
    *,
    unauthenticated_start: bool = False,
    domain_label: str = "",
) -> Optional[dict[str, Any]]:
    """Convenience: load the record and resolve the persistable timing blob."""

    return scan_timing_payload(
        load_scan_summary(workspace_dir),
        unauthenticated_start=unauthenticated_start,
        domain_label=domain_label,
    )
