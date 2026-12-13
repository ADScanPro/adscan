"""Reach-claim wording — the SSOT both tiers share so they cannot overclaim apart.

A path counted as reaching full domain compromise is not necessarily one ADscan
WALKED end to end. The report may know only that the ROUTE exists in the graph and
that its ENTRY step is proven, with the onward chain still theoretical. Wording it
as "a validated path to full domain compromise" then overclaims proof — and worse,
the free (LITE) and paid (PRO) documents drifted apart on exactly this sentence:
the PRO executive was careful ("a mapped path ... whose entry step is proven") while
the LITE headline dropped the qualifier and read "a validated path to full domain
compromise" for the same partial-only workspace. A client who sees the honest
version free and the overclaim after paying loses trust in every other number.

Both tiers now resolve the phrase HERE, gated on one boolean — whether any route to
full domain compromise was actually walked end to end — so the two can never diverge
again. ``adscan_core`` is importable by both the LITE renderer and the PRO renderer.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.formatting import format_int, format_percent_auto, join_items
from adscan_core.reporting.i18n.runtime import gettext, gettext_noop, tr, trn

__all__ = [
    "awaiting_approval_cause",
    "FULL_COMPROMISE_MAPPED_PHRASE",
    "FULL_COMPROMISE_VALIDATED_PHRASE",
    "full_compromise_reach_phrase",
    "no_tier0_asset_reach_statement",
    "ordinary_accounts_reach_sentence",
    "reaches_full_compromise_clause",
    "tier0_asset_reach_population_note",
    "tier0_reach_sub_phrase",
    "validated_accounts_sentence",
]

#: Used when at least one route to full domain compromise was WALKED end to end.
#: NOTE: this is a REACH-population phrase ("N accounts have ___"), and that
#: population is larger than the routes ADscan actually executed — so it must NOT
#: say "validated". The word "validated" is reserved for the separate execution
#: count ("M routes executed end to end"), or a reach phrase reading "N have a
#: validated path" collides with "M validated end to end" and overclaims proof on
#: the theoretical majority. The reach is worded as CONFIRMED BY CONFIGURATION
#: instead — naming what the confirmation rests on (the directory's configuration),
#: so a bare "confirmed" cannot be misread as "executed"; whether a given route was
#: executed is the stronger, separate claim.
FULL_COMPROMISE_VALIDATED_PHRASE = gettext_noop("a path to full domain compromise, confirmed by configuration")

#: Used when the route reaches full domain compromise but was NOT walked end to
#: end — only its entry step is proven. Never claims execution it cannot stand
#: behind, and never under-claims the proven entry either.
FULL_COMPROMISE_MAPPED_PHRASE = gettext_noop(
    "a mapped path to full domain compromise, proven in part"
)


#: How far an unproven route was executed, and why the rest did not run. Tokens
#: are the ``compromise_verdict`` vocabulary (``REACH_*`` and the
#: ``NOT_EXECUTED_*`` reasons), repeated here as literals so this leaf keeps no
#: import. ``None`` evidence is the historical reading: entry step proven.
_EVIDENCE_ENTRY_PROVEN = "entry_proven"
_EVIDENCE_ATTEMPTED = "attempted"
_EVIDENCE_MAPPED = "mapped"
_REASON_OPERATOR = "operator_required"
_REASON_EXCLUDED = "excluded_by_scan_policy"
_REASON_DECLINED = "operator_declined"
_REASON_OUTSIDE_SCOPE = "outside_engagement_scope"


#: The cause of an approval nobody gave is worded ONCE, by
#: :func:`awaiting_approval_cause`: the step label
#: (``execution.awaiting_approval_label``, which renders it in English) and the
#: route and domain sentences (translated) read the same function.
AWAITING_CAUSE_ABSENT = gettext_noop("the operator did not answer an earlier question ({time} UTC)")
AWAITING_CAUSE_NOBODY = gettext_noop("no operator was present to decide")


def absence_time_label(absent_since: str) -> str:
    """``HH:MM`` (UTC) of the earlier question an absent operator left unanswered, or ``""``."""
    text = str(absent_since or "").strip()
    if len(text) >= 16 and text[10] == "T":
        return text[11:16]
    return ""


def awaiting_approval_minutes(wait_seconds: int = 0) -> int:
    """The recorded wait in whole minutes (at least 1), 0 when none was recorded."""
    try:
        seconds = int(wait_seconds or 0)
    except (TypeError, ValueError):
        seconds = 0
    return max(1, round(seconds / 60)) if seconds > 0 else 0


def awaiting_approval_cause(wait_seconds: int = 0, absent_since: str = "") -> str:
    """Why an approval was not given, from the recorded decision.

    A relayed request that timed out recorded how long it waited (the step note
    ``awaiting_timeout_seconds``): an operator was connected and did not answer
    in time. A question put while the operator was already absent (an earlier
    one went unanswered, ``awaiting_operator_absent_since``) names that earlier
    question. Without a recorded wait nobody was there to ask. The minutes are
    the configured wait the engine recorded, never a literal.
    """
    when = absence_time_label(absent_since)
    if when:
        return tr(AWAITING_CAUSE_ABSENT, time=when)
    minutes = awaiting_approval_minutes(wait_seconds)
    if minutes:
        return trn(
            "the operator did not answer within {n} minute",
            "the operator did not answer within {n} minutes",
            minutes,
        )
    return gettext(AWAITING_CAUSE_NOBODY)


def _not_executed_tail(reason: str, awaiting_wait_seconds: int = 0) -> str:
    """Why a mapped route did not run, as a trailing clause (no leading comma).

    The four reasons keep their own words (``compromise_verdict``): a step the
    policy excludes, an approval nobody gave, an operator's "no", and a step
    outside the engagement scope. The approval nobody gave names what happened
    (:func:`awaiting_approval_cause`).
    """
    if reason == _REASON_OPERATOR:
        return tr("awaiting approval because {cause}", cause=awaiting_approval_cause(awaiting_wait_seconds))
    if reason == _REASON_EXCLUDED:
        return gettext("not executed because your scan policy excludes a step")
    if reason == _REASON_DECLINED:
        return gettext("not executed because the operator chose not to run it")
    if reason == _REASON_OUTSIDE_SCOPE:
        return gettext("not executed because a step on it is outside the engagement scope")
    return gettext("not executed in this assessment")


def full_compromise_reach_phrase(
    end_to_end_proven: bool,
    *,
    evidence: str | None = None,
    reason: str = "",
    awaiting_wait_seconds: int = 0,
) -> str:
    """Return the noun phrase for "<principal> has ___" in a reach sentence.

    Args:
        end_to_end_proven: True when at least one route to full domain compromise
            was walked end to end (a proven full compromise).
        evidence: How far the strongest unproven route was executed
            (``entry_proven`` / ``attempted`` / ``mapped``). ``None`` keeps the
            historical entry-step reading. A route nobody executed must pass
            ``mapped``, or the phrase claims a proven entry step that never ran.
        reason: Why mapped routes did not execute (``operator_required``,
            ``excluded_by_scan_policy`` or ``""``).
    """
    if end_to_end_proven:
        return gettext(FULL_COMPROMISE_VALIDATED_PHRASE)
    if evidence == _EVIDENCE_ATTEMPTED:
        return gettext("a mapped path to full domain compromise that was attempted and did not complete")
    if evidence == _EVIDENCE_MAPPED:
        return tr(
            "a mapped path to full domain compromise, {tail}",
            tail=_not_executed_tail(reason, awaiting_wait_seconds),
        )
    return gettext(FULL_COMPROMISE_MAPPED_PHRASE)


def reaches_full_compromise_clause(
    end_to_end_proven: bool,
    *,
    plural: bool,
    evidence: str | None = None,
    reason: str = "",
    entry_proven_routes: int = 0,
    mapped_routes: int = 0,
    awaiting_wait_seconds: int = 0,
) -> str:
    """Return the verb clause for "N of M attack path(s) ___".

    ``entry_proven_routes`` / ``mapped_routes`` are the per-route split the
    verdict SSOT holds (``CompromiseVerdict.entry_proven`` / ``.not_executed``).
    When routes of BOTH kinds exist, the clause counts each instead of stating
    one reading for all of them: "entry step proven" was printed for seven routes
    of which the report itself marked six as theoretical.

    Proven: "reach(es) full domain compromise". Otherwise "whose route reaches
    full domain compromise (...)", where the parenthesis states how far it was
    executed: entry step proven, attempted, or mapped with the reason it did
    not run (see :func:`full_compromise_reach_phrase`).
    """
    if end_to_end_proven:
        return gettext("reach full domain compromise") if plural else gettext("reaches full domain compromise")
    if evidence == _EVIDENCE_ATTEMPTED:
        note = gettext("attempted, did not complete")
    elif evidence == _EVIDENCE_ENTRY_PROVEN and entry_proven_routes > 0 and mapped_routes > 0:
        note = tr(
            "{entry} proven in part, {mapped} mapped and not executed",
            entry=entry_proven_routes,
            mapped=mapped_routes,
        )
    elif evidence == _EVIDENCE_MAPPED:
        note = tr("mapped, {tail}", tail=_not_executed_tail(reason, awaiting_wait_seconds))
    else:
        note = gettext("proven in part, not walked end to end")
    # The verb still agrees with the subject count ("route reaches" / "routes reach").
    if plural:
        return tr("whose routes reach full domain compromise ({note})", note=note)
    return tr("whose route reaches full domain compromise ({note})", note=note)


def tier0_reach_sub_phrase(
    end_to_end_proven: bool,
    *,
    evidence: str | None = None,
    reason: str = "",
    awaiting_wait_seconds: int = 0,
) -> str:
    """Return the exposure-figure sub-line clause for the Tier-0 reach share."""
    if end_to_end_proven:
        return gettext("have a path to Tier 0, confirmed by configuration")
    if evidence == _EVIDENCE_ATTEMPTED:
        return gettext("have a mapped path to Tier 0 that was attempted and did not complete")
    if evidence == _EVIDENCE_MAPPED:
        return tr("have a mapped path to Tier 0, {tail}", tail=_not_executed_tail(reason, awaiting_wait_seconds))
    return gettext("have a mapped path to Tier 0, proven in part")


def tier0_asset_reach_population_note(domain_user_count: int) -> str:
    """Return the note naming WHAT the Tier-0-asset reach figure counts.

    The report prints two account figures within a page of each other and they
    count different populations by design: this one spans every enabled domain
    account in scope, while the per-account exposure figures count only the
    ordinary accounts that hold a route. It also counts only the routes that land
    on a Tier 0 host or the domain object, so a route stopping at a Tier 0 group
    sits outside it. Read side by side with nothing joining them, a zero here
    above a "the whole population is exposed" sentence reads as the report
    contradicting itself, which costs more credibility than the finding buys.

    Both figures stay exactly as computed. This note states each one's boundary so
    a reader can hold the two at once. Layout-neutral on purpose (no "above" or
    "below"), so LITE, the PRO deliverable and the web CTEM can place it anywhere.

    Args:
        domain_user_count: The enabled domain accounts the figure spans.
    """
    return tr(
        "Measured across all {count} enabled domain accounts in "
        "scope, administrative accounts included. It counts only the routes that "
        "land on a Tier 0 host or the domain object itself: a route that stops at "
        "a Tier 0 group is carried under Tier 0 group takeover in the compromise "
        "reach breakdown and is outside this figure. The per-account exposure "
        "figures in this report count a smaller group, the ordinary accounts that "
        "hold at least one route.",
        count=format_int(domain_user_count),
    )


def no_tier0_asset_reach_statement() -> str:
    """Return the honest line for "no account reaches a Tier 0 asset at all".

    The reach figure can legitimately be zero while the directory still carries
    exposure, when every mapped route stops at a Tier 0 group. The sub-line that
    reads "all Tier 0 reach is foothold-only" then describes reach that does not
    exist, so this states the absence directly and points at where the exposure
    this directory does carry is reported.
    """
    return gettext(
        "No account reaches a Tier 0 host or the domain object on any mapped "
        "route. The exposure this directory carries is reported under Tier 0 "
        "group takeover in the compromise reach breakdown."
    )


def unlisted_reach_sentence(count: int, accounts: list[str] | tuple[str, ...] = ()) -> str:
    """Declare the accounts counted by reach that no listed route starts from.

    The account figures follow each account's reach over the whole graph
    (``client_exposure_figures.aggregate_reach_completeness``); the report never
    claims a route it cannot show, so it says how many of the accounts reach
    full domain compromise through steps not yet listed as a full route, and
    names them when they are few. ``""`` when there is none.
    """
    if count <= 0:
        return ""
    if accounts:
        return trn(
            "{n} account reaches full domain compromise through steps not yet listed as a "
            "full route: {names}.",
            "{n} accounts reach full domain compromise through steps not yet listed as a "
            "full route: {names}.",
            count,
            n=format_int(count),
            names=join_items(accounts),
        )
    return trn(
        "{n} account reaches full domain compromise through steps not yet listed as a full route.",
        "{n} accounts reach full domain compromise through steps not yet listed as a full route.",
        count,
        n=format_int(count),
    )


def validated_accounts_sentence(
    validated: int | None,
    with_path: int,
    *,
    partial_routes: int = 0,
) -> str:
    """Return the proof half of the headline account pair, or ``""``.

    The reach half counts the ordinary accounts holding a route to full domain
    compromise ("N of M ordinary accounts have a path ..."). This sentence says
    how many of THOSE N hold a route ADscan executed end to end, which is the
    claim that separates a validated assessment from a model. It replaces a
    route-union percentage, which read "100%" beside "2 of 7 routes executed"
    and measured nothing a reader could picture.

    Args:
        validated: Ordinary accounts among the N whose route was executed end to
            end (``exposure_kpis.validated_accounts``, aggregated by
            ``client_exposure_figures``). ``None`` when the scan did not record
            it: the sentence is then omitted, never guessed.
        with_path: N, the ordinary accounts holding a route. Nothing is said
            when it is zero.
        partial_routes: Routes to full domain compromise proven in part. Named
            when nothing was validated end to end, so the reader is pointed at
            the evidence that does exist rather than reassured by a zero.

    A route proven only in part never counts toward ``validated``.
    """
    if validated is None or with_path <= 0:
        return ""
    validated = max(0, min(int(validated), int(with_path)))
    if validated == 0:
        if with_path == 1:
            sentence = gettext("That account's route has not been validated end to end yet.")
        else:
            sentence = gettext("None of them has a route validated end to end yet.")
        if partial_routes > 0:
            sentence = "{sentence} {pointer}".format(
                sentence=sentence,
                pointer=gettext("See the routes proven in part."),
            )
        return sentence
    if validated >= with_path:
        if with_path == 1:
            return gettext("ADscan validated that account's route end to end.")
        return tr(
            "ADscan validated a route end to end for all {n} of them.",
            n=format_int(with_path),
        )
    return tr(
        "ADscan validated a route end to end for {k} of those {n}.",
        k=format_int(validated),
        n=format_int(with_path),
    )


def ordinary_accounts_reach_sentence(
    affected: int,
    total: int,
    *,
    pct: float,
    phrase: str,
) -> str:
    """Return the reach half of the headline account pair.

    "N of M ordinary (non-administrative) domain user accounts have <phrase>",
    with the share in brackets when not every ordinary account is reached. The
    LITE report's verdict and the web Overview hero print this one sentence, so
    the free document and the platform cannot word the same figure two ways.
    The proof half follows it (:func:`validated_accounts_sentence`).

    Args:
        affected: Ordinary accounts holding a route (the numerator).
        total: The ordinary population (the denominator).
        pct: ``affected / total`` as a percentage, as the engine computed it.
        phrase: How strong the route is (:func:`full_compromise_reach_phrase`).
    """
    if affected <= 0:
        return trn(
            "None of the {n} ordinary (non-administrative) domain user account "
            "has a path to full domain compromise.",
            "None of the {n} ordinary (non-administrative) domain user accounts "
            "has a path to full domain compromise.",
            total,
        )
    # The whole population reached, or a share of it: two whole sentences, each
    # with the verb branched on the affected count and the noun pluralised on
    # the population.
    if affected >= total:
        if affected == 1:
            return trn(
                "{affected} of {n} ordinary (non-administrative) domain "
                "user account has {phrase}.",
                "{affected} of {n} ordinary (non-administrative) domain "
                "user accounts has {phrase}.",
                total,
                affected=affected,
                phrase=phrase,
            )
        return trn(
            "{affected} of {n} ordinary (non-administrative) domain "
            "user account have {phrase}.",
            "{affected} of {n} ordinary (non-administrative) domain "
            "user accounts have {phrase}.",
            total,
            affected=affected,
            phrase=phrase,
        )
    if affected == 1:
        return trn(
            "{affected} of {n} ordinary (non-administrative) domain user "
            "account has {phrase} ({pct} of them).",
            "{affected} of {n} ordinary (non-administrative) domain user "
            "accounts has {phrase} ({pct} of them).",
            total,
            affected=affected,
            phrase=phrase,
            pct=format_percent_auto(pct),
        )
    return trn(
        "{affected} of {n} ordinary (non-administrative) domain user "
        "account have {phrase} ({pct} of them).",
        "{affected} of {n} ordinary (non-administrative) domain user "
        "accounts have {phrase} ({pct} of them).",
        total,
        affected=affected,
        phrase=phrase,
        pct=format_percent_auto(pct),
    )
