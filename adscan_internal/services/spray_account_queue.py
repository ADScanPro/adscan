"""Per-account spraying queue: each account's ordered password candidates.

The spray budget is tight (threshold 5, margin 2 → at most 3 attempts per
account per observation window), so every attempt must go to the single most
likely candidate for THAT account, not to a global by-type pass. This module is
the single source of truth for that ordering.

For each account it builds an ORDERED list of candidate passwords and tags each
with its :class:`SprayCategory`. Pass ``k`` of the spray then tries candidate
``k`` of every eligible account (``pass_combos``), so each pass is still exactly
one combo per account — the eligibility, lockout guard, margin and deduplication
upstream are untouched, and the total number of attempts an execution makes can
never grow. The queue decides the ORDER; the scan policy decides what is
permitted (a disabled category's candidates are dropped before ordering).

The ordering is pure logic (stdlib + ``adscan_core``); the workspace-side
resolver that gathers an account's materials lives in :func:`build_account_queue`
and imports the existing generators lazily.

Recovered passwords (owned cleartext, including the scan's start credential) are
run through :func:`~adscan_core.password_patterns.analyze` and only enter the
queue when their verdict is sprayable (a pattern or a word with adornments); a
random or hex secret is never sprayed (it only ever reaches the cracking tier). A
doubtful recovery enters only as a low-priority template at the very tail. Each
recovered template is instantiated to the target account's own ``pwdLastSet``
date, so ``Welcome2024!`` recovered from one account is tried as ``Welcome2026!``
against an account that rotated in 2026.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from adscan_core.account_type import AccountType
from adscan_core.password_patterns import (
    AccountContext,
    PasswordContext,
    SPRAYABLE_VERDICTS,
    Verdict,
    analyze,
    instantiate,
)


class SprayCategory(str, Enum):
    """What a queued candidate IS. Also the key counts are reported under.

    The VALUE is stable and is what a spray hit seals as ``notes.spray_category``:
    the report and the web read it through
    ``adscan_core.reporting.spray_category_phrasing`` (one client sentence per
    value), so a value is never renamed once shipped.

    Each maps to a scan-policy check so a client can keep a category off
    (:data:`CATEGORY_CHECK`); the queue only decides the ORDER of the categories
    it is allowed to use.
    """

    FOUND_DEFAULT = "default_password"  # a password found verbatim for the account (description / share)
    RECOVERED = "recovered_template"  # an owned/recovered password's template, rolled to this account
    CALENDAR_SEASON = "pwdlastset_season"  # the season of pwdLastSet + year, in the account's language
    CALENDAR_MONTH = "pwdlastset_month"  # the month of pwdLastSet + year, in the account's language
    CONTEXT = "context"  # the account's own context word (org / site / company) + year
    SERVICE_WORD = "service_word"  # the service's own word + year
    LICENSED_LIST = "licensed_list"  # the head of a published common-password list for the language
    USERASPASS = "useraspass"  # the username as the password
    BLANK = "blank_password"  # the empty password
    RECOVERED_DOUBTFUL = "recovered_doubtful"  # a doubtful recovery, low-priority tail


#: Queue category → the scan-policy check id that permits it. A disabled check
#: drops that category's candidates before ordering (the policy decides what is
#: permitted; the queue decides the order). ``CALENDAR_SEASON``/``CALENDAR_MONTH``
#: share the single ``month_season`` client-facing toggle but remain two separate
#: categories; ``RECOVERED``/``RECOVERED_DOUBTFUL`` ride the existing ``reuse``
#: check. The ids are the registry's (``adscan_core/scan_policy/registry_data.py``).
CATEGORY_CHECK: dict[SprayCategory, str] = {
    SprayCategory.FOUND_DEFAULT: "module:password_spraying.found_default",
    SprayCategory.RECOVERED: "module:password_spraying.reuse",
    SprayCategory.CALENDAR_SEASON: "module:password_spraying.month_season",
    SprayCategory.CALENDAR_MONTH: "module:password_spraying.month_season",
    SprayCategory.CONTEXT: "module:password_spraying.context",
    SprayCategory.SERVICE_WORD: "module:password_spraying.service_word",
    SprayCategory.LICENSED_LIST: "module:password_spraying.licensed_list",
    SprayCategory.USERASPASS: "step:useraspass",
    SprayCategory.BLANK: "step:blankpassword",
    SprayCategory.RECOVERED_DOUBTFUL: "module:password_spraying.reuse",
}

#: How many one-combo-per-account passes ONE spraying run makes. The by-type loop
#: the queue replaced ran at most six such passes (user-as-password, month, season,
#: context, reuse, blank; reuse even once per owned password), so the queue spends
#: that same budget on each account's six most likely candidates and never more.
#: The lockout eligibility, re-read before every pass, can stop an account sooner.
#: Locked to the legacy pass count by ``test_spray_queue_runner.py``.
QUEUE_PASSES_PER_RUN = 6

#: Queue category → its ``password_spraying`` subphase (the client's per-strategy
#: toggle in the scan configuration), gated alongside the check.
CATEGORY_SUBPHASE: dict[SprayCategory, str] = {
    SprayCategory.FOUND_DEFAULT: "found_default",
    SprayCategory.RECOVERED: "reuse",
    SprayCategory.CALENDAR_SEASON: "month_season",
    SprayCategory.CALENDAR_MONTH: "month_season",
    SprayCategory.CONTEXT: "context",
    SprayCategory.SERVICE_WORD: "service_word",
    SprayCategory.LICENSED_LIST: "licensed_list",
    SprayCategory.USERASPASS: "useraspass",
    SprayCategory.BLANK: "blank",
    SprayCategory.RECOVERED_DOUBTFUL: "reuse",
}

#: Categories that need the full-assessment objective (the pwdLastSet calendar
#: and the account-context guesses are audit techniques, as their by-type passes
#: were). The rest run under any objective that runs the spraying phase.
FULL_ASSESSMENT_CATEGORIES: frozenset[SprayCategory] = frozenset(
    {
        SprayCategory.CALENDAR_SEASON,
        SprayCategory.CALENDAR_MONTH,
        SprayCategory.CONTEXT,
        SprayCategory.SERVICE_WORD,
    }
)

# The default category order per account type. A doubtful recovery is appended as
# the tail for every type by :func:`ordered_candidates`, never listed here.
_PERSON_ORDER: tuple[SprayCategory, ...] = (
    SprayCategory.FOUND_DEFAULT,
    SprayCategory.RECOVERED,
    SprayCategory.CALENDAR_SEASON,
    SprayCategory.CALENDAR_MONTH,
    SprayCategory.CONTEXT,
    SprayCategory.USERASPASS,
    SprayCategory.LICENSED_LIST,
    SprayCategory.BLANK,
)
# Service / test / temporary / shared: no personal identity, a service-word guess
# and the username-as-password lead, the recovered template trails.
_SERVICE_ORDER: tuple[SprayCategory, ...] = (
    SprayCategory.FOUND_DEFAULT,
    SprayCategory.USERASPASS,
    SprayCategory.SERVICE_WORD,
    SprayCategory.RECOVERED,
    SprayCategory.CALENDAR_SEASON,
    SprayCategory.CALENDAR_MONTH,
    SprayCategory.LICENSED_LIST,
    SprayCategory.BLANK,
)

# Which order each account type takes. UNKNOWN follows the person order (the
# brief), SHARED follows the service order (a non-person account with no personal
# identifiers, closest to a functional/service account).
_ORDER_BY_TYPE: dict[AccountType, tuple[SprayCategory, ...]] = {
    AccountType.PERSON: _PERSON_ORDER,
    AccountType.UNKNOWN: _PERSON_ORDER,
    AccountType.SERVICE: _SERVICE_ORDER,
    AccountType.TEST_TEMP: _SERVICE_ORDER,
    AccountType.SHARED: _SERVICE_ORDER,
}


@dataclass(frozen=True)
class Candidate:
    """One queued password candidate for an account.

    ``password`` is secret-bearing (it is, or derives from, a client password):
    transient like any password, never logged, telemetered or put in a report.
    Only its ``category`` is ever surfaced (as a count).
    """

    password: str
    category: SprayCategory


@dataclass(frozen=True)
class AccountSprayInputs:
    """The resolved materials one account's queue is ordered from.

    Each per-category string is a ready-to-spray password already produced by the
    existing generators (context word + year, month/season of ``pwdLastSet`` +
    year, the service word + year). ``recovered`` and ``recovered_doubtful`` are
    this account's instantiations of the engagement's recovered templates. An
    empty string means "no candidate of that category for this account"; it is
    simply skipped, never sprayed as an empty password (``BLANK`` is explicit).

    Attributes:
        username: The account's sAMAccountName (the ``USERASPASS`` candidate).
        account_type: What kind of account this is, for the category order.
        found_default: A password found verbatim for this account, or "".
        context: The account's context word + year, or "".
        calendar_season: Season word of ``pwdLastSet`` + year, or "".
        calendar_month: Month word of ``pwdLastSet`` + year, or "".
        service_word: The service's own word + year, or "".
        licensed_list: The head of the published common-password list for the
            account's language, or "".
        recovered: Recovered sprayable templates instantiated for this account,
            in priority order.
        recovered_doubtful: Recovered doubtful templates, low-priority tail.
        allow_useraspass: Whether a username-as-password candidate is offered.
        allow_blank: Whether the empty password is offered.
    """

    username: str
    account_type: AccountType = AccountType.UNKNOWN
    found_default: str = ""
    context: str = ""
    calendar_season: str = ""
    calendar_month: str = ""
    service_word: str = ""
    licensed_list: str = ""
    recovered: tuple[str, ...] = ()
    recovered_doubtful: tuple[str, ...] = ()
    allow_useraspass: bool = True
    allow_blank: bool = True


def _candidates_for_category(
    inp: AccountSprayInputs, category: SprayCategory
) -> list[str]:
    """The raw candidate password(s) of ``category`` for ``inp`` (may be empty)."""
    if category == SprayCategory.FOUND_DEFAULT:
        return [inp.found_default] if inp.found_default else []
    if category == SprayCategory.RECOVERED:
        return [p for p in inp.recovered if p]
    if category == SprayCategory.CALENDAR_SEASON:
        return [inp.calendar_season] if inp.calendar_season else []
    if category == SprayCategory.CALENDAR_MONTH:
        return [inp.calendar_month] if inp.calendar_month else []
    if category == SprayCategory.CONTEXT:
        return [inp.context] if inp.context else []
    if category == SprayCategory.SERVICE_WORD:
        return [inp.service_word] if inp.service_word else []
    if category == SprayCategory.LICENSED_LIST:
        return [inp.licensed_list] if inp.licensed_list else []
    if category == SprayCategory.USERASPASS:
        return [inp.username] if (inp.allow_useraspass and inp.username) else []
    if category == SprayCategory.BLANK:
        return [""] if inp.allow_blank else []
    if category == SprayCategory.RECOVERED_DOUBTFUL:
        return [p for p in inp.recovered_doubtful if p]
    return []


def ordered_candidates(
    inp: AccountSprayInputs,
    *,
    enabled_categories: frozenset[SprayCategory] | None = None,
    priority: tuple[SprayCategory, ...] = (),
) -> list[Candidate]:
    """This account's spray candidates, highest-likelihood first, deduplicated.

    The order follows the account type (:data:`_ORDER_BY_TYPE`), with a doubtful
    recovery appended at the tail. Candidates whose category's scan-policy check
    is disabled (absent from ``enabled_categories``) are dropped first, so the
    policy decides WHAT is permitted and the queue decides the ORDER. Duplicate
    passwords (the same string reached by two categories, or an instantiated
    recovery equal to a context guess) are kept once, at their highest-priority
    position. ``BLANK`` is the one candidate whose password is the empty string;
    every other empty candidate is a "no candidate" and skipped.

    Args:
        inp: The account's resolved materials.
        enabled_categories: The categories the scan policy permits. ``None`` means
            every category is permitted.
        priority: Categories the operator raised for this run: they lead, in
            this order, ahead of the account type's order. Raising never adds a
            candidate, it only moves one forward.

    Returns:
        The ordered, deduplicated candidates for this account.
    """
    order = _ORDER_BY_TYPE.get(inp.account_type, _PERSON_ORDER)
    base = (*order, SprayCategory.RECOVERED_DOUBTFUL)
    raised = tuple(dict.fromkeys(c for c in priority if c in base))
    sequence = (*raised, *(c for c in base if c not in raised))
    out: list[Candidate] = []
    seen: set[str] = set()
    for category in sequence:
        if enabled_categories is not None and category not in enabled_categories:
            continue
        for password in _candidates_for_category(inp, category):
            if password in seen:
                continue
            seen.add(password)
            out.append(Candidate(password=password, category=category))
    return out


#: How many distinct recovered passwords the spray takes as templates. One run
#: reaches at most QUEUE_PASSES_PER_RUN candidates per account, so ten
#: sprayable patterns already outnumber the budget; past this the candidates add
#: nothing to a spray and would make its memory grow with the recovered
#: population (cracking takes every recovered password, offline, through the
#: recovered tier).
MAX_RECOVERED_FOR_SPRAY = 10


def analyze_recovered(
    recovered_passwords: Iterable[str],
    *,
    password_context: PasswordContext,
    limit: int = MAX_RECOVERED_FOR_SPRAY,
) -> tuple[tuple[str, Any], ...]:
    """The first ``limit`` recovered passwords whose verdict is sprayable, analyzed once.

    A random or hex secret, or one with too little signal (UNKNOWN), is skipped:
    it is useless as a cross-account guess and only ever reaches the cracking
    tier. The analysis is done once here and reused for every account.

    Returns:
        ``(password, analysis)`` pairs, in the given order, deduplicated.
    """
    out: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for raw in recovered_passwords:
        password = str(raw or "")
        if not password or password in seen:
            continue
        seen.add(password)
        analysis = analyze(password, password_context)
        if analysis.verdict not in SPRAYABLE_VERDICTS:
            continue
        out.append((password, analysis))
        if len(out) >= max(int(limit), 0):
            break
    return tuple(out)


def instantiate_recovered(
    analysed: Iterable[tuple[str, Any]],
    *,
    account_context: AccountContext,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Roll each analyzed recovered password to one account's own date.

    A calendar/year slot the account cannot fill yields "", so the recovered
    password is used verbatim (plain reuse) rather than cut: the minor/partial
    recovery ladder must not be lost. A doubtful recovery goes to the second
    tuple (the low-priority tail).

    Returns:
        ``(sprayable, doubtful)`` candidate tuples, order-stable, deduplicated.
    """
    sprayable: list[str] = []
    doubtful: list[str] = []
    seen_sprayable: set[str] = set()
    seen_doubtful: set[str] = set()
    for password, analysis in analysed:
        filled = instantiate(analysis.template, account_context) or password
        if analysis.verdict == Verdict.DOUBTFUL:
            if filled not in seen_doubtful:
                seen_doubtful.add(filled)
                doubtful.append(filled)
        elif filled not in seen_sprayable:
            seen_sprayable.add(filled)
            sprayable.append(filled)
    return tuple(sprayable), tuple(doubtful)


def recovered_candidates_for_account(
    recovered_passwords: list[str],
    *,
    password_context: PasswordContext,
    account_context: AccountContext,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Instantiate the engagement's recovered passwords for one account.

    :func:`analyze_recovered` then :func:`instantiate_recovered` (no cap: every
    sprayable recovery). A run over many accounts analyzes once and rolls per
    account instead.

    Args:
        recovered_passwords: Every cleartext the session holds (owned
            credentials and the scan's start credential). Used only here.
        password_context: The estate words and languages the analyzer may
            recognise (shared across accounts).
        account_context: This account's own ``pwdLastSet`` date and locale.

    Returns:
        ``(sprayable, doubtful)`` instantiated candidate tuples, order-stable and
        deduplicated within each.
    """
    analysed = analyze_recovered(
        recovered_passwords, password_context=password_context, limit=len(recovered_passwords)
    )
    return instantiate_recovered(analysed, account_context=account_context)


@dataclass(frozen=True)
class AccountQueue:
    """One account's ordered candidates, keyed for the per-pass combo builder."""

    username: str
    candidates: tuple[Candidate, ...] = ()


def build_queues(
    inputs: list[AccountSprayInputs],
    *,
    enabled_categories: frozenset[SprayCategory] | None = None,
    priority: tuple[SprayCategory, ...] = (),
) -> list[AccountQueue]:
    """An :class:`AccountQueue` per account, in the given account order."""
    return [
        AccountQueue(
            username=inp.username,
            candidates=tuple(
                ordered_candidates(inp, enabled_categories=enabled_categories, priority=priority)
            ),
        )
        for inp in inputs
    ]


def max_passes(queues: list[AccountQueue]) -> int:
    """The longest account queue: how many per-account passes the queue can run."""
    return max((len(q.candidates) for q in queues), default=0)


def pass_combos(queues: list[AccountQueue], k: int) -> list[tuple[str, Candidate]]:
    """The ``(username, candidate)`` combos for pass ``k`` — one per account.

    An account whose queue is shorter than ``k + 1`` contributes nothing to this
    pass (its candidates are exhausted), so each pass is at most one combo per
    account and the total attempts never exceed the sum of the queue lengths,
    itself bounded by the lockout guard applied upstream per pass.
    """
    out: list[tuple[str, Candidate]] = []
    for queue in queues:
        if 0 <= k < len(queue.candidates):
            out.append((queue.username, queue.candidates[k]))
    return out


@dataclass(frozen=True)
class CategoryCounts:
    """Per-category candidate counts, for the pre-pass summary and coverage.

    Counts only, never a password. ``by_category`` maps each category to how many
    accounts have a candidate of it; ``by_pass`` lists, per pass index, the
    category breakdown of that pass's combos (what the interactive summary shows:
    "Pass 1: 812 accounts — 410 season, 300 Welcome<year>, 102 user-as-password").
    """

    by_category: dict[str, int] = field(default_factory=dict)
    by_pass: tuple[dict[str, int], ...] = ()


def category_counts(queues: list[AccountQueue]) -> CategoryCounts:
    """Summarise ``queues`` into per-category and per-pass counts (counts only)."""
    by_category: dict[str, int] = {}
    passes = max_passes(queues)
    by_pass: list[dict[str, int]] = []
    for queue in queues:
        for candidate in queue.candidates:
            key = candidate.category.value
            by_category[key] = by_category.get(key, 0) + 1
    for k in range(passes):
        pass_breakdown: dict[str, int] = {}
        for _user, candidate in pass_combos(queues, k):
            key = candidate.category.value
            pass_breakdown[key] = pass_breakdown.get(key, 0) + 1
        by_pass.append(pass_breakdown)
    return CategoryCounts(by_category=by_category, by_pass=tuple(by_pass))


__all__ = [
    "AccountQueue",
    "AccountSprayInputs",
    "CATEGORY_CHECK",
    "CATEGORY_SUBPHASE",
    "Candidate",
    "CategoryCounts",
    "FULL_ASSESSMENT_CATEGORIES",
    "MAX_RECOVERED_FOR_SPRAY",
    "QUEUE_PASSES_PER_RUN",
    "SprayCategory",
    "build_queues",
    "category_counts",
    "max_passes",
    "ordered_candidates",
    "analyze_recovered",
    "instantiate_recovered",
    "pass_combos",
    "recovered_candidates_for_account",
]
