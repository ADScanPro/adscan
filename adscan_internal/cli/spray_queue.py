"""Per-account spray queue: the CLI seam of ``services/spray_account_queue``.

The spraying phase spends its attempts per ACCOUNT, not per spray type: before
every pass the lockout eligibility is read again, each eligible account's ordered
candidates are resolved (``build_queues``), the ones already tried are dropped,
and the pass sends each account its single most likely remaining candidate
(``pass_combos(queues, 0)``). So a pass is at most one combo per account, a run
is at most :data:`QUEUE_PASSES_PER_RUN` passes (the budget of the by-type loop it
replaced), and every combo travels the same executor seam as the other sprays
(``spraying.spraying_with_account_queue_pass``: history, the sign-in guard and
the eligibility SSOT, which this module never bypasses).

This module owns three things:

* which categories the active scan policy permits (:func:`resolve_enabled_categories`);
* each account's materials, resolved from the existing generators with every
  expensive lookup done once per run (:class:`QueueRunCache`,
  :func:`resolve_account_inputs`);
* the pass plan and the run loop (:func:`plan_queue_pass`, :func:`run_account_queue`).

Secrets: a candidate password is used only to build the pass and is never
logged, telemetered or put in a report; only category COUNTS leave this module.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import datetime as _dt
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from adscan_core.account_type import AccountType, classify_account_type
from adscan_core.password_patterns import AccountContext, PasswordContext
from adscan_core.scan_policy import settings as policy_settings
from adscan_internal import print_info, print_info_debug, telemetry
from adscan_internal.rich_output import mark_sensitive, print_exception
from adscan_internal.services.spray_account_queue import (
    CATEGORY_CHECK,
    CATEGORY_SUBPHASE,
    FULL_ASSESSMENT_CATEGORIES,
    QUEUE_PASSES_PER_RUN,
    AccountQueue,
    AccountSprayInputs,
    Candidate,
    SprayCategory,
    analyze_recovered,
    build_queues,
    instantiate_recovered,
    pass_combos,
)

if TYPE_CHECKING:  # pragma: no cover
    from adscan_internal.cli.spraying import SprayShell

#: Account types that take the service order and a service-word candidate.
_SERVICE_TYPES = frozenset({AccountType.SERVICE, AccountType.TEST_TEMP, AccountType.SHARED})

#: Operator wording for a category, used in the pre-pass summary and the
#: "did not fit" declaration (counts only, never a password).
CATEGORY_LABEL: dict[SprayCategory, str] = {
    SprayCategory.FOUND_DEFAULT: "found password",
    SprayCategory.RECOVERED: "recovered pattern",
    SprayCategory.CALENDAR_SEASON: "season + year of last change",
    SprayCategory.CALENDAR_MONTH: "month + year of last change",
    SprayCategory.CONTEXT: "account context + year",
    SprayCategory.SERVICE_WORD: "service word + year",
    SprayCategory.LICENSED_LIST: "common password list",
    SprayCategory.USERASPASS: "username as password",
    SprayCategory.BLANK: "blank password",
    SprayCategory.RECOVERED_DOUBTFUL: "possible recovered pattern",
}


def resolve_enabled_categories(shell: Any, *, announce: bool = True) -> frozenset[SprayCategory]:
    """The categories the active scan policy and scan configuration permit.

    A category is off when its scan-policy check is excluded, when the client
    switched its ``password_spraying`` subphase off, or when it is an audit
    technique (:data:`FULL_ASSESSMENT_CATEGORIES`) and the objective is not a full
    assessment. Each refusal is explained once through the scan-policy notice
    SSOT, exactly like the by-type dispatch did.

    Args:
        shell: The active shell.
        announce: Explain each excluded category to the operator (once).

    Returns:
        The permitted categories.
    """
    from adscan_internal.cli import spraying  # noqa: PLC0415
    from adscan_internal.services.scan_phases import subphase_is_enabled  # noqa: PLC0415

    full_assessment = policy_settings.runs_full_assessment(shell, require_environment=True)
    enabled: set[SprayCategory] = set()
    refused_checks: set[str] = set()
    skipped_subphases: set[str] = set()
    for category in SprayCategory:
        if category in FULL_ASSESSMENT_CATEGORIES and not full_assessment:
            continue
        check_id = CATEGORY_CHECK[category]
        if spraying._spray_check_excluded(shell, check_id):  # noqa: SLF001
            if announce and check_id not in refused_checks:
                refused_checks.add(check_id)
                spraying._refuse_spray_check(shell, check_id)  # noqa: SLF001
            continue
        subphase = CATEGORY_SUBPHASE[category]
        if not subphase_is_enabled(shell, "password_spraying", subphase):
            if announce and subphase not in skipped_subphases:
                skipped_subphases.add(subphase)
                from adscan_internal.services.scan_policy_notice import (  # noqa: PLC0415
                    announce_phase_skip,
                )

                announce_phase_skip(
                    shell,
                    "password_spraying",
                    label=f"Spray category '{CATEGORY_LABEL[category]}'",
                    subphase_id=subphase,
                )
            continue
        enabled.add(category)
    return frozenset(enabled)


@dataclass
class QueueRunCache:
    """Per-run memo of every lookup that does not change between passes.

    The inventory record, the account type, the calendar context and the context
    combo of an account are read once per run; the owned passwords (a hit adds
    one), the found passwords and the history are read fresh every pass.
    """

    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    account_types: dict[str, AccountType] = field(default_factory=dict)
    calendar: dict[str, Any] = field(default_factory=dict)
    context_password: dict[str, str] = field(default_factory=dict)
    service_password: dict[str, str] = field(default_factory=dict)
    season_password: dict[str, str] = field(default_factory=dict)
    month_password: dict[str, str] = field(default_factory=dict)
    resolved: set[str] = field(default_factory=set)
    licensed: tuple[str, ...] | None = None
    current_period: dict[str, str] | None = None
    password_context: PasswordContext | None = None
    profile: Any = None
    languages: tuple[str, ...] = ()
    # The operator's choices at the pre-pass review, kept for the whole run.
    operator_off: set[SprayCategory] = field(default_factory=set)
    priority: tuple[SprayCategory, ...] = ()

    def effective(self, enabled: frozenset[SprayCategory]) -> frozenset[SprayCategory]:
        """``enabled`` minus the categories the operator left out of this run."""
        return frozenset(enabled - self.operator_off)


def _workspace_dir(shell: Any) -> str:
    try:
        return str(shell._get_workspace_cwd())  # noqa: SLF001
    except Exception:  # noqa: BLE001 — older shells
        return str(getattr(shell, "current_workspace_dir", "") or os.getcwd())


def _ensure_profile(shell: Any, domain: str, cache: QueueRunCache) -> None:
    if cache.profile is not None:
        return
    from adscan_internal.cli import spraying  # noqa: PLC0415

    try:
        cache.profile = spraying._month_season_profile(shell, domain)  # noqa: SLF001
        cache.languages = spraying._resolve_month_season_languages(  # noqa: SLF001
            shell, domain, cache.profile
        )
    except Exception as exc:  # noqa: BLE001 — calendar words then use English
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        cache.languages = ("en",)


def _ensure_password_context(shell: Any, domain: str, cache: QueueRunCache) -> PasswordContext:
    if cache.password_context is not None:
        return cache.password_context
    domain_data = (getattr(shell, "domains_data", {}) or {}).get(domain, {}) or {}
    words: list[str] = []
    for value in (
        domain_data.get("netbios"),
        domain_data.get("company"),
        str(domain or "").split(".")[0],
    ):
        token = str(value or "").strip().lower()
        if len(token) >= 3 and token not in words:
            words.append(token)
    profile = cache.profile
    cache.password_context = PasswordContext(
        org_words=tuple(words),
        languages=tuple(cache.languages),
        hemisphere=str(getattr(profile, "hemisphere", "N") or "N"),
        uses_seasons=bool(getattr(profile, "uses_seasons", True)),
    )
    return cache.password_context


def _current_period_passwords(cache: QueueRunCache) -> dict[str, str]:
    """The current month and season words + year: the fallback for an account
    whose record carries no usable date (the by-type pass did the same)."""
    if cache.current_period is not None:
        return cache.current_period
    from adscan_internal.services.password_month_season_generator import (  # noqa: PLC0415
        month_season_passwords,
    )

    today = _dt.date.today()
    profile = cache.profile
    out: dict[str, str] = {}
    for kind in ("month", "season"):
        try:
            words = month_season_passwords(
                month=today.month,
                year=today.year,
                languages=cache.languages or ("en",),
                include_symbols=False,
                kinds=(kind,),
                hemisphere=str(getattr(profile, "hemisphere", "N") or "N"),
                uses_seasons=bool(getattr(profile, "uses_seasons", True)),
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            words = []
        out[kind] = words[0] if words else ""
    cache.current_period = out
    return out


def _resolve_static(
    shell: Any,
    domain: str,
    users: list[str],
    cache: QueueRunCache,
    enabled: frozenset[SprayCategory],
) -> None:
    """Fill the per-run memo for ``users`` not resolved yet (bounded by them)."""
    missing = [u for u in users if u and u.casefold() not in cache.resolved]
    if not missing:
        return
    from adscan_internal.services.custom_wordlist_service import (  # noqa: PLC0415
        build_context_spray_combos,
        inventory_records,
    )

    workspace_dir = _workspace_dir(shell)
    wanted = {u.casefold(): u for u in missing}
    # Stream the inventory once and keep only the wanted accounts' records:
    # memory is bounded by the accounts sprayed, not by the estate.
    try:
        for record in inventory_records(workspace_dir, domain):
            key = str(record.get("samaccountname") or "").strip().casefold()
            if key in wanted and key not in cache.records:
                cache.records[key] = record
                if all(k in cache.records for k in wanted):
                    break
    except Exception as exc:  # noqa: BLE001 — no inventory: types fall back to UNKNOWN
        telemetry.capture_exception(exc)
        print_exception(exception=exc)

    for key, display in wanted.items():
        record = cache.records.get(key) or {}
        props = record.get("properties") if isinstance(record.get("properties"), dict) else {}
        cache.account_types[key] = classify_account_type({**props, "samaccountname": display})

    calendar_wanted = enabled & {SprayCategory.CALENDAR_SEASON, SprayCategory.CALENDAR_MONTH}
    if calendar_wanted or SprayCategory.SERVICE_WORD in enabled or SprayCategory.RECOVERED in enabled:
        from adscan_internal.services.password_month_season_spray_plan_service import (  # noqa: PLC0415
            build_adaptive_month_season_plan,
            resolve_account_calendar_contexts,
        )

        contexts = resolve_account_calendar_contexts(
            shell, domain=domain, users=missing, profile=cache.profile
        )
        cache.calendar.update(contexts)
        period = _current_period_passwords(cache) if calendar_wanted else {}
        for category, kind, target in (
            (SprayCategory.CALENDAR_SEASON, "season", cache.season_password),
            (SprayCategory.CALENDAR_MONTH, "month", cache.month_password),
        ):
            if category not in enabled:
                continue
            plan = build_adaptive_month_season_plan(
                users=missing,
                pwdlastset_dates_by_user=contexts,
                languages=cache.languages or ("en",),
                kinds=(kind,),
            )
            by_user = {c.username.casefold(): c.password for c in (plan.combos if plan else ())}
            for key in wanted:
                target[key] = by_user.get(key) or period.get(kind, "")

    if SprayCategory.CONTEXT in enabled:
        try:
            combos = build_context_spray_combos(
                workspace_dir=workspace_dir, domain=domain, users=missing
            )
        except Exception as exc:  # noqa: BLE001
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            combos = []
        for user, password in combos:
            if user and password:
                cache.context_password[str(user).casefold()] = password

    if SprayCategory.SERVICE_WORD in enabled:
        from adscan_core.password_context.service_vocabulary import service_words  # noqa: PLC0415

        year_now = _dt.datetime.now(_dt.timezone.utc).year
        for key, display in wanted.items():
            if cache.account_types.get(key) not in _SERVICE_TYPES:
                continue
            record = cache.records.get(key) or {}
            props = record.get("properties") if isinstance(record.get("properties"), dict) else {}
            words = service_words(
                account_name=display, description=str(props.get("description") or "")
            )
            if not words:
                continue
            calendar = cache.calendar.get(key)
            year = int(getattr(calendar, "year", 0) or 0) or year_now
            if year > year_now:
                year = year_now
            word = str(words[0])
            cache.service_password[key] = f"{word[:1].upper()}{word[1:]}{year}"

    cache.resolved.update(wanted)


def _licensed_candidates(shell: Any, domain: str, cache: QueueRunCache) -> tuple[str, ...]:
    """The spray shortlist of the published lists for the estate's languages."""
    if cache.licensed is not None:
        return cache.licensed
    try:
        from adscan_core.password_locales import (  # noqa: PLC0415
            licensed_spray_passwords,
            resolve_packs,
        )
        from adscan_internal.services import custom_wordlist_service as cwl  # noqa: PLC0415
        from adscan_internal.services.password_locale_selection import (  # noqa: PLC0415
            resolve_password_locale_packs,
        )

        objects = cwl.inventory_records(_workspace_dir(shell), domain)
        selection = resolve_password_locale_packs(shell, domain, objects=objects)
        cache.licensed = tuple(licensed_spray_passwords(resolve_packs(selection.packs)))
    except Exception as exc:  # noqa: BLE001 — the category is then simply empty
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        cache.licensed = ()
    return cache.licensed


def _found_candidates(shell: Any, domain: str) -> tuple[str, ...]:
    """Passwords found in the estate (shares, descriptions) and not yet sprayed."""
    from adscan_internal.cli import spraying  # noqa: PLC0415

    seen: set[str] = set()
    out: list[str] = []
    for entry in spraying._load_pending_spraying_password_candidates(shell, domain=domain):  # noqa: SLF001
        password = str(getattr(entry, "password", "") or "")
        if password and password not in seen:
            seen.add(password)
            out.append(password)
    return tuple(out)


def _account_context(cache: QueueRunCache, key: str) -> AccountContext:
    calendar = cache.calendar.get(key)
    profile = cache.profile
    if calendar is None:
        return AccountContext(
            hemisphere=str(getattr(profile, "hemisphere", "N") or "N"),
            uses_seasons=bool(getattr(profile, "uses_seasons", True)),
        )
    return AccountContext(
        pwdlastset_year=int(getattr(calendar, "year", 0) or 0) or None,
        pwdlastset_month=int(getattr(calendar, "month", 0) or 0) or None,
        language=str(getattr(calendar, "language", "") or ""),
        hemisphere=str(getattr(calendar, "hemisphere", "N") or "N"),
        uses_seasons=bool(getattr(calendar, "uses_seasons", True)),
    )


def resolve_account_inputs(
    shell: Any,
    domain: str,
    users: list[str],
    *,
    cache: QueueRunCache,
    enabled: frozenset[SprayCategory],
) -> list[AccountSprayInputs]:
    """Each eligible account's materials for this pass, in ``users`` order.

    The found and licensed categories carry one candidate per account: the first
    entry of the list that this account has not been tried with yet, so a later
    pass or run moves on to the next one instead of repeating it.

    Args:
        shell: The active shell.
        domain: Target domain.
        users: This pass's eligible accounts (fresh from the eligibility SSOT).
        cache: The per-run memo.
        enabled: The categories the scan policy permits.

    Returns:
        One :class:`AccountSprayInputs` per account.
    """
    _ensure_profile(shell, domain, cache)
    _resolve_static(shell, domain, users, cache, enabled)

    from adscan_internal.cli import spraying  # noqa: PLC0415
    from adscan_internal.services.session_cleartexts import (  # noqa: PLC0415
        session_cleartext_passwords,
    )

    found = _found_candidates(shell, domain) if SprayCategory.FOUND_DEFAULT in enabled else ()
    licensed = (
        _licensed_candidates(shell, domain, cache) if SprayCategory.LICENSED_LIST in enabled else ()
    )

    # Recovered passwords: the session's cleartexts (one SSOT, shared with the
    # recovered crack tier), analyzed ONCE per pass and capped, then rolled per
    # account. Read fresh each pass: a hit adds a cleartext.
    analysed: tuple = ()
    if enabled & {SprayCategory.RECOVERED, SprayCategory.RECOVERED_DOUBTFUL}:
        recovered = session_cleartext_passwords(shell)
        if recovered:
            analysed = analyze_recovered(
                recovered, password_context=_ensure_password_context(shell, domain, cache)
            )

    per_account_recovered: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for user in users:
        if analysed:
            per_account_recovered[user.casefold()] = instantiate_recovered(
                analysed, account_context=_account_context(cache, user.casefold())
            )

    probe: list[tuple[str, str]] = []
    for user in users:
        key = user.casefold()
        sprayable, doubtful = per_account_recovered.get(key, ((), ()))
        probe.extend((user, p) for p in (*found, *licensed, *sprayable, *doubtful))
    tried: set[tuple[str, str]] = set()
    if probe:
        tried = {
            (str(u).casefold(), p)
            for (u, p) in spraying.find_already_attempted_combos(shell, domain=domain, combos=probe)
        }

    def _untried(key: str, values: tuple[str, ...]) -> tuple[str, ...]:
        # Only what a run can still reach: the first untried few per account,
        # so memory stays bounded by accounts x a constant.
        return tuple(p for p in values if (key, p) not in tried)[:QUEUE_PASSES_PER_RUN]

    inputs: list[AccountSprayInputs] = []
    for user in users:
        key = user.casefold()
        sprayable, doubtful = per_account_recovered.get(key, ((), ()))
        inputs.append(
            AccountSprayInputs(
                username=user,
                account_type=cache.account_types.get(key, AccountType.UNKNOWN),
                found_default=next((p for p in found if (key, p) not in tried), ""),
                context=cache.context_password.get(key, ""),
                calendar_season=cache.season_password.get(key, ""),
                calendar_month=cache.month_password.get(key, ""),
                service_word=cache.service_password.get(key, ""),
                licensed_list=next((p for p in licensed if (key, p) not in tried), ""),
                recovered=_untried(key, sprayable),
                recovered_doubtful=_untried(key, doubtful),
            )
        )
    return inputs


@dataclass(frozen=True)
class QueuePassPlan:
    """One pass: the combos to send and what stays queued behind them.

    ``combos`` holds at most one ``(username, Candidate)`` per account.
    ``remaining`` counts, per category, the candidates still queued after this
    pass (counts only), for the summary and the "did not fit" declaration.
    """

    combos: tuple[tuple[str, Candidate], ...] = ()
    remaining: dict[str, int] = field(default_factory=dict)

    def by_category(self) -> dict[str, int]:
        """This pass's combos counted by category value."""
        counts: dict[str, int] = {}
        for _user, candidate in self.combos:
            counts[candidate.category.value] = counts.get(candidate.category.value, 0) + 1
        return counts


def queue_candidates_for_accounts(
    shell: Any, domain: str, users: list[str]
) -> dict[str, list[tuple[str, str]]]:
    """Each account's own spray-queue candidates, for an offline crack to cover.

    The same resolution the spray queue runs (one SSOT), taken to the first
    :data:`QUEUE_PASSES_PER_RUN` candidates per account, which is all a run
    can reach. Memory is therefore bounded by the accounts and a constant,
    never by a wordlist. Read-only and best-effort: any failure returns
    ``{}`` (nothing is then credited as covered, the safe side).

    Args:
        users: The accounts whose hashes the crack holds.

    Returns:
        ``{account: [(password, category value)]}``. Passwords are secret-bearing
        and transient; the empty (blank) password is never listed, an offline
        wordlist cannot carry it.
    """
    if not users:
        return {}
    try:
        enabled = resolve_enabled_categories(shell, announce=False)
        cache = QueueRunCache()
        inputs = resolve_account_inputs(shell, domain, list(users), cache=cache, enabled=enabled)
        queues = build_queues(inputs, enabled_categories=enabled)
        out: dict[str, list[tuple[str, str]]] = {}
        for queue in queues:
            pairs = [
                (c.password, c.category.value)
                for c in queue.candidates[:QUEUE_PASSES_PER_RUN]
                if c.password
            ]
            if pairs:
                out[queue.username] = pairs
        return out
    except Exception as exc:  # noqa: BLE001 - the crack runs without the dedup
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return {}


def _history_key(candidate: Candidate) -> str:
    """The password a candidate is recorded under in the spray history."""
    from adscan_internal.cli import spraying  # noqa: PLC0415

    if candidate.category == SprayCategory.BLANK:
        return spraying.BLANK_PASSWORD_SENTINEL
    return candidate.password


def _history_variants(username: str, candidate: Candidate) -> list[str]:
    """Every recorded form that means this candidate was already tried.

    Username-as-password counts as covered by any case mode the by-type pass
    used (as-is, lower, capitalised), exactly like its coverage row did.
    """
    if candidate.category == SprayCategory.USERASPASS:
        return list(dict.fromkeys((username, username.lower(), username.capitalize())))
    return [_history_key(candidate)]


def plan_queue_pass(
    shell: Any,
    domain: str,
    inputs: list[AccountSprayInputs],
    *,
    enabled: frozenset[SprayCategory],
    priority: tuple[SprayCategory, ...] = (),
) -> QueuePassPlan:
    """The next pass: each account's first candidate it has not been tried with.

    Already-tried candidates (any run, read from the spray history) are dropped
    from each account's queue, then ``pass_combos(queues, 0)`` takes the head of
    every queue, so a pass is at most one combo per account and a resumed run
    continues where the previous one stopped.
    """
    from adscan_internal.cli import spraying  # noqa: PLC0415

    queues = build_queues(inputs, enabled_categories=enabled, priority=priority)
    probe: list[tuple[str, str]] = []
    for queue in queues:
        for candidate in queue.candidates:
            probe.extend((queue.username, form) for form in _history_variants(queue.username, candidate))
    tried = {
        (str(u).casefold(), p)
        for (u, p) in spraying.find_already_attempted_combos(shell, domain=domain, combos=probe)
    }
    # The credential testing ledger knows each account's password epoch: for an
    # account it holds, IT decides what was already tried (a changed password
    # is tried again from the start, an unchanged one keeps what an earlier
    # scan sent). The spray history, which carries no epoch, decides only for
    # the accounts the ledger has never seen.
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        filter_tried_spray_candidates,
        ledger_decides_accounts,
    )

    ledger_accounts = ledger_decides_accounts(shell, domain, [q.username for q in queues])
    by_user: dict[str, list[Candidate]] = {}
    for queue in queues:
        key = queue.username.casefold()
        if key in ledger_accounts:
            by_user[queue.username] = list(queue.candidates)
            continue
        by_user[queue.username] = [
            candidate
            for candidate in queue.candidates
            if not any((key, form) in tried for form in _history_variants(queue.username, candidate))
        ]
    by_user, _spared = filter_tried_spray_candidates(
        shell, domain, by_user, password_of=lambda candidate: candidate.password
    )
    fresh = [AccountQueue(username=q.username, candidates=tuple(by_user.get(q.username, ()))) for q in queues]
    combos = tuple(pass_combos(fresh, 0))
    remaining: dict[str, int] = {}
    for queue in fresh:
        for candidate in queue.candidates[1:]:
            remaining[candidate.category.value] = remaining.get(candidate.category.value, 0) + 1
    return QueuePassPlan(combos=combos, remaining=remaining)


def describe_categories(counts: dict[str, int]) -> str:
    """``"410 season + year of last change, 102 username as password"`` (counts only)."""
    labels = {category.value: CATEGORY_LABEL[category] for category in SprayCategory}
    order = {category.value: index for index, category in enumerate(SprayCategory)}
    parts = [
        f"{count} {labels.get(value, value)}"
        for value, count in sorted(counts.items(), key=lambda item: order.get(item[0], 99))
        if count
    ]
    return ", ".join(parts)


def _pass_summary_table(plan: QueuePassPlan) -> Any:
    from rich.table import Table  # noqa: PLC0415

    table = Table(show_edge=False, pad_edge=False, box=None, padding=(0, 2, 0, 0))
    table.add_column("Category", style="bold")
    table.add_column("This pass", justify="right")
    table.add_column("Still queued", justify="right", style="dim")
    this_pass = plan.by_category()
    for category in SprayCategory:
        now = this_pass.get(category.value, 0)
        later = plan.remaining.get(category.value, 0)
        if now or later:
            table.add_row(CATEGORY_LABEL[category], str(now), str(later))
    return table


#: The pre-pass review's actions, in menu order (the first is the default).
REVIEW_RUN = "Run this pass"
REVIEW_LEAVE_OUT = "Leave a category out of this run"
REVIEW_RAISE = "Try a category first"
REVIEW_STOP = "Stop password spraying"
_REVIEW_ACTIONS = (REVIEW_RUN, REVIEW_LEAVE_OUT, REVIEW_RAISE, REVIEW_STOP)


def review_pass(
    shell: Any,
    *,
    pass_number: int,
    plan: QueuePassPlan,
    cache: QueueRunCache,
    replan,
) -> tuple[bool, QueuePassPlan]:
    """The operator's pre-pass review (``adscan start`` only).

    Shows the pass broken down by category, counts only, then asks what to do:
    run it (the default and recommended choice), leave a category out of the
    rest of this run, try a category first for the rest of this run, or stop.
    Leaving out or raising a category replans the pass and asks again; neither
    ever adds an attempt (a raised category only moves a candidate forward).

    Args:
        shell: The active shell (its selector auto-resolves to the default).
        pass_number: 1-based pass index.
        plan: The planned pass.
        cache: The run memo, which keeps the operator's choices.
        replan: ``() -> QueuePassPlan`` with the cache's current choices.

    Returns:
        ``(run, plan)``: whether to run, and the plan to run.
    """
    from adscan_internal.rich_output import print_panel  # noqa: PLC0415

    while True:
        if not plan.combos:
            return True, plan
        print_panel(
            _pass_summary_table(plan),
            title=f"[bold]Spray pass {pass_number}: {len(plan.combos)} account(s), one password each[/bold]",
            expand=False,
        )
        idx = _prompt_events.ask_as("spray_queue.review_pass.spray_pass_next", shell._questionary_select)(  # noqa: SLF001
            f"Spray pass {pass_number}: what next?", list(_REVIEW_ACTIONS), default_idx=0
        )
        action = _REVIEW_ACTIONS[idx] if isinstance(idx, int) and 0 <= idx < len(_REVIEW_ACTIONS) else REVIEW_STOP
        if action == REVIEW_RUN:
            return True, plan
        if action == REVIEW_STOP:
            return False, plan
        present = [c for c in SprayCategory if plan.by_category().get(c.value) or plan.remaining.get(c.value)]
        if action == REVIEW_RAISE:
            present = [c for c in present if c not in cache.priority[:1]]
        if not present:
            continue
        pick = _prompt_events.ask_as("spray_queue.review_pass.category", shell._questionary_select)(  # noqa: SLF001
            "Which category?", [CATEGORY_LABEL[c] for c in present], default_idx=0
        )
        if not isinstance(pick, int) or not 0 <= pick < len(present):
            continue
        category = present[pick]
        if action == REVIEW_LEAVE_OUT:
            cache.operator_off.add(category)
            cache.priority = tuple(c for c in cache.priority if c != category)
            print_info(f"Left out of this run: {CATEGORY_LABEL[category]}.")
        else:
            cache.priority = (category, *(c for c in cache.priority if c != category))
            print_info(f"Tried first for the rest of this run: {CATEGORY_LABEL[category]}.")
        plan = replan()


@dataclass
class AccountQueueRunResult:
    """What one spraying run did.

    ``status``: ``no_data`` (no user list or eligibility could be read before the
    first pass), ``no_eligible`` (no account was eligible for the first pass),
    ``done`` (the queues ran out, no account was eligible, or the
    pass budget was spent), ``stopped`` (the operator stopped the step),
    ``compromised`` (the domain was compromised by this spray), or ``cancelled``
    (the operator declined a pass).
    """

    status: str = "done"
    passes: int = 0
    attempted: int = 0
    eligibility: Any = None
    not_run_by_category: dict[str, int] = field(default_factory=dict)


def run_account_queue(
    shell: "SprayShell",
    domain: str,
    *,
    interactive: bool,
    spray_step: Any,
    entered_pwned: bool,
) -> AccountQueueRunResult:
    """Spend this run's spray attempts per account, one candidate per pass.

    Args:
        shell: The active shell.
        domain: Target domain.
        interactive: ``adscan start`` (the operator confirms each pass).
        spray_step: The open scan-control step of the spraying phase.
        entered_pwned: Whether the domain was already compromised when the phase
            started (only a compromise BY this spray stops the run).

    Returns:
        The run summary.
    """
    from adscan_internal.cli import spraying  # noqa: PLC0415

    result = AccountQueueRunResult()
    enabled = resolve_enabled_categories(shell)
    if not enabled:
        print_info(
            "Password spraying skipped: the scan policy keeps every spray category off."
        )
        return result

    cache = QueueRunCache()
    last_remaining: dict[str, int] = {}
    budget_spent = False
    for pass_index in range(QUEUE_PASSES_PER_RUN):
        if spray_step.should_stop():
            result.status = "stopped"
            break
        if not entered_pwned and spraying._domain_is_pwned(shell, domain):  # noqa: SLF001
            print_info(spraying._spray_stopped_on_compromise_note(domain))  # noqa: SLF001
            result.status = "compromised"
            break
        outcome = spraying.spraying_with_account_queue_pass(
            shell,
            domain,
            pass_number=pass_index + 1,
            enabled=enabled,
            cache=cache,
            interactive=interactive,
        )
        if outcome.eligibility is not None:
            result.eligibility = outcome.eligibility
        if outcome.status == "no_data":
            if pass_index == 0:
                result.status = "no_data"
            break
        if outcome.status == "cancelled":
            result.status = "cancelled"
            break
        if outcome.status == "no_eligible":
            if pass_index == 0:
                result.status = "no_eligible"
            break
        last_remaining = dict(outcome.remaining)
        if outcome.attempted <= 0:
            break
        result.passes += 1
        result.attempted += outcome.attempted
        try:
            spray_step.progress(done=result.passes)
        except Exception:  # noqa: BLE001 — progress is cosmetic
            pass
        if pass_index == QUEUE_PASSES_PER_RUN - 1:
            budget_spent = True

    if budget_spent and last_remaining:
        result.not_run_by_category = last_remaining
        print_info(
            f"Spray budget for this run spent ({QUEUE_PASSES_PER_RUN} passes). Candidates "
            f"left for a later run: {describe_categories(last_remaining)}."
        )
    print_info_debug(
        f"[spray-queue] {mark_sensitive(domain, 'domain')}: {result.passes} pass(es), "
        f"{result.attempted} attempt(s), status={result.status}"
    )
    return result


__all__ = [
    "queue_candidates_for_accounts",
    "AccountQueueRunResult",
    "CATEGORY_LABEL",
    "QueuePassPlan",
    "QueueRunCache",
    "describe_categories",
    "plan_queue_pass",
    "resolve_account_inputs",
    "resolve_enabled_categories",
    "review_pass",
    "run_account_queue",
]
