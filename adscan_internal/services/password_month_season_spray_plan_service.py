"""Adaptive month/season + year spraying plan helpers.

For an authenticated (``type=audit``) engagement, each user's ``pwdLastSet``
tells us the month and year they last changed their password. Forced-rotation
policies push users toward ``<current-period><year>`` passwords, so the single
strongest guess per user is the month/season word of *their* last change plus
that year (``March2026``, ``Spring2026``, ``Verano2026``).

This mirrors :mod:`password_year_spray_plan_service`: it reuses the lockout-aware
eligible-user set and produces exactly ONE combo per eligible user, preserving
the anti-lockout safety boundary. Language and symbol variants live in
:mod:`password_month_season_generator`; this planner selects the single
highest-priority candidate per user so a spray never spends more than one
attempt per account.

Per account (spec 2026-11-18 §4.6), from that account's own record:

* **Date.** ``pwdLastSet``'s month and year. When the password was never changed
  since the account was created (``pwdLastSet`` is 0, "must change at next
  logon", or within :data:`INITIAL_PASSWORD_WINDOW_SECONDS` of ``whenCreated``),
  the date is ``whenCreated``'s: the helpdesk set that password the day it
  created the account, and the combo is marked ``initial_password``.
* **Language.** The account's own language setting, else its country's main
  language, else the profile's order. A language changes WHICH word the
  account gets, never how many attempts.
* **Season.** In the hemisphere of the account's country (else the domain's
  dominant country), and none at all where seasons are not named.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Any, Literal, Mapping

from adscan_internal import telemetry
from adscan_internal.rich_output import mark_sensitive, print_info_debug
from adscan_internal.services.password_month_season_generator import (
    generate_month_season_variations,
    languages_with_calendar_words,
)
from adscan_internal.services.password_year_variant_service import (
    epoch_seconds_to_year_month,
)
from adscan_core.rich_output import print_exception


PwdLastSetSource = Literal["bloodhound"]
_BLOODHOUND_PWDLASTSET_USER_CHUNK_SIZE = 500

#: A password set within this long of the account's creation was set when the
#: account was created (the helpdesk's initial password).
INITIAL_PASSWORD_WINDOW_SECONDS = 2 * 24 * 3600

_GENERALIZED_TIME_RE = re.compile(r"^(\d{4})-?(\d{2})-?(\d{2})[ T]?(\d{2})?:?(\d{2})?:?(\d{2})?")


@dataclass(frozen=True)
class AccountCalendarContext:
    """What one account's own record says for its month/season guess.

    Attributes:
        year: Year of the date the guess is built from.
        month: Month of that date.
        initial_password: ``True`` when the date is the account's creation
            (its password was never changed).
        language: The account's own language hint (a profile code), or ``""``.
        hemisphere: ``N`` or ``S``.
        uses_seasons: Whether the account's country names seasons.
    """

    year: int
    month: int
    initial_password: bool = False
    language: str = ""
    hemisphere: str = "N"
    uses_seasons: bool = True


def when_created_epoch(value: object) -> int | None:
    """``whenCreated`` (generalized time or ISO text, or epoch seconds) as UTC epoch seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value) if value > 0 else None
    match = _GENERALIZED_TIME_RE.match(str(value).strip())
    if not match:
        return None
    parts = [int(group) if group else 0 for group in match.groups()]
    try:
        return int(datetime(*parts, tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def account_calendar_context(
    record: Mapping[str, Any],
    *,
    known_languages: tuple[str, ...] = (),
    default_hemisphere: str = "N",
    default_uses_seasons: bool = True,
) -> AccountCalendarContext | None:
    """The month/season context of one account, or ``None`` when it carries no date.

    ``record`` is a flattened inventory user record (the properties the
    collector stamps: ``pwdlastset``, ``whencreated``, ``preferredlanguage``,
    ``msexchuserculture``, ``country``...). Names are never read here.
    """
    from adscan_core.directory_locale.profile import account_country, culture_language  # noqa: PLC0415

    created = when_created_epoch(record.get("whencreated"))
    raw = record.get("pwdlastset")
    try:
        changed = int(raw) if raw is not None and str(raw).strip() != "" else None
    except (TypeError, ValueError):
        changed = None
    initial = False
    epoch: int | None
    if changed == 0 and created is not None:
        epoch, initial = created, True
    elif changed is not None and changed > 0:
        epoch = changed
        if created is not None and abs(changed - created) <= INITIAL_PASSWORD_WINDOW_SECONDS:
            epoch, initial = created, True
    else:
        return None
    year_month = epoch_seconds_to_year_month(epoch)
    if year_month is None:
        return None
    found, _source = account_country(record)
    language = culture_language(
        record.get("preferredlanguage") or record.get("msexchuserculture"), known_languages
    )
    if not language and found is not None:
        shares = found.language_shares()
        language = shares[0][0] if shares else ""
    return AccountCalendarContext(
        year=year_month[0],
        month=year_month[1],
        initial_password=initial,
        language=language,
        hemisphere=found.hemisphere if found is not None else default_hemisphere,
        uses_seasons=found.uses_seasons if found is not None else default_uses_seasons,
    )


@dataclass(frozen=True)
class AdaptiveMonthSeasonCombo:
    """One per-user month/season password combo derived from a pwdLastSet date."""

    username: str
    password: str
    pwdlastset_year: int
    pwdlastset_month: int
    rule: str
    source: PwdLastSetSource
    language: str = ""
    initial_password: bool = False


@dataclass(frozen=True)
class AdaptiveMonthSeasonPlan:
    """Adaptive month/season spray plan for eligible users (one combo each)."""

    combos: tuple[AdaptiveMonthSeasonCombo, ...]
    languages: tuple[str, ...]
    source: PwdLastSetSource


def build_adaptive_month_season_plan(
    *,
    users: list[str],
    pwdlastset_dates_by_user: Mapping[str, tuple[int, int] | AccountCalendarContext],
    languages: tuple[str, ...] = ("en",),
    source: PwdLastSetSource = "bloodhound",
    kinds: tuple[str, ...] = ("month", "season"),
) -> AdaptiveMonthSeasonPlan | None:
    """Build one month/season combo per eligible user from their own dates.

    The safety boundary is one generated combo per eligible user: the single
    highest-priority candidate for that user. A second language is a second
    pass through the spray eligibility SSOT, never a second combo here.

    Args:
        users: Eligible users from the lockout-aware spraying planner.
        pwdlastset_dates_by_user: Lowercase username to ``(year, month)`` or to
            an :class:`AccountCalendarContext` (its own language, hemisphere and
            whether its date is the creation date).
        languages: The profile's language order, used after the account's own
            language.
        source: Source used for the dates.
        kinds: Which candidate kinds to consider (``"month"`` / ``"season"``).
            Symbols are intentionally excluded from the threshold spray flow
            (``Word+Year`` only).

    Returns:
        Adaptive plan, or ``None`` when no eligible user has a usable date.
    """
    combos: list[AdaptiveMonthSeasonCombo] = []
    seen_users: set[str] = set()
    for raw_user in users:
        username = str(raw_user or "").strip()
        if not username:
            continue
        user_key = username.casefold()
        if user_key in seen_users:
            continue
        seen_users.add(user_key)
        date = pwdlastset_dates_by_user.get(user_key)
        if date is None:
            continue
        if isinstance(date, AccountCalendarContext):
            context = date
        else:
            context = AccountCalendarContext(year=int(date[0]), month=int(date[1]))
        account_languages = languages_with_calendar_words(
            tuple(dict.fromkeys(code for code in (context.language, *languages) if code))
        ) or ("en",)
        candidates = generate_month_season_variations(
            month=context.month,
            year=context.year,
            languages=account_languages,
            include_symbols=False,
            kinds=kinds,
            hemisphere=context.hemisphere,
            uses_seasons=context.uses_seasons,
        )
        if not candidates:
            continue
        # One combo per user: the single strongest candidate.
        top = candidates[0]
        combos.append(
            AdaptiveMonthSeasonCombo(
                username=username,
                password=top.password,
                pwdlastset_year=context.year,
                pwdlastset_month=context.month,
                rule=top.rule,
                source=source,
                language=top.language,
                initial_password=context.initial_password,
            )
        )

    if not combos:
        return None
    return AdaptiveMonthSeasonPlan(
        combos=tuple(combos),
        languages=languages,
        source=source,
    )


def resolve_bloodhound_pwdlastset_dates(
    shell: Any,
    *,
    domain: str,
    users: list[str],
) -> dict[str, tuple[int, int]]:
    """Resolve ``(year, month)`` of each user's last password change.

    Args:
        shell: Active shell exposing graph service access.
        domain: Target domain.
        users: Eligible users to resolve.

    Returns:
        Mapping keyed by lowercase username to ``(year, month)``.
    """
    wanted_users = {str(user or "").strip().casefold() for user in users}
    wanted_users.discard("")
    if not wanted_users:
        return {}

    try:
        service_getter = getattr(shell, "_get_graph_service", None)
        if not callable(service_getter):
            return {}
        service = service_getter()
        records: list[dict[str, Any]] = []
        wanted_user_list = sorted(wanted_users)
        for start in range(0, len(wanted_user_list), _BLOODHOUND_PWDLASTSET_USER_CHUNK_SIZE):
            chunk = wanted_user_list[start : start + _BLOODHOUND_PWDLASTSET_USER_CHUNK_SIZE]
            chunk_records = service.get_password_last_change(domain, users=chunk)
            if isinstance(chunk_records, list):
                records.extend(record for record in chunk_records if isinstance(record, dict))
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[adaptive-month-season-spray] pwdLastSet batch lookup failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )
        return {}

    dates_by_user: dict[str, tuple[int, int]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        username = str(record.get("samaccountname") or "").strip()
        user_key = username.casefold()
        if user_key not in wanted_users:
            continue
        year_month = epoch_seconds_to_year_month(record.get("pwdlastset"))
        if year_month is None:
            continue
        dates_by_user[user_key] = year_month
    return dates_by_user


def resolve_account_calendar_contexts(
    shell: Any,
    *,
    domain: str,
    users: list[str],
    profile: Any = None,
) -> dict[str, AccountCalendarContext]:
    """Each eligible user's month/season context, from the user inventory.

    Keyed by lowercase username. A user whose record carries no usable date is
    absent (the caller falls back to the current period).
    """
    wanted_users = {str(user or "").strip().casefold() for user in users}
    wanted_users.discard("")
    if not wanted_users:
        return {}
    known = tuple(getattr(entry, "code", "") for entry in getattr(profile, "entries", ()) or ())
    from adscan_core.directory_locale import directory_locales  # noqa: PLC0415

    known = tuple(dict.fromkeys((*known, "en", *(loc.code.lower() for loc in directory_locales()))))
    default_hemisphere = str(getattr(profile, "hemisphere", "N") or "N")
    default_seasons = bool(getattr(profile, "uses_seasons", True))
    try:
        service_getter = getattr(shell, "_get_graph_service", None)
        if not callable(service_getter):
            return {}
        service = service_getter()
        out: dict[str, AccountCalendarContext] = {}
        wanted_user_list = sorted(wanted_users)
        for start in range(0, len(wanted_user_list), _BLOODHOUND_PWDLASTSET_USER_CHUNK_SIZE):
            chunk = wanted_user_list[start : start + _BLOODHOUND_PWDLASTSET_USER_CHUNK_SIZE]
            records = service.get_password_last_change(domain, users=chunk)
            for record in records if isinstance(records, list) else ():
                if not isinstance(record, dict):
                    continue
                user_key = str(record.get("samaccountname") or "").strip().casefold()
                if user_key not in wanted_users:
                    continue
                context = account_calendar_context(
                    record,
                    known_languages=known,
                    default_hemisphere=default_hemisphere,
                    default_uses_seasons=default_seasons,
                )
                if context is not None:
                    out[user_key] = context
        return out
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[adaptive-month-season-spray] account context lookup failed for "
            f"{mark_sensitive(domain, 'domain')}: {exc}"
        )
        return {}


def resolve_adaptive_month_season_plan(
    shell: Any,
    *,
    domain: str,
    users: list[str],
    languages: tuple[str, ...] = ("en",),
    kinds: tuple[str, ...] = ("month", "season"),
    profile: Any = None,
) -> AdaptiveMonthSeasonPlan | None:
    """Resolve an adaptive month/season plan for eligible users.

    Args:
        shell: Active shell.
        domain: Target domain.
        users: Lockout-eligible users.
        languages: The profile's language order.
        kinds: Which candidate kinds to consider (``"month"`` / ``"season"``).
        profile: The environment language profile (hemisphere and season
            defaults for accounts without a country).

    Returns:
        Adaptive plan based on each account's own record, or ``None``.
    """
    contexts = resolve_account_calendar_contexts(shell, domain=domain, users=users, profile=profile)
    return build_adaptive_month_season_plan(
        users=users,
        pwdlastset_dates_by_user=contexts,
        languages=languages,
        source="bloodhound",
        kinds=kinds,
    )
