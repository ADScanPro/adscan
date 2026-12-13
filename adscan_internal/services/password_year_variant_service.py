"""Password year-rollover suggestion helpers.

These helpers keep failed credential repair logic separate from the interactive
credential verification flow. The first supported signal is BloodHound
``pwdlastset`` data: when a password contains a clear year and the target user
changed their password in a later year, ADscan can offer one same-user retry with
the year replaced.

The year-token primitives (extraction, replacement, epoch-to-date) are the SSOT
in ``adscan_core.password_patterns.years`` and are re-exported here so this
module's API and its tests keep working. There must be exactly one year detector
in the tree (guard:
``tests/unit/core/test_password_year_detector_single_ssot.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from adscan_internal import telemetry
from adscan_internal.rich_output import mark_sensitive, print_info_debug
from adscan_core.rich_output import print_exception
from adscan_core.password_patterns.years import (
    PasswordYearCandidate,
    PasswordYearTokenKind,
    epoch_seconds_to_year,
    epoch_seconds_to_year_month,
    extract_password_year_candidates,
    extract_password_years,
    replace_password_year,
    replace_password_year_candidate,
)

PwdLastSetSource = Literal["bloodhound"]

__all__ = [
    "PasswordYearCandidate",
    "PasswordYearTokenKind",
    "PasswordYearVariantSuggestion",
    "PwdLastSetSource",
    "build_pwdlastset_year_variant",
    "epoch_seconds_to_year",
    "epoch_seconds_to_year_month",
    "extract_password_year_candidates",
    "extract_password_years",
    "replace_password_year",
    "replace_password_year_candidate",
    "resolve_bloodhound_pwdlastset_year",
    "resolve_password_year_variant_suggestion",
]


@dataclass(frozen=True)
class PasswordYearVariantSuggestion:
    """Suggested same-user password retry derived from ``pwdLastSet``."""

    original_password: str
    suggested_password: str
    original_year: int
    pwdlastset_year: int
    username: str
    source: PwdLastSetSource
    token_kind: PasswordYearTokenKind = "four_digit"


def build_pwdlastset_year_variant(
    *,
    password: str,
    username: str,
    pwdlastset_year: int | None,
    source: PwdLastSetSource,
) -> PasswordYearVariantSuggestion | None:
    """Build a year-rollover suggestion when the signal is unambiguous.

    Args:
        password: Failed password candidate.
        username: Target username.
        pwdlastset_year: Year derived from the user's password last-set value.
        source: Source used for the ``pwdLastSet`` signal.

    Returns:
        A suggestion, or ``None`` when no safe single retry should be offered.
    """
    if pwdlastset_year is None:
        return None

    candidates = extract_password_year_candidates(password)
    if len(candidates) != 1:
        return None

    candidate = candidates[0]
    original_year = candidate.year
    if pwdlastset_year <= original_year:
        return None

    suggested_password = replace_password_year_candidate(password, candidate, pwdlastset_year)
    if not suggested_password or suggested_password == password:
        return None

    return PasswordYearVariantSuggestion(
        original_password=password,
        suggested_password=suggested_password,
        original_year=original_year,
        pwdlastset_year=pwdlastset_year,
        username=username,
        source=source,
        token_kind=candidate.kind,
    )


def resolve_bloodhound_pwdlastset_year(
    shell: Any,
    *,
    domain: str,
    username: str,
) -> int | None:
    """Resolve one user's ``pwdLastSet`` year from BloodHound.

    Args:
        shell: Active shell exposing graph service access.
        domain: Target domain.
        username: SAM account name.

    Returns:
        Password-last-set year, or ``None`` when unavailable.
    """
    try:
        service_getter = getattr(shell, "_get_graph_service", None)
        if not callable(service_getter):
            return None
        service = service_getter()
        records = service.get_password_last_change(domain, user=username)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(
            "[password-year-variant] Graph pwdLastSet lookup failed for "
            f"{mark_sensitive(username, 'user')}@{mark_sensitive(domain, 'domain')}: {exc}"
        )
        return None

    if not isinstance(records, list):
        return None
    for record in records:
        if not isinstance(record, dict):
            continue
        record_user = str(record.get("samaccountname") or "").strip()
        if record_user and record_user.casefold() != username.strip().casefold():
            continue
        year = epoch_seconds_to_year(record.get("pwdlastset"))
        if year is not None:
            return year
    return None


def resolve_password_year_variant_suggestion(
    shell: Any,
    *,
    domain: str,
    username: str,
    password: str,
) -> PasswordYearVariantSuggestion | None:
    """Resolve a same-user password year-rollover suggestion.

    Args:
        shell: Active shell.
        domain: Target domain.
        username: Target username.
        password: Failed password candidate.

    Returns:
        Suggestion when ``pwdLastSet`` supports a later-year retry.
    """
    pwdlastset_year = resolve_bloodhound_pwdlastset_year(
        shell,
        domain=domain,
        username=username,
    )
    return build_pwdlastset_year_variant(
        password=password,
        username=username,
        pwdlastset_year=pwdlastset_year,
        source="bloodhound",
    )
