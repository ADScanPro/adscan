"""Client-facing phrase for a password-spray category.

A spraying hit records a stable ``notes.spray_category`` on its attack-graph edge
(``attack_graph_service.upsert_password_spray_entry_edge``). The PDF report and
the web CTEM edge-detail panel both turn that key into ONE client sentence
through :func:`spray_category_client_phrase`, so the two surfaces never word the
same hit differently and neither prints the raw ``mode <spray_type>`` token.

The sentence NEVER contains the password. At most it carries a generic template
with markers (``{Season}{Year}``) and only when those markers hold no client
data: a context or recovered-pattern template would embed the client's own words,
so those categories get a plain description instead.

Lives in ``adscan_core`` so both the engine report (``adscan_internal``) and the
web backend import it directly. The English source is translated when read
(``pgettext``, context ``spray_category``): the PDF rendered inside
``report_language_scope`` gets Spanish, the web backend (which opens no scope)
gets English, matching the platform UI's English-only rule.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_core.reporting.i18n.runtime import pgettext, pgettext_noop

# Stable spray-category key -> English client sentence. The key is whatever
# ``notes.spray_category`` carries (the per-account queue's categories and the
# older by-type keys). A pwdLastSet calendar category carries its generic marker;
# a context / recovered category never does (its template holds client words).
_PHRASES: dict[str, str] = {
    # Per-account queue categories.
    "default_password": pgettext_noop(
        "spray_category", "The account kept a default or previously leaked password."
    ),
    "recovered_template": pgettext_noop(
        "spray_category", "The password reused a pattern already recovered from another account."
    ),
    # A doubtful recovery tried as a low-priority template: same client meaning.
    "recovered_doubtful": pgettext_noop(
        "spray_category", "The password reused a pattern already recovered from another account."
    ),
    "pwdlastset_season": pgettext_noop(
        "spray_category",
        "The password followed the season-and-year pattern of its last change "
        "({Season}{Year}).",
    ),
    "pwdlastset_month": pgettext_noop(
        "spray_category",
        "The password followed the month-and-year pattern of its last change "
        "({Month}{Year}).",
    ),
    "context": pgettext_noop(
        "spray_category",
        "The password combined a word tied to the account or the organisation with a year.",
    ),
    "service_word": pgettext_noop(
        "spray_category", "The password was the service's own name followed by a year."
    ),
    "licensed_list": pgettext_noop(
        "spray_category", "The password appeared on a known list of common passwords."
    ),
    # Categories that keep their own edge relation, phrased for completeness.
    "useraspass": pgettext_noop("spray_category", "The account used its own username as the password."),
    "blank_password": pgettext_noop("spray_category", "The account had no password set."),
    "computer_pre2k": pgettext_noop(
        "spray_category",
        "The computer account still used its pre-Windows-2000 default password (its name).",
    ),
    # Older by-type keys, mapped onto the same sentences so a pre-queue edge reads
    # cleanly too.
    "useraspass_lower": pgettext_noop("spray_category", "The account used its own username as the password."),
    "useraspass_upper": pgettext_noop("spray_category", "The account used its own username as the password."),
    "month_year": pgettext_noop(
        "spray_category",
        "The password followed the month-and-year pattern of its last change "
        "({Month}{Year}).",
    ),
    "season_year": pgettext_noop(
        "spray_category",
        "The password followed the season-and-year pattern of its last change "
        "({Season}{Year}).",
    ),
    "reuse": pgettext_noop(
        "spray_category", "The password reused a credential already recovered in this engagement."
    ),
    "password": pgettext_noop("spray_category", "The account used a commonly guessed password."),
    "custom_password": pgettext_noop("spray_category", "The account used a commonly guessed password."),
}


def _normalize(category: str | None) -> str:
    return str(category or "").strip().lower()


def spray_category_client_phrase(category: str | None) -> str | None:
    """The client sentence for a spray ``category``, translated, or ``None``.

    Args:
        category: The edge's ``notes.spray_category`` (any case). An unknown or
            empty category returns ``None`` so the caller omits the line rather
            than inventing one.

    Returns:
        The translated client sentence, never containing the password, or
        ``None``.
    """
    english = _PHRASES.get(_normalize(category))
    if english is None:
        return None
    return pgettext("spray_category", english)


def spray_category_detail_view(graph_notes: Mapping[str, Any] | None) -> str | None:
    """The client spray sentence for an edge's notes, or ``None``.

    Reads ``spray_category`` from the ingested edge notes and returns its shared
    client phrase. The password (which the notes also carry) is never read here,
    so a spray edge's render can never leak it. ``None`` for a non-spray edge or
    an unknown category.
    """
    if not isinstance(graph_notes, Mapping):
        return None
    return spray_category_client_phrase(graph_notes.get("spray_category"))


__all__ = ["spray_category_client_phrase", "spray_category_detail_view"]
