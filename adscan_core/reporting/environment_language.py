"""How the environment language profile is worded, for the operator, the report and the web.

One wording, so the operator line, the report's method section and the web
platform say the same thing about which languages ran and why. The profile is
stored as plain data (``EnvironmentLanguageProfile.to_dict()``, carried in the
``cracking_coverage`` block as ``language_profile``); this module renders it in
the active report language (English by default, which is what the operator
line uses).

Each language that ran says whether it was detected, chosen or both, and the
evidence behind a detection ("country FR from telephone codes on 412 users").
A language detected but not used says why: the choice limits the languages, or
only three detected languages run. Nothing here names a person or a password.

Pure logic; safe for the LITE runtime, the PRO renderer and the web backend.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from adscan_core.reporting.i18n import format_int, gettext, gettext_noop, tr, trn
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.i18n.formatting import join_clauses

#: Report names of every language a profile can name (the directory-locale
#: registry and English), marked so the deliverable translates them. A language
#: without an entry is named by its English registry label.
LANGUAGE_REPORT_LABELS: dict[str, str] = {
    "en": gettext_noop("English"),
    "es": gettext_noop("Spanish"),
    "ca": gettext_noop("Catalan"),
    "eu": gettext_noop("Basque"),
    "pt": gettext_noop("Portuguese"),
    "fr": gettext_noop("French"),
    "it": gettext_noop("Italian"),
    "de": gettext_noop("German"),
    "nl": gettext_noop("Dutch"),
    "pl": gettext_noop("Polish"),
    "sv": gettext_noop("Swedish"),
    "fi": gettext_noop("Finnish"),
    "zh-tw": gettext_noop("Traditional Chinese (Taiwan)"),
    "zh-cn": gettext_noop("Simplified Chinese"),
    "ja": gettext_noop("Japanese"),
    "ko": gettext_noop("Korean"),
    "ru": gettext_noop("Russian"),
    "ar": gettext_noop("Arabic"),
    "hi": gettext_noop("Hindi"),
    "el": gettext_noop("Greek"),
    "he": gettext_noop("Hebrew"),
    "th": gettext_noop("Thai"),
}


def language_label(code: str, fallback: str = "") -> str:
    """The report's name for a profile language code."""
    label = LANGUAGE_REPORT_LABELS.get(str(code or "").lower())
    return gettext(label) if label else (fallback or str(code or ""))


def _count(item: Mapping[str, Any]) -> int:
    try:
        return max(int(item.get("count") or 0), 0)
    except (TypeError, ValueError):
        return 0


def evidence_phrase(item: Mapping[str, Any]) -> str:
    """One piece of evidence, worded (``country FR from telephone codes on 412 users``)."""
    kind = str(item.get("class") or "")
    n = _count(item)
    country = str(item.get("country") or "")
    if kind == "user_language":
        return trn(
            "language setting {tag} on {n} user",
            "language setting {tag} on {n} users",
            n,
            tag=str(item.get("tag") or ""),
            n=format_int(n),
        )
    if kind == "cracked_passwords":
        return trn(
            "{n} recovered password", "{n} recovered passwords", n, n=format_int(n)
        )
    if kind == "script":
        return trn(
            "its script in {n} name or description",
            "its script in {n} names and descriptions",
            n,
            n=format_int(n),
        )
    if kind == "text_language":
        return trn(
            "{n} description, title or OU name in it",
            "{n} descriptions, titles and OU names in it",
            n,
            n=format_int(n),
        )
    if kind == "country":
        source = str(item.get("source") or "")
        if source == "phone":
            return trn(
                "country {country} from telephone codes on {n} user",
                "country {country} from telephone codes on {n} users",
                n,
                country=country,
                n=format_int(n),
            )
        if source == "city":
            return trn(
                "country {country} from the city on {n} user",
                "country {country} from the city on {n} users",
                n,
                country=country,
                n=format_int(n),
            )
        if source == "postal_code":
            return trn(
                "country {country} from the postal code on {n} user",
                "country {country} from the postal code on {n} users",
                n,
                country=country,
                n=format_int(n),
            )
        if source == "mail_domain":
            return trn(
                "country {country} from the mail domain on {n} user",
                "country {country} from the mail domain on {n} users",
                n,
                country=country,
                n=format_int(n),
            )
        return trn(
            "country {country} from the country field on {n} user",
            "country {country} from the country field on {n} users",
            n,
            country=country,
            n=format_int(n),
        )
    if kind == "domain_suffix":
        return tr("the domain suffix names {country}", country=country)
    if kind == "install_language":
        return tr("the built-in account names")
    if kind == "ou_city":
        return trn(
            "{n} OU named after a city in {country}",
            "{n} OUs named after cities in {country}",
            n,
            country=country,
            n=format_int(n),
        )
    if kind == "name_corpus":
        return tr("the user name corpus")
    return ""


def language_reason(entry: Mapping[str, Any], *, limit: int = 4) -> str:
    """The evidence behind one language, joined (``""`` when there is none)."""
    phrases: list[str] = []
    for item in entry.get("evidence") or ():
        if not isinstance(item, Mapping):
            continue
        phrase = evidence_phrase(item)
        if phrase and phrase not in phrases:
            phrases.append(phrase)
        if len(phrases) >= limit:
            break
    return join_clauses(phrases)


def _share(entry: Mapping[str, Any]) -> int:
    try:
        return int(round(float(entry.get("share") or 0.0) * 100))
    except (TypeError, ValueError):
        return 0


def _entries(profile: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [e for e in profile.get("entries") or () if isinstance(e, Mapping)]


def _chooser(profile: Mapping[str, Any]) -> str:
    source = str(profile.get("choice_source") or "")
    if source == "run":
        return tr("this run")
    if source == "operator":
        return tr("an earlier answer of the operator")
    return tr("the scan policy")


def run_language_phrase(entry: Mapping[str, Any], profile: Mapping[str, Any]) -> str:
    """One language that ran, with why (``French 38% (detected: ...)``)."""
    label = language_label(str(entry.get("code") or ""), str(entry.get("label") or ""))
    origin = str(entry.get("origin") or "")
    reason = language_reason(entry)
    share = _share(entry)
    if origin == "always":
        return tr("{language} (always)", language=label)
    if origin == "chosen":
        return tr(
            "{language} (chosen in {chooser})",
            language=label,
            chooser=_chooser(profile),
        )
    if origin == "both":
        return tr(
            "{language} {share}% (detected: {reason}; also chosen in {chooser})",
            language=label,
            share=share,
            reason=reason or tr("the directory"),
            chooser=_chooser(profile),
        )
    return tr(
        "{language} {share}% (detected: {reason})",
        language=label,
        share=share,
        reason=reason or tr("the directory"),
    )


def not_used_phrase(entry: Mapping[str, Any], profile: Mapping[str, Any]) -> str:
    """One language detected at the threshold that did not run, with why."""
    label = language_label(str(entry.get("code") or ""), str(entry.get("label") or ""))
    share = _share(entry)
    if str(entry.get("status") or "") == "detected_over_cap":
        return tr(
            "{language} {share}%, because only the three strongest detected languages run",
            language=label,
            share=share,
        )
    chosen = [language_label(code) for code in profile.get("chosen") or ()]
    if chosen:
        return tr(
            "{language} {share}%, because {chooser} limits languages to {chosen} and English",
            language=label,
            share=share,
            chooser=_chooser(profile),
            chosen=", ".join(chosen),
        )
    return tr(
        "{language} {share}%, because {chooser} limits languages to English",
        language=label,
        share=share,
        chooser=_chooser(profile),
    )


def ran_entries(profile: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The entries of the languages that ran."""
    return _ran(profile)


def not_used_entries(profile: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The entries detected at the threshold that did not run."""
    return _not_used(profile)


def _ran(profile: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [e for e in _entries(profile) if str(e.get("status") or "") == "run"]


def _not_used(profile: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [
        e
        for e in _entries(profile)
        if str(e.get("status") or "") in {"detected_not_used", "detected_over_cap"}
    ]


def profile_statement(profile: Any) -> str:
    """The client sentence: which languages the candidates covered and why.

    ``""`` when only English ran and nothing was detected but left out:
    nothing beyond the default needs saying.
    """
    if not isinstance(profile, Mapping):
        return ""
    ran = [e for e in _ran(profile) if str(e.get("code") or "") != "en"]
    left = _not_used(profile)
    parts: list[str] = []
    if ran:
        parts.append(
            tr(
                "Besides English, the password candidates covered {languages}.",
                languages=join_clauses(run_language_phrase(e, profile) for e in ran),
            )
        )
    if left:
        parts.append(
            tr(
                "Detected but not used: {languages}.",
                languages=join_clauses(not_used_phrase(e, profile) for e in left),
            )
        )
    return join_sentences(parts)


def profile_report_entries(profile: Any) -> list[dict[str, Any]]:
    """The structured rows the report and the web show: one per language that ran or was left out."""
    if not isinstance(profile, Mapping):
        return []
    rows: list[dict[str, Any]] = []
    for entry in (*_ran(profile), *_not_used(profile)):
        rows.append(
            {
                "code": str(entry.get("code") or ""),
                "label": language_label(
                    str(entry.get("code") or ""), str(entry.get("label") or "")
                ),
                "share": _share(entry),
                "origin": str(entry.get("origin") or ""),
                "status": str(entry.get("status") or ""),
                "reason": language_reason(entry),
            }
        )
    return rows


def compact_profile(profile: Any) -> dict[str, Any] | None:
    """The part of a profile the report block carries: what ran and what was left out.

    Drops the below-threshold scores and the sample size; keeps the evidence
    counts (never a name or a password), the mode and the choice.
    """
    if not isinstance(profile, Mapping):
        return None
    keep = [*_ran(profile), *_not_used(profile)]
    return {
        "entries": [dict(entry) for entry in keep],
        "mode": str(profile.get("mode") or "automatic"),
        "chosen": [str(code) for code in profile.get("chosen") or ()],
        "choice_source": str(profile.get("choice_source") or ""),
        "countries": [
            list(item)
            for item in profile.get("countries") or ()
            if isinstance(item, Sequence)
        ],
    }


__all__ = [
    "LANGUAGE_REPORT_LABELS",
    "compact_profile",
    "evidence_phrase",
    "language_label",
    "language_reason",
    "not_used_phrase",
    "not_used_entries",
    "ran_entries",
    "profile_report_entries",
    "profile_statement",
    "run_language_phrase",
]
