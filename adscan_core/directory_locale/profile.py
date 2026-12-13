"""The environment language profile: which languages an estate's people use, and why.

One pure function, :func:`compute_profile`, turns what the directory says into a
weighted, multi-label profile: a share per language, the evidence behind each,
and which languages the password candidates use. Every consumer (the targeted
crack list, the spray candidates, the month/season spray, the operator line and
the report) reads it through the engine resolver
``adscan_internal.services.environment_language_profile.resolve_language_profile``;
nothing else decides a password language.

**Never assume a language.** With no signal the profile is English alone. A
language enters only because the directory, the operator or the scan policy
says so, and its entry carries the reason.

Signals, strongest first (weights in :data:`SIGNAL_WEIGHTS`):

1. **Users' language settings** (``preferredLanguage``, ``msExchUserCulture``):
   the language a person set for themselves.
2. **Recovered passwords** (once at least :data:`MIN_CRACKED_PASSWORDS` are
   classified): the password language, directly. Held in memory only.
3. **Script** of names, descriptions, OU and group names (Han split into
   Traditional and Simplified by marker characters, kana for Japanese).
4. **Language of administrative text**: descriptions, titles, departments, OU
   and group names, by each locale's function words.
5. **Country of each account**, strongest source first: ``c`` /
   ``countryCode`` / ``co``, the calling code of its telephone numbers, its city
   (``l``), its postal code format, its mail domain. Countries become languages
   through CLDR's working-language shares (``territories.py``).
6. **Domain suffix** (``.fr``, ``.com.br``).
7. **Built-in account names** (the language AD was INSTALLED in, which is not
   the language its users type).
8. **OU names that are cities** (a site per OU).
9. **Name corpus**: given names and surnames, aggregate only. A name says little
   about the language a person types passwords in, so this signal is weighted
   low, never kept per person, and never makes a language active on its own.

Scoring: each signal class ``s`` yields a distribution ``p_s`` over languages
and a coverage ``c_s`` (the fraction of the sample carrying it); ``score(L) =
sum(w_s * min(1, c_s / C_FULL) * p_s(L)) / sum(w_s * min(1, c_s / C_FULL))``.

Stdlib only.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from adscan_core.directory_locale.english import (
    ENGLISH_CODE,
    ENGLISH_EVIDENCE,
    ENGLISH_LABEL,
)
from adscan_core.directory_locale.model import DirectoryLocale, LanguageEvidence
from adscan_core.directory_locale.territories import (
    NORTH,
    Territory,
    territory,
    territory_for_city,
    territory_for_domain,
    territory_for_phone,
    territory_for_postal_code,
)

# ── Signal classes ───────────────────────────────────────────────────────────
USER_LANGUAGE = "user_language"
CRACKED_PASSWORDS = "cracked_passwords"
SCRIPT = "script"
TEXT_LANGUAGE = "text_language"
COUNTRY = "country"
DOMAIN_SUFFIX = "domain_suffix"
INSTALL_LANGUAGE = "install_language"
OU_CITY = "ou_city"
NAME_CORPUS = "name_corpus"

#: Weight of each signal class (spec 2026-11-18 §4.2, refined the same day).
SIGNAL_WEIGHTS: Mapping[str, float] = {
    USER_LANGUAGE: 1.0,
    CRACKED_PASSWORDS: 1.0,
    SCRIPT: 0.9,
    TEXT_LANGUAGE: 0.8,
    COUNTRY: 0.6,
    DOMAIN_SUFFIX: 0.4,
    INSTALL_LANGUAGE: 0.3,
    OU_CITY: 0.3,
    NAME_CORPUS: 0.3,
}

#: Where an account's country came from, strongest first.
COUNTRY_SOURCES = ("country_attribute", "phone", "city", "postal_code", "mail_domain")

#: A signal carried by this fraction of the sample counts in full.
C_FULL = 0.3
#: A detected language runs when its share reaches this...
ACTIVE_SHARE = 0.15
#: ...or this, when a high-specificity signal names it (see :func:`_high_specificity`).
SPECIFIC_SHARE = 0.05
#: Users with a direct language setting that make that signal high-specificity.
MIN_USER_LANGUAGE_ATTRS = 20
#: Recovered passwords that must be classified before they count at all.
MIN_CRACKED_PASSWORDS = 3
#: At most this many DETECTED languages run besides English; languages the
#: operator or the policy chose are never dropped by it.
MAX_DETECTED_LANGUAGES = 3
#: Enabled users sampled per domain, and OU / group texts read.
SAMPLE_CAP = 5000
TEXT_CAP = 5000

# ── Profile modes and origins ────────────────────────────────────────────────
MODE_AUTOMATIC = "automatic"
MODE_ADD = "add"
MODE_ONLY = "only"

ORIGIN_DETECTED = "detected"
ORIGIN_CHOSEN = "chosen"
ORIGIN_BOTH = "both"
ORIGIN_ALWAYS = "always"

STATUS_RUN = "run"
STATUS_NOT_USED = "detected_not_used"
STATUS_OVER_CAP = "detected_over_cap"
STATUS_BELOW = "below_threshold"

_LATIN_LIMIT = "ɏ"
_WORD_RE = re.compile(r"[a-z0-9]+")
_LETTERS_RE = re.compile(r"[^\W\d_]+")


# ── Inputs ───────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class AccountSignals:
    """What one sampled account says. Built in memory, never persisted.

    Attributes:
        culture: Its language setting (``fr-FR``), ``preferredLanguage`` first.
        country: ISO alpha-2 of its country, resolved by :func:`account_country`.
        country_source: Which of :data:`COUNTRY_SOURCES` gave the country.
        given_name: ``givenName``.
        surname: ``sn``.
        display_name: ``displayName``.
        texts: Its description, title and department.
    """

    culture: str = ""
    country: str = ""
    country_source: str = ""
    given_name: str = ""
    surname: str = ""
    display_name: str = ""
    texts: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileInputs:
    """Everything :func:`compute_profile` weighs, bounded by the caller."""

    domain: str = ""
    accounts: Sequence[AccountSignals] = ()
    admin_texts: Sequence[str] = ()
    ou_names: Sequence[str] = ()
    install_language: str = ""
    install_confidence: str = ""
    cracked_passwords: Sequence[str] = ()


@dataclass(frozen=True)
class LanguageOption:
    """The operator's or policy's choice (spec §4.7, refined 2026-11-18).

    Attributes:
        mode: :data:`MODE_AUTOMATIC` (nothing chosen), :data:`MODE_ADD` (the
            chosen languages together with the detected ones) or
            :data:`MODE_ONLY` (the chosen ones and English).
        chosen: Profile language codes, lower case.
        source: Who chose (``policy``, ``this run``), for the explanation.
    """

    mode: str = MODE_AUTOMATIC
    chosen: tuple[str, ...] = ()
    source: str = "policy"


# ── Output ───────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class LanguageEntry:
    """One language of the profile.

    Attributes:
        code: Profile code (``en``, ``fr``, ``zh-tw``).
        label: English name.
        share: Normalised score, 0..1 (0 for a language chosen but not detected).
        confidence: ``high`` (two or more independent classes), ``medium``
            (one strong class) or ``low``.
        evidence: Structured reasons, each a mapping with a ``class`` key and
            the counts behind it, for :mod:`adscan_core.reporting.environment_language`.
        origin: ``detected``, ``chosen``, ``both``, ``always`` (English) or
            ``""`` when it does not run.
        status: :data:`STATUS_RUN`, :data:`STATUS_NOT_USED` (detected, but the
            choice limits the languages), :data:`STATUS_OVER_CAP` or
            :data:`STATUS_BELOW`.
    """

    code: str
    label: str
    share: float
    confidence: str
    evidence: tuple[Mapping[str, Any], ...] = ()
    origin: str = ""
    status: str = STATUS_BELOW

    @property
    def evidence_classes(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(str(item.get("class") or "") for item in self.evidence)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "label": self.label,
            "share": round(float(self.share), 4),
            "confidence": self.confidence,
            "evidence": [dict(item) for item in self.evidence],
            "origin": self.origin,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LanguageEntry":
        return cls(
            code=str(data.get("code") or ""),
            label=str(data.get("label") or data.get("code") or ""),
            share=float(data.get("share") or 0.0),
            confidence=str(data.get("confidence") or "low"),
            evidence=tuple(
                dict(item)
                for item in data.get("evidence") or ()
                if isinstance(item, Mapping)
            ),
            origin=str(data.get("origin") or ""),
            status=str(data.get("status") or STATUS_BELOW),
        )


@dataclass(frozen=True)
class EnvironmentLanguageProfile:
    """The languages an estate uses, with their shares and the reasons.

    Attributes:
        entries: Every language with a share or a choice behind it: the
            languages that run first (largest share first, English included),
            then the ones detected but not run.
        mode: How the choice combined with detection.
        chosen: The languages the operator or policy chose.
        choice_source: Who chose them.
        countries: ``(ISO alpha-2, share of the sampled accounts with a
            country)``, largest first, at most five.
        dominant_country: The country most sampled accounts are in, or ``""``.
        hemisphere: The dominant country's hemisphere (``N`` without one).
        uses_seasons: Whether the dominant country names seasons.
        sample_size: Accounts weighed.
        notes: Plain sentences for the operator (a signal that named nothing).
    """

    entries: tuple[LanguageEntry, ...] = ()
    mode: str = MODE_AUTOMATIC
    chosen: tuple[str, ...] = ()
    choice_source: str = ""
    countries: tuple[tuple[str, float], ...] = ()
    dominant_country: str = ""
    hemisphere: str = NORTH
    uses_seasons: bool = True
    sample_size: int = 0
    notes: tuple[str, ...] = ()

    @property
    def run_languages(self) -> tuple[str, ...]:
        """Codes of the languages the candidates use, English included, in order."""
        codes = tuple(
            entry.code for entry in self.entries if entry.status == STATUS_RUN
        )
        return codes if ENGLISH_CODE in codes else (*codes, ENGLISH_CODE)

    @property
    def additional_languages(self) -> tuple[str, ...]:
        """The languages that run besides English, in order."""
        return tuple(code for code in self.run_languages if code != ENGLISH_CODE)

    @property
    def not_used(self) -> tuple[LanguageEntry, ...]:
        """Languages detected at the threshold that did not run, and why (``status``)."""
        return tuple(
            e for e in self.entries if e.status in (STATUS_NOT_USED, STATUS_OVER_CAP)
        )

    def entry(self, code: str) -> LanguageEntry | None:
        wanted = str(code or "").strip().lower()
        return next((e for e in self.entries if e.code == wanted), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "mode": self.mode,
            "chosen": list(self.chosen),
            "choice_source": self.choice_source,
            "countries": [
                [code, round(float(share), 4)] for code, share in self.countries
            ],
            "dominant_country": self.dominant_country,
            "hemisphere": self.hemisphere,
            "uses_seasons": self.uses_seasons,
            "sample_size": int(self.sample_size),
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EnvironmentLanguageProfile":
        return cls(
            entries=tuple(
                LanguageEntry.from_dict(item)
                for item in data.get("entries") or ()
                if isinstance(item, Mapping)
            ),
            mode=str(data.get("mode") or MODE_AUTOMATIC),
            chosen=tuple(str(code) for code in data.get("chosen") or ()),
            choice_source=str(data.get("choice_source") or ""),
            countries=tuple(
                (str(item[0]), float(item[1]))
                for item in data.get("countries") or ()
                if isinstance(item, (list, tuple)) and len(item) == 2
            ),
            dominant_country=str(data.get("dominant_country") or ""),
            hemisphere=str(data.get("hemisphere") or NORTH),
            uses_seasons=bool(data.get("uses_seasons", True)),
            sample_size=int(data.get("sample_size") or 0),
            notes=tuple(str(note) for note in data.get("notes") or ()),
        )


def english_only(
    *, note: str = "", mode: str = MODE_AUTOMATIC
) -> EnvironmentLanguageProfile:
    """The fallback profile: English alone, with the reason when there is one."""
    return EnvironmentLanguageProfile(
        entries=(
            LanguageEntry(
                code=ENGLISH_CODE,
                label=ENGLISH_LABEL,
                share=1.0,
                confidence="low",
                origin=ORIGIN_ALWAYS,
                status=STATUS_RUN,
            ),
        ),
        mode=mode,
        notes=(note,) if note else (),
    )


# ── Language universe ────────────────────────────────────────────────────────
@dataclass(frozen=True)
class _Language:
    code: str
    label: str
    evidence: LanguageEvidence
    locale: DirectoryLocale | None
    script_class: re.Pattern[str] | None
    #: The locale's NON-shared scripts (Kana for Japanese, Hangul for Korean),
    #: or ``None`` when the locale writes only in shared scripts (Chinese: Han).
    #: When set, the text must carry at least one of these letters for the locale
    #: to be a script candidate: Han alone is Chinese, never Japanese or Korean.
    identifying_class: re.Pattern[str] | None
    function_words: frozenset[str]
    names: frozenset[str]
    password_words: frozenset[str]


def _fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", str(text or ""))
    return "".join(c for c in decomposed if not unicodedata.combining(c)).lower()


def _password_words(locale: DirectoryLocale | None, english: bool) -> frozenset[str]:
    from adscan_core.password_locales.calendar_words import calendar_seed_words  # noqa: PLC0415

    words: set[str] = set()
    if english:
        from adscan_core.password_locales.data.en import PACK as EN_PACK  # noqa: PLC0415

        words.update(calendar_seed_words(EN_PACK))
    pack = locale.password_pack if locale is not None else None
    if pack is not None:
        words.update(calendar_seed_words(pack))
        words.update(word for word in pack.seed_words if len(word) >= 4)
    return frozenset(words)


def _languages(locales: Iterable[DirectoryLocale]) -> tuple[_Language, ...]:
    out = [
        _Language(
            code=ENGLISH_CODE,
            label=ENGLISH_LABEL,
            evidence=ENGLISH_EVIDENCE,
            locale=None,
            script_class=None,
            identifying_class=None,
            function_words=frozenset(ENGLISH_EVIDENCE.function_words),
            names=frozenset(
                (*ENGLISH_EVIDENCE.given_names, *ENGLISH_EVIDENCE.surnames)
            ),
            password_words=_password_words(None, english=True),
        )
    ]
    for locale in locales:
        ranges = "".join(r for script in locale.scripts for r in script.letter_ranges)
        identifying = "".join(
            r for script in locale.scripts if not script.shared for r in script.letter_ranges
        )
        # A locale with at least one non-shared script is identified only by it;
        # one written purely in shared scripts (Chinese: Han) stays None, so the
        # shared script alone admits it.
        has_shared = any(script.shared for script in locale.scripts)
        out.append(
            _Language(
                code=locale.code.lower(),
                label=locale.english_name,
                evidence=locale.evidence,
                locale=locale,
                script_class=re.compile(f"[{ranges}]") if ranges else None,
                identifying_class=(
                    re.compile(f"[{identifying}]") if identifying and has_shared else None
                ),
                function_words=frozenset(locale.evidence.function_words),
                names=frozenset(
                    (*locale.evidence.given_names, *locale.evidence.surnames)
                ),
                password_words=_password_words(locale, english=False),
            )
        )
    return tuple(out)


# ── Per-account country ──────────────────────────────────────────────────────
def account_country(properties: Mapping[str, Any]) -> tuple[Territory | None, str]:
    """An account's country and where it came from, strongest source first.

    Reads the inventory's stamped properties (``country``, ``countrycode``,
    ``co``, ``phone_country``, ``l``, ``postalcode``, ``mail_domain``), or raw
    ``telephonenumber`` / ``mobile`` when a caller holds them.
    """
    for key in ("country", "c", "countrycode", "co"):
        found = territory(properties.get(key))
        if found is not None:
            return found, "country_attribute"
    phone_country = territory(properties.get("phone_country"))
    if phone_country is not None:
        return phone_country, "phone"
    for key in ("telephonenumber", "mobile"):
        found = territory_for_phone(properties.get(key))
        if found is not None:
            return found, "phone"
    found = territory_for_city(properties.get("l"))
    if found is not None:
        return found, "city"
    found = territory_for_postal_code(properties.get("postalcode"))
    if found is not None:
        return found, "postal_code"
    found = territory_for_domain(properties.get("mail_domain"))
    if found is not None:
        return found, "mail_domain"
    return None, ""


def culture_language(tag: object, known: Iterable[str]) -> str:
    """The profile language a BCP 47 tag (``fr-FR``, ``zh-Hant-TW``, ``en_US``) names, or ``""``."""
    token = str(tag or "").strip().replace("_", "-").lower()
    if not token:
        return ""
    known_set = set(known)
    parts = token.split("-")
    primary = parts[0]
    if primary == "zh":
        rest = set(parts[1:])
        if rest & {"hant", "tw", "hk", "mo"}:
            return "zh-tw" if "zh-tw" in known_set else ""
        return "zh-cn" if "zh-cn" in known_set else ""
    if token in known_set:
        return token
    if primary in known_set:
        return primary
    family = [code for code in known_set if code.split("-")[0] == primary]
    return family[0] if len(family) == 1 else ""


# ── Classifiers ──────────────────────────────────────────────────────────────
def _split_tie(scores: Mapping[str, float]) -> dict[str, float]:
    if not scores:
        return {}
    best = max(scores.values())
    if best <= 0:
        return {}
    winners = [code for code, value in scores.items() if value == best]
    return {code: 1.0 / len(winners) for code in winners}


def _lexical(text: str, languages: Sequence[_Language]) -> dict[str, float]:
    tokens = _WORD_RE.findall(_fold(text))
    if not tokens:
        return {}
    scores = {
        lang.code: float(sum(1 for t in tokens if t in lang.function_words))
        for lang in languages
    }
    return _split_tie({code: value for code, value in scores.items() if value > 0})


def _non_latin_letters(text: str) -> str:
    return "".join(c for c in text if c > _LATIN_LIMIT and c.isalpha())


def _script(
    text: str, languages: Sequence[_Language]
) -> tuple[dict[str, float], dict[str, int]]:
    """Which non-Latin locale ``text`` is written in, and its marker counts per locale."""
    letters = _non_latin_letters(text)
    if not letters:
        return {}, {}
    candidates: list[_Language] = []
    for lang in languages:
        if lang.script_class is None or lang.locale is None:
            continue
        if not all(lang.script_class.match(c) for c in letters):
            continue
        # A locale with a non-shared identifying script (Kana for Japanese,
        # Hangul for Korean) is only a candidate when that script is present:
        # Han-only text is Chinese, never Japanese, because the shared kanji it
        # borrows from Chinese cannot identify Japanese without kana.
        if lang.identifying_class is not None and not any(
            lang.identifying_class.match(c) for c in letters
        ):
            continue
        signals = lang.locale.detection_signals
        if any(lo <= c <= hi for c in letters for lo, hi in signals.counter_ranges):
            continue
        candidates.append(lang)
    if not candidates:
        return {}, {}
    markers: dict[str, int] = {}
    margin: dict[str, int] = {}
    for lang in candidates:
        signals = lang.locale.detection_signals  # type: ignore[union-attr]
        hits = (
            sum(1 for c in text if c in signals.script_markers)
            if signals.script_markers
            else 0
        )
        counter = (
            sum(1 for c in text if c in signals.counter_markers)
            if signals.counter_markers
            else 0
        )
        markers[lang.code] = hits
        if hits > counter:
            margin[lang.code] = hits - counter
    if margin:
        return _split_tie(
            {code: float(value) for code, value in margin.items()}
        ), markers
    marked = [
        lang.code for lang in candidates if lang.locale.detection_signals.script_markers
    ]  # type: ignore[union-attr]
    unmarked = [lang.code for lang in candidates if lang.code not in marked]
    pool = unmarked or [lang.code for lang in candidates]
    return {code: 1.0 / len(pool) for code in pool}, markers


def _names(account: AccountSignals, languages: Sequence[_Language]) -> dict[str, float]:
    raw = (
        " ".join(part for part in (account.given_name, account.surname) if part)
        or account.display_name
    )
    tokens = _WORD_RE.findall(_fold(raw))
    if not tokens:
        return {}
    scores = {
        lang.code: float(sum(1 for t in tokens if t in lang.names))
        for lang in languages
    }
    return _split_tie({code: value for code, value in scores.items() if value > 0})


def _password_language(
    password: str, languages: Sequence[_Language]
) -> dict[str, float]:
    tokens = [
        t
        for t in (_fold(m) for m in _LETTERS_RE.findall(str(password or "")))
        if len(t) >= 3
    ]
    if not tokens:
        return {}
    scores = {
        lang.code: float(
            sum(
                1
                for t in tokens
                if t in lang.password_words or t in lang.function_words
            )
        )
        for lang in languages
    }
    return _split_tie({code: value for code, value in scores.items() if value > 0})


# ── Scoring ──────────────────────────────────────────────────────────────────
@dataclass
class _Class:
    weight: float
    coverage: float = 0.0
    dist: dict[str, float] = field(default_factory=dict)
    evidence: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def strength(self) -> float:
        return (
            self.weight * min(1.0, self.coverage / C_FULL) if self.coverage > 0 else 0.0
        )


def _normalise(counter: Mapping[str, float]) -> dict[str, float]:
    total = sum(counter.values())
    return {code: value / total for code, value in counter.items()} if total > 0 else {}


def _evidence_for(cls: _Class, code: str, item: dict[str, Any]) -> None:
    cls.evidence.setdefault(code, []).append(item)


def _score(
    inputs: ProfileInputs, languages: Sequence[_Language]
) -> tuple[dict[str, _Class], dict[str, Any]]:
    codes = [lang.code for lang in languages]
    accounts = list(inputs.accounts)
    n = len(accounts)
    classes: dict[str, _Class] = {
        key: _Class(weight) for key, weight in SIGNAL_WEIGHTS.items()
    }
    facts: dict[str, Any] = {
        "script_markers": Counter(),
        "user_language_counts": Counter(),
    }

    # 1. Users' language settings.
    tags: Counter[tuple[str, str]] = Counter()
    for account in accounts:
        code = culture_language(account.culture, codes)
        if code:
            tags[(code, account.culture)] += 1
    if n and tags:
        by_code: Counter[str] = Counter()
        for (code, _tag), count in tags.items():
            by_code[code] += count
        cls = classes[USER_LANGUAGE]
        cls.coverage = sum(by_code.values()) / n
        cls.dist = _normalise(by_code)
        facts["user_language_counts"] = by_code
        for (code, tag), count in tags.most_common():
            _evidence_for(
                cls, code, {"class": USER_LANGUAGE, "tag": tag, "count": count}
            )

    # 2. Recovered passwords.
    pw_counter: Counter[str] = Counter()
    classified = 0
    for password in inputs.cracked_passwords:
        split = _password_language(password, languages)
        if split:
            classified += 1
            for code, value in split.items():
                pw_counter[code] += value
    facts["cracked_classified"] = classified
    if classified >= MIN_CRACKED_PASSWORDS:
        cls = classes[CRACKED_PASSWORDS]
        cls.coverage = 1.0
        cls.dist = _normalise(pw_counter)
        for code, value in pw_counter.items():
            _evidence_for(
                cls, code, {"class": CRACKED_PASSWORDS, "count": int(round(value))}
            )

    # 3. and 4. Script and administrative text.
    name_texts = [a.display_name for a in accounts if a.display_name]
    free_texts = [t for a in accounts for t in a.texts if t] + [
        t for t in inputs.admin_texts if t
    ]
    script_counter: Counter[str] = Counter()
    script_texts = 0
    for text in (*name_texts, *free_texts):
        split, markers = _script(text, languages)
        if split:
            script_texts += 1
            for code, value in split.items():
                script_counter[code] += value
            for code, value in markers.items():
                facts["script_markers"][code] += value
    total_texts = len(name_texts) + len(free_texts)
    if script_texts and total_texts:
        cls = classes[SCRIPT]
        cls.coverage = script_texts / total_texts
        cls.dist = _normalise(script_counter)
        for code, value in script_counter.items():
            _evidence_for(cls, code, {"class": SCRIPT, "count": int(round(value))})
    lex_counter: Counter[str] = Counter()
    lex_texts = 0
    for text in free_texts:
        split = _lexical(text, languages)
        if split:
            lex_texts += 1
            for code, value in split.items():
                lex_counter[code] += value
    latin_free = sum(1 for t in free_texts if not _non_latin_letters(t))
    if lex_texts and latin_free:
        cls = classes[TEXT_LANGUAGE]
        cls.coverage = lex_texts / latin_free
        cls.dist = _normalise(lex_counter)
        for code, value in lex_counter.items():
            _evidence_for(
                cls, code, {"class": TEXT_LANGUAGE, "count": int(round(value))}
            )

    # 5. Country of each account.
    country_counts: Counter[str] = Counter()
    country_sources: Counter[tuple[str, str]] = Counter()
    country_lang: Counter[str] = Counter()
    territories_seen: dict[str, Territory] = {}
    for account in accounts:
        found = territory(account.country) if account.country else None
        if found is None:
            continue
        territories_seen[found.code] = found
        country_counts[found.code] += 1
        country_sources[
            (found.code, account.country_source or "country_attribute")
        ] += 1
        for code, share in found.language_shares():
            country_lang[code] += share
    facts["countries"] = country_counts
    facts["territories"] = territories_seen
    if n and country_counts:
        cls = classes[COUNTRY]
        cls.coverage = sum(country_counts.values()) / n
        cls.dist = _normalise(country_lang)
        for (country, source), count in country_sources.most_common():
            for code, _share in territories_seen[country].language_shares():
                _evidence_for(
                    cls,
                    code,
                    {
                        "class": COUNTRY,
                        "country": country,
                        "source": source,
                        "count": count,
                    },
                )

    # 6. Domain suffix.
    domain_territory = territory_for_domain(inputs.domain)
    facts["domain_territory"] = domain_territory
    if domain_territory is not None and domain_territory.language_shares():
        cls = classes[DOMAIN_SUFFIX]
        cls.coverage = 1.0
        cls.dist = dict(domain_territory.language_shares())
        for code in cls.dist:
            _evidence_for(
                cls, code, {"class": DOMAIN_SUFFIX, "country": domain_territory.code}
            )

    # 7. Built-in names (install language).
    install = str(inputs.install_language or "").strip().lower()
    if install in codes and str(inputs.install_confidence or "").lower() in {
        "high",
        "medium",
    }:
        cls = classes[INSTALL_LANGUAGE]
        cls.coverage = 1.0
        cls.dist = {install: 1.0}
        _evidence_for(cls, install, {"class": INSTALL_LANGUAGE})

    # 8. OU names that are cities.
    ou_counter: Counter[str] = Counter()
    ou_countries: Counter[str] = Counter()
    for name in list(inputs.ou_names)[:TEXT_CAP]:
        found = territory_for_city(name)
        if found is None:
            continue
        ou_countries[found.code] += 1
        for code, share in found.language_shares():
            ou_counter[code] += share
    if ou_counter:
        cls = classes[OU_CITY]
        cls.coverage = 1.0
        cls.dist = _normalise(ou_counter)
        for country, count in ou_countries.most_common():
            found = territory(country)
            for code, _share in found.language_shares() if found else ():
                _evidence_for(
                    cls, code, {"class": OU_CITY, "country": country, "count": count}
                )

    # 9. Name corpus (aggregate only).
    name_counter: Counter[str] = Counter()
    matched = 0
    for account in accounts:
        split = _names(account, languages)
        if split:
            matched += 1
            for code, value in split.items():
                name_counter[code] += value
    if n and matched:
        cls = classes[NAME_CORPUS]
        cls.coverage = matched / n
        cls.dist = _normalise(name_counter)
        for code in cls.dist:
            _evidence_for(cls, code, {"class": NAME_CORPUS})
    return classes, facts


def _high_specificity(
    code: str,
    classes: Mapping[str, _Class],
    facts: Mapping[str, Any],
    language: _Language,
) -> bool:
    """Whether a signal that rarely misfires names ``code`` (lets it run at :data:`SPECIFIC_SHARE`)."""
    if language.locale is not None:
        signals = language.locale.detection_signals
        if signals.script_markers and facts["script_markers"].get(code, 0) >= max(
            1, signals.min_markers
        ):
            return True
    domain_territory = facts.get("domain_territory")
    if domain_territory is not None and domain_territory.language_shares()[:1] == (
        (code, domain_territory.language_shares()[0][1]),
    ):
        return True
    if facts["user_language_counts"].get(code, 0) >= MIN_USER_LANGUAGE_ATTRS:
        return True
    return classes[CRACKED_PASSWORDS].dist.get(code, 0.0) > 0


def _confidence(code: str, classes: Mapping[str, _Class]) -> str:
    strong = {
        USER_LANGUAGE,
        CRACKED_PASSWORDS,
        SCRIPT,
        TEXT_LANGUAGE,
        COUNTRY,
        DOMAIN_SUFFIX,
    }
    supporting = [
        key
        for key, cls in classes.items()
        if cls.strength() > 0 and cls.dist.get(code, 0.0) >= 0.1
    ]
    if len(supporting) >= 2:
        return "high"
    if supporting and supporting[0] in strong:
        return "medium"
    return "low"


def compute_profile(
    inputs: ProfileInputs,
    option: LanguageOption = LanguageOption(),
    *,
    locales: Iterable[DirectoryLocale] | None = None,
) -> EnvironmentLanguageProfile:
    """The environment language profile for one domain. Pure; never raises on bad input.

    Detection always runs: under "only these" the detected languages are still
    scored and reported, just not used.
    """
    if locales is None:
        from adscan_core.directory_locale.registry import directory_locales  # noqa: PLC0415

        locales = directory_locales()
    languages = _languages(locales)
    by_code = {lang.code: lang for lang in languages}
    classes, facts = _score(inputs, languages)

    denominator = sum(cls.strength() for cls in classes.values())
    shares: dict[str, float] = {}
    if denominator > 0:
        for cls in classes.values():
            strength = cls.strength()
            if strength <= 0:
                continue
            for code, p in cls.dist.items():
                shares[code] = shares.get(code, 0.0) + strength * p / denominator

    evidence: dict[str, list[dict[str, Any]]] = {}
    for key in SIGNAL_WEIGHTS:
        cls = classes[key]
        if cls.strength() <= 0:
            continue
        for code, items in cls.evidence.items():
            evidence.setdefault(code, []).extend(items[:3])

    # Detected: languages at the threshold, never on names alone.
    eligible: list[str] = []
    for code, share in sorted(shares.items(), key=lambda kv: (-kv[1], kv[0])):
        if code == ENGLISH_CODE:
            continue
        own_classes = {item["class"] for item in evidence.get(code, ())}
        if not own_classes or own_classes == {NAME_CORPUS}:
            continue
        if share >= ACTIVE_SHARE or (
            share >= SPECIFIC_SHARE
            and _high_specificity(code, classes, facts, by_code[code])
        ):
            eligible.append(code)
    detected_run = eligible[:MAX_DETECTED_LANGUAGES]
    over_cap = eligible[MAX_DETECTED_LANGUAGES:]

    mode = option.mode if option.mode in (MODE_ADD, MODE_ONLY) else MODE_AUTOMATIC
    chosen = tuple(
        code
        for code in dict.fromkeys(c.strip().lower() for c in option.chosen)
        if code in by_code
    )
    if mode == MODE_AUTOMATIC and chosen:
        mode = MODE_ADD
    if mode == MODE_ONLY:
        run = list(chosen)
    else:
        run = list(dict.fromkeys((*detected_run, *chosen)))

    def _origin(code: str) -> str:
        if code == ENGLISH_CODE:
            return ORIGIN_ALWAYS
        is_detected = code in eligible
        if code in chosen:
            return ORIGIN_BOTH if is_detected else ORIGIN_CHOSEN
        return ORIGIN_DETECTED

    run_set = set(run)
    entries: list[LanguageEntry] = []
    ordered_run = sorted(
        run, key=lambda code: (-shares.get(code, 0.0), run.index(code))
    )
    for code in (*ordered_run, ENGLISH_CODE):
        if code == ENGLISH_CODE and code in run_set:
            continue
        lang = by_code[code]
        entries.append(
            LanguageEntry(
                code=code,
                label=lang.label,
                share=shares.get(code, 0.0)
                if code != ENGLISH_CODE or denominator > 0
                else 1.0,
                confidence=_confidence(code, classes),
                evidence=tuple(evidence.get(code, ())),
                origin=_origin(code),
                status=STATUS_RUN,
            )
        )
    # English goes where its share puts it among the languages that run.
    entries.sort(key=lambda e: -e.share)
    for code in eligible:
        if code in run_set:
            continue
        lang = by_code[code]
        entries.append(
            LanguageEntry(
                code=code,
                label=lang.label,
                share=shares.get(code, 0.0),
                confidence=_confidence(code, classes),
                evidence=tuple(evidence.get(code, ())),
                origin="",
                status=STATUS_OVER_CAP
                if (mode != MODE_ONLY and code in over_cap)
                else STATUS_NOT_USED,
            )
        )

    countries: Counter[str] = facts.get("countries") or Counter()
    total_countries = sum(countries.values())
    country_shares = (
        tuple(
            (code, count / total_countries) for code, count in countries.most_common(5)
        )
        if total_countries
        else ()
    )
    dominant = country_shares[0][0] if country_shares else ""
    if not dominant and facts.get("domain_territory") is not None:
        dominant = facts["domain_territory"].code
    dominant_territory = territory(dominant) if dominant else None

    notes: list[str] = []
    if denominator <= 0:
        notes.append("Nothing in the directory points to a language; English only.")
    if (
        facts.get("cracked_classified", 0)
        and facts["cracked_classified"] < MIN_CRACKED_PASSWORDS
    ):
        notes.append("Too few recovered passwords to weigh their language yet.")
    return EnvironmentLanguageProfile(
        entries=tuple(entries),
        mode=mode,
        chosen=chosen,
        choice_source=option.source if chosen or mode == MODE_ONLY else "",
        countries=country_shares,
        dominant_country=dominant,
        hemisphere=dominant_territory.hemisphere if dominant_territory else NORTH,
        uses_seasons=dominant_territory.uses_seasons if dominant_territory else True,
        sample_size=len(inputs.accounts),
        notes=tuple(notes),
    )


__all__ = [
    "ACTIVE_SHARE",
    "C_FULL",
    "COUNTRY",
    "COUNTRY_SOURCES",
    "CRACKED_PASSWORDS",
    "DOMAIN_SUFFIX",
    "INSTALL_LANGUAGE",
    "MAX_DETECTED_LANGUAGES",
    "MIN_CRACKED_PASSWORDS",
    "MIN_USER_LANGUAGE_ATTRS",
    "MODE_ADD",
    "MODE_AUTOMATIC",
    "MODE_ONLY",
    "NAME_CORPUS",
    "ORIGIN_ALWAYS",
    "ORIGIN_BOTH",
    "ORIGIN_CHOSEN",
    "ORIGIN_DETECTED",
    "OU_CITY",
    "SAMPLE_CAP",
    "SCRIPT",
    "SIGNAL_WEIGHTS",
    "SPECIFIC_SHARE",
    "STATUS_BELOW",
    "STATUS_NOT_USED",
    "STATUS_OVER_CAP",
    "STATUS_RUN",
    "TEXT_CAP",
    "TEXT_LANGUAGE",
    "USER_LANGUAGE",
    "AccountSignals",
    "EnvironmentLanguageProfile",
    "LanguageEntry",
    "LanguageOption",
    "ProfileInputs",
    "account_country",
    "compute_profile",
    "culture_language",
    "english_only",
]
