"""Countries: their working languages, calling codes, postal formats and seasons.

Read from a pinned snapshot, ``data/territories.json``, built at the release cut
by ``scripts/build_territory_snapshot.py`` from Unicode CLDR supplemental data
(Unicode License v3) and the IANA time zone database (public domain); the file's
``sources`` block names each input, its version and its licence. No scan reads
the network for it.

Every country CLDR knows is covered, so adding a country is nothing at all.
Adding a language is one directory-locale module: a country's CLDR languages are
mapped onto the registered locales at load time, so a newly registered locale is
picked up by every country that speaks it, with no snapshot rebuild.

What a territory says:

* **Working languages and their population shares.** Only the languages CLDR
  marks official, de facto official or regionally official count: English in
  France is a second language most people only read, and a password is typed in
  the language people work in.
* **Hemisphere and whether the four seasons are named.** From the median
  latitude of the country's time zones: south of the equator the seasons shift
  six months, and inside the tropics people name months, not seasons.
* **Calling codes** (``+33``) and the **postal code format**, which the
  collector and the profile use to place an account in a country.

Stdlib only.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

NORTH = "N"
SOUTH = "S"

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "territories.json"

#: CLDR language codes that are a registered locale under another name.
#: Swiss German is written as German in a directory and in a password.
_CLDR_LANGUAGE_ALIASES = {
    "gsw": "de",
    "zh_hant": "zh-tw",
    "zh_hans": "zh-cn",
    "zh": "zh-cn",
}

#: Final DNS labels that say nothing about a country.
NEUTRAL_SUFFIXES = frozenset(
    {
        "local",
        "corp",
        "lan",
        "internal",
        "intra",
        "home",
        "com",
        "net",
        "org",
        "int",
        "htb",
        "test",
        "example",
        "edu",
        "gov",
        "mil",
        "info",
        "biz",
        "io",
        "ad",  # Andorra's ccTLD is also the conventional "AD" internal suffix
    }
)

#: Country-code top-level domains that are not the ISO code.
_CCTLD_ALIASES = {"uk": "GB"}


@dataclass(frozen=True)
class Territory:
    """One country, as the snapshot describes it.

    Attributes:
        code: ISO 3166-1 alpha-2, upper case.
        numeric: ISO 3166-1 numeric (``countryCode`` in Active Directory).
        name: English name.
        cldr_languages: ``(CLDR code, population percent)`` of its working
            languages, largest first, as the snapshot holds them.
        calling_codes: Country calling codes (``("33",)``).
        postal_regex: The postal code format, when CLDR declares one.
        hemisphere: ``N`` or ``S``.
        uses_seasons: Whether people there name the four temperate seasons.
    """

    code: str
    numeric: int
    name: str
    cldr_languages: tuple[tuple[str, float], ...]
    calling_codes: tuple[str, ...] = ()
    postal_regex: str = ""
    hemisphere: str = NORTH
    uses_seasons: bool = True

    def language_shares(self) -> tuple[tuple[str, float], ...]:
        """``(profile language code, share)`` for the languages ADscan knows, summing to one.

        A CLDR language with no registered locale (Galician, Romansh) is left
        out, and two CLDR codes for one locale (German and Swiss German) count
        once, at the larger share.
        """
        known = _known_language_codes()
        merged: dict[str, float] = {}
        for cldr_code, percent in self.cldr_languages:
            code = _profile_code(cldr_code, known)
            if code and percent > 0:
                merged[code] = max(merged.get(code, 0.0), float(percent))
        total = sum(merged.values())
        if total <= 0:
            return ()
        ordered = sorted(merged.items(), key=lambda item: (-item[1], item[0]))
        return tuple((code, value / total) for code, value in ordered)


def _known_language_codes() -> dict[str, str]:
    """Profile codes ADscan knows, keyed by every form a CLDR code can take."""
    from adscan_core.directory_locale.registry import directory_locales  # noqa: PLC0415

    out: dict[str, str] = {"en": "en"}
    families: dict[str, list[str]] = {}
    for locale in directory_locales():
        code = locale.code.lower()
        out[code] = code
        out[code.replace("-", "_")] = code
        families.setdefault(locale.family, []).append(code)
    for family, codes in families.items():
        if len(codes) == 1:
            out.setdefault(family, codes[0])
    return out


def _profile_code(cldr_code: str, known: Mapping[str, str]) -> str:
    token = str(cldr_code or "").strip().lower()
    if not token:
        return ""
    alias = _CLDR_LANGUAGE_ALIASES.get(token)
    if alias and alias in known.values():
        return alias
    if token in known:
        return known[token]
    return ""


_LOCK = threading.Lock()
_snapshot: dict[str, Any] | None = None


def _load() -> dict[str, Any]:
    global _snapshot
    with _LOCK:
        if _snapshot is not None:
            return _snapshot
        raw = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
        territories: dict[str, Territory] = {}
        for code, entry in (raw.get("territories") or {}).items():
            territories[code] = Territory(
                code=code,
                numeric=int(entry.get("numeric") or 0),
                name=str(entry.get("name") or code),
                cldr_languages=tuple(
                    (str(lang), float(pct))
                    for lang, pct in entry.get("languages") or ()
                ),
                calling_codes=tuple(str(c) for c in entry.get("calling_codes") or ()),
                postal_regex=str(entry.get("postal_regex") or ""),
                hemisphere=SOUTH if entry.get("hemisphere") == SOUTH else NORTH,
                uses_seasons=bool(entry.get("uses_seasons", True)),
            )
        by_numeric = {t.numeric: t for t in territories.values() if t.numeric > 0}
        by_name = {t.name.casefold(): t for t in territories.values()}
        by_calling: dict[str, list[str]] = {}
        for t in territories.values():
            for calling in t.calling_codes:
                by_calling.setdefault(calling, []).append(t.code)
        postal: list[tuple[str, re.Pattern[str]]] = []
        for t in territories.values():
            if t.postal_regex:
                try:
                    postal.append(
                        (t.code, re.compile(rf"(?:{t.postal_regex})", re.IGNORECASE))
                    )
                except re.error:
                    continue
        _snapshot = {
            "territories": MappingProxyType(territories),
            "by_numeric": MappingProxyType(by_numeric),
            "by_name": MappingProxyType(by_name),
            "by_calling": MappingProxyType(
                {k: tuple(v) for k, v in by_calling.items()}
            ),
            "postal": tuple(postal),
            "cities": MappingProxyType(dict(raw.get("cities") or {})),
            "sources": tuple(raw.get("sources") or ()),
        }
        return _snapshot


def territories() -> Mapping[str, Territory]:
    """Every territory of the snapshot, keyed by ISO alpha-2."""
    return _load()["territories"]


def snapshot_sources() -> tuple[Mapping[str, Any], ...]:
    """The snapshot's inputs, versions and licences, as recorded at build time."""
    return _load()["sources"]


def territory(value: object) -> Territory | None:
    """The territory an AD ``c`` (``ES``), ``countryCode`` (``724``) or ``co`` (``Spain``) names."""
    if value is None or isinstance(value, bool):
        return None
    snapshot = _load()
    if isinstance(value, int):
        return snapshot["by_numeric"].get(value) if value > 0 else None
    token = str(value).strip()
    if not token:
        return None
    if token.isdigit():
        number = int(token)
        return snapshot["by_numeric"].get(number) if number > 0 else None
    if len(token) == 2 and token.isalpha():
        return snapshot["territories"].get(token.upper())
    return snapshot["by_name"].get(token.casefold())


def territory_for_domain(domain: object) -> Territory | None:
    """The territory a DNS name's final label names (``corp.es``, ``corpex.com.br``), if any."""
    labels = [
        label
        for label in str(domain or "").strip().lower().rstrip(".").split(".")
        if label
    ]
    if len(labels) < 2:
        return None
    suffix = labels[-1]
    if suffix in NEUTRAL_SUFFIXES or len(suffix) != 2:
        return None
    return _load()["territories"].get(_CCTLD_ALIASES.get(suffix, suffix.upper()))


_PHONE_PREFIX_RE = re.compile(r"^\s*(?:\+|00)\s*([1-9][\d\s().-]*)")


def territory_for_phone(number: object) -> Territory | None:
    """The territory an international telephone number's calling code names.

    Only a number written in international form (``+33 1 23 45 67 89``,
    ``0034 ...``) names a country; a national number does not. A calling code
    shared by several territories (``+1``) names none.
    """
    match = _PHONE_PREFIX_RE.match(str(number or ""))
    if not match:
        return None
    digits = re.sub(r"\D", "", match.group(1))
    snapshot = _load()
    for length in (3, 2, 1):
        codes = snapshot["by_calling"].get(digits[:length])
        if codes:
            return snapshot["territories"].get(codes[0]) if len(codes) == 1 else None
    return None


def territory_for_postal_code(value: object) -> Territory | None:
    """The territory a postal code's FORMAT names, when only one country writes codes that way.

    ``08005`` fits a dozen countries and names none; ``SW1A 1AA``, ``K1A 0B1``
    and ``1234 AB`` name one.
    """
    token = str(value or "").strip()
    if not token or len(token) > 12:
        return None
    matches = [code for code, pattern in _load()["postal"] if pattern.fullmatch(token)]
    if len(matches) != 1:
        return None
    return _load()["territories"].get(matches[0])


def territory_for_city(value: object) -> Territory | None:
    """The territory a city name (``l``, an OU named after a site) names, if the snapshot knows it.

    The snapshot holds the cities the time zone database is named after (each
    country's main cities); a name it does not hold names nothing.
    """
    from adscan_core.password_locales.calendar_words import ascii_fold  # noqa: PLC0415

    token = ascii_fold(str(value or "").strip()).lower()
    if not token:
        return None
    code = _load()["cities"].get(token)
    return _load()["territories"].get(code) if code else None


__all__ = [
    "NEUTRAL_SUFFIXES",
    "NORTH",
    "SNAPSHOT_PATH",
    "SOUTH",
    "Territory",
    "snapshot_sources",
    "territories",
    "territory",
    "territory_for_city",
    "territory_for_domain",
    "territory_for_phone",
    "territory_for_postal_code",
]
