"""Per-country culture tokens the context engine leads the crack with.

Read from the pinned snapshot committed under this directory (``<CC>.json`` plus
``MANIFEST.json``), built at the release cut by
``scripts/build_culture_dataset.py`` from the Wikidata Query Service. Wikidata's
structured data is CC0 (Wikidata:Licensing); the manifest records the source,
the per-country snapshot date, the query hashes and the row counts. No scan reads
the network for it, and offline mode is unaffected.

Keying is per COUNTRY, not per language: Spain and Mexico share a language, not a
football league. The engine passes the profile's country signals and the site
cities the directory named, and the loader ranks the directory's own cities'
clubs and places first.

The committed files are pinned by :data:`CULTURE_DIGEST`; a data-contract test
fails if the files drift from the pin, so the snapshot is diff-reviewed like the
audit-wordlist pin (founder, 2026-11-18).

Stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SNAPSHOT_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = SNAPSHOT_DIR / "MANIFEST.json"

#: The fields each per-country snapshot carries, in the order the engine leads
#: with (the account's own site context is ranked ahead of these by the caller).
CULTURE_FIELDS: tuple[str, ...] = (
    "clubs",
    "cities",
    "districts",
    "regions",
    "country_names",
    "players",
    "landmarks",
    "holidays",
)

#: Default cap on how many countries' culture the engine folds in (by share).
DEFAULT_MAX_COUNTRIES = 3


@dataclass(frozen=True)
class CultureData:
    """One country's culture tokens, already normalized."""

    country: str
    country_names: tuple[str, ...] = ()
    regions: tuple[str, ...] = ()
    cities: tuple[str, ...] = ()
    districts: tuple[str, ...] = ()
    clubs: tuple[str, ...] = ()
    players: tuple[str, ...] = ()
    holidays: tuple[str, ...] = ()
    landmarks: tuple[str, ...] = ()

    def all_tokens(self) -> tuple[str, ...]:
        """Every token, in field-lead order, deduped."""
        out: list[str] = []
        seen: set[str] = set()
        for field_name in CULTURE_FIELDS:
            for token in getattr(self, field_name, ()):
                if token not in seen:
                    seen.add(token)
                    out.append(token)
        return tuple(out)


_cache: dict[str, CultureData | None] = {}
_lock = threading.Lock()


def _snapshot_digest() -> str:
    h = hashlib.sha256()
    for path in sorted(SNAPSHOT_DIR.glob("*.json")):
        if path.name == "MANIFEST.json":
            continue
        h.update(path.name.encode("utf-8"))
        h.update(path.read_bytes())
    return h.hexdigest()


def load_culture(country_code: str) -> CultureData | None:
    """Return a country's culture tokens, or ``None`` when it is not in the snapshot.

    An unknown or uncovered country yields ``None`` (never another country's
    data), so the caller renders a note rather than a wrong locale's words.

    Args:
        country_code: ISO 3166-1 alpha-2 code (case-insensitive).

    Returns:
        The country's :class:`CultureData`, or ``None``.
    """
    cc = str(country_code or "").strip().upper()
    if not cc:
        return None
    with _lock:
        if cc in _cache:
            return _cache[cc]
        path = SNAPSHOT_DIR / f"{cc}.json"
        data: CultureData | None = None
        if path.is_file():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                payload = None
            if isinstance(payload, dict):
                data = CultureData(
                    country=cc,
                    country_names=_clean(payload.get("country_names")),
                    regions=_clean(payload.get("regions")),
                    cities=_clean(payload.get("cities")),
                    districts=_clean(payload.get("districts")),
                    clubs=_clean(payload.get("clubs")),
                    players=_clean(payload.get("players")),
                    holidays=_clean(payload.get("holidays")),
                    landmarks=_clean(payload.get("landmarks")),
                )
        _cache[cc] = data
        return data


def _clean(values) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        token = str(value or "").strip().lower()
        if token and token not in seen:
            seen.add(token)
            out.append(token)
    return tuple(out)


def culture_words(
    country_codes: Iterable[str],
    cities: Iterable[str] = (),
    *,
    max_countries: int = DEFAULT_MAX_COUNTRIES,
) -> tuple[str, ...]:
    """Fold the culture tokens of the engagement's countries into one ordered list.

    The directory-named cities rank their own country's data first (Barcelona in
    the directory ranks FC Barcelona and Poblenou before Madrid's), and a country
    the snapshot does not cover contributes nothing. Deterministic and deduped.

    Args:
        country_codes: The profile's country signals, highest share first.
        cities: The site cities the directory named (``l`` /
            ``physicalDeliveryOfficeName``), to bias ranking toward them.
        max_countries: How many countries to fold in.

    Returns:
        The ordered, deduped culture tokens, empty when nothing is covered.
    """
    wanted_cities = {str(c or "").strip().lower() for c in cities if str(c or "").strip()}
    out: list[str] = []
    seen: set[str] = set()
    picked = 0
    for cc in country_codes or ():
        if picked >= max_countries:
            break
        data = load_culture(cc)
        if data is None:
            continue
        picked += 1
        # When the directory named a city, lead with that city's own token and
        # the country's clubs, then the rest.
        ordered = list(data.all_tokens())
        if wanted_cities:
            lead = [t for t in ordered if t in wanted_cities]
            rest = [t for t in ordered if t not in wanted_cities]
            ordered = lead + rest
        for token in ordered:
            if token not in seen:
                seen.add(token)
                out.append(token)
    return tuple(out)


#: The committed-snapshot digest, pinned so a data-contract test catches drift.
CULTURE_DIGEST = _snapshot_digest()


__all__ = [
    "CULTURE_DIGEST",
    "CULTURE_FIELDS",
    "CultureData",
    "culture_words",
    "load_culture",
]
