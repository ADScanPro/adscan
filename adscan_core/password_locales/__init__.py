"""Password locale packs: each locale's password and naming habits, as data.

A candidate list built only from English habits misses what people elsewhere
type: ``Verano2026`` in Spain; ``Taipei@115`` in Taiwan, where forms are dated
in the ROC calendar; ``ji32k7au4a83`` (我的密碼, "my password" typed on a Zhuyin
keyboard with the IME off). This package keeps those habits as data, one
module per locale under ``data/``, each exporting ``PACK``
(:class:`~adscan_core.password_locales.model.LocalePack`). The engine here is
generic over the pack shape.

A locale is registered in ONE place: the directory-locale registry
(``adscan_core.directory_locale.registry.LOCALE_MODULES``), whose locale module
references its pack through ``DirectoryLocale.password_pack``. This package
reads the packs from there, in that order; it keeps no list of its own. A new
locale is its pack data module here plus its directory-locale module, with no
engine change.

Consumers:

* ``adscan_internal.services.custom_wordlist_service``: base words, season
  words, published passwords, calendar-era forms and keyboard-mapped phrases
  into the targeted crack list and the spray shortlist;
* ``adscan_internal.services.password_locale_selection``: which packs a
  domain gets (scan policy ``password_language``, else
  :func:`detect_packs` over the directory);
* ``adscan_core.username_patterns``: name romanization for usernames;
* ``adscan_core.scan_policy.settings``: the policy choices, one per pack;
* ``adscan_core.reporting.cracking_coverage``: the report sentence.

A pack only adds offline crack candidates and reorders the operator's spray
shortlist; it never raises how many sign-in attempts a spray makes.

Stdlib only.
"""

from __future__ import annotations

import threading
from types import MappingProxyType
from typing import Iterable, Mapping

from adscan_core.password_locales.detection import (
    MAX_TEXTS_EXAMINED,
    LocaleDetection,
    detect_locale_packs,
)
from adscan_core.password_locales.keyboard import (
    layout_candidates,
    layout_crack_candidates,
    layout_keys,
    layout_phrase_words,
)
from adscan_core.password_locales.model import (
    CalendarEra,
    CrackMask,
    DetectionSignals,
    KeyboardLayout,
    LicensedPasswordList,
    LocalePack,
    NameRomanization,
)
from adscan_core.password_locales.romanization import (
    RomanizedName,
    romanize_name_pair,
    romanize_with_packs,
)

_PACKS_LOCK = threading.Lock()
_packs_cache: tuple[int, Mapping[str, LocalePack]] | None = None


def _load_packs() -> Mapping[str, LocalePack]:
    """The packs the registered directory locales reference, in registry order."""
    # Imported here: the directory-locale modules import this package's data
    # modules, so the registry is read on first use, never at import time.
    from adscan_core.directory_locale.registry import (  # noqa: PLC0415
        directory_locales,
    )

    packs: dict[str, LocalePack] = {}
    for locale in directory_locales():
        pack = locale.password_pack
        if pack is None:
            continue
        if not isinstance(pack, LocalePack):
            raise TypeError(f"directory locale {locale.code} references a non-LocalePack pack")
        if pack.code in packs:
            raise ValueError(f"duplicate password locale pack code {pack.code!r}")
        packs[pack.code] = pack
    return MappingProxyType(packs)


def _packs() -> Mapping[str, LocalePack]:
    """Every pack, keyed by code, cached per directory-locale registry generation."""
    global _packs_cache
    from adscan_core.directory_locale.registry import (  # noqa: PLC0415
        registry_generation,
    )

    generation = registry_generation()
    cached = _packs_cache
    if cached is not None and cached[0] == generation:
        return cached[1]
    with _PACKS_LOCK:
        cached = _packs_cache
        if cached is None or cached[0] != generation:
            cached = (generation, _load_packs())
            _packs_cache = cached
        return cached[1]


def __getattr__(name: str) -> object:
    """``LOCALE_PACKS`` (code to pack, emission order) and ``PACK_CODES``, read lazily."""
    if name == "LOCALE_PACKS":
        return _packs()
    if name == "PACK_CODES":
        return tuple(_packs())
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def normalize_pack_code(value: object) -> str:
    """Canonical pack code for ``value`` (``"zh_TW"`` -> ``"zh-tw"``), or ``""``."""
    token = str(value or "").strip().lower().replace("_", "-")
    return token if token in _packs() else ""


def resolve_packs(codes: Iterable[object]) -> tuple[LocalePack, ...]:
    """The known packs among ``codes``, deduplicated, in registry order."""
    wanted = {normalize_pack_code(code) for code in codes or ()}
    packs = _packs()
    return tuple(pack for code, pack in packs.items() if code in wanted)


def pack_label(code: object) -> str:
    """The human name of a pack, or the raw value when it is unknown."""
    pack = _packs().get(normalize_pack_code(code))
    return pack.label if pack is not None else str(code or "")


def detect_packs(
    *,
    domain: str = "",
    texts: Iterable[object] = (),
    environment_language: str = "",
    environment_confidence: str = "",
) -> LocaleDetection:
    """:func:`detect_locale_packs` over the whole registry."""
    return detect_locale_packs(
        _packs().values(),
        domain=domain,
        texts=texts,
        environment_language=environment_language,
        environment_confidence=environment_confidence,
    )


def romanize_name(value: object) -> tuple[RomanizedName, ...]:
    """Romanize a personal name written in any pack's script (``()`` if none)."""
    return romanize_with_packs(value, _packs().values())


def romanize_pair(first: object, last: object) -> tuple[RomanizedName, ...]:
    """Romanize a (given name, surname) pair written in any pack's script."""
    return romanize_name_pair(first, last, _packs().values())


def keyboard_candidates(packs: Iterable[LocalePack]) -> tuple[str, ...]:
    """Every keyboard-mapped phrase of ``packs``, as keystrokes."""
    return layout_candidates(layout for pack in packs for layout in pack.keyboard_layouts)


def keyboard_crack_candidates(packs: Iterable[LocalePack]) -> tuple[str, ...]:
    """The offline crack candidates of the packs' keyboard phrases (with a policy symbol)."""
    return layout_crack_candidates(layout for pack in packs for layout in pack.keyboard_layouts)


def keyboard_phrase_words(packs: Iterable[LocalePack]) -> tuple[str, ...]:
    """The packs' curated keyboard phrases in their own script, as crack seed words."""
    return layout_phrase_words(layout for pack in packs for layout in pack.keyboard_layouts)


def base_pack() -> LocalePack:
    """English: the pack every estate gets, whatever its profile says.

    Not reached through the directory-locale registry (English is not a
    directory locale) and not a policy choice.
    """
    from adscan_core.password_locales.data.en import PACK  # noqa: PLC0415

    return PACK


def pack_for_language(code: object) -> LocalePack | None:
    """The pack of a profile language code (``en``, ``es``, ``zh-tw``), or ``None``.

    English is the base pack; any other language's pack is the one its
    directory locale references.
    """
    token = str(code or "").strip().lower().replace("_", "-")
    if not token:
        return None
    if token == "en":
        return base_pack()
    from adscan_core.directory_locale.registry import get_directory_locale  # noqa: PLC0415

    locale = get_directory_locale(token)
    return locale.password_pack if locale is not None else None


def licensed_lists(packs: Iterable[LocalePack]) -> tuple[LicensedPasswordList, ...]:
    """Every licensed password list of ``packs``, in pack order."""
    out: list[LicensedPasswordList] = []
    for pack in packs:
        for entry in pack.licensed_lists:
            if entry not in out:
                out.append(entry)
    return tuple(out)


def licensed_passwords(packs: Iterable[LocalePack]) -> tuple[str, ...]:
    """The passwords of every licensed list of ``packs``, deduplicated, in order."""
    seen: set[str] = set()
    out: list[str] = []
    for entry in licensed_lists(packs):
        for value in entry.passwords():
            if value not in seen:
                seen.add(value)
                out.append(value)
    return tuple(out)


def licensed_spray_passwords(packs: Iterable[LocalePack]) -> tuple[str, ...]:
    """The head of each licensed list that may join the spray shortlist.

    Ordered candidates only: a pick from the shortlist is still one spray, so
    these never raise how many sign-in attempts a run makes.
    """
    seen: set[str] = set()
    out: list[str] = []
    for entry in licensed_lists(packs):
        if entry.spray_top <= 0:
            continue
        for value in entry.passwords()[: entry.spray_top]:
            if value not in seen:
                seen.add(value)
                out.append(value)
    return tuple(out)


def licensed_sources(packs: Iterable[LocalePack]) -> tuple[LicensedPasswordList, ...]:
    """One entry per upstream source among ``packs``' licensed lists (first list of each)."""
    out: dict[str, LicensedPasswordList] = {}
    for entry in licensed_lists(packs):
        out.setdefault(entry.source, entry)
    return tuple(out.values())


def calendar_tokens(packs: Iterable[LocalePack], gregorian_year: int) -> tuple[str, ...]:
    """Every non-Gregorian written form of ``gregorian_year`` the packs use."""
    out: list[str] = []
    for pack in packs:
        for era in pack.calendar_eras:
            for token in era.tokens(gregorian_year):
                if token not in out:
                    out.append(token)
    return tuple(out)


__all__ = [
    # LOCALE_PACKS and PACK_CODES are module attributes served lazily by the
    # module ``__getattr__`` (read from the directory-locale registry on first
    # use), so they are imported by name, never star-exported.
    "MAX_TEXTS_EXAMINED",
    "CalendarEra",
    "CrackMask",
    "DetectionSignals",
    "KeyboardLayout",
    "LicensedPasswordList",
    "LocaleDetection",
    "LocalePack",
    "NameRomanization",
    "RomanizedName",
    "base_pack",
    "calendar_tokens",
    "pack_for_language",
    "detect_packs",
    "keyboard_candidates",
    "keyboard_crack_candidates",
    "keyboard_phrase_words",
    "layout_keys",
    "licensed_lists",
    "licensed_passwords",
    "licensed_sources",
    "licensed_spray_passwords",
    "normalize_pack_code",
    "pack_label",
    "resolve_packs",
    "romanize_name",
    "romanize_pair",
]
