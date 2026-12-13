"""The directory-locale registry: every locale an estate can be written in.

One module per locale under ``locales/``, each exporting ``LOCALE``
(:class:`~adscan_core.directory_locale.model.DirectoryLocale`). This is the
ONE place a locale is registered: the credential detectors read its labels and
encodings through ``vocabulary.py``, and the password pack registry
(``adscan_core.password_locales``) finds each locale's pack through the
locale's ``password_pack`` reference. Adding a locale is one data module and one
line in :data:`LOCALE_MODULES`; no detector and no engine changes.

All registered locales are active for detection at once: detection is cheap,
and a multinational's directory mixes languages. Legacy-encoding fallbacks are
tried only when a family's label is present in the raw bytes, and every locale
carries its own negative cases, which is what keeps false positives in check.

Locales load lazily, on first use, so importing this module costs nothing and
the password pack registry can import its own data without a cycle. Stdlib only.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from importlib import import_module
from typing import Iterator

from adscan_core.directory_locale.model import DirectoryLocale

#: The locale data modules, in the order they are consulted: detector keyword
#: alternatives, file-name packs and password packs follow this order. Legacy
#: encodings are tried multi-byte first, whatever the order here (see
#: ``vocabulary.decode_candidates``). Adding a locale is one entry here.
LOCALE_MODULES: tuple[str, ...] = (
    "adscan_core.directory_locale.locales.es",
    "adscan_core.directory_locale.locales.ca",
    "adscan_core.directory_locale.locales.eu",
    "adscan_core.directory_locale.locales.pt",
    "adscan_core.directory_locale.locales.fr",
    "adscan_core.directory_locale.locales.it",
    "adscan_core.directory_locale.locales.de",
    "adscan_core.directory_locale.locales.nl",
    "adscan_core.directory_locale.locales.pl",
    "adscan_core.directory_locale.locales.sv",
    "adscan_core.directory_locale.locales.fi",
    "adscan_core.directory_locale.locales.zh_tw",
    "adscan_core.directory_locale.locales.zh_cn",
    "adscan_core.directory_locale.locales.ja",
    "adscan_core.directory_locale.locales.ko",
    "adscan_core.directory_locale.locales.ru",
    "adscan_core.directory_locale.locales.ar",
    "adscan_core.directory_locale.locales.hi",
    "adscan_core.directory_locale.locales.el",
    "adscan_core.directory_locale.locales.he",
    "adscan_core.directory_locale.locales.th",
)

_LOCK = threading.RLock()
_loaded: tuple[DirectoryLocale, ...] | None = None
_loading = False
_extra: tuple[DirectoryLocale, ...] = ()
_generation = 0


def _load_modules() -> tuple[DirectoryLocale, ...]:
    locales: list[DirectoryLocale] = []
    seen: set[str] = set()
    for module_name in LOCALE_MODULES:
        locale = getattr(import_module(module_name), "LOCALE", None)
        if not isinstance(locale, DirectoryLocale):
            raise TypeError(f"{module_name}.LOCALE is not a DirectoryLocale")
        key = locale.code.lower()
        if key in seen:
            raise ValueError(f"duplicate directory locale {locale.code!r}")
        seen.add(key)
        locales.append(locale)
    return tuple(locales)


def directory_locales() -> tuple[DirectoryLocale, ...]:
    """Every registered locale, in :data:`LOCALE_MODULES` order."""
    global _loaded, _loading
    with _LOCK:
        if _loaded is None:
            if _loading:
                raise RuntimeError(
                    "a directory locale module asked for the registry while it was loading; "
                    "locale modules hold data only"
                )
            _loading = True
            try:
                _loaded = _load_modules()
            finally:
                _loading = False
        return _loaded + _extra


def registry_generation() -> int:
    """A counter that changes whenever the set of registered locales changes.

    Detectors cache their compiled patterns keyed on it, so a locale added at
    runtime (a test, :func:`temporary_directory_locales`) is picked up with no
    detector change and no stale cache.
    """
    return _generation


def get_directory_locale(code: str) -> DirectoryLocale | None:
    """The locale registered under ``code`` (case-insensitive), or ``None``."""
    wanted = str(code or "").strip().lower().replace("_", "-")
    for locale in directory_locales():
        if locale.code.lower() == wanted:
            return locale
    return None


@contextmanager
def temporary_directory_locales(*locales: DirectoryLocale) -> Iterator[None]:
    """Register extra locales for the duration of a block.

    The seam that proves a locale is data only: a test builds a
    :class:`DirectoryLocale` value, registers it here, and every detector reads
    it without a code change.
    """
    global _extra, _generation
    for locale in locales:
        if not isinstance(locale, DirectoryLocale):
            raise TypeError("temporary_directory_locales takes DirectoryLocale values")
    with _LOCK:
        previous = _extra
        _extra = previous + tuple(locales)
        _generation += 1
    try:
        yield
    finally:
        with _LOCK:
            _extra = previous
            _generation += 1


__all__ = [
    "LOCALE_MODULES",
    "directory_locales",
    "get_directory_locale",
    "registry_generation",
    "temporary_directory_locales",
]
