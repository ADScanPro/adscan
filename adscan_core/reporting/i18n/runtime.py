"""Report-language runtime: the active language and the message lookups.

The language is set once per render (:func:`report_language_scope`) in a
``ContextVar``, default the source language, so every copy function called
inside that render answers in it and every caller outside it (the web backend,
which never opens a scope) keeps getting English.

Messages are keyed by their English source text (gettext style). A table maps
the English to the translation:

* a plain message: ``"Attack paths": "Rutas de ataque"``;
* a plural message, keyed by the English singular: a mapping from each of the
  language's CLDR categories (:class:`~.languages.PluralRules`) to its form,
  ``"{n} route": {"one": "{n} ruta", "other": "{n} rutas"}``;
* a message with a context: key ``context + "\\x04" + message`` (gettext's
  convention), for one English string with two meanings.

Editing an English string changes its key, so its translation goes missing
and the guards fail until it is re-reviewed. A missing translation never
raises: it renders the English, and the scope records it
(:func:`translation_gaps`) so the command can say how many fell back.

Tables are Python modules, never data files, so every build (PyInstaller,
PyArmor, the LITE image, the Windows bundle) carries them as code. The shipped
tables are indexed statically in :mod:`.tables`; the PRO package adds its own
with :func:`register_messages` when it is imported (``adscan_core`` never
imports ``pro``).

Standard library only.
"""

from __future__ import annotations

import re

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator, Mapping

from adscan_core.reporting.i18n.languages import LANGUAGES, SOURCE_LANGUAGE, resolve_language_code
from adscan_core.reporting.i18n.slots import FORMAT_SLOT, fit_slot_spacing

Message = str | Mapping[str, str]

_ACTIVE: ContextVar[str] = ContextVar("adscan_report_language", default=SOURCE_LANGUAGE)
_GAPS: ContextVar[list[str] | None] = ContextVar("adscan_report_language_gaps", default=None)

#: Tables registered at runtime (the PRO package), per language, in order.
_EXTRA_TABLES: dict[str, list[Mapping[str, Message]]] = {}
#: The merged table per language, built on first use and dropped on registration.
_MERGED_CACHE: dict[str, dict[str, Message]] = {}

CONTEXT_SEPARATOR = "\x04"


def active_report_language() -> str:
    """The code of the language the current render is in."""
    return _ACTIVE.get()


def persists_in_source_language() -> bool:
    """Whether what is computed now may be written into a workspace file.

    A workspace file (``technical_report.json`` first) is a versioned output
    contract read by the web platform and by integrators, and its prose is
    English: the source form that every render translates on read. A value
    computed inside a translated render scope is in the render's language, so
    the writer refuses it (``_save_technical_report``) and the caller persists
    its derivation from a source-language pass instead.
    """
    return _ACTIVE.get() == SOURCE_LANGUAGE


@contextmanager
def report_language_scope(lang: str | None) -> Iterator[None]:
    """Render everything inside the block in ``lang`` (code, name or alias).

    Opens a fresh gap record, so :func:`translation_gaps` reports only what
    fell back inside this render.

    Raises:
        ValueError: ``lang`` is not a registered language.
    """
    code = resolve_language_code(lang)
    token = _ACTIVE.set(code)
    gaps_token = _GAPS.set([])
    try:
        yield
    finally:
        _GAPS.reset(gaps_token)
        _ACTIVE.reset(token)


def translation_gaps() -> tuple[str, ...]:
    """The messages that fell back to English inside the current scope, in order."""
    return tuple(dict.fromkeys(_GAPS.get() or ()))


def register_messages(lang: str, table: Mapping[str, Message]) -> None:
    """Add a message table for a registered language.

    A message present in two tables must carry the same translation; a
    conflict is reported the first time that language's table is built.

    Raises:
        ValueError: ``lang`` is not a registered language.
    """
    code = resolve_language_code(lang)
    if code not in LANGUAGES:  # pragma: no cover - resolve already refuses
        raise ValueError(f"Unknown report language {lang!r}")
    _EXTRA_TABLES.setdefault(code, []).append(table)
    _MERGED_CACHE.pop(code, None)


def _merge(code: str, tables: list[Mapping[str, Message]]) -> dict[str, Message]:
    merged: dict[str, Message] = {}
    for table in tables:
        for key, value in table.items():
            if key in merged and merged[key] != value:
                raise ValueError(f"Conflicting {code} translations for message {key!r}: {merged[key]!r} / {value!r}")
            merged[key] = value
    return merged


def shipped_tables() -> dict[str, dict[str, Message]]:
    """Every language's merged table: the shipped modules plus registered ones."""
    from adscan_core.reporting.i18n import tables  # noqa: PLC0415  (static index of the table modules)

    out: dict[str, dict[str, Message]] = {}
    for code in LANGUAGES:
        if code == SOURCE_LANGUAGE:
            continue
        if code not in _MERGED_CACHE:
            _MERGED_CACHE[code] = _merge(code, [*tables.CORE_TABLES.get(code, ()), *_EXTRA_TABLES.get(code, ())])
        out[code] = _MERGED_CACHE[code]
    return out


def _table(code: str) -> dict[str, Message]:
    if code not in _MERGED_CACHE:
        shipped_tables()
    return _MERGED_CACHE.get(code, {})


def _record_gap(key: str) -> None:
    gaps = _GAPS.get()
    if gaps is not None:
        gaps.append(key)


def record_translation_gap(key: str) -> None:
    """Record that something outside the message tables fell back to English.

    The catalog overlays call it (``catalog:<catalog>:<key>``), so
    :func:`translation_gaps` counts a missing catalog translation the same way
    as a missing message. A no-op outside a :func:`report_language_scope`.
    """
    _record_gap(key)


def _lookup(key: str, fallback: str) -> str:
    code = _ACTIVE.get()
    if code == SOURCE_LANGUAGE:
        return fallback
    value = _table(code).get(key)
    if isinstance(value, str):
        return value
    _record_gap(key)
    return fallback


def _plural_lookup(key: str, singular: str, plural: str, n: int) -> str:
    code = _ACTIVE.get()
    language = LANGUAGES[code]
    if code == SOURCE_LANGUAGE:
        return singular if language.plural.category(n) == "one" else plural
    english = singular if LANGUAGES[SOURCE_LANGUAGE].plural.category(n) == "one" else plural
    value = _table(code).get(key)
    if isinstance(value, Mapping) and set(value) == set(language.plural.categories):
        return value[language.plural.category(n)]
    _record_gap(key)
    return english


def gettext(message: str) -> str:
    """The active language's translation of an English message."""
    return _lookup(message, message)


_ = gettext


def ngettext(singular: str, plural: str, n: int) -> str:
    """The form of a counted message for ``n``, by the language's plural rules."""
    return _plural_lookup(singular, singular, plural, n)


def pgettext(context: str, message: str) -> str:
    """``gettext`` for an English message whose meaning depends on ``context``."""
    return _lookup(f"{context}{CONTEXT_SEPARATOR}{message}", message)


def npgettext(context: str, singular: str, plural: str, n: int) -> str:
    """``ngettext`` with a context."""
    return _plural_lookup(f"{context}{CONTEXT_SEPARATOR}{singular}", singular, plural, n)


def is_translation(text: str) -> bool:
    """Whether ``text`` is already a translation in the active language.

    For a reader that receives a sentence it did not compose and cannot tell
    which render wrote it: a scan stores the source language, while a value
    re-derived inside this render is already in the document's language.
    Looking the second up as an English key would record a translation gap for
    a string that has none. Always False in the source language.
    """
    code = _ACTIVE.get()
    if code == SOURCE_LANGUAGE or not text:
        return False
    table = _table(code)
    values = _VALUES_CACHE.get(code)
    if values is None or values[0] is not table:
        flat: set[str] = set()
        for value in table.values():
            if isinstance(value, str):
                flat.add(value)
            elif isinstance(value, Mapping):
                flat.update(str(form) for form in value.values())
        values = (table, frozenset(flat))
        _VALUES_CACHE[code] = values
    return text in values[1]


#: Per language, the merged table a value set was built from and the set.
_VALUES_CACHE: dict[str, tuple[dict[str, Message], frozenset[str]]] = {}


def translate_exact(text: str) -> str | None:
    """The active language's translation of ``text`` as a whole message, or ``None``.

    Unlike :func:`gettext` it records no gap: the caller has a fallback.
    """
    code = _ACTIVE.get()
    if code == SOURCE_LANGUAGE or not text:
        return None
    value = _table(code).get(text)
    return value if isinstance(value, str) else None


_PLACEHOLDER = re.compile(r"\{(\w+)\}")
#: Literal characters a template is filed under, so a lookup reads a few candidates.
_FILLED_PREFIX = 10
#: A template is a credible source of a stored sentence only when most of it is
#: its own words: "{items} and {last}" would otherwise match any text with "and".
_FILLED_MIN_LITERAL = 24
_FILLED_MIN_LITERAL_SHARE = 0.3
#: Per language: the merged table the index was built from, and the index.
_FILLED_CACHE: dict[str, tuple[dict[str, Message], dict[str, list[tuple[str, re.Pattern[str], tuple[str, ...]]]]]] = {}


def _filled_index(code: str) -> dict[str, list[tuple[str, re.Pattern[str], tuple[str, ...]]]]:
    table = _table(code)
    cached = _FILLED_CACHE.get(code)
    if cached is not None and cached[0] is table:
        return cached[1]
    index: dict[str, list[tuple[str, re.Pattern[str], tuple[str, ...]]]] = {}
    for key, value in table.items():
        if not isinstance(value, str) or "\x04" in key or "{{" in key or "}}" in key:
            continue
        names = tuple(_PLACEHOLDER.findall(key))
        literals = _PLACEHOLDER.split(key)[::2]
        if not names or any("{" in part or "}" in part for part in literals):
            continue
        if sum(len(part) for part in literals) < _FILLED_MIN_LITERAL:
            continue
        pattern = re.compile("(.+?)".join(re.escape(part) for part in literals), re.S)
        index.setdefault(literals[0][:_FILLED_PREFIX], []).append((key, pattern, names))
    _FILLED_CACHE[code] = (table, index)
    return index


def translate_filled(text: str) -> str | None:
    """``text`` read as one of ADscan's English templates filled with values, translated.

    For a sentence a scan stored already filled in (a host, an account, a
    title inside it): the template it came from is found among the active
    language's messages, its values are read back out of ``text``, and the
    translation is filled with the same values. A value that is itself a
    message reads in the active language too. A template is accepted only when
    the English, filled with the values read, reproduces ``text`` exactly.
    Returns ``None`` (and records nothing) when no template does.
    """
    code = _ACTIVE.get()
    if code == SOURCE_LANGUAGE or not text:
        return None
    table = _table(code)
    index = _filled_index(code)
    for length in sorted({len(prefix) for prefix in index}, reverse=True):
        for key, pattern, names in index.get(text[:length], ()):
            if len(key) - sum(len(name) + 2 for name in names) < _FILLED_MIN_LITERAL_SHARE * len(text):
                continue
            match = pattern.fullmatch(text)
            if match is None:
                continue
            values: dict[str, str] = {}
            consistent = True
            for name, captured in zip(names, match.groups()):
                if values.setdefault(name, captured) != captured:
                    consistent = False
                    break
            if not consistent or key.format(**values) != text:
                continue
            localized = {name: translate_exact(value) or value for name, value in values.items()}
            try:
                return _fitted(str(table[key]), localized).format(**localized)
            except (KeyError, IndexError, ValueError):
                continue
    return None


def gettext_noop(message: str) -> str:
    """Mark an English message for translation and return it unchanged.

    For a label held in a module-level table, which is built once at import
    time: translating there would freeze the language of whichever scope first
    imported the module (a lazy import inside a Spanish render would leave the
    table Spanish for every later English caller, the web included). The table
    keeps its English, the guards see the message, and the function that reads
    the table translates at call time with ``gettext(value)``.
    """
    return message


def pgettext_noop(context: str, message: str) -> str:  # noqa: ARG001 - the context is read by the extractor
    """:func:`gettext_noop` for a message translated later with ``pgettext(context, value)``."""
    return message


def _fitted(template: str, params: Mapping[str, Any]) -> str:
    """``template`` with the spacing around each slot fitted to its value (:mod:`.slots`)."""
    language = LANGUAGES[active_report_language()]
    if not language.lists.unspaced_script:
        return template
    return fit_slot_spacing(template, FORMAT_SLOT, params, language)


def tr(message: str, /, **params: Any) -> str:
    """Translate, then fill the ``{named}`` placeholders."""
    return _fitted(gettext(message), params).format(**params)


def trn(singular: str, plural: str, n: int, /, **params: Any) -> str:
    """Translate a counted message, then fill it; ``{n}`` is the count unless given."""
    values = {"n": n, **params}
    return _fitted(ngettext(singular, plural, n), values).format(**values)
