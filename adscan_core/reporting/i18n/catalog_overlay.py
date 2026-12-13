"""Catalog overlays: translations of the two prose catalogs, merged at their accessors.

The finding catalog (``VULN_CATALOG``) and the attack-step catalog carry most of
a report's prose, and every entry also carries commands, URLs, ids and registry
values that must never change. So a translation is not a copy of the entry: it
is an *overlay* that mirrors only the entry's translatable leaves (spec
``docs/superpowers/specs/2026-11-17-report-language-es.md`` § 5.4):

* the leaves are declared once per catalog in a schema
  (:data:`TRANSLATABLE_VULN_FIELDS`, :data:`TRANSLATABLE_STEP_FIELDS`);
  :func:`translatable_view` projects an English entry onto it, and that
  projection is exactly the shape the overlay must have;
* lists are positional: an overlay has the English entry's number of options,
  steps and commands;
* a runbook option's ``when_to_use`` (``"Primary"`` or ``"Fallback: <condition>"``)
  is translated through its condition only. The overlay key is ``condition``;
  the badge stays an English token the renderer parses and then translates as
  a UI label;
* each overlay dict may carry ``_src``: the :func:`source_digest` of every
  English field it translates. An English edit changes the digest, so guard 4
  fails until the translation is reviewed again.

:func:`merge_overlay` replaces the declared leaves and keeps every other leaf
from English; anything else is an :class:`OverlayShapeError`. The catalogs
register here (:func:`register_overlay_catalog`, the same injection direction as
``set_finding_catalog_provider``: ``adscan_core`` never imports the catalogs),
which is what :func:`catalog_gaps` and ``scripts/i18n_stale.py`` read.

Languages come from the registry (:mod:`.languages`). A catalog maps a language
code to that language's overlay package, which exposes ``CHUNK_OF`` (key to the
chunk module that owns its translation, so translators never share a file) and
``CHUNKS`` (chunk name to its entries). A new language is a new package and one
line in each catalog's index; nothing here branches on a language code.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Mapping, Sequence

from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE, resolve_language_code
from adscan_core.reporting.i18n.runtime import active_report_language, record_translation_gap

#: A translatable string leaf.
TEXT = "text"
#: ``when_to_use``: the badge stays, the condition after ``": "`` is translated
#: (overlay key ``condition``).
CONDITION = "condition"

#: The overlay key a :data:`CONDITION` field is translated through.
CONDITION_KEY = "condition"
#: The badge and separator a translated condition is re-attached with.
_CONDITION_SEPARATOR = ":"

#: Keys that are never translated, refused even without a schema.
VERBATIM_KEYS = frozenset({"command", "platform", "audience", "url", "requires", "cvss", "cwe", "severity", "id"})

_COMMANDS = [{"intro": TEXT}]
#: A verify / exploit command: its ``intro`` and its ``fixed_when`` status line
#: (what the command's output shows once the weakness is fixed) are both prose.
_VERIFY_ITEM = {"intro": TEXT, "fixed_when": TEXT}
#: A declared coverage gap: only its operator-facing ``reason`` is translated;
#: ``method`` / ``kind`` are verbatim tokens the overlay keeps from English.
_GAPS = [{"reason": TEXT}]
_VERIFICATION = {
    "verify": [_VERIFY_ITEM],
    "exploit": [_VERIFY_ITEM],
    "references": [{"title": TEXT}],
    "gaps": _GAPS,
}

#: The translatable leaves of a ``VULN_CATALOG`` entry (spec § 3.1).
TRANSLATABLE_VULN_FIELDS: Mapping[str, Any] = {
    "title": TEXT,
    "category": TEXT,
    "summary": TEXT,
    "description": TEXT,
    "impact": TEXT,
    "remediation": [TEXT],
    "remediation_effort": TEXT,
    "remediation_options": [
        {
            "approach": TEXT,
            "when_to_use": CONDITION,
            "steps": [TEXT],
            "commands": _COMMANDS,
            "validation": TEXT,
            "validation_commands": _COMMANDS,
        }
    ],
    "verification": _VERIFICATION,
}

#: The translatable leaves of an attack-step entry, as the flat view
#: ``attack_step_catalog.step_translatable_source`` builds: the narratives and
#: per-edge remediation (``_NARRATIVE_OVERLAYS``), the verification block
#: (``_VERIFICATION_OVERLAYS``) and the entry fields (``_CATALOG_ENTRIES``).
TRANSLATABLE_STEP_FIELDS: Mapping[str, Any] = {
    "long": TEXT,
    "short": TEXT,
    "remediation": [TEXT],
    "verify": [_VERIFY_ITEM],
    "exploit": [_VERIFY_ITEM],
    "references": [{"title": TEXT}],
    "gaps": _GAPS,
    "description": TEXT,
    "remediation_effort": TEXT,
}

#: Where an overlay dict keeps the digests of the English fields it translates.
SOURCE_KEY = "_src"

#: A field whose English is still this sentinel has no authored copy yet, so it
#: is not translatable and not a translation gap until the writer delivers it.
#: Mirrors ``verification_model.WRITER_PENDING_PREFIX``; this module is
#: stdlib-only by contract and must not import it.
_WRITER_PENDING_PREFIX = "WRITER-PENDING:"


class OverlayShapeError(ValueError):
    """An overlay does not fit its English entry (length, key, type or a verbatim field)."""


def _canonical(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _canonical(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(v) for v in value]
    return value


def source_digest(value: Any) -> str:
    """The first 12 hex digits of the sha256 of ``value`` as canonical JSON.

    Key order, tuple versus list and non-ASCII escaping do not change it.
    """
    text = json.dumps(_canonical(value), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _condition_of(when_to_use: str) -> str | None:
    badge, separator, condition = when_to_use.partition(_CONDITION_SEPARATOR)
    return condition.strip() if separator and condition.strip() else None


def translatable_view(english: Any, schema: Any) -> Any:
    """Project an English value onto its schema: the shape its overlay mirrors.

    Empty strings and fields are dropped. Lists keep every position (an
    element with nothing to translate becomes ``{}``), because overlays are
    positional; a list with nothing to translate at all is dropped.
    """
    if schema == TEXT:
        if not (isinstance(english, str) and english.strip()):
            return None
        if english.startswith(_WRITER_PENDING_PREFIX):
            return None
        return english
    if isinstance(schema, list):
        if not isinstance(english, (list, tuple)):
            return None
        items = [translatable_view(item, schema[0]) for item in english]
        if not any(items):
            return None
        return [item if item is not None else ({} if isinstance(schema[0], Mapping) else "") for item in items]
    if isinstance(schema, Mapping):
        if not isinstance(english, Mapping):
            return None
        view: dict[str, Any] = {}
        for field, node in schema.items():
            if field not in english:
                continue
            if node == CONDITION:
                condition = _condition_of(str(english[field] or ""))
                if condition is not None:
                    view[CONDITION_KEY] = condition
                continue
            projected = translatable_view(english[field], node)
            if projected:
                view[field] = projected
        return view or None
    return None


def expected_sources(english: Mapping[str, Any], schema: Mapping[str, Any]) -> dict[str, str]:
    """The ``_src`` block a complete overlay of ``english`` carries."""
    view = translatable_view(english, schema) or {}
    return {field: source_digest(value) for field, value in view.items()}


def _condition_field(schema: Mapping[str, Any] | None, english: Mapping[str, Any]) -> str | None:
    if schema is not None:
        return next((f for f, node in schema.items() if node == CONDITION), None)
    return "when_to_use" if "when_to_use" in english else None


def merge_overlay(english: Any, overlay: Any, *, schema: Any = None, path: str = "") -> Any:
    """Return ``english`` with the overlay's translated leaves in place.

    The English value is never mutated; containers on the overlay's paths are
    copied (a list keeps its type), every other leaf is shared. Without a
    schema the merge is structural: any string leaf English has may be
    replaced, except the :data:`VERBATIM_KEYS`. With one, only the schema's
    leaves may be.

    Raises:
        OverlayShapeError: A list length, key or type does not match English,
            or the overlay touches a field that is never translated.
    """
    where = path or "<root>"
    if overlay is None:
        return english
    if schema == TEXT or (schema is None and isinstance(english, str)):
        if not isinstance(english, str) or not isinstance(overlay, str):
            raise OverlayShapeError(f"{where}: expected a string translation of a string")
        return overlay
    if isinstance(schema, list) or (schema is None and isinstance(english, (list, tuple))):
        if not isinstance(english, (list, tuple)) or not isinstance(overlay, (list, tuple)):
            raise OverlayShapeError(f"{where}: expected a list")
        if len(english) != len(overlay):
            raise OverlayShapeError(f"{where}: {len(overlay)} items for {len(english)} in English")
        node = schema[0] if isinstance(schema, list) else None
        merged = [
            merge_overlay(item, translated, schema=node, path=f"{path}[{index}]")
            for index, (item, translated) in enumerate(zip(english, overlay))
        ]
        return tuple(merged) if isinstance(english, tuple) else merged
    if isinstance(schema, Mapping) or (schema is None and isinstance(english, Mapping)):
        if not isinstance(english, Mapping) or not isinstance(overlay, Mapping):
            raise OverlayShapeError(f"{where}: expected a mapping")
        result = dict(english)
        condition_field = _condition_field(schema, english)
        for key, value in overlay.items():
            here = f"{path}.{key}"
            if key == SOURCE_KEY:
                continue
            if key in VERBATIM_KEYS:
                raise OverlayShapeError(f"{here}: {key!r} is never translated")
            if key == CONDITION_KEY and condition_field is not None:
                result[condition_field] = _merge_condition(english.get(condition_field), value, here)
                continue
            if schema is not None and (key not in schema or schema[key] == CONDITION):
                raise OverlayShapeError(f"{here}: {key!r} is not a translatable field")
            if key not in english:
                raise OverlayShapeError(f"{here}: English has no {key!r}")
            result[key] = merge_overlay(english[key], value, schema=None if schema is None else schema[key], path=here)
        return result
    raise OverlayShapeError(f"{where}: {type(english).__name__} is never translated")


def _merge_condition(when_to_use: Any, condition: Any, where: str) -> Any:
    if condition is None:
        return when_to_use
    if not isinstance(when_to_use, str) or _condition_of(when_to_use) is None:
        raise OverlayShapeError(f"{where}: English {when_to_use!r} carries no condition")
    if not isinstance(condition, str) or not condition.strip():
        raise OverlayShapeError(f"{where}: expected a non-empty condition")
    badge = when_to_use.partition(_CONDITION_SEPARATOR)[0].rstrip()
    return f"{badge}{_CONDITION_SEPARATOR} {condition}"


def overlay_leaf_pairs(english: Any, overlay: Any, schema: Any, path: str = "") -> Iterator[tuple[str, str, str]]:
    """``(path, English text, translated text)`` for every translated leaf."""
    view = translatable_view(english, schema)
    yield from _pairs(view, overlay, path)


def _pairs(view: Any, overlay: Any, path: str) -> Iterator[tuple[str, str, str]]:
    if isinstance(view, str) and isinstance(overlay, str):
        yield path, view, overlay
    elif isinstance(view, list) and isinstance(overlay, (list, tuple)):
        for index, (item, translated) in enumerate(zip(view, overlay)):
            yield from _pairs(item, translated, f"{path}[{index}]")
    elif isinstance(view, Mapping) and isinstance(overlay, Mapping):
        for key, item in view.items():
            if key in overlay:
                yield from _pairs(item, overlay[key], f"{path}.{key}")


def _shape(value: Any) -> Any:
    if isinstance(value, str):
        return TEXT
    if isinstance(value, Mapping):
        return {k: _shape(v) for k, v in value.items() if k != SOURCE_KEY}
    if isinstance(value, (list, tuple)):
        return [_shape(v) for v in value]
    return type(value).__name__


# ── Registered catalogs ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class OverlayCatalog:
    """A catalog whose prose is translated through overlays.

    Attributes:
        name: Catalog id, used in debt keys (``catalog:<name>:<chunk>``) and gaps.
        id_prefix: Prefix of a gap id (``""`` for findings, ``"step:"`` for steps).
        schema: The translatable leaves of one entry.
        english: Key to the English source of each entry (the schema's fields).
        packages: Language code to that language's overlay package (``CHUNK_OF``,
            ``CHUNKS``). Called on use, so the index can be swapped in a test.
    """

    name: str
    id_prefix: str
    schema: Mapping[str, Any]
    english: Callable[[], Mapping[str, Mapping[str, Any]]]
    packages: Callable[[], Mapping[str, Any]]


_CATALOGS: dict[str, OverlayCatalog] = {}


def register_overlay_catalog(catalog: OverlayCatalog) -> None:
    """Register (or replace) a catalog; its module does this when imported."""
    _CATALOGS[catalog.name] = catalog


def overlay_catalogs() -> dict[str, OverlayCatalog]:
    """Every registered catalog, by name."""
    return dict(_CATALOGS)


def _resolve(lang: str | None) -> str:
    return active_report_language() if lang is None else resolve_language_code(lang)


def overlay_entry(catalog: OverlayCatalog, key: str, code: str) -> Mapping[str, Any] | None:
    """The overlay of one key in one language, read from the chunk that owns it."""
    package = catalog.packages().get(code)
    if package is None:
        return None
    chunk = package.CHUNK_OF.get(key)
    return package.CHUNKS.get(chunk, {}).get(key) if chunk else None


def localize_entry(catalog_name: str, key: str, english: Any, lang: str | None = None) -> Any:
    """``english`` with the overlay of ``lang`` (default: the active language) merged.

    The source language returns ``english`` itself, untouched. A translation
    that is missing, whole or per field, falls back to English and is recorded
    as a gap (``catalog:<name>:<key>``), so the render can say how many fell back.

    Raises:
        ValueError: ``lang`` is not a registered language.
        OverlayShapeError: The shipped overlay does not fit its English (guard 4).
    """
    code = _resolve(lang)
    if code == SOURCE_LANGUAGE:
        return english
    catalog = _CATALOGS[catalog_name]
    overlay = overlay_entry(catalog, key, code)
    view = translatable_view(english, catalog.schema) or {}
    if view and (overlay is None or set(view) - set(overlay)):
        record_translation_gap(f"catalog:{catalog_name}:{key}")
    if overlay is None:
        return english
    return merge_overlay(english, overlay, schema=catalog.schema, path=f"{catalog_name}:{key}")


# ── Gaps (guard 4, scripts/i18n_stale.py) ───────────────────────────────────


@dataclass(frozen=True)
class CatalogGap:
    """One field whose translation is missing, stale, misshapen or misplaced.

    ``reason`` is one of ``missing``, ``stale`` (the English changed since the
    translation was reviewed), ``shape`` (the overlay does not mirror the
    English), ``orphan`` (no such English key or field), ``unassigned`` (the
    key belongs to no chunk) or ``misplaced`` (the overlay sits in another chunk).
    """

    catalog: str
    chunk: str
    key: str
    field: str
    reason: str
    id_prefix: str = ""

    @property
    def id(self) -> str:
        return f"{self.id_prefix}{self.key}.{self.field}" if self.field else f"{self.id_prefix}{self.key}"


def _entry_gaps(catalog: OverlayCatalog, chunk: str, key: str, english: Any, overlay: Any) -> list[CatalogGap]:
    def gap(field: str, reason: str) -> CatalogGap:
        return CatalogGap(catalog.name, chunk, key, field, reason, catalog.id_prefix)

    view = translatable_view(english, catalog.schema) or {}
    if overlay is None:
        return [gap(field, "missing") for field in view]
    sources = overlay.get(SOURCE_KEY) or {}
    gaps = []
    for field, value in view.items():
        if field not in overlay:
            gaps.append(gap(field, "missing"))
        elif sources.get(field) != source_digest(value):
            gaps.append(gap(field, "stale"))
        elif _shape(overlay[field]) != _shape(value):
            gaps.append(gap(field, "shape"))
    gaps += [gap(field, "orphan") for field in overlay if field != SOURCE_KEY and field not in view]
    gaps += [gap(f"{SOURCE_KEY}.{field}", "orphan") for field in sources if field not in view]
    return gaps


def catalog_gaps(lang: str, *, catalog: str | None = None, chunk: str | None = None) -> list[CatalogGap]:
    """Every translation gap of ``lang``, optionally for one catalog or chunk.

    The source language has none. A registered language with no overlay
    package for a catalog reports every field of that catalog as missing.
    """
    code = resolve_language_code(lang)
    if code == SOURCE_LANGUAGE:
        return []
    gaps: list[CatalogGap] = []
    for name, entry_catalog in sorted(_CATALOGS.items()):
        if catalog is not None and name != catalog:
            continue
        package = entry_catalog.packages().get(code)
        chunk_of: Mapping[str, str] = getattr(package, "CHUNK_OF", {}) or {}
        chunks: Mapping[str, Mapping[str, Any]] = getattr(package, "CHUNKS", {}) or {}
        english = entry_catalog.english()
        for key in sorted(english):
            owner = chunk_of.get(key, "")
            found = _entry_gaps(entry_catalog, owner, key, english[key], chunks.get(owner, {}).get(key))
            if not owner and translatable_view(english[key], entry_catalog.schema):
                found = [CatalogGap(name, "", key, "", "unassigned", entry_catalog.id_prefix), *found]
            gaps += found
        for chunk_name, entries in sorted(chunks.items()):
            for key in sorted(entries):
                if key not in english:
                    gaps.append(CatalogGap(name, chunk_name, key, "", "orphan", entry_catalog.id_prefix))
                elif chunk_of.get(key) != chunk_name:
                    gaps.append(CatalogGap(name, chunk_name, key, "", "misplaced", entry_catalog.id_prefix))
    return [g for g in gaps if chunk is None or g.chunk == chunk]


def stale_or_missing(lang: str, *, catalog: str | None = None, chunk: str | None = None) -> list[str]:
    """The ids (``kerberoast.impact``, ``step:adminto.long``) of :func:`catalog_gaps`."""
    return [gap.id for gap in catalog_gaps(lang, catalog=catalog, chunk=chunk)]


def chunk_names(lang: str) -> dict[str, Sequence[str]]:
    """Catalog name to the chunk names of ``lang``'s overlay package."""
    code = resolve_language_code(lang)
    return {
        name: tuple(getattr(catalog.packages().get(code), "CHUNKS", {}) or ())
        for name, catalog in sorted(_CATALOGS.items())
    }
