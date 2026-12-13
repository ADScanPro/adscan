"""Requirement text in a report language: official wording, or a declared translation.

A compliance annex quotes two kinds of text, and they are translated by two
different rules (spec ``docs/superpowers/specs/2026-11-17-report-language-es.md``
§ 5.6):

* **ADscan's own prose** around a requirement (what the control concerns, why a
  requirement is out of scope, the conformity sentences) is product copy and
  goes through the message tables like any other report sentence.
* **The requirement itself** (its citation, its title, the operative sentence
  quoted from the norm) belongs to the publisher. Where the publisher issues an
  official text in the report language, the report quotes THAT text, never a
  translation of the English, and records where it was read. Where no official
  text exists in that language, the report may carry a faithful translation by
  ADscan, and it says so on the page.

This module is the mechanism; the data for a language lives beside it in
``official_texts_<suffix>.py`` (``official_texts_es``), indexed statically by
:func:`_language_data` so every build carries it. Nothing here branches on a
language code: a third language adds one data module and one line in the index.

Per framework and language, one :class:`RequirementTextEdition` says what the
annex quotes and from where. Its ``titles`` field is one of three answers:

``official``
    The requirement texts are quoted from the publisher's official version in
    this language, one :class:`OfficialRequirementText` per requirement, each
    with the URL of the official text it was read from (EUR-Lex for an EU act).
``original``
    The engine's catalog is already written in this language (the ENS
    catalog: its measure names are the wording of RD 311/2022, and its
    descriptions are Spanish in every report), so it is printed as it stands.
``unofficial_translation``
    No official text in this language is held. The titles are ADscan's faithful
    translation (message tables), identifiers unchanged, and the edition's
    ``language_note`` states it on the page.

Standard library only: the web backend and the launcher import
``adscan_core.reporting.i18n``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE, get_language
from adscan_core.reporting.i18n.runtime import active_report_language, gettext

#: The requirement texts are quoted from the publisher's official version.
TITLES_OFFICIAL = "official"
#: The catalog already holds the official text in this language.
TITLES_ORIGINAL = "original"
#: ADscan's own faithful translation, declared on the page.
TITLES_UNOFFICIAL_TRANSLATION = "unofficial_translation"

TITLE_SOURCES = (TITLES_OFFICIAL, TITLES_ORIGINAL, TITLES_UNOFFICIAL_TRANSLATION)


@dataclass(frozen=True)
class OfficialRequirementText:
    """One requirement as the publisher's official text in a language words it.

    Attributes:
        reference: The citation as a reader of that language writes it.
        title: The article title, or, for a paragraph or a point the act does
            not title, a descriptor built from the official wording of that
            paragraph or point (stated in the data module, per entry).
        citation: The operative sentence, quoted verbatim from the official
            text. ``[...]`` marks an omission, as in the English transcription.
        grouping: Where the requirement sits in the act, in that language.
        source_url: The official text the wording was read from.
    """

    reference: str
    title: str
    citation: str
    grouping: str
    source_url: str


@dataclass(frozen=True)
class RequirementTextEdition:
    """What a framework's annex quotes in one language, and from where.

    The provenance statement of the annex (``framework_provenance``) is written
    from this record in a language other than the source, because the facts of
    an edition differ by language version (the Spanish text of DORA has no
    corrigendum; the English one has none in English either, for other
    reasons), and a translated sentence about the English version would state
    the wrong facts.
    """

    framework: str
    titles: str
    authority: str
    instrument_scheme: str
    instrument_id: str
    instrument_title: str
    edition: str
    verified_on: str
    text_state: str
    source_url: str
    change_channel_url: str = ""
    change_channel_label: str = ""
    requirement_text_note: str = ""
    language_note: str = ""
    #: The framework's name in this language, when it differs from the source
    #: language's (``DORA (UE 2022/2554)``). Empty keeps the source name.
    display_name: str = ""

    @property
    def citation(self) -> str:
        """The instrument id as a reader of this language cites it."""
        return f"{self.instrument_scheme} {self.instrument_id}".strip()


def _language_data(code: str) -> Any:
    """The data module of a language, or ``None`` when it ships none.

    Static imports (never ``importlib``), so PyInstaller, PyArmor and the
    Windows bundle carry the data as ordinary modules.
    """
    from adscan_core.reporting.i18n import official_texts_es, official_texts_zh_tw  # noqa: PLC0415

    return {"es": official_texts_es, "zh-TW": official_texts_zh_tw}.get(code)


def _resolve(language: str | None) -> str:
    return get_language(language).code if language else active_report_language()


def requirement_text_edition(framework: str, language: str | None = None) -> RequirementTextEdition | None:
    """The edition record of ``framework`` in ``language`` (default: the active one).

    ``None`` in the source language, whose record is
    ``framework_provenance.FRAMEWORK_PROVENANCE``, and for a framework the
    language has no record for.
    """
    code = _resolve(language)
    if code == SOURCE_LANGUAGE:
        return None
    data = _language_data(code)
    editions: Mapping[str, RequirementTextEdition] = getattr(data, "EDITIONS", {}) if data else {}
    return editions.get(framework)


def official_requirement_text(
    framework: str, requirement_id: str, language: str | None = None
) -> OfficialRequirementText | None:
    """The official wording of one requirement in ``language``, when one is held."""
    code = _resolve(language)
    if code == SOURCE_LANGUAGE:
        return None
    data = _language_data(code)
    texts: Mapping[str, Mapping[str, OfficialRequirementText]] = (
        getattr(data, "REQUIREMENTS", {}) if data else {}
    )
    return (texts.get(framework) or {}).get(requirement_id)


#: Requirement-catalog fields that are ADscan prose, translated through the
#: message tables (the catalogs mark them with ``gettext_noop``).
PROSE_FIELDS: tuple[str, ...] = ("description", "domain", "focus")


def localized_requirement_metadata(
    framework: str, requirement_id: str, metadata: Mapping[str, Any]
) -> dict[str, Any]:
    """One requirement's catalog metadata as the active language prints it.

    The ONE place a requirement's citation and title change language. In the
    source language the metadata comes back as a plain copy, so English output
    is unchanged. Otherwise:

    * ``official``: ``id`` (the citation), ``name`` and ``citation`` come from
      the official text of that language;
    * ``unofficial_translation``: ``name`` goes through the message tables;
    * ``original``: the metadata is printed as it stands, because the catalog
      is already written in that language;

    and otherwise the ADscan prose fields (:data:`PROSE_FIELDS`) go through the
    message tables. Identifiers that are not citations of an act (``A.5.15``,
    ``op.acc.5``, ``1.1.1``, ``Req. 1``) never change.
    """
    out = dict(metadata)
    if active_report_language() == SOURCE_LANGUAGE:
        return out
    edition = requirement_text_edition(framework)
    if edition is not None and edition.titles == TITLES_ORIGINAL:
        return out
    official = official_requirement_text(framework, requirement_id)
    if official is not None:
        if "id" in out:
            out["id"] = official.reference
        out["name"] = official.title
        if "citation" in out:
            out["citation"] = official.citation
    elif edition is not None and edition.titles == TITLES_UNOFFICIAL_TRANSLATION:
        name = out.get("name")
        if isinstance(name, str) and name:
            out["name"] = gettext(name)
    for field in PROSE_FIELDS:
        value = out.get(field)
        if isinstance(value, str) and value:
            out[field] = gettext(value)
    return out


def localized_requirement_catalog(framework: str, catalog: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any]:
    """A whole requirement catalog in the active language (the catalog itself in the source language)."""
    if active_report_language() == SOURCE_LANGUAGE:
        return catalog
    return {
        requirement_id: localized_requirement_metadata(framework, requirement_id, metadata)
        for requirement_id, metadata in catalog.items()
    }


__all__ = [
    "OfficialRequirementText",
    "PROSE_FIELDS",
    "RequirementTextEdition",
    "TITLES_OFFICIAL",
    "TITLES_ORIGINAL",
    "TITLES_UNOFFICIAL_TRANSLATION",
    "TITLE_SOURCES",
    "localized_requirement_catalog",
    "localized_requirement_metadata",
    "official_requirement_text",
    "requirement_text_edition",
]
