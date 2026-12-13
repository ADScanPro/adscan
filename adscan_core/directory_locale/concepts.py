"""Credential concepts: what a language-dependent secret rule is written against.

A rule that depends on human language (a label, its separator, its value; a file
name) is written ONCE against a concept, and the share secret engine's rule
compiler instantiates it from every registered locale's words for that concept.
No rule is ever copied per language, and a new language is a locale module, not
a rule edit.

Where a locale's words come from:

* ``password`` and ``username`` are the locale's existing ``labels``
  (``password`` and ``account`` kinds), so the detectors that already read them
  and the engine agree;
* every other concept is declared in the locale's ``concepts`` field
  (:class:`~adscan_core.directory_locale.model.ConceptVocabulary`), each word
  with a cited source. Those words reach only the rule compiler: words that also
  mean *key* must never reach the description detector.

A concept with no words in a locale is reported as a gap by the compiler, never
filled by guessing. Technical identifiers that stay English in every language
(``api_key``, ``token``, ``client_secret`` in code) are not concepts: they stay
plain rules.

The ``wiktionary`` seeds and ``english_terms`` feed the build-time helper that
PROPOSES candidate words for a new language (``native/share_secrets/compiler/
propose_concept_words.py``); a person or agent curates its review file into the
locale module. Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from adscan_core.directory_locale.model import (
    ACCOUNT,
    PASSWORD,
    ConceptVocabulary,
    CredentialLabel,
    DirectoryLocale,
    LabelKind,
    concept,
)
from adscan_core.directory_locale.scripts import LATIN, Script

ConceptRole = Literal["secret", "account"]


@dataclass(frozen=True)
class Concept:
    """One credential concept.

    Attributes:
        name: Identifier used by rule templates and locale modules.
        role: ``secret`` names a secret (its value is a finding candidate);
            ``account`` names an account (context for pairing and the owner,
            never a finding on its own).
        description: What the concept covers.
        from_labels: The locale label kind that supplies this concept's words,
            or ``None`` when the words are declared in the locale's ``concepts``.
        english_terms: English terms looked up in a terminology collection.
        wiktionary: ``(page, translation-table gloss prefix)`` seeds.
    """

    name: str
    role: ConceptRole
    description: str
    from_labels: LabelKind | None = None
    english_terms: tuple[str, ...] = ()
    wiktionary: tuple[tuple[str, str], ...] = ()


CONCEPTS: tuple[Concept, ...] = (
    Concept(
        "password",
        "secret",
        "A password, in any of the language's words for it.",
        from_labels=PASSWORD,
        english_terms=("password",),
        wiktionary=(("password", "computing"),),
    ),
    Concept(
        "username",
        "account",
        "A user name or login name.",
        from_labels=ACCOUNT,
        english_terms=("user name", "username"),
        wiktionary=(
            ("username", "a person's identification"),
            ("login", "user's identification"),
        ),
    ),
    Concept(
        "pin",
        "secret",
        "A personal identification number.",
        english_terms=("PIN",),
        wiktionary=(("PIN", "personal identification number"),),
    ),
    Concept(
        "passphrase",
        "secret",
        "A password made of a whole phrase.",
        english_terms=("passphrase",),
        wiktionary=(("passphrase", "computing"),),
    ),
    Concept(
        "secret_key",
        "secret",
        "A key in the cryptographic sense, as a human word (not an API identifier).",
        english_terms=("key", "secret key"),
        wiktionary=(("key", "cryptography"),),
    ),
    Concept(
        "credentials",
        "secret",
        "Login data: the account and secret that sign someone in.",
        english_terms=("credentials",),
        wiktionary=(("credentials", "login data"),),
    ),
    Concept(
        "access_code",
        "secret",
        "An access code: the code that opens an account, a system or a door.",
        english_terms=("access code",),
        wiktionary=(("access code", "alphanumeric sequence"),),
    ),
)

CONCEPT_NAMES: tuple[str, ...] = tuple(concept.name for concept in CONCEPTS)


def get_concept(name: str) -> Concept:
    """The concept named ``name``."""
    for entry in CONCEPTS:
        if entry.name == name:
            return entry
    raise KeyError(name)


def concept_words(
    locale: DirectoryLocale, name: str
) -> tuple[tuple[CredentialLabel, ...], tuple[str, ...]]:
    """A locale's words for a concept and their sources (empty when the locale has none)."""
    concept = get_concept(name)
    if concept.from_labels is not None:
        labels = tuple(
            label for label in locale.labels if label.kind == concept.from_labels
        )
        return labels, (locale.sources if labels else ())
    for entry in locale.concepts:
        if entry.concept == name:
            return entry.labels, entry.sources
    return (), ()


@dataclass(frozen=True)
class ConceptLanguage:
    """A language the concept templates are instantiated for that is not a directory locale.

    English is not a directory locale (it is the default everywhere and needs no
    rewrite, decoder or pack), and its password, user name, secret and credential
    words are the plain secret review keyword rules. A concept those rules
    do not find is declared here and instantiated through the templates like any
    other language. It carries no colon or equals mark beyond ``:`` and ``=`` and
    no connector, so its rules take a mark.
    """

    code: str
    english_name: str
    concepts: tuple[ConceptVocabulary, ...]
    scripts: tuple[Script, ...] = (LATIN,)
    labels: tuple[CredentialLabel, ...] = ()
    colon_marks: str = ""
    equals_marks: str = ""
    glued_connectors: tuple[str, ...] = ()
    spaced_connectors: tuple[str, ...] = ()
    legacy_encodings: tuple[str, ...] = ()
    scanner_rule: str | None = None
    sources: tuple[str, ...] = ()


_MS_TERMINOLOGY_EN = (
    "Microsoft Terminology Collection (en-US terms), "
    "https://learn.microsoft.com/en-us/globalization/reference/microsoft-terminology"
)
_WIKTIONARY_PIN_EN = "Wiktionary, 'PIN' (English noun): https://en.wiktionary.org/wiki/PIN"
_WIKTIONARY_ACCESS_CODE_EN = "Wiktionary, 'access code' (English noun): https://en.wiktionary.org/wiki/access_code"

#: English concept words the plain keyword rules do not find (concept_coverage
#: probes the plain rules for every concept; these two came back as gaps).
ENGLISH = ConceptLanguage(
    code="en",
    english_name="English",
    concepts=(
        concept("pin", "pin", "pin code", "pin number", sources=(_WIKTIONARY_PIN_EN, _MS_TERMINOLOGY_EN)),
        concept("access_code", "access code", sources=(_WIKTIONARY_ACCESS_CODE_EN, _MS_TERMINOLOGY_EN)),
    ),
)

#: Languages instantiated by the concept templates that are not directory locales.
CONCEPT_LANGUAGES: tuple[ConceptLanguage, ...] = (ENGLISH,)


def validate_locale_concepts(locale: DirectoryLocale | ConceptLanguage) -> None:
    """Refuse a concept name the registry does not know, or a label-backed concept declared again."""
    for entry in locale.concepts:
        concept = get_concept(entry.concept) if entry.concept in CONCEPT_NAMES else None
        if concept is None:
            raise ValueError(f"{locale.code}: unknown concept {entry.concept!r}")
        if concept.from_labels is not None:
            raise ValueError(
                f"{locale.code}: concept {entry.concept!r} comes from the labels; do not declare it"
            )


__all__ = [
    "CONCEPTS",
    "CONCEPT_LANGUAGES",
    "ENGLISH",
    "ConceptLanguage",
    "CONCEPT_NAMES",
    "Concept",
    "ConceptRole",
    "concept_words",
    "get_concept",
    "validate_locale_concepts",
]
