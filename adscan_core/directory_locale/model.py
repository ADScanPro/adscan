"""Data model of a directory locale: the language and script of a client's estate.

A directory locale describes how the people who run a client's Active Directory
write things down: the words they use for "password" and "user name", the
legacy code pages their files are saved in, the punctuation their input method
types, how their script separates words. It is NOT the report language (that is
``adscan_core.reporting.i18n.languages``): a Spanish-language report can be
rendered for a Japanese estate, and the detectors must read the estate in its
own language either way.

Everything here is data. The detectors that consume it (the description
detector, the share-content pre-pass, table headers, file names and narrative
keywords) never branch on a locale code and never hold a word of their own in
another language; see ``vocabulary.py`` for the compiled view they read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from adscan_core.password_locales.model import DetectionSignals, LocalePack

LabelKind = Literal["password", "account"]

PASSWORD: LabelKind = "password"
ACCOUNT: LabelKind = "account"


@dataclass(frozen=True)
class Script:
    """How a writing system separates and forms words.

    Attributes:
        name: ISO 15924 style name (``Han``, ``Cyrillic``).
        letter_ranges: Regex character-class ranges of the script's letters,
            written as ASCII escapes (``\\u4E00-\\u9FFF``). Used to tell prose
            in this script from a secret, and to stop a value at the first
            letter of a script that runs into Latin text.
        mark_ranges: Combining marks Python's ``\\w`` does not count as word
            characters (Devanagari vowel signs, Arabic harakat). Without them a
            word boundary would fire in the middle of a word.
        glues_to_latin: ``True`` for scripts written without spaces between
            words, or whose words take attached particles (Han, Kana, Hangul).
            A label in such a script needs no word boundary, a Latin keyword
            next to it is still a separate word, and a value stops at its first
            letter (``密碼：P@ss1，請變更`` yields ``P@ss1``).
        shared: ``True`` for a script more than one registered locale writes in
            (Han: Chinese, Japanese and Korean all use it). A locale that writes
            ONLY in shared scripts (Chinese: Han alone) is identified by them; a
            locale that also has a non-shared script (Japanese: Kana, Korean:
            Hangul) is NOT identified by the shared script alone, so Han-only
            text is Chinese, never Japanese, unless its Kana appears. Used by the
            language-profile script detector, not by the credential detectors.
        ignorable_ranges: Invisible format controls stripped before matching
            (the bidirectional marks right-to-left text carries around a
            left-to-right password).
    """

    name: str
    letter_ranges: tuple[str, ...]
    mark_ranges: tuple[str, ...] = ()
    glues_to_latin: bool = False
    shared: bool = False
    ignorable_ranges: tuple[str, ...] = ()


@dataclass(frozen=True)
class CredentialLabel:
    """One word that names a credential field.

    Attributes:
        text: The word as written, lower case for cased scripts (matching is
            case-insensitive). A space stands for any run of horizontal
            whitespace (``mot de passe``, ``كلمة المرور``).
        kind: ``password`` names a secret; ``account`` names an account. Only
            password words are keywords on their own: naming an account
            discloses nothing, exactly as ``username`` is not an English
            keyword.
        joins_left: The word may end a compound (German ``Standardkennwort``,
            Arabic ``وكلمة المرور`` with the attached conjunction), so no word
            boundary is required before it.
        joins_right: The word may take a suffix in the same token. Scripts that
            glue to Latin text join on both sides without saying so.
    """

    text: str
    kind: LabelKind
    joins_left: bool = False
    joins_right: bool = False


def password(text: str, *, joins_left: bool = False, joins_right: bool = False) -> CredentialLabel:
    """A word that names a password."""
    return CredentialLabel(text=text, kind=PASSWORD, joins_left=joins_left, joins_right=joins_right)


def account(text: str, *, joins_left: bool = False, joins_right: bool = False) -> CredentialLabel:
    """A word that names an account."""
    return CredentialLabel(text=text, kind=ACCOUNT, joins_left=joins_left, joins_right=joins_right)


@dataclass(frozen=True)
class ConceptVocabulary:
    """A locale's words for one credential concept beyond its labels.

    The concepts (``adscan_core.directory_locale.concepts``) are what the share
    secret engine's language-dependent rules are written against: a rule template
    names a concept, and the compiler instantiates it from every locale's words.
    These words are read ONLY by that compiler, never by :func:`vocabulary`, so a
    word that also means *key* (the ``secret_key`` concept) can be declared here
    without reaching the description detector, which must not see it.

    Attributes:
        concept: A name from ``concepts.CONCEPTS``.
        labels: The words, as :class:`CredentialLabel` (text lower case, join flags).
        sources: Where each word was checked; at least one.
    """

    concept: str
    labels: tuple[CredentialLabel, ...]
    sources: tuple[str, ...]


def concept(
    name: str,
    *words: str,
    sources: tuple[str, ...],
    joins_left: bool = False,
    joins_right: bool = False,
) -> ConceptVocabulary:
    """A locale's words for one concept (``joins_left`` for compounding languages such as
    German, ``joins_right`` for suffixing ones such as Basque)."""
    return ConceptVocabulary(
        concept=name,
        labels=tuple(
            CredentialLabel(text=word, kind=PASSWORD, joins_left=joins_left, joins_right=joins_right)
            for word in words
        ),
        sources=sources,
    )


@dataclass(frozen=True)
class LanguageEvidence:
    """What in a directory says its people write in this language.

    Read only by the environment language profile
    (``adscan_core.directory_locale.profile``), which weighs these signals with
    the others the directory carries (users' language settings, country,
    domain suffix, the language of the built-in names). Data only.

    Attributes:
        function_words: Lower-case, accent-free words that are frequent in this
            language's administrative text and rare in the other registered
            ones (articles, prepositions, department and account nouns). A
            Latin-script description, title, department, OU or group name is
            attributed to the language whose words it carries most.
        given_names: Lower-case, accent-free given names common in the
            language's countries. Used only in aggregate over the whole sample:
            a name says little about the language a person types passwords in,
            so this signal is weighted low, never decides a language alone and
            is never kept per person.
        surnames: Lower-case, accent-free surnames, same rules as given names.
        detection: Script markers that tell this locale from another one
            written in the same script (Traditional against Simplified
            Chinese), and the ranges that rule it out. ``None`` means the
            script alone decides, or the locale's password pack declares them.
    """

    function_words: tuple[str, ...] = ()
    given_names: tuple[str, ...] = ()
    surnames: tuple[str, ...] = ()
    detection: DetectionSignals | None = None


@dataclass(frozen=True)
class DirectoryLocale:
    """One language an Active Directory estate can be written in.

    Attributes:
        code: BCP 47 tag (``zh-TW``, ``ja``). The primary subtag is the
            locale's family: locales of one family share their legacy
            encodings (a Traditional label can be saved as GB18030).
        english_name: For operators and tests.
        scripts: The writing systems its labels are written in.
        labels: Credential words, see :class:`CredentialLabel`. Words that also
            mean *key* are never listed in any locale: they appear in the
            localised krbtgt description and in zh-TW's name for the Key
            Distribution Center (``金鑰發佈中心``).
        legacy_encodings: Code pages a file from this estate may be saved in,
            tried after UTF-8 and UTF-16, only when one of the family's labels
            is present in the raw bytes. Python codec names.
        scanner_rule: Name of the content-scanner rule in ``custom_config.yaml``
            that already reads these labels natively. ``None`` means the
            scanner cannot see them, so the share pre-pass rewrites them to the
            English word the scanner was trained on.
        colon_marks: Full-width or locale colons that follow a label
            (``：``). ASCII ``:`` is always one.
        equals_marks: Full-width or locale equals signs (``＝``).
        glued_connectors: Words or particles that join a label to its value
            without a space (``為``, ``は``, ``는``). Read as an assignment only
            when ASCII follows.
        spaced_connectors: Whole words between a label and its value
            (``es``, ``ist``, ``هي``).
        value_delimiters: Punctuation that ends a value in running text.
        opening_delimiters: Quotes and brackets stripped from the start of a
            value (``「P@ss1」``).
        punctuation_ranges: Regex ranges of a whole punctuation block that ends
            a value (the CJK symbols block).
        narrative_keywords: Extra phrases that introduce a credential on the
            next line, beyond the password labels (Catalan ``clau d'accés``).
        change_verbs: Words that say a password was changed, signalling that
            the next line is the new value.
        filename_patterns: Regular expressions over a bare file name for
            languages whose credential file names need anchoring
            (``^claves?``). Empty means: any password label in the name.
        filename_pack: Key of the file-name pack these patterns join. Locales
            of one family share it.
        password_pack: The locale's password and naming habits (crack and
            spray candidates, calendar eras, keyboard-mapped phrases, username
            romanization), when it has one. Its data lives in
            ``adscan_core.password_locales.data``; this reference is how the
            pack registry finds it, so a locale is registered in one place.
        evidence: What in a directory points to this language, for the
            environment language profile. See :class:`LanguageEvidence`.
        sources: Where the vocabulary was checked, one entry per word list.
        concepts: Words for the credential concepts beyond ``labels`` (PIN,
            passphrase, secret key, credentials, access code), each with its
            source. Read only by the share secret engine's rule compiler; see
            :class:`ConceptVocabulary`.
    """

    code: str
    english_name: str
    scripts: tuple[Script, ...]
    labels: tuple[CredentialLabel, ...]
    legacy_encodings: tuple[str, ...] = ()
    scanner_rule: str | None = None
    colon_marks: str = ""
    equals_marks: str = ""
    glued_connectors: tuple[str, ...] = ()
    spaced_connectors: tuple[str, ...] = ()
    value_delimiters: str = ""
    opening_delimiters: str = ""
    punctuation_ranges: tuple[str, ...] = ()
    narrative_keywords: tuple[str, ...] = ()
    change_verbs: tuple[str, ...] = ()
    filename_patterns: tuple[str, ...] = ()
    filename_pack: str = ""
    password_pack: LocalePack | None = None
    evidence: LanguageEvidence = LanguageEvidence()
    sources: tuple[str, ...] = ()
    concepts: tuple[ConceptVocabulary, ...] = ()

    def __post_init__(self) -> None:
        if not self.code or not self.labels:
            raise ValueError("a directory locale needs a code and at least one label")
        if not any(label.kind == PASSWORD for label in self.labels):
            raise ValueError(f"{self.code}: a directory locale needs a password label")
        for label in self.labels:
            if label.text != label.text.strip() or not label.text:
                raise ValueError(f"{self.code}: label {label.text!r} has surrounding space")
            if label.text != label.text.lower():
                raise ValueError(f"{self.code}: label {label.text!r} must be written in lower case")
        if not self.sources:
            raise ValueError(f"{self.code}: cite where the vocabulary was checked")
        seen_concepts: set[str] = set()
        for entry in self.concepts:
            if entry.concept in seen_concepts:
                raise ValueError(
                    f"{self.code}: concept {entry.concept!r} declared twice"
                )
            seen_concepts.add(entry.concept)
            if not entry.labels or not entry.sources:
                raise ValueError(
                    f"{self.code}: concept {entry.concept!r} needs words and a cited source"
                )
            for label in entry.labels:
                if (
                    not label.text
                    or label.text != label.text.strip()
                    or label.text != label.text.lower()
                ):
                    raise ValueError(
                        f"{self.code}: concept word {label.text!r} must be trimmed lower case"
                    )
        if not self.filename_pack:
            object.__setattr__(self, "filename_pack", f"{self.family}_password")

    @property
    def family(self) -> str:
        """The primary language subtag: ``zh-TW`` and ``zh-CN`` are ``zh``."""
        return self.code.split("-", 1)[0].lower()

    @property
    def detection_signals(self) -> DetectionSignals:
        """The script markers and ruling-out ranges that pick this locale.

        Declared on the locale's evidence, else on its password pack (where the
        first packs declared them), else none.
        """
        if self.evidence.detection is not None:
            return self.evidence.detection
        if self.password_pack is not None:
            return self.password_pack.detection
        return DetectionSignals()

    @property
    def rewrites_for_scanner(self) -> bool:
        """``True`` when the content scanner cannot read these labels itself."""
        return self.scanner_rule is None

    def labels_of(self, kind: LabelKind) -> tuple[str, ...]:
        """The label words of one kind, in declaration order."""
        return tuple(label.text for label in self.labels if label.kind == kind)
