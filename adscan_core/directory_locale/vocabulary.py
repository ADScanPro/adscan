"""The compiled view of the directory-locale registry that detectors read.

Every credential detector asks this module, never a list of its own, for the
non-English words and scripts it must understand:

* the description detector: password-label keywords with per-label word
  boundaries, the separators and connectors that join a label to its value,
  where a value stops, and what is prose rather than a secret;
* the share-content pre-pass: which labels to rewrite for the content scanner,
  which legacy encodings to try and which raw-byte needles gate them;
* table headers, file names, and the narrative keywords and change verbs of
  a multi-line note.

Two rules make a locale data only. First, nothing here branches on a locale
code: behaviour comes from what the data declares (a label's joins, a script's
ranges, a locale's scanner rule). Second, word boundaries are script-aware: a
label written in a script that glues to Latin text (Han, Kana, Hangul) needs no
boundary, a Latin keyword next to such a character is still a separate word, and
combining marks that Python's ``\\w`` misses (Devanagari, Arabic) count as part
of the word.

The compiled vocabulary is cached per registry generation, so a locale
registered at runtime is picked up without a stale pattern. Stdlib only.
"""

from __future__ import annotations

import re
import threading
from functools import cached_property
from typing import Iterable, Mapping

from adscan_core.directory_locale.model import (
    ACCOUNT,
    PASSWORD,
    CredentialLabel,
    DirectoryLocale,
    LabelKind,
    Script,
)
from adscan_core.directory_locale.registry import directory_locales, registry_generation

#: Horizontal whitespace, including the ideographic and no-break spaces. A
#: separator or a multi-word label never crosses a line.
HSPACE_CLASS = r" \t\u3000\u00A0"

#: Codecs that announce themselves with an escape sequence and are otherwise
#: plain 7-bit bytes (UTF-8 would read them as ASCII noise).
ESCAPE_SIGNATURES: Mapping[str, tuple[bytes, ...]] = {
    "iso2022_jp": (b"\x1b$B", b"\x1b$@", b"\x1b(J"),
}

_UNICODE_FAMILIES = frozenset({"utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"})


def _class_escape(chars: Iterable[str]) -> str:
    """Escape characters for use inside a regex character class."""
    return "".join(re.escape(char) for char in chars)


def _unique(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in items if item))


def is_multibyte_encoding(encoding: str) -> bool:
    """``True`` for a codec whose characters can span several bytes.

    Multi-byte legacy codecs (Big5, GB18030, Shift-JIS, EUC) reject most byte
    sequences, so a strict decode is evidence; a single-byte code page decodes
    nearly anything. They are tried first for that reason.
    """
    try:
        decoded = bytes(range(0x80, 0x100)).decode(encoding, errors="replace")
    except LookupError:
        return False
    return len(decoded) < 128


class Vocabulary:
    """Patterns and sets compiled from one set of directory locales."""

    def __init__(self, locales: Iterable[DirectoryLocale]) -> None:
        self.locales: tuple[DirectoryLocale, ...] = tuple(locales)
        scripts: dict[str, Script] = {}
        for locale in self.locales:
            for script in locale.scripts:
                scripts.setdefault(script.name, script)
        self.scripts: tuple[Script, ...] = tuple(scripts.values())

        self.glue_class = "".join(
            rng for script in self.scripts if script.glues_to_latin for rng in script.letter_ranges
        )
        self.mark_class = "".join(rng for script in self.scripts for rng in script.mark_ranges)
        self.native_letter_class = "".join(
            rng for script in self.scripts for rng in (*script.letter_ranges, *script.mark_ranges)
        )
        ignorable = "".join(rng for script in self.scripts for rng in script.ignorable_ranges)
        self._ignorable_re = re.compile(f"[{ignorable}]+") if ignorable else None
        self._glue_re = re.compile(f"[{self.glue_class}]") if self.glue_class else None
        self._native_prose_re = (
            re.compile(f"[{self.native_letter_class}]+") if self.native_letter_class else None
        )

        word = rf"\w{self.mark_class}"
        if self.glue_class:
            self.left_boundary = rf"(?:(?<![{word}])|(?<=[{self.glue_class}]))"
            self.right_boundary = rf"(?:(?![{word}])|(?=[{self.glue_class}]))"
        else:
            self.left_boundary = rf"(?<![{word}])"
            self.right_boundary = rf"(?![{word}])"

        self.colon_marks: str = "".join(_unique(c for loc in self.locales for c in loc.colon_marks))
        self.equals_marks: str = "".join(_unique(c for loc in self.locales for c in loc.equals_marks))
        self.glued_connectors = _unique(c for loc in self.locales for c in loc.glued_connectors)
        self.spaced_connectors = _unique(c for loc in self.locales for c in loc.spaced_connectors)
        self.value_delimiters: str = "".join(
            _unique(c for loc in self.locales for c in loc.value_delimiters)
        )
        self.opening_delimiters: str = "".join(
            _unique(c for loc in self.locales for c in loc.opening_delimiters)
        )
        self.punctuation_ranges = _unique(r for loc in self.locales for r in loc.punctuation_ranges)

    # ------------------------------------------------------------------ labels

    def labels(self, kind: LabelKind | None = None, *, rewrite_only: bool = False) -> tuple[CredentialLabel, ...]:
        """Every label (deduplicated by text), in registry order."""
        seen: dict[str, CredentialLabel] = {}
        for locale in self.locales:
            if rewrite_only and not locale.rewrites_for_scanner:
                continue
            for label in locale.labels:
                if kind is not None and label.kind != kind:
                    continue
                seen.setdefault(label.text.casefold(), label)
        return tuple(seen.values())

    def label_words(self, kind: LabelKind) -> tuple[str, ...]:
        """The label texts of one kind, registry order."""
        return tuple(label.text for label in self.labels(kind))

    def is_glue_char(self, char: str) -> bool:
        """``True`` for a letter of a script that runs into Latin text."""
        return bool(self._glue_re and self._glue_re.match(char))

    def phrase_body(self, text: str) -> str:
        """Regex for a literal phrase; a space matches any horizontal whitespace."""
        return rf"[{HSPACE_CLASS}]+".join(re.escape(part) for part in text.split(" "))

    def phrase_regex(self, text: str, *, joins_left: bool = False, joins_right: bool = False) -> str:
        """A literal phrase with the word boundaries its script calls for."""
        left = "" if joins_left or self.is_glue_char(text[0]) else self.left_boundary
        right = "" if joins_right or self.is_glue_char(text[-1]) else self.right_boundary
        return f"{left}(?:{self.phrase_body(text)}){right}"

    def label_regex(self, label: CredentialLabel) -> str:
        """One label with the boundaries its data declares."""
        return self.phrase_regex(label.text, joins_left=label.joins_left, joins_right=label.joins_right)

    def alternation(self, labels: Iterable[CredentialLabel]) -> str:
        """Longest-first alternation of label regexes ('' when empty)."""
        ordered = sorted(labels, key=lambda label: len(label.text), reverse=True)
        return "|".join(self.label_regex(label) for label in ordered)

    @cached_property
    def password_pattern(self) -> str:
        """Any password label, boundary-aware. Compile case-insensitively."""
        return self.alternation(self.labels(PASSWORD))

    @cached_property
    def account_pattern(self) -> str:
        """Any account label, boundary-aware. Compile case-insensitively."""
        return self.alternation(self.labels(ACCOUNT))

    @cached_property
    def password_re(self) -> re.Pattern[str]:
        return re.compile(self.password_pattern, re.IGNORECASE)

    @cached_property
    def kind_by_label(self) -> Mapping[str, LabelKind]:
        """Casefolded label text (spaces collapsed) to its kind."""
        return {" ".join(label.text.casefold().split()): label.kind for label in self.labels()}

    def kind_of(self, matched: str) -> LabelKind | None:
        """The kind of a matched label text, whatever its case and spacing."""
        return self.kind_by_label.get(" ".join(str(matched).casefold().split()))

    @cached_property
    def bare_words(self) -> frozenset[str]:
        """Label words that can never be a value on their own (casefolded).

        Every label, and each word of a multi-word label that is long enough to
        be mistaken for a value (``passe`` from ``mot de passe``).
        """
        words: set[str] = set()
        for label in self.labels():
            text = label.text.casefold()
            words.add(text)
            for part in re.split(r"[\s'\u2019]+", text):
                if len(part) >= 4:
                    words.add(part)
        return frozenset(words)

    # ------------------------------------------------------- values and prose

    @cached_property
    def value_stop_class(self) -> str:
        """Character-class body of what ends a value in running text."""
        return (
            "".join(self.punctuation_ranges)
            + _class_escape(self.value_delimiters)
            + self.glue_class
        )

    def strip_ignorable(self, text: str) -> str:
        """Remove invisible format controls (bidirectional marks)."""
        if not text or self._ignorable_re is None:
            return text
        return self._ignorable_re.sub("", text)

    def contains_glue_letter(self, text: str) -> bool:
        """``True`` when the text holds a letter of a script that glues to Latin."""
        return bool(self._glue_re and self._glue_re.search(text or ""))

    def value_is_prose(self, value: str) -> bool:
        """``True`` when a candidate value is native-script prose, not a secret.

        A secret is typed on an ASCII keyboard layout in practice. A value that
        holds a letter of a gluing script (Han, Kana, Hangul) is the sentence
        around a secret; a value made only of letters of a registered non-Latin
        script (``истекает``, "expires") is a word. A mixed value
        (``Москва2024``) is kept.
        """
        text = self.strip_ignorable(str(value or "")).strip()
        if not text:
            return False
        if self.contains_glue_letter(text):
            return True
        return bool(self._native_prose_re and self._native_prose_re.fullmatch(text))

    def trim_value(self, value: str) -> str:
        """Cut a value at the first delimiter of the sentence around it.

        Leading quotes and brackets are dropped too. Returns the value
        unchanged when trimming would leave nothing.
        """
        raw = str(value or "")
        if not raw:
            return raw
        trimmed = raw.lstrip(self.opening_delimiters)
        for index, char in enumerate(trimmed):
            if char in self.value_delimiters:
                trimmed = trimmed[:index]
                break
        trimmed = trimmed.strip()
        return trimmed or raw

    # -------------------------------------------------------------- separators

    @cached_property
    def assignment_mark_class(self) -> str:
        """Character-class body of every colon and equals mark, ASCII included."""
        return ":=" + _class_escape(self.colon_marks + self.equals_marks)

    @cached_property
    def glued_connector_pattern(self) -> str:
        return "|".join(re.escape(c) for c in self.glued_connectors)

    @cached_property
    def spaced_connector_pattern(self) -> str:
        return "|".join(re.escape(c) for c in self.spaced_connectors)

    # ------------------------------------------------------- narrative, files

    @cached_property
    def narrative_pattern(self) -> str:
        """Password labels plus the phrases that introduce a credential."""
        phrases = [
            self.phrase_regex(text)
            for text in _unique(p for loc in self.locales for p in loc.narrative_keywords)
        ]
        alternatives = [self.password_pattern, *phrases]
        return "|".join(part for part in alternatives if part)

    @cached_property
    def change_verb_pattern(self) -> str:
        """Words that say a password was changed."""
        verbs = _unique(v for loc in self.locales for v in loc.change_verbs)
        ordered = sorted(verbs, key=len, reverse=True)
        return "|".join(self.phrase_regex(verb) for verb in ordered)

    @cached_property
    def filename_packs(self) -> Mapping[str, tuple[str, ...]]:
        """File-name pack id to its regular expressions (registry order).

        A locale with declared patterns uses them; otherwise any of its password
        labels in the name selects it, a space in a label matching a space,
        underscore, hyphen or dot.
        """
        packs: dict[str, list[str]] = {}
        for locale in self.locales:
            patterns = list(locale.filename_patterns)
            if not patterns:
                words = sorted(locale.labels_of(PASSWORD), key=len, reverse=True)
                body = "|".join(
                    r"[\s_\-.]*".join(re.escape(part) for part in word.split(" ")) for word in words
                )
                patterns = [f"(?i)(?:{body})"]
            bucket = packs.setdefault(locale.filename_pack, [])
            bucket.extend(p for p in patterns if p not in bucket)
        return {key: tuple(value) for key, value in packs.items()}

    # --------------------------------------------------------------- encodings

    def _ordered_encodings(self, locales: Iterable[DirectoryLocale]) -> tuple[str, ...]:
        encodings = _unique(enc for loc in locales for enc in loc.legacy_encodings)
        multi = tuple(enc for enc in encodings if is_multibyte_encoding(enc))
        return multi + tuple(enc for enc in encodings if enc not in multi)

    @cached_property
    def decode_encodings(self) -> tuple[str, ...]:
        """Legacy encodings tried after UTF-8 and UTF-16, multi-byte first."""
        return self._ordered_encodings(self.locales)

    @cached_property
    def rewrite_encodings(self) -> tuple[str, ...]:
        """Legacy encodings of the locales the content scanner cannot read."""
        return self._ordered_encodings(loc for loc in self.locales if loc.rewrites_for_scanner)

    def _families_of(self, encoding: str) -> frozenset[str] | None:
        """Families that declare ``encoding``; ``None`` for a Unicode encoding."""
        if encoding in _UNICODE_FAMILIES:
            return None
        return frozenset(loc.family for loc in self.locales if encoding in loc.legacy_encodings)

    def labels_for_encoding(self, encoding: str, *, rewrite_only: bool) -> tuple[CredentialLabel, ...]:
        """Labels a file in ``encoding`` can carry.

        A legacy code page carries the labels of the families that declare it
        (a Traditional label can be saved as GB18030, so the whole ``zh``
        family counts); a Unicode encoding carries every label.
        """
        families = self._families_of(encoding)
        seen: dict[str, CredentialLabel] = {}
        for locale in self.locales:
            if rewrite_only and not locale.rewrites_for_scanner:
                continue
            if families is not None and locale.family not in families:
                continue
            for label in locale.labels:
                seen.setdefault(label.text.casefold(), label)
        return tuple(seen.values())

    def selection_re(self, encoding: str) -> re.Pattern[str] | None:
        """Matches when a decode with ``encoding`` carries one of its labels."""
        alternation = self.alternation(self.labels_for_encoding(encoding, rewrite_only=False))
        return re.compile(alternation, re.IGNORECASE) if alternation else None

    def escape_signature_encoding(self, sample: bytes) -> str | None:
        """A registered 7-bit stateful encoding whose escape is in ``sample``."""
        for encoding in self.decode_encodings:
            for signature in ESCAPE_SIGNATURES.get(encoding, ()):
                if signature in sample:
                    return encoding
        return None


_CACHE_LOCK = threading.Lock()
_cached: tuple[int, Vocabulary] | None = None


def vocabulary() -> Vocabulary:
    """The vocabulary of every registered locale, cached per registry generation."""
    global _cached
    generation = registry_generation()
    current = _cached
    if current is not None and current[0] == generation:
        return current[1]
    with _CACHE_LOCK:
        current = _cached
        if current is None or current[0] != generation:
            current = (generation, Vocabulary(directory_locales()))
            _cached = current
        return current[1]


__all__ = [
    "ESCAPE_SIGNATURES",
    "HSPACE_CLASS",
    "Vocabulary",
    "is_multibyte_encoding",
    "vocabulary",
]
