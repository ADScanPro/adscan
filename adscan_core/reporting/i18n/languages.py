"""The report-language registry: every language is one entry of data.

A language a report can be rendered in is declared here and nowhere else:
its code and names, its CLDR plural rules, how it writes numbers and dates,
which characters its text needs and which shipped faces draw them, how a title
becomes an ASCII filename, and the writing rules its translations must pass.

The mechanism (lookups, plural selection, formatting, the font and style
guards, the leak checker) reads these fields and never branches on a language
code. Adding a language, for example Traditional Chinese (``zh-TW``) for a
government agency, is one :class:`Language` entry in :data:`LANGUAGES`, its
message tables (one line in ``tables.py``), its glossary module and, for a
script no shipped face covers, the font files its :class:`ScriptFonts` names.
``tests/unit/i18n/sample_languages.py`` builds ``zh-TW`` from data alone and
the tests prove every part of the layer works for it.

English is the source language: every message is authored in English and is
its own key, so English needs no table and its output is the code's own text.

Standard library only: the host launcher imports this through
``adscan_core.report_options``.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from adscan_core.reporting.i18n.han_simplified import SIMPLIFIED_ONLY
from adscan_core.reporting.i18n.plural import CLDR_CATEGORIES, compile_rule, rule_matches

#: The language every message is authored in, and the default render language.
SOURCE_LANGUAGE = "en"


@dataclass(frozen=True)
class PluralRules:
    """A language's CLDR plural rules, as published (integer operands).

    Attributes:
        rules: Category to CLDR condition, for every category except ``other``
            (which is what no rule matches). An empty mapping is a language
            with one form only (Chinese, Japanese).
    """

    rules: Mapping[str, str]
    _compiled: tuple = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        compiled = []
        for category, condition in self.rules.items():
            if category not in CLDR_CATEGORIES or category == "other":
                raise ValueError(f"{category!r} is not a CLDR plural category with a rule")
            compiled.append((category, compile_rule(condition)))
        compiled.sort(key=lambda item: CLDR_CATEGORIES.index(item[0]))
        object.__setattr__(self, "_compiled", tuple(compiled))

    @property
    def categories(self) -> tuple[str, ...]:
        """The categories a plural message needs, in CLDR order, ``other`` last."""
        return (*(category for category, _ in self._compiled), "other")

    def category(self, n: int) -> str:
        """The plural category of a count."""
        count = abs(int(n))
        for category, compiled in self._compiled:
            if rule_matches(compiled, count):
                return category
        return "other"


@dataclass(frozen=True)
class NumberFormat:
    """How a language writes numbers (CLDR symbols and grouping).

    Attributes:
        decimal_separator: Between integer and fraction digits.
        group_separator: Between groups of three integer digits.
        minimum_grouping_digits: CLDR ``minimumGroupingDigits``: grouping only
            starts once the integer part has this many digits beyond the first
            group (Spanish writes ``1234`` but ``12.345``).
        percent_pattern: ``{value}`` is the formatted number.
    """

    decimal_separator: str
    group_separator: str
    minimum_grouping_digits: int
    percent_pattern: str


@dataclass(frozen=True)
class DateFormat:
    """How a language writes the long date and the timestamp a report prints.

    Patterns are ``str.format`` templates over ``year``, ``month`` (the name
    from :attr:`month_names`), ``month_number``, ``day``, ``hour``, ``minute``,
    ``date`` and ``time``.
    """

    month_names: tuple[str, ...]
    date_long: str
    time_pattern: str
    datetime_long: str


@dataclass(frozen=True)
class ScriptFonts:
    """The characters a language's text needs and the faces that draw them.

    Attributes:
        exemplar_characters: Every character beyond printable ASCII the
            language's ordinary text uses (CLDR exemplars plus its punctuation).
            The font guard checks each theme face, or the script face standing
            in for it, covers all of them.
        unicode_ranges: CSS ``unicode-range`` values of the script faces, so
            they draw only this script and the theme faces keep everything else.
        script_faces: Role (``serif``, ``sans``, ``mono``) to the shipped family
            that draws this script for theme families of that role. Empty when
            the theme faces cover the language themselves (English, Spanish).
        upright_untracked: The script has no italic and takes no letter
            spacing (Han): the report's stylesheet switches both off for a
            document in this language, so no slant is synthesised and tracking
            meant for Latin capitals does not pull the characters apart.
    """

    exemplar_characters: str
    unicode_ranges: tuple[str, ...] = ()
    script_faces: Mapping[str, str] = field(default_factory=dict)
    upright_untracked: bool = False


@dataclass(frozen=True)
class FilenameRules:
    """How a title in this language becomes an ASCII output filename.

    Attributes:
        decompose_diacritics: Strip accents through Unicode decomposition
            (``Contraseñas`` to ``Contrasenas``).
        transliteration: Explicit replacements applied first, for letters
            decomposition does not reduce. A script with no transliteration
            (Chinese) declares its filenames explicitly in the document registry.
    """

    decompose_diacritics: bool
    transliteration: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class StyleRules:
    """The mechanical writing rules a translation in this language must pass.

    These are the grep-able tells of the ``adscan-writing`` gate, per language,
    because the same mark is a tell in one language and correct in another
    (Chinese writes its dash as two em-dashes and its colon full width).

    Attributes:
        banned_characters: Character to rule name.
        dash_allowed_between_digits: A dash character that is correct only in
            a numeric range (``2–4``); anywhere else it reports ``en-dash``.
        banned_phrases: Rule name to phrases (case-insensitive, whole words).
            A phrase inside a longer reported phrase is not reported again.
        banned_patterns: Rule name to a regular expression (case-insensitive).
        prose_colon_hinge: Report ``colon-hinge`` for a colon that joins a
            sentence to a lowercase clause (the ``frase: cláusula`` mould).
            Times, ratios, URLs and a label's closing colon are not prose.
        plain_text_patterns: Rule name to a regular expression matched against
            the text as a reader sees it: markup tags removed, entities
            decoded and every placeholder (``%(n)s``, ``{n}``, ``<ACCOUNT>``)
            read as a character no rule matches (``style.plain_text``). For
            rules about what sits next to what (the spacing between Han
            characters and Latin text), which a tag would otherwise hide or
            fake; render tests apply the same rules to the rendered document.
    """

    banned_characters: Mapping[str, str]
    dash_allowed_between_digits: str
    banned_phrases: Mapping[str, tuple[str, ...]]
    banned_patterns: Mapping[str, str]
    prose_colon_hinge: bool
    plain_text_patterns: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ListFormat:
    """How a language joins a list of names in a sentence (``a, b and c``).

    Attributes:
        separator: Between every item but the last two.
        conjunction: Between the last two items, spaces included.
        sentence_separator: Between two whole sentences printed one after the
            other: a space in English and Spanish, nothing in Chinese, whose
            full stop ``。`` takes no space after it.
        full_stop: The full stop a template adds after a label or a value it
            closes a sentence with (``.``, or ``。`` in Chinese).
        unspaced_script: A regex character class body of the script whose words
            are written with no space between them (Han and its punctuation),
            or empty. A translated template leaves a space around a slot for a
            Latin name; when the slot is filled with a fragment in this script
            instead, :func:`~.formatting.fill_slots` drops that space.
        clause_separator: Between the clauses of one sentence a report lists
            side by side (``; ``, or ``；`` in Chinese).
        comma: The comma code or a template puts between two parts of one
            sentence (``, ``, or ``，``).
        colon: The colon after a label that introduces a value (``: ``, or ``：``).
        sentence_enders: The characters that already close a sentence, so no
            full stop is added after one of them.
        spacing_punctuation: Punctuation that carries its own spacing, so the
            whitespace a template leaves beside it is dropped from the rendered
            document (full-width marks in Chinese). Empty in a spaced script.
    """

    separator: str
    conjunction: str
    sentence_separator: str = " "
    full_stop: str = "."
    unspaced_script: str = ""
    clause_separator: str = "; "
    comma: str = ", "
    colon: str = ": "
    sentence_enders: str = ".!?"
    spacing_punctuation: str = ""


@dataclass(frozen=True)
class RunbookPhrasing:
    """How the language's cleanup instructions say where, or as whom, commands run.

    A stored cleanup instruction mixes prose and commands; the sentence that
    names the account or host a command runs as is lifted out of the prose and
    shown as a caption beside the command block
    (``adscan_core.reporting.cleanup_remediation``). The instruction may be in
    any registered language (a scan stores English; a report rebuilds it in its
    own), so every language's phrasing is recognised, whatever the active one.

    Attributes:
        run_note: Regular expression (case-insensitive) matching the start of
            such a sentence. Empty when the language has none to recognise.
        caption_rewrites: ``(pattern, replacement)`` pairs applied to that
            sentence once it becomes the caption: a pointer to "the commands
            below" reads "these commands" beside them.
    """

    run_note: str
    caption_rewrites: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Language:
    """One language a report can be rendered in."""

    code: str
    english_name: str
    native_name: str
    aliases: tuple[str, ...]
    plural: PluralRules
    numbers: NumberFormat
    dates: DateFormat
    fonts: ScriptFonts
    filenames: FilenameRules
    style: StyleRules
    lists: ListFormat
    runbook: RunbookPhrasing

    @property
    def module_suffix(self) -> str:
        """The code as a module name: ``zh-TW`` is ``zh_tw``."""
        return self.code.lower().replace("-", "_")


_SMART_QUOTES = {"“": "smart-quote", "”": "smart-quote", "‘": "smart-quote", "’": "smart-quote"}

#: A delta standing in for the words "the change in". Client prose is read by a
#: security manager, not marked by a physicist, and the Playbook shipped both
#: "Target Δposture" as a cover figure and "target Δ ≥ +25 points" as an
#: executive action: a symbol the reader has to decode, in the two lines a CISO
#: reads first. "Target posture gain" and "target a rise of 25 points or more"
#: say it. The rule holds in every language, so both tables carry it.
#:
#: Two neighbours are deliberately NOT here, because the rule is about a symbol
#: standing in for a WORD, not about symbols:
#:
#: * ``≥`` and ``≤`` against a number are ordinary technical notation, and the
#:   remediation lines that use them ("LmCompatibilityLevel ≥ 3", "minimum
#:   password length ≥ 14 characters") are how Microsoft's own documentation
#:   writes them. A sysadmin reads that more easily than "3 or higher", and
#:   wording it out would be a downgrade in ten strings for nothing.
#: * ``→`` is the product's route notation, written the same way in every route
#:   label, in the attack graph and in the web, so a sentence may name a chain
#:   with it.
#:
#: Neither is a font problem either, measured with the engine's font routing
#: live: ``≥`` is drawn by Archivo and ``→`` by JetBrains Mono, both shipped.
_GREEK_ABBREVIATIONS = {"Δ": "greek-letter", "δ": "greek-letter"}

ENGLISH = Language(
    code="en",
    english_name="English",
    native_name="English",
    aliases=("english", "en-us", "en-gb", "inglés", "ingles"),
    plural=PluralRules(rules={"one": "i = 1 and v = 0"}),
    numbers=NumberFormat(
        decimal_separator=".", group_separator=",", minimum_grouping_digits=1, percent_pattern="{value}%"
    ),
    dates=DateFormat(
        month_names=(
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ),
        date_long="{month} {day:02d}, {year}",
        time_pattern="{hour:02d}:{minute:02d}",
        datetime_long="{date} · {time} UTC",
    ),
    fonts=ScriptFonts(exemplar_characters=""),
    filenames=FilenameRules(decompose_diacritics=True),
    style=StyleRules(
        banned_characters={"—": "em-dash", **_GREEK_ABBREVIATIONS},
        dash_allowed_between_digits="–",
        banned_phrases={
            "inflated": (
                "delve",
                "leverage",
                "seamless",
                "elevate",
                "tapestry",
                "testament",
                "game-changer",
                "cutting-edge",
                "ever-evolving",
            ),
            "throat-clearing": (
                "it is important to note",
                "it's important to note",
                "it is worth mentioning",
                "it's worth mentioning",
                "in conclusion",
                "rest assured",
            ),
            "telemetry": ("session recording",),
        },
        banned_patterns={},
        prose_colon_hinge=False,
    ),
    lists=ListFormat(separator=", ", conjunction=" and "),
    runbook=RunbookPhrasing(
        run_note=r"^Run\b.*\b(?:as|on)\b",
        caption_rewrites=(
            (r"\bthe commands below\b", "these commands"),
            (r"\bthe command below\b", "this command"),
            (r"\bthem below\b", "them"),
        ),
    ),
)

SPANISH = Language(
    code="es",
    english_name="Spanish",
    native_name="Español",
    aliases=("spanish", "español", "espanol", "castellano", "es-es"),
    plural=PluralRules(rules={"one": "n = 1"}),
    numbers=NumberFormat(
        decimal_separator=",", group_separator=".", minimum_grouping_digits=2, percent_pattern="{value} %"
    ),
    dates=DateFormat(
        month_names=(
            "enero",
            "febrero",
            "marzo",
            "abril",
            "mayo",
            "junio",
            "julio",
            "agosto",
            "septiembre",
            "octubre",
            "noviembre",
            "diciembre",
        ),
        date_long="{day} de {month} de {year}",
        time_pattern="{hour:02d}:{minute:02d}",
        datetime_long="{date} · {time} UTC",
    ),
    fonts=ScriptFonts(exemplar_characters="áéíóúüñÁÉÍÓÚÜÑ¿¡«»ºª€"),
    filenames=FilenameRules(decompose_diacritics=True),
    style=StyleRules(
        banned_characters={"—": "em-dash", **_SMART_QUOTES, **_GREEK_ABBREVIATIONS},
        dash_allowed_between_digits="–",
        banned_phrases={
            "inflated": (
                "es crucial",
                "es fundamental",
                "es esencial",
                "es vital",
                "crucial",
                "fundamental",
                "esencial",
                "vital",
                "robusto",
                "robusta",
                "potente",
                "integral",
                "solución integral",
                "aprovechar la sinergia",
                "potenciar",
                "impulsar",
                "al siguiente nivel",
                "liderar el mercado",
            ),
            "throat-clearing": (
                "en resumen",
                "en conclusión",
                "para finalizar",
                "cabe destacar",
                "cabe mencionar",
                "es importante señalar",
                "es importante destacar",
                "es importante mencionar",
                "me gustaría comentarte",
                "en el mundo de la ciberseguridad",
                "en el panorama actual",
            ),
            "telemetry": ("grabación de la sesión", "grabación de sesión", "grabamos la sesión"),
        },
        banned_patterns={
            "contrast-mould": (
                r"\bno (?:es|son|era|eran|suele ser|suelen ser|se trata de|va de|consiste en|significa) "
                r"[^,.!?]{2,70}, ?(?:es|son|sino|se trata de|va de) "
                r"|\bno solo\b.{0,60}\bsino\b"
            ),
        },
        prose_colon_hinge=True,
    ),
    lists=ListFormat(separator=", ", conjunction=" y "),
    runbook=RunbookPhrasing(
        run_note=r"^Ejec[uú]t\w*\b.*\b(?:como|en)\b",
        caption_rewrites=(
            (r"\blos comandos siguientes\b", "estos comandos"),
            (r"\bel comando siguiente\b", "este comando"),
        ),
    ),
)

#: Han characters (CJK unified ideographs, extension A, compatibility).
_HAN = "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
#: Full-width punctuation Traditional Chinese prose uses.
_FULLWIDTH_PUNCTUATION = "，。、：；！？「」『』（）《》〈〉"

#: Traditional Chinese as written in Taiwan, for a public-sector reader.
#:
#: * Plural: CLDR ``zh`` has one form, ``other``.
#: * Numbers: CLDR ``zh_Hant`` (``1,234.5``, ``45%``), Arabic digits.
#: * Dates: the Gregorian calendar, never the ROC (Minguo) year, written the
#:   way Microsoft's Traditional Chinese style guide writes them, with a space
#:   between digits and Han characters (``2026 年 11 月 18 日``). Source:
#:   Microsoft, *Chinese (Traditional) Localization Style Guide*, § 4.2.10
#:   Spacing (https://aka.ms/chinese-traditional-styleguide).
#: * Punctuation and spacing, from the same guide: full-width ``，。、：；`` in
#:   documentation, no space around a full-width mark, a half-width space
#:   between Han characters and Latin letters, digits or half-width brackets
#:   (§ 4.2.10), no em-dash because it reads as the character 一 (§ 4.2.6),
#:   ``–`` kept for a numeric range. Lists use the enumeration comma ``、``
#:   (§ 4.2.6, Comma) and Microsoft's ``及`` before the last item.
#: * Characters: Traditional only. Every Simplified form in
#:   :data:`~.han_simplified.SIMPLIFIED_ONLY` is a banned character.
#: * The script faces: none named here. The CJK data face the report fonts
#:   declare under every theme family (``report_design.fonts``) draws Han
#:   characters in their Traditional forms, in every theme.
TRADITIONAL_CHINESE = Language(
    code="zh-TW",
    english_name="Traditional Chinese",
    native_name="繁體中文",
    aliases=("zh-tw", "zh-hant", "zh-hant-tw", "traditional chinese", "chinese (traditional)", "正體中文"),
    plural=PluralRules(rules={}),
    numbers=NumberFormat(
        decimal_separator=".", group_separator=",", minimum_grouping_digits=1, percent_pattern="{value}%"
    ),
    dates=DateFormat(
        month_names=tuple(f"{month} 月" for month in range(1, 13)),
        date_long="{year} 年 {month_number} 月 {day} 日",
        time_pattern="{hour:02d}:{minute:02d}",
        datetime_long="{date} {time} UTC",
    ),
    fonts=ScriptFonts(
        exemplar_characters=_FULLWIDTH_PUNCTUATION + "的一是不了在有這中路徑網域控制站帳戶群組憑證",
        unicode_ranges=("U+3000-303F", "U+3400-4DBF", "U+4E00-9FFF", "U+F900-FAFF", "U+FF00-FFEF"),
        upright_untracked=True,
    ),
    filenames=FilenameRules(decompose_diacritics=False),
    style=StyleRules(
        banned_characters={
            "—": "em-dash",
            **_SMART_QUOTES,
            **_GREEK_ABBREVIATIONS,
            **{ch: "simplified-character" for ch in SIMPLIFIED_ONLY},
        },
        dash_allowed_between_digits="–",
        # Whole-word phrase matching cannot see a Chinese phrase (a Han
        # character is a word character on both sides), so the Chinese tells
        # of the writing gate are patterns.
        banned_phrases={"telemetry": ("session recording",)},
        banned_patterns={
            "inflated": "至關重要|不可或缺|無縫|賦能|全方位|顛覆性|革命性|劃時代",
            "throat-clearing": "值得注意的是|值得一提的是|需要注意的是|總而言之|綜上所述|總的來說|眾所周知",
            "telemetry": "工作階段錄製|錄製工作階段|錄製您的終端機|側錄",
            "contrast-mould": "不是[^，。]{1,30}，而是|不僅[^，。]{1,40}更是",
        },
        prose_colon_hinge=False,
        plain_text_patterns={
            "cjk-latin-spacing": f"[{_HAN}][A-Za-z0-9(\\[]|[A-Za-z0-9)\\]%][{_HAN}]",
            "space-between-han": f"[{_HAN}][ \u00a0]+[{_HAN}]",
            "space-around-fullwidth-punctuation": (
                f"[ \u00a0][{_FULLWIDTH_PUNCTUATION}]|[{_FULLWIDTH_PUNCTUATION}][ \u00a0]"
            ),
            "halfwidth-punctuation": f"[{_HAN}][,.:;!?]",
        },
    ),
    lists=ListFormat(
        separator="、",
        conjunction=" 及 ",
        sentence_separator="",
        full_stop="。",
        unspaced_script=_HAN + _FULLWIDTH_PUNCTUATION,
        clause_separator="；",
        comma="，",
        colon="：",
        sentence_enders=".!?。！？",
        spacing_punctuation=_FULLWIDTH_PUNCTUATION,
    ),
    runbook=RunbookPhrasing(
        run_note=r"^請?(?:以|在)\S.*執行",
        caption_rewrites=((r"下列命令", "這些命令"), (r"下列指令", "這些指令")),
    ),
)

#: Every language a report can be rendered in, source language first. A plain
#: dict so a test can add a language for one test; the product never mutates it.
LANGUAGES: dict[str, Language] = {
    ENGLISH.code: ENGLISH,
    SPANISH.code: SPANISH,
    TRADITIONAL_CHINESE.code: TRADITIONAL_CHINESE,
}


def _norm(raw: str) -> str:
    return raw.strip().lower().replace("_", "-")


def language_aliases() -> Mapping[str, str]:
    """Every accepted spelling (code, names, aliases), normalised, to its code."""
    out: dict[str, str] = {}
    for language in LANGUAGES.values():
        for spelling in (language.code, language.english_name, language.native_name, *language.aliases):
            out[_norm(spelling)] = language.code
    return MappingProxyType(out)


def resolve_language_code(raw: str | None) -> str:
    """Resolve a requested language (code, name or alias) to its registry code.

    ``None`` or blank is the source language. An unknown language is an error,
    never a silent English render: someone who asked for French must know.

    Raises:
        ValueError: The language is not registered; the message lists the codes.
    """
    if raw is None or not str(raw).strip():
        return SOURCE_LANGUAGE
    code = language_aliases().get(_norm(str(raw)))
    if code is None:
        raise ValueError(f"Unknown report language {raw!r}; accepted: {', '.join(LANGUAGES)}")
    return code


def get_language(code: str) -> Language:
    """The registry entry for a code or alias."""
    return LANGUAGES[resolve_language_code(code)]


_FILENAME_UNSAFE = re.compile(r"[^A-Za-z0-9._{}-]+")


def ascii_filename(text: str, language: Language) -> str:
    """Turn a title into an ASCII filename with the language's own rules.

    Spaces and anything not portable become ``_``. ``{placeholders}`` survive,
    so a filename pattern (``{subject}-progreso-{start}.pdf``) passes through.
    """
    for source, target in language.filenames.transliteration.items():
        text = text.replace(source, target)
    if language.filenames.decompose_diacritics:
        text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    return _FILENAME_UNSAFE.sub("_", text).strip("_")
