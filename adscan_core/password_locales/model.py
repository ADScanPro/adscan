"""The shape of a password locale pack. Data only: no behaviour lives here.

A pack describes one locale's password and naming habits in terms the generic
engine already understands. Adding a locale (Japan, Korea, Russia, the Arab
world, India...) is a new :class:`LocalePack` value in ``data/``, never a change
to the engine, as long as its habits fit these shapes:

* **calendar eras** whose year is a fixed offset from the Gregorian year (ROC
  ``-1911``, Japanese era ``-2018`` for Reiwa, Thai Buddhist ``+543``), each
  with the ways a password writes it;
* **keyboard layouts**: what a phrase in the native script becomes when it is
  typed with the input method off (Zhuyin today; a Cyrillic ЙЦУКЕН or Hangul
  2-set layout is the same mechanism: one key per symbol, optional trailing
  marks, an optional commit key);
* **crack masks**: keyspaces such as a national mobile-number or ID format;
* **base words**, **season words** and **published passwords**;
* **month and season names** as people write them in a password (``Marzo``,
  ``Otono``/``Otoño``, ``Maerz``/``März``), for the month/season spray and the
  targeted crack list; which season a month falls in depends on the hemisphere
  of the account's country (``adscan_core.directory_locale.territories``);
* a **name romanization** for usernames: per-character readings plus named
  syllable converters (Chinese), or a per-letter table (Cyrillic);
* **detection signals** the directory can show: domain suffixes, the language
  of the localized built-in names, characters that point to the locale and
  characters that point away from it.

Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping


@dataclass(frozen=True)
class CalendarEra:
    """A calendar whose year is ``gregorian - offset``.

    Attributes:
        label: Human name (``"ROC (Minguo) calendar"``).
        offset: Subtracted from the Gregorian year (negative adds).
        formats: How a password writes the era year; ``{year}`` is the number
            (``"{year}"`` gives ``115``; a Japanese pack might add ``"R{year}"``).
        min_year: Era years below this are not written (a 1-digit year is noise).
    """

    label: str
    offset: int
    formats: tuple[str, ...] = ("{year}",)
    min_year: int = 1

    def year(self, gregorian_year: int) -> int | None:
        """The era year for a Gregorian year, or ``None`` before the era."""
        try:
            value = int(gregorian_year) - int(self.offset)
        except (TypeError, ValueError):
            return None
        return value if value >= max(1, self.min_year) else None

    def tokens(self, gregorian_year: int) -> tuple[str, ...]:
        """Every written form of the era year for ``gregorian_year``."""
        value = self.year(gregorian_year)
        if value is None:
            return ()
        return tuple(fmt.format(year=value) for fmt in self.formats)


@dataclass(frozen=True)
class KeyboardLayout:
    """An input method mapped to the keys it uses on a standard keyboard.

    A phrase is written in the layout's symbols, tokens separated by
    whitespace. Each symbol is one key. A token may end in a mark (a tone in
    Zhuyin) that has its own key; a token with no mark is committed with
    ``unmarked_terminator`` (the space bar for a Zhuyin first tone, nothing for
    a layout without composition).

    Attributes:
        name: Layout name (``"Zhuyin (Dachen)"``).
        keymap: Symbol to key.
        mark_keys: Trailing mark to key.
        unmarked_terminator: Key that commits an unmarked token.
        phrases: ``(meaning, text)`` pairs in the layout's symbols.
    """

    name: str
    keymap: Mapping[str, str]
    mark_keys: Mapping[str, str] = field(default_factory=dict)
    unmarked_terminator: str = ""
    phrases: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class CrackMask:
    """An offline-only keyspace (hashcat mask syntax), never sprayed.

    Attributes:
        label: What it is (``"mobile number"``).
        mask: The mask (``"09?d?d?d?d?d?d?d?d"``).
        keyspace: Candidates it generates, for planning.
        charsets: Custom charsets the mask names as ``?1``, ``?2``... in order
            (hashcat ``-1``, ``-2``).
    """

    label: str
    mask: str
    keyspace: int
    charsets: tuple[str, ...] = ()


@dataclass(frozen=True)
class NameRomanization:
    """How a personal name in this locale's script becomes Latin usernames.

    Attributes:
        segmentation: ``"characters"`` (each character is a syllable, names are
            not space-separated: Chinese) or ``"words"`` (space-separated
            words transliterated letter by letter: Cyrillic).
        name_order: ``"surname_first"`` or ``"given_first"``.
        systems: Names of the syllable converters tried, most common first
            (see ``romanization.SYLLABLE_CONVERTERS``).
        surname_readings: Character to reading (``characters`` mode).
        compound_surnames: Two-character surname to its readings.
        given_readings: Character to reading, for given names.
        surname_extra_spellings: Surname key to spellings no system predicts.
        letter_table: Letter to Latin letters (``words`` mode).
    """

    segmentation: str
    name_order: str
    systems: tuple[str, ...] = ("identity",)
    surname_readings: Mapping[str, str] = field(default_factory=dict)
    compound_surnames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    given_readings: Mapping[str, str] = field(default_factory=dict)
    surname_extra_spellings: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    letter_table: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DetectionSignals:
    """What in the directory points to this locale.

    Attributes:
        domain_suffixes: Final DNS labels (``("tw",)``).
        environment_languages: Languages of the localized built-in account
            names (the RID-based inference) that select the pack.
        script_markers: Characters typical of the locale.
        counter_markers: Characters typical of a neighbouring locale that
            shares the script (Simplified forms against Traditional).
        counter_ranges: Script ranges that rule the locale out (kana against
            Chinese), as ``(first, last)`` characters.
        min_markers: Marker characters needed before the script decides.
    """

    domain_suffixes: tuple[str, ...] = ()
    environment_languages: tuple[str, ...] = ()
    script_markers: str = ""
    counter_markers: str = ""
    counter_ranges: tuple[tuple[str, str], ...] = ()
    min_markers: int = 3


@dataclass(frozen=True)
class LicensedPasswordList:
    """A published, licensed list of real passwords a pack carries as literals.

    The passwords live in ``data/licensed/<module>.py`` (a ``PASSWORDS`` tuple,
    passwords only: never an account name or an e-mail address), loaded on first
    use so importing a pack costs nothing. The record keeps where they came from,
    so the report can say which sources the candidates drew on and the notices
    file can carry the licence text.

    Attributes:
        source: Stable identifier (``"richelieu"``), shared by every list of the
            same upstream project; the report names a source once.
        title: Upstream project name as its authors write it.
        description: What this list is (``"most common French passwords"``).
        url: Upstream repository.
        licence: Licence name (``"CC BY 4.0"``, ``"MIT"``).
        holder: Who the licence credits (copyright holders or authors).
        module: Module under ``adscan_core.password_locales.data.licensed``.
        spray_top: How many of the first entries may join the spray shortlist
            as ordered candidates. Never more attempts: a pick is still one
            spray. ``0`` keeps the list crack-only.
    """

    source: str
    title: str
    description: str
    url: str
    licence: str
    holder: str
    module: str
    spray_top: int = 0

    def passwords(self) -> tuple[str, ...]:
        """The list's passwords, in published (frequency) order."""
        import importlib  # noqa: PLC0415

        loaded = importlib.import_module(f"adscan_core.password_locales.data.licensed.{self.module}")
        return tuple(loaded.PASSWORDS)


@dataclass(frozen=True)
class LocalePack:
    """One locale's password and naming habits.

    Attributes:
        code: Canonical code, lowercase BCP 47 (``"zh-tw"``).
        label: Human name (operator, policy and, through the report's own
            label table, the deliverable).
        summary: One sentence on what the pack adds.
        seed_words: Lowercase ``[a-z0-9]`` words for rule mangling.
        season_words: Season names for calendar concatenation.
        literal_passwords: Whole passwords tried verbatim.
        calendar_eras: Non-Gregorian year forms.
        keyboard_layouts: Native-script phrases typed with the IME off.
        crack_masks: Offline keyspaces (consumed by a mask tier).
        romanization: Username romanization, or ``None``.
        detection: Directory signals that select the pack.
        licensed_lists: Published, licensed password lists tried verbatim, with
            where each came from (see :class:`LicensedPasswordList`).
        months: Twelve entries, January first; each holds the ways a password
            writes that month, most common first, in the case a password
            starts with (``("Marzo",)``, ``("Maerz", "März")``). An
            accent-free form of the first spelling is derived when the data
            does not list one. Empty for a locale whose months are numbers.
        seasons: Four entries in the order winter, spring, summer, autumn,
            same rules as ``months``. Empty when the language has no habit of
            naming seasons in passwords.
    """

    code: str
    label: str
    summary: str
    seed_words: tuple[str, ...] = ()
    season_words: tuple[str, ...] = ()
    literal_passwords: tuple[str, ...] = ()
    calendar_eras: tuple[CalendarEra, ...] = ()
    keyboard_layouts: tuple[KeyboardLayout, ...] = ()
    crack_masks: tuple[CrackMask, ...] = ()
    romanization: NameRomanization | None = None
    detection: DetectionSignals = field(default_factory=DetectionSignals)
    licensed_lists: tuple[LicensedPasswordList, ...] = ()
    months: tuple[tuple[str, ...], ...] = ()
    seasons: tuple[tuple[str, ...], ...] = ()

    def __post_init__(self) -> None:
        if self.months and len(self.months) != 12:
            raise ValueError(f"{self.code}: months needs twelve entries, January first")
        if self.seasons and len(self.seasons) != 4:
            raise ValueError(f"{self.code}: seasons needs four entries, winter first")
        for entry in (*self.months, *self.seasons):
            if not entry or not all(isinstance(word, str) and word.strip() == word and word for word in entry):
                raise ValueError(f"{self.code}: an empty or padded month or season word")


__all__ = [
    "CalendarEra",
    "CrackMask",
    "DetectionSignals",
    "KeyboardLayout",
    "LicensedPasswordList",
    "LocalePack",
    "NameRomanization",
]
