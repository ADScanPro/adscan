"""Numbers and dates in the active report language, from the registry's data.

Client copy never writes ``f"{n:,}"`` or ``strftime`` itself: it calls these,
so a Spanish report prints ``12.345``, ``12,5 %``, ``a, b y c`` and ``17 de
noviembre de 2026``, and an English one prints exactly what it printed before
(``12,345``, ``12.5%``, ``November 17, 2026``). Every rule comes from the
active :class:`~.languages.Language`; nothing here names a language.

Standard library only.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Iterable, Mapping

from adscan_core.reporting.i18n.languages import LANGUAGES, Language
from adscan_core.reporting.i18n.runtime import active_report_language
from adscan_core.reporting.i18n.slots import fit_slot_spacing


def _language() -> Language:
    return LANGUAGES[active_report_language()]


def _group(digits: str, language: Language) -> str:
    numbers = language.numbers
    if len(digits) < 3 + numbers.minimum_grouping_digits:
        return digits
    head = len(digits) % 3 or 3
    groups = [digits[:head]] + [digits[i : i + 3] for i in range(head, len(digits), 3)]
    return numbers.group_separator.join(groups)


def _format_fixed(x: float, places: int, language: Language) -> str:
    rendered = f"{x:.{max(places, 0)}f}"
    sign = "-" if rendered.startswith("-") else ""
    integer, _, fraction = rendered.lstrip("-").partition(".")
    out = _group(integer, language)
    if fraction:
        out += language.numbers.decimal_separator + fraction
    return sign + out


def format_int(n: int) -> str:
    """A whole number with the language's grouping (``1,234`` / ``1234`` / ``12.345``)."""
    return _format_fixed(int(n), 0, _language())


def format_decimal(x: float, places: int = 1) -> str:
    """A number with ``places`` fraction digits (``1,234.5`` / ``1234,5``)."""
    return _format_fixed(float(x), places, _language())


def format_percent(x: float, places: int = 0) -> str:
    """A percentage of 0..100 (``45%`` / ``45 %`` with a non-breaking space)."""
    language = _language()
    return language.numbers.percent_pattern.format(value=_format_fixed(float(x), places, language))


def format_percent_auto(x: float) -> str:
    """A percentage with only the fraction digits it needs (``12.5%`` / ``100%`` / ``12,5 %``).

    The English output is exactly ``f"{x:g}%"``, the form the report copy used
    before it had a language; integers carry no fraction and the grouping
    separator is never used (a share is at most 100).
    """
    language = _language()
    value = f"{float(x):g}".replace(".", language.numbers.decimal_separator)
    return language.numbers.percent_pattern.format(value=value)


def format_iso_date(moment: date | datetime) -> str:
    """A calendar date as ISO 8601 (``2021-03-04``), the same in every language.

    The one date form that is NOT localized, and it is a deliberate exception
    to :func:`format_date`: a staleness METRIC is a column the reader scans and
    compares ("Password set 2021-03-04"), where an unambiguous fixed-width date
    beats a localized one, and ISO 8601 is read the same way in every locale
    this product ships to. Prose and headings use :func:`format_date`.
    """
    return f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}"


def format_list(items: Iterable[str]) -> str:
    """Join names into a sentence list (``a, b and c`` / ``a, b y c``); blanks are dropped.

    An item may be markup (a link): the script check reads the text a reader sees, not the
    tag, and a list holding markup comes back as markup, so a template can print it as is.
    """
    lists = _language().lists
    raw = [item for item in items if item]
    names = [str(item) for item in raw]
    if len(names) <= 1:
        return raw[0] if raw else ""
    head, last, conjunction = lists.separator.join(names[:-1]), names[-1], lists.conjunction
    if lists.unspaced_script:
        # The conjunction keeps its spaces next to a Latin name and loses them
        # next to a word of the language's own script (``甲及乙``, ``a 及 b``).
        inside = re.compile(f"[{lists.unspaced_script}]")
        seen_head = re.sub(r"<[^<>]*>", "", head)
        seen_last = re.sub(r"<[^<>]*>", "", last)
        if seen_head and inside.match(seen_head[-1]):
            conjunction = conjunction.lstrip(" ")
        if seen_last and inside.match(seen_last[0]):
            conjunction = conjunction.rstrip(" ")
    joined = head + conjunction + last
    markup = next((item for item in raw if hasattr(item, "__html__")), None)
    if markup is not None:
        # Return the caller's own markup type, so this shared module imports no template library.
        return type(markup)(joined)
    return joined


def fill_slots(template: str, slot: re.Pattern[str], values: Mapping[str, str]) -> str:
    """Fill the slots ``slot`` matches (group 1 is the name) and fit the spacing around each value.

    One pass, so a value that itself carries braces is never substituted
    again, and a slot ``values`` does not name stays as written. The spacing is
    the language's rule (:func:`~.slots.fit_slot_spacing`): a slot a Chinese
    fragment fills takes no space on its Han side, a Latin name keeps the space
    the translation left for it. In English and Spanish this is a plain
    substitution, byte for byte.
    """
    fitted = fit_slot_spacing(template, slot, values, _language())
    return slot.sub(lambda match: values.get(match.group(1), match.group(0)), fitted)


def join_clauses(clauses: Iterable[str]) -> str:
    """Join the clauses of one sentence (``a; b``, or ``a；b`` in Chinese). Nothing is dropped."""
    return _language().lists.clause_separator.join(str(c) for c in clauses)


def join_items(items: Iterable[str]) -> str:
    """Join names or values printed inline, with no conjunction (``a, b``, or ``a、b`` in Chinese)."""
    return _language().lists.separator.join(str(item) for item in items)


def full_stop() -> str:
    """The full stop code adds when it closes a sentence itself (``.``, or ``。``)."""
    return _language().lists.full_stop


def sentence_gap() -> str:
    """What sits between two sentences printed one after the other (a space, or nothing)."""
    return _language().lists.sentence_separator


def comma() -> str:
    """The comma between two parts of one sentence (``, ``, or ``，``)."""
    return _language().lists.comma


def colon() -> str:
    """The colon after a label that introduces a value (``: ``, or ``：``)."""
    return _language().lists.colon


#: Punctuation a sentence may end with before a command follows, in any script.
TRAILING_PUNCTUATION = " :;,：；，"
#: A colon that announces what follows (a command, a list), in any script.
ANNOUNCING_COLONS = (":", "：")


def reads_as_prose(text: str, *, minimum_words: int = 4) -> bool:
    """Whether ``text`` is long enough to be a sentence: enough words, or text in a script written without spaces."""
    script = _language().lists.unspaced_script
    return len(text.split()) >= minimum_words or bool(script and re.search(f"[{script}]", text))


def end_sentence(text: str, *, also: str = "") -> str:
    """``text`` closed with the language's full stop, unless it already ends a sentence.

    ``also`` names further characters that count as an ending for this caller
    (a closing bracket after a command, for example).
    """
    lists = _language().lists
    if not text or text.endswith(tuple(lists.sentence_enders + also)):
        return text
    return text + lists.full_stop


def label_then(label: str, text: str) -> str:
    """``Label. Text``: a label closed with the full stop, then the sentence it introduces."""
    lists = _language().lists
    return f"{label}{lists.full_stop}{lists.sentence_separator}{text}"


def join_with_connector(items: Iterable[str], connector: str) -> str:
    """Chain phrases with a comma and a connecting word (``a, then b, then c``).

    The connector keeps a space before a Latin phrase and takes none before a
    phrase in the language's own script.
    """
    lists = _language().lists
    phrases = [str(item) for item in items if item]
    if not phrases:
        return ""
    inside = re.compile(f"[{lists.unspaced_script}]") if lists.unspaced_script else None
    out = phrases[0]
    for phrase in phrases[1:]:
        gap = "" if inside and connector and inside.match(connector[-1]) and inside.match(phrase[0]) else " "
        out += lists.comma + connector + gap + phrase
    return out


def join_sentences(sentences: Iterable[str]) -> str:
    """Join whole sentences the way the language does (a space, or nothing in Chinese); blanks are dropped."""
    return _language().lists.sentence_separator.join(str(s) for s in sentences if s)


def format_date(d: date) -> str:
    """The long date a report prints (``November 07, 2026`` / ``7 de noviembre de 2026``)."""
    dates = _language().dates
    return dates.date_long.format(year=d.year, month=dates.month_names[d.month - 1], month_number=d.month, day=d.day)


def format_datetime(dt: datetime) -> str:
    """The long timestamp a report prints, in UTC (``… · 14:03 UTC``)."""
    dates = _language().dates
    return dates.datetime_long.format(
        date=format_date(dt), time=dates.time_pattern.format(hour=dt.hour, minute=dt.minute)
    )
