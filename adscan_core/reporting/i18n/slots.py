"""The one spacing rule for a value dropped into a translated sentence.

A translation leaves a space on each side of a slot because the usual value is
a Latin name or a number (``來源 {source} 可以``, ``共 {n} 項``). When the value
is a fragment in a script written without spaces (``來源主體``), the space
between the value and a character of that script is dropped, so the sentence
reads ``來源主體可以`` and not ``來源主體 可以``. The script is language data
(:attr:`~.languages.ListFormat.unspaced_script`); a language without one
(English, Spanish) is never touched.

:func:`fit_slot_spacing` only edits the literal text BETWEEN slots; it never
substitutes, so each caller keeps its own substitution (``str.format``, ``%``
formatting, a one-pass ``re.sub``) and its own escaping.

Standard library only.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Mapping

from adscan_core.reporting.i18n.languages import Language

#: ``{name}`` and ``{name:spec}`` of ``str.format`` (an escaped ``{{`` is not a slot).
FORMAT_SLOT = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)(?:[:!][^{}]*)?\}(?!\})")
#: ``%(name)s`` of the ``%`` formatting Jinja's ``{% trans %}`` uses.
PERCENT_SLOT = re.compile(r"%\(([A-Za-z_][A-Za-z0-9_]*)\)[sdif]")

_TAG = re.compile(r"<[^<>]*>")
_LEADING_TAGS = re.compile(r"^(?:<[^<>]*>)*")
_TRAILING_TAGS = re.compile(r"(?:<[^<>]*>)*$")


def _visible(value: Any) -> str:
    """What a reader sees of a value: its text, markup tags dropped."""
    return _TAG.sub("", str(value))


def fit_slot_spacing(
    template: str,
    slot: re.Pattern[str],
    values: Mapping[str, Any],
    language: Language,
    *,
    text_of: Callable[[Any], str] = _visible,
) -> str:
    """``template`` with the spaces around a slot dropped where the filled value calls for it.

    Args:
        template: The translated message, slots not yet filled.
        slot: Matches one slot; group 1 is its name.
        values: The values the caller is about to substitute, by slot name. A
            slot they do not name is left alone and counts as Latin text.
        language: The language of ``template``.
        text_of: The visible text of a value (default: its string, tags dropped).
    """
    script = language.lists.unspaced_script
    if not script or " " not in template:
        return template
    inside = re.compile(f"[{script}]")

    def first_in(text: str) -> bool:
        return bool(text) and bool(inside.match(text[0]))

    def last_in(text: str) -> bool:
        return bool(text) and bool(inside.match(text[-1]))

    # Pieces in order: ("text", literal) and ("slot", raw slot, visible value or None).
    pieces: list[tuple[str, str, str | None]] = []
    cursor = 0
    for match in slot.finditer(template):
        if match.start() > cursor:
            pieces.append(("text", template[cursor : match.start()], None))
        name = match.group(1)
        pieces.append(("slot", match.group(0), text_of(values[name]) if name in values else None))
        cursor = match.end()
    if cursor < len(template):
        pieces.append(("text", template[cursor:], None))
    if not any(kind == "slot" and value for kind, _raw, value in pieces):
        return template

    def neighbour_text(index: int, step: int) -> str:
        """The visible text next to ``pieces[index]`` on one side (a filled value or a literal)."""
        j = index + step
        while 0 <= j < len(pieces):
            kind, raw, value = pieces[j]
            text = value if kind == "slot" else _TAG.sub("", raw).strip(" ")
            if kind == "slot" and value is None:
                return "A"  # an unfilled slot reads as Latin text
            if text:
                return text
            j += step
        return ""

    out: list[str] = []
    for index, (kind, raw, _value) in enumerate(pieces):
        if kind == "slot":
            out.append(raw)
            continue
        # Markup that hugs a slot (``<strong>{label}</strong> 開頭``) is not text:
        # the spaces judged are the ones next to it.
        lead = _LEADING_TAGS.match(raw).group(0)
        trail = _TRAILING_TAGS.search(raw[len(lead) :]).group(0)
        text = raw[len(lead) : len(raw) - len(trail)]
        before = pieces[index - 1] if index else None
        after = pieces[index + 1] if index + 1 < len(pieces) else None
        core = _TAG.sub("", text).strip(" ")
        if text.startswith(" ") and before and before[0] == "slot" and before[2] and last_in(before[2]):
            follows = core or neighbour_text(index, +1)
            if first_in(follows):
                text = text.lstrip(" ")
        if text.endswith(" ") and after and after[0] == "slot" and after[2] and first_in(after[2]):
            precedes = core or neighbour_text(index, -1)
            if last_in(precedes):
                text = text.rstrip(" ")
        out.append(lead + text + trail)
    return "".join(out)


_VERBATIM_BLOCK = re.compile(r"(<(pre|script|style|textarea)\b[^>]*>.*?</\2\s*>)", re.IGNORECASE | re.DOTALL)


def fit_document_spacing(html: str, language: Language) -> str:
    """Drop the whitespace a template leaves next to full-width punctuation.

    A template separates two sentences, or a label and its value, with a space
    or a line break, and a browser prints either as a space. In a script
    written without spaces that space is wrong after ``。`` or ``：`` and before
    ``（``: full-width punctuation carries its own spacing. The marks come from
    :attr:`~.languages.ListFormat.spacing_punctuation`; a language without any
    (English, Spanish) gets its document back untouched. Markup between the
    mark and the whitespace is kept (``。</b> 文字`` becomes ``。</b>文字``), and
    the content of ``pre``, ``script``, ``style`` and ``textarea`` is never read.
    """
    marks = language.lists.spacing_punctuation
    if not marks:
        return html
    cls = re.escape(marks)
    after = re.compile(rf"([{cls}])((?:<[^<>]+>)*)[ \t\r\n\u00a0]+")
    before = re.compile(rf"[ \t\r\n\u00a0]+((?:<[^<>]+>)*)([{cls}])")

    def fit(text: str) -> str:
        return before.sub(r"\1\2", after.sub(r"\1\2", text))

    parts = _VERBATIM_BLOCK.split(html)
    out: list[str] = []
    index = 0
    while index < len(parts):
        out.append(fit(parts[index]))
        if index + 1 < len(parts):
            out.append(parts[index + 1])  # the verbatim block, as written
        index += 3  # text, block, tag name
    return "".join(out)


__all__ = ["FORMAT_SLOT", "PERCENT_SLOT", "fit_document_spacing", "fit_slot_spacing"]
