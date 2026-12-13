"""Render a sentence a scan stored in English in the active report language.

Scan artifacts carry no language (spec D6): a block of ``technical_report.json``
or a ledger record keeps the English its writer produced. A renderer that prints
such a sentence in a Spanish report must not print the English, and must not
silently reword a sentence some other writer authored either.

:func:`localized_stored_text` settles it with one rule. The caller passes the
stored sentence and a function that builds the same sentence from the block's
structured fields. When that function, run in the source language, reproduces
the stored text exactly, the sentence is ADscan's own and is built again in the
active language. Otherwise the stored text is looked up as a message (a fixed
sentence stored verbatim is its own key), then read as one of ADscan's templates
filled with values, then, for an instruction of several lines, line by line
with every command kept as written; what none of these reads is kept as stored
and recorded as a translation gap.

Standard library only.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable

from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import (
    active_report_language,
    gettext,
    report_language_scope,
    record_translation_gap,
    translate_exact,
    translate_filled,
)


def localized_stored_text(
    stored: Any,
    rebuild: Callable[[], str] | None = None,
    *,
    legacy: Callable[[], Iterable[str]] | None = None,
) -> str:
    """Return ``stored`` in the active report language.

    Args:
        stored: The sentence as the scan persisted it (English).
        rebuild: Builds the sentence from the persisted block's structured
            fields, in the active language. ``None`` when the sentence is a
            fixed message stored verbatim.
        legacy: Returns the English wordings an EARLIER engine produced for the
            same fields. A stored sentence that matches one is still ADscan's
            own, so it is rebuilt in the current wording, in every language
            (English included), instead of being kept as a third party's text.

    Returns:
        The stored text unchanged in the source language; otherwise the rebuilt
        sentence, the message translation, or the stored text (recorded as a gap).
    """
    text = str(stored or "").strip()
    if text and rebuild is not None and legacy is not None:
        with report_language_scope(SOURCE_LANGUAGE):
            former = {str(item or "").strip() for item in legacy()}
        if text in former:
            return str(rebuild() or "").strip()
    if not text or active_report_language() == SOURCE_LANGUAGE:
        return text
    if rebuild is not None:
        localized = str(rebuild() or "").strip()
        if localized == text:
            # Built in this render's language already (a block assembled inside the render).
            return text
        with report_language_scope(SOURCE_LANGUAGE):
            english = str(rebuild() or "").strip()
        if english == text:
            return localized
    return _translated_as_stored(text)


def _translated_as_stored(text: str) -> str:
    """A stored sentence nothing rebuilt: as a message, as a filled template, line by line.

    A fixed sentence is its own message key. A sentence with values inside it
    (a host, an account) is read as the template it was filled from
    (:func:`translate_filled`). An instruction of several lines is read line by
    line, each line keeping its indentation: a line no message reads stays as
    written (a command is never translated). When no line of it reads, or a
    top-level sentence of it does not, the whole stored text is recorded as a
    translation gap, exactly as a single sentence would be.
    """
    exact = translate_exact(text)
    if exact is not None:
        return exact
    filled = translate_filled(text)
    if filled is not None:
        return filled
    if "\n" not in text:
        return gettext(text)
    out: list[str] = []
    translated_any = False
    prose_kept = False
    for line in text.split("\n"):
        body = line.strip()
        if not body:
            out.append(line)
            continue
        read = translate_exact(body) or translate_filled(body)
        if read is None:
            out.append(line)
            prose_kept = prose_kept or not line[:1].isspace()
            continue
        translated_any = True
        out.append(line[: len(line) - len(line.lstrip())] + read)
    if not translated_any:
        return gettext(text)
    if prose_kept:
        record_translation_gap(text)
    return "\n".join(out)
