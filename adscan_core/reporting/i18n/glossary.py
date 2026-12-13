"""Per-language glossaries: one product, one vocabulary.

Each non-source language has a module ``glossary_<suffix>`` beside this one
(``glossary_es``) exporting ``TERMS: dict[str, GlossaryTerm]``: the English
product term, the term every translation uses, and the variants it must not
use. :func:`rejected_variants_in` is what guard 7 runs over every translated
string.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

from adscan_core.reporting.i18n.languages import get_language

_HAN = re.compile("[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")


@dataclass(frozen=True)
class GlossaryTerm:
    """How one English product term is said in a language.

    Attributes:
        term: The translation every string uses.
        rejected: Variants that must not appear (case-insensitive, whole words;
            for a language written without spaces, anywhere in the text).
        source: Where the term comes from, for a language whose glossary
            cites one per term (a key of that glossary's ``SOURCES``, or a
            note saying why no source applies).
        allowed_in: Accepted words that contain a rejected variant and are not
            that variant. In a language written without spaces a variant is
            matched anywhere, so 用戶 (a mainland "user") would also hit the
            Microsoft terms 用戶端 (client) and 租用戶 (tenant); those are
            masked before this term's variants are searched.
    """

    term: str
    rejected: tuple[str, ...] = ()
    source: str = ""
    allowed_in: tuple[str, ...] = ()


def glossaries() -> dict[str, Mapping[str, GlossaryTerm]]:
    """Language code to its glossary.

    Static imports inside the function (the glossary modules import
    :class:`GlossaryTerm` from here), so every build still carries them.
    """
    from adscan_core.reporting.i18n import glossary_es, glossary_zh_tw  # noqa: PLC0415

    return {"es": glossary_es.TERMS, "zh-TW": glossary_zh_tw.TERMS}


def glossary_for(lang: str) -> Mapping[str, GlossaryTerm]:
    """The glossary of a language (code or alias).

    Raises:
        KeyError: The language is registered but ships no glossary.
    """
    return glossaries()[get_language(lang).code]


def rejected_variants_in(text: str, terms: Mapping[str, GlossaryTerm]) -> list[str]:
    """``"<english term>: <variant>"`` for every rejected variant found in ``text``."""
    hits: list[str] = []
    # Markup is not prose: a CSS class such as ``chip hardening`` is an
    # identifier shared with the English template and must not trip the check.
    text = re.sub(r"<[^>]*>", " ", text)
    for english, entry in terms.items():
        searched = text
        for word in entry.allowed_in:
            searched = searched.replace(word, " ")
        for variant in entry.rejected:
            # A Han variant sits between other Han characters, which are word
            # characters: a word boundary would never match it.
            if _HAN.search(variant):
                pattern = re.escape(variant)
            else:
                pattern = rf"(?<!\w){re.escape(variant)}(?!\w)"
            if re.search(pattern, searched, flags=re.IGNORECASE):
                hits.append(f"{english}: {variant}")
    return hits
