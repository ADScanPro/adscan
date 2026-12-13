"""The mechanical writing gate for translated report copy, driven by language data.

This is the in-repo port of the grep-able checks of the ``adscan-writing``
verifier, with the rules living in each language's
:class:`~.languages.StyleRules` instead of in code: a dash or a colon that is a
tell in Spanish is correct punctuation in Chinese. Guard 6 runs
:func:`style_violations` over every translated string; translators also run the
full ``antislop-check.sh`` while writing.

Standard library only.
"""

from __future__ import annotations

import html
import re

from adscan_core.reporting.i18n.languages import Language, get_language

#: A colon followed by whitespace. It is a hinge when a lowercase letter comes
#: next; a closing colon, a time, a ratio or a URL never matches.
_COLON_SPACE = re.compile(r":\s+(\S)")

#: HTML elements a message may carry; any other ``<...>`` is a fill-in token.
_HTML_TAG = re.compile(
    r"</?(?:a|abbr|b|br|code|div|em|i|kbd|li|mark|ol|p|pre|s|small|span|strong|sub|sup|table|td|th|tr|u|ul)"
    r"(?:\s[^<>]*)?/?>",
    re.IGNORECASE,
)
_FILL_IN = re.compile(r"<[^<>\s]+>")
#: What a placeholder reads as: a character no plain-text rule matches.
_NEUTRAL = "\u2060"
_PLACEHOLDER = re.compile(r"%\([A-Za-z_][A-Za-z0-9_]*\)[sdif]|\{[A-Za-z_][A-Za-z0-9_]*(?:[:!][^{}]*)?\}")


def plain_text(text: str) -> str:
    """``text`` as a reader sees it, for :attr:`StyleRules.plain_text_patterns`.

    Markup tags are dropped and entities decoded. Each placeholder or fill-in
    token becomes a word joiner (U+2060), which no rule matches on either
    side: a placeholder may stand for a number (``{n} 條``, spaced) or for a
    phrase in the same script (``{period}未完成``, not spaced), and only the
    rendered sentence can say which. Render tests run the same rules over the
    rendered document, where the values are known.
    """
    out = _HTML_TAG.sub("", text)
    out = _FILL_IN.sub(_NEUTRAL, out)
    out = _PLACEHOLDER.sub(_NEUTRAL, out).replace("%%", "%")
    return html.unescape(out)


def _phrase_hits(text: str, rule: str, phrases: tuple[str, ...]) -> list[tuple[int, int, str]]:
    hits: list[tuple[int, int, str]] = []
    for phrase in phrases:
        pattern = rf"(?<!\w){re.escape(phrase)}(?!\w)"
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            hits.append((match.start(), match.end(), f"{rule}:{phrase}"))
    return hits


def style_violations(text: str, language: str | Language) -> list[str]:
    """The writing rules ``text`` breaks in ``language``, in a stable order.

    Order: banned characters (in text order), misused range dashes, banned
    phrases (a phrase inside a longer reported one is not repeated), banned
    patterns, the colon hinge, then the plain-text patterns.
    """
    lang = get_language(language) if isinstance(language, str) else language
    rules = lang.style
    found: list[str] = [rules.banned_characters[ch] for ch in text if ch in rules.banned_characters]

    dash = rules.dash_allowed_between_digits
    if dash:
        for match in re.finditer(re.escape(dash), text):
            before, after = text[match.start() - 1 : match.start()], text[match.end() : match.end() + 1]
            if not (before.isdigit() and after.isdigit()):
                found.append("en-dash")

    phrase_hits: list[tuple[int, int, str]] = []
    for rule, phrases in rules.banned_phrases.items():
        phrase_hits.extend(_phrase_hits(text, rule, phrases))
    phrase_hits.sort(key=lambda hit: (hit[0], -(hit[1] - hit[0])))
    kept: list[tuple[int, int, str]] = []
    for start, end, name in phrase_hits:
        if any(k_start <= start and end <= k_end for k_start, k_end, _ in kept):
            continue
        kept.append((start, end, name))
    found.extend(name for _, _, name in kept)

    for rule, pattern in rules.banned_patterns.items():
        if re.search(pattern, text, flags=re.IGNORECASE):
            found.append(rule)

    if rules.prose_colon_hinge and any(m.group(1).islower() for m in _COLON_SPACE.finditer(text)):
        found.append("colon-hinge")

    if rules.plain_text_patterns:
        reader_text = plain_text(text)
        for rule, pattern in rules.plain_text_patterns.items():
            if re.search(pattern, reader_text):
                found.append(rule)
    return found
