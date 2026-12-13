"""Keyboard-mapped passwords: a native-script phrase typed with the IME off.

Generic over :class:`~adscan_core.password_locales.model.KeyboardLayout`:
Zhuyin today, and any layout where each symbol is one key, a token may end in a
mark with its own key, and an unmarked token may need a commit key. Stdlib only.
"""

from __future__ import annotations

import string
from typing import Iterable

from adscan_core.password_locales.model import KeyboardLayout

#: The one trailing symbol a keyboard-mapped phrase gets to pass a complexity
#: policy. Typed with the IME off, a phrase is lower-case letters and digits
#: (``ji32k7au4a83``), two of the four character classes, and the Windows
#: "Password must meet complexity requirements" policy (Microsoft Learn,
#: "Password must meet complexity requirements", the security policy setting
#: reference) asks for three. An upper-case letter is one rule away in every
#: rule set ADscan runs (``c``, ``u``), and so are appended digits; a trailing
#: symbol is not in the CPU rung (best64), which is what an appliance without a
#: GPU runs. So the symbol is pre-expanded here, every printable ASCII
#: punctuation key, with no frequency claim: the set is small (32) and exhaustive.
POLICY_SYMBOL_SUFFIXES: tuple[str, ...] = tuple(string.punctuation)


def layout_keys(layout: KeyboardLayout, text: str, *, keep_terminator: bool = False) -> str:
    """The keystrokes ``layout`` produces for ``text``.

    Args:
        layout: The input method.
        text: Tokens in the layout's symbols, separated by whitespace, each
            with its mark (if any) last.
        keep_terminator: Keep the key that commits an unmarked token. People
            who type the password with the IME off often leave it out, so
            both forms are worth trying.

    Returns:
        The keystrokes with any trailing commit key removed, or ``""`` when a
        symbol is not on the layout (a typo in curated data never yields a
        wrong candidate silently).
    """
    out: list[str] = []
    for token in str(text or "").split():
        body = token
        mark_key = ""
        if body and body[-1] in layout.mark_keys:
            mark_key = layout.mark_keys[body[-1]]
            body = body[:-1]
        if not body:
            return ""
        for symbol in body:
            key = layout.keymap.get(symbol)
            if key is None:
                return ""
            out.append(key)
        if mark_key:
            out.append(mark_key)
        elif keep_terminator:
            out.append(layout.unmarked_terminator)
    return "".join(out).rstrip()


def layout_candidates(layouts: Iterable[KeyboardLayout]) -> tuple[str, ...]:
    """Every keystroke form of every curated phrase, in order, deduplicated."""
    seen: set[str] = set()
    out: list[str] = []
    for layout in layouts:
        for _meaning, text in layout.phrases:
            for keep in (False, True):
                keys = layout_keys(layout, text, keep_terminator=keep)
                if keys and keys not in seen:
                    seen.add(keys)
                    out.append(keys)
    return tuple(out)


def layout_crack_candidates(layouts: Iterable[KeyboardLayout]) -> tuple[str, ...]:
    """The offline crack candidates of ``layouts``: each phrase, then each with a policy symbol.

    Every keystroke form of :func:`layout_candidates`, followed by the same
    forms each ending in one of :data:`POLICY_SYMBOL_SUFFIXES`, so a rule set
    without symbol appends (best64) still reaches ``ji32k7au4a83!`` and its
    digit and case variants. Offline only: the spray shortlist never reads this.
    """
    bases = layout_candidates(layouts)
    seen: set[str] = set(bases)
    out: list[str] = list(bases)
    for keys in bases:
        for symbol in POLICY_SYMBOL_SUFFIXES:
            candidate = f"{keys}{symbol}"
            if candidate not in seen:
                seen.add(candidate)
                out.append(candidate)
    return tuple(out)


def layout_phrase_words(layouts: Iterable[KeyboardLayout]) -> tuple[str, ...]:
    """The native-script meaning of every curated phrase (``我的密碼``), deduplicated.

    The same phrase typed with the input method ON: a password written in the
    language's own script, which the rules then decorate like any seed word.
    """
    seen: set[str] = set()
    out: list[str] = []
    for layout in layouts:
        for meaning, _text in layout.phrases:
            word = str(meaning or "").strip()
            if word and word not in seen:
                seen.add(word)
                out.append(word)
    return tuple(out)


__all__ = [
    "POLICY_SYMBOL_SUFFIXES",
    "layout_candidates",
    "layout_crack_candidates",
    "layout_keys",
    "layout_phrase_words",
]
