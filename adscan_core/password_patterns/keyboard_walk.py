"""Keyboard walks: an IME phrase typed with the input method off, or a run of
physically adjacent keys.

Two mechanisms, both HUMAN (never random):

* **Locale IME phrases** — a native-script phrase typed with the input method
  off, from the packs' keyboard layouts (``ji32k7au4a83`` is ``我的密碼`` on a
  Zhuyin keyboard). The packs own these; this module reads them.
* **Physical walks** — a run of adjacent keys on a standard keyboard
  (``qwerty``, ``asdfgh``, ``1qaz2wsx``). The default layout is US QWERTY; a
  locale may override the rows when its data carries them.

Stdlib only.
"""

from __future__ import annotations

import threading

#: Rows of a US QWERTY keyboard (unshifted). Adjacency is within and across rows.
_QWERTY_ROWS: tuple[str, ...] = (
    "1234567890-=",
    "qwertyuiop[]",
    "asdfghjkl;'",
    "zxcvbnm,./",
)

_WALK_MIN_LEN = 4

_LOCK = threading.Lock()
_adjacency_cache: dict[tuple[str, ...], dict[str, set[str]]] | None = None
_candidates_cache: tuple[int, frozenset[str]] | None = None


def _build_adjacency(rows: tuple[str, ...]) -> dict[str, set[str]]:
    """Each key to the keys touching it (left/right in the row, up/down to the
    nearest key in the neighbouring rows)."""
    adj: dict[str, set[str]] = {ch: set() for row in rows for ch in row}
    for r, row in enumerate(rows):
        for c, ch in enumerate(row):
            if c + 1 < len(row):
                nxt = row[c + 1]
                adj[ch].add(nxt)
                adj[nxt].add(ch)
            for other in (r - 1, r + 1):
                if 0 <= other < len(rows):
                    neighbour_row = rows[other]
                    for oc in (c - 1, c, c + 1):
                        if 0 <= oc < len(neighbour_row):
                            adj[ch].add(neighbour_row[oc])
    return adj


def _adjacency(rows: tuple[str, ...] = _QWERTY_ROWS) -> dict[str, set[str]]:
    global _adjacency_cache
    if _adjacency_cache is None:
        _adjacency_cache = {}
    if rows not in _adjacency_cache:
        _adjacency_cache[rows] = _build_adjacency(rows)
    return _adjacency_cache[rows]


def is_physical_walk(token: str, *, rows: tuple[str, ...] = _QWERTY_ROWS) -> bool:
    """``True`` when the lower-cased token is one run of adjacent keys, length >= 4.

    Every consecutive pair must touch on the keyboard; a single off-keyboard or
    non-adjacent character breaks it (so a real word is not a walk).
    """
    text = str(token or "").lower()
    if len(text) < _WALK_MIN_LEN:
        return False
    adj = _adjacency(rows)
    for a, b in zip(text, text[1:]):
        if a == b:
            continue
        if a not in adj or b not in adj[a]:
            return False
    return True


def _ime_candidates() -> frozenset[str]:
    """Every keyboard-mapped IME phrase of every registered pack, as keystrokes."""
    global _candidates_cache
    from adscan_core.directory_locale.registry import directory_locales, registry_generation  # noqa: PLC0415
    from adscan_core.password_locales import keyboard_candidates  # noqa: PLC0415

    generation = registry_generation()
    cached = _candidates_cache
    if cached is not None and cached[0] == generation:
        return cached[1]
    with _LOCK:
        cached = _candidates_cache
        if cached is None or cached[0] != generation:
            packs = tuple(loc.password_pack for loc in directory_locales() if loc.password_pack is not None)
            built = frozenset(keyboard_candidates(packs))
            cached = (generation, built)
            _candidates_cache = cached
        return cached[1]


def is_ime_phrase(token: str) -> bool:
    """``True`` when the lower-cased token is a known IME-off phrase (``ji32k7au4a83``)."""
    text = str(token or "").lower()
    return bool(text) and text in {cand.lower() for cand in _ime_candidates()}


def is_keyboard_walk(token: str) -> bool:
    """``True`` for a locale IME phrase or a physical keyboard walk."""
    return is_ime_phrase(token) or is_physical_walk(token)


__all__ = ["is_ime_phrase", "is_keyboard_walk", "is_physical_walk"]
