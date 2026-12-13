"""The "random vs human" verdict: a pluggable detector, with a bigram default.

No offline library classifies a human-chosen password well (measured 2026-11-18:
zxcvbn scores guessability not authorship and calls ``密碼2026`` / ``ji32k7au4a83``
brute-force; its dictionaries are English-only). So the default is a proprietary
heuristic with no dependency, and the detector is pluggable so a better engine
can replace it without touching the analyzer.

The default verdict for a run of letters the analyzer could not place:

* pure hexadecimal or a UUID -> :attr:`Verdict.HEX`;
* a run that reads like letters (vowel ratio, bigrams seen in the pack
  dictionaries) -> not random (``None``);
* an unword-like run, with length and mixed character classes -> ``RANDOM``,
  else ``DOUBTFUL`` (could be random, not confidently).

Stdlib only.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Protocol

from adscan_core.password_locales.calendar_words import ascii_fold
from adscan_core.password_patterns.model import Verdict

# Tuning constants (set against the labelled fixture; named, never magic).
RANDOM_MIN_LENGTH = 10
RANDOM_MIN_CLASSES = 2
UNWORDLIKE_MIN_LENGTH = 4
# A vowel ratio this low on its own reads as noise: real words need vowels.
UNWORDLIKE_STRONG_VOWEL_RATIO = 0.15
# A softer vowel ratio only counts as noise when the bigrams are rare too.
UNWORDLIKE_VOWEL_RATIO = 0.20
UNWORDLIKE_BIGRAM_SEEN = 0.35
HEX_MIN_LENGTH = 16

_VOWELS = frozenset("aeiouy")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@dataclass(frozen=True)
class RandomnessResult:
    """What the detector decided.

    ``verdict`` is ``RANDOM``, ``DOUBTFUL`` or ``HEX`` when the detector has a
    positive opinion, or ``None`` when the content reads as human.
    """

    verdict: Verdict | None = None
    confidence: str = ""


class RandomnessDetector(Protocol):
    """Decides whether leftover content is random. Replaceable; see ``set_randomness_detector``."""

    def classify(self, password: str, residual_tokens: tuple[str, ...]) -> RandomnessResult:
        """``password`` whole, ``residual_tokens`` the Latin runs the analyzer could not place."""
        ...


def _char_classes(password: str) -> int:
    lower = any(ch.islower() for ch in password)
    upper = any(ch.isupper() for ch in password)
    digit = any(ch.isdigit() for ch in password)
    symbol = any(not ch.isalnum() for ch in password)
    return sum((lower, upper, digit, symbol))


_BIGRAMS_LOCK = threading.Lock()
_bigrams_cache: tuple[int, frozenset[str]] | None = None


def _training_bigrams() -> frozenset[str]:
    """Letter bigrams seen across every registered pack's words, English included."""
    global _bigrams_cache
    from adscan_core.directory_locale.registry import directory_locales, registry_generation  # noqa: PLC0415
    from adscan_core.password_locales import base_pack  # noqa: PLC0415

    generation = registry_generation()
    cached = _bigrams_cache
    if cached is not None and cached[0] == generation:
        return cached[1]
    with _BIGRAMS_LOCK:
        cached = _bigrams_cache
        if cached is None or cached[0] != generation:
            registered = [loc.password_pack for loc in directory_locales() if loc.password_pack is not None]
            words: list[str] = []
            for pack in (*registered, base_pack()):
                words.extend(pack.seed_words)
                words.extend(pack.season_words)
                words.extend(pack.literal_passwords)
                for entry in (*pack.months, *pack.seasons):
                    words.extend(entry)
                romanization = pack.romanization
                if romanization is not None:
                    words.extend(romanization.surname_readings.values())
                    words.extend(romanization.given_readings.values())
            grams: set[str] = set()
            for word in words:
                folded = (ascii_fold(word) or word).lower()
                letters = "".join(ch for ch in folded if ch.isalpha())
                for a, b in zip(letters, letters[1:]):
                    grams.add(a + b)
            cached = (generation, frozenset(grams))
            _bigrams_cache = cached
        return cached[1]


def _bigram_seen_fraction(token: str) -> float:
    grams = [a + b for a, b in zip(token, token[1:])]
    if not grams:
        return 1.0
    training = _training_bigrams()
    seen = sum(1 for g in grams if g in training)
    return seen / len(grams)


def _looks_unwordlike(token: str) -> bool:
    """A Latin run that does not read like letters (low vowel ratio and rare bigrams)."""
    folded = (ascii_fold(token) or token).lower()
    letters = "".join(ch for ch in folded if ch.isalpha())
    if len(letters) < UNWORDLIKE_MIN_LENGTH:
        return False
    vowel_ratio = sum(1 for ch in letters if ch in _VOWELS) / len(letters)
    if vowel_ratio < UNWORDLIKE_STRONG_VOWEL_RATIO:
        return True
    if vowel_ratio >= UNWORDLIKE_VOWEL_RATIO:
        return False
    return _bigram_seen_fraction(letters) < UNWORDLIKE_BIGRAM_SEEN


class BigramRandomnessDetector:
    """Default detector: hex/UUID, then vowel ratio + pack-trained bigrams."""

    def classify(self, password: str, residual_tokens: tuple[str, ...]) -> RandomnessResult:
        text = str(password or "")
        compact = "".join(ch for ch in text.lower() if ch.isalnum() or ch == "-")
        if _UUID_RE.match(compact):
            return RandomnessResult(Verdict.HEX, "high")
        hex_only = "".join(ch for ch in text.lower() if ch.isalnum())
        if len(hex_only) >= HEX_MIN_LENGTH and _HEX_RE.match(hex_only) and any(ch.isdigit() for ch in hex_only):
            return RandomnessResult(Verdict.HEX, "high")

        # Check each run AND their concatenation: a random password often splits
        # into short alpha runs (``Qw8#mZ2pL9`` -> ``Qw`` ``mZ`` ``pL``) that are
        # each too short to judge but read as noise once joined.
        residual_concat = "".join(residual_tokens)
        unwordlike = _looks_unwordlike(residual_concat) or any(
            _looks_unwordlike(token) for token in residual_tokens
        )
        if not unwordlike:
            return RandomnessResult(None, "")

        if len(text) >= RANDOM_MIN_LENGTH and _char_classes(text) >= RANDOM_MIN_CLASSES:
            return RandomnessResult(Verdict.RANDOM, "high")
        return RandomnessResult(Verdict.DOUBTFUL, "medium")


_DETECTOR_LOCK = threading.Lock()
_detector: RandomnessDetector = BigramRandomnessDetector()


def set_randomness_detector(detector: RandomnessDetector) -> None:
    """Install a replacement randomness detector (dependency injection seam)."""
    global _detector
    with _DETECTOR_LOCK:
        _detector = detector


def get_randomness_detector() -> RandomnessDetector:
    """The active randomness detector."""
    return _detector


__all__ = [
    "BigramRandomnessDetector",
    "RandomnessDetector",
    "RandomnessResult",
    "get_randomness_detector",
    "set_randomness_detector",
]
