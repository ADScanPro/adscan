"""Shared username-pattern helpers for inference and wordlist generation.

A name written in another script (``王小明``) has no Latin tokens, so the
plain patterns produce nothing for it. Such a name is romanized first, by the
password locale pack whose script it is written in
(:mod:`adscan_core.password_locales`; for Traditional Chinese: Wade-Giles as
passports print it, Hanyu Pinyin and Tongyong Pinyin), and every pattern runs
on each romanization, given name first and surname last as the plain patterns
expect. The shapes built from the given-name initials (``wang.xm``,
``xmwang``, ``wangxm``, common in Taiwan) are three more pattern keys,
meaningful only for a romanized name.

A name that has Latin tokens is handled exactly as before: romanization only
applies where the plain patterns found nothing.
"""

from __future__ import annotations

from collections.abc import Sequence
import re

from adscan_core.password_locales import RomanizedName, romanize_name, romanize_pair


USERNAME_PATTERN_LABELS: dict[str, str] = {
    "single": "single token",
    "first.last": "firstname.lastname",
    "firstlast": "firstnamelastname",
    "flast": "fLastname",
    "f.last": "f.lastname",
    "firstl": "firstname l",
    "lastfirst": "lastnamefirstname",
    "last.first": "lastname.firstname",
    "lastfi": "lastnamef",
    "first3last3": "firlas",
    "first3.last3": "fir.las",
    "last.gi": "lastname.given-name initials",
    "gilast": "given-name initials lastname",
    "lastgi": "lastname given-name initials",
}

#: Pattern keys built from the syllable initials of a romanized given name
#: (``wang.xm``). They produce nothing for a Latin-script name.
GIVEN_INITIALS_PATTERN_KEYS: tuple[str, ...] = ("last.gi", "gilast", "lastgi")

DEFAULT_INFERENCE_PATTERN_KEYS: tuple[str, ...] = (
    "single",
    "first.last",
    "firstlast",
    "flast",
    "f.last",
    "firstl",
    "lastfirst",
    "last.first",
    "lastfi",
    *GIVEN_INITIALS_PATTERN_KEYS,
)

DEFAULT_WORDLIST_PATTERN_KEYS: tuple[str, ...] = (
    "firstlast",
    "first.last",
    "first3last3",
    "first3.last3",
    "flast",
    "f.last",
    "firstl",
    "lastfirst",
    "last.first",
    "lastfi",
    "single",
    *GIVEN_INITIALS_PATTERN_KEYS,
)


def normalize_username_candidate(value: str) -> str:
    """Return a conservative normalized username candidate."""
    cleaned = re.sub(r"[^A-Za-z0-9._$-]+", "", str(value or "").strip().lower())
    return cleaned


def split_name_tokens(value: str) -> list[str]:
    """Split a human-readable name/CN into normalized username tokens."""
    text = re.sub(r"\([^)]*\)", " ", str(value or ""))
    text = text.replace(",", " ").replace("'", " ")
    tokens = [
        normalize_username_candidate(part)
        for part in re.split(r"\s+", text.strip())
        if part.strip()
    ]
    return [token for token in tokens if token]


def _latin_pattern_candidates(
    value: str,
    requested: Sequence[str],
) -> dict[str, str]:
    """The plain patterns for a Latin-script name (one candidate per pattern)."""
    tokens = split_name_tokens(value)
    if not tokens:
        return {}

    if len(tokens) == 1:
        token = tokens[0]
        return {"single": token} if "single" in requested else {}

    first = tokens[0]
    last = tokens[-1]
    first_initial = first[:1]
    first3 = first[:3]
    last3 = last[:3]

    all_candidates = {
        "single": first,
        "first.last": normalize_username_candidate(f"{first}.{last}"),
        "firstlast": normalize_username_candidate(f"{first}{last}"),
        "flast": normalize_username_candidate(f"{first_initial}{last}"),
        "f.last": normalize_username_candidate(f"{first_initial}.{last}"),
        "firstl": normalize_username_candidate(f"{first}{last[:1]}"),
        "lastfirst": normalize_username_candidate(f"{last}{first}"),
        "last.first": normalize_username_candidate(f"{last}.{first}"),
        "lastfi": normalize_username_candidate(f"{last}{first_initial}"),
        "first3last3": normalize_username_candidate(f"{first3}{last3}"),
        "first3.last3": normalize_username_candidate(f"{first3}.{last3}"),
    }
    return {
        key: candidate
        for key, candidate in all_candidates.items()
        if key in requested and candidate
    }


def _romanized_pattern_candidates(
    names: Sequence[RomanizedName],
    requested: Sequence[str],
) -> dict[str, tuple[str, ...]]:
    """Every pattern over every romanization of a name, primary first."""
    collected: dict[str, list[str]] = {}

    def _add(key: str, candidate: str) -> None:
        if key not in requested or not candidate:
            return
        bucket = collected.setdefault(key, [])
        if candidate not in bucket:
            bucket.append(candidate)

    for name in names:
        full_name = f"{name.given_joined} {name.surname}"
        for key, candidate in _latin_pattern_candidates(full_name, requested).items():
            _add(key, candidate)
        initials = name.given_initials
        _add("last.gi", normalize_username_candidate(f"{name.surname}.{initials}"))
        _add("gilast", normalize_username_candidate(f"{initials}{name.surname}"))
        _add("lastgi", normalize_username_candidate(f"{name.surname}{initials}"))
    return {key: tuple(values) for key, values in collected.items()}


def build_username_pattern_candidate_sets(
    value: str,
    *,
    pattern_keys: Sequence[str] | None = None,
) -> dict[str, tuple[str, ...]]:
    """Every candidate for each pattern key.

    A Latin-script name has one candidate per pattern (the same one
    :func:`build_username_pattern_candidates` returns). A name written in a
    locale pack's script has one per romanization, the most common spelling
    first.
    """
    requested = tuple(pattern_keys or DEFAULT_INFERENCE_PATTERN_KEYS)
    latin = _latin_pattern_candidates(value, requested)
    if latin:
        return {key: (candidate,) for key, candidate in latin.items()}
    return _romanized_pattern_candidates(romanize_name(value), requested)


def build_username_pattern_candidates(
    value: str,
    *,
    pattern_keys: Sequence[str] | None = None,
) -> dict[str, str]:
    """Generate username candidates for a name/CN using known pattern keys.

    One candidate per pattern: for a name in another script, the spelling in
    its most common romanization. Use
    :func:`build_username_pattern_candidate_sets` to get every romanization.
    """
    return {
        key: candidates[0]
        for key, candidates in build_username_pattern_candidate_sets(
            value, pattern_keys=pattern_keys
        ).items()
        if candidates
    }


def rank_username_patterns_from_observed_pairs(
    observed_pairs: Sequence[tuple[str, str]],
    *,
    pattern_keys: Sequence[str] | None = None,
) -> list[tuple[str, int]]:
    """Rank username patterns using observed ``display-name -> sam`` pairs."""
    keys = tuple(pattern_keys or DEFAULT_INFERENCE_PATTERN_KEYS)
    scores: dict[str, int] = {key: 0 for key in keys}

    for display_name, samaccountname in observed_pairs:
        name = str(display_name or "").strip()
        sam = normalize_username_candidate(samaccountname)
        if not name or not sam:
            continue
        for pattern_key, candidates in build_username_pattern_candidate_sets(
            name, pattern_keys=keys
        ).items():
            if sam in candidates:
                scores[pattern_key] = scores.get(pattern_key, 0) + 1

    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    return [(pattern, score) for pattern, score in ranked if score > 0]


def format_username_pattern_option(pattern_key: str, sample_value: str) -> str:
    """Render a friendly UI option label for a username pattern."""
    candidates = build_username_pattern_candidates(sample_value)
    example = candidates.get(pattern_key) or normalize_username_candidate(sample_value)
    label = USERNAME_PATTERN_LABELS.get(pattern_key, pattern_key)
    return f"{label} (e.g. {example})"


def generate_username_candidates_for_name_pairs(
    names: Sequence[tuple[str, str]],
    *,
    pattern_keys: Sequence[str] | None = None,
) -> set[str]:
    """Generate a de-duplicated username candidate set for first/last name pairs.

    A pair written in a locale pack's script is romanized in that locale's
    name order (surname first for Chinese).
    """
    keys = tuple(pattern_keys or DEFAULT_WORDLIST_PATTERN_KEYS)
    candidates: set[str] = set()
    for first, last in names:
        full_name = f"{str(first or '').strip()} {str(last or '').strip()}".strip()
        if split_name_tokens(full_name):
            sets = build_username_pattern_candidate_sets(full_name, pattern_keys=keys)
        else:
            sets = _romanized_pattern_candidates(romanize_pair(first, last), keys)
        for values in sets.values():
            candidates.update(candidate for candidate in values if candidate)
    return candidates
