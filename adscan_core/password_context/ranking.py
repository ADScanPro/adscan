"""Per-provenance quota and frequency ranking for mined context words.

The org-wide miner caps its seed-word list, and the cap used to be filled
alphabetically within a provenance rank. On a large estate that starves the
useful classes: ``env_hostname`` observations (one per host) fill the cap before
a single ``samaccount`` or ``env_description`` word survives, so on a
15,000-host directory the list is all host prefixes and no account or
description words.

This module replaces that with a ranking a pentester would recognise:

1. **Per-provenance quotas** so every present class keeps a share of the cap: a
   handful of description words are not evicted by thousands of host prefixes.
2. **Frequency within a class** so a token seen in 300 OU names beats a one-off.
3. **The word itself** as the final tiebreaker, for determinism.

Pure, stdlib only. The miner calls :func:`rank_candidates`; the normalization of
the raw tokens is the miner's own (this module ranks already-normalized words).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence


@dataclass(frozen=True)
class RankedWord:
    """One ranked seed word.

    Attributes:
        word: The normalized seed word.
        provenance: Where it came from (drives the quota and the sidecar report).
        frequency: How many times it was observed (summed across sources).
        priority: Stable rank; lower is kept/tried first.
    """

    word: str
    provenance: str
    frequency: int
    priority: int


def _aggregate(
    observations: Iterable[tuple[str, str, int]],
    provenance_rank: Mapping[str, int],
    default_rank: int,
) -> dict[str, tuple[str, int]]:
    """Fold observations into ``{word: (best_provenance, summed_frequency)}``.

    The best (lowest-rank) provenance a word was ever seen under wins, so a token
    mined from a high-signal source is never demoted by a later low-signal hit;
    frequencies are summed across every source.
    """
    folded: dict[str, tuple[str, int]] = {}
    for word, provenance, frequency in observations:
        if not word:
            continue
        freq = max(int(frequency or 0), 0)
        current = folded.get(word)
        if current is None:
            folded[word] = (provenance, freq)
            continue
        cur_prov, cur_freq = current
        better = provenance if _rank(provenance, provenance_rank, default_rank) < _rank(
            cur_prov, provenance_rank, default_rank
        ) else cur_prov
        folded[word] = (better, cur_freq + freq)
    return folded


def _rank(provenance: str, provenance_rank: Mapping[str, int], default_rank: int) -> int:
    return provenance_rank.get(provenance, default_rank)


def rank_candidates(
    observations: Sequence[tuple[str, str, int]],
    *,
    provenance_rank: Mapping[str, int],
    default_rank: int,
    cap: int,
    quotas: Mapping[str, int] | None = None,
) -> tuple[RankedWord, ...]:
    """Rank and cap mined words by per-provenance quota, then frequency, then word.

    Args:
        observations: ``(word, provenance, frequency)`` triples. The same word may
            appear many times; its provenance folds to the best (lowest-rank) one
            and its frequency sums.
        provenance_rank: Map from provenance to rank (lower = kept first).
        default_rank: Rank for a provenance not in the map.
        cap: Maximum number of words to return.
        quotas: Optional per-provenance reservation. When absent, each present
            class gets an equal share of the cap (``max(1, cap // classes)``), so
            no class can be fully evicted by a higher-volume one.

    Returns:
        Up to ``cap`` :class:`RankedWord`, deterministic. The quota pass runs
        first (each class fills up to its quota from its own frequency-then-word
        order), then any remaining cap slots are filled from the global
        frequency-then-rank-then-word order, so the list is never shorter than it
        has to be.
    """
    if cap <= 0:
        return ()
    folded = _aggregate(observations, provenance_rank, default_rank)
    if not folded:
        return ()

    by_provenance: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for word, (provenance, freq) in folded.items():
        by_provenance[provenance].append((word, freq))
    # Each class ordered by frequency desc, then word asc.
    for words in by_provenance.values():
        words.sort(key=lambda wf: (-wf[1], wf[0]))

    present = sorted(
        by_provenance, key=lambda p: (_rank(p, provenance_rank, default_rank), p)
    )
    if quotas is None:
        share = max(1, cap // max(1, len(present)))
        quotas = {prov: share for prov in present}

    chosen: list[tuple[str, str, int]] = []  # (word, provenance, frequency)
    taken: set[str] = set()

    # Pass 1 — quota reservation, in provenance-rank order.
    for provenance in present:
        quota = max(0, int(quotas.get(provenance, 0)))
        for word, freq in by_provenance[provenance]:
            if quota <= 0 or len(chosen) >= cap:
                break
            if word in taken:
                continue
            taken.add(word)
            chosen.append((word, provenance, freq))
            quota -= 1

    # Pass 2 — fill the rest from the global order (frequency, then rank, word).
    if len(chosen) < cap:
        remainder = sorted(
            (
                (word, provenance, freq)
                for word, (provenance, freq) in folded.items()
                if word not in taken
            ),
            key=lambda wpf: (
                -wpf[2],
                _rank(wpf[1], provenance_rank, default_rank),
                wpf[0],
            ),
        )
        for word, provenance, freq in remainder:
            if len(chosen) >= cap:
                break
            chosen.append((word, provenance, freq))

    return tuple(
        RankedWord(word=word, provenance=provenance, frequency=freq, priority=idx)
        for idx, (word, provenance, freq) in enumerate(chosen[:cap])
    )


__all__ = ["RankedWord", "rank_candidates"]
