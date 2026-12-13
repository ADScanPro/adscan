"""Which locale packs the directory's own signals call for.

Pure and generic: every pack declares its
:class:`~adscan_core.password_locales.model.DetectionSignals` and this module
evaluates them all the same way. A pack is selected by its domain suffix, by
the language of the localized built-in account names (the RID-based inference,
confident results only), or by the script of the directory's free text (enough
of its marker characters, more than the counter markers, none of its ruling-out
ranges). Each selected pack carries an operator-facing reason. Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence

from adscan_core.password_locales.model import LocalePack

#: Cap on how many texts are examined, so a large directory costs a bounded
#: amount of time. A directory written in a script shows it in its first few
#: thousand objects.
MAX_TEXTS_EXAMINED = 5000

#: Code points above Latin Extended-B: a letter outside the Latin script.
_LATIN_LIMIT = "ɏ"


@dataclass(frozen=True)
class ScriptEvidence:
    """What the directory's text says about one pack's script."""

    markers: int = 0
    counter_markers: int = 0
    counter_range_hits: int = 0
    texts_with_markers: int = 0

    def selects(self, min_markers: int) -> bool:
        return (
            self.counter_range_hits == 0
            and self.markers >= max(1, min_markers)
            and self.markers > self.counter_markers
        )


@dataclass(frozen=True)
class LocaleDetection:
    """The packs the directory calls for, each with its reason.

    Attributes:
        packs: Selected pack codes, registry order.
        reasons: ``{pack code: operator-facing reason}``.
        notes: Signals seen that selected nothing.
    """

    packs: tuple[str, ...] = ()
    reasons: Mapping[str, str] = field(default_factory=dict)
    notes: tuple[str, ...] = ()


def _bounded(texts: Iterable[object]) -> list[str]:
    out: list[str] = []
    for text in texts or ():
        if len(out) >= MAX_TEXTS_EXAMINED:
            break
        value = str(text or "")
        if value:
            out.append(value)
    return out


def script_evidence(pack: LocalePack, texts: Sequence[str]) -> ScriptEvidence:
    """Count ``pack``'s script signals over already-bounded ``texts``."""
    signals = pack.detection
    marker_set = frozenset(signals.script_markers)
    counter_set = frozenset(signals.counter_markers)
    if not marker_set:
        return ScriptEvidence()
    markers = counters = range_hits = with_markers = 0
    for text in texts:
        seen = False
        for char in text:
            if char in marker_set:
                markers += 1
                seen = True
            elif char in counter_set:
                counters += 1
            elif any(lo <= char <= hi for lo, hi in signals.counter_ranges):
                range_hits += 1
        if seen:
            with_markers += 1
    return ScriptEvidence(
        markers=markers,
        counter_markers=counters,
        counter_range_hits=range_hits,
        texts_with_markers=with_markers,
    )


def _non_latin_texts(texts: Sequence[str]) -> int:
    return sum(1 for text in texts if any(char > _LATIN_LIMIT and char.isalpha() for char in text))


def detect_locale_packs(
    packs: Iterable[LocalePack],
    *,
    domain: str = "",
    texts: Iterable[object] = (),
    environment_language: str = "",
    environment_confidence: str = "",
) -> LocaleDetection:
    """Decide which of ``packs`` the directory's signals call for.

    Args:
        packs: The registry, in order.
        domain: The domain FQDN.
        texts: Directory free text (display names, descriptions, OU names).
        environment_language: The language inferred from the localized
            built-in account names.
        environment_confidence: That inference's confidence; only ``high`` or
            ``medium`` selects a pack.

    Returns:
        The selection with a reason per pack. Empty when nothing points beyond
        English.
    """
    pack_list = list(packs)
    bounded = _bounded(texts)
    labels = [label for label in str(domain or "").strip().lower().rstrip(".").split(".") if label]
    suffix = labels[-1] if labels else ""
    language = str(environment_language or "").strip().lower()
    confident = str(environment_confidence or "").strip().lower() in {"high", "medium"}

    reasons: dict[str, str] = {}
    script_selected = False
    for pack in pack_list:
        signals = pack.detection
        if suffix and suffix in signals.domain_suffixes:
            reasons[pack.code] = f"the domain name ends in .{suffix}"
            continue
        if confident and language and language in signals.environment_languages:
            reasons[pack.code] = f"the built-in account names are in {pack.label}"
            continue
        evidence = script_evidence(pack, bounded)
        if evidence.selects(signals.min_markers):
            script_selected = True
            reasons[pack.code] = (
                f"{pack.label} text in {evidence.texts_with_markers} directory "
                "name(s) and description(s)"
            )

    notes: list[str] = []
    script_pack_selected = script_selected or any(
        pack.detection.script_markers for pack in pack_list if pack.code in reasons
    )
    if not script_pack_selected:
        non_latin = _non_latin_texts(bounded)
        if non_latin:
            notes.append(
                f"text in a non-Latin script in {non_latin} directory name(s) and "
                "description(s) matched no password language pack"
            )
    selected = tuple(pack.code for pack in pack_list if pack.code in reasons)
    return LocaleDetection(packs=selected, reasons=reasons, notes=tuple(notes))


__all__ = [
    "MAX_TEXTS_EXAMINED",
    "LocaleDetection",
    "ScriptEvidence",
    "detect_locale_packs",
    "script_evidence",
]
