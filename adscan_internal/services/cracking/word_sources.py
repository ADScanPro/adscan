"""Which published list each recovered password came from, traced without a second crack.

The crack itself is unchanged: one pass per tier over the frequency-ordered
list. What this module adds is the trace, read AFTER the pass:

1. **The list word and the rule.** hashcat run with ``--debug-mode 4`` writes,
   for every recovery, ``<list word>:<rule>:<recovered plaintext>`` to its
   debug file (``potfile.hashcat_debug_args``), beside the pot, so the trace
   names the word the list held and the rule that turned it into the password.
   hashcat only accepts the flag with a rule file; a ruleless pass recovers the
   list's words as written, so its trace is the password itself. Verified on
   hashcat 7.1.2 and 8.0.0 (identical format; a word with a colon or a non-ASCII
   byte is written as ``$HEX[...]``, so the first and the last colon split the
   line unambiguously).
2. **The list a word belongs to.** Each file ADscan cracks with has a fixed
   source (:func:`wordlist_kind`), except two:

   * the combined audit list, the merge of Hashmob and kerberoast_pws: its
     per-source index (``scripts/build_audit_source_index.py``, shipped beside
     it) maps a LINE of the list to the lists that hold that word, so the word
     is located by one sequential read of the list already on disk
     (:func:`locate_words`, about six seconds for the 972 MB list, a few tens of
     MB of memory). Without a matching index the word is credited to the
     combined list as a whole (``audit_base``), which is true of every word in it;
   * the organisation's targeted list, which mixes the client's own words with
     the language packs and their published lists: a word found in a licensed
     list is credited to it, a language-pack word to its pack, the rest to the
     client's context.

3. **John** (the Windows CPU lane) has no equivalent of the debug output, so
   only a password found in the list as written is credited (``exact``); any
   other recovery is ``unknown`` and names no list.

A word is credited to a list only when it is FOUND in that list file, so an
entry another pass wrote to the shared debug file is never misattributed.

Nothing here is persisted or printed: the records carry tokens only
(``recovery_sources.source_record``), never the word, the rule or the password.
"""

from __future__ import annotations

import json
import lzma
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from adscan_core.reporting.recovery_sources import (
    DERIVATION_EXACT,
    DERIVATION_UNKNOWN,
    DERIVATION_VARIANT,
    LICENSED_PREFIX,
    LOCALE_PREFIX,
    RULE_APPEND,
    RULE_CASE,
    RULE_DUPLICATE,
    RULE_INSERT_DELETE,
    RULE_OTHER,
    RULE_PREPEND,
    RULE_REORDER,
    RULE_SUBSTITUTE,
    SOURCE_AUDIT_BASE,
    SOURCE_CONTEXT,
    SOURCE_CUSTOM,
    SOURCE_HASHMOB,
    SOURCE_KAONASHI,
    SOURCE_RECOVERED,
    SOURCE_ROCKYOU,
    source_record,
)

#: The per-source index of the combined audit list, shipped beside it.
AUDIT_SOURCE_INDEX_FILENAME = "combined_audit_base.sources.idx"
INDEX_FORMAT = "adscan.audit_source_index"
INDEX_VERSION = 1
#: Bytes hashed at each end of the list for the cheap identity check (the
#: builder writes the same fingerprint).
_FINGERPRINT_SPAN = 1 << 20
#: Read size of the sequential word search. Measured on the 2026.11 list:
#: 4 MiB chunks scan the whole 972 MB in about six seconds at 75 MB peak RSS.
_SCAN_CHUNK = 4 << 20
#: The most debug output read back for one pass. A pass writes one short line
#: per recovery; this only bounds a file grown by many earlier passes.
_MAX_DEBUG_BYTES = 64 << 20

#: Kinds of list file (:func:`wordlist_kind`).
KIND_AUDIT_BASE = "audit_base"
KIND_HASHMOB = "hashmob"
KIND_KAONASHI = "kaonashi"
KIND_ROCKYOU = "rockyou"
KIND_RECOVERED = "recovered"
KIND_TARGETED = "targeted"
KIND_CONTEXT = "context"
KIND_CUSTOM = "custom"

_FIXED_SOURCE_BY_KIND: dict[str, str] = {
    KIND_HASHMOB: SOURCE_HASHMOB,
    KIND_KAONASHI: SOURCE_KAONASHI,
    KIND_ROCKYOU: SOURCE_ROCKYOU,
    KIND_RECOVERED: SOURCE_RECOVERED,
    KIND_CONTEXT: SOURCE_CONTEXT,
    KIND_CUSTOM: SOURCE_CUSTOM,
}

_HEX_WORD = re.compile(r"^\$HEX\[([0-9a-fA-F]*)\]$")


# --------------------------------------------------------------------------- #
# hashcat debug output                                                         #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DebugEntry:
    """One recovery as hashcat's debug output reports it. Held in memory only."""

    word: bytes
    rule: str
    plain: bytes


def _decode_field(text: str) -> bytes:
    match = _HEX_WORD.match(text)
    if match and len(match.group(1)) % 2 == 0:
        try:
            return bytes.fromhex(match.group(1))
        except ValueError:
            pass
    return text.encode("utf-8", "surrogateescape")


def debug_file_size(path: str) -> int:
    """The current size of a debug file (``0`` when absent), the offset a pass starts at."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def read_debug_entries(path: str, start: int = 0) -> list[DebugEntry]:
    """The entries written to ``path`` from byte ``start`` on (``[]`` when unreadable)."""
    try:
        with open(path, "rb") as handle:
            handle.seek(max(int(start or 0), 0))
            data = handle.read(_MAX_DEBUG_BYTES)
    except OSError:
        return []
    entries: list[DebugEntry] = []
    for raw in data.split(b"\n"):
        line = raw.rstrip(b"\r").decode("utf-8", "surrogateescape")
        first = line.find(":")
        last = line.rfind(":")
        if first < 0 or last <= first:
            continue
        entries.append(
            DebugEntry(
                word=_decode_field(line[:first]),
                rule=line[first + 1 : last],
                plain=_decode_field(line[last + 1 :]),
            )
        )
    return entries


# hashcat rule functions (the rule-based attack reference), by the kind of
# change each makes. Positions and characters that follow a function are its
# arguments: the parser below skips them.
_RULE_ARITY: dict[str, int] = {
    ":": 0, "l": 0, "u": 0, "c": 0, "C": 0, "t": 0, "r": 0, "d": 0, "f": 0,
    "{": 0, "}": 0, "[": 0, "]": 0, "k": 0, "K": 0, "q": 0, "E": 0,
    "T": 1, "p": 1, "D": 1, "z": 1, "Z": 1, "'": 1, "@": 1, "$": 1, "^": 1,
    "y": 1, "Y": 1, "L": 1, "R": 1, "+": 1, "-": 1, ".": 1, ",": 1, "e": 1,
    "x": 2, "O": 2, "i": 2, "o": 2, "s": 2, "*": 2, "3": 2,
}
_RULE_CLASS_BY_FUNCTION: dict[str, str] = {
    "l": RULE_CASE, "u": RULE_CASE, "c": RULE_CASE, "C": RULE_CASE, "t": RULE_CASE,
    "T": RULE_CASE, "E": RULE_CASE, "e": RULE_CASE,
    "$": RULE_APPEND,
    "^": RULE_PREPEND,
    "s": RULE_SUBSTITUTE, "@": RULE_INSERT_DELETE, "+": RULE_SUBSTITUTE, "-": RULE_SUBSTITUTE,
    ".": RULE_SUBSTITUTE, ",": RULE_SUBSTITUTE, "L": RULE_SUBSTITUTE, "R": RULE_SUBSTITUTE,
    "i": RULE_INSERT_DELETE, "o": RULE_SUBSTITUTE, "D": RULE_INSERT_DELETE, "x": RULE_INSERT_DELETE,
    "O": RULE_INSERT_DELETE, "'": RULE_INSERT_DELETE, "[": RULE_INSERT_DELETE, "]": RULE_INSERT_DELETE,
    "r": RULE_REORDER, "{": RULE_REORDER, "}": RULE_REORDER, "k": RULE_REORDER, "K": RULE_REORDER,
    "*": RULE_REORDER,
    "d": RULE_DUPLICATE, "f": RULE_DUPLICATE, "p": RULE_DUPLICATE, "q": RULE_DUPLICATE,
    "z": RULE_DUPLICATE, "Z": RULE_DUPLICATE, "y": RULE_DUPLICATE, "Y": RULE_DUPLICATE,
}


def classify_rule(rule: str) -> list[str]:
    """The kinds of change a hashcat rule makes (``[]`` for a no-op rule).

    Only the KIND leaves this function; the rule text is never kept.
    """
    classes: list[str] = []
    text = str(rule or "")
    index = 0
    while index < len(text):
        function = text[index]
        index += 1
        if function == " ":
            continue
        if function == ":":
            continue
        cls = _RULE_CLASS_BY_FUNCTION.get(function, RULE_OTHER)
        index += _RULE_ARITY.get(function, 0)
        if cls not in classes:
            classes.append(cls)
    return classes


# --------------------------------------------------------------------------- #
# Locating words in a list                                                     #
# --------------------------------------------------------------------------- #


def locate_words(path: str, words: Iterable[bytes]) -> dict[bytes, int]:
    """The line number of each of ``words`` in the list at ``path`` (absent: not found).

    One sequential read in fixed-size chunks, so memory does not grow with the
    list; it ends as soon as every word is found. A trailing CR is ignored, as
    the merge that built the list removed it.
    """
    targets = {bytes(w) for w in words if w}
    found: dict[bytes, int] = {}
    if not targets:
        return found
    line_no = 0
    carry = b""
    try:
        with open(path, "rb") as handle:
            while True:
                block = handle.read(_SCAN_CHUNK)
                if not block:
                    if carry:
                        word = carry.rstrip(b"\r")
                        if word in targets and word not in found:
                            found[word] = line_no
                    break
                block = carry + block
                cut = block.rfind(b"\n")
                if cut < 0:
                    carry = block
                    continue
                carry = block[cut + 1 :]
                lines = block[:cut].split(b"\n")
                if b"\r" in block:
                    lines = [line.rstrip(b"\r") for line in lines]
                if not targets.isdisjoint(lines):
                    for offset, word in enumerate(lines):
                        if word in targets and word not in found:
                            found[word] = line_no + offset
                    if len(found) == len(targets):
                        return found
                line_no += len(lines)
    except OSError:
        return found
    return found


def base_fingerprint(path: str) -> str:
    """The cheap identity of a list: sha256 of its size and its first and last MiB."""
    import hashlib  # noqa: PLC0415

    size = os.path.getsize(path)
    digest = hashlib.sha256(str(size).encode("ascii"))
    with open(path, "rb") as handle:
        digest.update(handle.read(_FINGERPRINT_SPAN))
        if size > _FINGERPRINT_SPAN:
            handle.seek(max(size - _FINGERPRINT_SPAN, _FINGERPRINT_SPAN))
            digest.update(handle.read(_FINGERPRINT_SPAN))
    return digest.hexdigest()


class AuditSourceIndex:
    """The per-source index of one combined audit list (see the builder script)."""

    def __init__(self, header: Mapping[str, Any], payload: bytes) -> None:
        self.header = dict(header)
        self._payload = payload
        self._bitmaps: dict[str, bytes] = {}
        self._lock = threading.Lock()

    @classmethod
    def load(cls, path: str) -> "AuditSourceIndex | None":
        """Read an index file, or ``None`` when it is absent or not one."""
        try:
            with open(path, "rb") as handle:
                header = json.loads(handle.readline().decode("utf-8"))
                payload = handle.read()
        except (OSError, ValueError):
            return None
        if not isinstance(header, dict):
            return None
        if header.get("format") != INDEX_FORMAT or header.get("version") != INDEX_VERSION:
            return None
        return cls(header, payload)

    def matches(self, base_path: str) -> bool:
        """Whether this index was built for exactly the list at ``base_path``."""
        meta = self.header.get("base") or {}
        try:
            return int(meta.get("size") or -1) == os.path.getsize(base_path) and str(
                meta.get("fingerprint") or ""
            ) == base_fingerprint(base_path)
        except OSError:
            return False

    def _bitmap(self, entry: Mapping[str, Any]) -> bytes:
        source = str(entry.get("source") or "")
        with self._lock:
            cached = self._bitmaps.get(source)
            if cached is None:
                start = int(entry.get("payload_offset") or 0)
                length = int(entry.get("payload_length") or 0)
                cached = lzma.decompress(self._payload[start : start + length])
                self._bitmaps[source] = cached
            return cached

    def sources_for_line(self, line: int) -> tuple[str, ...]:
        """The lists that hold the word on ``line`` of the list (``()`` when out of range)."""
        out: list[str] = []
        for segment in self.header.get("segments") or ():
            if int(segment.get("first_line", 0)) <= line < int(segment.get("end_line", 0)):
                out.append(str(segment.get("source") or ""))
                break
        if not out:
            return ()
        for entry in self.header.get("also_in") or ():
            low, high = (entry.get("lines") or (0, 0))[:2]
            if not int(low) <= line < int(high) or entry.get("encoding") != "lzma-bitmap":
                continue
            relative = line - int(low)
            bitmap = self._bitmap(entry)
            if relative >> 3 < len(bitmap) and bitmap[relative >> 3] & (1 << (relative & 7)):
                out.append(str(entry.get("source") or ""))
        return tuple(s for s in out if s)


_INDEX_CACHE: dict[tuple[str, int, int], AuditSourceIndex | None] = {}
_INDEX_CACHE_LOCK = threading.Lock()


def _index_candidates(base_path: str) -> list[str]:
    candidates = [os.path.join(os.path.dirname(os.path.abspath(base_path)), AUDIT_SOURCE_INDEX_FILENAME)]
    try:
        from adscan_core.pal.paths import wordlists_dir  # noqa: PLC0415

        candidates.append(str(wordlists_dir() / AUDIT_SOURCE_INDEX_FILENAME))
    except Exception:  # noqa: BLE001 - a missing home is just one candidate fewer
        pass
    try:
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            _bundled_wordlists_dir,
        )

        bundled = _bundled_wordlists_dir()
        if bundled is not None:
            candidates.append(str(bundled / AUDIT_SOURCE_INDEX_FILENAME))
    except Exception:  # noqa: BLE001
        pass
    return list(dict.fromkeys(candidates))


def find_source_index(base_path: str) -> AuditSourceIndex | None:
    """The index that matches the list at ``base_path``, or ``None``.

    Looked for beside the list, then in the ADscan wordlists directory and the
    bundle. An index built for another list (a different snapshot) is refused,
    so a line number is never read against the wrong file.
    """
    try:
        stat = os.stat(base_path)
    except OSError:
        return None
    key = (os.path.abspath(base_path), stat.st_size, int(stat.st_mtime))
    with _INDEX_CACHE_LOCK:
        if key in _INDEX_CACHE:
            return _INDEX_CACHE[key]
    found: AuditSourceIndex | None = None
    for candidate in _index_candidates(base_path):
        index = AuditSourceIndex.load(candidate)
        if index is not None and index.matches(base_path):
            found = index
            break
    with _INDEX_CACHE_LOCK:
        _INDEX_CACHE[key] = found
    return found


# --------------------------------------------------------------------------- #
# List kinds and word sources                                                  #
# --------------------------------------------------------------------------- #


def wordlist_kind(path: object, tier_name: object = "") -> str:
    """Which kind of list a crack ran, from its tier and its file name."""
    tier = str(tier_name or "").strip().lower()
    head = tier.split(" + ", 1)[0].strip()
    if head.startswith("recovered"):
        return KIND_RECOVERED
    if head.startswith("context_account"):
        return KIND_CONTEXT
    name = str(path or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    stem = name.split(".", 1)[0]
    if stem == "combined_audit_base":
        return KIND_AUDIT_BASE
    if stem.startswith("hashmob"):
        return KIND_HASHMOB
    if stem.startswith("kaonashi"):
        return KIND_KAONASHI
    if stem.startswith("rockyou"):
        return KIND_ROCKYOU
    if stem == "recovered_passwords":
        return KIND_RECOVERED
    if stem == "custom_targeted":
        return KIND_TARGETED
    if name.endswith(".words.txt"):
        return KIND_CONTEXT
    return KIND_CUSTOM


def _targeted_packs(wordlist: str) -> tuple[Any, ...]:
    sidecar = Path(wordlist).with_name("custom_targeted_sources.json")
    try:
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    try:
        from adscan_core.password_locales import resolve_packs  # noqa: PLC0415

        return tuple(resolve_packs(payload.get("language_packs") or ()))
    except Exception:  # noqa: BLE001 - an unreadable pack list credits the context
        return ()


def _targeted_word_sources(wordlist: str, words: Iterable[bytes]) -> dict[bytes, tuple[str, ...]]:
    """Credit each word of the organisation's targeted list to its own source."""
    packs = _targeted_packs(wordlist)
    licensed: dict[str, set[str]] = {}
    locale: dict[str, set[str]] = {}
    try:
        from adscan_core.password_locales import (  # noqa: PLC0415
            keyboard_candidates,
            keyboard_crack_candidates,
            keyboard_phrase_words,
            licensed_lists,
        )
        from adscan_core.password_locales.calendar_words import calendar_seed_words  # noqa: PLC0415

        for entry in licensed_lists(packs):
            licensed.setdefault(entry.source, set()).update(entry.passwords())
        for pack in packs:
            # The pack's keyboard phrases are its own words too: a phrase typed
            # on its input method with the IME off (Zhuyin) is the language's
            # habit, never the organisation's context.
            words_of_pack = {
                *pack.seed_words,
                *pack.season_words,
                *pack.literal_passwords,
                *calendar_seed_words(pack),
                *keyboard_candidates((pack,)),
                *keyboard_crack_candidates((pack,)),
                *keyboard_phrase_words((pack,)),
            }
            locale.setdefault(pack.code, set()).update(w.casefold() for w in words_of_pack if w)
    except Exception:  # noqa: BLE001 - the packs are an enrichment, never a failure
        pass
    out: dict[bytes, tuple[str, ...]] = {}
    for raw in words:
        text = raw.decode("utf-8", "replace")
        lists = [f"{LICENSED_PREFIX}{name}" for name, members in sorted(licensed.items()) if text in members]
        if not lists:
            folded = text.casefold()
            stripped = folded.rstrip("0123456789")
            lists = [
                f"{LOCALE_PREFIX}{code}"
                for code, members in sorted(locale.items())
                if folded in members or (stripped and stripped in members)
            ]
        out[raw] = tuple(lists) or (SOURCE_CONTEXT,)
    return out


def word_sources(wordlist: str, words: Iterable[bytes], *, tier_name: str = "") -> dict[bytes, tuple[str, ...]]:
    """The lists holding each of ``words``, for the words FOUND in ``wordlist``.

    A word the file does not hold is absent from the result, which is how an
    entry another pass wrote is kept from being credited to this one.
    """
    targets = {bytes(w) for w in words if w}
    if not targets:
        return {}
    present = locate_words(wordlist, targets)
    if not present:
        return {}
    kind = wordlist_kind(wordlist, tier_name)
    if kind == KIND_AUDIT_BASE:
        index = find_source_index(wordlist)
        out: dict[bytes, tuple[str, ...]] = {}
        for word, line in present.items():
            sources = index.sources_for_line(line) if index is not None else ()
            out[word] = sources or (SOURCE_AUDIT_BASE,)
        return out
    if kind == KIND_TARGETED:
        return _targeted_word_sources(wordlist, present)
    source = _FIXED_SOURCE_BY_KIND.get(kind, SOURCE_CUSTOM)
    return {word: (source,) for word in present}


def _secret_bytes(secret: str) -> bytes:
    return str(secret or "").encode("utf-8", "surrogateescape")


def attribute_recoveries(
    recovered: Mapping[str, str],
    *,
    wordlist: str,
    rules_used: bool,
    entries: Sequence[DebugEntry] = (),
    exact_only: bool = False,
    tier_name: str = "",
) -> dict[str, dict[str, Any]]:
    """The source record of each recovered account this pass can account for.

    Args:
        recovered: ``{account: password}`` the pass read back (it may include
            accounts an earlier pass recovered; those simply find no trace here).
        wordlist: The list file the pass ran.
        rules_used: Whether the pass ran a rule file (its debug output is then
            the trace; without one, the list's words were tried as written).
        entries: The debug entries this pass wrote.
        exact_only: The cracker gave no trace (John): credit a password only
            when the list holds it as written, and record the rest ``unknown``.
        tier_name: The tier, for the lists whose source is the tier itself.

    Returns:
        ``{account: source_record(...)}``. Tokens only.
    """
    if not recovered or not wordlist:
        return {}
    plan: dict[str, tuple[bytes, str, list[str]]] = {}
    by_plain: dict[bytes, DebugEntry] = {}
    for entry in entries or ():
        by_plain.setdefault(entry.plain, entry)
    for account, secret in recovered.items():
        if not account or not secret:
            continue
        plain = _secret_bytes(secret)
        entry = None if exact_only else by_plain.get(plain)
        if entry is not None:
            changes = classify_rule(entry.rule)
            derivation = DERIVATION_EXACT if (not changes or entry.word == plain) else DERIVATION_VARIANT
            plan[account] = (entry.word, derivation, changes)
        elif exact_only or not rules_used:
            plan[account] = (plain, DERIVATION_EXACT, [])
    if not plan:
        return {}
    sources = word_sources(wordlist, {word for word, _d, _c in plan.values()}, tier_name=tier_name)
    out: dict[str, dict[str, Any]] = {}
    for account, (word, derivation, changes) in plan.items():
        lists = sources.get(word)
        if lists:
            out[account] = source_record(lists, derivation, changes)
        elif exact_only:
            out[account] = source_record((), DERIVATION_UNKNOWN)
    return out


def coarse_source_for_tier(tier_name: object) -> dict[str, Any] | None:
    """The record a reuse or context recovery carries when no trace was read.

    Those tiers draw on one source by construction, so the source is known even
    without the debug output; the derivation is not. The organisation's
    targeted list is NOT one of them: it also carries the language packs and
    their published lists, so only a trace can say which.
    """
    kind = wordlist_kind("", tier_name)
    if kind in (KIND_RECOVERED, KIND_CONTEXT):
        return source_record((_FIXED_SOURCE_BY_KIND[kind],), DERIVATION_UNKNOWN)
    return None


__all__ = [
    "AUDIT_SOURCE_INDEX_FILENAME",
    "AuditSourceIndex",
    "DebugEntry",
    "attribute_recoveries",
    "base_fingerprint",
    "classify_rule",
    "coarse_source_for_tier",
    "debug_file_size",
    "find_source_index",
    "locate_words",
    "read_debug_entries",
    "word_sources",
    "wordlist_kind",
]
