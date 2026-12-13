"""Credential labels in any registered language: decoding and label normalization.

The generic engine behind the share-content pre-pass. It reads a file written
by an administrator in the client's own language (``密碼：Abc@1234``,
``パスワードはAbc@1234``, ``пароль: Abc@1234``, ``wachtwoord = Abc@1234``) in the
encoding that estate really produces. Every word, script and code page comes
from the directory-locale registry (``adscan_core.directory_locale``); this
module holds none and never branches on a language.

Why it exists
-------------

CredSweeper's rules and ML are trained on English labels and it decodes only
UTF-8, Latin-1 and BOM-marked UTF-16. A share file holding ``密碼 = X`` is
missed twice over: the label is not a keyword it knows, and a Big5 (code page
950) file is read as Latin-1 mojibake. Languages the scanner has its own rule
for (a ``scanner_rule`` in the locale) are left to it; for every other one the
scan seams run a pre-pass:

1. **Decode** with the encoding the file really uses: UTF-8 (BOM or not),
   UTF-16 (BOM, or the NUL-byte pattern), a 7-bit stateful code page announced
   by its escape sequence, then the registered legacy code pages, multi-byte
   first. Binary content is never decoded. Which candidate is right is decided
   by whether its decode contains a label of a language that uses that code
   page, because a strict decode with the wrong legacy code page often
   succeeds and yields nonsense.
2. **Normalize** the labels to the English word CredSweeper was trained on
   (``密碼 → password``, ``用户名 → username``) and the separator that follows a
   label (full-width ``：＝`` and the connectors such as ``為`` or ``は``) to
   its ASCII form. Invisible bidirectional marks are removed. Line structure is
   never touched, so line N of the copy is line N of the original.
3. **Map back** every finding to the ORIGINAL file, line and value: the value
   must appear verbatim in the original line (a value the normalization
   manufactured is dropped), the context line is the original line, and a value
   that is native-script prose is dropped (the base scan still sees the
   untouched file).

Memory never scales with the file: the path seam streams each file in chunks
(:func:`stream_normalize_file`), prefilters on raw bytes so a file without any
label byte sequence is never decoded, and re-reads only the lines that carry a
finding (:func:`read_original_lines`).
"""

from __future__ import annotations

import codecs
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from adscan_core.directory_locale import PASSWORD, registry_generation, vocabulary
from adscan_core.directory_locale.vocabulary import ESCAPE_SIGNATURES, HSPACE_CLASS, Vocabulary

__all__ = [
    "DecodedText",
    "NormalizedFile",
    "decode_text_bytes",
    "normalize_credential_labels",
    "normalized_scan_text",
    "read_original_lines",
    "remap_normalized_findings",
    "split_credsweeper_lines",
    "stream_normalize_file",
    "trim_value_delimiters",
    "value_is_prose",
]

_CANONICAL = {PASSWORD: "password", "account": "username"}
_HSPACE = f"[{HSPACE_CLASS}]*"
#: The characters HSPACE_CLASS describes, for str.strip.
_HSPACE_CHARS = " \t\u3000\u00a0"


@dataclass(frozen=True)
class DecodedText:
    """Text decoded from bytes, with the encoding that produced it."""

    text: str
    encoding: str


@dataclass(frozen=True)
class NormalizedFile:
    """One file whose labels were normalized into an analysis copy."""

    source_path: str
    copy_path: str
    encoding: str
    labels_rewritten: int


# ---------------------------------------------------------------------------
# Compiled patterns (per registry generation)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Compiled:
    vocabulary: Vocabulary
    rewrite_re: Optional["re.Pattern[str]"]
    decode_candidates: Tuple[str, ...]
    rewrite_candidates: Tuple[str, ...]
    selection: Mapping[str, Optional["re.Pattern[str]"]]
    needles: Mapping[str, "re.Pattern[bytes]"]
    needle_overlap: int
    carry_chars: int


def _rewrite_pattern(vocab: Vocabulary) -> Optional[str]:
    """A label the scanner cannot read, then the separator that follows it.

    Connectors (``為``, ``は``, ``هي``) are only read as an assignment when ASCII
    follows (``密碼為P@ss``), never in prose such as ``密碼是否過期``
    ("whether the password expires").
    """
    labels = vocab.labels(rewrite_only=True)
    if not labels:
        return None
    marks = re.escape(":") + "".join(re.escape(c) for c in vocab.colon_marks)
    equals = re.escape("=") + "".join(re.escape(c) for c in vocab.equals_marks)
    connectors = [
        *(c for loc in vocab.locales if loc.rewrites_for_scanner for c in loc.glued_connectors),
        *(c for loc in vocab.locales if loc.rewrites_for_scanner for c in loc.spaced_connectors),
    ]
    connector_alt = "|".join(re.escape(c) for c in dict.fromkeys(connectors))
    separator_choices = [f"[{marks}]", f"[{equals}]"]
    if connector_alt:
        separator_choices.append(f"(?:{connector_alt})(?={_HSPACE}[!-~])")
    return (
        f"(?P<label>{vocab.alternation(labels)})"
        f"(?P<sep>{_HSPACE}(?:(?:{'|'.join(separator_choices)}){_HSPACE})?)"
    )


def _byte_variants(text: str) -> Iterable[str]:
    return dict.fromkeys((text, text.lower(), text.upper(), text.title(), text.capitalize()))


def _needles(vocab: Vocabulary, encodings: Iterable[str]) -> Dict[str, "re.Pattern[bytes]"]:
    """Per encoding, the raw bytes of every label a file in it can carry.

    Case variants are listed because a byte regex folds ASCII case only. A
    multi-word label is gated on its longest word (the space between words is
    not fixed). A stateful codec's shift escapes are dropped from the needle.
    """
    stateful = frozenset(enc for enc in vocab.decode_encodings if enc in ESCAPE_SIGNATURES)
    needles: Dict[str, "re.Pattern[bytes]"] = {}
    for encoding in encodings:
        encoded: List[bytes] = []
        for label in vocab.labels_for_encoding(encoding, rewrite_only=True):
            for variant in _byte_variants(label.text):
                piece = max(variant.split(" "), key=len)
                try:
                    data = piece.encode(encoding)
                except (UnicodeEncodeError, LookupError):
                    continue
                if encoding in stateful:
                    data = re.sub(rb"\x1b[\$\(][@A-Z]", b"", data)
                if data and data not in encoded:
                    encoded.append(data)
        if encoded:
            encoded.sort(key=len, reverse=True)
            needles[encoding] = re.compile(
                b"|".join(re.escape(item) for item in encoded), re.IGNORECASE
            )
            _NEEDLE_LENGTHS[id(needles[encoding])] = len(encoded[0])
    return needles


#: Longest needle (bytes) per compiled needle pattern, for the chunk overlap.
_NEEDLE_LENGTHS: Dict[int, int] = {}


@lru_cache(maxsize=4)
def _compiled_for(generation: int) -> _Compiled:
    del generation  # the cache key; the vocabulary is read for the same generation
    vocab = vocabulary()
    pattern = _rewrite_pattern(vocab)
    rewrite_re = re.compile(pattern, re.IGNORECASE) if pattern else None
    needles = _needles(vocab, ("utf-8", "utf-16-le", "utf-16-be", *vocab.rewrite_encodings))
    selection = {
        encoding: vocab.selection_re(encoding)
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", *vocab.decode_encodings)
    }
    longest_needle = max((_NEEDLE_LENGTHS.get(id(n), 16) for n in needles.values()), default=16)
    longest_label = max((len(label.text) for label in vocab.labels(rewrite_only=True)), default=8)
    return _Compiled(
        vocabulary=vocab,
        rewrite_re=rewrite_re,
        decode_candidates=vocab.decode_encodings,
        rewrite_candidates=vocab.rewrite_encodings,
        selection=selection,
        needles=needles,
        needle_overlap=max(16, longest_needle),
        carry_chars=max(_CARRY_CHARS, longest_label + 16),
    )


def _compiled() -> _Compiled:
    return _compiled_for(registry_generation())


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def value_is_prose(value: str) -> bool:
    """``True`` when a candidate value is native-script prose, not a secret."""
    return vocabulary().value_is_prose(value)


def trim_value_delimiters(value: str) -> str:
    """Cut a value at the first delimiter of the sentence around it.

    CredSweeper reads a value up to the next ASCII delimiter, so in Chinese
    text ``password = Qz7!kLm2Rx9，請登入後變更`` yields the whole tail. The
    secret is the part before ``，``. Leading full-width quotes are dropped the
    same way (``「Qz7!kLm2Rx9」``). Returns the value unchanged when trimming
    would leave nothing.
    """
    return vocabulary().trim_value(value)


def split_credsweeper_lines(text: str) -> List[str]:
    """Split text into lines exactly as CredSweeper numbers them (LF, CRLF, CR)."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


def _replace_label(compiled: _Compiled, match: "re.Match[str]") -> str:
    label = match.group("label")
    sep = match.group("sep") or ""
    kind = compiled.vocabulary.kind_of(label) or PASSWORD
    canonical = _CANONICAL.get(kind, "password")
    marker = sep.strip(_HSPACE_CHARS)
    if not marker:
        separator = " "
    elif marker == ":" or marker in compiled.vocabulary.colon_marks:
        separator = ": "
    else:
        # =, the full-width equals and every connector read as an assignment.
        separator = " = "
    return f" {canonical}{separator}"


def _normalize_with_count(text: str) -> Tuple[str, int]:
    compiled = _compiled()
    if compiled.rewrite_re is None:
        return text, 0
    text = compiled.vocabulary.strip_ignorable(text)
    return compiled.rewrite_re.subn(lambda m: _replace_label(compiled, m), text)


def normalize_credential_labels(text: str) -> Optional[str]:
    """Rewrite labels the scanner cannot read to the English it does read.

    Line endings and line count are preserved exactly. Returns ``None`` when
    the text carries no label, so callers can skip the extra scan.
    """
    if not text:
        return None
    normalized, count = _normalize_with_count(text)
    return normalized if count else None


def normalized_scan_text(text: str) -> Optional[Tuple[str, List[str]]]:
    """Return ``(normalized_text, original_lines)`` for an in-memory text.

    For seams whose text is already in memory (a byte payload, reconstructed
    table text). ``None`` when there is no label to normalize.
    """
    normalized = normalize_credential_labels(text)
    if normalized is None:
        return None
    return normalized, split_credsweeper_lines(text)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------

_UTF8_BOM = b"\xef\xbb\xbf"
_UTF16_LE_BOM = b"\xff\xfe"
_UTF16_BE_BOM = b"\xfe\xff"

#: Bytes sampled to detect UTF-16 without a BOM and binary content.
_SAMPLE_BYTES = 64 * 1024
#: Streaming chunk size. Memory per file is a small multiple of this.
_CHUNK_BYTES = 1024 * 1024
#: Minimum carry-over (characters) so a label split across two chunks is still
#: seen whole; raised to the longest registered label plus its separator.
_CARRY_CHARS = 32


def _utf16_from_nul_pattern(sample: bytes) -> Optional[str]:
    """Guess UTF-16 byte order from where the NUL bytes sit, or ``None``."""
    if len(sample) < 4:
        return None
    even = sample[0::2]
    odd = sample[1::2]
    even_nul = even.count(0) / max(1, len(even))
    odd_nul = odd.count(0) / max(1, len(odd))
    if odd_nul >= 0.3 and even_nul < 0.05:
        return "utf-16-le"
    if even_nul >= 0.3 and odd_nul < 0.05:
        return "utf-16-be"
    return None


def _candidate_encodings(sample: bytes, legacy: Sequence[str]) -> List[str]:
    """Return the encodings worth trying for content starting with ``sample``.

    Empty when the content is binary (NUL bytes that are not a UTF-16 pattern).
    """
    if sample.startswith(_UTF8_BOM):
        return ["utf-8-sig"]
    if sample.startswith(_UTF16_LE_BOM):
        return ["utf-16"]
    if sample.startswith(_UTF16_BE_BOM):
        return ["utf-16"]
    if b"\x00" in sample:
        utf16 = _utf16_from_nul_pattern(sample)
        return [utf16] if utf16 else []
    escaped = _compiled().vocabulary.escape_signature_encoding(sample)
    if escaped:
        return [escaped, "utf-8", *(enc for enc in legacy if enc != escaped)]
    return ["utf-8", *legacy]


def _has_non_ascii(data: bytes) -> bool:
    return any(byte >= 0x80 for byte in data) if data else False


def decode_text_bytes(data: bytes) -> Optional[DecodedText]:
    """Decode an in-memory payload with the encoding that yields labels.

    Strict decoding only. The first candidate whose decode contains a label of
    a language that uses that encoding wins; otherwise the first candidate that
    decodes at all. ``None`` for binary content or when nothing decodes.
    """
    if not data:
        return None
    compiled = _compiled()
    candidates = _candidate_encodings(data[:_SAMPLE_BYTES], compiled.decode_candidates)
    if not candidates:
        return None
    if candidates[0] == "utf-8" and not _has_non_ascii(data):
        return DecodedText(text=data.decode("ascii"), encoding="utf-8")
    first_decoded: Optional[DecodedText] = None
    for encoding in candidates:
        try:
            text = data.decode(encoding, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
        decoded = DecodedText(text=text.lstrip("\uFEFF"), encoding=encoding)
        selection = compiled.selection.get(encoding)
        if selection is None and encoding not in compiled.selection:
            selection = compiled.vocabulary.selection_re(encoding)
        if selection is not None and selection.search(decoded.text):
            return decoded
        if first_decoded is None:
            first_decoded = decoded
        if encoding in ("utf-8", "utf-8-sig"):
            # Valid UTF-8 with non-ASCII bytes is UTF-8; a legacy multi-byte
            # file is practically never valid UTF-8.
            break
    return first_decoded


# ---------------------------------------------------------------------------
# Raw-byte prefilter
# ---------------------------------------------------------------------------


def _encodings_with_label_bytes(path: str) -> Optional[set[str]]:
    """Stream a file and return the encodings whose label bytes it contains.

    ``None`` when the file cannot be read. An empty set means no label the
    scanner cannot read is present in any supported encoding, so the file is
    skipped.
    """
    compiled = _compiled()
    needles = compiled.needles
    found: set[str] = set()
    tail = b""
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(_CHUNK_BYTES)
                if not chunk:
                    break
                window = tail + chunk
                for encoding, needle in needles.items():
                    if encoding not in found and needle.search(window):
                        found.add(encoding)
                if len(found) == len(needles):
                    break
                tail = window[-compiled.needle_overlap :]
    except OSError:
        return None
    return found


def _read_sample(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as handle:
            return handle.read(_SAMPLE_BYTES)
    except OSError:
        return None


def _byte_family(encoding: str) -> str:
    if encoding in ("utf-8-sig", "utf-8"):
        return "utf-8"
    if encoding in ("utf-16", "utf-16-le", "utf-16-be"):
        return "utf-16"
    return encoding


# ---------------------------------------------------------------------------
# Streaming normalization (path seam)
# ---------------------------------------------------------------------------


def _iter_decoded_chunks(path: str, encoding: str) -> Iterator[str]:
    """Yield strictly decoded text chunks; raises ``UnicodeDecodeError``."""
    decoder = codecs.getincrementaldecoder(encoding)(errors="strict")
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_BYTES)
            if not chunk:
                break
            text = decoder.decode(chunk, final=False)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail


def _safe_split_point(text: str, compiled: _Compiled) -> int:
    """Return a split index near the end of ``text`` that cuts through no label."""
    carry = compiled.carry_chars
    split_at = len(text) - carry
    if compiled.rewrite_re is None:
        return split_at
    for match in compiled.rewrite_re.finditer(text, max(0, split_at - carry)):
        if match.start() < split_at < match.end():
            return match.start()
        if match.start() >= split_at:
            break
    return split_at


def _stream_normalize(path: str, encoding: str, output_path: str) -> int:
    """Normalize ``path`` into ``output_path`` (UTF-8). Returns labels rewritten.

    Text is normalized up to the last line break of what has been read, plus a
    carry-over for one very long line, so a label is never split across two
    normalization windows and the buffer never holds more than a chunk and a
    line remainder capped at one chunk.
    """
    compiled = _compiled()
    rewritten = 0
    pending = ""
    first = True
    with open(output_path, "w", encoding="utf-8", newline="") as out:
        for text in _iter_decoded_chunks(path, encoding):
            if first:
                text = text.lstrip("\uFEFF")
                first = False
            pending += text
            cut = max(pending.rfind("\n"), pending.rfind("\r"))
            if cut >= 0:
                head, pending = pending[: cut + 1], pending[cut + 1 :]
            elif len(pending) > _CHUNK_BYTES:
                split_at = _safe_split_point(pending, compiled)
                head, pending = pending[:split_at], pending[split_at:]
            else:
                continue
            normalized, count = _normalize_with_count(head)
            rewritten += count
            out.write(normalized)
        if pending:
            normalized, count = _normalize_with_count(pending)
            rewritten += count
            out.write(normalized)
    return rewritten


def stream_normalize_file(
    source_path: str,
    copy_path: str,
) -> Optional[NormalizedFile]:
    """Write a label-normalized UTF-8 copy of ``source_path`` when it has labels.

    Binary files and files without any label byte sequence are skipped without
    being decoded. Candidates are tried in order (UTF-8, the registered legacy
    code pages, or the UTF-16 the bytes announce), each only when a label of a
    language that uses it is in the raw bytes; the first one that decodes
    strictly AND rewrites at least one label wins. Returns ``None`` when nothing
    was written.
    """
    sample = _read_sample(source_path)
    if not sample:
        return None
    compiled = _compiled()
    candidates = _candidate_encodings(sample, compiled.rewrite_candidates)
    if not candidates:
        return None
    present = _encodings_with_label_bytes(source_path)
    if not present:
        return None
    for encoding in candidates:
        family = _byte_family(encoding)
        if family == "utf-16":
            if not present & {"utf-16-le", "utf-16-be"}:
                continue
        elif family not in present:
            continue
        try:
            rewritten = _stream_normalize(source_path, encoding, copy_path)
        except (UnicodeDecodeError, LookupError):
            _remove_quietly(copy_path)
            continue
        except OSError:
            _remove_quietly(copy_path)
            return None
        if rewritten:
            return NormalizedFile(
                source_path=source_path,
                copy_path=copy_path,
                encoding=encoding,
                labels_rewritten=rewritten,
            )
        _remove_quietly(copy_path)
        if family == "utf-8":
            # It decoded as UTF-8 and held no label: no other reading applies.
            return None
    return None


def _remove_quietly(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def read_original_lines(
    path: str,
    encoding: str,
    line_numbers: Iterable[int],
) -> Dict[int, str]:
    """Return the requested 1-based lines of ``path`` decoded with ``encoding``.

    Streams the file; only the requested lines are kept, so memory is bounded
    by the lines that carry a finding, never by the file. Line numbering
    matches CredSweeper's (LF, CRLF and CR all end a line).
    """
    wanted = {int(n) for n in line_numbers if int(n) > 0}
    if not wanted:
        return {}
    last_wanted = max(wanted)
    found: Dict[int, str] = {}
    current = 1
    keep: List[str] = []
    after_cr = False
    try:
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        first = True
        with open(path, "rb") as handle:
            while current <= last_wanted:
                chunk = handle.read(_CHUNK_BYTES)
                final = not chunk
                text = decoder.decode(chunk, final=final)
                if first and text:
                    text = text.lstrip("\uFEFF")
                    first = False
                for char_index, piece in _split_keep_breaks(text):
                    if char_index is None:
                        after_cr = False
                        if current in wanted:
                            keep.append(piece)
                        continue
                    # A line break: "\r\n" is one break, so a "\n" right after a
                    # "\r" that ended the previous chunk is not a new line.
                    if piece == "\n" and after_cr:
                        after_cr = False
                        continue
                    if current in wanted:
                        found[current] = "".join(keep)
                    keep = []
                    current += 1
                    after_cr = piece == "\r"
                if final:
                    break
        if current in wanted and current not in found:
            found[current] = "".join(keep)
    except OSError:
        return found
    return found


def _split_keep_breaks(text: str) -> Iterator[Tuple[Optional[int], str]]:
    """Yield ``(None, segment)`` for text and ``(index, break)`` for each break.

    ``\\r\\n`` inside one chunk is yielded as a single break.
    """
    start = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\r" or char == "\n":
            if index > start:
                yield None, text[start:index]
            if char == "\r" and index + 1 < length and text[index + 1] == "\n":
                yield index, "\r\n"
                index += 2
            else:
                yield index, char
                index += 1
            start = index
            continue
        index += 1
    if start < length:
        yield None, text[start:]


# ---------------------------------------------------------------------------
# Mapping findings back to the original
# ---------------------------------------------------------------------------

Finding = Tuple[str, Optional[float], str, int, str]
GroupedFindings = Dict[str, List[Finding]]

#: An original line longer than this is cut to a window around the value, the
#: way CredSweeper itself shows a long line.
_MAX_CONTEXT_CHARS = 512


def _context_for(original_line: str, value: str, fallback: str) -> str:
    if len(original_line) <= max(_MAX_CONTEXT_CHARS, len(fallback)):
        return original_line
    position = original_line.find(value)
    half = _MAX_CONTEXT_CHARS // 2
    start = max(0, position - half)
    return original_line[start : start + _MAX_CONTEXT_CHARS]


def remap_normalized_findings(
    findings: Mapping[str, Sequence[Finding]],
    *,
    original_line: Callable[[str, int], Optional[str]],
    path_aliases: Optional[Mapping[str, str]] = None,
) -> GroupedFindings:
    """Map findings from a normalized copy back to the original evidence.

    Args:
        findings: Grouped findings as produced by the CredSweeper seams, read
            from the normalized copy.
        original_line: ``(original_path, line_num) -> original line`` lookup.
        path_aliases: ``copy path -> original path``; a path absent from it is
            already the original path.

    Returns:
        Grouped findings whose path, line and context are the original's. A
        finding whose value does not occur verbatim in the original line, or
        whose value is native-script prose, is dropped.
    """
    vocab = vocabulary()
    aliases = dict(path_aliases or {})
    remapped: GroupedFindings = {}
    for rule_name, entries in findings.items():
        for value, ml_probability, context_line, line_num, file_path in entries:
            original_path = aliases.get(str(file_path), str(file_path))
            clean_value = vocab.trim_value(str(value or ""))
            if not clean_value or vocab.value_is_prose(clean_value):
                continue
            source_line = original_line(original_path, int(line_num or 0))
            if source_line is None or clean_value not in source_line:
                continue
            remapped.setdefault(rule_name, []).append(
                (
                    clean_value,
                    ml_probability,
                    _context_for(source_line, clean_value, str(context_line or "")),
                    int(line_num or 0),
                    original_path,
                )
            )
    return remapped
