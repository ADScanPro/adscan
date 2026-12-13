"""The share secret engine as an analyzer: select, confirm, extract, score (design spec §1, §3, §4).

One pass per file, routed by content:

1. **Path rules** (stage 0): a file the rules skip, or an artefact the artefact
   pipeline owns (a key store, a vault), is not read here.
2. **Decode**: a document (by its bytes, never its extension) goes through the
   compiled decoders, a table cell under its header becoming ``label: value``; any
   other file is text, its encoding chosen from its bytes (BOM, UTF-16 pattern,
   UTF-8, then the legacy code pages of the directory-locale registry) and streamed
   line by line in bounded batches, so memory never grows with the file.
3. **Select**: the compiled selector names the rules worth confirming on a line.
4. **Confirm and extract**: each selected rule's original pattern (``exact``) runs
   on that line alone and its ``value`` group is the secret. A selected line the
   exact pattern does not match is not a finding (the selector over-approximates).
   A match that is the NAME of a keyed setting (``<add key="Timeout" value="30"/>``)
   is re-read as ``name = "value"``: the value is reported when the name is a
   credential label in any language, otherwise the match is counted as excluded
   (``AnalysisReport.exclusions``), never dropped in silence.
5. **Filters**: CredSweeper's value filters are ported class by class
   (:mod:`.value_filters`, §3.5). A ported filter that sets a value aside counts it
   under ``filter:<class>``; a class not ported yet keeps the candidate (recorded in
   ``filters_unported``), so the engine can only report more than the filters would.
   A value that is provably no typed secret (a template slot ``<password>``, a
   variable reference ``%PASSWORD%``) is counted under its reason the same way.
6. **Judge**: every candidate is scored; the score ORDERS, it never removes. It rides
   in the second slot of the grouped-findings tuple the scan already consumes (where
   CredSweeper put its ML probability), and :class:`EngineCandidate` carries the band.

The output keeps the contract every consumer reads,
``{rule_name: [(value, score, line, line_num, path), ...]}``, with CredSweeper's rule
names for the rules it came from, so the scan, the report and the web see the same
shape whichever engine ran.
"""

from __future__ import annotations

import codecs
import io
import json
import os
import re
import threading
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from adscan_internal.services.share_secrets.documents import documents_available, select_document, sniff_document
from adscan_internal.services.share_secrets.judge import PasswordJudge, load_judge
from adscan_internal.services.share_secrets.value_filters import (
    context_from_match,
    excluding_filter,
    structural_exclusion,
)
from adscan_internal.services.share_secrets.selector import (
    ARTEFACT_LARGE,
    ARTEFACT_SMALL,
    DOC_PROFILE,
    SKIP,
    TEXT_PROFILE,
    LineSelector,
    PathRuleSet,
    _CHECKOUT_RULESET,
    _native_module,
    load_path_rules,
    load_selector,
)

__all__ = [
    "AnalysisReport",
    "EngineCandidate",
    "ShareSecretAnalyzer",
    "compiled_rules",
]

GroupedFindings = dict[str, list[tuple[str, float | None, str, int, str]]]

#: Lines selected per batch (one native call each).
LINE_BATCH = 4096
#: A physical line longer than this is read in windows of this many characters.
MAX_LINE_CHARS = 64 * 1024
#: A multi-pattern rule looks for its secret this many lines below its anchor.
MULTI_WINDOW_LINES = 10
#: Lines a private key block may span.
PEM_MAX_LINES = 200
#: Below this length a match is a fragment, never a secret worth reporting.
MIN_VALUE_LENGTH = 3
#: Bytes read to decide a file's kind and encoding.
SAMPLE_BYTES = 64 * 1024

#: An element that names a setting in one attribute and holds it in ``value``:
#: ``<add key="Timeout" value="30" />`` (.NET appSettings), ``<param name=".." value="..">``.
#: The ``key``/``name`` attribute is the setting's NAME, never its secret.
_KEYED_PAIR = re.compile(
    r"""\b(?:key|name)\s*=\s*(?P<q1>["'])(?P<name>[^"'<>]{1,256})(?P=q1)"""
    r"""(?:\s+[\w:.-]+\s*=\s*(?P<q2>["'])[^"'<>]*(?P=q2))*?"""
    r"""\s+value\s*=\s*(?P<q3>["'])(?P<value>[^"'<>]*)(?P=q3)""",
    re.IGNORECASE,
)
#: Exclusion reason: the match was the name of a setting whose name is no credential label.
EXCLUSION_SETTING_NAME = "setting_name_not_a_credential"

_PAIRED_SECRET_PATTERN = {
    "ID_PAIR_PASSWD_PAIR": 0,
    "AWS Multi": 1,
    "Alibaba Multi": 1,
    "Google Multi": 1,
    "Twilio Multi": 1,
    "JWK": 1,
}


# --------------------------------------------------------------------------- the compiled rules


@dataclass(frozen=True)
class _Pattern:
    regex: re.Pattern[str]
    value_group: str | None


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    #: The name consumers read (CredSweeper's for its rules, the scanner rule for a locale rule).
    name: str
    origin: str
    type: str
    patterns: tuple[_Pattern, ...]
    filters: tuple[str, ...]
    #: Index of the pattern whose match is the secret.
    secret_pattern: int


@dataclass(frozen=True)
class CompiledRules:
    """The confirmation half of the ruleset: every line rule's exact patterns."""

    ruleset_version: str
    rules: dict[str, _Rule]
    #: Rule ids whose exact pattern Python cannot compile (they confirm nothing; counted).
    uncompilable: tuple[str, ...]


def _flags(names: Iterable[str]) -> int:
    value = 0
    for name in names:
        value |= int(getattr(re, str(name)))
    return value


def _value_group(groups: dict[str, str]) -> str | None:
    for group, role in groups.items():
        if role == "value":
            return group
    return None


def _display_name(rule: dict[str, Any]) -> str:
    if rule.get("origin") == "locale" and rule.get("scanner_rule"):
        return str(rule["scanner_rule"])
    return str(rule.get("name") or rule["id"])


def _compile_rules(data: dict[str, Any]) -> CompiledRules:
    rules: dict[str, _Rule] = {}
    broken: list[str] = []
    for rule in data["rules"]:
        if rule.get("kind") != "line":
            continue
        patterns: list[_Pattern] = []
        try:
            for spec in rule.get("patterns") or []:
                exact = spec.get("exact")
                if not exact:
                    continue
                patterns.append(_Pattern(re.compile(exact, _flags(spec.get("exact_flags") or ())),
                                         _value_group(spec.get("groups") or {})))
        except (re.error, AttributeError, TypeError, ValueError):
            broken.append(str(rule["id"]))
            continue
        if not patterns:
            continue
        filters = rule.get("filters") or ()
        if isinstance(filters, str):
            filters = (filters,)
        name = _display_name(rule)
        rules[str(rule["id"])] = _Rule(
            rule_id=str(rule["id"]),
            name=name,
            origin=str(rule.get("origin") or ""),
            type=str(rule.get("type") or "pattern"),
            patterns=tuple(patterns),
            filters=tuple(str(f) for f in filters),
            secret_pattern=_PAIRED_SECRET_PATTERN.get(str(rule.get("name") or ""), 0),
        )
    return CompiledRules(str(data.get("ruleset_version") or ""), rules, tuple(sorted(broken)))


_RULES_LOCK = threading.Lock()
_RULES_CACHE: list[CompiledRules] = []


def compiled_rules() -> CompiledRules:
    """The ruleset the selector runs, compiled for confirmation (once per process)."""
    with _RULES_LOCK:
        if not _RULES_CACHE:
            module, _ = _native_module()
            if module is not None and hasattr(module, "bundled_ruleset_json"):
                data = json.loads(module.bundled_ruleset_json())
            else:
                data = json.loads(_CHECKOUT_RULESET.read_text(encoding="utf-8"))
            _RULES_CACHE.append(_compile_rules(data))
        return _RULES_CACHE[0]


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class EngineCandidate:
    """One secret the engine kept, with how sure the judge is."""

    rule_id: str
    rule_name: str
    value: str
    line: str
    line_num: int
    path: str
    #: ``table_cell``, ``line``, ... for a document record; ``line`` for text.
    record_kind: str
    score: float | None
    band: str | None
    #: CredSweeper filters this rule lists that the engine does not apply yet.
    filters_unported: tuple[str, ...]


@dataclass
class AnalysisReport:
    """What one analysis read, kept, and left unread."""

    files_seen: int = 0
    files_read: int = 0
    files_skipped_by_path_rules: int = 0
    files_left_to_artefact_review: int = 0
    files_binary: int = 0
    documents_read: int = 0
    lines_read: int = 0
    lines_selected: int = 0
    candidates: list[EngineCandidate] = field(default_factory=list)
    #: ``(path, reason, detail)`` of every file or part not read.
    gaps: list[tuple[str, str, str]] = field(default_factory=list)
    #: Matches set aside by a structural reason, counted per reason (never silent).
    exclusions: dict[str, int] = field(default_factory=dict)
    stopped: bool = False

    def grouped(self) -> GroupedFindings:
        """The candidates as the scan's grouped findings (one entry per rule, value, line, file)."""
        grouped: GroupedFindings = {}
        seen: set[tuple[str, str, int, str]] = set()
        for cand in self.candidates:
            key = (cand.rule_name, cand.value, cand.line_num, cand.path)
            if key in seen:
                continue
            seen.add(key)
            grouped.setdefault(cand.rule_name, []).append(
                (cand.value, cand.score, cand.line, cand.line_num, cand.path)
            )
        return grouped


# --------------------------------------------------------------------------- text decoding


def _text_encoding(sample: bytes) -> str | None:
    """The encoding to stream a text file with, ``None`` when the bytes are binary."""
    from adscan_internal.services.credential_label_engine import decode_text_bytes  # noqa: PLC0415

    if not sample:
        return "utf-8"
    # Drop a possibly cut multi-byte character at the end of the sample.
    for trim in range(4):
        decoded = decode_text_bytes(sample[: len(sample) - trim] if trim else sample)
        if decoded is not None:
            return decoded.encoding
    return None


def _open_source(path: str, data: bytes | None) -> Any:
    """A binary handle on the file, or on its bytes when it was read into memory."""
    return io.BytesIO(data) if data is not None else open(path, "rb")  # noqa: SIM115


def _iter_text_lines(path: str, encoding: str, data: bytes | None = None) -> Iterator[tuple[int, str]]:
    """``(line_num, text)`` of a text file, numbered as CredSweeper numbers lines (LF, CRLF, CR).

    A line longer than :data:`MAX_LINE_CHARS` comes as several windows carrying the
    same number, so memory stays bounded and the number stays the physical line's.

    UTF-16 is decoded as a stream. Every other encoding is split on its bytes and
    each line is decoded on its own: ``encoding`` first (chosen from the first
    64 KiB), then, when a line does not decode with it, the encodings the
    directory-locale registry knows, picked by the labels they reveal. A file that
    is ASCII for its first 64 KiB and carries a Big5 or CP1256 label further down is
    read correctly that way, and so is a file that mixes encodings.
    """
    if encoding.startswith("utf-16"):
        yield from _iter_stream_lines(path, encoding, data)
        return
    line_num = 1
    pending = b""
    sticky = [encoding]
    with _open_source(path, data) as handle:
        while True:
            chunk = handle.read(1 << 20)
            final = not chunk
            pending += chunk
            if line_num == 1 and pending.startswith(b"\xef\xbb\xbf"):
                pending = pending[3:]
            held_cr = not final and pending.endswith(b"\r")
            if held_cr:
                pending = pending[:-1]
            parts = pending.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
            pending = parts.pop() + (b"\r" if held_cr else b"")
            for raw in parts:
                for window in _windows(_decode_line(raw, sticky)):
                    yield line_num, window
                line_num += 1
            while len(pending) > MAX_LINE_CHARS * 4:
                cut = pending[: MAX_LINE_CHARS]
                pending = pending[MAX_LINE_CHARS:]
                yield line_num, _decode_line(cut, sticky)
            if final:
                break
    if pending.endswith(b"\r"):
        pending = pending[:-1]
    if pending:
        for window in _windows(_decode_line(pending, sticky)):
            yield line_num, window


def _decode_line(raw: bytes, sticky: list[str]) -> str:
    """One line's text: the file's encoding, then the one that last worked, then by labels."""
    if not raw:
        return ""
    for encoding in dict.fromkeys(sticky):
        try:
            return raw.decode("utf-8" if encoding == "utf-8-sig" else encoding, errors="strict")
        except (UnicodeDecodeError, LookupError):
            continue
    from adscan_internal.services.credential_label_engine import decode_text_bytes  # noqa: PLC0415

    decoded = decode_text_bytes(raw)
    if decoded is not None:
        if decoded.encoding not in sticky:
            sticky.insert(1, decoded.encoding)
            del sticky[3:]
        return decoded.text
    return raw.decode("utf-8", errors="replace")


def _iter_stream_lines(path: str, encoding: str, data: bytes | None = None) -> Iterator[tuple[int, str]]:
    """UTF-16 lines from an incremental decoder (its line breaks are two bytes wide)."""
    line_num = 1
    decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
    pending = ""
    with _open_source(path, data) as handle:
        while True:
            chunk = handle.read(1 << 20)
            final = not chunk
            text = decoder.decode(chunk, final=final)
            if line_num == 1 and not pending and text.startswith("\ufeff"):
                text = text[1:]
            if text:
                pending += text
                held_cr = not final and pending.endswith("\r")
                if held_cr:
                    pending = pending[:-1]
                parts = pending.replace("\r\n", "\n").replace("\r", "\n").split("\n")
                pending = parts.pop() + ("\r" if held_cr else "")
                for line in parts:
                    for window in _windows(line):
                        yield line_num, window
                    line_num += 1
                while len(pending) > MAX_LINE_CHARS:
                    yield line_num, pending[:MAX_LINE_CHARS]
                    pending = pending[MAX_LINE_CHARS:]
            if final:
                break
    if pending.endswith("\r"):
        pending = pending[:-1]
    if pending:
        for window in _windows(pending):
            yield line_num, window


def _windows(line: str) -> Iterator[str]:
    if len(line) <= MAX_LINE_CHARS:
        yield line
        return
    for start in range(0, len(line), MAX_LINE_CHARS):
        yield line[start : start + MAX_LINE_CHARS]


def _numbered_windows(lines: Iterable[str]) -> Iterator[tuple[int, str]]:
    for line_num, line in enumerate(lines, start=1):
        for window in _windows(line):
            yield line_num, window


def _clean_value(value: str) -> str:
    from adscan_internal.services.credential_label_engine import trim_value_delimiters  # noqa: PLC0415

    return trim_value_delimiters(value.strip())


# --------------------------------------------------------------------------- the analyzer


class ShareSecretAnalyzer:
    """Analyze files already on disk (a downloaded share, a loot folder, a mount)."""

    def __init__(
        self,
        *,
        profile: str = TEXT_PROFILE,
        read_documents: bool = False,
        include_custom_rules: bool = True,
        judge: PasswordJudge | None = None,
        selector: LineSelector | None = None,
        path_rules: PathRuleSet | None = None,
        rules: CompiledRules | None = None,
        should_stop: Any = None,
    ) -> None:
        self.profile = profile
        self.read_documents = read_documents and documents_available()
        self.include_custom_rules = include_custom_rules
        self.selector = selector or load_selector(profile)
        self.path_rules = path_rules or load_path_rules()
        self.rules = rules or compiled_rules()
        self.judge = judge if judge is not None else load_judge()
        self._should_stop = should_stop or _scan_control_should_stop

    # -- public

    def analyze_path(self, path: str | os.PathLike[str]) -> AnalysisReport:
        """Every file under ``path`` (a file or a directory).

        Inside the share content analysis stage, the stage's memory line is asked
        before each file: once it is crossed no further file is opened, and the
        files left are recorded as skipped so the stage declares them as a gap.
        """
        from adscan_internal.services.share_content_analysis_bounds import (  # noqa: PLC0415
            analysis_should_stop,
            mark_analysis_skipped,
            register_analysis_files,
        )

        report = AnalysisReport()
        root = Path(path)
        files = _iter_files(root)
        for file_path, relative in files:
            if analysis_should_stop():
                left = [file_path, *(rest for rest, _ in files)]
                mark_analysis_skipped(left)
                report.stopped = True
                report.gaps.append((str(root), "stopped", f"{len(left)} file(s) left unread at the memory limit"))
                break
            if self._should_stop():
                report.stopped = True
                report.gaps.append((str(root), "stopped", "the operator stopped the review"))
                break
            register_analysis_files([file_path])
            self._analyze_file(file_path, relative, report)
        return report

    def analyze_lines(self, lines: Sequence[str], *, path: str) -> list[EngineCandidate]:
        """In-memory text (an LDAP description, an inventory field): one entry per line."""
        report = AnalysisReport()
        self._scan_lines(_numbered_windows(lines), path, report)
        return report.candidates

    # -- per file

    def analyze_file(self, path: str, relative: str) -> AnalysisReport:
        """One file on disk, with ``relative`` as the path rules see it under its root."""
        report = AnalysisReport()
        self._analyze_file(Path(path), relative, report)
        return report

    def analyze_file_bytes(
        self, data: bytes, path: str, relative: str, *, size_budget: bool = True
    ) -> AnalysisReport:
        """A file read into memory, analysed exactly as :meth:`analyze_path` analyses it on disk.

        ``path`` is the name findings carry (where the file is written if it is
        kept); ``relative`` is what the path rules see. Same path rules, same
        document and text readers, same line numbers: a share review that reads
        files in memory reports what the review of the same files on disk reports.

        ``size_budget=False``: the caller already chose to read this file above the
        path rules' size budget (a large document read whole within its memory
        gate), so the rules judge its path alone.
        """
        report = AnalysisReport()
        self._analyze_file(Path(path), relative, report, data=data, size_budget=size_budget)
        return report

    def _analyze_file(
        self,
        file_path: Path,
        relative: str,
        report: AnalysisReport,
        *,
        data: bytes | None = None,
        size_budget: bool = True,
    ) -> None:
        report.files_seen += 1
        if data is not None:
            size = len(data)
        else:
            try:
                size = file_path.stat().st_size
            except OSError as err:
                report.gaps.append((str(file_path), "unreadable", str(err)))
                return
        decision = self.path_rules.decide(relative, size if size_budget else None)
        if decision.action == SKIP:
            report.files_skipped_by_path_rules += 1
            return
        if decision.action in (ARTEFACT_SMALL, ARTEFACT_LARGE):
            report.files_left_to_artefact_review += 1
            return
        if data is not None:
            sample = data[:SAMPLE_BYTES]
        else:
            try:
                with open(file_path, "rb") as handle:
                    sample = handle.read(SAMPLE_BYTES)
            except OSError as err:
                report.gaps.append((str(file_path), "unreadable", str(err)))
                return
        report.files_read += 1
        fmt = sniff_document(sample, file_path.name) if documents_available() else None
        if fmt is not None or _looks_like_container(sample):
            # A document (or a container whose parts lie past the sample: the decoders
            # stream it from disk and say whether it is one). Never a text file.
            if self.read_documents:
                self._analyze_document(file_path, report, data=data)
            elif fmt is None:
                report.files_binary += 1
            return
        encoding = _text_encoding(sample)
        if encoding is None:
            report.files_binary += 1
            return
        try:
            self._scan_lines(_iter_text_lines(str(file_path), encoding, data), str(file_path), report)
        except OSError as err:
            report.gaps.append((str(file_path), "unreadable", str(err)))

    def _analyze_document(self, file_path: Path, report: AnalysisReport, *, data: bytes | None = None) -> None:
        if data is not None:
            kept, outcome = select_document(self.selector, data=data, name=file_path.name)
        else:
            kept, outcome = select_document(self.selector, path=file_path)
        if outcome.format is None and not kept:
            # An archive or a container that is not a document; a protected or broken
            # document is a declared gap, never silence.
            report.files_binary += 1
            for gap in outcome.gaps:
                if gap.reason != "unsupported":
                    report.gaps.append((str(file_path), gap.reason, gap.detail))
            return
        report.documents_read += 1
        for gap in outcome.gaps:
            report.gaps.append((str(file_path), gap.reason, gap.detail))
        for index, selected in enumerate(kept, start=1):
            record = selected.record
            report.lines_selected += 1
            self._confirm(
                _strip_ignorable(record.text),
                selected.rules,
                index,
                str(file_path),
                record.kind,
                (),
                report,
                reported_line=_row_line(record),
            )

    # -- lines

    def _scan_lines(self, numbered: Iterable[tuple[int, str]], path: str, report: AnalysisReport) -> None:
        batch: list[tuple[int, str]] = []
        tail: list[str] = []
        for item in numbered:
            batch.append(item)
            if len(batch) >= LINE_BATCH:
                tail = self._scan_batch(batch, tail, path, report)
                batch = []
        if batch:
            self._scan_batch(batch, tail, path, report)

    def _scan_batch(
        self, batch: list[tuple[int, str]], carried: list[str], path: str, report: AnalysisReport
    ) -> list[str]:
        report.lines_read += len(batch)
        # Invisible format controls (bidirectional marks around an Arabic or
        # Hebrew label) never reach a rule or a value.
        batch = [(line_num, _strip_ignorable(text)) for line_num, text in batch]
        texts = [text for _, text in batch]
        selections = self.selector.select_many(texts)
        for position, ((line_num, text), rule_ids) in enumerate(zip(batch, selections)):
            if not rule_ids:
                # A keyed setting carries its label in an attribute the selector
                # does not see as a label (``<param name="password" value="..."/>``).
                if _keyed_pairs(text):
                    self._confirm(text, (), line_num, path, "line", (), report)
                continue
            report.lines_selected += 1
            following = texts[position + 1 : position + 1 + max(MULTI_WINDOW_LINES, PEM_MAX_LINES)]
            self._confirm(text, rule_ids, line_num, path, "line", tuple(following), report)
        return texts[-MULTI_WINDOW_LINES:]

    def _confirm(
        self,
        text: str,
        rule_ids: Sequence[str],
        line_num: int,
        path: str,
        record_kind: str,
        following: Sequence[str],
        report: AnalysisReport,
        *,
        reported_line: str | None = None,
    ) -> int:
        """Confirm the selected rules on ``text``; returns how many candidates were kept.

        A match that is the NAME of a keyed setting (``<add key="Timeout" value="30"/>``)
        is never reported as a secret: the setting is re-read as ``name = "value"``, so
        ``<add key="DbPassword" value="..."/>`` reports its value through the same
        multilingual rules, and a setting whose name is no credential label is counted
        under :data:`EXCLUSION_SETTING_NAME`.
        """
        pairs = _keyed_pairs(text)
        pairs_done: set[str] = set()
        kept = 0
        for rule_id in rule_ids:
            rule = self.rules.rules.get(rule_id)
            if rule is None or (not self.include_custom_rules and rule.origin == "adscan"):
                continue
            for raw, match in self._values(rule, text, following):
                value = _clean_value(raw)
                if len(value) < MIN_VALUE_LENGTH:
                    continue
                score = None
                if value not in pairs:
                    score = self.judge.score(value, text, path) if self.judge.available else None
                    reason = self._exclusion(rule, raw, value, text, match, path, None if score is None else score.band)
                    if reason is not None:
                        report.exclusions[reason] = report.exclusions.get(reason, 0) + 1
                        continue
                if value in pairs:
                    if value not in pairs_done:
                        pairs_done.add(value)
                        kept += self._confirm_keyed_setting(
                            value, pairs[value], text, line_num, path, record_kind, report
                        )
                    continue
                kept += 1
                report.candidates.append(
                    EngineCandidate(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        value=value,
                        line=reported_line if reported_line is not None else text,
                        line_num=line_num,
                        path=path,
                        record_kind=record_kind,
                        score=None if score is None else score.score,
                        band=None if score is None else score.band,
                        filters_unported=rule.filters,
                    )
                )
        # A keyed setting no rule extracted (``<param name="password" value="..."/>``):
        # its label sits in an attribute, so read it the same way.
        for name, value in pairs.items():
            if name not in pairs_done:
                kept += self._confirm_keyed_setting(
                    name, value, text, line_num, path, record_kind, report, count_exclusion=False
                )
        return kept

    def _confirm_keyed_setting(
        self,
        name: str,
        value: str,
        line: str,
        line_num: int,
        path: str,
        record_kind: str,
        report: AnalysisReport,
        *,
        count_exclusion: bool = True,
    ) -> int:
        synthetic = f'{name} = "{value}"'
        rule_ids = self.selector.select_many([synthetic])[0]
        kept = 0
        if rule_ids:
            kept = self._confirm(
                synthetic, rule_ids, line_num, path, record_kind, (), report, reported_line=line
            )
        if not kept and count_exclusion:
            report.exclusions[EXCLUSION_SETTING_NAME] = report.exclusions.get(EXCLUSION_SETTING_NAME, 0) + 1
        return kept

    @staticmethod
    def _exclusion(
        rule: _Rule,
        raw: str,
        value: str,
        line: str,
        match: re.Match[str] | None,
        path: str,
        band: str | None = None,
    ) -> str | None:
        """Why a value is set aside (a ported CredSweeper filter or a structural reason)."""
        if rule.filters:
            ctx = context_from_match(raw, line, match, Path(path).suffix.lower())
            name = excluding_filter(rule.filters, ctx, band=band)
            if name is not None:
                return f"filter:{name}"
        variable = None
        if match is not None:
            try:
                variable = match.group("variable")
            except IndexError:  # the pattern names no variable
                variable = None
        return structural_exclusion(value, line=line, rule_name=rule.name, variable=variable)

    @staticmethod
    def _values(rule: _Rule, text: str, following: Sequence[str]) -> list[tuple[str, re.Match[str] | None]]:
        if rule.type == "pem_key":
            match = rule.patterns[0].regex.search(text)
            if match is None:
                return []
            block = [text]
            for line in following[:PEM_MAX_LINES]:
                block.append(line)
                if "-----END" in line:
                    break
            return [("\n".join(block), None)]
        if rule.type == "multi" and len(rule.patterns) > 1:
            anchor = rule.patterns[0 if rule.secret_pattern else 1]
            secret = rule.patterns[rule.secret_pattern]
            if anchor.regex.search(text) is None:
                return []
            for line in (text, *following[:MULTI_WINDOW_LINES]):
                found = _group_values(secret, line)
                if found:
                    return found
            return []
        if len(rule.patterns) > 1:
            return _group_values(rule.patterns[rule.secret_pattern], text)
        values: list[tuple[str, re.Match[str] | None]] = []
        for pattern in rule.patterns:
            values.extend(_group_values(pattern, text))
        return values


def _strip_ignorable(text: str) -> str:
    from adscan_core.directory_locale import vocabulary  # noqa: PLC0415

    return vocabulary().strip_ignorable(text)


def _row_line(record: Any) -> str | None:
    """A table cell's whole row as ``header: value`` pairs, the context a finding reports.

    The account named in the same row is what lets the finding name the exposed
    account; a cell alone (``Password: ...``) would lose it.
    """
    row = tuple(getattr(record, "row_context", ()) or ())
    if not row or record.label is None:
        return None
    cells = [*row, (record.label, record.value or "")]
    return " ".join(f"{header}: {value}" for header, value in cells if value)


def _keyed_pairs(text: str) -> dict[str, str]:
    """``{setting name: setting value}`` for every keyed-setting element on the line."""
    lowered = text.lower()
    if "value" not in lowered or ("key" not in lowered and "name" not in lowered):
        return {}
    return {match.group("name").strip(): match.group("value") for match in _KEYED_PAIR.finditer(text)}


def _group_values(pattern: _Pattern, text: str) -> list[tuple[str, re.Match[str] | None]]:
    values: list[tuple[str, re.Match[str] | None]] = []
    for match in pattern.regex.finditer(text):
        try:
            value = match.group(pattern.value_group) if pattern.value_group else match.group(0)
        except IndexError:
            value = match.group(0)
        if value:
            values.append((value, match))
    return values


def _looks_like_container(sample: bytes) -> bool:
    return sample[:4] == b"PK\x03\x04" or sample[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _iter_files(root: Path) -> Iterator[tuple[Path, str]]:
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            yield full, full.relative_to(root).as_posix()


def _scan_control_should_stop() -> bool:
    try:
        from adscan_core.scan_control import scan_control  # noqa: PLC0415
    except ImportError:
        return False
    try:
        return bool(scan_control().should_stop())
    except Exception:  # noqa: BLE001 - outside a scan there is nothing to stop
        return False


#: The profile a CredSweeper-style call means.
PROFILE_FOR_DOC = {False: TEXT_PROFILE, True: DOC_PROFILE}


def analyze_bytes(analyzer: ShareSecretAnalyzer, data: bytes, path: str) -> AnalysisReport:
    """One in-memory payload (a description, an inventory field, a fetched file)."""
    from adscan_internal.services.credential_label_engine import decode_text_bytes  # noqa: PLC0415

    report = AnalysisReport(files_seen=1, files_read=1)
    fmt = sniff_document(data[:SAMPLE_BYTES], path) if documents_available() else None
    if fmt is None and documents_available() and _looks_like_container(data[:8]):
        fmt = sniff_document(data, path)  # the payload is already in memory
    if fmt is not None:
        if analyzer.read_documents:
            report.documents_read += 1
            kept, outcome = select_document(analyzer.selector, data=data, name=Path(path).name)
            for gap in outcome.gaps:
                report.gaps.append((path, gap.reason, gap.detail))
            for index, selected in enumerate(kept, start=1):
                report.lines_selected += 1
                analyzer._confirm(  # noqa: SLF001 - same module family
                    selected.record.text, selected.rules, index, path, selected.record.kind, (), report
                )
        return report
    decoded = decode_text_bytes(data)
    if decoded is None:
        report.files_binary += 1
        return report
    from adscan_internal.services.credential_label_engine import split_numbered_lines  # noqa: PLC0415

    analyzer._scan_lines(_numbered_windows(split_numbered_lines(decoded.text)), path, report)  # noqa: SLF001
    return report
