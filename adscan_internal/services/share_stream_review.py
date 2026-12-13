"""Review share files in memory and write to disk only what holds evidence.

The share credential review used to copy every candidate file into the loot tree
and then scan the tree. This review reads each file through the share reader into
memory, runs the share secret engine on the bytes, and writes the file to its
loot path only when it is kept:

* the engine reported a finding in it (the file is the evidence), or
* a later pass of the review reads files from disk and would read this one: the
  structured-file pass (GPP XML, hash dumps, macro workbooks) and the
  filename-aware secret pass (``SecretIntelligenceService``). Those passes then
  run on the loot tree exactly as before; the retention step deletes what they
  do not name.

A file above ``max_stream_bytes`` is copied the classic way (disk budget) and
analysed from disk at :meth:`ShareStreamReview.finish`, with the same relative
path the path rules saw before. Two kinds of large document are reviewed without
that copy, and above the phase's size cap too: an Office Open XML or OpenDocument
container is read in ranges (:meth:`ShareStreamReview.remote`, its text members
only), and a document its decoders read only whole (PDF, legacy Office, RTF,
mail) is read whole into memory up to ``whole_document_max_bytes``
(:meth:`ShareStreamReview.stream_cap`). A document above both stays unread and is
declared by the phase.

Bounds: what the reviews hold in memory at once is claimed from ``memory``
(:class:`MemoryGate`) before a file is read, so memory does not grow with the
estate; disk is claimed only for a kept file (``ShareContentBudget`` in the reader).
The analysis of one file is the same analysis as on disk
(``ShareSecretAnalyzer.analyze_file_bytes``), so the findings are the same.

Parallel analysis: the per-line work holds the GIL, so the files are analysed in
a bounded pool of worker processes (``share_secrets.analysis_pool``) once it has
warmed up, and in process until then (or when it breaks, or with one worker).
The pool starts only after the in-process analysis of the phase has taken
``ADSCAN_SHARE_REVIEW_POOL_START_AFTER_S`` seconds (default 2), so a small phase
never pays for starting worker processes.
A file in a worker is held twice, so the memory budget is halved with the pool
and the cap stays global.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from adscan_internal.services.share_secrets.analysis_pool import AnalysisPool, pool_failure_debug, resolve_workers
from adscan_internal.services.share_secrets.analyzer import AnalysisReport, GroupedFindings

#: Largest file reviewed in memory; a larger one is copied and analysed from disk.
DEFAULT_MAX_STREAM_BYTES = 8 * 1024 * 1024
#: What the in-memory reviews of one phase may hold at once.
DEFAULT_MEMORY_BYTES = 96 * 1024 * 1024

#: In-process analysis time after which the phase starts its worker pool.
DEFAULT_POOL_START_AFTER_S = 2.0

#: Largest Office Open XML document read in ranges (its text members only).
DEFAULT_REMOTE_DOCUMENT_MAX_BYTES = 1024 * 1024 * 1024
#: Office Open XML containers: a ZIP whose text is a small part of the file.
OOXML_SUFFIXES = (
    ".docx", ".docm", ".dotx", ".dotm",
    ".xlsx", ".xlsm", ".xltx", ".xltm",
    ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm",
)
#: OpenDocument containers: a ZIP too, its pictures under ``Pictures/``.
ODF_SUFFIXES = (".odt", ".ods", ".odp", ".odg", ".ott", ".ots", ".otp")
#: Document containers read in ranges (their text members only).
ZIP_DOCUMENT_SUFFIXES = OOXML_SUFFIXES + ODF_SUFFIXES
#: Largest document of another format (PDF, legacy Office, RTF, mail) read whole
#: into memory, above the stream limit: the decoders' own in-memory limit.
DEFAULT_WHOLE_DOCUMENT_MAX_BYTES = 64 * 1024 * 1024
#: Members a credential review never reads: pictures, audio and video.
_MEDIA_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".emf", ".wmf", ".svg",
    ".webp", ".ico", ".wdp", ".jxr", ".mp3", ".mp4", ".wav", ".wma", ".wmv", ".avi", ".mov", ".m4a", ".m4v",
)

ENV_MAX_STREAM_MB = "ADSCAN_SHARE_REVIEW_MAX_FILE_MB"
ENV_REMOTE_DOCUMENT_MAX_MB = "ADSCAN_SHARE_REVIEW_REMOTE_DOC_MAX_MB"
ENV_WHOLE_DOCUMENT_MAX_MB = "ADSCAN_SHARE_REVIEW_WHOLE_DOC_MAX_MB"
ENV_MEMORY_MB = "ADSCAN_SHARE_REVIEW_MEMORY_MB"
ENV_POOL_START_AFTER_S = "ADSCAN_SHARE_REVIEW_POOL_START_AFTER_S"


def _env_bytes(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(float(raw) * 1024 * 1024)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_seconds(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value >= 0 else default


class MemoryGate:
    """A byte budget shared by every host's reads, waited on, never exceeded.

    Loop-agnostic (a ``threading.Lock`` and a counter): the reader's hosts may run
    on one loop and the analyses on worker threads. A request larger than the
    whole budget is allowed alone, so it never waits forever.
    """

    def __init__(self, total: int) -> None:
        self.total = max(1, int(total))
        self._held = 0
        self.peak = 0
        self._lock = threading.Lock()

    def _try(self, amount: int) -> bool:
        with self._lock:
            if self._held and self._held + amount > self.total:
                return False
            self._held += amount
            self.peak = max(self.peak, self._held)
            return True

    async def acquire(self, amount: int, *, should_stop: Callable[[], bool] | None = None) -> bool:
        """Wait until ``amount`` fits; ``False`` when the operator stopped the step first."""
        amount = max(0, int(amount))
        while not self._try(amount):
            if should_stop is not None and should_stop():
                return False
            await asyncio.sleep(0.02)
        return True

    def acquire_blocking(
        self, amount: int, *, should_stop: Callable[[], bool] | None = None
    ) -> bool:
        """:meth:`acquire` for a caller on a plain thread (never an event loop)."""
        amount = max(0, int(amount))
        while not self._try(amount):
            if should_stop is not None and should_stop():
                return False
            time.sleep(0.02)
        return True

    def release(self, amount: int) -> None:
        with self._lock:
            self._held = max(0, self._held - max(0, int(amount)))


@dataclass
class StreamReviewStats:
    """What the in-memory review read and kept."""

    files_reviewed: int = 0
    files_kept: int = 0
    files_kept_for_findings: int = 0
    files_kept_for_local_passes: int = 0
    files_copied_classic: int = 0
    bytes_reviewed: int = 0
    analysis_seconds: float = 0.0
    memory_peak_bytes: int = 0
    #: Files whose analysis ran in a worker process (``analysis_pool``).
    files_analysed_in_workers: int = 0
    #: Office Open XML documents above the stream limit read in ranges (text members only).
    documents_read_in_ranges: int = 0
    bytes_read_in_ranges: int = 0
    #: Documents above the stream limit read whole in memory (a large PDF).
    documents_read_whole_large: int = 0
    #: Documents read in memory and not kept: the readability assessment, which
    #: walks the loot tree, counts them through ``documents_reviewed_in_memory``.
    documents_not_kept: int = 0
    kept_paths: list[str] = field(default_factory=list)


class ShareStreamReview:
    """The ``ContentReview`` of one share credential phase (see the module docstring)."""

    def __init__(
        self,
        *,
        loot_dir: str,
        rules_profile: str | None,
        doc: bool,
        include_custom_rules: bool = True,
        needs_local_copy: Callable[[str, bytes], bool] | None = None,
        max_stream_bytes: int | None = None,
        memory_bytes: int | None = None,
        analysis_workers: int | None = None,
    ) -> None:
        self.loot_dir = os.path.abspath(loot_dir)
        self.rules_profile = rules_profile
        self.doc = doc
        self.include_custom_rules = include_custom_rules
        self._needs_local_copy = needs_local_copy
        memory_total = memory_bytes if memory_bytes is not None else _env_bytes(ENV_MEMORY_MB, DEFAULT_MEMORY_BYTES)
        stream_cap = (
            max_stream_bytes if max_stream_bytes is not None else _env_bytes(ENV_MAX_STREAM_MB, DEFAULT_MAX_STREAM_BYTES)
        )
        workers = analysis_workers if analysis_workers is not None else resolve_workers()
        self.pool: AnalysisPool | None = None
        if workers > 1:
            self.pool = AnalysisPool(
                workers=workers, rules_profile=rules_profile, doc=doc, include_custom_rules=include_custom_rules
            )
            # A file analysed in a worker is held twice: the parent's bytes (the
            # gate) and the worker's copy. Half the budget keeps the total cap.
            memory_total = max(1, int(memory_total) // 2)
        self.max_stream_bytes = max(0, min(int(stream_cap), int(memory_total)))
        #: Largest Office Open XML document the review reads in ranges (doc phase).
        self.remote_max_bytes = (
            _env_bytes(ENV_REMOTE_DOCUMENT_MAX_MB, DEFAULT_REMOTE_DOCUMENT_MAX_BYTES) if doc else 0
        )
        #: Largest document of a format the decoders read only whole (PDF, legacy
        #: Office, RTF, mail) read into memory, above ``max_stream_bytes`` (doc phase).
        self.whole_document_max_bytes = (
            min(_env_bytes(ENV_WHOLE_DOCUMENT_MAX_MB, DEFAULT_WHOLE_DOCUMENT_MAX_BYTES), int(memory_total))
            if doc
            else 0
        )
        self._whole_formats = _whole_document_formats() if doc else frozenset()
        self.memory = MemoryGate(memory_total)
        self.report = AnalysisReport()
        self.stats = StreamReviewStats()
        self._copied: list[str] = []
        self._expected_ranged: set[str] = set()
        self._expected_whole: set[str] = set()
        self._lock = threading.Lock()
        self._analysis_lock = threading.Lock()
        self._pool_start_after_s = _env_seconds(ENV_POOL_START_AFTER_S, DEFAULT_POOL_START_AFTER_S)

    # -- ContentReview

    def stream(self, relpath: str, size: int | None) -> bool:
        return size is None or size <= self.stream_cap(relpath, size)

    def stream_cap(self, relpath: str, size: int | None) -> int:
        """The largest size this file is read whole in memory.

        ``max_stream_bytes``, or ``whole_document_max_bytes`` for a document its
        decoders read only whole (a PDF, a legacy Office file): such a file
        cannot be read in ranges, so above the stream limit it is read whole into
        memory, under the same memory gate, rather than copied or left unread.
        ``size`` ``None`` (a mapped path) takes the larger cap only when the
        mapping named it as large (:meth:`expect_whole`).
        """
        if self.whole_document_max_bytes > self.max_stream_bytes and self._reads_whole(relpath):
            if size is not None or _norm_rel(relpath) in self._expected_whole:
                return self.whole_document_max_bytes
        return self.max_stream_bytes

    def takes_whole(self, relpath: str, size: int | None) -> bool:
        """Whether a document above the stream limit is read whole in memory (see :meth:`stream_cap`)."""
        if size is None or not self._reads_whole(relpath):
            return False
        return self.max_stream_bytes < int(size) <= self.whole_document_max_bytes

    def expect_whole(self, relpaths: list[str]) -> None:
        """Mapped paths known to be large documents read whole: give them the larger cap."""
        self._expected_whole.update(_norm_rel(path) for path in relpaths)

    def _reads_whole(self, relpath: str) -> bool:
        suffix = os.path.splitext(str(relpath))[1].casefold().lstrip(".")
        rel = str(relpath).casefold()
        return bool(suffix) and suffix in self._whole_formats and not rel.endswith(ZIP_DOCUMENT_SUFFIXES)

    def remote(self, relpath: str, size: int | None) -> bool:
        """Whether a document is read in ranges: an Office Open XML or OpenDocument file above ``max_stream_bytes``.

        ``size`` ``None`` (a mapped path, which carries no size) is ranged only
        when the mapping named it as large (:meth:`expect_ranged`).
        """
        if self.remote_max_bytes <= 0 or not str(relpath).casefold().endswith(ZIP_DOCUMENT_SUFFIXES):
            return False
        if size is None:
            return _norm_rel(relpath) in self._expected_ranged
        return self.max_stream_bytes < int(size) <= self.remote_max_bytes

    def expect_ranged(self, relpaths: list[str]) -> None:
        """Mapped paths known to be above the stream limit: read them in ranges."""
        self._expected_ranged.update(_norm_rel(path) for path in relpaths)

    async def review_remote(self, destination: str, remote: object) -> bool | None:
        """Review an Office Open XML document read in ranges; whether it is kept.

        Only its text members are read (the central directory, then every member
        that is not a picture, audio or video), rebuilt into a container of their
        own and analysed like a file read whole. ``None`` when it cannot be read
        that way (not a ZIP, or text larger than the memory budget): the reader
        then copies it the classic way.
        """
        return await asyncio.to_thread(self._review_remote_sync, destination, remote)

    def _review_remote_sync(self, destination: str, remote: object) -> bool | None:
        import io  # noqa: PLC0415
        import zipfile  # noqa: PLC0415

        try:
            archive = zipfile.ZipFile(remote)  # type: ignore[arg-type]
        except zipfile.BadZipFile:
            return None
        with archive:
            members = [
                info
                for info in archive.infolist()
                if not info.is_dir() and not info.filename.casefold().endswith(_MEDIA_SUFFIXES)
            ]
            text_bytes = sum(int(info.file_size or 0) for info in members) + 22 + 128 * len(members)
            # The remote file's cache is already claimed from the same gate.
            if text_bytes + int(getattr(remote, "cache_bytes", 0)) > self.memory.total:
                return None
            from adscan_internal.services.share_reader import default_stop  # noqa: PLC0415

            if not self.memory.acquire_blocking(text_bytes, should_stop=default_stop):
                return None
            try:
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as rebuilt:
                    for info in members:
                        rebuilt.writestr(info.filename, archive.read(info))
                data = buffer.getvalue()
                del buffer
                with self._lock:
                    self.stats.documents_read_in_ranges += 1
                    self.stats.bytes_read_in_ranges += int(getattr(getattr(remote, "stats", None), "bytes_fetched", 0))
                return self._analyse(destination, data)
            finally:
                self.memory.release(text_bytes)

    # -- the same review for a caller on a plain thread (WinRM, MSSQL)

    def review_bytes(self, destination: str, data: bytes) -> bool:
        """Review one file held in memory, in this thread; whether it is kept on disk.

        The caller claimed the file's bytes from :attr:`memory` before reading it.
        """
        return self._analyse(destination, data)

    def review_remote_blocking(self, destination: str, remote: object) -> bool | None:
        """:meth:`review_remote` for a caller on a plain thread (never an event loop)."""
        return self._review_remote_sync(destination, remote)

    def _relative(self, destination: str) -> str:
        return os.path.relpath(os.path.abspath(destination), self.loot_dir).replace(os.sep, "/")

    def _analyse_in_process(self, destination: str, data: bytes) -> AnalysisReport:
        from adscan_internal.services.share_secrets.seam import engine_file_bytes_report  # noqa: PLC0415

        # One analysis at a time in this process: the per-line work holds the GIL,
        # so a second thread would only interleave with it.
        relative = self._relative(destination)
        with self._analysis_lock:
            return engine_file_bytes_report(
                data,
                destination,
                relative,
                rules_profile=self.rules_profile,
                doc=self.doc,
                include_custom_rules=self.include_custom_rules,
                # A large document this review chose to read whole is judged by its
                # path alone: the path rules' size budget is what it was read past.
                size_budget=not self._large_whole(relative, data),
            )

    def _record(self, destination: str, data: bytes, part: AnalysisReport, seconds: float) -> bool:
        """Merge one file's report; whether the file is kept on disk."""
        relative = self._relative(destination)
        with self._lock:
            _merge(self.report, part)
            self.stats.files_reviewed += 1
            self.stats.bytes_reviewed += len(data)
            self.stats.analysis_seconds += seconds
        if len(data) > self.max_stream_bytes and self._reads_whole(relative):
            with self._lock:
                self.stats.documents_read_whole_large += 1
        has_findings = bool(part.candidates)
        local = (not has_findings) and self._needs_local_copy is not None and self._needs_local_copy(relative, data)
        with self._lock:
            if not (has_findings or local) and _is_document(relative):
                self.stats.documents_not_kept += 1
            if has_findings or local:
                self.stats.files_kept += 1
                if has_findings:
                    self.stats.files_kept_for_findings += 1
                else:
                    self.stats.files_kept_for_local_passes += 1
                self.stats.kept_paths.append(destination)
        return has_findings or local

    def _analyse(self, destination: str, data: bytes) -> bool:
        started = time.monotonic()
        part = self._analyse_in_process(destination, data)
        return self._record(destination, data, part, time.monotonic() - started)

    def _large_whole(self, relative: str, data: bytes) -> bool:
        """A document read past the stream limit on purpose: read whole, or the text of a ranged container."""
        if len(data) <= self.max_stream_bytes:
            return False
        return self._reads_whole(relative) or relative.casefold().endswith(ZIP_DOCUMENT_SUFFIXES)

    async def review(self, destination: str, data: bytes) -> bool:
        pool = self.pool
        if self._large_whole(self._relative(destination), data):
            # Read past the path rules' size budget: analysed here, where that is said.
            return await asyncio.to_thread(self._analyse, destination, data)
        if pool is not None and not pool.broken:
            if self.stats.analysis_seconds >= self._pool_start_after_s:
                pool.start()
            if pool.ready:
                started = time.monotonic()
                try:
                    part = await asyncio.wrap_future(pool.submit(data, destination, self._relative(destination)))
                except Exception as exc:  # noqa: BLE001 - a broken worker: this file is analysed in process
                    pool.note_failure(exc)
                    pool_failure_debug(pool)
                else:
                    with self._lock:
                        self.stats.files_analysed_in_workers += 1
                    return self._record(destination, data, part, time.monotonic() - started)
        return await asyncio.to_thread(self._analyse, destination, data)

    def close(self) -> None:
        """Stop the analysis workers (idempotent; ``finish`` calls it)."""
        if self.pool is not None:
            self.pool.close()

    def note_copied(self, destination: str) -> None:
        with self._lock:
            self._copied.append(destination)
            self.stats.files_copied_classic += 1

    # -- after the reads

    def finish(self) -> GroupedFindings:
        """Analyse the files copied the classic way, and return every finding of the phase."""
        from adscan_internal.services.share_secrets.seam import (  # noqa: PLC0415
            engine_file_bytes_report,
            log_engine_report,
        )

        self.close()
        for path in list(self._copied):
            if not os.path.isfile(path):
                continue
            part = engine_file_bytes_report(
                None,
                path,
                self._relative(path),
                rules_profile=self.rules_profile,
                doc=self.doc,
                include_custom_rules=self.include_custom_rules,
            )
            _merge(self.report, part)
        self.stats.memory_peak_bytes = self.memory.peak
        # The reads finish in any order; the findings keep the order of a walk.
        self.report.candidates.sort(key=lambda cand: (cand.path, cand.line_num))
        log_engine_report("share stream", self.report)
        return self.report.grouped()

    def files_reviewed_total(self) -> int:
        """Files the phase reviewed: in memory plus copied the classic way."""
        return self.stats.files_reviewed + self.stats.files_copied_classic


def _merge(into: AnalysisReport, part: AnalysisReport) -> None:
    into.candidates.extend(part.candidates)
    into.files_seen += part.files_seen
    into.files_read += part.files_read
    into.files_skipped_by_path_rules += part.files_skipped_by_path_rules
    into.files_left_to_artefact_review += part.files_left_to_artefact_review
    into.files_binary += part.files_binary
    into.documents_read += part.documents_read
    into.lines_read += part.lines_read
    into.lines_selected += part.lines_selected
    into.gaps.extend(part.gaps)
    into.exclusions.update({k: into.exclusions.get(k, 0) + v for k, v in part.exclusions.items()})


def _whole_document_formats() -> frozenset[str]:
    """The formats the installed decoders read (``pdf``, ``doc``...); empty without them."""
    from adscan_internal.services.share_secrets.documents import document_formats  # noqa: PLC0415

    return frozenset(str(name).casefold() for name in document_formats())


def _norm_rel(relpath: str) -> str:
    return str(relpath or "").replace("\\", "/").strip("/").casefold()


def _is_document(relative: str) -> bool:
    from adscan_internal.services.office_artifact_service import DOCUMENT_SUFFIXES  # noqa: PLC0415

    return os.path.splitext(relative)[1].casefold() in DOCUMENT_SUFFIXES


#: Set to ``1`` to copy every candidate file first (the review before 15.2.0).
ENV_COPY_FIRST = "ADSCAN_SHARE_REVIEW_COPY_FIRST"


def copy_first_requested() -> bool:
    """Whether the operator asked for every file to be copied before it is reviewed."""
    return os.environ.get(ENV_COPY_FIRST, "").strip() == "1"


def credential_phase_review(
    phase: str,
    loot_dir: str,
    *,
    analysis_workers: int | None = None,
) -> ShareStreamReview:
    """The in-memory review of one credential phase, whatever the transport.

    The rules profile and the document decoders follow the phase, and the files
    the disk passes of the phase still read are kept (:func:`phase_needs_local_copy`).
    """
    from adscan_internal.services.secret_review_service import (  # noqa: PLC0415
        SECRET_REVIEW_PROFILE_FILESYSTEM_DOC,
        SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT,
    )
    from adscan_internal.services.smb_sensitive_file_policy import (  # noqa: PLC0415
        SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS,
    )

    document_phase = phase == SMB_SENSITIVE_SCAN_PHASE_DOCUMENT_CREDENTIALS
    return ShareStreamReview(
        loot_dir=loot_dir,
        rules_profile=(
            SECRET_REVIEW_PROFILE_FILESYSTEM_DOC if document_phase else SECRET_REVIEW_PROFILE_FILESYSTEM_TEXT
        ),
        doc=document_phase,
        include_custom_rules=True,
        needs_local_copy=phase_needs_local_copy(phase),
        analysis_workers=analysis_workers,
    )


def phase_needs_local_copy(phase: str) -> Callable[[str, bytes], bool]:
    """The disk passes of a credential phase: which in-memory files they still need on disk.

    The filename-aware secret pass (a STRONG name), the structured-file pass, and
    the document readability check (a protected or damaged document is evidence:
    its hash goes to the cracking job and the gap is declared).
    """
    from adscan_internal.services.office_artifact_service import classify_document_bytes  # noqa: PLC0415
    from adscan_internal.services.secret_intelligence_service import SecretIntelligenceService  # noqa: PLC0415
    from adscan_internal.services.spidering_service import SpideringService  # noqa: PLC0415

    secret_intelligence = SecretIntelligenceService()

    def _needs(relative: str, data: bytes) -> bool:
        name = relative.rsplit("/", 1)[-1]
        if secret_intelligence.claims_file_name(name):
            return True
        if SpideringService.needs_local_copy(phase, relative, data):
            return True
        if _is_document(relative):
            suffix = os.path.splitext(relative)[1]
            return classify_document_bytes(data, suffix=suffix) is not None
        return False

    return _needs


__all__ = [
    "ENV_COPY_FIRST",
    "copy_first_requested",
    "credential_phase_review",
    "DEFAULT_MAX_STREAM_BYTES",
    "DEFAULT_MEMORY_BYTES",
    "DEFAULT_REMOTE_DOCUMENT_MAX_BYTES",
    "DEFAULT_WHOLE_DOCUMENT_MAX_BYTES",
    "ENV_WHOLE_DOCUMENT_MAX_MB",
    "ODF_SUFFIXES",
    "ZIP_DOCUMENT_SUFFIXES",
    "ENV_REMOTE_DOCUMENT_MAX_MB",
    "OOXML_SUFFIXES",
    "ENV_MAX_STREAM_MB",
    "ENV_MEMORY_MB",
    "MemoryGate",
    "ShareStreamReview",
    "StreamReviewStats",
    "phase_needs_local_copy",
]
