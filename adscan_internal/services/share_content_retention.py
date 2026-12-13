"""The share review's disk use, bounded and declared when short.

The review of file contents on network shares copies each candidate file to the
workspace (``.../loot/<host>/<share>/<path>``) and reads it there: CredSweeper,
the structured-file analyzers, the AI review and the artifact processors all
work on local files. It used to keep every copy for good, for every artifact
class and both layouts (the per-run ``deterministic`` folder and the phase
``cache``), so a workspace grew with what the client's file servers hold: one
engagement kept 7.7 GB in 18,356 files, and two reviews of the same domain each
kept a full copy. That is the class of CLAUDE.md "Memory must not scale with
what the client controls", applied to disk. Three things bound it here.

* **What is kept is decided by TYPE AND SIZE, and the copies EXPIRE**
  (:func:`retain_reviewed_content`, the one seam a reviewed phase ends through
  once its results are reported). The scan policy decides both halves
  (``downloaded_files`` and ``downloaded_file_expiry``, resolved by
  :func:`retention_plan_for_shell`): anything a person can open or grep is kept
  at any size, so is any file up to
  :data:`~adscan_core.downloaded_file_retention.SMALL_BINARY_MAX_BYTES`, and a
  larger binary is kept only when it yielded evidence. Evidence (a finding, a
  recovered secret, a processed artifact) and the files flagged for a manual
  look are kept whatever their type or size, the latter up to
  :data:`MAX_RETAINED_REVIEW_BYTES_PER_PHASE`. The kept tree is then recorded in
  the workspace's retention ledger and removed once the policy's days have
  passed (:mod:`adscan_core.downloaded_file_retention`). The reason is the
  operator's own workflow: the credential scanner is not reliable enough that
  "no finding" means "no credential", so a pentester greps the downloaded files
  by hand, and deleting everything it did not flag removes that. The
  ``manifests/`` beside each ``loot/`` record what was examined either way, so
  the audit trail never depends on the bodies.
* **A bound on the copies one phase may hold at a time**
  (:class:`ShareContentBudget`): the smaller of
  :data:`DEFAULT_MAX_DOWNLOAD_BYTES_PER_PHASE` and a fraction of the free space
  where the workspace lives. The parallel downloads share it, each one is
  handed a slice (``rclone --max-transfer`` in ``cautious`` mode, which never
  starts a file that would cross it), and what a download did not use goes
  back to the pool. Pruning after each phase is what keeps the next phase
  within the same bound.
* **A share read only in part is a declared gap** through the one
  resource-coverage SSOT (:mod:`adscan_core.reporting.resource_coverage`, stage
  ``share_content_review``), as is a file flagged for a manual look that the cap
  left out. The state of each phase's last review is kept in the workspace
  (``share_content_review_state.json``), so a later review that reads every
  share whole clears that phase's gap and no other phase's. **An expired copy is
  NOT a gap**: the file was read and reported, only the copy is gone, so expiry
  never touches the coverage statement.

Which strings count as a reference is decided structurally
(:func:`collect_referenced_files`): any value in the results of a phase that
resolves to an existing file under its loot folder. A new analyzer whose result
names its source file keeps that file without any change here; the safe
direction of an error is keeping a file, never deleting evidence.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from adscan_core import telemetry
from adscan_core.downloaded_file_retention import (
    RetentionPlan,
    SweepResult,
    record_retained_tree,
    retention_expiry_date,
    sweep_expired_downloads,
)
from adscan_core.reporting.resource_coverage import (
    REASON_DISK_LIMIT,
    STAGE_MSSQL_CONTENT_REVIEW,
    STAGE_SHARE_CONTENT_REVIEW,
    STAGE_WINRM_CONTENT_REVIEW,
    build_resource_coverage,
)
from adscan_core.rich_output import (
    mark_sensitive,
    print_exception,
    print_info,
    print_info_debug,
    print_warning,
)

#: Bytes of copied share content one phase may hold before it is reviewed and
#: pruned. Peak disk for the whole review is this plus the evidence kept.
DEFAULT_MAX_DOWNLOAD_BYTES_PER_PHASE = 4 * 1024**3

#: Share of the free space where the workspace lives that one phase may fill,
#: so a nearly full disk ends the copying long before the machine runs out.
FREE_SPACE_FRACTION = 0.5

#: Bytes of files flagged for a manual look one phase may keep. Evidence (a
#: finding, a recovered secret, a processed artifact) is never capped.
MAX_RETAINED_REVIEW_BYTES_PER_PHASE = 512 * 1024**2

#: rclone's exit code when ``--max-transfer`` stopped the copy.
RCLONE_MAX_TRANSFER_EXIT_CODE = 8

#: What the stage and the coverage statement count.
SHARE_CONTENT_UNIT = "shares"

#: The record of how each phase's last review ended, in the domain's SMB folder.
CONTENT_STATE_FILENAME = "share_content_review_state.json"

#: Artifact outcomes that are evidence: the file yielded something.
EVIDENCE_ARTIFACT_STATUSES: frozenset[str] = frozenset({"processed"})

#: Artifact outcomes the operator has to open: ADscan did not read the file to
#: the end (unsupported type, a processor that failed, a file left unprocessed).
REVIEW_ARTIFACT_STATUSES: frozenset[str] = frozenset(
    {"manual_review", "failed", "skipped"}
)

#: How deep the reference walk follows nested results.
_MAX_WALK_DEPTH = 12

_LINE_SUFFIX = re.compile(r":\d+$")


# --- What review this is: the shares on a file server, or the files on one host -----


@dataclass(frozen=True)
class ContentReviewKind:
    """One review of file contents, so a host review reuses the share machinery.

    The share review reads MANY shares in one pass; the host reviews (over
    Windows Remote Management, or on a database server) read ONE host per pass
    and run many passes over a scan. Both bound their copies the same way and
    declare the same kind of gap; only the stage they record under, the noun the
    client reads and the state file they keep differ. This value object carries
    those differences so :func:`record_share_content_outcome` and
    :func:`share_content_statement` stay one implementation.
    """

    #: The ``resource_coverage`` stage the gap is recorded under.
    stage: str
    #: Plural unit the stage counts in (``"shares"``, ``"hosts"``).
    unit: str
    #: Singular long form for "covered 1 of 1 {noun}" (``"network share"``).
    noun: str
    #: Plural long form for "covered 3 of 40 {noun_plural}" (``"network shares"``).
    noun_plural: str
    #: Short singular for "that {where_noun}" / "those {where_noun}s"
    #: (``"share"`` → "that share" / "those shares").
    where_noun: str
    #: Where the review happened, for the files-not-kept lead (``"network shares"``).
    location: str
    #: The per-review state file kept beside the domain, so two reviews never
    #: overwrite each other's record of which units were read whole.
    state_filename: str


#: The review of file contents on network shares (the reference implementation).
SHARE_CONTENT_REVIEW_KIND = ContentReviewKind(
    stage=STAGE_SHARE_CONTENT_REVIEW,
    unit="shares",
    noun="network share",
    noun_plural="network shares",
    where_noun="share",
    location="network shares",
    state_filename="share_content_review_state.json",
)

#: The review of file contents on a host reached over Windows Remote Management.
WINRM_CONTENT_REVIEW_KIND = ContentReviewKind(
    stage=STAGE_WINRM_CONTENT_REVIEW,
    unit="hosts",
    noun="host",
    noun_plural="hosts",
    where_noun="host",
    location="hosts over Windows Remote Management",
    state_filename="winrm_content_review_state.json",
)

#: The review of file contents on a database server.
MSSQL_CONTENT_REVIEW_KIND = ContentReviewKind(
    stage=STAGE_MSSQL_CONTENT_REVIEW,
    unit="database servers",
    noun="database server",
    noun_plural="database servers",
    where_noun="database server",
    location="database servers",
    state_filename="mssql_content_review_state.json",
)

#: Which review a transport label (the ``source_share`` of a Windows phase) is.
_TRANSPORT_CONTENT_REVIEW_KINDS: dict[str, ContentReviewKind] = {
    "winrm": WINRM_CONTENT_REVIEW_KIND,
    "mssql": MSSQL_CONTENT_REVIEW_KIND,
    "smb": SHARE_CONTENT_REVIEW_KIND,
}


def content_review_kind_for_transport(source_share: Any) -> ContentReviewKind:
    """The content-review kind for a Windows phase's transport label.

    An unknown label falls back to the share kind (the safe generic), never
    raises: a review that mislabels its gap is better than a review that fails.
    """
    return _TRANSPORT_CONTENT_REVIEW_KINDS.get(
        str(source_share or "").strip().lower(), SHARE_CONTENT_REVIEW_KIND
    )


# --- The download budget ------------------------------------------------------------


def _existing_ancestor(path: str) -> str:
    current = os.path.abspath(path or ".")
    while not os.path.exists(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return current


def resolve_download_budget_bytes(directory: str, *, ceiling: int | None = None) -> int:
    """The bytes one phase may copy into ``directory`` before it is pruned.

    Args:
        directory: Where the phase copies its files (it may not exist yet).
        ceiling: The fixed bound, default :data:`DEFAULT_MAX_DOWNLOAD_BYTES_PER_PHASE`.

    Returns:
        The smaller of the ceiling and :data:`FREE_SPACE_FRACTION` of the free
        space on that filesystem; the ceiling alone when free space is unknown.
    """
    limit = DEFAULT_MAX_DOWNLOAD_BYTES_PER_PHASE if ceiling is None else int(ceiling)
    try:
        free = int(shutil.disk_usage(_existing_ancestor(directory)).free)
    except OSError:
        return max(0, limit)
    return max(0, min(limit, int(free * FREE_SPACE_FRACTION)))


class ShareContentBudget:
    """The bytes a phase may copy, shared by its parallel downloads.

    Each download asks for a slice before it starts (:meth:`reserve`): the bytes
    not yet handed out, split over the download slots still free, so the slices
    in flight never add up to more than the budget. When it ends it settles
    (:meth:`settle`) and what it did not use goes back for the next one.
    Thread-safe: the share downloads run in a thread pool.
    """

    def __init__(self, total: int, *, workers: int = 1) -> None:
        self.total = max(0, int(total))
        self._workers = max(1, int(workers))
        self._unreserved = self.total
        self._in_flight = 0
        self._spent = 0
        self._lock = threading.Lock()

    def reserve(self) -> int:
        """Hand out the next download's slice in bytes; ``0`` means do not start."""
        with self._lock:
            slots = max(1, self._workers - self._in_flight)
            grant = self._unreserved // slots
            if grant <= 0:
                return 0
            self._unreserved -= grant
            self._in_flight += 1
            return grant

    def settle(self, granted: int, *, used: int) -> None:
        """Record what a download wrote and return the rest of its slice."""
        granted = max(0, int(granted))
        used = max(0, int(used))
        with self._lock:
            if granted > 0:
                self._in_flight = max(0, self._in_flight - 1)
            self._spent += used
            self._unreserved += max(0, granted - used)

    @property
    def spent(self) -> int:
        """Bytes the settled downloads wrote."""
        with self._lock:
            return self._spent

    @property
    def exhausted(self) -> bool:
        """Whether nothing is left to hand out."""
        with self._lock:
            return self._unreserved <= 0


def rclone_disk_bound_args(granted: int) -> list[str]:
    """The rclone flags that keep one copy within ``granted`` bytes.

    ``cautious`` never starts a file that would cross the bound. A zero grant is
    refused: rclone reads ``--max-transfer 0`` as "no limit".
    """
    granted = int(granted)
    if granted <= 0:
        raise ValueError("a download needs a positive byte grant")
    return ["--max-transfer", f"{granted}B", "--cutoff-mode", "cautious"]


def download_reached_budget(return_code: Any, *, used: int, granted: int) -> bool:
    """Whether a copy stopped at its slice, leaving files of its share unread."""
    try:
        code = int(return_code)
    except (TypeError, ValueError):
        code = None
    if code == RCLONE_MAX_TRANSFER_EXIT_CODE:
        return True
    return int(granted) > 0 and int(used) >= int(granted)


def partition_within_byte_budget(
    entries: Any,
    *,
    budget_bytes: int,
    size_of: Any,
) -> tuple[list[Any], list[Any], int]:
    """Split a host review's candidate files into what fits the budget and the rest.

    The host fetches (Windows Remote Management, database server) copy a known
    list of files, each carrying its remote size, so the budget is applied BEFORE
    the copy by keeping a prefix whose cumulative size fits: nothing is fetched
    only to be deleted. This is the host twin of ``rclone --max-transfer`` in
    cautious mode for the share copy.

    Args:
        entries: The candidate files, in the order they would be fetched.
        budget_bytes: The bytes this phase may copy (see
            :func:`resolve_download_budget_bytes`).
        size_of: Maps an entry to its size in bytes.

    Returns:
        ``(kept, deferred, kept_bytes)``. The FIRST entry is always kept so the
        phase makes progress even when one file alone exceeds the budget; every
        later entry is kept only while the running total stays within it. A
        non-empty ``deferred`` means the host was read only in part.
    """
    limit = max(0, int(budget_bytes))
    kept: list[Any] = []
    deferred: list[Any] = []
    used = 0
    for entry in entries or ():
        try:
            size = max(0, int(size_of(entry)))
        except (TypeError, ValueError):
            size = 0
        if not kept or used + size <= limit:
            kept.append(entry)
            used += size
        else:
            deferred.append(entry)
    return kept, deferred, used


def budget_phase_entries(loot_dir: str, entries: Any) -> tuple[list[Any], int, int]:
    """Bound a host phase's fetch to the disk budget before it copies anything.

    Resolves the phase's byte budget for ``loot_dir`` and keeps the prefix of
    ``entries`` (each a mapped file carrying ``.length``) whose cumulative size
    fits it; the rest are deferred, so the host is read only in part.

    Returns:
        ``(kept_entries, deferred_count, budget_bytes)``.
    """
    budget = resolve_download_budget_bytes(loot_dir)
    kept, deferred, _ = partition_within_byte_budget(
        entries,
        budget_bytes=budget,
        size_of=lambda entry: int(getattr(entry, "length", 0) or 0),
    )
    return kept, len(deferred), budget


def bytes_under(root: str) -> int:
    """Bytes held by the regular files under ``root`` (``0`` when absent)."""
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, filename)).st_size
            except OSError:
                continue
    return total


# --- What a phase's results reference -----------------------------------------------


def _iter_strings(value: Any, depth: int, seen: set[int]) -> Iterator[str]:
    if isinstance(value, str):
        yield value
        return
    if isinstance(value, os.PathLike):
        yield os.fspath(value)
        return
    if value is None or isinstance(value, (bytes, bytearray, int, float, bool)):
        return
    if depth > _MAX_WALK_DEPTH:
        return
    marker = id(value)
    if marker in seen:
        return
    seen.add(marker)
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _iter_strings(key, depth + 1, seen)
            yield from _iter_strings(item, depth + 1, seen)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _iter_strings(item, depth + 1, seen)
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            yield from _iter_strings(getattr(value, field.name, None), depth + 1, seen)
    elif hasattr(value, "__dict__") and not isinstance(value, type):
        yield from _iter_strings(vars(value), depth + 1, seen)


def _candidate_paths(text: str, loot_root: str) -> Iterator[str]:
    raw = str(text or "").strip()
    # A NUL byte never names a real file on any OS. A finding value extracted
    # from binary content — a zip read as text yields ``PK\x03\x04\x14\x00...`` —
    # carries NULs; without this guard the os.path.realpath below raises
    # ``ValueError: embedded null character in path`` and the whole
    # retention-pruning pass aborts, leaving loot copies un-pruned.
    if not raw or len(raw) > 4096 or "\n" in raw or "\x00" in raw:
        return
    forms = {raw, raw.split("!/", 1)[0], _LINE_SUFFIX.sub("", raw)}
    for form in forms:
        if not form:
            continue
        yield form if os.path.isabs(form) else os.path.join(loot_root, form)


def collect_referenced_files(loot_dir: str, sources: Iterable[Any]) -> set[str]:
    """Every existing file under ``loot_dir`` that a value in ``sources`` names.

    A value may be a nested result of any shape (dicts, lists, tuples, dataclasses,
    plain objects). A string counts when it resolves to a file inside the loot
    folder, also with a trailing ``:<line>`` or an archive member suffix
    (``archive.zip!/member``), relative or absolute.

    Returns:
        The real paths of the referenced files.
    """
    root = os.path.realpath(loot_dir)
    prefix = root.rstrip(os.sep) + os.sep
    referenced: set[str] = set()
    seen: set[int] = set()
    for source in sources:
        for text in _iter_strings(source, 0, seen):
            for candidate in _candidate_paths(text, root):
                real = os.path.realpath(candidate)
                if real.startswith(prefix) and os.path.isfile(real):
                    referenced.add(real)
    return referenced


def split_artifact_records(records: Iterable[Any]) -> tuple[list[str], list[str]]:
    """Split artifact outcomes into evidence paths and manual-look paths.

    A processed artifact is evidence. One flagged for a manual look, one whose
    processor failed and one left unprocessed are files the operator opens.
    Everything else (``processed_no_findings``) yields nothing to keep.
    """
    evidence: list[str] = []
    review: list[str] = []
    for record in records or ():
        if record is None:
            continue
        path = str(getattr(record, "path", "") or "").strip()
        if not path:
            continue
        status = str(getattr(record, "status", "") or "").strip().lower()
        if status in EVIDENCE_ARTIFACT_STATUSES:
            evidence.append(path)
        elif status in REVIEW_ARTIFACT_STATUSES or bool(getattr(record, "manual_review", False)):
            review.append(path)
    return evidence, review


# --- Pruning ------------------------------------------------------------------------


@dataclass(frozen=True)
class RetentionResult:
    """What one phase kept and removed from its loot folder."""

    kept_evidence_files: int = 0
    kept_review_files: int = 0
    #: Copies no result named, kept because a person can open or grep them.
    kept_readable_files: int = 0
    review_not_kept: int = 0
    removed_files: int = 0
    removed_bytes: int = 0
    kept_bytes: int = 0
    #: The ``YYYY-MM-DD`` the kept copies expire (``""`` when they are kept).
    expiry_date: str = ""
    #: Whether the plan kept the copies a result named at all (false only when
    #: the policy keeps nothing), so the operator line names the real cause.
    keeps_named_copy: bool = True

    @property
    def kept_files(self) -> int:
        """Every copy this phase kept."""
        return self.kept_evidence_files + self.kept_review_files + self.kept_readable_files


def _size(path: str) -> int:
    try:
        return os.lstat(path).st_size
    except OSError:
        return 0


def retain_share_evidence(
    loot_dir: str,
    *,
    evidence_sources: Iterable[Any],
    review_sources: Iterable[Any] = (),
    plan: RetentionPlan | None = None,
    review_cap_bytes: int = MAX_RETAINED_REVIEW_BYTES_PER_PHASE,
    preserve_dirs: Iterable[str] = (),
    removed_manifest: str | None = None,
) -> RetentionResult:
    """Prune a reviewed phase's copies down to what ``plan`` keeps.

    Run once the phase's results are reported, since the analyzers and the
    renderers read the copies. Never touches anything outside ``loot_dir``, keeps
    the folder itself (the phase cache checks that it exists) and removes the
    folders it empties.

    Args:
        loot_dir: The phase's loot folder (copies of share files, never a mount).
        evidence_sources: Results whose referenced files are always kept.
        review_sources: Results whose referenced files the operator has to open,
            kept up to ``review_cap_bytes`` in path order.
        plan: What the scan policy keeps (:func:`retention_plan_for_shell`).
            Default: keep what a person can open or grep, the value a run with no
            policy at all uses, because the safe direction of an error here is
            keeping a file.
        review_cap_bytes: The bound on the files kept for a manual look.
        preserve_dirs: Names of folders directly under ``loot_dir`` that hold
            tool output rather than copies (left untouched).
        removed_manifest: A file (outside ``loot_dir``) that receives, one per
            line, the loot-relative path of every copy deleted: what was
            examined and yielded nothing stays on record without its body.

    Returns:
        The counts of what was kept and removed. Never raises on a file it
        cannot remove (that file is counted as kept).
    """
    if not loot_dir or not os.path.isdir(loot_dir):
        return RetentionResult()
    retention = plan if isinstance(plan, RetentionPlan) else RetentionPlan()
    root = os.path.realpath(loot_dir)
    evidence = collect_referenced_files(root, evidence_sources)
    review_candidates = sorted(collect_referenced_files(root, review_sources) - evidence)
    review: set[str] = set()
    review_bytes = 0
    review_not_kept = 0
    # A plan that keeps nothing keeps nothing: not even a copy a finding names,
    # because the client holds the originals and the finding itself is what the
    # assessment carries forward. A file ADscan could not read to the end is
    # still counted as not kept, so the coverage gap stays honest: nobody can
    # open it by hand afterwards.
    if not retention.keeps_named_copy:
        evidence = set()
        review_not_kept = len(review_candidates)
        review_candidates = []
    for path in review_candidates:
        size = _size(path)
        if review_bytes + size <= max(0, int(review_cap_bytes)):
            review.add(path)
            review_bytes += size
        else:
            review_not_kept += 1
    keep = evidence | review
    preserved = {str(name).strip().strip("/\\") for name in preserve_dirs if str(name).strip()}

    removed_files = 0
    removed_bytes = 0
    kept_bytes = 0
    kept_readable = 0
    record = None
    if removed_manifest:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(removed_manifest)), exist_ok=True)
            record = open(removed_manifest, "w", encoding="utf-8")  # noqa: SIM115
        except OSError:
            record = None
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            if os.path.realpath(dirpath) == root and preserved:
                dirnames[:] = [name for name in dirnames if name not in preserved]
            for filename in sorted(filenames):
                path = os.path.join(dirpath, filename)
                real = os.path.realpath(path)
                size = _size(path)
                if real in keep:
                    kept_bytes += size
                    continue
                if retention.keeps_reviewed_copy(path, size):
                    kept_bytes += size
                    kept_readable += 1
                    continue
                try:
                    os.remove(path)
                except OSError:
                    kept_bytes += size
                    continue
                removed_files += 1
                removed_bytes += size
                if record is not None:
                    record.write(os.path.relpath(path, root).replace(os.sep, "/") + "\n")
    finally:
        if record is not None:
            record.close()
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        real = os.path.realpath(dirpath)
        if real == root:
            continue
        relative_head = os.path.relpath(real, root).split(os.sep, 1)[0]
        if relative_head in preserved:
            continue
        try:
            os.rmdir(dirpath)
        except OSError:
            continue
    return RetentionResult(
        kept_evidence_files=len(evidence),
        kept_review_files=len(review),
        kept_readable_files=kept_readable,
        review_not_kept=review_not_kept,
        removed_files=removed_files,
        removed_bytes=removed_bytes,
        kept_bytes=kept_bytes,
        keeps_named_copy=retention.keeps_named_copy,
    )


def _human_bytes(count: int) -> str:
    value = float(max(0, int(count)))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def announce_retention(result: RetentionResult, *, phase_label: str, loot_rel: str) -> None:
    """Tell the operator what the phase kept on disk, what it removed and when the rest goes."""
    if not (result.removed_files or result.kept_files):
        return
    reasons: list[tuple[int, str]] = [
        (result.kept_evidence_files, "that yielded evidence"),
        (result.kept_review_files, "flagged for a manual look"),
        (result.kept_readable_files, "you can open or search"),
    ]
    counted = [(count, reason) for count, reason in reasons if count]
    if len(counted) == 1:
        kept = (
            f"{result.kept_files:,} {'copy' if result.kept_files == 1 else 'copies'} "
            f"{counted[0][1]}"
        )
    else:
        detail = ", ".join(f"{count:,} {reason}" for count, reason in counted)
        kept = f"{result.kept_files:,} copies" + (f" ({detail})" if detail else "")
    removed = (
        f"removed the other {result.removed_files:,} reviewed "
        f"{'copy' if result.removed_files == 1 else 'copies'} "
        f"({_human_bytes(result.removed_bytes)})"
        if result.removed_files
        else "removed nothing"
    )
    expiry = (
        f" The copies kept expire on {result.expiry_date}." if result.expiry_date else ""
    )
    print_info(
        f"Share review ({mark_sensitive(phase_label, 'text')}): kept {kept} under "
        f"{mark_sensitive(loot_rel, 'path')}; {removed}.{expiry}"
    )
    if result.review_not_kept:
        cause = (
            "the scan policy keeps no copy of the reviewed files"
            if not result.keeps_named_copy
            else "the copies kept for a manual look reached "
            f"{_human_bytes(MAX_RETAINED_REVIEW_BYTES_PER_PHASE)}"
        )
        print_warning(
            f"{result.review_not_kept:,} file(s) flagged for a manual look were not kept: "
            f"{cause}. Their share paths are in the phase's manifests, and the report "
            "states this as a coverage gap."
        )


def announce_budget_reached(*, phase_label: str, partial: int, budget_bytes: int) -> None:
    """Tell the operator, with the real cause, that shares were read in part."""
    if partial <= 0:
        return
    print_warning(
        f"Share review ({mark_sensitive(phase_label, 'text')}): {partial:,} "
        f"{'share was' if partial == 1 else 'shares were'} read only in part because the "
        f"copies this phase may hold at once reached {_human_bytes(budget_bytes)} "
        "(the smaller of a fixed bound and half the free disk space). The report "
        "states this as a coverage gap."
    )


# --- The one seam: prune, record for expiry, tell the operator -----------------------


#: The per-run choice, in the order it beats the policy. Mirrors the
#: auto-reversion resolver (``services.durable_change_policy``): the operator's
#: explicit choice for THIS run wins over the saved policy, and the environment
#: is how the launcher forwards it into the container.
DOWNLOADED_FILES_ENV = "ADSCAN_DOWNLOADED_FILES"
DOWNLOADED_FILE_EXPIRY_ENV = "ADSCAN_DOWNLOADED_FILE_EXPIRY_DAYS"

#: Where a per-run choice is held on the session (``adscan ci --downloaded-files``,
#: the REPL ``set downloaded_files``), ``None`` meaning "follow the policy".
SHELL_KEEP_ATTR = "downloaded_files"
SHELL_EXPIRY_ATTR = "downloaded_file_expiry_days"


def _per_run_keep(shell: Any, environ: Mapping[str, str] | None = None) -> str:
    """The keep mode chosen for THIS run (``""`` = follow the policy)."""
    from adscan_core.downloaded_file_retention import KEEP_MODES  # noqa: PLC0415

    for raw in (
        getattr(shell, SHELL_KEEP_ATTR, None),
        (os.environ if environ is None else environ).get(DOWNLOADED_FILES_ENV),
    ):
        token = str(raw or "").strip().lower()
        if token in KEEP_MODES:
            return token
    return ""


def _per_run_expiry(shell: Any, environ: Mapping[str, str] | None = None) -> int | None:
    """The expiry in days chosen for THIS run (``None`` = follow the policy)."""
    from adscan_core.scan_policy.settings import (  # noqa: PLC0415
        DOWNLOADED_FILE_EXPIRY,
        SETTINGS_BY_KEY,
    )

    number = SETTINGS_BY_KEY[DOWNLOADED_FILE_EXPIRY].number
    for raw in (
        getattr(shell, SHELL_EXPIRY_ATTR, None),
        (os.environ if environ is None else environ).get(DOWNLOADED_FILE_EXPIRY_ENV),
    ):
        if raw is None or str(raw).strip() == "":
            continue
        days = number.parse(raw) if number is not None else None
        if days is not None:
            return days
    return None


def retention_plan_for_shell(
    shell: Any, *, environ: Mapping[str, str] | None = None
) -> RetentionPlan:
    """What this run keeps of the copied files, and for how long.

    Precedence, the same shape as the auto-reversion resolver: the operator's
    choice for this run (``adscan ci --downloaded-files`` /
    ``--downloaded-files-expiry``, the REPL ``set downloaded_files`` /
    ``set downloaded_file_expiry``, then the ``ADSCAN_*`` environment the
    launcher forwards), then the scan policy's ``downloaded_files`` and
    ``downloaded_file_expiry`` settings. Never raises: a session with no policy
    at all keeps what a person can open or grep and expires nothing, the safe
    direction.
    """
    keep = ""
    days: int | None = None
    try:
        keep = _per_run_keep(shell, environ)
        days = _per_run_expiry(shell, environ)
    except Exception as exc:  # noqa: BLE001 - a bad override reads as absent
        print_info_debug(f"Downloaded-file retention override unreadable: {exc}")
    try:
        from adscan_core.scan_policy.settings import (  # noqa: PLC0415
            downloaded_file_retention,
        )

        plan = downloaded_file_retention(shell)
        if not isinstance(plan, RetentionPlan):
            plan = RetentionPlan()
    except Exception as exc:  # noqa: BLE001 - never break a finished review
        print_info_debug(f"Downloaded-file retention plan unavailable: {exc}")
        plan = RetentionPlan()
    return RetentionPlan(
        keep=keep or plan.keep,
        expire_after_days=plan.expire_after_days if days is None else days,
    )


def discard_analysed_copy(path: Any, *, loot_dir: Any, plan: RetentionPlan) -> int:
    """Delete one copy the moment its own analysis ends, when the plan keeps none.

    The formats a stream cannot analyse (Office, PDF, archives) have to exist on
    disk while they are read, so a policy that keeps nothing drops each one as
    its own analysis finishes rather than waiting for the end of the phase: the
    shortest window a client's document can sit on the assessing machine. A
    whole-tree analyser (the credential scanner takes a directory) cannot do
    this and is pruned at the end of its phase instead, so nothing survives the
    scan either way.

    Refuses any path outside ``loot_dir`` and never raises.

    Returns:
        The bytes removed (``0`` when nothing was).
    """
    if not isinstance(plan, RetentionPlan) or not plan.discards_immediately:
        return 0
    try:
        root = os.path.realpath(str(loot_dir or ""))
        target = os.path.realpath(str(path or ""))
        if not root or not target.startswith(root.rstrip(os.sep) + os.sep):
            return 0
        if not os.path.isfile(target):
            return 0
        size = os.lstat(target).st_size
        os.remove(target)
    except OSError:
        return 0
    return int(size)


def _workspace_root(shell: Any) -> str:
    """The workspace the review is writing into (the execution one during a scan)."""
    try:
        root = shell._get_workspace_cwd()
    except Exception:  # noqa: BLE001
        return ""
    return str(root or "")


def retain_reviewed_content(
    shell: Any,
    *,
    domain: str,
    loot_dir: str,
    phase_label: str,
    evidence_sources: Iterable[Any],
    review_sources: Iterable[Any] = (),
    preserve_dirs: Iterable[str] = (),
    plan: RetentionPlan | None = None,
) -> RetentionResult:
    """Prune a reviewed phase's copies, record them for expiry and say so.

    The ONE seam every file review ends through once its results are reported
    (the share review in both layouts and for every artifact class, the
    null-session spider, the WinRM and database-server phases, the
    AI-prioritised pass). It resolves the scan policy's retention plan, prunes
    the loot folder to what the plan keeps, records what survived in the
    workspace's retention ledger so a later sweep can expire it, and tells the
    operator what is on disk and when the rest goes.

    The declared coverage gap is a SEPARATE mechanism
    (:func:`record_share_content_outcome`): a copy that expires was still read
    and reported, so expiry is never a gap.

    Args:
        shell: The session, for the policy and the workspace root.
        domain: The domain the review belongs to (for the operator line).
        loot_dir: The phase's loot folder.
        phase_label: What the operator knows the phase as.
        evidence_sources: Results whose referenced files are always kept.
        review_sources: Results whose referenced files need a manual look.
        preserve_dirs: Folders under ``loot_dir`` holding tool output, not copies.
        plan: Overrides the policy's plan (tests and a caller that already
            resolved it).

    Returns:
        What was kept and removed, with the expiry date of what stays.
    """
    retention = plan if isinstance(plan, RetentionPlan) else retention_plan_for_shell(shell)
    loot_root = os.path.normpath(loot_dir or "")
    result = retain_share_evidence(
        loot_dir,
        evidence_sources=evidence_sources,
        review_sources=review_sources,
        plan=retention,
        preserve_dirs=preserve_dirs,
        # Beside the loot folder: the files examined that yielded nothing stay
        # on record for the audit trail, without their bodies.
        removed_manifest=os.path.join(
            os.path.dirname(loot_root),
            f"{os.path.basename(loot_root)}_reviewed_without_evidence.txt",
        )
        if loot_root
        else None,
    )
    workspace = _workspace_root(shell)
    expiry_date = ""
    if workspace and result.kept_files:
        entry = record_retained_tree(
            workspace,
            loot_dir=loot_dir,
            plan=retention,
            preserve_dirs=preserve_dirs,
        )
        if entry is not None:
            expiry_date = entry.expiry_date
        else:
            expiry_date = retention_expiry_date(
                kept_at=time.time(), expire_after_days=retention.days
            )
    result = dataclasses.replace(result, expiry_date=expiry_date)
    loot_rel = loot_dir
    if workspace:
        try:
            loot_rel = os.path.relpath(loot_dir, workspace)
        except ValueError:
            loot_rel = loot_dir
    announce_retention(result, phase_label=phase_label, loot_rel=loot_rel)
    print_info_debug(
        f"Downloaded-file retention applied: domain={domain} phase={phase_label} "
        f"keep={retention.mode} expire_after_days={retention.days}"
    )
    return result


def sweep_workspace_downloads(
    shell: Any, *, trigger: str, workspace_dir: str | None = None
) -> SweepResult:
    """Remove the copies whose retention has run out, at a moment already paid for.

    Called when a workspace is opened, when a scan starts and after
    ``workspace purge-secrets``: never from a timer, and never on its own
    thread. Only the trees a review seam recorded are touched, so findings,
    reports, deliverables, the engagement ledger, ``runs/`` and the graph store
    are never entered. Never raises.
    """
    root = workspace_dir or _workspace_root(shell)
    if not root or not os.path.isdir(root):
        return SweepResult()
    try:
        result = sweep_expired_downloads(root)
    except Exception as exc:  # noqa: BLE001 - a sweep never breaks the command
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return SweepResult()
    if result.removed_anything:
        print_info(
            f"Removed {result.removed_files:,} downloaded file "
            f"{'copy' if result.removed_files == 1 else 'copies'} "
            f"({_human_bytes(result.removed_bytes)}) whose retention had run out. "
            "The findings, the reports and the record of what was examined are unchanged."
        )
    print_info_debug(
        f"Downloaded-file sweep ({trigger}): trees={result.swept_trees} "
        f"files={result.removed_files} next={result.next_expiry_date or 'none'}"
    )
    return result


# --- The declared gap ---------------------------------------------------------------


def share_content_statement(
    *,
    partial: int,
    total: int,
    review_not_kept: int,
    kind: ContentReviewKind = SHARE_CONTENT_REVIEW_KIND,
) -> str:
    """The client sentence for a content review that left files unread.

    ``kind`` names the review (shares, a host over Windows Remote Management, a
    database server); the default is the share review, so existing callers read
    exactly as before.
    """
    sentences: list[str] = []
    partial = max(0, int(partial))
    whole = max(int(total), partial)
    if partial:
        noun = kind.noun if whole == 1 else kind.noun_plural
        where = (
            f"that {kind.where_noun}"
            if partial == 1
            else f"those {kind.where_noun}s"
        )
        sentences.append(
            f"The review of file contents covered {partial:,} of {whole:,} {noun} "
            f"only in part. The files it did not read on {where} were not evaluated, "
            "so this assessment does not show whether they hold further exposure."
        )
    kept_out = max(0, int(review_not_kept))
    if kept_out:
        files = "file" if kept_out == 1 else "files"
        verb = "was" if kept_out == 1 else "were"
        pronoun = "it" if kept_out == 1 else "they"
        lead = (
            f"The review of file contents on {kind.location} flagged "
            if not partial
            else "It also flagged "
        )
        sentences.append(
            f"{lead}{kept_out:,} {files} for a manual look that {verb} not kept, so "
            f"{pronoun} {verb} not evaluated and this assessment does not show whether "
            f"{pronoun} {'holds' if kept_out == 1 else 'hold'} further exposure."
        )
    return " ".join(sentences)


def _pairs(values: Any) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for value in values or ():
        if isinstance(value, (list, tuple)) and len(value) == 2:
            pairs.add((str(value[0]), str(value[1])))
    return pairs


def _read_state(state_path: Path) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    phases = data.get("phases") if isinstance(data, dict) else None
    if not isinstance(phases, dict):
        return {}
    return {str(phase): dict(entry) for phase, entry in phases.items() if isinstance(entry, dict)}


def share_content_coverage_block(
    state: Mapping[str, Mapping[str, Any]],
    *,
    kind: ContentReviewKind = SHARE_CONTENT_REVIEW_KIND,
) -> dict[str, Any] | None:
    """The ``resource_coverage`` block for a domain's content reviews of one kind.

    ``kind`` names the review (shares by default, a host over Windows Remote
    Management, a database server), so one function serves all three.

    Returns:
        ``None`` when every unit (share, host) was read whole and every file
        flagged for a manual look was kept. Otherwise the block for the kind's
        stage: ``examined`` counts the units every phase read whole, ``total``
        every unit reviewed.
    """
    shares: set[tuple[str, str]] = set()
    partial: set[tuple[str, str]] = set()
    review_not_kept = 0
    for entry in state.values():
        shares |= _pairs(entry.get("shares"))
        partial |= _pairs(entry.get("partial"))
        try:
            review_not_kept += max(0, int(entry.get("review_not_kept") or 0))
        except (TypeError, ValueError):
            continue
    shares |= partial
    if not partial and not review_not_kept:
        return None
    return build_resource_coverage(
        stage=kind.stage,
        unit=kind.unit,
        examined=len(shares) - len(partial),
        total=len(shares),
        reason=REASON_DISK_LIMIT,
        statement=share_content_statement(
            partial=len(partial),
            total=len(shares),
            review_not_kept=review_not_kept,
            kind=kind,
        ),
    )


def record_share_content_outcome(
    shell: Any,
    *,
    domain: str,
    state_dir: str | os.PathLike[str] | None,
    phase: str,
    shares: Iterable[tuple[str, str]],
    partial_shares: Iterable[tuple[str, str]],
    review_not_kept: int = 0,
    kind: ContentReviewKind = SHARE_CONTENT_REVIEW_KIND,
) -> dict[str, Any] | None:
    """Record how one phase's review ended and refresh the domain's declared gap.

    The phase's record replaces its earlier one, so a phase that now reads every
    unit whole clears its own gap. ``kind`` names the review (shares by default,
    a host over Windows Remote Management, a database server): each kind keeps its
    own state file and records its own stage, so they never overwrite each other.
    For a host review the ``phase`` key is per host (``"<host>|<phase>"``), so one
    host does not overwrite another. Never raises.

    Returns:
        The coverage block now declared for the domain, or ``None``.
    """
    try:
        state: dict[str, dict[str, Any]] = {}
        state_path = Path(state_dir) / kind.state_filename if state_dir else None
        if state_path is not None:
            state = _read_state(state_path)
        state[str(phase)] = {
            "shares": sorted([list(pair) for pair in _pairs(shares)]),
            "partial": sorted([list(pair) for pair in _pairs(partial_shares)]),
            "review_not_kept": max(0, int(review_not_kept or 0)),
        }
        if state_path is not None:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps({"phases": state}, indent=2), encoding="utf-8")
        from adscan_internal.services.resource_coverage_recorder import (  # noqa: PLC0415
            clear_stage_coverage,
            record_stage_coverage,
        )

        coverage = share_content_coverage_block(state, kind=kind)
        if coverage is None:
            clear_stage_coverage(shell, domain, kind.stage)
        else:
            record_stage_coverage(
                shell, domain, coverage, replace_stage=kind.stage
            )
        print_info_debug(
            f"Share content review outcome recorded: phase={phase} "
            f"gap={'yes' if coverage else 'no'}"
        )
        return coverage
    except Exception as exc:  # noqa: BLE001 - declaring a gap never breaks the review
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None


__all__ = (
    "CONTENT_STATE_FILENAME",
    "DEFAULT_MAX_DOWNLOAD_BYTES_PER_PHASE",
    "DOWNLOADED_FILES_ENV",
    "DOWNLOADED_FILE_EXPIRY_ENV",
    "SHELL_EXPIRY_ATTR",
    "SHELL_KEEP_ATTR",
    "EVIDENCE_ARTIFACT_STATUSES",
    "FREE_SPACE_FRACTION",
    "MAX_RETAINED_REVIEW_BYTES_PER_PHASE",
    "MSSQL_CONTENT_REVIEW_KIND",
    "RCLONE_MAX_TRANSFER_EXIT_CODE",
    "REVIEW_ARTIFACT_STATUSES",
    "SHARE_CONTENT_REVIEW_KIND",
    "WINRM_CONTENT_REVIEW_KIND",
    "ContentReviewKind",
    "RetentionPlan",
    "RetentionResult",
    "discard_analysed_copy",
    "retain_reviewed_content",
    "retention_plan_for_shell",
    "sweep_workspace_downloads",
    "SHARE_CONTENT_UNIT",
    "ShareContentBudget",
    "announce_budget_reached",
    "announce_retention",
    "budget_phase_entries",
    "bytes_under",
    "collect_referenced_files",
    "content_review_kind_for_transport",
    "download_reached_budget",
    "partition_within_byte_budget",
    "rclone_disk_bound_args",
    "record_share_content_outcome",
    "resolve_download_budget_bytes",
    "retain_share_evidence",
    "share_content_coverage_block",
    "share_content_statement",
    "split_artifact_records",
)
