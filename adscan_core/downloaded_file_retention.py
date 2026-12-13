"""What a file review keeps on disk, and when the copies expire.

A file review (network shares, a host over Windows Remote Management, a database
server) copies each candidate file into the workspace and reads it there. The
copies are where the operator's own work happens: the credential scanner is not
reliable enough that "no finding" means "no credential", so a pentester greps the
downloaded files by hand, and that is where the good stuff is found. Deleting
every copy the scanner did not flag removes that workflow, so the rule
(founder decision 2026-11-17) is **keep what a human will grep, expire the rest**:

* **What is kept is decided by TYPE AND SIZE, not by whether a result named it.**
  Anything a human can plausibly open or grep (text, configuration, scripts,
  logs, source, documents) is kept at any size, and so is any binary up to
  :data:`SMALL_BINARY_MAX_BYTES`. A bigger binary is kept only when it yielded
  evidence. Evidence and the files flagged for a manual look are kept whatever
  their type or size. A policy may also keep nothing at all
  (:data:`KEEP_NOTHING`), and then each copy goes as soon as its own analysis
  ends. **The findings are the same whichever value is chosen; only the
  operator's ability to re-read the files by hand changes.**
* **Expiry replaces immediate deletion.** A kept tree is recorded in the
  workspace's retention ledger with the day it was copied, and the copies are
  removed once the policy's days have passed. The sweep runs at a cheap moment
  the operator already pays for (opening a workspace, starting the next scan,
  ``workspace purge-secrets``), never on a background timer.
* **Both knobs are scan-policy settings** (``downloaded_files`` and
  ``downloaded_file_expiry`` in :mod:`adscan_core.scan_policy.settings`), so a
  pentester sets them once on a policy and every engagement follows, and a client
  changes them in the platform and reads them in the disclosure.

Expiry is **not** a coverage gap: the files WERE reviewed, only the copies are
gone. The per-phase byte budget and the ``*_content_review`` gap that declares a
review cut short are a different mechanism and are untouched by this module.

The ledger is internal bookkeeping, not a scan output an integrator reads, so it
carries no published schema (CLAUDE.md § "Scan output files are a versioned
contract" scopes that to what a platform ingests).

Stdlib only, no ``adscan_internal``: the engine, the launcher and the tests all
read it.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

# ── What is kept ─────────────────────────────────────────────────────────────

#: Every copy the review made, whatever its type or size.
KEEP_ALL = "all"
#: Every copy a human can open or grep, plus everything that yielded evidence.
KEEP_REVIEWABLE = "reviewable"
#: Only what a result named: evidence and the files flagged for a manual look.
KEEP_EVIDENCE_ONLY = "evidence_only"
#: No copy at all. Each file is read, analysed and its copy deleted as soon as
#: its own analysis ends, so the findings are identical and nothing survives the
#: scan. The Production-sensitive default: a client assessing their own
#: production network already holds the originals.
KEEP_NOTHING = "none"
KEEP_MODES: tuple[str, ...] = (
    KEEP_ALL,
    KEEP_REVIEWABLE,
    KEEP_EVIDENCE_ONLY,
    KEEP_NOTHING,
)

#: A binary up to this size is kept even when nothing named it. 10 MiB is the
#: size at which a file stops being something an operator opens to look at and
#: starts being something that fills a disk: the whole observed loot population
#: of an engagement that kept 7.7 GB was 18,356 files, so an average under
#: 500 KiB, and the few files above 10 MiB are installers, disk images, virtual
#: machines and media. It is also small enough that keeping thousands of them
#: costs less than one of those images.
SMALL_BINARY_MAX_BYTES = 10 * 1024**2

#: The longest expiry a policy may ask for (ten years). Above it the operator
#: means "never", which is what 0 says.
MAX_EXPIRY_DAYS = 3650

#: The workspace file that records which copied trees are being kept and until
#: when. Inside the workspace, so deleting the workspace takes it with it, and at
#: its root, so a live scan writes it in the EXECUTION workspace and the promote
#: carries it with the ``domains/`` tree it describes (both are replaced by the
#: run's copy, so the ledger and the trees it names can never disagree).
LEDGER_FILENAME = "downloaded_file_retention.json"

#: Directory names the sweep never descends into or deletes, at any depth. The
#: sweep only ever follows entries the review seams wrote, so this is a backstop
#: against a hand-edited or corrupted ledger, not the primary guarantee.
PROTECTED_DIRECTORY_NAMES: frozenset[str] = frozenset(
    {
        "deliverables",
        "reports",
        "runs",
        "logs",
        "graph_store",
        "inventory",
        "manifests",
        "engagement",
        "scope",
    }
)

#: Suffixes of a file a human can open or grep: text, configuration, scripts,
#: source, logs, structured data, and the document formats an operator reads.
#: Kept at any size, because a big log or a big CSV is exactly where a grep finds
#: a credential the scanner missed.
HAND_REVIEWABLE_SUFFIXES: frozenset[str] = frozenset(
    {
        # Plain text, logs and structured data
        ".txt", ".text", ".log", ".csv", ".tsv", ".json", ".jsonl", ".ndjson",
        ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config",
        ".properties", ".env", ".list", ".md", ".rst", ".nfo", ".dat",
        # Scripts and source
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".js",
        ".jsx", ".ts", ".tsx", ".py", ".pyw", ".sh", ".bash", ".zsh", ".ksh",
        ".pl", ".pm", ".rb", ".php", ".php3", ".php4", ".php5", ".asp", ".aspx",
        ".jsp", ".cs", ".vb", ".java", ".c", ".h", ".cc", ".cpp", ".hpp", ".go",
        ".rs", ".swift", ".kt", ".scala", ".lua", ".tcl", ".r", ".m", ".sql",
        ".ddl", ".groovy", ".gradle", ".cmake", ".mk", ".make", ".dockerfile",
        ".tf", ".tfvars", ".hcl", ".pp", ".sls",
        # Web and markup
        ".htm", ".html", ".xhtml", ".css", ".scss", ".less", ".svg", ".csproj",
        ".vbproj", ".sln", ".resx", ".manifest", ".plist",
        # Windows and network configuration
        ".reg", ".inf", ".ins", ".rdp", ".rdg", ".ovpn", ".pub", ".pem", ".key",
        ".crt", ".cer", ".csr", ".pfx", ".p12", ".jks", ".keystore", ".kdbx",
        ".ppk", ".netrc", ".htpasswd", ".kubeconfig", ".udl", ".dsn", ".rdl",
        # Documents an operator reads
        ".doc", ".docx", ".docm", ".dot", ".dotx", ".rtf", ".odt", ".pdf",
        ".xls", ".xlsx", ".xlsm", ".xlsb", ".csvx", ".ods", ".ppt", ".pptx",
        ".pps", ".ppsx", ".odp", ".one", ".onetoc2", ".msg", ".eml", ".mbox",
        ".vsd", ".vsdx", ".mpp", ".pub", ".wpd", ".pages", ".numbers", ".key",
    }
)


def is_hand_reviewable(path: Any, size: Any) -> bool:
    """Whether a human can plausibly open or grep this copy.

    True for a text-like or document suffix at any size, and for any file up to
    :data:`SMALL_BINARY_MAX_BYTES`. An unreadable size counts as large, the safe
    direction for a decision about disk (a large binary that yielded evidence is
    kept by the evidence rule, not by this one).
    """
    try:
        suffix = PurePosixPath(str(path).replace("\\", "/")).suffix.lower()
    except (TypeError, ValueError):
        suffix = ""
    if suffix in HAND_REVIEWABLE_SUFFIXES:
        return True
    try:
        measured = int(size)
    except (TypeError, ValueError):
        return False
    return 0 <= measured <= SMALL_BINARY_MAX_BYTES


# ── The plan a policy resolves to ────────────────────────────────────────────


@dataclass(frozen=True)
class RetentionPlan:
    """What a review keeps of its copies, and for how long.

    Attributes:
        keep: One of :data:`KEEP_MODES`. An unknown value (a policy saved by a
            later release) behaves as :data:`KEEP_REVIEWABLE`, so no build ever
            deletes more than the operator asked for.
        expire_after_days: Days the kept copies stay in the workspace; ``0``
            keeps them until the workspace is deleted.
    """

    keep: str = KEEP_REVIEWABLE
    expire_after_days: int = 0

    @property
    def mode(self) -> str:
        """The mode this plan behaves as (an unknown one reads as reviewable)."""
        return self.keep if self.keep in KEEP_MODES else KEEP_REVIEWABLE

    @property
    def days(self) -> int:
        """The expiry in days, bounded by :data:`MAX_EXPIRY_DAYS` (``0`` = never)."""
        try:
            days = int(self.expire_after_days)
        except (TypeError, ValueError):
            return 0
        return 0 if days <= 0 else min(days, MAX_EXPIRY_DAYS)

    @property
    def expires(self) -> bool:
        """Whether the kept copies are removed after a while."""
        return self.days > 0

    @property
    def keeps_every_copy(self) -> bool:
        """Whether nothing is pruned after the review."""
        return self.mode == KEEP_ALL

    @property
    def keeps_named_copy(self) -> bool:
        """Whether a copy a finding or a manual look names is kept.

        True for every mode but :data:`KEEP_NOTHING`, where no copy survives.
        """
        return self.mode != KEEP_NOTHING

    @property
    def discards_immediately(self) -> bool:
        """Whether each copy goes as soon as its own analysis ends.

        Only :data:`KEEP_NOTHING`. An analyser that needs the whole tree (the
        credential scanner takes a directory) still prunes at the end of its
        phase, so no copy survives the scan either way; this shortens how long a
        client's document sits on the assessing machine for the formats that are
        analysed one file at a time (Office, PDF, archives).
        """
        return self.mode == KEEP_NOTHING

    def keeps_reviewed_copy(self, path: Any, size: Any) -> bool:
        """Whether a copy no result named is kept, by its type and size."""
        if self.mode == KEEP_ALL:
            return True
        if self.mode in {KEEP_EVIDENCE_ONLY, KEEP_NOTHING}:
            return False
        return is_hand_reviewable(path, size)


def retention_expiry_date(*, kept_at: float, expire_after_days: int) -> str:
    """The ``YYYY-MM-DD`` a tree copied at ``kept_at`` expires (``""`` = never).

    A calendar date the operator reads, so it is derived from the wall clock
    (``time``), never from a monotonic reading, which has no calendar meaning.
    """
    days = RetentionPlan(expire_after_days=expire_after_days).days
    if days <= 0:
        return ""
    try:
        return time.strftime("%Y-%m-%d", time.localtime(float(kept_at) + days * 86400))
    except (TypeError, ValueError, OSError):
        return ""


# ── The workspace ledger ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class RetainedTree:
    """One tree of kept copies, as the workspace ledger records it."""

    path: str
    kept_at: float
    expire_after_days: int
    keep: str = KEEP_REVIEWABLE
    preserve: tuple[str, ...] = ()

    @property
    def expires_at(self) -> float | None:
        """When the copies are removed, or ``None`` when they are kept for good."""
        days = RetentionPlan(expire_after_days=self.expire_after_days).days
        return None if days <= 0 else self.kept_at + days * 86400

    def is_expired(self, now: float) -> bool:
        """Whether the copies may be removed at ``now``."""
        due = self.expires_at
        return due is not None and now >= due

    @property
    def expiry_date(self) -> str:
        """The ``YYYY-MM-DD`` the copies expire (``""`` = never)."""
        return retention_expiry_date(
            kept_at=self.kept_at, expire_after_days=self.expire_after_days
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path,
            "kept_at": float(self.kept_at),
            "expire_after_days": int(self.expire_after_days),
            "keep": self.keep,
        }
        if self.preserve:
            out["preserve"] = list(self.preserve)
        return out


def _ledger_path(workspace_dir: Any) -> Path:
    return Path(str(workspace_dir)) / LEDGER_FILENAME


def _relative_tree_path(workspace_dir: Any, loot_dir: Any) -> str:
    """``loot_dir`` as a workspace-relative POSIX path (``""`` when outside)."""
    try:
        root = os.path.realpath(str(workspace_dir))
        target = os.path.realpath(str(loot_dir))
        relative = os.path.relpath(target, root)
    except (OSError, TypeError, ValueError):
        return ""
    if relative in {"", os.curdir} or relative.startswith(os.pardir) or os.path.isabs(relative):
        return ""
    return relative.replace(os.sep, "/")


def _entry(raw: Any) -> RetainedTree | None:
    if not isinstance(raw, dict):
        return None
    path = str(raw.get("path") or "").strip()
    if not path:
        return None
    try:
        kept_at = float(raw.get("kept_at") or 0.0)
        days = int(raw.get("expire_after_days") or 0)
    except (TypeError, ValueError):
        return None
    preserve = raw.get("preserve")
    return RetainedTree(
        path=path,
        kept_at=kept_at,
        expire_after_days=max(0, min(days, MAX_EXPIRY_DAYS)),
        keep=str(raw.get("keep") or KEEP_REVIEWABLE),
        preserve=tuple(str(name) for name in preserve if str(name).strip())
        if isinstance(preserve, (list, tuple))
        else (),
    )


def read_ledger(workspace_dir: Any) -> list[RetainedTree]:
    """Every tree of kept copies the workspace records (``[]`` when none).

    A missing or corrupt ledger reads as empty: the copies then simply stay, the
    safe direction.
    """
    try:
        data = json.loads(_ledger_path(workspace_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    trees = data.get("trees") if isinstance(data, dict) else None
    if not isinstance(trees, list):
        return []
    out: list[RetainedTree] = []
    for raw in trees:
        entry = _entry(raw)
        if entry is not None:
            out.append(entry)
    return out


def _write_ledger(workspace_dir: Any, trees: Iterable[RetainedTree]) -> None:
    ordered = sorted(trees, key=lambda tree: tree.path)
    path = _ledger_path(workspace_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"trees": [tree.to_dict() for tree in ordered]}, indent=2),
        encoding="utf-8",
    )


def record_retained_tree(
    workspace_dir: Any,
    *,
    loot_dir: Any,
    plan: RetentionPlan,
    preserve_dirs: Iterable[str] = (),
    now: float | None = None,
) -> RetainedTree | None:
    """Record a tree of kept copies so the sweep can expire it later.

    Replaces the tree's earlier entry, so a phase reviewed twice expires from
    the second review. A tree outside the workspace is refused. Never raises.

    Returns:
        The entry recorded, or ``None`` when nothing was recorded.
    """
    relative = _relative_tree_path(workspace_dir, loot_dir)
    if not relative:
        return None
    entry = RetainedTree(
        path=relative,
        kept_at=float(now if now is not None else time.time()),
        expire_after_days=plan.days,
        keep=plan.mode,
        preserve=tuple(
            str(name).strip().strip("/\\") for name in preserve_dirs if str(name).strip()
        ),
    )
    try:
        kept = [tree for tree in read_ledger(workspace_dir) if tree.path != relative]
        _write_ledger(workspace_dir, [*kept, entry])
    except OSError:
        return None
    return entry


# ── The sweep ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SweepResult:
    """What one sweep of a workspace removed, and when the next tree is due."""

    swept_trees: int = 0
    removed_files: int = 0
    removed_bytes: int = 0
    next_expiry_at: float | None = None

    @property
    def removed_anything(self) -> bool:
        return self.removed_files > 0

    @property
    def next_expiry_date(self) -> str:
        """The ``YYYY-MM-DD`` the next tree expires (``""`` when none does)."""
        if self.next_expiry_at is None:
            return ""
        try:
            return time.strftime("%Y-%m-%d", time.localtime(self.next_expiry_at))
        except (TypeError, ValueError, OSError):
            return ""


def _safe_tree_root(workspace_dir: Any, entry: RetainedTree) -> str:
    """The absolute tree of ``entry``, or ``""`` when it must not be touched.

    Refuses a path that leaves the workspace, is the workspace root itself, or
    passes through a directory holding findings, reports or engagement history.
    """
    parts = [part for part in PurePosixPath(entry.path).parts if part not in {"", "."}]
    if not parts or any(part == ".." for part in parts):
        return ""
    if any(part.lower() in PROTECTED_DIRECTORY_NAMES for part in parts):
        return ""
    candidate = os.path.join(str(workspace_dir), *parts)
    if _relative_tree_path(workspace_dir, candidate) != entry.path:
        return ""
    return os.path.realpath(candidate)


def _remove_tree_contents(root: str, preserve: Iterable[str]) -> tuple[int, int]:
    """Delete the regular files under ``root``, keeping ``preserve`` folders."""
    preserved = {str(name).strip().strip("/\\") for name in preserve if str(name).strip()}
    preserved |= {name for name in PROTECTED_DIRECTORY_NAMES}
    removed_files = 0
    removed_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = [name for name in sorted(dirnames) if name not in preserved]
        for filename in sorted(filenames):
            path = os.path.join(dirpath, filename)
            try:
                size = os.lstat(path).st_size
            except OSError:
                size = 0
            try:
                os.remove(path)
            except OSError:
                continue
            removed_files += 1
            removed_bytes += size
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        if os.path.realpath(dirpath) == os.path.realpath(root):
            continue
        try:
            os.rmdir(dirpath)
        except OSError:
            continue
    return removed_files, removed_bytes


def sweep_expired_downloads(workspace_dir: Any, *, now: float | None = None) -> SweepResult:
    """Remove the copied files of every tree whose retention has run out.

    Touches only the trees a review seam recorded, and only the copies inside
    them: findings, reports, deliverables, the engagement ledger, ``runs/`` and
    the graph store are never entered. A tree that is already gone is forgotten.
    Never raises.

    Args:
        workspace_dir: The workspace root.
        now: The instant to judge expiry against (default: the wall clock).

    Returns:
        What was removed, and when the earliest surviving tree is due.
    """
    moment = float(now if now is not None else time.time())
    entries = read_ledger(workspace_dir)
    if not entries:
        return SweepResult()
    kept: list[RetainedTree] = []
    swept = 0
    removed_files = 0
    removed_bytes = 0
    for entry in entries:
        root = _safe_tree_root(workspace_dir, entry)
        if not root:
            continue
        if not os.path.isdir(root):
            continue
        if not entry.is_expired(moment):
            kept.append(entry)
            continue
        files, size = _remove_tree_contents(root, entry.preserve)
        swept += 1
        removed_files += files
        removed_bytes += size
    due = [tree.expires_at for tree in kept if tree.expires_at is not None]
    if len(kept) != len(entries):
        try:
            _write_ledger(workspace_dir, kept)
        except OSError:
            pass
    return SweepResult(
        swept_trees=swept,
        removed_files=removed_files,
        removed_bytes=removed_bytes,
        next_expiry_at=min(due) if due else None,
    )


__all__ = (
    "HAND_REVIEWABLE_SUFFIXES",
    "KEEP_ALL",
    "KEEP_EVIDENCE_ONLY",
    "KEEP_MODES",
    "KEEP_NOTHING",
    "KEEP_REVIEWABLE",
    "LEDGER_FILENAME",
    "MAX_EXPIRY_DAYS",
    "PROTECTED_DIRECTORY_NAMES",
    "SMALL_BINARY_MAX_BYTES",
    "RetainedTree",
    "RetentionPlan",
    "SweepResult",
    "is_hand_reviewable",
    "read_ledger",
    "record_retained_tree",
    "retention_expiry_date",
    "sweep_expired_downloads",
)
