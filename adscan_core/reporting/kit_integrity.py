"""Integrity record of a delivered kit: SHA-256 of every file, cited by every document (SSOT).

Decided 2026-12-01 (research ``evidencia-auditor-adscan-2026-11-29.md`` section
7.2 point 13 and section 9.4 point 5): an auditor who receives the kit must be
able to check that no document was altered after delivery, and the CCN-STIC 802
section 32 lets them reuse earlier testing only when the evidence is kept as it
was produced. So every kit carries:

* ``kit-integrity.json`` (``adscan.kit_integrity/1``, schema
  ``adscan_core/engagement/schemas/kit_integrity.v1.json``): the SHA-256 and size
  of every document and file in the kit, the SHA-256 of the assessment data the
  documents were built from, the kit id and when it was generated, and the
  signature slot;
* ``SHA256SUMS.txt``: the same digests in the format ``sha256sum -c`` checks.

The deliverable kit manifest (``deliverables/<stamp>-manifest.json``,
``manifest_version`` 4) carries the same per-file digest from the same function,
plus the ZIP's own digest (the ZIP cannot list itself).

A document cannot contain its own digest, so each document CITES the manifest
(the integrity row of the scope block, :func:`integrity_row_view`) and lists the
digests of the assessment data it was built from, which the workspace's engine
``artifact_manifest.json`` also records for the same files.

Signature: the record has a ``signature`` slot, ``{"status": "unsigned"}``
today. An electronic seal of the issuing company is planned once the company
exists; it will sign the canonical bytes of this document (``signed`` plus the
seal) without changing the per-file digests, so the format does not break.

The data files are frozen while the kit renders (:func:`frozen_source_data`):
the report pipeline re-stamps ``technical_report.json`` during each document's
render (timestamps, labels in the render's language), so without the freeze
two documents of one kit and ``kit-integrity.json`` cited three different
digests for it (judge finding A12, 2026-12-03). ``adscan deliver`` finalizes the
data once, freezes it, and every document and the record read the one snapshot
of digests taken at that moment; the record is written only when the files
still match it.

Which data files are hashed is decided by the egress registry
(``adscan_core.node_link.artifact_classes.classify``): only summary, finding and
evidence files, never a secret (a digest of a short secret is crackable).

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from adscan_core.reporting.i18n import gettext, gettext_noop

INTEGRITY_MANIFEST_NAME = "kit-integrity.json"
SHA256SUMS_NAME = "SHA256SUMS.txt"
INTEGRITY_SCHEMA = "adscan.kit_integrity/1"
SIGNATURE_UNSIGNED = "unsigned"

#: The assessment data files the documents are built from (workspace-relative
#: patterns; ``*`` is one path segment). Hashed only when the egress registry
#: does not class them as secret.
SOURCE_DATA_PATTERNS: tuple[str, ...] = (
    "technical_report.json",
    "scan_summary.json",
    "coverage.json",
    "environment_changes.json",
    "domains/*/attack_graph.json",
)

#: Largest source file hashed (bytes); a larger one is listed without a digest.
MAX_SOURCE_HASH_BYTES = 512 * 1024 * 1024

# ── Fixed texts (adscan-draft run 2026-12-01-adscan-private-tool-alcance-cierre-integridad-*)
INTEGRITY_KIT_STATEMENT = gettext_noop(
    "The file kit-integrity.json lists the SHA-256 digest of this document and every other file "
    "in the kit. The file SHA256SUMS.txt holds the same digests to check with sha256sum -c. Any "
    "change to a file once sent changes its digest."
)
INTEGRITY_STANDALONE_STATEMENT = gettext_noop(
    "This report lists the SHA-256 digests of the assessment data files it was built from. Its "
    "own SHA-256 digest is logged only when sent in a kit."
)
INTEGRITY_INPUTS_LEAD = gettext_noop(
    "This table lists the assessment data files used to build this document and their SHA-256 "
    "digests."
)

_KIT_ID: ContextVar[str] = ContextVar("adscan_kit_integrity_kit_id", default="")
#: ``(workspace root, digests)`` taken when the kit froze its source data.
_SOURCE_SNAPSHOT: ContextVar[tuple[Path, tuple[dict[str, Any], ...]] | None] = ContextVar(
    "adscan_kit_integrity_source_snapshot", default=None
)


class SourceDataChangedError(RuntimeError):
    """The assessment data changed after the kit froze it (another process wrote it)."""


@contextmanager
def kit_integrity_scope(kit_id: str) -> Iterator[None]:
    """Mark every document rendered inside the block as part of kit ``kit_id``.

    ``adscan deliver`` opens it around the kit render; ``asyncio.to_thread``
    copies the context, so the renderers on worker threads see it.
    """
    token = _KIT_ID.set(str(kit_id or ""))
    try:
        yield
    finally:
        _KIT_ID.reset(token)


def current_kit_id() -> str:
    """The kit being rendered, or ``""`` for a document rendered on its own."""
    return _KIT_ID.get()


def sha256_file(path: Path | str) -> str:
    """Hex SHA-256 of a file, streamed."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _matches(relpath: str, pattern: str) -> bool:
    parts, pats = relpath.split("/"), pattern.split("/")
    if len(parts) != len(pats):
        return False
    return all(p == "*" or p == part for p, part in zip(pats, parts))


def source_data_digests(workspace_dir: Path | str | None) -> list[dict[str, Any]]:
    """SHA-256 of the assessment data files in ``workspace_dir`` (sorted by path).

    Each entry is ``{"path", "size", "sha256"}``; ``sha256`` is absent for a
    file past :data:`MAX_SOURCE_HASH_BYTES`. A secret-classed file is never
    listed. Empty without a workspace.
    """
    if not workspace_dir:
        return []
    root = Path(str(workspace_dir))
    if not root.is_dir():
        return []
    from adscan_core.node_link.artifact_classes import ArtifactClass, classify  # noqa: PLC0415

    candidates: list[Path] = []
    for pattern in SOURCE_DATA_PATTERNS:
        if "*" in pattern:
            head, _, tail = pattern.partition("/*/")
            base = root / head
            if base.is_dir():
                candidates.extend(sorted(p / tail for p in base.iterdir() if (p / tail).is_file()))
        elif (root / pattern).is_file():
            candidates.append(root / pattern)
    out: list[dict[str, Any]] = []
    for path in candidates:
        if path.is_symlink():
            continue
        relpath = path.relative_to(root).as_posix()
        if not any(_matches(relpath, p) for p in SOURCE_DATA_PATTERNS):
            continue
        if classify(relpath) is ArtifactClass.SECRET:
            continue
        try:
            size = path.stat().st_size
            entry: dict[str, Any] = {"path": relpath, "size": size}
            if size <= MAX_SOURCE_HASH_BYTES:
                entry["sha256"] = sha256_file(path)
        except OSError:
            continue
        out.append(entry)
    return sorted(out, key=lambda e: e["path"])


@contextmanager
def frozen_source_data(workspace_dir: Path | str) -> Iterator[list[dict[str, Any]]]:
    """Freeze the assessment data files and pin their digests for the block.

    Every in-process write of a frozen file is declined
    (``adscan_core.workspace_freeze.write_blocked``, which the report writer
    asks), and :func:`integrity_row_view` / :func:`pinned_source_data` return the
    digests taken on entry. Yields that snapshot. Open it AFTER the last write
    the kit makes on purpose (the pre-render finalization).
    """
    from adscan_core.workspace_freeze import frozen_files  # noqa: PLC0415

    root = Path(os.path.abspath(str(workspace_dir)))
    snapshot = source_data_digests(root)
    token = _SOURCE_SNAPSHOT.set((root, tuple(dict(e) for e in snapshot)))
    try:
        with frozen_files(root / e["path"] for e in snapshot):
            yield [dict(e) for e in snapshot]
    finally:
        _SOURCE_SNAPSHOT.reset(token)


def pinned_source_data(workspace_dir: Path | str | None) -> list[dict[str, Any]]:
    """The digests a document cites: the frozen snapshot inside a kit, else fresh."""
    pinned = _SOURCE_SNAPSHOT.get()
    if pinned is not None and workspace_dir:
        if Path(os.path.abspath(str(workspace_dir))) == pinned[0]:
            return [dict(e) for e in pinned[1]]
    return source_data_digests(workspace_dir)


def verify_source_data_unchanged(
    workspace_dir: Path | str, snapshot: Sequence[Mapping[str, Any]]
) -> None:
    """Raise :class:`SourceDataChangedError` when a file no longer matches ``snapshot``."""
    current = {e["path"]: e.get("sha256", "") for e in source_data_digests(workspace_dir)}
    expected = {str(e["path"]): str(e.get("sha256", "")) for e in snapshot}
    changed = sorted(
        path for path in set(current) | set(expected) if current.get(path) != expected.get(path)
    )
    if changed:
        raise SourceDataChangedError(
            "The assessment data changed while the kit was rendering "
            f"({', '.join(changed)}); the documents would cite digests the files no longer "
            "have. Another process wrote the workspace: run deliver again once it finishes."
        )


def file_entry(path: Path | str, *, name: str, arcname: str | None = None) -> dict[str, Any]:
    """One kit file's integrity entry: name, path inside the ZIP, size, SHA-256."""
    p = Path(str(path))
    return {
        "name": name,
        "arcname": arcname or name,
        "size": p.stat().st_size,
        "sha256": sha256_file(p),
    }


def build_kit_integrity(
    *,
    kit_id: str,
    generated_at: str,
    files: Iterable[Mapping[str, Any]],
    source_data: Sequence[Mapping[str, Any]] = (),
    adscan_version: str = "",
) -> dict[str, Any]:
    """The ``adscan.kit_integrity/1`` document (validated by the contract schema)."""
    return {
        "schema": INTEGRITY_SCHEMA,
        "kit_id": str(kit_id),
        "generated_at": str(generated_at),
        "adscan_version": str(adscan_version or ""),
        "algorithm": "sha256",
        "files": [
            {
                "name": str(f["name"]),
                "arcname": str(f.get("arcname") or f["name"]),
                "size": int(f["size"]),
                "sha256": str(f["sha256"]),
            }
            for f in files
        ],
        "source_data": [dict(e) for e in source_data],
        "signature": {"status": SIGNATURE_UNSIGNED},
    }


def sha256sums_text(document: Mapping[str, Any]) -> str:
    """``SHA256SUMS.txt``: one ``<digest>  <path inside the ZIP>`` line per kit file."""
    lines = [f"{f['sha256']}  {f['arcname']}" for f in document.get("files") or ()]
    return "\n".join(lines) + ("\n" if lines else "")


def write_kit_integrity(directory: Path | str, document: Mapping[str, Any]) -> tuple[Path, Path]:
    """Validate and write ``kit-integrity.json`` and ``SHA256SUMS.txt`` into ``directory``."""
    from adscan_core.engagement.contract import validate  # noqa: PLC0415

    validate("kit_integrity", document)
    folder = Path(str(directory))
    folder.mkdir(parents=True, exist_ok=True)
    manifest = folder / INTEGRITY_MANIFEST_NAME
    sums = folder / SHA256SUMS_NAME
    for target, payload in (
        (manifest, json.dumps(document, indent=2, sort_keys=True) + "\n"),
        (sums, sha256sums_text(document)),
    ):
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, target)
    return manifest, sums


def integrity_row_view(workspace_dir: Path | str | None) -> dict[str, Any]:
    """The integrity row of a document's scope block, in the report's language.

    Inside a kit render it cites ``kit-integrity.json``; outside one it says the
    document's own digest is recorded when it is delivered in a kit. Both list
    the digests of the assessment data the document was built from.
    """
    in_kit = bool(current_kit_id())
    rows = [
        {"path": e["path"], "sha256": e.get("sha256", "")}
        for e in pinned_source_data(workspace_dir)
    ]
    return {
        "in_kit": in_kit,
        "kit_id": current_kit_id(),
        "statement": gettext(INTEGRITY_KIT_STATEMENT if in_kit else INTEGRITY_STANDALONE_STATEMENT),
        "inputs_lead": gettext(INTEGRITY_INPUTS_LEAD) if rows else "",
        "rows": rows,
    }


__all__ = [
    "INTEGRITY_MANIFEST_NAME",
    "INTEGRITY_SCHEMA",
    "SHA256SUMS_NAME",
    "SIGNATURE_UNSIGNED",
    "SOURCE_DATA_PATTERNS",
    "SourceDataChangedError",
    "build_kit_integrity",
    "current_kit_id",
    "file_entry",
    "frozen_source_data",
    "integrity_row_view",
    "kit_integrity_scope",
    "pinned_source_data",
    "sha256_file",
    "sha256sums_text",
    "source_data_digests",
    "verify_source_data_unchanged",
    "write_kit_integrity",
]
