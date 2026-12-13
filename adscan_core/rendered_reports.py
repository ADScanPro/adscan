"""Where ADscan writes the reports it renders inside a workspace, decided once.

A workspace holds two kinds of office and PDF files, and they must never be
confused. The first is what ADscan RENDERED for the client: the deliverable kit,
the progress reports, the free exposure report, the single-document report.
The second is what the assessment COPIED from the client's hosts: a spreadsheet
or a document a share, file or database review kept as evidence, often because
it holds a password. Both end in ``.pdf`` or ``.xlsx``; only their location
tells them apart.

The workspace secret purge (:mod:`adscan_core.workspace_secret_purge`) keeps a
rendered report unless the operator asks to delete it, because a report is the
record of what was handed over and is never edited. It used to recognise a
report by its extension alone, so a client spreadsheet copied into
``domains/<d>/smb/.../loot/`` was kept as if it were a report, with the
recovered password still inside it. So a rendered report is recognised here by
WHERE its writer puts it, and every writer names that place through the
constants below:

* ``deliverables/``: the PRO kit (``adscan deliver``: the ZIP, its staging run
  folders, the documents), the progress reports and the remediation
  projections (:data:`adscan_core.workspace_retention.DELIVERABLES_DIRNAME`).
* A top-level folder that ``adscan deliver --output`` chose inside the
  workspace, recognised by the kit pointer the kit writes at its root
  (:data:`KIT_POINTER_FILENAME`, carrying ``kit_id`` and ``manifest_version``).
* At the workspace root only: the free exposure report
  (``adscan_exposure_report_<stamp>.html`` and its ``.pdf``), the
  single-document report (``report.docx``, ``report.pdf`` and its affected
  assets workbook ``report_affected_assets.xlsx``) and the demo report
  (``Sample_Report.pdf``).

Nothing else is a rendered report, whatever its extension: a copy of a client
file is secret-class material (:mod:`adscan_core.node_link.artifact_classes`,
``**/loot/**``) and goes with the other recovered secrets. A report written to
an operator-chosen path outside these places is treated like any other file.

Stdlib only: the engine, the web backend and the verification script read it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Iterable

from adscan_core.node_link.artifact_classes import ArtifactClass, classify
from adscan_core.reporting.report_documents import REPORT_DOCUMENTS
from adscan_core.workspace_retention import DELIVERABLES_DIRNAME

#: Extensions a rendered report can have inside a report folder (the kit ZIP
#: bundles the documents). An extension never decides on its own; it only
#: narrows what a report location holds.
RENDERED_REPORT_SUFFIXES: tuple[str, ...] = (".pdf", ".docx", ".pptx", ".xlsx", ".html", ".htm", ".zip")
#: The free exposure report at the workspace root:
#: ``adscan_exposure_report_<stamp>.html`` and the ``.pdf`` beside it
#: (``adscan_internal.services.lite_html_report``).
LITE_REPORT_FILENAME_PREFIX = "adscan_exposure_report"
LITE_REPORT_SUFFIXES: tuple[str, ...] = (".html", ".pdf")
#: Every name the exposure report may take, in every report language the
#: document registry declares for it (``report_documents``, slug ``lite``).
LITE_REPORT_FILENAME_PREFIXES: frozenset[str] = frozenset(
    {LITE_REPORT_FILENAME_PREFIX, *REPORT_DOCUMENTS["lite"].filenames.values()}
)
#: The single-document report at the workspace root (``report.docx`` and the
#: ``report.pdf`` converted from it, ``adscan_internal.pro.services.report_service``).
SINGLE_REPORT_STEM = "report"
SINGLE_REPORT_SUFFIXES: tuple[str, ...] = (".docx", ".pdf")
#: The affected-assets workbook rendered beside a report:
#: ``<report stem>_affected_assets.xlsx``
#: (``adscan_internal.pro.reporting.affected_assets_exports``).
AFFECTED_ASSETS_WORKBOOK_SUFFIX = "_affected_assets.xlsx"
#: The demo's full report at the demo workspace root (``adscan_internal.cli.demo``).
DEMO_REPORT_FILENAME = "Sample_Report.pdf"
#: The latest-kit pointer ``adscan deliver`` writes at the root of its output
#: folder (``adscan_core.scan_disk_footprint.KIT_POINTER_FILENAME``).
KIT_POINTER_FILENAME = "manifest.json"
_KIT_POINTER_KEYS = ("kit_id", "manifest_version")
#: A kit pointer is a few kilobytes; anything larger is not one.
_KIT_POINTER_MAX_BYTES = 1024 * 1024

#: Every file name a rendered report may have at the workspace root, besides
#: the stamped exposure reports.
ROOT_REPORT_FILENAMES: frozenset[str] = frozenset(
    {f"{SINGLE_REPORT_STEM}{suffix}" for suffix in SINGLE_REPORT_SUFFIXES}
    | {f"{SINGLE_REPORT_STEM}{AFFECTED_ASSETS_WORKBOOK_SUFFIX}", DEMO_REPORT_FILENAME}
)


def _is_root_report(name: str) -> bool:
    lowered = name.lower()
    if name in ROOT_REPORT_FILENAMES:
        return True
    if not lowered.endswith(LITE_REPORT_SUFFIXES):
        return False
    stem = name.rsplit(".", 1)[0]
    return any(stem == prefix or stem.startswith(f"{prefix}_") for prefix in LITE_REPORT_FILENAME_PREFIXES)


def is_kit_pointer(path: str | os.PathLike[str]) -> bool:
    """True when ``path`` is the pointer ``adscan deliver`` writes at a kit's root."""
    candidate = Path(path)
    try:
        if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > _KIT_POINTER_MAX_BYTES:
            return False
        doc = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(doc, dict) and all(key in doc for key in _KIT_POINTER_KEYS)


def kit_output_roots(workspace_dir: str | os.PathLike[str]) -> frozenset[str]:
    """Top-level folders of the workspace that ``adscan deliver --output`` wrote a kit into.

    Only a TOP-level folder counts, never one deeper in the tree: everything the
    assessment collects lives under ``domains/`` and the per-protocol folders, so
    a copied client file named ``manifest.json`` cannot make a collection folder
    read as a kit.
    """
    root = Path(workspace_dir)
    found: set[str] = set()
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return frozenset()
    for entry in entries:
        name = entry.name
        if name == DELIVERABLES_DIRNAME or name == "domains" or entry.is_symlink() or not entry.is_dir():
            continue
        if classify(f"{name}/{KIT_POINTER_FILENAME}") is ArtifactClass.SECRET:
            continue
        if is_kit_pointer(entry / KIT_POINTER_FILENAME):
            found.add(name)
    return frozenset(found)


def is_rendered_report(relpath: str, *, kit_roots: Iterable[str] = ()) -> bool:
    """True when ``relpath`` (workspace-relative, ``/``-separated) is a report ADscan rendered.

    ``kit_roots`` are the extra kit folders :func:`kit_output_roots` found in
    the same workspace.
    """
    parts = [part for part in relpath.replace("\\", "/").split("/") if part]
    if not parts or ".." in parts:
        return False
    if len(parts) == 1:
        return _is_root_report(parts[0])
    if not parts[-1].lower().endswith(RENDERED_REPORT_SUFFIXES):
        return False
    return parts[0] == DELIVERABLES_DIRNAME or parts[0] in set(kit_roots)


def find_rendered_reports(workspace_dir: str | os.PathLike[str], relpaths: Iterable[str]) -> list[str]:
    """The entries of ``relpaths`` that are rendered reports of ``workspace_dir``."""
    roots = kit_output_roots(workspace_dir)
    return [relpath for relpath in relpaths if is_rendered_report(relpath, kit_roots=roots)]


__all__ = [
    "AFFECTED_ASSETS_WORKBOOK_SUFFIX",
    "DEMO_REPORT_FILENAME",
    "KIT_POINTER_FILENAME",
    "LITE_REPORT_FILENAME_PREFIX",
    "LITE_REPORT_FILENAME_PREFIXES",
    "LITE_REPORT_SUFFIXES",
    "RENDERED_REPORT_SUFFIXES",
    "ROOT_REPORT_FILENAMES",
    "SINGLE_REPORT_STEM",
    "SINGLE_REPORT_SUFFIXES",
    "find_rendered_reports",
    "is_kit_pointer",
    "is_rendered_report",
    "kit_output_roots",
]
