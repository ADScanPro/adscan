"""What a deliverable kit produces, what it leaves out and why, and how far it got.

One module the engine (``adscan deliver``) writes through and the platform reads
through, so the kit view counts the documents that will actually be produced and
names the one that is not, in the engine's own words.

Two documents of the kit are conditional (``deliver._partition_unsupportable_items``):
the AD Control Coverage Report needs a mapped control area, and the AD Password
Hygiene Report needs the password hashes read from the directory. When one is
left out, the operator line on the terminal says so and the manifest records a
skip entry built here. The reasons are client-facing English: the platform is
English only and shows them as written.

While a kit renders, ``deliver`` writes a small progress record when the platform
gives it an id (:data:`KIT_PROGRESS_ENV`), so the kit view shows which documents
are being produced, which one was left out, and each document as it finishes.
The record lives inside the workspace (``deliverables/progress/``), holds no
finding and no secret (document slugs, titles and the skip reasons), and the
worker removes it once the kit settles.

Dependency-light (stdlib only): the web backend imports it.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

__all__ = [
    "COVERAGE_NOT_PRODUCED_REASON",
    "PASSWORD_HYGIENE_NOT_PRODUCED_REASON",
    "KIT_PROGRESS_ENV",
    "KIT_PROGRESS_DIRNAME",
    "kit_skip_record",
    "manifest_skipped",
    "kit_progress_id_from_env",
    "kit_progress_path",
    "write_kit_progress",
    "read_kit_progress",
    "remove_kit_progress",
]

#: Why the AD Control Coverage Report is not in a kit.
COVERAGE_NOT_PRODUCED_REASON = (
    "This assessment mapped no control area, so there is nothing for the coverage report to show."
)
#: Why the AD Password Hygiene Report is not in a kit. The operator line
#: (``password_hygiene_databinding.password_hygiene_skip_reason``) states the
#: same cause; a test keeps the two in agreement.
PASSWORD_HYGIENE_NOT_PRODUCED_REASON = (
    "It measures password strength and reuse across the password hashes read from "
    "the directory, and this engagement did not read them."
)

#: Environment variable the platform sets to the kit id it renders.
KIT_PROGRESS_ENV = "ADSCAN_KIT_PROGRESS_ID"
#: Folder under ``<workspace>/deliverables/`` holding the progress records.
KIT_PROGRESS_DIRNAME = "progress"
_DELIVERABLES_DIRNAME = "deliverables"
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def kit_skip_record(slug: str, title: str, reason: str) -> dict[str, str]:
    """One document a kit leaves out: which, and why (client-facing English)."""
    return {"slug": str(slug), "title": str(title), "reason": str(reason)}


def manifest_skipped(manifest: Any) -> list[dict[str, str]]:
    """The skip records of a manifest or progress record (``[]`` when none)."""
    raw = manifest.get("skipped") if isinstance(manifest, Mapping) else None
    out: list[dict[str, str]] = []
    for entry in raw if isinstance(raw, list) else ():
        if not isinstance(entry, Mapping):
            continue
        slug = str(entry.get("slug") or "").strip()
        if not slug:
            continue
        out.append(
            kit_skip_record(slug, str(entry.get("title") or slug), str(entry.get("reason") or ""))
        )
    return out


def kit_progress_id_from_env(environ: Optional[Mapping[str, str]] = None) -> str:
    """The kit id the platform asked progress for, ``""`` when none or malformed."""
    value = str((environ if environ is not None else os.environ).get(KIT_PROGRESS_ENV) or "").strip()
    return value if _ID_RE.match(value) else ""


def kit_progress_path(workspace_dir: str | Path, kit_id: str) -> Optional[Path]:
    """Where the progress record of ``kit_id`` lives, ``None`` for a malformed id."""
    if not _ID_RE.match(str(kit_id or "")):
        return None
    return Path(workspace_dir) / _DELIVERABLES_DIRNAME / KIT_PROGRESS_DIRNAME / f"{kit_id}.json"


def write_kit_progress(
    workspace_dir: str | Path,
    kit_id: str,
    *,
    planned: Iterable[Mapping[str, Any]],
    skipped: Iterable[Mapping[str, Any]],
    ready: Iterable[str],
) -> None:
    """Write (replace) the progress record. Best-effort: never raises."""
    path = kit_progress_path(workspace_dir, kit_id)
    if path is None:
        return
    record = {
        "version": 1,
        "kit_id": kit_id,
        "planned": [
            {"slug": str(item.get("slug") or ""), "title": str(item.get("title") or "")}
            for item in planned
        ],
        "skipped": manifest_skipped({"skipped": list(skipped)}),
        "ready": sorted({str(slug) for slug in ready if slug}),
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        return


def read_kit_progress(workspace_dir: str | Path, kit_id: str) -> Optional[dict[str, Any]]:
    """The progress record of ``kit_id``, or ``None`` when absent or unreadable."""
    path = kit_progress_path(workspace_dir, kit_id)
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def remove_kit_progress(workspace_dir: str | Path, kit_id: str) -> None:
    """Remove the progress record once the kit has settled. Never raises."""
    path = kit_progress_path(workspace_dir, kit_id)
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return
