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
    "REASON_NO_PASSWORD_POPULATION",
    "REASON_NO_CONTROL_AREA_MAPPED",
    "REASON_NO_FRAMEWORK_SELECTED",
    "COVERAGE_NO_FRAMEWORK_REASON",
    "plan_kit_documents",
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
#: Why the AD Control Coverage Report is not in a kit when no compliance
#: framework was selected — there is nothing to map controls against.
COVERAGE_NO_FRAMEWORK_REASON = (
    "No compliance framework was selected, so there are no controls for the coverage report to map."
)

#: Stable machine codes for a not-produced document, carried in the manifest's
#: skip records beside the client-facing reason so an integrator can branch on
#: the cause without parsing the prose.
REASON_NO_FRAMEWORK_SELECTED = "no_framework_selected"
REASON_NO_CONTROL_AREA_MAPPED = "no_control_area_mapped"
REASON_NO_PASSWORD_POPULATION = "no_password_population"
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


def kit_skip_record(slug: str, title: str, reason: str, reason_code: str = "") -> dict[str, str]:
    """One document a kit leaves out: which, why (client-facing English), and a code.

    ``reason_code`` is a stable machine token (``REASON_*``) so an integrator can
    branch on the cause without parsing the prose; empty when not classified.
    """
    record = {"slug": str(slug), "title": str(title), "reason": str(reason)}
    if reason_code:
        record["reason_code"] = str(reason_code)
    return record


#: The two conditional kit documents and the facts their production depends on.
#: ``plan_kit_documents`` is the pure SSOT both the CLI (``adscan deliver``) and
#: the web (the new-scan form and the kit view) call so a "requested but not
#: produced" document is decided ONE way and declared, never silently omitted.
_ALWAYS = ("executive-report", "technical-report", "playbook")


def plan_kit_documents(
    requested: Iterable[str],
    *,
    framework_selected: Optional[bool],
    control_area_mapped: Optional[bool],
    password_population_read: Optional[bool],
) -> dict[str, Any]:
    """Which requested documents a scan can produce, and why not for the rest.

    Each fact is ``True`` / ``False`` / ``None`` (not known yet, e.g. the web
    form before the scan runs). A document whose fact is ``None`` is planned as
    pending; a document ruled out by a ``False`` fact is reported not-produced
    with its reason. ``executive-report``, ``technical-report`` and ``playbook``
    are always produced when requested.

    Returns ``{"produce": [...slugs...], "not_produced": [...skip records...]}``.
    """
    want = [str(s).strip() for s in requested if str(s).strip()]
    produce: list[str] = []
    skipped: list[dict[str, str]] = []
    for slug in want:
        if slug in _ALWAYS:
            produce.append(slug)
        elif slug == "coverage-matrix":
            if framework_selected is False:
                skipped.append(
                    kit_skip_record(slug, "AD Control Coverage Report",
                                    COVERAGE_NO_FRAMEWORK_REASON, REASON_NO_FRAMEWORK_SELECTED)
                )
            elif control_area_mapped is False:
                skipped.append(
                    kit_skip_record(slug, "AD Control Coverage Report",
                                    COVERAGE_NOT_PRODUCED_REASON, REASON_NO_CONTROL_AREA_MAPPED)
                )
            else:
                produce.append(slug)
        elif slug == "password-hygiene":
            if password_population_read is False:
                skipped.append(
                    kit_skip_record(slug, "AD Password Hygiene Report",
                                    PASSWORD_HYGIENE_NOT_PRODUCED_REASON, REASON_NO_PASSWORD_POPULATION)
                )
            else:
                produce.append(slug)
        else:
            produce.append(slug)
    return {"produce": produce, "not_produced": skipped}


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
