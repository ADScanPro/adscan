"""Report versions that password recovery owes a scan (spec 2026-12-09 sections 5.6 and 16).

A scan's report is written at scan end, never held for password recovery. When
recovery was still running then (jobs of the workspace's store, run by the
password recovery service), the report says so through the ``resource_coverage``
SSOT, and the platform owes that scan ONE new report version once every one of
those jobs has settled (founder decision 16(1)). A Tier 0 password recovered
before then does not issue a version on its own: it raises a notification that
offers to generate one now.

This module keeps that debt, per workspace, in
``<workspace>/password_recovery/report_versions.json`` (metadata, never a
secret: job keys, account names, the kit id issued), and decides from the job
store when it is due. Who writes:

* the platform worker, at the end of a scan's task, once the run is promoted
  (:func:`record_scan`): the open jobs the report states as continuing. Only the
  LATEST scan of a workspace is owed a version (spec 5.6): recording a scan
  supersedes the earlier scans still waiting.
* the worker's periodic tick (:func:`evaluate`, :func:`mark_issued`,
  :func:`mark_tier0_notified`).

The backend reads the same file to raise the notifications
(``notification_sources.password_recovery_versions``). Stdlib only: the
engine, the worker and the backend import it.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Mapping

from adscan_core import password_recovery_store as prs

VERSIONS_FILENAME = "report_versions.json"
VERSIONS_SCHEMA = "adscan.password_recovery_report_versions/1"
#: The service's per-workspace status (``password_recovery.service``).
SERVICE_FILENAME = "service.json"

STATE_WAITING = "waiting"
STATE_ISSUED = "issued"
STATE_SUPERSEDED = "superseded"

_TIER0 = frozenset({"tier0_direct", "tier0_escalation_capable"})
#: A job stopped because a person asked (``password_recovery.service``).
STOP_BY_PERSON = "stopped_by_person"

#: The continuation vocabulary the report-version change note is worded from
#: (``adscan_core.scan_continuation``), mirrored to keep this module light.
_STATE_FINISHED = "finished"
_STATE_STOPPED = "stopped"
_END_OPERATOR_STOP = "operator_stop"
_END_ENDED_EARLY = "ended_early"

_KIT_NAMESPACE = uuid.UUID("6f1d4c52-9a7e-4f0b-8c1e-2b3d4e5f6a70")


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def versions_path(workspace_root: str | os.PathLike[str]) -> Path:
    return Path(workspace_root) / prs.STORE_DIRNAME / VERSIONS_FILENAME


def read_versions(workspace_root: str | os.PathLike[str]) -> dict[str, Any]:
    """The workspace's record (``{"schema", "scans": {scan id: entry}}``), empty when none."""
    try:
        with open(versions_path(workspace_root), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    scans = data.get("scans")
    data["scans"] = scans if isinstance(scans, dict) else {}
    data["schema"] = VERSIONS_SCHEMA
    return data


def _write_versions(workspace_root: str | os.PathLike[str], data: Mapping[str, Any]) -> None:
    path = versions_path(workspace_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(data), handle, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def version_kit_id(scan_id: str) -> str:
    """The id of the one kit version recovery issues for ``scan_id``.

    Deterministic, so a tick that created the kit and died before recording it
    finds it on the next tick instead of issuing a second one.
    """
    return str(uuid.uuid5(_KIT_NAMESPACE, f"password-recovery-version|{scan_id}"))


def record_scan(workspace_root: str | os.PathLike[str], scan_id: str) -> dict[str, Any] | None:
    """Record, at a scan's end, the open jobs its report states as continuing.

    Supersedes every earlier scan of the workspace still waiting (spec 5.6:
    the version goes to the latest scan; earlier reports are history). Returns
    the new entry, or ``None`` when no job was open (nothing is owed).
    """
    scan = str(scan_id or "").strip()
    if not scan:
        return None
    jobs = prs.RecoveryStore(workspace_root).open_jobs()
    data = read_versions(workspace_root)
    changed = False
    for other, entry in data["scans"].items():
        if other != scan and isinstance(entry, dict) and entry.get("state") == STATE_WAITING:
            entry["state"] = STATE_SUPERSEDED
            entry["superseded_by"] = scan
            changed = True
    created: dict[str, Any] | None = None
    if jobs:
        created = {
            "state": STATE_WAITING,
            "keys": sorted({str(job["key"]) for job in jobs}),
            "recorded_at": _now(),
            "tier0_recovered": [],
        }
        data["scans"][scan] = created
        changed = True
    if changed:
        _write_versions(workspace_root, data)
    return created


@dataclass
class Due:
    """What one waiting scan is owed now."""

    scan_id: str
    #: Every job settled: issue the version.
    settled: bool = False
    #: The Tier 0 accounts recovered and applied since the last notification:
    #: ``[{"key", "account", "domain", "privilege_tier"}]``.
    tier0_recovered: list[dict[str, Any]] = field(default_factory=list)
    #: The outcome, in the continuation summary's terms (``change_note``).
    summary: dict[str, Any] = field(default_factory=dict)
    state: str = _STATE_FINISHED
    end_reason: str | None = None

    def continuation_row(self) -> dict[str, Any]:
        """The outcome as a continuation row, so the existing change note words it."""
        return {"state": self.state, "end_reason": self.end_reason, "summary": dict(self.summary)}


def _service_status(workspace_root: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        with open(Path(workspace_root) / prs.STORE_DIRNAME / SERVICE_FILENAME, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _awaiting_apply(workspace_root: str | os.PathLike[str]) -> bool:
    """Whether recoveries the service settled may still wait in the outbox.

    Read from the service's status (the outbox itself is sealed on the
    appliance). Only a quantum that could not take the workspace's history
    leaves ``pending_apply`` set; no status at all means no service touched it.
    """
    return bool(_service_status(workspace_root).get("pending_apply", False))


def _summarize(jobs: list[dict[str, Any]], total: int) -> tuple[dict[str, Any], str, str | None]:
    recovered = [j for j in jobs if j.get("state") == prs.STATE_RECOVERED]
    exhausted = [j for j in jobs if j.get("state") == prs.STATE_EXHAUSTED]
    stopped = [j for j in jobs if j.get("state") == prs.STATE_STOPPED]
    summary = {
        "accounts": total,
        "recovered": len(recovered),
        "tier0_recovered": sum(1 for j in recovered if j.get("privilege_tier") in _TIER0),
        "accounts_complete": len(recovered) + len(exhausted),
    }
    if not stopped:
        return summary, _STATE_FINISHED, None
    if any(str(j.get("stop_reason") or "") == STOP_BY_PERSON for j in stopped):
        return summary, _STATE_STOPPED, _END_OPERATOR_STOP
    return summary, _STATE_STOPPED, _END_ENDED_EARLY


def evaluate(workspace_root: str | os.PathLike[str]) -> list[Due]:
    """What every waiting scan of the workspace is owed now. Pure read.

    A version is due when every job the scan recorded has settled (a job the
    store no longer holds counts as settled) and no recovery waits to be
    applied, so the version renders what was recovered. A Tier 0 recovery is
    reported once, after it was applied.
    """
    data = read_versions(workspace_root)
    store = prs.RecoveryStore(workspace_root)
    pending_apply = _awaiting_apply(workspace_root)
    out: list[Due] = []
    for scan_id, entry in sorted(data["scans"].items()):
        if not isinstance(entry, dict) or entry.get("state") != STATE_WAITING:
            continue
        keys = [str(k) for k in entry.get("keys") or [] if str(k)]
        jobs = [job for job in (store.read_job(k) for k in keys) if job is not None]
        open_left = any(job.get("state") in prs.OPEN_STATES for job in jobs)
        summary, state, end_reason = _summarize(jobs, len(keys))
        due = Due(scan_id=scan_id, summary=summary, state=state, end_reason=end_reason)
        if not pending_apply:
            notified = {str(k) for k in entry.get("tier0_recovered") or []}
            due.tier0_recovered = [
                {
                    "key": str(job["key"]),
                    "account": str(job.get("account") or ""),
                    "domain": str(job.get("domain") or ""),
                    "privilege_tier": job.get("privilege_tier"),
                }
                for job in jobs
                if job.get("state") == prs.STATE_RECOVERED
                and job.get("privilege_tier") in _TIER0
                and str(job["key"]) not in notified
            ]
            due.settled = not open_left
        if due.settled or due.tier0_recovered:
            out.append(due)
    return out


def _update_entry(workspace_root: str | os.PathLike[str], scan_id: str, **fields: Any) -> None:
    data = read_versions(workspace_root)
    entry = data["scans"].get(str(scan_id))
    if not isinstance(entry, dict):
        return
    entry.update(fields)
    _write_versions(workspace_root, data)


def mark_issued(
    workspace_root: str | os.PathLike[str],
    scan_id: str,
    *,
    kit_id: str | None,
    version: int | None,
    summary: Mapping[str, Any] | None = None,
    hygiene_included: bool = False,
    outcome_text: str = "",
) -> None:
    """Record that the owed version was issued (``kit_id`` ``None``: the scan had no report).

    ``outcome_text`` is the clause the version's change note states (what
    recovery reached), kept so the console's notification says the same.
    """
    _update_entry(
        workspace_root,
        scan_id,
        state=STATE_ISSUED,
        issued_at=_now(),
        kit_id=kit_id,
        version=version,
        summary=dict(summary or {}),
        hygiene_included=bool(hygiene_included),
        outcome_text=str(outcome_text or ""),
    )


def mark_tier0_notified(
    workspace_root: str | os.PathLike[str], scan_id: str, recovered: list[Mapping[str, Any]]
) -> None:
    """Record the Tier 0 recoveries the backend now announces (account names, never a password)."""
    data = read_versions(workspace_root)
    entry = data["scans"].get(str(scan_id))
    if not isinstance(entry, dict) or not recovered:
        return
    keys = list(entry.get("tier0_recovered") or [])
    events = list(entry.get("tier0_events") or [])
    for item in recovered:
        key = str(item.get("key") or "")
        if not key or key in keys:
            continue
        keys.append(key)
        events.append(
            {
                "key": key,
                "account": str(item.get("account") or ""),
                "domain": str(item.get("domain") or ""),
                "privilege_tier": item.get("privilege_tier"),
                "at": _now(),
            }
        )
    entry["tier0_recovered"] = keys
    entry["tier0_events"] = events
    _write_versions(workspace_root, data)


__all__ = (
    "Due",
    "STATE_ISSUED",
    "STATE_SUPERSEDED",
    "STATE_WAITING",
    "VERSIONS_FILENAME",
    "VERSIONS_SCHEMA",
    "evaluate",
    "mark_issued",
    "mark_tier0_notified",
    "read_versions",
    "record_scan",
    "version_kit_id",
    "versions_path",
)
