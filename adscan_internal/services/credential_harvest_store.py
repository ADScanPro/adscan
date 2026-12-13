"""Durable ``credential_harvest.json`` workspace artifact.

Single source of truth for the persisted view of every harvested principal
across all four surfaces (poisoning, spraying, kerberoasting, AS-REP
roasting). The CLI panel renders from this file; the PDF report and the web
dashboard (a documented follow-on — see
docs/superpowers/specs/2026-07-07-cracking-job-and-credential-harvest-design.md
§ Data flow) ingest the SAME artifact, so this is the one place the schema is
defined.

Mirrors the JSON-persistence pattern of
``adscan_internal.services.background_jobs.registry`` (best-effort read,
corrupt-file resilience via ``read_json_file``, stable
``write_json_file`` formatting).
"""
from __future__ import annotations

import os
from typing import Any

from adscan_core import telemetry
from adscan_core.workspace_sealing import SealingKeyUnavailable, WorkspaceSealedError, sealing_active
from adscan_internal.services.credential_harvest_record import HarvestedPrincipal
from adscan_internal.workspaces.io import read_json_file, write_json_file
from adscan_core.rich_output import print_exception

HARVEST_ARTIFACT_FILENAME = "credential_harvest.json"
_SCHEMA_VERSION = "1.0"


def _artifact_path(shell: Any) -> str | None:
    workspace_dir = getattr(shell, "current_workspace_dir", None)
    if not workspace_dir:
        return None
    return os.path.join(str(workspace_dir), HARVEST_ARTIFACT_FILENAME)


def load_harvest_records(shell: Any) -> list[HarvestedPrincipal]:
    """Load every persisted harvested principal.

    Never raises, except :class:`WorkspaceSealedError` for a sealed record this
    process cannot open (a sealed store is never read as an empty one).
    """
    path = _artifact_path(shell)
    if not path or not os.path.exists(path):
        return []
    try:
        raw = read_json_file(path)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return []
    principals = raw.get("principals") if isinstance(raw, dict) else None
    if not isinstance(principals, list):
        return []
    # ``secret`` is sealed on the Enterprise appliance; opened here, in memory.
    return [
        HarvestedPrincipal.from_dict(_secret_mapped(entry, opening=True))
        for entry in principals
        if isinstance(entry, dict)
    ]


def _secret_mapped(entry: dict[str, Any], *, opening: bool) -> dict[str, Any]:
    from adscan_core import workspace_sealing as sealing

    value = entry.get("secret")
    if not isinstance(value, str) or not value:
        return entry
    mapped = (
        sealing.open_value(value, sealing.CTX_HARVEST)
        if opening
        else sealing.seal_value(value, sealing.CTX_HARVEST)
    )
    return {**entry, "secret": mapped}


def append_harvest_records(shell: Any, records: list[HarvestedPrincipal]) -> None:
    """Upsert ``records`` into the workspace artifact, keyed by (domain, username).

    A record for a principal already present overwrites the stored one (the
    newest harvest event — e.g. a fresh crack, or a stronger tier/reach signal
    from a later scan phase — wins). Best-effort: any I/O or serialization
    failure is telemetered and swallowed, never raised, so a persistence
    failure never blocks the harvesting surface that called this.
    """
    if not records:
        return
    path = _artifact_path(shell)
    if not path:
        return
    try:
        existing = load_harvest_records(shell)
        by_key: dict[tuple[str, str], HarvestedPrincipal] = {
            (rec.domain.strip().lower(), rec.username.strip().lower()): rec
            for rec in existing
        }
        for record in records:
            key = (record.domain.strip().lower(), record.username.strip().lower())
            by_key[key] = record
        payload = {
            "schema": _SCHEMA_VERSION,
            "principals": [
                _secret_mapped(rec.to_dict(), opening=False) if sealing_active() else rec.to_dict()
                for rec in by_key.values()
            ],
        }
        os.makedirs(os.path.dirname(path), exist_ok=True)
        write_json_file(path, payload)
    except (SealingKeyUnavailable, WorkspaceSealedError):
        # Never swallowed: losing a record silently, or writing it in clear, are
        # both worse than stopping the run.
        raise
    except Exception as exc:  # noqa: BLE001 — persistence is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = [
    "HARVEST_ARTIFACT_FILENAME",
    "append_harvest_records",
    "load_harvest_records",
]
