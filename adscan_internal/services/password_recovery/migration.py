"""Migrate today's password-recovery continuation into the recovery store (spec section 10).

A scan run before the service existed parked its unfinished cracks
``handed_over`` in ``background_jobs.json`` and recorded a ``password_recovery``
continuation in ``scan_continuations.json``. Each parked crack becomes store
jobs through the same recording seam an enqueue uses
(``routing.record_jobs_for_hash_file``), running as the scan that handed it
over so the passes that scan finished stay counted; the continuation then ends
``stopped`` with the reason ``continued_by_service``, and the parked record is
settled. Idempotent: a migrated continuation is no longer open.
"""

from __future__ import annotations

import os
from typing import Any

from adscan_core import scan_continuation as sc
from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.password_recovery import routing

_CRACKING_KIND = "cracking"


def _hash_file(workspace_dir: str, hash_ref: str) -> str:
    if not hash_ref:
        return ""
    return hash_ref if os.path.isabs(hash_ref) else os.path.join(workspace_dir, hash_ref)


def migrate_continuations(shell: Any, *, only: str | None = None) -> int:
    """Move the workspace's open password-recovery continuations into the store.

    ``only`` limits it to one continuation id. Returns how many continuations
    were ended. Never raises: a continuation that cannot be migrated stays open
    for the next attempt.
    """
    workspace_dir = str(getattr(shell, "current_workspace_dir", "") or "")
    if not workspace_dir:
        return 0
    try:
        entries = sc.open_continuations(workspace_dir, kind=sc.PASSWORD_RECOVERY)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0
    if only:
        entries = [e for e in entries if str(e.get("id") or "") == str(only)]
    if not entries:
        return 0
    from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
        get_or_create_registry,
    )
    from adscan_internal.services.credential_ledger_state import adopt_scan_id  # noqa: PLC0415

    registry = get_or_create_registry(shell)
    ended = 0
    for entry in entries:
        cid = str(entry.get("id") or "")
        try:
            wanted = {str(j) for j in entry.get("job_ids") or []}
            records = [r for r in registry.handed_over(kind=_CRACKING_KIND) if str(r.get("id")) in wanted]
            migrated = 0
            for record in records:
                handover = dict(record.get("handover") or {})
                hash_file = _hash_file(workspace_dir, str(handover.get("hash_ref") or ""))
                keys: list[str] = []
                if hash_file and os.path.isfile(hash_file):
                    adopt_scan_id(shell, str(handover.get("ledger_scan_id") or ""))
                    keys = routing.record_jobs_for_hash_file(
                        shell,
                        domain=str(handover.get("domain") or ""),
                        hash_file=hash_file,
                        mode=str(handover.get("mode") or ""),
                        effort=str(handover.get("effort") or ""),
                        capture_origin=str(handover.get("capture_origin") or ""),
                    )
                migrated += 1 if keys else 0
                registry.resume_handed_over(
                    str(record.get("id")),
                    state="done" if keys else "stopped",
                    note={"continued_by": "password_recovery_service", "store_keys": keys},
                )
            sc.update_continuation(
                workspace_dir,
                cid,
                state=sc.STATE_STOPPED,
                end_reason=(
                    sc.END_REASON_CONTINUED_BY_SERVICE if migrated or not records else sc.END_REASON_ENDED_EARLY
                ),
            )
            ended += 1
            print_info_debug(f"password-recovery: continuation {cid} migrated ({migrated} crack(s))")
        except Exception as exc:  # noqa: BLE001 - left open for the next attempt
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    return ended


def has_open_continuation(workspace_dir: str | os.PathLike[str]) -> bool:
    """Whether a workspace still holds a password-recovery continuation to migrate."""
    try:
        return bool(sc.open_continuations(workspace_dir, kind=sc.PASSWORD_RECOVERY))
    except Exception:  # noqa: BLE001 - an unreadable manifest is not migrated
        return False


def run_recover_passwords_alias(
    shell: Any,
    *,
    continuation_id: str | None = None,
    service_running: Any = None,
    run: Any = None,
) -> int:
    """The engine verb ``recover_passwords`` for one release (spec section 9).

    It moves the continuation into the store, then, unless the machine's
    password recovery service holds the device (it resumes the workspace on
    its own), runs the store's recovery in the foreground. The platform
    worker's queued continuation and the service's start-up migration converge
    here: whichever runs first ends the continuation. Returns how many
    continuations were moved.
    """
    from adscan_core.rich_output import print_info  # noqa: PLC0415
    from adscan_internal.services.password_recovery import recover as runner  # noqa: PLC0415
    from adscan_internal.services.password_recovery import service  # noqa: PLC0415

    moved = migrate_continuations(shell, only=continuation_id)
    held = service.machine_lock_held if service_running is None else service_running
    if held():
        if moved:
            print_info("Password recovery moved to this machine's password recovery service, which continues it.")
        return moved
    if run is not None:
        run(shell)
        return moved
    runner.print_outcome(runner.run_store_recovery(shell))
    return moved


__all__ = ["has_open_continuation", "migrate_continuations", "run_recover_passwords_alias"]
