"""Ledger-only reverters for the Group Policy plant and the accounts and tasks it leaves.

The Group Policy immediate-task technique records every piece of its plant
write-ahead (the SYSVOL directories and ``ScheduledTasks.xml``, ``gpt.ini``,
the GPO's version attributes), the administrator its task creates and the task
that forces a policy refresh. Their undo used to exist only inside the session
that planted them (closures over the live connection and the plant's state), so
a session that died left them as manual items with instructions, never retried.

Every record carries what its undo needs: the UNC path, the original
``gpt.ini`` bytes, the original version and extension names, the account name
and scope, the task name and host. Each reverter here rebuilds the undo from
the record alone and runs it through the shared revert precedence
(``run_revert_with_precedence``: client cleanup account, verified privileged
account), deleting or restoring AND re-reading, so only a confirmed revert
settles ``reverted_confirmed``. The acting principal's secret is never stored,
so it is not a candidate here.
"""

from __future__ import annotations

import base64
from typing import Any, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

__all__ = ["GPO_LEDGER_KINDS", "revert_gpo_ledger_entry"]

KIND_DIR = "gpo_sysvol_dir_created"
KIND_FILE = "gpo_sysvol_file_created"
KIND_GPT = "gpo_gpt_ini_modified"
KIND_LDAP = "gpo_ldap_attribute_modified"
KIND_USER = "user_created"
KIND_FORCE_REFRESH = "gpo_force_refresh_task"

#: The kinds :func:`revert_gpo_ledger_entry` undoes from the record alone.
GPO_LEDGER_KINDS = frozenset({KIND_DIR, KIND_FILE, KIND_GPT, KIND_LDAP, KIND_USER, KIND_FORCE_REFRESH})


def _detail(entry: dict[str, Any]) -> dict[str, Any]:
    detail = entry.get("detail")
    return detail if isinstance(detail, dict) else {}


def _dc(shell: Any, domain: str) -> tuple[str, str]:
    from adscan_internal.models.domain import resolve_dc_fqdn, resolve_dc_ip  # noqa: PLC0415

    record = (getattr(shell, "domains_data", None) or {}).get(domain) or {}
    return str(resolve_dc_ip(record) or ""), str(resolve_dc_fqdn(record, target_domain=domain) or "")


def _host_address(shell: Any, host: str, domain: str) -> str:
    try:
        from adscan_internal.services.host_address_resolver import (  # noqa: PLC0415
            resolve_host_address,
        )

        resolved = resolve_host_address(
            shell, host=host, domain=domain, allow_operator_prompt=False
        )
        return str(getattr(resolved, "resolved_ip", None) or host)
    except Exception:  # noqa: BLE001 - the transport resolves a name itself
        return host


def _plan(
    shell: Any, entry: dict[str, Any]
) -> Optional[tuple[Callable[[Any], tuple[bool, Optional[str]]], str, str, str]]:
    """``(revert_and_confirm, verification_method, instructions, description)``."""
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.async_bridge import run_async_sync  # noqa: PLC0415
    from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
        VERIFY_FILE_CONTENT,
        VERIFY_GPO_VERSION,
        VERIFY_SMB_PATH,
    )

    kind = str(entry.get("kind") or "")
    detail = _detail(entry)
    domain = str(entry.get("domain") or "")
    target = str(entry.get("target") or "")
    instructions = _tax.remediation_for_entry(entry)
    dc_ip, dc_fqdn = _dc(shell, domain)

    def _smb(candidate: Any) -> Any:
        return candidate.smb_config(target_ip=dc_ip, target_hostname=dc_fqdn, kdc_ip=dc_ip)

    if kind in (KIND_DIR, KIND_FILE):
        from adscan_internal.services.smb_transport import (  # noqa: PLC0415
            remove_unc_path_confirmed,
        )

        directory = kind == KIND_DIR
        return (
            lambda c: remove_unc_path_confirmed(_smb(c), target, directory=directory),
            VERIFY_SMB_PATH,
            instructions,
            "SYSVOL directory removal" if directory else "SYSVOL file removal",
        )
    if kind == KIND_GPT:
        raw = str(detail.get("old_bytes_b64") or "")
        if not raw:
            return None
        original = base64.b64decode(raw)
        from adscan_internal.services.smb_transport import (  # noqa: PLC0415
            read_unc_file_bytes,
            smb_machine_with_fallback,
            upload_unc_file_bytes,
        )

        def _restore(candidate: Any) -> tuple[bool, Optional[str]]:
            async def _run() -> tuple[bool, Optional[str]]:
                async with smb_machine_with_fallback(_smb(candidate)) as machine:
                    await upload_unc_file_bytes(machine, target, original)
                    current = await read_unc_file_bytes(machine, target)
                if bytes(current) == original:
                    return True, None
                return False, "the re-read gpt.ini differs from the original"

            return run_async_sync(_run())

        return _restore, VERIFY_FILE_CONTENT, instructions, "gpt.ini restore"
    if kind == KIND_LDAP:
        if "old_versionNumber" not in detail:
            return None
        old_version = int(detail.get("old_versionNumber") or 0)
        old_extensions = detail.get("old_gPCMachineExtensionNames")
        from adscan_internal.services.gpo_immediate_task_service import (  # noqa: PLC0415
            _ldap_modify_versions,
            _ldap_read_versions,
        )

        def _restore_ldap(candidate: Any) -> tuple[bool, Optional[str]]:
            config = candidate.ldap_config(dc_ip=dc_ip, dc_fqdn=dc_fqdn)

            async def _run() -> tuple[bool, Optional[str]]:
                await _ldap_modify_versions(
                    ldap_config=config, gpo_dn=target, version=old_version,
                    extensions=old_extensions,
                )
                version, extensions = await _ldap_read_versions(ldap_config=config, gpo_dn=target)
                if version != old_version:
                    return False, f"versionNumber reads {version}, expected {old_version}"
                if old_extensions is not None and (extensions or "") != old_extensions:
                    return False, "gPCMachineExtensionNames does not match the original"
                return True, None

            return run_async_sync(_run())

        return _restore_ldap, VERIFY_GPO_VERSION, instructions, "GPO version restore"
    if kind == KIND_USER:
        from adscan_internal.services.cleanup_verification import (  # noqa: PLC0415
            VERIFY_ACCOUNT_DELETED,
        )
        from adscan_internal.services.native_account_cleanup import (  # noqa: PLC0415
            delete_minted_account_as,
        )

        username = str(detail.get("username") or detail.get("target_object") or target)
        if "scope" in detail:
            scope = str(detail.get("scope") or "")
        else:
            scope = "domain" if detail.get("is_dc_target") else "local"
        host = str(detail.get("host") or detail.get("target_host") or "")
        if not username or (scope == "local" and not host):
            return None
        address = _host_address(shell, host, domain) if scope == "local" else host
        return (
            lambda c: delete_minted_account_as(
                getattr(shell, "domains_data", None) or {}, c, domain=domain,
                host=address, username=username, scope=scope,
            ),
            VERIFY_ACCOUNT_DELETED,
            instructions,
            "Created account deletion",
        )
    if kind == KIND_FORCE_REFRESH:
        host = str(detail.get("host") or "")
        task_name = str(detail.get("task_name") or "")
        if not host or not task_name:
            return None
        from adscan_internal.cli.gpo_abuse_handler import (  # noqa: PLC0415
            _force_task_remove_and_confirm,
        )

        address = _host_address(shell, host, domain)
        return (
            lambda c: run_async_sync(_force_task_remove_and_confirm(address, host, task_name, c)),
            "scheduled_task_list_reread",
            instructions,
            "Forced-refresh task removal",
        )
    return None


def revert_gpo_ledger_entry(
    shell: Any, *, ledger: Any, entry: dict[str, Any], exclude: tuple[str, ...] = ()
) -> bool:
    """Undo one Group Policy plant record from the ledger alone; True when confirmed.

    The final pass's dispatcher for :data:`GPO_LEDGER_KINDS`. A record missing
    what its undo needs is left for the pass to settle manual. Never raises.
    """
    from adscan_internal.services import cleanup_taxonomy as _tax  # noqa: PLC0415
    from adscan_internal.services.revert_credentials import (  # noqa: PLC0415
        KIND_CCACHE,
        KIND_NT_HASH,
        KIND_PASSWORD,
        run_revert_with_precedence,
    )

    change_id = str(entry.get("change_id") or "")
    try:
        plan = _plan(shell, entry)
        if plan is None or not change_id:
            return False
        revert_and_confirm, verification, instructions, description = plan
        result = run_revert_with_precedence(
            shell,
            ledger=ledger,
            change_id=change_id,
            domain=str(entry.get("domain") or ""),
            purpose=str(entry.get("kind") or ""),
            revert_and_confirm=revert_and_confirm,
            verification_method=verification,
            manual_instructions=instructions,
            object_dn=str(entry.get("target") or ""),
            exclude=exclude,
            supported_kinds=(KIND_PASSWORD, KIND_NT_HASH, KIND_CCACHE),
            description=description,
        )
        if getattr(result, "confirmed", False):
            return True
        refreshed = ledger.get_change(change_id) or {}
        return str(refreshed.get("revert_status") or "") == _tax.STATUS_REVERTED_CONFIRMED
    except Exception as exc:  # noqa: BLE001 - one record never blocks the pass
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False
