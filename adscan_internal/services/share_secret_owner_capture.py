"""Capture the NTFS OWNER of a share file that held a secret (hop 1).

The owner of the file a secret was found in is one more signal for who the
secret belongs to. It is read with ONE ``QueryInfo(OWNER_SECURITY_INFORMATION)``
per SECRET-BEARING file only (never per listed file): after the share review has
flagged which files hold secrets, this re-opens exactly those files over a single
aiosmb connection per host and reads the owner SID from the security descriptor.

Two halves, split so the I/O-free one is unit-testable:

  * :func:`extract_owner_sid` — pure: pull the owner SID string out of a parsed
    winacl ``SECURITY_DESCRIPTOR`` (what ``SMBFile.get_security_descriptor``
    returns, already asking for the OWNER information).
  * :func:`capture_secret_file_owner_sids` — opens one connection per host and
    reads each file's owner SID sequentially (one DCE-RPC/SMB operation in flight
    per connection, per the aiosmb single-connection rule). Best-effort: it never
    raises and never blocks the credential pipeline.

Resolving the SID to an account, and rejecting a group or well-known SID, is the
caller's job through the account-population SID map (a group / ``BUILTIN`` /
well-known SID is simply absent from the user population, so it is never an owner
hint). This module only reads the raw owner SID off the wire.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception
from adscan_core.reporting.share_file_identity import share_file_key


def _host_in_scope(shell: Any, *, host: str, domain: str) -> bool:
    """Ask the engagement scope SSOT whether ``host`` may be opened over SMB."""
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            Contact,
            require_host_in_scope,
        )
        from adscan_internal.services.engagement_scope_targets import (  # noqa: PLC0415
            prepare_targets_for_scope,
        )

        # A direct caller may not have told the session about this host yet.
        prepare_targets_for_scope(shell, [host], domain=domain or None)
        return require_host_in_scope(
            shell,
            host=host,
            surface="share_secret_owner_capture",
            what="the owner read of a share file that held a secret",
            domain=domain or None,
            contact=Contact("smb"),
        )
    except Exception as exc:  # noqa: BLE001 - an unanswered scope check never opens the host
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def extract_owner_sid(security_descriptor: Any) -> Optional[str]:
    """Return the owner SID string of a parsed winacl security descriptor.

    ``None`` when the descriptor is missing or carries no owner. Pure, so a
    fabricated ``SECURITY_DESCRIPTOR`` exercises it without a live host.
    """
    if security_descriptor is None:
        return None
    owner = getattr(security_descriptor, "Owner", None)
    if owner is None:
        return None
    text = str(owner).strip()
    return text or None


async def _read_file_owner_sid(connection: Any, unc: str) -> Optional[str]:
    """Open one file over the live connection and read its owner SID.

    Sequential by construction: the caller awaits this fully for one file before
    the next, so only one operation is ever in flight on the connection.
    """
    from aiosmb.commons.interfaces.file import SMBFile  # noqa: PLC0415

    smb_file = SMBFile.from_uncpath(unc)
    sd_object, err = await smb_file.get_security_descriptor(connection)
    if err is not None:
        return None
    return extract_owner_sid(sd_object)


async def capture_secret_file_owner_sids(
    *,
    host: str,
    uncs: list[str],
    open_connection: Callable[[str], Any],
    read_owner_sid: Callable[[Any, str], Awaitable[Optional[str]]] = _read_file_owner_sid,
    shell: Any = None,
    domain: str = "",
) -> dict[str, str]:
    """Owner SID per secret-bearing file on one host, keyed by file identity.

    ``open_connection(host)`` is an async context manager yielding a live aiosmb
    machine (``.connection``) — injected so the orchestration is testable with a
    fake. With a ``shell``, the host is asked of the engagement scope SSOT
    (``require_host_in_scope``) before the connection opens; a host outside the
    scope is never contacted. Each file is read sequentially over that ONE
    connection. Returns ``{share_file_key(unc): owner_sid}`` for the files whose
    owner was read; files that could not be read are simply absent. Never raises.
    """
    owners: dict[str, str] = {}
    wanted = [str(u or "").strip() for u in uncs if str(u or "").strip()]
    if not host or not wanted:
        return owners
    if shell is not None and not _host_in_scope(shell, host=host, domain=domain):
        return owners
    try:
        async with open_connection(host) as machine:
            connection = getattr(machine, "connection", None) or machine
            for unc in wanted:
                try:
                    sid = await read_owner_sid(connection, unc)
                except Exception as exc:  # noqa: BLE001 - one file never aborts the rest
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
                    sid = None
                if sid:
                    owners[share_file_key(unc)] = sid
    except Exception as exc:  # noqa: BLE001 - owner capture is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return owners


__all__ = (
    "extract_owner_sid",
    "capture_secret_file_owner_sids",
)
