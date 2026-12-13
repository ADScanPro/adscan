"""Native SMB share enumeration — replaces ``nxc smb --shares``.

Uses :func:`smb_machine_with_fallback` (posture-aware, auto Kerberos retry)
to drive ``SMBMachine.list_shares()`` and, for each non-IPC share,
``tree_connect()`` to read the per-share ``maximal_access`` bitmask. That
bitmask is *share-level only*: it reflects the share ACL alone, NOT the NTFS
DACL of the share root. On a hardened file server the share ACL frequently
grants Change/Write while the underlying NTFS DACL denies it, so the
share-level value over-reports WRITE (e.g. Breach's ``Users`` share reads as
READ+WRITE at the share level but is READ-only once NTFS is intersected).

For the empirically correct *effective* access (``share ∩ NTFS`` against the
caller's full token), each non-IPC share root is additionally probed with the
SMB2 MxAc create context, reusing the same live connection the enum already
holds (see :func:`query_effective_root_access_on_machine`). When MxAc returns a
definitive answer we use the effective labels; when MxAc is undetermined
(server doesn't honour it — e.g. Samba — or a non-ACCESS_DENIED open failure)
we fall back to the share-level ``maximal_access`` labels, so a server without
MxAc support never regresses. ACCESS_DENIED on the root open is a definitive
"no access" signal, not a fallback trigger.

Separately, when the connecting identity's own ``maximal_access`` already
includes ``READ_CONTROL`` — the exact right needed to read a security
descriptor — the probe also reads the folder's REAL security descriptor and
records the measured authorized-reader list (the folder's real
access-control entries, tagged ``folder_acl_only``: the share's own
permissions need SRVSVC level 502, which this probe never has) instead of
leaving that reader list at the inferred ``share_acl_only`` default. See
:func:`_resolve_measured_read_set`.

Public surface:

* :class:`NativeShareEntry`  — one share with translated permissions.
* :class:`NativeSharesResult` — list + status + error envelope.
* :func:`enumerate_shares_native` — async entry point.
* :func:`enumerate_shares_native_sync` — convenience for sync callers.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_info_debug

from adscan_internal.services.smb_transport import (
    SMBAuthError,
    SMBConfig,
    SMBConnectionError,
    SMBSigningRequiredError,
    smb_machine_with_fallback,
)
from adscan_core.rich_output import print_exception


NativeSharesStatus = Literal["ok", "denied", "error", "partial"]


# Share type values returned by SRVSVC NetrShareEnum (STYPE_*)
_STYPE_BASE_MASK = 0x0FFFFFFF
_STYPE_NAMES = {
    0: "DISK",
    1: "PRINT",
    2: "DEVICE",
    3: "IPC",
}
_STYPE_SPECIAL = 0x80000000   # admin shares like C$, ADMIN$
_STYPE_TEMPORARY = 0x40000000


def _translate_share_type(stype: Any) -> str:
    """Map an SRVSVC share type bitmask to a short, human label."""
    try:
        raw = int(stype)
    except (TypeError, ValueError):
        return "UNKNOWN"
    base = raw & _STYPE_BASE_MASK
    name = _STYPE_NAMES.get(base, f"TYPE_{base:#x}")
    flags = []
    if raw & _STYPE_SPECIAL:
        flags.append("ADMIN")
    if raw & _STYPE_TEMPORARY:
        flags.append("TEMP")
    if flags:
        return f"{name} ({','.join(flags)})"
    return name


# FileAccessMask bits relevant to share permission display.
_FILE_READ_DATA = 0x00000001
_FILE_WRITE_DATA = 0x00000002
_FILE_APPEND_DATA = 0x00000004
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_WRITE_OWNER = 0x00080000
_GENERIC_ALL = 0x10000000
_GENERIC_EXECUTE = 0x20000000
_GENERIC_WRITE = 0x40000000
_GENERIC_READ = 0x80000000


# ---------------------------------------------------------------------------
# Measured (real security-descriptor) reader-set constants
# ---------------------------------------------------------------------------
#
# The tier tokens come from the dependency-light copy SSOT
# (``adscan_core.reporting.share_credential_verification``), never from
# ``share_ntfs_verification.py`` at module level: that module lives inside the
# ``collector`` package, whose ``__init__`` pulls in the full collector stack
# (orchestrator, persistence, host/ldap collectors), and this module stays a
# light, import-cheap probe used from the guest/null-session sweep, which can
# run before any authenticated collection ever happens.
from adscan_core.reporting.share_credential_verification import (  # noqa: E402
    VERIFICATION_SHARE_ACL_ONLY as _DEFAULT_VERIFICATION,
)

# Placeholder SID handed to ``resolve_share_access`` as the "queried"
# principal. At this probe's privilege level there is only ONE genuinely
# readable security descriptor over SMB2 (SRVSVC ``NetrShareGetInfo`` level
# 502 — the true share-ACL source — requires admin rights we do not have in
# a guest/null-session sweep), so this call never needs a real identity: the
# two fields this probe actually consumes (``graph_verification`` and the
# unfiltered ``read_set``) do not depend on which SID was queried — see
# :func:`_resolve_measured_read_set`.
_READ_SET_PROBE_SID_PLACEHOLDER = "S-1-1-0"

# Small, offline SID -> friendly-name lookup for the handful of well-known
# principals that commonly appear on a share's folder DACL. This module has
# no LDAP/graph context (by design — it must work before any authenticated
# collection), so a SID outside this set is reported with an empty label;
# downstream consumers already fall back to the SID itself when no label is
# known (never fabricate a name we cannot prove).
_WELL_KNOWN_READ_SET_LABELS: Dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
}


def _translate_maximal_access(mask: Any) -> List[str]:
    """Translate a ``maximal_access`` bitmask to ADscan permission labels.

    The labels are stable, sorted, deduplicated. ``GENERIC_*`` flags imply
    the corresponding read/write rights so we collapse them.
    """
    try:
        raw = int(mask) if mask is not None else 0
    except (TypeError, ValueError):
        return []

    perms: List[str] = []

    if raw & (_GENERIC_ALL | _GENERIC_READ | _FILE_READ_DATA):
        perms.append("READ")
    if raw & (_GENERIC_ALL | _GENERIC_WRITE | _FILE_WRITE_DATA | _FILE_APPEND_DATA):
        perms.append("WRITE")
    if raw & (_GENERIC_ALL | _WRITE_DAC | _WRITE_OWNER):
        perms.append("WRITE_DAC")
    if raw & _READ_CONTROL:
        perms.append("READ_CONTROL")
    if raw & _GENERIC_EXECUTE:
        perms.append("EXECUTE")

    seen = set()
    return [p for p in perms if not (p in seen or seen.add(p))]


def _effective_access_to_labels(effective: Any) -> List[str]:
    """Translate an :class:`EffectiveAccess` (MxAc result) into permission labels.

    Mirrors :func:`_translate_maximal_access`'s label vocabulary so effective
    and share-level results are interchangeable downstream. Only called when
    ``effective.succeeded and effective.has_access``.
    """
    perms: List[str] = []
    if getattr(effective, "can_read", False):
        perms.append("READ")
    if getattr(effective, "can_write", False):
        perms.append("WRITE")
    if getattr(effective, "can_write_dac", False) or getattr(
        effective, "can_write_owner", False
    ):
        perms.append("WRITE_DAC")
    if getattr(effective, "can_read_control", False):
        perms.append("READ_CONTROL")
    seen = set()
    return [p for p in perms if not (p in seen or seen.add(p))]


def resolve_effective_share_permissions(
    *,
    maximal_labels: List[str],
    effective: Any,
) -> tuple[List[str], Optional[str]]:
    """Decide the final permission labels: effective (MxAc) with maximal fallback.

    This is the pure-logic seam for the effective-vs-share-level decision,
    isolated so it can be unit-tested with a mocked :class:`EffectiveAccess`.

    Contract:

    * ``effective is None`` (MxAc not attempted) → use ``maximal_labels``.
    * ``effective.succeeded and effective.has_access`` → use the EFFECTIVE
      labels (``share ∩ NTFS``); this is the authoritative answer.
    * ``effective.succeeded and not effective.has_access`` → the server
      definitively DENIED the root open: no access at all → empty labels
      (this is a real "no access" observation, not a fallback trigger).
    * ``not effective.succeeded`` (MxAc undetermined: unsupported / transport
      error / parse failure) → FALL BACK to ``maximal_labels`` so a server
      without MxAc support never regresses.

    Returns ``(labels, note)`` where ``note`` is an optional short marker for
    the access source (``"effective"`` / ``"effective:denied"`` /
    ``"maximal:mxac_undetermined"``) — surfaced under debug only.
    """
    if effective is None:
        return maximal_labels, None
    if getattr(effective, "succeeded", False):
        if getattr(effective, "has_access", False):
            return _effective_access_to_labels(effective), "effective"
        # Definitive deny: the caller has no effective access to the root.
        return [], "effective:denied"
    # Undetermined → fall back to the share-level value.
    return maximal_labels, "maximal:mxac_undetermined"


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass
class NativeShareEntry:
    """One discovered SMB share with translated permissions."""

    name: str
    type: str
    remark: str
    permissions: List[str] = field(default_factory=list)
    accessible: bool = True
    probe_error: Optional[str] = None
    # The MEASURED authorized-reader list — real ALLOW access-control entries
    # parsed from the folder's own security descriptor, populated only when
    # the connecting identity already held READ_CONTROL and the descriptor
    # was actually read + parsed (see :func:`_resolve_measured_read_set`).
    # Each entry is ``{"sid": str, "label": str, "mask": int}``. Empty when
    # the tier stays the INFERRED ``share_acl_only`` default.
    read_set: List[Dict[str, Any]] = field(default_factory=list)
    verification: str = _DEFAULT_VERIFICATION

    @property
    def is_writable(self) -> bool:
        return any(p in {"WRITE", "WRITE_DAC"} for p in self.permissions)

    @property
    def is_readable(self) -> bool:
        return "READ" in self.permissions

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "remark": self.remark,
            "permissions": list(self.permissions),
            "accessible": self.accessible,
            "probe_error": self.probe_error,
            "read_set": [dict(entry) for entry in self.read_set],
            "verification": self.verification,
        }


@dataclass
class NativeSharesResult:
    """Outcome of one host's share enumeration."""

    host: str
    shares: List[NativeShareEntry] = field(default_factory=list)
    status: NativeSharesStatus = "ok"
    error: Optional[str] = None

    @property
    def readable(self) -> List[NativeShareEntry]:
        return [s for s in self.shares if s.is_readable]

    @property
    def writable(self) -> List[NativeShareEntry]:
        return [s for s in self.shares if s.is_writable]

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "status": self.status,
            "error": self.error,
            "shares": [s.to_dict() for s in self.shares],
            "counts": {
                "total": len(self.shares),
                "readable": len(self.readable),
                "writable": len(self.writable),
            },
        }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


# Share names for which probing access provides no useful signal (IPC$ is the
# RPC pipe broker; refusing to tree_connect it is normal). Keeping the list
# narrow lets the operator still see READ/WRITE on admin shares like C$.
_SKIP_PROBE_NAMES = {"IPC$"}


async def _resolve_measured_read_set(
    *, machine: Any, host: str, share_name: str, maximal_access: Any
) -> tuple[List[Dict[str, Any]], str]:
    """Read the folder's real security descriptor and return the measured
    authorized-reader list, when the connecting identity already holds the
    right needed to read it.

    ``READ_CONTROL`` — already present in ``maximal_access`` whenever the
    caller can read a security descriptor at all — is the gate: only then is
    the folder root's real ACL worth attempting. Reuses the SAME live
    connection ``_probe_share_access`` already holds, sequentially (never a
    second pipe operation in flight — see the aiosmb single-connection
    concurrency rule).

    At this probe's privilege level (no SRVSVC ``NetrShareGetInfo`` level 502
    — admin-only) there is exactly ONE security descriptor reachable over
    SMB2: the share root / NTFS folder root are the same underlying
    directory object, the FOLDER's NTFS DACL. It is handed to
    ``resolve_share_access`` (the collector's own share ∩ NTFS SSOT, see
    ``share_ntfs_verification.py``) as the NTFS operand only, with no share
    operand, so the tier is ``folder_acl_only``: the reader list is the
    folder's real ACEs and the share's own permissions stay unread. Passing
    the folder DACL as both operands would tag an intersection of one object
    with itself as ``ntfs_computed`` (gate finding R53).

    Strictly BEST-EFFORT: any failure (the right absent, a transport error,
    an unparseable descriptor) falls back to the honest, NTFS-unverified
    ``share_acl_only`` tier with an empty reader set. Never raises — a
    failure here must never abort share enumeration.
    """
    try:
        mask = int(maximal_access) if maximal_access is not None else 0
    except (TypeError, ValueError):
        mask = 0
    if not (mask & _READ_CONTROL):
        return [], _DEFAULT_VERIFICATION

    from adscan_internal.services.collector.share_collector import (
        _read_ntfs_root_sd,
    )
    from adscan_internal.services.collector.share_ntfs_verification import (
        VERIFICATION_SHARE_ACL_ONLY,
        resolve_share_access,
    )

    try:
        ntfs_sd_bytes = await _read_ntfs_root_sd(machine, host, share_name)
    except Exception as exc:  # noqa: BLE001 — best-effort descriptor read
        print_info_debug(
            "[native-shares] NTFS root SD read failed: "
            f"share={share_name} error={exc}"
        )
        return [], VERIFICATION_SHARE_ACL_ONLY

    if not ntfs_sd_bytes:
        return [], VERIFICATION_SHARE_ACL_ONLY

    try:
        result = resolve_share_access(
            share_sd_bytes=None,
            ntfs_sd_bytes=ntfs_sd_bytes,
            principal_sid=_READ_SET_PROBE_SID_PLACEHOLDER,
            group_sids=(),
        )
    except Exception as exc:  # noqa: BLE001 — best-effort descriptor evaluation
        print_info_debug(
            "[native-shares] descriptor evaluation failed: "
            f"share={share_name} error={exc}"
        )
        return [], VERIFICATION_SHARE_ACL_ONLY

    if not result.read_set:
        return [], VERIFICATION_SHARE_ACL_ONLY

    read_set: List[Dict[str, Any]] = [
        {
            "sid": sid,
            "label": _WELL_KNOWN_READ_SET_LABELS.get(str(sid).strip().upper(), ""),
            "mask": mask_val,
        }
        for sid, mask_val in result.read_set
    ]
    # The folder's Deny ACEs travel with its Allow ACEs: who reads the file is
    # decided by the readers SSOT (``share_effective_readers``), Denies applied.
    try:
        from adscan_internal.services.collector.share_collector import (  # noqa: PLC0415
            parse_sd_deny_aces,
        )

        read_set.extend(
            {
                "sid": sid,
                "label": _WELL_KNOWN_READ_SET_LABELS.get(str(sid).strip().upper(), ""),
                "mask": mask_val,
                "deny": True,
            }
            for sid, mask_val in parse_sd_deny_aces(ntfs_sd_bytes)
        )
    except Exception as exc:  # noqa: BLE001 - best-effort descriptor evaluation
        print_info_debug(f"[native-shares] deny ACE read failed: share={share_name} error={exc}")
    return read_set, result.graph_verification


async def _probe_share_access(
    machine: Any, share_obj: Any, host: str
) -> tuple[List[str], Optional[str], List[Dict[str, Any]], str]:
    """Tree-connect to ``share_obj`` and resolve its EFFECTIVE root access.

    First tree-connects (share-level ``maximal_access``), then opens the share
    root with the SMB2 MxAc create context on the SAME existing connection to
    obtain the server-computed effective (``share ∩ NTFS``) access for the
    current token. Falls back to the share-level labels when MxAc is
    undetermined (see :func:`resolve_effective_share_permissions`).

    When ``maximal_access`` already includes ``READ_CONTROL`` — the exact
    right needed to read a security descriptor — this also reads the folder's
    REAL descriptor and returns the measured authorized-reader list instead
    of leaving it at the inferred, NTFS-unverified default (see
    :func:`_resolve_measured_read_set`).

    Returns ``(permissions, error, read_set, verification)``. An error here
    is per-share (one denied share does not abort the sweep) and surfaces in
    :class:`NativeShareEntry`.
    """
    from adscan_internal.services.smb_effective_access_service import (
        query_effective_root_access_on_machine,
    )

    try:
        ok, err = await share_obj.connect(machine.connection)
        if err is not None:
            return [], str(err), [], _DEFAULT_VERIFICATION
        if not ok:
            return [], "tree_connect returned False", [], _DEFAULT_VERIFICATION

        maximal_access_raw = share_obj.maximal_access
        maximal_labels = _translate_maximal_access(maximal_access_raw)

        share_name = str(share_obj.name or "")
        effective = await query_effective_root_access_on_machine(
            machine=machine,
            share=share_name,
            host=host,
        )
        labels, note = resolve_effective_share_permissions(
            maximal_labels=maximal_labels, effective=effective
        )
        if note and note != "effective":
            print_info_debug(
                f"[native-shares] share={share_name} access source={note} "
                f"(maximal={maximal_labels} effective_ok={effective.succeeded})"
            )

        read_set, verification = await _resolve_measured_read_set(
            machine=machine,
            host=host,
            share_name=share_name,
            maximal_access=maximal_access_raw,
        )
        return labels, None, read_set, verification
    except Exception as exc:  # noqa: BLE001 — boundary; re-emit as soft error
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return [], str(exc), [], _DEFAULT_VERIFICATION


def _is_access_denied(exc: BaseException | str | None) -> bool:
    if exc is None:
        return False
    text = str(exc).upper()
    return "ACCESS_DENIED" in text or "STATUS_ACCESS_DENIED" in text


# ---------------------------------------------------------------------------
# Public entry — async
# ---------------------------------------------------------------------------


async def enumerate_shares_native(
    *,
    config: SMBConfig,
    timeout: int = 30,
    probe_access: bool = True,
) -> NativeSharesResult:
    """Enumerate SMB shares on ``config.target_ip`` natively.

    Args:
        config: ``SMBConfig`` describing the connection (credentials, target,
            posture snapshot). Built once at the call site via the standard
            transport layer; never construct aiosmb URLs by hand.
        timeout: Per-operation timeout in seconds.
        probe_access: When True (default), perform a ``tree_connect`` on
            every non-IPC share to read ``maximal_access`` and then an MxAc
            open of the share root to compute EFFECTIVE (``share ∩ NTFS``)
            access, translated to READ/WRITE labels. Set False for fast
            listing only (e.g. when access checks already happened upstream).

    Returns:
        :class:`NativeSharesResult` — never raises. Auth/connection
        failures are translated to ``status=denied|error`` with the cause
        in ``error``.
    """
    host = config.target_hostname or config.target_ip
    result = NativeSharesResult(host=host)

    try:
        async with asyncio.timeout(timeout):
            async with smb_machine_with_fallback(config) as machine:
                listing_failed = False
                async for share_obj, err in machine.list_shares():
                    if err is not None:
                        listing_failed = True
                        result.error = str(err)
                        result.status = "denied" if _is_access_denied(err) else "error"
                        break
                    if share_obj is None:
                        continue

                    name = str(share_obj.name or "")
                    if not name:
                        continue
                    type_label = _translate_share_type(share_obj.type)
                    remark = (share_obj.remark or "").strip()

                    permissions: List[str] = []
                    probe_err: Optional[str] = None
                    accessible = True
                    read_set: List[Dict[str, Any]] = []
                    verification = _DEFAULT_VERIFICATION

                    if probe_access and name not in _SKIP_PROBE_NAMES:
                        permissions, probe_err, read_set, verification = (
                            await _probe_share_access(machine, share_obj, host)
                        )
                        if probe_err is not None:
                            accessible = False

                    result.shares.append(
                        NativeShareEntry(
                            name=name,
                            type=type_label,
                            remark=remark,
                            permissions=permissions,
                            accessible=accessible,
                            probe_error=probe_err,
                            read_set=read_set,
                            verification=verification,
                        )
                    )

                if listing_failed and not result.shares:
                    return result
                if listing_failed:
                    result.status = "partial"
                    return result
                result.status = "ok"
                return result

    except SMBAuthError as exc:
        result.status = "denied"
        result.error = str(exc)
    except SMBSigningRequiredError as exc:
        result.status = "error"
        result.error = f"SMB signing required: {exc}"
    except SMBConnectionError as exc:
        result.status = "error"
        result.error = str(exc)
    except asyncio.TimeoutError:
        result.status = "error"
        result.error = f"Share enumeration timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001 — outer boundary
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        result.status = "error"
        result.error = str(exc)
        print_info_debug(f"[native-shares] unexpected error: {exc}")

    return result


# ---------------------------------------------------------------------------
# Public entry — sync convenience
# ---------------------------------------------------------------------------


def enumerate_shares_native_sync(
    *,
    config: SMBConfig,
    timeout: int = 30,
    probe_access: bool = True,
) -> NativeSharesResult:
    """Sync wrapper for callers outside an event loop.

    Uses ``run_smb_operation`` so the transport's existing event-loop
    discipline (no nested loops, posture sink wiring) is preserved.
    """
    from adscan_internal.services.smb_transport import run_smb_operation

    return run_smb_operation(
        enumerate_shares_native(
            config=config, timeout=timeout, probe_access=probe_access
        )
    )


# ---------------------------------------------------------------------------
# Native sessions enumeration — replaces ``nxc smb --sessions``
# ---------------------------------------------------------------------------


@dataclass
class NativeSessionEntry:
    """One active SMB session as reported by ``SrvSvc NetSessionEnum``."""

    username: str
    source_ip: str

    def to_dict(self) -> dict:
        return {"username": self.username, "source_ip": self.source_ip}


@dataclass
class NativeSessionsResult:
    """Outcome of one host's session enumeration."""

    host: str
    sessions: List[NativeSessionEntry] = field(default_factory=list)
    status: NativeSharesStatus = "ok"
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "status": self.status,
            "error": self.error,
            "sessions": [s.to_dict() for s in self.sessions],
            "counts": {"total": len(self.sessions)},
        }


async def enumerate_sessions_native(
    *,
    config: SMBConfig,
    timeout: int = 30,
    level: int = 10,
) -> NativeSessionsResult:
    """Enumerate active SMB sessions on ``config.target_ip``.

    Uses ``SrvSvc NetSessionEnum`` via aiosmb. ``level=10`` returns
    ``(username, ip_addr)`` per session — the same minimum signal NetExec's
    ``--sessions`` shows. Higher levels include connection-time and
    transport, which are not useful for our table.
    """
    host = config.target_hostname or config.target_ip
    result = NativeSessionsResult(host=host)

    try:
        async with asyncio.timeout(timeout):
            async with smb_machine_with_fallback(config) as machine:
                async for session_obj, err in machine.list_sessions(level=level):
                    if err is not None:
                        result.status = "denied" if _is_access_denied(err) else "error"
                        result.error = str(err)
                        return result
                    if session_obj is None:
                        continue
                    username = (getattr(session_obj, "username", "") or "").strip()
                    raw_ip = getattr(session_obj, "ip_addr", "") or ""
                    source_ip = raw_ip.replace("\\", "").strip()
                    if not username and not source_ip:
                        continue
                    result.sessions.append(
                        NativeSessionEntry(username=username, source_ip=source_ip)
                    )
                result.status = "ok"
                return result

    except SMBAuthError as exc:
        result.status = "denied"
        result.error = str(exc)
    except SMBSigningRequiredError as exc:
        result.status = "error"
        result.error = f"SMB signing required: {exc}"
    except SMBConnectionError as exc:
        result.status = "error"
        result.error = str(exc)
    except asyncio.TimeoutError:
        result.status = "error"
        result.error = f"Session enumeration timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        result.status = "error"
        result.error = str(exc)
        print_info_debug(f"[native-sessions] unexpected error: {exc}")

    return result


def enumerate_sessions_native_sync(
    *,
    config: SMBConfig,
    timeout: int = 30,
    level: int = 10,
) -> NativeSessionsResult:
    from adscan_internal.services.smb_transport import run_smb_operation

    return run_smb_operation(
        enumerate_sessions_native(config=config, timeout=timeout, level=level)
    )


__all__ = [
    "NativeShareEntry",
    "NativeSharesResult",
    "NativeSharesStatus",
    "NativeSessionEntry",
    "NativeSessionsResult",
    "enumerate_shares_native",
    "enumerate_shares_native_sync",
    "enumerate_sessions_native",
    "enumerate_sessions_native_sync",
    "resolve_effective_share_permissions",
]
