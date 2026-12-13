"""Native async share collector for ADscan (Sub-C).

For each Computer node in the CollectionResult, enumerates SMB shares and
their security descriptors.  Creates graph edges:

  ReadShare    (principal → Computer)  — generic or file read/list rights
  WriteShare   (principal → Computer)  — generic or file write/create rights
  FullControlShare (principal → Computer) — generic all or file all access

Three-tier fallback for share SDs (same logic as ShareHound, ported to aiosmb):
  1. SRVSVC NetrShareGetInfo level 502 (requires admin)
  2. Remote Registry: HKLM\\SYSTEM\\...\\LanmanServer\\Shares\\Security\\<name>
  3. Root folder NTFS SD (connect to share, query root dir SD)

Effective-access verification: the share-level ACL alone over-reports access.
Real access is share-ACL ∩ NTFS-folder-ACL. When BOTH the share SD and the
NTFS folder-root SD can be read, the collector captures both raw SDs on the
``_ShareInfo`` so the host-collector can intersect them per-principal and tag
the resulting edges ``ntfs_computed``. Otherwise an edge is a single-layer lead:
``share_acl_only`` when only the share's permissions were read (NTFS
unverified), ``folder_acl_only`` when only the root folder's NTFS DACL was read
(share permissions unread, level 502 refused). See
``share_ntfs_verification.py``.

SID → graph node mapping uses the already-collected LDAP node set plus the
well-known SIDs injected by well_known_sids.py — no additional LSA RPC needed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from adscan_internal.services.domain_posture import DomainPosture
    from adscan_internal.services.posture_sink import PostureSink

from adscan_internal import print_info_debug
from adscan_internal.services.smb_exclusion_policy import (
    is_globally_excluded_smb_share,
)

# ---------------------------------------------------------------------------
# Share SD access mask constants
# ---------------------------------------------------------------------------

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_GENERIC_EXECUTE = 0x20000000
_GENERIC_ALL = 0x10000000
_READ_CONTROL = 0x00020000
_FILE_READ_DATA = 0x00000001
_FILE_WRITE_DATA = 0x00000002
_FILE_APPEND_DATA = 0x00000004
_FILE_READ_EA = 0x00000008
_FILE_WRITE_EA = 0x00000010
_FILE_EXECUTE = 0x00000020
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_WRITE_ATTRIBUTES = 0x00000100
_FILE_ALL_ACCESS = 0x001F01FF

_FILE_READ_BITS = (
    _READ_CONTROL | _FILE_READ_DATA | _FILE_READ_EA | _FILE_READ_ATTRIBUTES
)
_FILE_WRITE_BITS = (
    _FILE_WRITE_DATA | _FILE_APPEND_DATA | _FILE_WRITE_EA | _FILE_WRITE_ATTRIBUTES
)

# ACCESS_ALLOWED ACE type constant
_ACCESS_ALLOWED_ACE_TYPE = 0x00


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass
class ShareCollectorConfig:
    """Credentials + options for the share collection phase."""

    domain: str
    auth_domain: str
    dc_address: str
    username: str | None = None
    password: str | None = None
    nt_hash: str | None = None
    aes_key: str | None = None
    ccache_path: str | None = None
    use_kerberos: bool = False
    kdc_ip: str | None = None
    port: int = 445
    per_host_timeout: int = 20
    concurrency: int = 15
    skip_admin_shares: bool = True
    posture_sink: Optional["PostureSink"] = None
    posture_snapshot: Optional["DomainPosture"] = None


# ---------------------------------------------------------------------------
# SD parsing helper
# ---------------------------------------------------------------------------


def parse_sd_aces(sd_bytes: bytes) -> list[tuple[str, int]]:
    """Parse a raw security descriptor and return (sid_str, mask) for ALLOW ACEs.

    Compatible with the impacket version in the ADscan runtime which exposes
    DACL ACEs via ``dacl.aces`` (list of ACE objects) rather than
    ``dacl["Data"]`` (older impacket API).
    """
    try:
        from impacket.ldap import ldaptypes

        sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
        sd.fromString(sd_bytes)
        dacl = sd["Dacl"]
        if dacl is None:
            return []

        # Runtime impacket: dacl.aces is a list of ACE objects
        ace_list = getattr(dacl, "aces", None)
        if ace_list is None:
            # Older impacket fallback
            ace_list = dacl.get("Data") or []

        result = []
        for ace in ace_list:
            type_name = str(
                ace.fields.get("TypeName") or ace.fields.get("AceType") or ""
            )
            if "ALLOWED" not in type_name.upper() and type_name != "0":
                # Skip non-allow ACEs; also accept raw type 0 (ACCESS_ALLOWED)
                if ace.fields.get("AceType", -1) != _ACCESS_ALLOWED_ACE_TYPE:
                    continue

            try:
                sid_str = ace["Ace"]["Sid"].formatCanonical()
                mask_val = int(ace["Ace"]["Mask"]["Mask"])
            except (KeyError, TypeError, AttributeError):
                continue

            if sid_str and mask_val:
                result.append((sid_str, mask_val))
        return result
    except Exception as exc:
        print_info_debug(f"[share-collector] SD parse error: {exc}")
        return []


#: ACCESS_DENIED_ACE_TYPE (MS-DTYP 2.4.4.1).
_ACCESS_DENIED_ACE_TYPE = 0x01


def parse_sd_deny_aces(sd_bytes: bytes) -> list[tuple[str, int]]:
    """``(sid, mask)`` of the DENY ACEs of a raw security descriptor.

    The counterpart of :func:`parse_sd_aces`: who a DACL takes access away
    from. The share readers SSOT (``share_effective_readers``) removes them
    from the principals the Allow ACEs grant.
    """
    try:
        from impacket.ldap import ldaptypes

        sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
        sd.fromString(sd_bytes)
        dacl = sd["Dacl"]
        if dacl is None:
            return []
        ace_list = getattr(dacl, "aces", None)
        if ace_list is None:
            ace_list = dacl.get("Data") or []
        result = []
        for ace in ace_list:
            if ace.fields.get("AceType", -1) != _ACCESS_DENIED_ACE_TYPE:
                continue
            try:
                sid_str = ace["Ace"]["Sid"].formatCanonical()
                mask_val = int(ace["Ace"]["Mask"]["Mask"])
            except (KeyError, TypeError, AttributeError):
                continue
            if sid_str and mask_val:
                result.append((sid_str, mask_val))
        return result
    except Exception as exc:
        print_info_debug(f"[share-collector] SD deny parse error: {exc}")
        return []


def mask_to_edge_kinds(mask: int) -> list[str]:
    """Map a share ACE mask to ADscan edge relation names."""
    kinds = []
    if mask & _GENERIC_ALL or (mask & _FILE_ALL_ACCESS) == _FILE_ALL_ACCESS:
        kinds.append("FullControlShare")
    else:
        if mask & (_GENERIC_READ | _FILE_READ_BITS):
            kinds.append("ReadShare")
        # GENERIC_EXECUTE / FILE_EXECUTE are traverse/execute, never write —
        # excluding them keeps "Read & Execute" from reading as "Read+Write".
        if mask & (_GENERIC_WRITE | _FILE_WRITE_BITS):
            kinds.append("WriteShare")
    return kinds


# ---------------------------------------------------------------------------
# Share SD retrieval — three-tier fallback
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Per-host share collection — single SRVSVC session
# ---------------------------------------------------------------------------


#: ``sd_source`` of a share whose ACEs came from its own permissions (SRVSVC
#: level 502, local administrator).
SD_SOURCE_SRVSVC_502 = "srvsvc502"
#: ``sd_source`` of a share whose ACEs came from its root FOLDER's NTFS DACL
#: (SMB2 QueryInfo on the share root), because level 502 was refused.
SD_SOURCE_FOLDER_ROOT = "smb2_path_root"


@dataclass
class _ShareInfo:
    name: str
    share_type: int
    comment: str
    hidden: bool
    aces: list[tuple[str, int]] = field(default_factory=list)
    sd_source: str = "unavailable"
    # Raw security descriptors retained for NTFS-aware effective-access
    # verification (share ACL ∩ NTFS folder-root ACL). ``aces`` is derived
    # from whichever SD was used as the primary lead; these carry the raw
    # bytes for both layers so the host-collector can intersect them.
    # Each descriptor is recorded under the OBJECT it came from, never under the
    # other one. ``share_sd_bytes`` is the share's own permissions and is filled
    # ONLY by SRVSVC level 502 (local admin). ``ntfs_sd_bytes`` is the share
    # ROOT FOLDER's file-system DACL, read by an SMB2 QueryInfo on the share
    # root. No SMB2 operation returns the share permissions: a QueryInfo on the
    # share root opens the root folder (``CREATE ""``) and returns its NTFS
    # descriptor, so it must never populate ``share_sd_bytes`` (gate finding R53).
    share_sd_bytes: bytes = b""  # share permissions (SRVSVC 502 only)
    ntfs_sd_bytes: bytes = b""  # share root folder NTFS DACL (SMB2 QueryInfo)
    # NTFS-verification tier + the REAL NTFS read-set, finalized by
    # ``_finalize_share_verification`` once every collection stage above has
    # run. Mirrors ``share_ntfs_verification.VERIFICATION_*`` (kept as plain
    # strings here to avoid a module-level import cycle — see that module for
    # the canonical constants). ``ntfs_computed`` requires BOTH the share SD
    # and the NTFS folder-root SD to have been readable (READ_CONTROL held on
    # both) — never left as ``share_acl_only`` when the NTFS SD is obtainable.
    graph_verification: str = "share_acl_only"
    # (sid, mask) ALLOW-ACE pairs parsed from the REAL NTFS folder-root SD —
    # populated only when ``ntfs_sd_bytes`` was actually read. This is the
    # verified read-set a caller should prefer over the raw share-level
    # ``aces`` when reporting "who can access this share", since the NTFS
    # layer can independently narrow (or deny) a share-level grant.
    ntfs_read_set: list[tuple[str, int]] = field(default_factory=list)


def share_descriptor_read(share: _ShareInfo) -> bool:
    """Whether this share's own SHARE-LEVEL security descriptor was read.

    The share-permission findings (FullControlShare, ReadShare, WriteShare and
    the rest of the ``smb.share_access`` family) are graded from the share's
    permissions, which only SRVSVC level 502 returns (``share_sd_bytes``). The
    SMB2 QueryInfo on the share root returns the root FOLDER's NTFS DACL
    (``ntfs_sd_bytes``), a different object that does not carry the share-level
    grant, so a run that read only it has NOT read the level those findings
    derive from. Counting such a host as examined closed FullControlShare on a
    DC whose share permissions were unchanged, after a lower-access re-scan was
    denied level 502 (gate finding R53).
    """
    return bool(share.share_sd_bytes)


def shares_acl_fully_read(shares: list[_ShareInfo]) -> bool:
    """Whether every listed share's SHARE-LEVEL security descriptor was read.

    A host counts as examined for the share-permission family only when the
    source those findings derive from (the share-level descriptor) was read on
    every share it listed. A share whose descriptor the account could not read
    yields no share edge, which is a read not obtained, never evidence of no
    access.
    """
    return all(share_descriptor_read(share) for share in shares or ())


def _sd_object_to_bytes(sd_object: object) -> bytes:
    """Serialize a winacl security descriptor object returned by aiosmb."""
    if sd_object is None:
        return b""
    if isinstance(sd_object, bytes):
        return sd_object
    to_bytes = getattr(sd_object, "to_bytes", None)
    if callable(to_bytes):
        try:
            return bytes(to_bytes())
        except Exception:
            return b""
    return b""


def _build_unc_path(host: str, share: str, path: str = "") -> str:
    """Build a UNC path for aiosmb share-root operations."""
    clean_path = str(path or "").strip("\\")
    if clean_path:
        return f"\\\\{host}\\{share}\\{clean_path}"
    return f"\\\\{host}\\{share}"


async def _read_ntfs_root_sd(
    machine: Any,
    target_host: str,
    share_name: str,
) -> bytes:
    """Read the share root FOLDER's NTFS security descriptor (SMB2 QueryInfo).

    This is the only descriptor SMB2 can return for a share: a QueryInfo on the
    share root opens the root directory and returns its file-system DACL. It is
    NOT the share's permissions (those come only from SRVSVC level 502), so the
    caller records it as ``ntfs_sd_bytes`` and never as ``share_sd_bytes``.
    """
    from aiosmb.commons.interfaces.directory import SMBDirectory

    last_error: Exception | None = None
    for candidate_path in ("", "\\"):
        try:
            directory = SMBDirectory.from_uncpath(
                _build_unc_path(target_host, share_name, candidate_path)
            )
            sd_object, err = await directory.get_security_descriptor(machine.connection)
            if err is not None:
                raise err
            sd_bytes = _sd_object_to_bytes(sd_object)
            if sd_bytes:
                return sd_bytes
        except Exception as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    return b""


async def fill_missing_share_sds(
    machine: Any,
    target_host: str,
    shares: list[_ShareInfo],
) -> dict[str, int]:
    """Read the root folder's NTFS DACL for shares SRVSVC 502 gave no ACEs for.

    Without local administrator rights level 502 is refused, so the only
    descriptor left is the share root FOLDER's NTFS DACL. It is recorded as
    ``ntfs_sd_bytes`` (its real object) and its ACEs become the share's lead
    with ``sd_source="smb2_path_root"``; ``share_sd_bytes`` stays empty, so the
    share is never treated as having had its share permissions read: the host
    is not counted as examined for the share-permission findings, and its edges
    are never tagged as a verified share ∩ NTFS intersection (gate finding R53).
    """
    stats = {
        "attempted": 0,
        "succeeded": 0,
        "failed": 0,
        "aces": 0,
        "ntfs_sd": 0,
    }
    for share in shares:
        if share.aces:
            continue
        stats["attempted"] += 1
        ntfs_sd_bytes = share.ntfs_sd_bytes
        if not ntfs_sd_bytes:
            try:
                ntfs_sd_bytes = await _read_ntfs_root_sd(machine, target_host, share.name)
            except Exception as exc:
                stats["failed"] += 1
                print_info_debug(
                    "[share-collector] SMB2 root folder SD fallback failed: "
                    f"host={target_host} share={share.name} error={exc}"
                )
                continue
        if not ntfs_sd_bytes:
            stats["failed"] += 1
            continue
        share.ntfs_sd_bytes = ntfs_sd_bytes
        stats["ntfs_sd"] += 1
        aces = parse_sd_aces(ntfs_sd_bytes)
        if not aces:
            stats["failed"] += 1
            continue
        share.aces = aces
        share.sd_source = SD_SOURCE_FOLDER_ROOT
        stats["succeeded"] += 1
        stats["aces"] += len(aces)
    return stats


async def collect_shares_for_host(
    machine: Any,
    config: ShareCollectorConfig,
    target_host: str,
) -> tuple[list[_ShareInfo], str | None]:
    """Enumerate shares and their SDs for a single connected host.

    Strategy: one SRVSVC session, try level 502 first (shares + SDs in one
    round-trip, admin only) then fall back to level 1 (names only, always
    works).  This avoids opening a second RPC pipe over the same connection.

    Returns ``(shares, error_reason)``. ``error_reason`` is ``None`` on success
    and the failure string otherwise (e.g. a connection abort) — surfaced so the
    caller's per-stage outcome telemetry can tell a permission denial from a
    connection drop instead of silently counting a swallowed failure as "ok".
    """
    from aiosmb.dcerpc.v5.interfaces.srvsmgr import srvsrpc_from_smb
    from aiosmb.dcerpc.v5 import srvs

    shares: list[_ShareInfo] = []
    error_reason: str | None = None

    try:
        async with srvsrpc_from_smb(machine.connection) as rpc:
            # ── Try level 502 (admin) — shares + SDs in one call ─────────
            got_502 = False
            try:
                resume = 0
                while True:
                    resp, err = await srvs.hNetrShareEnum(
                        rpc.dce, 502, resumeHandle=resume
                    )
                    if err is not None:
                        # Check if it's MORE_ENTRIES (0x00000105) — keep going
                        ec = getattr(err, "error_code", None)
                        if ec == 0x00000105:
                            resp = err.get_packet()
                        else:
                            raise err

                    container = resp["InfoStruct"]["ShareInfo"]["Level502"]["Buffer"]
                    for entry in container:
                        name = str(entry["shi502_netname"]).rstrip("\x00")
                        if not name:
                            continue
                        if config.skip_admin_shares and is_globally_excluded_smb_share(
                            name
                        ):
                            continue
                        stype = int(entry["shi502_type"] or 0)
                        remark = str(entry["shi502_remark"] or "").rstrip("\x00")
                        sd_raw = entry["shi502_security_descriptor"]
                        raw_bytes = b"".join(sd_raw) if sd_raw else b""
                        aces = parse_sd_aces(raw_bytes) if raw_bytes else []
                        shares.append(
                            _ShareInfo(
                                name=name,
                                share_type=stype,
                                comment=remark,
                                hidden=name.endswith("$"),
                                aces=aces,
                                sd_source=SD_SOURCE_SRVSVC_502 if raw_bytes else "unavailable",
                                # Level 502 returns the SHARE-level SD.
                                share_sd_bytes=raw_bytes,
                            )
                        )

                    resume = resp["ResumeHandle"]
                    if resp["ErrorCode"] != 0x00000105:
                        break

                got_502 = True
            except Exception as exc:
                print_info_debug(
                    f"[share-collector] level 502 failed, falling back to level 1: {exc}"
                )

            # ── Fallback: level 1 (names only, no SDs) ───────────────────
            if not got_502:
                async for name, stype, remark, err in rpc.list_shares(level=1):
                    if err is not None:
                        break
                    if name is None:
                        continue
                    if config.skip_admin_shares and is_globally_excluded_smb_share(
                        name
                    ):
                        continue
                    shares.append(
                        _ShareInfo(
                            name=name,
                            share_type=int(stype or 0),
                            comment=str(remark or ""),
                            hidden=name.endswith("$"),
                        )
                    )

    except Exception as exc:
        error_reason = f"{type(exc).__name__}: {exc}"
        print_info_debug(f"[share-collector] list_shares failed: {exc}")

    # Always attempt the NTFS folder-root SD read so effective-access
    # verification can intersect share ∩ NTFS — even when the share-level ACL
    # already came back from level 502. A share whose ``ntfs_sd_bytes`` is
    # still empty stays ``share_acl_only``.
    await _enrich_ntfs_root_sds(machine, target_host, shares)

    if shares and any(not share.aces for share in shares):
        stats = await fill_missing_share_sds(machine, target_host, shares)
        if stats["attempted"]:
            print_info_debug(
                "[share-collector] SMB2 root folder SD fallback: "
                f"host={target_host} attempted={stats['attempted']} "
                f"succeeded={stats['succeeded']} failed={stats['failed']} "
                f"aces={stats['aces']} ntfs_sd={stats['ntfs_sd']}"
            )

    # A broad authentication group (Authenticated Users / Everyone / Users /
    # Domain Users) is NOT probed with MxAc and is never attributed the scanning
    # session's own effective access. MxAc (MAXIMUM_ALLOWED) reports the maximum
    # the CALLER'S WHOLE TOKEN can do, collapsed into one mask — it cannot say
    # which SID granted it, so projecting it onto a broad group is only valid
    # when the caller is a representative member. Under the optional privileged
    # refresh the caller is a Domain Admin, whose MxAc is Full Control via Domain
    # Admins, not via the broad-group ACE — attributing it to Authenticated Users
    # prints the false "every domain user has Full Control to SYSVOL". A broad
    # SID's grant is instead graded from its LITERAL ACE in the DACL(s) by the
    # host collector (``principal_is_per_principal_evaluable`` → ``ntfs_computed``
    # when both layers are readable, else the honest single-layer lead), which
    # needs no membership enumeration because the SID appears verbatim in the
    # DACL. See CLAUDE.md "Who can ACCESS a share" and the spec
    # 2026-11-27-share-access-tier-ladder-and-mxac-attribution.
    _finalize_share_verification(shares)

    return shares, error_reason


def _finalize_share_verification(shares: list[_ShareInfo]) -> None:
    """Tag each share's NTFS-verification tier and populate its REAL read-set.

    Run once, after every collection stage above (SRVSVC 502, the SMB2 root
    SD fallback, the NTFS enrich pass, and the MxAc probe) has had a chance to
    populate ``share_sd_bytes`` / ``ntfs_sd_bytes`` — regardless of WHICH
    stage supplied the bytes.

    A share-level ACL grant alone over-reports access: the file-system (NTFS)
    folder-root DACL can independently DENY the same principal (the Cicada
    DEV/NETLOGON/SYSVOL guest-session over-report — BUG B). Whenever BOTH the
    share-level SD and the NTFS folder-root SD were actually obtainable (i.e.
    READ_CONTROL was held on both), the share is tagged ``ntfs_computed`` and
    its ``ntfs_read_set`` is populated from the REAL NTFS ACEs (BUG A) —
    never left tagged ``share_acl_only`` (an honest but unverified lead) when
    the NTFS SD is right there to read. When only the folder's NTFS SD was read
    (level 502 refused), the share is ``folder_acl_only``: its lead came from
    the folder layer and the share's own permissions stayed unread, the reverse
    of ``share_acl_only``. When only the share SD was read, it stays
    ``share_acl_only``. ``ntfs_read_set`` is filled only when both were read —
    the raw ``aces``/``share_sd_bytes`` are untouched either way, so every
    existing consumer of the raw share-ACL edge is unaffected.
    """
    from adscan_internal.services.collector.share_ntfs_verification import (  # noqa: PLC0415
        decide_verification_tier,
    )

    for share in shares:
        share.graph_verification = decide_verification_tier(
            share_sd_readable=bool(share.share_sd_bytes),
            ntfs_sd_readable=bool(share.ntfs_sd_bytes),
            per_principal_eval_possible=True,
        )
        if share.share_sd_bytes and share.ntfs_sd_bytes:
            share.ntfs_read_set = parse_sd_aces(share.ntfs_sd_bytes)
        else:
            share.ntfs_read_set = []


async def _enrich_ntfs_root_sds(
    machine: Any,
    target_host: str,
    shares: list[_ShareInfo],
) -> None:
    """Read the NTFS folder-root SD for shares that have a share-level ACL.

    Only attempted for shares that already carry ``aces`` (a real share-access
    lead) and no NTFS SD yet — this is the second half of the share ∩ NTFS
    intersection. Best-effort: a failure leaves ``ntfs_sd_bytes`` empty and the
    edge stays ``share_acl_only``.
    """
    for share in shares:
        if share.ntfs_sd_bytes or not share.aces:
            continue
        try:
            ntfs_sd = await _read_ntfs_root_sd(machine, target_host, share.name)
        except Exception as exc:
            print_info_debug(
                "[share-collector] NTFS root SD enrich failed: "
                f"host={target_host} share={share.name} error={exc}"
            )
            continue
        if ntfs_sd:
            share.ntfs_sd_bytes = ntfs_sd
