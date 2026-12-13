"""Share file-access mask classification: the single source of truth.

Pure, stdlib-only helpers that turn a Windows file-access mask (the effective
share ∩ NTFS mask, or one of its two components) into ADscan share-edge
relation names and a single human access label. Both the engine
(``share_ntfs_verification``) and the web backend (``shares_service``) read it,
so the label a client sees in the platform cannot drift from the relation the
engine recorded.

Write semantics: a write relation requires a write-DATA bit
(``GENERIC_WRITE`` / ``FILE_WRITE_DATA`` / ``FILE_APPEND_DATA``) or full
control. ``GENERIC_EXECUTE`` / ``FILE_EXECUTE`` (traverse / execute) are never
write: counting them turned the normal "Read & Execute" SYSVOL/NETLOGON grant
(``0xA0000000``) into a false "Read+Write".

This module must stay dependency-light (stdlib only, no ``adscan_internal``):
the appliance web backend bundles ``adscan_core`` but not the engine.
"""

from __future__ import annotations

# File-access mask bits (winacl FILE_ACCESS_MASK / generic mapping).
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
GENERIC_EXECUTE = 0x20000000
GENERIC_ALL = 0x10000000
FILE_READ_DATA = 0x00000001
FILE_WRITE_DATA = 0x00000002
FILE_APPEND_DATA = 0x00000004
FILE_ALL_ACCESS = 0x001F01FF

READ_BITS = GENERIC_READ | FILE_READ_DATA
WRITE_BITS = GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA


def _is_full_control(m: int) -> bool:
    return bool(m & GENERIC_ALL) or (m & FILE_ALL_ACCESS) == FILE_ALL_ACCESS


def effective_mask_has_read(mask: int) -> bool:
    """Return True when an effective file-access mask grants read."""
    m = int(mask or 0)
    if _is_full_control(m):
        return True
    return bool(m & READ_BITS)


def effective_mask_has_write(mask: int) -> bool:
    """Return True when an effective file-access mask grants write."""
    m = int(mask or 0)
    if _is_full_control(m):
        return True
    return bool(m & WRITE_BITS)


def effective_mask_relations(mask: int) -> list[str]:
    """Map an effective file-access mask to ADscan share edge relation names.

    Applied to the EFFECTIVE (share ∩ NTFS) mask rather than the raw
    share-ACL mask. ``GENERIC_EXECUTE`` (traverse / read-attributes /
    read-DACL) is NOT write: only ``FILE_WRITE_DATA`` / ``FILE_APPEND_DATA`` /
    ``GENERIC_WRITE`` (and ``GENERIC_ALL``) grant the ability to drop a file,
    which is what ``WriteShare`` means.
    """
    m = int(mask or 0)
    if _is_full_control(m):
        return ["FullControlShare"]
    kinds: list[str] = []
    if effective_mask_has_read(m):
        kinds.append("ReadShare")
    if effective_mask_has_write(m):
        kinds.append("WriteShare")
    return kinds


def mask_to_access_label(mask: int | None) -> str | None:
    """Map a file-access mask to a single human access label.

    Returns ``"Full Control"`` / ``"Read+Write"`` / ``"Write"`` / ``"Read"``,
    or ``None`` when the mask grants none of these (or is ``None``). Used to
    render the share-level and NTFS-level components of the access breakdown
    next to the effective access. Semantics match
    :func:`effective_mask_relations` exactly so a label and its relation never
    disagree.
    """
    if mask is None:
        return None
    relations = effective_mask_relations(int(mask))
    if "FullControlShare" in relations:
        return "Full Control"
    has_read = "ReadShare" in relations
    has_write = "WriteShare" in relations
    if has_read and has_write:
        return "Read+Write"
    if has_write:
        return "Write"
    if has_read:
        return "Read"
    return None


__all__ = [
    "FILE_ALL_ACCESS",
    "FILE_APPEND_DATA",
    "FILE_READ_DATA",
    "FILE_WRITE_DATA",
    "GENERIC_ALL",
    "GENERIC_EXECUTE",
    "GENERIC_READ",
    "GENERIC_WRITE",
    "READ_BITS",
    "WRITE_BITS",
    "effective_mask_has_read",
    "effective_mask_has_write",
    "effective_mask_relations",
    "mask_to_access_label",
]
