"""Read-only counts of a deployment's sealed ticket and password-recovery files.

For the appliance security claim ``workspace-tickets-and-cracking-files-sealed-at-rest``
(``appliance/security_claims.py``). Mirrors :mod:`adscan_core.workspace_sealing_audit`
for the phase-2 files: counts only (never a file name, never content), nothing
is written, and no link into an engine's memory directory is followed.

Per workspace: how many sealed copies it holds, how many authenticate under the
appliance's ring, how many of those are refused under another key and under
another file's name, and how many ticket or password-recovery files lie in
clear on the workspace's disk.

Stdlib only at import.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

from adscan_core import credential_envelope as ce
from adscan_core import workspace_sealed_files as sf
from adscan_core import workspace_sealing as ws

__all__ = ["audit_workspace_files", "platform_files_audit"]


def _first_piece(path: Path) -> tuple[Optional[sf.SealedFileInfo], str]:
    try:
        info = sf.sealed_file_info(path)
        with open(path, "r", encoding="ascii", errors="replace") as handle:
            handle.readline()
            return info, handle.readline().strip()
    except (OSError, ws.WorkspaceSealedError):
        return None, ""


def _refused_under_another_key(info: sf.SealedFileInfo, piece: str, relative: str) -> bool:
    """Whether the first piece fails to open under a random key carrying the same key id."""
    kid = ce.envelope_kid(piece)
    if kid is None:
        return False
    impostor = ce.Keyring(kid, {kid: os.urandom(32)})
    try:
        ce.open_envelope(piece, impostor, context=sf.piece_context(relative, 0, info.chunks, info.size))
    except ce.EnvelopeError:
        return True
    return False


def _refused_under_another_name(info: sf.SealedFileInfo, piece: str, relative: str, ring: ce.Keyring) -> bool:
    try:
        ce.open_envelope(piece, ring, context=sf.piece_context(relative + ".other", 0, info.chunks, info.size))
    except ce.EnvelopeError:
        return True
    return False


def audit_workspace_files(workspaces_dir: str | os.PathLike[str], ring: ce.Keyring) -> dict[str, Any]:
    """Counts for the claim check. Never a name or a value; never writes."""
    out: dict[str, Any] = {
        "workspaces": 0,
        "sealed_files": 0,
        "clear_files": 0,
        "authenticated": 0,
        "failed_authentication": 0,
        "wrong_key_refused": 0,
        "moved_name_refused": 0,
        "links": 0,
        "kid": ring.primary_kid,
    }
    base = Path(workspaces_dir)
    roots = sorted(p for p in base.iterdir() if p.is_dir() and (p / "variables.json").is_file()) if base.is_dir() else []
    for root in roots:
        out["workspaces"] += 1
        out["clear_files"] += len(sf.clear_secret_files(root))
        out["links"] += sum(1 for relative in sf.secret_dirs(root) if (root / relative).is_symlink())
        for relative in sf.iter_sealed_files(root):
            out["sealed_files"] += 1
            path = sf.sealed_copy_path(root, relative)
            try:
                sf.verify_sealed_file(path, relative, ring=ring)
            except (OSError, ws.WorkspaceSealedError):
                out["failed_authentication"] += 1
                continue
            out["authenticated"] += 1
            info, piece = _first_piece(path)
            if info is None:
                continue
            if _refused_under_another_key(info, piece, relative):
                out["wrong_key_refused"] += 1
            if _refused_under_another_name(info, piece, relative, ring):
                out["moved_name_refused"] += 1
    return out


def platform_files_audit(
    workspaces_dir: str | os.PathLike[str], platform_ring: Optional[ce.Keyring] = None
) -> dict[str, Any]:
    """:func:`audit_workspace_files` under the ring derived from the platform keyring."""
    platform = platform_ring or ce.keyring_from_environment()
    return audit_workspace_files(workspaces_dir, ce.derive_keyring(platform, purpose=ws.SEALING_PURPOSE))
