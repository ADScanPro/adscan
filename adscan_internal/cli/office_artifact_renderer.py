"""CLI rendering for an encrypted Office artifact handed to background cracking.

One moment: :func:`render_office_vault_detected`, an amber panel on discovery.
The crack runs in the background cracking job; its outcome is reported at the
drain, like every background crack.
"""

from __future__ import annotations

import os
from pathlib import Path

from rich.table import Table, Column
from rich.text import Text

from adscan_internal import print_info_debug
from adscan_internal.rich_output import (
    BRAND_COLORS,
    mark_sensitive,
    print_panel_with_table,
)


# ---------------------------------------------------------------------------
# Palette — operator aesthetic: amber warn / cyan active / green unlock
# ---------------------------------------------------------------------------
_AMBER   = "dark_orange"
_CYAN    = BRAND_COLORS["info"]
_GREEN   = BRAND_COLORS["success"]
_DIM     = "dim"
_RED     = "red"
_BOLD    = "bold"


def _short_path(file_path: str, workspace_cwd: str) -> str:
    """Return a concise relative path for display."""
    try:
        return os.path.relpath(file_path, workspace_cwd)
    except ValueError:
        return file_path


def _encryption_label(source_path: str) -> str:
    """Infer a human-readable encryption scheme label from the file path."""
    ext = Path(source_path).suffix.lower()
    if ext in {".xlsx", ".xlsm", ".docx", ".pptx"}:
        return "Office 2013+ · AES-256 / SHA-512"
    if ext in {".xls", ".doc", ".ppt"}:
        return "Office 97–2003 · RC4 / MD5"
    return "Office (encrypted)"


# ---------------------------------------------------------------------------
# 1.  DISCOVERY
# ---------------------------------------------------------------------------

def render_office_vault_detected(
    *,
    file_path: str,
    workspace_cwd: str,
    recovery_available: bool = True,
) -> None:
    """Render an amber discovery panel when an encrypted Office vault is found.

    Designed to give the operator an immediate, unambiguous signal:
    high-value encrypted credential store detected, cracking queued.

    Args:
        file_path: Absolute path to the encrypted file.
        workspace_cwd: Workspace root for relative-path display.
        recovery_available: When False, notes that password recovery is off.
    """
    rel = _short_path(file_path, workspace_cwd)
    stem = Path(file_path).name
    folder = Path(rel).parent.name or Path(rel).parent.as_posix()

    table = Table(
        Column(style=f"bold {_AMBER}", no_wrap=True),
        Column(style="default"),
        show_header=False,
        show_edge=False,
        pad_edge=False,
        box=None,
    )
    table.add_row("▸ File",       mark_sensitive(stem, "path"))
    table.add_row("▸ Encryption", _encryption_label(file_path))
    table.add_row("▸ Location",   mark_sensitive(rel, "path"))
    table.add_row("▸ Folder",     mark_sensitive(folder, "path"))
    if not recovery_available:
        table.add_row(
            "▸ Warning",
            Text("password recovery is unavailable for this workspace", style=_RED),
        )
    else:
        table.add_row("▸ Action", "hash extracted → cracked at the policy's effort")

    print_panel_with_table(
        table,
        title=f"[bold {_AMBER}]◆  ENCRYPTED CREDENTIAL VAULT DETECTED[/]",
        border_style=_AMBER,
        spacing="auto",
    )
    print_info_debug(
        f"[office_artifact] Encrypted Office vault detected: {rel}"
    )
