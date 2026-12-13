"""PAL filesystem durability primitives.

``os.replace`` makes a file's new content atomic, but on POSIX the RENAME itself
lives in the directory entry, which the kernel may still hold in memory when the
power goes: after a crash the file can come back with its previous content. A
record that must survive a power cut (the change ledger's write-ahead intent,
written BEFORE ADscan touches a client's directory) therefore also fsyncs the
directory that holds it.

Windows cannot open a directory as a file to fsync it, and NTFS journals the
rename (``MoveFileEx`` with replace) as metadata, so there it is a no-op that
reports ``False`` (nothing was synced) rather than an error.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Union

from adscan_core.pal.platform import is_windows

__all__ = ["fsync_directory"]


def fsync_directory(path: Union[str, Path]) -> bool:
    """Flush a directory entry to disk; True when a sync was performed. Never raises."""
    if is_windows():
        return False
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return False
    try:
        os.fsync(fd)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)
