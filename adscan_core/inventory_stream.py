"""Stream the records of an inventory file without holding the file in memory.

An inventory export (``domains/<domain>/inventory/users.json``) is one JSON
object whose ``records`` array holds one entry per directory object, so its size
grows with the client's estate. A reader that ``json.load``s it costs memory
proportional to the directory; this one reads it in chunks and yields one record
at a time, so a caller that samples or filters keeps only what it uses
(CLAUDE.md § Memory must not scale with what the client controls).

The older shape, a bare JSON array (the unauthenticated user list), streams the
same way. Stdlib only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

#: Bytes read per chunk.
CHUNK_BYTES = 1 << 16

_DECODER = json.JSONDecoder()
_WHITESPACE = " \t\r\n"


def _skip(buffer: str, index: int) -> int:
    while index < len(buffer) and buffer[index] in _WHITESPACE:
        index += 1
    return index


def iter_inventory_records(
    path: str | Path, *, key: str = "records"
) -> Iterator[dict[str, Any]]:
    """Yield each record of ``path``'s ``key`` array (or of a top-level array), in file order.

    A file that cannot be read, or whose array cannot be found, yields nothing.
    A malformed record ends the stream at that point; everything before it was
    yielded.
    """
    try:
        handle = open(path, encoding="utf-8")  # noqa: SIM115 - closed in finally
    except OSError:
        return
    try:
        buffer = ""
        start = -1
        marker = f'"{key}"'
        eof = False
        while start < 0 and not eof:
            chunk = handle.read(CHUNK_BYTES)
            eof = not chunk
            buffer += chunk
            stripped = _skip(buffer, 0)
            if stripped < len(buffer) and buffer[stripped] == "[":
                start = stripped + 1
                break
            found = buffer.find(marker)
            if found >= 0:
                bracket = buffer.find("[", found + len(marker))
                if bracket >= 0:
                    start = bracket + 1
                    break
            if len(buffer) > 4 * CHUNK_BYTES and found < 0:
                # Keep the tail only: the key may straddle a chunk boundary.
                buffer = buffer[-len(marker) :]
        if start < 0:
            return
        buffer = buffer[start:]
        index = 0
        while True:
            index = _skip(buffer, index)
            if index < len(buffer) and buffer[index] == ",":
                index = _skip(buffer, index + 1)
            if index < len(buffer) and buffer[index] == "]":
                return
            try:
                value, end = _DECODER.raw_decode(buffer, index)
            except json.JSONDecodeError:
                chunk = handle.read(CHUNK_BYTES)
                if not chunk:
                    return
                buffer = buffer[index:] + chunk
                index = 0
                continue
            if isinstance(value, dict):
                yield value
            buffer = buffer[end:]
            index = 0
    finally:
        handle.close()


__all__ = ["CHUNK_BYTES", "iter_inventory_records"]
