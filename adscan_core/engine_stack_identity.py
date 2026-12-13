"""Which web stack started an engine container: the label and its value.

A platform scan runs its engine in a container labelled
``com.adscanpro.owner=web-scan``. Two web stacks can share one Docker host (the
Enterprise platform and a PRO console side by side, or two consoles), and each
stack's engine reaper stops the engines whose scan no process of ITS stack
supervises. Without a stack identity on the container, a reaper listed the
other stack's engines too, found no lease for them in its own Redis and stopped
them as orphans (release gate 15.1.0: two Enterprise scans stopped by the PRO
console's reaper).

So the worker passes its stack id to the launcher it starts
(:data:`STACK_ID_ENV`), the launcher labels the engine container with it
(:data:`STACK_CONTAINER_LABEL`), and a reaper only ever considers containers
carrying its own id. The id is derived from the stack's own database: the
PostgreSQL cluster's ``system_identifier`` (unique per ``initdb``, stable
across restarts and port changes) plus the database name. Two stacks that share
one database are, by definition, one stack: they share the scans table.

Dependency-light (stdlib only): imported by the launcher on the host and by the
worker.
"""

from __future__ import annotations

import hashlib
import re
from typing import Optional

#: Docker label carrying the stack id on an engine container a web stack started.
STACK_CONTAINER_LABEL = "com.adscanpro.stack"

#: Env var the worker sets on the launcher it starts. The launcher consumes it
#: (a label), it never reaches the engine container's environment.
STACK_ID_ENV = "ADSCAN_ENGINE_STACK_ID"

_STACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def is_valid_stack_id(value: object) -> bool:
    """True for a value usable as the label (lowercase letters, digits, dashes)."""
    return isinstance(value, str) and bool(_STACK_ID_RE.match(value))


def stack_id_from_database(system_identifier: object, database: object) -> Optional[str]:
    """The stack id of a database: ``pg-<20 hex>``, or ``None`` without both parts."""
    system = str(system_identifier or "").strip()
    name = str(database or "").strip()
    if not system or not name:
        return None
    digest = hashlib.sha256(f"{system}/{name}".encode("utf-8")).hexdigest()[:20]
    return f"pg-{digest}"


__all__ = [
    "STACK_CONTAINER_LABEL",
    "STACK_ID_ENV",
    "is_valid_stack_id",
    "stack_id_from_database",
]
