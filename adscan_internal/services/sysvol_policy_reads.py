"""One read per GPP ``Groups.xml``, shared by the collector and the GPP harvester.

Two readers want the same SYSVOL file: the collector's per-GPO SYSVOL read
(``collector/machine_password_policy.py``) needs the local-group preferences of
``Machine\\Preferences\\Groups\\Groups.xml`` for the graph, and the GPP
credential harvester (``gpp_credential_harvester.py``) needs the ``cpassword``
the same file may carry. Whichever runs first in the session reads the file
once and records BOTH results here; the other takes them instead of opening
the file again.

What is kept is the parse, never the file: the preference items and the
harvester's cpassword leak records (which the harvester holds in memory anyway).
Process memory only, never written to disk. Bounded by :data:`MAX_ENTRIES`
(beyond it a reader simply reads again, so nothing is lost). Thread-safe with a
plain lock (no loop-bound primitive), because the two readers run on different
event loops.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

#: GPOs remembered per process. A directory with more GPOs than this re-reads
#: the rest (no coverage lost, one extra read each).
MAX_ENTRIES = 4096


@dataclass
class GroupsXmlRead:
    """The parse of one GPO's ``Groups.xml``.

    Attributes:
        state: ``read`` / ``absent`` / ``unread`` (the ``gpo_local_groups``
            file states).
        preference_items: The local-group items as stored dicts.
        cpassword_leaks: The harvester's leak records for this file.
        reason: Why it is unread, when it is.
    """

    state: str
    preference_items: tuple[dict[str, Any], ...] = ()
    cpassword_leaks: list[Any] = field(default_factory=list)
    reason: str = ""


_LOCK = threading.Lock()
_READS: dict[tuple[str, str], GroupsXmlRead] = {}


def _key(domain: str, guid: str) -> tuple[str, str]:
    return (str(domain or "").strip().casefold(), str(guid or "").strip("{}").upper())


def record_groups_xml(domain: str, guid: str, read: GroupsXmlRead) -> None:
    """Remember the parse of a GPO's Groups.xml (an unread one is never kept)."""
    if read.state == "unread" or not guid:
        return
    key = _key(domain, guid)
    with _LOCK:
        if key not in _READS and len(_READS) >= MAX_ENTRIES:
            return
        _READS[key] = read


def recorded_groups_xml(domain: str, guid: str) -> GroupsXmlRead | None:
    """The parse another reader recorded for this GPO, or ``None``."""
    with _LOCK:
        return _READS.get(_key(domain, guid))


def forget_all() -> None:
    """Drop every recorded parse (tests, and a session that changes workspace)."""
    with _LOCK:
        _READS.clear()


def groups_xml_relative_path(guid: str) -> str:
    """The SYSVOL path of a GPO's Groups.xml below the domain folder."""
    return f"Policies\\{{{str(guid).strip('{}').upper()}}}\\Machine\\Preferences\\Groups\\Groups.xml"


__all__ = [
    "GroupsXmlRead",
    "MAX_ENTRIES",
    "forget_all",
    "groups_xml_relative_path",
    "record_groups_xml",
    "recorded_groups_xml",
]
