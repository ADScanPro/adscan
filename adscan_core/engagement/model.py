"""Data model of the coverage-aware reconciliation SSOT.

Stdlib only. See ``docs/superpowers/specs/2026-11-03-engagement-state-and-reverification-design.md``
section 5 for the rules these types carry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Mapping, Optional


class CheckStatus(str, Enum):
    """Outcome of one check in one run."""

    RAN = "ran"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"


class Transition(str, Enum):
    """Lifecycle decision for one item in one run."""

    NEW = "new"
    STILL_PRESENT = "still_present"
    REMEDIATED = "remediated"
    REOPENED = "reopened"
    NOT_REEVALUATED = "not_reevaluated"
    TERMINAL_UNCHANGED = "terminal_unchanged"
    #: The item's key was RETIRED and replaced by successor keys that this run
    #: produced (``adscan_core.engagement.finding_succession``). Not a fix:
    #: nothing about the weakness changed, the finding was re-expressed. Closed,
    #: never counted as remediated.
    SUPERSEDED = "superseded"
    #: The item is absent because the run read the object it acts on as
    #: deleted (in the Recycle Bin). Not a fix: nothing about the item's own
    #: condition was observed to change.
    OBJECT_REMOVED = "object_removed"


class Vantage(IntEnum):
    """How much of the directory the run's start credential could observe."""

    UNAUTH = 0
    AUTH = 1
    PRIVILEGED_READ = 2


#: Run statuses. Only ``complete`` may close anything.
RUN_COMPLETE = "complete"
RUN_PARTIAL = "partial"
RUN_INTERRUPTED = "interrupted"
RUN_UNKNOWN = "unknown"

#: Item statuses ``PriorItem.status`` understands.
STATUS_OPEN = "open"
STATUS_REOPENED = "reopened"
STATUS_REMEDIATED = "remediated"
STATUS_ACCEPTED = "accepted"
STATUS_FALSE_POSITIVE = "false_positive"
#: Closed because the object it acts on is no longer in the directory. Neither
#: open (there is nothing left to act on) nor remediated (no fix was observed).
STATUS_OBJECT_REMOVED = "object_removed"
#: Closed because the finding key was retired and replaced by successor keys
#: this run produced (``adscan_core.engagement.finding_succession``). Not a fix:
#: the weakness is re-expressed under new keys, never remediated.
STATUS_SUPERSEDED = "superseded"
#: ``ItemResult.reason`` of a ``NEW`` item that is the successor of a retired key
#: the previous run held open: first seen under this key, but not a new weakness.
REASON_SUCCEEDS_RETIRED = "succeeds_retired_finding"
TERMINAL_STATUSES = frozenset({STATUS_ACCEPTED, STATUS_FALSE_POSITIVE})
STATUS_ACTIVE = "active"  # attack paths (findings use STATUS_OPEN)
ACTIVE_STATUSES = frozenset({STATUS_OPEN, STATUS_ACTIVE, STATUS_REOPENED})


@dataclass(frozen=True)
class CheckCoverage:
    """What one check did, on which scope, in one run."""

    check_id: str
    status: CheckStatus
    domain_id: str
    scope_kind: str = "domain"
    examined: Optional[int] = None
    total: Optional[int] = None
    examined_ids: Optional[frozenset[str]] = None
    reason: str = ""


@dataclass(frozen=True)
class RunCoverage:
    """Coverage of one run, keyed by ``(check_id, domain_id)``."""

    run_status: str
    vantage: Vantage
    checks: Mapping[tuple[str, str], CheckCoverage] = field(default_factory=dict)
    #: Id of the run that produced this coverage. The artifacts that run wrote
    #: carry the same id, so a consumer can tell whether the coverage still
    #: describes the files on disk (``coverage_io.bind_coverage_to_artifact``).
    run_id: str = ""


@dataclass(frozen=True)
class PriorItem:
    """An item as the ledger knew it before this run."""

    item_id: str
    kind: str
    key: str
    domain_id: str
    object_id: Optional[str]
    status: str
    last_vantage: Vantage = Vantage.UNAUTH


@dataclass(frozen=True)
class Observed:
    """An item this run observed to be present."""

    item_id: str
    kind: str
    key: str
    domain_id: str
    object_id: Optional[str] = None
    #: For a successor of a retired finding key: whether this run's finding
    #: covers what the retired key covered (``finding_succession``). Only such a
    #: successor continues the retired item's history.
    continues_retired: bool = False


@dataclass(frozen=True)
class ItemResult:
    """The reconciliation decision for one item."""

    item_id: str
    transition: Transition
    reason: str = ""
    #: For a successor that continues a retired item: the retired item, whose
    #: first sighting the successor keeps (time to remediate stays honest).
    predecessor_item_id: str = ""


#: :meth:`DirectoryPresence.absence` verdicts.
OBJECT_DELETED = "deleted"
OBJECT_NOT_SEEN = "not_seen"


@dataclass(frozen=True)
class DirectoryPresence:
    """What one run established about the domain's security principals.

    Built from the graph the run wrote (``engagement_items.directory_presence``).
    Only an object of THIS domain (its SID under ``domain_sid``) is judged: a
    foreign principal, a well-known SID or a GUID-keyed object is never
    classified, because this domain's collection does not enumerate it.

    Deletion is a positive observation, never an inference from absence. An
    object is DELETED only when the run read it in the Recycle Bin (the
    collector stamps it ``tombstoned``, which needs a read of
    ``CN=Deleted Objects``). An object the run neither found live nor found
    deleted is NOT SEEN: it may be gone, or hidden from this run's account by
    its permissions, and the run cannot tell which (gate finding R54).

    Attributes:
        domain_sid: The domain's SID (``S-1-5-21-a-b-c``); empty disables the rule.
        live_object_ids: Object ids of the principals the run collected as existing.
        deleted_object_ids: Object ids the run read as deleted in the Recycle Bin.
    """

    domain_sid: str = ""
    live_object_ids: frozenset[str] = frozenset()
    deleted_object_ids: frozenset[str] = frozenset()

    def absence(self, object_id: Optional[str]) -> Optional[str]:
        """Why an object of this domain is not live in the run, or ``None``.

        Returns:
            ``OBJECT_DELETED`` when the run read it deleted, ``OBJECT_NOT_SEEN``
            when the run neither found it live nor found it deleted, ``None``
            when it is live or not a principal of this domain.
        """
        sid = str(self.domain_sid or "").strip().upper()
        oid = str(object_id or "").strip().upper()
        if not sid or not oid.startswith(sid + "-") or oid in self.live_object_ids:
            return None
        if oid in self.deleted_object_ids:
            return OBJECT_DELETED
        return OBJECT_NOT_SEEN
