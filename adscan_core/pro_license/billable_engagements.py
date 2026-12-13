"""Billable engagements: which assessments of a domain a partner pays for.

The billing unit of a revenue-share partner is the DOMAIN, identified by its
per-partner domain code (:mod:`adscan_core.pro_license.domain_code`). Each
assessment of a code leaves one record (:class:`AssessmentRecord`): the code,
the run kind, the date, the run id and, for a recheck, its parent run. The
rule that turns records into engagements is the one agreed with partners:

1. A recheck (``adscan recheck``) NEVER opens an engagement. It re-reads what a
   previous scan found; the engagement store already records it as its own run
   with ``kind=recheck`` and a ``parent_run_id``.
2. A full scan of a code with no engagement open opens one. A full scan that
   falls inside the RETEST WINDOW of the engagement already open for that code
   is part of that engagement; at or after the window's end it opens a new one.
   The window runs from the scan that opened the engagement, never from the
   latest retest, so retests cannot chain one engagement forever.
3. The window is a licence value (``retest_window_days``), default
   :data:`DEFAULT_RETEST_WINDOW_DAYS`, read ONLY through
   :func:`resolve_retest_window_days`. Each opening scan records the window in
   force when it ran, and that window governs its engagement: a licence renewed
   with a different window does not change an engagement already sold.
4. WHEN a full scan counts is its COUNT POINT (founder decision 2026-11-23).
   ``admission`` (a trial, an offline engagement licence, and every line written
   before the field existed): the scan counts from the moment assessment of the
   domain began (``assessed_at``). ``collection`` (paid PRO and partner/OEM,
   :data:`adscan_core.pro_license.model.COLLECTION_COUNT_EDITIONS`): the scan
   counts only once the run completed the directory collection of the domain
   (``collected_at``). A scan that failed or was interrupted before that counts
   for nothing: it neither opens an engagement nor is a retest of one, and the
   window of the engagement it would have opened starts at the first scan that
   did collect. A run killed AFTER its collection still counts: the collection
   instant is recorded (and reported) the moment it happens, not at scan end.

Pure: no I/O and no clock. The engine (local register) and the licence server
(reconciliation) both count through :func:`count_engagements`, so the two can
never disagree on what a partner owes. Stdlib only.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from adscan_core.pro_license.run_size import normalize_domain_sizes, normalize_run_status

RUN_KIND_FULL_SCAN = "full_scan"
RUN_KIND_RECHECK = "recheck"
RUN_KINDS = frozenset({RUN_KIND_FULL_SCAN, RUN_KIND_RECHECK})

#: When a full scan counts (rule 4). Absent on a stored line or a server event
#: means :data:`COUNT_AT_ADMISSION`, the rule every engine before this change followed.
COUNT_AT_ADMISSION = "admission"
COUNT_AT_COLLECTION = "collection"
COUNT_POINTS = frozenset({COUNT_AT_ADMISSION, COUNT_AT_COLLECTION})
#: The request and line field that carries it.
COUNT_POINT_KEY = "count_point"

#: Retest window when the licence does not set one. A contractual default, not
#: a guess: the licence (and the licence server's grant) overrides it. This is
#: the fallback for partner/OEM and every edition without its own default below.
DEFAULT_RETEST_WINDOW_DAYS = 90
#: The paid PRO assessment window (founder decision 2026-11-23): a paid PRO
#: licence that sets no explicit window gets 14 days, not the 90-day partner/OEM
#: fallback. A grant's own ``retest_window_days`` still overrides it, and an
#: engagement already opened keeps the window it stamped (rule 3), so this is
#: never retroactive.
PAID_PRO_RETEST_WINDOW_DAYS = 14
#: Edition -> default retest window when the licence sets none. Keyed by the
#: edition STRING to avoid importing the model (which imports this module); the
#: string must match :data:`adscan_core.pro_license.model.EDITION_PAID`.
_RETEST_WINDOW_DEFAULT_BY_EDITION = {"pro": PAID_PRO_RETEST_WINDOW_DAYS}


def default_retest_window_days(edition: Any) -> int:
    """The default retest window for ``edition`` when the licence sets none.

    Paid PRO (``"pro"``) defaults to :data:`PAID_PRO_RETEST_WINDOW_DAYS` (14);
    every other edition, and an unknown or absent edition, falls back to
    :data:`DEFAULT_RETEST_WINDOW_DAYS` (90, partner/OEM).
    """
    if isinstance(edition, str):
        return _RETEST_WINDOW_DEFAULT_BY_EDITION.get(edition, DEFAULT_RETEST_WINDOW_DAYS)
    return DEFAULT_RETEST_WINDOW_DAYS


#: Upper bound on a licence's window, so a malformed value cannot make every
#: later scan of a domain free.
MAX_RETEST_WINDOW_DAYS = 730
#: The licence payload key.
RETEST_WINDOW_KEY = "retest_window_days"


def validate_retest_window_days(value: Any) -> int:
    """Return ``value`` when it is a valid window in days.

    Raises:
        ValueError: not a whole number between 0 and :data:`MAX_RETEST_WINDOW_DAYS`.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_RETEST_WINDOW_DAYS:
        raise ValueError(
            f"The retest window must be a whole number of days between 0 and {MAX_RETEST_WINDOW_DAYS}."
        )
    return value


def resolve_retest_window_days(source: Any) -> int:
    """The retest window of a licence: THE accessor for the value.

    Args:
        source: A licence payload (mapping), an object with a
            ``retest_window_days`` attribute (:class:`ProLicense`), or None.

    Returns:
        The licence's window, or :data:`DEFAULT_RETEST_WINDOW_DAYS` when it
        sets none.

    Raises:
        ValueError: the licence sets an invalid window.
    """
    if source is None:
        return DEFAULT_RETEST_WINDOW_DAYS
    if isinstance(source, Mapping):
        value = source.get(RETEST_WINDOW_KEY)
        edition = source.get("edition")
    else:
        value = getattr(source, RETEST_WINDOW_KEY, None)
        edition = getattr(source, "edition", None)
    if value is None:
        return default_retest_window_days(edition)
    return validate_retest_window_days(value)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_instant(text: Any) -> datetime | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        return _utc(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def format_instant(value: datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class AssessmentRecord:
    """One assessment of one domain code (a usage line).

    Attributes:
        domain_code: The per-partner code of the domain.
        run_kind: :data:`RUN_KIND_FULL_SCAN` or :data:`RUN_KIND_RECHECK`.
        assessed_at: When the assessment of that domain began (UTC).
        run_id: The engine run (the engagement store's run id).
        parent_run_id: For a recheck, the scan it re-checked.
        band: Identity band of the domain at that assessment (``pending`` until counted).
        window_days: Retest window of the licence in force (full scans only).
        run_status: How the run ended (:data:`adscan_core.pro_license.run_size.RUN_STATUSES`):
            ``interrupted`` from admission until the scan end records it; empty
            on a recheck and on a line written before the field existed.
        domain_sizes: The counts of each domain of this code the run assessed
            (:func:`adscan_core.pro_license.run_size.normalize_domain_sizes`),
            or ``None`` when the run recorded none.
        count_point: :data:`COUNT_AT_ADMISSION` or :data:`COUNT_AT_COLLECTION` (rule 4).
        collected_at: When the run completed the directory collection of the
            domain (UTC); ``None`` until it does. Read only under
            :data:`COUNT_AT_COLLECTION`.
    """

    domain_code: str
    run_kind: str
    assessed_at: datetime
    run_id: str = ""
    parent_run_id: str = ""
    band: str = ""
    window_days: int | None = None
    run_status: str = ""
    domain_sizes: tuple[Mapping[str, int | None], ...] | None = None
    count_point: str = COUNT_AT_ADMISSION
    collected_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.run_kind not in RUN_KINDS:
            raise ValueError(f"'{self.run_kind}' is not a run kind ({', '.join(sorted(RUN_KINDS))}).")
        if self.count_point not in COUNT_POINTS:
            raise ValueError(f"'{self.count_point}' is not a count point ({', '.join(sorted(COUNT_POINTS))}).")
        if self.collected_at is not None:
            object.__setattr__(self, "collected_at", _utc(self.collected_at))
        if not self.domain_code:
            raise ValueError("An assessment record needs a domain code.")
        object.__setattr__(self, "assessed_at", _utc(self.assessed_at))
        if self.window_days is not None:
            validate_retest_window_days(self.window_days)
        object.__setattr__(self, "run_status", normalize_run_status(self.run_status) or "")
        sizes = normalize_domain_sizes(self.domain_sizes) if self.domain_sizes is not None else None
        object.__setattr__(self, "domain_sizes", tuple(sizes) if sizes is not None else None)

    @property
    def is_recheck(self) -> bool:
        return self.run_kind == RUN_KIND_RECHECK

    @property
    def counted_at(self) -> datetime | None:
        """The instant this line counts from (rule 4); ``None`` when it does not count.

        A full scan under :data:`COUNT_AT_COLLECTION` that never completed its
        collection does not count at all. A recheck keeps its own date (it is
        attached to an engagement, never counted as one).
        """
        if self.is_recheck or self.count_point == COUNT_AT_ADMISSION:
            return self.assessed_at
        return self.collected_at

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "domain_code": self.domain_code,
            "run_kind": self.run_kind,
            "assessed_at": format_instant(self.assessed_at),
            "run_id": self.run_id,
            "parent_run_id": self.parent_run_id or None,
            "band": self.band or None,
            "run_status": self.run_status or None,
            "domain_sizes": [dict(size) for size in self.domain_sizes] if self.domain_sizes is not None else None,
            COUNT_POINT_KEY: self.count_point,
            "collected_at": format_instant(self.collected_at) if self.collected_at is not None else None,
        }
        if self.window_days is not None:
            data["retest_window_days"] = self.window_days
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssessmentRecord | None:
        """Read a stored line; None when it cannot be one.

        A line written before ``run_kind`` existed is a full scan (rechecks
        never wrote lines then).
        """
        if not isinstance(data, Mapping):
            return None
        at = _parse_instant(data.get("assessed_at"))
        code = data.get("domain_code")
        if at is None or not isinstance(code, str) or not code:
            return None
        kind = data.get("run_kind") or RUN_KIND_FULL_SCAN
        window = data.get(RETEST_WINDOW_KEY)
        try:
            return cls(
                domain_code=code,
                run_kind=str(kind),
                assessed_at=at,
                run_id=str(data.get("run_id") or ""),
                parent_run_id=str(data.get("parent_run_id") or ""),
                band=str(data.get("band") or ""),
                window_days=window if window is not None else None,
                run_status=str(data.get("run_status") or ""),
                domain_sizes=normalize_domain_sizes(data.get("domain_sizes")),
                count_point=str(data.get(COUNT_POINT_KEY) or COUNT_AT_ADMISSION),
                collected_at=_parse_instant(data.get("collected_at")),
            )
        except ValueError:
            return None


@dataclass(frozen=True)
class BillableEngagement:
    """One engagement of one domain code: what a partner owes a line for."""

    domain_code: str
    opened_at: datetime
    opened_by: str
    window_days: int
    band: str = ""
    retest_run_ids: tuple[str, ...] = ()
    recheck_run_ids: tuple[str, ...] = ()

    @property
    def retest_until(self) -> datetime:
        """First instant at which a full scan of the code opens a NEW engagement."""
        return self.opened_at + timedelta(days=self.window_days)

    def covers(self, at: datetime) -> bool:
        return self.opened_at <= _utc(at) < self.retest_until

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_code": self.domain_code,
            "opened_at": format_instant(self.opened_at),
            "opened_by_run_id": self.opened_by,
            "retest_window_days": self.window_days,
            "retest_until": format_instant(self.retest_until),
            "band": self.band or None,
            "retest_run_ids": list(self.retest_run_ids),
            "recheck_run_ids": list(self.recheck_run_ids),
        }


def _sort_key(record: AssessmentRecord) -> tuple[datetime, str]:
    return record.counted_at or record.assessed_at, record.run_id


def count_engagements(
    records: Iterable[AssessmentRecord], *, default_window_days: int = DEFAULT_RETEST_WINDOW_DAYS
) -> list[BillableEngagement]:
    """Group assessment records into billable engagements (rules 1-4).

    Args:
        records: Every known record, any order, any codes.
        default_window_days: Window for an opening scan that recorded none.

    Returns:
        Engagements ordered by opening time, then code.
    """
    validate_retest_window_days(default_window_days)
    # Rule 4: a full scan that never reached its count point is not part of any
    # engagement (neither an opening scan nor a retest).
    ordered = sorted((r for r in records if r.counted_at is not None), key=_sort_key)
    opened: dict[str, list[dict[str, Any]]] = {}
    by_run: dict[tuple[str, str], dict[str, Any]] = {}
    for record in ordered:
        if record.is_recheck:
            continue
        chain = opened.setdefault(record.domain_code, [])
        current = chain[-1] if chain else None
        counted_at = record.counted_at or record.assessed_at
        if current is not None and current["engagement"].covers(counted_at):
            current["retests"].append(record.run_id)
        else:
            window = record.window_days if record.window_days is not None else default_window_days
            current = {
                "engagement": BillableEngagement(
                    record.domain_code, counted_at, record.run_id, window, band=record.band
                ),
                "retests": [],
                "rechecks": [],
            }
            chain.append(current)
        if record.run_id:
            by_run[(record.domain_code, record.run_id)] = current
        if not current["engagement"].band and record.band and record.band != "pending":
            engagement = current["engagement"]
            current["engagement"] = BillableEngagement(
                engagement.domain_code, engagement.opened_at, engagement.opened_by, engagement.window_days, band=record.band
            )

    for record in ordered:
        if not record.is_recheck:
            continue
        target = by_run.get((record.domain_code, record.parent_run_id)) if record.parent_run_id else None
        if target is None:
            earlier = [e for e in opened.get(record.domain_code, []) if e["engagement"].opened_at <= record.assessed_at]
            target = earlier[-1] if earlier else None
        if target is not None:
            target["rechecks"].append(record.run_id)

    result = [
        BillableEngagement(
            item["engagement"].domain_code,
            item["engagement"].opened_at,
            item["engagement"].opened_by,
            item["engagement"].window_days,
            band=item["engagement"].band,
            retest_run_ids=tuple(item["retests"]),
            recheck_run_ids=tuple(item["rechecks"]),
        )
        for chain in opened.values()
        for item in chain
    ]
    return sorted(result, key=lambda e: (e.opened_at, e.domain_code))


def opens_new_engagement(
    record: AssessmentRecord,
    prior: Sequence[AssessmentRecord],
    *,
    window_days: int = DEFAULT_RETEST_WINDOW_DAYS,
) -> bool:
    """Does ``record`` open a new billable engagement, given the ``prior`` records?

    A recheck never does, nor a full scan that has not reached its count point
    (rule 4). A full scan does unless an engagement of its code, opened by an
    EARLIER prior record, still covers its count instant. ``window_days``
    is the window this record would open with (the licence in force); the
    windows of earlier engagements are the ones their opening scans recorded.
    """
    counted_at = record.counted_at
    if record.is_recheck or counted_at is None:
        return False
    earlier = [p for p in prior if p.domain_code == record.domain_code and _sort_key(p) < _sort_key(record)]
    engagements = count_engagements(earlier, default_window_days=window_days)
    return not any(e.covers(counted_at) for e in engagements)


def engagement_summary(
    records: Iterable[AssessmentRecord], *, default_window_days: int = DEFAULT_RETEST_WINDOW_DAYS
) -> dict[str, Any]:
    """The engagements of ``records`` as a serialisable block (register export, reconciliation)."""
    records = list(records)
    engagements = count_engagements(records, default_window_days=default_window_days)
    attached = {run for e in engagements for run in e.recheck_run_ids}
    return {
        "engagements": [e.to_dict() for e in engagements],
        "unattached_rechecks": sorted(r.run_id for r in records if r.is_recheck and r.run_id not in attached),
    }


__all__ = [
    "AssessmentRecord",
    "BillableEngagement",
    "COUNT_AT_ADMISSION",
    "COUNT_AT_COLLECTION",
    "COUNT_POINTS",
    "COUNT_POINT_KEY",
    "DEFAULT_RETEST_WINDOW_DAYS",
    "PAID_PRO_RETEST_WINDOW_DAYS",
    "default_retest_window_days",
    "MAX_RETEST_WINDOW_DAYS",
    "RETEST_WINDOW_KEY",
    "RUN_KINDS",
    "RUN_KIND_FULL_SCAN",
    "RUN_KIND_RECHECK",
    "count_engagements",
    "engagement_summary",
    "format_instant",
    "opens_new_engagement",
    "resolve_retest_window_days",
    "validate_retest_window_days",
]
