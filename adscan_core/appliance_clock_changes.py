"""Clock changes made on the appliance: one trail the platform and the usage report read.

Console option 14 (Date, time and time zone) sets the machine clock, and the
Enterprise license decides with that clock whether new assessments may start.
So a clock change is a licence-relevant fact: the platform's audit log and the
usage report a client sends at renewal must carry it, with who (the appliance
console), the previous time, the new time and the jump, all in UTC.

Four sources write the trail, told apart by the record's ``source``:

* ``console_option_14``: an operator set the clock at the console.
* ``hypervisor_at_start``: the console's boot step (``--sync-hypervisor-clock``,
  run by ``adscan-hypervisor-clock.service`` before the platform is up) stepped
  the clock to the hypervisor's UTC time, and the step was larger than
  :func:`hypervisor_audit_threshold_seconds` (2 minutes, or the licence clock
  tolerance when that is smaller). A smaller correction stays journal-only.
* ``scan_dc_alignment`` and ``scan_clock_restored``: an assessment stepped the
  clock to a domain controller's time (Kerberos sign-ins need it), and the
  clock was put back to real time when the assessment ended, or by the next
  sweep after a session that died with it stepped. Written by the privileged
  host helper, the only process that steps it, with the scan's id and actor
  "ADscan assessment" (hypervisor gate, T3: before, a scan moved the appliance
  an hour ahead and back with no record at all).

A record written before the source existed has no ``source`` key and is an
option 14 change (the boot step wrote no record then); its digest is computed
without the field, so existing trails keep verifying.

Where it lives and who writes it:

* The console (root on the host) appends ONE JSON line per change to
  ``/etc/adscan/clock-changes.jsonl`` (mode 0644, root-owned). The web backend
  sees ``/etc/adscan`` read-only at ``/opt/adscan/host-config``, so the
  platform can read the trail and never write it, and the record exists even
  when the platform is down while the clock is set.
* Each line is chained: ``digest`` is a SHA-256 over the record's facts and the
  previous line's digest (:func:`record_digest`). The console carries its own
  copy of that function (it is stdlib-only and imports nothing from the
  installed tree); a contract test keeps the two identical.
* The backend ingests every record into its audit log, once (keyed by the
  record id), at start and on a timer, and SEALS it into
  ``clock-changes-seal.json`` in the licence directory (:func:`seal_records`),
  beside the licence clock-state the usage ledger is sealed into.

Tamper stance, the same as the usage ledger's. The trail and the seal hold the
same records. A record edited or deleted in the trail is detected (the chain
or the seal disagrees) and reported from the seal (``restored``); a record
edited in the trail before any seal exists breaks the chain and is reported as
``altered``. Removing both needs a shell the delivered appliance does not give.
It is a declaration backed by the contract, not a cryptographic proof: the
appliance holds no signing key.

Pure stdlib; imported by the web backend, the usage report builder
(:mod:`adscan_core.environment_ledger`) and the licence issuer's review tool.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

#: The trail's file name, in ``/etc/adscan`` on the host.
CLOCK_CHANGES_FILENAME = "clock-changes.jsonl"
CLOCK_CHANGES_ENV = "ADSCAN_CLOCK_CHANGES_FILE"
CLOCK_CHANGES_FILES = (
    Path("/opt/adscan/host-config") / CLOCK_CHANGES_FILENAME,
    Path("/etc/adscan") / CLOCK_CHANGES_FILENAME,
)
#: The seal's file name, in the licence directory (written by the backend).
SEAL_FILENAME = "clock-changes-seal.json"
#: Who changed the clock, on every surface (the break-glass uses the same actor).
ACTOR = "appliance console"
#: The audit log action for an ingested record.
AUDIT_ACTION = "appliance_clock_set"

INTEGRITY_OK = "ok"
INTEGRITY_RESTORED = "restored"
INTEGRITY_ALTERED = "altered"

#: The facts a record's digest covers, in this order (the console mirrors it).
DIGEST_FIELDS = ("id", "recorded_at", "actor", "previous", "new", "jump_hours")
#: Facts the digest covers only when the record carries them, so a record
#: written before the field existed keeps its digest (the console mirrors it).
OPTIONAL_DIGEST_FIELDS = ("source", "scan_id")
#: Every fact a record can carry: what the seal keeps and compares.
RECORD_FIELDS = DIGEST_FIELDS + OPTIONAL_DIGEST_FIELDS

#: Where a change came from (the record's ``source``; the console mirrors the
#: two it writes).
SOURCE_CONSOLE = "console_option_14"
SOURCE_HYPERVISOR_AT_START = "hypervisor_at_start"
#: An assessment stepped the clock to a domain controller's time.
SOURCE_SCAN_DC_ALIGNMENT = "scan_dc_alignment"
#: The clock was put back to real time after an assessment had stepped it.
SOURCE_SCAN_CLOCK_RESTORED = "scan_clock_restored"
#: How the audit log, the usage report review and any listing say it, in plain English.
SOURCE_LABELS = {
    SOURCE_CONSOLE: "appliance console option 14",
    SOURCE_HYPERVISOR_AT_START: "set from the hypervisor at start",
    SOURCE_SCAN_DC_ALIGNMENT: "set to a domain controller's time for an assessment",
    SOURCE_SCAN_CLOCK_RESTORED: "put back after an assessment",
}
#: Who changed the clock for a scan record (the console's records keep :data:`ACTOR`).
ACTOR_ASSESSMENT = "ADscan assessment"
#: Where the host helper appends a scan's records: the appliance's configuration
#: directory, which only an appliance has (a developer machine running the
#: launcher writes no trail).
APPLIANCE_CONFIG_DIR = Path("/etc/adscan")

#: A correction from the hypervisor at start larger than this is recorded here
#: (and so in the audit log and the usage report); a smaller one only in the
#: system journal. Lowered to the licence clock tolerance when that is smaller.
HYPERVISOR_AUDIT_THRESHOLD_SECONDS = 120


def hypervisor_audit_threshold_seconds(tolerance_hours: int) -> int:
    """The smaller of 2 minutes and the licence clock tolerance, in seconds."""
    return min(HYPERVISOR_AUDIT_THRESHOLD_SECONDS, max(0, int(tolerance_hours)) * 3600)


def hypervisor_correction_is_recorded(offset_seconds: float, tolerance_hours: int) -> bool:
    """Whether a clock step from the hypervisor at start goes into the trail."""
    return abs(offset_seconds) > hypervisor_audit_threshold_seconds(tolerance_hours)


def source_of(record: dict[str, Any]) -> str:
    """The record's source; a record from before the field is an option 14 change."""
    return str(record.get("source") or SOURCE_CONSOLE)


def source_label(record: dict[str, Any]) -> str:
    """The record's source in plain English."""
    source = source_of(record)
    return SOURCE_LABELS.get(source, source.replace("_", " "))


def actor_of(record: dict[str, Any]) -> str:
    """Who made the change: the record's actor, the console for an older record."""
    return str(record.get("actor") or ACTOR)


def _facts(record: dict[str, Any]) -> dict[str, Any]:
    """The facts a digest and a seal carry: optional ones only when present."""
    facts = {name: record.get(name) for name in DIGEST_FIELDS}
    for name in OPTIONAL_DIGEST_FIELDS:
        if record.get(name) is not None:
            facts[name] = record.get(name)
    return facts


def record_digest(record: dict[str, Any], previous_digest: str) -> str:
    """SHA-256 over the record's facts and the previous record's digest."""
    material = _facts(record)
    material["previous_digest"] = previous_digest
    blob = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def describe_change(previous: Any, new: Any) -> str:
    """``moved forward by 1 h 2 min 5 s`` from two UTC stamps; "" when unreadable."""
    try:
        before = datetime.strptime(str(previous), "%Y-%m-%dT%H:%M:%SZ")
        after = datetime.strptime(str(new), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""
    seconds = int((after - before).total_seconds())
    if seconds == 0:
        return "not moved"
    direction = "forward" if seconds > 0 else "back"
    remaining = abs(seconds)
    days, remaining = divmod(remaining, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, secs = divmod(remaining, 60)
    parts = [f"{days} d"] if days else []
    if hours:
        parts.append(f"{hours} h")
    if minutes:
        parts.append(f"{minutes} min")
    if secs:
        parts.append(f"{secs} s")
    return f"moved {direction} by {' '.join(parts)}"


def jump_hours(previous: datetime, new: datetime) -> float:
    """Signed jump in hours (negative = the clock was moved back), two decimals."""
    return round((new - previous).total_seconds() / 3600.0, 2)


def trail_path(*, env: dict[str, str] | None = None, files: tuple[Path, ...] = CLOCK_CHANGES_FILES) -> Path | None:
    """The trail this process can read, or None. Never raises."""
    source = os.environ if env is None else env
    explicit = str(source.get(CLOCK_CHANGES_ENV, "") or "").strip()
    if explicit:
        return Path(explicit)
    for path in files:
        if path.is_file():
            return path
    return None


@dataclass
class ClockChangeTrail:
    """What the trail file says: its records, in order, and whether the chain holds."""

    records: list[dict[str, Any]] = field(default_factory=list)
    chain_valid: bool = True


def read_trail(path: Path | None) -> ClockChangeTrail:
    """Parse and verify the trail. A missing file is an empty, valid trail; never raises."""
    if path is None:
        return ClockChangeTrail()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ClockChangeTrail()
    records: list[dict[str, Any]] = []
    valid = True
    previous = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            valid = False
            continue
        if not isinstance(record, dict) or not record.get("id"):
            valid = False
            continue
        if record.get("previous_digest") != previous or record.get("digest") != record_digest(record, previous):
            valid = False
        previous = str(record.get("digest") or "")
        records.append(record)
    return ClockChangeTrail(records=records, chain_valid=valid)


def _public(record: dict[str, Any], *, restored: bool = False) -> dict[str, Any]:
    out = _facts(record)
    out["restored"] = restored
    return out


def _read_seal(directory: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads((directory / SEAL_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    records = data.get("records") if isinstance(data, dict) else None
    return [dict(r) for r in records if isinstance(r, dict) and r.get("id")] if isinstance(records, list) else []


@contextlib.contextmanager
def _lock(directory: Path) -> Iterator[None]:
    from adscan_core.environment_ledger import state_file_lock  # noqa: PLC0415 - avoid an import cycle

    with state_file_lock(directory):
        yield


def seal_records(records: list[dict[str, Any]], directory: Path) -> int:
    """Add the trail's records the seal does not hold yet. Never removes one. Returns how many were added."""
    directory.mkdir(parents=True, exist_ok=True)
    with _lock(directory):
        sealed = _read_seal(directory)
        known = {str(r.get("id")) for r in sealed}
        added = [_public(r) for r in records if str(r.get("id")) not in known]
        if not added:
            return 0
        for entry in added:
            entry.pop("restored", None)
        payload = {"records": sealed + added}
        fd, tmp = tempfile.mkstemp(prefix=".clock-seal-", dir=str(directory))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, directory / SEAL_FILENAME)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return len(added)


def clock_changes_for_report(directory: Path, path: Path | None = None) -> dict[str, Any]:
    """The usage report's ``clock_changes`` block: every change, and whether the trail held.

    ``records`` are in time order; a record the trail lost or that disagrees
    with its seal comes from the seal and is marked ``restored``.
    """
    trail = read_trail(path if path is not None else trail_path())
    sealed = {str(r.get("id")): r for r in _read_seal(directory)}
    by_id: dict[str, dict[str, Any]] = {}
    restored_any = False
    for record in trail.records:
        rid = str(record.get("id"))
        seal = sealed.get(rid)
        if seal is not None and any(seal.get(k) != record.get(k) for k in RECORD_FIELDS):
            by_id[rid] = _public(seal, restored=True)
            restored_any = True
        else:
            by_id[rid] = _public(record)
    for rid, seal in sealed.items():
        if rid not in by_id:
            by_id[rid] = _public(seal, restored=True)
            restored_any = True
    records = sorted(by_id.values(), key=lambda r: str(r.get("recorded_at") or ""))
    for record in records:
        record["source"] = source_of(record)
        record["source_label"] = source_label(record)
    if restored_any:
        integrity = INTEGRITY_RESTORED
    elif not trail.chain_valid:
        integrity = INTEGRITY_ALTERED
    else:
        integrity = INTEGRITY_OK
    return {"actor": ACTOR, "integrity": integrity, "records": records}


def audit_entries(records: list[dict[str, Any]], known_ids: set[str]) -> list[tuple[str, dict[str, Any]]]:
    """``(record id, audit details)`` for each record not in the audit log yet, in trail order.

    The platform's ingest writes exactly these, so running it again writes nothing.
    """
    out: list[tuple[str, dict[str, Any]]] = []
    seen = set(known_ids)
    for record in records:
        rid = str(record.get("id") or "")
        if not rid or rid in seen:
            continue
        seen.add(rid)
        out.append(
            (
                rid,
                {
                    "source": source_label(record),
                    "previous_time_utc": record.get("previous"),
                    "new_time_utc": record.get("new"),
                    "change": describe_change(record.get("previous"), record.get("new")),
                    "jump_hours": record.get("jump_hours"),
                    "recorded_at_utc": record.get("recorded_at"),
                    **({"scan_id": record["scan_id"]} if record.get("scan_id") else {}),
                },
            )
        )
    return out


def describe_record(record: dict[str, Any]) -> str:
    """One line for a reviewer or a log: ``2026-11-17T16:20:44Z -> 2026-11-16T04:00:00Z (-36.35 h)``."""
    hours = record.get("jump_hours")
    jump = f"{hours:+.2f} h" if isinstance(hours, (int, float)) else "jump unknown"
    return (
        f"{record.get('previous')} -> {record.get('new')} ({jump}), {source_label(record)}, "
        f"recorded at {record.get('recorded_at')}"
    )


def utc_text(value: datetime) -> str:
    """``2026-11-17T16:20:44Z``."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def writable_trail_path(
    *, env: dict[str, str] | None = None, config_dir: Path = APPLIANCE_CONFIG_DIR
) -> Path | None:
    """Where this process appends a record, or None when it is not on an appliance."""
    source = os.environ if env is None else env
    explicit = str(source.get(CLOCK_CHANGES_ENV, "") or "").strip()
    if explicit:
        return Path(explicit)
    return config_dir / CLOCK_CHANGES_FILENAME if config_dir.is_dir() else None


def _last_digest(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
    for line in reversed(text.splitlines()):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("digest"):
            return str(record["digest"])
    return ""


@contextlib.contextmanager
def _append_lock(path: Path) -> Iterator[None]:
    """Serialise appenders on this host (two helpers, two scans). POSIX only."""
    try:
        import fcntl  # noqa: PLC0415 - POSIX; the appliance is Linux
    except ImportError:
        yield
        return
    handle = open(path.with_name(f".{path.name}.lock"), "a+b")  # noqa: SIM115 - closed below
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        handle.close()


def append_record(
    path: Path,
    previous: datetime,
    new: datetime,
    *,
    source: str,
    actor: str,
    scan_id: str | None = None,
    recorded_at: datetime | None = None,
) -> dict[str, Any]:
    """Append one chained record (mode 0644, one JSON line, fsync'd); return it.

    The same record shape the console writes (``build_clock_change_record`` in
    the console mirrors it), so the platform ingests it with the rest.
    """
    import secrets  # noqa: PLC0415 - only a writer needs it

    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with _append_lock(path):
        previous_digest = _last_digest(path) if path.exists() else ""
        record: dict[str, Any] = {
            "id": secrets.token_hex(16),
            "recorded_at": utc_text(recorded_at or datetime.now(timezone.utc)),
            "actor": actor,
            "previous": utc_text(previous),
            "new": utc_text(new),
            "jump_hours": jump_hours(previous, new),
            "source": source,
        }
        if scan_id:
            record["scan_id"] = scan_id
        record["previous_digest"] = previous_digest
        record["digest"] = record_digest(record, previous_digest)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o644)
    return record


#: A scan step or restore smaller than this is not a clock change worth a record
#: (the clock guard never steps a clock already within 2 minutes of the DC's).
SCAN_STEP_RECORD_THRESHOLD_SECONDS = 60


def record_scan_clock_change(
    previous: datetime,
    new: datetime,
    *,
    restored: bool,
    scan_ids: tuple[str, ...] | list[str] = (),
    path: Path | None = None,
) -> dict[str, Any] | None:
    """The host helper's one call: record a scan's step or restore. Never raises.

    ``None`` when nothing was written: not an appliance, a move under
    :data:`SCAN_STEP_RECORD_THRESHOLD_SECONDS`, or an unwritable trail.
    """
    target = path if path is not None else writable_trail_path()
    if target is None:
        return None
    if abs((new - previous).total_seconds()) < SCAN_STEP_RECORD_THRESHOLD_SECONDS:
        return None
    named = [str(s).strip() for s in scan_ids if str(s or "").strip()]
    try:
        return append_record(
            target,
            previous,
            new,
            source=SOURCE_SCAN_CLOCK_RESTORED if restored else SOURCE_SCAN_DC_ALIGNMENT,
            actor=ACTOR_ASSESSMENT,
            scan_id=", ".join(dict.fromkeys(named)) or None,
        )
    except OSError:
        return None


__all__ = [
    "ACTOR",
    "ACTOR_ASSESSMENT",
    "APPLIANCE_CONFIG_DIR",
    "SCAN_STEP_RECORD_THRESHOLD_SECONDS",
    "SOURCE_SCAN_CLOCK_RESTORED",
    "SOURCE_SCAN_DC_ALIGNMENT",
    "actor_of",
    "append_record",
    "record_scan_clock_change",
    "writable_trail_path",
    "AUDIT_ACTION",
    "CLOCK_CHANGES_ENV",
    "CLOCK_CHANGES_FILENAME",
    "ClockChangeTrail",
    "DIGEST_FIELDS",
    "HYPERVISOR_AUDIT_THRESHOLD_SECONDS",
    "OPTIONAL_DIGEST_FIELDS",
    "RECORD_FIELDS",
    "SOURCE_CONSOLE",
    "SOURCE_HYPERVISOR_AT_START",
    "SOURCE_LABELS",
    "INTEGRITY_ALTERED",
    "INTEGRITY_OK",
    "INTEGRITY_RESTORED",
    "SEAL_FILENAME",
    "audit_entries",
    "clock_changes_for_report",
    "describe_change",
    "describe_record",
    "hypervisor_audit_threshold_seconds",
    "hypervisor_correction_is_recorded",
    "jump_hours",
    "read_trail",
    "record_digest",
    "seal_records",
    "source_label",
    "source_of",
    "trail_path",
    "utc_text",
]
