"""The password recovery job store: one directory per workspace, the source of truth.

Design: ``docs/superpowers/specs/2026-12-09-password-recovery-service.md``
sections 5.2 (the store), 5.3 (how an enqueue writes or joins a job) and 5.5
(the outbox). Every executor of password recovery records its work here: the
in-process background job of a scan or an ``adscan start`` session, the
foreground ``adscan recover`` run, and the machine-level service. So nothing is
lost when a session ends, a later run resumes exactly what is left, and the
platform can show and control the work without reading engine memory.

LAYOUT
------
Two top-level workspace directories, both kept across scans
(``adscan_core.workspace_retention``) and owned by the workspace (a run's copy
never replaces them):

``password_recovery/`` (:data:`STORE_DIRNAME`): metadata, never a secret::

    jobs/<key>/job.json          identity, state, effort, tier (one writer after creation)
    jobs/<key>/subscribers.log   one scan id per line (O_APPEND, read as a set)
    jobs/<key>/platform_scans.log  the platform scans it serves (same rules)
    jobs/<key>/requests/<id>.json  a higher effort another scan asked for
    control.json                 stop requests from a person
    service.json                 the service's status for this workspace
    report_versions.json         per scan: the jobs its report states as continuing,
                                 the version issued when they settled, the Tier 0
                                 recoveries notified (adscan_core.password_recovery_versions)

``recovery_vault/`` (:data:`VAULT_DIRNAME`): secret-class material, a secret
directory of ``adscan_core.workspace_sealed_files`` (sealed on the Enterprise
appliance, removed by "Remove secrets")::

    jobs/<key>/hashes            the hash lines of the job
    outbox/<result id>.json      one recovery, with its password, until applied

A job is keyed by (domain, account, password epoch, hash kind)
(:func:`job_key`). The epoch is the credential ledger's: the key version first,
``pwdLastSet`` as the fallback. An NT hash is unsalted, so its own keyed
fingerprint identifies the password whatever the directory says; an account
whose epoch is unknown is keyed by the capture, so nothing is wrongly reused.
A roast hash is salted per request: two captures of one password are different
hashes, so a job is never keyed by the hash, and with the epoch unchanged the
hash the job already holds is kept.

THE WRITE-BACK RULE
-------------------
Nothing here writes the credential store, the graph or the credential ledger.
A recovery is written to the outbox; the holder of the workspace's engagement
history applies it through the one crack-outcome path
(``adscan_internal.services.password_recovery``). An outbox entry is removed
only once applied, or by the secret purge.

Stdlib only: the engine, the platform worker and the backend import it.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets as _secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

#: Metadata directory (no secret). Kept across scans.
STORE_DIRNAME = "password_recovery"
#: Secret-class directory (hash lines, recovered passwords). A secret directory
#: of ``workspace_sealed_files``: sealed on the appliance. Kept across scans.
VAULT_DIRNAME = "recovery_vault"

JOB_SCHEMA = "adscan.password_recovery_job/1"
RESULT_SCHEMA = "adscan.password_recovery_result/1"
CONTROL_SCHEMA = "adscan.password_recovery_control/1"

STATE_QUEUED = "queued"
STATE_RUNNING = "running"
STATE_PAUSED = "paused"
STATE_RECOVERED = "recovered"
STATE_EXHAUSTED = "exhausted"
STATE_STOPPED = "stopped"
STATE_SUPERSEDED = "superseded"

STATES: frozenset[str] = frozenset(
    {
        STATE_QUEUED,
        STATE_RUNNING,
        STATE_PAUSED,
        STATE_RECOVERED,
        STATE_EXHAUSTED,
        STATE_STOPPED,
        STATE_SUPERSEDED,
    }
)
#: Work is still owed: a scheduler picks these up.
OPEN_STATES: frozenset[str] = frozenset({STATE_QUEUED, STATE_RUNNING, STATE_PAUSED})
#: The stop reason of a job whose hashes were removed with the workspace's
#: secrets (``workspace_secret_purge``): it has nothing left to resume.
STOP_SECRETS_REMOVED = "secrets_removed"
#: Nothing more runs on its own. A stopped job resumes only when asked.
SETTLED_STATES: frozenset[str] = frozenset(
    {STATE_RECOVERED, STATE_EXHAUSTED, STATE_STOPPED, STATE_SUPERSEDED}
)

#: Effort order: a job runs the highest effort any subscriber asked for.
EFFORT_ORDER: tuple[str, ...] = ("fast", "balanced", "thorough")

# Hash families by hashcat mode. Mirrors
# ``adscan_internal.services.cracking.crack_outcome`` (drift-tested there):
# this module is stdlib only and cannot import the engine.
_KERBEROAST_MODES = frozenset({"13100", "19600", "19700"})
_ASREP_MODES = frozenset({"18200", "32100", "32200"})
_FAMILY_BY_MODE = {
    "1000": "nt",
    "5500": "netntlmv1",
    "5600": "netntlmv2",
    "31300": "timeroast",
}

_JOBS = "jobs"
_OUTBOX = "outbox"
_REQUESTS = "requests"
_JOB_FILE = "job.json"
_SUBSCRIBERS_FILE = "subscribers.log"
#: The platform scans (``ADSCAN_SCAN_ID``) a job serves, one per line, read as a
#: set. Separate from the subscribers (credential-ledger scan ids, one per engine
#: process): the platform keys its report versions and notifications on these.
_PLATFORM_SCANS_FILE = "platform_scans.log"
_HASHES_FILE = "hashes"
_CONTROL_FILE = "control.json"
_ALL = "*"


# ── keys ─────────────────────────────────────────────────────────────────────


def hash_kind(mode: object) -> str:
    """The crack family plus mode of a hashcat mode (``nt``, ``kerberoast-13100``...)."""
    m = str(mode or "").strip()
    if m in _KERBEROAST_MODES:
        return f"kerberoast-{m}"
    if m in _ASREP_MODES:
        return f"asrep-{m}"
    family = _FAMILY_BY_MODE.get(m)
    if family == "nt":
        return "nt"
    if family:
        return f"{family}-{m}"
    return f"mode-{m or 'unknown'}"


def _positive(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def epoch_component(
    epoch: Mapping[str, Any] | None,
    *,
    nt_fingerprint: str = "",
    capture_id: str = "",
) -> str:
    """The password-epoch part of a job key.

    An NT hash's own fingerprint wins (the hash IS the password). Then the key
    version, then ``pwdLastSet``. With none of them, the capture id, so each
    capture of an account with an unknown epoch is its own job.
    """
    if str(nt_fingerprint or "").strip():
        return f"nt:{str(nt_fingerprint).strip()}"
    data = epoch if isinstance(epoch, Mapping) else {}
    kvno = data.get("kvno")
    if kvno is not None:
        try:
            return f"kvno:{int(kvno)}"
        except (TypeError, ValueError):
            pass
    pwd = _positive(data.get("pwdlastset"))
    if pwd is not None:
        return f"pwdlastset:{pwd}"
    capture = str(capture_id or "").strip() or _secrets.token_hex(8)
    return f"capture:{capture}"


def _norm(value: object) -> str:
    return str(value or "").strip().casefold()


def job_key(domain: str, account: str, epoch_part: str, kind: str) -> str:
    """``sha256(domain, account, epoch, hash kind)[:16]``, case-insensitive on names."""
    material = "\x1f".join((_norm(domain), _norm(account), str(epoch_part), str(kind)))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _effort_rank(effort: object) -> int:
    value = str(effort or "").strip().lower()
    return EFFORT_ORDER.index(value) if value in EFFORT_ORDER else -1


def higher_effort(a: object, b: object) -> str:
    """The higher of two efforts (``""`` when neither is known)."""
    ra, rb = _effort_rank(a), _effort_rank(b)
    if ra < 0 and rb < 0:
        return ""
    return EFFORT_ORDER[max(ra, rb)]


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# ── file helpers ─────────────────────────────────────────────────────────────


def _atomic_write(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{_secrets.token_hex(4)}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _atomic_write_json(path: Path, payload: Any) -> None:
    _atomic_write(path, json.dumps(payload, indent=1, sort_keys=True))


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


# ── the store ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class JobSpec:
    """What an enqueuer knows about one account's hash.

    ``epoch`` is the ledger epoch as a dict (``kvno`` / ``pwdlastset``);
    ``nt_fingerprint`` is set for NT hashes; ``capture_id`` names the capture
    when the epoch is unknown. ``subscriber`` is the scan (ledger scan id) that
    asked for the job.
    """

    domain: str
    account: str
    mode: str
    epoch: Mapping[str, Any] = field(default_factory=dict)
    effort: str = ""
    capture_origin: str = ""
    privilege_tier: str | None = None
    subscriber: str = ""
    nt_fingerprint: str = ""
    capture_id: str = ""
    #: The platform scan that enqueued it (``ADSCAN_SCAN_ID``), empty outside the platform.
    platform_scan: str = ""

    @property
    def hash_kind(self) -> str:
        return hash_kind(self.mode)

    @property
    def epoch_part(self) -> str:
        return epoch_component(
            self.epoch, nt_fingerprint=self.nt_fingerprint, capture_id=self.capture_id
        )


class RecoveryStore:
    """The job store of one workspace (``workspace_root`` is its directory)."""

    def __init__(self, workspace_root: str | os.PathLike[str]) -> None:
        self.root = Path(workspace_root)
        self.meta = self.root / STORE_DIRNAME
        self.vault = self.root / VAULT_DIRNAME

    # paths ------------------------------------------------------------------

    def job_dir(self, key: str) -> Path:
        return self.meta / _JOBS / key

    def hash_file_path(self, key: str) -> str:
        return str(self.vault / _JOBS / key / _HASHES_FILE)

    def _outbox_dir(self) -> Path:
        return self.vault / _OUTBOX

    # reading ----------------------------------------------------------------

    def _subscribers(self, key: str, filename: str = _SUBSCRIBERS_FILE) -> list[str]:
        out: list[str] = []
        try:
            with open(self.job_dir(key) / filename, encoding="utf-8") as handle:
                for line in handle:
                    value = line.strip()
                    if value and value not in out:
                        out.append(value)
        except OSError:
            pass
        return out

    def _requested_effort(self, key: str) -> str:
        best = ""
        directory = self.job_dir(key) / _REQUESTS
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            return best
        for name in names:
            request = _read_json(directory / name) or {}
            best = higher_effort(best, request.get("effort"))
        return best

    def read_job(self, key: str) -> dict[str, Any] | None:
        """The job with its subscribers and requested effort folded in."""
        job = _read_json(self.job_dir(key) / _JOB_FILE)
        if job is None:
            return None
        job["subscribers"] = self._subscribers(key)
        job["platform_scans"] = self._subscribers(key, _PLATFORM_SCANS_FILE)
        job["effort"] = higher_effort(job.get("effort"), self._requested_effort(key)) or str(
            job.get("effort") or ""
        )
        job["key"] = key
        return job

    def iter_jobs(self) -> list[dict[str, Any]]:
        try:
            keys = sorted(os.listdir(self.meta / _JOBS))
        except OSError:
            return []
        jobs = []
        for key in keys:
            job = self.read_job(key)
            if job is not None:
                jobs.append(job)
        return jobs

    def open_jobs(self, *, include_stopped: bool = False) -> list[dict[str, Any]]:
        wanted = set(OPEN_STATES) | ({STATE_STOPPED} if include_stopped else set())
        return [job for job in self.iter_jobs() if job.get("state") in wanted]

    def stop_open_jobs(self, reason: str) -> int:
        """End every open job ``stopped`` with ``reason``. Returns how many.

        Used when the workspace's hash lists are gone (the secret purge,
        reason ``secrets_removed``): a job without its hashes cannot run, and
        it must never read ``exhausted``.
        """
        count = 0
        for job in self.open_jobs():
            self.update_job(job["key"], state=STATE_STOPPED, stop_reason=str(reason))
            count += 1
        return count

    def hash_lines(self, key: str) -> list[str]:
        try:
            with open(self.hash_file_path(key), encoding="utf-8", errors="replace") as handle:
                return [line.rstrip("\n") for line in handle if line.strip()]
        except OSError:
            return []

    # writing ----------------------------------------------------------------

    def update_job(self, key: str, **fields: Any) -> dict[str, Any]:
        """Update the job record (the single writer after creation)."""
        state = fields.get("state")
        if state is not None and state not in STATES:
            raise ValueError(f"unknown password recovery job state: {state!r}")
        path = self.job_dir(key) / _JOB_FILE
        job = _read_json(path)
        if job is None:
            raise KeyError(key)
        job.update(fields)
        job["updated_at"] = _now()
        _atomic_write_json(path, job)
        return job

    def _append_subscriber(self, key: str, subscriber: str, filename: str = _SUBSCRIBERS_FILE) -> None:
        subscriber = str(subscriber or "").strip()
        if not subscriber or os.sep in subscriber or "\n" in subscriber:
            return
        if subscriber in self._subscribers(key, filename):
            return
        path = self.job_dir(key) / filename
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(f"{subscriber}\n")

    def _write_hashes(self, key: str, lines: Iterable[str]) -> None:
        text = "".join(f"{line.strip()}\n" for line in lines if str(line).strip())
        _atomic_write(Path(self.hash_file_path(key)), text)

    def _supersede_other_epochs(self, spec: JobSpec, keep: str) -> None:
        for job in self.iter_jobs():
            if job["key"] == keep or job.get("state") not in OPEN_STATES:
                continue
            if (
                _norm(job.get("domain")) == _norm(spec.domain)
                and _norm(job.get("account")) == _norm(spec.account)
                and job.get("hash_kind") == spec.hash_kind
            ):
                self.update_job(job["key"], state=STATE_SUPERSEDED, superseded_by=keep)

    def create_or_join(self, spec: JobSpec, hash_lines: Iterable[str]) -> tuple[str, bool]:
        """Write the job for ``spec``, or join the existing one. Returns ``(key, created)``.

        Rules (spec 5.3): an open job with the same key is joined (subscriber
        added, effort raised through a request file); a STOPPED one is reopened
        (a new capture at the same epoch resumes it from what the ledger
        recorded); a recovered or exhausted one is left as it is (nothing more
        to do at that epoch). A new job supersedes any open job of the same
        account and hash kind at another epoch.
        """
        lines = [str(line) for line in hash_lines if str(line).strip()]
        key = job_key(spec.domain, spec.account, spec.epoch_part, spec.hash_kind)
        directory = self.job_dir(key)
        directory.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            self._join(key, spec)
            return key, False
        now = _now()
        self._write_hashes(key, lines)
        _atomic_write_json(
            directory / _JOB_FILE,
            {
                "schema": JOB_SCHEMA,
                "key": key,
                "domain": spec.domain,
                "account": spec.account,
                "epoch": dict(spec.epoch or {}),
                "epoch_part": spec.epoch_part,
                "hash_kind": spec.hash_kind,
                "mode": str(spec.mode),
                "capture_origin": spec.capture_origin,
                "privilege_tier": spec.privilege_tier,
                "effort": higher_effort(spec.effort, "") or str(spec.effort or ""),
                "state": STATE_QUEUED,
                "created_at": now,
                "updated_at": now,
                "last_error": "",
            },
        )
        self._append_subscriber(key, spec.subscriber)
        self._append_subscriber(key, spec.platform_scan, _PLATFORM_SCANS_FILE)
        self._supersede_other_epochs(spec, key)
        return key, True

    def _join(self, key: str, spec: JobSpec) -> None:
        self._append_subscriber(key, spec.subscriber)
        self._append_subscriber(key, spec.platform_scan, _PLATFORM_SCANS_FILE)
        job = self.read_job(key)
        if job is None:
            return
        if _effort_rank(spec.effort) > _effort_rank(job.get("effort")):
            name = (spec.subscriber or _secrets.token_hex(4)).replace(os.sep, "_")
            _atomic_write_json(
                self.job_dir(key) / _REQUESTS / f"{name}.json",
                {"effort": spec.effort, "at": _now()},
            )
        if job.get("state") == STATE_STOPPED:
            # A new capture resumes it; the stop that ended it no longer applies.
            self._withdraw_stop(key)
            self.update_job(key, state=STATE_QUEUED, reopened_at=_now())

    # stop requests -----------------------------------------------------------

    def _control(self) -> dict[str, Any]:
        return _read_json(self.meta / _CONTROL_FILE) or {"schema": CONTROL_SCHEMA, "stop": []}

    def request_stop(self, key: str | None = None) -> None:
        """Ask the executor to stop one job, or every job of the workspace."""
        control = self._control()
        stops = [str(s) for s in control.get("stop") or []]
        target = key or _ALL
        if target not in stops:
            stops.append(target)
        control.update({"schema": CONTROL_SCHEMA, "stop": stops, "at": _now()})
        _atomic_write_json(self.meta / _CONTROL_FILE, control)

    def stop_requested(self, key: str) -> bool:
        stops = {str(s) for s in self._control().get("stop") or []}
        return _ALL in stops or key in stops

    def clear_stop(self, key: str | None = None) -> None:
        control = self._control()
        stops = [str(s) for s in control.get("stop") or []]
        stops = [] if key is None else [s for s in stops if s != key]
        control.update({"schema": CONTROL_SCHEMA, "stop": stops, "at": _now()})
        _atomic_write_json(self.meta / _CONTROL_FILE, control)

    def request_stop_of_open_jobs(self) -> int:
        """Ask the executor to stop every job open now (the console's Stop workspace).

        One request per job, never the workspace-wide ``*``: a job a later scan
        enqueues is not stopped by a request made before it existed. Returns
        how many jobs were asked to stop.
        """
        keys = [str(j["key"]) for j in self.open_jobs()]
        if not keys:
            return 0
        control = self._control()
        stops = [str(s) for s in control.get("stop") or []]
        stops += [k for k in keys if k not in stops]
        control.update({"schema": CONTROL_SCHEMA, "stop": stops, "at": _now()})
        _atomic_write_json(self.meta / _CONTROL_FILE, control)
        return len(keys)

    def resume_job(self, key: str) -> bool:
        """Put a job a person stopped back in the queue. Returns whether it changed.

        Only a ``stopped`` job resumes (a recovered, exhausted or superseded job
        has nothing left at its epoch), and never one stopped because the
        workspace's secrets were removed (its hashes are gone). Its own stop request is withdrawn; a
        whole-workspace request (``*``) is replaced by one request per other
        open job, so resuming one job never restarts the others. Safe beside a
        running executor: no executor writes a stopped job.
        """
        job = self.read_job(key)
        if job is None or job.get("state") != STATE_STOPPED:
            return False
        if str(job.get("stop_reason") or "") == STOP_SECRETS_REMOVED:
            return False  # its hashes are gone
        self._withdraw_stop(key)
        self.update_job(key, state=STATE_QUEUED, stop_reason="", resumed_at=_now())
        return True

    def _withdraw_stop(self, key: str) -> None:
        """Withdraw the stop request that covers ``key`` and only that job.

        A whole-workspace request (``*``) becomes one request per other open
        job, so withdrawing it for one job never restarts the others.
        """
        control = self._control()
        stops = [str(s) for s in control.get("stop") or []]
        if key not in stops and _ALL not in stops:
            return
        if _ALL in stops:
            others = [j["key"] for j in self.open_jobs() if j.get("key") != key]
            stops = [s for s in stops if s != _ALL] + [k for k in others if k not in stops]
        stops = [s for s in stops if s != key]
        control.update({"schema": CONTROL_SCHEMA, "stop": stops, "at": _now()})
        _atomic_write_json(self.meta / _CONTROL_FILE, control)

    # outbox ------------------------------------------------------------------

    def write_result(self, result: Mapping[str, Any], *, result_id: str) -> str:
        """Write one recovery to the outbox (secret-class). Idempotent per id."""
        rid = "".join(ch for ch in str(result_id) if ch.isalnum() or ch in "-_")
        if not rid:
            raise ValueError("a recovery result needs an id")
        payload = dict(result)
        payload.update({"schema": RESULT_SCHEMA, "result_id": rid})
        payload.setdefault("written_at", _now())
        _atomic_write_json(self._outbox_dir() / f"{rid}.json", payload)
        return rid

    def iter_results(self) -> list[dict[str, Any]]:
        """Every readable outbox entry, oldest first. An unreadable one is left in place."""
        directory = self._outbox_dir()
        try:
            names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
        except OSError:
            return []
        entries = []
        for name in names:
            entry = _read_json(directory / name)
            if entry is not None and entry.get("result_id"):
                entries.append(entry)
        entries.sort(key=lambda e: str(e.get("written_at") or ""))
        return entries

    def remove_result(self, result_id: str) -> None:
        try:
            (self._outbox_dir() / f"{result_id}.json").unlink()
        except FileNotFoundError:
            pass


__all__ = [
    "CONTROL_SCHEMA",
    "EFFORT_ORDER",
    "JOB_SCHEMA",
    "JobSpec",
    "OPEN_STATES",
    "RESULT_SCHEMA",
    "RecoveryStore",
    "SETTLED_STATES",
    "STATES",
    "STATE_EXHAUSTED",
    "STATE_PAUSED",
    "STATE_QUEUED",
    "STATE_RECOVERED",
    "STATE_RUNNING",
    "STATE_STOPPED",
    "STATE_SUPERSEDED",
    "STOP_SECRETS_REMOVED",
    "STORE_DIRNAME",
    "VAULT_DIRNAME",
    "epoch_component",
    "hash_kind",
    "higher_effort",
    "job_key",
]
