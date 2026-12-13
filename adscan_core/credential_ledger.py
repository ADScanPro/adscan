"""The credential testing ledger: what was tried against each password, across scans.

A client re-running ADscan should never pay again for a test whose answer
cannot have changed, and must always re-test what can. This module is the ONE
store and the ONE set of decisions behind that, for every entry point (``start``,
``ci``, PRO unattended, the platform worker). Design:
``docs/superpowers/specs/2026-11-19-credential-testing-ledger-design.md``.

THE PASSWORD EPOCH
------------------
Everything is keyed by (domain, account, password epoch). The epoch is read from
the directory on every collection: ``msDS-KeyVersionNumber`` (the key version,
which increments only when the keys change) first, ``pwdLastSet`` as the
fallback. :func:`same_password` is the only comparison, and it errs on the safe
side: two epochs are the same password only when a signal both sides carry says
so. An account with neither signal is never "unchanged", so it is re-tested on
every scan (re-test needlessly, never trust a stale password). An administrator
setting ``pwdLastSet`` to -1 moves it without changing the password; with the
key version on both sides the key version decides, so that account is still
recognised as unchanged.

WHAT THE LEDGER HOLDS
---------------------
Per (account, epoch):

* the crack passes that ran against its hash (wordlist identity and content
  digest, rule set, hash mode, effort, and whether the pass finished or its
  time budget or a stop cut it short): never a candidate;
* the spray candidates sent to it, as a keyed fingerprint (HMAC-SHA256 under a
  per-workspace key, bound to the domain and the account, truncated), never the
  password, plus the spray categories (counts-level vocabulary);
* the first recovery of its password at that epoch (when, and how), never the
  password.

The recovered PLAINTEXTS, needed to verify an unchanged password first on the
next scan, live in a separate secret file (:data:`KNOWN_PASSWORDS_FILENAME`)
that Remove secrets deletes, with the key. The ledger file itself carries no
plaintext; :func:`strip_candidate_fingerprints` removes the fingerprints, so a
purged ledger keeps only what was tried and when.

WHERE IT LIVES
--------------
``<workspace>/credential_ledger/`` (:data:`LEDGER_DIRNAME`), in the LOGICAL
workspace, kept across scans (``adscan_core.workspace_retention``) and carried
into a platform run like the engagement ledger. The engine never depends on a
database; the platform reads the per-account projection the report block
carries (``adscan_core.reporting.credential_testing``).

SCALE
-----
Bounded by what was tested, never by the estate alone: at most
:data:`MAX_EPOCHS_PER_ACCOUNT` epochs per account, at most
:data:`MAX_CANDIDATES_PER_EPOCH` candidate fingerprints and
:data:`MAX_RUNS_PER_EPOCH` crack passes per epoch.

Stdlib only: the engine, the platform runner's contract tests and the purge
import it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets as _secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

#: The workspace directory the ledger lives in (kept across scans).
LEDGER_DIRNAME = "credential_ledger"
#: The ledger proper: no plaintext, never leaves the node.
LEDGER_FILENAME = "ledger.json"
#: The per-workspace key the candidate fingerprints are computed under.
LEDGER_KEY_FILENAME = "ledger.key"
#: Recovered plaintexts per (account, epoch), for verify-first. Secret.
KNOWN_PASSWORDS_FILENAME = "known_passwords.json"

LEDGER_SCHEMA = "adscan.credential_ledger/1"
KNOWN_PASSWORDS_SCHEMA = "adscan.credential_ledger_known/1"

MAX_EPOCHS_PER_ACCOUNT = 3
MAX_CANDIDATES_PER_EPOCH = 256
MAX_RUNS_PER_EPOCH = 64
#: Outbox results of the password recovery job store already applied to this
#: workspace (``adscan_core.password_recovery_store``), oldest dropped first.
MAX_APPLIED_RECOVERIES = 4096

#: A crack pass that ran to its end.
RUN_COMPLETED = "completed"
#: A crack pass a time budget or a stop ended first: never counts as covered.
RUN_TRUNCATED = "truncated"

#: Where a candidate fingerprint came from.
SOURCE_SPRAY = "spray"
SOURCE_CRACK = "crack"

#: How a password was recovered.
RECOVERED_OFFLINE = "offline"
RECOVERED_SPRAY = "spray"

_FINGERPRINT_HEX = 16
_KEY_BYTES = 32
_SEP = "\x1f"

# Windows FILETIME is 100 ns ticks since 1601-01-01; anything this large is not
# epoch seconds.
_FILETIME_THRESHOLD = 10**12
_FILETIME_EPOCH_OFFSET_S = 11_644_473_600


# --------------------------------------------------------------------------- #
# Keys                                                                         #
# --------------------------------------------------------------------------- #


def account_key(account: object) -> str:
    """One account name, case-folded, ``DOMAIN\\`` and ``@realm`` dropped."""
    text = str(account or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().casefold()


def domain_key(domain: object) -> str:
    """One domain name, lower-cased, trailing root dot dropped."""
    return str(domain or "").strip().rstrip(".").lower()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- #
# The password epoch                                                           #
# --------------------------------------------------------------------------- #


def _positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _kvno(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


@dataclass(frozen=True)
class PasswordEpoch:
    """Which password an account has: its key version and its last change.

    ``kvno`` is ``msDS-KeyVersionNumber``; ``pwdlastset`` is the raw
    ``pwdLastSet`` (FILETIME, or epoch seconds in older graphs). Zero and
    negative ``pwdLastSet`` values ("must change at next logon") carry no date
    and are dropped.

    ``secret_fp`` is a keyed fingerprint of the secret itself, used ONLY when
    the directory carries no epoch for the account (``kvno`` and ``pwdlastset``
    both unknown). It lets a lane that holds the hash but not a directory epoch
    still tell "the same password" (skip) from "a different password"
    (re-test): the local NT-hash crack lane sets it so a repeated route does not
    re-crack the same unchanged hash, while a genuinely changed hash reads as a
    new target. Never the secret in clear (it is an HMAC over it); never a
    calendar signal, so it feeds neither ``changed_at`` nor the ``pwdlastset``
    comparison.
    """

    kvno: int | None = None
    pwdlastset: int | None = None
    secret_fp: str = ""

    @property
    def known(self) -> bool:
        """Whether any signal identifies the password."""
        return self.kvno is not None or self.pwdlastset is not None or bool(self.secret_fp)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.kvno is not None:
            out["kvno"] = self.kvno
        if self.pwdlastset is not None:
            out["pwdlastset"] = self.pwdlastset
        if self.secret_fp:
            out["secret_fp"] = self.secret_fp
        return out

    @classmethod
    def from_dict(cls, raw: Any) -> "PasswordEpoch":
        if not isinstance(raw, Mapping):
            return cls()
        fp = raw.get("secret_fp")
        return cls(
            kvno=_kvno(raw.get("kvno")),
            pwdlastset=_positive_int(raw.get("pwdlastset")),
            secret_fp=str(fp).strip() if isinstance(fp, str) else "",
        )

    def changed_at(self) -> datetime | None:
        """When the password was last set, from ``pwdLastSet`` (``None`` if unknown)."""
        number = self.pwdlastset
        if number is None:
            return None
        seconds = number / 10_000_000 - _FILETIME_EPOCH_OFFSET_S if number >= _FILETIME_THRESHOLD else float(number)
        if seconds <= 0:
            return None
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None


def password_epoch(properties: Mapping[str, Any] | None) -> PasswordEpoch:
    """The epoch of one account, from its directory properties.

    THE single reader: the collector stamps ``kvno`` (``msDS-KeyVersionNumber``)
    and ``pwdlastset`` on every User node; spellings an older or foreign graph
    may carry are accepted too.
    """
    props = properties if isinstance(properties, Mapping) else {}
    kvno = None
    for key in ("kvno", "msds-keyversionnumber", "msDS-KeyVersionNumber"):
        if props.get(key) is not None:
            kvno = _kvno(props.get(key))
            break
    pwd = None
    for key in ("pwdlastset", "pwdLastSet"):
        if props.get(key) is not None:
            pwd = _positive_int(props.get(key))
            break
    return PasswordEpoch(kvno=kvno, pwdlastset=pwd)


def same_password(a: PasswordEpoch | None, b: PasswordEpoch | None) -> bool:
    """Whether two epochs are provably the same password.

    The key version decides when both sides carry it (an administrator's
    ``pwdLastSet = -1`` moves the date, never the key). Otherwise equal
    ``pwdLastSet`` values decide (a password change always moves it). When
    neither side has a directory epoch, a keyed secret fingerprint decides (the
    same hash is the same password; a different hash is a different one).
    Anything else is "not provably the same", so the account is re-tested.
    """
    if a is None or b is None:
        return False
    if a.kvno is not None and b.kvno is not None:
        return a.kvno == b.kvno
    if a.pwdlastset is not None and b.pwdlastset is not None:
        return a.pwdlastset == b.pwdlastset
    if (
        a.kvno is None
        and b.kvno is None
        and a.pwdlastset is None
        and b.pwdlastset is None
        and a.secret_fp
        and b.secret_fp
    ):
        return a.secret_fp == b.secret_fp
    return False


def different_password(a: PasswordEpoch | None, b: PasswordEpoch | None) -> bool:
    """Whether two epochs are provably DIFFERENT passwords (the mirror of :func:`same_password`).

    Not the negation of :func:`same_password`: an epoch pair neither function
    can settle (one side has no signal both sides share) is neither the same
    nor a change. A figure that claims a password was changed (the password
    recovery history) asks this, so an unprovable pair is never reported as a
    remediation. The same signal order decides: the key version when both carry
    it, then ``pwdLastSet``, then the keyed secret fingerprint.
    """
    if a is None or b is None:
        return False
    if a.kvno is not None and b.kvno is not None:
        return a.kvno != b.kvno
    if a.pwdlastset is not None and b.pwdlastset is not None:
        return a.pwdlastset != b.pwdlastset
    if (
        a.kvno is None
        and b.kvno is None
        and a.pwdlastset is None
        and b.pwdlastset is None
        and a.secret_fp
        and b.secret_fp
    ):
        return a.secret_fp != b.secret_fp
    return False


# --------------------------------------------------------------------------- #
# Fingerprints                                                                 #
# --------------------------------------------------------------------------- #


def candidate_fingerprint(key: bytes | None, domain: str, account: str, candidate: str) -> str:
    """The keyed fingerprint of one candidate sent to one account (``""`` without a key).

    Bound to the domain and the account, so the same guess against two accounts
    gives two unrelated values, and never an unkeyed hash (which a precomputed
    table would reverse).
    """
    if not key:
        return ""
    message = _SEP.join((domain_key(domain), account_key(account), str(candidate)))
    digest = hmac.new(key, message.encode("utf-8", "surrogatepass"), hashlib.sha256)
    return digest.hexdigest()[:_FINGERPRINT_HEX]


def secret_fingerprint(key: bytes | None, domain: str, account: str, secret: str) -> str:
    """A keyed fingerprint of an account's SECRET (``""`` without a key).

    Bound to the domain and account like :func:`candidate_fingerprint`, so the
    same hash against two accounts gives two unrelated values, and never an
    unkeyed hash a precomputed table could reverse. Feeds
    :attr:`PasswordEpoch.secret_fp` when the directory carries no epoch, so the
    local crack lane can tell "the same unchanged hash" (skip) from "a different
    hash" (re-test) without ever recording the hash in clear.
    """
    if not key or not str(secret or "").strip():
        return ""
    message = _SEP.join(
        (domain_key(domain), account_key(account), "nt", str(secret).strip().lower())
    )
    digest = hmac.new(key, message.encode("utf-8", "surrogatepass"), hashlib.sha256)
    return digest.hexdigest()[:_FINGERPRINT_HEX]


@dataclass(frozen=True)
class CrackPassIdentity:
    """What one crack pass ran: never its candidates.

    ``wordlist`` and ``rules`` are display identities (file names);
    ``wordlist_digest`` and ``rules_digest`` are SHA-256 of their content, so a
    list rebuilt with new words is a different pass. ``mode`` is the hash mode.
    ``effort`` is recorded as context and is not part of the match: the pass's
    list and rules already are what an effort level chose.
    """

    wordlist: str
    wordlist_digest: str = ""
    rules: str = ""
    rules_digest: str = ""
    mode: str = ""
    effort: str = ""
    client_pass: str = ""

    @property
    def key(self) -> str:
        """The match key: content of the list and the rules, and the mode."""
        material = _SEP.join(
            (
                self.wordlist_digest or f"name:{self.wordlist}",
                self.rules_digest or (f"name:{self.rules}" if self.rules else ""),
                str(self.mode or ""),
            )
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:_FINGERPRINT_HEX]


def file_digest(path: str | os.PathLike[str], *, chunk: int = 1 << 20) -> str:
    """SHA-256 of a file's content (``""`` when unreadable)."""
    try:
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                block = handle.read(chunk)
                if not block:
                    break
                hasher.update(block)
        return hasher.hexdigest()
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# The store                                                                    #
# --------------------------------------------------------------------------- #


def ledger_dir(workspace_root: str | os.PathLike[str]) -> Path:
    """``<workspace>/credential_ledger``."""
    return Path(workspace_root) / LEDGER_DIRNAME


def _atomic_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{_secrets.token_hex(4)}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=1, sort_keys=True)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def read_ledger_key(workspace_root: str | os.PathLike[str]) -> bytes | None:
    """The workspace's fingerprint key, when it exists. Never creates it."""
    try:
        data = (ledger_dir(workspace_root) / LEDGER_KEY_FILENAME).read_bytes()
    except OSError:
        return None
    from adscan_core import workspace_sealing as _sealing

    try:
        # Sealed on the Enterprise appliance (adscan_core.workspace_sealing).
        data = _sealing.open_bytes(data, _sealing.CTX_KEY)
    except _sealing.WorkspaceSealedError:
        return None
    return data if len(data) >= 16 else None


def ensure_ledger_key(workspace_root: str | os.PathLike[str]) -> bytes | None:
    """The workspace's fingerprint key, created (0600) when absent; ``None`` if unwritable."""
    existing = read_ledger_key(workspace_root)
    if existing:
        return existing
    path = ledger_dir(workspace_root) / LEDGER_KEY_FILENAME
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return read_ledger_key(workspace_root)
    except OSError:
        return None
    key = _secrets.token_bytes(_KEY_BYTES)
    from adscan_core import workspace_sealing as _sealing

    try:
        stored = _sealing.seal_bytes(key, _sealing.CTX_KEY) if _sealing.sealing_active() else key
        with os.fdopen(fd, "wb") as handle:
            handle.write(stored)
    except OSError:
        return None
    return key


def _later(a: str, b: str) -> str:
    return max(str(a or ""), str(b or ""))


class CredentialLedger:
    """The in-memory ledger of one workspace. Load, change, save once.

    Every decision takes the CURRENT ``scan`` identifier: an item recorded in
    this scan always counts (a run never repeats itself), an item from an
    earlier scan counts only when the account's epoch is provably unchanged and
    the caller asks for earlier work (``include_earlier``: off when the policy
    re-runs tests on unchanged passwords).
    """

    def __init__(self, payload: Mapping[str, Any] | None = None) -> None:
        data = dict(payload) if isinstance(payload, Mapping) else {}
        domains = data.get("domains")
        self.domains: dict[str, Any] = dict(domains) if isinstance(domains, Mapping) else {}
        applied = data.get("recovery_applied")
        self.applied: list[str] = (
            [str(a) for a in applied if str(a)] if isinstance(applied, list) else []
        )

    # -- persistence ------------------------------------------------------- #

    @classmethod
    def load(cls, workspace_root: str | os.PathLike[str]) -> "CredentialLedger":
        """The workspace's ledger (empty when absent or unreadable)."""
        path = ledger_dir(workspace_root) / LEDGER_FILENAME
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        return cls(payload if isinstance(payload, Mapping) else None)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"schema": LEDGER_SCHEMA, "domains": self.domains}
        if self.applied:
            out["recovery_applied"] = list(self.applied)
        return out

    # -- password recovery results applied --------------------------------- #

    def recovery_applied(self, result_id: str) -> bool:
        """Whether the recovery result ``result_id`` was applied to this workspace.

        Recorded HERE, in the ledger that travels with the snapshot, so a run
        that applied a result but was never promoted applies it again later.
        """
        return str(result_id) in self.applied

    def mark_recovery_applied(self, result_id: str) -> None:
        rid = str(result_id or "")
        if not rid or rid in self.applied:
            return
        self.applied.append(rid)
        if len(self.applied) > MAX_APPLIED_RECOVERIES:
            del self.applied[: len(self.applied) - MAX_APPLIED_RECOVERIES]

    def save(self, workspace_root: str | os.PathLike[str]) -> None:
        """Write the ledger atomically (0600)."""
        _atomic_write_json(ledger_dir(workspace_root) / LEDGER_FILENAME, self.to_dict())

    # -- structure --------------------------------------------------------- #

    def _account(self, domain: str, account: str, *, create: bool) -> dict[str, Any] | None:
        dkey, akey = domain_key(domain), account_key(account)
        if not dkey or not akey:
            return None
        domain_entry = self.domains.get(dkey)
        if not isinstance(domain_entry, dict):
            if not create:
                return None
            domain_entry = self.domains[dkey] = {"accounts": {}}
        accounts = domain_entry.setdefault("accounts", {})
        entry = accounts.get(akey)
        if not isinstance(entry, dict):
            if not create:
                return None
            entry = accounts[akey] = {"account": str(account).strip(), "epochs": []}
        entry.setdefault("epochs", [])
        return entry

    def _epoch_records(self, domain: str, account: str) -> list[dict[str, Any]]:
        entry = self._account(domain, account, create=False)
        records = entry.get("epochs") if entry else None
        return [r for r in records or () if isinstance(r, dict)]

    def _record_for(self, domain: str, account: str, epoch: PasswordEpoch, scan: str) -> dict[str, Any] | None:
        """The epoch record items for ``epoch`` go to, created when absent.

        An unknown epoch gets a record of its own per scan: what it holds counts
        only inside that scan.
        """
        entry = self._account(domain, account, create=True)
        if entry is None:
            return None
        records: list[dict[str, Any]] = entry["epochs"]
        for record in reversed(records):
            if not isinstance(record, dict):
                continue
            stored = PasswordEpoch.from_dict(record.get("epoch"))
            if epoch.known and same_password(stored, epoch):
                record["epoch"] = epoch.to_dict()
                return record
            if not epoch.known and not stored.known and record.get("scan") == scan:
                return record
        record = {"epoch": epoch.to_dict(), "first_seen": _now_iso(), "runs": {}, "tried": {}}
        if not epoch.known:
            record["scan"] = scan
        records.append(record)
        if len(records) > MAX_EPOCHS_PER_ACCOUNT:
            del records[: len(records) - MAX_EPOCHS_PER_ACCOUNT]
        return record

    @staticmethod
    def _counts(record: Mapping[str, Any], item: Mapping[str, Any], *, epoch: PasswordEpoch, scan: str, include_earlier: bool) -> bool:
        if str(item.get("s") or "") == scan and scan:
            return True
        if not include_earlier:
            return False
        return same_password(PasswordEpoch.from_dict(record.get("epoch")), epoch)

    # -- epochs observed --------------------------------------------------- #

    def observe_epoch(self, domain: str, account: str, epoch: PasswordEpoch, *, now: str | None = None) -> None:
        """Record the epoch read for ``account`` in this collection.

        ``seen.first_seen`` is when the CURRENT epoch was first observed: a hash
        captured at or after it was captured under this password.
        """
        entry = self._account(domain, account, create=True)
        if entry is None:
            return
        stamp = now or _now_iso()
        seen = entry.get("seen") if isinstance(entry.get("seen"), dict) else None
        if seen and epoch.known and same_password(PasswordEpoch.from_dict(seen.get("epoch")), epoch):
            seen["epoch"] = epoch.to_dict()
            seen["last_seen"] = _later(seen.get("last_seen", ""), stamp)
            return
        replaced: dict[str, Any] = {"epoch": epoch.to_dict(), "first_seen": stamp, "last_seen": stamp}
        if seen and PasswordEpoch.from_dict(seen.get("epoch")).known:
            # The password changed between ``previous.last_seen`` and now: a
            # hash captured at or before that moment is of the old password.
            replaced["previous_last_seen"] = str(seen.get("last_seen") or "")
        entry["seen"] = replaced

    def capture_is_current(self, domain: str, account: str, epoch: PasswordEpoch, captured_at: str) -> bool | None:
        """Whether a hash captured at ``captured_at`` (ISO) is of the CURRENT password.

        ``True`` when the current epoch was already observed at the capture,
        ``False`` when the previous password was still observed at or after it,
        ``None`` when the ledger cannot tell (the change may fall either side).
        """
        entry = self._account(domain, account, create=False)
        seen = entry.get("seen") if entry and isinstance(entry.get("seen"), dict) else None
        if not seen or not epoch.known or not captured_at:
            return None
        if not same_password(PasswordEpoch.from_dict(seen.get("epoch")), epoch):
            return None
        first = str(seen.get("first_seen") or "")
        if first and captured_at >= first:
            return True
        previous = str(seen.get("previous_last_seen") or "")
        if previous and captured_at <= previous:
            return False
        return None

    def epoch_first_seen(self, domain: str, account: str, epoch: PasswordEpoch) -> str | None:
        """When ``epoch`` was first observed for ``account`` (``None`` when not provably current)."""
        entry = self._account(domain, account, create=False)
        seen = entry.get("seen") if entry and isinstance(entry.get("seen"), dict) else None
        if not seen or not same_password(PasswordEpoch.from_dict(seen.get("epoch")), epoch):
            return None
        return str(seen.get("first_seen") or "") or None

    # -- crack passes ------------------------------------------------------ #

    def record_crack_pass(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        identity: CrackPassIdentity,
        *,
        completed: bool,
        scan: str,
        now: str | None = None,
        restore_point: int | None = None,
    ) -> None:
        """Record that one crack pass ran against ``account``'s hash at ``epoch``.

        A pass recorded as completed stays completed; a truncated one is
        upgraded by a later completed run of the same pass.

        ``restore_point`` is how far a pass that was CUT SHORT had walked its
        base wordlist against this hash (the cracker's own resume position, in
        words; never a candidate). It is kept per account, because a position is
        only true of the hashes that were loaded when it was reached, and it
        only ever rises: a run resumed from it ends further along.
        """
        record = self._record_for(domain, account, epoch, scan)
        if record is None:
            return
        runs: dict[str, Any] = record.setdefault("runs", {})
        previous = runs.get(identity.key) if isinstance(runs.get(identity.key), dict) else {}
        if not completed and previous.get("status") == RUN_COMPLETED:
            # A later stopped run never weakens a pass that already finished.
            return
        reached = 0
        if not completed:
            reached = max(_positive_int(restore_point) or 0, _positive_int(previous.get("rp")) or 0)
        runs[identity.key] = {
            **({"rp": reached} if reached else {}),
            "wordlist": identity.wordlist,
            "wordlist_digest": identity.wordlist_digest,
            "rules": identity.rules,
            "rules_digest": identity.rules_digest,
            "mode": str(identity.mode or ""),
            "effort": str(identity.effort or ""),
            "pass": identity.client_pass,
            "status": RUN_COMPLETED if completed else RUN_TRUNCATED,
            "s": scan,
            "at": now or _now_iso(),
        }
        if len(runs) > MAX_RUNS_PER_EPOCH:
            for key in sorted(runs, key=lambda k: str(runs[k].get("at") or ""))[: len(runs) - MAX_RUNS_PER_EPOCH]:
                runs.pop(key, None)

    def crack_pass_covered(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        identity: CrackPassIdentity,
        *,
        scan: str,
        include_earlier: bool = True,
    ) -> bool:
        """Whether this exact pass already ran to completion against this password."""
        for record in self._epoch_records(domain, account):
            run = (record.get("runs") or {}).get(identity.key)
            if not isinstance(run, Mapping) or run.get("status") != RUN_COMPLETED:
                continue
            if self._counts(record, run, epoch=epoch, scan=scan, include_earlier=include_earlier):
                return True
        return False

    def crack_pass_progress(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        identity: CrackPassIdentity,
        *,
        scan: str,
        include_earlier: bool = True,
    ) -> tuple[str, int, bool]:
        """``(status, restore point, ran in this scan)`` of one pass for one account.

        ``status`` is :data:`RUN_COMPLETED`, :data:`RUN_TRUNCATED` or ``""``
        (never ran). The restore point is the furthest position a cut-short run
        of this exact pass reached against this password (``0`` when unknown or
        when the pass finished). The last flag says whether THIS scan already
        ran the pass, cut short or not, which is what stops a scan from spending
        the same time on the same hash twice.
        """
        status = ""
        reached = 0
        this_scan = False
        for record in self._epoch_records(domain, account):
            run = (record.get("runs") or {}).get(identity.key)
            if not isinstance(run, Mapping):
                continue
            if not self._counts(record, run, epoch=epoch, scan=scan, include_earlier=include_earlier):
                continue
            if scan and str(run.get("s") or "") == scan:
                this_scan = True
            if run.get("status") == RUN_COMPLETED:
                status = RUN_COMPLETED
            elif run.get("status") == RUN_TRUNCATED and status != RUN_COMPLETED:
                status = RUN_TRUNCATED
                reached = max(reached, _positive_int(run.get("rp")) or 0)
        if status == RUN_COMPLETED:
            reached = 0
        return status, reached, this_scan

    # -- candidates -------------------------------------------------------- #

    def record_candidates(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        fingerprints: Iterable[tuple[str, str]],
        *,
        source: str,
        scan: str,
        now: str | None = None,
    ) -> int:
        """Record candidates tried against ``account`` at ``epoch``.

        Args:
            fingerprints: ``(fingerprint, category)`` pairs
                (:func:`candidate_fingerprint`). An empty fingerprint (no key)
                is skipped: the candidate is then simply not deduplicated.
            source: :data:`SOURCE_SPRAY` or :data:`SOURCE_CRACK`.

        Returns:
            How many were recorded.
        """
        record = self._record_for(domain, account, epoch, scan)
        if record is None:
            return 0
        tried: dict[str, Any] = record.setdefault("tried", {})
        stamp = now or _now_iso()
        added = 0
        for fingerprint, category in fingerprints:
            if not fingerprint:
                continue
            tried[fingerprint] = {"s": scan, "at": stamp, "src": source, "c": str(category or "")}
            added += 1
        if len(tried) > MAX_CANDIDATES_PER_EPOCH:
            for key in sorted(tried, key=lambda k: str(tried[k].get("at") or ""))[: len(tried) - MAX_CANDIDATES_PER_EPOCH]:
                tried.pop(key, None)
        return added

    def candidate_tried(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        fingerprint: str,
        *,
        scan: str,
        include_earlier: bool = True,
    ) -> bool:
        """Whether this candidate was already tried against this password (by a spray or a crack)."""
        if not fingerprint:
            return False
        for record in self._epoch_records(domain, account):
            item = (record.get("tried") or {}).get(fingerprint)
            if not isinstance(item, Mapping):
                continue
            if item.get("hit") and str(item.get("s") or "") != scan:
                # The guess that recovered this password in an earlier scan is
                # its verify-first guess: always sent again, never skipped.
                continue
            if self._counts(record, item, epoch=epoch, scan=scan, include_earlier=include_earlier):
                return True
        return False

    def mark_candidate_hit(self, domain: str, account: str, epoch: PasswordEpoch, fingerprint: str, *, scan: str) -> None:
        """Mark the recorded candidate that recovered ``account``'s password at ``epoch``."""
        if not fingerprint:
            return
        record = self._record_for(domain, account, epoch, scan)
        tried: dict[str, Any] = record.get("tried", {}) if record else {}
        item = tried.get(fingerprint)
        if isinstance(item, dict):
            tried[fingerprint] = {**item, "hit": True, "s": scan}

    def has_account(self, domain: str, account: str) -> bool:
        """Whether the ledger holds anything for ``account``."""
        return bool(self._epoch_records(domain, account))

    # -- recoveries -------------------------------------------------------- #

    def record_recovered(
        self,
        domain: str,
        account: str,
        epoch: PasswordEpoch,
        *,
        method: str,
        detail: str = "",
        scan: str,
        now: str | None = None,
    ) -> None:
        """Record that ``account``'s password at ``epoch`` was recovered (the first time kept)."""
        record = self._record_for(domain, account, epoch, scan)
        if record is None or isinstance(record.get("recovered"), dict):
            return
        record["recovered"] = {"at": now or _now_iso(), "s": scan, "method": str(method), "detail": str(detail or "")}

    def known_since(self, domain: str, account: str, epoch: PasswordEpoch, *, scan: str) -> str | None:
        """When an EARLIER scan recovered this same password (``None`` when none did)."""
        earliest = ""
        for record in self._epoch_records(domain, account):
            recovered = record.get("recovered")
            if not isinstance(recovered, Mapping) or str(recovered.get("s") or "") == scan:
                continue
            if not same_password(PasswordEpoch.from_dict(record.get("epoch")), epoch):
                continue
            stamp = str(recovered.get("at") or "")
            if stamp and (not earliest or stamp < earliest):
                earliest = stamp
        return earliest or None

    # -- what earlier scans did -------------------------------------------- #

    def earlier_testing(self, domain: str, account: str, epoch: PasswordEpoch, *, scan: str) -> dict[str, Any] | None:
        """What EARLIER scans tested against this same password, for the report.

        Returns:
            ``{"at", "passes": {pass: status}, "modes": [...], "categories":
            [...], "recovered": {...} | None}`` (the latest earlier date), or ``None``
            when no earlier scan tested this password.
        """
        latest = ""
        passes: dict[str, str] = {}
        modes: list[str] = []
        categories: list[str] = []
        recovered: dict[str, Any] | None = None
        found = False
        for record in self._epoch_records(domain, account):
            if not same_password(PasswordEpoch.from_dict(record.get("epoch")), epoch):
                continue
            for run in (record.get("runs") or {}).values():
                if not isinstance(run, Mapping) or str(run.get("s") or "") == scan:
                    continue
                found = True
                latest = _later(latest, str(run.get("at") or ""))
                token = str(run.get("pass") or "")
                if token and passes.get(token) != RUN_COMPLETED:
                    passes[token] = str(run.get("status") or RUN_TRUNCATED)
                mode = str(run.get("mode") or "")
                if mode and mode not in modes:
                    modes.append(mode)
            for item in (record.get("tried") or {}).values():
                if not isinstance(item, Mapping) or str(item.get("s") or "") == scan:
                    continue
                found = True
                latest = _later(latest, str(item.get("at") or ""))
                category = str(item.get("c") or "")
                if item.get("src") == SOURCE_SPRAY and category and category not in categories:
                    categories.append(category)
            rec = record.get("recovered")
            if isinstance(rec, Mapping) and str(rec.get("s") or "") != scan:
                found = True
                recovered = dict(rec)
                latest = _later(latest, str(rec.get("at") or ""))
        if not found:
            return None
        return {
            "at": latest or None,
            "passes": passes,
            "modes": modes,
            "categories": categories,
            "recovered": recovered,
        }

    def accounts(self, domain: str) -> Iterator[tuple[str, Mapping[str, Any]]]:
        """``(account key, entry)`` for every account of ``domain``."""
        domain_entry = self.domains.get(domain_key(domain))
        accounts = domain_entry.get("accounts") if isinstance(domain_entry, Mapping) else None
        for key, entry in (accounts or {}).items():
            if isinstance(entry, Mapping):
                yield str(key), entry

    def scan_activity(self, domain: str, *, scan: str) -> dict[str, Any]:
        """What ONE scan did against ``domain``'s passwords, read from the ledger.

        The per-run view the credential recovery telemetry is built from
        (``adscan_core.credential_recovery_telemetry``). Account keys stay in
        the returned value for the caller to aggregate; no candidate and no
        fingerprint is returned.

        Returns:
            ``{"crack_runs": [{"wordlist", "rules", "mode", "pass", "effort",
            "accounts": {account key: truncated}}], "offline_recovered": [key],
            "known_earlier": [key], "spray_tried": {key: {category: guesses}},
            "spray_hits": {key: category}}``. ``crack_runs`` keeps the order the
            passes were first recorded in. ``known_earlier`` lists the accounts
            whose password an EARLIER scan already recovered at the epoch this
            scan cracked again (a re-verification, not a test of the pass).
        """
        runs: dict[str, dict[str, Any]] = {}
        offline_recovered: set[str] = set()
        known_earlier: set[str] = set()
        spray_tried: dict[str, dict[str, int]] = {}
        spray_hits: dict[str, str] = {}
        if not scan:
            return {
                "crack_runs": [],
                "offline_recovered": [],
                "known_earlier": [],
                "spray_tried": {},
                "spray_hits": {},
            }
        for key, entry in self.accounts(domain):
            for record in entry.get("epochs") or ():
                if not isinstance(record, Mapping):
                    continue
                recovered = record.get("recovered") if isinstance(record.get("recovered"), Mapping) else None
                ran_this_scan = False
                for identity, run in (record.get("runs") or {}).items():
                    if not isinstance(run, Mapping) or str(run.get("s") or "") != scan:
                        continue
                    ran_this_scan = True
                    row = runs.setdefault(
                        str(identity),
                        {
                            "wordlist": str(run.get("wordlist") or ""),
                            "rules": str(run.get("rules") or ""),
                            "mode": str(run.get("mode") or ""),
                            "pass": str(run.get("pass") or ""),
                            "effort": str(run.get("effort") or ""),
                            "accounts": {},
                        },
                    )
                    row["accounts"][key] = run.get("status") != RUN_COMPLETED
                if recovered is not None and str(recovered.get("s") or "") == scan:
                    if recovered.get("method") == RECOVERED_OFFLINE:
                        offline_recovered.add(key)
                elif recovered is not None and ran_this_scan:
                    known_earlier.add(key)
                for item in (record.get("tried") or {}).values():
                    if not isinstance(item, Mapping) or str(item.get("s") or "") != scan:
                        continue
                    if item.get("src") != SOURCE_SPRAY:
                        continue
                    category = str(item.get("c") or "")
                    counts = spray_tried.setdefault(key, {})
                    counts[category] = counts.get(category, 0) + 1
                    if item.get("hit"):
                        spray_hits[key] = category
        return {
            "crack_runs": list(runs.values()),
            "offline_recovered": sorted(offline_recovered),
            "known_earlier": sorted(known_earlier),
            "spray_tried": spray_tried,
            "spray_hits": spray_hits,
        }

    def fingerprint_count(self) -> int:
        """How many candidate fingerprints the ledger holds (all domains)."""
        total = 0
        for domain_entry in self.domains.values():
            for entry in (domain_entry or {}).get("accounts", {}).values() if isinstance(domain_entry, Mapping) else ():
                for record in entry.get("epochs") or () if isinstance(entry, Mapping) else ():
                    if isinstance(record, Mapping):
                        total += len(record.get("tried") or {})
        return total


def strip_candidate_fingerprints(payload: Any) -> int:
    """Remove every candidate fingerprint from a ledger document IN PLACE.

    What stays: the epochs, the crack passes, the spray categories and the
    recovery dates. Each epoch keeps the categories it was sprayed with and how
    many candidates were removed, so the history still says what was tried.

    Returns:
        How many fingerprints were removed.
    """
    removed = 0
    domains = payload.get("domains") if isinstance(payload, dict) else None
    for domain_entry in (domains or {}).values():
        accounts = domain_entry.get("accounts") if isinstance(domain_entry, dict) else None
        for entry in (accounts or {}).values():
            for record in (entry.get("epochs") or ()) if isinstance(entry, dict) else ():
                if not isinstance(record, dict):
                    continue
                tried = record.get("tried")
                if not isinstance(tried, dict) or not tried:
                    continue
                categories = sorted({str(i.get("c") or "") for i in tried.values() if isinstance(i, Mapping)} - {""})
                record["tried_removed"] = int(record.get("tried_removed") or 0) + len(tried)
                record["tried_categories"] = sorted(set(record.get("tried_categories") or ()) | set(categories))
                removed += len(tried)
                record["tried"] = {}
    return removed


# --------------------------------------------------------------------------- #
# Known passwords (secret)                                                     #
# --------------------------------------------------------------------------- #


def load_known_passwords(workspace_root: str | os.PathLike[str]) -> dict[str, Any]:
    """The recovered plaintexts per (domain, account, epoch). Secret: never logged."""
    path = ledger_dir(workspace_root) / KNOWN_PASSWORDS_FILENAME
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    domains = payload.get("domains") if isinstance(payload, Mapping) else None
    if not isinstance(domains, Mapping):
        return {}
    # Sealed on the Enterprise appliance; opened here, in memory only. A value
    # this process cannot open raises (never read as "no known password").
    return _map_known_passwords(dict(domains), opening=True)


def _map_known_passwords(known: Mapping[str, Any], *, opening: bool) -> dict[str, Any]:
    from adscan_core import workspace_sealing as _sealing

    out: dict[str, Any] = {}
    for dkey, accounts in known.items():
        if not isinstance(accounts, Mapping):
            out[dkey] = accounts
            continue
        mapped_accounts: dict[str, Any] = {}
        for akey, entries in accounts.items():
            mapped: list[Any] = []
            for item in entries or ():
                if isinstance(item, Mapping) and isinstance(item.get("password"), str) and item["password"]:
                    value = item["password"]
                    item = {
                        **item,
                        "password": _sealing.open_value(value, _sealing.CTX_KNOWN_PASSWORD)
                        if opening
                        else _sealing.seal_value(value, _sealing.CTX_KNOWN_PASSWORD),
                    }
                mapped.append(item)
            mapped_accounts[akey] = mapped
        out[dkey] = mapped_accounts
    return out


def remember_known_password(
    known: dict[str, Any],
    domain: str,
    account: str,
    epoch: PasswordEpoch,
    password: str,
    *,
    now: str | None = None,
) -> bool:
    """Keep ``password`` as ``account``'s password at ``epoch`` (in memory). Only a known epoch."""
    if not password or not epoch.known:
        return False
    dkey, akey = domain_key(domain), account_key(account)
    if not dkey or not akey:
        return False
    entries = known.setdefault(dkey, {}).setdefault(akey, [])
    for item in entries:
        if isinstance(item, dict) and same_password(PasswordEpoch.from_dict(item.get("epoch")), epoch):
            item["password"] = password
            return True
    entries.append({"epoch": epoch.to_dict(), "password": password, "at": now or _now_iso()})
    if len(entries) > MAX_EPOCHS_PER_ACCOUNT:
        del entries[: len(entries) - MAX_EPOCHS_PER_ACCOUNT]
    return True


def forget_known_password(known: dict[str, Any], domain: str, account: str, epoch: PasswordEpoch) -> bool:
    """Drop the remembered plaintext of ``account`` at exactly ``epoch`` (in memory).

    Called when a reuse of an earlier-recovered password fails its verifying
    sign-in despite an equal epoch (an administrator reset to the same key
    version, a stale ``pwdLastSet`` read): the remembered secret is no longer
    valid for that epoch, so a later scan must not try it again. Only the
    matching epoch is dropped; another epoch's remembered password stays.

    Returns:
        True when an entry was removed, False when none matched.
    """
    if not epoch.known:
        return False
    dkey, akey = domain_key(domain), account_key(account)
    entries = (known.get(dkey) or {}).get(akey)
    if not isinstance(entries, list):
        return False
    kept = [
        item
        for item in entries
        if not (isinstance(item, Mapping) and same_password(PasswordEpoch.from_dict(item.get("epoch")), epoch))
    ]
    if len(kept) == len(entries):
        return False
    known[dkey][akey] = kept
    return True


def save_known_passwords(workspace_root: str | os.PathLike[str], known: Mapping[str, Any]) -> None:
    """Write the recovered plaintexts atomically (0600)."""
    from adscan_core import workspace_sealing as _sealing

    domains = _map_known_passwords(known, opening=False) if _sealing.sealing_active() else dict(known)
    _atomic_write_json(
        ledger_dir(workspace_root) / KNOWN_PASSWORDS_FILENAME,
        {"schema": KNOWN_PASSWORDS_SCHEMA, "domains": domains},
    )


def known_password_for(known: Mapping[str, Any], domain: str, account: str, epoch: PasswordEpoch) -> str:
    """The recovered plaintext of ``account`` at exactly ``epoch`` (``""`` when none)."""
    entries = (known.get(domain_key(domain)) or {}).get(account_key(account)) or ()
    for item in entries:
        if isinstance(item, Mapping) and same_password(PasswordEpoch.from_dict(item.get("epoch")), epoch):
            return str(item.get("password") or "")
    return ""


def iter_known_passwords(known: Mapping[str, Any]) -> Iterator[str]:
    """Every recovered plaintext the file holds (any domain, account, epoch)."""
    for accounts in known.values():
        for entries in (accounts or {}).values() if isinstance(accounts, Mapping) else ():
            for item in entries or ():
                if isinstance(item, Mapping) and item.get("password"):
                    yield str(item["password"])


__all__ = [
    "different_password",
    "KNOWN_PASSWORDS_FILENAME",
    "LEDGER_DIRNAME",
    "LEDGER_FILENAME",
    "LEDGER_KEY_FILENAME",
    "LEDGER_SCHEMA",
    "MAX_CANDIDATES_PER_EPOCH",
    "MAX_EPOCHS_PER_ACCOUNT",
    "RECOVERED_OFFLINE",
    "RECOVERED_SPRAY",
    "RUN_COMPLETED",
    "RUN_TRUNCATED",
    "SOURCE_CRACK",
    "SOURCE_SPRAY",
    "CrackPassIdentity",
    "CredentialLedger",
    "PasswordEpoch",
    "account_key",
    "candidate_fingerprint",
    "domain_key",
    "ensure_ledger_key",
    "file_digest",
    "forget_known_password",
    "iter_known_passwords",
    "known_password_for",
    "ledger_dir",
    "load_known_passwords",
    "password_epoch",
    "read_ledger_key",
    "remember_known_password",
    "same_password",
    "secret_fingerprint",
    "save_known_passwords",
    "strip_candidate_fingerprints",
]
