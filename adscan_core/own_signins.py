"""The sign-ins ADscan itself made, so its own logons never clear a staleness finding.

A domain controller stamps ``lastLogonTimestamp`` on every authentication, ours
included. An account that was stale (last logon 224 days ago) and that ADscan then
signed in to with a recovered password reads as freshly used on the next
collection, and the finding disappears: the assessment erased the evidence it
reported. This module is the ONE place that knows which logons were ours.

WHAT IS RECORDED
----------------
Per (domain, account): the times ADscan signed in (bucketed, bounded) and the last
logon the directory showed BEFORE the first of them (the baseline). Nothing about
the secret. File: ``<workspace>/credential_ledger/own_signins.json``, in the logical
workspace, carried across scans with the credential ledger.

WHAT IS CORRECTED
-----------------
At collection, a recorded logon that falls within :data:`TOLERANCE_SECONDS` of one of
our own sign-ins is ours: the logon is graded from the baseline instead. Anything
else is a real logon and stands. Never a guess: with no baseline (we never saw the
account before our first sign-in) the directory value stands, and the raw value is
always kept beside the graded one (``lastlogon_directory``).

Every reader of staleness (the stale-user finding, the hygiene widget, the web
inventory, the recheck observer) reads the node's ``lastlogon``, so correcting it
once, where the collection becomes records, makes them agree.

Stdlib only.
"""

from __future__ import annotations

import json
import os
import secrets as _secrets
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping

OWN_SIGNINS_DIRNAME = "credential_ledger"
OWN_SIGNINS_FILENAME = "own_signins.json"
OWN_SIGNINS_SCHEMA = "adscan.own_signins/1"

#: A logon within this many seconds of one of our sign-ins is ours (host and
#: domain controller clocks agree within Kerberos' own five minutes).
TOLERANCE_SECONDS = 900
#: Sign-ins closer together than this are one record (the tolerance covers both).
BUCKET_SECONDS = 600
MAX_TIMES_PER_ACCOUNT = 256

_FILETIME_EPOCH_OFFSET_S = 11_644_473_600
_LOCK = threading.RLock()

#: Marker and raw value stamped on a node whose logon was graded from the baseline.
ADJUSTED_PROPERTY = "lastlogon_adjusted_for_assessment"
RAW_PROPERTY = "lastlogon_directory"


def _path(workspace_root: str | os.PathLike[str]) -> Path:
    return Path(workspace_root) / OWN_SIGNINS_DIRNAME / OWN_SIGNINS_FILENAME


def _key(value: object) -> str:
    return str(value or "").strip().rstrip(".").lower()


def _filetime_to_epoch(filetime: int) -> float:
    return filetime / 10_000_000 - _FILETIME_EPOCH_OFFSET_S


def _positive_int(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def load(workspace_root: str | os.PathLike[str]) -> dict[str, Any]:
    """The stored record (empty when absent or unreadable: nothing is then proven)."""
    try:
        payload = json.loads(_path(workspace_root).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(payload, dict) or payload.get("schema") != OWN_SIGNINS_SCHEMA:
        return {}
    domains = payload.get("domains")
    return domains if isinstance(domains, dict) else {}


def _save(workspace_root: str | os.PathLike[str], domains: Mapping[str, Any]) -> None:
    path = _path(workspace_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{_secrets.token_hex(4)}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"schema": OWN_SIGNINS_SCHEMA, "domains": domains}, handle, sort_keys=True)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _entry(domains: Mapping[str, Any], domain: str, account: str) -> dict[str, Any] | None:
    per_domain = domains.get(_key(domain))
    entry = per_domain.get(_key(account)) if isinstance(per_domain, dict) else None
    return entry if isinstance(entry, dict) else None


_LAST_SEEN: dict[tuple[str, str], float] = {}


def recently_recorded(domain: str, account: str, at: float) -> bool:
    """Whether this process already recorded ``account`` within the current bucket.

    A sweep signs in once per host; this keeps a record to one cheap check
    instead of a file read per sign-in.
    """
    key = (_key(domain), _key(account))
    with _LOCK:
        last = _LAST_SEEN.get(key)
        if last is not None and 0 <= at - last < BUCKET_SECONDS:
            return True
        _LAST_SEEN[key] = at
        return False


def record_signin(
    workspace_root: str | os.PathLike[str],
    domain: str,
    account: str,
    at: float,
    *,
    baseline_filetime: int | None,
) -> bool:
    """Record one sign-in as ``account`` at ``at`` (epoch seconds). Returns whether it wrote.

    ``baseline_filetime`` is the last logon the directory showed before this
    sign-in; it is kept from the FIRST sign-in only (a later one would read our
    own logon). ``None`` means it was not known, and then nothing is ever graded
    from it.
    """
    if not _key(domain) or not _key(account):
        return False
    with _LOCK:
        domains = load(workspace_root)
        per_domain = domains.setdefault(_key(domain), {})
        entry = per_domain.get(_key(account))
        if not isinstance(entry, dict):
            entry = {"first": float(at), "times": [], "baseline": _positive_int(baseline_filetime)}
            per_domain[_key(account)] = entry
        times = [float(t) for t in entry.get("times") or []]
        if times and abs(float(at) - times[-1]) < BUCKET_SECONDS and float(at) >= times[-1]:
            return False
        times.append(float(at))
        if len(times) > MAX_TIMES_PER_ACCOUNT:
            del times[1]
        entry["times"] = times
        _save(workspace_root, domains)
        return True


def is_own_logon(entry: Mapping[str, Any], filetime: int) -> bool:
    """Whether a logon ``filetime`` coincides with a sign-in ADscan made."""
    epoch = _filetime_to_epoch(filetime)
    return any(abs(epoch - float(t)) <= TOLERANCE_SECONDS for t in entry.get("times") or [])


def graded_last_logon(entry: Mapping[str, Any] | None, filetime: Any) -> tuple[int, bool, bool]:
    """``(value, adjusted, baseline_moved)`` for a directory logon of an account.

    ``adjusted`` is true when the logon was ours and the baseline replaces it.
    ``baseline_moved`` is true when the logon was a real one: it becomes the new
    baseline (a person signed in between two of our own sign-ins).
    """
    value = _positive_int(filetime)
    if value is None:
        return 0, False, False
    if entry is None:
        return value, False, False
    if is_own_logon(entry, value):
        baseline = _positive_int(entry.get("baseline"))
        if baseline is not None:
            return baseline, True, False
        return value, False, False
    return value, False, True


def apply_to_nodes(
    workspace_root: str | os.PathLike[str] | None,
    domain: str,
    nodes: Iterable[Any],
) -> int:
    """Grade ``lastlogon`` of the collected accounts; returns how many were adjusted.

    ``nodes`` are collector nodes (``samaccountname`` and a ``properties`` dict).
    Best-effort: without a workspace or a record nothing changes.
    """
    if not workspace_root:
        return 0
    domains = load(workspace_root)
    per_domain = domains.get(_key(domain))
    if not isinstance(per_domain, dict) or not per_domain:
        return 0
    adjusted = 0
    moved = False
    for node in nodes:
        props = getattr(node, "properties", None)
        if not isinstance(props, dict):
            continue
        entry = per_domain.get(_key(getattr(node, "samaccountname", "")))
        if entry is None or not props.get("lastlogon"):
            continue
        value, was_adjusted, moved_baseline = graded_last_logon(entry, props.get("lastlogon"))
        if was_adjusted:
            props[RAW_PROPERTY] = props["lastlogon"]
            props["lastlogon"] = value
            props[ADJUSTED_PROPERTY] = True
            adjusted += 1
        elif moved_baseline and _positive_int(entry.get("baseline")) != value:
            entry["baseline"] = value
            moved = True
    if moved:
        with _LOCK:
            fresh = load(workspace_root)
            fresh_domain = fresh.setdefault(_key(domain), {})
            for account, entry in per_domain.items():
                stored = fresh_domain.get(account)
                if isinstance(stored, dict) and stored.get("baseline") != entry.get("baseline"):
                    stored["baseline"] = entry.get("baseline")
            _save(workspace_root, fresh)
    return adjusted


__all__ = (
    "ADJUSTED_PROPERTY",
    "OWN_SIGNINS_FILENAME",
    "RAW_PROPERTY",
    "TOLERANCE_SECONDS",
    "apply_to_nodes",
    "graded_last_logon",
    "is_own_logon",
    "load",
    "recently_recorded",
    "record_signin",
)
