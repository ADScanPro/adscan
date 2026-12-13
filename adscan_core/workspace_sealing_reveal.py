"""Read one recovered secret of a sealed workspace by hand: the one audited path.

An operator validating a finding by hand needs the password ADscan recovered.
On the Enterprise appliance it is sealed in the workspace, and this function is
the only place besides the engine's load seam that opens one on request. Every
call appends a record WITHOUT the value to ``<workspace>/sealing_audit.jsonl``
(when, who, from which surface, which domain and account, the kind, the reason)
before the value is returned; the caller (the web console's admin-only read-out)
also writes its platform audit log and returns the value with ``no-store``.

Never logs, prints or records the value. Stdlib at import.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adscan_core.workspace_sealing_document import is_sealed_document, open_variables
from adscan_core.workspace_sealing_projection import credential_kind

__all__ = [
    "AUDIT_FILENAME",
    "DEFAULT_REVEALS_PER_HOUR",
    "MAX_REFERENCES_PER_REVEAL",
    "RevealRateLimited",
    "reveal_credential",
    "reveal_secret_references",
]

#: References one console reveal may resolve (a full transcript rarely holds more).
MAX_REFERENCES_PER_REVEAL = 500

AUDIT_FILENAME = "sealing_audit.jsonl"
#: Reads one operator may make of one workspace in an hour. A person validating
#: findings by hand reads a few; a script pulling every password is refused.
DEFAULT_REVEALS_PER_HOUR = 20
_WINDOW_SECONDS = 3600


class RevealRateLimited(PermissionError):
    """Too many reads by this operator in the last hour; nothing was opened."""


def _recent_reads(root: Path, actor: str, now: datetime) -> int:
    try:
        lines = (root / AUDIT_FILENAME).read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    count = 0
    for line in lines:
        try:
            record = json.loads(line)
            at = datetime.fromisoformat(str(record.get("at")))
        except (ValueError, TypeError):
            continue
        if record.get("actor") == actor and 0 <= (now - at).total_seconds() < _WINDOW_SECONDS:
            count += 1
    return count


def _find(mapping: Any, wanted: str) -> tuple[str, Any] | None:
    if not isinstance(mapping, dict):
        return None
    lowered = wanted.strip().lower()
    for key, value in mapping.items():
        if str(key).strip().lower() == lowered:
            return str(key), value
    return None


def reveal_credential(
    workspace_dir: str | os.PathLike[str],
    *,
    domain: str | None,
    account: str,
    actor: str,
    surface: str,
    reason: str,
    limit_per_hour: int | None = DEFAULT_REVEALS_PER_HOUR,
) -> str:
    """The stored credential of ``account`` in ``domain``, after recording the read.

    ``domain`` may be ``None`` when the caller only knows the account; it must
    then match exactly one domain.

    Raises:
        ValueError: no actor was given.
        RevealRateLimited: the operator's hourly budget for this workspace is used.
        KeyError: the workspace stores no credential for that account.
        WorkspaceSealedError: the value cannot be opened by this process.
    """
    if not str(actor or "").strip():
        raise ValueError("an actor is required to read a stored credential")
    root = Path(workspace_dir)
    actor = str(actor).strip()
    now = datetime.now(timezone.utc)
    if limit_per_hour is not None and _recent_reads(root, actor, now) >= limit_per_hour:
        raise RevealRateLimited(
            f"at most {limit_per_hour} stored credentials can be read per hour; try again later"
        )
    document = json.loads((root / "variables.json").read_text(encoding="utf-8"))
    opened = open_variables(document) if is_sealed_document(document) else document
    domains_data = opened.get("domains_data") if isinstance(opened.get("domains_data"), dict) else {}
    if domain:
        candidates = [hit] if (hit := _find(domains_data, domain)) else []
    else:
        candidates = list(domains_data.items())
    matches = []
    for name, entry in candidates:
        credential = _find((entry or {}).get("credentials") if isinstance(entry, dict) else None, account)
        if credential is not None and isinstance(credential[1], str) and credential[1]:
            matches.append((str(name), credential))
    if len(matches) != 1:
        raise KeyError("no single stored credential for that account")
    domain_name, credential = matches[0]
    record = {
        "at": now.isoformat(timespec="seconds"),
        "actor": actor,
        "surface": str(surface or ""),
        "domain": domain_name,
        "account": credential[0],
        "kind": credential_kind(credential[1]),
        "reason": str(reason or ""),
    }
    _append_audit(root, record)
    return credential[1]


def _append_audit(root: Path, record: dict[str, Any]) -> None:
    fd = os.open(str(root / AUDIT_FILENAME), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def reveal_secret_references(
    workspace_dir: str | os.PathLike[str],
    ids: list[str],
    *,
    actor: str,
    surface: str,
    reason: str,
    scan_id: str = "",
    limit_per_hour: int | None = DEFAULT_REVEALS_PER_HOUR,
) -> dict[str, str]:
    """The secrets behind console-transcript references, after recording the read.

    The same audited path as :func:`reveal_credential` (same audit file, same
    hourly budget per operator: one console reveal counts as one read), for the
    ``‹secret:<id>›`` references a transcript holds
    (:mod:`adscan_core.secret_references`). An id is resolved by recomputing ids
    over the secrets the workspace still stores; an id that matches nothing is
    left out, and stays masked. The record names how many references were asked
    for and resolved, never a value.

    Raises:
        ValueError: no actor was given.
        RevealRateLimited: the operator's hourly budget for this workspace is used.
    """
    from adscan_core.secret_references import resolve_references  # noqa: PLC0415

    if not str(actor or "").strip():
        raise ValueError("an actor is required to read stored secrets")
    root = Path(workspace_dir)
    actor = str(actor).strip()
    wanted = [str(i) for i in ids if str(i)][:MAX_REFERENCES_PER_REVEAL]
    now = datetime.now(timezone.utc)
    if limit_per_hour is not None and _recent_reads(root, actor, now) >= limit_per_hour:
        raise RevealRateLimited(
            f"at most {limit_per_hour} stored credentials can be read per hour; try again later"
        )
    resolved = dict(resolve_references(root, wanted)) if wanted else {}
    _append_audit(
        root,
        {
            "at": now.isoformat(timespec="seconds"),
            "actor": actor,
            "surface": str(surface or ""),
            "kind": "console_references",
            "scan_id": str(scan_id or ""),
            "requested": len(wanted),
            "resolved": len(resolved),
            "reason": str(reason or ""),
        },
    )
    return resolved
