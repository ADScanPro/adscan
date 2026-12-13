"""Replacing the installed Enterprise licence: when to ask first, and the backup.

Loading a licence file replaces the installed one. Most of the time that is a
renewal and should simply happen. But a file that would STOP or SHORTEN what
the installed licence allows (an old file from the same USB stick, the wrong
customer's file, a file that starts next month while the current one is
running) used to replace a working licence silently, and new assessments then
stopped. This module answers one question for every way a file arrives (web
upload, Load from USB drive): may this file replace the installed one without
asking an administrator first?

:func:`assess_replacement` is that answer, and the only place it is derived.
It compares the two licences as they stand at ``now``:

- the file has already ended (its grace period too);
- it starts later than the installed licence lets assessments run;
- it ends earlier (its grace period included);
- it is issued to a different customer, or for a different deployment;
- it limits usage more (fewer organizations or identities, a limit where the
  installed licence had none, a different kind of limit, fewer declared
  forests).

Any of these makes the replacement need an explicit confirmation. Nothing is
asked when no licence is installed, when the installed one does not verify, or
when it has already ended: a PoC licence delivered before its start date then
installs as before.

The rest of the module keeps two files beside the licence, both one generation
deep: the licence a replacement took out (restorable from Settings > License)
and the file waiting for confirmation. Pure stdlib; the payloads are duck-typed
(:class:`adscan_core.enterprise_license.LicensePayload` in practice), so this
module never imports the verifier.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol

#: The licence a replacement took out, kept so an administrator can restore it.
PREVIOUS_FILENAME = "adscan-license.previous.json"
#: A verified file that needs confirmation before it replaces the installed one.
PENDING_FILENAME = "adscan-license.pending.json"
#: A file waiting for confirmation longer than this is discarded.
PENDING_MAX_AGE = timedelta(hours=1)

REASON_ENDED = "ended"
REASON_STARTS_LATER = "starts_later"
REASON_ENDS_EARLIER = "ends_earlier"
REASON_OTHER_CUSTOMER = "other_customer"
REASON_OTHER_DEPLOYMENT = "other_deployment"
REASON_NEW_LIMIT = "new_limit"
REASON_OTHER_LIMIT = "other_limit"
REASON_FEWER_ORGANIZATIONS = "fewer_organizations"
REASON_FEWER_IDENTITIES = "fewer_identities"
REASON_FEWER_DECLARED_FORESTS = "fewer_declared_forests"

_MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)


class LicenseTerms(Protocol):
    """What this module reads of a verified licence payload."""

    license_id: str
    customer: str
    valid_from: date
    valid_until: date
    grace_days: int
    deployment: str
    entitlements: Mapping[str, Any]
    format_version: int


@dataclass(frozen=True)
class ReplacementReason:
    """One way the file would reduce what the installed licence allows."""

    code: str
    text: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "text": self.text}


@dataclass(frozen=True)
class ReplacementVerdict:
    """Whether a file may replace the installed licence without asking."""

    reasons: tuple[ReplacementReason, ...] = ()
    #: "valid until 30 November 2026" (empty when nothing usable is installed).
    installed: str = ""
    #: "ended on 1 November 2026".
    candidate: str = ""
    installed_license_id: str = ""
    candidate_license_id: str = ""

    @property
    def needs_confirmation(self) -> bool:
        return bool(self.reasons)

    @property
    def message(self) -> str:
        """The sentence the administrator reads; empty when nothing is asked."""
        if not self.reasons:
            return ""
        because = _join([reason.text for reason in self.reasons])
        return (
            f"This license file was not installed because {because}. "
            f"Installed: {self.installed}. This file: {self.candidate}."
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "needs_confirmation": self.needs_confirmation,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "installed": self.installed,
            "candidate": self.candidate,
            "installed_license_id": self.installed_license_id or None,
            "candidate_license_id": self.candidate_license_id or None,
            "message": self.message,
        }


def human_date(value: date) -> str:
    """``17 November 2026`` whatever the process locale."""
    return f"{value.day} {_MONTHS[value.month - 1]} {value.year}"


def _join(parts: list[str]) -> str:
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _starts_at(terms: LicenseTerms) -> datetime:
    return datetime(terms.valid_from.year, terms.valid_from.month, terms.valid_from.day, tzinfo=timezone.utc)


def _ends_at(terms: LicenseTerms) -> datetime:
    """First instant after the last valid day."""
    last = terms.valid_until + timedelta(days=1)
    return datetime(last.year, last.month, last.day, tzinfo=timezone.utc)


def _grace_ends_at(terms: LicenseTerms) -> datetime:
    return _ends_at(terms) + timedelta(days=int(terms.grace_days or 0))


def describe_terms(terms: LicenseTerms, *, now: datetime) -> str:
    """Where a licence stands at ``now``, as a short phrase."""
    if now >= _grace_ends_at(terms):
        return f"ended on {human_date(terms.valid_until)}"
    if now >= _ends_at(terms):
        last_grace_day = (_grace_ends_at(terms) - timedelta(days=1)).date()
        return f"ended on {human_date(terms.valid_until)}, grace period until {human_date(last_grace_day)}"
    if now < _starts_at(terms):
        return f"starts on {human_date(terms.valid_from)}, valid until {human_date(terms.valid_until)}"
    return f"valid until {human_date(terms.valid_until)}"


def _norm(value: Any) -> str:
    return str(value or "").strip().casefold()


def _limits(terms: LicenseTerms) -> dict[str, Any]:
    """The enforced mode and its figures (an informational format 1 licence has none)."""
    if int(terms.format_version or 1) < 2:
        return {}
    data = dict(terms.entitlements or {})
    mode = data.get("mode")
    if mode not in ("organizations", "scoped"):
        return {}
    return {
        "mode": mode,
        "organizations": data.get("organizations_per_year"),
        "identities": data.get("identities"),
        "declared": data.get("max_declared_forests", 3),
    }


def _fewer(new: Any, old: Any) -> bool:
    """True when ``new`` allows less than ``old`` ("unlimited" allows most)."""
    if new == old:
        return False
    if old == "unlimited":
        return True
    if new == "unlimited":
        return False
    if isinstance(new, int) and isinstance(old, int) and not isinstance(new, bool):
        return new < old
    return False


def _limit_reasons(installed: LicenseTerms, candidate: LicenseTerms) -> list[ReplacementReason]:
    old, new = _limits(installed), _limits(candidate)
    if not new:
        return []
    if not old:
        return [ReplacementReason(REASON_NEW_LIMIT, "it limits assessments the installed license does not limit")]
    if old["mode"] != new["mode"]:
        return [ReplacementReason(REASON_OTHER_LIMIT, "it limits assessments in a different way")]
    reasons: list[ReplacementReason] = []
    if new["mode"] == "organizations":
        if _fewer(new["organizations"], old["organizations"]):
            reasons.append(
                ReplacementReason(
                    REASON_FEWER_ORGANIZATIONS,
                    f"it allows fewer organizations ({new['organizations']} instead of {old['organizations']})",
                )
            )
        if _fewer(new["declared"], old["declared"]):
            reasons.append(
                ReplacementReason(
                    REASON_FEWER_DECLARED_FORESTS,
                    f"it allows fewer declared forests per organization "
                    f"({new['declared']} instead of {old['declared']})",
                )
            )
    elif _fewer(new["identities"], old["identities"]):
        reasons.append(
            ReplacementReason(
                REASON_FEWER_IDENTITIES,
                f"it allows fewer identities ({new['identities']} instead of {old['identities']})",
            )
        )
    return reasons


def assess_replacement(
    installed: LicenseTerms | None,
    candidate: LicenseTerms,
    *,
    now: datetime | None = None,
) -> ReplacementVerdict:
    """Whether ``candidate`` may replace ``installed`` without asking.

    Args:
        installed: The verified installed licence, or None when none is
            installed or it does not verify.
        candidate: The verified file being loaded.
        now: The comparison instant (UTC). Defaults to the current time.
    """
    current = now or datetime.now(timezone.utc)
    candidate_text = describe_terms(candidate, now=current)
    if installed is None or current >= _grace_ends_at(installed):
        # Nothing usable to protect: a first install, or replacing an ended one.
        return ReplacementVerdict(candidate=candidate_text, candidate_license_id=candidate.license_id)

    reasons: list[ReplacementReason] = []
    if current >= _grace_ends_at(candidate):
        reasons.append(ReplacementReason(REASON_ENDED, "it has already ended"))
    else:
        if _starts_at(candidate) > max(current, _starts_at(installed)):
            reasons.append(
                ReplacementReason(
                    REASON_STARTS_LATER,
                    f"it starts later, on {human_date(candidate.valid_from)}, so new assessments "
                    "would wait until then",
                )
            )
        if _grace_ends_at(candidate) < _grace_ends_at(installed):
            reasons.append(ReplacementReason(REASON_ENDS_EARLIER, "it ends earlier"))

    customer_differs = _norm(candidate.customer) != _norm(installed.customer)
    deployment_differs = bool(_norm(candidate.deployment)) and bool(_norm(installed.deployment)) and (
        _norm(candidate.deployment) != _norm(installed.deployment)
    )
    if customer_differs:
        reasons.append(ReplacementReason(REASON_OTHER_CUSTOMER, "it is issued to a different customer"))
    if deployment_differs:
        reasons.append(ReplacementReason(REASON_OTHER_DEPLOYMENT, "it is for a different deployment"))
    reasons.extend(_limit_reasons(installed, candidate))

    installed_text = describe_terms(installed, now=current)
    if customer_differs:
        installed_text += f", issued to {installed.customer}"
        candidate_text += f", issued to {candidate.customer}"
    if deployment_differs:
        installed_text += f", deployment {installed.deployment}"
        candidate_text += f", deployment {candidate.deployment}"
    return ReplacementVerdict(
        reasons=tuple(reasons),
        installed=installed_text,
        candidate=candidate_text,
        installed_license_id=installed.license_id,
        candidate_license_id=candidate.license_id,
    )


# ── The previous licence and the file waiting for confirmation ──────────────


def previous_path(directory: Path) -> Path:
    return directory / PREVIOUS_FILENAME


def pending_path(directory: Path) -> Path:
    return directory / PENDING_FILENAME


def write_atomic(path: Path, data: bytes) -> None:
    """Replace ``path`` atomically (0644, the directory's owner when root wrote it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        try:
            from adscan_core.license_storage import adopt_directory_owner  # noqa: PLC0415

            adopt_directory_owner(Path(tmp), directory=path.parent)
        except ImportError:  # pragma: no cover - adscan_core always ships it
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def remove(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def save_pending(directory: Path, raw: bytes, *, source: str, now: datetime | None = None) -> None:
    """Keep a verified file until an administrator confirms or discards it."""
    record = {
        "source": source,
        "saved_at": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "content": raw.decode("utf-8"),
    }
    write_atomic(pending_path(directory), json.dumps(record, sort_keys=True).encode("utf-8"))


def read_pending(directory: Path, *, now: datetime | None = None) -> dict[str, Any] | None:
    """The file waiting for confirmation, or None (an expired one is deleted)."""
    path = pending_path(directory)
    raw = read_bytes(path)
    if raw is None:
        return None
    try:
        record = json.loads(raw.decode("utf-8"))
        saved_at = datetime.fromisoformat(str(record["saved_at"]).replace("Z", "+00:00"))
        content = str(record["content"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        remove(path)
        return None
    if (now or datetime.now(timezone.utc)) - saved_at > PENDING_MAX_AGE:
        remove(path)
        return None
    return {"source": str(record.get("source") or "upload"), "saved_at": record["saved_at"], "content": content}


__all__ = [
    "PENDING_FILENAME",
    "PENDING_MAX_AGE",
    "PREVIOUS_FILENAME",
    "ReplacementReason",
    "ReplacementVerdict",
    "assess_replacement",
    "describe_terms",
    "human_date",
    "pending_path",
    "previous_path",
    "read_bytes",
    "read_pending",
    "remove",
    "save_pending",
    "write_atomic",
]
