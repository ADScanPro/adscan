"""Password recovery over time: the per-assessment figures, derived once.

Spec ``docs/superpowers/specs/2026-12-09-password-recovery-service.md`` section
8.7. Each scan stamps a ``password_recovery`` block per domain in
``technical_report.json`` (:data:`PASSWORD_RECOVERY_KEY`), built here from the
cross-scan credential ledger (``adscan_core.credential_ledger``), the epoch the
directory reports for each account now, the stamped privilege tiers and the
password recovery job store. ``adscan_core.reporting.assessment_progress`` reads
it per assessment (:class:`PasswordRecoveryReading`), so the platform's History
and the Executive Progress Report show the same figures.

THE FOUR STATES OF A WEAK PASSWORD
----------------------------------
Only passwords that prove WEAKNESS count: a crack or a guess
(``held_credentials.WEAK_METHODS``). A password found stored is EXPOSED, not
weak, and is not part of this history; it stays with the finding that owns the
place it was stored. For each client account whose password the workspace ever
recovered:

* ``new``: the password the directory reports now was recovered for the first
  time in THIS assessment.
* ``reused_still_weak``: the password the directory reports now was recovered
  by an EARLIER assessment and is unchanged, so it is still weak. The reuse of
  section 5.3 rule 1 (origin ``earlier_recovery``) counts here, never as new
  and never as remediated: the ledger keeps the FIRST recovery of an epoch.
* ``remediated``: a password recovered at an earlier epoch was provably changed
  (:func:`credential_ledger.different_password`, never "could not tell") and
  the new one was not recovered. It carries when the old one was recovered and
  when it was changed (``pwdLastSet``), the time to remediate. It never claims
  the new password is strong, only that ADscan did not recover it at the effort
  it applied (``effort``, empty when no pass ran against the new password).
* ``recovery_pending``: as remediated, but the recovery service is still
  working the new password, so it is neither remediated nor weak yet.

An account whose current epoch the directory did not report is counted in
``not_rechecked`` and in no state.

Pure by contract: stdlib plus sibling ``adscan_core`` modules, no I/O, no
clock. Names, tokens and dates only; never a password, a hash or a candidate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional

from adscan_core.credential_ledger import (
    RECOVERED_SPRAY,
    RUN_COMPLETED,
    PasswordEpoch,
    account_key,
    different_password,
    same_password,
)
from adscan_core.reporting.held_credentials import WEAK_METHODS, METHOD_GUESSED, classify_origin
from adscan_core.reporting.privilege_tier_labels import (
    PRIVILEGE_TIER_TOKEN_ORDER,
    TIER_TOKEN_UNGRADED,
    normalize_privilege_tier_token,
    privilege_tier_label_for_token,
)

__all__ = [
    "password_recovery_reading_view",
    "HASH_KIND_SIGN_IN_GUESS",
    "PASSWORD_RECOVERY_KEY",
    "PASSWORD_RECOVERY_SCHEMA_VERSION",
    "PASSWORD_RECOVERY_STATES",
    "PasswordRecoveryReading",
    "RemediatedPassword",
    "STATE_NEW",
    "STATE_NOT_RECHECKED",
    "STATE_RECOVERY_PENDING",
    "STATE_REMEDIATED",
    "STATE_REUSED_STILL_WEAK",
    "build_password_recovery_figures",
    "reading_from_blocks",
]

#: The per-domain key in ``technical_report.json``.
PASSWORD_RECOVERY_KEY = "password_recovery"
#: Version of the block's shape (the reader refuses a major it does not know).
PASSWORD_RECOVERY_SCHEMA_VERSION = 1

STATE_NEW = "new"
STATE_REUSED_STILL_WEAK = "reused_still_weak"
STATE_REMEDIATED = "remediated"
STATE_RECOVERY_PENDING = "recovery_pending"
STATE_NOT_RECHECKED = "not_rechecked"
PASSWORD_RECOVERY_STATES: tuple[str, ...] = (
    STATE_NEW,
    STATE_REUSED_STILL_WEAK,
    STATE_REMEDIATED,
    STATE_RECOVERY_PENDING,
    STATE_NOT_RECHECKED,
)
#: The two states in which the password the directory reports now is weak.
_RECOVERED_STATES: tuple[str, ...] = (STATE_NEW, STATE_REUSED_STILL_WEAK)

#: Hash kinds a recovery is split by: the credential-testing offline kinds,
#: plus a sign-in guess (a spray hit or a reused password), which has no hash.
HASH_KIND_SIGN_IN_GUESS = "sign_in_guess"
_OFFLINE_KINDS: tuple[str, ...] = ("kerberoast", "asreproast", "netntlm", "nt", "other")
HASH_KIND_ORDER: tuple[str, ...] = (*_OFFLINE_KINDS, HASH_KIND_SIGN_IN_GUESS)

#: How many remediated accounts the block names (the counts cover every one).
MAX_REMEDIATED_LISTED = 500

_EFFORT_ORDER: tuple[str, ...] = ("fast", "balanced", "thorough")


# ── Value types (what assessment_progress reads) ────────────────────────────


@dataclass(frozen=True)
class RemediatedPassword:
    """One weak password an assessment observed changed and not recovered again."""

    domain: str
    account_key: str
    account: str
    tier: str
    recovered_at: Optional[datetime]
    changed_at: Optional[datetime]
    #: Days from the recovery to the change, ``None`` when either date is unknown.
    days: Optional[float]
    effort: str = ""


@dataclass(frozen=True)
class PasswordRecoveryReading:
    """The password recovery figures ONE assessment stamped, over its domains.

    ``None`` on :class:`~adscan_core.reporting.assessment_progress.Assessment`
    means the assessment stamped no block: a consumer says "Not recorded",
    never ``0``.
    """

    new: int = 0
    reused_still_weak: int = 0
    remediated: int = 0
    recovery_pending: int = 0
    not_rechecked: int = 0
    #: ``{tier token: {state: count}}`` over every state but not_rechecked.
    by_tier: Mapping[str, Mapping[str, int]] = field(default_factory=dict)
    #: ``{hash kind: {"new", "reused_still_weak"}}`` for the weak passwords.
    by_hash_kind: Mapping[str, Mapping[str, int]] = field(default_factory=dict)
    remediated_accounts: tuple[RemediatedPassword, ...] = ()

    @property
    def still_weak(self) -> int:
        """Passwords weak at this assessment: recovered now or earlier, unchanged."""
        return self.new + self.reused_still_weak

    def count(self, state: str) -> int:
        return int(getattr(self, state, 0) or 0)


# ── Derivation (engine side) ────────────────────────────────────────────────


def _parse_iso(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.astimezone(timezone.utc).isoformat() if value is not None else None


def _weak_kind(recovered: Mapping[str, Any]) -> Optional[str]:
    """The hash kind of a weak recovery, or ``None`` when it does not prove weakness."""
    method, detail = classify_origin(recovered.get("detail"))
    if str(recovered.get("method") or "") == RECOVERED_SPRAY:
        method = METHOD_GUESSED
    if method not in WEAK_METHODS:
        return None
    if method == METHOD_GUESSED:
        return HASH_KIND_SIGN_IN_GUESS
    return detail if detail in _OFFLINE_KINDS else "other"


def _effort_applied(record: Mapping[str, Any]) -> str:
    """The strongest effort of a completed crack pass against this password."""
    best = -1
    for run in (record.get("runs") or {}).values():
        if not isinstance(run, Mapping) or run.get("status") != RUN_COMPLETED:
            continue
        effort = str(run.get("effort") or "")
        if effort in _EFFORT_ORDER:
            best = max(best, _EFFORT_ORDER.index(effort))
    return _EFFORT_ORDER[best] if best >= 0 else ""


def _classify_account(
    entry: Mapping[str, Any],
    current: PasswordEpoch,
    *,
    scan: str,
    pending: bool,
    held_weak: Optional[bool],
) -> Optional[dict[str, Any]]:
    """The state of one account's password, or ``None`` when it was never weak here."""
    records = [r for r in entry.get("epochs") or () if isinstance(r, Mapping)]
    weak_recoveries: list[tuple[Mapping[str, Any], Mapping[str, Any], str]] = []
    for record in records:
        recovered = record.get("recovered")
        if not isinstance(recovered, Mapping):
            continue
        kind = _weak_kind(recovered)
        if kind is not None:
            weak_recoveries.append((record, recovered, kind))
    if not weak_recoveries:
        return None
    if not current.known:
        return {"state": STATE_NOT_RECHECKED}
    for record, recovered, kind in weak_recoveries:
        if not same_password(PasswordEpoch.from_dict(record.get("epoch")), current):
            continue
        if held_weak is False:
            # This scan's held classification (the SSOT for the report) reads
            # the password as exposed or set by the assessment, not weak.
            return None
        state = STATE_NEW if scan and str(recovered.get("s") or "") == scan else STATE_REUSED_STILL_WEAK
        return {"state": state, "kind": kind}
    changed = [
        (record, recovered)
        for record, recovered, _kind in weak_recoveries
        if different_password(PasswordEpoch.from_dict(record.get("epoch")), current)
    ]
    if not changed:
        # The ledger cannot tell whether the password changed: never a remediation.
        return {"state": STATE_NOT_RECHECKED}
    record, recovered = max(changed, key=lambda item: str(item[1].get("at") or ""))
    recovered_at = _parse_iso(recovered.get("at"))
    changed_at = current.changed_at()
    days: Optional[float] = None
    if recovered_at is not None and changed_at is not None:
        days = round(max(0.0, (changed_at - recovered_at).total_seconds() / 86400.0), 1)
    effort = ""
    for candidate in records:
        if same_password(PasswordEpoch.from_dict(candidate.get("epoch")), current):
            effort = _effort_applied(candidate)
            break
    return {
        "state": STATE_RECOVERY_PENDING if pending else STATE_REMEDIATED,
        "recovered_at": _iso(recovered_at),
        "changed_at": _iso(changed_at),
        "days": days,
        "effort": effort,
    }


def build_password_recovery_figures(
    accounts: Iterable[tuple[str, Mapping[str, Any]]],
    current_epochs: Mapping[str, PasswordEpoch],
    *,
    scan: str,
    tiers: Optional[Mapping[str, str]] = None,
    pending_accounts: Iterable[str] = (),
    population: Optional[Iterable[str]] = None,
    held_weak: Optional[Mapping[str, bool]] = None,
) -> dict[str, Any]:
    """Derive one domain's ``password_recovery`` block.

    Args:
        accounts: ``(account key, ledger entry)`` for the domain
            (``CredentialLedger.accounts``).
        current_epochs: ``{account key: epoch}`` the directory reports now.
        scan: This assessment's ledger scan id.
        tiers: ``{account key: privilege tier token}``; a missing account is
            ``ungraded``, never a guessed tier.
        pending_accounts: Account keys with an OPEN recovery job at their
            current epoch.
        population: The client account population (account keys); ``None``
            keeps every account.
        held_weak: ``{account key: weak}`` from this scan's held classification
            (``credential_testing.held``), the tie-breaker for the current
            password.
    """
    pending = {account_key(a) for a in pending_accounts if account_key(a)}
    allowed = None if population is None else {account_key(a) for a in population if account_key(a)}
    tier_of = {account_key(k): normalize_privilege_tier_token(v) for k, v in (tiers or {}).items()}
    held = {account_key(k): bool(v) for k, v in (held_weak or {}).items()}
    counts = {state: 0 for state in PASSWORD_RECOVERY_STATES}
    by_tier: dict[str, dict[str, int]] = {}
    by_kind: dict[str, dict[str, int]] = {}
    remediated: list[dict[str, Any]] = []
    for raw_key, entry in accounts:
        key = account_key(raw_key)
        if not key or not isinstance(entry, Mapping):
            continue
        if allowed is not None and key not in allowed:
            continue
        current = current_epochs.get(key) or PasswordEpoch()
        result = _classify_account(
            entry, current, scan=scan, pending=key in pending, held_weak=held.get(key)
        )
        if result is None:
            continue
        state = result["state"]
        counts[state] += 1
        if state == STATE_NOT_RECHECKED:
            continue
        tier = tier_of.get(key) or TIER_TOKEN_UNGRADED
        bucket = by_tier.setdefault(tier, {})
        bucket[state] = bucket.get(state, 0) + 1
        if state in _RECOVERED_STATES:
            kind_bucket = by_kind.setdefault(result["kind"], {})
            kind_bucket[state] = kind_bucket.get(state, 0) + 1
        elif state == STATE_REMEDIATED:
            remediated.append(
                {
                    "account": str(entry.get("account") or raw_key).strip(),
                    "tier": tier,
                    "recovered_at": result["recovered_at"],
                    "changed_at": result["changed_at"],
                    "days": result["days"],
                    "effort": result["effort"],
                }
            )
    remediated.sort(
        key=lambda r: (
            PRIVILEGE_TIER_TOKEN_ORDER.index(r["tier"]) if r["tier"] in PRIVILEGE_TIER_TOKEN_ORDER else 99,
            r["account"].casefold(),
        )
    )
    return {
        "schema_version": PASSWORD_RECOVERY_SCHEMA_VERSION,
        "scan": str(scan or ""),
        "counts": counts,
        "by_tier": {t: dict(by_tier[t]) for t in PRIVILEGE_TIER_TOKEN_ORDER if t in by_tier},
        "by_hash_kind": {k: dict(by_kind[k]) for k in HASH_KIND_ORDER if k in by_kind},
        "remediated": remediated[:MAX_REMEDIATED_LISTED],
        "remediated_not_listed": max(0, len(remediated) - MAX_REMEDIATED_LISTED),
    }


# ── Reading (platform and report side) ──────────────────────────────────────


def _int(value: Any) -> int:
    return int(value) if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _merge(target: dict[str, dict[str, int]], source: Any) -> None:
    if not isinstance(source, Mapping):
        return
    for outer, inner in source.items():
        if not isinstance(inner, Mapping):
            continue
        bucket = target.setdefault(str(outer), {})
        for state, value in inner.items():
            number = _int(value)
            if number:
                bucket[str(state)] = bucket.get(str(state), 0) + number


def reading_from_blocks(blocks_by_domain: Mapping[str, Any]) -> Optional[PasswordRecoveryReading]:
    """Sum the ``password_recovery`` blocks of one assessment's domains (``{domain: block}``).

    ``None`` when no block of a known version is present (the assessment did
    not stamp the figures), so a consumer says "Not recorded", never ``0``.
    """
    counts = {state: 0 for state in PASSWORD_RECOVERY_STATES}
    by_tier: dict[str, dict[str, int]] = {}
    by_kind: dict[str, dict[str, int]] = {}
    remediated: list[RemediatedPassword] = []
    recorded = False
    items = blocks_by_domain.items() if isinstance(blocks_by_domain, Mapping) else ()
    for domain, block in items:
        if not isinstance(block, Mapping) or block.get("schema_version") != PASSWORD_RECOVERY_SCHEMA_VERSION:
            continue
        recorded = True
        raw_counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
        for state in PASSWORD_RECOVERY_STATES:
            counts[state] += _int(raw_counts.get(state))
        _merge(by_tier, block.get("by_tier"))
        _merge(by_kind, block.get("by_hash_kind"))
        for row in block.get("remediated") or ():
            if not isinstance(row, Mapping):
                continue
            name = str(row.get("account") or "").strip()
            if not name:
                continue
            days = row.get("days")
            remediated.append(
                RemediatedPassword(
                    domain=str(domain or "").strip().rstrip(".").lower(),
                    account_key=account_key(name),
                    account=name,
                    tier=normalize_privilege_tier_token(row.get("tier")) or TIER_TOKEN_UNGRADED,
                    recovered_at=_parse_iso(row.get("recovered_at")),
                    changed_at=_parse_iso(row.get("changed_at")),
                    days=float(days) if isinstance(days, (int, float)) and not isinstance(days, bool) else None,
                    effort=str(row.get("effort") or ""),
                )
            )
    if not recorded:
        return None
    return PasswordRecoveryReading(
        new=counts[STATE_NEW],
        reused_still_weak=counts[STATE_REUSED_STILL_WEAK],
        remediated=counts[STATE_REMEDIATED],
        recovery_pending=counts[STATE_RECOVERY_PENDING],
        not_rechecked=counts[STATE_NOT_RECHECKED],
        by_tier={k: dict(v) for k, v in by_tier.items()},
        by_hash_kind={k: dict(v) for k, v in by_kind.items()},
        remediated_accounts=tuple(remediated),
    )


# ── Shared view (the web History and the Progress report) ───────────────────


def password_recovery_reading_view(
    reading: Optional[PasswordRecoveryReading],
    *,
    tier_label: Any = privilege_tier_label_for_token,
) -> Optional[dict[str, Any]]:
    """The reading as the surfaces show it, or ``None`` ("Not recorded").

    ``counts`` holds the five states and ``still_weak`` (new plus reused);
    ``by_tier`` lists the tiers that carry a weak, changed or pending password,
    worst first, with their label (``tier_label`` resolves a token; the default
    is the shared label owner). Never derives a figure the block does not hold.
    """
    if reading is None:
        return None
    rows: list[dict[str, Any]] = []
    for token in PRIVILEGE_TIER_TOKEN_ORDER:
        counts = reading.by_tier.get(token)
        if not counts:
            continue
        row = {
            "tier": token,
            "label": str(tier_label(token) or ""),
            "new": _int(counts.get(STATE_NEW)),
            "reused_still_weak": _int(counts.get(STATE_REUSED_STILL_WEAK)),
            "remediated": _int(counts.get(STATE_REMEDIATED)),
            "recovery_pending": _int(counts.get(STATE_RECOVERY_PENDING)),
        }
        row["still_weak"] = row["new"] + row["reused_still_weak"]
        if any(row[key] for key in ("still_weak", "remediated", "recovery_pending")):
            rows.append(row)
    return {
        "counts": {
            STATE_NEW: reading.new,
            STATE_REUSED_STILL_WEAK: reading.reused_still_weak,
            STATE_REMEDIATED: reading.remediated,
            STATE_RECOVERY_PENDING: reading.recovery_pending,
            STATE_NOT_RECHECKED: reading.not_rechecked,
        },
        "still_weak": reading.still_weak,
        "by_tier": rows,
    }
