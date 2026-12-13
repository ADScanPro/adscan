"""How a candidate password is checked against one account: offline or online.

The single per-account decision at the spray's owned-account exclusion point
(``cli/spraying._drop_owned_with_summary``). An account whose credential the
assessment already holds is never sent a password guess, but the candidate is
still CHECKED against it, with what is held at that moment:

1. A cleartext password of the account's CURRENT password is held: the
   candidate is compared with it in memory.
2. An NT hash of the CURRENT password is held: the candidate's NT hash is
   computed and compared. Offline, no sign-in, no attempt spent.
3. (Other offline-checkable material, such as a Kerberos AES key or a roast
   hash, is out of scope here and tracked in the backlog.)
4. Nothing usable is held: the account goes to the online spray, with every
   lockout protection it has today.

The decision follows the material, never "the domain is compromised": a run
that replicated three accounts checks those three offline and sprays the rest.

"Current" is the freshness rule of ``spray_offline_exclusion``
(:func:`~adscan_internal.services.spray_offline_exclusion.current_hash_holders`),
applied to when each held secret was acquired (the provenance entry carrying
its fingerprint). Held material that is dated and provably NOT current falls
through to the online spray: a match against a superseded password would be a
false finding, and a mismatch would prove nothing. Held material that cannot
be dated at all keeps the account out of the spray, as before this decision
existed, and is not checked.

Pure logic: the caller resolves the store record and the freshness inputs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from adscan_internal.services.credential_routing import nt_hash_of_password

#: The account's current cleartext is held: compare in memory.
RUNG_CLEARTEXT = "cleartext_held"
#: An NT hash of the current password is held: compare NT hashes.
RUNG_NT_HASH = "nt_hash_held"
#: Held material is dated and not current: the online spray decides.
RUNG_ONLINE_STALE = "online_stale_material"
#: Held material cannot be dated: not sprayed (as before) and not checked.
RUNG_UNDATED = "held_undated"

#: Rungs decided offline, with no sign-in.
OFFLINE_RUNGS: frozenset[str] = frozenset({RUNG_CLEARTEXT, RUNG_NT_HASH})

#: Ledger category of a candidate checked offline against a held credential.
OFFLINE_CHECK_CATEGORY = "offline_credential_check"

#: ``verified_via`` note of a provenance step confirmed by this check.
VERIFIED_VIA_OFFLINE = "offline_credential_match"

#: Operator and evidence wording of a match (English at source).
OFFLINE_MATCH_EVIDENCE = "matches the account's current credential; confirmed offline, no sign-in"

_NT_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}:)?([0-9a-fA-F]{32})$")


def _nt_part(value: Any) -> str:
    """The lowercase NT half of an ``NT`` or ``LM:NT`` string, or ``""``."""
    match = _NT_HASH_RE.match(str(value or "").strip())
    return match.group(1).lower() if match else ""


@dataclass(frozen=True)
class HeldSecret:
    """One secret held for an account, with when it was acquired."""

    kind: str  # "password" | "nt_hash"
    value: str
    acquired_at: datetime | None = None


@dataclass(frozen=True)
class AccountMaterial:
    """What a candidate is checked against for one account."""

    username: str
    rung: str
    value: str = ""

    @property
    def offline(self) -> bool:
        """Whether the candidate is decided offline for this account."""
        return self.rung in OFFLINE_RUNGS


def _parse_at(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def held_secrets(
    active_secret: Any,
    meta: Any,
    *,
    fingerprint: Callable[[Any], str],
) -> list[HeldSecret]:
    """Every password and NT hash the store holds for one account, dated.

    The active secret (``credentials[user]``) and the two typed slots of
    ``credentials_meta[user]`` (``password``, ``nt_hash``). Each is dated by
    the newest provenance entry (``origins[*].at``) whose fingerprint is that
    secret's; a secret no entry names is undated.

    Args:
        active_secret: ``credentials[user]``.
        meta: ``credentials_meta[user]`` (anything non-dict is tolerated).
        fingerprint: The store's one-way secret fingerprint.
    """
    record = meta if isinstance(meta, Mapping) else {}
    dated: dict[str, datetime] = {}
    for entry in record.get("origins") or ():
        if not isinstance(entry, Mapping):
            continue
        mark = str(entry.get("secret_fingerprint") or "")
        when = _parse_at(entry.get("at"))
        if mark and when is not None and (mark not in dated or when > dated[mark]):
            dated[mark] = when

    def _when(raw: str, variants: Iterable[str]) -> datetime | None:
        stamps = [dated[fp] for fp in {fingerprint(v) for v in (raw, *variants) if v} if fp in dated]
        return max(stamps) if stamps else None

    out: list[HeldSecret] = []
    seen: set[tuple[str, str]] = set()
    for raw in (active_secret, record.get("password"), record.get("nt_hash")):
        text = str(raw or "")
        if not text.strip():
            continue
        nt = _nt_part(text)
        if nt:
            key = ("nt_hash", nt)
            when = _when(text, (text.strip(), nt, nt.upper(), text.strip().lower(), text.strip().upper()))
            value = nt
        else:
            key = ("password", text)
            when = _when(text, ())
            value = text
        if key in seen:
            continue
        seen.add(key)
        out.append(HeldSecret(kind=key[0], value=value, acquired_at=when))
    return out


def resolve_account_material(
    username: str,
    secrets: Iterable[HeldSecret],
    *,
    is_current: Callable[[datetime], bool],
) -> AccountMaterial | None:
    """The rung of one account, from the secrets held for it.

    Args:
        username: The account.
        secrets: What the store holds (:func:`held_secrets`).
        is_current: Whether a secret acquired at that instant is of the
            account's current password (the shared freshness rule).

    Returns:
        ``None`` when nothing is held. Otherwise a current cleartext wins, then
        a current NT hash; with only dated, non-current material the account is
        left to the online spray, and with only undated material it stays out
        of the spray unchecked.
    """
    held = list(secrets)
    if not held:
        return None
    current = [s for s in held if s.acquired_at is not None and is_current(s.acquired_at)]
    for kind, rung in (("password", RUNG_CLEARTEXT), ("nt_hash", RUNG_NT_HASH)):
        chosen = [s for s in current if s.kind == kind]
        if chosen:
            newest = max(chosen, key=lambda s: s.acquired_at or datetime.min.replace(tzinfo=timezone.utc))
            return AccountMaterial(username=username, rung=rung, value=newest.value)
    if any(s.acquired_at is None for s in held):
        return AccountMaterial(username=username, rung=RUNG_UNDATED)
    return AccountMaterial(username=username, rung=RUNG_ONLINE_STALE)


class HeldCredentialIndex:
    """Held current credentials, indexed by what a candidate is compared with.

    Built ONCE per spray call from the accounts decided offline. A candidate is
    then resolved with one dictionary lookup per rung: its NT hash is computed
    a single time whatever the number of held accounts (a replicated domain
    holds tens of thousands), never once per account. One lookup returns every
    account sharing the credential, which is how password reuse across held
    accounts surfaces.

    Complexity: ``O(accounts)`` to build, ``O(1)`` hash computations and
    ``O(matches)`` work per candidate. Do not reintroduce a per-account
    comparison loop here; ``test_spray_offline_verification`` holds a 50,000
    account index to one hash computation per candidate.
    """

    __slots__ = ("_by_cleartext", "_by_nt_hash", "_accounts")

    def __init__(self, materials: Iterable[AccountMaterial]) -> None:
        self._by_cleartext: dict[str, list[str]] = {}
        self._by_nt_hash: dict[str, list[str]] = {}
        accounts: list[str] = []
        for material in materials:
            if material.rung == RUNG_CLEARTEXT:
                self._by_cleartext.setdefault(material.value, []).append(material.username)
            elif material.rung == RUNG_NT_HASH:
                self._by_nt_hash.setdefault(material.value, []).append(material.username)
            else:
                # Stale or undated material is never indexed: the online spray
                # (or nothing) decides for that account.
                continue
            accounts.append(material.username)
        self._accounts: tuple[str, ...] = tuple(accounts)

    def __len__(self) -> int:
        return len(self._accounts)

    @property
    def accounts(self) -> tuple[str, ...]:
        """Every account a candidate is decided offline for."""
        return self._accounts

    def lookup(self, candidate: str) -> list[tuple[str, str]]:
        """``(username, rung)`` for every account ``candidate`` is the password of."""
        found = [(user, RUNG_CLEARTEXT) for user in self._by_cleartext.get(candidate, ())]
        if self._by_nt_hash:
            computed = nt_hash_of_password(candidate)
            if computed:
                found.extend((user, RUNG_NT_HASH) for user in self._by_nt_hash.get(computed, ()))
        return found

    def decides_nt_hash(self) -> bool:
        """Whether NT-hash accounts can be decided (MD4 available)."""
        return not self._by_nt_hash or bool(nt_hash_of_password("probe"))


__all__ = [
    "OFFLINE_CHECK_CATEGORY",
    "OFFLINE_MATCH_EVIDENCE",
    "OFFLINE_RUNGS",
    "RUNG_CLEARTEXT",
    "RUNG_NT_HASH",
    "RUNG_ONLINE_STALE",
    "RUNG_UNDATED",
    "VERIFIED_VIA_OFFLINE",
    "AccountMaterial",
    "HeldCredentialIndex",
    "HeldSecret",
    "held_secrets",
    "resolve_account_material",
]
