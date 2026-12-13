"""Read-only re-observation of unrotated recovered passwords (recheck ``observe``).

One observer for ``ldap.known_unrotated_passwords`` (finding
``password_known_not_rotated``): an account whose password an earlier scan
recovered and whose password epoch (key version, last-set date) has not moved
since. The observation re-reads each affected account's epoch and grades it
with the scan's own function (``known_unrotated_passwords``) against the
workspace's credential testing record, so a changed password closes the item
and an unchanged one keeps it, by the same rule the scan applies.

**Three states, never a guess.** An account the directory returned with no
readable epoch (neither a key version nor a password date) is "not re-checked":
nothing proves its password changed, so it is never closed. An account the
directory no longer returns is gone, so it cannot hold the password. Without a
workspace session there is no record to grade against and the read fails.
Nothing here writes.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from adscan_core import credential_ledger as cl
from adscan_core.engagement.model import CheckStatus
from adscan_core.engagement.recheck import ReadOutcome
from adscan_internal.services.credential_ledger_state import (
    known_unrotated_passwords,
    open_ledger,
)
from adscan_internal.services.native_group_membership import escape_ldap_filter_value

CHECK_KNOWN_UNROTATED = "ldap.known_unrotated_passwords"
FINDING_KEY = "password_known_not_rotated"

REASON_NO_SHELL = "no_workspace_session"
REASON_NO_RECORD = "credential_record_unavailable"

#: Accounts per filter in a per-object read.
_BATCH = 50


def _batches(items: list[str], size: int = _BATCH):
    for start in range(0, len(items), size):
        yield items[start : start + size]


def observe_known_unrotated(ctx: Any, objects: Optional[frozenset[str]]) -> ReadOutcome:
    """``password_known_not_rotated``: the affected accounts' password epochs, re-read."""
    from adscan_internal.services.collector.ldap_collector import (  # noqa: PLC0415
        PASSWORD_EPOCH_ATTRIBUTES,
        ldap_entry_attributes,
        password_epoch_from_attrs,
    )
    from adscan_internal.services.exploitation.acl import _sid_to_ldap_filter_bytes  # noqa: PLC0415
    from adscan_internal.services.graph_queries.filters import is_active  # noqa: PLC0415

    shell = getattr(ctx, "shell", None)
    if shell is None:
        return ReadOutcome(CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.FAILED, None, {}, REASON_NO_SHELL)

    if objects is None:
        # Whole-domain read: the ledger bounds it to the accounts something was
        # recovered for, never the estate.
        with open_ledger(shell, write=False) as ledger:
            if ledger is None:
                return ReadOutcome(
                    CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.FAILED, None, {}, REASON_NO_RECORD
                )
            names = sorted({str(entry.get("account") or key) for key, entry in ledger.accounts(ctx.domain_id)})
        filters = [
            "(|" + "".join(f"(sAMAccountName={escape_ldap_filter_value(n)})" for n in chunk) + ")"
            for chunk in _batches(names)
        ]
        requested: Optional[list[str]] = None
    else:
        requested = sorted(o for o in objects if o.upper().startswith("S-1-5-21-"))
        filters = []
        for chunk in _batches(requested):
            clauses = [f"(objectSid={e})" for sid in chunk if (e := _sid_to_ldap_filter_bytes(sid))]
            if clauses:
                filters.append("(|" + "".join(clauses) + ")")

    epochs: dict[str, cl.PasswordEpoch] = {}
    sid_of: dict[str, str] = {}
    unreadable: set[str] = set()
    for query in filters:
        ctx.conn.search(ctx.domain_dn, query, attributes=list(PASSWORD_EPOCH_ATTRIBUTES))
        for entry in list(ctx.conn.entries):
            read = password_epoch_from_attrs(ldap_entry_attributes(entry))
            sid = read["sid"]
            if not sid:
                return ReadOutcome(
                    CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.FAILED, None, {}, "account_identity_not_read"
                )
            if not is_active(read):
                # The scan reports the active population only (live and
                # enabled; ``epochs_from_collected_users``), so a disabled
                # account is out here too. This search sends no show-deleted
                # control, so the directory returns no tombstone to begin with.
                continue
            key = cl.account_key(read["samaccountname"])
            if not key:
                unreadable.add(sid)
                continue
            sid_of[key] = sid
            if read["epoch"].known:
                epochs[key] = read["epoch"]
            else:
                unreadable.add(sid)

    rows = known_unrotated_passwords(shell, ctx.domain_id, epochs=epochs)
    still = frozenset(sid_of[cl.account_key(r["account"])] for r in rows if cl.account_key(r["account"]) in sid_of)
    present: Mapping[str, frozenset[str]] = {FINDING_KEY: still}
    if requested is None:
        if not unreadable:
            return ReadOutcome(CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.RAN, None, dict(present))
        return ReadOutcome(
            CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.PARTIAL, frozenset(sid_of.values()) - unreadable, dict(present)
        )
    # An account the directory no longer returns is examined too: it is gone.
    return ReadOutcome(
        CHECK_KNOWN_UNROTATED, ctx.domain_id, CheckStatus.PARTIAL, frozenset(requested) - unreadable, dict(present)
    )


CREDENTIAL_OBSERVERS = {CHECK_KNOWN_UNROTATED: observe_known_unrotated}

#: The scan's own grading seam this observer reuses (``module:attribute``).
CREDENTIAL_SCAN_GRADERS: Mapping[str, tuple[str, ...]] = {
    CHECK_KNOWN_UNROTATED: (
        "adscan_internal.services.credential_ledger_state:known_unrotated_passwords",
        "adscan_internal.services.collector.ldap_collector:password_epoch_from_attrs",
    ),
}

__all__ = (
    "CHECK_KNOWN_UNROTATED",
    "CREDENTIAL_OBSERVERS",
    "CREDENTIAL_SCAN_GRADERS",
    "observe_known_unrotated",
)
