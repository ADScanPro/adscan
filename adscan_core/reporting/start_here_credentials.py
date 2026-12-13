"""Cracked accounts on the "Start here" rows of the roasting techniques.

A roasting row of the remediation ranking is built from the attack PATHS, so it
names the accounts the paths start from. An account whose ticket was cracked
but that sits in no path is a real exposure the row said nothing about: the
client reads the row that says what to fix first and never learns about the
other accounts holding the same weakness.

This is the ONE seam that closes it. It reads the accounts from the credential
testing derivation (:mod:`adscan_core.reporting.credential_testing`, the same
block the finding and the Password Hygiene Report read), never from the paths,
and stamps two fields on the row of a technique that maps to an offline hash
kind:

* ``cracked_accounts``: the accounts whose hash was cracked that the row's own
  sentence does not already name;
* ``cracked_accounts_note``: the one client sentence naming them ("And 2 more
  accounts whose service ticket was cracked: ...").

It touches nothing else: the order, the reach figures and every count of the
row stay what the ranking derived. Import-safe (stdlib and the report i18n), so
the engine, the PDF, the free report and the web backend call the same function
on the same rows and cannot word or count the accounts differently.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.credential_testing import (
    FINDING_KIND,
    cracked_accounts_note,
    recovered_accounts_for_kind,
)
from adscan_core.reporting.recovery_passes import pass_account_key

CRACKED_ACCOUNTS_FIELD = "cracked_accounts"
CRACKED_ACCOUNTS_NOTE_FIELD = "cracked_accounts_note"


def _blocks(credential_blocks: Any) -> list[tuple[str, Any]]:
    if isinstance(credential_blocks, Mapping):
        return [(str(name), block) for name, block in credential_blocks.items()]
    return [(str(name), block) for name, block in credential_blocks or ()]


def attach_cracked_accounts(
    start_here: Any,
    credential_blocks: Any,
    *,
    name_row_holders: bool = True,
) -> None:
    """Stamp the cracked-accounts fields on each roasting row of ``start_here``.

    Args:
        start_here: The "Start here" render model (``{"rows": [...]}``), mutated
            in place. ``None`` or a model without rows is left alone.
        credential_blocks: ``{domain: credential_testing block}`` or an iterable
            of ``(domain, block)``. A row reads the domains it spans (its own
            ``domains``), or every block when it records none.
        name_row_holders: ``True`` when the surface prints the holders the row
            names (``named_holders``), so those are left out of the note. The
            free report prints no holder, so it passes ``False`` and states the
            whole set.

    Idempotent: a second call replaces the fields rather than stacking them, and
    a row whose technique maps to no offline kind carries neither field.
    """
    if not isinstance(start_here, Mapping):
        return
    rows = start_here.get("rows")
    if not isinstance(rows, list):
        return
    blocks = _blocks(credential_blocks)
    for row in rows:
        if not isinstance(row, dict):
            continue
        row.pop(CRACKED_ACCOUNTS_FIELD, None)
        row.pop(CRACKED_ACCOUNTS_NOTE_FIELD, None)
        technique = str(row.get("technique") or "").strip().lower()
        kind = FINDING_KIND.get(technique)
        if not kind:
            continue
        wanted = {str(d).strip().lower() for d in row.get("domains") or () if str(d).strip()}
        accounts: list[str] = []
        seen: set[str] = set()
        for name, block in blocks:
            if wanted and name.strip().lower() not in wanted:
                continue
            for account in recovered_accounts_for_kind(block, kind):
                key = pass_account_key(account)
                if key and key not in seen:
                    seen.add(key)
                    accounts.append(account)
        named: Iterable[str] = row.get("named_holders") or () if name_row_holders else ()
        note = cracked_accounts_note(kind, accounts, named=named)
        if not note:
            continue
        skip = {pass_account_key(n) for n in named if pass_account_key(n)}
        row[CRACKED_ACCOUNTS_FIELD] = [a for a in accounts if pass_account_key(a) not in skip]
        row[CRACKED_ACCOUNTS_NOTE_FIELD] = note


__all__ = [
    "CRACKED_ACCOUNTS_FIELD",
    "CRACKED_ACCOUNTS_NOTE_FIELD",
    "attach_cracked_accounts",
]
