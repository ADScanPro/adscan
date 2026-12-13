"""The client cleanup account is RESERVED: it is never an acting identity.

A client can hand ADscan an account whose only job is to undo what the
assessment changed (``cleanup_credential_store``). The store already keeps that
account's SECRET out of every assessment resolver. But the assessment can also
RECOVER the same account's secret on its own (DCSync, an LSA or SAM read, a
crack, a gMSA or LAPS read), and that recovered copy lands in ``domains_data``
like any other credential. Without this module it was then ranked, minted and
used as an attacker: a Kerberoast as the cleanup account, an MSSQL review as
the cleanup account, an attack step acting as it.

This module is the ONE comparison every actor selection asks: "is this
principal the client's cleanup account?". It is built on the single list of
reserved names, ``cleanup_account_names()`` in the cleanup loader (the same
list the password-spraying seam reads), and adds the alias matching that list
cannot do on its own:

* a bare sAMAccountName, a UPN (``user@realm``), a NetBIOS-qualified name
  (``DOMAIN\\user``) and a distinguished name (``CN=user,...``) all reduce to the
  account name, compared case-insensitively;
* a SID is resolved to its account through the domain's membership snapshot
  (offline, no network) and compared by name; when the cleanup account's own
  SID is known in that snapshot the SIDs are compared directly.

Matching is conservative, on purpose. A same-named account in another domain
is treated as reserved (excluding it costs one candidate; acting as the client's
cleanup account is the defect). A form that cannot be resolved (a SID neither
snapshot can place) is treated as reserved, never as free.

What it does NOT do: it never touches the engagement scope. Scope is the
client's contractual statement and is reported as such; this reservation is an
ADscan-internal rule on the ACTOR axis only. A recovered cleanup secret is still
stored as evidence (a real exposure: the cleanup account's secret was
recoverable) and reported like any recovered secret; only acting as it is
refused.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from adscan_core import telemetry
from adscan_core.credential_origins import CLEANUP_RESERVED_META_KEY
from adscan_core.rich_output import mark_sensitive, print_exception, print_info_debug

__all__ = [
    "RESERVED_FOR_CLEANUP_META_KEY",
    "RESERVED_PRINCIPALS_ONLY_TAG",
    "NOT_EXECUTED_RESERVED_IDENTITY",
    "acting_identity_refusal",
    "cleanup_reservation_active",
    "drop_reserved_principals",
    "is_reserved_cleanup_principal",
    "operator_credential_reserved_error",
    "prove_reserved_secret",
    "record_reserved_recovered_credential",
    "reserved_principal_names",
]

#: ``credentials_meta[user][...]`` flag set when a recovered secret belongs to the
#: cleanup account: stored as evidence, never used to act. Aliased from the shared
#: ``adscan_core`` constant so the engine marker and the client-facing exclusion
#: predicate (``is_cleanup_reserved_credential``) can never name different keys.
RESERVED_FOR_CLEANUP_META_KEY = CLEANUP_RESERVED_META_KEY

#: Candidate-list tag when every candidate that could run a step is reserved.
RESERVED_PRINCIPALS_ONLY_TAG = "reserved_cleanup_principals_only"

#: Not-executed reason when the only identity a technique could act as (enroll
#: for, impersonate, forge a ticket for, authenticate as) is the cleanup account.
NOT_EXECUTED_RESERVED_IDENTITY = (
    "Not executed: the account it would act as is the cleanup account, which is "
    "reserved for undoing ADscan's changes"
)

_SID_RE = re.compile(r"^S-1-\d+(-\d+)+$", re.IGNORECASE)


def reserved_principal_names() -> frozenset[str]:
    """The bare, case-folded names of every configured cleanup account.

    Delegates to the loader's single list. Never raises: an unreadable store is
    reported and reads as "nothing reserved" (the store itself is in memory, so
    this only fails on a programming error).
    """
    try:
        from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
            cleanup_account_names,
        )

        return cleanup_account_names()
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return frozenset()


def cleanup_reservation_active() -> bool:
    """Whether any cleanup account is configured for this run."""
    return bool(reserved_principal_names())


def _bare_name(principal: str) -> str:
    """The account name of any non-SID form, case-folded ("" when none)."""
    text = str(principal or "").strip()
    if not text:
        return ""
    if text.upper().startswith("CN="):
        text = text[3:].split(",", 1)[0].replace("\\,", ",")
    if "\\" in text:
        text = text.split("\\", 1)[1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().casefold()


def _snapshot(shell: Any, domain: str) -> dict | None:
    if shell is None or not str(domain or "").strip():
        return None
    try:
        from adscan_internal.services.membership_snapshot import (  # noqa: PLC0415
            load_membership_snapshot,
        )

        snap = load_membership_snapshot(shell, domain)
    except Exception as exc:  # noqa: BLE001 - no snapshot reads as "cannot resolve"
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    return snap if isinstance(snap, dict) else None


def _candidate_domains(shell: Any, domain: str) -> list[str]:
    """The domain asked about first, then every other workspace domain."""
    ordered: list[str] = []
    first = str(domain or "").strip().lower()
    if first:
        ordered.append(first)
    data = getattr(shell, "domains_data", None)
    if isinstance(data, dict):
        for name in data:
            key = str(name or "").strip().lower()
            if key and key not in ordered:
                ordered.append(key)
    return ordered


def _sid_is_reserved(shell: Any, domain: str, sid: str, names: frozenset[str]) -> bool:
    """Resolve ``sid`` through the snapshots; unresolvable reads as reserved."""
    wanted = sid.strip().upper()
    cleanup_sid_known = False
    for dom in _candidate_domains(shell, domain):
        snap = _snapshot(shell, dom)
        if not snap:
            continue
        sid_to_label = snap.get("sid_to_label")
        if isinstance(sid_to_label, dict):
            for key, label in sid_to_label.items():
                if str(key or "").strip().upper() == wanted:
                    return _bare_name(str(label or "")) in names
        label_to_sid = snap.get("label_to_sid")
        if isinstance(label_to_sid, dict):
            for label, value in label_to_sid.items():
                if _bare_name(str(label or "")) in names and str(value or "").strip():
                    cleanup_sid_known = True
                    if str(value).strip().upper() == wanted:
                        return True
    # The cleanup account's SID is known and this is not it: free. Otherwise the
    # SID cannot be placed, and an unplaced form is never treated as free.
    return not cleanup_sid_known


def _meta_marks_reserved(shell: Any, domain: str | None, name: str) -> bool:
    """Whether the workspace recorded this account's stored secret as reserved.

    The stamp is written when a recovered secret of the cleanup account is
    stored (:func:`record_reserved_recovered_credential`), so the reservation
    survives into a later process that runs without the cleanup account loaded
    (a resumed ``start``, an ``execute`` on a kept workspace, the web reading
    ``variables.json``). It is the same reservation, persisted with the secret.
    """
    if shell is None or not name:
        return False
    data = getattr(shell, "domains_data", None)
    if not isinstance(data, dict):
        return False
    wanted = str(domain or "").strip().lower()
    for key, bucket in data.items():
        if wanted and str(key or "").strip().lower() != wanted:
            continue
        meta = bucket.get("credentials_meta") if isinstance(bucket, dict) else None
        entry = meta.get(name) if isinstance(meta, dict) else None
        if isinstance(entry, dict) and entry.get(RESERVED_FOR_CLEANUP_META_KEY):
            return True
    return False


def is_reserved_cleanup_principal(shell: Any, domain: str | None, principal: Any) -> bool:
    """Whether ``principal`` is the client's cleanup account (reserved for reverts).

    Args:
        shell: The session (used only to read membership snapshots for a SID).
            ``None`` is allowed: a SID is then unresolvable, hence reserved.
        domain: The domain the principal was found in (where a SID is resolved
            first). May be empty.
        principal: A sAMAccountName, UPN, ``DOMAIN\\user``, DN or SID.

    Returns:
        False at once when no cleanup account is configured.
    """
    text = str(principal or "").strip()
    if not text:
        return False
    is_sid = bool(_SID_RE.match(text))
    if not is_sid and _meta_marks_reserved(shell, domain, _bare_name(text)):
        return True
    names = reserved_principal_names()
    if not names:
        return False
    if is_sid:
        return _sid_is_reserved(shell, str(domain or ""), text, names)
    return _bare_name(text) in names


def record_reserved_recovered_credential(shell: Any, domain: str, username: str) -> bool:
    """Stamp the stored secret of ``username`` as reserved for cleanup.

    Called by the credential funnel when a technique recovers the cleanup
    account's secret: the secret is kept as evidence (it is a real exposure),
    and the stamp keeps every later actor selection from using it. Returns
    whether the stamp was written. Never raises.
    """
    name = _bare_name(username)
    data = getattr(shell, "domains_data", None)
    key = str(domain or "").strip().lower()
    if not name or not key or not isinstance(data, dict):
        return False
    try:
        bucket = data.setdefault(key, {})
        meta = bucket.get("credentials_meta")
        if not isinstance(meta, dict):
            meta = {}
            bucket["credentials_meta"] = meta
        entry = meta.get(name)
        if not isinstance(entry, dict):
            entry = {}
            meta[name] = entry
        entry[RESERVED_FOR_CLEANUP_META_KEY] = True
        return True
    except Exception as exc:  # noqa: BLE001 - the live predicate still reserves it
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def prove_reserved_secret(domain: str, username: str, secret: str) -> bool | None:
    """Prove a recovered cleanup-account secret without signing in as it.

    Compares ``secret`` in memory with the cleanup secret the operator supplied
    (plaintext, or its NT hash). ``True``: the secret is proven. ``False``: the
    supplied cleanup secret differs, so it is stale, and the operator is told,
    because reverts would fail with it. ``None``: nothing to compare with.
    """
    try:
        from adscan_internal.services.cleanup_credential_loader import (  # noqa: PLC0415
            cleanup_secret_matches,
        )

        verdict = cleanup_secret_matches(domain=domain, username=username, secret=secret)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return None
    if verdict is False:
        from adscan_core.rich_output import print_warning  # noqa: PLC0415

        print_warning(
            f"The secret recovered for the cleanup account {mark_sensitive(username, 'user')} "
            "differs from the one supplied for it. The supplied cleanup secret looks stale: "
            "reverts that use it may fail. Update it with 'cleanup_credential set'."
        )
    return verdict


def operator_credential_reserved_error(username: str) -> str:
    """Operator wording when the cleanup account is passed as a scan credential.

    Refused in interactive and unattended runs alike: the account was handed
    over to undo ADscan's changes, and the assessment never runs as it.
    """
    return (
        f"{mark_sensitive(str(username or ''), 'user')} is the cleanup account for this "
        "run. ADscan uses it only to undo its own changes and never for the "
        "assessment. Use another account for the scan, or remove the cleanup "
        "account first ('cleanup_credential clear')."
    )


def _session_shell() -> Any:
    try:
        from adscan_internal.services.engagement_scope_principals import (  # noqa: PLC0415
            session_shell,
        )

        return session_shell()
    except Exception:  # noqa: BLE001 - without a session, names still match
        return None


def acting_identity_refusal(
    domain: str | None, *principals: Any, shell: Any = None
) -> str | None:
    """The not-executed reason when a technique would act AS the cleanup account.

    For the seams that take an identity rather than a candidate list: a
    certificate request naming a principal (SAN UPN, on behalf of), an S4U
    impersonation, a forged or PKINIT ticket. ``None`` when every named
    principal may be used. ``shell`` defaults to the registered session.
    """
    session = shell if shell is not None else _session_shell()
    for principal in principals:
        if str(principal or "").strip() and is_reserved_cleanup_principal(
            session, domain, principal
        ):
            print_info_debug(
                "[reserved-principal] refused to act as the cleanup account "
                f"{mark_sensitive(str(principal), 'user')}"
            )
            return NOT_EXECUTED_RESERVED_IDENTITY
    return None


def drop_reserved_principals(
    shell: Any,
    domain: str | None,
    principals: Iterable[Any],
    *,
    context: str,
    key=str,
) -> list[Any]:
    """``principals`` minus the cleanup account, order kept, one debug line.

    The list seam every candidate ladder, sweep and roast list uses. Without a
    configured cleanup account the list comes back unchanged.
    """
    items = list(principals or ())
    if not items:
        return items
    kept: list[Any] = []
    dropped: list[str] = []
    for item in items:
        if is_reserved_cleanup_principal(shell, domain, key(item)):
            dropped.append(str(key(item)))
        else:
            kept.append(item)
    if dropped:
        print_info_debug(
            f"[reserved-principal] {context}: left out the cleanup account "
            + ", ".join(mark_sensitive(name, "user") for name in dropped)
            + " (reserved for undoing ADscan's changes, never an acting identity)"
        )
    return kept
