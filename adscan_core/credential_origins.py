"""Credential provenance values every layer needs to agree on (stdlib only).

``credentials_meta[<user>]["credential_origin"]`` records how a credential
entered the store. The engine, the workspace secret purge and the web backend
all need to tell the scan's own STARTING credential from a credential the
assessment recovered, and the web cannot import the engine, so the set lives
here and the engine re-exports it.

A second kind of credential is not the client's either: the password of an
account ADscan CREATED during the assessment (the scheduled-task escalation's
temporary domain administrator, a provisioned machine account, the database
administrator a SQL escalation mints). ADscan chose that secret, so listing it
as a "recovered" or "compromised" client credential is false, and telling the
client to rotate it is worse: the account was ADscan's, and the change ledger
already reports it as created and (normally) deleted. Two signals identify it,
and every client-facing projection honours both:

* the origin ``adscan_provisioned``, stamped when the credential is stored;
* the environment-change ledger, which names every account ADscan created
  (:data:`ADSCAN_CREATED_ACCOUNT_KINDS`). The ledger is the authoritative record
  and covers workspaces written before the origin existed.

The engine keeps using the credential internally (follow-up steps may need it);
only what a client reads excludes it.
"""

from __future__ import annotations

import json
import os
from typing import Any, Iterable, Mapping

#: Origins of a SELF-INTRODUCED credential: the scan's starting credential (the
#: input to ``adscan ci auth`` / ``start_auth``) and one entered by hand
#: (``creds save`` / ``creds add``). Neither was recovered by the assessment.
#: The workspace secret purge KEEPS these on request, and the report resolves the
#: scan's starting identity from them, so an ADscan-created account is NOT here.
NON_COMPROMISE_ORIGINS: frozenset[str] = frozenset({"authenticated_scan", "user_provided"})

#: Origin of the credential of an account ADscan itself created.
ORIGIN_ADSCAN_PROVISIONED = "adscan_provisioned"

#: ``credentials_meta[<user>]`` flag the engine stamps on a recovered secret that
#: belongs to the CLEANUP account (the account the client supplies only to undo
#: ADscan's changes). ADscan dumps that account's hash like any other during a
#: DCSync, so its ``credential_origin`` flips to ``dcsync`` and the origin-based
#: exclusion above no longer catches it, but ADscan never ACTS as it and it is not
#: a client compromise — the secret is stored as evidence only. The marker is the
#: SSOT (``adscan_internal.services.reserved_principals.RESERVED_FOR_CLEANUP_META_KEY``);
#: it is named here, in the shared module, so the report and the web exclude the
#: cleanup account from every "recovered / compromised" client list with ONE check.
CLEANUP_RESERVED_META_KEY = "reserved_for_cleanup"

#: Every origin whose credential is NOT a client credential the assessment
#: recovered: the self-introduced ones plus ADscan's own provisioned accounts.
#: This is the set a client-facing credential list or count excludes.
NOT_RECOVERED_ORIGINS: frozenset[str] = NON_COMPROMISE_ORIGINS | {ORIGIN_ADSCAN_PROVISIONED}

#: Ledger change kinds that record an account ADscan created.
ADSCAN_CREATED_ACCOUNT_KINDS: frozenset[str] = frozenset(
    {
        "user_created",
        "machine_account_created",
        "computer_account_created",
        "mssql_admin_account_created",
    }
)

#: Detail keys that name the created account, in preference order.
_CREATED_ACCOUNT_DETAIL_KEYS: tuple[str, ...] = (
    "sam",
    "account",
    "target_object",
    "computer_name",
    "sam_account_name",
)

ENVIRONMENT_CHANGES_FILENAME = "environment_changes.json"


def is_recovered_credential_origin(origin: Any) -> bool:
    """True when ``origin`` marks a credential the assessment obtained.

    False for the scan's own starting credential, a manually entered one and the
    credential of an account ADscan created. True for everything else, including
    an unrecorded origin (an account in the store with no provenance was still
    obtained).
    """
    return str(origin or "").strip().lower() not in NOT_RECOVERED_ORIGINS


#: Origins of a password that was FOUND in the client's environment rather than
#: cracked or guessed: a directory description, a share, a policy file, a vault.
#: Normalized form (lower-case, no ``-`` or ``_``), the form the credential-origin
#: SSOT compares in. Drift-locked to ``CANDIDATE_PROVENANCE_ORIGINS`` there.
ENVIRONMENT_FOUND_ORIGINS: frozenset[str] = frozenset(
    {
        "userdescription",
        "gppcpassword",
        "gppautologon",
        "gpppassword",
        "autologon",
        "passwordinshares",
        "passwordinshare",
        "passwordinfile",
        "passwordinkeepass",
        "browsercredentialstore",
    }
)


def _normalize_origin_slug(origin: Any) -> str:
    return str(origin or "").strip().lower().replace("-", "").replace("_", "")


def is_environment_found_origin(origin: Any) -> bool:
    """True when ``origin`` names a password found in the environment."""
    return _normalize_origin_slug(origin) in ENVIRONMENT_FOUND_ORIGINS


def origin_declared_secret_kind(entry: Any) -> str:
    """The secret kind an acquisition record DECLARED, normalized, else ``""``.

    ``entry`` is one item of ``credentials_meta[user]["origins"]``: what a route
    said it yielded when it recorded the acquisition. It is read with no secret
    in hand, so it is a statement about the route, never an answer to "how do I
    send this secret"; that question is ``resolve_secret_kind`` (in
    ``adscan_internal.services.credentials.privilege_role``), which also checks
    the stored secret's shape. This is the ONE reader of an origin record's
    label, kept here because the web backend and the worker read routes and
    cannot load the engine's credential package.
    """
    if not isinstance(entry, Mapping):
        return ""
    return str(entry.get("secret_kind") or "").strip().lower()


def environment_found_origin(meta: Any) -> str:
    """The origin slug of a VERIFIED found-in-the-environment password, else ``""``.

    ``meta`` is one account's ``credentials_meta`` record. A value read out of a
    description, a share or a policy file is a recovered password only once a
    sign-in with it succeeded, so only an acquisition entry that records
    ``secret_kind == "password"`` and ``verified is True`` counts: a value that
    was read and never proven, or whose sign-in was rejected, is a candidate and
    not a recovered password. The secret itself is never read here, and never
    returned: the answer is the fact and where it came from.
    """
    if not isinstance(meta, Mapping):
        return ""
    for entry in meta.get("origins") or ():
        if not isinstance(entry, Mapping):
            continue
        origin = str(entry.get("origin") or "").strip()
        if not is_environment_found_origin(origin):
            continue
        if origin_declared_secret_kind(entry) != "password":
            continue
        if entry.get("verified") is True:
            return origin
    return ""


def normalize_account_name(name: Any) -> str:
    """Lower-cased bare account name: no realm, no NetBIOS qualifier."""
    text = str(name or "").strip().lower()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text


def is_directory_key_account(name: Any) -> bool:
    """Whether ``name`` is a Kerberos key distribution account.

    ``krbtgt`` and the per-RODC ``krbtgt_<number>`` accounts. Their passwords
    are random values the directory generates, so password recovery never
    resolves one: their hashes are not cracked, sent to a breach lookup or
    counted as an attempt.
    """
    text = normalize_account_name(name)
    if text == "krbtgt":
        return True
    prefix, _, suffix = text.partition("_")
    return prefix == "krbtgt" and suffix.isdigit()


def _normalize_domain(domain: Any) -> str:
    return str(domain or "").strip().rstrip(".").lower()


def _created_account_name(change: Mapping[str, Any]) -> str:
    detail = change.get("detail")
    detail = detail if isinstance(detail, Mapping) else {}
    for key in _CREATED_ACCOUNT_DETAIL_KEYS:
        value = detail.get(key)
        if isinstance(value, str) and value.strip():
            return normalize_account_name(value)
    target = str(change.get("target") or "").strip()
    # A free-text target ("CASTELBLACK (linked server via ...)", "a -> b") is not
    # an account name; only a bare token is.
    if target and not any(ch in target for ch in " ()>"):
        return normalize_account_name(target)
    return ""


def adscan_created_accounts(changes: Iterable[Any] | None) -> dict[str, frozenset[str]]:
    """Return ``{domain_lower: {account_lower}}`` for every account ADscan created.

    Read from environment-change ledger entries. A change counts when its kind is
    in :data:`ADSCAN_CREATED_ACCOUNT_KINDS` or its detail carries
    ``provisioned_by_adscan``. The revert status does not matter: an account
    ADscan created stays ADscan's whether it was deleted, kept or left for a
    manual cleanup. The domain is the change's ``target_domain`` when recorded,
    else its ``domain``. Never raises.
    """
    out: dict[str, set[str]] = {}
    for change in changes or ():
        if not isinstance(change, Mapping):
            continue
        detail = change.get("detail")
        detail = detail if isinstance(detail, Mapping) else {}
        kind = str(change.get("kind") or "").strip().lower()
        if kind not in ADSCAN_CREATED_ACCOUNT_KINDS and detail.get("provisioned_by_adscan") is not True:
            continue
        name = _created_account_name(change)
        if not name:
            continue
        domain = _normalize_domain(detail.get("target_domain") or change.get("domain"))
        out.setdefault(domain, set()).add(name)
    return {domain: frozenset(names) for domain, names in out.items()}


def ledger_changes(block: Any) -> list[Mapping[str, Any]]:
    """The change entries of a ledger block (``{"changes": [...]}``) or a list."""
    if isinstance(block, Mapping):
        block = block.get("changes")
    if not isinstance(block, list):
        return []
    return [entry for entry in block if isinstance(entry, Mapping)]


def load_adscan_created_accounts(workspace_dir: Any) -> dict[str, frozenset[str]]:
    """Read the workspace ledger and return :func:`adscan_created_accounts` of it.

    Falls back to the ledger block embedded in ``technical_report.json`` when the
    standalone file is absent. Best-effort: an unreadable ledger yields ``{}``.
    """
    root = str(workspace_dir or "")
    if not root:
        return {}
    for name, extract in (
        (ENVIRONMENT_CHANGES_FILENAME, lambda data: data),
        ("technical_report.json", lambda data: data.get("environment_changes") if isinstance(data, Mapping) else None),
    ):
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        changes = ledger_changes(extract(data))
        if changes:
            return adscan_created_accounts(changes)
    return {}


def is_adscan_created_account(
    created: Mapping[str, Iterable[str]] | None, *, domain: Any, account: Any
) -> bool:
    """True when ``account`` of ``domain`` is one ADscan created.

    An entry recorded without a domain matches the account in any domain.
    """
    if not created:
        return False
    name = normalize_account_name(account)
    if not name:
        return False
    return name in (created.get(_normalize_domain(domain)) or ()) or name in (created.get("") or ())


def is_cleanup_reserved_credential(meta: Mapping[str, Any] | None) -> bool:
    """True when a credential's ``credentials_meta`` marks it cleanup-reserved.

    The engine stamps :data:`CLEANUP_RESERVED_META_KEY` on the cleanup account's
    recovered secret. That account is ADscan's instrument for undoing its own
    changes, never a client compromise, so every client-facing "recovered /
    compromised" list excludes it even though a DCSync left its origin ``dcsync``.
    """
    if not isinstance(meta, Mapping):
        return False
    return bool(meta.get(CLEANUP_RESERVED_META_KEY))


def is_client_recovered_credential(
    *,
    domain: Any,
    account: Any,
    origin: Any,
    created: Mapping[str, Iterable[str]] | None = None,
    reserved_for_cleanup: bool = False,
) -> bool:
    """The one predicate a client-facing credential list or count applies.

    False for a self-introduced credential, for the credential of an account
    ADscan created (by origin or by the ledger), for the cleanup account's
    secret (``reserved_for_cleanup``), True otherwise.
    """
    if reserved_for_cleanup:
        return False
    if not is_recovered_credential_origin(origin):
        return False
    return not is_adscan_created_account(created, domain=domain, account=account)


def mark_adscan_provisioned_origins(
    domains_data: Mapping[str, Any] | None,
    created: Mapping[str, Iterable[str]] | None,
) -> dict[str, Any]:
    """Return ``domains_data`` with ADscan-created accounts tagged by origin.

    Every account the ledger names as ADscan-created gets
    ``credential_origin = "adscan_provisioned"`` in its ``credentials_meta``, so a
    consumer that only reads the origin excludes it too. Non-mutating: the
    returned mapping shares nothing it changed with the input. A domain without
    such an account is returned as is.
    """
    source = domains_data if isinstance(domains_data, Mapping) else {}
    if not created:
        return dict(source)
    out: dict[str, Any] = {}
    for domain, payload in source.items():
        if not isinstance(payload, Mapping):
            out[domain] = payload
            continue
        credentials = payload.get("credentials")
        meta = payload.get("credentials_meta")
        names = set(credentials) if isinstance(credentials, Mapping) else set()
        names |= set(meta) if isinstance(meta, Mapping) else set()
        hits = [n for n in names if is_adscan_created_account(created, domain=domain, account=n)]
        if not hits:
            out[domain] = payload
            continue
        new_meta = dict(meta) if isinstance(meta, Mapping) else {}
        for name in hits:
            record = new_meta.get(name)
            record = dict(record) if isinstance(record, Mapping) else {}
            record["credential_origin"] = ORIGIN_ADSCAN_PROVISIONED
            new_meta[name] = record
        new_payload = dict(payload)
        new_payload["credentials_meta"] = new_meta
        out[domain] = new_payload
    return out


__all__ = [
    "ADSCAN_CREATED_ACCOUNT_KINDS",
    "CLEANUP_RESERVED_META_KEY",
    "ENVIRONMENT_CHANGES_FILENAME",
    "NON_COMPROMISE_ORIGINS",
    "NOT_RECOVERED_ORIGINS",
    "ORIGIN_ADSCAN_PROVISIONED",
    "adscan_created_accounts",
    "is_adscan_created_account",
    "is_cleanup_reserved_credential",
    "is_client_recovered_credential",
    "ENVIRONMENT_FOUND_ORIGINS",
    "environment_found_origin",
    "is_environment_found_origin",
    "is_directory_key_account",
    "is_recovered_credential_origin",
    "ledger_changes",
    "load_adscan_created_accounts",
    "mark_adscan_provisioned_origins",
    "normalize_account_name",
]
