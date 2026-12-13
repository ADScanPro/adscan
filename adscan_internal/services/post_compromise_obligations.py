"""What the assessment RECOVERED, derived from the workspace (facts only).

This module states what a proven compromise took out of the directory: the
accounts whose secrets the assessment obtained, the credential stores it copied
off a host, the certificates it had the CA issue and the CA keys it copied. Those
are FACTS other surfaces report (credential provenance, password hygiene, the
writeup's account of what was obtained).

It no longer derives post-assessment containment advice. ADscan does not ask the
client to reset krbtgt, rotate the credentials it recovered or revoke what it only
read (founder decision
``backlog/decisions/2026-11-28-no-post-assessment-containment-advice-adscan-never-asks-the.md``).
What ADscan CREATED or CHANGED in the directory, a certificate it had issued
included, belongs to the environment-change / cleanup ledger, which reverts it or
schedules its revocation; this module only reads that ledger.

Sources of proof, all read from the workspace, none inferred:

* ``variables.json`` ``domains_data[<domain>]["credentials"]`` +
  ``["credentials_meta"]``: a principal is *recovered* when the assessment
  obtained its secret (an origin outside the operator-supplied set).
* ``domains_data[<domain>]["dcsync_all_done"]``: set only after a full directory
  replication completed.
* The recorded credential ORIGINS, read through the provenance SSOT, for the
  credential-store copies (:data:`DIRECTORY_DATABASE_ORIGINS` /
  :data:`HOST_CREDENTIAL_STORE_ORIGINS`). The gate is EXECUTION, never reach.
* The environment-change ledger, for the certificates the CA issued and the CA
  keys copied during the assessment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from adscan_core.workspace_sealing import WorkspaceSealedError
from adscan_core.reporting.clock_frame import StampFrame, resolve_stamp_frame
from adscan_internal.principal_utils import is_machine_account
from adscan_internal.services import cleanup_taxonomy as _tax
from adscan_internal.services.credentials.credential_origin import (
    ORIGIN_BACKUP_OPERATORS,
    ORIGIN_DPAPI,
    ORIGIN_LSA_SECRETS,
    ORIGIN_LSASS_DUMP,
    ORIGIN_NTDS,
    ORIGIN_SAM_DUMP,
    ORIGIN_SECRETSDUMP,
    CredentialAcquisition,
    _normalize_origin,
    build_method_set,
    classify_origin_acquisition,
)
from adscan_core.credential_origins import (
    adscan_created_accounts,
    is_recovered_credential_origin,
    ledger_changes,
    mark_adscan_provisioned_origins,
)

__all__ = [
    "CA_KEY_EXPOSURE_KINDS",
    "CERTIFICATE_CHANGE_KINDS",
    "DIRECTORY_DATABASE_ORIGINS",
    "HOST_CREDENTIAL_STORE_ORIGINS",
    "KRBTGT_PRINCIPAL",
    "SCOPE_DIRECTORY_DATABASE",
    "SCOPE_HOST_CREDENTIAL_STORE",
    "CaKeyExposure",
    "CredentialStoreExtraction",
    "IssuedCertificate",
    "ca_key_exposures",
    "credential_store_extractions",
    "is_compromised_credential_origin",
    "issued_certificates",
    "load_workspace_credential_store",
    "powershell_account_array",
    "recovered_principals",
    "workspace_credential_store_extractions",
]


#: The account whose key signs every Kerberos ticket the domain issues.
KRBTGT_PRINCIPAL = "krbtgt"

#: Ledger change kinds that leave a certificate able to authenticate after the
#: engagement ends. Both are sourced from the cleanup taxonomy SSOT.
CERTIFICATE_CHANGE_KINDS: frozenset[str] = frozenset(
    {_tax.KIND_ISSUED_CERTIFICATE, _tax.KIND_FORGED_CERTIFICATE}
)

#: Ledger change kinds that mean a CA signing key left the client's control (AD
#: CS ESC5): the key copy itself, and any certificate forged with it. Their
#: containment is retiring that key, never revoking: a forged certificate has no
#: request id and no CA-database row, so the revocation procedure cannot reach
#: it. Kept apart from the issued-certificate revocation, which would otherwise
#: tell the client to revoke, by request id, a certificate their CA never issued.
CA_KEY_EXPOSURE_KINDS: frozenset[str] = _tax.KEY_MATERIAL_EXPOSURE_KINDS

#: The two scopes of credential-store extraction, which decide what the client
#: is told was inside the copy. They are NOT severity bands: they are a
#: statement of CONTENT, and the content is what makes one of them reach the
#: whole domain.
#:
#: The split matters because the wrong one is a lie in either direction. Telling
#: a client that krbtgt was read when a run only took a host's registry hives
#: invents an emergency and trains the reader to discount the block. Telling a
#: client that "credential material" was read when a full replication took the
#: entire database understates a total compromise.
SCOPE_DIRECTORY_DATABASE = "directory_database"
SCOPE_HOST_CREDENTIAL_STORE = "host_credential_store"

#: Origins that take a copy of THE DIRECTORY DATABASE, so every account in the
#: domain was read, krbtgt included.
#:
#: ``ntds`` / ``secretsdump`` parse the database file itself. A full replication
#: is recorded separately by the ``dcsync_all_done`` marker, which is the
#: authoritative "everything" signal, and it is read alongside these.
#:
#: A TARGETED replication is deliberately NOT here. The ``dcsync`` origin alone
#: proves specific accounts were replicated, which is already disclosed by
#: naming them for rotation, and krbtgt among them is already caught by the
#: krbtgt-in-store test. Treating it as a whole-database copy would claim more
#: than the workspace proves.
DIRECTORY_DATABASE_ORIGINS: frozenset[str] = frozenset(
    _normalize_origin(origin)
    for origin in (ORIGIN_NTDS, ORIGIN_SECRETSDUMP)
)

#: Origins that take a copy of A HOST'S credential stores: its local account
#: database, its LSA secrets, the memory of the process that holds logon
#: material, the data protection master keys.
#:
#: On an ordinary member server that copy reaches that server. On a domain
#: controller it includes the controller's own Kerberos key, which authenticates
#: AS a domain controller and may therefore replicate the directory, so the
#: reach is the whole domain even though the directory database itself never
#: moved. The obligation says that in those words rather than asserting krbtgt
#: was read, because it was not.
HOST_CREDENTIAL_STORE_ORIGINS: frozenset[str] = frozenset(
    _normalize_origin(origin)
    for origin in (
        ORIGIN_BACKUP_OPERATORS,
        ORIGIN_SAM_DUMP,
        ORIGIN_LSA_SECRETS,
        ORIGIN_LSASS_DUMP,
        ORIGIN_DPAPI,
    )
)


@dataclass(frozen=True)
class CredentialStoreExtraction:
    """A credential store this assessment copied off a host, with its content.

    Attributes:
        domain: The domain the copy belongs to.
        scope: :data:`SCOPE_DIRECTORY_DATABASE` or
            :data:`SCOPE_HOST_CREDENTIAL_STORE`.
        host: The host the copy came off, as the workspace recorded it. Empty
            when the workspace did not name one, in which case the prose says
            "a domain controller" rather than inventing a name.
        methods: The client-safe labels of the techniques that produced it.
        principals: The accounts whose secrets the copy yielded.
        machine_accounts: Those of them that are machine accounts. On a domain
            controller this is the key that reaches the whole domain.
        observed_at: When the extraction was recorded, for the client to scope
            their own logs against. Empty when unrecorded.
        observed_at_frame: Which clock produced ``observed_at``, resolved
            through :func:`~adscan_core.reporting.clock_frame.resolve_stamp_frame`.
            The scan steps the host clock to the DC mid-run, so a stamp written
            afterwards reads the DC's clock, and that is the clock the client's
            own Security log is written in.
    """

    domain: str
    scope: str
    host: str = ""
    methods: tuple[str, ...] = ()
    principals: tuple[str, ...] = ()
    machine_accounts: tuple[str, ...] = ()
    observed_at: str = ""
    observed_at_frame: StampFrame = field(default_factory=StampFrame)
    #: True when the directory database was read ONLY by directory replication
    #: over the network (the completed full-replication marker), with no origin
    #: that parses the database file. Replication writes nothing on the
    #: controller and takes no volume snapshot, so the host-side checks a file
    #: read calls for (leftover files, shadow copies) do not apply to it.
    by_replication: bool = False

    @property
    def took_whole_directory(self) -> bool:
        """True when the copy was the directory database, krbtgt included."""
        return self.scope == SCOPE_DIRECTORY_DATABASE


@dataclass(frozen=True)
class IssuedCertificate:
    """A certificate the assessment had the client's CA issue."""

    domain: str
    principal: str
    template: str
    authority: str
    not_after: str
    #: The revocation procedure the ledger already rendered for this
    #: certificate, verbatim. Never re-derived here.
    remediation: str = ""


@dataclass(frozen=True)
class CaKeyExposure:
    """A CA signing key the assessment copied, with what was forged with it."""

    domain: str
    authority: str
    key_copied: bool
    forged_principals: tuple[str, ...] = ()
    #: The procedures the ledger already rendered (the key retirement, then each
    #: forged certificate's), verbatim and in that order. Never re-derived here.
    remediation: tuple[str, ...] = ()


# --- Reading the proof ------------------------------------------------------


def is_compromised_credential_origin(origin: Any) -> bool:
    """True when a credential was OBTAINED by the assessment, not supplied to it.

    The single test the credential-provenance table and every recovered-account
    count apply, so "what did we break into" means the same thing everywhere.

    Args:
        origin: ``credentials_meta[<user>]["credential_origin"]``.

    Returns:
        False for the operator-supplied login, for a manually entered credential
        and for the credential of an account ADscan itself created
        (``adscan_provisioned``); True for everything else, including an
        unrecorded origin (an account in the store with no provenance was still
        obtained).
    """
    return is_recovered_credential_origin(origin)


def load_workspace_credential_store(workspace_dir: Any) -> dict[str, dict[str, Any]]:
    """Load ``variables.json`` and return its per-domain store.

    Domain names are returned exactly as the workspace recorded them — the
    report prints them, so the casing is the client's, not ours. Consumers that
    need to match a domain do so case-insensitively.

    Best-effort: a missing or malformed file yields an empty mapping and never
    raises, so a report renders with the block omitted rather than failing.

    Args:
        workspace_dir: Workspace root holding ``variables.json``.

    Returns:
        ``{domain: domains_data[<domain>]}``.
    """
    try:
        from adscan_internal.workspaces.sealing_io import (  # noqa: PLC0415
            read_workspace_variables,
        )

        # Opened in memory on a sealed (appliance) workspace.
        data = read_workspace_variables(os.path.join(str(workspace_dir), "variables.json"))
        store = data.get("domains_data") if isinstance(data, dict) else None
        if not isinstance(store, dict):
            return {}
        return {
            str(name).strip(): payload
            for name, payload in store.items()
            if isinstance(name, str) and isinstance(payload, dict)
        }
    except WorkspaceSealedError:
        raise
    except Exception:  # noqa: BLE001 — absence is graceful, never fatal
        return {}


def recovered_principals(domain_store: Any) -> tuple[str, ...]:
    """Return the accounts whose secrets this assessment obtained, sorted.

    Args:
        domain_store: ``variables.json`` ``domains_data[<domain>]`` mapping.

    Returns:
        sAMAccountNames, case-preserved, sorted case-insensitively. Empty when
        the domain has no credential store or holds only the supplied login.
    """
    if not isinstance(domain_store, Mapping):
        return ()
    credentials = domain_store.get("credentials")
    if not isinstance(credentials, Mapping):
        return ()
    meta_map = domain_store.get("credentials_meta")
    meta_map = meta_map if isinstance(meta_map, Mapping) else {}

    out: list[str] = []
    for principal in credentials:
        name = str(principal or "").strip()
        if not name:
            continue
        meta = meta_map.get(principal)
        origin = meta.get("credential_origin") if isinstance(meta, Mapping) else None
        if not is_compromised_credential_origin(origin):
            continue
        out.append(name)
    out.sort(key=str.lower)
    return tuple(out)


def _directory_replicated(domain_store: Any) -> bool:
    """True when a full replication of the directory database completed.

    Marker written only after a successful "replicate everything" run, so it is
    proof that every account's password hash in the domain was exposed — not
    only the ones the credential store kept.
    """
    if not isinstance(domain_store, Mapping):
        return False
    return bool(domain_store.get("dcsync_all_done"))


def _extraction_host(domain_store: Mapping[str, Any], *, scope: str) -> tuple[str, str]:
    """Return ``(host, observed_at)`` for an extraction, from the workspace.

    Resolved from what the workspace actually recorded, never guessed. The
    Backup Operators flow persists the host it succeeded against and when, so
    that wins when it is there. A directory replication always runs against a
    domain controller, so the domain's own controller name is correct for that
    scope. Anything else returns an empty host and the prose says "a domain
    controller" instead of naming one, because a wrong host name in a
    containment instruction sends the client to the wrong machine.
    """
    success = domain_store.get("backup_ops_success")
    if isinstance(success, Mapping):
        host = str(success.get("hostname") or "").strip()
        stamp = str(success.get("timestamp") or "").strip()
        if host:
            return host, stamp
    if scope == SCOPE_DIRECTORY_DATABASE:
        for field_name in ("pdc_hostname", "dc_fqdn", "pdc_hostname_fqdn", "pdc"):
            host = str(domain_store.get(field_name) or "").strip()
            if host:
                return host, ""
    return "", ""


def credential_store_extractions(
    domain_store: Any, domain: str
) -> tuple[CredentialStoreExtraction, ...]:
    """Return the credential-store copies this assessment PROVED it took.

    Reads the credential store's recorded provenance through the origin SSOT:
    a store entry exists because a run produced that secret, and its origins
    name which technique did. An origin in
    :data:`DIRECTORY_DATABASE_ORIGINS` or
    :data:`HOST_CREDENTIAL_STORE_ORIGINS` means that technique took a COPY of a
    credential store rather than reading one account, which is the fact this
    disclosure rests on.

    Three gates keep it honest, and all three matter:

    * **Executed only.** A derived acquisition (resolving a hash ADscan already
      held to its plaintext) performed no act against the environment, so it
      moved no copy. Classified through
      :func:`~adscan_internal.services.credentials.credential_origin.classify_origin_acquisition`,
      never by reading the raw slug.
    * **Recovered only.** The operator's own login is in the same store and was
      never compromised, so it is excluded by the same test the provenance table
      applies.
    * **Nothing from reach.** A technique that was mapped, or attempted and
      failed, leaves no store entry and therefore no origin, so it cannot
      produce this block. A run whose replication failed and whose Backup
      Operators read succeeded discloses the read, and only the read.

    ONE extraction is returned per domain, at the WIDEST scope observed, merged
    across every account and technique it produced. The client needs to know
    that a copy left and what was inside it, not one row per hash and not two
    rows for one engagement: a run that replicated the directory database and
    also read a controller's registry stores took the database, and a second
    disclosure saying a subset of it also left would only dilute the first.

    Args:
        domain_store: ``variables.json`` ``domains_data[<domain>]`` mapping.
        domain: The domain name, as the report prints it.

    Returns:
        A one-element tuple, or empty when nothing was copied. Returning a
        tuple keeps the caller's loop unchanged if a future scope has to be
        reported separately.
    """
    if not isinstance(domain_store, Mapping):
        return ()
    credentials = domain_store.get("credentials")
    credentials = credentials if isinstance(credentials, Mapping) else {}
    meta_map = domain_store.get("credentials_meta")
    meta_map = meta_map if isinstance(meta_map, Mapping) else {}

    # scope -> (methods, principals, machine accounts), insertion-ordered so the
    # prose lists them the way the engagement found them.
    found: dict[str, tuple[dict[str, None], dict[str, None], dict[str, None]]] = {}
    # Whether any origin parsed the directory database FILE (rather than
    # replicating it), which is what decides the host-side checks.
    file_read = False

    def _bucket(scope: str) -> tuple[dict[str, None], dict[str, None], dict[str, None]]:
        return found.setdefault(scope, ({}, {}, {}))

    for principal in credentials:
        name = str(principal or "").strip()
        if not name:
            continue
        meta = meta_map.get(principal)
        meta = meta if isinstance(meta, Mapping) else {}
        primary = meta.get("credential_origin")
        if not is_compromised_credential_origin(primary):
            continue
        for entry in build_method_set(primary, meta.get("origins")):
            slug = str(entry.get("method") or "")
            acquisition = str(entry.get("acquisition") or "").strip().lower()
            if not acquisition:
                acquisition = classify_origin_acquisition(slug).value
            if acquisition != CredentialAcquisition.EXECUTED.value:
                continue
            normalized = _normalize_origin(slug)
            if normalized in DIRECTORY_DATABASE_ORIGINS:
                scope = SCOPE_DIRECTORY_DATABASE
                file_read = True
            elif normalized in HOST_CREDENTIAL_STORE_ORIGINS:
                scope = SCOPE_HOST_CREDENTIAL_STORE
            else:
                continue
            methods, principals, machines = _bucket(scope)
            methods[str(entry.get("method_label") or slug)] = None
            principals[name] = None
            if is_machine_account(name):
                machines[name] = None

    # A completed full replication is the authoritative "the whole database was
    # read" marker, and it is recorded on the domain rather than on any single
    # credential. It stands on its own: a replication that completed and whose
    # secrets were not kept in the store still took the copy.
    if _directory_replicated(domain_store):
        _bucket(SCOPE_DIRECTORY_DATABASE)

    if not found:
        return ()
    widest = (
        SCOPE_DIRECTORY_DATABASE
        if SCOPE_DIRECTORY_DATABASE in found
        else SCOPE_HOST_CREDENTIAL_STORE
    )
    methods: dict[str, None] = {}
    principals: dict[str, None] = {}
    machines: dict[str, None] = {}
    for scope_methods, scope_principals, scope_machines in found.values():
        methods.update(scope_methods)
        principals.update(scope_principals)
        machines.update(scope_machines)
    host, observed_at = _extraction_host(domain_store, scope=widest)
    return (
        CredentialStoreExtraction(
            domain=str(domain or "").strip(),
            scope=widest,
            host=host,
            methods=tuple(methods),
            principals=tuple(sorted(principals, key=str.lower)),
            machine_accounts=tuple(sorted(machines, key=str.lower)),
            observed_at=observed_at,
            observed_at_frame=resolve_stamp_frame(domain_store, observed_at),
            by_replication=(
                widest == SCOPE_DIRECTORY_DATABASE
                and not file_read
                and _directory_replicated(domain_store)
            ),
        ),
    )


def _issued_certificates(
    environment_changes: Any,
) -> tuple[IssuedCertificate, ...]:
    """Extract the certificates the assessment had the CA issue.

    Reads the persisted ledger block ``{summary, changes}``. Only changes still
    outstanding count: one the client already revoked carries no obligation.
    """
    if not isinstance(environment_changes, Mapping):
        return ()
    changes = environment_changes.get("changes")
    if not isinstance(changes, list):
        return ()
    out: list[IssuedCertificate] = []
    for entry in changes:
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("kind") or "") != _tax.KIND_ISSUED_CERTIFICATE:
            continue
        status = str(entry.get("revert_status") or _tax.STATUS_PENDING)
        if _tax.cleanup_bucket(status) == _tax.CLEANUP_BUCKET_REVERTED:
            continue
        detail = entry.get("detail")
        detail = detail if isinstance(detail, Mapping) else {}
        out.append(
            IssuedCertificate(
                domain=str(entry.get("domain") or "").strip(),
                principal=str(detail.get("principal") or "").strip(),
                template=str(detail.get("template") or "").strip(),
                authority=str(
                    detail.get("ca_name") or detail.get("ca_host") or ""
                ).strip(),
                not_after=str(detail.get("not_after") or "").strip(),
                # Through the ledger-record SSOT, not the stored string: the
                # scan rendered that procedure in the source language, and
                # ``remediation_for_entry`` rebuilds it from the record's own
                # values in the language this document is written in (keeping
                # the stored text when it cannot reproduce it).
                remediation=_tax.remediation_for_entry(dict(entry)).strip(),
            )
        )
    return tuple(out)


def _ca_key_exposures(environment_changes: Any) -> tuple[CaKeyExposure, ...]:
    """Extract the CA signing keys the assessment copied, one per CA.

    Reads the persisted ledger block ``{summary, changes}``. A forged certificate
    is grouped under the CA whose key signed it, so a run that recorded only the
    forgery still produces the key-retirement obligation it implies.
    """
    if not isinstance(environment_changes, Mapping):
        return ()
    changes = environment_changes.get("changes")
    if not isinstance(changes, list):
        return ()
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in changes:
        if not isinstance(entry, Mapping):
            continue
        kind = str(entry.get("kind") or "")
        if kind not in CA_KEY_EXPOSURE_KINDS:
            continue
        status = str(entry.get("revert_status") or _tax.STATUS_PENDING)
        if _tax.cleanup_bucket(status) == _tax.CLEANUP_BUCKET_REVERTED:
            continue
        detail = entry.get("detail")
        detail = detail if isinstance(detail, Mapping) else {}
        domain = str(entry.get("domain") or "").strip()
        authority = str(
            detail.get("ca_name") or detail.get("ca_subject") or detail.get("ca_host") or ""
        ).strip()
        slot = grouped.setdefault(
            (domain.lower(), authority.lower()),
            {
                "domain": domain,
                "authority": authority,
                "key": False,
                "forged": [],
                "key_runbook": "",
                "forged_runbook": [],
            },
        )
        remediation = _tax.remediation_for_entry(dict(entry)).strip()
        if kind == _tax.KIND_CA_PRIVATE_KEY_EXFILTRATED:
            slot["key"] = True
            slot["key_runbook"] = slot["key_runbook"] or remediation
        else:
            principal = str(detail.get("principal") or detail.get("subject") or "").strip()
            if principal and principal not in slot["forged"]:
                slot["forged"].append(principal)
            if remediation and remediation not in slot["forged_runbook"]:
                slot["forged_runbook"].append(remediation)
    out: list[CaKeyExposure] = []
    for key in sorted(grouped):
        slot = grouped[key]
        runbook = tuple(r for r in (slot["key_runbook"], *slot["forged_runbook"]) if r)
        out.append(
            CaKeyExposure(
                domain=slot["domain"],
                authority=slot["authority"],
                key_copied=bool(slot["key"]),
                forged_principals=tuple(slot["forged"]),
                remediation=runbook,
            )
        )
    return tuple(out)


def workspace_credential_store_extractions(
    workspace_dir: Any, environment_changes: Mapping[str, Any] | None = None
) -> tuple[CredentialStoreExtraction, ...]:
    """Every credential-store copy the assessment proved it took, across domains.

    The fact the engagement-integrity note states ("material was copied out of
    the environment"), read from the workspace. An account ADscan itself created
    is not a client credential, so the ledger's created accounts are tagged out
    before the store is read. Never raises: an unreadable workspace yields ``()``.
    """
    try:
        tagged = mark_adscan_provisioned_origins(
            load_workspace_credential_store(workspace_dir),
            adscan_created_accounts(ledger_changes(environment_changes)),
        )
        out: list[CredentialStoreExtraction] = []
        for name in sorted(tagged, key=lambda n: str(n).lower()):
            out.extend(credential_store_extractions(tagged.get(name), str(name)))
        return tuple(out)
    except WorkspaceSealedError:
        raise
    except Exception:  # noqa: BLE001 - a report must ship
        return ()


def issued_certificates(environment_changes: Any) -> tuple[IssuedCertificate, ...]:
    """Certificates ADscan had the CA issue that the ledger still holds outstanding.

    A read of the environment-change ledger: the ledger itself reverts them or
    schedules their revocation and the report discloses that. Never advice.
    """
    return _issued_certificates(environment_changes)


def ca_key_exposures(environment_changes: Any) -> tuple[CaKeyExposure, ...]:
    """The CA signing keys the assessment copied, one per CA, from the ledger."""
    return _ca_key_exposures(environment_changes)


def powershell_account_array(accounts: Sequence[str]) -> str:
    """``@('a', 'b')``: the accounts as a PowerShell array, quotes escaped."""
    quoted = ", ".join("'" + str(a).replace("'", "''") + "'" for a in accounts)
    return f"@({quoted})"
