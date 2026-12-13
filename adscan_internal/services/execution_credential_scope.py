"""Scope of the credential an attack path hands from one step to the next.

A credential carries two independent facts: the PRINCIPAL it authenticates as,
and the AUTHORITY that principal lives in.  The credential stores already keep
them apart — ``credentials`` holds domain principals, ``local_credentials[host]
[service]`` holds accounts that exist only inside one host's SAM, and
``service_tickets`` holds tickets that open exactly one SPN on one host — but
the in-path execution context used to hand the next step only
``(username, secret)``.

That drop is a real defect and not a cosmetic one.  A local ``Administrator``
recovered from LAPS on one member server became indistinguishable from the
domain ``Administrator``: the next step authenticated against the domain, which
fails outright when the two passwords differ, and *succeeds with a different
account* when the same-named domain principal happens to be reachable.  A
silently substituted principal inside a validated attack path is an
evidence-integrity problem — the report would describe a chain that did not
happen that way.

This module is the one place that answers, for every step:

* what scope did the credential we just captured have
  (:func:`derive_carried_credential`);
* which host, if any, does the next step authenticate to
  (:func:`step_authentication_host`);
* may the carried credential be used there
  (:func:`scope_carried_credential_to_step`).

The applicability rule is deliberately asymmetric.  A domain credential is
valid anywhere, so it always carries.  A host-scoped one carries only to a step
that authenticates to that same host; anywhere else it is *withheld*, and the
caller must resolve its own principal rather than inherit a name whose
authority no longer applies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Optional

from adscan_internal.services.credential_store_service import (
    find_local_credential_record,
    hosts_match,
)

SCOPE_DOMAIN: Final[str] = "domain"
SCOPE_LOCAL: Final[str] = "local"

# Why a carried credential did not apply to a step. Surfaced in the operator
# log so a scope change is auditable rather than invisible.
WITHHELD_HOST_MISMATCH: Final[str] = "local_credential_host_mismatch"
WITHHELD_NOT_HOST_AUTHENTICATING: Final[str] = "local_credential_step_not_host_scoped"
APPLIED_DOMAIN: Final[str] = "domain_credential"
APPLIED_LOCAL: Final[str] = "local_credential_host_match"


def _normalize_account(value: str) -> str:
    """Return a comparable account name (no domain prefix, no realm suffix)."""
    name = str(value or "").strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip().lower()


@dataclass(frozen=True)
class CarriedCredential:
    """The credential the in-path execution context currently carries.

    ``scope`` is the authority the principal belongs to.  For
    :data:`SCOPE_LOCAL` the ``host`` (and usually ``service``) complete the key
    the credential store uses — without them the credential is not identifiable
    and cannot be used safely.
    """

    username: str
    secret: str
    scope: str = SCOPE_DOMAIN
    host: Optional[str] = None
    service: Optional[str] = None
    source_action: str = ""

    @property
    def is_local(self) -> bool:
        """Whether this credential names an account local to one host."""
        return self.scope == SCOPE_LOCAL

    @property
    def islocal_flag(self) -> str:
        """The ``islocal`` argument the dump entry points take (``"true"``/``"false"``)."""
        return "true" if self.is_local else "false"

    def applies_to_host(self, host: Optional[str]) -> bool:
        """Whether this credential may be used to authenticate to *host*.

        A domain credential applies everywhere.  A local one applies only to
        its own host — an account in ``BRAAVOS``'s SAM cannot authenticate to
        ``MEEREEN``, and a step that authenticates to the domain (LDAP, the
        KDC, a DC-side write) has no host to match at all.
        """
        if not self.is_local:
            return True
        if not host or not self.host:
            return False
        return hosts_match(self.host, host)

    def matches(self, *, username: str, secret: str) -> bool:
        """Whether *username*/*secret* is exactly this carried credential."""
        return (
            _normalize_account(username) == _normalize_account(self.username)
            and secret == self.secret
        )

    def describe(self) -> str:
        """Return a short, log-safe description of the scope (no secret)."""
        if self.is_local:
            service = self.service or "?"
            return f"local:{self.host or '?'}/{service}"
        return SCOPE_DOMAIN


# Which material source a resolved step actor came from — ranked by specificity
# of proof. Material THIS route produced (the account a create/promote step of the
# route minted, or the ticket it holds) is the MOST specific proof: a route proves
# itself with its own material, never with another route's ticket or machine account.
ACTOR_SOURCE_ROUTE_MATERIAL: Final[str] = "route_material"
#: Ranked below route material (a purpose-minted scoped ticket outranks a generic
#: machine account), but a scoped ticket this route did NOT produce is foreign.
ACTOR_SOURCE_SCOPED_TICKET: Final[str] = "scoped_ticket"
ACTOR_SOURCE_CARRY_FORWARD: Final[str] = "carry_forward"
ACTOR_SOURCE_MACHINE_ACCOUNT: Final[str] = "machine_account"
ACTOR_SOURCE_SOURCE_OWNED: Final[str] = "source_owned"
ACTOR_SOURCE_GENERIC_HOST: Final[str] = "generic_host"
#: A step whose SOURCE is the synthetic ``Unauthenticated`` entry node — its
#: "credential" is a credential-less bind (an SMB null session or guest session),
#: the SAME bind that proved the no-credential read during enrichment. This is the
#: fifth actionable route alongside the four above; it carries NO password/hash.
ACTOR_SOURCE_UNAUTHENTICATED: Final[str] = "unauthenticated"
#: An in-SQL step (xp_cmdshell, the SYSTEM escalations, an OPENROWSET read, a
#: linked-server hop) run in the SQL session the route ARRIVED with: the login of
#: its SQLAdmin / SQLAccess step, never the account of the host node the step is
#: drawn on. Own lineage is decided per actor (the arrival login is the route's
#: own; a login picked only because nothing else was held is not).
ACTOR_SOURCE_MSSQL_SESSION: Final[str] = "mssql_session"

#: Actor sources that are unconditionally the executing route's OWN lineage: material
#: the route produced, the credential-less entry bind that proved the route, a prior
#: access foothold of the route, and the route's own source principal (ANY owned
#: principal that is the step's source or a member of it is valid proof). A scoped
#: ticket is own ONLY when this route minted it; a machine account or a generic host
#: credential ONLY when this route recovered or created its credential (or it can act
#: as the step's source after all). The resolver decides, once, per actor
#: (``StepExecutionActor.own_material``); this set is the unconditional half.
OWN_LINEAGE_ACTOR_SOURCES: Final[frozenset[str]] = frozenset(
    {
        ACTOR_SOURCE_ROUTE_MATERIAL,
        ACTOR_SOURCE_UNAUTHENTICATED,
        ACTOR_SOURCE_CARRY_FORWARD,
        ACTOR_SOURCE_SOURCE_OWNED,
    }
)

#: The two credential-less bind kinds the unauthenticated actor can carry. Keyed
#: off the synthetic entry's ``reached_via`` token, never string-parsed from a label.
BIND_KIND_NULL: Final[str] = "null"
BIND_KIND_GUEST: Final[str] = "guest"
#: Not a bind: the entry is a capture the run already made from a position on the
#: network (broadcast poisoning, cracked offline). Nothing is re-sent; executing it
#: hands the recovered credential to the next step.
BIND_KIND_CAPTURE: Final[str] = "capture"

#: The ``reached_via`` token each actor kind stands for, so a re-recorded entry step
#: keeps its real origin (``adscan_core.reporting.unauthenticated_reach`` tokens).
REACHED_VIA_FOR_BIND_KIND: Final[dict[str, str]] = {
    BIND_KIND_NULL: "null_session",
    BIND_KIND_GUEST: "guest_session",
    BIND_KIND_CAPTURE: "broadcast_poisoning",
}


@dataclass(frozen=True)
class StepExecutionActor:
    """The concrete principal + secret an attack step executes as.

    The one answer to "what material do I use to run this step against this
    host?" — the same question the start-step selector asks as a boolean ("is
    this step actionable?"). The selector, the per-step context builder, and the
    dump executor all consume this so they can never disagree on whether a step
    is runnable and, if so, as whom.

    * ``username`` is the principal to log in as (for a scoped ticket, the
      ticket's ``impersonated_user``; otherwise the owned principal).
    * ``secret`` is the password, NT hash, or ccache path.
    * ``islocal`` is ``"true"`` only for a credential that names an account local
      to the host's SAM (the dump entry points take it verbatim); never inferred
      from the account name.
    * ``source`` names WHICH material source produced this actor, for the
      operator log and for ranking (see the ``ACTOR_SOURCE_*`` constants). A
      scoped-ticket / capability-bearing ccache flows through as-is and is NEVER
      re-minted (credential-storage doctrine, second axis).
    * ``bind_kind`` is set ONLY for ``source == ACTOR_SOURCE_UNAUTHENTICATED``:
      the credential-less SMB bind (``BIND_KIND_NULL`` / ``BIND_KIND_GUEST``) that
      proved the no-credential read. For that actor ``username``/``secret`` are
      empty — the "credential" is the bind itself, not a principal.
    """

    username: str
    secret: str
    islocal: str = "false"
    source: str = ""
    bind_kind: str | None = None
    #: Whether this material is the executing ROUTE'S OWN lineage: ``True`` (the
    #: route's source principal, its carried foothold, the entry bind, material it
    #: produced, a ticket it minted), ``False`` (material another route minted or
    #: recovered, used because the route has none of its own), ``None`` when no
    #: route is executing (there is no lineage to speak of). Computed ONCE, by the
    #: resolver; a step run with ``False`` never makes its route ``exploited``.
    own_material: bool | None = None
    #: The account is one ADscan CREATED for the executing route (and removes when
    #: the route ends), as opposed to a credential the route recovered.
    created_by_route: bool = False
    #: For foreign material, the route that produced it when known
    #: (``{"source", "target"}`` graph labels), so the report can say where the
    #: credential that ran this step came from.
    material_origin: Any = None

    @property
    def is_ccache(self) -> bool:
        """Whether ``secret`` is a scoped-ticket / capability-bearing ccache path.

        A scoped ticket and a capability-bearing (ESC13) ccache MUST be used
        as-is — re-minting destroys the impersonation / synthetic SID. Only these
        two ``source`` kinds carry a ccache in ``secret``.
        """
        return self.source in {ACTOR_SOURCE_SCOPED_TICKET}


# ---------------------------------------------------------------------------
# Which host does a step authenticate to?
# ---------------------------------------------------------------------------
#
# A local credential can only ever be used by a step that authenticates to the
# host whose SAM holds the account.  Every other relation authenticates to the
# domain — an LDAP bind or a Kerberos AS/TGS against the DC — where a local
# account does not exist.  So this table is the complete surface on which a
# host-scoped credential is even a candidate, and it is why the fix does not
# need to touch the domain-authenticating branches: they inherit the
# withholding for free.
#
# The two groups differ in WHICH endpoint of the edge is the host:
#   * source-side — the step authenticates to the machine the edge starts at
#     (``DumpLSA``/``DumpDPAPI``/``DumpSAM`` dump the source host;
#     ``HasSession`` runs on the machine that holds the session);
#   * target-side — the step authenticates to the machine the edge points at
#     (``AdminTo``, ``CanRDP``, ``CanPSRemote``, ``ExecuteDCOM``, the MSSQL
#     access edges).
#
# ``DCSync`` is deliberately absent: it authenticates to a domain controller as
# a domain principal, so a member server's local account is never valid for it.
_HOST_AUTH_FROM_SOURCE: Final[frozenset[str]] = frozenset(
    {
        "dumplsa",
        "dumpdpapi",
        "dumpsam",
        "dumplsass",
        "hassession",
    }
)

_HOST_AUTH_FROM_TARGET: Final[frozenset[str]] = frozenset(
    {
        "adminto",
        "canrdp",
        "canpsremote",
        "executedcom",
        "sqladmin",
        "sqlaccess",
    }
)

# The local-credentials ``service`` key each host-authenticating relation binds
# with. Mirrors the service map the executor already uses for the access
# relations, extended with the dump family (all of which bind over SMB).
_RELATION_TO_LOCAL_SERVICE: Final[dict[str, str]] = {
    "dumplsa": "smb",
    "dumpdpapi": "smb",
    "dumpsam": "smb",
    "dumplsass": "smb",
    "hassession": "smb",
    "adminto": "smb",
    "executedcom": "smb",
    "canrdp": "rdp",
    "canpsremote": "winrm",
    "sqladmin": "mssql",
    "sqlaccess": "mssql",
}


def relation_authenticates_to_source_host(relation: str) -> bool:
    """Return whether a step authenticates to its SOURCE host (dump family + HasSession).

    These are the carry-forward post-exploitation steps whose acting credential is
    the session a PRIOR access step established on the source host — never
    ownership of the source principal. The executor and the ownership gate resolve
    their actor via the chained-foothold predicate for exactly this set; blind
    "any stored credential" selection must never fire for them.
    """
    return str(relation or "").strip().lower() in _HOST_AUTH_FROM_SOURCE


# --------------------------------------------------------------------------- #
# Steps that run INSIDE a host session — the actor is the access holder
# --------------------------------------------------------------------------- #
#
# The rule (founder direction, release gate 14.0.0): a step that acts on a host
# reached through an access step (AdminTo, CanPSRemote, CanRDP, ExecuteDCOM,
# SQLAdmin, SQLAccess) runs with the credential of the principal that holds that
# access in the path. Its formal graph source is the host's computer account,
# but that account is never the actor, and the step never refuses because the
# machine account is not owned.
#
# The relations below are the ones whose graph SOURCE is that host and which are
# not ``EdgeKind.DERIVED`` (DERIVED relations already carry, see
# ``source_ownership_bucket``): the source-host family (dumps + HasSession, an
# ``AUTH`` edge) and ``PasswordInFile`` (a credential read off the host's own
# filesystem through a WinRM / RDP / MSSQL session; the provenance service
# sources it at the host for that reason). A relation whose computer source acts
# as a DIRECTORY principal (``GenericAll`` / ``AllowedToDelegate`` /
# ``WriteDacl`` from ``SRV01$``) is NOT here: the write is made by the machine
# account itself, so the anti-wrong-principal gate keeps demanding it.
_SOURCE_HOST_SESSION_RELATIONS: Final[frozenset[str]] = _HOST_AUTH_FROM_SOURCE | frozenset(
    {"passwordinfile"}
)


def relation_runs_in_source_host_session(relation: str) -> bool:
    """Return whether a non-derived step runs inside a session on its SOURCE host.

    True for the relations whose acting credential is the access holder of the
    host the step starts at (see the comment above), so the step-execution actor
    SSOT carries that holder forward from the prior access step instead of
    demanding ownership of the host's computer account.
    """
    return str(relation or "").strip().lower() in _SOURCE_HOST_SESSION_RELATIONS


# --------------------------------------------------------------------------- #
# Host-execution-read relations — the strict anti-wrong-principal gate carve-out
# --------------------------------------------------------------------------- #
#
# The strict SOURCE-ownership gate exists to stop a MODIFICATION running as a
# principal we do not control (the "DCSync-from-a-group-you-don't-control" bug,
# which was really a *dacledit grant* running as a non-member). That danger is
# real for control/modification steps and UNREAL for host-execution READS: for a
# read, a wrong principal is a harmless STATUS_LOGON_FAILURE /
# ERROR_DS_DRA_ACCESS_DENIED — an honest ``attempted`` under the
# Exposure-Validation doctrine, never directory damage.
#
# This is the whole Set B (host-execution read): the source-authenticating dump
# family + HasSession, plus DCSync. It is the SET_B side of the Set-A/Set-B split
# that the step-execution actor SSOT uses to decide whether steps 1-3 and the
# non-strict generic-host fallback (step 5) are even offered. It is a RELATION-
# level predicate, NOT an ``EdgeKind`` change: DCSync's ``EdgeKind`` stays
# ``CONTROL`` (reclassifying it would ripple into severity / ordering /
# nomenclature) — the read-vs-control distinction lives here alone.
#
# DCSync joins the source-authenticating set because it, too, authenticates to a
# host (a domain controller over DRSUAPI-over-SMB) and never runs a directory
# WRITE: it only replicates secrets. So a scoped ``cifs/<dc>`` ticket, an owned
# ``<dc>$`` machine account, or a generic host credential are all legitimate
# actors to attempt it with.
_HOST_EXECUTION_READ_RELATIONS: Final[frozenset[str]] = _HOST_AUTH_FROM_SOURCE | frozenset(
    {"dcsync"}
)


def relation_is_host_execution_read(relation: str) -> bool:
    """Return whether a relation is a HOST-EXECUTION READ (Set B) step.

    Set B = the source-authenticating dump family + HasSession + DCSync. These
    steps authenticate to a host to READ secrets; they never modify the
    directory, so the strict anti-wrong-principal source gate does NOT apply to
    them. Everything else (Set A: control / modification / ACL / delegation /
    escalation / target-side access) keeps the strict gate: a wrong principal
    there corrupts the directory or runs a write from an uncontrolled identity.
    """
    return str(relation or "").strip().lower() in _HOST_EXECUTION_READ_RELATIONS


def step_authentication_host(
    relation: str, *, from_label: str | None, to_label: str | None
) -> Optional[str]:
    """Return the host a step authenticates TO, or ``None`` for the domain.

    ``None`` means "this step authenticates against the domain, not against one
    machine" — LDAP writes, ADCS enrolment, Kerberos roasting, DCSync.  A local
    credential is never valid for those.
    """
    key = str(relation or "").strip().lower()
    if key in _HOST_AUTH_FROM_SOURCE:
        return str(from_label or "").strip() or None
    if key in _HOST_AUTH_FROM_TARGET:
        return str(to_label or "").strip() or None
    return None


def local_service_for_relation(relation: str) -> Optional[str]:
    """Return the ``local_credentials`` service key a relation binds with."""
    return _RELATION_TO_LOCAL_SERVICE.get(str(relation or "").strip().lower())


def derive_carried_credential(
    domains_data: Any,
    *,
    domain: str,
    username: str,
    secret: str,
    source_action: str = "",
    declared_scope: Optional[str] = None,
    declared_host: Optional[str] = None,
    declared_service: Optional[str] = None,
) -> Optional[CarriedCredential]:
    """Build the carried credential for a step handoff, scope included.

    A producer that knows the scope for certain declares it (``declared_*``).
    Everything else is derived from the stores, which is what makes this correct
    for every existing producer without editing each one: the step wrote the
    credential before handing it off, so the store already records whether it
    went to ``credentials`` or to ``local_credentials[host][service]``.

    Derivation order matters.  The domain store is consulted first: when the
    exact secret is what is stored for that domain principal, the credential IS
    the domain principal's and nothing else needs checking.  Only then is the
    local store scanned for the same ``(username, secret)`` pair.  With no match
    anywhere the credential is treated as domain-scoped, which is the
    pre-existing behaviour and the conservative choice — it never invents a host
    restriction that was not observed.
    """
    normalized_user = str(username or "").strip()
    normalized_secret = str(secret or "")
    if not normalized_user or not normalized_secret:
        return None

    if str(declared_scope or "").strip().lower() == SCOPE_LOCAL:
        host = str(declared_host or "").strip()
        if host:
            return CarriedCredential(
                username=normalized_user,
                secret=normalized_secret,
                scope=SCOPE_LOCAL,
                host=host,
                service=str(declared_service or "").strip() or None,
                source_action=source_action,
            )

    if _is_stored_domain_secret(
        domains_data, domain=domain, username=normalized_user, secret=normalized_secret
    ):
        return CarriedCredential(
            username=normalized_user,
            secret=normalized_secret,
            scope=SCOPE_DOMAIN,
            source_action=source_action,
        )

    record = find_local_credential_record(
        domains_data,
        domain=domain,
        username=normalized_user,
        secret=normalized_secret,
    )
    if record is not None and record.host:
        return CarriedCredential(
            username=normalized_user,
            secret=normalized_secret,
            scope=SCOPE_LOCAL,
            host=record.host,
            service=record.service or None,
            source_action=source_action,
        )

    return CarriedCredential(
        username=normalized_user,
        secret=normalized_secret,
        scope=SCOPE_DOMAIN,
        source_action=source_action,
    )


def _is_stored_domain_secret(
    domains_data: Any, *, domain: str, username: str, secret: str
) -> bool:
    """Whether *secret* is exactly what the DOMAIN store holds for *username*."""
    if not isinstance(domains_data, dict):
        return False
    domain_data = domains_data.get(domain)
    if not isinstance(domain_data, dict):
        return False
    credentials = domain_data.get("credentials")
    if not isinstance(credentials, dict):
        return False
    target = _normalize_account(username)
    for stored_user, stored_secret in credentials.items():
        if _normalize_account(str(stored_user)) != target:
            continue
        return isinstance(stored_secret, str) and stored_secret == secret
    return False


def scope_carried_credential_to_step(
    carried: Optional[CarriedCredential],
    *,
    relation: str,
    from_label: str | None,
    to_label: str | None,
) -> tuple[Optional[CarriedCredential], str]:
    """Return the carried credential a step may use, plus the reason.

    ``(credential, reason)`` where ``credential`` is ``None`` when the carry is
    WITHHELD.  Withholding is the whole point: the caller must then resolve its
    own principal from the stores instead of inheriting a username whose
    authority does not reach this step — which is how a local ``Administrator``
    used to become the domain ``Administrator`` without anything saying so.
    """
    if carried is None:
        return None, ""
    if not carried.is_local:
        return carried, APPLIED_DOMAIN
    host = step_authentication_host(
        relation, from_label=from_label, to_label=to_label
    )
    if host is None:
        return None, WITHHELD_NOT_HOST_AUTHENTICATING
    if not carried.applies_to_host(host):
        return None, WITHHELD_HOST_MISMATCH
    return carried, APPLIED_LOCAL


def islocal_flag_for(
    carried: Optional[CarriedCredential], *, username: str, secret: str
) -> str:
    """Return ``"true"`` when *username*/*secret* is a LOCAL account credential.

    The dump entry points take this as their ``islocal`` argument, and it is
    what decides whether the logon names the host or the domain as its
    authority.  Anything that is not exactly the carried local credential
    resolves to ``"false"`` — the flag is never guessed from the account name.
    """
    if carried is None or not carried.is_local:
        return "false"
    return "true" if carried.matches(username=username, secret=secret) else "false"


__all__ = [
    "ACTOR_SOURCE_CARRY_FORWARD",
    "ACTOR_SOURCE_GENERIC_HOST",
    "ACTOR_SOURCE_MACHINE_ACCOUNT",
    "ACTOR_SOURCE_MSSQL_SESSION",
    "ACTOR_SOURCE_ROUTE_MATERIAL",
    "ACTOR_SOURCE_SCOPED_TICKET",
    "ACTOR_SOURCE_SOURCE_OWNED",
    "OWN_LINEAGE_ACTOR_SOURCES",
    "APPLIED_DOMAIN",
    "APPLIED_LOCAL",
    "CarriedCredential",
    "SCOPE_DOMAIN",
    "SCOPE_LOCAL",
    "StepExecutionActor",
    "WITHHELD_HOST_MISMATCH",
    "WITHHELD_NOT_HOST_AUTHENTICATING",
    "derive_carried_credential",
    "islocal_flag_for",
    "relation_runs_in_source_host_session",
    "local_service_for_relation",
    "relation_authenticates_to_source_host",
    "relation_is_host_execution_read",
    "scope_carried_credential_to_step",
    "step_authentication_host",
]
