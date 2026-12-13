"""The per-route artifact registry: deferred reverts AND produced-material lineage.

One route of an attack path produces two kinds of artifact a later step of the SAME
route may depend on, and both are owned here, keyed to the route currently executing
(reset at route start, drained and cleared at route end):

1. **Deferred reverts.** A change a step makes is sometimes the material the route's
   NEXT steps act with: the local administrator a ScheduledTask plant creates on a
   domain controller is the account the following DumpLSA / DCSync step authenticates
   as, so it cannot be deleted at the end of its own step (founder decision
   2026-11-24 for GPOImmediateTask, ``bc3332c4a``; swept to ScheduledTask and the
   MSSQL SYSTEM escalation here). The change is undone when the route ends; an
   artifact nothing later needs (a shadow-credential link once the NT hash is in
   hand, an ESC certificate once the TGT is minted) still reverts at the end of its
   own step.

2. **Produced material (:class:`RouteMaterial`).** What a step produced that a later
   step authenticates as — a created or promoted account, a recovered credential, a
   scoped ticket. The actor resolver consults this FIRST so a route proves itself with
   its OWN material and never borrows another route's ticket or machine account.

   Material is declared at the TWO seams every producer already passes through, never
   at each call site: ``creds.add_credential`` (:func:`declare_route_credential`) and
   ``credential_store_service.persist_service_ticket`` (:func:`declare_route_ticket`).
   Both record ONLY while a route is executing (:func:`route_scope`) and only from the
   thread executing it: a credential obtained outside a route, or by a background job
   that shares the shell, is not route material.

3. **The step-actor ledger.** The actor resolver records, per step of the executing
   route, who it resolved and whether that material is the route's own lineage
   (:func:`record_route_step_actor`). The ONE edge-status seam reads it back
   (:func:`apply_route_step_actor_stamp`), so every branch (DCSync, the dumps, ACE
   steps, host execution) stamps the per-route actor the same way and a route's
   verdict never depends on which status write lands last.

**Lineage (exact).** A ticket is the route's own when its ccache is one THIS route
minted (or, for a route resumed in a later run, when the step that minted it is a step
of this route). An account is the route's own when THIS route recovered or created its
credential. Material another route minted or recovered is foreign.

"The route ends" means every way out of the executor: the last step finished, a later
step failed, the operator skipped or stopped the route (a ``ScanAbortRequested`` is a
``BaseException`` and the drain runs from a ``finally``), or an exception. The
executor's outermost run drains the reverts and clears the material in its ``finally``
(``execute_selected_attack_path``). A run that DIES mid-route never reaches it: each
change's ledger entry was written ahead and scheduled for revert, so the next
session's interrupted-change recovery reverts it, and so does the session's own final
pass at exit.

Each deferred-revert entry is a plain synchronous callable built inside the step; it
owns its own revert precedence and ledger settlement and must never raise (failures
are caught here too, so one bad revert never blocks the next).

This module is the SSOT. ``route_deferred_reverts`` re-exports the deferred-revert API
for existing callers.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

__all__ = [
    "CREDENTIAL_MATERIAL_KINDS",
    "DeferredRouteRevert",
    "RouteMaterial",
    "RouteScope",
    "RouteStepActor",
    "RUN_END_ALLOWED",
    "STEP_END_ALLOWED",
    "active_route_scope",
    "active_route_step_triple",
    "apply_route_step_actor_stamp",
    "clear_route_materials",
    "close_route_scope",
    "declare_route_credential",
    "declare_route_ticket",
    "drain_route_deferred_reverts",
    "open_route_scope",
    "pending_route_deferred_reverts",
    "record_route_material",
    "record_route_step_actor",
    "record_route_step_attempts",
    "route_step_actor_record",
    "register_route_deferred_revert",
    "reset_route_artifacts",
    "route_created_principal",
    "route_end_owed_change_ids",
    "route_material_origin",
    "route_materials",
    "route_produced_credential",
    "route_produced_principal",
    "route_scope",
    "route_scope_origin",
    "ticket_is_route_own",
]

_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

#: Attribute on the shell holding the pending reverts (plain data + callables).
_REVERTS_ATTR = "_route_deferred_reverts"
#: Attribute on the shell holding the material this route produced
#: (``{(kind, principal, host): RouteMaterial}``, insertion-ordered).
_MATERIALS_ATTR = "_route_produced_materials"
#: Attribute on the shell holding the stack of routes executing now (the innermost
#: last): a follow-up can execute another route while one is open.
_SCOPES_ATTR = "_route_scopes"
#: Attribute on the shell remembering, for the session, WHICH route produced a
#: ticket or a credential (``{key: {"source", "target"}}``), so a step that later
#: runs with another route's material can say where it came from.
_ORIGINS_ATTR = "_route_material_origins"
#: Origins remembered per session. A replication stores a whole directory through
#: the credential seam; past this bound a new origin is simply not remembered (the
#: step then says "another route" without naming it).
_MAX_ORIGINS = 4096

# ---------------------------------------------------------------------------
# Lifetime doctrine (route-end by DEFAULT) and its declared exceptions
# ---------------------------------------------------------------------------
#
# The default lifetime of EVERY revertible change a step makes inside a route is
# ROUTE END: the change is undone in the executor's ``finally``, on every exit
# (success, a later failure, an operator stop). A producer may release a change
# EARLIER than route end only when its product is already in hand and the change left
# behind is a standing risk in the client — each such case is declared here with its
# reason, so a reviewer and a structural test can see every exception in one place.
# A producer that does NOT appear here reverts at route end through this registry.

#: Revertible change kinds a step may undo at the END OF ITS OWN STEP (earlier than
#: route end), each because its PRODUCT is already stored before the revert AND
#: leaving the change in place is persistent access / a standing risk in the client.
#: A step that reverts one of these at step end must have persisted its product first.
STEP_END_ALLOWED: dict[str, str] = {
    "shadow_credentials": (
        "The msDS-KeyCredentialLink entry is removed right after PKINIT/UnPAC yields "
        "the NT hash: the product (the hash) is already stored, and a left-behind key "
        "credential is persistent certificate-less authentication in the client."
    ),
    "esc4_template": (
        "The template's attributes are restored immediately after enrolment: the "
        "product (the issued certificate) is in hand, and a left-misconfigured "
        "template is a standing escalation primitive in the client."
    ),
}

#: Revertible change kinds that revert at the END OF THE RUN rather than route end,
#: each for a REAL run-end reason (a durable-change policy, or an operator-confirmed
#: object that must outlive the route by design). These are NOT step-end early
#: releases; they are governed by ``durable_change_policy`` / ``operator_confirmed``.
RUN_END_ALLOWED: dict[str, str] = {
    "rbcd_machine_account": (
        "The machine account and msDS-AllowedToActOnBehalfOfOtherIdentity are governed "
        "by the durable-change policy (operator_confirmed / the exit hook): the service "
        "ticket is the product and the account may be reused across routes in a run."
    ),
    "esc_certificate": (
        "An issued ESC certificate's revocation is scheduled through "
        "mark_revert_scheduled under the durable-change policy; the TGT/NT hash is the "
        "product and revocation is a CA-side, run-end operation."
    ),
    "mssql_dc_created_account": (
        "An account the SQL Server elevation creates on a DOMAIN CONTROLLER is a "
        "domain account placed in the domain's Administrators group (a domain "
        "controller has no local accounts), and the later phases of the run still "
        "authenticate as it after the route that created it ended (the replication "
        "and the post-compromise validation of the other routes). It is removed at "
        "the end of the run by the exit pass "
        "(mssql_admin_account_cleanup.execute_deferred_mssql_admin_account_reverts). "
        "The same account created on a MEMBER server is local to that host, has no "
        "consumer outside its route, and is removed at route end "
        "(owe_removal_at_route_end). Founder-delegated decision, 2026-11-30."
    ),
}

#: Material-kind tokens. The two credential kinds are a route-produced account; a
#: scoped ticket / capability ccache / machine account is route-produced auth material.
MATERIAL_DOMAIN_CREDENTIAL = "domain_credential"
MATERIAL_LOCAL_CREDENTIAL = "local_credential"
MATERIAL_SCOPED_TICKET = "scoped_ticket"
MATERIAL_CAPABILITY_CCACHE = "capability_ccache"
MATERIAL_MACHINE_ACCOUNT = "machine_account"

#: The kinds that are a CREDENTIAL an account signs in with (a password, a hash, a
#: key). Only these make an account "the route's own": a ticket the route minted
#: names the principal it impersonates, which the route does not thereby hold.
CREDENTIAL_MATERIAL_KINDS: frozenset[str] = frozenset(
    {MATERIAL_DOMAIN_CREDENTIAL, MATERIAL_LOCAL_CREDENTIAL, MATERIAL_MACHINE_ACCOUNT}
)


# ---------------------------------------------------------------------------
# Deferred reverts (the former ``route_deferred_reverts`` SSOT)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeferredRouteRevert:
    """One revert owed at the end of the current route."""

    key: str
    description: str
    revert: Callable[[], Any]
    #: Ledger ids of the changes this revert undoes, so a summary printed before
    #: the route ends can say WHEN a still-pending change is removed.
    change_ids: tuple[str, ...] = ()


def pending_route_deferred_reverts(shell: Any) -> list[DeferredRouteRevert]:
    """The reverts owed at the end of the current route, in registration order."""
    pending = getattr(shell, _REVERTS_ATTR, None)
    return list(pending) if isinstance(pending, list) else []


def register_route_deferred_revert(
    shell: Any,
    *,
    key: str,
    description: str,
    revert: Callable[[], Any],
    change_ids: Any = (),
) -> None:
    """Owe ``revert`` at the end of the current route. A repeated key is kept once.

    ``change_ids`` names the ledger entries the revert settles (blank ids are
    dropped): :func:`route_end_owed_change_ids` reads them back.
    """
    pending = getattr(shell, _REVERTS_ATTR, None)
    if not isinstance(pending, list):
        pending = []
        setattr(shell, _REVERTS_ATTR, pending)
    if any(item.key == key for item in pending):
        return
    owed = tuple(
        dict.fromkeys(str(item).strip() for item in (change_ids or ()) if str(item or "").strip())
    )
    pending.append(
        DeferredRouteRevert(
            key=key, description=description, revert=revert, change_ids=owed
        )
    )
    print_info_debug(f"route-end revert scheduled: {description}")


def route_end_owed_change_ids(shell: Any) -> set[str]:
    """Ledger ids of the changes that will be undone when the current route ends."""
    owed: set[str] = set()
    for item in pending_route_deferred_reverts(shell):
        owed.update(item.change_ids)
    return owed


def drain_route_deferred_reverts(shell: Any, *, reason: str = "route_end") -> int:
    """Run and clear every revert owed at the end of the route. Never raises.

    Returns how many reverts ran. The list is detached BEFORE running, so a revert
    that itself opens a route cannot re-run an entry. The produced-material lineage is
    cleared too — it only ever describes the route that is now ending.
    """
    clear_route_materials(shell)
    pending = getattr(shell, _REVERTS_ATTR, None)
    if not isinstance(pending, list) or not pending:
        return 0
    setattr(shell, _REVERTS_ATTR, [])
    ran = 0
    for item in pending:
        print_info_debug(f"route-end revert ({reason}): {item.description}")
        try:
            item.revert()
        except Exception as exc:  # noqa: BLE001 - one failed revert never blocks the next
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        ran += 1
    return ran


# ---------------------------------------------------------------------------
# Produced-material lineage
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RouteMaterial:
    """One credential or ticket a step of the current route produced.

    ``kind`` is one of the ``MATERIAL_*`` tokens; ``principal`` is the account a later
    step authenticates as; ``host`` and ``scope`` scope it (``scope`` is
    ``"domain"`` for a domain account, ``"local"`` for a host-local account);
    ``produced_by_route`` is the route key that produced it and ``produced_by_step``
    the 1-based step index; ``domain`` is the domain the credential is stored under
    ("" when unrecorded); ``created`` marks an account ADscan CREATED for the route
    (and removes when the route ends), as opposed to a credential the route
    recovered; ``ref`` is the ccache path of a ticket.
    """

    kind: str
    principal: str
    host: str = ""
    scope: str = ""
    produced_by_route: str = ""
    produced_by_step: int = 0
    domain: str = ""
    created: bool = False
    ref: str = ""


#: Materials logged one by one before the registry goes quiet (a full replication
#: stores every account of the domain through the credential seam).
_MATERIAL_LOG_LIMIT = 32


def _materials_store(
    shell: Any, *, create: bool = False
) -> dict[tuple[str, str, str], RouteMaterial]:
    store = getattr(shell, _MATERIALS_ATTR, None)
    if isinstance(store, dict):
        return store
    if not create:
        return {}
    store = {}
    try:
        setattr(shell, _MATERIALS_ATTR, store)
    except Exception:  # noqa: BLE001 - a detached shell cannot hold state
        pass
    return store


def route_materials(shell: Any) -> list[RouteMaterial]:
    """The material the current route has produced so far, in registration order."""
    return list(_materials_store(shell).values())


def clear_route_materials(shell: Any) -> None:
    """Forget every material this route produced (called at route end / reset)."""
    try:
        setattr(shell, _MATERIALS_ATTR, {})
    except Exception:  # noqa: BLE001 - best-effort; a detached shell cannot hold state
        pass


def reset_route_artifacts(shell: Any) -> None:
    """Start one route with an empty registry (no leftover from a prior route).

    Called when the executor opens a route (:func:`open_route_scope`). The deferred
    reverts of a prior route are drained in the executor's ``finally``; clearing the
    materials here guarantees the material lineage only ever describes the route now
    starting, so the actor resolver can never read another route's produced account.
    """
    clear_route_materials(shell)


def record_route_material(
    shell: Any,
    *,
    kind: str,
    principal: str,
    host: str = "",
    scope: str = "",
    route_key: str = "",
    step_index: int = 0,
    domain: str = "",
    created: bool = False,
    ref: str = "",
) -> None:
    """Record that the current route produced ``principal`` as ``kind`` material.

    A repeated ``(kind, principal, host)`` is kept once; a repeat that says the
    account was CREATED upgrades the entry (the credential seam records the account
    as recovered before its producer declares that it created it). Never raises.
    """
    principal = str(principal or "").strip()
    if not principal:
        return
    kind = str(kind or "").strip()
    store = _materials_store(shell, create=True)
    key = (kind, principal.lower(), _normalize_host(host))
    existing = store.get(key)
    if existing is not None:
        if created and not existing.created:
            store[key] = RouteMaterial(
                kind=existing.kind,
                principal=existing.principal,
                host=existing.host,
                scope=existing.scope,
                produced_by_route=existing.produced_by_route,
                produced_by_step=existing.produced_by_step,
                domain=existing.domain,
                created=True,
                ref=existing.ref,
            )
        return
    store[key] = RouteMaterial(
        kind=kind,
        principal=principal,
        host=str(host or "").strip(),
        scope=str(scope or "").strip().lower(),
        produced_by_route=str(route_key or "").strip(),
        produced_by_step=int(step_index or 0),
        domain=_normalize_domain(domain),
        created=bool(created),
        ref=str(ref or "").strip(),
    )
    # One line per material is noise after a replication stores a whole directory.
    if len(store) <= _MATERIAL_LOG_LIMIT:
        print_info_debug(
            f"route material recorded: kind={kind} scope={scope or 'n/a'} step={step_index}"
        )


def _normalize_host(host: Any) -> str:
    """Lower-cased short host label for alias-tolerant comparison ("" for none)."""
    text = str(host or "").strip().lower().rstrip(".")
    if not text:
        return ""
    # A trailing ``$`` (machine account) and the DNS suffix are not identity here.
    text = text.rstrip("$")
    if _IPV4_RE.fullmatch(text) or ":" in text:
        # An address is the whole identity: cut at its first dot, every host of
        # one network compared equal ("192").
        return text
    return text.split(".", 1)[0]


def _normalize_domain(domain: Any) -> str:
    return str(domain or "").strip().rstrip(".").lower()


def _bare_account(user: Any) -> str:
    """The bare account name of a sAMAccountName, a UPN or a ``DOMAIN\\user``."""
    text = str(user or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip()


def _material_matches(
    item: RouteMaterial, *, want: str, route_key: str, norm_host: str, domain: str
) -> bool:
    if route_key and item.produced_by_route and item.produced_by_route != route_key:
        return False
    if item.principal.strip().lower() != want:
        return False
    if domain and item.domain and item.domain != domain:
        return False
    if not norm_host or item.scope == "domain" or not item.host:
        return True
    return _normalize_host(item.host) == norm_host


def route_produced_principal(
    shell: Any, *, route_key: str, principal: str, host: str = ""
) -> bool:
    """Whether THIS route produced material whose principal is ``principal``.

    Any material kind counts (a credential the route recovered or created, a ticket
    it minted for that principal). The own-lineage test for an ACCOUNT is the
    narrower :func:`route_produced_credential`. ``host`` is compared alias-tolerantly
    for a host-scoped material; a domain-scoped material matches any host.
    """
    want = _bare_account(principal).lower()
    if not want:
        return False
    key = str(route_key or "").strip()
    norm_host = _normalize_host(host)
    return any(
        _material_matches(
            item, want=want, route_key=key, norm_host=norm_host, domain=""
        )
        for item in route_materials(shell)
    )


def route_produced_credential(
    shell: Any, *, principal: str, host: str = "", domain: str = "", route_key: str = ""
) -> bool:
    """Whether THIS route recovered or created a CREDENTIAL for ``principal``.

    The own-lineage test for an account: an account is the route's own when the route
    itself recovered its password, hash or key, or created it. A ticket the route
    minted that impersonates the principal does not count (the route does not hold
    that account). A local credential matches only the host that holds the account.
    """
    want = _bare_account(principal).lower()
    if not want:
        return False
    key = str(route_key or "").strip()
    norm_host = _normalize_host(host)
    norm_domain = _normalize_domain(domain)
    for item in route_materials(shell):
        if item.kind not in CREDENTIAL_MATERIAL_KINDS:
            continue
        if (
            item.scope == "local"
            and norm_host
            and _normalize_host(item.host) != norm_host
        ):
            continue
        if _material_matches(
            item, want=want, route_key=key, norm_host=norm_host, domain=norm_domain
        ):
            return True
    return False


def route_created_principal(shell: Any, *, principal: str, host: str = "") -> bool:
    """Whether ``principal`` is an account ADscan CREATED for the current route."""
    want = _bare_account(principal).lower()
    if not want:
        return False
    norm_host = _normalize_host(host)
    return any(
        item.created
        and item.kind in CREDENTIAL_MATERIAL_KINDS
        and _material_matches(
            item, want=want, route_key="", norm_host=norm_host, domain=""
        )
        for item in route_materials(shell)
    )


# ---------------------------------------------------------------------------
# The route being executed (scope), and the two declaration seams
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RouteStepActor:
    """Who the actor resolver chose for one step of the executing route.

    ``own_material`` is whether that material is the route's own lineage (``None``
    when the resolver could not say); ``created`` marks an account ADscan created for
    the route.
    """

    username: str
    source: str
    own_material: bool | None
    created: bool = False
    #: For foreign material, the route that produced it when known.
    origin: Mapping[str, str] | None = None


@dataclass
class RouteScope:
    """One route being executed: its identity, its thread and what it minted."""

    route_key: str
    summary: Mapping[str, Any] | None
    triples: frozenset[str]
    thread_id: int
    #: Normalized ccache paths of the tickets THIS route minted.
    minted_ccaches: set[str] = field(default_factory=set)
    #: ``{step triple: RouteStepActor}``: the resolver's choice per executed step.
    step_actors: dict[str, RouteStepActor] = field(default_factory=dict)
    #: ``{step triple: [attempt, ...]}``: the sign-ins a step made when its own
    #: material was refused and it ran once more with the foreign reserve.
    step_attempts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    #: The enclosing route's materials, restored when this (nested) route ends.
    outer_materials: Any = None


def _scopes(shell: Any) -> list[RouteScope]:
    scopes = getattr(shell, _SCOPES_ATTR, None)
    return scopes if isinstance(scopes, list) else []


def open_route_scope(shell: Any, summary: Mapping[str, Any] | None) -> RouteScope:
    """Open the scope of the route ``summary`` describes, on the calling thread.

    The route starts with an empty material lineage. A route executed from inside
    another one (a follow-up that executes a path while a run is open) gets its own
    scope: the enclosing route's materials are set aside and come back when the inner
    route ends, so neither route ever reads the other's material as its own.
    """
    from adscan_core.reporting.route_step_actor import (  # noqa: PLC0415
        route_key_for_record,
        route_step_triples,
    )

    scope = RouteScope(
        route_key=route_key_for_record(summary),
        summary=summary,
        triples=frozenset(route_step_triples(summary)),
        thread_id=threading.get_ident(),
        outer_materials=getattr(shell, _MATERIALS_ATTR, None),
    )
    scopes = getattr(shell, _SCOPES_ATTR, None)
    if not isinstance(scopes, list):
        scopes = []
        try:
            setattr(shell, _SCOPES_ATTR, scopes)
        except Exception:  # noqa: BLE001 - a detached shell cannot hold state
            return scope
    scopes.append(scope)
    reset_route_artifacts(shell)
    return scope


def close_route_scope(shell: Any, scope: RouteScope) -> None:
    """Close ``scope`` and give the enclosing route its materials back. Never raises."""
    try:
        scopes = _scopes(shell)
        if scope in scopes:
            # Anything opened above it is closed with it (an exception unwound past it).
            del scopes[scopes.index(scope) :]
        outer = scope.outer_materials
        setattr(
            shell, _MATERIALS_ATTR, outer if isinstance(outer, dict) and scopes else {}
        )
    except Exception as exc:  # noqa: BLE001 - bookkeeping never masks a route's result
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


@contextmanager
def route_scope(shell: Any, summary: Mapping[str, Any] | None) -> Iterator[RouteScope]:
    """The scope of one route's execution (see :func:`open_route_scope`)."""
    scope = open_route_scope(shell, summary)
    try:
        yield scope
    finally:
        close_route_scope(shell, scope)


def active_route_scope(shell: Any) -> RouteScope | None:
    """The route executing on THIS thread, or ``None``.

    ``None`` when no route is executing, and when the caller is another thread: a
    background job shares the shell object, and what it obtains has nothing to do
    with the route the foreground thread happens to be executing.
    """
    scopes = _scopes(shell)
    if not scopes:
        return None
    scope = scopes[-1]
    if scope.thread_id != threading.get_ident():
        return None
    return scope


def _route_endpoints(summary: Mapping[str, Any] | None) -> dict[str, str]:
    """The first and last node of a route, as its graph labels, with their kinds.

    The kinds travel with the labels because the sentence that names this origin
    route renders them later, in another process, holding nothing but this dict
    (:func:`adscan_core.reporting.route_step_actor._node_name`). Without the kind
    the display SSOT cannot tell a group from a user, and a group's directory
    casing is lost. Absent on a record written before this (an older workspace),
    which degrades to the kindless label, never to a guessed one.
    """
    if not isinstance(summary, Mapping):
        return {}
    nodes = summary.get("nodes")
    nodes = nodes if isinstance(nodes, (list, tuple)) else []
    kinds = summary.get("node_kinds")
    kinds = kinds if isinstance(kinds, (list, tuple)) else []
    source = str(summary.get("source") or (nodes[0] if nodes else "") or "").strip()
    target = str(summary.get("target") or (nodes[-1] if nodes else "") or "").strip()
    if not source and not target:
        return {}
    endpoints = {"source": source, "target": target}
    if kinds:
        endpoints["source_kind"] = str(kinds[0] or "").strip()
        endpoints["target_kind"] = str(kinds[-1] or "").strip()
    return endpoints


def route_scope_origin(shell: Any) -> dict[str, str]:
    """``{"source", "target"}`` of the route executing on this thread ({} for none)."""
    scope = active_route_scope(shell)
    return _route_endpoints(scope.summary) if scope is not None else {}


def _origin_key(
    *, ccache_path: Any = None, principal: Any = None, host: Any = ""
) -> str:
    ccache = _normalize_ccache(ccache_path)
    if ccache:
        return f"ticket:{ccache}"
    account = _bare_account(principal).lower()
    if not account:
        return ""
    return f"credential:{account}@{_normalize_host(host)}"


def _remember_origin(shell: Any, scope: RouteScope, key: str) -> None:
    origin = _route_endpoints(scope.summary)
    if not key or not origin:
        return
    origins = getattr(shell, _ORIGINS_ATTR, None)
    if not isinstance(origins, dict):
        origins = {}
        try:
            setattr(shell, _ORIGINS_ATTR, origins)
        except Exception:  # noqa: BLE001 - a detached shell cannot hold state
            return
    if key in origins or len(origins) < _MAX_ORIGINS:
        origins[key] = {**origin, "key": scope.route_key}


def route_material_origin(
    shell: Any, *, ccache_path: Any = None, principal: Any = None, host: Any = ""
) -> dict[str, str] | None:
    """The route that produced a ticket or a credential this session, or ``None``.

    ``{"source", "target"}`` (graph labels of the producing route's first and last
    node). ``None`` when it was produced outside a route, in an earlier session, or
    is not remembered. Never the executing route itself.
    """
    origins = getattr(shell, _ORIGINS_ATTR, None)
    if not isinstance(origins, dict):
        return None
    found = origins.get(
        _origin_key(ccache_path=ccache_path, principal=principal, host=host)
    )
    if not isinstance(found, Mapping):
        return None
    scope = active_route_scope(shell)
    if scope is not None and scope.route_key and found.get("key") == scope.route_key:
        return None
    return {
        "source": str(found.get("source") or ""),
        "target": str(found.get("target") or ""),
    }


def _step_triple(relation: Any, from_label: Any, to_label: Any) -> str:
    """``from|relation|to``, lower-cased like ``route_step_triples``."""
    rel = str(relation or "").strip().lower()
    if not rel:
        return ""
    source = str(from_label or "").strip().lower()
    target = str(to_label or "").strip().lower()
    return f"{source}|{rel}|{target}"


def active_route_step_triple(shell: Any) -> str:
    """The ``from|relation|to`` triple of the step the executing route is running now.

    "" when no route is executing on this thread or no step is active. Persisted on a
    ticket (``ServiceTicket.source_step``) so a route resumed in a later run still
    recognizes the ticket its own step minted.
    """
    if active_route_scope(shell) is None:
        return ""
    try:
        from adscan_internal.services.attack_graph_runtime_service import (  # noqa: PLC0415
            get_active_step,
        )

        active = get_active_step(shell)
    except Exception as exc:  # noqa: BLE001 - lineage never costs the ticket
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ""
    if active is None:
        return ""
    return _step_triple(active.relation, active.from_label, active.to_label)


def declare_route_credential(
    shell: Any, *, user: str, domain: str = "", host: str | None = None
) -> bool:
    """Credential seam: the executing route recovered or created ``user``'s credential.

    Called by ``creds.add_credential`` for every credential it stores. Records the
    account as this route's material ONLY while a route is executing on the calling
    thread; otherwise a no-op (a credential obtained outside a route is not route
    material). Returns whether it recorded. Never raises.
    """
    try:
        scope = active_route_scope(shell)
        if scope is None:
            return False
        account = _bare_account(user)
        if not account:
            return False
        local_host = str(host or "").strip()
        record_route_material(
            shell,
            kind=MATERIAL_LOCAL_CREDENTIAL
            if local_host
            else MATERIAL_DOMAIN_CREDENTIAL,
            principal=account,
            host=local_host,
            scope="local" if local_host else "domain",
            route_key=scope.route_key,
            domain=domain,
        )
        _remember_origin(shell, scope, _origin_key(principal=account, host=local_host))
        return True
    except Exception as exc:  # noqa: BLE001 - lineage never costs the credential
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _normalize_ccache(path: Any) -> str:
    text = str(path or "").strip()
    return os.path.normpath(text) if text else ""


def declare_route_ticket(
    shell: Any, *, ccache_path: str, principal: str = "", host: str = ""
) -> bool:
    """Ticket seam: the executing route minted the service ticket at ``ccache_path``.

    Called by ``persist_service_ticket`` for every S4U2Proxy / RBCD / constrained
    delegation / silver ticket it stores. Records the ccache as this route's own
    ONLY while a route is executing on the calling thread. Returns whether it
    recorded. Never raises.
    """
    try:
        scope = active_route_scope(shell)
        normalized = _normalize_ccache(ccache_path)
        if scope is None or not normalized:
            return False
        scope.minted_ccaches.add(normalized)
        record_route_material(
            shell,
            kind=MATERIAL_SCOPED_TICKET,
            principal=_bare_account(principal) or "?",
            # Keyed on the ccache so two tickets for one principal are both kept.
            host=normalized,
            scope="ticket",
            route_key=scope.route_key,
            ref=normalized,
        )
        _remember_origin(shell, scope, _origin_key(ccache_path=normalized))
        return True
    except Exception as exc:  # noqa: BLE001 - lineage never costs the ticket
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def ticket_is_route_own(
    shell: Any, *, ccache_path: str, source_step: str | None = None
) -> bool:
    """Whether the ticket at ``ccache_path`` belongs to the executing route's lineage.

    Own when THIS route minted that ccache during this execution, or when the step
    that minted it (``source_step``, persisted on the ticket) is a step of this route:
    a route resumed in a later run, or one crossing a step already proven, keeps the
    ticket its own step produced. A ticket any other step minted is foreign. ``False``
    when no route is executing on this thread.
    """
    scope = active_route_scope(shell)
    if scope is None:
        return False
    normalized = _normalize_ccache(ccache_path)
    if normalized and normalized in scope.minted_ccaches:
        return True
    step = str(source_step or "").strip().lower()
    return bool(step) and step in scope.triples


# ---------------------------------------------------------------------------
# The step-actor ledger (actor resolver -> the one edge-status seam)
# ---------------------------------------------------------------------------

#: Note keys that state a per-ROUTE fact about who ran a step. Edge notes are shared
#: by every route crossing the edge, so inside an executing route they are always
#: rewritten from the ledger and never inherited from another route's write.
_OWN_MATERIAL_NOTE = "route_own_material"
_EXECUTOR_ACTOR_NOTE = "step_executor_actor"
_EXECUTOR_HOW_NOTE = "step_executor_how"
_MATERIAL_ORIGIN_NOTE = "route_material_origin"
_ACTOR_ATTEMPTS_NOTE = "route_actor_attempts"
_PER_ROUTE_NOTES = (
    "route_actor_attempts",
    _OWN_MATERIAL_NOTE,
    _EXECUTOR_ACTOR_NOTE,
    _EXECUTOR_HOW_NOTE,
    _MATERIAL_ORIGIN_NOTE,
)


def record_route_step_actor(
    shell: Any,
    *,
    relation: str,
    from_label: str,
    to_label: str,
    username: str,
    source: str,
    own_material: bool | None,
    created: bool = False,
    origin: Mapping[str, str] | None = None,
) -> None:
    """Record who the actor resolver chose for one step of the executing route.

    A no-op outside a route (or from another thread). The latest resolution of a step
    wins. Never raises.
    """
    try:
        scope = active_route_scope(shell)
        triple = _step_triple(relation, from_label, to_label)
        if scope is None or not triple:
            return
        scope.step_actors[triple] = RouteStepActor(
            username=str(username or "").strip(),
            source=str(source or "").strip(),
            own_material=own_material if isinstance(own_material, bool) else None,
            created=bool(created),
            origin=dict(origin) if isinstance(origin, Mapping) else None,
        )
    except Exception as exc:  # noqa: BLE001 - bookkeeping never blocks a step
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def route_step_actor_record(
    shell: Any, *, relation: str, from_label: str, to_label: str
) -> RouteStepActor | None:
    """Who the resolver chose for this step of the executing route, or ``None``."""
    scope = active_route_scope(shell)
    if scope is None:
        return None
    return scope.step_actors.get(_step_triple(relation, from_label, to_label))


def record_route_step_attempts(
    shell: Any,
    *,
    relation: str,
    from_label: str,
    to_label: str,
    attempts: list[Mapping[str, Any]],
) -> None:
    """Record the two sign-ins of a step that ran again with the foreign reserve.

    Each attempt is ``{"principal", "outcome" ("success" | "failed"), "foreign",
    "reason"}`` and, on the second, ``"retried_because"``. Stamped on the step's
    notes by :func:`apply_route_step_actor_stamp`. A no-op outside a route.
    """
    try:
        scope = active_route_scope(shell)
        triple = _step_triple(relation, from_label, to_label)
        if scope is None or not triple:
            return
        scope.step_attempts[triple] = [dict(a) for a in attempts if isinstance(a, Mapping)]
    except Exception as exc:  # noqa: BLE001 - bookkeeping never blocks a step
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def apply_route_step_actor_stamp(
    shell: Any,
    notes: Mapping[str, Any] | None,
    *,
    relation: str,
    from_label: str,
    to_label: str,
) -> dict[str, Any] | None:
    """``notes`` with the executing route's own verdict on who ran this step.

    The ONE place the per-route actor facts are stamped, called by the edge-status
    seam for every status write of every branch. Inside an executing route the
    per-route keys are rewritten from the ledger: ``route_own_material`` (whether the
    step ran with the route's own lineage) and, for an account ADscan created for the
    route, the authoritative actor. A value inherited from another route's write on
    the shared edge is dropped, so the verdict never depends on write order. Outside
    a route the notes are returned unchanged.
    """
    if not isinstance(notes, Mapping):
        notes = None
    scope = active_route_scope(shell)
    if scope is None:
        return dict(notes) if notes is not None else None
    triple = _step_triple(relation, from_label, to_label)
    actor = scope.step_actors.get(triple)
    attempts = scope.step_attempts.get(triple)
    if notes is None and actor is None:
        return None
    stamped: dict[str, Any] = dict(notes or {})
    for key in _PER_ROUTE_NOTES:
        stamped.pop(key, None)
    if actor is None:
        return stamped
    if attempts:
        stamped[_ACTOR_ATTEMPTS_NOTE] = [dict(a) for a in attempts]
    if actor.own_material is not None:
        stamped[_OWN_MATERIAL_NOTE] = actor.own_material
    if actor.own_material is False and actor.username:
        # The report names the identity that REALLY ran the step (what the client's
        # own logs show), and the route its credential came from when known.
        from adscan_core.reporting.route_step_actor import ACTOR_OWN  # noqa: PLC0415

        stamped[_EXECUTOR_ACTOR_NOTE] = actor.username
        stamped[_EXECUTOR_HOW_NOTE] = ACTOR_OWN
        if actor.origin:
            stamped[_MATERIAL_ORIGIN_NOTE] = dict(actor.origin)
    if actor.created and actor.username:
        from adscan_core.reporting.route_step_actor import ACTOR_CREATED  # noqa: PLC0415

        stamped[_EXECUTOR_ACTOR_NOTE] = actor.username
        stamped[_EXECUTOR_HOW_NOTE] = ACTOR_CREATED
        stamped["created_account"] = actor.username
    return stamped
