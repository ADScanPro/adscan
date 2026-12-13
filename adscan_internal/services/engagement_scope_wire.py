"""The DOMAIN half of the engagement scope at the wire.

The egress guard (``adscan_core.net_egress_guard``) judges every Python-level
connect and datagram of this process. The scope SSOT
(:mod:`adscan_internal.services.engagement_scope`) answers it for the ASSET scope;
this module adds the DOMAIN scope: once a recorded decision keeps a domain out
(the trust decision says no, or the engagement domain list does not name it), an
address ADscan attributes to that domain is refused before any packet leaves,
whatever code path opens the connection.

Design and the decisions behind it:
``docs/superpowers/specs/2026-11-17-domain-scope-wire-backstop.md``. In short:

* **Definite refusals only.** A false allow is a scope breach, a false refuse a
  coverage loss, so only a domain a DECISION keeps out is refused
  (:data:`WIRE_REFUSED_BASES`); an undecided domain is the trust walk's bootstrap
  state and stays with the seams. Nothing is ever allowed that was refused before.
* **Attribution is what the session already holds.** Recorded controllers (the
  domain view) and the names this process resolved (the guard's resolve observer
  and the resolvers that call ``note_host_addresses``), the latest report of a
  name winning. A name belongs to its longest known domain suffix.
* **In-memory reads on the connect path.** :func:`domain_wire_verdict` is a few
  dictionary lookups; it never opens a socket, resolves a name or reads the
  directory. The snapshot it reads is rebuilt only when the session's domains,
  decisions or recorded controllers change (checked at most every
  :data:`RECHECK_SECONDS`).
* **No loop-bound state.** A ``threading.Lock`` and plain dicts; values are
  replaced, never mutated in place, so a reader on another thread never sees a
  half-written set.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.net_egress_guard import DOMAIN_OUTSIDE_SCOPE
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services import engagement_scope as _es

__all__ = (
    "RECHECK_SECONDS",
    "WIRE_REFUSED_BASES",
    "bump_domain_wire",
    "domain_backstop_hits",
    "domain_wire_armed",
    "domain_wire_state",
    "domain_wire_verdict",
    "domain_wire_version",
    "note_domain_backstop_hit",
    "note_resolution",
    "refused_domain_for",
)

#: The verdict bases the wire refuses: a recorded DECISION keeps the domain out.
#: ``not_confirmed`` (nobody decided yet: the trust walk's bootstrap, and the
#: step seam's route-domain admission) and ``record_unreadable`` (the seams fail
#: closed) are deliberately absent.
WIRE_REFUSED_BASES = frozenset({_es.BASIS_EXCLUDED, _es.BASIS_NOT_IN_SCOPE_DOMAINS})

#: How often the connect path re-reads what the snapshot is built from.
RECHECK_SECONDS = 0.5

#: Most names remembered; past it, only names of a refused domain are added.
_NAMES_MAX = 500_000

_STATE_ATTR = "_engagement_scope_domain_wire"
_STATE_LOCK = threading.Lock()


@dataclass(frozen=True)
class _Snapshot:
    """What the verdict reads, built once per change of its inputs."""

    fingerprint: Any = None
    known: frozenset[str] = frozenset()
    refused: frozenset[str] = frozenset()
    in_scope: frozenset[str] = frozenset()
    #: address -> domains whose recorded CONTROLLER it is
    controller_addresses: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: controller alias name (FQDN, short name, the domain apex) -> domains
    controller_names: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: address / name -> domains whose recorded DNS server (not a controller) it is
    dns_addresses: Mapping[str, frozenset[str]] = field(default_factory=dict)
    dns_names: Mapping[str, frozenset[str]] = field(default_factory=dict)


class _WireState:
    """One session's domain-wire knowledge (held on the shell)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.snapshot = _Snapshot()
        self.generation = 0
        self.checked_at = float("-inf")
        self.names: dict[str, tuple[str, ...]] = {}
        self.address_names: dict[str, frozenset[str]] = {}
        self.announced: set[str] = set()
        self.hits: dict[str, int] = {}
        self.guard_fault = ""


def domain_wire_state(shell: Any) -> _WireState | None:
    """The session's domain-wire state (``None`` without a session)."""
    return _state(shell)


def _state(shell: Any) -> _WireState | None:
    if shell is None:
        return None
    state = getattr(shell, _STATE_ATTR, None)
    if isinstance(state, _WireState):
        return state
    with _STATE_LOCK:
        state = getattr(shell, _STATE_ATTR, None)
        if isinstance(state, _WireState):
            return state
        state = _WireState()
        try:
            setattr(shell, _STATE_ATTR, state)
        except Exception:  # noqa: BLE001 - a frozen double has no wire state
            return None
    return state


# ── The snapshot ───────────────────────────────────────────────────────────


def _fingerprint(shell: Any) -> tuple[Any, ...]:
    """Everything the snapshot is built from, cheaply (proportional to DOMAINS)."""
    asset = _es._asset_state(shell)  # noqa: SLF001
    asset_part: Any = None
    if asset is not None:
        asset_part = (bool(asset.broken), tuple(sorted(asset.scope.domains or ())))
    domains_data = getattr(shell, "domains_data", None)
    connectivity: list[Any] = []
    if isinstance(domains_data, Mapping):
        for name, data in domains_data.items():
            summary = data.get("connectivity") if isinstance(data, Mapping) else None
            summary = summary.get("summary") if isinstance(summary, Mapping) else None
            if isinstance(summary, Mapping) and summary.get("pdc_ip"):
                connectivity.append((name, summary.get("pdc_ip")))
    return (_es._view_fingerprint(shell), asset_part, tuple(connectivity))  # noqa: SLF001


def _build_snapshot(shell: Any, fingerprint: Any) -> _Snapshot:
    view = _es._build_domain_view(shell, fingerprint[0])  # noqa: SLF001
    known = set(view.known)
    asset = _es._asset_state(shell)  # noqa: SLF001
    if asset is not None and not asset.broken:
        known.update(_es._norm(d) for d in asset.scope.domains or ())  # noqa: SLF001
    known.discard("")
    refused: set[str] = set()
    in_scope: set[str] = set()
    for name in known:
        verdict = _es.domain_scope_verdict(shell, name)
        if verdict.in_scope:
            in_scope.add(name)
        elif verdict.basis in WIRE_REFUSED_BASES:
            refused.add(name)
    addresses: dict[str, set[str]] = {}
    names: dict[str, set[str]] = {}
    dns_addresses: dict[str, set[str]] = {}
    dns_names: dict[str, set[str]] = {}
    for table, by_address in (
        (view.by_ip, True),
        (view.by_fqdn, False),
        (view.by_short, False),
    ):
        for alias, servers in table.items():
            for server in servers:
                domain, role = server[0], server[2]
                if role == _es._ROLE_DNS:  # noqa: SLF001
                    into = dns_addresses if by_address else dns_names
                else:
                    into = addresses if by_address else names
                into.setdefault(alias, set()).add(domain)
    # The breadcrumb a cross-realm walk leaves (``connectivity.summary.pdc_ip``)
    # names a controller the view does not carry.
    domains_data = getattr(shell, "domains_data", None)
    if isinstance(domains_data, Mapping):
        for raw, data in domains_data.items():
            summary = data.get("connectivity") if isinstance(data, Mapping) else None
            summary = summary.get("summary") if isinstance(summary, Mapping) else None
            address = (
                _es._ip_text(summary.get("pdc_ip"))
                if isinstance(summary, Mapping)
                else ""
            )  # noqa: SLF001
            if address:
                addresses.setdefault(address, set()).add(_es._norm(raw))  # noqa: SLF001
    # A domain's apex resolves to its controllers.
    for name in known:
        names.setdefault(name, set()).add(name)
    return _Snapshot(
        fingerprint=fingerprint,
        known=frozenset(known),
        refused=frozenset(refused),
        in_scope=frozenset(in_scope),
        controller_addresses={k: frozenset(v) for k, v in addresses.items()},
        controller_names={k: frozenset(v) for k, v in names.items()},
        dns_addresses={k: frozenset(v) for k, v in dns_addresses.items()},
        dns_names={k: frozenset(v) for k, v in dns_names.items()},
    )


def _refresh(shell: Any, state: _WireState, *, force: bool = False) -> _Snapshot:
    """The current snapshot, rebuilt when its inputs changed (checked periodically)."""
    now = time.monotonic()
    if not force and now - state.checked_at < RECHECK_SECONDS:
        return state.snapshot
    if not state.lock.acquire(blocking=force):
        return state.snapshot  # another thread is checking right now
    try:
        state.checked_at = now
        try:
            fingerprint = _fingerprint(shell)
            if fingerprint != state.snapshot.fingerprint:
                state.snapshot = _build_snapshot(shell, fingerprint)
                state.generation += 1
        except Exception as exc:  # noqa: BLE001 - keep the last snapshot, say why
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
    finally:
        state.lock.release()
    return state.snapshot


def bump_domain_wire(shell: Any) -> None:
    """Rebuild the snapshot now (a decision, a domain list or a controller changed)."""
    state = _state(shell)
    if state is not None:
        _refresh(shell, state, force=True)


def domain_wire_armed(shell: Any) -> bool:
    """Whether a recorded decision keeps at least one known domain out (fresh read)."""
    state = _state(shell)
    if state is None:
        return False
    return bool(_refresh(shell, state, force=True).refused)


def domain_wire_version(shell: Any) -> int | None:
    """What the guard keys its cached passes on; ``None`` while nothing is refusable."""
    # On every connect the guard has cached: one attribute read and one clock read.
    state = getattr(shell, _STATE_ATTR, None)
    if state is None:
        state = _state(shell)  # once per session
        if state is None:
            return None
    if time.monotonic() - state.checked_at >= RECHECK_SECONDS:
        _refresh(shell, state)
    return state.generation if state.snapshot.refused else None


# ── Attribution of names ───────────────────────────────────────────────────


def _name_domain(name: str, known: frozenset[str]) -> str:
    """The longest known domain suffix of ``name`` (``""``: none). O(labels)."""
    labels = name.split(".")
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        if candidate in known:
            return candidate
    return ""


def note_resolution(shell: Any, name: Any, addresses: Iterable[Any]) -> None:
    """Remember where ``name`` points now (the latest report of a name wins).

    In memory and constant in the number of names: the old addresses of the name
    lose it, the new ones gain it, and the generation moves only on a change.
    """
    state = _state(shell)
    key = _es._norm(name)  # noqa: SLF001
    if state is None or not key or _es._ip_text(key):  # noqa: SLF001
        return
    found = tuple(sorted({a for a in (_es._ip_text(x) for x in addresses or ()) if a}))  # noqa: SLF001
    if not found or state.names.get(key) == found:
        return
    snapshot = state.snapshot
    if len(state.names) >= _NAMES_MAX and key not in state.names:
        domain = _name_domain(key, snapshot.known)
        if domain not in snapshot.refused and key not in snapshot.controller_names:
            return  # bounded: past the cap only names that can refuse are kept
    with state.lock:
        previous = state.names.get(key, ())
        for address in previous:
            remaining = state.address_names.get(address, frozenset()) - {key}
            if remaining:
                state.address_names[address] = remaining
            else:
                state.address_names.pop(address, None)
        for address in found:
            state.address_names[address] = state.address_names.get(
                address, frozenset()
            ) | {key}
        state.names[key] = found
        state.generation += 1


# ── The verdict ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Attribution:
    """What the session says about one address."""

    controllers: frozenset[str] = frozenset()  # domains whose controller it is
    dns: frozenset[str] = (
        frozenset()
    )  # domains whose DNS server (not a controller) it is
    named: frozenset[str] = frozenset()  # domains whose names point at it


def _attribution(state: _WireState, snapshot: _Snapshot, address: str) -> _Attribution:
    controllers = set(snapshot.controller_addresses.get(address, ()))
    dns = set(snapshot.dns_addresses.get(address, ()))
    named: set[str] = set()
    for name in state.address_names.get(address, frozenset()):
        owners = snapshot.controller_names.get(name)
        if owners:
            controllers |= owners
            continue
        dns |= snapshot.dns_names.get(name, frozenset())
        domain = _name_domain(name, snapshot.known)
        if domain:
            named.add(domain)
    return _Attribution(frozenset(controllers), frozenset(dns), frozenset(named))


def _announce(state: _WireState, address: str, message: str) -> None:
    if address in state.announced:
        return
    state.announced.add(address)
    print_info_debug(message)


def domain_wire_verdict(
    shell: Any, ip: Any, port: Any = None
) -> tuple[str | None, bool]:
    """``(token, cacheable)`` for one address under the session's domain scope.

    ``token`` is :data:`DOMAIN_OUTSIDE_SCOPE` for a definite refusal, ``None``
    otherwise; ``cacheable`` is False for a pass that holds for this port only.
    The ladder (design section 5):

    1. a controller of an in-scope domain always passes;
    2. a recorded server of a refused domain is refused, even when an in-scope
       name points at it;
    3. an address only names under refused domains point at is refused;
    4. an address names under both an in-scope and a refused domain point at is
       refused, and logged once;
    5. the DNS server of an in-scope domain passes on port 53 only (2 to 4);
    6. anything else passes: the seams decide.
    """
    state = _state(shell)
    address = _es._ip_text(ip)  # noqa: SLF001
    if state is None or not address:
        return None, True
    snapshot = _refresh(shell, state)
    if not snapshot.refused:
        return None, True
    found = _attribution(state, snapshot, address)
    out_server = (found.controllers | found.dns) & snapshot.refused
    out_named = found.named & snapshot.refused
    if found.controllers & snapshot.in_scope:
        if out_server or out_named:
            _announce(
                state,
                address,
                "engagement-scope wire: "
                f"{mark_sensitive(address, 'ip')} is a controller of an in-scope domain and is "
                f"also attributed to {mark_sensitive(', '.join(sorted(out_server | out_named)), 'domain')} "
                "(outside the scope); allowed as the in-scope controller",
            )
        return None, True
    if not out_server and not out_named:
        return None, True
    try:
        number = int(port) if port is not None else 0
    except (TypeError, ValueError):
        number = 0
    if number == 53 and found.dns & snapshot.in_scope:
        return None, False
    if not out_server and found.named & snapshot.in_scope:
        _announce(
            state,
            address,
            "engagement-scope wire: "
            f"{mark_sensitive(address, 'ip')} is named under both "
            f"{mark_sensitive(', '.join(sorted(found.named & snapshot.in_scope)), 'domain')} "
            f"(in scope) and {mark_sensitive(', '.join(sorted(out_named)), 'domain')} "
            "(outside the scope); refused",
        )
    return DOMAIN_OUTSIDE_SCOPE, True


def refused_domain_for(shell: Any, ip: Any) -> str:
    """The refused domain an address is attributed to (``""``: none)."""
    state = _state(shell)
    address = _es._ip_text(ip)  # noqa: SLF001
    if state is None or not address:
        return ""
    snapshot = state.snapshot
    found = _attribution(state, snapshot, address)
    out = sorted((found.controllers | found.dns | found.named) & snapshot.refused)
    return out[0] if out else ""


# ── Hits ───────────────────────────────────────────────────────────────────


def note_domain_backstop_hit(shell: Any, *, address: str, module: str) -> str:
    """Count one refusal of the domain half, by domain (in memory). Returns the domain."""
    state = _state(shell)
    if state is None:
        return ""
    domain = refused_domain_for(shell, address)
    with state.lock:
        state.hits[domain] = state.hits.get(domain, 0) + 1
    print_info_debug(
        "engagement-scope wire: refused a contact with "
        f"{mark_sensitive(address, 'ip')} ({mark_sensitive(domain or '?', 'domain')}, "
        f"outside the engagement scope) from {module}"
    )
    return domain


def domain_backstop_hits(shell: Any) -> dict[str, int]:
    """Refusals of the domain half this session, per refused domain."""
    state = _state(shell)
    if state is None:
        return {}
    with state.lock:
        return dict(state.hits)
