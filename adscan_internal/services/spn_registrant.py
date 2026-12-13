"""Whose key encrypts the ticket for a service name: the SPN registrant rule.

The KDC issues the ticket for a requested SPN with the key of the account that
REGISTERED that exact ``servicePrincipalName`` (case-insensitive). Only when
nobody registered it does the named host's ``HOST/`` alias answer, for the
service classes it covers. The host name written inside an SPN does not decide
who can read the ticket.

So a step that yields a service ticket for a target host is only real when the
SPN it requests resolves to that host's OWN account. This module is the one
place that decides it, for every producer:

* the delegation pass (constrained delegation with and without protocol
  transition) picks which ``msDS-AllowedToDelegateTo`` entry a step carries
  (:func:`choose_delegated_spn`);
* the SPN-jacking pass reads who holds a vehicle SPN from the same index;
* the steps that request a service on the target themselves (RBCD /
  AllowedToAct, a relay ending in RBCD, an RBCD written through an ACL right)
  pick the service-name form through :func:`host_service_spn`.

Three outcomes for a candidate SPN, by its registrant:

* ``target``: nobody registered it (the host alias answers) or the target host
  did. The ticket opens the host.
* ``self``: the delegating / requesting account registered it. The ticket is
  encrypted for that account and opens nothing on the host. It draws no step.
* ``other_account``: a third account registered it. The ticket reaches that
  account's service; a step keeps it only when nothing better exists, and says
  where the name lives (``delegated_spn_registered_on``).

Measured on a lab domain: a computer allowed to delegate to ``HTTP/dc`` and
``HTTP/dc.<domain>``, with the qualified form also registered on the delegating
computer. The qualified ticket decrypted with the delegating computer's key and
the domain controller refused it (KRB_ERR_GENERIC, NT status 0xC000006A); the
short one decrypted with the domain controller's key and replicated.

Pure and dependency-light apart from :func:`registrant_index_for_domain`, which
loads the session graph. Locked by
``tests/unit/services/test_service_ticket_class_guards.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

REACH_TARGET = "target"
REACH_SELF = "self"
REACH_OTHER_ACCOUNT = "other_account"

#: Account kinds that can hold a ``servicePrincipalName``.
_SPN_HOLDER_KINDS = frozenset({"user", "computer"})


def host_from_spn(spn: str) -> str:
    """The host part of ``class/host[:port][/instance]`` ("" when malformed)."""
    raw = str(spn or "").strip()
    if "/" not in raw:
        return ""
    host = raw.split("/", 1)[1].split(":", 1)[0].split("/", 1)[0].strip()
    return host.rstrip(".")


@dataclass(frozen=True)
class SpnRegistrant:
    """The account that registered an SPN: its key in the caller's id space, its name."""

    key: str
    sam: str
    kind: str = ""


class SpnRegistrantIndex:
    """Every registered SPN of a set of accounts, by exact case-insensitive name."""

    def __init__(self) -> None:
        self._by_spn: dict[str, SpnRegistrant] = {}

    def add(self, *, key: str, sam: str, kind: str, spns: Iterable[Any]) -> None:
        """Record the SPNs of one account. The first registrant of a name wins."""
        if str(kind or "").strip().lower() not in _SPN_HOLDER_KINDS:
            return
        registrant = SpnRegistrant(key=str(key), sam=str(sam or ""), kind=str(kind))
        for spn in spns or ():
            name = str(spn or "").strip().casefold()
            if name:
                self._by_spn.setdefault(name, registrant)

    def registrant(self, spn: str) -> SpnRegistrant | None:
        """Who registered ``spn``, or ``None`` when nobody did (the host alias answers)."""
        return self._by_spn.get(str(spn or "").strip().casefold())

    def __len__(self) -> int:
        return len(self._by_spn)

    @classmethod
    def from_collector_nodes(cls, nodes: Mapping[str, Any]) -> "SpnRegistrantIndex":
        """Index collector nodes (``object_id -> CollectorNode``), keyed by upper object id."""
        index = cls()
        for object_id, node in (nodes or {}).items():
            props = getattr(node, "properties", None) or {}
            index.add(
                key=str(object_id).upper(),
                sam=str(getattr(node, "samaccountname", "") or getattr(node, "name", "") or ""),
                kind=str(getattr(node, "kind", "") or ""),
                spns=_as_list(props.get("serviceprincipalnames")),
            )
        return index

    @classmethod
    def from_graph_nodes(cls, nodes: Mapping[str, Any]) -> "SpnRegistrantIndex":
        """Index attack-graph nodes (``node_id -> node dict``), keyed by node id."""
        index = cls()
        for node_id, node in (nodes or {}).items():
            if not isinstance(node, Mapping):
                continue
            props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
            index.add(
                key=str(node_id),
                sam=str(props.get("samaccountname") or node.get("label") or node_id or ""),
                kind=str(node.get("kind") or ""),
                spns=_as_list(props.get("serviceprincipalnames")),
            )
        return index


def _as_list(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def spn_reach(
    spn: str, *, index: SpnRegistrantIndex, source_key: str, target_key: str
) -> tuple[str, str]:
    """Classify one SPN by the account its ticket is issued for: ``(reach, registrant_sam)``."""
    registrant = index.registrant(spn)
    if registrant is None:
        return REACH_TARGET, ""
    if target_key and registrant.key == target_key:
        return REACH_TARGET, registrant.sam
    if source_key and registrant.key == source_key:
        return REACH_SELF, registrant.sam
    return REACH_OTHER_ACCOUNT, registrant.sam


@dataclass(frozen=True)
class SpnChoice:
    """Which SPN a step for one target carries, and whether the step exists.

    ``draws_step`` is ``False`` when every candidate is registered on the
    requesting account itself. ``registered_on`` names the third account holding
    the chosen SPN when no candidate opens the target (the step stays, honest
    about where its ticket lands); "" when the SPN opens the target.
    """

    spn: str = ""
    registered_on: str = ""
    draws_step: bool = True

    @property
    def opens_target(self) -> bool:
        return self.draws_step and bool(self.spn) and not self.registered_on


def _preferred(candidates: list[tuple[str, str]]) -> tuple[str, str]:
    """Among equivalent candidates keep a fully-qualified host form, then the last listed.

    Deterministic for one input order: the qualified form is how a Kerberos
    target is named, and "the last listed" is what a single step carried before
    the candidates were told apart.
    """
    qualified = [c for c in candidates if "." in host_from_spn(c[0])]
    return (qualified or candidates)[-1]


def choose_delegated_spn(
    spns: Iterable[str],
    *,
    index: SpnRegistrantIndex,
    source_key: str,
    target_key: str,
) -> SpnChoice:
    """Pick the SPN a step from ``source`` to ``target`` carries, by the registrant rule.

    ``spns`` are the candidates that NAME the target host (several entries, short
    and qualified, usually do). One that opens the target wins; otherwise one
    registered on a third account keeps the step with ``registered_on``; when all
    of them are registered on the source itself there is no step.
    """
    opening: list[tuple[str, str]] = []
    elsewhere: list[tuple[str, str]] = []
    for spn in spns:
        name = str(spn or "").strip()
        if not name:
            continue
        reach, registrant = spn_reach(
            name, index=index, source_key=source_key, target_key=target_key
        )
        if reach == REACH_TARGET:
            opening.append((name, ""))
        elif reach == REACH_OTHER_ACCOUNT:
            elsewhere.append((name, registrant))
    if opening:
        return SpnChoice(spn=_preferred(opening)[0])
    if elsewhere:
        spn, registrant = _preferred(elsewhere)
        return SpnChoice(spn=spn, registered_on=registrant)
    return SpnChoice(draws_step=False)


def host_service_spn_candidates(
    service: str, host_fqdn: str, *, any_host_service: bool = False
) -> list[str]:
    """The service-name forms that can be requested for ``service`` on a host, best first.

    The qualified form, then the short form. With ``any_host_service`` (a caller
    that rewrites the ticket's service name afterwards, so the requested class
    does not matter) the host's own ``host/`` names follow: they resolve through
    the host's account even when someone registered the service name elsewhere.
    """
    svc = str(service or "").strip()
    fqdn = str(host_fqdn or "").strip().rstrip(".")
    short = fqdn.split(".", 1)[0]
    forms = [f"{svc}/{fqdn}"]
    if short and short != fqdn:
        forms.append(f"{svc}/{short}")
    if any_host_service and svc.lower() != "host":
        forms.append(f"host/{fqdn}")
        if short and short != fqdn:
            forms.append(f"host/{short}")
    return forms


def choose_host_service_spn(
    service: str,
    host_fqdn: str,
    *,
    index: SpnRegistrantIndex,
    target_key: str = "",
    source_key: str = "",
    any_host_service: bool = False,
) -> SpnChoice:
    """Pick the SPN to REQUEST for ``service`` on a host so the ticket opens that host.

    The first form whose registrant is nobody or the host itself. With an empty
    index (no inventory) this is ``service/<fqdn>``, the form used before the
    rule existed. When every form is registered elsewhere, the qualified form is
    returned with ``registered_on`` (or ``draws_step=False`` when the requester
    holds them all), and the caller's step says so instead of minting blind.
    """
    candidates = host_service_spn_candidates(
        service, host_fqdn, any_host_service=any_host_service
    )
    first_elsewhere: tuple[str, str] | None = None
    for spn in candidates:
        reach, registrant = spn_reach(
            spn, index=index, source_key=source_key, target_key=target_key
        )
        if reach == REACH_TARGET:
            return SpnChoice(spn=spn)
        if reach == REACH_OTHER_ACCOUNT and first_elsewhere is None:
            first_elsewhere = (spn, registrant)
    if first_elsewhere is not None:
        return SpnChoice(spn=first_elsewhere[0], registered_on=first_elsewhere[1])
    return SpnChoice(spn=candidates[0] if candidates else "", draws_step=False)


def _graph_key_for_host(nodes: Mapping[str, Any], host: str) -> str:
    """The graph node id of the computer named ``host`` ("" when not in the graph)."""
    wanted = str(host or "").strip().rstrip(".").casefold()
    wanted_short = wanted.split(".", 1)[0].rstrip("$")
    if not wanted_short:
        return ""
    for node_id, node in (nodes or {}).items():
        if not isinstance(node, Mapping) or str(node.get("kind") or "") != "Computer":
            continue
        props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
        names = {
            str(props.get("dnshostname") or "").strip().rstrip(".").casefold(),
            str(props.get("samaccountname") or "").strip().rstrip("$").casefold(),
            str(props.get("name") or node.get("name") or "").strip().casefold(),
        }
        names |= {name.split(".", 1)[0] for name in names if name}
        names.discard("")
        if wanted in names or wanted_short in names:
            return str(node_id)
    return ""


def registrant_index_for_domain(
    shell: Any, domain: str
) -> tuple[SpnRegistrantIndex, Mapping[str, Any]]:
    """The registrant index of a domain's session graph, with its nodes.

    Best effort: an unreadable graph yields an empty index, under which every
    chooser returns the plain qualified form. Never raises.
    """
    try:
        from adscan_internal.services import attack_graph_service  # noqa: PLC0415

        graph = attack_graph_service.load_attack_graph(shell, domain)
        nodes = graph.get("nodes") if isinstance(graph, Mapping) else None
        if isinstance(nodes, Mapping):
            return SpnRegistrantIndex.from_graph_nodes(nodes), nodes
    except Exception:  # noqa: BLE001 - no inventory means no rule to apply
        pass
    return SpnRegistrantIndex(), {}


def host_service_spn(
    shell: Any,
    *,
    domain: str,
    service: str,
    target_host: str,
    requester: str = "",
    any_host_service: bool = False,
) -> SpnChoice:
    """Session entry point: the SPN to request for ``service`` on ``target_host``.

    Used by every step that asks the KDC for a service on the target itself.
    ``requester`` is the account asking (its own registrations draw no step).
    """
    index, nodes = registrant_index_for_domain(shell, domain)
    target_key = _graph_key_for_host(nodes, target_host) if len(index) else ""
    source_key = ""
    if requester and len(index):
        wanted = str(requester).split("@", 1)[0].strip().casefold()
        for node_id, node in nodes.items():
            if not isinstance(node, Mapping):
                continue
            props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
            names = {
                str(props.get("samaccountname") or "").strip().casefold(),
                str(node.get("label") or "").split("@", 1)[0].strip().casefold(),
            }
            if wanted in names:
                source_key = str(node_id)
                break
    return choose_host_service_spn(
        service,
        target_host,
        index=index,
        target_key=target_key,
        source_key=source_key,
        any_host_service=any_host_service,
    )


__all__ = [
    "REACH_OTHER_ACCOUNT",
    "REACH_SELF",
    "REACH_TARGET",
    "SpnChoice",
    "SpnRegistrant",
    "SpnRegistrantIndex",
    "choose_delegated_spn",
    "choose_host_service_spn",
    "host_from_spn",
    "host_service_spn",
    "host_service_spn_candidates",
    "registrant_index_for_domain",
    "spn_reach",
]
