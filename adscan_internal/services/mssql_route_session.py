"""The MSSQL session a route holds: ONE context, read by every in-SQL step.

A route that arrives on a SQL Server instance (``SQLAdmin`` / ``SQLAccess``) holds
a SQL session as the login it arrived with. Every later step that runs INSIDE SQL
Server (``XpCmdshell``, the SYSTEM escalations, a
linked-server hop) runs in that session: it connects to the arrival instance as
the arrival login, and reaches a linked instance through ``EXEC (...) AT [link]``
with the remote login the link maps to. It never signs in as the account of the
host node the step is drawn on: the machine account of the database server is a
different identity, usually not even a login of the instance, and a credential
for it held from another route is not this route's material.

This module is the pure half: a function over the route's steps, with no shell,
no store and no network. It reads what the collector already stamped on the
arrival edge (``evidence.effective_sysadmin``, ``xp_cmdshell_facts``,
``xp_cmdshell_os_identity``) and on each linked-server edge (``linked_server``,
``remote_login``, ``login_mappings``, ``rpc_out_enabled``,
``data_access_enabled``), which the path engine flattens into each step's
``details``. Who the arrival login authenticates as (its credential) is decided
by the actor SSOT, ``resolve_step_execution_actor``, which delegates to this
module for the relations in :data:`MSSQL_SESSION_RELATIONS`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Mapping, Sequence

#: The steps that OPEN a SQL session: the route signs in to the instance here.
MSSQL_ARRIVAL_RELATIONS: Final[frozenset[str]] = frozenset({"sqladmin", "sqlaccess"})

#: The step that EXTENDS the session to a linked instance.
MSSQL_LINK_HOP_RELATION: Final[str] = "mssqllinkedserverlateral"

#: In-SQL steps that send Transact-SQL the remote side must EXECUTE (a procedure
#: call or a configuration change): through a link they need ``RPC OUT``.
MSSQL_RPC_RELATIONS: Final[frozenset[str]] = frozenset(
    {
        "xpcmdshell",
        "mssqlseimpersonateescalation",
        "mssqltokentheftescalation",
    }
)

#: Every step that runs inside the route's SQL session and therefore takes its
#: identity from the session, never from the host node it is drawn on.
MSSQL_SESSION_RELATIONS: Final[frozenset[str]] = frozenset(
    {
        *MSSQL_RPC_RELATIONS,
        MSSQL_LINK_HOP_RELATION,
    }
)

#: Why an in-SQL step cannot run through the session's linked-server chain.
BLOCKER_RPC_OUT_DISABLED: Final[str] = "linked_server_rpc_out_disabled"
BLOCKER_NESTED_LINK: Final[str] = "linked_server_chain_not_supported"
BLOCKER_LINK_UNNAMED: Final[str] = "linked_server_name_unknown"

_BLOCKER_SENTENCES: Final[dict[str, str]] = {
    BLOCKER_RPC_OUT_DISABLED: (
        "The linked server {link} does not allow remote procedure calls (RPC OUT "
        "is off), so a command cannot be executed on it through the link."
    ),
    BLOCKER_NESTED_LINK: (
        "This route crosses more than one linked server ({link}); executing "
        "through a chain of links is not supported yet."
    ),
    BLOCKER_LINK_UNNAMED: (
        "The linked server this route crosses was recorded without a name, so "
        "nothing can be sent through it."
    ),
}


def normalize_relation(relation: Any) -> str:
    """Lower-case relation key without separators (``Mssql_Linked`` forms included)."""
    return str(relation or "").strip().lower().replace("_", "").replace(" ", "")


def is_mssql_session_relation(relation: Any) -> bool:
    """Whether a step of this relation runs inside the route's SQL session."""
    return normalize_relation(relation) in MSSQL_SESSION_RELATIONS


@dataclass(frozen=True)
class MssqlLinkHop:
    """One linked-server hop of the session (it extends the session, never replaces it)."""

    #: 1-based index of the hop step in the route.
    step_index: int
    #: The link's name on the previous instance (``EXEC (...) AT [link_name]``).
    link_name: str
    #: The remote login the link maps the session's login to (``""`` when unknown).
    remote_login: str
    #: ``is_rpc_out_enabled`` as collected; ``None`` when the collector did not read it.
    rpc_out_enabled: bool | None
    #: ``is_data_access_enabled`` as collected; ``None`` when unknown.
    data_access_enabled: bool | None
    from_label: str
    to_label: str


@dataclass(frozen=True)
class MssqlRouteSession:
    """The SQL session the route holds when it reaches one of its in-SQL steps."""

    #: 1-based index of the arrival step in the route.
    arrival_step_index: int
    #: ``sqladmin`` or ``sqlaccess``.
    arrival_relation: str
    #: The arrival step's source: the principal (or group) that signs in.
    login_label: str
    #: The arrival step's target: the host of the instance the session connects to.
    instance_label: str
    #: What is known of the arrival login inside SQL Server: sysadmin or not
    #: (``None`` when the collector could not say).
    sysadmin: bool | None
    #: The OS identity commands of this session run as (``service_account``,
    #: a proxy account, ...) as stamped on the arrival edge; ``""`` when unknown.
    os_identity: str
    #: The linked-server hops crossed after the arrival, in route order.
    hops: tuple[MssqlLinkHop, ...] = ()

    @property
    def linked_server(self) -> str | None:
        """The link a statement is sent through, or ``None`` for the arrival instance."""
        return self.hops[-1].link_name if self.hops else None

    @property
    def remote_login(self) -> str:
        """The identity the session holds on the instance it currently reaches."""
        return self.hops[-1].remote_login if self.hops else ""

    def execution_blocker(self, relation: Any) -> str | None:
        """Why ``relation`` cannot run through this session, or ``None`` when it can.

        Only what the collector OBSERVED blocks a step: an unknown ``RPC OUT``
        state is not a refusal (the step runs and the server answers).
        """
        if not self.hops:
            return None
        if len(self.hops) > 1:
            return BLOCKER_NESTED_LINK
        hop = self.hops[-1]
        if not hop.link_name:
            return BLOCKER_LINK_UNNAMED
        if normalize_relation(relation) in MSSQL_RPC_RELATIONS and hop.rpc_out_enabled is False:
            return BLOCKER_RPC_OUT_DISABLED
        return None

    def blocker_sentence(self, blocker: str) -> str:
        """Operator sentence for an :meth:`execution_blocker` token."""
        links = ", ".join(hop.link_name or "?" for hop in self.hops)
        template = _BLOCKER_SENTENCES.get(blocker) or "The linked server {link} cannot be used."
        return template.format(link=links)


def _details(step: Mapping[str, Any]) -> Mapping[str, Any]:
    details = step.get("details")
    return details if isinstance(details, Mapping) else {}


def _note(step: Mapping[str, Any], key: str) -> Any:
    """A collector note of ``step``: top level, ``details`` or a ``notes`` mapping."""
    details = _details(step)
    for container in (step, details, details.get("notes"), step.get("notes")):
        if isinstance(container, Mapping) and container.get(key) is not None:
            return container.get(key)
    return None


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in {"true", "1", "yes"}:
            return True
        if token in {"false", "0", "no"}:
            return False
    return None


def _arrival_sysadmin(step: Mapping[str, Any], relation: str) -> bool | None:
    if relation == "sqladmin":
        return True
    evidence = _note(step, "evidence")
    if isinstance(evidence, Mapping):
        verdict = _as_bool(evidence.get("effective_sysadmin"))
        if verdict is not None:
            return verdict
    facts = _note(step, "xp_cmdshell_facts")
    if isinstance(facts, Mapping):
        return _as_bool(facts.get("sysadmin_role"))
    return None


def _hop_remote_login(step: Mapping[str, Any]) -> str:
    """The remote login the hop maps to: the stamped one, else the sole explicit mapping."""
    stamped = str(_note(step, "remote_login") or "").strip()
    if stamped and stamped.upper() != "NULL":
        return stamped
    mappings = _note(step, "login_mappings")
    explicit: list[str] = []
    if isinstance(mappings, Sequence) and not isinstance(mappings, (str, bytes)):
        for row in mappings:
            if not isinstance(row, Mapping):
                continue
            remote = str(row.get("remote_login") or "").strip()
            if remote and remote.upper() != "NULL":
                explicit.append(remote)
    return explicit[0] if len(set(explicit)) == 1 else ""


def _hop_from_step(step: Mapping[str, Any], step_index: int) -> MssqlLinkHop:
    details = _details(step)
    link_name = str(_note(step, "linked_server") or "").strip()
    if not link_name:
        notes = details.get("notes") if isinstance(details.get("notes"), str) else step.get("notes")
        if isinstance(notes, str) and "linked_server=" in notes:
            link_name = notes.split("linked_server=", 1)[1].split()[0].strip()
    return MssqlLinkHop(
        step_index=step_index,
        link_name=link_name,
        remote_login=_hop_remote_login(step),
        rpc_out_enabled=_as_bool(_note(step, "rpc_out_enabled")),
        data_access_enabled=_as_bool(_note(step, "data_access_enabled")),
        from_label=str(details.get("from") or "").strip(),
        to_label=str(details.get("to") or "").strip(),
    )


def resolve_mssql_route_session(
    steps: Sequence[Mapping[str, Any]] | None, step_index: int | None
) -> MssqlRouteSession | None:
    """The SQL session held when the route reaches step ``step_index`` (1-based).

    Walks back from the step to the NEAREST arrival step, crossing only steps that
    run inside the session, and collects the linked-server hops in between. A step
    of another kind between the arrival and this step ends the session (after a
    SYSTEM escalation followed by a host step the route is no longer in SQL), so
    ``None`` is returned and the caller resolves the step as any other.

    Returns ``None`` when there is no route in scope or no arrival step behind
    this one.
    """
    if not steps or not isinstance(step_index, int) or step_index < 2:
        return None
    if step_index > len(steps):
        return None
    hops: list[MssqlLinkHop] = []
    for index in range(step_index - 2, -1, -1):
        step = steps[index]
        if not isinstance(step, Mapping):
            return None
        relation = normalize_relation(step.get("action"))
        if relation in MSSQL_ARRIVAL_RELATIONS:
            details = _details(step)
            login_label = str(details.get("from") or "").strip()
            instance_label = str(details.get("to") or "").strip()
            if not login_label or not instance_label:
                return None
            return MssqlRouteSession(
                arrival_step_index=index + 1,
                arrival_relation=relation,
                login_label=login_label,
                instance_label=instance_label,
                sysadmin=_arrival_sysadmin(step, relation),
                os_identity=str(_note(step, "xp_cmdshell_os_identity") or "").strip(),
                hops=tuple(reversed(hops)),
            )
        if relation == MSSQL_LINK_HOP_RELATION:
            hops.append(_hop_from_step(step, index + 1))
            continue
        if relation in MSSQL_SESSION_RELATIONS:
            continue
        return None
    return None


__all__ = [
    "BLOCKER_LINK_UNNAMED",
    "BLOCKER_NESTED_LINK",
    "BLOCKER_RPC_OUT_DISABLED",
    "MSSQL_ARRIVAL_RELATIONS",
    "MSSQL_LINK_HOP_RELATION",
    "MSSQL_RPC_RELATIONS",
    "MSSQL_SESSION_RELATIONS",
    "MssqlLinkHop",
    "MssqlRouteSession",
    "is_mssql_session_relation",
    "normalize_relation",
    "resolve_mssql_route_session",
]
