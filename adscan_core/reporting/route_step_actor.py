"""Who acted on each executed step of ONE route (shared SSOT).

An attack-graph edge is shared by every route that crosses it, and its notes are
last-writer-wins: when two routes end in the same ``Domain Controllers -> DCSync
-> domain`` edge, one run's ``user`` replaces the other's. So the account that
ACTUALLY ran a step is recorded per executed route, and each surface reads the
entry that belongs to the route it is drawing.

Storage: ``edge.notes[ROUTE_ACTORS_KEY][route_key] = entry``. The entry carries
the executed route's own step chain (``route``: one ``from|relation|to`` triple
per step), because the route a listing draws is not always step-for-step the
route that was executed: another scope's listing gives the same route a
different entry prefix, and a display collapse trims a tail. A record therefore
takes an entry only when the executed chain agrees with the record on every
step up to the one being read, aligned on that step and read backwards; a route
that reached the shared step another way (a different credential dump, another
first step) never takes the entry, however many other steps it shares. A route
never shows another route's actor: a proven step that no run of the route
executed (the already-proven skip) reads as proven on another route instead.

Rendering: :func:`stamp_route_step_actors` leaves ONLY this route's entry on
each step (``details[ROUTE_ACTOR_DETAIL_KEY]``), or the route that proved a
step this route reused (``details[ROUTE_PROVEN_ELSEWHERE_KEY]``), and drops the map.
:func:`route_step_actor_sentence` words it once for the report and the web.

Pure logic, stdlib only: safe in ``adscan_core``, the engine and the web backend.
"""

from __future__ import annotations

from adscan_core.reporting.execution_status import FULLY_EXECUTED_PATH_STATUSES
import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from adscan_core.reporting.i18n import _
from adscan_core.reporting.i18n.formatting import join_sentences
from adscan_core.reporting.step_evidence import is_proven_status

#: Edge-notes key of the per-route map.
ROUTE_ACTORS_KEY = "actors_by_route"
#: Step-details key of THIS route's entry.
ROUTE_ACTOR_DETAIL_KEY = "acted_as"
#: Step-details key of a proven step THIS route did not run (the already-proven
#: skip): ``{"source", "target"}`` of the route that proved it, or ``{}``.
ROUTE_PROVEN_ELSEWHERE_KEY = "proven_on_route"
#: Routes remembered per edge (oldest dropped first).
MAX_ROUTES_PER_EDGE = 64

#: How the acting account relates to the step.
ACTOR_IMPERSONATED = "impersonated"
ACTOR_CREATED = "created_account"
ACTOR_OWN = "own_credential"

__all__ = [
    "ACTOR_CREATED",
    "ACTOR_IMPERSONATED",
    "ACTOR_OWN",
    "MAX_PROVING_CHAINS",
    "MAX_ROUTES_PER_EDGE",
    "PROVEN_CHAINS_KEY",
    "PROVEN_PATH_NUMBER_KEY",
    "PROVEN_STEP_KEY",
    "ROUTE_ACTORS_KEY",
    "ROUTE_ACTOR_DETAIL_KEY",
    "ROUTE_ACTOR_NOTE_KEY",
    "ROUTE_FOREIGN_MATERIAL_KEY",
    "ROUTE_PROVEN_ELSEWHERE_KEY",
    "actor_entry_from_notes",
    "details_with_actor_note",
    "downgrade_route_status_for_foreign_material",
    "merge_route_actor",
    "name_proven_elsewhere_origins",
    "number_proving_paths",
    "proven_elsewhere_sentence",
    "proving_path_number",
    "route_key",
    "route_key_for_record",
    "route_step_actor",
    "route_step_actor_note",
    "route_step_triples",
    "route_step_actor_sentence",
    "stamp_route_step_actors",
]


#: Steps of an executed route kept on an entry (the tail is what routes share).
MAX_ROUTE_STEPS_PER_ENTRY = 24


def _label(value: Any) -> str:
    return str(value or "").strip().lower()


def route_step_triples(record: Mapping[str, Any] | None) -> list[str]:
    """One ``from|relation|to`` triple per step of a path summary or display record.

    Read from each step's own ``details`` (``from`` / ``to``, the raw graph
    labels every step carries), falling back to the record's ``nodes`` and
    ``relations``. Lower-cased, so it matches across listings.
    """
    return [triple for triple in _aligned_step_triples(record) if triple]


def _aligned_step_triples(record: Mapping[str, Any] | None) -> list[str]:
    """:func:`route_step_triples` aligned with the record's steps ("" for a step
    without a relation), so a step index reads its own triple."""
    if not isinstance(record, Mapping):
        return []
    steps = record.get("steps")
    nodes = (
        record.get("nodes") if isinstance(record.get("nodes"), (list, tuple)) else []
    )
    relations = (
        record.get("relations")
        if isinstance(record.get("relations"), (list, tuple))
        else []
    )
    count = len(steps) if isinstance(steps, (list, tuple)) and steps else len(relations)
    triples: list[str] = []
    for index in range(count):
        step = (
            steps[index]
            if isinstance(steps, (list, tuple)) and index < len(steps)
            else None
        )
        details = step.get("details") if isinstance(step, Mapping) else None
        details = details if isinstance(details, Mapping) else {}
        relation = _label(
            (
                step.get("action") or step.get("relation")
                if isinstance(step, Mapping)
                else ""
            )
            or (relations[index] if index < len(relations) else "")
        )
        source = _label(details.get("from")) or _label(
            nodes[index] if index < len(nodes) else ""
        )
        target = _label(details.get("to")) or _label(
            nodes[index + 1] if index + 1 < len(nodes) else ""
        )
        triples.append(f"{source}|{relation}|{target}" if relation else "")
    return triples


def route_key(nodes: Sequence[Any] | None, relations: Sequence[Any] | None) -> str:
    """Digest of a route's node and relation chain ("" when it has no steps)."""
    return route_key_for_record(
        {"nodes": list(nodes or []), "relations": list(relations or [])}
    )


def route_key_for_record(record: Mapping[str, Any] | None) -> str:
    """Digest of the step chain of a path summary or display record ("" without steps)."""
    triples = route_step_triples(record)
    if not triples:
        return ""
    raw = "\x1e".join(triples)
    return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()[:16]


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _own_material_flag(notes: Mapping[str, Any]) -> bool | None:
    """Whether this step ran with the ROUTE'S OWN material, or None when unrecorded.

    The executor stamps ``route_own_material`` from the resolved actor: the route's
    start credential, a prior access foothold of the route, the unauthenticated entry
    bind, or material the route produced are own; a borrowed scoped ticket / machine
    account / generic host credential the route did not produce is foreign. Absent on
    every record that predates the flag (so a status derivation stays byte-identical
    until an execution explicitly records ``False``).
    """
    value = notes.get("route_own_material")
    return bool(value) if isinstance(value, bool) else None


def _material_origin(value: Any) -> dict[str, str]:
    """``{"source", "target"}`` of the route a foreign credential came from ({} unknown).

    Carries ``source_kind`` / ``target_kind`` when the executor recorded them
    (``route_artifact_registry._route_endpoints``), so the endpoints are named
    with their kind; an older record without them keeps the kindless label.
    """
    if not isinstance(value, Mapping):
        return {}
    source, target = _clean(value.get("source")), _clean(value.get("target"))
    if not source and not target:
        return {}
    origin = {"source": source, "target": target}
    for key in ("source_kind", "target_kind"):
        kind = _clean(value.get(key))
        if kind:
            origin[key] = kind
    return origin


def _actor_attempts(value: Any) -> list[dict[str, Any]]:
    """The sign-ins of a step that ran again with another route's credential.

    ``[{"principal", "outcome", "foreign"}, ...]`` in order, or ``[]``. The engine's
    reason strings stay in the step notes (operator detail); the report words the
    retry itself.
    """
    if not isinstance(value, (list, tuple)) or len(value) < 2:
        return []
    out: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping) or not _clean(item.get("principal")):
            return []
        out.append(
            {
                "principal": _clean(item.get("principal")),
                "outcome": "success" if _clean(item.get("outcome")) == "success" else "failed",
                "foreign": bool(item.get("foreign")),
            }
        )
    return out


def _retry_sentence(entry: Mapping[str, Any], name_of: Any) -> str:
    """What the report says about a step that ran twice, or ``""``."""
    attempts = _actor_attempts(entry.get("attempts"))
    if len(attempts) != 2:
        return ""
    first, second = attempts
    if second["outcome"] == "success":
        return _(
            "ADscan first ran this step as {first}; that sign-in was refused."
        ).format(first=name_of(first["principal"]))
    return _(
        "ADscan ran this step as {first}, whose sign-in was refused, and then as "
        "{second}, a credential it obtained through another route. Neither attempt "
        "completed."
    ).format(first=name_of(first["principal"]), second=name_of(second["principal"]))


def actor_entry_from_notes(notes: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The actor a step outcome names, or None when it names none.

    Read from what the executor already records on a step: the authoritative actor the
    executor resolved for THIS step (``step_executor_actor`` — highest precedence, so a
    later generic status write that carries only a chain-stamped ``acting_principal``
    can never relabel who ran it), the impersonated principal of a service-ticket step,
    the account a step created and then acted as, or the credential it ran with. The
    ``route_own_material`` flag travels on the entry (``own_material``).
    """
    if not isinstance(notes, Mapping):
        return None
    own_material = _own_material_flag(notes)

    def _with_own(entry: dict[str, Any]) -> dict[str, Any]:
        if own_material is not None:
            entry["own_material"] = own_material
        if own_material is False:
            origin = _material_origin(notes.get("route_material_origin"))
            if origin:
                entry["material_origin"] = origin
        attempts = _actor_attempts(notes.get("route_actor_attempts"))
        if attempts:
            entry["attempts"] = attempts
        return entry

    # Highest precedence: the actor the executor actually resolved and ran this step
    # as, stamped once at execution time. ``created`` marks an account ADscan created
    # for the route (and removes when the route ends).
    executor_actor = _clean(notes.get("step_executor_actor"))
    if executor_actor:
        how = _clean(notes.get("step_executor_how")) or ACTOR_OWN
        if how not in {ACTOR_CREATED, ACTOR_IMPERSONATED, ACTOR_OWN}:
            how = ACTOR_OWN
        return _with_own({"principal": executor_actor, "how": how})

    impersonated = _clean(notes.get("impersonated") or notes.get("impersonated_user"))
    created = _clean(notes.get("created_account"))
    executed_as = _clean(
        notes.get("dcsync_executed_as")
        or notes.get("acting_principal_samaccountname")
        or notes.get("acting_principal")
    )
    username = _clean(notes.get("username") or notes.get("user"))
    if impersonated:
        entry: dict[str, Any] = {"principal": impersonated, "how": ACTOR_IMPERSONATED}
        default = _clean(notes.get("impersonated_default"))
        if default:
            entry["default_principal"] = default
        if notes.get("impersonated_by_operator_choice"):
            entry["operator_choice"] = True
        kind = _clean(notes.get("impersonated_kind"))
        if kind:
            entry["principal_kind"] = kind
        if username and username.lower() != impersonated.lower():
            entry["through"] = username
        return _with_own(entry)
    if created:
        entry = {"principal": created, "how": ACTOR_CREATED}
        if username and username.lower() != created.lower():
            entry["through"] = username
        return _with_own(entry)
    principal = executed_as or username
    if not principal:
        return None
    return _with_own({"principal": principal, "how": ACTOR_OWN})


def merge_route_actor(
    existing: Any,
    key: str,
    entry: Mapping[str, Any] | None,
    *,
    route: Sequence[str] | None = None,
) -> dict[str, Any]:
    """``existing`` (an edge's per-route map) with ``entry`` recorded under ``key``.

    ``route`` is the executed route's step chain (:func:`route_step_triples`),
    kept on the entry so a record of another listing can find it.
    """
    merged: dict[str, Any] = (
        {str(k): v for k, v in existing.items() if isinstance(v, Mapping)}
        if isinstance(existing, Mapping)
        else {}
    )
    if not key or not isinstance(entry, Mapping) or not entry:
        return merged
    merged.pop(key, None)
    stored = dict(entry)
    if route:
        stored["route"] = [str(t) for t in route][-MAX_ROUTE_STEPS_PER_ENTRY:]
    merged[key] = stored
    while len(merged) > MAX_ROUTES_PER_EDGE:
        merged.pop(next(iter(merged)))
    return merged


def _consistent_depth(prefix: Sequence[str], chain: Sequence[str]) -> int:
    """How many steps of ``prefix`` an executed ``chain`` vouches for, or -1.

    ``prefix`` is the record's steps up to and including the step being read.
    The chain vouches for it when, aligned on that step and read BACKWARDS, every
    step both of them carry agrees: the same execution drawn from another
    listing (a longer or shorter entry prefix, a trimmed tail) agrees, while a
    route that reached the step another way (a different credential dump, a
    different first step) disagrees on the step that differs, even when it
    shares every other step. Returns the number of agreeing steps (>= 1), or -1
    when the chain does not carry the step or disagrees before one runs out.
    """
    if not prefix:
        return -1
    step = prefix[-1]
    best = -1
    for position in range(len(chain) - 1, -1, -1):
        if chain[position] != step:
            continue
        span = min(len(prefix), position + 1)
        if all(prefix[-1 - k] == chain[position - k] for k in range(span)):
            best = max(best, span)
    return best


def _chain_of(entry: Mapping[str, Any]) -> list[str]:
    chain = entry.get("route")
    return [str(t) for t in chain] if isinstance(chain, (list, tuple)) else []


def _match_entry(
    by_route: Any, record: Mapping[str, Any] | None, step_index: int | None
) -> tuple[dict[str, Any] | None, bool]:
    """``(entry, ambiguous)``: the entry of ``by_route`` that belongs to ``record``.

    An exact chain match wins. Otherwise only an entry whose executed chain is
    consistent with the record up to the step being read (:func:`_consistent_depth`)
    can belong to it, the deepest agreement first. Two different accounts tied at
    that depth are ambiguous: no entry, and ``ambiguous`` is True, because some
    run of this route's shape did execute the step. An entry without a recorded
    chain (an older workspace) matches only exactly.
    """
    if not isinstance(by_route, Mapping) or not by_route:
        return None, False
    exact = by_route.get(route_key_for_record(record))
    if isinstance(exact, Mapping) and exact.get("principal"):
        return dict(exact), False
    aligned = _aligned_step_triples(record)
    if step_index is None or not 0 <= step_index < len(aligned) or not aligned[step_index]:
        return None, False
    prefix = [t for t in aligned[: step_index + 1] if t]
    scored: list[tuple[int, int, Mapping[str, Any]]] = []
    for order, entry in enumerate(by_route.values()):
        if not isinstance(entry, Mapping) or not entry.get("principal"):
            continue
        depth = _consistent_depth(prefix, _chain_of(entry))
        if depth > 0:
            scored.append((depth, order, entry))
    if not scored:
        return None, False
    best = max(depth for depth, _order, _entry in scored)
    top = [entry for depth, _order, entry in scored if depth == best]
    if len({_label(entry.get("principal")) for entry in top}) > 1:
        return None, True
    return dict(top[-1]), False


def _entry_for_record(
    by_route: Any, record: Mapping[str, Any] | None, step_index: int | None = None
) -> dict[str, Any] | None:
    """The entry of ``by_route`` that belongs to ``record``, or None."""
    return _match_entry(by_route, record, step_index)[0]


#: Keys of :data:`ROUTE_PROVEN_ELSEWHERE_KEY` that let a document name the
#: proving route by its own number (gate 15.1.0: "Proven on another route (from
#: CastelblackAdmins to …)" fitted three printed routes). ``step`` is the step's
#: triple on the route being read, ``chains`` the executed chains that proved it,
#: and ``path_number`` the number a document resolved (:func:`number_proving_paths`).
PROVEN_STEP_KEY = "step"
PROVEN_CHAINS_KEY = "chains"
PROVEN_PATH_NUMBER_KEY = "path_number"
#: Bound on the chains kept per step (one per run that executed it).
MAX_PROVING_CHAINS = 8


def _proving_chains(by_route: Any) -> list[list[str]]:
    """The distinct executed chains on an edge, in a stable order (bounded)."""
    chains: list[tuple[str, ...]] = []
    if not isinstance(by_route, Mapping):
        return []
    for entry in by_route.values():
        if not isinstance(entry, Mapping) or not entry.get("principal"):
            continue
        chain = tuple(t for t in _chain_of(entry) if t.count("|") == 2)
        if chain and chain not in chains:
            chains.append(chain)
    return [list(c) for c in sorted(chains)[:MAX_PROVING_CHAINS]]


def _proven_elsewhere(by_route: Any) -> dict[str, str] | None:
    """Where a step this route did NOT run was proven, or None.

    Every entry on an edge is a run that executed it. When none belongs to the
    route being read, the step's outcome was proven by another route and this
    route reused it (the already-proven skip carries no actor of its own). The
    other route is named by its endpoints when every entry agrees on them, and
    is left unnamed (``{}``) otherwise.
    """
    if not isinstance(by_route, Mapping):
        return None
    origins: set[tuple[str, str]] = set()
    found = False
    for entry in by_route.values():
        if not isinstance(entry, Mapping) or not entry.get("principal"):
            continue
        found = True
        chain = [t for t in _chain_of(entry) if t.count("|") == 2]
        if not chain:
            origins.add(("", ""))
            continue
        origins.add((chain[0].split("|", 2)[0], chain[-1].split("|", 2)[2]))
    if not found:
        return None
    if len(origins) == 1:
        source, target = next(iter(origins))
        if source and target:
            return {"source": source, "target": target}
    return {}


def route_step_actor(
    record: Mapping[str, Any] | None, step: Mapping[str, Any] | None
) -> dict[str, Any] | None:
    """This route's actor on ``step``, or None when no run of this route recorded one."""
    if not isinstance(step, Mapping):
        return None
    details = step.get("details")
    if not isinstance(details, Mapping):
        return None
    stamped = details.get(ROUTE_ACTOR_DETAIL_KEY)
    if isinstance(stamped, Mapping) and stamped.get("principal"):
        return dict(stamped)
    index: int | None = None
    steps = record.get("steps") if isinstance(record, Mapping) else None
    if isinstance(steps, (list, tuple)):
        index = next((i for i, s in enumerate(steps) if s is step), None)
    return _entry_for_record(details.get(ROUTE_ACTORS_KEY), record, index)


def stamp_route_step_actors(record: dict[str, Any]) -> None:
    """Leave only THIS route's actor on each step of ``record``.

    Copy-on-write (a step dict can be shared with another record): a step whose
    details carry the per-route map gets a new details dict with this route's
    entry under :data:`ROUTE_ACTOR_DETAIL_KEY` and without the map. A proven step
    that no run of this route executed (the already-proven skip) carries no actor:
    it gets :data:`ROUTE_PROVEN_ELSEWHERE_KEY` instead, naming the route that
    proved it when known, so no surface ever shows another route's actor.
    Idempotent, never raises.
    """
    steps = record.get("steps") if isinstance(record, dict) else None
    if not isinstance(steps, list):
        return
    new_steps: list[Any] | None = None
    for index, step in enumerate(steps):
        details = step.get("details") if isinstance(step, dict) else None
        if not isinstance(details, dict) or ROUTE_ACTORS_KEY not in details:
            continue
        by_route = details.get(ROUTE_ACTORS_KEY)
        entry, ambiguous = _match_entry(by_route, record, index)
        new_details = {k: v for k, v in details.items() if k != ROUTE_ACTORS_KEY}
        new_details.pop(ROUTE_PROVEN_ELSEWHERE_KEY, None)
        if isinstance(entry, Mapping) and entry.get("principal"):
            # The executed chain is bookkeeping for the match, not display data.
            new_details[ROUTE_ACTOR_DETAIL_KEY] = {
                k: v for k, v in entry.items() if k != "route"
            }
        else:
            new_details.pop(ROUTE_ACTOR_DETAIL_KEY, None)
            status = str(step.get("status") or "").strip().lower()
            # ``is_proven_status`` is the shared SSOT (every vocabulary: step,
            # path display, ``PathState``) for "did this step land" -- a local
            # token set here previously missed ``domain_compromised`` and would
            # have let a ``succeeded``/``cracked`` step read as unproven.
            origin = (
                _proven_elsewhere(by_route)
                if not ambiguous and is_proven_status(status)
                else None
            )
            if origin is not None:
                origin = dict(origin)
                aligned = _aligned_step_triples(record)
                chains = _proving_chains(by_route)
                if index < len(aligned) and aligned[index] and chains:
                    origin[PROVEN_STEP_KEY] = aligned[index]
                    origin[PROVEN_CHAINS_KEY] = chains
                new_details[ROUTE_PROVEN_ELSEWHERE_KEY] = origin
        if new_steps is None:
            new_steps = list(steps)
        new_steps[index] = {**step, "details": new_details}
    if new_steps is not None:
        record["steps"] = new_steps


def proving_path_number(
    proven: Mapping[str, Any] | None,
    numbered_routes: Sequence[tuple[Any, Sequence[str]]],
    *,
    own: Any = None,
) -> Any:
    """The number of the printed route that proved a step, or ``None``.

    ``numbered_routes`` is the document's printed routes in reading order, each
    ``(number, route_step_triples(record))``. A printed route proved the step
    when it carries the step and reached it the same way as one of the executed
    chains that ran it (:func:`_consistent_depth`). The first such route in
    reading order is named; ``None`` when no printed route matches (the proving
    route is folded or not printed), so the sentence keeps the endpoints only.
    """
    if not isinstance(proven, Mapping):
        return None
    step = str(proven.get(PROVEN_STEP_KEY) or "")
    chains = [
        [str(t) for t in chain]
        for chain in proven.get(PROVEN_CHAINS_KEY) or ()
        if isinstance(chain, (list, tuple)) and chain
    ]
    if not step or not chains:
        return None
    for number, triples in numbered_routes or ():
        if own is not None and number == own:
            continue
        listed = [str(t) for t in triples or ()]
        positions = [i for i, triple in enumerate(listed) if triple == step]
        if not positions:
            continue
        prefix = listed[: positions[-1] + 1]
        if any(_consistent_depth(prefix, chain) > 0 for chain in chains):
            return number
    return None


def number_proving_paths(
    numbered_records: Sequence[tuple[Any, dict[str, Any]]],
    *,
    number_of: Any = None,
) -> None:
    """Stamp each reused step with the number of the printed route that proved it.

    ``numbered_records`` is the document's printed routes in reading order,
    ``(number, record)``, whose steps carry ``details``. ``number_of`` turns the
    document's number into the label the sentence prints (``"6"``, ``"01"``);
    the number itself by default. Copy-on-write on the steps it changes,
    idempotent, never raises.
    """
    try:
        routes = [
            (number, route_step_triples(record))
            for number, record in numbered_records or ()
            if isinstance(record, Mapping)
        ]
        label = number_of if callable(number_of) else str
        for number, record in numbered_records or ():
            steps = record.get("steps") if isinstance(record, dict) else None
            if not isinstance(steps, list):
                continue
            new_steps: list[Any] | None = None
            for index, step in enumerate(steps):
                details = step.get("details") if isinstance(step, dict) else None
                proven = details.get(ROUTE_PROVEN_ELSEWHERE_KEY) if isinstance(details, dict) else None
                if not isinstance(proven, Mapping):
                    continue
                found = proving_path_number(proven, routes, own=number)
                stamped = dict(proven)
                stamped.pop(PROVEN_PATH_NUMBER_KEY, None)
                if found is not None:
                    stamped[PROVEN_PATH_NUMBER_KEY] = label(found)
                if new_steps is None:
                    new_steps = list(steps)
                new_steps[index] = {**step, "details": {**details, ROUTE_PROVEN_ELSEWHERE_KEY: stamped}}
            if new_steps is not None:
                record["steps"] = new_steps
    except Exception:  # noqa: BLE001 - naming only; the unnumbered sentence is still true
        return


def name_proven_elsewhere_origins(record: dict[str, Any], node_for_label: Any) -> None:
    """Resolve the endpoints of the route that proved a step to their graph nodes.

    The executed chain stores lower-cased labels; ``node_for_label(label)`` returns
    ``{"label", "kind", "samaccountname"}`` (or None), so the sentence names each
    endpoint the way the rest of the report does. Copy-on-write, idempotent,
    never raises; a label the lookup does not know is left as it is.
    """
    steps = record.get("steps") if isinstance(record, dict) else None
    if not isinstance(steps, list) or not callable(node_for_label):
        return
    new_steps: list[Any] | None = None
    for index, step in enumerate(steps):
        details = step.get("details") if isinstance(step, dict) else None
        proven = (
            details.get(ROUTE_PROVEN_ELSEWHERE_KEY) if isinstance(details, dict) else None
        )
        if not isinstance(proven, Mapping) or "source_kind" in proven:
            continue
        named = dict(proven)
        for end in ("source", "target"):
            try:
                node = node_for_label(_clean(proven.get(end))) if proven.get(end) else None
            except Exception:  # noqa: BLE001 - naming only; the raw label is still true
                node = None
            if isinstance(node, Mapping) and _clean(node.get("label")):
                named[end] = _clean(node.get("label"))
                named[f"{end}_kind"] = _clean(node.get("kind"))
                if _clean(node.get("samaccountname")):
                    named[f"{end}_samaccountname"] = _clean(node.get("samaccountname"))
            else:
                named[f"{end}_kind"] = ""
        if new_steps is None:
            new_steps = list(steps)
        new_steps[index] = {**step, "details": {**details, ROUTE_PROVEN_ELSEWHERE_KEY: named}}
    if new_steps is not None:
        record["steps"] = new_steps


#: Record-level flag: this route ran at least one step with material it did not
#: produce (a borrowed ticket / machine account), or a step proven only by another
#: route, so it cannot read as fully executed.
ROUTE_FOREIGN_MATERIAL_KEY = "route_foreign_material"

#: Mirror of ``attack_graph_core._FULLY_EXECUTED_PATH_STATUSES`` (kept here so this
#: dependency-light module does not import the engine). A route in one of these
#: statuses was walked end to end; a foreign-material step downgrades it to partial.
_FULLY_EXECUTED_STATUSES = FULLY_EXECUTED_PATH_STATUSES


def downgrade_route_status_for_foreign_material(record: dict[str, Any]) -> None:
    """Downgrade a fully-executed route that proved a step with foreign material.

    A route proves itself with its OWN lineage. When a step of THIS route ran with
    material the route did not produce (a scoped ticket or machine account borrowed
    from another route), or was credited to another route's execution, the executor
    has stamped that step's per-route ``acted_as.own_material = False``. The STEP keeps
    its real status (``success`` when it worked); the ROUTE never reads ``exploited`` /
    ``domain_compromised``, because the proof is not its own. It reads ``partial``,
    told apart from a route that stopped early by its reason
    (:data:`ROUTE_FOREIGN_MATERIAL_KEY`, worded by
    ``route_execution_gap.partial_route_sentence``). It stays a real route the client
    must break: it counts in remediation and in the route counts, never in a
    "validated end to end" figure.

    Pure, in place, idempotent. A no-op for every record that carries no explicit
    ``own_material = False`` (so an offline compute and every fixture are byte-identical,
    and the attack-path snapshot is unchanged): the downgrade fires ONLY on recorded
    foreign material, never by inference.
    """
    if not isinstance(record, dict):
        return
    status = str(record.get("status") or "").strip().lower()
    if status not in _FULLY_EXECUTED_STATUSES:
        return
    steps = record.get("steps")
    if not isinstance(steps, list):
        return
    for step in steps:
        details = step.get("details") if isinstance(step, dict) else None
        entry = (
            details.get(ROUTE_ACTOR_DETAIL_KEY) if isinstance(details, Mapping) else None
        )
        if isinstance(entry, Mapping) and entry.get("own_material") is False:
            record["status"] = "partial"
            record[ROUTE_FOREIGN_MATERIAL_KEY] = True
            return


def route_step_actor_sentence(
    entry: Mapping[str, Any] | None, *, principal: str = "", name_of: Any = None
) -> str:
    """Who ran the step ("" without an entry).

    ``principal`` lets a caller pass the humanized name of ``entry["principal"]``;
    the stored name is used otherwise. ``name_of`` humanizes the other accounts a
    retried step names. A step that ran twice (its own credential was refused and it
    ran once more with another route's) says so after naming who ran it.
    """
    if not isinstance(entry, Mapping):
        return ""
    name_of = name_of if callable(name_of) else _clean
    retry = _retry_sentence(entry, name_of)
    attempts = _actor_attempts(entry.get("attempts"))
    if retry and attempts[1]["outcome"] != "success":
        # Neither attempt completed: the retry sentence names both accounts.
        return retry
    who = _who_sentence(entry, principal=principal)
    return join_sentences((who, retry)).strip() if retry else who


def _who_sentence(entry: Mapping[str, Any], *, principal: str = "") -> str:
    """The sentence naming the account that ran the step."""
    name = _clean(principal) or _clean(entry.get("principal"))
    if not name:
        return ""
    how = _clean(entry.get("how"))
    default = _clean(entry.get("default_principal"))
    if how == ACTOR_IMPERSONATED:
        if entry.get("operator_choice") and default and default.lower() != name.lower():
            return _(
                "Run as {principal}, the account the operator chose to impersonate "
                "(the default for this target was {default})."
            ).format(principal=name, default=default)
        return _("Run as {principal}, the account the step impersonated.").format(
            principal=name
        )
    if how == ACTOR_CREATED:
        return _(
            "Run as {principal}, an account ADscan created for this step and "
            "removed at the end of the route."
        ).format(principal=name)
    if entry.get("own_material") is False:
        # The identity that really ran the step is what the client's own logs show
        # (a directory-replication or logon event names it), so it is always named.
        origin = _material_origin(entry.get("material_origin"))
        if origin.get("source") and origin.get("target"):
            return _(
                "Run as {principal}, a credential ADscan obtained through another "
                "route (from {origin_source} to {origin_target})."
            ).format(
                principal=name,
                origin_source=origin["source"],
                origin_target=origin["target"],
            )
        return _(
            "Run as {principal}, a credential ADscan obtained through another route."
        ).format(principal=name)
    return _("Run as {principal}.").format(principal=name)


def proven_elsewhere_sentence(origin: Mapping[str, Any] | None, *, path: str = "") -> str:
    """The sentence for a proven step this route reused from another route.

    The already-proven skip: another route executed the step, this route did not
    run it again, so no account is named for it on this route. ``path`` is the
    number of the printed route that proved it, when the document resolved one.
    """
    found = _material_origin(origin)
    path = _clean(path)
    if path and found.get("source") and found.get("target"):
        return _(
            "Proven on Path {path} (from {origin_source} to {origin_target}); "
            "not run again on this route."
        ).format(path=path, origin_source=found["source"], origin_target=found["target"])
    if path:
        return _("Proven on Path {path}; not run again on this route.").format(path=path)
    if found.get("source") and found.get("target"):
        return _(
            "Proven on another route (from {origin_source} to {origin_target}); "
            "not run again on this route."
        ).format(origin_source=found["source"], origin_target=found["target"])
    return _("Proven on another route; not run again on this route.")


#: Step-details key the web serves the worded note under (so every renderer that
#: only carries ``details`` shows it).
ROUTE_ACTOR_NOTE_KEY = "acted_as_note"


def route_step_actor_note(
    details: Mapping[str, Any] | None, *, report_domain: str = ""
) -> str:
    """The sentence saying who ran this step ON THIS ROUTE, or "".

    Read from the route's own entry (``details[ROUTE_ACTOR_DETAIL_KEY]``, set by
    :func:`stamp_route_step_actors`). Stated only when the acting account is
    not simply the step's source: an impersonated principal (with the operator's
    choice when it differs from the default), an account ADscan created, or a
    credential obtained through ANOTHER route (the identity that really ran the
    step, and the route it came from when known).
    Names go through the principal display SSOT.
    """
    if not isinstance(details, Mapping):
        return ""
    entry = details.get(ROUTE_ACTOR_DETAIL_KEY)
    if not isinstance(entry, Mapping):
        proven = details.get(ROUTE_PROVEN_ELSEWHERE_KEY)
        if not isinstance(proven, Mapping):
            return ""
        domain = _clean(report_domain) or _clean(details.get("domain"))
        return proven_elsewhere_sentence(
            {end: _endpoint_name(proven, end, domain) for end in ("source", "target")},
            path=_clean(proven.get(PROVEN_PATH_NUMBER_KEY)),
        )
    if (
        entry.get("how") not in {ACTOR_IMPERSONATED, ACTOR_CREATED}
        and entry.get("own_material") is not False
        and not _actor_attempts(entry.get("attempts"))
        and _actor_is_step_source(entry, details)
    ):
        return ""
    from adscan_core.reporting.principal_display import (  # noqa: PLC0415
        humanize_principal_for_prose,
    )

    domain = _clean(report_domain) or _clean(details.get("domain"))

    def _name(raw: Any) -> str:
        value = _clean(raw)
        if not value:
            return ""
        account = value.split("@", 1)[0]
        return humanize_principal_for_prose(
            label=value,
            samaccountname=account,
            kind="Computer" if account.endswith("$") else "User",
            report_domain=domain,
        )

    shown = dict(entry)
    if shown.get("default_principal"):
        shown["default_principal"] = _name(shown["default_principal"])
    origin = _material_origin(shown.get("material_origin"))
    if origin:
        shown["material_origin"] = {
            "source": _node_name(origin.get("source"), domain, origin.get("source_kind", "")),
            "target": _node_name(origin.get("target"), domain, origin.get("target_kind", "")),
        }
    return route_step_actor_sentence(
        shown, principal=_name(entry.get("principal")), name_of=_name
    )


def _account_part(value: Any) -> str:
    """The account name of a label (``NAME@REALM`` or ``DOMAIN\\name``), lower-cased."""
    text = _clean(value).split("@", 1)[0]
    return text.rsplit("\\", 1)[-1].strip().lower()


def _actor_is_step_source(entry: Mapping[str, Any], details: Mapping[str, Any]) -> bool:
    """True when the account that ran the step IS the step's source.

    Then the step's own sentence already names it. When the source is a group
    (the step ran as one of its members), the account that ran it is not on the
    page yet, so the note names it (gate 15.1.0: a
    route's own DCSync ran as winterfell$, a member of Domain Controllers, and
    named nobody).
    """
    source = _account_part(details.get("from"))
    if not source:
        # Without the step's source label there is nothing to compare against;
        # the step's own sentence names its principals, so stay quiet.
        return True
    return source == _account_part(entry.get("principal"))


#: Graph kinds named through the principal display SSOT (their account name).
_PRINCIPAL_KINDS = frozenset({"user", "group", "computer"})


def _endpoint_name(proven: Mapping[str, Any], end: str, domain: str) -> str:
    """One endpoint of the route that proved a step, in its client form."""
    raw = _clean(proven.get(end))
    kind = _clean(proven.get(f"{end}_kind"))
    sam = _clean(proven.get(f"{end}_samaccountname"))
    if raw and sam and kind.lower() in _PRINCIPAL_KINDS:
        try:
            from adscan_core.reporting.principal_display import (  # noqa: PLC0415
                humanize_principal_for_prose,
            )

            shown = _clean(
                humanize_principal_for_prose(
                    label=raw, samaccountname=sam, kind=kind.capitalize(), report_domain=domain
                )
            )
            if shown:
                return shown
        except Exception:  # noqa: BLE001 - display only; fall back to the node label
            pass
    return _node_name(raw, domain, kind)


def _node_name(raw: Any, domain: str, kind: str = "") -> str:
    """A route endpoint (any graph node label) in its client form.

    ``kind`` is the endpoint's graph kind as the executor recorded it with the
    origin route; empty for a record that predates it, which the display SSOT
    then names without a kind.
    """
    value = _clean(raw)
    if not value:
        return ""
    try:
        from adscan_core.reporting.principal_display import (  # noqa: PLC0415
            format_graph_node_label,
        )

        return _clean(format_graph_node_label(value, domain, kind=kind)) or value
    except Exception:  # noqa: BLE001 - display only; the raw label is still true
        return value


def details_with_actor_note(
    details: Mapping[str, Any] | None, *, report_domain: str = ""
) -> Any:
    """``details`` with the worded actor note added, or ``details`` unchanged."""
    note = route_step_actor_note(details, report_domain=report_domain)
    if not note or not isinstance(details, Mapping):
        return details
    return {**details, ROUTE_ACTOR_NOTE_KEY: note}
