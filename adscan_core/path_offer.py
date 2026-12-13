"""The attack-path execution offer, as relayed to a remote operator: one shape.

When an attended scan asks which mapped route to execute, the engine offers
only the routes whose first pending step may run (routes the scan policy
excludes or that act outside the engagement scope stay mapped, with a reason,
and are never a choice). The question reaches the web console as a relayed
``select`` prompt whose options are labels, numbered by position. The console
used to rebuild the list from its own route snapshot and map a route to an
option by ``route number - 1``: correct only when the offer happened to start
at route 1. When the engine offered routes 14 and 15 as options 0 and 1, no
route mapped to an option and the console kept "Execute selected path"
disabled, so the operator could only skip.

The offer therefore carries, in the prompt's ``context``, which route each
option IS and which mapped routes are not offered and why. The console renders
exactly that and answers with the option's own index. Standard library only:
the engine builds it, the web reads it.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping, Sequence

from adscan_core.engagement.identity import attack_path_id_for_record
from adscan_core.reporting.principal_display import declares_node_identities

#: The question of the route offer. Picking a route starts executing it (each
#: step is still confirmed or decided by the policy as it comes), so the
#: question names execution, not viewing.
ROUTE_OFFER_PROMPT = "Choose an attack path to execute:"
#: ``context`` key: one entry per offered route option, in option order.
OFFERED_PATHS_KEY = "offered_paths"
#: ``context`` key: the mapped routes shown in the listing that are NOT a choice.
MAPPED_NOT_OFFERED_KEY = "mapped_not_offered"
#: ``context`` key: the operator sentence about the mapped routes not offered ("" when none).
NOT_OFFERED_LINE_KEY = "not_offered_line"


def display_label(label: str, domain: str | None) -> str:
    """A route endpoint as a client reads it, through the label SSOT.

    The raw engine label (``ADSCAN@NORTH.EXAMPLE``, ``Authenticated
    Users@WELLKNOWN``) stays the matching key; this is the text a console
    prints. Never raises: an unrenderable label is returned as it came.
    """
    text = str(label or "")
    if not text:
        return ""
    try:
        from adscan_core.reporting.principal_display import (  # noqa: PLC0415
            format_graph_node_label,
        )

        return format_graph_node_label(text, domain) or text
    except Exception:  # noqa: BLE001 - display only
        return text


def _step_count(summary: Mapping[str, Any]) -> int:
    """The route's step count as the listing prints it (``length``), else its steps."""
    try:
        length = int(summary.get("length") or 0)
    except (TypeError, ValueError):
        length = 0
    if length > 0:
        return length
    steps = summary.get("steps")
    return len(steps) if isinstance(steps, list) else 0


def route_path_id(summary: Mapping[str, Any], domain: str | None) -> str:
    """The route's public path id, the same one the snapshot and the web key on.

    The ordered-route fingerprint (:func:`attack_path_id_for_record`) the
    engine stamps on ``attack_paths_snapshot.json`` and the web serves as
    ``path_id``. A console matches an offered option to a drawn route by this,
    never by endpoint labels: the engine relays ``ADSCAN@ESSOS.LOCAL`` where the
    snapshot prints ``adscan``, and many routes share both endpoints.
    ``""`` when it cannot be derived (the console then falls back to the
    route number and its technique chain).
    """
    try:
        return attack_path_id_for_record(summary, str(domain or ""))
    except Exception:  # noqa: BLE001 - identity is best-effort, the offer still answers
        return ""


#: Summary key: the route's number in this scan, stable across re-sorts (see
#: :func:`stamp_stable_route_numbers`).
ROUTE_NUMBER_KEY = "route_number"


def _route_number_identity(summary: Mapping[str, Any], domain: str | None) -> str:
    """The key a route's number is held under: its public path id, else its chain."""
    path_id = route_path_id(summary, domain)
    if path_id:
        return path_id
    nodes = summary.get("nodes")
    node_part = "|".join(str(n or "") for n in nodes) if isinstance(nodes, list) else ""
    if not node_part:
        node_part = f"{summary.get('source') or ''}|{summary.get('target') or ''}"
    return f"chain:{node_part}#{'|'.join(_relations(summary))}"


def stamp_stable_route_numbers(
    summaries: Sequence[Any],
    registry: dict[str, int],
    domain: str | None,
) -> None:
    """Give every route the number it first had in this scan, in place.

    The listing is re-sorted after each execution (a route that ran moves, a
    new one appears), so a number taken from the list position would name a
    different route in the next prompt: on the 15.1.0 release gate the same
    Kerberoasting route was offered as route 1, then 3, then 4. The number is
    therefore keyed on the route's identity (:func:`route_path_id`, else its
    node and relation chain) and held in ``registry`` for the whole scan: a
    route keeps its number, a route seen for the first time takes the next
    free one, and a route that left the listing keeps its number reserved.
    The first stamping numbers the routes in their display order, so a fresh
    listing still reads 1..N.
    """
    next_number = max(registry.values(), default=0) + 1
    for summary in summaries:
        if not isinstance(summary, dict):
            continue
        identity = _route_number_identity(summary, domain)
        number = registry.get(identity)
        if number is None:
            number = next_number
            registry[identity] = number
            next_number += 1
        summary[ROUTE_NUMBER_KEY] = number


def route_number(summary: Mapping[str, Any], position: int) -> int:
    """The route's stable number, else its 1-based ``position`` in the listing."""
    try:
        number = int(summary.get(ROUTE_NUMBER_KEY) or 0)
    except (TypeError, ValueError, AttributeError):
        number = 0
    return number if number > 0 else position + 1


def _relations(summary: Mapping[str, Any]) -> list[str]:
    """The route's raw relation tokens in order (``relations``, else its steps)."""
    raw = summary.get("relations")
    if isinstance(raw, list) and raw:
        return [str(token or "") for token in raw]
    steps = summary.get("steps")
    if not isinstance(steps, list):
        return []
    tokens: list[str] = []
    for step in steps:
        if isinstance(step, Mapping):
            tokens.append(str(step.get("action") or step.get("relation") or ""))
    return tokens


def _route_fields(
    summary: Mapping[str, Any],
    domain: str | None = None,
    reach_label: Callable[[Mapping[str, Any]], str] | None = None,
    relation_label: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    source = str(summary.get("source") or "")
    target = str(summary.get("target") or "")
    relations = _relations(summary)
    labels: list[str] = []
    for token in relations:
        label = token
        if relation_label is not None and token:
            try:
                label = str(relation_label(token) or token)
            except Exception:  # noqa: BLE001 - display only
                label = token
        labels.append(label)
    fields: dict[str, Any] = {
        "path_id": route_path_id(summary, domain),
        "relations": relations,
        "relation_labels": labels,
        "source": source,
        "target": target,
        "source_display": display_label(source, domain),
        "target_display": display_label(target, domain),
        "status": str(summary.get("status") or ""),
        "step_count": _step_count(summary),
        "reach_class": str(summary.get("compromise_class") or ""),
        "reach_label": "",
    }
    if reach_label is not None:
        try:
            fields["reach_label"] = str(reach_label(summary) or "")
        except Exception:  # noqa: BLE001 - display only
            fields["reach_label"] = ""
    return fields


#: ``meta.execution_support_status`` of a route ADscan does not execute for the
#: target type of its next step (``describe_ace_relation_support``). It stays
#: mapped and reported; offering it only led to "not implemented" after the pick.
SUPPORT_STATUS_UNSUPPORTED = "unsupported"
#: Route status of an avenue closed by configuration observed with certainty
#: (hardening observed): there is nothing to execute.
STATUS_CLOSED_BY_CONFIGURATION = "closed_by_configuration"

#: Lead of the reason a route ADscan does not execute is not offered.
UNSUPPORTED_REASON_LEAD = "Not offered for execution: ADscan does not execute this step here."
#: Reason a route closed by configuration is not offered.
CLOSED_BY_CONFIGURATION_REASON = (
    "Not offered for execution: the environment's configuration closes this avenue "
    "(hardening observed), so there is nothing to execute."
)

#: ``meta`` key the readiness overlay stamps on a route that can START here but
#: whose later pending step acts in a domain outside the engagement scope. The
#: value is that domain. (A route whose FIRST pending step leaves the scope is
#: marked through ``execution_support_status`` instead and never starts.)
SCOPE_CONTINUATION_META_KEY = "execution_scope_continuation_domain"
#: Exclusion kind of a route that continues outside the engagement scope.
OUTSIDE_SCOPE_CONTINUATION = "outside_scope_continuation"


def outside_scope_continuation_reason(out_domain: str) -> str:
    """Why a route that continues outside the engagement scope is mapped, not offered."""
    where = str(out_domain or "").strip().lower()
    into = f" into {where}," if where else ""
    return (
        f"Mapped, not offered for execution: the route continues{into} outside the "
        "engagement scope. It stays in the report."
    )


def offer_exclusion_kind(summary: Mapping[str, Any]) -> str:
    """Why a route is never an execution choice, beyond the policy and the first step's scope.

    ``"unsupported"`` / ``"closed_by_configuration"`` /
    ``"outside_scope_continuation"``, or ``""``. Statuses and the path set are
    untouched: the route stays mapped with this reason. No prompt offers a
    route with a step outside the engagement scope, whichever step it is.
    """
    if str(summary.get("status") or "").strip().lower() == STATUS_CLOSED_BY_CONFIGURATION:
        return STATUS_CLOSED_BY_CONFIGURATION
    meta = summary.get("meta") if isinstance(summary.get("meta"), Mapping) else {}
    status = str((meta or {}).get("execution_support_status") or "").strip().lower()
    if status == SUPPORT_STATUS_UNSUPPORTED:
        return SUPPORT_STATUS_UNSUPPORTED
    if str((meta or {}).get(SCOPE_CONTINUATION_META_KEY) or "").strip():
        return OUTSIDE_SCOPE_CONTINUATION
    return ""


def _not_offered_reason(summary: Mapping[str, Any]) -> str:
    meta = summary.get("meta") if isinstance(summary.get("meta"), Mapping) else {}
    recorded = str((meta or {}).get("execution_support_reason") or "").strip()
    kind = offer_exclusion_kind(summary)
    if kind == STATUS_CLOSED_BY_CONFIGURATION:
        return CLOSED_BY_CONFIGURATION_REASON
    if kind == SUPPORT_STATUS_UNSUPPORTED:
        # The support registry's own sentence names the step and the target type.
        return f"{UNSUPPORTED_REASON_LEAD} {recorded}".strip()
    if kind == OUTSIDE_SCOPE_CONTINUATION:
        return outside_scope_continuation_reason(
            str((meta or {}).get(SCOPE_CONTINUATION_META_KEY) or "")
        )
    return recorded


def not_offered_line(count: int) -> str:
    """The operator line when mapped routes in the listing are not offered, or ``""``."""
    if count <= 0:
        return ""
    return (
        f"{count} mapped attack path(s) not offered for execution: the listing gives the "
        "reason for each (the scan policy, the engagement scope, a step ADscan does not "
        "execute for that target, or an avenue closed by configuration)."
    )


@declares_node_identities(records="summaries")
def build_path_offer_context(
    summaries: Sequence[Mapping[str, Any]],
    offer_indices: Iterable[int],
    *,
    max_display: int,
    offerable: Callable[[Mapping[str, Any]], bool],
    domain: str | None = None,
    reach_label: Callable[[Mapping[str, Any]], str] | None = None,
    relation_label: Callable[[str], str] | None = None,
    to_validate: Callable[[Mapping[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """The ``context`` entries describing one execution offer.

    ``offer_indices`` are the summary indices offered, in option order, so the
    option at position ``i`` is route number ``offer_indices[i] + 1`` (the
    number the listing and the option label print). Mapped routes in the
    displayed window that ``offerable`` rejects are listed with the reason the
    readiness overlay recorded. Each entry carries the raw endpoints (the
    console matches graph routes on them) and their ``*_display`` form, the
    route's ``step_count`` and its reach: ``reach_class`` (the record's stamped
    compromise class) and ``reach_label``, worded by the caller's ``reach_label``
    (the engine passes the compromise-reach label SSOT; ``""`` without one).

    Each entry also carries the route's identity and its chain, so a console
    can tell apart routes that share both endpoints and focus the right one:
    ``path_id`` (the public path id the snapshot and the web key on, see
    :func:`route_path_id`), ``relations`` (the raw relation tokens in order,
    what the snapshot's edges carry) and ``relation_labels`` (the same chain
    worded by the caller's ``relation_label``, the engine passes the technical
    relation-label SSOT; the raw tokens without one).

    ``path_number`` is the route's number in the mapped listing, the number the
    option label and the attack graph print, so it skips the routes that are
    mapped but not offered: a console lists those in place (``mapped_not_offered``)
    rather than renumbering. It is the route's stable number for the scan
    (:func:`stamp_stable_route_numbers`) when the engine stamped one, so the
    same route keeps its number across the prompts of one scan.

    With ``to_validate`` (the engine passes the predicate its own route
    progress counts, "N of M routes"), each offered entry says whether the
    route is one of the M still to validate (``to_validate``). An offered route
    outside them (already run, or attempted) is still a choice the operator may
    run again; a console tells it apart instead of counting it, so the offer and
    the progress state one figure.
    """
    offered = []
    for position, idx in enumerate(offer_indices):
        entry: dict[str, Any] = {
            "option_index": position,
            "path_number": route_number(summaries[idx], idx),
            **_route_fields(summaries[idx], domain, reach_label, relation_label),
        }
        if to_validate is not None:
            try:
                entry["to_validate"] = bool(to_validate(summaries[idx]))
            except Exception:  # noqa: BLE001 - display only, the offer still answers
                entry["to_validate"] = True
        offered.append(entry)
    mapped = [
        {
            "path_number": route_number(summary, idx),
            **_route_fields(summary, domain, reach_label, relation_label),
            "reason": _not_offered_reason(summary),
        }
        for idx, summary in enumerate(summaries[:max_display])
        if not offerable(summary)
    ]
    return {
        OFFERED_PATHS_KEY: offered,
        MAPPED_NOT_OFFERED_KEY: mapped,
        NOT_OFFERED_LINE_KEY: not_offered_line(len(mapped)),
    }
