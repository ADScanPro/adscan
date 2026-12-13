"""The executive summary's two proven-route chains (SAR page 1).

One chain per TIMED STARTING POSITION of ``time_to_compromise_by_start``: the
account the client supplied, and the network with no account at all. Time and
chain are paired by STARTING POSITION, never by a shared route selection: the
time SSOT (``scan_route_timing.build_time_to_compromise_by_start``) measures
monotonic clock instants from a position to proven domain compromise and carries
NO route. So the honesty invariant is that the chain drawn for a position must
ENTER as that position does, or it is omitted rather than pinned to the other
one (the 15.1.0 cover paired "with no credentials" with the supplied account's
route). The time is a fact of the POSITION; the chain is ONE representative route
of how that position reached the domain, never "this route took N minutes".

Route source per position, each the canonical SSOT for its entry:
  * ``supplied_account``   -> ``scan_account_route.select_scan_account_route``
    (the route the supplied account can walk; its first step's source is that
    account).
  * ``network_position``   -> a route whose first step is a broadcast-poisoning
    capture relation (``poisoning_crack_routes``: ``PoisonCapture*``), i.e. an
    entry that needed no credential.

A chain is a short left-to-right sequence of NODES, each a :class:`ExecNode` of a
fixed KIND, ending in the domain terminal (the ring). A node's client text is the
phrase for its KIND (``CHAIN_NODE_PHRASES``), with ``{name}`` filled from the
humanised principal label. The phrases are authored once by the writer; until
they land, a node whose KIND needs prose carries ``placeholder=True`` and renders
a greppable marker so no unfilled chain ships (the caller holds the commit). A
KIND that is name-only (``group_reached``) needs no phrase, and a step that maps
to no KIND falls back to its existing client technique label, never a raw
relation and never a placeholder.

Dependency-light (stdlib + typing): the caller resolves the routes and passes a
``humanize`` callable, so this module imports no engine and is unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from adscan_core.reporting.i18n.runtime import gettext, gettext_noop

# Starting-position tokens, mirrored from ``scan_route_timing`` without importing
# it (that module lives under ``adscan_internal``; this one is dependency-light).
START_SUPPLIED_ACCOUNT = "supplied_account"
START_NETWORK_POSITION = "network_position"

# ── Node KINDs ────────────────────────────────────────────────────────────────
KIND_ENTRY_NETWORK = "entry_network"
KIND_SIGNIN_CAPTURE = "signin_capture"
KIND_CREDENTIAL_CRACK = "credential_crack"
KIND_CREDENTIAL_RECOVERY = "credential_recovery"
KIND_CERT_ABUSE = "cert_abuse"
KIND_ACL_CONTROL = "acl_control"
KIND_IMPERSONATE = "impersonate"
KIND_GROUP_REACHED = "group_reached"
KIND_REPLICATION = "replication"
KIND_ESCALATION = "escalation"
KIND_ENTRY_SUPPLIED = "entry_supplied"
KIND_DOMAIN_TERMINAL = "domain_terminal"
KIND_GENERIC = "generic"

#: Every KIND whose node carries a humanised ``{name}`` (account or group).
_NAME_KINDS = frozenset(
    {
        KIND_CREDENTIAL_CRACK,
        KIND_ACL_CONTROL,
        KIND_IMPERSONATE,
        KIND_GROUP_REACHED,
        KIND_ENTRY_SUPPLIED,
    }
)

#: KINDs that read the step's TARGET for their name (the object acted on).
_TARGET_NAME_KINDS = frozenset(
    {KIND_CREDENTIAL_CRACK, KIND_ACL_CONTROL, KIND_IMPERSONATE, KIND_GROUP_REACHED}
)

#: BloodHound-style relation (lower-cased) -> node KIND. A relation not here
#: falls back to :data:`KIND_GENERIC` (renders its existing technique label).
_RELATION_KIND: dict[str, str] = {
    "hashcrack": KIND_CREDENTIAL_CRACK,
    "kerberoasting": KIND_CREDENTIAL_CRACK,
    "asreproasting": KIND_CREDENTIAL_CRACK,
    "dcsync": KIND_REPLICATION,
    "authenticateas": KIND_IMPERSONATE,
    "memberof": KIND_GROUP_REACHED,
    "addmember": KIND_GROUP_REACHED,
    "addself": KIND_GROUP_REACHED,
    "backupoperatorstoda": KIND_ESCALATION,
    "genericall": KIND_ACL_CONTROL,
    "genericwrite": KIND_ACL_CONTROL,
    "writedacl": KIND_ACL_CONTROL,
    "writeowner": KIND_ACL_CONTROL,
    "owns": KIND_ACL_CONTROL,
    "allextendedrights": KIND_ACL_CONTROL,
    "forcechangepassword": KIND_ACL_CONTROL,
}

#: A relation whose lower-cased form STARTS WITH one of these is an ADCS ESC
#: certificate abuse (ADCSESC1..ADCSESC15, and any future ESC variant).
_CERT_ABUSE_PREFIXES = ("adcsesc",)

#: A relation whose lower-cased form STARTS WITH this is a broadcast-poisoning
#: capture: the credential-less network entry (``poisoning_crack_routes``).
_POISON_CAPTURE_PREFIX = "poisoncapture"

#: The greppable marker an unfilled client phrase renders as, so no unfilled
#: chain reaches a PDF (the design guard / Deliverable Judge catch it, and the
#: caller holds the commit until the writer returns the strings).
PLACEHOLDER_PREFIX = "⟦chain."
_PLACEHOLDER_SUFFIX = "⟧"


def _placeholder(kind: str) -> str:
    """A greppable, un-shippable marker for a KIND whose phrase is not authored yet."""
    return f"{PLACEHOLDER_PREFIX}{kind}{_PLACEHOLDER_SUFFIX}"


#: KIND -> client phrase (an English msgid; ``{name}`` is filled from the
#: humanised label). A value of ``None`` means "name only" (no prose, render the
#: label alone). The phrase is translated at render time (``gettext`` in
#: :func:`_resolve_label`), so the ES/zh-TW overlays carry each msgid. A KIND
#: added later without an authored phrase can still use :func:`_placeholder`,
#: which marks its node ``placeholder=True`` so no unfilled chain ships.
CHAIN_NODE_PHRASES: dict[str, Optional[str]] = {
    KIND_ENTRY_NETWORK: gettext_noop("Answered a broadcast name lookup"),
    KIND_SIGNIN_CAPTURE: gettext_noop("Captured a network sign-in"),
    KIND_CREDENTIAL_CRACK: gettext_noop("Cracked password for {name}"),
    KIND_CREDENTIAL_RECOVERY: gettext_noop("Recovered a privileged credential"),
    KIND_CERT_ABUSE: gettext_noop("Impersonated a privileged identity with a certificate"),
    KIND_ACL_CONTROL: gettext_noop("Took control of {name}"),
    KIND_IMPERSONATE: gettext_noop("Acted as {name}"),
    KIND_GROUP_REACHED: None,  # name only, no prose
    KIND_REPLICATION: gettext_noop("Replicated directory secrets"),
    KIND_ESCALATION: gettext_noop("Escalated to domain control"),
    KIND_ENTRY_SUPPLIED: gettext_noop("The {name} account"),
    KIND_DOMAIN_TERMINAL: gettext_noop("Full domain control"),
}

#: The most nodes a chain draws (entry beats + milestones + terminal). A longer
#: route keeps its entry nodes, the terminal, and the last milestones.
MAX_CHAIN_NODES = 6


@dataclass(frozen=True)
class ExecNode:
    """One node of an executive chain."""

    kind: str
    #: The humanised principal label this node names, or "" for a prose-only node.
    name: str = ""
    #: The resolved client text (phrase filled with :attr:`name`, a bare label,
    #: or a placeholder marker when the phrase is not authored yet).
    label: str = ""
    #: The terminal ring node (full domain compromise).
    terminal: bool = False
    #: True when :attr:`label` is an unfilled placeholder (the caller must not
    #: ship a PDF while any node carries this).
    placeholder: bool = False


@dataclass(frozen=True)
class ExecChain:
    """A proven-route chain for one timed starting position."""

    #: ``network_position`` or ``supplied_account``.
    start: str
    #: The position's compromise time, as prose ("3m 49s"). A FACT of the
    #: position, never the duration of the drawn route.
    duration_text: str
    nodes: Sequence[ExecNode] = field(default_factory=tuple)

    @property
    def has_placeholder(self) -> bool:
        return any(n.placeholder for n in self.nodes)


def chains_have_placeholder(chains: Iterable[ExecChain]) -> bool:
    """True when any chain still renders an unfilled phrase (hold the commit)."""
    return any(c.has_placeholder for c in chains)


def _relation_of(step: Mapping[str, Any]) -> str:
    return str(step.get("relation") or step.get("action") or "").strip().lower()


def _kind_for_relation(relation: str) -> str:
    if not relation:
        return KIND_GENERIC
    if relation.startswith(_POISON_CAPTURE_PREFIX):
        # Handled by the network entry builder, never as a mid-chain node.
        return KIND_ENTRY_NETWORK
    for prefix in _CERT_ABUSE_PREFIXES:
        if relation.startswith(prefix):
            return KIND_CERT_ABUSE
    return _RELATION_KIND.get(relation, KIND_GENERIC)


def _resolve_label(kind: str, name: str, *, technique_label: str = "") -> tuple[str, bool]:
    """Return ``(label, is_placeholder)`` for a node of ``kind`` naming ``name``."""
    if kind == KIND_GENERIC:
        # The honest fallback: the step's own client technique label, never prose.
        return (technique_label or "", False)
    phrase = CHAIN_NODE_PHRASES.get(kind)
    if phrase is None:
        # Name-only KIND (group_reached): render the humanised label alone.
        return (name, False)
    if phrase.startswith(PLACEHOLDER_PREFIX):
        # An unauthored KIND: render the greppable marker, never ship it.
        return (phrase.format(name=name) if "{name}" in phrase else phrase, True)
    # Translate the authored phrase in the report's language scope (outside a
    # scope, as in unit tests, ``gettext`` returns the English source).
    translated = gettext(phrase)
    label = translated.format(name=name) if "{name}" in phrase else translated
    return (label, False)


def _node(kind: str, *, name: str = "", technique_label: str = "", terminal: bool = False) -> ExecNode:
    label, placeholder = _resolve_label(kind, name, technique_label=technique_label)
    return ExecNode(kind=kind, name=name, label=label, terminal=terminal, placeholder=placeholder)


def _steps(route: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    if not isinstance(route, Mapping):
        return []
    raw = route.get("steps")
    return [s for s in raw if isinstance(s, Mapping)] if isinstance(raw, list) else []


def _network_entry_nodes(first_step: Mapping[str, Any], humanize: Callable[[Any], str]) -> list[ExecNode]:
    """The opening beats of a broadcast-poisoning entry: answered a lookup, captured
    a sign-in, and (for a *Crack variant) cracked the captured account."""
    nodes = [_node(KIND_ENTRY_NETWORK), _node(KIND_SIGNIN_CAPTURE)]
    relation = _relation_of(first_step)
    if relation.endswith("crack"):
        account = humanize(first_step.get("target"))
        nodes.append(_node(KIND_CREDENTIAL_CRACK, name=account))
    return nodes


def _milestone_nodes(
    steps: Sequence[Mapping[str, Any]], humanize: Callable[[Any], str]
) -> list[ExecNode]:
    """One node per step that is a narrative milestone, consecutive duplicates
    collapsed. A ``generic`` step carries its existing technique label."""
    nodes: list[ExecNode] = []
    for step in steps:
        relation = _relation_of(step)
        kind = _kind_for_relation(relation)
        if kind == KIND_ENTRY_NETWORK:
            # A later poisoning capture is not a milestone; skip it.
            continue
        name = humanize(step.get("target")) if kind in _TARGET_NAME_KINDS else ""
        technique_label = str(step.get("label") or step.get("action") or "").strip()
        node = _node(kind, name=name, technique_label=technique_label)
        if kind == KIND_GENERIC and not node.label:
            continue
        if nodes and nodes[-1].kind == node.kind and nodes[-1].name == node.name:
            continue  # collapse a consecutive duplicate milestone
        nodes.append(node)
    return nodes


def _cap(nodes: list[ExecNode], *, entry_count: int) -> list[ExecNode]:
    """Trim a chain to :data:`MAX_CHAIN_NODES`, keeping the entry beats, the
    terminal, and the LAST milestones (the ones nearest domain control)."""
    if len(nodes) <= MAX_CHAIN_NODES:
        return nodes
    entry = nodes[:entry_count]
    terminal = nodes[-1:]
    budget = MAX_CHAIN_NODES - len(entry) - len(terminal)
    middle = nodes[entry_count:-1]
    kept_middle = middle[-budget:] if budget > 0 else []
    return entry + kept_middle + terminal


def _supplied_chain(
    route: Mapping[str, Any] | None,
    account: str,
    duration_text: str,
    humanize: Callable[[Any], str],
) -> Optional[ExecChain]:
    steps = _steps(route)
    if not steps or not account:
        return None
    # Invariant: the route must ENTER at the supplied account.
    first_source = humanize(steps[0].get("source"))
    account_label = humanize(account)
    if first_source and account_label and first_source.lower() != account_label.lower():
        return None
    entry = [_node(KIND_ENTRY_SUPPLIED, name=account_label)]
    nodes = entry + _milestone_nodes(steps, humanize) + [_node(KIND_DOMAIN_TERMINAL, terminal=True)]
    nodes = _cap(nodes, entry_count=len(entry))
    return ExecChain(start=START_SUPPLIED_ACCOUNT, duration_text=duration_text, nodes=tuple(nodes))


def _network_chain(
    route: Mapping[str, Any] | None,
    duration_text: str,
    humanize: Callable[[Any], str],
) -> Optional[ExecChain]:
    steps = _steps(route)
    if not steps:
        return None
    # Invariant: the route must ENTER with no credential (a poisoning capture).
    if not _relation_of(steps[0]).startswith(_POISON_CAPTURE_PREFIX):
        return None
    entry = _network_entry_nodes(steps[0], humanize)
    nodes = entry + _milestone_nodes(steps[1:], humanize) + [_node(KIND_DOMAIN_TERMINAL, terminal=True)]
    nodes = _cap(nodes, entry_count=len(entry))
    return ExecChain(start=START_NETWORK_POSITION, duration_text=duration_text, nodes=tuple(nodes))


def build_executive_chains(
    *,
    figures: Sequence[Any],
    network_route: Mapping[str, Any] | None,
    supplied_route: Mapping[str, Any] | None,
    supplied_account: str,
    humanize: Callable[[Any], str],
) -> list[ExecChain]:
    """The executive page-1 chains, one per timed starting position present.

    Args:
        figures: the ``time_to_compromise`` figures, each carrying ``start``
            (``network_position`` / ``supplied_account``) and ``duration_text``.
        network_route: the credential-less poisoning entry route, or ``None``.
        supplied_route: the supplied account's route (``select_scan_account_route``
            ``["path"]``), or ``None``.
        supplied_account: the supplied account's humanisable label.
        humanize: ``label -> humanised principal label``.

    Returns:
        Up to two chains, network first (the stronger "no account" verdict). A
        position whose route does not enter as that position is OMITTED, never
        pinned to the other position's route.
    """
    by_start: dict[str, str] = {}
    for figure in figures or ():
        start = str(getattr(figure, "start", "") or "").strip()
        duration = str(getattr(figure, "duration_text", "") or getattr(figure, "card_value", "") or "").strip()
        if start and duration and start not in by_start:
            by_start[start] = duration

    chains: list[ExecChain] = []
    if START_NETWORK_POSITION in by_start:
        chain = _network_chain(network_route, by_start[START_NETWORK_POSITION], humanize)
        if chain is not None:
            chains.append(chain)
    if START_SUPPLIED_ACCOUNT in by_start:
        chain = _supplied_chain(supplied_route, supplied_account, by_start[START_SUPPLIED_ACCOUNT], humanize)
        if chain is not None:
            chains.append(chain)
    return chains


__all__ = [
    "CHAIN_NODE_PHRASES",
    "ExecChain",
    "ExecNode",
    "MAX_CHAIN_NODES",
    "PLACEHOLDER_PREFIX",
    "START_NETWORK_POSITION",
    "START_SUPPLIED_ACCOUNT",
    "build_executive_chains",
    "chains_have_placeholder",
]
